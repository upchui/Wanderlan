//! The breakout check of the daemon (see [`wanderlan_core::fwcheck`]): one
//! task per network that has breakouts with the check. It writes the table
//! of the check, binds its NFLOG group (a thread reads it), sends a test
//! for each new connection the table reports, reads the answers the BPF
//! programs caught, and puts the verdicts into the table: a refused
//! connection is cut.
//!
//! Nothing waits on a test: the connection runs meanwhile, as the breakout
//! always let it. A connection gets no test (it passes, counted as
//! unchecked) where the check cannot make one: the tunnel to the server is
//! not there or down, the gateway of the device is not learned yet (the BPF
//! program learns it from the device's frames), no program catches answers
//! yet, too many tests run at once, or it is neither TCP, UDP nor an ICMP
//! echo.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};
use wanderlan_core::api::{BreakoutCheckStatus, CheckedFlow};
use wanderlan_core::config::{BreakoutCheck, CheckMode, CheckSilent};
use wanderlan_core::fwcheck::{
    self, Flow, GwKey, NFLOG_GROUP, NFLOG_SNAPLEN, PROBE_MAP_SIZE, PROBE_MARK, ProbeKey, Verdict,
    VerdictKey,
};
use wanderlan_core::sys::breakout::BreakoutOps as _;
use wanderlan_core::sys::fwcheck::{Conn, Logged, Nflog};
use wanderlan_core::sys::linux::LinuxSystem;

use crate::rawframe;

/// How often the answers of waiting tests are read.
const POLL: Duration = Duration::from_millis(5);
/// A test goes out a second time this long after the first, unless an
/// answer came: one lost packet makes no verdict.
const RESEND_AFTER: Duration = Duration::from_millis(300);
/// The most tests per second and breakout (more connections pass
/// unchecked).
const RATE: u32 = 500;
/// How long the NFLOG thread waits for packets before it looks whether it
/// should stop.
const NFLOG_WAIT: Duration = Duration::from_millis(500);
/// Reported connections waiting for the task (more are dropped, counted as
/// unchecked).
const QUEUE: usize = 8192;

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
    pub tunnel: Option<String>,
    /// The setting.
    pub check: BreakoutCheck,
}

/// The breakouts with the check of a network, from its controller.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Targets {
    pub list: Vec<Target>,
}

/// The status of the check of each router (for every network of the box:
/// routers have names of their own).
fn statuses() -> &'static Mutex<BTreeMap<String, BreakoutCheckStatus>> {
    static STATUS: OnceLock<Mutex<BTreeMap<String, BreakoutCheckStatus>>> = OnceLock::new();
    STATUS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// The status of the check of the breakout with router `router`, where it
/// has the check.
pub fn status(router: &str) -> Option<BreakoutCheckStatus> {
    statuses()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(router)
        .cloned()
}

fn with_status(router: &str, f: impl FnOnce(&mut BreakoutCheckStatus)) {
    if let Some(s) = statuses()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get_mut(router)
    {
        f(s);
    }
}

/// Starts the service.
pub fn spawn(targets: watch::Receiver<Targets>, sys: LinuxSystem) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut check = Check::new(sys);
        check.run(targets).await;
        check.stop().await;
    })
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
    tunnel: String,
    device_mac: [u8; 6],
    gateway: [u8; 6],
    vid: u16,
    isn: u32,
    resend: Option<Instant>,
    deadline: Instant,
    /// The connections that wait for this verdict.
    conns: Vec<Conn>,
}

/// The NFLOG thread.
struct Reader {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Reader {
    fn start(tx: mpsc::Sender<Logged>) -> std::io::Result<Self> {
        let mut nflog = Nflog::bind(NFLOG_GROUP, NFLOG_SNAPLEN, NFLOG_WAIT)?;
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = stop.clone();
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
                                    debug!("breakout check: a reported connection was dropped");
                                }
                            }
                        }
                        Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => {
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

struct Check {
    sys: LinuxSystem,
    targets: Vec<Target>,
    /// The routers of the table as written, with their `check_remember`.
    written: Option<Vec<(String, u32)>>,
    /// Why no test runs at all (the table or NFLOG failed).
    broken: Option<String>,
    reader: Option<Reader>,
    logged: Option<mpsc::Receiver<Logged>>,
    pending: HashMap<VerdictKey, Pending>,
    /// Verdicts made, until they end (`check_remember`): a connection
    /// reported meanwhile (the table had no element yet) gets it at once.
    recent: HashMap<VerdictKey, (bool, Instant)>,
    /// Interface index → router.
    routers: HashMap<u32, String>,
    /// Tests per breakout in the current second.
    rate: HashMap<String, (u64, u32)>,
}

impl Check {
    fn new(sys: LinuxSystem) -> Self {
        Self {
            sys,
            targets: Vec::new(),
            written: None,
            broken: None,
            reader: None,
            logged: None,
            pending: HashMap::new(),
            recent: HashMap::new(),
            routers: HashMap::new(),
            rate: HashMap::new(),
        }
    }

    async fn run(&mut self, mut targets: watch::Receiver<Targets>) {
        let first = targets.borrow_and_update().clone();
        self.update(first).await;
        loop {
            let deadline = self.next_deadline();
            tokio::select! {
                changed = targets.changed() => {
                    if changed.is_err() {
                        return;
                    }
                    let list = targets.borrow_and_update().clone();
                    self.update(list).await;
                }
                Some(p) = recv(&mut self.logged) => {
                    self.reported(p).await;
                    // Whatever else came meanwhile, at once.
                    while let Some(p) = self.logged.as_mut().and_then(|l| l.try_recv().ok()) {
                        self.reported(p).await;
                    }
                }
                () = sleep_until(deadline) => self.poll().await,
            }
        }
    }

    /// When the waiting tests are read next; `None`: none waits.
    fn next_deadline(&self) -> Option<Instant> {
        (!self.pending.is_empty()).then(|| Instant::now() + POLL)
    }

    /// Takes the breakouts of the controller: the table and the NFLOG
    /// group follow them.
    async fn update(&mut self, targets: Targets) {
        let list = targets.list;
        let checked: Vec<(String, u32)> = list
            .iter()
            .filter(|t| t.check.on())
            .map(|t| (t.router.clone(), t.check.remember_secs))
            .collect();
        // The status of each router with the check, the counters kept.
        {
            let mut all = statuses().lock().unwrap_or_else(PoisonError::into_inner);
            let mine: Vec<&String> = self.targets.iter().map(|t| &t.router).collect();
            all.retain(|r, _| !mine.contains(&r) || checked.iter().any(|(c, _)| c == r));
            for t in list.iter().filter(|t| t.check.on()) {
                let s = all.entry(t.router.clone()).or_default();
                s.mode = t.check.mode.as_str().to_string();
                s.silent = t.check.silent.as_str().to_string();
                s.remember_secs = t.check.remember_secs;
                s.wait_ms = t.check.wait_ms;
            }
        }
        self.targets = list.into_iter().filter(|t| t.check.on()).collect();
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
                if self.written.is_some() {
                    if let Err(e) = wanderlan_core::sys::fwcheck::delete_table().await {
                        warn!("breakout check: {e}");
                    }
                    info!("Breakout check off");
                }
                self.written = None;
                self.broken = None;
            } else {
                match wanderlan_core::sys::fwcheck::apply_table(&fwcheck::nft_script(&checked))
                    .await
                {
                    Ok(()) => {
                        // The sets came empty.
                        self.recent.clear();
                        self.written = Some(checked.clone());
                        self.broken = None;
                        info!(
                            "Breakout check on for {}",
                            checked
                                .iter()
                                .map(|(r, _)| r.as_str())
                                .collect::<Vec<_>>()
                                .join(", ")
                        );
                    }
                    Err(e) => {
                        warn!("breakout check: {e}");
                        self.written = None;
                        self.broken = Some(format!("the table of the check: {e}"));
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
                }
                Err(e) => {
                    warn!("breakout check: cannot bind NFLOG group {NFLOG_GROUP}: {e}");
                    self.broken = Some(format!(
                        "NFLOG group {NFLOG_GROUP}: {e} (kernel module nfnetlink_log?)"
                    ));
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

    /// The paused reasons of the statuses: why connections pass untested.
    fn publish_paused(&self) {
        for t in &self.targets {
            let reason = self.broken.clone().or_else(|| {
                t.tunnel
                    .is_none()
                    .then(|| "no tunnel to the server carries the VLAN".to_string())
            });
            with_status(&t.router, |s| s.paused = reason);
        }
    }

    /// A new connection the table reported.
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
        let unchecked = || with_status(&router, |s| s.unchecked += 1);
        let Ok(flow) = fwcheck::parse_flow(&logged.packet) else {
            unchecked();
            return;
        };
        let vk = flow.verdict_key();
        let conn = conn_of(&flow);
        // A test of the same destination waits: this one waits with it.
        if let Some(p) = self.pending.get_mut(&vk) {
            p.conns.push(conn);
            return;
        }
        // A verdict made a moment ago (its element was not in the table
        // yet when this one came).
        if let Some(&(allow, until)) = self.recent.get(&vk)
            && until > Instant::now()
        {
            if !allow {
                cut(vec![conn]).await;
                with_status(&router, |s| s.cut += 1);
            }
            return;
        }
        if self.broken.is_some() {
            unchecked();
            return;
        }
        let Some(tunnel) = target.tunnel.clone() else {
            unchecked();
            return;
        };
        if self.pending.len() >= PROBE_MAP_SIZE as usize || !self.take_rate(&router) {
            unchecked();
            return;
        }
        let Some(device_mac) = logged.hwaddr else {
            unchecked();
            return;
        };
        let gw_key = GwKey {
            id: target.id,
            family: flow.key.family,
            device: device_mac,
        };
        let gateway = match self.sys.check_gateway(&gw_key) {
            Ok(Some(mac)) => mac,
            Ok(None) => {
                debug!(
                    "breakout check: no gateway learned yet for {} in VLAN {}",
                    wanderlan_core::breakout::mac_text(&device_mac),
                    target.vid
                );
                unchecked();
                return;
            }
            Err(e) => {
                debug!("breakout check: {e}");
                unchecked();
                return;
            }
        };
        let Some(ttl) = target.check.mode.ttl() else {
            return;
        };
        let isn = crate::random::bytes::<4>().map_or(0x5748_0000, u32::from_ne_bytes);
        let frame = fwcheck::probe_frame(&flow, device_mac, gateway, target.vid, ttl, isn);
        if let Err(e) = self.sys.check_probe_add(&flow.key) {
            debug!("breakout check: {e}");
            unchecked();
            return;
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
                tunnel,
                device_mac,
                gateway,
                vid: target.vid,
                isn,
                resend: (RESEND_AFTER < wait).then(|| now + RESEND_AFTER),
                deadline: now + wait,
                conns: vec![conn],
            },
        );
        self.set_pending().await;
        let sent = self
            .pending
            .get(&vk)
            .map(|p| rawframe::send_marked(&p.tunnel, &p.frame, PROBE_MARK));
        match sent {
            Some(Ok(())) => with_status(&router, |s| {
                s.checked += 1;
                if s.paused
                    .as_deref()
                    .is_some_and(|p| p.starts_with("the tunnel"))
                {
                    s.paused = None;
                }
            }),
            Some(Err(e)) => {
                // Down or not there: the connection passes untested.
                if let Some(p) = self.pending.remove(&vk) {
                    let _ = self.sys.check_probe_remove(&p.key);
                }
                self.set_pending().await;
                let reason = if matches!(e.raw_os_error(), Some(libc::ENETDOWN | libc::ENODEV)) {
                    format!(
                        "the tunnel {} is down",
                        target.tunnel.as_deref().unwrap_or("?")
                    )
                } else {
                    format!("cannot send into the tunnel: {e}")
                };
                with_status(&router, |s| {
                    s.unchecked += 1;
                    s.paused = Some(reason);
                });
            }
            None => {}
        }
    }

    /// Takes one test of the rate of `router`; false: none left this
    /// second.
    fn take_rate(&mut self, router: &str) -> bool {
        let second = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let (at, used) = self.rate.entry(router.to_string()).or_insert((second, 0));
        if *at != second {
            *at = second;
            *used = 0;
        }
        *used += 1;
        *used <= RATE
    }

    /// Reads the answers of the waiting tests; makes the verdicts of those
    /// answered or due.
    async fn poll(&mut self) {
        let now = Instant::now();
        let mut done: Vec<(VerdictKey, Verdict)> = Vec::new();
        let keys: Vec<VerdictKey> = self.pending.keys().copied().collect();
        for vk in keys {
            let Some(p) = self.pending.get_mut(&vk) else {
                continue;
            };
            match self.sys.check_probe_answer(&p.key) {
                Ok(Some(answer)) => {
                    done.push((vk, fwcheck::verdict(p.mode, &p.key, &answer)));
                    continue;
                }
                Ok(None) => {}
                Err(e) => debug!("breakout check: {e}"),
            }
            if now >= p.deadline {
                done.push((vk, Verdict::Unanswered));
            } else if p.resend.is_some_and(|at| now >= at) {
                p.resend = None;
                let _ = rawframe::send_marked(&p.tunnel, &p.frame, PROBE_MARK);
            }
        }
        if done.is_empty() {
            return;
        }
        let mut script = Vec::new();
        let mut cuts = Vec::new();
        for (vk, verdict) in done {
            let Some(p) = self.pending.remove(&vk) else {
                continue;
            };
            let _ = self.sys.check_probe_remove(&p.key);
            if p.mode == CheckMode::Destination && p.key.proto == fwcheck::PROTO_TCP {
                let reset = fwcheck::reset_frame(&p.flow, p.device_mac, p.gateway, p.vid, p.isn);
                let _ = rawframe::send_marked(&p.tunnel, &reset, PROBE_MARK);
            }
            let (allow, answer) = match &verdict {
                Verdict::Passed => (true, None),
                Verdict::Refused(what) => (false, Some(what.clone())),
                Verdict::Unanswered => (
                    p.silent == CheckSilent::Allow,
                    Some("no answer".to_string()),
                ),
            };
            with_status(&p.router, |s| {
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
                info!(
                    "Breakout check: {} to {} ({}) refused by the firewall of the server site ({}): cut",
                    vk.device,
                    vk.destination(),
                    fwcheck::proto_name(vk.proto),
                    answer.as_deref().unwrap_or("")
                );
                cuts.extend(p.conns.iter().copied());
            }
            let remember = Duration::from_secs(u64::from(p.remember));
            self.recent.insert(vk, (allow, now + remember));
            script.push((vk, allow, p.remember));
        }
        self.recent.retain(|_, (_, until)| *until > now);
        self.set_pending().await;
        // The elements first: what the cut sends anew meets the block.
        if let Err(e) =
            wanderlan_core::sys::fwcheck::apply_verdicts(&fwcheck::verdict_script(&script)).await
        {
            warn!("breakout check: {e}");
        }
        if !cuts.is_empty() {
            cut(cuts).await;
        }
    }

    /// Tells the BPF programs how many tests wait.
    async fn set_pending(&self) {
        let count = u32::try_from(self.pending.len()).unwrap_or(u32::MAX);
        if let Err(e) = self.sys.check_pending(count) {
            debug!("breakout check: {e}");
        }
    }

    /// Ends: the tests go, the NFLOG group is freed. The table stays (with
    /// its verdicts) until the next start writes it anew, or `reset` /
    /// the end of the breakouts removes it.
    async fn stop(&mut self) {
        for (_, p) in self.pending.drain() {
            let _ = self.sys.check_probe_remove(&p.key);
        }
        let _ = self.sys.check_pending(0);
        if let Some(reader) = self.reader.take() {
            reader.stop().await;
        }
        let mut all = statuses().lock().unwrap_or_else(PoisonError::into_inner);
        for t in &self.targets {
            all.remove(&t.router);
        }
    }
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
