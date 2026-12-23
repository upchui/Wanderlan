//! The box interfaces ([`wanderlan_core::boxif`]): one task for the box
//! that keeps the addresses this box has in VLANs of its networks.
//!
//! It stands beside the reconcile: a box interface that fails is red in the
//! status and stops no tunnel. The host tells what the networks want after
//! every reconcile ([`BoxIfs::want`]); the task runs DHCP, the question
//! whether an address is free and the router advertisements over a packet
//! socket per interface, and puts the interfaces in place
//! ([`plan::put_in_place_from`]), but no address the box has elsewhere
//! ([`iface::reserve`]). It looks again every [`LOOK`], and at once when
//! another program took the filter away or changed an address.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};
use wanderlan_core::boxif::iface::{self, Iface, foreign_route};
use wanderlan_core::boxif::plan::{self, BoxOps as _, Outcome, Step};
use wanderlan_core::boxif::route::{self, Live};
use wanderlan_core::boxif::status::{BoxHealth, BoxInterfaceStatus};
use wanderlan_core::boxif::{BoxSpec, Boxes, Common, IpNet};
use wanderlan_core::sys::linux::LinuxSystem;
use wanderlan_core::sys::nft_watch::{self, Heard};

use crate::logging::log_change;
use crate::rawframe::{self, BOX_SNAP, BoxTap};

/// The addresses DHCP gave, by interface: asked for again after a restart.
pub const STATE_FILE: &str = "box-interfaces.json";
/// How often the interfaces are looked at when nothing happens.
const LOOK: Duration = Duration::from_secs(30);
/// The same with none there and nothing left of one.
const LOOK_IDLE: Duration = Duration::from_secs(86400);
/// The wait after a change by another program, for what it does next.
const SETTLE: Duration = Duration::from_millis(500);
/// A second look after that: a route often comes a moment later than the
/// address.
const AGAIN: Duration = Duration::from_secs(3);
/// The wait until what failed is tried again.
const RETRY: Duration = Duration::from_secs(10);
/// How long one round of changes may take.
const ROUND: Duration = Duration::from_secs(60);
/// How long the end may take (the cleanup after the service does the rest).
const STOP: Duration = Duration::from_secs(5);
/// Frames waiting for the task (more are dropped: a storm).
const FRAMES: usize = 256;
/// The wait until the watch of nftables is tried again.
const WATCH_AGAIN: Duration = Duration::from_secs(60);
/// How long one call of `resolvectl` may take.
const RESOLVE: Duration = Duration::from_secs(5);

/// What the task is told.
enum Order {
    /// What the networks want now; `true`: the reconcile changed the box (a
    /// bridge made anew has lost its ports).
    Want(Boxes, bool),
    /// Another program took something out of the filter, or may have.
    Flushed(Heard),
    /// Another program changed a box interface.
    Touched,
    /// Another interface of the box got this address.
    Elsewhere(Ipv4Addr),
    /// The user wants the interface to ask for an address now.
    Renew(String),
    /// The daemon stops: everything goes.
    Stop(oneshot::Sender<()>),
}

/// The task and what it shows.
pub struct BoxIfs {
    sys: LinuxSystem,
    state_file: PathBuf,
    shown: Arc<Mutex<Shown>>,
    /// `None` after the stop.
    orders: Mutex<Sender>,
    /// Called when an address came or went.
    changed: Arc<dyn Fn() + Send + Sync>,
}

/// The way to the task.
enum Sender {
    /// The networks did not say yet what they want.
    Idle,
    Runs(mpsc::UnboundedSender<Order>),
    Stopped,
}

/// What the task shows.
#[derive(Debug, Default)]
struct Shown {
    /// The interfaces, each with its network.
    interfaces: Vec<(Option<String>, BoxInterfaceStatus)>,
}

impl Shown {
    fn addresses(&self) -> Vec<IpAddr> {
        self.interfaces
            .iter()
            .flat_map(|(_, i)| i.addresses.iter().map(|a| a.address.addr()))
            .collect()
    }
}

impl BoxIfs {
    /// Nothing runs until the networks said what they want. `state_dir`:
    /// where [`STATE_FILE`] is; `changed` is called when an address came or
    /// went.
    pub fn new(
        sys: LinuxSystem,
        state_dir: &Path,
        changed: impl Fn() + Send + Sync + 'static,
    ) -> Self {
        Self {
            sys,
            state_file: state_dir.join(STATE_FILE),
            shown: Arc::default(),
            orders: Mutex::new(Sender::Idle),
            changed: Arc::new(changed),
        }
    }

    fn send(&self, order: Order) {
        let mut sender = self.orders.lock().unwrap_or_else(PoisonError::into_inner);
        let order = match &*sender {
            Sender::Stopped => return,
            Sender::Idle => order,
            Sender::Runs(tx) => match tx.send(order) {
                Ok(()) => return,
                // It ended by an internal error: anew, with the next wish.
                Err(e) => e.0,
            },
        };
        // (Also with no interface: the first look takes away what a run
        // before left.)
        if !matches!(order, Order::Want(..)) {
            return;
        }
        let (tx, rx) = mpsc::unbounded_channel();
        let _ = tx.send(order);
        let task = Task::new(self, tx.clone());
        tokio::spawn(task.run(rx));
        *sender = Sender::Runs(tx);
    }

    /// The networks of the box want `boxes`; `changed`: the box was just
    /// changed for them.
    pub fn want(&self, boxes: Boxes, changed: bool) {
        self.send(Order::Want(boxes, changed));
    }

    /// Another program changed an address or the state of one.
    pub fn touched(&self) {
        self.send(Order::Touched);
    }

    /// Another interface of the box got `address`: no box interface keeps it.
    pub fn elsewhere(&self, address: Ipv4Addr) {
        self.send(Order::Elsewhere(address));
    }

    /// The interface `name` asks for an address now; false where there is
    /// none, or one that has nothing to ask.
    pub fn renew(&self, name: &str) -> bool {
        let there = self.shown().interfaces.iter().any(|(_, i)| {
            i.name == name && i.state != BoxHealth::Idle && (i.ipv4 == "dhcp" || i.ipv6 == "slaac")
        });
        if there {
            self.send(Order::Renew(name.to_string()));
        }
        there
    }

    fn shown(&self) -> std::sync::MutexGuard<'_, Shown> {
        self.shown.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The interfaces of the network `network` (`None`: the default one).
    pub fn status(&self, network: Option<&str>) -> Vec<BoxInterfaceStatus> {
        self.shown()
            .interfaces
            .iter()
            .filter(|(n, _)| n.as_deref() == network)
            .map(|(_, i)| i.clone())
            .collect()
    }

    /// Every address of the box interfaces.
    pub fn addresses(&self) -> Vec<IpAddr> {
        self.shown().addresses()
    }

    /// Ends the task and takes every box interface away. Nothing comes up
    /// again after it.
    pub async fn stop(&self) {
        let before = std::mem::replace(
            &mut *self.orders.lock().unwrap_or_else(PoisonError::into_inner),
            Sender::Stopped,
        );
        let Sender::Runs(tx) = before else {
            return;
        };
        let (done, ended) = oneshot::channel();
        if tx.send(Order::Stop(done)).is_ok() && tokio::time::timeout(STOP, ended).await.is_err() {
            warn!("The box interfaces did not go in time; the cleanup removes the rest");
        }
    }
}

/// Takes every box interface away with all that belongs to it, also what a
/// run before left: what was done.
pub async fn remove_all(sys: &LinuxSystem) -> anyhow::Result<Vec<Step>> {
    let out = plan::put_in_place(sys, &[], &Common::default(), false).await?;
    // (Each step was tried, whatever failed before it.)
    let mut problems = out.notes;
    problems.extend(out.failed.into_values());
    anyhow::ensure!(problems.is_empty(), "{}", problems.join("; "));
    Ok(out.done)
}

/// A frame of an interface, with the number of its tap.
type Frame = (String, u64, Vec<u8>);

/// The tap on an interface and the task that reads it.
struct Reader {
    tap: Arc<BoxTap>,
    number: u64,
    task: JoinHandle<()>,
}

impl Drop for Reader {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// One interface with its tap.
struct Entry {
    iface: Iface,
    tap: Option<Reader>,
    /// The DNS servers and domains the resolver has for it.
    resolver: Option<(Vec<IpAddr>, Vec<String>)>,
    /// Why it has none of them, though they are wanted.
    resolver_problem: Option<String>,
}

struct Task {
    sys: LinuxSystem,
    state_file: PathBuf,
    shown: Arc<Mutex<Shown>>,
    changed: Arc<dyn Fn() + Send + Sync>,
    /// For the watch of nftables.
    orders: mpsc::UnboundedSender<Order>,
    frames: mpsc::Sender<Frame>,
    frames_in: mpsc::Receiver<Frame>,
    taps: u64,
    hostname: String,
    /// The addresses DHCP gave before.
    leased: BTreeMap<String, Ipv4Addr>,
    want: Boxes,
    entries: Vec<Entry>,
    /// When the interfaces are looked at next.
    look: Instant,
    /// And once more.
    again: Option<Instant>,
    /// The filter is to be written anew, whatever its hash says, and why.
    flushed: Option<Heard>,
    /// Nothing of a box interface is in the kernel.
    clean: bool,
    watch: Option<JoinHandle<()>>,
    /// The interfaces whose failure was logged, with it.
    logged: BTreeMap<String, String>,
}

/// The name of this host, for the list of the DHCP server.
fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|name| name.trim().to_string())
        .unwrap_or_default()
}

/// A number for the next exchange with a DHCP server.
fn random() -> u32 {
    crate::random::bytes::<4>().map_or(0, u32::from_ne_bytes)
}

impl Task {
    fn new(shared: &BoxIfs, orders: mpsc::UnboundedSender<Order>) -> Self {
        let (frames, frames_in) = mpsc::channel(FRAMES);
        let leased = std::fs::read_to_string(&shared.state_file)
            .ok()
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default();
        Self {
            sys: shared.sys.clone(),
            state_file: shared.state_file.clone(),
            shown: Arc::clone(&shared.shown),
            changed: Arc::clone(&shared.changed),
            orders,
            frames,
            frames_in,
            taps: 0,
            hostname: hostname(),
            leased,
            want: Boxes::default(),
            entries: Vec::new(),
            look: Instant::now(),
            again: None,
            flushed: None,
            clean: false,
            watch: None,
            logged: BTreeMap::new(),
        }
    }

    async fn run(mut self, mut orders: mpsc::UnboundedReceiver<Order>) {
        loop {
            let wake = self.wake();
            tokio::select! {
                order = orders.recv() => match order {
                    None => break,
                    Some(Order::Stop(done)) => {
                        self.stop().await;
                        let _ = done.send(());
                        break;
                    }
                    Some(order) => self.order(order),
                },
                Some((name, number, frame)) = self.frames_in.recv() => {
                    self.frame(&name, number, &frame);
                }
                () = tokio::time::sleep_until(wake.into()) => {}
            }
            self.work().await;
        }
        if let Some(watch) = self.watch.take() {
            watch.abort();
        }
    }

    /// When something is due next.
    fn wake(&self) -> Instant {
        self.entries
            .iter()
            .filter_map(|e| e.iface.wake())
            .chain(self.again)
            .fold(self.look, Instant::min)
    }

    fn order(&mut self, order: Order) {
        let now = Instant::now();
        match order {
            Order::Want(boxes, changed) => {
                if boxes != self.want {
                    self.take(boxes, now);
                    self.look = now;
                } else if changed {
                    self.look = now;
                }
            }
            Order::Flushed(heard) => {
                if !self.entries.is_empty() {
                    if self.flushed != Some(Heard::Taken) {
                        self.flushed = Some(heard);
                    }
                    self.look = now;
                }
            }
            Order::Touched => {
                if !self.entries.is_empty() {
                    self.look = self.look.min(now + SETTLE);
                    self.again = Some(now + AGAIN);
                }
            }
            Order::Elsewhere(address) => {
                if !self.entries.is_empty() {
                    // (The uplink's gateway comes a moment later.)
                    self.again = Some(now + AGAIN);
                }
                if self
                    .entries
                    .iter()
                    .any(|e| e.iface.live().v4.is_some_and(|n| n.addr() == address))
                {
                    self.look = now;
                }
            }
            Order::Renew(name) => {
                if let Some(e) = self
                    .entries
                    .iter_mut()
                    .find(|e| e.iface.spec().name == name)
                {
                    info!("{name} asks for its address now");
                    e.iface.ask(now);
                }
            }
            // (Taken in `run`.)
            Order::Stop(_) => {}
        }
    }

    /// The interfaces that are to be there now; those that stay go on.
    fn take(&mut self, boxes: Boxes, now: Instant) {
        let mut before = std::mem::take(&mut self.entries);
        for spec in &boxes.interfaces {
            let Some(mac) = spec.mac.filter(|_| spec.idle.is_none()) else {
                continue;
            };
            let old = before
                .iter()
                .position(|e| e.iface.spec().name == spec.name && e.iface.mac() == mac);
            let entry = if let Some(at) = old {
                let mut entry = before.swap_remove(at);
                entry.iface.update(spec.clone(), random(), now);
                entry
            } else {
                let last = self.leased.get(&spec.name).copied();
                Entry {
                    iface: Iface::new(spec.clone(), mac, &self.hostname, last, random(), now),
                    tap: None,
                    resolver: None,
                    resolver_problem: None,
                }
            };
            self.entries.push(entry);
        }
        // An interface that is configured no more is forgotten; one that is
        // only idle asks for its address again later.
        let known: BTreeSet<&str> = boxes.interfaces.iter().map(|i| i.name.as_str()).collect();
        let count = self.leased.len();
        self.leased.retain(|name, _| known.contains(name.as_str()));
        if self.leased.len() != count {
            self.keep();
        }
        self.want = boxes;
    }

    fn frame(&mut self, name: &str, number: u64, frame: &[u8]) {
        let Some(entry) = self
            .entries
            .iter_mut()
            .find(|e| e.iface.spec().name == name)
        else {
            return;
        };
        // (Not one of a tap closed meanwhile.)
        if entry.tap.as_ref().is_some_and(|t| t.number == number) {
            let frames = entry.iface.frame(frame, Instant::now());
            send(name, &frames);
        }
    }

    /// Does what is due.
    async fn work(&mut self) {
        // (Each round can make something else due, a new address say; not
        // without end.)
        for _ in 0..8 {
            let now = Instant::now();
            for entry in &mut self.entries {
                let frames = entry.iface.step(now);
                send(&entry.iface.spec().name, &frames);
            }
            let again = self.again.is_some_and(|at| now >= at);
            if again {
                self.again = None;
            }
            let due = now >= self.look || again;
            if !due && !self.entries.iter().any(|e| e.iface.changed()) {
                break;
            }
            self.place().await;
        }
        self.show();
    }

    /// Looks at what there is and puts the interfaces in place.
    async fn place(&mut self) {
        if self.entries.is_empty() && self.clean {
            self.look = Instant::now() + LOOK_IDLE;
            return;
        }
        self.look = Instant::now() + LOOK;
        let state = match tokio::time::timeout(ROUND, self.sys.box_state()).await {
            Ok(Ok(state)) => state,
            Ok(Err(e)) => return self.failed(&e.to_string()),
            Err(_) => return self.failed(&no_answer()),
        };
        self.reserve(&state);
        let lives: Vec<Live> = self.entries.iter().map(|e| e.iface.live()).collect();
        let boxes: Vec<(&BoxSpec, &Live)> = self
            .entries
            .iter()
            .map(|e| e.iface.spec())
            .zip(&lives)
            .collect();
        let anew = self.flushed.take();
        match anew {
            Some(Heard::Taken) => log_change!(
                "Another program changed the firewall: the filter of the box interfaces is put in place again"
            ),
            Some(Heard::Lost) => debug!(
                "The firewall changed more at once than this daemon could follow: the filter of the box interfaces is written again, to be sure"
            ),
            None => {}
        }
        let common = &self.want.common;
        let round = plan::put_in_place_from(&self.sys, state, &boxes, common, anew.is_some());
        let Ok(out) = tokio::time::timeout(ROUND, round).await else {
            return self.failed(&no_answer());
        };
        let (_, doubled) = route::rules(&boxes, &self.want.common);
        self.clean = boxes.is_empty() && out.notes.is_empty() && out.failed.is_empty();
        report(&out);
        if !out.failed.is_empty() || !out.notes.is_empty() {
            self.look = self.look.min(Instant::now() + RETRY);
        }
        self.placed(lives, &out, &doubled);
        self.resolver().await;
        self.watch();
        self.keep_leases();
    }

    /// No interface has an address from DHCP that the box has elsewhere, as
    /// `state` says.
    fn reserve(&mut self, state: &plan::BoxState) {
        let mut ifaces: Vec<&mut Iface> = self.entries.iter_mut().map(|e| &mut e.iface).collect();
        let sent = iface::reserve(&mut ifaces, state, &self.want.common, Instant::now());
        for (name, frames) in sent {
            send(&name, &frames);
        }
    }

    /// A round that failed as a whole: every interface says so.
    fn failed(&mut self, why: &str) {
        self.look = Instant::now() + RETRY;
        if self.entries.is_empty() {
            debug!("Cannot look for box interfaces left over: {why}");
            self.look = Instant::now() + LOOK;
        }
        for entry in &mut self.entries {
            let (live, up) = (entry.iface.live(), entry.tap.is_some());
            entry
                .iface
                .placed(live, Some(why.into()), None, Vec::new(), up);
        }
        self.log_failures();
    }

    /// Tells the interfaces what came of a round.
    fn placed(&mut self, lives: Vec<Live>, out: &Outcome, doubled: &[(String, IpNet)]) {
        let now = Instant::now();
        let mut entries = std::mem::take(&mut self.entries);
        for (entry, live) in entries.iter_mut().zip(lives) {
            let name = entry.iface.spec().name.clone();
            let mut failed = out.failed.get(&name).cloned();
            let made = out
                .done
                .iter()
                .any(|s| matches!(s, Step::Create { name: n, .. } if *n == name));
            if made || entry.tap.as_ref().is_some_and(|t| t.tap.stale()) {
                entry.tap = None;
                entry.resolver = None;
            }
            // (Not what is found on one at the first look: a run before.)
            if !made
                && entry.tap.is_some()
                && let Some(what) = meddled(&name, &entry.iface, out)
            {
                warn!("Another program configured {name} ({what}); taken away");
                entry.iface.meddled(what, now);
            }
            if entry.tap.is_none() && failed.is_none() {
                match self.open(&name, entry.iface.mac()) {
                    Ok(tap) => entry.tap = Some(tap),
                    Err(e) => failed = Some(format!("cannot read its frames: {e}")),
                }
            }
            let duplicate = live
                .address(true)
                .filter(|net| out.state.addresses.get(&(name.clone(), *net)) == Some(&true));
            let notes = notes(&name, &live, out, doubled);
            let up = entry.tap.is_some();
            let frames = entry.iface.placed(live, failed, duplicate, notes, up);
            send(&name, &frames);
        }
        self.entries = entries;
        self.log_failures();
    }

    /// Each failure once in the log, and its end.
    fn log_failures(&mut self) {
        let now = Instant::now();
        let mut failures = BTreeMap::new();
        for entry in &self.entries {
            let status = entry.iface.status(now);
            if let Some(why) = status.reason.filter(|_| status.state == BoxHealth::Error) {
                if self.logged.get(&status.name) != Some(&why) {
                    warn!("Box interface {}: {why}", status.name);
                }
                failures.insert(status.name, why);
            } else if self.logged.contains_key(&status.name) && status.state == BoxHealth::Ok {
                info!("Box interface {} works again", status.name);
            }
        }
        self.logged = failures;
    }

    fn open(&mut self, name: &str, mac: [u8; 6]) -> std::io::Result<Reader> {
        let tap = Arc::new(BoxTap::open(name, mac)?);
        self.taps += 1;
        let number = self.taps;
        let (reads, frames, name) = (Arc::clone(&tap), self.frames.clone(), name.to_string());
        let task = tokio::spawn(async move {
            let mut buf = vec![0u8; BOX_SNAP];
            while let Ok(n) = reads.next(&mut buf).await {
                let frame = buf.get(..n).unwrap_or_default().to_vec();
                match frames.try_send((name.clone(), number, frame)) {
                    Err(mpsc::error::TrySendError::Closed(_)) => break,
                    Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => {}
                }
            }
        });
        Ok(Reader { tap, number, task })
    }

    /// Hears when another program takes the filter away, while there are
    /// interfaces.
    fn watch(&mut self) {
        if self.entries.is_empty() {
            if let Some(watch) = self.watch.take() {
                watch.abort();
            }
            return;
        }
        if self.watch.as_ref().is_some_and(|w| !w.is_finished()) {
            return;
        }
        let orders = self.orders.clone();
        self.watch = Some(tokio::spawn(async move {
            loop {
                // (The first call says only that it listens now: the look
                // after it sees whether the filter is there.)
                let first = std::sync::atomic::AtomicBool::new(true);
                let ended = nft_watch::watch(|heard| {
                    let order = if first.swap(false, std::sync::atomic::Ordering::Relaxed) {
                        Order::Touched
                    } else {
                        Order::Flushed(heard)
                    };
                    let _ = orders.send(order);
                })
                .await;
                if let Err(e) = ended {
                    debug!(
                        "{e}; a filter taken away by another program comes back within {} s",
                        LOOK.as_secs()
                    );
                }
                tokio::time::sleep(WATCH_AGAIN).await;
            }
        }));
    }

    /// Keeps the addresses DHCP gave.
    fn keep_leases(&mut self) {
        let mut new = false;
        for entry in &self.entries {
            if let Some(address) = entry.iface.leased() {
                let name = &entry.iface.spec().name;
                new |= self.leased.insert(name.clone(), address) != Some(address);
            }
        }
        if new {
            self.keep();
        }
    }

    fn keep(&self) {
        let text = serde_json::to_string_pretty(&self.leased).unwrap_or_default();
        if let Err(e) = crate::files::write_atomic(&self.state_file, &text) {
            warn!("The addresses of the box interfaces are not kept: {e:#}");
        }
    }

    /// Tells systemd-resolved the DNS servers for the domains of each
    /// interface. Nothing else: the resolver of the box stays as it is.
    async fn resolver(&mut self) {
        for entry in &mut self.entries {
            let domains = entry.iface.spec().settings.dns_domains.clone();
            let want = Some((entry.iface.dns(), domains))
                .filter(|(servers, domains)| !servers.is_empty() && !domains.is_empty());
            if entry.resolver == want {
                continue;
            }
            let name = &entry.iface.spec().name;
            match set_resolver(name, want.as_ref()).await {
                Ok(()) => {
                    entry.resolver = want;
                    entry.resolver_problem = None;
                }
                Err(why) => entry.resolver_problem = Some(why),
            }
        }
    }

    /// The status for everybody who asks.
    fn show(&self) {
        let now = Instant::now();
        let interfaces = self
            .want
            .interfaces
            .iter()
            .map(|spec| {
                let entry = self
                    .entries
                    .iter()
                    .find(|e| e.iface.spec().name == spec.name);
                let status = match entry {
                    Some(entry) => {
                        let mut status = entry.iface.status(now);
                        status.dns_applied = entry.resolver.is_some();
                        if status.dns.is_empty() && !status.dns_domains.is_empty() {
                            status.notes.push("no DNS server is known".into());
                        }
                        status.notes.extend(
                            entry
                                .resolver_problem
                                .iter()
                                .map(|why| format!("its DNS servers are not asked: {why}")),
                        );
                        status
                    }
                    None => BoxInterfaceStatus {
                        state: BoxHealth::Idle,
                        reason: Some(spec.idle.clone().unwrap_or_else(|| {
                            "its MAC address is drawn with the next change".into()
                        })),
                        ..BoxInterfaceStatus::of(spec, &Live::default())
                    },
                };
                (spec.network.clone(), status)
            })
            .collect();
        let new = Shown { interfaces };
        let after = new.addresses();
        let before = {
            let mut shown = self.shown.lock().unwrap_or_else(PoisonError::into_inner);
            std::mem::replace(&mut *shown, new).addresses()
        };
        // (The networks derive from them: a breakout of the same VLAN.)
        if before != after {
            (self.changed)();
        }
    }

    async fn stop(&mut self) {
        // (No release: the server keeps the address for the next start.)
        self.entries.clear();
        match remove_all(&self.sys).await {
            Ok(done) if done.is_empty() => {}
            Ok(done) => log_change!("Removed the box interfaces ({} steps)", done.len()),
            Err(e) => warn!("The box interfaces are not removed entirely: {e:#}"),
        }
    }
}

/// Why a round failed that took longer than [`ROUND`].
fn no_answer() -> String {
    format!("the kernel did not answer within {} s", ROUND.as_secs())
}

/// Sends `frames` out of the interface `name`.
fn send(name: &str, frames: &[Vec<u8>]) {
    for frame in frames {
        if let Err(e) = rawframe::send(name, frame) {
            debug!("{name}: a frame is not sent: {e}");
        }
    }
}

/// What other programs did to the interface `name`, which the round took
/// away: an address it was never given, a route outside its own table. All
/// of a round together: an address comes with its routes, and that is one
/// time, not "again and again".
fn meddled(name: &str, iface: &Iface, out: &Outcome) -> Option<String> {
    let what: Vec<String> = out
        .done
        .iter()
        .filter_map(|step| match step {
            Step::DelAddress(n, net) if n == name && !iface.had(*net) => {
                Some(format!("the address {net}"))
            }
            Step::DelRoute(route) if route.dev.as_deref() == Some(name) => foreign_route(route),
            _ => None,
        })
        .collect();
    (!what.is_empty()).then(|| what.join(", "))
}

/// What is to be known of the interface `name` with `live` after a round.
fn notes(name: &str, live: &Live, out: &Outcome, doubled: &[(String, IpNet)]) -> Vec<String> {
    let mut notes = Vec::new();
    for net in [false, true].into_iter().filter_map(|v6| live.address(v6)) {
        let net = net.trunc();
        if out.state.main.iter().any(|m| m.contains(&net)) {
            notes.push(format!(
                "the box has another way to {net}: its own connections there leave by that"
            ));
        }
    }
    notes.extend(doubled.iter().filter(|(n, _)| n == name).map(|(_, net)| {
        format!("another box interface reaches {net} too: the box's own connections there leave by that one")
    }));
    if !out.state.drops.is_empty() {
        let chains: Vec<&str> = out.state.drops.iter().map(String::as_str).collect();
        notes.push(format!(
            "another firewall on the box (nftables chain {}) drops what it does not accept: what is allowed here needs a rule there too",
            chains.join(", ")
        ));
    }
    notes.extend(out.notes.iter().cloned());
    notes
}

/// One line in the log for a round that changed something.
fn report(out: &Outcome) {
    if out.done.is_empty() {
        return;
    }
    let told: Vec<String> = out
        .done
        .iter()
        .filter(|s| {
            matches!(
                s,
                Step::Create { .. }
                    | Step::DelLink(_)
                    | Step::AddAddress(..)
                    | Step::DelAddress(..)
                    | Step::Filter(_)
                    | Step::Unfilter(..)
                    | Step::Up(_, false)
            )
        })
        .map(Step::what)
        .collect();
    let rest = out.done.len() - told.len();
    let mut text = told.join(", ");
    if rest > 0 {
        if !text.is_empty() {
            text.push_str(", ");
        }
        text.push_str(&format!("{rest} more steps"));
    }
    log_change!("Box interfaces: {text}");
    for step in &out.done {
        debug!("Box interfaces: {}", step.what());
    }
}

/// Gives systemd-resolved the servers and domains of the interface `name`
/// (`None`: takes them back). Only names in those domains go there.
async fn set_resolver(name: &str, want: Option<&(Vec<IpAddr>, Vec<String>)>) -> Result<(), String> {
    if !Path::new("/run/systemd/resolve").exists() {
        return match want {
            None => Ok(()),
            Some(_) => Err("systemd-resolved does not run on this box".into()),
        };
    }
    let calls: Vec<Vec<String>> = match want {
        None => vec![vec!["revert".into(), name.into()]],
        Some((servers, domains)) => {
            let call = |what: &str, rest: Vec<String>| {
                let mut out = vec![what.to_string(), name.to_string()];
                out.extend(rest);
                out
            };
            vec![
                call("dns", servers.iter().map(ToString::to_string).collect()),
                call("domain", domains.iter().map(|d| format!("~{d}")).collect()),
                call("default-route", vec!["no".into()]),
            ]
        }
    };
    for args in calls {
        let run = tokio::process::Command::new("resolvectl")
            .args(&args)
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true)
            .output();
        match tokio::time::timeout(RESOLVE, run).await {
            Ok(Ok(out)) if out.status.success() => {}
            Ok(Ok(out)) => {
                let text = String::from_utf8_lossy(&out.stderr);
                return Err(format!("resolvectl {}: {}", args[0], text.trim()));
            }
            Ok(Err(e)) => return Err(format!("resolvectl: {e}")),
            Err(_) => return Err("resolvectl does not answer".into()),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use wanderlan_core::boxif::plan::BoxState;
    use wanderlan_core::boxif::route::BoxRoute;

    fn live() -> Live {
        Live {
            v4: Some("192.0.2.57/24".parse().unwrap()),
            ..Live::default()
        }
    }

    #[test]
    fn the_notes_name_what_stands_in_the_way() {
        let mut out = Outcome {
            state: BoxState {
                main: ["198.51.100.0/24".parse().unwrap()].into(),
                ..BoxState::default()
            },
            ..Outcome::default()
        };
        assert!(notes("wlh10", &live(), &out, &[]).is_empty());
        out.state.main.insert("192.0.2.0/23".parse().unwrap());
        out.state.drops.insert("inet filter input".into());
        out.notes
            .push("cannot put the ARP table in place: no".into());
        let doubled = [
            ("wlh10".to_string(), "192.0.2.0/24".parse().unwrap()),
            ("wlh20".to_string(), "203.0.113.0/24".parse().unwrap()),
        ];
        let notes = notes("wlh10", &live(), &out, &doubled);
        assert_eq!(notes.len(), 4, "{notes:?}");
        assert!(notes[0].contains("another way to 192.0.2.0/24"));
        assert!(notes[1].contains("another box interface reaches 192.0.2.0/24"));
        assert!(notes[2].contains("inet filter input"));
    }

    #[test]
    fn only_what_others_did_is_meddling() {
        let spec = wanderlan_core::boxif::BoxSpec {
            network: None,
            tunnel: None,
            tunnel_name: None,
            vid: 10,
            name: "wlh10".into(),
            port: "wlhp10".into(),
            bridge: "br0".into(),
            table: wanderlan_core::boxif::TABLE_BASE + 10,
            mac: None,
            mac_parts: Vec::new(),
            settings: wanderlan_core::config::BoxInterface::default(),
            idle: None,
            carried: true,
        };
        let now = Instant::now();
        let mut iface = Iface::new(spec.clone(), [2, 0, 0, 0, 0, 1], "box", None, 1, now);
        iface.placed(live(), None, None, Vec::new(), true);
        let route = BoxRoute {
            table: route::MAIN,
            to: "0.0.0.0/0".parse().unwrap(),
            dev: Some("wlh10".into()),
            gateway: None,
            src: None,
        };
        let out = Outcome {
            done: vec![
                // Its own old address and route: a new lease.
                Step::DelAddress("wlh10".into(), "192.0.2.57/24".parse().unwrap()),
                Step::DelRoute(BoxRoute {
                    table: spec.table,
                    ..route.clone()
                }),
                Step::DelAddress("wlh10".into(), "203.0.113.9/24".parse().unwrap()),
                Step::DelRoute(route),
                Step::DelAddress("wlh20".into(), "203.0.113.9/24".parse().unwrap()),
            ],
            ..Outcome::default()
        };
        assert_eq!(
            meddled("wlh10", &iface, &out).as_deref(),
            Some("the address 203.0.113.9/24, a route to 0.0.0.0/0")
        );
        assert_eq!(meddled("wlh10", &iface, &Outcome::default()), None);
    }
}
