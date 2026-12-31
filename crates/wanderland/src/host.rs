//! The box: what all its networks want, applied by one reconcile.
//!
//! Every network (a [`crate::daemon`] controller) tells the host what it
//! wants; the host puts the wishes together ([`wanderlan_core::merge`])
//! and is the only one that changes the kernel (one at a time). Until every
//! network has said what it wants once, nothing is changed: a reconcile
//! with the wishes of only some networks would remove what the others built
//! before a restart. When the box changed, every network hears it
//! ([`Host::subscribe`]): a network that only waited reconciles again for
//! what it does after a change (its loop guard, its keepalives). What
//! changes on the box by itself (an interface or an address, see
//! [`crate::link_watch`]) makes every network reconcile
//! ([`Host::subscribe_links`]).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use tokio::sync::{Mutex, watch};
use wanderlan_core::desired::Desired;
use wanderlan_core::merge::{self, Merged};
use wanderlan_core::reconcile::{self, Change, PlanError, ReconcileError};
use wanderlan_core::sys::linux::LinuxSystem;
use wanderlan_core::sys::shape::ShapeState;
use wanderlan_core::sys::{LinkState, SysError};

use crate::boxif::BoxIfs;
use crate::logging::log_change;

/// How long one reconcile may take (a hanging kernel or nft call must not
/// block the daemon, and with it the API and the rollback deadlines).
const RECONCILE_TIMEOUT: Duration = Duration::from_secs(120);

/// What one network gets from a reconcile.
#[derive(Debug)]
pub struct Applied {
    /// The changes made (also those for other networks).
    pub changes: Vec<Change>,
    /// The bridges of the network's segments on the box.
    pub bridges: Vec<String>,
    /// The same by the bridge of each segment in the network's desired
    /// state (one that shares a trunk port with an earlier network is in
    /// the bridge of that one).
    pub segments: BTreeMap<String, String>,
    /// What the network lost to earlier ones.
    pub conflicts: Vec<String>,
    /// Of those, the inner addresses ([`merge::Lost::Inner`]): tunnels not
    /// built because an identity collides.
    pub collisions: Vec<String>,
    /// The network has its ports (else another network of the box has one
    /// of them, and it got nothing: its sockets stay closed).
    pub ports: bool,
    /// The ids of the local breakouts of the network that run (none where
    /// those of another network of the box do).
    pub breakouts: BTreeSet<u16>,
    /// The network whose local breakouts run on the box, where this one
    /// lost its own to it ([`merge::Lost::Breakout`]).
    pub breakouts_lost_to: Option<String>,
    /// Nothing was done: the box waits for another network.
    pub waiting: bool,
    /// The links as the reconcile saw them last, with nothing left to do
    /// (by index; `None`: nothing was reconciled).
    pub links: Option<Arc<Vec<LinkState>>>,
    /// The root qdiscs of the interfaces then (whether wanderlan's fq paces
    /// a tunnel; `None`: nothing was reconciled).
    pub shape: Option<ShapeState>,
    /// The WireGuard lanes of the network that failed (by lane, with the
    /// error): the reconcile left them out, and those after them.
    pub lanes_failed: BTreeMap<u8, String>,
    /// What of the lanes the programs carry now (of the tunnels of the
    /// network; why the box runs none).
    pub lanes: wanderlan_core::datapath::LanesApplied,
    /// The network's WireGuard device decodes compressed packets now
    /// ([`wanderlan_core::datapath::decodes`]); `None`: nothing was
    /// reconciled.
    pub decodes: Option<bool>,
    /// Whether the network's WireGuard devices put bundles together now
    /// ([`wanderlan_core::datapath::unbundles`]), and the peers (inner
    /// addresses) whose tunnel packets its programs cut and bundle
    /// ([`wanderlan_core::datapath::bundling`]); `None`: nothing was
    /// reconciled.
    pub bundles: Option<(bool, BTreeSet<std::net::Ipv4Addr>)>,
    /// Why the send limits of the network's tunnels cannot hold
    /// ([`wanderlan_core::datapath::limit_missing`]; `None`: they can, or
    /// it has none).
    pub limit_missing: Option<String>,
    /// The network's WireGuard devices count what arrives for the limits
    /// the peers learn ([`wanderlan_core::datapath::counts_rounds`]).
    pub counts_rounds: bool,
}

impl Applied {
    fn waiting() -> Self {
        Self {
            changes: Vec::new(),
            bridges: Vec::new(),
            segments: BTreeMap::new(),
            conflicts: Vec::new(),
            collisions: Vec::new(),
            ports: true,
            breakouts: BTreeSet::new(),
            breakouts_lost_to: None,
            waiting: true,
            links: None,
            shape: None,
            lanes_failed: BTreeMap::new(),
            lanes: wanderlan_core::datapath::LanesApplied::default(),
            decodes: None,
            bundles: None,
            limit_missing: None,
            counts_rounds: false,
        }
    }

    /// What network `network` has of the box `merged` (`kept`: it is in
    /// it), with nothing reconciled yet.
    pub(crate) fn placed(merged: &Merged, network: &str, kept: bool) -> Self {
        Self {
            bridges: if kept {
                merged.bridges.get(network).cloned().unwrap_or_default()
            } else {
                Vec::new()
            },
            segments: if kept {
                merged.segments.get(network).cloned().unwrap_or_default()
            } else {
                BTreeMap::new()
            },
            conflicts: merged.conflicts.get(network).cloned().unwrap_or_default(),
            collisions: merged.lost.get(network).map_or_else(Vec::new, |lost| {
                lost.iter()
                    .filter(|l| matches!(l, merge::Lost::Inner { .. }))
                    .map(merge::inner_taken)
                    .collect()
            }),
            ports: merged.has_ports(network),
            breakouts: merged.breakouts(network),
            breakouts_lost_to: merged.lost.get(network).and_then(|lost| {
                lost.iter().find_map(|l| match l {
                    merge::Lost::Breakout { owner } => Some(owner.clone()),
                    _ => None,
                })
            }),
            waiting: false,
            ..Self::waiting()
        }
    }
}

/// What the programs of the network's WireGuard devices (`own`, its part of
/// `desired`) bundle: whether they put the bundles of their peers together
/// ([`wanderlan_core::datapath::unbundles`]), and the peers whose tunnel
/// packets they cut ([`wanderlan_core::datapath::bundling`]).
fn bundles_of(
    own: Option<&Desired>,
    desired: &Desired,
    actual: &wanderlan_core::reconcile::Actual,
) -> (bool, BTreeSet<std::net::Ipv4Addr>) {
    use wanderlan_core::datapath::{Bundling, bundling, unbundles};
    let devices = own.map_or(&[][..], |own| own.wireguard.as_slice());
    let takes = !devices.is_empty() && devices.iter().all(|wg| unbundles(desired, actual, wg));
    let sends = devices
        .iter()
        .flat_map(|wg| bundling(desired, actual, wg))
        .filter(|(_, how)| *how == Bundling::Runs)
        .map(|(inner, _)| inner)
        .collect();
    (takes, sends)
}

/// What of the lanes the programs carry (`all` the merged desired state,
/// `actual` after the reconcile), for the network with the desired state
/// `own`: its tunnels' marks and pacers. Where it has no tunnel with lanes
/// nothing of them is judged (`judged` false: the lanes of the other
/// networks are theirs).
fn lanes_applied(
    own: Option<&Desired>,
    all: &Desired,
    actual: &wanderlan_core::reconcile::Actual,
) -> wanderlan_core::datapath::LanesApplied {
    let Some(own) = own else {
        return wanderlan_core::datapath::LanesApplied::default();
    };
    let tunnels: Vec<_> = own.wireguard.iter().flat_map(|w| &w.lane_tunnels).collect();
    if tunnels.is_empty() {
        return wanderlan_core::datapath::LanesApplied::default();
    }
    let mut out = wanderlan_core::datapath::lanes_applied(all, actual);
    out.marked
        .retain(|(peer, _)| tunnels.iter().any(|t| t.peer == *peer));
    out.pacer
        .retain(|name| tunnels.iter().any(|t| t.tunnel == *name));
    out
}

/// Of the lane devices that failed (by name), those of the network with
/// the desired state `own`, by lane.
fn lanes_of_network(
    own: Option<&Desired>,
    failed: &BTreeMap<String, String>,
) -> BTreeMap<u8, String> {
    let Some(tag) = own
        .and_then(|d| d.wireguard.first())
        .and_then(|w| w.name.chars().last())
    else {
        return BTreeMap::new();
    };
    failed
        .iter()
        .filter_map(|(name, e)| {
            let (t, lane) = wanderlan_core::topology::lane_of_name(name)?;
            (t == tag).then(|| (lane, e.clone()))
        })
        .collect()
}

/// The box.
pub struct Host {
    sys: LinuxSystem,
    state: Mutex<State>,
    /// The networks in their order: the earlier one wins a conflict (read
    /// without waiting for a reconcile).
    order: std::sync::RwLock<Vec<String>>,
    /// The ports each network takes (for the sockets of the others, read
    /// without waiting for a reconcile).
    ports: std::sync::Mutex<BTreeMap<String, Vec<u16>>>,
    /// The trunk ports of each network (no uplink of a breakout).
    trunks: std::sync::Mutex<BTreeMap<String, Vec<String>>>,
    /// The networks whose site breaks out or forwards ports, as configured
    /// (set up or not): they keep the rules of the breakouts in Docker's
    /// chain.
    breakouts: std::sync::Mutex<BTreeSet<String>>,
    /// A network put the rules of the breakouts into Docker's chain, and
    /// none took them out since (see [`Self::remove_docker_rules`]).
    docker_rules: AtomicBool,
    /// Counts the reconciles that changed the box.
    applied: watch::Sender<u64>,
    /// Counts the reconciles that made a change (also one that failed
    /// after its first): what was read of the box before is old.
    changed: AtomicU64,
    /// What the reconciles change on the box now and did last, for the
    /// link watch.
    own: std::sync::Mutex<OwnChanges>,
    /// Counts the changes of the box made by others (interfaces,
    /// addresses), as the link watch tells them.
    links: watch::Sender<u64>,
    /// Counts every change of an interface or address the link watch
    /// hears, wanderlan's own too ([`Self::link_generation`]).
    link_events: AtomicU64,
    /// The link watch runs.
    link_watched: AtomicBool,
    /// What is wrong with the directories of the networks (found at the
    /// start and when a network is added, see `Layout::scan_report`), for
    /// the status.
    file_problems: std::sync::RwLock<Vec<String>>,
    /// The addresses of the box in VLANs of its networks.
    pub boxes: BoxIfs,
}

/// What wanderlan changes on the box itself: what the link watch hears
/// meanwhile and right after is its own doing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OwnChanges {
    /// A reconcile is changing the box now.
    pub changing: bool,
    /// When the last reconcile that changed the box ended.
    pub ended: Option<Instant>,
}

impl OwnChanges {
    /// True while the box is being changed, and for `quiet` after.
    pub fn busy(&self, now: Instant, quiet: Duration) -> bool {
        self.changing
            || self
                .ended
                .is_some_and(|at| now.saturating_duration_since(at) < quiet)
    }
}

/// The changes of one reconcile: at its end (also one that ends half-way)
/// counted ([`Host::applied_count`]) and noted ([`Host::own_changes`]).
struct Changes<'a> {
    host: &'a Host,
    made: AtomicBool,
}

impl<'a> Changes<'a> {
    fn new(host: &'a Host) -> Self {
        Self {
            host,
            made: AtomicBool::new(false),
        }
    }

    /// A change is about to be made.
    fn change(&self) {
        if !self.made.swap(true, Ordering::Relaxed) {
            self.host.own_lock().changing = true;
        }
    }
}

impl Drop for Changes<'_> {
    fn drop(&mut self) {
        if *self.made.get_mut() {
            self.host.changed.fetch_add(1, Ordering::Relaxed);
            let mut own = self.host.own_lock();
            own.changing = false;
            own.ended = Some(Instant::now());
        }
    }
}

struct State {
    /// What each network wants, once it said so (`None`: nothing, it is
    /// not configured).
    wants: BTreeMap<String, Option<Arc<Desired>>>,
}

impl Host {
    /// The box with `networks`, in their order; `state_dir` is that of the
    /// daemon.
    pub fn new(sys: LinuxSystem, networks: Vec<String>, state_dir: &Path) -> Arc<Self> {
        Arc::new_cyclic(|host: &Weak<Self>| Self {
            boxes: {
                let host = host.clone();
                BoxIfs::new(sys.clone(), state_dir, move || {
                    if let Some(host) = host.upgrade() {
                        host.links_changed();
                    }
                })
            },
            sys,
            state: Mutex::new(State {
                wants: BTreeMap::new(),
            }),
            order: std::sync::RwLock::new(networks),
            ports: std::sync::Mutex::new(BTreeMap::new()),
            trunks: std::sync::Mutex::new(BTreeMap::new()),
            breakouts: std::sync::Mutex::new(BTreeSet::new()),
            docker_rules: AtomicBool::new(false),
            applied: watch::Sender::new(0),
            changed: AtomicU64::new(0),
            own: std::sync::Mutex::new(OwnChanges::default()),
            links: watch::Sender::new(0),
            link_events: AtomicU64::new(0),
            link_watched: AtomicBool::new(false),
            file_problems: std::sync::RwLock::new(Vec::new()),
        })
    }

    /// What is wrong with the directories of the networks, for the status.
    pub fn set_file_problems(&self, problems: Vec<String>) {
        if let Ok(mut p) = self.file_problems.write() {
            *p = problems;
        }
    }

    /// [`Host::set_file_problems`] after another scan of the files (the
    /// start logs them all): what is wrong now and was not before goes to
    /// the log.
    pub fn renew_file_problems(&self, problems: Vec<String>) {
        let before = self.file_problems();
        for problem in problems.iter().filter(|p| !before.contains(p)) {
            tracing::warn!("{problem}");
        }
        self.set_file_problems(problems);
    }

    /// See [`Host::set_file_problems`].
    pub fn file_problems(&self) -> Vec<String> {
        self.file_problems
            .read()
            .map(|p| p.clone())
            .unwrap_or_default()
    }

    /// Tells when the box was changed (by any network).
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.applied.subscribe()
    }

    /// How many reconciles made a change so far (by any network): what was
    /// read of the box at another count is old.
    pub fn applied_count(&self) -> u64 {
        self.changed.load(Ordering::Relaxed)
    }

    /// What the reconciles change on the box now and did last.
    pub fn own_changes(&self) -> OwnChanges {
        *self.own_lock()
    }

    fn own_lock(&self) -> std::sync::MutexGuard<'_, OwnChanges> {
        self.own
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The interfaces or addresses of the box changed (not by wanderlan):
    /// every network reconciles.
    pub fn links_changed(&self) {
        self.links.send_modify(|n| *n += 1);
    }

    /// Tells when the interfaces or addresses of the box changed.
    pub fn subscribe_links(&self) -> watch::Receiver<u64> {
        self.links.subscribe()
    }

    /// The link watch heard of a change of an interface or an address
    /// (wanderlan's own too), or that it lost some.
    pub fn link_event(&self) {
        self.link_events.fetch_add(1, Ordering::AcqRel);
    }

    /// The link watch runs from now on (`on`), or no longer.
    pub fn link_watch(&self, on: bool) {
        self.link_watched.store(on, Ordering::Release);
        self.link_event();
    }

    /// While the link watch runs: a count that changes with every change of
    /// an interface of the box (`RTM_NEWLINK`, `RTM_DELLINK`: its state, its
    /// master, its name, its alias, its features) and of an address. Links
    /// read while it stayed the same are as they are now, but for their
    /// counters (and the moment the watch takes to hear a change). `None`
    /// without the watch.
    pub fn link_generation(&self) -> Option<u64> {
        self.link_watched
            .load(Ordering::Acquire)
            .then(|| self.link_events.load(Ordering::Acquire))
    }

    fn order(&self) -> Vec<String> {
        self.order
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Adds network `network` (last). Until it said what it wants, nothing
    /// is changed.
    pub async fn add_network(&self, network: &str) {
        let _state = self.state.lock().await;
        let mut order = self
            .order
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !order.iter().any(|n| n == network) {
            order.push(network.to_string());
        }
    }

    /// Forgets network `network` (after its reset: nothing of it is left).
    pub async fn remove_network(&self, network: &str) {
        let mut state = self.state.lock().await;
        self.order
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|n| n != network);
        state.wants.remove(network);
        self.ports_lock().remove(network);
        self.note_breakout(network, false);
    }

    fn ports_lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Vec<u16>>> {
        self.ports
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The trunk ports of every network of the box.
    pub fn trunk_ports(&self) -> BTreeSet<String> {
        self.trunks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .flatten()
            .cloned()
            .collect()
    }

    /// The ports the other networks of the box take.
    pub fn ports_of_others(&self, network: &str) -> BTreeSet<u16> {
        self.port_owners(network).into_keys().collect()
    }

    /// The ports network `network` takes, as its last reconcile wanted
    /// them (those of its lane devices with them).
    pub fn own_ports(&self, network: &str) -> BTreeSet<u16> {
        self.ports_lock()
            .get(network)
            .map(|p| p.iter().copied().collect())
            .unwrap_or_default()
    }

    /// The ports the other networks of the box take, each with the network
    /// that takes it.
    pub fn port_owners(&self, network: &str) -> BTreeMap<u16, String> {
        self.ports_lock()
            .iter()
            .filter(|(n, _)| *n != network)
            .flat_map(|(n, p)| p.iter().map(move |port| (*port, n.clone())))
            .collect()
    }

    /// Network `network` breaks out or forwards ports (`breaks`), or no
    /// longer.
    pub fn note_breakout(&self, network: &str, breaks: bool) {
        let mut breakouts = self
            .breakouts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if breaks {
            breakouts.insert(network.to_string());
        } else {
            breakouts.remove(network);
        }
    }

    /// True if a network of the box breaks out or forwards ports.
    fn breaks_out(&self) -> bool {
        !self
            .breakouts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_empty()
    }

    /// True if no network of the box but `network` breaks out or forwards
    /// ports (as configured): its breakouts will run, nobody has them now.
    pub fn no_other_breaks_out(&self, network: &str) -> bool {
        self.breakouts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .all(|n| n == network)
    }

    /// A network put the rules of the breakouts into Docker's chain (or
    /// tried to: also half of them stay): they go with the last network of
    /// the box that breaks out or forwards ports. Noted after they went
    /// in: a removal that had the turn of the rules before cannot take the
    /// note away.
    pub fn note_docker_rules(&self) {
        self.docker_rules.store(true, Ordering::Relaxed);
    }

    /// Takes the rules of the breakouts out of Docker's chain where a
    /// network put them there and no network of the box breaks out or
    /// forwards ports any more (as configured: also one never set up). Each
    /// network notes that it does ([`Self::note_breakout`]) before it puts
    /// them in; asked in the turn of the rules, so a network that just
    /// began to keep them is not undone.
    pub async fn remove_docker_rules(&self) {
        if !self.docker_rules.load(Ordering::Relaxed) {
            return;
        }
        wanderlan_core::sys::breakout::remove_docker_accept_unless(|| {
            self.breaks_out() || !self.docker_rules.swap(false, Ordering::Relaxed)
        })
        .await;
    }

    /// The box as the networks in `wants` want it (`replace`: network,
    /// what it would want instead).
    fn merged(
        &self,
        wants: &BTreeMap<String, Option<Arc<Desired>>>,
        replace: Option<(&str, &Desired)>,
    ) -> Option<Merged> {
        let order = self.order();
        let parts: Vec<(&str, &Desired)> = order
            .iter()
            .filter_map(|n| match replace {
                Some((r, desired)) if r == n => Some((n.as_str(), desired)),
                _ => Some((n.as_str(), wants.get(n)?.as_deref()?)),
            })
            .collect();
        merge::merge(&parts)
    }

    /// What `desired` of network `network` would take from any network of
    /// the box that it does not lose now (a change is checked before it is
    /// applied), in sentences.
    pub async fn check(&self, network: &str, desired: &Desired) -> Vec<String> {
        let state = self.state.lock().await;
        let before = self.merged(&state.wants, None);
        let Some(after) = self.merged(&state.wants, Some((network, desired))) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for (name, lost) in &after.lost {
            let had: BTreeSet<_> = before
                .as_ref()
                .and_then(|b| b.lost.get(name))
                .map(|l| l.iter().map(merge::Lost::what).collect())
                .unwrap_or_default();
            let new: Vec<merge::Lost> = lost
                .iter()
                .filter(|l| !had.contains(&l.what()))
                .cloned()
                .collect();
            for line in merge::describe(&new) {
                if name == network {
                    out.push(line);
                } else {
                    out.push(format!("network \"{name}\" would lose {line}"));
                }
            }
        }
        out
    }

    /// Network `network` wants `desired` (`None`: nothing). Applies what
    /// the box should look like once every network said what it wants;
    /// `on_change` is called before each change.
    pub async fn reconcile(
        &self,
        network: &str,
        desired: Option<Arc<Desired>>,
        on_change: impl Fn(&Change) + Send + Sync,
    ) -> Result<Applied, ReconcileError> {
        let mut state = self.state.lock().await;
        state.wants.insert(network.to_string(), desired.clone());
        self.note_ports(network, desired.as_deref());
        if self.order().iter().any(|n| !state.wants.contains_key(n)) {
            return Ok(Applied::waiting());
        }
        let changes = Changes::new(self);
        self.apply(&state.wants, network, desired.as_deref(), |c: &Change| {
            changes.change();
            on_change(c);
        })
        .await
    }

    fn note_ports(&self, network: &str, desired: Option<&Desired>) {
        {
            let mut trunks = self
                .trunks
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match desired {
                Some(d) => {
                    trunks.insert(
                        network.to_string(),
                        d.trunks.iter().map(|t| t.name.clone()).collect(),
                    );
                }
                None => {
                    trunks.remove(network);
                }
            }
        }
        let mut ports = self.ports_lock();
        match desired {
            Some(d) => {
                // With the ports of its lane devices: no other network
                // takes them (their merge does not count them: a lane
                // yields to the ports of the other networks instead).
                let lanes = d
                    .wireguard
                    .iter()
                    .flat_map(|w| w.lanes.iter().map(|l| l.listen_port));
                ports.insert(network.to_string(), merge::ports(d).chain(lanes).collect());
            }
            None => {
                ports.remove(network);
            }
        }
        drop(ports);
        // Without a configuration it breaks out no more.
        if desired.is_none() {
            self.note_breakout(network, false);
        }
    }

    /// Reconciles the box to `wants`. A plan that cannot be reached because
    /// of a later network (its trunk port is in a bridge of someone else,
    /// say) is tried again without the later networks, one after the
    /// other; if the first one alone cannot be reached, the others are
    /// tried without it: one network does not stop the others. `network`
    /// gets the error only if it is one that was left out.
    async fn apply(
        &self,
        wants: &BTreeMap<String, Option<Arc<Desired>>>,
        network: &str,
        own: Option<&Desired>,
        on_change: impl Fn(&Change) + Send + Sync,
    ) -> Result<Applied, ReconcileError> {
        let order = self.order();
        let all = wants.clone();
        let mut wants = wants.clone();
        let mut left_out: Vec<String> = Vec::new();
        let mut first_out = false;
        // Why `network` was left out (the rest is applied all the same).
        let mut own_error: Option<PlanError> = None;
        loop {
            // No network is configured: nothing is changed (as by a daemon
            // without configuration).
            let Some(merged) = self.merged(&wants, None) else {
                self.boxes
                    .want(wanderlan_core::boxif::Boxes::default(), false);
                if let Some(e) = own_error {
                    return Err(ReconcileError::Plan(e));
                }
                return Ok(Applied {
                    waiting: false,
                    ..Applied::waiting()
                });
            };
            // Local users are kept from the ports and peers of the box before
            // its sockets and tunnels come.
            let guarded = crate::guard::wanted(&merged);
            crate::guard::reserve(&guarded.binds);
            crate::guard::set(guarded);
            let result = tokio::time::timeout(
                RECONCILE_TIMEOUT,
                reconcile::reconcile_seen(&self.sys, &merged.desired, &on_change),
            )
            .await
            .map_err(|_| {
                ReconcileError::Sys(SysError::new(
                    "apply the configuration",
                    format!("no answer within {} s", RECONCILE_TIMEOUT.as_secs()),
                ))
            })
            .and_then(|r| r);
            let later = order
                .iter()
                .rev()
                .find(|n| wants.get(*n).is_some_and(Option::is_some) && Some(*n) != order.first())
                .cloned();
            match result {
                Ok((changes, actual)) => {
                    // (The lane relay: which tunnels have
                    // its blocks in place; nothing without it.)
                    if actual.relay.is_some() {
                        wanderlan_core::relay::set_attached(
                            wanderlan_core::datapath::relay_attached(&merged.desired, &actual),
                        );
                    }
                    // (The legs' packets without the MPTCP option: for whom
                    // everything is in place; nothing without it.)
                    if !actual.headers.is_empty() {
                        use wanderlan_core::{datapath, sys::headers};
                        headers::set_refused(datapath::headers_refused(&merged.desired, &actual));
                        headers::set_in_place(datapath::headers_in_place(&merged.desired, &actual));
                    }
                    crate::guard::settled();
                    // Their bridges are there now.
                    self.boxes
                        .want(merged.desired.boxes.clone(), !changes.is_empty());
                    self.applied.send_modify(|g| *g += 1);
                    if let Some(e) = own_error {
                        return Err(ReconcileError::Plan(e));
                    }
                    let left = left_out.iter().any(|n| n == network);
                    return Ok(Applied {
                        changes,
                        lanes_failed: lanes_of_network(own, &actual.lanes_failed),
                        lanes: lanes_applied(own, &merged.desired, &actual),
                        bundles: Some(bundles_of(own, &merged.desired, &actual)),
                        decodes: Some(own.is_some_and(|own| {
                            wanderlan_core::datapath::decodes(
                                &merged.desired,
                                &actual,
                                own.wireguard.iter().map(|w| w.name.as_str()),
                            )
                        })),
                        counts_rounds: own.iter().flat_map(|own| &own.wireguard).any(|w| {
                            wanderlan_core::datapath::counts_rounds(&merged.desired, &actual, w)
                        }),
                        limit_missing: own
                            .iter()
                            .flat_map(|own| &own.wireguard)
                            .find(|w| !w.limit.is_empty())
                            .and_then(|w| {
                                wanderlan_core::datapath::limit_missing(&merged.desired, &actual, w)
                            }),
                        links: Some(Arc::new(by_index(actual.links))),
                        shape: Some(actual.shape),
                        ..Applied::placed(&merged, network, own.is_some() && !left)
                    });
                }
                // Only a plan that cannot be reached is tried without a
                // network (a failed system call may pass next time).
                Err(ReconcileError::Plan(e)) if later.is_some() => {
                    let later = later.unwrap_or_default();
                    tracing::warn!("Network \"{later}\" is left out on this box for now: {e}");
                    if later == network {
                        // The others are applied without it, then its error.
                        own_error = Some(e);
                    }
                    wants.insert(later.clone(), None);
                    left_out.push(later);
                }
                // The first network alone cannot be reached: the others
                // (back again) without it.
                Err(ReconcileError::Plan(e)) if !first_out && !left_out.is_empty() => {
                    let first = order.first().cloned().unwrap_or_default();
                    tracing::warn!("Network \"{first}\" is left out on this box for now: {e}");
                    first_out = true;
                    wants = all.clone();
                    wants.insert(first.clone(), None);
                    left_out = vec![first.clone()];
                    own_error = (first == network).then_some(e);
                }
                Err(ReconcileError::Plan(e)) => {
                    return Err(ReconcileError::Plan(own_error.unwrap_or(e)));
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// The networks of the box, in their order.
    pub fn networks(&self) -> Vec<String> {
        self.order()
    }

    /// Removes everything wanderlan made on the box (at the end of the
    /// daemon), at most `limit` long.
    pub async fn teardown(
        &self,
        limit: Duration,
        pause: Option<u32>,
    ) -> anyhow::Result<Vec<Change>> {
        let start = Instant::now();
        // The box interfaces first, while their bridges are there; none
        // comes up again.
        if tokio::time::timeout(limit, self.boxes.stop())
            .await
            .is_err()
        {
            tracing::warn!("The box interfaces did not go in time");
        }
        let mut state = self.state.lock().await;
        state.wants.clear();
        tokio::time::timeout(
            limit.saturating_sub(start.elapsed()),
            reconcile::teardown_for(&self.sys, pause, |c| log_change!("{c}")),
        )
        .await
        .map_err(|_| anyhow::anyhow!("did not finish within {} s", limit.as_secs()))?
        .map_err(|e| anyhow::anyhow!("cleanup failed: {e}"))
    }

    /// True if another network than `network` is configured.
    pub async fn others_configured(&self, network: &str) -> bool {
        let state = self.state.lock().await;
        state.wants.iter().any(|(n, d)| n != network && d.is_some())
    }

    /// Removes everything of network `network` (a reset, or a first
    /// configuration taken back): with other networks configured, only
    /// what is its own (also before every network has said what it wants:
    /// what a network not heard yet had is built again when it does); as
    /// the only one, everything. Decided and done in one go.
    pub async fn reset(
        &self,
        network: &str,
        on_change: impl Fn(&Change) + Send + Sync,
    ) -> Result<Vec<Change>, ReconcileError> {
        let mut state = self.state.lock().await;
        state.wants.insert(network.to_string(), None);
        self.note_ports(network, None);
        let others = state.wants.iter().any(|(n, d)| n != network && d.is_some());
        let changes = Changes::new(self);
        let on_change = |c: &Change| {
            changes.change();
            on_change(c);
        };
        if others {
            let result = self
                .apply(&state.wants, network, None, on_change)
                .await
                .map(|applied| applied.changes);
            drop((changes, state));
            // Its rules in Docker's chain, unless another network keeps
            // them (the teardown below takes them out by itself).
            self.remove_docker_rules().await;
            result
        } else {
            self.boxes
                .want(wanderlan_core::boxif::Boxes::default(), true);
            // (As a reconcile: a hanging call must not block the others.)
            let result =
                tokio::time::timeout(RECONCILE_TIMEOUT, reconcile::teardown(&self.sys, on_change))
                    .await
                    .map_err(|_| {
                        ReconcileError::Sys(SysError::new(
                            "remove what wanderlan made",
                            format!("no answer within {} s", RECONCILE_TIMEOUT.as_secs()),
                        ))
                    })
                    .and_then(|r| r);
            if result.is_ok() {
                crate::guard::unpin();
                self.applied.send_modify(|g| *g += 1);
            }
            result
        }
    }
}

/// The links of a reconcile by index, as the kernel lists them.
fn by_index(links: BTreeMap<String, LinkState>) -> Vec<LinkState> {
    let mut links: Vec<LinkState> = links.into_values().collect();
    links.sort_by_key(|l| l.index);
    links
}
