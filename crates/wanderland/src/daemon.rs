//! The controller: owns the configuration and the runtime state and keeps the
//! system in the desired state.
//!
//! All state changes happen here, sequentially: API requests, probe results,
//! loop guard reports, fetched configurations and timers arrive as [`Input`]s
//! or timer ticks in one select loop.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::future::Future as _;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tracing::{debug, info, warn};
use wanderlan_core::api::{
    self, ApiError, Applied, BreakoutFamily, BreakoutStatus, ChangeSource, ConfigInput,
    ConfigTexts, Confirmed, Done, Interface, Invitation, JoinParams, Joined, Level, MacEntry,
    PeerStatus, PendingChange, PortState, PortTraffic, Request, ResetReport, SiteState,
    SiteSummary, Status, UplinkStatus, Validation, VlanPortTraffic, VlanTraffic,
};
use wanderlan_core::config::{
    self, Config, ConfigFile, Diagnostic, Loaded, Network, render_local, render_network,
    render_network_wire, unified_diff,
};
use wanderlan_core::desired::{self, Runtime};
use wanderlan_core::identity::{Identity, Keyring, PeerIdentity, SiteId};
use wanderlan_core::join::{self, JoinReply, JoinRequest};
use wanderlan_core::loopguard::format_mac;
use wanderlan_core::merge3::{self, Ancestry};
use wanderlan_core::mtu::wire::Announce;
use wanderlan_core::mtu::wire2;
use wanderlan_core::policy;
use wanderlan_core::reconcile::{self, Change};
use wanderlan_core::sync::{self, Version};
use wanderlan_core::sys::breakout::{BreakoutOps as _, Egress};
use wanderlan_core::sys::hook;
use wanderlan_core::sys::linux::LinuxSystem;
use wanderlan_core::sys::nft::PortDir;
use wanderlan_core::sys::nft_ip::LearnOps as _;
use wanderlan_core::sys::observe::ObserveOps as _;
use wanderlan_core::sys::shape::ShapeOps as _;
use wanderlan_core::sys::tc::{Direction, TcAction, TcOps as _};
use wanderlan_core::sys::{LinkKind, NetOps as _};
use wanderlan_core::topology::{self, ForwardingKey, TunnelKind};
use wanderlan_core::view;

use crate::Args;
use crate::api_server;
use crate::api_server::{Control, Registry, Route};
use crate::events::EventLog;
use crate::fdb_guard::{self, LoopReport, PortMap};
use crate::files::{Layout, Paths};
use crate::history::{self, History, SharedHistory};
use crate::host::Host;
use crate::invites::{Invite, Invites};
use crate::keepalive;
use crate::probe::{self, Me, PeerKeys, ProbeConfig, ProbeEvent, ProbeTable};
use crate::shared_switch;
use crate::stats::{self, Rates, VlanRates};
use crate::sync_net::{self, Offer};

/// Delays of the extra flushes after a topology change. Sites apply a new
/// configuration a few seconds apart; until all have switched, a bridge can
/// learn addresses behind ports that are wrong in the new topology.
const FOLLOW_UP_FLUSHES: [Duration; 2] = [Duration::from_secs(10), Duration::from_secs(30)];
/// How long a removed peer may still fetch the configuration from us.
const GRACE: Duration = Duration::from_secs(300);
/// Former control ports that answer on at most (after several changes).
const MAX_FORMER: usize = 4;
/// Wait time after a failed fetch before trying the same peer again.
const FETCH_BACKOFF: Duration = Duration::from_secs(30);
/// The longest pause before a configuration that could not be applied
/// here is tried again (the pause doubles from [`FETCH_BACKOFF`]).
const FETCH_BACKOFF_MAX: Duration = Duration::from_secs(600);

/// A configuration of a peer that could not be applied here.
#[derive(Debug, Clone)]
struct SyncFailed {
    /// Its revision.
    revision: u64,
    /// Why not (the last time).
    why: String,
    /// Tries in a row.
    failures: u32,
}
/// How long a rejected configuration is not fetched again.
const REJECT_TTL: Duration = Duration::from_secs(600);
/// How long a client waits after a push that failed (no answer).
const PUSH_RETRY: Duration = Duration::from_secs(5);
/// How long a client waits for its uplink to take over a change before it
/// asks whether the uplink refused it.
const RESYNC_AFTER: Duration = Duration::from_secs(15);
/// How old the FDB snapshot used for the status may be.
const FDB_CACHE_TTL: Duration = Duration::from_secs(5);
/// How old the links, the routes of the tunnels and the rest the status
/// reads of the kernel may be (every client of the API asks every second).
const KERNEL_TTL: Duration = Duration::from_secs(1);
/// First line of a client's view when its last change was refused; the
/// reason follows. A TOML comment, so older daemons simply ignore it.
const REFUSED_MARKER: &str = "# wanderlan: not taken over: ";

/// What a fetched configuration is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FetchMode {
    /// From a server or the uplink: it replaces the own network.
    Replace,
    /// From a client: its changes are merged into the own network.
    Merge,
    /// From the uplink after a change of this site was not taken over:
    /// replaces the own network only if the uplink refused the change.
    Resync,
}

/// Line after [`REFUSED_MARKER`]: the fingerprint of the network that was
/// refused (a client that changed it again since sends the new one).
const REFUSED_FP_MARKER: &str = "# wanderlan: refused ";
/// Line of a network text with the fingerprints the network was made from
/// ([`Ancestry`]); a server that gets a newer one learns whether it holds
/// its own changes. A comment like [`REFUSED_MARKER`].
const BASE_MARKER: &str = "# wanderlan: base ";
/// How long a client with a key may announce another network than its view
/// without sending it before its server counts its revision on (it does not
/// know it is a client here: made one while it was away).
const NUDGE_AFTER: Duration = Duration::from_secs(30);

/// The reason in the first line of a view whose change was refused.
fn refusal(text: &str) -> Option<&str> {
    text.lines().next()?.strip_prefix(REFUSED_MARKER)
}

/// The value of a header line of a network text (the `# wanderlan: `
/// comments at the top).
fn header<'a>(text: &'a str, marker: &str) -> Option<&'a str> {
    text.lines()
        .take_while(|l| l.starts_with("# wanderlan: "))
        .find_map(|l| l.strip_prefix(marker))
}

/// What a network text says it was made from.
fn ancestry_of(text: &str) -> Ancestry {
    header(text, BASE_MARKER)
        .map(Ancestry::parse)
        .unwrap_or_default()
}

/// A network text with the line of its ancestry.
fn with_base(text: String, ancestry: &Ancestry) -> String {
    if ancestry.is_empty() {
        text
    } else {
        format!("{BASE_MARKER}{}\n{text}", ancestry.render())
    }
}

/// Where a network taken over from a peer comes from.
#[derive(Debug, Clone)]
struct Lineage {
    /// The fingerprint of what came.
    source: String,
    /// What it was made from.
    ancestry: Ancestry,
    /// It holds a change of this site (put together here with the peer's).
    own: bool,
}

/// Why the last change of a client was refused here, and when.
#[derive(Debug, Clone)]
struct Refusal {
    reason: String,
    /// The fingerprint of the refused network, if known.
    fingerprint: Option<String>,
    /// On the clock of the probe table (compared with its announces).
    at: std::time::Instant,
}

/// Fingerprints of configurations that were rejected and are not fetched
/// again for [`REJECT_TTL`]; after that they get another chance. Those that
/// did not fit this site (`retry`) get it with the next change made here.
#[derive(Debug, Default)]
struct Rejected(BTreeMap<String, (Instant, bool)>);

impl Rejected {
    fn insert(&mut self, fingerprint: String, now: Instant, retry: bool) {
        self.0.retain(|_, (until, _)| *until > now);
        self.0.insert(fingerprint, (now + REJECT_TTL, retry));
    }

    /// The fingerprints still rejected at `now`.
    fn active(&self, now: Instant) -> BTreeSet<String> {
        self.0
            .iter()
            .filter(|(_, (until, _))| *until > now)
            .map(|(fp, _)| fp.clone())
            .collect()
    }

    /// A change made here may make those fit that did not.
    fn retry(&mut self) {
        self.0.retain(|_, (_, retry)| !*retry);
    }

    fn clear(&mut self) {
        self.0.clear();
    }
}
/// Shortest accepted confirmation timeout.
const MIN_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a client that admits a new site waits for its server to take it
/// (the joining site waits 30 s for the answer).
const JOIN_UPLINK_TIMEOUT: Duration = Duration::from_secs(20);
/// Name of the netlink connection among the background tasks.
const NETLINK_TASK: &str = "netlink connection";

/// What became of a network taken over from a peer.
#[derive(Debug)]
enum TakeOver {
    /// Applied (or there was nothing to do).
    Applied,
    /// Not taken over; the client learns why.
    Refused(String),
    /// Could not be applied now; tried again later.
    Failed(String),
}

/// Inputs of the controller.
#[derive(Debug)]
pub enum Input {
    /// An API request with the channel for the answer.
    Api {
        /// The request.
        request: Request,
        /// Where to send the result.
        reply: oneshot::Sender<Result<serde_json::Value, ApiError>>,
    },
    /// A result of the probe service.
    Probe(ProbeEvent),
    /// A configuration fetched from a peer.
    Fetched {
        /// The peer.
        peer: SiteId,
        /// What to do with it.
        mode: FetchMode,
        /// The network text or an error.
        result: Result<String, String>,
    },
    /// The loop guard detected a loop.
    Loop(LoopReport),
    /// A site asks to join with an invitation of this site.
    JoinRequest {
        /// Source address of the connection: the new site's address.
        from: Ipv4Addr,
        /// The request.
        request: JoinRequest,
        /// Where to send the answer.
        reply: oneshot::Sender<JoinReply>,
    },
    /// A client pushed its network (it is never fetched from: it may be
    /// behind NAT).
    SyncPush {
        /// The client.
        peer: SiteId,
        /// Its network.
        text: String,
        /// Where the decision goes.
        reply: oneshot::Sender<sync_net::PushAnswer>,
    },
    /// The path MTU to a peer measured now (a calibration that waited asks
    /// again: right after a tunnel comes up it is not measured yet).
    PmtuOf {
        /// The peer.
        peer: SiteId,
        /// Where it goes.
        reply: oneshot::Sender<Option<u16>>,
    },
    /// The uplink answered a push of this site's network.
    Pushed {
        /// The uplink.
        peer: SiteId,
        /// The answer, or why there is none.
        result: Result<sync_net::PushAnswer, String>,
    },
    /// The switch check found a trunk in one switch network with a peer
    /// for one of its mapped VLANs, or no longer.
    SharedSwitch {
        /// The trunk.
        trunk: String,
        /// The VLAN of the network.
        vid: u16,
        /// The VLAN on the trunk (`None`: untagged).
        local: Option<u16>,
        /// In one switch network with a peer.
        shared: bool,
    },
    /// The gateway (UPnP, NAT-PMP) of a breakout: its mappings and state.
    Upnp {
        /// The router end of the breakout.
        router: String,
        /// Its number.
        id: u16,
        /// The ports its devices opened.
        mappings: Vec<wanderlan_core::upnp::PortMapping>,
        /// For the status.
        status: api::UpnpStatus,
        /// What went by itself (devices gone), for the log.
        notes: Vec<String>,
    },
    /// The DHCP watch of a shared trunk found a client whose requests go
    /// unanswered, or that recovered.
    Dhcp {
        /// The trunk.
        trunk: String,
        /// The VLAN of the network.
        vid: u16,
        /// The VLAN on the trunk (`None`: untagged).
        local: Option<u16>,
        /// The client (MAC address).
        client: String,
        /// What happened.
        event: shared_switch::DhcpEvent,
    },
    /// A calibration (optimization) of the tunnel to a peer, started by
    /// this box, began measuring (after its delay and its turn).
    TuningStarted {
        /// The peer.
        peer: SiteId,
    },
    /// A calibration started by this box ended.
    Calibrated {
        /// The peer.
        peer: SiteId,
        /// Started by itself (not asked for).
        automatic: bool,
        /// What came out, or why not.
        result: Result<Box<crate::speedtest::Calibration>, String>,
    },
    /// A peer calibrates the tunnel to this box: it set RPS here for a
    /// measurement, or kept the result here (or could not).
    TunedBy {
        /// The peer.
        peer: SiteId,
        /// What happened.
        event: crate::speedtest::TunedBy,
    },
    /// A measurement through the tunnel to a peer begins: its shaper goes
    /// meanwhile (see `shaping`); `ready` hears when it is gone.
    Unshape {
        /// The peer.
        peer: SiteId,
        /// Told when the shaper is gone (true), or that it is still there
        /// (false: the measurement would see its rate).
        ready: oneshot::Sender<bool>,
    },
    /// That measurement ended (the shaper comes back a little later).
    Reshape {
        /// The peer.
        peer: SiteId,
    },
    /// A speed test or calibration (of this box, or of the peer) measured
    /// what the tunnel to a peer carries towards it (bit/s).
    MeasuredUp {
        /// The peer.
        peer: SiteId,
        /// What it carries.
        bps: u64,
    },
    /// SIGHUP: the files were changed by hand.
    Reload,
    /// The inviting site answered our join request.
    JoinAnswer {
        /// What the user asked for.
        params: JoinParams,
        /// The answer, or why there is none.
        result: Result<JoinReply, String>,
        /// Where to send the API result.
        reply: oneshot::Sender<Result<serde_json::Value, ApiError>>,
    },
}

/// Exists while connection tracking is loaded (in this network namespace).
const CONNTRACK_MAX: &str = "/proc/sys/net/netfilter/nf_conntrack_max";
/// How often the learned client endpoints are read while one is missing.
const LEARN_WAITING: Duration = Duration::from_secs(2);
/// How often once all are known (a NAT that rebinds is noticed with the
/// next keepalive, then within this time).
const LEARN_KNOWN: Duration = Duration::from_secs(10);
/// A site that answered probes within this time (three probe rounds)
/// counts as running: a join does not take over its entry.
const ALIVE_WINDOW: Duration = Duration::from_secs(15);
/// How long a joining site asks again while the site it takes over still
/// answered a moment ago (it was just reset): longer than [`ALIVE_WINDOW`].
const JOIN_TAKEOVER_RETRY: Duration = Duration::from_secs(30);
/// How long a joining site retries while the inviting site is busy.
const JOIN_BUSY_RETRY: Duration = Duration::from_secs(60);
/// Wrong invitation codes allowed per address within [`JOIN_FAILURE_WINDOW`].
const JOIN_MAX_FAILURES: usize = 5;
/// Window for counting wrong invitation codes.
const JOIN_FAILURE_WINDOW: Duration = Duration::from_secs(60);
/// How long a joining box has to answer with its proof.
const JOIN_PROOF_TIMEOUT: Duration = Duration::from_secs(60);

/// A change waiting for confirmation.
#[derive(Debug)]
struct Pending {
    previous: Option<Config>,
    deadline: Instant,
    /// When it was applied (monotonic: compared with the probe replies).
    applied_at: std::time::Instant,
    source: ChangeSource,
    /// The peer it came from (a sync), or the site that joins.
    peer: Option<SiteId>,
    from_files: bool,
    fingerprint: String,
    /// Where a change taken over from a peer comes from (none: made here).
    lineage: Option<Lineage>,
    /// For changes of a client merged here: the fingerprint the client
    /// announced, rejected too on a rollback (else fetched again at once).
    announced: Option<String>,
    /// The peers this change removed (in grace): their grace starts again
    /// when it is confirmed.
    graced: Vec<SiteId>,
}

/// Learned MAC addresses per bridge port index.
type MacCounts = Arc<BTreeMap<u32, usize>>;
/// Where the answer to an API request goes.
type ApiReply = oneshot::Sender<Result<serde_json::Value, ApiError>>;
/// The links of the box, by index.
type Links = Arc<Vec<wanderlan_core::sys::LinkState>>;
/// The interface the tunnel packets leave by (`None`: no route), by where
/// they go and from, and when that was asked.
type Routes = BTreeMap<(Ipv4Addr, Option<Ipv4Addr>), (Instant, Option<u32>)>;

/// Derived from the configuration and the runtime state; computed again
/// only when one of them changed (the status is asked for every second).
#[derive(Clone)]
struct Derived {
    config_id: u64,
    runtime: Runtime,
    desired: Option<Arc<desired::Desired>>,
    /// Fingerprint of the configuration in effect.
    fingerprint: String,
    /// Version of the confirmed configuration.
    confirmed: Option<Version>,
}

/// What the status reads of the kernel besides the links, shared by the
/// requests of [`KERNEL_TTL`] and read again after a reconcile that changed
/// something.
struct KernelView {
    at: Instant,
    /// [`Host::applied_count`] before it was read.
    applied: u64,
    /// The programs of wanderlan in place, by interface index and
    /// direction, on TCX (true) or a filter.
    programs: Vec<(u32, Direction, bool, wanderlan_core::sys::tc::HookState)>,
    /// What they counted.
    counts: BTreeMap<(u32, hook::Count), u64>,
    /// The shapers of the tunnels (read where asked for).
    shapes: Option<wanderlan_core::sys::shape::ShapeState>,
    /// The IPv6 routers the programs learned (read where asked for).
    routers6: Option<Vec<wanderlan_core::sys::breakout::Router6>>,
}

impl KernelView {
    /// The program of ours on interface `index` in `direction`, as
    /// `hook_state` tells it: on TCX before one on a filter (it runs
    /// first).
    fn hook(
        &self,
        index: u32,
        direction: Direction,
    ) -> Option<&wanderlan_core::sys::tc::HookState> {
        let mut there = self
            .programs
            .iter()
            .filter(|(i, d, ..)| (*i, *d) == (index, direction));
        there
            .clone()
            .find(|(_, _, tcx, _)| *tcx)
            .or_else(|| there.next())
            .map(|(.., state)| state)
    }
}

/// What the peers get of the confirmed network, made once per network and
/// what it was made from: [`Controller::publish`] runs often, and the view
/// of a client costs much with many sites. A refusal goes before a view
/// afterwards (it is none of the network's).
#[derive(Default)]
struct ViewCache {
    /// The network, what it was made from, and its version (the rest is of
    /// them). The network itself: its fingerprint leaves out the revision.
    key: Option<(Network, Ancestry, Version)>,
    /// What the views were made from.
    base: Ancestry,
    /// The network as the servers and the uplink get it.
    own: String,
    /// The version and the text of the view of each client, once asked for.
    views: BTreeMap<SiteId, (Version, String)>,
}

impl ViewCache {
    /// The version of `network`, made from `ancestry`; the views start over
    /// where either is another than theirs.
    fn keep(&mut self, network: &Network, ancestry: &Ancestry) -> Version {
        if let Some((n, a, version)) = &self.key
            && n == network
            && a == ancestry
        {
            return version.clone();
        }
        let version = Version::of(network);
        *self = Self {
            base: ancestry.child(&version.fingerprint),
            own: with_base(render_network_wire(network), ancestry),
            key: Some((network.clone(), ancestry.clone(), version.clone())),
            views: BTreeMap::new(),
        };
        version
    }

    /// The version and the text of the view of client `site` of `network`
    /// (that of [`ViewCache::keep`]). Made from the whole network: a site
    /// that took it for a server's sees whether it holds its changes.
    fn view(&mut self, network: &Network, site: SiteId) -> &(Version, String) {
        let base = &self.base;
        self.views.entry(site).or_insert_with(|| {
            let v = view::view_for(network, site);
            (Version::of(&v), with_base(render_network_wire(&v), base))
        })
    }
}

/// A mapped VLAN that also arrives as it is at its trunk (see
/// [`shared_switch`]).
#[derive(Debug, Clone)]
struct SharedState {
    /// The VLAN on the trunk (`None`: untagged).
    local: Option<u16>,
    /// Since when (ms since the Unix epoch).
    since_ms: u64,
    /// Clients whose DHCP replies get lost even as broadcasts.
    lost: BTreeSet<String>,
}

impl SharedState {
    fn status(&self, (trunk, vid): &(String, u16), broadcast: bool) -> api::SharedSwitch {
        api::SharedSwitch {
            trunk: trunk.clone(),
            vid: *vid,
            local: self.local,
            since_ms: self.since_ms,
            broadcast,
            lost: self.lost.iter().cloned().collect(),
        }
    }
}

/// State of one network of the daemon.
struct Controller {
    sys: LinuxSystem,
    /// The box: applies what the networks want.
    host: Arc<Host>,
    /// The name of the network (see [`crate::files`]).
    network: String,
    /// Its tag in interface names ([`topology::DEFAULT_TAG`] for the
    /// default network).
    tag: char,
    /// The name of this box's site in the network (for the list of
    /// networks).
    site_name: Arc<RwLock<Option<String>>>,
    /// The bridges of this network's segments, as applied last.
    bridges: Vec<String>,
    /// What this network lost to another one on the box.
    conflicts: Vec<String>,
    /// The box did nothing at the last reconcile (another network had not
    /// said what it wants yet): reconciled again when the box changes.
    waiting: bool,
    /// This network has its ports on the box (else its sockets stay closed:
    /// another network has one of them).
    has_ports: bool,
    paths: Paths,
    /// What ran direct before this start, until the first configuration
    /// takes it ([`Self::seed_direct`]).
    direct_before: Option<crate::direct::Direct>,
    /// What `direct.json` holds now.
    direct_kept: crate::direct::Direct,
    events: Arc<EventLog>,
    /// The confirmed configuration (on disk, announced to peers).
    confirmed: Option<Config>,
    /// The configuration in effect (differs from `confirmed` while pending).
    config: Option<Config>,
    pending: Option<Pending>,
    runtime: Runtime,
    applied_key: Option<ForwardingKey>,
    last_error: Option<String>,
    flushes: BTreeSet<Instant>,
    probe_config: watch::Sender<ProbeConfig>,
    probes: ProbeTable,
    offer: watch::Sender<Offer>,
    ports: watch::Sender<PortMap>,
    rates: Rates,
    vlan_rates: VlanRates,
    /// The traffic of the last hour, for the graphs.
    history: SharedHistory,
    /// When the daemon started (ms since the Unix epoch).
    started_ms: u64,
    /// Base chains of other firewalls that drop forwarded packets (only
    /// read while this site has a breakout).
    forward_drops: Vec<String>,
    inputs: mpsc::Sender<Input>,
    /// Fingerprints not to fetch again, until when.
    rejected: Rejected,
    /// Clients whose last change was refused here, with the reason.
    refused: BTreeMap<SiteId, Refusal>,
    /// The last push of each client that was refused here: the hash and the
    /// length of its text, why, and when. The same text again within
    /// [`REJECT_TTL`] gets the same answer without being read again.
    refused_push: BTreeMap<SiteId, (u64, usize, String, Instant)>,
    /// Since when the uplink has not taken over a change of this site.
    diverged_since: Option<Instant>,
    /// Why the last change of this site was not taken over by its uplink.
    sync_problem: Option<String>,
    /// The version each client of this site should have (its view).
    expected: BTreeMap<SiteId, Version>,
    /// The name this site had before it was renamed last. Its uplink may
    /// give it back (a newer network of the uplink that does not have the
    /// rename yet wins, like for every change of this site).
    renamed_from: Option<String>,
    /// The FDB as read last, for the status.
    /// The MAC addresses per port as counted last, for the status.
    fdb_cache: std::sync::Mutex<Option<(Instant, MacCounts)>>,
    /// Counts the changes of the configuration in effect (cache key).
    config_id: u64,
    /// What the status needs from the configuration, until it changes.
    derived: std::sync::Mutex<Option<Derived>>,
    /// The links as read last, or as the last reconcile saw them.
    links_cache: std::sync::Mutex<Option<(Instant, Links)>>,
    /// The interfaces the tunnel packets leave by, as asked last.
    routes_cache: std::sync::Mutex<Routes>,
    /// What the status read of the kernel last.
    kernel_cache: std::sync::Mutex<Option<Arc<KernelView>>>,
    /// What the peers get of the confirmed network.
    view_cache: ViewCache,
    /// How often the network is reconciled.
    reconcile_interval: Duration,
    fetching: bool,
    fetch_backoff: BTreeMap<SiteId, Instant>,
    /// The configurations of peers that could not be applied here (until one
    /// can, or they have another).
    sync_failed: BTreeMap<SiteId, SyncFailed>,
    grace: BTreeMap<SiteId, (Ipv4Addr, Instant)>,
    /// The keys of the peers in `grace`: with them they still fetch the new
    /// network (authenticated), e.g. a server that became a client of
    /// another site learns so from its old peers.
    grace_keys: BTreeMap<SiteId, PeerKeys>,
    /// The peers the last configuration change put in grace (taken by the
    /// pending change it makes).
    grace_added: Vec<SiteId>,
    /// Changes of clients of this site (by client, their fingerprint) that
    /// this client passed on and its uplink has not taken over yet: if the
    /// uplink refuses, so does this site, and the client learns why.
    relayed: BTreeMap<SiteId, String>,
    /// A change made on this site itself (not passed on from a client) is
    /// in what the uplink has not taken over yet: a refusal may be about it.
    own_change_up: bool,
    /// Since when the uplink has a newer network while this site sends it
    /// its change first (else the newer network replaces it).
    push_first_since: Option<Instant>,
    /// What the uplink announced when it took over the push of this site,
    /// and when: until it confirms the change it still announces that one,
    /// which would undo the change here (for a while).
    push_taken: Option<(String, Instant)>,
    /// A SIGHUP came while a change waited for confirmation: the files are
    /// read once it is confirmed or rolled back.
    reload_wanted: bool,
    /// The networks confirmed here last: the bases of a three-way merge.
    known: merge3::Known,
    /// What the confirmed network was made from.
    ancestry: Ancestry,
    /// The fingerprint of the confirmed network if it holds a change made
    /// here (or put together here) that others may not have.
    own_change: Option<String>,
    /// Where the next change applied comes from (set by a takeover).
    next_lineage: Option<Lineage>,
    /// Clients with a key that announce another network than their view and
    /// send nothing: that network, since when, and whether this site counted
    /// its revision on for them.
    silent_clients: BTreeMap<SiteId, (String, Instant, bool)>,
    generation: u64,
    invites: Invites,
    join_failures: BTreeMap<Ipv4Addr, VecDeque<Instant>>,
    /// The nonces sent to boxes that join with an identity already in the
    /// network (they prove it holds the key), with when.
    join_nonces: BTreeMap<(Ipv4Addr, SiteId), (Vec<u8>, Instant)>,
    joining: bool,
    /// The last error of a step retried every second, logged once.
    last_repeated: Option<String>,
    /// The trunk ports that carry the box itself, as warned last (see
    /// `trunk_check`): warned once per text.
    last_trunk_warning: Option<String>,
    /// The identity of this box, once it has one (created when first
    /// needed: configured, joining, or the first change applied).
    identity: Option<Arc<Identity>>,
    /// The keys derived from this box's identity and those of its peers.
    keyring: Option<Keyring>,
    /// The keys towards the direct peers whose identity is known.
    peer_keys: BTreeMap<SiteId, PeerKeys>,
    /// Where the control traffic of the clients comes from (confirmed by a
    /// challenge): the address their tunnel packets must come from too.
    control_endpoints: BTreeMap<SiteId, SocketAddrV4>,
    /// When to read the learned tunnel endpoints of the clients next.
    learn_next: Instant,
    /// When the last keepalive came from the endpoint each client uses
    /// (as last read).
    endpoint_seen: BTreeMap<SiteId, Instant>,
    /// A push to the uplink is running.
    pushing: bool,
    /// After a failed push: not before then again.
    push_retry_at: Instant,
    /// The fingerprint of the network last pushed to the uplink.
    pushed: Option<String>,
    /// The uplink refused that push: the fingerprint and why (its view may
    /// not say so, e.g. after a restart there).
    push_refused: Option<(String, String)>,
    /// The tunnels this site sends keepalives through.
    keepalive: watch::Sender<keepalive::Keepalives>,
    /// What the switch check looks at.
    switch_check: watch::Sender<shared_switch::Targets>,
    /// The breakouts the UPnP gateway answers.
    upnp: watch::Sender<crate::upnp::Targets>,
    /// The state of their gateways, by router end.
    upnp_status: BTreeMap<String, api::UpnpStatus>,
    /// Ports to close by hand, to the gateways.
    upnp_closes: mpsc::Sender<crate::upnp::Close>,
    /// What the gateways had before the start (`upnp.json`), until their
    /// breakout is in place again.
    upnp_saved: crate::upnp::SavedAll,
    /// What `upnp.json` holds, as written last.
    upnp_written: Option<String>,
    /// The interfaces the tunnel packets leave and come in by.
    underlay_nics: BTreeSet<String>,
    /// The interface the tunnel to each peer runs by.
    underlay_by_peer: BTreeMap<SiteId, String>,
    /// The peers whose tunnel was up at the last reconcile: one that comes
    /// up is calibrated with.
    tunnels_up: BTreeSet<SiteId>,
    /// The peers with a tunnel in the configuration at the last reconcile.
    tunnel_peers: BTreeSet<SiteId>,
    /// `rps_transport` and `rps_tunnel` at the last reconcile: going to
    /// `auto` calibrates the tunnels that are up, not only new ones.
    last_rps_transport: Option<(config::RpsMode, config::RpsMode)>,
    /// One calibration at a time on this box (each loads its tunnel fully);
    /// the others wait for their turn.
    calibration_turn: Arc<tokio::sync::Semaphore>,
    /// Calibrations by itself that have not begun yet, by peer: set, one
    /// stops (one by hand measures the same tunnel).
    calibrations_waiting: BTreeMap<SiteId, Arc<std::sync::atomic::AtomicBool>>,
    /// When the receive work of an interface was calibrated (or tried) last.
    calibration_tried: BTreeMap<(String, SiteId), Instant>,
    /// The optimization of the tunnel to each peer (for the status), and
    /// when the peer last said something about one it runs.
    tuning: BTreeMap<SiteId, (api::TuningStatus, Instant)>,
    /// Who waits for an optimization started by hand: for its end, or
    /// (detached) only until it measures.
    tuning_waiters: BTreeMap<SiteId, (bool, ApiReply)>,
    /// What the calibrations of the peers kept here of the transport.
    kept_here: KeptHere,
    /// The shapers lifted while their tunnel is measured.
    lifts: crate::shaping::Lifts,
    /// The trunks in one switch network with a peer, by mapped VLAN (see
    /// [`shared_switch`]).
    shared: BTreeMap<(String, u16), SharedState>,
    /// Former addresses of the probes and the sync (another control port
    /// before) and since when: they answer until every peer uses the new.
    former_binds: Vec<(SocketAddrV4, Instant)>,
    /// The address the probes and the sync were given last.
    last_bind: Option<SocketAddrV4>,
}

/// A network of the daemon: its controller and how to reach it.
struct NetworkHandle {
    name: String,
    inputs: mpsc::Sender<Input>,
    route: Route,
    task: JoinHandle<anyhow::Error>,
}

/// What every network shares: the box.
#[derive(Clone)]
struct Shared {
    sys: LinuxSystem,
    host: Arc<Host>,
    rates: Rates,
    vlan_rates: VlanRates,
    history: SharedHistory,
    reconcile_interval: u64,
}

/// Runs the daemon until SIGTERM or SIGINT.
pub async fn run(args: Args) -> Result<()> {
    info!("wanderland {} starting", wanderlan_core::version_line());
    // RPS an earlier run could not put back itself (a crash, a kill).
    crate::tuning::restore_recorded();
    let sys = LinuxSystem::connect().context("cannot open a netlink connection")?;
    let mut sigterm = signal(SignalKind::terminate()).context("cannot handle SIGTERM")?;
    let mut sigint = signal(SignalKind::interrupt()).context("cannot handle SIGINT")?;
    let mut sighup = signal(SignalKind::hangup()).context("cannot handle SIGHUP")?;

    let rates: Rates = Arc::new(RwLock::new(BTreeMap::new()));
    let vlan_rates: VlanRates = Arc::new(RwLock::new(stats::VlanTraffic::default()));
    let history: SharedHistory = Arc::new(RwLock::new(History::default()));
    let mut tasks = vec![(
        "statistics",
        stats::spawn(
            sys.clone(),
            rates.clone(),
            vlan_rates.clone(),
            history.clone(),
        ),
    )];
    // Without the netlink connection nothing works any more: its end ends
    // the daemon, and systemd starts it again.
    if let Some(connection) = sys.net.take_connection() {
        tasks.push((NETLINK_TASK, connection));
    }
    let layout = Layout {
        config_dir: args.config_dir.clone(),
        state_dir: args.state_dir.clone(),
    };
    let (found, problems) = layout.scan_report();
    for problem in problems {
        warn!("{problem}");
    }
    let names: Vec<String> = found.iter().map(|(n, _)| n.clone()).collect();
    let host = Host::new(sys.clone(), names);
    let shared = Shared {
        sys,
        host: host.clone(),
        rates,
        vlan_rates,
        history,
        reconcile_interval: args.reconcile_interval.max(1),
    };
    let mut networks: Vec<NetworkHandle> = Vec::new();
    for (name, tag) in found {
        let paths = layout.paths(&name);
        if name != api::DEFAULT_NETWORK {
            info!(
                "Network \"{name}\" (tag {tag}) in {}",
                paths.config_dir.display()
            );
        }
        networks.push(Controller::spawn(name, tag, paths, &shared));
    }
    let (control_tx, mut control) = mpsc::channel::<Control>(8);
    let registry = Registry::new(
        networks.iter().map(|n| n.route.clone()).collect(),
        control_tx,
    );
    tasks.push((
        "API",
        api_server::spawn(args.socket.clone(), registry.clone()).context("cannot start the API")?,
    ));

    let failure = loop {
        tokio::select! {
            _ = sighup.recv() => {
                info!("SIGHUP: reloading the configuration files");
                for network in &networks {
                    let _ = network.inputs.send(Input::Reload).await;
                }
            }
            (name, why) = first_finished(&mut tasks) => {
                break Some(format!("the {name} service stopped ({why})"));
            }
            (name, why) = first_stopped(&mut networks) => {
                break Some(format!("network \"{name}\" stopped ({why})"));
            }
            Some(request) = control.recv() => match request {
                Control::Add { name, reply } => {
                    let result = add_network(&layout, &shared, &registry, &mut networks, &name).await;
                    let _ = reply.send(result);
                }
                Control::Remove { name, reply } => {
                    let result = remove_network(&layout, &shared, &registry, &mut networks, &name).await;
                    let _ = reply.send(result);
                }
            },
            _ = sigterm.recv() => break None,
            _ = sigint.recv() => break None,
        }
    };

    // The UPnP gateways close their ports at the router in front (and keep
    // them in upnp.json for the next start) while the networks still run.
    crate::upnp::stop_all(Duration::from_secs(5)).await;
    // The netlink connection stays until everything is removed.
    for network in &networks {
        network.task.abort();
    }
    let mut connection = None;
    for (name, task) in tasks {
        if name == NETLINK_TASK {
            connection = Some(task);
        } else {
            task.abort();
        }
    }
    if let Some(why) = failure {
        // Clean up as far as possible (systemd's ExecStopPost does the
        // rest), then exit: systemd starts the daemon again, which builds
        // everything anew.
        if let Err(e) = host.teardown(STOP_TEARDOWN).await {
            warn!("{e:#}");
        }
        crate::tuning::restore_all();
        if let Some(task) = connection {
            task.abort();
        }
        anyhow::bail!("internal error: {why}; exiting so that systemd restarts wanderland");
    }
    info!("Stopping; removing everything wanderlan created");
    let removed = host.teardown(STOP_TEARDOWN).await;
    // (What is left of TCX: nothing, but the names of the programs; the
    // directory of the pins goes with the cleanup after the service.)
    if let Err(e) = wanderlan_core::sys::tcx::clear(&wanderlan_core::sys::tcx::dir(), true) {
        warn!("{e}");
    }
    crate::tuning::restore_all();
    let removed = removed?;
    if let Some(task) = connection {
        task.abort();
    }
    let _ = std::fs::remove_file(&args.socket);
    info!("Stopped ({} changes undone)", removed.len());
    Ok(())
}

impl Controller {
    /// Starts the controller of network `name` and its services.
    fn spawn(name: String, tag: char, paths: Paths, shared: &Shared) -> NetworkHandle {
        let events = EventLog::new();
        let site_name: Arc<RwLock<Option<String>>> = Arc::new(RwLock::new(None));
        let (inputs_tx, inputs) = mpsc::channel::<Input>(256);
        let (probe_tx, probe_rx) = watch::channel(ProbeConfig::default());
        let (probe_event_tx, probe_events) = mpsc::channel(64);
        let probes: ProbeTable = Arc::new(RwLock::new(BTreeMap::new()));
        let (offer_tx, offer_rx) = watch::channel(Offer::default());
        let (ports_tx, ports_rx) = watch::channel(PortMap::default());
        let (keepalive_tx, keepalive_rx) = watch::channel(keepalive::Keepalives::default());
        let (switch_tx, switch_rx) = watch::channel(shared_switch::Targets::default());
        let (upnp_tx, upnp_rx) = watch::channel(crate::upnp::Targets::default());
        let (upnp_closes, upnp_closes_rx) = mpsc::channel(8);
        let services = Services(vec![
            (
                "probes",
                probe::spawn(
                    probe_rx,
                    probes.clone(),
                    probe_event_tx,
                    shared.history.clone(),
                ),
            ),
            ("sync", sync_net::spawn(offer_rx, inputs_tx.clone())),
            ("keepalive", keepalive::spawn(keepalive_rx)),
            (
                "loop guard",
                fdb_guard::spawn(&shared.sys, ports_rx, inputs_tx.clone()),
            ),
            (
                "switch check",
                shared_switch::spawn(switch_rx, inputs_tx.clone()),
            ),
            (
                "UPnP",
                crate::upnp::spawn(upnp_rx, inputs_tx.clone(), upnp_closes_rx),
            ),
        ]);
        let invites = Invites::load(paths.invites());
        let upnp_saved = crate::upnp::load(&paths.upnp());
        // What was measured before the restart: `shape = "auto"` has its
        // rate at once.
        let runtime = Runtime {
            measured_up: crate::shaping::load(&paths.measured()),
            ..Runtime::default()
        };
        let ctl = Controller {
            sys: shared.sys.clone(),
            host: shared.host.clone(),
            network: name.clone(),
            tag,
            site_name: site_name.clone(),
            bridges: Vec::new(),
            conflicts: Vec::new(),
            waiting: false,
            has_ports: true,
            direct_before: Some(crate::direct::load(&paths.direct())),
            direct_kept: crate::direct::Direct::default(),
            paths,
            events: events.clone(),
            confirmed: None,
            config: None,
            pending: None,
            runtime,
            applied_key: None,
            last_error: None,
            flushes: BTreeSet::new(),
            probe_config: probe_tx,
            probes,
            offer: offer_tx,
            ports: ports_tx,
            rates: shared.rates.clone(),
            vlan_rates: shared.vlan_rates.clone(),
            history: shared.history.clone(),
            started_ms: history::now_ms(),
            forward_drops: Vec::new(),
            inputs: inputs_tx.clone(),
            rejected: Rejected::default(),
            refused: BTreeMap::new(),
            refused_push: BTreeMap::new(),
            diverged_since: None,
            sync_problem: None,
            expected: BTreeMap::new(),
            renamed_from: None,
            fdb_cache: std::sync::Mutex::new(None),
            config_id: 0,
            derived: std::sync::Mutex::new(None),
            links_cache: std::sync::Mutex::new(None),
            routes_cache: std::sync::Mutex::new(BTreeMap::new()),
            kernel_cache: std::sync::Mutex::new(None),
            view_cache: ViewCache::default(),
            reconcile_interval: Duration::from_secs(shared.reconcile_interval),
            fetching: false,
            fetch_backoff: BTreeMap::new(),
            sync_failed: BTreeMap::new(),
            grace: BTreeMap::new(),
            grace_keys: BTreeMap::new(),
            grace_added: Vec::new(),
            relayed: BTreeMap::new(),
            own_change_up: false,
            push_first_since: None,
            push_taken: None,
            reload_wanted: false,
            known: merge3::Known::default(),
            ancestry: Ancestry::default(),
            own_change: None,
            next_lineage: None,
            silent_clients: BTreeMap::new(),
            generation: 0,
            invites,
            join_failures: BTreeMap::new(),
            join_nonces: BTreeMap::new(),
            joining: false,
            last_repeated: None,
            last_trunk_warning: None,
            identity: None,
            keyring: None,
            peer_keys: BTreeMap::new(),
            control_endpoints: BTreeMap::new(),
            learn_next: Instant::now(),
            endpoint_seen: BTreeMap::new(),
            pushing: false,
            push_retry_at: Instant::now(),
            pushed: None,
            push_refused: None,
            keepalive: keepalive_tx,
            switch_check: switch_tx,
            upnp: upnp_tx,
            upnp_status: BTreeMap::new(),
            upnp_closes,
            upnp_saved,
            upnp_written: None,
            underlay_nics: BTreeSet::new(),
            underlay_by_peer: BTreeMap::new(),
            tunnels_up: BTreeSet::new(),
            tunnel_peers: BTreeSet::new(),
            last_rps_transport: None,
            calibration_turn: Arc::new(tokio::sync::Semaphore::new(1)),
            calibrations_waiting: BTreeMap::new(),
            calibration_tried: BTreeMap::new(),
            tuning: BTreeMap::new(),
            tuning_waiters: BTreeMap::new(),
            kept_here: KeptHere::default(),
            lifts: crate::shaping::Lifts::default(),
            shared: BTreeMap::new(),
            former_binds: Vec::new(),
            last_bind: None,
        };
        let interval = shared.reconcile_interval;
        let task = tokio::spawn(ctl.run(inputs, probe_events, services, interval));
        NetworkHandle {
            route: Route {
                name: name.clone(),
                tag,
                inputs: inputs_tx.clone(),
                events,
                site: site_name,
            },
            name,
            inputs: inputs_tx,
            task,
        }
    }

    /// The controller's loop; ends only when one of its services stopped
    /// (they never should), with why. Its services end with it, also when
    /// it is aborted (its network removed).
    async fn run(
        mut self,
        mut inputs: mpsc::Receiver<Input>,
        mut probe_events: mpsc::Receiver<ProbeEvent>,
        mut services: Services,
        reconcile_interval: u64,
    ) -> anyhow::Error {
        self.startup();
        self.seed_measurements().await;
        self.seed_identities().await;
        if let Some(warning) = bridge_netfilter_warning() {
            warn!("{warning}");
            self.events.warn(warning);
        }
        for warning in check_kernel() {
            warn!("{warning}");
            self.events.warn(warning);
        }
        let mut ticker = tokio::time::interval(Duration::from_secs(reconcile_interval));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut second = tokio::time::interval(Duration::from_secs(1));
        second.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut applied = self.host.subscribe();
        loop {
            let next_flush = self.flushes.first().copied();
            let deadline = self.pending.as_ref().map(|p| p.deadline);
            tokio::select! {
                _ = ticker.tick() => self.reconcile().await,
                // Another network changed the box: one that only waited
                // does now what follows a reconcile (port map, keepalives).
                Ok(()) = applied.changed() => {
                    if self.waiting {
                        self.reconcile().await;
                    }
                }
                _ = second.tick() => self.every_second().await,
                Some(input) = inputs.recv() => self.handle(input).await,
                Some(event) = probe_events.recv() => self.handle(Input::Probe(event)).await,
                () = sleep_until_opt(deadline) => {
                    if let Err(e) = self.rollback("the change was not confirmed in time").await {
                        self.events.error(e.message);
                    }
                }
                () = sleep_until_opt(next_flush) => {
                    if let Some(at) = next_flush {
                        self.flushes.remove(&at);
                    }
                    self.flush_bridges().await;
                }
                // (The others end with `services`.)
                (name, why) = first_finished(&mut services.0) => {
                    return anyhow::anyhow!("its {name} service stopped ({why})");
                }
            }
        }
    }
}

/// Adds network `name` to the box and starts its controller.
async fn add_network(
    layout: &Layout,
    shared: &Shared,
    registry: &Registry,
    networks: &mut Vec<NetworkHandle>,
    name: &str,
) -> Result<api::NetworkInfo, ApiError> {
    let tag = layout
        .add(name)
        .map_err(|e| ApiError::new(format!("{e:#}")))?;
    shared.host.add_network(name).await;
    let handle = Controller::spawn(name.to_string(), tag, layout.paths(name), shared);
    registry.add(handle.route.clone());
    networks.push(handle);
    info!("Network \"{name}\" (tag {tag}) added");
    Ok(api::NetworkInfo {
        name: name.to_string(),
        tag,
        site: None,
    })
}

/// Resets network `name`, stops its controller and removes its files.
async fn remove_network(
    layout: &Layout,
    shared: &Shared,
    registry: &Registry,
    networks: &mut Vec<NetworkHandle>,
    name: &str,
) -> Result<ResetReport, ApiError> {
    if name == api::DEFAULT_NETWORK {
        return Err(ApiError::new(
            "the default network cannot be removed; `wanderlan reset` empties it",
        ));
    }
    let Some(at) = networks.iter().position(|n| n.name == name) else {
        return Err(ApiError::new(format!("this box has no network \"{name}\"")));
    };
    let (reply, answer) = oneshot::channel();
    let asked = networks[at].inputs.send(Input::Api {
        request: Request::Reset,
        reply,
    });
    if asked.await.is_err() {
        return Err(ApiError::new(format!("network \"{name}\" does not answer")));
    }
    let value = answer
        .await
        .map_err(|_| ApiError::new(format!("network \"{name}\" does not answer")))??;
    let mut report: ResetReport = serde_json::from_value(value).map_err(api_err)?;
    let handle = networks.remove(at);
    // Its services end with it (see `Services`).
    handle.task.abort();
    registry.remove(name);
    shared.host.remove_network(name).await;
    if let Err(e) = layout.remove(name) {
        report.problems.push(format!("{e:#}"));
    }
    info!("Network \"{name}\" removed");
    Ok(report)
}

/// Waits until the controller of a network ends (it never should), with
/// its name and why. Must not be polled again after it returned.
async fn first_stopped(networks: &mut [NetworkHandle]) -> (String, String) {
    std::future::poll_fn(|cx| {
        for network in networks.iter_mut() {
            if let std::task::Poll::Ready(result) = std::pin::Pin::new(&mut network.task).poll(cx) {
                let why = match result {
                    Ok(e) => format!("{e:#}"),
                    Err(e) => e.to_string(),
                };
                return std::task::Poll::Ready((network.name.clone(), why));
            }
        }
        std::task::Poll::Pending
    })
    .await
}

/// Why a tunnel runs as it does, for the status.
fn tunnel_reason(
    t: &topology::Tunnel<'_>,
    runtime: &desired::Runtime,
    test: Option<probe::DirectTest>,
    port: u16,
) -> String {
    let peer = &t.peer.name;
    let id = t.peer.id;
    let test = test.unwrap_or_default();
    let next = test.next.map(|at| {
        let secs = at
            .saturating_duration_since(std::time::Instant::now())
            .as_secs();
        if secs >= 120 {
            format!("; next test in {} min", secs / 60)
        } else {
            format!("; next test in {secs} s")
        }
    });
    match t.kind {
        TunnelKind::Server => "direct: the servers reach each other".to_string(),
        TunnelKind::Client => match runtime.direct.get(&id) {
            Some(ip) => format!("direct: reached at {ip}:{port}"),
            None if test.tested => format!(
                "nat: not reachable from here at UDP {port} (behind NAT or a firewall); it opens the flows"
            ),
            None => "nat: not tested yet (a client tests once it is connected)".to_string(),
        },
        TunnelKind::Uplink => {
            if runtime.uplink_direct {
                format!("direct: \"{peer}\" reaches this site at UDP {port}")
            } else if test.reached {
                format!("nat: reached at UDP {port}, waiting for \"{peer}\" to run direct")
            } else if test.tested {
                format!(
                    "nat: \"{peer}\" cannot reach this site at UDP {port} (NAT or a firewall){}",
                    next.unwrap_or_default()
                )
            } else {
                "nat: not tested yet".to_string()
            }
        }
    }
}

/// The interfaces of the host for the API; `carries` maps an index to the
/// peers whose tunnel leaves through it.
fn interface_list(
    links: &[wanderlan_core::sys::LinkState],
    carries: &BTreeMap<u32, Vec<String>>,
) -> Vec<Interface> {
    let name_of = |i: u32| links.iter().find(|l| l.index == i).map(|l| l.name.clone());
    links
        .iter()
        .map(|l| Interface {
            name: l.name.clone(),
            kind: match &l.kind {
                LinkKind::Bridge(_) => "bridge".into(),
                LinkKind::Vxlan(_) => "vxlan".into(),
                LinkKind::Other(k) => k.clone(),
            },
            up: l.admin_up,
            master: l.master.and_then(name_of),
            mtu: l.mtu,
            managed: desired::is_owner_alias(l.alias.as_deref()),
            carries: carries.get(&l.index).cloned().unwrap_or_default(),
        })
        .collect()
}

/// How long the teardown at a stop may take (below systemd's 30 s).
const STOP_TEARDOWN: Duration = Duration::from_secs(25);
/// How long `wanderland --cleanup` may take.
const CLEANUP_TIMEOUT: Duration = Duration::from_secs(60);

/// Removes everything a daemon of this host created (also RPS it set). Run
/// by systemd after every end of the service (also a crash or a kill),
/// before every start (in case that could not run) and when the package is
/// removed, so nothing stays behind. Does nothing if nothing is there.
pub async fn cleanup(args: &Args) -> Result<()> {
    let sys = LinuxSystem::connect().context("Cleanup failed: cannot open a netlink connection")?;
    let result = match tokio::time::timeout(
        CLEANUP_TIMEOUT,
        reconcile::teardown(&sys, |c| info!("Cleanup: {c}")),
    )
    .await
    {
        Ok(Ok(removed)) => {
            if removed.is_empty() {
                debug!("Cleanup: nothing of wanderlan left");
            } else {
                info!("Cleanup: {} changes undone", removed.len());
            }
            Ok(())
        }
        Ok(Err(e)) => Err(anyhow::anyhow!("Cleanup failed: {e}")),
        Err(_) => Err(anyhow::anyhow!(
            "Cleanup failed: did not finish within {} s",
            CLEANUP_TIMEOUT.as_secs()
        )),
    };
    // The pins of TCX links left (those of interfaces that are gone went
    // with the teardown), the names of their programs and the directory of
    // the pins (/sys/fs/bpf/wanderlan, made by the unit before the start).
    if let Err(e) = wanderlan_core::sys::tcx::clear(&wanderlan_core::sys::tcx::dir(), true) {
        warn!("Cleanup: {e}");
    }
    // RPS as it was before (the daemon puts it back itself when it can).
    crate::tuning::restore_recorded();
    // The socket also after a failure.
    let _ = std::fs::remove_file(&args.socket);
    result
}

/// How long after a tunnel came up its receive work is calibrated (both
/// ends of the tunnel up).
const CALIBRATE_DELAY: Duration = Duration::from_secs(10);
/// An interface is calibrated (or tried) at most this often by itself.
const CALIBRATE_AGAIN: Duration = Duration::from_secs(600);
/// Tries of a calibration by itself.
const CALIBRATE_ATTEMPTS: u32 = 3;
/// How often a calibration asks again while a box is busy with another one
/// (not a try): by itself, and asked for by hand.
const CALIBRATE_WAITS: (u32, u32) = (20, 2);
/// The pause between two tries.
const CALIBRATE_RETRY: Duration = Duration::from_secs(30);
/// A peer that optimizes the tunnel to this box and says nothing for so
/// long has stopped.
const TUNING_SILENT: Duration = Duration::from_secs(90);
/// A calibration takes about this long at most: the result of the tunnel
/// interface comes within it after the transport's of the same one.
const CALIBRATION_SPAN: Duration = Duration::from_secs(120);

/// What the calibrations of the peers kept here of the transport, and
/// when: the tunnel interface's result of the same calibration comes right
/// after it, and the status shows both.
#[derive(Debug, Default)]
struct KeptHere(BTreeMap<SiteId, (String, Instant)>);

impl KeptHere {
    /// The transport's result of a calibration by `peer`, in words.
    fn transport(&mut self, peer: SiteId, text: String, now: Instant) -> String {
        self.0.insert(peer, (text.clone(), now));
        text
    }

    /// The tunnel interface's: with the transport's of the same calibration
    /// (younger than [`CALIBRATION_SPAN`], once), else alone (the transport
    /// here is fixed by the setting: none of it comes).
    fn tunnel(&mut self, peer: SiteId, text: String, now: Instant) -> String {
        match self.0.remove(&peer) {
            Some((transport, at)) if now.duration_since(at) < CALIBRATION_SPAN => {
                format!("{transport}; {text}")
            }
            _ => text,
        }
    }
}

/// What a calibration found for one box, in words.
fn tuning_side(s: &crate::speedtest::Side) -> String {
    let nic = s.nic.as_deref().unwrap_or("?");
    let measured = crate::speedtest::summary(s.off_bps, s.on_bps);
    match (s.rps, s.card, &s.why_not) {
        // Not measured (only the tunnel interfaces were).
        (None, _, Some(why)) if s.off_bps == 0 && s.on_bps == 0 => {
            format!("{nic} unchanged: {why}")
        }
        (Some(on), Some(card), _) => {
            crate::speedtest::side_text(nic, on, (s.off_bps, s.on_bps), card)
        }
        (Some(on), None, _) => format!("{nic} RPS {} ({measured})", if on { "on" } else { "off" }),
        (None, _, Some(why)) => format!("{nic} unchanged: {why} ({measured})"),
        (None, _, None) => format!("{nic} unchanged ({measured})"),
    }
}

/// RPS of this site is measured with the peers (`rps_transport` or
/// `rps_tunnel` is `auto`).
fn auto_rps(local: &config::Local) -> bool {
    local.rps_transport == config::RpsMode::Auto || local.rps_tunnel == config::RpsMode::Auto
}

/// One side of a calibration for the API.
fn tune_side(s: crate::speedtest::Side) -> api::TuneSide {
    api::TuneSide {
        nic: s.nic,
        rps: s.rps,
        off_bps: s.off_bps,
        on_bps: s.on_bps,
        why_not: s.why_not,
    }
}

/// A warning if br_netfilter sends bridged frames through iptables (Docker
/// loads it with `bridge-nf-call-iptables = 1`): the bridge option of
/// wanderlan can only add to that, not switch it off, so untagged frames of
/// the trunk then pass iptables and conntrack.
fn bridge_netfilter_warning() -> Option<String> {
    let on = |name: &str| {
        std::fs::read_to_string(format!("/proc/sys/net/bridge/{name}"))
            .is_ok_and(|v| v.trim() == "1")
    };
    let calls: Vec<&str> = ["bridge-nf-call-iptables", "bridge-nf-call-ip6tables"]
        .into_iter()
        .filter(|n| on(n))
        .collect();
    (!calls.is_empty()).then(|| {
        format!(
            "br_netfilter is loaded with {} = 1 (e.g. by Docker): untagged frames on the trunk pass iptables and conntrack, which costs throughput. Set net.bridge.{} = 0 if nothing on this host needs it.",
            calls.join(", "),
            calls[0]
        )
    })
}

/// wanderlan's bridges (index, name): br0 and those of further trunks.
fn owned_bridges(links: &[wanderlan_core::sys::LinkState]) -> Vec<(u32, String)> {
    links
        .iter()
        .filter(|l| {
            desired::is_owner_alias(l.alias.as_deref()) && matches!(l.kind, LinkKind::Bridge(_))
        })
        .map(|l| (l.index, l.name.clone()))
        .collect()
}

/// The services of a network, by name. They end with its controller, also
/// when that is aborted (the network is removed): a dropped `JoinHandle`
/// would leave them running.
struct Services(Vec<(&'static str, JoinHandle<()>)>);

/// How long the services of a controller that is gone have to end by
/// themselves before they are aborted.
const SERVICES_GRACE: Duration = Duration::from_secs(10);

impl Drop for Services {
    /// Each ends by itself once its channel from the controller is closed,
    /// and ends its own tasks then (aborted at once, it would leave them
    /// running: the socket of the probes, the listeners at former ports).
    /// What still runs after [`SERVICES_GRACE`] is aborted.
    fn drop(&mut self) {
        let tasks: Vec<_> = self.0.drain(..).filter(|(_, t)| !t.is_finished()).collect();
        if tasks.is_empty() {
            return;
        }
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            for (_, task) in &tasks {
                task.abort();
            }
            return;
        };
        runtime.spawn(async move {
            let until = Instant::now() + SERVICES_GRACE;
            for (name, mut task) in tasks {
                if tokio::time::timeout_at(until, &mut task).await.is_err() {
                    debug!("The {name} service of a network that is gone did not end; aborting it");
                    task.abort();
                }
            }
        });
    }
}

/// Waits until one of the background services ends (they never should).
/// Must not be polled again after it returned.
async fn first_finished(tasks: &mut [(&'static str, JoinHandle<()>)]) -> (&'static str, String) {
    std::future::poll_fn(|cx| {
        for (name, task) in tasks.iter_mut() {
            if let std::task::Poll::Ready(result) = std::pin::Pin::new(task).poll(cx) {
                let why = match result {
                    Ok(()) => "it ended".to_string(),
                    Err(e) if e.is_panic() => "it panicked, see above".to_string(),
                    Err(e) => e.to_string(),
                };
                return std::task::Poll::Ready((*name, why));
            }
        }
        std::task::Poll::Pending
    })
    .await
}

/// Sleeps until the instant, or forever if there is none.
async fn sleep_until_opt(at: Option<Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

/// Seconds since the Unix epoch.
fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// A hex fingerprint as raw bytes.
fn fingerprint_bytes(hex: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = hex
            .get(2 * i..2 * i + 2)
            .and_then(|h| u8::from_str_radix(h, 16).ok())
            .unwrap_or(0);
    }
    out
}

/// Raw fingerprint bytes as hex.
fn fingerprint_hex(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Gives the sites of `new` without an identity the one they have in `old`:
/// the same name, or (renamed) the same address under a name `new` does not
/// have any more. A file written without the `id` lines (an older format,
/// with names) changes no identity; what `local` says about such a site
/// (`self`, the trunk of its tunnel) follows.
fn keep_ids(old: &Network, new: &mut Network, local: &mut config::Local) {
    let names: BTreeSet<String> = new.sites.iter().map(|s| s.name.clone()).collect();
    let provisional: Vec<(SiteId, String, Ipv4Addr)> = new
        .sites
        .iter()
        .filter(|s| !s.has_identity())
        .map(|s| (s.id, s.name.clone(), s.address))
        .collect();
    for (id, name, address) in provisional {
        let found = old.by_name(&name).or_else(|| {
            old.sites
                .iter()
                .find(|o| o.address == address && !names.contains(&o.name))
        });
        if let Some(o) = found.filter(|o| o.has_identity() && new.site(o.id).is_none()) {
            let to = o.id;
            new.rekey(id, to);
            local.rekey(id, to);
        }
    }
}

fn api_err(e: impl std::fmt::Display) -> ApiError {
    ApiError::new(e.to_string())
}

fn to_value<T: serde::Serialize>(v: &T) -> Result<serde_json::Value, ApiError> {
    serde_json::to_value(v).map_err(api_err)
}

/// Loads both texts; returns the configuration or the diagnostics.
fn load_texts(network: &str, local: &str) -> Result<(Loaded, Vec<Diagnostic>), Vec<Diagnostic>> {
    config::load(network, local).map(|o| (o.loaded, o.warnings))
}

fn invalid(diagnostics: Vec<Diagnostic>) -> ApiError {
    let errors = diagnostics.iter().filter(|d| d.is_error()).count();
    ApiError {
        message: format!("the configuration is invalid ({errors} errors)"),
        diagnostics,
    }
}

impl Controller {
    /// Loads the configuration at startup. A file change that was pending
    /// when the daemon stopped is rolled back first, as are files that do
    /// not load while the confirmed copy does.
    fn startup(&mut self) {
        match self.paths.migrate() {
            Ok(moved) => moved.into_iter().for_each(|m| self.events.info(m)),
            Err(e) => self.events.error(format!("{e:#}")),
        }
        // (The package does not ship them.)
        if let Err(e) = self.paths.ensure_files() {
            self.events.error(format!("{e:#}"));
        }
        if self.paths.marker_exists() {
            match self.paths.restore_confirmed() {
                Ok(true) => self.events.warn(
                    "An unconfirmed change of the configuration files was pending when wanderland stopped; the confirmed files were restored",
                ),
                Ok(false) => self.paths.clear_marker(),
                Err(e) => self.events.error(format!("{e:#}")),
            }
        } else {
            self.fall_back_to_confirmed();
        }
        match self.paths.load_identity() {
            Ok(identity) => self.identity = identity.map(Arc::new),
            Err(e) => self.events.error(format!("{e:#}")),
        }
        // Files edited without the `id` lines keep the identities of what
        // was in effect last (its copy in the state directory).
        let saved = self.paths.confirmed_network();
        let mut cfg = self.load_files_with(saved.as_ref());
        let mut edit = false;
        if let Some(cfg) = &mut cfg {
            let before = cfg.clone();
            if let Some(saved) = &saved {
                keep_ids(saved, &mut cfg.network, &mut cfg.local);
                edit = self.edited_by_hand(saved, &mut cfg.network);
            }
            // As written by the daemon: else the identities that were
            // found again (the file names sites by their names) are lost
            // with the next start.
            let written = if *cfg == before && self.files_hold(cfg) {
                self.paths.save_copy()
            } else {
                self.paths.write_confirmed(cfg)
            };
            if let Err(e) = written {
                warn!("{e:#}");
            }
        }
        if let Some(cfg) = &cfg {
            self.files_lineage(saved.as_ref(), &cfg.network, edit);
        }
        self.confirmed = cfg.clone();
        self.set_config(cfg);
        self.claim_identity();
    }

    /// Files that do not load while the confirmed copy does (a crash
    /// between writing the two files, an edit by hand that is not valid):
    /// the copy is put back, the files are kept as `*.rejected`.
    fn fall_back_to_confirmed(&self) {
        let known = self.paths.confirmed_network();
        // Why the files do not load (they are checked first).
        let why = std::cell::RefCell::new(None::<String>);
        let label = |file: ConfigFile| match file {
            ConfigFile::Network => self.paths.network().display().to_string(),
            ConfigFile::Local => self.paths.local().display().to_string(),
        };
        let valid = |network: &str, local: &str| {
            let problem = match self.load_input(network, local, known.as_ref()) {
                Ok((Loaded::Configured(_), _)) => return true,
                Ok((Loaded::Unconfigured { .. }, _)) => {
                    format!("{} does not set `self`", self.paths.local().display())
                }
                Err(diags) => diags.iter().find(|d| d.is_error()).map_or_else(
                    || "they are not valid".to_string(),
                    |d| d.display_with(&label(d.file)).to_string(),
                ),
            };
            why.borrow_mut().get_or_insert(problem);
            false
        };
        match self.paths.fall_back_to_confirmed(valid) {
            Ok(true) => {
                let why = why.into_inner().unwrap_or_default();
                self.events.warn(format!(
                    "The configuration files could not be read ({why}); the confirmed copy was restored, the files are kept as network.toml.rejected and local.toml.rejected (where they differed from it)"
                ));
            }
            Ok(false) => {}
            Err(e) => self.events.error(format!("{e:#}")),
        }
    }

    /// True if `network` (the files) is `confirmed` edited by hand: another
    /// content with its revision (then it gets the next one: else the sync
    /// takes it for an older one and replaces it) or a higher one. A file
    /// with a lower revision is an old one (a backup put back): the sync
    /// replaces it with what the peers have.
    fn edited_by_hand(&self, confirmed: &Network, network: &mut Network) -> bool {
        if config::fingerprint(network) == config::fingerprint(confirmed)
            || network.revision < confirmed.revision
        {
            return false;
        }
        if network.revision == confirmed.revision {
            network.revision = config::next_revision(confirmed.revision);
            self.events.info(format!(
                "The configuration files were edited by hand; they get network revision {}",
                network.revision
            ));
        }
        true
    }

    /// The files hold `now`, read with `before` confirmed: an edit made from
    /// it (`edit`), else what this site has (an old file: nothing of its
    /// own).
    fn files_lineage(&mut self, before: Option<&Network>, now: &Network, edit: bool) {
        let before = before.map(|old| {
            let fp = config::fingerprint(old);
            self.known.remember(&fp, old);
            fp
        });
        if edit {
            self.follow_lineage_from(before, now, None);
        } else if before.as_deref() != Some(config::fingerprint(now).as_str()) {
            self.ancestry = Ancestry::default();
            self.own_change = None;
            self.known.remember(&config::fingerprint(now), now);
        }
    }

    /// The identity of this box: the one in the state directory, created
    /// if there is none yet.
    fn ensure_identity(&mut self) -> Option<Arc<Identity>> {
        if self.identity.is_none() {
            match self.paths.load_identity() {
                Ok(identity) => self.identity = identity.map(Arc::new),
                Err(e) => {
                    self.events.error(format!("{e:#}"));
                    return None;
                }
            }
        }
        if self.identity.is_none() {
            match self.paths.create_identity() {
                Ok(identity) => {
                    self.events.info(format!(
                        "Created the identity of this box: {}",
                        identity.id().fingerprint()
                    ));
                    self.identity = Some(Arc::new(identity));
                }
                Err(e) => self.events.error(format!("{e:#}")),
            }
        }
        self.identity.clone()
    }

    /// The identity of this box, if it has one.
    fn own_id(&self) -> Option<SiteId> {
        self.identity.as_ref().map(|i| i.id())
    }

    /// The confirmed network becomes `now`: taken over as `lineage` says,
    /// else made here from the one confirmed before (if it differs). Its
    /// ancestry and the history follow.
    fn follow_lineage(&mut self, now: &Network, lineage: Option<Lineage>) {
        let before = self
            .confirmed
            .as_ref()
            .map(|c| config::fingerprint(&c.network));
        self.follow_lineage_from(before, now, lineage);
    }

    /// [`Self::follow_lineage`] from the network with the fingerprint
    /// `before`.
    fn follow_lineage_from(
        &mut self,
        before: Option<String>,
        now: &Network,
        lineage: Option<Lineage>,
    ) {
        let now_fp = config::fingerprint(now);
        match lineage {
            // Taken over as it came.
            Some(l) if l.source == now_fp => {
                self.ancestry = l.ancestry;
                self.own_change = l.own.then(|| now_fp.clone());
            }
            // Changed here on the way in (an identity claimed).
            Some(l) => {
                self.ancestry = l.ancestry.child(&l.source);
                self.own_change = Some(now_fp.clone());
            }
            None if before.as_deref() == Some(now_fp.as_str()) => {}
            None => {
                if let Some(before) = before {
                    self.ancestry = self.ancestry.child(&before);
                }
                self.own_change = Some(now_fp.clone());
            }
        }
        self.known.remember(&now_fp, now);
    }

    /// Writes the identity of this box into its entry of the confirmed
    /// network if the entry has none (a network of an older version): like
    /// a revision taken over, written directly and spread by the sync. An
    /// entry with another identity belongs to another box.
    fn claim_identity(&mut self) {
        let Some(mut cfg) = self.confirmed.clone() else {
            return;
        };
        if self.pending.is_some() {
            return;
        }
        let Some(id) = self.ensure_identity().map(|i| i.id()) else {
            return;
        };
        let me = cfg.self_name().to_string();
        match cfg.self_site().and_then(config::Site::own_id) {
            Some(theirs) if theirs != id => {
                self.events.error(format!(
                    "network.toml lists another identity ({}) for this site (\"{me}\") than this box has ({}): another box joined as \"{me}\". The tunnels to sites with identities stay down; run `wanderlan reset` here and join again.",
                    theirs.fingerprint(),
                    id.fingerprint()
                ));
                return;
            }
            Some(_) => return,
            None => {}
        }
        if !sync::claim_own_id(&mut cfg.network, &mut cfg.local, id) {
            return;
        }
        if let Err(e) = self.paths.write_confirmed(&cfg) {
            self.events
                .error(format!("cannot write the configuration files: {e:#}"));
            return;
        }
        self.events.info(format!(
            "This site claims its identity {} in the network (revision {})",
            id.fingerprint(),
            cfg.network.revision
        ));
        self.follow_lineage(&cfg.network, None);
        self.confirmed = Some(cfg.clone());
        self.set_config(Some(cfg));
    }

    /// Takes the MSS a previous run left on the tunnels as preliminary
    /// measurements, so that a restart does not change it back and forth:
    /// the IPv4 MSS in the name of the outgoing program of a tunnel
    /// (`mss=1406/1386`), else that of the nftables rules of 1.1.x.
    async fn seed_measurements(&mut self) {
        let Some(cfg) = &self.config else { return };
        if cfg.mss().is_some() {
            return;
        }
        let Ok(actual) = reconcile::Actual::observe(&self.sys).await else {
            return;
        };
        let mut clamped: BTreeMap<&str, u16> = actual
            .nft
            .iter()
            .flat_map(|nft| &nft.mss)
            .filter(|r| r.dir == PortDir::Out && !r.ipv6)
            .map(|r| (r.port.as_str(), r.mss))
            .collect();
        for link in actual.links.values() {
            // (On a TCX link or a filter.)
            let mss = actual
                .tc
                .get(&link.index)
                .and_then(|tc| {
                    tc.tcx
                        .get(&Direction::Egress)
                        .or_else(|| tc.hooks.get(&Direction::Egress))
                })
                .and_then(|state| hook::parse_name(&state.name))
                .and_then(|name| name.mss);
            if let Some(mss) = mss {
                clamped.insert(link.name.as_str(), mss.v4);
            }
        }
        let peers = self.direct_peers();
        for (port, mss) in clamped {
            if let Some(peer) = topology::peer_of(&cfg.network, self.tag, port)
                && peers.contains_key(&peer.id)
            {
                self.runtime.pmtu.insert(
                    peer.id,
                    mss.saturating_add(wanderlan_core::mtu::MSS_OVERHEAD),
                );
            }
        }
    }

    /// Takes the tunnels left by a previous run with the VNI they should
    /// have as confirmed, so that a restart does not take them down until
    /// the peers answer again (the kernel checks the VNI on every packet).
    async fn seed_identities(&mut self) {
        let Ok(actual) = reconcile::Actual::observe(&self.sys).await else {
            return;
        };
        let ifname = |id: SiteId| {
            self.config
                .as_ref()
                .and_then(|cfg| cfg.network.site(id))
                .map(|s| topology::tunnel_name(self.tag, s))
        };
        let mut adopted = Vec::new();
        for (peer, vni) in &self.runtime.vnis {
            let up = ifname(*peer)
                .and_then(|name| actual.links.get(&name))
                .is_some_and(|l| {
                    desired::is_owner_alias(l.alias.as_deref())
                        && l.admin_up
                        && matches!(l.kind, LinkKind::Vxlan(p) if p.vni == *vni)
                });
            if up {
                adopted.push(*peer);
            }
        }
        for peer in adopted {
            self.runtime.identity.insert(peer, PeerIdentity::Confirmed);
        }
        // A client tunnel that ran keeps its endpoint until the next
        // keepalive tells otherwise; one that ran direct stays so until a
        // test tells otherwise.
        let clients: Vec<(SiteId, String)> = self.config.as_ref().map_or_else(Vec::new, |cfg| {
            topology::tunnels_for(&cfg.network, cfg.self_id())
                .into_iter()
                .filter(|t| t.kind == TunnelKind::Client)
                .map(|t| (t.peer.id, t.ifname(self.tag)))
                .collect()
        });
        for (peer, name) in clients {
            if let Some(link) = actual.links.get(&name)
                && link.admin_up
                && let LinkKind::Vxlan(p) = link.kind
                && let Some(remote) = actual.remotes.get(&name)
                && self.runtime.identity.get(&peer) == Some(&PeerIdentity::Confirmed)
            {
                if p.source_port.is_some() {
                    self.runtime.endpoints.insert(peer, *remote);
                } else {
                    self.runtime.direct.insert(peer, *remote.ip());
                }
            }
        }
        let uplink = self
            .config
            .as_ref()
            .and_then(|cfg| cfg.network.site(cfg.self_site()?.uplink?))
            .map(|s| topology::tunnel_name(self.tag, s));
        if let Some(uplink) = uplink
            && let Some(link) = actual.links.get(&uplink)
            && link.admin_up
            && matches!(link.kind, LinkKind::Vxlan(p) if p.source_port.is_none())
        {
            self.runtime.uplink_direct = true;
        }
        self.publish();
    }

    /// What ran direct before a stop that took the tunnels away: direct
    /// again at once where the tunnel ports are the same (the tests tell
    /// otherwise, as without a restart; see [`crate::direct`]). Once, with
    /// the first configuration, before anything is published: the probes
    /// start their tests with it.
    fn seed_direct(&mut self) {
        if self.config.is_none() {
            return;
        }
        let Some(before) = self.direct_before.take() else {
            return;
        };
        let (own, clients) = self.tunnel_ports();
        let uplink = self.uplink_id().zip(own);
        let (direct, uplink_direct) = before.still(&clients, uplink);
        for (peer, ip) in direct {
            self.runtime.direct.entry(peer).or_insert(ip);
        }
        self.runtime.uplink_direct |= uplink_direct;
        self.direct_kept = before;
    }

    /// Loads and validates the files (logs problems), with the identities
    /// of `known` for files
    /// written without them.
    fn load_files_with(&self, known: Option<&Network>) -> Option<Config> {
        let (network, local) = match self.paths.read() {
            Ok(t) => t,
            Err(e) => {
                self.events.error(format!("{e:#}"));
                return None;
            }
        };
        let label = |file: ConfigFile| match file {
            ConfigFile::Network => self.paths.network().display().to_string(),
            ConfigFile::Local => self.paths.local().display().to_string(),
        };
        match self.load_input(&network, &local, known) {
            Ok((loaded, warnings)) => {
                for w in &warnings {
                    warn!("{}", w.display_with(&label(w.file)));
                }
                match loaded {
                    Loaded::Unconfigured { .. } => {
                        self.events
                            .info("This site is not configured yet; run `wanderlan` to set it up");
                        None
                    }
                    Loaded::Configured(cfg) => {
                        self.events.info(format!(
                            "Loaded configuration: site \"{}\", {} sites, VLANs {}, trunk {}, network revision {}",
                            cfg.self_name(),
                            cfg.network.sites.len(),
                            cfg.network.vlans,
                            cfg.local.trunk.join(", "),
                            cfg.network.revision
                        ));
                        Some(cfg)
                    }
                }
            }
            Err(diags) => {
                for d in &diags {
                    self.events
                        .error(d.display_with(&label(d.file)).to_string());
                }
                self.events
                    .error("The configuration files are invalid; nothing was changed");
                None
            }
        }
    }

    /// True if the files hold `cfg` as the daemon writes it.
    fn files_hold(&self, cfg: &Config) -> bool {
        self.paths.read().is_ok_and(|(network, local)| {
            network == render_network(&cfg.network)
                && local == render_local(&cfg.local, Some(&cfg.network))
        })
    }

    /// SIGHUP: the files were changed by hand. Without a pending change the
    /// files are taken as confirmed (like a restart would).
    async fn reload_files(&mut self) {
        if self.pending.is_some() {
            self.reload_wanted = true;
            self.events.info(
                "SIGHUP: the files are read once the change waiting for confirmation is confirmed or rolled back",
            );
            return;
        }
        // Written with names (by hand): with the identities at once.
        match self.paths.migrate() {
            Ok(moved) => moved.into_iter().for_each(|m| self.events.info(m)),
            Err(e) => self.events.error(format!("{e:#}")),
        }
        // The identities come from the configuration in effect, or (none
        // is: the files were invalid at the start) from the confirmed copy.
        let known: Option<Network> = self
            .confirmed
            .as_ref()
            .map(|c| c.network.clone())
            .or_else(|| self.paths.confirmed_network());
        if let Some(mut cfg) = self.load_files_with(known.as_ref()) {
            // Files written without the `id` lines keep the identities.
            let mut edit = false;
            if let Some(old) = &known {
                keep_ids(old, &mut cfg.network, &mut cfg.local);
                edit = self.edited_by_hand(old, &mut cfg.network);
            }
            // Written back as the daemon writes them (with the identities
            // found again), else kept as they are.
            let written = if self.files_hold(&cfg) {
                self.paths.save_copy()
            } else {
                self.paths.write_confirmed(&cfg)
            };
            if let Err(e) = written {
                warn!("{e:#}");
            }
            self.files_lineage(known.as_ref(), &cfg.network, edit);
            self.confirmed = Some(cfg.clone());
            self.set_config(Some(cfg));
            self.claim_identity();
            self.last_error = None;
            self.reconcile().await;
        }
    }

    /// Switches to a new configuration in effect and updates the background
    /// services. The announced version is always the confirmed one.
    fn set_config(&mut self, cfg: Option<Config>) {
        if let Ok(mut site) = self.site_name.write() {
            *site = cfg.as_ref().map(|c| c.self_name().to_string());
        }
        let old_peers = self.direct_peers();
        let old_tunnel_ports = self.tunnel_ports();
        self.grace_added.clear();
        let old_uplink = self
            .config
            .as_ref()
            .and_then(|c| c.self_site().and_then(|s| s.uplink));
        if let (Some(old), Some(new)) = (&self.config, &cfg)
            && let (Some(before), Some(now)) = (old.self_site(), new.self_site())
            && before.name != now.name
        {
            self.renamed_from = Some(before.name.clone());
        }
        self.config = cfg;
        self.config_id += 1;
        let new_peers = self.direct_peers();
        let now = Instant::now();
        for (id, addr) in old_peers {
            // A renamed peer keeps its identity. (Several clients behind one
            // NAT share an address: a removed one gets its grace all the
            // same.)
            if !new_peers.contains_key(&id) {
                // The keys are still those of the old peers here.
                if let Some(k) = self.peer_keys.get(&id) {
                    self.grace_keys.insert(id, k.clone());
                }
                self.grace_added.push(id);
                self.grace.insert(id, (addr, now + GRACE));
            }
        }
        for name in new_peers.keys() {
            self.grace.remove(name);
        }
        self.grace.retain(|_, (_, until)| *until > now);
        let grace = &self.grace;
        self.grace_keys.retain(|name, _| grace.contains_key(name));
        self.runtime
            .pmtu
            .retain(|peer, _| new_peers.contains_key(peer));
        self.runtime
            .direct
            .retain(|peer, _| new_peers.contains_key(peer));
        self.runtime
            .peer_ports
            .retain(|peer, _| new_peers.contains_key(peer));
        self.retest_moved(&old_tunnel_ports);
        // Another uplink is tested anew (a renamed one is the same).
        let uplink = self
            .config
            .as_ref()
            .and_then(|c| c.self_site().and_then(|s| s.uplink));
        if uplink != old_uplink {
            self.runtime.uplink_direct = false;
            // What was passed on to the old one is no longer in question.
            self.relayed.clear();
            self.own_change_up = false;
        }
        // A port shut by the loop guard stays shut while it exists: tunnels
        // of peers that are gone and trunk ports no longer used are freed.
        let trunk_ports: BTreeSet<&String> =
            self.config.as_ref().map_or_else(BTreeSet::new, |cfg| {
                std::iter::once(&cfg.local.trunk)
                    .chain(cfg.local.tunnel_trunks.values())
                    .flatten()
                    .collect()
            });
        // The graphs: the tunnels to the peers and the trunk ports.
        let ifnames = self.peer_ifnames();
        let wanted: BTreeSet<String> = ifnames
            .iter()
            .cloned()
            .chain(trunk_ports.iter().map(|p| (*p).clone()))
            .collect();
        let peers: BTreeSet<SiteId> = new_peers.keys().copied().collect();
        if let Ok(mut h) = self.history.write() {
            h.want(&self.network, wanted, peers);
        }
        self.runtime
            .blocked
            .retain(|port| ifnames.contains(port) || trunk_ports.contains(port));
        self.update_keys();
        self.seed_direct();
        self.publish();
    }

    /// The keys towards the direct peers whose identity is known, if the
    /// own entry carries this box's identity; the GRE keys of their tunnels.
    /// A peer with another identity than before starts unconfirmed.
    fn update_keys(&mut self) {
        let mut keys = BTreeMap::new();
        if let (Some(identity), Some(cfg)) = (self.identity.clone(), self.config.as_ref()) {
            let ring = match &mut self.keyring {
                Some(ring) if ring.me().id() == identity.id() => ring,
                slot => slot.insert(Keyring::new(identity.clone())),
            };
            let own = cfg.self_id() == identity.id();
            let peers: Vec<SiteId> = if own {
                topology::tunnels_for(&cfg.network, cfg.self_id())
                    .into_iter()
                    .filter_map(|t| t.peer.own_id())
                    .collect()
            } else {
                Vec::new()
            };
            ring.update(peers.iter());
            for id in peers {
                if let Some(k) = ring.get(&id) {
                    keys.insert(id, PeerKeys { id, keys: k });
                }
            }
        } else {
            self.keyring = None;
        }
        let before = std::mem::take(&mut self.peer_keys);
        self.runtime.identity.retain(|peer, _| {
            keys.get(peer).map(|k| k.id) == before.get(peer).map(|k| k.id)
                && keys.contains_key(peer)
        });
        self.runtime.vnis = keys.iter().map(|(id, k)| (*id, k.keys.vni())).collect();
        self.peer_keys = keys;
    }

    /// Direct peers of the configuration in effect.
    fn direct_peers(&self) -> BTreeMap<SiteId, Ipv4Addr> {
        self.config.as_ref().map_or_else(BTreeMap::new, |cfg| {
            topology::tunnels_for(&cfg.network, cfg.self_id())
                .into_iter()
                .map(|t| (t.peer.id, t.peer.address))
                .collect()
        })
    }

    /// The interface of the tunnel to `site`.
    fn tunnel_ifname(&self, site: &config::Site) -> String {
        topology::tunnel_name(self.tag, site)
    }

    /// The tunnel interfaces to the direct peers.
    fn peer_ifnames(&self) -> BTreeSet<String> {
        self.config.as_ref().map_or_else(BTreeSet::new, |cfg| {
            topology::tunnels_for(&cfg.network, cfg.self_id())
                .iter()
                .map(|t| t.ifname(self.tag))
                .collect()
        })
    }

    /// How a peer is called: in the network in effect, else (a former peer)
    /// in the confirmed one, else by its identity.
    fn peer_label(&self, id: SiteId) -> String {
        [self.config.as_ref(), self.confirmed.as_ref()]
            .into_iter()
            .flatten()
            .find(|c| c.network.site(id).is_some())
            .or(self.config.as_ref())
            .map_or_else(|| id.fingerprint(), |c| c.network.label(id))
    }

    /// Updates the probe service and the sync server.
    fn publish(&mut self) {
        let peers = self.direct_peers();
        let now = Instant::now();
        // Former peers still answer for a while; a current peer at the same
        // address (renamed) wins.
        let responders: BTreeMap<SiteId, Ipv4Addr> = self
            .grace
            .iter()
            .filter(|(n, (_, until))| *until > now && !peers.contains_key(*n))
            .map(|(n, (a, _))| (*n, *a))
            .collect();
        // A client listens on every address: behind NAT the address in the
        // network (its NAT's) is not its own. A server on its address. Not
        // while another network of the box has the ports of this one.
        let bind = self
            .config
            .as_ref()
            .filter(|_| self.has_ports)
            .and_then(|cfg| {
                cfg.self_site().map(|s| {
                    let ip = if s.uplink.is_some() {
                        Ipv4Addr::UNSPECIFIED
                    } else {
                        s.address
                    };
                    SocketAddrV4::new(ip, cfg.control_port())
                })
            });
        self.follow_bind(bind);
        let former: Vec<SocketAddrV4> = self.former_binds.iter().map(|(a, _)| *a).collect();
        // The clients with a key are never contacted first: they come.
        let passive: BTreeSet<SiteId> = self.config.as_ref().map_or_else(BTreeSet::new, |cfg| {
            topology::tunnels_for(&cfg.network, cfg.self_id())
                .into_iter()
                .filter(|t| t.kind == TunnelKind::Client && self.peer_keys.contains_key(&t.peer.id))
                .map(|t| t.peer.id)
                .collect()
        });
        let version = |v: &Version| Announce {
            revision: v.revision,
            fingerprint: fingerprint_bytes(&v.fingerprint),
        };
        // Servers and the uplink get what this site knows; a client (of
        // this site, or one in grace that became a client elsewhere) and a
        // removed site only its own view of the network.
        let mut announce_to = BTreeMap::new();
        let mut views = BTreeMap::new();
        let mut texts: BTreeMap<SiteId, String> = BTreeMap::new();
        let mut expected = BTreeMap::new();
        let announce = match &self.confirmed {
            None => Announce::default(),
            Some(c) => {
                // Peers get the network in the form every version reads,
                // with what it was made from (made once per network).
                let own_version = self.view_cache.keep(&c.network, &self.ancestry);
                let uplink = c.self_site().and_then(|s| s.uplink);
                for (name, addr) in peers.iter().chain(responders.iter()) {
                    // By address only what no current peer has: a former
                    // peer behind the same NAT fetches with its key.
                    let by_address = peers.contains_key(name) || !peers.values().any(|a| a == addr);
                    let client = c
                        .network
                        .site(*name)
                        .is_none_or(|s| s.uplink.is_some() && Some(*name) != uplink);
                    if client {
                        let (v, wire) = self.view_cache.view(&c.network, *name);
                        announce_to.insert(*name, version(v));
                        expected.insert(*name, v.clone());
                        // A refused change: the client learns why.
                        let text = match self.refused.get(name) {
                            Some(r) => format!(
                                "{REFUSED_MARKER}{}\n{}{wire}",
                                r.reason.replace('\n', " "),
                                r.fingerprint.as_ref().map_or_else(String::new, |fp| {
                                    format!("{REFUSED_FP_MARKER}{fp}\n")
                                }),
                            ),
                            None => wire.clone(),
                        };
                        texts.insert(*name, text.clone());
                        if by_address {
                            views.insert(*addr, text);
                        }
                    } else {
                        let own = &self.view_cache.own;
                        texts.insert(*name, own.clone());
                        if by_address {
                            views.insert(*addr, own.clone());
                        }
                    }
                }
                version(&own_version)
            }
        };
        self.expected = expected;
        let mtu_interval = self
            .config
            .as_ref()
            .and_then(|c| c.mss().is_none().then_some(c.mtu_probe_interval()));
        // The test whether a client tunnel can run direct: the VNIs of the
        // clients (for the test frames), the tunnel to the uplink.
        let tests = self.config.as_ref().map_or_else(BTreeMap::new, |cfg| {
            self.runtime
                .vnis
                .iter()
                .filter(|(peer, _)| passive.contains(*peer))
                .map(|(peer, vni)| {
                    (
                        *peer,
                        (*vni, self.runtime.tunnel_port_of(&cfg.network, *peer)),
                    )
                })
                .collect()
        });
        let uplink = self.config.as_ref().and_then(|cfg| {
            let peer = cfg.self_site()?.uplink?;
            if !self.peer_keys.contains_key(&peer) {
                return None;
            }
            Some(probe::UplinkTunnel {
                interface: topology::tunnel_name(self.tag, cfg.network.site(peer)?),
                peer,
                direct: self.runtime.uplink_direct,
                port: cfg.tunnel_port(),
            })
        });
        let probe_peers = self.config.as_ref().map_or_else(BTreeMap::new, |cfg| {
            peers
                .iter()
                .map(|(name, addr)| {
                    (
                        *name,
                        SocketAddrV4::new(*addr, self.runtime.control_port_of(&cfg.network, *name)),
                    )
                })
                .collect()
        });
        self.probe_config.send_replace(ProbeConfig {
            other_ports: self.host.ports_of_others(&self.network),
            bind,
            former: former.clone(),
            // In every request: the peers follow a change at once.
            ports: self.config.as_ref().map(|cfg| wire2::Ports {
                control: cfg.control_port(),
                tunnel: cfg.tunnel_port(),
            }),
            peers: probe_peers,
            responders: responders.clone(),
            generation: self.generation,
            mtu_interval,
            announce,
            announce_to,
            me: self.identity.clone().map(Me),
            // Former peers (in grace) are told apart by their key too.
            keys: self
                .peer_keys
                .iter()
                .chain(
                    self.grace_keys
                        .iter()
                        .filter(|(n, _)| responders.contains_key(*n)),
                )
                .map(|(n, k)| (*n, k.clone()))
                .collect(),
            names: peers
                .keys()
                .chain(responders.keys())
                .map(|id| (*id, self.peer_label(*id)))
                .collect(),
            passive,
            tests,
            direct: self.runtime.direct.clone(),
            uplink,
        });
        let addresses = self.direct_peers();
        let clients: BTreeSet<SiteId> = self.config.as_ref().map_or_else(BTreeSet::new, |cfg| {
            topology::tunnels_for(&cfg.network, cfg.self_id())
                .into_iter()
                .filter(|t| t.kind == TunnelKind::Client)
                .map(|t| t.peer.id)
                .collect()
        });
        // The tunnel interface to each peer (for a speed test).
        let tunnels: BTreeMap<SiteId, String> =
            self.config.as_ref().map_or_else(BTreeMap::new, |cfg| {
                topology::tunnels_for(&cfg.network, cfg.self_id())
                    .into_iter()
                    .map(|t| (t.peer.id, t.ifname(self.tag)))
                    .collect()
            });
        let keyed = self
            .peer_keys
            .iter()
            .filter_map(|(name, k)| {
                let address = *addresses.get(name)?;
                Some((
                    k.id,
                    sync_net::Keyed {
                        name: self.peer_label(*name),
                        address,
                        client: clients.contains(name),
                        view: Arc::from(texts.get(name)?.as_str()),
                        keys: k.keys.clone(),
                        tunnel: tunnels.get(name).cloned(),
                        underlay: self.underlay_by_peer.get(name).cloned(),
                    },
                ))
            })
            // Former peers (in grace) fetch what they get with their key,
            // from where they are now (a former client behind NAT).
            .chain(responders.iter().filter_map(|(name, address)| {
                let k = self.grace_keys.get(name)?;
                Some((
                    k.id,
                    sync_net::Keyed {
                        name: self.peer_label(*name),
                        address: *address,
                        client: true,
                        view: Arc::from(texts.get(name)?.as_str()),
                        keys: k.keys.clone(),
                        tunnel: None,
                        underlay: None,
                    },
                ))
            }))
            .collect();
        self.offer.send_replace(Offer {
            bind,
            former,
            views: Arc::new(views),
            me: self.own_id(),
            keyed: Arc::new(keyed),
        });
        // Keepalives through the tunnel to the uplink through NAT.
        let interfaces: Vec<String> = self.config.as_ref().map_or_else(Vec::new, |cfg| {
            topology::tunnels_for(&cfg.network, cfg.self_id())
                .into_iter()
                .filter(|t| {
                    t.kind == TunnelKind::Uplink && self.runtime.mode(t) == config::TunnelMode::Nat
                })
                .map(|t| t.ifname(self.tag))
                .collect()
        });
        let fingerprint = self.own_id().map(|id| id.fingerprint()).unwrap_or_default();
        self.keepalive.send_if_modified(|k| {
            let changed = k.interfaces != interfaces || k.fingerprint != fingerprint;
            k.interfaces = interfaces;
            k.fingerprint = fingerprint;
            changed
        });
        self.keep_direct();
    }

    /// Keeps which client tunnels run direct for the next start, where it
    /// changed (see [`crate::direct`]).
    fn keep_direct(&mut self) {
        if self.direct_before.is_some() {
            return;
        }
        let (own, clients) = self.tunnel_ports();
        let now = crate::direct::Direct {
            clients: self
                .runtime
                .direct
                .iter()
                .filter_map(|(id, ip)| Some((*id, (*ip, *clients.get(id)?))))
                .collect(),
            uplink: self
                .runtime
                .uplink_direct
                .then(|| self.uplink_id().zip(own))
                .flatten(),
        };
        if now == self.direct_kept {
            return;
        }
        let path = self.paths.direct();
        match crate::direct::save(&path, &now) {
            Ok(()) => self.direct_kept = now,
            Err(e) => self.error_once(format!(
                "Cannot keep which tunnels run direct for the next start in {}: {e:#}",
                path.display()
            )),
        }
    }

    /// The server of this site, if it is a client.
    fn uplink_id(&self) -> Option<SiteId> {
        self.config.as_ref()?.self_site()?.uplink
    }

    async fn handle(&mut self, input: Input) {
        match input {
            Input::Reload => self.reload_files().await,
            Input::Api {
                request: Request::Join(params),
                reply,
            } => self.start_join(params, reply),
            Input::Api {
                request: Request::Speedtest(params),
                reply,
            } => self.start_speedtest(&params, reply),
            Input::Api {
                request: Request::Perf(params),
                reply,
            } => self.start_perf(&params, reply),
            Input::Api {
                request: Request::Tune(params),
                reply,
            } => self.start_tune(&params, reply),
            Input::TuningStarted { peer } => {
                self.tuning_running(peer, false);
                // Asked for without waiting (the terminal UI): it runs.
                if self
                    .tuning_waiters
                    .get(&peer)
                    .is_some_and(|(detach, _)| *detach)
                    && let Some((_, reply)) = self.tuning_waiters.remove(&peer)
                {
                    let _ = reply.send(to_value(&api::Done {}));
                }
            }
            Input::Calibrated {
                peer,
                automatic,
                result,
            } => {
                // What the peer received from here (with what it keeps;
                // the tunnel's stage, where measured, came last).
                let up = result.as_ref().ok().and_then(|c| c.measured_up);
                self.calibrated(peer, automatic, result);
                if let Some(bps) = up {
                    self.measured_up(peer, bps).await;
                }
            }
            Input::TunedBy { peer, event } => self.tuned_by(peer, event),
            Input::Unshape { peer, ready } => {
                self.lifts.lift(peer);
                if self.runtime.unshaped.insert(peer) && self.shaping() {
                    self.reconcile().await;
                }
                let gone = self.shaper_gone(peer).await;
                let _ = ready.send(gone);
            }
            Input::Reshape { peer } => self.lifts.release(peer),
            Input::MeasuredUp { peer, bps } => self.measured_up(peer, bps).await,
            Input::PmtuOf { peer, reply } => {
                let _ = reply.send(self.runtime.pmtu.get(&peer).copied());
            }
            Input::Api { request, reply } => {
                let result = self.api(request).await;
                let _ = reply.send(result);
            }
            Input::JoinRequest {
                from,
                request,
                reply,
            } => {
                // The joining site has given up waiting (it was told so):
                // admitting it now would only be rolled back later.
                if reply.is_closed() {
                    return;
                }
                let answer = self.admit(from, request).await;
                let _ = reply.send(answer);
            }
            Input::JoinAnswer {
                params,
                result,
                reply,
            } => {
                let result = self.finish_join(params, result).await;
                let _ = reply.send(result);
            }
            Input::Probe(ProbeEvent::Pmtu { peer, pmtu }) => {
                let old = match pmtu {
                    Some(p) => self.runtime.pmtu.insert(peer, p),
                    None => self.runtime.pmtu.remove(&peer),
                };
                if old != pmtu {
                    self.reconcile().await;
                }
            }
            Input::Probe(ProbeEvent::Fragments { peer, lost }) => {
                let changed = if lost == Some(true) {
                    self.runtime.fragments_lost.insert(peer)
                } else {
                    self.runtime.fragments_lost.remove(&peer)
                };
                let outside = self
                    .config
                    .as_ref()
                    .is_some_and(|c| c.local.fragments == config::Fragments::Outside);
                if changed && lost == Some(true) && outside {
                    self.events.warn(format!(
                        "Packets larger than the path to \"{}\" are lost: fragments = \"outside\" (with \"auto\" this box splits the IPv4 packets itself)",
                        self.peer_label(peer)
                    ));
                }
                if changed {
                    self.reconcile().await;
                }
            }
            Input::Probe(ProbeEvent::Identity { peer, state }) => {
                self.peer_identity(peer, state).await;
            }
            Input::Probe(ProbeEvent::Direct { peer, at }) => self.tunnel_direct(peer, at).await,
            Input::Probe(ProbeEvent::Ports { peer, ports }) => self.peer_ports(peer, ports).await,
            Input::Probe(ProbeEvent::Restarted { peer }) => {
                // The uplink started again: it learns at once where this
                // site's tunnel packets come from (not with the next
                // keepalive).
                let uplink = self.config.as_ref().and_then(|c| c.self_site()?.uplink);
                if uplink == Some(peer) {
                    debug!("\"{}\" started again: keepalive now", self.peer_label(peer));
                    self.keepalive.send_modify(|k| k.kick += 1);
                }
            }
            Input::Probe(ProbeEvent::Endpoint { peer, addr }) => {
                self.control_endpoints.insert(peer, addr);
                // Its tunnel packets come from the same NAT: look at once.
                self.learn_next = Instant::now();
            }
            Input::Probe(ProbeEvent::Announce { peer, announce }) => {
                debug!(
                    "Peer \"{}\" announces network revision {}",
                    self.peer_label(peer),
                    announce.revision
                );
                self.maybe_sync();
            }
            Input::Fetched { peer, mode, result } => self.fetched(peer, mode, result).await,
            Input::SyncPush { peer, text, reply } => {
                let answer = self.pushed_to_us(peer, text).await;
                let _ = reply.send(answer);
            }
            Input::Pushed { peer, result } => self.push_answered(peer, result),
            Input::SharedSwitch {
                trunk,
                vid,
                local,
                shared,
            } => self.shared_switch(trunk, vid, local, shared).await,
            Input::Dhcp {
                trunk,
                vid,
                local,
                client,
                event,
            } => self.dhcp_event((trunk, vid), local, client, event).await,
            Input::Upnp {
                router,
                id,
                mappings,
                status,
                notes,
            } => self.upnp_event(router, id, mappings, status, notes).await,
            Input::Loop(report) => {
                if self.runtime.blocked.insert(report.port.clone()) {
                    let peer = self.config.as_ref().and_then(|c| {
                        topology::peer_of(&c.network, self.tag, &report.port)
                            .map(|s| c.network.label(s.id))
                    });
                    // How to take it up again once the loop is fixed.
                    let net = if self.network == api::DEFAULT_NETWORK {
                        String::new()
                    } else {
                        format!("--net {} ", self.network)
                    };
                    let what = peer.as_deref().unwrap_or(report.port.as_str());
                    let text = format!(
                        "{}; once the loop is fixed: `wanderlan {net}unblock {what}` (or confirm a change)",
                        report.message
                    );
                    self.events.emit(Level::Warn, peer.as_deref(), text);
                    self.reconcile().await;
                }
            }
        }
    }

    /// What the probes found about the identity of a peer with a key. A
    /// confirmed peer stays confirmed until its identity changes (an answer
    /// with a wrong tag can come from anybody).
    async fn peer_identity(&mut self, id: SiteId, state: PeerIdentity) {
        if !self.peer_keys.contains_key(&id) {
            return;
        }
        let current = self.runtime.identity.get(&id).copied().unwrap_or_default();
        if current == PeerIdentity::Confirmed || current == state {
            return;
        }
        self.runtime.identity.insert(id, state);
        let address = self
            .direct_peers()
            .get(&id)
            .map_or_else(String::new, ToString::to_string);
        let peer = self.peer_label(id);
        let peer = peer.as_str();
        match state {
            PeerIdentity::Confirmed => {
                self.events.emit(
                    Level::Info,
                    Some(peer),
                    format!("Site \"{peer}\" proved its identity; its tunnel may come up"),
                );
            }
            PeerIdentity::WrongKey => self.events.emit(
                Level::Warn,
                Some(peer),
                format!(
                    "The box at {address} answers for site \"{peer}\" with another key: another box at that address, or one that was reset? Its tunnel stays down."
                ),
            ),
            PeerIdentity::Waiting => {}
        }
        self.reconcile().await;
        // The tunnel to the uplink just came up: its keepalive at once, so
        // that the uplink learns where this site is.
        if state == PeerIdentity::Confirmed {
            self.keepalive.send_modify(|k| k.kick += 1);
        }
    }

    /// An error of a step that is retried every second: logged when it is
    /// new, not every time.
    fn error_once(&mut self, message: String) {
        if self.last_repeated.as_deref() != Some(message.as_str()) {
            self.events.error(message.clone());
            self.last_repeated = Some(message);
        }
    }

    /// The test of a client tunnel says how it runs now: direct (the server
    /// reaches the client at `at`) or through NAT.
    async fn tunnel_direct(&mut self, id: SiteId, at: Option<Ipv4Addr>) {
        let Some(cfg) = &self.config else { return };
        let (port, own_port) = (
            self.runtime.tunnel_port_of(&cfg.network, id),
            cfg.tunnel_port(),
        );
        let kind = topology::tunnels_for(&cfg.network, cfg.self_id())
            .into_iter()
            .find(|t| t.peer.id == id)
            .map(|t| t.kind);
        let peer = cfg.network.label(id);
        let changed = match kind {
            Some(TunnelKind::Uplink) => {
                let was = self.runtime.uplink_direct;
                self.runtime.uplink_direct = at.is_some();
                was != at.is_some()
            }
            Some(TunnelKind::Client) => match at {
                Some(ip) => self.runtime.direct.insert(id, ip) != Some(ip),
                None => self.runtime.direct.remove(&id).is_some(),
            },
            _ => false,
        };
        if !changed {
            return;
        }
        let message = match (kind, at) {
            (Some(TunnelKind::Client), Some(ip)) => format!(
                "The tunnel to client \"{peer}\" runs direct now: it is reachable at {ip}:{port}"
            ),
            (_, Some(_)) => format!(
                "The tunnel to \"{peer}\" runs direct now: it reaches this site at UDP {own_port}"
            ),
            (_, None) => format!(
                "The tunnel to \"{peer}\" runs through NAT now (the client opens the flows)"
            ),
        };
        self.events.emit(Level::Info, Some(&peer), message);
        self.publish();
        self.reconcile().await;
    }

    /// The tunnel port of this site and those of its clients, as in effect.
    fn tunnel_ports(&self) -> (Option<u16>, BTreeMap<SiteId, u16>) {
        let Some(cfg) = &self.config else {
            return (None, BTreeMap::new());
        };
        let clients = topology::tunnels_for(&cfg.network, cfg.self_id())
            .into_iter()
            .filter(|t| t.kind == TunnelKind::Client)
            .map(|t| {
                let id = t.peer.id;
                (id, self.runtime.tunnel_port_of(&cfg.network, id))
            })
            .collect();
        (Some(cfg.tunnel_port()), clients)
    }

    /// After another tunnel port (of this site, or of a client) the test
    /// whether a client tunnel runs direct starts anew: through NAT until
    /// then, which always works (the old result was for the old port).
    fn retest_moved(&mut self, before: &(Option<u16>, BTreeMap<SiteId, u16>)) {
        let (own, clients) = self.tunnel_ports();
        if before.0.is_some() && own != before.0 && self.runtime.uplink_direct {
            self.runtime.uplink_direct = false;
            self.events.info(
                "The tunnel port of this site changed: the tunnel to its server runs through NAT until the test finds it reached directly again",
            );
        }
        for (id, port) in clients {
            if before.1.get(&id).is_some_and(|p| *p != port)
                && self.runtime.direct.remove(&id).is_some()
            {
                let label = self.peer_label(id);
                self.events.emit(
                    Level::Info,
                    Some(&label),
                    format!(
                        "Client \"{label}\" uses tunnel port {port} now: its tunnel runs through NAT until its test finds it reached directly again"
                    ),
                );
            }
        }
    }

    /// A direct peer says in its probes which ports it uses now: they count
    /// at once (its entry in the network follows with the sync, after the
    /// change is confirmed there).
    async fn peer_ports(&mut self, peer: SiteId, ports: wire2::Ports) {
        let Some(cfg) = &self.config else { return };
        if !self.direct_peers().contains_key(&peer) {
            return;
        }
        let effective = |r: &Runtime| {
            (
                r.control_port_of(&cfg.network, peer),
                r.tunnel_port_of(&cfg.network, peer),
            )
        };
        let listed = (
            cfg.network.control_port_of(peer),
            cfg.network.tunnel_port_of(peer),
        );
        let now = (ports.control, ports.tunnel);
        let before = effective(&self.runtime);
        let old_tunnel_ports = self.tunnel_ports();
        self.runtime.peer_ports.insert(peer, now);
        if before == now {
            return;
        }
        let label = self.peer_label(peer);
        if now != listed {
            self.events.emit(
                Level::Info,
                Some(&label),
                format!(
                    "Site \"{label}\" uses control port {} and tunnel port {} now; this site follows at once",
                    now.0, now.1
                ),
            );
        } else {
            debug!("\"{label}\" uses the ports of its entry again");
        }
        self.retest_moved(&old_tunnel_ports);
        self.publish();
        self.reconcile().await;
    }

    /// Notes the address given to the probes and the sync: after another
    /// control port the old one answers on (see [`Self::retire_former_binds`]).
    fn follow_bind(&mut self, bind: Option<SocketAddrV4>) {
        let Some(new) = bind else {
            self.former_binds.clear();
            self.last_bind = None;
            return;
        };
        if let Some(old) = self.last_bind
            && old.port() != new.port()
        {
            self.former_binds.retain(|(a, _)| *a != old);
            self.former_binds.push((old, Instant::now()));
            if self.former_binds.len() > MAX_FORMER {
                self.former_binds.remove(0);
            }
            self.events.info(format!(
                "The control port of this site is {} now; the old one ({}) answers until every peer uses the new one",
                new.port(),
                old.port()
            ));
        }
        // Never on a port this site takes now: its control port, its tunnel
        // port and the one above (an address change keeps the port).
        let tunnel = self.config.as_ref().map(Config::tunnel_port);
        let taken = |port: u16| {
            port == new.port() || tunnel.is_some_and(|t| port == t || port == t.saturating_add(1))
        };
        self.former_binds.retain(|(a, _)| !taken(a.port()));
        self.last_bind = Some(new);
    }

    /// A former control port is closed once every direct peer has sent a
    /// request to the new one since: no peer probes it any more. One that
    /// is off keeps it open (it finds this site there when it comes back).
    fn retire_former_binds(&mut self) {
        if self.former_binds.is_empty() {
            return;
        }
        let peers: Vec<SiteId> = self.direct_peers().into_keys().collect();
        let Ok(table) = self.probes.read() else {
            return;
        };
        let moved = |since: Instant| {
            peers.iter().all(|p| {
                table
                    .get(p)
                    .and_then(|e| e.requested_at)
                    .is_some_and(|at| at > since.into_std())
            })
        };
        // A port another network of this box takes now is its own.
        let others = self.host.ports_of_others(&self.network);
        let before = self.former_binds.len();
        self.former_binds
            .retain(|(addr, since)| !moved(*since) && !others.contains(&addr.port()));
        drop(table);
        if self.former_binds.len() != before {
            debug!("Every peer uses the control port of this site now");
            self.publish();
        }
    }

    /// Reads where the tunnel packets of the clients come from (the map the
    /// BPF programs of the uplinks fill, see `wanderlan_core::sys::nft_ip`)
    /// and points their tunnels there. Often while a client tunnel waits for
    /// its endpoint, rarely once all are known.
    async fn learn_endpoints(&mut self) {
        let Some(desired) = self.derived().desired else {
            return;
        };
        if desired.learn.rules.is_empty() || Instant::now() < self.learn_next {
            if desired.learn.rules.is_empty() && !self.runtime.endpoints.is_empty() {
                self.runtime.endpoints.clear();
                self.endpoint_seen.clear();
            }
            return;
        }
        let seen = match self.sys.learned().await {
            Ok(seen) => seen,
            Err(e) => {
                // (The text names the map; the error only says why.)
                self.error_once(format!(
                    "Cannot read where the clients are (BPF map {}): {}",
                    wanderlan_core::sys::nft_ip::LEARN_MAP,
                    e.source
                ));
                self.learn_next = Instant::now() + LEARN_WAITING;
                return;
            }
        };
        let learned = wanderlan_core::sys::nft_ip::endpoints(&seen, &desired.learn.rules);
        let Some(network) = self.config.as_ref().map(|c| c.network.clone()) else {
            return;
        };
        // The endpoints are named by the tunnels of the clients.
        let clients: Vec<(SiteId, &str)> = desired
            .learn
            .rules
            .iter()
            .filter_map(|r| {
                Some((
                    topology::peer_of(&network, self.tag, &r.client)?.id,
                    r.client.as_str(),
                ))
            })
            .collect();
        let mut endpoints = BTreeMap::new();
        for (peer, tunnel) in &clients {
            // A client with a key proves where it is with a challenge first
            // (empty after every start): a keepalive proves nothing.
            let control = match self.control_endpoints.get(peer) {
                Some(at) => wanderlan_core::nat::Control::At(*at.ip()),
                None if self.peer_keys.contains_key(peer) => {
                    wanderlan_core::nat::Control::Unconfirmed
                }
                None => wanderlan_core::nat::Control::Unknown,
            };
            let of_client = learned.get(*tunnel).map_or(&[][..], Vec::as_slice);
            match wanderlan_core::nat::choose_endpoint(of_client, control) {
                Ok(addr) => {
                    endpoints.insert(*peer, addr);
                    if let Some(at) = of_client
                        .iter()
                        .find(|l| l.addr == addr)
                        .and_then(|l| Instant::now().checked_sub(l.age))
                    {
                        self.endpoint_seen.insert(*peer, at);
                    }
                }
                Err(wanderlan_core::nat::NatProblem::OtherAddress(ip)) => {
                    self.error_once(format!(
                        "The tunnel packets of client \"{}\" come from {ip}, its control traffic from another address; not used",
                        network.label(*peer)
                    ));
                }
                // Nothing learned (yet, or expired), or not proven yet (the
                // client answers a challenge within seconds): the last
                // endpoint stays, also the one a tunnel that ran before the
                // start kept.
                Err(
                    problem @ (wanderlan_core::nat::NatProblem::Nothing
                    | wanderlan_core::nat::NatProblem::Unconfirmed),
                ) => {
                    if problem == wanderlan_core::nat::NatProblem::Unconfirmed {
                        debug!(
                            "Client \"{}\" has not answered a challenge yet; its tunnel packets are not followed until then",
                            network.label(*peer)
                        );
                    }
                    if let Some(addr) = self.runtime.endpoints.get(peer) {
                        endpoints.insert(*peer, *addr);
                    }
                }
            }
        }
        self.endpoint_seen
            .retain(|peer, _| endpoints.contains_key(peer));
        // Often only while a client that answers waits for its endpoint (one
        // that is gone for days is not looked for every few seconds).
        let answers = |client: SiteId| {
            self.probes
                .read()
                .ok()
                .and_then(|t| t.get(&client).and_then(|p| p.last_reply_at))
                .is_some_and(|at| at.elapsed() < ALIVE_WINDOW)
        };
        let waiting = clients
            .iter()
            .any(|(peer, _)| !endpoints.contains_key(peer) && answers(*peer));
        self.learn_next = Instant::now() + if waiting { LEARN_WAITING } else { LEARN_KNOWN };
        if endpoints != self.runtime.endpoints {
            for (client, addr) in &endpoints {
                if self.runtime.endpoints.get(client) != Some(addr) {
                    let name = network.label(*client);
                    self.events.emit(
                        Level::Info,
                        Some(&name),
                        format!("The tunnel packets of client \"{name}\" come from {addr}"),
                    );
                }
            }
            self.runtime.endpoints = endpoints;
            self.reconcile().await;
        }
    }

    /// Housekeeping: automatic confirmation of synced changes, sync retries.
    async fn every_second(&mut self) {
        // Settings of RPS for a measurement that ran out.
        crate::tuning::expire_leases();
        // The shapers lifted for a measurement come back.
        let back = self.lifts.expired(Instant::now());
        if !back.is_empty() {
            for peer in &back {
                self.runtime.unshaped.remove(peer);
            }
            if self.shaping() {
                self.reconcile().await;
            }
        }
        // A peer that stopped measuring (gone, restarted).
        for (t, news) in self.tuning.values_mut() {
            if t.state == api::TuningState::Running && t.by_peer && news.elapsed() > TUNING_SILENT {
                t.state = api::TuningState::Failed;
                t.since_ms = history::now_ms();
                t.error = Some("the peer stopped measuring".into());
            }
        }
        if self.reload_wanted && self.pending.is_none() {
            self.reload_wanted = false;
            self.reload_files().await;
        }
        match self.invites.expire(now_secs()) {
            Ok(gone) => {
                for code in gone {
                    self.events
                        .info(format!("Invitation {} expired", api::code_start(&code)));
                }
            }
            Err(e) => self.error_once(format!("{e:#}")),
        }
        self.learn_endpoints().await;
        self.retire_former_binds();
        if let Some(p) = &self.pending
            && let ChangeSource::Sync { peer } = &p.source
        {
            let since = p.applied_at;
            let source = peer.clone();
            let peers = self.direct_peers();
            let reachable = self.probes.read().ok().and_then(|t| {
                t.iter()
                    .filter(|(name, _)| peers.contains_key(*name))
                    .find(|(_, pp)| pp.last_reply_at.is_some_and(|r| r > since))
                    .map(|(name, _)| *name)
            });
            let reachable = reachable.map(|id| self.peer_label(id));
            if let Some(via) = reachable {
                match self.confirm(false) {
                    Ok(c) => self.events.emit(
                        Level::Info,
                        Some(&source),
                        format!(
                            "Configuration from \"{source}\" confirmed automatically (peer \"{via}\" is reachable); network revision {}",
                            c.revision
                        ),
                    ),
                    Err(e) => self.error_once(e.message),
                }
            }
        }
        if let Some(p) = &self.pending
            && let ChangeSource::Join { site } = &p.source
            && let Some(joined) = p.peer
        {
            let since = p.applied_at;
            let site = site.clone();
            let up = self.probes.read().ok().is_some_and(|t| {
                t.get(&joined)
                    .and_then(|pp| pp.last_reply_at)
                    .is_some_and(|r| r > since)
            });
            if up {
                match self.confirm(false) {
                    Ok(c) => self.events.emit(
                        Level::Info,
                        Some(&site),
                        format!(
                            "Site \"{site}\" joined the network; network revision {}",
                            c.revision
                        ),
                    ),
                    Err(e) => self.error_once(e.message),
                }
            }
        }
        self.maybe_sync();
    }

    /// Fetches a newer network from a peer, if one announces it: from a server
    /// or the uplink (replacing the own network), otherwise the changes of a
    /// client (merged into the own network).
    fn maybe_sync(&mut self) {
        if self.pending.is_some() || self.fetching || self.reload_wanted {
            return;
        }
        let Some(confirmed) = &self.confirmed else {
            return;
        };
        let me = confirmed.self_id();
        let ours = match self.derived().confirmed {
            Some(v) => v,
            None => Version::of(&confirmed.network),
        };
        let tunnels: Vec<(SiteId, TunnelKind)> = topology::tunnels_for(&confirmed.network, me)
            .into_iter()
            .map(|t| (t.peer.id, t.kind))
            .collect();
        let now = Instant::now();
        let table = self.probes.read().map(|t| t.clone()).unwrap_or_default();
        let rejected = self.rejected.active(now);
        let mut upstream: Vec<(SiteId, Version)> = Vec::new();
        let mut client_changes: Option<(SiteId, Version)> = None;
        let mut adopt: Option<(SiteId, u64)> = None;
        let mut resync: Option<SiteId> = None;
        let mut push: Option<SiteId> = None;
        let mut nudge: Option<(SiteId, u64)> = None;
        let mut in_sync_again: Vec<SiteId> = Vec::new();
        // A change of this site (or of its clients) the uplink may not have.
        let unsent = self.own_change_up || !self.relayed.is_empty();
        for (name, kind) in &tunnels {
            let Some(probe) = table.get(name) else {
                continue;
            };
            let Some(announce) = probe.announce else {
                continue;
            };
            // A configuration that could not be applied here is settled
            // once the peer has another one, or ours: its pause ends (once;
            // a failure after that pauses again).
            if self.sync_failed.get(name).is_some_and(|f| {
                f.revision != announce.revision
                    || fingerprint_hex(&announce.fingerprint) == ours.fingerprint
            }) {
                self.sync_failed.remove(name);
                self.fetch_backoff.remove(name);
            }
            if self.fetch_backoff.get(name).is_some_and(|t| *t > now) {
                continue;
            }
            // A revision that no network.toml can hold, or a jump far
            // ahead (written by hand somewhere), is not adopted.
            if announce.revision > config::MAX_REVISION
                || announce.revision > ours.revision.saturating_add(config::MAX_REVISION_STEP)
            {
                continue;
            }
            let theirs = Version {
                revision: announce.revision,
                fingerprint: fingerprint_hex(&announce.fingerprint),
            };
            match kind {
                TunnelKind::Server | TunnelKind::Uplink
                    if theirs.fingerprint == ours.fingerprint =>
                {
                    // Same content, only a newer revision number: no fetch.
                    if theirs.revision > ours.revision && adopt.is_none() {
                        adopt = Some((*name, theirs.revision));
                    }
                    if *kind == TunnelKind::Uplink {
                        self.diverged_since = None;
                        // The uplink has what this site passed on.
                        self.relayed.clear();
                        self.own_change_up = false;
                    }
                }
                _ if rejected.contains(&theirs.fingerprint) => {}
                TunnelKind::Server => upstream.push((*name, theirs)),
                // The uplink has the last word on what this site knows, after
                // it got what this site changed (for a while: one that does
                // not answer pushes does not hold the sync up).
                TunnelKind::Uplink if theirs.revision > ours.revision => {
                    self.diverged_since = None;
                    let since = *self.push_first_since.get_or_insert(now);
                    let first = unsent
                        && self.peer_keys.contains_key(name)
                        && probe.reachable
                        && now.duration_since(since) < RESYNC_AFTER;
                    if !first || self.pushed.as_deref() == Some(ours.fingerprint.as_str()) {
                        // Taken over there a moment ago: what it announces
                        // is from before (it confirms the change soon).
                        let taken = self.push_taken.as_ref().is_some_and(|(fp, at)| {
                            *fp == theirs.fingerprint && now.duration_since(*at) < RESYNC_AFTER
                        });
                        if !self.pushing && !taken {
                            upstream.push((*name, theirs));
                        }
                    } else {
                        push = Some(*name);
                    }
                }
                TunnelKind::Uplink => {
                    // A change of this site that the uplink has not taken
                    // over (yet): sent to it at once (its uplink never
                    // fetches from a client with a key), and after a while
                    // ask whether it refused it.
                    let since = *self.diverged_since.get_or_insert(now);
                    if self.peer_keys.contains_key(name)
                        && probe.reachable
                        && self.pushed.as_deref() != Some(ours.fingerprint.as_str())
                    {
                        push = Some(*name);
                    }
                    if probe.reachable && now.duration_since(since) >= RESYNC_AFTER {
                        resync = Some(*name);
                    }
                }
                TunnelKind::Client => {
                    let Some(expected) = self.expected.get(name) else {
                        continue;
                    };
                    if theirs.fingerprint == expected.fingerprint {
                        self.silent_clients.remove(name);
                        // Back in sync only by an announce made after a
                        // refusal: a pushed change arrives before the
                        // client's next probe announces it.
                        if self
                            .refused
                            .get(name)
                            .is_none_or(|r| probe.announced_at.is_some_and(|t| t > r.at))
                        {
                            in_sync_again.push(*name);
                        }
                    } else if theirs.revision < expected.revision {
                        // It fetches its view.
                        self.silent_clients.remove(name);
                    } else if !self.peer_keys.contains_key(name) {
                        if client_changes.is_none() {
                            client_changes = Some((*name, theirs));
                        }
                    } else {
                        // A client with a key sends its changes itself. One
                        // that does not for a while does not know it is a
                        // client here (made one while it was away, it takes
                        // this site for a server): with a revision above its
                        // own it fetches its view (once per network of it).
                        let entry = self
                            .silent_clients
                            .entry(*name)
                            .or_insert_with(|| (theirs.fingerprint.clone(), now, false));
                        if entry.0 != theirs.fingerprint {
                            *entry = (theirs.fingerprint.clone(), now, false);
                        }
                        if !entry.2 && now.duration_since(entry.1) >= NUDGE_AFTER && nudge.is_none()
                        {
                            entry.2 = true;
                            nudge = Some((*name, theirs.revision));
                        }
                    }
                }
            }
        }
        // A client that is in sync again has nothing refused any more.
        let mut republish = false;
        for name in in_sync_again {
            republish |= self.refused.remove(&name).is_some();
        }
        if republish {
            self.publish();
        }
        if let Some((peer, revision)) = adopt {
            self.adopt_revision(peer, revision);
            return;
        }
        if let Some((peer, revision)) = nudge {
            let label = self.peer_label(peer);
            self.events.emit(
                Level::Info,
                Some(&label),
                format!(
                    "Client \"{label}\" has another network (revision {revision}) and does not send it; this site counts its revision on, so that it fetches its view"
                ),
            );
            self.adopt_revision(peer, config::next_revision(revision.max(ours.revision)));
            return;
        }
        if !unsent || !upstream.is_empty() {
            self.push_first_since = None;
        }
        if let Some(peer) = push.filter(|_| {
            !self.pushing && upstream.is_empty() && Instant::now() >= self.push_retry_at
        }) {
            self.push_to(peer, &ours.fingerprint);
        }
        // Not asked while the uplink decides on a push: its answer could be
        // older than its decision. A refusal is fetched right after it.
        if self.pushing {
            resync = None;
        }
        // Newer versions from servers or the uplink first, then changes of
        // a client, then the question whether the uplink refused ours.
        let chosen = sync::choose(
            &ours,
            upstream.iter().map(|(n, v)| (*n, v.clone())),
            &rejected,
        )
        .map(|(n, v)| (n, Some(v), FetchMode::Replace))
        .or_else(|| client_changes.map(|(n, v)| (n, Some(v), FetchMode::Merge)))
        .or_else(|| resync.map(|n| (n, None, FetchMode::Resync)));
        let Some((peer, version, mode)) = chosen else {
            return;
        };
        let Some(target) = self.control_target(peer) else {
            return;
        };
        let label = self.peer_label(peer);
        match (&mode, version) {
            (FetchMode::Merge, Some(v)) => self.events.emit(
                Level::Info,
                Some(&label),
                format!(
                    "Client \"{label}\" has changes (revision {}, here: {}); fetching them",
                    v.revision, ours.revision
                ),
            ),
            (FetchMode::Resync, _) => {
                // Asked again only after another wait.
                self.diverged_since = Some(now);
                debug!("Asking \"{label}\" whether it took over the change of this site");
            }
            (_, Some(v)) => self.events.emit(
                Level::Info,
                Some(&label),
                format!(
                    "Peer \"{label}\" has network revision {} (here: {}); fetching it",
                    v.revision, ours.revision
                ),
            ),
            (_, None) => {}
        }
        self.fetching = true;
        let inputs = self.inputs.clone();
        // Authenticated where both know each other's identity.
        let keyed = self.own_id().zip(self.peer_keys.get(&peer).cloned());
        tokio::spawn(async move {
            let result = match keyed {
                Some((me, k)) => sync_net::fetch_sync(target, me, k.id, &k.keys).await,
                None => sync_net::fetch(target).await,
            }
            .map_err(|e| format!("{e:#}"));
            let _ = inputs.send(Input::Fetched { peer, mode, result }).await;
        });
    }

    /// Where the daemon of `peer` listens: the control port its probes say
    /// it uses now, else where its authenticated probes come from (it may
    /// just have moved to another port, which this site learns only with
    /// its network), else its control port in the network.
    fn control_target(&self, peer: SiteId) -> Option<SocketAddrV4> {
        let cfg = self.confirmed.as_ref()?;
        let addr = *self.direct_peers().get(&peer)?;
        if let Some((control, _)) = self.runtime.peer_ports.get(&peer) {
            return Some(SocketAddrV4::new(addr, *control));
        }
        let seen = self
            .probes
            .read()
            .ok()
            .and_then(|t| t.get(&peer).and_then(|p| p.control_at))
            .filter(|at| *at.ip() == addr);
        Some(seen.unwrap_or_else(|| SocketAddrV4::new(addr, cfg.network.control_port_of(peer))))
    }

    /// Sends this site's network to its uplink (`SYNC` with a body).
    fn push_to(&mut self, peer: SiteId, fingerprint: &str) {
        let Some(target) = self.control_target(peer) else {
            return;
        };
        let Some(cfg) = &self.confirmed else { return };
        let (Some(me), Some(k)) = (self.own_id(), self.peer_keys.get(&peer).cloned()) else {
            return;
        };
        let text = with_base(render_network_wire(&cfg.network), &self.ancestry);
        self.pushing = true;
        self.pushed = Some(fingerprint.to_string());
        debug!(
            "Sending the changes of this site to \"{}\"",
            self.peer_label(peer)
        );
        let inputs = self.inputs.clone();
        tokio::spawn(async move {
            let result = sync_net::push_sync(target, me, k.id, &k.keys, &text)
                .await
                .map_err(|e| format!("{e:#}"));
            let _ = inputs.send(Input::Pushed { peer, result }).await;
        });
    }

    /// Remembers a fingerprint that is not fetched again for a while.
    fn reject(&mut self, fingerprint: String) {
        self.rejected.insert(fingerprint, Instant::now(), false);
    }

    /// The highest revision a server peer or the uplink announces (within a
    /// step of the confirmed one).
    fn upstream_revision(&self) -> u64 {
        let Some(cfg) = &self.confirmed else {
            return 0;
        };
        let limit = cfg
            .network
            .revision
            .saturating_add(config::MAX_REVISION_STEP);
        let upstream: BTreeSet<SiteId> = topology::tunnels_for(&cfg.network, cfg.self_id())
            .into_iter()
            .filter(|t| matches!(t.kind, TunnelKind::Server | TunnelKind::Uplink))
            .map(|t| t.peer.id)
            .collect();
        self.probes.read().map_or(0, |t| {
            t.iter()
                .filter(|(id, p)| p.reachable && upstream.contains(*id))
                .filter_map(|(_, p)| p.announce.map(|a| a.revision))
                .filter(|r| *r <= limit)
                .max()
                .unwrap_or(0)
        })
    }

    /// Edits of the files not applied yet are kept aside before the daemon
    /// writes them again (not those of a change from the files waiting for
    /// confirmation: they are what is written).
    fn keep_edits(&mut self) {
        if self.paths.marker_exists() {
            return;
        }
        match self.paths.keep_edits() {
            Ok(kept) if kept.is_empty() => {}
            Ok(kept) => {
                let kept: Vec<String> = kept.iter().map(|p| p.display().to_string()).collect();
                self.events.warn(format!(
                    "The configuration files were edited, but the edit was not applied; a confirmed change replaces them, the edit is kept in {} (to apply it, merge it into the files and run `wanderlan apply`)",
                    kept.join(", ")
                ));
            }
            Err(e) => self.events.error(format!("{e:#}")),
        }
    }

    /// The files as edited by hand while a change waited (made from
    /// `previous`, the SIGHUP waits): that edit put onto the change `now`,
    /// what the files are to hold for that SIGHUP. `now` itself if they
    /// hold `previous` (in another form); `None` if the edit does not go
    /// together with the change (it is kept aside then).
    fn edit_onto(&self, previous: Option<&Config>, now: &Config) -> Option<Config> {
        let previous = previous?;
        let (network, local) = self.paths.read().ok()?;
        let Ok((Loaded::Configured(mut edit), _)) =
            self.load_input(&network, &local, Some(&previous.network))
        else {
            return None;
        };
        keep_ids(&previous.network, &mut edit.network, &mut edit.local);
        let mut out = now.clone();
        if config::fingerprint(&edit.network) != config::fingerprint(&previous.network) {
            let m = merge3::merge3(&previous.network, &edit.network, &now.network);
            if !m.conflicts.is_empty() {
                return None;
            }
            out.network = m.network;
            out.network.revision = now.network.revision;
        }
        if edit.local != previous.local {
            wanderlan_core::rename::follow_rekeys(&previous.network, &now.network, &mut edit.local);
            out.local = edit.local;
        }
        let valid = !config::validate(&out.network, Some(&out.local))
            .iter()
            .any(Diagnostic::is_error);
        valid.then_some(out)
    }

    /// Takes over a newer revision number with the same content, without a
    /// fetch, an apply or a countdown.
    fn adopt_revision(&mut self, peer: SiteId, revision: u64) {
        let Some(mut cfg) = self.confirmed.clone() else {
            return;
        };
        cfg.network.revision = revision;
        self.keep_edits();
        if let Err(e) = self.paths.write_confirmed(&cfg) {
            let message = format!("cannot write the configuration files: {e:#}");
            if self.last_repeated.as_deref() != Some(message.as_str()) {
                warn!("{message}");
                self.last_repeated = Some(message);
            }
            return;
        }
        debug!(
            "Peer \"{}\" has revision {revision} with the same content; taken over",
            self.peer_label(peer)
        );
        self.follow_lineage(&cfg.network, None);
        self.confirmed = Some(cfg.clone());
        self.set_config(Some(cfg));
    }

    async fn fetched(&mut self, peer: SiteId, mode: FetchMode, result: Result<String, String>) {
        self.fetching = false;
        let text = match result {
            Ok(t) => t,
            Err(e) => {
                self.fetch_backoff
                    .insert(peer, Instant::now() + FETCH_BACKOFF);
                let label = self.peer_label(peer);
                self.events.emit(
                    Level::Warn,
                    Some(&label),
                    format!("Cannot fetch the configuration from \"{label}\": {e}"),
                );
                return;
            }
        };
        // A change was applied here meanwhile: fetched again once it is
        // confirmed or rolled back (taking it over now would only fail, after
        // telling that it replaces that change).
        if self.pending.is_some() {
            return;
        }
        self.take_over(peer, mode, text).await;
    }

    /// A client pushed its network: taken over like a fetched one (what the
    /// client may change), if nothing else is pending.
    async fn pushed_to_us(&mut self, peer: SiteId, text: String) -> sync_net::PushAnswer {
        let now = Instant::now();
        // Busy (tried again later), or no client with a key: the text is not
        // read at all.
        if self.pending.is_some() || self.fetching {
            return sync_net::PushAnswer::Busy;
        }
        if !self.peer_keys.contains_key(&peer) {
            return sync_net::PushAnswer::Refused("not a client with a key".into());
        }
        // A refused change comes again every few seconds: the same answer
        // at once, without reading it, warning or publishing again.
        let hash = {
            use std::hash::{Hash as _, Hasher as _};
            let mut hasher = std::hash::DefaultHasher::new();
            text.hash(&mut hasher);
            hasher.finish()
        };
        let len = text.len();
        if let Some((h, l, reason, at)) = self.refused_push.get(&peer)
            && (*h, *l) == (hash, len)
            && now.duration_since(*at) < REJECT_TTL
        {
            return sync_net::PushAnswer::Refused(reason.clone());
        }
        let answer = self.take_pushed(peer, text, now).await;
        if let sync_net::PushAnswer::Refused(reason) = &answer {
            self.refused_push
                .insert(peer, (hash, len, reason.clone(), now));
        }
        answer
    }

    /// The rest of [`Self::pushed_to_us`]: the text is read.
    async fn take_pushed(
        &mut self,
        peer: SiteId,
        text: String,
        now: Instant,
    ) -> sync_net::PushAnswer {
        // Another change than the one that could not be applied: no pause.
        let pushed = config::parse_network(&text).ok().and_then(|p| p.network);
        let other = match (self.sync_failed.get(&peer), &pushed) {
            (Some(failed), Some(network)) => failed.revision != network.revision,
            _ => false,
        };
        if other {
            self.sync_failed.remove(&peer);
            self.fetch_backoff.remove(&peer);
        }
        // The last attempt failed a moment ago (tried again later).
        if self.fetch_backoff.get(&peer).is_some_and(|t| *t > now) {
            return sync_net::PushAnswer::Busy;
        }
        // A change rolled back or refused here is not taken over again.
        if let Some(network) = pushed
            && self
                .rejected
                .active(now)
                .contains(&config::fingerprint(&network))
        {
            let reason = self.refused.get(&peer).map_or_else(
                || "it was rolled back or refused here".to_string(),
                |r| r.reason.clone(),
            );
            return sync_net::PushAnswer::Refused(reason);
        }
        let label = self.peer_label(peer);
        self.events.emit(
            Level::Info,
            Some(&label),
            format!("Client \"{label}\" sent changes"),
        );
        // It is not silent.
        self.silent_clients.remove(&peer);
        match self.take_over(peer, FetchMode::Merge, text).await {
            TakeOver::Applied => sync_net::PushAnswer::Ok,
            TakeOver::Refused(reason) => sync_net::PushAnswer::Refused(reason),
            // Sent again soon.
            TakeOver::Failed(why) => {
                debug!("The change of client \"{label}\" is not applied now: {why}");
                sync_net::PushAnswer::Busy
            }
        }
    }

    /// A change of client `peer` is not taken over: the client learns why
    /// (in the answer to its push, with its next fetch).
    fn refuse_client(
        &mut self,
        peer: SiteId,
        fingerprint: Option<String>,
        reason: String,
    ) -> TakeOver {
        if let Some(fingerprint) = &fingerprint {
            self.reject(fingerprint.clone());
        }
        let label = self.peer_label(peer);
        self.events.emit(
            Level::Warn,
            Some(&label),
            format!("Not taking over the changes of client \"{label}\": {reason}"),
        );
        self.refused.insert(
            peer,
            Refusal {
                reason: reason.clone(),
                fingerprint: fingerprint.clone(),
                at: std::time::Instant::now(),
            },
        );
        self.publish();
        TakeOver::Refused(reason)
    }

    /// The uplink answered the push of this site's network.
    fn push_answered(&mut self, peer: SiteId, result: Result<sync_net::PushAnswer, String>) {
        self.pushing = false;
        let id = peer;
        let peer = self.peer_label(peer);
        match result {
            Ok(sync_net::PushAnswer::Ok) => {
                debug!("\"{peer}\" took over the change of this site");
                let announced = self.probes.read().ok().and_then(|t| {
                    let a = t.get(&id)?.announce?;
                    Some(fingerprint_hex(&a.fingerprint))
                });
                self.push_taken = announced.map(|fp| (fp, Instant::now()));
            }
            // Pushed again soon.
            // Pushed again in a moment (not every second while it is busy).
            Ok(sync_net::PushAnswer::Busy) => {
                self.pushed = None;
                self.push_retry_at = Instant::now() + PUSH_RETRY;
            }
            // The uplink's view says why (`refused`): fetched at once, its
            // configuration applies again.
            Ok(sync_net::PushAnswer::Refused(reason)) => {
                debug!("\"{peer}\" refused the change of this site: {reason}");
                self.push_refused = self.pushed.clone().map(|fp| (fp, reason.clone()));
                self.diverged_since = Instant::now().checked_sub(RESYNC_AFTER);
            }
            Err(e) => {
                self.pushed = None;
                self.push_retry_at = Instant::now() + PUSH_RETRY;
                self.events.emit(
                    Level::Warn,
                    Some(&peer),
                    format!("Cannot send the changes of this site to \"{peer}\": {e}"),
                );
            }
        }
    }

    /// True if this site is a client (it has an uplink).
    fn has_uplink(&self) -> bool {
        self.confirmed
            .as_ref()
            .and_then(Config::self_site)
            .is_some_and(|s| s.uplink.is_some())
    }

    /// Why the uplink refused this site's change (its view says so, or its
    /// answer to the push did): none if it refused another network than
    /// this site has now (it changed again since, that one is sent).
    fn refusal_of_ours(&self, text: &str) -> Option<String> {
        let ours = self
            .confirmed
            .as_ref()
            .map(|c| config::fingerprint(&c.network));
        // The answer to the push counts too.
        let answered = || {
            self.push_refused
                .as_ref()
                .filter(|(fp, _)| Some(fp) == ours.as_ref())
                .map(|(_, reason)| reason.clone())
        };
        let Some(reason) = refusal(text) else {
            return answered();
        };
        match header(text, REFUSED_FP_MARKER) {
            Some(fp) if Some(fp.trim()) != ours.as_deref() => answered(),
            _ => Some(reason.to_string()),
        }
    }

    /// The uplink refused the change of this site: its configuration
    /// applies again.
    fn uplink_refused(&mut self, peer: &str, reason: &str) {
        self.events.emit(
            Level::Warn,
            Some(peer),
            format!(
                "The change of this site was not taken over by \"{peer}\": {reason}; its configuration applies again"
            ),
        );
        self.sync_problem = Some(format!(
            "Your change was not taken over by \"{peer}\": {reason}"
        ));
        self.diverged_since = None;
        self.push_refused = None;
        // Only changes of its clients in it: refused here too, so they are
        // not merged and passed on again (they learn why). With a change of
        // its own in it the refusal may be about that one: the clients'
        // changes are passed on again by themselves.
        let relayed = std::mem::take(&mut self.relayed);
        if !std::mem::take(&mut self.own_change_up) {
            for (client, fingerprint) in relayed {
                self.refuse_client(
                    client,
                    Some(fingerprint),
                    format!("\"{peer}\" refused it: {reason}"),
                );
            }
        }
    }

    /// A newer network of a server (`theirs`, made from `ancestry`) and a
    /// change of this site it lacks: put together (`Some`), or why not
    /// (`Err`: this site's change is lost). `None`: nothing of this site is
    /// lost. A client takes what its uplink has (it sent its changes first).
    fn concurrent(
        &self,
        theirs: &Network,
        ancestry: &Ancestry,
        local: &config::Local,
    ) -> Result<Option<merge3::Merge3>, String> {
        let Some(ours) = &self.confirmed else {
            return Ok(None);
        };
        if self.has_uplink() {
            return Ok(None);
        }
        let own = self.own_change.as_deref() == Some(config::fingerprint(&ours.network).as_str());
        match merge3::on_replace(
            (&ours.network, &self.ancestry),
            own,
            &self.known,
            (theirs, ancestry),
        ) {
            merge3::Replace::Take => Ok(None),
            merge3::Replace::Loses => Err(if ancestry.is_empty() {
                "it does not tell what it was made from".to_string()
            } else {
                "where both started from is not known here (any more)".to_string()
            }),
            merge3::Replace::Merged(m) => {
                // The change of this site (with what it took over from the
                // sites below it) must be one they may make in theirs too,
                // and both together must make a network.
                policy::check_relayed(theirs, &m.network, ours.self_id())?;
                if let Some(e) = config::validate(&m.network, Some(local))
                    .into_iter()
                    .find(Diagnostic::is_error)
                {
                    return Err(format!("together they are not valid: {}", e.message));
                }
                Ok(Some(m))
            }
        }
    }

    /// The change of this site that a newer network replaces: kept in a
    /// file next to `network.toml`, with a warning.
    fn keep_lost(&mut self, peer: &str, why: &str) {
        let Some(ours) = &self.confirmed else { return };
        let path = self
            .paths
            .network()
            .with_extension(format!("toml.lost-{}", ours.network.revision));
        let kept = match std::fs::write(&path, render_network(&ours.network)) {
            Ok(()) => format!("it is kept in {}", path.display()),
            Err(e) => format!("it could not be kept ({e})"),
        };
        self.events.emit(
            Level::Warn,
            Some(peer),
            format!(
                "The newer configuration from \"{peer}\" replaces a change made here that it does not have ({why}); {kept}"
            ),
        );
    }

    /// Takes over a network from `peer` (fetched, or pushed by a client).
    async fn take_over(&mut self, id: SiteId, mode: FetchMode, text: String) -> TakeOver {
        let Some(local) = self.confirmed.as_ref().map(|c| c.local.clone()) else {
            return TakeOver::Failed("this site is not configured".into());
        };
        let peer = self.peer_label(id);
        // A name the text does not have (the view of a client lacks the
        // sites it does not see) is one this site knows.
        let context = self.confirmed.as_ref().map(|c| c.network.clone());
        let parsed = match config::parse_network_in(&text, context.as_ref()) {
            Ok(p) => p.network,
            Err(diags) => {
                let msg = diags.first().map_or_else(String::new, ToString::to_string);
                if mode == FetchMode::Merge {
                    return self.refuse_client(id, None, format!("it cannot be read: {msg}"));
                }
                self.events.emit(
                    Level::Warn,
                    Some(&peer),
                    format!("The configuration from \"{peer}\" cannot be read: {msg}"),
                );
                self.fetch_backoff
                    .insert(id, Instant::now() + FETCH_BACKOFF);
                return TakeOver::Failed(msg);
            }
        };
        let Some(network) = parsed else {
            if mode == FetchMode::Merge {
                return self.refuse_client(id, None, "it is empty".into());
            }
            // Nothing in it (e.g. only comments): not again every second.
            self.fetch_backoff
                .insert(id, Instant::now() + FETCH_BACKOFF);
            return TakeOver::Failed("empty".into());
        };
        let fingerprint = config::fingerprint(&network);
        // As the peer announces it (a merge or an identity claimed here
        // gives the result another one).
        let announced = network.revision;
        let mut lineage = None;
        let network = match mode {
            FetchMode::Merge => {
                let Some(own) = self.confirmed.as_ref().map(|c| c.network.clone()) else {
                    return TakeOver::Failed("this site is not configured".into());
                };
                // Changed from an older view than the client gets now: its
                // changes onto the current one.
                let network = match merge3::rebase_view(
                    &self.known,
                    &own,
                    id,
                    &network,
                    &ancestry_of(&text),
                ) {
                    Some(m) => {
                        if !m.conflicts.is_empty() {
                            self.events.emit(
                                Level::Warn,
                                Some(&peer),
                                format!(
                                    "Client \"{peer}\" changed an older state of the network; where it changed what was changed here meanwhile, this site's is kept: {}",
                                    m.conflicts.join(", ")
                                ),
                            );
                        }
                        m.network
                    }
                    None => network,
                };
                match view::merge(&own, &network, id) {
                    Ok(merged) => {
                        for (_, old, new) in wanderlan_core::rename::renames(&own, &merged.network)
                        {
                            self.events.emit(
                                Level::Info,
                                Some(&new),
                                format!("Site \"{old}\" is now called \"{new}\""),
                            );
                        }
                        merged.network
                    }
                    Err(e) => return self.refuse_client(id, Some(fingerprint), e),
                }
            }
            FetchMode::Resync => {
                let Some(reason) = self.refusal_of_ours(&text) else {
                    // Not refused: the uplink may still take it over. A
                    // change for an uplink with a key is sent again (it may
                    // have forgotten a refusal, e.g. by a restart).
                    self.pushed = None;
                    return TakeOver::Applied;
                };
                self.uplink_refused(&peer, &reason);
                network
            }
            FetchMode::Replace => {
                // Fetched because it was announced newer: what came must be.
                let ours = self.confirmed.as_ref().map(|c| Version::of(&c.network));
                if ours.is_some_and(|o| !Version::of(&network).is_newer_than(&o)) {
                    debug!("The configuration fetched from \"{peer}\" is not newer; not used");
                    self.fetch_backoff
                        .insert(id, Instant::now() + FETCH_BACKOFF);
                    return TakeOver::Applied;
                }
                // The uplink refused what this site sent: it learns why.
                if self.has_uplink()
                    && let Some(reason) = self.refusal_of_ours(&text)
                {
                    self.uplink_refused(&peer, &reason);
                }
                // What the uplink has now replaces what this site passed on.
                self.relayed.clear();
                self.own_change_up = false;
                self.push_first_since = None;
                let theirs = ancestry_of(&text);
                lineage = Some(Lineage {
                    source: fingerprint.clone(),
                    ancestry: theirs.clone(),
                    own: false,
                });
                // Another server changed it while this site did: both
                // changes, else this site's is kept aside.
                match self.concurrent(&network, &theirs, &local) {
                    Ok(None) => network,
                    Ok(Some(m)) => {
                        let ours_fp = self
                            .confirmed
                            .as_ref()
                            .map(|c| config::fingerprint(&c.network))
                            .unwrap_or_default();
                        lineage = Some(Lineage {
                            source: config::fingerprint(&m.network),
                            ancestry: Ancestry::joined(
                                (&fingerprint, &theirs),
                                (&ours_fp, &self.ancestry),
                            ),
                            own: true,
                        });
                        let mut text = format!(
                            "\"{peer}\" and this site changed the network at the same time; both changes are kept"
                        );
                        if !m.conflicts.is_empty() {
                            text.push_str(&format!(
                                "; where both changed the same, \"{peer}\"'s is kept: {}",
                                m.conflicts.join(", ")
                            ));
                        }
                        self.events.emit(Level::Warn, Some(&peer), text);
                        m.network
                    }
                    Err(why) => {
                        self.keep_lost(&peer, &why);
                        network
                    }
                }
            }
        };
        let previous = self.confirmed.as_ref().map(|c| c.network.clone());
        // This site's own name back: its change was refused (Resync), or the
        // uplink's newer network does not have the rename yet.
        let me = self.confirmed.as_ref().map(Config::self_id);
        let taken_back = mode == FetchMode::Resync
            || self.renamed_from.as_deref().is_some_and(|old| {
                me.and_then(|me| network.site(me))
                    .is_some_and(|s| s.name == old)
            });
        match sync::accept(
            network,
            &local,
            previous.as_ref(),
            taken_back,
            self.own_id(),
        ) {
            Err(e) if mode == FetchMode::Merge => {
                self.refuse_client(id, Some(fingerprint), e.to_string())
            }
            Err(e) => {
                self.rejected.insert(fingerprint, Instant::now(), true);
                self.events.emit(
                    Level::Warn,
                    Some(&peer),
                    format!("Not using the configuration from \"{peer}\": {e}"),
                );
                TakeOver::Failed(e.to_string())
            }
            Ok(cfg) => {
                if mode == FetchMode::Merge {
                    self.refused.remove(&id);
                }
                let source = ChangeSource::Sync { peer: peer.clone() };
                self.next_lineage = lineage;
                let revision = announced;
                let result = self.apply(cfg, source, Some(id), None, None, false).await;
                // What was announced is rejected too on a rollback (an
                // identity claimed here makes the result differ from it).
                if result.is_ok()
                    && let Some(p) = &mut self.pending
                {
                    p.announced = Some(fingerprint.clone());
                }
                // A client's change this site passes on to its own uplink.
                let has_uplink = self
                    .confirmed
                    .as_ref()
                    .and_then(|c| c.self_site())
                    .is_some_and(|s| s.uplink.is_some());
                if result.is_ok() && mode == FetchMode::Merge && has_uplink {
                    self.relayed.insert(id, fingerprint.clone());
                }
                if let Err(e) = result {
                    // Possibly transient (e.g. a busy kernel): again later,
                    // the same one less and less often (every try changes
                    // the box and takes it back).
                    let failed = self.sync_failed.entry(id).or_insert(SyncFailed {
                        revision,
                        why: String::new(),
                        failures: 0,
                    });
                    if failed.revision != revision {
                        failed.revision = revision;
                        failed.failures = 0;
                    }
                    let news = failed.failures == 0 || failed.why != e.message;
                    failed.why.clone_from(&e.message);
                    failed.failures = failed.failures.saturating_add(1);
                    let pause = FETCH_BACKOFF
                        .saturating_mul(1 << failed.failures.saturating_sub(1).min(5))
                        .min(FETCH_BACKOFF_MAX);
                    self.fetch_backoff.insert(id, Instant::now() + pause);
                    let text = format!(
                        "Cannot apply the configuration from \"{peer}\" (revision {revision}): {}; again in {} s",
                        e.message,
                        pause.as_secs()
                    );
                    if news {
                        self.events.emit(Level::Warn, Some(&peer), text);
                    } else {
                        debug!("{text}");
                    }
                    return TakeOver::Failed(e.message);
                }
                self.sync_failed.remove(&id);
                TakeOver::Applied
            }
        }
    }

    // ---- API ---------------------------------------------------------------

    async fn api(&mut self, request: Request) -> Result<serde_json::Value, ApiError> {
        match request {
            Request::Status => to_value(&self.status().await),
            Request::Subscribe => to_value(&self.events.subscribe().0),
            Request::GetConfig => to_value(&self.config_texts()),
            Request::Validate(input) => to_value(&self.validate(&input)),
            Request::Apply(params) => {
                let cfg = self.candidate(&params.config)?;
                let timeout = params.timeout_secs.map(Duration::from_secs);
                let applied = self
                    .apply(
                        cfg,
                        ChangeSource::Local,
                        None,
                        timeout,
                        params.base_revision,
                        false,
                    )
                    .await?;
                to_value(&applied)
            }
            Request::ApplyFiles(params) => {
                let (network, local) = self.paths.read().map_err(api_err)?;
                let cfg = self.candidate(&ConfigInput { network, local })?;
                // An older file (an editor saved what it had open before a
                // change arrived, a backup) would undo the changes since.
                if let Some(c) = &self.confirmed
                    && cfg.network.revision < c.network.revision
                {
                    return Err(ApiError::new(format!(
                        "network.toml has revision {}, the network is at revision {} now (it changed since the file was read, e.g. by another site); edit the current file, or set `revision = {}` in it to apply it anyway",
                        cfg.network.revision, c.network.revision, c.network.revision
                    )));
                }
                let timeout = params.timeout_secs.map(Duration::from_secs);
                let applied = self
                    .apply(cfg, ChangeSource::Local, None, timeout, None, true)
                    .await?;
                to_value(&applied)
            }
            Request::Confirm => to_value(&self.confirm(true)?),
            Request::Rollback => {
                self.rollback("rolled back on request").await?;
                to_value(&Done {})
            }
            Request::Interfaces => to_value(&self.interfaces().await?),
            Request::MacTable => to_value(&self.mac_table().await?),
            Request::VlanTraffic => to_value(&self.vlan_traffic().await?),
            Request::History(params) => to_value(&self.history(params.since_ms)),
            Request::Unblock(params) => {
                // A port, or the site its tunnel leads to.
                let port = if self.runtime.blocked.contains(&params.port) {
                    params.port.clone()
                } else {
                    let site = self
                        .config
                        .as_ref()
                        .map(|c| c.network.find(&params.port).map(|s| self.tunnel_ifname(s)));
                    match site {
                        Some(Ok(port)) => port,
                        Some(Err(_)) | None => {
                            let blocked: Vec<&String> = self.runtime.blocked.iter().collect();
                            return Err(ApiError::new(if blocked.is_empty() {
                                format!(
                                    "{} is not blocked by the loop guard: nothing is",
                                    params.port
                                )
                            } else {
                                format!(
                                    "{} is not blocked by the loop guard (blocked: {})",
                                    params.port,
                                    blocked
                                        .iter()
                                        .map(|p| p.as_str())
                                        .collect::<Vec<_>>()
                                        .join(", ")
                                )
                            }));
                        }
                    }
                };
                if !self.runtime.blocked.remove(&port) {
                    return Err(ApiError::new(format!(
                        "the tunnel to {} ({port}) is not blocked by the loop guard",
                        params.port
                    )));
                }
                self.events
                    .info(format!("{port} was enabled again on request"));
                self.reconcile().await;
                to_value(&Done {})
            }
            Request::ProbeNow => {
                self.generation += 1;
                self.publish();
                to_value(&Done {})
            }
            Request::Invite(mut rules) => {
                let valid = rules.valid_secs.take().unwrap_or(api::INVITE_VALID_SECS);
                let Some(confirmed) = &self.confirmed else {
                    return Err(ApiError::new(
                        "this site is not part of a network yet; set it up first (wanderlan)",
                    ));
                };
                join::check_rules(&confirmed.network, confirmed.self_id(), &rules)
                    .map_err(|e| ApiError::new(format!("the rules cannot be used: {e}")))?;
                let invite = self
                    .invites
                    .create(now_secs(), rules, valid)
                    .map_err(api_err)?;
                let invitation = self.invitation(&invite);
                // The whole code lets a box join: not in the logs.
                let until = if valid == 0 {
                    "until it is used or deleted".to_string()
                } else {
                    format!("for {}", api::duration_words(valid))
                };
                self.events.info(format!(
                    "Invitation {} created, valid {until}",
                    api::code_start(&invite.code)
                ));
                to_value(&invitation)
            }
            Request::Invites => {
                let list: Vec<Invitation> = self
                    .invites
                    .list()
                    .iter()
                    .map(|i| self.invitation(i))
                    .collect();
                to_value(&list)
            }
            Request::DeleteInvite(params) => {
                match self.invites.remove(&params.code).map_err(api_err)? {
                    Some(code) => {
                        self.events
                            .info(format!("Invitation {} was deleted", api::code_start(&code)));
                        to_value(&Done {})
                    }
                    None => Err(ApiError::new(format!(
                        "there is no open invitation {}",
                        params.code
                    ))),
                }
            }
            Request::Join(_) | Request::Speedtest(_) | Request::Perf(_) | Request::Tune(_) => {
                Err(ApiError::new("handled separately"))
            }
            Request::UpnpClose(params) => to_value(&self.upnp_close(params).await?),
            Request::Reset => to_value(&self.reset().await?),
            Request::Networks | Request::AddNetwork(_) | Request::RemoveNetwork(_) => Err(
                ApiError::new("the networks of the box are handled by the daemon itself"),
            ),
        }
    }

    /// An invitation as shown to the user.
    fn invitation(&self, invite: &Invite) -> Invitation {
        let command = self
            .confirmed
            .as_ref()
            .and_then(|c| c.self_site().map(|s| (s.address, c.control_port())))
            .map(|(address, port)| {
                // The same name on the new box is a good guess.
                let net = if self.network == api::DEFAULT_NETWORK {
                    String::new()
                } else {
                    format!("--net {} ", self.network)
                };
                if port == config::DEFAULT_CONTROL_PORT {
                    format!("wanderlan {net}join {address} {}", invite.code)
                } else {
                    format!("wanderlan {net}join {address}:{port} {}", invite.code)
                }
            })
            .unwrap_or_default();
        Invitation {
            code: invite.code.clone(),
            command,
            created_secs: invite.created_secs,
            in_use: self.invites.is_reserved(&invite.code),
            rules: invite.rules.clone(),
            expires_secs: invite.expires_secs(),
        }
    }

    // ---- joining -------------------------------------------------------------

    /// A site asks to join with an invitation of this site: check the code,
    /// add the site (its address is the source of the connection) and answer
    /// with the new network. The change is confirmed as soon as the new site
    /// answers probes, or rolled back after `commit_timeout`.
    async fn admit(&mut self, from: Ipv4Addr, request: JoinRequest) -> JoinReply {
        let error = |message: String| JoinReply::Error { message };
        let now = Instant::now();
        // Addresses without recent failures are forgotten.
        self.join_failures.retain(|_, f| {
            f.back()
                .is_some_and(|t| now.duration_since(*t) <= JOIN_FAILURE_WINDOW)
        });
        let failures = self.join_failures.entry(from).or_default();
        while failures
            .front()
            .is_some_and(|t| now.duration_since(*t) > JOIN_FAILURE_WINDOW)
        {
            failures.pop_front();
        }
        if failures.len() >= JOIN_MAX_FAILURES {
            return error(
                "too many wrong invitation codes from this address; wait a minute".into(),
            );
        }
        if request.protocol != join::PROTOCOL {
            return error(format!(
                "this site (wanderland {}) speaks join protocol {}, not {}; update both sites",
                wanderlan_core::version_line(),
                join::PROTOCOL,
                request.protocol
            ));
        }
        let Some(confirmed) = self.confirmed.clone() else {
            return error("this site is not part of a network".into());
        };
        // A code in use by a join that is still running is no wrong code:
        // not counted, and asked again (that join may fail).
        if self.invites.is_reserved(&request.code) {
            debug!("The site at {from} joins with the invitation another site is joining with");
            return JoinReply::Retry {
                message: "a site is joining with this invitation right now; it works again if that join fails".into(),
            };
        }
        let Some(invite) = self.invites.find_free(&request.code, now_secs()).cloned() else {
            failures.push_back(now);
            self.events.warn(format!(
                "Join attempt from {from} with an unknown or used invitation code"
            ));
            return error("unknown, expired or already used invitation code".into());
        };
        if self.pending.is_some() {
            return JoinReply::Busy;
        }
        let Ok(id) = request.id.parse::<SiteId>() else {
            return error(format!(
                "the joining site sent no valid identity (wanderland {}); update it",
                request.version
            ));
        };
        // An identity that is already a site: the box proves it holds its
        // key (else anyone with an invitation could pose as a site that is
        // down and get its traffic).
        if confirmed.network.site(id).is_some()
            && let Err(reply) = self.check_join_proof(from, id, &request)
        {
            return reply;
        }
        let joiner = join::Joiner {
            name: &request.name,
            name_is_default: request.name_is_default,
            address: from,
            id,
        };
        let alive = self.running_peers();
        let admission = match join::add_site(
            &confirmed.network,
            confirmed.self_id(),
            joiner,
            &alive,
            &invite.rules,
        ) {
            Ok(a) => a,
            // Perhaps just reset: the joiner asks again shortly.
            Err(
                e @ (join::JoinError::StillRunning { .. } | join::JoinError::IdentityInUse { .. }),
            ) => {
                debug!("The site at {from} cannot join yet: {e}");
                return JoinReply::Retry {
                    message: e.to_string(),
                };
            }
            Err(e) => {
                self.events
                    .warn(format!("The site at {from} cannot join: {e}"));
                return error(e.to_string());
            }
        };
        if let Some(old) = admission.took_over {
            self.events.emit(
                Level::Warn,
                Some(&admission.name),
                format!(
                    "A new box ({}) at {from} takes over site \"{}\" from the box that does not answer any more ({})",
                    id.fingerprint(),
                    admission.name,
                    old.fingerprint()
                ),
            );
        }
        let via = confirmed.self_name().to_string();
        // Nothing changes here (the same box at the same place): the code
        // is not used up, the box may still fail to come up.
        if !admission.changed {
            self.events.emit(
                Level::Info,
                Some(&admission.name),
                format!(
                    "Site \"{}\" at {from} joined again with invitation {}; nothing changed, the invitation stays open",
                    admission.name,
                    api::code_start(&invite.code)
                ),
            );
            let network = render_network_wire(&view::view_for(&confirmed.network, admission.site));
            return JoinReply::Ok {
                site: admission.name,
                via,
                network,
            };
        }
        // The new site gets its view of the network only, in the form every
        // version reads.
        let network = render_network_wire(&view::view_for(&admission.network, admission.site));
        let joined = admission.site;
        let site = admission.network.label(joined);
        if !admission.added {
            self.events.emit(
                Level::Info,
                Some(&site),
                format!("Site \"{site}\" joins again through this site and becomes a client of it"),
            );
        }
        let cfg = Config {
            network: admission.network,
            local: confirmed.local.clone(),
        };
        let source = ChangeSource::Join { site: site.clone() };
        match self
            .apply(cfg, source, Some(joined), None, None, false)
            .await
        {
            Ok(_) => {
                self.invites.reserve(&invite.code);
                if let Err(answer) = self.uplink_takes_join().await {
                    let why = match &answer {
                        JoinReply::Error { message } => message.clone(),
                        _ => "the server of this site is busy".into(),
                    };
                    self.events.warn(format!(
                        "Site \"{site}\" at {from} cannot join through this site now: {why}"
                    ));
                    if let Err(e) = self.rollback(&why).await {
                        self.events.error(e.message);
                    }
                    return answer;
                }
                self.events.emit(
                    Level::Info,
                    Some(&site),
                    format!(
                        "Site \"{site}\" at {from} is joining with invitation {}; waiting for it to come up",
                        api::code_start(&invite.code)
                    ),
                );
                JoinReply::Ok { site, via, network }
            }
            Err(e) => error(format!("cannot add the site here: {}", e.message)),
        }
    }

    /// Asks a box that joins with an identity of the network for its proof,
    /// or checks the proof it sent.
    fn check_join_proof(
        &mut self,
        from: Ipv4Addr,
        id: SiteId,
        request: &JoinRequest,
    ) -> Result<(), JoinReply> {
        let now = Instant::now();
        self.join_nonces
            .retain(|_, (_, at)| now.duration_since(*at) < JOIN_PROOF_TIMEOUT);
        // Without an identity (it could not be loaded) no proof can be
        // checked: refused, else anyone with an invitation could pose as a
        // site. (Not counted as a wrong code: the fault is here.)
        let Some(me) = self.identity.clone() else {
            self.events.warn(format!(
                "The box at {from} joins with the identity {} of a site, but this site has no identity to check its proof with",
                id.fingerprint()
            ));
            return Err(JoinReply::Error {
                message: "this site has no identity yet (see its log); it cannot check the identity of the joining box".into(),
            });
        };
        let Some(proof) = &request.proof else {
            let nonce = crate::random::bytes::<16>().map_err(|e| JoinReply::Error {
                message: format!("{e:#}"),
            })?;
            self.join_nonces.insert((from, id), (nonce.to_vec(), now));
            return Err(JoinReply::Prove {
                id: me.id().to_string(),
                nonce: join::to_hex(&nonce),
            });
        };
        // The nonce stays until it expires: the box asks again with the same
        // proof after "busy" or "not yet".
        let valid = self.join_nonces.get(&(from, id)).is_some_and(|(nonce, _)| {
            join::from_hex(&proof.nonce).as_deref() == Some(nonce.as_slice())
                && me.pair(&id).is_some_and(|keys| {
                    join::from_hex(&proof.tag).is_some_and(|tag| {
                        keys.sync_verify(&join::proof_parts(nonce, &request.code), &tag)
                    })
                })
        });
        if valid {
            Ok(())
        } else {
            self.events.warn(format!(
                "The box at {from} claims the identity {} of a site but cannot prove it holds its key",
                id.fingerprint()
            ));
            Err(JoinReply::Error {
                message: "this box could not prove that it holds the key of its identity".into(),
            })
        }
    }

    /// A client that admits a site: its own server takes the change over
    /// at once (it knows the whole network: names, addresses and identities
    /// outside this site's part). The answer for the joining box if not.
    async fn uplink_takes_join(&mut self) -> Result<(), JoinReply> {
        let Some(cfg) = self.config.clone() else {
            return Ok(());
        };
        let Some(up_id) = cfg.self_site().and_then(|s| s.uplink) else {
            return Ok(());
        };
        let up = cfg.network.label(up_id);
        let unreachable = |why: String| JoinReply::Error {
            message: format!("the server of this site (\"{up}\") cannot be asked: {why}"),
        };
        let Some(target) = self.control_target(up_id) else {
            return Err(unreachable("its address is unknown".into()));
        };
        let (Some(me), Some(k)) = (self.own_id(), self.peer_keys.get(&up_id).cloned()) else {
            return Err(unreachable("its identity is not known yet".into()));
        };
        let ancestry = self.confirmed.as_ref().map_or_else(Ancestry::default, |c| {
            self.ancestry.child(&config::fingerprint(&c.network))
        });
        let text = with_base(render_network_wire(&cfg.network), &ancestry);
        // Answered well within the time the joining site waits (and this
        // network waits meanwhile).
        let push = sync_net::push_sync(target, me, k.id, &k.keys, &text);
        let answer = tokio::time::timeout(JOIN_UPLINK_TIMEOUT, push)
            .await
            .unwrap_or_else(|_| Err(anyhow::anyhow!("it did not answer in time")));
        match answer {
            Ok(sync_net::PushAnswer::Ok) => {
                self.pushed = Some(config::fingerprint(&cfg.network));
                // The server has the new site: its code is used up from now
                // on, also if this site restarts before it confirms.
                if let Err(e) = self.invites.take_reserved() {
                    self.events.error(format!("{e:#}"));
                }
                Ok(())
            }
            Ok(sync_net::PushAnswer::Busy) => Err(JoinReply::Busy),
            Ok(sync_net::PushAnswer::Refused(reason)) => Err(JoinReply::Error {
                message: format!("the server of this site (\"{up}\") refused it: {reason}"),
            }),
            Err(e) => Err(unreachable(format!("{e:#}"))),
        }
    }

    /// The peers that answered within the last half minute (for a peer with
    /// a key: with its key), for joins: a join does not take over the entry
    /// of a site that still runs. A site this one does not probe (a client of
    /// another server) counts as gone: a reset box may join again anywhere.
    fn running_peers(&self) -> BTreeSet<SiteId> {
        let now = std::time::Instant::now();
        self.probes.read().map_or_else(
            |_| BTreeSet::new(),
            |table| {
                table
                    .iter()
                    .filter(|(_, p)| {
                        p.last_reply_at
                            .is_some_and(|t| now.duration_since(t) < ALIVE_WINDOW)
                    })
                    .map(|(name, _)| *name)
                    .collect()
            },
        )
    }

    /// A speed test with a peer, in a task of its own (it takes a while).
    fn start_speedtest(
        &self,
        params: &api::SpeedtestParams,
        reply: oneshot::Sender<Result<serde_json::Value, ApiError>>,
    ) {
        let peer = self.speedtest_peer(&params.site);
        let seconds = params
            .seconds
            .unwrap_or(api::SPEEDTEST_SECONDS)
            .clamp(1, api::SPEEDTEST_MAX_SECONDS);
        let inputs = self.inputs.clone();
        tokio::spawn(async move {
            let result = match peer {
                // Its shaper is lifted meanwhile; what the tunnel carried
                // towards the peer is what `auto` shapes below.
                Ok(peer) => crate::speedtest::run(peer, seconds, Some(inputs))
                    .await
                    .map_err(ApiError::new)
                    .and_then(|r| to_value(&r)),
                Err(e) => Err(e),
            };
            let _ = reply.send(result);
        });
    }

    /// Who a speed test with `site` is with.
    fn speedtest_peer(&self, site: &str) -> Result<crate::speedtest::Peer, ApiError> {
        let cfg = self
            .config
            .as_ref()
            .ok_or_else(|| ApiError::new("this site is not part of a network yet"))?;
        let target = cfg.network.find(site).map_err(ApiError::new)?;
        let label = cfg.network.label(target.id);
        let tunnel = topology::tunnels_for(&cfg.network, cfg.self_id())
            .into_iter()
            .find(|t| t.peer.id == target.id)
            .ok_or_else(|| {
                ApiError::new(format!(
                    "\"{label}\" is no direct peer of this site (no tunnel to it)"
                ))
            })?;
        // Where a client is (behind NAT, or its address now) only it knows
        // for sure: it asks.
        if tunnel.kind == TunnelKind::Client {
            return Err(ApiError::new(format!(
                "\"{label}\" is a client of this site: start it there (`wanderlan speedtest {}`, `wanderlan tune {}`)",
                cfg.self_name(),
                cfg.self_name()
            )));
        }
        let me = self
            .own_id()
            .ok_or_else(|| ApiError::new("this box has no identity yet"))?;
        let keys = self.peer_keys.get(&target.id).ok_or_else(|| {
            ApiError::new(format!(
                "the identity of \"{label}\" is not confirmed yet (see `wanderlan status`)"
            ))
        })?;
        Ok(crate::speedtest::Peer {
            name: label,
            control: SocketAddrV4::new(
                target.address,
                self.runtime.control_port_of(&cfg.network, target.id),
            ),
            me,
            id: target.id,
            keys: keys.keys.clone(),
            tunnel: tunnel.ifname(self.tag),
            pmtu: self.runtime.pmtu.get(&target.id).copied(),
        })
    }

    /// An optimization of the tunnel to a peer on request (`wanderlan
    /// tune`, `t` in the terminal UI); the answer comes when it ends, or
    /// (`detach`) when it measures. Also where this box's setting is not
    /// `auto`: the peer's side may be measured.
    fn start_tune(&mut self, params: &api::TuneParams, reply: ApiReply) {
        let peer = self
            .config
            .as_ref()
            .ok_or_else(|| ApiError::new("this site is not part of a network yet"))
            .and_then(|cfg| cfg.network.find(&params.site).map_err(ApiError::new))
            .map(|site| site.id);
        match peer {
            Ok(peer) => self.start_calibration(peer, false, Some((params.detach, reply))),
            Err(e) => {
                let _ = reply.send(Err(e));
            }
        }
    }

    /// Starts the optimization of the tunnel to `peer`: by itself
    /// (`automatic`: after [`CALIBRATE_DELAY`], with a few tries) or on
    /// request (at once, `reply` gets the result). One at a time on this
    /// box; one that finds a box busy with another asks again later.
    fn start_calibration(
        &mut self,
        peer: SiteId,
        automatic: bool,
        reply: Option<(bool, ApiReply)>,
    ) {
        let refuse = |reply: Option<(bool, ApiReply)>, e: ApiError| {
            if let Some((_, reply)) = reply {
                let _ = reply.send(Err(e));
            }
        };
        if self.tuning_running_here(peer) || self.tuning_waiters.contains_key(&peer) {
            refuse(
                reply,
                ApiError::new("the tunnel to that site is being optimized already"),
            );
            return;
        }
        let target = match self.speedtest_peer(&peer.to_string()) {
            Ok(target) => target,
            Err(e) => return refuse(reply, e),
        };
        // One by itself waits already, or this one by hand makes it
        // needless.
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        if automatic {
            if self.calibrations_waiting.contains_key(&peer) {
                return;
            }
            self.calibrations_waiting.insert(peer, stop.clone());
        } else if let Some(waiting) = self.calibrations_waiting.remove(&peer) {
            waiting.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        let nic = self.underlay_by_peer.get(&peer).cloned();
        if let Some(nic) = &nic {
            self.calibration_tried
                .insert((nic.clone(), peer), Instant::now());
        }
        if let Some(reply) = reply {
            self.tuning_waiters.insert(peer, reply);
        }
        if !automatic {
            self.tuning_running(peer, false);
        }
        let inputs = self.inputs.clone();
        let turn = self.calibration_turn.clone();
        tokio::spawn(async move {
            let (attempts, waits) = if automatic {
                // Both ends of the tunnel up first.
                tokio::time::sleep(CALIBRATE_DELAY).await;
                (CALIBRATE_ATTEMPTS, CALIBRATE_WAITS.0)
            } else {
                (1, CALIBRATE_WAITS.1)
            };
            let name = target.name.clone();
            let (mut failed, mut waited) = (0, 0);
            let result = loop {
                let result = {
                    // The turn is given back for the pause.
                    let _turn = turn.acquire().await;
                    if stop.load(std::sync::atomic::Ordering::Relaxed) {
                        debug!("Calibration with \"{name}\" not needed: one by hand measured it");
                        return;
                    }
                    // The frames that fit the path as it is measured now.
                    let mut target = target.clone();
                    let (pmtu, now) = oneshot::channel();
                    if inputs
                        .send(Input::PmtuOf { peer, reply: pmtu })
                        .await
                        .is_ok()
                        && let Ok(pmtu) = now.await
                    {
                        target.pmtu = pmtu;
                    }
                    crate::speedtest::calibrate(target, nic.clone(), Some(inputs.clone())).await
                };
                match &result {
                    Err(why) if crate::speedtest::is_busy(why) && waited < waits => {
                        waited += 1;
                        debug!("Calibration with \"{name}\" waits: {why}");
                    }
                    Err(why)
                        if failed + 1 < attempts
                            && !why.contains("cannot be changed")
                            && !why.contains(crate::speedtest::BOTH_FIXED) =>
                    {
                        failed += 1;
                        debug!("Calibration with \"{name}\" failed ({why}); trying again");
                    }
                    // (Its transport's stage kept what it measured; the last
                    // attempt's result stays where they all fail.)
                    Ok(c) if failed + 1 < attempts && c.tunnel_failed.is_some() => {
                        failed += 1;
                        debug!(
                            "Calibration with \"{name}\": its tunnel interfaces failed; trying again"
                        );
                    }
                    _ => break result,
                }
                tokio::time::sleep(CALIBRATE_RETRY).await;
            };
            let _ = inputs
                .send(Input::Calibrated {
                    peer,
                    automatic,
                    result: result.map(Box::new),
                })
                .await;
        });
    }

    /// True while this box optimizes the tunnel to `peer`.
    fn tuning_running_here(&self, peer: SiteId) -> bool {
        self.tuning
            .get(&peer)
            .is_some_and(|(t, _)| t.state == api::TuningState::Running && !t.by_peer)
    }

    /// The optimization of the tunnel to `peer` runs (started here, or by
    /// the peer).
    fn tuning_running(&mut self, peer: SiteId, by_peer: bool) {
        let now = Instant::now();
        match self.tuning.get_mut(&peer) {
            Some((t, news)) if t.state == api::TuningState::Running && t.by_peer == by_peer => {
                *news = now;
            }
            _ => {
                self.tuning.insert(
                    peer,
                    (
                        api::TuningStatus {
                            state: api::TuningState::Running,
                            by_peer,
                            since_ms: history::now_ms(),
                            age_secs: 0,
                            here: None,
                            there: None,
                            error: None,
                        },
                        now,
                    ),
                );
            }
        }
    }

    /// An optimization started here ended: kept for the status, logged
    /// (one that cannot change anything on either side only in the debug
    /// log), and the answer to who asked for it.
    fn calibrated(
        &mut self,
        peer: SiteId,
        automatic: bool,
        result: Result<Box<crate::speedtest::Calibration>, String>,
    ) {
        if automatic {
            self.calibrations_waiting.remove(&peer);
        }
        let name = self
            .config
            .as_ref()
            .map_or_else(|| peer.fingerprint(), |c| c.network.label(peer));
        // Asked by itself where this box does not measure, for the peer's
        // side: only what was measured counts (an older peer, one that is
        // not reachable yet, the settings at both ends are not news).
        let quiet = automatic && self.config.as_ref().is_none_or(|c| !auto_rps(&c.local));
        let status = |state, here, there, error| api::TuningStatus {
            state,
            by_peer: false,
            since_ms: history::now_ms(),
            age_secs: 0,
            here,
            there,
            error,
        };
        let tuning = match &result {
            Ok(c) => {
                let both = |side: &crate::speedtest::Side,
                            tunnel: Option<&crate::speedtest::Side>| {
                    let mut text = tuning_side(side);
                    if let Some(tunnel) = tunnel {
                        text.push_str("; ");
                        text.push_str(&tuning_side(tunnel));
                    }
                    text
                };
                let here = both(&c.here, c.here_tunnel.as_ref());
                let there = both(&c.there, c.there_tunnel.as_ref());
                self.events.info(format!(
                    "Calibrated the receive work with \"{name}\": here {here}; there {there}"
                ));
                Some(status(
                    api::TuningState::Done,
                    Some(here),
                    Some(there),
                    None,
                ))
            }
            // Fixed by the settings at both ends: nothing to show.
            Err(why) if quiet || why.contains(crate::speedtest::BOTH_FIXED) => {
                debug!("No calibration with \"{name}\": {why}");
                None
            }
            Err(why) if why.contains("cannot be changed") => {
                debug!("No calibration with \"{name}\": {why}");
                Some(status(
                    api::TuningState::Unchangeable,
                    None,
                    None,
                    Some(why.clone()),
                ))
            }
            Err(why) => {
                self.events
                    .info(format!("No calibration with \"{name}\": {why}"));
                Some(status(
                    api::TuningState::Failed,
                    None,
                    None,
                    Some(why.clone()),
                ))
            }
        };
        match tuning {
            Some(tuning) => {
                self.tuning.insert(peer, (tuning, Instant::now()));
            }
            // What was there before stays, but not a "running".
            None => {
                if self.tuning_running_here(peer) {
                    self.tuning.remove(&peer);
                }
            }
        }
        if let Some((_, reply)) = self.tuning_waiters.remove(&peer) {
            let answer = result.map_err(ApiError::new).and_then(|c| {
                let c = *c;
                to_value(&api::Tune {
                    peer: name,
                    here: tune_side(c.here),
                    there: tune_side(c.there),
                    here_tunnel: c.here_tunnel.map(tune_side),
                    there_tunnel: c.there_tunnel.map(tune_side),
                })
            });
            let _ = reply.send(answer);
        }
    }

    /// The peer optimizes the tunnel to this box.
    fn tuned_by(&mut self, peer: SiteId, event: crate::speedtest::TunedBy) {
        use crate::speedtest::TunedBy;
        // One this box runs with the same peer wins.
        if self.tuning_running_here(peer) {
            return;
        }
        let done = |state, here: Option<String>, error: Option<String>| api::TuningStatus {
            state,
            by_peer: true,
            since_ms: history::now_ms(),
            age_secs: 0,
            here,
            there: None,
            error,
        };
        match event {
            TunedBy::Measuring => self.tuning_running(peer, true),
            TunedBy::Kept(here) => {
                let here = self.kept_here.transport(peer, here, Instant::now());
                self.tuning.insert(
                    peer,
                    (
                        done(api::TuningState::Done, Some(here), None),
                        Instant::now(),
                    ),
                );
            }
            TunedBy::KeptTunnel(tunnel) => {
                let here = self.kept_here.tunnel(peer, tunnel, Instant::now());
                self.tuning.insert(
                    peer,
                    (
                        done(api::TuningState::Done, Some(here), None),
                        Instant::now(),
                    ),
                );
            }
            TunedBy::Refused(why) => {
                self.tuning.insert(
                    peer,
                    (
                        done(api::TuningState::Unchangeable, None, Some(why)),
                        Instant::now(),
                    ),
                );
            }
        }
    }

    /// The setting `shape` is on.
    fn shaping(&self) -> bool {
        self.config
            .as_ref()
            .is_some_and(|c| c.local.shape != config::Shape::Off)
    }

    /// The shaper of tunnel `t`, as far as this daemon knows it.
    fn shaper_of(&self, cfg: &Config, t: &topology::Tunnel<'_>) -> crate::shaping::Tunnel {
        let id = t.peer.id;
        let name = cfg.network.label(id);
        crate::shaping::Tunnel {
            port: t.ifname(self.tag),
            peer: name.clone(),
            setting: cfg.local.shape,
            measured: self.runtime.measured_up.get(&id).copied(),
            lifted: self.runtime.unshaped.contains(&id),
            // A client measures the tunnel to its server. `tune` measures
            // nothing where RPS is fixed at both ends (the defaults): only
            // where it is `auto` here (the peer's setting is not known).
            hint: if t.kind == TunnelKind::Client {
                format!("`wanderlan speedtest {}` on \"{name}\"", cfg.self_name())
            } else if auto_rps(&cfg.local) {
                format!("`wanderlan speedtest {name}` or `wanderlan tune {name}`")
            } else {
                format!("`wanderlan speedtest {name}`")
            },
        }
    }

    /// The tunnel to `peer` has no shaper of this box now: `shape` is off,
    /// or its interface has no cake of wanderlan as root qdisc (none of the
    /// tunnel either). False where that cannot be read.
    async fn shaper_gone(&self, peer: SiteId) -> bool {
        let Some(cfg) = self.config.as_ref().filter(|_| self.shaping()) else {
            return true;
        };
        let Some(tunnel) = topology::tunnels_for(&cfg.network, cfg.self_id())
            .into_iter()
            .find(|t| t.peer.id == peer)
        else {
            return true;
        };
        let port = tunnel.ifname(self.tag);
        let Ok(links) = self.sys.links().await else {
            return false;
        };
        let Some(link) = links.iter().find(|l| l.name == port) else {
            return true;
        };
        let state = self.sys.shape_state().await;
        state.error.is_none() && !state.roots.get(&link.index).is_some_and(|r| r.ours())
    }

    /// What the tunnel to `peer` carries towards it, as measured: with
    /// `shape = "auto"` its shaper follows. Kept for the next start.
    async fn measured_up(&mut self, peer: SiteId, bps: u64) {
        let old = self.runtime.measured_up.insert(peer, bps);
        if old == Some(bps) {
            return;
        }
        self.save_measured();
        let auto = self
            .config
            .as_ref()
            .is_some_and(|c| c.local.shape == config::Shape::Auto);
        if !auto {
            return;
        }
        self.events.info(format!(
            "The tunnel to \"{}\" carries {} towards it (measured): {}",
            self.peer_label(peer),
            config::format_rate(bps),
            desired::auto_shape(bps).map_or_else(
                || "too little to shape".to_string(),
                |rate| format!("shaped to {} (shape = auto)", config::format_rate(rate))
            )
        ));
        self.reconcile().await;
    }

    /// What limits the throughput of this box, in a task of its own (it
    /// watches for a few seconds).
    fn start_perf(
        &self,
        params: &api::PerfParams,
        reply: oneshot::Sender<Result<serde_json::Value, ApiError>>,
    ) {
        let seconds = params.seconds.unwrap_or(api::PERF_SECONDS).clamp(1, 30);
        let mut input = crate::perf::Input {
            underlay: self.underlay_nics.iter().cloned().collect(),
            conntrack: self.runtime.conntrack,
            bridge_netfilter: bridge_netfilter_warning(),
            ..crate::perf::Input::default()
        };
        if let Some(cfg) = &self.config {
            input.rps_transport = cfg.local.rps_transport;
            input.rps_trunk = cfg.local.rps_trunk;
            input.rps_tunnel = cfg.local.rps_tunnel;
            input.skip_conntrack = cfg.local.skip_conntrack;
        }
        if let Some(cfg) = &self.config {
            let desired = desired::derive_in(&self.scope(), cfg, &self.runtime);
            input.trunks = desired
                .trunks
                .iter()
                .filter(|t| self.bridges.contains(&t.bridge))
                .map(|t| t.name.clone())
                .collect();
            input.tunnels = desired.tunnels.iter().map(|t| t.name.clone()).collect();
            input.nat_tunnels = desired
                .tunnels
                .iter()
                .filter(|t| t.params.source_port.is_some())
                .map(|t| (t.name.clone(), t.peer_name.clone()))
                .collect();
            input.notrack = !desired.learn.notrack.is_empty();
            if self.shaping() {
                let tunnels = topology::tunnels_for(&cfg.network, cfg.self_id())
                    .iter()
                    .map(|t| self.shaper_of(cfg, t))
                    .collect();
                input.shapers = Some((self.sys.clone(), tunnels));
            }
            input.pmtu = self
                .runtime
                .pmtu
                .iter()
                .map(|(id, pmtu)| (cfg.network.label(*id), *pmtu))
                .collect();
        }
        tokio::spawn(async move {
            let perf = crate::perf::run(input, seconds).await;
            let _ = reply.send(to_value(&perf));
        });
    }

    /// Starts joining a network. The connection to the inviting site runs in
    /// the background; its answer comes back as [`Input::JoinAnswer`].
    fn start_join(
        &mut self,
        params: JoinParams,
        reply: oneshot::Sender<Result<serde_json::Value, ApiError>>,
    ) {
        let checked = if self.config.is_some() || self.pending.is_some() {
            let net = if self.network == api::DEFAULT_NETWORK {
                "this box is already part of a network".to_string()
            } else {
                format!("this box is already part of network \"{}\"", self.network)
            };
            Err(format!(
                "{net}; to join another one as well, give it a name of its own on this box: `wanderlan --net <name> join {} <code>`; to leave this one first: `wanderlan reset`",
                params.target
            ))
        } else if self.joining {
            Err("a join is already in progress".to_string())
        } else if let Some(msg) = config::site_name_error(&params.name) {
            Err(msg)
        } else if let Some(msg) = config::ifname_error(&params.trunk) {
            Err(format!("trunk: {msg}"))
        } else {
            join::parse_target(&params.target, config::DEFAULT_CONTROL_PORT)
        };
        let (address, port) = match checked {
            Ok(t) => t,
            Err(message) => {
                let _ = reply.send(Err(ApiError::new(message)));
                return;
            }
        };
        let target = SocketAddrV4::new(address, port);
        let Some(identity) = self.ensure_identity() else {
            let _ = reply.send(Err(ApiError::new(
                "this box has no identity (see the log); cannot join",
            )));
            return;
        };
        self.joining = true;
        self.events.info(format!(
            "Asking {target} to let this site join as \"{}\"",
            params.name
        ));
        let request = JoinRequest {
            protocol: join::PROTOCOL,
            code: params.code.clone(),
            name: params.name.clone(),
            name_is_default: params.name_is_default,
            version: wanderlan_core::version_line().into(),
            id: identity.id().to_string(),
            proof: None,
        };
        let inputs = self.inputs.clone();
        let mut request = request;
        tokio::spawn(async move {
            let start = Instant::now();
            let mut proved = false;
            let result = loop {
                match sync_net::join(target, &request).await {
                    // The identity is already a site: prove it (once).
                    Ok(JoinReply::Prove { id, nonce }) if !proved => {
                        proved = true;
                        let keys = id.parse::<SiteId>().ok().and_then(|id| identity.pair(&id));
                        match (keys, join::from_hex(&nonce)) {
                            (Some(keys), Some(bytes)) => {
                                let tag = keys.sync_tag(&join::proof_parts(&bytes, &request.code));
                                request.proof = Some(join::JoinProof {
                                    nonce,
                                    tag: join::to_hex(&tag),
                                });
                            }
                            _ => {
                                break Err("the inviting site sent an invalid proof request".into());
                            }
                        }
                    }
                    Ok(JoinReply::Busy) if start.elapsed() < JOIN_BUSY_RETRY => {
                        tokio::time::sleep(Duration::from_secs(3)).await;
                    }
                    Ok(JoinReply::Retry { .. }) if start.elapsed() < JOIN_TAKEOVER_RETRY => {
                        tokio::time::sleep(Duration::from_secs(3)).await;
                    }
                    Ok(answer) => break Ok(answer),
                    Err(e) => break Err(format!("{e:#}")),
                }
            };
            let _ = inputs
                .send(Input::JoinAnswer {
                    params,
                    result,
                    reply,
                })
                .await;
        });
    }

    /// Applies the configuration received from the inviting site. It is
    /// confirmed automatically as soon as that site answers probes.
    async fn finish_join(
        &mut self,
        params: JoinParams,
        result: Result<JoinReply, String>,
    ) -> Result<serde_json::Value, ApiError> {
        self.joining = false;
        let answer = result.map_err(|e| {
            self.events.warn(format!("Joining failed: {e}"));
            ApiError::new(format!("cannot join: {e}"))
        })?;
        let (site, via, text) = match answer {
            JoinReply::Ok { site, via, network } => (site, via, network),
            JoinReply::Busy => {
                return Err(ApiError::new(
                    "the inviting site is busy with another change; try again in a minute",
                ));
            }
            JoinReply::Prove { .. } => {
                return Err(ApiError::new(
                    "the inviting site did not accept the proof of this box's identity",
                ));
            }
            JoinReply::Error { message } | JoinReply::Retry { message } => {
                self.events.warn(format!("Joining was refused: {message}"));
                return Err(ApiError::new(format!(
                    "the inviting site refused: {message}"
                )));
            }
        };
        if self.config.is_some() || self.pending.is_some() {
            return Err(ApiError::new("this site was configured meanwhile"));
        }
        let network = match config::parse_network(&text) {
            Ok(parsed) => parsed.network,
            Err(diags) => {
                let msg = diags.first().map_or_else(String::new, ToString::to_string);
                return Err(ApiError::new(format!(
                    "the configuration from \"{via}\" cannot be read: {msg}"
                )));
            }
        }
        .ok_or_else(|| ApiError::new(format!("\"{via}\" sent an empty configuration")))?;
        // This site in it: by its identity (an inviting site of an older
        // version names it only).
        let me = self
            .own_id()
            .filter(|id| network.site(*id).is_some())
            .or_else(|| network.by_name(&site).map(|s| s.id));
        let local = config::Local {
            self_id: me,
            trunk: vec![params.trunk.clone()],
            ..Default::default()
        };
        let (received, ancestry) = (config::fingerprint(&network), ancestry_of(&text));
        let mut cfg = sync::accept(network, &local, None, false, self.own_id()).map_err(|e| {
            ApiError::new(format!(
                "the configuration from \"{via}\" cannot be used: {e}"
            ))
        })?;
        // Ports another network of the box has: this site takes others (its
        // own change, passed on like every other).
        if self.choose_free_ports(&mut cfg) {
            cfg.network.revision = config::next_revision(cfg.network.revision);
        }
        let revision = cfg.network.revision;
        let sites = cfg.network.sites.len();
        let inviter = cfg.self_site().and_then(|s| s.uplink);
        let source = ChangeSource::Sync { peer: via.clone() };
        self.next_lineage = Some(Lineage {
            source: received,
            ancestry,
            own: false,
        });
        self.apply(cfg, source, inviter, None, None, false).await?;
        self.events.info(format!(
            "Joining the network via \"{via}\" as \"{site}\" ({sites} sites); confirmed automatically as soon as \"{via}\" answers"
        ));
        to_value(&Joined {
            site,
            via,
            sites,
            revision,
        })
    }

    /// Gives this site ports no other network of the box takes if its own
    /// are taken (a new network, a join); true if it changed them.
    fn choose_free_ports(&self, cfg: &mut Config) -> bool {
        let taken = self.host.ports_of_others(&self.network);
        let uses = |control: u16, tunnel: u16| {
            [control, tunnel, tunnel.saturating_add(1)]
                .iter()
                .any(|p| taken.contains(p))
        };
        let me = cfg.self_id();
        let control = cfg.network.control_port_of(me);
        if !uses(control, cfg.network.tunnel_port_of(me)) {
            return false;
        }
        // In steps of 10: easy to read in a firewall.
        let Some(port) = (1..=500u16)
            .filter_map(|k| control.checked_add(k * 10))
            .filter(|p| *p < 65000)
            .find(|p| !uses(*p, config::tunnel_port_for(*p)))
        else {
            return false;
        };
        let Some(site) = cfg.network.site_mut(me) else {
            return false;
        };
        site.ports.control = Some(port);
        site.ports.tunnel = None;
        self.events.info(format!(
            "Another network of this box has UDP/TCP {control}: this site takes port {port} (and {} for its tunnels) in network \"{}\"",
            config::tunnel_port_for(port),
            self.network
        ));
        true
    }

    /// Back to the state after installation: everything wanderlan created is
    /// removed, the configuration files become the templates again and the
    /// state (confirmed copies, invitations) is deleted. Every step runs even
    /// if an earlier one fails; the end state is checked afterwards.
    async fn reset(&mut self) -> Result<ResetReport, ApiError> {
        if self.joining {
            return Err(ApiError::new(
                "a join is in progress; wait until it has finished",
            ));
        }
        self.pending = None;
        self.confirmed = None;
        self.known.clear();
        self.ancestry = Ancestry::default();
        self.own_change = None;
        self.silent_clients.clear();
        self.set_config(None);
        // Nothing of the box is this network's any more.
        self.bridges.clear();
        self.conflicts.clear();
        self.runtime = Runtime::default();
        self.save_measured();
        self.keep_direct();
        self.clear_upnp(true);
        self.applied_key = None;
        self.last_error = None;
        self.rejected.clear();
        self.fetch_backoff.clear();
        self.sync_failed.clear();
        self.grace.clear();
        self.grace_keys.clear();
        self.relayed.clear();
        self.own_change_up = false;
        self.flushes.clear();
        self.invites.clear();
        self.join_failures.clear();
        self.join_nonces.clear();
        self.refused.clear();
        self.refused_push.clear();
        self.diverged_since = None;
        self.sync_problem = None;
        self.expected.clear();
        self.renamed_from = None;
        // (`set_config(None)` put every peer in grace: none after a reset.)
        self.grace_added.clear();
        self.next_lineage = None;
        self.reload_wanted = false;
        self.last_repeated = None;
        self.forward_drops.clear();
        // Where the clients are, and what went to the uplink. (A fetch, a
        // push or a join still running answers into the flags; they stay.)
        self.control_endpoints.clear();
        self.endpoint_seen.clear();
        self.pushed = None;
        self.push_refused = None;
        self.push_taken = None;
        self.push_first_since = None;
        self.push_retry_at = Instant::now();
        // Nothing that ran before the start applies any more.
        self.direct_before = None;
        if let Ok(mut fdb) = self.fdb_cache.lock() {
            *fdb = None;
        }
        if let Ok(mut d) = self.derived.lock() {
            *d = None;
        }
        self.seed_links(None);
        if let Ok(mut k) = self.kernel_cache.lock() {
            *k = None;
        }
        self.view_cache = ViewCache::default();
        self.generation += 1;
        if let Ok(mut t) = self.probes.write() {
            t.clear();
        }
        // (The rates belong to every network of the box; the statistics
        // replace them every few seconds.)
        self.publish();
        let mut problems = Vec::new();
        let removed = match self.host.reset(&self.network, |c| info!("{c}")).await {
            Ok(changes) => changes.len(),
            Err(e) => {
                problems.push(format!("removing the interfaces and rules failed: {e}"));
                0
            }
        };
        // The box becomes a new box: a join afterwards gets a new identity.
        self.identity = None;
        if let Err(e) = self.paths.reset() {
            problems.push(format!("{e:#}"));
        }
        // What other networks of the box have stays.
        let alone = !self.host.others_configured(&self.network).await;
        self.forget_tunnels();
        match reconcile::Actual::observe(&self.sys).await {
            Ok(_) if !alone => {}
            Ok(actual) => {
                let left: Vec<String> = reconcile::plan_teardown(&actual)
                    .iter()
                    .map(ToString::to_string)
                    .collect();
                if !left.is_empty() {
                    problems.push(format!("still present: {}", left.join("; ")));
                }
            }
            Err(e) => problems.push(format!("cannot check the interfaces: {e}")),
        }
        problems.extend(self.paths.leftovers());
        if problems.is_empty() {
            self.events.warn(format!(
                "Reset: the bridge, the tunnels and all rules were removed ({removed} changes), the configuration and the invitations deleted; this site is unconfigured again. Other sites still list it until it is removed there (Sites, d)."
            ));
        } else {
            self.events
                .error(format!("Reset incomplete: {}", problems.join("; ")));
        }
        Ok(ResetReport { removed, problems })
    }

    /// The network has no tunnels any more (a reset): RPS of its NICs back
    /// (where no other network of the box wants it), their measurements
    /// and optimizations gone, no switch check of its trunks.
    fn forget_tunnels(&mut self) {
        crate::tuning::want(&self.network, BTreeMap::new());
        let removed: BTreeSet<String> = self
            .tunnel_peers
            .iter()
            .chain(&self.tunnels_up)
            .map(ToString::to_string)
            .collect();
        crate::tuning::tunnels(&BTreeSet::new(), &BTreeSet::new(), &removed);
        self.tunnels_up.clear();
        self.tunnel_peers.clear();
        self.last_rps_transport = None;
        self.calibration_tried.clear();
        for (_, waiting) in std::mem::take(&mut self.calibrations_waiting) {
            waiting.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        self.tuning.clear();
        self.kept_here = KeptHere::default();
        for (_, (_, reply)) in std::mem::take(&mut self.tuning_waiters) {
            let _ = reply.send(Err(ApiError::new("the site was reset")));
        }
        self.underlay_nics.clear();
        self.underlay_by_peer.clear();
        self.shared.clear();
        self.runtime.dhcp_broadcast.clear();
        self.switch_check
            .send_replace(shared_switch::Targets::default());
    }

    fn config_texts(&self) -> ConfigTexts {
        match &self.config {
            Some(cfg) => ConfigTexts {
                configured: true,
                network: render_network(&cfg.network),
                local: render_local(&cfg.local, Some(&cfg.network)),
                revision: cfg.network.revision,
                fingerprint: config::fingerprint(&cfg.network),
            },
            None => ConfigTexts {
                configured: false,
                network: String::new(),
                local: self.paths.read().map(|(_, l)| l).unwrap_or_default(),
                revision: 0,
                fingerprint: String::new(),
            },
        }
    }

    fn diff_against_running(&self, cfg: &Config) -> String {
        let (old_network, old_local) = self.config.as_ref().map_or_else(
            || (String::new(), String::new()),
            |c| {
                (
                    render_network(&c.network),
                    render_local(&c.local, Some(&c.network)),
                )
            },
        );
        let mut diff = unified_diff(
            "running/network.toml",
            &old_network,
            "new/network.toml",
            &render_network(&cfg.network),
        );
        diff.push_str(&unified_diff(
            "running/local.toml",
            &old_local,
            "new/local.toml",
            &render_local(&cfg.local, Some(&cfg.network)),
        ));
        diff
    }

    /// Loads texts given by a user. A `network.toml` written without the
    /// `id` lines (an older form, by hand) has the identities of `known`
    /// (the confirmed network); a `local.toml` naming this site by its
    /// identity then finds it. Errors keep the lines of the texts as given.
    fn load_input(
        &self,
        network: &str,
        local: &str,
        known: Option<&Network>,
    ) -> Result<(Loaded, Vec<Diagnostic>), Vec<Diagnostic>> {
        let first = load_texts(network, local);
        let Err(diags) = first else {
            return first;
        };
        let fixed = known.and_then(|known| {
            let mut parsed = config::parse_network(network).ok()?.network?;
            let before = parsed.clone();
            keep_ids(known, &mut parsed, &mut config::Local::default());
            (parsed != before).then(|| render_network(&parsed))
        });
        match fixed.map(|text| load_texts(&text, local)) {
            Some(Ok(loaded)) => Ok(loaded),
            _ => Err(diags),
        }
    }

    /// Trunk ports that carry the box itself (as the last round saw the
    /// interfaces), before they are attached: a warning each.
    fn trunk_warnings(&self, cfg: &Config) -> Vec<Diagnostic> {
        let lists = std::iter::once(("trunk".to_string(), &cfg.local.trunk)).chain(
            cfg.local
                .tunnel_trunks
                .iter()
                .map(|(site, ports)| (format!("tunnels.{site}.trunk"), ports)),
        );
        let mut warnings = Vec::new();
        for (path, ports) in lists {
            let problems = crate::trunk_check::trunk_problems(
                ports,
                &self.runtime.uplinks,
                &self.underlay_nics,
            );
            warnings.extend(problems.into_iter().map(|p| {
                Diagnostic::warning(ConfigFile::Local, config::FieldPath::local(&path), p)
            }));
        }
        warnings
    }

    fn validate(&self, input: &ConfigInput) -> Validation {
        let known = self.confirmed.as_ref().map(|c| &c.network);
        match self.load_input(&input.network, &input.local, known) {
            Ok((Loaded::Configured(cfg), mut warnings)) => {
                warnings.extend(self.trunk_warnings(&cfg));
                Validation {
                    valid: true,
                    diagnostics: warnings,
                    diff: self.diff_against_running(&cfg),
                }
            }
            Ok((Loaded::Unconfigured { .. }, warnings)) => Validation {
                valid: false,
                diagnostics: warnings,
                diff: String::new(),
            },
            Err(diagnostics) => Validation {
                valid: false,
                diagnostics,
                diff: String::new(),
            },
        }
    }

    fn candidate(&self, input: &ConfigInput) -> Result<Config, ApiError> {
        let known = self.confirmed.as_ref().map(|c| &c.network);
        match self.load_input(&input.network, &input.local, known) {
            Ok((Loaded::Configured(cfg), _)) => Ok(cfg),
            Ok((Loaded::Unconfigured { .. }, _)) => Err(ApiError::new(
                "local.toml does not set `self`; the configuration is incomplete",
            )),
            Err(diags) => Err(invalid(diags)),
        }
    }

    /// Applies a configuration and starts the confirmation timer.
    async fn apply(
        &mut self,
        mut cfg: Config,
        source: ChangeSource,
        peer: Option<SiteId>,
        timeout: Option<Duration>,
        base_revision: Option<u64>,
        from_files: bool,
    ) -> Result<Applied, ApiError> {
        let lineage = self.next_lineage.take();
        if self.pending.is_some() {
            return Err(ApiError::new(
                "another change is waiting for confirmation; confirm or roll it back first",
            ));
        }
        // Identities are not edited by hand: a local change (also the first
        // configuration) keeps those of the confirmed network and carries the
        // identity of this box in its own entry, whatever the editor wrote.
        if source == ChangeSource::Local {
            if let Some(confirmed) = &self.confirmed {
                keep_ids(&confirmed.network, &mut cfg.network, &mut cfg.local);
            }
            if let Some(identity) = self.ensure_identity() {
                sync::claim_own_id(&mut cfg.network, &mut cfg.local, identity.id());
            }
        }
        if let Some(base) = base_revision {
            self.check_base(base, &cfg)?;
        }
        if source == ChangeSource::Local
            && let Some(confirmed) = &self.confirmed
        {
            policy::check_edit(&confirmed.network, &cfg.network, confirmed.self_id())
                .map_err(ApiError::new)?;
        }
        if source == ChangeSource::Local {
            // The first configuration takes ports no other network of the
            // box has (a later change of them is checked below).
            if self.confirmed.is_none() && self.choose_free_ports(&mut cfg) {
                cfg.network.revision = config::next_revision(cfg.network.revision);
            }
            // What another network of the box has stays its own: a change
            // here does not take it (a synced one is applied, and the
            // status tells what it lost).
            let wanted = desired::derive_in(&self.scope(), &cfg, &self.runtime);
            let lost = self.host.check(&self.network, &wanted).await;
            if !lost.is_empty() {
                return Err(ApiError::new(format!(
                    "another network of this box has it: {}",
                    lost.join("; ")
                )));
            }
        }
        let mut warnings: Vec<Diagnostic> = config::validate(&cfg.network, Some(&cfg.local))
            .into_iter()
            .filter(|d| !d.is_error())
            .collect();
        // The review shows them with the change it applies.
        warnings.extend(self.trunk_warnings(&cfg));
        let diff = self.diff_against_running(&cfg);
        // Within the range of commit_timeout: a huge value from the API
        // would never roll back (or overflow the deadline).
        let timeout = timeout
            .unwrap_or(cfg.commit_timeout())
            .clamp(MIN_TIMEOUT, config::COMMIT_TIMEOUT_RANGE.1);
        let fingerprint = config::fingerprint(&cfg.network);
        let previous = self.config.clone();
        // Before it is applied: a restart while it is (even one it causes)
        // starts from the confirmed copy, not from the edit.
        if from_files && let Err(e) = self.paths.set_marker() {
            warn!("{e:#}");
        }
        self.set_config(Some(cfg));
        let changes = match self.reconcile_once().await {
            Ok(c) => c,
            Err(e) => {
                self.set_config(previous);
                self.reconcile().await;
                if from_files {
                    let _ = self.paths.restore_confirmed();
                }
                return Err(ApiError::new(format!(
                    "cannot apply the configuration: {e}; the previous state was restored"
                )));
            }
        };
        let (who, label) = match &source {
            ChangeSource::Local => ("A local change".to_string(), None),
            ChangeSource::Sync { peer } => (
                format!("The configuration from \"{peer}\""),
                Some(peer.clone()),
            ),
            ChangeSource::Join { site } => (format!("The new site \"{site}\""), Some(site.clone())),
        };
        self.pending = Some(Pending {
            previous,
            deadline: Instant::now() + timeout,
            applied_at: std::time::Instant::now(),
            source,
            peer,
            from_files,
            fingerprint,
            lineage,
            announced: None,
            graced: std::mem::take(&mut self.grace_added),
        });
        self.events.emit(
            Level::Info,
            label.as_deref(),
            format!(
                "{who} was applied ({} system changes); it is rolled back unless confirmed within {} s",
                changes.len(),
                timeout.as_secs()
            ),
        );
        Ok(Applied {
            confirm_within_secs: timeout.as_secs(),
            diff,
            changes: changes.iter().map(ToString::to_string).collect(),
            warnings,
        })
    }

    /// Refuses a local change that is based on an outdated revision.
    fn check_base(&self, base: u64, cfg: &Config) -> Result<(), ApiError> {
        if let Some(c) = &self.confirmed
            && c.network.revision > base
        {
            return Err(ApiError::new(format!(
                "the configuration changed meanwhile (now revision {}, your change is based on {base}); reload it and try again",
                c.network.revision
            )));
        }
        // What a peer would have if it were up to date: a client of this
        // site its view, any other peer the whole of what this site knows.
        let me = cfg.self_id();
        let expected = |network: &Network, peer: SiteId| {
            let client = network.site(peer).is_some_and(|s| s.uplink == Some(me));
            if client {
                config::fingerprint(&view::view_for(network, peer))
            } else {
                config::fingerprint(network)
            }
        };
        // Only peers that stay peers (same identity and address) and answer
        // now count; a site of another or an old network must not block a
        // change.
        let current = self.direct_peers();
        let relevant: BTreeSet<SiteId> = topology::tunnels_for(&cfg.network, me)
            .into_iter()
            .filter(|t| current.get(&t.peer.id) == Some(&t.peer.address))
            .map(|t| t.peer.id)
            .collect();
        let base_network = self.confirmed.as_ref().map(|c| &c.network);
        let newer = self.probes.read().ok().and_then(|t| {
            t.iter()
                .filter(|(name, p)| p.reachable && relevant.contains(*name))
                .filter_map(|(name, p)| p.announce.map(|a| (*name, a)))
                .find(|(name, a)| {
                    let theirs = fingerprint_hex(&a.fingerprint);
                    // A peer with the content this change is based on (only
                    // a higher revision number) does not make it outdated.
                    a.revision > base
                        && theirs != expected(&cfg.network, *name)
                        && base_network.is_none_or(|m| theirs != expected(m, *name))
                })
        });
        if let Some((peer, a)) = newer {
            // It came, but cannot be applied here: waiting would not help.
            if let Some(failed) = self
                .sync_failed
                .get(&peer)
                .filter(|f| f.revision == a.revision)
            {
                return Err(ApiError::new(format!(
                    "peer \"{}\" has revision {}, which cannot be applied here: {}; changes here wait until it can be (it is tried again by itself)",
                    cfg.network.label(peer),
                    a.revision,
                    failed.why
                )));
            }
            return Err(ApiError::new(format!(
                "peer \"{}\" has a newer network configuration (revision {}); wait for the sync, reload and try again",
                cfg.network.label(peer),
                a.revision
            )));
        }
        Ok(())
    }

    /// Makes the pending change permanent.
    fn confirm(&mut self, user: bool) -> Result<Confirmed, ApiError> {
        let Some(pending) = self.pending.take() else {
            return Err(ApiError::new("there is no change to confirm"));
        };
        let Some(mut cfg) = self.config.clone() else {
            return Err(ApiError::new("there is no configuration"));
        };
        if pending.source == ChangeSource::Local {
            let previous_version = self.confirmed.as_ref().map(|c| Version::of(&c.network));
            let changed = previous_version
                .as_ref()
                .is_none_or(|v| v.fingerprint != config::fingerprint(&cfg.network));
            if changed {
                let base = previous_version.map_or(0, |v| v.revision);
                // A revision written by hand counts, within a step: one near
                // the end of the range would leave the sync only the
                // fingerprint (the files hold at most an i64). Above what a
                // server or the uplink announces: a change made there
                // meanwhile does not get the same revision.
                let wanted = cfg
                    .network
                    .revision
                    .max(self.upstream_revision())
                    .min(base.saturating_add(config::MAX_REVISION_STEP));
                cfg.network.revision = config::next_revision(base.max(wanted));
            }
            // What did not fit before may fit now; what was rolled back or
            // refused stays so.
            self.rejected.retry();
            // A change of its own: the last refusal is history.
            self.sync_problem = None;
            self.own_change_up = true;
        }
        // The invitation is used up before the new site is written down: a
        // crash in between loses the code rather than letting it in twice.
        if matches!(pending.source, ChangeSource::Join { .. }) {
            match self.invites.consume_reserved() {
                Ok(Some(code)) => self
                    .events
                    .info(format!("Invitation {} is used up", api::code_start(&code))),
                Ok(None) => {}
                Err(e) => self.events.error(format!("{e:#}")),
            }
        }
        // Edited by hand meanwhile (a SIGHUP waits): the edit goes onto this
        // change, read with that SIGHUP; else it is kept aside.
        let carried = if self.reload_wanted && !pending.from_files {
            self.edit_onto(pending.previous.as_ref(), &cfg)
        } else {
            None
        };
        if carried.is_none() {
            self.keep_edits();
        }
        if let Err(e) = self.paths.write_confirmed(&cfg) {
            // /etc does not run ahead of what is in effect (written in part).
            if let Some(previous) = &self.confirmed
                && let Err(again) = self.paths.write_confirmed(previous)
            {
                self.events.error(format!("{again:#}"));
            }
            self.pending = Some(pending);
            return Err(ApiError::new(format!(
                "cannot write the configuration files: {e:#}"
            )));
        }
        self.paths.clear_marker();
        if let Some(edit) = carried.filter(|e| *e != cfg)
            && let Err(e) = self.paths.write_files(&edit)
        {
            self.events.error(format!("{e:#}"));
        }
        self.follow_lineage(&cfg.network, pending.lineage.clone());
        // Peers it removed get the new network only from now on (until now
        // the confirmed one was offered): their grace starts here.
        let until = Instant::now() + GRACE;
        for name in &pending.graced {
            if let Some((_, t)) = self.grace.get_mut(name) {
                *t = until;
            }
        }
        self.confirmed = Some(cfg.clone());
        self.set_config(Some(cfg.clone()));
        // A change the user confirmed lifts the blocks of the loop guard
        // (it may have fixed the loop); an automatic confirmation does not.
        if user {
            self.runtime.blocked.clear();
        }
        if user {
            self.events.info(format!(
                "Change confirmed; network revision {} is in effect",
                cfg.network.revision
            ));
        }
        Ok(Confirmed {
            revision: cfg.network.revision,
        })
    }

    /// Reverts the pending change.
    async fn rollback(&mut self, reason: &str) -> Result<(), ApiError> {
        let Some(pending) = self.pending.take() else {
            return Err(ApiError::new("there is no change to roll back"));
        };
        let peer = match &pending.source {
            ChangeSource::Sync { peer } => {
                self.reject(pending.fingerprint.clone());
                if let Some(announced) = &pending.announced {
                    self.reject(announced.clone());
                }
                // A change of a client of this site: the client learns that
                // it was rolled back (else it sends it again at once).
                let me = pending.previous.as_ref().map(Config::self_id);
                let name = pending.previous.as_ref().map(|c| c.self_name().to_string());
                if let Some(id) = pending.peer
                    && pending.previous.as_ref().is_some_and(|c| {
                        c.network
                            .site(id)
                            .is_some_and(|s| s.uplink.is_some() && s.uplink == me)
                    })
                {
                    self.relayed.remove(&id);
                    self.refused.insert(
                        id,
                        Refusal {
                            reason: format!(
                                "it was rolled back at \"{}\": {reason}",
                                name.unwrap_or_default()
                            ),
                            fingerprint: pending.announced.clone(),
                            at: std::time::Instant::now(),
                        },
                    );
                }
                Some(peer.clone())
            }
            ChangeSource::Join { site } => {
                if let Err(e) = self.invites.release() {
                    self.events.error(format!("{e:#}"));
                }
                // The uplink took the new site already (it was asked before
                // the site was answered): it learns that the site goes again,
                // else it gives it back with its next network.
                if self.has_uplink() && self.pushed.as_deref() == Some(pending.fingerprint.as_str())
                {
                    self.ancestry = self.ancestry.child(&pending.fingerprint);
                    self.own_change_up = true;
                    self.pushed = None;
                }
                // A site that was there before only wanted to hang off this
                // site after joining again here.
                let before = pending
                    .previous
                    .as_ref()
                    .and_then(|c| Some((c, c.network.site(pending.peer?)?)))
                    .map(|(c, s)| s.uplink.map(|up| c.network.label(up)));
                let text = match before {
                    Some(Some(up)) => format!(
                        "Site \"{site}\" did not come up through this site in time; it stays a client of \"{up}\" and the invitation can be used again"
                    ),
                    Some(None) => format!(
                        "Site \"{site}\" did not come up through this site in time; it stays a server and the invitation can be used again"
                    ),
                    None => format!(
                        "The new site \"{site}\" did not come up in time; it was removed again and its invitation can be used again"
                    ),
                };
                self.events.emit(Level::Warn, Some(site), text);
                Some(site.clone())
            }
            ChangeSource::Local => None,
        };
        let had_previous = pending.previous.is_some();
        self.set_config(pending.previous);
        if had_previous {
            self.reconcile().await;
        } else {
            // Nothing before: what this network built goes, not what the
            // other networks of the box have.
            self.bridges.clear();
            self.conflicts.clear();
            if let Err(e) = self.host.reset(&self.network, |c| info!("{c}")).await {
                self.events.error(format!("cleanup failed: {e}"));
            }
        }
        if pending.from_files {
            match self.paths.restore_confirmed() {
                Ok(_) => self.events.info(
                    "The confirmed configuration files were restored; the rejected ones are kept as *.rejected",
                ),
                Err(e) => self.events.error(format!("{e:#}")),
            }
        }
        self.events.emit(
            Level::Warn,
            peer.as_deref(),
            format!("Rolled back to the previous configuration: {reason}"),
        );
        Ok(())
    }

    // ---- reconciliation ------------------------------------------------------

    /// Reconciles; errors are logged only when they change.
    async fn reconcile(&mut self) {
        let result = self.reconcile_once().await;
        // The loop guard needs the ports even when not everything worked
        // (tunnels from before a restart forward traffic all the same); on
        // success `reconcile_once` has updated them.
        if result.is_err() {
            self.update_port_map().await;
        }
        if let Err(e) = result {
            let msg = e.to_string();
            if self.last_error.as_deref() != Some(msg.as_str()) {
                self.events
                    .error(format!("Cannot apply the configuration: {msg}"));
            }
            self.last_error = Some(msg);
        }
    }

    async fn reconcile_once(&mut self) -> Result<Vec<Change>, reconcile::ReconcileError> {
        // Loaded by a firewall at any time: looked at before every round.
        self.runtime.conntrack = std::path::Path::new(CONNTRACK_MAX).exists();
        let events = self.events.clone();
        let Some(cfg) = self.config.clone() else {
            self.clear_upnp(false);
            // The host waits for every network to say what it wants.
            self.host
                .reconcile(&self.network, None, |c| events.info(c.to_string()))
                .await?;
            return Ok(Vec::new());
        };
        let (mtus, underlay) = self.underlay(&cfg).await;
        self.runtime.underlay_mtu = mtus;
        self.underlay_nics = underlay.values().cloned().collect();
        if self.underlay_by_peer != underlay {
            self.underlay_by_peer = underlay;
            // The peers learn which interface a calibration changes.
            self.publish();
        }
        self.refresh_breakout(&cfg).await;
        // A trunk port with the box's address, default route or tunnel
        // packets, seen before it is attached: once per text (again when it
        // comes back after being gone).
        let trunks: Vec<String> = std::iter::once(&cfg.local.trunk)
            .chain(cfg.local.tunnel_trunks.values())
            .flatten()
            .cloned()
            .collect::<BTreeSet<String>>()
            .into_iter()
            .collect();
        let problems =
            crate::trunk_check::trunk_problems(&trunks, &self.runtime.uplinks, &self.underlay_nics);
        let trunk_warning = (!problems.is_empty()).then(|| {
            let mut text = problems.join("; ");
            text[..1].make_ascii_uppercase();
            text
        });
        if trunk_warning != self.last_trunk_warning {
            if let Some(text) = &trunk_warning {
                warn!("{text}");
                self.events.warn(text.clone());
            }
            self.last_trunk_warning = trunk_warning;
        }
        let desired = Arc::new(desired::derive_in(&self.scope(), &cfg, &self.runtime));
        for (peer, reason) in &desired.unbuilt {
            let peer = cfg.network.label(*peer);
            self.error_once(format!("No tunnel to site \"{peer}\": {reason}"));
        }
        let applied = self
            .host
            .reconcile(&self.network, Some(desired.clone()), |c| {
                events.info(c.to_string());
            })
            .await;
        // The links the host saw last serve the rest of the round; after a
        // failure (which may have changed some all the same) none do.
        self.seed_links(applied.as_ref().ok().and_then(|a| a.links.clone()));
        let applied = applied?;
        // The box waits for another network: nothing was applied.
        self.waiting = applied.waiting;
        if applied.waiting {
            return Ok(Vec::new());
        }
        let changes = applied.changes;
        for conflict in &applied.conflicts {
            self.error_once(format!(
                "Left out because another network on this box has it: {conflict}"
            ));
        }
        self.conflicts = applied.conflicts;
        self.bridges = applied.bridges;
        // Its ports lost to another network of the box, or back: the
        // sockets follow (closed, or opened again) now, as do the ports the
        // tests keep off.
        let others = self.host.ports_of_others(&self.network);
        if self.has_ports != applied.ports || self.probe_config.borrow().other_ports != others {
            self.has_ports = applied.ports;
            self.publish();
        }
        // A tunnel was built or now sends elsewhere: a keepalive through
        // NAT at once, so that the uplink learns where this site is now
        // (instead of with the next one, up to 15 s later).
        if changes
            .iter()
            .any(|c| matches!(c, Change::CreateTunnel { .. } | Change::SetRemote { .. }))
        {
            self.keepalive.send_modify(|k| k.kick += 1);
        }
        let key = topology::forwarding_key(&cfg.network);
        let network_changed = self.applied_key.as_ref().is_some_and(|k| *k != key);
        if (network_changed || reconcile::ports_changed(&changes)) && !self.bridges.is_empty() {
            let bridges = &self.bridges;
            info!(
                "Flushing learned MAC addresses of {} because the topology changed",
                bridges.join(", ")
            );
            for bridge in bridges {
                if let Err(e) = reconcile::flush_learned(&self.sys, bridge).await {
                    warn!("{e}");
                }
            }
            let now = Instant::now();
            self.flushes
                .extend(FOLLOW_UP_FLUSHES.iter().map(|d| now + *d));
        }
        self.applied_key = Some(key);
        if self.last_error.take().is_some() || !changes.is_empty() {
            info!(
                "Site \"{}\" is up to date ({} tunnels, VLANs {})",
                cfg.self_name(),
                desired.tunnels.len(),
                cfg.network.vlans
            );
        }
        self.update_port_map().await;
        self.update_switch_check(&desired);
        self.update_upnp(&desired);
        // RPS as the settings say: the transport interfaces, the trunk
        // ports and the tunnel interfaces (see `tuning`).
        let mut rps: BTreeMap<String, config::RpsMode> = desired
            .trunks
            .iter()
            .filter(|t| self.bridges.contains(&t.bridge))
            .map(|t| (t.name.clone(), cfg.local.rps_trunk))
            .collect();
        rps.extend(
            self.underlay_nics
                .iter()
                .map(|n| (n.clone(), cfg.local.rps_transport)),
        );
        rps.extend(
            desired
                .tunnels
                .iter()
                .map(|t| (t.name.clone(), cfg.local.rps_tunnel)),
        );
        crate::tuning::want(&self.network, rps);
        self.calibrate_new_tunnels(&cfg, &desired);
        Ok(changes)
    }

    /// A tunnel that came up: the receive work is calibrated with its peer
    /// (see `speedtest::calibrate`), by the side that can reach the other
    /// (a client towards its uplink; between servers the smaller identity),
    /// at most every [`CALIBRATE_AGAIN`] per interface. Also where this
    /// box's setting is not `auto` (the peer's may be); with `auto` on
    /// neither side nothing is measured.
    fn calibrate_new_tunnels(&mut self, cfg: &Config, desired: &desired::Desired) {
        let configured: BTreeSet<SiteId> = desired.tunnels.iter().map(|t| t.peer).collect();
        let up: BTreeSet<SiteId> = desired
            .tunnels
            .iter()
            .filter(|t| t.enabled)
            .map(|t| t.peer)
            .collect();
        // A tunnel that is down keeps its measurement but does not count
        // for its NIC meanwhile; one no longer configured loses it.
        let names = |set: &mut dyn Iterator<Item = &SiteId>| -> BTreeSet<String> {
            set.map(ToString::to_string).collect()
        };
        crate::tuning::tunnels(
            &names(&mut up.iter()),
            &names(&mut configured.difference(&up)),
            &names(&mut self.tunnel_peers.difference(&configured)),
        );
        // Set to `auto` just now: the tunnels that are up are measured too.
        let auto = config::RpsMode::Auto;
        let now = (cfg.local.rps_transport, cfg.local.rps_tunnel);
        let to_auto = self
            .last_rps_transport
            .is_some_and(|(t, v)| (now.0 == auto && t != auto) || (now.1 == auto && v != auto));
        let new: Vec<SiteId> = if to_auto {
            self.calibration_tried.retain(|(_, p), _| !up.contains(p));
            up.iter().copied().collect()
        } else {
            up.difference(&self.tunnels_up).copied().collect()
        };
        self.tunnels_up = up;
        self.tunnel_peers = configured;
        self.last_rps_transport = Some(now);
        let me = self.own_id();
        for tunnel in topology::tunnels_for(&cfg.network, cfg.self_id()) {
            let peer = tunnel.peer.id;
            let starts = match tunnel.kind {
                TunnelKind::Uplink => true,
                TunnelKind::Client => false,
                TunnelKind::Server => me.is_some_and(|me| me < peer),
            };
            if !starts || !new.contains(&peer) {
                continue;
            }
            let Some(nic) = self.underlay_by_peer.get(&peer).cloned() else {
                continue;
            };
            // Each tunnel at most every CALIBRATE_AGAIN by itself.
            if self
                .calibration_tried
                .get(&(nic, peer))
                .is_some_and(|at| at.elapsed() < CALIBRATE_AGAIN)
            {
                continue;
            }
            self.start_calibration(peer, true, None);
        }
    }

    /// The breakouts with UPnP whose router end is in place, for the gateway
    /// service; what is gone of the others goes from the runtime too.
    fn update_upnp(&mut self, desired: &desired::Desired) {
        // Those of the networks (the one above the tunnel port too); what
        // else listens on the box, the gateway reads at each request.
        let mut reserved = self.host.ports_of_others(&self.network);
        reserved.extend(wanderlan_core::merge::ports(desired));
        let site = self.own_id().map(|id| id.to_string()).unwrap_or_default();
        // What was saved goes to its gateway when that starts (once), and
        // only while its breakout has UPnP (its uplink may come later).
        self.upnp_saved.retain(|router, saved| {
            desired
                .breakout
                .iter()
                .any(|b| b.router == *router && b.id == saved.id && b.upnp)
        });
        let before = self.upnp.borrow().list.clone();
        let mut list: Vec<crate::upnp::Target> = desired
            .breakout
            .iter()
            .filter(|b| self.bridges.contains(&b.bridge))
            .filter_map(|b| {
                let dev = b.upnp_uplink()?;
                Some(crate::upnp::Target {
                    id: b.id,
                    vid: b.vid,
                    router: b.router.clone(),
                    mark: b.mark(),
                    uplink: dev.to_string(),
                    // A public one, where it has several.
                    address: self.runtime.uplinks.by_name.get(dev).and_then(|u| {
                        u.v4.iter()
                            .copied()
                            .find(|a| wanderlan_core::breakout::is_public(std::net::IpAddr::V4(*a)))
                            .or_else(|| u.v4.first().copied())
                    }),
                    reserved: reserved.clone(),
                    seed: format!("{site} {} {}", self.network, b.id),
                    natpmp: b.natpmp,
                    restore: None,
                })
            })
            .collect();
        for target in &mut list {
            target.restore = match before
                .iter()
                .find(|t| t.router == target.router && t.id == target.id)
            {
                // Its gateway runs: as it was (no change for it).
                Some(running) => running.restore.clone(),
                None => self.upnp_saved.remove(&target.router),
            };
        }
        self.runtime
            .upnp
            .retain(|id, _| list.iter().any(|t| t.id == *id));
        self.upnp_status
            .retain(|router, _| list.iter().any(|t| t.router == *router));
        self.upnp.send_if_modified(|t| {
            let changed = t.list != list;
            if changed {
                t.list = list;
            }
            changed
        });
        self.save_upnp();
    }

    /// Closes ports of a breakout by hand: one, or every one of a device.
    async fn upnp_close(
        &mut self,
        params: api::UpnpCloseParams,
    ) -> Result<api::UpnpClosed, ApiError> {
        let device = params
            .device
            .as_deref()
            .map(|d| {
                d.parse::<Ipv4Addr>()
                    .map_err(|_| ApiError::new(format!("{d} is no IPv4 address")))
            })
            .transpose()?;
        if params.port.is_none() && device.is_none() {
            return Err(ApiError::new("give a port or the address of a device"));
        }
        let vid = self
            .upnp
            .borrow()
            .list
            .iter()
            .find(|t| t.router == params.router)
            .map(|t| t.vid);
        let Some(vid) = vid else {
            return Err(ApiError::new(format!(
                "{} has no UPnP on this site",
                params.router
            )));
        };
        let (reply, answer) = oneshot::channel();
        let close = crate::upnp::Close {
            router: params.router,
            port: params.port,
            device,
            reply,
        };
        if self.upnp_closes.send(close).await.is_err() {
            return Err(ApiError::new("the UPnP gateway does not run"));
        }
        let closed = tokio::time::timeout(Duration::from_secs(10), answer)
            .await
            .ok()
            .and_then(Result::ok)
            .flatten()
            .ok_or_else(|| ApiError::new("the UPnP gateway of that VLAN does not run (yet)"))?;
        if !closed.is_empty() {
            let ports: Vec<String> = closed
                .iter()
                .map(|m| {
                    format!(
                        "{} {} → {}:{}",
                        m.proto.upper(),
                        m.external,
                        m.client,
                        m.port
                    )
                })
                .collect();
            self.events.info(format!(
                "UPnP of VLAN {vid}: closed by hand: {}",
                ports.join(", ")
            ));
        }
        Ok(api::UpnpClosed { closed })
    }

    /// No gateway any more (a reset, no configuration): their ports go,
    /// here and at the router in front. `forget`: nothing is kept for the
    /// next start either (a reset); else `upnp.json` stays as it is.
    fn clear_upnp(&mut self, forget: bool) {
        self.upnp.send_if_modified(|t| {
            let changed = !t.list.is_empty();
            t.list.clear();
            changed
        });
        self.upnp_status.clear();
        self.runtime.upnp.clear();
        if forget {
            self.upnp_saved.clear();
            self.save_upnp();
        }
    }

    /// Writes `upnp.json`: the ports of every gateway and the MAC addresses
    /// of their devices, and what waits for its gateway still. Only where
    /// it changed.
    fn save_upnp(&mut self) {
        let mut all = self.upnp_saved.clone();
        for target in &self.upnp.borrow().list {
            let Some(status) = self.upnp_status.get(&target.router) else {
                // Its gateway did not report yet: what it takes up.
                if let Some(saved) = &target.restore {
                    all.insert(target.router.clone(), saved.clone());
                }
                continue;
            };
            if status.mappings.is_empty() {
                continue;
            }
            all.insert(
                target.router.clone(),
                crate::upnp::Saved {
                    id: target.id,
                    mappings: status.mappings.clone(),
                    macs: status
                        .devices
                        .iter()
                        .filter_map(|d| Some((d.address.parse().ok()?, d.mac.clone()?)))
                        .collect(),
                },
            );
        }
        let text = serde_json::to_string_pretty(&all).unwrap_or_default();
        if self.upnp_written.as_ref() == Some(&text) {
            return;
        }
        let path = self.paths.upnp();
        let written = if all.is_empty() {
            std::fs::remove_file(&path)
                .or_else(|e| {
                    if e.kind() == std::io::ErrorKind::NotFound {
                        Ok(())
                    } else {
                        Err(e)
                    }
                })
                .map_err(anyhow::Error::from)
        } else {
            crate::files::write_atomic(&path, &text)
        };
        match written {
            Ok(()) => self.upnp_written = Some(text),
            Err(e) => self.error_once(format!(
                "Cannot keep the UPnP ports for the next start in {}: {e:#}",
                path.display()
            )),
        }
    }

    /// Writes `measured.json`: what was measured through the tunnels to the
    /// peers still in the network (the others are dropped), for the next
    /// start; removed where nothing is left.
    fn save_measured(&mut self) {
        let network = self.config.as_ref().map(|c| &c.network);
        self.runtime
            .measured_up
            .retain(|peer, _| network.is_some_and(|n| n.site(*peer).is_some()));
        let path = self.paths.measured();
        if let Err(e) = crate::shaping::save(&path, &self.runtime.measured_up) {
            self.error_once(format!(
                "Cannot keep what was measured through the tunnels for the next start in {}: {e:#}",
                path.display()
            ));
        }
    }

    /// The gateway of a breakout reported: its mappings into the rules (a
    /// reconcile where they changed), its state into the status.
    async fn upnp_event(
        &mut self,
        router: String,
        id: u16,
        mappings: Vec<wanderlan_core::upnp::PortMapping>,
        status: api::UpnpStatus,
        notes: Vec<String>,
    ) {
        // A gateway that is going (its breakout went): nothing to keep.
        let Some(vid) = self
            .upnp
            .borrow()
            .list
            .iter()
            .find(|t| t.router == router)
            .map(|t| t.vid)
        else {
            return;
        };
        for note in notes {
            self.events.info(format!("UPnP of VLAN {vid}: {note}"));
        }
        self.upnp_status.insert(router, status);
        self.save_upnp();
        // What the rules take: a renewal (only `expires`) changes none.
        let rules = |list: &[wanderlan_core::upnp::PortMapping]| {
            list.iter()
                .map(|m| (m.proto, m.external, m.client, m.port))
                .collect::<BTreeSet<_>>()
        };
        let before = self
            .runtime
            .upnp
            .get(&id)
            .map(|l| rules(l))
            .unwrap_or_default();
        let same = before == rules(&mappings);
        if mappings.is_empty() {
            self.runtime.upnp.remove(&id);
        } else {
            self.runtime.upnp.insert(id, mappings);
        }
        if !same {
            self.reconcile().await;
        }
    }

    /// Tells the switch check which mapped VLANs of the trunks to look at,
    /// through which tunnels. A trunk (or VLAN) that is no longer mapped is
    /// no longer in one switch network with a peer either.
    fn update_switch_check(&mut self, desired: &desired::Desired) {
        let broadcast = &self.runtime.dhcp_broadcast;
        let list: Vec<shared_switch::Target> = desired
            .trunks
            .iter()
            .filter(|t| self.bridges.contains(&t.bridge))
            .flat_map(|trunk| {
                desired::dropped_mappings(&trunk.tc)
                    .into_iter()
                    .map(move |m| shared_switch::Target {
                        trunk: trunk.name.clone(),
                        vid: m.shared,
                        local: m.local,
                        broadcast: broadcast.contains(&(trunk.name.clone(), m.shared)),
                        tunnels: desired
                            .tunnels
                            .iter()
                            .filter(|t| {
                                t.bridge == trunk.bridge
                                    && t.enabled
                                    && t.vlans.contains_key(&m.shared)
                            })
                            .map(|t| t.name.clone())
                            .collect(),
                    })
            })
            .collect();
        let gone: Vec<(String, u16)> = self
            .shared
            .keys()
            .filter(|(trunk, vid)| !list.iter().any(|t| t.trunk == *trunk && t.vid == *vid))
            .cloned()
            .collect();
        for key in &gone {
            self.shared.remove(key);
            // Taken out with the next reconcile.
            self.runtime.dhcp_broadcast.remove(key);
        }
        // The VLAN on the trunk of a mapping may change while it stays
        // shared.
        for target in &list {
            if let Some(state) = self.shared.get_mut(&(target.trunk.clone(), target.vid)) {
                state.local = target.local;
            }
        }
        let source = shared_switch::marker_source(
            &self.own_id().map(|id| id.fingerprint()).unwrap_or_else(|| {
                self.config
                    .as_ref()
                    .map(|c| c.self_name().to_string())
                    .unwrap_or_default()
            }),
        );
        self.switch_check.send_if_modified(|t| {
            let changed = t.list != list || t.source != source;
            t.list = list;
            t.source = source;
            changed
        });
    }

    /// The switch check found `trunk` in one switch network with a peer for
    /// VLAN `vid` (or no longer). Harmless as such: noted, and the DHCP
    /// there is watched. When it ends, so does the broadcast rule.
    async fn shared_switch(&mut self, trunk: String, vid: u16, local: Option<u16>, shared: bool) {
        let key = (trunk, vid);
        if shared {
            if self.shared.contains_key(&key) {
                return;
            }
            let state = SharedState {
                local,
                since_ms: history::now_ms(),
                lost: BTreeSet::new(),
            };
            let note = api::SharedSwitch::notes(&[state.status(&key, false)]).join("");
            self.shared.insert(key, state);
            self.events
                .emit(Level::Info, None, format!("{note}; watching its DHCP"));
        } else {
            if self.shared.remove(&key).is_none() {
                return;
            }
            let (trunk, vid) = &key;
            self.events.emit(
                Level::Info,
                None,
                format!(
                    "VLAN {vid} no longer arrives unmapped at trunk {trunk}: no longer in one switch network with a peer"
                ),
            );
            if self.runtime.dhcp_broadcast.remove(&key) {
                self.reconcile().await;
            }
        }
    }

    /// The DHCP watch of a shared trunk: unanswered requests ask for
    /// broadcast replies from now on; if they stay unanswered, a warning
    /// (until the client gets a reply).
    async fn dhcp_event(
        &mut self,
        key: (String, u16),
        local: Option<u16>,
        client: String,
        event: shared_switch::DhcpEvent,
    ) {
        let broadcast = self.runtime.dhcp_broadcast.contains(&key);
        let Some(state) = self.shared.get_mut(&key) else {
            return;
        };
        state.local = local;
        let status = state.status(&key, broadcast);
        let here = status.here();
        let (trunk, vid) = &key;
        match event {
            shared_switch::DhcpEvent::Unanswered { broadcast: false } => {
                if !broadcast {
                    self.runtime.dhcp_broadcast.insert(key.clone());
                    self.events.emit(
                        Level::Info,
                        None,
                        format!(
                            "DHCP requests of {client} in {here} at trunk {trunk} went unanswered {} times in a row; the trunk is in one switch network with a peer: DHCP requests from {here} ask for broadcast replies from now on",
                            shared_switch::UNANSWERED
                        ),
                    );
                    self.reconcile().await;
                }
            }
            shared_switch::DhcpEvent::Unanswered { broadcast: true } => {
                let first = state.lost.is_empty();
                if state.lost.insert(client) && first {
                    let status = state.status(&key, broadcast);
                    if let Some(warning) = status.warning() {
                        self.events.emit(Level::Warn, None, warning);
                    }
                }
            }
            // A new watch knows nothing yet: what the old one reported no
            // longer holds (it would never be taken back).
            shared_switch::DhcpEvent::Restarted => state.lost.clear(),
            shared_switch::DhcpEvent::Recovered => {
                if state.lost.remove(&client) && state.lost.is_empty() {
                    self.events.emit(
                        Level::Info,
                        None,
                        format!(
                            "DHCP replies for {here} (VLAN {vid}) arrive at trunk {trunk} again"
                        ),
                    );
                }
            }
        }
    }

    /// The trunks in one switch network with a peer, for the status.
    fn shared_switch_status(&self) -> Vec<api::SharedSwitch> {
        self.shared
            .iter()
            .map(|(key, state)| state.status(key, self.runtime.dhcp_broadcast.contains(key)))
            .collect()
    }

    /// What the local breakouts depend on besides the configuration: the
    /// uplinks (always: the status shows them, so the first breakout can
    /// choose one) and the sysctls (only while this site has a breakout).
    async fn refresh_breakout(&mut self, cfg: &config::Config) {
        match self.sys.uplinks().await {
            Ok(uplinks) => self.runtime.uplinks = uplinks,
            Err(e) => debug!("{e}"),
        }
        // Only a client breaks out.
        if cfg
            .self_site()
            .is_none_or(|s| s.breakout.is_empty() || wanderlan_core::topology::is_server(s))
        {
            self.runtime.sysctls.clear();
            self.forward_drops.clear();
            return;
        }
        self.forward_drops = wanderlan_core::sys::breakout::read_forward_drops().await;
        let uplinks = &self.runtime.uplinks;
        let mut devs: BTreeSet<String> = BTreeSet::new();
        devs.extend(uplinks.auto4.clone());
        devs.extend(uplinks.auto6.clone());
        devs.extend(
            cfg.self_site()
                .into_iter()
                .flat_map(|s| s.breakout.values().filter_map(|b| b.uplink.clone())),
        );
        devs.extend(
            uplinks
                .by_name
                .keys()
                .filter(|n| wanderlan_core::breakout::is_breakout_name(n))
                .cloned(),
        );
        let sysctls = &self.sys.sysctls;
        let mut values: BTreeMap<String, String> =
            desired::breakout_sysctl_paths(devs.iter().map(String::as_str))
                .into_iter()
                .filter_map(|p| sysctls.read(&p).map(|v| (p, v)))
                .collect();
        // What wanderlan changed counts with its value before: the wish
        // stays the same once it is fulfilled.
        for (path, changed) in sysctls.changed() {
            values.insert(path, changed.original);
        }
        self.runtime.sysctls = values;
        self.runtime.sysctl_writable = sysctls.writable();
        self.runtime.bpf_unavailable = self.sys.bpf_unavailable();
        self.runtime.ipv6_disabled =
            !std::path::Path::new(wanderlan_core::sys::breakout::SYSCTL_ROOT)
                .join("ipv6")
                .exists();
    }

    /// Forgets the learned MAC addresses of the bridges of this network.
    async fn flush_bridges(&self) {
        for name in &self.bridges {
            if let Err(e) = reconcile::flush_learned(&self.sys, name).await {
                warn!("{e}");
            }
        }
    }

    /// wanderlan's bridges with segments of this network: as the host put
    /// them last (another network may share one), until then as derived.
    fn own_bridges(&self, links: &[wanderlan_core::sys::LinkState]) -> Vec<(u32, String)> {
        let mine: BTreeSet<String> = if self.bridges.is_empty() {
            self.derived()
                .desired
                .map(|d| d.bridges().map(str::to_string).collect())
                .unwrap_or_default()
        } else {
            self.bridges.iter().cloned().collect()
        };
        owned_bridges(links)
            .into_iter()
            .filter(|(_, name)| mine.contains(name))
            .collect()
    }

    /// This network, for its desired state.
    fn scope(&self) -> desired::Scope {
        desired::Scope {
            tag: self.tag,
            name: (self.network != api::DEFAULT_NETWORK).then(|| self.network.clone()),
        }
    }

    /// True for a tunnel interface of this network (of any version).
    fn is_own_tunnel(&self, name: &str) -> bool {
        topology::tunnel_tag(name) == Some(self.tag)
            || (self.tag == topology::DEFAULT_TAG
                && name.starts_with(topology::LEGACY_TUNNEL_PREFIX))
    }

    /// True for a tunnel interface of another network of the box (in a
    /// bridge both share: not a port of this network).
    fn is_foreign_tunnel(&self, name: &str) -> bool {
        topology::is_tunnel_name(name) && !self.is_own_tunnel(name)
    }

    /// Tells the loop guard which interfaces are bridges and tunnel ports.
    async fn update_port_map(&self) {
        let Ok(links) = self.links(KERNEL_TTL).await else {
            return;
        };
        let bridges: BTreeSet<u32> = self
            .own_bridges(&links)
            .into_iter()
            .map(|(i, _)| i)
            .collect();
        let tunnels = links
            .iter()
            .filter(|l| {
                self.is_own_tunnel(&l.name) && l.master.is_some_and(|m| bridges.contains(&m))
            })
            .map(|l| (l.index, (l.name.clone(), l.isolated.unwrap_or(false))))
            .collect();
        // Further trunk ports (not the first of their list): a loop between
        // two trunk ports shuts the later one down.
        let further: BTreeSet<&str> = self.config.as_ref().map_or_else(BTreeSet::new, |cfg| {
            std::iter::once(&cfg.local.trunk)
                .chain(cfg.local.tunnel_trunks.values())
                .flat_map(|ports| ports.iter().skip(1))
                .map(String::as_str)
                .collect()
        });
        let trunks = links
            .iter()
            .filter(|l| further.contains(l.name.as_str()))
            .map(|l| (l.index, l.name.clone()))
            .collect();
        let new = PortMap {
            bridges,
            tunnels,
            trunks,
        };
        self.ports.send_if_modified(|m| {
            let changed = *m != new;
            if changed {
                *m = new.clone();
            }
            changed
        });
    }

    /// The links of the box, at most `max_age` old: the reconcile, the
    /// loop guard, the status and the API all ask for them, and a
    /// reconcile leaves those it saw last.
    async fn links(&self, max_age: Duration) -> wanderlan_core::sys::SysResult<Links> {
        let cached = self
            .links_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .filter(|(at, _)| at.elapsed() < max_age)
            .map(|(_, links)| links.clone());
        if let Some(links) = cached {
            return Ok(links);
        }
        let mut links = self.sys.links().await?;
        // (As the host gives those of a reconcile.)
        links.sort_by_key(|l| l.index);
        let links = Arc::new(links);
        self.seed_links(Some(links.clone()));
        Ok(links)
    }

    /// Keeps `links` as read now (`None`: forgets those kept).
    fn seed_links(&self, links: Option<Links>) {
        *self
            .links_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            links.map(|l| (Instant::now(), l));
    }

    // ---- status --------------------------------------------------------------

    async fn interfaces(&self) -> Result<Vec<Interface>, ApiError> {
        let links = self.links(KERNEL_TTL).await.map_err(api_err)?;
        let carries: BTreeMap<u32, Vec<String>> = self
            .tunnel_interfaces()
            .await
            .into_iter()
            .map(|(index, peers)| {
                (
                    index,
                    peers.into_iter().map(|p| self.peer_label(p)).collect(),
                )
            })
            .collect();
        Ok(interface_list(&links, &carries))
    }

    /// Peer → MTU of the interface its tunnel leaves by (an upper bound of the
    /// path MTU, for the MSS until the path is measured), and the names of
    /// these interfaces (the tunnel packets come in by them too).
    async fn underlay(&self, cfg: &Config) -> (BTreeMap<SiteId, u16>, BTreeMap<SiteId, String>) {
        let mut mtus = BTreeMap::new();
        let mut names = BTreeMap::new();
        let by_index = self.tunnel_interfaces().await;
        if by_index.is_empty() {
            return (mtus, names);
        }
        // (Those the last reconcile saw: an interface towards the peers
        // rarely changes. One they do not know yet, a VPN that came up, is
        // read now.)
        let Ok(mut links) = self.links(self.reconcile_interval).await else {
            return (mtus, names);
        };
        if by_index
            .keys()
            .any(|index| !links.iter().any(|l| l.index == *index))
        {
            let Ok(now) = self.links(Duration::ZERO).await else {
                return (mtus, names);
            };
            links = now;
        }
        for (index, peers) in by_index {
            let Some(link) = links.iter().find(|l| l.index == index) else {
                continue;
            };
            for peer in peers {
                if cfg.network.site(peer).is_none() {
                    continue;
                }
                names.insert(peer, link.name.clone());
                if let Ok(mtu) = u16::try_from(link.mtu) {
                    mtus.insert(peer, mtu);
                }
            }
        }
        (mtus, names)
    }

    /// Interface index → the peers whose tunnel leaves through it, as the
    /// kernel routes the tunnel packets (from our address, with the policy
    /// rules, e.g. of a VPN).
    async fn tunnel_interfaces(&self) -> BTreeMap<u32, Vec<SiteId>> {
        let mut out: BTreeMap<u32, Vec<SiteId>> = BTreeMap::new();
        let Some(cfg) = &self.config else {
            return out;
        };
        let local = cfg.self_site().map(|s| s.address);
        // Once per address (the clients behind one NAT share it).
        let mut routes: BTreeMap<Ipv4Addr, Option<u32>> = BTreeMap::new();
        for tunnel in topology::tunnels_for(&cfg.network, cfg.self_id()) {
            let address = tunnel.peer.address;
            let index = match routes.get(&address) {
                Some(index) => *index,
                None => {
                    let index = self.route(address, local).await;
                    routes.insert(address, index);
                    index
                }
            };
            if let Some(index) = index {
                out.entry(index).or_default().push(tunnel.peer.id);
            }
        }
        out
    }

    /// The index of the interface packets to `address` from `local` leave
    /// by, at most [`KERNEL_TTL`] old (`None`: no route, or it cannot be
    /// read).
    async fn route(&self, address: Ipv4Addr, local: Option<Ipv4Addr>) -> Option<u32> {
        let lock = || {
            self.routes_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        };
        if let Some((_, index)) = lock()
            .get(&(address, local))
            .filter(|(at, _)| at.elapsed() < KERNEL_TTL)
        {
            return *index;
        }
        match self.sys.output_interface(address, local).await {
            Ok(index) => {
                let mut routes = lock();
                routes.retain(|_, (at, _)| at.elapsed() < KERNEL_TTL);
                routes.insert((address, local), (Instant::now(), index));
                index
            }
            Err(e) => {
                debug!("{e}");
                None
            }
        }
    }

    /// The traffic per VLAN on the ports of our bridges.
    /// The traffic of the tunnels and trunk ports and the round trips of
    /// the peers recorded after `since_ms` (all of the last hour without).
    fn history(&self, since_ms: Option<u64>) -> wanderlan_core::api::History {
        use wanderlan_core::api::{History as Answer, PeerHistory, PortHistory};
        let since = since_ms.unwrap_or(0);
        let trunks: Vec<String> = self.config.as_ref().map_or_else(Vec::new, |cfg| {
            let mut ports: Vec<String> = std::iter::once(&cfg.local.trunk)
                .chain(cfg.local.tunnel_trunks.values())
                .flatten()
                .cloned()
                .collect();
            ports.sort();
            ports.dedup();
            ports
        });
        let recorded = self.history.read().ok();
        let traffic = |name: &str| {
            recorded
                .as_ref()
                .map_or_else(Vec::new, |h| h.since(name, since))
        };
        Answer {
            now_ms: history::now_ms(),
            started_ms: self.started_ms,
            interval_ms: history::duration_ms(stats::INTERVAL),
            peers: self.config.as_ref().map_or_else(Vec::new, |cfg| {
                topology::tunnels_for(&cfg.network, cfg.self_id())
                    .iter()
                    .map(|t| PeerHistory {
                        traffic: traffic(&t.ifname(self.tag)),
                        rtt: recorded
                            .as_ref()
                            .map_or_else(Vec::new, |h| h.rtt_since(t.peer.id, since)),
                        name: cfg.network.label(t.peer.id),
                    })
                    .collect()
            }),
            trunks: trunks
                .into_iter()
                .map(|port| PortHistory {
                    traffic: traffic(&port),
                    port,
                })
                .collect(),
        }
    }

    async fn vlan_traffic(&self) -> Result<VlanTraffic, ApiError> {
        let links = self.links(KERNEL_TTL).await.map_err(api_err)?;
        let bridges = self.own_bridges(&links);
        let without: Vec<&str> = links
            .iter()
            .filter(|l| bridges.iter().any(|(i, _)| *i == l.index))
            .filter(|l| !matches!(l.kind, LinkKind::Bridge(o) if o.vlan_stats))
            .map(|l| l.name.as_str())
            .collect();
        let note = if !self.sys.vlan_stats_supported() {
            Some("the kernel has no per-VLAN counters per port".to_string())
        } else if bridges.is_empty() {
            Some("there is no bridge yet".to_string())
        } else if !without.is_empty() {
            Some(format!(
                "{} does not count per VLAN yet; it is built anew when the daemon starts",
                without.join(", ")
            ))
        } else {
            None
        };
        let ports_of_ours: BTreeSet<&str> = links
            .iter()
            .filter(|l| {
                l.master
                    .is_some_and(|m| bridges.iter().any(|(i, _)| *i == m))
                    && !self.is_foreign_tunnel(&l.name)
            })
            .map(|l| l.name.as_str())
            .collect();
        // Asked for: the sampler reads the counters from now on. Until it
        // has, the counters as they are now (rates 0).
        let fresh = match self.vlan_rates.write() {
            Ok(mut v) => {
                v.wanted = Some(std::time::Instant::now());
                v.is_fresh().then(|| (v.rates.clone(), v.at_ms))
            }
            Err(_) => None,
        };
        let (rates, sampled_ms) = match fresh {
            Some(fresh) => fresh,
            None => {
                let counters = self.sys.vlan_stats().await.unwrap_or_default();
                let names: std::collections::HashMap<u32, &str> =
                    links.iter().map(|l| (l.index, l.name.as_str())).collect();
                let rates =
                    stats::counters_only(&counters, |i| names.get(&i).map(|n| (*n).to_string()));
                (rates, None)
            }
        };
        let ports = rates
            .into_iter()
            .filter(|((port, _), _)| ports_of_ours.contains(port.as_str()))
            .map(|((port, vid), r)| VlanPortTraffic {
                peer: self.config.as_ref().and_then(|c| {
                    topology::peer_of(&c.network, self.tag, &port).map(|s| c.network.label(s.id))
                }),
                port,
                vid,
                rx_bps: r.rx_bps,
                tx_bps: r.tx_bps,
                rx_bytes: r.counters.rx_bytes,
                tx_bytes: r.counters.tx_bytes,
                rx_packets: r.counters.rx_packets,
                tx_packets: r.counters.tx_packets,
            })
            .collect();
        Ok(VlanTraffic {
            available: note.is_none(),
            note,
            ports,
            sampled_ms,
        })
    }

    /// The desired state, the fingerprints and the confirmed version, from
    /// the cache while neither the configuration nor the runtime changed.
    fn derived(&self) -> Derived {
        let mut guard = self
            .derived
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(d) = guard
            .as_ref()
            .filter(|d| d.config_id == self.config_id && d.runtime == self.runtime)
        {
            return d.clone();
        }
        let fresh = Derived {
            config_id: self.config_id,
            runtime: self.runtime.clone(),
            desired: self
                .config
                .as_ref()
                .map(|cfg| Arc::new(desired::derive_in(&self.scope(), cfg, &self.runtime))),
            fingerprint: self
                .config
                .as_ref()
                .map(|c| config::fingerprint(&c.network))
                .unwrap_or_default(),
            confirmed: self.confirmed.as_ref().map(|c| Version::of(&c.network)),
        };
        *guard = Some(fresh.clone());
        fresh
    }

    /// MAC addresses per bridge port (learned ones), at most
    /// `FDB_CACHE_TTL` old: the FDB can be large and the status is asked
    /// for every second.
    async fn macs_per_port(&self) -> MacCounts {
        let cached = self
            .fdb_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .filter(|(at, _)| at.elapsed() < FDB_CACHE_TTL)
            .map(|(_, counts)| counts.clone());
        if let Some(counts) = cached {
            return counts;
        }
        let fdb = self.sys.fdb().await.unwrap_or_default();
        self.count_macs(&fdb)
    }

    /// Counts the learned addresses per port and keeps the result.
    fn count_macs(
        &self,
        fdb: &[wanderlan_core::sys::observe::FdbEntry],
    ) -> Arc<BTreeMap<u32, usize>> {
        let mut counts: BTreeMap<u32, usize> = BTreeMap::new();
        for e in fdb.iter().filter(|e| !e.permanent) {
            *counts.entry(e.port).or_default() += 1;
        }
        let counts = Arc::new(counts);
        *self
            .fdb_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((Instant::now(), counts.clone()));
        counts
    }

    async fn mac_table(&self) -> Result<Vec<MacEntry>, ApiError> {
        let links = self.links(KERNEL_TTL).await.map_err(api_err)?;
        let fdb = self.sys.fdb().await.map_err(api_err)?;
        // Fresh anyway: the status gets the counts from it too.
        self.count_macs(&fdb);
        let bridges: BTreeSet<u32> = self
            .own_bridges(&links)
            .into_iter()
            .map(|(i, _)| i)
            .collect();
        let names: std::collections::HashMap<u32, &str> =
            links.iter().map(|l| (l.index, l.name.as_str())).collect();
        let name_of = |i: u32| {
            names
                .get(&i)
                .map_or_else(|| format!("#{i}"), |n| (*n).to_string())
        };
        let mut out: Vec<MacEntry> = fdb
            .into_iter()
            .filter(|e| !e.permanent && e.bridge.is_some_and(|b| bridges.contains(&b)))
            .map(|e| (name_of(e.port), e))
            .filter(|(port, _)| !self.is_foreign_tunnel(port))
            .map(|(port, e)| MacEntry {
                peer: self.config.as_ref().and_then(|c| {
                    topology::peer_of(&c.network, self.tag, &port).map(|s| c.network.label(s.id))
                }),
                mac: format_mac(&e.mac),
                vlan: e.vlan,
                port,
                age_secs: e.updated_secs,
            })
            .collect();
        out.sort_by(|a, b| a.port.cmp(&b.port).then(a.mac.cmp(&b.mac)));
        Ok(out)
    }

    /// What the status reads of the kernel besides the links, at most
    /// [`KERNEL_TTL`] old and never from before a reconcile that changed
    /// something; with the shapers (`shapes`) and the IPv6 routers the
    /// programs learned (`routers6`) where asked for.
    async fn kernel_view(&self, shapes: bool, routers6: bool) -> Arc<KernelView> {
        let applied = self.host.applied_count();
        let cached = self
            .kernel_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .filter(|v| {
                v.at.elapsed() < KERNEL_TTL
                    && v.applied == applied
                    && (!shapes || v.shapes.is_some())
                    && (!routers6 || v.routers6.is_some())
            })
            .cloned();
        if let Some(view) = cached {
            return view;
        }
        let at = Instant::now();
        let programs = self.sys.net.programs_in_place().await.unwrap_or_else(|e| {
            debug!("{e}");
            Vec::new()
        });
        let counts = self.sys.hook_counts().await.unwrap_or_else(|e| {
            debug!("{e}");
            BTreeMap::new()
        });
        let shapes = if shapes {
            Some(self.sys.shape_state().await)
        } else {
            None
        };
        let routers6 = if routers6 {
            Some(self.sys.routers6().await.unwrap_or_else(|e| {
                debug!("{e}");
                Vec::new()
            }))
        } else {
            None
        };
        let view = Arc::new(KernelView {
            at,
            applied,
            programs,
            counts,
            shapes,
            routers6,
        });
        *self
            .kernel_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(view.clone());
        view
    }

    async fn status(&self) -> Status {
        let links = self.links(KERNEL_TTL).await.unwrap_or_default();
        let macs_per_port = self.macs_per_port().await;
        let derived = self.derived();
        let probes = self.probes.read().map(|t| t.clone()).unwrap_or_default();
        let rates = self.rates.read().map(|r| r.clone()).unwrap_or_default();
        let confirmed_fp = derived
            .confirmed
            .as_ref()
            .map(|v| v.fingerprint.clone())
            .unwrap_or_default();
        let pending = self.pending.as_ref().map(|p| PendingChange {
            remaining_secs: p
                .deadline
                .saturating_duration_since(Instant::now())
                .as_secs(),
            source: p.source.clone(),
        });
        let blocked: Vec<String> = self.runtime.blocked.iter().cloned().collect();
        let Some(cfg) = &self.config else {
            let view = self.kernel_view(false, false).await;
            return Status {
                version: wanderlan_core::version_line().into(),
                state: SiteState::Unconfigured,
                site: None,
                address: None,
                online: false,
                trunk: None,
                vlans: None,
                revision: 0,
                fingerprint: String::new(),
                local_fingerprint: String::new(),
                pending,
                last_error: self.last_error.clone(),
                peers: Vec::new(),
                sites: Vec::new(),
                blocked,
                invites: 0,
                trunk_traffic: None,
                trunks: Vec::new(),
                trunk_ports: Vec::new(),
                missing_ports: Vec::new(),
                sync_problem: None,
                site_id: self.own_id().map(|id| id.to_string()),
                breakout: Vec::new(),
                uplinks: Vec::new(),
                network: self.network.clone(),
                tag: self.tag,
                networks: self.host.networks(),
                conflicts: Vec::new(),
                shared_switch: Vec::new(),
                kernel: self.kernel_notes(),
                bpf_access: self.sys.bpf_access(),
                bpf_attach: self.sys.bpf_attach(),
                bpf_programs: self.bpf_programs(&links, &view),
            };
        };
        let desired = derived
            .desired
            .clone()
            .unwrap_or_else(|| Arc::new(desired::derive(cfg, &self.runtime)));
        let me = cfg.self_site();
        let tunnels = topology::tunnels_for(&cfg.network, cfg.self_id());
        let direct: BTreeSet<SiteId> = tunnels.iter().map(|t| t.peer.id).collect();
        // (IPv6 routers learned only where IPv6 breaks out.)
        let wants_routers6 = desired.breakout.iter().any(|b| b.v6.is_ok());
        let view = self.kernel_view(self.shaping(), wants_routers6).await;
        let counted = self.counted(&desired, &links, &view);
        // The shapers of the tunnels, read where the setting is on.
        let shapes = view.shapes.as_ref().filter(|_| self.shaping());
        let peers = tunnels
            .iter()
            .map(|t| {
                let port = t.ifname(self.tag);
                let link = links.iter().find(|l| l.name == port);
                let self_online = me.is_none_or(|s| s.online);
                let port_state = if self.runtime.blocked.contains(&port) {
                    PortState::Blocked
                } else if !self_online || !t.peer.online {
                    PortState::Offline
                } else {
                    match link {
                        None => PortState::Missing,
                        Some(l) if l.admin_up => PortState::Up,
                        Some(_) => PortState::Down,
                    }
                };
                let macs = link.map_or(0, |l| macs_per_port.get(&l.index).copied().unwrap_or(0));
                let id = t.peer.id;
                let probe = probes.get(&id);
                let mss = desired
                    .mss
                    .iter()
                    .find(|r| r.port == port && r.dir == PortDir::Out && !r.ipv6)
                    .map(|r| r.mss)
                    // (Clamped by the BPF programs: none without them.)
                    .filter(|_| self.sys.bpf_unavailable().is_none());
                let (rx_bps, tx_bps) = rates.get(&port).copied().unwrap_or_default();
                let announce = probe.and_then(|p| p.announce);
                let vni = desired
                    .tunnels
                    .iter()
                    .find(|d| d.name == port)
                    .map(|d| d.params.vni);
                let vlans = desired
                    .tunnels
                    .iter()
                    .find(|d| d.name == port)
                    .map(|d| {
                        d.vlans
                            .keys()
                            .copied()
                            .collect::<config::VlanSet>()
                            .to_string()
                    })
                    .unwrap_or_default();
                let down_reason = desired
                    .tunnels
                    .iter()
                    .find(|d| d.name == port)
                    .and_then(|d| d.down_reason.clone())
                    .or_else(|| desired.unbuilt.get(&id).cloned());
                // Packets split by this box before the tunnel, or why not.
                let split_error = desired
                    .frag
                    .contains_key(&port)
                    .then(|| self.sys.bpf_unavailable())
                    .flatten();
                let split_above = desired
                    .frag
                    .get(&port)
                    .copied()
                    .filter(|_| split_error.is_none());
                // (A Packet Too Big only where IPv6 may be that large.)
                let split_count = |what, min: u16| {
                    split_above
                        .filter(|limit| *limit >= min)
                        .and(link)
                        .and_then(|l| counted(l.index, Direction::Egress, what))
                };
                let shaper = shapes
                    .as_ref()
                    .map(|state| self.shaper_of(cfg, t).status(state, link.map(|l| l.index)));
                PeerStatus {
                    shaper,
                    name: cfg.network.label(id),
                    address: t.peer.address.to_string(),
                    port,
                    port_state,
                    vlans,
                    trunk: cfg.trunk_ports_for(id).join("+"),
                    reachable: probe.is_some_and(|p| p.reachable),
                    last_reply_secs: probe
                        .and_then(|p| p.last_reply)
                        .and_then(|r| r.elapsed().ok())
                        .map(|d| d.as_secs()),
                    // The last answer's, only while it answers.
                    rtt_ms: probe.filter(|p| p.reachable).and_then(|p| p.rtt_ms),
                    rtt_stats: probe.and_then(probe::PeerProbe::rtt_stats),
                    traffic: link.map(|l| l.traffic).unwrap_or_default(),
                    pmtu: probe.and_then(|p| p.pmtu),
                    mss,
                    fragments_lost: probe.and_then(|p| p.fragments_lost),
                    split_above,
                    split_error,
                    split_frames: split_count(hook::Count::Split, 0),
                    ptb_sent: split_count(hook::Count::PacketTooBig, 1280),
                    macs,
                    rx_bps,
                    tx_bps,
                    revision: announce.map(|a| a.revision),
                    in_sync: announce.map(|a| {
                        let theirs = fingerprint_hex(&a.fingerprint);
                        if t.kind == TunnelKind::Client {
                            self.expected
                                .get(&id)
                                .is_some_and(|v| v.fingerprint == theirs)
                        } else {
                            theirs == confirmed_fp
                        }
                    }),
                    refused: self.refused.get(&id).map(|r| r.reason.clone()),
                    sync_error: self.sync_failed.get(&id).map(|f| {
                        format!(
                            "its configuration (revision {}) cannot be applied here: {}",
                            f.revision, f.why
                        )
                    }),
                    identity: t.peer.own_id().map(|id| id.fingerprint()),
                    identity_state: self.peer_keys.contains_key(&id).then(|| {
                        self.runtime
                            .identity
                            .get(&id)
                            .copied()
                            .unwrap_or_default()
                            .into()
                    }),
                    down_reason,
                    tunnel: self.runtime.mode(t),
                    tunnel_reason: tunnel_reason(
                        t,
                        &self.runtime,
                        probe.and_then(|p| p.direct_test),
                        // A client is tested at its port, this site at its own.
                        if t.kind == TunnelKind::Client {
                            self.runtime.tunnel_port_of(&cfg.network, id)
                        } else {
                            desired.tunnel_port
                        },
                    ),
                    vni,
                    endpoint: self.runtime.endpoints.get(&id).map(ToString::to_string),
                    endpoint_age_secs: self
                        .runtime
                        .endpoints
                        .contains_key(&id)
                        .then(|| self.endpoint_seen.get(&id))
                        .flatten()
                        .map(|at| at.elapsed().as_secs()),
                    tuning: self.tuning.get(&id).map(|(t, _)| api::TuningStatus {
                        age_secs: history::now_ms().saturating_sub(t.since_ms) / 1000,
                        ..t.clone()
                    }),
                }
            })
            .collect();
        let sites = cfg
            .network
            .sites
            .iter()
            .map(|s| SiteSummary {
                name: cfg.network.label(s.id),
                address: s.address.to_string(),
                vlans: {
                    // Own VLANs (towards its own clients only) with a "+".
                    let own = cfg.network.own_vlans(s);
                    let vlans = cfg.network.effective_vlans(s);
                    if own.is_empty() {
                        vlans.to_string()
                    } else {
                        format!("{vlans} +{own}")
                    }
                },
                online: s.online,
                is_self: s.id == cfg.self_id(),
                direct: direct.contains(&s.id),
                uplink: s.uplink.map(|up| cfg.network.label(up)),
                id: s.own_id().map(|id| id.fingerprint()),
                via: topology::via(&cfg.network, cfg.self_id(), s.id).map(|v| cfg.network.label(v)),
            })
            .collect();
        let trunks: Vec<PortTraffic> = desired
            .trunks
            .iter()
            .filter_map(|t| Some((t, links.iter().find(|l| l.name == t.name)?)))
            .map(|(t, l)| {
                let (rx_bps, tx_bps) = rates.get(&l.name).copied().unwrap_or_default();
                // The frames its VLAN rules drop, both ways where they do
                // (not known where one way is not).
                let drops: Vec<Option<u64>> = [
                    (Direction::Ingress, hook::Count::MappedDropIn),
                    (Direction::Egress, hook::Count::MappedDropOut),
                ]
                .into_iter()
                .filter(|(direction, _)| {
                    t.tc.iter()
                        .any(|r| r.direction == *direction && r.action == TcAction::Drop)
                })
                .map(|(direction, what)| counted(l.index, direction, what))
                .collect();
                PortTraffic {
                    name: l.name.clone(),
                    rx_bps,
                    tx_bps,
                    traffic: l.traffic,
                    mapped_drops: (!drops.is_empty())
                        .then(|| drops.into_iter().sum::<Option<u64>>())
                        .flatten(),
                }
            })
            .collect();
        let family = |r: &Result<Egress, String>| match r {
            Ok(egress) => BreakoutFamily {
                dev: Some(egress.dev().to_string()),
                gateway: match egress {
                    Egress::Fixed {
                        gateway: Some(g), ..
                    } => Some(g.to_string()),
                    Egress::Fixed { gateway: None, .. } => Some("direct".into()),
                    Egress::Main { .. } => None,
                },
                reason: None,
            },
            Err(why) => BreakoutFamily {
                reason: Some(why.clone()),
                ..BreakoutFamily::default()
            },
        };
        // The IPv6 routers the programs learned (only where IPv6 breaks out).
        let routers6 = if wants_routers6 {
            view.routers6.as_deref().unwrap_or_default()
        } else {
            &[]
        };
        // The VLANs the programs of the trunk ports of the segments with a
        // breakout send to their routers (as their names say).
        let mut diverted: BTreeMap<&str, Vec<u16>> = BTreeMap::new();
        for trunk in desired
            .trunks
            .iter()
            .filter(|t| desired.breakout.iter().any(|b| b.bridge == t.bridge))
        {
            if let Some(link) = links.iter().find(|l| l.name == trunk.name) {
                // (Its name where it is one of a program: as `hook_name`.)
                let name = view
                    .hook(link.index, Direction::Ingress)
                    .filter(|h| hook::parse_name(&h.name).is_some())
                    .map_or("", |h| h.name.as_str());
                diverted.insert(
                    trunk.name.as_str(),
                    wanderlan_core::datapath::diverted_vlans(name),
                );
            }
        }
        let breakout = desired
            .breakout
            .iter()
            .map(|b| {
                let router = links.iter().find(|l| l.name == b.router);
                let mut learned: Vec<&wanderlan_core::sys::breakout::Router6> =
                    routers6.iter().filter(|r| r.id == b.id).collect();
                learned.sort_by_key(|r| r.age);
                let port = links.iter().find(|l| l.name == b.port);
                let (rx_bps, tx_bps) = rates.get(&b.router).copied().unwrap_or_default();
                BreakoutStatus {
                    vid: b.vid,
                    bridge: b.bridge.clone(),
                    router: b.router.clone(),
                    uplink: me
                        .and_then(|s| s.breakout.get(&b.vid))
                        .and_then(|c| c.uplink.clone()),
                    except: b.except.iter().map(ToString::to_string).collect(),
                    ipv4: family(&b.v4),
                    ipv6: family(&b.v6),
                    // Frames go to its router: the pair is in place, and
                    // the program of each trunk port of its segment there
                    // is sends them (which it does only while everything
                    // else of it is in place).
                    ready: router.is_some_and(|l| l.admin_up)
                        && port.is_some_and(|l| l.admin_up && l.master.is_some())
                        && b.active()
                        && {
                            let mut trunks = desired
                                .trunks
                                .iter()
                                .filter(|t| t.bridge == b.bridge)
                                .filter_map(|t| diverted.get(t.name.as_str()))
                                .peekable();
                            trunks.peek().is_some() && trunks.all(|vids| vids.contains(&b.vid))
                        },
                    blocked: (!self.forward_drops.is_empty()).then(|| {
                        format!(
                            "{} drops forwarded packets (its policy): it must accept those of {} (e.g. Docker: DOCKER-USER, ufw: route allow)",
                            self.forward_drops.join(", "),
                            b.router
                        )
                    }),
                    rx_bps,
                    tx_bps,
                    traffic: router.map(|l| l.traffic).unwrap_or_default(),
                    upnp: b
                        .upnp
                        .then(|| self.upnp_status.get(&b.router).cloned().unwrap_or_default()),
                    routers6: learned
                        .iter()
                        .map(|r| api::Router6 {
                            mac: wanderlan_core::breakout::mac_text(&r.mac),
                            age_secs: r.age.as_secs(),
                        })
                        .collect(),
                }
            })
            .collect();
        let trunk_names: BTreeSet<&str> = desired.trunks.iter().map(|t| t.name.as_str()).collect();
        // The trunk ports of the other networks of the box are none either.
        let box_trunks = self.host.trunk_ports();
        let uplinks = &self.runtime.uplinks;
        let uplinks: Vec<UplinkStatus> = uplinks
            .by_name
            .iter()
            .filter(|(name, _)| {
                name.as_str() != "lo"
                    && !trunk_names.contains(name.as_str())
                    && !box_trunks.contains(name.as_str())
                    && !links
                        .iter()
                        .any(|l| l.name == **name && reconcile::is_owned(l))
            })
            .map(|(name, u)| UplinkStatus {
                name: name.clone(),
                up: u.up,
                addresses: u
                    .v4
                    .iter()
                    .map(ToString::to_string)
                    .chain(u.v6.iter().map(ToString::to_string))
                    .collect(),
                gateway4: u
                    .default4
                    .map(|g| g.map_or_else(|| "direct".to_string(), |g| g.to_string())),
                gateway6: u
                    .default6
                    .map(|g| g.map_or_else(|| "direct".to_string(), |g| g.to_string())),
                default4: uplinks.auto4.as_deref() == Some(name.as_str()),
                default6: uplinks.auto6.as_deref() == Some(name.as_str()),
                pointopoint: u.pointopoint,
            })
            .collect();
        Status {
            version: wanderlan_core::version_line().into(),
            state: if self.last_error.is_some() {
                SiteState::Error
            } else {
                SiteState::Running
            },
            site: Some(cfg.self_name().to_string()),
            address: me.map(|s| s.address.to_string()),
            online: me.is_none_or(|s| s.online),
            trunk: Some(cfg.trunk().to_string()),
            vlans: me.map(|s| cfg.network.effective_vlans(s).to_string()),
            revision: cfg.network.revision,
            fingerprint: derived.fingerprint.clone(),
            local_fingerprint: config::local_fingerprint(&cfg.local),
            pending,
            last_error: self.last_error.clone(),
            peers,
            sites,
            blocked,
            invites: self.invites.list().len(),
            trunk_traffic: trunks.first().cloned(),
            trunks,
            sync_problem: self.sync_problem.clone(),
            trunk_ports: cfg.local.trunk.clone(),
            missing_ports: desired
                .trunks
                .iter()
                .filter(|t| !links.iter().any(|l| l.name == t.name))
                .map(|t| t.name.clone())
                .collect(),
            site_id: self.own_id().map(|id| id.to_string()),
            breakout,
            uplinks,
            network: self.network.clone(),
            tag: self.tag,
            networks: self.host.networks(),
            conflicts: self.conflicts.clone(),
            shared_switch: self.shared_switch_status(),
            bpf_access: self.sys.bpf_access(),
            kernel: {
                let mut notes = self.kernel_notes();
                if let Some(why) = shapes.as_ref().and_then(|s| s.unavailable.as_ref()) {
                    notes.push(format!("Shaper: {why}: the setting shape has no effect"));
                }
                notes
            },
            bpf_attach: self.sys.bpf_attach(),
            bpf_programs: self.bpf_programs(&links, &view),
        }
    }

    /// The BPF programs of wanderlan on the interfaces of the box (`links`),
    /// on TCX links and on filters, for the status (as `view` holds them).
    fn bpf_programs(
        &self,
        links: &[wanderlan_core::sys::LinkState],
        view: &KernelView,
    ) -> Vec<api::BpfProgram> {
        let mut out: Vec<api::BpfProgram> = view
            .programs
            .iter()
            .filter_map(|&(index, direction, tcx, ref state)| {
                let link = links.iter().find(|l| l.index == index)?;
                Some(api::BpfProgram {
                    interface: link.name.clone(),
                    direction: match direction {
                        Direction::Ingress => "ingress",
                        Direction::Egress => "egress",
                    }
                    .into(),
                    attach: if tcx { "tcx" } else { "cls_bpf" }.into(),
                    program: state
                        .hash
                        .map(|hash| hook::program_name(direction, hash))
                        .unwrap_or_default(),
                    name: state.name.clone(),
                    own: state.own,
                })
            })
            .collect();
        out.sort_by(|a, b| (&a.interface, &a.direction).cmp(&(&b.interface, &b.direction)));
        out
    }

    /// What the programs counted that the status shows (frames split,
    /// Packet Too Big sent, frames the VLAN rules drop), as `counted(index,
    /// direction, what)` says it: `None` where this daemon did not put the
    /// program there (that of a daemon before counts into the map of that
    /// one, until it changes). As `view` holds them.
    fn counted(
        &self,
        desired: &desired::Desired,
        links: &[wanderlan_core::sys::LinkState],
        view: &KernelView,
    ) -> impl Fn(u32, Direction, hook::Count) -> Option<u64> + use<> {
        let counts = view.counts.clone();
        // Where something is counted: the tunnels that split, the trunk
        // ports whose VLAN rules drop.
        let places: BTreeSet<(&str, Direction)> = desired
            .frag
            .keys()
            .map(|port| (port.as_str(), Direction::Egress))
            .chain(desired.trunks.iter().flat_map(|t| {
                t.tc.iter()
                    .filter(|r| r.action == TcAction::Drop)
                    .map(|r| (t.name.as_str(), r.direction))
            }))
            .collect();
        let mut own = BTreeSet::new();
        for (name, direction) in places {
            let Some(link) = links.iter().find(|l| l.name == name) else {
                continue;
            };
            if view
                .hook(link.index, direction)
                .is_some_and(|state| state.own)
            {
                own.insert((link.index, direction));
            }
        }
        move |index, direction, what| {
            own.contains(&(index, direction))
                .then(|| counts.get(&(index, what)).copied().unwrap_or(0))
        }
    }

    /// What the kernel lacks and the way wanderlan takes instead: what the
    /// system found out while setting up, the functions the check at the
    /// start found missing, and its hints (what else on the box gets in the
    /// way, e.g. dhcpcd).
    fn kernel_notes(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(why) = self.sys.bpf_unavailable() {
            out.push(format!(
                "BPF: no MSS clamping, no VLAN mappings, no split horizon where VLANs pass on between servers, no splitting of packets too large for the path, no broadcast DHCP replies, no clients behind NAT, no local breakout ({why})"
            ));
        }
        if let Some((missing, hints)) = KERNEL_MISSING.get() {
            out.extend(missing.iter().chain(hints).cloned());
        }
        out
    }
}

/// The functions of wanderlan the kernel check at the start found missing
/// (`<function>: <what is missing>`) and its hints, once per run of the
/// daemon.
static KERNEL_MISSING: std::sync::OnceLock<(Vec<String>, Vec<String>)> = std::sync::OnceLock::new();

/// Checks the kernel once per run of the daemon: what is missing, as a
/// warning (with the modules), and for the status; each hint of the check
/// as a warning of its own.
fn check_kernel() -> Vec<String> {
    let mut first = false;
    let (missing, hints) = KERNEL_MISSING.get_or_init(|| {
        first = true;
        let report = wanderlan_core::kernel::report();
        let missing = report
            .functions
            .iter()
            // (No cake matters only with the setting shape: the status says it then.)
            .filter(|f| {
                f.verdict == wanderlan_core::kernel::Verdict::Missing
                    && f.name != wanderlan_core::kernel::SHAPER
            })
            .map(|f| format!("{}: {}", f.name, f.text))
            .collect();
        (missing, report.hints)
    });
    if !first {
        return Vec::new();
    }
    let lacks = (!missing.is_empty()).then(|| {
        format!(
            "The kernel lacks what wanderlan needs for: {} (see `wanderlan kernel`)",
            missing.join("; ")
        )
    });
    lacks.into_iter().chain(hints.iter().cloned()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_without_ids_keeps_the_identities() {
        let text = "[network]\nvlans = \"10\"\n\n[site.a]\naddress = \"10.0.0.1\"\nid = \"AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=\"\n\n[site.b]\naddress = \"10.0.0.2\"\nid = \"ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=\"\n";
        let old = config::parse_network(text).unwrap().network.unwrap();
        // Written by hand without the id lines, b renamed to c.
        let hand = "[network]\nvlans = \"10\"\n\n[site.a]\naddress = \"10.0.0.1\"\n\n[site.c]\naddress = \"10.0.0.2\"\n\n[site.d]\naddress = \"10.0.0.4\"\n";
        let mut new = config::parse_network(hand).unwrap().network.unwrap();
        let mut local = config::Local {
            self_id: Some(new.sites[1].id),
            ..config::Local::default()
        };
        keep_ids(&old, &mut new, &mut local);
        assert_eq!(local.self_id, Some(old.sites[1].id), "self follows");
        assert_eq!(new.sites[0].id, old.sites[0].id);
        assert_eq!(new.sites[1].id, old.sites[1].id, "renamed: by its address");
        assert!(!new.sites[2].has_identity(), "a new site has none");
    }

    #[test]
    fn a_refused_view_carries_its_reason_in_the_first_line() {
        let view = format!("{REFUSED_MARKER}site \"x\" is already used\n[network]\nrevision = 4\n");
        assert_eq!(refusal(&view), Some("site \"x\" is already used"));
        assert_eq!(refusal("[network]\nrevision = 4\n"), None);
        // Only the first line counts: a comment further down is no refusal.
        assert_eq!(refusal(&format!("[network]\n{REFUSED_MARKER}no\n")), None);
        // It is a TOML comment: the view still parses.
        assert!(wanderlan_core::config::parse_network(&view).is_ok());
    }

    #[test]
    fn the_views_kept_are_those_made_anew() {
        let text = "[network]\nvlans = \"10\"\nrevision = 3\n\n[site.a]\naddress = \"10.0.0.1\"\n\n[site.b]\naddress = \"10.0.0.2\"\nserver = \"a\"\n\n[site.c]\naddress = \"10.0.0.3\"\nserver = \"b\"\n\n[site.d]\naddress = \"10.0.0.4\"\nserver = \"a\"\n";
        let network = config::parse_network(text).unwrap().network.unwrap();
        // The same content at another revision (the same fingerprint), from
        // something else, without a site.
        let later = Network {
            revision: 4,
            ..network.clone()
        };
        let mut smaller = later.clone();
        smaller.sites.retain(|s| s.name != "c");
        let ancestry = Ancestry::parse(&"ab".repeat(32));
        let mut cache = ViewCache::default();
        for (network, ancestry) in [
            (&network, &Ancestry::default()),
            (&network, &Ancestry::default()),
            (&later, &Ancestry::default()),
            (&later, &ancestry),
            (&smaller, &ancestry),
        ] {
            assert_eq!(cache.keep(network, ancestry), Version::of(network));
            assert_eq!(cache.own, with_base(render_network_wire(network), ancestry));
            let base = ancestry.child(&config::fingerprint(network));
            let gone = SiteId::provisional("gone");
            for site in network.sites.iter().map(|s| s.id).chain([gone]) {
                let v = view::view_for(network, site);
                let fresh = (Version::of(&v), with_base(render_network_wire(&v), &base));
                assert_eq!(*cache.view(network, site), fresh);
                assert_eq!(*cache.view(network, site), fresh, "kept");
            }
        }
    }

    #[test]
    fn a_rejected_configuration_gets_another_chance_later() {
        let start = Instant::now();
        let mut rejected = Rejected::default();
        rejected.insert("aa".into(), start, false);
        assert!(rejected.active(start).contains("aa"));
        assert!(rejected.active(start + REJECT_TTL / 2).contains("aa"));
        assert!(rejected.active(start + REJECT_TTL).is_empty());
        // Expired entries are dropped when the next one is added.
        rejected.insert("bb".into(), start + REJECT_TTL * 2, true);
        assert_eq!(rejected.0.len(), 1);
        // One that did not fit gets its chance with a change made here.
        rejected.insert("cc".into(), start + REJECT_TTL * 2, false);
        rejected.retry();
        assert_eq!(rejected.active(start + REJECT_TTL * 2).len(), 1);
    }

    #[test]
    fn the_tunnel_result_of_a_peer_joins_only_the_transport_result_of_its_calibration() {
        let (peer, now) = (SiteId::provisional("b"), Instant::now());
        let mut kept = KeptHere::default();
        // The transport is fixed here: each calibration's alone.
        assert_eq!(
            kept.tunnel(peer, "vxb RPS on (1)".into(), now),
            "vxb RPS on (1)"
        );
        assert_eq!(
            kept.tunnel(peer, "vxb RPS off (2)".into(), now),
            "vxb RPS off (2)"
        );
        // Right after the transport's of the same calibration: both, once.
        kept.transport(peer, "eth0 RPS on (3)".into(), now);
        assert_eq!(
            kept.tunnel(peer, "vxb RPS on (4)".into(), now),
            "eth0 RPS on (3); vxb RPS on (4)"
        );
        assert_eq!(
            kept.tunnel(peer, "vxb RPS on (5)".into(), now),
            "vxb RPS on (5)"
        );
        // One from long before belongs to another calibration.
        kept.transport(peer, "eth0 RPS on (6)".into(), now);
        let later = now + CALIBRATION_SPAN;
        assert_eq!(
            kept.tunnel(peer, "vxb RPS on (7)".into(), later),
            "vxb RPS on (7)"
        );
    }

    #[test]
    fn the_header_lines_are_read_before_the_network() {
        let fp = "ab".repeat(32);
        let text = format!(
            "{REFUSED_MARKER}no\n{REFUSED_FP_MARKER}{fp}\n{BASE_MARKER}{fp} {fp}\n[network]\nrevision = 4\n# wanderlan: base x\n"
        );
        assert_eq!(refusal(&text), Some("no"));
        assert_eq!(header(&text, REFUSED_FP_MARKER), Some(fp.as_str()));
        assert_eq!(ancestry_of(&text).render(), fp, "once, in its place");
        assert!(ancestry_of("[network]\n# wanderlan: base x\n").is_empty());
        assert_eq!(
            ancestry_of(&with_base("[network]\n".into(), &ancestry_of(&text))).render(),
            fp
        );
    }
}
