//! The controller: owns the configuration and the runtime state and keeps the
//! system in the desired state.
//!
//! All state changes happen here, sequentially: API requests, probe results,
//! loop guard reports, fetched configurations and timers arrive as [`Input`]s
//! or timer ticks in one select loop.

mod backup;
mod box_interfaces;
mod calibration;
mod change;
mod join;
mod lane_auto;
mod lanes;
mod pmtu;
mod publish;
mod report;
mod second;
mod signing;
mod status;
mod sync;
mod taken;
mod views;
mod ways;

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::ops::Bound;
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result};
use tokio::signal::unix::{Signal, SignalKind, signal};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tracing::{debug, info, warn};
use wanderlan_core::api::{
    self, ApiError, ChangeSource, ConfigInput, Done, Interface, JoinParams, Level, MacEntry,
    Request, ResetReport, VlanPortTraffic, VlanTraffic,
};
use wanderlan_core::config::{
    self, Config, ConfigFile, Loaded, Network, render_local, render_network,
};
use wanderlan_core::desired::{self, Runtime};
use wanderlan_core::identity::{Identity, Keyring, PeerIdentity, SiteId, WgSecret};
use wanderlan_core::join::{JoinReply, JoinRequest};
use wanderlan_core::loopguard::format_mac;
use wanderlan_core::merge3::{Ancestry, Known, Own};
use wanderlan_core::mtu::wire;
use wanderlan_core::reconcile::{self, Change};
use wanderlan_core::sync::Version;
use wanderlan_core::sys::breakout::BreakoutOps as _;
use wanderlan_core::sys::hook;
use wanderlan_core::sys::linux::LinuxSystem;
use wanderlan_core::sys::nft::PortDir;
use wanderlan_core::sys::nft_ip::{LearnOps as _, PmtuDrops};
use wanderlan_core::sys::observe::ObserveOps as _;
use wanderlan_core::sys::pacer::PacerMaps;
use wanderlan_core::sys::shape::{Owner, RootQdisc, ShapeState};
use wanderlan_core::sys::tc::{Direction, TcOps as _};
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
use crate::invites::Invites;
use crate::keepalive;
use crate::logging::log_change;
use crate::probe::{self, PeerKeys, ProbeConfig, ProbeEvent, ProbeTable};
use crate::revisions::{Origin, Revisions};
use crate::shared_switch;
use crate::stats::{self, Rates, VlanRates};
use crate::sync_net::{self, Offer};

use self::calibration::{KeptHere, TUNING_SILENT};
use self::publish::ViewCache;
use self::signing::{Incoming, Signing, with_names, with_records};
use self::status::KernelView;
use self::sync::{Kept, SyncState};

/// Delays of the extra flushes after a topology change. Sites apply a new
/// configuration a few seconds apart; until all have switched, a bridge can
/// learn addresses behind ports that are wrong in the new topology.
const FOLLOW_UP_FLUSHES: [Duration; 2] = [Duration::from_secs(10), Duration::from_secs(30)];
/// Of two such flushes closer together than this only the later one is made
/// ([`follow_up`]): it forgets all the earlier one would.
const FLUSHES_APART: Duration = Duration::from_secs(2);
/// How long the kernel hurries at a start on a box without the lane relay
/// ([`crate::hurry`]): its tunnels are there then.
const START_ALONE: Duration = Duration::from_secs(3);
/// How long a removed peer may still fetch the configuration from us.
const GRACE: Duration = Duration::from_secs(300);

/// How old the links, the routes of the tunnels and the rest the status
/// reads of the kernel may be (every client of the API asks every second).
const KERNEL_TTL: Duration = Duration::from_secs(1);
/// What [`Controller::links_watched`] keeps at most while no interface
/// changes (a change the link watch did not hear is seen after it).
const LINKS_WATCHED_TTL: Duration = Duration::from_secs(60);
/// How old what the network cards below an interface take over may be for
/// the outer UDP checksum of the tunnels by it (it rarely changes; reading
/// it takes a few ioctls per card).
const CARDS_TTL: Duration = Duration::from_secs(600);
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
    /// From a server or the uplink: only the names it gives the network.
    Names,
}

/// Line after [`REFUSED_MARKER`]: the fingerprint of the network that was
/// refused (a client that changed it again since sends the new one).
const REFUSED_FP_MARKER: &str = "# wanderlan: refused ";
/// Line of a network text with the fingerprints the network was made from
/// ([`Ancestry`]); a server that gets a newer one learns whether it holds
/// its own changes. A comment like [`REFUSED_MARKER`].
const BASE_MARKER: &str = "# wanderlan: base ";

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

/// Name of the netlink connection among the background tasks.
const NETLINK_TASK: &str = "netlink connection";

/// The file in the state directory that keeps the edges of the laws of the
/// tunnels over a restart ([`crate::pacer`]).
const PACER_SEEDS: &str = "pacer.json";

/// Inputs of the controller.
#[derive(Debug)]
pub enum Input {
    /// An API request with the channel for the answer.
    Api {
        /// The request.
        request: Request,
        /// Where to send the result.
        reply: oneshot::Sender<Result<serde_json::Value, ApiError>>,
        /// The Unix user who sent it (for a change: its history).
        user: Option<String>,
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
    /// A peer known by its name only proved an identity that no user
    /// confirmed for it: nothing of its network is taken.
    Offered {
        /// The peer.
        peer: SiteId,
        /// The identity it proved.
        key: SiteId,
    },
    /// The loop guard detected a loop, or an address that is most likely
    /// at two sites (only a warning).
    Loop(LoopReport),
    /// A site asks to join with an invitation of this site.
    JoinRequest {
        /// Source address of the connection: the new site's address.
        from: IpAddr,
        /// The address of this box it came in at.
        at: IpAddr,
        /// The request.
        request: JoinRequest,
        /// Where to send the answer.
        reply: oneshot::Sender<JoinReply>,
    },
    /// What two services on the internet said of the public address of this
    /// box, or that it cannot be told (IPv4, IPv6).
    PublicAddresses {
        /// The addresses of the box they were asked from.
        from: [Option<IpAddr>; 2],
        /// The public ones.
        seen: [Option<IpAddr>; 2],
    },
    /// A box that joins with an invitation of this site begins: the
    /// invitation its first characters choose, before any curve math
    /// (none, or no more attempts from that address: why not, which goes
    /// back in the clear).
    JoinCode {
        /// Source address of the connection.
        from: IpAddr,
        /// The first characters of the code
        /// (`wanderlan_core::channel::selector`).
        selector: [u8; wanderlan_core::channel::SELECTOR_LEN],
        /// Where the code of the invitation goes, or why there is none.
        reply: oneshot::Sender<Result<String, String>>,
    },
    /// The exchange over an invitation code failed after this site
    /// answered: a wrong code (or a box that gave up), counted as one.
    JoinFailed {
        /// Source address of the connection.
        from: IpAddr,
    },
    /// A peer whose identity this site knows asked in the channel, which
    /// proved its identity.
    Channel {
        /// Its identity.
        id: SiteId,
        /// Source address of the connection.
        from: IpAddr,
    },
    /// A peer fetches the network of this site.
    SyncServed {
        /// What it gets.
        text: Arc<str>,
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
    /// A client of this site reported the state of its breakouts
    /// (`STATE`).
    BreakoutReport {
        /// The client (its identity).
        peer: SiteId,
        /// Its breakouts; none: it has none (any more), or none of them
        /// is in place.
        breakouts: Vec<api::ReportedBreakout>,
        /// Where the decision goes.
        reply: oneshot::Sender<sync_net::PushAnswer>,
    },
    /// The server answered a report of this site's breakouts.
    Reported {
        /// The server.
        server: SiteId,
        /// What went.
        report: Vec<api::ReportedBreakout>,
        /// The answer, or why there is none.
        result: Result<sync_net::PushAnswer, String>,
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
    /// this box, began measuring (after waiting its turn).
    TuningStarted {
        /// The peer.
        peer: SiteId,
    },
    /// A calibration started by this box ended.
    Calibrated {
        /// The peer.
        peer: SiteId,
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
    /// The daemon stops: what is kept for the next start is written now
    /// (`upnp.json` with the last renewals of the ports); `done` hears it.
    Stopping {
        /// Told once it is written.
        done: oneshot::Sender<()>,
    },
    /// The inviting site answered our join request.
    JoinAnswer {
        /// What the user asked for.
        params: JoinParams,
        /// The answer with the identity the inviting site proved in the
        /// exchange (names may repeat), or why there is none.
        result: Result<(JoinReply, SiteId), String>,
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
/// How often the WireGuard of the encrypted tunnels is looked at for the
/// log (the early warning comes [`api::WgPeerStatus::FIRST_SECS`] after a
/// peer is ready, this much later at most).
const WG_WATCH_EVERY: Duration = Duration::from_secs(5);
/// The same where a tunnel has WireGuard lanes: their health
/// (`crate::lanes`) follows every second.
const LANE_WATCH_EVERY: Duration = Duration::from_secs(1);
/// The most a reconcile with a new breakout waits for the breakout check to
/// take it up (a call of nft).
const FWCHECK_READY: Duration = Duration::from_secs(2);
/// How often the WireGuard lanes that wait for their first handshake are
/// looked at ([`Controller::look_for_handshakes`]).
const SHAKE_LOOK: Duration = Duration::from_millis(100);
/// How long after a lane was put into its device (or set anew there) a
/// handshake must have come, else it is set anew: this long the first time,
/// twice as long each time after, up to [`SHAKE_MOST`]. (A daemon that starts
/// puts this site into its device 0.1 to 0.5 s after it answered the first
/// probe, its lanes a little later.) On a slow path [`shake_wait`].
const SHAKE_FIRST: Duration = Duration::from_millis(200);
/// The most of that wait (but for a slow path).
const SHAKE_MOST: Duration = Duration::from_millis(900);
/// How long a lane is looked at and set anew that way. A daemon that starts
/// on a busy box may need some seconds until it puts this site into its
/// device.
const SHAKE_FOR: Duration = Duration::from_secs(10);

/// How long a handshake may take before a lane set `tries` times is set anew
/// once more: from [`SHAKE_FIRST`] to [`SHAKE_MOST`], or twice the round trip
/// of the path where that is more. Set anew, the peer drops the answer that
/// is still on its way.
fn shake_wait(rtt_ms: Option<f64>, tries: u32) -> Duration {
    let trips = rtt_ms
        .and_then(|ms| Duration::try_from_secs_f64(2.0 * ms / 1e3).ok())
        .unwrap_or_default();
    let grown = SHAKE_FIRST.saturating_mul(1 << tries.saturating_sub(1).min(8));
    grown.min(SHAKE_MOST).max(trips)
}

/// When `waiting` lanes are looked at next: after [`SHAKE_LOOK`], later where
/// there are many (a server that starts, with hundreds of clients).
fn shake_look(waiting: usize) -> Duration {
    let many = u64::try_from(waiting).unwrap_or(u64::MAX);
    SHAKE_LOOK.max(Duration::from_millis(many))
}

/// A WireGuard lane that waits for its first handshake: its peer started
/// again, or it was just put into its device.
#[derive(Debug, Clone, Copy)]
struct Shake {
    /// Since when it waits.
    since: Instant,
    /// A handshake after this counts (the wall clock, as the kernel tells
    /// handshakes).
    after: std::time::SystemTime,
    /// When it was set the last time.
    set: Instant,
    /// How often it was.
    tries: u32,
}

impl Shake {
    /// One that waits since `at`.
    fn since(at: Instant) -> Self {
        Self {
            since: at,
            after: std::time::SystemTime::now() - at.elapsed(),
            set: at,
            tries: 1,
        }
    }

    /// One that waits since `at` for the first handshake of all: a session
    /// its peer already has in the device counts, and stays.
    fn first(at: Instant) -> Self {
        Self {
            after: std::time::SystemTime::UNIX_EPOCH,
            ..Self::since(at)
        }
    }
}

/// A lane to a peer (0: the device of the network), the name of its device
/// and what is set there.
type LaneOf<'a> = (u8, &'a str, &'a wanderlan_core::sys::WgPeerSet);

/// The lanes to `peer` that `desired` wants.
fn lanes_of(desired: &desired::Desired, peer: SiteId) -> Vec<LaneOf<'_>> {
    let Some((device, first)) = desired
        .wireguard
        .iter()
        .find_map(|w| Some((w, w.peer(peer)?)))
    else {
        return Vec::new();
    };
    let others = device.lanes.iter().filter_map(|l| {
        let spec = l.peers.iter().find(|p| p.peer == peer)?;
        Some((l.lane, l.name.as_str(), &spec.set))
    });
    std::iter::once((0, device.name.as_str(), &first.set))
        .chain(others)
        .collect()
}

/// The lanes (0: the device `device` of the network) the changes of a
/// reconcile put a peer into that was not there.
fn peers_added(changes: &[Change], device: &str) -> Vec<(SiteId, u8)> {
    let lane = |name: &str| match topology::lane_of_name(name) {
        _ if name == device => Some(0),
        found => found.map(|(_, lane)| lane),
    };
    changes
        .iter()
        .filter_map(|c| match c {
            Change::AddWgPeers { peers } => Some(peers),
            _ => None,
        })
        .flatten()
        .filter_map(|(name, p)| Some((p.peer, lane(name)?)))
        .collect()
}

/// The peers the changes of a reconcile set in the device `device` of the
/// network: those that changed there, and as long as the network has no
/// lanes (after a start they come after the tunnels) also the new ones.
fn peers_set(changes: &[Change], device: &str) -> Vec<SiteId> {
    changes
        .iter()
        .filter_map(|c| match c {
            Change::SetWgPeers { name, upsert, .. } if name == device => Some(upsert),
            _ => None,
        })
        .flatten()
        .map(|p| p.peer)
        .collect()
}

/// What follows a look at a lane that waits for a handshake after `after`
/// (wall clock), for `waits` so far: `handshake` is its peer in the device
/// of the lane (`None`: not there; `Some(None)`: no handshake yet).
#[derive(Debug, PartialEq, Eq)]
enum ShakeNext {
    /// It shook hands.
    Shook,
    /// It is gone, or waited long enough.
    Done,
    /// It waits on: set anew when it is time, where this site knows where
    /// the peer is.
    Waits,
}

fn shake_next(
    handshake: Option<Option<std::time::SystemTime>>,
    after: std::time::SystemTime,
    waits: Duration,
) -> ShakeNext {
    match handshake {
        Some(Some(at)) if at >= after => ShakeNext::Shook,
        Some(_) if waits < SHAKE_FOR => ShakeNext::Waits,
        _ => ShakeNext::Done,
    }
}
/// A site that answered probes within this time (three probe rounds)
/// counts as running: a join does not take over its entry.
const ALIVE_WINDOW: Duration = Duration::from_secs(15);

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
    /// A change from the configuration files: what they held then.
    files: Option<(String, String)>,
    fingerprint: String,
    /// Where a change taken over from a peer comes from (none: made here).
    lineage: Option<Lineage>,
    /// For changes of a client merged here: the fingerprint the client
    /// announced, rejected too on a rollback (else fetched again at once).
    announced: Option<String>,
    /// For the same: the view it sent (see [`sync::SyncState::took_view`]).
    sent: Option<Network>,
    /// The peers this change removed (in grace): their grace starts again
    /// when it is confirmed.
    graced: Vec<SiteId>,
    /// The signatures that come with it (received, or signed here).
    records: Option<Incoming>,
    /// The Unix user who made it (a change made here over the API).
    user: Option<String>,
    /// A join of this box: whom it waits for.
    join: Option<JoinWait>,
}

/// A join of this box that waits for the inviting site to answer.
#[derive(Debug)]
struct JoinWait {
    /// The inviting site.
    inviter: SiteId,
    /// Where the join went (TCP).
    target: SocketAddr,
    /// What this box said once the site did not answer for a while (said
    /// once; the status shows it).
    note: Option<String>,
}

/// How long a joining box waits for the inviting site to answer its
/// probes before it says what that tells: well below the least time a join
/// has ([`config::JOIN_TIMEOUT_MIN`]), and many probes are lost by then.
const JOIN_QUIET: Duration = Duration::from_secs(10);

/// Learned MAC addresses per bridge port index.
type MacCounts = Arc<BTreeMap<u32, usize>>;
/// Where the answer to an API request goes.
type ApiReply = oneshot::Sender<Result<serde_json::Value, ApiError>>;
/// The links of the box, by index.
type Links = Arc<Vec<wanderlan_core::sys::LinkState>>;
/// The interface the tunnel packets leave by (`None`: no route), by where
/// they go and from, and when that was asked.
type Routes = BTreeMap<(IpAddr, Option<IpAddr>), (Instant, Option<u32>)>;
/// An edit by hand as found: the files, and the version of the network in
/// effect then.
type EditSeen = ((String, String), Option<Version>);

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
    /// The same by the bridge of each segment in this network's desired
    /// state (one that shares a trunk port with an earlier network of the
    /// box is in the bridge of that one).
    segments: BTreeMap<String, String>,
    /// What this network lost to another one on the box.
    conflicts: Vec<String>,
    /// Of those, the inner addresses an earlier network of the box has.
    box_collisions: Vec<String>,
    /// The keys of their WireGuard devices the peers announced last
    /// ([`Self::settle_wg_keys`] takes them).
    wg_announced: BTreeMap<SiteId, wanderlan_core::sys::WgKey>,
    /// The peers whose WireGuard key was not taken (another peer, or this
    /// box, has it), with why.
    wg_key_refused: BTreeMap<SiteId, String>,
    /// The ids of this network's local breakouts that run on the box, as
    /// applied last (`None`: nothing was applied yet): those of one
    /// network do, and the routers of another network's may have the same
    /// names.
    breakouts: Option<BTreeSet<u16>>,
    /// The network that has the breakouts of the box, where this one lost
    /// its own to it.
    breakouts_lost_to: Option<String>,
    /// The box did nothing at the last reconcile (another network had not
    /// said what it wants yet): reconciled again when the box changes.
    waiting: bool,
    /// This network has its ports on the box (else its sockets stay closed:
    /// another network has one of them).
    has_ports: bool,
    /// The network's WireGuard device decodes compressed packets (its
    /// program with the decoder is in place, as the last reconcile found):
    /// the answers to the probes of its encrypted peers say so, unless the
    /// compression is off here.
    decodes: bool,
    /// The network's WireGuard devices put the bundles of their peers
    /// together, the same way ([`wanderlan_core::datapath::unbundles`]).
    unbundles: bool,
    /// The peers (inner addresses) whose tunnel packets the programs cut
    /// and bundle, as the last reconcile found
    /// ([`wanderlan_core::datapath::bundling`]).
    bundling: BTreeSet<std::net::Ipv4Addr>,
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
    /// Outer routes checked against the DF probes, per peer of this network.
    path_mtus: BTreeMap<SiteId, pmtu::Recovery>,
    applied_key: Option<ForwardingKey>,
    last_error: Option<String>,
    /// What keeps local users from the tunnels and cannot, as told last
    /// ([`crate::guard::problem`]).
    guard_told: Option<String>,
    /// The program that takes wanderlan's rules out of nftables again and
    /// again, as told ([`crate::firewall::problem`]).
    firewall_told: Option<String>,
    /// The address of this site (IPv6) is not on the box: why, and what it
    /// does instead (see [`Self::follow_own_address`]).
    address_problem: Option<String>,
    flushes: BTreeSet<Instant>,
    probe_config: watch::Sender<ProbeConfig>,
    probes: ProbeTable,
    /// Measures the round trip to a peer now (for the relay's legs).
    asker: probe::Asker,
    /// The table of the compression ([`crate::table`]): what it is told,
    /// what it stands at, and the peers it was told last.
    table_cmds: mpsc::Sender<crate::table::Cmd>,
    /// The peers whose bundles this box takes ([`crate::bundle::judge`]).
    bundle_peers: watch::Sender<crate::bundle::Peers>,
    table_status: watch::Receiver<crate::table::Status>,
    table_told: Option<BTreeMap<SiteId, crate::table::Peer>>,
    offer: watch::Sender<Offer>,
    ports: watch::Sender<PortMap>,
    rates: Rates,
    vlan_rates: VlanRates,
    /// The traffic of the last hour, for the graphs.
    history: SharedHistory,
    /// When the daemon started (ms since the Unix epoch).
    started_ms: u64,
    /// When the daemon started, for how long it waits for the reports of
    /// its clients (see `report`).
    started: Instant,
    /// Base chains of other firewalls that drop forwarded packets (only
    /// read while this site has a breakout).
    forward_drops: Vec<String>,
    /// What this site (a client) reported of its breakouts to its server.
    reporting: report::Reporting,
    /// The breakouts the clients of this site (a server) reported, with
    /// when (see `report`).
    client_reports: BTreeMap<SiteId, (Instant, Vec<api::ReportedBreakout>)>,
    /// The addresses the loop guard warned about (most likely the same MAC
    /// address at two sites), by address and VLAN, with when and the hint
    /// for the status.
    suspects: BTreeMap<([u8; 6], Option<u16>), (Instant, String)>,
    /// The broadcasts the tunnels dropped beyond the limits (`storm`), as
    /// the rounds read them.
    storm: crate::storm::StormWatch,
    /// When the ports the loop guard shut down come up again.
    loop_retries: fdb_guard::Retries,
    /// The frames with a VLAN tag inside the trunk ports dropped, as the
    /// rounds read them.
    hops: crate::storm::HopWatch,
    /// The ICMP messages the guard of the path MTU dropped, as the rounds
    /// read them ([`Self::watch_pmtu`]).
    pmtu: PmtuWatch,
    inputs: mpsc::Sender<Input>,
    /// What the configuration sync knows (see [`SyncState`]).
    sync: SyncState,
    /// The signatures of the network in effect and its stage (see
    /// [`signing`]).
    signing: Signing,
    /// The confirmed revisions kept (see [`crate::revisions`]).
    revisions: Revisions,
    /// The Unix user of the API request being handled.
    api_user: Option<String>,
    /// The FDB as read last, for the status.
    /// The MAC addresses per port as counted last, for the status.
    fdb_cache: std::sync::Mutex<Option<(Instant, MacCounts)>>,
    /// The names of the devices (`names.json`), and when the MAC table
    /// was read for them last ([`Self::mac_table`]).
    names: crate::devices::Names,
    names_at: Instant,
    /// The roots of the spanning trees the switches agreed on
    /// (`spanning-tree.json`, [`crate::roots`]), the claims that waited and
    /// are in the log, and when the map was read last.
    roots: crate::roots::Roots,
    roots_told: BTreeMap<wanderlan_core::sys::spantree::Best, u64>,
    roots_at: Instant,
    roots_quiet: Option<Instant>,
    /// The entries of the MAC table at its last answer, where it held only
    /// the newest of them.
    mac_table_total: Option<usize>,
    /// Counts the changes of the configuration in effect (cache key).
    config_id: u64,
    /// What the status needs from the configuration, until it changes.
    derived: std::sync::Mutex<Option<Derived>>,
    /// The links as read last, or as the last reconcile saw them: when, and
    /// the link watch's count of changes before they were read (none where
    /// that is not known, see [`Self::links_watched`]).
    links_cache: std::sync::Mutex<Option<(Instant, Option<u64>, Links)>>,
    /// The interfaces the tunnel packets leave by, as asked last.
    routes_cache: std::sync::Mutex<Routes>,
    /// Whether the tunnels by an Ethernet interface carry an outer UDP
    /// checksum ([`crate::offload::outer_csum`]), by its name, with when
    /// that was read.
    csum_cache: std::sync::Mutex<BTreeMap<String, (Instant, bool)>>,
    /// What the status read of the kernel last.
    kernel_cache: std::sync::Mutex<Option<Arc<KernelView>>>,
    /// What the peers get of the confirmed network.
    view_cache: ViewCache,
    /// The peers learn of a new confirmed network only with its signatures
    /// ([`Self::switch_signed`]): `publish` waits meanwhile, and whether it
    /// was called.
    publish_held: bool,
    publish_due: bool,
    /// How often the network is reconciled.
    reconcile_interval: Duration,
    fetching: bool,
    /// A SIGHUP came while a change waited for confirmation: the files are
    /// read once it is confirmed or rolled back.
    reload_wanted: bool,
    generation: u64,
    invites: Invites,
    /// The public addresses its invitations show.
    public: ways::Public,
    /// The join attempts that did not prove their code, by the network
    /// they came from ([`join::attempts`]).
    join_attempts: crate::rate::SourceLimits,
    /// The exchanges over a code from everywhere ([`join::exchanges`]).
    join_exchanges: crate::rate::Buckets<()>,
    /// The last warning about a wrong invitation code, and how many came
    /// since ([`Controller::wrong_invitation`]).
    join_refused: (Option<Instant>, u32),
    joining: bool,
    /// The inviting site of the last join of this box, from before the
    /// network it sent is applied: probed often until that is confirmed (see
    /// [`Self::join_waits_for`]).
    joins_via: Option<SiteId>,
    /// The last error of a step retried every second, logged once.
    last_repeated: Option<String>,
    /// The edit by hand told of last ([`Controller::keep_edits`]): the
    /// files and the version of the network in effect then, and whether
    /// it was kept aside. Where the files cannot be written it is found
    /// again with each try: told of once.
    edit_told: Option<(EditSeen, bool)>,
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
    control_endpoints: BTreeMap<SiteId, SocketAddr>,
    /// Where the channels of the peers came from last (the handshake proved
    /// their identity), and the addresses of the endpoints WireGuard
    /// learned for them: their probes from there are challenged first
    /// ([`probe::Vouched`]).
    channel_from: BTreeMap<SiteId, IpAddr>,
    wg_endpoints: BTreeMap<SiteId, IpAddr>,
    /// When to read the learned tunnel endpoints of the clients next.
    learn_next: Instant,
    /// When the last keepalive came from the endpoint each client uses
    /// (as last read).
    endpoint_seen: BTreeMap<SiteId, Instant>,
    /// When this daemon last put each peer into the WireGuard device of
    /// the network (the status counts the time without a handshake from
    /// there at most).
    wg_set: BTreeMap<SiteId, Instant>,
    /// The WireGuard lanes (0: the device of the network) that wait for a
    /// handshake.
    shakes: BTreeMap<(SiteId, u8), Shake>,
    /// When they are looked at next (`None`: there are none).
    shakes_next: Option<Instant>,
    /// Since when each encrypted peer may shake hands with WireGuard: it
    /// answers the probes, its tunnel is up, both run the same network and
    /// no change waits here (as [`Self::watch_wireguard`] saw it last).
    wg_ready: BTreeMap<SiteId, Instant>,
    /// When to look whether the peers that use other ports now are where
    /// they said ([`reconcile::WG_MOVING`]).
    moved_at: Option<Instant>,
    /// What the log said of the WireGuard of the encrypted peers.
    wg_watch: crate::wg_watch::WgWatch,
    /// When to look at WireGuard next.
    wg_watch_next: status::WatchAt,
    /// When [`Self::refresh_carrying`] looks next.
    carrying_next: Instant,
    /// The lowest WireGuard lane of the network that failed in a reconcile,
    /// with the error: this box offers fewer lanes from then on, until its
    /// daemon starts again (see `daemon/lanes.rs`).
    lane_failure: Option<(u8, String, Instant)>,
    /// Why the lanes cannot run on this box (`LanesApplied::refused`), since
    /// when: it offers one lane meanwhile (how long: `daemon/lanes.rs`).
    lanes_refused: Option<(wanderlan_core::datapath::LanesRefused, Instant)>,
    /// The marks of lanes changed in the last reconcile: one more follows.
    lanes_again: bool,
    /// At the lane server, by (peer, lane): the port the client's lane
    /// comes from (its endpoint there), for the pacer's lane laws.
    lane_endpoints: BTreeMap<(SiteId, u8), u16>,
    /// Until when each tunnel keeps the lanes it no longer agrees on
    /// (`Runtime::lanes_kept`).
    lane_kept_until: BTreeMap<SiteId, Instant>,
    /// The tunnels whose lanes of the run of the daemon before this one were
    /// looked for ([`Self::keep_lanes_of_before`]).
    lanes_looked: BTreeSet<SiteId>,
    /// The peers that read a note on the lanes
    /// ([`ProbeEvent::LaneNotes`]).
    lane_readers: BTreeSet<SiteId>,
    /// When each note of this box goes to its peer again, and how often it
    /// went since it changed (a message may get lost; see
    /// `daemon/lanes.rs`).
    lane_told: BTreeMap<SiteId, (Instant, u32)>,
    /// When the reconciles put the peers of the lanes into their devices,
    /// by (peer, lane).
    lane_set: BTreeMap<(SiteId, u8), Instant>,
    /// The health of the lanes (see `crate::lanes`).
    lane_health: crate::lanes::LaneHealth,
    /// The tunnels whose lanes a failure rule switched off, until when and
    /// why.
    lane_paused: BTreeMap<SiteId, (Instant, String)>,
    /// The lanes the rule of weak lanes found weak (`crate::lanes::weak`):
    /// no new flows until a re-roll. Fed by the pacer's lane laws.
    lane_weak: BTreeMap<(SiteId, u8), crate::lanes::Weak>,
    /// The re-rolls of the lanes' ports on the wire.
    lane_rerolls: crate::lanes::Rerolls,
    /// Until when the programs still take the replies to the port on the
    /// wire a lane left (`Runtime::lane_ports_old`), by (peer, lane).
    lane_old_until: BTreeMap<(SiteId, u8), Instant>,
    /// The bytes each lane had sent at the last WireGuard watch, by
    /// (peer, lane), lane 0 the network's device: the rates the steering
    /// weighs.
    lane_tx: BTreeMap<(SiteId, u8), (Instant, u64)>,
    /// The generation of the steering weights written last.
    lane_gen: u32,
    /// An interface of the box with `rx-gro-list` on: no lanes while it is
    /// (a list of packets comes in as one, only the first rewritten).
    lane_gro_list: Option<String>,
    /// When [`Self::lane_gro_list`] was looked for last, and the link
    /// watch's count of changes of the links it was looked for in.
    lane_gro_list_at: Option<(Instant, u64)>,
    /// A push to the uplink is running.
    pushing: bool,
    /// The tunnels this site sends keepalives through.
    keepalive: watch::Sender<keepalive::Keepalives>,
    /// What the switch check looks at.
    switch_check: watch::Sender<shared_switch::Targets>,
    /// The breakouts the UPnP gateway answers.
    upnp: watch::Sender<crate::upnp::Targets>,
    /// The breakouts with the breakout check.
    fwcheck: watch::Sender<crate::fwcheck::Targets>,
    /// Those its service has taken up.
    fwcheck_taken: watch::Receiver<crate::fwcheck::Targets>,
    /// The state of their gateways, by router end.
    upnp_status: BTreeMap<String, api::UpnpStatus>,
    /// Ports to close by hand, to the gateways.
    upnp_closes: mpsc::Sender<crate::upnp::Close>,
    /// What the gateways had before the start (`upnp.json`), until their
    /// breakout is in place again.
    upnp_saved: crate::upnp::SavedAll,
    /// What `upnp.json` holds, as written last: the text, the same without
    /// the ends of the ports (`expires`), and when.
    upnp_written: Option<(String, String, Instant)>,
    /// The rules of the last round have ports of the gateways that went
    /// after them (see `update_upnp`): another round follows at once.
    upnp_rules_old: bool,
    /// The interfaces the tunnel packets leave and come in by.
    underlay_nics: BTreeSet<String>,
    /// The interface the tunnel to each peer runs by.
    underlay_by_peer: BTreeMap<SiteId, String>,
    /// The peers with a tunnel in the configuration at the last reconcile.
    tunnel_peers: BTreeSet<SiteId>,
    /// One calibration at a time on this box (each loads its tunnel fully);
    /// the others wait for their turn.
    calibration_turn: Arc<tokio::sync::Semaphore>,
    /// The optimization of the tunnel to each peer (for the status), and
    /// when the peer last said something about one it runs.
    tuning: BTreeMap<SiteId, (api::TuningStatus, Instant)>,
    /// The last speed test with each peer and when it ended (the next one
    /// shows it for comparison).
    speedtests: Arc<std::sync::Mutex<BTreeMap<SiteId, (api::Speedtest, Instant)>>>,
    /// How a client tunnel runs now (direct at an address, or through NAT),
    /// as its test found while that tunnel was measured: taken once the
    /// measurement ended ([`Self::tunnel_direct`]).
    deferred_direct: BTreeMap<SiteId, Option<IpAddr>>,
    /// Who waits for an optimization started by hand: for its end, or
    /// (detached) only until it measures.
    tuning_waiters: BTreeMap<SiteId, (bool, ApiReply)>,
    /// A change made here that waits for the newer network of a peer
    /// (see [`Self::start_apply`]).
    waiting_apply: Option<change::WaitingApply>,
    /// What the calibrations of the peers kept here of the transport.
    kept_here: KeptHere,
    /// The shapers lifted while their tunnel is measured.
    lifts: crate::shaping::Lifts,
    /// The trunks in one switch network with a peer, by mapped VLAN (see
    /// [`shared_switch`]).
    shared: BTreeMap<(String, u16), SharedState>,
    /// Former addresses of the probes and the sync (another control port
    /// before) and since when: they answer until every peer uses the new.
    former_binds: Vec<(SocketAddr, Instant)>,
    /// The address the probes and the sync were given last.
    last_bind: Option<SocketAddr>,
    /// The former control ports kept by the run before this one, until the
    /// probes first get an address (see [`crate::former`]).
    former_before: Option<BTreeSet<u16>>,
    /// Those kept for the next start.
    former_kept: BTreeSet<u16>,
    /// The control ports of the server of this site kept for the next start
    /// ([`Runtime::server_ports`]).
    server_ports_kept: BTreeMap<SiteId, Vec<u16>>,
    /// What the box measures in its tunnels: fed with those of this
    /// network.
    pacer: crate::pacer::Pacer,
    /// The tunnels fed to it after the last reconcile, by peer: what
    /// changes between reconciles (a speed test, the round trip) is fed
    /// every second.
    pacer_fed: Vec<(SiteId, crate::pacer::PacerTunnel)>,
    /// How often the pacer's wishes for fq on the tunnels of this network
    /// had changed at the last reconcile ([`wanderlan_core::sys::pacer_fq`]).
    fq_wishes: u64,
    /// The send limits of the box: fed with the encrypted tunnels of this
    /// network, and how to reach their peers.
    limits: crate::sendlimit::SendLimits,
    teller: probe::Teller,
    /// The lane relay, where it runs: fed with this
    /// network's tunnels with lanes ([`crate::relay::Relay::feed`]).
    relay: Option<crate::relay::Relay>,
    /// The count of changes of the peers with the relay's programs this
    /// network reconciled for ([`crate::relay::Relay::hooks`]).
    relay_hooks: u64,
    /// The network the relay served at the last lanes tick
    /// ([`crate::relay::Relay::claim`]): the offers follow a change.
    relay_claim: Option<String>,
    /// The lanes this box sends on as a test forces them
    /// ([`crate::lanes::FORCE_ENV`]), by peer.
    lane_force: BTreeMap<SiteId, u8>,
    /// How `lanes = auto` finds the number of lanes of each tunnel that has
    /// none set, and what the cores do meanwhile (see
    /// `daemon/lane_auto.rs`).
    lane_laws: BTreeMap<SiteId, lane_auto::TunnelLaw>,
    lane_cores: crate::lanes::cores::Cores,
    /// Total WireGuard traffic at the last CPU sample, including fixed lanes.
    lane_moved: Option<(Instant, u64)>,
    /// The lanes the send limit of each of them goes by now.
    lane_limits: BTreeMap<SiteId, crate::sendlimit::Lanes>,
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
    /// What the box measures in the tunnels of every network
    /// ([`crate::pacer`]).
    pacer: crate::pacer::Pacer,
    /// The send limits of the encrypted tunnels of every network
    /// ([`crate::sendlimit`]).
    limits: crate::sendlimit::SendLimits,
    /// The lane relay, where it runs.
    relay: Option<crate::relay::Relay>,
    /// The ports the UPnP gateways of every network gave out: a port of an
    /// uplink goes to one device only.
    upnp_claims: crate::upnp::Claims,
}

#[cfg(test)]
impl Shared {
    /// A box for the tests, with the default network.
    fn for_tests() -> Self {
        let sys = LinuxSystem::connect().unwrap();
        Self {
            host: Host::new(
                sys.clone(),
                vec![api::DEFAULT_NETWORK.into()],
                std::path::Path::new("/nonexistent/wl"),
            ),
            sys: sys.clone(),
            rates: Rates::default(),
            vlan_rates: VlanRates::default(),
            history: SharedHistory::default(),
            reconcile_interval: 30,
            pacer: crate::pacer::spawn(Err("a test".into()), None),
            limits: crate::sendlimit::spawn(sys.net.clone(), None),
            relay: None,
            upnp_claims: crate::upnp::Claims::default(),
        }
    }
}

/// Runs the daemon until SIGTERM or SIGINT.
pub async fn run(args: Args) -> Result<()> {
    info!("wanderland {} starting", wanderlan_core::version_line());
    // RPS and the TCP congestion control an earlier run could not put back
    // itself (a crash, a kill).
    crate::tuning::set_state_dir(&args.state_dir);
    // Whether the table of the compression waits before it gives indexes
    // (a run before since the boot).
    crate::table::note_start(&args.state_dir);
    crate::tuning::restore_recorded();
    crate::congestion::restore_recorded();
    crate::reasm::restore_recorded();
    crate::reserved::restore_recorded();
    crate::hurry::restore_recorded();
    let sys = LinuxSystem::connect().context("cannot open a netlink connection")?;
    // The hold of the ACKs (an experiment, off unless set), before the
    // networks make the programs of their tunnels.
    let ack_hold = crate::ack_hold::start(&sys.net).await;
    // The detour of the frames the split cannot cut as they are, the same.
    let detour = crate::detour::start(&sys.net).await;
    // The timer of the bundling between the WireGuard devices, the same.
    let bundle = crate::bundle::start(&sys.net).await;
    // The resequencing of striped lanes (an experiment, off unless set),
    // its device the same.
    let reseq = crate::reseq::start(&sys.net).await;
    // The lane relay (on where the box can), the same: the
    // programs of the lanes keep its subflows.
    let relay = crate::relay::start(&sys.net, &args.state_dir).await;
    // (Its veths are the last and the most of what a start makes.)
    let settled = relay.clone();
    let starting = crate::hurry::begin_start(layout_of(&args).fast_stop(), async move {
        match settled {
            Some(relay) => relay.settled().await,
            None => tokio::time::sleep(START_ALONE).await,
        }
    });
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
            {
                let relay = relay.clone();
                move || {
                    relay
                        .as_ref()
                        .map(crate::relay::Relay::tunnel_bytes)
                        .unwrap_or_default()
                }
            },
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
    for problem in &problems {
        warn!("{problem}");
    }
    // Local users are kept from the ports the files name before a network
    // binds one (the first reconcile gives the guard all it keeps).
    crate::guard::hold(found.iter().filter_map(|(name, _)| {
        crate::guard::in_files(&layout.paths(name)).map(|files| (name.clone(), files))
    }));
    let names: Vec<String> = found.iter().map(|(n, _)| n.clone()).collect();
    let host = Host::new(sys.clone(), names, &args.state_dir);
    // In the status of every network too.
    host.set_file_problems(problems);
    // Before the first table is written: what another program takes out of
    // them comes back at once.
    tasks.push(("nftables watch", crate::firewall::spawn()));
    // One for the box: a new uplink makes every network reconcile.
    tasks.push(("link watch", crate::link_watch::spawn(&sys, host.clone())));
    if let Some(hold) = &ack_hold {
        tasks.push((
            "ACK hold",
            crate::ack_hold::spawn(sys.net.clone(), host.clone(), hold.clone()),
        ));
    }
    tasks.push((
        "detour of the split",
        crate::detour::spawn(sys.net.clone(), host.clone(), detour),
    ));
    if let Some(b) = bundle {
        tasks.push((
            "timer of the bundling",
            crate::bundle::spawn(sys.net.clone(), host.clone(), b),
        ));
    }
    if let Some(r) = &reseq {
        tasks.push((
            "lane resequencing",
            crate::reseq::spawn(sys.net.clone(), host.clone(), r.clone()),
        ));
    }
    if let Some(r) = &relay {
        tasks.push(("lane relay", crate::relay::spawn(r.clone())));
    }
    // The maps of the measuring, made once for the run before the programs
    // of a tunnel need them (where that fails, why stays for the run), and
    // the thread that reads them.
    let maps = wanderlan_core::sys::pacer::kernel_maps();
    if maps.is_ok() {
        info!("The pacer measures the tunnels (its maps are made)");
    }
    // The edges of the tunnels' laws are kept over a restart.
    let pacer = crate::pacer::spawn(
        maps.map(|m| m as Arc<dyn PacerMaps>),
        Some(args.state_dir.join(PACER_SEEDS)),
    );
    let limits = crate::sendlimit::spawn(
        sys.net.clone(),
        Some(args.state_dir.join(crate::sendlimit::FILE)),
    );
    let shared = Shared {
        sys,
        host: host.clone(),
        rates,
        vlan_rates,
        history,
        reconcile_interval: args.reconcile_interval.max(1),
        pacer,
        limits,
        relay,
        upnp_claims: crate::upnp::Claims::default(),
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

    let stop = async {
        tokio::select! {
            _ = sigterm.recv() => {}
            _ = sigint.recv() => {}
        }
    };
    let failure = serve(
        stop,
        &mut sighup,
        &mut control,
        &mut tasks,
        &mut networks,
        &layout,
        &shared,
        &registry,
    )
    .await;

    // The whole stop stays below systemd's TimeoutStopSec: the teardown
    // gets what is left (see `STOP_LIMIT`), the end of the runtime the rest
    // (see `stop_left`).
    let stop_by = Instant::now() + STOP_LIMIT;
    let _ = STOP_BY.set(stop_by.into_std());
    // The UPnP gateways close their ports at the router in front while the
    // networks still run; each network then keeps them in upnp.json for the
    // next start, with the ends of their last renewals (written at most
    // every UPNP_RENEWALS while it runs: a short lease would have ended in
    // the file). All networks at once, under one deadline: a busy one
    // does not keep the others from their files.
    crate::upnp::stop_all(Duration::from_secs(5)).await;
    keep_files(
        networks.iter().map(|n| n.inputs.clone()),
        Instant::now() + STOP_WAIT,
    )
    .await;
    // The netlink connection stays until everything is removed; the
    // controllers are gone before (none changes the box after the teardown).
    let aborted = Instant::now();
    for network in &networks {
        network.task.abort();
    }
    for network in &mut networks {
        stopped(&network.name, &mut network.task, aborted, STOP_ABORTED).await;
    }
    // From here on interfaces and programs go, until the end of the stop.
    let hurry = crate::hurry::take(&starting).unwrap_or_else(|| {
        let fast = layout_of(&args).fast_stop();
        crate::hurry::begin(fast, "until everything is removed")
    });
    // The legs of the lane relay close, what it added goes (its rules and
    // routes are none of the teardown's).
    if let Some(r) = &shared.relay {
        let left = stop_by.saturating_duration_since(Instant::now());
        if tokio::time::timeout(left.min(RELAY_STOP), r.stop())
            .await
            .is_err()
        {
            warn!("The lane relay did not stop in time; the cleanup removes the rest");
        }
    }
    // No tunnel is limited any more; what was learned is kept.
    if tokio::time::timeout(STOP_PACER, shared.limits.stop())
        .await
        .is_err()
    {
        warn!("The send limits did not stop in time; they end with their lease");
    }
    // The programs of the tunnels measure no more before the teardown
    // removes them.
    stop_pacer(&shared.pacer, stop_by).await;
    let limit = STOP_TEARDOWN.min(stop_by.saturating_duration_since(Instant::now()));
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
        if let Err(e) = teardown(&host, limit, pause_of(&args)).await {
            warn!("{e:#}");
        }
        crate::tuning::restore_all();
        crate::congestion::restore_all();
        crate::reasm::restore_all();
        crate::reserved::restore_all();
        drop(hurry);
        if let Some(task) = connection {
            task.abort();
        }
        anyhow::bail!("internal error: {why}; exiting so that systemd restarts wanderland");
    }
    info!("Stopping; removing everything wanderlan created");
    let removed = teardown(&host, limit, pause_of(&args)).await;
    if let Some(hold) = &ack_hold {
        crate::ack_hold::stop(&shared.sys.net, hold).await;
    }
    crate::detour::stop(&shared.sys.net).await;
    crate::bundle::stop(&shared.sys.net).await;
    if let Some(r) = &reseq {
        crate::reseq::stop(&shared.sys.net, r).await;
    }
    // (What is left of TCX: nothing, but the names of the programs; the
    // directory of the pins goes with the cleanup after the service.)
    if let Err(e) = wanderlan_core::sys::tcx::clear(&wanderlan_core::sys::tcx::dir(), true) {
        warn!("{e}");
    }
    crate::tuning::restore_all();
    crate::congestion::restore_all();
    crate::reasm::restore_all();
    crate::reserved::restore_all();
    drop(hurry);
    let removed = removed?;
    if let Some(task) = connection {
        task.abort();
    }
    let _ = std::fs::remove_file(&args.socket);
    info!("Stopped ({} changes undone)", removed.len());
    Ok(())
}

/// The main loop of the daemon, until `stop` (`None`) or until it cannot go
/// on (why). The stop begins at once, whatever the loop waits for then (the
/// controller of a network, the lock of the host): the loop ends where it
/// waits, at any of its awaits.
#[allow(clippy::too_many_arguments)]
async fn serve(
    stop: impl Future<Output = ()>,
    sighup: &mut Signal,
    control: &mut mpsc::Receiver<Control>,
    tasks: &mut [(&'static str, JoinHandle<()>)],
    networks: &mut Vec<NetworkHandle>,
    layout: &Layout,
    shared: &Shared,
    registry: &Registry,
) -> Option<String> {
    let work = async {
        loop {
            tokio::select! {
                _ = sighup.recv() => {
                    info!("SIGHUP: reloading the configuration files");
                    for network in &*networks {
                        let _ = network.inputs.send(Input::Reload).await;
                    }
                }
                (name, why) = first_finished(tasks) => {
                    break format!("the {name} service stopped ({why})");
                }
                (name, why) = first_stopped(networks) => {
                    break format!("network \"{name}\" stopped ({why})");
                }
                Some(request) = control.recv() => match request {
                    Control::Add { name, reply } => {
                        let result = add_network(layout, shared, registry, networks, &name).await;
                        let _ = reply.send(result);
                    }
                    Control::Remove { name, reply } => {
                        let result = remove_network(layout, shared, registry, networks, &name).await;
                        let _ = reply.send(result);
                    }
                },
            }
        }
    };
    tokio::select! {
        biased;
        () = stop => None,
        why = work => Some(why),
    }
}

impl Controller {
    /// Starts the controller of network `name` and its services.
    fn spawn(name: String, tag: char, paths: Paths, shared: &Shared) -> NetworkHandle {
        let (ctl, inputs, probe_events, services) = Self::new(name.clone(), tag, paths, shared);
        let route = Route {
            name: name.clone(),
            tag,
            inputs: ctl.inputs.clone(),
            events: ctl.events.clone(),
            site: ctl.site_name.clone(),
        };
        let interval = shared.reconcile_interval;
        NetworkHandle {
            inputs: route.inputs.clone(),
            route,
            name,
            task: tokio::spawn(ctl.run(inputs, probe_events, services, interval)),
        }
    }

    /// The controller of network `name`, not started yet, what it reads
    /// its inputs and its probes from, and its services (started).
    fn new(
        name: String,
        tag: char,
        paths: Paths,
        shared: &Shared,
    ) -> (
        Self,
        mpsc::Receiver<Input>,
        mpsc::Receiver<ProbeEvent>,
        Services,
    ) {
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
        let (fwcheck_tx, fwcheck_rx) = watch::channel(crate::fwcheck::Targets::default());
        let (taken_tx, fwcheck_taken) = watch::channel(crate::fwcheck::Targets::default());
        let (upnp_closes, upnp_closes_rx) = mpsc::channel(8);
        let (asker, asks) = probe::asker();
        let (teller, tells) = probe::teller(Some(shared.limits.inbox(&name)));
        let (table_cmds, table_rx) = mpsc::channel(256);
        let (bundle_peers, bundle_peers_rx) = watch::channel(crate::bundle::Peers::new());
        let (table_status_tx, table_status) = watch::channel(crate::table::Status::default());
        let services = Services(vec![
            (
                "probes",
                probe::spawn(
                    probe_rx,
                    probes.clone(),
                    probe_event_tx,
                    shared.history.clone(),
                    asks,
                    tells,
                ),
            ),
            (
                "loss of the bundles",
                crate::bundle::judge(bundle_peers_rx, teller.clone()),
            ),
            (
                "compression table",
                crate::table::spawn(
                    table_rx,
                    teller.clone(),
                    table_status_tx,
                    crate::table::wait_from(),
                ),
            ),
            ("sync", sync_net::spawn(offer_rx, inputs_tx.clone())),
            ("keepalive", keepalive::spawn(keepalive_rx)),
            (
                "loop guard",
                fdb_guard::spawn(
                    &shared.sys,
                    ports_rx,
                    inputs_tx.clone(),
                    shared.relay.clone(),
                ),
            ),
            (
                "switch check",
                shared_switch::spawn(switch_rx, inputs_tx.clone()),
            ),
            (
                "UPnP",
                crate::upnp::spawn(
                    upnp_rx,
                    inputs_tx.clone(),
                    upnp_closes_rx,
                    shared.upnp_claims.clone(),
                ),
            ),
            (
                "breakout check",
                crate::fwcheck::spawn(
                    fwcheck_rx,
                    taken_tx,
                    shared.sys.clone(),
                    probes.clone(),
                    asker.clone(),
                ),
            ),
        ]);
        let invites = Invites::load(paths.invites());
        let revisions = Revisions::load(&paths.state_dir);
        let upnp_saved = crate::upnp::load(&paths.upnp());
        let names = crate::devices::load(&paths.names());
        let roots = crate::roots::load(&paths.roots());
        // What was measured before the restart: `shape = "auto"` has its
        // rate at once, and `split_size = "auto"` its size.
        let runtime = Runtime {
            measured_up: crate::shaping::load(&paths.measured()),
            server_ports: crate::former::load(&paths.server_ports()),
            in_order: probe::load_sizes(&paths.packet_order()),
            hardware: wanderlan_core::boxif::hardware::Hardware::read(std::path::Path::new("/")),
            ..runtime()
        };
        let ctl = Controller {
            sys: shared.sys.clone(),
            host: shared.host.clone(),
            network: name,
            tag,
            site_name,
            bridges: Vec::new(),
            segments: BTreeMap::new(),
            conflicts: Vec::new(),
            box_collisions: Vec::new(),
            wg_announced: BTreeMap::new(),
            wg_key_refused: BTreeMap::new(),
            breakouts: None,
            breakouts_lost_to: None,
            waiting: false,
            has_ports: true,
            decodes: false,
            unbundles: false,
            bundling: BTreeSet::new(),
            direct_before: Some(crate::direct::load(&paths.direct())),
            direct_kept: crate::direct::Direct::default(),
            former_before: Some(crate::former::load(&paths.former())),
            former_kept: BTreeSet::new(),
            server_ports_kept: runtime.server_ports.clone(),
            paths,
            events,
            confirmed: None,
            config: None,
            pending: None,
            runtime,
            path_mtus: BTreeMap::new(),
            applied_key: None,
            last_error: None,
            guard_told: None,
            firewall_told: None,
            address_problem: None,
            flushes: BTreeSet::new(),
            probe_config: probe_tx,
            probes,
            asker,
            table_cmds,
            bundle_peers,
            table_status,
            table_told: None,
            offer: offer_tx,
            ports: ports_tx,
            rates: shared.rates.clone(),
            vlan_rates: shared.vlan_rates.clone(),
            history: shared.history.clone(),
            started_ms: history::now_ms(),
            started: Instant::now(),
            forward_drops: Vec::new(),
            reporting: report::Reporting::default(),
            client_reports: BTreeMap::new(),
            suspects: BTreeMap::new(),
            storm: crate::storm::StormWatch::default(),
            loop_retries: fdb_guard::Retries::default(),
            hops: crate::storm::HopWatch::default(),
            pmtu: PmtuWatch::default(),
            inputs: inputs_tx,
            sync: SyncState::new(Instant::now()),
            signing: Signing::default(),
            revisions,
            api_user: None,
            fdb_cache: std::sync::Mutex::new(None),
            names,
            names_at: Instant::now(),
            roots,
            roots_told: BTreeMap::new(),
            roots_at: Instant::now(),
            roots_quiet: None,
            mac_table_total: None,
            config_id: 0,
            derived: std::sync::Mutex::new(None),
            links_cache: std::sync::Mutex::new(None),
            routes_cache: std::sync::Mutex::new(BTreeMap::new()),
            csum_cache: std::sync::Mutex::new(BTreeMap::new()),
            kernel_cache: std::sync::Mutex::new(None),
            view_cache: ViewCache::default(),
            publish_held: false,
            publish_due: false,
            reconcile_interval: Duration::from_secs(shared.reconcile_interval),
            fetching: false,
            reload_wanted: false,
            generation: 0,
            invites,
            public: ways::Public::default(),
            join_attempts: join::attempts(),
            join_exchanges: join::exchanges(),
            join_refused: (None, 0),
            joining: false,
            joins_via: None,
            last_repeated: None,
            edit_told: None,
            last_trunk_warning: None,
            identity: None,
            keyring: None,
            peer_keys: BTreeMap::new(),
            control_endpoints: BTreeMap::new(),
            channel_from: BTreeMap::new(),
            wg_endpoints: BTreeMap::new(),
            learn_next: Instant::now(),
            endpoint_seen: BTreeMap::new(),
            wg_set: BTreeMap::new(),
            shakes: BTreeMap::new(),
            shakes_next: None,
            wg_ready: BTreeMap::new(),
            moved_at: None,
            wg_watch: crate::wg_watch::WgWatch::default(),
            wg_watch_next: status::WatchAt::Regular(Instant::now()),
            carrying_next: Instant::now(),
            lane_failure: None,
            lanes_refused: None,
            lanes_again: false,
            lane_endpoints: BTreeMap::new(),
            lane_kept_until: BTreeMap::new(),
            lanes_looked: BTreeSet::new(),
            lane_readers: BTreeSet::new(),
            lane_told: BTreeMap::new(),
            lane_set: BTreeMap::new(),
            lane_health: crate::lanes::LaneHealth::default(),
            lane_paused: BTreeMap::new(),
            lane_weak: BTreeMap::new(),
            lane_rerolls: crate::lanes::Rerolls::default(),
            lane_old_until: BTreeMap::new(),
            lane_tx: BTreeMap::new(),
            lane_gen: 0,
            lane_gro_list: None,
            lane_gro_list_at: None,
            pushing: false,
            keepalive: keepalive_tx,
            switch_check: switch_tx,
            upnp: upnp_tx,
            fwcheck: fwcheck_tx,
            fwcheck_taken,
            upnp_status: BTreeMap::new(),
            upnp_closes,
            upnp_saved,
            upnp_written: None,
            upnp_rules_old: false,
            underlay_nics: BTreeSet::new(),
            underlay_by_peer: BTreeMap::new(),
            tunnel_peers: BTreeSet::new(),
            calibration_turn: Arc::new(tokio::sync::Semaphore::new(1)),
            tuning: BTreeMap::new(),
            speedtests: Arc::default(),
            deferred_direct: BTreeMap::new(),
            tuning_waiters: BTreeMap::new(),
            waiting_apply: None,
            kept_here: KeptHere::default(),
            lifts: crate::shaping::Lifts::default(),
            shared: BTreeMap::new(),
            former_binds: Vec::new(),
            last_bind: None,
            pacer: shared.pacer.clone(),
            limits: shared.limits.clone(),
            teller,
            pacer_fed: Vec::new(),
            fq_wishes: 0,
            relay: shared.relay.clone(),
            relay_hooks: 0,
            relay_claim: None,
            lane_force: BTreeMap::new(),
            lane_laws: BTreeMap::new(),
            lane_cores: crate::lanes::cores::Cores::default(),
            lane_moved: None,
            lane_limits: BTreeMap::new(),
        };
        (ctl, inputs, probe_events, services)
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
        // What a run before left (a crash or a kill without the cleanup of
        // the unit, which removes everything before a start), read once.
        if self.config.is_some()
            && let Ok(actual) = reconcile::Actual::observe(&self.sys).await
        {
            self.seed_measurements(&actual);
            self.seed_identities(&actual);
        }
        // (Logged by the events; once per box, as the check of the kernel.)
        if let Some(warning) = bridge_netfilter_warning()
            && !NETFILTER_SAID.swap(true, std::sync::atomic::Ordering::Relaxed)
        {
            self.events.warn(warning);
        }
        // Before the first program: its own switch says hello every 2 s, and
        // the wrong claim of another may be there sooner.
        if self
            .config
            .as_ref()
            .is_some_and(|c| c.local.spanning_tree == config::SpanningTree::Auto)
        {
            crate::roots::remember(&self.roots);
        }
        for warning in check_kernel(self.has_encrypted()) {
            self.events.warn(warning);
        }
        let mut ticker = tokio::time::interval(Duration::from_secs(reconcile_interval));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut second = tokio::time::interval(Duration::from_secs(1));
        second.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut applied = self.host.subscribe();
        let mut links = self.host.subscribe_links();
        let mut firewall = crate::firewall::looks();
        let mut hooks = self.relay.as_ref().map(crate::relay::Relay::watch_hooks);
        loop {
            let wg_due = self.wg_watch_next.wake();
            let shakes_next = self.shakes_next;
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
                // An interface or an address of the box changed (a new
                // uplink, say): what follows from it, now.
                Ok(()) = links.changed() => self.reconcile().await,
                // Another program changed the firewall.
                look = firewall.next() => self.firewall_changed(look).await,
                // The relay wants its blocks in the programs of other
                // tunnels: not only at the next look at the lanes.
                () = changed(&mut hooks) => self.follow_relay_hooks().await,
                _ = second.tick() => self.every_second().await,
                () = sleep_until_opt(wg_due), if wg_due.is_some() => self.watch_wireguard(true).await,
                // The lanes that wait for a handshake: what goes to them is
                // lost until then.
                () = sleep_until_opt(shakes_next) => self.look_for_handshakes().await,
                Some(input) = inputs.recv() => self.handle(input).await,
                Some(event) = probe_events.recv() => self.handle(Input::Probe(event)).await,
                () = sleep_until_opt(deadline) => {
                    let why = self.timeout_reason();
                    if let Err(e) = self.rollback(&why).await {
                        self.events.error(e.message);
                    }
                }
                () = sleep_until_opt(next_flush) => {
                    if let Some(at) = next_flush {
                        self.flushes.remove(&at);
                    }
                    debug!(
                        "Flushing learned MAC addresses of {} again after the topology changed",
                        self.bridges.join(", ")
                    );
                    match &self.relay {
                        Some(relay) => relay.confirm(self.bridges.clone()),
                        None => self.flush_bridges().await,
                    }
                }
                // (The others end with `services`.)
                (name, why) = first_finished(&mut services.0) => {
                    return anyhow::anyhow!("its {name} service stopped ({why})");
                }
            }
        }
    }
}

/// The next change of `watched` (never without one, or once its sender is
/// gone).
async fn changed(watched: &mut Option<watch::Receiver<u64>>) {
    if let Some(w) = watched
        && w.changed().await.is_ok()
    {
        return;
    }
    std::future::pending().await
}

/// Adds network `name` to the box and starts its controller.
async fn add_network(
    layout: &Layout,
    shared: &Shared,
    registry: &Registry,
    networks: &mut Vec<NetworkHandle>,
    name: &str,
) -> Result<api::NetworkInfo, ApiError> {
    let added = layout.add(name);
    // The add scanned the files of the box again and made them safe (or
    // found a link): the status says what is wrong with them now.
    shared.host.renew_file_problems(layout.scan_report().1);
    let tag = added.map_err(|e| ApiError::new(format!("{e:#}")))?;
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

/// Resets network `name`, stops its controller and removes its files. Cut
/// off by the stop of the daemon, it is there with no configuration after
/// the next start, or not yet reset.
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
        user: None,
    });
    if asked.await.is_err() {
        return Err(ApiError::new(format!("network \"{name}\" does not answer")));
    }
    // (Bounded: the main loop does nothing else meanwhile but stop.)
    let value = tokio::time::timeout(RESET_WAIT, answer)
        .await
        .ok()
        .and_then(Result::ok)
        .ok_or_else(|| ApiError::new(format!("network \"{name}\" does not answer")))??;
    let mut report: ResetReport = serde_json::from_value(value).map_err(api_err)?;
    // Its services end with it (see `Services`); it is gone before its
    // files are. It stays in the list until then: a stop of the daemon
    // meanwhile waits for it as for the others.
    let handle = &mut networks[at];
    handle.task.abort();
    stopped(name, &mut handle.task, Instant::now(), STOP_WAIT).await;
    networks.remove(at);
    registry.remove(name);
    shared.pacer.feed(name, Vec::new());
    shared.limits.forget(name);
    if let Some(r) = &shared.relay {
        r.feed(name, None);
    }
    shared.host.remove_network(name).await;
    if let Err(e) = layout.remove(name) {
        report.problems.push(format!("{e:#}"));
    }
    info!("Network \"{name}\" removed");
    Ok(report)
}

/// Warnings about wrong invitation codes come at most this often (with how
/// many came since).
const JOIN_WARN_EVERY: Duration = Duration::from_secs(60);

impl Controller {
    /// A join with a wrong invitation code from `from`: a warning, at most
    /// one per [`JOIN_WARN_EVERY`] (with how many came since): from many
    /// addresses they would bury the other events.
    fn wrong_invitation(&mut self, from: IpAddr) {
        let now = Instant::now();
        let (last, since) = &mut self.join_refused;
        *since += 1;
        if last.is_some_and(|at| now.duration_since(at) < JOIN_WARN_EVERY) {
            debug!("Join attempt from {from} with an unknown or used invitation code");
            return;
        }
        *last = Some(now);
        let text = match std::mem::take(since) {
            1 => format!("Join attempt from {from} with an unknown or used invitation code"),
            n => format!(
                "{n} join attempts with an unknown or used invitation code, the last from {from}"
            ),
        };
        self.events.warn(text);
    }
}

/// How long a reset of a network may take before its removal gives up
/// (longer than a reconcile may, see `host`).
const RESET_WAIT: Duration = Duration::from_secs(150);
/// How long an aborted controller may take to stop where its network is
/// removed; at the stop of the daemon, how long all networks together may
/// take to keep their files.
const STOP_WAIT: Duration = Duration::from_secs(5);
/// How long the aborted controllers may take to stop at the stop of the
/// daemon, all of them together (after [`STOP_WAIT`]).
const STOP_ABORTED: Duration = Duration::from_secs(2);

/// The warning about bridge netfilter was given (by one of the networks).
static NETFILTER_SAID: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Has every network keep what is kept for the next start (see
/// [`Input::Stopping`]), all of them at once, until `by` at most: one that
/// is busy does not keep the others from their files.
async fn keep_files(inputs: impl Iterator<Item = mpsc::Sender<Input>>, by: Instant) {
    let mut kept = tokio::task::JoinSet::new();
    for inputs in inputs {
        kept.spawn(async move {
            let (done, written) = oneshot::channel();
            if inputs.send(Input::Stopping { done }).await.is_ok() {
                let _ = written.await;
            }
        });
    }
    let all = async { while kept.join_next().await.is_some() {} };
    let _ = tokio::time::timeout_at(by, all).await;
}

/// Waits until the controller `task` of network `name`, aborted at
/// `aborted`, stopped (at its next await), for `wait` after that at most:
/// it must not change the box or write files after what follows. One that
/// ended already is not waited for (its end may have been taken by
/// [`first_stopped`]).
async fn stopped(
    name: &str,
    task: &mut JoinHandle<anyhow::Error>,
    aborted: Instant,
    wait: Duration,
) {
    if !task.is_finished() && tokio::time::timeout_at(aborted + wait, task).await.is_err() {
        warn!(
            "Network \"{name}\" did not stop within {:.1} s",
            aborted.elapsed().as_secs_f64()
        );
    }
}

/// How long the stop waits for the thread of the pacer at most: it ends
/// its tick (a few map calls per tunnel, a read of all connections every
/// 5 s) and writes the control of every tunnel once.
const STOP_PACER: Duration = Duration::from_secs(2);

/// Stops the thread of the pacer and waits until it cleared the measuring
/// of every tunnel (at most [`STOP_PACER`], and not past `stop_by`), off the
/// runtime: it blocks in system calls.
async fn stop_pacer(pacer: &crate::pacer::Pacer, stop_by: Instant) {
    let Some(thread) = pacer.stop() else {
        return;
    };
    let limit = STOP_PACER.min(stop_by.saturating_duration_since(Instant::now()));
    match tokio::time::timeout(limit, tokio::task::spawn_blocking(move || thread.join())).await {
        Ok(Ok(Ok(()))) => {}
        Ok(Ok(Err(_))) => warn!("The thread of the pacer ended with a panic"),
        Ok(Err(e)) => warn!("The pacer did not stop: {e}"),
        Err(_) => warn!("The pacer did not stop within {} ms", limit.as_millis()),
    }
}

/// When the stop of the daemon must be over (see [`STOP_LIMIT`]), once it
/// began.
static STOP_BY: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
/// How long the end of the runtime may wait for its blocking tasks where
/// the daemon ended without a stop (an error at its start).
const RUNTIME_END: Duration = Duration::from_secs(2);

/// How long the end of the runtime may wait for its blocking tasks (a
/// speed test that sends, say): what is left of the stop's [`STOP_LIMIT`].
/// One still running then ends with the process.
pub fn stop_left() -> Duration {
    match STOP_BY.get() {
        Some(by) => by.saturating_duration_since(std::time::Instant::now()),
        None => RUNTIME_END,
    }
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
            // Its bridges, tunnels and breakouts, the lane relay's veths
            // wlr<k> (the way of a VLAN's devices into the relay's
            // namespace), the detour of the split (wlsum, wlsumb) and the
            // timer of the bundling (wlrest, wlrestb):
            // never a trunk; the alias of these is another, so that the
            // reconcile leaves them alone.
            managed: desired::is_owner_alias(l.alias.as_deref())
                || l.alias.as_deref() == Some(wanderlan_core::relay::VETH_ALIAS)
                || l.alias.as_deref() == Some(wanderlan_core::sys::detour::ALIAS)
                || l.alias.as_deref() == Some(wanderlan_core::sys::bundle::ALIAS),
            carries: carries.get(&l.index).cloned().unwrap_or_default(),
        })
        .collect()
}

/// How often `upnp.json` is written at most where only the ends of its
/// ports moved (renewals).
const UPNP_RENEWALS: Duration = Duration::from_secs(600);

/// How long the teardown at a stop may take (below systemd's 30 s).
const STOP_TEARDOWN: Duration = Duration::from_secs(25);
/// How long the whole stop may take: below `TimeoutStopSec=30s` of the
/// unit, also where the UPnP gateways, the networks and the teardown all
/// take their longest.
const STOP_LIMIT: Duration = Duration::from_secs(28);

/// Removes everything wanderlan made on the box within `limit` all told:
/// also the wait for the host's lock, which a controller that did not
/// stop in time may hold. Then the pins of the guard.
async fn teardown(host: &Host, limit: Duration, pause: Option<u32>) -> anyhow::Result<Vec<Change>> {
    let removed = tokio::time::timeout(limit, host.teardown(limit, pause))
        .await
        .unwrap_or_else(|_| {
            Err(anyhow::anyhow!(
                "did not finish within {} s",
                limit.as_secs()
            ))
        });
    if removed.is_ok() {
        crate::guard::unpin();
    }
    removed
}

/// Made by the package before an older version comes, which would not end the
/// pause of the breakouts: this run leaves none.
const NO_PAUSE: &str = "/run/wanderlan/no-pause";

/// How long the connections of the breakouts outlive this stop or cleanup
/// (`--keep-connections`, [`Layout::breakout_keep`]).
fn pause_of(args: &Args) -> Option<u32> {
    (args.keep_connections && !std::path::Path::new(NO_PAUSE).exists())
        .then(|| layout_of(args).breakout_keep())
        .flatten()
}

fn layout_of(args: &Args) -> Layout {
    Layout {
        config_dir: args.config_dir.clone(),
        state_dir: args.state_dir.clone(),
    }
}

/// How long `wanderland --cleanup` may take.
const CLEANUP_TIMEOUT: Duration = Duration::from_secs(60);
/// How long the cleanup may take for the device of the hold of the ACKs.
const HOLD_CLEANUP_TIMEOUT: Duration = Duration::from_secs(5);
/// How long the stop of the lane relay may take (the cleanup after the
/// service does the rest, no faster). A kernel with 250 ticks a second
/// waits up to 40 ms for the programs of each of its 64 veth pairs.
const RELAY_STOP: Duration = Duration::from_secs(6);

/// How often the MAC table is read for the names of the devices
/// (`names.json`) where nobody asks for it.
const NAMES_EVERY: Duration = Duration::from_secs(300);

/// Removes everything a daemon of this host created (also RPS it set). Run
/// by systemd after every end of the service (also a crash or a kill),
/// before every start (in case that could not run) and when the package is
/// removed, so nothing stays behind. Does nothing if nothing is there.
pub async fn cleanup(args: &Args) -> Result<()> {
    let pause = pause_of(args);
    let sys = LinuxSystem::connect().context("Cleanup failed: cannot open a netlink connection")?;
    crate::tuning::set_state_dir(&args.state_dir);
    crate::hurry::restore_recorded();
    let hurry = something_left(&sys.net)
        .await
        .then(|| crate::hurry::begin(layout_of(args).fast_stop(), "until everything is removed"));
    // The box interfaces first: what they have besides their links (rules,
    // tables) is none of the teardown's. One that stays fails the cleanup.
    let boxes = match tokio::time::timeout(CLEANUP_TIMEOUT, crate::boxif::remove_all(&sys)).await {
        Ok(Ok(done)) => {
            for step in done {
                log_change!("Cleanup: {}", step.what());
            }
            Ok(())
        }
        Ok(Err(e)) => Err(anyhow::anyhow!(
            "Cleanup failed: the box interfaces are not removed entirely: {e:#}"
        )),
        Err(_) => Err(anyhow::anyhow!(
            "Cleanup failed: the box interfaces are not removed within {} s",
            CLEANUP_TIMEOUT.as_secs()
        )),
    };
    let result = match tokio::time::timeout(
        CLEANUP_TIMEOUT,
        reconcile::teardown_for(&sys, pause, |c| log_change!("Cleanup: {c}")),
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
    // The pause of a restart too, unless the next start may end it.
    if pause.is_none() {
        match wanderlan_core::sys::pause::remove().await {
            Ok(true) => log_change!("Cleanup: ended the pause of a restart"),
            Ok(false) => {}
            Err(e) => warn!("Cleanup: {e}"),
        }
    }
    // The ifb of the hold of the ACKs (an experiment; no alias of
    // wanderlan, so the teardown leaves it): also where a run ended without
    // its stop or made it and then failed. One of the name of another kind
    // stays. Only once the teardown went through: a program of a tunnel
    // left behind would drop each frame it redirects to a device that is
    // gone (the next cleanup, before the start, tries again).
    if result.is_ok() {
        let device = wanderlan_core::sys::win::HOLD_DEVICE;
        match tokio::time::timeout(
            HOLD_CLEANUP_TIMEOUT,
            wanderlan_core::sys::hold_dev::remove(&sys.net),
        )
        .await
        {
            Ok(Ok(true)) => log_change!("Cleanup: removed {device}"),
            Ok(Ok(false)) => {}
            Ok(Err(e)) => warn!("Cleanup: {e}"),
            Err(_) => warn!(
                "Cleanup: {device} not removed within {} s",
                HOLD_CLEANUP_TIMEOUT.as_secs()
            ),
        }
    }
    // The veth pair of the detour of the split (no alias of wanderlan
    // either), on the same terms.
    if result.is_ok() {
        let device = wanderlan_core::sys::detour::SEND_DEVICE;
        match tokio::time::timeout(
            HOLD_CLEANUP_TIMEOUT,
            wanderlan_core::sys::detour::remove(&sys.net),
        )
        .await
        {
            Ok(Ok(true)) => log_change!("Cleanup: removed {device}"),
            Ok(Ok(false)) => {}
            Ok(Err(e)) => warn!("Cleanup: {e}"),
            Err(_) => warn!(
                "Cleanup: {device} not removed within {} s",
                HOLD_CLEANUP_TIMEOUT.as_secs()
            ),
        }
    }
    // That of the timer of the bundling, the same.
    if result.is_ok() {
        let device = wanderlan_core::sys::bundle::SEND_DEVICE;
        match tokio::time::timeout(
            HOLD_CLEANUP_TIMEOUT,
            wanderlan_core::sys::bundle::remove(&sys.net),
        )
        .await
        {
            Ok(Ok(true)) => log_change!("Cleanup: removed {device}"),
            Ok(Ok(false)) => {}
            Ok(Err(e)) => warn!("Cleanup: {e}"),
            Err(_) => warn!(
                "Cleanup: {device} not removed within {} s",
                HOLD_CLEANUP_TIMEOUT.as_secs()
            ),
        }
    }
    // What the lane relay added where its record says so:
    // MPTCP endpoints and limits, rules and routes of its own protocol.
    if tokio::time::timeout(
        HOLD_CLEANUP_TIMEOUT,
        crate::relay::cleanup(&sys.net, &args.state_dir),
    )
    .await
    .is_err()
    {
        warn!("Cleanup: the lane relay's rest not removed in time");
    }
    // The guard of the tunnels, once they are gone.
    if result.is_ok() && crate::guard::cleanup() {
        log_change!("Cleanup: removed the pins of the guard");
    }
    // The pins of TCX links left (those of interfaces that are gone went
    // with the teardown), the names of their programs and the directory of
    // the pins (/sys/fs/bpf/wanderlan, made by the unit before the start).
    if let Err(e) = wanderlan_core::sys::tcx::clear(&wanderlan_core::sys::tcx::dir(), true) {
        warn!("Cleanup: {e}");
    }
    // RPS and the TCP congestion control as they were before (the daemon
    // puts them back itself when it can).
    crate::tuning::restore_recorded();
    crate::congestion::restore_recorded();
    crate::reasm::restore_recorded();
    crate::reserved::restore_recorded();
    drop(hurry);
    // The socket also after a failure.
    let _ = std::fs::remove_file(&args.socket);
    result.and(boxes)
}

/// True if an interface of wanderlan or of its lane relay is there.
async fn something_left(net: &impl wanderlan_core::sys::NetOps) -> bool {
    let links = net.links().await.unwrap_or_default();
    links.iter().any(|l| {
        let alias = l.alias.as_deref();
        desired::is_owner_alias(alias) || alias == Some(wanderlan_core::relay::VETH_ALIAS)
    })
}

/// A warning if br_netfilter sends bridged frames through iptables (Docker
/// loads it with `bridge-nf-call-iptables = 1`): the bridge option of
/// wanderlan can only add to that, not switch it off, so untagged frames of
/// the trunk then pass iptables and conntrack. (Not the fragments of large
/// packets, which would not leave them again, and not the frames of the box
/// itself and of a router: they get their tag before,
/// [`wanderlan_core::sys::hook::HookSpec::tag_fragments`],
/// [`wanderlan_core::sys::hook::BreakoutHook::tag`].)
fn bridge_netfilter_warning() -> Option<String> {
    let calls = wanderlan_core::sys::bridge_netfilter();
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
/// themselves before they are aborted. (Shorter than a call of nft may
/// take: the breakout check deletes its table also then, see
/// [`crate::fwcheck`].)
const SERVICES_GRACE: Duration = Duration::from_secs(10);

impl Drop for Services {
    /// Each ends by itself once its channel from the controller is closed,
    /// and ends its own tasks then (aborted at once, it would leave them
    /// running: the socket of the probes; those at former ports end with
    /// it, see [`crate::former`]).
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

/// The runtime information before anything is known: the programs learn
/// the devices for the MAC table; the lanes stripe the flows where the
/// daemon's start said so (an experiment,
/// [`wanderlan_core::sys::lanes::STRIPE_ENV`]); the compression between
/// the WireGuard devices is off where it said so
/// ([`wanderlan_core::sys::compress::ENV`]), its table where that or its
/// own switch said so ([`wanderlan_core::sys::ctable::ENV`]); the bundling
/// the same ([`wanderlan_core::sys::bundle::ENV`]).
fn runtime() -> Runtime {
    Runtime {
        learn_devices: true,
        lane_stripe: wanderlan_core::sys::lanes::stripe(),
        compress_off: wanderlan_core::sys::compress::off(),
        table_off: wanderlan_core::sys::compress::off() || wanderlan_core::sys::ctable::off(),
        bundle_off: wanderlan_core::sys::bundle::off(),
        ..Runtime::default()
    }
}

/// Seconds since the Unix epoch.
fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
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
    let provisional: Vec<(SiteId, String, IpAddr)> = new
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

/// Gives the sites that had no identity in `old` and got one in the files
/// (`new`, edited by hand) their placeholders back: no edit gives a site a
/// key (see [`wanderlan_core::policy::check_edit`]); a user confirms the one of its box
/// (`wanderlan online <site> --identity <key>`). Not the entry of this box
/// (`me`), which claims its own. Returns their names with the keys written.
fn unconfirmed_keys(
    old: &Network,
    new: &mut Network,
    local: &mut config::Local,
    me: Option<SiteId>,
) -> Vec<(String, SiteId)> {
    let mut out = Vec::new();
    for (from, to) in wanderlan_core::rename::rekeys(old, new) {
        let placeholder = old.site(from).is_some_and(|s| !s.has_identity());
        if Some(to) == me || to.is_provisional() || !placeholder {
            continue;
        }
        new.rekey(to, from);
        local.rekey(to, from);
        out.push((old.label(from), to));
    }
    out
}

fn api_err(e: impl std::fmt::Display) -> ApiError {
    ApiError::new(e.to_string())
}

fn to_value<T: serde::Serialize>(v: &T) -> Result<serde_json::Value, ApiError> {
    serde_json::to_value(v).map_err(api_err)
}

impl Controller {
    /// Loads the configuration at startup. A file change that was pending
    /// when the daemon stopped is rolled back first, as are files that do
    /// not load while the confirmed copy does. A network of the sync that was
    /// being written then is written to the end.
    fn startup(&mut self) {
        match self.paths.migrate() {
            Ok(moved) => moved.into_iter().for_each(|m| self.events.info(m)),
            Err(e) => self.events.error(format!("{e:#}")),
        }
        // (The package does not ship them.)
        if let Err(e) = self.paths.ensure_files() {
            self.events.error(format!("{e:#}"));
        }
        let mut taken = None;
        if self.paths.marker_exists() {
            match self.paths.restore_confirmed() {
                Ok(back) if back.confirmed => self.events.warn(
                    "An unconfirmed change of the configuration files was pending when wanderland stopped; the confirmed files were restored",
                ),
                Ok(back) if back.rejected => self.events.warn(
                    "An unconfirmed first configuration was pending when wanderland stopped; its files are kept as *.rejected, and this site is unconfigured again",
                ),
                Ok(_) => {}
                Err(e) => self.events.error(format!("{e:#}")),
            }
            // A first configuration has no confirmed files: its files went
            // aside, the templates come back.
            if let Err(e) = self.paths.ensure_files() {
                self.events.error(format!("{e:#}"));
            }
        } else {
            taken = self.finish_taken();
            self.fall_back_to_confirmed();
        }
        match self.paths.load_identity() {
            Ok(identity) => self.identity = identity.map(Arc::new),
            Err(e) => self.events.error(format!("{e:#}")),
        }
        self.load_signing();
        // Files edited without the `id` lines keep the identities of what
        // was in effect last (its copy in the state directory).
        let saved = match &taken {
            Some(taken) => taken.network(),
            None => self.paths.confirmed_network(),
        };
        let mut cfg = self.load_files_with(saved.as_ref());
        let mut edit = false;
        if let Some(cfg) = &mut cfg {
            let before = cfg.clone();
            if let Some(saved) = &saved {
                keep_ids(saved, &mut cfg.network, &mut cfg.local);
                self.no_keys_by_hand(saved, cfg);
                edit = self.edited_by_hand(saved, &mut cfg.network);
            }
            // As written by the daemon: else the identities that were
            // found again (the file names sites by their names) are lost
            // with the next start.
            if !(*cfg == before && self.files_hold(cfg))
                && let Err(e) = self.paths.write_files(cfg)
            {
                warn!("{e:#}");
            }
        }
        if let Some(cfg) = &cfg {
            // The networks before it, from the history: a change made here
            // is put together with one made elsewhere after a start too.
            for network in self.revisions.networks(Known::KEEP) {
                let fp = config::fingerprint(&network);
                self.sync.known.remember(&fp, &network);
            }
            // So is the next change of a client, made from what it sent.
            if let Some(last) = &saved {
                self.load_views(last, &cfg.network);
            }
            // What the network in effect last was made from: the revisions
            // its networks came about at (A, B, A) outlast a start, and that
            // it holds a change others may not have. (Of an edit too, where
            // a crash came after that was kept.)
            let of = |network: &Network| {
                let fp = config::fingerprint(network);
                let kept = self.kept_ancestry(&fp);
                (fp, kept)
            };
            let edited = edit.then(|| of(&cfg.network));
            let edited = edited.filter(|(_, kept)| *kept != Kept::default());
            let cut_off = edited.is_some();
            if let Some((fp, kept)) = edited.or_else(|| saved.as_ref().map(of)) {
                self.sync.ancestry = kept.ancestry;
                self.sync.set_own(&fp, kept.own);
                self.sync.own_change_up = kept.unsent;
                // Nor its signatures: what the uplink announces may be from
                // before that change, also where it has the same content.
                if kept.unsent && !kept.taken_up {
                    self.signing.unsent = true;
                }
                self.sync.pushed = kept.taken_up.then_some(fp);
            }
            if !cut_off {
                self.files_lineage(saved.as_ref(), &cfg.network, edit);
            }
        }
        self.confirmed = cfg.clone();
        // (The same revision as kept last: nothing new.)
        if let Some(taken) = &taken {
            self.note_taken_revision(taken);
        }
        self.note_revision(Some(Origin::new(api::ChangeKind::Files)));
        // An edit by hand is a change of this site: signed as such. The
        // same file may be at other sites already: they get the signatures
        // with the next revision.
        let (previous, incoming) = match &taken {
            Some(taken) if !edit => (self.taken_from(taken), taken.incoming()),
            Some(taken) => (saved, taken.incoming()),
            None => (saved.filter(|_| edit), None),
        };
        self.switch_signed(cfg, |c| {
            c.settle_signing(previous.as_ref(), edit, false, incoming);
            c.keep_copy();
        });
        self.paths.clear_taken();
        self.claim_identity();
    }

    /// Keeps the confirmed configuration in the state directory, as the
    /// last of all that is written of it: where a crash comes before that,
    /// the files are newer than the copy, and the next start takes the
    /// change for one made here, not signed yet, that no other site has
    /// ([`Self::edited_by_hand`]; one of the sync was noted, see
    /// [`taken`]). Before the peers get it. Not where the files do not hold
    /// it (they could not be written).
    fn keep_copy(&self) {
        if let Some(cfg) = &self.confirmed
            && self.files_hold(cfg)
        {
            if let Err(e) = self.paths.copy_confirmed(cfg) {
                warn!("{e:#}");
            }
            self.keep_views(&cfg.network);
        }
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

    /// The keys files edited by hand give sites known by their names only
    /// are not taken ([`unconfirmed_keys`]), with a warning.
    fn no_keys_by_hand(&self, confirmed: &Network, cfg: &mut Config) {
        let me = self.own_id();
        for (site, key) in unconfirmed_keys(confirmed, &mut cfg.network, &mut cfg.local, me) {
            self.events.warn(format!(
                "The files give site \"{site}\" identity {key}: not taken, no edit gives a site a key; a user confirms the one of its box: `wanderlan online {site} --identity <key>`"
            ));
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
            self.sync.known.remember(&fp, old);
            fp
        });
        if edit {
            self.follow_lineage_from(before, now, None);
            self.sync.own_change_up = true;
        } else if before.as_deref() != Some(config::fingerprint(now).as_str()) {
            let fp = config::fingerprint(now);
            self.sync.ancestry = Ancestry::default();
            self.sync.set_own(&fp, Own::Nothing);
            self.sync.own_change_up = false;
            self.sync.known.remember(&fp, now);
        }
    }

    /// Keeps what the confirmed network was made from in the state
    /// directory, with its fingerprint, for the next start: without it the
    /// networks it names lose the revisions they came about at, and a
    /// network that came back to an earlier content (A, B, A) may be taken
    /// for the earlier one. With it that it holds a change others (or the
    /// uplink) may not have: else a newer network replaces it unseen.
    pub(super) fn keep_ancestry(&mut self) {
        let Some(cfg) = &self.confirmed else {
            return;
        };
        let fp = config::fingerprint(&cfg.network);
        let text = Kept {
            ancestry: self.sync.ancestry.clone(),
            own: self.sync.own(&fp),
            unsent: self.sync.own_change_up || !self.sync.relayed.is_empty(),
            taken_up: self.taken_up(&fp),
        }
        .render(&fp);
        if self.sync.ancestry_kept.as_deref() == Some(text.as_str()) {
            return;
        }
        match crate::files::write_atomic(&self.paths.ancestry(), &text) {
            Ok(()) => self.sync.ancestry_kept = Some(text),
            Err(e) => warn!("{e:#}"),
        }
    }

    /// The network with the fingerprint `fp` holds a change the uplink took
    /// from this site and may not have for good yet.
    fn taken_up(&self, fp: &str) -> bool {
        let refused = self.sync.push_refused.as_ref();
        let unsent = self.sync.own_change_up || !self.sync.relayed.is_empty();
        unsent
            && !self.pushing
            && self.sync.pushed.as_deref() == Some(fp)
            && refused.is_none_or(|(refused, _)| refused != fp)
    }

    /// What [`Self::keep_ancestry`] kept of the confirmed network with the
    /// fingerprint `fp` (nothing known where it kept another network's).
    fn kept_ancestry(&self, fp: &str) -> Kept {
        let text = crate::files::read_optional(&self.paths.ancestry()).unwrap_or_default();
        Kept::parse(&text, fp)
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

    /// Why the identity `id`, new in `network`, may not be taken there:
    /// another site has its inner address, or the tunnel of this site to
    /// it would get the VNI of another of its tunnels. Either would let it
    /// take the traffic of the other (see `desired::collisions`).
    fn collision(&self, network: &Network, id: SiteId) -> Option<String> {
        if let Some(twin) = topology::inner_twin(network, id) {
            return Some(format!(
                "identity {} gives the inner address {} of site \"{}\"; a `wanderlan reset` on its box gives it another identity",
                id.fingerprint(),
                topology::inner_address(&id),
                network.label(twin.id)
            ));
        }
        let me = self.own_id()?;
        topology::tunnel_between(network, me, id)?;
        let vni = self.identity.as_ref()?.pair(&id)?.vni();
        let other = topology::tunnels_for(network, me)
            .into_iter()
            .map(|t| t.peer.id)
            .find(|p| *p != id && self.runtime.vnis.get(p) == Some(&vni))?;
        Some(format!(
            "identity {} gives the tunnel of this site to it the VNI {vni} of the one to \"{}\"; a `wanderlan reset` on its box gives it another identity",
            id.fingerprint(),
            network.label(other)
        ))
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
        let (ancestry, own) = self.lineage_of(before, now, lineage);
        let fp = config::fingerprint(now);
        self.sync.ancestry = ancestry;
        self.sync.set_own(&fp, own);
        self.sync.known.remember(&fp, now);
    }

    /// What `now` is made from, and whether it holds a change made here
    /// (see [`Self::follow_lineage_from`]): one made just now no other site
    /// has.
    fn lineage_of(
        &self,
        before: Option<String>,
        now: &Network,
        lineage: Option<Lineage>,
    ) -> (Ancestry, Own) {
        let now_fp = config::fingerprint(now);
        match lineage {
            // Taken over as it came.
            Some(l) if l.source == now_fp && !l.own => (l.ancestry, Own::Nothing),
            // Put together here.
            Some(l) if l.source == now_fp => (l.ancestry, Own::Unshared),
            // Changed here on the way in (an identity claimed).
            Some(l) => (l.ancestry.child(&l.source, now.revision), Own::Unshared),
            // (The same content, at most another revision: the same
            // network, which keeps the revision it came about at, and
            // whether others have it.)
            None if before.as_deref() == Some(now_fp.as_str()) => {
                (self.sync.ancestry.clone(), self.sync.own(&now_fp))
            }
            None => {
                let ancestry = match before {
                    Some(before) => self.sync.ancestry.child(&before, now.revision),
                    None => Ancestry::new(now.revision),
                };
                (ancestry, Own::Unshared)
            }
        }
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
        let before = cfg.network.clone();
        if !wanderlan_core::sync::claim_own_id(&mut cfg.network, &mut cfg.local, id) {
            return;
        }
        let files = self.paths.read();
        if let Err(e) = self.paths.write_files(&cfg) {
            self.events
                .error(format!("cannot write the configuration files: {e:#}"));
            if let Err(again) = self.files_as_before(files) {
                debug!("{again:#}");
            }
            return;
        }
        self.events.info(format!(
            "This site claims its identity {} in the network (revision {})",
            id.fingerprint(),
            cfg.network.revision
        ));
        self.follow_lineage(&cfg.network, None);
        self.confirmed = Some(cfg.clone());
        self.note_revision(Some(Origin::new(api::ChangeKind::Local)));
        // (A peer that knows this site only by its name fetches the claim
        // at once, with the answer to its hello.)
        self.switch_signed(Some(cfg), |c| {
            c.settle_signing(Some(&before), true, true, None);
            c.keep_copy();
        });
    }

    /// Takes the MSS a previous run left on the tunnels (`actual`) as
    /// preliminary measurements, so that a restart does not change it back
    /// and forth: the IPv4 MSS in the name of the outgoing program of a
    /// tunnel (`mss=1406/1386`), that of the smallest path with that MSS
    /// through such a tunnel ([`wanderlan_core::mtu::Encap::pmtu_for_mss`]).
    /// Only where the tunnels are still there (a crash without the cleanup of
    /// the service): one that is built anew asks the path first.
    fn seed_measurements(&mut self, actual: &reconcile::Actual) {
        let Some(cfg) = &self.config else { return };
        if cfg.mss().is_some() {
            return;
        }
        let mut clamped: BTreeMap<&str, u16> = BTreeMap::new();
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
                let encap = wanderlan_core::mtu::Encap {
                    family: wanderlan_core::mtu::Family::of(cfg.home_of(peer)),
                    wireguard: cfg.network.tunnel_encrypted(cfg.self_id(), peer.id),
                };
                self.runtime.pmtu.insert(peer.id, encap.pmtu_for_mss(mss));
                self.path_mtus.entry(peer.id).or_default().adopt();
            }
        }
    }

    /// Takes the tunnels left by a previous run (`actual`) with the VNI they
    /// should have as confirmed, so that a restart does not take them down
    /// until the peers answer again (the kernel checks the VNI on every
    /// packet).
    fn seed_identities(&mut self, actual: &reconcile::Actual) {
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
                    self.runtime.direct.insert(peer, remote.ip());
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
        // (Not one set to run through NAT since.)
        self.follow_tunnel_modes();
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
                    Loaded::Configured(mut cfg) => {
                        box_interfaces::draw_macs(&mut cfg);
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
                self.no_keys_by_hand(old, &mut cfg);
                edit = self.edited_by_hand(old, &mut cfg.network);
            }
            // Written back as the daemon writes them (with the identities
            // found again), else kept as they are.
            if !self.files_hold(&cfg)
                && let Err(e) = self.paths.write_files(&cfg)
            {
                warn!("{e:#}");
            }
            self.files_lineage(known.as_ref(), &cfg.network, edit);
            self.confirmed = Some(cfg.clone());
            self.note_revision(Some(Origin::new(api::ChangeKind::Files)));
            self.switch_signed(Some(cfg), |c| {
                c.settle_signing(known.as_ref().filter(|_| edit), edit, false, None);
                c.keep_copy();
            });
            self.claim_identity();
            self.last_error = None;
            self.reconcile().await;
        }
    }

    /// [`Self::set_config`] with the confirmed network that just changed,
    /// and `settle` its signatures (`settle_signing`) before the peers
    /// learn of it: one that fetches at once (with the answer to its hello,
    /// within a millisecond) would get the change without its records and
    /// take it for one without a signature (in stage 2 refuse it, and not
    /// fetch the same network again for a while).
    fn switch_signed(&mut self, cfg: Option<Config>, settle: impl FnOnce(&mut Self)) {
        let held = std::mem::replace(&mut self.publish_held, true);
        self.set_config(cfg);
        settle(self);
        self.publish_held = held;
        if !held && std::mem::take(&mut self.publish_due) {
            self.publish();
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
        self.sync.grace_added.clear();
        let old_uplink = self
            .config
            .as_ref()
            .map(|c| c.self_site().and_then(|s| s.uplink));
        if let (Some(old), Some(new)) = (&self.config, &cfg)
            && let (Some(before), Some(now)) = (old.self_site(), new.self_site())
            && before.name != now.name
        {
            self.sync.renamed_from = Some(before.name.clone());
        }
        let choices = |cfg: &Config| (cfg.local.box_lanes, cfg.local.lanes.clone());
        let old_lanes = self.config.as_ref().map(choices);
        self.config = cfg;
        self.config_id += 1;
        // A lanes setting changed: the lanes are tried anew (a failed lane,
        // the pause of a tunnel whose setting changed).
        let new_lanes = self.config.as_ref().map(choices);
        if new_lanes != old_lanes {
            self.lane_failure = None;
            let (old, new) = (old_lanes.unwrap_or_default(), new_lanes.unwrap_or_default());
            self.lane_paused.retain(|peer, _| {
                old.1.get(peer).copied().unwrap_or(old.0)
                    == new.1.get(peer).copied().unwrap_or(new.0)
            });
        }
        // No tunnels without a configuration (a reset): the pacer forgets
        // them at once.
        if self.config.is_none() {
            self.pacer_fed.clear();
            self.pacer.feed(&self.network, Vec::new());
            self.limits.forget(&self.network);
        }
        let new_peers = self.direct_peers();
        let now = Instant::now();
        for (id, addr) in old_peers {
            // A renamed peer keeps its identity. (Several clients behind one
            // NAT share an address: a removed one gets its grace all the
            // same.)
            if !new_peers.contains_key(&id) {
                // The keys are still those of the old peers here.
                if let Some(k) = self.peer_keys.get(&id) {
                    self.sync.grace_keys.insert(id, k.clone());
                }
                self.sync.grace_added.push(id);
                self.sync.grace.insert(id, (addr, now + GRACE));
            }
        }
        for name in new_peers.keys() {
            self.sync.grace.remove(name);
        }
        self.sync.grace.retain(|_, (_, until)| *until > now);
        let grace = &self.sync.grace;
        self.sync
            .grace_keys
            .retain(|name, _| grace.contains_key(name));
        self.runtime
            .pmtu
            .retain(|peer, _| new_peers.contains_key(peer));
        self.runtime
            .provisional_pmtu
            .retain(|peer| new_peers.contains_key(peer));
        self.runtime
            .mtu_held
            .retain(|peer| new_peers.contains_key(peer));
        self.runtime
            .in_order
            .retain(|peer, _| new_peers.contains_key(peer));
        self.runtime
            .df_pmtu
            .retain(|peer, _| new_peers.contains_key(peer));
        self.runtime
            .df_address
            .retain(|peer, _| new_peers.contains_key(peer));
        self.path_mtus
            .retain(|peer, _| new_peers.contains_key(peer));
        self.control_endpoints
            .retain(|peer, _| new_peers.contains_key(peer));
        self.runtime
            .direct
            .retain(|peer, _| new_peers.contains_key(peer));
        self.deferred_direct
            .retain(|peer, _| new_peers.contains_key(peer));
        self.runtime
            .peer_ports
            .retain(|peer, _| new_peers.contains_key(peer));
        self.retest_moved(&old_tunnel_ports);
        // Another uplink is tested anew (a renamed one is the same; the one
        // after a start or a reset is the first).
        let uplink = self
            .config
            .as_ref()
            .and_then(|c| c.self_site().and_then(|s| s.uplink));
        if old_uplink.is_some_and(|old| old != uplink) {
            self.runtime.uplink_direct = false;
            // What was passed on to the old one is no longer in question.
            self.sync.relayed.clear();
            self.sync.own_change_up = false;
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
        self.follow_tunnel_modes();
        self.publish();
    }

    /// A tunnel set to run through NAT here (`[tunnels."<id>"] mode` in
    /// local.toml) does so at once: what ran direct, or would after a
    /// measurement, no longer does (and is no longer kept for the next
    /// start, see [`crate::direct`]). Its peer follows by the probes.
    fn follow_tunnel_modes(&mut self) {
        let Some(cfg) = &self.config else { return };
        let uplink = cfg.self_site().and_then(|s| s.uplink);
        let pinned: Vec<SiteId> = cfg
            .local
            .tunnel_modes
            .keys()
            .copied()
            .filter(|peer| cfg.local.pinned_nat(*peer))
            .collect();
        let mut now_nat = Vec::new();
        for peer in pinned {
            self.deferred_direct.remove(&peer);
            let was = if Some(peer) == uplink {
                std::mem::take(&mut self.runtime.uplink_direct)
            } else {
                self.runtime.direct.remove(&peer).is_some()
            };
            if was {
                now_nat.push(peer);
            }
        }
        for peer in now_nat {
            let label = self.peer_label(peer);
            self.events.emit(
                Level::Info,
                Some(&label),
                format!("The tunnel to \"{label}\" runs through NAT now (set here)"),
            );
        }
    }

    /// The keys towards the direct peers whose identity is known, if the
    /// own entry carries this box's identity; the GRE keys of their tunnels.
    /// A peer with another identity than before starts unconfirmed.
    fn update_keys(&mut self) {
        let mut keys = BTreeMap::new();
        let mut wg_private = None;
        if let (Some(identity), Some(cfg)) = (self.identity.clone(), self.config.as_ref()) {
            let ring = match &mut self.keyring {
                Some(ring) if ring.me().id() == identity.id() => ring,
                slot => slot.insert(Keyring::new(identity.clone())),
            };
            let own = cfg.self_id() == identity.id();
            // The WireGuard device of this network: with the key of the
            // identity of this site.
            if own {
                wg_private = Some(identity.wireguard_secret());
            }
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
        self.runtime.wg_psks = keys
            .iter()
            .map(|(id, k)| (*id, WgSecret::from_bytes(*k.keys.wireguard_psk())))
            .collect();
        self.runtime.wg_private = wg_private;
        self.peer_keys = keys;
        // Peers that left give their WireGuard keys free (this box's own
        // may have changed too).
        self.settle_wg_keys();
    }

    /// The WireGuard keys of the peers, one peer per key, from those they
    /// announced: a key this box has goes to none, one that another peer
    /// holds stays with it until it announces another one or leaves the
    /// network; then the next peer that announced it gets it. The tunnel of
    /// a peer without its key is not built, and the status says why. The
    /// peers that left are forgotten. True if the keys changed.
    fn settle_wg_keys(&mut self) -> bool {
        if let Some(cfg) = &self.config {
            let network = &cfg.network;
            self.wg_announced.retain(|p, _| network.site(*p).is_some());
        }
        let own = self.runtime.wg_private.as_ref().map(WgSecret::public_key);
        let before = std::mem::take(&mut self.runtime.wg_keys);
        // Those that hold their key keep it, the others come after them.
        let mut order: Vec<(SiteId, wanderlan_core::sys::WgKey)> =
            self.wg_announced.iter().map(|(p, k)| (*p, *k)).collect();
        order.sort_by_key(|(p, k)| before.get(p) != Some(k));
        let mut holder: BTreeMap<wanderlan_core::sys::WgKey, SiteId> = BTreeMap::new();
        let mut refused = BTreeMap::new();
        for (peer, key) in order {
            let of = if own == Some(key) {
                Some("this box".to_string())
            } else {
                holder
                    .get(&key)
                    .map(|h| format!("site \"{}\"", self.peer_label(*h)))
            };
            match of {
                Some(of) => {
                    refused.insert(
                        peer,
                        format!(
                            "it announces the WireGuard key of {of}: not taken, no tunnel with that key is built"
                        ),
                    );
                }
                None => {
                    holder.insert(key, peer);
                    self.runtime.wg_keys.insert(peer, key);
                }
            }
        }
        for (peer, why) in &refused {
            if self.wg_key_refused.get(peer) != Some(why) {
                let label = self.peer_label(*peer);
                self.error_once(format!("Site \"{label}\": {why}"));
            }
        }
        self.wg_key_refused = refused;
        self.runtime.wg_keys != before
    }

    /// `peer` started again, with new WireGuard devices (its answer to a
    /// probe that left at `asked` says so): its peer in the device of this
    /// site is set anew, and in those of its lanes, so that the old session
    /// goes and a handshake follows at once (else the session of this site
    /// would wait for its next rekey). Only where this site knows where the
    /// peer is: else the peer starts the handshake itself. Whether they shake
    /// hands [`Self::look_for_handshakes`] sees.
    async fn reset_wireguard_peer(&mut self, peer: SiteId, asked: std::time::Instant) {
        let Some(desired) = self.derived().desired else {
            return;
        };
        let lanes = lanes_of(&desired, peer);
        self.shakes.retain(|(of, _), _| *of != peer);
        for (lane, _, _) in &lanes {
            self.shakes
                .insert((peer, *lane), Shake::since(asked.into()));
        }
        self.set_lanes_anew(peer, &lanes).await;
        if !self.shakes.is_empty() {
            self.shakes_next = Some(Instant::now() + shake_look(self.shakes.len()));
        }
    }

    /// Sets `peer` anew in the devices of `lanes` that know where it is.
    async fn set_lanes_anew(&mut self, peer: SiteId, lanes: &[LaneOf<'_>]) {
        let links = match self.sys.links().await {
            Ok(links) => links,
            Err(e) => {
                debug!("{e}");
                return;
            }
        };
        let mut done = Vec::new();
        for (lane, name, set) in lanes {
            let Some(link) = links
                .iter()
                .find(|l| l.name == *name && desired::is_owner_alias(l.alias.as_deref()))
                .filter(|_| set.endpoint.is_some())
            else {
                continue;
            };
            // (Before: a handshake right after counts.)
            let at = Instant::now();
            let one = std::slice::from_ref(*set);
            if let Err(e) = self
                .sys
                .set_wg_peers(link.index, name, one, &[set.public_key])
                .await
            {
                warn!("{e}");
                self.shakes.remove(&(peer, *lane));
                continue;
            }
            // (Set the first time counts: for how long there is no handshake,
            // and until when a lane waits for its first one.)
            let first = self.shakes.get(&(peer, *lane)).is_none_or(|s| s.tries == 1);
            if first && *lane == 0 {
                self.wg_set.insert(peer, at);
            } else if first {
                self.lane_set.insert((peer, *lane), at);
            }
            if let Some(s) = self.shakes.get_mut(&(peer, *lane)) {
                let fresh = Shake::since(at);
                (s.after, s.set) = (fresh.after, fresh.set);
            }
            done.push((lane + 1).to_string());
        }
        if !done.is_empty() {
            debug!(
                "The WireGuard peer \"{}\" is set anew (lanes {})",
                self.peer_label(peer),
                done.join(", ")
            );
        }
    }

    /// The lanes that wait for a handshake, every [`SHAKE_LOOK`]: one that
    /// did not shake hands within [`shake_wait`] is set anew, for
    /// [`SHAKE_FOR`]. A peer that started again learns this site's key from
    /// the same probe whose answer told of its restart, so the first
    /// handshake comes before the peer put this site into its device, and
    /// its lanes come later still; WireGuard itself would try again only 5 s
    /// later. What waits for the lanes goes on as soon as they shook hands.
    async fn look_for_handshakes(&mut self) {
        self.shakes_next = None;
        self.shakes.retain(|_, s| s.since.elapsed() < SHAKE_FOR);
        if self.shakes.is_empty() {
            return;
        }
        let Some(desired) = self.derived().desired else {
            self.shakes.clear();
            return;
        };
        let next = Instant::now() + shake_look(self.shakes.len());
        let links = match self.links_watched(KERNEL_TTL).await {
            Ok((links, _)) => links,
            Err(e) => {
                debug!("{e}");
                self.shakes_next = Some(next);
                return;
            }
        };
        // Each device read once.
        let mut devices = BTreeMap::new();
        let mut shook = false;
        let peers: BTreeSet<SiteId> = self.shakes.keys().map(|(peer, _)| *peer).collect();
        for peer in peers {
            let mut lanes = lanes_of(&desired, peer);
            self.shakes
                .retain(|(of, n), _| *of != peer || lanes.iter().any(|(lane, _, _)| lane == n));
            let rtt = self
                .probes
                .read()
                .ok()
                .and_then(|t| Some(t.get(&peer)?.rtt_stats()?.avg_ms));
            let mut late = BTreeSet::new();
            for (lane, name, set) in &lanes {
                let Some(s) = self.shakes.get(&(peer, *lane)).copied() else {
                    continue;
                };
                if !devices.contains_key(name) {
                    let link = links
                        .iter()
                        .find(|l| l.name == *name && desired::is_owner_alias(l.alias.as_deref()));
                    let device = match link {
                        Some(link) => match self.sys.wireguard(link.index).await {
                            Ok(device) => device,
                            Err(e) => {
                                debug!("{e}");
                                continue;
                            }
                        },
                        None => None,
                    };
                    devices.insert(*name, device);
                }
                let handshake = devices
                    .get(name)
                    .and_then(Option::as_ref)
                    .and_then(|d| d.peer(&set.public_key))
                    .map(|p| p.handshake);
                match shake_next(handshake, s.after, s.since.elapsed()) {
                    ShakeNext::Waits => {
                        if set.endpoint.is_some() && s.set.elapsed() >= shake_wait(rtt, s.tries) {
                            late.insert(*lane);
                        }
                    }
                    next => {
                        shook |= next == ShakeNext::Shook && !self.tunnel_comes_first(peer);
                        self.shakes.remove(&(peer, *lane));
                    }
                }
            }
            if !late.is_empty() {
                lanes.retain(|(lane, _, _)| late.contains(lane));
                for lane in late {
                    if let Some(s) = self.shakes.get_mut(&(peer, lane)) {
                        s.tries = s.tries.saturating_add(1);
                    }
                }
                self.set_lanes_anew(peer, &lanes).await;
            }
        }
        if shook {
            self.look_at_lanes().await;
        }
        if !self.shakes.is_empty() {
            self.shakes_next = Some(next);
        }
    }

    /// The tunnel to `peer` is still to come up: its identity is not proved
    /// yet.
    fn tunnel_comes_first(&self, peer: SiteId) -> bool {
        self.peer_keys.contains_key(&peer)
            && self.runtime.identity.get(&peer) != Some(&PeerIdentity::Confirmed)
    }

    /// [`Self::look_at_lanes`], for something of the lanes to `peer`. Where
    /// its tunnel is still to come up, that goes first: the lanes and the
    /// relay take a moment to be made, and the tunnel would wait for them
    /// ([`Self::peer_identity`] looks at them right after it).
    async fn look_at_lanes_of(&mut self, peer: SiteId) {
        if self.tunnel_comes_first(peer) {
            return;
        }
        self.look_at_lanes().await;
    }

    /// Looks at the WireGuard lanes now, not only when that is due: something
    /// of them changed, and what waits for them goes on (their ports on the
    /// wire, new flows on them, the lane relay).
    async fn look_at_lanes(&mut self) {
        self.wg_watch_next = status::WatchAt::Regular(Instant::now());
        self.watch_wireguard(false).await;
    }

    /// A join of this box whose inviting site did not answer within
    /// [`JOIN_QUIET`] of `since`: says once what that tells (where the join
    /// went, which ports must lead there as well). It may still answer: the
    /// join waits on.
    fn join_silent(&mut self, since: std::time::Instant) {
        let Some(cfg) = &self.config else { return };
        let Some(wait) = self
            .pending
            .as_ref()
            .and_then(|p| p.join.as_ref())
            .filter(|j| j.note.is_none())
        else {
            return;
        };
        let Some(inviter) = cfg.network.site(wait.inviter) else {
            return;
        };
        if since.elapsed() < JOIN_QUIET {
            return;
        }
        let me = cfg.self_id();
        let encrypted = cfg.network.tunnel_encrypted(me, inviter.id);
        let tunnel = self.runtime.tunnel_port_of(&cfg.network, inviter.id);
        let udp = if encrypted {
            config::wireguard_port_for(tunnel)
        } else {
            tunnel
        };
        let note = wanderlan_core::join::silent_note(
            &cfg.network.label(inviter.id),
            cfg.reach(inviter),
            wait.target,
            self.runtime.control_port_of(&cfg.network, inviter.id),
            udp,
            encrypted,
        );
        self.events.warn(note.clone());
        if let Some(wait) = self.pending.as_mut().and_then(|p| p.join.as_mut()) {
            wait.note = Some(note);
        }
    }

    /// Why a change that was not confirmed in time is rolled back: for a
    /// join of this box, which site did not answer where.
    fn timeout_reason(&self) -> String {
        let join = self.pending.as_ref().and_then(|p| p.join.as_ref());
        join.zip(self.config.as_ref())
            .and_then(|(j, cfg)| {
                let site = cfg.network.site(j.inviter)?;
                Some(format!(
                    "\"{}\" did not answer at {} (UDP {}) in time",
                    cfg.network.label(site.id),
                    cfg.reach(site),
                    self.runtime.control_port_of(&cfg.network, site.id)
                ))
            })
            .unwrap_or_else(|| "the change was not confirmed in time".into())
    }

    /// Direct peers of the configuration in effect, with the address this
    /// box reaches each at ([`Config::reach`]: its address in the network,
    /// or the one `local.toml` names for it).
    fn direct_peers(&self) -> BTreeMap<SiteId, IpAddr> {
        self.config.as_ref().map_or_else(BTreeMap::new, |cfg| {
            topology::tunnels_for(&cfg.network, cfg.self_id())
                .into_iter()
                .map(|t| (t.peer.id, cfg.reach(t.peer)))
                .collect()
        })
    }

    /// This site's IPv6 address, if it has one: the connections of this
    /// daemon to its peers leave from there (see [`crate::net::connect`]),
    /// or from the one a client takes instead of it (see
    /// [`Self::follow_own_address`]). Over IPv4 they leave as the kernel
    /// routes them (`None`).
    fn own_address(&self) -> Option<IpAddr> {
        self.runtime.source6.map(IpAddr::V6).or_else(|| {
            self.config
                .as_ref()
                .and_then(|cfg| cfg.self_site())
                .and_then(|s| s.address_of(true))
        })
    }

    /// Whether the box has the address of this site (IPv6): a client whose
    /// address is gone (a new prefix) sends from the one it has towards its
    /// server instead ([`desired::fallback_source`]), its probes too. The
    /// log says it once, the status as long as it lasts. A server keeps its
    /// address: the others send there.
    fn follow_own_address(&mut self, cfg: &Config) {
        let (source, problem) = match cfg.self_site() {
            Some(site) if site.address.is_ipv6() && !crate::net::has_address(site.address) => {
                let toward =
                    site.uplink
                        .and_then(|up| cfg.network.site(up))
                        .and_then(|up| match cfg.reach(up) {
                            IpAddr::V6(a) => crate::net::public_source_toward(a),
                            IpAddr::V4(_) => None,
                        });
                let source = desired::fallback_source(site, false, toward);
                let own = site.address;
                let problem = match (source, site.uplink) {
                    (Some(from), _) => format!(
                        "The address of this site, {own}, is not on this box (a new prefix?): it sends from {from} instead, where its server finds it as it finds a client behind NAT; its address in the network is its server's to change"
                    ),
                    (None, Some(_)) => format!(
                        "The address of this site, {own}, is not on this box, and the box has no other address towards its server"
                    ),
                    (None, None) => format!(
                        "The address of this site, {own}, is not on this box: the other sites cannot reach it"
                    ),
                };
                (source, Some(problem))
            }
            Some(site) => (None, second::missing(site, crate::net::has_address)),
            None => (None, None),
        };
        if problem != self.address_problem {
            match &problem {
                Some(p) => self.events.warn(p.clone()),
                None => self
                    .events
                    .info("The address of this site is on this box again"),
            }
            self.address_problem = problem;
        }
        if source != self.runtime.source6 {
            self.runtime.source6 = source;
            self.publish();
        }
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

    /// True if this site has tunnels inside WireGuard.
    fn has_encrypted(&self) -> bool {
        self.config.as_ref().is_some_and(|cfg| {
            topology::tunnels_for(&cfg.network, cfg.self_id())
                .iter()
                .any(|t| cfg.network.tunnel_encrypted(cfg.self_id(), t.peer.id))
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
            Input::Stopping { done } => {
                self.save_upnp();
                let _ = done.send(());
            }
            Input::Api {
                request: Request::Join(params),
                reply,
                ..
            } => self.start_join(params, reply),
            Input::Api {
                request: Request::InvitesPublic,
                reply,
                ..
            } => self.start_public(reply),
            Input::PublicAddresses { from, seen } => self.public_found(from, seen),
            Input::Api {
                request: Request::Speedtest(params),
                reply,
                ..
            } => self.start_speedtest(&params, reply),
            Input::Api {
                request: Request::Perf(params),
                reply,
                ..
            } => self.start_perf(&params, reply),
            Input::Api {
                request: Request::Tune(params),
                reply,
                ..
            } => self.start_tune(&params, reply),
            Input::Api {
                request: Request::Apply(params),
                reply,
                user,
            } => self.start_apply(params, reply, user).await,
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
            Input::Calibrated { peer, result } => {
                // What the peer received from here (with what it keeps;
                // the tunnel's stage, where measured, came last).
                let up = result.as_ref().ok().and_then(|c| c.measured_up);
                self.calibrated(peer, result);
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
            Input::Api {
                request,
                reply,
                user,
            } => {
                self.api_user = user;
                let result = self.api(request).await;
                self.api_user = None;
                let _ = reply.send(result);
            }
            Input::JoinRequest {
                from,
                at,
                request,
                reply,
            } => {
                // The joining site has given up waiting (it was told so):
                // admitting it now would only be rolled back later.
                if reply.is_closed() {
                    return;
                }
                let answer = self.admit(from, at, request).await;
                let _ = reply.send(answer);
            }
            Input::JoinCode {
                from,
                selector,
                reply,
            } => {
                let _ = reply.send(self.join_code(from, selector));
            }
            Input::JoinFailed { from } => self.join_failed(from),
            Input::Channel { id, from } => self.channel_seen(id, from),
            Input::JoinAnswer {
                params,
                result,
                reply,
            } => {
                let result = self.finish_join(params, result).await;
                let _ = reply.send(result);
            }
            Input::Probe(ProbeEvent::Pmtu {
                peer,
                target,
                started,
                pmtu,
            }) => {
                let known = self.probe_config.borrow().peers.contains_key(&peer);
                // (Before its identity is confirmed there is no tunnel to
                // the peer. The one built then takes the size.)
                let confirmed = self.runtime.identity.get(&peer) == Some(&PeerIdentity::Confirmed);
                if known
                    && self
                        .path_mtus
                        .entry(peer)
                        .or_default()
                        .measured(target, started, pmtu)
                    && confirmed
                {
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
                // (A tunnel with lanes splits them all the same.)
                let one_lane = self.runtime.lanes_agreed(peer) < 2;
                if changed && lost == Some(true) && outside && one_lane {
                    self.events.warn(format!(
                        "Packets larger than the path to \"{}\" are lost: fragments = \"outside\" (with \"auto\" this box splits the IPv4 packets itself)",
                        self.peer_label(peer)
                    ));
                }
                if changed {
                    self.reconcile().await;
                }
            }
            Input::Probe(ProbeEvent::Order { peer, kept }) => {
                let before = self.runtime.in_order.get(&peer).copied();
                let size = kept.size();
                match size {
                    Some(size) => self.runtime.in_order.insert(peer, size),
                    None => self.runtime.in_order.remove(&peer),
                };
                let auto = self
                    .config
                    .as_ref()
                    .is_some_and(|c| c.local.split_size(peer) == config::SplitSize::Auto);
                if size != before {
                    let path = self.paths.packet_order();
                    if let Err(e) = probe::save_sizes(&path, &self.runtime.in_order) {
                        self.error_once(format!(
                            "Cannot keep the sizes that arrive in order for the next start in {}: {e:#}",
                            path.display()
                        ));
                    }
                }
                if auto && size != before {
                    self.reconcile().await;
                }
            }
            Input::Probe(ProbeEvent::Identity { peer, state }) => {
                self.peer_identity(peer, state).await;
            }
            Input::Probe(ProbeEvent::Direct { peer, at }) => self.tunnel_direct(peer, at).await,
            Input::Probe(ProbeEvent::Ports { peer, ports }) => self.peer_ports(peer, ports).await,
            Input::Probe(ProbeEvent::Version { peer, version }) => {
                self.peer_version(peer, version);
            }
            Input::Probe(ProbeEvent::Older { peer, version }) => self.peer_older(peer, version),
            Input::Probe(ProbeEvent::Lanes { peer, offer }) => {
                self.peer_lanes(peer, offer).await;
            }
            Input::Probe(ProbeEvent::Takes { peer, takes }) => {
                if self.peer_takes(peer, takes) {
                    self.reconcile().await;
                }
            }
            Input::Probe(ProbeEvent::LaneNotes { peer, reads }) => {
                self.lane_reader(peer, reads).await;
            }
            Input::Probe(ProbeEvent::Reachable { peer }) => self.tell_lanes_again(peer),
            Input::Probe(ProbeEvent::Table { peer, plain }) => {
                // (Not one of the table: what the peer says of the bundles,
                // or of its lanes.)
                if let Some(note) = wanderlan_core::sys::bundle::LossNote::decode(&plain) {
                    crate::bundle::heard(topology::inner_address(&peer), note);
                } else if let Some(note) = wanderlan_core::lanes::LaneNote::from_bytes(&plain) {
                    self.peer_lane_note(peer, note).await;
                } else if self
                    .table_cmds
                    .try_send(crate::table::Cmd::Message { peer, plain })
                    .is_err()
                {
                    debug!("the queue of the table of the compression is full");
                }
            }
            Input::Probe(ProbeEvent::WireguardKey { peer, key }) => {
                if self.wg_announced.insert(peer, key) != Some(key) {
                    debug!(
                        "\"{}\" told the key of its WireGuard device",
                        self.peer_label(peer)
                    );
                }
                if self.settle_wg_keys() {
                    self.reconcile().await;
                    // (Its lanes, agreed before the key came, get their
                    // ports with a look at them.)
                    self.look_at_lanes_of(peer).await;
                }
            }
            Input::Probe(ProbeEvent::Restarted { peer, asked }) => {
                // What goes out on its lanes above the first is lost until
                // it has them again.
                if self.lane_health.restarted(peer, asked) {
                    self.runtime.lanes_live = self.lane_health.live();
                    self.reconcile().await;
                }
                // The uplink started again: it learns at once where this
                // site's tunnel packets come from (not with the next
                // keepalive).
                let uplink = self.config.as_ref().and_then(|c| c.self_site()?.uplink);
                if uplink == Some(peer) {
                    debug!("\"{}\" started again: keepalive now", self.peer_label(peer));
                    self.keepalive.send_modify(|k| k.kick += 1);
                }
                // Its table is gone: every entry towards it defines again.
                let _ = self
                    .table_cmds
                    .send(crate::table::Cmd::Restarted(peer))
                    .await;
                self.reset_wireguard_peer(peer, asked).await;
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
                // (Its next one may have replaced it in the table already.)
                self.peer_has(&fingerprint_hex(&announce.fingerprint));
                self.maybe_sync();
            }
            Input::Fetched { peer, mode, result } => self.fetched(peer, mode, result).await,
            Input::Offered { peer, key } => self.offered(peer, key).await,
            Input::SyncServed { text } => self.fetched_from_here(&text),
            Input::SyncPush { peer, text, reply } => {
                let answer = self.pushed_to_us(peer, text).await;
                let _ = reply.send(answer);
            }
            Input::Pushed { peer, result } => self.push_answered(peer, result),
            Input::BreakoutReport {
                peer,
                breakouts,
                reply,
            } => {
                let _ = reply.send(self.breakout_report(peer, breakouts));
            }
            Input::Reported {
                server,
                report,
                result,
            } => self.reported(server, report, result),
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
                let peer = self.config.as_ref().and_then(|c| {
                    topology::peer_of(&c.network, self.tag, &report.port)
                        .map(|s| c.network.label(s.id))
                });
                if !report.block {
                    // Most likely the same MAC address at two sites: a
                    // warning, and named in the status for a while.
                    let now = Instant::now();
                    self.suspects
                        .retain(|_, (at, _)| now.duration_since(*at) < fdb_guard::SUSPECT_SHOWN);
                    let to = peer
                        .as_deref()
                        .map_or_else(String::new, |p| format!(" (the tunnel to {p})"));
                    let why = if report.loop_found && report.storm.is_none() {
                        "several addresses move, but the broadcasts through the port could not be counted; it stays up"
                    } else if report.loop_found && report.threshold.is_none() {
                        "several addresses move, a loop? The port stays up: the loop guard only warns (loop_guard is off)"
                    } else if report.loop_found {
                        "several addresses move, but no storm of broadcasts comes with them (forged ones?); the port is blocked once one does"
                    } else {
                        "the same MAC address at two sites? (a loop moves more addresses; the port is blocked then)"
                    };
                    let hint = format!("{}{to}: {why}", report.hint);
                    self.suspects.insert((report.mac, report.vlan), (now, hint));
                    self.events
                        .emit(Level::Warn, peer.as_deref(), report.message);
                } else if self.runtime.blocked.insert(report.port.clone()) {
                    // When it comes up on its own, and how to bring it up at
                    // once when the loop is fixed.
                    let back = self
                        .config
                        .as_ref()
                        .map(|c| c.local.loop_guard_return)
                        .unwrap_or_default();
                    let (after, count) =
                        self.loop_retries
                            .block(&report.port, std::time::Instant::now(), back);
                    let again = after.map(|after| {
                        api::BlockedRetry {
                            port: report.port.clone(),
                            seconds: after.as_secs(),
                            count,
                        }
                        .again()
                    });
                    let net = if self.network == api::DEFAULT_NETWORK {
                        String::new()
                    } else {
                        format!("--net {} ", self.network)
                    };
                    let what = peer.as_deref().unwrap_or(report.port.as_str());
                    let up = again.map_or_else(
                        || "it stays down until".to_string(),
                        |again| format!("up {again}, at once with"),
                    );
                    let text = format!(
                        "{}; {up} `wanderlan {net}unblock {what}` once the loop is fixed (or confirm a change)",
                        report.message
                    );
                    self.events.emit(Level::Warn, peer.as_deref(), text);
                    self.reconcile().await;
                }
            }
        }
    }

    /// What `peer` takes through the tunnel to it, as its answer said; true
    /// where that changes what this box sends.
    fn peer_takes(&mut self, peer: SiteId, takes: crate::probe::Takes) -> bool {
        fn put(set: &mut BTreeSet<SiteId>, peer: SiteId, takes: bool) -> bool {
            if takes {
                set.insert(peer)
            } else {
                set.remove(&peer)
            }
        }
        let label = self.peer_label(peer);
        let mut any = false;
        if put(&mut self.runtime.decoders, peer, takes.compressed) {
            any = true;
            info!(
                "\"{label}\" {} compressed packets{}",
                if takes.compressed {
                    "decodes"
                } else {
                    "no longer decodes"
                },
                if self.runtime.compress_off && takes.compressed {
                    " (this box compresses nothing: off here)"
                } else {
                    ""
                }
            );
        }
        if put(&mut self.runtime.table_peers, peer, takes.table) {
            any = true;
            debug!(
                "\"{label}\" {} the table of the compression",
                if takes.table {
                    "decodes"
                } else {
                    "does not decode"
                }
            );
        }
        // (Off here: nothing is sent split between the boxes.)
        let split = takes.split && !crate::reasm::off();
        if put(&mut self.runtime.reassemblers, peer, split) {
            any = true;
            info!(
                "\"{label}\" {}",
                if takes.split {
                    "reassembles the tunnel packets split between the boxes: frames larger than the path go to it whole"
                } else {
                    "no longer reassembles the tunnel packets split between the boxes: frames larger than the path go to it in IP fragments"
                }
            );
        }
        // (Off here: this box sends none.)
        let bundles = takes.bundles && !self.runtime.bundle_off;
        if put(&mut self.runtime.unbundlers, peer, bundles) {
            any = true;
            info!(
                "\"{label}\" {}",
                if takes.bundles {
                    "takes bundles: the rest of a tunnel packet too large for the path goes to it in the packet of the next one, where one follows"
                } else {
                    "no longer takes bundles: the rest of a tunnel packet too large for the path goes to it in a packet of its own"
                }
            );
            // (The prober measures the order of the packets to those that
            // take them.)
            self.publish();
        }
        any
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
        // that the uplink learns where this site is. And now its lanes.
        if state == PeerIdentity::Confirmed {
            self.keepalive.send_modify(|k| k.kick += 1);
            self.look_at_lanes().await;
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
    async fn tunnel_direct(&mut self, id: SiteId, at: Option<IpAddr>) {
        // Set to run through NAT here: it never runs direct (the probes do
        // not test it; this is for one found just before the setting).
        if at.is_some()
            && self
                .config
                .as_ref()
                .is_some_and(|cfg| cfg.local.pinned_nat(id))
        {
            return;
        }
        // Another mode makes the tunnel anew: a speed test or calibration
        // through it would lose it midway. After it, then (the two modes
        // carry the frames of each other meanwhile: both receive at the
        // tunnel port).
        if self.measuring(id) {
            if self.deferred_direct.insert(id, at) != Some(at) {
                debug!(
                    "The tunnel to \"{}\" is measured: its mode changes after that",
                    self.peer_label(id)
                );
            }
            return;
        }
        self.deferred_direct.remove(&id);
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
                "The tunnel to client \"{peer}\" runs direct now: it is reachable at {}",
                SocketAddr::new(ip, port)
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

    /// The tunnel to `peer` is measured (a speed test or calibration, from
    /// either end).
    fn measuring(&self, peer: SiteId) -> bool {
        self.lifts.holds(peer)
            || self
                .tuning
                .get(&peer)
                .is_some_and(|(t, _)| t.state == api::TuningState::Running)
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
    async fn peer_ports(&mut self, peer: SiteId, ports: wire::Ports) {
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
        if before.0 != now.0 {
            self.sync.peer_moved(peer);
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
        self.moved_at = Some(Instant::now() + reconcile::WG_MOVING);
    }

    /// A direct peer says in its probes which version of wanderlan it runs:
    /// kept for the status, and said in the log where it is another one
    /// than this site's, or the same again after another one (another
    /// release: the commit does not count, see [`wanderlan_core::release`]).
    fn peer_version(&mut self, peer: SiteId, version: String) {
        use wanderlan_core::release;
        let before = self.runtime.peer_versions.insert(peer, version.clone());
        if before.as_deref().map(release) == Some(release(&version)) {
            return;
        }
        let label = self.peer_label(peer);
        let own = wanderlan_core::version_line();
        if release(&version) == release(own) {
            if before.is_some() {
                self.events.emit(
                    Level::Info,
                    Some(&label),
                    format!(
                        "Site \"{label}\" runs wanderlan {} now, as this site",
                        release(own)
                    ),
                );
            }
            return;
        }
        let theirs = if version.is_empty() {
            "an older version of wanderlan".to_string()
        } else {
            format!("wanderlan {version}")
        };
        self.events.emit(
            Level::Warn,
            Some(&label),
            format!(
                "Site \"{label}\" runs {theirs}; this site runs {own}: update every site of the network to the same version"
            ),
        );
    }

    /// A peer with the identity `id` asked in the channel from `from`.
    fn channel_seen(&mut self, id: SiteId, from: IpAddr) {
        let from = from.to_canonical();
        let peer = self.peer_keys.iter().find(|(_, k)| k.id == id);
        if let Some((peer, _)) = peer
            && self.channel_from.insert(*peer, from) != Some(from)
        {
            self.publish();
        }
    }

    /// A direct peer sends the probes of an older version, in the clear
    /// (`version`: the one they say it runs, where this site could read
    /// it): they are never answered, so the sync and the tunnels with it
    /// stay stopped. Said once (again only with another version), and a
    /// version read kept for the status, where the problems name it. A
    /// probe that says none proves nothing (anyone may send it from the
    /// address of the peer): it is said, but never taken for the version
    /// of the peer.
    fn peer_older(&mut self, peer: SiteId, version: Option<String>) {
        if let Some(version) = &version {
            let before = self.runtime.peer_versions.insert(peer, version.clone());
            if before.as_ref() == Some(version) {
                return;
            }
        }
        let label = self.peer_label(peer);
        let theirs = version.map_or_else(
            || "an older wanderlan".to_string(),
            |version| format!("wanderlan {version}"),
        );
        self.events.emit(
            Level::Warn,
            Some(&label),
            format!(
                "\"{label}\" runs {theirs}, which sends its control traffic in the clear; this site ({}) talks to other sites only encrypted: update \"{label}\" (sync and tunnels with it stay stopped until then)",
                wanderlan_core::release(wanderlan_core::version_line())
            ),
        );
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
        // Where their control traffic comes from (confirmed by a challenge).
        let control_at: BTreeMap<String, IpAddr> = clients
            .iter()
            .filter_map(|(peer, tunnel)| {
                Some((
                    (*tunnel).to_string(),
                    self.control_endpoints.get(peer)?.ip(),
                ))
            })
            .collect();
        let learned =
            wanderlan_core::sys::nft_ip::endpoints(&seen, &desired.learn.rules, &control_at);
        let mut endpoints = BTreeMap::new();
        for (peer, tunnel) in &clients {
            // A client (its tunnel is there only with its key) proves where
            // it is with a challenge first (empty after every start): a
            // keepalive proves nothing.
            let control = match self.control_endpoints.get(peer) {
                Some(at) => wanderlan_core::nat::Control::At(at.ip()),
                None => wanderlan_core::nat::Control::Unconfirmed,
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
                // The last endpoint stays where it is at the address of the
                // control traffic (keepalives from elsewhere prove nothing).
                Err(wanderlan_core::nat::NatProblem::OtherAddress(ip)) => {
                    self.error_once(format!(
                        "The tunnel packets of client \"{}\" come from {ip}, its control traffic from another address; not used",
                        network.label(*peer)
                    ));
                    let at = control_at.get(*tunnel).map(|ip| ip.to_canonical());
                    if let Some(addr) = self
                        .runtime
                        .endpoints
                        .get(peer)
                        .filter(|a| Some(a.ip().to_canonical()) == at)
                    {
                        endpoints.insert(*peer, *addr);
                    }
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
        // What this box says of its lanes, again where it is due.
        self.tell_lanes(Instant::now());
        // A client tells its server what its breakouts do.
        self.report_breakouts().await;
        // The ports the loop guard shut down come up again on their own
        // (it shuts them down again, for longer, while the loop is there).
        let mut released = false;
        for (port, count) in self.loop_retries.due(std::time::Instant::now()) {
            if self.runtime.blocked.remove(&port) {
                let n = api::BlockedRetry {
                    port: port.clone(),
                    seconds: 0,
                    count,
                }
                .ordinal();
                self.events.info(format!(
                    "{port} is up again after its {n} shutdown by the loop guard"
                ));
                released = true;
            }
        }
        if released {
            self.reconcile().await;
        }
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
        // A change of a tunnel's mode that waited for its measurement.
        let due: Vec<(SiteId, Option<IpAddr>)> = self
            .deferred_direct
            .iter()
            .filter(|(peer, _)| !self.measuring(**peer))
            .map(|(peer, at)| (*peer, *at))
            .collect();
        for (peer, at) in due {
            self.tunnel_direct(peer, at).await;
        }
        // The pacer: a speed test began or ended, the probes measured
        // another round trip; a reconcile where it asks for fq anew, or no
        // more.
        self.refeed_pacer();
        if wanderlan_core::sys::pacer_fq::generation(&self.network) != self.fq_wishes {
            self.reconcile().await;
        }
        // A peer uses other ports since a moment: its last packets from the
        // old ones may have drawn WireGuard back there.
        if self.moved_at.is_some_and(|at| at <= Instant::now()) {
            self.moved_at = None;
            self.reconcile().await;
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
        self.follow_door();
        self.learn_endpoints().await;
        self.watch_wireguard(false).await;
        self.refresh_carrying().await;
        // The names of the devices, for the next start.
        if self.names_at.elapsed() >= NAMES_EVERY {
            let _ = self.mac_table().await;
        }
        self.follow_roots().await;
        self.retire_former_binds();
        self.maybe_enforce();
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
            } else {
                self.join_silent(since);
            }
        }
        self.confirm_join();
        self.maybe_sync();
        // A change made here that waits for the newer network of a peer:
        // applied once it is confirmed here, else refused in time.
        self.retry_apply(None).await;
    }

    // ---- API ---------------------------------------------------------------

    async fn api(&mut self, request: Request) -> Result<serde_json::Value, ApiError> {
        match request {
            Request::Status => {
                // A box not configured yet shows its identity too: a site
                // added by hand elsewhere takes it (`--identity`).
                if self.config.is_none() {
                    self.ensure_identity();
                }
                to_value(&self.status().await)
            }
            Request::Subscribe => to_value(&self.events.subscribe().0),
            Request::GetConfig => to_value(&self.config_texts()),
            Request::Validate(p) => to_value(
                &self
                    .validate(&p.config, p.base_revision, p.identity.as_ref())
                    .await,
            ),
            Request::ApplyFiles(params) => {
                let (network, local) = self.paths.read().map_err(api_err)?;
                let files = (network.clone(), local.clone());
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
                    .apply(cfg, ChangeSource::Local, None, timeout, None, Some(files))
                    .await?;
                to_value(&applied)
            }
            Request::Confirm => to_value(&self.confirm(true)?),
            Request::Rollback => {
                self.rollback("rolled back on request").await?;
                to_value(&Done {})
            }
            Request::Interfaces => to_value(&self.interfaces().await?),
            Request::MacTable => {
                let table = self.mac_table().await?;
                to_value(&table)
            }
            Request::VlanTraffic(params) => to_value(&self.vlan_traffic(&params).await?),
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
                wanderlan_core::join::check_rules(&confirmed.network, confirmed.self_id(), &rules)
                    .map_err(|e| ApiError::new(format!("the rules cannot be used: {e}")))?;
                let invite = self
                    .invites
                    .create(now_secs(), rules, valid)
                    .map_err(api_err)?;
                // (Before the user reads where to join.)
                self.follow_door();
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
            Request::Invites => to_value(&self.invitations()),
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
            Request::Join(_)
            | Request::InvitesPublic
            | Request::Speedtest(_)
            | Request::Perf(_)
            | Request::Tune(_)
            | Request::Apply(_) => Err(ApiError::new("handled separately")),
            Request::UpnpClose(params) => to_value(&self.upnp_close(params).await?),
            Request::RenewBoxInterface(params) => to_value(&self.renew_box_interface(&params)?),
            Request::BreakoutForget(params) => to_value(&self.breakout_forget(params).await?),
            Request::Reset => to_value(&self.reset().await?),
            Request::Backup => to_value(&self.backup()?),
            Request::Restore(params) => to_value(&self.restore(params).await?),
            Request::Networks | Request::AddNetwork(_) | Request::RemoveNetwork(_) => Err(
                ApiError::new("the networks of the box are handled by the daemon itself"),
            ),
            Request::Changes => to_value(&self.revisions.list()),
            Request::ChangeDiff(p) => {
                to_value(&self.revisions.diff(p.revision).map_err(ApiError::new)?)
            }
            Request::RevisionText(p) => {
                to_value(&self.revisions.text(p.revision).map_err(ApiError::new)?)
            }
        }
    }

    // ---- reconciliation ------------------------------------------------------

    /// Reconciles; errors are logged only when they change.
    async fn reconcile(&mut self) {
        let mut result = self.reconcile_once().await;
        // Ports of the gateways went after the rules of the round took them
        // (after a round that failed, with the next one that does not).
        if result.is_ok() && std::mem::take(&mut self.upnp_rules_old) {
            result = self.reconcile_once().await;
        }
        // The marks of lanes went in place: their peers get their
        // endpoints now, not a reconcile later.
        if result.is_ok() && std::mem::take(&mut self.lanes_again) {
            result = self.reconcile_once().await;
        }
        // The loop guard needs the ports even when not everything worked
        // (tunnels from before a restart forward traffic all the same); on
        // success `reconcile_once` has updated them.
        if result.is_err() {
            self.update_port_map().await;
        }
        self.tell_table().await;
        self.tell_bundles();
        self.watch_storms().await;
        self.watch_pmtu().await;
        self.watch_hops().await;
        self.watch_guard();
        if let Err(e) = result {
            let msg = e.to_string();
            if self.last_error.as_deref() != Some(msg.as_str()) {
                self.events
                    .error(format!("Cannot apply the configuration: {msg}"));
            }
            self.last_error = Some(msg);
        }
    }

    /// Another program changed the firewall: the tables of the network come
    /// back now, the guards of the lane relay after them (they are in a
    /// table of the reconcile).
    async fn firewall_changed(&mut self, look: crate::firewall::Look) {
        if let Some(said) = look.said.as_deref().filter(|_| self.config.is_some()) {
            self.events.change(said);
        }
        self.reconcile().await;
        if let Some(relay) = self.relay.clone() {
            relay.firewall_changed(look.changed).await;
        }
    }

    /// Tells a new reason why local users are not kept from the tunnels
    /// (a failed sweep, a port another user holds, ports not reserved), as a
    /// warning; the status has it ([`crate::guard::problem`]).
    fn watch_guard(&mut self) {
        let problem = crate::guard::problem();
        if let Some(p) = problem
            .as_ref()
            .filter(|p| self.guard_told.as_ref() != Some(*p))
        {
            self.events.warn(format!(
                "Other users of the box are not kept from the tunnels: {p}"
            ));
        }
        self.guard_told = problem;
        let problem = crate::firewall::problem();
        if let Some(p) = problem
            .as_ref()
            .filter(|p| self.firewall_told.as_ref() != Some(*p))
        {
            self.events.warn(api::sentence(p));
        }
        self.firewall_told = problem;
    }

    /// The slots of the table of the compression
    /// ([`wanderlan_core::sys::ctable::assign`]): one per peer of an
    /// encrypted tunnel (while one is free), none where the table is off
    /// here. The peers hear of a change with the next probe (their slot
    /// decides whether the answers say the box decodes the table).
    fn table_slots(&mut self, cfg: &Config) {
        use wanderlan_core::sys::ctable;
        let device = topology::wireguard_name(self.tag);
        let peers: BTreeSet<SiteId> = if self.runtime.table_off {
            BTreeSet::new()
        } else {
            topology::tunnels_for(&cfg.network, cfg.self_id())
                .into_iter()
                .map(|t| t.peer.id)
                .filter(|peer| cfg.network.tunnel_encrypted(cfg.self_id(), *peer))
                .collect()
        };
        ctable::release(&device, |peer| peers.contains(&peer));
        let mut slots = BTreeMap::new();
        for peer in peers {
            match ctable::assign(&device, peer) {
                Some(slot) => {
                    slots.insert(peer, slot);
                }
                None => self.error_once(format!(
                    "The table of the compression has no slot for \"{}\": every slot of the box is taken (its packets are compressed without it)",
                    cfg.network.label(peer)
                )),
            }
        }
        if slots != self.runtime.table_slots {
            self.runtime.table_slots = slots;
            self.publish();
        }
    }

    /// The slots of the send limits: every tunnel with one
    /// ([`desired::limited`]) has one, as far as they last.
    fn limit_slots(&mut self, cfg: &Config) {
        use wanderlan_core::sys::limit;
        let device = topology::wireguard_name(self.tag);
        let peers: BTreeSet<SiteId> = topology::tunnels_for(&cfg.network, cfg.self_id())
            .into_iter()
            .map(|t| t.peer.id)
            .filter(|peer| desired::limited(cfg, *peer))
            .collect();
        limit::release(&device, |peer| peers.contains(&peer));
        let mut slots = BTreeMap::new();
        for peer in peers {
            match limit::assign(&device, peer) {
                Some(slot) => {
                    slots.insert(peer, slot);
                }
                None => self.error_once(format!(
                    "The tunnel to \"{}\" has no send limit (shape): all {} the box can have are taken",
                    cfg.network.label(peer),
                    limit::SLOTS
                )),
            }
        }
        self.runtime.limit_slots = slots;
        // What every encrypted peer sends is counted as it arrives: it may
        // learn its limit. (Without a slot it is told so, and learns none.)
        let peers: BTreeSet<SiteId> = topology::tunnels_for(&cfg.network, cfg.self_id())
            .into_iter()
            .map(|t| t.peer.id)
            .filter(|peer| cfg.network.tunnel_encrypted(cfg.self_id(), *peer))
            .collect();
        limit::release_got(&device, |peer| peers.contains(&peer));
        self.runtime.got_slots = peers
            .into_iter()
            .filter_map(|peer| Some((peer, limit::assign_got(&device, peer)?)))
            .collect();
    }

    /// Tells the table of the compression its peers where they changed:
    /// those with a slot, and towards which of them this box defines
    /// entries (they decode the compression and its table, the table and
    /// the compression are not off here).
    async fn tell_table(&mut self) {
        let send_on = !self.runtime.table_off && !self.runtime.compress_off;
        let peers: BTreeMap<SiteId, crate::table::Peer> = self
            .runtime
            .table_slots
            .iter()
            .map(|(peer, slot)| {
                let send = send_on
                    && self.runtime.decoders.contains(peer)
                    && self.runtime.table_peers.contains(peer);
                (*peer, crate::table::Peer { slot: *slot, send })
            })
            .collect();
        if self.table_told.as_ref() == Some(&peers) {
            return;
        }
        if self
            .table_cmds
            .send(crate::table::Cmd::Peers(peers.clone()))
            .await
            .is_ok()
        {
            self.table_told = Some(peers);
        }
    }

    /// Tells the watch of the loss of the bundles the peers this box takes
    /// them from.
    fn tell_bundles(&self) {
        let peers: crate::bundle::Peers = match &self.config {
            Some(cfg) if self.unbundles && !self.runtime.bundle_off => {
                topology::tunnels_for(&cfg.network, cfg.self_id())
                    .into_iter()
                    .map(|t| t.peer.id)
                    .filter(|peer| cfg.network.tunnel_encrypted(cfg.self_id(), *peer))
                    .map(|peer| (peer, topology::inner_address(&peer)))
                    .collect()
            }
            _ => crate::bundle::Peers::new(),
        };
        self.bundle_peers.send_if_modified(|p| {
            let changed = *p != peers;
            *p = peers;
            changed
        });
    }

    /// What this network wants of the TCP congestion control of the box
    /// ([`crate::congestion::want`]).
    fn want_congestion(&self, wanted: Option<config::TcpCongestion>) {
        match crate::congestion::want(&self.network, wanted) {
            Some((said, true)) => self.events.change(said),
            Some((said, false)) => self.events.info(said),
            None => {}
        }
    }

    /// Whether this network wants other users of the box kept from the
    /// tunnels ([`crate::guard::want`]).
    fn want_guard(&self, wanted: Option<config::UserGuard>) {
        if let Some(said) = crate::guard::want(&self.network, wanted) {
            self.events.change(said.to_string());
        }
    }

    async fn reconcile_once(&mut self) -> Result<Vec<Change>, reconcile::ReconcileError> {
        // Loaded by a firewall at any time: looked at before every round.
        self.runtime.conntrack = std::path::Path::new(CONNTRACK_MAX).exists();
        let events = self.events.clone();
        let Some(cfg) = self.config.clone() else {
            self.want_congestion(None);
            self.want_guard(None);
            self.runtime.source6 = None;
            self.address_problem = None;
            self.clear_upnp(false);
            self.pacer_fed.clear();
            self.pacer.feed(&self.network, Vec::new());
            // The wishes of the pacer for fq as this round reads them, as
            // below: the pacer withdraws those of the tunnels that go, and
            // `every_second` reconciles once for that, not every second.
            self.fq_wishes = wanderlan_core::sys::pacer_fq::generation(&self.network);
            // What the box carries on its interfaces, for the warnings about
            // the trunk of a first configuration (`validate`).
            match self.sys.uplinks().await {
                Ok(uplinks) => self.runtime.uplinks = uplinks,
                Err(e) => debug!("{e}"),
            }
            // The host waits for every network to say what it wants.
            self.host
                .reconcile(&self.network, None, |c| events.change(c.to_string()))
                .await?;
            return Ok(Vec::new());
        };
        // The TCP of the box itself, whatever else of the configuration
        // fails (see `congestion`).
        self.want_congestion(Some(cfg.local.tcp_congestion));
        self.want_guard(Some(cfg.local.user_guard));
        self.follow_own_address(&cfg);
        // What this box offers of WireGuard lanes per tunnel: the peers
        // hear a change with the next probe.
        if self.refresh_lane_offers() {
            self.publish();
        }
        let (mtus, underlay, ether) = self.underlay(&cfg).await;
        self.runtime.underlay_mtu = mtus;
        self.runtime.underlay_ether = ether;
        self.underlay_nics = underlay.values().cloned().collect();
        if self.underlay_by_peer != underlay {
            self.underlay_by_peer = underlay;
            // The peers learn which interface a calibration changes.
            self.publish();
        }
        self.refresh_breakout(&cfg).await;
        self.refresh_box_addresses();
        // A trunk port with the box's address, default route or tunnel
        // packets, seen before it is attached: once per text (again when it
        // comes back after being gone). Not one attached already (as the
        // last reconcile saw the links), which may keep an address for a
        // while: no change waits for it.
        let bridged = self.bridged_ports(self.reconcile_interval).await;
        let confirmed = self.confirmed.as_ref().map(|c| &c.local);
        let trunks: Vec<String> = cfg
            .local
            .new_trunk_ports(confirmed, &bridged)
            .into_iter()
            .flat_map(|(_, ports)| ports)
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
                self.events.warn(text.clone());
            }
            self.last_trunk_warning = trunk_warning;
        }
        self.table_slots(&cfg);
        self.limit_slots(&cfg);
        let mut desired = desired::derive_in(&self.scope(), &cfg, &self.runtime);
        // The lanes of the run before first: the paths of all lanes that
        // stay bound the MTU of their tunnel.
        if self.keep_lanes_of_before(&desired).await {
            desired = desired::derive_in(&self.scope(), &cfg, &self.runtime);
        }
        if self.refresh_path_mtus(&cfg, &desired).await {
            desired = desired::derive_in(&self.scope(), &cfg, &self.runtime);
        }
        let desired = Arc::new(desired);
        for (peer, reason) in &desired.unbuilt {
            let peer = cfg.network.label(*peer);
            self.error_once(format!("No tunnel to site \"{peer}\": {reason}"));
        }
        // The wishes of the pacer for fq as this round reads them: one that
        // comes meanwhile makes the next (`every_second`).
        self.fq_wishes = wanderlan_core::sys::pacer_fq::generation(&self.network);
        // The lane peers this round puts into their devices count as put
        // there at its start: the reconcile goes on after it put them (its
        // rounds until nothing changes, the programs), and a handshake in
        // that while admits the lane (`step` in `crate::lanes` takes one
        // after this time only).
        let put_at = Instant::now();
        self.ready_fwcheck(&desired).await;
        // (Before the links are read: a change of an interface meanwhile
        // makes the links the round leaves old.)
        let generation = self.host.link_generation();
        let applied = self
            .host
            .reconcile(&self.network, Some(desired.clone()), |c| {
                events.change(c.to_string());
            })
            .await;
        // The links the host saw last serve the rest of the round; after a
        // failure (which may have changed some all the same) none do.
        self.seed_links(
            applied.as_ref().ok().and_then(|a| a.links.clone()),
            generation,
        );
        let applied = applied?;
        // The box waits for another network: nothing was applied.
        self.waiting = applied.waiting;
        if applied.waiting {
            return Ok(Vec::new());
        }
        if let Some(links) = &applied.links {
            self.feed_pacer(
                &cfg,
                &desired,
                links,
                applied.shape.as_ref(),
                &applied.lanes.pacer,
            );
            self.feed_limits(&cfg, &desired, links, &applied);
        }
        let changes = applied.changes;
        // The peers this put into the WireGuard device of the network, and
        // those it put into the lane devices (one that was there and
        // changed keeps its session there: `crate::lanes::lanes_put`).
        let device = topology::wireguard_name(self.tag);
        let now = Instant::now();
        for change in &changes {
            match change {
                Change::SetWgPeers { name, upsert, .. } if *name == device => {
                    self.wg_set.extend(upsert.iter().map(|p| (p.peer, now)));
                }
                Change::AddWgPeers { peers } => {
                    self.wg_set.extend(
                        peers
                            .iter()
                            .filter(|(name, _)| *name == device)
                            .map(|(_, p)| (p.peer, now)),
                    );
                }
                _ => {}
            }
        }
        self.lane_set.extend(
            crate::lanes::lanes_put(&changes)
                .into_iter()
                .map(|key| (key, put_at)),
        );
        // Those not there before wait for a handshake; one that waits and
        // was told only now where the peer is has its full time from here.
        for key in peers_added(&changes, &device) {
            self.shakes.insert(key, Shake::since(put_at));
        }
        for peer in peers_set(&changes, &device) {
            self.shakes
                .entry((peer, 0))
                .or_insert_with(|| Shake::first(put_at));
        }
        for change in &changes {
            if let Change::SetWgPeers { name, upsert, .. } = change {
                for ((peer, lane), s) in &mut self.shakes {
                    let of = if *lane == 0 {
                        *name == device
                    } else {
                        topology::lane_of_name(name).is_some_and(|(_, n)| n == *lane)
                    };
                    if of && upsert.iter().any(|p| p.peer == *peer) {
                        s.set = now;
                    }
                }
            }
        }
        if !self.shakes.is_empty() && self.shakes_next.is_none() {
            self.shakes_next = Some(now + shake_look(self.shakes.len()));
        }
        self.lanes_failed(&applied.lanes_failed);
        self.lanes_applied(applied.lanes);
        if let Some((unbundles, bundling)) = applied.bundles {
            if bundling != self.bundling {
                debug!("The tunnel packets to {bundling:?} are cut and bundled by the programs");
                self.bundling = bundling;
            }
            if unbundles != self.unbundles {
                self.unbundles = unbundles;
                debug!(
                    "The WireGuard devices {} bundles",
                    if unbundles { "take" } else { "take no" }
                );
                self.publish();
            }
        }
        if let Some(decodes) = applied.decodes
            && decodes != self.decodes
        {
            self.decodes = decodes;
            debug!(
                "The WireGuard device {} compressed packets",
                if decodes {
                    "decodes"
                } else {
                    "does not decode"
                }
            );
            self.publish();
        }
        for conflict in &applied.conflicts {
            self.error_once(format!(
                "Left out because another network on this box has it: {conflict}"
            ));
        }
        self.conflicts = applied.conflicts;
        self.box_collisions = applied.collisions;
        self.bridges = applied.bridges;
        self.segments = applied.segments;
        self.breakouts = Some(applied.breakouts.clone());
        self.breakouts_lost_to = applied.breakouts_lost_to;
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
            log_change!(
                "Flushing learned MAC addresses of {} because the topology changed",
                bridges.join(", ")
            );
            self.flush_bridges().await;
            let now = Instant::now();
            follow_up(&mut self.flushes, now);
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
        self.update_upnp(&desired, &applied.breakouts);
        self.update_fwcheck(&desired, &applied.breakouts);
        // RPS as the settings say: the transport interfaces, the trunk
        // ports and the tunnel interfaces (see `tuning`).
        let mut rps: BTreeMap<String, config::RpsMode> = desired
            .trunks
            .iter()
            .filter(|t| self.segments.contains_key(&t.bridge))
            .map(|t| (t.name.clone(), cfg.local.rps_trunk))
            .collect();
        for name in &self.underlay_nics {
            let mode = rps.entry(name.clone()).or_insert(cfg.local.rps_transport);
            if crate::tuning::rank(cfg.local.rps_transport) > crate::tuning::rank(*mode) {
                *mode = cfg.local.rps_transport;
            }
        }
        rps.extend(
            desired
                .tunnels
                .iter()
                .map(|t| (t.name.clone(), cfg.local.rps_tunnel)),
        );
        // The interrupts of the transport, for RPS of a tunnel interface
        // without them.
        let under = desired
            .tunnels
            .iter()
            .filter_map(|t| {
                let transport = crate::tuning::Transport {
                    name: self.underlay_by_peer.get(&t.peer)?.clone(),
                    single_flow: t.encap.wireguard || t.params.source_port.is_some(),
                };
                Some((t.name.clone(), transport))
            })
            .collect();
        crate::tuning::want(&self.network, rps, under);
        self.follow_calibrations(&desired);
        Ok(changes)
    }

    /// The tunnels of this network the pacer measures and steers: those
    /// that are up, with the index of their interface and their root qdisc
    /// as the reconcile left them (`links`, `shape`: whether wanderlan's fq
    /// paces it, or why it cannot), their loss budget, MSS and shaper. One
    /// down or gone is left out: its entries go.
    fn feed_pacer(
        &mut self,
        cfg: &Config,
        desired: &desired::Desired,
        links: &[wanderlan_core::sys::LinkState],
        shape: Option<&ShapeState>,
        lanes: &BTreeSet<String>,
    ) {
        self.pacer_fed = desired
            .tunnels
            .iter()
            .filter(|t| t.enabled)
            .filter_map(|t| {
                let link = links.iter().find(|l| l.name == t.name)?;
                let root = shape.and_then(|s| s.roots.get(&link.index));
                let owner = root.map(RootQdisc::owner);
                let unpaced = match root {
                    Some(root) if owner == Some(Owner::Foreign) => Some(format!(
                        "a root qdisc of someone else is on it ({})",
                        root.describe()
                    )),
                    _ if owner == Some(Owner::Fq) => None,
                    _ => shape.and_then(|s| s.fq_unavailable.clone()),
                };
                // The MSS its TCP is clamped to (the same both ways).
                let mss = desired
                    .mss
                    .iter()
                    .find(|r| r.port == t.name && !r.ipv6)
                    .map_or(crate::pacer::MSS_DEFAULT, |r| u32::from(r.mss));
                let tunnel = crate::pacer::PacerTunnel {
                    device: t.name.clone(),
                    ifindex: link.index,
                    peer: t.peer_name.clone(),
                    budget: cfg.local.loss_budget(t.peer),
                    mss,
                    line: None,
                    rtt: None,
                    shaped: t.shape.is_some(),
                    testing: false,
                    paced: owner == Some(Owner::Fq),
                    unpaced,
                    lanes: if lanes.contains(&t.name) {
                        pacer_lanes(desired, &t.name, &self.lane_endpoints)
                    } else {
                        Vec::new()
                    },
                };
                Some((t.peer, tunnel))
            })
            .collect();
        self.refeed_pacer();
    }

    /// The encrypted tunnels of this network for the send limits
    /// ([`crate::sendlimit`]): every one (its peer may ask what arrived),
    /// with the limit of those that have one, and whether the programs hold
    /// it and count what arrives, as the reconcile left them (`applied`).
    fn feed_limits(
        &self,
        cfg: &Config,
        desired: &desired::Desired,
        links: &[wanderlan_core::sys::LinkState],
        applied: &crate::host::Applied,
    ) {
        let index = |name: &str| links.iter().find(|l| l.name == name).map(|l| l.index);
        let fed = desired
            .wireguard
            .iter()
            .flat_map(|wg| {
                wg.peers.iter().map(move |p| {
                    let devices = std::iter::once((&wg.name, &wg.peers))
                        .chain(wg.lanes.iter().map(|l| (&l.name, &l.peers)))
                        .filter_map(|(name, peers)| {
                            let key = peers.iter().find(|q| q.peer == p.peer)?.set.public_key;
                            Some((index(name)?, key))
                        })
                        .collect();
                    let limit = self
                        .runtime
                        .limit_slots
                        .get(&p.peer)
                        .filter(|_| desired::limited(cfg, p.peer))
                        .map(|slot| crate::sendlimit::FedLimit {
                            slot: *slot,
                            setting: cfg.local.shape_of(p.peer),
                            missing: applied.limit_missing.clone(),
                            lifted: self.runtime.unshaped.contains(&p.peer),
                            lanes: self.lane_limits.get(&p.peer).copied().unwrap_or_default(),
                        });
                    crate::sendlimit::Fed {
                        peer: p.peer,
                        name: p.peer_name.clone(),
                        devices,
                        got: self
                            .runtime
                            .got_slots
                            .get(&p.peer)
                            .copied()
                            .filter(|_| applied.counts_rounds),
                        limit,
                    }
                })
            })
            .collect();
        self.limits.feed(&self.network, &self.teller, fed);
    }

    /// The tunnels fed after the last reconcile, with what changes between
    /// reconciles: a speed test or calibration through it, the round trip
    /// of the probes (the least of the recent ones), the rate of its line
    /// as the last speed test measured it (TCP from here to the peer over
    /// the transport: a little more than fits through the tunnel).
    #[allow(clippy::cast_precision_loss)]
    fn refeed_pacer(&self) {
        let tunnels = {
            let probes = self.probes.read().ok();
            let tests = self.speedtests.lock().ok();
            self.pacer_fed
                .iter()
                .map(|(peer, tunnel)| {
                    let rtt = probes
                        .as_ref()
                        .and_then(|t| t.get(peer)?.rtt_stats())
                        .map(|s| s.min_ms / 1e3);
                    let line = tests
                        .as_ref()
                        .and_then(|t| t.get(peer))
                        .and_then(|(test, _)| {
                            test.runs
                                .iter()
                                .filter(|r| r.up && r.frame.is_none() && r.error.is_none())
                                .map(|r| r.bits_per_second)
                                .max()
                        })
                        .filter(|bps| *bps > 0)
                        .map(|bps| bps as f64 / 8.0);
                    crate::pacer::PacerTunnel {
                        rtt,
                        line,
                        testing: self.measuring(*peer),
                        ..tunnel.clone()
                    }
                })
                .collect()
        };
        self.pacer.feed(&self.network, tunnels);
    }

    /// Breakouts with the breakout check that are new in `desired`, or no
    /// longer strict: its service has them before the reconcile makes them
    /// so, so that it hears of their first connections (the gate of a
    /// strict one stays until then). One that becomes strict stays as it is
    /// here: its gate comes first, then the service takes it up
    /// ([`Self::update_fwcheck`]). Waits until the service did, a moment at
    /// most. (Where another network of the box breaks out too, only the
    /// reconcile says whose run: they follow then.)
    async fn ready_fwcheck(&mut self, desired: &desired::Desired) {
        let before = self.fwcheck.borrow().list.clone();
        let ids: BTreeSet<u16> = before
            .iter()
            .map(|t| t.id)
            .chain(
                desired
                    .breakout
                    .iter()
                    .filter(|b| b.public && b.check.on())
                    .map(|b| b.id),
            )
            .collect();
        let mut list = self.fwcheck_targets(desired, &ids);
        let mut first = false;
        for t in &mut list {
            match before.iter().find(|o| o.id == t.id) {
                None => first = true,
                Some(old) if old.check.strict() && !t.check.strict() => first = true,
                Some(old) if t.check.strict() && !old.check.strict() => *t = old.clone(),
                Some(_) => {}
            }
        }
        if !first || !self.host.no_other_breaks_out(&self.network) {
            return;
        }
        self.set_fwcheck(list);
        let wanted = self.fwcheck.borrow().clone();
        let taken = self.fwcheck_taken.wait_for(|t| *t == wanted);
        if tokio::time::timeout(FWCHECK_READY, taken).await.is_err() {
            warn!("The breakout check is not ready yet: the breakouts run before it");
        }
    }

    /// The breakouts with the breakout check whose router end is in place,
    /// for its service ([`crate::fwcheck`]).
    fn update_fwcheck(&mut self, desired: &desired::Desired, running: &BTreeSet<u16>) {
        let list = self.fwcheck_targets(desired, running);
        self.set_fwcheck(list);
    }

    fn set_fwcheck(&self, list: Vec<crate::fwcheck::Target>) {
        self.fwcheck.send_if_modified(|t| {
            let changed = t.list != list;
            if changed {
                t.list = list;
            }
            changed
        });
    }

    /// The breakouts with the breakout check, each with the tunnel its
    /// tests go into. `running`: the ids of the breakouts of this network
    /// that run on the box (the table of the check is that of the network
    /// whose do).
    fn fwcheck_targets(
        &self,
        desired: &desired::Desired,
        running: &BTreeSet<u16>,
    ) -> Vec<crate::fwcheck::Target> {
        // (An address of its own, not that of the switch check.)
        let site = self.own_id().map(|id| id.to_string()).unwrap_or_default();
        let source = crate::shared_switch::marker_source(&format!("{site} breakout check"));
        desired
            .breakout
            .iter()
            .filter(|b| b.public && b.check.on() && running.contains(&b.id))
            .map(|b| crate::fwcheck::Target {
                id: b.id,
                vid: b.vid,
                router: b.router.clone(),
                // The tunnel of the segment to the server that carries the
                // VLAN (a client has only that one in it).
                way: desired
                    .tunnels
                    .iter()
                    .find(|t| t.bridge == b.bridge && t.enabled && t.vlans.contains_key(&b.vid))
                    .map(|t| crate::fwcheck::Way {
                        tunnel: t.name.clone(),
                        server: t.peer,
                        wireguard: desired.wireguard.iter().find_map(|w| {
                            let peer = w.peer(t.peer)?;
                            Some((w.name.clone(), peer.set.public_key))
                        }),
                    }),
                source,
                check: b.check,
            })
            .collect()
    }

    /// The breakouts with UPnP whose router end is in place (`running`:
    /// the ids of the breakouts of this network that run on the box), for
    /// the gateway service; what is gone of the others goes from the
    /// runtime too, but the ports of one whose uplink is missing for the
    /// moment wait for it ([`follow_upnp`]).
    fn update_upnp(&mut self, desired: &desired::Desired, running: &BTreeSet<u16>) {
        // Those of the networks (the one above the tunnel port too); what
        // else listens on the box, the gateway reads at each request.
        let mut reserved = self.host.ports_of_others(&self.network);
        reserved.extend(wanderlan_core::merge::ports(desired));
        // The ports of the port forwards: a device never maps them (and
        // loses a mapping a new forward takes).
        for b in &desired.breakout {
            for (f, _) in b.forwards_on() {
                reserved.extend(f.ports.first..=f.ports.last);
            }
        }
        let site = self.own_id().map(|id| id.to_string()).unwrap_or_default();
        let before = self.upnp.borrow().list.clone();
        let mut list: Vec<crate::upnp::Target> = desired
            .breakout
            .iter()
            .filter(|b| running.contains(&b.id))
            .filter_map(|b| {
                let dev = b.upnp_uplink()?;
                let uplink = self.runtime.uplinks.by_name.get(dev);
                Some(crate::upnp::Target {
                    id: b.id,
                    vid: b.vid,
                    router: b.router.clone(),
                    mark: b.mark(),
                    uplink: dev.to_string(),
                    // A public one, where it has several.
                    address: uplink.and_then(|u| {
                        u.v4.iter()
                            .copied()
                            .find(|a| wanderlan_core::breakout::is_public(std::net::IpAddr::V4(*a)))
                            .or_else(|| u.v4.first().copied())
                    }),
                    gateway: uplink.and_then(|u| u.default4.flatten()),
                    reserved: reserved.clone(),
                    seed: format!("{site} {} {}", self.network, b.id),
                    natpmp: b.natpmp,
                    restore: None,
                })
            })
            .collect();
        let with_upnp: Vec<(&str, u16)> = desired
            .breakout
            .iter()
            .filter(|b| b.upnp)
            .map(|b| (b.router.as_str(), b.id))
            .collect();
        // The rules of this round took the ports as they were before: where
        // some went, they follow at once (the report of a gateway that
        // starts has only what it took up: no change for `upnp_event`).
        self.upnp_rules_old |= follow_upnp(
            &with_upnp,
            &before,
            &mut list,
            &mut self.upnp_saved,
            &mut self.upnp_status,
            &mut self.runtime.upnp,
            now_secs(),
        );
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
                d.parse::<std::net::Ipv4Addr>()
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

    /// The breakouts with the check forget their verdicts, and with `cut`
    /// their running connections end too.
    async fn breakout_forget(
        &mut self,
        params: api::BreakoutForgetParams,
    ) -> Result<api::BreakoutForgotten, ApiError> {
        let checked: BTreeMap<u16, u16> = self
            .fwcheck
            .borrow()
            .list
            .iter()
            .filter(|t| params.vlans.is_empty() || params.vlans.contains(&t.vid))
            .map(|t| (t.id, t.vid))
            .collect();
        let vlans: BTreeSet<u16> = checked.values().copied().collect();
        let others: Vec<String> = params
            .vlans
            .difference(&vlans)
            .map(ToString::to_string)
            .collect();
        if !others.is_empty() {
            return Err(ApiError::new(format!(
                "no breakout with the breakout check runs on this box for VLAN {}",
                others.join(", ")
            )));
        }
        let ids: BTreeSet<u16> = checked.keys().copied().collect();
        if ids.is_empty() {
            return Ok(api::BreakoutForgotten::default());
        }
        if !crate::fwcheck::forget(Some(ids.clone())).await {
            return Err(ApiError::new(
                "the breakout check did not answer in time: try it again",
            ));
        }
        let mut cut = 0;
        if params.cut {
            for id in ids {
                let mark = wanderlan_core::breakout::MARK_BASE | u32::from(id);
                let result = tokio::task::spawn_blocking(move || {
                    wanderlan_core::sys::fwcheck::cut_marked(mark)
                })
                .await
                .map_err(api_err)?;
                let (went, error) = result.map_err(api_err)?;
                cut += went as u64;
                if let Some(e) = error {
                    return Err(ApiError::new(format!(
                        "{went} connections ended, others could not be: {e}"
                    )));
                }
            }
        }
        let list: Vec<String> = vlans.iter().map(ToString::to_string).collect();
        self.events.info(format!(
            "Breakout check of VLAN {}: the verdicts are forgotten{}",
            list.join(", "),
            if params.cut {
                format!(", {cut} running connections ended")
            } else {
                String::new()
            }
        ));
        Ok(api::BreakoutForgotten { vlans, cut })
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
            if let Some(saved) = gateway_saved(target, self.upnp_status.get(&target.router)) {
                all.insert(target.router.clone(), saved);
            }
        }
        let text = serde_json::to_string_pretty(&all).unwrap_or_default();
        // A renewal moves only the ends of its ports: written at most every
        // UPNP_RENEWALS (a port whose end passed by the next start is not
        // taken up; its device asks again), and when the daemon stops.
        let mut lasting = all.clone();
        for saved in lasting.values_mut() {
            for m in &mut saved.mappings {
                m.expires = None;
            }
        }
        let lasting = serde_json::to_string(&lasting).unwrap_or_default();
        if let Some((written, written_lasting, at)) = &self.upnp_written
            && (*written == text
                || (*written_lasting == lasting
                    && at.elapsed() < UPNP_RENEWALS
                    && !crate::upnp::stopping()))
        {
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
            Ok(()) => self.upnp_written = Some((text, lasting, Instant::now())),
            Err(e) => self.error_once(format!(
                "Cannot keep the UPnP ports for the next start in {}: {e:#}",
                path.display()
            )),
        }
    }

    /// Reads what the programs know of the spanning trees
    /// ([`crate::roots`]): a new root goes to `spanning-tree.json`, a claim
    /// that waited into the log.
    async fn follow_roots(&mut self) {
        use wanderlan_core::sys::spantree::Seen;
        if self.roots_at.elapsed() < crate::roots::EVERY {
            return;
        }
        self.roots_at = Instant::now();
        // (No map: no program compares them.)
        let Some(map) = wanderlan_core::sys::spantree::made_claim_map() else {
            return;
        };
        let now = wanderlan_core::sys::pacer::monotonic_ns();
        let Seen { best, held } = match wanderlan_core::sys::spantree::read(&map, now) {
            Ok(read) => read,
            Err(e) => {
                debug!("The claims of the spanning trees cannot be read: {e}");
                return;
            }
        };
        if best.is_empty() && held.is_empty() {
            return;
        }
        let Ok(links) = self.links(KERNEL_TTL).await else {
            return;
        };
        let bridges: BTreeSet<String> = self
            .own_bridges(&links)
            .into_iter()
            .map(|(_, name)| name)
            .collect();
        let port = |index: u32| {
            links
                .iter()
                .find(|l| l.index == index)
                .map_or_else(|| format!("#{index}"), |l| l.name.clone())
        };
        // (A few lines a minute: anyone in a VLAN can name roots.)
        if self
            .roots_quiet
            .is_none_or(|at| at.elapsed() >= crate::roots::QUIET)
        {
            let lines = crate::roots::lines(&held, &mut self.roots_told, &bridges, now, port);
            if !lines.is_empty() {
                self.roots_quiet = Some(Instant::now());
            }
            for line in lines {
                self.events.info(line);
            }
        }
        // (Without a bridge of its own the network is not built now.)
        if bridges.is_empty() {
            return;
        }
        let roots = crate::roots::updated(&self.roots, &best, &bridges);
        if roots != self.roots {
            self.roots = roots;
            self.save_roots();
        }
    }

    /// Keeps the roots for the next start (none: the file goes).
    fn save_roots(&mut self) {
        let path = self.paths.roots();
        if let Err(e) = crate::roots::save(&path, &self.roots) {
            self.error_once(format!(
                "Cannot keep the spanning tree roots for the next start in {}: {e:#}",
                path.display()
            ));
        }
    }

    /// The names of the devices go, with `names.json` (a reset).
    fn forget_names(&mut self) {
        self.names = crate::devices::Names::default();
        let path = self.paths.names();
        if let Err(e) = crate::devices::save(&path, &self.names) {
            self.error_once(format!("Cannot remove {}: {e:#}", path.display()));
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
        let rules = |list: &[wanderlan_core::upnp::PortMapping]| {
            list.iter().map(rule_port).collect::<BTreeSet<_>>()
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
            .filter(|t| self.segments.contains_key(&t.bridge))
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

    /// What the local breakouts depend on besides the configuration: the
    /// uplinks (always: the status shows them, so the first breakout can
    /// choose one) and the sysctls (only while this site has a breakout).
    async fn refresh_breakout(&mut self, cfg: &config::Config) {
        match self.sys.uplinks().await {
            Ok(uplinks) => self.runtime.uplinks = uplinks,
            Err(e) => debug!("{e}"),
        }
        // Only a client breaks out and forwards ports.
        let breaks = cfg.self_site().is_some_and(|s| {
            (!s.breakout.is_empty() || s.forward.iter().any(|f| f.enabled))
                && !wanderlan_core::topology::is_server(s)
        });
        self.host.note_breakout(&self.network, breaks);
        self.runtime.bpf_unavailable = self.sys.bpf_unavailable();
        self.runtime.ipv6_disabled =
            !std::path::Path::new(wanderlan_core::sys::breakout::SYSCTL_ROOT)
                .join("ipv6")
                .exists();
        // (Also what the encrypted tunnels need. That this box has no
        // WireGuard its probes tell the peers from now on.)
        let had = self.runtime.wg_unavailable.is_some();
        self.runtime.wg_unavailable = self.sys.wireguard_unavailable();
        if self.runtime.wg_unavailable.is_some() != had {
            self.publish();
        }
        // Whether what the lanes decrypt can be taken where it comes in.
        self.runtime.lanes_rp_strict = wanderlan_core::sys::lanes::rp_strict(std::path::Path::new(
            wanderlan_core::sys::breakout::SYSCTL_ROOT,
        ));
        if !breaks {
            self.runtime.sysctls.clear();
            self.forward_drops.clear();
            // The rules in Docker's chain go with the last one configured
            // on the box, also where none was set up, unless another
            // network of the box keeps them.
            self.host.remove_docker_rules().await;
            return;
        }
        // Where Docker's chain FORWARD drops what it does not accept, its
        // chain DOCKER-USER, where it goes first, accepts the packets of
        // the breakouts, first (taken out again with the last one of the
        // box, see above and `Host::reset`, and at the end).
        let chains = wanderlan_core::sys::breakout::read_forward_chains().await;
        let mut accepted = Vec::new();
        let mut failed = Vec::new();
        for family in chains.docker_dropping() {
            let ensured = wanderlan_core::sys::breakout::ensure_docker_accept(family).await;
            self.host.note_docker_rules();
            match ensured {
                Ok(added) => {
                    if added {
                        self.events.change(format!(
                            "Docker's chain FORWARD drops what it does not accept: the packets of the breakouts are accepted first in its chain {} ({})",
                            wanderlan_core::sys::breakout::DOCKER_USER,
                            family.tool()
                        ));
                    }
                    accepted.push(family);
                }
                // The warning about its chain FORWARD stays, with why.
                Err(e) => {
                    debug!("{e}");
                    failed.push((family, e.to_string()));
                }
            }
        }
        self.forward_drops = chains.drops_but(&accepted, &failed);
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
            cfg.self_site()
                .into_iter()
                .flat_map(|s| s.forward.iter().filter_map(|f| f.uplink.clone())),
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
            desired::breakout_sysctl_paths(devs.iter().map(String::as_str), uplinks)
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
        // The fast path where the setting allows it and the kernel has it.
        self.runtime.breakout_fastpath =
            cfg.local.breakout_fastpath == config::Fastpath::On && fastpath_probe().await.is_ok();
        // Whether it can hold new connections, where a breakout wants that.
        let own = cfg.local.self_id.and_then(|id| cfg.network.site(id));
        let strict = own.is_some_and(|site| {
            site.breakout.values().any(|b| {
                b.check
                    .on_box(
                        cfg.local.breakout_check_mode,
                        cfg.local.breakout_check_outage,
                    )
                    .strict()
            })
        });
        self.runtime.strict_unavailable = if strict {
            strict_probe().await.as_ref().err().cloned()
        } else {
            None
        };
    }

    /// The bridge on the box of the segment in `bridge` of this network's
    /// desired state (as derived until the host put it).
    fn on_box<'a>(&'a self, bridge: &'a str) -> &'a str {
        self.segments.get(bridge).map_or(bridge, String::as_str)
    }

    /// Forgets the learned MAC addresses of the bridges of this network (the
    /// lane relay those it mirrored before: [`crate::relay::Relay::flushing`]).
    async fn flush_bridges(&self) {
        let flush = async {
            for name in &self.bridges {
                if let Err(e) = reconcile::flush_learned(&self.sys, name).await {
                    warn!("{e}");
                }
            }
        };
        match &self.relay {
            Some(relay) => {
                let bridges = self.bridges.iter().map(|b| crate::sockopt::ifindex(b));
                relay.flushing(&bridges.collect::<Vec<_>>(), flush).await;
            }
            None => flush.await,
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

    /// True for a tunnel interface of this network.
    fn is_own_tunnel(&self, name: &str) -> bool {
        topology::tunnel_tag(name) == Some(self.tag)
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
        let local = self.config.as_ref().map(|cfg| &cfg.local);
        let new = PortMap {
            bridges,
            tunnels,
            trunks,
            limit: local.map(|l| l.loop_guard).unwrap_or_default(),
            storm: local
                .and_then(|l| wanderlan_core::sys::storm::StormLimits::of(l.storm, &l.storm_vlans)),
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
            .filter(|(at, _, _)| at.elapsed() < max_age)
            .map(|(_, _, links)| links.clone());
        if let Some(links) = cached {
            return Ok(links);
        }
        // (Asked before they are read: a change while they are read makes
        // them old.)
        let generation = self.host.link_generation();
        let mut links = self.sys.links().await?;
        // (As the host gives those of a reconcile.)
        links.sort_by_key(|l| l.index);
        let links = Arc::new(links);
        *self
            .links_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((Instant::now(), generation, links.clone()));
        Ok(links)
    }

    /// [`Self::links`] for what reads them often and needs no counters (the
    /// health of the lanes, every second): while the link watch runs, those
    /// read last as long as no interface changed since
    /// ([`crate::host::Host::link_generation`]), up to
    /// [`LINKS_WATCHED_TTL`]; else at most `max_age` old. A full dump of the
    /// links of the box (every interface with its counters) per second and
    /// network is gone where nothing changes. With the link watch's count
    /// before they were read (none where that is not known).
    async fn links_watched(
        &self,
        max_age: Duration,
    ) -> wanderlan_core::sys::SysResult<(Links, Option<u64>)> {
        let generation = self.host.link_generation();
        let cached = self
            .links_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .filter(|(at, read_at, _)| {
                at.elapsed() < max_age
                    || (generation.is_some()
                        && *read_at == generation
                        && at.elapsed() < LINKS_WATCHED_TTL)
            })
            .map(|(_, read_at, links)| (links.clone(), *read_at));
        match cached {
            Some(cached) => Ok(cached),
            None => Ok((self.links(Duration::ZERO).await?, generation)),
        }
    }

    /// The broadcasts the tunnels dropped beyond the limits (`storm`): a
    /// warning per tunnel and VLAN while the drops go on, at most once a
    /// minute ([`crate::storm::StormWatch`]).
    async fn watch_storms(&mut self) {
        let limits = self.config.as_ref().and_then(|cfg| {
            wanderlan_core::sys::storm::StormLimits::of(cfg.local.storm, &cfg.local.storm_vlans)
        });
        let Some(limits) = limits else {
            self.storm = crate::storm::StormWatch::default();
            return;
        };
        let counts = match self.sys.hook_counts().await {
            Ok(counts) => counts,
            Err(e) => {
                debug!("{e}");
                return;
            }
        };
        let storms = self.storm.feed(&counts, std::time::Instant::now());
        if storms.is_empty() {
            return;
        }
        let links = self.links(Duration::from_secs(5)).await.unwrap_or_default();
        for storm in storms {
            let peer = links
                .iter()
                .find(|l| l.index == storm.index)
                .zip(self.config.as_ref())
                .and_then(|(link, cfg)| {
                    topology::peer_of(&cfg.network, self.tag, &link.name)
                        .map(|s| cfg.network.label(s.id))
                });
            // (The tunnels of this network only.)
            if let Some(peer) = peer {
                let text = crate::storm::warning(&storm, &peer, limits.of_vlan(storm.vlan));
                self.events.emit(Level::Warn, Some(&peer), text);
            }
        }
    }

    /// The frames the trunk ports of this network dropped as they would have
    /// left untagged with a VLAN tag inside: an event per port at most once
    /// an hour ([`crate::storm::HopWatch`]).
    async fn watch_hops(&mut self) {
        let Ok(counts) = self.sys.hook_counts().await else {
            return;
        };
        let due = self.hops.feed(&counts, std::time::Instant::now());
        if due.is_empty() {
            return;
        }
        let trunks: Vec<String> = self
            .config
            .as_ref()
            .map(|cfg| cfg.local.trunk.clone())
            .unwrap_or_default();
        let links = self.links(Duration::from_secs(5)).await.unwrap_or_default();
        for (index, dropped) in due {
            let Some(link) = links.iter().find(|l| l.index == index) else {
                continue;
            };
            if trunks.contains(&link.name) {
                self.events.warn(format!(
                    "Trunk {}: {dropped} frame{} with a VLAN tag inside dropped as they would have left untagged (a sender in the untagged VLAN tried to reach a tagged one)",
                    link.name,
                    if dropped == 1 { "" } else { "s" }
                ));
            }
        }
    }

    /// The ICMP messages that would have lowered the path MTU of the box's
    /// ports below the floor ([`wanderlan_core::sys::nft_ip::PmtuGuard`]):
    /// where more were dropped, the paths to the peers are measured again
    /// (one that got narrower than the floor would be dropped too), at most
    /// once in [`PMTU_AGAIN`] ([`PmtuWatch`]).
    async fn watch_pmtu(&mut self) {
        let drops = match self.sys.pmtu_drops().await {
            Ok(drops) => drops,
            Err(e) => {
                debug!("{e}");
                return;
            }
        };
        if let Some(n) = self.pmtu.feed(drops, std::time::Instant::now()) {
            info!(
                "Dropped {n} ICMP message{} that would lower the path MTU below the measured paths; measuring the paths again",
                if n == 1 { "" } else { "s" }
            );
            self.generation += 1;
            self.publish();
        }
    }

    /// Keeps `links` as read now (`None`: forgets those kept), by a
    /// reconcile that started when the link watch's count was `generation`
    /// (`None`: not known, they are not kept beyond `max_age` for
    /// [`Self::links_watched`]).
    fn seed_links(&self, links: Option<Links>, generation: Option<u64>) {
        *self
            .links_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            links.map(|l| (Instant::now(), generation, l));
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
    /// path MTU, for the MSS until the path is measured), the names of
    /// these interfaces (the tunnel packets come in by them too), and the
    /// peers for which it is an Ethernet interface (their tunnels get a UDP
    /// checksum, see `TunnelSpec::udp_csum`; not through WireGuard, PPP or
    /// tun, whose interfaces carry IP packets, nor where the cards below it
    /// segment tunnel packets only without one: [`Self::outer_csum`]).
    async fn underlay(
        &self,
        cfg: &Config,
    ) -> (
        BTreeMap<SiteId, u16>,
        BTreeMap<SiteId, String>,
        BTreeSet<SiteId>,
    ) {
        let mut mtus = BTreeMap::new();
        let mut names = BTreeMap::new();
        let mut ether = BTreeSet::new();
        let by_index = self.tunnel_interfaces().await;
        if by_index.is_empty() {
            return (mtus, names, ether);
        }
        // (Those the last reconcile saw: an interface towards the peers
        // rarely changes. One they do not know yet, a VPN that came up, is
        // read now.)
        let Ok(mut links) = self.links(self.reconcile_interval).await else {
            return (mtus, names, ether);
        };
        if by_index
            .keys()
            .any(|index| !links.iter().any(|l| l.index == *index))
        {
            let Ok(now) = self.links(Duration::ZERO).await else {
                return (mtus, names, ether);
            };
            links = now;
        }
        for (index, peers) in by_index {
            let Some(link) = links.iter().find(|l| l.index == index) else {
                continue;
            };
            // An outer UDP checksum over Ethernet, unless it would take the
            // segmenting from the cards.
            let csum =
                link.link_type == wanderlan_core::sys::ARPHRD_ETHER && self.outer_csum(&link.name);
            for peer in peers {
                if cfg.network.site(peer).is_none() {
                    continue;
                }
                names.insert(peer, link.name.clone());
                if let Ok(mtu) = u16::try_from(link.mtu) {
                    mtus.insert(peer, mtu);
                }
                if csum {
                    ether.insert(peer);
                }
            }
        }
        (mtus, names, ether)
    }

    /// Whether the tunnels that leave by Ethernet interface `dev` carry an
    /// outer UDP checksum: not where the cards below it segment tunnel
    /// packets only without one ([`crate::offload::outer_csum`]), as read at
    /// most [`CARDS_TTL`] ago.
    fn outer_csum(&self, dev: &str) -> bool {
        let lock = || {
            self.csum_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        };
        if let Some((_, on)) = lock().get(dev).filter(|(at, _)| at.elapsed() < CARDS_TTL) {
            return *on;
        }
        let on = crate::offload::outer_csum(dev);
        let mut cache = lock();
        cache.retain(|_, (at, _)| at.elapsed() < CARDS_TTL);
        cache.insert(dev.to_string(), (Instant::now(), on));
        on
    }

    /// Interface index → the peers whose tunnel leaves through it, as the
    /// kernel routes the tunnel packets (including policy rules).
    async fn tunnel_interfaces(&self) -> BTreeMap<u32, Vec<SiteId>> {
        let mut out: BTreeMap<u32, Vec<SiteId>> = BTreeMap::new();
        let Some(cfg) = &self.config else {
            return out;
        };
        // As in desired::derive_in, only IPv6 binds a source. The IPv4
        // address in the network may belong to a router in front of us,
        // in which case a lookup from that address finds no interface.
        let own = self.own_address();
        // Once per address (the clients behind one NAT share it).
        let mut routes: BTreeMap<IpAddr, Option<u32>> = BTreeMap::new();
        for tunnel in topology::tunnels_for(&cfg.network, cfg.self_id()) {
            // (Where this box sends to it: its address, or the one set here.)
            let address = cfg.reach(tunnel.peer);
            let local = own.filter(|_| address.is_ipv6());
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
    async fn route(&self, address: IpAddr, local: Option<IpAddr>) -> Option<u32> {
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

    async fn vlan_traffic(&self, wanted: &api::VlanTrafficParams) -> Result<VlanTraffic, ApiError> {
        let links = self.links(KERNEL_TTL).await.map_err(api_err)?;
        let bridges = self.own_bridges(&links);
        let without: Vec<&str> = links
            .iter()
            .filter(|l| bridges.iter().any(|(i, _)| *i == l.index))
            .filter(|l| !matches!(l.kind, LinkKind::Bridge(o) if o.vlan_stats))
            .map(|l| l.name.as_str())
            .collect();
        let note = if bridges.is_empty() {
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
            .filter(|((port, vid), _)| {
                ports_of_ours.contains(port.as_str()) && wanted.vid.is_none_or(|v| v == *vid)
            })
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
            .filter(|t| wanted.peer.is_none() || t.peer == wanted.peer)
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

    /// The MAC table, with the IP addresses, names and vendors of the
    /// devices ([`crate::devices`]); a new name goes to `names.json`.
    async fn mac_table(&mut self) -> Result<Vec<MacEntry>, ApiError> {
        self.names_at = Instant::now();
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
        let fdb: Vec<(String, wanderlan_core::sys::observe::FdbEntry)> = fdb
            .into_iter()
            .filter(|e| !e.permanent && e.bridge.is_some_and(|b| bridges.contains(&b)))
            .map(|e| (name_of(e.port), e))
            .filter(|(port, _)| !self.is_foreign_tunnel(port))
            .collect();
        // What the programs learned, by port, VLAN and MAC, and the vendors:
        // the maps (thousands of entries, a syscall each) and the IEEE list
        // are read off the threads of the runtime.
        let net = self.sys.net.clone();
        let macs: Vec<[u8; 6]> = fdb.iter().map(|(_, e)| e.mac).collect();
        let (devices, vendors) = tokio::task::spawn_blocking(move || {
            (net.devices(), crate::devices::vendors(macs.iter()))
        })
        .await
        .map_err(api_err)?;
        let devices = devices.unwrap_or_else(|e| {
            debug!("{e}");
            Default::default()
        });
        // (A device by port, VLAN and MAC.)
        type At = (u32, u16, [u8; 6]);
        let mut ips: BTreeMap<At, Vec<(Duration, IpAddr)>> = BTreeMap::new();
        for n in devices.neighbours {
            ips.entry((n.ifindex, n.vid, n.mac))
                .or_default()
                .push((n.age, n.ip));
        }
        let mut asked: BTreeMap<At, (Duration, Option<String>)> = BTreeMap::new();
        for r in devices.requests {
            let key = (r.ifindex, r.vid, r.mac);
            if asked.get(&key).is_none_or(|(age, _)| r.age < *age) {
                asked.insert(key, (r.age, r.name));
            }
        }
        let present: BTreeMap<crate::devices::Device, Option<String>> = fdb
            .iter()
            .filter_map(|(_, e)| {
                let vid = e.vlan?;
                let name = asked
                    .get(&(e.port, vid, e.mac))
                    .and_then(|(_, n)| n.clone());
                Some(((vid, e.mac), name))
            })
            .collect();
        if self.names.update(&present, now_secs()) {
            let path = self.paths.names();
            let (to, names) = (path.clone(), self.names.clone());
            // (Up to `MAX_NAMES` of them, written and synced: not on the
            // threads of the runtime.)
            let saved = tokio::task::spawn_blocking(move || crate::devices::save(&to, &names))
                .await
                .map_err(anyhow::Error::from)
                .and_then(std::convert::identity);
            if let Err(e) = saved {
                self.error_once(format!(
                    "Cannot keep the names of the devices for the next start in {}: {e:#}",
                    path.display()
                ));
            }
        }
        let (fdb, total) = newest(fdb, api::MAC_TABLE_MAX, |(_, e)| e.age_secs());
        self.mac_table_total = total;
        let mut out: Vec<MacEntry> = fdb
            .into_iter()
            .map(|(port, e)| {
                let mut seen = e
                    .vlan
                    .and_then(|vid| ips.remove(&(e.port, vid, e.mac)))
                    .unwrap_or_default();
                seen.sort();
                MacEntry {
                    peer: self.config.as_ref().and_then(|c| {
                        topology::peer_of(&c.network, self.tag, &port)
                            .map(|s| c.network.label(s.id))
                    }),
                    mac: format_mac(&e.mac),
                    vlan: e.vlan,
                    port,
                    age_secs: e.age_secs(),
                    ips: seen.into_iter().map(|(_, ip)| ip.to_string()).collect(),
                    name: e
                        .vlan
                        .and_then(|vid| self.names.get(&(vid, e.mac)))
                        .map(str::to_string),
                    vendor: vendors.get(&[e.mac[0], e.mac[1], e.mac[2]]).cloned(),
                }
            })
            .collect();
        // The box itself, at the ports of its own interfaces.
        let boxes = self.box_status();
        for e in &mut out {
            if let Some(i) = boxes
                .iter()
                .find(|i| i.port == e.port && i.mac.as_ref() == Some(&e.mac))
            {
                e.name = Some("this box".into());
                e.ips = i
                    .addresses
                    .iter()
                    .map(|a| a.address.addr().to_string())
                    .collect();
            }
        }
        out.sort_by(|a, b| a.port.cmp(&b.port).then(a.mac.cmp(&b.mac)));
        Ok(out)
    }
}

/// The `max` newest of `entries` (`age`: seconds since an entry was last
/// updated, none: unknown, the oldest), and how many there were where that
/// is more.
fn newest<T>(
    mut entries: Vec<T>,
    max: usize,
    age: impl Fn(&T) -> Option<u64>,
) -> (Vec<T>, Option<usize>) {
    let total = entries.len();
    if total <= max {
        return (entries, None);
    }
    entries.select_nth_unstable_by_key(max, |e| age(e).unwrap_or(u64::MAX));
    entries.truncate(max);
    (entries, Some(total))
}

/// Whether the kernel can have the fast path of the local breakout, or why
/// not ([`wanderlan_core::sys::breakout::probe_fastpath`]): probed once per
/// run of the daemon, when a breakout first wants it.
static FASTPATH_PROBE: tokio::sync::OnceCell<Result<(), String>> =
    tokio::sync::OnceCell::const_new();

/// [`FASTPATH_PROBE`], probed now if it was not yet.
async fn fastpath_probe() -> &'static Result<(), String> {
    FASTPATH_PROBE
        .get_or_init(|| async {
            let probe = wanderlan_core::sys::breakout::probe_fastpath().await;
            if let Err(why) = &probe {
                info!(
                    "The local breakout takes no fast path: this kernel has no flowtables of nftables ({why})"
                );
            }
            probe
        })
        .await
}

/// Whether this box can hold the new connections of a strict breakout, or
/// why not ([`wanderlan_core::sys::fwcheck::probe_strict`]): probed once per
/// run of the daemon, when a breakout first wants it.
static STRICT_PROBE: tokio::sync::OnceCell<Result<(), String>> = tokio::sync::OnceCell::const_new();

/// [`STRICT_PROBE`], probed now if it was not yet.
async fn strict_probe() -> &'static Result<(), String> {
    STRICT_PROBE
        .get_or_init(|| async {
            let probe = wanderlan_core::sys::fwcheck::probe_strict().await;
            if let Err(why) = &probe {
                warn!(
                    "This box cannot hold new connections for check_mode \"strict\": such a breakout stays in the tunnel ({why})"
                );
            }
            probe
        })
        .await
}

/// The fast path of a breakout (`on`: it has it) as its status says it:
/// "on", or "off: " and why (the setting, the kernel, or not yet).
fn fastpath_status(on: bool, setting: config::Fastpath) -> String {
    if on {
        return "on".into();
    }
    match (setting, FASTPATH_PROBE.get()) {
        (config::Fastpath::Off, _) => "off: breakout_fastpath = \"off\"".into(),
        (_, Some(Err(why))) => format!(
            "off: this kernel has no flowtables of nftables (nf_flow_table_inet, nft_flow_offload): {why}"
        ),
        _ => "off: being set up".into(),
    }
}

/// The functions of wanderlan the kernel check at the start found missing
/// (`<function>: <what is missing>`) and its hints, once per run of the
/// daemon.
static KERNEL_MISSING: std::sync::OnceLock<(Vec<String>, Vec<String>)> = std::sync::OnceLock::new();

/// True for what the kernel check found missing for the encrypted tunnels
/// (an entry of [`KERNEL_MISSING`]): it matters only where this site has
/// encrypted tunnels.
fn wireguard_note(note: &str) -> bool {
    note.starts_with(wanderlan_core::kernel::WIREGUARD)
}

/// Checks the kernel once per run of the daemon: what is missing, as a
/// warning (with the modules), and for the status; each hint of the check
/// as a warning of its own. What the encrypted tunnels need only where
/// this site has some (`encrypted`).
fn check_kernel(encrypted: bool) -> Vec<String> {
    let mut first = false;
    let (missing, hints) = KERNEL_MISSING.get_or_init(|| {
        first = true;
        let report = wanderlan_core::kernel::report();
        let missing = report
            .functions
            .iter()
            // (No cake matters only with the setting shape: the status says it
            // then. Without flowtables the breakout works, its status says so;
            // without BBR the box keeps its TCP, which the status says too;
            // no fq: nothing paces the tunnels yet; the lane relay says why
            // it does not run itself, once, and at every encrypted tunnel;
            // a strict breakout says itself that it cannot hold anything.)
            .filter(|f| {
                f.verdict == wanderlan_core::kernel::Verdict::Missing
                    && f.name != wanderlan_core::kernel::SHAPER
                    && f.name != wanderlan_core::kernel::FASTPATH
                    && f.name != wanderlan_core::kernel::BBR
                    && f.name != wanderlan_core::kernel::PACER
                    && f.name != wanderlan_core::kernel::LANE_RELAY
                    && f.name != wanderlan_core::kernel::STRICT_CHECK
            })
            .map(|f| format!("{}: {}", f.name, f.text))
            .collect();
        (missing, report.hints)
    });
    if !first {
        return Vec::new();
    }
    let missing: Vec<&str> = missing
        .iter()
        .map(String::as_str)
        .filter(|m| encrypted || !wireguard_note(m))
        .collect();
    let lacks = (!missing.is_empty()).then(|| {
        format!(
            "The kernel lacks what wanderlan needs for: {} (see `wanderlan kernel`)",
            missing.join("; ")
        )
    });
    lacks.into_iter().chain(hints.iter().cloned()).collect()
}

/// What a gateway has for `upnp.json`: its ports and the MAC addresses of
/// their devices as it reported them last (none without ports), else what
/// it takes up (it did not report yet).
fn gateway_saved(
    target: &crate::upnp::Target,
    status: Option<&api::UpnpStatus>,
) -> Option<crate::upnp::Saved> {
    let Some(status) = status else {
        return target.restore.clone();
    };
    if status.mappings.is_empty() {
        return None;
    }
    Some(crate::upnp::Saved {
        id: target.id,
        mappings: status.mappings.clone(),
        macs: status
            .devices
            .iter()
            .filter_map(|d| Some((d.address.parse().ok()?, d.mac.clone()?)))
            .collect(),
    })
}

/// Plans the flushes that follow a topology change at `now`
/// ([`FOLLOW_UP_FLUSHES`]) beside those `planned`: of two within
/// [`FLUSHES_APART`] the later one. (A start changes the topology a few times
/// within a second or two, and each flush leaves a gap in what the bridges
/// know.)
fn follow_up(planned: &mut BTreeSet<Instant>, now: Instant) {
    planned.extend(FOLLOW_UP_FLUSHES.map(|d| now + d));
    let all = planned.clone();
    planned.retain(|at| {
        let after = (Bound::Excluded(*at), Bound::Unbounded);
        let next = all.range(after).next();
        next.is_none_or(|next| *next - *at >= FLUSHES_APART)
    });
}

/// The gateways of [`Controller::update_upnp`]: `with_upnp` the breakouts
/// with UPnP (router end, number), `list` the gateways that run from now
/// on (their uplink is there), `before` those that ran, `saved` what waits
/// for its gateway (`upnp.json`), `status` and `mappings` (those of the
/// rules, [`Runtime::upnp`]) what the gateways reported, at `now` (seconds
/// since the epoch).
///
/// A gateway that stops while its breakout keeps UPnP (its uplink missing
/// for the moment: a DHCP lease renewed) leaves its ports in `saved`, with
/// their ends: its gateway takes them up when the uplink is back, and
/// meanwhile they stay in `upnp.json` and in `mappings`, so that the rules
/// keep their connections then ([`still_open`]). They go with the UPnP of
/// their breakout, or when their end passed. A new gateway takes what
/// waits for it (once); one that runs keeps what it took. What `saved`
/// held at the start goes into the rules only with its gateway's report
/// (it checks the ports again).
///
/// True if what the rules take of `mappings` changed ([`rule_port`]).
///
/// [`still_open`]: wanderlan_core::sys::breakout::still_open
fn follow_upnp(
    with_upnp: &[(&str, u16)],
    before: &[crate::upnp::Target],
    list: &mut [crate::upnp::Target],
    saved: &mut crate::upnp::SavedAll,
    status: &mut BTreeMap<String, api::UpnpStatus>,
    mappings: &mut BTreeMap<u16, Vec<wanderlan_core::upnp::PortMapping>>,
    now: u64,
) -> bool {
    let rules = |mappings: &BTreeMap<u16, Vec<wanderlan_core::upnp::PortMapping>>| {
        mappings
            .iter()
            .flat_map(|(id, list)| list.iter().map(|m| (*id, rule_port(m))))
            .collect::<BTreeSet<_>>()
    };
    let taken = rules(mappings);
    let has_upnp = |router: &str, id: u16| with_upnp.contains(&(router, id));
    let same =
        |a: &crate::upnp::Target, b: &crate::upnp::Target| a.router == b.router && a.id == b.id;
    for gone in before {
        if !list.iter().any(|t| same(t, gone))
            && has_upnp(&gone.router, gone.id)
            && let Some(had) = gateway_saved(gone, status.get(&gone.router))
        {
            saved.insert(gone.router.clone(), had);
        }
    }
    saved.retain(|router, s| {
        s.mappings.retain(|m| m.expires.is_none_or(|end| end > now));
        has_upnp(router, s.id) && !s.mappings.is_empty()
    });
    // What a gateway takes up of what waited: no port a port forward (or
    // the box) has now, none of NAT-PMP where that is off now.
    let takes = |target: &crate::upnp::Target, m: &wanderlan_core::upnp::PortMapping| {
        !target.reserved.contains(&m.external)
            && (target.natpmp || m.via != wanderlan_core::upnp::Via::NatPmp)
    };
    for target in list.iter_mut() {
        target.restore = match before.iter().find(|t| same(t, target)) {
            // Its gateway runs: as it was (no change for it).
            Some(running) => running.restore.clone(),
            None => saved.remove(&target.router).map(|mut s| {
                s.mappings.retain(|m| takes(target, m));
                s
            }),
        };
    }
    // The rules: the ports of the gateways (of one that starts, what it
    // takes up: its report comes later), and of those that wait those
    // still waiting (what was read at the start goes into them only once
    // its gateway took it up).
    mappings.retain(|id, ports| {
        if let Some(target) = list.iter().find(|t| t.id == *id) {
            if !before.iter().any(|t| same(t, target)) {
                ports.retain(|m| takes(target, m));
            }
            return true;
        }
        let Some(waiting) = saved.values().find(|s| s.id == *id) else {
            return false;
        };
        ports.retain(|m| waiting.mappings.contains(m));
        !ports.is_empty()
    });
    status.retain(|router, _| list.iter().any(|t| t.router == *router));
    rules(mappings) != taken
}

/// What the rules take of a port of a gateway: a renewal (only `expires`)
/// changes none.
fn rule_port(
    m: &wanderlan_core::upnp::PortMapping,
) -> (wanderlan_core::upnp::Proto, u16, std::net::Ipv4Addr, u16) {
    (m.proto, m.external, m.client, m.port)
}

/// The WireGuard lanes of tunnel `name` for its pacer, lane 0 first (none:
/// a tunnel without lanes): each with its port on the wire at the lane
/// client, and whether it takes new flows.
fn pacer_lanes(
    desired: &desired::Desired,
    name: &str,
    endpoints: &BTreeMap<(SiteId, u8), u16>,
) -> Vec<crate::pacer::LaneFeed> {
    let Some(t) = desired
        .wireguard
        .iter()
        .flat_map(|w| &w.lane_tunnels)
        .find(|t| t.tunnel == name)
    else {
        return Vec::new();
    };
    (0..t.lanes)
        .map(|lane| crate::pacer::LaneFeed {
            lane,
            // The lane's port on the wire: at the lane client the one it
            // chose, at the lane server where the client's lane comes from
            // (a re-roll there is a new path both ways too).
            port: t
                .wire_ports
                .get(&lane)
                .or_else(|| endpoints.get(&(t.peer, lane)))
                .copied()
                .unwrap_or(0),
            live: lane == 0 || t.live.contains(&lane),
        })
        .collect()
}

/// The least time between two measurements of the paths that the drops of
/// the guard of the path MTU ask for ([`PmtuWatch`]).
const PMTU_AGAIN: Duration = Duration::from_secs(300);

/// The drops of the guard of the path MTU as the rounds read them: where
/// more were dropped, the paths are measured again, at most once in
/// [`PMTU_AGAIN`]; what is dropped meanwhile asks for the next one. A
/// forged message each round so costs a measurement every few minutes at
/// most.
#[derive(Debug, Default)]
struct PmtuWatch {
    /// The counters read last.
    seen: PmtuDrops,
    /// The drops since the last measurement asked for.
    pending: u64,
    /// When one was asked for last.
    asked: Option<std::time::Instant>,
}

impl PmtuWatch {
    /// The counters as read at `now` (written anew since the read before,
    /// or lower than then: they count from 0): the drops since the last
    /// measurement where the paths are to be measured again now.
    fn feed(&mut self, drops: PmtuDrops, now: std::time::Instant) -> Option<u64> {
        let new = if drops.written == self.seen.written {
            drops
                .dropped
                .checked_sub(self.seen.dropped)
                .unwrap_or(drops.dropped)
        } else {
            drops.dropped
        };
        self.seen = drops;
        self.pending = self.pending.saturating_add(new);
        if self.pending == 0
            || self
                .asked
                .is_some_and(|at| now.duration_since(at) < PMTU_AGAIN)
        {
            return None;
        }
        self.asked = Some(now);
        Some(std::mem::take(&mut self.pending))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn of_two_follow_up_flushes_close_together_the_later_one_is_made() {
        let start = Instant::now();
        let ms = |t| start + Duration::from_millis(t);
        let mut planned = BTreeSet::new();
        // The changes of a start: each forgets at once by itself.
        for t in [0, 300, 1100] {
            follow_up(&mut planned, ms(t));
        }
        assert_eq!(planned, [ms(11_100), ms(31_100)].into());
        // One long after them has its own, and none of theirs goes that is
        // not close to one of them.
        follow_up(&mut planned, ms(5_000));
        let all = [11_100, 15_000, 31_100, 35_000];
        assert_eq!(planned, all.map(ms).into());
        // The later one may be that of the earlier change.
        planned.remove(&ms(11_100));
        follow_up(&mut planned, ms(20_000));
        assert_eq!(planned, [15_000, 31_100, 35_000, 50_000].map(ms).into());
        // Changes in a row put them off only as long as they last.
        let mut planned = BTreeSet::new();
        for t in 0..20 {
            follow_up(&mut planned, ms(t * 1500));
        }
        assert_eq!(planned, [ms(28_500 + 10_000), ms(28_500 + 30_000)].into());
    }

    #[test]
    fn dropped_icmp_measures_the_paths_again_at_most_every_few_minutes() {
        let start = std::time::Instant::now();
        let mut watch = PmtuWatch::default();
        let drops = |dropped, written| PmtuDrops { dropped, written };
        assert_eq!(watch.feed(drops(0, 1), start), None, "nothing dropped");
        assert_eq!(watch.feed(drops(1, 1), start), Some(1));
        // One more each round (30 s): told only after the pause, with all
        // that came meanwhile.
        let mut asked = Vec::new();
        for round in 1..=12u64 {
            let at = start + Duration::from_secs(30 * round);
            asked.extend(watch.feed(drops(1 + round, 1), at).map(|n| (round, n)));
        }
        assert_eq!(asked, [(10, 10)]);
        // New rules count from 0, also where they passed the count before.
        let later = start + PMTU_AGAIN * 3;
        assert_eq!(watch.feed(drops(2, 1), later), Some(4));
        let later = later + PMTU_AGAIN;
        assert_eq!(watch.feed(drops(5, 2), later), Some(5));
    }

    /// Where the MAC table has more entries than an answer takes, it
    /// answers with the newest (an entry of unknown age counts as the
    /// oldest) and says how many there are.
    #[test]
    fn the_mac_table_answers_with_the_newest() {
        let ages = vec![Some(5), None, Some(1), Some(9), Some(3)];
        let (mut kept, total) = newest(ages.clone(), 3, |a| *a);
        kept.sort_unstable();
        assert_eq!(kept, [Some(1), Some(3), Some(5)]);
        assert_eq!(total, Some(5));
        assert_eq!(newest(ages.clone(), 5, |a| *a), (ages, None));
    }

    /// A lane set anew at the restart of its peer that has not shaken hands
    /// since (its first handshake came before the peer knew this site's key)
    /// is waited for and set anew for `SHAKE_FOR`; one that is no longer in
    /// its device is done with.
    #[test]
    fn a_lane_without_a_handshake_since_it_was_set_is_waited_for() {
        use std::time::SystemTime;
        let set = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let before = set - Duration::from_secs(30);
        let after = set + Duration::from_millis(5);
        let soon = Duration::from_secs(1);
        assert_eq!(shake_next(Some(None), set, soon), ShakeNext::Waits);
        // (A handshake of the session before: none since.)
        assert_eq!(shake_next(Some(Some(before)), set, soon), ShakeNext::Waits);
        assert_eq!(shake_next(Some(Some(after)), set, soon), ShakeNext::Shook);
        assert_eq!(shake_next(None, set, soon), ShakeNext::Done);
        // (A box that needs 4.5 s to put this site into its device: without
        // another try WireGuard's own came 5 s after the last.)
        let late = Duration::from_secs(9);
        assert_eq!(shake_next(Some(None), set, late), ShakeNext::Waits);
        assert_eq!(shake_next(Some(None), set, SHAKE_FOR), ShakeNext::Done);
        assert_eq!(
            shake_next(Some(Some(after)), set, SHAKE_FOR),
            ShakeNext::Shook
        );
    }

    /// A network without lanes so far (after a start they come after the
    /// tunnels) sets a new peer with those that changed: it waits for its
    /// first handshake all the same, so that it is set anew where the peer
    /// started at the same moment and did not know this site yet. A session
    /// that is there already stays.
    #[test]
    fn a_new_peer_of_a_network_without_lanes_waits_for_its_handshake() {
        use std::time::SystemTime;
        use wanderlan_core::desired::WgPeerSpec;
        let peer = SiteId::from_bytes([7; 32]);
        let spec = WgPeerSpec {
            tunnel: "vxx".into(),
            peer,
            peer_name: "hq".into(),
            set: wanderlan_core::sys::WgPeerSet {
                public_key: [3; 32],
                psk: WgSecret::from_bytes([4; 32]),
                endpoint: Some(SocketAddr::from(([192, 0, 2, 1], 51823))),
                keepalive: 25,
                inner: std::net::Ipv4Addr::new(198, 51, 100, 1),
                range: None,
            },
        };
        let set = |name: &str| Change::SetWgPeers {
            name: name.into(),
            upsert: vec![spec.clone()],
            remove: Vec::new(),
        };
        assert_eq!(peers_set(&[set("wlgx1"), set("wlgx")], "wlgx"), [peer]);
        assert!(peers_set(&[set("wlgx1")], "wlgx").is_empty());

        let wait = Shake::first(Instant::now());
        let soon = Duration::from_millis(300);
        assert_eq!(shake_next(Some(None), wait.after, soon), ShakeNext::Waits);
        let before = SystemTime::now() - Duration::from_secs(60);
        assert_eq!(
            shake_next(Some(Some(before)), wait.after, soon),
            ShakeNext::Shook
        );
    }

    /// A lane is set anew soon the first time, then at longer intervals, but
    /// never before the answer to its handshake can be there; many lanes are
    /// looked at less often.
    #[test]
    fn a_lane_is_not_set_anew_while_its_answer_may_be_on_its_way() {
        let waits = |rtt| [1, 2, 3, 4, 40].map(|n| shake_wait(rtt, n).as_millis());
        assert_eq!(waits(None), [200, 400, 800, 900, 900]);
        assert_eq!(waits(Some(20.0)), [200, 400, 800, 900, 900]);
        assert_eq!(waits(Some(150.0)), [300, 400, 800, 900, 900]);
        assert_eq!(waits(Some(1_200.0)), [2_400; 5]);
        assert_eq!(waits(Some(f64::NAN)), [200, 400, 800, 900, 900]);
        assert_eq!(
            [4, 100, 800].map(shake_look),
            [100, 100, 800].map(Duration::from_millis)
        );
    }

    /// The veths of the lane relay and of the detour of the split are
    /// wanderlan's in the list of interfaces: never a trunk, so that a
    /// join without `--trunk` finds the one trunk of the box beside them.
    #[test]
    fn the_veths_of_the_daemon_are_no_trunk() {
        let link = |index: u32, name: &str, alias: Option<&str>| wanderlan_core::sys::LinkState {
            index,
            name: name.into(),
            kind: LinkKind::Other("veth".into()),
            link_type: 1,
            alias: alias.map(str::to_string),
            master: None,
            admin_up: true,
            oper_up: true,
            mtu: 1500,
            isolated: None,
            traffic: api::Traffic::default(),
        };
        let detour = Some(wanderlan_core::sys::detour::ALIAS);
        let links = [
            link(2, "trunk0", None),
            link(3, "wlsum", detour),
            link(4, "wlsumb", detour),
            link(5, "wlr1", Some(wanderlan_core::relay::VETH_ALIAS)),
            link(6, "wlrest", Some(wanderlan_core::sys::bundle::ALIAS)),
        ];
        let list = interface_list(&links, &BTreeMap::new());
        let managed: Vec<_> = list
            .iter()
            .filter(|i| i.managed)
            .map(|i| i.name.as_str())
            .collect();
        assert_eq!(managed, ["wlsum", "wlsumb", "wlr1", "wlrest"]);
        assert!(
            list.iter()
                .filter(|i| i.is_trunk_candidate(&list))
                .map(|i| i.name.as_str())
                .eq(["trunk0"])
        );
    }

    /// Networks that do not end are waited for until one deadline for all,
    /// not one each: the stop stays below systemd's limit.
    #[tokio::test]
    async fn the_networks_that_do_not_stop_share_one_deadline() {
        let start = Instant::now();
        for name in ["a", "b", "c", "d"] {
            let mut task = tokio::spawn(async {
                tokio::time::sleep(Duration::from_secs(60)).await;
                anyhow::anyhow!("never")
            });
            stopped(name, &mut task, start, Duration::from_millis(200)).await;
        }
        assert!(start.elapsed() < Duration::from_millis(600));
    }

    /// A network that does not take its `Stopping` (busy) does not keep
    /// the one after it from its files: all are asked at once.
    #[tokio::test]
    async fn a_busy_network_does_not_keep_the_others_from_their_files() {
        let (busy, _never_read) = mpsc::channel::<Input>(1);
        let (idle, mut inputs) = mpsc::channel::<Input>(1);
        let kept = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let noted = kept.clone();
        tokio::spawn(async move {
            if let Some(Input::Stopping { done }) = inputs.recv().await
                && done.send(()).is_ok()
            {
                noted.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        });
        let start = Instant::now();
        let by = start + Duration::from_millis(300);
        keep_files([busy, idle].into_iter(), by).await;
        assert!(
            kept.load(std::sync::atomic::Ordering::SeqCst),
            "the second network was waited for"
        );
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    /// The daemon stops while the main loop removes the network "lab",
    /// whose controller answers the reset or not, and has not ended yet.
    async fn stopped_in_a_removal(answers: bool) {
        let sys = LinuxSystem::connect().unwrap();
        let shared = Shared {
            host: Host::new(
                sys.clone(),
                vec!["lab".into()],
                std::path::Path::new("/nonexistent/wl"),
            ),
            sys: sys.clone(),
            rates: Rates::default(),
            vlan_rates: VlanRates::default(),
            history: SharedHistory::default(),
            reconcile_interval: 30,
            pacer: crate::pacer::spawn(Err("a test".into()), None),
            limits: crate::sendlimit::spawn(sys.net.clone(), None),
            relay: None,
            upnp_claims: crate::upnp::Claims::default(),
        };
        let layout = Layout {
            config_dir: "/nonexistent/wl".into(),
            state_dir: "/nonexistent/wl".into(),
        };
        let (inputs, mut asked) = mpsc::channel::<Input>(1);
        tokio::spawn(async move {
            while let Some(input) = asked.recv().await {
                match input {
                    Input::Api { reply, .. } if answers => {
                        let _ = reply.send(to_value(&ResetReport::default()));
                    }
                    input => {
                        tokio::time::sleep(Duration::from_secs(60)).await;
                        drop(input);
                    }
                }
            }
        });
        // (Cannot be aborted: in the middle of something long.)
        let (end, busy) = std::sync::mpsc::channel::<()>();
        let (begins, begun) = oneshot::channel();
        let task = tokio::task::spawn_blocking(move || {
            let _ = begins.send(());
            let _ = busy.recv();
            anyhow::anyhow!("ended")
        });
        begun.await.unwrap();
        let mut networks = vec![NetworkHandle {
            name: "lab".into(),
            inputs: inputs.clone(),
            route: Route {
                name: "lab".into(),
                tag: '2',
                inputs,
                events: EventLog::new(),
                site: Arc::default(),
            },
            task,
        }];
        let (control_tx, mut control) = mpsc::channel(8);
        let registry = Registry::new(Vec::new(), control_tx.clone());
        let (reply, answer) = oneshot::channel();
        let name = "lab".to_string();
        control_tx
            .send(Control::Remove { name, reply })
            .await
            .unwrap();
        let mut sighup = signal(SignalKind::hangup()).unwrap();
        let start = Instant::now();
        let end_of_loop = serve(
            tokio::time::sleep(Duration::from_millis(200)),
            &mut sighup,
            &mut control,
            &mut [],
            &mut networks,
            &layout,
            &shared,
            &registry,
        );
        let end_of_loop = tokio::time::timeout(Duration::from_secs(2), end_of_loop).await;
        let took = start.elapsed();
        assert_eq!(end_of_loop, Ok(None), "answers: {answers}");
        assert!(took < Duration::from_secs(1), "{took:?}");
        // (The API: "the daemon is shutting down".)
        assert!(answer.await.is_err());
        // The stop waits for its controller.
        assert_eq!(networks.len(), 1, "answers: {answers}");
        assert!(!networks[0].task.is_finished());
        drop(end);
    }

    #[tokio::test]
    async fn the_stop_does_not_wait_for_the_removal_of_a_network() {
        for answers in [false, true] {
            stopped_in_a_removal(answers).await;
        }
    }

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
        // Also where the reason quotes what a control character is in (the
        // name a client sent): TOML takes none in a comment.
        let why = wanderlan_core::config::site_name_error("x\u{1b}[2J\ny").unwrap();
        let refused = sync::Refusal {
            reason: why,
            fingerprint: Some("ab".into()),
            at: std::time::Instant::now(),
        };
        let view = format!("{}[network]\nrevision = 4\n", refused.header());
        assert!(refusal(&view).is_some_and(|r| r.starts_with("site name \"x?[2J y\" may only")));
        assert_eq!(header(&view, REFUSED_FP_MARKER), Some("ab"));
        assert!(wanderlan_core::config::parse_network(&view).is_ok());
    }

    #[test]
    fn older_versions_skip_the_signatures_in_the_header() {
        use wanderlan_core::signed::{Name, Names, Record, Records, Unit};
        let network = config::parse_network(
            "[network]\nrevision = 4\nvlans = \"10\"\n\n[site.a]\naddress = \"10.0.0.1\"\n",
        )
        .unwrap()
        .network
        .unwrap();
        let mut records = Records::default();
        let me = Identity::from_secret([7; 32]);
        records.insert(Record::sign(&me, Unit::Network, 4, &network, &[1; 64]));
        let fp = "ab".repeat(32);
        let name = Name {
            server: me.id(),
            random: [5; wanderlan_core::signed::names::NAME_LEN],
        };
        // As this version sends it: a refusal first, the names of the
        // network, the signatures, the ancestry, the network.
        let wire = with_names(
            with_records(
                with_base(config::render_network(&network), &Ancestry::parse(&fp)),
                &records,
            ),
            &Names::from(name).header(None),
        );
        let text = format!("{REFUSED_MARKER}no\n{REFUSED_FP_MARKER}{fp}\n{wire}");
        assert!(text.contains("\n# wanderlan: sig 4 "), "{text}");
        // What an older version reads of it (with these functions, which
        // are unchanged): the refusal, the ancestry and the network, with
        // the same fingerprint.
        assert_eq!(refusal(&text), Some("no"));
        assert_eq!(header(&text, REFUSED_FP_MARKER), Some(fp.as_str()));
        assert_eq!(ancestry_of(&text).render(), fp);
        let read = config::parse_network(&text).unwrap().network.unwrap();
        assert_eq!(config::fingerprint(&read), config::fingerprint(&network));
        // This version reads the signatures and the names too.
        assert_eq!(Records::parse(&text), records);
        let mut names = Names::default();
        let peer = Identity::from_secret([8; 32]).id();
        assert!(names.learn_from_server(peer, me.id(), &text));
        assert_eq!(names, Names::from(name));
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

    /// The ports of a gateway whose uplink is missing for a moment wait for
    /// it (in the rules and in `upnp.json`) and go to its gateway when it
    /// is back; those whose end passed meanwhile go.
    #[test]
    fn the_ports_of_a_gateway_wait_for_its_uplink() {
        use wanderlan_core::upnp::{PortMapping, Proto, Via};
        let mapping = |external: u16, expires: Option<u64>| PortMapping {
            proto: Proto::Udp,
            external,
            client: "10.30.0.13".parse().unwrap(),
            port: 8080,
            description: "game".into(),
            expires,
            via: Via::Upnp,
        };
        let target = crate::upnp::Target {
            id: 30,
            vid: 30,
            router: "wlbo30".into(),
            mark: 0x5742_001e,
            uplink: "eth0".into(),
            address: None,
            gateway: None,
            reserved: BTreeSet::new(),
            seed: "site net 30".into(),
            natpmp: true,
            restore: None,
        };
        let with_upnp = [("wlbo30", 30)];
        let now = 1_000;
        let long = mapping(18080, Some(now + 600));
        let short = mapping(18081, Some(now + 5));
        let lasting = mapping(18082, None);
        let ports = vec![long.clone(), short.clone(), lasting.clone()];
        let mut saved = crate::upnp::SavedAll::new();
        let mut status = BTreeMap::from([(
            "wlbo30".to_string(),
            api::UpnpStatus {
                mappings: ports.clone(),
                devices: vec![api::UpnpDevice {
                    address: "10.30.0.13".into(),
                    mac: Some("52:54:00:00:00:13".into()),
                    missing_since: None,
                }],
                ..api::UpnpStatus::default()
            },
        )]);
        let mut mappings = BTreeMap::from([(30, ports.clone())]);
        // The uplink is missing: the gateway stops, its ports wait.
        assert!(!follow_upnp(
            &with_upnp,
            std::slice::from_ref(&target),
            &mut [],
            &mut saved,
            &mut status,
            &mut mappings,
            now,
        ));
        assert!(status.is_empty());
        assert_eq!(saved["wlbo30"].mappings, ports);
        assert_eq!(
            saved["wlbo30"].macs[&"10.30.0.13".parse::<std::net::Ipv4Addr>().unwrap()],
            "52:54:00:00:00:13"
        );
        assert_eq!(mappings[&30], ports, "the rules keep their connections");
        // Still missing, later: the port whose end passed goes.
        assert!(follow_upnp(
            &with_upnp,
            &[],
            &mut [],
            &mut saved,
            &mut status,
            &mut mappings,
            now + 10,
        ));
        let left = vec![long.clone(), lasting.clone()];
        assert_eq!(saved["wlbo30"].mappings, left);
        assert_eq!(mappings[&30], left);
        // It is back: its gateway takes them up (once), the rules keep them
        // until it reports; not the port a port forward took meanwhile,
        // which leaves the rules at once (its report changes nothing).
        let mut list = [crate::upnp::Target {
            reserved: BTreeSet::from([18082]),
            ..target.clone()
        }];
        assert!(follow_upnp(
            &with_upnp,
            &[],
            &mut list,
            &mut saved,
            &mut status,
            &mut mappings,
            now + 20,
        ));
        let left = vec![long.clone()];
        assert_eq!(list[0].restore.as_ref().unwrap().mappings, left);
        assert!(saved.is_empty());
        assert_eq!(mappings[&30], left);
        // Running: as it was.
        let before = list.clone();
        let mut again = [crate::upnp::Target {
            restore: None,
            ..before[0].clone()
        }];
        assert!(!follow_upnp(
            &with_upnp,
            &before,
            &mut again,
            &mut saved,
            &mut status,
            &mut mappings,
            now + 30,
        ));
        assert_eq!(again, before);
        // Missing again, and UPnP goes meanwhile: nothing waits any more.
        follow_upnp(
            &with_upnp,
            &before,
            &mut [],
            &mut saved,
            &mut status,
            &mut mappings,
            now + 40,
        );
        assert_eq!(saved["wlbo30"].mappings, left, "what it took up");
        follow_upnp(
            &[],
            &[],
            &mut [],
            &mut saved,
            &mut status,
            &mut mappings,
            now + 50,
        );
        assert!(saved.is_empty() && mappings.is_empty());
        // Read at the start, its uplink still missing: it waits, but the
        // rules get it only from its gateway (which checks it again).
        saved.insert(
            "wlbo30".into(),
            crate::upnp::Saved {
                id: 30,
                mappings: left.clone(),
                macs: BTreeMap::new(),
            },
        );
        follow_upnp(
            &with_upnp,
            &[],
            &mut [],
            &mut saved,
            &mut status,
            &mut mappings,
            now + 60,
        );
        assert_eq!(saved["wlbo30"].mappings, left);
        assert!(mappings.is_empty());
    }

    /// Network `name` of site1 with `vlans` on trunk0 (its own ports at
    /// `control`), as it derives its desired state.
    fn derived_on_trunk0(name: &str, tag: char, vlans: &str, control: u16) -> desired::Desired {
        on_trunk(name, tag, vlans, control, "trunk0").1
    }

    /// The guard and the reserved ports take the control and tunnel ports
    /// of every network of the box, not only those of the first one.
    #[test]
    fn the_guard_keeps_the_ports_of_every_network() {
        let home = derived_on_trunk0(api::DEFAULT_NETWORK, topology::DEFAULT_TAG, "20", 51820);
        let lab = derived_on_trunk0("lab", 'a', "60", 51830);
        let merged =
            wanderlan_core::merge::merge(&[(api::DEFAULT_NETWORK, &home), ("lab", &lab)]).unwrap();
        assert!(merged.has_ports("lab"));
        let binds = crate::guard::wanted(&merged).binds;
        for port in [home.control_port, home.tunnel_port] {
            assert!(binds.contains(&port), "home {port} in {binds:?}");
        }
        for port in [lab.control_port, lab.tunnel_port] {
            assert!(binds.contains(&port), "lab {port} in {binds:?}");
        }
    }

    /// The configuration of network `name` of site1 with `vlans` on
    /// `trunk` (its own ports at `control`), and its desired state.
    fn on_trunk(
        name: &str,
        tag: char,
        vlans: &str,
        control: u16,
        trunk: &str,
    ) -> (config::Config, desired::Desired) {
        let network = format!(
            "[network]\nrevision = 1\nvlans = \"{vlans}\"\n\n[site.site1]\naddress = \"10.100.1.10\"\ncontrol_port = {control}\n"
        );
        let cfg = match config::load(
            &network,
            &format!("self = \"site1\"\ntrunk = \"{trunk}\"\n"),
        )
        .map(|o| o.loaded)
        {
            Ok(Loaded::Configured(cfg)) => cfg,
            other => panic!("not a configuration: {other:?}"),
        };
        let scope = desired::Scope {
            tag,
            name: (name != api::DEFAULT_NETWORK).then(|| name.to_string()),
        };
        let desired = desired::derive_in(&scope, &cfg, &runtime());
        (cfg, desired)
    }

    /// A breakout of VLAN `vid` of the segment in `bridge` with the check
    /// and UPnP, out of eth0 for IPv4.
    fn breakout_spec(bridge: &str, vid: u16) -> wanderlan_core::sys::breakout::BreakoutSpec {
        wanderlan_core::sys::breakout::BreakoutSpec {
            bridge: bridge.into(),
            vid,
            id: vid,
            router: format!("wlbo{vid}"),
            port: format!("wlbp{vid}"),
            mac: [2, 0, 0, 0, 0, 1],
            trunks: vec!["trunk0".into()],
            untagged: Vec::new(),
            except: BTreeSet::new(),
            v4: Ok(wanderlan_core::sys::breakout::Egress::Main { dev: "eth0".into() }),
            v6: Err("a test".into()),
            sysctls: BTreeMap::new(),
            upnp: true,
            natpmp: true,
            mappings: Vec::new(),
            fastpath: false,
            public: true,
            forwards: Vec::new(),
            next_hops: Vec::new(),
            check: config::BreakoutCheck {
                mode: config::CheckMode::Firewall,
                ..config::BreakoutCheck::default()
            },
        }
    }

    /// A later network on the trunk port of the default network: its
    /// segment is in br0, its breakout there gets the breakout check and
    /// UPnP all the same (they compared br0 with the bridge of its own
    /// desired state, and never started).
    #[tokio::test]
    async fn a_breakout_in_the_bridge_of_an_earlier_network_is_checked_and_has_upnp() {
        let home = derived_on_trunk0(api::DEFAULT_NETWORK, topology::DEFAULT_TAG, "20", 51820);
        let mut lab = derived_on_trunk0("lab", 'a', "60", 51830);
        assert_eq!(home.trunks[0].bridge, "br0");
        assert_eq!(lab.trunks[0].bridge, "wl-trunk0");
        lab.breakout = vec![breakout_spec(&lab.trunks[0].bridge, 60)];
        let merged =
            wanderlan_core::merge::merge(&[(api::DEFAULT_NETWORK, &home), ("lab", &lab)]).unwrap();
        let applied = crate::host::Applied::placed(&merged, "lab", true);
        assert_eq!(applied.bridges, ["br0"]);

        let dir = std::env::temp_dir().join(format!("wl-shared-trunk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let paths = Paths::new(dir.join("etc"), dir.join("state"));
        let shared = Shared::for_tests();
        let (mut ctl, ..) = Controller::new("lab".into(), 'a', paths, &shared);
        // As the reconcile takes them.
        ctl.bridges = applied.bridges.clone();
        ctl.segments = applied.segments.clone();
        ctl.update_fwcheck(&lab, &applied.breakouts);
        ctl.update_upnp(&lab, &applied.breakouts);
        let checked: Vec<u16> = ctl.fwcheck.borrow().list.iter().map(|t| t.id).collect();
        let upnp: Vec<u16> = ctl.upnp.borrow().list.iter().map(|t| t.id).collect();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(checked, [60], "the breakout check");
        assert_eq!(upnp, [60], "UPnP");
    }

    /// The service of the breakout check has a new breakout before the
    /// reconcile makes it, and has taken it up when that begins; not where
    /// another network of the box breaks out too (whose run, the reconcile
    /// says).
    #[tokio::test]
    async fn the_breakout_check_is_ready_before_a_new_breakout() {
        let mut home = derived_on_trunk0(api::DEFAULT_NETWORK, topology::DEFAULT_TAG, "20", 51820);
        home.breakout = vec![breakout_spec(&home.trunks[0].bridge, 20)];
        let dir = std::env::temp_dir().join(format!("wl-check-ready-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let paths = Paths::new(dir.join("etc"), dir.join("state"));
        let shared = Shared::for_tests();
        let (mut ctl, ..) = Controller::new(
            api::DEFAULT_NETWORK.into(),
            topology::DEFAULT_TAG,
            paths,
            &shared,
        );
        let _ = std::fs::remove_dir_all(&dir);
        let ids = |t: &crate::fwcheck::Targets| t.list.iter().map(|t| t.id).collect::<Vec<_>>();
        shared.host.note_breakout("lab", true);
        ctl.ready_fwcheck(&home).await;
        assert!(ids(&ctl.fwcheck.borrow()).is_empty(), "lab breaks out");
        shared.host.note_breakout("lab", false);
        ctl.ready_fwcheck(&home).await;
        assert_eq!(ids(&ctl.fwcheck.borrow()), [20]);
        assert_eq!(ids(&ctl.fwcheck_taken.borrow()), [20], "taken up");
    }

    /// Strict → fast: the service has it as fast before the gate goes. Fast
    /// → strict: the gate is there before the service lets go of it.
    #[tokio::test]
    async fn the_gate_of_a_strict_breakout_stands_while_the_check_changes() {
        let mut home = derived_on_trunk0(api::DEFAULT_NETWORK, topology::DEFAULT_TAG, "20", 51820);
        home.breakout = vec![breakout_spec(&home.trunks[0].bridge, 20)];
        let dir = std::env::temp_dir().join(format!("wl-check-gate-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let paths = Paths::new(dir.join("etc"), dir.join("state"));
        let shared = Shared::for_tests();
        let (mut ctl, ..) = Controller::new(
            api::DEFAULT_NETWORK.into(),
            topology::DEFAULT_TAG,
            paths,
            &shared,
        );
        let _ = std::fs::remove_dir_all(&dir);
        let running = BTreeSet::from([20]);
        let strict = |ctl: &Controller| ctl.fwcheck.borrow().list[0].check.strict();
        let mut closed = home.clone();
        closed.breakout[0].check.pace = config::CheckPace::Strict;
        ctl.update_fwcheck(&home, &running);
        ctl.ready_fwcheck(&closed).await;
        assert!(!strict(&ctl), "before its gate is there");
        ctl.update_fwcheck(&closed, &running);
        assert!(strict(&ctl), "after it");
        ctl.ready_fwcheck(&home).await;
        assert!(!strict(&ctl), "before its gate goes");
    }

    /// The default network and lab break out VLAN 20 of trunks of their
    /// own: their routers have the same name (wlbo20), and the default
    /// network has the breakouts of the box. lab's status shows nothing of
    /// that router (its traffic, that it is ready), and its forwards are
    /// not in place: its breakout goes through the tunnel.
    #[tokio::test]
    async fn the_status_of_a_network_that_lost_its_breakouts_shows_nothing_of_another() {
        let (_, mut home) = on_trunk(
            api::DEFAULT_NETWORK,
            topology::DEFAULT_TAG,
            "20",
            51820,
            "trunk0",
        );
        let (cfg, mut lab) = on_trunk("lab", 'a', "20", 51830, "trunk1");
        home.breakout = vec![breakout_spec(&home.trunks[0].bridge, 20)];
        lab.breakout = vec![breakout_spec(&lab.trunks[0].bridge, 20)];
        assert_ne!(home.trunks[0].bridge, lab.trunks[0].bridge);
        let merged =
            wanderlan_core::merge::merge(&[(api::DEFAULT_NETWORK, &home), ("lab", &lab)]).unwrap();
        let applied = crate::host::Applied::placed(&merged, "lab", true);
        assert_eq!(
            applied.breakouts_lost_to.as_deref(),
            Some(api::DEFAULT_NETWORK)
        );

        let dir = std::env::temp_dir().join(format!("wl-lost-breakout-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let paths = Paths::new(dir.join("etc"), dir.join("state"));
        let shared = Shared::for_tests();
        let (mut ctl, ..) = Controller::new("lab".into(), 'a', paths, &shared);
        let _ = std::fs::remove_dir_all(&dir);
        // As the reconcile takes them.
        ctl.bridges = applied.bridges.clone();
        ctl.segments = applied.segments.clone();
        ctl.breakouts = Some(applied.breakouts.clone());
        ctl.breakouts_lost_to = applied.breakouts_lost_to.clone();
        // The router of the default network's breakout, in place.
        let router = wanderlan_core::sys::LinkState {
            index: 7,
            name: "wlbo20".into(),
            kind: wanderlan_core::sys::LinkKind::Other("veth".into()),
            link_type: 1,
            alias: None,
            master: Some(3),
            admin_up: true,
            oper_up: true,
            mtu: 1500,
            isolated: None,
            traffic: api::Traffic {
                rx_bytes: 5000,
                ..api::Traffic::default()
            },
        };
        let rates = BTreeMap::from([("wlbo20".to_string(), (1000, 2000))]);
        let status = ctl.breakout_status(&cfg, &lab, &[router], &|_| true, &rates, &[]);
        assert_eq!(status.len(), 1);
        let b = &status[0];
        assert!(!b.ready, "the router of the default network");
        assert_eq!(
            (b.rx_bps, b.tx_bps, b.traffic),
            (0, 0, api::Traffic::default())
        );
        assert_eq!(b.check, None);
        let why = "network \"default\" breaks out on this box (one network does at most)";
        for family in [&b.ipv4, &b.ipv6] {
            assert_eq!(
                (family.dev.as_deref(), family.reason.as_deref()),
                (None, Some(why))
            );
        }
        // In the words of what the network lost.
        assert_eq!(applied.conflicts, [format!("the local breakout: {why}")]);
        // Until the first reconcile, as before.
        ctl.breakouts = None;
        ctl.breakouts_lost_to = None;
        let status = ctl.breakout_status(&cfg, &lab, &[], &|_| true, &rates, &[]);
        assert!(status[0].ready);
        assert_eq!(status[0].rx_bps, 1000);
    }
}

#[cfg(test)]
mod older_tests {
    use super::*;

    /// Probes of an older version that say no version never make the
    /// version of a peer empty: anyone may send them from its address.
    #[tokio::test]
    async fn older_probes_without_a_version_never_make_the_version_empty() {
        let dir = std::env::temp_dir().join(format!("wl-older-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let paths = Paths::new(dir.join("etc"), dir.join("state"));
        let shared = Shared::for_tests();
        let (mut ctl, ..) = Controller::new("lab".into(), 'a', paths, &shared);
        let _ = std::fs::remove_dir_all(&dir);
        let (known, unknown) = (SiteId::from_bytes([9; 32]), SiteId::from_bytes([10; 32]));
        ctl.peer_version(known, "1.4.0 (e666b68)".into());
        ctl.peer_older(known, None);
        ctl.peer_older(unknown, None);
        let version = |ctl: &Controller, peer| ctl.runtime.peer_versions.get(&peer).cloned();
        assert_eq!(version(&ctl, known).as_deref(), Some("1.4.0 (e666b68)"));
        assert_eq!(version(&ctl, unknown), None);
        // One that says its version (with the tag of the peer's key) is
        // told.
        ctl.peer_older(unknown, Some("1.1.5 (c463aa1)".into()));
        assert_eq!(version(&ctl, unknown).as_deref(), Some("1.1.5 (c463aa1)"));
    }
}
