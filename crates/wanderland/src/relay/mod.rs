//! The lane relay: one TCP connection of a device through an encrypted
//! tunnel with lanes uses all of its WireGuard lanes. It runs on every box
//! that can (the gates below), without a setting.
//!
//! What it does. The box on the device's side (A) ends the device's
//! connection at once (B1 on the tunnel's VXLAN port diverts the SYN into
//! the relay's network namespace, whose listener answers it), carries it as
//! one MPTCP connection (a *leg*, one subflow per lane, routed by port) to
//! the box on the server's side (B), which connects on to the server with
//! the device's address and port. B answers A with a status before any
//! byte of the server; anything but OK resets the device's connection.
//! The payload stays in the kernel: socket → pipe → socket with
//! `splice(2)` ([`splice`]), never a `read` or `write` of it.
//!
//! The parts: the checks and the switch ([`start`]); the path manager's
//! endpoints and limits, the rules by port, the lane tables (each lane's
//! route follows the lanes that take flows: a lane that goes down rides
//! the next live one), the guards ([`setup`]); the legs, their listener and
//! a pool of warm legs per peer, which a split takes only with one subflow
//! on every lane (where none has, those with the most lanes serve,
//! degraded, while the pool looks for one)
//! ([`leg`]); the namespace, its veths and the
//! programs B1 to B4 ([`intercept`]); the splits ([`split`]); the send
//! caps of the legs, which keep them from filling the queue at the
//! bottleneck of the path ([`cap`]); the subflows for the status and the
//! caps' round trip floors ([`subflows`]). `wanderlan status` shows per
//! encrypted tunnel whether the relay is on and ready, the splits now and
//! since the start, the bytes each way, the legs' queue (throughput or
//! latency first; the tunnel's `relay_queue`, the box's or the default),
//! their cap, rate and round trip floor, and the subflows per lane
//! ([`Relay::status`]).
//! Start and stop go to the log at info, each split at debug
//! (`RUST_LOG=info,wanderland::relay=debug`).
//!
//! The unit of the package grants `CAP_SYS_ADMIN` for the daemon's start
//! (the namespace needs it once; the daemon drops it for good right
//! after, every thread of it) and lets it make a network and a mount
//! namespace (`RestrictNamespaces=net mnt`, `SystemCallFilter=mount`: a
//! `proc` of its own for the namespace's settings under
//! `ProtectKernelTunables=yes`). The environment of the daemon (a drop-in
//! of the service, `systemctl edit wanderland`) may change it:
//!
//! | Variable | Value |
//! |---|---|
//! | `WANDERLAN_LANE_RELAY` | unset or `1`: on where the box can; `0`: off, nothing of it is made (no maps, programs, namespace, endpoints, rules, guards), for a diagnosis |
//! | `WANDERLAN_LANE_RELAY_CC` | the congestion control of the legs (default `bbr` where the kernel has it, else `cubic`; one the kernel does not have: the default) |
//! | `WANDERLAN_LANE_RELAY_SNDBUF` | `SO_SNDBUF` of the legs in bytes (default 4 MiB; keep it a quarter of the other end's receive buffer or less) |
//! | `WANDERLAN_LANE_RELAY_RCVBUF` | `SO_RCVBUF` of the legs in bytes (default 32 MiB; less for a leg whose device takes nothing, where the box's TCP memory is little: [`memory`]) |
//! | `WANDERLAN_LANE_RELAY_NODELAY` | which relay sockets send at once (`TCP_NODELAY`) instead of with Nagle: `none`, `msk` (the legs), `lan` (default: the device's and the server's connections, whose endpoints would wait for a delayed ACK between two pieces of a message), `all` |
//! | `WANDERLAN_LANE_RELAY_PIPE` | bytes of each splice pipe (default 1 MiB) |
//! | `WANDERLAN_LANE_RELAY_POOL` | warm legs per peer, 1 to 8 (default: per peer the most splits begun within a second over the last 10 minutes, 2 to 8; 4 at the start) |
//! | `WANDERLAN_LANE_RELAY_SUBFLOWS` | the most subflows of a leg (1 to 16; default 8, from Linux 7.2 on 16) |
//! | `WANDERLAN_LANE_RELAY_PORTS` | the destination ports split (a comma list; default all) |
//! | `WANDERLAN_LANE_RELAY_QUEUE_MS` | the queue the legs to a peer may keep at the bottleneck of the path ([`cap`]; default 10 ms, latency first; `0`: no cap, the legs send from their buffer, throughput first); a tunnel's `relay_queue` in `local.toml` wins over it ([`PeerInput::queue_ms`]) |
//! | `WANDERLAN_LANE_RELAY_RESUME` | unset or `1`: after a short outage of the path, or of one lane, the legs go on at once ([`resume`]); `0`: when the kernel's timers run out |
//!
//! Gates ([`can_try`], [`gates`]; a box that fails one says why once in
//! its log, at info, and in the status of every encrypted tunnel, and
//! changes nothing): x86_64 or aarch64, `net.mptcp.enabled = 1`, the
//! in-kernel path manager (not the userspace one of `mptcpd`), the
//! namespace with all its settings (it needs `CAP_SYS_ADMIN` at the start:
//! not in a container without it), the path
//! manager answers with no endpoints of another that do more than
//! open subflows (NetworkManager's `subflow` ones are fine, `signal`,
//! `fullmesh` and newer flags are not), the programs load, the
//! interception and the splits start;
//! the peer answers the hello of a leg with OK (a box without the relay,
//! or of an older version, never does: nothing is split toward it; one
//! whose interception or splits do not run answers policy, one whose
//! blocks are not yet in its tunnel's programs busy). A box splits toward a
//! peer only while its own blocks are in place in the kernel, it has a
//! warm leg to the peer, and the peer did not refuse three splits in a
//! row lately. Only one network of a box relays: the first by name of
//! those with encrypted tunnels; only its tunnels offer the relay bit
//! (and so four lanes where nothing is set).
//!
//! Side effects on the whole box while a network has tunnels with lanes:
//! the path manager's signal endpoints (the inner address at the lane
//! ports; only while the box is the lane server of a peer:
//! [`NetInput::announces`]) are announced on every MPTCP connection of the
//! box, its limits
//! are raised (any other MPTCP user of the box may open more subflows) and
//! its resend time of announcements is a second; the gate refuses a box
//! that has endpoints of its own that do more than open subflows. Once no
//! network has tunnels with lanes and no leg is left (a reset, the last
//! tunnel gone), all of it goes again, the limits and the resend time
//! back ([`setup::Setup::settle`]). The relay's pipes (one per way of a
//! split while its bytes move) count for root's pipe pages (at most
//! [`splice::PIPE_BUDGET`] of them are made larger than the default). A device that floods SYNs through a ready tunnel
//! fills the relay listener's queue of its VLAN (no SYN cookies there) for
//! up to half a minute. Every TCP port is split, SSH too, unless
//! `WANDERLAN_LANE_RELAY_PORTS` names some.
//!
//! A restart or an update of the daemon resets every split connection (an
//! SSH session across the tunnel, a download) on both boxes: the splits
//! end with the process. It leaves nothing of the relay behind: the stop
//! removes everything; what a killed run left, `--cleanup` removes, which
//! the unit runs before every start and after every stop, and so does the
//! next start.
//!
//! Not done yet: the per-subflow pacing (`sock_ops`; the send caps stand
//! in for it);
//! keeping the splits over a restart of the daemon; IPv6 (the leg and the
//! devices' side are IPv4); ICMP of a split flow (not diverted: a smaller
//! MTU on the server's side, or an unreachable server, shows only as a
//! timeout); urgent data (a split
//! whose device sends it is reset); a lane that goes down at one end only
//! (the other end's subflow on it stalls until its lanes see it too, about
//! 12 s; MPTCP sends on the others); Pi and vendor kernels (the gates
//! switch it off there); a setting per tunnel.

mod again;
mod cap;
mod headers;
mod held;
mod intercept;
pub mod leg;
mod memory;
mod pm_events;
mod resume;
mod setup;
mod sock;
mod splice;
mod split;
mod subflows;
mod trips;

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use tokio::task::JoinHandle;
use tokio::time::Instant;
use tracing::{debug, info, trace, warn};
use wanderlan_core::api::RelayStatus;
use wanderlan_core::lanes::Role;
use wanderlan_core::relay::{self, Nodelay};
use wanderlan_core::sys::netlink::Netlink;
use wanderlan_core::sys::netlink_mptcp::{FLAG_BACKUP, FLAG_IMPLICIT, FLAG_SUBFLOW};
use wanderlan_core::sys::observe::{FdbEntry, ObserveOps as _};
use wanderlan_core::sys::{NetOps as _, SysResult};
use wanderlan_core::sys::{relay_hook, relay_net};

use crate::logging::log_change;
pub use cap::Worked;

pub use intercept::Segment;

/// How often the task applies what the networks fed.
pub const TICK: Duration = Duration::from_secs(1);
/// The least time from one reading of the bridges' FDBs that a learned MAC
/// asked for to the next one ([`Relay::learned`]), and how many times what
/// the last one took it is at least: a storm of new addresses costs the task
/// a tenth of its time at most, also with large tables on a small box.
const REREAD_GAP: Duration = Duration::from_millis(100);
const REREAD_SHARE: u32 = 10;
/// For so long after a flush of the bridges only that share counts, not the
/// time: the devices asked for then ([`again`]) come back one after the
/// other, and a connection to one that is back passes unsplit until it is
/// read.
const COME_BACK: Duration = Duration::from_secs(2);
/// How often the devices are kept for the next start, beside the stop
/// ([`again::Again::keep`]): for one after a crash. The first time a minute
/// after the start.
const KEEP_DEVICES: Duration = Duration::from_secs(600);
/// How often the round trip to a peer is measured where the caps of the
/// legs want it ([`cap`]): while they are busy.
const SAMPLE: Duration = Duration::from_millis(200);
/// A network's input that is not fed again within this is gone (its
/// tunnels went, it stopped). A network feeds every 5 s without lanes,
/// every second with them: a read of its links that fails now and then
/// does not move the claim.
const STALE: Duration = Duration::from_secs(30);
/// The record of what the relay added to the box (in the state
/// directory): what the cleanup removes after a run that ended without its
/// stop.
pub const RECORD: &str = "relay.json";
/// Where versions up to 1.5.0 kept the MACs their splits went to (in the
/// state directory): it goes at the start.
const DESTINATIONS: &str = "relay-destinations.json";
/// The file of what the legs' caps learned of each peer, for the start of
/// the next transfer after a restart ([`cap::Caps::keep_in`]).
pub const CAPS: &str = "relay-caps.json";

/// What a network gives the relay at every lanes tick.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetInput {
    /// The box's inner address in the network.
    pub own: Ipv4Addr,
    /// Reverse path filtering is strict on the lane devices
    /// ([`wanderlan_core::relay::rules`]).
    pub rp_strict: bool,
    /// The devices of the lanes: 0 the network's WireGuard device, 1 on
    /// its lane devices.
    pub devices: BTreeMap<u8, String>,
    /// The tunnels with lanes that relay (both ends run the relay there).
    pub peers: Vec<PeerInput>,
    /// The bridges of those tunnels (by index), for the interception.
    pub segments: BTreeMap<u32, Segment>,
    /// The tunnels with lanes that do not (by the inner address of the
    /// peer), and why: lanes set at an end stay without the relay.
    pub unrelayed: BTreeMap<Ipv4Addr, String>,
    /// The splits and legs each peer may have here (`relay_share` in
    /// `local.toml`); `None`: as many as the descriptors leave room for.
    pub share: Option<u32>,
    /// A server here has to answer to the MAC of the device that asked
    /// (`relay_mac_check` in `local.toml`).
    pub mac_check: bool,
    /// A connection that BBR would keep slow begins its congestion control
    /// anew (`relay_fresh_start` in `local.toml`).
    pub fresh_start: bool,
}

/// A tunnel with lanes, as the relay needs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerInput {
    /// The inner address of the peer.
    pub inner: Ipv4Addr,
    /// This box's part ([`Role::Client`]: it rejects the peer's joins).
    pub role: Role,
    /// The subflows of a leg to it, as both boxes reckon them: as many as the
    /// tunnel has lanes, at most what a leg of either can have
    /// ([`relay::subflows`]).
    pub subflows: u8,
    /// The lanes this box sends on now (lane 0 included;
    /// [`relay::lane_for`]): a change moves the subflows of running legs to
    /// other lanes.
    pub active: u8,
    /// What a test of the number of lanes needs of its legs now
    /// ([`cap::Caps::set_lanes`]).
    pub test: Option<crate::lanes::auto::Needs>,
    /// The lanes (beyond 0) that are live.
    pub live: BTreeSet<u8>,
    /// The MTU of the leg's routes ([`relay::leg_mtu`]), and that of each of
    /// the first subflows, whose packets may leave their MPTCP option at home
    /// ([`headers`]).
    pub mtu: u16,
    pub mtus: relay::LegMtus,
    /// The tunnel's ports on this box, where they are there: what the
    /// splits of the peer need at the server's side.
    pub tunnel: Option<TunnelPorts>,
    /// The queue allowance of the legs to the peer that its tunnel sets
    /// (`relay_queue` in `local.toml`; ms, 0: no cap); `None`: the box's
    /// ([`Settings::queue_ms`]).
    pub queue_ms: Option<u32>,
    /// The send limit of the tunnel now (bits/s; [`crate::sendlimit`]; 0:
    /// it knows no rate yet), where it has one: what the legs hold goes by
    /// it ([`cap::Caps::set_limits`]).
    /// The counters include traffic beside the legs.
    pub limit: Option<(u64, crate::sendlimit::Passed)>,
    /// The daemon's last probe of the peer that was answered: when, and its
    /// round trip (for the wait of the path without load, [`cap`]).
    pub probed: Option<(std::time::Instant, Duration)>,
    /// How often the probes saw the peer's daemon start
    /// ([`crate::probe::PeerProbe::starts`]): its legs of before are gone.
    pub starts: u32,
    /// Measures the same while the legs are busy.
    pub round_trips: Option<crate::probe::RoundTrips>,
}

/// What the legs to a peer did up to the last tick of the relay, for the law
/// of the tunnel's lanes ([`crate::lanes::auto`]): the counts run on from the
/// start, the difference of two says what was in between.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LaneLoad {
    /// When the tick looked.
    pub at: std::time::Instant,
    /// The bytes their subflows sent that the other box acknowledged, and
    /// those they sent once more.
    pub bytes: u64,
    pub again: u64,
    /// The fewest subflows of a connection that sent much of those of the
    /// last tick ([`subflows::Moved::spread`]).
    pub spread: u8,
    /// How long data waited for them, and whether the caps or a receiver are
    /// what held them back ([`cap::Worked`]).
    pub worked: Worked,
}

/// What the splits of one tunnel moved since the start
/// ([`Relay::tunnel_bytes`]): from this box's LAN to the peer (`out`) and
/// back (TCP payload).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TunnelBytes {
    /// The tunnel's VXLAN device.
    pub device: String,
    pub out: u64,
    pub back: u64,
}

/// A tunnel with lanes on this box: its bridge, its VXLAN device (by
/// index), the network VLANs it carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelPorts {
    pub bridge: u32,
    pub vx: u32,
    pub vlans: BTreeSet<u16>,
}

impl NetInput {
    /// Whether `next` sends on another number of lanes to a peer of both.
    fn sends_otherwise(&self, next: &Self) -> bool {
        self.own == next.own
            && self.peers.iter().any(|p| {
                let same = next.peers.iter().find(|n| n.inner == p.inner);
                same.is_some_and(|n| n.active != p.active)
            })
    }

    /// Whether it has a peer that `before` lacks, or that peer at another
    /// address of this box.
    fn has_more(&self, before: Option<&Self>) -> bool {
        let had = |p: &PeerInput| {
            before.is_some_and(|b| b.own == self.own && b.peers.iter().any(|q| q.inner == p.inner))
        };
        !self.peers.iter().all(had)
    }

    /// Whether `port` is the VXLAN port of one of its tunnels.
    fn has_port(&self, port: u32) -> bool {
        let of = |p: &PeerInput| p.tunnel.as_ref().is_some_and(|t| t.vx == port);
        self.peers.iter().any(of)
    }

    /// The device of lane `lane` (that of lane 0 where it has none).
    fn device(&self, lane: u8) -> String {
        self.devices
            .get(&lane)
            .or_else(|| self.devices.get(&0))
            .cloned()
            .unwrap_or_default()
    }

    /// The peers whose joins this box rejects: those it is the lane client
    /// of.
    fn clients_of(&self) -> BTreeSet<Ipv4Addr> {
        self.peers
            .iter()
            .filter(|p| p.role == Role::Client)
            .map(|p| p.inner)
            .collect()
    }

    /// This box announces the ports of its subflows on its legs: while it is
    /// the lane server of a peer, whose kernel joins there. The lane client
    /// resets what would join at its own ports, so its announcements only
    /// do harm: each reset lets the server's kernel announce the next lane
    /// at once, before the client's took the last one (it keeps one at a
    /// time), and a lane so dropped comes a second late.
    fn announces(&self) -> bool {
        self.peers.iter().any(|p| p.role == Role::Server)
    }

    /// The most subflows a leg of it has.
    fn subflows(&self) -> u8 {
        self.peers.iter().map(|p| p.subflows).max().unwrap_or(0)
    }

    /// What the guards need of its peers.
    fn guards(&self) -> relay::Guards {
        relay::Guards {
            clients_of: self.clients_of(),
            peers: self.peers.iter().map(|p| (p.inner, p.subflows)).collect(),
            announce: relay::subflows() > relay::SUBFLOWS_OLD,
        }
    }

    /// The routes of the tables of `subflows` subflows.
    fn routes(&self, subflows: u8) -> BTreeSet<relay::RelayRoute> {
        let peers: Vec<relay::LegPeer> = self
            .peers
            .iter()
            .map(|p| relay::LegPeer {
                inner: p.inner,
                active: p.active,
                live: p.live.clone(),
                mtu: p.mtu,
                mtus: p.mtus,
            })
            .collect();
        relay::routes(self.own, |l| self.device(l), &peers, subflows)
    }
}

/// The settings of a run (its environment).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settings {
    /// `TCP_NODELAY` on the legs and on the device's connections.
    pub nodelay: Nodelay,
    /// The bytes of a splice pipe.
    pub pipe: usize,
    /// The warm legs to each peer: as the environment sets them, or
    /// (`None`) per peer by its splits ([`relay::POOL_DEFAULT`]).
    pub pool: Option<usize>,
    /// The queue allowance of the legs' send caps (ms; 0: none): the
    /// box's, for the peers whose tunnels set none ([`PeerInput::queue_ms`]);
    /// [`relay::QUEUE_DEFAULT_MS`] where the environment sets none.
    pub queue_ms: u32,
    /// `queue_ms` is what the environment set ([`relay::QUEUE_ENV`]), not
    /// the default.
    pub queue_env: bool,
    /// The legs keep their TCP timestamps ([`relay::TIMESTAMPS_ENV`]).
    pub timestamps: bool,
    /// The devices' connections of IPv6 are split too (and the peer's
    /// taken): [`relay::IPV6_ENV`] is not `0` and, once the relay started,
    /// its namespace has IPv6 ([`relay_net::RelayNs::ipv6`]).
    pub ipv6: bool,
    /// After an outage of the path, or of one lane, the subflows go on at once
    /// ([`resume`]): [`relay::RESUME_ENV`] is not `0`.
    pub resume: bool,
}

impl Settings {
    /// The settings of the environment, or what is wrong with them.
    fn from_env() -> Result<Self, String> {
        Self::from_vars(|name| std::env::var(name).ok())
    }

    /// The settings of the variables `var` gives, or what is wrong with
    /// them.
    fn from_vars(var: impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        let nodelay = relay::nodelay(var(relay::NODELAY_ENV).as_deref())
            .map_err(|e| format!("{}: {e}", relay::NODELAY_ENV))?;
        let pipe = relay::pipe(var(relay::PIPE_ENV).as_deref())
            .map_err(|e| format!("{}: {e}", relay::PIPE_ENV))?;
        let pool = relay::pool(var(relay::POOL_ENV).as_deref())
            .map_err(|e| format!("{}: {e}", relay::POOL_ENV))?;
        let queue = var(relay::QUEUE_ENV);
        let queue_ms =
            relay::queue_ms(queue.as_deref()).map_err(|e| format!("{}: {e}", relay::QUEUE_ENV))?;
        let timestamps = relay::timestamps(var(relay::TIMESTAMPS_ENV).as_deref())
            .map_err(|e| format!("{}: {e}", relay::TIMESTAMPS_ENV))?;
        let ipv6 = relay::ipv6_switch(var(relay::IPV6_ENV).as_deref())
            .map_err(|e| format!("{}: {e}", relay::IPV6_ENV))?;
        let resume = relay::resume_switch(var(relay::RESUME_ENV).as_deref())
            .map_err(|e| format!("{}: {e}", relay::RESUME_ENV))?;
        Ok(Self {
            nodelay,
            pipe,
            pool,
            queue_ms,
            queue_env: queue.is_some_and(|q| !q.trim().is_empty()),
            timestamps,
            ipv6,
            resume,
        })
    }
}

/// The relay of a run, shared by the networks, its task and the stop.
#[derive(Clone)]
pub struct Relay {
    inner: Arc<Inner>,
}

struct Inner {
    net: Netlink,
    settings: Settings,
    /// The state directory, and the record there ([`RECORD`]).
    state_dir: PathBuf,
    record: PathBuf,
    /// What the networks fed last, with when.
    inputs: Mutex<Inputs>,
    /// The legs.
    legs: Arc<leg::Legs>,
    /// The splits, where the interception runs.
    splitter: Option<Arc<split::Splitter>>,
    /// What the relay put into the kernel (its task alone changes it).
    setup: tokio::sync::Mutex<setup::Setup>,
    /// The stop came: the task changes nothing any more.
    stopped: AtomicBool,
    /// The interception, where it runs ([`intercept`]), with its maps, the
    /// MACs that left their tunnels, and what it shares with the splits.
    intercept: tokio::sync::Mutex<Option<intercept::Intercept>>,
    maps: Arc<relay_hook::RelayMaps>,
    left: Arc<intercept::Left>,
    shared: Arc<intercept::Shared>,
    /// How often the peers with B1 changed: a network whose tunnels have
    /// lanes reconciles when it sees a new count.
    hooks: tokio::sync::watch::Sender<u64>,
    /// The legs' packets without the MPTCP option ([`headers`]).
    follow: Mutex<headers::Follow>,
    /// What the status shows, as the last tick left it.
    view: Mutex<View>,
    /// What the last tick took, and that a network sends on other lanes than
    /// that ([`Relay::feed`]): the subflows move at once.
    applied: Mutex<Option<NetInput>>,
    moves: tokio::sync::Notify,
    /// A bridge learned a MAC behind a tunnel ([`Relay::learned`]).
    learned: tokio::sync::Notify,
    /// When the bridges last forgot what they learned ([`Relay::flushing`]).
    flushed: tokio::sync::watch::Sender<Option<Instant>>,
    /// The veths of a network were made ([`Relay::settled`]).
    settled: tokio::sync::watch::Sender<bool>,
    /// Something a peer waits for: the next tick comes now ([`spawn`]).
    early: Arc<pm_events::Stir>,
}

/// What the status of the relay shows, as the last tick left it.
#[derive(Debug, Default)]
struct View {
    /// The network it serves, and the subflows of a leg to each of its peers.
    network: Option<String>,
    lanes: BTreeMap<Ipv4Addr, u8>,
    /// The peers whose tunnels split into it, and those ready now.
    hooked: BTreeSet<Ipv4Addr>,
    ready: BTreeSet<Ipv4Addr>,
    /// The subflows of the legs, and what they carried.
    subflows: subflows::Tally,
    carried: subflows::Carried,
    loads: BTreeMap<Ipv4Addr, LaneLoad>,
    /// Why they are not read (logged once until they are).
    subflows_told: Option<String>,
}

/// Why the relay does not run on this box (the status says it for every
/// encrypted tunnel).
static REFUSED: OnceLock<String> = OnceLock::new();

/// Why this box splits no connections of IPv6 where the relay runs
/// (`None`: it splits them; set once at the start).
static IPV6_OFF: OnceLock<Option<String>> = OnceLock::new();

/// This box splits the devices' connections of IPv6 (the relay started
/// with them): what its answers to the hellos of its peers say.
fn splits_ipv6() -> bool {
    matches!(IPV6_OFF.get(), Some(None))
}

/// The status of the relay for a tunnel to a peer of `network` (`None`:
/// none, as in a test without a start); `inner`: the peer's inner address
/// where the tunnel has lanes.
pub fn status(
    relay: Option<&Relay>,
    network: &str,
    inner: Option<Ipv4Addr>,
) -> Option<RelayStatus> {
    match relay {
        Some(r) => Some(r.status(network, inner)),
        None => REFUSED.get().map(|why| RelayStatus {
            why: Some(why.clone()),
            ..RelayStatus::default()
        }),
    }
}

#[derive(Debug, Default)]
struct Inputs {
    by_network: BTreeMap<String, (NetInput, Instant)>,
    /// The network the relay serves.
    claim: Option<String>,
    /// The networks with lanes it does not serve (logged once each).
    told: BTreeSet<String>,
}

/// The network the relay serves among `inputs` (fed within [`STALE`] of
/// `now`): the first by name. Every network with encrypted tunnels feeds,
/// with lanes or not, so the choice does not hang on which tunnel got its
/// lanes first: only the network it serves offers the relay bit
/// ([`Relay::serves`]), and with it more than one lane where nothing is
/// set.
fn claim(inputs: &BTreeMap<String, (NetInput, Instant)>, now: Instant) -> Option<String> {
    inputs
        .iter()
        .find(|(_, (_, at))| now.duration_since(*at) < STALE)
        .map(|(n, _)| n.clone())
}

/// Whether the relay serves `network`, one with encrypted tunnels, by
/// `inputs` ([`claim`]), else the network it serves: one that has not fed
/// yet counts as fed (a box with one network offers the relay bit from its
/// first offer on, not a lanes tick later).
fn serves(
    inputs: &BTreeMap<String, (NetInput, Instant)>,
    network: &str,
    now: Instant,
) -> Result<(), String> {
    match claim(inputs, now) {
        Some(n) if n.as_str() < network => Err(n),
        _ => Ok(()),
    }
}

impl Relay {
    fn inputs(&self) -> std::sync::MutexGuard<'_, Inputs> {
        self.inner
            .inputs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// What network `network` has for the relay now (`None`: nothing, no
    /// encrypted tunnels or no inner address; its tunnels with lanes may be
    /// none). Where it sends on another number of lanes to a peer than at
    /// the last tick, the subflows move now and not at the next one: what is
    /// measured with that number begins with this. A peer the last tick did
    /// not have gets its legs now too.
    pub fn feed(&self, network: &str, input: Option<NetInput>) {
        if let Some(input) = &input
            && let Some(applied) = self.applied().as_ref()
            && applied.sends_otherwise(input)
        {
            self.inner.moves.notify_one();
        }
        let more = input
            .as_ref()
            .is_some_and(|i| i.has_more(self.applied().as_ref()));
        let mut inputs = self.inputs();
        match input {
            Some(input) => {
                let now = Instant::now();
                inputs.by_network.insert(network.to_string(), (input, now));
                if more && claim(&inputs.by_network, now).as_deref() == Some(network) {
                    self.inner.early.now();
                }
            }
            None => {
                inputs.by_network.remove(network);
            }
        }
    }

    /// Whether the relay serves `network`, one with encrypted tunnels
    /// (`Ok`), else why not: the relay bit of `network`'s lane offers. As
    /// the networks fed it now (its task takes the same at its next tick).
    pub fn serves(&self, network: &str) -> Result<(), String> {
        serves(&self.inputs().by_network, network, Instant::now()).map_err(|n| {
            format!("the lane relay serves network \"{n}\" of this box, one network only")
        })
    }

    /// The network the relay serves ([`Self::serves`]): a network's lane
    /// offers follow it when it changes.
    pub fn claim(&self) -> Option<String> {
        claim(&self.inputs().by_network, Instant::now())
    }

    /// The input of the network the relay serves now, where it has tunnels
    /// that relay (else nothing of the relay is in the kernel).
    fn claimed(&self) -> Option<NetInput> {
        let now = Instant::now();
        let mut inputs = self.inputs();
        let next = claim(&inputs.by_network, now);
        if next != inputs.claim {
            match &next {
                Some(n) => info!("Lane relay: serves network \"{n}\""),
                None => info!("Lane relay: no network with encrypted tunnels"),
            }
            inputs.claim.clone_from(&next);
        }
        let others: Vec<String> = inputs
            .by_network
            .iter()
            .filter(|(n, (i, _))| {
                Some(*n) != next.as_ref() && !(i.peers.is_empty() && i.unrelayed.is_empty())
            })
            .map(|(n, _)| n.clone())
            .collect();
        for n in others {
            if inputs.told.insert(n.clone()) {
                warn!(
                    "Lane relay: network \"{n}\" has lanes too; the relay serves one network of the box only"
                );
            }
        }
        let next = next?;
        inputs
            .by_network
            .get(&next)
            .map(|(i, _)| i.clone())
            .filter(|i| !i.peers.is_empty())
    }

    fn applied(&self) -> std::sync::MutexGuard<'_, Option<NetInput>> {
        self.inner
            .applied
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The subflows on the lanes the network sends on now, all else as the
    /// last tick had it ([`Self::feed`]).
    async fn move_subflows(&self) {
        let Some(now) = self.claimed() else {
            return;
        };
        let mut setup = self.inner.setup.lock().await;
        if self.inner.stopped.load(Ordering::SeqCst) {
            return;
        }
        let input = {
            let mut applied = self.applied();
            let Some(input) = applied.as_mut().filter(|a| a.own == now.own) else {
                return;
            };
            for p in &mut input.peers {
                if let Some(next) = now.peers.iter().find(|n| n.inner == p.inner) {
                    p.active = next.active;
                }
            }
            input.clone()
        };
        setup
            .apply(&self.inner.net, &self.inner.record, Some(&input))
            .await;
    }

    /// Another program changed the firewall, and the reconcile put the table
    /// of the guards back: they are compared now and not within
    /// [`setup::CHECK_EVERY`]; where it `changed` a table of wanderlan, they
    /// are written anew (a chain may be there without its rules).
    pub async fn firewall_changed(&self, changed: bool) {
        let mut setup = self.inner.setup.lock().await;
        if self.inner.stopped.load(Ordering::SeqCst) {
            return;
        }
        let Some(input) = self.applied().clone() else {
            return;
        };
        setup.look_again(changed);
        setup
            .apply(&self.inner.net, &self.inner.record, Some(&input))
            .await;
    }

    /// The bridge learned a MAC at its tunnel port `port`: where the relay
    /// splits into that tunnel, the mirror of the FDBs is read again now and
    /// not at the next tick ([`intercept::Intercept::mirror`]). Until then a
    /// new connection to that MAC passes unsplit, and stays so to its end.
    /// This only wakes the task: what the mirror takes is what the bridges
    /// have when it reads them. (The kernel drops such events under load, and
    /// so does the watch: the tick reads the FDBs in any case.)
    pub fn learned(&self, port: u32) {
        if self.applied().as_ref().is_some_and(|i| i.has_port(port)) {
            self.inner.learned.notify_one();
        }
    }

    /// The bridge has the MAC of `key` behind the tunnel `at` now, or
    /// (`None`) at a port of this box or nowhere: it is not mirrored behind
    /// another one from now on.
    pub fn left(&self, key: relay_hook::FdbKey, at: Option<u32>) {
        self.inner.left.left(key, at, &*self.inner.maps);
    }

    /// Runs `flush`, which makes `bridges` forget what they learned, with
    /// nothing of them in the mirror from before it until after it: they
    /// flood a SYN then, also to a device that moved to a port of this box,
    /// and only that one is to answer. What is split already goes on. The
    /// devices it had there are asked for right after the flush ([`again`]),
    /// in a task of its own.
    pub async fn flushing(&self, bridges: &[u32], flush: impl Future<Output = ()>) {
        let mut intercept = self.inner.intercept.lock().await;
        let mirrored = intercept.as_mut().map(|i| i.flushing(bridges));
        flush.await;
        self.inner.flushed.send_replace(Some(Instant::now()));
        drop(intercept);
        let Some(mirrored) = mirrored else {
            return;
        };
        let inner = self.inner.clone();
        tokio::spawn(async move {
            let back = |key| inner.maps.fdb_of(key).is_ok_and(|vx| vx.is_some());
            inner.shared.again.ask(&inner.net, mirrored, back).await;
        });
    }

    /// Makes `bridges` forget the devices they learned that do not show
    /// from now on ([`again::CONFIRMED`]), in a task of its own: as after a
    /// flush now, what they have then is where it was seen since. Those
    /// behind the tunnels are asked, and one that answers stays known all
    /// along. Where the FDBs cannot be read all is flushed.
    pub fn confirm(&self, bridges: Vec<String>) {
        let relay = self.clone();
        tokio::spawn(async move {
            let (inner, began) = (&relay.inner, Instant::now());
            let of = bridges.iter().map(|b| crate::sockopt::ifindex(b));
            let of: Vec<u32> = of.collect();
            let intercept = inner.intercept.lock().await;
            let mirrored = intercept.as_ref().map(|i| i.mirrored(&of));
            drop(intercept);
            let asked = inner
                .shared
                .again
                .confirm(&inner.net, mirrored.unwrap_or_default(), began);
            let ((), ()) = tokio::join!(asked, tokio::time::sleep(again::CONFIRMED));
            if let Err(e) = relay.forget_unseen(&of, began).await {
                warn!("The bridges forget all they learned: {e}");
                let flush = async {
                    for (name, index) in bridges.iter().zip(&of) {
                        if let Err(e) = inner.net.flush_fdb(*index, name).await {
                            warn!("{e}");
                        }
                    }
                };
                relay.flushing(&of, flush).await;
            }
        });
    }

    /// The `bridges` forget what they learned and did not see since `began`.
    /// (As in [`Self::flushing`]: first the mirror, and no reading until the
    /// end.)
    async fn forget_unseen(&self, bridges: &[u32], began: Instant) -> SysResult<()> {
        let _still = self.inner.intercept.lock().await;
        let since = began.elapsed();
        let mut entries = self.inner.net.fdb().await?;
        let ours = |e: &FdbEntry| e.bridge.is_some_and(|b| bridges.contains(&b));
        entries.retain(|e| ours(e) && !e.permanent);
        let learned = entries.len();
        entries.retain(|e| again::unseen(e, since));
        for entry in &entries {
            if let Some(key) = again::key_of(entry) {
                self.left(key, None);
            }
            // (One that moved or went meanwhile is not there.)
            if let Err(e) = self.inner.net.forget_fdb(entry).await {
                trace!("{e}");
            }
        }
        debug!(
            "The bridges forgot {} of {learned} addresses that did not show for {} ms",
            entries.len(),
            since.as_millis()
        );
        Ok(())
    }

    /// The mirror of the FDBs read again between two ticks, all else as the
    /// last tick left it.
    async fn reread(&self) {
        let Some(input) = self.applied().clone() else {
            return;
        };
        let mut intercept = self.inner.intercept.lock().await;
        if self.inner.stopped.load(Ordering::SeqCst) {
            return;
        }
        if let Some(i) = intercept.as_mut() {
            i.mirror(&self.inner.net, Some(&input)).await;
        }
    }

    /// What the legs to the peer at `inner` did up to the last tick (`None`:
    /// the relay does not serve it, or their subflows were not read).
    pub fn lane_load(&self, inner: Ipv4Addr) -> Option<LaneLoad> {
        self.view().loads.get(&inner).copied()
    }

    /// One tick of its task: the kernel and the legs as the network it
    /// serves wants them. The splits of peers that go are reset first
    /// (before their routes); without splits no legs (a peer would split
    /// toward a box that cannot serve it). Without a network for a while
    /// and without legs, nothing of it stays in the kernel
    /// ([`setup::Setup::settle`], [`intercept::Intercept::withdraw`]).
    /// `early`: between two of the task, for a peer that is not ready; what
    /// measures from tick to tick is left to those.
    async fn tick(&self, early: bool) {
        let mut input = self.claimed();
        self.headers(input.as_mut());
        let mut setup = self.inner.setup.lock().await;
        if self.inner.stopped.load(Ordering::SeqCst) {
            return;
        }
        if let Some(s) = &self.inner.splitter {
            s.prune(input.as_ref()).await;
        }
        setup
            .apply(&self.inner.net, &self.inner.record, input.as_ref())
            .await;
        self.applied().clone_from(&input);
        let legs_input = input.as_ref().filter(|_| self.inner.splitter.is_some());
        let guarded = input.as_ref().is_some_and(|i| setup.guarded(i.own));
        self.inner
            .legs
            .tick(legs_input, self.inner.settings, guarded);
        let withdrawn = input.is_none()
            && setup
                .settle(&self.inner.net, &self.inner.record, subflows::legs_left)
                .await;
        drop(setup);
        // (The lock let go between: who waits for it gets it first.)
        while let Some(i) = self.inner.intercept.lock().await.as_mut() {
            if self.inner.stopped.load(Ordering::SeqCst)
                || !i.veths(&self.inner.net, input.as_ref()).await
            {
                break;
            }
            // (The programs of the tunnels come meanwhile.)
            if i.hook(input.as_ref(), |p| self.inner.legs.capable(p), true) {
                self.inner.hooks.send_modify(|n| *n += 1);
            }
        }
        let made = |i: &NetInput| i.segments.values().any(|s| !s.vlans.is_empty());
        if input.as_ref().is_some_and(made) {
            self.inner
                .settled
                .send_if_modified(|s| !std::mem::replace(s, true));
        }
        let mut intercept = self.inner.intercept.lock().await;
        if self.inner.stopped.load(Ordering::SeqCst) {
            return;
        }
        self.inner.legs.made(input.is_some());
        let mut peers = (BTreeSet::new(), BTreeSet::new());
        if let Some(i) = intercept.as_mut() {
            if withdrawn {
                i.withdraw();
            }
            let legs = &self.inner.legs;
            let splitter = self.inner.splitter.as_ref();
            let attached = relay::attached();
            let short = splitter.is_some_and(|s| s.short_of_fds());
            // (The box's TCP memory: where it is short, new connections go
            // the plain way, see `memory`.)
            let plain = memory::observe(memory::TcpMemory::now());
            let ready = |p: Ipv4Addr| {
                !short
                    && !plain
                    && attached.contains(&p)
                    && legs.ready(p)
                    && splitter.is_some_and(|s| !s.tripped(p) && !s.full(p))
            };
            let ipv6 = |p: Ipv4Addr| legs.takes_ipv6(p) == Some(true);
            if i.tick(
                &self.inner.net,
                input.as_ref(),
                |p| legs.capable(p),
                ready,
                ipv6,
            )
            .await
            {
                self.inner.hooks.send_modify(|n| *n += 1);
            }
            peers = i.peers();
        }
        drop(intercept);
        if early {
            return;
        }
        if let Some(s) = &self.inner.splitter {
            s.tick(input.as_ref());
        }
        let at = std::time::Instant::now();
        let (floors, rtts, carried, waiting) = self.observe(input.as_ref(), peers);
        let bytes = carried
            .as_ref()
            .map(|c| c.iter().map(|(peer, m)| (*peer, m.bytes)).collect());
        if let Some(s) = &self.inner.splitter {
            s.steer(&floors, &rtts, bytes, waiting);
        }
        self.load(at, carried.unwrap_or_default());
    }

    /// Adds what the subflows of each peer `carried` since the last tick, up
    /// to `at`, to its load.
    fn load(&self, at: std::time::Instant, carried: BTreeMap<Ipv4Addr, subflows::Moved>) {
        let splitter = self.inner.splitter.as_ref();
        let mut v = self.view();
        let before = std::mem::take(&mut v.loads);
        v.loads = carried
            .into_iter()
            .map(|(peer, moved)| {
                let (bytes, again) = before.get(&peer).map_or((0, 0), |l| (l.bytes, l.again));
                let load = LaneLoad {
                    at,
                    bytes: bytes.saturating_add(moved.bytes[0]),
                    again: again.saturating_add(moved.again),
                    spread: moved.spread,
                    worked: splitter.map(|s| s.worked(peer)).unwrap_or_default(),
                };
                (peer, load)
            })
            .collect();
    }

    /// The legs' packets without the MPTCP option ([`headers`]): the peers
    /// that take them to the reconcile, the MTU of the routes to each of
    /// `input` as their subflows are now, the warm legs from before it
    /// closed, the entries of closed subflows out of the table.
    fn headers(&self, input: Option<&mut NetInput>) {
        use wanderlan_core::sys::headers as core;
        let mut follow = self.follow();
        let missing = core::missing();
        let legs = &self.inner.legs;
        let asked: BTreeMap<Ipv4Addr, headers::Asked> = input
            .as_ref()
            .map(|i| {
                let asked = |p: &PeerInput| headers::Asked {
                    mtu: p.mtu,
                    takes: legs.takes_headers(p.inner),
                };
                i.peers.iter().map(|p| (p.inner, asked(p))).collect()
            })
            .unwrap_or_default();
        // (A peer that has not answered since the claim is not asked for
        // yet, one whose daemon started anew is until its answer: the
        // programs stay, its subflows say what they do.)
        let peers: BTreeSet<Ipv4Addr> = asked
            .iter()
            .filter(|(_, a)| missing.is_none() && a.takes == Some(true))
            .map(|(p, _)| *p)
            .collect();
        if core::set_peers(&peers) {
            self.inner.hooks.send_modify(|n| *n += 1);
        }
        let now = std::time::Instant::now();
        let maps = core::made_header_maps();
        let mut sample = match &input {
            Some(i) => follow.sample(i.own),
            None => headers::Sample::default(),
        };
        // (The programs know the ports of the first subflows only; those
        // above them go whole, over routes with an MTU of their own.)
        if let Some(sockets) = &mut sample.sockets {
            sockets.retain(|s| s.lane < relay::SUBFLOWS_OLD);
        }
        let set_mss = |peer, mss| {
            maps.as_ref().is_some_and(|m| match m.set_mss(peer, mss) {
                Ok(()) => true,
                Err(e) => {
                    debug!("Lane relay: the MSS of {peer} for the programs: {e}");
                    false
                }
            })
        };
        let mtus = follow.tick(
            now,
            &asked,
            &core::in_place(),
            missing.as_deref(),
            &sample,
            set_mss,
        );
        let stale = follow.stale(now, &sample);
        if !stale.is_empty() {
            legs.renew(&stale);
        }
        let Some(input) = input else {
            return;
        };
        for p in &mut input.peers {
            if let Some(mtus) = mtus.get(&p.inner) {
                p.mtus = *mtus;
            }
        }
        let own = input.own;
        for key in follow.sweep(now, sample.table.as_ref(), || subflows::any(own)) {
            if let Some(Err(e)) = maps.as_ref().map(|m| m.forget(key)) {
                debug!("Lane relay: an entry of the programs' table stays: {e}");
            }
        }
    }

    fn follow(&self) -> std::sync::MutexGuard<'_, headers::Follow> {
        self.inner
            .follow
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// What the status shows after a tick: the network, the peers, the
    /// subflows of the legs (a sample of the kernel's). Their round trip
    /// floors per peer and lane (µs), the round trips of those that send,
    /// what they carried per peer since the last tick (none where they are
    /// not read), and the peers with one that waits with a doubled timer.
    #[allow(clippy::type_complexity)]
    fn observe(
        &self,
        input: Option<&NetInput>,
        (hooked, ready): (BTreeSet<Ipv4Addr>, BTreeSet<Ipv4Addr>),
    ) -> (
        BTreeMap<(Ipv4Addr, u8), u32>,
        subflows::Rtts,
        Option<BTreeMap<Ipv4Addr, subflows::Moved>>,
        BTreeSet<Ipv4Addr>,
    ) {
        let mut waiting = BTreeSet::new();
        let mut floors = BTreeMap::new();
        let mut rtts = subflows::Rtts::new();
        let mut carried = None;
        let sample = input.map(|i| subflows::dump(i.own));
        if let (Some(i), Some(Ok(sample)), Some(s)) = (input, &sample, &self.inner.splitter) {
            s.lanes(i.own, sample);
        }
        let network = self.inputs().claim.clone();
        let mut v = self.view();
        v.network = network;
        v.lanes = input
            .map(|i| i.peers.iter().map(|p| (p.inner, p.subflows)).collect())
            .unwrap_or_default();
        v.hooked = hooked;
        v.ready = ready;
        match sample {
            Some(Ok(sample)) => {
                if v.subflows_told.take().is_some() {
                    debug!("Lane relay: the subflows of its legs are read again");
                }
                v.subflows.update(&sample);
                carried = Some(v.carried.since(&sample));
                floors = subflows::floors(&sample);
                rtts = subflows::sending(&sample);
                waiting = resume::waiting(&sample);
            }
            Some(Err(e)) => {
                let why = e.to_string();
                if v.subflows_told.as_ref() != Some(&why) {
                    warn!("Lane relay: the subflows of its legs are not read: {why}");
                    v.subflows_told = Some(why);
                }
            }
            None => v.subflows.update(&[]),
        }
        (floors, rtts, carried, waiting)
    }

    fn view(&self) -> std::sync::MutexGuard<'_, View> {
        self.inner
            .view
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The bytes the splits of each tunnel of the network it serves moved
    /// since the start, by the name of the tunnel's VXLAN device: a split
    /// connection does not pass the device's own counters, so the traffic
    /// of the tunnel counts them beside the device's ([`crate::stats`]).
    /// (The bridge's counters per VLAN of the device's port see them: the
    /// frames pass the bridge on their way to and from the port.)
    pub fn tunnel_bytes(&self) -> Vec<TunnelBytes> {
        let Some(splitter) = &self.inner.splitter else {
            return Vec::new();
        };
        let peers: Vec<(Ipv4Addr, u32)> = {
            let inputs = self.inputs();
            let Some((input, _)) = inputs.claim.as_ref().and_then(|n| inputs.by_network.get(n))
            else {
                return Vec::new();
            };
            input
                .peers
                .iter()
                .filter_map(|p| Some((p.inner, p.tunnel.as_ref()?.vx)))
                .collect()
        };
        peers
            .into_iter()
            .filter_map(|(inner, vx)| {
                let name = wanderlan_core::sys::clsact::name_of(vx)?;
                let count = splitter.count(inner);
                Some(TunnelBytes {
                    device: name,
                    out: count.out,
                    back: count.back,
                })
            })
            .collect()
    }

    /// The status of the relay for a tunnel to a peer of `network`
    /// (`inner`: the peer's inner address where the tunnel has lanes).
    pub fn status(&self, network: &str, inner: Option<Ipv4Addr>) -> RelayStatus {
        // (A tunnel with lanes that does not relay: why.)
        let unrelayed = inner.and_then(|p| {
            let inputs = self.inputs();
            let (input, _) = inputs.by_network.get(network)?;
            input.unrelayed.get(&p).cloned()
        });
        let v = self.view();
        let off = |why: String| RelayStatus {
            why: Some(why),
            ..RelayStatus::default()
        };
        match v.network.as_deref() {
            Some(n) if n == network => {}
            Some(n) => return off(format!("the relay serves network \"{n}\" of this box")),
            None => return off("the relay has not taken a network yet".into()),
        }
        let Some((peer, lanes)) = inner.and_then(|p| Some((p, *v.lanes.get(&p)?))) else {
            return off(unrelayed.unwrap_or_else(|| "the tunnel has one lane".into()));
        };
        let on = v.hooked.contains(&peer);
        let ready = v.ready.contains(&peer);
        let pool = self.inner.legs.pool_of(peer);
        let warm = pool.warm;
        let tripped = self
            .inner
            .splitter
            .as_ref()
            .is_some_and(|s| s.tripped(peer));
        let full = self.inner.splitter.as_ref().is_some_and(|s| s.full(peer));
        let degraded = pool.degraded.is_some();
        let why = if ready {
            pool.degraded.map(|d| format!("degraded: {d}"))
        } else if self.inner.splitter.is_none() {
            Some("this box does not split (see its log)".to_string())
        } else {
            Some(match pool.failed {
                _ if full => {
                    "as many connections with the peer as one may have at once (relay_share, here or there): new ones pass unsplit"
                        .to_string()
                }
                _ if tripped => "the peer refused the last splits: none for a while".to_string(),
                Some(f) if warm == 0 => format!("no leg to the peer: {f}"),
                _ if pool.lacking > 0 && pool.settled == 0 && !degraded => format!(
                    "warm legs lack a lane's subflow ({} in a row){}",
                    pool.lacking,
                    pool.next_dial
                        .map(|d| format!(", next in {} s", d.as_millis().div_ceil(1000)))
                        .unwrap_or_default()
                ),
                _ if warm == 0 => "no warm leg to the peer yet".to_string(),
                _ if pool.settled == 0 && !degraded => {
                    "no warm leg to the peer with a subflow on every lane yet".to_string()
                }
                _ if !on => "the tunnel's programs do not split yet".to_string(),
                _ if !relay::attached().contains(&peer) => {
                    "the tunnel's programs are not in place yet".to_string()
                }
                _ if memory::plain_now() => {
                    "the TCP memory of this box is short: new connections go the plain way"
                        .to_string()
                }
                _ => "not ready yet".to_string(),
            })
        };
        let count = self
            .inner
            .splitter
            .as_ref()
            .map(|s| s.count(peer))
            .unwrap_or_default();
        let caps = self.inner.splitter.as_ref().and_then(|s| s.caps(peer));
        let queue = self.inner.splitter.as_ref().map(|s| s.queue(peer));
        let outages = self
            .inner
            .splitter
            .as_ref()
            .map(|s| s.outages(peer))
            .unwrap_or_default();
        // IPv6: where this box splits it and the peer's hello said whether
        // it takes it.
        let (ipv6, ipv6_why) = match IPV6_OFF.get() {
            Some(Some(why)) => (Some(false), Some(format!("this box: {why}"))),
            _ => match self.inner.legs.takes_ipv6(peer) {
                Some(true) => (Some(true), None),
                Some(false) => (
                    Some(false),
                    Some("the peer does not take IPv6: 1.3.28 or older, or off there".into()),
                ),
                None => (None, None),
            },
        };
        let short = self.follow().state(peer);
        let mut on_lanes = v.subflows.lanes(peer, lanes);
        if let Some(short) = &short {
            for l in &mut on_lanes {
                // (Those above the first subflows go with it.)
                l.short = Some(short.lanes.get(usize::from(l.lane)) == Some(&true));
            }
        }
        RelayStatus {
            short: short.as_ref().map(|s| s.short),
            short_why: short.and_then(|s| s.why),
            // (The network's: the status of the tunnels adds them.)
            short_drops: 0,
            on,
            ready,
            why,
            active: count.active,
            splits: count.begun,
            failed: count.failed,
            tx_bytes: count.out,
            rx_bytes: count.back,
            warm: u64::try_from(warm).unwrap_or(u64::MAX),
            replaced: pool.replaced,
            capped: pool.capped,
            cap_bytes: caps.map(|c| c.cap),
            rate_bps: caps.map(|c| c.rate.saturating_mul(8)),
            rtt_floor_us: caps.map(|c| u64::from(c.rtt_us)),
            rtt_aim_us: caps.map(|c| u64::from(c.aim_us)),
            queue_ms: queue.map(|(ms, _)| ms),
            queue_set: queue.is_some_and(|(_, set)| set),
            queue_env: queue.is_some_and(|(_, set)| !set) && self.inner.settings.queue_env,
            lanes: on_lanes,
            ipv6,
            ipv6_why,
            past: self
                .inner
                .splitter
                .as_ref()
                .map(|s| s.past(peer))
                .unwrap_or_default(),
            ipv6_splits: count.v6,
            outages: outages.count,
            outage_ms: (outages.count > 0)
                .then(|| u64::try_from(outages.last.as_millis()).unwrap_or(u64::MAX)),
            memory: memory::state().map(|(m, plain, times)| {
                let (granted, budget, _) = memory::shared();
                wanderlan_core::api::RelayMemory {
                    used_bytes: m.used,
                    low_bytes: m.low,
                    granted_bytes: granted,
                    budget_bytes: budget,
                    plain,
                    plain_times: times,
                }
            }),
        }
    }

    /// How often the peers whose tunnels split connections into the relay
    /// changed (B1, [`wanderlan_core::relay::hooked`]): a network that sees
    /// a new count reconciles.
    pub fn hooks(&self) -> u64 {
        *self.inner.hooks.borrow()
    }

    /// Wakes a network at each new count of [`Self::hooks`].
    pub fn watch_hooks(&self) -> tokio::sync::watch::Receiver<u64> {
        self.inner.hooks.subscribe()
    }

    /// Until the relay has made what it needs in the kernel for a network
    /// (never where none has tunnels it serves).
    pub async fn settled(&self) {
        let mut settled = self.inner.settled.subscribe();
        let _ = settled.wait_for(|s| *s).await;
    }

    /// A network reconciled for a new count of [`Self::hooks`]: the relay
    /// goes on with it now.
    pub fn hooked(&self) {
        self.inner.early.now();
    }

    /// The devices behind the tunnels, kept for the next start ([`again`]).
    async fn keep_devices(&self) {
        let intercept = self.inner.intercept.lock().await;
        let Some(mirrored) = intercept.as_ref().map(intercept::Intercept::all_mirrored) else {
            return;
        };
        drop(intercept);
        let (net, dir) = (&self.inner.net, &self.inner.state_dir);
        self.inner.shared.again.keep(net, mirrored, dir).await;
    }

    /// At the stop: the legs closed, what the relay added to the kernel
    /// removed, the limits back.
    pub async fn stop(&self) {
        // (While the bridges and the tunnels are there.)
        self.keep_devices().await;
        self.inner.stopped.store(true, Ordering::SeqCst);
        // (After a tick that runs.) Every socket of a leg reset while its
        // routes and guards are there, then they go. (No peer sends packets
        // without the MPTCP option after that: their ranges and the programs
        // go at the next reconcile, of this daemon or the next.)
        wanderlan_core::sys::headers::set_peers(&BTreeSet::new());
        let mut setup = self.inner.setup.lock().await;
        if let Some(s) = &self.inner.splitter {
            s.prune(None).await;
            s.stop();
        }
        self.inner.legs.tick(None, self.inner.settings, false);
        // (The tasks of the accepted legs end with a reset meanwhile.)
        tokio::time::sleep(Duration::from_millis(200)).await;
        let _ = setup.remove(&self.inner.net, &self.inner.record).await;
        drop(setup);
        if let Some(i) = self.inner.intercept.lock().await.as_mut() {
            i.stop(&self.inner.net).await;
        }
        log_change!(
            "Lane relay: stopped, its splits reset, its endpoints, rules, routes, guards, veths and pins removed"
        );
    }
}

/// The relay does not run on this box: why, in the log (once; at info for
/// what the box lacks, a warning for a `value` of the environment that is
/// wrong) and in the status of every encrypted tunnel ("this box: …").
fn refuse(why: String, value: bool) -> Option<Relay> {
    if value {
        warn!("Lane relay: off on this box: {why}");
    } else {
        info!("Lane relay: off on this box: {why}");
    }
    let _ = REFUSED.set(format!("this box: {why}"));
    None
}

/// At the start of the daemon (before the networks make their programs):
/// the relay where the box can run it and [`relay::ENV`] is not `0`; else
/// why not in the log (once) and nothing. A box that will refuse touches
/// nothing: the namespace it could not make, and what it can tell without
/// one, come first.
pub async fn start(net: &Netlink, state_dir: &Path) -> Option<Relay> {
    match relay::switch(std::env::var(relay::ENV).ok().as_deref()) {
        Ok(true) => {}
        Ok(false) => return refuse(format!("{}=0", relay::ENV), false),
        Err(e) => return refuse(e, true),
    }
    if let Err(e) = can_try() {
        return refuse(e, false);
    }
    let ns_ipv6 = match relay_net::started() {
        Some(Ok(ns)) => ns.ipv6(),
        Some(Err(e)) => return refuse(e.clone(), false),
        None => return refuse("the relay's network namespace was not made".into(), false),
    };
    let mut settings = match Settings::from_env() {
        Ok(s) => s,
        Err(e) => return refuse(e, true),
    };
    // (Why IPv6 is not split, for the status; none where it is.)
    let ipv6_off = if !settings.ipv6 {
        Some(format!("{}=0 here", relay::IPV6_ENV))
    } else if !ns_ipv6 {
        Some("no IPv6 in this box's relay namespace".to_string())
    } else {
        None
    };
    settings.ipv6 = ipv6_off.is_none();
    let _ = IPV6_OFF.set(ipv6_off);
    let most = match relay::most_subflows(
        wanderlan_core::kernel::running(),
        std::env::var(relay::SUBFLOWS_ENV).ok().as_deref(),
    ) {
        Ok(most) => announced(most).await,
        Err(e) => return refuse(e, true),
    };
    match leg_cc(std::env::var(relay::CC_ENV).ok().as_deref()) {
        Ok(cc) => relay::set_leg_cc(cc),
        Err(e) => return refuse(e, false),
    }
    let buffers = relay::leg_buffer(
        relay::SNDBUF_ENV,
        std::env::var(relay::SNDBUF_ENV).ok().as_deref(),
        relay::LEG_SNDBUF,
    )
    .and_then(|send| {
        relay::leg_buffer(
            relay::RCVBUF_ENV,
            std::env::var(relay::RCVBUF_ENV).ok().as_deref(),
            relay::LEG_RCVBUF,
        )
        .map(|receive| (send, receive))
    });
    match buffers {
        Ok((send, receive)) => relay::set_leg_buffers(send, receive),
        Err(e) => return refuse(e, true),
    }
    // (The budget of the splits' receive buffers, before the first.)
    memory::observe(memory::TcpMemory::now());
    let record = state_dir.join(RECORD);
    // What a run left that ended without its stop (and no cleanup ran).
    setup::cleanup(net, &record).await;
    let _ = std::fs::remove_file(state_dir.join(DESTINATIONS));
    if let Err(e) = gates(net).await {
        return refuse(e, false);
    }
    let intercept = match intercept::Intercept::start(net, settings.ipv6).await {
        Ok(i) => i,
        Err(e) => {
            cleanup(net, state_dir).await;
            return refuse(format!("no interception: {e}"), false);
        }
    };
    let legs = Arc::new(leg::Legs::new());
    let early = legs.stir();
    // (A split that waits for a leg looks again at each event of the path
    // manager, else every 10 ms.)
    let events = match net.pm_events_group().await {
        Ok(Some(group)) => legs.watch_events(group).map_err(|e| e.to_string()),
        Ok(None) => Err("the kernel has no group of them".into()),
        Err(e) => Err(e.to_string()),
    };
    if let Err(e) = events {
        debug!("Lane relay: no events of the path manager: {e}");
    }
    let splitter =
        match split::Splitter::start(&intercept, legs.clone(), settings, state_dir.join(CAPS)) {
            Ok(s) => s,
            Err(e) => {
                cleanup(net, state_dir).await;
                return refuse(format!("no splits: {e}"), false);
            }
        };
    relay::set_subflows(most);
    relay::set_on();
    info!(
        "Lane relay: on: TCP {} through the tunnels with lanes rides one MPTCP connection over all lanes where both boxes run the relay (legs at port {} of the inner address, lanes at {}-{}{}, up to {} subflows; congestion control {}, buffers {} bytes to send and {} to receive, {}, Nagle off on {}, pipes of {} bytes, {})",
        match IPV6_OFF.get().and_then(Option::as_ref) {
            None => "of IPv4 and IPv6".to_string(),
            Some(why) => format!("of IPv4 ({why})"),
        },
        relay::PORT_FIRST,
        relay::PORTS[1],
        relay::PORT_LAST,
        if most > relay::SUBFLOWS_OLD {
            format!(
                " and {}-{}",
                relay::PORT_RANGES[1].0,
                relay::PORT_RANGES[1].1
            )
        } else {
            String::new()
        },
        most,
        relay::leg_cc(),
        relay::leg_buffers().0,
        relay::leg_buffers().1,
        match settings.queue_ms {
            0 => "send buffers not capped where a tunnel sets no relay queue".to_string(),
            q => format!(
                "send buffers capped at rate × round trip floor + {q} ms where a tunnel sets no relay queue"
            ),
        },
        match (settings.nodelay.msk, settings.nodelay.lan) {
            (false, false) => "none",
            (true, false) => "the legs",
            (false, true) => "the connections in the LANs",
            (true, true) => "all",
        },
        settings.pipe,
        match settings.pool {
            Some(n) => format!("{n} warm legs per peer"),
            None => format!(
                "warm legs per peer as many as its splits begin within a second, {} to {}",
                relay::POOL_MIN,
                relay::POOL_MAX
            ),
        },
    );
    let ((_, maps), left) = (intercept.kernel(), intercept.left());
    let shared = intercept.shared();
    shared.again.restore(state_dir);
    Some(Relay {
        inner: Arc::new(Inner {
            state_dir: state_dir.to_path_buf(),
            net: net.clone(),
            settings,
            record,
            inputs: Mutex::default(),
            legs,
            splitter: Some(splitter),
            setup: tokio::sync::Mutex::new(setup::Setup::new(settings.timestamps)),
            stopped: AtomicBool::new(false),
            intercept: tokio::sync::Mutex::new(Some(intercept)),
            maps,
            left,
            shared,
            hooks: tokio::sync::watch::Sender::new(0),
            follow: Mutex::default(),
            view: Mutex::default(),
            applied: Mutex::default(),
            moves: tokio::sync::Notify::new(),
            learned: tokio::sync::Notify::new(),
            flushed: tokio::sync::watch::Sender::new(None),
            settled: tokio::sync::watch::Sender::new(false),
            early,
        }),
    })
}

/// The most subflows of a leg: `most`, but no more than older versions have
/// where nftables cannot tell what the kernel announces to a peer
/// ([`relay::nft_announce_check`]).
async fn announced(most: u8) -> u8 {
    if most <= relay::SUBFLOWS_OLD {
        return most;
    }
    let what = "try the guard of the lane relay's announcements";
    let script = relay::nft_announce_check();
    match wanderlan_core::sys::nft_ip::check_relay(what, &script).await {
        Ok(()) => most,
        Err(e) => {
            info!(
                "Lane relay: its connections have {} subflows at most, however many lanes there are: {e}",
                relay::SUBFLOWS_OLD
            );
            relay::SUBFLOWS_OLD
        }
    }
}

/// The congestion control of the legs: the one [`relay::CC_ENV`] names
/// where the kernel has it, else the first of [`relay::LEG_CC`] it has
/// (a name that is wrong, or one the kernel lacks, warns). An error where
/// it has none of them.
fn leg_cc(value: Option<&str>) -> Result<String, String> {
    let named = relay::cc(value).unwrap_or_else(|e| {
        warn!("Lane relay: {e}; its legs take the default");
        None
    });
    if let Some(cc) = named {
        match sock::probe_cc(&cc) {
            Ok(()) => return Ok(cc),
            Err(e) => warn!(
                "Lane relay: {}={cc}: the kernel has no such congestion control ({e}); its legs take the default",
                relay::CC_ENV
            ),
        }
    }
    relay::LEG_CC
        .iter()
        .find(|cc| sock::probe_cc(cc).is_ok())
        .map(|cc| (*cc).to_string())
        .ok_or_else(|| {
            format!(
                "the kernel has none of the congestion controls {} for the relay's legs",
                relay::LEG_CC.join(", ")
            )
        })
}

/// Where the kernel says which MPTCP path manager runs: its name (6.15
/// on), its type before (0 the kernel's, 1 the userspace one of
/// `mptcpd`). Neither there: the kernel's.
const PATH_MANAGER: &str = "/proc/sys/net/mptcp/path_manager";
const PM_TYPE: &str = "/proc/sys/net/mptcp/pm_type";

/// What the box lacks for the relay that shows before anything is made
/// (the daemon asks before it makes the relay's namespace): x86_64 or
/// aarch64, MPTCP on, the kernel's path manager (the relay's signal
/// endpoints are its; the userspace one ignores them).
pub fn can_try() -> Result<(), String> {
    if !cfg!(any(target_arch = "x86_64", target_arch = "aarch64")) {
        return Err(format!(
            "{}, the relay runs on x86_64 and aarch64 only",
            std::env::consts::ARCH
        ));
    }
    let enabled = std::fs::read_to_string("/proc/sys/net/mptcp/enabled")
        .map_err(|e| format!("MPTCP is not there (net.mptcp.enabled: {e})"))?;
    if enabled.trim() != "1" {
        return Err("MPTCP is off (net.mptcp.enabled = 0)".into());
    }
    let read = |path: &str| std::fs::read_to_string(path).ok();
    path_manager(read(PATH_MANAGER).as_deref(), read(PM_TYPE).as_deref())
}

/// Whether the path manager that `path_manager` and `pm_type` (the files,
/// where they are there) name is the kernel's.
fn path_manager(name: Option<&str>, kind: Option<&str>) -> Result<(), String> {
    match (name.map(str::trim), kind.map(str::trim)) {
        (Some("kernel"), _) | (None, None | Some("0")) => Ok(()),
        (Some(other), _) => Err(format!(
            "the MPTCP path manager is \"{other}\" (net.mptcp.path_manager), the relay needs the kernel's"
        )),
        (None, Some(other)) => Err(format!(
            "the MPTCP path manager is the userspace one (net.mptcp.pm_type = {other}), the relay needs the kernel's"
        )),
    }
}

/// What the box lacks for the relay, if anything.
async fn gates(net: &Netlink) -> Result<(), String> {
    can_try()?;
    sock::mptcp_socket().map_err(|e| format!("no MPTCP socket: {e}"))?;
    net.pm_limits()
        .await
        .map_err(|e| format!("the MPTCP path manager does not answer: {e}"))?;
    let endpoints = net
        .pm_endpoints()
        .await
        .map_err(|e| format!("the MPTCP endpoints cannot be read: {e}"))?;
    // NetworkManager adds an endpoint that opens subflows (`subflow`) for
    // each address by default. Such a subflow of a leg starts from that
    // address: the relay's guard refuses it where it would leave outside
    // WireGuard (bound to its device, or from any address but an inner
    // one), so it never carries data. Every other flag (one announced to
    // every connection, `signal`; one meshed with every address of the
    // peer, `fullmesh`; those of newer kernels) could add paths outside the
    // tunnel to each leg: only `subflow`, `backup` and `implicit` pass.
    let (blocking, other): (Vec<_>, Vec<_>) = endpoints
        .iter()
        .partition(|e| e.flags & !(FLAG_SUBFLOW | FLAG_BACKUP | FLAG_IMPLICIT) != 0);
    if !blocking.is_empty() {
        return Err(format!(
            "MPTCP endpoints of its own do more than open subflows ({})",
            blocking
                .iter()
                .map(|e| e.addr.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if !other.is_empty() {
        info!(
            "Lane relay: the box's own MPTCP endpoints ({}) only open subflows; the guard refuses those of the legs",
            other
                .iter()
                .map(|e| e.addr.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    Ok(())
}

/// When the FDBs are read between the ticks: at once where a MAC was
/// learned, but [`REREAD_GAP`] and [`REREAD_SHARE`] after such a reading at
/// the earliest (for [`COME_BACK`] after a flush only the latter).
#[derive(Debug)]
struct Rereads {
    /// A MAC was learned that no reading has yet.
    due: bool,
    /// When the last reading for one began, and how long it took.
    last: Option<(Instant, Duration)>,
    /// When the bridges were flushed last.
    flushed: tokio::sync::watch::Receiver<Option<Instant>>,
}

impl Rereads {
    fn new(flushed: &tokio::sync::watch::Sender<Option<Instant>>) -> Self {
        Self {
            due: false,
            last: None,
            flushed: flushed.subscribe(),
        }
    }

    /// Not before (none: at once).
    fn after(&self) -> Option<Instant> {
        let (began, took) = self.last?;
        let share = took * REREAD_SHARE;
        let quick = |flush: Instant| began < flush + COME_BACK;
        Some(match *self.flushed.borrow() {
            Some(flush) if quick(flush) => began + share,
            _ => began + share.max(REREAD_GAP),
        })
    }

    /// Waits until they are to be read (a wait given up forgets nothing).
    async fn wait(&mut self, learned: &tokio::sync::Notify) {
        if !self.due {
            learned.notified().await;
            self.due = true;
        }
        while let Some(after) = self.after().filter(|after| *after > Instant::now()) {
            tokio::select! {
                () = tokio::time::sleep_until(after) => {}
                // (A flush meanwhile: sooner. Its end is that of the relay.)
                Ok(()) = self.flushed.changed() => {}
            }
        }
    }

    /// They are read now, which has every MAC learned up to here (also those
    /// told while a reading waited for its time).
    fn begin(&mut self, learned: &tokio::sync::Notify) {
        self.due = false;
        std::pin::pin!(learned.notified()).enable();
    }

    /// They were read for a learned MAC, from `began` to `now`.
    fn read(&mut self, began: Instant, now: Instant) {
        self.last = Some((began, now.saturating_duration_since(began)));
    }
}

/// The task of the relay (it never ends).
pub fn spawn(relay: Relay) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(TICK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut sample = tokio::time::interval(SAMPLE);
        sample.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut rereads = Rereads::new(&relay.inner.flushed);
        // (The early ticks keep their gap: no flush makes a peer ready.)
        let unflushed = tokio::sync::watch::Sender::new(None);
        let (early, mut soon) = (relay.inner.early.clone(), Rereads::new(&unflushed));
        let first = Instant::now() + Duration::from_secs(60);
        let mut keep = tokio::time::interval_at(first, KEEP_DEVICES);
        keep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            let sampled = relay.inner.splitter.as_ref().filter(|s| s.samples());
            tokio::select! {
                _ = tick.tick() => {
                    rereads.begin(&relay.inner.learned);
                    soon.begin(early.task());
                    relay.tick(false).await;
                }
                () = soon.wait(early.task()) => {
                    rereads.begin(&relay.inner.learned);
                    soon.begin(early.task());
                    relay.tick(true).await;
                    let now = Instant::now();
                    soon.read(now, now);
                }
                () = rereads.wait(&relay.inner.learned) => {
                    let began = Instant::now();
                    rereads.begin(&relay.inner.learned);
                    relay.reread().await;
                    rereads.read(began, Instant::now());
                }
                () = relay.inner.moves.notified() => relay.move_subflows().await,
                _ = keep.tick() => {
                    let relay = relay.clone();
                    tokio::spawn(async move { relay.keep_devices().await });
                }
                _ = sample.tick(), if sampled.is_some() => {
                    if let Some(splitter) = sampled {
                        splitter.sample();
                    }
                }
            }
        }
    })
}

/// The cleanup after a run (`wanderland --cleanup`): what the record says
/// the relay added goes (also without the variable: a run that had it).
pub async fn cleanup(net: &Netlink, state_dir: &Path) {
    setup::cleanup(net, &state_dir.join(RECORD)).await;
    intercept::cleanup(net).await;
    let _ = std::fs::remove_file(state_dir.join(DESTINATIONS));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(peers: usize) -> NetInput {
        NetInput {
            own: Ipv4Addr::new(240, 0, 0, 1),
            rp_strict: false,
            devices: [(0, "wlgx".into()), (1, "wlgx1".into())].into(),
            peers: (0..peers)
                .map(|i| PeerInput {
                    inner: Ipv4Addr::new(240, 0, 0, 10 + u8::try_from(i).unwrap()),
                    role: if i == 0 { Role::Client } else { Role::Server },
                    subflows: 3,
                    active: 3,
                    test: None,
                    live: [1].into(),
                    mtu: 1420,
                    mtus: [1420; 4],
                    tunnel: None,
                    queue_ms: None,
                    limit: None,
                    probed: None,
                    starts: 0,
                    round_trips: None,
                })
                .collect(),
            segments: BTreeMap::new(),
            unrelayed: BTreeMap::new(),
            share: None,
            mac_check: true,
            fresh_start: true,
        }
    }

    /// The turns of the relay's task ([`spawn`]) for `time`, where each
    /// reading of the FDBs takes `took`: when those of the ticks and those
    /// for a learned MAC began.
    async fn turns(
        learned: &tokio::sync::Notify,
        flushed: &tokio::sync::watch::Sender<Option<Instant>>,
        took: Duration,
        time: Duration,
    ) -> (Vec<Duration>, Vec<Duration>) {
        let start = Instant::now();
        let mut tick = tokio::time::interval(TICK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // (Another turn that gives up the wait again and again.)
        let mut other = tokio::time::interval(Duration::from_millis(7));
        let mut rereads = Rereads::new(flushed);
        let (mut ticks, mut between) = (Vec::new(), Vec::new());
        while start.elapsed() < time {
            tokio::select! {
                _ = tick.tick() => {
                    rereads.begin(learned);
                    ticks.push(start.elapsed());
                    tokio::time::sleep(took).await;
                }
                () = rereads.wait(learned) => {
                    let began = Instant::now();
                    rereads.begin(learned);
                    between.push(start.elapsed());
                    tokio::time::sleep(took).await;
                    rereads.read(began, Instant::now());
                }
                _ = other.tick() => {}
            }
        }
        (ticks, between)
    }

    #[tokio::test(start_paused = true)]
    async fn a_learned_mac_is_read_at_once_and_one_right_after_it_a_gap_later() {
        let ms = Duration::from_millis;
        let learned = tokio::sync::Notify::new();
        let macs = async {
            tokio::time::sleep(ms(300)).await;
            learned.notify_one();
            // One more while that reading runs, and many before the next.
            for _ in 0..20 {
                tokio::time::sleep(ms(1)).await;
                learned.notify_one();
            }
            // One while the tick reads: after it.
            tokio::time::sleep_until(Instant::now() + ms(681)).await;
            learned.notify_one();
        };
        let never = tokio::sync::watch::Sender::new(None);
        let turns = turns(&learned, &never, ms(2), ms(1900));
        let ((ticks, between), ()) = tokio::join!(turns, macs);
        assert_eq!(ticks, [ms(0), ms(1000)]);
        assert_eq!(between, [ms(300), ms(400), ms(1002)]);
    }

    #[tokio::test(start_paused = true)]
    async fn devices_that_come_back_after_a_flush_are_read_one_by_one() {
        let ms = Duration::from_millis;
        let learned = tokio::sync::Notify::new();
        let flushed = tokio::sync::watch::Sender::new(None);
        let start = Instant::now();
        let at = |t| tokio::time::sleep_until(start + ms(t));
        let macs = async {
            at(300).await;
            learned.notify_one();
            // One that waits for the gap when the flush comes: at once then.
            at(320).await;
            learned.notify_one();
            at(330).await;
            flushed.send_replace(Some(Instant::now()));
            // The answers, one each 30 ms; the last two within the share of
            // the one before.
            for t in [360, 390, 420, 425] {
                at(t).await;
                learned.notify_one();
            }
            // Long after the flush the gap holds again.
            for t in [2400, 2430] {
                at(t).await;
                learned.notify_one();
            }
        };
        let turns = turns(&learned, &flushed, ms(2), ms(2800));
        let ((_, between), ()) = tokio::join!(turns, macs);
        let want = [300, 330, 360, 390, 420, 440, 2400, 2500];
        assert_eq!(between, want.map(ms));
    }

    #[tokio::test(start_paused = true)]
    async fn a_mac_whose_event_was_lost_waits_for_the_tick_alone() {
        let ms = Duration::from_millis;
        let learned = tokio::sync::Notify::new();
        let never = tokio::sync::watch::Sender::new(None);
        let (ticks, between) = turns(&learned, &never, ms(2), ms(3500)).await;
        assert_eq!(ticks, [ms(0), ms(1000), ms(2000), ms(3000)]);
        assert!(between.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn a_storm_of_learned_macs_leaves_the_task_its_ticks() {
        let ms = Duration::from_millis;
        // A small table, and one whose reading takes 50 ms; and the small one
        // with a flush at the start: a tenth of the time for 2 s.
        for (took, most, flush) in [(ms(1), 100, false), (ms(50), 20, false), (ms(1), 280, true)] {
            let learned = tokio::sync::Notify::new();
            let flushed = tokio::sync::watch::Sender::new(flush.then(Instant::now));
            let storm = async {
                loop {
                    learned.notify_one();
                    tokio::time::sleep(Duration::from_micros(100)).await;
                }
            };
            let (ticks, between) = tokio::select! {
                t = turns(&learned, &flushed, took, ms(10_000)) => t,
                () = storm => unreachable!(),
            };
            assert!(ticks.len() >= 10, "{took:?}: {ticks:?}");
            let late = ticks.windows(2).map(|w| w[1] - w[0]).max().unwrap();
            assert!(late <= TICK + took + ms(1), "{took:?}: {ticks:?}");
            // (The peers stay ready for new splits.)
            assert!(late < intercept::READY_FOR);
            let n = between.len();
            assert!((most / 2..=most + 1).contains(&n), "{took:?}: {n}");
        }
    }

    #[test]
    fn only_a_peer_the_last_tick_did_not_have_calls_the_next_one() {
        let one = input(1);
        assert!(one.has_more(None));
        assert!(!one.has_more(Some(&one)));
        assert!(!one.has_more(Some(&input(2))), "one less waits");
        assert!(input(2).has_more(Some(&one)));
        assert!(!input(0).has_more(None), "no lanes yet");
        let moved = NetInput {
            own: Ipv4Addr::new(240, 0, 0, 2),
            ..input(1)
        };
        assert!(moved.has_more(Some(&one)));
    }

    #[test]
    fn only_a_mac_at_a_tunnel_of_the_relay_wakes_it() {
        let mut input = input(2);
        assert!(!input.has_port(11));
        input.peers[1].tunnel = Some(TunnelPorts {
            bridge: 10,
            vx: 11,
            vlans: [20].into(),
        });
        assert!(input.has_port(11));
        assert!(!input.has_port(10) && !input.has_port(12));
    }

    #[test]
    fn the_relay_serves_the_first_network_by_name_with_lanes_or_not() {
        let now = Instant::now();
        let mut inputs = BTreeMap::new();
        assert_eq!(claim(&inputs, now), None);
        inputs.insert("c".to_string(), (input(2), now));
        assert_eq!(claim(&inputs, now).as_deref(), Some("c"));
        // One that sorts first takes it, without tunnels with lanes too
        // (its lanes follow the relay bit, which follows the claim).
        inputs.insert("b".to_string(), (input(0), now));
        assert_eq!(claim(&inputs, now).as_deref(), Some("b"));
        assert_eq!(serves(&inputs, "b", now), Ok(()));
        assert_eq!(serves(&inputs, "c", now), Err("b".to_string()));
        // One that has not fed yet and sorts first counts as served.
        assert_eq!(serves(&inputs, "a", now), Ok(()));
        // One not fed for a while gives it up.
        inputs.insert("c".to_string(), (input(2), now + STALE));
        assert_eq!(claim(&inputs, now + STALE).as_deref(), Some("c"));
        assert_eq!(serves(&inputs, "c", now + STALE), Ok(()));
        assert_eq!(claim(&inputs, now + STALE + STALE), None);
    }

    #[test]
    fn the_relay_runs_with_the_kernels_path_manager_only() {
        assert!(path_manager(None, None).is_ok());
        assert!(path_manager(None, Some("0\n")).is_ok());
        assert!(path_manager(Some("kernel\n"), Some("0\n")).is_ok());
        let e = path_manager(None, Some("1\n")).unwrap_err();
        assert!(e.contains("userspace"), "{e}");
        assert!(path_manager(Some("userspace\n"), Some("1\n")).is_err());
        // (A newer kernel's name for its own is not the kernel's either.)
        assert!(path_manager(Some("bpf"), None).is_err());
    }

    #[test]
    fn a_box_announces_while_it_is_the_lane_server_of_a_peer() {
        // No peer with lanes yet, or none any more.
        assert!(!input(0).announces());
        // The lane client of its only peer (a site without an address of its
        // own, behind its server).
        let mut i = input(1);
        assert!(!i.announces());
        // One more peer it is the lane server of; both; the first one gone.
        i = input(2);
        assert!(i.announces());
        i.peers[1].role = Role::Client;
        assert!(!i.announces());
        i.peers[0].role = Role::Server;
        assert!(i.announces());
        i.peers.remove(0);
        assert!(!i.announces());
    }

    #[test]
    fn a_lane_without_a_device_takes_that_of_lane_0() {
        let i = input(2);
        assert_eq!(i.device(1), "wlgx1");
        assert_eq!(i.device(2), "wlgx");
        assert_eq!(i.clients_of(), [Ipv4Addr::new(240, 0, 0, 10)].into());
        // Per table the unreachable route and one per peer (the subflow on
        // lane 2, which is not live, rides lane 1), four tables at least.
        assert_eq!(i.routes(3).len(), 4 * 3);
        assert_eq!(i.routes(16).len(), 16 * 3);
    }
}
