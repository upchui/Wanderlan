//! The WireGuard lanes of the encrypted tunnels, as the daemon follows
//! them ([`wanderlan_core::lanes`]): their health (which lanes take new
//! flows), the rule that gives a lane without a handshake another port,
//! the two rules that switch the lanes of a tunnel off for a while, the
//! choice of the ports the lanes take on the wire, the rule that finds a
//! weak lane, and the file that keeps the chosen ports over a restart.
//! All of it pure: the daemon feeds it what it reads.
// The port trials feed the choice of ports, the rule of weak lanes and the
// re-rolls (the pacer's lane laws feed the steering's weights already);
// until the trials are built only the tests use them.
#![allow(dead_code)]

pub mod auto;
pub mod cores;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use wanderlan_core::identity::SiteId;
use wanderlan_core::lanes::Role;
use wanderlan_core::reconcile::Change;

/// The environment variable of a switch for tests: the name of a file that
/// says on how many of its lanes this box sends to a peer ([`forced`]), read
/// every second. Unset: nothing is read.
pub const FORCE_ENV: &str = "WANDERLAN_LANES_FORCE";

/// The number of lanes `text` ([`FORCE_ENV`]) has for the tunnel to `peer`
/// (its name): a line each, `<name> <number>`, the name `*` for every tunnel
/// without a line of its own; the last one that fits holds, a line that is
/// none of these is passed over.
pub fn forced(text: &str, peer: &str) -> Option<u8> {
    let of = |name: &str| {
        text.lines()
            .filter_map(|l| {
                let (who, n) = l.trim().rsplit_once(char::is_whitespace)?;
                (who.trim() == name).then(|| n.parse::<u8>().ok()).flatten()
            })
            .rfind(|n| *n > 0)
    };
    of(peer).or_else(|| of("*"))
}

/// A session older than this carries no data (WireGuard's
/// REJECT_AFTER_TIME): a lane is admitted on a younger handshake only.
pub const ADMIT: Duration = Duration::from_secs(180);
/// Rule A: a lane that sent more than [`STALL_BYTES`] since it last
/// received, and received nothing for this long since: stalled. A peer that
/// gets data answers within 10 s (WireGuard's KEEPALIVE_TIMEOUT), with a
/// keepalive at least; the daemon looks every second where there are lanes.
pub const STALL_AFTER: Duration = Duration::from_secs(12);
/// Rule A: what a lane sends in [`STALL_AFTER`] without data (its own
/// keepalives, unanswered initiations) stays below this.
pub const STALL_BYTES: u64 = 512;
/// Rule B: a lane whose last handshake is older than this: stalled (an
/// idle lane renews its session by about 205 s).
pub const HANDSHAKE_MAX: Duration = Duration::from_secs(240);
/// The lane client takes a lane that waits this long for its first
/// handshake while lane 0 runs as a failure: of the lane alone where
/// another lane of its tunnel shook hands ([`LaneFailed`]), else of all
/// lanes of the tunnel ([`Failure::NoHandshake`]).
pub const FIRST_HANDSHAKE: Duration = Duration::from_secs(60);
/// A lane that failed alone takes a new port on the wire at once and
/// waits this long for a handshake there before it fails again, twice as
/// long after each failure in a row, [`FAILURE_PAUSE`] at most
/// ([`lane_retry`]).
pub const LANE_RETRY: Duration = Duration::from_secs(2 * 60);
/// A lane that took another port on the wire ([`LaneFailed`]) still gets
/// the replies to its old one this long: the lane server sends there
/// until a packet from the new port reached it (the lane's next
/// handshake, or its keepalive within 25 s where its session runs). Less
/// than [`LANE_RETRY`]: a lane has one old port at most.
pub const OLD_PORT_KEPT: Duration = Duration::from_secs(60);
/// The lane server takes this many changes of lane 0's endpoint within
/// [`ROAM_WINDOW`] while lanes are agreed as a failure ("lane 0 roams"): a
/// lane handshake that lost its mark on the way reached lane 0. Only a
/// change to or from the endpoint of one of the tunnel's lanes counts
/// (lane 0 takes it, and the next packet of its own takes it back); a NAT
/// that gives the peer a new port, or another uplink of it, is none.
/// (Where a site moved its ports: one more for each move.)
pub const ROAMS: usize = 3;
/// See [`ROAMS`].
pub const ROAM_WINDOW: Duration = Duration::from_secs(60);
/// How long the two failure rules switch the lanes of a tunnel off.
pub const FAILURE_PAUSE: Duration = Duration::from_secs(30 * 60);

/// How long a lane that failed alone `failed` times in a row (1 on) waits
/// on its new port before it fails again: 2, 4, 8, 16, then 30 minutes.
pub fn lane_retry(failed: u32) -> Duration {
    let doublings = failed.saturating_sub(1).min(8);
    LANE_RETRY.saturating_mul(1 << doublings).min(FAILURE_PAUSE)
}

/// The state of a lane (1 on) of a tunnel; lane 0 has none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LaneState {
    /// Its peer was put into its device; no handshake since.
    Waiting,
    /// It shook hands and carries new flows.
    Up,
    /// It stopped carrying (rules A to C) until its next handshake.
    Stalled,
}

impl LaneState {
    /// As the status says it.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Waiting => "waiting",
            Self::Up => "up",
            Self::Stalled => "stalled",
        }
    }
}

/// What the daemon read of one lane peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LaneSample {
    /// The lane device is there and up.
    pub device_up: bool,
    /// How long ago its last handshake was (`None`: none).
    pub handshake_ago: Option<Duration>,
    /// Its WireGuard counters.
    pub rx: u64,
    pub tx: u64,
    /// Where its packets come from, as its device shows it.
    pub endpoint: Option<SocketAddr>,
}

/// Why the lanes of a tunnel are switched off for [`FAILURE_PAUSE`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    /// At the lane client: a lane waited [`FIRST_HANDSHAKE`] for its first
    /// handshake while lane 0 ran, and no other lane of the tunnel shook
    /// hands either (the path or the other end drops the lanes' packets,
    /// whatever their port).
    NoHandshake,
    /// At the lane server: lane 0's endpoint changed [`ROAMS`] times within
    /// [`ROAM_WINDOW`].
    Lane0Roams,
}

impl Failure {
    /// Why, for the status and the log.
    pub fn reason(self) -> String {
        match self {
            Self::NoHandshake => format!(
                "no lane got a WireGuard handshake within {} s while lane 1 runs (the path or the other end drops or changes the marked packets)",
                FIRST_HANDSHAKE.as_secs()
            ),
            Self::Lane0Roams => format!(
                "lane 1 moved {ROAMS} times within {} s (the path changes the reserved bytes of WireGuard's packets)",
                ROAM_WINDOW.as_secs()
            ),
        }
    }
}

/// A lane of the lane client that got no handshake within its time while
/// lane 0 ran and another lane of its tunnel shook hands: the path and the
/// other end take the lanes, what failed is this lane's own (its 5-tuple
/// on a path that drops it). It takes a new port on the wire and waits
/// [`lane_retry`] for a handshake there; the other lanes carry on, and
/// the agreement of the ends stays as it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LaneFailed {
    pub peer: SiteId,
    pub lane: u8,
    /// Its failures in a row, 1 on.
    pub failed: u32,
    /// How long it waited for a handshake this time.
    pub waited: Duration,
    /// How long it waits on its new port before it fails again.
    pub retry: Duration,
}

impl LaneFailed {
    /// Why and what follows, for the log (after the lane and the peer).
    pub fn reason(&self) -> String {
        let times = if self.failed > 1 {
            format!(" ({} times in a row)", self.failed)
        } else {
            String::new()
        };
        format!(
            "no WireGuard handshake within {} while lane 1 and another lane run{times}: it takes another port on the wire and waits {} there; the other lanes carry on",
            duration_text(self.waited),
            duration_text(self.retry)
        )
    }
}

/// "60 s", "2 min".
fn duration_text(d: Duration) -> String {
    let secs = d.as_secs();
    if secs >= 120 {
        format!("{} min", secs.div_ceil(60))
    } else {
        format!("{secs} s")
    }
}

#[derive(Debug, Clone)]
struct Track {
    state: LaneState,
    /// When it was set (Waiting) or stalled (Stalled): a handshake after
    /// that admits it.
    since: Instant,
    /// When its peer was put into its device.
    set_at: Instant,
    /// At the lane client, while it waits: since when it waits on its
    /// port, and when it fails if no handshake comes ([`FIRST_HANDSHAKE`]
    /// after it was put there or first seen, the later; [`lane_retry`]
    /// after a failure).
    wait_from: Instant,
    fail_at: Instant,
    /// Its failures in a row ([`LaneFailed`]); none once it shook hands.
    failed: u32,
    /// The rx counter when it last grew, the tx counter then, and when.
    rx: u64,
    tx_at_rx: u64,
    rx_at: Instant,
    /// Since when tx is [`STALL_BYTES`] past `tx_at_rx`.
    over_since: Option<Instant>,
    /// While it is not heard after a start of the other end
    /// ([`LaneHealth::restarted`]): what the rx counter was at the first look
    /// after it (`Some(None)`: before that look).
    restarted: Option<Option<u64>>,
}

/// The health of the lanes of every tunnel, by (peer, lane).
#[derive(Debug, Default)]
pub struct LaneHealth {
    lanes: BTreeMap<(SiteId, u8), Track>,
    /// Lane 0 at the lane server, by peer.
    roams: BTreeMap<SiteId, Roams>,
}

/// How often lane 0's endpoint of one peer changed at the lane server, and
/// how often the ports of the two sites did, within [`ROAM_WINDOW`].
#[derive(Debug)]
struct Roams {
    endpoint: Option<SocketAddr>,
    changed: VecDeque<Instant>,
    /// [`TunnelSample::ports`].
    ports: (u16, u16),
    moved: VecDeque<Instant>,
}

impl Roams {
    fn new(t: &TunnelSample) -> Self {
        Self {
            endpoint: t.lane0_endpoint,
            changed: VecDeque::new(),
            ports: t.ports,
            moved: VecDeque::new(),
        }
    }

    /// Takes what was read at `now`: true where lane 0 roams ([`ROAMS`]).
    /// Where a site moves its ports, lane 0 moves along once: the port of
    /// the peer is the one its packets come from, and what it sends to a
    /// new port of this site a NAT in front of it may send from another
    /// one. One change per move does not count. (A path that changes the
    /// packets goes on moving lane 0, every few seconds: it is found out a
    /// little later then.)
    fn tick(&mut self, now: Instant, t: &TunnelSample) -> bool {
        if t.lane0_endpoint.is_some() && self.endpoint != t.lane0_endpoint {
            let lane = |e: Option<SocketAddr>| {
                e.is_some_and(|e| {
                    t.lanes
                        .values()
                        .any(|(_, s)| s.is_some_and(|s| s.endpoint == Some(e)))
                })
            };
            if self.endpoint.is_some() && (lane(t.lane0_endpoint) || lane(self.endpoint)) {
                self.changed.push_back(now);
            }
            self.endpoint = t.lane0_endpoint;
        }
        for (before, port) in [(self.ports.0, t.ports.0), (self.ports.1, t.ports.1)] {
            if before != port {
                self.moved.push_back(now);
            }
        }
        self.ports = t.ports;
        for times in [&mut self.changed, &mut self.moved] {
            while times
                .front()
                .is_some_and(|at| now.saturating_duration_since(*at) > ROAM_WINDOW)
            {
                times.pop_front();
            }
        }
        let roams = self.changed.len() >= ROAMS + self.moved.len();
        if roams {
            self.changed.clear();
        }
        roams
    }
}

/// One round of [`LaneHealth::tick`]: whether the live lanes changed, the
/// tunnels whose lanes go off, and the lanes that failed alone.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Tick {
    pub changed: bool,
    pub failures: Vec<(SiteId, Failure)>,
    pub lanes_failed: Vec<LaneFailed>,
}

/// What [`LaneHealth::tick`] takes of one tunnel with lanes.
#[derive(Debug, Clone)]
pub struct TunnelSample {
    pub role: Role,
    /// Lane 0 had a handshake within [`ADMIT`].
    pub lane0_up: bool,
    /// Lane 0's endpoint as its device shows it.
    pub lane0_endpoint: Option<SocketAddr>,
    /// The WireGuard ports of this site and of the peer, as this site
    /// knows them.
    pub ports: (u16, u16),
    /// Its lane peers (1 on) in their devices: when each was put there
    /// ([`lanes_put`]), and what was read (`None`: the device or the peer
    /// is not there).
    pub lanes: BTreeMap<u8, (Instant, Option<LaneSample>)>,
}

impl LaneHealth {
    /// Takes what was read of every tunnel with lanes at `now`; lanes and
    /// tunnels not in `tunnels` are forgotten.
    pub fn tick(&mut self, now: Instant, tunnels: &BTreeMap<SiteId, TunnelSample>) -> Tick {
        let before = self.live();
        let mut failures = Vec::new();
        let mut lanes_failed = Vec::new();
        self.lanes.retain(|(peer, lane), _| {
            tunnels
                .get(peer)
                .is_some_and(|t| t.lanes.contains_key(lane))
        });
        self.roams.retain(|peer, _| tunnels.contains_key(peer));
        for (peer, t) in tunnels {
            let mut due = Vec::new();
            for (lane, (set_at, sample)) in &t.lanes {
                let key = (*peer, *lane);
                let track = self
                    .lanes
                    .entry(key)
                    .or_insert_with(|| Track::new(*set_at, now));
                // Put there anew (a reset, a re-made device): waits again.
                if track.set_at != *set_at {
                    *track = Track::new(*set_at, now);
                }
                step(track, now, sample.as_ref());
                if t.role == Role::Client
                    && t.lane0_up
                    && track.state == LaneState::Waiting
                    && now >= track.fail_at
                {
                    due.push(*lane);
                }
            }
            if !due.is_empty() {
                // Another lane shook hands since it was put there (up, or
                // stalled after): the path and the other end take the
                // lanes, and what failed is the waiting lanes' own.
                let shook = t.lanes.keys().any(|lane| {
                    self.lanes
                        .get(&(*peer, *lane))
                        .is_some_and(|tr| tr.state != LaneState::Waiting)
                });
                if !shook {
                    failures.push((*peer, Failure::NoHandshake));
                }
                for lane in due {
                    let Some(track) = self.lanes.get_mut(&(*peer, lane)) else {
                        continue;
                    };
                    let waited = now.saturating_duration_since(track.wait_from);
                    track.wait_from = now;
                    if !shook {
                        // (The lanes go off: not again before they would
                        // be back.)
                        track.fail_at = now + FAILURE_PAUSE;
                        continue;
                    }
                    track.failed = track.failed.saturating_add(1);
                    let retry = lane_retry(track.failed);
                    track.fail_at = now + retry;
                    lanes_failed.push(LaneFailed {
                        peer: *peer,
                        lane,
                        failed: track.failed,
                        waited,
                        retry,
                    });
                }
            }
            if t.role == Role::Server {
                let roams = self.roams.entry(*peer).or_insert_with(|| Roams::new(t));
                if roams.tick(now, t) {
                    failures.push((*peer, Failure::Lane0Roams));
                }
            }
        }
        failures.dedup_by_key(|(peer, _)| *peer);
        Tick {
            changed: self.live() != before,
            failures,
            lanes_failed,
        }
    }

    /// The lanes (beyond 0) of each tunnel that take new flows.
    pub fn live(&self) -> BTreeMap<SiteId, BTreeSet<u8>> {
        let mut out: BTreeMap<SiteId, BTreeSet<u8>> = BTreeMap::new();
        for ((peer, lane), t) in &self.lanes {
            if t.state == LaneState::Up {
                out.entry(*peer).or_default().insert(*lane);
            }
        }
        out
    }

    /// The daemon at the other end of the tunnel to `peer` started again (its
    /// answer to a probe that left at `asked` says so), and its lanes most
    /// likely went with it: those that are up here take no new flows until
    /// they are heard again. That is a handshake since, or data where the
    /// other end kept the lane over its start. (Else a lane there no longer
    /// would swallow its flows for the [`STALL_AFTER`] of rule A.) True where
    /// one was up.
    pub fn restarted(&mut self, peer: SiteId, asked: Instant) -> bool {
        let mut any = false;
        for ((of, _), t) in &mut self.lanes {
            if *of == peer && t.state == LaneState::Up {
                t.state = LaneState::Stalled;
                t.since = asked;
                t.restarted = Some(None);
                any = true;
            }
        }
        any
    }

    /// The state of lane `lane` of the tunnel to `peer`.
    pub fn state(&self, peer: SiteId, lane: u8) -> Option<LaneState> {
        self.lanes.get(&(peer, lane)).map(|t| t.state)
    }

    /// Of a lane that failed alone and still waits: its failures in a row
    /// and how long it waits on its port before it fails again (at `now`).
    pub fn failed(&self, peer: SiteId, lane: u8, now: Instant) -> Option<(u32, Duration)> {
        self.lanes
            .get(&(peer, lane))
            .filter(|t| t.failed > 0 && t.state == LaneState::Waiting)
            .map(|t| (t.failed, t.fail_at.saturating_duration_since(now)))
    }
}

impl Track {
    /// A lane put into its device at `set_at`, first seen at `now`. Its
    /// first handshake has [`FIRST_HANDSHAKE`] from the later of the two:
    /// `set_at` may be older than the lane's peer (the daemon did not see
    /// its put: another network's reconcile did it, or a round that failed
    /// after it; or none since the daemon's start). A handshake after
    /// `set_at` admits it all the same: an older time only lets in more,
    /// and a peer put there anew has none from before.
    fn new(set_at: Instant, now: Instant) -> Self {
        let from = set_at.max(now);
        Self {
            state: LaneState::Waiting,
            since: set_at,
            set_at,
            wait_from: from,
            fail_at: from + FIRST_HANDSHAKE,
            failed: 0,
            rx: 0,
            tx_at_rx: 0,
            rx_at: now,
            over_since: None,
            restarted: None,
        }
    }
}

/// The lane peers (by peer and lane) the changes of a reconcile put into
/// their lane devices: the new ones ([`Change::AddWgPeers`]; a device
/// made anew has only those). A lane peer that was there and changed
/// ([`Change::SetWgPeers`]: at the lane client its endpoint and
/// keepalive, once the lane's mark is in place) keeps its session and its
/// last handshake, and that handshake still admits it: the other end may
/// have shaken hands with it in between, before it had an endpoint here
/// (the lane server's peer keeps the lane's port on the wire over a
/// restart of the client), and that session is renewed only after 2
/// minutes.
pub fn lanes_put(changes: &[Change]) -> Vec<(SiteId, u8)> {
    changes
        .iter()
        .filter_map(|c| match c {
            Change::AddWgPeers { peers } => Some(peers),
            _ => None,
        })
        .flatten()
        .filter_map(|(name, p)| {
            let (_, lane) = wanderlan_core::topology::lane_of_name(name)?;
            Some((p.peer, lane))
        })
        .collect()
}

/// One step of the state of a lane.
fn step(t: &mut Track, now: Instant, sample: Option<&LaneSample>) {
    // Rule C: the device or the peer is gone, or down.
    let Some(s) = sample.filter(|s| s.device_up) else {
        if t.state == LaneState::Up {
            t.state = LaneState::Stalled;
            t.since = now;
        }
        return;
    };
    let shook = |after: Instant| {
        s.handshake_ago
            .is_some_and(|ago| ago < ADMIT && now.checked_sub(ago).is_some_and(|at| at > after))
    };
    if s.rx != t.rx || s.rx < t.rx {
        t.rx = s.rx;
        t.tx_at_rx = s.tx;
        t.rx_at = now;
        t.over_since = None;
    } else if s.tx > t.tx_at_rx.saturating_add(STALL_BYTES) && t.over_since.is_none() {
        t.over_since = Some(now);
    }
    match t.state {
        LaneState::Waiting | LaneState::Stalled => {
            let kept = match &mut t.restarted {
                Some(Some(rx)) => s.rx > *rx,
                Some(look) => {
                    *look = Some(s.rx);
                    false
                }
                None => false,
            };
            if shook(t.since) || kept {
                t.state = LaneState::Up;
                t.restarted = None;
                t.failed = 0;
                t.rx_at = now;
                t.tx_at_rx = s.tx;
                t.over_since = None;
            }
        }
        LaneState::Up => {
            let a = t
                .over_since
                .is_some_and(|since| now.saturating_duration_since(since) >= STALL_AFTER);
            let b = s.handshake_ago.is_none_or(|ago| ago > HANDSHAKE_MAX);
            if a || b {
                t.state = LaneState::Stalled;
                t.since = now;
            }
        }
    }
}

/// The trial of one candidate port on the wire (by the server's count and
/// the pings it reflected; [`crate::speedtest`] runs it).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Trial {
    /// The source port the client sent from.
    pub port: u16,
    /// What arrived, bit/s (after the warm-up).
    pub score_bps: f64,
    /// Share of the packets lost, 0 to 1.
    pub loss: f64,
    /// The base round trip (median of the pings before the burst), ms.
    pub base_rtt_ms: f64,
    /// The source port the server saw (after the client's NAT).
    pub outside_port: u16,
}

/// The ports [`choose`] took for lanes 1 on, and why fewer where so.
#[derive(Debug, Clone, PartialEq)]
pub struct Choice {
    /// In lane order (lane 1 first): the latency lane, where taken, then
    /// the bulk lanes.
    pub ports: Vec<u16>,
    /// Lane 0 is the lane of the lowest round trip (no latency lane taken).
    pub lane0_latency: bool,
    pub fewer: Option<String>,
}

/// A loss above this drops a candidate.
pub const TRIAL_LOSS_MAX: f64 = 0.5;

/// δ of the round trips: what counts as near (2 ms or 8 % of the round
/// trip, the larger).
pub fn near_ms(base_rtt_ms: f64) -> f64 {
    (0.08 * base_rtt_ms).max(2.0)
}

/// The ports for `slots` lanes beyond lane 0 from the trials of the
/// candidates and of lane 0 (its own port, the baseline): candidates with
/// a loss over [`TRIAL_LOSS_MAX`] go, as do those whose outside port is
/// that of another candidate or of lane 0 (a NAT that maps them onto one
/// 5-tuple; fewer than two distinct outside ports left: no lane). Of those
/// left with at least half the best score, the one with the lowest round
/// trip is the latency lane, unless lane 0's round trip is near it; the
/// bulk lanes are those with at least 0.9 of the best score, the lowest
/// round trips first, those not near the lowest after the others in the
/// order of their score.
pub fn choose(trials: &[Trial], lane0: &Trial, slots: usize) -> Choice {
    let none = |why: &str| Choice {
        ports: Vec::new(),
        lane0_latency: true,
        fewer: Some(why.to_string()),
    };
    let mut outside: BTreeMap<u16, usize> = BTreeMap::new();
    for t in trials.iter().chain(std::iter::once(lane0)) {
        *outside.entry(t.outside_port).or_default() += 1;
    }
    if outside.len() < 2 {
        return none("the NAT in front of this site maps its ports to one");
    }
    let ok: Vec<&Trial> = trials
        .iter()
        .filter(|t| t.loss <= TRIAL_LOSS_MAX && outside[&t.outside_port] == 1)
        .collect();
    let best = ok
        .iter()
        .map(|t| t.score_bps)
        .chain(std::iter::once(lane0.score_bps))
        .fold(0.0, f64::max);
    if ok.is_empty() || best <= 0.0 {
        return none("no other port of the path carries anything");
    }
    let mut ports = Vec::new();
    // The latency lane.
    let latency = ok
        .iter()
        .filter(|t| t.score_bps >= 0.5 * best)
        .min_by(|a, b| a.base_rtt_ms.total_cmp(&b.base_rtt_ms));
    let lane0_latency =
        latency.is_none_or(|l| lane0.base_rtt_ms <= l.base_rtt_ms + near_ms(l.base_rtt_ms));
    if let Some(l) = latency.filter(|_| !lane0_latency) {
        ports.push(l.port);
    }
    // The bulk lanes.
    let mut fast: Vec<&Trial> = ok
        .iter()
        .copied()
        .filter(|t| t.score_bps >= 0.9 * best && !ports.contains(&t.port))
        .collect();
    let least = fast
        .iter()
        .map(|t| t.base_rtt_ms)
        .fold(f64::INFINITY, f64::min);
    let (mut close, mut far): (Vec<&Trial>, Vec<&Trial>) = fast
        .drain(..)
        .partition(|t| t.base_rtt_ms <= least + near_ms(least));
    close.sort_by(|a, b| a.base_rtt_ms.total_cmp(&b.base_rtt_ms));
    far.sort_by(|a, b| b.score_bps.total_cmp(&a.score_bps));
    ports.extend(close.iter().chain(far.iter()).map(|t| t.port));
    ports.truncate(slots);
    let fewer = (ports.len() < slots).then(|| "no other port of the path is fast".to_string());
    Choice {
        ports,
        lane0_latency,
        fewer,
    }
}

/// What the weak rule reads of one lane over its window (30 s, of the
/// round trips 5 min).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LaneWindow {
    pub lane: u8,
    /// Bytes of TCP it carried.
    pub bytes: u64,
    /// Its share of lost segments, 0 to 1.
    pub loss: f64,
    /// Its law's bandwidth estimate (bit/s) and edge rate (W_hi / R_min),
    /// over the seconds both it and the best lane were busy; `None`: not
    /// known.
    pub bhat_bps: Option<f64>,
    pub edge_bps: Option<f64>,
    /// Seconds in which it and the best lane were busy together.
    pub busy_together_secs: u64,
    /// Its least round trip over the window, ms.
    pub rtt_min_ms: Option<f64>,
    /// Seconds its least round trip stayed above that of the latency lane
    /// by [`RTT_GROWN_MS`] or 20 %, the larger.
    pub rtt_above_secs: u64,
}

/// A lane carried this much TCP in its window to be judged.
pub const WEAK_BYTES: u64 = 5_000_000;
/// The share of the best lane below which a lane's law settled.
pub const WEAK_SHARE: f64 = 0.75;
/// How long both must have been busy for that.
pub const WEAK_BUSY_SECS: u64 = 60;
/// What a round trip must grow by (or 20 %) for [`WEAK_RTT_SECS`].
pub const RTT_GROWN_MS: f64 = 5.0;
/// See [`RTT_GROWN_MS`].
pub const WEAK_RTT_SECS: u64 = 300;

/// Why a lane is weak (its score drops to 0 and a re-roll is due).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Weak {
    /// It loses over the budget where another busy lane does not.
    Loss,
    /// Its law settled clearly below the best lane's.
    Slow,
    /// Its base round trip grew.
    Rtt,
}

/// Which lanes (1 on) of a tunnel are weak, by the windows of its lanes
/// (lane 0 included: it is judged against, never weak itself), the
/// tunnel's loss budget (a share), and its latency lane.
pub fn weak(lanes: &[LaneWindow], budget: f64, latency_lane: u8) -> BTreeMap<u8, Weak> {
    let busy: Vec<&LaneWindow> = lanes.iter().filter(|l| l.bytes >= WEAK_BYTES).collect();
    let best_bhat = busy.iter().filter_map(|l| l.bhat_bps).fold(0.0, f64::max);
    let best_edge = busy.iter().filter_map(|l| l.edge_bps).fold(0.0, f64::max);
    let mut out = BTreeMap::new();
    for l in busy.iter().filter(|l| l.lane > 0) {
        let lossy = l.loss > (2.0 * budget).max(budget + 0.005)
            && busy.iter().any(|o| o.lane != l.lane && o.loss <= budget);
        let slow = l.busy_together_secs >= WEAK_BUSY_SECS
            && l.bhat_bps.is_some_and(|b| b < WEAK_SHARE * best_bhat)
            && l.edge_bps.is_some_and(|e| e < WEAK_SHARE * best_edge);
        let grown = l.lane != latency_lane && l.rtt_above_secs >= WEAK_RTT_SECS;
        if lossy {
            out.insert(l.lane, Weak::Loss);
        } else if slow {
            out.insert(l.lane, Weak::Slow);
        } else if grown {
            out.insert(l.lane, Weak::Rtt);
        }
    }
    out
}

/// The least time between two re-rolls of a lane.
pub const REROLL_EVERY: Duration = Duration::from_secs(10 * 60);
/// Re-rolls of a lane in a row without a better port before a pause.
pub const REROLLS_IN_VAIN: u32 = 3;
/// The pause then.
pub const REROLL_PAUSE: Duration = Duration::from_secs(6 * 60 * 60);
/// A new port must score this much more than the current one.
pub const REROLL_GAIN: f64 = 1.15;

/// The re-rolls of the lanes, by (peer, lane).
#[derive(Debug, Default)]
pub struct Rerolls {
    lanes: BTreeMap<(SiteId, u8), RerollTrack>,
}

#[derive(Debug, Clone, Copy, Default)]
struct RerollTrack {
    last: Option<Instant>,
    in_vain: u32,
    paused_until: Option<Instant>,
    total: u32,
}

impl Rerolls {
    /// A re-roll of lane `lane` of the tunnel to `peer` may start now.
    pub fn may(&self, peer: SiteId, lane: u8, now: Instant) -> bool {
        self.lanes.get(&(peer, lane)).is_none_or(|t| {
            t.paused_until.is_none_or(|until| now >= until)
                && t.last
                    .is_none_or(|at| now.saturating_duration_since(at) >= REROLL_EVERY)
        })
    }

    /// A re-roll ran: `better` where the lane took a new port.
    pub fn ran(&mut self, peer: SiteId, lane: u8, now: Instant, better: bool) {
        let t = self.lanes.entry((peer, lane)).or_default();
        t.last = Some(now);
        t.total += 1;
        if better {
            t.in_vain = 0;
        } else {
            t.in_vain += 1;
            if t.in_vain >= REROLLS_IN_VAIN {
                t.in_vain = 0;
                t.paused_until = Some(now + REROLL_PAUSE);
            }
        }
    }

    /// How many re-rolls the lane had.
    pub fn count(&self, peer: SiteId, lane: u8) -> u32 {
        self.lanes.get(&(peer, lane)).map_or(0, |t| t.total)
    }
}

/// A re-roll's verdict: the best of `trials` (in the order of [`choose`]
/// for one slot) replaces `current` where it scores [`REROLL_GAIN`] more,
/// or for a lane weak by its round trip where its round trip is lower by
/// [`near_ms`] at 0.9 of the score; `None`: the lane keeps its port.
pub fn reroll(current: &Trial, trials: &[Trial], weak: Weak) -> Option<u16> {
    let best = trials
        .iter()
        .filter(|t| t.port != current.port && t.loss <= TRIAL_LOSS_MAX)
        .max_by(|a, b| a.score_bps.total_cmp(&b.score_bps))?;
    let gain = best.score_bps >= REROLL_GAIN * current.score_bps;
    let lower = weak == Weak::Rtt
        && best.score_bps >= 0.9 * current.score_bps
        && best.base_rtt_ms + near_ms(current.base_rtt_ms) <= current.base_rtt_ms;
    (gain || lower).then_some(best.port)
}

/// The chosen ports of the lanes, kept over a restart (`lanes.json` beside
/// the pacer's seeds): a port younger than [`PORTS_MAX_AGE`] is taken
/// again without a trial.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PortsFile {
    /// By the peer's identity (its fingerprint).
    #[serde(default)]
    pub peers: BTreeMap<String, Vec<KeptPort>>,
}

/// One lane's port on the wire as kept.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KeptPort {
    pub lane: u8,
    pub port: u16,
    /// Its trial's score, bit/s, and base round trip, ms.
    #[serde(default)]
    pub score_bps: f64,
    #[serde(default)]
    pub base_rtt_ms: f64,
    /// When it was chosen, seconds since the Unix epoch.
    pub t: u64,
}

/// How long a kept port is taken again.
pub const PORTS_MAX_AGE: Duration = Duration::from_secs(24 * 60 * 60);

impl PortsFile {
    /// The ports of the tunnel to `peer` (by its fingerprint) still young
    /// enough at `now` (seconds since the epoch), by lane.
    pub fn young(&self, peer: &str, now: u64) -> BTreeMap<u8, u16> {
        self.peers
            .get(peer)
            .into_iter()
            .flatten()
            .filter(|k| now.saturating_sub(k.t) < PORTS_MAX_AGE.as_secs())
            .map(|k| (k.lane, k.port))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PEER: SiteId = SiteId::from_bytes([9; 32]);

    /// A lane that shook hands a second ago, its packets from `endpoint`.
    fn with_endpoint(endpoint: SocketAddr) -> Option<LaneSample> {
        sample(Some(1), 0, 0).map(|s| LaneSample {
            endpoint: Some(endpoint),
            ..s
        })
    }

    fn sample(handshake: Option<u64>, rx: u64, tx: u64) -> Option<LaneSample> {
        Some(LaneSample {
            device_up: true,
            handshake_ago: handshake.map(Duration::from_secs),
            rx,
            tx,
            endpoint: None,
        })
    }

    fn tunnel(
        role: Role,
        set: Instant,
        lane1: Option<LaneSample>,
    ) -> BTreeMap<SiteId, TunnelSample> {
        [(
            PEER,
            TunnelSample {
                role,
                lane0_up: true,
                lane0_endpoint: None,
                ports: (51823, 51823),
                lanes: [(1, (set, lane1))].into(),
            },
        )]
        .into()
    }

    /// The daemon of a client starts again: its server sends nothing more on
    /// the lanes until they are heard again, by a handshake (made anew
    /// there) or by data (kept there over the start).
    #[test]
    fn after_a_start_of_the_other_end_a_lane_waits_until_it_is_heard() {
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let up = || {
            let mut h = LaneHealth::default();
            h.tick(
                at(2),
                &tunnel(Role::Server, t0, sample(Some(1), 5000, 5000)),
            );
            assert_eq!(h.state(PEER, 1), Some(LaneState::Up));
            h
        };
        let mut h = up();
        assert!(!h.restarted(SiteId::from_bytes([8; 32]), at(60)));
        assert_eq!(h.state(PEER, 1), Some(LaneState::Up));
        assert!(h.restarted(PEER, at(60)));
        assert_eq!(h.live(), BTreeMap::new());
        // What came before the first look came from the run before.
        for (s, rx) in [(61, 6000), (62, 6000), (70, 6000)] {
            let now = tunnel(Role::Server, t0, sample(Some(s - 1), rx, 9000));
            assert!(!h.tick(at(s), &now).changed);
            assert_eq!(h.state(PEER, 1), Some(LaneState::Stalled));
        }
        // A handshake after the probe that told of the start.
        let now = tunnel(Role::Server, t0, sample(Some(1), 6148, 9100));
        assert!(h.tick(at(72), &now).changed);
        assert_eq!(h.live(), [(PEER, [1].into())].into());
        // Kept there: data without a handshake.
        let mut h = up();
        assert!(h.restarted(PEER, at(60)));
        for (s, rx, live) in [(61, 6000, false), (62, 6000, false), (63, 6100, true)] {
            let now = tunnel(Role::Server, t0, sample(Some(s - 1), rx, 9000));
            h.tick(at(s), &now);
            assert_eq!(!h.live().is_empty(), live, "{s} s");
        }
    }

    #[test]
    fn a_lane_is_admitted_by_a_handshake_after_it_was_set_and_stalls_by_its_counters() {
        let t0 = Instant::now();
        let mut h = LaneHealth::default();
        let at = |s: u64| t0 + Duration::from_secs(s);
        // A handshake from before it was set does not count.
        let tick = h.tick(at(10), &tunnel(Role::Server, at(5), sample(Some(6), 0, 0)));
        assert_eq!(h.state(PEER, 1), Some(LaneState::Waiting));
        assert!(!tick.changed);
        // One after: up.
        let tick = h.tick(
            at(12),
            &tunnel(Role::Server, at(5), sample(Some(1), 100, 100)),
        );
        assert!(tick.changed);
        assert_eq!(h.live(), [(PEER, [1].into())].into());
        // Sending without hearing back: stalled 15 s after it passed 512 B.
        h.tick(
            at(14),
            &tunnel(Role::Server, at(5), sample(Some(3), 100, 10_000)),
        );
        h.tick(
            at(20),
            &tunnel(Role::Server, at(5), sample(Some(9), 100, 20_000)),
        );
        assert_eq!(h.state(PEER, 1), Some(LaneState::Up));
        let tick = h.tick(
            at(30),
            &tunnel(Role::Server, at(5), sample(Some(19), 100, 30_000)),
        );
        assert!(tick.changed);
        assert_eq!(h.state(PEER, 1), Some(LaneState::Stalled));
        // A new handshake brings it back.
        h.tick(
            at(40),
            &tunnel(Role::Server, at(5), sample(Some(2), 200, 30_100)),
        );
        assert_eq!(h.state(PEER, 1), Some(LaneState::Up));
    }

    #[test]
    fn a_flow_after_a_quiet_hour_is_no_stall_and_an_idle_lane_stalls_only_by_its_handshake() {
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let mut h = LaneHealth::default();
        h.tick(at(1), &tunnel(Role::Server, at(0), sample(Some(0), 10, 10)));
        assert_eq!(h.state(PEER, 1), Some(LaneState::Up));
        // An hour without traffic, renewing its session (rule B holds).
        h.tick(
            at(3600),
            &tunnel(Role::Server, at(0), sample(Some(100), 10, 10)),
        );
        // Then a flow: sent and answered within a few seconds.
        h.tick(
            at(3602),
            &tunnel(Role::Server, at(0), sample(Some(102), 10, 50_000)),
        );
        h.tick(
            at(3610),
            &tunnel(Role::Server, at(0), sample(Some(110), 40_000, 90_000)),
        );
        h.tick(
            at(3625),
            &tunnel(Role::Server, at(0), sample(Some(125), 80_000, 130_000)),
        );
        assert_eq!(h.state(PEER, 1), Some(LaneState::Up));
        // Rule B: no handshake for more than 240 s.
        h.tick(
            at(3900),
            &tunnel(Role::Server, at(0), sample(Some(241), 80_000, 130_000)),
        );
        assert_eq!(h.state(PEER, 1), Some(LaneState::Stalled));
    }

    #[test]
    fn a_lane_whose_device_went_stalls_at_once() {
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let mut h = LaneHealth::default();
        h.tick(at(1), &tunnel(Role::Server, at(0), sample(Some(0), 0, 0)));
        let tick = h.tick(at(3), &tunnel(Role::Server, at(0), None));
        assert!(tick.changed);
        assert_eq!(h.state(PEER, 1), Some(LaneState::Stalled));
        assert!(h.live().is_empty());
    }

    #[test]
    fn the_lane_client_gives_up_lanes_without_a_first_handshake_and_the_server_a_roaming_lane_0() {
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let mut h = LaneHealth::default();
        h.tick(at(0), &tunnel(Role::Client, at(0), sample(None, 0, 0)));
        let tick = h.tick(at(59), &tunnel(Role::Client, at(0), sample(None, 0, 444)));
        assert!(tick.failures.is_empty());
        let tick = h.tick(at(60), &tunnel(Role::Client, at(0), sample(None, 0, 592)));
        assert_eq!(tick.failures, [(PEER, Failure::NoHandshake)]);
        assert!(tick.lanes_failed.is_empty());
        // Once: the lanes go off, and the next ticks before they do say
        // nothing more.
        let tick = h.tick(at(61), &tunnel(Role::Client, at(0), sample(None, 0, 740)));
        assert!(tick.failures.is_empty() && tick.lanes_failed.is_empty());
        // The lane server never takes it so (it waits for the client).
        let mut h = LaneHealth::default();
        let tick = h.tick(at(600), &tunnel(Role::Server, at(0), sample(None, 0, 0)));
        assert!(tick.failures.is_empty());
        // Lane 0 at the server moves between its place and lane 1's: 3
        // times in 60 s.
        let mut roam = |s: u64, port: u16| {
            let lane1 = SocketAddr::from(([192, 0, 2, 1], 2000));
            let mut t = tunnel(Role::Server, at(0), with_endpoint(lane1));
            t.get_mut(&PEER).unwrap().lane0_endpoint =
                Some(SocketAddr::from(([192, 0, 2, 1], port)));
            h.tick(at(s), &t).failures
        };
        assert!(roam(1, 1000).is_empty());
        assert!(roam(10, 2000).is_empty());
        assert!(roam(20, 1000).is_empty());
        assert_eq!(roam(30, 2000), [(PEER, Failure::Lane0Roams)]);
        // Once a minute is no failure.
        assert!(roam(100, 1000).is_empty());
        assert!(roam(170, 2000).is_empty());
        assert!(roam(240, 1000).is_empty());
    }

    /// Lane 0 at the lane server that moves on to new places where no lane
    /// is (a NAT that gives it new ports, another uplink of the peer) does
    /// not roam, however often it moves; one that moves to where a lane
    /// is and back does.
    #[test]
    fn a_lane_0_that_moves_where_no_lane_is_does_not_roam() {
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let mut h = LaneHealth::default();
        let lane1 = SocketAddr::from(([192, 0, 2, 1], 9000));
        let mut moved = |s: u64, port: u16| {
            let mut t = tunnel(Role::Server, at(0), with_endpoint(lane1));
            t.get_mut(&PEER).unwrap().lane0_endpoint =
                Some(SocketAddr::from(([192, 0, 2, 1], port)));
            h.tick(at(s), &t).failures
        };
        for (s, port) in [(0, 1000), (5, 2000), (10, 3000), (15, 4000), (20, 5000)] {
            assert!(moved(s, port).is_empty(), "at {s} s");
        }
        assert!(moved(21, 9000).is_empty());
        assert!(moved(22, 5000).is_empty());
        assert_eq!(moved(23, 9000), [(PEER, Failure::Lane0Roams)]);
    }

    #[test]
    fn a_move_of_lane_0_with_the_ports_of_a_site_is_not_one_of_the_path() {
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        // When it fails, with lane 0's port at the peer and the WireGuard
        // ports of the two sites as read at some seconds.
        let failed = |reads: &[(u64, u16, (u16, u16))]| -> Vec<u64> {
            let mut h = LaneHealth::default();
            let mut out = Vec::new();
            for &(s, port, ports) in reads {
                // (Lane 1 is at port 2.)
                let lane1 = SocketAddr::from(([192, 0, 2, 1], 2));
                let mut t = tunnel(Role::Server, at(0), with_endpoint(lane1));
                let sample = t.get_mut(&PEER).unwrap();
                sample.lane0_endpoint = Some(SocketAddr::from(([192, 0, 2, 1], port)));
                sample.ports = ports;
                if h.tick(at(s), &t).failures == [(PEER, Failure::Lane0Roams)] {
                    out.push(s);
                }
            }
            out
        };
        // This site moves its ports: the NAT in front of the peer gives
        // what that sends to the new one another port.
        let here = [
            (0, 1, (10, 20)),
            (5, 1, (11, 20)),
            (6, 2, (11, 20)),
            (10, 3, (12, 20)),
            (15, 3, (13, 20)),
            (28, 4, (13, 20)),
            (40, 4, (14, 20)),
            (41, 5, (14, 20)),
        ];
        assert_eq!(failed(&here), [0u64; 0]);
        // The peer moves: its packets say so before its probes, or after.
        let there = [
            (0, 1, (10, 20)),
            (5, 2, (10, 20)),
            (6, 2, (10, 21)),
            (10, 2, (10, 22)),
            (15, 3, (10, 22)),
            (20, 4, (10, 23)),
            (25, 5, (10, 24)),
        ];
        assert_eq!(failed(&there), [0u64; 0]);
        // A path that changes the packets moves it on and on.
        let path = [
            (0, 1, (10, 20)),
            (5, 2, (11, 20)),
            (6, 1, (11, 20)),
            (7, 2, (11, 20)),
            (8, 1, (11, 20)),
        ];
        assert_eq!(failed(&path), [8]);
        // A minute after a move it counts as without one.
        let later = [
            (0, 1, (10, 20)),
            (5, 2, (11, 20)),
            (66, 1, (11, 20)),
            (67, 2, (11, 20)),
            (68, 1, (11, 20)),
        ];
        assert_eq!(failed(&later), [68]);
    }

    /// A client tunnel with lanes 1 to 3, all put into their devices at
    /// `set`, as read.
    fn three(set: Instant, lanes: [Option<LaneSample>; 3]) -> BTreeMap<SiteId, TunnelSample> {
        let [l1, l2, l3] = lanes;
        [(
            PEER,
            TunnelSample {
                role: Role::Client,
                lane0_up: true,
                lane0_endpoint: None,
                ports: (51823, 51823),
                lanes: [(1, (set, l1)), (2, (set, l2)), (3, (set, l3))].into(),
            },
        )]
        .into()
    }

    /// As on a real line after a restart of the client: lanes 1 and 3
    /// shake hands within seconds, lane 2 gets none within 60 s. Only lane
    /// 2 fails (it takes another port on the wire), lanes 1 and 3 stay up
    /// and the tunnel's lanes stay on; lane 2 fails again after 2, 4, 8
    /// and 16 minutes, then every 30, until it shakes hands.
    #[test]
    fn a_lane_without_a_handshake_fails_alone_where_the_others_shook_hands() {
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let mut h = LaneHealth::default();
        // (Lanes 1 and 3 renew their sessions all along.)
        let read = |two: Option<LaneSample>| {
            three(
                at(0),
                [
                    sample(Some(4), 5000, 5000),
                    two,
                    sample(Some(8), 5000, 5000),
                ],
            )
        };
        let waiting = || sample(None, 0, 1480);
        h.tick(at(0), &read(waiting()));
        h.tick(at(20), &read(waiting()));
        assert_eq!(h.live(), [(PEER, [1, 3].into())].into());
        let tick = h.tick(at(59), &read(waiting()));
        assert!(tick.failures.is_empty() && tick.lanes_failed.is_empty());
        let tick = h.tick(at(60), &read(waiting()));
        assert!(tick.failures.is_empty(), "{:?}", tick.failures);
        assert_eq!(
            tick.lanes_failed,
            [LaneFailed {
                peer: PEER,
                lane: 2,
                failed: 1,
                waited: FIRST_HANDSHAKE,
                retry: LANE_RETRY,
            }]
        );
        assert_eq!(h.live(), [(PEER, [1, 3].into())].into());
        assert_eq!(
            h.failed(PEER, 2, at(90)),
            Some((1, Duration::from_secs(90)))
        );
        // On its new port it waits 2 minutes, then 4, 8, 16, 30, 30.
        let mut s = 60;
        for (failed, retry) in [(2, 4), (3, 8), (4, 16), (5, 30), (6, 30)] {
            let wait = lane_retry(failed - 1).as_secs();
            let tick = h.tick(at(s + wait - 1), &read(waiting()));
            assert!(tick.lanes_failed.is_empty());
            s += wait;
            let tick = h.tick(at(s), &read(waiting()));
            assert!(tick.failures.is_empty());
            assert_eq!(tick.lanes_failed.len(), 1);
            assert_eq!(tick.lanes_failed[0].failed, failed);
            assert_eq!(tick.lanes_failed[0].retry, Duration::from_secs(retry * 60));
        }
        // It shakes hands: up, its failures gone.
        let tick = h.tick(at(s + 5), &read(sample(Some(1), 300, 1700)));
        assert!(tick.changed);
        assert_eq!(h.live(), [(PEER, [1, 2, 3].into())].into());
        assert_eq!(h.failed(PEER, 2, at(s + 5)), None);
        // Lanes that shook hands and stalled since count as well: the path
        // and the other end took them.
        let mut h = LaneHealth::default();
        h.tick(at(0), &three(at(0), [None, waiting(), waiting()]));
        h.tick(
            at(10),
            &three(at(0), [sample(Some(5), 100, 100), waiting(), waiting()]),
        );
        h.tick(at(11), &three(at(0), [None, waiting(), waiting()]));
        assert_eq!(h.state(PEER, 1), Some(LaneState::Stalled));
        let tick = h.tick(at(60), &three(at(0), [None, waiting(), waiting()]));
        assert!(tick.failures.is_empty());
        assert_eq!(
            tick.lanes_failed.iter().map(|f| f.lane).collect::<Vec<_>>(),
            [2, 3]
        );
    }

    /// A lane whose put the daemon did not see (another network's
    /// reconcile did it, or a round that failed after it) has an older
    /// time as its put, the daemon's start at worst. It still has 60 s
    /// for its first handshake from when it is first seen, not none; a
    /// handshake after that older time admits it.
    #[test]
    fn a_lane_put_at_an_older_time_has_its_minute_from_when_it_is_seen() {
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        // Seen first at 600 s, put "at 0": lanes 1 and 3 shake hands at
        // once, lane 2 does not.
        let read = || {
            three(
                at(0),
                [
                    sample(Some(1), 5000, 5000),
                    sample(None, 0, 148),
                    sample(Some(2), 5000, 5000),
                ],
            )
        };
        let mut h = LaneHealth::default();
        let tick = h.tick(at(600), &read());
        assert!(
            tick.failures.is_empty() && tick.lanes_failed.is_empty(),
            "{tick:?}"
        );
        assert_eq!(h.live(), [(PEER, [1, 3].into())].into());
        let tick = h.tick(at(659), &read());
        assert!(tick.lanes_failed.is_empty(), "{tick:?}");
        let tick = h.tick(at(660), &read());
        assert!(tick.failures.is_empty());
        assert_eq!(
            tick.lanes_failed,
            [LaneFailed {
                peer: PEER,
                lane: 2,
                failed: 1,
                waited: FIRST_HANDSHAKE,
                retry: LANE_RETRY,
            }]
        );
        // No lane shook hands: the tunnel's lanes go off after 60 s from
        // then, not at once.
        let mut h = LaneHealth::default();
        let tick = h.tick(at(600), &tunnel(Role::Client, at(0), sample(None, 0, 148)));
        assert!(tick.failures.is_empty(), "{tick:?}");
        let tick = h.tick(at(659), &tunnel(Role::Client, at(0), sample(None, 0, 592)));
        assert!(tick.failures.is_empty(), "{tick:?}");
        let tick = h.tick(at(660), &tunnel(Role::Client, at(0), sample(None, 0, 740)));
        assert_eq!(tick.failures, [(PEER, Failure::NoHandshake)]);
        // A handshake before it was seen, after its older time: up.
        let mut h = LaneHealth::default();
        h.tick(
            at(600),
            &tunnel(Role::Client, at(0), sample(Some(30), 300, 300)),
        );
        assert_eq!(h.state(PEER, 1), Some(LaneState::Up));
    }

    /// The lane client puts a lane's peer into its device without an
    /// endpoint and gives it one a moment later, once the lane's mark is
    /// in place; the lane server, whose peer kept the lane's port on the
    /// wire over a restart of the client, may shake hands with it in
    /// between. That handshake admits it: the change of its endpoint keeps
    /// its session, and the session is renewed only after 2 minutes.
    #[test]
    fn a_handshake_before_a_lane_peer_got_its_endpoint_admits_it() {
        use wanderlan_core::desired::WgPeerSpec;
        use wanderlan_core::identity::WgSecret;
        use wanderlan_core::sys::WgPeerSet;
        let spec = |endpoint: Option<SocketAddr>, keepalive| WgPeerSpec {
            tunnel: "vxx".into(),
            peer: PEER,
            peer_name: "hq".into(),
            set: WgPeerSet {
                public_key: [3; 32],
                psk: WgSecret::from_bytes([4; 32]),
                endpoint,
                keepalive,
                inner: std::net::Ipv4Addr::new(10, 99, 0, 1),
                range: None,
            },
        };
        let add = [Change::AddWgPeers {
            peers: vec![
                ("wlgx".into(), spec(None, 0)),
                ("wlgx2".into(), spec(None, 0)),
            ],
        }];
        let endpoint = [Change::SetWgPeers {
            name: "wlgx2".into(),
            upsert: vec![spec(Some(SocketAddr::from(([192, 0, 2, 1], 51827))), 25)],
            remove: Vec::new(),
        }];
        assert_eq!(lanes_put(&add), [(PEER, 2)]);
        assert!(lanes_put(&endpoint).is_empty());
        // Put there at 0 s, shaken hands with at 1 s, its endpoint at 2 s:
        // up by the handshake of 1 s.
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let mut set = BTreeMap::new();
        for (s, changes) in [(0, &add[..]), (2, &endpoint[..])] {
            for key in lanes_put(changes) {
                set.insert(key, at(s));
            }
        }
        let mut h = LaneHealth::default();
        let read = |s: u64| -> BTreeMap<SiteId, TunnelSample> {
            [(
                PEER,
                TunnelSample {
                    role: Role::Client,
                    lane0_up: true,
                    lane0_endpoint: None,
                    ports: (51823, 51823),
                    lanes: [(2, (set[&(PEER, 2)], sample(Some(s - 1), 1600, 156)))].into(),
                },
            )]
            .into()
        };
        h.tick(at(17), &read(17));
        assert_eq!(h.state(PEER, 2), Some(LaneState::Up));
        let tick = h.tick(at(62), &read(62));
        assert!(tick.failures.is_empty() && tick.lanes_failed.is_empty());
    }

    fn trial(port: u16, mbit: f64, loss: f64, rtt: f64) -> Trial {
        Trial {
            port,
            score_bps: mbit * 1e6,
            loss,
            base_rtt_ms: rtt,
            outside_port: port,
        }
    }

    #[test]
    fn the_fast_ports_with_the_lowest_round_trip_become_lanes() {
        // The real line's spread: one slow port, the others fast, round
        // trips 24 or 29 ms.
        let lane0 = trial(51823, 260.0, 0.3, 28.0);
        let trials = [
            trial(61001, 255.0, 0.35, 24.0),
            trial(61002, 370.0, 0.07, 29.0),
            trial(61003, 366.0, 0.08, 24.2),
            trial(61004, 369.0, 0.10, 24.5),
            trial(61005, 340.0, 0.15, 23.9),
            trial(61006, 120.0, 0.60, 23.0),
        ];
        let c = choose(&trials, &lane0, 3);
        // The latency lane: the least round trip at half the best score
        // or more (lane 0 is 4 ms slower), then the fast ones near the
        // least round trip.
        assert_eq!(c.ports, [61005, 61003, 61004]);
        assert!(!c.lane0_latency && c.fewer.is_none());
        // Lane 0 near the least round trip: no latency lane.
        let low0 = trial(51823, 260.0, 0.3, 24.0);
        let c = choose(&trials, &low0, 3);
        assert!(c.lane0_latency);
        assert_eq!(c.ports, [61005, 61003, 61004]);
        // Fewer fast ports than lanes.
        let c = choose(&trials[..2], &low0, 3);
        assert_eq!(c.ports, [61002]);
        assert!(c.fewer.is_some());
    }

    #[test]
    fn ports_a_nat_maps_onto_one_are_no_lanes() {
        let lane0 = Trial {
            outside_port: 40000,
            ..trial(51823, 300.0, 0.1, 24.0)
        };
        let same: Vec<Trial> = (0..4)
            .map(|i| Trial {
                outside_port: 40000,
                ..trial(61000 + i, 300.0, 0.1, 24.0)
            })
            .collect();
        let c = choose(&same, &lane0, 3);
        assert!(c.ports.is_empty() && c.fewer.unwrap().contains("NAT"));
        // Two that share one outside port drop out, the rest stays.
        let mut mixed = same.clone();
        for (i, t) in mixed.iter_mut().enumerate() {
            t.outside_port = 41000 + u16::try_from(i / 2 * 2).unwrap();
        }
        mixed[3].outside_port = 42000;
        let c = choose(&mixed, &lane0, 3);
        assert_eq!(c.ports, [61002, 61003]);
    }

    fn window(lane: u8, loss: f64, bhat: f64) -> LaneWindow {
        LaneWindow {
            lane,
            bytes: 50_000_000,
            loss,
            bhat_bps: Some(bhat * 1e6),
            edge_bps: Some(bhat * 1e6),
            busy_together_secs: 60,
            rtt_min_ms: Some(24.0),
            rtt_above_secs: 0,
        }
    }

    #[test]
    fn a_lane_is_weak_by_its_own_loss_its_settled_law_or_its_grown_round_trip() {
        let budget = 0.01;
        // Loss on lane 1 alone while lane 0 is clean.
        let w = weak(
            &[window(0, 0.004, 360.0), window(1, 0.03, 340.0)],
            budget,
            0,
        );
        assert_eq!(w, [(1, Weak::Loss)].into());
        // Every lane loses: the shared link, no lane is weak.
        let w = weak(&[window(0, 0.03, 360.0), window(1, 0.03, 340.0)], budget, 0);
        assert!(w.is_empty());
        // A law that settled below 0.75 of the best.
        let w = weak(
            &[window(0, 0.004, 360.0), window(1, 0.004, 250.0)],
            budget,
            0,
        );
        assert_eq!(w, [(1, Weak::Slow)].into());
        // Not busy together long enough: not yet.
        let mut short = window(1, 0.004, 250.0);
        short.busy_together_secs = 30;
        assert!(weak(&[window(0, 0.004, 360.0), short], budget, 0).is_empty());
        // A grown round trip, but not on the latency lane.
        let mut slow_rtt = window(2, 0.004, 360.0);
        slow_rtt.rtt_above_secs = 300;
        let w = weak(&[window(0, 0.004, 360.0), slow_rtt], budget, 0);
        assert_eq!(w, [(2, Weak::Rtt)].into());
        assert!(weak(&[window(0, 0.004, 360.0), slow_rtt], budget, 2).is_empty());
        // Too little traffic: never judged.
        let mut idle = window(1, 0.5, 10.0);
        idle.bytes = 1000;
        assert!(weak(&[window(0, 0.0, 360.0), idle], budget, 0).is_empty());
    }

    #[test]
    fn re_rolls_need_a_clearly_better_port_and_pause_after_three_in_vain() {
        let current = trial(61001, 250.0, 0.3, 24.0);
        assert_eq!(
            reroll(
                &current,
                &[
                    trial(61010, 280.0, 0.1, 24.0),
                    trial(61011, 300.0, 0.1, 24.0)
                ],
                Weak::Slow
            ),
            Some(61011)
        );
        assert_eq!(
            reroll(&current, &[trial(61010, 280.0, 0.1, 24.0)], Weak::Slow),
            None
        );
        // A lower round trip at nearly the score, for a lane weak by it.
        let far = trial(61001, 360.0, 0.1, 30.0);
        assert_eq!(
            reroll(&far, &[trial(61012, 330.0, 0.1, 24.0)], Weak::Rtt),
            Some(61012)
        );
        assert_eq!(
            reroll(&far, &[trial(61012, 330.0, 0.1, 24.0)], Weak::Slow),
            None
        );
        let t0 = Instant::now();
        let mut r = Rerolls::default();
        assert!(r.may(PEER, 1, t0));
        r.ran(PEER, 1, t0, false);
        assert!(!r.may(PEER, 1, t0 + Duration::from_secs(60)));
        let mut t = t0;
        for _ in 0..2 {
            t += REROLL_EVERY;
            assert!(r.may(PEER, 1, t));
            r.ran(PEER, 1, t, false);
        }
        assert!(!r.may(PEER, 1, t + REROLL_EVERY));
        assert!(r.may(PEER, 1, t + REROLL_PAUSE));
        assert_eq!(r.count(PEER, 1), 3);
    }

    #[test]
    fn a_number_of_lanes_is_forced_by_name_or_for_every_tunnel() {
        let text = "* 4\n\nlab 8\nold box 2\nlab  16 \nnonsense\nhq many\nzero 0\n";
        assert_eq!(forced(text, "lab"), Some(16), "the last one holds");
        assert_eq!(forced(text, "old box"), Some(2));
        assert_eq!(forced(text, "hq"), Some(4), "no number: as every tunnel");
        assert_eq!(forced(text, "zero"), Some(4));
        assert_eq!(forced("lab 8", "hq"), None);
        assert_eq!(forced("", "hq"), None);
    }

    #[test]
    fn kept_ports_age_out_after_a_day() {
        let file: PortsFile = serde_json::from_str(
            r#"{"peers":{"abc":[{"lane":1,"port":61001,"t":1000},{"lane":2,"port":61002,"score_bps":3e8,"base_rtt_ms":24.0,"t":100}]}}"#,
        )
        .unwrap();
        assert_eq!(
            file.young("abc", 1000 + 3600),
            [(1, 61001), (2, 61002)].into()
        );
        assert_eq!(file.young("abc", 100 + 86_400), [(1, 61001)].into());
        assert!(file.young("other", 1000).is_empty());
        let back: PortsFile = serde_json::from_str(&serde_json::to_string(&file).unwrap()).unwrap();
        assert_eq!(back, file);
    }
}
