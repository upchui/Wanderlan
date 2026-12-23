//! The switch check: is a trunk with a VLAN mapping in one switch network
//! with a peer, and do DHCP replies get lost there?
//!
//! A site that maps VLAN V of the network to another VLAN on its trunk
//! drops V as it is there (see `desired::dropped_mappings`). Where the trunk
//! and the trunk of a peer are in one switch network, frames the peer puts
//! out in V still arrive at the trunk in V: the switch sees every device of
//! the mapped VLAN twice, at its own port in the mapped VLAN and at the
//! peer's port in V. That is harmless, unless the switch binds a device to
//! one port (DHCP snooping, port security): then it may send the device's
//! traffic, above all its DHCP replies, to the wrong port.
//!
//! Every [`INTERVAL`] (and when the tunnels change) a marker frame in V goes
//! into every tunnel of the trunk's segment that carries V: the peer floods
//! it (its destination is never learned) out of its trunk. A small BPF
//! program on the ingress of the trunk looks for it there in V, before the
//! program of wanderlan drops it, only while the check waits for it
//! ([`switch_check::Marker`], `wl marker <V>`); where none can be put in
//! place (no BPF), a tap (AF_PACKET). One marker seen means shared;
//! [`MISSES`] in a row without one mean no longer.
//!
//! While a trunk is shared, the DHCP of the mapped VLAN is watched
//! ([`DhcpWatch`]): the requests that come in at the trunk and the replies
//! for their clients (from the tunnels, or from the trunk itself). Programs
//! on the ingress of the trunk and of those tunnels count them per client
//! into a map ([`switch_check::Watch`], `wl watch …`), which a task reads
//! every [`POLL`] and turns into the frames the watch takes; where no
//! program can be put in place, taps do (a thread per trunk). Requests of
//! a client that go unanswered [`UNANSWERED`] times in a row are reported:
//! the daemon then asks for broadcast replies, and warns if they get lost
//! all the same.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tracing::{debug, warn};
use wanderlan_core::loopguard::format_mac;
use wanderlan_core::sys::nft_ip::KEEPALIVE_ETHERTYPE;
use wanderlan_core::sys::switch_check::{self, DhcpSeen, WatchSpec};

use crate::daemon::Input;
use crate::rawframe::{self, Tap};

/// How often a trunk is checked.
pub const INTERVAL: Duration = Duration::from_secs(30);
/// How long a check waits for the marker (a check under way ends within it,
/// also once the network has no targets any more).
pub const WAIT: Duration = Duration::from_secs(2);
/// How often it looks whether the program saw the marker meanwhile.
const LOOK: Duration = Duration::from_millis(50);
/// Checks in a row without the marker until a trunk counts as alone again.
pub const MISSES: u8 = 3;
/// Magic of the marker, after the ethertype.
const MAGIC: &[u8; 4] = b"WLSH";
/// Version of the marker.
const VERSION: u8 = 1;
/// Destination of the marker: locally administered unicast that nobody
/// sends from, so no bridge or switch learns it and all of them flood it;
/// no host takes it.
const MARKER_DST: [u8; 6] = [0x02, 0x77, 0x6c, 0x73, 0x68, 0x00];
/// Length of the random part that tells this run's marker.
const NONCE_LEN: usize = 8;
/// Length of the marker (a minimal Ethernet frame with its tag).
const MARKER_LEN: usize = 64;

/// How long a DHCP request waits for a reply.
pub const REPLY_WAIT: Duration = Duration::from_secs(10);
/// Unanswered DHCP requests of one client in a row that are reported.
pub const UNANSWERED: u8 = 3;
/// A client that asked nothing for so long is forgotten.
const FORGET: Duration = Duration::from_secs(600);
/// The most clients one DHCP watch keeps: a device on the LAN that floods
/// requests from made-up addresses (a starvation tool) fills no more
/// memory; new ones wait until others are forgotten.
const MAX_CLIENTS: usize = 4096;
/// How often the map of the DHCP watch is read.
pub const POLL: Duration = Duration::from_secs(1);
/// The most requests of one client a read of the map hands on (a client
/// that asks more often than that in a second is reported all the same),
/// and the most of its requests that wait for a reply.
const MAX_REQUESTS: u64 = 16;
/// The most frames the watch with taps reads of one tap before it looks
/// at the time, its clients and its stop again: the requests of a client
/// of one read of the map, and the replies and the other clients of a
/// busy LAN beside them.
const FRAMES_PER_PASS: u64 = MAX_REQUESTS + 1024;

/// One mapped VLAN of a trunk to check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// The trunk interface.
    pub trunk: String,
    /// The VLAN of the network that the trunk drops as it is.
    pub vid: u16,
    /// The VLAN on the trunk; `None` for untagged.
    pub local: Option<u16>,
    /// The tunnels of the trunk's segment that carry the VLAN (up).
    pub tunnels: Vec<String>,
    /// The DHCP requests from there ask for broadcast replies (the rule is
    /// in place).
    pub broadcast: bool,
}

/// What to check.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Targets {
    /// The mapped VLANs of the trunks.
    pub list: Vec<Target>,
    /// The source address of the markers (from this site's identity).
    pub source: [u8; 6],
}

/// What the DHCP watch of a shared trunk found about one client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DhcpEvent {
    /// Its requests went unanswered [`UNANSWERED`] times in a row; with
    /// `broadcast` all of them asked for broadcast replies.
    Unanswered {
        /// Sent while the broadcast rule was in place.
        broadcast: bool,
    },
    /// Reported before, it got a reply now (or stopped asking).
    Recovered,
    /// The watch started (anew): nothing is known about any client.
    Restarted,
}

/// The source address of the markers of a site: locally administered
/// unicast, from `seed` (e.g. the fingerprint of its identity), so that the
/// bridges of the peers learn one address per site.
pub fn marker_source(seed: &str) -> [u8; 6] {
    // FNV-1a.
    let hash = seed.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3)
    });
    let [a, b, c, d, ..] = hash.to_be_bytes();
    [0x06, 0x77, a, b, c, d]
}

/// The marker in VLAN `vid` (tagged in the frame: it goes straight into a
/// tunnel interface, not through the bridge).
fn marker_frame(vid: u16, source: [u8; 6], nonce: &[u8; NONCE_LEN]) -> [u8; MARKER_LEN] {
    let mut frame = [0u8; MARKER_LEN];
    frame[..6].copy_from_slice(&MARKER_DST);
    frame[6..12].copy_from_slice(&source);
    frame[12..14].copy_from_slice(&0x8100u16.to_be_bytes());
    frame[14..16].copy_from_slice(&(vid & 0x0fff).to_be_bytes());
    frame[16..18].copy_from_slice(&KEEPALIVE_ETHERTYPE.to_be_bytes());
    frame[18..22].copy_from_slice(MAGIC);
    frame[22] = VERSION;
    frame[23..23 + NONCE_LEN].copy_from_slice(nonce);
    frame
}

/// The marker as it comes in at the trunk (the receive path moves the tag
/// into the metadata), up to the end of the nonce: what the program of the
/// check compares (all but the source address).
fn marker_head(frame: &[u8; MARKER_LEN]) -> Vec<u8> {
    let mut head = frame[..12].to_vec();
    head.extend_from_slice(&frame[16..23 + NONCE_LEN]);
    head
}

/// True if `frame`, as a tap gets it (the kernel took the VLAN tag out),
/// is the marker with `nonce`.
fn is_marker(frame: &[u8], nonce: &[u8; NONCE_LEN]) -> bool {
    frame.get(..6) == Some(&MARKER_DST[..])
        && frame.get(12..14) == Some(&KEEPALIVE_ETHERTYPE.to_be_bytes()[..])
        && frame.get(14..18) == Some(&MAGIC[..])
        && frame.get(18) == Some(&VERSION)
        && frame.get(19..19 + NONCE_LEN) == Some(&nonce[..])
}

/// A BOOTP message: a request (else a reply) of client `client`.
fn parse_bootp(frame: &[u8]) -> Option<(bool, [u8; 6])> {
    // IPv4 right after the Ethernet header (the tap gets it untagged), its
    // header length from the first byte, then 8 bytes UDP.
    let ihl = usize::from(frame.get(14)? & 0x0f) * 4;
    let bootp = frame.get(14 + ihl + 8..)?;
    let client: [u8; 6] = bootp.get(28..34)?.try_into().ok()?;
    match bootp.first()? {
        1 => Some((true, client)),
        2 => Some((false, client)),
        _ => None,
    }
}

/// One client of the DHCP watch.
#[derive(Debug)]
struct Client {
    /// Its requests that wait for a reply: when, and whether they asked for
    /// broadcast replies.
    pending: Vec<(Instant, bool)>,
    /// Unanswered in a row.
    unanswered: u8,
    /// The last request.
    last: Instant,
    /// Reported as unanswered.
    reported: bool,
}

/// The DHCP of one mapped VLAN: which clients get no replies.
#[derive(Debug, Default)]
pub struct DhcpWatch {
    clients: HashMap<[u8; 6], Client>,
    broadcast: bool,
    /// It was full and said so (once until there is room again).
    full: bool,
}

impl DhcpWatch {
    /// The requests from now on ask for broadcast replies (or no longer):
    /// only those count from now on, every client may be reported anew.
    pub fn set_broadcast(&mut self, on: bool) {
        if on == self.broadcast {
            return;
        }
        self.broadcast = on;
        for client in self.clients.values_mut() {
            client.unanswered = 0;
            client.reported = false;
        }
    }

    /// A DHCP frame as a tap gets it: from the trunk (`from_trunk`) or a
    /// tunnel (see [`DhcpWatch::bootp`]).
    pub fn frame(
        &mut self,
        now: Instant,
        from_trunk: bool,
        frame: &[u8],
    ) -> Vec<([u8; 6], DhcpEvent)> {
        match parse_bootp(frame) {
            Some((request, mac)) => self.bootp(now, from_trunk, request, mac),
            None => Vec::new(),
        }
    }

    /// A BOOTP request (else a reply) of client `mac`: from the trunk
    /// (`from_trunk`) or a tunnel. Requests count only from the trunk (the
    /// clients of this site); a reply for a client answers all its
    /// requests.
    pub fn bootp(
        &mut self,
        now: Instant,
        from_trunk: bool,
        request: bool,
        mac: [u8; 6],
    ) -> Vec<([u8; 6], DhcpEvent)> {
        if request {
            let known = self.clients.contains_key(&mac);
            if from_trunk && !known && self.clients.len() >= MAX_CLIENTS {
                if !std::mem::replace(&mut self.full, true) {
                    tracing::warn!(
                        "The DHCP watch keeps {MAX_CLIENTS} clients at most: new ones are not watched until others are forgotten (a device floods requests?)"
                    );
                }
            } else if from_trunk {
                let client = self.clients.entry(mac).or_insert(Client {
                    pending: Vec::new(),
                    unanswered: 0,
                    last: now,
                    reported: false,
                });
                // (One that floods keeps the first of them waiting.)
                if client.pending.len() < MAX_REQUESTS as usize {
                    client.pending.push((now, self.broadcast));
                }
                client.last = now;
            }
            return Vec::new();
        }
        let Some(client) = self.clients.get_mut(&mac) else {
            return Vec::new();
        };
        client.pending.clear();
        client.unanswered = 0;
        if std::mem::take(&mut client.reported) {
            vec![(mac, DhcpEvent::Recovered)]
        } else {
            Vec::new()
        }
    }

    /// Requests without a reply for [`REPLY_WAIT`] count as unanswered
    /// (those sent before the last change of the broadcast rule do not);
    /// clients that asked nothing for long are forgotten.
    pub fn tick(&mut self, now: Instant) -> Vec<([u8; 6], DhcpEvent)> {
        let mut events = Vec::new();
        let broadcast = self.broadcast;
        self.clients.retain(|mac, client| {
            let (expired, waiting): (Vec<_>, Vec<_>) = client
                .pending
                .iter()
                .partition(|(at, _)| now.duration_since(*at) >= REPLY_WAIT);
            client.pending = waiting;
            for (_, asked_broadcast) in expired {
                if asked_broadcast != broadcast {
                    continue;
                }
                client.unanswered = client.unanswered.saturating_add(1);
                if client.unanswered >= UNANSWERED && !client.reported {
                    client.reported = true;
                    events.push((*mac, DhcpEvent::Unanswered { broadcast }));
                }
            }
            let forget = client.pending.is_empty() && now.duration_since(client.last) >= FORGET;
            if forget && client.reported {
                events.push((*mac, DhcpEvent::Recovered));
            }
            !forget
        });
        self.full &= self.clients.len() >= MAX_CLIENTS;
        events
    }
}

/// Starts the switch check; it reports changes as
/// [`Input::SharedSwitch`] and [`Input::Dhcp`].
pub fn spawn(targets: watch::Receiver<Targets>, inputs: mpsc::Sender<Input>) -> JoinHandle<()> {
    tokio::spawn(run(targets, inputs))
}

/// What is known about one target: shared, and the misses in a row.
#[derive(Debug, Default, Clone, Copy)]
struct Seen {
    shared: bool,
    misses: u8,
}

/// What the map of the BPF watch had of one client on one interface in one
/// VLAN the last time it was read: its requests and the replies for it.
type Counted = HashMap<(u32, Option<u16>, [u8; 6]), (u64, u64)>;

/// Where the frames of one target are in the map of the BPF watch.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Places {
    /// The trunk (its index) and its VLAN of the mapping, once it has a
    /// filter.
    trunk: Option<(u32, Option<u16>)>,
    /// The tunnels with a filter (their indexes) and the source VLAN.
    tunnels: BTreeSet<(u32, u16)>,
}

impl Places {
    /// Where `seen` comes from: the trunk (true) or a tunnel (false); `None`
    /// if from neither.
    fn side(&self, seen: &DhcpSeen) -> Option<bool> {
        if self.trunk == Some((seen.index, seen.vlan)) {
            return Some(true);
        }
        let vid = seen.vlan?;
        self.tunnels.contains(&(seen.index, vid)).then_some(false)
    }
}

/// What the map had at `places` (the start of a watch: nothing of it is
/// new).
fn counted(places: &Places, seen: &[DhcpSeen]) -> Counted {
    seen.iter()
        .filter(|s| places.side(s).is_some())
        .map(|s| ((s.index, s.vlan, s.client), (s.requests, s.replies)))
        .collect()
}

/// Hands what the map counted at `places` since `counted` (updated; an
/// entry no longer there is forgotten) to `watch` as the frames a tap would
/// have seen, `now` when the map was read: per client the requests at the
/// trunk at the time of the last one, the replies (at the trunk or from a
/// tunnel) at the time of the last one; those that came first first.
fn feed(
    watch: &mut DhcpWatch,
    counted: &mut Counted,
    places: &Places,
    now: Instant,
    seen: &[DhcpSeen],
) -> Vec<([u8; 6], DhcpEvent)> {
    /// What is new of one client.
    #[derive(Default)]
    struct New {
        requests: u64,
        last_request: Option<Instant>,
        replies: u64,
        last_reply: Option<Instant>,
    }
    // Fewer than before: the entry was made anew (the map drops the oldest
    // when it is full).
    let more = |count: u64, before: u64| count.checked_sub(before).unwrap_or(count);
    let at = |age: Option<Duration>| age.map(|a| now.checked_sub(a).unwrap_or(now));
    let mut new: BTreeMap<[u8; 6], New> = BTreeMap::new();
    let mut there = HashSet::new();
    for s in seen {
        let Some(from_trunk) = places.side(s) else {
            continue;
        };
        let key = (s.index, s.vlan, s.client);
        there.insert(key);
        let (requests, replies) = counted
            .insert(key, (s.requests, s.replies))
            .unwrap_or_default();
        let n = new.entry(s.client).or_default();
        let requests = if from_trunk {
            more(s.requests, requests)
        } else {
            0
        };
        if requests > 0 {
            n.requests += requests;
            n.last_request = n.last_request.max(at(s.last_request));
        }
        let replies = more(s.replies, replies);
        if replies > 0 {
            n.replies += replies;
            n.last_reply = n.last_reply.max(at(s.last_reply));
        }
    }
    counted.retain(|key, _| there.contains(key));
    let mut events = Vec::new();
    for (client, n) in new {
        let request_at = n.last_request.unwrap_or(now);
        let reply_at = n.last_reply.unwrap_or(now);
        let reply_first = n.replies > 0 && n.requests > 0 && reply_at < request_at;
        if reply_first {
            events.extend(watch.bootp(reply_at, false, false, client));
        }
        // After a reply (the last request came later): only that one waits,
        // those before it were answered.
        let requests = if reply_first { 1 } else { n.requests };
        for _ in 0..requests.min(MAX_REQUESTS) {
            events.extend(watch.bootp(request_at, true, true, client));
        }
        if n.replies > 0 && !reply_first {
            events.extend(watch.bootp(reply_at, false, false, client));
        }
    }
    events
}

/// The DHCP watch of one shared target in BPF: what its clients did, what
/// the map had the last time.
#[derive(Debug)]
struct BpfWatch {
    target: Target,
    watch: DhcpWatch,
    /// `None` before the first read (what the map had then came before).
    counted: Option<Counted>,
    /// The indexes of its interfaces as they were: one made anew starts
    /// the watch anew (as the taps were opened anew).
    indexes: BTreeMap<String, u32>,
}

impl BpfWatch {
    fn new(target: &Target) -> Self {
        let mut watch = DhcpWatch::default();
        watch.set_broadcast(target.broadcast);
        Self {
            target: target.clone(),
            watch,
            counted: None,
            indexes: BTreeMap::new(),
        }
    }

    /// The filters it needs: requests and replies at the trunk in its VLAN,
    /// replies from the tunnels in the source VLAN.
    fn wants(&self, out: &mut BTreeMap<String, WatchSpec>) {
        let trunk = out.entry(self.target.trunk.clone()).or_default();
        trunk.vlans.insert(self.target.local);
        trunk.requests = true;
        for tunnel in &self.target.tunnels {
            out.entry(tunnel.clone())
                .or_default()
                .vlans
                .insert(Some(self.target.vid));
        }
    }

    /// One read of the map (`seen`; `indexes`: the interfaces with a
    /// filter) at `now`: what the watch reports.
    fn read(
        &mut self,
        now: Instant,
        seen: &[DhcpSeen],
        indexes: &BTreeMap<String, u32>,
    ) -> Vec<([u8; 6], DhcpEvent)> {
        let index = |name: &String| indexes.get(name).copied();
        let places = Places {
            trunk: index(&self.target.trunk).map(|i| (i, self.target.local)),
            tunnels: self
                .target
                .tunnels
                .iter()
                .filter_map(index)
                .map(|i| (i, self.target.vid))
                .collect(),
        };
        let mut anew = false;
        for name in std::iter::once(&self.target.trunk).chain(&self.target.tunnels) {
            if let Some(i) = index(name) {
                anew |= self
                    .indexes
                    .insert(name.clone(), i)
                    .is_some_and(|was| was != i);
            }
        }
        match &mut self.counted {
            Some(counted) if !anew => {
                let mut events = feed(&mut self.watch, counted, &places, now, seen);
                events.extend(self.watch.tick(now));
                events
            }
            _ => {
                if anew {
                    debug!(
                        "An interface of the DHCP watch at {} is new: watching anew",
                        self.target.trunk
                    );
                }
                let broadcast = self.watch.broadcast;
                self.watch = DhcpWatch::default();
                self.watch.set_broadcast(broadcast);
                self.counted = Some(counted(&places, seen));
                // What was reported before (by an earlier watch) no longer
                // holds.
                vec![([0; 6], DhcpEvent::Restarted)]
            }
        }
    }
}

/// The DHCP watch of one shared target.
enum Watched {
    /// In BPF.
    Bpf(BpfWatch),
    /// With taps, where it cannot be in BPF.
    Tap(Observer),
}

impl Watched {
    fn target(&self) -> &Target {
        match self {
            Self::Bpf(w) => &w.target,
            Self::Tap(o) => &o.target,
        }
    }

    /// The same target watched with taps from now on (`why` not in BPF).
    fn watch_with_taps(&mut self, why: &str, inputs: &mpsc::Sender<Input>) {
        if let Self::Bpf(w) = self {
            debug!("The DHCP at {} is watched with taps: {why}", w.target.trunk);
            let mut target = w.target.clone();
            target.broadcast = w.watch.broadcast;
            *self = Self::Tap(Observer::start(&target, inputs.clone()));
        }
    }
}

/// The DHCP watch of the shared targets in `shared` (each with a tunnel),
/// until it closes: in BPF ([`switch_check::Watch`], read every [`POLL`]),
/// else with taps ([`Observer`]). Its filters go when it ends.
async fn watch_dhcp(mut shared: watch::Receiver<Vec<Target>>, inputs: mpsc::Sender<Input>) {
    let mut bpf: Option<switch_check::Watch> = None;
    // Why the DHCP cannot be watched in BPF here, once that turned out.
    let mut no_bpf: Option<String> = None;
    let mut watched: BTreeMap<(String, u16), Watched> = BTreeMap::new();
    // The last error reading the map, logged when it changes.
    let mut failed: Option<String> = None;
    let mut verified = Instant::now();
    'watch: loop {
        let list = shared.borrow_and_update().clone();
        // Started anew when its tunnels or its VLAN of the mapping change.
        watched.retain(|(trunk, vid), w| {
            list.iter().any(|t| {
                t.trunk == *trunk
                    && t.vid == *vid
                    && t.tunnels == w.target().tunnels
                    && t.local == w.target().local
            })
        });
        for target in &list {
            let key = (target.trunk.clone(), target.vid);
            let w = watched.entry(key).or_insert_with(|| match no_bpf {
                None => Watched::Bpf(BpfWatch::new(target)),
                Some(_) => Watched::Tap(Observer::start(target, inputs.clone())),
            });
            match w {
                Watched::Bpf(w) => w.watch.set_broadcast(target.broadcast),
                Watched::Tap(o) => o.broadcast.store(target.broadcast, Ordering::Relaxed),
            }
        }
        let in_bpf =
            |watched: &BTreeMap<_, Watched>| watched.values().any(|w| matches!(w, Watched::Bpf(_)));
        if in_bpf(&watched) && bpf.is_none() && no_bpf.is_none() {
            match switch_check::Watch::new() {
                Ok(w) => bpf = Some(w),
                Err(why) => no_bpf = Some(why),
            }
        }
        if let Some(why) = &no_bpf {
            for w in watched.values_mut() {
                w.watch_with_taps(why, &inputs);
            }
        }
        let mut events = Vec::new();
        if let Some(w) = bpf.as_mut().filter(|_| in_bpf(&watched)) {
            let mut wanted = BTreeMap::new();
            for t in watched.values() {
                if let Watched::Bpf(t) = t {
                    t.wants(&mut wanted);
                }
            }
            if verified.elapsed() >= INTERVAL {
                verified = Instant::now();
                w.verify().await;
            }
            let errors = w.set(&wanted).await;
            for t in watched.values_mut() {
                let target = t.target();
                let why = std::iter::once(&target.trunk)
                    .chain(&target.tunnels)
                    .find_map(|name| errors.get(name))
                    .cloned();
                if let Some(why) = why {
                    t.watch_with_taps(&why, &inputs);
                }
            }
            match w.seen(FORGET) {
                Ok(seen) => {
                    failed = None;
                    let (now, indexes) = (Instant::now(), w.indexes());
                    for t in watched.values_mut() {
                        if let Watched::Bpf(t) = t {
                            let target = &t.target;
                            let key = (target.trunk.clone(), target.vid, target.local);
                            let read = t.read(now, &seen, &indexes);
                            events.extend(read.into_iter().map(|e| (key.clone(), e)));
                        }
                    }
                }
                Err(e) => {
                    if failed.as_ref() != Some(&e) {
                        warn!("The DHCP watch: {e}");
                        failed = Some(e);
                    }
                }
            }
        }
        // The last one in BPF went: its filters and map too.
        if !in_bpf(&watched)
            && let Some(w) = bpf.take()
        {
            w.stop().await;
        }
        for ((trunk, vid, local), (client, event)) in events {
            let input = Input::Dhcp {
                trunk,
                vid,
                local,
                client: format_mac(&client),
                event,
            };
            if inputs.send(input).await.is_err() {
                break 'watch;
            }
        }
        tokio::select! {
            r = shared.changed() => if r.is_err() { break },
            () = tokio::time::sleep(POLL) => {}
        }
    }
    if let Some(w) = bpf.take() {
        w.stop().await;
    }
}

/// The DHCP watch of one shared target with taps (a thread), where it
/// cannot be in BPF; stops when dropped.
struct Observer {
    target: Target,
    stop: Arc<AtomicBool>,
    broadcast: Arc<AtomicBool>,
}

impl Observer {
    fn start(target: &Target, inputs: mpsc::Sender<Input>) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let broadcast = Arc::new(AtomicBool::new(target.broadcast));
        let (t, s, b) = (target.clone(), stop.clone(), broadcast.clone());
        let started = std::thread::Builder::new()
            .name("dhcp watch".into())
            .spawn(move || observe(&t, &s, &b, &inputs));
        if let Err(e) = started {
            warn!("Cannot watch the DHCP at {}: {e}", target.trunk);
        }
        Self {
            target: target.clone(),
            stop,
            broadcast,
        }
    }
}

impl Drop for Observer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// The DHCP watch of `target` with taps until `stop`.
fn observe(
    target: &Target,
    stop: &AtomicBool,
    broadcast: &AtomicBool,
    inputs: &mpsc::Sender<Input>,
) {
    let mut failed: Option<String> = None;
    while !stop.load(Ordering::Relaxed) {
        let taps = Tap::open_dhcp(&target.trunk, target.local).and_then(|trunk| {
            let tunnels = target
                .tunnels
                .iter()
                .map(|t| Tap::open_dhcp(t, Some(target.vid)))
                .collect::<io::Result<Vec<Tap>>>()?;
            Ok((trunk, tunnels))
        });
        let (trunk, tunnels) = match taps {
            Ok(taps) => taps,
            Err(e) => {
                let message = e.to_string();
                if failed.as_ref() != Some(&message) {
                    warn!("Cannot watch the DHCP at {}: {message}", target.trunk);
                    failed = Some(message);
                }
                std::thread::sleep(INTERVAL);
                continue;
            }
        };
        // Back here when an interface was made anew: open the taps again.
        if !watch_taps(target, &trunk, &tunnels, stop, broadcast, inputs) {
            return;
        }
        failed = None;
    }
}

/// Watches with taps until `stop` (false) or until an interface is made
/// anew (true).
fn watch_taps(
    target: &Target,
    trunk: &Tap,
    tunnels: &[Tap],
    stop: &AtomicBool,
    broadcast: &AtomicBool,
    inputs: &mpsc::Sender<Input>,
) -> bool {
    let send = |client: [u8; 6], event| {
        inputs
            .blocking_send(Input::Dhcp {
                trunk: target.trunk.clone(),
                vid: target.vid,
                local: target.local,
                client: format_mac(&client),
                event,
            })
            .is_ok()
    };
    // What was reported before (by an earlier watch) no longer holds.
    if !send([0; 6], DhcpEvent::Restarted) {
        return false;
    }
    let mut watch = DhcpWatch::default();
    let mut buf = [0u8; 512];
    let all: Vec<&Tap> = std::iter::once(trunk).chain(tunnels).collect();
    let mut looked = Instant::now();
    while !stop.load(Ordering::Relaxed) {
        if looked.elapsed() >= INTERVAL {
            looked = Instant::now();
            if all.iter().any(|t| t.stale()) {
                debug!(
                    "An interface of the DHCP watch at {} is new: opening it again",
                    target.trunk
                );
                return true;
            }
        }
        watch.set_broadcast(broadcast.load(Ordering::Relaxed));
        let mut events = Vec::new();
        if Tap::poll(&all, POLL) {
            // (The trunk is the first: only its requests count.)
            for (i, tap) in all.iter().enumerate() {
                each_frame(
                    |b| tap.try_recv(b),
                    &mut buf,
                    FRAMES_PER_PASS,
                    |frame| {
                        events.extend(watch.frame(Instant::now(), i == 0, frame));
                    },
                );
            }
        }
        events.extend(watch.tick(Instant::now()));
        for (client, event) in events {
            if !send(client, event) {
                return false;
            }
        }
    }
    false
}

/// Hands each frame that `recv` has ready (read into `buf`) to `take`,
/// `most` at most ([`FRAMES_PER_PASS`]).
fn each_frame(
    mut recv: impl FnMut(&mut [u8]) -> Option<usize>,
    buf: &mut [u8],
    most: u64,
    mut take: impl FnMut(&[u8]),
) {
    for _ in 0..most {
        let Some(n) = recv(buf) else {
            break;
        };
        take(buf.get(..n).unwrap_or_default());
    }
}

/// Until the sender of `rx` is gone.
async fn closed<T>(rx: &watch::Receiver<T>) {
    let mut rx = rx.clone();
    while rx.changed().await.is_ok() {}
}

async fn run(mut targets: watch::Receiver<Targets>, inputs: mpsc::Sender<Input>) {
    let mut seen: BTreeMap<(String, u16), Seen> = BTreeMap::new();
    // The last error per target, logged when it changes.
    let mut failing: BTreeMap<(String, u16), String> = BTreeMap::new();
    // Why the marker is looked for with a tap, logged when it changes.
    let mut tap: Option<String> = None;
    // The DHCP watch of the shared targets: a task of its own (it reads
    // every second), until they close.
    let (watching, shared_targets) = watch::channel(Vec::new());
    let dhcp = tokio::spawn(watch_dhcp(shared_targets, inputs.clone()));
    'run: loop {
        let current = targets.borrow_and_update().clone();
        seen.retain(|(trunk, vid), _| {
            current
                .list
                .iter()
                .any(|t| t.trunk == *trunk && t.vid == *vid)
        });
        failing.retain(|(trunk, vid), _| {
            current
                .list
                .iter()
                .any(|t| t.trunk == *trunk && t.vid == *vid)
        });
        follow(&current, &seen, &watching);
        for target in current.list.iter().filter(|t| !t.tunnels.is_empty()) {
            let key = (target.trunk.clone(), target.vid);
            // The network goes: no check after that (one under way is
            // called off, its marker removed).
            let result = tokio::select! {
                r = check(target, current.source, &mut tap) => r,
                () = closed(&targets) => break 'run,
            };
            // Nothing went out (the tunnels are down) or the check failed:
            // not seen, so a trunk that was shared counts as alone after a
            // while (and its DHCP is no longer watched).
            let hit = match result {
                Ok(Some(hit)) => {
                    if failing.remove(&key).is_some() {
                        debug!("The switch check of {} works again", target.trunk);
                    }
                    hit
                }
                Ok(None) => false,
                Err(e) => {
                    let message = e.to_string();
                    if failing.get(&key) != Some(&message) {
                        warn!(
                            "Cannot check whether {} is in one switch network with a peer: {message}",
                            target.trunk
                        );
                        failing.insert(key.clone(), message);
                    }
                    false
                }
            };
            let entry = seen.entry(key).or_default();
            let was = entry.shared;
            if hit {
                entry.shared = true;
                entry.misses = 0;
            } else if entry.shared {
                entry.misses = entry.misses.saturating_add(1);
                if entry.misses >= MISSES {
                    entry.shared = false;
                    entry.misses = 0;
                }
            }
            let shared = entry.shared;
            if shared != was {
                let input = Input::SharedSwitch {
                    trunk: target.trunk.clone(),
                    vid: target.vid,
                    local: target.local,
                    shared,
                };
                if inputs.send(input).await.is_err() {
                    break 'run;
                }
                // The DHCP watch at once, not after the other checks.
                follow(&current, &seen, &watching);
            }
        }
        follow(&current, &seen, &watching);
        tokio::select! {
            r = targets.changed() => if r.is_err() { break },
            () = tokio::time::sleep(INTERVAL) => {}
        }
    }
    // The DHCP watch ends with its targets (its filters go).
    drop(watching);
    let _ = dhcp.await;
}

/// Tells the DHCP watch the shared targets with tunnels (it starts a watch
/// anew when its tunnels change) and whether the broadcast rule is in
/// place.
fn follow(
    current: &Targets,
    seen: &BTreeMap<(String, u16), Seen>,
    watching: &watch::Sender<Vec<Target>>,
) {
    // Without a tunnel that is up no reply can come from a peer: nothing
    // to watch.
    let shared: Vec<Target> = current
        .list
        .iter()
        .filter(|t| !t.tunnels.is_empty())
        .filter(|t| {
            seen.get(&(t.trunk.clone(), t.vid))
                .is_some_and(|s| s.shared)
        })
        .cloned()
        .collect();
    watching.send_if_modified(|list| {
        let changed = *list != shared;
        *list = shared;
        changed
    });
}

/// Where a check looks for its marker.
enum Look {
    /// The program on the trunk.
    Bpf(switch_check::Marker),
    /// A tap, where no program can be put in place.
    Tap(Tap),
}

impl Look {
    /// Starts looking for `frame` at the trunk of `target`: in BPF, else
    /// with a tap (`tap`: why, logged when it changes).
    async fn start(
        target: &Target,
        frame: &[u8; MARKER_LEN],
        tap: &mut Option<String>,
    ) -> io::Result<Self> {
        match switch_check::Marker::start(&target.trunk, target.vid, &marker_head(frame)).await {
            Ok(marker) => {
                if tap.take().is_some() {
                    debug!("The switch check looks for its marker in BPF again");
                }
                Ok(Self::Bpf(marker))
            }
            Err(why) => {
                if tap.as_ref() != Some(&why) {
                    debug!("The switch check looks for its marker with a tap: {why}");
                    *tap = Some(why);
                }
                let (trunk, vid) = (target.trunk.clone(), target.vid);
                let opened = tokio::task::spawn_blocking(move || {
                    Tap::open(&trunk, KEEPALIVE_ETHERTYPE, *MAGIC, Some(vid))
                })
                .await
                .map_err(io::Error::other)??;
                Ok(Self::Tap(opened))
            }
        }
    }

    /// Waits up to [`WAIT`] for the marker with `nonce`: whether it came.
    /// The program goes.
    async fn wait(self, nonce: [u8; NONCE_LEN]) -> io::Result<bool> {
        match self {
            Self::Bpf(marker) => {
                let deadline = tokio::time::Instant::now() + WAIT;
                loop {
                    match marker.seen() {
                        Ok(false) if tokio::time::Instant::now() < deadline => {
                            tokio::time::sleep(LOOK).await;
                        }
                        Ok(_) => break,
                        Err(e) => {
                            let _ = marker.stop().await;
                            return Err(io::Error::other(e));
                        }
                    }
                }
                marker.stop().await.map_err(io::Error::other)
            }
            Self::Tap(tap) => {
                tokio::task::spawn_blocking(move || tap.wait(WAIT, |f| is_marker(f, &nonce)))
                    .await
                    .map_err(io::Error::other)
            }
        }
    }

    /// Stops looking.
    async fn stop(self) {
        if let Self::Bpf(marker) = self {
            let _ = marker.stop().await;
        }
    }
}

/// Sends `frame` into each of `tunnels`: whether it went into one.
fn send_marker(tunnels: &[String], frame: &[u8]) -> io::Result<bool> {
    let mut sent = false;
    for tunnel in tunnels {
        match rawframe::send(tunnel, frame) {
            Ok(()) => sent = true,
            // Down or not there (yet): nothing to check through it.
            Err(e) if matches!(e.raw_os_error(), Some(libc::ENETDOWN | libc::ENODEV)) => {}
            Err(e) => return Err(io::Error::new(e.kind(), format!("{tunnel}: {e}"))),
        }
    }
    Ok(sent)
}

/// One check of `target`: `None` if no marker went out. `tap`: why the
/// marker is looked for with a tap (see [`Look::start`]).
async fn check(
    target: &Target,
    source: [u8; 6],
    tap: &mut Option<String>,
) -> io::Result<Option<bool>> {
    let nonce = crate::random::bytes::<NONCE_LEN>().map_err(io::Error::other)?;
    let frame = marker_frame(target.vid, source, &nonce);
    // Look before sending: the marker may be back in microseconds.
    let look = Look::start(target, &frame, tap).await?;
    let tunnels = target.tunnels.clone();
    let sent = tokio::task::spawn_blocking(move || send_marker(&tunnels, &frame))
        .await
        .map_err(io::Error::other)
        .and_then(|sent| sent);
    match sent {
        Ok(true) => look.wait(nonce).await.map(Some),
        Ok(false) => {
            look.stop().await;
            Ok(None)
        }
        Err(e) => {
            look.stop().await;
            Err(e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_marker_is_recognised_as_a_tap_gets_it() {
        let nonce = [7u8; NONCE_LEN];
        let source = marker_source("site");
        assert_eq!(source[0] & 0x03, 0x02, "locally administered unicast");
        assert_ne!(source, marker_source("other"));
        let frame = marker_frame(14, source, &nonce);
        assert_eq!(&frame[12..16], &[0x81, 0x00, 0x00, 14]);
        // The kernel takes the tag out before the tap.
        let mut untagged = frame[..12].to_vec();
        untagged.extend_from_slice(&frame[16..]);
        assert!(is_marker(&untagged, &nonce));
        assert!(!is_marker(&untagged, &[8u8; NONCE_LEN]));
        assert!(!is_marker(&frame, &nonce));
        // The program compares what the tap compared.
        let head = marker_head(&frame);
        assert_eq!(head, untagged[..12 + 7 + NONCE_LEN]);
        assert!(is_marker(&head, &nonce));
        assert!(!is_marker(&head[..head.len() - 1], &nonce));
    }

    const TRUNK: u32 = 3;
    const TUNNEL: u32 = 7;

    /// An entry of the map of the BPF watch: the last request and reply
    /// that many seconds before it is read.
    fn seen(
        (index, vlan): (u32, Option<u16>),
        client: [u8; 6],
        (requests, replies): (u64, u64),
        (request, reply): (Option<u64>, Option<u64>),
    ) -> DhcpSeen {
        DhcpSeen {
            index,
            vlan,
            client,
            requests,
            replies,
            last_request: request.map(Duration::from_secs),
            last_reply: reply.map(Duration::from_secs),
        }
    }

    /// What the map counted reaches the watch as the frames a tap saw:
    /// requests at the trunk, replies there and from the tunnels, in the
    /// order they came; what it had before, other VLANs and interfaces and
    /// requests from a tunnel do not count.
    #[test]
    fn what_the_map_counted_reaches_the_watch_as_frames() {
        let (a, b, c) = (
            [2, 0, 0, 0, 0, 0xa],
            [2, 0, 0, 0, 0, 0xb],
            [2, 0, 0, 0, 0, 0xc],
        );
        let places = Places {
            trunk: Some((TRUNK, Some(130))),
            tunnels: [(TUNNEL, 30)].into(),
        };
        let trunk = (TRUNK, Some(130));
        let tunnel = (TUNNEL, Some(30));
        let start = Instant::now();
        let at = |s: u64| start + Duration::from_secs(s);
        let mut w = DhcpWatch::default();
        // Before the watch: a asked 5 times.
        let mut counted = counted(&places, &[seen(trunk, a, (5, 0), (Some(9), None))]);
        let unanswered = DhcpEvent::Unanswered { broadcast: false };
        let read = [
            seen(trunk, a, (8, 0), (Some(0), None)),
            seen(trunk, b, (3, 0), (Some(1), None)),
            seen(tunnel, b, (0, 1), (None, Some(0))),
            seen((TRUNK, Some(30)), c, (3, 0), (Some(0), None)),
            seen((TRUNK, None), c, (3, 0), (Some(0), None)),
            seen(tunnel, c, (3, 0), (Some(0), None)),
            seen((9, Some(130)), c, (3, 0), (Some(0), None)),
        ];
        assert_eq!(feed(&mut w, &mut counted, &places, at(1), &read), []);
        // (Remembered: the entries at its places.)
        assert_eq!(counted.len(), 4, "{counted:?}");
        assert_eq!(w.tick(at(10)), []);
        // a asked 3 times (not 8), b got its reply, c is not known.
        assert_eq!(w.tick(at(11)), [(a, unanswered)]);
        // A reply for a at the trunk.
        let read = [seen(trunk, a, (8, 1), (Some(5), Some(0)))];
        assert_eq!(
            feed(&mut w, &mut counted, &places, at(12), &read),
            [(a, DhcpEvent::Recovered)]
        );
        // Requests and an older reply in one read: only the last request
        // waits (those before the reply were answered); the next ones count
        // one by one.
        let read = [
            seen(trunk, a, (11, 1), (Some(0), None)),
            seen(tunnel, a, (0, 1), (None, Some(1))),
        ];
        assert_eq!(feed(&mut w, &mut counted, &places, at(20), &read), []);
        assert_eq!(w.tick(at(30)), []);
        for (requests, now) in [(12, 21), (13, 22)] {
            let read = [
                seen(trunk, a, (requests, 1), (Some(0), None)),
                seen(tunnel, a, (0, 1), (None, Some(now - 19))),
            ];
            assert_eq!(feed(&mut w, &mut counted, &places, at(now), &read), []);
        }
        assert_eq!(w.tick(at(32)), [(a, unanswered)]);
        // The entry at the trunk made anew (fewer than before): its own
        // count; one that is gone is forgotten.
        let read = [seen(trunk, a, (1, 0), (Some(0), None))];
        assert_eq!(feed(&mut w, &mut counted, &places, at(33), &read), []);
        assert_eq!(counted.len(), 1);
        let read = [
            seen(trunk, a, (1, 0), (Some(0), None)),
            seen(tunnel, a, (0, 1), (None, Some(0))),
        ];
        assert_eq!(
            feed(&mut w, &mut counted, &places, at(34), &read),
            [(a, DhcpEvent::Recovered)]
        );
    }

    /// A watch in BPF starts with what the map has (nothing of it is new),
    /// and anew when an interface is made anew; it asks for a filter on
    /// the trunk and on each tunnel.
    #[test]
    fn a_watch_in_bpf_starts_anew_with_its_interfaces() {
        let a = [2, 0, 0, 0, 0, 0xa];
        let target = Target {
            trunk: "ens19".into(),
            vid: 30,
            local: Some(130),
            tunnels: vec!["vx-a".into(), "vx-b".into()],
            broadcast: true,
        };
        let mut w = BpfWatch::new(&target);
        let mut wanted = BTreeMap::new();
        w.wants(&mut wanted);
        let spec = |vlan, requests| WatchSpec {
            vlans: [vlan].into(),
            requests,
        };
        assert_eq!(
            wanted,
            [
                ("ens19".to_string(), spec(Some(130), true)),
                ("vx-a".to_string(), spec(Some(30), false)),
                ("vx-b".to_string(), spec(Some(30), false)),
            ]
            .into()
        );
        // vx-b is not there (yet).
        let indexes: BTreeMap<String, u32> =
            [("ens19".into(), TRUNK), ("vx-a".into(), TUNNEL)].into();
        let trunk = (TRUNK, Some(130));
        let restarted = [([0; 6], DhcpEvent::Restarted)];
        let start = Instant::now();
        let before = [seen(trunk, a, (5, 0), (Some(0), None))];
        assert_eq!(w.read(start, &before, &indexes), restarted);
        let now = start + Duration::from_secs(1);
        let read = [seen(trunk, a, (8, 0), (Some(0), None))];
        assert_eq!(w.read(now, &read, &indexes), []);
        let unanswered = DhcpEvent::Unanswered { broadcast: true };
        assert_eq!(w.read(now + REPLY_WAIT, &read, &indexes), [(a, unanswered)]);
        // vx-b comes: nothing new; vx-a made anew: watched anew.
        let mut more = indexes.clone();
        more.insert("vx-b".into(), 8);
        assert_eq!(w.read(now + REPLY_WAIT, &read, &more), []);
        more.insert("vx-a".into(), 9);
        assert_eq!(w.read(now + REPLY_WAIT, &read, &more), restarted);
        assert!(w.watch.broadcast, "it keeps the broadcast rule");
    }

    /// A DHCP frame as a tap gets it: `op` 1 (request) or 2 (reply).
    fn bootp(op: u8, client: [u8; 6]) -> Vec<u8> {
        let mut frame = vec![0u8; 14];
        frame[12..14].copy_from_slice(&[0x08, 0x00]);
        let mut ip = vec![0u8; 20];
        ip[0] = 0x45;
        ip[9] = 17;
        frame.extend(ip);
        frame.extend([0, 68, 0, 67, 0, 0, 0, 0]);
        let mut payload = vec![0u8; 240];
        payload[0] = op;
        payload[28..34].copy_from_slice(&client);
        frame.extend(payload);
        frame
    }

    #[test]
    fn a_client_without_replies_is_reported_once_and_recovers_with_one() {
        let (a, b) = ([2, 0, 0, 0, 0, 0xa], [2, 0, 0, 0, 0, 0xb]);
        let start = Instant::now();
        let at = |s: u64| start + Duration::from_secs(s);
        let mut w = DhcpWatch::default();
        for s in [0, 4, 8] {
            w.frame(at(s), true, &bootp(1, a));
            w.frame(at(s), true, &bootp(1, b));
        }
        // b gets its reply in time (through a tunnel); requests of others
        // that come out of a tunnel do not count.
        w.frame(at(9), false, &bootp(2, b));
        w.frame(at(9), false, &bootp(1, [2, 0, 0, 0, 0, 0xc]));
        assert_eq!(w.tick(at(17)), []);
        let unanswered = DhcpEvent::Unanswered { broadcast: false };
        assert_eq!(w.tick(at(18)), [(a, unanswered)]);
        w.frame(at(20), true, &bootp(1, a));
        assert_eq!(w.tick(at(40)), [], "reported once");

        // With the broadcast rule only the requests after it count.
        w.frame(at(41), true, &bootp(1, a));
        w.set_broadcast(true);
        for s in [42, 43] {
            w.frame(at(s), true, &bootp(1, a));
        }
        assert_eq!(w.tick(at(53)), []);
        w.frame(at(54), true, &bootp(1, a));
        assert_eq!(
            w.tick(at(64)),
            [(a, DhcpEvent::Unanswered { broadcast: true })]
        );
        // A reply from the trunk (a server on this site's LAN) counts too.
        assert_eq!(
            w.frame(at(65), true, &bootp(2, a)),
            [(a, DhcpEvent::Recovered)]
        );
        assert_eq!(w.frame(at(70), false, &bootp(2, a)), []);
        // Reported again, then a reply.
        for s in [80, 81, 82] {
            w.frame(at(s), true, &bootp(1, a));
        }
        assert_eq!(w.tick(at(92)).len(), 1);
        assert_eq!(
            w.frame(at(93), false, &bootp(2, a)),
            [(a, DhcpEvent::Recovered)]
        );
    }

    #[test]
    fn a_flood_of_made_up_clients_fills_no_more_than_the_cap() {
        let start = Instant::now();
        let at = |s: u64| start + Duration::from_secs(s);
        let mac = |n: usize| {
            let b = u32::try_from(n).unwrap_or(u32::MAX).to_be_bytes();
            [2, 0, b[0], b[1], b[2], b[3]]
        };
        let mut w = DhcpWatch::default();
        let known = mac(0);
        for n in 0..MAX_CLIENTS + 100 {
            w.bootp(at(0), true, true, mac(n));
        }
        assert_eq!(w.clients.len(), MAX_CLIENTS);
        // One it knows still counts.
        w.bootp(at(1), true, true, known);
        assert_eq!(w.clients[&known].pending.len(), 2);
        // Once the others are forgotten, a new one is watched.
        for s in [5, 20] {
            w.bootp(at(s), true, true, known);
        }
        w.tick(at(FORGET.as_secs() + 1));
        assert_eq!(w.clients.len(), 1);
        w.bootp(at(FORGET.as_secs() + 2), true, true, mac(MAX_CLIENTS + 1));
        assert_eq!(w.clients.len(), 2);
    }

    /// A client that floods requests has [`MAX_REQUESTS`] of them waiting
    /// at most, and is reported as one without replies all the same.
    #[test]
    fn a_client_that_floods_requests_keeps_few_waiting() {
        let start = Instant::now();
        let mut w = DhcpWatch::default();
        let a = [2, 0, 0, 0, 0, 1];
        for _ in 0..100_000 {
            w.bootp(start, true, true, a);
        }
        assert_eq!(w.clients[&a].pending.len(), MAX_REQUESTS as usize);
        assert_eq!(
            w.tick(start + REPLY_WAIT),
            [(a, DhcpEvent::Unanswered { broadcast: false })]
        );
    }

    /// A tap that never runs dry is read [`FRAMES_PER_PASS`] frames at a
    /// time: the watch goes on with the rest.
    #[test]
    fn a_tap_that_floods_is_read_a_pass_at_a_time() {
        let mut buf = [0u8; 512];
        let flood = |b: &mut [u8]| {
            b[0] = 7;
            Some(1)
        };
        let mut taken = Vec::new();
        each_frame(flood, &mut buf, FRAMES_PER_PASS, |f| taken.push(f.to_vec()));
        assert_eq!(taken.len(), FRAMES_PER_PASS as usize);
        assert_eq!(taken[0], [7]);
        let mut left = 3;
        let some = |_: &mut [u8]| {
            left -= 1;
            (left >= 0).then_some(4)
        };
        let mut n = 0;
        each_frame(some, &mut buf, FRAMES_PER_PASS, |_| n += 1);
        assert_eq!(n, 3, "what is ready");
    }
}
