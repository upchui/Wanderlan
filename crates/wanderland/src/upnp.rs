//! The UPnP gateway and NAT-PMP of the breakouts with `upnp` (see
//! `wanderlan_core::upnp`): per breakout a task that answers its VLAN at
//! the router end (`wlbo…`), keeps the mappings and, behind a router of its
//! own, asks that one for the ports too (UPnP). The mappings go to the
//! controller, which puts them into the rules of the breakout.
//!
//! Nothing stays open that no device wants any more:
//! * a device that does not answer ARP for [`GONE_AFTER`] seconds, or whose
//!   address another device has now, loses its ports (the kernel asks, see
//!   [`arp_check`]);
//! * every lease ends (UPnP at most 7 days, also one asked for without end);
//! * ports are closed by hand ([`Close`]), and all of them go with the
//!   breakout, with UPnP, and when the daemon stops ([`stop_all`]: at the
//!   router in front too). The controller keeps them in `upnp.json`
//!   ([`Saved`]) for the next start, where the device check takes them up.
//!
//! NAT-PMP is UDP: the sender address of a request is only a claim. One
//! that may change the table counts only from the MAC address the box knows
//! for that address ([`Sender`]), which a tap at the router end sees.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpSocket, TcpStream, UdpSocket};
use tokio::sync::{Semaphore, mpsc, oneshot, watch};
use tokio::task::{JoinHandle, JoinSet};
use tracing::{debug, warn};
use wanderlan_core::api::{UpnpDevice, UpnpStatus};
use wanderlan_core::breakout::mac_text;
use wanderlan_core::sys::{SysError, SysResult, netlink::Netlink};
use wanderlan_core::upnp::{self, Context, PortMapping, Proto, RouterUrl, Table, Via};

use crate::daemon::Input;
use crate::rawframe::{self, Tap};
use crate::sockopt;

/// HTTP connections of one gateway at once (more are closed).
const HTTP_CONNECTIONS: usize = 16;
/// HTTP connections of one device at once, all its addresses together
/// (more are told to come back: one device cannot keep the others out).
const HTTP_PER_DEVICE: usize = 4;
/// How long one HTTP request may take.
const HTTP_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a device with ports may not answer ARP before they go.
pub const GONE_AFTER: u64 = 600;
/// Set (seconds): a shorter [`GONE_AFTER`] (the integration tests).
pub const GONE_ENV: &str = "WANDERLAND_UPNP_GONE_SECS";
/// The router in front: the LOCATIONs asked of those its answers to one
/// search name (a router has one, or one per version of its gateway).
const LOCATIONS: usize = 4;
/// How long the answers of an ARP check are waited for.
const ARP_WAIT: Duration = Duration::from_secs(2);
/// How often a gateway reports what its devices changed at most: a device
/// that asks without end has the rules written no more often (what it
/// changes meanwhile goes with the next report).
const REPORT_EVERY: Duration = Duration::from_secs(1);

fn gone_after() -> u64 {
    std::env::var(GONE_ENV)
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|s| *s > 0)
        .unwrap_or(GONE_AFTER)
}

/// One breakout with UPnP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// Its number ([`wanderlan_core::breakout::id`]).
    pub id: u16,
    /// Its VLAN (for messages).
    pub vid: u16,
    /// Its router end.
    pub router: String,
    /// The mark of its way back (the answers of the gateway take it).
    pub mark: u32,
    /// The interface IPv4 leaves by.
    pub uplink: String,
    /// Its IPv4 address.
    pub address: Option<Ipv4Addr>,
    /// The next hop of its default route: the one host there that may be
    /// the router in front.
    pub gateway: Option<Ipv4Addr>,
    /// Ports of the box no device gets (those of its networks).
    pub reserved: BTreeSet<u16>,
    /// What its identity (UUID) is made of.
    pub seed: String,
    /// NAT-PMP too.
    pub natpmp: bool,
    /// What it had before the daemon started anew (taken when it starts).
    pub restore: Option<Saved>,
}

/// The breakouts with UPnP.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Targets {
    /// One per breakout.
    pub list: Vec<Target>,
}

/// What a gateway had (`upnp.json`, by router end): its ports and the MAC
/// addresses of their devices, taken up after a restart.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Saved {
    /// The number of its breakout.
    pub id: u16,
    /// Its ports.
    pub mappings: Vec<PortMapping>,
    /// The MAC addresses of their devices, where known.
    #[serde(default)]
    pub macs: BTreeMap<Ipv4Addr, String>,
}

/// The saved gateways of a network, by router end.
pub type SavedAll = BTreeMap<String, Saved>;

/// What `path` holds (nothing where it is missing or unreadable).
pub fn load(path: &Path) -> SavedAll {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
}

/// Ports to close by hand: one, or every one of a device.
#[derive(Debug)]
pub struct Close {
    /// The router end of the breakout.
    pub router: String,
    /// The port outside.
    pub port: Option<(Proto, u16)>,
    /// Every port of this device.
    pub device: Option<Ipv4Addr>,
    /// The ports closed; `None`: no gateway there.
    pub reply: oneshot::Sender<Option<Vec<PortMapping>>>,
}

/// The ports the gateways gave out, by gateway (its router end and its
/// number, [`State::claim`]): its uplink (none while it goes to another one)
/// and the ports. A port of an uplink goes to one device only, whichever
/// breakout it is in, of whichever network: each network runs its own
/// service, and all of them get the one map of the box. The router ends of
/// the breakouts of two networks may have the same name (`wlbo<vid>`), and
/// while those of one pass to the other, the gateways of both run: each
/// has its own entry, and deletes only that.
pub(crate) type Claims = Arc<Mutex<BTreeMap<(String, u64), (String, Ports)>>>;

/// The number of the next gateway ([`State::claim`]).
static NEXT_GATEWAY: AtomicU64 = AtomicU64::new(1);

/// Ports of an uplink: TCP and UDP of a number are two.
type Ports = BTreeSet<(Proto, u16)>;

/// Set once the daemon stops ([`stop_all`]).
fn shutdown() -> &'static watch::Sender<bool> {
    static SHUTDOWN: OnceLock<watch::Sender<bool>> = OnceLock::new();
    SHUTDOWN.get_or_init(|| watch::channel(false).0)
}

/// The daemon stops: what the gateways report now is what the next start
/// takes up.
pub fn stopping() -> bool {
    *shutdown().borrow()
}

/// The gateways that run, in every network of the box.
static LIVE: AtomicUsize = AtomicUsize::new(0);

/// Counts a gateway while it runs.
struct Live;

impl Live {
    fn new() -> Self {
        LIVE.fetch_add(1, Ordering::Relaxed);
        Self
    }
}

impl Drop for Live {
    fn drop(&mut self) {
        LIVE.fetch_sub(1, Ordering::Relaxed);
    }
}

/// The daemon stops: every gateway says goodbye and closes its ports at the
/// router in front, waited for `limit` at most. They tell the controller
/// nothing, so that `upnp.json` keeps the ports for the next start.
pub async fn stop_all(limit: Duration) {
    shutdown().send_replace(true);
    let until = Instant::now() + limit;
    while LIVE.load(Ordering::Relaxed) > 0 && Instant::now() < until {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Starts the service, with the ports the gateways of the box gave out.
pub fn spawn(
    targets: watch::Receiver<Targets>,
    inputs: mpsc::Sender<Input>,
    closes: mpsc::Receiver<Close>,
    claims: Claims,
) -> JoinHandle<()> {
    tokio::spawn(run(targets, inputs, closes, claims))
}

/// A gateway that runs.
struct Running {
    /// Its number ([`State::claim`]).
    claim: u64,
    config: watch::Sender<Target>,
    stop: watch::Sender<bool>,
    closes: mpsc::Sender<Close>,
    task: JoinHandle<()>,
}

async fn run(
    mut targets: watch::Receiver<Targets>,
    inputs: mpsc::Sender<Input>,
    mut closes: mpsc::Receiver<Close>,
    claims: Claims,
) {
    // The neighbour tables of the router ends (the device check).
    let net = Netlink::connect()
        .inspect_err(|e| debug!("UPnP: the devices are not asked: {e}"))
        .ok();
    let mut running: BTreeMap<String, Running> = BTreeMap::new();
    loop {
        let list = targets.borrow_and_update().list.clone();
        // Those that go to another uplink leave theirs at once, before one
        // of them looks who has its ports at the new one ([`follow`]): two
        // that swap theirs keep their ports.
        for target in &list {
            if let Some(r) = running.get(&target.router)
                && r.config.borrow().uplink != target.uplink
                && let Some((uplink, _)) = lock(&claims).get_mut(&(target.router.clone(), r.claim))
            {
                uplink.clear();
            }
        }
        let names: Vec<String> = running.keys().cloned().collect();
        for name in names {
            let same = list
                .iter()
                .find(|t| t.router == name)
                .filter(|t| {
                    running
                        .get(&name)
                        .is_some_and(|r| r.config.borrow().id == t.id)
                })
                .cloned();
            match same {
                Some(target) => {
                    if let Some(r) = running.get(&name) {
                        r.config.send_if_modified(|c| {
                            let changed = *c != target;
                            if changed {
                                c.clone_from(&target);
                            }
                            changed
                        });
                    }
                }
                None => {
                    if let Some(r) = running.remove(&name) {
                        halt(&name, r, &claims, HALT).await;
                    }
                }
            }
        }
        for target in &list {
            if !running.contains_key(&target.router) {
                let (config, config_rx) = watch::channel(target.clone());
                let (stop, stop_rx) = watch::channel(false);
                let (closes_tx, closes_rx) = mpsc::channel(8);
                let claim = NEXT_GATEWAY.fetch_add(1, Ordering::Relaxed);
                let task = tokio::spawn(gateway(
                    config_rx,
                    stop_rx,
                    closes_rx,
                    inputs.clone(),
                    claims.clone(),
                    claim,
                    net.clone(),
                ));
                running.insert(
                    target.router.clone(),
                    Running {
                        claim,
                        config,
                        stop,
                        closes: closes_tx,
                        task,
                    },
                );
            }
        }
        // Ports closed by hand go to their gateway; the list again only
        // when it changed.
        loop {
            tokio::select! {
                r = targets.changed() => {
                    if r.is_err() {
                        for (name, r) in running {
                            halt(&name, r, &claims, HALT).await;
                        }
                        return;
                    }
                    break;
                }
                Some(close) = closes.recv() => match running.get(&close.router) {
                    Some(r) => {
                        let _ = r.closes.send(close).await;
                    }
                    None => {
                        let _ = close.reply.send(None);
                    }
                },
            }
        }
    }
}

/// How long a gateway that stops has for its goodbye.
const HALT: Duration = Duration::from_secs(8);

/// Stops the gateway of `router`: it says goodbye (and closes its ports at
/// the router in front) for `limit` at most. The other gateways may give
/// out its ports then, also where it did not get to its end (a router in
/// front that does not answer).
async fn halt(router: &str, r: Running, claims: &Claims, limit: Duration) {
    let _ = r.stop.send(true);
    let mut task = r.task;
    if tokio::time::timeout(limit, &mut task).await.is_err() {
        task.abort();
        let _ = task.await;
    }
    lock(claims).remove(&(router.to_string(), r.claim));
}

/// Tasks that end with their owner (a gateway that ends, also by a panic,
/// takes its servers along).
struct Tasks(Vec<JoinHandle<()>>);

impl Tasks {
    /// Ends them, and waits until they are gone (their sockets closed).
    async fn stop(mut self) {
        for task in self.0.drain(..) {
            task.abort();
            let _ = task.await;
        }
    }
}

impl Drop for Tasks {
    fn drop(&mut self) {
        for task in &self.0 {
            task.abort();
        }
    }
}

/// The router in front of the box: its WAN connection service.
#[derive(Debug, Clone)]
struct Front {
    /// Its type.
    service: &'static str,
    /// Its control URL, at the gateway of the uplink.
    control: RouterUrl,
    /// The uplink it was found at.
    uplink: String,
}

impl Front {
    /// The gateway it was found at.
    fn gateway(&self) -> Ipv4Addr {
        *self.control.at().ip()
    }
}

/// Ports at the router in front: when each was asked for, and for which
/// address of the uplink.
type AtFront = BTreeMap<(Proto, u16), (Instant, Ipv4Addr)>;

/// A device with ports.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Device {
    /// Its MAC address, once it answered.
    mac: Option<[u8; 6]>,
    /// When it last asked or answered (seconds since the epoch).
    seen: u64,
    /// Since when it does not answer.
    missing_since: Option<u64>,
}

/// What a gateway knows.
#[derive(Debug, Default)]
struct State {
    /// The number of the gateway: with its router end, its entry in the
    /// ports of all gateways ([`Claims`]).
    claim: u64,
    table: Table,
    /// The ports of its networks.
    reserved: BTreeSet<u16>,
    /// Its uplink (the ports there are shared with the other gateways).
    uplink: String,
    external: Option<Ipv4Addr>,
    upstream: String,
    front: Option<Front>,
    /// The uplink and the gateway there at which the router in front was
    /// last searched for and not found (or did not answer), and when.
    no_front: Option<((String, Ipv4Addr), Instant)>,
    /// The mappings asked for at the router in front.
    at_front: AtFront,
    /// Where that router is, its uplink and the gateway there: they are its
    /// also while it does not answer (`front` is `None` then).
    at_router: Option<(String, Ipv4Addr)>,
    /// Why the router in front refused one, by port.
    refused: BTreeMap<(Proto, u16), String>,
    /// Why NAT-PMP does not listen, where it is on.
    natpmp_down: Option<String>,
    /// The devices with ports.
    devices: BTreeMap<Ipv4Addr, Device>,
    /// What went by itself since the last report (for the log).
    notes: Vec<String>,
}

impl State {
    /// A device per address with ports, none for one without.
    fn tidy(&mut self, now: u64) {
        let clients: BTreeSet<Ipv4Addr> = self.table.mappings.iter().map(|m| m.client).collect();
        self.devices.retain(|a, _| clients.contains(a));
        for client in clients {
            self.devices.entry(client).or_insert(Device {
                seen: now,
                ..Device::default()
            });
        }
    }

    /// Takes the ports of `client` out: what went.
    fn drop_device(&mut self, client: Ipv4Addr) -> Vec<PortMapping> {
        let (gone, kept) = std::mem::take(&mut self.table.mappings)
            .into_iter()
            .partition(|m| m.client == client);
        self.table.mappings = kept;
        self.devices.remove(&client);
        gone
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// `aa:bb:cc:dd:ee:ff` as bytes.
fn parse_mac(text: &str) -> Option<[u8; 6]> {
    let bytes: Vec<u8> = text
        .split(':')
        .map(|b| u8::from_str_radix(b, 16).ok())
        .collect::<Option<_>>()?;
    bytes.try_into().ok()
}

/// The ports of `gone`, e.g. `TCP 18080, UDP 8081`.
fn ports_text(gone: &[PortMapping]) -> String {
    gone.iter()
        .map(|m| format!("{} {}", m.proto.upper(), m.external))
        .collect::<Vec<_>>()
        .join(", ")
}

/// How long, for a message: seconds below two minutes, else minutes.
fn span_text(secs: u64) -> String {
    if secs < 120 {
        format!("{secs} s")
    } else {
        format!("{} minutes", secs / 60)
    }
}

/// What the answer of an ARP check says of `device` (`answer`: the MAC
/// address that answered for its address): `Some(why)` where its ports go,
/// because it is gone for `gone_after` seconds, or another device has its
/// address now.
fn judge(
    device: &mut Device,
    answer: Option<[u8; 6]>,
    now: u64,
    gone_after: u64,
) -> Option<String> {
    match answer {
        Some(answer) => match device.mac {
            Some(mac) if mac != answer => Some(format!(
                "another device ({}) has its address now",
                mac_text(&answer)
            )),
            _ => {
                device.mac.get_or_insert(answer);
                device.missing_since = None;
                device.seen = now;
                None
            }
        },
        None => {
            let since = *device.missing_since.get_or_insert(now);
            let missing = now.saturating_sub(since);
            (missing >= gone_after).then(|| format!("not seen for {}", span_text(missing)))
        }
    }
}

/// Asks `addresses` by ARP out of `router`: the kernel asks, in its
/// neighbour table of the router end (from the address of every router
/// end, as for their traffic), and the entries tell [`ARP_WAIT`] later who
/// answered. The MAC addresses that answered, by address.
async fn arp_check(
    net: &Netlink,
    router: &str,
    addresses: &[Ipv4Addr],
) -> SysResult<BTreeMap<Ipv4Addr, [u8; 6]>> {
    let index = sockopt::ifindex(router);
    if index == 0 {
        return Err(SysError::new(format!("interface {router}"), "not found"));
    }
    let asked = Instant::now();
    for address in addresses {
        net.probe_neigh(index, *address).await?;
    }
    tokio::time::sleep(ARP_WAIT).await;
    let mut out = BTreeMap::new();
    for address in addresses {
        let entry = net.get_neigh(index, *address).await?;
        if let Some(mac) = entry.and_then(|e| e.answer(asked.elapsed())) {
            out.insert(*address, mac);
        }
    }
    Ok(out)
}

/// The ports something on the box listens on (TCP) or is bound to (UDP):
/// no device takes them.
fn listening_ports() -> BTreeSet<u16> {
    let mut out = BTreeSet::new();
    for (file, tcp) in [
        ("/proc/net/tcp", true),
        ("/proc/net/tcp6", true),
        ("/proc/net/udp", false),
        ("/proc/net/udp6", false),
    ] {
        let Ok(text) = std::fs::read_to_string(file) else {
            continue;
        };
        for line in text.lines().skip(1) {
            let mut fields = line.split_whitespace();
            let (Some(local), Some(state)) = (fields.nth(1), fields.nth(1)) else {
                continue;
            };
            // TCP: listening (0A); UDP: every bound socket.
            if tcp && state != "0A" {
                continue;
            }
            if let Some(port) = local
                .rsplit(':')
                .next()
                .and_then(|p| u16::from_str_radix(p, 16).ok())
                .filter(|p| *p != 0)
            {
                out.insert(port);
            }
        }
    }
    out
}

/// How long a look at the ports the box listens on serves the requests.
const LISTENING_FOR: Duration = Duration::from_secs(1);

/// The last look at the ports the box listens on, for every gateway.
static LISTENING: Mutex<Option<(Instant, Arc<BTreeSet<u16>>)>> = Mutex::new(None);

/// [`listening_ports`] as of at most [`LISTENING_FOR`] ago: every request
/// of a device needs them, and a flood of requests would read `/proc` each
/// time.
pub(crate) fn listening_recent() -> Arc<BTreeSet<u16>> {
    let mut last = lock(&LISTENING);
    if let Some((at, ports)) = &*last
        && at.elapsed() < LISTENING_FOR
    {
        return ports.clone();
    }
    let ports = Arc::new(listening_ports());
    *last = Some((Instant::now(), ports.clone()));
    ports
}

/// True if `address` is one of the box itself, so that no device can have
/// it. Not where the kernel takes any address for one of its own
/// (`ip_nonlocal_bind`): that would leave no device at all.
fn own_address(address: Ipv4Addr) -> bool {
    /// Of TEST-NET-1 (RFC 5737): nobody's.
    const NOBODY: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
    crate::net::has_address(address.into()) && !crate::net::has_address(NOBODY.into())
}

/// The ports no device of `router` gets: those of the box, those it listens
/// on, and those of the other gateways on the same uplink.
fn reserved_for(
    claims: &BTreeMap<(String, u64), (String, Ports)>,
    state: &State,
    router: &str,
    listening: &BTreeSet<u16>,
) -> Ports {
    let mut out: Ports = state
        .reserved
        .union(listening)
        .flat_map(|port| [(Proto::Tcp, *port), (Proto::Udp, *port)])
        .collect();
    for ((other, claim), (uplink, ports)) in claims {
        if (other.as_str(), *claim) != (router, state.claim) && *uplink == state.uplink {
            out.extend(ports);
        }
    }
    out
}

/// Notes the ports `router` gave out.
fn publish(claims: &mut BTreeMap<(String, u64), (String, Ports)>, state: &State, router: &str) {
    let open = state.table.mappings.iter();
    let ports = open.map(|m| (m.proto, m.external)).collect();
    let key = (router.to_string(), state.claim);
    claims.insert(key, (state.uplink.clone(), ports));
}

/// The sockets of a gateway, at its router end.
struct Sockets {
    ssdp: Arc<UdpSocket>,
    http: TcpListener,
    /// NAT-PMP, and the tap that sees who sends its requests; an error
    /// where it cannot listen (UPnP runs all the same), `None` where it is
    /// off.
    natpmp: Option<std::io::Result<(UdpSocket, Tap)>>,
}

fn open(target: &Target) -> std::io::Result<Sockets> {
    // (No mark: none set.)
    let mark = (target.mark != 0).then_some(target.mark);
    // SSDP shares its port with the other services of the box that listen
    // to the group.
    let ssdp = sockopt::bound_socket(false, upnp::SSDP_PORT, &target.router, mark, true)?;
    sockopt::join_group(&ssdp, upnp::SSDP_GROUP, sockopt::ifindex(&target.router))?;
    let http = sockopt::bound_socket(true, upnp::IGD_PORT, &target.router, mark, true)?;
    Ok(Sockets {
        ssdp: Arc::new(UdpSocket::from_std(std::net::UdpSocket::from(ssdp))?),
        http: TcpListener::from_std(std::net::TcpListener::from(http))?,
        natpmp: target.natpmp.then(|| open_natpmp(target)),
    })
}

/// The socket of NAT-PMP at the router end of `target`, and the tap that
/// sees who sends its requests.
fn open_natpmp(target: &Target) -> std::io::Result<(UdpSocket, Tap)> {
    // The tap first: it sees every request the socket gets.
    let tap = Tap::open_natpmp(&target.router)?;
    // Its port alone: no socket of another program gets the requests of
    // the devices, or answers them.
    let mark = (target.mark != 0).then_some(target.mark);
    let socket = sockopt::bound_socket(false, upnp::NATPMP_PORT, &target.router, mark, false)?;
    Ok((UdpSocket::from_std(std::net::UdpSocket::from(socket))?, tap))
}

/// Notes why NAT-PMP does not listen (`None`: it does, or it is off): in
/// the status, and in the log where that is new.
fn natpmp_down(state: &Mutex<State>, why: Option<String>) {
    let mut s = lock(state);
    if let Some(why) = &why
        && s.natpmp_down.as_ref() != Some(why)
    {
        s.notes.push(why.clone());
    }
    s.natpmp_down = why;
}

/// Why NAT-PMP cannot listen at the router end of `target`.
fn natpmp_why(target: &Target, e: &std::io::Error) -> String {
    format!(
        "NAT-PMP cannot listen at {} ({e}); UPnP answers all the same",
        target.router
    )
}

/// Tells the controller the mappings, the state, and what went by itself.
async fn report(inputs: &mpsc::Sender<Input>, target: &Target, state: &Mutex<State>) {
    let (mappings, status, notes) = {
        let mut s = lock(state);
        let mut upstream = s.upstream.clone();
        for (port, why) in &s.refused {
            upstream.push_str(&format!("; {} {}: {why}", port.0.upper(), port.1));
        }
        if let Some(why) = &s.natpmp_down {
            upstream.push_str(&format!("; {why}"));
        }
        let devices = s
            .devices
            .iter()
            .map(|(address, d)| UpnpDevice {
                address: address.to_string(),
                mac: d.mac.as_ref().map(mac_text),
                missing_since: d.missing_since,
            })
            .collect();
        (
            s.table.mappings.clone(),
            UpnpStatus {
                mappings: s.table.mappings.clone(),
                external: s.external.map(|a| a.to_string()),
                upstream,
                natpmp: target.natpmp,
                devices,
            },
            std::mem::take(&mut s.notes),
        )
    };
    let _ = inputs
        .send(Input::Upnp {
            router: target.router.clone(),
            id: target.id,
            mappings,
            status,
            notes,
        })
        .await;
}

/// When a gateway reports what its devices changed ([`REPORT_EVERY`]).
#[derive(Debug, Default)]
struct Pace {
    /// The last report.
    last: Option<Instant>,
    /// The next one, where changes wait for it.
    due: Option<Instant>,
}

impl Pace {
    /// A change at `now`: reported at once after a quiet
    /// [`REPORT_EVERY`], else that long after the last report.
    fn changed(&mut self, now: Instant) {
        let next = self.last.map_or(now, |last| (last + REPORT_EVERY).max(now));
        self.due.get_or_insert(next);
    }

    /// Reported at `now`.
    fn reported(&mut self, now: Instant) {
        self.last = Some(now);
        self.due = None;
    }
}

/// What the servers of a gateway share.
#[derive(Clone)]
struct Shared {
    router: String,
    base: String,
    state: Arc<Mutex<State>>,
    claims: Claims,
    changed: mpsc::Sender<()>,
    started: Instant,
    /// Set once the gateway ends ([`Stopped`]).
    stopped: Arc<AtomicBool>,
}

/// Marks its gateway stopped once it ends, also by an abort or a panic: a
/// request still under way changes nothing then ([`Shared::with_table`]),
/// as the ports of the gateway went with it.
struct Stopped(Arc<AtomicBool>);

impl Drop for Stopped {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

impl Shared {
    /// Runs `f` on the table with the context of `requester`, then notes
    /// the ports given out; a change is announced. Check and claim under
    /// one lock of the ports of all gateways. The device that asks is
    /// there where its request came from its MAC address (`checked`): the
    /// sender address of any other is only a claim, and a request over UPnP
    /// may come from a host that took the device's address (the device
    /// check asks it). `None` once the gateway stopped.
    fn with_table<R>(
        &self,
        requester: Ipv4Addr,
        checked: bool,
        f: impl FnOnce(&mut Context<'_>) -> R,
    ) -> Option<R> {
        let listening = listening_recent();
        let now = now();
        let (result, change) = {
            let mut claims = lock(&self.claims);
            let mut guard = lock(&self.state);
            // (Under the lock the gateway clears its table with as it ends.)
            if self.stopped.load(Ordering::Relaxed) {
                return None;
            }
            let s = &mut *guard;
            let reserved = reserved_for(&claims, s, &self.router, &listening);
            let before = s.table.mappings.clone();
            let mut ctx = Context {
                table: &mut s.table,
                requester,
                external: s.external,
                reserved: &reserved,
                own: own_address,
                now,
                uptime: self.started.elapsed().as_secs(),
            };
            let result = f(&mut ctx);
            s.tidy(now);
            let change = s.table.mappings != before;
            if checked && let Some(d) = s.devices.get_mut(&requester) {
                d.seen = now;
                d.missing_since = None;
            }
            publish(&mut claims, s, &self.router);
            (result, change)
        };
        if change {
            let _ = self.changed.try_send(());
        }
        Some(result)
    }
}

/// Takes up what `target` had before a restart: the ports that are still
/// valid and allowed, and the MAC addresses of their devices (checked
/// at once).
fn take_up(target: &Target, state: &Mutex<State>, claims: &Claims) {
    let Some(saved) = &target.restore else {
        return;
    };
    // Looked at anew (once per start, not per request): no saved port may
    // take one something on the box listens on by now.
    let listening = listening_ports();
    let now = now();
    let mut claims = lock(claims);
    let mut s = lock(state);
    let reserved = reserved_for(&claims, &s, &target.router, &listening);
    for m in &saved.mappings {
        if m.expires.is_some_and(|t| t <= now) || (m.via == Via::NatPmp && !target.natpmp) {
            continue;
        }
        let _ = s.table.add(m.clone(), m.client, &reserved, own_address);
    }
    s.tidy(now);
    for (address, mac) in &saved.macs {
        if let Some(d) = s.devices.get_mut(address) {
            d.mac = parse_mac(mac);
        }
    }
    publish(&mut claims, &s, &target.router);
}

/// Follows its breakout, which is as `target` now: the ports go that the
/// gateway may not have any more. True if any went.
fn follow(target: &Target, state: &Mutex<State>, claims: &Claims) -> bool {
    let now = now();
    let mut claims = lock(claims);
    let mut s = lock(state);
    s.reserved.clone_from(&target.reserved);
    s.uplink.clone_from(&target.uplink);
    let before = s.table.mappings.len();
    // A port forward took a port: its mapping goes. Off: its NAT-PMP
    // mappings go.
    s.table.mappings.retain(|m| {
        !target.reserved.contains(&m.external) && (target.natpmp || m.via != Via::NatPmp)
    });
    // Another uplink: what another gateway gave out there stays its own.
    let taken = reserved_for(&claims, &s, &target.router, &BTreeSet::new());
    let (gone, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut s.table.mappings)
        .into_iter()
        .partition(|m| taken.contains(&(m.proto, m.external)));
    s.table.mappings = kept;
    if !gone.is_empty() {
        s.notes.push(format!(
            "{} closed: another breakout has it at {}",
            ports_text(&gone),
            target.uplink
        ));
    }
    s.tidy(now);
    publish(&mut claims, &s, &target.router);
    s.table.mappings.len() != before
}

/// Closes the ports `close` names (by hand) and answers it: what went.
/// Returns whether any did.
fn close_by_hand(close: Close, target: &Target, state: &Mutex<State>, claims: &Claims) -> bool {
    let closed = {
        let mut claims = lock(claims);
        let mut s = lock(state);
        let (gone, kept): (Vec<PortMapping>, Vec<PortMapping>) =
            std::mem::take(&mut s.table.mappings)
                .into_iter()
                .partition(|m| {
                    close
                        .port
                        .is_some_and(|(p, e)| m.proto == p && m.external == e)
                        || close.device == Some(m.client)
                });
        s.table.mappings = kept;
        s.tidy(now());
        publish(&mut claims, &s, &target.router);
        gone
    };
    let any = !closed.is_empty();
    let _ = close.reply.send(Some(closed));
    any
}

/// The ports whose time is up go. Returns whether any did.
fn expire(target: &Target, state: &Mutex<State>, claims: &Claims) -> bool {
    let mut claims = lock(claims);
    let mut s = lock(state);
    let now = now();
    let expired = s.table.expire(now);
    s.tidy(now);
    publish(&mut claims, &s, &target.router);
    expired
}

/// Asks the devices with ports whether they are there (those that did not
/// ask for anything for a while, and those not known yet); the ports of
/// one that is gone go. `None`: nobody asked; else whether any went.
async fn check_devices(
    net: Option<&Netlink>,
    target: &Target,
    state: &Mutex<State>,
    claims: &Claims,
    every: u64,
) -> Option<bool> {
    let ask: Vec<Ipv4Addr> = {
        let now = now();
        lock(state)
            .devices
            .iter()
            .filter(|(_, d)| d.mac.is_none() || now.saturating_sub(d.seen) >= every)
            .map(|(a, _)| *a)
            .collect()
    };
    if ask.is_empty() {
        return None;
    }
    let answers = match arp_check(net?, &target.router, &ask).await {
        Ok(answers) => answers,
        // Not asked (no netlink, no router end): nobody counts as gone.
        Err(e) => {
            debug!("UPnP: cannot ask the devices at {}: {e}", target.router);
            return None;
        }
    };
    let now = now();
    let gone_after = gone_after();
    let mut claims = lock(claims);
    let mut s = lock(state);
    let mut any = false;
    for address in ask {
        let why = s
            .devices
            .get_mut(&address)
            .and_then(|d| judge(d, answers.get(&address).copied(), now, gone_after));
        if let Some(why) = why {
            let gone = s.drop_device(address);
            if !gone.is_empty() {
                s.notes
                    .push(format!("{address} {why}: {} closed", ports_text(&gone)));
                any = true;
            }
        }
    }
    publish(&mut claims, &s, &target.router);
    Some(any)
}

/// The gateway of one breakout.
async fn gateway(
    mut config: watch::Receiver<Target>,
    mut stop: watch::Receiver<bool>,
    mut closes: mpsc::Receiver<Close>,
    inputs: mpsc::Sender<Input>,
    claims: Claims,
    claim: u64,
    net: Option<Netlink>,
) {
    let _live = Live::new();
    let mut down = shutdown().subscribe();
    if *down.borrow_and_update() {
        return;
    }
    let mut target = config.borrow_and_update().clone();
    let state = Arc::new(Mutex::new(State {
        claim,
        reserved: target.reserved.clone(),
        uplink: target.uplink.clone(),
        ..State::default()
    }));
    take_up(&target, &state, &claims);
    let base = upnp::uuid_base(target.seed.as_bytes());
    let started = Instant::now();
    let (changed_tx, mut changed) = mpsc::channel::<()>(16);
    let shared = Shared {
        router: target.router.clone(),
        base: base.clone(),
        state: state.clone(),
        claims: claims.clone(),
        changed: changed_tx,
        started,
        stopped: Arc::default(),
    };
    let stopped = Stopped(shared.stopped.clone());
    // A device is asked a few times before its time is up.
    let every = (gone_after() / 4).clamp(5, 60);
    // Its sockets, anew when its router end was created anew (they are
    // bound to the interface) or NAT-PMP was switched.
    'sockets: loop {
        let sockets = loop {
            match open(&target) {
                Ok(s) => break s,
                Err(e) => {
                    lock(&state).upstream = format!("cannot listen at {}: {e}", target.router);
                    report(&inputs, &target, &state).await;
                    // Meanwhile the ports go as they would: closed by hand,
                    // their time up, their device gone (the devices cannot
                    // ask for them, nor give them back).
                    tokio::select! {
                        _ = stop.changed() => break 'sockets,
                        _ = down.changed() => break 'sockets,
                        r = config.changed() => {
                            if r.is_err() {
                                break 'sockets;
                            }
                            target = config.borrow_and_update().clone();
                            follow(&target, &state, &claims);
                        }
                        Some(close) = closes.recv() => {
                            if close_by_hand(close, &target, &state, &claims) {
                                outward(&target, &state).await;
                            }
                        }
                        () = tokio::time::sleep(Duration::from_secs(10)) => {
                            let expired = expire(&target, &state, &claims);
                            let went = check_devices(net.as_ref(), &target, &state, &claims, every).await;
                            if expired || went == Some(true) {
                                outward(&target, &state).await;
                            }
                        }
                    }
                }
            }
        };
        let index = sockopt::ifindex(&target.router);
        let ssdp = sockets.ssdp.clone();
        let mut tasks = vec![
            tokio::spawn(answer_searches(sockets.ssdp.clone(), base.clone())),
            tokio::spawn(serve_http(sockets.http, shared.clone(), net.clone(), index)),
        ];
        // NAT-PMP where it can listen (else tried again every 30 s).
        let mut natpmp_runs = false;
        match sockets.natpmp {
            Some(Ok((socket, tap))) => {
                tasks.push(tokio::spawn(serve_natpmp(
                    socket,
                    tap,
                    shared.clone(),
                    net.clone(),
                    index,
                )));
                natpmp_runs = true;
                natpmp_down(&state, None);
            }
            Some(Err(e)) => natpmp_down(&state, Some(natpmp_why(&target, &e))),
            None => natpmp_down(&state, None),
        }
        let mut tasks = Tasks(tasks);
        outward(&target, &state).await;
        notify(&ssdp, &base, true).await;
        report(&inputs, &target, &state).await;
        let mut tick = tokio::time::interval(Duration::from_secs(30));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        tick.tick().await;
        // The first check at once (ports taken up after a restart).
        let mut check = tokio::time::interval(Duration::from_secs(every));
        check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut last_notify = Instant::now();
        let mut last_outward = Instant::now();
        let mut pace = Pace::default();
        loop {
            tokio::select! {
                _ = stop.changed() => {
                    notify(&ssdp, &base, false).await;
                    break 'sockets;
                }
                _ = down.changed() => {
                    notify(&ssdp, &base, false).await;
                    break 'sockets;
                }
                r = config.changed() => {
                    if r.is_err() {
                        break 'sockets;
                    }
                    let before = target.natpmp;
                    target = config.borrow_and_update().clone();
                    // The rules at once, the router in front after.
                    if follow(&target, &state, &claims) {
                        report(&inputs, &target, &state).await;
                    }
                    outward(&target, &state).await;
                    report(&inputs, &target, &state).await;
                    if before != target.natpmp {
                        tasks.stop().await;
                        continue 'sockets;
                    }
                }
                Some(close) = closes.recv() => {
                    // Answered first: the controller waits for it.
                    if close_by_hand(close, &target, &state, &claims) {
                        report(&inputs, &target, &state).await;
                        outward(&target, &state).await;
                        report(&inputs, &target, &state).await;
                    }
                }
                Some(()) = changed.recv() => {
                    while changed.try_recv().is_ok() {}
                    pace.changed(Instant::now());
                }
                () = tokio::time::sleep_until(pace.due.unwrap_or_else(Instant::now).into()),
                    if pace.due.is_some() =>
                {
                    pace.reported(Instant::now());
                    // The rules at once, the router in front after.
                    report(&inputs, &target, &state).await;
                    outward(&target, &state).await;
                    report(&inputs, &target, &state).await;
                }
                _ = check.tick() => {
                    let went = check_devices(net.as_ref(), &target, &state, &claims, every).await;
                    if went == Some(true) {
                        report(&inputs, &target, &state).await;
                        outward(&target, &state).await;
                    }
                    // The status shows who does not answer.
                    if went.is_some() {
                        report(&inputs, &target, &state).await;
                    }
                }
                _ = tick.tick() => {
                    let expired = expire(&target, &state, &claims);
                    if expired || last_outward.elapsed() >= Duration::from_secs(300) {
                        last_outward = Instant::now();
                        outward(&target, &state).await;
                        report(&inputs, &target, &state).await;
                    }
                    if last_notify.elapsed() >= Duration::from_secs(900) {
                        last_notify = Instant::now();
                        notify(&ssdp, &base, true).await;
                    }
                    if target.natpmp && !natpmp_runs {
                        match open_natpmp(&target) {
                            Ok((socket, tap)) => {
                                tasks.0.push(tokio::spawn(serve_natpmp(
                                    socket,
                                    tap,
                                    shared.clone(),
                                    net.clone(),
                                    index,
                                )));
                                natpmp_runs = true;
                                natpmp_down(&state, None);
                            }
                            Err(e) => natpmp_down(&state, Some(natpmp_why(&target, &e))),
                        }
                        report(&inputs, &target, &state).await;
                    }
                    // The router end created anew: its sockets are dead.
                    if sockopt::ifindex(&target.router) != index {
                        tasks.stop().await;
                        continue 'sockets;
                    }
                }
            }
        }
    }
    {
        let mut s = lock(&state);
        drop(stopped);
        s.table.mappings.clear();
        s.devices.clear();
    }
    lock(&claims).remove(&(target.router.clone(), claim));
    outward(&target, &state).await;
    // No report: the controller let it go (its breakout went, its uplink
    // is missing for the moment, the daemon stops) and keeps what is to
    // stay (`upnp.json`, the ports waiting for the uplink). A late one
    // would take those ports out of the rules of the gateway that came
    // back meanwhile.
}

/// `ssdp:alive` (or `ssdp:byebye`) of every part of the gateway.
async fn notify(socket: &UdpSocket, base: &str, alive: bool) {
    let to = SocketAddrV4::new(upnp::SSDP_GROUP, upnp::SSDP_PORT);
    for text in upnp::notifications(base, alive) {
        if let Err(e) = socket.send_to(text.as_bytes(), to).await {
            debug!("SSDP announcement: {e}");
        }
    }
}

/// Answers the searches (`M-SEARCH`) of the devices.
async fn answer_searches(socket: Arc<UdpSocket>, base: String) {
    let mut buf = vec![0u8; 2048];
    loop {
        let Ok((n, from)) = socket.recv_from(&mut buf).await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let text = String::from_utf8_lossy(&buf[..n]);
        let Some(st) = upnp::parse_msearch(&text) else {
            continue;
        };
        for (st, usn) in upnp::search_answers(&st, &base) {
            let _ = socket
                .send_to(upnp::search_response(&st, &usn).as_bytes(), from)
                .await;
        }
    }
}

/// The descriptions and the control of the gateway at the router end
/// `index`: a few connections at once ([`HTTP_PER_DEVICE`] of one device),
/// each for a few seconds.
async fn serve_http(listener: TcpListener, shared: Shared, net: Option<Netlink>, index: u32) {
    let limit = Arc::new(Semaphore::new(HTTP_CONNECTIONS));
    let serving = Serving::default();
    // The connections end with the server (and the server with its
    // gateway): none is served for a gateway that is gone.
    let mut connections = JoinSet::new();
    loop {
        while connections.try_join_next().is_some() {}
        let Ok((stream, peer)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let SocketAddr::V4(peer) = peer else {
            continue;
        };
        // More of one device: it is told to come back (the answer fits the
        // buffer of a new connection). A device by the MAC address the box
        // knows for the address (its addresses are one device), else by
        // the address.
        let who = known_mac(&shared.state, net.as_ref(), index, *peer.ip())
            .await
            .map_or(Who::Address(*peer.ip()), Who::Mac);
        let Some(slot) = Slot::take(&serving, who) else {
            let _ = stream.try_write(BUSY.as_bytes());
            continue;
        };
        // More at once: closed.
        let Ok(permit) = limit.clone().try_acquire_owned() else {
            continue;
        };
        let shared = shared.clone();
        connections.spawn(async move {
            let _held = (permit, slot);
            let served =
                tokio::time::timeout(HTTP_TIMEOUT, serve_one(stream, *peer.ip(), &shared)).await;
            if !matches!(served, Ok(Ok(()))) {
                debug!("UPnP request of {peer} not answered");
            }
        });
    }
}

/// The answer to a connection of a device that has [`HTTP_PER_DEVICE`].
const BUSY: &str =
    "HTTP/1.1 503 Service Unavailable\r\nCONTENT-LENGTH: 0\r\nCONNECTION: close\r\n\r\n";

/// A device with connections: by its MAC address, or where the box knows
/// none, by its address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Who {
    Mac([u8; 6]),
    Address(Ipv4Addr),
}

/// The connections of each device served now.
type Serving = Arc<Mutex<BTreeMap<Who, usize>>>;

/// A connection of a device, counted while it is served.
struct Slot {
    serving: Serving,
    device: Who,
}

impl Slot {
    /// One of `device`; `None` where it has [`HTTP_PER_DEVICE`] already.
    fn take(serving: &Serving, device: Who) -> Option<Self> {
        let mut count = lock(serving);
        let n = count.entry(device).or_default();
        if *n >= HTTP_PER_DEVICE {
            return None;
        }
        *n += 1;
        Some(Self {
            serving: serving.clone(),
            device,
        })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut count = lock(&self.serving);
        if let Some(n) = count.get_mut(&self.device) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                count.remove(&self.device);
            }
        }
    }
}

/// A request: method, path, headers (lower case), body.
struct Request {
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
    body: String,
}

/// Reads one HTTP request (at most 64 KiB).
async fn read_request(stream: &mut TcpStream) -> std::io::Result<Option<Request>> {
    const MAX: usize = 64 * 1024;
    let mut data = Vec::new();
    let mut buf = [0u8; 4096];
    let head_end = loop {
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            return Ok(None);
        }
        // Only where the new bytes can complete the end of the header.
        let from = data.len().saturating_sub(3);
        data.extend_from_slice(&buf[..n]);
        if let Some(end) = data[from..].windows(4).position(|w| w == b"\r\n\r\n") {
            break from + end;
        }
        if data.len() > MAX {
            return Ok(None);
        }
    };
    let head = String::from_utf8_lossy(&data[..head_end]).into_owned();
    let mut lines = head.split("\r\n");
    let mut first = lines.next().unwrap_or_default().split_whitespace();
    let (method, path) = (
        first.next().unwrap_or_default().to_string(),
        first.next().unwrap_or_default().to_string(),
    );
    let headers: BTreeMap<String, String> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    let length: usize = headers
        .get("content-length")
        .and_then(|l| l.parse().ok())
        .unwrap_or(0)
        .min(MAX);
    let mut body = data[head_end + 4..].to_vec();
    while body.len() < length {
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&buf[..n]);
    }
    body.truncate(length);
    Ok(Some(Request {
        method,
        path,
        headers,
        body: String::from_utf8_lossy(&body).into_owned(),
    }))
}

async fn serve_one(
    mut stream: TcpStream,
    requester: Ipv4Addr,
    shared: &Shared,
) -> std::io::Result<()> {
    let Some(request) = read_request(&mut stream).await? else {
        return Ok(());
    };
    let base = &shared.base;
    let xml = |status: &str, body: String| {
        format!(
            "HTTP/1.1 {status}\r\nCONTENT-TYPE: text/xml; charset=\"utf-8\"\r\nCONTENT-LENGTH: {}\r\nSERVER: {}\r\nCONNECTION: close\r\n\r\n{body}",
            body.len(),
            upnp::SERVER
        )
    };
    let path = request.path.split('?').next().unwrap_or_default();
    let header = |name: &str| request.headers.get(name).map(String::as_str);
    let response = match (request.method.as_str(), path) {
        ("GET", "/rootDesc.xml") => xml("200 OK", upnp::root_description(base)),
        ("GET", "/WANIPCn.xml") => xml("200 OK", upnp::service_description()),
        ("GET", "/WANCfg.xml") => xml("200 OK", upnp::cif_description()),
        // A web page in the browser of a device is not the device: it may
        // open no port.
        ("POST", "/ctl/CmnIfCfg" | "/ctl/IPConn")
            if upnp::from_web_page(header("origin"), header("host")) =>
        {
            debug!(
                "UPnP: refused a control request of {requester}: from a web page (an Origin or another Host)"
            );
            "HTTP/1.1 403 Forbidden\r\nCONTENT-LENGTH: 0\r\nCONNECTION: close\r\n\r\n".to_string()
        }
        ("POST", "/ctl/CmnIfCfg") => {
            match upnp::soap_action(header("soapaction"))
                .and_then(|a| upnp::cif_handle(a).map(|v| (a, v)))
            {
                Some((action, values)) => {
                    xml("200 OK", upnp::soap_response(upnp::WANCIF, action, &values))
                }
                None => xml(
                    "500 Internal Server Error",
                    upnp::soap_fault(401, "Invalid Action"),
                ),
            }
        }
        ("POST", "/ctl/IPConn") => match upnp::parse_soap(header("soapaction"), &request.body) {
            None => xml(
                "500 Internal Server Error",
                upnp::soap_fault(401, "Invalid Action"),
            ),
            Some(call) => match shared.with_table(requester, false, |ctx| upnp::handle(&call, ctx))
            {
                Some(Ok(values)) => xml(
                    "200 OK",
                    upnp::soap_response(upnp::WANIP, &call.action, &values),
                ),
                Some(Err(e)) => {
                    let (code, text) = upnp::fault_of(&call, e);
                    xml("500 Internal Server Error", upnp::soap_fault(code, text))
                }
                None => BUSY.to_string(),
            },
        },
        // Events are not sent; a subscription is taken all the same.
        ("SUBSCRIBE", "/evt/IPConn" | "/evt/CmnIfCfg") => format!(
            "HTTP/1.1 200 OK\r\nSID: uuid:{base}-sub\r\nTIMEOUT: Second-1800\r\nCONTENT-LENGTH: 0\r\nSERVER: {}\r\nCONNECTION: close\r\n\r\n",
            upnp::SERVER
        ),
        ("UNSUBSCRIBE", "/evt/IPConn" | "/evt/CmnIfCfg") => {
            "HTTP/1.1 200 OK\r\nCONTENT-LENGTH: 0\r\nCONNECTION: close\r\n\r\n".to_string()
        }
        _ => "HTTP/1.1 404 Not Found\r\nCONTENT-LENGTH: 0\r\nCONNECTION: close\r\n\r\n".to_string(),
    };
    stream.write_all(response.as_bytes()).await?;
    stream.shutdown().await
}

/// NAT-PMP (and PCP: unsupported, so that its clients fall back), at the
/// router end `index`. A request that may change the table counts only
/// from the device of its sender address ([`Sender`]): one of another
/// device gets no answer, nor one while the box does not know the device
/// yet (asked by ARP meanwhile: a client asks again after 250 ms, then
/// after twice as long each time). Only such a request shows that its
/// device is there.
async fn serve_natpmp(
    socket: UdpSocket,
    tap: Tap,
    shared: Shared,
    net: Option<Netlink>,
    index: u32,
) {
    let mut buf = [0u8; 1100];
    let mut frames = Frames::default();
    let mut refused = Refused::default();
    loop {
        let Ok((n, from)) = socket.recv_from(&mut buf).await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        // Its frame is there already: the tap gets a frame before the IP
        // stack does. (Read at every request: the tap holds no old ones.)
        frames.read(&tap, Instant::now());
        let SocketAddr::V4(from) = from else {
            continue;
        };
        let packet = &buf[..n];
        // No version and opcode, or an answer (bit 7 of the opcode): never
        // answered, so not worth the table (any device may send them).
        if packet.get(1).is_none_or(|op| op & 0x80 != 0) {
            continue;
        }
        let checked = upnp::natpmp_changes(packet);
        if checked {
            let known = known_mac(&shared.state, net.as_ref(), index, *from.ip()).await;
            match frames.sender(from, packet, known) {
                Sender::Device => {}
                Sender::Unknown => continue,
                Sender::Other(mac) => {
                    if let Some(before) = refused.note(Instant::now()) {
                        debug!(
                            "NAT-PMP at {}: ignored a request from {from} that came from {}, not from the MAC address the box knows for {} ({before} more like it since the last such line)",
                            shared.router,
                            mac_text(&mac),
                            from.ip()
                        );
                    }
                    continue;
                }
            }
        }
        let epoch = u32::try_from(shared.started.elapsed().as_secs()).unwrap_or(u32::MAX);
        let answer = shared
            .with_table(*from.ip(), checked, |ctx| upnp::natpmp(packet, ctx, epoch))
            .flatten();
        if let Some(answer) = answer {
            let _ = socket.send_to(&answer, from).await;
        }
    }
}

// ----- The senders of NAT-PMP requests ----------------------------------------

/// How long a frame of the tap waits for its request at the socket (one
/// that never comes there, dropped on the way, goes then).
const FRAME_KEEP: Duration = Duration::from_secs(5);
/// The frames of the tap kept at most (the oldest go first).
const FRAMES_MAX: usize = 256;
/// The frames of the tap read at most at once (a flood holds the gateway up
/// no longer).
const FRAMES_READ: usize = 4 * FRAMES_MAX;
/// How often the debug log tells of requests that did not come from the
/// device of their sender address.
const REFUSED_EVERY: Duration = Duration::from_secs(60);

/// A NAT-PMP request as the tap saw it, in its Ethernet frame.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Frame {
    /// Its sender address and port, as the request gives them.
    from: SocketAddrV4,
    /// The MAC address it came from.
    mac: [u8; 6],
    /// Its UDP payload, as far as the tap took it.
    payload: Vec<u8>,
    /// The length of the whole payload.
    len: usize,
}

impl Frame {
    /// The UDP datagram in `frame` (Ethernet, IPv4); `None` for anything
    /// else. The bytes after the datagram (the padding of a short frame)
    /// are not its own.
    fn parse(frame: &[u8]) -> Option<Self> {
        if frame.get(12..14)? != [0x08, 0x00] {
            return None;
        }
        let ip = frame.get(14..)?;
        let header = usize::from(ip.first()? & 0x0f) * 4;
        if ip.first()? >> 4 != 4 || header < 20 || ip.get(9) != Some(&17) {
            return None;
        }
        let source = Ipv4Addr::from(<[u8; 4]>::try_from(ip.get(12..16)?).ok()?);
        let udp = ip.get(header..)?;
        let port = u16::from_be_bytes([*udp.first()?, *udp.get(1)?]);
        let len = usize::from(u16::from_be_bytes([*udp.get(4)?, *udp.get(5)?])).checked_sub(8)?;
        let payload = udp.get(8..)?;
        Some(Self {
            from: SocketAddrV4::new(source, port),
            mac: frame.get(6..12)?.try_into().ok()?,
            payload: payload.get(..len).unwrap_or(payload).to_vec(),
            len,
        })
    }

    /// Whether this is the frame of `packet` from `from`.
    fn carries(&self, from: SocketAddrV4, packet: &[u8]) -> bool {
        self.from == from && self.len == packet.len() && packet.starts_with(&self.payload)
    }
}

/// Who sent a NAT-PMP request that may change the table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sender {
    /// The device of its sender address: it came from the MAC address the
    /// box knows for that address.
    Device,
    /// Another device, of this MAC address: not the one of the address.
    Other([u8; 6]),
    /// Not known: the box knows no MAC address for the sender address yet,
    /// or the tap did not see the request.
    Unknown,
}

/// The NAT-PMP requests the tap saw, until the socket gets them: the tap
/// gets a frame before the IP stack does, so a request at the socket finds
/// its frame here.
#[derive(Debug, Default)]
struct Frames {
    list: VecDeque<(Instant, Frame)>,
}

impl Frames {
    /// Notes a frame the tap saw (read at `now`).
    fn push(&mut self, now: Instant, frame: Frame) {
        while self.list.len() >= FRAMES_MAX
            || self
                .list
                .front()
                .is_some_and(|(at, _)| now.duration_since(*at) > FRAME_KEEP)
        {
            self.list.pop_front();
        }
        self.list.push_back((now, frame));
    }

    /// Reads the frames the tap has, without waiting: those of requests
    /// that may change the table are kept.
    fn read(&mut self, tap: &Tap, now: Instant) {
        let mut buf = [0u8; rawframe::NATPMP_SNAP];
        for _ in 0..FRAMES_READ {
            let Some(n) = tap.try_recv(&mut buf) else {
                break;
            };
            if let Some(frame) = buf.get(..n).and_then(Frame::parse)
                && upnp::natpmp_changes(&frame.payload)
            {
                self.push(now, frame);
            }
        }
    }

    /// Who sent `packet` from `from`, where `known` is the MAC address the
    /// box knows for the address: a frame of it from that MAC address, else
    /// one from another one. The frame taken goes. (A frame that carries
    /// the same request from the device itself makes another one count
    /// too: it asks for nothing the device did not ask for.)
    fn sender(&mut self, from: SocketAddrV4, packet: &[u8], known: Option<[u8; 6]>) -> Sender {
        let its = |f: &Frame| f.carries(from, packet);
        let Some(i) = (self.list.iter())
            .position(|(_, f)| its(f) && Some(f.mac) == known)
            .or_else(|| self.list.iter().position(|(_, f)| its(f)))
        else {
            return Sender::Unknown;
        };
        let Some((_, frame)) = self.list.remove(i) else {
            return Sender::Unknown;
        };
        match known {
            Some(mac) if mac == frame.mac => Sender::Device,
            Some(_) => Sender::Other(frame.mac),
            None => Sender::Unknown,
        }
    }
}

/// The MAC address the box knows for `address` at the router end `index`:
/// that of its device with ports (the device check keeps it), else the one
/// of its ARP entry there. Without one the kernel asks the address by ARP
/// (its answer is there when the client asks again).
async fn known_mac(
    state: &Mutex<State>,
    net: Option<&Netlink>,
    index: u32,
    address: Ipv4Addr,
) -> Option<[u8; 6]> {
    let device = lock(state).devices.get(&address).and_then(|d| d.mac);
    if device.is_some() {
        return device;
    }
    let net = net?;
    match net.get_neigh(index, address).await {
        Ok(entry) => {
            let mac = entry.and_then(|e| e.lladdr);
            if mac.is_none()
                && let Err(e) = net.probe_neigh(index, address).await
            {
                debug!("NAT-PMP: cannot ask {address} by ARP: {e}");
            }
            mac
        }
        Err(e) => {
            debug!("NAT-PMP: {e}");
            None
        }
    }
}

/// The requests that did not come from the device of their sender address,
/// for the debug log: a line a minute at most (no device of the VLAN fills
/// the log).
#[derive(Debug, Default)]
struct Refused {
    /// When the last line was written.
    last: Option<Instant>,
    /// Those since, not told.
    since: u64,
}

impl Refused {
    /// Notes one at `now`: where a line is due, how many were not told
    /// before it.
    fn note(&mut self, now: Instant) -> Option<u64> {
        if self
            .last
            .is_some_and(|t| now.duration_since(t) < REFUSED_EVERY)
        {
            self.since += 1;
            return None;
        }
        self.last = Some(now);
        Some(std::mem::take(&mut self.since))
    }
}

// ----- The way outward -------------------------------------------------------

/// The arguments of `DeletePortMapping` and `GetSpecificPortMappingEntry`
/// for `key`.
fn entry_args(key: (Proto, u16)) -> [(&'static str, String); 3] {
    [
        ("NewRemoteHost", String::new()),
        ("NewExternalPort", key.1.to_string()),
        ("NewProtocol", key.0.upper().to_string()),
    ]
}

/// The address outside and, behind a router of its own, the ports there.
async fn outward(target: &Target, state: &Mutex<State>) {
    // A router in front found at another uplink, or none needed any more
    // (no address, or a public one): its ports there go first.
    let old = {
        let mut s = lock(state);
        // The uplink has another gateway now: that one is searched for, and
        // the one before is asked nothing any more, not even to close the
        // ports: its address may be anyone's now. (They end there without
        // their renewal, as a rule within an hour.)
        if s.front
            .as_ref()
            .is_some_and(|f| f.uplink == target.uplink && Some(f.gateway()) != target.gateway)
        {
            s.front = None;
        }
        let needed = target
            .address
            .is_some_and(|a| !wanderlan_core::breakout::is_public(IpAddr::V4(a)));
        let old = if s
            .front
            .as_ref()
            .is_some_and(|f| !needed || f.uplink != target.uplink)
        {
            s.front.take().map(|f| (f, std::mem::take(&mut s.at_front)))
        } else {
            None
        };
        // Nor is the next one asked to close them: they are the ports of
        // the one before, also where that did not answer last.
        let router = target.gateway.map(|g| (target.uplink.clone(), g));
        if s.front.is_none() && s.at_router != router {
            s.at_front.clear();
            s.refused.clear();
        }
        old
    };
    if let Some((front, ports)) = old {
        for key in ports.keys() {
            if close_at_front(&front, *key).await.is_err() {
                break;
            }
        }
        lock(state).refused.clear();
    }
    let Some(address) = target.address else {
        let mut s = lock(state);
        s.external = None;
        s.upstream = format!("{} has no IPv4 address", target.uplink);
        return;
    };
    if wanderlan_core::breakout::is_public(IpAddr::V4(address)) {
        let mut s = lock(state);
        s.external = Some(address);
        s.upstream = format!(
            "{address} of {} is public: the ports are open to the internet",
            target.uplink
        );
        s.front = None;
        return;
    }
    // Behind a router of its own, the gateway of the uplink: its UPnP, found
    // once (and again every 5 minutes while there is none, or it stopped
    // answering; the time here is below that, as it counts from the end of
    // the last try).
    let Some(gateway) = target.gateway else {
        let mut s = lock(state);
        s.external = Some(address);
        s.upstream = format!(
            "{address} of {0} is private, and {0} has no IPv4 gateway: the ports are open only in its network",
            target.uplink
        );
        s.at_front.clear();
        return;
    };
    let here = (target.uplink.clone(), gateway);
    let (front, searched) = {
        let s = lock(state);
        let searched = s.no_front.clone().filter(|(at, _)| *at == here);
        (s.front.clone(), searched)
    };
    let lost = front.is_none();
    let front = match front {
        Some(f) => Some(f),
        None if searched.is_some_and(|(_, t)| t.elapsed() < Duration::from_secs(240)) => None,
        None => {
            let found = find_front(&target.uplink, gateway).await;
            lock(state).no_front = found.is_none().then(|| (here.clone(), Instant::now()));
            found
        }
    };
    let Some(front) = front else {
        let mut s = lock(state);
        s.external = Some(address);
        s.upstream = format!(
            "{address} of {} is private, and the router in front offers no UPnP: the ports are open only up to it",
            target.uplink
        );
        return;
    };
    // It answers, or is searched for again (a new port after its restart).
    let silent = |why: &str| {
        let mut s = lock(state);
        s.front = None;
        s.no_front = Some((here.clone(), Instant::now()));
        s.external = Some(address);
        s.upstream = format!(
            "{address} of {} is private, and the router in front does not answer ({why}): the ports are open only up to it",
            target.uplink
        );
    };
    let external = match call_front(&front, "GetExternalIPAddress", &[]).await {
        Ok(answer) => {
            upnp::value(&answer, "NewExternalIPAddress").and_then(|a| a.parse::<Ipv4Addr>().ok())
        }
        Err(NotDone::Silent(why) | NotDone::Refused(why)) => return silent(&why),
    };
    let (wanted, mut at_front) = {
        let s = lock(state);
        (s.table.mappings.clone(), s.at_front.clone())
    };
    let mut refused = BTreeMap::new();
    let asked = ask_ports(&front, address, &wanted, lost, &mut at_front, &mut refused).await;
    {
        let mut s = lock(state);
        s.at_front = at_front;
        s.at_router = Some((front.uplink.clone(), front.gateway()));
    }
    if let Err(why) = asked {
        return silent(&why);
    }
    let mut s = lock(state);
    s.external = external.or(Some(address));
    s.upstream = match external {
        Some(e) => format!(
            "behind the router in front ({address} of {}): it forwards the ports from {e} (UPnP)",
            target.uplink
        ),
        None => format!(
            "behind the router in front ({address} of {}): it takes the ports, but does not tell its address",
            target.uplink
        ),
    };
    s.front = Some(front);
    s.refused = refused;
}

/// Has the router in front forward the ports `wanted` to `address`, and no
/// more those of `at_front` that are not among them. What it has then is in
/// `at_front` (`lost`: it may have lost all of them), why it took others
/// not in `refused`.
///
/// An error (why) where it does not answer: the other ports are left then,
/// each would wait as long.
async fn ask_ports(
    front: &Front,
    address: Ipv4Addr,
    wanted: &[PortMapping],
    mut lost: bool,
    at_front: &mut AtFront,
    refused: &mut BTreeMap<(Proto, u16), String>,
) -> Result<(), String> {
    let is_wanted = |key: &(Proto, u16)| wanted.iter().any(|m| (m.proto, m.external) == *key);
    // A router in front that restarted has none of the ports any more: one
    // that was found anew, or one that no longer knows the first of them
    // (714: no such entry). It gets them all again.
    let first = at_front
        .iter()
        .find(|(key, (_, to))| *to == address && is_wanted(key));
    if !lost && let Some((key, _)) = first {
        lost = match call_front(front, "GetSpecificPortMappingEntry", &entry_args(*key)).await {
            Ok(_) => false,
            Err(NotDone::Refused(why)) => why.contains("714"),
            Err(NotDone::Silent(why)) => return Err(why),
        };
    }
    for m in wanted {
        let key = (m.proto, m.external);
        match at_front.get(&key) {
            // Renewed every half hour (asked for an hour).
            Some((at, to))
                if !lost && *to == address && at.elapsed() < Duration::from_secs(1800) =>
            {
                continue;
            }
            // Asked for another address of the uplink: that one goes first.
            Some((_, to)) if *to != address => {
                close_at_front(front, key).await?;
                at_front.remove(&key);
            }
            _ => {}
        }
        let mut args = vec![
            ("NewRemoteHost", String::new()),
            ("NewExternalPort", m.external.to_string()),
            ("NewProtocol", m.proto.upper().to_string()),
            ("NewInternalPort", m.external.to_string()),
            ("NewInternalClient", address.to_string()),
            ("NewEnabled", "1".to_string()),
            (
                "NewPortMappingDescription",
                format!("wanderlan {}", m.description)
                    .chars()
                    .take(64)
                    .collect(),
            ),
            ("NewLeaseDuration", "3600".to_string()),
        ];
        let mut result = call_front(front, "AddPortMapping", &args).await;
        // Only permanent leases (725): without one.
        if matches!(&result, Err(NotDone::Refused(why)) if why.contains("725")) {
            if let Some(lease) = args.last_mut() {
                lease.1 = "0".to_string();
            }
            result = call_front(front, "AddPortMapping", &args).await;
        }
        match result {
            Ok(_) => {
                at_front.insert(key, (Instant::now(), address));
            }
            Err(NotDone::Refused(why)) => {
                at_front.remove(&key);
                refused.insert(key, format!("the router in front refused it ({why})"));
            }
            Err(NotDone::Silent(why)) => return Err(why),
        }
    }
    let closed: Vec<_> = at_front.keys().filter(|k| !is_wanted(k)).copied().collect();
    for key in closed {
        close_at_front(front, key).await?;
        at_front.remove(&key);
    }
    Ok(())
}

/// Has the router in front forward port `key` no more (whether it did or
/// not). An error where it does not answer.
async fn close_at_front(front: &Front, key: (Proto, u16)) -> Result<(), String> {
    match call_front(front, "DeletePortMapping", &entry_args(key)).await {
        Ok(_) | Err(NotDone::Refused(_)) => Ok(()),
        Err(NotDone::Silent(why)) => Err(why),
    }
}

/// The UPnP gateway of the router in front, searched for at `uplink`, whose
/// gateway is `gateway`.
async fn find_front(uplink: &str, gateway: Ipv4Addr) -> Option<Front> {
    let to = SocketAddrV4::new(upnp::SSDP_GROUP, upnp::SSDP_PORT);
    search_front(uplink, gateway, to, Duration::from_secs(3)).await
}

/// [`find_front`], asking `to` and waiting `wait` for the answers.
///
/// Any host on the LAN of the uplink hears the search and can answer it:
/// only the answers of the gateway count, and these lead nowhere but to the
/// gateway itself ([`RouterUrl`]). Else any of them could have the daemon
/// connect to where it wants, to the services of the box itself too, and be
/// taken for the router.
async fn search_front(
    uplink: &str,
    gateway: Ipv4Addr,
    to: SocketAddrV4,
    wait: Duration,
) -> Option<Front> {
    let socket = sockopt::bound_socket(false, 0, uplink, None, false).ok()?;
    sockopt::multicast_out(&socket, sockopt::ifindex(uplink)).ok()?;
    let socket = UdpSocket::from_std(std::net::UdpSocket::from(socket)).ok()?;
    let search = format!(
        "M-SEARCH * HTTP/1.1\r\nHOST: {}:{}\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n",
        upnp::SSDP_GROUP,
        upnp::SSDP_PORT
    );
    socket.send_to(search.as_bytes(), to).await.ok()?;
    let mut locations = Vec::new();
    let mut buf = vec![0u8; 2048];
    let until = Instant::now() + wait;
    while locations.len() < LOCATIONS
        && let Some(left) = until.checked_duration_since(Instant::now())
    {
        match tokio::time::timeout(left, socket.recv_from(&mut buf)).await {
            Ok(Ok((_, from))) if from.ip() != IpAddr::V4(gateway) => {
                debug!("UPnP: {from} answers at {uplink}, whose gateway is {gateway}: not taken");
            }
            Ok(Ok((n, _))) => {
                if let Some(l) = upnp::location_of(&String::from_utf8_lossy(&buf[..n]))
                    .and_then(|l| RouterUrl::parse(&l, gateway))
                    && !locations.contains(&l)
                {
                    locations.push(l);
                }
            }
            _ => break,
        }
    }
    for location in locations {
        let Ok((_, description)) = http(uplink, &location, "GET", &[], "").await else {
            continue;
        };
        if let Some((service, control)) = upnp::wan_service(&description, &location) {
            return Some(Front {
                service,
                control,
                uplink: uplink.to_string(),
            });
        }
    }
    None
}

/// Why the router in front did not do what it was asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
enum NotDone {
    /// It does not answer. Every call waits for that ([`http`]: 2 to 5 s).
    Silent(String),
    /// It does not want to.
    Refused(String),
}

/// A call of the router in front: its answer, or why not.
async fn call_front(
    front: &Front,
    action: &str,
    args: &[(&str, String)],
) -> Result<String, NotDone> {
    let body = upnp::soap_request(front.service, action, args);
    let soap_action = format!("\"{}#{action}\"", front.service);
    let (status, answer) = http(
        &front.uplink,
        &front.control,
        "POST",
        &[
            ("Content-Type", "text/xml; charset=\"utf-8\""),
            ("SOAPAction", soap_action.as_str()),
        ],
        &body,
    )
    .await
    .map_err(NotDone::Silent)?;
    if status == 200 {
        Ok(answer)
    } else {
        let why = upnp::fault_code(&answer)
            .map_or_else(|| format!("HTTP {status}"), |c| format!("UPnP error {c}"));
        Err(NotDone::Refused(why))
    }
}

/// A small HTTP/1.1 request out of `uplink`: status and body.
async fn http(
    uplink: &str,
    url: &RouterUrl,
    method: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> Result<(u16, String), String> {
    let (at, path) = (url.at(), url.path());
    let connect = async {
        let socket = TcpSocket::new_v4()?;
        socket.bind_device(Some(uplink.as_bytes()))?;
        socket.connect(at.into()).await
    };
    let mut stream = tokio::time::timeout(Duration::from_secs(2), connect)
        .await
        .map_err(|_| "no answer".to_string())?
        .map_err(|e| e.to_string())?;
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nHOST: {at}\r\nCONTENT-LENGTH: {}\r\nCONNECTION: close\r\n",
        body.len()
    );
    for (name, value) in headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str("\r\n");
    request.push_str(body);
    let exchange = async {
        stream.write_all(request.as_bytes()).await?;
        let mut answer = Vec::new();
        // At most 1 MiB of an answer.
        (&mut stream).take(1 << 20).read_to_end(&mut answer).await?;
        Ok::<_, std::io::Error>(answer)
    };
    let answer = tokio::time::timeout(Duration::from_secs(3), exchange)
        .await
        .map_err(|_| "no answer".to_string())?
        .map_err(|e| e.to_string())?;
    let (status, body) = parse_answer(&answer);
    if status == 0 {
        warn!("UPnP: no HTTP answer from {url}");
    }
    Ok((status, body))
}

/// Status and body of an HTTP answer (a chunked body put together as
/// bytes, before it is read as text).
fn parse_answer(answer: &[u8]) -> (u16, String) {
    let split = answer
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(answer.len());
    let head = String::from_utf8_lossy(&answer[..split]);
    let body = answer.get(split + 4..).unwrap_or_default();
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let body = if head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        dechunk(body)
    } else {
        body.to_vec()
    };
    (status, String::from_utf8_lossy(&body).into_owned())
}

/// The body of a chunked answer, put together (bytes: a chunk may end in
/// the middle of a character).
fn dechunk(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = body;
    while let Some(line_end) = rest.windows(2).position(|w| w == b"\r\n") {
        let line = String::from_utf8_lossy(&rest[..line_end]);
        let Ok(size) = usize::from_str_radix(line.split(';').next().unwrap_or_default().trim(), 16)
        else {
            break;
        };
        let data = &rest[line_end + 2..];
        if size == 0 || data.len() < size {
            break;
        }
        out.extend_from_slice(&data[..size]);
        rest = data[size..].strip_prefix(b"\r\n").unwrap_or(&data[size..]);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target() -> Target {
        Target {
            id: 44,
            vid: 44,
            router: "wlbo44".into(),
            mark: 0,
            uplink: "eth0".into(),
            address: None,
            gateway: None,
            reserved: BTreeSet::new(),
            seed: String::new(),
            natpmp: false,
            restore: None,
        }
    }

    const DEVICE_MAC: [u8; 6] = [0x02, 0, 0, 0, 0x44, 0x03];
    const OTHER_MAC: [u8; 6] = [0x02, 0, 0, 0, 0x44, 0x66];

    /// A NAT-PMP mapping request (UDP `internal`, an hour; 0: delete).
    fn mapping(internal: u16, lifetime: u32) -> Vec<u8> {
        let mut req = vec![0, 1, 0, 0];
        req.extend_from_slice(&internal.to_be_bytes());
        req.extend_from_slice(&internal.to_be_bytes());
        req.extend_from_slice(&lifetime.to_be_bytes());
        req
    }

    /// The Ethernet frame of `payload` from `mac` and `from` to the
    /// gateway, with `options` words of IP options, padded to the shortest
    /// frame of Ethernet.
    fn frame(mac: [u8; 6], from: SocketAddrV4, payload: &[u8], options: usize) -> Vec<u8> {
        let mut out = vec![0x02, 0x77, 0x6c, 0, 0, 0x2c];
        out.extend_from_slice(&mac);
        out.extend_from_slice(&[0x08, 0x00]);
        let header = 20 + 4 * options;
        let total = u16::try_from(header + 8 + payload.len()).unwrap();
        out.push(0x40 | u8::try_from(header / 4).unwrap());
        out.push(0);
        out.extend_from_slice(&total.to_be_bytes());
        out.extend_from_slice(&[0, 0, 0x40, 0, 64, 17, 0, 0]);
        out.extend_from_slice(&from.ip().octets());
        out.extend_from_slice(&[10, 44, 0, 1]);
        out.extend(std::iter::repeat_n(1u8, 4 * options));
        out.extend_from_slice(&from.port().to_be_bytes());
        out.extend_from_slice(&upnp::NATPMP_PORT.to_be_bytes());
        let udp = u16::try_from(8 + payload.len()).unwrap();
        out.extend_from_slice(&udp.to_be_bytes());
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(payload);
        out.resize(out.len().max(60), 0);
        out
    }

    fn from(port: u16) -> SocketAddrV4 {
        SocketAddrV4::new(Ipv4Addr::new(10, 44, 0, 3), port)
    }

    #[test]
    fn the_frame_of_a_request_names_its_sender() {
        let req = mapping(8081, 3600);
        for options in [0, 2] {
            let parsed = Frame::parse(&frame(DEVICE_MAC, from(40000), &req, options)).unwrap();
            assert_eq!(
                parsed,
                Frame {
                    from: from(40000),
                    mac: DEVICE_MAC,
                    payload: req.clone(),
                    len: 12,
                }
            );
            // The padding is no part of it.
            assert!(parsed.carries(from(40000), &req));
            assert!(!parsed.carries(from(40001), &req));
            assert!(!parsed.carries(from(40000), &mapping(8081, 0)));
            assert!(!parsed.carries(from(40000), &[req.clone(), vec![0]].concat()));
        }
        // Only as far as the tap took it: the rest counts by its length.
        let long = [req.clone(), vec![7; 300]].concat();
        let taken = &frame(DEVICE_MAC, from(40000), &long, 0)[..rawframe::NATPMP_SNAP];
        let parsed = Frame::parse(taken).unwrap();
        assert_eq!(parsed.len, 312);
        assert!(parsed.carries(from(40000), &long));
        // Not IPv4 and UDP, or cut off in a header: nothing.
        let good = frame(DEVICE_MAC, from(40000), &req, 0);
        let mut tcp = good.clone();
        tcp[23] = 6;
        let mut ipv6 = good.clone();
        ipv6[12..14].copy_from_slice(&[0x86, 0xdd]);
        let mut short_header = good.clone();
        short_header[14] = 0x44;
        for bad in [&tcp[..], &ipv6, &short_header, &good[..40], &[]] {
            assert_eq!(Frame::parse(bad), None);
        }
    }

    #[test]
    fn a_request_counts_only_from_the_mac_address_of_its_sender() {
        let now = Instant::now();
        let map = mapping(8081, 3600);
        let seen = |list: &[(&[u8; 6], u16, &[u8])]| {
            let mut frames = Frames::default();
            for (mac, port, payload) in list {
                frames.push(
                    now,
                    Frame::parse(&frame(**mac, from(*port), payload, 0)).unwrap(),
                );
            }
            frames
        };
        // The device's own: once.
        let mut frames = seen(&[(&DEVICE_MAC, 40000, &map)]);
        assert_eq!(
            frames.sender(from(40000), &map, Some(DEVICE_MAC)),
            Sender::Device
        );
        assert_eq!(
            frames.sender(from(40000), &map, Some(DEVICE_MAC)),
            Sender::Unknown
        );
        // Another device with its address.
        let mut frames = seen(&[(&OTHER_MAC, 40000, &map)]);
        assert_eq!(
            frames.sender(from(40000), &map, Some(DEVICE_MAC)),
            Sender::Other(OTHER_MAC)
        );
        // No MAC address known for the address (asked by ARP), or no frame
        // seen: not for now.
        let mut frames = seen(&[(&DEVICE_MAC, 40000, &map)]);
        assert_eq!(frames.sender(from(40000), &map, None), Sender::Unknown);
        assert!(frames.list.is_empty());
        assert_eq!(
            Frames::default().sender(from(40000), &map, Some(DEVICE_MAC)),
            Sender::Unknown
        );
        // Another device asks for something else with the address and port
        // of the device while a request of the device waits: not the
        // device's.
        let delete = mapping(0, 0);
        let mut frames = seen(&[(&DEVICE_MAC, 40000, &map), (&OTHER_MAC, 40000, &delete)]);
        assert_eq!(
            frames.sender(from(40000), &delete, Some(DEVICE_MAC)),
            Sender::Other(OTHER_MAC)
        );
        assert_eq!(
            frames.sender(from(40000), &map, Some(DEVICE_MAC)),
            Sender::Device
        );
        // The same request from both, the other one's first: the device's
        // counts whichever comes first, the other does not.
        let mut frames = seen(&[(&OTHER_MAC, 40000, &map), (&DEVICE_MAC, 40000, &map)]);
        assert_eq!(
            frames.sender(from(40000), &map, Some(DEVICE_MAC)),
            Sender::Device
        );
        assert_eq!(
            frames.sender(from(40000), &map, Some(DEVICE_MAC)),
            Sender::Other(OTHER_MAC)
        );
    }

    #[test]
    fn the_frames_of_the_tap_wait_a_while() {
        let now = Instant::now();
        let map = mapping(8081, 3600);
        let at = |port| Frame::parse(&frame(DEVICE_MAC, from(port), &map, 0)).unwrap();
        let mut frames = Frames::default();
        frames.push(now, at(40000));
        frames.push(now + FRAME_KEEP + Duration::from_secs(1), at(40001));
        assert_eq!(
            frames.sender(from(40000), &map, Some(DEVICE_MAC)),
            Sender::Unknown
        );
        assert_eq!(
            frames.sender(from(40001), &map, Some(DEVICE_MAC)),
            Sender::Device
        );
        // The oldest go where there are too many.
        for port in 0..=u16::try_from(FRAMES_MAX).unwrap() {
            frames.push(now, at(port));
        }
        assert_eq!(frames.list.len(), FRAMES_MAX);
        assert_eq!(
            frames.sender(from(0), &map, Some(DEVICE_MAC)),
            Sender::Unknown
        );
        assert_eq!(
            frames.sender(from(1), &map, Some(DEVICE_MAC)),
            Sender::Device
        );
    }

    #[test]
    fn refused_requests_take_a_line_a_minute() {
        let now = Instant::now();
        let mut refused = Refused::default();
        assert_eq!(refused.note(now), Some(0));
        for s in 1..=3 {
            assert_eq!(refused.note(now + Duration::from_secs(s)), None);
        }
        assert_eq!(refused.note(now + REFUSED_EVERY), Some(3));
        assert_eq!(refused.note(now + REFUSED_EVERY), None);
    }

    #[test]
    fn a_device_that_is_gone_or_replaced_loses_its_ports() {
        let (mine, other) = ([0xaa; 6], [0xbb; 6]);
        let mut d = Device::default();
        // Its first answer names it.
        assert_eq!(judge(&mut d, Some(mine), 100, 600), None);
        assert_eq!((d.mac, d.seen), (Some(mine), 100));
        // Silent: kept until the time is up, then gone.
        assert_eq!(judge(&mut d, None, 200, 600), None);
        assert_eq!(judge(&mut d, None, 700, 600), None);
        assert_eq!(
            judge(&mut d, None, 800, 600).as_deref(),
            Some("not seen for 10 minutes")
        );
        // An answer in between starts it anew.
        let mut d = Device {
            mac: Some(mine),
            missing_since: Some(100),
            ..Device::default()
        };
        assert_eq!(judge(&mut d, Some(mine), 900, 600), None);
        assert_eq!(d.missing_since, None);
        // Another device with its address: at once.
        assert!(
            judge(&mut d, Some(other), 901, 600)
                .is_some_and(|why| why.starts_with("another device (bb:bb:bb:bb:bb:bb)"))
        );
    }

    /// The gateways of two networks at one uplink give a port to one device
    /// only: the second does not take up what the first one has (each
    /// network runs its own service).
    #[tokio::test]
    async fn the_gateways_of_two_networks_share_the_ports_of_an_uplink() {
        let claims = Claims::default();
        let service = |router: &str, client: u8| {
            let mut t = target();
            t.router = router.into();
            t.uplink = "wl-up90".into();
            let mapping = PortMapping {
                proto: Proto::Udp,
                external: 18090,
                client: Ipv4Addr::new(10, 44, 0, client),
                port: 8080,
                description: String::new(),
                expires: None,
                via: Via::Upnp,
            };
            t.restore = Some(Saved {
                id: 44,
                mappings: vec![mapping],
                macs: BTreeMap::new(),
            });
            let (targets, targets_rx) = watch::channel(Targets { list: vec![t] });
            let (inputs, told) = mpsc::channel(64);
            let (closes, closes_rx) = mpsc::channel(8);
            let task = spawn(targets_rx, inputs, closes_rx, claims.clone());
            (task, told, (targets, closes))
        };
        let ports = async |told: &mut mpsc::Receiver<Input>| match tokio::time::timeout(
            Duration::from_secs(5),
            told.recv(),
        )
        .await
        {
            Ok(Some(Input::Upnp { mappings, .. })) => mappings.len(),
            _ => panic!("no report"),
        };
        let (one, mut told_one, _keep_one) = service("wl-none90", 3);
        assert_eq!(ports(&mut told_one).await, 1);
        let (other, mut told_other, _keep_other) = service("wl-none91", 4);
        assert_eq!(ports(&mut told_other).await, 0);
        one.abort();
        other.abort();
    }

    /// The breakouts of two networks of the box have router ends of the
    /// same name (`wlbo<vid>`): while those of one pass to the other, both
    /// gateways run a moment. Each has its own ports: the second takes up
    /// none the first one has, and the first one that ends leaves those of
    /// the second (it took them out of the ports of the box, as they had
    /// one entry there).
    #[tokio::test]
    async fn the_gateways_of_two_networks_with_one_router_name_keep_their_own_ports() {
        let claims = Claims::default();
        let service = |router: &str, client: u8, external: &[u16]| {
            let mut t = target();
            t.router = router.into();
            t.uplink = "wl-up92".into();
            let mapping = |external| PortMapping {
                proto: Proto::Udp,
                external,
                client: Ipv4Addr::new(10, 44, 0, client),
                port: external,
                description: String::new(),
                expires: None,
                via: Via::Upnp,
            };
            t.restore = Some(Saved {
                id: 44,
                mappings: external.iter().copied().map(mapping).collect(),
                macs: BTreeMap::new(),
            });
            let (targets, targets_rx) = watch::channel(Targets { list: vec![t] });
            let (inputs, told) = mpsc::channel(64);
            let (closes, closes_rx) = mpsc::channel(8);
            let task = spawn(targets_rx, inputs, closes_rx, claims.clone());
            (task, told, (targets, closes))
        };
        let ports = async |told: &mut mpsc::Receiver<Input>| match tokio::time::timeout(
            Duration::from_secs(5),
            told.recv(),
        )
        .await
        {
            Ok(Some(Input::Upnp { mappings, .. })) => {
                mappings.iter().map(|m| m.external).collect::<Vec<_>>()
            }
            _ => panic!("no report"),
        };
        let (lab, mut told_lab, (lab_targets, _lab_closes)) = service("wl-none92", 3, &[18092]);
        assert_eq!(ports(&mut told_lab).await, [18092]);
        // The default network takes the breakouts: not the port lab has.
        let (home, mut told_home, _keep_home) = service("wl-none92", 4, &[18092, 18093]);
        assert_eq!(ports(&mut told_home).await, [18093], "lab's port");
        // lab's gateway ends: the port of the default network stays its own.
        drop(lab_targets);
        assert!(
            tokio::time::timeout(Duration::from_secs(15), lab)
                .await
                .is_ok()
        );
        let (other, mut told_other, _keep_other) = service("wl-none93", 5, &[18093]);
        assert_eq!(
            ports(&mut told_other).await,
            [0u16; 0],
            "the port of the default network"
        );
        home.abort();
        other.abort();
    }

    /// A gateway that cannot listen (its router end is not there) closes
    /// the ports it took up by hand all the same, and the rules follow.
    #[tokio::test]
    async fn a_gateway_that_cannot_listen_closes_ports_by_hand() {
        let mapping = |external: u16| PortMapping {
            proto: Proto::Udp,
            external,
            client: Ipv4Addr::new(10, 44, 0, 3),
            port: external,
            description: String::new(),
            expires: None,
            via: Via::Upnp,
        };
        let mut t = target();
        t.router = "wl-none44".into();
        t.restore = Some(Saved {
            id: 44,
            mappings: vec![mapping(18080), mapping(18081)],
            macs: BTreeMap::new(),
        });
        let (_config, config_rx) = watch::channel(t.clone());
        let (_stop, stop_rx) = watch::channel(false);
        let (closes, closes_rx) = mpsc::channel(8);
        let (inputs, mut told) = mpsc::channel(64);
        let claims: Claims = Arc::default();
        let task = tokio::spawn(gateway(
            config_rx, stop_rx, closes_rx, inputs, claims, 1, None,
        ));
        let wait = Duration::from_secs(5);
        let next =
            async |told: &mut mpsc::Receiver<Input>| match tokio::time::timeout(wait, told.recv())
                .await
            {
                Ok(Some(Input::Upnp {
                    mappings, status, ..
                })) => (mappings.len(), status.upstream),
                _ => panic!("no report"),
            };
        let (ports, upstream) = next(&mut told).await;
        assert!(
            upstream.starts_with("cannot listen at wl-none44"),
            "{upstream}"
        );
        assert_eq!(ports, 2);
        let (reply, answer) = oneshot::channel();
        let close = Close {
            router: t.router.clone(),
            port: Some((Proto::Udp, 18080)),
            device: None,
            reply,
        };
        closes.send(close).await.unwrap();
        let closed = tokio::time::timeout(Duration::from_secs(2), answer).await;
        let closed = closed.expect("not answered").unwrap().unwrap();
        assert_eq!(closed, [mapping(18080)]);
        assert_eq!(next(&mut told).await.0, 1);
        task.abort();
    }

    #[test]
    fn ports_are_taken_up_where_they_are_still_valid() {
        let mapping = |external, expires, via| PortMapping {
            proto: Proto::Udp,
            external,
            client: Ipv4Addr::new(10, 44, 0, 3),
            port: external,
            description: String::new(),
            expires,
            via,
        };
        let far = now() + 3600;
        let target = Target {
            reserved: BTreeSet::from([51820]),
            restore: Some(Saved {
                id: 44,
                mappings: vec![
                    mapping(18080, Some(far), Via::Upnp),
                    mapping(18081, Some(1), Via::Upnp),
                    mapping(18082, Some(far), Via::NatPmp),
                    mapping(51820, Some(far), Via::Upnp),
                    // From before such a target was refused.
                    PortMapping {
                        client: wanderlan_core::breakout::ROUTER_ADDRESS,
                        ..mapping(18083, Some(far), Via::Upnp)
                    },
                ],
                macs: BTreeMap::from([(Ipv4Addr::new(10, 44, 0, 3), "aa:bb:cc:dd:ee:ff".into())]),
            }),
            ..target()
        };
        let state = Mutex::new(State {
            reserved: target.reserved.clone(),
            uplink: target.uplink.clone(),
            ..State::default()
        });
        take_up(&target, &state, &Claims::default());
        let s = lock(&state);
        // Not the expired one, not NAT-PMP (off), not a port of the box, not
        // one to the box itself.
        let ports: Vec<u16> = s.table.mappings.iter().map(|m| m.external).collect();
        assert_eq!(ports, [18080]);
        assert_eq!(
            s.devices[&Ipv4Addr::new(10, 44, 0, 3)].mac,
            Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff])
        );
    }

    #[test]
    fn the_box_knows_its_own_addresses() {
        assert!(own_address(Ipv4Addr::LOCALHOST));
        assert!(!own_address(Ipv4Addr::new(192, 0, 2, 77)));
    }

    #[tokio::test]
    async fn a_router_in_front_that_restarted_gets_the_ports_again() {
        // The router in front: the ports it has, and how often it was asked
        // for one.
        let front = Arc::new(Mutex::new((BTreeSet::<String>::new(), 0)));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let found = front_at(listener.local_addr().unwrap().port());
        let router = front.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut request = Vec::new();
                while !request.ends_with(b"</s:Envelope>\r\n") {
                    if stream.read_buf(&mut request).await.unwrap_or(0) == 0 {
                        break;
                    }
                }
                let request = String::from_utf8_lossy(&request);
                let port = upnp::value(&request, "NewExternalPort").unwrap_or_default();
                let (status, body) = {
                    let mut it = lock(&router);
                    if request.contains("#AddPortMapping\"") {
                        it.0.insert(port);
                        it.1 += 1;
                        ("200 OK", "")
                    } else if request.contains("#GetSpecificPortMappingEntry\"")
                        && !it.0.contains(&port)
                    {
                        ("500 Internal Server Error", "<errorCode>714</errorCode>")
                    } else {
                        (
                            "200 OK",
                            "<NewExternalIPAddress>203.0.113.9</NewExternalIPAddress>",
                        )
                    }
                };
                let answer = format!("HTTP/1.1 {status}\r\n\r\n{body}");
                let _ = stream.write_all(answer.as_bytes()).await;
            }
        });
        let target = Target {
            uplink: "lo".into(),
            address: Some(Ipv4Addr::new(192, 168, 1, 2)),
            gateway: Some(ROUTER),
            ..target()
        };
        let mapping = |external| PortMapping {
            proto: Proto::Udp,
            external,
            client: Ipv4Addr::new(10, 44, 0, 3),
            port: external,
            description: String::new(),
            expires: None,
            via: Via::Upnp,
        };
        let state = Mutex::new(State {
            uplink: "lo".into(),
            front: Some(found),
            ..State::default()
        });
        lock(&state).table.mappings = vec![mapping(18080), mapping(18081)];
        outward(&target, &state).await;
        assert_eq!(lock(&state).external, Some(Ipv4Addr::new(203, 0, 113, 9)));
        assert_eq!(lock(&front).1, 2);
        // It has them: nothing to ask for.
        outward(&target, &state).await;
        assert_eq!(lock(&front).1, 2);
        // It restarted between two looks at it.
        lock(&front).0.clear();
        outward(&target, &state).await;
        assert_eq!(
            *lock(&front),
            (["18080", "18081"].map(String::from).into(), 4)
        );
    }

    /// What the web server of a host was asked: the first line of every
    /// request (empty: a connection without one).
    type Asked = Arc<Mutex<Vec<String>>>;

    /// A web server at `address`, at a port of its own: `page` is what it
    /// serves at a path.
    async fn web(
        address: Ipv4Addr,
        page: impl Fn(&str, SocketAddrV4) -> String + Send + 'static,
    ) -> (SocketAddrV4, Asked) {
        let listener = TcpListener::bind((address, 0)).await.unwrap();
        let at = SocketAddrV4::new(address, listener.local_addr().unwrap().port());
        let asked = Asked::default();
        let log = asked.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut request = vec![0u8; 4096];
                let n = stream.read(&mut request).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&request[..n]).into_owned();
                let line = request.lines().next().unwrap_or_default();
                lock(&log).push(line.to_string());
                let path = line.split(' ').nth(1).unwrap_or_default();
                let answer = format!("HTTP/1.1 200 OK\r\n\r\n{}", page(path, at));
                let _ = stream.write_all(answer.as_bytes()).await;
            }
        });
        (at, asked)
    }

    /// The description of a gateway with one service.
    fn description(service: &str, control: &str) -> String {
        format!(
            "<root><service><serviceType>{service}</serviceType><controlURL>{control}</controlURL></service></root>"
        )
    }

    const ROUTER: Ipv4Addr = Ipv4Addr::LOCALHOST;
    const OTHER: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);
    const IP1: &str = "urn:schemas-upnp-org:service:WANIPConnection:1";

    /// The router in front at [`ROUTER`], the uplink `lo`, with its control
    /// URL at `port`.
    fn front_at(port: u16) -> Front {
        Front {
            service: IP1,
            control: RouterUrl::parse(&format!("http://{ROUTER}:{port}/ctl"), ROUTER).unwrap(),
            uplink: "lo".into(),
        }
    }

    /// The search at the uplink `lo`, whose gateway is [`ROUTER`], where
    /// these hosts answer, each with its LOCATION.
    async fn searched(answers: &[(Ipv4Addr, String)]) -> Option<Front> {
        let group = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let SocketAddr::V4(to) = group.local_addr().unwrap() else {
            unreachable!()
        };
        let answer = async {
            let (_, from) = group.recv_from(&mut [0; 2048]).await.unwrap();
            for (host, location) in answers {
                let socket = UdpSocket::bind((*host, 0)).await.unwrap();
                let text = format!("HTTP/1.1 200 OK\r\nLOCATION: {location}\r\nST: x\r\n\r\n");
                socket.send_to(text.as_bytes(), from).await.unwrap();
            }
        };
        let search = search_front("lo", ROUTER, to, Duration::from_secs(1));
        tokio::join!(answer, search).1
    }

    #[tokio::test]
    async fn only_the_gateway_of_the_uplink_is_the_router_in_front() {
        let page = |path: &str, at: SocketAddrV4| match path {
            "/elsewhere" => description(IP1, &format!("http://{OTHER}:{}/ctl", at.port())),
            "/lines" => description(IP1, "/ctl HTTP/1.0\r\n\r\nX: y"),
            "/space" => description(IP1, "/c tl"),
            "/type" => description("urn:x:WANIPConnection:1\"\r\nX: y", "/ctl"),
            "/absolute" => description(IP1, &format!("http://{at}/ctl")),
            _ => description(IP1, "/ctl"),
        };
        let (router, asked) = web(ROUTER, page).await;
        let (other, asked_other) = web(OTHER, page).await;
        let was_asked = || std::mem::take(&mut *lock(&asked));
        // Another host on the LAN of the uplink answers, for itself and
        // for the router; the router names another host, itself by a name,
        // and what does not belong into a request line. Nothing is
        // connected to.
        let refused = [
            (OTHER, format!("http://{other}/igd")),
            (OTHER, format!("http://{router}/igd")),
            (ROUTER, format!("http://{other}/igd")),
            (ROUTER, format!("http://{ROUTER}@{other}/igd")),
            (ROUTER, format!("http://localhost:{}/igd", router.port())),
            (ROUTER, format!("http://{router}/igd HTTP/1.0\rX: y")),
            (ROUTER, format!("http://{router}/ig\u{1b}d")),
        ];
        let front = searched(&refused).await;
        assert!(front.is_none(), "{front:?}");
        assert_eq!(was_asked(), [""; 0]);
        // A description of the router names a control URL on another host,
        // or with what does not belong into a request, or a service that
        // none has.
        let paths = ["/elsewhere", "/lines", "/space", "/type"];
        let front = searched(&paths.map(|p| (ROUTER, format!("http://{router}{p}")))).await;
        assert!(front.is_none(), "{front:?}");
        assert_eq!(was_asked(), paths.map(|p| format!("GET {p} HTTP/1.1")));
        // The router is found among them, wherever it has its control URL.
        for path in ["/igd", "/absolute"] {
            let mut answers = refused.to_vec();
            answers.push((ROUTER, format!("http://{router}/elsewhere")));
            answers.push((ROUTER, format!("http://{router}{path}")));
            let front = searched(&answers).await.unwrap();
            assert_eq!(front.service, IP1);
            assert_eq!(front.control.to_string(), format!("http://{router}/ctl"));
            assert_eq!(front.gateway(), ROUTER);
        }
        assert_eq!(*lock(&asked_other), [""; 0]);
    }

    #[tokio::test]
    async fn a_router_in_front_that_is_not_the_gateway_any_more_is_asked_nothing() {
        let (router, asked) = web(ROUTER, |_, _| String::new()).await;
        let address = Ipv4Addr::new(192, 168, 1, 2);
        for (gateway, stays) in [(Some(OTHER), false), (None, false), (Some(ROUTER), true)] {
            let target = Target {
                uplink: "lo".into(),
                address: Some(address),
                gateway,
                ..target()
            };
            let state = Mutex::new(State {
                uplink: "lo".into(),
                front: Some(front_at(router.port())),
                at_front: BTreeMap::from([((Proto::Udp, 18080), (Instant::now(), address))]),
                // (The new one is not searched for now.)
                no_front: gateway.map(|g| (("lo".into(), g), Instant::now())),
                ..State::default()
            });
            outward(&target, &state).await;
            let s = lock(&state);
            assert_eq!(s.front.is_some(), stays, "{gateway:?}");
            assert!(s.at_front.is_empty(), "{gateway:?}");
            assert_eq!(lock(&asked).is_empty(), !stays, "{gateway:?}");
        }
    }

    /// A router in front at `address` that answers the first `answers` calls
    /// and is silent then: its port, what it was asked for ("Add 18080"),
    /// and its task.
    async fn router_at(address: Ipv4Addr, answers: usize) -> (u16, Asked, JoinHandle<()>) {
        let listener = TcpListener::bind((address, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let asked = Asked::default();
        let log = asked.clone();
        let task = tokio::spawn(async move {
            let mut open = Vec::new();
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut request = Vec::new();
                while !request.ends_with(b"</s:Envelope>\r\n")
                    && !(request.starts_with(b"GET ") && request.ends_with(b"\r\n\r\n"))
                {
                    if stream.read_buf(&mut request).await.unwrap_or(0) == 0 {
                        break;
                    }
                }
                let request = String::from_utf8_lossy(&request).into_owned();
                let body = if let Some((_, action)) = request.split_once('#') {
                    let action = action.split("PortMapping").next().unwrap_or_default();
                    let action = action.split('"').next().unwrap_or_default();
                    let port = upnp::value(&request, "NewExternalPort").unwrap_or_default();
                    let mut log = lock(&log);
                    log.push(format!("{action} {port}").trim().to_string());
                    if log.len() > answers {
                        open.push(stream);
                        continue;
                    }
                    "<NewExternalIPAddress>203.0.113.9</NewExternalIPAddress>".to_string()
                } else {
                    description(IP1, "/ctl")
                };
                let answer = format!("HTTP/1.1 200 OK\r\n\r\n{body}");
                let _ = stream.write_all(answer.as_bytes()).await;
            }
        });
        (port, asked, task)
    }

    /// The breakout at the uplink `lo` with this gateway, behind which the
    /// ports `open` are open, and what its gateway knows.
    fn behind(gateway: Ipv4Addr, open: &[u16]) -> (Target, Mutex<State>) {
        let target = Target {
            uplink: "lo".into(),
            address: Some(Ipv4Addr::new(192, 168, 1, 2)),
            gateway: Some(gateway),
            ..target()
        };
        let state = Mutex::new(State {
            uplink: "lo".into(),
            ..State::default()
        });
        lock(&state).table.mappings = open
            .iter()
            .map(|port| PortMapping {
                proto: Proto::Udp,
                external: *port,
                client: Ipv4Addr::new(10, 44, 0, 3),
                port: *port,
                description: String::new(),
                expires: None,
                via: Via::Upnp,
            })
            .collect();
        (target, state)
    }

    const ADDRESS: &str = "GetExternalIPAddress";

    #[tokio::test]
    async fn a_router_in_front_that_stops_answering_is_asked_no_more() {
        let (port, asked, _) = router_at(ROUTER, 3).await;
        let (mut target, state) = behind(ROUTER, &[18080, 18081, 18082, 18083]);
        lock(&state).front = Some(front_at(port));
        // In the middle of the ports: not asked for those after.
        outward(&target, &state).await;
        assert_eq!(
            *lock(&asked),
            [ADDRESS, "Add 18080", "Add 18081", "Add 18082"]
        );
        {
            let s = lock(&state);
            assert!(s.front.is_none() && s.upstream.contains("does not answer"));
            let there: Vec<u16> = s.at_front.keys().map(|(_, port)| *port).collect();
            assert_eq!(there, [18080, 18081]);
        }
        // Nor the next time, which is soon after.
        let before = lock(&asked).len();
        outward(&target, &state).await;
        assert_eq!(lock(&asked).len(), before);
        // Its uplink went, and its ports are to close there: it is tried
        // once.
        let (port, asked, _) = router_at(ROUTER, 0).await;
        lock(&state).front = Some(front_at(port));
        assert_eq!(lock(&state).at_front.len(), 2);
        target.uplink = "other".into();
        target.address = None;
        outward(&target, &state).await;
        assert_eq!(*lock(&asked), ["Delete 18080"]);
    }

    #[tokio::test]
    async fn a_port_is_closed_at_the_router_that_has_it() {
        // Every search at `lo` is answered by the router at the moment,
        // with as many LOCATIONs as are taken (so it is over at once).
        let search = sockopt::bound_socket(false, upnp::SSDP_PORT, "lo", None, true).unwrap();
        sockopt::join_group(&search, upnp::SSDP_GROUP, sockopt::ifindex("lo")).unwrap();
        let search = UdpSocket::from_std(std::net::UdpSocket::from(search)).unwrap();
        let there = Arc::new(Mutex::new(None::<(Ipv4Addr, u16)>));
        let at = there.clone();
        tokio::spawn(async move {
            while let Ok((_, from)) = search.recv_from(&mut [0; 2048]).await {
                let Some((host, port)) = *lock(&at) else {
                    continue;
                };
                // (Sent from an address of the box elsewhere, where it has
                // one: not reached there out of `lo`.)
                let from = (ROUTER, from.port());
                let socket = UdpSocket::bind((host, 0)).await.unwrap();
                for i in 0..LOCATIONS {
                    let text =
                        format!("HTTP/1.1 200 OK\r\nLOCATION: http://{host}:{port}/{i}\r\n\r\n");
                    socket.send_to(text.as_bytes(), from).await.unwrap();
                }
            }
        });
        let all = usize::MAX;
        for (gateway, closes) in [(ROUTER, true), (OTHER, false)] {
            let (mut target, state) = behind(ROUTER, &[18080]);
            let (port, asked, task) = router_at(ROUTER, all).await;
            *lock(&there) = Some((ROUTER, port));
            outward(&target, &state).await;
            assert_eq!(*lock(&asked), [ADDRESS, "Add 18080"]);
            // It stops answering, and the device closes the port.
            task.abort();
            let _ = task.await;
            outward(&target, &state).await;
            assert!(lock(&state).front.is_none());
            lock(&state).table.mappings.clear();
            lock(&state).no_front = None;
            // The same router is found again, or another one.
            let (port, asked, _) = router_at(gateway, all).await;
            *lock(&there) = Some((gateway, port));
            target.gateway = Some(gateway);
            outward(&target, &state).await;
            assert_eq!(lock(&state).front.as_ref().unwrap().gateway(), gateway);
            let expected = [ADDRESS, "Delete 18080"];
            assert_eq!(*lock(&asked), expected[..if closes { 2 } else { 1 }]);
            assert!(lock(&state).at_front.is_empty());
        }
    }

    /// Where the box has a router in front that offers no UPnP, it is not
    /// searched for again for a while; the one of another uplink, or
    /// another gateway of the same, is at once.
    #[tokio::test]
    async fn the_router_at_another_uplink_is_searched_for_at_once() {
        let searched = async |target: &Target, state: &Mutex<State>| {
            let start = Instant::now();
            outward(target, state).await;
            // (Nobody answers: one waits for that.)
            start.elapsed() > Duration::from_secs(1)
        };
        // (TEST-NET-1: nobody's.)
        let gateway = |n| Ipv4Addr::new(192, 0, 2, n);
        let (mut target, state) = behind(gateway(1), &[]);
        lock(&state).no_front = Some((("lo".into(), gateway(1)), Instant::now()));
        assert!(!searched(&target, &state).await);
        target.gateway = Some(gateway(2));
        assert!(searched(&target, &state).await);
        assert!(!searched(&target, &state).await);
        // (As one found none at another uplink.)
        lock(&state).no_front.as_mut().unwrap().0.0 = "eth0".into();
        assert!(searched(&target, &state).await);
    }

    #[tokio::test]
    async fn one_search_asks_a_few_locations_only() {
        let page = |path: &str, _| match path {
            "/0" => description(IP1, "/ctl"),
            _ => String::new(),
        };
        let (router, asked) = web(ROUTER, page).await;
        let answers = |of: std::ops::Range<u16>| -> Vec<_> {
            of.rev()
                .map(|i| (ROUTER, format!("http://{router}/{i}")))
                .collect()
        };
        // Those that are no gateway.
        assert!(searched(&answers(1..50)).await.is_none());
        assert_eq!(std::mem::take(&mut *lock(&asked)).len(), LOCATIONS);
        // One among a few.
        assert!(searched(&answers(0..4)).await.is_some());
    }

    #[tokio::test]
    async fn the_router_in_front_is_reached_by_the_uplink_only() {
        let (router, asked) = web(ROUTER, |_, _| String::new()).await;
        let mut front = front_at(router.port());
        let answer = call_front(&front, "GetExternalIPAddress", &[]).await;
        assert_eq!(answer, Ok(String::new()));
        // An uplink that is gone: the routes of the box lead there still.
        front.uplink = "wl-gone0".into();
        let answer = call_front(&front, "GetExternalIPAddress", &[]).await;
        assert!(answer.is_err(), "{answer:?}");
        assert_eq!(*lock(&asked), ["POST /ctl HTTP/1.1"]);
    }

    /// What a gateway without open ports answers to one request of
    /// 10.44.0.3 with these lines before the body, and the ports open
    /// after it.
    async fn asked(head: &[&str], body: &str) -> (String, Vec<u16>) {
        let shared = shared();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut device = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (stream, _) = listener.accept().await.unwrap();
        let request = format!(
            "{}\r\nContent-Length: {}\r\n\r\n{body}",
            head.join("\r\n"),
            body.len()
        );
        device.write_all(request.as_bytes()).await.unwrap();
        serve_one(stream, Ipv4Addr::new(10, 44, 0, 3), &shared)
            .await
            .unwrap();
        let mut answer = String::new();
        device.read_to_string(&mut answer).await.unwrap();
        let s = lock(&shared.state);
        let open = s.table.mappings.iter().map(|m| m.external).collect();
        (answer, open)
    }

    #[tokio::test]
    async fn a_web_page_opens_no_port() {
        const ADD: &str = "<u:AddPortMapping><NewExternalPort>18080</NewExternalPort><NewProtocol>TCP</NewProtocol><NewInternalPort>8080</NewInternalPort></u:AddPortMapping>";
        const POST: &str = "POST /ctl/IPConn HTTP/1.1";
        const HOST: &str = "Host: 192.0.0.8:2869";
        const ACTION: &str =
            "SOAPAction: \"urn:schemas-upnp-org:service:WANIPConnection:1#AddPortMapping\"";
        // A program on the device: it gets its port. (Without a Host it is
        // no browser.)
        for head in [
            &[POST, HOST, ACTION][..],
            &[POST, "HOST: 192.0.0.8", ACTION],
            &[POST, ACTION],
        ] {
            let (answer, open) = asked(head, ADD).await;
            assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
            assert!(answer.contains("<u:AddPortMappingResponse"), "{answer}");
            assert_eq!(open, [18080], "{head:?}");
        }
        // A page in its browser: none. What a browser sends without asking
        // first (no SOAPAction), what comes from a page (Origin), and what a
        // page sends to a name of its own that leads here (Host).
        for head in [
            &[POST, HOST][..],
            &[POST, HOST, "SOAPAction:"],
            &[POST, HOST, "SOAPAction: \"\""],
            &[POST, HOST, "SOAPAction: \"urn:x#\""],
            &[POST, HOST, ACTION, "Origin: http://page.example"],
            &[POST, HOST, ACTION, "Origin: http://192.0.0.8:2869"],
            &[POST, HOST, ACTION, "Origin: null"],
            &[POST, "Host: page.example:2869", ACTION],
            &[POST, "Host: 192.0.0.8.page.example", ACTION],
            &[POST, "Host: 192.0.0.8:80", ACTION],
            &[POST, "Host:", ACTION],
        ] {
            let (answer, open) = asked(head, ADD).await;
            assert_eq!(open, [0u16; 0], "{head:?}");
            assert!(!answer.starts_with("HTTP/1.1 200"), "{head:?}: {answer}");
        }
    }

    #[tokio::test]
    async fn the_other_service_takes_no_web_page_either() {
        const GET: &str = "<u:GetCommonLinkProperties></u:GetCommonLinkProperties>";
        const POST: &str = "POST /ctl/CmnIfCfg HTTP/1.1";
        const HOST: &str = "Host: 192.0.0.8:2869";
        const ACTION: &str = "SOAPAction: \"urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1#GetCommonLinkProperties\"";
        let (answer, _) = asked(&[POST, HOST, ACTION], GET).await;
        assert!(answer.contains("<NewPhysicalLinkStatus>Up<"), "{answer}");
        for head in [
            &[POST, HOST][..],
            &[POST, HOST, ACTION, "Origin: http://page.example"],
            &[POST, "Host: page.example:2869", ACTION],
        ] {
            let (answer, _) = asked(head, GET).await;
            assert!(!answer.starts_with("HTTP/1.1 200"), "{head:?}: {answer}");
        }
        // The descriptions are for anyone.
        let (answer, _) = asked(&["GET /rootDesc.xml HTTP/1.1", "Host: page.example"], "").await;
        assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
    }

    #[test]
    fn a_chunk_may_end_in_the_middle_of_a_character() {
        // "ä" is two bytes; the first chunk ends after the first of them.
        let answer = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\na\xc3\r\n2\r\n\xa4b\r\n0\r\n\r\n";
        assert_eq!(parse_answer(answer), (200, "aäb".to_string()));
        // A size larger than what came: no panic, what came before.
        assert_eq!(dechunk(b"5\r\nab"), Vec::<u8>::new());
    }

    fn udp<const N: usize>(ports: [u16; N]) -> Ports {
        ports.map(|port| (Proto::Udp, port)).into()
    }

    #[tokio::test]
    async fn a_gateway_that_had_to_be_stopped_holds_no_ports() {
        let claims: Claims = Arc::default();
        let key = ("wlbo44".to_string(), 1);
        lock(&claims).insert(key, ("eth0".to_string(), udp([18080])));
        let hangs = Running {
            claim: 1,
            config: watch::channel(target()).0,
            stop: watch::channel(false).0,
            closes: mpsc::channel(1).0,
            task: tokio::spawn(std::future::pending()),
        };
        halt("wlbo44", hangs, &claims, Duration::from_millis(10)).await;
        assert!(lock(&claims).is_empty());
    }

    /// Two breakouts whose devices opened the same port come to share an
    /// uplink: the one that was there keeps it.
    #[test]
    fn a_port_that_another_gateway_has_at_the_new_uplink_goes() {
        let claims: Claims = Arc::default();
        let client = Ipv4Addr::new(10, 44, 0, 3);
        let mapping = |external, proto| PortMapping {
            proto,
            external,
            client,
            port: external,
            description: String::new(),
            expires: None,
            via: Via::Upnp,
        };
        let gateway = |id, uplink: &str, ports: &[(Proto, u16)]| {
            let target = Target {
                id,
                router: format!("wlbo{id}"),
                uplink: uplink.into(),
                ..target()
            };
            let state = Mutex::new(State::default());
            let ports = ports.iter();
            lock(&state).table.mappings = ports.map(|(proto, p)| mapping(*p, *proto)).collect();
            follow(&target, &state, &claims);
            (target, state)
        };
        let open = |state: &Mutex<State>| -> Vec<u16> {
            let s = lock(state);
            s.table.mappings.iter().map(|m| m.external).collect()
        };
        // (TCP and UDP of a number are no two of the same.)
        let (tcp, udp) = (Proto::Tcp, Proto::Udp);
        let (mut a, of_a) = gateway(10, "eth0", &[(udp, 3074), (udp, 18080), (tcp, 18082)]);
        let (b, of_b) = gateway(20, "eth1", &[(udp, 3074), (udp, 18081), (udp, 18082)]);
        assert_eq!(open(&of_a), [3074, 18080, 18082]);
        assert_eq!(open(&of_b), [3074, 18081, 18082]);
        // The line of a fails: `auto` is eth1 now.
        a.uplink = "eth1".into();
        assert!(follow(&a, &of_a, &claims));
        assert_eq!(open(&of_a), [18080, 18082]);
        assert_eq!(
            lock(&of_a).notes,
            ["UDP 3074 closed: another breakout has it at eth1"]
        );
        assert!(!follow(&b, &of_b, &claims));
        assert_eq!(open(&of_b), [3074, 18081, 18082]);
        // The device of b renews it, that of a gets another one.
        let held = |router: &str, state: &Mutex<State>| -> Ports {
            reserved_for(&lock(&claims), &lock(state), router, &BTreeSet::new())
        };
        assert_eq!(
            held("wlbo20", &of_b),
            BTreeSet::from([(udp, 18080), (tcp, 18082)])
        );
        let of_the_other = [3074, 18081, 18082].map(|port| (udp, port));
        assert_eq!(held("wlbo10", &of_a), BTreeSet::from(of_the_other));
    }

    #[test]
    fn other_gateways_on_the_uplink_hold_their_ports() {
        let mut claims = BTreeMap::new();
        claims.insert(
            ("wlbo10".to_string(), 0),
            ("eth0".to_string(), udp([18080])),
        );
        claims.insert(
            ("wlbo20".to_string(), 0),
            ("eth1".to_string(), udp([18081])),
        );
        let state = State {
            uplink: "eth0".into(),
            reserved: BTreeSet::from([51821]),
            ..State::default()
        };
        let reserved = reserved_for(&claims, &state, "wlbo30", &BTreeSet::from([22]));
        // (Those of the box with both protocols.)
        let mut expected = udp([22, 18080, 51821]);
        expected.extend([22, 51821].map(|port| (Proto::Tcp, port)));
        assert_eq!(reserved, expected);
        // Its own ports are its own.
        assert!(
            !reserved_for(&claims, &state, "wlbo10", &BTreeSet::new())
                .contains(&(Proto::Udp, 18080))
        );
    }

    /// What the gateways report until one of them has `told`: the ports of
    /// each now, by router end.
    async fn reported(
        inputs: &mut mpsc::Receiver<Input>,
        told: impl Fn(&BTreeMap<String, Vec<u16>>) -> bool,
    ) -> BTreeMap<String, Vec<u16>> {
        let mut ports = BTreeMap::new();
        let all = async {
            while !told(&ports)
                && let Some(input) = inputs.recv().await
            {
                if let Input::Upnp {
                    router, mappings, ..
                } = input
                {
                    let of_it = mappings.iter().map(|m| m.external).collect();
                    ports.insert(router, of_it);
                }
            }
        };
        let _ = tokio::time::timeout(Duration::from_secs(5), all).await;
        ports
    }

    /// The breakout 44, whose router end is not there (so its gateway
    /// cannot listen), with these ports before.
    fn no_router_end(ports: &[u16]) -> Target {
        let (_, state) = behind(ROUTER, ports);
        Target {
            restore: Some(Saved {
                id: 44,
                mappings: lock(&state).table.mappings.clone(),
                ..Saved::default()
            }),
            ..target()
        }
    }

    #[tokio::test]
    async fn a_gateway_that_cannot_listen_follows_its_configuration() {
        let target = no_router_end(&[18080, 18081]);
        let (config, config_rx) = watch::channel(target.clone());
        let (stop, stop_rx) = watch::channel(false);
        let (_closes, closes_rx) = mpsc::channel(1);
        let (inputs_tx, mut inputs) = mpsc::channel(8);
        let claims = Claims::default();
        let task = tokio::spawn(gateway(
            config_rx, stop_rx, closes_rx, inputs_tx, claims, 1, None,
        ));
        let ports = reported(&mut inputs, |p| !p.is_empty()).await;
        assert_eq!(ports["wlbo44"], [18080, 18081]);
        // A port forward takes one of them.
        config.send_replace(Target {
            reserved: BTreeSet::from([18081]),
            ..target
        });
        let ports = reported(&mut inputs, |p| !p.is_empty()).await;
        assert_eq!(ports.get("wlbo44"), Some(&vec![18080]));
        stop.send_replace(true);
        task.await.unwrap();
    }

    /// Two breakouts whose devices opened the same port swap their uplinks:
    /// both keep it.
    #[tokio::test]
    async fn gateways_that_swap_their_uplinks_keep_their_ports() {
        let breakout = |id: u16, uplink: &str, port| Target {
            id,
            router: format!("wlbo{id}"),
            uplink: uplink.into(),
            ..no_router_end(&[3074, port])
        };
        let list = |a, b| Targets {
            list: vec![breakout(10, a, 18080), breakout(20, b, 18081)],
        };
        let (targets, targets_rx) = watch::channel(list("eth0", "eth1"));
        let (inputs_tx, mut inputs) = mpsc::channel(8);
        let (_closes, closes_rx) = mpsc::channel(1);
        let task = spawn(targets_rx, inputs_tx, closes_rx, Claims::default());
        let had = reported(&mut inputs, |p| p.len() == 2).await;
        assert_eq!(had["wlbo10"], [3074, 18080]);
        assert_eq!(had["wlbo20"], [3074, 18081]);
        targets.send_replace(list("eth1", "eth0"));
        assert_eq!(reported(&mut inputs, |p| p.len() == 2).await, had);
        // At one uplink one of them does.
        targets.send_replace(list("eth1", "eth1"));
        let now = reported(&mut inputs, |p| p.len() == 1).await;
        assert_eq!(now["wlbo20"], [18081]);
        drop(targets);
        task.await.unwrap();
    }

    /// A gateway's servers, with nothing given out yet.
    fn shared() -> Shared {
        Shared {
            router: "wlbo44".into(),
            base: upnp::uuid_base(b"test"),
            state: Arc::default(),
            claims: Arc::default(),
            changed: mpsc::channel(1).0,
            started: Instant::now(),
            stopped: Arc::default(),
        }
    }

    /// A device is there where the device check finds it, or where its
    /// request came from its MAC address. No other request keeps it: its
    /// sender address is only a claim, and a device that is gone keeps its
    /// ports no longer.
    #[test]
    fn only_a_checked_request_keeps_a_device() {
        let device = Ipv4Addr::new(10, 44, 0, 3);
        let shared = shared();
        let missing = Device {
            mac: Some(DEVICE_MAC),
            seen: 100,
            missing_since: Some(100),
        };
        {
            let mut s = lock(&shared.state);
            s.table.mappings.push(PortMapping {
                proto: Proto::Udp,
                external: 18080,
                client: device,
                port: 8080,
                description: String::new(),
                expires: Some(now() + 3600),
                via: Via::NatPmp,
            });
            s.devices.insert(device, missing.clone());
        }
        let call = |action: &str, args: &[(&str, &str)]| upnp::SoapCall {
            action: action.into(),
            args: args
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        };
        let device_now = || lock(&shared.state).devices[&device].clone();
        // The address outside, as anyone may ask for it, and a look at its
        // ports: still missing.
        let answer = shared.with_table(device, false, |ctx| upnp::natpmp(&[0, 0], ctx, 0));
        assert!(answer.flatten().is_some());
        let look = call(
            "GetGenericPortMappingEntry",
            &[("NewPortMappingIndex", "0")],
        );
        assert!(
            shared
                .with_table(device, false, |ctx| upnp::handle(&look, ctx))
                .is_some_and(|r| r.is_ok())
        );
        assert_eq!(device_now(), missing);
        // A request from its MAC address.
        shared.with_table(device, true, |ctx| upnp::natpmp(&[0, 0], ctx, 0));
        assert_eq!(device_now().missing_since, None);
    }

    /// The address of the server at `listener`, which it serves now.
    async fn serving(listener: TcpListener, shared: Shared) -> (SocketAddr, JoinHandle<()>) {
        let at = listener.local_addr().unwrap();
        (at, tokio::spawn(serve_http(listener, shared, None, 0)))
    }

    /// A connection to `at` from `from`.
    async fn connect(from: Ipv4Addr, at: SocketAddr) -> TcpStream {
        let socket = TcpSocket::new_v4().unwrap();
        socket.bind(SocketAddr::new(from.into(), 0)).unwrap();
        socket.connect(at).await.unwrap()
    }

    /// One device holds a few connections of the gateway at most: it is
    /// told to come back for more (503), and another device still gets
    /// its own.
    #[tokio::test]
    async fn a_device_holds_a_few_connections_at_most() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (at, server) = serving(listener, shared()).await;
        let device = Ipv4Addr::LOCALHOST;
        let mut held = Vec::new();
        for _ in 0..HTTP_PER_DEVICE {
            held.push(connect(device, at).await);
        }
        let mut more = connect(device, at).await;
        let mut answer = String::new();
        tokio::time::timeout(Duration::from_secs(2), more.read_to_string(&mut answer))
            .await
            .expect("no answer")
            .unwrap();
        assert!(answer.starts_with("HTTP/1.1 503 "), "{answer}");
        let mut other = connect(Ipv4Addr::new(127, 0, 0, 2), at).await;
        other
            .write_all(b"GET /rootDesc.xml HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        let mut answer = String::new();
        other.read_to_string(&mut answer).await.unwrap();
        assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
        // One of its own ends: the next is served.
        held.pop();
        let mut again = None;
        for _ in 0..20 {
            let mut next = connect(device, at).await;
            let _ = next.write_all(b"GET /rootDesc.xml HTTP/1.1\r\n\r\n").await;
            let mut answer = String::new();
            let _ = next.read_to_string(&mut answer).await;
            if answer.starts_with("HTTP/1.1 200 OK\r\n") {
                again = Some(answer);
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(again.is_some(), "not served again");
        server.abort();
    }

    /// A request under way when its gateway stops is not served: the
    /// gateway took its ports along, and a late request would give some out
    /// again, for a gateway that is gone.
    #[tokio::test]
    async fn a_request_does_not_outlive_its_gateway() {
        let shared = shared();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (at, server) = serving(listener, shared.clone()).await;
        let mut device = connect(Ipv4Addr::LOCALHOST, at).await;
        device
            .write_all(b"POST /ctl/IPConn HTTP/1.1\r\n")
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        // The gateway stops its servers (see `Tasks::stop`).
        server.abort();
        let _ = server.await;
        let body = "<u:GetExternalIPAddress></u:GetExternalIPAddress>";
        let rest = format!(
            "SOAPAction: \"{}#GetExternalIPAddress\"\r\nContent-Length: {}\r\n\r\n{body}",
            upnp::WANIP,
            body.len()
        );
        let _ = device.write_all(rest.as_bytes()).await;
        let mut answer = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), device.read_to_end(&mut answer)).await;
        assert_eq!(String::from_utf8_lossy(&answer), "");
        assert!(lock(&shared.claims).is_empty());
        // Nor is one that came to the table meanwhile: the gateway ended.
        drop(Stopped(shared.stopped.clone()));
        let asked = shared.with_table(Ipv4Addr::new(10, 44, 0, 3), true, |ctx| {
            upnp::natpmp(&[0, 0], ctx, 0)
        });
        assert_eq!(asked, None);
        assert!(lock(&shared.claims).is_empty());
    }

    /// What the devices change is reported once a second at most: the
    /// first change after a quiet second at once, those after it together,
    /// a second after the report before.
    #[test]
    fn the_changes_of_the_devices_are_reported_once_a_second_at_most() {
        let t = Instant::now();
        let ms = Duration::from_millis;
        let mut pace = Pace::default();
        pace.changed(t);
        assert_eq!(pace.due, Some(t));
        pace.reported(t);
        pace.changed(t + ms(100));
        pace.changed(t + ms(600));
        assert_eq!(pace.due, Some(t + REPORT_EVERY));
        pace.reported(t + REPORT_EVERY);
        assert_eq!(pace.due, None);
        pace.changed(t + ms(5000));
        assert_eq!(pace.due, Some(t + ms(5000)));
    }

    /// One host with several addresses (one MAC address for all of them)
    /// holds a few connections in all: another device still gets its own.
    #[tokio::test]
    async fn a_host_with_several_addresses_holds_a_few_connections() {
        let shared = shared();
        let host = [0x02, 0, 0, 0, 0x44, 0x07];
        let addresses: Vec<Ipv4Addr> = (1..=4).map(|k| Ipv4Addr::new(127, 0, 0, k)).collect();
        for address in &addresses {
            lock(&shared.state).devices.insert(
                *address,
                Device {
                    mac: Some(host),
                    ..Device::default()
                },
            );
        }
        let listener = TcpListener::bind("0.0.0.0:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let at = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let (_, server) = serving(listener, shared).await;
        let mut held = Vec::new();
        for address in &addresses {
            for _ in 0..HTTP_PER_DEVICE {
                held.push(connect(*address, at).await);
            }
        }
        let mut other = connect(Ipv4Addr::new(127, 0, 0, 5), at).await;
        let _ = other.write_all(b"GET /rootDesc.xml HTTP/1.1\r\n\r\n").await;
        let mut answer = String::new();
        let _ =
            tokio::time::timeout(Duration::from_secs(2), other.read_to_string(&mut answer)).await;
        assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer:?}");
        server.abort();
    }

    /// A port a device renews over UPnP does not show that the device is
    /// there (another host may have its address now): the device check
    /// asks it all the same.
    #[test]
    fn a_renewal_over_upnp_keeps_no_device() {
        let device = Ipv4Addr::new(10, 44, 0, 3);
        let shared = shared();
        let missing = Device {
            mac: Some(DEVICE_MAC),
            seen: 100,
            missing_since: Some(100),
        };
        lock(&shared.state).devices.insert(device, missing.clone());
        let add = upnp::SoapCall {
            action: "AddPortMapping".into(),
            args: [
                ("NewExternalPort", "18081"),
                ("NewInternalPort", "18081"),
                ("NewProtocol", "UDP"),
            ]
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        };
        let _ = shared.with_table(device, false, |ctx| upnp::handle(&add, ctx));
        let _ = shared.with_table(device, false, |ctx| upnp::handle(&add, ctx));
        assert_eq!(lock(&shared.state).table.mappings.len(), 1);
        assert_eq!(lock(&shared.state).devices[&device], missing);
    }

    /// Where NAT-PMP cannot listen (its port is another program's), SSDP
    /// and the control of UPnP still do, and the gateway says why NAT-PMP
    /// does not answer.
    #[tokio::test]
    async fn a_taken_port_of_nat_pmp_leaves_upnp_running() {
        let _taken = std::net::UdpSocket::bind(("0.0.0.0", upnp::NATPMP_PORT)).unwrap();
        let target = Target {
            router: "lo".into(),
            natpmp: true,
            ..target()
        };
        let opened = open(&target);
        assert!(opened.is_ok(), "{:?}", opened.err());
        assert!(opened.is_ok_and(|s| matches!(s.natpmp, Some(Err(_)))));
        let state = Mutex::new(State::default());
        let why = natpmp_why(
            &target,
            &std::io::Error::from_raw_os_error(libc::EADDRINUSE),
        );
        natpmp_down(&state, Some(why.clone()));
        natpmp_down(&state, Some(why.clone()));
        assert_eq!(lock(&state).notes, [why]);
        natpmp_down(&state, None);
        assert_eq!(lock(&state).natpmp_down, None);
    }
}
