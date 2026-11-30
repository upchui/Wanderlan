//! The UPnP gateway and NAT-PMP of the breakouts with `upnp` (see
//! `wanderlan_core::upnp`): per breakout a task that answers its VLAN at
//! the router end (`wlbo…`), keeps the mappings and, behind a router of its
//! own, asks that one for the ports too (UPnP). The mappings go to the
//! controller, which puts them into the rules of the breakout.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Semaphore, mpsc, watch};
use tokio::task::JoinHandle;
use tracing::{debug, warn};
use wanderlan_core::api::UpnpStatus;
use wanderlan_core::upnp::{self, Context, Proto, Table, Via};

use crate::daemon::Input;
use crate::sockopt;

/// HTTP connections of one gateway at once (more are closed).
const HTTP_CONNECTIONS: usize = 16;
/// How long one HTTP request may take.
const HTTP_TIMEOUT: Duration = Duration::from_secs(5);

/// One breakout with UPnP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// Its number ([`wanderlan_core::breakout::id`]).
    pub id: u16,
    /// Its router end.
    pub router: String,
    /// The mark of its way back (the answers of the gateway take it).
    pub mark: u32,
    /// The interface IPv4 leaves by.
    pub uplink: String,
    /// Its IPv4 address.
    pub address: Option<Ipv4Addr>,
    /// Ports of the box no device gets (those of its networks).
    pub reserved: BTreeSet<u16>,
    /// What its identity (UUID) is made of.
    pub seed: String,
    /// NAT-PMP too.
    pub natpmp: bool,
}

/// The breakouts with UPnP.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Targets {
    /// One per breakout.
    pub list: Vec<Target>,
}

/// The ports the gateways gave out, by router end: its uplink and the
/// ports. A port of an uplink goes to one device only, whichever breakout
/// it is in.
type Claims = Arc<Mutex<BTreeMap<String, (String, BTreeSet<u16>)>>>;

/// Starts the service.
pub fn spawn(targets: watch::Receiver<Targets>, inputs: mpsc::Sender<Input>) -> JoinHandle<()> {
    tokio::spawn(run(targets, inputs))
}

/// A gateway that runs.
struct Running {
    config: watch::Sender<Target>,
    stop: watch::Sender<bool>,
    task: JoinHandle<()>,
}

async fn run(mut targets: watch::Receiver<Targets>, inputs: mpsc::Sender<Input>) {
    let claims: Claims = Arc::default();
    let mut running: BTreeMap<String, Running> = BTreeMap::new();
    loop {
        let list = targets.borrow_and_update().list.clone();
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
                        halt(r).await;
                    }
                }
            }
        }
        for target in &list {
            if !running.contains_key(&target.router) {
                let (config, config_rx) = watch::channel(target.clone());
                let (stop, stop_rx) = watch::channel(false);
                let task =
                    tokio::spawn(gateway(config_rx, stop_rx, inputs.clone(), claims.clone()));
                running.insert(target.router.clone(), Running { config, stop, task });
            }
        }
        if targets.changed().await.is_err() {
            break;
        }
    }
    for (_, r) in running {
        halt(r).await;
    }
}

/// Stops a gateway: it says goodbye (and closes its ports at the router in
/// front) for a few seconds at most.
async fn halt(r: Running) {
    let _ = r.stop.send(true);
    let mut task = r.task;
    if tokio::time::timeout(Duration::from_secs(8), &mut task)
        .await
        .is_err()
    {
        task.abort();
    }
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
    service: String,
    /// Its control URL.
    control: String,
}

/// What a gateway knows.
#[derive(Debug, Default)]
struct State {
    table: Table,
    /// The ports of its networks.
    reserved: BTreeSet<u16>,
    /// Its uplink (the ports there are shared with the other gateways).
    uplink: String,
    external: Option<Ipv4Addr>,
    upstream: String,
    front: Option<Front>,
    /// When the router in front was last searched for and not found (or
    /// did not answer).
    no_front_since: Option<Instant>,
    /// The mappings asked for at the router in front: when, and for which
    /// address of the uplink.
    at_front: BTreeMap<(Proto, u16), (Instant, Ipv4Addr)>,
    /// Why the router in front refused one, by port.
    refused: BTreeMap<(Proto, u16), String>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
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

/// The ports no device of `router` gets: those of the box, those it listens
/// on, and those of the other gateways on the same uplink.
fn reserved_for(
    claims: &BTreeMap<String, (String, BTreeSet<u16>)>,
    state: &State,
    router: &str,
    listening: &BTreeSet<u16>,
) -> BTreeSet<u16> {
    let mut out: BTreeSet<u16> = state.reserved.union(listening).copied().collect();
    for (other, (uplink, ports)) in claims {
        if other != router && *uplink == state.uplink {
            out.extend(ports);
        }
    }
    out
}

/// Notes the ports `router` gave out.
fn publish(claims: &mut BTreeMap<String, (String, BTreeSet<u16>)>, state: &State, router: &str) {
    let ports = state.table.mappings.iter().map(|m| m.external).collect();
    claims.insert(router.to_string(), (state.uplink.clone(), ports));
}

/// The sockets of a gateway, at its router end.
struct Sockets {
    ssdp: Arc<UdpSocket>,
    http: TcpListener,
    natpmp: Option<UdpSocket>,
}

fn open(target: &Target) -> std::io::Result<Sockets> {
    let mark = Some(target.mark);
    let ssdp = sockopt::bound_socket(false, upnp::SSDP_PORT, &target.router, mark)?;
    sockopt::join_group(&ssdp, upnp::SSDP_GROUP, sockopt::ifindex(&target.router))?;
    let http = sockopt::bound_socket(true, upnp::IGD_PORT, &target.router, mark)?;
    let natpmp = if target.natpmp {
        let socket = sockopt::bound_socket(false, upnp::NATPMP_PORT, &target.router, mark)?;
        Some(UdpSocket::from_std(std::net::UdpSocket::from(socket))?)
    } else {
        None
    };
    Ok(Sockets {
        ssdp: Arc::new(UdpSocket::from_std(std::net::UdpSocket::from(ssdp))?),
        http: TcpListener::from_std(std::net::TcpListener::from(http))?,
        natpmp,
    })
}

/// Tells the controller the mappings and the state.
async fn report(inputs: &mpsc::Sender<Input>, target: &Target, state: &Mutex<State>) {
    let (mappings, status) = {
        let s = lock(state);
        let mut upstream = s.upstream.clone();
        for (port, why) in &s.refused {
            upstream.push_str(&format!("; {} {}: {why}", port.0.upper(), port.1));
        }
        (
            s.table.mappings.clone(),
            UpnpStatus {
                mappings: s.table.mappings.clone(),
                external: s.external.map(|a| a.to_string()),
                upstream,
                natpmp: target.natpmp,
            },
        )
    };
    let _ = inputs
        .send(Input::Upnp {
            router: target.router.clone(),
            id: target.id,
            mappings,
            status,
        })
        .await;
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
}

impl Shared {
    /// Runs `f` on the table with the context of `requester`, then notes
    /// the ports given out; a change is announced. Check and claim under
    /// one lock of the ports of all gateways.
    fn with_table<R>(&self, requester: Ipv4Addr, f: impl FnOnce(&mut Context<'_>) -> R) -> R {
        let listening = listening_ports();
        let (result, change) = {
            let mut claims = lock(&self.claims);
            let mut guard = lock(&self.state);
            let s = &mut *guard;
            let reserved = reserved_for(&claims, s, &self.router, &listening);
            let before = s.table.mappings.clone();
            let mut ctx = Context {
                table: &mut s.table,
                requester,
                external: s.external,
                reserved: &reserved,
                now: now(),
                uptime: self.started.elapsed().as_secs(),
            };
            let result = f(&mut ctx);
            publish(&mut claims, s, &self.router);
            (result, s.table.mappings != before)
        };
        if change {
            let _ = self.changed.try_send(());
        }
        result
    }
}

/// The gateway of one breakout.
async fn gateway(
    mut config: watch::Receiver<Target>,
    mut stop: watch::Receiver<bool>,
    inputs: mpsc::Sender<Input>,
    claims: Claims,
) {
    let mut target = config.borrow_and_update().clone();
    let state = Arc::new(Mutex::new(State {
        reserved: target.reserved.clone(),
        uplink: target.uplink.clone(),
        ..State::default()
    }));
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
    };
    // Its sockets, anew when its router end was created anew (they are
    // bound to the interface) or NAT-PMP was switched.
    'sockets: loop {
        let sockets = loop {
            match open(&target) {
                Ok(s) => break s,
                Err(e) => {
                    lock(&state).upstream = format!("cannot listen at {}: {e}", target.router);
                    report(&inputs, &target, &state).await;
                    tokio::select! {
                        _ = stop.changed() => break 'sockets,
                        () = tokio::time::sleep(Duration::from_secs(10)) => {}
                    }
                }
            }
        };
        let index = sockopt::ifindex(&target.router);
        let ssdp = sockets.ssdp.clone();
        let mut tasks = vec![
            tokio::spawn(answer_searches(sockets.ssdp.clone(), base.clone())),
            tokio::spawn(serve_http(sockets.http, shared.clone())),
        ];
        if let Some(socket) = sockets.natpmp {
            tasks.push(tokio::spawn(serve_natpmp(socket, shared.clone())));
        }
        let tasks = Tasks(tasks);
        outward(&target, &state).await;
        notify(&ssdp, &base, true).await;
        report(&inputs, &target, &state).await;
        let mut tick = tokio::time::interval(Duration::from_secs(30));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        tick.tick().await;
        let mut last_notify = Instant::now();
        let mut last_outward = Instant::now();
        loop {
            tokio::select! {
                _ = stop.changed() => {
                    notify(&ssdp, &base, false).await;
                    break 'sockets;
                }
                r = config.changed() => {
                    if r.is_err() {
                        break 'sockets;
                    }
                    let before = target.natpmp;
                    target = config.borrow_and_update().clone();
                    {
                        let mut claims = lock(&claims);
                        let mut s = lock(&state);
                        s.reserved.clone_from(&target.reserved);
                        s.uplink.clone_from(&target.uplink);
                        // Off: its NAT-PMP mappings go.
                        if !target.natpmp {
                            s.table.mappings.retain(|m| m.via != Via::NatPmp);
                        }
                        publish(&mut claims, &s, &target.router);
                    }
                    outward(&target, &state).await;
                    report(&inputs, &target, &state).await;
                    if before != target.natpmp {
                        tasks.stop().await;
                        continue 'sockets;
                    }
                }
                Some(()) = changed.recv() => {
                    while changed.try_recv().is_ok() {}
                    // The rules at once, the router in front after.
                    report(&inputs, &target, &state).await;
                    outward(&target, &state).await;
                    report(&inputs, &target, &state).await;
                }
                _ = tick.tick() => {
                    let expired = {
                        let mut claims = lock(&claims);
                        let mut s = lock(&state);
                        let expired = s.table.expire(now());
                        publish(&mut claims, &s, &target.router);
                        expired
                    };
                    if expired || last_outward.elapsed() >= Duration::from_secs(300) {
                        last_outward = Instant::now();
                        outward(&target, &state).await;
                        report(&inputs, &target, &state).await;
                    }
                    if last_notify.elapsed() >= Duration::from_secs(900) {
                        last_notify = Instant::now();
                        notify(&ssdp, &base, true).await;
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
    lock(&state).table.mappings.clear();
    lock(&claims).remove(&target.router);
    outward(&target, &state).await;
    report(&inputs, &target, &state).await;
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

/// The descriptions and the control of the gateway: a few connections at
/// once, each for a few seconds.
async fn serve_http(listener: TcpListener, shared: Shared) {
    let limit = Arc::new(Semaphore::new(HTTP_CONNECTIONS));
    loop {
        let Ok((stream, peer)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let SocketAddr::V4(peer) = peer else {
            continue;
        };
        // More at once: closed.
        let Ok(permit) = limit.clone().try_acquire_owned() else {
            continue;
        };
        let shared = shared.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let served =
                tokio::time::timeout(HTTP_TIMEOUT, serve_one(stream, *peer.ip(), &shared)).await;
            if !matches!(served, Ok(Ok(()))) {
                debug!("UPnP request of {peer} not answered");
            }
        });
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
    let response = match (request.method.as_str(), path) {
        ("GET", "/rootDesc.xml") => xml("200 OK", upnp::root_description(base)),
        ("GET", "/WANIPCn.xml") => xml("200 OK", upnp::service_description()),
        ("GET", "/WANCfg.xml") => xml("200 OK", upnp::cif_description()),
        ("POST", "/ctl/CmnIfCfg") => {
            let names = upnp::cif_actions();
            let action = upnp::soap_action(
                request.headers.get("soapaction").map(String::as_str),
                &request.body,
                &names,
            );
            match action
                .as_deref()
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
        ("POST", "/ctl/IPConn") => {
            let call = upnp::parse_soap(
                request.headers.get("soapaction").map(String::as_str),
                &request.body,
            );
            match call {
                None => xml(
                    "500 Internal Server Error",
                    upnp::soap_fault(401, "Invalid Action"),
                ),
                Some(call) => match shared.with_table(requester, |ctx| upnp::handle(&call, ctx)) {
                    Ok(values) => xml(
                        "200 OK",
                        upnp::soap_response(upnp::WANIP, &call.action, &values),
                    ),
                    Err(e) => {
                        let (code, text) = upnp::fault_of(&call, e);
                        xml("500 Internal Server Error", upnp::soap_fault(code, text))
                    }
                },
            }
        }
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

/// NAT-PMP (and PCP: unsupported, so that its clients fall back).
async fn serve_natpmp(socket: UdpSocket, shared: Shared) {
    let mut buf = [0u8; 1100];
    loop {
        let Ok((n, from)) = socket.recv_from(&mut buf).await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let SocketAddr::V4(from) = from else {
            continue;
        };
        let epoch = u32::try_from(shared.started.elapsed().as_secs()).unwrap_or(u32::MAX);
        let packet = &buf[..n];
        let answer = shared.with_table(*from.ip(), |ctx| upnp::natpmp(packet, ctx, epoch));
        if let Some(answer) = answer {
            let _ = socket.send_to(&answer, from).await;
        }
    }
}

// ----- The way outward -------------------------------------------------------

/// The address outside and, behind a router of its own, the ports there.
async fn outward(target: &Target, state: &Mutex<State>) {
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
    // Behind a router of its own: its UPnP, found once (and again every 5
    // minutes while there is none, or it stopped answering).
    let (front, searched) = {
        let s = lock(state);
        (s.front.clone(), s.no_front_since)
    };
    let front = match front {
        Some(f) => Some(f),
        None if searched.is_some_and(|t| t.elapsed() < Duration::from_secs(300)) => None,
        None => {
            let found = find_front(&target.uplink).await;
            lock(state).no_front_since = found.is_none().then(Instant::now);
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
        s.at_front.clear();
        return;
    };
    // It answers, or is searched for again (a new port after its restart).
    let external = match call_front(&front, "GetExternalIPAddress", &[]).await {
        Ok(answer) => {
            upnp::value(&answer, "NewExternalIPAddress").and_then(|a| a.parse::<Ipv4Addr>().ok())
        }
        Err(why) => {
            let mut s = lock(state);
            s.front = None;
            s.no_front_since = Some(Instant::now());
            s.external = Some(address);
            s.upstream = format!(
                "{address} of {} is private, and the router in front does not answer ({why}): the ports are open only up to it",
                target.uplink
            );
            return;
        }
    };
    let (wanted, at_front) = {
        let s = lock(state);
        (s.table.mappings.clone(), s.at_front.clone())
    };
    let delete = |key: (Proto, u16)| {
        [
            ("NewRemoteHost", String::new()),
            ("NewExternalPort", key.1.to_string()),
            ("NewProtocol", key.0.upper().to_string()),
        ]
    };
    let mut done = BTreeMap::new();
    let mut refused = BTreeMap::new();
    for m in &wanted {
        let key = (m.proto, m.external);
        match at_front.get(&key) {
            // Renewed every half hour (asked for an hour).
            Some((at, to)) if *to == address && at.elapsed() < Duration::from_secs(1800) => {
                done.insert(key, (*at, *to));
                continue;
            }
            // Asked for another address of the uplink: that one goes first.
            Some((_, to)) if *to != address => {
                let _ = call_front(&front, "DeletePortMapping", &delete(key)).await;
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
        let mut result = call_front(&front, "AddPortMapping", &args).await;
        // Only permanent leases (725): without one.
        if result.as_ref().is_err_and(|e| e.contains("725")) {
            if let Some(lease) = args.last_mut() {
                lease.1 = "0".to_string();
            }
            result = call_front(&front, "AddPortMapping", &args).await;
        }
        match result {
            Ok(_) => {
                done.insert(key, (Instant::now(), address));
            }
            Err(why) => {
                refused.insert(key, format!("the router in front refused it ({why})"));
            }
        }
    }
    for key in at_front
        .keys()
        .filter(|k| !wanted.iter().any(|m| (m.proto, m.external) == **k))
    {
        let _ = call_front(&front, "DeletePortMapping", &delete(*key)).await;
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
    s.at_front = done;
    s.refused = refused;
}

/// The UPnP gateway of the router in front, searched for at `uplink`.
async fn find_front(uplink: &str) -> Option<Front> {
    let socket = sockopt::bound_socket(false, 0, uplink, None).ok()?;
    sockopt::multicast_out(&socket, sockopt::ifindex(uplink)).ok()?;
    let socket = UdpSocket::from_std(std::net::UdpSocket::from(socket)).ok()?;
    let search = format!(
        "M-SEARCH * HTTP/1.1\r\nHOST: {}:{}\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n",
        upnp::SSDP_GROUP,
        upnp::SSDP_PORT
    );
    let to = SocketAddrV4::new(upnp::SSDP_GROUP, upnp::SSDP_PORT);
    socket.send_to(search.as_bytes(), to).await.ok()?;
    let mut locations = Vec::new();
    let mut buf = vec![0u8; 2048];
    let until = Instant::now() + Duration::from_secs(3);
    while let Some(left) = until.checked_duration_since(Instant::now()) {
        match tokio::time::timeout(left, socket.recv_from(&mut buf)).await {
            Ok(Ok((n, _))) => {
                if let Some(l) = upnp::location_of(&String::from_utf8_lossy(&buf[..n]))
                    && !locations.contains(&l)
                {
                    locations.push(l);
                }
            }
            _ => break,
        }
    }
    for location in locations {
        let Ok((_, description)) = http(&location, "GET", &[], "").await else {
            continue;
        };
        if let Some((service, control)) = upnp::wan_service(&description) {
            return Some(Front {
                service,
                control: upnp::join_url(&location, &control),
            });
        }
    }
    None
}

/// A call of the router in front: its answer, or why not.
async fn call_front(
    front: &Front,
    action: &str,
    args: &[(&str, String)],
) -> Result<String, String> {
    let body = upnp::soap_request(&front.service, action, args);
    let soap_action = format!("\"{}#{action}\"", front.service);
    let (status, answer) = http(
        &front.control,
        "POST",
        &[
            ("Content-Type", "text/xml; charset=\"utf-8\""),
            ("SOAPAction", soap_action.as_str()),
        ],
        &body,
    )
    .await?;
    if status == 200 {
        Ok(answer)
    } else {
        Err(upnp::fault_code(&answer)
            .map_or_else(|| format!("HTTP {status}"), |c| format!("UPnP error {c}")))
    }
}

/// A small HTTP/1.1 request: status and body.
async fn http(
    url: &str,
    method: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> Result<(u16, String), String> {
    let (host, port, path) = upnp::split_url(url).ok_or_else(|| format!("not a URL: {url}"))?;
    let connect = TcpStream::connect((host.as_str(), port));
    let mut stream = tokio::time::timeout(Duration::from_secs(2), connect)
        .await
        .map_err(|_| "no answer".to_string())?
        .map_err(|e| e.to_string())?;
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nHOST: {host}:{port}\r\nCONTENT-LENGTH: {}\r\nCONNECTION: close\r\n",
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

    #[test]
    fn a_chunk_may_end_in_the_middle_of_a_character() {
        // "ä" is two bytes; the first chunk ends after the first of them.
        let answer = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\na\xc3\r\n2\r\n\xa4b\r\n0\r\n\r\n";
        assert_eq!(parse_answer(answer), (200, "aäb".to_string()));
        // A size larger than what came: no panic, what came before.
        assert_eq!(dechunk(b"5\r\nab"), Vec::<u8>::new());
    }

    #[test]
    fn other_gateways_on_the_uplink_hold_their_ports() {
        let mut claims = BTreeMap::new();
        claims.insert(
            "wlbo10".to_string(),
            ("eth0".to_string(), BTreeSet::from([18080])),
        );
        claims.insert(
            "wlbo20".to_string(),
            ("eth1".to_string(), BTreeSet::from([18081])),
        );
        let state = State {
            uplink: "eth0".into(),
            reserved: BTreeSet::from([51821]),
            ..State::default()
        };
        let reserved = reserved_for(&claims, &state, "wlbo30", &BTreeSet::from([22]));
        assert_eq!(reserved, BTreeSet::from([22, 18080, 51821]));
        // Its own ports are its own.
        assert!(!reserved_for(&claims, &state, "wlbo10", &BTreeSet::new()).contains(&18080));
    }
}
