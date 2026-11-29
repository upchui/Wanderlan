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
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tracing::{debug, warn};
use wanderlan_core::api::UpnpStatus;
use wanderlan_core::upnp::{self, Context, Proto, Table};

use crate::daemon::Input;
use crate::sockopt;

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
    /// Ports of the box no device gets.
    pub reserved: BTreeSet<u16>,
    /// What its identity (UUID) is made of.
    pub seed: String,
}

/// The breakouts with UPnP.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Targets {
    /// One per breakout.
    pub list: Vec<Target>,
}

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
                let task = tokio::spawn(gateway(config_rx, stop_rx, inputs.clone()));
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
    reserved: BTreeSet<u16>,
    external: Option<Ipv4Addr>,
    upstream: String,
    front: Option<Front>,
    /// When the router in front was last searched for and not found.
    no_front_since: Option<Instant>,
    /// The mappings asked for at the router in front, with when.
    at_front: BTreeMap<(Proto, u16), Instant>,
    /// Why the router in front refused one, by port.
    refused: BTreeMap<(Proto, u16), String>,
}

fn lock(state: &Mutex<State>) -> MutexGuard<'_, State> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The sockets of a gateway, at its router end.
struct Sockets {
    ssdp: Arc<UdpSocket>,
    http: TcpListener,
    natpmp: UdpSocket,
}

fn open(target: &Target) -> std::io::Result<Sockets> {
    let mark = Some(target.mark);
    let ssdp = sockopt::bound_socket(false, upnp::SSDP_PORT, &target.router, mark)?;
    sockopt::join_group(&ssdp, upnp::SSDP_GROUP, sockopt::ifindex(&target.router))?;
    let http = sockopt::bound_socket(true, upnp::IGD_PORT, &target.router, mark)?;
    let natpmp = sockopt::bound_socket(false, upnp::NATPMP_PORT, &target.router, mark)?;
    Ok(Sockets {
        ssdp: Arc::new(UdpSocket::from_std(std::net::UdpSocket::from(ssdp))?),
        http: TcpListener::from_std(std::net::TcpListener::from(http))?,
        natpmp: UdpSocket::from_std(std::net::UdpSocket::from(natpmp))?,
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

/// The gateway of one breakout.
async fn gateway(
    mut config: watch::Receiver<Target>,
    mut stop: watch::Receiver<bool>,
    inputs: mpsc::Sender<Input>,
) {
    let mut target = config.borrow_and_update().clone();
    let state = Arc::new(Mutex::new(State {
        reserved: target.reserved.clone(),
        ..State::default()
    }));
    let base = upnp::uuid_base(target.seed.as_bytes());
    let started = Instant::now();
    // The router end may come a moment later than this.
    let sockets = loop {
        match open(&target) {
            Ok(s) => break s,
            Err(e) => {
                lock(&state).upstream = format!("cannot listen at {}: {e}", target.router);
                report(&inputs, &target, &state).await;
                tokio::select! {
                    _ = stop.changed() => return,
                    () = tokio::time::sleep(Duration::from_secs(10)) => {}
                }
            }
        }
    };
    let (changed_tx, mut changed) = mpsc::channel::<()>(16);
    let ssdp = sockets.ssdp.clone();
    let tasks = [
        tokio::spawn(answer_searches(sockets.ssdp.clone(), base.clone())),
        tokio::spawn(serve_http(
            sockets.http,
            base.clone(),
            state.clone(),
            changed_tx.clone(),
            started,
        )),
        tokio::spawn(serve_natpmp(
            sockets.natpmp,
            state.clone(),
            changed_tx,
            started,
        )),
    ];
    outward(&target, &state).await;
    notify(&ssdp, &base, true).await;
    report(&inputs, &target, &state).await;
    let mut tick = tokio::time::interval(Duration::from_secs(30));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut last_notify = Instant::now();
    let mut last_outward = Instant::now();
    loop {
        tokio::select! {
            _ = stop.changed() => break,
            r = config.changed() => {
                if r.is_err() {
                    break;
                }
                target = config.borrow_and_update().clone();
                lock(&state).reserved.clone_from(&target.reserved);
                outward(&target, &state).await;
                report(&inputs, &target, &state).await;
            }
            Some(()) = changed.recv() => {
                while changed.try_recv().is_ok() {}
                // The rules at once, the router in front after.
                report(&inputs, &target, &state).await;
                outward(&target, &state).await;
                report(&inputs, &target, &state).await;
            }
            _ = tick.tick() => {
                let expired = lock(&state).table.expire(now());
                if expired || last_outward.elapsed() >= Duration::from_secs(300) {
                    last_outward = Instant::now();
                    outward(&target, &state).await;
                    report(&inputs, &target, &state).await;
                }
                if last_notify.elapsed() >= Duration::from_secs(900) {
                    last_notify = Instant::now();
                    notify(&ssdp, &base, true).await;
                }
            }
        }
    }
    for task in tasks {
        task.abort();
    }
    notify(&ssdp, &base, false).await;
    lock(&state).table.mappings.clear();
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

/// The descriptions and the control of the gateway.
async fn serve_http(
    listener: TcpListener,
    base: String,
    state: Arc<Mutex<State>>,
    changed: mpsc::Sender<()>,
    started: Instant,
) {
    loop {
        let Ok((stream, peer)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let SocketAddr::V4(peer) = peer else {
            continue;
        };
        let (base, state, changed) = (base.clone(), state.clone(), changed.clone());
        tokio::spawn(async move {
            let served = tokio::time::timeout(
                Duration::from_secs(10),
                serve_one(stream, *peer.ip(), &base, &state, &changed, started),
            )
            .await;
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
        if let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            break end;
        }
        if data.len() > MAX {
            return Ok(None);
        }
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            return Ok(None);
        }
        data.extend_from_slice(&buf[..n]);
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
    base: &str,
    state: &Mutex<State>,
    changed: &mpsc::Sender<()>,
    started: Instant,
) -> std::io::Result<()> {
    let Some(request) = read_request(&mut stream).await? else {
        return Ok(());
    };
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
                Some(call) => {
                    let result = {
                        let mut guard = lock(state);
                        let s = &mut *guard;
                        let mut ctx = Context {
                            table: &mut s.table,
                            requester,
                            external: s.external,
                            reserved: &s.reserved,
                            now: now(),
                            uptime: started.elapsed().as_secs(),
                        };
                        upnp::handle(&call, &mut ctx)
                    };
                    match result {
                        Ok(values) => {
                            if matches!(
                                call.action.as_str(),
                                "AddPortMapping" | "DeletePortMapping"
                            ) {
                                let _ = changed.try_send(());
                            }
                            xml(
                                "200 OK",
                                upnp::soap_response(upnp::WANIP, &call.action, &values),
                            )
                        }
                        Err(e) => {
                            let (code, text) = upnp::fault_of(&call, e);
                            xml("500 Internal Server Error", upnp::soap_fault(code, text))
                        }
                    }
                }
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
async fn serve_natpmp(
    socket: UdpSocket,
    state: Arc<Mutex<State>>,
    changed: mpsc::Sender<()>,
    started: Instant,
) {
    let mut buf = [0u8; 1100];
    loop {
        let Ok((n, from)) = socket.recv_from(&mut buf).await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let SocketAddr::V4(from) = from else {
            continue;
        };
        let epoch = u32::try_from(started.elapsed().as_secs()).unwrap_or(u32::MAX);
        let (answer, change) = {
            let mut guard = lock(&state);
            let s = &mut *guard;
            let before = s.table.mappings.clone();
            let mut ctx = Context {
                table: &mut s.table,
                requester: *from.ip(),
                external: s.external,
                reserved: &s.reserved,
                now: now(),
                uptime: started.elapsed().as_secs(),
            };
            let answer = upnp::natpmp(&buf[..n], &mut ctx, epoch);
            (answer, s.table.mappings != before)
        };
        if let Some(answer) = answer {
            let _ = socket.send_to(&answer, from).await;
        }
        if change {
            let _ = changed.try_send(());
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
    // minutes while there is none).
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
    let external = call_front(&front, "GetExternalIPAddress", &[])
        .await
        .ok()
        .and_then(|answer| upnp::value(&answer, "NewExternalIPAddress"))
        .and_then(|a| a.parse::<Ipv4Addr>().ok());
    let (wanted, at_front) = {
        let s = lock(state);
        (s.table.mappings.clone(), s.at_front.clone())
    };
    let mut done = BTreeMap::new();
    let mut refused = BTreeMap::new();
    for m in &wanted {
        let key = (m.proto, m.external);
        // Renewed every half hour (asked for an hour).
        if at_front
            .get(&key)
            .is_some_and(|t| t.elapsed() < Duration::from_secs(1800))
        {
            done.insert(key, at_front[&key]);
            continue;
        }
        let args = [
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
        match call_front(&front, "AddPortMapping", &args).await {
            Ok(_) => {
                done.insert(key, Instant::now());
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
        let args = [
            ("NewRemoteHost", String::new()),
            ("NewExternalPort", key.1.to_string()),
            ("NewProtocol", key.0.upper().to_string()),
        ];
        let _ = call_front(&front, "DeletePortMapping", &args).await;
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
    let mut stream = tokio::time::timeout(Duration::from_secs(3), connect)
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
        stream.read_to_end(&mut answer).await?;
        Ok::<_, std::io::Error>(answer)
    };
    let answer = tokio::time::timeout(Duration::from_secs(5), exchange)
        .await
        .map_err(|_| "no answer".to_string())?
        .map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&answer).into_owned();
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((text.as_str(), ""));
    let body = if head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        dechunk(body)
    } else {
        body.to_string()
    };
    if status == 0 {
        warn!("UPnP: no HTTP answer from {url}");
    }
    Ok((status, body))
}

/// The body of a chunked answer, put together.
fn dechunk(body: &str) -> String {
    let mut out = String::new();
    let mut rest = body;
    while let Some((size, after)) = rest.split_once("\r\n") {
        let Ok(size) = usize::from_str_radix(size.split(';').next().unwrap_or_default().trim(), 16)
        else {
            break;
        };
        if size == 0 || after.len() < size {
            break;
        }
        out.push_str(&after[..size]);
        rest = after[size..].trim_start_matches("\r\n");
    }
    out
}
