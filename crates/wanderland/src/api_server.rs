//! Unix socket server for the TUI and CLI (JSON lines).

use std::collections::HashMap;
use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, PoisonError};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Notify, mpsc, oneshot};
use tokio::task::JoinHandle;
use tracing::{debug, warn};
use wanderlan_core::api::{
    ApiError, DEFAULT_NETWORK, Event, Level, NetworkInfo, Request, RequestEnvelope, ResetReport,
    ResponseEnvelope, ServerMessage,
};
use wanderlan_core::text;

use crate::daemon::Input;
use crate::events::EventLog;

/// How the API reaches one network of the box.
#[derive(Debug, Clone)]
pub struct Route {
    /// The name of the network.
    pub name: String,
    /// Its tag in interface names.
    pub tag: char,
    /// Its controller.
    pub inputs: mpsc::Sender<Input>,
    /// Its events.
    pub events: Arc<EventLog>,
    /// The name of this box's site in it, once it is configured.
    pub site: Arc<std::sync::RwLock<Option<String>>>,
}

impl Route {
    fn info(&self) -> NetworkInfo {
        NetworkInfo {
            name: self.name.clone(),
            tag: self.tag,
            site: self
                .site
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone(),
        }
    }
}

/// What the daemon itself does for the API: add and remove networks.
#[derive(Debug)]
pub enum Control {
    /// Adds a network.
    Add {
        /// Its name.
        name: String,
        /// Where the answer goes.
        reply: oneshot::Sender<Result<NetworkInfo, ApiError>>,
    },
    /// Resets and removes a network.
    Remove {
        /// Its name.
        name: String,
        /// Where the answer goes.
        reply: oneshot::Sender<Result<ResetReport, ApiError>>,
    },
}

/// The networks of the box, as the API reaches them.
#[derive(Debug)]
pub struct Registry {
    routes: std::sync::RwLock<Vec<Route>>,
    control: mpsc::Sender<Control>,
}

impl Registry {
    /// The registry with the networks in `routes` (the default one first).
    pub fn new(routes: Vec<Route>, control: mpsc::Sender<Control>) -> Arc<Self> {
        Arc::new(Self {
            routes: std::sync::RwLock::new(routes),
            control,
        })
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, Vec<Route>> {
        self.routes
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Adds the route of a new network.
    pub fn add(&self, route: Route) {
        self.routes
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(route);
    }

    /// Removes the route of a network.
    pub fn remove(&self, name: &str) {
        self.routes
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|r| r.name != name);
    }

    /// The route to `network` (`None`: the default network).
    fn route(&self, network: Option<&str>) -> Result<Route, ApiError> {
        let name = network.unwrap_or(DEFAULT_NETWORK);
        self.read()
            .iter()
            .find(|r| r.name == name)
            .cloned()
            .ok_or_else(|| {
                ApiError::new(format!(
                    "this box has no network \"{name}\" (`wanderlan networks` lists them)"
                ))
            })
    }

    /// The networks of the box.
    fn infos(&self) -> Vec<NetworkInfo> {
        self.read().iter().map(Route::info).collect()
    }
}

/// Group whose members may use the socket.
const GROUP: &str = "wanderlan";

/// How often the server checks that its socket file is still there.
const SOCKET_CHECK: std::time::Duration = std::time::Duration::from_secs(5);
/// Longest request line: a restore carries a network of up to the 1 MiB
/// the sync takes, its signatures and the other files, escaped in JSON.
const MAX_REQUEST: u64 = 4 * 1024 * 1024;
/// Memory of its request lines that a connection keeps at most between
/// two of them (a long one takes more only while it is read and handled).
const KEPT_BUFFER: usize = 64 * 1024;
/// Messages waiting for a client at most; a client that does not read is
/// dropped instead of filling the memory.
const OUT_QUEUE: usize = 1024;
/// Bytes of the messages waiting for a client at most (one alone may be
/// more).
const OUT_BUDGET: usize = 8 * 1024 * 1024;
/// Bytes of the history that `subscribe` answers with at most: half of
/// [`OUT_BUDGET`], so that the events that come while it is on its way
/// still fit (1000 events of long texts in characters of several bytes
/// take more than all of it).
const HISTORY_BUDGET: usize = OUT_BUDGET / 2;
/// How long a message may wait for the client to read it; then the
/// connection is closed (`wanderlan log -f` connects again).
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
/// How long the rest of a request line may take once it started. Before
/// that a connection may wait as long as it likes: for events, or for the
/// next request.
const LINE_TIMEOUT: Duration = Duration::from_secs(10);
/// Connections at most, of all users and of one; root has [`ROOT_EXTRA`]
/// more of both, so that it still gets in when the others took them all.
const MAX_CONNECTIONS: usize = 64;
const MAX_PER_USER: usize = 16;
const ROOT_EXTRA: usize = 4;
/// How often the log says at most that connections were refused.
const REFUSED_LOG_EVERY: Duration = Duration::from_secs(60);

/// Identity of a socket file (device and inode).
type FileId = (u64, u64);

fn file_id(path: &Path) -> Option<FileId> {
    use std::os::unix::fs::MetadataExt as _;
    std::fs::symlink_metadata(path)
        .ok()
        .map(|m| (m.dev(), m.ino()))
}

/// Creates the socket and serves connections. If the socket file disappears
/// or is replaced (someone deleted it, or a daemon started by mistake took
/// it over), the server creates it again within a few seconds.
pub fn spawn(path: PathBuf, registry: Arc<Registry>) -> Result<JoinHandle<()>> {
    let (mut listener, mut id) = bind(&path)?;
    let admission = Arc::new(Admission::default());
    Ok(tokio::spawn(async move {
        let mut check = tokio::time::interval(SOCKET_CHECK);
        check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut refused_logged: Option<Instant> = None;
        loop {
            tokio::select! {
                accepted = listener.accept() => match accepted {
                    Ok((stream, _)) => {
                        let uid = stream.peer_cred().ok().map(|c| c.uid());
                        match admission.admit(uid) {
                            Ok(slot) => {
                                let registry = registry.clone();
                                tokio::spawn(async move {
                                    serve(stream, registry).await;
                                    drop(slot);
                                });
                            }
                            Err(why) => {
                                if refused_logged.is_none_or(|t| t.elapsed() >= REFUSED_LOG_EVERY) {
                                    refused_logged = Some(Instant::now());
                                    warn!("The API refused a connection: {why}");
                                }
                                refuse(&stream, why);
                            }
                        }
                    }
                    Err(e) => {
                        warn!("API socket accept failed: {e}");
                        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                    }
                },
                _ = check.tick() => {
                    if file_id(&path) == Some(id) {
                        continue;
                    }
                    warn!(
                        "The API socket {} was removed or replaced; creating it again",
                        path.display()
                    );
                    match bind(&path) {
                        Ok((l, i)) => {
                            listener = l;
                            id = i;
                        }
                        Err(e) => warn!("{e:#}; retrying in {} s", SOCKET_CHECK.as_secs()),
                    }
                }
            }
        }
    }))
}

/// Creates the socket file (replacing a stale one) with its permissions.
/// What is done here by name is safe because only root writes to the
/// directory: the group may enter and read it (0750, from the unit, or from
/// the start where it is made here). A link in place of the socket would go
/// itself, never what it names.
fn bind(path: &Path) -> Result<(UnixListener, FileId)> {
    // Its directory only where it is wanderlan's own: the default, or one
    // made here (not /tmp or /run of a socket given by hand).
    let mut own_dir = false;
    if let Some(dir) = path.parent() {
        own_dir =
            !dir.exists() || Path::new(wanderlan_core::api::SOCKET_PATH).parent() == Some(dir);
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o750)
            .create(dir)
            .with_context(|| format!("cannot create {}", dir.display()))?;
    }
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("cannot remove {}", path.display())),
    }
    let listener =
        UnixListener::bind(path).with_context(|| format!("cannot listen on {}", path.display()))?;
    restrict(path, own_dir)?;
    let id = file_id(path).with_context(|| format!("{} disappeared", path.display()))?;
    Ok((listener, id))
}

/// The open connections of the API by user (`None`: not known).
#[derive(Debug, Default)]
struct Admission(std::sync::Mutex<HashMap<Option<u32>, usize>>);

impl Admission {
    /// A slot for a connection of `uid`, or why it gets none.
    fn admit(self: &Arc<Self>, uid: Option<u32>) -> Result<Slot, String> {
        let mut open = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let extra = if uid == Some(0) { ROOT_EXTRA } else { 0 };
        let theirs = open.get(&uid).copied().unwrap_or_default();
        if theirs >= MAX_PER_USER + extra {
            return Err(format!(
                "this user has {theirs} connections to the daemon, the most it takes: close one (a terminal UI, `wanderlan log -f`)"
            ));
        }
        let all: usize = open.values().sum();
        if all >= MAX_CONNECTIONS + extra {
            return Err(format!(
                "the daemon has {all} connections, the most it takes (root gets {ROOT_EXTRA} more): close one (a terminal UI, `wanderlan log -f`)"
            ));
        }
        *open.entry(uid).or_default() += 1;
        Ok(Slot {
            admission: self.clone(),
            uid,
        })
    }
}

/// A connection the API took; its slot is free again when this is dropped.
#[derive(Debug)]
struct Slot {
    admission: Arc<Admission>,
    uid: Option<u32>,
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut open = self
            .admission
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(n) = open.get_mut(&self.uid) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                open.remove(&self.uid);
            }
        }
    }
}

/// Tells a client that the API has no room for it, without waiting for it
/// to read, and closes the connection.
fn refuse(stream: &UnixStream, why: String) {
    if let Ok(mut line) = serde_json::to_string(&closing(why)) {
        line.push('\n');
        let _ = stream.try_write(line.as_bytes());
    }
}

/// An error for no request (id 0) after which the daemon closes the
/// connection.
fn closing(why: String) -> ServerMessage {
    ServerMessage::Response(ResponseEnvelope {
        id: 0,
        result: None,
        error: Some(ApiError {
            closed: true,
            ..ApiError::new(why)
        }),
    })
}

/// Socket permissions: owner root, group wanderlan, mode 0660; the same
/// group and mode 0750 for its directory where it is wanderlan's own
/// (`own_dir`).
fn restrict(path: &Path, own_dir: bool) -> Result<()> {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))
        .with_context(|| format!("cannot set permissions of {}", path.display()))?;
    if let Some(gid) = group_id(GROUP) {
        if let Some(dir) = path.parent().filter(|_| own_dir) {
            let _ = std::os::unix::fs::chown(dir, None, Some(gid));
            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o750));
        }
        std::os::unix::fs::chown(path, None, Some(gid))
            .with_context(|| format!("cannot give group {GROUP} access to {}", path.display()))?;
    }
    Ok(())
}

/// Looks up a group id in /etc/group.
fn group_id(name: &str) -> Option<u32> {
    let groups = std::fs::read_to_string("/etc/group").ok()?;
    groups.lines().find_map(|line| {
        let mut parts = line.split(':');
        (parts.next()? == name).then_some(())?;
        parts.nth(1)?.parse().ok()
    })
}

async fn serve(stream: UnixStream, registry: Arc<Registry>) {
    // Who is at the other end: a change made here names its user in the
    // history of the changes (looked up once it sends one); a backup and a
    // restore are for root only.
    let uid = stream.peer_cred().ok().map(|c| c.uid());
    let mut user: Option<String> = None;
    let (read, write) = stream.into_split();
    let (out, writer) = Out::start(write);
    let mut reader = BufReader::new(read);
    let mut buf = Vec::new();
    let mut forwarder: Option<JoinHandle<()>> = None;
    let invalid = |why: String| {
        ServerMessage::Response(ResponseEnvelope {
            id: 0,
            result: None,
            error: Some(ApiError::new(format!("invalid request: {why}"))),
        })
    };
    loop {
        let read = tokio::select! {
            read = next_line(&mut reader, &mut buf) => read,
            // The writer gave up on the client.
            () = out.tx.closed() => break,
        };
        match read {
            Read::Line => {}
            Read::End => break,
            Read::TooLong => {
                let why = format!("invalid request: longer than {MAX_REQUEST} bytes");
                let _ = out.send(&closing(why), text::line);
                break;
            }
            Read::Slow => {
                let why = format!(
                    "invalid request: not complete within {} s",
                    LINE_TIMEOUT.as_secs()
                );
                let _ = out.send(&closing(why), text::line);
                break;
            }
        }
        let Ok(line) = std::str::from_utf8(&buf) else {
            if !out.send(&invalid("not UTF-8".into()), text::line) {
                break;
            }
            continue;
        };
        if line.trim().is_empty() {
            continue;
        }
        let envelope: RequestEnvelope = match serde_json::from_str(line) {
            Ok(e) => e,
            Err(e) => {
                if !out.send(&invalid(e.to_string()), text::line) {
                    break;
                }
                continue;
            }
        };
        let id = envelope.id;
        let clean = clean_for(&envelope.request);
        let route = registry.route(envelope.network.as_deref());
        let result = match (envelope.request, route) {
            (Request::Networks, _) => {
                serde_json::to_value(registry.infos()).map_err(|e| ApiError::new(e.to_string()))
            }
            (Request::AddNetwork(params), _) => {
                let (reply, answer) = oneshot::channel();
                let asked = registry.control.send(Control::Add {
                    name: params.name,
                    reply,
                });
                control_answer(asked.await.is_ok(), answer).await
            }
            (Request::RemoveNetwork(params), _) => {
                let (reply, answer) = oneshot::channel();
                let asked = registry.control.send(Control::Remove {
                    name: params.name,
                    reply,
                });
                control_answer(asked.await.is_ok(), answer).await
            }
            (request @ (Request::Backup | Request::Restore(_)), _) if uid != Some(0) => {
                Err(root_only(&request))
            }
            (_, Err(e)) => Err(e),
            (Request::Subscribe, Ok(route)) => {
                let (history, mut rx) = route.events.subscribe();
                let out = out.clone();
                if let Some(f) = forwarder.take() {
                    f.abort();
                }
                forwarder = Some(tokio::spawn(async move {
                    loop {
                        match rx.recv().await {
                            // A client that does not keep up is closed.
                            Ok(event) => {
                                if !out.send(&ServerMessage::Event { event }, text::line) {
                                    break;
                                }
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                                debug!("subscriber lagged by {n} events");
                            }
                            Err(_) => break,
                        }
                    }
                }));
                serde_json::to_value(newest_within(history, HISTORY_BUDGET))
                    .map_err(|e| ApiError::new(e.to_string()))
            }
            (request, Ok(route)) => {
                if user.is_none()
                    && matches!(request, Request::Apply(_) | Request::ApplyFiles(_))
                    && let Some(uid) = uid
                {
                    user = tokio::task::spawn_blocking(move || user_name(uid))
                        .await
                        .ok();
                }
                let (reply_tx, reply_rx) = oneshot::channel();
                let input = Input::Api {
                    request,
                    reply: reply_tx,
                    user: user.clone(),
                };
                if route.inputs.send(input).await.is_err() {
                    Err(ApiError::new("the daemon is shutting down"))
                } else {
                    reply_rx
                        .await
                        .unwrap_or_else(|_| Err(ApiError::new("the daemon is shutting down")))
                }
            }
        };
        let resp = match result {
            Ok(value) => ResponseEnvelope {
                id,
                result: Some(value),
                error: None,
            },
            Err(error) => ResponseEnvelope {
                id,
                result: None,
                error: Some(error),
            },
        };
        if !out.send(&ServerMessage::Response(resp), clean) {
            break;
        }
    }
    if let Some(f) = forwarder {
        f.abort();
    }
    drop(out);
    let _ = writer.await;
}

/// The newest events of `history` that take `budget` bytes at most in
/// JSON, after an event that says how many older ones are left out (if
/// any are).
fn newest_within(mut history: Vec<Event>, budget: usize) -> Vec<Event> {
    let mut size = 0;
    let kept = history
        .iter()
        .rev()
        .take_while(|event| {
            size += serde_json::to_string(event).map_or(0, |e| e.len() + 1);
            size <= budget
        })
        .count();
    let left_out = history.len() - kept;
    if left_out == 0 {
        return history;
    }
    let note = Event {
        // That of the newest left out: the history stays in order.
        time_ms: history[left_out - 1].time_ms,
        level: Level::Warn,
        peer: None,
        message: format!(
            "Older events left out: {left_out} (the history sent takes {} MiB at most)",
            budget >> 20
        ),
    };
    history.splice(..left_out, [note]);
    history
}

/// How reading a request line ended.
#[derive(Debug)]
enum Read {
    /// A line is in the buffer (the last one may end without a newline).
    Line,
    /// The client closed the connection, or it broke.
    End,
    /// It is longer than [`MAX_REQUEST`].
    TooLong,
    /// It did not end within [`LINE_TIMEOUT`].
    Slow,
}

/// Reads the next request line into `buf`. Waiting for one to start takes
/// as long as it takes; once it started, the rest must come within
/// [`LINE_TIMEOUT`]. Between two lines `buf` keeps [`KEPT_BUFFER`] at most.
async fn next_line(reader: &mut BufReader<OwnedReadHalf>, buf: &mut Vec<u8>) -> Read {
    buf.clear();
    buf.shrink_to(KEPT_BUFFER);
    match reader.fill_buf().await {
        Ok(started) if !started.is_empty() => {}
        _ => return Read::End,
    }
    let mut line = (&mut *reader).take(MAX_REQUEST + 1);
    match tokio::time::timeout(LINE_TIMEOUT, line.read_until(b'\n', buf)).await {
        Err(_) => Read::Slow,
        Ok(Ok(0) | Err(_)) => Read::End,
        Ok(Ok(_)) if buf.len() as u64 > MAX_REQUEST => Read::TooLong,
        Ok(Ok(_)) => Read::Line,
    }
}

/// The way of the messages to a client: they wait in a queue of
/// [`OUT_QUEUE`] lines and [`OUT_BUDGET`] bytes at most.
#[derive(Debug, Clone)]
struct Out {
    tx: mpsc::Sender<String>,
    /// The bytes waiting.
    waiting: Arc<AtomicUsize>,
    /// Stops the writer: the client does not keep up.
    behind: Arc<Notify>,
}

impl Out {
    /// The way to the client at `write`, and the task that writes to it.
    fn start(write: OwnedWriteHalf) -> (Self, JoinHandle<()>) {
        let (tx, rx) = mpsc::channel(OUT_QUEUE);
        let out = Self {
            tx,
            waiting: Arc::default(),
            behind: Arc::default(),
        };
        let writer = tokio::spawn(write_out(
            write,
            rx,
            out.waiting.clone(),
            out.behind.clone(),
        ));
        (out, writer)
    }

    /// Queues a message for the client, its texts as `clean` makes them;
    /// false if the client does not keep up (or is gone): then its
    /// connection is closed.
    fn send(&self, msg: &ServerMessage, clean: fn(&str) -> String) -> bool {
        let Ok(mut value) = serde_json::to_value(msg) else {
            return true;
        };
        text::clean(&mut value, &clean);
        let mut line = value.to_string();
        line.push('\n');
        let size = line.len();
        let before = self.waiting.fetch_add(size, Ordering::Relaxed);
        if (before == 0 || before + size <= OUT_BUDGET) && self.tx.try_send(line).is_ok() {
            return true;
        }
        self.waiting.fetch_sub(size, Ordering::Relaxed);
        self.behind.notify_one();
        false
    }
}

/// Writes the messages to the client until it is gone, does not keep up,
/// or leaves one unread for [`WRITE_TIMEOUT`]; then the connection closes.
async fn write_out(
    mut write: OwnedWriteHalf,
    mut rx: mpsc::Receiver<String>,
    waiting: Arc<AtomicUsize>,
    behind: Arc<Notify>,
) {
    loop {
        let line = tokio::select! {
            line = rx.recv() => line,
            () = behind.notified() => None,
        };
        let Some(line) = line else {
            break;
        };
        let written = tokio::select! {
            done = tokio::time::timeout(WRITE_TIMEOUT, write.write_all(line.as_bytes())) => {
                matches!(done, Ok(Ok(())))
            }
            () = behind.notified() => false,
        };
        waiting.fetch_sub(line.len(), Ordering::Relaxed);
        if !written {
            break;
        }
    }
}

/// The answer of the daemon to a [`Control`] request.
async fn control_answer<T: serde::Serialize>(
    asked: bool,
    answer: oneshot::Receiver<Result<T, ApiError>>,
) -> Result<serde_json::Value, ApiError> {
    if !asked {
        return Err(ApiError::new("the daemon is shutting down"));
    }
    match answer.await {
        Ok(Ok(value)) => serde_json::to_value(value).map_err(|e| ApiError::new(e.to_string())),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(ApiError::new("the daemon is shutting down")),
    }
}

/// Why `request`, a backup or a restore, is refused to a user who is not
/// root (or not known): they hand out or take the private key of the box
/// in clear, which on disk only root reads (the group `wanderlan` reads the
/// rest of the state).
fn root_only(request: &Request) -> ApiError {
    ApiError::new(match request {
        Request::Restore(_) => {
            "a backup puts the private key of a box onto this one: restore it as root (sudo wanderlan restore <file>)"
        }
        _ => "a backup holds the private key of this box: run it as root (sudo wanderlan backup)",
    })
}

/// The name of the Unix user `uid` (`uid <n>` where it has none).
#[allow(unsafe_code)]
fn user_name(uid: u32) -> String {
    let mut buf: Vec<libc::c_char> = vec![0; 1024];
    loop {
        // SAFETY: passwd is plain old data; all-zero is a valid value.
        let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
        let mut found: *mut libc::passwd = std::ptr::null_mut();
        // SAFETY: every pointer is valid for the call, `buf` with its
        // length; the strings of `entry` point into `buf`.
        let rc = unsafe {
            libc::getpwuid_r(
                uid,
                &raw mut entry,
                buf.as_mut_ptr(),
                buf.len(),
                &raw mut found,
            )
        };
        if rc == libc::ERANGE && buf.len() < 1 << 20 {
            buf.resize(buf.len() * 4, 0);
            continue;
        }
        if rc != 0 || found.is_null() || entry.pw_name.is_null() {
            return format!("uid {uid}");
        }
        // SAFETY: getpwuid_r found the user: `pw_name` is a NUL-terminated
        // string in `buf`, which lives until the end of this function.
        let name = unsafe { std::ffi::CStr::from_ptr(entry.pw_name) };
        return name.to_string_lossy().into_owned();
    }
}

/// How the texts in the answer to `request` go to the client. Many hold
/// what another site sent, and the client shows them on a terminal, so
/// nothing in them may be what a terminal acts on ([`text`]): each on one
/// line, unless it has lines of its own. Only whole files go as they are:
/// they are edited and sent back, or kept.
fn clean_for(request: &Request) -> fn(&str) -> String {
    match request {
        Request::GetConfig | Request::RevisionText(_) | Request::Backup => str::to_string,
        // With a diff.
        Request::Validate(_)
        | Request::Apply(_)
        | Request::ApplyFiles(_)
        | Request::ChangeDiff(_) => text::lines,
        _ => text::line,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    use std::time::Duration;
    use wanderlan_core::config::{ConfigFile, Diagnostic, FieldPath};

    /// What a controller of the test answers, and what the client gets.
    async fn asked(request: Value, answer: Result<Value, ApiError>) -> Value {
        let (inputs, mut rx) = mpsc::channel(1);
        let (control, _) = mpsc::channel(1);
        let route = Route {
            name: DEFAULT_NETWORK.into(),
            tag: 'x',
            inputs,
            events: EventLog::new(),
            site: Arc::default(),
        };
        let (ours, theirs) = UnixStream::pair().unwrap();
        tokio::spawn(serve(theirs, Registry::new(vec![route], control)));
        tokio::spawn(async move {
            if let Some(Input::Api { reply, .. }) = rx.recv().await {
                let _ = reply.send(answer);
            }
        });
        let (read, mut write) = ours.into_split();
        write
            .write_all(format!("{request}\n").as_bytes())
            .await
            .unwrap();
        let line = BufReader::new(read).lines().next_line().await.unwrap();
        serde_json::from_str(&line.unwrap()).unwrap()
    }

    /// One user gets 16 connections and all of them together 64; root
    /// gets 4 more of each. A slot is free again with its connection.
    #[test]
    fn connections_are_taken_up_to_the_limits() {
        let admission = Arc::new(Admission::default());
        let take = |uid: u32, n: usize| -> Vec<Slot> {
            (0..n)
                .map_while(|_| admission.admit(Some(uid)).ok())
                .collect()
        };
        let one = take(1000, 20);
        assert_eq!(one.len(), MAX_PER_USER);
        let others: Vec<Slot> = (1001..1004).flat_map(|uid| take(uid, 16)).collect();
        assert_eq!(others.len(), 48);
        let why = admission.admit(Some(1004)).unwrap_err();
        assert!(why.starts_with("the daemon has 64 connections"), "{why}");
        let root = take(0, 20);
        assert_eq!(root.len(), ROOT_EXTRA);
        // With the 4 it has: 20 of root, 68 in all.
        drop(one);
        assert_eq!(take(0, 20).len(), MAX_PER_USER);
        drop(root);
        assert!(admission.admit(None).is_ok());
    }

    /// A connection to a daemon whose controller answers every request
    /// with `answer`, and the events of its network.
    fn served(answer: Value) -> (UnixStream, Arc<EventLog>) {
        let (inputs, mut rx) = mpsc::channel(1);
        let (control, _) = mpsc::channel(1);
        let events = EventLog::new();
        let route = Route {
            name: DEFAULT_NETWORK.into(),
            tag: 'x',
            inputs,
            events: events.clone(),
            site: Arc::default(),
        };
        let (ours, theirs) = UnixStream::pair().unwrap();
        tokio::spawn(serve(theirs, Registry::new(vec![route], control)));
        tokio::spawn(async move {
            while let Some(Input::Api { reply, .. }) = rx.recv().await {
                let _ = reply.send(Ok(answer.clone()));
            }
        });
        (ours, events)
    }

    /// Reads what comes until the connection is closed; `None` if it is
    /// still open after a minute.
    async fn until_closed(read: &mut (impl tokio::io::AsyncRead + Unpin)) -> Option<Vec<u8>> {
        let mut got = Vec::new();
        tokio::time::timeout(Duration::from_secs(60), read.read_to_end(&mut got))
            .await
            .ok()
            .map(|_| got)
    }

    /// A connection may wait idle between two requests as long as it
    /// likes, but a request line that started must end within 10 s: else
    /// it gets an error with id 0 that says so, and is closed.
    #[tokio::test(start_paused = true)]
    async fn a_started_request_line_must_end_within_10_s() {
        let (ours, _events) = served(json!({}));
        let (read, mut write) = ours.into_split();
        let mut read = BufReader::new(read);
        tokio::time::sleep(Duration::from_secs(600)).await;
        write
            .write_all(b"{\"id\":1,\"method\":\"status\"}\n")
            .await
            .unwrap();
        let mut line = String::new();
        read.read_line(&mut line).await.unwrap();
        assert_eq!(serde_json::from_str::<Value>(&line).unwrap()["id"], 1);
        write.write_all(b"{\"id\":2,").await.unwrap();
        let got = until_closed(&mut read).await.expect("closed");
        let got: Value = serde_json::from_slice(&got).unwrap();
        assert_eq!(got["id"], 0, "{got}");
        assert_eq!(got["error"]["closed"], true, "{got}");
        assert_eq!(
            got["error"]["message"],
            "invalid request: not complete within 10 s"
        );
    }

    /// A client that leaves what is sent to it unread for 30 s (here a
    /// subscriber whose output waits) is disconnected; it connects again
    /// (`wanderlan log -f` does).
    #[tokio::test(start_paused = true)]
    async fn a_client_that_does_not_read_for_30_s_is_disconnected() {
        let (ours, events) = served(json!({}));
        let (read, mut write) = ours.into_split();
        let mut read = BufReader::new(read);
        write
            .write_all(b"{\"id\":1,\"method\":\"subscribe\"}\n")
            .await
            .unwrap();
        let mut line = String::new();
        read.read_line(&mut line).await.unwrap();
        // Far more than the socket holds, far less than the queue takes.
        for _ in 0..4 {
            for _ in 0..200 {
                events.info("x".repeat(1500));
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::sleep(Duration::from_secs(31)).await;
        let got = until_closed(&mut read).await.expect("closed");
        let lines = got.split(|&b| b == b'\n').filter(|l| !l.is_empty()).count();
        assert!(lines < 800, "{lines}");
    }

    /// The answers waiting for a client take 8 MiB at most (one alone
    /// may be larger): a client that leaves more unread is disconnected.
    #[tokio::test(start_paused = true)]
    async fn a_client_is_disconnected_once_8_mib_wait_for_it() {
        let (ours, _events) = served(json!({"text": "x".repeat(3 << 20)}));
        let (mut read, mut write) = ours.into_split();
        for id in 1..=4 {
            let request = format!("{{\"id\":{id},\"method\":\"status\"}}\n");
            write.write_all(request.as_bytes()).await.unwrap();
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        let got = until_closed(&mut read).await.expect("closed");
        assert!(got.len() < 9 << 20, "{}", got.len());
    }

    /// A history of long texts of several bytes a character takes more
    /// than the 8 MiB that may wait for a client. A subscriber still gets
    /// it while events come: the newest events that fit, after one that
    /// says how many older ones are left out; then the new events.
    #[tokio::test]
    async fn a_subscriber_gets_its_history_while_events_come() {
        let (ours, events) = served(json!({}));
        let long = "\u{20ac}".repeat(4000);
        for n in 0..1000 {
            events.emit(Level::Warn, Some(&long), format!("{n} {long}"));
        }
        let flowing = events.clone();
        let emitter = tokio::spawn(async move {
            loop {
                flowing.info("new");
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        });
        let (read, mut write) = ours.into_split();
        let mut read = BufReader::new(read);
        write
            .write_all(b"{\"id\":1,\"method\":\"subscribe\"}\n")
            .await
            .unwrap();
        let mut answer = None;
        let mut after = 0;
        while after < 10 {
            let mut line = String::new();
            let read = tokio::time::timeout(Duration::from_secs(10), read.read_line(&mut line));
            if !matches!(read.await, Ok(Ok(1..))) {
                break;
            }
            // A line cut off where the connection closed.
            let Ok(got) = serde_json::from_str::<Value>(&line) else {
                break;
            };
            if got["id"] == 1 {
                answer = Some(got);
            } else if answer.is_some() {
                assert_eq!(got["event"]["message"], "new", "{got}");
                after += 1;
            }
        }
        emitter.abort();
        let answer = answer.expect("the history");
        assert_eq!(after, 10, "the connection was closed");
        let history = answer["result"].as_array().expect("events");
        // The log holds 1000 events, some of them new already.
        let kept = history.len() - 1;
        assert!((100..1000).contains(&kept), "{kept}");
        assert_eq!(
            history[0]["message"],
            format!(
                "Older events left out: {} (the history sent takes 4 MiB at most)",
                1000 - kept
            )
        );
        let texts: Vec<&str> = history[1..]
            .iter()
            .filter_map(|e| e["message"].as_str())
            .filter(|m| *m != "new")
            .collect();
        assert!(texts.last().unwrap().starts_with("999 \u{20ac}"));
    }

    /// A line takes up to 4 MiB while it is read, but a connection that
    /// waits for its next request keeps little of that.
    #[tokio::test]
    async fn an_idle_connection_keeps_no_buffer_of_a_large_line() {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let (read, _write) = theirs.into_split();
        let mut reader = BufReader::new(read);
        let mut lines = vec![b'x'; 3 << 20];
        lines.push(b'\n');
        lines.extend_from_slice(b"{}\n");
        let (_read, mut write) = ours.into_split();
        tokio::spawn(async move { write.write_all(&lines).await });
        let mut buf = Vec::new();
        assert!(matches!(next_line(&mut reader, &mut buf).await, Read::Line));
        assert_eq!(buf.len(), (3 << 20) + 1);
        assert!(matches!(next_line(&mut reader, &mut buf).await, Read::Line));
        assert_eq!(buf, b"{}\n");
        assert!(buf.capacity() <= 64 << 10, "capacity {}", buf.capacity());
    }

    /// One user gets 16 connections (root 20, and 4 more than all the
    /// others together): the next gets an error with id 0 that says why,
    /// and is closed. Once one of them closes, its slot is free again.
    #[tokio::test]
    async fn the_connections_of_a_user_are_limited() {
        use std::os::unix::fs::MetadataExt as _;
        let dir = std::env::temp_dir().join(format!("wanderland-api-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("api.sock");
        let (inputs, mut rx) = mpsc::channel(1);
        let (control, _) = mpsc::channel(1);
        let route = Route {
            name: DEFAULT_NETWORK.into(),
            tag: 'x',
            inputs,
            events: EventLog::new(),
            site: Arc::default(),
        };
        tokio::spawn(async move {
            while let Some(Input::Api { reply, .. }) = rx.recv().await {
                let _ = reply.send(Ok(json!({})));
            }
        });
        let server = spawn(path.clone(), Registry::new(vec![route], control)).unwrap();
        let mine = if std::fs::metadata(&path).unwrap().uid() == 0 {
            20
        } else {
            16
        };
        // The first line a connection gets after a status request.
        async fn first_line(path: &Path) -> Option<(Value, UnixStream)> {
            let mut stream = UnixStream::connect(path).await.unwrap();
            let _ = stream
                .write_all(b"{\"id\":1,\"method\":\"status\"}\n")
                .await;
            let mut line = String::new();
            let mut read = BufReader::new(&mut stream);
            tokio::time::timeout(Duration::from_secs(5), read.read_line(&mut line))
                .await
                .ok()?
                .ok()?;
            Some((serde_json::from_str(&line).unwrap(), stream))
        }
        let mut open = Vec::new();
        for _ in 0..mine {
            let (answer, stream) = first_line(&path).await.expect("an answer");
            assert_eq!(answer["id"], 1, "{answer}");
            open.push(stream);
        }
        let refused = first_line(&path).await.map(|(answer, _)| answer);
        let refused = refused.expect("an answer");
        assert_eq!(refused["id"], 0, "{refused}");
        assert_eq!(refused["error"]["closed"], true, "{refused}");
        let message = refused["error"]["message"].as_str().unwrap_or_default();
        assert!(message.contains("connections"), "{message}");
        open.pop();
        let mut again = None;
        for _ in 0..100 {
            again = first_line(&path).await.map(|(answer, _)| answer);
            if again.as_ref().is_some_and(|a| a["id"] == 1) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        server.abort();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(again.expect("an answer")["id"], 1);
    }

    /// A link where the socket goes is replaced, what it names stays as it
    /// was; a directory made for the socket is never the group's to write to.
    #[tokio::test]
    async fn the_socket_takes_the_place_of_a_link_only() {
        use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
        let base = std::env::temp_dir().join(format!("wl-socket-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir(&base).unwrap();
        let other = base.join("other");
        std::fs::write(&other, "kept").unwrap();
        let before = std::fs::metadata(&other).unwrap().mode();
        let dir = base.join("run");
        let socket = dir.join("a.sock");
        let (first, id) = bind(&socket).unwrap();
        assert_eq!(std::fs::metadata(&dir).unwrap().mode() & 0o777, 0o750);
        drop(first);
        std::fs::remove_file(&socket).unwrap();
        std::os::unix::fs::symlink(&other, &socket).unwrap();
        let (_second, again) = bind(&socket).unwrap();
        let made = std::fs::symlink_metadata(&socket).unwrap();
        assert!(made.file_type().is_socket());
        assert_eq!(made.mode() & 0o777, 0o660);
        assert_eq!(file_id(&socket), Some(again), "its own, not {id:?}");
        assert_eq!(std::fs::read_to_string(&other).unwrap(), "kept");
        assert_eq!(std::fs::metadata(&other).unwrap().mode(), before);
        std::fs::remove_dir_all(&base).unwrap();
    }

    /// What another site sent (here the reason of a refused change, the
    /// name of an uplink) goes to a client without anything a terminal
    /// acts on, wherever it is in the answer, and on one line.
    #[tokio::test]
    async fn a_status_holds_nothing_for_the_terminal() {
        let rogue = "x\u{1b}[2J\u{9b}m\u{202e}\nüber → 5 µs";
        let clean = "x?[2J?m? über → 5 µs";
        let status = json!({
            "sync_problem": rogue,
            "peers": [{"refused": rogue, "macs": 3}],
            "some": {"text": {"added": [[rogue]]}, rogue: null},
        });
        let got = asked(json!({"id": 1, "method": "status"}), Ok(status)).await;
        let expected = json!({"id": 1, "result": {
            "sync_problem": clean,
            "peers": [{"refused": clean, "macs": 3}],
            "some": {"text": {"added": [[clean]]}, clean: null},
        }});
        assert_eq!(got, expected);
        // An error alike, with its diagnostics.
        let error = ApiError {
            diagnostics: vec![Diagnostic::error(
                ConfigFile::Network,
                FieldPath::root(),
                rogue,
            )],
            ..ApiError::new(rogue)
        };
        let got = asked(json!({"id": 2, "method": "probe_now"}), Err(error)).await;
        assert_eq!(got["error"]["message"], clean);
        assert_eq!(got["error"]["diagnostics"][0]["message"], clean);
    }

    /// The files come as they are (they are edited and sent back, or
    /// written to the disk), the lines of a diff stay lines.
    #[tokio::test]
    async fn files_come_as_they_are_and_diffs_in_lines() {
        let file = json!({"network": "# \u{1b}\n\tmtu = 5\n"});
        for request in [
            json!({"id": 1, "method": "get_config"}),
            json!({"id": 1, "method": "revision_text", "params": {"revision": 3}}),
        ] {
            assert_eq!(asked(request, Ok(file.clone())).await["result"], file);
        }
        let diff = json!({"diff": "-a = \"\u{9b}\"\n+\tb = \"ü\"\n"});
        let request = json!({"id": 1, "method": "change_diff", "params": {"revision": 3}});
        assert_eq!(
            asked(request, Ok(diff)).await["result"]["diff"],
            "-a = \"?\"\n+\tb = \"ü\"\n"
        );
    }
}
