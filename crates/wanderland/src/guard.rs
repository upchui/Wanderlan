//! The guard of the tunnels against local users
//! ([`wanderlan_core::sys::sock_guard`]): put in place at the start, before
//! the daemon binds its sockets, and given the inner addresses, the plain
//! tunnels' peers and the ports of every network before each reconcile.
//! Sockets of other users that reach those already are closed. The box has
//! one guard for all its networks: it goes once each of them has
//! `user_guard = "off"` ([`want`]). While the box has tunnels it is pinned:
//! whatever ends the daemon, it goes after them ([`unpin`], [`cleanup`]).

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard, PoisonError};

use tracing::{debug, info, warn};
use wanderlan_core::config::UserGuard;
use wanderlan_core::merge::Merged;
use wanderlan_core::sys::sock_guard::{Guard, Pins, Wanted};

use crate::sockdiag::{
    ACKED, DUMP, Diag, Part, SOCK_DESTROY, SOCK_DIAG_BY_FAMILY, TCP4, TCP6, UDP4, UDP6, request,
};

#[derive(Default)]
struct State {
    guard: Option<Guard>,
    /// Where its links are pinned while the box has tunnels.
    pins: Option<Pins>,
    /// They are.
    pinned: bool,
    /// Why the guard is not in place.
    problem: Option<String>,
    /// Where it covers only part of the box: the cgroup it hangs on is not
    /// the root of the box's hierarchy.
    partial: Option<String>,
    /// What the last sweep left (why it failed): swept again with each
    /// [`set`] while there is something.
    left: Option<String>,
    /// Why the ports are not reserved ([`crate::reserved`]).
    unreserved: Option<String>,
    wanted: Option<Wanted>,
    /// What the configured networks want of the guard, by name.
    wishes: BTreeMap<String, UserGuard>,
    /// It is not in place because every network has it off.
    off: bool,
}

impl State {
    /// Every network that is configured wants it off (none is: it stays).
    fn all_off(&self) -> bool {
        !self.wishes.is_empty() && self.wishes.values().all(|w| *w == UserGuard::Off)
    }

    /// Takes the guard away, or puts it in place again, as the networks
    /// want it. Returns what it did, in a sentence.
    fn follow(&mut self) -> Option<&'static str> {
        let off = self.all_off();
        if off == self.off {
            return None;
        }
        self.off = off;
        // (What it kept and what it could not goes with it.)
        self.guard = None;
        self.wanted = None;
        self.left = None;
        self.partial = None;
        self.problem = None;
        self.unpin();
        if off {
            return Some(
                "Other users of the box are not kept from the tunnels any more (user_guard is off)",
            );
        }
        self.attach();
        self.guard
            .is_some()
            .then_some("Other users of the box are kept from the tunnels again")
    }

    /// Puts the guard in place; why not goes to the log and the status.
    fn attach(&mut self) {
        self.pins = crate::sockopt::netns_cookie().ok().map(Pins::of);
        match attached() {
            Ok((guard, mount)) => {
                self.guard = Some(guard);
                self.partial = mount.partial();
                if let Some(partial) = &self.partial {
                    warn!("Local users are not kept from the tunnels: {partial}");
                }
            }
            Err(e) => {
                warn!("Local users are not kept from the tunnels: {e}");
                self.problem = Some(e);
            }
        }
    }

    /// Pins the guard, in the place of one that a run left which was killed
    /// (where the cleanup could not run): until then both hold, and let
    /// root through. (Without a BPF file system it goes with the daemon.)
    fn pin(&mut self) {
        let (Some(guard), Some(pins)) = (&self.guard, &self.pins) else {
            return;
        };
        match guard.pin(pins) {
            Ok(()) => self.pinned = true,
            Err(e) => debug!("The guard is not pinned: {e}"),
        }
    }

    fn unpin(&mut self) {
        if let Some(pins) = &self.pins {
            pins.remove();
        }
        self.pinned = false;
    }

    /// [`set`] has something to do for `wanted`: it is new, or the last
    /// sweep left something.
    fn due(&self, wanted: &Wanted) -> bool {
        self.wanted.as_ref() != Some(wanted) || self.left.is_some()
    }
}

static STATE: Mutex<Option<State>> = Mutex::new(None);

fn state() -> MutexGuard<'static, Option<State>> {
    STATE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The guard, attached to the cgroup v2 hierarchy, and where that is
/// mounted.
fn attached() -> Result<(Guard, CgroupMount), String> {
    let info = std::fs::read_to_string("/proc/self/mountinfo")
        .map_err(|e| format!("/proc/self/mountinfo: {e}"))?;
    let mount =
        cgroup_mount(&info).ok_or_else(|| "no cgroup v2 hierarchy is mounted".to_string())?;
    let netns = crate::sockopt::netns_cookie()
        .map_err(|e| format!("the cookie of the network namespace: {e}"))?;
    Ok((Guard::attach(&mount.point, netns)?, mount))
}

/// Puts the guard in place (once, at the start of the daemon, before it
/// read any configuration: [`hold`] takes it away where it is not wanted).
pub fn start() {
    state().get_or_insert_with(State::default).attach();
}

/// What `network` wants of the guard (`None`: it is not configured). It goes
/// once every configured network has it off, and comes back with the first
/// that does not. Returns what changed, in a sentence.
pub fn want(network: &str, wanted: Option<UserGuard>) -> Option<&'static str> {
    let mut state = state();
    // (Not started: a test of the daemon without a box.)
    let state = state.as_mut()?;
    match wanted {
        Some(wish) => state.wishes.insert(network.to_string(), wish),
        None => state.wishes.remove(network),
    };
    state.follow()
}

/// The box is as [`set`] said: without tunnels the guard is not pinned any
/// more (it stays as long as the daemon).
pub fn settled() {
    if let Some(state) = state().as_mut()
        && state.wanted.as_ref().is_some_and(|w| !w.has_tunnels())
    {
        state.unpin();
    }
}

/// Everything wanderlan made is gone from the box, the tunnels too: as
/// [`settled`].
pub fn unpin() {
    if let Some(state) = state().as_mut() {
        state.unpin();
    }
}

/// Removes the pins of a run that could not itself (a crash, a kill), once
/// its tunnels are gone: whether there were any.
pub fn cleanup() -> bool {
    crate::sockopt::netns_cookie().is_ok_and(|netns| Pins::of(netns).remove() > 0)
}

/// Why local users are not kept from the tunnels, if they are not.
pub fn problem() -> Option<String> {
    problem_of(state().as_ref()?)
}

/// [`problem`] of `state`.
fn problem_of(state: &State) -> Option<String> {
    if state.off {
        return None;
    }
    problem_with(state, state.guard.is_some() && state.problem.is_none())
}

/// [`problem`] of `state`, where `guarded` says whether the cgroup programs
/// are in place: they keep other users from binding the ports, so ports
/// that are not reserved count only without them.
fn problem_with(state: &State, guarded: bool) -> Option<String> {
    let unreserved = state.unreserved.as_ref().filter(|_| !guarded);
    let parts: Vec<&str> = [
        state.problem.as_ref(),
        state.partial.as_ref(),
        state.left.as_ref(),
        unreserved,
    ]
    .into_iter()
    .flatten()
    .map(String::as_str)
    .collect();
    (!parts.is_empty()).then(|| parts.join("; "))
}

/// What the guard keeps for the box as `merged` wants it: the ports of
/// every network.
pub fn wanted(merged: &Merged) -> Wanted {
    let desired = &merged.desired;
    let mut binds = merged.ports.clone();
    binds.extend(
        desired
            .wireguard
            .iter()
            .flat_map(|w| w.lanes.iter().map(|l| l.listen_port)),
    );
    binds.extend(wanderlan_core::relay::PORTS);
    if desired.breakout.iter().any(|b| b.upnp) {
        binds.insert(wanderlan_core::upnp::IGD_PORT);
    }
    if desired.breakout.iter().any(|b| b.natpmp) {
        binds.insert(wanderlan_core::upnp::NATPMP_PORT);
    }
    Wanted {
        own_inner: desired.wireguard.iter().map(|w| w.address).collect(),
        plain: desired
            .tunnels
            .iter()
            .filter_map(|t| t.remote)
            .filter(|r| !is_inner(r.ip()))
            .collect(),
        binds,
    }
}

/// Keeps local users from the ports of wanderlan the files of the networks
/// name (`files`, by network, [`in_files`]) and from those of the lane relay
/// until the first reconcile gives the guard all it keeps: from before any
/// network binds one. Where the files of every network have it off, the
/// guard goes.
pub fn hold(files: impl IntoIterator<Item = (String, InFiles)>) {
    let mut binds: BTreeSet<u16> = wanderlan_core::relay::PORTS.into_iter().collect();
    let mut wishes = BTreeMap::new();
    for (network, files) in files {
        binds.extend(files.ports);
        wishes.insert(network, files.user_guard);
    }
    let said = state().as_mut().and_then(|state| {
        state.wishes = wishes;
        state.follow()
    });
    if let Some(said) = said {
        info!("{said}");
    }
    reserve(&binds);
    set(Wanted {
        binds,
        ..Wanted::default()
    });
}

/// Reserves `ports` ([`crate::reserved`]); why not goes to the log once and,
/// where the cgroup programs are missing, to the status.
pub fn reserve(ports: &BTreeSet<u16>) {
    let failed = crate::reserved::set(ports).err();
    let unreserved = failed
        .as_ref()
        .map(|e| format!("the ports of wanderlan are not reserved: {e}"));
    let mut state = state();
    let state = state.get_or_insert_with(State::default);
    if let Some(e) = failed.filter(|_| state.unreserved != unreserved) {
        warn!("The ports of wanderlan are not reserved: {e}");
    }
    state.unreserved = unreserved;
}

/// What the files of a network say of the guard, for its site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InFiles {
    /// The ports of its site.
    pub ports: Vec<u16>,
    /// Whether it wants the guard.
    pub user_guard: UserGuard,
}

/// [`InFiles`] of a network: `None` where it is not configured (or the
/// files do not load).
pub fn in_files(paths: &crate::files::Paths) -> Option<InFiles> {
    let (network, local) = paths.read().ok()?;
    match wanderlan_core::config::load(&network, &local).map(|o| o.loaded) {
        Ok(wanderlan_core::config::Loaded::Configured(cfg)) => Some(InFiles {
            ports: cfg.ports_needed(),
            user_guard: cfg.local.user_guard,
        }),
        _ => None,
    }
}

/// Gives the guard what it keeps now and closes the sockets of other users
/// that reach it already (again while the last sweep left something).
pub fn set(wanted: Wanted) {
    let mut state = state();
    let Some(state) = state.as_mut() else {
        return;
    };
    let Some(guard) = &state.guard else {
        return;
    };
    let due = state.due(&wanted);
    if state.wanted.as_ref() != Some(&wanted) {
        if let Err(e) = guard.set(&wanted) {
            warn!("Local users are not kept from the tunnels: {e}");
            state.problem = Some(e);
            return;
        }
        state.problem = None;
        state.wanted = Some(wanted.clone());
    }
    // (Before the tunnels come, and with all it keeps.)
    if wanted.has_tunnels() && !state.pinned {
        state.pin();
    }
    if !due {
        return;
    }
    let swept = sweep(&wanted);
    if swept.closed > 0 {
        info!(
            "Closed {} socket{} of other users that reached the tunnels",
            swept.closed,
            if swept.closed == 1 { "" } else { "s" }
        );
    }
    // (Told by the networks' events, see `problem`.)
    state.left = swept.left();
}

/// The cgroup v2 hierarchy the daemon sees: where it is mounted, and which
/// cgroup of the hierarchy is the root of that mount.
#[derive(Debug, PartialEq, Eq)]
struct CgroupMount {
    point: PathBuf,
    root: String,
}

impl CgroupMount {
    /// Why the guard there covers only part of the box: the mount shows a
    /// cgroup below the root (a container's own, bound or in a cgroup
    /// namespace), and the processes outside it are not kept.
    fn partial(&self) -> Option<String> {
        (self.root != "/").then(|| {
            format!(
                "the cgroup v2 hierarchy at {} is only the cgroup {} of the box: processes outside it are not kept from the tunnels",
                self.point.display(),
                self.root
            )
        })
    }
}

/// The first cgroup v2 mount in `info` (`/proc/self/mountinfo`).
fn cgroup_mount(info: &str) -> Option<CgroupMount> {
    info.lines().find_map(|line| {
        let (mount, fs) = line.split_once(" - ")?;
        let mut fields = mount.split(' ').skip(3);
        let root = fields.next()?;
        let point = fields.next()?;
        (fs.split(' ').next() == Some("cgroup2")).then(|| CgroupMount {
            point: PathBuf::from(unescape(point)),
            root: unescape(root),
        })
    })
}

/// A mount point as mountinfo writes it (`\040` for a space).
fn unescape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('\\') {
        out.push_str(&rest[..at]);
        let code = rest
            .get(at + 1..at + 4)
            .and_then(|c| u8::from_str_radix(c, 8).ok());
        match code {
            Some(byte) => {
                out.push(char::from(byte));
                rest = &rest[at + 4..];
            }
            None => {
                out.push('\\');
                rest = &rest[at + 1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// True for an address of the tunnels' inner network (240.0.0.0/4 but the
/// limited broadcast, as [`wanderlan_core::sys::sock_guard`] has it).
fn is_inner(ip: IpAddr) -> bool {
    let v4 = match ip {
        IpAddr::V4(v4) => Some(v4),
        IpAddr::V6(v6) => v6.to_ipv4_mapped(),
    };
    v4.is_some_and(|v4| v4.octets()[0] >= 240 && v4 != Ipv4Addr::BROADCAST)
}

/// One socket of a dump: its id for a destroy, its state, its user and
/// inode, and its ends.
struct Socket {
    id: [u8; 48],
    state: u8,
    uid: u32,
    inode: u32,
    local_port: u16,
    remote: SocketAddr,
}

/// `TCP_LISTEN`.
const LISTEN: u8 = 10;

/// The socket of one `struct inet_diag_msg`.
fn socket(msg: &[u8]) -> Option<Socket> {
    let family = i32::from(*msg.first()?);
    let state = *msg.get(1)?;
    let id: [u8; 48] = msg.get(4..52)?.try_into().ok()?;
    let uid = u32::from_ne_bytes(msg.get(64..68)?.try_into().ok()?);
    let inode = u32::from_ne_bytes(msg.get(68..72)?.try_into().ok()?);
    let port = |at: usize| u16::from_be_bytes([id[at], id[at + 1]]);
    let dst: [u8; 16] = id[20..36].try_into().ok()?;
    let ip = match family {
        libc::AF_INET => IpAddr::V4(Ipv4Addr::new(dst[0], dst[1], dst[2], dst[3])),
        libc::AF_INET6 => IpAddr::V6(Ipv6Addr::from(dst)),
        _ => return None,
    };
    Some(Socket {
        id,
        state,
        uid,
        inode,
        local_port: port(0),
        remote: SocketAddr::new(ip.to_canonical(), port(2)),
    })
}

/// True if a socket of another user reaches what the guard keeps. (A
/// listener at a port of wanderlan is not closed: one bound to it keeps
/// it, and listens again, after a destroy. It is named instead, see
/// [`Held`].)
fn reaches(socket: &Socket, wanted: &Wanted) -> bool {
    let inner = match socket.remote.ip() {
        IpAddr::V4(v4) => is_inner(v4.into()) && !wanted.own_inner.contains(&v4),
        IpAddr::V6(_) => false,
    };
    socket.uid != 0
        && (inner
            || wanted.plain.contains(&socket.remote)
            || wanted.binds.contains(&socket.local_port) && socket.state != LISTEN)
}

/// A socket of another user at a port of wanderlan, after a sweep: a
/// destroy does not take a port from a socket that was bound to it (it
/// keeps it until it is closed), so the daemon cannot bind it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Held {
    tcp: bool,
    port: u16,
    uid: u32,
    inode: u32,
}

/// The sockets of other users named in the status at most.
const HELD_NAMED: usize = 4;

/// What a sweep did.
#[derive(Debug, Default)]
struct Swept {
    /// The sockets closed.
    closed: usize,
    /// The sockets it could not close.
    failed: usize,
    /// The first error (the sweep went on with the rest).
    error: Option<std::io::Error>,
    /// The sockets of other users at a port of wanderlan afterwards.
    held: Vec<Held>,
}

impl Swept {
    /// What it left, for the status: why it failed, and who holds a port
    /// of wanderlan.
    fn left(&self) -> Option<String> {
        let failed = self.error.as_ref().map(|e| match self.failed {
            0 => format!("sockets of other users that reach the tunnels may stay open: {e}"),
            n => format!("{n} sockets of other users that reach the tunnels stay open: {e}"),
        });
        let held = (!self.held.is_empty()).then(|| {
            let mut named: Vec<String> = self
                .held
                .iter()
                .take(HELD_NAMED)
                .map(|h| {
                    let proto = if h.tcp { "TCP" } else { "UDP" };
                    format!(
                        "{proto} {} by uid {} (socket inode {})",
                        h.port, h.uid, h.inode
                    )
                })
                .collect();
            if self.held.len() > HELD_NAMED {
                named.push(format!("{} more", self.held.len() - HELD_NAMED));
            }
            format!(
                "ports of wanderlan are held by other users, and the daemon cannot use them until those sockets are closed: {}",
                named.join(", ")
            )
        });
        let parts: Vec<String> = failed.into_iter().chain(held).collect();
        (!parts.is_empty()).then(|| parts.join("; "))
    }
}

/// Closes the sockets of other users that reach what the guard keeps. An
/// error stops only what it is in (a protocol, a socket).
fn sweep(wanted: &Wanted) -> Swept {
    let mut swept = Swept::default();
    let mut seq = 1;
    for proto in [TCP4, TCP6, UDP4, UDP6] {
        // (A socket of its own for each: one that failed may hold the rest
        // of an answer.)
        let result = Diag::open()
            .and_then(|mut diag| sweep_protocol(&mut diag, proto, wanted, &mut seq, &mut swept));
        if let Err(e) = result {
            swept.error.get_or_insert(e);
        }
    }
    // Who holds a port of wanderlan now.
    for proto in [TCP4, TCP6, UDP4, UDP6] {
        let mut dump = |diag: &mut Diag| {
            seq += 1;
            let req = request(
                seq,
                (SOCK_DIAG_BY_FAMILY, DUMP),
                proto,
                0,
                u32::MAX,
                &[0; 48],
                &[],
            );
            diag.dump(&req, |msg| {
                swept.held.extend(
                    socket(msg)
                        .filter(|s| s.uid != 0 && wanted.binds.contains(&s.local_port))
                        .map(|s| Held {
                            tcp: proto.1 == TCP4.1,
                            port: s.local_port,
                            uid: s.uid,
                            inode: s.inode,
                        }),
                );
            })
        };
        if let Err(e) = Diag::open().and_then(|mut diag| dump(&mut diag)) {
            swept.error.get_or_insert(e);
        }
    }
    swept
}

/// [`sweep`] for the sockets of `proto`.
fn sweep_protocol(
    diag: &mut Diag,
    proto: (u8, u8),
    wanted: &Wanted,
    seq: &mut u32,
    swept: &mut Swept,
) -> std::io::Result<()> {
    let mut found = Vec::new();
    *seq += 1;
    let dump = request(
        *seq,
        (SOCK_DIAG_BY_FAMILY, DUMP),
        proto,
        0,
        u32::MAX,
        &[0; 48],
        &[],
    );
    diag.dump(&dump, |msg| {
        found.extend(socket(msg).filter(|s| reaches(s, wanted)).map(|s| s.id));
    })?;
    for id in found {
        *seq += 1;
        diag.send(&request(
            *seq,
            (SOCK_DESTROY, ACKED),
            proto,
            0,
            u32::MAX,
            &id,
            &[],
        ))?;
        match diag.receive(|_| {})? {
            Part::Done => swept.closed += 1,
            // (Gone by itself.)
            Part::Error(libc::ENOENT) | Part::More => {}
            Part::Error(e) => {
                swept.failed += 1;
                swept
                    .error
                    .get_or_insert(std::io::Error::from_raw_os_error(e));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_ports_the_files_of_a_network_name_are_held_from_the_start() {
        let dir = std::env::temp_dir().join(format!("wl-guard-files-{}", std::process::id()));
        let paths = crate::files::Paths::new(dir.join("etc"), dir.join("var"));
        std::fs::create_dir_all(&paths.config_dir).unwrap();
        assert_eq!(in_files(&paths), None, "no files");
        std::fs::write(
            paths.network(),
            "[network]\nrevision = 1\nvlans = \"20\"\n\n[site.site1]\naddress = \"10.100.1.10\"\ncontrol_port = 51830\n",
        )
        .unwrap();
        let local = "self = \"site1\"\ntrunk = \"eth1\"\n";
        std::fs::write(paths.local(), local).unwrap();
        let files = in_files(&paths).unwrap();
        assert!(files.ports.contains(&51830), "{files:?}");
        assert_eq!(files.user_guard, UserGuard::On);
        std::fs::write(paths.local(), format!("{local}user_guard = \"off\"\n")).unwrap();
        assert_eq!(in_files(&paths).unwrap().user_guard, UserGuard::Off);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_guard_goes_once_every_configured_network_has_it_off() {
        let mut state = State {
            problem: Some("no cgroup v2 hierarchy is mounted".into()),
            unreserved: Some("unreserved".into()),
            ..State::default()
        };
        assert!(state.follow().is_none(), "no network is configured");
        state.wishes.insert("default".into(), UserGuard::Off);
        state.wishes.insert("lab".into(), UserGuard::On);
        assert!(state.follow().is_none(), "one of two still wants it");
        assert!(!state.off && problem_of(&state).is_some());
        state.wishes.insert("lab".into(), UserGuard::Off);
        assert!(state.follow().is_some_and(|s| s.contains("not kept")));
        // Wanted so: no problem, and nothing to do for its ports.
        assert!(state.off && state.guard.is_none());
        assert_eq!(problem_of(&state), None);
        assert!(state.follow().is_none(), "said once");
        // A network that goes has no say any more.
        state.wishes.clear();
        assert!(!state.all_off());
    }

    #[test]
    fn ports_not_reserved_are_a_problem_only_without_the_guard() {
        let state = State {
            unreserved: Some("unreserved".into()),
            ..State::default()
        };
        assert_eq!(problem_with(&state, false).as_deref(), Some("unreserved"));
        assert_eq!(problem_with(&state, true), None);
    }

    #[test]
    fn every_reason_goes_into_the_problem() {
        let mut state = State {
            left: Some("left".into()),
            unreserved: Some("unreserved".into()),
            ..State::default()
        };
        assert_eq!(problem_of(&state).as_deref(), Some("left; unreserved"));
        state.left = None;
        state.unreserved = None;
        assert_eq!(problem_of(&state), None);
    }

    #[test]
    fn a_sweep_that_left_something_is_done_again() {
        let wanted = Wanted {
            binds: [51821].into(),
            ..Wanted::default()
        };
        let mut state = State {
            wanted: Some(wanted.clone()),
            ..State::default()
        };
        assert!(!state.due(&wanted));
        assert!(state.due(&Wanted::default()));
        state.left = Some("sockets of other users that reach the tunnels may stay open".into());
        assert!(state.due(&wanted));
    }

    #[test]
    fn a_sweep_goes_on_past_a_socket_it_cannot_close_and_says_so() {
        // (Only a user without CAP_NET_ADMIN gets EPERM, and only another
        // user than root is swept.)
        use std::os::unix::fs::MetadataExt as _;
        if !std::fs::metadata("/proc/self").is_ok_and(|m| m.uid() != 0) {
            eprintln!("run as root: skipped");
            return;
        }
        let sockets: Vec<std::net::UdpSocket> = ["240.0.0.2:9", "240.0.0.3:9"]
            .iter()
            .filter_map(|to| {
                let s = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
                s.connect(to).ok().map(|()| s)
            })
            .collect();
        if sockets.len() < 2 {
            eprintln!("no route to 240.0.0.0/4: skipped");
            return;
        }
        let swept = sweep(&Wanted::default());
        let Some(e) = &swept.error else {
            panic!("closed without CAP_NET_ADMIN: {swept:?}");
        };
        if e.raw_os_error() != Some(libc::EPERM) {
            eprintln!("no sock_diag for UDP ({e}): skipped");
            return;
        }
        assert!(swept.failed >= 2, "{swept:?}");
        let left = swept.left().unwrap();
        assert!(left.contains("stay open"), "{left}");
    }

    #[test]
    fn a_socket_of_another_user_at_a_port_of_wanderlan_is_named_with_its_inode() {
        use std::os::fd::AsRawFd as _;
        use std::os::unix::fs::MetadataExt as _;
        let Ok(me) = std::fs::metadata("/proc/self").map(|m| m.uid()) else {
            return;
        };
        if me == 0 {
            eprintln!("run as root: skipped");
            return;
        }
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = socket.local_addr().unwrap().port();
        let inode = std::fs::metadata(format!("/proc/self/fd/{}", socket.as_raw_fd()))
            .unwrap()
            .ino();
        let swept = sweep(&Wanted {
            binds: [port].into(),
            ..Wanted::default()
        });
        if swept.held.is_empty() {
            eprintln!("no sock_diag for UDP ({:?}): skipped", swept.error);
            return;
        }
        let held = Held {
            tcp: false,
            port,
            uid: me,
            inode: u32::try_from(inode).unwrap(),
        };
        assert_eq!(swept.held, [held]);
        let left = swept.left().unwrap();
        assert!(
            left.contains(&format!("UDP {port} by uid {me} (socket inode {inode})")),
            "{left}"
        );
    }

    #[test]
    fn a_listener_at_a_port_of_wanderlan_is_named_not_closed() {
        let wanted = Wanted {
            binds: [51821].into(),
            ..Wanted::default()
        };
        let at = |state: u8| Socket {
            id: [0; 48],
            state,
            uid: 1000,
            inode: 1,
            local_port: 51821,
            remote: "0.0.0.0:0".parse().unwrap(),
        };
        assert!(!reaches(&at(LISTEN), &wanted));
        assert!(reaches(&at(1), &wanted));
        let swept = Swept {
            held: (0..6)
                .map(|i| Held {
                    tcp: true,
                    port: 51821,
                    uid: 1000,
                    inode: i,
                })
                .collect(),
            ..Swept::default()
        };
        let left = swept.left().unwrap();
        assert!(
            left.ends_with("TCP 51821 by uid 1000 (socket inode 3), 2 more"),
            "{left}"
        );
    }

    #[test]
    fn a_cgroup_mount_below_the_root_of_the_box_is_said() {
        let host = "24 30 0:22 / /sys/fs/cgroup rw,nosuid,nodev,noexec,relatime shared:9 - cgroup2 cgroup2 rw,nsdelegate\n";
        let mount = cgroup_mount(&format!(
            "22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n{host}"
        ))
        .unwrap();
        assert_eq!(mount.point, PathBuf::from("/sys/fs/cgroup"));
        assert_eq!(mount.partial(), None);
        let container = "612 600 0:22 /system.slice/docker-1.scope /sys/fs/cgroup ro,nosuid - cgroup2 cgroup rw\n";
        let mount = cgroup_mount(container).unwrap();
        assert_eq!(mount.root, "/system.slice/docker-1.scope");
        let partial = mount.partial().unwrap();
        assert!(
            partial.contains("only the cgroup /system.slice/docker-1.scope"),
            "{partial}"
        );
        assert_eq!(cgroup_mount("22 1 8:1 / / rw - ext4 /dev/sda1 rw\n"), None);
    }

    #[test]
    fn a_mount_point_with_a_space_reads_as_it_is() {
        assert_eq!(unescape("/sys/fs/cgroup"), "/sys/fs/cgroup");
        assert_eq!(unescape("/mnt/a\\040b"), "/mnt/a b");
        assert_eq!(unescape("/odd\\"), "/odd\\");
    }

    #[test]
    fn the_inner_network_is_240_0_0_0_4_but_the_limited_broadcast() {
        assert!(is_inner("240.0.0.1".parse().unwrap()));
        assert!(is_inner("255.255.255.254".parse().unwrap()));
        assert!(!is_inner("255.255.255.255".parse().unwrap()));
        assert!(!is_inner("::ffff:255.255.255.255".parse().unwrap()));
        assert!(is_inner("::ffff:248.1.2.3".parse().unwrap()));
        assert!(!is_inner("239.255.255.255".parse().unwrap()));
        assert!(!is_inner("2001:db8::1".parse().unwrap()));
    }

    #[test]
    fn only_sockets_of_other_users_that_reach_the_tunnels_are_closed() {
        let wanted = Wanted {
            own_inner: [Ipv4Addr::new(240, 0, 0, 1)].into(),
            plain: ["192.0.2.7:51822".parse().unwrap()].into(),
            binds: [51821].into(),
        };
        let socket = |uid: u32, local_port: u16, remote: &str| Socket {
            id: [0; 48],
            state: 1,
            uid,
            inode: 1,
            local_port,
            remote: remote.parse().unwrap(),
        };
        assert!(reaches(&socket(1000, 40000, "240.0.0.2:51823"), &wanted));
        assert!(reaches(&socket(1000, 40000, "192.0.2.7:51822"), &wanted));
        assert!(reaches(&socket(1000, 51821, "0.0.0.0:0"), &wanted));
        assert!(!reaches(&socket(0, 40000, "240.0.0.2:51823"), &wanted));
        assert!(!reaches(&socket(1000, 40000, "240.0.0.1:51823"), &wanted));
        assert!(!reaches(&socket(1000, 40000, "192.0.2.7:443"), &wanted));
    }
}
