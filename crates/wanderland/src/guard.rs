//! The guard of the tunnels against local users
//! ([`wanderlan_core::sys::sock_guard`]): put in place at the start, before
//! the daemon binds its sockets, and given the inner addresses, the plain
//! tunnels' peers and the ports of every network before each reconcile.
//! Sockets of other users that reach those already are closed.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard, PoisonError};

use tracing::{info, warn};
use wanderlan_core::merge::Merged;
use wanderlan_core::sys::sock_guard::{Guard, Wanted};

use crate::sockdiag::{
    ACKED, DUMP, Diag, Part, SOCK_DESTROY, SOCK_DIAG_BY_FAMILY, TCP4, TCP6, UDP4, UDP6, request,
};

#[derive(Default)]
struct State {
    guard: Option<Guard>,
    problem: Option<String>,
    wanted: Option<Wanted>,
}

static STATE: Mutex<Option<State>> = Mutex::new(None);

fn state() -> MutexGuard<'static, Option<State>> {
    STATE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Puts the guard in place (once, at the start of the daemon).
pub fn start() {
    let attached = cgroup_root().and_then(|root| {
        let netns = crate::sockopt::netns_cookie()
            .map_err(|e| format!("the cookie of the network namespace: {e}"))?;
        Guard::attach(&root, netns)
    });
    let mut state = state();
    let state = state.get_or_insert_with(State::default);
    match attached {
        Ok(guard) => state.guard = Some(guard),
        Err(e) => {
            warn!("Local users are not kept from the tunnels: {e}");
            state.problem = Some(e);
        }
    }
}

/// Why local users are not kept from the tunnels, if they are not.
pub fn problem() -> Option<String> {
    state().as_ref().and_then(|s| s.problem.clone())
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
/// name (`ports`, [`ports_in_files`]) and from those of the lane relay
/// until the first reconcile gives the guard all it keeps: from before any
/// network binds one.
pub fn hold(ports: impl IntoIterator<Item = u16>) {
    let mut binds: BTreeSet<u16> = ports.into_iter().collect();
    binds.extend(wanderlan_core::relay::PORTS);
    crate::reserved::set(&binds);
    set(Wanted {
        binds,
        ..Wanted::default()
    });
}

/// The ports the files of a network name for its site: none where it is
/// not configured (or the files do not load).
pub fn ports_in_files(paths: &crate::files::Paths) -> Vec<u16> {
    let Ok((network, local)) = paths.read() else {
        return Vec::new();
    };
    match wanderlan_core::config::load(&network, &local).map(|o| o.loaded) {
        Ok(wanderlan_core::config::Loaded::Configured(cfg)) => cfg.ports_needed(),
        _ => Vec::new(),
    }
}

/// Gives the guard what it keeps now and closes the sockets of other users
/// that reach it already.
pub fn set(wanted: Wanted) {
    let mut state = state();
    let Some(state) = state.as_mut() else {
        return;
    };
    let Some(guard) = &state.guard else {
        return;
    };
    if state.wanted.as_ref() == Some(&wanted) {
        return;
    }
    if let Err(e) = guard.set(&wanted) {
        warn!("Local users are not kept from the tunnels: {e}");
        state.problem = Some(e);
        return;
    }
    state.problem = None;
    match sweep(&wanted) {
        Ok(0) => {}
        Ok(n) => info!("{n} sockets of other users that reached the tunnels were closed"),
        Err(e) => warn!("Sockets of other users that reach the tunnels stay open: {e}"),
    }
    state.wanted = Some(wanted);
}

/// The mount point of the cgroup v2 hierarchy the daemon sees.
fn cgroup_root() -> Result<PathBuf, String> {
    let info = std::fs::read_to_string("/proc/self/mountinfo")
        .map_err(|e| format!("/proc/self/mountinfo: {e}"))?;
    info.lines()
        .find_map(|line| {
            let (mount, fs) = line.split_once(" - ")?;
            let point = mount.split(' ').nth(4)?;
            (fs.split(' ').next() == Some("cgroup2")).then(|| PathBuf::from(unescape(point)))
        })
        .ok_or_else(|| "no cgroup v2 hierarchy is mounted".to_string())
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

/// One socket of a dump: its id for a destroy, its user and its ends.
struct Socket {
    id: [u8; 48],
    uid: u32,
    local_port: u16,
    remote: SocketAddr,
}

/// The socket of one `struct inet_diag_msg`.
fn socket(msg: &[u8]) -> Option<Socket> {
    let family = i32::from(*msg.first()?);
    let id: [u8; 48] = msg.get(4..52)?.try_into().ok()?;
    let uid = u32::from_ne_bytes(msg.get(64..68)?.try_into().ok()?);
    let port = |at: usize| u16::from_be_bytes([id[at], id[at + 1]]);
    let dst: [u8; 16] = id[20..36].try_into().ok()?;
    let ip = match family {
        libc::AF_INET => IpAddr::V4(Ipv4Addr::new(dst[0], dst[1], dst[2], dst[3])),
        libc::AF_INET6 => IpAddr::V6(Ipv6Addr::from(dst)),
        _ => return None,
    };
    Some(Socket {
        id,
        uid,
        local_port: port(0),
        remote: SocketAddr::new(ip.to_canonical(), port(2)),
    })
}

/// True if a socket of another user reaches what the guard keeps.
fn reaches(socket: &Socket, wanted: &Wanted) -> bool {
    let inner = match socket.remote.ip() {
        IpAddr::V4(v4) => is_inner(v4.into()) && !wanted.own_inner.contains(&v4),
        IpAddr::V6(_) => false,
    };
    socket.uid != 0
        && (inner
            || wanted.plain.contains(&socket.remote)
            || wanted.binds.contains(&socket.local_port))
}

/// Closes the sockets of other users that reach what the guard keeps: how
/// many.
fn sweep(wanted: &Wanted) -> std::io::Result<usize> {
    let mut diag = Diag::open()?;
    let mut closed = 0;
    let mut seq = 1;
    for proto in [TCP4, TCP6, UDP4, UDP6] {
        let mut found = Vec::new();
        let dump = request(
            seq,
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
            seq += 1;
            diag.send(&request(
                seq,
                (SOCK_DESTROY, ACKED),
                proto,
                0,
                u32::MAX,
                &id,
                &[],
            ))?;
            match diag.receive(|_| {})? {
                Part::Done => closed += 1,
                // (Gone by itself.)
                Part::Error(libc::ENOENT) | Part::More => {}
                Part::Error(e) => return Err(std::io::Error::from_raw_os_error(e)),
            }
        }
        seq += 1;
    }
    Ok(closed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_ports_the_files_of_a_network_name_are_held_from_the_start() {
        let dir = std::env::temp_dir().join(format!("wl-guard-files-{}", std::process::id()));
        let paths = crate::files::Paths::new(dir.join("etc"), dir.join("var"));
        std::fs::create_dir_all(&paths.config_dir).unwrap();
        assert_eq!(ports_in_files(&paths), Vec::<u16>::new(), "no files");
        std::fs::write(
            paths.network(),
            "[network]\nrevision = 1\nvlans = \"20\"\n\n[site.site1]\naddress = \"10.100.1.10\"\ncontrol_port = 51830\n",
        )
        .unwrap();
        std::fs::write(paths.local(), "self = \"site1\"\ntrunk = \"eth1\"\n").unwrap();
        let ports = ports_in_files(&paths);
        assert!(ports.contains(&51830), "{ports:?}");
        let _ = std::fs::remove_dir_all(&dir);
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
            uid,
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
