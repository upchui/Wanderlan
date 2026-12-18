//! The lane relay's network namespace ([`crate::relay`]):
//! where the devices' connections end on this box (and the box's own to a
//! server begin, for the other box's splits), apart from everything else
//! of the box.
//!
//! * The namespace belongs to a thread of the daemon ([`RelayNs`]): made
//!   with `unshare(CLONE_NEWNET)` in the thread, which needs
//!   `CAP_SYS_ADMIN` once (the daemon makes it before anything else and
//!   drops the capability right after, [`start`]); it lives as long as the
//!   process. Sockets and netlink connections made in that thread
//!   ([`RelayNs::run`]) belong to it wherever they are used.
//! * Its settings ([`SYSCTLS`]): no forwarding, no reverse path filtering,
//!   no SYN cookies and no TIME-WAIT, path MTU probing, CUBIC, no IPv6.
//!   All of them, or no namespace: only those of IPv6 may be missing (a
//!   kernel without IPv6), and CUBIC (where the host does not allow it). Where `/proc/sys` is read-only (the unit's
//!   `ProtectKernelTunables=yes`, a container), the thread mounts a `proc`
//!   of its own in a mount namespace of its own.
//! * One veth pair per network VLAN ([`add_veth`]): `wlr<k>` in the box's
//!   namespace (no bridge port, no address; B3 on its ingress, the
//!   [`crate::relay::VETH_ALIAS`]), `rv<k>` in the relay's (no ARP, the
//!   MTU of the bridge, no address; B4 on its ingress), with the rule
//!   `iif rv<k> lookup` [`crate::relay::NS_TABLE`] (every address is local
//!   there: `local 0.0.0.0/0 dev lo`) and `default dev rv<k> metric k`
//!   for the sockets bound to it.
//! * One listener per veth ([`listen`]): `0.0.0.0:`[`crate::relay::LISTEN_PORT`],
//!   `IP_TRANSPARENT`, bound to `rv<k>`; the onward sockets of the server's
//!   side ([`onward_socket`]).

use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd, FromRawFd as _, OwnedFd};
use std::path::Path;
use std::sync::{Mutex, OnceLock, PoisonError, mpsc};

use rtnetlink::packet_route::route::{RouteProtocol, RouteScope, RouteType};
use rtnetlink::packet_route::rule::{RuleAction, RuleAttribute};
use rtnetlink::{LinkUnspec, RouteMessageBuilder};

use super::netlink::Netlink;
use super::tc::Direction;
use super::{NetOps as _, caps, tcx};
use crate::relay::{
    LISTEN_PORT, NS_RULE_PREF, NS_TABLE, RT_PROTOCOL, VETH_ALIAS, rv_name, veth_macs, wlr_name,
};

/// The settings of the relay's namespace (below `/proc/sys`), as the
/// design has them: a new namespace copies some of IPv4's from the box's.
pub const SYSCTLS: [(&str, &str); 12] = [
    ("net/ipv4/ip_forward", "0"),
    ("net/ipv4/conf/all/rp_filter", "0"),
    ("net/ipv4/conf/default/rp_filter", "0"),
    ("net/ipv4/conf/all/src_valid_mark", "0"),
    ("net/ipv4/conf/default/src_valid_mark", "0"),
    ("net/ipv4/tcp_syncookies", "0"),
    ("net/ipv4/tcp_max_tw_buckets", "0"),
    ("net/ipv4/tcp_mtu_probing", "1"),
    ("net/ipv4/tcp_no_metrics_save", "1"),
    ("net/ipv4/tcp_congestion_control", "cubic"),
    ("net/ipv6/conf/all/disable_ipv6", "1"),
    ("net/ipv6/conf/default/disable_ipv6", "1"),
];
/// The backlog of a listener.
const BACKLOG: i32 = 1024;

type Job = Box<dyn FnOnce() + Send>;

/// The relay's network namespace: the thread that is in it.
#[derive(Debug)]
pub struct RelayNs {
    jobs: Mutex<mpsc::Sender<Job>>,
    /// The namespace (`/proc/thread-self/ns/net` of the thread).
    ns: OwnedFd,
    /// The settings that are not made and may be missing ([`may_miss`]).
    notes: Vec<String>,
}

impl RelayNs {
    /// Makes the namespace in a thread of its own, which then drops
    /// `CAP_SYS_ADMIN` and `CAP_PERFMON` and runs what [`Self::run`] gives
    /// it, until this goes.
    pub fn spawn() -> Result<Self, String> {
        let (jobs, rx) = mpsc::channel::<Job>();
        let (done, made) = mpsc::channel::<Result<(OwnedFd, Vec<String>), String>>();
        std::thread::Builder::new()
            .name("relay-ns".into())
            .spawn(move || {
                let entered = enter();
                let ok = entered.is_ok();
                let _ = done.send(entered);
                if ok {
                    while let Ok(job) = rx.recv() {
                        job();
                    }
                }
            })
            .map_err(|e| {
                format!("the thread of the relay's network namespace cannot start: {e}")
            })?;
        let (ns, notes) = made
            .recv()
            .map_err(|_| "the thread of the relay's namespace ended".to_string())??;
        Ok(Self {
            jobs: Mutex::new(jobs),
            ns,
            notes,
        })
    }

    /// Runs `f` in the namespace's thread: what it returned.
    pub fn run<T: Send + 'static>(
        &self,
        f: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, String> {
        let (tx, rx) = mpsc::channel();
        self.jobs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .send(Box::new(move || {
                let _ = tx.send(f());
            }))
            .map_err(|_| "the thread of the relay's namespace is gone".to_string())?;
        rx.recv()
            .map_err(|_| "the thread of the relay's namespace is gone".to_string())
    }

    /// The namespace (to move a device into it).
    pub fn fd(&self) -> BorrowedFd<'_> {
        self.ns.as_fd()
    }

    /// The settings ([`SYSCTLS`]) that are not made and may be missing
    /// ([`may_miss`]), with why.
    pub fn notes(&self) -> &[String] {
        &self.notes
    }

    /// A netlink connection in the namespace, its task on the runtime `rt`.
    pub fn netlink(&self, rt: tokio::runtime::Handle) -> Result<Netlink, String> {
        self.run(move || {
            let _in = rt.enter();
            Netlink::connect().map_err(|e| e.to_string())
        })?
    }
}

/// In the thread: the namespace made and opened, its settings, the
/// capabilities dropped (also where it fails: the thread then ends).
#[allow(unsafe_code)]
fn enter() -> Result<(OwnedFd, Vec<String>), String> {
    let made = (|| {
        // SAFETY: a plain system call; it changes this thread only.
        if unsafe { libc::unshare(libc::CLONE_NEWNET) } != 0 {
            return Err(format!(
                "the relay's network namespace cannot be made: {}",
                io::Error::last_os_error()
            ));
        }
        let ns: OwnedFd = std::fs::File::open("/proc/thread-self/ns/net")
            .map_err(|e| format!("the relay's network namespace cannot be opened: {e}"))?
            .into();
        let (missing, failed) = sysctls();
        if !failed.is_empty() {
            return Err(format!(
                "the relay's network namespace cannot have its settings: {}",
                failed.join(", ")
            ));
        }
        Ok((ns, missing))
    })();
    caps::drop_caps(1 << caps::CAP_SYS_ADMIN | 1 << caps::CAP_PERFMON)?;
    made
}

/// Writes [`SYSCTLS`] below `root`: those that failed, with why.
fn write_sysctls(root: &Path) -> Vec<(String, io::Error)> {
    SYSCTLS
        .iter()
        .filter_map(|(name, value)| {
            std::fs::write(root.join(name), value)
                .err()
                .map(|e| ((*name).to_string(), e))
        })
        .collect()
}

/// The settings of the namespace, in its thread: through `/proc/sys`, or
/// where that is read-only (the unit's `ProtectKernelTunables=yes`, a
/// container) through a `proc` of the thread's own (a mount namespace of
/// its own; `CAP_SYS_ADMIN`). Those that are not there and may be missing
/// ([`may_miss`]), and those that failed, each with why.
fn sysctls() -> (Vec<String>, Vec<String>) {
    let mut failed = write_sysctls(Path::new("/proc/sys"));
    let read_only = failed
        .iter()
        .any(|(_, e)| e.raw_os_error() == Some(libc::EROFS));
    if read_only {
        match own_proc() {
            Ok(()) => failed = write_sysctls(Path::new("/proc/sys")),
            Err(e) => failed.push(("(a proc of its own)".into(), e)),
        }
    }
    let (missing, failed): (Vec<_>, Vec<_>) =
        failed.into_iter().partition(|(name, e)| may_miss(name, e));
    let said = |v: Vec<(String, io::Error)>| -> Vec<String> {
        v.into_iter()
            .map(|(name, e)| format!("{name}: {e}"))
            .collect()
    };
    (said(missing), said(failed))
}

/// A setting that may be missing: one of IPv6 that is not there (a kernel
/// without IPv6, `ipv6.disable=1`: the namespace has none either), and
/// the congestion control, a preference only (a namespace of its own may
/// take only one of `tcp_allowed_congestion_control`; without it the
/// namespace's connections take the box's default).
fn may_miss(name: &str, e: &io::Error) -> bool {
    (name.starts_with("net/ipv6/") && e.kind() == io::ErrorKind::NotFound)
        || name == "net/ipv4/tcp_congestion_control"
}

/// A mount namespace of this thread's own, with a new `proc` on `/proc`
/// (that of the relay's network namespace, writable).
#[allow(unsafe_code)]
pub(crate) fn own_proc() -> io::Result<()> {
    let check = |rc: libc::c_int| {
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    };
    // SAFETY: plain system calls with constant C strings; they change this
    // thread's mounts only.
    unsafe {
        check(libc::unshare(libc::CLONE_NEWNS))?;
        check(libc::mount(
            std::ptr::null(),
            c"/".as_ptr(),
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        ))?;
        check(libc::mount(
            c"proc".as_ptr(),
            c"/proc".as_ptr(),
            c"proc".as_ptr(),
            libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
            std::ptr::null(),
        ))
    }
}

/// The relay's namespace of the daemon, made once ([`start`]).
static STARTED: OnceLock<Result<RelayNs, String>> = OnceLock::new();

/// Makes the relay's namespace of the daemon (once, at its very start,
/// while it has `CAP_SYS_ADMIN`): it, or why not.
pub fn start() -> &'static Result<RelayNs, String> {
    STARTED.get_or_init(RelayNs::spawn)
}

/// The relay's namespace of the daemon, where [`start`] ran.
pub fn started() -> Option<&'static Result<RelayNs, String>> {
    STARTED.get()
}

/// A veth pair of the relay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Veth {
    /// Its number (`wlr<k>`, `rv<k>`).
    pub k: u8,
    /// The index of `wlr<k>` (the box's namespace).
    pub wlr: u32,
    /// The index of `rv<k>` (the relay's).
    pub rv: u32,
    /// The MAC of `rv<k>`.
    pub rv_mac: [u8; 6],
}

fn failed(what: &str) -> impl FnOnce(rtnetlink::Error) -> String + '_ {
    move |e| format!("{what}: {e}")
}

/// The index of the interface `name` of `net`'s namespace.
async fn index_of(net: &Netlink, name: &str) -> Result<Option<u32>, String> {
    Ok(net
        .links()
        .await
        .map_err(|e| e.to_string())?
        .into_iter()
        .find(|l| l.name == name)
        .map(|l| l.index))
}

/// What the relay's namespace needs before its first veth: `lo` up and
/// the table where every address is local ([`NS_TABLE`]); `inner` its
/// netlink connection.
pub async fn prepare(inner: &Netlink) -> Result<(), String> {
    let lo = index_of(inner, "lo")
        .await?
        .ok_or("the relay's namespace has no lo")?;
    inner
        .handle()
        .link()
        .set(LinkUnspec::new_with_index(lo).up().build())
        .execute()
        .await
        .map_err(failed("set lo up in the relay's namespace"))?;
    let local = RouteMessageBuilder::<Ipv4Addr>::new()
        .table_id(NS_TABLE)
        .destination_prefix(Ipv4Addr::UNSPECIFIED, 0)
        .kind(RouteType::Local)
        .scope(RouteScope::Host)
        .output_interface(lo)
        .protocol(RouteProtocol::Other(RT_PROTOCOL))
        .build();
    inner
        .handle()
        .route()
        .add(local)
        .replace()
        .execute()
        .await
        .map_err(failed("add the local route of the relay's namespace"))
}

/// The name of an interface in the box's namespace (`main`) that takes
/// the name of the veth pair `k` but is not the relay's (its alias is not
/// [`VETH_ALIAS`]), where there is one.
pub async fn foreign_name(main: &Netlink, k: u8) -> Result<Option<String>, String> {
    let names = [wlr_name(k), rv_name(k)];
    Ok(main
        .links()
        .await
        .map_err(|e| e.to_string())?
        .into_iter()
        .find(|l| names.contains(&l.name) && l.alias.as_deref() != Some(VETH_ALIAS))
        .map(|l| l.name))
}

/// Makes the veth pair `k` with the MTU `mtu`: `wlr<k>` here (`main`),
/// `rv<k>` in the relay's namespace (`ns`, its netlink connection
/// `inner`), with its rule and route there. A device of the relay of that
/// name left over goes first; one of someone else stays (an error).
pub async fn add_veth(
    main: &Netlink,
    inner: &Netlink,
    ns: &RelayNs,
    k: u8,
    mtu: u32,
) -> Result<Veth, String> {
    let (wlr_n, rv_n) = (wlr_name(k), rv_name(k));
    let (wlr_mac, rv_mac) = veth_macs(k);
    if let Some(name) = foreign_name(main, k).await? {
        return Err(format!("{name} is there and not the relay's"));
    }
    for name in [&wlr_n, &rv_n] {
        if let Some(old) = index_of(main, name).await? {
            main.delete_link(old).await.map_err(|e| e.to_string())?;
        }
    }
    main.create_veth(&wlr_n, &rv_n, wlr_mac)
        .await
        .map_err(|e| e.to_string())?;
    let made = async {
        let wlr = index_of(main, &wlr_n)
            .await?
            .ok_or_else(|| format!("{wlr_n} is not there"))?;
        let rv_here = index_of(main, &rv_n)
            .await?
            .ok_or_else(|| format!("{rv_n} is not there"))?;
        main.handle()
            .link()
            .set(
                LinkUnspec::new_with_index(rv_here)
                    .setns_by_fd(ns.fd().as_raw_fd())
                    .build(),
            )
            .execute()
            .await
            .map_err(failed(&format!("move {rv_n} into the relay's namespace")))?;
        // (No IPv6 on wlr<k>: nothing of its own goes to the relay.)
        let _ = std::fs::write(format!("/proc/sys/net/ipv6/conf/{wlr_n}/disable_ipv6"), "1");
        main.handle()
            .link()
            .set(
                LinkUnspec::new_with_index(wlr)
                    .alias(VETH_ALIAS)
                    .mtu(mtu)
                    .arp(false)
                    .up()
                    .build(),
            )
            .execute()
            .await
            .map_err(failed(&format!("set {wlr_n} up")))?;
        let rv = index_of(inner, &rv_n)
            .await?
            .ok_or_else(|| format!("{rv_n} is not in the relay's namespace"))?;
        inner
            .handle()
            .link()
            .set(
                LinkUnspec::new_with_index(rv)
                    .address(rv_mac.to_vec())
                    .mtu(mtu)
                    .arp(false)
                    .up()
                    .build(),
            )
            .execute()
            .await
            .map_err(failed(&format!("set {rv_n} up")))?;
        let mut rule = inner
            .handle()
            .rule()
            .add()
            .v4()
            .table_id(NS_TABLE)
            .priority(NS_RULE_PREF + u32::from(k))
            .action(RuleAction::ToTable);
        let attrs = &mut rule.message_mut().attributes;
        attrs.push(RuleAttribute::Iifname(rv_n.clone()));
        attrs.push(RuleAttribute::Protocol(RouteProtocol::Other(RT_PROTOCOL)));
        match rule.execute().await {
            Err(rtnetlink::Error::NetlinkError(e)) if e.code.map(|c| -c.get()) == Some(17) => {}
            r => r.map_err(failed(&format!("add the rule of {rv_n}")))?,
        }
        let default = RouteMessageBuilder::<Ipv4Addr>::new()
            .destination_prefix(Ipv4Addr::UNSPECIFIED, 0)
            .output_interface(rv)
            .scope(RouteScope::Link)
            .priority(u32::from(k))
            .protocol(RouteProtocol::Other(RT_PROTOCOL))
            .build();
        inner
            .handle()
            .route()
            .add(default)
            .replace()
            .execute()
            .await
            .map_err(failed(&format!("add the default route of {rv_n}")))?;
        Ok::<Veth, String>(Veth { k, wlr, rv, rv_mac })
    }
    .await;
    if made.is_err()
        && let Ok(Some(wlr)) = index_of(main, &wlr_n).await
    {
        let _ = main.delete_link(wlr).await;
    }
    made
}

/// The MTU `mtu` on both ends of the veth pair `veth`.
pub async fn set_veth_mtu(
    main: &Netlink,
    inner: &Netlink,
    veth: &Veth,
    mtu: u32,
) -> Result<(), String> {
    for (net, index) in [(main, veth.wlr), (inner, veth.rv)] {
        net.handle()
            .link()
            .set(LinkUnspec::new_with_index(index).mtu(mtu).build())
            .execute()
            .await
            .map_err(failed(&format!("set the MTU of {}", wlr_name(veth.k))))?;
    }
    Ok(())
}

/// Removes the veth pair whose `wlr<k>` has the index `wlr` (its `rv<k>`
/// goes with it, and with that its rule and route).
pub async fn remove_veth(main: &Netlink, wlr: u32, inner: Option<&Netlink>, k: u8) {
    let _ = main.delete_link(wlr).await;
    // (The rule names the device; it outlives it.)
    if let Some(inner) = inner {
        let _ = del_rule(inner, k).await;
    }
}

/// Deletes the rule of `rv<k>` in the relay's namespace.
async fn del_rule(inner: &Netlink, k: u8) -> Result<(), String> {
    let mut rule = inner
        .handle()
        .rule()
        .add()
        .v4()
        .table_id(NS_TABLE)
        .priority(NS_RULE_PREF + u32::from(k))
        .action(RuleAction::ToTable);
    rule.message_mut()
        .attributes
        .push(RuleAttribute::Iifname(rv_name(k)));
    let msg = rule.message_mut().clone();
    inner
        .handle()
        .rule()
        .del(msg)
        .execute()
        .await
        .map_err(|e| e.to_string())
}

/// Removes every veth of the relay in the box's namespace (by its alias,
/// [`VETH_ALIAS`]): how many.
pub async fn remove_all(main: &Netlink) -> usize {
    let Ok(links) = main.links().await else {
        return 0;
    };
    let mut n = 0;
    for l in links
        .iter()
        .filter(|l| l.alias.as_deref() == Some(VETH_ALIAS))
    {
        if main.delete_link(l.index).await.is_ok() {
            n += 1;
        }
    }
    n
}

/// `setsockopt` of an int.
#[allow(unsafe_code)]
fn set_int(fd: &OwnedFd, level: libc::c_int, name: libc::c_int, v: libc::c_int) -> io::Result<()> {
    // SAFETY: an open socket; the value lives for the call, with its size.
    let rc = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            level,
            name,
            (&raw const v).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// A TCP socket of IPv4 (non-blocking, close on exec) bound to the device
/// `dev`, `IP_TRANSPARENT` and `SO_REUSEADDR`, bound to `at`.
#[allow(unsafe_code)]
fn transparent_socket(dev: &str, at: SocketAddrV4) -> io::Result<OwnedFd> {
    // SAFETY: plain arguments; the result is checked.
    let fd = unsafe {
        libc::socket(
            libc::AF_INET,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            libc::IPPROTO_TCP,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: just opened, owned by nobody else.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    set_int(&fd, libc::SOL_IP, libc::IP_TRANSPARENT, 1)?;
    set_int(&fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, 1)?;
    let name = dev.as_bytes();
    // SAFETY: the name lives for the call, with its length.
    let rc = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            name.as_ptr().cast(),
            libc::socklen_t::try_from(name.len()).unwrap_or(0),
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let addr = libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: at.port().to_be(),
        sin_addr: libc::in_addr {
            s_addr: u32::from_ne_bytes(at.ip().octets()),
        },
        sin_zero: [0; 8],
    };
    // SAFETY: the address lives for the call, with its size.
    let rc = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&raw const addr).cast(),
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

/// The listener of the veth `k` in the relay's namespace: the devices'
/// connections of its VLAN, whatever their destination (B4 hands their
/// SYNs to it); non-blocking.
pub fn listen(ns: &RelayNs, k: u8) -> Result<OwnedFd, String> {
    let dev = rv_name(k);
    ns.run(move || {
        let fd = transparent_socket(&dev, SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, LISTEN_PORT))?;
        // SAFETY: an open, bound socket.
        #[allow(unsafe_code)]
        let rc = unsafe { libc::listen(fd.as_raw_fd(), BACKLOG) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(fd)
    })?
    .map_err(|e| format!("listen on {}: {e}", rv_name(k)))
}

/// A socket for the connection on to a server in the relay's namespace
/// (the server's side of a split), as the device `from`, through the veth
/// `k`: bound, not yet connected; non-blocking. The entries of its flow
/// ([`super::relay_hook::RelayMaps::add_flow`]) come before its connect.
pub fn onward_socket(ns: &RelayNs, k: u8, from: SocketAddrV4) -> Result<OwnedFd, String> {
    let dev = rv_name(k);
    ns.run(move || transparent_socket(&dev, from))?
        .map_err(|e| format!("a socket from {from} on {}: {e}", rv_name(k)))
}

/// B3 on `wlr<k>` (its index `wlr`, the box's namespace): its TCX link.
pub fn attach_inject(wlr: u32, prog: BorrowedFd<'_>) -> Result<OwnedFd, String> {
    tcx::link_create(wlr, Direction::Ingress, prog, None)
        .map_err(|e| format!("attach the relay's program to interface #{wlr}: {e}"))
}

/// B4 on `rv<k>` (its index `rv` in the relay's namespace): its TCX link.
pub fn attach_assign(ns: &RelayNs, rv: u32, prog: &OwnedFd) -> Result<OwnedFd, String> {
    let prog = prog
        .try_clone()
        .map_err(|e| format!("the relay's program: {e}"))?;
    ns.run(move || tcx::link_create(rv, Direction::Ingress, prog.as_fd(), None))?
        .map_err(|e| format!("attach the relay's program to rv #{rv}: {e}"))
}
