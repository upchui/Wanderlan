//! The sockets of the relay's legs: MPTCP (`IPPROTO_MPTCP`) through libc,
//! handed to tokio as TCP sockets (the calls are the same), with the
//! options of a leg.

use std::io;
use std::net::SocketAddrV4;
use std::os::fd::{AsRawFd, FromRawFd as _, OwnedFd};
use std::time::Duration;

use tokio::net::{TcpListener, TcpSocket, TcpStream};
use wanderlan_core::relay::SplitOpts;

use crate::sockopt::set;

/// `SOL_MPTCP`, `MPTCP_INFO`, `MPTCP_FULL_INFO`.
const SOL_MPTCP: libc::c_int = 284;
const MPTCP_INFO: libc::c_int = 1;
const MPTCP_FULL_INFO: libc::c_int = 4;
/// `struct mptcp_full_info` up to its `mptcp_info` (not asked for): the
/// sizes of an entry of its two arrays (`tcp_info` at 4, `subflow_info` at
/// 12, as the caller gives them and the kernel takes them), the subflows
/// (16) and the entries room is given for (20), the arrays (24, 32).
const FULL_INFO: usize = 40;
/// `struct mptcp_subflow_info`: an id, then the two addresses of
/// `struct mptcp_subflow_addrs` (each a `__kernel_sockaddr_storage` of 128
/// bytes, aligned to 8), the local one from 8, the remote one from 136; a
/// `sockaddr_in` has its port (network order) at 2.
const SFINFO: usize = 264;
const SFINFO_LOCAL_PORT: usize = 8 + 2;
const SFINFO_REMOTE_PORT: usize = 8 + 128 + 2;
/// The bytes of a subflow's `struct tcp_info` asked for: its first,
/// `tcpi_state`, is what counts.
const TCPINFO: usize = 8;
/// The subflows of a leg listed at most (one per lane, and the joins the
/// other end's guard refuses while they go).
const SUBFLOWS_MAX: usize = 32;
/// `TCP_ESTABLISHED`.
const TCP_ESTABLISHED: u8 = 1;
/// `SO_SNDBUFFORCE`, `SO_RCVBUFFORCE` (x86 and the generic ones).
const SO_SNDBUFFORCE: libc::c_int = 32;
const SO_RCVBUFFORCE: libc::c_int = 33;

/// A keepalive: idle, interval, count.
pub type Keepalive = (Duration, Duration, u32);
/// The keepalive of a leg (a dead peer shows within a minute; a warm leg in
/// the pool is idle).
pub const KEEPALIVE: Keepalive = (Duration::from_secs(30), Duration::from_secs(10), 3);
/// That of a warm leg at rest ([`super::leg`]: the peer answers the daemon's
/// probes). Every subflow of every warm leg sends it, from both ends: the
/// largest part of what a tunnel with lanes sends without a transfer.
pub const KEEPALIVE_REST: Keepalive = (Duration::from_secs(120), Duration::from_secs(10), 3);
/// After how long a rest the congestion control of a leg begins anew
/// ([`begin_rested`]): just before BBR takes the round trip it measured for
/// too old (10 s, `bbr_min_rtt_win_sec`).
pub const RESTED: Duration = Duration::from_secs(9);
/// What a path takes longer than the shortest round trip of a leg at least
/// where others keep a queue on it ([`outgrown`]): less is what the daemons
/// take to answer a probe.
const QUEUE: Duration = Duration::from_millis(10);

/// A new MPTCP socket of IPv4 (non-blocking, close on exec).
#[allow(unsafe_code)]
pub fn mptcp_socket() -> io::Result<OwnedFd> {
    // SAFETY: plain arguments; the result is checked.
    let fd = unsafe {
        libc::socket(
            libc::AF_INET,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            libc::IPPROTO_MPTCP,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` was just opened and is owned by nobody else.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Whether the kernel has the congestion control `cc`, set on a plain TCP
/// socket: that loads its module where it is one, and refuses a name the
/// kernel does not know. (A new MPTCP socket has no subflow yet: it takes
/// any name, and its subflows get it later without loading a module, or
/// keep the default where it is not there.)
#[allow(unsafe_code)]
pub fn probe_cc(cc: &str) -> io::Result<()> {
    // SAFETY: plain arguments; the result is checked.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` was just opened and is owned by nobody else.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    set_cc(&fd, cc)
}

/// The options of a leg's socket, set before it connects or listens (an
/// accepted socket inherits them): the congestion control of the leg
/// ([`wanderlan_core::relay::leg_cc`]), its
/// buffers ([`wanderlan_core::relay::leg_buffers`], forced past the box's
/// limits, as root can),
/// Nagle unless `nodelay`, the keepalive.
pub fn leg_options(fd: &impl AsRawFd, nodelay: bool) -> io::Result<()> {
    let fd = fd.as_raw_fd();
    let cc = wanderlan_core::relay::leg_cc();
    set_cc(&fd, cc)
        .map_err(|e| io::Error::new(e.kind(), format!("congestion control {cc}: {e}")))?;
    let (send, receive) = wanderlan_core::relay::leg_buffers();
    set_send_buffer(&fd, send)?;
    set_receive_buffer(&fd, receive)?;
    let on = libc::c_int::from(nodelay);
    set(fd, libc::IPPROTO_TCP, libc::TCP_NODELAY, &on)?;
    keepalive(&fd, KEEPALIVE)
}

/// Begins the congestion control of a leg anew on all its subflows: what BBR
/// took for the bandwidth of each is gone, and it starts as that of a new
/// connection (its windows stay; `reno` is in every kernel, for next to no
/// time).
pub fn begin_cc(fd: &impl AsRawFd) -> io::Result<()> {
    set_cc(fd, "reno")?;
    set_cc(fd, wanderlan_core::relay::leg_cc())
}

/// The congestion control of a socket (of a leg: of its first subflow).
#[cfg(test)]
#[allow(unsafe_code)]
pub fn cc(fd: &impl AsRawFd) -> io::Result<String> {
    // (`TCP_CA_NAME_MAX`.)
    let mut name = [0u8; 16];
    let mut len = name.len() as libc::socklen_t;
    // SAFETY: the kernel writes at most `len` bytes into `name`.
    let rc = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_CONGESTION,
            name.as_mut_ptr().cast(),
            &raw mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let end = name.iter().position(|b| *b == 0).unwrap_or(name.len());
    Ok(String::from_utf8_lossy(&name[..end]).into_owned())
}

/// The congestion control `cc` for a socket (a leg: for all its subflows).
/// The one it has already goes on as it is. (The kernel takes the name
/// without its NUL.)
pub fn set_cc(fd: &impl AsRawFd, cc: &str) -> io::Result<()> {
    set_bytes(
        fd.as_raw_fd(),
        libc::IPPROTO_TCP,
        libc::TCP_CONGESTION,
        cc.as_bytes(),
    )
}

/// A leg that waited in a pool for `rest` is about to send: from [`RESTED`]
/// on its congestion control begins anew ([`begin_cc`]); whether it did.
/// (With a round trip older than 10 s BBR sends four packets at a time until
/// it has another one, for 200 ms at least. The kernel spares a TCP
/// connection that comes from a pause, but not a subflow of MPTCP that ever
/// sent something: the one of the hello began every split with that.)
///
/// Not where the path takes far longer now (`path`, by the daemon's probes)
/// than the leg's shortest round trip ([`outgrown`]): there the kernel
/// measures it.
pub fn begin_rested(fd: &impl AsRawFd, rest: Duration, path: Option<Duration>) -> io::Result<bool> {
    if rest < RESTED || path.is_some_and(|path| outgrown(floor(fd), path)) {
        return Ok(false);
    }
    begin_cc(fd).map(|()| true)
}

/// The shortest round trip of the last minutes on any subflow of a leg.
pub fn floor(fd: &impl AsRawFd) -> Option<Duration> {
    let floors = paces(fd)?.into_iter().map(|p| p.floor);
    floors.filter(|f| !f.is_zero()).min()
}

/// Whether BBR would send too little where it began anew: it takes the
/// shortest round trip of the last minutes (`floor`) for that of now then,
/// for 10 s, and has two of those on the way at most, three at first. Where
/// the path takes longer than that (`path`), as beside an upload that keeps a
/// queue, it finds no more than what it began with. (With less of a queue the
/// new start costs nothing that shows, and the other way 0.2 s.)
fn outgrown(floor: Option<Duration>, path: Duration) -> bool {
    floor.is_some_and(|floor| path >= 2 * floor && path >= floor + QUEUE)
}

/// A buffer of a socket (`size` bytes as set; the kernel doubles it),
/// forced past the box's limits where this process may (`CAP_NET_ADMIN`),
/// else as far as they let it.
fn set_buffer(
    fd: libc::c_int,
    (force, plain): (libc::c_int, libc::c_int),
    size: u32,
) -> io::Result<()> {
    let bytes = libc::c_int::try_from(size).unwrap_or(libc::c_int::MAX);
    if set(fd, libc::SOL_SOCKET, force, &bytes).is_err() {
        set(fd, libc::SOL_SOCKET, plain, &bytes)?;
    }
    Ok(())
}

/// The send buffer of a leg (`size` bytes as set): at its start, and the
/// cap of its split later. On an MPTCP socket it bounds what the
/// connection holds that the peer has not acknowledged at its level, and
/// the kernel sets the same on every subflow, those that join later too
/// (6.12: `mptcp_sol_socket_sync_intval`, `sync_socket_options`).
pub fn set_send_buffer(fd: &impl AsRawFd, size: u32) -> io::Result<()> {
    set_buffer(fd.as_raw_fd(), (SO_SNDBUFFORCE, libc::SO_SNDBUF), size)
}

/// The receive buffer of a leg (`size` bytes as set): at its start, and its
/// share of the box's TCP memory later ([`super::memory`]). Its subflows
/// get it too, as with [`set_send_buffer`]; what a smaller one no longer
/// takes is not lost (the sender sends it again).
pub fn set_receive_buffer(fd: &impl AsRawFd, size: u32) -> io::Result<()> {
    set_buffer(fd.as_raw_fd(), (SO_RCVBUFFORCE, libc::SO_RCVBUF), size)
}

/// The receive buffer of a connection in the LAN (plain TCP; `size` bytes
/// as set), and its window up to all of it. Up to Linux 6.18 a buffer that
/// grows after the connection began gives no more window than the kernel
/// measured last (when the size of the segments changed): so the bound of
/// the window is raised with it (`TCP_WINDOW_CLAMP`, twice the buffer as
/// set, more than any window it gives; an MPTCP socket does not take it,
/// see [`super::splice`]).
#[allow(unsafe_code)]
pub fn set_lan_receive(fd: &impl AsRawFd, size: u32) -> io::Result<()> {
    set_buffer(fd.as_raw_fd(), (SO_RCVBUFFORCE, libc::SO_RCVBUF), size)?;
    let clamp = libc::c_int::try_from(size.saturating_mul(2)).unwrap_or(libc::c_int::MAX);
    let len =
        libc::socklen_t::try_from(std::mem::size_of::<libc::c_int>()).map_err(io::Error::other)?;
    // SAFETY: an open socket; `clamp` lives for the call and `len` is its
    // size.
    let rc = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_WINDOW_CLAMP,
            (&raw const clamp).cast(),
            len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The bytes a connection in the LAN takes at most beyond what its device
/// has room for ([`super::memory::lan_unsent`]; the kernel says it takes
/// more again from half of that on).
#[allow(unsafe_code)]
pub fn set_lan_unsent(fd: &impl AsRawFd, size: u32) -> io::Result<()> {
    let len = libc::socklen_t::try_from(std::mem::size_of::<u32>()).map_err(io::Error::other)?;
    // SAFETY: an open socket; `size` lives for the call and `len` is its
    // size.
    let rc = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_NOTSENT_LOWAT,
            (&raw const size).cast(),
            len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The bytes of the box's memory that what a socket received holds (the
/// first value of `SO_MEMINFO`), also what is not in order yet.
#[allow(unsafe_code)]
pub fn receive_memory(fd: &impl AsRawFd) -> Option<u32> {
    const SO_MEMINFO: libc::c_int = 55;
    let mut held: u32 = 0;
    let mut len = libc::socklen_t::try_from(std::mem::size_of::<u32>()).ok()?;
    // SAFETY: an open socket; `held` and `len` live for the call, `len` is
    // the size of `held`.
    let rc = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            SO_MEMINFO,
            (&raw mut held).cast(),
            &raw mut len,
        )
    };
    (rc == 0).then_some(held)
}

/// The bytes a connection took to send that the other end did not
/// acknowledge yet (`SIOCOUTQ`; of an MPTCP connection since Linux 5.17,
/// `None` before).
#[allow(unsafe_code)]
pub fn unacknowledged(fd: &impl AsRawFd) -> Option<u64> {
    let mut n: libc::c_int = 0;
    // SAFETY: an open socket; an int that lives for the call. (`SIOCOUTQ`
    // and `TIOCOUTQ` are the same number.)
    let rc = unsafe { libc::ioctl(fd.as_raw_fd(), libc::TIOCOUTQ, &raw mut n) };
    if rc == 0 { u64::try_from(n).ok() } else { None }
}

/// The keepalive of a leg, on all its subflows. On a running one whose last
/// packet is longer ago than the new idle time, the kernel asks the peer at
/// once (`tcp_sock_set_keepidle_locked`).
pub fn keepalive(fd: &impl AsRawFd, (idle, interval, count): Keepalive) -> io::Result<()> {
    let fd = fd.as_raw_fd();
    let secs = |d: Duration| libc::c_int::try_from(d.as_secs()).unwrap_or(libc::c_int::MAX);
    let on: libc::c_int = 1;
    set(fd, libc::SOL_SOCKET, libc::SO_KEEPALIVE, &on)?;
    set(fd, libc::IPPROTO_TCP, libc::TCP_KEEPIDLE, &secs(idle))?;
    set(fd, libc::IPPROTO_TCP, libc::TCP_KEEPINTVL, &secs(interval))?;
    let count = libc::c_int::try_from(count).unwrap_or(libc::c_int::MAX);
    set(fd, libc::IPPROTO_TCP, libc::TCP_KEEPCNT, &count)
}

/// The options of a socket of a split ([`relay::split_opts`]): each is
/// tried; the first the kernel refused is the error.
pub fn split_options(fd: &impl AsRawFd, o: SplitOpts) -> io::Result<()> {
    let fd = fd.as_raw_fd();
    let secs = |s: u32| libc::c_int::try_from(s).unwrap_or(libc::c_int::MAX);
    let (idle, interval, count) = o.keepalive;
    let results = [
        set(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_NODELAY,
            &libc::c_int::from(o.nodelay),
        ),
        set(fd, libc::SOL_SOCKET, libc::SO_KEEPALIVE, &1 as &libc::c_int),
        set(fd, libc::IPPROTO_TCP, libc::TCP_KEEPIDLE, &secs(idle)),
        set(fd, libc::IPPROTO_TCP, libc::TCP_KEEPINTVL, &secs(interval)),
        set(fd, libc::IPPROTO_TCP, libc::TCP_KEEPCNT, &secs(count)),
    ];
    if o.linger0 {
        reset_on_close(&fd);
    }
    results.into_iter().collect()
}

/// Closes with a reset (`SO_LINGER` 0): a leg that a split gave up on, a
/// peer the listener does not take.
pub fn reset_on_close(fd: &impl AsRawFd) {
    let linger = libc::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    let _ = set(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_LINGER, &linger);
}

/// `setsockopt` with bytes.
#[allow(unsafe_code)]
fn set_bytes(
    fd: libc::c_int,
    level: libc::c_int,
    name: libc::c_int,
    value: &[u8],
) -> io::Result<()> {
    let len = libc::socklen_t::try_from(value.len())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    // SAFETY: `fd` is an open socket of the caller; `value` lives for the
    // call and `len` is its length.
    let rc = unsafe { libc::setsockopt(fd, level, name, value.as_ptr().cast(), len) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// A socket of `fd` for tokio.
fn tokio_socket(fd: OwnedFd) -> TcpSocket {
    TcpSocket::from_std_stream(std::net::TcpStream::from(fd))
}

/// Connects a new leg to `to` (its options set first).
pub async fn connect(to: SocketAddrV4, nodelay: bool) -> io::Result<TcpStream> {
    let fd = mptcp_socket()?;
    leg_options(&fd, nodelay)?;
    tokio_socket(fd).connect(to.into()).await
}

/// The listener of the legs on `at` (its options set first: the legs it
/// accepts inherit them).
pub fn listen(at: SocketAddrV4, nodelay: bool) -> io::Result<TcpListener> {
    let fd = mptcp_socket()?;
    leg_options(&fd, nodelay)?;
    let socket = tokio_socket(fd);
    socket.set_reuseaddr(true)?;
    socket.bind(at.into())?;
    socket.listen(64)
}

/// The socket still stands: nothing to read (a warm leg's peer sends
/// nothing before a split), no end, no error.
#[allow(unsafe_code)]
pub fn alive(fd: &impl AsRawFd) -> bool {
    let mut p = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN | libc::POLLRDHUP,
        revents: 0,
    };
    // SAFETY: one `pollfd` that lives for the call; no wait.
    let n = unsafe { libc::poll(&raw mut p, 1, 0) };
    n == 0
}

/// Waits up to `wait` until `fd` is readable (a listener: a connection to
/// accept); false after the wait, or on an error of the wait.
#[allow(unsafe_code)]
pub fn readable_within(fd: &impl AsRawFd, wait: Duration) -> bool {
    let mut p = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let ms = libc::c_int::try_from(wait.as_millis()).unwrap_or(libc::c_int::MAX);
    // SAFETY: one `pollfd` that lives for the call.
    let n = unsafe { libc::poll(&raw mut p, 1, ms) };
    n > 0
}

/// Ends a leg at once: `connect(AF_UNSPEC)` disconnects it, which sends
/// the MPTCP fast close (a reset of every subflow) on every kernel the
/// relay runs on (a close with `SO_LINGER` {1, 0} does so only from 6.12.88
/// and 7.1 on, before that a leg without unread data ends with a
/// `DATA_FIN`, which the other box takes for a clean end). Then closed
/// with `SO_LINGER` {1, 0} as well. A plain TCP socket resets the same way.
#[allow(unsafe_code)]
pub fn abort(fd: &impl AsRawFd) {
    reset_on_close(fd);
    // SAFETY: a sockaddr of the size given that lives for the call.
    unsafe {
        let mut sa: libc::sockaddr = std::mem::zeroed();
        sa.sa_family = libc::AF_UNSPEC as libc::sa_family_t;
        libc::connect(
            fd.as_raw_fd(),
            &raw const sa,
            std::mem::size_of::<libc::sockaddr>() as libc::socklen_t,
        );
    }
}

/// What `MPTCP_INFO` tells of a connection: its subflows beyond the first
/// and its token; `None` where it fell back to TCP or the kernel does not
/// tell.
#[allow(unsafe_code)]
pub fn info(fd: &impl AsRawFd) -> Option<(u8, u32)> {
    // struct mptcp_info: subflows (u8), add_addr_signal, add_addr_accepted,
    // subflows_max, flags (u32), token (u32), ...
    let mut b = [0u8; 64];
    let mut len = libc::socklen_t::try_from(b.len()).ok()?;
    // SAFETY: the socket is open; `b` and `len` live for the call and `len`
    // is the size of `b`.
    let rc = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            SOL_MPTCP,
            MPTCP_INFO,
            b.as_mut_ptr().cast(),
            &raw mut len,
        )
    };
    // (A connection that fell back answers with nothing.)
    if rc != 0 || len < 12 {
        return None;
    }
    let token = u32::from_ne_bytes([b[8], b[9], b[10], b[11]]);
    Some((b[0], token))
}

/// One subflow of a leg as the kernel lists it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LegSubflow {
    /// Its port at this box and at the other.
    pub local: u16,
    pub remote: u16,
    /// It is established (`TCP_ESTABLISHED`): not a join still on its way
    /// or one the other end refused.
    pub established: bool,
}

/// The subflows of a leg now: `MPTCP_FULL_INFO` lists each with its
/// addresses and `tcp_info` in one pass under the connection's lock (the
/// ports and the states belong together). A leg that fell back to TCP (it
/// answers no option of `SOL_MPTCP`) is its one connection. `None`: the
/// kernel does not tell.
#[allow(unsafe_code)]
pub fn subflows(stream: &TcpStream) -> Option<Vec<LegSubflow>> {
    let mut sfinfo = vec![0u8; SUBFLOWS_MAX * SFINFO];
    let mut tcpinfo = vec![0u8; SUBFLOWS_MAX * TCPINFO];
    let mut head = [0u8; FULL_INFO];
    let put32 = |b: &mut [u8], at: usize, v: usize| {
        b[at..at + 4].copy_from_slice(&u32::try_from(v).unwrap_or(0).to_ne_bytes());
    };
    put32(&mut head, 4, TCPINFO);
    put32(&mut head, 12, SFINFO);
    put32(&mut head, 20, SUBFLOWS_MAX);
    head[24..32].copy_from_slice(&(sfinfo.as_mut_ptr() as u64).to_ne_bytes());
    head[32..40].copy_from_slice(&(tcpinfo.as_mut_ptr() as u64).to_ne_bytes());
    let mut len = libc::socklen_t::try_from(FULL_INFO).ok()?;
    // SAFETY: the socket is open; `head` and `len` live for the call and
    // `len` is the size of `head`; the arrays `head` points to live for the
    // call and hold `SUBFLOWS_MAX` entries of the sizes `head` gives.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            SOL_MPTCP,
            MPTCP_FULL_INFO,
            head.as_mut_ptr().cast(),
            &raw mut len,
        )
    };
    if rc != 0 {
        // (Where it fell back, `MPTCP_INFO` is refused the same way.)
        let e = io::Error::last_os_error();
        if e.raw_os_error() != Some(libc::EOPNOTSUPP) || info(stream).is_some() {
            return None;
        }
        return Some(vec![LegSubflow {
            local: stream.local_addr().ok()?.port(),
            remote: stream.peer_addr().ok()?.port(),
            established: true,
        }]);
    }
    let u32_at =
        |at: usize| usize::try_from(u32::from_ne_bytes(head[at..at + 4].try_into().ok()?)).ok();
    let (tcp_size, sf_size, n) = (u32_at(4)?, u32_at(12)?, u32_at(16)?);
    // (More than there was room for: some are not listed.)
    if n > SUBFLOWS_MAX
        || !(1..=TCPINFO).contains(&tcp_size)
        || !(SFINFO_REMOTE_PORT + 2..=SFINFO).contains(&sf_size)
    {
        return None;
    }
    let port = |b: &[u8], at: usize| u16::from_be_bytes([b[at], b[at + 1]]);
    Some(
        (0..n)
            .map(|i| {
                let sf = &sfinfo[i * sf_size..];
                LegSubflow {
                    local: port(sf, SFINFO_LOCAL_PORT),
                    remote: port(sf, SFINFO_REMOTE_PORT),
                    established: tcpinfo[i * tcp_size] == TCP_ESTABLISHED,
                }
            })
            .collect(),
    )
}

/// The subflows of a leg as [`super::held`] looks at them. `None`: it fell
/// back to TCP, or the kernel does not tell.
#[allow(unsafe_code)]
pub fn paces(fd: &impl AsRawFd) -> Option<Vec<super::held::Pace>> {
    // (tcp_info: tcpi_snd_mss at 16, tcpi_unacked at 24, tcpi_rtt, µs, at 68,
    // tcpi_total_retrans, segments, at 100, tcpi_pacing_rate at 104,
    // tcpi_bytes_acked at 120, tcpi_notsent_bytes at 144, tcpi_min_rtt, µs, at
    // 148.)
    const INFO: usize = 152;
    let mut sfinfo = [0u8; SUBFLOWS_MAX * SFINFO];
    let mut tcpinfo = [0u8; SUBFLOWS_MAX * INFO];
    let mut head = [0u8; FULL_INFO];
    let put32 = |b: &mut [u8], at: usize, v: usize| {
        b[at..at + 4].copy_from_slice(&u32::try_from(v).unwrap_or(0).to_ne_bytes());
    };
    put32(&mut head, 4, INFO);
    put32(&mut head, 12, SFINFO);
    put32(&mut head, 20, SUBFLOWS_MAX);
    head[24..32].copy_from_slice(&(sfinfo.as_mut_ptr() as u64).to_ne_bytes());
    head[32..40].copy_from_slice(&(tcpinfo.as_mut_ptr() as u64).to_ne_bytes());
    let mut len = libc::socklen_t::try_from(FULL_INFO).ok()?;
    // SAFETY: the socket is open; `head` and `len` live for the call and
    // `len` is the size of `head`; the arrays `head` points to live for the
    // call and hold `SUBFLOWS_MAX` entries of the sizes `head` gives.
    let rc = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            SOL_MPTCP,
            MPTCP_FULL_INFO,
            head.as_mut_ptr().cast(),
            &raw mut len,
        )
    };
    if rc != 0 {
        return None;
    }
    let field = |b: &[u8], at: usize| Some(u32::from_ne_bytes(b.get(at..at + 4)?.try_into().ok()?));
    let long = |b: &[u8], at: usize| Some(u64::from_ne_bytes(b.get(at..at + 8)?.try_into().ok()?));
    let port = |b: &[u8], at: usize| Some(u16::from_be_bytes(b.get(at..at + 2)?.try_into().ok()?));
    let size = |at: usize| usize::try_from(field(&head, at)?).ok();
    let (tcp_size, sf_size, n) = (size(4)?, size(12)?, size(16)?.min(SUBFLOWS_MAX));
    (0..n)
        .map(|i| (&tcpinfo[i * tcp_size..], &sfinfo[i * sf_size..]))
        .filter(|(tcp, _)| tcp.first() == Some(&TCP_ESTABLISHED))
        .map(|(tcp, sf)| {
            Some(super::held::Pace {
                ports: (port(sf, SFINFO_LOCAL_PORT)?, port(sf, SFINFO_REMOTE_PORT)?),
                rate: long(tcp, 104)?,
                acked: long(tcp, 120)?,
                again: u64::from(field(tcp, 100)?) * u64::from(field(tcp, 16)?),
                sends: field(tcp, 24)? > 0 || field(tcp, 144)? > 0,
                unsent: u64::from(field(tcp, 144)?),
                rtt: Duration::from_micros(u64::from(field(tcp, 68)?)),
                floor: Duration::from_micros(u64::from(field(tcp, 148)?)),
            })
        })
        .collect()
}

/// The window the other end of a leg offers ([`peer_window`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Window {
    /// How much more it takes now (bytes).
    pub bytes: u32,
    /// Where that ends, as a number of the connection's sequence: an end
    /// that was offered stays, also where the other end has less room since.
    /// `None` where the leg fell back to TCP.
    pub end: Option<u64>,
    /// The least round trip of its subflows so far (`tcpi_min_rtt`), where
    /// the kernel knows one.
    pub floor: Option<Duration>,
}

impl Window {
    /// Whether it ends more than `by` bytes later than at `end`: the other
    /// end offered more since.
    pub fn moved(&self, end: u64, by: u64) -> bool {
        self.end
            .is_some_and(|now| (by + 1..1 << 63).contains(&now.wrapping_sub(end)))
    }
}

/// The window the other end of a leg offers now: `tcpi_snd_wnd` of the
/// established subflow that got an acknowledgement last (an MPTCP subflow
/// carries the window of the whole connection; one that had none for a
/// while still has the window of then), or of the connection where it fell
/// back to TCP. `None`: the kernel does not tell (before 5.4, or no
/// subflow).
#[allow(unsafe_code)]
pub fn peer_window(fd: &impl AsRawFd) -> Option<Window> {
    // (tcp_info up to tcpi_snd_wnd, at 228; tcpi_last_ack_recv, ms, at 56;
    // tcpi_min_rtt, µs, at 148.)
    const WND_AT: usize = 228;
    const FLOOR_AT: usize = 148;
    const WND_INFO: usize = WND_AT + 4;
    const ACK_AT: usize = 56;
    // (mptcp_info after the head, up to its mptcpi_snd_una, at 24.)
    const UNA_AT: usize = FULL_INFO + 24;
    const HEAD: usize = UNA_AT + 8;
    let fd = fd.as_raw_fd();
    let mut sfinfo = [0u8; SUBFLOWS_MAX * SFINFO];
    let mut tcpinfo = [0u8; SUBFLOWS_MAX * WND_INFO];
    let mut head = [0u8; HEAD];
    let put32 = |b: &mut [u8], at: usize, v: usize| {
        b[at..at + 4].copy_from_slice(&u32::try_from(v).unwrap_or(0).to_ne_bytes());
    };
    put32(&mut head, 4, WND_INFO);
    put32(&mut head, 12, SFINFO);
    put32(&mut head, 20, SUBFLOWS_MAX);
    head[24..32].copy_from_slice(&(sfinfo.as_mut_ptr() as u64).to_ne_bytes());
    head[32..40].copy_from_slice(&(tcpinfo.as_mut_ptr() as u64).to_ne_bytes());
    let mut len = libc::socklen_t::try_from(HEAD).ok()?;
    // SAFETY: the socket is open; `head` and `len` live for the call and
    // `len` is the size of `head`; the arrays `head` points to live for the
    // call and hold `SUBFLOWS_MAX` entries of the sizes `head` gives.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            SOL_MPTCP,
            MPTCP_FULL_INFO,
            head.as_mut_ptr().cast(),
            &raw mut len,
        )
    };
    let field = |info: &[u8], at: usize| -> Option<u32> {
        Some(u32::from_ne_bytes(info.get(at..at + 4)?.try_into().ok()?))
    };
    // (0 and all ones: none measured yet.)
    let floor = |info: &[u8]| {
        field(info, FLOOR_AT)
            .filter(|us| !matches!(*us, 0 | u32::MAX))
            .map(|us| Duration::from_micros(u64::from(us)))
    };
    if rc != 0 {
        // A connection that fell back to TCP: its own.
        let mut info = [0u8; WND_INFO];
        let mut len = libc::socklen_t::try_from(WND_INFO).ok()?;
        // SAFETY: the socket is open; `info` and `len` live for the call and
        // `len` is the size of `info`.
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_INFO,
                info.as_mut_ptr().cast(),
                &raw mut len,
            )
        };
        return (rc == 0 && usize::try_from(len).ok()? >= WND_INFO)
            .then(|| field(&info, WND_AT))
            .flatten()
            .map(|bytes| Window {
                bytes,
                end: None,
                floor: floor(&info),
            });
    }
    let u32_at =
        |at: usize| usize::try_from(u32::from_ne_bytes(head[at..at + 4].try_into().ok()?)).ok();
    let (size, n) = (u32_at(4)?, u32_at(16)?.min(SUBFLOWS_MAX));
    if size < WND_INFO {
        return None;
    }
    // (Of several within the same tick the smallest: the window of one that
    // is behind, with what was acknowledged since, would end too late.)
    let subflows = || {
        (0..n)
            .map(|i| &tcpinfo[i * size..(i + 1) * size])
            .filter(|info| info[0] == TCP_ESTABLISHED)
    };
    let bytes = subflows()
        .filter_map(|info| Some((field(info, ACK_AT)?, field(info, WND_AT)?)))
        .min()?
        .1;
    let una = usize::try_from(len).is_ok_and(|len| len >= HEAD);
    let una = una
        .then(|| head[UNA_AT..HEAD].try_into().ok().map(u64::from_ne_bytes))
        .flatten();
    Some(Window {
        bytes,
        end: una.map(|una| una.wrapping_add(u64::from(bytes))),
        floor: subflows().filter_map(floor).min(),
    })
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr};

    use super::*;

    /// The probe takes a congestion control every kernel has, and refuses
    /// one no kernel has.
    #[test]
    fn the_probe_knows_the_kernels_congestion_controls() {
        assert!(probe_cc("cubic").is_ok() || probe_cc("reno").is_ok());
        assert!(probe_cc("nosuchcc").is_err());
    }

    /// The idle time of the keepalive of `fd` (s), as the kernel has it.
    #[allow(unsafe_code)]
    fn idle_time(fd: &impl AsRawFd) -> u64 {
        let mut secs: libc::c_int = 0;
        let mut len = size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: the kernel writes at most `len` bytes into `secs`.
        let rc = unsafe {
            libc::getsockopt(
                fd.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_KEEPIDLE,
                (&raw mut secs).cast(),
                &raw mut len,
            )
        };
        assert_eq!(rc, 0, "{}", io::Error::last_os_error());
        u64::try_from(secs).unwrap()
    }

    /// The keepalive of a running leg changes ([`keepalive`]): the kernel
    /// has the idle time asked for. (Skipped where it has no MPTCP.)
    #[tokio::test]
    async fn a_running_leg_takes_another_keepalive() {
        let Ok(fd) = mptcp_socket() else {
            eprintln!("no MPTCP socket: skipped");
            return;
        };
        let listener = tokio_socket(fd);
        listener
            .bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .unwrap();
        let listener = listener.listen(4).unwrap();
        let client = tokio_socket(mptcp_socket().unwrap())
            .connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        for ka in [KEEPALIVE, KEEPALIVE_REST, KEEPALIVE] {
            keepalive(&client, ka).unwrap();
            assert_eq!(idle_time(&client), ka.0.as_secs());
        }
    }

    /// The gain BBR has for the window of the first subflow of `leg`, in
    /// 256ths (`struct tcp_bbr_info`): one while it sends four packets at a
    /// time for a new round trip, else two and more.
    #[allow(unsafe_code)]
    fn window_gain(leg: &TcpStream) -> u32 {
        let mut info = [0u32; 5];
        let mut len = size_of_val(&info) as libc::socklen_t;
        // SAFETY: the kernel writes at most `len` bytes into `info`.
        let rc = unsafe {
            libc::getsockopt(
                leg.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_CC_INFO,
                info.as_mut_ptr().cast(),
                &raw mut len,
            )
        };
        assert_eq!(rc, 0, "{}", io::Error::last_os_error());
        assert_eq!(len as usize, size_of_val(&info), "no BBR");
        info[4]
    }

    /// A path that takes a little longer than a leg's shortest round trip
    /// keeps the new start, also in a LAN, where the daemons take longer to
    /// answer than the path; one with a queue of another upload does not.
    #[test]
    fn only_a_queue_outgrows_a_leg() {
        let ms = Duration::from_millis;
        for (floor, path, is) in [
            (28, 30, false),
            (28, 55, false),
            (28, 56, true),
            (28, 198, true),
            (1, 3, false),
            (1, 10, false),
            (1, 11, true),
            (200, 399, false),
            (200, 400, true),
        ] {
            assert_eq!(outgrown(Some(ms(floor)), ms(path)), is, "{floor} {path}");
        }
        assert!(!outgrown(None, ms(1000)));
    }

    /// A leg that rested for longer than BBR trusts a round trip sends as
    /// much as it may from its first packet on, at either end. (Skipped where
    /// the kernel has no MPTCP or no BBR.)
    #[tokio::test]
    async fn a_leg_that_rested_sends_at_once() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        const BLOCK: usize = 64 << 10;
        let (Ok(fd), Ok(())) = (mptcp_socket(), probe_cc("bbr")) else {
            eprintln!("no MPTCP socket or no BBR: skipped");
            return;
        };
        // (For the legs of the other tests here, too: the kernel has it.)
        wanderlan_core::relay::set_leg_cc("bbr".into());
        leg_options(&fd, false).unwrap();
        let listener = tokio_socket(fd);
        listener
            .bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .unwrap();
        let listener = listener.listen(4).unwrap();
        let SocketAddr::V4(at) = listener.local_addr().unwrap() else {
            unreachable!()
        };
        let mut dialed = connect(at, false).await.unwrap();
        let (mut accepted, _) = listener.accept().await.unwrap();
        // (The hello and its answer: the kernel spares an end that never
        // sent anything.)
        let mut hello = [0; 2];
        dialed.write_all(b"hi").await.unwrap();
        accepted.read_exact(&mut hello).await.unwrap();
        accepted.write_all(b"ok").await.unwrap();
        dialed.read_exact(&mut hello).await.unwrap();
        let rest = Duration::from_millis(10_500);
        tokio::time::sleep(rest).await;
        let (mut gains, mut ends) = (Vec::new(), [accepted, dialed]);
        for _ in 0..2 {
            let [sends, reads] = &mut ends;
            // (Not on a path that takes far longer by now.)
            assert!(!begin_rested(sends, rest, Some(rest)).unwrap());
            assert!(begin_rested(sends, rest, Some(Duration::ZERO)).unwrap());
            let (block, mut b) = (vec![0; BLOCK], vec![0; BLOCK]);
            let mut lowest = u32::MAX;
            let began = tokio::time::Instant::now();
            while began.elapsed() < Duration::from_millis(100) {
                let (sent, read) = tokio::join!(sends.write_all(&block), reads.read_exact(&mut b));
                sent.and(read.map(drop)).unwrap();
                lowest = lowest.min(window_gain(sends));
            }
            gains.push(lowest);
            ends.reverse();
        }
        assert!(gains.iter().all(|gain| *gain >= 512), "{gains:?}");
    }

    /// What a leg holds is what the other end did not take yet: all that
    /// goes beyond the other end's buffer, and nothing once it read it.
    /// (Skipped where the kernel has no MPTCP.)
    #[tokio::test]
    async fn the_bytes_a_leg_holds_are_those_the_other_end_did_not_get() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        const ALL: usize = 1 << 20;
        let Ok(fd) = mptcp_socket() else {
            eprintln!("no MPTCP socket: skipped");
            return;
        };
        let listener = tokio_socket(fd);
        set_receive_buffer(&listener, 64 << 10).unwrap();
        listener
            .bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .unwrap();
        let listener = listener.listen(4).unwrap();
        let mut client = tokio_socket(mptcp_socket().unwrap())
            .connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        set_send_buffer(&client, 2 << 20).unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        assert_eq!(unacknowledged(&client), Some(0));
        client.write_all(&vec![0; ALL]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let holds = unacknowledged(&client).unwrap();
        assert!(
            holds > ALL as u64 / 2 && holds < ALL as u64,
            "{holds} of {ALL}"
        );
        server.read_exact(&mut vec![0; ALL]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(unacknowledged(&client), Some(0));
    }

    /// The end of the window the other end offers moves only once it took
    /// something; what is sent makes the window less, not its end earlier.
    /// (Skipped where the kernel has no MPTCP.)
    #[tokio::test]
    async fn the_window_offered_ends_later_once_something_was_taken() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        const FIRST: usize = 64 << 10;
        let Ok(fd) = mptcp_socket() else {
            eprintln!("no MPTCP socket: skipped");
            return;
        };
        let listener = tokio_socket(fd);
        listener
            .bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .unwrap();
        let listener = listener.listen(4).unwrap();
        let mut client = tokio_socket(mptcp_socket().unwrap())
            .connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        let mut buf = vec![0; FIRST];
        // (Both ends know each other's key.)
        client.write_all(&buf[..1]).await.unwrap();
        server.read_exact(&mut buf[..1]).await.unwrap();
        server.write_all(&buf[..1]).await.unwrap();
        client.read_exact(&mut buf[..1]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let before = peer_window(&client).unwrap();
        assert!(before.bytes > 0);
        let Some(end) = before.end else {
            eprintln!("the connection fell back to TCP: skipped");
            return;
        };
        assert!(!before.moved(end, 0));
        for _ in 0..20 {
            client.write_all(&buf).await.unwrap();
            server.read_exact(&mut buf).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        let after = peer_window(&client).unwrap();
        assert!(after.moved(end, 0), "{before:?}, {after:?}");
        assert!(
            after.floor.is_some_and(|f| f < Duration::from_secs(1)),
            "{after:?}"
        );
        assert!(!before.moved(after.end.unwrap(), 0));
    }

    #[test]
    fn a_window_moved_only_where_it_ends_later() {
        let w = |end| Window {
            bytes: 5,
            end,
            floor: None,
        };
        assert!(w(Some(7)).moved(6, 0) && !w(Some(7)).moved(7, 0));
        assert!(!w(Some(6)).moved(7, 0));
        assert!(w(Some(17)).moved(7, 9) && !w(Some(17)).moved(7, 10));
        assert!(w(Some(3)).moved(u64::MAX - 3, 0), "the sequence wraps");
        assert!(!w(None).moved(0, 0));
    }

    /// An MPTCP connection on the loopback lists its one subflow at both
    /// ends, established, with the ports of the connection: the layout of
    /// `MPTCP_FULL_INFO` as the running kernel has it. (Skipped where the
    /// kernel has no MPTCP.)
    #[tokio::test]
    async fn a_connection_lists_its_one_subflow_at_both_ends() {
        let Ok(fd) = mptcp_socket() else {
            eprintln!("no MPTCP socket: skipped");
            return;
        };
        let listener = tokio_socket(fd);
        listener
            .bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .unwrap();
        let listener = listener.listen(4).unwrap();
        let at = listener.local_addr().unwrap();
        let client = tokio_socket(mptcp_socket().unwrap())
            .connect(at)
            .await
            .unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let port = client.local_addr().unwrap().port();
        assert_eq!(
            subflows(&client),
            Some(vec![LegSubflow {
                local: port,
                remote: at.port(),
                established: true,
            }])
        );
        assert_eq!(
            subflows(&server),
            Some(vec![LegSubflow {
                local: at.port(),
                remote: port,
                established: true,
            }])
        );
    }
}
