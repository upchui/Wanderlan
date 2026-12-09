//! The sockets of the relay's legs: MPTCP (`IPPROTO_MPTCP`) through libc,
//! handed to tokio as TCP sockets (the calls are the same), with the
//! options of a leg.

use std::io;
use std::net::SocketAddrV4;
use std::os::fd::{AsRawFd, FromRawFd as _, OwnedFd};
use std::time::Duration;

use tokio::net::{TcpListener, TcpSocket, TcpStream};
use wanderlan_core::relay::{LEG_BUFFER, LEG_CC, SplitOpts};

use crate::sockopt::set;

/// `SOL_MPTCP`, `MPTCP_INFO`.
const SOL_MPTCP: libc::c_int = 284;
const MPTCP_INFO: libc::c_int = 1;
/// `SO_SNDBUFFORCE`, `SO_RCVBUFFORCE` (x86 and the generic ones).
const SO_SNDBUFFORCE: libc::c_int = 32;
const SO_RCVBUFFORCE: libc::c_int = 33;

/// The keepalive of a leg: idle, interval, count (a dead peer shows within
/// a minute; a warm leg in the pool is idle).
pub const KEEPALIVE: (Duration, Duration, u32) =
    (Duration::from_secs(30), Duration::from_secs(10), 3);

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

/// The options of a leg's socket, set before it connects or listens (an
/// accepted socket inherits them): the congestion control of the leg, its
/// buffers ([`LEG_BUFFER`], forced past the box's limits, as root can),
/// Nagle unless `nodelay`, the keepalive.
pub fn leg_options(fd: &impl AsRawFd, nodelay: bool) -> io::Result<()> {
    let fd = fd.as_raw_fd();
    let cc = LEG_CC.as_bytes();
    // (`TCP_CONGESTION` takes the name without its NUL.)
    set_bytes(fd, libc::IPPROTO_TCP, libc::TCP_CONGESTION, cc)
        .map_err(|e| io::Error::new(e.kind(), format!("congestion control {LEG_CC}: {e}")))?;
    let bytes = libc::c_int::try_from(LEG_BUFFER).unwrap_or(libc::c_int::MAX);
    for (force, plain) in [
        (SO_SNDBUFFORCE, libc::SO_SNDBUF),
        (SO_RCVBUFFORCE, libc::SO_RCVBUF),
    ] {
        if set(fd, libc::SOL_SOCKET, force, &bytes).is_err() {
            set(fd, libc::SOL_SOCKET, plain, &bytes)?;
        }
    }
    let on = libc::c_int::from(nodelay);
    set(fd, libc::IPPROTO_TCP, libc::TCP_NODELAY, &on)?;
    keepalive(fd)
}

/// The keepalive of [`KEEPALIVE`].
fn keepalive(fd: libc::c_int) -> io::Result<()> {
    let (idle, interval, count) = KEEPALIVE;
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
    let mut results = vec![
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
    if let Some(ms) = o.user_timeout_ms {
        results.push(set(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_USER_TIMEOUT,
            &(ms as libc::c_uint),
        ));
    }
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
