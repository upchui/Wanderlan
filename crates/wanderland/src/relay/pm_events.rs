//! The events of MPTCP's path manager (generic netlink, family `mptcp_pm`,
//! its multicast group of events): a thread waits for them and wakes the
//! splits that wait for a leg ([`super::leg::Legs::take`]) at each one, so
//! that a split looks at the legs' subflows as a join comes in, not at its
//! next look. The events are not read further: any of them (of any MPTCP
//! connection of the box: a connection or a subflow established or
//! closed, an announcement) is a reason to look again.

use std::io;
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::sync::Weak;

use tokio::sync::Notify;

/// A generic netlink socket of the multicast group `group` (it waits a
/// second at most for an event, see [`run`]).
#[allow(unsafe_code)]
pub fn subscribe(group: u32) -> io::Result<OwnedFd> {
    // SAFETY: plain arguments; the result is checked.
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_GENERIC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: just opened, owned by nobody else.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    // (Bound to a port of its own: the kernel sends its multicasts as port
    // 0 and skips a socket of that port.)
    // SAFETY: a zeroed address is valid; the family is set below.
    let mut at: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    at.nl_family = libc::sa_family_t::try_from(libc::AF_NETLINK)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let len = libc::socklen_t::try_from(std::mem::size_of::<libc::sockaddr_nl>())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    // SAFETY: an open socket; the address lives for the call, `len` is its
    // size.
    if unsafe { libc::bind(fd.as_raw_fd(), (&raw const at).cast(), len) } < 0 {
        return Err(io::Error::last_os_error());
    }
    crate::sockopt::set(
        fd.as_raw_fd(),
        libc::SOL_NETLINK,
        libc::NETLINK_ADD_MEMBERSHIP,
        &group,
    )?;
    let second = libc::timeval {
        tv_sec: 1,
        tv_usec: 0,
    };
    crate::sockopt::set(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVTIMEO, &second)?;
    Ok(fd)
}

/// Wakes every waiter of `changed` at each event on `fd` (and where the
/// socket lost some, `ENOBUFS`), until `changed` is gone (the legs ended,
/// looked at once a second); an error of the socket ends it.
#[allow(unsafe_code)]
pub fn run(fd: &OwnedFd, changed: &Weak<Notify>) -> io::Result<()> {
    let mut buf = vec![0u8; 16 << 10];
    loop {
        // SAFETY: an open socket; `buf` lives for the call, with its length.
        let n = unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
        let Some(changed) = changed.upgrade() else {
            return Ok(());
        };
        if n >= 0 {
            changed.notify_waiters();
            continue;
        }
        let e = io::Error::last_os_error();
        match e.kind() {
            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted => {}
            _ if e.raw_os_error() == Some(libc::ENOBUFS) => changed.notify_waiters(),
            _ => return Err(e),
        }
    }
}
