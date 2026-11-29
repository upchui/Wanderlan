//! Socket options not exposed by the standard library.

use std::io;
use std::os::fd::AsRawFd;

/// Sets `IP_MTU_DISCOVER = IP_PMTUDISC_PROBE`: packets are sent with the DF
/// bit set and the cached path MTU is ignored, so probes larger than the
/// path are lost instead of being fragmented or rejected locally.
#[allow(unsafe_code)]
pub fn set_pmtudisc_probe(socket: &impl AsRawFd) -> io::Result<()> {
    let value: libc::c_int = libc::IP_PMTUDISC_PROBE;
    let len = libc::socklen_t::try_from(std::mem::size_of::<libc::c_int>())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    // SAFETY: the file descriptor is a valid, open socket owned by the
    // caller; the option value points to a c_int that lives for the duration
    // of the call and `len` is its exact size.
    let rc = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_IP,
            libc::IP_MTU_DISCOVER,
            (&raw const value).cast::<libc::c_void>(),
            len,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// The index of interface `name` (0: none such).
#[allow(unsafe_code)]
pub fn ifindex(name: &str) -> u32 {
    let Ok(name) = std::ffi::CString::new(name) else {
        return 0;
    };
    // SAFETY: `name` is a valid NUL-terminated string for the call.
    unsafe { libc::if_nametoindex(name.as_ptr()) }
}

/// `setsockopt` with a plain value.
#[allow(unsafe_code)]
fn set<T>(fd: libc::c_int, level: libc::c_int, name: libc::c_int, value: &T) -> io::Result<()> {
    let len = libc::socklen_t::try_from(std::mem::size_of::<T>())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    // SAFETY: `fd` is an open socket of the caller; `value` points to a `T`
    // that lives for the call and `len` is its size.
    let rc = unsafe { libc::setsockopt(fd, level, name, std::ptr::from_ref(value).cast(), len) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// A socket on port `port` of every address, that only sees what comes in
/// at interface `dev` and sends out of it (`SO_BINDTODEVICE`), with mark
/// `mark` (its answers take the routes of that mark); several of them may
/// share the port on other interfaces. TCP: listening.
#[allow(unsafe_code)]
pub fn bound_socket(
    tcp: bool,
    port: u16,
    dev: &str,
    mark: Option<u32>,
) -> io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::FromRawFd as _;
    let kind = if tcp {
        libc::SOCK_STREAM
    } else {
        libc::SOCK_DGRAM
    };
    // SAFETY: plain socket creation; the result is checked.
    let fd = unsafe {
        libc::socket(
            libc::AF_INET,
            kind | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` was just created and is owned by nobody else.
    let owned = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) };
    let one: libc::c_int = 1;
    set(fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, &one)?;
    let mut name = dev.as_bytes().to_vec();
    name.push(0);
    let len = libc::socklen_t::try_from(name.len())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    // SAFETY: `name` is a NUL-terminated interface name that lives for the
    // call; `len` is its length.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            name.as_ptr().cast(),
            len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if let Some(mark) = mark {
        set(fd, libc::SOL_SOCKET, libc::SO_MARK, &mark)?;
    }
    let addr = libc::sockaddr_in {
        sin_family: libc::sa_family_t::try_from(libc::AF_INET).unwrap_or_default(),
        sin_port: port.to_be(),
        sin_addr: libc::in_addr { s_addr: 0 },
        sin_zero: [0; 8],
    };
    let len = libc::socklen_t::try_from(std::mem::size_of::<libc::sockaddr_in>())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    // SAFETY: `addr` is a valid sockaddr_in for the call, `len` its size.
    let rc = unsafe { libc::bind(fd, std::ptr::from_ref(&addr).cast(), len) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a bound stream socket.
    if tcp && unsafe { libc::listen(fd, 16) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(owned)
}

/// Joins IPv4 multicast group `group` at interface `index`, and sends the
/// socket's multicast out of it (with a TTL of 2, as SSDP wants).
pub fn join_group(socket: &impl AsRawFd, group: std::net::Ipv4Addr, index: u32) -> io::Result<()> {
    let fd = socket.as_raw_fd();
    let mreq = libc::ip_mreqn {
        imr_multiaddr: libc::in_addr {
            s_addr: u32::from(group).to_be(),
        },
        imr_address: libc::in_addr { s_addr: 0 },
        imr_ifindex: libc::c_int::try_from(index).unwrap_or_default(),
    };
    set(fd, libc::IPPROTO_IP, libc::IP_ADD_MEMBERSHIP, &mreq)?;
    set(fd, libc::IPPROTO_IP, libc::IP_MULTICAST_IF, &mreq)?;
    let ttl: libc::c_int = 2;
    set(fd, libc::IPPROTO_IP, libc::IP_MULTICAST_TTL, &ttl)
}

/// Sends the socket's multicast out of interface `index` (TTL 2).
pub fn multicast_out(socket: &impl AsRawFd, index: u32) -> io::Result<()> {
    let fd = socket.as_raw_fd();
    let mreq = libc::ip_mreqn {
        imr_multiaddr: libc::in_addr { s_addr: 0 },
        imr_address: libc::in_addr { s_addr: 0 },
        imr_ifindex: libc::c_int::try_from(index).unwrap_or_default(),
    };
    set(fd, libc::IPPROTO_IP, libc::IP_MULTICAST_IF, &mreq)?;
    let ttl: libc::c_int = 2;
    set(fd, libc::IPPROTO_IP, libc::IP_MULTICAST_TTL, &ttl)
}
