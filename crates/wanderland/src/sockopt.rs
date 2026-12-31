//! Socket options not exposed by the standard library.

use std::io;
use std::os::fd::AsRawFd;

/// Sets `IP_MTU_DISCOVER = IP_PMTUDISC_PROBE`: packets are sent with the DF
/// bit set and the cached path MTU is ignored, so probes larger than the
/// path are lost instead of being fragmented or rejected locally. On a
/// socket of IPv6 the same with `IPV6_MTU_DISCOVER`.
pub fn set_pmtudisc_probe(socket: &impl AsRawFd) -> io::Result<()> {
    set_pmtudisc(socket, libc::IP_PMTUDISC_PROBE)
}

/// Sets `TCP_MAXSEG`: the largest segment the socket sends, and, set before
/// it connects, the MSS its SYN announces (the other end sends no larger
/// ones).
pub fn set_tcp_mss(socket: &impl AsRawFd, mss: u16) -> io::Result<()> {
    let mss = libc::c_int::from(mss);
    set(
        socket.as_raw_fd(),
        libc::IPPROTO_TCP,
        libc::TCP_MAXSEG,
        &mss,
    )
}

/// Sets `IP_MTU_DISCOVER` (`IP_PMTUDISC_DONT`: without DF, fragmented by
/// the kernel where too large), or on a socket of IPv6
/// `IPV6_MTU_DISCOVER` to the same mode (`IPV6_PMTUDISC_*`).
pub fn set_pmtudisc(socket: &impl AsRawFd, mode: libc::c_int) -> io::Result<()> {
    let fd = socket.as_raw_fd();
    if domain(fd)? == libc::AF_INET6 {
        let mode = match mode {
            libc::IP_PMTUDISC_DONT => libc::IPV6_PMTUDISC_DONT,
            libc::IP_PMTUDISC_DO => libc::IPV6_PMTUDISC_DO,
            libc::IP_PMTUDISC_WANT => libc::IPV6_PMTUDISC_WANT,
            _ => libc::IPV6_PMTUDISC_PROBE,
        };
        return set(fd, libc::IPPROTO_IPV6, libc::IPV6_MTU_DISCOVER, &mode);
    }
    set(fd, libc::IPPROTO_IP, libc::IP_MTU_DISCOVER, &mode)
}

/// `IP_MTU_DISCOVER` of a socket of IPv4.
#[cfg(test)]
#[allow(unsafe_code)]
pub fn pmtudisc(socket: &impl AsRawFd) -> io::Result<libc::c_int> {
    let mut value: libc::c_int = 0;
    let mut len = libc::socklen_t::try_from(std::mem::size_of::<libc::c_int>())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    // SAFETY: the socket is open; `value` and `len` live for the call and
    // `len` is the size of `value`.
    let rc = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_IP,
            libc::IP_MTU_DISCOVER,
            std::ptr::from_mut(&mut value).cast(),
            &raw mut len,
        )
    };
    if rc == 0 {
        Ok(value)
    } else {
        Err(io::Error::last_os_error())
    }
}

/// The congestion control of a TCP socket (`TCP_CONGESTION`), e.g. `bbr`:
/// the default of the box when it connected or came in, unless it set its
/// own.
#[allow(unsafe_code)]
pub fn tcp_congestion(socket: &impl AsRawFd) -> io::Result<String> {
    // TCP_CA_NAME_MAX of the kernel, with the NUL.
    let mut name = [0u8; 16];
    let mut len = libc::socklen_t::try_from(name.len())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    // SAFETY: the socket is open; `name` and `len` live for the call and
    // `len` is the size of `name`.
    let rc = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_CONGESTION,
            name.as_mut_ptr().cast(),
            &raw mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let written = name
        .get(..usize::try_from(len).unwrap_or(0))
        .unwrap_or(&name);
    let end = written
        .iter()
        .position(|b| *b == 0)
        .unwrap_or(written.len());
    Ok(String::from_utf8_lossy(&written[..end]).into_owned())
}

/// `SO_NETNS_COOKIE` of `asm-generic/socket.h` (that of x86 and Arm).
const SO_NETNS_COOKIE: libc::c_int = 71;

/// The cookie of the network namespace of this process
/// (`SO_NETNS_COOKIE` of a socket in it): unique within a boot and never
/// given again, unlike the inode of `/proc/self/ns/net`.
#[allow(unsafe_code)]
pub fn netns_cookie() -> io::Result<u64> {
    let socket = std::os::unix::net::UnixDatagram::unbound()?;
    let mut cookie: u64 = 0;
    let mut len = libc::socklen_t::try_from(std::mem::size_of::<u64>())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    // SAFETY: the socket is open; `cookie` and `len` live for the call and
    // `len` is the size of `cookie`.
    let rc = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            SO_NETNS_COOKIE,
            std::ptr::from_mut(&mut cookie).cast(),
            &raw mut len,
        )
    };
    if rc == 0 {
        Ok(cookie)
    } else {
        Err(io::Error::last_os_error())
    }
}

/// `IPV6_ADDR_PREFERENCES` and `IPV6_PREFER_SRC_PUBLIC` of `linux/in6.h`
/// (RFC 5014).
const IPV6_ADDR_PREFERENCES: libc::c_int = 72;
const IPV6_PREFER_SRC_PUBLIC: libc::c_int = 0x0002;

/// Lets a socket of IPv6 send from a public (stable) address rather than a
/// temporary one of the privacy extensions, where the kernel chooses the
/// source.
pub fn prefer_public_source(socket: &impl AsRawFd) -> io::Result<()> {
    set(
        socket.as_raw_fd(),
        libc::IPPROTO_IPV6,
        IPV6_ADDR_PREFERENCES,
        &IPV6_PREFER_SRC_PUBLIC,
    )
}

/// Keeps a socket of IPv6 to IPv6 (`IPV6_V6ONLY`): bound to every address
/// it takes no packet of IPv4 then, and leaves the port free there.
pub fn only_v6(socket: &impl AsRawFd) -> io::Result<()> {
    let on: libc::c_int = 1;
    set(
        socket.as_raw_fd(),
        libc::IPPROTO_IPV6,
        libc::IPV6_V6ONLY,
        &on,
    )
}

/// The family of socket `fd` (`SO_DOMAIN`).
#[allow(unsafe_code)]
fn domain(fd: libc::c_int) -> io::Result<libc::c_int> {
    let mut value: libc::c_int = 0;
    let mut len = libc::socklen_t::try_from(std::mem::size_of::<libc::c_int>())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    // SAFETY: `fd` is an open socket of the caller; `value` and `len` live
    // for the call and `len` is the size of `value`.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_DOMAIN,
            std::ptr::from_mut(&mut value).cast(),
            &raw mut len,
        )
    };
    if rc == 0 {
        Ok(value)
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
pub(crate) fn set<T>(
    fd: libc::c_int,
    level: libc::c_int,
    name: libc::c_int,
    value: &T,
) -> io::Result<()> {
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
/// share the port on other interfaces. Where `share`, other sockets that
/// ask for it may bind the port too (`SO_REUSEADDR`; for TCP, it binds
/// while connections of a run before wait out their time). TCP: listening.
#[allow(unsafe_code)]
pub fn bound_socket(
    tcp: bool,
    port: u16,
    dev: &str,
    mark: Option<u32>,
    share: bool,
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
    if share {
        let one: libc::c_int = 1;
        set(fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, &one)?;
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_probes_set_df_over_both_families() {
        let v4 = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        set_pmtudisc_probe(&v4).unwrap();
        set_pmtudisc(&v4, libc::IP_PMTUDISC_DONT).unwrap();
        assert_eq!(domain(v4.as_raw_fd()).unwrap(), libc::AF_INET);
        // (Where the box has IPv6.)
        if let Ok(v6) = std::net::UdpSocket::bind("[::1]:0") {
            set_pmtudisc_probe(&v6).unwrap();
            set_pmtudisc(&v6, libc::IP_PMTUDISC_DONT).unwrap();
            assert_eq!(domain(v6.as_raw_fd()).unwrap(), libc::AF_INET6);
        }
    }

    #[test]
    fn a_tcp_socket_names_its_congestion_control() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let stream = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let default = std::fs::read_to_string("/proc/sys/net/ipv4/tcp_congestion_control")
            .unwrap_or_default();
        assert_eq!(tcp_congestion(&stream).unwrap(), default.trim());
    }

    #[test]
    fn every_socket_tells_the_cookie_of_its_network_namespace() {
        let cookie = netns_cookie().unwrap();
        assert_ne!(cookie, 0);
        assert_eq!(netns_cookie().unwrap(), cookie);
    }

    /// A socket that does not share its port keeps it: no other socket
    /// binds it, also not one that asks to share it.
    #[test]
    fn only_a_socket_that_shares_its_port_has_others_there() {
        for share in [true, false] {
            let first =
                std::net::UdpSocket::from(bound_socket(false, 0, "lo", None, share).unwrap());
            let port = first.local_addr().unwrap().port();
            let other = bound_socket(false, port, "lo", None, true);
            assert_eq!(other.is_ok(), share, "port {port}");
        }
    }
}
