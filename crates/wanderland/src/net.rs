//! Addresses of the transport network, over IPv4 or IPv6.
//!
//! A tunnel runs over one family, that of the addresses of its two ends; a
//! server may have an address of each. A socket of IPv6 may still report a
//! peer of IPv4 as an IPv4-mapped address (`::ffff:a.b.c.d`): every address
//! is compared in its [`canonical`] form.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use tokio::net::{TcpSocket, TcpStream};

/// `addr` with an IPv4-mapped address as the IPv4 address.
pub fn canonical(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(addr.ip().to_canonical(), addr.port())
}

/// How much of a source address the limits of what anyone may ask before
/// it proves who it is count together: the leading bits of an IPv4 and of
/// an IPv6 address ([`source_prefix`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Prefix {
    pub v4: u8,
    pub v6: u8,
}

impl Prefix {
    /// One host: an IPv4 address, an IPv6 /64 (one host may have all of
    /// it).
    pub const HOST: Self = Self { v4: 32, v6: 64 };
    /// The network of a site over IPv6, a /48 (over IPv4 the address).
    pub const SITE: Self = Self { v4: 32, v6: 48 };
    /// A network of hosts: an IPv4 /24, an IPv6 /64.
    pub const NETWORK: Self = Self { v4: 24, v6: 64 };
}

/// The `prefix` of the source address `from` (an IPv4-mapped address as
/// IPv4, and the IPv4 address of a host behind NAT64 or Teredo, see
/// [`source_address`]), the other bits 0: where what comes from there is
/// counted.
pub fn source_prefix(from: IpAddr, prefix: Prefix) -> IpAddr {
    match source_address(from) {
        IpAddr::V4(a) => {
            let mask = u32::MAX.checked_shl(32 - u32::from(prefix.v4.min(32)));
            IpAddr::V4((u32::from(a) & mask.unwrap_or(0)).into())
        }
        IpAddr::V6(a) => {
            let mask = u128::MAX.checked_shl(128 - u32::from(prefix.v6.min(128)));
            IpAddr::V6((u128::from(a) & mask.unwrap_or(0)).into())
        }
    }
}

/// The address a source counts as: an IPv4-mapped address as IPv4, and
/// the IPv4 address embedded in that of a host behind NAT64
/// (`64:ff9b::/96`) or of a Teredo client (`2001::/32`, inverted in the
/// last 32 bits): many hosts share the IPv6 /64 of a translator or relay.
fn source_address(from: IpAddr) -> IpAddr {
    const NAT64: u128 = 0x0064_ff9b_0000_0000_0000_0000;
    const TEREDO: u128 = 0x2001_0000;
    let IpAddr::V6(a) = from.to_canonical() else {
        return from.to_canonical();
    };
    let bits = u128::from(a);
    let low = u32::try_from(bits & u128::from(u32::MAX)).unwrap_or_default();
    if bits >> 32 == NAT64 {
        IpAddr::V4(low.into())
    } else if bits >> 96 == TEREDO {
        IpAddr::V4((!low).into())
    } else {
        IpAddr::V6(a)
    }
}

/// The address "any" of the family of `like`.
pub fn unspecified(like: IpAddr) -> IpAddr {
    match like {
        IpAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        IpAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    }
}

/// True if the box has `address`: a socket can be bound to it. (Anything
/// but "not available" counts as yes: no fallback on another error.)
pub fn has_address(address: IpAddr) -> bool {
    match std::net::UdpSocket::bind((address, 0)) {
        Ok(_) => true,
        Err(e) => e.kind() != io::ErrorKind::AddrNotAvailable,
    }
}

/// The source address the kernel takes towards `peer`, a public (stable)
/// one rather than a temporary one of the privacy extensions; `None`
/// without a route. No packet is sent.
pub fn public_source_toward(peer: Ipv6Addr) -> Option<Ipv6Addr> {
    let socket = std::net::UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)).ok()?;
    if let Err(e) = crate::sockopt::prefer_public_source(&socket) {
        tracing::debug!("cannot prefer a public source address: {e}");
    }
    socket.connect((peer, 9)).ok()?;
    match socket.local_addr().ok()? {
        SocketAddr::V6(a) if !a.ip().is_unspecified() => Some(*a.ip()),
        _ => None,
    }
}

/// A TCP connection to `peer`. Over IPv6 from `local` (the site's own
/// address) where the box has it: the kernel might else pick a temporary
/// address (privacy extensions) that the peer does not know as this site's.
/// Over IPv4, and where the box lacks `local`, as the kernel routes it.
pub async fn connect(peer: SocketAddr, local: Option<IpAddr>) -> io::Result<TcpStream> {
    connect_with(peer, local, None).await
}

/// The MSS of the connections that carry the network (the sync and the
/// join) over IPv4: segments in packets of 576 bytes, what every host
/// takes. The MTU between the two boxes is not known when they connect (a
/// join comes before any measurement), and a path with less MTU than its
/// interfaces (a VPN or another tunnel on the way, no MSS clamping there)
/// whose ICMP that says so is lost carries the handshake and a short
/// request, but not an answer in full packets: the join waited for it in
/// vain. Set at this end, both ways keep to it (the SYN announces it).
/// What goes over these connections is small; the speed test keeps the
/// full MSS (it measures the path).
pub const CONTROL_MSS_V4: u16 = 536;
/// The same over IPv6: packets of 1280 bytes, the least MTU IPv6 has.
pub const CONTROL_MSS_V6: u16 = 1220;

/// The MSS of the connections that carry the network to `peer`
/// ([`CONTROL_MSS_V4`], [`CONTROL_MSS_V6`]; an IPv4-mapped address goes
/// over IPv4).
pub fn control_mss(peer: SocketAddr) -> u16 {
    if peer.ip().to_canonical().is_ipv4() {
        CONTROL_MSS_V4
    } else {
        CONTROL_MSS_V6
    }
}

/// [`connect`] for the sync: with the [`control_mss`].
pub async fn connect_control(peer: SocketAddr, local: Option<IpAddr>) -> io::Result<TcpStream> {
    connect_with(peer, local, Some(control_mss(peer))).await
}

async fn connect_with(
    peer: SocketAddr,
    local: Option<IpAddr>,
    mss: Option<u16>,
) -> io::Result<TcpStream> {
    if let (SocketAddr::V6(_), Some(local @ IpAddr::V6(_))) = (peer, local) {
        let socket = tcp_socket(peer, mss)?;
        if socket.bind(SocketAddr::new(local, 0)).is_ok() {
            return socket.connect(peer).await;
        }
    }
    tcp_socket(peer, mss)?.connect(peer).await
}

/// A TCP socket of the family of `peer`, with `mss` where given.
fn tcp_socket(peer: SocketAddr, mss: Option<u16>) -> io::Result<TcpSocket> {
    let socket = if peer.is_ipv6() {
        TcpSocket::new_v6()?
    } else {
        TcpSocket::new_v4()?
    };
    if let Some(mss) = mss
        && let Err(e) = crate::sockopt::set_tcp_mss(&socket, mss)
    {
        tracing::debug!("cannot set the MSS of a connection to {peer}: {e}");
    }
    Ok(socket)
}

/// A TCP connection to `peer` from a box without a site address yet (a
/// join), with the [`control_mss`]: over IPv6 from a public address of the
/// box, not a temporary one (the inviting site takes the source of the
/// connection as the address of the new site, which must stay).
pub async fn connect_public(peer: SocketAddr) -> io::Result<TcpStream> {
    let socket = tcp_socket(peer, Some(control_mss(peer)))?;
    if peer.is_ipv6()
        && let Err(e) = crate::sockopt::prefer_public_source(&socket)
    {
        tracing::debug!("cannot prefer a public source address: {e}");
    }
    socket.connect(peer).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mapped_addresses_are_ipv4() {
        let mapped: SocketAddr = "[::ffff:10.0.0.1]:4000".parse().unwrap();
        assert_eq!(canonical(mapped), "10.0.0.1:4000".parse().unwrap());
        let six: SocketAddr = "[2001:db8::1]:4000".parse().unwrap();
        assert_eq!(canonical(six), six);
        assert_eq!(unspecified(six.ip()), IpAddr::V6(Ipv6Addr::UNSPECIFIED));
    }

    /// Hosts behind NAT64 or Teredo count by the IPv4 address in their
    /// IPv6 one, each on its own.
    #[test]
    fn sources_behind_nat64_or_teredo_count_by_their_ipv4_address() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let host = |s| source_prefix(ip(s), Prefix::HOST);
        assert_eq!(host("64:ff9b::c000:207"), ip("192.0.2.7"));
        assert_eq!(host("64:ff9b::c633:6401"), ip("198.51.100.1"));
        assert_eq!(
            source_prefix(ip("64:ff9b::c000:207"), Prefix::NETWORK),
            ip("192.0.2.0")
        );
        // Teredo: the client's address, inverted, in the last 32 bits.
        assert_eq!(
            host("2001:0:4136:e378:8000:63bf:3fff:fdd2"),
            ip("192.0.2.45")
        );
        // Other IPv6 addresses stay as they are.
        assert_eq!(host("2001:db8:1:2::1"), ip("2001:db8:1:2::"));
    }

    #[test]
    fn sources_count_per_ipv4_address_or_ipv6_network() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let host = |s| source_prefix(ip(s), Prefix::HOST);
        assert_eq!(host("2001:db8:1:2:aaaa::1"), host("2001:db8:1:2:bbbb::7"));
        assert_eq!(host("2001:db8:1:2::1"), ip("2001:db8:1:2::"));
        assert_ne!(host("2001:db8:1:2::1"), host("2001:db8:1:3::1"));
        assert_eq!(host("192.0.2.7"), ip("192.0.2.7"));
        assert_eq!(host("::ffff:192.0.2.7"), ip("192.0.2.7"));
        let site = |s| source_prefix(ip(s), Prefix::SITE);
        assert_eq!(site("2001:db8:1:2::1"), ip("2001:db8:1::"));
        assert_eq!(site("192.0.2.7"), ip("192.0.2.7"));
        let network = |s| source_prefix(ip(s), Prefix::NETWORK);
        assert_eq!(network("::ffff:192.0.2.7"), ip("192.0.2.0"));
        assert_eq!(network("2001:db8:1:2::1"), ip("2001:db8:1:2::"));
        let all = Prefix { v4: 0, v6: 0 };
        assert_eq!(source_prefix(ip("203.0.113.9"), all), ip("0.0.0.0"));
        assert_eq!(source_prefix(ip("2001:db8::9"), all), ip("::"));
    }

    #[test]
    fn the_box_has_its_loopback_and_not_a_documentation_address() {
        assert!(has_address(Ipv4Addr::LOCALHOST.into()));
        assert!(!has_address("192.0.2.77".parse().unwrap()));
        if has_address(Ipv6Addr::LOCALHOST.into()) {
            assert!(!has_address("2001:db8::77".parse().unwrap()));
            assert_eq!(
                public_source_toward(Ipv6Addr::LOCALHOST),
                Some(Ipv6Addr::LOCALHOST)
            );
        }
    }

    #[tokio::test]
    async fn a_connection_over_ipv6_leaves_from_the_site_address() {
        let Ok(listener) = tokio::net::TcpListener::bind("[::1]:0").await else {
            return; // No IPv6 here.
        };
        let at = listener.local_addr().unwrap();
        let (stream, accepted) = tokio::join!(connect(at, Some(at.ip())), listener.accept());
        assert_eq!(stream.unwrap().local_addr().unwrap().ip(), at.ip());
        assert_eq!(accepted.unwrap().1.ip(), at.ip());
        // An address the box does not have: as the kernel routes it.
        let other: IpAddr = "2001:db8::77".parse().unwrap();
        let (stream, _) = tokio::join!(connect(at, Some(other)), listener.accept());
        assert!(stream.is_ok());
    }

    /// `TCP_MAXSEG` of a connected socket: the MSS it sends with.
    #[allow(unsafe_code)]
    fn mss(socket: &impl std::os::fd::AsRawFd) -> u32 {
        let mut value: libc::c_int = 0;
        let mut len = libc::socklen_t::try_from(std::mem::size_of::<libc::c_int>()).unwrap();
        // SAFETY: the socket is open; `value` and `len` live for the call
        // and `len` is the size of `value`.
        let rc = unsafe {
            libc::getsockopt(
                socket.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_MAXSEG,
                std::ptr::from_mut(&mut value).cast(),
                &mut len,
            )
        };
        assert_eq!(rc, 0, "{}", io::Error::last_os_error());
        u32::try_from(value).unwrap()
    }

    #[tokio::test]
    async fn the_connections_of_join_and_sync_keep_to_the_least_mss_both_ways() {
        let v4 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let v6 = tokio::net::TcpListener::bind("[::1]:0").await.ok();
        for listener in std::iter::once(&v4).chain(v6.as_ref()) {
            let at = listener.local_addr().unwrap();
            let limit = u32::from(control_mss(at));
            // This end by its setting, the other by what its SYN announced.
            let (stream, accepted) = tokio::join!(connect_control(at, None), listener.accept());
            assert!(mss(&stream.unwrap()) <= limit, "{at}");
            assert!(mss(&accepted.unwrap().0) <= limit, "{at}");
            let (stream, accepted) = tokio::join!(connect_public(at), listener.accept());
            assert!(mss(&stream.unwrap()) <= limit, "{at}");
            assert!(mss(&accepted.unwrap().0) <= limit, "{at}");
            // The speed test's: the full MSS of the loopback.
            let (stream, accepted) = tokio::join!(connect(at, None), listener.accept());
            assert!(mss(&stream.unwrap()) > limit, "{at}");
            assert!(mss(&accepted.unwrap().0) > limit, "{at}");
        }
        assert_eq!(control_mss("10.0.0.1:51821".parse().unwrap()), 536);
        assert_eq!(control_mss("[::ffff:10.0.0.1]:51821".parse().unwrap()), 536);
        assert_eq!(control_mss("[2001:db8::1]:51821".parse().unwrap()), 1220);
    }
}
