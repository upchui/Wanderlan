//! Addresses of the transport network, over IPv4 or IPv6.
//!
//! A network runs over one family: that of the addresses of its sites. A
//! socket of IPv6 may still report a peer of IPv4 as an IPv4-mapped address
//! (`::ffff:a.b.c.d`): every address is compared in its [`canonical`] form.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use tokio::net::{TcpSocket, TcpStream};

/// `addr` with an IPv4-mapped address as the IPv4 address.
pub fn canonical(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(addr.ip().to_canonical(), addr.port())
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
    if let (SocketAddr::V6(_), Some(local @ IpAddr::V6(_))) = (peer, local) {
        let socket = TcpSocket::new_v6()?;
        if socket.bind(SocketAddr::new(local, 0)).is_ok() {
            return socket.connect(peer).await;
        }
    }
    TcpStream::connect(peer).await
}

/// A TCP connection to `peer` from a box without a site address yet (a
/// join): over IPv6 from a public address of the box, not a temporary one
/// (the inviting site takes the source of the connection as the address of
/// the new site, which must stay).
pub async fn connect_public(peer: SocketAddr) -> io::Result<TcpStream> {
    if peer.is_ipv6() {
        let socket = TcpSocket::new_v6()?;
        if let Err(e) = crate::sockopt::prefer_public_source(&socket) {
            tracing::debug!("cannot prefer a public source address: {e}");
        }
        return socket.connect(peer).await;
    }
    TcpStream::connect(peer).await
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
}
