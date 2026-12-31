//! Facts about this host for the setup: host name, which interface leads to
//! an address, the source address towards it, and which interface is the
//! trunk. Read from /proc and the socket API; no privileges needed.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};

use crate::api::Interface;

/// An address on the internet that no host has: the way there is the default
/// route.
const EXAMPLE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
/// [`EXAMPLE`] over IPv6.
const EXAMPLE6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);

/// The host name (`/proc/sys/kernel/hostname`), empty if unknown.
pub fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .or_else(|_| std::fs::read_to_string("/etc/hostname"))
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

/// One IPv4 route of `/proc/net/route`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Route {
    iface: String,
    destination: Ipv4Addr,
    mask: Ipv4Addr,
    metric: u32,
}

/// Parses `/proc/net/route` (addresses as native-endian hex of the network
/// byte order value); only routes that are up.
fn parse_routes(text: &str) -> Vec<Route> {
    const RTF_UP: u32 = 0x1;
    let addr = |hex: &str| {
        u32::from_str_radix(hex, 16)
            .ok()
            .map(|v| Ipv4Addr::from(v.to_ne_bytes()))
    };
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            let flags = u32::from_str_radix(f.get(3)?, 16).ok()?;
            (flags & RTF_UP != 0).then_some(())?;
            Some(Route {
                iface: (*f.first()?).to_string(),
                destination: addr(f.get(1)?)?,
                mask: addr(f.get(7)?)?,
                metric: f.get(6)?.parse().ok()?,
            })
        })
        .collect()
}

/// The interface the main routing table uses towards `target` (longest
/// prefix, then lowest metric).
fn route_interface_in(routes: &[Route], target: Ipv4Addr) -> Option<String> {
    routes
        .iter()
        .filter(|r| u32::from(target) & u32::from(r.mask) == u32::from(r.destination))
        .max_by(|a, b| {
            u32::from(a.mask)
                .count_ones()
                .cmp(&u32::from(b.mask).count_ones())
                .then(b.metric.cmp(&a.metric))
        })
        .map(|r| r.iface.clone())
}

/// One IPv6 route of `/proc/net/ipv6_route`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Route6 {
    iface: String,
    destination: Ipv6Addr,
    prefix: u32,
    metric: u32,
}

/// Parses `/proc/net/ipv6_route` (addresses as 32 hex digits); only routes
/// that are up.
fn parse_routes6(text: &str) -> Vec<Route6> {
    const RTF_UP: u32 = 0x1;
    text.lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            let flags = u32::from_str_radix(f.get(8)?, 16).ok()?;
            (flags & RTF_UP != 0).then_some(())?;
            Some(Route6 {
                iface: (*f.get(9)?).to_string(),
                destination: Ipv6Addr::from(u128::from_str_radix(f.first()?, 16).ok()?),
                prefix: u32::from_str_radix(f.get(1)?, 16).ok()?,
                metric: u32::from_str_radix(f.get(5)?, 16).ok()?,
            })
        })
        .collect()
}

/// [`route_interface_in`] over IPv6 (not the routes of the loopback, where
/// the kernel puts the unreachable ones).
fn route6_interface_in(routes: &[Route6], target: Ipv6Addr) -> Option<String> {
    let mask = |prefix: u32| u128::MAX.checked_shl(128 - prefix.min(128)).unwrap_or(0);
    routes
        .iter()
        .filter(|r| r.iface != "lo")
        .filter(|r| u128::from(target) & mask(r.prefix) == u128::from(r.destination))
        .max_by(|a, b| a.prefix.cmp(&b.prefix).then(b.metric.cmp(&a.metric)))
        .map(|r| r.iface.clone())
}

/// The interface that leads to `target`.
pub fn route_interface(target: IpAddr) -> Option<String> {
    match target {
        IpAddr::V4(target) => {
            let text = std::fs::read_to_string("/proc/net/route").ok()?;
            route_interface_in(&parse_routes(&text), target)
        }
        IpAddr::V6(target) => {
            let text = std::fs::read_to_string("/proc/net/ipv6_route").ok()?;
            route6_interface_in(&parse_routes6(&text), target)
        }
    }
}

/// Whether what `from`, an address of this host, sends to the internet
/// leaves by the interface it is on: a router there knows it. (Not so the
/// address in a VPN of a host that reaches the internet beside it.)
pub fn leads_out(from: IpAddr) -> bool {
    match from {
        IpAddr::V4(from) => {
            default_address() == Some(from)
                || std::fs::read_to_string("/proc/net/route")
                    .is_ok_and(|text| on_way_out(&parse_routes(&text), from))
        }
        IpAddr::V6(from) => {
            default_address6() == Some(from)
                || std::fs::read_to_string("/proc/net/ipv6_route")
                    .is_ok_and(|text| on_way_out6(&parse_routes6(&text), from))
        }
    }
}

/// Whether the network `from` is in is at the interface of the default
/// route (not where only the default route covers `from`: its interface is
/// not known then).
fn on_way_out(routes: &[Route], from: Ipv4Addr) -> bool {
    let (ways_out, networks): (Vec<Route>, Vec<Route>) = routes
        .iter()
        .cloned()
        .partition(|r| r.mask.is_unspecified());
    route_interface_in(&ways_out, EXAMPLE)
        .is_some_and(|out| route_interface_in(&networks, from) == Some(out))
}

/// [`on_way_out`] over IPv6.
fn on_way_out6(routes: &[Route6], from: Ipv6Addr) -> bool {
    let (ways_out, networks): (Vec<Route6>, Vec<Route6>) =
        routes.iter().cloned().partition(|r| r.prefix == 0);
    route6_interface_in(&ways_out, EXAMPLE6)
        .is_some_and(|out| route6_interface_in(&networks, from) == Some(out))
}

/// The interface of the default route.
pub fn default_interface() -> Option<String> {
    let text = std::fs::read_to_string("/proc/net/route").ok()?;
    parse_routes(&text)
        .into_iter()
        .filter(|r| r.mask.is_unspecified())
        .min_by_key(|r| r.metric)
        .map(|r| r.iface)
}

/// The source address this host uses towards `target` (no packet is sent).
fn source_address(target: Ipv4Addr) -> Option<Ipv4Addr> {
    let socket = UdpSocket::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))).ok()?;
    socket.connect(SocketAddr::from((target, 9))).ok()?;
    match socket.local_addr().ok()? {
        SocketAddr::V4(a) if !a.ip().is_unspecified() => Some(*a.ip()),
        _ => None,
    }
}

/// The address this site most likely has in the transport network: the
/// source address of the default route.
pub fn default_address() -> Option<Ipv4Addr> {
    source_address(EXAMPLE)
}

/// The source address of the default route of IPv6 (no packet is sent).
fn default_address6() -> Option<Ipv6Addr> {
    let socket = UdpSocket::bind(SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))).ok()?;
    socket.connect(SocketAddr::from((EXAMPLE6, 9))).ok()?;
    match socket.local_addr().ok()? {
        SocketAddr::V6(a) if !a.ip().is_unspecified() => Some(*a.ip()),
        _ => None,
    }
}

/// The flags of `/proc/net/if_inet6` that make an address unfit as the
/// address of a site: temporary (privacy extensions), failed duplicate
/// address detection, deprecated, tentative.
const IFA_UNFIT: u32 = 0x01 | 0x08 | 0x20 | 0x40;

/// Whether this host has `address`, an IPv6 address, and keeps it: not a
/// temporary one of the privacy extensions, nor one that is about to go
/// (`text`: `/proc/net/if_inet6`).
fn keeps(text: &str, address: Ipv6Addr) -> bool {
    text.lines().any(|line| {
        let mut f = line.split_whitespace();
        let at = f.next().and_then(|hex| u128::from_str_radix(hex, 16).ok());
        let flags = f.nth(3).and_then(|x| u32::from_str_radix(x, 16).ok());
        at == Some(address.into()) && flags.is_some_and(|flags| flags & IFA_UNFIT == 0)
    })
}

/// Whether this host keeps `address`, one of its own: an IPv6 address may be
/// a temporary one ([`keeps`]).
pub fn keeps_address(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(_) => true,
        IpAddr::V6(address) => {
            std::fs::read_to_string("/proc/net/if_inet6").is_ok_and(|text| keeps(&text, address))
        }
    }
}

/// The global and unique local IPv6 addresses of this host in
/// `/proc/net/if_inet6` (address, index, prefix, scope, flags, interface)
/// that may be its address in the transport network: none that is
/// temporary, deprecated or not ready, none of a container bridge or of
/// wanderlan. `default`: the source of the default route of IPv6.
fn host_addresses6(text: &str, default: Option<Ipv6Addr>) -> Vec<HostAddress> {
    let mut out: Vec<HostAddress> = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        let (Some(hex), Some(flags), Some(interface)) = (f.first(), f.get(4), f.get(5)) else {
            continue;
        };
        let Ok(bits) = u128::from_str_radix(hex, 16) else {
            continue;
        };
        let address = Ipv6Addr::from(bits);
        let first = address.segments()[0];
        let usable = first & 0xe000 == 0x2000 || first & 0xfe00 == 0xfc00;
        let flags = u32::from_str_radix(flags, 16).unwrap_or(IFA_UNFIT);
        if !usable || flags & IFA_UNFIT != 0 || is_local_bridge(interface) {
            continue;
        }
        if out.iter().any(|h| h.address == IpAddr::V6(address)) {
            continue;
        }
        out.push(HostAddress {
            vpn: is_vpn(interface),
            default_route: Some(address) == default,
            interface: (*interface).to_string(),
            address: address.into(),
        });
    }
    out.sort_by_key(|h| (!h.vpn, h.default_route));
    out
}

/// An address of this host, with what it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostAddress {
    /// The interface that leads there.
    pub interface: String,
    /// The address.
    pub address: IpAddr,
    /// The interface looks like a VPN (WireGuard, Tailscale, tun/tap,
    /// ZeroTier, Nebula).
    pub vpn: bool,
    /// It is the address of the default route.
    pub default_route: bool,
}

impl std::fmt::Display for HostAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let what = match (self.vpn, self.default_route) {
            (true, _) => ", VPN",
            (false, true) => ", default route",
            _ => "",
        };
        write!(f, "{} ({}{what})", self.address, self.interface)
    }
}

/// True if an interface of this name looks like a VPN.
pub fn is_vpn(interface: &str) -> bool {
    ["wg", "tailscale", "tun", "tap", "zt", "nebula"]
        .iter()
        .any(|p| interface.starts_with(p))
}

/// Interfaces of containers and of wanderlan itself: never the transport.
fn is_local_bridge(interface: &str) -> bool {
    ["docker", "br-", "virbr", "veth", "lxc", "cni", "vx", "lo"]
        .iter()
        .any(|p| interface.starts_with(p))
}

/// The addresses this host uses towards the networks of its routes: those
/// of VPN-like interfaces first, the one of the default route last (no
/// packet is sent); then its global and unique local IPv6 addresses in the
/// same order (IPv4 first: a network over IPv6 is chosen by its address).
pub fn host_addresses() -> Vec<HostAddress> {
    let mut out = addresses_of(false);
    out.extend(addresses_of(true));
    out
}

/// [`host_addresses`] of one family.
pub fn addresses_of(v6: bool) -> Vec<HostAddress> {
    if !v6 {
        return host_addresses4();
    }
    std::fs::read_to_string("/proc/net/if_inet6").map_or_else(
        |_| Vec::new(),
        |text| host_addresses6(&text, default_address6()),
    )
}

/// [`host_addresses`] of IPv4.
fn host_addresses4() -> Vec<HostAddress> {
    let Ok(text) = std::fs::read_to_string("/proc/net/route") else {
        return Vec::new();
    };
    let routes = parse_routes(&text);
    let default = default_address();
    let mut out: Vec<HostAddress> = Vec::new();
    for route in &routes {
        // A host of the network of the route, or one on the internet.
        let target = if route.mask.is_unspecified() {
            EXAMPLE
        } else {
            Ipv4Addr::from(u32::from(route.destination).saturating_add(1))
        };
        let Some(interface) = route_interface_in(&routes, target) else {
            continue;
        };
        if is_local_bridge(&interface) {
            continue;
        }
        let Some(address) = source_address(target) else {
            continue;
        };
        if address.is_loopback() || out.iter().any(|h| h.address == address) {
            continue;
        }
        out.push(HostAddress {
            vpn: is_vpn(&interface),
            default_route: Some(address) == default,
            interface,
            address: address.into(),
        });
    }
    out.sort_by_key(|h| (!h.vpn, h.default_route));
    out
}

/// Why `address` may be a poor choice as the address of this site in the
/// transport network (`known`: the addresses of this host). Over IPv6 a
/// global address is a public one; a unique local one (`fd00::/8`, what a
/// VPN of IPv6 usually has) is not.
pub fn address_warning(address: IpAddr, known: &[HostAddress]) -> Option<String> {
    let public = match address {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            let shared = a == 100 && (64..128).contains(&b);
            !v4.is_private() && !v4.is_link_local() && !shared
        }
        IpAddr::V6(v6) => !v6.is_unique_local() && !v6.is_unicast_link_local(),
    };
    if public {
        return Some(format!(
            "{address} is a public address: the other sites reach it over the internet, so TCP and UDP on the control port and UDP on the two ports above it (51821 to 51823 by default) must be open there; a plain tunnel (--plain) would carry the VLANs unencrypted"
        ));
    }
    let host = known.iter().find(|h| h.address == address)?;
    (host.default_route && !host.vpn).then(|| {
        format!(
            "{address} is the address of the default route ({}), not of a VPN: the other sites must reach it there (behind NAT: forward TCP and UDP on the control port and UDP on the two ports above it to this box with the same numbers; a box outside this LAN then joins at the public address of the router, and keeps it)",
            host.interface
        )
    })
}

/// The interfaces the traffic to the other sites leaves by: `via` (the one
/// of this site's address or of the route to its server) and the one of the
/// default route, which a VPN on this host runs over. As the trunk, either
/// would cut this host off.
pub fn transport_interfaces(via: Option<String>) -> Vec<String> {
    let mut out: Vec<String> = via.into_iter().collect();
    if let Some(way_out) = default_interface()
        && !out.contains(&way_out)
    {
        out.push(way_out);
    }
    out
}

/// Interfaces that can be the trunk, without those carrying the transport
/// traffic (`transport`).
pub fn trunk_candidates<'a>(
    interfaces: &'a [Interface],
    transport: &[String],
) -> Vec<&'a Interface> {
    let mut list: Vec<&Interface> = interfaces
        .iter()
        .filter(|i| i.is_trunk_candidate(interfaces) && !transport.contains(&i.name))
        .collect();
    list.sort_by(|a, b| a.name.cmp(&b.name));
    list
}

/// The trunk if there is exactly one candidate, otherwise all candidates.
pub fn choose_trunk(interfaces: &[Interface], transport: &[String]) -> Result<String, Vec<String>> {
    let list = trunk_candidates(interfaces, transport);
    match list.as_slice() {
        [only] => Ok(only.name.clone()),
        many => Err(many.iter().map(|i| i.name.clone()).collect()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROUTES: &str = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
ens18\t00000000\t010D0A0A\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
ens18\t000D0A0A\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n\
wg0\t0000080A\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n\
dead0\t0000090A\t00000000\t0000\t0\t0\t0\t0000FFFF\t0\t0\t0\n";

    fn native(v: [u8; 4]) -> String {
        format!("{:08X}", u32::from_ne_bytes(v))
    }

    #[test]
    fn routes_pick_the_longest_prefix() {
        // The fixture is written for little-endian hosts; build it natively.
        let text = ROUTES
            .replace("000D0A0A", &native([10, 10, 13, 0]))
            .replace("00FFFFFF", &native([255, 255, 255, 0]))
            .replace("0000080A", &native([10, 8, 0, 0]))
            .replace("0000090A", &native([10, 9, 0, 0]))
            .replace("0000FFFF", &native([255, 255, 0, 0]));
        let routes = parse_routes(&text);
        assert_eq!(routes.len(), 3, "the route that is not up is skipped");
        let via = |a: [u8; 4]| route_interface_in(&routes, Ipv4Addr::from(a));
        assert_eq!(via([10, 10, 13, 104]).as_deref(), Some("ens18"));
        assert_eq!(via([10, 8, 0, 2]).as_deref(), Some("wg0"));
        assert_eq!(via([1, 1, 1, 1]).as_deref(), Some("ens18"));
        assert_eq!(via([10, 9, 0, 1]).as_deref(), Some("ens18"));
        // The router in front knows the addresses of its LAN, not those in
        // a VPN, nor one whose network no route tells.
        let out = |a: [u8; 4]| on_way_out(&routes, Ipv4Addr::from(a));
        assert!(out([10, 10, 13, 104]));
        assert!(!out([10, 8, 0, 2]));
        assert!(!out([100, 64, 0, 5]));
        assert!(!on_way_out(&routes[1..], Ipv4Addr::new(10, 10, 13, 104)));
    }

    #[test]
    fn only_stable_global_and_unique_local_ipv6_addresses_are_offered() {
        let text = "\
fd008000000000000000000000000011 07 40 00 80      wg0
20010db8000100000000000000000005 02 40 00 00    ens18
20010db8000100001111222233334444 02 40 00 01    ens18
20010db800010000aaaa000000000001 02 40 00 20    ens18
20010db800010000bbbb000000000001 02 40 00 c0    ens18
fe800000000000000000000000000001 02 40 20 80    ens18
00000000000000000000000000000001 01 80 10 80       lo
20010db8009900000000000000000001 09 40 00 80  docker0
";
        let default = Some("2001:db8:1::5".parse().unwrap());
        let got: Vec<String> = host_addresses6(text, default)
            .iter()
            .map(ToString::to_string)
            .collect();
        // The VPN first; temporary, deprecated, tentative, link-local,
        // loopback and container bridges not at all.
        assert_eq!(
            got,
            [
                "fd00:8000::11 (wg0, VPN)",
                "2001:db8:1::5 (ens18, default route)"
            ]
        );
    }

    /// A temporary address, one that is about to go and one of another host
    /// are not kept; a stable one is, as is an address set by hand.
    #[test]
    fn a_temporary_ipv6_address_is_not_kept() {
        let text = "\
20010db8000100000000000000000005 02 40 00 80    ens18
20010db8000100001111222233334444 02 40 00 01    ens18
20010db800010000aaaa000000000001 02 40 00 20    ens18
20010db800010000bbbb000000000001 02 40 00 00    ens18
";
        let kept = |a: &str| keeps(text, a.parse().unwrap());
        assert!(kept("2001:db8:1::5"));
        assert!(kept("2001:db8:1:0:bbbb::1"));
        assert!(!kept("2001:db8:1:0:1111:2222:3333:4444"));
        assert!(!kept("2001:db8:1:0:aaaa::1"));
        assert!(!kept("2001:db8:1::6"));
    }

    #[test]
    fn ipv6_routes_pick_the_longest_prefix() {
        let text = "\
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000001 00000000 00000003 ens18
fd000000000000000000000000000000 08 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001      wg0
20010db8000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000000     dead
00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200       lo
";
        let routes = parse_routes6(text);
        // Not those that are not up (the unreachable ones of lo neither).
        assert_eq!(routes.len(), 2);
        let via = |a: &str| route6_interface_in(&routes, a.parse().unwrap());
        assert_eq!(via("fd00:8::1").as_deref(), Some("wg0"));
        assert_eq!(via("2001:db8::1").as_deref(), Some("ens18"));
        assert!(!on_way_out6(&routes, "fd00:8::1".parse().unwrap()));
        assert!(!on_way_out6(&routes, "fc00:9::1".parse().unwrap()));
        let lan = "\
fc000009000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001    ens18
";
        let routes = parse_routes6(&format!("{text}{lan}"));
        assert!(on_way_out6(&routes, "fc00:9::1".parse().unwrap()));
    }

    fn iface(name: &str, kind: &str, master: Option<&str>) -> Interface {
        Interface {
            name: name.into(),
            kind: kind.into(),
            up: true,
            master: master.map(Into::into),
            mtu: 1500,
            managed: kind == "vxlan",
            carries: Vec::new(),
        }
    }

    #[test]
    fn a_vpn_address_is_good_a_public_or_default_one_is_warned_about() {
        let host = |address: [u8; 4], interface: &str, default_route| HostAddress {
            interface: interface.into(),
            address: Ipv4Addr::from(address).into(),
            vpn: is_vpn(interface),
            default_route,
        };
        let known = vec![
            host([10, 8, 0, 11], "wg0", false),
            host([192, 168, 1, 5], "ens18", true),
        ];
        assert_eq!(known[0].to_string(), "10.8.0.11 (wg0, VPN)");
        assert_eq!(known[1].to_string(), "192.168.1.5 (ens18, default route)");
        assert_eq!(
            address_warning(Ipv4Addr::new(10, 8, 0, 11).into(), &known),
            None
        );
        assert_eq!(
            address_warning(Ipv4Addr::new(100, 64, 0, 7).into(), &known),
            None
        );
        assert!(
            address_warning(Ipv4Addr::new(192, 168, 1, 5).into(), &known)
                .is_some_and(|w| w.contains("default route (ens18)"))
        );
        assert!(
            address_warning(Ipv4Addr::new(203, 0, 113, 9).into(), &known)
                .is_some_and(|w| w.contains("public address"))
        );
    }

    #[test]
    fn the_trunk_is_the_interface_that_does_not_carry_the_transport() {
        let interfaces = vec![
            iface("lo", "", None),
            iface("ens18", "", None),
            iface("ens19", "", None),
            iface("docker0", "bridge", None),
            iface("vx-a", "vxlan", Some("lan0")),
        ];
        let ens18 = ["ens18".to_string()];
        assert_eq!(choose_trunk(&interfaces, &ens18), Ok("ens19".into()));
        assert_eq!(
            choose_trunk(&interfaces, &[]),
            Err(vec!["ens18".into(), "ens19".into()])
        );
        // The address is on wg0, which runs over ens18 (the default route).
        let both = ["wg0".to_string(), "ens18".to_string()];
        assert_eq!(choose_trunk(&interfaces, &both), Ok("ens19".into()));
        // In wanderlan's bridge (whatever its name), not in another one.
        let ours = Interface {
            managed: true,
            ..iface("lan0", "bridge", None)
        };
        let attached = vec![
            iface("ens18", "", None),
            iface("ens19", "", Some("lan0")),
            ours,
        ];
        assert_eq!(choose_trunk(&attached, &ens18), Ok("ens19".into()));
        let foreign = vec![
            iface("ens18", "", None),
            iface("ens19", "", Some("br0")),
            iface("br0", "bridge", None),
        ];
        assert_eq!(choose_trunk(&foreign, &ens18), Err(vec![]));
    }
}
