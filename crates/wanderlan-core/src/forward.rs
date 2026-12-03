//! Port forwards of a client (`forward = [..]` of a site): a port of the
//! box's own uplink leads to a device of one of its VLANs, as a router at
//! home does it.
//!
//! The box reaches the device through a router end in that VLAN, the one a
//! local breakout uses ([`crate::breakout`]): a VLAN with forwards has one
//! even without a breakout. Without a breakout the device sees the box as
//! the sender ([`crate::breakout::ROUTER_ADDRESS`]), so that its answers come
//! back to the box and not to the gateway of the network; with one, it sees
//! the real sender when that is a public address the breakout reaches.
//!
//! This module holds the model of a forward and how it is read and written
//! (`443`, `8000-8010`, `10.20.0.5:80`, `[2001:db8::5]:80`).

use std::collections::BTreeSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};

use ipnet::IpNet;

/// Most forwards of one site.
pub const MAX_FORWARDS: usize = 256;
/// Longest name of a forward.
pub const MAX_NAME: usize = 32;

/// The protocol of a forward.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Proto {
    /// TCP.
    #[default]
    Tcp,
    /// UDP.
    Udp,
    /// TCP and UDP.
    Both,
}

impl Proto {
    /// All, in the order a form offers them.
    pub const ALL: [Self; 3] = [Self::Tcp, Self::Udp, Self::Both];

    /// As the configuration writes it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Both => "both",
        }
    }

    /// As people read it: `TCP`, `UDP`, `TCP+UDP`.
    pub fn label(self) -> &'static str {
        match self {
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
            Self::Both => "TCP+UDP",
        }
    }

    /// `tcp`, `udp`, `both` (also `tcp+udp`, `tcp/udp`, `all`), any case.
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "tcp" => Some(Self::Tcp),
            "udp" => Some(Self::Udp),
            "both" | "tcp+udp" | "tcp/udp" | "udp+tcp" | "all" => Some(Self::Both),
            _ => None,
        }
    }

    /// True if both take part in the same protocol.
    pub fn meets(self, other: Self) -> bool {
        self == other || self == Self::Both || other == Self::Both
    }

    /// True if it takes TCP.
    pub fn tcp(self) -> bool {
        self != Self::Udp
    }

    /// True if it takes UDP.
    pub fn udp(self) -> bool {
        self != Self::Tcp
    }
}

impl fmt::Display for Proto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One port or a range of ports, first and last included.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PortRange {
    /// The first port.
    pub first: u16,
    /// The last port (the first one for a single port).
    pub last: u16,
}

impl PortRange {
    /// One port.
    pub fn single(port: u16) -> Self {
        Self {
            first: port,
            last: port,
        }
    }

    /// True for a range of more than one port.
    pub fn is_range(self) -> bool {
        self.last > self.first
    }

    /// True if `port` is in it.
    pub fn contains(self, port: u16) -> bool {
        (self.first..=self.last).contains(&port)
    }

    /// True if the two have a port in common.
    pub fn overlaps(self, other: Self) -> bool {
        self.first <= other.last && other.first <= self.last
    }

    /// `443`, `8000-8010`.
    pub fn parse(text: &str) -> Result<Self, String> {
        let text = text.trim();
        let port = |t: &str| {
            t.trim()
                .parse::<u16>()
                .ok()
                .filter(|p| *p > 0)
                .ok_or_else(|| format!("\"{}\" is no port (1-65535)", t.trim()))
        };
        if text.is_empty() {
            return Err("a port is needed, e.g. 443 or 8000-8010".into());
        }
        match text.split_once('-') {
            Some((a, b)) => {
                let (first, last) = (port(a)?, port(b)?);
                if first > last {
                    return Err(format!("{first}-{last}: the first port comes first"));
                }
                Ok(Self { first, last })
            }
            None => port(text).map(Self::single),
        }
    }
}

impl fmt::Display for PortRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_range() {
            write!(f, "{}-{}", self.first, self.last)
        } else {
            write!(f, "{}", self.first)
        }
    }
}

/// A port forward of a client: what comes in at its uplink on `ports`
/// (from `from`, or anyone) goes to the device `to` in VLAN `vlan`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Forward {
    /// What it is called (shown, nothing else).
    pub name: Option<String>,
    /// The VLAN of the device (its ID in the network).
    pub vlan: u16,
    /// TCP, UDP or both.
    pub proto: Proto,
    /// The ports at the uplink.
    pub ports: PortRange,
    /// The device.
    pub to: IpAddr,
    /// Its port, if another one than outside (only for a single port: a
    /// range keeps its numbers).
    pub to_port: Option<u16>,
    /// Only from these senders; empty: from anyone.
    pub from: BTreeSet<IpNet>,
    /// The interface of the box it comes in at; `None`: the uplink of its
    /// VLAN (that of its breakout, or the one of the default route).
    pub uplink: Option<String>,
    /// NAT reflection: the devices of the VLAN reach it by the public
    /// address of the box too.
    pub reflection: bool,
    /// Switched on.
    pub enabled: bool,
}

impl Forward {
    /// A forward of `proto` `ports` to `to` in `vlan`, on, with NAT
    /// reflection.
    pub fn new(vlan: u16, proto: Proto, ports: PortRange, to: IpAddr) -> Self {
        Self {
            name: None,
            vlan,
            proto,
            ports,
            to,
            to_port: None,
            from: BTreeSet::new(),
            uplink: None,
            reflection: true,
            enabled: true,
        }
    }

    /// True for a device with an IPv6 address.
    pub fn is_v6(&self) -> bool {
        self.to.is_ipv6()
    }

    /// The port of the device for `port` outside.
    pub fn inner_port(&self, port: u16) -> u16 {
        self.to_port.unwrap_or(port)
    }

    /// `10.20.0.5`, `10.20.0.5:80`, `[2001:db8::5]:80`.
    pub fn target(&self) -> String {
        target_text(self.to, self.to_port)
    }

    /// `TCP 443 → 10.20.0.5:80` (for messages).
    pub fn summary(&self) -> String {
        format!("{} {} → {}", self.proto.label(), self.ports, self.target())
    }

    /// Its name, or [`Self::summary`].
    pub fn title(&self) -> String {
        match &self.name {
            Some(name) => format!("\"{name}\" ({})", self.summary()),
            None => self.summary(),
        }
    }

    /// True if `self` and `other` would take the same packets, should they
    /// come in at the same uplink.
    pub fn collides(&self, other: &Self) -> bool {
        self.is_v6() == other.is_v6()
            && self.proto.meets(other.proto)
            && self.ports.overlaps(other.ports)
    }
}

/// `10.20.0.5`, `10.20.0.5:80`, `2001:db8::5`, `[2001:db8::5]:80`.
pub fn target_text(to: IpAddr, port: Option<u16>) -> String {
    match (to, port) {
        (addr, None) => addr.to_string(),
        (IpAddr::V4(a), Some(p)) => format!("{a}:{p}"),
        (IpAddr::V6(a), Some(p)) => format!("[{a}]:{p}"),
    }
}

/// Reads a device: `10.20.0.5`, `10.20.0.5:80`, `2001:db8::5`,
/// `[2001:db8::5]:80`.
pub fn parse_target(text: &str) -> Result<(IpAddr, Option<u16>), String> {
    let text = text.trim();
    let bad = || {
        format!("\"{text}\" is no device address like 10.20.0.5, 10.20.0.5:80 or [2001:db8::5]:80")
    };
    if text.is_empty() {
        return Err("the address of the device is needed, e.g. 10.20.0.5".into());
    }
    let port = |p: &str| {
        p.parse::<u16>()
            .ok()
            .filter(|p| *p > 0)
            .ok_or_else(|| format!("\"{p}\" is no port (1-65535)"))
    };
    if let Some(rest) = text.strip_prefix('[') {
        let (addr, tail) = rest.split_once(']').ok_or_else(bad)?;
        let addr = addr.parse::<std::net::Ipv6Addr>().map_err(|_| bad())?;
        let port = match tail {
            "" => None,
            tail => Some(port(tail.strip_prefix(':').ok_or_else(bad)?)?),
        };
        return Ok((IpAddr::V6(addr), port));
    }
    if let Ok(addr) = text.parse::<IpAddr>() {
        return Ok((addr, None));
    }
    let (addr, p) = text.rsplit_once(':').ok_or_else(bad)?;
    let addr = addr.parse::<Ipv4Addr>().map_err(|_| bad())?;
    Ok((IpAddr::V4(addr), Some(port(p)?)))
}

/// Why `to` cannot be a device, if it cannot: it must be a unicast address
/// of a device (not the box's router address, loopback, multicast, link
/// local, ...).
pub fn target_error(to: IpAddr) -> Option<String> {
    let why = match to {
        IpAddr::V4(a) if a == crate::breakout::ROUTER_ADDRESS => {
            "is the address of the box in the VLAN"
        }
        IpAddr::V4(a) if a.is_unspecified() || a.octets()[0] == 0 => "is no address of a device",
        IpAddr::V4(a) if a.is_loopback() => "is a loopback address",
        IpAddr::V4(a) if a.is_multicast() || a.is_broadcast() || a.octets()[0] >= 240 => {
            "is no unicast address"
        }
        IpAddr::V4(a) if a.is_link_local() => "is a link-local address",
        IpAddr::V6(a) if a.is_unspecified() || a.is_loopback() => "is no address of a device",
        IpAddr::V6(a) if a.is_multicast() => "is no unicast address",
        IpAddr::V6(a) if a.is_unicast_link_local() => "is a link-local address",
        IpAddr::V6(a) if a.to_ipv4_mapped().is_some() => {
            "is an IPv4 address in IPv6 form: write it as IPv4"
        }
        _ => return None,
    };
    Some(format!("{to} {why}"))
}

/// Reads the senders a forward takes (`--from`, the form's field): networks
/// or addresses separated by commas or spaces; empty, `any` or `all`: from
/// anyone.
pub fn parse_from(text: &str) -> Result<BTreeSet<IpNet>, String> {
    if matches!(text.trim(), "any" | "all" | "anyone") {
        return Ok(BTreeSet::new());
    }
    crate::breakout::parse_except(text)
}

/// The senders as the form and the lists show them: `anyone` when empty.
pub fn from_text(from: &BTreeSet<IpNet>) -> String {
    if from.is_empty() {
        "anyone".into()
    } else {
        from.iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ports_and_targets_are_read_and_written() {
        assert_eq!(PortRange::parse("443"), Ok(PortRange::single(443)));
        let range = PortRange::parse(" 8000-8010 ").unwrap();
        assert_eq!(
            (range.first, range.last, range.to_string()),
            (8000, 8010, "8000-8010".into())
        );
        assert!(PortRange::parse("0").is_err());
        assert!(PortRange::parse("9-8").is_err());
        assert!(PortRange::parse("").is_err());
        for text in [
            "10.20.0.5",
            "10.20.0.5:80",
            "2001:db8::5",
            "[2001:db8::5]:80",
        ] {
            let (to, port) = parse_target(text).unwrap();
            assert_eq!(target_text(to, port), text);
        }
        assert!(parse_target("[2001:db8::5]80").is_err());
        assert!(parse_target("10.20.0.5:0").is_err());
        assert!(parse_target("nas").is_err());
        assert!(target_error("192.0.0.8".parse().unwrap()).is_some());
        assert!(target_error("fe80::1".parse().unwrap()).is_some());
        assert!(target_error("10.20.0.5".parse().unwrap()).is_none());
        assert_eq!(Proto::parse("TCP+UDP"), Some(Proto::Both));
        assert!(Proto::Both.meets(Proto::Udp) && !Proto::Tcp.meets(Proto::Udp));
        assert_eq!(parse_from("any"), Ok(BTreeSet::new()));
    }
}
