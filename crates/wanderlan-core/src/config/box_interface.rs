//! The box interfaces of a site (`[interfaces.<VLAN>]` in `local.toml`): an
//! address of its own for the box in a VLAN of the network
//! ([`crate::boxif`]). What one may say is checked here
//! ([`BoxInterface::problems`]), without the rest of the configuration.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use ipnet::{IpNet, Ipv4Net, Ipv6Net};

use super::model::PortRange;

/// The box interfaces of one segment of the site, by VLAN in the network.
pub type BoxInterfaces = BTreeMap<u16, BoxInterface>;

/// The most entries of a list (`routes`, `allow`, `allow_from`, `dns`,
/// `dns_domains`).
pub const BOX_LIST_MAX: usize = 64;

/// One box interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoxInterface {
    /// Where its MAC address comes from.
    pub mac: BoxMac,
    /// Its IPv4 address.
    pub ipv4: BoxIpv4,
    /// The gateway of the VLAN, instead of the one DHCP names; only for
    /// [`Self::routes`] and [`Self::default_route`].
    pub gateway: Option<Ipv4Addr>,
    /// Its IPv6 address.
    pub ipv6: BoxIpv6,
    /// As [`Self::gateway`], instead of the router that advertises itself.
    pub gateway6: Option<Ipv6Addr>,
    /// Networks behind the gateway the box reaches through this interface
    /// and answers there. Without them only the subnet of the VLAN.
    pub routes: BTreeSet<IpNet>,
    /// New connections of the box to everywhere else leave here too.
    pub default_route: bool,
    /// DNS servers, instead of those of DHCP, for [`Self::dns_domains`].
    pub dns: Vec<IpAddr>,
    /// The domains they are asked for; empty: none (only shown).
    pub dns_domains: Vec<String>,
    /// What the VLAN reaches on the box.
    pub allow: BTreeSet<BoxService>,
    /// Who may, of the senders the box answers; empty: all of them.
    pub allow_from: BTreeSet<IpNet>,
}

impl Default for BoxInterface {
    fn default() -> Self {
        Self {
            mac: BoxMac::Derived,
            ipv4: BoxIpv4::Dhcp,
            gateway: None,
            ipv6: BoxIpv6::Off,
            gateway6: None,
            routes: BTreeSet::new(),
            default_route: false,
            dns: Vec::new(),
            dns_domains: Vec::new(),
            allow: Self::default_allow(),
            allow_from: BTreeSet::new(),
        }
    }
}

/// Where the MAC address of a box interface comes from.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum BoxMac {
    /// Computed from the box, the network and the VLAN
    /// ([`crate::boxif::derived_mac`]).
    #[default]
    Derived,
    /// Drawn once by the daemon, which writes it into the file (`None`:
    /// not drawn yet).
    Random(Option<[u8; 6]>),
    /// Entered by the user.
    Manual([u8; 6]),
}

/// The IPv4 address of a box interface.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum BoxIpv4 {
    /// From the DHCP server of the VLAN.
    #[default]
    Dhcp,
    /// This one, with the prefix of its subnet.
    Static(Ipv4Net),
    /// None.
    Off,
}

/// The IPv6 address of a box interface.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum BoxIpv6 {
    /// None, and no IPv6 on the interface at all.
    #[default]
    Off,
    /// From the router advertisements of the VLAN (SLAAC) and the MAC.
    Slaac,
    /// This one, with the prefix of its subnet.
    Static(Ipv6Net),
}

/// A service of the box the VLAN reaches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BoxService {
    /// TCP 22.
    Ssh,
    /// Echo requests, ICMP and ICMPv6.
    Ping,
    /// TCP 80.
    Http,
    /// TCP 443.
    Https,
    /// UDP 161.
    Snmp,
    /// These TCP ports.
    Tcp(PortRange),
    /// These UDP ports.
    Udp(PortRange),
}

impl BoxService {
    /// Those with a name, as they are written.
    pub const NAMED: [(Self, &'static str); 5] = [
        (Self::Ssh, "ssh"),
        (Self::Ping, "ping"),
        (Self::Http, "http"),
        (Self::Https, "https"),
        (Self::Snmp, "snmp"),
    ];

    /// Its TCP ports.
    pub fn tcp(self) -> Option<PortRange> {
        match self {
            Self::Ssh => Some(PortRange::single(22)),
            Self::Http => Some(PortRange::single(80)),
            Self::Https => Some(PortRange::single(443)),
            Self::Tcp(ports) => Some(ports),
            Self::Ping | Self::Snmp | Self::Udp(_) => None,
        }
    }

    /// Its UDP ports.
    pub fn udp(self) -> Option<PortRange> {
        match self {
            Self::Snmp => Some(PortRange::single(161)),
            Self::Udp(ports) => Some(ports),
            _ => None,
        }
    }
}

impl fmt::Display for BoxService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tcp(ports) => write!(f, "tcp/{ports}"),
            Self::Udp(ports) => write!(f, "udp/{ports}"),
            named => f.write_str(
                Self::NAMED
                    .iter()
                    .find(|(service, _)| service == named)
                    .map_or("", |(_, name)| name),
            ),
        }
    }
}

impl FromStr for BoxService {
    type Err = String;

    /// `ssh`, `ping`, …, `tcp/8443`, `udp/5000-5010`.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let text = text.trim().to_ascii_lowercase();
        if let Some((service, _)) = Self::NAMED.iter().find(|(_, name)| *name == text) {
            return Ok(*service);
        }
        let ports = |ports: &str| PortRange::parse(ports).map_err(|e| format!("\"{text}\": {e}"));
        match text.split_once('/') {
            Some(("tcp", p)) => Ok(Self::Tcp(ports(p)?)),
            Some(("udp", p)) => Ok(Self::Udp(ports(p)?)),
            _ => Err(format!(
                "\"{text}\" is no service: ssh, ping, http, https, snmp, or ports such as tcp/8443 or udp/5000-5010"
            )),
        }
    }
}

/// A MAC address from its text (`02:00:5e:00:53:01`, also with `-`).
pub fn parse_mac(text: &str) -> Option<[u8; 6]> {
    let mut out = [0u8; 6];
    let mut parts = text.trim().split([':', '-']);
    for byte in &mut out {
        let part = parts.next().filter(|p| p.len() == 2)?;
        // (from_str_radix takes a sign, which two digits leave no room for
        // but in "+5".)
        if !part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        *byte = u8::from_str_radix(part, 16).ok()?;
    }
    parts.next().is_none().then_some(out)
}

/// Why `mac` cannot be the address of a device, if it cannot.
fn mac_error(mac: [u8; 6]) -> Option<&'static str> {
    if mac[0] & 1 != 0 {
        Some(
            "is a group address (the last bit of its first byte is set); a device has a unicast one",
        )
    } else if mac == [0; 6] {
        Some("is no address")
    } else if mac.starts_with(&crate::boxif::RESERVED_MACS) {
        Some("is in the range of wanderlan's other interfaces (02:77:6c)")
    } else {
        None
    }
}

impl BoxMac {
    /// What kind it is: `derived`, `random`, `manual`.
    pub fn kind(self) -> &'static str {
        match self {
            Self::Derived => "derived",
            Self::Random(_) => "random",
            Self::Manual(_) => "manual",
        }
    }

    /// The address it says itself.
    pub fn address(self) -> Option<[u8; 6]> {
        match self {
            Self::Derived => None,
            Self::Random(mac) => mac,
            Self::Manual(mac) => Some(mac),
        }
    }
}

impl fmt::Display for BoxMac {
    /// As written: `derived`, `random`, `random:<MAC>` or the MAC.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = crate::breakout::mac_text;
        match self {
            Self::Derived => f.write_str("derived"),
            Self::Random(None) => f.write_str("random"),
            Self::Random(Some(mac)) => write!(f, "random:{}", text(mac)),
            Self::Manual(mac) => f.write_str(&text(mac)),
        }
    }
}

impl FromStr for BoxMac {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let text = text.trim().to_ascii_lowercase();
        let mac = |t: &str| {
            let mac = parse_mac(t).ok_or_else(|| {
                format!(
                    "\"{text}\" is not derived, random or a MAC address such as 02:00:5e:00:53:01"
                )
            })?;
            mac_error(mac).map_or(Ok(mac), |why| Err(format!("{t} {why}")))
        };
        match text.as_str() {
            "derived" => Ok(Self::Derived),
            "random" => Ok(Self::Random(None)),
            _ => match text.strip_prefix("random:") {
                Some(drawn) => mac(drawn).map(|m| Self::Random(Some(m))),
                None => mac(&text).map(Self::Manual),
            },
        }
    }
}

impl fmt::Display for BoxIpv4 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Dhcp => f.write_str("dhcp"),
            Self::Off => f.write_str("off"),
            Self::Static(net) => write!(f, "{net}"),
        }
    }
}

impl FromStr for BoxIpv4 {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let text = text.trim().to_ascii_lowercase();
        match text.as_str() {
            "dhcp" => return Ok(Self::Dhcp),
            "off" => return Ok(Self::Off),
            _ => {}
        }
        if text.parse::<Ipv4Addr>().is_ok() {
            return Err(format!(
                "\"{text}\" needs the prefix of its subnet, e.g. {text}/24"
            ));
        }
        text.parse().map(Self::Static).map_err(|_| {
            format!(
                "\"{text}\" is not dhcp, off or an address with its prefix such as 192.0.2.57/24"
            )
        })
    }
}

impl fmt::Display for BoxIpv6 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Off => f.write_str("off"),
            Self::Slaac => f.write_str("slaac"),
            Self::Static(net) => write!(f, "{net}"),
        }
    }
}

impl FromStr for BoxIpv6 {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let text = text.trim().to_ascii_lowercase();
        match text.as_str() {
            "off" => return Ok(Self::Off),
            "slaac" => return Ok(Self::Slaac),
            _ => {}
        }
        if text.parse::<Ipv6Addr>().is_ok() {
            return Err(format!(
                "\"{text}\" needs the prefix of its subnet, e.g. {text}/64"
            ));
        }
        text.parse().map(Self::Static).map_err(|_| {
            format!(
                "\"{text}\" is not off, slaac or an address with its prefix such as 2001:db8::57/64"
            )
        })
    }
}

/// The parts of a list as a command or a form takes it: separated by
/// commas or spaces; empty or `none`: none.
pub fn list_parts(text: &str) -> impl Iterator<Item = &str> {
    let text = match text.trim() {
        "none" => "",
        text => text,
    };
    text.split(|c: char| c == ',' || c.is_whitespace())
        .filter(|part| !part.is_empty())
}

/// Reads a list of services (`ssh,ping,tcp/8443`).
pub fn parse_services(text: &str) -> Result<BTreeSet<BoxService>, String> {
    list_parts(text).map(str::parse).collect()
}

/// Reads a list of networks or addresses (`198.51.100.0/24`).
pub fn parse_networks(text: &str) -> Result<BTreeSet<IpNet>, String> {
    crate::breakout::parse_except(text)
}

/// Reads a list of DNS servers.
pub fn parse_servers(text: &str) -> Result<Vec<IpAddr>, String> {
    list_parts(text)
        .map(|part| {
            part.parse()
                .map_err(|_| format!("\"{part}\" is not an IP address"))
        })
        .collect()
}

/// Reads a list of domains (`corp.example`, lowercase, without a dot at
/// its end).
pub fn parse_domains(text: &str) -> Result<Vec<String>, String> {
    list_parts(text).map(parse_domain).collect()
}

/// One domain.
pub fn parse_domain(text: &str) -> Result<String, String> {
    let name = text.trim().trim_matches('.').to_ascii_lowercase();
    let label = |l: &str| {
        (1..=63).contains(&l.len())
            && l.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            && !l.starts_with('-')
            && !l.ends_with('-')
    };
    if name.len() <= 253 && name.split('.').all(label) {
        Ok(name)
    } else {
        Err(format!("\"{text}\" is not a domain such as corp.example"))
    }
}

/// A list as it is shown and as the commands take it.
pub fn show_list<T: fmt::Display>(list: impl IntoIterator<Item = T>) -> String {
    let parts: Vec<String> = list.into_iter().map(|v| v.to_string()).collect();
    if parts.is_empty() {
        "none".into()
    } else {
        parts.join(",")
    }
}

/// The keys of a box interface in `local.toml`, as [`BoxInterface::set`]
/// and [`BoxInterface::show`] take them.
pub const BOX_KEYS: [&str; 11] = [
    "mac",
    "ipv4",
    "gateway",
    "ipv6",
    "gateway6",
    "routes",
    "default_route",
    "dns",
    "dns_domains",
    "allow",
    "allow_from",
];

/// Reads a gateway; empty, `auto` or `none`: the one of DHCP or of the
/// router, if there is one.
fn parse_gateway<T: FromStr>(text: &str, family: &str) -> Result<Option<T>, String> {
    match text.trim() {
        "" | "auto" | "none" => Ok(None),
        text => text
            .parse()
            .map(Some)
            .map_err(|_| format!("\"{text}\" is not an {family} address")),
    }
}

impl BoxInterface {
    /// Sets one of [`BOX_KEYS`] from its text, as a command or a form takes
    /// it: lists separated by commas or spaces (`none`: empty), yes or no as
    /// `on` and `off`.
    pub fn set(&mut self, key: &str, text: &str) -> Result<(), String> {
        match key {
            "mac" => self.mac = text.parse()?,
            "ipv4" => self.ipv4 = text.parse()?,
            "gateway" => self.gateway = parse_gateway(text, "IPv4")?,
            "ipv6" => self.ipv6 = text.parse()?,
            "gateway6" => self.gateway6 = parse_gateway(text, "IPv6")?,
            "routes" => self.routes = parse_networks(text)?,
            "default_route" => {
                self.default_route = match text.trim() {
                    "on" => true,
                    "off" => false,
                    text => return Err(format!("\"{text}\" is neither on nor off")),
                }
            }
            "dns" => self.dns = parse_servers(text)?,
            "dns_domains" => self.dns_domains = parse_domains(text)?,
            "allow" => self.allow = parse_services(text)?,
            "allow_from" => self.allow_from = parse_networks(text)?,
            _ => return Err(format!("a box interface has no setting {key}")),
        }
        Ok(())
    }

    /// One of [`BOX_KEYS`] as [`Self::set`] takes it.
    pub fn show(&self, key: &str) -> String {
        let gateway = |g: Option<String>| g.unwrap_or_else(|| "auto".into());
        match key {
            "mac" => self.mac.to_string(),
            "ipv4" => self.ipv4.to_string(),
            "gateway" => gateway(self.gateway.map(|g| g.to_string())),
            "ipv6" => self.ipv6.to_string(),
            "gateway6" => gateway(self.gateway6.map(|g| g.to_string())),
            "routes" => show_list(&self.routes),
            "default_route" => if self.default_route { "on" } else { "off" }.into(),
            "dns" => show_list(&self.dns),
            "dns_domains" => show_list(&self.dns_domains),
            "allow" => show_list(&self.allow),
            "allow_from" => show_list(&self.allow_from),
            _ => String::new(),
        }
    }

    /// What is open without a word about it: SSH and ping.
    pub fn default_allow() -> BTreeSet<BoxService> {
        BTreeSet::from([BoxService::Ssh, BoxService::Ping])
    }

    /// It has a gateway to send through, or may get one (from DHCP, from
    /// the advertisements of a router).
    fn may_have_gateway(&self, v6: bool) -> bool {
        if v6 {
            self.gateway6.is_some() || self.ipv6 == BoxIpv6::Slaac
        } else {
            self.gateway.is_some() || self.ipv4 == BoxIpv4::Dhcp
        }
    }

    /// What is wrong with it by itself: the key and why.
    pub fn problems(&self) -> Vec<(&'static str, String)> {
        let mut out = Vec::new();
        let mut say = |key: &'static str, what: String| out.push((key, what));
        if self.ipv4 == BoxIpv4::Off && self.ipv6 == BoxIpv6::Off {
            say(
                "ipv4",
                "neither IPv4 nor IPv6: the interface would have no address; remove it instead"
                    .into(),
            );
        }
        if let BoxIpv4::Static(net) = self.ipv4 {
            let a = net.addr();
            if a.is_unspecified() || a.is_loopback() || a.is_multicast() || a.is_broadcast() {
                say("ipv4", format!("{a} is not an address of a device"));
            } else if net.prefix_len() < 8 {
                say(
                    "ipv4",
                    format!("/{} is no subnet of a VLAN", net.prefix_len()),
                );
            } else if net.prefix_len() < 31 && (a == net.network() || a == net.broadcast()) {
                say(
                    "ipv4",
                    format!("{a} is the network or broadcast address of {}", net.trunc()),
                );
            }
            if let Some(gateway) = self.gateway {
                if gateway == a {
                    say(
                        "gateway",
                        format!("{gateway} is the address of the interface itself"),
                    );
                } else if !net.contains(&gateway) {
                    say(
                        "gateway",
                        format!("the gateway {gateway} is not in the subnet {}", net.trunc()),
                    );
                }
            }
        }
        if self.gateway.is_some() && self.ipv4 == BoxIpv4::Off {
            say("gateway", "there is a gateway but no IPv4 address".into());
        }
        if let BoxIpv6::Static(net) = self.ipv6 {
            let a = net.addr();
            if a.is_unspecified() || a.is_loopback() || a.is_multicast() {
                say("ipv6", format!("{a} is not an address of a device"));
            } else if a.is_unicast_link_local() {
                say(
                    "ipv6",
                    format!("{a} is a link-local address; the interface has one of its own anyway"),
                );
            } else if a.to_ipv4_mapped().is_some() {
                say(
                    "ipv6",
                    format!("{a} is an IPv4-mapped address: write it as ipv4"),
                );
            } else if net.prefix_len() < 16 {
                say(
                    "ipv6",
                    format!("/{} is no subnet of a VLAN", net.prefix_len()),
                );
            }
            if let Some(gateway) = self.gateway6 {
                if gateway == a {
                    say(
                        "gateway6",
                        format!("{gateway} is the address of the interface itself"),
                    );
                } else if !gateway.is_unicast_link_local() && !net.contains(&gateway) {
                    say(
                        "gateway6",
                        format!(
                            "the gateway {gateway} is neither in the subnet {} nor link-local",
                            net.trunc()
                        ),
                    );
                }
            }
        }
        if self.gateway6.is_some() && self.ipv6 == BoxIpv6::Off {
            say("gateway6", "there is a gateway but no IPv6 address".into());
        }
        for net in &self.routes {
            let v6 = net.network().is_ipv6();
            let (family, key) = if v6 {
                ("IPv6", "gateway6")
            } else {
                ("IPv4", "gateway")
            };
            let off = if v6 {
                self.ipv6 == BoxIpv6::Off
            } else {
                self.ipv4 == BoxIpv4::Off
            };
            if net.prefix_len() == 0 {
                say("routes", format!("{net} is everything: use default_route"));
            } else if off {
                say(
                    "routes",
                    format!("{net}: the interface has no {family} address"),
                );
            } else if !self.may_have_gateway(v6) {
                say(
                    "routes",
                    format!("{net} is reached through the gateway: {key} is missing"),
                );
            }
        }
        if self.default_route && !self.may_have_gateway(false) && !self.may_have_gateway(true) {
            say(
                "default_route",
                "a default route goes through the gateway: gateway is missing".into(),
            );
        }
        if !self.dns_domains.is_empty() && self.dns.is_empty() && self.ipv4 != BoxIpv4::Dhcp {
            say(
                "dns_domains",
                "there is no DNS server to ask for them: dns is missing".into(),
            );
        }
        for (key, len) in [
            ("routes", self.routes.len()),
            ("dns", self.dns.len()),
            ("dns_domains", self.dns_domains.len()),
            ("allow", self.allow.len()),
            ("allow_from", self.allow_from.len()),
        ] {
            if len > BOX_LIST_MAX {
                say(key, format!("at most {BOX_LIST_MAX} entries, got {len}"));
            }
        }
        out
    }

    /// Its keys in `local.toml`; the defaults are left out, but the ones
    /// that say what it is (`ipv4`) are always there.
    pub(super) fn render(&self, out: &mut String) {
        let quote = |text: String| toml::Value::String(text).to_string();
        let list = |items: Vec<String>| {
            let items: Vec<String> = items.into_iter().map(quote).collect();
            format!("[{}]", items.join(", "))
        };
        fn texts<T: fmt::Display>(items: impl IntoIterator<Item = T>) -> Vec<String> {
            items.into_iter().map(|i| i.to_string()).collect()
        }
        if self.mac != BoxMac::Derived {
            let _ = writeln!(out, "mac = {}", quote(self.mac.to_string()));
        }
        let _ = writeln!(out, "ipv4 = {}", quote(self.ipv4.to_string()));
        if let Some(gateway) = self.gateway {
            let _ = writeln!(out, "gateway = {}", quote(gateway.to_string()));
        }
        if self.ipv6 != BoxIpv6::Off {
            let _ = writeln!(out, "ipv6 = {}", quote(self.ipv6.to_string()));
        }
        if let Some(gateway) = self.gateway6 {
            let _ = writeln!(out, "gateway6 = {}", quote(gateway.to_string()));
        }
        if !self.routes.is_empty() {
            let _ = writeln!(out, "routes = {}", list(texts(&self.routes)));
        }
        if self.default_route {
            let _ = writeln!(out, "default_route = true");
        }
        if !self.dns.is_empty() {
            let _ = writeln!(out, "dns = {}", list(texts(&self.dns)));
        }
        if !self.dns_domains.is_empty() {
            let _ = writeln!(out, "dns_domains = {}", list(self.dns_domains.clone()));
        }
        if self.allow != Self::default_allow() {
            let _ = writeln!(out, "allow = {}", list(texts(&self.allow)));
        }
        if !self.allow_from.is_empty() {
            let _ = writeln!(out, "allow_from = {}", list(texts(&self.allow_from)));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(i: &BoxInterface) -> Vec<&'static str> {
        i.problems().into_iter().map(|(key, _)| key).collect()
    }

    #[test]
    fn a_mac_is_derived_random_or_entered() {
        for text in [
            "derived",
            "random",
            "random:da:4c:31:7e:05:9b",
            "02:00:5e:00:53:1e",
        ] {
            assert_eq!(text.parse::<BoxMac>().unwrap().to_string(), text);
        }
        assert_eq!(
            "02-00-5E-00-53-1E".parse::<BoxMac>().unwrap().to_string(),
            "02:00:5e:00:53:1e"
        );
        for wrong in [
            "",
            "fixed",
            "02:00:5e:00:53",
            "02:00:5e:00:53:1e:00",
            "02:00:5e:00:53:+e",
            // A group address, none, one of wanderlan's own.
            "01:00:5e:00:53:1e",
            "00:00:00:00:00:00",
            "random:02:77:6c:00:00:0a",
        ] {
            assert!(wrong.parse::<BoxMac>().is_err(), "{wrong}");
        }
    }

    #[test]
    fn the_services_are_names_or_ports() {
        let all = parse_services("ping, ssh tcp/8000-8010,udp/5000 ssh").unwrap();
        assert_eq!(show_list(&all), "ssh,ping,tcp/8000-8010,udp/5000");
        assert_eq!(parse_services("none").unwrap(), BTreeSet::new());
        assert_eq!(show_list(BTreeSet::<BoxService>::new()), "none");
        for wrong in ["telnet", "tcp", "tcp/", "tcp/0", "udp/10-5", "sctp/5"] {
            assert!(parse_services(wrong).is_err(), "{wrong}");
        }
    }

    #[test]
    fn addresses_need_their_prefix() {
        let e = "192.0.2.57".parse::<BoxIpv4>().unwrap_err();
        assert!(e.contains("192.0.2.57/24"), "{e}");
        let e = "2001:db8::57".parse::<BoxIpv6>().unwrap_err();
        assert!(e.contains("2001:db8::57/64"), "{e}");
        // The address stays as it is (no host bits cleared).
        assert_eq!(
            "192.0.2.57/24".parse::<BoxIpv4>().unwrap().to_string(),
            "192.0.2.57/24"
        );
    }

    #[test]
    fn every_key_is_set_from_the_text_it_shows() {
        let mut i = BoxInterface::default();
        for (key, text) in BOX_KEYS.iter().zip([
            "02:00:5e:00:53:1e",
            "192.0.2.57/24",
            "192.0.2.1",
            "2001:db8::57/64",
            "fe80::1",
            "198.51.100.0/24",
            "on",
            "192.0.2.53",
            "corp.example",
            "ssh,tcp/8443",
            "192.0.2.0/25",
        ]) {
            assert_ne!(i.show(key), text, "{key}");
            i.set(key, text).unwrap();
            assert_eq!(i.show(key), text, "{key}");
            assert!(i.set(key, "wrong!").is_err(), "{key}");
        }
        assert_eq!(i.problems(), []);
        let default = BoxInterface::default();
        for key in BOX_KEYS {
            i.set(key, &default.show(key)).unwrap();
        }
        assert_eq!(i, default);
        assert!(i.set("vlan", "10").is_err());
    }

    #[test]
    fn domains_are_checked() {
        assert_eq!(
            parse_domains("Corp.Example., lan").unwrap(),
            ["corp.example", "lan"]
        );
        for wrong in ["a..b", "-a.example", "a b/c", "x\"y", "~corp"] {
            assert!(parse_domain(wrong).is_err(), "{wrong}");
        }
    }

    #[test]
    fn what_does_not_fit_together_is_named_by_its_key() {
        let ok = BoxInterface::default();
        assert_eq!(keys(&ok), [""; 0]);
        let fixed = |net: &str, gateway: Option<&str>| BoxInterface {
            ipv4: net.parse().unwrap(),
            gateway: gateway.map(|g| g.parse().unwrap()),
            ..BoxInterface::default()
        };
        assert_eq!(keys(&fixed("192.0.2.57/24", Some("192.0.2.1"))), [""; 0]);
        assert_eq!(keys(&fixed("192.0.2.57/24", None)), [""; 0]);
        assert_eq!(keys(&fixed("192.0.2.0/24", None)), ["ipv4"]);
        assert_eq!(keys(&fixed("192.0.2.255/24", None)), ["ipv4"]);
        assert_eq!(keys(&fixed("192.0.2.0/31", None)), [""; 0]);
        assert_eq!(keys(&fixed("224.0.0.5/24", None)), ["ipv4"]);
        assert_eq!(
            keys(&fixed("192.0.2.57/24", Some("198.51.100.1"))),
            ["gateway"]
        );
        assert_eq!(keys(&fixed("off", None)), ["ipv4"]);

        // Networks behind the gateway need one.
        let mut far = fixed("192.0.2.57/24", None);
        far.routes = parse_networks("198.51.100.0/24").unwrap();
        assert_eq!(keys(&far), ["routes"]);
        far.gateway = Some("192.0.2.1".parse().unwrap());
        assert_eq!(keys(&far), [""; 0]);
        far.routes = parse_networks("0.0.0.0/0").unwrap();
        assert_eq!(keys(&far), ["routes"]);
        far.routes = parse_networks("2001:db8:5::/48").unwrap();
        assert_eq!(keys(&far), ["routes"], "no IPv6 address");

        let mut all = fixed("192.0.2.57/24", None);
        all.default_route = true;
        assert_eq!(keys(&all), ["default_route"]);
    }
}
