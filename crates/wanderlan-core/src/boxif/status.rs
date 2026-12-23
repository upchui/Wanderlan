//! What the status says of a box interface: one form for the API, the
//! command line and the TUI, with the sentences they share.

use std::net::{IpAddr, Ipv4Addr};

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use super::{BoxSpec, route::Live};
use crate::config::{BoxIpv4, BoxIpv6, BoxMac};

/// How a box interface is.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BoxHealth {
    /// It has the address it is to have.
    Ok,
    /// It waits for one (DHCP, a router, the check whether it is free).
    Waiting,
    /// It does not work, or another device gets in its way.
    Error,
    /// It is not there, and is not to be now ([`BoxSpec::idle`]).
    #[default]
    Idle,
}

/// An address of a box interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoxAddress {
    /// With the prefix of its subnet.
    pub address: IpNet,
    /// `dhcp`, `static`, `slaac`.
    pub from: String,
    /// How long it is still valid; `None`: without end.
    #[serde(default)]
    pub valid_secs: Option<u64>,
}

/// A box interface in the status.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoxInterfaceStatus {
    /// Its VLAN in the network.
    pub vid: u16,
    /// The site whose tunnel has the trunk of its own it is at.
    #[serde(default)]
    pub tunnel: Option<String>,
    /// The end in the IP stack of the box.
    pub name: String,
    /// The bridge port.
    pub port: String,
    /// The bridge of its segment.
    pub bridge: String,
    /// Its MAC address; `None`: not drawn yet.
    #[serde(default)]
    pub mac: Option<String>,
    /// `derived`, `random`, `manual`.
    pub mac_kind: String,
    /// What a derived one was computed from: `machine id` and `serial
    /// number of the board`, `product UUID` or `identity of the site`; empty
    /// for the others.
    #[serde(default)]
    pub mac_parts: Vec<String>,
    /// `dhcp`, `static`, `off`.
    pub ipv4: String,
    /// `off`, `slaac`, `static`.
    pub ipv6: String,
    /// The addresses it has now.
    #[serde(default)]
    pub addresses: Vec<BoxAddress>,
    /// The VLAN gateways for replies beyond the subnet, one per family.
    #[serde(default)]
    pub gateways: Vec<IpAddr>,
    /// The DHCP server that gave the address.
    #[serde(default)]
    pub dhcp_server: Option<Ipv4Addr>,
    /// When the lease is renewed, in seconds.
    #[serde(default)]
    pub renew_secs: Option<u64>,
    /// Additional networks for new connections of the box.
    #[serde(default)]
    pub routes: Vec<IpNet>,
    /// New connections of the box to everywhere else are to leave here.
    #[serde(default)]
    pub default_route: bool,
    /// They do now (only while a tunnel with the VLAN is up).
    #[serde(default)]
    pub default_route_active: bool,
    /// DNS servers, entered or from DHCP.
    #[serde(default)]
    pub dns: Vec<IpAddr>,
    /// The domains they are asked for.
    #[serde(default)]
    pub dns_domains: Vec<String>,
    /// The box asks them.
    #[serde(default)]
    pub dns_applied: bool,
    /// What the VLAN reaches on the box.
    #[serde(default)]
    pub allow: Vec<String>,
    /// Who may, of those the box answers; empty: all of them.
    #[serde(default)]
    pub allow_from: Vec<IpNet>,
    /// How it is.
    #[serde(default)]
    pub state: BoxHealth,
    /// Why it is not [`BoxHealth::Ok`].
    #[serde(default)]
    pub reason: Option<String>,
    /// What else is to be known.
    #[serde(default)]
    pub notes: Vec<String>,
}

/// A list in a sentence.
fn words<T: ToString>(list: &[T]) -> String {
    let parts: Vec<String> = list.iter().map(ToString::to_string).collect();
    parts.join(", ")
}

impl BoxInterfaceStatus {
    /// What its settings say, with `live`; the rest is the caller's.
    pub fn of(spec: &BoxSpec, live: &Live) -> Self {
        let s = &spec.settings;
        let text = |list: &[&str]| list.iter().map(|t| (*t).to_string()).collect();
        let gateways: Vec<_> = [false, true]
            .into_iter()
            .filter_map(|v6| live.gateway(v6))
            .collect();
        Self {
            vid: spec.vid,
            tunnel: spec.tunnel_name.clone(),
            name: spec.name.clone(),
            port: spec.port.clone(),
            bridge: spec.bridge.clone(),
            mac: spec.mac.as_ref().map(crate::breakout::mac_text),
            mac_kind: s.mac.kind().into(),
            mac_parts: match s.mac {
                BoxMac::Derived => text(&spec.mac_parts),
                _ => Vec::new(),
            },
            ipv4: match s.ipv4 {
                BoxIpv4::Dhcp => "dhcp",
                BoxIpv4::Static(_) => "static",
                BoxIpv4::Off => "off",
            }
            .into(),
            ipv6: match s.ipv6 {
                BoxIpv6::Off => "off",
                BoxIpv6::Slaac => "slaac",
                BoxIpv6::Static(_) => "static",
            }
            .into(),
            default_route_active: s.default_route && spec.carried && !gateways.is_empty(),
            gateways,
            routes: s.routes.iter().copied().collect(),
            default_route: s.default_route,
            dns: s.dns.clone(),
            dns_domains: s.dns_domains.clone(),
            allow: s.allow.iter().map(ToString::to_string).collect(),
            allow_from: s.allow_from.iter().copied().collect(),
            ..Self::default()
        }
    }

    /// From where this interface can reply, before service restrictions.
    pub fn reach(&self) -> String {
        match (
            self.gateways.iter().any(IpAddr::is_ipv4),
            self.gateways.iter().any(IpAddr::is_ipv6),
        ) {
            (false, false) => "its own subnet only".into(),
            (true, false) if self.ipv6 != "off" => {
                "any IPv4 network and only its own IPv6 subnet".into()
            }
            (false, true) if self.ipv4 != "off" => {
                "any IPv6 network and only its own IPv4 subnet".into()
            }
            _ => "any network routed to the VLAN".into(),
        }
    }

    /// What is reached there and by whom, as a sentence.
    pub fn reachable(&self) -> String {
        if self.allow.is_empty() {
            return "Nothing on the box is reachable from the VLAN.".into();
        }
        let services = words(&self.allow);
        if self.allow_from.is_empty() {
            format!("{services} reachable from {}.", self.reach())
        } else {
            format!(
                "{services} allowed only from {}. Replies possible to {}.",
                words(&self.allow_from),
                self.reach()
            )
        }
    }

    /// The state in a few words: `ok, renews in 5h 12m`, `waits: DHCP`,
    /// `error: …`.
    pub fn state_text(&self) -> String {
        let reason = self.reason.as_deref().unwrap_or_default();
        match self.state {
            BoxHealth::Ok => {
                let mut out = "ok".to_string();
                if let Some(secs) = self.renew_secs {
                    out += &format!(", renews in {}", duration(secs));
                }
                if self.default_route_active {
                    out += ", default route";
                }
                out
            }
            BoxHealth::Waiting => format!("waiting: {reason}"),
            BoxHealth::Error => format!("error: {reason}"),
            BoxHealth::Idle => format!("idle: {reason}"),
        }
    }

    /// What a table leaves out of it, a line each: from where it is
    /// reached, what its MAC address was computed from, its gateway and DNS
    /// servers with whether they are used, the notes.
    pub fn details(&self) -> Vec<String> {
        let mut out = vec![self.reachable()];
        if !self.mac_parts.is_empty() {
            out.push(format!(
                "MAC address from: {}",
                self.mac_parts.join(" and ")
            ));
        }
        for gateway in &self.gateways {
            let mut line = format!("gateway {gateway} for replies beyond the subnet");
            let routes: Vec<_> = self
                .routes
                .iter()
                .filter(|net| net.addr().is_ipv6() == gateway.is_ipv6())
                .collect();
            if self.default_route_active {
                line += " and new connections (default route)";
            } else if !routes.is_empty() {
                line += &format!(" and new connections to {}", words(&routes));
            }
            out.push(line);
        }
        if !self.dns.is_empty() {
            let used = if self.dns_domains.is_empty() {
                "not used (the setting dns_domains names the domains they are asked for)".into()
            } else {
                format!("for {}", words(&self.dns_domains))
            };
            out.push(format!("DNS {}: {used}", words(&self.dns)));
        }
        out.extend(self.notes.iter().map(|n| format!("note: {n}")));
        out
    }

    /// The addresses, or `-`.
    pub fn address_text(&self) -> String {
        if self.addresses.is_empty() {
            return "-".into();
        }
        let all: Vec<String> = self
            .addresses
            .iter()
            .map(|a| a.address.to_string())
            .collect();
        all.join(", ")
    }

    /// How it gets its addresses: `dhcp`, `static`, `dhcp + slaac`.
    pub fn mode(&self) -> String {
        match (self.ipv4.as_str(), self.ipv6.as_str()) {
            (v4, "off") => v4.into(),
            ("off", v6) => format!("{v6} (IPv6)"),
            (v4, v6) => format!("{v4} + {v6} (IPv6)"),
        }
    }
}

/// `45s`, `12m`, `5h 12m`, `3d 4h`.
pub fn duration(secs: u64) -> String {
    match secs {
        0..60 => format!("{secs}s"),
        60..3600 => format!("{}m", secs / 60),
        3600..86_400 => format!("{}h {}m", secs / 3600, secs % 3600 / 60),
        _ => format!("{}d {}h", secs / 86_400, secs % 86_400 / 3600),
    }
}

#[cfg(test)]
mod tests {
    use super::super::route::tests::{live, spec};
    use super::*;
    use crate::config::BoxInterface;

    #[test]
    fn it_says_plainly_from_where_the_box_is_reached() {
        let of = |settings| BoxInterfaceStatus::of(&spec(settings), &live());
        let plain = of(BoxInterface::default());
        assert_eq!(
            plain.reachable(),
            "ssh, ping reachable from any network routed to the VLAN."
        );
        assert!(!plain.default_route_active);
        let routes = || ["198.51.100.0/24".parse().unwrap()].into();
        let routed = of(BoxInterface {
            routes: routes(),
            allow_from: routes(),
            ..BoxInterface::default()
        });
        assert_eq!(
            routed.reachable(),
            "ssh, ping allowed only from 198.51.100.0/24. Replies possible to any network \
             routed to the VLAN."
        );
        let all = of(BoxInterface {
            default_route: true,
            ..BoxInterface::default()
        });
        assert_eq!(all.reach(), plain.reach());
        assert!(all.default_route_active);
        // Without a gateway neither reaches further.
        let spec = spec(BoxInterface {
            routes: routes(),
            ..BoxInterface::default()
        });
        let without = Live {
            gateway: None,
            ..live()
        };
        let status = BoxInterfaceStatus::of(&spec, &without);
        assert_eq!(status.reach(), "its own subnet only");
    }

    #[test]
    fn a_gateway_must_fit_the_current_address_and_family() {
        let spec = spec(BoxInterface {
            ipv6: BoxIpv6::Slaac,
            default_route: true,
            ..BoxInterface::default()
        });
        let mut live = Live {
            v6: Some("2001:db8:10::57/64".parse().unwrap()),
            gateway6: Some("2001:db8:20::1".parse().unwrap()),
            ..live()
        };
        let status = BoxInterfaceStatus::of(&spec, &live);
        assert_eq!(
            status.reach(),
            "any IPv4 network and only its own IPv6 subnet"
        );
        for invalid in ["192.0.2.57", "192.0.2.255", "192.0.2.0", "198.51.100.1"] {
            live.gateway = Some(invalid.parse().unwrap());
            let status = BoxInterfaceStatus::of(&spec, &live);
            assert!(status.gateways.is_empty());
            assert!(!status.default_route_active);
        }
        live.gateway6 = Some("fe80::1".parse().unwrap());
        let status = BoxInterfaceStatus::of(&spec, &live);
        assert_eq!(
            status.reach(),
            "any IPv6 network and only its own IPv4 subnet"
        );
    }

    #[test]
    fn the_state_in_words() {
        let mut status = BoxInterfaceStatus {
            state: BoxHealth::Ok,
            renew_secs: Some(18_720),
            ..BoxInterfaceStatus::default()
        };
        assert_eq!(status.state_text(), "ok, renews in 5h 12m");
        status.state = BoxHealth::Waiting;
        status.reason = Some("DHCP for 4m".into());
        assert_eq!(status.state_text(), "waiting: DHCP for 4m");
        assert_eq!(status.address_text(), "-");
        assert_eq!(duration(59), "59s");
        assert_eq!(duration(270_000), "3d 3h");
    }

    #[test]
    fn a_status_of_another_version_is_read() {
        let status: BoxInterfaceStatus = serde_json::from_str(
            r#"{"vid": 10, "name": "wlh10", "port": "wlhp10", "bridge": "br0",
                "mac_kind": "derived", "ipv4": "dhcp", "ipv6": "off", "later": 1}"#,
        )
        .unwrap();
        assert_eq!(status.state, BoxHealth::Idle);
        let text = serde_json::to_string(&status).unwrap();
        assert!(text.contains(r#""state":"idle""#), "{text}");
    }
}
