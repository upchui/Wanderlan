//! The settings of this site that its user changes, by `wanderlan settings`
//! or in the Settings view of the terminal UI: read from text, written into
//! `local.toml` or (its ports) the own entry of this site in the network,
//! and shown. Every site sets its own; nobody those of another.
//!
//! What is read here the daemon accepts too: the fixed MSS in its range,
//! the trunk ports without `auto`, a name the bridge can have. The other
//! ranges (the commit timeout, the interval of the MTU check) and a bridge
//! named like a trunk port only the validation checks.

use std::time::Duration;

use super::{
    ConntrackSkip, Fastpath, Fragments, Local, MSS_MAX, MSS_MIN, Network, RpsMode, Shape,
    SitePorts, TunnelPin,
};
use crate::identity::SiteId;
use crate::topology::{self, TunnelKind};

/// A setting of this site.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Setting {
    /// Time to confirm a change on this site.
    CommitTimeout,
    /// How often this site measures the path MTU.
    MtuCheck,
    /// A fixed TCP MSS on this site's tunnels.
    Mss,
    /// UDP and TCP port of this site's daemon (its own entry in the network).
    ControlPort,
    /// UDP port of this site's tunnels (its own entry in the network).
    TunnelPort,
    /// RPS on the interfaces the tunnel packets come in by.
    RpsTransport,
    /// RPS on the trunk ports.
    RpsTrunk,
    /// RPS on the tunnel interfaces (after unpacking).
    RpsTunnel,
    /// Which tunnel packets skip connection tracking.
    SkipConntrack,
    /// Where packets too large for the path are split.
    Fragments,
    /// The shaper on the tunnels.
    Shape,
    /// The fast path of the local breakouts.
    BreakoutFastpath,
    /// The name of the bridge of the default trunk.
    Bridge,
}

impl Setting {
    /// Every setting.
    pub const ALL: [Self; 13] = [
        Self::CommitTimeout,
        Self::MtuCheck,
        Self::Mss,
        Self::ControlPort,
        Self::TunnelPort,
        Self::RpsTransport,
        Self::RpsTrunk,
        Self::RpsTunnel,
        Self::SkipConntrack,
        Self::Fragments,
        Self::Shape,
        Self::BreakoutFastpath,
        Self::Bridge,
    ];

    /// Its key in `local.toml` or in the entry of the site.
    pub fn key(self) -> &'static str {
        match self {
            Self::CommitTimeout => "commit_timeout",
            Self::MtuCheck => "mtu_probe_interval",
            Self::Mss => "mss",
            Self::ControlPort => "control_port",
            Self::TunnelPort => "tunnel_port",
            Self::RpsTransport => "rps_transport",
            Self::RpsTrunk => "rps_trunk",
            Self::RpsTunnel => "rps_tunnel",
            Self::SkipConntrack => "skip_conntrack",
            Self::Fragments => "fragments",
            Self::Shape => "shape",
            Self::BreakoutFastpath => "breakout_fastpath",
            Self::Bridge => "bridge",
        }
    }

    /// The setting of a key ([`Setting::key`]).
    pub fn from_key(key: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.key() == key)
    }

    /// The values of a setting that is one of a few, in the order they are
    /// offered; empty for one that is typed.
    pub fn choices(self) -> Vec<&'static str> {
        match self {
            Self::RpsTransport | Self::RpsTrunk | Self::RpsTunnel => {
                rps_modes(self).iter().map(|m| m.as_str()).collect()
            }
            Self::SkipConntrack => ConntrackSkip::ALL.iter().map(|m| m.as_str()).collect(),
            Self::Fragments => Fragments::ALL.iter().map(|m| m.as_str()).collect(),
            Self::BreakoutFastpath => Fastpath::ALL.iter().map(|m| m.as_str()).collect(),
            _ => Vec::new(),
        }
    }
}

/// The RPS modes a setting offers: the trunk ports are never `auto` (a
/// measurement between the boxes does not show the trunk's part).
fn rps_modes(setting: Setting) -> &'static [RpsMode] {
    match setting {
        Setting::RpsTrunk => &[RpsMode::Off, RpsMode::On],
        _ => &RpsMode::ALL,
    }
}

/// A value of a setting, as [`parse`] reads it. `None`: the network's
/// (the tunnel port: the one that goes with the control port; the bridge:
/// [`crate::BRIDGE_NAME`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// [`Setting::CommitTimeout`].
    CommitTimeout(Option<Duration>),
    /// [`Setting::MtuCheck`].
    MtuCheck(Option<Duration>),
    /// [`Setting::Mss`].
    Mss(Option<u16>),
    /// [`Setting::ControlPort`].
    ControlPort(Option<u16>),
    /// [`Setting::TunnelPort`].
    TunnelPort(Option<u16>),
    /// [`Setting::RpsTransport`].
    RpsTransport(RpsMode),
    /// [`Setting::RpsTrunk`].
    RpsTrunk(RpsMode),
    /// [`Setting::RpsTunnel`].
    RpsTunnel(RpsMode),
    /// [`Setting::SkipConntrack`].
    SkipConntrack(ConntrackSkip),
    /// [`Setting::Fragments`].
    Fragments(Fragments),
    /// [`Setting::Shape`].
    Shape(Shape),
    /// [`Setting::BreakoutFastpath`].
    BreakoutFastpath(Fastpath),
    /// [`Setting::Bridge`].
    Bridge(Option<String>),
}

/// Reads the value of `setting` from `text`. Empty or `default`: the
/// network's, or for a setting of this host alone its default.
pub fn parse(setting: Setting, text: &str) -> Result<Value, String> {
    let text = text.trim();
    let default = matches!(text, "" | "default");
    let duration = || -> Result<Option<Duration>, String> {
        if default {
            return Ok(None);
        }
        humantime::parse_duration(text)
            .map(Some)
            .map_err(|_| format!("\"{text}\" is not a duration like 60s or 5m"))
    };
    let number = |what: &str, min: u16, max: u16| -> Result<Option<u16>, String> {
        if default {
            return Ok(None);
        }
        match text.parse::<u16>() {
            Ok(n) if (min..=max).contains(&n) => Ok(Some(n)),
            _ => Err(format!("\"{text}\" is not {what} between {min} and {max}")),
        }
    };
    let rps = || -> Result<RpsMode, String> {
        let mode = choice::<RpsMode>(text, default)?;
        if !rps_modes(setting).contains(&mode) {
            return Err(
                "rps-trunk cannot be auto (a measurement between the boxes does not show the trunk's part): off or on".into(),
            );
        }
        Ok(mode)
    };
    Ok(match setting {
        Setting::CommitTimeout => Value::CommitTimeout(duration()?),
        Setting::MtuCheck => Value::MtuCheck(duration()?),
        Setting::Mss => Value::Mss(number("a number", MSS_MIN, MSS_MAX)?),
        Setting::ControlPort => Value::ControlPort(number("a port number", 1, u16::MAX)?),
        // A tunnel through NAT also sends from the port above it.
        Setting::TunnelPort => Value::TunnelPort(number("a port number", 1, u16::MAX - 1)?),
        Setting::RpsTransport => Value::RpsTransport(rps()?),
        Setting::RpsTrunk => Value::RpsTrunk(rps()?),
        Setting::RpsTunnel => Value::RpsTunnel(rps()?),
        Setting::SkipConntrack => Value::SkipConntrack(choice(text, default)?),
        Setting::Fragments => Value::Fragments(choice(text, default)?),
        Setting::Shape => Value::Shape(choice(text, default)?),
        Setting::BreakoutFastpath => Value::BreakoutFastpath(choice(text, default)?),
        Setting::Bridge if default || text == crate::BRIDGE_NAME => Value::Bridge(None),
        Setting::Bridge => match super::bridge_name_error(text) {
            Some(msg) => return Err(msg),
            None => Value::Bridge(Some(text.to_string())),
        },
    })
}

/// One of the values of a type, or its default.
fn choice<T>(text: &str, default: bool) -> Result<T, String>
where
    T: Default + std::str::FromStr<Err = String>,
{
    if default {
        Ok(T::default())
    } else {
        text.parse()
    }
}

/// Writes `value` into `local` or (the ports) into the entry of this site
/// `me` in `network`. Returns what changed, in a sentence.
pub fn apply(
    network: &mut Network,
    local: &mut Local,
    me: SiteId,
    value: Value,
) -> Result<String, String> {
    let shown = |text: Option<String>| text.unwrap_or_else(|| "the network's default".into());
    let duration =
        |d: Option<Duration>| shown(d.map(|d| humantime::format_duration(d).to_string()));
    let number = |n: Option<u16>| shown(n.map(|n| n.to_string()));
    Ok(match value {
        Value::CommitTimeout(d) => {
            local.commit_timeout = d;
            format!("The commit timeout of this site is {}", duration(d))
        }
        Value::MtuCheck(d) => {
            local.mtu_probe_interval = d;
            format!("This site checks the path MTU every {}", duration(d))
        }
        Value::Mss(mss) => {
            local.mss = mss;
            format!("The TCP MSS of this site is {}", number(mss))
        }
        Value::ControlPort(port) => {
            own_ports(network, me)?.control = port;
            format!("The control port of this site is {}", number(port))
        }
        Value::TunnelPort(port) => {
            own_ports(network, me)?.tunnel = port;
            format!("The tunnel port of this site is {}", number(port))
        }
        Value::RpsTransport(mode) => {
            local.rps_transport = mode;
            format!(
                "RPS on the interfaces the tunnel packets come in by: {}",
                mode.label()
            )
        }
        Value::RpsTrunk(mode) => {
            local.rps_trunk = mode;
            format!("RPS on the trunk ports of this site: {}", mode.label())
        }
        Value::RpsTunnel(mode) => {
            local.rps_tunnel = mode;
            format!(
                "RPS on the tunnel interfaces (after unpacking): {}",
                mode.label()
            )
        }
        Value::SkipConntrack(skip) => {
            local.skip_conntrack = skip;
            format!(
                "Tunnel packets that skip connection tracking: {}",
                skip.label()
            )
        }
        Value::Fragments(where_) => {
            local.fragments = where_;
            format!(
                "Packets too large for the path are split: {}",
                where_.label()
            )
        }
        Value::Shape(shape) => {
            local.shape = shape;
            match shape {
                Shape::Auto => format!(
                    "The tunnels of this site are shaped: {} (a tunnel not measured yet is not: `wanderlan speedtest <site>`)",
                    shape.label()
                ),
                _ => format!("The tunnels of this site are shaped: {}", shape.label()),
            }
        }
        Value::BreakoutFastpath(fastpath) => {
            local.breakout_fastpath = fastpath;
            format!(
                "The fast path of the local breakouts of this box: {}",
                fastpath.label()
            )
        }
        Value::Bridge(bridge) => {
            let before = local.bridge().to_string();
            local.bridge = bridge;
            let now = local.bridge();
            if now == before {
                format!("The bridge of the default trunk is {now}")
            } else {
                format!(
                    "The bridge of the default trunk is {now} instead of {before} (the trunk and the tunnels are off a bridge for a moment)"
                )
            }
        }
    })
}

/// Sets how the tunnel of this site `me` to `site` (a name or an identity)
/// runs: `mode` is `nat`, `auto` or `default` (`auto`). Returns what
/// changed, in a sentence.
pub fn apply_tunnel_mode(
    network: &Network,
    local: &mut Local,
    me: SiteId,
    site: &str,
    mode: &str,
) -> Result<String, String> {
    let pin = match mode.trim() {
        "default" | "" => TunnelPin::Auto,
        other => other.parse::<TunnelPin>()?,
    };
    let peer = network.find(site)?.id;
    let label = network.label(peer);
    let kind = topology::tunnels_for(network, me)
        .into_iter()
        .find(|t| t.peer.id == peer)
        .map(|t| t.kind);
    // `auto` still removes the entry of a tunnel that is gone.
    if kind.is_none() && !(pin == TunnelPin::Auto && local.tunnel_modes.contains_key(&peer)) {
        return Err(format!(
            "this site has no tunnel to \"{label}\"; a mode is only for the tunnel to a peer"
        ));
    }
    local.set_tunnel_pin(peer, pin);
    Ok(match (pin, kind) {
        (TunnelPin::Nat, Some(TunnelKind::Server)) => format!(
            "The tunnel to {label} sends from the tunnel port, one flow (set it on {label} too for both ways)"
        ),
        (TunnelPin::Nat, _) => {
            format!("The tunnel to {label} runs through NAT, one flow, whatever the test finds")
        }
        (TunnelPin::Auto, Some(TunnelKind::Server)) => {
            format!("The tunnel to {label} sends from a port per flow again (direct)")
        }
        (TunnelPin::Auto, Some(_)) => format!(
            "The tunnel to {label} runs as the test finds again (direct where the server reaches the client)"
        ),
        (TunnelPin::Auto, None) => format!("The mode of the tunnel to {label} is removed"),
    })
}

/// The tunnels set to run through NAT here, as shown.
pub fn show_tunnel_modes(network: &Network, local: &Local) -> String {
    let mut nat: Vec<String> = local
        .tunnel_modes
        .iter()
        .filter(|(_, m)| **m == TunnelPin::Nat)
        .map(|(id, _)| network.label(*id))
        .collect();
    nat.sort();
    if nat.is_empty() {
        "auto for every tunnel  (default)".into()
    } else {
        format!("nat (set here): {}; the others auto", nat.join(", "))
    }
}

/// The ports of this site `me`: in its own entry of the network.
fn own_ports(network: &mut Network, me: SiteId) -> Result<&mut SitePorts, String> {
    network
        .site_mut(me)
        .map(|s| &mut s.ports)
        .ok_or_else(|| "this site is not in its network".into())
}

/// The value of `setting` of this site `me` as it is shown, with where it
/// comes from: its own, the network's default, or the default of a setting
/// of this host alone.
pub fn show(network: &Network, local: &Local, me: SiteId, setting: Setting) -> String {
    let ports = network.site(me).map(|s| s.ports).unwrap_or_default();
    let from = |own: bool| if own { "" } else { "  (network default)" };
    let marked = |label: &str, is_default: bool| {
        format!("{label}{}", if is_default { "  (default)" } else { "" })
    };
    let duration = |d: Duration| humantime::format_duration(d).to_string();
    match setting {
        Setting::CommitTimeout => format!(
            "{}{}",
            duration(local.commit_timeout.unwrap_or(network.commit_timeout)),
            from(local.commit_timeout.is_some())
        ),
        // A fixed MSS: nothing is measured.
        Setting::MtuCheck if local.mss.or(network.mss).is_some() => "off (fixed MSS)".into(),
        Setting::MtuCheck => format!(
            "every {}{}",
            duration(
                local
                    .mtu_probe_interval
                    .unwrap_or(network.mtu_probe_interval)
            ),
            from(local.mtu_probe_interval.is_some())
        ),
        Setting::Mss => match local.mss.or(network.mss) {
            Some(mss) => format!("fixed {mss}{}", from(local.mss.is_some())),
            None => "from the path MTU".into(),
        },
        Setting::ControlPort => format!(
            "{} (UDP, TCP){}",
            network.control_port_of(me),
            from(ports.control.is_some())
        ),
        Setting::TunnelPort => format!(
            "{} (UDP){}",
            network.tunnel_port_of(me),
            match (ports.tunnel, ports.control, network.tunnel_port) {
                (Some(_), _, _) => "",
                // Follows the control port (of its own, or the network's).
                (None, Some(_), _) | (None, None, None) => "  (follows the control port)",
                (None, None, Some(_)) => "  (network default)",
            }
        ),
        Setting::RpsTransport => marked(
            local.rps_transport.label(),
            local.rps_transport == RpsMode::default(),
        ),
        Setting::RpsTrunk => marked(
            local.rps_trunk.label(),
            local.rps_trunk == RpsMode::default(),
        ),
        Setting::RpsTunnel => marked(
            local.rps_tunnel.label(),
            local.rps_tunnel == RpsMode::default(),
        ),
        Setting::SkipConntrack => marked(
            local.skip_conntrack.label(),
            local.skip_conntrack == ConntrackSkip::default(),
        ),
        Setting::Fragments => marked(
            local.fragments.label(),
            local.fragments == Fragments::default(),
        ),
        Setting::Shape => marked(&local.shape.label(), local.shape == Shape::default()),
        Setting::BreakoutFastpath => marked(
            local.breakout_fastpath.label(),
            local.breakout_fastpath == Fastpath::default(),
        ),
        Setting::Bridge => marked(local.bridge(), local.bridge.is_none()),
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;
    use crate::config::{Site, VlanSet};

    fn config() -> (Network, Local, SiteId) {
        let mut network = Network::new(VlanSet::all());
        network
            .sites
            .push(Site::new("heim", Ipv4Addr::new(10, 8, 0, 1)));
        let me = network.sites[0].id;
        let local = Local {
            self_id: Some(me),
            ..Local::default()
        };
        (network, local, me)
    }

    #[test]
    fn settings_are_parsed_applied_and_shown() {
        let (mut network, mut local, me) = config();
        let mut set = |setting: Setting, text: &str| -> Result<String, String> {
            let value = parse(setting, text)?;
            apply(&mut network, &mut local, me, value)
        };
        // The fixed MSS: as docs/configuration.md and the validation have it.
        for wrong in ["0", "100", "535", "1461", "65535", "x"] {
            assert_eq!(
                set(Setting::Mss, wrong).unwrap_err(),
                format!("\"{wrong}\" is not a number between 536 and 1460")
            );
        }
        assert_eq!(
            set(Setting::Mss, " 1300 ").unwrap(),
            "The TCP MSS of this site is 1300"
        );
        // The trunk ports have no auto, the others do.
        assert!(
            set(Setting::RpsTrunk, "auto")
                .unwrap_err()
                .starts_with("rps-trunk cannot be auto")
        );
        assert_eq!(Setting::RpsTrunk.choices(), ["off", "on"]);
        assert_eq!(Setting::RpsTunnel.choices(), ["off", "on", "auto"]);
        set(Setting::RpsTrunk, "on").unwrap();
        set(Setting::RpsTunnel, "auto").unwrap();
        assert_eq!(
            set(Setting::CommitTimeout, "120s").unwrap(),
            "The commit timeout of this site is 2m"
        );
        assert!(set(Setting::CommitTimeout, "soon").is_err());
        assert!(set(Setting::TunnelPort, "65535").is_err());
        set(Setting::ControlPort, "52821").unwrap();
        assert_eq!(local.mss, Some(1300));
        assert_eq!(local.rps_trunk, RpsMode::On);
        assert_eq!(local.rps_tunnel, RpsMode::Auto);
        assert_eq!(local.commit_timeout, Some(Duration::from_secs(120)));
        assert_eq!(network.sites[0].ports.control, Some(52821));

        let shown = |setting| show(&network, &local, me, setting);
        assert_eq!(shown(Setting::MtuCheck), "off (fixed MSS)");
        assert_eq!(shown(Setting::Mss), "fixed 1300");
        assert_eq!(
            shown(Setting::TunnelPort),
            "52822 (UDP)  (follows the control port)"
        );
        assert_eq!(shown(Setting::RpsTransport), "off  (default)");
        assert_eq!(shown(Setting::RpsTrunk), "on");

        // "default" (or empty) gives it back to the network.
        let (mut network, mut local, me) = config();
        local.mss = Some(1300);
        for (setting, text) in [(Setting::Mss, "default"), (Setting::Shape, "")] {
            let value = parse(setting, text).unwrap();
            apply(&mut network, &mut local, me, value).unwrap();
        }
        assert_eq!(local, config().1);
        assert_eq!(
            show(&network, &local, me, Setting::MtuCheck),
            "every 5m  (network default)"
        );
    }

    #[test]
    fn a_tunnel_is_set_to_nat_and_back() {
        let (mut network, mut local, me) = config();
        network.sites.push(Site {
            uplink: Some(me),
            ..Site::new("lab", Ipv4Addr::new(10, 8, 0, 2))
        });
        network
            .sites
            .push(Site::new("dc", Ipv4Addr::new(10, 8, 0, 3)));
        let lab = network.sites[1].id;
        let mut set =
            |site: &str, mode: &str| apply_tunnel_mode(&network, &mut local, me, site, mode);
        assert!(
            set("lab", "fast")
                .unwrap_err()
                .contains("is no tunnel mode")
        );
        assert!(set("nobody", "nat").is_err());
        assert!(set("heim", "nat").unwrap_err().contains("no tunnel to"));
        let done = set("lab", "nat").unwrap();
        assert!(done.contains("runs through NAT"), "{done}");
        let done = set("dc", "nat").unwrap();
        assert!(done.contains("set it on dc too"), "{done}");
        assert!(local.pinned_nat(lab));
        assert_eq!(
            show_tunnel_modes(&network, &local),
            "nat (set here): dc, lab; the others auto"
        );
        let mut set =
            |site: &str, mode: &str| apply_tunnel_mode(&network, &mut local, me, site, mode);
        set("lab", "auto").unwrap();
        set("dc", "default").unwrap();
        assert!(local.tunnel_modes.is_empty());
        assert_eq!(
            show_tunnel_modes(&network, &local),
            "auto for every tunnel  (default)"
        );
    }
}
