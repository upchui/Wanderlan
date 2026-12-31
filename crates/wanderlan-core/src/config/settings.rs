//! The settings of this site that its user changes, by `wanderlan settings`
//! or in the Settings view of the terminal UI: read from text, written into
//! `local.toml` or (its ports) the own entry of this site in the network,
//! and shown. Every site sets its own; nobody those of another.
//!
//! What is read here the daemon accepts too: the fixed MSS in its range,
//! the trunk ports without `auto`, a name the bridge can have. The other
//! ranges (the commit timeout, the interval of the MTU check) and a bridge
//! named like a trunk port only the validation checks.

use std::collections::BTreeMap;
use std::time::Duration;

use super::{
    BreakoutKeep, ConntrackSkip, FastStop, Fastpath, Fragments, LaneAuto, LaneFrom, LaneKey,
    LaneSettings, Local, LoopLimit, LoopReturn, LossBudget, MSS_MAX, MSS_MIN, Network, OwnOutage,
    OwnPace, PathGuard, Priority, RelayFreshStart, RelayMacCheck, RelayQueue, RelayShare, RpsMode,
    SHAPE_AUTO_PERCENT, Shape, SitePorts, SpanningTree, SplitSize, Storm, TcpCongestion, TunnelPin,
    UserGuard, VID_MAX, VID_MIN, address_error, family_name, format_rate,
};
use crate::identity::SiteId;
use crate::times;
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
    /// The mode of the breakout checks on this box.
    BreakoutCheckMode,
    /// The longest `check_outage` on this box.
    BreakoutCheckOutage,
    /// How long the connections of the breakouts outlive a stop.
    BreakoutKeep,
    /// Whether the kernel hurries while wanderlan stops.
    FastStop,
    SpanningTree,
    /// The TCP congestion control of the box.
    TcpCongestion,
    /// The name of the bridge of the default trunk.
    Bridge,
    /// The limit of broadcast and multicast into the tunnels.
    Storm,
    /// The limits of single VLANs.
    StormVlans,
    /// From how many broadcasts a second the loop guard shuts a port down.
    LoopGuard,
    /// When such a port comes up again on its own.
    LoopGuardReturn,
    /// Whether other users of the box are kept from the tunnels.
    UserGuard,
    /// Whether ICMP may lower the path MTU below the measured one.
    PmtuGuard,
    /// How many connections the lane relay carries for one peer at most.
    RelayShare,
    /// Whether the lane relay looks at the MAC a server here answers to.
    RelayMacCheck,
    /// Whether the lane relay lets a connection that BBR would keep slow begin
    /// anew.
    RelayFreshStart,
    /// The classes of VLANs in the shaper.
    Priority,
    /// How a tunnel without a fixed number of WireGuard lanes finds its
    /// number.
    Lanes(LaneKey),
    /// Default choice of WireGuard lanes on the box.
    LaneCount,
}

impl Setting {
    /// Every setting.
    pub const ALL: [Self; 36] = [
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
        Self::BreakoutCheckMode,
        Self::BreakoutCheckOutage,
        Self::BreakoutKeep,
        Self::FastStop,
        Self::SpanningTree,
        Self::TcpCongestion,
        Self::Bridge,
        Self::Storm,
        Self::StormVlans,
        Self::LoopGuard,
        Self::LoopGuardReturn,
        Self::UserGuard,
        Self::PmtuGuard,
        Self::RelayShare,
        Self::RelayMacCheck,
        Self::RelayFreshStart,
        Self::Priority,
        Self::LaneCount,
        Self::Lanes(LaneKey::Min),
        Self::Lanes(LaneKey::Max),
        Self::Lanes(LaneKey::Start),
        Self::Lanes(LaneKey::Cpu),
        Self::Lanes(LaneKey::Retest),
        Self::Lanes(LaneKey::Gain),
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
            Self::BreakoutCheckMode => "breakout_check_mode",
            Self::BreakoutCheckOutage => "breakout_check_outage",
            Self::BreakoutKeep => "breakout_keep",
            Self::FastStop => "fast_stop",
            Self::SpanningTree => "spanning_tree",
            Self::TcpCongestion => "tcp_congestion",
            Self::Bridge => "bridge",
            Self::Storm => "storm",
            Self::StormVlans => "storm_vlans",
            Self::LoopGuard => "loop_guard",
            Self::LoopGuardReturn => "loop_guard_return",
            Self::UserGuard => "user_guard",
            Self::PmtuGuard => "pmtu_guard",
            Self::RelayShare => "relay_share",
            Self::RelayMacCheck => "relay_mac_check",
            Self::RelayFreshStart => "relay_fresh_start",
            Self::Priority => "priority",
            Self::LaneCount => "lanes",
            Self::Lanes(key) => key.key(),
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
                RpsMode::ALL.iter().map(|m| m.as_str()).collect()
            }
            Self::SkipConntrack => ConntrackSkip::ALL.iter().map(|m| m.as_str()).collect(),
            Self::Fragments => Fragments::ALL.iter().map(|m| m.as_str()).collect(),
            Self::BreakoutFastpath => Fastpath::ALL.iter().map(|m| m.as_str()).collect(),
            Self::BreakoutCheckMode => OwnPace::ALL.iter().map(|m| m.as_str()).collect(),
            Self::FastStop => FastStop::ALL.iter().map(|m| m.as_str()).collect(),
            Self::SpanningTree => SpanningTree::ALL.iter().map(|m| m.as_str()).collect(),
            Self::TcpCongestion => TcpCongestion::ALL.iter().map(|m| m.as_str()).collect(),
            Self::UserGuard => UserGuard::ALL.iter().map(|m| m.as_str()).collect(),
            Self::PmtuGuard => PathGuard::ALL.iter().map(|m| m.as_str()).collect(),
            Self::RelayMacCheck => RelayMacCheck::ALL.iter().map(|m| m.as_str()).collect(),
            Self::RelayFreshStart => RelayFreshStart::ALL.iter().map(|m| m.as_str()).collect(),
            Self::Lanes(LaneKey::Cpu) => vec!["on", "off"],
            _ => Vec::new(),
        }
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
    /// [`Setting::BreakoutCheckMode`].
    BreakoutCheckMode(OwnPace),
    /// [`Setting::BreakoutCheckOutage`].
    BreakoutCheckOutage(OwnOutage),
    /// [`Setting::BreakoutKeep`].
    BreakoutKeep(BreakoutKeep),
    /// [`Setting::FastStop`].
    FastStop(FastStop),
    /// [`Setting::SpanningTree`].
    SpanningTree(SpanningTree),
    /// [`Setting::TcpCongestion`].
    TcpCongestion(TcpCongestion),
    /// [`Setting::Bridge`].
    Bridge(Option<String>),
    /// [`Setting::Storm`].
    Storm(Storm),
    /// [`Setting::StormVlans`]: all of them.
    StormVlans(BTreeMap<u16, Storm>),
    /// [`Setting::LoopGuard`].
    LoopGuard(LoopLimit),
    /// [`Setting::LoopGuardReturn`].
    LoopGuardReturn(LoopReturn),
    /// [`Setting::UserGuard`].
    UserGuard(UserGuard),
    /// [`Setting::PmtuGuard`].
    PmtuGuard(PathGuard),
    /// [`Setting::RelayShare`].
    RelayShare(RelayShare),
    /// [`Setting::RelayMacCheck`].
    RelayMacCheck(RelayMacCheck),
    /// [`Setting::RelayFreshStart`].
    RelayFreshStart(RelayFreshStart),
    /// [`Setting::Priority`]: all of them.
    Priority(BTreeMap<u16, Priority>),
    /// [`Setting::Lanes`]: its value as [`LaneSettings::set`] reads it.
    Lanes(LaneKey, String),
    /// Default choice on this box.
    LaneCount(Option<u8>),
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
        times::parse_duration(text)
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
    Ok(match setting {
        Setting::CommitTimeout => Value::CommitTimeout(duration()?),
        Setting::MtuCheck => Value::MtuCheck(duration()?),
        Setting::Mss => Value::Mss(number("a number", MSS_MIN, MSS_MAX)?),
        Setting::ControlPort => Value::ControlPort(number("a port number", 1, u16::MAX)?),
        // At most 65534 ([`super::model::tunnel_port_for`]).
        Setting::TunnelPort => Value::TunnelPort(number("a port number", 1, u16::MAX - 1)?),
        Setting::RpsTransport => Value::RpsTransport(choice(text, default)?),
        Setting::RpsTrunk => Value::RpsTrunk(choice(text, default)?),
        Setting::RpsTunnel => Value::RpsTunnel(choice(text, default)?),
        Setting::SkipConntrack => Value::SkipConntrack(choice(text, default)?),
        Setting::Fragments => Value::Fragments(choice(text, default)?),
        Setting::Shape => Value::Shape(choice(text, default)?),
        Setting::BreakoutFastpath => Value::BreakoutFastpath(choice(text, default)?),
        Setting::BreakoutCheckMode => Value::BreakoutCheckMode(choice(text, default)?),
        Setting::BreakoutCheckOutage => Value::BreakoutCheckOutage(choice(text, default)?),
        Setting::BreakoutKeep => Value::BreakoutKeep(choice(text, default)?),
        Setting::FastStop => Value::FastStop(choice(text, default)?),
        Setting::SpanningTree => Value::SpanningTree(choice(text, default)?),
        Setting::TcpCongestion => Value::TcpCongestion(choice(text, default)?),
        Setting::Bridge if default || text == crate::BRIDGE_NAME => Value::Bridge(None),
        Setting::Bridge => match super::bridge_name_error(text) {
            Some(msg) => return Err(msg),
            None => Value::Bridge(Some(text.to_string())),
        },
        Setting::Storm => Value::Storm(choice(text, default)?),
        Setting::StormVlans if default || text == "none" => Value::StormVlans(BTreeMap::new()),
        Setting::StormVlans => Value::StormVlans(per_vlan(text, |t| t.parse::<Storm>())?),
        Setting::LoopGuard => Value::LoopGuard(choice(text, default)?),
        Setting::LoopGuardReturn => Value::LoopGuardReturn(choice(text, default)?),
        Setting::UserGuard => Value::UserGuard(choice(text, default)?),
        Setting::PmtuGuard => Value::PmtuGuard(choice(text, default)?),
        Setting::RelayShare => Value::RelayShare(choice(text, default)?),
        Setting::RelayMacCheck => Value::RelayMacCheck(choice(text, default)?),
        Setting::RelayFreshStart => Value::RelayFreshStart(choice(text, default)?),
        Setting::Priority if default || text == "none" => Value::Priority(BTreeMap::new()),
        Setting::Priority => Value::Priority(per_vlan(text, |t| t.parse::<Priority>())?),
        Setting::LaneCount if default || text == "auto" => Value::LaneCount(None),
        Setting::LaneCount => {
            let n = number("a lane count", 1, u16::from(crate::lanes::LANES_MAX))?;
            Value::LaneCount(n.and_then(|n| u8::try_from(n).ok()))
        }
        Setting::Lanes(key) => {
            LaneSettings::default().set(key, text)?;
            Value::Lanes(key, text.to_string())
        }
    })
}

/// Reads a VLAN ID.
fn vlan_id(text: &str) -> Result<u16, String> {
    let text = text.trim();
    text.parse::<u16>()
        .ok()
        .filter(|v| (VID_MIN..=VID_MAX).contains(v))
        .ok_or_else(|| format!("\"{text}\" is not a VLAN ID ({VID_MIN}-{VID_MAX})"))
}

/// Reads a value per VLAN, `20=5000, 40=off` (also `20 5000` or
/// `20:5000`), each by `value`.
fn per_vlan<T>(
    text: &str,
    value: impl Fn(&str) -> Result<T, String>,
) -> Result<BTreeMap<u16, T>, String> {
    let mut out = BTreeMap::new();
    for entry in text.split(',').map(str::trim).filter(|e| !e.is_empty()) {
        let (vlan, v) = entry
            .split_once(['=', ':', ' '])
            .ok_or_else(|| format!("\"{entry}\" is not <VLAN>=<value>, e.g. 20=5000"))?;
        let vid = vlan_id(vlan)?;
        if out
            .insert(
                vid,
                value(v.trim()).map_err(|e| format!("VLAN {vid}: {e}"))?,
            )
            .is_some()
        {
            return Err(format!("VLAN {vid} is given twice"));
        }
    }
    Ok(out)
}

/// Values per VLAN as shown and read back (`20=5000, 40=off`); `none`.
pub fn show_per_vlan<T: std::fmt::Display>(map: &BTreeMap<u16, T>) -> String {
    if map.is_empty() {
        return "none".into();
    }
    let entries: Vec<String> = map.iter().map(|(vid, v)| format!("{vid}={v}")).collect();
    entries.join(", ")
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
    let duration = |d: Option<Duration>| shown(d.map(|d| times::format_duration(d).to_string()));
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
            let lanes = match where_ {
                Fragments::Outside => {
                    "; a tunnel with several lanes splits them all the same, it sends no packet in fragments on the path"
                }
                _ => "",
            };
            format!(
                "Packets too large for the path are split: {}{lanes}",
                where_.label()
            )
        }
        Value::Shape(shape) => {
            local.shape = shape;
            match shape {
                Shape::Off => "This box sends into its tunnels without a limit".to_string(),
                Shape::Auto => format!(
                    "This box sends into each of its tunnels at most: {} (an encrypted tunnel learns it in running traffic; a plain one takes {SHAPE_AUTO_PERCENT} % of what `wanderlan speedtest <site>` measured)",
                    shape.label()
                ),
                Shape::Rate(bps) => format!(
                    "This box sends into each of its tunnels at most {} (IP packets on the path)",
                    format_rate(bps)
                ),
            }
        }
        Value::BreakoutFastpath(fastpath) => {
            local.breakout_fastpath = fastpath;
            format!(
                "The fast path of the local breakouts of this box: {}",
                fastpath.label()
            )
        }
        Value::BreakoutCheckMode(pace) => {
            local.breakout_check_mode = pace;
            match pace {
                OwnPace::Network => {
                    "The breakout checks of this box run in the mode of the network".to_string()
                }
                OwnPace::Strict => "Every breakout check of this box is strict: a new connection waits for the firewall at the server site (a VLAN without check_gateway, or with UPnP, stays in the tunnel)".to_string(),
            }
        }
        Value::BreakoutCheckOutage(outage) => {
            local.breakout_check_outage = outage;
            match outage.0 {
                None => "While the server is away, remembered targets of strict breakout checks count as long as the network says".to_string(),
                Some(0) => "While the server is away, strict breakout checks of this box refuse every new connection".to_string(),
                Some(secs) => format!(
                    "While the server is away, remembered targets of strict breakout checks count at most {secs} s after their last test on this box"
                ),
            }
        }
        Value::BreakoutKeep(keep) => {
            local.breakout_keep = keep;
            match keep.secs() {
                Some(secs) => format!(
                    "The connections of the local breakouts outlive a stop of wanderlan by up to {secs} s, for the next start"
                ),
                None => {
                    "The connections of the local breakouts end when wanderlan stops".to_string()
                }
            }
        }
        Value::FastStop(stop) => {
            local.fast_stop = stop;
            match stop {
                FastStop::Auto => "The kernel hurries while wanderlan stops (/sys/kernel/rcu_expedited is 1 meanwhile, then as before)".to_string(),
                FastStop::Off => "wanderlan leaves /sys/kernel/rcu_expedited alone while it stops: a stop takes longer".to_string(),
            }
        }
        Value::SpanningTree(tree) => {
            local.spanning_tree = tree;
            match tree {
                SpanningTree::Auto => "A switch that names a worse spanning tree root than one on another port waits until it heard the better one, at most 10 s".to_string(),
                SpanningTree::Pass => "Every spanning tree message of the switches goes through at once".to_string(),
            }
        }
        Value::TcpCongestion(congestion) => {
            local.tcp_congestion = congestion;
            format!(
                "The TCP congestion control of this box itself: {}; the devices behind it keep their own",
                congestion.label()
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
        Value::Storm(limit) => {
            local.storm = limit;
            storm_sentence("every VLAN", limit, &local.storm_vlans)
        }
        Value::StormVlans(vlans) => {
            local.storm_vlans = vlans;
            format!(
                "The VLANs with a storm limit of their own: {}",
                show_per_vlan(&local.storm_vlans)
            )
        }
        Value::LoopGuard(limit) => {
            local.loop_guard = limit;
            match limit {
                LoopLimit::Off => {
                    "The loop guard only warns: a loop goes on until someone ends it".to_string()
                }
                _ => format!(
                    "The loop guard shuts the port of a loop down: {}",
                    limit.label()
                ),
            }
        }
        Value::LoopGuardReturn(back) => {
            local.loop_guard_return = back;
            format!(
                "A port the loop guard shut down comes up again on its own: {}",
                back.label()
            )
        }
        Value::UserGuard(guard) => {
            local.user_guard = guard;
            match guard {
                UserGuard::On => {
                    "Other users of this box are kept from the tunnels: only root reaches them"
                        .to_string()
                }
                UserGuard::Off => "Other users of this box are not kept from the tunnels (with several networks once each of them has off)".to_string(),
            }
        }
        Value::PmtuGuard(guard) => {
            local.pmtu_guard = guard;
            match guard {
                PathGuard::On => {
                    "ICMP messages no longer lower the path MTU below what this box measured"
                        .to_string()
                }
                PathGuard::Off => {
                    "Every ICMP message that a packet was too big counts, also a forged one"
                        .to_string()
                }
            }
        }
        Value::RelayShare(share) => {
            local.relay_share = share;
            format!(
                "The lane relay carries at most, for each peer: {}",
                share.label()
            )
        }
        Value::RelayMacCheck(check) => {
            local.relay_mac_check = check;
            match check {
                RelayMacCheck::On => {
                    "The lane relay takes the answer of a server here only at the MAC of the device that asked"
                }
                RelayMacCheck::Off => {
                    "The lane relay takes every answer of a server here: a device can use the address of another one of its VLAN"
                }
            }
            .to_string()
        }
        Value::RelayFreshStart(fresh) => {
            local.relay_fresh_start = fresh;
            match fresh {
                RelayFreshStart::Auto => {
                    "The lane relay lets a connection this box sends on start anew where BBR holds a lane at a low rate after losses in its first seconds"
                }
                RelayFreshStart::Off => {
                    "The lane relay leaves a lane that BBR holds at a low rate to the kernel: a connection this box sends on may stay slow for seconds after losses at its start"
                }
            }
            .to_string()
        }
        Value::Priority(classes) => {
            local.priority = classes;
            format!(
                "The classes of VLANs in the shaper: {}{}",
                show_per_vlan(&local.priority),
                shaper_note(local)
            )
        }
        Value::LaneCount(n) => {
            local.box_lanes = n;
            format!(
                "WireGuard lanes on this box: {}",
                show_lanes(network, local)
            )
        }
        Value::Lanes(key, text) => {
            set_lanes_auto(network, local, None, key, &text)?;
            let auto = LaneAuto::of(&local.lane_settings, None);
            // (What the box sets is its own here, not taken over.)
            let default = match auto.from(key) {
                LaneFrom::Default => lanes_default(LaneFrom::Default),
                LaneFrom::Box | LaneFrom::Tunnel => "",
            };
            format!(
                "The tunnels of this box without one of their own: {}{default}",
                auto.sentence(key)
            )
        }
    })
}

/// What tells a setting of `lanes = auto` that is none of its own.
fn lanes_default(from: LaneFrom) -> &'static str {
    match from {
        LaneFrom::Default => " (the default)",
        LaneFrom::Box => " (as the box)",
        LaneFrom::Tunnel => "",
    }
}

/// Sets `key` of `lanes = auto` for the tunnel to `peer` (`None`: for every
/// tunnel without one of its own), unless it contradicts another one.
fn set_lanes_auto(
    network: &Network,
    local: &mut Local,
    peer: Option<SiteId>,
    key: LaneKey,
    text: &str,
) -> Result<(), String> {
    let mut new = local.clone();
    new.set_lane_setting(peer, key, text)?;
    if let Some((at, _, why)) = new.lane_conflicts().into_iter().next() {
        // (Of the box, the one it meets may be that of a tunnel.)
        let tunnel = at
            .filter(|_| peer.is_none())
            .map(|id| format!("the tunnel to {}: ", network.label(id)))
            .unwrap_or_default();
        return Err(format!("{tunnel}{why}; change that one first"));
    }
    *local = new;
    Ok(())
}

/// What a class in the shaper needs: " (no effect while shape is off)".
fn shaper_note(local: &Local) -> &'static str {
    if !local.shapes_any() && !local.priority.is_empty() {
        " (no effect while shape is off)"
    } else {
        ""
    }
}

/// Sets the class of VLAN `vlan` in the shaper: `voice`, `video`, `bulk`,
/// or `default` (best effort). Returns what changed, in a sentence.
pub fn apply_priority(local: &mut Local, vlan: &str, value: &str) -> Result<String, String> {
    let vid = vlan_id(vlan)?;
    let done = match value.trim() {
        "default" | "" => {
            local.priority.remove(&vid);
            format!("VLAN {vid} is best effort in the shaper")
        }
        other => {
            let class = other.parse::<Priority>()?;
            local.priority.insert(vid, class);
            format!("VLAN {vid} is {class} in the shaper")
        }
    };
    Ok(done + shaper_note(local))
}

/// What a storm limit of `what` does, in a sentence (`others` the VLANs
/// with one of their own).
fn storm_sentence(what: &str, limit: Storm, others: &BTreeMap<u16, Storm>) -> String {
    let except = if others.is_empty() {
        String::new()
    } else {
        format!(" (VLANs of their own: {})", show_per_vlan(others))
    };
    match limit {
        Storm::Off => {
            format!("Broadcast and multicast into the tunnels: no limit for {what}{except}")
        }
        Storm::Limit(n) => format!(
            "Broadcast and multicast into the tunnels: at most {n} frames/s for {what}, per tunnel{except}"
        ),
    }
}

/// Sets the storm limit of VLAN `vlan` alone: `value` frames per second,
/// `off`, or `default` (that of every VLAN, `storm`). Returns what changed,
/// in a sentence.
pub fn apply_storm_vlan(local: &mut Local, vlan: &str, value: &str) -> Result<String, String> {
    let vid = vlan_id(vlan)?;
    match value.trim() {
        "default" | "" => {
            local.storm_vlans.remove(&vid);
            Ok(
                storm_sentence(&format!("VLAN {vid}"), local.storm, &BTreeMap::new())
                    + " (that of every VLAN)",
            )
        }
        other => {
            let limit = other.parse::<Storm>()?;
            local.storm_vlans.insert(vid, limit);
            Ok(storm_sentence(
                &format!("VLAN {vid}"),
                limit,
                &BTreeMap::new(),
            ))
        }
    }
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
    // Inside WireGuard it is one flow whatever the mode: kept for when the
    // tunnel is plain again.
    if kind.is_some() && network.tunnel_encrypted(me, peer) {
        return Ok(format!(
            "The tunnel to {label} is set to {pin} here, with no effect while it is encrypted: WireGuard carries it as one UDP flow from port to port either way"
        ));
    }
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

/// Sets the loss budget of the tunnel of this site `me` to `site` (a name or
/// an identity): `value` is a share in percent (0.1 to 10, `1%`), `off`
/// (measure only), or `auto` or `default` (1 %). Returns what changed,
/// in a sentence.
pub fn apply_loss_budget(
    network: &Network,
    local: &mut Local,
    me: SiteId,
    site: &str,
    value: &str,
) -> Result<String, String> {
    let budget = match value.trim() {
        "default" | "" => LossBudget::Auto,
        other => other.parse::<LossBudget>()?,
    };
    let peer = network.find(site)?.id;
    let label = network.label(peer);
    let tunnel = topology::tunnels_for(network, me)
        .iter()
        .any(|t| t.peer.id == peer);
    // `auto` still removes the entry of a tunnel that is gone.
    if !tunnel && !(budget == LossBudget::Auto && local.loss_budgets.contains_key(&peer)) {
        return Err(format!(
            "this site has no tunnel to \"{label}\"; a loss budget is only for the tunnel to a peer"
        ));
    }
    local.set_loss_budget(peer, budget);
    Ok(match (budget, tunnel) {
        (LossBudget::Auto, false) => format!("The loss budget of the tunnel to {label} is removed"),
        (LossBudget::Auto, true) => format!(
            "The tunnel to {label} has the default loss budget again, {}; the status compares its retransmissions with it",
            budget.label()
        ),
        (LossBudget::Percent(_), _) => format!(
            "The tunnel to {label} has a loss budget of {}; the status compares its retransmissions with it",
            budget.label()
        ),
        (LossBudget::Off, _) => {
            format!("The tunnel to {label} has no loss budget: its pacer only measures")
        }
    })
}

/// The loss budgets of the tunnels, as shown: those set here by name, the
/// others `auto`.
pub fn show_loss_budgets(network: &Network, local: &Local) -> String {
    let mut set: Vec<String> = local
        .loss_budgets
        .iter()
        .map(|(id, b)| format!("{} {b}", network.label(*id)))
        .collect();
    set.sort();
    let auto = LossBudget::Auto.label();
    if set.is_empty() {
        format!("{auto} for every tunnel  (default)")
    } else {
        format!("{} (set here); the others {auto}", set.join(", "))
    }
}

/// Sets the queue of the lane relay's legs of the tunnel of this site `me`
/// to `site` (a name or an identity): `value` is `off` (no cap, throughput
/// first), milliseconds from 1 to [`crate::relay::QUEUE_MAX_MS`] (`10ms`,
/// `10`: latency first), or `auto` or `default` (the box's
/// [`crate::relay::QUEUE_ENV`], else [`crate::relay::QUEUE_DEFAULT_MS`]).
/// Returns what changed, in a sentence.
pub fn apply_relay_queue(
    network: &Network,
    local: &mut Local,
    me: SiteId,
    site: &str,
    value: &str,
) -> Result<String, String> {
    let queue = match value.trim() {
        "default" | "" => RelayQueue::Auto,
        other => other.parse::<RelayQueue>()?,
    };
    let peer = network.find(site)?.id;
    let label = network.label(peer);
    let tunnel = topology::tunnels_for(network, me)
        .iter()
        .any(|t| t.peer.id == peer);
    // `auto` still removes the entry of a tunnel that is gone.
    if !tunnel && !(queue == RelayQueue::Auto && local.relay_queues.contains_key(&peer)) {
        return Err(format!(
            "this site has no tunnel to \"{label}\"; a relay queue is only for the tunnel to a peer"
        ));
    }
    local.set_relay_queue(peer, queue);
    Ok(match (queue, tunnel) {
        (RelayQueue::Auto, false) => format!("The relay queue of the tunnel to {label} is removed"),
        (RelayQueue::Auto, true) => format!(
            "The relay queue of the tunnel to {label} is the box's default again ({}, else {} ms: latency first)",
            crate::relay::QUEUE_ENV,
            crate::relay::QUEUE_DEFAULT_MS
        ),
        (RelayQueue::Off, _) => format!(
            "The relay queue of the tunnel to {label} is off: the lane relay sends to it uncapped (throughput first)"
        ),
        (RelayQueue::Ms(n), _) => format!(
            "The relay queue of the tunnel to {label} is {n} ms: the lane relay keeps about that much queue on the path to it (latency first, at a small cost in rate); it caps what this box sends, so set it at {label} too for both ways"
        ),
    })
}

/// The relay queues of the tunnels, as shown: those set here by name, the
/// others `auto`.
pub fn show_relay_queues(network: &Network, local: &Local) -> String {
    let mut set: Vec<String> = local
        .relay_queues
        .iter()
        .map(|(id, q)| format!("{} {q}", network.label(*id)))
        .collect();
    set.sort();
    let auto = RelayQueue::Auto.label();
    if set.is_empty() {
        format!("{auto} for every tunnel  (default)")
    } else {
        format!("{} (set here); the others {auto}", set.join(", "))
    }
}

/// Sets how large the packets are into which this site `me` cuts what does not
/// fit the path to `site` (a name or an identity): `value` is `auto` or
/// `default` (as large as arrives in order there), `off` (as large as the
/// path takes) or a number of bytes. Returns what changed, in a sentence.
pub fn apply_split_size(
    network: &Network,
    local: &mut Local,
    me: SiteId,
    site: &str,
    value: &str,
) -> Result<String, String> {
    let size = match value.trim() {
        "default" | "" => SplitSize::default(),
        other => other.parse::<SplitSize>()?,
    };
    let peer = network.find(site)?.id;
    let label = network.label(peer);
    let tunnel = topology::tunnels_for(network, me)
        .iter()
        .any(|t| t.peer.id == peer);
    // The default still removes the entry of a tunnel that is gone.
    let gone = size == SplitSize::default() && local.split_sizes.contains_key(&peer);
    if !tunnel && !gone {
        return Err(format!(
            "this site has no tunnel to \"{label}\"; a split size is only for the tunnel to a peer"
        ));
    }
    local.set_split_size(peer, size);
    Ok(match size {
        _ if !tunnel => format!("The split size of the tunnel to {label} is removed"),
        SplitSize::Auto => format!(
            "What does not fit the path to {label} goes in packets as large as arrive in order there, measured by this box"
        ),
        SplitSize::Off => format!(
            "What does not fit the path to {label} goes in packets as large as the path takes"
        ),
        SplitSize::Bytes(n) => format!(
            "What does not fit the path to {label} goes in packets of {n} bytes at most (IP packets on the path)"
        ),
    })
}

/// The split sizes of the tunnels, as shown: those set here by name, the
/// others as by default.
pub fn show_split_sizes(network: &Network, local: &Local) -> String {
    let mut set: Vec<String> = local
        .split_sizes
        .iter()
        .map(|(id, p)| format!("{} {p}", network.label(*id)))
        .collect();
    set.sort();
    let default = SplitSize::default().label();
    if set.is_empty() {
        format!("{default} for every tunnel  (default)")
    } else {
        format!("{} (set here); the others {default}", set.join(", "))
    }
}

/// Sets what this site `me` sends into its tunnel to `site` (a name or an
/// identity) at most: `value` is `off`, `auto`, a rate (`90mbit`), or
/// `default` (as the box, [`Local::shape`]: no entry). Returns what
/// changed, in a sentence.
pub fn apply_shape(
    network: &Network,
    local: &mut Local,
    me: SiteId,
    site: &str,
    value: &str,
) -> Result<String, String> {
    let shape = match value.trim() {
        "default" | "" => None,
        other => Some(other.parse::<Shape>()?),
    };
    let peer = network.find(site)?.id;
    let label = network.label(peer);
    let tunnel = topology::tunnels_for(network, me)
        .iter()
        .any(|t| t.peer.id == peer);
    // `default` still removes the entry of a tunnel that is gone.
    if !tunnel && !(shape.is_none() && local.shapes.contains_key(&peer)) {
        return Err(format!(
            "this site has no tunnel to \"{label}\"; a shape is only for the tunnel to a peer"
        ));
    }
    local.set_shape(peer, shape);
    let encrypted = network.tunnel_encrypted(me, peer);
    Ok(match shape {
        None if !tunnel => format!("The shape of the tunnel to {label} is removed"),
        None => format!(
            "The shape of the tunnel to {label} is that of the box again: {}",
            local.shape
        ),
        Some(Shape::Off) => format!("This box sends to {label} without a limit"),
        Some(Shape::Auto) if encrypted => format!(
            "This box sends to {label} just below the rate above which the path drops; it learns that in running traffic, and does not limit before"
        ),
        Some(Shape::Auto) => format!(
            "This box sends to {label} at most {SHAPE_AUTO_PERCENT} % of what `wanderlan speedtest {label}` measured (a plain tunnel; one not measured yet has no limit)"
        ),
        Some(Shape::Rate(bps)) => format!(
            "This box sends to {label} at most {} (IP packets on the path); set it at {label} too for the other way",
            format_rate(bps)
        ),
    })
}

/// The shape of the tunnel to `peer` as shown: its own, or that of the box.
pub fn show_shape(local: &Local, peer: SiteId) -> String {
    match local.shapes.get(&peer) {
        Some(own) => own.to_string(),
        None => format!("{}  (as the box)", local.shape),
    }
}

/// Sets the WireGuard lanes of the tunnel of this site `me` to `site` (a
/// name or an identity): `value` is 1 to [`crate::lanes::LANES_MAX`], or
/// `auto` or `default` (no entry: the tunnel follows a number set at the
/// other end; set at neither end, it finds its own where both boxes run the
/// lane relay, else it has one lane). Returns what changed, in a sentence.
pub fn apply_lanes(
    network: &Network,
    local: &mut Local,
    me: SiteId,
    site: &str,
    value: &str,
) -> Result<String, String> {
    let max = crate::lanes::LANES_MAX;
    let lanes = match value.trim() {
        "auto" | "default" | "" => None,
        other => match other.parse::<u8>() {
            Ok(n) if (1..=max).contains(&n) => Some(n),
            _ => {
                return Err(format!(
                    "\"{other}\" is no number of lanes: 1 to {max}, or auto (the tunnel finds its number by itself)"
                ));
            }
        },
    };
    let peer = network.find(site)?.id;
    let label = network.label(peer);
    let tunnel = topology::tunnels_for(network, me)
        .iter()
        .any(|t| t.peer.id == peer);
    // `default` still removes the entry of a tunnel that is gone.
    if !tunnel && !(lanes.is_none() && local.lanes.contains_key(&peer)) {
        return Err(format!(
            "this site has no tunnel to \"{label}\"; lanes are only for the tunnel to a peer"
        ));
    }
    if matches!(value.trim(), "default" | "") || !tunnel {
        local.lanes.remove(&peer);
    } else {
        local.set_lanes(peer, lanes);
    }
    let lanes = tunnel.then(|| local.lanes(peer)).flatten();
    // What is set of `auto` for the tunnel rests beside a fixed number.
    let unused = match local.tunnel_lane_settings.get(&peer) {
        Some(set) if lanes.is_some() => format!(
            "; the settings of auto there ({}) are not used meanwhile",
            set.summary()
        ),
        _ => String::new(),
    };
    Ok(match (lanes, tunnel) {
        (None, false) => format!("The lanes of the tunnel to {label} are removed"),
        (None, true) => format!(
            "The tunnel to {label} finds its number of WireGuard lanes by itself: {LANES_AUTO}"
        ),
        (Some(1), _) => {
            format!(
                "The tunnel to {label} has one WireGuard lane, whatever its other end sets{unused}"
            )
        }
        (Some(n), _) if !network.tunnel_encrypted(me, peer) => format!(
            "The tunnel to {label} offers {n} WireGuard lanes once it is encrypted (lanes are WireGuard devices; it runs in the clear now){unused}"
        ),
        (Some(n), _) => format!(
            "The tunnel to {label} offers {n} WireGuard lanes; it gets as many as both ends can (the status says how many){unused}"
        ),
    })
}

/// What a tunnel without a number of lanes here does.
const LANES_AUTO: &str = "as many as the other end sets; set at neither end, as many as bring something where both boxes run the lane relay, else one";

/// The lanes of the tunnel to `peer` as shown: its number, or `auto`.
pub fn show_tunnel_lanes(local: &Local, peer: SiteId) -> String {
    let own = local
        .tunnel_lane_settings
        .get(&peer)
        .map_or_else(String::new, |set| format!("; {}", set.summary()));
    match local.lanes(peer) {
        None => format!("auto ({LANES_AUTO}{own})"),
        Some(n) => n.to_string(),
    }
}

/// Sets `key` of `lanes = auto` for the tunnel of this site `me` to `site`
/// (a name or an identity): `value` as [`LaneSettings::set`] reads it,
/// `default` is that of the box again. Returns what changed, in a sentence.
pub fn apply_lane_setting(
    network: &Network,
    local: &mut Local,
    me: SiteId,
    key: LaneKey,
    site: &str,
    value: &str,
) -> Result<String, String> {
    let peer = network.find(site)?.id;
    let label = network.label(peer);
    let tunnel = topology::tunnels_for(network, me)
        .iter()
        .any(|t| t.peer.id == peer);
    let default = matches!(value.trim(), "" | "default");
    // `default` still removes the entry of a tunnel that is gone.
    if !tunnel && !(default && local.tunnel_lane_settings.contains_key(&peer)) {
        return Err(format!(
            "this site has no tunnel to \"{label}\"; lanes are only for the tunnel to a peer"
        ));
    }
    set_lanes_auto(network, local, Some(peer), key, value)?;
    if !tunnel {
        return Ok(format!(
            "{} of the tunnel to {label} is removed",
            key.option()
        ));
    }
    let auto = local.lane_auto(peer);
    let unused = if let Some(n) = local.lanes(peer) {
        format!(
            "; not used now: the tunnel has a fixed number of lanes ({n}), `wanderlan settings lanes {label} auto` lets it find its own"
        )
    } else if network.tunnel_encrypted(me, peer) {
        String::new()
    } else {
        "; used once the tunnel is encrypted (lanes are WireGuard devices; it runs in the clear now)"
            .to_string()
    };
    Ok(format!(
        "The tunnel to {label}: {}{}{unused}",
        auto.sentence(key),
        lanes_default(auto.from(key))
    ))
}

/// The value of `key` of `lanes = auto` for the tunnel to `peer` as shown:
/// its own, that of the box, or the default; and where a fixed number makes
/// it none.
pub fn show_lane_setting(local: &Local, peer: SiteId, key: LaneKey) -> String {
    let auto = local.lane_auto(peer);
    let from = match auto.from(key) {
        LaneFrom::Tunnel => "",
        LaneFrom::Box => "  (as the box)",
        LaneFrom::Default => "  (default)",
    };
    let unused = local.lanes(peer).map_or_else(String::new, |n| {
        format!("; not used: the tunnel has a fixed number of lanes ({n})")
    });
    format!("{}{from}{unused}", auto.label(key))
}

/// The WireGuard lanes of the tunnels, as shown: those set here by name,
/// the others `auto`.
pub fn show_lanes(network: &Network, local: &Local) -> String {
    let mut set: Vec<String> = local
        .lanes
        .iter()
        .map(|(id, n)| {
            let choice = n.map_or_else(|| "auto".to_string(), |v| v.to_string());
            format!("{} {choice}", network.label(*id))
        })
        .collect();
    set.sort();
    if let Some(n) = local.box_lanes {
        return if set.is_empty() {
            format!("{n} for every tunnel")
        } else {
            format!("{} (set here), the others {n}", set.join(", "))
        };
    }
    if set.is_empty() {
        format!("auto for every tunnel: {LANES_AUTO}  (default)")
    } else {
        format!(
            "{} (set here); the others auto: {LANES_AUTO}",
            set.join(", ")
        )
    }
}

/// Sets where this box (site `me`) reaches `site` (a name or an
/// identity): `value` is an IP address, or `default` (its address in the
/// network, as is that address itself: no entry). Only for a site this box
/// sends to (its server, another server), in the family of the tunnel there.
/// Returns what changed, in a sentence.
pub fn apply_tunnel_address(
    network: &Network,
    local: &mut Local,
    me: SiteId,
    site: &str,
    value: &str,
) -> Result<String, String> {
    let peer = network.find(site)?;
    let (id, home) = (peer.id, home_of(network, me, peer));
    let label = network.label(id);
    let kind = topology::tunnels_for(network, me)
        .into_iter()
        .find(|t| t.peer.id == id)
        .map(|t| t.kind);
    let address = match value.trim() {
        "default" | "" => None,
        text => {
            let address = text.parse::<std::net::IpAddr>().map_err(|_| {
                format!(
                    "\"{text}\" is not an IP address (IPv4 like 203.0.113.7 or IPv6 like 2001:db8::7)"
                )
            })?;
            (address != home).then_some(address)
        }
    };
    let not_sent_to =
        "an address is only for a site this box sends to (its server, or another server)";
    let Some(address) = address else {
        // The entry of a tunnel that is gone (or of a site that became a
        // client of this one) may still be removed.
        if kind.is_none() && local.tunnel_address(id).is_none() {
            return Err(format!(
                "this site has no tunnel to \"{label}\"; {not_sent_to}"
            ));
        }
        local.set_tunnel_address(id, None);
        return Ok(match kind {
            Some(TunnelKind::Server | TunnelKind::Uplink) => {
                format!("This box reaches {label} at its address in the network again ({home})")
            }
            Some(TunnelKind::Client) | None => {
                format!("The address of the tunnel to {label} is removed")
            }
        });
    };
    match kind {
        None => Err(format!(
            "this site has no tunnel to \"{label}\"; {not_sent_to}"
        )),
        Some(TunnelKind::Client) => Err(format!(
            "\"{label}\" is a client of this site, which answers it where its packets come from; {not_sent_to}"
        )),
        Some(_) => match tunnel_address_error(&label, home, address) {
            Some(why) => Err(why),
            None => {
                local.set_tunnel_address(id, Some(address));
                Ok(format!(
                    "This box reaches {label} at {address} (in the network: {home})"
                ))
            }
        },
    }
}

/// The address of `peer` in the network for this box (site `me`).
pub fn home_of(network: &Network, me: SiteId, peer: &super::Site) -> std::net::IpAddr {
    network
        .site(me)
        .map_or(peer.address, |me| peer.address_toward(me))
}

/// Why `address` cannot be where this box reaches `label` (at `home` in
/// the network): no unicast address of its own, or one of another family
/// (a tunnel needs one family at both ends). The command line and the form
/// of a site refuse it so.
pub fn tunnel_address_error(
    label: &str,
    home: std::net::IpAddr,
    address: std::net::IpAddr,
) -> Option<String> {
    if let Some(why) = address_error(address) {
        return Some(format!("{address} {why}"));
    }
    (address.is_ipv6() != home.is_ipv6()).then(|| {
        format!(
            "this box would reach \"{label}\" over {}, but the tunnel runs over {} (\"{label}\" is at {home} in the network): it needs one family at both ends",
            family_name(address),
            family_name(home)
        )
    })
}

/// Why the address set here for reaching `peer` is not used by this box
/// (site `me`), in a few words; `None` where it is.
fn reach_unused(
    network: &Network,
    local: &Local,
    me: SiteId,
    peer: &super::Site,
) -> Option<String> {
    let kind = topology::tunnels_for(network, me)
        .into_iter()
        .find(|t| t.peer.id == peer.id)
        .map(|t| t.kind);
    match kind {
        None => Some("no tunnel from here".into()),
        Some(TunnelKind::Client) => {
            Some("a client of this site, answered where its packets come from".into())
        }
        Some(_) => {
            let home = home_of(network, me, peer);
            local
                .reach_set(peer, home)
                .is_none()
                .then(|| format!("the tunnel runs over {}", family_name(home)))
        }
    }
}

/// Where this box (site `me`) reaches `site` (a name or an identity), as
/// `wanderlan settings tunnel-address <site>` shows it: the address in
/// use and where it comes from, and one set here that is not used.
pub fn show_tunnel_address(
    network: &Network,
    local: &Local,
    me: SiteId,
    site: &str,
) -> Result<String, String> {
    let peer = network.find(site)?;
    let home = home_of(network, me, peer);
    let Some(set) = local.tunnel_address(peer.id) else {
        return Ok(format!("{home}  (its address in the network)"));
    };
    Ok(match reach_unused(network, local, me, peer) {
        None => format!("{set}  (set here; in the network: {home})"),
        Some(why) => {
            format!("{home}  (its address in the network; {set} set here is not used: {why})")
        }
    })
}

/// The sites this box (site `me`) reaches at an address set here, as
/// shown; one that is not used is marked.
pub fn show_tunnel_addresses(network: &Network, local: &Local, me: SiteId) -> String {
    let mut set: Vec<String> = local
        .tunnel_addresses
        .iter()
        .map(|(id, address)| {
            let used = network
                .site(*id)
                .is_some_and(|peer| reach_unused(network, local, me, peer).is_none());
            let unused = if used { "" } else { " (not used)" };
            format!("{} at {address}{unused}", network.label(*id))
        })
        .collect();
    set.sort();
    if set.is_empty() {
        "the address in the network for every tunnel  (default)".into()
    } else {
        format!(
            "set here: {}; the others at their address in the network",
            set.join(", ")
        )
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
    let duration = |d: Duration| times::format_duration(d).to_string();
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
        Setting::Shape => {
            let all = marked(&local.shape.label(), local.shape == Shape::default());
            let mut own: Vec<String> = local
                .shapes
                .iter()
                .map(|(id, s)| format!("{} {s}", network.label(*id)))
                .collect();
            own.sort();
            if own.is_empty() {
                all
            } else {
                format!("{all}; by tunnel: {}", own.join(", "))
            }
        }
        Setting::BreakoutFastpath => marked(
            local.breakout_fastpath.label(),
            local.breakout_fastpath == Fastpath::default(),
        ),
        Setting::BreakoutCheckMode => marked(
            local.breakout_check_mode.label(),
            local.breakout_check_mode == OwnPace::default(),
        ),
        Setting::BreakoutCheckOutage => match local.breakout_check_outage.0 {
            None => marked("as the network says", true),
            Some(secs) => format!("at most {secs} s"),
        },
        Setting::BreakoutKeep => marked(
            &local
                .breakout_keep
                .secs()
                .map_or_else(|| "off".into(), |secs| format!("{secs} s after a stop")),
            local.breakout_keep == BreakoutKeep::default(),
        ),
        Setting::FastStop => marked(
            local.fast_stop.label(),
            local.fast_stop == FastStop::default(),
        ),
        Setting::SpanningTree => marked(
            local.spanning_tree.label(),
            local.spanning_tree == SpanningTree::default(),
        ),
        Setting::TcpCongestion => marked(
            local.tcp_congestion.label(),
            local.tcp_congestion == TcpCongestion::default(),
        ),
        Setting::Bridge => marked(local.bridge(), local.bridge.is_none()),
        Setting::Storm => match local.storm {
            Storm::Off => marked("off", true),
            Storm::Limit(n) => format!("{n} frames/s per VLAN and tunnel"),
        },
        Setting::StormVlans => marked(
            &show_per_vlan(&local.storm_vlans),
            local.storm_vlans.is_empty(),
        ),
        Setting::LoopGuard => marked(
            &local.loop_guard.label(),
            local.loop_guard == LoopLimit::default(),
        ),
        Setting::LoopGuardReturn => marked(
            &local.loop_guard_return.label(),
            local.loop_guard_return == LoopReturn::default(),
        ),
        Setting::UserGuard => marked(
            local.user_guard.label(),
            local.user_guard == UserGuard::default(),
        ),
        Setting::PmtuGuard => marked(
            local.pmtu_guard.label(),
            local.pmtu_guard == PathGuard::default(),
        ),
        Setting::RelayShare => marked(
            &local.relay_share.label(),
            local.relay_share == RelayShare::default(),
        ),
        Setting::RelayMacCheck => marked(
            local.relay_mac_check.label(),
            local.relay_mac_check == RelayMacCheck::default(),
        ),
        Setting::RelayFreshStart => marked(
            local.relay_fresh_start.label(),
            local.relay_fresh_start == RelayFreshStart::default(),
        ),
        Setting::Priority => format!(
            "{}{}",
            marked(&show_per_vlan(&local.priority), local.priority.is_empty()),
            shaper_note(local)
        ),
        Setting::LaneCount => local
            .box_lanes
            .map_or_else(|| "auto".to_string(), |n| n.to_string()),
        Setting::Lanes(key) => {
            let auto = LaneAuto::of(&local.lane_settings, None);
            let all = marked(&auto.label(key), auto.from(key) == LaneFrom::Default);
            let mut own: Vec<String> = local
                .tunnel_lane_settings
                .iter()
                .filter_map(|(id, set)| {
                    let name = network.label(*id);
                    let fixed = local.lanes(*id).map_or_else(String::new, |n| {
                        format!(" (not used: a fixed number of lanes, {n})")
                    });
                    Some(format!("{name} {}{fixed}", set.get(key)?))
                })
                .collect();
            own.sort();
            if own.is_empty() {
                all
            } else {
                format!("{all}; by tunnel: {}", own.join(", "))
            }
        }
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
        for setting in [Setting::RpsTransport, Setting::RpsTrunk, Setting::RpsTunnel] {
            assert_eq!(setting.choices(), ["off", "on", "auto"]);
            for text in ["on", "off", "auto", "default"] {
                set(setting, text).unwrap();
            }
            assert!(set(setting, "sometimes").is_err());
        }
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
        assert_eq!(shown(Setting::RpsTransport), "auto (local load)  (default)");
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
    fn storm_limits_are_set_for_every_vlan_and_single_ones() {
        let (mut network, mut local, me) = config();
        let mut set = |setting: Setting, text: &str| -> Result<String, String> {
            let value = parse(setting, text)?;
            apply(&mut network, &mut local, me, value)
        };
        assert!(
            set(Setting::Storm, "0")
                .unwrap_err()
                .contains("is not off or frames per second")
        );
        assert_eq!(
            set(Setting::Storm, "50").unwrap(),
            "Broadcast and multicast into the tunnels: at most 50 frames/s for every VLAN, per tunnel"
        );
        set(Setting::StormVlans, "40=off, 20 5000").unwrap();
        for (wrong, says) in [
            ("20=5000, 20:off", "VLAN 20 is given twice"),
            ("5000=1", "\"5000\" is not a VLAN ID"),
            ("20=lots", "VLAN 20: \"lots\" is not off"),
            ("20", "\"20\" is not <VLAN>=<value>"),
        ] {
            let e = set(Setting::StormVlans, wrong).unwrap_err();
            assert!(e.contains(says), "{e}");
        }
        assert_eq!(local.storm, Storm::Limit(50));
        let vlans = BTreeMap::from([(20, Storm::Limit(5000)), (40, Storm::Off)]);
        assert_eq!(local.storm_vlans, vlans);
        let shown = |local: &Local, setting| show(&network, local, me, setting);
        assert_eq!(
            shown(&local, Setting::Storm),
            "50 frames/s per VLAN and tunnel"
        );
        // As the form of the terminal UI reads it back.
        let text = shown(&local, Setting::StormVlans);
        assert_eq!(text, "20=5000, 40=off");
        assert_eq!(
            parse(Setting::StormVlans, &text),
            Ok(Value::StormVlans(vlans))
        );
        // One VLAN at a time (the command line).
        apply_storm_vlan(&mut local, "30", "100").unwrap();
        assert!(apply_storm_vlan(&mut local, "30", "lots").is_err());
        assert!(apply_storm_vlan(&mut local, "4095", "100").is_err());
        let done = apply_storm_vlan(&mut local, "40", "default").unwrap();
        assert!(done.ends_with("(that of every VLAN)"), "{done}");
        assert_eq!(
            local.storm_vlans,
            BTreeMap::from([(20, Storm::Limit(5000)), (30, Storm::Limit(100))])
        );
        local.storm_vlans.clear();
        local.storm = Storm::Off;
        assert_eq!(shown(&local, Setting::StormVlans), "none  (default)");
        assert_eq!(shown(&local, Setting::Storm), "off  (default)");
    }

    #[test]
    fn vlans_get_a_class_in_the_shaper() {
        let (mut network, mut local, me) = config();
        let value = parse(Setting::Priority, "20=voice, 30 video, 40:bulk").unwrap();
        let done = apply(&mut network, &mut local, me, value).unwrap();
        assert_eq!(
            done,
            "The classes of VLANs in the shaper: 20=voice, 30=video, 40=bulk (no effect while shape is off)"
        );
        let e = parse(Setting::Priority, "20=fast").unwrap_err();
        assert!(
            e.contains("VLAN 20: \"fast\" is not voice, video or bulk"),
            "{e}"
        );
        local.shape = Shape::Rate(100_000_000);
        let text = show(&network, &local, me, Setting::Priority);
        assert_eq!(text, "20=voice, 30=video, 40=bulk");
        assert_eq!(
            parse(Setting::Priority, &text),
            Ok(Value::Priority(local.priority.clone()))
        );
        // One VLAN at a time (the command line).
        assert_eq!(
            apply_priority(&mut local, "30", "default").unwrap(),
            "VLAN 30 is best effort in the shaper"
        );
        assert_eq!(
            apply_priority(&mut local, "50", "voice").unwrap(),
            "VLAN 50 is voice in the shaper"
        );
        assert!(apply_priority(&mut local, "50", "fast").is_err());
        assert_eq!(
            local.priority,
            BTreeMap::from([
                (20, Priority::Voice),
                (40, Priority::Bulk),
                (50, Priority::Voice)
            ])
        );
        let value = parse(Setting::Priority, "default").unwrap();
        apply(&mut network, &mut local, me, value).unwrap();
        assert_eq!(
            show(&network, &local, me, Setting::Priority),
            "none  (default)"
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
        // Inside WireGuard it is one flow whatever the mode: taken, and said
        // so (no claim of NAT).
        network.set_tunnel_encrypted(me, lab, true);
        let mut set =
            |site: &str, mode: &str| apply_tunnel_mode(&network, &mut local, me, site, mode);
        assert_eq!(
            set("lab", "nat").unwrap(),
            "The tunnel to lab is set to nat here, with no effect while it is encrypted: WireGuard carries it as one UDP flow from port to port either way"
        );
        set("lab", "auto").unwrap();
        set("dc", "default").unwrap();
        assert!(local.tunnel_modes.is_empty());
        assert_eq!(
            show_tunnel_modes(&network, &local),
            "auto for every tunnel  (default)"
        );
    }

    #[test]
    fn a_tunnel_gets_a_loss_budget_and_back() {
        let (mut network, mut local, me) = config();
        network.sites.push(Site {
            uplink: Some(me),
            ..Site::new("lab", Ipv4Addr::new(10, 8, 0, 2))
        });
        let lab = network.sites[1].id;
        // As written, typed with a space or without the sign: two decimals
        // at most, 0.1 % to 10 %.
        for (text, want) in [
            ("0.5%", LossBudget::Percent(50)),
            ("0.25 %", LossBudget::Percent(25)),
            ("2", LossBudget::Percent(200)),
            ("10%", LossBudget::Percent(1000)),
            ("off", LossBudget::Off),
            ("auto", LossBudget::Auto),
        ] {
            assert_eq!(text.parse::<LossBudget>(), Ok(want), "{text}");
        }
        assert_eq!(LossBudget::Percent(125).to_string(), "1.25%");
        assert_eq!(LossBudget::Percent(10).to_string(), "0.1%");
        for (text, says) in [
            ("0.05%", "a loss budget is 0.1 % to 10 %"),
            ("12%", "a loss budget is 0.1 % to 10 %"),
            ("0.125", "at most two decimals"),
            ("much", "is no loss budget"),
            ("-1", "is no loss budget"),
        ] {
            let e = text.parse::<LossBudget>().unwrap_err();
            assert!(e.contains(says), "{text}: {e}");
        }
        let mut set =
            |site: &str, value: &str| apply_loss_budget(&network, &mut local, me, site, value);
        assert_eq!(
            set("lab", "1.5").unwrap(),
            "The tunnel to lab has a loss budget of 1.5 %; the status compares its retransmissions with it"
        );
        assert!(set("heim", "1%").unwrap_err().contains("no tunnel to"));
        assert!(set("nobody", "1%").is_err());
        assert_eq!(local.loss_budget(lab), LossBudget::Percent(150));
        assert_eq!(
            show_loss_budgets(&network, &local),
            "lab 1.5% (set here); the others auto (1 %)"
        );
        let mut set =
            |site: &str, value: &str| apply_loss_budget(&network, &mut local, me, site, value);
        assert_eq!(
            set("lab", "off").unwrap(),
            "The tunnel to lab has no loss budget: its pacer only measures"
        );
        set("lab", "default").unwrap();
        assert!(local.loss_budgets.is_empty(), "auto is no entry");
        assert_eq!(
            show_loss_budgets(&network, &local),
            "auto (1 %) for every tunnel  (default)"
        );
    }

    #[test]
    fn a_tunnel_gets_a_relay_queue_and_back() {
        let (mut network, mut local, me) = config();
        network.sites.push(Site {
            uplink: Some(me),
            ..Site::new("lab", Ipv4Addr::new(10, 8, 0, 2))
        });
        let lab = network.sites[1].id;
        // Milliseconds with or without the unit; 0 is no cap.
        for (text, want) in [
            ("10ms", RelayQueue::Ms(10)),
            ("25 ms", RelayQueue::Ms(25)),
            ("1000", RelayQueue::Ms(1000)),
            ("0", RelayQueue::Off),
            ("0ms", RelayQueue::Off),
            ("off", RelayQueue::Off),
            ("auto", RelayQueue::Auto),
        ] {
            assert_eq!(text.parse::<RelayQueue>(), Ok(want), "{text}");
        }
        assert_eq!(RelayQueue::Ms(10).to_string(), "10ms");
        assert_eq!(RelayQueue::Ms(10).label(), "10 ms (latency first)");
        assert_eq!(RelayQueue::Off.label(), "off (throughput first)");
        // The key in the peer details: auto, off, 10 ms, auto.
        assert_eq!(RelayQueue::Auto.next().next().next(), RelayQueue::Auto);
        assert_eq!(RelayQueue::Off.next(), RelayQueue::Ms(10));
        for (text, says) in [
            ("1001ms", "a relay queue is 1 to 1000 ms"),
            ("10s", "is no relay queue"),
            ("-1", "is no relay queue"),
            ("ms", "is no relay queue"),
        ] {
            let e = text.parse::<RelayQueue>().unwrap_err();
            assert!(e.contains(says), "{text}: {e}");
        }
        let mut set =
            |site: &str, value: &str| apply_relay_queue(&network, &mut local, me, site, value);
        assert!(set("lab", "10ms").unwrap().starts_with(
            "The relay queue of the tunnel to lab is 10 ms: the lane relay keeps about that much queue"
        ));
        assert!(set("heim", "10ms").unwrap_err().contains("no tunnel to"));
        assert_eq!(local.relay_queue(lab), RelayQueue::Ms(10));
        assert_eq!(
            show_relay_queues(&network, &local),
            "lab 10ms (set here); the others auto (box default, else 10 ms)"
        );
        let mut set =
            |site: &str, value: &str| apply_relay_queue(&network, &mut local, me, site, value);
        assert_eq!(
            set("lab", "off").unwrap(),
            "The relay queue of the tunnel to lab is off: the lane relay sends to it uncapped (throughput first)"
        );
        assert_eq!(
            set("lab", "default").unwrap(),
            "The relay queue of the tunnel to lab is the box's default again (WANDERLAN_LANE_RELAY_QUEUE_MS, else 10 ms: latency first)"
        );
        assert!(local.relay_queues.is_empty(), "auto is no entry");
        assert_eq!(
            show_relay_queues(&network, &local),
            "auto (box default, else 10 ms) for every tunnel  (default)"
        );
    }

    #[test]
    fn a_tunnel_gets_a_split_size_and_back() {
        let (mut network, mut local, me) = config();
        network.sites.push(Site {
            uplink: Some(me),
            ..Site::new("lab", Ipv4Addr::new(10, 8, 0, 2))
        });
        let lab = network.sites[1].id;
        for (text, want) in [
            ("off", SplitSize::Off),
            (" auto ", SplitSize::Auto),
            ("1280", SplitSize::Bytes(1280)),
            ("1500", SplitSize::Bytes(1500)),
        ] {
            assert_eq!(text.parse::<SplitSize>(), Ok(want), "{text}");
            assert_eq!(want.to_string(), text.trim());
        }
        for text in ["1279", "1501", "0", "path", "1452 bytes", ""] {
            let e = text.parse::<SplitSize>().unwrap_err();
            assert!(e.contains("1280 to 1500 bytes"), "{text}: {e}");
        }
        assert_eq!(local.split_size(lab), SplitSize::Auto);
        let mut set =
            |site: &str, value: &str| apply_split_size(&network, &mut local, me, site, value);
        assert_eq!(
            set("lab", "off").unwrap(),
            "What does not fit the path to lab goes in packets as large as the path takes"
        );
        assert!(
            set("lab", "1452")
                .unwrap()
                .contains("in packets of 1452 bytes at most")
        );
        assert!(set("heim", "off").unwrap_err().contains("no tunnel to"));
        assert!(set("lab", "1600").unwrap_err().contains("no split size"));
        assert_eq!(local.split_size(lab), SplitSize::Bytes(1452));
        assert_eq!(
            show_split_sizes(&network, &local),
            "lab 1452 (set here); the others auto (as large as arrives in order)"
        );
        assert_eq!(
            apply_split_size(&network, &mut local, me, "lab", "default").unwrap(),
            "What does not fit the path to lab goes in packets as large as arrive in order there, measured by this box"
        );
        assert!(local.split_sizes.is_empty(), "the default is no entry");
        // The entry of a tunnel that is gone goes with the default.
        network.sites.push(Site {
            uplink: Some(lab),
            ..Site::new("shop", Ipv4Addr::new(10, 8, 0, 3))
        });
        let shop = network.sites[2].id;
        local.set_split_size(shop, SplitSize::Off);
        let mut set = |value: &str| apply_split_size(&network, &mut local, me, "shop", value);
        assert!(set("off").unwrap_err().contains("no tunnel to"));
        assert_eq!(
            set("default").unwrap(),
            "The split size of the tunnel to shop is removed"
        );
        assert!(local.split_sizes.is_empty());
    }

    /// `off` of a tunnel is kept, as it is not the same as following the
    /// box; `default` is no entry.
    #[test]
    fn a_tunnel_gets_a_shape_and_follows_the_box_again() {
        let (mut network, mut local, me) = config();
        network.sites.push(Site {
            uplink: Some(me),
            ..Site::new("lab", Ipv4Addr::new(10, 8, 0, 2))
        });
        let lab = network.sites[1].id;
        local.shape = Shape::Rate(50_000_000);
        assert_eq!(local.shape_of(lab), Shape::Rate(50_000_000));
        let mut set = |site: &str, value: &str| apply_shape(&network, &mut local, me, site, value);
        assert!(
            set("lab", "90mbit")
                .unwrap()
                .starts_with("This box sends to lab at most 90mbit (IP packets on the path)")
        );
        assert!(set("heim", "90mbit").unwrap_err().contains("no tunnel to"));
        assert!(set("lab", "fast").is_err());
        assert_eq!(local.shape_of(lab), Shape::Rate(90_000_000));
        assert_eq!(show_shape(&local, lab), "90mbit");
        let mut set = |value: &str| apply_shape(&network, &mut local, me, "lab", value).unwrap();
        // A plain tunnel takes what a speed test measured.
        assert!(set("auto").contains("wanderlan speedtest lab"));
        assert_eq!(set("off"), "This box sends to lab without a limit");
        assert_eq!(local.shape_of(lab), Shape::Off);
        assert!(local.shapes_any(), "the box has one");
        local.shape = Shape::Off;
        assert!(!local.shapes_any());
        network.set_tunnel_encrypted(me, lab, true);
        let mut set = |value: &str| apply_shape(&network, &mut local, me, "lab", value).unwrap();
        assert!(set("auto").contains("learns that in running traffic"));
        assert!(local.shapes_any(), "a tunnel has one");
        assert!(
            show(&network, &local, me, Setting::Shape).contains("by tunnel: lab auto"),
            "{}",
            show(&network, &local, me, Setting::Shape)
        );
        assert_eq!(
            apply_shape(&network, &mut local, me, "lab", "default").unwrap(),
            "The shape of the tunnel to lab is that of the box again: off"
        );
        assert!(local.shapes.is_empty(), "default is no entry");
    }

    #[test]
    fn a_tunnel_gets_lanes_and_follows_again() {
        let (mut network, mut local, me) = config();
        network.sites.push(Site {
            uplink: Some(me),
            ..Site::new("lab", Ipv4Addr::new(10, 8, 0, 2))
        });
        let lab = network.sites[1].id;
        assert_eq!(
            apply_lanes(&network, &mut local, me, "lab", "3").unwrap(),
            "The tunnel to lab offers 3 WireGuard lanes once it is encrypted (lanes are WireGuard devices; it runs in the clear now)"
        );
        network.set_tunnel_encrypted(me, lab, true);
        let mut set = |site: &str, value: &str| apply_lanes(&network, &mut local, me, site, value);
        assert_eq!(
            set("lab", "3").unwrap(),
            "The tunnel to lab offers 3 WireGuard lanes; it gets as many as both ends can (the status says how many)"
        );
        for wrong in ["0", "17", "two", "-1"] {
            assert!(
                set("lab", wrong).unwrap_err().contains("1 to 16"),
                "{wrong}"
            );
        }
        assert!(set("heim", "2").unwrap_err().contains("no tunnel to"));
        assert!(set("nobody", "2").is_err());
        assert_eq!(local.lanes(lab), Some(3));
        assert_eq!(
            show_lanes(&network, &local),
            "lab 3 (set here); the others auto: as many as the other end sets; set at neither end, as many as bring something where both boxes run the lane relay, else one"
        );
        let mut set = |site: &str, value: &str| apply_lanes(&network, &mut local, me, site, value);
        assert_eq!(
            set("lab", "1").unwrap(),
            "The tunnel to lab has one WireGuard lane, whatever its other end sets"
        );
        assert_eq!(local.lanes(lab), Some(1), "one is kept");
        assert_eq!(
            apply_lanes(&network, &mut local, me, "lab", "default").unwrap(),
            "The tunnel to lab finds its number of WireGuard lanes by itself: as many as the other end sets; set at neither end, as many as bring something where both boxes run the lane relay, else one"
        );
        assert!(local.lanes.is_empty(), "default is no entry");
        local.set_lanes(lab, Some(2));
        apply_lanes(&network, &mut local, me, "lab", "auto").unwrap();
        assert_eq!(local.lanes.get(&lab), Some(&None));
        assert_eq!(
            show_lanes(&network, &local),
            "lab auto (set here); the others auto: as many as the other end sets; set at neither end, as many as bring something where both boxes run the lane relay, else one"
        );
    }

    #[test]
    fn the_lanes_of_auto_are_set_for_the_box_and_for_a_tunnel() {
        let (mut network, mut local, me) = config();
        network.sites.push(Site {
            uplink: Some(me),
            ..Site::new("lab", Ipv4Addr::new(10, 8, 0, 2))
        });
        let lab = network.sites[1].id;
        network.set_tunnel_encrypted(me, lab, true);
        let box_wide = |network: &mut Network, local: &mut Local, key: LaneKey, text: &str| {
            apply(network, local, me, parse(Setting::Lanes(key), text)?)
        };
        assert_eq!(
            show(&network, &local, me, Setting::Lanes(LaneKey::Min)),
            "2  (default)"
        );
        assert_eq!(
            show(&network, &local, me, Setting::Lanes(LaneKey::Max)),
            "as many as both boxes can  (default)"
        );
        assert_eq!(
            box_wide(&mut network, &mut local, LaneKey::Max, "8").unwrap(),
            "The tunnels of this box without one of their own: auto goes up to 8 WireGuard lanes at most"
        );
        let tunnel = |local: &mut Local, key: LaneKey, value: &str| {
            apply_lane_setting(&network, local, me, key, "lab", value)
        };
        assert_eq!(
            tunnel(&mut local, LaneKey::Max, "4").unwrap(),
            "The tunnel to lab: auto goes up to 4 WireGuard lanes at most"
        );
        assert_eq!(
            tunnel(&mut local, LaneKey::Retest, "never").unwrap(),
            "The tunnel to lab: auto tests once, and the result stays until the line is another one"
        );
        // What contradicts another one is refused, and nothing changes.
        let before = local.clone();
        assert_eq!(
            tunnel(&mut local, LaneKey::Min, "6").unwrap_err(),
            "the least number of lanes, 6 (set for the tunnel), is above the most, 4 (set for the tunnel); change that one first"
        );
        assert!(tunnel(&mut local, LaneKey::Gain, "1%").is_err());
        assert_eq!(local, before);
        let e = box_wide(&mut network, &mut local, LaneKey::Min, "5").unwrap_err();
        assert_eq!(
            e,
            "the tunnel to lab: the least number of lanes, 5 (set on the box), is above the most, 4 (set for the tunnel); change that one first"
        );
        assert_eq!(local, before);
        assert_eq!(
            show(&network, &local, me, Setting::Lanes(LaneKey::Max)),
            "8; by tunnel: lab 4"
        );
        assert_eq!(show_lane_setting(&local, lab, LaneKey::Max), "4");
        assert_eq!(
            show_lane_setting(&local, lab, LaneKey::Cpu),
            "on  (default)"
        );
        // A fixed number: they rest, and it says so.
        let mut fixed = local.clone();
        assert_eq!(
            apply_lanes(&network, &mut fixed, me, "lab", "6").unwrap(),
            "The tunnel to lab offers 6 WireGuard lanes; it gets as many as both ends can (the status says how many); the settings of auto there (most 4, test again never) are not used meanwhile"
        );
        assert_eq!(
            show_lane_setting(&fixed, lab, LaneKey::Max),
            "4; not used: the tunnel has a fixed number of lanes (6)"
        );
        let done = apply_lane_setting(&network, &mut fixed, me, LaneKey::Gain, "lab", "20");
        assert!(
            done.unwrap()
                .contains("; not used now: the tunnel has a fixed number of lanes (6)")
        );
        // `default` is no entry: the box's holds again, then the default.
        let tunnel = |local: &mut Local, key: LaneKey, value: &str| {
            apply_lane_setting(&network, local, me, key, "lab", value)
        };
        assert_eq!(
            tunnel(&mut local, LaneKey::Max, "default").unwrap(),
            "The tunnel to lab: auto goes up to 8 WireGuard lanes at most (as the box)"
        );
        tunnel(&mut local, LaneKey::Retest, "default").unwrap();
        assert!(local.tunnel_lane_settings.is_empty());
        assert_eq!(
            box_wide(&mut network, &mut local, LaneKey::Max, "default").unwrap(),
            "The tunnels of this box without one of their own: auto goes up to as many WireGuard lanes as both boxes can (the default)"
        );
        assert_eq!(local, config_of(me));
        // Only for a tunnel.
        let e = apply_lane_setting(&network, &mut local, me, LaneKey::Min, "heim", "2");
        assert!(e.unwrap_err().contains("no tunnel to"));
    }

    /// A `local.toml` of the site `me` with nothing set.
    fn config_of(me: SiteId) -> Local {
        Local {
            self_id: Some(me),
            ..Local::default()
        }
    }

    #[test]
    fn a_tunnel_is_reached_at_another_address_and_back() {
        let (mut network, mut local, me) = config();
        let dc = Site::new("dc", Ipv4Addr::new(10, 8, 0, 3));
        let far = Site {
            uplink: Some(dc.id),
            ..Site::new("far", Ipv4Addr::new(10, 8, 0, 4))
        };
        let lab = Site {
            uplink: Some(me),
            ..Site::new("lab", Ipv4Addr::new(10, 8, 0, 2))
        };
        let (dc_id, lab_id) = (dc.id, lab.id);
        network.sites.extend([dc, far, lab]);
        let mut set =
            |site: &str, value: &str| apply_tunnel_address(&network, &mut local, me, site, value);
        assert_eq!(
            set("dc", "203.0.113.20").unwrap(),
            "This box reaches dc at 203.0.113.20 (in the network: 10.8.0.3)"
        );
        // Refused: no address, not one of its own, another family, a site
        // this box does not send to.
        for (site, value, says) in [
            ("dc", "router", "is not an IP address"),
            ("dc", "127.0.0.1", "is not a usable unicast address"),
            ("dc", "2001:db8::7", "but the tunnel runs over IPv4"),
            ("far", "203.0.113.21", "this site has no tunnel to \"far\""),
            ("lab", "203.0.113.22", "is a client of this site"),
        ] {
            let e = set(site, value).unwrap_err();
            assert!(e.contains(says), "{site} {value}: {e}");
        }
        assert_eq!(
            local.tunnel_addresses,
            BTreeMap::from([(dc_id, "203.0.113.20".parse().unwrap())])
        );
        let shown = |local: &Local, site: &str| show_tunnel_address(&network, local, me, site);
        assert_eq!(
            shown(&local, "dc").unwrap(),
            "203.0.113.20  (set here; in the network: 10.8.0.3)"
        );
        assert_eq!(
            shown(&local, "far").unwrap(),
            "10.8.0.4  (its address in the network)"
        );
        // One left behind for a site that became a client of this one (or
        // written by hand) is not used, and shown so.
        local.set_tunnel_address(lab_id, "203.0.113.22".parse().ok());
        assert_eq!(
            shown(&local, "lab").unwrap(),
            "10.8.0.2  (its address in the network; 203.0.113.22 set here is not used: a client of this site, answered where its packets come from)"
        );
        assert_eq!(
            show_tunnel_addresses(&network, &local, me),
            "set here: dc at 203.0.113.20, lab at 203.0.113.22 (not used); the others at their address in the network"
        );
        assert_eq!(
            apply_tunnel_address(&network, &mut local, me, "lab", "default").unwrap(),
            "The address of the tunnel to lab is removed"
        );
        // Its address in the network, or `default`: no entry.
        for back in ["10.8.0.3", "default"] {
            local.set_tunnel_address(dc_id, "203.0.113.20".parse().ok());
            assert_eq!(
                apply_tunnel_address(&network, &mut local, me, "dc", back).unwrap(),
                "This box reaches dc at its address in the network again (10.8.0.3)"
            );
            assert!(local.tunnel_addresses.is_empty());
        }
        assert_eq!(
            show_tunnel_addresses(&network, &local, me),
            "the address in the network for every tunnel  (default)"
        );
    }
}
