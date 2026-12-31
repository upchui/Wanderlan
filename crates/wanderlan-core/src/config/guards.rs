//! What the guards of this box do on their own, and how far (`loop_guard`,
//! `loop_guard_return`, `user_guard`, `pmtu_guard`, `relay_share`,
//! `relay_mac_check`, `relay_fresh_start`, `ask_public_address`, only in `local.toml`).

use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use super::model::STORM_MAX;
use crate::loopguard::STORM_RATE;
use crate::times;

/// From how many broadcast and multicast frames a second that come in
/// through a port of a loop the loop guard shuts it down (`loop_guard`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum LoopLimit {
    /// From [`STORM_RATE`], in a VLAN with a storm limit (`storm`,
    /// `[storm_vlans]`) at a tunnel from half of it where that is less.
    #[default]
    Auto,
    /// Never: the guard only warns.
    Off,
    /// From this many, whatever the storm limit is.
    Rate(u32),
}

impl LoopLimit {
    /// The frames a second from which a port goes down, `storm` the limit
    /// of the VLAN of the loop on what this box sends into its tunnels
    /// (`None`: the VLAN has none, or the port is a trunk port); `None`:
    /// it never does.
    ///
    /// The limit goes in because it also holds down what a loop sends
    /// round. Round the ring no direction carries more than the lowest limit
    /// of the boxes that send it on, so the box with the lowest limit of all
    /// gets at least that much back and always shuts its port. Half of it,
    /// as the windows of the limit and of the count do not begin together.
    pub fn threshold(self, storm: Option<u32>) -> Option<u64> {
        match self {
            Self::Off => None,
            Self::Rate(n) => Some(n.into()),
            Self::Auto => {
                Some(storm.map_or(STORM_RATE, |s| STORM_RATE.min((u64::from(s) / 2).max(1))))
            }
        }
    }

    /// For displays.
    pub fn label(self) -> String {
        match self {
            Self::Auto => format!("auto (from {STORM_RATE} broadcasts/s, less with a storm limit)"),
            Self::Off => "off (only a warning)".into(),
            Self::Rate(n) => format!("from {n} broadcasts/s"),
        }
    }
}

impl fmt::Display for LoopLimit {
    /// Its value as written: `auto`, `off` or the number.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Auto => f.write_str("auto"),
            Self::Off => f.write_str("off"),
            Self::Rate(n) => write!(f, "{n}"),
        }
    }
}

impl FromStr for LoopLimit {
    type Err = String;

    /// `auto`, `off` or frames per second.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let text = text.trim();
        match text {
            "auto" => return Ok(Self::Auto),
            "off" => return Ok(Self::Off),
            _ => {}
        }
        match text.parse::<u32>() {
            Ok(n) if (1..=STORM_MAX).contains(&n) => Ok(Self::Rate(n)),
            _ => Err(format!(
                "\"{text}\" is not auto, off or frames per second (1 to {STORM_MAX})"
            )),
        }
    }
}

/// The shortest and the longest time of [`LoopReturn::After`].
const RETURN_MIN: Duration = Duration::from_secs(10);
const RETURN_MAX: Duration = Duration::from_secs(7 * 24 * 3600);

/// When a port the loop guard shut down comes up again on its own
/// (`loop_guard_return`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum LoopReturn {
    /// After a minute, then twice as long each time, up to an hour.
    #[default]
    Auto,
    /// Only with `wanderlan unblock` or a confirmed change.
    Never,
    /// Always after this time.
    After(Duration),
}

impl LoopReturn {
    /// For displays.
    pub fn label(self) -> String {
        match self {
            Self::Auto => "auto (1m, then twice as long each time, up to 1h)".into(),
            Self::Never => "never (only by hand)".into(),
            Self::After(d) => format!("after {}", times::format_duration(d)),
        }
    }
}

impl fmt::Display for LoopReturn {
    /// Its value as written: `auto`, `never` or the time.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Auto => f.write_str("auto"),
            Self::Never => f.write_str("never"),
            // (In one word, as every other value.)
            Self::After(d) => {
                let text = times::format_duration(*d).to_string();
                f.write_str(&text.replace(' ', ""))
            }
        }
    }
}

impl FromStr for LoopReturn {
    type Err = String;

    /// `auto`, `never` or a time such as `5m`.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let text = text.trim();
        match text {
            "auto" => return Ok(Self::Auto),
            "never" => return Ok(Self::Never),
            _ => {}
        }
        let time = times::parse_duration(text)
            .ok()
            .filter(|d| (RETURN_MIN..=RETURN_MAX).contains(d) && d.subsec_nanos() == 0);
        time.map(Self::After).ok_or_else(|| {
            format!("\"{text}\" is not auto, never or a time like 5m (10s to 7days)")
        })
    }
}

/// Whether other users of the box are kept from the tunnels
/// (`user_guard`): only root sends to the inner addresses and to the peers
/// of plain tunnels, and only root binds a port of wanderlan.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum UserGuard {
    /// They are, where the kernel has cgroup programs.
    #[default]
    On,
    /// They are not. The box has one guard: with several networks it takes
    /// `off` in each of them.
    Off,
}

impl UserGuard {
    /// All options, in the order they are offered.
    pub const ALL: [Self; 2] = [Self::On, Self::Off];

    /// Its value in `local.toml`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::On => "on",
            Self::Off => "off",
        }
    }

    /// For displays.
    pub fn label(self) -> &'static str {
        match self {
            Self::On => "on (only root reaches the tunnels)",
            Self::Off => "off (every user of the box reaches the tunnels)",
        }
    }
}

impl FromStr for UserGuard {
    type Err = String;

    /// `on` or `off`.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let text = text.trim();
        Self::ALL
            .into_iter()
            .find(|m| m.as_str() == text || m.label() == text)
            .ok_or_else(|| format!("\"{text}\" is not on or off"))
    }
}

/// Whether this box asks two services on the internet for its public address
/// while an invitation is shown (`ask_public_address`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum AskPublicAddress {
    /// It does, where the address is not one of its own.
    #[default]
    On,
    /// Never: an invitation shows only the addresses the box has.
    Off,
}

impl AskPublicAddress {
    /// Its value in `local.toml`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::On => "on",
            Self::Off => "off",
        }
    }
}

impl FromStr for AskPublicAddress {
    type Err = String;

    /// `on` or `off`.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let text = text.trim();
        [Self::On, Self::Off]
            .into_iter()
            .find(|m| m.as_str() == text)
            .ok_or_else(|| format!("\"{text}\" is not on or off"))
    }
}

/// Whether ICMP messages that say a packet was too big are dropped where
/// they would lower the path MTU of wanderlan's own packets below what the
/// box measured (`pmtu_guard`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum PathGuard {
    /// They are, for the ports of the network. The floor follows the
    /// measurement; it is no setting.
    #[default]
    On,
    /// Every such message counts, also a forged one.
    Off,
}

impl PathGuard {
    /// All options, in the order they are offered.
    pub const ALL: [Self; 2] = [Self::On, Self::Off];

    /// Its value in `local.toml`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::On => "on",
            Self::Off => "off",
        }
    }

    /// For displays.
    pub fn label(self) -> &'static str {
        match self {
            Self::On => "on (no ICMP lowers the path MTU below the measured one)",
            Self::Off => "off (every ICMP \"packet too big\" counts)",
        }
    }
}

impl FromStr for PathGuard {
    type Err = String;

    /// `on` or `off`.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let text = text.trim();
        Self::ALL
            .into_iter()
            .find(|m| m.as_str() == text || m.label() == text)
            .ok_or_else(|| format!("\"{text}\" is not on or off"))
    }
}

/// The fewest and the most of [`RelayShare::Count`]. (The first and beyond
/// the last step a box tells the other one, [`crate::relay::Takes::share`];
/// the descriptors of the box bound the rest.)
const SHARE_MIN: u32 = 16;
const SHARE_MAX: u32 = 1_000_000;

/// How many connections the lane relay of this box carries for one peer at
/// once at most (`relay_share`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum RelayShare {
    /// What the open files the box allows leave room for, shared alike
    /// among the peers.
    #[default]
    Auto,
    /// This many for each peer.
    Count(u32),
}

impl RelayShare {
    /// The number set, if one is.
    pub fn count(self) -> Option<u32> {
        match self {
            Self::Auto => None,
            Self::Count(n) => Some(n),
        }
    }

    /// For displays.
    pub fn label(self) -> String {
        match self {
            Self::Auto => "auto (by the open files of the box, shared among the peers)".into(),
            Self::Count(n) => format!("{n} connections for each peer"),
        }
    }
}

impl fmt::Display for RelayShare {
    /// Its value as written: `auto` or the number.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Auto => f.write_str("auto"),
            Self::Count(n) => write!(f, "{n}"),
        }
    }
}

impl FromStr for RelayShare {
    type Err = String;

    /// `auto` or connections.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let text = text.trim();
        if text == "auto" {
            return Ok(Self::Auto);
        }
        match text.parse::<u32>() {
            Ok(n) if (SHARE_MIN..=SHARE_MAX).contains(&n) => Ok(Self::Count(n)),
            _ => Err(format!(
                "\"{text}\" is not auto or connections ({SHARE_MIN} to {SHARE_MAX})"
            )),
        }
    }
}

/// Whether the lane relay opens a connection to a server here only where the
/// server answers to the MAC of the device that asked (`relay_mac_check`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum RelayMacCheck {
    /// It does: a device cannot use the address of another one.
    #[default]
    On,
    /// It takes every answer: a device that sends from another MAC than it
    /// is answered at keeps the speed of all lanes.
    Off,
}

impl RelayMacCheck {
    /// All options, in the order they are offered.
    pub const ALL: [Self; 2] = [Self::On, Self::Off];

    /// Its value in `local.toml`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::On => "on",
            Self::Off => "off",
        }
    }

    /// For displays.
    pub fn label(self) -> &'static str {
        match self {
            Self::On => "on (a server has to answer to the MAC of the device that asked)",
            Self::Off => "off (a device can use the address of another one)",
        }
    }
}

impl FromStr for RelayMacCheck {
    type Err = String;

    /// `on` or `off`.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let text = text.trim();
        Self::ALL
            .into_iter()
            .find(|m| m.as_str() == text || m.label() == text)
            .ok_or_else(|| format!("\"{text}\" is not on or off"))
    }
}

/// Whether the lane relay lets the congestion control of a connection begin
/// anew where BBR holds one of its lanes at a low rate after losses in the
/// first seconds (`relay_fresh_start`). For what this box sends.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum RelayFreshStart {
    /// It does.
    #[default]
    Auto,
    /// It leaves such a lane to the kernel.
    Off,
}

impl RelayFreshStart {
    /// All options, in the order they are offered.
    pub const ALL: [Self; 2] = [Self::Auto, Self::Off];

    /// Its value in `local.toml`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Off => "off",
        }
    }

    /// For displays.
    pub fn label(self) -> &'static str {
        match self {
            Self::Auto => "auto (a lane that BBR holds after early losses starts anew)",
            Self::Off => "off (such a lane is left to the kernel)",
        }
    }
}

impl FromStr for RelayFreshStart {
    type Err = String;

    /// `auto` or `off`.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let text = text.trim();
        Self::ALL
            .into_iter()
            .find(|m| m.as_str() == text || m.label() == text)
            .ok_or_else(|| format!("\"{text}\" is not auto or off"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_loop_guard_goes_by_the_storm_limit_only_on_auto() {
        let auto = LoopLimit::Auto;
        assert_eq!(auto.threshold(None), Some(STORM_RATE));
        // A limit well above it changes nothing.
        assert_eq!(auto.threshold(Some(5000)), Some(STORM_RATE));
        assert_eq!(auto.threshold(Some(2000)), Some(1000));
        // At or below it a loop never reached the 1000 before.
        assert_eq!(auto.threshold(Some(1000)), Some(500));
        assert_eq!(auto.threshold(Some(50)), Some(25));
        assert_eq!(auto.threshold(Some(1)), Some(1));
        // A number is the user's, off is off.
        assert_eq!(LoopLimit::Rate(3000).threshold(Some(50)), Some(3000));
        assert_eq!(LoopLimit::Off.threshold(None), None);
    }

    #[test]
    fn the_settings_read_back_as_written() {
        for limit in [LoopLimit::Auto, LoopLimit::Off, LoopLimit::Rate(200)] {
            assert_eq!(limit.to_string().parse(), Ok(limit));
        }
        let hours = Duration::from_secs(2 * 3600 + 1800);
        for back in [
            LoopReturn::Auto,
            LoopReturn::Never,
            LoopReturn::After(RETURN_MIN),
            LoopReturn::After(hours),
            LoopReturn::After(RETURN_MAX),
        ] {
            assert!(!back.to_string().contains(' '), "{back}");
            assert_eq!(back.to_string().parse(), Ok(back));
        }
        for guard in UserGuard::ALL {
            assert_eq!(guard.as_str().parse(), Ok(guard));
            assert_eq!(guard.label().parse(), Ok(guard));
        }
        for guard in PathGuard::ALL {
            assert_eq!(guard.as_str().parse(), Ok(guard));
            assert_eq!(guard.label().parse(), Ok(guard));
        }
        for share in [
            RelayShare::Auto,
            RelayShare::Count(SHARE_MIN),
            RelayShare::Count(SHARE_MAX),
        ] {
            assert_eq!(share.to_string().parse(), Ok(share));
        }
        for check in RelayMacCheck::ALL {
            assert_eq!(check.as_str().parse(), Ok(check));
            assert_eq!(check.label().parse(), Ok(check));
        }
        assert!("auto".parse::<RelayMacCheck>().is_err());
        for fresh in RelayFreshStart::ALL {
            assert_eq!(fresh.as_str().parse(), Ok(fresh));
            assert_eq!(fresh.label().parse(), Ok(fresh));
        }
        assert!("on".parse::<RelayFreshStart>().is_err());
        for bad in ["", "0", "often", "-1", "100000001"] {
            assert!(bad.parse::<LoopLimit>().is_err(), "{bad}");
        }
        for bad in ["", "0", "5", "9s", "8days", "10500ms", "off"] {
            assert!(bad.parse::<LoopReturn>().is_err(), "{bad}");
        }
        assert!("auto".parse::<UserGuard>().is_err());
        assert!("auto".parse::<PathGuard>().is_err());
        for bad in ["", "0", "15", "off", "1000001"] {
            assert!(bad.parse::<RelayShare>().is_err(), "{bad}");
        }
    }
}
