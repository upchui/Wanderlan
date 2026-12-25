//! `check_mode` and `check_outage` of a breakout: whether a new connection
//! waits for the verdict of the breakout check, and what one box sets for
//! itself (`breakout_check_mode`, `breakout_check_outage`).

use std::fmt;

use super::{BreakoutCheck, CheckSilent, Site};

/// `check_mode`: what a new connection does until the firewall at the
/// server site has answered.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum CheckPace {
    /// It passes at once and is cut when the firewall refuses it.
    #[default]
    Fast,
    /// Its first packet waits in the box until the verdict; without one
    /// nothing leaves.
    Strict,
}

impl CheckPace {
    /// Both, in the order they are offered.
    pub const ALL: [Self; 2] = [Self::Fast, Self::Strict];

    /// The word in the configuration.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fast => "fast",
            Self::Strict => "strict",
        }
    }

    /// From the word in the configuration.
    pub fn parse(word: &str) -> Option<Self> {
        let word = word.trim();
        Self::ALL.into_iter().find(|p| p.as_str() == word)
    }
}

/// `breakout_check_mode` in `local.toml`: the mode of the breakout checks
/// on this box. It can only make them stricter than the network does.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum OwnPace {
    /// As the network says for each VLAN.
    #[default]
    Network,
    /// Every check of this box is strict.
    Strict,
}

impl OwnPace {
    /// All options, in the order they are offered.
    pub const ALL: [Self; 2] = [Self::Network, Self::Strict];

    /// Its value in `local.toml`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Network => "network",
            Self::Strict => "strict",
        }
    }

    /// For displays.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Network => "as the network says",
            Self::Strict => "strict for every VLAN with a check",
        }
    }
}

impl std::str::FromStr for OwnPace {
    type Err = String;

    /// `network` or `strict`.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let text = text.trim();
        Self::ALL
            .into_iter()
            .find(|m| m.as_str() == text || m.label() == text)
            .ok_or_else(|| format!("\"{text}\" is not network or strict"))
    }
}

/// `breakout_check_outage` in `local.toml`: the longest `check_outage` of
/// the checks on this box, in seconds. It can only shorten what the
/// network says.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct OwnOutage(pub Option<u32>);

impl fmt::Display for OwnOutage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Some(secs) => secs.fmt(f),
            None => f.write_str("network"),
        }
    }
}

impl std::str::FromStr for OwnOutage {
    type Err = String;

    /// `network`, or seconds.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let text = text.trim();
        if matches!(text, "network" | "") {
            return Ok(Self(None));
        }
        match text.parse::<u32>() {
            Ok(secs) if BreakoutCheck::OUTAGE_RANGE.contains(&secs) => Ok(Self(Some(secs))),
            _ => Err(format!(
                "\"{text}\" is neither network nor seconds from {} to {}",
                BreakoutCheck::OUTAGE_RANGE.start(),
                BreakoutCheck::OUTAGE_RANGE.end()
            )),
        }
    }
}

/// `breakout_keep` in `local.toml`: how long the connections of the local
/// breakouts outlive a stop of the daemon, for the next start (seconds; 0:
/// they end with it, see [`crate::sys::pause`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BreakoutKeep(pub u32);

impl BreakoutKeep {
    /// The longest: nothing of wanderlan stays longer after a stop.
    pub const MOST: u32 = 60;

    /// How long, `None`: not at all.
    pub const fn secs(self) -> Option<u32> {
        match self.0 {
            0 => None,
            secs => Some(secs),
        }
    }
}

impl Default for BreakoutKeep {
    fn default() -> Self {
        Self(Self::MOST)
    }
}

impl fmt::Display for BreakoutKeep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl std::str::FromStr for BreakoutKeep {
    type Err = String;

    /// Seconds, or `off` (0).
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text.trim() {
            "off" => Ok(Self(0)),
            "" => Ok(Self::default()),
            text => text
                .parse()
                .ok()
                .filter(|secs| *secs <= Self::MOST)
                .map(Self)
                .ok_or_else(|| {
                    format!(
                        "\"{text}\" is neither off nor seconds from 0 to {}",
                        Self::MOST
                    )
                }),
        }
    }
}

impl BreakoutCheck {
    /// The range of `check_outage`.
    pub const OUTAGE_RANGE: std::ops::RangeInclusive<u32> = 0..=86_400;
    /// Beyond this many seconds a remembered verdict of strict mode gets a
    /// warning: that long a change at the firewall has no effect.
    const LONG_SECS: u32 = 3600;
    /// Below this many milliseconds a test of strict mode has no second
    /// try before its deadline.
    const SHORT_WAIT_MS: u32 = 300;
    /// Beyond this many milliseconds many programs give up before the
    /// verdict.
    const LONG_WAIT_MS: u32 = 5000;

    /// The check runs and new connections wait for it.
    pub const fn strict(&self) -> bool {
        self.on() && matches!(self.pace, CheckPace::Strict)
    }

    /// How long after its last test an "allowed" still counts while the
    /// server is away (seconds; only in strict mode).
    pub const fn outage(&self) -> u32 {
        match self.outage_secs {
            Some(secs) => secs,
            None => self.remember_secs,
        }
    }

    /// The check as a box runs it that sets `pace` and `outage` for itself:
    /// never less strict than the network says.
    #[must_use]
    pub fn on_box(mut self, pace: OwnPace, outage: OwnOutage) -> Self {
        if self.on() && pace == OwnPace::Strict {
            self.pace = CheckPace::Strict;
        }
        if let Some(own) = outage.0 {
            self.outage_secs = Some(self.outage().min(own));
        }
        self
    }

    /// Why strict mode cannot run with these settings of a breakout, with
    /// the key at fault; `upnp`: its devices may open ports.
    pub fn strict_conflict(&self, upnp: bool) -> Option<(&'static str, &'static str)> {
        if self.pace != CheckPace::Strict {
            return None;
        }
        if !self.on() {
            return Some((
                "check_mode",
                "check_mode \"strict\" needs a check (check = \"firewall\")",
            ));
        }
        if !self.gateway.is_set() {
            return Some((
                "check_gateway",
                "check_mode \"strict\" needs check_gateway, the gateway of the VLAN at the server site whose firewall decides (e.g. check_gateway = \"10.20.0.1\")",
            ));
        }
        if upnp {
            return Some((
                "upnp",
                "check_mode \"strict\" does not go with upnp: what comes in through a port a device opened never meets the firewall at the server site (a port forward of your own stays possible)",
            ));
        }
        None
    }

    /// [`Self::strict_conflict`], and what the network may not say although
    /// a box could run it.
    pub(super) fn strict_error(&self, upnp: bool) -> Option<(&'static str, &'static str)> {
        self.strict_conflict(upnp).or_else(|| {
            (self.strict() && self.silent == CheckSilent::Allow).then_some((
                "check_silent",
                "check_silent \"allow\" does not go with check_mode \"strict\": without an answer nothing leaves",
            ))
        })
    }

    /// The first release that reads `check_mode`, `check_gateway` and
    /// `check_outage`, 1.5.0: an older site refuses a network with them and
    /// goes on with the one it has.
    pub const KEYS_SINCE: (u32, u32, u32) = (1, 5, 0);

    /// Whether it says something an older version cannot read
    /// ([`Self::KEYS_SINCE`]).
    pub fn has_new_keys(&self) -> bool {
        self.pace != CheckPace::Fast || self.gateway.is_set() || self.outage_secs.is_some()
    }

    /// For strict mode at a client that may change its own tunnel: that it
    /// can end strict mode by itself. Said wherever the breakout is shown,
    /// at the client and at its server.
    pub fn left_to(&self, site: &Site) -> Option<String> {
        (self.strict() && site.uplink.is_some() && site.changes.client()).then(|| {
            format!(
                "site \"{}\" may change its own tunnel (changes = \"{}\"), so it can switch strict off by itself; with changes = \"server\" only its server can",
                site.name,
                site.changes.as_str()
            )
        })
    }

    /// What is worth a warning in strict mode, each with its key.
    pub(super) fn strict_warnings(&self) -> Vec<(&'static str, String)> {
        let mut out = Vec::new();
        if !self.strict() {
            if self.outage_secs.is_some() {
                out.push((
                    "check_outage",
                    "check_outage does nothing without check_mode = \"strict\"".to_string(),
                ));
            }
            return out;
        }
        match self.mode {
            super::CheckMode::Behind => out.push((
                "check",
                "check \"behind\" with strict: routers limit the answers it needs, so connections the firewall allows can be refused; \"firewall\" does without them (pfSense, OPNsense)".to_string(),
            )),
            super::CheckMode::Destination => out.push((
                "check",
                "check \"destination\" with strict: a connection waits for its destination too, and UDP, which mostly gets no answer, is refused; \"firewall\" does without (pfSense, OPNsense)".to_string(),
            )),
            super::CheckMode::Off | super::CheckMode::Firewall => {}
        }
        if self.wait_ms < Self::SHORT_WAIT_MS {
            out.push((
                "check_wait",
                format!(
                    "check_wait {} with strict: no second try before the connection is refused, one lost packet is enough; {} or more has one",
                    self.wait_ms,
                    Self::SHORT_WAIT_MS
                ),
            ));
        } else if self.wait_ms > Self::LONG_WAIT_MS {
            out.push((
                "check_wait",
                format!(
                    "check_wait {} with strict: many programs give up before a connection has waited that long",
                    self.wait_ms
                ),
            ));
        }
        if self.remember_secs > Self::LONG_SECS {
            out.push((
                "check_remember",
                format!(
                    "check_remember {} with strict: a target once allowed stays open that many seconds, whatever changes at the firewall (wanderlan breakout --forget ends it on a box)",
                    self.remember_secs
                ),
            ));
        }
        if self.outage() > Self::LONG_SECS && self.outage_secs.is_some() {
            out.push((
                "check_outage",
                format!(
                    "check_outage {}: while the server is away, a target once allowed stays open up to that many seconds after its last test, whatever changes at the firewall",
                    self.outage()
                ),
            ));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{CheckGateway, CheckMode};

    fn strict() -> BreakoutCheck {
        BreakoutCheck {
            mode: CheckMode::Firewall,
            pace: CheckPace::Strict,
            gateway: CheckGateway::parse("10.20.0.1").unwrap(),
            ..BreakoutCheck::default()
        }
    }

    #[test]
    fn a_box_only_makes_its_checks_stricter() {
        let fast = BreakoutCheck {
            pace: CheckPace::Fast,
            ..strict()
        };
        assert!(!fast.on_box(OwnPace::Network, OwnOutage(None)).strict());
        assert!(fast.on_box(OwnPace::Strict, OwnOutage(None)).strict());
        // What the network says strict stays so.
        assert!(strict().on_box(OwnPace::Network, OwnOutage(None)).strict());
        // Without a check there is nothing to be strict about.
        let off = BreakoutCheck::default().on_box(OwnPace::Strict, OwnOutage(None));
        assert!(!off.strict() && off.strict_conflict(false).is_none());
        // The time of an outage is only shortened, also where the network
        // leaves it to check_remember.
        for (network, own, runs) in [
            (None, Some(20), 20),
            (None, Some(600), 60),
            (Some(600), Some(20), 20),
            (Some(600), None, 600),
            (Some(0), Some(20), 0),
            (Some(600), Some(0), 0),
        ] {
            let check = BreakoutCheck {
                outage_secs: network,
                ..strict()
            };
            let check = check.on_box(OwnPace::Network, OwnOutage(own));
            assert_eq!(check.outage(), runs, "{network:?} {own:?}");
        }
    }

    #[test]
    fn older_versions_read_a_check_without_the_new_keys() {
        let plain = BreakoutCheck {
            mode: CheckMode::Firewall,
            remember_secs: 300,
            ..BreakoutCheck::default()
        };
        assert!(!plain.has_new_keys() && strict().has_new_keys());
        let outage = BreakoutCheck {
            outage_secs: Some(0),
            ..plain
        };
        let gateway = BreakoutCheck {
            gateway: strict().gateway,
            ..plain
        };
        assert!(outage.has_new_keys() && gateway.has_new_keys());
    }

    #[test]
    fn strict_names_what_it_does_not_go_with() {
        let key = |check: BreakoutCheck, upnp| check.strict_error(upnp).map(|(key, _)| key);
        assert_eq!(key(strict(), false), None);
        assert_eq!(key(strict(), true), Some("upnp"));
        let off = BreakoutCheck {
            mode: CheckMode::Off,
            ..strict()
        };
        assert_eq!(key(off, false), Some("check_mode"));
        let nobody = BreakoutCheck {
            gateway: CheckGateway::default(),
            ..strict()
        };
        assert_eq!(key(nobody, false), Some("check_gateway"));
        let silent = BreakoutCheck {
            silent: CheckSilent::Allow,
            ..strict()
        };
        assert_eq!(key(silent, false), Some("check_silent"));
        // A box that is strict by itself does not mind it: nothing passes
        // without an answer either way.
        assert_eq!(silent.strict_conflict(false), None);
        // None of it counts in fast mode.
        let fast = BreakoutCheck {
            pace: CheckPace::Fast,
            gateway: CheckGateway::default(),
            silent: CheckSilent::Allow,
            ..strict()
        };
        assert_eq!(key(fast, true), None);
    }

    #[test]
    fn strict_warns_of_what_costs_connections_or_lasts_long() {
        let keys = |check: BreakoutCheck| -> Vec<&'static str> {
            check
                .strict_warnings()
                .into_iter()
                .map(|(k, _)| k)
                .collect()
        };
        assert!(keys(strict()).is_empty());
        let costly = BreakoutCheck {
            mode: CheckMode::Behind,
            wait_ms: 200,
            remember_secs: 7200,
            ..strict()
        };
        // (The outage follows check_remember: one warning is enough.)
        assert_eq!(keys(costly), ["check", "check_wait", "check_remember"]);
        let long = BreakoutCheck {
            mode: CheckMode::Destination,
            wait_ms: 8000,
            outage_secs: Some(7200),
            ..strict()
        };
        assert_eq!(keys(long), ["check", "check_wait", "check_outage"]);
        // In fast mode only what does nothing there.
        let fast = BreakoutCheck {
            pace: CheckPace::Fast,
            ..long
        };
        assert_eq!(keys(fast), ["check_outage"]);
    }

    #[test]
    fn the_settings_of_a_box_are_read_as_they_are_shown() {
        for pace in OwnPace::ALL {
            assert_eq!(pace.as_str().parse(), Ok(pace));
        }
        assert!("fast".parse::<OwnPace>().is_err());
        for outage in [OwnOutage(None), OwnOutage(Some(0)), OwnOutage(Some(600))] {
            assert_eq!(outage.to_string().parse(), Ok(outage));
        }
        for text in ["-1", "86401", "1m"] {
            assert!(text.parse::<OwnOutage>().is_err(), "{text}");
        }
        for pace in CheckPace::ALL {
            assert_eq!(CheckPace::parse(pace.as_str()), Some(pace));
        }
        assert_eq!(CheckPace::parse("slow"), None);
    }
}
