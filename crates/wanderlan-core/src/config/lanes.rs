//! The settings of `lanes = auto`: what a box may change about the way a
//! tunnel finds its number of WireGuard lanes ([`crate::lanes`]).
//!
//! Each is a key of `local.toml` ([`LaneKey`]), for every tunnel of the box
//! or in `[tunnels."<id>"]` for one, which then holds instead of the box's
//! ([`LaneAuto::of`]). They count for what the box itself sends, but the
//! most: no tunnel has more lanes than either of its ends allows. A tunnel
//! with a fixed number of lanes (`lanes = 3`) uses none of them.
//!
//! Only what is set can contradict itself ([`LaneAuto::check`]): a default
//! gives way where it can (the least number to a smaller most).

use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use super::Local;
use crate::identity::SiteId;
use crate::lanes::{LANES_LOW, LANES_MAX};

/// A setting of `lanes = auto`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum LaneKey {
    /// The least number of lanes it goes down to.
    Min,
    /// The most lanes the tunnel gets.
    Max,
    /// The number it starts with.
    Start,
    /// More lanes than cores only while no core is full.
    Cpu,
    /// How often it tests again.
    Retest,
    /// The gain from which on more lanes stay.
    Gain,
}

impl LaneKey {
    /// Every one, in the order they are shown.
    pub const ALL: [Self; 6] = [
        Self::Min,
        Self::Max,
        Self::Start,
        Self::Cpu,
        Self::Retest,
        Self::Gain,
    ];

    /// Its key in `local.toml`.
    pub const fn key(self) -> &'static str {
        match self {
            Self::Min => "lanes_min",
            Self::Max => "lanes_max",
            Self::Start => "lanes_start",
            Self::Cpu => "lanes_cpu",
            Self::Retest => "lanes_retest",
            Self::Gain => "lanes_gain",
        }
    }

    /// The key as a setting of the command line.
    pub const fn option(self) -> &'static str {
        match self {
            Self::Min => "lanes-min",
            Self::Max => "lanes-max",
            Self::Start => "lanes-start",
            Self::Cpu => "lanes-cpu",
            Self::Retest => "lanes-retest",
            Self::Gain => "lanes-gain",
        }
    }

    /// What it is called in the terminal UI.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Min => "Auto: least lanes",
            Self::Max => "Auto: most lanes",
            Self::Start => "Auto: first lanes",
            Self::Cpu => "Auto: CPU rule",
            Self::Retest => "Auto: test again",
            Self::Gain => "Auto: gain to keep",
        }
    }

    /// What it does and takes, in a line for the forms.
    pub const fn hint(self) -> &'static str {
        match self {
            Self::Min => "the least WireGuard lanes auto goes down to: 2 to 16",
            Self::Max => {
                "the most WireGuard lanes the tunnel gets: 2 to 16 (never more than its other end allows)"
            }
            Self::Start => {
                "the lanes auto starts with: 2 to 16, or cores (the smaller usable count, up to 8)"
            }
            Self::Cpu => {
                "on: more lanes than cores only while no core is full; off: whatever the cores do"
            }
            Self::Retest => {
                "when auto tests again: auto (30 min, then twice as long each time up to 8 hours), a time like 30m, or never (the first result stays)"
            }
            Self::Gain => "more lanes stay from this gain on: 3% to 100%",
        }
    }

    /// In a list of several: `least 4, most 8`.
    const fn short(self) -> &'static str {
        match self {
            Self::Min => "least",
            Self::Max => "most",
            Self::Start => "start",
            Self::Cpu => "CPU rule",
            Self::Retest => "test again",
            Self::Gain => "gain",
        }
    }
}

/// How many lanes `lanes = auto` starts with.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum LaneStart {
    /// Usable cores on the smaller box, up to eight before testing.
    #[default]
    Cores,
    /// That many.
    Lanes(u8),
}

impl fmt::Display for LaneStart {
    /// Its value as written: `cores`, `4`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cores => f.write_str("cores"),
            Self::Lanes(n) => write!(f, "{n}"),
        }
    }
}

impl FromStr for LaneStart {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text.trim() {
            "cores" => Ok(Self::Cores),
            other => number(other).map(Self::Lanes).ok_or_else(|| {
                format!("\"{other}\" is no number to start with: 2 to {LANES_MAX}, or \"cores\"")
            }),
        }
    }
}

/// How often `lanes = auto` tests again.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum LaneRetest {
    /// After 30 minutes, and twice as long after each test that changes
    /// nothing, up to 8 hours; sooner after one that was open.
    #[default]
    Auto,
    /// Always after this time.
    Every(Duration),
    /// Never: the first result stays until the line is another one.
    Never,
}

impl LaneRetest {
    /// The shortest time between two tests.
    pub const MIN: Duration = Duration::from_secs(60);
    /// The longest.
    pub const MAX: Duration = Duration::from_secs(7 * 24 * 60 * 60);
}

impl fmt::Display for LaneRetest {
    /// Its value as written: `auto`, `30m`, `never`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Auto => f.write_str("auto"),
            Self::Every(every) => write!(f, "{}", humantime::format_duration(*every)),
            Self::Never => f.write_str("never"),
        }
    }
}

impl FromStr for LaneRetest {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let text = text.trim();
        match text {
            "auto" => return Ok(Self::Auto),
            "never" => return Ok(Self::Never),
            _ => {}
        }
        match humantime::parse_duration(text) {
            Ok(every) if (Self::MIN..=Self::MAX).contains(&every) => Ok(Self::Every(every)),
            Ok(_) => Err(format!(
                "\"{text}\": a test comes again after {} to {} (or \"auto\", or \"never\")",
                humantime::format_duration(Self::MIN),
                humantime::format_duration(Self::MAX)
            )),
            Err(_) => Err(format!(
                "\"{text}\" is no time between two tests: a duration like \"30m\", \"auto\" (30 minutes to 8 hours) or \"never\" (the first result stays)"
            )),
        }
    }
}

/// The gain from which on more lanes stay (%), where nothing is set.
pub const LANE_GAIN: u8 = 10;
/// The least one that can be set (%): what is less, no test tells from how
/// a line varies by itself.
pub const LANE_GAIN_MIN: u8 = 3;
/// The largest (%): twice the rate with twice the lanes.
pub const LANE_GAIN_MAX: u8 = 100;

/// A number of lanes, 2 to [`LANES_MAX`].
fn number(text: &str) -> Option<u8> {
    text.parse()
        .ok()
        .filter(|n: &u8| (LANES_LOW..=LANES_MAX).contains(n))
}

/// The settings of `lanes = auto` as they are written, of the box or of one
/// tunnel (`None`: no entry).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct LaneSettings {
    /// [`LaneKey::Min`].
    pub min: Option<u8>,
    /// [`LaneKey::Max`].
    pub max: Option<u8>,
    /// [`LaneKey::Start`].
    pub start: Option<LaneStart>,
    /// [`LaneKey::Cpu`].
    pub cpu: Option<bool>,
    /// [`LaneKey::Retest`].
    pub retest: Option<LaneRetest>,
    /// [`LaneKey::Gain`], percent.
    pub gain: Option<u8>,
}

impl LaneSettings {
    /// Nothing is set.
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// The value of `key` as it is read and shown (`None`: not set).
    pub fn get(&self, key: LaneKey) -> Option<String> {
        match key {
            LaneKey::Min => self.min.map(|n| n.to_string()),
            LaneKey::Max => self.max.map(|n| n.to_string()),
            LaneKey::Start => self.start.map(|s| s.to_string()),
            LaneKey::Cpu => self.cpu.map(on_off),
            LaneKey::Retest => self.retest.map(|r| r.to_string()),
            LaneKey::Gain => self.gain.map(|g| format!("{g}%")),
        }
    }

    /// Sets `key` from text (empty or `default`: no entry).
    pub fn set(&mut self, key: LaneKey, text: &str) -> Result<(), String> {
        let text = text.trim();
        let text = (!matches!(text, "" | "default")).then_some(text);
        match key {
            LaneKey::Min => self.min = text.map(|t| lanes(t, "least")).transpose()?,
            LaneKey::Max => self.max = text.map(|t| lanes(t, "most")).transpose()?,
            LaneKey::Start => self.start = text.map(str::parse).transpose()?,
            LaneKey::Cpu => {
                self.cpu = text
                    .map(|t| match t {
                        "on" => Ok(true),
                        "off" => Ok(false),
                        other => Err(format!(
                            "\"{other}\" is not \"on\" (more lanes than cores only while no core is full) or \"off\" (whatever the cores do)"
                        )),
                    })
                    .transpose()?;
            }
            LaneKey::Retest => self.retest = text.map(str::parse).transpose()?,
            LaneKey::Gain => self.gain = text.map(gain).transpose()?,
        }
        Ok(())
    }

    /// What is set, in short: `least 4, most 8`.
    pub fn summary(&self) -> String {
        let set: Vec<String> = LaneKey::ALL
            .into_iter()
            .filter_map(|key| Some(format!("{} {}", key.short(), self.get(key)?)))
            .collect();
        set.join(", ")
    }

    /// What is set, each with its value as written in `local.toml`.
    pub fn written(&self) -> impl Iterator<Item = (LaneKey, String)> + '_ {
        LaneKey::ALL.into_iter().filter_map(move |key| {
            let value = self.get(key)?;
            let plain = value.chars().all(|c| c.is_ascii_digit());
            Some((key, if plain { value } else { format!("\"{value}\"") }))
        })
    }
}

/// A switch as written.
fn on_off(on: bool) -> String {
    if on { "on" } else { "off" }.into()
}

/// The `which` (least, most) number of lanes.
fn lanes(text: &str, which: &str) -> Result<u8, String> {
    number(text)
        .ok_or_else(|| format!("\"{text}\" is no {which} number of lanes: 2 to {LANES_MAX}"))
}

/// A gain in percent, with or without `%`.
fn gain(text: &str) -> Result<u8, String> {
    let digits = text.strip_suffix('%').unwrap_or(text).trim_end();
    digits
        .parse::<u8>()
        .ok()
        .filter(|g| (LANE_GAIN_MIN..=LANE_GAIN_MAX).contains(g))
        .ok_or_else(|| {
            format!(
                "\"{text}\" is no gain from which on more lanes stay: {LANE_GAIN_MIN} % to {LANE_GAIN_MAX} %, such as \"{LANE_GAIN}%\" (no test tells less from how a line varies by itself)"
            )
        })
}

/// Where a value comes from.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum LaneFrom {
    /// Set nowhere.
    #[default]
    Default,
    /// Set for every tunnel of the box.
    Box,
    /// Set for this tunnel.
    Tunnel,
}

impl LaneFrom {
    /// As the JSON of the status says it.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Box => "box",
            Self::Tunnel => "tunnel",
        }
    }

    /// For texts.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Default => "the default",
            Self::Box => "set on the box",
            Self::Tunnel => "set for the tunnel",
        }
    }
}

/// The settings of `lanes = auto` that hold for a tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LaneAuto {
    /// The least number of lanes (no more than `max`, where that is set).
    pub min: u8,
    /// The most; `None`: as many as both boxes can.
    pub max: Option<u8>,
    /// The number it starts with.
    pub start: LaneStart,
    /// More lanes than cores only while no core is full.
    pub cpu: bool,
    /// How often it tests again.
    pub retest: LaneRetest,
    /// The gain from which on more lanes stay (%).
    pub gain: u8,
    /// Where each comes from, in the order of [`LaneKey::ALL`].
    from: [LaneFrom; LaneKey::ALL.len()],
}

impl Default for LaneAuto {
    fn default() -> Self {
        Self::of(&LaneSettings::default(), None)
    }
}

impl LaneAuto {
    /// What holds for a tunnel with the settings `tunnel` (`None`: one
    /// without any) on a box with the settings `own`.
    pub fn of(own: &LaneSettings, tunnel: Option<&LaneSettings>) -> Self {
        let none = LaneSettings::default();
        let tunnel = tunnel.unwrap_or(&none);
        let from = LaneKey::ALL.map(|key| {
            if tunnel.get(key).is_some() {
                LaneFrom::Tunnel
            } else if own.get(key).is_some() {
                LaneFrom::Box
            } else {
                LaneFrom::Default
            }
        });
        let max = tunnel.max.or(own.max);
        Self {
            min: tunnel
                .min
                .or(own.min)
                .unwrap_or_else(|| LANES_LOW.min(max.unwrap_or(LANES_MAX))),
            max,
            start: tunnel.start.or(own.start).unwrap_or_default(),
            cpu: tunnel.cpu.or(own.cpu).unwrap_or(true),
            retest: tunnel.retest.or(own.retest).unwrap_or_default(),
            gain: tunnel.gain.or(own.gain).unwrap_or(LANE_GAIN),
            from,
        }
    }

    /// Where the value of `key` comes from.
    pub fn from(&self, key: LaneKey) -> LaneFrom {
        LaneKey::ALL
            .into_iter()
            .position(|k| k == key)
            .map_or(LaneFrom::Default, |i| self.from[i])
    }

    /// The value of `key` as written; `None` for a most that is not set.
    pub fn get(&self, key: LaneKey) -> Option<String> {
        LaneSettings {
            min: Some(self.min),
            max: self.max,
            start: Some(self.start),
            cpu: Some(self.cpu),
            retest: Some(self.retest),
            gain: Some(self.gain),
        }
        .get(key)
    }

    /// The value of `key` for displays.
    pub fn label(&self, key: LaneKey) -> String {
        match (key, self.get(key)) {
            (LaneKey::Start, _) if self.start == LaneStart::Cores => {
                "cores (as many as the box with fewer has)".into()
            }
            (LaneKey::Retest, _) if self.retest == LaneRetest::Auto => "auto (30m to 8h)".into(),
            (_, Some(value)) => value,
            (_, None) => "as many as both boxes can".into(),
        }
    }

    /// What the value of `key` means, as the end of "The tunnel to lab: …".
    pub fn sentence(&self, key: LaneKey) -> String {
        let lanes = |n: u8| format!("{n} WireGuard lane{}", if n == 1 { "" } else { "s" });
        match key {
            LaneKey::Min => format!("auto goes down to {} at least", lanes(self.min)),
            LaneKey::Max => match self.max {
                Some(max) => format!("auto goes up to {} at most", lanes(max)),
                None => "auto goes up to as many WireGuard lanes as both boxes can".into(),
            },
            LaneKey::Start => match self.start {
                LaneStart::Cores => {
                    "auto starts with as many WireGuard lanes as the box with fewer cores has cores"
                        .into()
                }
                LaneStart::Lanes(n) => format!("auto starts with {}", lanes(n)),
            },
            LaneKey::Cpu if self.cpu => {
                "auto takes more WireGuard lanes than cores only while no core is full".into()
            }
            LaneKey::Cpu => {
                "auto takes more WireGuard lanes than cores whatever the cores do".into()
            }
            LaneKey::Retest => match self.retest {
                LaneRetest::Auto => {
                    "auto tests again after 30 minutes, then twice as long each time, up to 8 hours"
                        .into()
                }
                LaneRetest::Every(every) => format!(
                    "auto tests again every {}",
                    humantime::format_duration(every)
                ),
                LaneRetest::Never => {
                    "auto tests once, and the result stays until the line is another one".into()
                }
            },
            LaneKey::Gain => format!(
                "more WireGuard lanes stay from a gain of {} % on",
                self.gain
            ),
        }
    }

    /// Whether the values go together: the least number is not above the
    /// most, and the start is within both. Else the key to change (of two,
    /// the one of the tunnel) and why.
    pub fn check(&self) -> Result<(), (LaneKey, String)> {
        let of = |key: LaneKey, value: u8| format!("{value} ({})", self.from(key).label());
        // Of the two in an error: the one set closest to the tunnel.
        let blame = |a: LaneKey, b: LaneKey| {
            let closest = self.from(a) != LaneFrom::Tunnel && self.from(b) == LaneFrom::Tunnel;
            if closest { b } else { a }
        };
        if let Some(max) = self.max
            && self.min > max
        {
            return Err((
                blame(LaneKey::Min, LaneKey::Max),
                format!(
                    "the least number of lanes, {}, is above the most, {}",
                    of(LaneKey::Min, self.min),
                    of(LaneKey::Max, max)
                ),
            ));
        }
        let LaneStart::Lanes(start) = self.start else {
            return Ok(());
        };
        if start < self.min {
            return Err((
                blame(LaneKey::Start, LaneKey::Min),
                format!(
                    "the number of lanes to start with, {}, is below the least, {}",
                    of(LaneKey::Start, start),
                    of(LaneKey::Min, self.min)
                ),
            ));
        }
        if let Some(max) = self.max
            && start > max
        {
            return Err((
                blame(LaneKey::Start, LaneKey::Max),
                format!(
                    "the number of lanes to start with, {}, is above the most, {}",
                    of(LaneKey::Start, start),
                    of(LaneKey::Max, max)
                ),
            ));
        }
        Ok(())
    }
}

impl Local {
    /// The settings of `lanes = auto` of the tunnel to `peer`, as they
    /// hold: its own, else those of the box, else the defaults.
    pub fn lane_auto(&self, peer: SiteId) -> LaneAuto {
        LaneAuto::of(&self.lane_settings, self.tunnel_lane_settings.get(&peer))
    }

    /// Sets `key` from text, for the tunnel to `peer` or (`None`) for every
    /// tunnel of the box; `default` is no entry. Does not look whether it
    /// goes with the others ([`Self::lane_conflicts`]).
    pub fn set_lane_setting(
        &mut self,
        peer: Option<SiteId>,
        key: LaneKey,
        text: &str,
    ) -> Result<(), String> {
        let Some(peer) = peer else {
            return self.lane_settings.set(key, text);
        };
        let mut own = self
            .tunnel_lane_settings
            .get(&peer)
            .copied()
            .unwrap_or_default();
        own.set(key, text)?;
        if own.is_empty() {
            self.tunnel_lane_settings.remove(&peer);
        } else {
            self.tunnel_lane_settings.insert(peer, own);
        }
        Ok(())
    }

    /// The settings of `lanes = auto` that contradict each other: of the
    /// box (`None`) and of each tunnel with some of its own, the key to
    /// change and why.
    pub fn lane_conflicts(&self) -> Vec<(Option<SiteId>, LaneKey, String)> {
        let own = LaneAuto::of(&self.lane_settings, None).check();
        let tunnels = self.tunnel_lane_settings.keys().filter_map(|peer| {
            let auto = self.lane_auto(*peer);
            let (key, why) = auto.check().err()?;
            // (One of the box alone is said once.)
            (auto.from(key) == LaneFrom::Tunnel).then_some((Some(*peer), key, why))
        });
        own.err()
            .map(|(key, why)| (None, key, why))
            .into_iter()
            .chain(tunnels)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(entries: &[(LaneKey, &str)]) -> LaneSettings {
        let mut s = LaneSettings::default();
        for (key, text) in entries {
            s.set(*key, text).unwrap();
        }
        s
    }

    #[test]
    fn values_are_read_and_written() {
        let s = set(&[
            (LaneKey::Min, "4"),
            (LaneKey::Max, " 12 "),
            (LaneKey::Start, "cores"),
            (LaneKey::Cpu, "off"),
            (LaneKey::Retest, "30min"),
            (LaneKey::Gain, "15 %"),
        ]);
        let written: Vec<(&str, String)> = s.written().map(|(k, v)| (k.key(), v)).collect();
        assert_eq!(
            written,
            [
                ("lanes_min", "4".to_string()),
                ("lanes_max", "12".into()),
                ("lanes_start", "\"cores\"".into()),
                ("lanes_cpu", "\"off\"".into()),
                ("lanes_retest", "\"30m\"".into()),
                ("lanes_gain", "\"15%\"".into()),
            ]
        );
        // As it is shown it is read again.
        let mut again = LaneSettings::default();
        for key in LaneKey::ALL {
            again.set(key, &s.get(key).unwrap()).unwrap();
        }
        assert_eq!(again, s);
        assert_eq!(
            s.summary(),
            "least 4, most 12, start cores, CPU rule off, test again 30m, gain 15%"
        );
        for key in LaneKey::ALL {
            again.set(key, "default").unwrap();
        }
        assert!(again.is_empty());
        assert_eq!(again.summary(), "");
        assert_eq!(
            set(&[(LaneKey::Start, "6")]).start,
            Some(LaneStart::Lanes(6))
        );
        assert_eq!(
            set(&[(LaneKey::Retest, "never")]).retest,
            Some(LaneRetest::Never)
        );
        for (key, wrong, says) in [
            (LaneKey::Min, "1", "no least number of lanes: 2 to 16"),
            (LaneKey::Max, "17", "no most number of lanes: 2 to 16"),
            (LaneKey::Start, "all", "2 to 16, or \"cores\""),
            (LaneKey::Cpu, "yes", "is not \"on\""),
            (LaneKey::Retest, "10s", "after 1m to 7days"),
            (LaneKey::Retest, "often", "a duration like \"30m\""),
            (LaneKey::Gain, "2%", "3 % to 100 %"),
            (LaneKey::Gain, "1.5%", "3 % to 100 %"),
        ] {
            let e = LaneSettings::default().set(key, wrong).unwrap_err();
            assert!(e.contains(says), "{wrong}: {e}");
        }
    }

    #[test]
    fn a_tunnel_has_its_own_then_those_of_the_box_then_the_defaults() {
        let auto = LaneAuto::default();
        assert_eq!((auto.min, auto.max), (2, None));
        assert_eq!(auto.start, LaneStart::Cores);
        assert!(auto.cpu);
        assert_eq!((auto.retest, auto.gain), (LaneRetest::Auto, 10));
        assert!(
            LaneKey::ALL
                .iter()
                .all(|k| auto.from(*k) == LaneFrom::Default)
        );
        let own = set(&[(LaneKey::Max, "8"), (LaneKey::Cpu, "off")]);
        let tunnel = set(&[(LaneKey::Max, "4"), (LaneKey::Gain, "20")]);
        let auto = LaneAuto::of(&own, Some(&tunnel));
        assert_eq!((auto.max, auto.gain, auto.cpu), (Some(4), 20, false));
        assert_eq!(auto.from(LaneKey::Max), LaneFrom::Tunnel);
        assert_eq!(auto.from(LaneKey::Cpu), LaneFrom::Box);
        assert_eq!(auto.from(LaneKey::Min), LaneFrom::Default);
        // A value like the default is set all the same, and holds against
        // that of the box.
        let back = set(&[(LaneKey::Cpu, "on")]);
        let auto = LaneAuto::of(&own, Some(&back));
        assert!(auto.cpu);
        assert_eq!(auto.from(LaneKey::Cpu), LaneFrom::Tunnel);
    }

    #[test]
    fn what_contradicts_itself_is_refused() {
        let check = |own: &[(LaneKey, &str)], tunnel: &[(LaneKey, &str)]| {
            LaneAuto::of(&set(own), Some(&set(tunnel))).check()
        };
        use LaneKey::{Max, Min, Start};
        for fine in [
            &[(Min, "4"), (Max, "4"), (Start, "4")][..],
            &[(Start, "16")],
            // And the cores to both.
            &[(Min, "8"), (Max, "8"), (Start, "cores")],
        ] {
            assert_eq!(check(fine, &[]), Ok(()), "{fine:?}");
            assert_eq!(check(&[], fine), Ok(()), "{fine:?}");
        }
        for (own, tunnel, key, says) in [
            (
                &[][..],
                &[(Min, "8"), (Max, "4")][..],
                Min,
                "the least number of lanes, 8 (set for the tunnel), is above the most, 4 (set for the tunnel)",
            ),
            (
                &[(Min, "4")],
                &[(Max, "2")],
                Max,
                "the least number of lanes, 4 (set on the box), is above the most, 2 (set for the tunnel)",
            ),
            (
                &[(Start, "8")],
                &[(Max, "4")],
                Max,
                "the number of lanes to start with, 8 (set on the box), is above the most, 4 (set for the tunnel)",
            ),
        ] {
            assert_eq!(check(own, tunnel), Err((key, says.to_string())));
        }
    }

    #[test]
    fn a_contradiction_is_said_where_it_can_be_changed() {
        let peer = SiteId::provisional("lab");
        let mut local = Local::default();
        local
            .set_lane_setting(Some(peer), LaneKey::Gain, "20%")
            .unwrap();
        assert!(local.lane_conflicts().is_empty());
        // One of the box alone: once, not for the tunnel too.
        local.set_lane_setting(None, LaneKey::Min, "8").unwrap();
        local.set_lane_setting(None, LaneKey::Max, "4").unwrap();
        let found = local.lane_conflicts();
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!((found[0].0, found[0].1), (None, LaneKey::Min));
        // The tunnel with a least number of its own goes with the box.
        local
            .set_lane_setting(Some(peer), LaneKey::Min, "2")
            .unwrap();
        local
            .set_lane_setting(None, LaneKey::Min, "default")
            .unwrap();
        assert!(local.lane_conflicts().is_empty());
        local
            .set_lane_setting(Some(peer), LaneKey::Min, "6")
            .unwrap();
        let found = local.lane_conflicts();
        assert_eq!((found[0].0, found[0].1), (Some(peer), LaneKey::Min));
        // Nothing of its own left: no entry.
        for key in [LaneKey::Min, LaneKey::Gain] {
            local.set_lane_setting(Some(peer), key, "default").unwrap();
        }
        assert!(local.tunnel_lane_settings.is_empty());
    }
}
