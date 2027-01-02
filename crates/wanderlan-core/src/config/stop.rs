//! How this box makes what wanderlan needs at a start, and takes it down
//! (`fast_stop`, only in `local.toml`).

use std::str::FromStr;

/// Whether the kernel hurries while a start makes the interfaces and
/// programs, and while a stop or the cleanup removes them (`fast_stop`): it
/// waits for each until no CPU uses what was there any more.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum FastStop {
    /// It does: `/sys/kernel/rcu_expedited`, a setting of the whole box, is
    /// 1 meanwhile and then as before.
    #[default]
    Auto,
    /// It takes its time, and wanderlan leaves that setting alone. With
    /// several networks `off` in one of them is enough.
    Off,
}

impl FastStop {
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
            Self::Auto => "auto (the kernel hurries while wanderlan starts or stops)",
            Self::Off => "off (the kernel's settings stay as they are)",
        }
    }
}

impl FromStr for FastStop {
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
    fn every_value_reads_back() {
        for stop in FastStop::ALL {
            assert_eq!(stop.as_str().parse(), Ok(stop));
            assert_eq!(stop.label().parse(), Ok(stop));
        }
        assert_eq!(FastStop::default(), FastStop::Auto);
        for bad in ["", "on", "1", "fast"] {
            assert!(bad.parse::<FastStop>().is_err(), "{bad}");
        }
    }
}
