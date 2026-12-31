//! What this box does with the spanning tree messages of the switches
//! (`spanning_tree`, only in `local.toml`).

use std::str::FromStr;

/// Whether the spanning tree messages the bridges pass on are compared
/// (`spanning_tree`, [`crate::sys::spantree`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum SpanningTree {
    /// A switch that takes itself for the root, while one with a better
    /// claim is known on another port, waits until it heard that one, at
    /// most 10 s.
    #[default]
    Auto,
    /// All of them go through at once, as in versions before 1.5.5.
    Pass,
}

impl SpanningTree {
    /// All options, in the order they are offered.
    pub const ALL: [Self; 2] = [Self::Auto, Self::Pass];

    /// Its value in `local.toml`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Pass => "pass",
        }
    }

    /// For displays.
    pub fn label(self) -> &'static str {
        match self {
            Self::Auto => {
                "auto (a switch with a worse root waits for the better one, at most 10 s)"
            }
            Self::Pass => "pass (every message goes through at once)",
        }
    }
}

impl FromStr for SpanningTree {
    type Err = String;

    /// `auto` or `pass`.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let text = text.trim();
        Self::ALL
            .into_iter()
            .find(|m| m.as_str() == text || m.label() == text)
            .ok_or_else(|| format!("\"{text}\" is not auto or pass"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_value_reads_back() {
        for tree in SpanningTree::ALL {
            assert_eq!(tree.as_str().parse(), Ok(tree));
            assert_eq!(tree.label().parse(), Ok(tree));
        }
        assert_eq!(SpanningTree::default(), SpanningTree::Auto);
        for bad in ["", "on", "off", "drop"] {
            assert!(bad.parse::<SpanningTree>().is_err(), "{bad}");
        }
    }
}
