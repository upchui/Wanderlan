//! VLAN translation rules on the trunk (tc clsact + flower).
//!
//! Every rule matches one VLAN ID with `flower vlan_id` and either rewrites
//! it with `action vlan modify` or drops the frame with `action gact drop`.
//! wanderlan owns the filters it created; they are recognised by an action
//! cookie that encodes the rule (e.g. `wl:i130>30`), so no state file is
//! needed and foreign filters are never touched.
//!
//! A kernel without the action `vlan` (act_vlan; Raspberry Pi kernels do
//! not build it) gets the same rules in nftables instead (see
//! [`super::nft::VlanRule`]): Linux 6.10 and later rewrite there the VLAN ID
//! the kernel took out of the frame. That kernel is found by the first
//! translation rule that fails with `ENOENT` ([`TcOps::vlan_in_nft`]).

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;

use super::SysResult;

/// The tc priority of all of wanderlan's rules of one direction: one flower
/// instance, so a frame costs one hash lookup however many rules there are.
/// A rule's handle is its VLAN ID. Older versions put each rule at
/// `TC_PRIO_BASE + vid` (see [`TcRule::legacy_prio`]).
pub const TC_PRIO_BASE: u16 = 0xC000;
/// Prefix of the action cookies of wanderlan's rules.
pub const COOKIE_PREFIX: &str = "wl:";
/// Set to `1`, the daemon acts as if the kernel had no tc action `vlan`
/// (the integration tests: their kernels have it).
pub const NO_TC_VLAN_ENV: &str = "WANDERLAND_NO_TC_VLAN";
/// The first Linux whose nftables rewrites a VLAN ID the kernel took out of
/// the frame ("nft_payload: skbuff vlan metadata mangle support").
const NFT_VLAN_SINCE: (u32, u32) = (6, 10);

/// True if Linux `release` (e.g. `6.18.50+rpt-rpi-v8`) rewrites VLAN IDs in
/// nftables.
pub fn nft_rewrites_vlan(release: &str) -> bool {
    let mut parts = release.trim().split(|c: char| !c.is_ascii_digit());
    let major = parts.next().and_then(|p| p.parse::<u32>().ok());
    let minor = parts.next().and_then(|p| p.parse::<u32>().ok());
    matches!((major, minor), (Some(a), Some(b)) if (a, b) >= NFT_VLAN_SINCE)
}

/// The release of the running kernel (`/proc/sys/kernel/osrelease`).
pub fn kernel_release() -> String {
    std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .unwrap_or_default()
        .trim()
        .to_string()
}

/// Why a translation rule cannot be added: the kernel has no tc action
/// `vlan`; with `nft` the rules go into nftables instead.
pub fn no_vlan_action(nft: bool) -> String {
    if nft {
        "the kernel has no tc action vlan (act_vlan; e.g. not built into Raspberry Pi kernels): VLAN translation goes into nftables instead".to_string()
    } else {
        format!(
            "the kernel has no tc action vlan (act_vlan; e.g. not built into Raspberry Pi kernels), and Linux {} cannot translate VLANs in nftables either (6.10 or later): VLAN mappings cannot work on this box",
            kernel_release()
        )
    }
}

/// Direction of a tc rule on the trunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Direction {
    /// Frames received on the trunk (local → shared).
    Ingress,
    /// Frames sent on the trunk (shared → local).
    Egress,
}

/// What a rule does with a matching frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum TcAction {
    /// Rewrite the VLAN ID.
    Translate(u16),
    /// Drop the frame.
    Drop,
}

/// One VLAN rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TcRule {
    /// Ingress or egress.
    pub direction: Direction,
    /// VLAN ID to match.
    pub vid: u16,
    /// Action.
    pub action: TcAction,
}

impl TcRule {
    /// tc priority of the rule.
    pub fn prio(&self) -> u16 {
        TC_PRIO_BASE
    }

    /// tc handle of the rule: its VLAN ID, unique per direction (a VLAN ID
    /// is matched by at most one rule of a direction).
    pub fn handle(&self) -> u32 {
        u32::from(self.vid)
    }

    /// The priority older versions used for this rule (one per VLAN).
    pub fn legacy_prio(&self) -> u16 {
        TC_PRIO_BASE.saturating_add(self.vid)
    }

    /// Action cookie identifying the rule.
    pub fn cookie(&self) -> String {
        let dir = match self.direction {
            Direction::Ingress => 'i',
            Direction::Egress => 'e',
        };
        match self.action {
            TcAction::Translate(to) => format!("{COOKIE_PREFIX}{dir}{}>{to}", self.vid),
            TcAction::Drop => format!("{COOKIE_PREFIX}{dir}{}x", self.vid),
        }
    }

    /// Parses a cookie produced by [`TcRule::cookie`].
    pub fn from_cookie(cookie: &[u8]) -> Option<Self> {
        let text = std::str::from_utf8(cookie)
            .ok()?
            .strip_prefix(COOKIE_PREFIX)?;
        let mut chars = text.chars();
        let direction = match chars.next()? {
            'i' => Direction::Ingress,
            'e' => Direction::Egress,
            _ => return None,
        };
        let rest = chars.as_str();
        if let Some(vid) = rest.strip_suffix('x') {
            return Some(Self {
                direction,
                vid: vid.parse().ok()?,
                action: TcAction::Drop,
            });
        }
        let (vid, to) = rest.split_once('>')?;
        Some(Self {
            direction,
            vid: vid.parse().ok()?,
            action: TcAction::Translate(to.parse().ok()?),
        })
    }
}

impl fmt::Display for TcRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.direction, self.action) {
            (Direction::Ingress, TcAction::Translate(to)) => write!(
                f,
                "translate mapped VLAN {} to source VLAN {to} (incoming)",
                self.vid
            ),
            (Direction::Egress, TcAction::Translate(to)) => write!(
                f,
                "translate source VLAN {} back to mapped VLAN {to} (outgoing)",
                self.vid
            ),
            (Direction::Ingress, TcAction::Drop) => write!(
                f,
                "drop incoming frames tagged with VLAN {} (here source VLAN {} is reached through a mapped VLAN)",
                self.vid, self.vid
            ),
            (Direction::Egress, TcAction::Drop) => {
                write!(f, "drop outgoing frames tagged with VLAN {}", self.vid)
            }
        }
    }
}

/// tc state of one interface as far as wanderlan cares.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IfTc {
    /// The interface has a clsact qdisc.
    pub clsact: bool,
    /// wanderlan's rules, recognised by their cookie.
    pub ours: Vec<TcRule>,
    /// Number of other filters on the clsact qdisc.
    pub foreign: usize,
    /// Some of wanderlan's rules are still at the priorities of an older
    /// version (one per VLAN); they are put in place anew.
    pub legacy: bool,
}

/// tc operations needed for VLAN translation.
pub trait TcOps: Send + Sync {
    /// tc state of all interfaces that have a clsact qdisc, by index.
    fn tc_state(&self) -> impl Future<Output = SysResult<BTreeMap<u32, IfTc>>> + Send;

    /// Adds a clsact qdisc.
    fn add_clsact(&self, index: u32) -> impl Future<Output = SysResult<()>> + Send;

    /// Removes the clsact qdisc (and with it all its filters).
    fn del_clsact(&self, index: u32) -> impl Future<Output = SysResult<()>> + Send;

    /// Adds a rule.
    fn add_tc_rule(&self, index: u32, rule: &TcRule) -> impl Future<Output = SysResult<()>> + Send;

    /// Removes a rule.
    fn del_tc_rule(&self, index: u32, rule: &TcRule) -> impl Future<Output = SysResult<()>> + Send;

    /// True if the VLAN translation goes into nftables: the kernel turned
    /// out to have no tc action `vlan`, and nftables can rewrite VLAN IDs.
    fn vlan_in_nft(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookies_roundtrip_and_fit_the_kernel_limit() {
        let rules = [
            TcRule {
                direction: Direction::Ingress,
                vid: 4094,
                action: TcAction::Translate(4093),
            },
            TcRule {
                direction: Direction::Egress,
                vid: 30,
                action: TcAction::Translate(130),
            },
            TcRule {
                direction: Direction::Ingress,
                vid: 30,
                action: TcAction::Drop,
            },
        ];
        for rule in rules {
            let cookie = rule.cookie();
            assert!(
                cookie.len() <= 16,
                "{cookie} is longer than TC_COOKIE_MAX_SIZE"
            );
            assert_eq!(TcRule::from_cookie(cookie.as_bytes()), Some(rule));
        }
        assert_eq!(TcRule::from_cookie(b"other"), None);
        assert_eq!(TcRule::from_cookie(b"wl:q1>2"), None);
        assert_eq!(rules[0].prio(), 0xC000, "one priority for all");
        assert_eq!(rules[0].handle(), 4094);
        assert_eq!(rules[0].legacy_prio(), 0xC000 + 4094);
    }

    #[test]
    fn nftables_rewrites_vlan_ids_from_linux_6_10() {
        assert!(nft_rewrites_vlan("6.18.50+rpt-rpi-v8"));
        assert!(nft_rewrites_vlan("6.10.0"));
        assert!(nft_rewrites_vlan("7.3.4-1-cachyos\n"));
        assert!(!nft_rewrites_vlan("6.6.51+rpt-rpi-v8"));
        assert!(!nft_rewrites_vlan("6.1.0-28-amd64"));
        assert!(!nft_rewrites_vlan(""));
    }
}
