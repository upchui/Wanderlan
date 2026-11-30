//! The VLAN rules of the trunks and the filters of wanderlan in tc.
//!
//! The desired state gives the rules of a trunk port ([`TcRule`]: rewrite a
//! VLAN ID where a frame enters or leaves, or drop a tagged frame). They are
//! carried out by BPF programs on its clsact qdisc, one per direction
//! ([`super::vlan`]), on every kernel. Older versions put each rule into a
//! flower filter of its own (recognised by an action cookie such as
//! `wl:i130>30`, at [`TC_PRIO_BASE`] or one priority per VLAN): those are
//! only found and removed. On tunnel interfaces wanderlan may put the
//! filter that splits packets too large for the path ([`super::frag`]).

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;

use super::SysResult;

/// The tc priority of the flower rules of older versions (one priority per
/// VLAN still older: [`TcRule::legacy_prio`]).
pub const TC_PRIO_BASE: u16 = 0xC000;
/// Prefix of the action cookies of those rules.
pub const COOKIE_PREFIX: &str = "wl:";

/// True if a tc request failed with `errno` because the kernel lacks what
/// it asks for: a qdisc or classifier without its module (`ENOENT`), or tc
/// without actions at all (`EOPNOTSUPP`).
pub fn lacks_tc_support(errno: i32) -> bool {
    const ENOENT: i32 = 2;
    const EOPNOTSUPP: i32 = 95;
    matches!(errno, ENOENT | EOPNOTSUPP)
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
    /// The VLAN filters: per direction the hash of their rules (see
    /// [`super::vlan::hash`]).
    pub vlan: BTreeMap<Direction, u32>,
    /// Flower rules of an older version, recognised by their cookie: they
    /// are removed.
    pub old: Vec<TcRule>,
    /// Number of other filters on the clsact qdisc.
    pub foreign: usize,
    /// The filter that splits IPv4 packets larger than this (egress of a
    /// tunnel interface, see [`super::frag`]).
    pub frag: Option<u16>,
}

impl IfTc {
    /// True if nothing of wanderlan's is on the qdisc.
    pub fn nothing_ours(&self) -> bool {
        self.vlan.is_empty() && self.old.is_empty() && self.frag.is_none()
    }
}

/// tc operations: the clsact qdisc and wanderlan's filters on it.
pub trait TcOps: Send + Sync {
    /// tc state of all interfaces that have a clsact qdisc, by index.
    fn tc_state(&self) -> impl Future<Output = SysResult<BTreeMap<u32, IfTc>>> + Send;

    /// Adds a clsact qdisc.
    fn add_clsact(&self, index: u32) -> impl Future<Output = SysResult<()>> + Send;

    /// Removes the clsact qdisc (and with it all its filters).
    fn del_clsact(&self, index: u32) -> impl Future<Output = SysResult<()>> + Send;

    /// Removes a flower rule of an older version.
    fn del_tc_rule(&self, index: u32, rule: &TcRule) -> impl Future<Output = SysResult<()>> + Send;

    /// Puts the VLAN filter of a direction with these rules (sorted, see
    /// [`super::vlan::rules_of`]) on interface `index`, replacing one with
    /// other rules. The interface has a clsact qdisc.
    fn set_vlan(
        &self,
        index: u32,
        direction: Direction,
        rules: &[(u16, TcAction)],
    ) -> impl Future<Output = SysResult<()>> + Send;

    /// Removes the VLAN filter of a direction.
    fn del_vlan(
        &self,
        index: u32,
        direction: Direction,
    ) -> impl Future<Output = SysResult<()>> + Send;

    /// Puts the filter that splits IPv4 packets larger than `limit` bytes
    /// on the egress of interface `index` (replacing one for another
    /// limit; see [`super::frag`]). The interface has a clsact qdisc.
    fn set_frag(&self, index: u32, limit: u16) -> impl Future<Output = SysResult<()>> + Send;

    /// Removes that filter.
    fn del_frag(&self, index: u32) -> impl Future<Output = SysResult<()>> + Send;

    /// Why this kernel runs no BPF programs of wanderlan (one could not be
    /// loaded, or tc has no `bpf` filter), once that turned out: no VLAN
    /// mappings, no splitting of packets.
    fn bpf_unavailable(&self) -> Option<String> {
        None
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
    fn what_tc_lacks() {
        assert!(lacks_tc_support(2) && lacks_tc_support(95));
        assert!(!lacks_tc_support(1) && !lacks_tc_support(17));
    }
}
