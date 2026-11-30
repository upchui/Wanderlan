//! VLAN translation rules on the trunk (tc clsact + flower).
//!
//! Every rule matches one VLAN ID with `flower vlan_id` and either rewrites
//! it with `action vlan modify` or drops the frame with `action gact drop`.
//! wanderlan owns the filters it created; they are recognised by an action
//! cookie that encodes the rule (e.g. `wl:i130>30`), so no state file is
//! needed and foreign filters are never touched.
//!
//! A kernel that cannot do this in tc (no action `vlan`, module act_vlan,
//! which Raspberry Pi kernels do not build; or no flower, gact, clsact)
//! gets the same rules in nftables instead (see [`super::nft::VlanRule`]):
//! Linux 6.10, 6.6.33 and 6.1.93 and later rewrite there the VLAN ID the
//! kernel took out of the frame. That kernel is found by the first rule or
//! qdisc it refuses with `ENOENT` or `EOPNOTSUPP` ([`TcOps::vlan_in_nft`]).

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
/// Set to `1`, the daemon acts as if nftables could not rewrite VLAN IDs
/// either (the integration tests of the 8021q subinterfaces).
pub const NO_NFT_VLAN_ENV: &str = "WANDERLAND_NO_NFT_VLAN";

/// True if nftables of this kernel can rewrite VLAN IDs (and the test
/// switch [`NO_NFT_VLAN_ENV`] does not say otherwise).
pub fn nft_can_translate() -> bool {
    std::env::var_os(NO_NFT_VLAN_ENV).is_none_or(|v| v != "1")
        && nft_rewrites_vlan(&kernel_release())
}
/// True if Linux `release` (e.g. `6.18.50+rpt-rpi-v8`) rewrites VLAN IDs in
/// nftables ("nft_payload: skbuff vlan metadata mangle support"): from
/// 6.10, and from 6.6.33 and 6.1.93, which got it with its dependencies. An
/// older one takes the rules but garbles the frames, hence the version.
/// (Debian names its kernels `6.1.0-28-amd64`, without the patch level;
/// they have the tc action anyway.)
pub fn nft_rewrites_vlan(release: &str) -> bool {
    let mut parts = release
        .trim()
        .split(|c: char| !c.is_ascii_digit())
        .map(|p| p.parse::<u32>().ok());
    let (Some(Some(major)), Some(Some(minor))) = (parts.next(), parts.next()) else {
        return false;
    };
    let patch = parts.next().flatten().unwrap_or(0);
    match (major, minor) {
        (6, 1) => patch >= 93,
        (6, 6) => patch >= 33,
        version => version >= (6, 10),
    }
}

/// The release of the running kernel (`/proc/sys/kernel/osrelease`).
pub fn kernel_release() -> String {
    std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .unwrap_or_default()
        .trim()
        .to_string()
}

/// What tc of a kernel lacks for the VLAN translation.
const TC_MODULES: &str = "sch_ingress, cls_flower, act_vlan, act_gact; e.g. act_vlan is not built into Raspberry Pi kernels";

/// Why a translation rule cannot be added: the kernel cannot translate VLANs
/// in tc; with `nft` the rules go into nftables instead, else the mapped
/// VLANs get VLAN interfaces of the trunk (8021q).
pub fn no_vlan_action(nft: bool) -> String {
    if nft {
        format!(
            "the kernel cannot translate VLANs in tc ({TC_MODULES}): VLAN translation goes into nftables instead"
        )
    } else {
        format!(
            "the kernel cannot translate VLANs in tc ({TC_MODULES}), and Linux {} cannot in nftables either (6.1.93, 6.6.33, 6.10 or later): the mapped VLANs get VLAN interfaces of the trunk instead (8021q)",
            kernel_release()
        )
    }
}

/// True if a tc request failed with `errno` because the kernel lacks what
/// it asks for: a qdisc, classifier or action without its module (`ENOENT`),
/// or tc without actions at all (`EOPNOTSUPP`).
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
    /// wanderlan's rules, recognised by their cookie.
    pub ours: Vec<TcRule>,
    /// Number of other filters on the clsact qdisc.
    pub foreign: usize,
    /// Some of wanderlan's rules are still at the priorities of an older
    /// version (one per VLAN); they are put in place anew.
    pub legacy: bool,
    /// The filter that splits IPv4 packets larger than this (egress of a
    /// tunnel interface, see [`super::frag`]).
    pub frag: Option<u16>,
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

    /// Puts the filter that splits IPv4 packets larger than `limit` bytes
    /// on the egress of interface `index` (replacing one for another
    /// limit; see [`super::frag`]). The interface has a clsact qdisc.
    fn set_frag(&self, index: u32, limit: u16) -> impl Future<Output = SysResult<()>> + Send;

    /// Removes that filter.
    fn del_frag(&self, index: u32) -> impl Future<Output = SysResult<()>> + Send;

    /// Why this kernel cannot split packets (the program could not be
    /// loaded, or tc has no `bpf` filter), once that turned out.
    fn frag_unavailable(&self) -> Option<String> {
        None
    }

    /// True if the VLAN translation goes into nftables: the kernel turned
    /// out to have no tc action `vlan`, and nftables can rewrite VLAN IDs.
    fn vlan_in_nft(&self) -> bool {
        false
    }

    /// An earlier run left the VLAN translation in nftables or VLAN
    /// interfaces of mappings (a restart without teardown): the kernel
    /// could not do it in tc then. From now on [`TcOps::vlan_in_nft`],
    /// where nftables can, else [`TcOps::vlan_by_subif`].
    fn found_no_tc_vlan(&self) {}

    /// True if the mapped VLANs get VLAN interfaces of the trunk (8021q):
    /// the kernel turned out to translate VLANs neither in tc nor in
    /// nftables.
    fn vlan_by_subif(&self) -> bool {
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
    fn nftables_rewrites_vlan_ids_from_6_1_93_6_6_33_and_6_10() {
        assert!(nft_rewrites_vlan("6.18.50+rpt-rpi-v8"));
        assert!(nft_rewrites_vlan("6.10.0"));
        assert!(nft_rewrites_vlan("7.3.4-1-cachyos\n"));
        // The stable series that got it.
        assert!(nft_rewrites_vlan("6.6.51+rpt-rpi-v8"));
        assert!(nft_rewrites_vlan("6.6.33"));
        assert!(!nft_rewrites_vlan("6.6.32"));
        assert!(nft_rewrites_vlan("6.1.93"));
        assert!(!nft_rewrites_vlan("6.1.92-rockchip"));
        assert!(!nft_rewrites_vlan("6.1.0-28-amd64"));
        assert!(!nft_rewrites_vlan("6.9.3"));
        assert!(!nft_rewrites_vlan("5.15.160"));
        assert!(!nft_rewrites_vlan(""));
        // What tc lacks.
        assert!(lacks_tc_support(2) && lacks_tc_support(95));
        assert!(!lacks_tc_support(1) && !lacks_tc_support(17));
    }
}
