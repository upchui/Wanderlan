//! The VLAN rules of the trunks and the filters of wanderlan in tc.
//!
//! The desired state gives the rules of a trunk port ([`TcRule`]: rewrite a
//! VLAN ID where a frame enters or leaves, or drop a tagged frame). They are
//! carried out, on every kernel, by the BPF program of the port and
//! direction on its clsact qdisc ([`super::hook`]), which on a tunnel
//! interface may also split packets too large for the path
//! ([`super::frag`]). Older versions put each rule into a flower filter of
//! its own (recognised by an action cookie such as `wl:i130>30`, at
//! [`TC_PRIO_BASE`] or one priority per VLAN), and had a filter of its own
//! for the VLAN rules of a direction and for splitting packets: those are
//! only found and removed (or replaced).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::future::Future;

use super::SysResult;
use super::hook::{Count, HookName, HookSpec};
pub use super::switch_check::SwitchFilter;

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

impl Direction {
    /// "incoming" or "outgoing" (frames), for texts.
    pub fn frames(self) -> &'static str {
        match self {
            Self::Ingress => "incoming",
            Self::Egress => "outgoing",
        }
    }

    /// "ingress" or "egress", as tc says it.
    pub fn name(self) -> &'static str {
        match self {
            Self::Ingress => "ingress",
            Self::Egress => "egress",
        }
    }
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

/// The program of ours in one direction of an interface, as tc tells it
/// (or its pins on TCX, [`super::tcx`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookState {
    /// The hash of its spec ([`HookSpec::hash`], from the name of the
    /// filter, on TCX from the name of the program); `None`: the VLAN
    /// filter of an older version (`wl-vlan …`) in its place, replaced in
    /// place, or a program on TCX that is not known.
    pub hash: Option<u32>,
    /// The name of the filter ([`HookSpec::name`]); on TCX that of the spec
    /// where this daemon knows it (else only `wl i<hash>`; empty where the
    /// program is not known).
    pub name: String,
    /// This daemon loaded the program (not one it found in place, which a
    /// daemon before left: its program learns into the map of that one,
    /// [`super::hook::LEARN_MAP`], and counts into its
    /// [`super::hook::COUNT_MAP`]).
    pub own: bool,
    /// The programs of other software that run before it on its hook, in
    /// the order they run: on TCX the TCX programs before its link
    /// (`TCX program <id>`); on cls_bpf every TCX program there (they run
    /// before every filter of tc) and the filters at a lower priority
    /// (`<name> (tc pref <priority>)`; not the short-lived ones of
    /// wanderlan, a speed test or the switch check, nor what older
    /// versions left). A frame one of them lets pass (`TC_ACT_OK`,
    /// `TCX_PASS`) or drops never reaches this one.
    pub before: Vec<String>,
}

impl HookState {
    /// What the program does, as the name of its filter says it.
    pub fn what(&self) -> Option<HookName> {
        super::hook::parse_filter_name(&self.name)
    }

    /// [`HookState::what`] where the name says what the program does: not
    /// where it is only [`super::hook::short_name`] (a program on TCX known
    /// only by its hash, as the names of the daemon that put it there are
    /// gone). Such a program may do anything, VLAN rules too.
    pub fn known(&self) -> Option<HookName> {
        self.what().filter(|what| {
            self.name.trim_end_matches('\0') != super::hook::short_name(what.direction, what.hash)
        })
    }
}

/// tc state of one interface as far as wanderlan cares.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IfTc {
    /// The interface has a clsact qdisc.
    pub clsact: bool,
    /// Wanderlan added it, in this boot ([`super::clsact`]): only then it
    /// goes with the last filter of wanderlan on it.
    pub added: bool,
    /// A classic `ingress` qdisc is in its place (the same handle): no
    /// clsact qdisc can be added, so both directions are [`IfTc::taken`].
    pub ingress_qdisc: bool,
    /// The programs of ours on filters of `cls_bpf`, by direction
    /// ([`super::hook`]).
    pub hooks: BTreeMap<Direction, HookState>,
    /// The programs of ours on TCX links, by direction ([`super::tcx`]; an
    /// interface without a qdisc may have them).
    pub tcx: BTreeMap<Direction, HookState>,
    /// The filter of an older version that splits packets (`wl-frag-…` on
    /// the egress, [`super::frag::FRAG_PRIO`]): it is removed.
    pub old_frag: bool,
    /// The counter of a speed test that this process does not hold (`wl
    /// speed …` on the ingress, [`super::speed::SPEED_PRIO`]; a daemon
    /// stopped during a test left it): it is removed. That of a test running
    /// here counts as a filter of someone else ([`IfTc::foreign`]).
    pub old_speed: bool,
    /// The filters of the switch check that this process does not hold
    /// (`wl marker …`, `wl watch …` on the ingress,
    /// [`super::switch_check::SWITCH_PRIO`]; a daemon stopped while it
    /// checked or watched left them): they are removed.
    pub old_switch: BTreeSet<SwitchFilter>,
    /// Those this process holds (a check looks for its marker, the DHCP of
    /// a shared trunk is watched): they count as filters of someone else
    /// ([`IfTc::foreign`]), so the reconcile leaves them alone and they keep
    /// the qdisc; only the teardown removes them, with everything else.
    pub held_switch: BTreeSet<SwitchFilter>,
    /// Flower rules of an older version, recognised by their cookie: they
    /// are removed, after the programs are in place (they run before them).
    pub old: Vec<TcRule>,
    /// Flower rules of the oldest layout (one priority per VLAN,
    /// [`TcRule::legacy_prio`]) at or after the place of the programs (VLAN
    /// 512 and up): they run after the program, or block its priority, so
    /// they are removed before it is put in place.
    pub old_late: Vec<TcRule>,
    /// Number of other filters on the clsact qdisc.
    pub foreign: usize,
    /// Directions where a filter of someone else is in the place of our
    /// program ([`super::hook::HOOK_PRIO`], [`super::hook::HOOK_HANDLE`]),
    /// or both under a classic `ingress` qdisc: it is never replaced.
    pub taken: BTreeSet<Direction>,
}

impl IfTc {
    /// True if nothing of wanderlan's is on the qdisc (its TCX links do not
    /// count, [`IfTc::tcx`]).
    pub fn nothing_ours(&self) -> bool {
        self.hooks.is_empty()
            && !self.old_frag
            && !self.old_speed
            && self.old_switch.is_empty()
            && self.old.is_empty()
            && self.old_late.is_empty()
    }

    /// True if anything of wanderlan's is on the qdisc: also the filters of
    /// the switch check this process holds (which [`IfTc::nothing_ours`]
    /// counts as someone else's; the teardown removes them).
    pub fn anything_ours(&self) -> bool {
        !self.nothing_ours() || !self.held_switch.is_empty()
    }
}

/// tc operations: the clsact qdisc and wanderlan's filters on it.
pub trait TcOps: Send + Sync {
    /// tc state of all interfaces that have a clsact qdisc (or a classic
    /// `ingress` qdisc in its place), by index.
    fn tc_state(&self) -> impl Future<Output = SysResult<BTreeMap<u32, IfTc>>> + Send;

    /// [`TcOps::tc_state`] of the interfaces of `wanted` and of those where
    /// something of wanderlan's is ([`IfTc::anything_ours`]), as a reconcile
    /// needs it: on a host with hundreds of qdiscs of other software
    /// (containers) their filters are not read every time. Every interface
    /// with a classic `ingress` qdisc is there, and every one with a
    /// program on a TCX link. One left out has nothing of ours: the plan
    /// never sees the clsact qdisc of someone else as an empty one of ours.
    /// This default reads all and leaves the rest out; netlink reads the
    /// filters of the others only now and then, which finds what an older
    /// version left on an interface that is no longer wanderlan's (see
    /// [`super::netlink_tc`]).
    fn tc_state_in(
        &self,
        wanted: &BTreeSet<u32>,
    ) -> impl Future<Output = SysResult<BTreeMap<u32, IfTc>>> + Send {
        async move {
            let mut all = self.tc_state().await?;
            all.retain(|index, tc| {
                wanted.contains(index)
                    || tc.ingress_qdisc
                    || tc.anything_ours()
                    || !tc.tcx.is_empty()
            });
            Ok(all)
        }
    }

    /// Adds a clsact qdisc.
    fn add_clsact(&self, index: u32) -> impl Future<Output = SysResult<()>> + Send;

    /// Removes the clsact qdisc (and with it all its filters).
    fn del_clsact(&self, index: u32) -> impl Future<Output = SysResult<()>> + Send;

    /// Removes a flower rule of an older version.
    fn del_tc_rule(&self, index: u32, rule: &TcRule) -> impl Future<Output = SysResult<()>> + Send;

    /// Loads the program for `spec` (the verifier, the maps it uses), as
    /// [`TcOps::set_hook`] and [`TcOps::set_tcx_hook`] do, which then take
    /// the loaded one: a move that takes the old program away first loads
    /// the new one before (see [`crate::reconcile`]).
    fn load_hook(&self, spec: &HookSpec) -> SysResult<()>;

    /// Puts the program for `spec` on interface `index` (in the direction of
    /// the spec), replacing the one there in place (or a filter of an older
    /// version there). The interface has a clsact qdisc.
    fn set_hook(&self, index: u32, spec: &HookSpec) -> impl Future<Output = SysResult<()>> + Send;

    /// Removes the program of a direction.
    fn del_hook(
        &self,
        index: u32,
        direction: Direction,
    ) -> impl Future<Output = SysResult<()>> + Send;

    /// Puts the program for `spec` on interface `index` through a TCX link
    /// (pinned, [`super::tcx`]), replacing the program in the link there in
    /// place. No qdisc is needed.
    fn set_tcx_hook(
        &self,
        index: u32,
        spec: &HookSpec,
    ) -> impl Future<Output = SysResult<()>> + Send;

    /// Removes the TCX link of the program of a direction (detached, its
    /// pins gone).
    fn del_tcx_hook(
        &self,
        index: u32,
        direction: Direction,
    ) -> impl Future<Output = SysResult<()>> + Send;

    /// True if the programs go on TCX links ([`super::tcx::on`]), false
    /// if on filters of `cls_bpf`.
    fn tcx(&self) -> bool {
        false
    }

    /// Where the programs go and why, where the daemon decided it at its
    /// start ([`super::tcx::start`]).
    fn bpf_attach(&self) -> Option<crate::api::BpfAttach> {
        None
    }

    /// Removes the filter of an older version that splits packets.
    fn del_old_frag(&self, index: u32) -> impl Future<Output = SysResult<()>> + Send;

    /// Removes the counter of a speed test a stopped daemon left.
    fn del_old_speed(&self, index: u32) -> impl Future<Output = SysResult<()>> + Send;

    /// Removes a filter of the switch check (one that is not there is no
    /// error).
    fn del_switch(
        &self,
        index: u32,
        filter: SwitchFilter,
    ) -> impl Future<Output = SysResult<()>> + Send;

    /// Why this kernel runs no BPF programs of wanderlan (one could not be
    /// loaded, or tc has no `bpf` filter), once that turned out: no MSS
    /// clamping, no VLAN mappings, no splitting of packets, no broadcast
    /// DHCP replies, no clients behind NAT.
    fn bpf_unavailable(&self) -> Option<String> {
        None
    }

    /// How the BPF programs get at the frames (decided at the start of the
    /// daemon, [`super::caps`]), with the programs whose direct variant the
    /// kernel refused; `None` where nothing decided it.
    fn bpf_access(&self) -> Option<crate::api::BpfAccess> {
        None
    }

    /// The hashes of the specs ([`super::hook::HookSpec::hash`]) whose
    /// direct variant the kernel refused: they get the helper variant.
    fn direct_refused(&self) -> BTreeSet<u32> {
        BTreeSet::new()
    }

    /// The hashes of the specs whose program the kernel refused in its
    /// helper variant (the hash of that variant), in this run, and why: the
    /// program of a tunnel is then loaded without the blocks of the pacer,
    /// one of a trunk or a tunnel without the learning of the devices, that
    /// of a tunnel with the split horizon reduced to it
    /// ([`crate::datapath::hooks`]); any other is tried again with every
    /// reconcile. A spec with the blocks of the pacer is refused also where
    /// there are no maps for them.
    fn hooks_refused(&self) -> BTreeMap<u32, String> {
        BTreeMap::new()
    }

    /// What the programs this daemon put in place counted
    /// ([`super::hook::COUNT_MAP`]), by interface index and what, summed
    /// over the CPUs (an interface without an entry: nothing yet). Those a
    /// daemon before put there count into its own map, not read.
    fn hook_counts(&self) -> impl Future<Output = SysResult<BTreeMap<(u32, Count), u64>>> + Send;

    /// What the programs of this daemon learned of the devices
    /// ([`super::neigh`]): their IP addresses that still count
    /// ([`super::hook::NEIGH_TIMEOUT_SECS`]) and their DHCP requests.
    fn devices(&self) -> SysResult<super::neigh::Devices> {
        Ok(super::neigh::Devices::default())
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
