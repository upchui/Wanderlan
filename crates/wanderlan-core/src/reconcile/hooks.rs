//! The BPF programs of the interfaces in the plan ([`crate::sys::hook`]):
//! the wanted ones in place, the others removed, and what older versions
//! left (flower rules, their own filter for splitting packets).
//!
//! A program is put in place before most filters of older versions go:
//! those run before it (lower tc priorities) and end the classification, so
//! a frame never meets both. The VLAN filter of an older version sits in the
//! place of the program and is replaced in place. The flower rules of the
//! oldest layout from VLAN 512 on (a priority per VLAN) run after the
//! program, or block its priority: they go first. A program whose filter
//! says the hash of the wanted one stays as it is (also one a daemon before
//! put there: nothing to do after a restart), but one that uses a map of
//! the daemon that loaded it (learning where the clients behind NAT are,
//! learning the IPv6 routers of a breakout or sending IPv6 to them, learning
//! the devices, limiting the broadcasts: the drops beyond the limits warn in
//! the log, the status and `wanderlan check`, as this daemon counts them): a
//! new daemon loads each of them anew (with its own maps) and puts it in
//! place of the old one, all that share a map, so that they see the same.
//! Not for the map of the counters alone (frames split, Packet Too Big
//! sent, frames the VLAN rules drop): a program of a daemon before counts
//! into its map, which nobody reads, until it changes (the status shows
//! these counts as not known). The counter of a speed test a daemon
//! stopped during the test left goes ([`crate::sys::speed`]), and so do the
//! filters of the switch check a daemon before left
//! ([`crate::sys::switch_check`]; those of this daemon are left alone, as
//! filters of someone else).
//!
//! The programs without VLAN rules go in before the table `bridge
//! wanderlan` of older versions goes (its split horizon, MSS clamping and
//! broadcast DHCP replies hold until they do it), those with VLAN rules
//! after (it may still translate VLANs: no frame is translated twice).
//!
//! The programs go on TCX links or on filters of `cls_bpf`, as the daemon
//! decided ([`Actual::tcx`], [`crate::sys::tcx`]); one on the other way (a
//! daemon before decided otherwise, TCX failed, a downgrade) moves. A TCX
//! program runs before every filter of tc on its hook, so while both are
//! there a frame meets both programs. Each block of a program does the
//! same to a frame it already did (the split horizon and the drops of a
//! breakout drop it again, the MSS is clamped already, the flag of DHCP is
//! set, the hash for NAT is the same, a keepalive is learned again, the
//! router MAC is written again, a part of a split packet fits), but the
//! VLAN rules: translated twice, a frame of a mapped VLAN would be
//! dropped, or with mappings in a chain (130 > 30, 30 > 20) land in
//! another VLAN; and a block that matches the VLAN of a frame (the split
//! horizon, the drops of a breakout, broadcast DHCP replies) would see one
//! the other program translated already. So a program moves at once (make
//! before break: the new one first, the old one right after) where
//! neither translates VLANs, else the old one goes first (break before
//! make). A program on TCX known only by its hash ([`HookState::known`])
//! may translate them. The reconcile loads the new program before the old
//! one goes (the verifier, the maps; where that fails, the old one stays),
//! so the gap is that of the two calls, a millisecond or so, in which the
//! frames of that port and direction pass without a program: a few frames
//! of a mapped VLAN may leave untranslated, which their bridge VLANs mostly
//! drop. The filters of older versions that translate VLANs (flower rules,
//! `wl-vlan`) go before a TCX program as well (they would run after it).

use std::collections::BTreeSet;

use super::{Actual, Change, PlanError};
use crate::datapath;
use crate::desired::Desired;
use crate::sys::breakout_hook::uses_routers6;
use crate::sys::tc::Direction;
use crate::sys::tc::HookState;

/// The changes of the programs, in the order they go into the plan.
#[derive(Debug, Default)]
pub(super) struct HookChanges {
    /// Flower rules of the oldest layout at or after the programs, then
    /// clsact qdiscs and programs put in place: those without VLAN rules.
    pub adds: Vec<Change>,
    /// The same for the programs with VLAN rules (and their interfaces
    /// with no other program put in place).
    pub adds_vlan: Vec<Change>,
    /// What older versions left before the programs, removed.
    pub old: Vec<Change>,
    /// Programs no longer wanted, and their qdiscs where nothing else is
    /// on them.
    pub dels: Vec<Change>,
}

/// The changes for the programs. `going`: links this plan deletes (they
/// take their filters with them). A filter of someone else in the place of
/// a program that maps VLANs or keeps the split horizon stops the plan; any
/// other (MSS clamping, broadcast DHCP replies, splitting packets, a tunnel
/// through NAT, learning on an uplink) is left out ([`left_out`]; the filter
/// of an older version that split the packets there stays).
pub(super) fn hook_changes(
    desired: &Desired,
    actual: &Actual,
    going: &BTreeSet<String>,
) -> Result<HookChanges, PlanError> {
    let mut want = datapath::hooks(desired, actual);
    // A tunnel this plan deletes is no longer where frames come from: built
    // anew (another interface index), it comes into the split horizon of the
    // others in the next round, before it gets its VLANs.
    for spec in want.values_mut() {
        spec.split.retain(|from| !going.contains(&from.port));
    }
    want.retain(|_, spec| !spec.is_empty());
    let mut names: BTreeSet<&str> = want.keys().map(|(name, _)| name.as_str()).collect();
    for (index, state) in &actual.tc {
        if (!state.nothing_ours() || !state.tcx.is_empty())
            && let Some(link) = actual.by_index(*index)
        {
            names.insert(link.name.as_str());
        }
    }
    let mut out = HookChanges::default();
    for name in names {
        let Some(link) = actual.links.get(name).filter(|_| !going.contains(name)) else {
            continue;
        };
        let dev = || link.name.clone();
        let state = actual.tc.get(&link.index).cloned().unwrap_or_default();
        // Programs put in place: without VLAN rules, with them.
        let mut sets = Vec::new();
        let mut sets_vlan = Vec::new();
        let mut dels = Vec::new();
        // Programs of ours on filters of the interface after the changes.
        let mut stay = 0;
        // Splitting packets is wanted where a filter of someone else is.
        let mut frag_blocked = false;
        for direction in [Direction::Ingress, Direction::Egress] {
            let on_tc = state.hooks.get(&direction);
            let on_tcx = state.tcx.get(&direction);
            // The program in place the way it goes, and one the other way.
            let (have, other) = if actual.tcx {
                (on_tcx, on_tc)
            } else {
                (on_tc, on_tcx)
            };
            let leave = |old: &HookState, moved: bool| Change::DelHook {
                dev: dev(),
                direction,
                old: old.what(),
                tcx: !actual.tcx,
                moved,
            };
            match want.get(&(name.to_string(), direction)) {
                // (A TCX link takes no place of tc.)
                Some(spec) if !actual.tcx && state.taken.contains(&direction) => {
                    // (One of ours on TCX goes: cls_bpf is the way.)
                    dels.extend(other.map(|o| leave(o, false)));
                    let needed = if !spec.vlan.is_empty() {
                        Some("VLAN mappings")
                    } else if !spec.split.is_empty() {
                        Some("the split horizon")
                    } else {
                        None
                    };
                    if let Some(what) = needed {
                        return Err(PlanError::HookTaken {
                            dev: dev(),
                            direction,
                            what,
                            ingress_qdisc: state.ingress_qdisc,
                        });
                    }
                    frag_blocked |= spec.frag.is_some();
                }
                Some(spec) => {
                    if !actual.tcx {
                        stay += 1;
                    }
                    let same = have.and_then(|h| h.hash) == Some(spec.hash());
                    // (With the map of a daemon before; the drops of the
                    // broadcasts count into that of its counters. The
                    // pacer reads only the maps of this daemon.)
                    let maps = spec.learn.is_some()
                        || uses_routers6(&spec.breakout)
                        || spec.neigh.is_some()
                        || spec.storm.is_some()
                        || spec.pacer
                        || crate::sys::fwcheck_hook::uses_maps(&spec.breakout);
                    let rebind = maps && !have.is_some_and(|h| h.own);
                    let set = (!same || rebind).then(|| Change::SetHook {
                        dev: dev(),
                        spec: spec.clone(),
                        old: have.or(other).and_then(HookState::what),
                        tcx: actual.tcx,
                    });
                    let list = if spec.vlan.is_empty() {
                        &mut sets
                    } else {
                        &mut sets_vlan
                    };
                    match (set, other) {
                        // One of them translates VLANs (one not known may):
                        // the old one first (see the module doc).
                        (Some(set), Some(other))
                            if !spec.vlan.is_empty()
                                || other.known().is_none_or(|old| old.vlan) =>
                        {
                            list.push(leave(other, true));
                            list.push(set);
                        }
                        // The new one first, the old one with the programs
                        // no longer wanted.
                        (set, other) => {
                            list.extend(set);
                            dels.extend(other.map(|o| leave(o, true)));
                        }
                    }
                }
                None => {
                    if let Some(have) = on_tc {
                        dels.push(Change::DelHook {
                            dev: dev(),
                            direction,
                            old: have.what(),
                            tcx: false,
                            moved: false,
                        });
                    }
                    if let Some(have) = on_tcx {
                        dels.push(Change::DelHook {
                            dev: dev(),
                            direction,
                            old: have.what(),
                            tcx: true,
                            moved: false,
                        });
                    }
                }
            }
        }
        // What the programs need goes with the first of them.
        let first = if sets.is_empty() {
            &mut out.adds_vlan
        } else {
            &mut out.adds
        };
        first.extend(state.old_late.iter().map(|rule| Change::DelTcRule {
            dev: dev(),
            rule: *rule,
        }));
        let filters = |c: &Change| matches!(c, Change::SetHook { tcx: false, .. });
        if (sets.iter().any(filters) || sets_vlan.iter().any(filters)) && !state.clsact {
            first.push(Change::AddClsact { dev: dev() });
        }
        // The flower rules of older versions run before a filter of ours
        // (and end the classification), but after a TCX program: then they
        // go before it, as they translate VLANs too.
        let old_rules = state.old.iter().map(|rule| Change::DelTcRule {
            dev: dev(),
            rule: *rule,
        });
        if actual.tcx && (!sets.is_empty() || !sets_vlan.is_empty()) {
            first.extend(old_rules);
        } else {
            out.old.extend(old_rules);
        }
        out.adds.extend(sets);
        out.adds_vlan.extend(sets_vlan);
        // (Where nothing of ours can split, the old filter still does.)
        if state.old_frag && !frag_blocked {
            out.old.push(Change::DelOldFrag { dev: dev() });
        }
        // The counter of a speed test a stopped daemon left, the filters of
        // the switch check a daemon before left.
        if state.old_speed {
            out.old.push(Change::DelOldSpeed { dev: dev() });
        }
        out.old
            .extend(state.old_switch.iter().map(|filter| Change::DelSwitch {
                dev: dev(),
                filter: *filter,
            }));
        // The qdisc goes with the last of ours, where nothing else is on
        // it, on an uplink too, but only one wanderlan added
        // ([`crate::sys::clsact`]): an empty one someone else added stays.
        if stay == 0
            && state.clsact
            && state.added
            && !state.nothing_ours()
            && state.foreign == 0
            && state.taken.is_empty()
        {
            dels.push(Change::DelClsact { dev: dev() });
        }
        out.dels.extend(dels);
    }
    Ok(out)
}

/// The programs of ours that programs or filters of other software run
/// before ([`HookState::before`]), for the log: frames those pass on or
/// drop never reach ours ([`crate::api::before_note`]).
pub(super) fn run_before(actual: &Actual) -> Vec<String> {
    let mut out = Vec::new();
    for (index, tc) in &actual.tc {
        let name = actual
            .by_index(*index)
            .map_or_else(|| format!("#{index}"), |l| l.name.clone());
        for (direction, hook) in tc.hooks.iter().chain(&tc.tcx) {
            out.extend(crate::api::before_note(
                &name,
                direction.name(),
                &hook.before,
            ));
        }
    }
    out
}

/// The programs a filter of someone else in their place (or a classic
/// ingress qdisc) keeps out that the rest goes on without (see
/// [`hook_changes`]), for the log: "eth0 has a classic ingress qdisc (…),
/// so this is not done there: what the program would do".
pub(super) fn left_out(desired: &Desired, actual: &Actual) -> Vec<String> {
    // (A TCX link takes no place of tc.)
    if actual.tcx {
        return Vec::new();
    }
    datapath::hooks(desired, actual)
        .into_iter()
        .filter(|(_, spec)| spec.vlan.is_empty() && spec.split.is_empty())
        .filter_map(|((name, direction), spec)| {
            let tc = actual
                .links
                .get(&name)
                .and_then(|link| actual.tc.get(&link.index))
                .filter(|tc| tc.taken.contains(&direction))?;
            let why = if tc.ingress_qdisc {
                format!("{name} has a classic ingress qdisc (no clsact qdisc can be added)")
            } else {
                format!(
                    "On {name} another filter is in the place of the BPF program of wanderlan for {} frames (tc priority {:#x}, handle {})",
                    direction.frames(),
                    crate::sys::hook::HOOK_PRIO,
                    crate::sys::hook::HOOK_HANDLE
                )
            };
            Some(format!("{why}, so this is not done there: {}", spec.describe()))
        })
        .collect()
}
