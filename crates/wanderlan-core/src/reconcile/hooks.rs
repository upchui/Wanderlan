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
//! put there: nothing to do after a restart).

use std::collections::BTreeSet;

use super::{Actual, Change, PlanError};
use crate::datapath;
use crate::desired::Desired;
use crate::sys::tc::Direction;

/// The changes of the programs, in the order they go into the plan.
#[derive(Debug, Default)]
pub(super) struct HookChanges {
    /// Flower rules of the oldest layout at or after the programs, then
    /// clsact qdiscs and programs put in place.
    pub adds: Vec<Change>,
    /// What older versions left before the programs, removed.
    pub old: Vec<Change>,
    /// Programs no longer wanted, and their qdiscs where nothing else is
    /// on them.
    pub dels: Vec<Change>,
}

/// The changes for the programs. `going`: links this plan deletes (they
/// take their filters with them). A filter of someone else in the place of
/// a program that maps VLANs stops the plan; one that maps none (MSS
/// clamping, broadcast DHCP replies, splitting packets) is left out (and
/// the filter of an older version that split them there stays).
pub(super) fn hook_changes(
    desired: &Desired,
    actual: &Actual,
    going: &BTreeSet<String>,
) -> Result<HookChanges, PlanError> {
    let want = datapath::hooks(desired, actual);
    let mut names: BTreeSet<&str> = want.keys().map(|(name, _)| name.as_str()).collect();
    for (index, state) in &actual.tc {
        if !state.nothing_ours()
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
        let mut sets = Vec::new();
        let mut dels = Vec::new();
        // Programs of ours on the interface after the changes.
        let mut stay = 0;
        // Splitting packets is wanted where a filter of someone else is.
        let mut split_blocked = false;
        for direction in [Direction::Ingress, Direction::Egress] {
            let have = state.hooks.get(&direction);
            match want.get(&(name.to_string(), direction)) {
                Some(spec) if state.taken.contains(&direction) => {
                    if !spec.vlan.is_empty() {
                        return Err(PlanError::HookTaken {
                            dev: dev(),
                            direction,
                            what: "VLAN mappings",
                        });
                    }
                    split_blocked |= spec.frag.is_some();
                }
                Some(spec) => {
                    stay += 1;
                    if have.and_then(|h| h.hash) != Some(spec.hash()) {
                        sets.push(Change::SetHook {
                            dev: dev(),
                            spec: spec.clone(),
                            old: have.and_then(|h| h.what()),
                        });
                    }
                }
                None => {
                    if let Some(have) = have {
                        dels.push(Change::DelHook {
                            dev: dev(),
                            direction,
                            old: have.what(),
                        });
                    }
                }
            }
        }
        out.adds
            .extend(state.old_late.iter().map(|rule| Change::DelTcRule {
                dev: dev(),
                rule: *rule,
            }));
        if !sets.is_empty() && !state.clsact {
            out.adds.push(Change::AddClsact { dev: dev() });
        }
        out.adds.extend(sets);
        out.old
            .extend(state.old.iter().map(|rule| Change::DelTcRule {
                dev: dev(),
                rule: *rule,
            }));
        // (Where nothing of ours can split, the old filter still does.)
        if state.old_frag && !split_blocked {
            out.old.push(Change::DelOldFrag { dev: dev() });
        }
        // The qdisc goes with the last of ours, where nothing else is on
        // it.
        if stay == 0
            && state.clsact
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
