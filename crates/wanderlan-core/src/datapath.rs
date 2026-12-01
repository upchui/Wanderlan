//! What the BPF program of each interface and direction does
//! ([`crate::sys::hook`]): derived from the desired state, for the links
//! there are.
//!
//! * A trunk port with VLAN mappings: its rules per direction
//!   ([`crate::sys::vlan`]).
//! * A tunnel towards a peer whose path loses fragments: splitting packets
//!   on its egress ([`crate::sys::frag`]).
//!
//! An interface and direction with nothing to do gets no program. Where the
//! kernel runs no BPF programs of wanderlan, nothing gets one.

use std::collections::BTreeMap;

use crate::desired::Desired;
use crate::reconcile::Actual;
use crate::sys::hook::HookSpec;
use crate::sys::tc::Direction;
use crate::sys::vlan;

/// The programs the desired state asks for, by interface and direction;
/// only for interfaces that exist, never an empty one.
pub fn hooks(desired: &Desired, actual: &Actual) -> BTreeMap<(String, Direction), HookSpec> {
    let mut out: BTreeMap<(String, Direction), HookSpec> = BTreeMap::new();
    if actual.bpf_unavailable.is_some() {
        return out;
    }
    for trunk in desired
        .trunks
        .iter()
        .filter(|t| actual.links.contains_key(&t.name))
    {
        for direction in [Direction::Ingress, Direction::Egress] {
            let rules = vlan::rules_of(direction, &trunk.tc);
            if !rules.is_empty() {
                out.entry((trunk.name.clone(), direction))
                    .or_insert_with(|| HookSpec::new(direction))
                    .vlan = rules;
            }
        }
    }
    for tunnel in desired
        .tunnels
        .iter()
        .filter(|t| actual.links.contains_key(&t.name))
    {
        if let Some(limit) = desired.frag.get(&tunnel.name) {
            out.entry((tunnel.name.clone(), Direction::Egress))
                .or_insert_with(|| HookSpec::new(Direction::Egress))
                .frag = Some(*limit);
        }
    }
    out.retain(|_, spec| !spec.is_empty());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Loaded, load};
    use crate::desired::{Runtime, derive};
    use crate::sys::tc::TcAction;
    use crate::sys::{LinkKind, LinkState};

    const NETWORK: &str = include_str!("config/testdata/network-v1.toml");

    fn desired(site: &str) -> Desired {
        let local = format!("self = \"{site}\"\ntrunk = \"ens19\"\n");
        match load(NETWORK, &local).unwrap().loaded {
            Loaded::Configured(cfg) => derive(&cfg, &Runtime::default()),
            Loaded::Unconfigured { .. } => panic!("configured"),
        }
    }

    /// The links of the desired state (and `more`) as if they were there.
    fn actual(desired: &Desired, more: &[&str]) -> Actual {
        let names = desired
            .trunks
            .iter()
            .map(|t| t.name.as_str())
            .chain(desired.tunnels.iter().map(|t| t.name.as_str()))
            .chain(more.iter().copied());
        let links = names
            .enumerate()
            .map(|(i, name)| {
                let link = LinkState {
                    index: u32::try_from(i).unwrap() + 1,
                    name: name.to_string(),
                    kind: LinkKind::Other(String::new()),
                    alias: None,
                    master: None,
                    admin_up: true,
                    oper_up: true,
                    mtu: 1500,
                    isolated: None,
                    traffic: crate::api::Traffic::default(),
                };
                (name.to_string(), link)
            })
            .collect();
        Actual {
            links,
            ..Actual::default()
        }
    }

    #[test]
    fn trunks_with_mappings_and_tunnels_that_split_get_programs() {
        let mut d = desired("haus3");
        let tunnel = d.tunnels[0].name.clone();
        d.frag.insert(tunnel.clone(), 1446);
        let hooks = hooks(&d, &actual(&d, &[]));
        let keys: Vec<(&str, Direction)> = hooks.keys().map(|(n, d)| (n.as_str(), *d)).collect();
        assert_eq!(
            keys,
            [
                ("ens19", Direction::Ingress),
                ("ens19", Direction::Egress),
                (tunnel.as_str(), Direction::Egress)
            ]
        );
        let ingress = &hooks[&("ens19".to_string(), Direction::Ingress)];
        assert_eq!(
            ingress.vlan,
            [
                (20, TcAction::Drop),
                (30, TcAction::Drop),
                (130, TcAction::Translate(30))
            ]
        );
        assert_eq!(ingress.frag, None);
        let split = &hooks[&(tunnel, Direction::Egress)];
        assert_eq!((split.vlan.len(), split.frag), (0, Some(1446)));
    }

    #[test]
    fn nothing_to_do_no_program() {
        // heim maps nothing; a tunnel that is not there gets none.
        let mut d = desired("heim");
        assert!(hooks(&d, &actual(&d, &[])).is_empty());
        let mut there = actual(&d, &[]);
        let tunnel = d.tunnels[0].name.clone();
        there.links.remove(&tunnel);
        d.frag.insert(tunnel, 1446);
        assert!(hooks(&d, &there).is_empty());
        // Without BPF: none at all.
        let d = desired("haus3");
        let mut there = actual(&d, &[]);
        assert!(!hooks(&d, &there).is_empty());
        there.bpf_unavailable = Some("no BPF".into());
        assert!(hooks(&d, &there).is_empty());
    }
}
