//! A trunk port that carries the box itself: its addresses, its default
//! route or the tunnel packets. As a port of the bridge it no longer does
//! (the bridge takes every frame that comes in there), and the box may be
//! cut off until a change not confirmed rolls back (`commit_timeout`).
//! Some of it may still work (the bridge hands the frames for its own
//! address up), so it is a warning, not an error.
//!
//! A port of the bridge normally has no address and no route of its own:
//! the check matters before a trunk is attached, and stays quiet once a
//! trunk without them is.

use std::collections::BTreeSet;

use wanderlan_core::api::{TRUNK_CARRIES, TRUNK_PORT};
use wanderlan_core::sys::breakout::Uplinks;

/// What makes each of `trunks` carry the box itself, one text per port:
/// its addresses and default routes (from `uplinks`, as read in the last
/// round) and the interfaces the tunnel packets leave by (`underlay`).
pub fn trunk_problems(
    trunks: &[String],
    uplinks: &Uplinks,
    underlay: &BTreeSet<String>,
) -> Vec<String> {
    trunks
        .iter()
        .filter_map(|port| {
            let mut what = Vec::new();
            if let Some(u) = uplinks.by_name.get(port) {
                let addresses: Vec<String> = u
                    .v4
                    .iter()
                    .map(ToString::to_string)
                    .chain(u.v6.iter().map(ToString::to_string))
                    .collect();
                if !addresses.is_empty() {
                    what.push(format!(
                        "the addresses of this box ({})",
                        addresses.join(", ")
                    ));
                }
            }
            let default = uplinks
                .by_name
                .get(port)
                .is_some_and(|u| u.default4.is_some() || u.default6.is_some())
                || [&uplinks.auto4, &uplinks.auto6]
                    .into_iter()
                    .any(|a| a.as_deref() == Some(port.as_str()));
            if default {
                what.push("the default route".to_string());
            }
            if underlay.contains(port) {
                what.push("the tunnel packets".to_string());
            }
            let what = match what.as_slice() {
                [] => return None,
                [one] => one.clone(),
                [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
            };
            // The CLI finds the port by the words around it.
            Some(format!(
                "{TRUNK_PORT}{port}{TRUNK_CARRIES}{what}: a port of the bridge does not (the bridge takes its frames), and the box may be cut off (a change not confirmed rolls back after commit_timeout)"
            ))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use wanderlan_core::sys::breakout::Uplink;

    #[test]
    fn a_trunk_that_carries_the_box_is_named_one_that_is_a_port_is_not() {
        let mut uplinks = Uplinks::default();
        // The box's own NIC: address, default route, tunnel packets.
        uplinks.by_name.insert(
            "eth0".into(),
            Uplink {
                up: true,
                v4: vec!["192.168.1.5".parse().unwrap()],
                v6: vec!["2001:db8::5".parse().unwrap()],
                default4: Some(Some("192.168.1.1".parse().unwrap())),
                ..Uplink::default()
            },
        );
        // A trunk as it is in the bridge: up, nothing of its own.
        uplinks.by_name.insert(
            "eth1".into(),
            Uplink {
                up: true,
                ..Uplink::default()
            },
        );
        // The default route through a VPN (policy routing): only auto4.
        uplinks.by_name.insert("wg0".into(), Uplink::default());
        uplinks.auto4 = Some("wg0".into());
        let underlay: BTreeSet<String> = ["eth0".to_string()].into();

        let problems = trunk_problems(&["eth1".into()], &uplinks, &underlay);
        assert!(problems.is_empty(), "{problems:?}");
        let problems = trunk_problems(
            &["eth1".into(), "eth0".into(), "wg0".into(), "eth9".into()],
            &uplinks,
            &underlay,
        );
        assert_eq!(
            problems,
            [
                "trunk port eth0 carries the addresses of this box (192.168.1.5, 2001:db8::5), the default route and the tunnel packets: a port of the bridge does not (the bridge takes its frames), and the box may be cut off (a change not confirmed rolls back after commit_timeout)",
                "trunk port wg0 carries the default route: a port of the bridge does not (the bridge takes its frames), and the box may be cut off (a change not confirmed rolls back after commit_timeout)",
            ]
        );
        // The words the CLI finds the port by.
        for (problem, port) in problems.iter().zip(["eth0", "wg0"]) {
            assert!(problem.starts_with(&format!("{TRUNK_PORT}{port}{TRUNK_CARRIES}")));
        }
    }
}
