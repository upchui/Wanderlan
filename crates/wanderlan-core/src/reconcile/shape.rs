//! The shapers of the tunnels in the plan ([`crate::sys::shape`]):
//! wanderlan's cake on every tunnel with a rate, at that rate, with the
//! overhead of its encapsulation ([`crate::mtu::Encap`]: its family,
//! inside WireGuard or not) and four tins where the program of the tunnel
//! gives VLANs a class (`diffserv4`; changed in place), and removed from
//! those without one; a tunnel that goes takes its own along. Not where the
//! program cannot give the classes (the kernel refused it, and only its
//! split horizon runs, [`crate::datapath::hooks`]; or it runs no programs):
//! there four tins would follow the DSCP inside the tunnel, which the
//! classes are to override, so it gets one. A root qdisc of someone else
//! on a tunnel is never touched: its shaper is left out ([`left_out`]).
//! The programs of the tunnel (its clsact qdisc) are not part of it: they
//! stay as they are.

use std::collections::BTreeSet;

use super::{Actual, Change, is_owned};
use crate::desired::Desired;
use crate::sys::shape::{RootQdisc, cake_rate, diffserv_mode};
use crate::sys::tc::Direction;
use crate::topology::is_tunnel_name;

/// The changes of the shapers. `going`: links this plan deletes.
pub(super) fn shape_changes(
    desired: &Desired,
    actual: &Actual,
    going: &BTreeSet<String>,
) -> Vec<Change> {
    let state = &actual.shape;
    // Not read: nothing changes (a root qdisc may be someone else's).
    if state.error.is_some() {
        return Vec::new();
    }
    // The tunnels whose program gives the VLANs their class.
    let classes: BTreeSet<String> = if desired.tunnels.iter().any(|t| !t.priority.is_empty()) {
        crate::datapath::hooks(desired, actual)
            .into_iter()
            .filter(|((_, direction), spec)| {
                *direction == Direction::Egress && !spec.prio.is_empty()
            })
            .map(|((name, _), _)| name)
            .collect()
    } else {
        BTreeSet::new()
    };
    let mut out = Vec::new();
    for link in actual.links.values() {
        if going.contains(&link.name) || !is_owned(link) || !is_tunnel_name(&link.name) {
            continue;
        }
        let tunnel = desired.tunnels.iter().find(|t| t.name == link.name);
        let want = tunnel.and_then(|t| t.shape);
        // Four tins where VLANs have a class (in the program).
        let diffserv4 = classes.contains(&link.name);
        let dev = || link.name.clone();
        // An overhead missing or wrong (put in place by a version that
        // could not read the links then) is put right.
        let overhead = tunnel.map_or(0, |t| t.encap.overhead());
        let as_wanted = |bps, root: &RootQdisc| {
            root.rate == Some(cake_rate(bps))
                && (root.overhead.is_none() || root.overhead == Some(i32::from(overhead)))
                && root
                    .diffserv
                    .is_none_or(|mode| mode == diffserv_mode(diffserv4))
        };
        match (want, state.roots.get(&link.index)) {
            // Someone else's: left alone.
            (_, Some(root)) if !root.ours() => {}
            (Some(bps), Some(root)) if as_wanted(bps, root) => {}
            // A kernel without cake.
            (Some(_), None) if state.unavailable.is_some() => {}
            (Some(rate), _) => out.push(Change::SetShaper {
                dev: dev(),
                rate,
                diffserv4,
                overhead,
            }),
            (None, Some(_)) => out.push(Change::DelShaper { dev: dev() }),
            (None, None) => {}
        }
    }
    out
}

/// The shapers that are left out, and why, for the log: where a root
/// qdisc of someone else is on the tunnel, or the kernel has no cake.
pub(super) fn left_out(desired: &Desired, actual: &Actual) -> Vec<String> {
    let shaped = desired.tunnels.iter().filter(|t| t.shape.is_some());
    let mut out: Vec<String> = shaped
        .clone()
        .filter_map(|t| {
            let link = actual.links.get(&t.name)?;
            let root = actual.shape.roots.get(&link.index)?;
            (!root.ours()).then(|| {
                format!(
                    "{}: a root qdisc of someone else is on it ({}); its shaper (shape) is left out, wanderlan will not touch it",
                    t.name,
                    root.describe()
                )
            })
        })
        .collect();
    if let Some(why) = &actual.shape.unavailable
        && shaped.count() > 0
    {
        out.push(format!(
            "The tunnels are not shaped: {why} (the setting shape has no effect)"
        ));
    }
    out
}
