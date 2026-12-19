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
//!
//! wanderlan's fq goes on a tunnel whose pacer asks for it
//! ([`crate::sys::pacer_fq`]: while its law acts, on a tunnel in no LAN
//! from its first connection on, on one in a LAN within 10 min of a loss
//! over its budget; the tunnel has no shaper), with the limits it asks
//! for, and comes off when the pacer withdrew its
//! wish (once nothing waits in it with a departure time). A shaper set
//! meanwhile waits for that: the pacer stops writing departure times,
//! lets fq drain and withdraws its wish, and the next reconcile puts the
//! cake in its place.
//!
//! The WireGuard device of a network with a send limit, and each of its
//! lane devices, has wanderlan's fq as well ([`crate::sys::limit`]: the
//! departure times its program writes), as long as a tunnel of the network
//! has one.
//!
//! What the root qdisc of a tunnel is to be, and whose the one there is
//! ([`crate::sys::shape::Owner`]), is decided in one place
//! ([`root_change`]): one of wanderlan's (its cake, its fq) takes the place
//! of the other in one request, never by a delete and an add.

use std::collections::{BTreeMap, BTreeSet};

use super::{Actual, Change, is_owned};
use crate::desired::Desired;
use crate::sys::shape::{FqOptions, Owner, RootQdisc, ShapeState, cake_rate, diffserv_mode};
use crate::sys::tc::Direction;
use crate::topology::{is_tunnel_name, is_wg_device};

/// The root qdisc a tunnel is to have.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Root {
    /// The kernel's default: none of wanderlan's.
    Default,
    /// wanderlan's cake at `rate` (bit/s; [`Change::SetShaper`]).
    Cake {
        rate: u64,
        diffserv4: bool,
        overhead: u16,
    },
    /// wanderlan's fq ([`Change::SetFq`]): the pacer of the tunnel asks
    /// for it.
    Fq(FqOptions),
}

/// The changes of the shapers. `going`: links this plan deletes; `paced`:
/// the tunnels the pacer wants wanderlan's fq on, with its options.
pub(super) fn shape_changes(
    desired: &Desired,
    actual: &Actual,
    going: &BTreeSet<String>,
    paced: &BTreeMap<String, FqOptions>,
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
    let limited: BTreeSet<&str> = desired
        .wireguard
        .iter()
        .filter(|w| !w.limit.is_empty())
        .flat_map(crate::desired::WgSpec::devices)
        .collect();
    let mut out = Vec::new();
    for link in actual.links.values() {
        if going.contains(&link.name) || !is_owned(link) {
            continue;
        }
        if is_wg_device(&link.name) {
            let want = if limited.contains(link.name.as_str()) {
                Root::Fq(FqOptions::default())
            } else {
                Root::Default
            };
            let have = state.roots.get(&link.index);
            out.extend(root_change(&link.name, want, have, state));
            continue;
        }
        if !is_tunnel_name(&link.name) {
            continue;
        }
        let tunnel = desired.tunnels.iter().find(|t| t.name == link.name);
        let have = state.roots.get(&link.index);
        let fq = paced.get(&link.name).copied();
        let want = match (tunnel.map(|t| (t, t.shape)), fq) {
            // The pacer's fq stays until it drained: the cake follows.
            (Some((_, Some(_))), Some(options)) if have.is_some_and(|r| r.owner() == Owner::Fq) => {
                Root::Fq(options)
            }
            (Some((t, Some(rate))), _) => Root::Cake {
                rate,
                // Four tins where VLANs have a class (in the program).
                diffserv4: classes.contains(&link.name),
                overhead: t.encap.overhead(),
            },
            (Some(_), Some(options)) => Root::Fq(options),
            _ => Root::Default,
        };
        out.extend(root_change(&link.name, want, have, state));
    }
    out
}

/// The change that gives tunnel `dev` the root qdisc it is to have
/// (`want`) in place of the one it has (`have`; `None`: the kernel's
/// default), if any. One of someone else is left alone. One of wanderlan's
/// takes the place of the other in one request (the tunnel is never
/// without either in between). One whose module the kernel lacks
/// (`state.unavailable`, `state.fq_unavailable`) is not put in place: the
/// tunnel is left as where none of wanderlan's is wanted.
pub(super) fn root_change(
    dev: &str,
    want: Root,
    have: Option<&RootQdisc>,
    state: &ShapeState,
) -> Option<Change> {
    let owner = have.map_or(Owner::Default, RootQdisc::owner);
    // (Where it is there, so is its module.)
    let lacking = match want {
        Root::Default => false,
        Root::Cake { .. } => owner != Owner::Cake && state.unavailable.is_some(),
        Root::Fq(_) => owner != Owner::Fq && state.fq_unavailable.is_some(),
    };
    let want = if lacking { Root::Default } else { want };
    let dev = dev.to_string();
    match (want, owner) {
        // Someone else's: left alone.
        (_, Owner::Foreign) | (Root::Default, Owner::Default) => None,
        (Root::Default, Owner::Cake) => Some(Change::DelShaper { dev }),
        (Root::Default, Owner::Fq) => Some(Change::DelFq { dev }),
        (
            Root::Cake {
                rate,
                diffserv4,
                overhead,
            },
            Owner::Cake,
        ) if have.is_some_and(|r| cake_as_wanted(r, rate, diffserv4, overhead)) => None,
        // In the place of the kernel's default or of wanderlan's fq, or
        // changed in place.
        (
            Root::Cake {
                rate,
                diffserv4,
                overhead,
            },
            _,
        ) => Some(Change::SetShaper {
            dev,
            rate,
            diffserv4,
            overhead,
        }),
        (Root::Fq(options), Owner::Fq) if have.is_some_and(|r| r.fq == Some(options)) => None,
        // In the place of the kernel's default or of wanderlan's cake, or
        // changed in place.
        (Root::Fq(options), _) => Some(Change::SetFq { dev, options }),
    }
}

/// Why the kernel lacks the module of the root qdisc `change` is about
/// (cake's, fq's), once that turned out; `None` for any other change.
pub(super) fn module_missing<'a>(change: &Change, state: &'a ShapeState) -> Option<&'a str> {
    match change {
        Change::SetShaper { .. } | Change::DelShaper { .. } => state.unavailable.as_deref(),
        Change::SetFq { .. } | Change::DelFq { .. } => state.fq_unavailable.as_deref(),
        _ => None,
    }
}

/// wanderlan's cake `root` is as wanted: its rate, its tins and the
/// overhead of the tunnel (one missing or wrong, put in place by a version
/// that could not read the links then, is put right).
fn cake_as_wanted(root: &RootQdisc, rate: u64, diffserv4: bool, overhead: u16) -> bool {
    root.rate == Some(cake_rate(rate))
        && (root.overhead.is_none() || root.overhead == Some(i32::from(overhead)))
        && root
            .diffserv
            .is_none_or(|mode| mode == diffserv_mode(diffserv4))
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
            (root.owner() == Owner::Foreign).then(|| {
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
