//! [`ShapeOps`] with rtnetlink: wanderlan's cake as the root qdisc of a
//! tunnel ([`super::shape`]). The crate knows no cake: its options and
//! statistics are nested attributes of their own, written and read in
//! [`super::shape`].

use rtnetlink::packet_core::{NLM_F_ACK, NLM_F_CREATE, NLM_F_DUMP, NLM_F_REPLACE, Nla};
use rtnetlink::packet_route::RouteNetlinkMessage;
use rtnetlink::packet_route::tc::{TcAttribute, TcHandle, TcMessage, TcOption, TcStats2, TcXstats};

use super::netlink::Netlink;
use super::netlink_tc::errno;
use super::shape::{
    CAKE_HANDLE, CAKE_KIND, QdiscCounts, RootQdisc, ShapeOps, ShapeState, cake_options,
    cake_overhead, diffserv_of, ecn_marks_of, overhead_of, rate_of,
};
use super::{NetOps as _, SysError, SysResult};
use crate::config::format_rate;

/// `TC_H_ROOT`: the parent of a root qdisc.
const TC_H_ROOT: u32 = 0xFFFF_FFFF;
/// `ENOENT`: a qdisc of an unknown kind (no module), or none to remove.
const ENOENT: i32 = 2;
/// `ENODEV`: the interface is gone.
const ENODEV: i32 = 19;
/// `EINVAL`: the root qdisc to remove has another handle or kind.
const EINVAL: i32 = 22;
/// `EOPNOTSUPP`: cake refuses `nonat` where it cannot reach connection
/// tracking.
const EOPNOTSUPP: i32 = 95;

/// Why there is no shaper where the kernel has no cake.
const NO_CAKE: &str = "this kernel has no cake qdisc (module sch_cake)";

/// A request for wanderlan's cake at the root of interface `index`.
fn cake_message(index: u32) -> SysResult<TcMessage> {
    let index = i32::try_from(index).map_err(|e| SysError::new("tc request", e))?;
    let mut msg = TcMessage::with_index(index);
    msg.header.handle = TcHandle::from(CAKE_HANDLE);
    msg.header.parent = TcHandle::from(TC_H_ROOT);
    msg.attributes.push(TcAttribute::Kind(CAKE_KIND.into()));
    Ok(msg)
}

/// The value of an attribute, as bytes.
fn value_of(nla: &impl Nla) -> Vec<u8> {
    let mut out = vec![0; nla.value_len()];
    nla.emit_value(&mut out);
    out
}

/// A root qdisc other than the kernel's default, from a dump: its
/// interface and what it is.
fn root_of(q: &TcMessage) -> Option<(u32, RootQdisc)> {
    let handle = u32::from(q.header.handle);
    if u32::from(q.header.parent) != TC_H_ROOT || handle == 0 {
        return None;
    }
    let index = u32::try_from(q.header.index).ok()?;
    let kind = q.attributes.iter().find_map(|a| match a {
        TcAttribute::Kind(k) => Some(k.clone()),
        _ => None,
    })?;
    let cake = kind == CAKE_KIND;
    let mut root = RootQdisc {
        kind,
        handle,
        rate: None,
        overhead: None,
        diffserv: None,
        counts: QdiscCounts::default(),
    };
    for attribute in &q.attributes {
        match attribute {
            // (The options of a kind the crate does not know come as one
            // attribute.)
            TcAttribute::Options(options) if cake => {
                for o in options {
                    if let TcOption::Other(nla) = o {
                        let value = value_of(nla);
                        root.rate = root.rate.or(rate_of(&value));
                        root.overhead = root.overhead.or(overhead_of(&value));
                        root.diffserv = root.diffserv.or(diffserv_of(&value));
                    }
                }
            }
            TcAttribute::Stats2(stats) => {
                for s in stats {
                    match s {
                        TcStats2::Queue(queue) => root.counts.drops = u64::from(queue.drops),
                        TcStats2::App(TcXstats::Other(bytes)) if cake => {
                            root.counts.ecn_marks = ecn_marks_of(bytes);
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    Some((index, root))
}

impl Netlink {
    /// Puts wanderlan's cake on interface `index` (or changes it), with
    /// `nonat` or without, four tins or one.
    async fn put_cake(
        &self,
        op: &str,
        index: u32,
        bps: u64,
        overhead: Option<u16>,
        nat: bool,
        diffserv4: bool,
    ) -> SysResult<()> {
        let mut msg = cake_message(index)?;
        msg.attributes.push(TcAttribute::Options(
            cake_options(bps, overhead, nat, diffserv4)
                .into_iter()
                .map(TcOption::Other)
                .collect(),
        ));
        self.tc_request(
            op,
            RouteNetlinkMessage::NewQueueDiscipline(msg),
            NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
        )
        .await
        .map(drop)
    }

    fn cake_missing(&self) -> std::sync::MutexGuard<'_, Option<String>> {
        self.cake_missing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl ShapeOps for Netlink {
    async fn shape_state(&self) -> ShapeState {
        let unavailable = self.cake_missing().clone();
        match self
            .tc_request(
                "list qdiscs",
                RouteNetlinkMessage::GetQueueDiscipline(TcMessage::default()),
                NLM_F_DUMP,
            )
            .await
        {
            Ok(qdiscs) => ShapeState {
                roots: qdiscs.iter().filter_map(root_of).collect(),
                error: None,
                unavailable,
            },
            Err(e) => ShapeState {
                error: Some(e.to_string()),
                unavailable,
                ..ShapeState::default()
            },
        }
    }

    async fn set_shaper(&self, index: u32, bps: u64, diffserv4: bool) -> SysResult<()> {
        let op = format!(
            "put the shaper (cake, {}{}) in place",
            format_rate(bps),
            if diffserv4 { ", diffserv4" } else { "" }
        );
        // The encapsulation of the tunnel, by its family (a change of the
        // rate is rare: the links are read for it). Where they cannot be
        // read, the plan sees the overhead missing and puts it in place
        // the next time.
        let overhead = self.links().await.ok().and_then(|links| {
            links
                .iter()
                .find(|l| l.index == index)
                .and_then(|l| cake_overhead(&l.kind))
        });
        let result = match self
            .put_cake(&op, index, bps, overhead, true, diffserv4)
            .await
        {
            // `nonat` is cake's default: left out where it is refused.
            Err(e) if errno(&e) == Some(EOPNOTSUPP) => {
                self.put_cake(&op, index, bps, overhead, false, diffserv4)
                    .await
            }
            other => other,
        };
        if let Err(e) = &result
            && errno(e) == Some(ENOENT)
        {
            *self.cake_missing() = Some(NO_CAKE.into());
        }
        result
    }

    async fn del_shaper(&self, index: u32) -> SysResult<()> {
        // Only a root qdisc with the handle and kind of ours goes (the
        // kernel checks both). Where another one is the root (the default
        // too), the kernel answers EINVAL: none of ours is there, done.
        match self
            .tc_request(
                "remove the shaper (cake)",
                RouteNetlinkMessage::DelQueueDiscipline(cake_message(index)?),
                NLM_F_ACK,
            )
            .await
        {
            Err(e) if matches!(errno(&e), Some(ENOENT | ENODEV)) => Ok(()),
            Err(e) if errno(&e) == Some(EINVAL) => {
                let state = self.shape_state().await;
                if state.error.is_none() && state.roots.get(&index).is_none_or(|r| !r.ours()) {
                    Ok(())
                } else {
                    Err(e)
                }
            }
            other => other.map(drop),
        }
    }
}

#[cfg(test)]
mod tests {
    /// The tests that need a real kernel (`scripts/kernel-tests.sh`).
    mod in_kernel {
        use rtnetlink::packet_core::NLM_F_EXCL;

        use super::super::*;
        use crate::sys::LinkUpdate;
        use crate::sys::tc::TcOps as _;

        async fn index(net: &Netlink, name: &str) -> u32 {
            net.links()
                .await
                .unwrap()
                .into_iter()
                .find(|l| l.name == name)
                .unwrap()
                .index
        }

        /// wanderlan's cake on an interface with a clsact qdisc (as on a
        /// tunnel with its programs): put in place with what tc would send,
        /// read back with its rate and statistics, its rate changed in
        /// place, removed; the clsact qdisc stays all along. A root qdisc of
        /// someone else is not removed in its place. With the capabilities
        /// of the service.
        #[test]
        #[ignore = "needs CAP_NET_ADMIN"]
        fn the_shaper_comes_and_goes_and_leaves_others_alone() {
            crate::sys::bpf::restricted_async(|| async {
                let net = Netlink::connect().unwrap();
                net.create_veth("wlqa", "wlqb", [2, 0, 0, 0, 0x5e, 2])
                    .await
                    .unwrap();
                let a = index(&net, "wlqa").await;
                let up = LinkUpdate {
                    up: Some(true),
                    ..LinkUpdate::default()
                };
                net.update_link(a, &up).await.unwrap();
                net.add_clsact(a).await.unwrap();
                let root = async || net.shape_state().await.roots.get(&a).cloned();
                let clsact = async || {
                    net.tc_state()
                        .await
                        .unwrap()
                        .get(&a)
                        .is_some_and(|t| t.clsact)
                };
                assert_eq!(root().await, None, "the kernel's default");
                if let Err(e) = net.set_shaper(a, 100_000_000, false).await {
                    // A kernel without cake: it says so.
                    let state = net.shape_state().await;
                    assert_eq!(state.unavailable.as_deref(), Some(NO_CAKE), "{e}");
                    net.delete_link(a).await.unwrap();
                    return;
                }
                let ours = root().await.unwrap();
                assert!(ours.ours(), "{ours:?}");
                assert_eq!(ours.rate, Some(12_500_000));
                assert_eq!(ours.overhead, Some(0), "no tunnel: none");
                assert_eq!(ours.counts.ecn_marks, Some(0), "one tin, nothing marked");
                assert_eq!(
                    ours.diffserv,
                    Some(crate::sys::shape::CAKE_DIFFSERV_BESTEFFORT)
                );
                assert!(clsact().await);
                // The overhead read back (a change without one keeps it:
                // the plan compares it).
                net.put_cake("overhead", a, 100_000_000, Some(74), false, false)
                    .await
                    .unwrap();
                assert_eq!(root().await.unwrap().overhead, Some(74));
                net.set_shaper(a, 1_500_000_000, false).await.unwrap();
                assert_eq!(root().await.unwrap().overhead, Some(74));
                assert_eq!(root().await.unwrap().rate, Some(187_500_000));
                // Four tins, changed in place, and back to one.
                net.set_shaper(a, 1_500_000_000, true).await.unwrap();
                let four = root().await.unwrap();
                assert_eq!(
                    four.diffserv,
                    Some(crate::sys::shape::CAKE_DIFFSERV_DIFFSERV4)
                );
                assert_eq!(four.counts.ecn_marks, Some(0), "four tins, nothing marked");
                assert_eq!((four.rate, four.overhead), (Some(187_500_000), Some(74)));
                net.set_shaper(a, 1_500_000_000, false).await.unwrap();
                assert_eq!(
                    root().await.unwrap().diffserv,
                    Some(crate::sys::shape::CAKE_DIFFSERV_BESTEFFORT)
                );
                assert!(clsact().await, "the programs' qdisc stays");
                net.del_shaper(a).await.unwrap();
                assert_eq!(root().await, None);
                // None there (the kernel's default): nothing to do.
                net.del_shaper(a).await.unwrap();
                assert!(clsact().await);
                // A root qdisc of someone else stays.
                let mut msg = TcMessage::with_index(i32::try_from(a).unwrap());
                msg.header.handle = TcHandle::from(0x1_0000);
                msg.header.parent = TcHandle::from(TC_H_ROOT);
                msg.attributes.push(TcAttribute::Kind("pfifo".into()));
                net.tc_request(
                    "add a root qdisc of someone else",
                    RouteNetlinkMessage::NewQueueDiscipline(msg),
                    NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
                )
                .await
                .unwrap();
                // None of ours there: nothing removed.
                net.del_shaper(a).await.unwrap();
                assert_eq!(root().await.unwrap().describe(), "pfifo 1:");
                net.delete_link(a).await.unwrap();
            });
        }
    }
}
