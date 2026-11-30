//! [`TcOps`] implemented with raw rtnetlink tc messages: the clsact qdisc,
//! wanderlan's BPF filters (the VLAN mappings of the trunks, see
//! [`super::vlan`]; splitting packets on tunnels, see [`super::frag`]) and
//! the flower rules older versions left (only removed).

use std::collections::{BTreeMap, BTreeSet};
use std::os::fd::{AsRawFd as _, OwnedFd};

use futures_util::StreamExt as _;
use rtnetlink::packet_core::{
    NLM_F_ACK, NLM_F_CREATE, NLM_F_DUMP, NLM_F_EXCL, NLM_F_REPLACE, NLM_F_REQUEST, NetlinkMessage,
    NetlinkPayload,
};
use rtnetlink::packet_route::RouteNetlinkMessage;
use rtnetlink::packet_route::tc::{
    TcActionAttribute, TcAttribute, TcBpfFlags, TcFilterBpfOption, TcFilterFlowerOption, TcHandle,
    TcMessage, TcOption,
};

use super::frag::{self, FRAG_HANDLE, FRAG_PRIO};
use super::netlink::Netlink;
use super::tc::{Direction, IfTc, TcAction, TcOps, TcRule};
use super::vlan::{self, VLAN_HANDLE, VLAN_PRIO};
use super::{SysError, SysResult};

/// The errno of a netlink error, if `e` is one.
fn errno(e: &SysError) -> Option<i32> {
    match e.source.downcast_ref::<rtnetlink::Error>()? {
        rtnetlink::Error::NetlinkError(msg) => msg.code.map(|c| -c.get()),
        _ => None,
    }
}

/// `TC_H_CLSACT`: parent of the clsact qdisc.
const TC_H_CLSACT: u32 = 0xFFFF_FFF1;
/// Handle of the clsact qdisc (`ffff:`).
const CLSACT_HANDLE: u32 = 0xFFFF_0000;
/// Parent of ingress filters on clsact (`ffff:fff2`).
const PARENT_INGRESS: u32 = 0xFFFF_FFF2;
/// Parent of egress filters on clsact (`ffff:fff3`).
const PARENT_EGRESS: u32 = 0xFFFF_FFF3;
/// The protocol of the flower rules of older versions.
const ETH_P_8021Q: u16 = 0x8100;
/// The BPF filters see every frame (they look at it themselves).
const ETH_P_ALL: u16 = 0x0003;

fn parent(direction: Direction) -> u32 {
    match direction {
        Direction::Ingress => PARENT_INGRESS,
        Direction::Egress => PARENT_EGRESS,
    }
}

/// Priority and protocol of a flower rule of an older version.
fn info(prio: u16) -> u32 {
    (u32::from(prio) << 16) | u32::from(ETH_P_8021Q.to_be())
}

/// Priority and protocol of a BPF filter.
fn bpf_info(prio: u16) -> u32 {
    (u32::from(prio) << 16) | u32::from(ETH_P_ALL.to_be())
}

fn header(index: u32, handle: u32, parent: u32, info: u32) -> SysResult<TcMessage> {
    let index = i32::try_from(index).map_err(|e| SysError::new("tc request", e))?;
    let mut msg = TcMessage::with_index(index);
    msg.header.handle = TcHandle::from(handle);
    msg.header.parent = TcHandle::from(parent);
    msg.header.info = info;
    Ok(msg)
}

/// The loaded programs of wanderlan (a filter keeps its own reference; a
/// program no filter uses is released, see [`TcOps::tc_state`]).
#[derive(Debug, Default)]
pub(super) struct Programs {
    /// Splitting packets, by limit.
    frag: BTreeMap<u16, OwnedFd>,
    /// VLAN rules, by the hash of their rules.
    vlan: BTreeMap<u32, OwnedFd>,
    /// Why this kernel runs none (loading failed, or tc has no `bpf`
    /// filter).
    unavailable: Option<String>,
}

impl Netlink {
    /// Sends a request and collects the replies, turning netlink errors into
    /// [`SysError`]s.
    async fn tc_request(
        &self,
        op: &str,
        msg: RouteNetlinkMessage,
        flags: u16,
    ) -> SysResult<Vec<TcMessage>> {
        let _dump = if flags & NLM_F_DUMP == 0 {
            None
        } else {
            Some(self.dump_guard().await)
        };
        let mut req = NetlinkMessage::from(msg);
        req.header.flags = NLM_F_REQUEST | flags;
        let mut handle = self.handle().clone();
        let mut responses = handle.request(req).map_err(|e| SysError::new(op, e))?;
        let mut out = Vec::new();
        while let Some(resp) = responses.next().await {
            match resp.payload {
                NetlinkPayload::Error(err) if err.code.is_some() => {
                    return Err(SysError::new(op, rtnetlink::Error::NetlinkError(err)));
                }
                NetlinkPayload::InnerMessage(
                    RouteNetlinkMessage::NewQueueDiscipline(m)
                    | RouteNetlinkMessage::NewTrafficFilter(m),
                ) => out.push(m),
                _ => {}
            }
        }
        Ok(out)
    }

    async fn dump_filters(&self, index: u32, direction: Direction) -> SysResult<Vec<TcMessage>> {
        let msg = header(index, 0, parent(direction), 0)?;
        self.tc_request(
            "list tc filters",
            RouteNetlinkMessage::GetTrafficFilter(msg),
            NLM_F_DUMP,
        )
        .await
    }

    fn programs(&self) -> std::sync::MutexGuard<'_, Programs> {
        self.programs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The descriptor of a program: loaded once (`load`), kept while a
    /// filter uses it. The first failure is remembered: this kernel cannot
    /// (see [`TcOps::bpf_unavailable`]).
    fn program<K: Ord + Copy>(
        &self,
        table: impl Fn(&mut Programs) -> &mut BTreeMap<K, OwnedFd>,
        key: K,
        load: impl FnOnce() -> Result<OwnedFd, String>,
    ) -> Result<u32, String> {
        let mut programs = self.programs();
        if let Some(why) = &programs.unavailable {
            return Err(why.clone());
        }
        if let Some(fd) = table(&mut programs).get(&key) {
            return u32::try_from(fd.as_raw_fd()).map_err(|e| e.to_string());
        }
        match load() {
            Ok(fd) => {
                let raw = u32::try_from(fd.as_raw_fd()).map_err(|e| e.to_string())?;
                table(&mut programs).insert(key, fd);
                Ok(raw)
            }
            Err(why) => {
                programs.unavailable = Some(why.clone());
                Err(why)
            }
        }
    }

    /// Puts a BPF filter (`fd`, named `name`) at `prio`/`handle` in a
    /// direction of interface `index`, replacing one there.
    async fn set_bpf(
        &self,
        op: &str,
        index: u32,
        direction: Direction,
        (prio, handle): (u16, u32),
        fd: u32,
        name: String,
    ) -> SysResult<()> {
        let mut msg = header(index, handle, parent(direction), bpf_info(prio))?;
        msg.attributes.push(TcAttribute::Kind("bpf".into()));
        msg.attributes.push(TcAttribute::Options(vec![
            TcOption::Bpf(TcFilterBpfOption::ProgFd(fd)),
            TcOption::Bpf(TcFilterBpfOption::ProgName(name)),
            TcOption::Bpf(TcFilterBpfOption::Flags(TcBpfFlags::DirectAction)),
        ]));
        let result = self
            .tc_request(
                op,
                RouteNetlinkMessage::NewTrafficFilter(msg),
                NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
            )
            .await;
        if let Err(e) = &result
            && errno(e).is_some_and(super::tc::lacks_tc_support)
        {
            self.programs()
                .unavailable
                .get_or_insert_with(|| "tc has no bpf filter (module cls_bpf)".into());
        }
        result.map(drop)
    }

    async fn del_bpf(
        &self,
        op: &str,
        index: u32,
        direction: Direction,
        (prio, handle): (u16, u32),
    ) -> SysResult<()> {
        let mut msg = header(index, handle, parent(direction), bpf_info(prio))?;
        msg.attributes.push(TcAttribute::Kind("bpf".into()));
        self.tc_request(op, RouteNetlinkMessage::DelTrafficFilter(msg), NLM_F_ACK)
            .await
            .map(drop)
    }
}

fn kind(msg: &TcMessage) -> Option<&str> {
    msg.attributes.iter().find_map(|a| match a {
        TcAttribute::Kind(k) => Some(k.as_str()),
        _ => None,
    })
}

/// The name of a BPF filter.
fn bpf_name(msg: &TcMessage) -> Option<&str> {
    if kind(msg) != Some("bpf") {
        return None;
    }
    msg.attributes.iter().find_map(|a| match a {
        TcAttribute::Options(opts) => opts.iter().find_map(|o| match o {
            TcOption::Bpf(TcFilterBpfOption::ProgName(name)) => Some(name.as_str()),
            _ => None,
        }),
        _ => None,
    })
}

/// Finds the cookie of the first action of a flower filter.
fn cookie(msg: &TcMessage) -> Option<&[u8]> {
    msg.attributes.iter().find_map(|a| match a {
        TcAttribute::Options(opts) => opts.iter().find_map(|o| match o {
            TcOption::Flower(TcFilterFlowerOption::Actions(actions)) => {
                actions.iter().find_map(|act| {
                    act.attributes.iter().find_map(|aa| match aa {
                        TcActionAttribute::Cookie(c) => Some(c.as_slice()),
                        _ => None,
                    })
                })
            }
            _ => None,
        }),
        _ => None,
    })
}

impl TcOps for Netlink {
    async fn tc_state(&self) -> SysResult<BTreeMap<u32, IfTc>> {
        let qdiscs = self
            .tc_request(
                "list qdiscs",
                RouteNetlinkMessage::GetQueueDiscipline(TcMessage::default()),
                NLM_F_DUMP,
            )
            .await?;
        let mut out = BTreeMap::new();
        for q in qdiscs.iter().filter(|q| kind(q) == Some("clsact")) {
            let Ok(index) = u32::try_from(q.header.index) else {
                continue;
            };
            let mut state = IfTc {
                clsact: true,
                ..IfTc::default()
            };
            for direction in [Direction::Ingress, Direction::Egress] {
                let mut seen = Vec::new();
                for f in self.dump_filters(index, direction).await? {
                    // A priority is reported once on its own (handle 0, no
                    // options), then every filter in it with its handle.
                    if kind(&f).is_none() || f.header.handle == TcHandle::UNSPEC {
                        continue;
                    }
                    let prio = (f.header.info >> 16) as u16;
                    let handle = u32::from(f.header.handle);
                    if seen.contains(&(prio, handle)) {
                        continue;
                    }
                    seen.push((prio, handle));
                    let name = bpf_name(&f);
                    if prio == VLAN_PRIO
                        && let Some((dir, hash)) = name.and_then(vlan::parse_name)
                        && dir == direction
                    {
                        state.vlan.insert(direction, hash);
                        continue;
                    }
                    if direction == Direction::Egress
                        && prio == FRAG_PRIO
                        && let Some(limit) = name.and_then(frag::limit_of)
                    {
                        state.frag = Some(limit);
                        continue;
                    }
                    match cookie(&f).and_then(TcRule::from_cookie) {
                        Some(rule)
                            if rule.direction == direction
                                && (prio == rule.prio() || prio == rule.legacy_prio()) =>
                        {
                            state.old.push(rule);
                        }
                        _ => state.foreign += 1,
                    }
                }
            }
            out.insert(index, state);
        }
        // A program no filter uses any more is released (a filter keeps
        // its own reference; one wanted again is loaded again).
        let frag: BTreeSet<u16> = out.values().filter_map(|t| t.frag).collect();
        let vlan: BTreeSet<u32> = out
            .values()
            .flat_map(|t| t.vlan.values().copied())
            .collect();
        let mut programs = self.programs();
        programs.frag.retain(|limit, _| frag.contains(limit));
        programs.vlan.retain(|hash, _| vlan.contains(hash));
        Ok(out)
    }

    async fn add_clsact(&self, index: u32) -> SysResult<()> {
        let mut msg = header(index, CLSACT_HANDLE, TC_H_CLSACT, 0)?;
        msg.attributes.push(TcAttribute::Kind("clsact".into()));
        let op = "add clsact qdisc";
        let result = self
            .tc_request(
                op,
                RouteNetlinkMessage::NewQueueDiscipline(msg),
                NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
            )
            .await;
        if let Err(e) = &result
            && errno(e).is_some_and(super::tc::lacks_tc_support)
        {
            self.programs()
                .unavailable
                .get_or_insert_with(|| "tc has no clsact qdisc (module sch_ingress)".into());
        }
        result.map(drop)
    }

    async fn del_clsact(&self, index: u32) -> SysResult<()> {
        let mut msg = header(index, CLSACT_HANDLE, TC_H_CLSACT, 0)?;
        msg.attributes.push(TcAttribute::Kind("clsact".into()));
        self.tc_request(
            "remove clsact qdisc",
            RouteNetlinkMessage::DelQueueDiscipline(msg),
            NLM_F_ACK,
        )
        .await
        .map(drop)
    }

    async fn del_tc_rule(&self, index: u32, rule: &TcRule) -> SysResult<()> {
        let op = format!("remove tc rule of an older version ({rule})");
        let mut msg = header(
            index,
            rule.handle(),
            parent(rule.direction),
            info(rule.prio()),
        )?;
        msg.attributes.push(TcAttribute::Kind("flower".into()));
        let first = self
            .tc_request(&op, RouteNetlinkMessage::DelTrafficFilter(msg), NLM_F_ACK)
            .await;
        if first.is_ok() {
            return Ok(());
        }
        // Still older: its own priority, handle 0 removes it.
        let legacy = header(index, 0, parent(rule.direction), info(rule.legacy_prio()))?;
        match self
            .tc_request(
                &op,
                RouteNetlinkMessage::DelTrafficFilter(legacy),
                NLM_F_ACK,
            )
            .await
        {
            Ok(_) => Ok(()),
            Err(_) => first.map(drop),
        }
    }

    async fn set_vlan(
        &self,
        index: u32,
        direction: Direction,
        rules: &[(u16, TcAction)],
    ) -> SysResult<()> {
        let op = format!(
            "put the VLAN rules of {} in place",
            match direction {
                Direction::Ingress => "incoming frames",
                Direction::Egress => "outgoing frames",
            }
        );
        let fd = self
            .program(|p| &mut p.vlan, vlan::hash(rules), || vlan::load(rules))
            .map_err(|e| SysError::new(&op, e))?;
        self.set_bpf(
            &op,
            index,
            direction,
            (VLAN_PRIO, VLAN_HANDLE),
            fd,
            vlan::filter_name(direction, rules),
        )
        .await
    }

    async fn del_vlan(&self, index: u32, direction: Direction) -> SysResult<()> {
        self.del_bpf(
            "remove VLAN rules",
            index,
            direction,
            (VLAN_PRIO, VLAN_HANDLE),
        )
        .await
    }

    async fn set_frag(&self, index: u32, limit: u16) -> SysResult<()> {
        let op = format!("split packets larger than {limit} bytes");
        let fd = self
            .program(|p| &mut p.frag, limit, || frag::load(limit))
            .map_err(|e| SysError::new(&op, e))?;
        self.set_bpf(
            &op,
            index,
            Direction::Egress,
            (FRAG_PRIO, FRAG_HANDLE),
            fd,
            frag::filter_name(limit),
        )
        .await
    }

    async fn del_frag(&self, index: u32) -> SysResult<()> {
        self.del_bpf(
            "no longer split packets",
            index,
            Direction::Egress,
            (FRAG_PRIO, FRAG_HANDLE),
        )
        .await
    }

    fn bpf_unavailable(&self) -> Option<String> {
        self.programs().unavailable.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::tc::TC_PRIO_BASE;

    #[test]
    fn filter_info_has_prio_and_protocol() {
        let i = info(0xC000 + 30);
        assert_eq!(i >> 16, 0xC000 + 30);
        assert_eq!((i & 0xFFFF) as u16, ETH_P_8021Q.to_be());
        let b = bpf_info(VLAN_PRIO);
        assert_eq!(b >> 16, u32::from(VLAN_PRIO));
        assert_eq!((b & 0xFFFF) as u16, ETH_P_ALL.to_be());
        assert_ne!(VLAN_PRIO, TC_PRIO_BASE, "not with the old flower rules");
    }
}
