//! [`TcOps`] implemented with raw rtnetlink tc messages: the clsact qdisc,
//! wanderlan's BPF programs (one per interface and direction, see
//! [`super::hook`]) and the filters older versions left, removed or
//! replaced: flower rules (at [`super::tc::TC_PRIO_BASE`], before the
//! programs; the oldest at a priority per VLAN, from VLAN 512 on at or
//! after them), the BPF filters of the VLAN rules (at the place of the
//! programs) and of splitting packets (before them).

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
use super::hook::{self, HOOK_HANDLE, HOOK_PRIO, HookSpec};
use super::netlink::Netlink;
use super::tc::{Direction, HookState, IfTc, TcOps, TcRule};
use super::{SysError, SysResult, hookgen, vlan};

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
    /// By the hash of their spec ([`HookSpec::hash`]).
    hooks: BTreeMap<u32, OwnedFd>,
    /// Whether this kernel runs programs of wanderlan at all was found out
    /// (once, with the smallest program: [`super::bpf::probe`]).
    probed: bool,
    /// Why this kernel runs none (the probe failed, or tc has no `bpf`
    /// filter or `clsact` qdisc).
    unavailable: Option<String>,
}

impl Programs {
    /// The descriptor of the program with the hash `hash`: loaded with
    /// `load` once, kept while a filter uses it. Before the first program,
    /// `probe` finds out whether this kernel runs any; its failure is
    /// remembered ([`TcOps::bpf_unavailable`]). A program the verifier
    /// refuses is an error of its own (its filter is missing, the others
    /// work): it is loaded again the next time.
    fn fd(
        &mut self,
        hash: u32,
        probe: impl FnOnce() -> Result<(), String>,
        load: impl FnOnce() -> Result<OwnedFd, String>,
    ) -> Result<u32, String> {
        if !self.probed {
            self.probed = true;
            if let Err(why) = probe() {
                self.unavailable.get_or_insert(why);
            }
        }
        if let Some(why) = &self.unavailable {
            return Err(why.clone());
        }
        if let Some(fd) = self.hooks.get(&hash) {
            return u32::try_from(fd.as_raw_fd()).map_err(|e| e.to_string());
        }
        let fd = load()?;
        let raw = u32::try_from(fd.as_raw_fd()).map_err(|e| e.to_string())?;
        self.hooks.insert(hash, fd);
        Ok(raw)
    }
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

    /// The descriptor of the program for `spec` (see [`Programs::fd`]).
    fn program(&self, spec: &HookSpec) -> Result<u32, String> {
        self.programs()
            .fd(spec.hash(), super::bpf::probe, || hookgen::load(spec))
    }

    /// Puts a BPF filter (`fd`, named `name`) at `prio`/`handle` in a
    /// direction of interface `index`, replacing one there.
    pub(super) async fn set_bpf(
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

    pub(super) async fn del_bpf(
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
                    // A flower rule of an older version, by its cookie (the
                    // oldest had a priority per VLAN: from VLAN 512 on at or
                    // after our place).
                    if let Some(rule) = cookie(&f).and_then(TcRule::from_cookie)
                        && rule.direction == direction
                        && (prio == rule.prio() || prio == rule.legacy_prio())
                    {
                        if prio < HOOK_PRIO {
                            state.old.push(rule);
                        } else {
                            state.old_late.push(rule);
                        }
                        continue;
                    }
                    // Our place: our program, the VLAN filter of an older
                    // version (replaced in place), or a filter of someone
                    // else (never touched).
                    if (prio, handle) == (HOOK_PRIO, HOOK_HANDLE) {
                        let ours = name.and_then(|n| {
                            if let Some(parsed) = hook::parse_name(n) {
                                // (Another direction than its name says:
                                // ours all the same, replaced.)
                                let hash = (parsed.direction == direction).then_some(parsed.hash);
                                return Some(HookState {
                                    hash,
                                    name: n.trim_end_matches('\0').to_string(),
                                });
                            }
                            vlan::parse_name(n).map(|_| HookState {
                                hash: None,
                                name: n.trim_end_matches('\0').to_string(),
                            })
                        });
                        match ours {
                            Some(hook) => {
                                state.hooks.insert(direction, hook);
                            }
                            None => {
                                state.taken.insert(direction);
                            }
                        }
                        continue;
                    }
                    if direction == Direction::Egress
                        && (prio, handle) == (FRAG_PRIO, FRAG_HANDLE)
                        && name.and_then(frag::limit_of).is_some()
                    {
                        state.old_frag = true;
                        continue;
                    }
                    state.foreign += 1;
                }
            }
            out.insert(index, state);
        }
        // A program no filter uses any more is released (a filter keeps
        // its own reference; one wanted again is loaded again).
        let used: BTreeSet<u32> = out
            .values()
            .flat_map(|t| t.hooks.values().filter_map(|h| h.hash))
            .collect();
        self.programs().hooks.retain(|hash, _| used.contains(hash));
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

    async fn set_hook(&self, index: u32, spec: &HookSpec) -> SysResult<()> {
        let op = format!(
            "put the BPF program for {} frames in place",
            spec.direction.frames()
        );
        let fd = self.program(spec).map_err(|e| SysError::new(&op, e))?;
        self.set_bpf(
            &op,
            index,
            spec.direction,
            (HOOK_PRIO, HOOK_HANDLE),
            fd,
            spec.name(),
        )
        .await
    }

    async fn del_hook(&self, index: u32, direction: Direction) -> SysResult<()> {
        let op = format!("remove the BPF program for {} frames", direction.frames());
        self.del_bpf(&op, index, direction, (HOOK_PRIO, HOOK_HANDLE))
            .await
    }

    async fn del_old_frag(&self, index: u32) -> SysResult<()> {
        self.del_bpf(
            "remove the filter of an older version that splits packets",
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
        let b = bpf_info(HOOK_PRIO);
        assert_eq!(b >> 16, u32::from(HOOK_PRIO));
        assert_eq!((b & 0xFFFF) as u16, ETH_P_ALL.to_be());
        assert_ne!(HOOK_PRIO, TC_PRIO_BASE, "not with the old flower rules");
        // The old filters that end the classification run before ours: the
        // flower rules and the filter that split packets. The oldest flower
        // rules (a priority per VLAN) only up to VLAN 511: VLAN 512 is at
        // our place, the rest after it (they go before ours is put there).
        const { assert!(TC_PRIO_BASE < HOOK_PRIO && FRAG_PRIO < HOOK_PRIO) };
        let rule = |vid| TcRule {
            direction: Direction::Ingress,
            vid,
            action: crate::sys::tc::TcAction::Drop,
        };
        assert!(rule(4094).prio() < HOOK_PRIO);
        assert!(rule(511).legacy_prio() < HOOK_PRIO);
        assert_eq!(rule(512).legacy_prio(), HOOK_PRIO);
    }

    /// A program the verifier refuses is an error of its own, loaded again
    /// the next time; only the probe says that the kernel runs none.
    #[test]
    fn a_refused_program_is_not_a_kernel_without_programs() {
        let fd =
            || -> Result<OwnedFd, String> { Ok(std::fs::File::open("/dev/null").unwrap().into()) };
        let mut programs = Programs::default();
        let refused = programs.fd(1, || Ok(()), || Err("refused by the verifier".into()));
        assert_eq!(refused, Err("refused by the verifier".into()));
        assert_eq!(programs.unavailable, None);
        assert!(programs.fd(2, || panic!("probed again"), fd).is_ok());
        assert!(
            programs.fd(1, || panic!("probed again"), fd).is_ok(),
            "loaded again"
        );

        let mut none = Programs::default();
        let no = || Err("no BPF".to_string());
        assert_eq!(none.fd(1, no, || panic!("loaded")), Err("no BPF".into()));
        assert_eq!(
            none.fd(2, || panic!("probed again"), || panic!("loaded")),
            Err("no BPF".into())
        );
        assert_eq!(none.unavailable.as_deref(), Some("no BPF"));
    }
}
