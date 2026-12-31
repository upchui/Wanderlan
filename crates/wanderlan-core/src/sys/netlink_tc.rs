//! [`TcOps`] implemented with raw rtnetlink tc messages: the clsact qdisc,
//! wanderlan's BPF programs (one per interface and direction, see
//! [`super::hook`]) and the filters older versions left, removed or
//! replaced: flower rules (at [`super::tc::TC_PRIO_BASE`], before the
//! programs; the oldest at a priority per VLAN, from VLAN 512 on at or
//! after them), the BPF filters of the VLAN rules (at the place of the
//! programs) and of splitting packets (before them), and the counter of a
//! speed test ([`super::speed`], right before the program on the ingress of
//! a tunnel): one a daemon stopped during a test left is removed; so are
//! the filters of the switch check ([`super::switch_check`], at the same
//! priority on a trunk and its tunnels) that this daemon does not hold.
//!
//! The programs that learn where the clients behind NAT are write into one
//! map of the daemon ([`super::hook::LEARN_MAP`]), those of the local
//! breakouts that learn the IPv6 routers of their VLANs (or divert IPv6 by
//! them) use another ([`super::hook::ROUTERS6_MAP`]); each is made with the
//! first program that uses it and kept while the daemon runs. Nothing is
//! pinned: the programs a daemon before left use its maps, so a new daemon
//! tells its own programs from those by their ids ([`HookState::own`]) and
//! replaces the others that use a map (all of them: they share it).
//!
//! The programs count their rare ways into a third map
//! ([`hook::COUNT_MAP`]), by interface: the counters of an interface go with
//! the last program of this daemon there. A program a daemon before left
//! counts into the map of that one, which nobody reads; it is not replaced
//! for that (its counts are not known until it changes). The programs of
//! the tunnels with broadcast limits keep their windows in a fourth map
//! ([`super::storm::STORM_MAP`]) that the daemon never reads: one a daemon
//! before left goes on with that of the daemon before.
//!
//! The programs of the trunk ports and tunnels learn the devices into maps
//! of their own ([`hook::NEIGH_MAP`], [`hook::DHCP_MAP`], and
//! [`hook::DHCP_SCRATCH_MAP`] where a request is put together): those a
//! daemon before left are replaced, as those of the endpoints are.
//!
//! The programs of the tunnels measure for the pacer into the maps of the
//! process ([`super::pacer::kernel_maps`], also the pacer's thread reads
//! them, not under the lock of the programs): those a daemon before left
//! are replaced too. Before the first of them the blocks alone are loaded,
//! once per direction: where the kernel refuses them, or there are no maps,
//! that is a refusal ([`TcOps::hooks_refused`]) after which the programs of
//! the tunnels go in place without the blocks, as one the verifier refused
//! with them does.
//!
//! The same programs go on TCX links instead where the daemon decided so
//! ([`super::tcx`]): [`TcOps::tc_state`] reads their pins too
//! ([`IfTc::tcx`]), [`TcOps::set_tcx_hook`] and [`TcOps::del_tcx_hook`] put
//! them there and take them away.
//!
//! A reconcile reads the filters of the interfaces it may put programs on
//! and of those where something of ours was found ([`TcOps::tc_state_in`]);
//! those of every interface with a clsact qdisc only the first time in a
//! process and every ten minutes ([`TcScan`]). A host with containers has
//! hundreds of such qdiscs of other software.

use std::collections::{BTreeMap, BTreeSet};
use std::os::fd::{AsFd as _, AsRawFd as _, OwnedFd};
use std::time::{Duration, Instant};

use futures_util::StreamExt as _;
use rtnetlink::packet_core::{
    NLM_F_ACK, NLM_F_CREATE, NLM_F_DUMP, NLM_F_DUMP_INTR, NLM_F_EXCL, NLM_F_REPLACE, NLM_F_REQUEST,
    NetlinkMessage, NetlinkPayload,
};
use rtnetlink::packet_route::RouteNetlinkMessage;
use rtnetlink::packet_route::tc::{
    TcActionAttribute, TcAttribute, TcBpfFlags, TcFilterBpfOption, TcFilterFlowerOption, TcHandle,
    TcMessage, TcOption,
};

use super::bpf::{Access, Map};
use super::breakout::Router6;
use super::frag::{self, FRAG_HANDLE, FRAG_PRIO};
use super::hook::{
    self, COUNT_MAP, COUNT_MAP_SIZE, Count, DHCP_KEY_SIZE, DHCP_MAP, DHCP_MAP_SIZE,
    DHCP_SCRATCH_MAP, DHCP_VALUE_SIZE, HOOK_HANDLE, HOOK_PRIO, HookSpec, LEARN_KEY_SIZE, LEARN_MAP,
    LEARN_MAP_SIZE, LearnKey, NEIGH_KEY_SIZE, NEIGH_MAP, NEIGH_MAP_SIZE, NEIGH_TIMEOUT_SECS,
    NEIGH_VALUE_SIZE, ROUTERS6_FULL, ROUTERS6_MAP, ROUTERS6_MAP_SIZE, ROUTERS6_PER_VLAN,
    ROUTERS6_TIMEOUT_SECS,
};
use super::neigh::{Devices, DhcpRequest, Neighbour};
use super::netlink::Netlink;
use super::nft_ip::{ENDPOINT_TIMEOUT_SECS, Seen};
use super::speed::{self, SPEED_HANDLE, SPEED_PRIO};
use super::switch_check::{self, SWITCH_PRIO, SwitchFilter};
use super::tc::{Direction, HookState, IfTc, TcOps, TcRule};
use super::{SysError, SysResult, hookgen, tcx, vlan};

/// `ENOENT`: what the kernel answers for a filter that is not there.
const ENOENT: i32 = 2;
/// `ENODEV`: the interface is gone.
const ENODEV: i32 = 19;

/// The errno of a netlink error, if `e` is one.
pub(super) fn errno(e: &SysError) -> Option<i32> {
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

/// The size of the values of the map of the learned endpoints (the time of
/// the last keepalive).
const LEARN_VALUE_SIZE: u32 = 8;
/// The size of a key of the map of the IPv6 routers (`(id << 48) | MAC`)
/// and of its values (the time it was seen first).
const ROUTERS6_SIZE: u32 = 8;
/// The size of a key of the map of the counters (interface, what) and of
/// its values (per CPU).
const COUNT_SIZE: u32 = 8;

/// The maps of the daemon a program uses.
#[derive(Debug, Clone, Copy, Default)]
struct Uses {
    /// The learned endpoints ([`LEARN_MAP`]).
    learn: bool,
    /// The IPv6 routers of the breakouts ([`ROUTERS6_MAP`]).
    routers6: bool,
    /// The counters ([`COUNT_MAP`]).
    count: bool,
    /// The windows of the broadcast limits ([`super::storm::STORM_MAP`]).
    storm: bool,
    /// Those of the devices ([`NEIGH_MAP`] and the others).
    neigh: bool,
    /// The claims of the spanning trees
    /// ([`super::spantree::claim_map`]).
    claims: bool,
    /// Those of the pacer ([`super::pacer::CONN_MAP`] and the others).
    pacer: bool,
    /// Those of the WireGuard lanes ([`super::lanes::kernel_maps`]).
    lanes: bool,
    /// Those of the resequencing of striped lanes
    /// ([`super::lanes::reseq::kernel_maps`]).
    reseq: bool,
    /// Those of the lane relay ([`super::relay_hook::kernel_maps`]).
    relay: bool,
    /// Those of the breakout check ([`super::fwcheck_hook::check_maps`]).
    check: bool,
    /// Those of the table of the compression
    /// ([`super::ctable::table_maps`]).
    table: bool,
    /// Those of the legs' packets without the MPTCP option
    /// ([`super::headers::header_maps`]).
    headers: bool,
    /// Those of the bundling ([`super::bundle::kernel_maps`]).
    bundle: bool,
    /// Those of the send limit of the tunnels
    /// ([`super::limit::limit_maps`]).
    limit: bool,
}

impl Uses {
    fn of(spec: &HookSpec) -> Self {
        Self {
            learn: spec.learn.is_some(),
            routers6: super::breakout_hook::uses_routers6(&spec.breakout),
            count: hookgen::counts(spec),
            storm: spec.storm.is_some(),
            neigh: spec.neigh.is_some(),
            claims: hookgen::uses_claims(spec),
            pacer: spec.pacer,
            lanes: hookgen::uses_lanes(spec),
            reseq: hookgen::uses_reseq(spec),
            relay: hookgen::uses_relay(spec),
            check: super::fwcheck_hook::uses_maps(&spec.breakout),
            table: hookgen::uses_table(spec),
            headers: hookgen::uses_headers(spec),
            bundle: hookgen::uses_bundle(spec),
            limit: hookgen::uses_limit(spec),
        }
    }

    /// It uses a map whose programs a new daemon loads anew (not that of
    /// the counters: see the module doc).
    fn any(self) -> bool {
        self.learn
            || self.routers6
            || self.neigh
            || self.claims
            || self.pacer
            || self.lanes
            || self.reseq
            || self.relay
            || self.check
            || self.table
            || self.headers
            || self.bundle
            || self.limit
    }
}

/// A program of wanderlan this daemon loaded.
#[derive(Debug)]
struct Program {
    /// Its descriptor.
    fd: OwnedFd,
    /// Its id (as tc and `bpftool` say it), where the kernel told it.
    id: Option<u32>,
}

/// The loaded programs of wanderlan (a filter keeps its own reference; a
/// program no filter uses is released, see [`TcOps::tc_state`]) and the
/// maps they use.
#[derive(Debug, Default)]
pub(super) struct Programs {
    /// By the hash of their spec ([`HookSpec::hash`]).
    hooks: BTreeMap<u32, Program>,
    /// The map the programs that learn write into: made with the first of
    /// them, kept while the daemon runs (the endpoints stay when the last
    /// program goes and another one comes).
    learn: Option<Map>,
    /// The map of the IPv6 routers of the breakouts, the same way.
    routers6: Option<Map>,
    /// The map of the counters of the programs, the same way.
    count: Option<Map>,
    /// The map of the windows of the broadcast limits, the same way.
    storm: Option<Map>,
    /// The maps of the devices (their addresses, their DHCP requests, where
    /// one is put together), the same way.
    neigh: Option<[Map; 3]>,
    /// Whether this kernel runs programs of wanderlan at all was found out
    /// (once, with the smallest program: [`super::bpf::probe`]; again after
    /// a failure of the moment).
    probed: bool,
    /// Why this kernel runs none (the probe failed, or tc has no `bpf`
    /// filter or `clsact` qdisc).
    unavailable: Option<String>,
    /// The specs whose direct variant the verifier refused, by the hash of
    /// that variant: what the program does and why (they get the helper
    /// variant for the rest of the run, see [`Netlink::program`]).
    refused: BTreeMap<u32, String>,
    /// The specs whose helper variant the verifier refused too, by the hash
    /// of that variant, and why ([`TcOps::hooks_refused`]; the blocks of the
    /// pacer alone also where there are no maps for them,
    /// [`Programs::measuring`]).
    refused_all: BTreeMap<u32, String>,
    /// The directions in which the kernel takes the blocks of the pacer
    /// alone ([`Programs::measuring`]).
    measuring: BTreeSet<Direction>,
    /// The names ([`HookSpec::name`]) of the programs this daemon loaded,
    /// by hash, and of those on TCX links a daemon before loaded (from
    /// [`tcx::names_file`]): a TCX link names only its program
    /// (`wl_i_<hash>`), the status and the log say what it does.
    names: BTreeMap<u32, String>,
    /// [`Programs::names`] were read from [`tcx::names_file`].
    names_read: bool,
    /// Which interfaces a reconcile reads the filters of.
    scan: TcScan,
}

/// How often [`TcOps::tc_state_in`] reads the filters of every interface
/// with a clsact qdisc all the same.
const FULL_SCAN: Duration = Duration::from_secs(600);

/// Which interfaces [`TcOps::tc_state_in`] reads the filters of: every one
/// with a clsact qdisc the first time in a process and every
/// [`FULL_SCAN`], else those asked for and those where something of ours
/// was found ([`IfTc::anything_ours`]), until nothing of it is left. So
/// what older versions left on an interface that is no longer one of
/// wanderlan's (a trunk port before, an uplink) is found and removed, and
/// the filters of the many qdiscs of other software (containers) are not
/// read every time.
#[derive(Debug, Default)]
struct TcScan {
    /// When the filters of every interface were read last.
    full_at: Option<Instant>,
    /// The interfaces where something of ours was found.
    ours: BTreeSet<u32>,
}

impl TcScan {
    /// Whether the filters of every interface are read at `now`.
    fn full_due(&self, now: Instant) -> bool {
        self.full_at
            .is_none_or(|at| now.duration_since(at) >= FULL_SCAN)
    }

    /// The interfaces whose filters are read at `now`, of those `wanted`
    /// (`None`: all): those and [`TcScan::ours`]; all (`None`) where that
    /// is due.
    fn reading(&self, now: Instant, wanted: Option<&BTreeSet<u32>>) -> Option<BTreeSet<u32>> {
        wanted
            .filter(|_| !self.full_due(now))
            .map(|wanted| wanted | &self.ours)
    }

    /// What a read found (`read`, of the interfaces with a clsact qdisc
    /// now, `clsact`; of all of them at `full`): one with something of ours
    /// stays in [`TcScan::ours`] (or comes in), one with nothing goes, and
    /// so does one without a clsact qdisc.
    fn found(&mut self, full: Option<Instant>, clsact: &BTreeSet<u32>, read: &BTreeMap<u32, IfTc>) {
        if full.is_some() {
            self.full_at = full;
        }
        self.ours.retain(|index| clsact.contains(index));
        for (index, tc) in read {
            if tc.anything_ours() {
                self.ours.insert(*index);
            } else {
                self.ours.remove(index);
            }
        }
    }
}

impl Programs {
    /// A descriptor of its own for the program with the hash `hash`: loaded
    /// with `load` once (with the maps it `uses`), kept while a filter uses
    /// it. (Of its own: a read of the filters closes the one kept here where
    /// none uses the program yet, [`Netlink::tc_state_of`]; what puts it in
    /// place holds this one until the kernel has it.)
    /// Before the first program, `probe` finds out whether this kernel runs
    /// any; its failure is remembered ([`TcOps::bpf_unavailable`]), but for
    /// one of the moment (no memory, a signal while the verifier ran:
    /// [`super::bpf::LoadError::transient`]), after which it probes again. A
    /// program the verifier refuses is an error of its own (its filter is
    /// missing, the others work): it is loaded again the next time. One that
    /// uses a map needs its id (else it would look like one a daemon before
    /// left; one that only counts then just looks so in the status).
    fn fd(
        &mut self,
        hash: u32,
        uses: Uses,
        probe: impl FnOnce() -> Result<(), super::bpf::LoadError>,
        load: impl FnOnce(hookgen::Maps<'_>) -> Result<OwnedFd, String>,
    ) -> Result<OwnedFd, String> {
        self.available(probe)?;
        if let Some(program) = self.hooks.get(&hash) {
            return program.fd.try_clone().map_err(|e| e.to_string());
        }
        if uses.learn && self.learn.is_none() {
            let map = Map::lru_hash(LEARN_MAP, LEARN_KEY_SIZE, LEARN_VALUE_SIZE, LEARN_MAP_SIZE)?;
            self.learn = Some(map);
        }
        if uses.routers6 && self.routers6.is_none() {
            let map = Map::lru_hash(
                ROUTERS6_MAP,
                ROUTERS6_SIZE,
                ROUTERS6_SIZE,
                ROUTERS6_MAP_SIZE,
            )?;
            self.routers6 = Some(map);
        }
        if uses.count && self.count.is_none() {
            let map = Map::percpu_hash(COUNT_MAP, COUNT_SIZE, COUNT_SIZE, COUNT_MAP_SIZE)?;
            self.count = Some(map);
        }
        if uses.storm && self.storm.is_none() {
            use super::storm::{STORM_KEY_SIZE, STORM_MAP, STORM_MAP_SIZE, STORM_VALUE_SIZE};
            let map = Map::lru_hash(STORM_MAP, STORM_KEY_SIZE, STORM_VALUE_SIZE, STORM_MAP_SIZE)?;
            self.storm = Some(map);
        }
        if uses.neigh && self.neigh.is_none() {
            self.neigh = Some([
                Map::lru_hash(NEIGH_MAP, NEIGH_KEY_SIZE, NEIGH_VALUE_SIZE, NEIGH_MAP_SIZE)?,
                Map::lru_hash(DHCP_MAP, DHCP_KEY_SIZE, DHCP_VALUE_SIZE, DHCP_MAP_SIZE)?,
                Map::percpu_array(DHCP_SCRATCH_MAP, DHCP_VALUE_SIZE, 1)?,
            ]);
        }
        let claims = if uses.claims {
            Some(super::spantree::claim_map()?)
        } else {
            None
        };
        let pacer = if uses.pacer {
            Some(super::pacer::kernel_maps()?)
        } else {
            None
        };
        let lane_maps = if uses.lanes {
            Some(super::lanes::kernel_maps()?)
        } else {
            None
        };
        let reseq_maps = if uses.reseq {
            Some(super::lanes::reseq::kernel_maps()?)
        } else {
            None
        };
        let relay_maps = if uses.relay {
            Some(super::relay_hook::kernel_maps()?)
        } else {
            None
        };
        let check_maps = if uses.check {
            Some(super::fwcheck_hook::check_maps()?)
        } else {
            None
        };
        let table_maps = if uses.table {
            Some(super::ctable::table_maps()?)
        } else {
            None
        };
        let header_maps = if uses.headers {
            Some(super::headers::header_maps()?)
        } else {
            None
        };
        let bundle_maps = if uses.bundle {
            Some(super::bundle::kernel_maps()?)
        } else {
            None
        };
        let limit_maps = if uses.limit {
            Some(super::limit::limit_maps()?)
        } else {
            None
        };
        let fd =
            load(hookgen::Maps {
                learn: self.learn.as_ref().filter(|_| uses.learn).map(Map::fd),
                routers6: self
                    .routers6
                    .as_ref()
                    .filter(|_| uses.routers6)
                    .map(Map::fd),
                count: self.count.as_ref().filter(|_| uses.count).map(Map::fd),
                storm: self.storm.as_ref().filter(|_| uses.storm).map(Map::fd),
                neigh: self.neigh.as_ref().filter(|_| uses.neigh).map(|[a, r, s]| {
                    hookgen::NeighMaps {
                        addresses: a.fd(),
                        requests: r.fd(),
                        scratch: s.fd(),
                    }
                }),
                claims: claims.as_ref().map(|m| m.fd()),
                pacer: pacer.as_ref().map(|m| m.fds()),
                lanes: lane_maps.as_ref().map(|m| m.fds()),
                reseq: reseq_maps.as_ref().map(|m| m.fds()),
                relay: relay_maps.as_ref().map(|m| m.fds()),
                check: check_maps.as_ref().map(|m| m.fds()),
                table: table_maps.as_ref().map(|m| m.fds()),
                headers: header_maps.as_ref().map(|m| m.fds()),
                bundle: bundle_maps.as_ref().map(|m| m.fds()),
                limit: limit_maps.as_ref().map(|m| m.fds()),
            })?;
        let id = match super::bpf::prog_id(fd.as_fd()) {
            Ok(id) => Some(id),
            Err(e) if uses.any() => return Err(e),
            Err(_) => None,
        };
        let own = fd.try_clone().map_err(|e| e.to_string())?;
        self.hooks.insert(hash, Program { fd, id });
        Ok(own)
    }

    /// Whether this kernel runs programs of wanderlan: found out before the
    /// first program (`probe`), its failure remembered, but for one of the
    /// moment (see [`Programs::fd`]).
    fn available(
        &mut self,
        probe: impl FnOnce() -> Result<(), super::bpf::LoadError>,
    ) -> Result<(), String> {
        if !self.probed {
            match probe() {
                Err(e) if e.transient() => return Err(e.message),
                Err(e) => {
                    self.unavailable.get_or_insert(e.message);
                }
                Ok(()) => {}
            }
            self.probed = true;
        }
        self.unavailable.clone().map_or(Ok(()), Err)
    }

    /// Whether the kernel takes the blocks of the pacer alone in a program
    /// of `direction` ([`HookSpec::measuring`], with the maps of this
    /// process): found out once, before the first program with them. Where
    /// it refuses them, or there are no maps, that program is refused as
    /// the verifier refuses one ([`Programs::refused_all`], why), and so
    /// the blocks leave every program at once
    /// ([`crate::datapath::hooks`]), not one program after the other (a
    /// round of the reconcile each). A failure of the moment is not
    /// remembered.
    fn measuring(&mut self, direction: Direction) -> Result<(), String> {
        let alone = HookSpec::measuring(direction);
        let hash = alone.hash();
        if let Some(why) = self.refused_all.get(&hash) {
            return Err(why.clone());
        }
        if self.measuring.contains(&direction) {
            return Ok(());
        }
        let loaded = match super::pacer::kernel_maps() {
            Err(e) => Err(super::bpf::LoadError::other(format!(
                "{}: {e}",
                super::pacer::NO_MAPS
            ))),
            Ok(maps) => hookgen::load(
                &alone,
                hookgen::Maps {
                    pacer: Some(maps.fds()),
                    ..hookgen::Maps::default()
                },
            )
            .map(drop),
        };
        match loaded {
            Ok(()) => {
                self.measuring.insert(direction);
                Ok(())
            }
            Err(e) if e.transient() => Err(e.message),
            Err(e) => {
                self.refused_all.insert(hash, e.message.clone());
                Err(e.message)
            }
        }
    }

    /// The ids of the programs this daemon loaded.
    fn ids(&self) -> BTreeSet<u32> {
        self.hooks.values().filter_map(|p| p.id).collect()
    }

    /// Reads the names a daemon before left (once).
    fn read_names(&mut self) {
        if !self.names_read {
            self.names_read = true;
            for (hash, name) in tcx::read_names(&tcx::names_file()) {
                self.names.entry(hash).or_insert(name);
            }
        }
    }

    /// The state of a program on a TCX link ([`tcx::Pinned`]): its hash
    /// from the name of its program, its name as this daemon knows it (else
    /// [`hook::short_name`]), whether this daemon loaded it.
    fn tcx_state(&self, pinned: &tcx::Pinned, ids: &BTreeSet<u32>) -> HookState {
        let hash = pinned
            .prog
            .as_ref()
            .and_then(|(_, name)| hook::parse_program_name(name))
            .filter(|(direction, _)| *direction == pinned.direction)
            .map(|(_, hash)| hash);
        let name = hash.map_or_else(String::new, |hash| {
            self.names
                .get(&hash)
                .cloned()
                .unwrap_or_else(|| hook::short_name(pinned.direction, hash))
        });
        HookState {
            hash,
            name,
            own: pinned.prog.as_ref().is_some_and(|(id, _)| ids.contains(id)),
            before: Vec::new(),
        }
    }

    /// The keepalives in the map younger than `timeout`, `now` the time of
    /// `CLOCK_MONOTONIC` in nanoseconds; the older ones are deleted (if that
    /// fails, the next read tries again). None without the map.
    fn learned(&self, now: u64, timeout: Duration) -> Result<Vec<Seen>, String> {
        let Some(map) = &self.learn else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        for (key, value) in map.entries()? {
            let (Some(key), Ok(at)) = (
                LearnKey::from_bytes(&key),
                <[u8; 8]>::try_from(value.as_slice()),
            ) else {
                continue;
            };
            let age = Duration::from_nanos(now.saturating_sub(u64::from_ne_bytes(at)));
            if age < timeout {
                out.push(Seen { key, age });
            } else {
                let _ = map.delete(&key.to_bytes());
            }
        }
        Ok(out)
    }

    /// The IPv6 routers in the map seen first less than `timeout` ago, `now`
    /// the time of `CLOCK_MONOTONIC` in nanoseconds. The older ones stay
    /// (the programs take them anew with the next advertisement; deleted
    /// here, one just taken anew could go). None without the map.
    fn routers6(&self, now: u64, timeout: Duration) -> Result<Vec<Router6>, String> {
        let Some(map) = &self.routers6 else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        for (key, value) in map.entries()? {
            let (Some((id, mac)), Ok(at)) =
                (router6_key(&key), <[u8; 8]>::try_from(value.as_slice()))
            else {
                continue;
            };
            // The share of a VLAN, under the broadcast MAC: no router, but
            // where it is used up, the VLAN takes no new one for now.
            if mac[0] & 1 != 0 {
                if let Some(age) = share_used_up(u64::from_ne_bytes(at), now, timeout) {
                    out.push(Router6 {
                        id,
                        mac: ROUTERS6_FULL,
                        age,
                    });
                }
                continue;
            }
            let age = Duration::from_nanos(now.saturating_sub(u64::from_ne_bytes(at)));
            if age < timeout {
                out.push(Router6 { id, mac, age });
            }
        }
        Ok(out)
    }

    /// The addresses of the devices in the map younger than `timeout`, and
    /// their DHCP requests, `now` the time of `CLOCK_MONOTONIC` in
    /// nanoseconds; the older addresses are deleted (if that fails, the next
    /// read tries again). None without the maps.
    fn devices(&self, now: u64, timeout: Duration) -> Result<Devices, String> {
        let Some([addresses, requests, _]) = &self.neigh else {
            return Ok(Devices::default());
        };
        let mut out = Devices::default();
        for (key, value) in addresses.entries()? {
            let Some(n) = Neighbour::from_entry(&key, &value, now) else {
                continue;
            };
            if n.age < timeout {
                out.neighbours.push(n);
            } else {
                let _ = addresses.delete(&key);
            }
        }
        out.requests = requests
            .entries()?
            .iter()
            .filter_map(|(key, value)| DhcpRequest::from_entry(key, value, now))
            .collect();
        Ok(out)
    }

    /// What the programs counted, by interface and what, summed over the
    /// CPUs. None without the map.
    fn counts(&self) -> Result<BTreeMap<(u32, Count), u64>, String> {
        let Some(map) = &self.count else {
            return Ok(BTreeMap::new());
        };
        let mut out = BTreeMap::new();
        for (key, values) in map.entries()? {
            let Some(key) = count_key(&key) else {
                continue;
            };
            let sum = values
                .chunks(8)
                .filter_map(|v| <[u8; 8]>::try_from(v).ok())
                .map(u64::from_ne_bytes)
                .fold(0, u64::saturating_add);
            out.insert(key, sum);
        }
        Ok(out)
    }

    /// The counters of the interfaces not in `keep` go (if that fails, the
    /// next time).
    fn prune_counts(&self, keep: &BTreeSet<u32>) {
        let Some(map) = &self.count else {
            return;
        };
        for (key, _) in map.entries().unwrap_or_default() {
            if count_key(&key).is_none_or(|(index, _)| !keep.contains(&index)) {
                let _ = map.delete(&key);
            }
        }
    }
}

/// Room in the maps of the bundling for the peers of `spec` on interface
/// `index`, before its program goes there ([`super::bundle`]).
fn bundle_room(index: u32, spec: &HookSpec) -> Result<(), String> {
    let peers: BTreeSet<_> = spec
        .bundle
        .iter()
        .flat_map(|b| b.peers.iter().map(|p| p.inner))
        .collect();
    let maps = if peers.is_empty() {
        match super::bundle::made_maps() {
            Some(maps) => maps,
            None => return Ok(()),
        }
    } else {
        super::bundle::kernel_maps()?
    };
    maps.prepare(index, spec.direction, &peers)
}

/// The interface and what of a key of the map of the counters (as the
/// program writes it: the interface in the low half of a u64 of the host,
/// what in the high).
fn count_key(bytes: &[u8]) -> Option<(u32, Count)> {
    let key = u64::from_ne_bytes(bytes.try_into().ok()?);
    let index = u32::try_from(key & 0xffff_ffff).ok()?;
    Some((index, Count::from_u32(u32::try_from(key >> 32).ok()?)?))
}

/// How long ago the time of a share of a VLAN (`value`, see
/// [`ROUTERS6_MAP`]) began, where the VLAN used it up within half of
/// `timeout` (the time of a share), `now` the time of `CLOCK_MONOTONIC` in
/// nanoseconds.
fn share_used_up(value: u64, now: u64, timeout: Duration) -> Option<Duration> {
    let began = Duration::from_nanos(now.saturating_sub(value & !0xffff));
    (value & 0xffff >= u64::from(ROUTERS6_PER_VLAN) && began < timeout / 2).then_some(began)
}

/// The breakout and the MAC address of a key of the map of the IPv6 routers
/// (`(id << 48) | MAC`, a u64 of the host).
fn router6_key(bytes: &[u8]) -> Option<(u16, [u8; 6])> {
    let key = u64::from_ne_bytes(bytes.try_into().ok()?);
    let id = u16::try_from(key >> 48).ok()?;
    let [_, _, mac @ ..] = key.to_be_bytes();
    Some((id, mac))
}

/// The time of `CLOCK_MONOTONIC` in nanoseconds (that of
/// `bpf_ktime_get_ns`).
#[allow(unsafe_code)]
pub(super) fn monotonic_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid timespec for the call to write into.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &raw mut ts) };
    if rc != 0 {
        return 0;
    }
    let secs = u64::try_from(ts.tv_sec).unwrap_or(0);
    let nanos = u64::try_from(ts.tv_nsec).unwrap_or(0);
    secs.saturating_mul(1_000_000_000).saturating_add(nanos)
}

impl Netlink {
    /// Sends a request and collects the replies, turning netlink errors into
    /// [`SysError`]s.
    pub(super) async fn tc_request(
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
        // A dump the kernel says was interrupted (its list changed
        // meanwhile) runs again, as in [`Netlink::run_dump`].
        let mut tries = 0;
        loop {
            tries += 1;
            let mut req = NetlinkMessage::from(msg.clone());
            req.header.flags = NLM_F_REQUEST | flags;
            let mut handle = self.handle().clone();
            let mut responses = handle.request(req).map_err(|e| SysError::new(op, e))?;
            let mut out = Vec::new();
            let mut interrupted = false;
            while let Some(resp) = responses.next().await {
                interrupted |= resp.header.flags & NLM_F_DUMP_INTR != 0;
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
            if !interrupted || flags & NLM_F_DUMP == 0 || tries >= super::netlink::DUMP_TRIES {
                return Ok(out);
            }
        }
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

    /// A descriptor of the program for `spec` (see [`Programs::fd`]), and
    /// the spec it was loaded for: where the kernel refuses the direct
    /// variant ([`Access::Direct`], [`super::bpf::LoadError::refused`]),
    /// the helper one instead (the reason in the log, once, and in
    /// [`TcOps::bpf_access`]; the next time at once). One refused in its
    /// helper variant too is remembered ([`TcOps::hooks_refused`]). A
    /// failure of the moment (no memory) is an error: tried again the next
    /// time.
    fn program(&self, spec: &HookSpec) -> Result<(OwnedFd, HookSpec), String> {
        let hash = spec.hash();
        let mut programs = self.programs();
        let direct = spec.access == Access::Direct;
        // The blocks of the pacer alone first (where the kernel runs
        // programs at all): refused, or without maps, they are refused in
        // this one too.
        if spec.pacer {
            programs.available(super::bpf::probe)?;
            programs.measuring(spec.direction)?;
        }
        if !(direct && programs.refused.contains_key(&hash)) {
            let mut refused = None;
            let mut helper_refused = false;
            let fd = programs.fd(hash, Uses::of(spec), super::bpf::probe, |maps| {
                hookgen::load(spec, maps).map_err(|e| {
                    if direct && e.refused() {
                        refused = Some(e.message.clone());
                    }
                    helper_refused = !direct && e.refused();
                    e.message
                })
            });
            let why = match (fd, refused) {
                (Ok(fd), _) => {
                    programs.names.insert(hash, spec.name());
                    return Ok((fd, spec.clone()));
                }
                (Err(e), None) => {
                    if helper_refused {
                        programs.refused_all.insert(hash, e.clone());
                    }
                    return Err(e);
                }
                (Err(_), Some(why)) => why,
            };
            let what = format!("{} frames, {}", spec.direction.frames(), spec.describe());
            tracing::warn!(
                "The kernel refused the BPF program for {what} that reads and writes them directly ({why}); it gets the one with helpers"
            );
            programs.refused.insert(hash, format!("{what}: {why}"));
        }
        let helper = HookSpec {
            access: Access::Helper,
            ..spec.clone()
        };
        let helper_hash = helper.hash();
        let mut refused = false;
        let fd = programs.fd(helper_hash, Uses::of(&helper), super::bpf::probe, |maps| {
            hookgen::load(&helper, maps).map_err(|e| {
                refused = e.refused();
                e.message
            })
        });
        if refused && let Err(e) = &fd {
            programs.refused_all.insert(helper_hash, e.clone());
        }
        let fd = fd?;
        programs.names.insert(helper_hash, helper.name());
        Ok((fd, helper))
    }

    /// The keepalives the programs of the uplinks saw within
    /// [`ENDPOINT_TIMEOUT_SECS`] (see [`super::nft_ip::LearnOps::learned`]).
    pub(super) fn learned(&self) -> SysResult<Vec<Seen>> {
        let timeout = Duration::from_secs(ENDPOINT_TIMEOUT_SECS.into());
        self.programs()
            .learned(monotonic_ns(), timeout)
            .map_err(|e| SysError::new(format!("read the BPF map {LEARN_MAP}"), e))
    }

    /// The name of the program of wanderlan on interface `index` in
    /// `direction` (`None`: none there), for the status: only read, the
    /// programs this daemon holds stay as they are (unlike
    /// [`TcOps::tc_state`], which runs with the reconciliation alone).
    pub async fn hook_name(&self, index: u32, direction: Direction) -> SysResult<Option<String>> {
        Ok(self
            .hook_state(index, direction)
            .await?
            .filter(|h| hook::parse_name(&h.name).is_some())
            .map(|h| h.name))
    }

    /// The program of ours on interface `index` in `direction`, as
    /// [`TcOps::tc_state`] tells it (also whether this daemon put it there:
    /// then it counts into the map of this daemon), only read (see
    /// [`Netlink::hook_name`]).
    pub async fn hook_state(
        &self,
        index: u32,
        direction: Direction,
    ) -> SysResult<Option<HookState>> {
        // (On TCX it runs before any filter.)
        if let Some(pinned) = tcx::pinned_one(&tcx::dir(), index, direction) {
            let mut programs = self.programs();
            programs.read_names();
            return Ok(Some(programs.tcx_state(&pinned, &programs.ids())));
        }
        self.hook_filter(index, direction).await
    }

    /// The programs of wanderlan on the interfaces, for the status: by
    /// interface index and direction, on TCX (true) or a filter, and what
    /// they are, with what of other software runs before them
    /// ([`HookState::before`]). Only read (stale pins stay for the
    /// reconcile): the filters of the interfaces where the reconcile found
    /// something of ours, of all where it reads them all next ([`TcScan`]).
    pub async fn programs_in_place(&self) -> SysResult<Vec<(u32, Direction, bool, HookState)>> {
        let mut out = Vec::new();
        let pinned = tcx::pinned(&tcx::dir(), false)
            .map_err(|e| SysError::new("read the TCX links of wanderlan", e))?;
        let read = {
            let mut programs = self.programs();
            programs.read_names();
            let ids = programs.ids();
            for p in &pinned {
                out.push((p.index, p.direction, true, programs.tcx_state(p, &ids)));
            }
            let scan = &programs.scan;
            (!scan.full_due(Instant::now())).then(|| scan.ours.clone())
        };
        for (p, (.., state)) in pinned.iter().zip(&mut out) {
            state.before = tcx_before(p.index, p.direction, Some(p.link.id), true);
        }
        let qdiscs = self
            .tc_request(
                "list qdiscs",
                RouteNetlinkMessage::GetQueueDiscipline(TcMessage::default()),
                NLM_F_DUMP,
            )
            .await?;
        for q in qdiscs.iter().filter(|q| kind(q) == Some("clsact")) {
            let Ok(index) = u32::try_from(q.header.index) else {
                continue;
            };
            if read.as_ref().is_some_and(|read| !read.contains(&index)) {
                continue;
            }
            for direction in [Direction::Ingress, Direction::Egress] {
                let filters = listed(self.dump_filters(index, direction).await?);
                let ids = self.programs().ids();
                if let Some(mut state) = filters
                    .iter()
                    .filter(|f| place(f) == (HOOK_PRIO, HOOK_HANDLE))
                    .find_map(|f| hook_state(f, direction, &ids))
                {
                    let link = pinned
                        .iter()
                        .find(|p| (p.index, p.direction) == (index, direction))
                        .map(|p| p.link.id);
                    state.before = tcx_before(index, direction, link, false);
                    state.before.extend(filters_before(&filters, direction));
                    out.push((index, direction, false, state));
                }
            }
        }
        Ok(out)
    }

    /// The program of ours on a filter of interface `index` in `direction`
    /// (not on TCX).
    async fn hook_filter(&self, index: u32, direction: Direction) -> SysResult<Option<HookState>> {
        let filters = self.dump_filters(index, direction).await?;
        let ids = self.programs().ids();
        Ok(filters
            .iter()
            .filter(|f| place(f) == (HOOK_PRIO, HOOK_HANDLE))
            .find_map(|f| hook_state(f, direction, &ids)))
    }

    /// The IPv6 routers the programs of the breakouts learned that still
    /// count (see [`super::breakout::BreakoutOps::routers6`]).
    pub(super) fn routers6(&self) -> SysResult<Vec<Router6>> {
        let timeout = Duration::from_secs(ROUTERS6_TIMEOUT_SECS);
        self.programs()
            .routers6(monotonic_ns(), timeout)
            .map_err(|e| SysError::new(format!("read the BPF map {ROUTERS6_MAP}"), e))
    }

    /// Puts a BPF filter (`fd`, named `name`) at `prio`/`handle` in a
    /// direction of interface `index`, replacing one there. (The kernel
    /// looks the descriptor up when it gets the request: the caller keeps it
    /// open until this is done.)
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

    /// Removes the counter of a speed test from interface `index` (one
    /// that is gone, also with its interface, is no error).
    pub(super) async fn del_speed(&self, index: u32) -> SysResult<()> {
        let op = "remove the counter of a speed test";
        let place = (SPEED_PRIO, SPEED_HANDLE);
        match self.del_bpf(op, index, Direction::Ingress, place).await {
            Err(e) if matches!(errno(&e), Some(ENOENT | ENODEV)) => Ok(()),
            other => other,
        }
    }

    /// The filters of interface `index` in `direction`: their place
    /// (priority, handle) and the name of a BPF filter.
    pub(super) async fn filters(
        &self,
        index: u32,
        direction: Direction,
    ) -> SysResult<Vec<((u16, u32), Option<String>)>> {
        Ok(self
            .dump_filters(index, direction)
            .await?
            .iter()
            .filter(|f| kind(f).is_some() && f.header.handle != TcHandle::UNSPEC)
            .map(|f| {
                let place = ((f.header.info >> 16) as u16, u32::from(f.header.handle));
                let name = bpf_name(f).map(|n| n.trim_end_matches('\0').to_string());
                (place, name)
            })
            .collect())
    }
}

fn kind(msg: &TcMessage) -> Option<&str> {
    msg.attributes.iter().find_map(|a| match a {
        TcAttribute::Kind(k) => Some(k.as_str()),
        _ => None,
    })
}

/// The id of the program of a BPF filter.
fn bpf_id(msg: &TcMessage) -> Option<u32> {
    msg.attributes.iter().find_map(|a| match a {
        TcAttribute::Options(opts) => opts.iter().find_map(|o| match o {
            TcOption::Bpf(TcFilterBpfOption::ProgId(id)) => Some(*id),
            _ => None,
        }),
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

/// The program of ours a filter in the place of the programs is
/// ([`hook::parse_name`]; also the VLAN filter of an older version, replaced
/// in place), `None` for a filter of someone else. `ids`: the programs this
/// daemon loaded.
fn hook_state(f: &TcMessage, direction: Direction, ids: &BTreeSet<u32>) -> Option<HookState> {
    let name = bpf_name(f)?;
    let own = bpf_id(f).is_some_and(|id| ids.contains(&id));
    if let Some(parsed) = hook::parse_name(name) {
        // (Another direction than its name says: ours all the same,
        // replaced.)
        let hash = (parsed.direction == direction).then_some(parsed.hash);
        return Some(HookState {
            hash,
            name: name.trim_end_matches('\0').to_string(),
            own,
            before: Vec::new(),
        });
    }
    vlan::parse_name(name).map(|_| HookState {
        hash: None,
        name: name.trim_end_matches('\0').to_string(),
        own: false,
        before: Vec::new(),
    })
}

/// The priority and handle of a filter.
fn place(f: &TcMessage) -> (u16, u32) {
    ((f.header.info >> 16) as u16, u32::from(f.header.handle))
}

/// The filters of a dump, each once: a priority is reported once on its
/// own (handle 0, no options), then every filter in it with its handle.
fn listed(filters: Vec<TcMessage>) -> Vec<TcMessage> {
    let mut seen = BTreeSet::new();
    filters
        .into_iter()
        .filter(|f| kind(f).is_some() && f.header.handle != TcHandle::UNSPEC)
        .filter(|f| seen.insert(place(f)))
        .collect()
}

/// What a filter on a clsact qdisc is to wanderlan ([`classify`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Found {
    /// A flower rule of an older version, by its cookie (the oldest had a
    /// priority per VLAN: from VLAN 512 on at or after the place of the
    /// programs).
    OldRule(TcRule),
    /// In the place of the programs: ours, the VLAN filter of an older
    /// version (replaced in place), or a filter of someone else (never
    /// touched; [`hook_state`] tells them apart).
    Place,
    /// The filter of an older version that splits packets.
    OldFrag,
    /// A filter of the switch check.
    Switch(SwitchFilter),
    /// The counter of a speed test.
    Speed,
    /// A filter of someone else.
    Other,
}

/// What the filter `f` of `direction` is.
fn classify(f: &TcMessage, direction: Direction) -> Found {
    let (prio, handle) = place(f);
    let name = bpf_name(f);
    if let Some(rule) = cookie(f).and_then(TcRule::from_cookie)
        && rule.direction == direction
        && (prio == rule.prio() || prio == rule.legacy_prio())
    {
        return Found::OldRule(rule);
    }
    if (prio, handle) == (HOOK_PRIO, HOOK_HANDLE) {
        return Found::Place;
    }
    if direction == Direction::Egress
        && (prio, handle) == (FRAG_PRIO, FRAG_HANDLE)
        && name.and_then(frag::limit_of).is_some()
    {
        return Found::OldFrag;
    }
    if direction == Direction::Ingress
        && prio == SWITCH_PRIO
        && let Some(filter) = name.and_then(|n| SwitchFilter::of(handle, n))
    {
        return Found::Switch(filter);
    }
    if direction == Direction::Ingress
        && (prio, handle) == (SPEED_PRIO, SPEED_HANDLE)
        && name.is_some_and(speed::is_name)
    {
        return Found::Speed;
    }
    Found::Other
}

/// The filters of someone else among `filters` (of `direction`) that run
/// before the place of the programs, at a lower priority, by name and
/// priority ([`HookState::before`]): not those of wanderlan there (the
/// short-lived ones of a speed test and the switch check, what older
/// versions left).
fn filters_before(filters: &[TcMessage], direction: Direction) -> Vec<String> {
    let mut before: Vec<&TcMessage> = filters
        .iter()
        .filter(|f| place(f).0 < HOOK_PRIO && classify(f, direction) == Found::Other)
        .collect();
    before.sort_by_key(|f| place(f));
    before
        .into_iter()
        .map(|f| {
            let prio = place(f).0;
            match bpf_name(f).map(|n| n.trim_end_matches('\0')) {
                Some(name) if !name.is_empty() => format!("{name} (tc pref {prio})"),
                _ => format!("{} (tc pref {prio})", kind(f).unwrap_or("filter")),
            }
        })
        .collect()
}

/// The TCX programs of other software on interface `index` in `direction`
/// that run before the program of ours there ([`HookState::before`]), in
/// the order they run: those before its link `link` where it is on TCX
/// (`on_tcx`), else all of them (they run before every filter of tc) but
/// the link `link` (ours on TCX while a program moves). Not the small
/// programs this process puts there for a while (the counter of a speed
/// test, the switch check). None where the kernel has no TCX.
fn tcx_before(index: u32, direction: Direction, link: Option<u32>, on_tcx: bool) -> Vec<String> {
    let Ok((progs, links)) = tcx::query(index, direction) else {
        return Vec::new();
    };
    let end = if on_tcx {
        match link.and_then(|link| links.iter().position(|l| *l == link)) {
            Some(at) => at,
            None => return Vec::new(),
        }
    } else {
        progs.len()
    };
    progs
        .iter()
        .zip(&links)
        .take(end)
        .filter(|&(&prog, &l)| {
            Some(l) != link && !speed::is_live(prog) && !switch_check::is_live(prog)
        })
        .map(|(prog, _)| format!("TCX program {prog}"))
        .collect()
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

impl Netlink {
    /// [`TcOps::tc_state`] (`wanted`: `None`), [`TcOps::tc_state_in`] (the
    /// filters of the interfaces [`TcScan`] says).
    async fn tc_state_of(&self, wanted: Option<&BTreeSet<u32>>) -> SysResult<BTreeMap<u32, IfTc>> {
        let qdiscs = self
            .tc_request(
                "list qdiscs",
                RouteNetlinkMessage::GetQueueDiscipline(TcMessage::default()),
                NLM_F_DUMP,
            )
            .await?;
        // The programs this daemon loaded (those of a daemon before are
        // adopted, see the module doc).
        let ids = self.programs().ids();
        let now = Instant::now();
        let read = self.programs().scan.reading(now, wanted);
        let mut clsact = BTreeSet::new();
        let mut out = BTreeMap::new();
        for q in &qdiscs {
            let Ok(index) = u32::try_from(q.header.index) else {
                continue;
            };
            // A classic ingress qdisc (SQM with an IFB, policing, the
            // bandwidth plugin of a container network) has the handle of
            // clsact: none can be added, nothing of ours can be there.
            if kind(q) == Some("ingress") {
                let state = IfTc {
                    ingress_qdisc: true,
                    taken: [Direction::Ingress, Direction::Egress].into(),
                    ..IfTc::default()
                };
                out.insert(index, state);
                continue;
            }
            if kind(q) != Some("clsact") {
                continue;
            }
            clsact.insert(index);
            // (Not read: left out, not one with an empty qdisc.)
            if read.as_ref().is_some_and(|read| !read.contains(&index)) {
                continue;
            }
            let mut state = IfTc {
                clsact: true,
                added: super::clsact::added(index),
                ..IfTc::default()
            };
            for direction in [Direction::Ingress, Direction::Egress] {
                let filters = listed(self.dump_filters(index, direction).await?);
                for f in &filters {
                    match classify(f, direction) {
                        Found::OldRule(rule) if place(f).0 < HOOK_PRIO => state.old.push(rule),
                        Found::OldRule(rule) => state.old_late.push(rule),
                        Found::Place => match hook_state(f, direction, &ids) {
                            Some(mut hook) => {
                                hook.before = filters_before(&filters, direction);
                                state.hooks.insert(direction, hook);
                            }
                            None => {
                                state.taken.insert(direction);
                            }
                        },
                        Found::OldFrag => state.old_frag = true,
                        // A filter of the switch check: held here (left
                        // alone, it keeps the qdisc as a filter of someone
                        // else would; the teardown removes it), or one a
                        // daemon before left.
                        Found::Switch(filter) => {
                            if bpf_id(f).is_some_and(switch_check::is_live) {
                                state.foreign += 1;
                                state.held_switch.insert(filter);
                            } else {
                                state.old_switch.insert(filter);
                            }
                        }
                        // The counter of a speed test: of one running here
                        // (left alone, it keeps the qdisc as a filter of
                        // someone else would), or one a daemon stopped
                        // during a test left.
                        Found::Speed => {
                            if bpf_id(f).is_some_and(speed::is_live) {
                                state.foreign += 1;
                            } else {
                                state.old_speed = true;
                            }
                        }
                        Found::Other => state.foreign += 1,
                    }
                }
            }
            out.insert(index, state);
        }
        let full = read.is_none().then_some(now);
        self.programs().scan.found(full, &clsact, &out);
        // (Those gone leave the record of the qdiscs wanderlan added.)
        super::clsact::keep_only(&clsact);
        // The programs on TCX links, by their pins (those of interfaces that
        // are gone, or of an index another interface has now, go).
        let pinned = tcx::pinned(&tcx::dir(), true)
            .map_err(|e| SysError::new("read the TCX links of wanderlan", e))?;
        {
            let mut programs = self.programs();
            programs.read_names();
            for p in &pinned {
                let mut state = programs.tcx_state(p, &ids);
                state.before = tcx_before(p.index, p.direction, Some(p.link.id), true);
                out.entry(p.index)
                    .or_default()
                    .tcx
                    .insert(p.direction, state);
            }
        }
        // A TCX program runs before every filter of tc on its hook.
        for (index, tc) in &mut out {
            for (direction, hook) in &mut tc.hooks {
                let link = pinned
                    .iter()
                    .find(|p| (p.index, p.direction) == (*index, *direction))
                    .map(|p| p.link.id);
                let mut before = tcx_before(*index, *direction, link, false);
                before.append(&mut hook.before);
                hook.before = before;
            }
        }
        // A program no filter or link uses any more is released (a filter
        // and a link keep their own reference; one wanted again is loaded
        // again).
        let used: BTreeSet<u32> = out
            .values()
            .flat_map(|t| {
                t.hooks
                    .values()
                    .chain(t.tcx.values())
                    .filter_map(|h| h.hash)
            })
            .collect();
        {
            let mut programs = self.programs();
            programs.hooks.retain(|hash, _| used.contains(hash));
            programs.names.retain(|hash, _| used.contains(hash));
        }
        // The counters go with the last program of this daemon on their
        // interface (one made anew has another index).
        let counting: BTreeSet<u32> = out
            .iter()
            .filter(|(_, t)| t.hooks.values().chain(t.tcx.values()).any(|h| h.own))
            .map(|(index, _)| *index)
            .collect();
        self.programs().prune_counts(&counting);
        if let Some(maps) = super::bundle::made_maps() {
            maps.prune(&counting);
        }
        Ok(out)
    }
}

impl TcOps for Netlink {
    async fn tc_state(&self) -> SysResult<BTreeMap<u32, IfTc>> {
        self.tc_state_of(None).await
    }

    async fn tc_state_in(&self, wanted: &BTreeSet<u32>) -> SysResult<BTreeMap<u32, IfTc>> {
        self.tc_state_of(Some(wanted)).await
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
        // (NLM_F_EXCL: there was none, it is wanderlan's.)
        if result.is_ok() {
            super::clsact::note_added(index);
        }
        result.map(drop)
    }

    async fn del_clsact(&self, index: u32) -> SysResult<()> {
        let mut msg = header(index, CLSACT_HANDLE, TC_H_CLSACT, 0)?;
        msg.attributes.push(TcAttribute::Kind("clsact".into()));
        let result = self
            .tc_request(
                "remove clsact qdisc",
                RouteNetlinkMessage::DelQueueDiscipline(msg),
                NLM_F_ACK,
            )
            .await;
        if result.as_ref().is_ok() || result.as_ref().is_err_and(|e| errno(e) == Some(ENOENT)) {
            super::clsact::note_removed(index);
        }
        result.map(drop)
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

    fn load_hook(&self, spec: &HookSpec) -> SysResult<()> {
        let op = format!(
            "put the BPF program for {} frames in place",
            spec.direction.frames()
        );
        // (Kept loaded for the change that puts it in place.)
        self.program(spec)
            .map(drop)
            .map_err(|e| SysError::new(op, e))
    }

    async fn set_hook(&self, index: u32, spec: &HookSpec) -> SysResult<()> {
        let op = format!(
            "put the BPF program for {} frames in place",
            spec.direction.frames()
        );
        // (Held until the kernel has it, see [`Programs::fd`].)
        let (program, loaded) = self.program(spec).map_err(|e| SysError::new(&op, e))?;
        let fd = u32::try_from(program.as_raw_fd()).map_err(|e| SysError::new(&op, e))?;
        bundle_room(index, spec).map_err(|e| SysError::new(&op, e))?;
        self.set_bpf(
            &op,
            index,
            spec.direction,
            (HOOK_PRIO, HOOK_HANDLE),
            fd,
            loaded.name(),
        )
        .await
    }

    async fn del_hook(&self, index: u32, direction: Direction) -> SysResult<()> {
        let op = format!("remove the BPF program for {} frames", direction.frames());
        self.del_bpf(&op, index, direction, (HOOK_PRIO, HOOK_HANDLE))
            .await
    }

    async fn set_tcx_hook(&self, index: u32, spec: &HookSpec) -> SysResult<()> {
        let op = format!(
            "put the BPF program for {} frames in place (TCX)",
            spec.direction.frames()
        );
        let (fd, _) = self.program(spec).map_err(|e| SysError::new(&op, e))?;
        bundle_room(index, spec).map_err(|e| SysError::new(&op, e))?;
        let result = tcx::set(&tcx::dir(), index, spec.direction, fd.as_fd());
        match result {
            Ok(()) => {
                // What it does, for a daemon that starts while it is there.
                let names = self.programs().names.clone();
                tcx::write_names(&tcx::names_file(), &names);
                Ok(())
            }
            // (The interface went away meanwhile: no failure of TCX.)
            Err(e) if tcx::gone(&e) => Err(SysError::new(&op, e)),
            Err(e) => {
                tcx::failed(&format!("{op} on interface {index}: {e}"));
                Err(SysError::new(&op, e))
            }
        }
    }

    async fn del_tcx_hook(&self, index: u32, direction: Direction) -> SysResult<()> {
        let op = format!(
            "remove the BPF program for {} frames (TCX)",
            direction.frames()
        );
        tcx::remove(&tcx::dir(), index, direction).map_err(|e| SysError::new(op, e))
    }

    fn tcx(&self) -> bool {
        tcx::on()
    }

    fn bpf_attach(&self) -> Option<crate::api::BpfAttach> {
        tcx::decided()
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

    async fn del_old_speed(&self, index: u32) -> SysResult<()> {
        self.del_speed(index).await
    }

    async fn del_switch(&self, index: u32, filter: SwitchFilter) -> SysResult<()> {
        Netlink::del_switch(self, index, filter).await
    }

    fn bpf_unavailable(&self) -> Option<String> {
        self.programs().unavailable.clone()
    }

    fn bpf_access(&self) -> Option<crate::api::BpfAccess> {
        let mut access = super::caps::decided()?.clone();
        access.fallbacks = self.programs().refused.values().cloned().collect();
        Some(access)
    }

    fn direct_refused(&self) -> BTreeSet<u32> {
        self.programs().refused.keys().copied().collect()
    }

    fn hooks_refused(&self) -> BTreeMap<u32, String> {
        self.programs().refused_all.clone()
    }

    async fn hook_counts(&self) -> SysResult<BTreeMap<(u32, Count), u64>> {
        self.programs()
            .counts()
            .map_err(|e| SysError::new(format!("read the BPF map {COUNT_MAP}"), e))
    }

    fn devices(&self) -> SysResult<Devices> {
        let timeout = Duration::from_secs(NEIGH_TIMEOUT_SECS);
        self.programs()
            .devices(monotonic_ns(), timeout)
            .map_err(|e| SysError::new(format!("read the BPF maps {NEIGH_MAP} and {DHCP_MAP}"), e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::tc::TC_PRIO_BASE;

    /// The share of a VLAN counts as used up while its time runs and it
    /// learned as many new routers as a VLAN may.
    #[test]
    fn a_share_used_up_is_told() {
        let timeout = Duration::from_secs(ROUTERS6_TIMEOUT_SECS);
        let began = 1u64 << 44;
        let full = began | u64::from(ROUTERS6_PER_VLAN);
        let minute = 60_000_000_000;
        assert_eq!(
            share_used_up(full, began + minute, timeout),
            Some(Duration::from_secs(60))
        );
        assert_eq!(share_used_up(full - 1, began + minute, timeout), None);
        let later = began + timeout.as_secs() / 2 * 1_000_000_000;
        assert_eq!(share_used_up(full, later, timeout), None);
    }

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

    #[test]
    fn the_keys_of_the_map_read_back() {
        let source = "203.0.113.7:40001".parse().unwrap();
        let key = LearnKey::new(source, 51822, 0x12_3456);
        assert_eq!(LearnKey::from_bytes(&key.to_bytes()), Some(key));
        // An IPv4 source mapped, read back as IPv4.
        assert_eq!(key.source(), source);
        assert_eq!(key.port(), 51822);
        // A key of the layout of 1.1.x (12 bytes) is none.
        assert_eq!(LearnKey::from_bytes(&[0; 12]), None);
        // As the kernel has the struct (repr(C), no padding).
        let mut mapped = [0; 16];
        mapped[10..].copy_from_slice(&[0xff, 0xff, 203, 0, 113, 7]);
        assert_eq!(key.saddr, mapped);
        assert_eq!(&key.to_bytes()[16..20], &[0x9c, 0x41, 0xca, 0x6e]);
        assert_eq!(&key.to_bytes()[20..], &0x12_3456_u32.to_ne_bytes());
        assert_eq!(LEARN_KEY_SIZE, 24);
        let v6 = "[2001:db8::7]:40001".parse().unwrap();
        let key = LearnKey::new(v6, 51822, 7);
        assert_eq!(key.source(), v6);
        assert_eq!(key.saddr[..4], [0x20, 0x01, 0x0d, 0xb8]);
        assert!(monotonic_ns() > 0);
        // A router of the breakout 4106 (VLAN 10 of the second segment), the
        // MAC address in the low 48 bits as read from the frame.
        let key: u64 = (4106 << 48) | 0x0011_2233_4455;
        assert_eq!(
            router6_key(&key.to_ne_bytes()),
            Some((4106, [0x00, 0x11, 0x22, 0x33, 0x44, 0x55]))
        );
        assert_eq!(router6_key(&[0; 4]), None);
        // A counter as the program writes its key (`hookgen::count`): the
        // interface in the low half, what in the high.
        let key: u64 = (2 << 32) | 7;
        assert_eq!(
            count_key(&key.to_ne_bytes()),
            Some((7, Count::PacketTooBig))
        );
        assert_eq!(
            count_key(&((9_u64 << 32) | 7).to_ne_bytes()),
            Some((7, Count::TableMiss))
        );
        assert_eq!(
            count_key(&((10_u64 << 32) | 7).to_ne_bytes()),
            Some((7, Count::Detoured))
        );
        assert_eq!(
            count_key(&((12_u64 << 32) | 7).to_ne_bytes()),
            Some((7, Count::BundleLost))
        );
        assert_eq!(
            count_key(&((13_u64 << 32) | 7).to_ne_bytes()),
            Some((7, Count::HeadersRefused))
        );
        assert_eq!(
            count_key(&((14_u64 << 32) | 7).to_ne_bytes()),
            Some((7, Count::HeadersFailed))
        );
        assert_eq!(
            count_key(&((15_u64 << 32) | 7).to_ne_bytes()),
            Some((7, Count::Flood))
        );
        assert_eq!(
            count_key(&((16_u64 << 32) | 7).to_ne_bytes()),
            Some((7, Count::HopDrop))
        );
        assert_eq!(
            count_key(&((17_u64 << 32) | 7).to_ne_bytes()),
            Some((7, Count::HopSeen))
        );
        assert_eq!(count_key(&((18_u64 << 32) | 7).to_ne_bytes()), None);
        // No two of them share a number.
        let all: BTreeSet<Count> = (0..256_u64)
            .filter_map(|n| count_key(&((n << 32) | 7).to_ne_bytes()))
            .map(|(_, count)| count)
            .collect();
        assert_eq!(all.len(), 17);
    }

    /// A reconcile reads the filters of every interface now and then, else
    /// those it asks for and those where something of ours is, until it is
    /// gone.
    #[test]
    fn the_filters_of_other_interfaces_are_read_now_and_then() {
        let mut scan = TcScan::default();
        let t = Instant::now();
        let wanted: BTreeSet<u32> = [2, 3].into();
        assert_eq!(scan.reading(t, Some(&wanted)), None, "the first time: all");
        // A filter of an older version on 2 (asked for) and on 7 (a trunk
        // port before), on 9 a filter of someone else.
        let ours = IfTc {
            clsact: true,
            old_frag: true,
            ..IfTc::default()
        };
        let theirs = IfTc {
            clsact: true,
            foreign: 1,
            ..IfTc::default()
        };
        let mut clsact: BTreeSet<u32> = [2, 7, 9].into();
        scan.found(
            Some(t),
            &clsact,
            &[(2, ours.clone()), (7, ours), (9, theirs.clone())].into(),
        );
        let later = t + Duration::from_secs(60);
        assert_eq!(scan.reading(later, Some(&wanted)), Some([2, 3, 7].into()));
        // Removed from 7: only those asked for; 2 is gone with its qdisc.
        scan.found(None, &clsact, &[(7, theirs)].into());
        clsact.remove(&2);
        scan.found(None, &clsact, &BTreeMap::new());
        assert_eq!(scan.reading(later, Some(&wanted)), Some(wanted.clone()));
        // All are read where all are asked for (the teardown), and ten
        // minutes after the last time.
        assert_eq!(scan.reading(later, None), None);
        let again = t + FULL_SCAN;
        assert_eq!(scan.reading(again, Some(&wanted)), None);
        scan.found(Some(again), &clsact, &BTreeMap::new());
        assert!(scan.reading(again, Some(&wanted)).is_some());
    }

    /// A program the verifier refuses is an error of its own, loaded again
    /// the next time; only the probe says that the kernel runs none.
    #[test]
    fn a_refused_program_is_not_a_kernel_without_programs() {
        let fd = |_: hookgen::Maps<'_>| -> Result<OwnedFd, String> {
            Ok(std::fs::File::open("/dev/null").unwrap().into())
        };
        let none = Uses::default();
        let mut programs = Programs::default();
        let refused = programs.fd(
            1,
            none,
            || Ok(()),
            |_| Err("refused by the verifier".into()),
        );
        assert_eq!(refused.map(drop), Err("refused by the verifier".into()));
        assert_eq!(programs.unavailable, None);
        assert!(programs.fd(2, none, || panic!("probed again"), fd).is_ok());
        assert!(
            programs.fd(1, none, || panic!("probed again"), fd).is_ok(),
            "loaded again"
        );

        let mut without = Programs::default();
        let no = || Err(crate::sys::bpf::LoadError::other("no BPF".into()));
        let all = Uses {
            learn: true,
            routers6: true,
            count: true,
            storm: true,
            neigh: true,
            claims: false,
            pacer: true,
            lanes: true,
            reseq: true,
            relay: true,
            check: true,
            table: true,
            headers: true,
            bundle: true,
            limit: true,
        };
        assert_eq!(
            without.fd(1, all, no, |_| panic!("loaded")).map(drop),
            Err("no BPF".into())
        );
        assert_eq!(
            without
                .fd(2, none, || panic!("probed again"), |_| panic!("loaded"))
                .map(drop),
            Err("no BPF".into())
        );
        assert!(
            without.learn.is_none()
                && without.routers6.is_none()
                && without.count.is_none()
                && without.neigh.is_none(),
            "no map without BPF"
        );
        assert_eq!(without.unavailable.as_deref(), Some("no BPF"));

        // A failure of the moment (a signal while the verifier ran) is no
        // kernel without programs: probed again the next time.
        let mut busy = Programs::default();
        let eagain = || {
            Err(crate::sys::bpf::LoadError {
                errno: Some(libc::EAGAIN),
                message: "busy".into(),
            })
        };
        assert_eq!(
            busy.fd(1, none, eagain, |_| panic!("loaded")).map(drop),
            Err("busy".into())
        );
        assert_eq!(busy.unavailable, None);
        assert!(busy.fd(1, none, || Ok(()), fd).is_ok(), "probed again");
        assert!(busy.fd(2, none, || panic!("probed again"), fd).is_ok());
    }

    mod in_kernel {
        use super::*;
        use crate::sys::bpf::restricted_async;
        use crate::sys::{LinkUpdate, NetOps as _, detour};

        /// A veth pair, its first end with a clsact qdisc: the index of it.
        async fn veth(net: &Netlink, a: &str, b: &str) -> u32 {
            net.create_veth(a, b, [2, 0, 0, 0, 0, 1]).await.unwrap();
            let links = net.links().await.unwrap();
            let index = links.iter().find(|l| l.name == a).unwrap().index;
            let up = LinkUpdate {
                up: Some(true),
                ..LinkUpdate::default()
            };
            net.update_link(index, &up).await.unwrap();
            net.add_clsact(index).await.unwrap();
            index
        }

        fn splitting_at(limit: u16) -> HookSpec {
            HookSpec {
                frag: Some(limit),
                ..HookSpec::new(Direction::Egress)
            }
        }

        /// A read of the filters ([`TcOps::tc_state`]) closes the programs
        /// no filter uses: one that comes between the load of a program and
        /// its filter does not take it away (the change failed with "Bad
        /// file descriptor" now and then).
        #[test]
        #[ignore = "needs CAP_NET_ADMIN and CAP_BPF"]
        fn a_read_of_the_filters_takes_no_program_from_a_change() {
            restricted_async(|| async {
                let net = Netlink::connect().unwrap();
                let index = veth(&net, "wlrda", "wlrdb").await;
                let reads = tokio::spawn({
                    let net = net.clone();
                    async move {
                        loop {
                            net.tc_state().await.unwrap();
                        }
                    }
                });
                let failed: Vec<String> = {
                    let mut failed = Vec::new();
                    for n in 0..400u16 {
                        let spec = splitting_at(1000 + 8 * (n % 2));
                        if let Err(e) = net.set_hook(index, &spec).await {
                            failed.push(format!("{n}: {e}"));
                        }
                    }
                    failed
                };
                assert!(!reads.is_finished(), "they read all the time");
                reads.abort();
                assert!(
                    failed.is_empty(),
                    "{} of 400 changes failed, the first: {}",
                    failed.len(),
                    failed[0]
                );
                net.delete_link(index).await.unwrap();
            });
        }

        /// The watch of the detour runs beside the reconciliation: it leaves
        /// a program loaded that is still on its way into a filter. Where
        /// its own filter went it puts it back, on the qdisc that is there.
        #[test]
        #[ignore = "needs CAP_NET_ADMIN and CAP_BPF"]
        fn the_watch_of_the_detour_closes_no_program() {
            restricted_async(|| async {
                let net = Netlink::connect().unwrap();
                let _ = detour::remove(&net).await;
                let back = detour::ensure(&net).await.unwrap().detour.back;
                let spec = splitting_at(1000);
                net.load_hook(&spec).unwrap();
                detour::ensure(&net).await.unwrap();
                assert!(
                    net.programs().hooks.contains_key(&spec.hash()),
                    "still loaded"
                );
                let ingress = Direction::Ingress;
                let filters = net.filters(back, ingress).await.unwrap();
                assert_eq!(filters.len(), 1);
                net.del_bpf("remove it", back, ingress, filters[0].0)
                    .await
                    .unwrap();
                assert!(net.filters(back, ingress).await.unwrap().is_empty());
                detour::ensure(&net).await.unwrap();
                assert_eq!(net.filters(back, ingress).await.unwrap(), filters);
                detour::remove(&net).await.unwrap();
            });
        }
    }
}
