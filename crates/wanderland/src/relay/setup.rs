//! What the relay puts into the kernel for the network it serves, compared
//! with the kernel when that changes and every [`CHECK_EVERY`]:
//! - the path manager's limits, raised to those of [`relay::limits`] for the
//!   most subflows a leg has (never lowered), the settings of
//!   [`MptcpSysctl`] (its resend time of announcements lowered to 1 s, the
//!   kernel's detection of MPTCP blackholes off), and, while it is
//!   a lane server or still has joins there, its signal
//!   endpoints at the inner address and the ports of the subflows beside
//!   the first (the kernel listens there for joins and announces them on
//!   every MPTCP connection; before one is added, the sockets in TIME_WAIT
//!   there are cleared, which would keep the kernel from listening). As many
//!   as a leg of this box can have, from the start on and in one order
//!   ([`announced`]): an endpoint that goes takes the subflows of running
//!   legs with it;
//! - the rules by TCP port and the routes of the lane tables (`proto`
//!   [`relay::RT_PROTOCOL`]);
//! - its chains in the table `ip wanderlan` where that is there (the
//!   reconcile makes it), with the join guard rejecting the joins of the
//!   peers this box is the lane client of (dropping them where the kernel
//!   cannot reject), and nothing announced to a peer that it has no use for.
//!
//! What it adds to the path manager is in the record ([`super::RECORD`])
//! before it is added: the cleanup after a run removes it, and puts the
//! limits and settings back. Without a record the cleanup still removes
//! what can only be the relay's (the rules and routes of its protocol,
//! signal endpoints at an inner address and a lane port).
//!
//! Once put, the rules, the `unreachable` routes of the lane tables and
//! the guards stay while a leg's socket may still send ([`Setup::settle`])
//! or until the stop ([`Setup::remove`], after every split is reset): a
//! leg's socket that is still there never finds the way out of anything
//! but WireGuard. A peer that goes loses only its routes (its subflows
//! then are unreachable), no claim at all also the endpoints; once no
//! claim came for [`WITHDRAW_AFTER`] and no leg's socket is left (a reset,
//! the last tunnel with lanes gone), everything goes as at the stop, the
//! limits and the settings back, the record removed.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::time::Instant;
use tracing::{debug, warn};
use wanderlan_core::relay::{
    self, Guards, PORTS, RelayRoute, RelayRule, RouteTarget, SUBFLOWS_OLD,
};
use wanderlan_core::sys::mptcp_sysctl::MptcpSysctl;
use wanderlan_core::sys::netlink::Netlink;
use wanderlan_core::sys::netlink_mptcp::{FLAG_SIGNAL, PmLimits};
use wanderlan_core::sys::{NetOps as _, SysError, nft_ip};

use super::{NetInput, subflows};
use crate::logging::log_change;

/// How often the kernel is compared with what the relay wants while that
/// does not change.
pub const CHECK_EVERY: Duration = Duration::from_secs(10);
/// How long the relay waits without a claim before it takes everything
/// out ([`Setup::settle`]; a tunnel that has its lanes again within this
/// finds all in place), and at most for the sockets of legs that may still
/// send (where they cannot be counted, this long).
pub const WITHDRAW_AFTER: Duration = Duration::from_secs(5);
const WITHDRAW_MAX: Duration = Duration::from_secs(30);
/// After a withdrawal that left something, the next try.
const WITHDRAW_RETRY: Duration = Duration::from_secs(60);

/// The highest limit of the path manager a kernel takes
/// (`MPTCP_PM_ADDR_MAX` from [`relay::JOINS_KERNEL`] on).
const MAX_PM_LIMIT: u32 = 64;
/// The longest time of [`MptcpSysctl`] the kernel can hold, in seconds (as
/// jiffies in an `int`, at 1000 a second).
const MAX_TIMEOUT_SECS: u32 = i32::MAX as u32 / 1000;

/// What the relay added to the path manager.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    /// The limits before it raised them.
    #[serde(default)]
    pub limits: Option<PmLimits>,
    /// What it raised them to (`None` with those before: the relay of 1.5.0
    /// or older, [`relay::limits`] of [`SUBFLOWS_OLD`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raised: Option<PmLimits>,
    /// The resend time of announcements before it lowered it (seconds).
    #[serde(default)]
    pub add_addr_timeout: Option<u32>,
    /// The time the kernel turns MPTCP off for after a blackhole, before it
    /// set it to 0 (seconds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blackhole_timeout: Option<u32>,
    /// The endpoints it added (address, port).
    #[serde(default)]
    pub endpoints: BTreeSet<(Ipv4Addr, u16)>,
}

impl Record {
    fn load(path: &Path) -> Option<Self> {
        let text = std::fs::read_to_string(path).ok()?;
        match serde_json::from_str::<Self>(&text) {
            Ok(r) => {
                let checked = r.checked();
                if checked != r {
                    warn!(
                        "Lane relay: {}: values the relay never writes, ignored",
                        path.display()
                    );
                }
                Some(checked)
            }
            Err(e) => {
                // (What it named is unknown: the cleanup without a record.)
                warn!("Lane relay: {}: {e}", path.display());
                None
            }
        }
    }

    /// Only what the relay writes: limits the kernel takes
    /// ([`MAX_PM_LIMIT`]), times it can hold ([`MAX_TIMEOUT_SECS`]), and
    /// endpoints at an inner address and a port of the legs (as
    /// [`sweep`] takes them). Older versions wrote the record writable by
    /// the group.
    fn checked(&self) -> Self {
        let limits = |l: Option<PmLimits>| {
            l.filter(|l| l.add_addr_accepted <= MAX_PM_LIMIT && l.subflows <= MAX_PM_LIMIT)
        };
        let time = |t: Option<u32>| t.filter(|t| *t <= MAX_TIMEOUT_SECS);
        Self {
            limits: limits(self.limits),
            raised: limits(self.raised),
            add_addr_timeout: time(self.add_addr_timeout),
            blackhole_timeout: time(self.blackhole_timeout),
            endpoints: self
                .endpoints
                .iter()
                .filter(|(addr, port)| relay::in_inner_net(*addr) && PORTS[1..].contains(port))
                .copied()
                .collect(),
        }
    }

    /// The value of `s` before the relay changed it.
    fn before(&mut self, s: MptcpSysctl) -> &mut Option<u32> {
        match s {
            MptcpSysctl::AddAddrTimeout => &mut self.add_addr_timeout,
            MptcpSysctl::BlackholeTimeout => &mut self.blackhole_timeout,
        }
    }

    fn save(&self, path: &Path) {
        let text = serde_json::to_string_pretty(self).unwrap_or_default();
        if let Err(e) = crate::files::write_atomic(path, &text) {
            warn!("Lane relay: {e:#}");
        }
    }
}

/// What the relay wants of the kernel.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Want {
    /// Its inner address.
    own: Ipv4Addr,
    /// It announces the ports of its subflows ([`NetInput::announces`],
    /// [`Setup::joined`]).
    announces: bool,
    /// Reverse path filtering is strict on the lane devices.
    rp_strict: bool,
    /// The subflows its legs have at most ([`Setup::subflows`]).
    subflows: u8,
    routes: BTreeSet<RelayRoute>,
    guards: Guards,
}

/// What the relay put into the kernel.
#[derive(Debug, Default)]
pub struct Setup {
    record: Record,
    /// The record was read (from a run before: the cleanup at the start
    /// took it, so it is this run's).
    loaded: bool,
    /// What it wanted at the last comparison, and when that was (`None`:
    /// at the next tick).
    applied: Option<Want>,
    checked: Option<Instant>,
    /// The guards as put (address, what they know of the peers, rejecting,
    /// taking the TCP timestamps out of the legs' SYNs).
    nft: Option<(Ipv4Addr, Guards, bool, bool)>,
    /// The most subflows a leg had since the relay put its setup there: the
    /// limits, rules and routes are for so many, also once no leg has as
    /// many any more.
    subflows: u8,
    /// The kernel cannot reject (`nft_reject`): the join guard drops.
    drop_joins: bool,
    /// The legs keep their TCP timestamps: the environment says so
    /// ([`relay::TIMESTAMPS_ENV`]), or nftables could not take them out.
    keep_timestamps: bool,
    /// Failures by what failed, as logged (once until they change).
    told: BTreeMap<&'static str, String>,
    /// That the sockets in TIME_WAIT at the lane ports could not be
    /// cleared was logged (once a run).
    told_time_wait: bool,
    /// Something of the relay may be in the kernel or the record: a claim
    /// came since the start or the last withdrawal ([`Setup::settle`]).
    put: bool,
    /// The address of the last claim, and since when there is none.
    last_own: Option<Ipv4Addr>,
    idle_since: Option<Instant>,
    /// The next try of a withdrawal that left something.
    retry_at: Option<Instant>,
}

impl Setup {
    /// A setup whose legs keep their TCP timestamps where `timestamps`
    /// ([`relay::TIMESTAMPS_ENV`]).
    pub fn new(timestamps: bool) -> Self {
        Self {
            keep_timestamps: timestamps,
            ..Self::default()
        }
    }

    /// The kernel as `input` wants it (`None`: nothing of the relay but
    /// the limits).
    pub async fn apply(&mut self, net: &Netlink, path: &Path, input: Option<&NetInput>) {
        if !self.loaded {
            self.record = Record::load(path).unwrap_or_default();
            self.loaded = true;
        }
        if let Some(i) = input {
            self.subflows = self.subflows.max(i.subflows());
        }
        let subflows = self.subflows.max(SUBFLOWS_OLD);
        let want = input.map(|i| Want {
            own: i.own,
            announces: i.announces() || self.joined(i.own),
            rp_strict: i.rp_strict,
            subflows,
            routes: i.routes(subflows),
            guards: i.guards(),
        });
        match &want {
            Some(w) => {
                self.put = true;
                self.last_own = Some(w.own);
                self.idle_since = None;
                self.retry_at = None;
            }
            None => {
                if self.put && self.idle_since.is_none() {
                    self.idle_since = Some(Instant::now());
                }
            }
        }
        let due = want != self.applied || self.checked.is_none_or(|at| at.elapsed() >= CHECK_EVERY);
        if !due {
            return;
        }
        let mut complete = true;
        match &want {
            None => {
                if self.applied.is_some() {
                    // (The rules, the unreachable routes and the guards
                    // stay: see the module.)
                    let r = self.endpoints(net, path, None).await;
                    complete &= self.told("endpoints", r);
                    let only_unreachable =
                        relay::routes(Ipv4Addr::UNSPECIFIED, |_| String::new(), &[], subflows);
                    let r = put_routes(net, &only_unreachable).await;
                    complete &= self.told("routes", r);
                }
            }
            Some(w) => {
                let r = self.limits(net, path, subflows).await;
                complete &= self.told("limits", r);
                // (Without them a dropped announcement only comes late,
                // a leg dialed while the peer was away may turn MPTCP off
                // for a while: a failure is told, and does not make every
                // tick compare.)
                for s in MptcpSysctl::ALL {
                    let r = self.mptcp_sysctl(path, s);
                    let what = match s {
                        MptcpSysctl::AddAddrTimeout => "announcement resends",
                        MptcpSysctl::BlackholeTimeout => "MPTCP blackhole settings",
                    };
                    self.told(what, r);
                }
                // (The guards before the endpoints: what is announced at once
                // passes them.)
                let r = rules(net, w.own, w.rp_strict, subflows).await;
                complete &= self.told("rules", r);
                let r = put_routes(net, &w.routes).await;
                complete &= self.told("routes", r);
                let r = self.guards(w.own, &w.guards).await;
                complete &= self.told("guards", r);
                let most = subflows.max(relay::subflows());
                let r = self
                    .endpoints(net, path, w.announces.then_some((w.own, most)))
                    .await;
                complete &= self.told("endpoints", r);
            }
        }
        self.applied = want;
        self.checked = complete.then(Instant::now);
    }

    /// The next [`Self::apply`] compares with the kernel whatever it
    /// compared last, and writes the guards anew where `anew`.
    pub fn look_again(&mut self, anew: bool) {
        self.checked = None;
        if anew {
            self.nft = None;
        }
    }

    /// This box announced its ports, and a leg has a lane there still (as
    /// far as the kernel tells).
    fn joined(&self, own: Ipv4Addr) -> bool {
        !self.record.endpoints.is_empty()
            && subflows::dump(own).map_or(true, |all| subflows::joined(&all))
    }

    /// The guards are in place (for the address of the claim): the legs
    /// may listen and dial.
    pub fn guarded(&self, own: Ipv4Addr) -> bool {
        self.nft.as_ref().is_some_and(|(a, ..)| *a == own)
    }

    /// Logs the failure of `what` once (and that it passed after one):
    /// true where it passed.
    fn told(&mut self, what: &'static str, r: Result<(), String>) -> bool {
        match r {
            Ok(()) => {
                if let Some(why) = self.told.remove(what) {
                    log_change!("Lane relay: the {what} are in place (they were not: {why})");
                }
                true
            }
            Err(why) => {
                if self.told.get(what) != Some(&why) {
                    warn!("Lane relay: the {what}: {why}");
                    self.told.insert(what, why);
                }
                false
            }
        }
    }

    /// The path manager's limits at least those of the relay with legs of
    /// `subflows` subflows (the ones before in the record first, and what
    /// they are raised to).
    async fn limits(&mut self, net: &Netlink, path: &Path, subflows: u8) -> Result<(), String> {
        let now = net.pm_limits().await.map_err(|e| e.to_string())?;
        let want = raised(now, relay::limits(subflows));
        if want == now {
            return Ok(());
        }
        self.record.limits.get_or_insert(now);
        self.record.raised = Some(want);
        self.record.save(path);
        net.pm_set_limits(want).await.map_err(|e| e.to_string())?;
        log_change!(
            "Lane relay: MPTCP limits subflows {}, add_addr_accepted {} (were {}, {})",
            want.subflows,
            want.add_addr_accepted,
            now.subflows,
            now.add_addr_accepted
        );
        Ok(())
    }

    /// The setting `s` at the relay's value (the one before in the record
    /// first). One the kernel does not have needs nothing.
    fn mptcp_sysctl(&mut self, path: &Path, s: MptcpSysctl) -> Result<(), String> {
        let now = match s.read() {
            Ok(v) => v,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.to_string()),
        };
        let want = s.relay_value();
        if now == want {
            return Ok(());
        }
        let before = self.record.before(s);
        if before.is_none() {
            *before = Some(now);
            self.record.save(path);
        }
        s.write(want).map_err(|e| e.to_string())?;
        let why = match s {
            MptcpSysctl::AddAddrTimeout => {
                "an announcement the peer's path manager dropped comes again at once"
            }
            MptcpSysctl::BlackholeTimeout => {
                "a leg dialed while the peer was away no longer turns MPTCP off for an hour"
            }
        };
        log_change!(
            "Lane relay: MPTCP {} {want} s (was {now} s): {why}",
            s.name()
        );
        Ok(())
    }

    /// The signal endpoints at the address and the ports of so many
    /// subflows but the first (`None`: none), in the order of [`announced`];
    /// those of the record elsewhere go.
    async fn endpoints(
        &mut self,
        net: &Netlink,
        path: &Path,
        own: Option<(Ipv4Addr, u8)>,
    ) -> Result<(), String> {
        let want: Vec<(Ipv4Addr, u16)> = own.map(|(own, n)| announced(own, n)).unwrap_or_default();
        let have = net.pm_endpoints().await.map_err(|e| e.to_string())?;
        let mut present = BTreeSet::new();
        for e in &have {
            let IpAddr::V4(addr) = e.addr else {
                continue;
            };
            let key = (addr, e.port);
            if want.contains(&key) {
                present.insert(key);
            } else if self.record.endpoints.contains(&key) {
                net.pm_del_endpoint(e.id).await.map_err(|e| e.to_string())?;
                log_change!(
                    "Lane relay: MPTCP signal endpoint {addr} port {} removed",
                    e.port
                );
            }
        }
        let gone: Vec<_> = self
            .record
            .endpoints
            .iter()
            .filter(|k| !want.contains(k))
            .copied()
            .collect();
        if !gone.is_empty() {
            for k in gone {
                self.record.endpoints.remove(&k);
            }
            self.record.save(path);
        }
        let missing: Vec<_> = want
            .iter()
            .filter(|k| !present.contains(*k))
            .copied()
            .collect();
        if let (Some((own, _)), false) = (own, missing.is_empty()) {
            self.clear_time_wait(own);
        }
        // (Each one is tried; the first failure is told.)
        let mut failed = None;
        for (addr, port) in missing {
            if self.record.endpoints.insert((addr, port)) {
                self.record.save(path);
            }
            match net
                .pm_add_endpoint(IpAddr::V4(addr), port, FLAG_SIGNAL)
                .await
            {
                Ok(()) => log_change!("Lane relay: MPTCP signal endpoint {addr} port {port}"),
                Err(e) => {
                    failed.get_or_insert(e.to_string());
                }
            }
        }
        failed.map_or(Ok(()), Err)
    }

    /// Clears the sockets in TIME_WAIT at `own` and the ports of the subflows
    /// beside the first before signal endpoints are added: the kernel's listener
    /// there binds without `SO_REUSEADDR`, and those of the closed
    /// subflows of a run before would keep it out (`EADDRINUSE`) for up to
    /// a minute after a restart. Where the kernel cannot, that is told
    /// once; the endpoints then come at a check after that minute.
    fn clear_time_wait(&mut self, own: Ipv4Addr) {
        match subflows::clear_time_wait(own) {
            Ok(0) => {}
            Ok(n) => log_change!(
                "Lane relay: {n} sockets in TIME_WAIT at the lane ports cleared, so the kernel can listen there again"
            ),
            Err(e) => {
                if !self.told_time_wait {
                    self.told_time_wait = true;
                    warn!(
                        "Lane relay: the sockets in TIME_WAIT at the lane ports cannot be cleared ({e}): after a restart, a signal endpoint may come up to a minute late"
                    );
                }
            }
        }
    }

    /// The guards in `ip wanderlan` for `own`, as `guards` says (where the
    /// table is there).
    async fn guards(&mut self, own: Ipv4Addr, guards: &Guards) -> Result<(), String> {
        let clients = &guards.clients_of;
        let there = nft_ip::relay_chains().await.map_err(|e| e.to_string())?;
        let Some(chains) = there.filter(|t| t.led).map(|t| t.chains) else {
            // (The reconcile makes the table with the chains and the rules
            // that lead there; the next check puts them.)
            self.nft = None;
            return Err("the table ip wanderlan is not there yet".into());
        };
        // (The base chains of an older version go with the first write.)
        let used = if clients.is_empty() { 2 } else { 3 };
        let wanted: BTreeSet<&str> = relay::NFT_CHAINS[..used].iter().copied().collect();
        let complete = chains.iter().map(String::as_str).eq(wanted);
        let older: BTreeSet<String> = chains
            .iter()
            .filter(|c| relay::NFT_CHAINS_OLD.contains(&c.as_str()))
            .cloned()
            .collect();
        let reject = !self.drop_joins;
        // (Read anew at every comparison: a box that starts sending a
        // cookie for every SYN gets the timestamps back on its new legs.)
        let syncookies = std::fs::read_to_string("/proc/sys/net/ipv4/tcp_syncookies").ok();
        let strip = relay::strips_timestamps(self.keep_timestamps, syncookies.as_deref());
        if complete && self.nft.as_ref() == Some(&(own, guards.clone(), reject, strip)) {
            return Ok(());
        }
        let what = "put the guards of the lane relay";
        // What the kernel or nftables cannot do is left out, the one that
        // matters least first: the timestamps, then the join guard's reset
        // (without `nft_reject` the joins are dropped, which leaves them
        // pending at the other end for a while).
        let mut tries = vec![(reject, strip)];
        if strip {
            tries.push((reject, false));
        }
        if reject {
            tries.push((false, strip));
            if strip {
                tries.push((false, false));
            }
        }
        let mut first: Option<String> = None;
        for (rejects, strips) in tries {
            let script =
                relay::nft_delete_script(&older) + &relay::nft_script(own, guards, rejects, strips);
            match nft_ip::apply_relay(what, &script).await {
                Ok(()) => {
                    let why = first.unwrap_or_default();
                    if rejects != reject {
                        warn!("Lane relay: the join guard cannot reject ({why}); it drops");
                        self.drop_joins = true;
                    }
                    if strips != strip {
                        warn!(
                            "Lane relay: the TCP timestamps cannot be taken out of the legs' SYNs ({why}); the legs keep them"
                        );
                        self.keep_timestamps = true;
                    }
                    debug!(
                        "Lane relay: guards for {own}, joins of {clients:?} refused, TCP timestamps of the legs {}",
                        if strips { "taken out" } else { "kept" }
                    );
                    self.nft = Some((own, guards.clone(), rejects, strips));
                    return Ok(());
                }
                Err(e) => {
                    first.get_or_insert_with(|| e.to_string());
                }
            }
        }
        Err(first.unwrap_or_default())
    }

    /// Everything of the relay out of the kernel but the limits: whether
    /// all of it went.
    async fn withdraw(&mut self, net: &Netlink, path: &Path) -> bool {
        let r = self.endpoints(net, path, None).await;
        let mut complete = self.told("endpoints", r);
        let r = remove_routing(net).await;
        complete &= self.told("rules", r);
        let r = remove_guards().await;
        complete &= self.told("guards", r);
        self.nft = None;
        complete
    }

    /// Without a claim (after [`Setup::apply`] with none, the splits reset
    /// and the legs closed): once there was none for [`WITHDRAW_AFTER`]
    /// and `left` (the sockets of legs at the address of the last claim
    /// that may still send; an error: unknown) says none is left, or after
    /// [`WITHDRAW_MAX`] at most, everything of the relay out as at the stop
    /// ([`Setup::remove`]; where something stays, again after
    /// [`WITHDRAW_RETRY`]): whether that was tried now.
    pub async fn settle(
        &mut self,
        net: &Netlink,
        path: &Path,
        left: impl FnOnce(Ipv4Addr) -> std::io::Result<usize>,
    ) -> bool {
        let Some(since) = self.idle_since.filter(|_| self.put) else {
            return false;
        };
        let idle = since.elapsed();
        if idle < WITHDRAW_AFTER || self.retry_at.is_some_and(|at| at > Instant::now()) {
            return false;
        }
        let sending = self.last_own.map_or(Ok(0), left);
        match sending {
            Ok(0) => {}
            Ok(n) if idle < WITHDRAW_MAX => {
                debug!("Lane relay: {n} sockets of its legs may still send; its rules stay");
                return false;
            }
            Err(_) if idle < WITHDRAW_MAX => return false,
            Ok(n) => warn!(
                "Lane relay: {n} sockets of its legs are still there {} s after the last network with lanes; its rules go all the same",
                WITHDRAW_MAX.as_secs()
            ),
            Err(e) => debug!("Lane relay: the sockets of its legs cannot be counted: {e}"),
        }
        if self.remove(net, path).await {
            log_change!(
                "Lane relay: no network has tunnels with lanes: its endpoints, rules, routes and guards are removed, the MPTCP limits and settings back"
            );
            self.put = false;
            self.idle_since = None;
            self.retry_at = None;
        } else {
            self.retry_at = Some(Instant::now() + WITHDRAW_RETRY);
        }
        true
    }

    /// At the stop (after every split is reset): everything of the relay
    /// out, the limits back, the record gone where all of it went (else
    /// the cleanup tries again): whether all of it went.
    pub async fn remove(&mut self, net: &Netlink, path: &Path) -> bool {
        if !self.loaded {
            self.record = Record::load(path).unwrap_or_default();
            self.loaded = true;
        }
        let complete = self.withdraw(net, path).await;
        let limits = restore_limits(net, &self.record).await;
        let mut settings = true;
        for s in MptcpSysctl::ALL {
            settings &= restore_mptcp_sysctl(s, *self.record.before(s));
        }
        self.applied = None;
        self.checked = None;
        self.subflows = 0;
        if complete && limits && settings {
            let _ = std::fs::remove_file(path);
            self.record = Record::default();
            true
        } else {
            warn!(
                "Lane relay: not all it added is removed; `wanderland --cleanup` tries again ({})",
                path.display()
            );
            false
        }
    }
}

/// The signal endpoints for `n` subflows, in the order they are added: the
/// last port first. The kernel puts one with a port before those it has
/// (`mptcp_pm_nl_append_new_local_addr`, 6.6 to 7.3), and a leg announces them
/// one after the other from there, the next once the peer answered or after
/// three resends. The guards drop the announcements a leg to a peer has no use
/// for, so those have to come last: 12 of them before the ones of a leg with
/// [`SUBFLOWS_OLD`] subflows took it 18 s to get its lanes.
fn announced(own: Ipv4Addr, n: u8) -> Vec<(Ipv4Addr, u16)> {
    let ports = PORTS.iter().take(usize::from(n)).skip(1);
    ports.rev().map(|p| (own, *p)).collect()
}

/// The rules of the relay for `own`, `subflows` subflows and the reverse path
/// filtering of the box (`rp_strict`, [`relay::rules`]); others of its protocol go, after
/// the missing ones are added: where those of `iif lo` take the place of
/// those without (an update, the filtering no more strict) or back, no
/// lane is without its rule for a moment.
async fn rules(net: &Netlink, own: Ipv4Addr, rp_strict: bool, subflows: u8) -> Result<(), String> {
    let want: BTreeSet<RelayRule> = relay::rules(own, rp_strict, subflows).into_iter().collect();
    let add_missing = async |have: &[(Option<RelayRule>, _)]| {
        let present: BTreeSet<RelayRule> = have.iter().filter_map(|(r, _)| *r).collect();
        for r in want.difference(&present) {
            net.add_relay_rule(r).await.map_err(|e| e.to_string())?;
        }
        Ok::<_, String>(())
    };
    let have = net.relay_rules().await.map_err(|e| e.to_string())?;
    add_missing(&have).await?;
    let mut kept = BTreeSet::new();
    let mut deleted = false;
    for (rule, msg) in have {
        match rule {
            Some(r) if want.contains(&r) && kept.insert(r) => {}
            _ => {
                net.del_relay_rule(msg).await.map_err(|e| e.to_string())?;
                deleted = true;
            }
        }
    }
    // (The message of a rule without `iif lo` deletes the first rule that
    // matches the rest, which is a wanted one of `iif lo` where that came
    // first ([`Netlink::relay_rules`]): it comes back now, the other goes
    // at the next comparison.)
    if deleted {
        add_missing(&net.relay_rules().await.map_err(|e| e.to_string())?).await?;
    }
    Ok(())
}

/// The routes of the lane tables: the wanted ones put first (a route that
/// changes its device changes in one step), then the others of the
/// relay's protocol removed.
async fn put_routes(net: &Netlink, want: &BTreeSet<RelayRoute>) -> Result<(), String> {
    let have = net.relay_routes().await.map_err(|e| e.to_string())?;
    let present: BTreeSet<&RelayRoute> = have.iter().filter_map(|(r, _)| r.as_ref()).collect();
    let index: BTreeMap<String, u32> = net
        .links()
        .await
        .map_err(|e| e.to_string())?
        .into_iter()
        .map(|l| (l.name, l.index))
        .collect();
    let mut missing = Vec::new();
    for r in want.iter().filter(|r| !present.contains(r)) {
        let idx = match &r.target {
            RouteTarget::Dev { dev, .. } => match index.get(dev) {
                Some(i) => Some(*i),
                None => {
                    missing.push(dev.clone());
                    continue;
                }
            },
            RouteTarget::Unreachable => None,
        };
        net.put_relay_route(r, idx)
            .await
            .map_err(|e| e.to_string())?;
    }
    // (One the put replaced is not there any more; one to a destination
    // still wanted stays until its device is.)
    let keys: BTreeSet<(u32, (Ipv4Addr, u8))> = want.iter().map(|r| (r.table, r.dst)).collect();
    for (r, msg) in have {
        let stays = r
            .as_ref()
            .is_some_and(|r| want.contains(r) || keys.contains(&(r.table, r.dst)));
        if !stays {
            net.del_relay_route(msg).await.map_err(|e| e.to_string())?;
        }
    }
    if missing.is_empty() {
        Ok(())
    } else {
        missing.dedup();
        Err(format!("no device {} yet", missing.join(", ")))
    }
}

/// Every rule and route of the relay's protocol out.
async fn remove_routing(net: &Netlink) -> Result<(), String> {
    for (_, msg) in net.relay_rules().await.map_err(|e| e.to_string())? {
        net.del_relay_rule(msg).await.map_err(|e| e.to_string())?;
    }
    for (_, msg) in net.relay_routes().await.map_err(|e| e.to_string())? {
        net.del_relay_route(msg).await.map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// The relay's rules out of `ip wanderlan`.
async fn remove_guards() -> Result<(), String> {
    let there = nft_ip::relay_chains().await.map_err(|e| e.to_string())?;
    let chains = there.unwrap_or_default().chains;
    if chains.is_empty() {
        return Ok(());
    }
    nft_ip::apply_relay(
        "remove the guards of the lane relay",
        &relay::nft_delete_script(&chains),
    )
    .await
    .map_err(|e| e.to_string())
}

/// The path manager's limits `before` as the relay raises them to its own
/// (subflows, announcements taken; [`relay::limits`]).
fn raised(before: PmLimits, (subflows, announcements): (u32, u32)) -> PmLimits {
    PmLimits {
        add_addr_accepted: before.add_addr_accepted.max(announcements),
        subflows: before.subflows.max(subflows),
    }
}

/// The limits to put back where they are `now`, were `before` and the relay
/// made them `ours`: each one before where it is still the relay's, one set
/// since as it is.
fn limits_back(before: PmLimits, ours: PmLimits, now: PmLimits) -> PmLimits {
    let back = |now, ours, before| if now == ours { before } else { now };
    PmLimits {
        add_addr_accepted: back(
            now.add_addr_accepted,
            ours.add_addr_accepted,
            before.add_addr_accepted,
        ),
        subflows: back(now.subflows, ours.subflows, before.subflows),
    }
}

/// The limits of the record back, each where it is still the relay's (one
/// set since stays): whether nothing of them is left.
async fn restore_limits(net: &Netlink, record: &Record) -> bool {
    let Some(before) = record.limits else {
        return true;
    };
    let r = async {
        let now = net.pm_limits().await?;
        let ours = record
            .raised
            .unwrap_or_else(|| raised(before, relay::limits(SUBFLOWS_OLD)));
        let back = limits_back(before, ours, now);
        if back != now {
            net.pm_set_limits(back).await?;
            log_change!(
                "Lane relay: MPTCP limits back to subflows {}, add_addr_accepted {}",
                back.subflows,
                back.add_addr_accepted
            );
        }
        Ok::<_, SysError>(())
    }
    .await;
    match r {
        Ok(()) => true,
        Err(e) => {
            warn!("Lane relay: {e}");
            false
        }
    }
}

/// The setting `s` back to `before` (of the record), where it still has the
/// relay's value (one set since stays): whether nothing of it is left.
fn restore_mptcp_sysctl(s: MptcpSysctl, before: Option<u32>) -> bool {
    let Some(before) = before else {
        return true;
    };
    let r = match s.read() {
        Ok(now) if now != s.relay_value() => return true,
        Ok(_) => s.write(before),
        Err(e) => Err(e),
    };
    match r {
        Ok(()) => {
            log_change!("Lane relay: MPTCP {} back to {before} s", s.name());
            true
        }
        Err(e) => {
            warn!("Lane relay: {e}");
            false
        }
    }
}

/// The cleanup without a record (it was lost, unreadable, or never
/// written): the rules and routes of the relay's protocol go, its signal
/// endpoints (at an inner address and a lane port: only the relay makes
/// such), and where there was any of these (a run of the relay left
/// them) its guards too. Reads only (three dumps) where nothing is there.
async fn sweep(net: &Netlink) {
    let mut left = 0;
    for (_, msg) in net.relay_rules().await.unwrap_or_default() {
        if net.del_relay_rule(msg).await.is_ok() {
            left += 1;
        }
    }
    for (_, msg) in net.relay_routes().await.unwrap_or_default() {
        if net.del_relay_route(msg).await.is_ok() {
            left += 1;
        }
    }
    for e in net.pm_endpoints().await.unwrap_or_default() {
        let inner = matches!(e.addr, IpAddr::V4(a) if relay::in_inner_net(a));
        if inner && PORTS[1..].contains(&e.port) && net.pm_del_endpoint(e.id).await.is_ok() {
            left += 1;
        }
    }
    if left == 0 {
        return;
    }
    let _ = remove_guards().await;
    log_change!(
        "Cleanup: removed {left} rules, routes and endpoints of the lane relay (it had no record)"
    );
}

/// After a run (the cleanup, the start): what its record says the relay
/// added goes, with its rules, routes and guards; without a record what
/// can only be the relay's ([`sweep`]).
pub async fn cleanup(net: &Netlink, path: &Path) {
    let Some(record) = Record::load(path) else {
        sweep(net).await;
        return;
    };
    let mut setup = Setup {
        record,
        loaded: true,
        ..Setup::default()
    };
    if setup.remove(net, path).await {
        log_change!("Cleanup: what the lane relay added is removed");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_record_of_the_relay_keeps_only_what_the_relay_writes() {
        let path =
            std::env::temp_dir().join(format!("wl-relay-record-{}.json", std::process::id()));
        let inner = Ipv4Addr::new(240, 0, 0, 1);
        let limits = |add_addr_accepted, subflows| PmLimits {
            add_addr_accepted,
            subflows,
        };
        // All it has of legs with the most lanes.
        let before = limits(8, 2);
        let most = wanderlan_core::lanes::LANES_MAX;
        let record = Record {
            limits: Some(before),
            raised: Some(raised(before, relay::limits(most))),
            add_addr_timeout: Some(120),
            blackhole_timeout: Some(3600),
            endpoints: announced(inner, most).into_iter().collect(),
        };
        std::fs::write(&path, serde_json::to_string(&record).unwrap()).unwrap();
        assert_eq!(Record::load(&path), Some(record));
        let tampered = Record {
            limits: Some(limits(65, 2)),
            raised: Some(limits(3, 65)),
            add_addr_timeout: Some(u32::MAX),
            blackhole_timeout: Some(0),
            endpoints: [
                (inner, PORTS[1]),
                (inner, PORTS[0]),
                (inner, 22),
                (Ipv4Addr::new(192, 0, 2, 1), PORTS[1]),
            ]
            .into(),
        };
        std::fs::write(&path, serde_json::to_string(&tampered).unwrap()).unwrap();
        assert_eq!(
            Record::load(&path),
            Some(Record {
                limits: None,
                raised: None,
                add_addr_timeout: None,
                blackhole_timeout: Some(0),
                endpoints: [(inner, PORTS[1])].into(),
            })
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn the_limits_go_back_but_those_set_since() {
        let limits = |add_addr_accepted, subflows| PmLimits {
            add_addr_accepted,
            subflows,
        };
        let before = limits(0, 2);
        let ours = raised(before, relay::limits(4));
        assert_eq!(ours, limits(3, 6));
        assert_eq!(limits_back(before, ours, ours), before);
        // One set by hand since stays, the other goes back.
        assert_eq!(limits_back(before, ours, limits(8, 6)), limits(8, 2));
        assert_eq!(limits_back(before, ours, limits(8, 8)), limits(8, 8));
        // As after a boot: nothing to put back.
        assert_eq!(limits_back(before, ours, before), before);
        // One that was high enough was never the relay's.
        let high = limits(8, 2);
        let ours = raised(high, relay::limits(4));
        assert_eq!(limits_back(high, ours, ours), high);
        // Raised again for more subflows: back to those before all the same.
        let more = raised(raised(before, relay::limits(4)), relay::limits(8));
        assert_eq!(more, limits(7, 8));
        assert_eq!(limits_back(before, more, more), before);
    }

    /// The kernel announces the endpoint added last first: those every leg
    /// needs are it.
    #[test]
    fn the_ports_every_leg_needs_are_added_last() {
        let own = Ipv4Addr::new(242, 0, 0, 1);
        let ports = |n| -> Vec<u16> { announced(own, n).iter().map(|(_, p)| *p).collect() };
        assert_eq!(ports(SUBFLOWS_OLD), [51827, 51826, 51825]);
        let all = ports(wanderlan_core::lanes::LANES_MAX);
        assert_eq!(all.len(), PORTS.len() - 1);
        assert_eq!(all[..2], [51815, 51814]);
        assert_eq!(all[all.len() - 3..], ports(SUBFLOWS_OLD));
        assert!(announced(own, 1).is_empty());
    }

    #[test]
    fn the_record_reads_back() {
        let record = Record {
            limits: Some(PmLimits {
                add_addr_accepted: 0,
                subflows: 2,
            }),
            raised: Some(PmLimits {
                add_addr_accepted: 7,
                subflows: 8,
            }),
            add_addr_timeout: Some(120),
            blackhole_timeout: Some(3600),
            endpoints: [(Ipv4Addr::new(240, 0, 0, 1), 51825)].into(),
        };
        let text = serde_json::to_string(&record).unwrap();
        assert_eq!(serde_json::from_str::<Record>(&text).unwrap(), record);
        assert_eq!(
            serde_json::from_str::<Record>("{}").unwrap(),
            Record::default()
        );
        // One of 1.3.27 and before (no blackhole_timeout) reads, and one
        // without it is written as then.
        let old = r#"{"limits":null,"add_addr_timeout":120,"endpoints":[]}"#;
        let read = serde_json::from_str::<Record>(old).unwrap();
        assert_eq!(
            (read.add_addr_timeout, read.blackhole_timeout),
            (Some(120), None)
        );
        assert_eq!(serde_json::to_string(&read).unwrap(), old);
    }

    #[test]
    fn the_record_keeps_each_setting_before() {
        let mut record = Record::default();
        *record.before(MptcpSysctl::BlackholeTimeout) = Some(3600);
        *record.before(MptcpSysctl::AddAddrTimeout) = Some(120);
        assert_eq!(record.blackhole_timeout, Some(3600));
        assert_eq!(record.add_addr_timeout, Some(120));
    }
}
