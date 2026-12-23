//! In-memory model of the kernel networking state for tests.
//!
//! It mirrors the kernel behaviour wanderlan relies on: ports get the
//! bridge's default PVID when attached, deleting a bridge detaches its ports,
//! VLAN entries only exist on bridge ports, only one PVID per port.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard};

use std::collections::BTreeSet;

use super::hook::{Count, HookSpec, parse_name};
use super::nft::{DhcpRule, MssRule, NftOps, NftState, SplitRule, VlanRule};
use super::observe::{FdbEntry, FdbEvent, ObserveOps, VlanCounters};
use super::tc::{Direction, HookState, IfTc, SwitchFilter, TcAction, TcOps, TcRule};
use super::{
    BridgeOptions, LinkKind, LinkState, LinkUpdate, NetOps, PortVlans, SysError, SysResult,
    VlanFlags, VxlanParams,
};

/// Mutable state of the fake kernel.
#[derive(Debug, Default, Clone)]
pub struct FakeState {
    /// Links by index.
    pub links: BTreeMap<u32, LinkState>,
    /// VLAN entries by index.
    pub vlans: BTreeMap<u32, PortVlans>,
    /// tc state by index.
    pub tc: BTreeMap<u32, IfTc>,
    /// The nftables table of older versions exists.
    pub nft_table: bool,
    /// MSS rules an older version left in it.
    pub mss: BTreeSet<MssRule>,
    /// Split horizon rules an older version left in it.
    pub split: BTreeSet<SplitRule>,
    /// Broadcast DHCP rules an older version left in it.
    pub dhcp: BTreeSet<DhcpRule>,
    /// VLAN translation rules an older version left in it.
    pub vlan: BTreeSet<VlanRule>,
    /// Why this kernel runs no BPF programs.
    pub no_bpf: Option<String>,
    /// The verifier refuses the programs that clamp the MSS.
    pub refuse_mss: bool,
    /// The verifier refuses the programs that keep the split horizon.
    pub refuse_split: bool,
    /// The verifier refuses the programs with parts of a local breakout on
    /// these interfaces.
    pub refuse_breakout: BTreeSet<String>,
    /// The verifier refuses the programs with VLAN rules.
    pub refuse_vlan: bool,
    /// The verifier refuses the programs that learn the devices.
    pub refuse_neigh: bool,
    /// The verifier refuses the programs that split packets.
    pub refuse_frag: bool,
    /// The verifier refuses the programs that measure for the pacer.
    pub refuse_pacer: bool,
    /// The programs the verifier refused, by the hash of their helper
    /// variant, and why ([`TcOps::hooks_refused`]).
    pub refused_hooks: BTreeMap<u32, String>,
    /// The specs of the programs, by index and direction.
    pub hooks: BTreeMap<(u32, Direction), HookSpec>,
    /// The specs of the programs on TCX links, by index and direction.
    pub tcx_hooks: BTreeMap<(u32, Direction), HookSpec>,
    /// Filters of other software before the place of the programs, by
    /// index and direction ([`HookState::before`] of a program on cls_bpf).
    pub before: BTreeMap<(u32, Direction), Vec<String>>,
    /// The programs go on TCX links ([`TcOps::tcx`]).
    pub tcx: bool,
    /// The bridge hands its untagged frames to netfilter
    /// ([`super::breakout::BreakoutOps::bridge_netfilter`]).
    pub bridge_netfilter: bool,
    /// Putting a program on a TCX link fails, and the programs go on
    /// cls_bpf from then on (as [`super::tcx::failed`]).
    pub tcx_fails: bool,
    /// UDP ports another program holds: a WireGuard device cannot take
    /// them.
    pub udp_taken: BTreeSet<u16>,
    /// Bridge FDB entries.
    pub fdb: Vec<FdbEntry>,
    /// Log of all mutating calls, e.g. `create_bridge br0`.
    pub calls: Vec<String>,
    /// Per-VLAN counters reported by [`ObserveOps::vlan_stats`].
    pub vlan_counters: Vec<VlanCounters>,
    /// Routes for [`ObserveOps::output_interface`]: destination → link name.
    pub routes: BTreeMap<std::net::IpAddr, String>,
    /// nftables does not work (no `nft`, no bridge family).
    pub no_nft: bool,
    /// Deleting the nftables table fails (the table stays).
    pub nft_delete_fails: bool,
    /// Reading the tc state fails.
    pub tc_state_fails: bool,
    /// Reading the links fails.
    pub links_fail: bool,
    /// VLAN interfaces cannot be created (one of the user's own has the
    /// Where the VXLAN interfaces send to (their default FDB entry), by
    /// index.
    pub remotes: BTreeMap<u32, std::net::SocketAddr>,
    /// The table `ip wanderlan`, if it exists.
    pub learn: Option<super::nft_ip::LearnState>,
    /// What the map of the learned endpoints holds.
    pub learned: Vec<super::nft_ip::Seen>,
    /// The ICMP messages the guard of the path MTU dropped.
    pub pmtu_drops: super::nft_ip::PmtuDrops,
    /// The other end of each veth, by index.
    pub peers: BTreeMap<u32, u32>,
    /// The links with an IPv4 address, by index.
    pub ipv4: BTreeSet<u32>,
    /// The links with a global or unique local IPv6 address.
    pub ipv6: BTreeSet<u32>,
    /// A link that goes away when a clsact qdisc is added to it (as an
    /// interface may between observing and applying).
    pub vanishes: Option<String>,
    /// The kernel parts of the local breakout (sysctls: the values of the
    /// sysctls there are, by path).
    pub breakout: super::breakout::BreakoutState,
    /// What [`super::breakout::BreakoutOps::uplinks`] reports.
    pub uplinks: super::breakout::Uplinks,
    /// The IPv6 routers the programs learned.
    pub routers6: Vec<super::breakout::Router6>,
    /// The maps of the breakout check.
    pub check: FakeCheck,
    /// What the programs of this daemon counted, by index and what (those
    /// of interfaces without a program of it go with the next tc state).
    pub counts: BTreeMap<(u32, Count), u64>,
    /// Writing a sysctl fails (read-only, like in a container).
    pub sysctl_read_only: bool,
    /// The root qdiscs other than the default, by index.
    pub roots: BTreeMap<u32, super::shape::RootQdisc>,
    /// The kernel has no cake.
    pub no_cake: bool,
    /// That turned out (a cake was asked for).
    pub cake_missing: bool,
    /// The WireGuard devices by index (with their private keys, which the
    /// kernel would not show).
    pub wireguard: BTreeMap<u32, (super::WgDevice, Option<crate::identity::WgSecret>)>,
    /// Where the packets of WireGuard peers come from, by their keys: a
    /// peer sends there with the next packet, wherever it is set to.
    pub wg_roams: BTreeMap<super::WgKey, std::net::SocketAddr>,
    /// The kernel has no WireGuard.
    pub no_wireguard: bool,
    next_index: u32,
}

/// A fake implementation of [`NetOps`].
#[derive(Debug, Default, Clone)]
pub struct FakeNet {
    state: std::sync::Arc<Mutex<FakeState>>,
}

/// The maps of the breakout check in the fake kernel ([`crate::fwcheck`]):
/// there from the start (the real ones come with the first program with
/// the check).
#[derive(Debug, Default, Clone)]
pub struct FakeCheck {
    /// The gateways the programs learned ([`FakeNet::learn_gateway`]).
    pub gateways: std::collections::HashMap<crate::fwcheck::GwKey, [u8; 6]>,
    /// The tests that wait, with the first answer caught
    /// ([`FakeNet::catch_answer`]; `None`: none yet).
    pub probes: BTreeMap<crate::fwcheck::ProbeKey, Option<crate::fwcheck::ProbeAnswer>>,
    /// How many tests wait, as the daemon said it.
    pub pending: u32,
    /// The map of the tests is full: adding one fails.
    pub full: bool,
}

fn err(op: &str, msg: &str) -> SysError {
    SysError::new(op.to_string(), msg.to_string())
}

impl FakeNet {
    /// Creates an empty fake kernel.
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, FakeState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Adds a physical interface (e.g. the trunk), administratively down.
    pub fn add_physical(&self, name: &str) -> u32 {
        let mut s = self.lock();
        let index = s.alloc();
        s.links.insert(
            index,
            LinkState {
                index,
                name: name.to_string(),
                kind: LinkKind::Other(String::new()),
                link_type: super::ARPHRD_ETHER,
                alias: None,
                master: None,
                admin_up: false,
                oper_up: false,
                mtu: 1500,
                isolated: None,
                traffic: crate::api::Traffic::default(),
            },
        );
        index
    }

    /// Inserts an arbitrary link (for "foreign interface" scenarios).
    pub fn insert_link(&self, mut link: LinkState) -> u32 {
        let mut s = self.lock();
        let index = s.alloc();
        link.index = index;
        s.links.insert(index, link);
        index
    }

    /// Sets what [`ObserveOps::vlan_stats`] reports.
    pub fn set_vlan_counters(&self, counters: Vec<VlanCounters>) {
        self.lock().vlan_counters = counters;
    }

    /// The programs learned `gateway` for the device of `key` (a frame of
    /// it went to the router of a breakout with the check).
    pub fn learn_gateway(&self, key: crate::fwcheck::GwKey, gateway: [u8; 6]) {
        self.lock().check.gateways.insert(key, gateway);
    }

    /// An answer to the test of `key` came (as the programs catch it):
    /// whether the test waited for one (the first answer stays, a later
    /// one is dropped all the same).
    pub fn catch_answer(
        &self,
        key: &crate::fwcheck::ProbeKey,
        answer: crate::fwcheck::ProbeAnswer,
    ) -> bool {
        let mut s = self.lock();
        let Some(slot) = s.check.probes.get_mut(key) else {
            return false;
        };
        slot.get_or_insert(answer);
        true
    }

    /// The maps of the breakout check as they are.
    pub fn check(&self) -> FakeCheck {
        self.lock().check.clone()
    }

    /// Routes packets to `dst` over the link `interface`.
    pub fn set_route(&self, dst: impl Into<std::net::IpAddr>, interface: &str) {
        self.lock().routes.insert(dst.into(), interface.to_string());
    }

    /// Behaves like a host where nftables does not work.
    pub fn without_nft(&self) {
        self.lock().no_nft = true;
    }

    /// Deleting the nftables table fails from now on.
    pub fn fail_nft_delete(&self) {
        self.lock().nft_delete_fails = true;
    }

    /// Another program holds UDP `port` from now on.
    pub fn take_udp_port(&self, port: u16) {
        self.lock().udp_taken.insert(port);
    }

    /// Reading the tc state fails from now on.
    pub fn fail_tc_state(&self) {
        self.lock().tc_state_fails = true;
    }

    /// Reading the links fails from now on.
    pub fn fail_links(&self) {
        self.lock().links_fail = true;
    }

    /// The packets of the WireGuard peer `key` come from `from` from now on
    /// (`None`: it sends none any more).
    pub fn wg_roam(&self, key: super::WgKey, from: Option<std::net::SocketAddr>) {
        let mut s = self.lock();
        match from {
            Some(from) => s.wg_roams.insert(key, from),
            None => s.wg_roams.remove(&key),
        };
    }

    /// Changes the WireGuard peer `key` of every device with it.
    pub fn change_wg_peer(&self, key: &super::WgKey, change: impl Fn(&mut super::WgPeerState)) {
        let mut s = self.lock();
        s.wireguard
            .values_mut()
            .flat_map(|(device, _)| &mut device.peers)
            .filter(|p| p.public_key == *key)
            .for_each(change);
    }

    /// Behaves like a kernel whose verifier refuses the programs that clamp
    /// the MSS (the others load).
    pub fn refuse_mss_programs(&self) {
        self.lock().refuse_mss = true;
    }

    /// Behaves like a kernel whose verifier refuses the programs that keep
    /// the split horizon (the others load).
    pub fn refuse_split_programs(&self) {
        self.lock().refuse_split = true;
    }

    /// Behaves like a kernel whose verifier refuses the programs with VLAN
    /// rules (the others load).
    pub fn refuse_vlan_programs(&self) {
        self.lock().refuse_vlan = true;
    }

    /// Behaves like a kernel whose verifier refuses the programs that learn
    /// the devices (the others load).
    pub fn refuse_learning_programs(&self) {
        self.lock().refuse_neigh = true;
    }

    /// Behaves like a kernel whose verifier refuses the programs that split
    /// packets.
    pub fn refuse_frag_programs(&self) {
        self.lock().refuse_frag = true;
    }

    /// Behaves like a kernel whose verifier refuses the blocks of the pacer
    /// (alone first, as the daemon loads them; the programs without them
    /// load).
    pub fn refuse_pacer_programs(&self) {
        self.lock().refuse_pacer = true;
    }

    /// Behaves like a kernel whose verifier refuses the programs with parts
    /// of a local breakout on interface `name` (the others load).
    pub fn refuse_breakout_programs_on(&self, name: &str) {
        self.lock().refuse_breakout.insert(name.to_string());
    }

    /// Behaves like a kernel that runs no BPF programs.
    pub fn without_bpf(&self) {
        self.lock().no_bpf = Some("no BPF".into());
    }

    /// The VLAN rules in nftables.
    pub fn nft_vlan(&self) -> BTreeSet<VlanRule> {
        self.lock().vlan.clone()
    }

    /// The nftables table as an older version left it, with its MSS, DHCP
    /// and VLAN rules.
    pub fn add_old_nft(
        &self,
        mss: &BTreeSet<MssRule>,
        dhcp: &BTreeSet<DhcpRule>,
        vlan: &BTreeSet<VlanRule>,
    ) {
        let mut s = self.lock();
        s.nft_table = true;
        s.mss.clone_from(mss);
        s.dhcp.clone_from(dhcp);
        s.vlan.clone_from(vlan);
    }

    /// The split horizon in the nftables table, as 1.1.x had it.
    pub fn add_old_split(&self, split: &BTreeSet<SplitRule>) {
        let mut s = self.lock();
        s.nft_table = true;
        s.split.clone_from(split);
    }

    /// The breakouts of `specs` as 1.1.x left them: their table with the
    /// table `bridge wanderlan-breakout` (which diverted the frames), and
    /// all the rest as now.
    pub fn add_old_breakout(&self, specs: &[super::breakout::BreakoutSpec]) {
        let want = super::breakout::wanted(specs);
        let mut s = self.lock();
        s.breakout = super::breakout::BreakoutState {
            nft: Some("1.1.x".into()),
            old_bridge: true,
            sysctls: s.breakout.sysctls.clone(),
            ..want
        };
        for (path, value) in specs.iter().flat_map(|spec| &spec.sysctls) {
            s.breakout.sysctls.insert(path.clone(), value.clone());
        }
    }

    /// Sets what [`super::breakout::BreakoutOps::uplinks`] reports.
    pub fn set_uplinks(&self, uplinks: super::breakout::Uplinks) {
        self.lock().uplinks = uplinks;
    }

    /// Sets a sysctl (`ipv4/conf/ens18/forwarding`).
    pub fn set_sysctl(&self, path: &str, value: &str) {
        self.lock()
            .breakout
            .sysctls
            .insert(path.to_string(), value.to_string());
    }

    /// The value of a sysctl.
    pub fn sysctl(&self, path: &str) -> Option<String> {
        self.lock().breakout.sysctls.get(path).cloned()
    }

    /// A root qdisc of someone else on a link (by name).
    pub fn add_foreign_root(&self, name: &str, kind: &str, handle: u32) {
        let mut s = self.lock();
        if let Some(index) = s.links.values().find(|l| l.name == name).map(|l| l.index) {
            let root = super::shape::RootQdisc {
                kind: kind.into(),
                handle,
                rate: None,
                overhead: None,
                diffserv: None,
                fq: None,
                counts: super::shape::QdiscCounts::default(),
            };
            s.roots.insert(index, root);
        }
    }

    /// Another overhead in the root qdisc of a link (by name), as a cake put
    /// in place without one has (0).
    pub fn set_root_overhead(&self, name: &str, overhead: i32) {
        let mut s = self.lock();
        if let Some(index) = s.links.values().find(|l| l.name == name).map(|l| l.index)
            && let Some(root) = s.roots.get_mut(&index)
        {
            root.overhead = Some(overhead);
        }
    }

    /// The root qdisc of a link (by name), other than the default.
    pub fn root(&self, name: &str) -> Option<super::shape::RootQdisc> {
        let s = self.lock();
        let index = s.links.values().find(|l| l.name == name)?.index;
        s.roots.get(&index).cloned()
    }

    /// Behaves like a kernel without cake.
    pub fn without_cake(&self) {
        self.lock().no_cake = true;
    }

    /// Returns a copy of the current state.
    pub fn state(&self) -> FakeState {
        self.lock().clone()
    }

    /// Returns and clears the call log.
    pub fn take_calls(&self) -> Vec<String> {
        std::mem::take(&mut self.lock().calls)
    }

    /// Looks up a link by name.
    pub fn link(&self, name: &str) -> Option<LinkState> {
        self.lock().links.values().find(|l| l.name == name).cloned()
    }

    /// tc state of a link by name.
    pub fn tc(&self, name: &str) -> IfTc {
        let s = self.lock();
        s.links
            .values()
            .find(|l| l.name == name)
            .and_then(|l| s.tc.get(&l.index).cloned())
            .unwrap_or_default()
    }

    /// A flower rule an older version left on a link (with a clsact
    /// qdisc).
    pub fn add_old_rule(&self, name: &str, rule: TcRule) {
        let mut s = self.lock();
        if let Some(index) = s.links.values().find(|l| l.name == name).map(|l| l.index) {
            let entry = s.tc.entry(index).or_default();
            entry.clsact = true;
            entry.old.push(rule);
        }
    }

    /// The spec of the program of a link in a direction.
    pub fn hook(&self, name: &str, direction: Direction) -> Option<HookSpec> {
        let s = self.lock();
        let index = s.links.values().find(|l| l.name == name)?.index;
        s.hooks.get(&(index, direction)).cloned()
    }

    /// The spec of the program on the TCX link of a link in a direction.
    pub fn tcx_hook(&self, name: &str, direction: Direction) -> Option<HookSpec> {
        let s = self.lock();
        let index = s.links.values().find(|l| l.name == name)?.index;
        s.tcx_hooks.get(&(index, direction)).cloned()
    }

    /// The bridge hands its untagged frames to netfilter (or not).
    pub fn set_bridge_netfilter(&self, on: bool) {
        self.lock().bridge_netfilter = on;
    }

    /// The programs go on TCX links (or on cls_bpf filters).
    pub fn set_tcx(&self, on: bool) {
        self.lock().tcx = on;
    }

    /// Putting a program on a TCX link fails from now on (the programs then
    /// go on cls_bpf).
    pub fn fail_tcx(&self) {
        self.lock().tcx_fails = true;
    }

    /// The tc state of a link by name, to change (with a clsact qdisc).
    fn with_tc(&self, name: &str, change: impl FnOnce(&mut IfTc)) {
        let mut s = self.lock();
        if let Some(index) = s.links.values().find(|l| l.name == name).map(|l| l.index) {
            let entry = s.tc.entry(index).or_default();
            entry.clsact = true;
            change(entry);
        }
    }

    /// [`FakeNet::with_tc`], a qdisc it adds one wanderlan added in this
    /// boot ([`IfTc::added`]).
    fn with_tc_ours(&self, name: &str, change: impl FnOnce(&mut IfTc)) {
        let mut s = self.lock();
        if let Some(index) = s.links.values().find(|l| l.name == name).map(|l| l.index) {
            let entry = s.tc.entry(index).or_default();
            entry.added |= !entry.clsact;
            entry.clsact = true;
            change(entry);
        }
    }

    /// An empty clsact qdisc someone else added to a link.
    pub fn add_foreign_clsact(&self, name: &str) {
        self.with_tc(name, |_| {});
    }

    /// Adds a foreign filter (not created by wanderlan) to a link.
    pub fn add_foreign_filter(&self, name: &str) {
        self.with_tc(name, |t| t.foreign += 1);
    }

    /// A filter of someone else (`what`) at a lower priority than our
    /// program: it runs before it.
    pub fn add_foreign_before(&self, name: &str, direction: Direction, what: &str) {
        self.with_tc(name, |t| t.foreign += 1);
        let mut s = self.lock();
        if let Some(index) = s.links.values().find(|l| l.name == name).map(|l| l.index) {
            s.before
                .entry((index, direction))
                .or_default()
                .push(what.to_string());
        }
    }

    /// A filter of someone else in the place of our program.
    pub fn add_foreign_at_slot(&self, name: &str, direction: Direction) {
        self.with_tc(name, |t| {
            t.taken.insert(direction);
        });
    }

    /// The VLAN filter an older version left in the place of our program.
    pub fn add_old_vlan(&self, name: &str, direction: Direction, rules: &[(u16, TcAction)]) {
        self.with_tc(name, |t| {
            t.hooks.insert(
                direction,
                HookState {
                    hash: None,
                    name: super::vlan::filter_name(direction, rules),
                    own: false,
                    before: Vec::new(),
                },
            );
        });
    }

    /// A flower rule of the oldest layout (a priority per VLAN,
    /// [`TcRule::legacy_prio`]) on a link.
    pub fn add_oldest_rule(&self, name: &str, rule: TcRule) {
        self.with_tc(name, |t| {
            if rule.legacy_prio() < super::hook::HOOK_PRIO {
                t.old.push(rule);
            } else {
                t.old_late.push(rule);
            }
        });
    }

    /// The filter an older version left that splits packets.
    pub fn add_old_frag(&self, name: &str) {
        self.with_tc(name, |t| t.old_frag = true);
    }

    /// The counter of a speed test a stopped daemon left (a qdisc it added
    /// for it in this boot is in the record of wanderlan).
    pub fn add_old_speed(&self, name: &str) {
        self.with_tc_ours(name, |t| t.old_speed = true);
    }

    /// A filter of the switch check: held by this daemon (a filter of
    /// someone else for the reconcile), or left by a daemon before.
    pub fn add_switch(&self, name: &str, filter: SwitchFilter, held: bool) {
        self.with_tc_ours(name, |t| {
            if held {
                t.foreign += 1;
                t.held_switch.insert(filter);
            } else {
                t.old_switch.insert(filter);
            }
        });
    }

    /// The program on `name` counts `n` more of `what` (as the kernel would:
    /// only where this daemon put the program in place).
    pub fn count(&self, name: &str, what: Count, n: u64) {
        let mut s = self.lock();
        let Some(index) = s.links.values().find(|l| l.name == name).map(|l| l.index) else {
            return;
        };
        let own =
            s.tc.get(&index)
                .is_some_and(|t| t.hooks.values().chain(t.tcx.values()).any(|h| h.own));
        if own {
            *s.counts.entry((index, what)).or_default() += n;
        }
    }

    /// As a new daemon finds the programs: what their names say, nothing
    /// it loaded itself, none of its counters.
    pub fn restart(&self) {
        let mut s = self.lock();
        s.counts.clear();
        for t in s.tc.values_mut() {
            for hook in t.hooks.values_mut() {
                hook.hash = parse_name(&hook.name).map(|n| n.hash);
                hook.own = false;
            }
            // (On TCX the names stay in the file of the daemon before.)
            for hook in t.tcx.values_mut() {
                hook.own = false;
            }
        }
    }

    /// Gives a link an IPv4 address.
    pub fn add_ipv4(&self, name: &str) {
        let mut s = self.lock();
        if let Some(index) = s.links.values().find(|l| l.name == name).map(|l| l.index) {
            s.ipv4.insert(index);
        }
    }

    /// Gives a link a global IPv6 address.
    pub fn add_ipv6(&self, name: &str) {
        let mut s = self.lock();
        if let Some(index) = s.links.values().find(|l| l.name == name).map(|l| l.index) {
            s.ipv6.insert(index);
        }
    }

    /// The link `name` goes away when a clsact qdisc is added to it.
    pub fn vanish_at_clsact(&self, name: &str) {
        self.lock().vanishes = Some(name.to_string());
    }

    /// A classic `ingress` qdisc on a link (in the place of clsact).
    pub fn add_ingress_qdisc(&self, name: &str) {
        let mut s = self.lock();
        if let Some(index) = s.links.values().find(|l| l.name == name).map(|l| l.index) {
            let entry = s.tc.entry(index).or_default();
            entry.ingress_qdisc = true;
            entry.taken = [Direction::Ingress, Direction::Egress].into();
        }
    }

    /// The table `ip wanderlan` as 1.1.x wrote it for `table`: rules that
    /// learn where its clients are (with their gates and sets) and rules
    /// that fix the source port of its tunnels through NAT.
    pub fn add_old_learn(&self, table: &super::nft_ip::LearnTable) {
        self.lock().learn = Some(super::nft_ip::LearnState {
            table: table.clone(),
            gates: table.ports().into_keys().collect(),
            sets: table
                .rules
                .iter()
                .map(|r| format!("ep-{}", r.client))
                .collect(),
            learn_chain: true,
            empty_chain: false,
            frag_chain: false,
            ip: true,
            ip6: false,
        });
    }

    /// Keepalives in the map of the learned endpoints.
    pub fn add_learned(&self, seen: &[super::nft_ip::Seen]) {
        self.lock().learned.extend_from_slice(seen);
    }

    /// VLAN entries of a link by name.
    pub fn vlans(&self, name: &str) -> PortVlans {
        let s = self.lock();
        s.links
            .values()
            .find(|l| l.name == name)
            .and_then(|l| s.vlans.get(&l.index).cloned())
            .unwrap_or_default()
    }
}

impl FakeState {
    fn alloc(&mut self) -> u32 {
        self.next_index += 1;
        self.next_index
    }

    fn name_taken(&self, name: &str) -> bool {
        self.links.values().any(|l| l.name == name)
    }

    /// The UDP port the tunnel interface `index` has (or takes when it
    /// comes up).
    fn udp_port(&self, index: u32) -> Option<u16> {
        match self.links.get(&index)?.kind {
            LinkKind::Vxlan(params) => Some(params.port),
            _ => Some(self.wireguard.get(&index)?.0.listen_port).filter(|p| *p != 0),
        }
    }

    /// The interface other than `index` that is up and has UDP `port` (the
    /// VXLAN interfaces of one port share it).
    fn udp_holder(&self, port: u16, index: u32) -> Option<&LinkState> {
        let vxlan = |l: &LinkState| matches!(l.kind, LinkKind::Vxlan(_));
        let own = self.links.get(&index).is_some_and(vxlan);
        self.links.values().find(|l| {
            l.index != index
                && l.admin_up
                && self.udp_port(l.index) == Some(port)
                && !(own && vxlan(l))
        })
    }

    fn detach(&mut self, index: u32) {
        if let Some(link) = self.links.get_mut(&index) {
            link.master = None;
            link.isolated = None;
        }
        self.vlans.remove(&index);
    }
}

impl NetOps for FakeNet {
    async fn links(&self) -> SysResult<Vec<LinkState>> {
        let s = self.lock();
        if s.links_fail {
            return Err(err("list links", "Operation not permitted"));
        }
        Ok(s.links.values().cloned().collect())
    }

    async fn address_links(&self) -> SysResult<(BTreeSet<u32>, BTreeSet<u32>)> {
        let s = self.lock();
        Ok((s.ipv4.clone(), s.ipv6.clone()))
    }

    async fn port_vlans(&self) -> SysResult<BTreeMap<u32, PortVlans>> {
        Ok(self
            .lock()
            .vlans
            .iter()
            .filter(|(_, v)| !v.is_empty())
            .map(|(k, v)| (*k, v.clone()))
            .collect())
    }

    async fn create_bridge(&self, name: &str, options: &BridgeOptions) -> SysResult<()> {
        let mut s = self.lock();
        s.calls.push(format!("create_bridge {name}"));
        if s.name_taken(name) {
            return Err(err("create bridge", "File exists"));
        }
        let index = s.alloc();
        s.links.insert(
            index,
            LinkState {
                index,
                name: name.to_string(),
                kind: LinkKind::Bridge(*options),
                link_type: super::ARPHRD_ETHER,
                alias: None,
                master: None,
                admin_up: false,
                oper_up: false,
                mtu: 1500,
                isolated: None,
                traffic: crate::api::Traffic::default(),
            },
        );
        Ok(())
    }

    async fn set_bridge_options(
        &self,
        index: u32,
        name: &str,
        options: &BridgeOptions,
    ) -> SysResult<()> {
        let mut s = self.lock();
        s.calls.push(format!("set_bridge_options {name}"));
        match s.links.get_mut(&index) {
            // The per-VLAN counters stay as the bridge was created.
            Some(link) if let LinkKind::Bridge(old) = link.kind => {
                link.kind = LinkKind::Bridge(BridgeOptions {
                    vlan_stats: old.vlan_stats,
                    ..*options
                });
                Ok(())
            }
            _ => Err(err("set bridge options", "not a bridge")),
        }
    }

    async fn create_vxlan(
        &self,
        name: &str,
        params: &VxlanParams,
        udp_csum: bool,
        mtu: u32,
    ) -> SysResult<()> {
        let mut s = self.lock();
        s.calls.push(format!(
            "create_vxlan {name} vni {} port {}{}{}",
            params.vni,
            params.port,
            match params.local {
                Some(local) => format!(" local {local}"),
                None => String::new(),
            },
            if udp_csum { " udpcsum" } else { "" }
        ));
        if s.name_taken(name) {
            return Err(err("create vxlan", "File exists"));
        }
        // Like the kernel: one VNI per UDP port.
        if s.links.values().any(|l| {
            matches!(l.kind, LinkKind::Vxlan(p) if p.vni == params.vni && p.port == params.port)
        }) {
            return Err(err(
                "create vxlan",
                "A VXLAN device with the specified VNI already exists",
            ));
        }
        let index = s.alloc();
        s.links.insert(
            index,
            LinkState {
                index,
                name: name.to_string(),
                kind: LinkKind::Vxlan(*params),
                link_type: super::ARPHRD_ETHER,
                alias: None,
                master: None,
                admin_up: false,
                oper_up: false,
                mtu,
                isolated: None,
                traffic: crate::api::Traffic::default(),
            },
        );
        Ok(())
    }

    async fn tunnel_remote(
        &self,
        index: u32,
    ) -> SysResult<Option<(std::net::IpAddr, Option<u16>)>> {
        let s = self.lock();
        // Like the kernel: the port only where it is not the interface's.
        Ok(s.remotes.get(&index).map(|remote| {
            let own = s.links.get(&index).and_then(|l| match l.kind {
                LinkKind::Vxlan(p) => Some(p.port),
                _ => None,
            });
            let port = (own != Some(remote.port())).then_some(remote.port());
            (remote.ip(), port)
        }))
    }

    async fn set_tunnel_remote(
        &self,
        index: u32,
        name: &str,
        _own_port: u16,
        remote: Option<std::net::SocketAddr>,
    ) -> SysResult<()> {
        let mut s = self.lock();
        match remote {
            Some(r) => s.calls.push(format!("set_tunnel_remote {name} {r}")),
            None => s.calls.push(format!("set_tunnel_remote {name} none")),
        }
        if !matches!(
            s.links.get(&index).map(|l| &l.kind),
            Some(LinkKind::Vxlan(_))
        ) {
            return Err(err("set tunnel remote", "Operation not supported"));
        }
        match remote {
            Some(r) => {
                s.remotes.insert(index, r);
            }
            None => {
                s.remotes.remove(&index);
            }
        }
        Ok(())
    }

    async fn create_veth(&self, name: &str, peer: &str, _mac: [u8; 6]) -> SysResult<()> {
        let mut s = self.lock();
        s.calls.push(format!("create_veth {name} {peer}"));
        if s.name_taken(name) || s.name_taken(peer) {
            return Err(err("create veth", "File exists"));
        }
        let mut ends = Vec::new();
        for n in [name, peer] {
            let index = s.alloc();
            s.links.insert(
                index,
                LinkState {
                    index,
                    name: n.to_string(),
                    kind: LinkKind::Other("veth".into()),
                    link_type: super::ARPHRD_ETHER,
                    alias: None,
                    master: None,
                    admin_up: false,
                    oper_up: false,
                    mtu: 1500,
                    isolated: None,
                    traffic: crate::api::Traffic::default(),
                },
            );
            ends.push(index);
        }
        s.peers.insert(ends[0], ends[1]);
        s.peers.insert(ends[1], ends[0]);
        Ok(())
    }

    async fn delete_link(&self, index: u32) -> SysResult<()> {
        let mut s = self.lock();
        let Some(link) = s.links.remove(&index) else {
            return Err(err("delete link", "No such device"));
        };
        s.calls.push(format!("delete_link {}", link.name));
        // Like the kernel: a veth goes with its peer.
        if let Some(peer) = s.peers.remove(&index) {
            s.peers.remove(&peer);
            s.links.remove(&peer);
            s.vlans.remove(&peer);
            s.tc.remove(&peer);
            s.hooks.retain(|(i, _), _| *i != peer);
            s.tcx_hooks.retain(|(i, _), _| *i != peer);
        }
        s.vlans.remove(&index);
        s.tc.remove(&index);
        s.roots.remove(&index);
        s.hooks.retain(|(i, _), _| *i != index);
        s.tcx_hooks.retain(|(i, _), _| *i != index);
        s.remotes.remove(&index);
        s.ipv4.remove(&index);
        s.ipv6.remove(&index);
        s.wireguard.remove(&index);
        let ports: Vec<u32> = s
            .links
            .values()
            .filter(|l| l.master == Some(index))
            .map(|l| l.index)
            .collect();
        for port in ports {
            s.detach(port);
        }
        Ok(())
    }

    async fn update_link(&self, index: u32, update: &LinkUpdate) -> SysResult<()> {
        let mut s = self.lock();
        let name = s
            .links
            .get(&index)
            .map(|l| l.name.clone())
            .ok_or_else(|| err("update link", "No such device"))?;
        s.calls.push(format!("update_link {name} {update:?}"));
        if let Some(master) = update.master {
            match master {
                None => s.detach(index),
                Some(bridge) => {
                    // Like the kernel: moving a port to another bridge
                    // first removes it (and its VLANs) from the old one.
                    if s.links
                        .get(&index)
                        .and_then(|l| l.master)
                        .is_some_and(|m| m != bridge)
                    {
                        s.detach(index);
                    }
                    let pvid = match s.links.get(&bridge).map(|l| &l.kind) {
                        Some(LinkKind::Bridge(o)) => o.default_pvid,
                        _ => return Err(err("attach", "master is not a bridge")),
                    };
                    if let Some(link) = s.links.get_mut(&index) {
                        link.master = Some(bridge);
                        link.isolated = Some(false);
                    }
                    if pvid != 0 {
                        s.vlans
                            .entry(index)
                            .or_default()
                            .insert(pvid, VlanFlags::NATIVE);
                    }
                }
            }
        }
        // Like the kernel: the UDP socket of a tunnel opens when it comes
        // up.
        if update.up == Some(true)
            && let Some(port) = s.udp_port(index)
            && s.udp_holder(port, index).is_some()
        {
            return Err(err("update link", "Address in use"));
        }
        let link = s
            .links
            .get_mut(&index)
            .ok_or_else(|| err("update link", "No such device"))?;
        if let Some(up) = update.up {
            link.admin_up = up;
            link.oper_up = up;
        }
        if let Some(mtu) = update.mtu {
            link.mtu = mtu;
        }
        if let Some(alias) = &update.alias {
            link.alias = Some(alias.clone());
        }
        Ok(())
    }

    async fn set_port_isolated(&self, index: u32, isolated: bool) -> SysResult<()> {
        let mut s = self.lock();
        let link = s
            .links
            .get_mut(&index)
            .ok_or_else(|| err("set isolated", "No such device"))?;
        if link.master.is_none() {
            return Err(err("set isolated", "not a bridge port"));
        }
        link.isolated = Some(isolated);
        let name = link.name.clone();
        s.calls.push(format!("set_port_isolated {name} {isolated}"));
        Ok(())
    }

    async fn add_vlans(
        &self,
        index: u32,
        bridge_self: bool,
        vlans: &[(u16, VlanFlags)],
    ) -> SysResult<()> {
        let mut s = self.lock();
        let link = s
            .links
            .get(&index)
            .ok_or_else(|| err("add vlans", "No such device"))?;
        let is_bridge = matches!(link.kind, LinkKind::Bridge(_));
        if bridge_self != is_bridge || (!is_bridge && link.master.is_none()) {
            return Err(err("add vlans", "Operation not supported"));
        }
        let name = link.name.clone();
        s.calls.push(format!("add_vlans {name} {}", vlans.len()));
        let entries = s.vlans.entry(index).or_default();
        for (vid, flags) in vlans {
            if flags.pvid {
                for f in entries.values_mut() {
                    f.pvid = false;
                }
            }
            entries.insert(*vid, *flags);
        }
        Ok(())
    }

    async fn flush_fdb(&self, _bridge: u32, name: &str) -> SysResult<()> {
        self.lock().calls.push(format!("flush_fdb {name}"));
        Ok(())
    }

    async fn del_vlans(&self, index: u32, _bridge_self: bool, vids: &[u16]) -> SysResult<()> {
        let mut s = self.lock();
        let name = s
            .links
            .get(&index)
            .map(|l| l.name.clone())
            .ok_or_else(|| err("del vlans", "No such device"))?;
        s.calls.push(format!("del_vlans {name} {}", vids.len()));
        if let Some(entries) = s.vlans.get_mut(&index) {
            for vid in vids {
                entries.remove(vid);
            }
        }
        Ok(())
    }

    async fn create_wireguard(&self, name: &str, mtu: u32) -> SysResult<()> {
        let mut s = self.lock();
        s.calls.push(format!("create_wireguard {name}"));
        if s.no_wireguard {
            return Err(err("create wireguard", "Operation not supported"));
        }
        if s.name_taken(name) {
            return Err(err("create wireguard", "File exists"));
        }
        let index = s.alloc();
        s.links.insert(
            index,
            LinkState {
                index,
                name: name.to_string(),
                kind: LinkKind::Other("wireguard".into()),
                link_type: 65534,
                alias: None,
                master: None,
                admin_up: false,
                oper_up: false,
                mtu,
                isolated: None,
                traffic: crate::api::Traffic::default(),
            },
        );
        s.wireguard
            .insert(index, (super::WgDevice::default(), None));
        Ok(())
    }

    async fn wireguard(&self, index: u32) -> SysResult<Option<super::WgDevice>> {
        let mut guard = self.lock();
        let s = &mut *guard;
        let Some((device, _)) = s.wireguard.get_mut(&index) else {
            return Ok(None);
        };
        for peer in &mut device.peers {
            if let Some(from) = s.wg_roams.get(&peer.public_key) {
                peer.endpoint = Some(*from);
                peer.handshake = Some(std::time::SystemTime::now());
            }
        }
        Ok(Some(device.clone()))
    }

    async fn set_wireguard(
        &self,
        index: u32,
        name: &str,
        private_key: &crate::identity::WgSecret,
        port: u16,
    ) -> SysResult<()> {
        let mut s = self.lock();
        s.calls.push(format!("set_wireguard {name} port {port}"));
        // Like the kernel: a device that is up keeps the port it has where
        // another has the new one; one that is down takes it once it is up.
        let up = s.links.get(&index).is_some_and(|l| l.admin_up);
        if s.udp_taken.contains(&port) || (up && s.udp_holder(port, index).is_some()) {
            return Err(err("set wireguard", "Address in use"));
        }
        // (0: a port of the kernel's choice.)
        let port = if port == 0 {
            40000 + u16::try_from(index).unwrap_or_default()
        } else {
            port
        };
        let Some((device, key)) = s.wireguard.get_mut(&index) else {
            return Err(err("set wireguard", "Operation not supported"));
        };
        device.listen_port = port;
        device.public_key = Some(private_key.public_key());
        *key = Some(private_key.clone());
        Ok(())
    }

    async fn set_wg_peers(
        &self,
        index: u32,
        name: &str,
        upsert: &[super::WgPeerSet],
        remove: &[super::WgKey],
    ) -> SysResult<()> {
        let mut s = self.lock();
        s.calls.push(format!(
            "set_wg_peers {name} +{} -{}",
            upsert.len(),
            remove.len()
        ));
        let Some((device, _)) = s.wireguard.get_mut(&index) else {
            return Err(err("set wireguard peers", "Operation not supported"));
        };
        device.peers.retain(|p| !remove.contains(&p.public_key));
        for set in upsert {
            let at = match device
                .peers
                .iter()
                .position(|p| p.public_key == set.public_key)
            {
                Some(at) => at,
                None => {
                    device.peers.push(super::WgPeerState {
                        public_key: set.public_key,
                        psk: crate::identity::WgSecret::from_bytes([0; 32]),
                        endpoint: None,
                        endpoint_set: None,
                        keepalive: 0,
                        allowed: Vec::new(),
                        handshake: None,
                        rx_bytes: 0,
                        tx_bytes: 0,
                    });
                    device.peers.len() - 1
                }
            };
            let peer = &mut device.peers[at];
            peer.psk = set.psk.clone();
            if set.endpoint.is_some() {
                peer.endpoint = set.endpoint;
            }
            let last = peer.endpoint_set;
            peer.endpoint_set = set
                .endpoint
                .map(|e| super::EndpointSet::next(last.as_ref(), e, std::time::Instant::now()));
            peer.keepalive = set.keepalive;
            peer.allowed = set
                .allowed()
                .into_iter()
                .map(|(a, prefix)| (std::net::IpAddr::V4(a), prefix))
                .collect();
        }
        Ok(())
    }

    async fn add_inner_address(
        &self,
        index: u32,
        name: &str,
        address: std::net::Ipv4Addr,
    ) -> SysResult<()> {
        let mut s = self.lock();
        s.calls.push(format!("add_inner_address {name} {address}"));
        let Some((device, _)) = s.wireguard.get_mut(&index) else {
            return Err(err("add address", "No such device"));
        };
        device.addresses.insert(address);
        Ok(())
    }

    async fn del_inner_address(
        &self,
        index: u32,
        name: &str,
        address: std::net::Ipv4Addr,
    ) -> SysResult<()> {
        let mut s = self.lock();
        s.calls.push(format!("del_inner_address {name} {address}"));
        if let Some((device, _)) = s.wireguard.get_mut(&index) {
            device.addresses.remove(&address);
        }
        Ok(())
    }

    async fn set_inner_route(
        &self,
        index: u32,
        name: &str,
        address: std::net::Ipv4Addr,
        add: bool,
        mtu: Option<u16>,
    ) -> SysResult<()> {
        let mut s = self.lock();
        s.calls.push(format!(
            "{} route {address} dev {name}{}",
            if add { "add" } else { "del" },
            mtu.map_or_else(String::new, |m| format!(" mtu {m}"))
        ));
        let Some((device, _)) = s.wireguard.get_mut(&index) else {
            return Err(err("set route", "No such device"));
        };
        if add {
            device.routes.insert(address, mtu);
        } else {
            device.routes.remove(&address);
        }
        Ok(())
    }

    fn wireguard_unavailable(&self) -> Option<String> {
        self.lock()
            .no_wireguard
            .then(|| "this kernel has no WireGuard (module wireguard)".to_string())
    }
}

impl FakeState {
    /// Why the program for `spec` on interface `index` (`None`: not known
    /// yet) cannot be loaded; a refusal of the verifier is remembered
    /// ([`TcOps::hooks_refused`]).
    fn load_error(&mut self, index: Option<u32>, spec: &HookSpec) -> Option<String> {
        if let Some(why) = &self.no_bpf {
            return Some(why.clone());
        }
        let why = "load the BPF program: Permission denied".to_string();
        if self.refuse_pacer && spec.pacer {
            // The blocks alone are refused first, as the kernel's are.
            let alone = HookSpec::measuring(spec.direction);
            self.refused_hooks.insert(alone.hash(), why.clone());
            return Some(why);
        }
        let refuse_breakout = spec.breakout != super::hook::BreakoutHook::default()
            && index
                .and_then(|index| self.links.get(&index))
                .is_some_and(|l| self.refuse_breakout.contains(&l.name));
        let refused = (self.refuse_mss && spec.mss.is_some())
            || (self.refuse_split && !spec.split.is_empty())
            || (self.refuse_vlan && !spec.vlan.is_empty())
            || (self.refuse_neigh && spec.neigh.is_some())
            || (self.refuse_frag && spec.frag.is_some())
            || refuse_breakout;
        if refused {
            let helper = HookSpec {
                access: super::bpf::Access::Helper,
                ..spec.clone()
            };
            self.refused_hooks.insert(helper.hash(), why.clone());
        }
        refused.then_some(why)
    }
}

impl TcOps for FakeNet {
    async fn tc_state(&self) -> SysResult<BTreeMap<u32, IfTc>> {
        let mut s = self.lock();
        if s.tc_state_fails {
            return Err(err("list tc filters", "Operation not supported"));
        }
        // The counters go with the last program of this daemon there.
        let counting: BTreeSet<u32> =
            s.tc.iter()
                .filter(|(_, t)| t.hooks.values().chain(t.tcx.values()).any(|h| h.own))
                .map(|(index, _)| *index)
                .collect();
        s.counts.retain(|(index, _), _| counting.contains(index));
        Ok(s.tc
            .iter()
            .filter(|(_, t)| t.clsact || t.ingress_qdisc || !t.tcx.is_empty())
            .map(|(k, v)| {
                let mut v = v.clone();
                for (direction, hook) in &mut v.hooks {
                    hook.before = s.before.get(&(*k, *direction)).cloned().unwrap_or_default();
                }
                (*k, v)
            })
            .collect())
    }

    async fn add_clsact(&self, index: u32) -> SysResult<()> {
        let mut s = self.lock();
        s.calls.push(format!("add_clsact #{index}"));
        let name = s.links.get(&index).map(|l| l.name.clone());
        if name.is_some() && name == s.vanishes {
            s.links.remove(&index);
            s.tc.remove(&index);
            return Err(err("add clsact", "No such device"));
        }
        let entry = s.tc.entry(index).or_default();
        if entry.clsact || entry.ingress_qdisc {
            return Err(err("add clsact", "File exists"));
        }
        entry.clsact = true;
        entry.added = true;
        Ok(())
    }

    async fn del_clsact(&self, index: u32) -> SysResult<()> {
        let mut s = self.lock();
        s.calls.push(format!("del_clsact #{index}"));
        s.hooks.retain(|(i, _), _| *i != index);
        // (The TCX links stay: they need no qdisc.)
        match s.tc.remove(&index) {
            Some(t) if t.clsact => {
                if !t.tcx.is_empty() {
                    let left = IfTc {
                        tcx: t.tcx,
                        ..IfTc::default()
                    };
                    s.tc.insert(index, left);
                }
                Ok(())
            }
            _ => Err(err("del clsact", "No such file or directory")),
        }
    }

    async fn del_tc_rule(&self, index: u32, rule: &TcRule) -> SysResult<()> {
        let mut s = self.lock();
        s.calls
            .push(format!("del_tc_rule #{index} {}", rule.cookie()));
        let entry = s.tc.entry(index).or_default();
        let before = entry.old.len() + entry.old_late.len();
        let other = |r: &TcRule| !(r.direction == rule.direction && r.handle() == rule.handle());
        entry.old.retain(other);
        entry.old_late.retain(other);
        if entry.old.len() + entry.old_late.len() == before {
            return Err(err("del tc rule", "No such file or directory"));
        }
        Ok(())
    }

    fn load_hook(&self, spec: &HookSpec) -> SysResult<()> {
        let mut s = self.lock();
        s.calls.push(format!("load_hook {}", spec.name()));
        match s.load_error(None, spec) {
            Some(why) => Err(err("put the BPF program in place", &why)),
            None => Ok(()),
        }
    }

    async fn set_hook(&self, index: u32, spec: &HookSpec) -> SysResult<()> {
        let mut s = self.lock();
        s.calls.push(format!("set_hook #{index} {}", spec.name()));
        let op = "put the BPF program in place";
        if let Some(why) = s.load_error(Some(index), spec) {
            return Err(err(op, &why));
        }
        let entry = s.tc.entry(index).or_default();
        if !entry.clsact {
            return Err(err(op, "no clsact qdisc"));
        }
        if entry.taken.contains(&spec.direction) {
            return Err(err(op, "a filter of someone else is there"));
        }
        // Like the kernel: no BPF filter at a priority with flower rules.
        if entry
            .old_late
            .iter()
            .any(|r| r.direction == spec.direction && r.legacy_prio() == super::hook::HOOK_PRIO)
        {
            return Err(err(op, "Invalid argument"));
        }
        entry.hooks.insert(
            spec.direction,
            HookState {
                hash: Some(spec.hash()),
                name: spec.name(),
                own: true,
                before: Vec::new(),
            },
        );
        s.hooks.insert((index, spec.direction), spec.clone());
        Ok(())
    }

    async fn del_hook(&self, index: u32, direction: Direction) -> SysResult<()> {
        let mut s = self.lock();
        let dir = match direction {
            Direction::Ingress => "ingress",
            Direction::Egress => "egress",
        };
        s.calls.push(format!("del_hook #{index} {dir}"));
        s.hooks.remove(&(index, direction));
        let removed =
            s.tc.get_mut(&index)
                .and_then(|entry| entry.hooks.remove(&direction));
        match removed {
            Some(_) => Ok(()),
            None => Err(err("remove the BPF program", "No such file or directory")),
        }
    }

    async fn set_tcx_hook(&self, index: u32, spec: &HookSpec) -> SysResult<()> {
        let mut s = self.lock();
        s.calls
            .push(format!("set_tcx_hook #{index} {}", spec.name()));
        let op = "put the BPF program in place (TCX)";
        if let Some(why) = &s.no_bpf {
            return Err(err(op, why));
        }
        if s.tcx_fails {
            s.tcx = false;
            return Err(err(op, "Invalid argument"));
        }
        if !s.links.contains_key(&index) {
            return Err(err(op, "No such device"));
        }
        if let Some(why) = s.load_error(Some(index), spec) {
            return Err(err(op, &why));
        }
        s.tc.entry(index).or_default().tcx.insert(
            spec.direction,
            HookState {
                hash: Some(spec.hash()),
                name: spec.name(),
                own: true,
                before: Vec::new(),
            },
        );
        s.tcx_hooks.insert((index, spec.direction), spec.clone());
        Ok(())
    }

    async fn del_tcx_hook(&self, index: u32, direction: Direction) -> SysResult<()> {
        let mut s = self.lock();
        let dir = match direction {
            Direction::Ingress => "ingress",
            Direction::Egress => "egress",
        };
        s.calls.push(format!("del_tcx_hook #{index} {dir}"));
        s.tcx_hooks.remove(&(index, direction));
        if let Some(entry) = s.tc.get_mut(&index) {
            entry.tcx.remove(&direction);
            if entry.tcx.is_empty() && !entry.clsact && !entry.ingress_qdisc {
                s.tc.remove(&index);
            }
        }
        Ok(())
    }

    fn tcx(&self) -> bool {
        self.lock().tcx
    }

    async fn del_old_frag(&self, index: u32) -> SysResult<()> {
        let mut s = self.lock();
        s.calls.push(format!("del_old_frag #{index}"));
        match s.tc.get_mut(&index) {
            Some(entry) if entry.old_frag => {
                entry.old_frag = false;
                Ok(())
            }
            _ => Err(err(
                "remove the filter of an older version that splits packets",
                "No such file or directory",
            )),
        }
    }

    async fn del_old_speed(&self, index: u32) -> SysResult<()> {
        let mut s = self.lock();
        s.calls.push(format!("del_old_speed #{index}"));
        if let Some(entry) = s.tc.get_mut(&index) {
            entry.old_speed = false;
        }
        Ok(())
    }

    async fn del_switch(&self, index: u32, filter: SwitchFilter) -> SysResult<()> {
        let mut s = self.lock();
        s.calls.push(format!("del_switch #{index} {filter:?}"));
        if let Some(entry) = s.tc.get_mut(&index) {
            entry.old_switch.remove(&filter);
            if entry.held_switch.remove(&filter) {
                entry.foreign -= 1;
            }
        }
        Ok(())
    }

    fn bpf_unavailable(&self) -> Option<String> {
        self.lock().no_bpf.clone()
    }

    fn hooks_refused(&self) -> BTreeMap<u32, String> {
        self.lock().refused_hooks.clone()
    }

    async fn hook_counts(&self) -> SysResult<BTreeMap<(u32, Count), u64>> {
        Ok(self.lock().counts.clone())
    }
}

impl NftOps for FakeNet {
    async fn nft_state(&self) -> SysResult<Option<NftState>> {
        let s = self.lock();
        if s.no_nft {
            return Err(err("list nftables tables", "nft: command not found"));
        }
        Ok(s.nft_table.then(|| NftState {
            mss: s.mss.clone(),
            split: s.split.iter().map(SplitRule::comment).collect(),
            dhcp: s.dhcp.clone(),
            vlan: s.vlan.clone(),
        }))
    }

    async fn delete_table(&self) -> SysResult<()> {
        let mut s = self.lock();
        s.calls.push("delete_table".into());
        if s.nft_delete_fails {
            return Err(err(
                "delete nftables table bridge wanderlan",
                "Device or resource busy",
            ));
        }
        s.mss.clear();
        s.split.clear();
        s.dhcp.clear();
        s.vlan.clear();
        if !std::mem::take(&mut s.nft_table) {
            return Err(err("delete table", "No such file or directory"));
        }
        Ok(())
    }
}

impl super::nft_ip::LearnOps for FakeNet {
    async fn learn_state(&self) -> SysResult<Option<super::nft_ip::LearnState>> {
        Ok(self.lock().learn.clone())
    }

    async fn set_learn(&self, table: &super::nft_ip::LearnTable) -> SysResult<()> {
        let mut s = self.lock();
        let ports: Vec<String> = table.notrack.iter().map(u16::to_string).collect();
        let ports6: Vec<String> = table.notrack6.iter().map(u16::to_string).collect();
        if ports6.is_empty() {
            s.calls.push(format!("set_learn {}", ports.join(",")));
        } else {
            s.calls.push(format!(
                "set_learn {} ip6 {}",
                ports.join(","),
                ports6.join(",")
            ));
        }
        // Like `nft`: the connection tracking exceptions, and nothing of
        // older versions.
        s.learn = Some(super::nft_ip::LearnState::written(table));
        Ok(())
    }

    async fn set_pmtu(&self, table: &super::nft_ip::LearnTable) -> SysResult<()> {
        let mut s = self.lock();
        s.calls.push("set_pmtu".into());
        if let Some(learn) = s.learn.as_mut() {
            learn.table.shield.pmtu.clone_from(&table.shield.pmtu);
            learn.table.shield.pmtu6.clone_from(&table.shield.pmtu6);
        }
        Ok(())
    }

    async fn delete_learn(&self) -> SysResult<()> {
        let mut s = self.lock();
        s.calls.push("delete_learn".into());
        match s.learn.take() {
            Some(_) => Ok(()),
            None => Err(err("delete table", "No such file or directory")),
        }
    }

    async fn learned(&self) -> SysResult<Vec<super::nft_ip::Seen>> {
        Ok(self.lock().learned.clone())
    }

    async fn pmtu_drops(&self) -> SysResult<super::nft_ip::PmtuDrops> {
        Ok(self.lock().pmtu_drops)
    }
}

impl ObserveOps for FakeNet {
    async fn fdb(&self) -> SysResult<Vec<FdbEntry>> {
        Ok(self.lock().fdb.clone())
    }

    fn watch_fdb(&self) -> SysResult<tokio::sync::mpsc::Receiver<FdbEvent>> {
        let (_tx, rx) = tokio::sync::mpsc::channel(1);
        Ok(rx)
    }

    fn watch_links(&self) -> SysResult<tokio::sync::mpsc::Receiver<super::observe::LinkEvent>> {
        let (_tx, rx) = tokio::sync::mpsc::channel(1);
        Ok(rx)
    }

    async fn vlan_stats(&self) -> SysResult<Vec<VlanCounters>> {
        Ok(self.lock().vlan_counters.clone())
    }

    async fn output_interface(
        &self,
        dst: std::net::IpAddr,
        _src: Option<std::net::IpAddr>,
    ) -> SysResult<Option<u32>> {
        let s = self.lock();
        Ok(s.routes
            .get(&dst)
            .and_then(|name| s.links.values().find(|l| l.name == *name).map(|l| l.index)))
    }
}

impl super::shape::ShapeOps for FakeNet {
    async fn shape_state(&self) -> super::shape::ShapeState {
        let s = self.lock();
        super::shape::ShapeState {
            roots: s.roots.clone(),
            queues: std::collections::BTreeMap::new(),
            error: None,
            unavailable: s.cake_missing.then(|| "no cake".to_string()),
            fq_unavailable: None,
        }
    }

    async fn set_shaper(
        &self,
        index: u32,
        bps: u64,
        diffserv4: bool,
        overhead: Option<u16>,
    ) -> SysResult<()> {
        let mut s = self.lock();
        s.calls
            .push(format!("set_shaper #{index} {bps} {diffserv4}"));
        if s.no_cake {
            s.cake_missing = true;
            return Err(err("set shaper", "No such file or directory"));
        }
        if !s.links.contains_key(&index) {
            return Err(err("set shaper", "No such device"));
        }
        if s.roots
            .get(&index)
            .is_some_and(|r| r.owner() == super::shape::Owner::Foreign)
        {
            return Err(err("set shaper", "a root qdisc of someone else replaced"));
        }
        let counts = s.roots.get(&index).map(|r| r.counts).unwrap_or_default();
        // (Without one, as it was.)
        let overhead = overhead.map_or_else(
            || s.roots.get(&index).and_then(|r| r.overhead).unwrap_or(0),
            i32::from,
        );
        let root = super::shape::RootQdisc {
            kind: super::shape::CAKE_KIND.into(),
            handle: super::shape::CAKE_HANDLE,
            rate: Some(super::shape::cake_rate(bps)),
            overhead: Some(overhead),
            diffserv: Some(super::shape::diffserv_mode(diffserv4)),
            fq: None,
            counts,
        };
        s.roots.insert(index, root);
        Ok(())
    }

    async fn del_shaper(&self, index: u32) -> SysResult<()> {
        let mut s = self.lock();
        s.calls.push(format!("del_shaper #{index}"));
        // (One of someone else stays.)
        if s.roots
            .get(&index)
            .is_some_and(|r| r.owner() == super::shape::Owner::Cake)
        {
            s.roots.remove(&index);
        }
        Ok(())
    }

    async fn set_fq(&self, index: u32, options: super::shape::FqOptions) -> SysResult<()> {
        let mut s = self.lock();
        s.calls.push(format!("set_fq #{index}"));
        if !s.links.contains_key(&index) {
            return Err(err("set fq", "No such device"));
        }
        if s.roots
            .get(&index)
            .is_some_and(|r| r.owner() == super::shape::Owner::Foreign)
        {
            return Err(err("set fq", "a root qdisc of someone else replaced"));
        }
        let counts = s.roots.get(&index).map(|r| r.counts).unwrap_or_default();
        let root = super::shape::RootQdisc {
            kind: super::shape::FQ_KIND.into(),
            handle: super::shape::FQ_HANDLE,
            rate: None,
            overhead: None,
            diffserv: None,
            fq: Some(options),
            counts,
        };
        s.roots.insert(index, root);
        Ok(())
    }

    async fn del_fq(&self, index: u32) -> SysResult<()> {
        let mut s = self.lock();
        s.calls.push(format!("del_fq #{index}"));
        // (One of someone else stays.)
        if s.roots
            .get(&index)
            .is_some_and(|r| r.owner() == super::shape::Owner::Fq)
        {
            s.roots.remove(&index);
        }
        Ok(())
    }
}

impl super::breakout::BreakoutOps for FakeNet {
    async fn uplinks(&self) -> SysResult<super::breakout::Uplinks> {
        Ok(self.lock().uplinks.clone())
    }

    fn bridge_netfilter(&self) -> bool {
        self.lock().bridge_netfilter
    }

    async fn breakout_state(
        &self,
        sysctls: &[String],
    ) -> SysResult<super::breakout::BreakoutState> {
        let s = self.lock();
        let exists = |name: &str| s.name_taken(name);
        let b = &s.breakout;
        Ok(super::breakout::BreakoutState {
            nft: b.nft.clone(),
            old_bridge: b.old_bridge,
            upnp: b.upnp.clone(),
            fastpath: b.fastpath.clone(),
            rules: b.rules.clone(),
            routes: b
                .routes
                .iter()
                .filter(|r| exists(&r.dev))
                .cloned()
                .collect(),
            addresses: b.addresses.iter().filter(|a| exists(a)).cloned().collect(),
            fdb: b.fdb.iter().filter(|f| exists(&f.port)).cloned().collect(),
            sysctls: sysctls
                .iter()
                .filter_map(|p| b.sysctls.get(p).map(|v| (p.clone(), v.clone())))
                .collect(),
            changed: b.changed.clone(),
        })
    }

    async fn set_breakout(&self, specs: &[super::breakout::BreakoutSpec]) -> SysResult<()> {
        let mut s = self.lock();
        s.calls.push(format!("set_breakout {}", specs.len()));
        let want = super::breakout::wanted(specs);
        for (path, changed) in std::mem::take(&mut s.breakout.changed) {
            if want.sysctls.contains_key(&path) {
                s.breakout.changed.insert(path, changed);
            } else if s.breakout.sysctls.get(&path) == Some(&changed.set) {
                s.breakout.sysctls.insert(path, changed.original);
            }
        }
        for (path, value) in &want.sysctls {
            let current = s.breakout.sysctls.get(path).cloned();
            if current.as_deref() == Some(value.as_str()) {
                continue;
            }
            if s.sysctl_read_only {
                return Err(err(&format!("set sysctl {path}"), "Read-only file system"));
            }
            let own = path
                .split('/')
                .nth(2)
                .is_some_and(crate::breakout::is_breakout_name);
            if !own && !s.breakout.changed.contains_key(path) {
                s.breakout.changed.insert(
                    path.clone(),
                    super::breakout::Changed {
                        original: current.unwrap_or_default(),
                        set: value.clone(),
                        global: None,
                    },
                );
            }
            s.breakout.sysctls.insert(path.clone(), value.clone());
        }
        for name in specs.iter().flat_map(|spec| [&spec.router, &spec.port]) {
            if !s.name_taken(name) {
                return Err(err(
                    "set up the breakout",
                    &format!("interface {name} vanished"),
                ));
            }
        }
        s.breakout.nft = want.nft;
        s.breakout.old_bridge = false;
        s.breakout.upnp = want.upnp;
        s.breakout.fastpath = want.fastpath;
        s.breakout.rules = want.rules;
        s.breakout.routes = want.routes;
        s.breakout.addresses = want.addresses;
        s.breakout.fdb = want.fdb;
        Ok(())
    }

    async fn delete_breakout(&self) -> SysResult<()> {
        let mut s = self.lock();
        s.calls.push("delete_breakout".into());
        s.breakout.nft = None;
        s.breakout.old_bridge = false;
        s.breakout.upnp = None;
        s.breakout.fastpath.clear();
        s.breakout.rules.clear();
        s.breakout.routes.clear();
        s.breakout.addresses.clear();
        s.breakout.fdb.clear();
        for (path, changed) in std::mem::take(&mut s.breakout.changed) {
            if s.breakout.sysctls.get(&path) == Some(&changed.set) {
                s.breakout.sysctls.insert(path, changed.original);
            }
        }
        Ok(())
    }

    async fn routers6(&self) -> SysResult<Vec<super::breakout::Router6>> {
        Ok(self.lock().routers6.clone())
    }

    fn check_gateway(&self, key: &crate::fwcheck::GwKey) -> SysResult<Option<[u8; 6]>> {
        Ok(self.lock().check.gateways.get(key).copied())
    }

    fn check_probe_add(&self, key: &crate::fwcheck::ProbeKey) -> SysResult<()> {
        let mut s = self.lock();
        if s.check.full && !s.check.probes.contains_key(key) {
            return Err(err(
                &format!("add to the BPF map {}", crate::fwcheck::PROBE_MAP),
                "no space left",
            ));
        }
        s.check.probes.insert(*key, None);
        Ok(())
    }

    fn check_probe_answer(
        &self,
        key: &crate::fwcheck::ProbeKey,
    ) -> SysResult<Option<crate::fwcheck::ProbeAnswer>> {
        Ok(self.lock().check.probes.get(key).copied().flatten())
    }

    fn check_probe_remove(&self, key: &crate::fwcheck::ProbeKey) -> SysResult<()> {
        self.lock().check.probes.remove(key);
        Ok(())
    }

    fn check_pending(&self, count: u32) -> SysResult<()> {
        self.lock().check.pending = count;
        Ok(())
    }

    async fn delete_docker_accept(&self) {
        self.lock().calls.push("delete_docker_accept".into());
    }
}
