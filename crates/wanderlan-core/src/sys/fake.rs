//! In-memory model of the kernel networking state for tests.
//!
//! It mirrors the kernel behaviour wanderlan relies on: ports get the
//! bridge's default PVID when attached, deleting a bridge detaches its ports,
//! VLAN entries only exist on bridge ports, only one PVID per port.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard};

use std::collections::BTreeSet;

use super::nft::{DhcpRule, MssRule, NftOps, NftState, SplitRule, VlanRule};
use super::observe::{FdbEntry, FdbEvent, ObserveOps, VlanCounters};
use super::tc::{IfTc, TcOps, TcRule};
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
    /// MSS rules; `None` if the nftables table does not exist.
    pub mss: Option<BTreeSet<MssRule>>,
    /// Split horizon rules (in the same table).
    pub split: BTreeSet<SplitRule>,
    /// Broadcast DHCP rules (in the same table).
    pub dhcp: BTreeSet<DhcpRule>,
    /// VLAN translation rules (in the same table).
    pub vlan: BTreeSet<VlanRule>,
    /// A kernel without the tc action `vlan`: translation rules fail.
    pub no_tc_vlan: bool,
    /// Why this kernel cannot split packets (no BPF).
    pub no_frag: Option<String>,
    /// A translation rule failed for that.
    tc_vlan_missed: bool,
    /// nftables cannot rewrite VLAN IDs either (an older kernel).
    no_nft_vlan: bool,
    /// nftables without bridge meta: tables that use it fail.
    pub no_bridge_meta: bool,
    /// A table of the breakout failed for that.
    bridge_meta_missed: bool,
    /// Bridge FDB entries.
    pub fdb: Vec<FdbEntry>,
    /// Log of all mutating calls, e.g. `create_bridge br0`.
    pub calls: Vec<String>,
    /// Per-VLAN counters reported by [`ObserveOps::vlan_stats`].
    pub vlan_counters: Vec<VlanCounters>,
    /// Routes for [`ObserveOps::output_interface`]: destination → link name.
    pub routes: BTreeMap<std::net::Ipv4Addr, String>,
    /// A kernel without per-VLAN counters per port: bridges come without.
    pub no_vlan_stats: bool,
    /// nftables does not work (no `nft`, no bridge family).
    pub no_nft: bool,
    /// The next `set_nft_rules` fails (once).
    pub fail_nft_set: bool,
    /// Deleting the nftables table fails (the table stays).
    pub nft_delete_fails: bool,
    /// Reading the tc state fails.
    pub tc_state_fails: bool,
    /// VLAN interfaces cannot be created (one of the user's own has the
    /// VLAN of the port).
    pub create_vlan_fails: bool,
    /// Where the VXLAN interfaces send to (their default FDB entry), by
    /// index.
    pub remotes: BTreeMap<u32, std::net::SocketAddrV4>,
    /// The table `ip wanderlan`, if it exists.
    pub learn: Option<super::nft_ip::LearnState>,
    /// What its sets hold.
    pub learned: BTreeMap<String, Vec<super::nft_ip::Learned>>,
    /// The other end of each veth, by index.
    pub peers: BTreeMap<u32, u32>,
    /// The kernel parts of the local breakout (sysctls: the values of the
    /// sysctls there are, by path).
    pub breakout: super::breakout::BreakoutState,
    /// What [`super::breakout::BreakoutOps::uplinks`] reports.
    pub uplinks: super::breakout::Uplinks,
    /// Writing a sysctl fails (read-only, like in a container).
    pub sysctl_read_only: bool,
    /// A bridge asked for counters came without them.
    vlan_stats_missed: bool,
    next_index: u32,
}

/// A fake implementation of [`NetOps`].
#[derive(Debug, Default)]
pub struct FakeNet {
    state: Mutex<FakeState>,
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

    /// Routes packets to `dst` over the link `interface`.
    pub fn set_route(&self, dst: std::net::Ipv4Addr, interface: &str) {
        self.lock().routes.insert(dst, interface.to_string());
    }

    /// Behaves like a host where nftables does not work.
    pub fn without_nft(&self) {
        self.lock().no_nft = true;
    }

    /// Deleting the nftables table fails from now on.
    pub fn fail_nft_delete(&self) {
        self.lock().nft_delete_fails = true;
    }

    /// Reading the tc state fails from now on.
    pub fn fail_tc_state(&self) {
        self.lock().tc_state_fails = true;
    }

    /// Creating VLAN interfaces fails from now on.
    pub fn fail_create_vlan(&self) {
        self.lock().create_vlan_fails = true;
    }

    /// Behaves like a kernel without per-VLAN counters per port.
    pub fn without_vlan_stats(&self) {
        self.lock().no_vlan_stats = true;
    }

    /// A daemon started anew without teardown: what it found out about the
    /// kernel is gone (the kernel stays as it is).
    pub fn forget_found(&self) {
        self.lock().tc_vlan_missed = false;
    }

    /// The next table of `bridge wanderlan` cannot be written (once, e.g. a
    /// timeout).
    pub fn fail_nft_set_once(&self) {
        self.lock().fail_nft_set = true;
    }

    /// Behaves like a kernel without the tc action `vlan` (one that
    /// translates VLANs in nftables).
    pub fn without_tc_vlan(&self) {
        self.lock().no_tc_vlan = true;
    }

    /// Behaves like a kernel without the tc action `vlan` whose nftables
    /// cannot rewrite VLAN IDs either (8021q subinterfaces).
    pub fn without_vlan_translation(&self) {
        let mut s = self.lock();
        s.no_tc_vlan = true;
        s.no_nft_vlan = true;
    }

    /// Behaves like a kernel that cannot split packets (no BPF).
    pub fn without_frag(&self) {
        self.lock().no_frag = Some("no BPF".into());
    }

    /// Behaves like nftables without bridge meta (`meta ibrname`).
    pub fn without_bridge_meta(&self) {
        self.lock().no_bridge_meta = true;
    }

    /// The VLAN rules in nftables.
    pub fn nft_vlan(&self) -> BTreeSet<VlanRule> {
        self.lock().vlan.clone()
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

    /// Marks wanderlan's tc rules of a link as left by an older version (at
    /// one priority per VLAN).
    pub fn mark_tc_legacy(&self, name: &str) {
        let mut s = self.lock();
        if let Some(index) = s.links.values().find(|l| l.name == name).map(|l| l.index) {
            s.tc.entry(index).or_default().legacy = true;
        }
    }

    /// Adds a foreign filter (not created by wanderlan) to a link.
    pub fn add_foreign_filter(&self, name: &str) {
        let mut s = self.lock();
        if let Some(index) = s.links.values().find(|l| l.name == name).map(|l| l.index) {
            let entry = s.tc.entry(index).or_default();
            entry.clsact = true;
            entry.foreign += 1;
        }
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
        Ok(self.lock().links.values().cloned().collect())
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
        let mut options = *options;
        if options.vlan_stats && s.no_vlan_stats {
            options.vlan_stats = false;
            s.vlan_stats_missed = true;
        }
        let index = s.alloc();
        s.links.insert(
            index,
            LinkState {
                index,
                name: name.to_string(),
                kind: LinkKind::Bridge(options),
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

    fn vlan_stats_supported(&self) -> bool {
        !self.lock().vlan_stats_missed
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

    async fn create_vxlan(&self, name: &str, params: &VxlanParams, mtu: u32) -> SysResult<()> {
        let mut s = self.lock();
        s.calls.push(format!(
            "create_vxlan {name} vni {} port {}",
            params.vni, params.port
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
    ) -> SysResult<Option<(std::net::Ipv4Addr, Option<u16>)>> {
        let s = self.lock();
        // Like the kernel: the port only where it is not the interface's.
        Ok(s.remotes.get(&index).map(|remote| {
            let own = s.links.get(&index).and_then(|l| match l.kind {
                LinkKind::Vxlan(p) => Some(p.port),
                _ => None,
            });
            let port = (own != Some(remote.port())).then_some(remote.port());
            (*remote.ip(), port)
        }))
    }

    async fn set_tunnel_remote(
        &self,
        index: u32,
        name: &str,
        _own_port: u16,
        remote: Option<std::net::SocketAddrV4>,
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

    async fn create_vlan(&self, name: &str, parent: u32, vid: u16) -> SysResult<()> {
        let mut s = self.lock();
        s.calls.push(format!("create_vlan {name} #{parent} {vid}"));
        if s.name_taken(name) || s.create_vlan_fails {
            return Err(err("create VLAN interface", "File exists"));
        }
        if !s.links.contains_key(&parent) {
            return Err(err("create VLAN interface", "No such device"));
        }
        let index = s.alloc();
        s.links.insert(
            index,
            LinkState {
                index,
                name: name.to_string(),
                kind: LinkKind::Other("vlan".into()),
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
        }
        s.vlans.remove(&index);
        s.tc.remove(&index);
        s.remotes.remove(&index);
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
}

impl TcOps for FakeNet {
    async fn tc_state(&self) -> SysResult<BTreeMap<u32, IfTc>> {
        if self.lock().tc_state_fails {
            return Err(err("list tc filters", "Operation not supported"));
        }
        Ok(self
            .lock()
            .tc
            .iter()
            .filter(|(_, t)| t.clsact)
            .map(|(k, v)| (*k, v.clone()))
            .collect())
    }

    async fn add_clsact(&self, index: u32) -> SysResult<()> {
        let mut s = self.lock();
        s.calls.push(format!("add_clsact #{index}"));
        let entry = s.tc.entry(index).or_default();
        if entry.clsact {
            return Err(err("add clsact", "File exists"));
        }
        entry.clsact = true;
        Ok(())
    }

    async fn del_clsact(&self, index: u32) -> SysResult<()> {
        let mut s = self.lock();
        s.calls.push(format!("del_clsact #{index}"));
        match s.tc.remove(&index) {
            Some(t) if t.clsact => Ok(()),
            _ => Err(err("del clsact", "No such file or directory")),
        }
    }

    async fn add_tc_rule(&self, index: u32, rule: &TcRule) -> SysResult<()> {
        let mut s = self.lock();
        s.calls
            .push(format!("add_tc_rule #{index} {}", rule.cookie()));
        if s.no_tc_vlan && matches!(rule.action, super::tc::TcAction::Translate(_)) {
            s.tc_vlan_missed = true;
            let nft = !s.no_nft_vlan;
            return Err(err("add tc rule", &super::tc::no_vlan_action(nft)));
        }
        let entry = s.tc.entry(index).or_default();
        if !entry.clsact {
            return Err(err("add tc rule", "no clsact qdisc"));
        }
        if entry
            .ours
            .iter()
            .any(|r| r.direction == rule.direction && r.handle() == rule.handle())
        {
            return Err(err("add tc rule", "File exists"));
        }
        entry.ours.push(*rule);
        Ok(())
    }

    async fn del_tc_rule(&self, index: u32, rule: &TcRule) -> SysResult<()> {
        let mut s = self.lock();
        s.calls
            .push(format!("del_tc_rule #{index} {}", rule.cookie()));
        let entry = s.tc.entry(index).or_default();
        let before = entry.ours.len();
        entry
            .ours
            .retain(|r| !(r.direction == rule.direction && r.handle() == rule.handle()));
        if entry.ours.is_empty() {
            entry.legacy = false;
        }
        if entry.ours.len() == before {
            return Err(err("del tc rule", "No such file or directory"));
        }
        Ok(())
    }

    async fn set_frag(&self, index: u32, limit: u16) -> SysResult<()> {
        let mut s = self.lock();
        s.calls.push(format!("set_frag #{index} {limit}"));
        if let Some(why) = &s.no_frag {
            return Err(err("split packets", why));
        }
        let entry = s.tc.entry(index).or_default();
        if !entry.clsact {
            return Err(err("split packets", "no clsact qdisc"));
        }
        entry.frag = Some(limit);
        Ok(())
    }

    async fn del_frag(&self, index: u32) -> SysResult<()> {
        let mut s = self.lock();
        s.calls.push(format!("del_frag #{index}"));
        match s.tc.get_mut(&index) {
            Some(entry) if entry.frag.is_some() => {
                entry.frag = None;
                Ok(())
            }
            _ => Err(err("no longer split packets", "No such file or directory")),
        }
    }

    fn frag_unavailable(&self) -> Option<String> {
        self.lock().no_frag.clone()
    }

    fn vlan_in_nft(&self) -> bool {
        let s = self.lock();
        s.tc_vlan_missed && !s.no_nft_vlan
    }

    fn vlan_by_subif(&self) -> bool {
        let s = self.lock();
        s.tc_vlan_missed && s.no_nft_vlan
    }

    fn found_no_tc_vlan(&self) {
        self.lock().tc_vlan_missed = true;
    }
}

impl NftOps for FakeNet {
    async fn nft_state(&self) -> SysResult<Option<NftState>> {
        let s = self.lock();
        if s.no_nft {
            return Err(err("list nftables tables", "nft: command not found"));
        }
        Ok(s.mss
            .as_ref()
            .map(|mss| NftState::of(mss, &s.split, &s.dhcp, &s.vlan)))
    }

    async fn set_nft_rules(
        &self,
        rules: &BTreeSet<MssRule>,
        split: &BTreeSet<SplitRule>,
        dhcp: &BTreeSet<DhcpRule>,
        vlan: &BTreeSet<VlanRule>,
    ) -> SysResult<()> {
        let mut s = self.lock();
        if s.no_nft {
            return Err(err("apply nftables table", "nft: command not found"));
        }
        if std::mem::take(&mut s.fail_nft_set) {
            return Err(err("apply nftables table", "timed out after 30s"));
        }
        s.calls.push(format!(
            "set_nft_rules {} {} {} {}",
            rules.len(),
            split.len(),
            dhcp.len(),
            vlan.len()
        ));
        s.mss = Some(rules.clone());
        s.split = split.clone();
        s.dhcp = dhcp.clone();
        s.vlan = vlan.clone();
        Ok(())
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
        s.split.clear();
        s.dhcp.clear();
        s.vlan.clear();
        if s.mss.take().is_none() {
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
        let ports: Vec<String> = table
            .rules
            .iter()
            .map(|r| r.port)
            .chain(table.notrack.iter().copied())
            .chain(table.fixed.iter().map(|f| f.port))
            .collect::<BTreeSet<_>>()
            .iter()
            .map(u16::to_string)
            .collect();
        s.calls.push(format!(
            "set_learn {} {}",
            ports.join(","),
            table.rules.len()
        ));
        let sets = table.sets();
        s.learned
            .retain(|client, _| sets.contains(&format!("ep-{client}")));
        s.learn = Some(super::nft_ip::LearnState {
            table: table.clone(),
            gates: table.gates(),
            sets,
        });
        Ok(())
    }

    async fn delete_learn(&self) -> SysResult<()> {
        let mut s = self.lock();
        s.calls.push("delete_learn".into());
        s.learned.clear();
        match s.learn.take() {
            Some(_) => Ok(()),
            None => Err(err("delete table", "No such file or directory")),
        }
    }

    async fn learned(&self) -> SysResult<BTreeMap<String, Vec<super::nft_ip::Learned>>> {
        Ok(self.lock().learned.clone())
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

    async fn vlan_stats(&self) -> SysResult<Vec<VlanCounters>> {
        Ok(self.lock().vlan_counters.clone())
    }

    async fn output_interface(
        &self,
        dst: std::net::Ipv4Addr,
        _src: Option<std::net::Ipv4Addr>,
    ) -> SysResult<Option<u32>> {
        let s = self.lock();
        Ok(s.routes
            .get(&dst)
            .and_then(|name| s.links.values().find(|l| l.name == *name).map(|l| l.index)))
    }
}

impl super::breakout::BreakoutOps for FakeNet {
    async fn uplinks(&self) -> SysResult<super::breakout::Uplinks> {
        Ok(self.lock().uplinks.clone())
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
            upnp: b.upnp.clone(),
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
        let meta = !s.bridge_meta_missed;
        if meta && s.no_bridge_meta && !specs.is_empty() {
            s.bridge_meta_missed = true;
            return Err(err(
                "apply nftables tables wanderlan-breakout (bridge, inet)",
                "Error: Could not process rule: Operation not supported meta ibrname \"br0\"",
            ));
        }
        let want = super::breakout::wanted(specs, meta);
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
                s.breakout.nft = None;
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
        s.breakout.upnp = want.upnp;
        s.breakout.rules = want.rules;
        s.breakout.routes = want.routes;
        s.breakout.addresses = want.addresses;
        s.breakout.fdb = want.fdb;
        Ok(())
    }

    fn bridge_meta(&self) -> bool {
        !self.lock().bridge_meta_missed
    }

    async fn delete_breakout(&self) -> SysResult<()> {
        let mut s = self.lock();
        s.calls.push("delete_breakout".into());
        s.breakout.nft = None;
        s.breakout.upnp = None;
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
}
