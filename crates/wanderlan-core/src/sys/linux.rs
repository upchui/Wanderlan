//! The real system: rtnetlink for links, bridge and tc, `nft` for nftables.

use std::collections::BTreeMap;
use std::net::SocketAddr;

use super::netlink::Netlink;
use super::nft::{CachedNft, NftCli, NftOps, NftState};
use super::nft_ip::{LearnCli, LearnOps, LearnState, LearnTable, Seen};
use super::shape::{ShapeOps, ShapeState};

/// How long what was read of the table of older versions is trusted.
const NFT_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(120);
use super::hook::{Count, HookSpec};
use super::tc::{Direction, IfTc, TcOps, TcRule};
use super::{
    BridgeOptions, LinkState, LinkUpdate, NetOps, PortVlans, SysResult, VlanFlags, VxlanParams,
};

/// [`super::System`] implementation for Linux.
#[derive(Debug, Clone)]
pub struct LinuxSystem {
    /// rtnetlink backend.
    pub net: Netlink,
    /// The nftables table of older versions (its reads are cached).
    pub nft: CachedNft<NftCli>,
    /// The table `ip wanderlan` (the map of where the clients are is
    /// [`Netlink`]'s, with the programs that fill it).
    pub learn: LearnCli,
    /// The sysctls of the local breakout.
    pub sysctls: super::breakout::Sysctls,
}

impl LinuxSystem {
    /// Opens the netlink connection (inside a tokio runtime).
    pub fn connect() -> SysResult<Self> {
        Ok(Self {
            net: Netlink::connect()?,
            nft: CachedNft::new(NftCli, NFT_CACHE_TTL),
            learn: LearnCli::default(),
            sysctls: super::breakout::Sysctls::default(),
        })
    }
}

impl NetOps for LinuxSystem {
    async fn links(&self) -> SysResult<Vec<LinkState>> {
        self.net.links().await
    }
    async fn address_links(
        &self,
    ) -> SysResult<(
        std::collections::BTreeSet<u32>,
        std::collections::BTreeSet<u32>,
    )> {
        self.net.address_links().await
    }
    async fn port_vlans(&self) -> SysResult<BTreeMap<u32, PortVlans>> {
        self.net.port_vlans().await
    }
    async fn create_bridge(&self, name: &str, options: &BridgeOptions) -> SysResult<()> {
        self.net.create_bridge(name, options).await
    }
    async fn set_bridge_options(
        &self,
        index: u32,
        name: &str,
        options: &BridgeOptions,
    ) -> SysResult<()> {
        self.net.set_bridge_options(index, name, options).await
    }
    async fn create_vxlan(
        &self,
        name: &str,
        params: &VxlanParams,
        udp_csum: bool,
        mtu: u32,
    ) -> SysResult<()> {
        self.net.create_vxlan(name, params, udp_csum, mtu).await
    }
    async fn tunnel_remote(
        &self,
        index: u32,
    ) -> SysResult<Option<(std::net::IpAddr, Option<u16>)>> {
        self.net.tunnel_remote(index).await
    }
    async fn set_tunnel_remote(
        &self,
        index: u32,
        name: &str,
        own_port: u16,
        remote: Option<SocketAddr>,
    ) -> SysResult<()> {
        self.net
            .set_tunnel_remote(index, name, own_port, remote)
            .await
    }
    async fn create_veth(&self, name: &str, peer: &str, mac: [u8; 6]) -> SysResult<()> {
        self.net.create_veth(name, peer, mac).await
    }
    async fn delete_link(&self, index: u32) -> SysResult<()> {
        self.net.delete_link(index).await
    }
    async fn label_new(&self, name: &str, alias: &str) -> SysResult<()> {
        self.net.label_new(name, alias).await
    }
    async fn update_link(&self, index: u32, update: &LinkUpdate) -> SysResult<()> {
        self.net.update_link(index, update).await
    }
    async fn set_port_isolated(&self, index: u32, isolated: bool) -> SysResult<()> {
        self.net.set_port_isolated(index, isolated).await
    }
    async fn add_vlans(
        &self,
        index: u32,
        bridge_self: bool,
        vlans: &[(u16, VlanFlags)],
    ) -> SysResult<()> {
        self.net.add_vlans(index, bridge_self, vlans).await
    }
    async fn flush_fdb(&self, bridge: u32, name: &str) -> SysResult<()> {
        self.net.flush_fdb(bridge, name).await
    }
    async fn del_vlans(&self, index: u32, bridge_self: bool, vids: &[u16]) -> SysResult<()> {
        self.net.del_vlans(index, bridge_self, vids).await
    }
    async fn create_wireguard(&self, name: &str, mtu: u32) -> SysResult<()> {
        self.net.create_wireguard(name, mtu).await
    }
    async fn wireguard(&self, index: u32) -> SysResult<Option<super::WgDevice>> {
        self.net.wireguard(index).await
    }
    async fn set_wireguard(
        &self,
        index: u32,
        name: &str,
        private_key: &crate::identity::WgSecret,
        port: u16,
    ) -> SysResult<()> {
        self.net.set_wireguard(index, name, private_key, port).await
    }
    async fn set_wg_peers(
        &self,
        index: u32,
        name: &str,
        upsert: &[super::WgPeerSet],
        remove: &[super::WgKey],
    ) -> SysResult<()> {
        self.net.set_wg_peers(index, name, upsert, remove).await
    }
    async fn add_inner_address(
        &self,
        index: u32,
        name: &str,
        address: std::net::Ipv4Addr,
    ) -> SysResult<()> {
        self.net.add_inner_address(index, name, address).await
    }
    async fn del_inner_address(
        &self,
        index: u32,
        name: &str,
        address: std::net::Ipv4Addr,
    ) -> SysResult<()> {
        self.net.del_inner_address(index, name, address).await
    }
    async fn set_inner_route(
        &self,
        index: u32,
        name: &str,
        address: std::net::Ipv4Addr,
        add: bool,
        mtu: Option<u16>,
    ) -> SysResult<()> {
        self.net
            .set_inner_route(index, name, address, add, mtu)
            .await
    }
    fn wireguard_unavailable(&self) -> Option<String> {
        self.net.wireguard_unavailable()
    }
}

impl TcOps for LinuxSystem {
    async fn tc_state(&self) -> SysResult<BTreeMap<u32, IfTc>> {
        self.net.tc_state().await
    }
    async fn tc_state_in(
        &self,
        wanted: &std::collections::BTreeSet<u32>,
    ) -> SysResult<BTreeMap<u32, IfTc>> {
        self.net.tc_state_in(wanted).await
    }
    async fn add_clsact(&self, index: u32) -> SysResult<()> {
        self.net.add_clsact(index).await
    }
    async fn del_clsact(&self, index: u32) -> SysResult<()> {
        self.net.del_clsact(index).await
    }
    async fn del_tc_rule(&self, index: u32, rule: &TcRule) -> SysResult<()> {
        self.net.del_tc_rule(index, rule).await
    }
    fn load_hook(&self, spec: &HookSpec) -> SysResult<()> {
        self.net.load_hook(spec)
    }
    async fn set_hook(&self, index: u32, spec: &HookSpec) -> SysResult<()> {
        self.net.set_hook(index, spec).await
    }
    async fn del_hook(&self, index: u32, direction: Direction) -> SysResult<()> {
        self.net.del_hook(index, direction).await
    }
    async fn set_tcx_hook(&self, index: u32, spec: &HookSpec) -> SysResult<()> {
        self.net.set_tcx_hook(index, spec).await
    }
    async fn del_tcx_hook(&self, index: u32, direction: Direction) -> SysResult<()> {
        self.net.del_tcx_hook(index, direction).await
    }
    fn tcx(&self) -> bool {
        self.net.tcx()
    }
    fn bpf_attach(&self) -> Option<crate::api::BpfAttach> {
        self.net.bpf_attach()
    }
    async fn del_old_frag(&self, index: u32) -> SysResult<()> {
        self.net.del_old_frag(index).await
    }
    async fn del_old_speed(&self, index: u32) -> SysResult<()> {
        self.net.del_old_speed(index).await
    }
    async fn del_switch(&self, index: u32, filter: super::tc::SwitchFilter) -> SysResult<()> {
        TcOps::del_switch(&self.net, index, filter).await
    }
    fn bpf_unavailable(&self) -> Option<String> {
        self.net.bpf_unavailable()
    }
    fn bpf_access(&self) -> Option<crate::api::BpfAccess> {
        self.net.bpf_access()
    }
    fn direct_refused(&self) -> std::collections::BTreeSet<u32> {
        self.net.direct_refused()
    }
    fn hooks_refused(&self) -> std::collections::BTreeMap<u32, String> {
        self.net.hooks_refused()
    }
    async fn hook_counts(&self) -> SysResult<BTreeMap<(u32, Count), u64>> {
        self.net.hook_counts().await
    }
    fn devices(&self) -> SysResult<super::neigh::Devices> {
        self.net.devices()
    }
}

impl ShapeOps for LinuxSystem {
    async fn shape_state(&self) -> ShapeState {
        self.net.shape_state().await
    }
    async fn set_shaper(
        &self,
        index: u32,
        bps: u64,
        diffserv4: bool,
        overhead: Option<u16>,
    ) -> SysResult<()> {
        self.net.set_shaper(index, bps, diffserv4, overhead).await
    }
    async fn del_shaper(&self, index: u32) -> SysResult<()> {
        self.net.del_shaper(index).await
    }
    async fn set_fq(&self, index: u32, options: super::shape::FqOptions) -> SysResult<()> {
        self.net.set_fq(index, options).await
    }
    async fn del_fq(&self, index: u32) -> SysResult<()> {
        self.net.del_fq(index).await
    }
}

impl NftOps for LinuxSystem {
    async fn nft_state(&self) -> SysResult<Option<NftState>> {
        self.nft.nft_state().await
    }
    async fn delete_table(&self) -> SysResult<()> {
        self.nft.delete_table().await
    }
}

impl LearnOps for LinuxSystem {
    async fn learn_state(&self) -> SysResult<Option<LearnState>> {
        self.learn.learn_state().await
    }
    async fn set_learn(&self, table: &LearnTable) -> SysResult<()> {
        self.learn.set_learn(table).await
    }
    async fn set_pmtu(&self, table: &LearnTable) -> SysResult<()> {
        self.learn.set_pmtu(table).await
    }
    async fn delete_learn(&self) -> SysResult<()> {
        self.learn.delete_learn().await
    }
    async fn pmtu_drops(&self) -> SysResult<super::nft_ip::PmtuDrops> {
        super::nft_ip::pmtu_drops().await
    }
    async fn learned(&self) -> SysResult<Vec<Seen>> {
        self.net.learned()
    }
}
