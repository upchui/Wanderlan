//! Observing the bridge: forwarding database (learned MAC addresses) and
//! the traffic counters per VLAN and port; and the changes of the
//! interfaces of the box.

use std::future::Future;
use std::net::IpAddr;
use std::time::Duration;

use tokio::sync::mpsc;

use super::SysResult;

/// The path selected for an outer packet. A change invalidates evidence
/// about the previous path, even if the remote address stayed the same.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoutePath {
    pub index: u32,
    pub table: u32,
    pub source: Option<IpAddr>,
    pub gateway: Option<IpAddr>,
}

/// One entry of the bridge forwarding database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FdbEntry {
    /// MAC address.
    pub mac: [u8; 6],
    /// VLAN.
    pub vlan: Option<u16>,
    /// Index of the bridge port.
    pub port: u32,
    /// Index of the bridge.
    pub bridge: Option<u32>,
    /// Static or local entry (not learned).
    pub permanent: bool,
    /// How long ago the bridge last saw the address (in steps of 10 ms).
    pub updated: Option<Duration>,
}

impl FdbEntry {
    /// Seconds since the bridge last saw the address.
    pub fn age_secs(&self) -> Option<u64> {
        self.updated.map(|age| age.as_secs())
    }
}

/// Traffic of one VLAN on one bridge port, counted by the bridge (needs
/// [`super::BridgeOptions::vlan_stats`]). Received: into the bridge from
/// the port; sent: out of the bridge to the port.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VlanCounters {
    /// Index of the bridge port.
    pub port: u32,
    /// VLAN.
    pub vid: u16,
    /// Bytes received.
    pub rx_bytes: u64,
    /// Packets received.
    pub rx_packets: u64,
    /// Bytes sent.
    pub tx_bytes: u64,
    /// Packets sent.
    pub tx_packets: u64,
}

/// A change of the forwarding database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FdbEvent {
    /// An address was learned or moved to another port.
    Learned(FdbEntry),
    /// An address was removed.
    Removed {
        /// MAC address.
        mac: [u8; 6],
        /// VLAN.
        vlan: Option<u16>,
        /// Index of the bridge.
        bridge: Option<u32>,
    },
}

/// A change of an interface of the box or of its addresses
/// ([`ObserveOps::watch_links`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkEvent {
    /// Index of the interface.
    pub index: u32,
    /// Its name, where the message has it (a link always, an IPv4 address
    /// its label).
    pub name: Option<String>,
    /// What changed.
    pub change: LinkChange,
}

/// What changed of an interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkChange {
    /// The interface is new or changed.
    New {
        /// Up, with a carrier.
        up: bool,
        /// Set up (`IFF_UP`), with a carrier or still without.
        admin_up: bool,
        /// The index of its bridge (or other master).
        master: Option<u32>,
        /// It has wanderlan's alias ([`crate::desired::is_owner_alias`]).
        owned: bool,
    },
    /// The interface is gone.
    Del,
    /// An address of it came (`added`) or went.
    Addr {
        /// The address.
        address: std::net::IpAddr,
        /// It came.
        added: bool,
        /// Not usable yet (IPv6: the duplicate address detection runs).
        tentative: bool,
    },
    /// Changes were lost (the buffer of the watch overflowed): any
    /// interface may have changed (the event names none).
    Lost,
}

/// Read access to the forwarding database.
pub trait ObserveOps: Send + Sync {
    /// All entries of all bridges.
    fn fdb(&self) -> impl Future<Output = SysResult<Vec<FdbEntry>>> + Send;

    /// Starts watching the forwarding database; changes arrive on the
    /// returned channel until it is dropped.
    fn watch_fdb(&self) -> SysResult<mpsc::Receiver<FdbEvent>>;

    /// Starts watching the interfaces of the box and their addresses
    /// (RTNLGRP_LINK, RTNLGRP_IPV4_IFADDR, RTNLGRP_IPV6_IFADDR); changes
    /// arrive on the returned channel until it is dropped.
    fn watch_links(&self) -> SysResult<mpsc::Receiver<LinkEvent>>;

    /// The per-VLAN counters of all bridge ports.
    fn vlan_stats(&self) -> impl Future<Output = SysResult<Vec<VlanCounters>>> + Send;

    /// The index of the interface a packet from `src` to `dst` leaves by,
    /// as the kernel routes it (`ip route get <dst> from <src>`, with the
    /// policy rules); `None` if there is no route.
    fn output_interface(
        &self,
        dst: std::net::IpAddr,
        src: Option<std::net::IpAddr>,
    ) -> impl Future<Output = SysResult<Option<u32>>> + Send;
}
