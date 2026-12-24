//! The WireGuard devices of the encrypted tunnels ([`super::NetOps`] of
//! [`Netlink`]): the device is made with rtnetlink (`LinkWireguard`), its
//! key, port and peers are read and set over generic netlink (the family
//! `wireguard`, with [`genetlink`] and [`netlink_packet_wireguard`]), its
//! inner address and the routes to the peers again with rtnetlink.
//!
//! The kernel gives the peers of a device in as many messages of a dump as
//! it needs, and a peer may go on in the next one with more of its allowed
//! addresses: they are put together by their keys. They are set in blocks
//! of [`PEERS_PER_MESSAGE`]. No key is ever logged: the messages carry them
//! (and their `Debug` would show them), so no message is; the private key
//! the kernel gives back is not kept.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use futures_util::{StreamExt as _, TryStreamExt as _};
use genetlink::GenetlinkHandle;
use netlink_packet_core::{NLM_F_ACK, NLM_F_DUMP, NLM_F_REQUEST, NetlinkMessage, NetlinkPayload};
use netlink_packet_generic::GenlMessage;
use netlink_packet_wireguard::{
    WireguardAddressFamily, WireguardAllowedIp, WireguardAllowedIpAttr, WireguardAttribute,
    WireguardCmd, WireguardMessage, WireguardPeer, WireguardPeerAttribute, WireguardPeerFlags,
};
use rtnetlink::packet_route::AddressFamily;
use rtnetlink::packet_route::address::{AddressAttribute, AddressMessage};
use rtnetlink::packet_route::route::{
    RouteAddress, RouteAttribute, RouteHeader, RouteMessage, RouteMetric, RouteProtocol, RouteScope,
};
use rtnetlink::{LinkWireguard, RouteMessageBuilder};
use zeroize::Zeroize as _;

use super::netlink::Netlink;
use super::{EndpointSet, SysError, SysResult, WgDevice, WgKey, WgPeerSet, WgPeerState};
use crate::identity::WgSecret;

/// Peers per message that sets them: a message stays far below what a
/// netlink socket takes at once.
const PEERS_PER_MESSAGE: usize = 16;
/// The protocol of the routes to the inner addresses of the peers
/// (`proto static`): those on a device of wanderlan are its own; the
/// breakouts mark theirs with [`crate::breakout::RT_PROTOCOL`].
const ROUTE_PROTOCOL: RouteProtocol = RouteProtocol::Static;
/// `ENOENT`.
const ENOENT: i32 = 2;
/// `ESRCH`: a route that is not there.
const ESRCH: i32 = 3;
/// `ENODEV`.
const ENODEV: i32 = 19;
/// `EEXIST`.
const EEXIST: i32 = 17;
/// `EADDRNOTAVAIL`: an address that is not there.
const EADDRNOTAVAIL: i32 = 99;
/// `EOPNOTSUPP`: the kernel does not know the kind of link (no module
/// `wireguard`), or the interface is no WireGuard device.
const EOPNOTSUPP: i32 = 95;

/// Where the peers of the devices were set to send to, and when, by the
/// device (index) and the key of the peer
/// ([`WgPeerState::endpoint_set`]).
pub(super) type SetEndpoints = BTreeMap<(u32, WgKey), EndpointSet>;

/// The peers `upsert` of the device `index` were set at `at`, those of
/// `remove` removed before.
fn note_endpoints(
    set: &mut SetEndpoints,
    index: u32,
    upsert: &[WgPeerSet],
    remove: &[WgKey],
    at: Instant,
) {
    for key in remove {
        set.remove(&(index, *key));
    }
    for peer in upsert {
        let key = (index, peer.public_key);
        match peer.endpoint {
            Some(endpoint) => {
                let next = EndpointSet::next(set.get(&key), endpoint, at);
                set.insert(key, next)
            }
            None => set.remove(&key),
        };
    }
}

/// Tells the peers of `device` (the device `index` as the kernel has it)
/// where they were set to send to; what is known of peers it does not have
/// goes.
fn tell_endpoints(set: &mut SetEndpoints, index: u32, device: &mut WgDevice) {
    set.retain(|(i, key), _| *i != index || device.peer(key).is_some());
    for peer in &mut device.peers {
        peer.endpoint_set = set.get(&(index, peer.public_key)).copied();
    }
}

/// What the kernel answered (`-errno`) to an rtnetlink request.
fn code(e: &rtnetlink::Error) -> Option<i32> {
    match e {
        rtnetlink::Error::NetlinkError(err) => err.code.map(|c| -c.get()),
        _ => None,
    }
}

/// The time of a handshake as the kernel gives it (zero: none).
fn handshake_time(seconds: i64, nanos: i64) -> Option<SystemTime> {
    let seconds = u64::try_from(seconds).ok()?;
    let nanos = u32::try_from(nanos).ok()?;
    (seconds != 0 || nanos != 0)
        .then(|| SystemTime::UNIX_EPOCH + Duration::new(seconds, nanos.min(999_999_999)))
}

/// One peer as the kernel gives it (allowed addresses may follow in the
/// next message, see [`add_peer`]).
fn parse_peer(peer: WireguardPeer) -> Option<WgPeerState> {
    let mut out = WgPeerState {
        public_key: [0; 32],
        psk: WgSecret::from_bytes([0; 32]),
        endpoint: None,
        endpoint_set: None,
        keepalive: 0,
        allowed: Vec::new(),
        handshake: None,
        rx_bytes: 0,
        tx_bytes: 0,
    };
    let mut key = None;
    for attr in peer.0 {
        match attr {
            WireguardPeerAttribute::PublicKey(k) => key = Some(k),
            WireguardPeerAttribute::PresharedKey(mut k) => {
                out.psk = WgSecret::from_bytes(k);
                k.zeroize();
            }
            WireguardPeerAttribute::Endpoint(e) => out.endpoint = Some(e),
            WireguardPeerAttribute::PersistentKeepalive(k) => out.keepalive = k,
            WireguardPeerAttribute::LastHandshake(t) => {
                out.handshake = handshake_time(t.seconds, t.nano_seconds);
            }
            WireguardPeerAttribute::RxBytes(n) => out.rx_bytes = n,
            WireguardPeerAttribute::TxBytes(n) => out.tx_bytes = n,
            WireguardPeerAttribute::AllowedIps(ips) => {
                out.allowed.extend(ips.iter().filter_map(allowed_ip));
            }
            _ => {}
        }
    }
    out.public_key = key?;
    Some(out)
}

/// An allowed address of a peer (address, prefix length).
fn allowed_ip(ip: &WireguardAllowedIp) -> Option<(IpAddr, u8)> {
    let mut address = None;
    let mut cidr = None;
    for attr in &ip.0 {
        match attr {
            WireguardAllowedIpAttr::IpAddr(a) => address = Some(*a),
            WireguardAllowedIpAttr::Cidr(c) => cidr = Some(*c),
            _ => {}
        }
    }
    Some((address?, cidr?))
}

/// Adds `peer` to `device`; one with the key of the last one goes on with
/// it (the kernel splits a peer with many allowed addresses).
fn add_peer(device: &mut WgDevice, peer: WgPeerState) {
    match device.peers.last_mut() {
        Some(last) if last.public_key == peer.public_key => last.allowed.extend(peer.allowed),
        _ => device.peers.push(peer),
    }
}

/// Takes one message of the dump of a device into `device`.
fn merge(device: &mut WgDevice, attributes: Vec<WireguardAttribute>) {
    for attr in attributes {
        match attr {
            WireguardAttribute::PublicKey(k) => device.public_key = Some(k),
            WireguardAttribute::ListenPort(p) => device.listen_port = p,
            WireguardAttribute::PrivateKey(mut k) => k.zeroize(),
            WireguardAttribute::Peers(peers) => {
                for peer in peers.into_iter().filter_map(parse_peer) {
                    add_peer(device, peer);
                }
            }
            _ => {}
        }
    }
}

/// The attributes that set `peer`: its key, the preshared key, its inner
/// address as the only allowed one (replacing those it had), the
/// keepalive, and its endpoint where one is given (else the kernel keeps
/// the one it has, learned from the peer).
fn peer_message(peer: &WgPeerSet) -> WireguardPeer {
    let mut attrs = vec![
        WireguardPeerAttribute::PublicKey(peer.public_key),
        WireguardPeerAttribute::PresharedKey(*peer.psk.as_bytes()),
        WireguardPeerAttribute::Flags(WireguardPeerFlags::ReplaceAllowedIps),
        WireguardPeerAttribute::PersistentKeepalive(peer.keepalive),
        WireguardPeerAttribute::AllowedIps(
            peer.allowed()
                .into_iter()
                .map(|(address, prefix)| {
                    WireguardAllowedIp(vec![
                        WireguardAllowedIpAttr::Family(WireguardAddressFamily::Ipv4),
                        WireguardAllowedIpAttr::IpAddr(IpAddr::V4(address)),
                        WireguardAllowedIpAttr::Cidr(prefix),
                    ])
                })
                .collect(),
        ),
    ];
    if let Some(endpoint) = peer.endpoint {
        attrs.push(WireguardPeerAttribute::Endpoint(endpoint));
    }
    WireguardPeer(attrs)
}

/// The attributes that remove the peer with `key`.
fn remove_message(key: &WgKey) -> WireguardPeer {
    WireguardPeer(vec![
        WireguardPeerAttribute::PublicKey(*key),
        WireguardPeerAttribute::Flags(WireguardPeerFlags::RemoveMe),
    ])
}

/// A route of wanderlan to an inner address through the device `index`:
/// its address (main table, /32, `proto static`, out of `index`) and its
/// MTU (`None`: the device's).
fn inner_route(msg: &RouteMessage, index: u32) -> Option<(Ipv4Addr, Option<u16>)> {
    let table = msg
        .attributes
        .iter()
        .find_map(|a| match a {
            RouteAttribute::Table(t) => Some(*t),
            _ => None,
        })
        .unwrap_or(u32::from(msg.header.table));
    let oif = msg.attributes.iter().find_map(|a| match a {
        RouteAttribute::Oif(i) => Some(*i),
        _ => None,
    });
    if table != u32::from(RouteHeader::RT_TABLE_MAIN)
        || msg.header.destination_prefix_length != 32
        || msg.header.protocol != ROUTE_PROTOCOL
        || oif != Some(index)
    {
        return None;
    }
    let mtu = msg.attributes.iter().find_map(|a| match a {
        RouteAttribute::Metrics(m) => m.iter().find_map(|m| match m {
            RouteMetric::Mtu(v) => u16::try_from(*v).ok(),
            _ => None,
        }),
        _ => None,
    });
    msg.attributes.iter().find_map(|a| match a {
        RouteAttribute::Destination(RouteAddress::Inet(d)) => Some((*d, mtu)),
        _ => None,
    })
}

impl Netlink {
    /// Where the WireGuard peers were set to send to.
    fn endpoints_set(&self) -> MutexGuard<'_, SetEndpoints> {
        self.wg_endpoints
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The generic netlink connection, opened at its first use.
    pub(super) async fn genl(&self) -> SysResult<GenetlinkHandle> {
        let mut slot = self.genl.lock().await;
        if let Some(handle) = slot.as_ref() {
            return Ok(handle.clone());
        }
        let (connection, handle, _) = genetlink::new_connection()
            .map_err(|e| SysError::new("open a generic netlink socket", e))?;
        tokio::spawn(connection);
        *slot = Some(handle.clone());
        Ok(handle)
    }

    /// After a failure: the next request opens the connection anew (and
    /// looks up the family again: a module loaded anew may have another
    /// number).
    pub(super) async fn forget_genl(&self) {
        *self.genl.lock().await = None;
    }

    /// Sends `msg` (flags `flags`) and gives every message of the answer
    /// to `each`; an error of the kernel is the error.
    async fn wg_request(
        &self,
        op: &str,
        msg: WireguardMessage,
        flags: u16,
        mut each: impl FnMut(WireguardMessage),
    ) -> SysResult<()> {
        let mut handle = self.genl().await?;
        let mut req = NetlinkMessage::from(GenlMessage::from_payload(msg));
        req.header.flags = flags;
        let result = async {
            let mut responses = handle
                .request(req)
                .await
                .map_err(|e| SysError::new(op, e))?;
            while let Some(resp) = responses.next().await {
                let resp = resp.map_err(|e| SysError::new(op, e))?;
                match resp.payload {
                    NetlinkPayload::Error(err) if err.code.is_some() => {
                        return Err(SysError::new(op, rtnetlink::Error::NetlinkError(err)));
                    }
                    NetlinkPayload::InnerMessage(m) => each(m.payload),
                    _ => {}
                }
            }
            Ok(())
        }
        .await;
        if result.as_ref().is_err_and(|e| {
            !matches!(
                super::netlink_tc::errno(e),
                Some(ENODEV | EOPNOTSUPP | ENOENT)
            )
        }) {
            self.forget_genl().await;
        }
        result
    }

    pub(super) async fn wg_create(&self, name: &str, mtu: u32) -> SysResult<()> {
        let result = self
            .handle()
            .link()
            .add(LinkWireguard::new(name).mtu(mtu).build())
            .execute()
            .await;
        match result {
            Err(e) if code(&e) == Some(EOPNOTSUPP) => {
                *self
                    .wg_missing
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) =
                    Some("this kernel has no WireGuard (module wireguard)".into());
                Err(SysError::new(format!("create WireGuard device {name}"), e))
            }
            r => r.map_err(|e| SysError::new(format!("create WireGuard device {name}"), e)),
        }
    }

    /// The UDP port and peers, including their current (possibly learned)
    /// endpoints, without dumping inner addresses and routes for each lane.
    pub async fn wg_transport(&self, index: u32) -> SysResult<Option<WgDevice>> {
        let op = format!("read WireGuard device #{index}");
        let msg = WireguardMessage {
            cmd: WireguardCmd::GetDevice,
            attributes: vec![WireguardAttribute::IfIndex(index)],
        };
        let mut device = WgDevice::default();
        let result = self
            .wg_request(&op, msg, NLM_F_REQUEST | NLM_F_DUMP, |m| {
                merge(&mut device, m.attributes);
            })
            .await;
        match result {
            // Gone, or not a WireGuard device.
            Err(e) if matches!(super::netlink_tc::errno(&e), Some(ENODEV | EOPNOTSUPP)) => {
                return Ok(None);
            }
            r => r?,
        }
        Ok(Some(device))
    }

    pub(super) async fn wg_device(&self, index: u32) -> SysResult<Option<WgDevice>> {
        let Some(mut device) = self.wg_transport(index).await? else {
            return Ok(None);
        };
        let (addresses, routes) = self.inner_state(index).await?;
        device.addresses = addresses;
        device.routes = routes;
        tell_endpoints(&mut self.endpoints_set(), index, &mut device);
        Ok(Some(device))
    }

    /// What the peers of the WireGuard device `index` sent here and got
    /// from here (key, bytes received, bytes sent), nothing else of it:
    /// read often while the send limit of a tunnel is learned.
    pub async fn wg_counts(&self, index: u32) -> SysResult<Vec<(WgKey, u64, u64)>> {
        let msg = WireguardMessage {
            cmd: WireguardCmd::GetDevice,
            attributes: vec![WireguardAttribute::IfIndex(index)],
        };
        let mut device = WgDevice::default();
        self.wg_request(
            &format!("read the counters of WireGuard device #{index}"),
            msg,
            NLM_F_REQUEST | NLM_F_DUMP,
            |m| merge(&mut device, m.attributes),
        )
        .await?;
        Ok(device
            .peers
            .iter()
            .map(|p| (p.public_key, p.rx_bytes, p.tx_bytes))
            .collect())
    }

    /// The IPv4 addresses on the device `index`, and the routes of
    /// wanderlan through it.
    async fn inner_state(
        &self,
        index: u32,
    ) -> SysResult<(BTreeSet<Ipv4Addr>, BTreeMap<Ipv4Addr, Option<u16>>)> {
        let _dump = self.dump_guard().await;
        let mut addresses = BTreeSet::new();
        let mut stream = self
            .handle()
            .address()
            .get()
            .set_link_index_filter(index)
            .execute();
        while let Some(msg) = stream
            .try_next()
            .await
            .map_err(|e| SysError::new(format!("list the addresses of #{index}"), e))?
        {
            for attr in &msg.attributes {
                if let AddressAttribute::Address(IpAddr::V4(a)) = attr {
                    addresses.insert(*a);
                }
            }
        }
        drop(stream);
        let mut routes = BTreeMap::new();
        let mut stream = self
            .handle()
            .route()
            .get(RouteMessageBuilder::<Ipv4Addr>::new().build())
            .execute();
        while let Some(msg) = stream
            .try_next()
            .await
            .map_err(|e| SysError::new("list the IPv4 routes", e))?
        {
            routes.extend(inner_route(&msg, index));
        }
        Ok((addresses, routes))
    }

    pub(super) async fn wg_set_device(
        &self,
        index: u32,
        name: &str,
        private_key: &WgSecret,
        port: u16,
    ) -> SysResult<()> {
        let msg = WireguardMessage {
            cmd: WireguardCmd::SetDevice,
            attributes: vec![
                WireguardAttribute::IfIndex(index),
                WireguardAttribute::PrivateKey(*private_key.as_bytes()),
                WireguardAttribute::ListenPort(port),
            ],
        };
        self.wg_request(
            &format!("set the key and port {port} of WireGuard device {name}"),
            msg,
            NLM_F_REQUEST | NLM_F_ACK,
            drop,
        )
        .await
    }

    pub(super) async fn wg_set_peers(
        &self,
        index: u32,
        name: &str,
        upsert: &[WgPeerSet],
        remove: &[WgKey],
    ) -> SysResult<()> {
        let peers: Vec<WireguardPeer> = remove
            .iter()
            .map(remove_message)
            .chain(upsert.iter().map(peer_message))
            .collect();
        // (Before: a packet of the peer right after may move it already.)
        let at = Instant::now();
        for block in peers.chunks(PEERS_PER_MESSAGE) {
            let msg = WireguardMessage {
                cmd: WireguardCmd::SetDevice,
                attributes: vec![
                    WireguardAttribute::IfIndex(index),
                    WireguardAttribute::Peers(block.to_vec()),
                ],
            };
            self.wg_request(
                &format!("set the peers of WireGuard device {name}"),
                msg,
                NLM_F_REQUEST | NLM_F_ACK,
                drop,
            )
            .await?;
        }
        note_endpoints(&mut self.endpoints_set(), index, upsert, remove, at);
        Ok(())
    }

    pub(super) async fn wg_add_address(
        &self,
        index: u32,
        name: &str,
        address: Ipv4Addr,
    ) -> SysResult<()> {
        // A /32: the kernel makes no prefix route for it.
        let req = self.handle().address().add(index, IpAddr::V4(address), 32);
        match req.execute().await {
            Err(e) if code(&e) == Some(EEXIST) => Ok(()),
            r => r.map_err(|e| SysError::new(format!("add {address}/32 to {name}"), e)),
        }
    }

    pub(super) async fn wg_del_address(
        &self,
        index: u32,
        name: &str,
        address: Ipv4Addr,
    ) -> SysResult<()> {
        let mut msg = AddressMessage::default();
        msg.header.family = AddressFamily::Inet;
        msg.header.prefix_len = 32;
        msg.header.index = index;
        msg.attributes.extend([
            AddressAttribute::Local(IpAddr::V4(address)),
            AddressAttribute::Address(IpAddr::V4(address)),
        ]);
        match self.handle().address().del(msg).execute().await {
            Err(e) if matches!(code(&e), Some(EADDRNOTAVAIL | ENODEV)) => Ok(()),
            r => r.map_err(|e| SysError::new(format!("remove {address}/32 from {name}"), e)),
        }
    }

    /// The route of the main table to `address`/32, if the box has one:
    /// its interface (`None`: one without, a blackhole).
    async fn route_oif(&self, address: Ipv4Addr) -> SysResult<Option<Option<u32>>> {
        let _dump = self.dump_guard().await;
        let mut stream = self
            .handle()
            .route()
            .get(RouteMessageBuilder::<Ipv4Addr>::new().build())
            .execute();
        while let Some(msg) = stream
            .try_next()
            .await
            .map_err(|e| SysError::new("list the IPv4 routes", e))?
        {
            let table = msg
                .attributes
                .iter()
                .find_map(|a| match a {
                    RouteAttribute::Table(t) => Some(*t),
                    _ => None,
                })
                .unwrap_or(u32::from(msg.header.table));
            let to = msg.attributes.iter().find_map(|a| match a {
                RouteAttribute::Destination(RouteAddress::Inet(d)) => Some(*d),
                _ => None,
            });
            if table == u32::from(RouteHeader::RT_TABLE_MAIN)
                && msg.header.destination_prefix_length == 32
                && to == Some(address)
            {
                return Ok(Some(msg.attributes.iter().find_map(|a| match a {
                    RouteAttribute::Oif(i) => Some(*i),
                    _ => None,
                })));
            }
        }
        Ok(None)
    }

    pub(super) async fn wg_route(
        &self,
        index: u32,
        name: &str,
        address: Ipv4Addr,
        add: bool,
        mtu: Option<u16>,
    ) -> SysResult<()> {
        // `scope link` as `ip route add … dev` gives it; a removal takes
        // the route of any scope.
        let scope = if add {
            RouteScope::Link
        } else {
            RouteScope::NoWhere
        };
        let mut msg = RouteMessageBuilder::<Ipv4Addr>::new()
            .destination_prefix(address, 32)
            .output_interface(index)
            .protocol(ROUTE_PROTOCOL)
            .scope(scope)
            .build();
        if let (true, Some(mtu)) = (add, mtu) {
            msg.attributes
                .push(RouteAttribute::Metrics(vec![RouteMetric::Mtu(u32::from(
                    mtu,
                ))]));
        }
        if add {
            // A route to the address through another interface (another
            // network of the box, one set by hand) stays: one of this
            // device is replaced (its MTU), else one is added where there
            // is none.
            let own = match self.route_oif(address).await? {
                None => false,
                Some(Some(oif)) if oif == index => true,
                Some(_) => {
                    return Err(SysError::new(
                        format!("add route {address}/32 dev {name}"),
                        "the box has a route to it through another interface, which stays",
                    ));
                }
            };
            let request = self.handle().route().add(msg);
            let request = if own { request.replace() } else { request };
            request.execute().await.map_err(|e| {
                let mtu = mtu.map_or_else(String::new, |m| format!(" mtu {m}"));
                SysError::new(format!("add route {address}/32 dev {name}{mtu}"), e)
            })
        } else {
            match self.handle().route().del(msg).execute().await {
                Err(e) if matches!(code(&e), Some(ENOENT | ESRCH | ENODEV)) => Ok(()),
                r => {
                    r.map_err(|e| SysError::new(format!("remove route {address}/32 dev {name}"), e))
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use netlink_packet_wireguard::WireguardTimeSpec;

    use super::*;

    fn peer(key: u8, allowed: &[Ipv4Addr]) -> WireguardPeer {
        WireguardPeer(vec![
            WireguardPeerAttribute::PublicKey([key; 32]),
            WireguardPeerAttribute::PresharedKey([7; 32]),
            WireguardPeerAttribute::LastHandshake(WireguardTimeSpec {
                seconds: 1_700_000_000,
                nano_seconds: 0,
            }),
            WireguardPeerAttribute::AllowedIps(
                allowed
                    .iter()
                    .map(|a| {
                        WireguardAllowedIp(vec![
                            WireguardAllowedIpAttr::Family(WireguardAddressFamily::Ipv4),
                            WireguardAllowedIpAttr::IpAddr(IpAddr::V4(*a)),
                            WireguardAllowedIpAttr::Cidr(32),
                        ])
                    })
                    .collect(),
            ),
        ])
    }

    /// A peer split over two messages of the dump is one peer; the private
    /// key is not kept.
    #[test]
    fn the_messages_of_a_dump_make_one_device() {
        let (a, b, c) = (
            "240.0.0.1".parse().unwrap(),
            "240.0.0.2".parse().unwrap(),
            "240.0.0.3".parse().unwrap(),
        );
        let mut device = WgDevice::default();
        merge(
            &mut device,
            vec![
                WireguardAttribute::PrivateKey([9; 32]),
                WireguardAttribute::PublicKey([8; 32]),
                WireguardAttribute::ListenPort(51823),
                WireguardAttribute::Peers(vec![peer(1, &[a]), peer(2, &[b])]),
            ],
        );
        merge(
            &mut device,
            vec![
                WireguardAttribute::ListenPort(51823),
                WireguardAttribute::Peers(vec![peer(2, &[c])]),
            ],
        );
        assert_eq!(device.public_key, Some([8; 32]));
        assert_eq!(device.listen_port, 51823);
        assert_eq!(device.peers.len(), 2);
        let two = device.peer(&[2; 32]).unwrap();
        assert_eq!(two.allowed, vec![(IpAddr::V4(b), 32), (IpAddr::V4(c), 32)]);
        assert_eq!(two.psk, WgSecret::from_bytes([7; 32]));
        assert!(two.handshake.is_some());
        assert!(!format!("{device:?}").contains("7, 7"), "{device:?}");
    }

    /// A peer without an endpoint leaves the kernel's (learned) one alone.
    #[test]
    fn a_peer_without_an_endpoint_keeps_the_learned_one() {
        let set = WgPeerSet {
            public_key: [1; 32],
            psk: WgSecret::from_bytes([2; 32]),
            endpoint: None,
            keepalive: 0,
            inner: "240.0.0.1".parse().unwrap(),
            range: None,
        };
        let has_endpoint = |p: &WireguardPeer| {
            p.0.iter()
                .any(|a| matches!(a, WireguardPeerAttribute::Endpoint(_)))
        };
        assert!(!has_endpoint(&peer_message(&set)));
        let with = WgPeerSet {
            endpoint: Some("192.0.2.1:51823".parse().unwrap()),
            keepalive: 25,
            ..set
        };
        let msg = peer_message(&with);
        assert!(has_endpoint(&msg));
        assert!(msg.0.contains(&WireguardPeerAttribute::Flags(
            WireguardPeerFlags::ReplaceAllowedIps
        )));
    }

    /// A peer tells where it was set to send to last, until it is set
    /// without an endpoint or it is gone.
    #[test]
    fn a_peer_tells_where_it_was_set_to_send_to() {
        let at = Instant::now();
        let set = |key: u8, endpoint: Option<&str>| WgPeerSet {
            public_key: [key; 32],
            psk: WgSecret::from_bytes([7; 32]),
            endpoint: endpoint.map(|e| e.parse().unwrap()),
            keepalive: 25,
            inner: "240.0.0.1".parse().unwrap(),
            range: None,
        };
        let mut known = SetEndpoints::new();
        let mut device = WgDevice::default();
        merge(
            &mut device,
            vec![WireguardAttribute::Peers(vec![peer(1, &[]), peer(2, &[])])],
        );
        let mut told = |known: &mut SetEndpoints, index| {
            tell_endpoints(known, index, &mut device);
            let of = |key: u8| device.peer(&[key; 32]).unwrap().endpoint_set;
            [of(1), of(2)].map(|e| e.map(|e| e.at.to_string()))
        };
        let (one, two) = ("192.0.2.1:51823", "[2001:db8::2]:51823");
        note_endpoints(
            &mut known,
            4,
            &[set(1, Some(one)), set(2, Some(two)), set(3, Some(one))],
            &[],
            at,
        );
        assert_eq!(told(&mut known, 4), [Some(one.into()), Some(two.into())]);
        assert_eq!(known.len(), 2, "the device has no third one");
        assert_eq!(told(&mut known, 5), [None, None], "another device");
        // Removed and set in one go (a peer that started again), and set
        // without an endpoint.
        note_endpoints(&mut known, 4, &[set(1, Some(two))], &[[1; 32]], at);
        note_endpoints(&mut known, 4, &[set(2, None)], &[], at);
        assert_eq!(told(&mut known, 4), [Some(two.into()), None]);
        note_endpoints(&mut known, 4, &[], &[[1; 32]], at);
        assert!(known.is_empty());
        // Set elsewhere it tells where it was set to before, set there
        // again no more.
        for (to, before) in [(one, None), (two, Some(one)), (two, None)] {
            note_endpoints(&mut known, 4, &[set(1, Some(to))], &[], at);
            let known = known[&(4, [1; 32])];
            assert_eq!(known.before.map(|e| e.to_string()).as_deref(), before);
        }
    }

    mod in_kernel {
        use super::super::*;
        use crate::sys::{LinkUpdate, NetOps as _};

        /// A WireGuard device as the reconciliation makes it: created, its
        /// key and port set, a peer with its inner address, the site's
        /// address and the route to the peer on it, all read back; set again
        /// without an endpoint (the one there stays), the peer removed, the
        /// device removed. With the capabilities of the service.
        #[test]
        #[ignore = "needs CAP_NET_ADMIN"]
        fn a_wireguard_device_takes_its_key_port_and_peer() {
            crate::sys::bpf::restricted_async(|| async {
                let net = Netlink::connect().unwrap();
                let name = "wlgt";
                let mtu = u32::from(crate::mtu::WIREGUARD_MTU);
                if let Err(e) = net.create_wireguard(name, mtu).await {
                    // A kernel without WireGuard: it says so.
                    assert!(net.wireguard_unavailable().is_some(), "{e}");
                    return;
                }
                let link = net
                    .links()
                    .await
                    .unwrap()
                    .into_iter()
                    .find(|l| l.name == name)
                    .unwrap();
                let index = link.index;
                assert_eq!(link.mtu, mtu);
                let fresh = net.wireguard(index).await.unwrap().unwrap();
                assert_eq!(fresh.public_key, None, "no key yet");
                assert!(fresh.peers.is_empty());

                let secret = WgSecret::from_bytes([0x11; 32]);
                net.set_wireguard(index, name, &secret, 51999)
                    .await
                    .unwrap();
                let up = LinkUpdate {
                    up: Some(true),
                    ..LinkUpdate::default()
                };
                net.update_link(index, &up).await.unwrap();
                let (me, other): (Ipv4Addr, Ipv4Addr) = (
                    "247.255.0.1".parse().unwrap(),
                    "247.255.0.2".parse().unwrap(),
                );
                let set = WgPeerSet {
                    public_key: WgSecret::from_bytes([0x22; 32]).public_key(),
                    psk: WgSecret::from_bytes([0x33; 32]),
                    endpoint: Some("192.0.2.1:51823".parse().unwrap()),
                    keepalive: 25,
                    inner: other,
                    range: None,
                };
                net.set_wg_peers(index, name, std::slice::from_ref(&set), &[])
                    .await
                    .unwrap();
                net.add_inner_address(index, name, me).await.unwrap();
                net.set_inner_route(index, name, other, true, None)
                    .await
                    .unwrap();

                let device = net.wireguard(index).await.unwrap().unwrap();
                assert_eq!(device.public_key, Some(secret.public_key()));
                assert_eq!(device.listen_port, 51999);
                assert_eq!(device.peers.len(), 1);
                let peer = device.peer(&set.public_key).unwrap();
                assert_eq!(peer.psk, set.psk);
                assert_eq!(peer.endpoint, set.endpoint);
                assert_eq!(peer.endpoint_set.map(|e| e.at), set.endpoint);
                assert_eq!(peer.keepalive, 25);
                assert_eq!(peer.allowed, vec![(IpAddr::V4(other), 32)]);
                assert!(device.addresses.contains(&me), "{:?}", device.addresses);
                assert_eq!(device.routes, BTreeMap::from([(other, None)]));
                // With an MTU (a tunnel split between the boxes), read back;
                // and without again.
                net.set_inner_route(index, name, other, true, Some(1440))
                    .await
                    .unwrap();
                let device = net.wireguard(index).await.unwrap().unwrap();
                assert_eq!(device.routes, BTreeMap::from([(other, Some(1440))]));
                net.set_inner_route(index, name, other, true, None)
                    .await
                    .unwrap();
                let device = net.wireguard(index).await.unwrap().unwrap();
                assert_eq!(device.routes, BTreeMap::from([(other, None)]));

                // With the range of the lane relay's packets, read back as
                // set; and without again.
                for range in [Some(5), None] {
                    let ranged = WgPeerSet {
                        range,
                        ..set.clone()
                    };
                    net.set_wg_peers(index, name, std::slice::from_ref(&ranged), &[])
                        .await
                        .unwrap();
                    let device = net.wireguard(index).await.unwrap().unwrap();
                    let peer = device.peer(&set.public_key).unwrap();
                    assert!(
                        crate::reconcile::allows(peer, &ranged),
                        "{:?}",
                        peer.allowed
                    );
                    assert_eq!(peer.allowed.len(), 1 + usize::from(range.is_some()));
                }

                // Without an endpoint the one there stays.
                let again = WgPeerSet {
                    endpoint: None,
                    keepalive: 0,
                    ..set.clone()
                };
                net.set_wg_peers(index, name, &[again], &[]).await.unwrap();
                let device = net.wireguard(index).await.unwrap().unwrap();
                let peer = device.peer(&set.public_key).unwrap();
                assert_eq!(peer.endpoint, set.endpoint);
                assert_eq!(peer.keepalive, 0);

                net.set_inner_route(index, name, other, false, None)
                    .await
                    .unwrap();
                net.set_wg_peers(index, name, &[], &[set.public_key])
                    .await
                    .unwrap();
                net.del_inner_address(index, name, me).await.unwrap();
                let device = net.wireguard(index).await.unwrap().unwrap();
                assert!(device.peers.is_empty());
                assert!(device.routes.is_empty());
                assert!(!device.addresses.contains(&me));
                net.delete_link(index).await.unwrap();
                assert_eq!(net.wireguard(index).await.unwrap(), None, "gone");
            });
        }

        /// The route to an inner address that another interface has stays
        /// its own: the device of a network gets none in its place, and
        /// replaces only its own (a new MTU).
        #[test]
        #[ignore = "needs CAP_NET_ADMIN"]
        fn a_route_of_another_interface_to_an_inner_address_stays() {
            crate::sys::bpf::restricted_async(|| async {
                let net = Netlink::connect().unwrap();
                let mtu = u32::from(crate::mtu::WIREGUARD_MTU);
                let mut index = BTreeMap::new();
                for name in ["wlgr", "wlgs"] {
                    if let Err(e) = net.create_wireguard(name, mtu).await {
                        assert!(net.wireguard_unavailable().is_some(), "{e}");
                        return;
                    }
                    let link = net
                        .links()
                        .await
                        .unwrap()
                        .into_iter()
                        .find(|l| l.name == name)
                        .unwrap();
                    let up = LinkUpdate {
                        up: Some(true),
                        ..LinkUpdate::default()
                    };
                    net.update_link(link.index, &up).await.unwrap();
                    index.insert(name, link.index);
                }
                let (r, s) = (index["wlgr"], index["wlgs"]);
                let peer: Ipv4Addr = "247.255.0.9".parse().unwrap();
                net.set_inner_route(r, "wlgr", peer, true, None)
                    .await
                    .unwrap();
                // The other device does not take it over.
                let err = net
                    .set_inner_route(s, "wlgs", peer, true, None)
                    .await
                    .unwrap_err();
                assert!(err.to_string().contains("another interface"), "{err}");
                assert_eq!(net.route_oif(peer).await.unwrap(), Some(Some(r)));
                // Its own one is replaced (an MTU).
                net.set_inner_route(r, "wlgr", peer, true, Some(1400))
                    .await
                    .unwrap();
                let device = net.wireguard(r).await.unwrap().unwrap();
                assert_eq!(device.routes, BTreeMap::from([(peer, Some(1400))]));
                for i in [r, s] {
                    net.delete_link(i).await.unwrap();
                }
                assert_eq!(net.route_oif(peer).await.unwrap(), None);
            });
        }
    }
}
