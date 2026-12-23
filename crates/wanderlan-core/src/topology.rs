//! Layer-2 tunnel topology: servers and clients.
//!
//! A site without `uplink` is a **server**. All servers are connected with
//! each other directly; loop freedom among them comes from split horizon:
//! server-to-server ports are `isolated`, so a frame received from one server
//! is never forwarded to another server, only to the local trunk and to
//! clients.
//!
//! A site with `uplink` is a **client** of that site, plugged into it like a
//! cable into a switch: its only tunnel leads there, and that port is an
//! ordinary bridge port. Clients of the same site have no tunnel to each
//! other. Whether two sites reach each other is decided by the VLANs alone:
//! every tunnel carries the VLANs both of its ends take part in, so two
//! clients meet only in a VLAN that they and the site they are plugged into
//! all have.
//!
//! Servers must reach each other in the transport network; a client only
//! needs to reach its uplink.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::hash::Hash;
use std::net::Ipv4Addr;

use sha2::{Digest as _, Sha256};

use crate::config::{Network, Site, VlanSet, site_pair};
use crate::identity::{IFNAME_PART_LEN, SiteId};

/// Prefix of the tunnel (VXLAN) interfaces of the default network towards
/// a peer without an identity (`vx-<name>`).
pub const TUNNEL_PREFIX: &str = "vx-";
/// The tag of the default network in interface names (`vx…`); every other
/// network of a box has a tag of its own (a lowercase letter or a digit).
pub const DEFAULT_TAG: char = 'x';

/// True for a tag of a network in interface names.
pub fn is_tag(c: char) -> bool {
    c.is_ascii_lowercase() || c.is_ascii_digit()
}

/// Prefix of the WireGuard device of a network (`wlg` and its tag), which
/// carries the encrypted tunnels of the network.
pub const WIREGUARD_PREFIX: &str = "wlg";

/// The name of the WireGuard device of the network with `tag`: `wlgx` in
/// the default network. One per network: the keys of a box differ from
/// network to network (they derive from its identity there).
pub fn wireguard_name(tag: char) -> String {
    format!("{WIREGUARD_PREFIX}{tag}")
}

/// True for the name of the WireGuard device of a network
/// ([`wireguard_name`]): `wlg` and a tag.
pub fn is_wireguard_name(name: &str) -> bool {
    name.strip_prefix(WIREGUARD_PREFIX).is_some_and(|rest| {
        let mut chars = rest.chars();
        chars.next().is_some_and(is_tag) && chars.next().is_none()
    })
}

/// The name of the WireGuard device of lane `lane` (1 to
/// [`crate::lanes::LANES_MAX`] − 1) of the network with `tag`: `wlgx1` in
/// the default network ([`crate::lanes`]). Lane 0 is the network's device
/// ([`wireguard_name`]).
pub fn lane_name(tag: char, lane: u8) -> String {
    format!("{WIREGUARD_PREFIX}{tag}{lane}")
}

/// The lane of the name of a lane device ([`lane_name`]): `wlg`, a tag and
/// a lane from 1 to [`crate::lanes::LANES_MAX`] − 1; with the tag.
pub fn lane_of_name(name: &str) -> Option<(char, u8)> {
    let rest = name.strip_prefix(WIREGUARD_PREFIX)?;
    let tag = rest.chars().next().filter(|c| is_tag(*c))?;
    let number = rest.strip_prefix(tag)?;
    let lane: u8 = number.parse().ok()?;
    // (As [`lane_name`] writes it: no sign, no zero before it.)
    ((1..crate::lanes::LANES_MAX).contains(&lane) && number == lane.to_string())
        .then_some((tag, lane))
}

/// True for the name of a lane device ([`lane_name`]).
pub fn is_lane_name(name: &str) -> bool {
    lane_of_name(name).is_some()
}

/// True for the name of a WireGuard device of wanderlan: that of a network
/// ([`is_wireguard_name`]) or of one of its lanes ([`is_lane_name`]).
pub fn is_wg_device(name: &str) -> bool {
    is_wireguard_name(name) || is_lane_name(name)
}

/// True for an inner address of some site ([`inner_address`]): one of
/// `240.0.0.0/5`.
pub fn is_inner_address(address: &Ipv4Addr) -> bool {
    address.octets()[0] & 0xf8 == 0xf0
}

/// The address of the site `id` on the WireGuard device of its network
/// (one /32 per site out of `240.0.0.0/5`): the VXLAN tunnels inside
/// WireGuard run between these, over IPv4, which no kernel lacks. The
/// range is reserved (class E): no LAN, provider or CGNAT uses it, so its
/// routes clash with none, yet Linux takes it as unicast; and it never
/// leaves the box but encrypted. The other 27 bits are the start of a
/// SHA-256 of the identity: every site computes those of the others, and a
/// box has another one in each network (another identity).
pub fn inner_address(id: &SiteId) -> Ipv4Addr {
    let mut hash = Sha256::new();
    hash.update(b"wanderlan inner address v2");
    hash.update(id.as_bytes());
    let h: [u8; 32] = hash.finalize().into();
    Ipv4Addr::new(0xf0 | (h[0] & 0x07), h[1], h[2], h[3])
}

/// The tag of the network whose tunnel interface `name` is, if it is one:
/// `v`, the tag and the start of an identity (13 characters of base32);
/// `vx-<name>` towards a peer of an older version in the default network.
/// Other names that start with `v` (`ve-foo` of systemd-nspawn, `vlan10`)
/// are not wanderlan's.
pub fn tunnel_tag(name: &str) -> Option<char> {
    if name
        .strip_prefix(TUNNEL_PREFIX)
        .is_some_and(|n| !n.is_empty())
    {
        return Some(DEFAULT_TAG);
    }
    let rest = name.strip_prefix('v')?;
    let tag = rest.chars().next().filter(|c| is_tag(*c))?;
    let rest = &rest[1..];
    let by_id = rest.len() == IFNAME_PART_LEN
        && rest
            .bytes()
            .all(|c| c.is_ascii_lowercase() || (b'2'..=b'7').contains(&c));
    by_id.then_some(tag)
}

/// True for the name of a tunnel interface of wanderlan, of any network.
pub fn is_tunnel_name(name: &str) -> bool {
    tunnel_tag(name).is_some()
}

/// What a tunnel connects, seen from the local site.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TunnelKind {
    /// Between two servers (isolated ports, split horizon).
    Server,
    /// To the site this site is a client of.
    Uplink,
    /// To a client of this site.
    Client,
}

/// A tunnel from the local site to a peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tunnel<'a> {
    /// The remote site.
    pub peer: &'a Site,
    /// What the tunnel connects.
    pub kind: TunnelKind,
}

impl Tunnel<'_> {
    /// Name of the tunnel interface in the network with `tag`.
    pub fn ifname(&self, tag: char) -> String {
        tunnel_name(tag, self.peer)
    }

    /// Server-to-server ports are isolated (split horizon); the ports of a
    /// client and its uplink are ordinary bridge ports.
    pub fn isolated(&self) -> bool {
        self.kind == TunnelKind::Server
    }
}

/// Name of the tunnel interface towards a peer in the network with `tag`:
/// `v`, the tag and the start of the peer's identity, so that it stays when
/// the peer is renamed and two peers with the same name get their own. In
/// the default network a peer of an older version without an identity
/// keeps `vx-<name>`; in a further network such a peer is named by its
/// placeholder (which follows its name).
pub fn tunnel_name(tag: char, peer: &Site) -> String {
    if peer.has_identity() || tag != DEFAULT_TAG {
        format!("v{tag}{}", peer.id.ifname_part())
    } else {
        format!("{TUNNEL_PREFIX}{}", peer.name)
    }
}

/// The peer the tunnel interface `ifname` of the network with `tag` leads
/// to.
pub fn peer_of<'a>(network: &'a Network, tag: char, ifname: &str) -> Option<&'a Site> {
    network.sites.iter().find(|s| tunnel_name(tag, s) == ifname)
}

/// The site of `network` other than `id` that has the inner address `id`
/// gives a site ([`inner_address`]): a site with that identity would take
/// its traffic in WireGuard.
pub fn inner_twin(network: &Network, id: SiteId) -> Option<&Site> {
    let address = inner_address(&id);
    network
        .sites
        .iter()
        .find(|s| s.id != id && s.has_identity() && inner_address(&s.id) == address)
}

/// True for a server (a site without uplink).
pub fn is_server(site: &Site) -> bool {
    site.uplink.is_none()
}

/// The tunnels the given site has to build, sorted by peer name (then by
/// identity): to its uplink, to its clients and, as a server, to every other
/// server. A site that is not part of the network has none.
pub fn tunnels_for(network: &Network, local: SiteId) -> Vec<Tunnel<'_>> {
    let Some(me) = network.site(local) else {
        return Vec::new();
    };
    let mut out: Vec<Tunnel<'_>> = network
        .sites
        .iter()
        .filter_map(|peer| tunnel_to(me, peer))
        .collect();
    out.sort_by(|a, b| (&a.peer.name, a.peer.id).cmp(&(&b.peer.name, b.peer.id)));
    out
}

/// The tunnel of the site `me` to `peer`, if they have one.
fn tunnel_to<'a>(me: &Site, peer: &'a Site) -> Option<Tunnel<'a>> {
    let kind = if peer.id == me.id {
        return None;
    } else if me.uplink == Some(peer.id) {
        TunnelKind::Uplink
    } else if peer.uplink == Some(me.id) {
        TunnelKind::Client
    } else if is_server(me) && is_server(peer) {
        TunnelKind::Server
    } else {
        return None;
    };
    Some(Tunnel { peer, kind })
}

/// The tunnel of the site `a` to the site `b`, if they have one: the one of
/// [`tunnels_for`], without working out the others.
pub fn tunnel_between(network: &Network, a: SiteId, b: SiteId) -> Option<Tunnel<'_>> {
    let me = network.site(a)?;
    network
        .sites
        .iter()
        .filter(|peer| peer.id == b)
        .find_map(|peer| tunnel_to(me, peer))
}

/// The VLANs the tunnel between `a` and `b` carries, or `None` if there is
/// no tunnel between them. Between servers: the VLANs both take part in.
/// Between a site and its client: also the own VLANs of the upper site,
/// never those of the client. Never more than the tunnel's own limit
/// (`[[tunnel]]`).
pub fn tunnel_vlans(network: &Network, a: SiteId, b: SiteId) -> Option<VlanSet> {
    let me = network.site(a)?;
    let tunnel = tunnel_between(network, a, b)?;
    Some(vlans_of(network, me, &tunnel))
}

/// [`tunnel_vlans`] of `tunnel`, one of the tunnels of site `me`
/// ([`tunnels_for`] it).
pub fn vlans_of(network: &Network, me: &Site, tunnel: &Tunnel<'_>) -> VlanSet {
    let peer = tunnel.peer;
    let (ours, theirs) = match tunnel.kind {
        TunnelKind::Client => (with_own_vlans(network, me), network.effective_vlans(peer)),
        TunnelKind::Uplink => (network.effective_vlans(me), with_own_vlans(network, peer)),
        TunnelKind::Server => (network.effective_vlans(me), network.effective_vlans(peer)),
    };
    let vlans = ours.intersection(&theirs);
    match network.tunnel_limit(me.id, peer.id) {
        Some(limit) => vlans.intersection(limit),
        None => vlans,
    }
}

/// The VLANs a site exchanges with the other sites and its own ones.
fn with_own_vlans(network: &Network, site: &Site) -> VlanSet {
    network
        .effective_vlans(site)
        .iter()
        .chain(network.own_vlans(site).iter())
        .collect()
}

/// All tunnels of the network as unordered site pairs (smaller identity
/// first), with `true` for tunnels between servers.
pub fn edges(network: &Network) -> BTreeSet<(SiteId, SiteId, bool)> {
    let uplinks = Uplinks::of(network);
    let servers: Vec<SiteId> = network
        .sites
        .iter()
        .map(|s| s.id)
        .filter(|id| uplinks.get(*id) == Some(None))
        .collect();
    let mut out = BTreeSet::new();
    let mut add = |a: SiteId, b: SiteId, between_servers: bool| {
        if a != b {
            let [a, b] = site_pair(a, b);
            out.insert((a, b, between_servers));
        }
    };
    for site in &network.sites {
        match site.uplink {
            Some(up) if uplinks.get(up).is_some() => add(site.id, up, false),
            Some(_) => {}
            None => servers.iter().for_each(|s| add(*s, site.id, true)),
        }
    }
    out
}

/// All tunnels of the network ([`edges`]) with the VLANs each carries
/// ([`tunnel_vlans`]), those between two sites that are online.
pub fn carried(network: &Network) -> Vec<(SiteId, SiteId, bool, VlanSet)> {
    // What the tunnels of a site have in common, worked out once per site.
    let mut sites: HashMap<SiteId, (&Site, VlanSet, VlanSet)> = HashMap::new();
    for site in &network.sites {
        sites.entry(site.id).or_insert_with(|| {
            (
                site,
                network.effective_vlans(site),
                with_own_vlans(network, site),
            )
        });
    }
    let mut limits: HashMap<[SiteId; 2], &VlanSet> = HashMap::new();
    for tunnel in &network.tunnels {
        limits.entry(tunnel.sites).or_insert(&tunnel.vlans);
    }
    edges(network)
        .into_iter()
        .filter_map(|(a, b, servers)| {
            let ((me, our, our_own), (peer, their, their_own)) = (sites.get(&a)?, sites.get(&b)?);
            if !me.online || !peer.online {
                return None;
            }
            let kind = tunnel_to(me, peer)?.kind;
            if servers != (kind == TunnelKind::Server) {
                return None; // (The identity is there twice.)
            }
            let vlans = match kind {
                TunnelKind::Client => our_own.intersection(their),
                TunnelKind::Uplink => our.intersection(their_own),
                TunnelKind::Server => our.intersection(their),
            };
            let vlans = match limits.get(&[a, b]) {
                Some(limit) => vlans.intersection(limit),
                None => vlans,
            };
            Some((a, b, servers, vlans))
        })
        .collect()
}

/// The uplink of each site (of a site that is there twice, the first): a
/// peer may send a network of many sites in one chain, where they hang is
/// looked up here, not in the list of the sites.
pub(crate) struct Uplinks(HashMap<SiteId, Option<SiteId>>);

impl Uplinks {
    /// The uplinks of the sites of `network`.
    pub(crate) fn of(network: &Network) -> Self {
        let mut out = HashMap::with_capacity(network.sites.len());
        for site in &network.sites {
            out.entry(site.id).or_insert(site.uplink);
        }
        Self(out)
    }

    /// The uplink of `site` (`None` in it: a server); `None`: not a site of
    /// the network.
    pub(crate) fn get(&self, site: SiteId) -> Option<Option<SiteId>> {
        self.0.get(&site).copied()
    }

    /// The uplink of `site` if it is a site of the network too.
    pub(crate) fn up(&self, site: SiteId) -> Option<SiteId> {
        self.get(site)
            .flatten()
            .filter(|up| self.0.contains_key(up))
    }

    /// The chain from `site` up to its server: the site, its uplink, the
    /// uplink of that, ... Stops at a loop or an unknown site (invalid
    /// configurations).
    fn ancestors(&self, site: SiteId) -> Vec<SiteId> {
        let mut chain = vec![site];
        let mut seen = HashSet::from([site]);
        let mut current = site;
        while let Some(up) = self.up(current).filter(|up| seen.insert(*up)) {
            chain.push(up);
            current = up;
        }
        chain
    }

    /// [`is_below`].
    fn is_below(&self, site: SiteId, root: SiteId) -> bool {
        if site == root {
            return false;
        }
        // (In a loop the steps end all the same.)
        let mut current = site;
        for _ in 0..self.0.len() {
            match self.up(current) {
                Some(up) if up == root => return true,
                Some(up) => current = up,
                None => return false,
            }
        }
        false
    }

    /// The sites that hang (directly or indirectly) off one of `roots`.
    fn below(&self, roots: &[SiteId]) -> HashSet<SiteId> {
        let mut clients: HashMap<SiteId, Vec<SiteId>> = HashMap::new();
        for (site, uplink) in &self.0 {
            if let Some(up) = uplink {
                clients.entry(*up).or_default().push(*site);
            }
        }
        let mut found = HashSet::new();
        let mut next: Vec<SiteId> = roots
            .iter()
            .copied()
            .filter(|r| self.0.contains_key(r))
            .collect();
        while let Some(at) = next.pop() {
            for site in clients.get(&at).into_iter().flatten() {
                if found.insert(*site) {
                    next.push(*site);
                }
            }
        }
        found
    }
}

/// The chain from `site` up to its server ([`Uplinks::ancestors`]).
fn ancestors(network: &Network, site: SiteId) -> Vec<SiteId> {
    Uplinks::of(network).ancestors(site)
}

/// True if `site` hangs (directly or indirectly) off `root`: its chain of
/// servers leads there. A site is not below itself.
pub fn is_below(network: &Network, site: SiteId, root: SiteId) -> bool {
    Uplinks::of(network).is_below(site, root)
}

/// The server `site` hangs off (directly or indirectly), itself if it is
/// one; `None` if `network` does not have it.
pub fn server_of(network: &Network, site: SiteId) -> Option<SiteId> {
    network.site(site)?;
    ancestors(network, site).last().copied()
}

/// The sites below `root`: its clients, their clients, ... in the order of
/// the network.
pub fn below(network: &Network, root: SiteId) -> Vec<SiteId> {
    let mut found = Uplinks::of(network).below(&[root]);
    found.remove(&root);
    network
        .sites
        .iter()
        .map(|s| s.id)
        .filter(|s| found.contains(s))
        .collect()
}

/// The sites below one of `roots` ([`is_below`] one of them).
pub fn below_any(network: &Network, roots: &[SiteId]) -> HashSet<SiteId> {
    Uplinks::of(network).below(roots)
}

/// A site that `new` moves away from under the client it hangs off in `old`,
/// to a place outside that client's sites, as (site, that client). Only its
/// server tells a site where it went, and that client would no longer know
/// it (a server knows the whole network, so moving a site away from a server
/// is fine).
pub fn stranded(old: &Network, new: &Network) -> Option<(SiteId, SiteId)> {
    let (before, now) = (Uplinks::of(old), Uplinks::of(new));
    old.sites.iter().find_map(|site| {
        let up = site.uplink?;
        let up_was_client = before.get(up)?.is_some();
        now.get(site.id)?;
        let known = now
            .get(up)
            .is_some_and(|its| its.is_none() || now.is_below(site.id, up));
        (up_was_client && !known).then_some((site.id, up))
    })
}

/// True if a site has clients of its own.
pub fn has_clients(network: &Network, site: SiteId) -> bool {
    network.sites.iter().any(|s| s.uplink == Some(site))
}

/// The role of a site for displays: `server`, `client of hq`, or
/// `client of hq + server` for a client with clients of its own (a client in
/// its tunnel to its server, the server in the tunnels to its clients).
pub fn role(uplink: Option<&str>, has_clients: bool) -> String {
    match uplink {
        None => "server".to_string(),
        Some(up) if has_clients => format!("client of {up} + server"),
        Some(up) => format!("client of {up}"),
    }
}

/// The neighbour through which `from` reaches `to`, if `to` is neither
/// `from` itself nor a direct neighbour: shown as "via …".
pub fn via(network: &Network, from: SiteId, to: SiteId) -> Option<SiteId> {
    network.site(from)?;
    network.site(to)?;
    if from == to {
        return None;
    }
    let up_from_target = ancestors(network, to);
    let next = match up_from_target.iter().position(|s| *s == from) {
        // `to` hangs (indirectly) off `from`: towards that client.
        Some(pos) => *up_from_target.get(pos.checked_sub(1)?)?,
        None => match network.site(from).and_then(|s| s.uplink) {
            // Up towards the own server.
            Some(up) => up,
            // A server: to the server `to` hangs off.
            None => *up_from_target.last()?,
        },
    };
    (next != to).then_some(next)
}

/// Display order of sites given as `(key, uplink)`: every server (or site
/// whose uplink is unknown here), each followed by its clients, theirs and
/// so on. Returns `(index, depth)`; sites in an uplink loop come last at
/// depth 0.
pub fn tree_order_by<K: Eq + Hash + Copy>(sites: &[(K, Option<K>)]) -> Vec<(usize, usize)> {
    let mut clients: HashMap<K, Vec<usize>> = HashMap::new();
    for (i, (_, uplink)) in sites.iter().enumerate() {
        if let Some(up) = uplink {
            clients.entry(*up).or_default().push(i);
        }
    }
    let known: HashSet<K> = sites.iter().map(|(key, _)| *key).collect();
    let mut seen = vec![false; sites.len()];
    let mut out = Vec::with_capacity(sites.len());
    // A list of what is left, no recursion: another site decides how many
    // sites hang below each other.
    let mut add = |root: usize, out: &mut Vec<(usize, usize)>| {
        let mut left = vec![(root, 0)];
        while let Some((index, depth)) = left.pop() {
            if std::mem::replace(&mut seen[index], true) {
                continue;
            }
            out.push((index, depth));
            let clients = clients.get(&sites[index].0).into_iter().flatten();
            left.extend(clients.rev().map(|client| (*client, depth + 1)));
        }
    };
    for (i, (_, uplink)) in sites.iter().enumerate() {
        if uplink.is_none_or(|up| !known.contains(&up)) {
            add(i, &mut out);
        }
    }
    for i in 0..sites.len() {
        add(i, &mut out);
    }
    out
}

/// A site name indented below its server: `alex`, `└ marcel`, `  └ x`.
pub fn tree_name(name: &str, depth: usize) -> String {
    match depth {
        0 => name.to_string(),
        d => format!("{}└ {name}", "  ".repeat(d - 1)),
    }
}

/// [`tree_order_by`] for the sites of a network.
pub fn tree_order(network: &Network) -> Vec<(usize, usize)> {
    let sites: Vec<(SiteId, Option<SiteId>)> =
        network.sites.iter().map(|s| (s.id, s.uplink)).collect();
    tree_order_by(&sites)
}

/// Everything about the network that determines over which ports frames
/// travel: the tunnels and whether they connect servers. Two networks with the
/// same key have the same layer-2 paths, so learned MAC addresses stay
/// valid; VLAN changes do not move addresses between ports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardingKey {
    edges: BTreeSet<(SiteId, SiteId, bool)>,
    /// The tunnel limits: they decide where VLANs are passed on.
    limits: Vec<([SiteId; 2], String)>,
}

/// Computes the [`ForwardingKey`] of a network.
pub fn forwarding_key(network: &Network) -> ForwardingKey {
    let mut limits: Vec<([SiteId; 2], String)> = network
        .tunnels
        .iter()
        .map(|t| (t.sites, t.vlans.to_string()))
        .collect();
    limits.sort();
    ForwardingKey {
        edges: edges(network),
        limits,
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;
    use crate::config::VlanSet;

    fn id(name: &str) -> SiteId {
        SiteId::provisional(name)
    }

    fn site(name: &str, last: u8) -> Site {
        Site::new(name, Ipv4Addr::new(10, 0, 0, last))
    }

    #[test]
    fn lane_devices_are_told_apart_from_the_devices_of_networks() {
        assert_eq!(lane_name('x', 1), "wlgx1");
        assert_eq!(lane_of_name("wlga3"), Some(('a', 3)));
        for lane in 1..crate::lanes::LANES_MAX {
            let name = lane_name('x', lane);
            assert_eq!(lane_of_name(&name), Some(('x', lane)));
            assert!(name.len() <= crate::config::IFNAME_MAX);
        }
        for name in [
            "wlgx", "wlgx0", "wlgx16", "wlgx01", "wlgx+1", "wlgx123", "wlgx1a", "wlgX1", "wlg1",
            "vx-a",
        ] {
            assert!(!is_lane_name(name), "{name}");
        }
        assert!(is_wg_device("wlgx") && is_wg_device("wlg71"));
        assert!(!is_wireguard_name("wlgx1") && !is_wg_device("wlgxx1"));
        let port = crate::config::lane_port_for;
        assert_eq!(port(51822, 1), Some(51825));
        assert_eq!(port(65534, 1), None);
    }

    fn client(name: &str, last: u8, uplink: &str) -> Site {
        Site {
            uplink: Some(id(uplink)),
            ..site(name, last)
        }
    }

    /// The sites below one are those whose chain of servers leads there,
    /// also in a network that is not valid: a loop, a server that is not
    /// there, a site twice (the first counts).
    #[test]
    fn the_sites_below_one_are_those_whose_chain_leads_there() {
        let mut network = Network::new(VlanSet::default());
        network.sites = vec![
            client("c", 3, "b"),
            site("hq", 1),
            client("b", 2, "hq"),
            client("loop1", 4, "loop2"),
            client("loop2", 5, "loop1"),
            client("lost", 6, "nowhere"),
            client("b", 7, "lost"),
        ];
        assert_eq!(below(&network, id("hq")), [id("c"), id("b"), id("b")]);
        assert_eq!(below(&network, id("loop1")), [id("loop2")]);
        for root in network.sites.iter().map(|s| s.id).chain([id("nowhere")]) {
            let chains: Vec<SiteId> = network
                .sites
                .iter()
                .map(|s| s.id)
                .filter(|s| is_below(&network, *s, root))
                .collect();
            assert_eq!(below(&network, root), chains);
        }
    }

    fn edge(a: &str, b: &str, server: bool) -> (SiteId, SiteId, bool) {
        let [a, b] = site_pair(id(a), id(b));
        (a, b, server)
    }

    fn example() -> Network {
        let mut network = Network::new(VlanSet::from_range(10, 50));
        network.sites = vec![site("heim", 1), site("buero", 2), site("haus2", 11)];
        network
    }

    /// Two servers; alex has the clients marcel and site2, marcel has x.
    fn with_clients() -> Network {
        let mut network = Network::new(VlanSet::from_range(10, 50));
        network.sites = vec![
            site("alex", 1),
            site("dc", 2),
            client("marcel", 3, "alex"),
            client("site2", 4, "alex"),
            client("x", 5, "marcel"),
        ];
        network
    }

    fn peers(network: &Network, site: &str) -> Vec<(String, TunnelKind)> {
        tunnels_for(network, id(site))
            .iter()
            .map(|t| (t.peer.name.clone(), t.kind))
            .collect()
    }

    #[test]
    fn servers_have_a_tunnel_to_every_other_server() {
        let network = example();
        let names: Vec<String> = tunnels_for(&network, id("heim"))
            .iter()
            .map(|t| t.ifname(DEFAULT_TAG))
            .collect();
        assert_eq!(names, vec!["vx-buero", "vx-haus2"], "known by their names");
        assert!(
            tunnels_for(&network, id("heim"))
                .iter()
                .all(Tunnel::isolated)
        );
        assert_eq!(tunnels_for(&network, id("haus2")).len(), 2);
        assert!(tunnels_for(&network, id("unknown")).is_empty());
        // With an identity: named by it, whatever the site is called.
        let mut with_id = example();
        with_id.sites[1].id = SiteId::from_bytes([0; 32]);
        let tunnels = tunnels_for(&with_id, id("heim"));
        assert_eq!(tunnels[0].ifname(DEFAULT_TAG), "vxaaaaaaaaaaaaa");
        assert_eq!(tunnels[0].ifname('a'), "vaaaaaaaaaaaaaa");
        assert!(is_tunnel_name("vxaaaaaaaaaaaaa"));
        assert_eq!(tunnel_tag("v3aaaaaaaaaaaaa"), Some('3'));
        assert_eq!(tunnel_tag("vx-lab"), Some(DEFAULT_TAG));
        assert!(!is_tunnel_name("vxaaaaaaaaaaaa"));
        assert!(!is_tunnel_name("veth1a2b3c4"));
        // systemd-nspawn and others: not wanderlan's.
        assert!(!is_tunnel_name("ve-foo"));
        assert!(!is_tunnel_name("vb-lab"));
        assert_eq!(
            peer_of(&with_id, DEFAULT_TAG, "vxaaaaaaaaaaaaa").map(|s| s.name.as_str()),
            Some("buero")
        );
    }

    #[test]
    fn a_client_has_one_tunnel_to_its_uplink_and_none_to_other_clients() {
        let network = with_clients();
        use TunnelKind::{Client, Server, Uplink};
        assert_eq!(
            peers(&network, "alex"),
            [
                ("dc".to_string(), Server),
                ("marcel".to_string(), Client),
                ("site2".to_string(), Client)
            ]
        );
        assert_eq!(
            peers(&network, "marcel"),
            [("alex".to_string(), Uplink), ("x".to_string(), Client)]
        );
        assert_eq!(peers(&network, "site2"), [("alex".to_string(), Uplink)]);
        assert_eq!(peers(&network, "x"), [("marcel".to_string(), Uplink)]);
        assert_eq!(peers(&network, "dc"), [("alex".to_string(), Server)]);
        assert!(
            !tunnels_for(&network, id("marcel"))
                .iter()
                .any(Tunnel::isolated),
            "client ports are ordinary ports"
        );
    }

    #[test]
    fn via_names_the_next_hop() {
        let network = with_clients();
        let via = |a: &str, b: &str| via(&network, id(a), id(b));
        assert_eq!(via("marcel", "site2"), Some(id("alex")));
        assert_eq!(via("marcel", "dc"), Some(id("alex")));
        assert_eq!(via("marcel", "alex"), None, "direct");
        assert_eq!(via("alex", "x"), Some(id("marcel")));
        assert_eq!(via("dc", "x"), Some(id("alex")));
        assert_eq!(via("dc", "site2"), Some(id("alex")));
        assert_eq!(via("x", "site2"), Some(id("marcel")));
        assert_eq!(via("x", "x"), None);
        assert_eq!(via("x", "nowhere"), None);
    }

    #[test]
    fn the_tree_order_puts_clients_under_their_server() {
        let network = with_clients();
        let order: Vec<(&str, usize)> = tree_order(&network)
            .into_iter()
            .map(|(i, d)| (network.sites[i].name.as_str(), d))
            .collect();
        assert_eq!(
            order,
            [
                ("alex", 0),
                ("marcel", 1),
                ("x", 2),
                ("site2", 1),
                ("dc", 0)
            ]
        );
        // A loop does not hang and nothing is lost.
        let looped = [("a", Some("b")), ("b", Some("a")), ("c", None)];
        assert_eq!(tree_order_by(&looped).len(), 3);
        // A client's view: its server (no uplink there) is the root.
        let view = [("site2", Some("alex")), ("alex", None)];
        assert_eq!(tree_order_by(&view), [(1, 0), (0, 1)]);
        assert_eq!(tree_name("alex", 0), "alex");
        assert_eq!(tree_name("marcel", 1), "└ marcel");
        assert_eq!(tree_name("x", 2), "  └ x");
    }

    #[test]
    fn edges_are_symmetric_and_complete() {
        let e = edges(&example());
        assert_eq!(e.len(), 3);
        assert!(e.contains(&edge("buero", "heim", true)));
        assert!(e.contains(&edge("buero", "haus2", true)));
        assert!(e.contains(&edge("haus2", "heim", true)));
        let e = edges(&with_clients());
        assert_eq!(e.len(), 4);
        assert!(e.contains(&edge("alex", "marcel", false)));
        assert!(!e.contains(&edge("marcel", "site2", false)));
    }

    #[test]
    fn a_single_site_has_no_tunnels() {
        let mut network = Network::new(VlanSet::from_range(10, 50));
        network.sites = vec![site("first", 1)];
        assert!(tunnels_for(&network, id("first")).is_empty());
        assert!(edges(&network).is_empty());
    }

    #[test]
    fn forwarding_key_follows_the_tunnels_only() {
        let a = example();
        let mut b = example();
        b.sites[0].address = Ipv4Addr::new(10, 0, 0, 99).into();
        b.sites[1].vlans = Some(VlanSet::from_range(10, 20));
        assert_eq!(forwarding_key(&a), forwarding_key(&b));
        b.sites.pop();
        assert_ne!(forwarding_key(&a), forwarding_key(&b));
        // A server that becomes a client changes the paths.
        let mut c = example();
        c.sites[2].uplink = Some(id("heim"));
        assert_ne!(forwarding_key(&a), forwarding_key(&c));
    }

    #[test]
    fn a_tunnel_carries_at_most_its_limit() {
        let mut network = with_clients();
        // dc takes part in 30-60.
        network.sites[1].vlans = Some(VlanSet::from_range(30, 60));
        assert_eq!(
            tunnel_vlans(&network, id("alex"), id("dc")),
            Some(VlanSet::from_range(30, 50)),
            "servers: what both have"
        );
        // Down to a client also the own VLANs of the upper site.
        network.sites[0].own_vlans = Some(VlanSet::from_range(60, 60));
        network.sites[2].vlans = Some(VlanSet::from_range(10, 60));
        assert!(
            tunnel_vlans(&network, id("alex"), id("marcel"))
                .unwrap()
                .contains(60)
        );
        assert_eq!(
            tunnel_vlans(&network, id("marcel"), id("alex")),
            tunnel_vlans(&network, id("alex"), id("marcel")),
            "the same from both ends"
        );
        // The limit narrows it, entered in either order.
        network.set_tunnel_limit(id("dc"), id("alex"), Some(VlanSet::from_range(40, 45)));
        assert_eq!(
            tunnel_vlans(&network, id("alex"), id("dc")),
            Some(VlanSet::from_range(40, 45))
        );
        network.set_tunnel_limit(id("alex"), id("dc"), Some(VlanSet::new()));
        assert_eq!(
            tunnel_vlans(&network, id("dc"), id("alex")),
            Some(VlanSet::new())
        );
        assert_eq!(network.tunnels.len(), 1);
        assert_eq!(network.tunnels[0].sites, site_pair(id("alex"), id("dc")));
        // Two clients of one site have no tunnel.
        assert_eq!(tunnel_vlans(&network, id("marcel"), id("site2")), None);
        network.set_tunnel_limit(id("alex"), id("dc"), None);
        assert!(network.tunnels.is_empty());
    }

    #[test]
    fn the_wireguard_device_and_the_inner_addresses() {
        assert_eq!(wireguard_name(DEFAULT_TAG), "wlgx");
        assert!(!is_tunnel_name(&wireguard_name('a')));
        let a = SiteId::from_bytes([1; 32]);
        let inner = inner_address(&a);
        assert_eq!(inner, inner_address(&SiteId::from_bytes([1; 32])));
        assert_ne!(inner, inner_address(&SiteId::from_bytes([2; 32])));
        assert!(is_inner_address(&inner), "{inner}");
        assert!((240..248).contains(&inner.octets()[0]), "{inner}");
        assert!(!is_inner_address(&"248.0.0.1".parse().unwrap()));
        assert!(!is_inner_address(&"10.0.0.1".parse().unwrap()));
        let hashed = [b"wanderlan inner address v2".as_slice(), a.as_bytes()].concat();
        let digest: [u8; 32] = <Sha256 as sha2::Digest>::digest(hashed).into();
        assert_eq!(inner.octets()[0], 0xf0 | (digest[0] & 0x07));
        assert_eq!(inner.octets()[1..], digest[1..4]);
    }
}
