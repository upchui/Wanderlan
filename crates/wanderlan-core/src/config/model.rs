//! Validated, typed configuration model.
//!
//! The model is produced by [`super::parse_network`] and [`super::parse_local`]
//! and checked by [`super::validate`]. It is also what the TUI edits; the
//! canonical TOML form is produced by [`super::render`].
//!
//! Every site is reachable at its `address`: on the internet, in a LAN or
//! in a VPN. A tunnel runs through WireGuard where it is encrypted (new
//! ones are), else in the clear; the control traffic is always encrypted.
//! All sites together act as one virtual switch: the servers have a tunnel
//! to each other, a client one to its server.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::IpAddr;
use std::time::Duration;

use ipnet::IpNet;

use super::box_interface::{BoxInterface, BoxInterfaces};
use super::vlan::VlanSet;
pub use crate::forward::{Forward, PortRange, Proto as ForwardProto};
use crate::identity::SiteId;

/// Default port of the daemon-to-daemon control channel (UDP probes, TCP sync).
pub const DEFAULT_CONTROL_PORT: u16 = 51821;
/// Default interval between path MTU measurements.
pub const DEFAULT_MTU_PROBE_INTERVAL: Duration = Duration::from_secs(300);
/// Default time to confirm a configuration change before it is rolled back.
pub const DEFAULT_COMMIT_TIMEOUT: Duration = Duration::from_secs(60);
/// Least time a join has ([`crate::config::Config::join_timeout`]): nobody
/// waits at a keyboard for it, the new site sets itself up, and on a line
/// that loses packets its word that it is done may take several probes.
pub const JOIN_TIMEOUT_MIN: Duration = Duration::from_secs(30);
/// Largest network revision (network.toml holds an i64).
pub const MAX_REVISION: u64 = i64::MAX as u64;

/// The largest step of the revision a site takes from another site or from
/// a file written by hand: a revision near [`MAX_REVISION`] would leave the
/// sync only the fingerprint to tell versions apart.
pub const MAX_REVISION_STEP: u64 = 1 << 20;

/// The revision after `revision`, at most [`MAX_REVISION`].
pub fn next_revision(revision: u64) -> u64 {
    revision.saturating_add(1).min(MAX_REVISION)
}
/// Maximum length of a site name (`vx-` + name must fit into IFNAMSIZ - 1).
pub const MAX_SITE_NAME_LEN: usize = 12;

/// The shared network configuration (`network.toml`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Network {
    /// Revision counter, maintained by the daemon and used for config sync.
    pub revision: u64,
    /// Daemon control port (UDP probes, TCP config sync) on the site addresses.
    pub control_port: u16,
    /// UDP port of all VXLAN tunnels of the sites (each may have its own,
    /// [`Site::ports`]); `None`: the port after the control port.
    pub tunnel_port: Option<u16>,
    /// VLANs of every site that does not list its own (`[[site]] vlans`).
    pub vlans: VlanSet,
    /// Interval between path MTU measurements.
    pub mtu_probe_interval: Duration,
    /// Fixed MSS instead of measuring.
    pub mss: Option<u16>,
    /// Time to confirm a change before it is rolled back.
    pub commit_timeout: Duration,
    /// All sites of the network.
    pub sites: Vec<Site>,
    /// Per-site VLAN mappings.
    pub maps: Vec<VlanMap>,
    /// VLAN limits of single tunnels (`[[tunnel]]`).
    pub tunnels: Vec<TunnelVlans>,
    /// The tunnels between two servers that run through WireGuard, each
    /// pair the smaller identity first ([`site_pair`]); the tunnel of a
    /// client says it at the client ([`Site::encrypted`]). See
    /// [`Self::tunnel_encrypted`].
    pub encrypted: Vec<[SiteId; 2]>,
}

impl Network {
    /// Puts the mappings, the tunnel limits and the encrypted pairs of
    /// servers in a fixed order: by site (in
    /// the order of the sites, unknown ones last), then by VLAN. Their order
    /// has no meaning, but the text has one: the fingerprint is taken over
    /// this form, so that two sites holding the same entries agree.
    pub fn canonicalize(&mut self) {
        let ids: Vec<SiteId> = self.sites.iter().map(|s| s.id).collect();
        let position = |id: &SiteId| ids.iter().position(|n| n == id).unwrap_or(usize::MAX);
        self.maps
            .sort_by_cached_key(|m| (position(&m.site), m.shared, m.local));
        self.tunnels.sort_by_cached_key(|t| {
            let (a, b) = (position(&t.sites[0]), position(&t.sites[1]));
            (a.min(b), a.max(b), t.sites)
        });
        self.encrypted.sort_by_cached_key(|pair| {
            let (a, b) = (position(&pair[0]), position(&pair[1]));
            (a.min(b), a.max(b), *pair)
        });
    }

    /// Creates a network with default settings and no sites.
    pub fn new(vlans: VlanSet) -> Self {
        Self {
            revision: 0,
            control_port: DEFAULT_CONTROL_PORT,
            tunnel_port: None,
            vlans,
            mtu_probe_interval: DEFAULT_MTU_PROBE_INTERVAL,
            mss: None,
            commit_timeout: DEFAULT_COMMIT_TIMEOUT,
            sites: Vec::new(),
            maps: Vec::new(),
            tunnels: Vec::new(),
            encrypted: Vec::new(),
        }
    }

    /// The VLAN limit of the tunnel between `a` and `b`, if it has one.
    pub fn tunnel_limit(&self, a: SiteId, b: SiteId) -> Option<&VlanSet> {
        self.tunnels.iter().find(|t| t.is(a, b)).map(|t| &t.vlans)
    }

    /// Sets (`Some`) or removes (`None`) the VLAN limit of the tunnel
    /// between `a` and `b`; an existing entry keeps its place.
    pub fn set_tunnel_limit(&mut self, a: SiteId, b: SiteId, vlans: Option<VlanSet>) {
        match vlans {
            None => self.tunnels.retain(|t| !t.is(a, b)),
            Some(vlans) => match self.tunnels.iter_mut().find(|t| t.is(a, b)) {
                Some(entry) => entry.vlans = vlans,
                None => self.tunnels.push(TunnelVlans::new(a, b, vlans)),
            },
        }
    }

    /// The client of the tunnel between `a` and `b` where one is a client
    /// of the other; `None` between two servers (or sites without a
    /// tunnel).
    fn client_end(&self, a: SiteId, b: SiteId) -> Option<SiteId> {
        let plugged = |client: SiteId, server: SiteId| {
            self.site(client)
                .is_some_and(|s| s.uplink == Some(server))
                .then_some(client)
        };
        plugged(a, b).or_else(|| plugged(b, a))
    }

    /// True if the tunnel between `a` and `b` runs through WireGuard: where
    /// one is a client of the other, the flag of the client
    /// ([`Site::encrypted`]), else whether the pair is in
    /// [`Self::encrypted`].
    pub fn tunnel_encrypted(&self, a: SiteId, b: SiteId) -> bool {
        if a == b {
            return false;
        }
        match self.client_end(a, b) {
            Some(client) => self.site(client).is_some_and(|s| s.encrypted),
            None => self.encrypted.contains(&site_pair(a, b)),
        }
    }

    /// Lets the tunnel between `a` and `b` run through WireGuard (`on`) or
    /// in the clear: the flag of the client where one is a client of the
    /// other, else the pair in [`Self::encrypted`] (an existing entry keeps
    /// its place).
    pub fn set_tunnel_encrypted(&mut self, a: SiteId, b: SiteId, on: bool) {
        if a == b {
            return;
        }
        if let Some(client) = self.client_end(a, b) {
            if let Some(site) = self.site_mut(client) {
                site.encrypted = on;
            }
            return;
        }
        let pair = site_pair(a, b);
        if !on {
            self.encrypted.retain(|p| *p != pair);
        } else if !self.encrypted.contains(&pair) {
            self.encrypted.push(pair);
        }
    }

    /// The ends of the tunnel between `a` and `b` where WireGuard listens
    /// (UDP on their tunnel port + 1, [`wireguard_port_for`]): the server
    /// where one is a client of the other (the client connects, also from
    /// behind NAT), else both.
    pub fn wireguard_listeners(&self, a: SiteId, b: SiteId) -> Vec<SiteId> {
        match self.client_end(a, b) {
            Some(client) if client == a => vec![b],
            Some(_) => vec![a],
            None => vec![a, b],
        }
    }

    /// Makes `site` a server, connected with every other server: its new
    /// tunnels to them run through WireGuard where `encrypt`, else in the
    /// clear. It keeps no flag of a client ([`Site::encrypted`]).
    pub fn make_server(&mut self, site: SiteId, encrypt: bool) {
        let Some(entry) = self.site_mut(site) else {
            return;
        };
        entry.uplink = None;
        entry.encrypted = false;
        let servers: Vec<SiteId> = self
            .sites
            .iter()
            .filter(|s| s.uplink.is_none() && s.id != site)
            .map(|s| s.id)
            .collect();
        for server in servers {
            self.set_tunnel_encrypted(site, server, encrypt);
        }
    }

    /// Makes `site` a client of `up`: its tunnel there runs through
    /// WireGuard where `encrypt`, else in the clear. The pairs of servers it
    /// was in go (it has no such tunnels any more).
    pub fn make_client(&mut self, site: SiteId, up: SiteId, encrypt: bool) {
        let Some(entry) = self.site_mut(site) else {
            return;
        };
        entry.uplink = Some(up);
        entry.encrypted = encrypt;
        self.encrypted.retain(|p| !p.contains(&site));
    }

    /// The UDP port of the tunnels: the configured one, or the port after
    /// the control port ([`tunnel_port_for`]).
    pub fn tunnel_port(&self) -> u16 {
        self.tunnel_port
            .unwrap_or_else(|| tunnel_port_for(self.control_port))
    }

    /// The control port of `site`: its own, or the network's.
    pub fn control_port_of(&self, site: SiteId) -> u16 {
        self.site(site)
            .and_then(|s| s.ports.control)
            .unwrap_or(self.control_port)
    }

    /// The tunnel port of `site`: its own; with an own control port the one
    /// that goes with it; else the network's.
    pub fn tunnel_port_of(&self, site: SiteId) -> u16 {
        let ports = self.site(site).map(|s| s.ports).unwrap_or_default();
        match (ports.tunnel, ports.control) {
            (Some(tunnel), _) => tunnel,
            (None, Some(control)) => tunnel_port_for(control),
            (None, None) => self.tunnel_port(),
        }
    }

    /// Looks up a site by its identity.
    pub fn site(&self, id: SiteId) -> Option<&Site> {
        self.sites.iter().find(|s| s.id == id)
    }

    /// Looks up a site by its identity, to change it.
    pub fn site_mut(&mut self, id: SiteId) -> Option<&mut Site> {
        self.sites.iter_mut().find(|s| s.id == id)
    }

    /// The sites called `name` (several sites may share a name).
    pub fn named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Site> + 'a {
        self.sites.iter().filter(move |s| s.name == name)
    }

    /// The site called `name` if it is the only one with that name.
    pub fn by_name(&self, name: &str) -> Option<&Site> {
        let mut named = self.sites.iter().filter(|s| s.name == name);
        let first = named.next()?;
        named.next().is_none().then_some(first)
    }

    /// True if no two sites share a name: the network can be written with
    /// names alone, the form older versions read.
    pub fn names_unique(&self) -> bool {
        let mut seen = BTreeSet::new();
        self.sites.iter().all(|s| seen.insert(s.name.as_str()))
    }

    /// True if every site has an identity of its own (none is provisional).
    pub fn all_identified(&self) -> bool {
        self.sites.iter().all(Site::has_identity)
    }

    /// How a site is called in messages and displays: its name, with the
    /// short form of its identity where another site has the same name
    /// (`c1#Ab3dK9xQ`); for a site that is not in the network the name of a
    /// provisional identity, else the short identity.
    pub fn label(&self, id: SiteId) -> String {
        match self.site(id) {
            Some(site) if self.named(&site.name).nth(1).is_some() => {
                format!("{}#{}", site.name, id.fingerprint())
            }
            Some(site) => site.name.clone(),
            None => id
                .provisional_name()
                .map_or_else(|| id.fingerprint(), str::to_string),
        }
    }

    /// Finds the site a user means: its identity, `name#<start of the
    /// identity>`, a name only one site has, or the start of an identity
    /// (at least 4 characters). Several sites with the name: an error that
    /// lists them.
    pub fn find(&self, text: &str) -> Result<&Site, String> {
        let text = text.trim();
        if let Ok(id) = text.parse::<SiteId>() {
            return self
                .site(id)
                .ok_or_else(|| format!("no site has the identity {}", id.fingerprint()));
        }
        let (name, start) = match text.split_once('#') {
            Some((name, start)) => (Some(name), Some(start)),
            None => (Some(text), None),
        };
        let mut found: Vec<&Site> = self
            .sites
            .iter()
            .filter(|s| {
                name.is_none_or(|n| n == s.name)
                    && start.is_none_or(|p| s.id.to_string().starts_with(p))
            })
            .collect();
        if found.is_empty() && start.is_none() && text.len() >= 4 {
            found = self
                .sites
                .iter()
                .filter(|s| s.has_identity() && s.id.to_string().starts_with(text))
                .collect();
        }
        match found.as_slice() {
            [one] => Ok(one),
            [] => Err(format!("there is no site \"{text}\"")),
            several => Err(format!(
                "\"{text}\" names {} sites: {}; say which with its identity",
                several.len(),
                several
                    .iter()
                    .map(|s| format!("{}#{}", s.name, s.id.fingerprint()))
                    .collect::<Vec<_>>()
                    .join(", ")
            )),
        }
    }

    /// Shared VLANs a site takes part in: its own list, or the network default.
    pub fn vlans_of<'a>(&'a self, site: &'a Site) -> &'a VlanSet {
        site.vlans.as_ref().unwrap_or(&self.vlans)
    }

    /// VLANs a site actually exchanges with the other sites: its VLANs,
    /// without the native VLAN if the site puts its untagged traffic into
    /// another VLAN (a native mapping).
    pub fn effective_vlans(&self, site: &Site) -> VlanSet {
        let mut vlans = self.vlans_of(site).clone();
        if self.maps_of(site.id).any(|m| m.local == LocalVid::Native) {
            vlans.remove(super::vlan::NATIVE_VID);
        }
        vlans
    }

    /// The site's own VLANs: on its trunk and towards its own clients only,
    /// never towards its uplink or other servers. Without the native VLAN if
    /// the site puts its untagged traffic into another VLAN.
    pub fn own_vlans(&self, site: &Site) -> VlanSet {
        let mut vlans = site.own_vlans.clone().unwrap_or_default();
        if self.maps_of(site.id).any(|m| m.local == LocalVid::Native) {
            vlans.remove(super::vlan::NATIVE_VID);
        }
        vlans
    }

    /// Returns the VLAN mappings of one site.
    pub fn maps_of(&self, site: SiteId) -> impl Iterator<Item = &VlanMap> + '_ {
        self.maps.iter().filter(move |m| m.site == site)
    }

    /// Gives the site `old` the identity `new`, with every reference to it:
    /// a site claims its own identity, or a box takes over the entry of one
    /// that was reset.
    pub fn rekey(&mut self, old: SiteId, new: SiteId) {
        let follow = |id: &mut SiteId| {
            if *id == old {
                *id = new;
            }
        };
        for site in &mut self.sites {
            follow(&mut site.id);
            if let Some(up) = &mut site.uplink {
                follow(up);
            }
        }
        for map in &mut self.maps {
            follow(&mut map.site);
        }
        let id = |n: SiteId| if n == old { new } else { n };
        for tunnel in &mut self.tunnels {
            if tunnel.touches(old) {
                let [a, b] = tunnel.sites;
                tunnel.sites = site_pair(id(a), id(b));
            }
        }
        for pair in &mut self.encrypted {
            if pair.contains(&old) {
                *pair = site_pair(id(pair[0]), id(pair[1]));
            }
        }
    }

    /// Puts the site `id` at `address`. A site has one address of each family
    /// at most: moved to the other family it keeps the one it had as its
    /// second, as long as a client reaches it there; the second one it had
    /// goes.
    pub fn set_address(&mut self, id: SiteId, address: IpAddr) {
        let Some(old) = self.site(id).map(|s| s.address) else {
            return;
        };
        let v6 = old.is_ipv6();
        let needed = self
            .sites
            .iter()
            .any(|s| s.uplink == Some(id) && s.address.is_ipv6() == v6);
        if let Some(site) = self.site_mut(id) {
            site.address = address;
            if address.is_ipv6() != v6 {
                site.second_address = needed.then_some(old);
            }
        }
    }

    /// Removes the sites `gone` with everything that names them: their VLAN
    /// mappings, the limits and the encryption of their tunnels. Returns
    /// how many mappings went.
    pub fn remove_sites(&mut self, gone: &[SiteId]) -> usize {
        self.sites.retain(|s| !gone.contains(&s.id));
        let maps = self.maps.len();
        self.maps.retain(|m| !gone.contains(&m.site));
        self.tunnels.retain(|t| !gone.iter().any(|g| t.touches(*g)));
        self.encrypted
            .retain(|p| !gone.iter().any(|g| p.contains(g)));
        maps - self.maps.len()
    }

    /// Renames the site `id` to `name`. A site without an identity of its
    /// own is known by its name: its provisional identity follows.
    pub fn rename_site(&mut self, id: SiteId, name: &str) {
        let Some(site) = self.site_mut(id) else {
            return;
        };
        let provisional = !site.has_identity();
        site.name = name.to_string();
        if provisional {
            self.rekey(id, SiteId::provisional(name));
        }
    }
}

/// One site of the network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Site {
    /// Its name, shown everywhere. Several sites may have the same name;
    /// they are told apart by their identity.
    pub name: String,
    /// Address at which the other sites reach the site (on the internet, in
    /// a LAN or a VPN), IPv4 or IPv6. The tunnels (VXLAN) run between these
    /// addresses; both ends of a tunnel have the same family (see
    /// [`super::validate`]). The tunnels between servers run between these;
    /// that of a client has the family of the client's address.
    pub address: IpAddr,
    /// The address of the site in the other family than `address`: where
    /// its clients of that family reach it ([`Self::address_toward`]).
    /// `None` for a site with one address.
    pub second_address: Option<IpAddr>,
    /// Identity of the box (its public key, see [`crate::identity`]): every
    /// other part of the configuration refers to the site by it, and the
    /// keys of its tunnels derive from it. A site of an older version that
    /// has not claimed one yet has a provisional one
    /// ([`SiteId::provisional`]): its tunnels have no keys.
    pub id: SiteId,
    /// Shared VLANs this site takes part in, like the allowed VLANs of a
    /// switch port; `None` means the network default (`network.vlans`).
    pub vlans: Option<VlanSet>,
    /// VLANs of the site's own, set by the site itself: on its trunk and
    /// towards its own clients, never towards its uplink.
    pub own_vlans: Option<VlanSet>,
    /// False while the site is offline: all its tunnels stay down (the
    /// control channel still works). New sites joining with an invitation
    /// start offline until a user takes them online.
    pub online: bool,
    /// For a client: its tunnel to its server runs through WireGuard (the
    /// VXLAN tunnel inside it); false (and without the key in the file):
    /// in the clear. A server has no such flag: the tunnels between servers
    /// are in [`Network::encrypted`]. Part of the tunnel, changed by whoever
    /// may change it ([`Self::changes`]).
    pub encrypted: bool,
    /// For a client: who changes its tunnel to its server (its VLANs,
    /// mappings, the VLANs of that tunnel, breakouts, online state). A
    /// server has no such option: every server may change it.
    pub changes: Changes,
    /// The site this one is plugged into (a client of it): its only tunnel
    /// leads there. `None`: a server, connected with all other servers.
    pub uplink: Option<SiteId>,
    /// Local internet breakout per VLAN (the VLAN ID in the network): the
    /// public destinations of these VLANs leave through this site's own
    /// uplink instead of the tunnel. Only its managers change it.
    pub breakout: Breakouts,
    /// Ports of its uplink forwarded to devices of its VLANs (only at a
    /// client, see [`crate::forward`]). Only its managers change them.
    pub forward: Vec<Forward>,
    /// Where its daemon and its tunnels listen. Only the site itself
    /// changes them; the other sites connect there.
    pub ports: SitePorts,
}

impl Site {
    /// A server at `address` with the default rules, known by its name only
    /// (provisional identity) until it gets one.
    pub fn new(name: &str, address: impl Into<IpAddr>) -> Self {
        Self {
            name: name.to_string(),
            address: address.into(),
            second_address: None,
            id: SiteId::provisional(name),
            vlans: None,
            own_vlans: None,
            online: true,
            encrypted: false,
            changes: Changes::default(),
            uplink: None,
            breakout: Breakouts::new(),
            forward: Vec::new(),
            ports: SitePorts::default(),
        }
    }

    /// Its addresses: one, or one of each family.
    pub fn addresses(&self) -> impl Iterator<Item = IpAddr> {
        std::iter::once(self.address).chain(self.second_address)
    }

    /// Its addresses as shown: `10.8.0.1`, or `10.8.0.1, fd00:8::1`.
    pub fn addresses_text(&self) -> String {
        let all: Vec<String> = self.addresses().map(|a| a.to_string()).collect();
        all.join(", ")
    }

    /// Its IPv6 (`v6`) or its IPv4 address, if it has one.
    pub fn address_of(&self, v6: bool) -> Option<IpAddr> {
        self.addresses().find(|a| a.is_ipv6() == v6)
    }

    /// Where the tunnel of this site with `peer` ends here: the peer sends
    /// there, and what this site sends to the peer comes from there. The
    /// tunnel of a client has the family of the client's address, for as
    /// long as it has that address: its server ends it at its own address of
    /// that family. (Without one the network is not valid; its only address
    /// then.)
    pub fn address_toward(&self, peer: &Self) -> IpAddr {
        if peer.uplink == Some(self.id) && self.uplink != Some(peer.id) {
            self.address_of(peer.address.is_ipv6())
                .unwrap_or(self.address)
        } else {
            self.address
        }
    }

    /// True if the site has an identity of its own, not a provisional one.
    pub fn has_identity(&self) -> bool {
        !self.id.is_provisional()
    }

    /// Its own identity; `None` while it has a provisional one.
    pub fn own_id(&self) -> Option<SiteId> {
        self.has_identity().then_some(self.id)
    }
}

/// Who changes the tunnel between a client and its server: its VLANs,
/// mappings, the VLANs of that tunnel, breakouts and online state. Its
/// address, its server and whether it stays in the network are always for
/// the server; the option itself for whoever may change the tunnel now.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum Changes {
    /// Only its server.
    Server,
    /// Only the client itself.
    Client,
    /// Both (a file that does not say: as before, anyone may).
    #[default]
    Both,
}

impl Changes {
    /// All options, in the order they are offered.
    pub const ALL: [Self; 3] = [Self::Server, Self::Client, Self::Both];

    /// Its value in `network.toml`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Server => "server",
            Self::Client => "client",
            Self::Both => "both",
        }
    }

    /// For displays: `only the server`, `only the client`, `both`.
    pub fn label(self) -> &'static str {
        match self {
            Self::Server => "only the server",
            Self::Client => "only the client",
            Self::Both => "both",
        }
    }

    /// True if the server of the tunnel may change it.
    pub fn server(self) -> bool {
        matches!(self, Self::Server | Self::Both)
    }

    /// True if the client may change it.
    pub fn client(self) -> bool {
        matches!(self, Self::Client | Self::Both)
    }
}

impl std::str::FromStr for Changes {
    type Err = String;

    /// `server`, `client` or `both` (also the labels of [`Changes::label`]).
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let text = text.trim();
        Self::ALL
            .into_iter()
            .find(|c| c.as_str() == text || c.label() == text)
            .ok_or_else(|| format!("\"{text}\" is not server, client or both"))
    }
}

/// Whether a network card spreads the work of what it receives over the
/// cores (RPS): helps a card with one receive queue on real hardware, costs
/// in a VM (every hand-off between cores is an expensive interrupt there).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum RpsMode {
    /// Not changed (as the system has it).
    Off,
    /// On the cards with one receive queue.
    On,
    /// Follow the local receive load, without generating traffic.
    #[default]
    Auto,
}

impl RpsMode {
    /// All options, in the order they are offered.
    pub const ALL: [Self; 3] = [Self::Off, Self::On, Self::Auto];

    /// Its value in `local.toml`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::On => "on",
            Self::Auto => "auto",
        }
    }

    /// For displays.
    pub fn label(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::On => "on",
            Self::Auto => "auto (local load)",
        }
    }
}

impl std::str::FromStr for RpsMode {
    type Err = String;

    /// `off`, `on` or `auto`.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let text = text.trim();
        Self::ALL
            .into_iter()
            .find(|m| m.as_str() == text || m.label() == text)
            .ok_or_else(|| format!("\"{text}\" is not off, on or auto"))
    }
}

/// Which tunnel packets skip connection tracking where it is loaded (it
/// would look at every one of them; a stateful firewall must then accept
/// the tunnel port by its port).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum ConntrackSkip {
    /// On a site with clients: the packets that come in at its tunnel port,
    /// from clients and servers alike (as always).
    #[default]
    Clients,
    /// On a server: all its tunnel packets, both ways (also those to
    /// other servers); on a site with clients as `clients`.
    All,
    /// None: every tunnel packet is tracked.
    Off,
}

impl ConntrackSkip {
    /// All options, in the order they are offered.
    pub const ALL: [Self; 3] = [Self::Clients, Self::All, Self::Off];

    /// Its value in `local.toml`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Clients => "clients",
            Self::All => "all",
            Self::Off => "off",
        }
    }

    /// For displays.
    pub fn label(self) -> &'static str {
        match self {
            Self::Clients => "client tunnels",
            Self::All => "all tunnels (a server)",
            Self::Off => "off (all tracked)",
        }
    }
}

impl std::str::FromStr for ConntrackSkip {
    type Err = String;

    /// `clients`, `all` or `off`.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let text = text.trim();
        Self::ALL
            .into_iter()
            .find(|m| m.as_str() == text || m.label() == text)
            .ok_or_else(|| format!("\"{text}\" is not clients, all or off"))
    }
}

/// Where an IPv4 packet too large for the path to a peer is split: the
/// tunnel packet outside (fragmented on the way, put together by the peer),
/// or the packet itself by this box (where fragments are lost on the way;
/// see [`crate::sys::frag`]). A tunnel with several WireGuard lanes always
/// splits by this box, or between the boxes ([`crate::desired::Desired::whole`]):
/// no lane depends on fragments of the path.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum Fragments {
    /// Inside towards the peers whose path loses fragments (the probes
    /// find out), else outside; over IPv6 always inside (no router on the
    /// way fragments a packet of IPv6).
    #[default]
    Auto,
    /// Inside towards every peer whose path is too small for a full frame.
    Inside,
    /// Always outside (but in a tunnel with several lanes).
    Outside,
}

impl Fragments {
    /// All options, in the order they are offered.
    pub const ALL: [Self; 3] = [Self::Auto, Self::Inside, Self::Outside];

    /// Its value in `local.toml`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Inside => "inside",
            Self::Outside => "outside",
        }
    }

    /// For displays.
    pub fn label(self) -> &'static str {
        match self {
            Self::Auto => "auto (inside where fragments are lost)",
            Self::Inside => "inside (this box splits them)",
            Self::Outside => "outside (the tunnel packets)",
        }
    }
}

impl std::str::FromStr for Fragments {
    type Err = String;

    /// `auto`, `inside` or `outside`.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let text = text.trim();
        Self::ALL
            .into_iter()
            .find(|m| m.as_str() == text || m.label() == text)
            .ok_or_else(|| format!("\"{text}\" is not auto, inside or outside"))
    }
}

/// Whether the established connections of the local breakouts of this box
/// take the fast path of nftables (a flowtable, see
/// [`crate::sys::breakout`]): past connection tracking, routing and the
/// firewall of the box, until they end or idle for 30 s.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum Fastpath {
    /// Where the kernel has flowtables.
    #[default]
    On,
    /// Every packet takes the full way.
    Off,
}

impl Fastpath {
    /// All options, in the order they are offered.
    pub const ALL: [Self; 2] = [Self::On, Self::Off];

    /// Its value in `local.toml`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::On => "on",
            Self::Off => "off",
        }
    }

    /// For displays.
    pub fn label(self) -> &'static str {
        match self {
            Self::On => "on",
            Self::Off => "off (every packet the full way)",
        }
    }
}

impl std::str::FromStr for Fastpath {
    type Err = String;

    /// `on` or `off`.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let text = text.trim();
        Self::ALL
            .into_iter()
            .find(|m| m.as_str() == text || m.label() == text)
            .ok_or_else(|| format!("\"{text}\" is not on or off"))
    }
}

/// The TCP congestion control of this box (`tcp_congestion`): the default
/// of its network namespace, with which the box itself sends over TCP
/// (the speed tests, the sync, a service on the box). The devices behind
/// the trunk keep their own: the box only carries their frames.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum TcpCongestion {
    /// BBR where the kernel has it, in place of the kernel's own default
    /// (`CONFIG_DEFAULT_TCP_CONG`, nearly always CUBIC); what someone else
    /// chose, also in a sysctl file, stays.
    #[default]
    Bbr,
    /// As the box has it: what wanderlan changed goes back. With several
    /// networks, one with it is enough.
    System,
}

impl TcpCongestion {
    /// All options, in the order they are offered.
    pub const ALL: [Self; 2] = [Self::Bbr, Self::System];

    /// Its value in `local.toml`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bbr => "bbr",
            Self::System => "system",
        }
    }

    /// For displays.
    pub fn label(self) -> &'static str {
        match self {
            Self::Bbr => "bbr",
            Self::System => "system (as the box has it)",
        }
    }
}

impl std::str::FromStr for TcpCongestion {
    type Err = String;

    /// `bbr` or `system`.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let text = text.trim();
        Self::ALL
            .into_iter()
            .find(|m| m.as_str() == text || m.label() == text)
            .ok_or_else(|| {
                format!(
                    "\"{text}\" is not bbr or system (system leaves the box its own, which sysctl sets)"
                )
            })
    }
}

/// What this box sends into a tunnel at most (`shape`, of the box and of
/// single tunnels, `[tunnels."<id>"] shape`): slightly below what the path
/// carries, so that the queue is in this box and not in a buffer on the way
/// that overflows.
///
/// * An encrypted tunnel has the send limit ([`crate::sys::limit`]): over
///   all its lanes and everything in it, the connections of the lane relay
///   too.
/// * A plain one (and an encrypted one where VLANs have a class,
///   `[priority]`) has a `cake` qdisc ([`crate::sys::shape`]), which drops
///   (or marks with ECN) early and fairly per flow.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum Shape {
    /// No limit (the queue is wherever the path has it).
    #[default]
    Off,
    /// An encrypted tunnel: just below the rate above which the path drops,
    /// learned in running traffic; none until it is known. A plain one:
    /// [`SHAPE_AUTO_PERCENT`] of what was measured through it towards its
    /// peer (a speed test, a calibration); one not measured yet has none.
    Auto,
    /// This rate, in bit/s of the IP packets on the path.
    Rate(u64),
}

/// The share of the measured capacity `shape = "auto"` shapes to, percent.
pub const SHAPE_AUTO_PERCENT: u64 = 90;
/// The lowest rate of a shaper (bit/s).
pub const SHAPE_MIN: u64 = 1000;

impl Shape {
    /// For displays: the setting of the box, which holds for every tunnel
    /// without one of its own.
    pub fn label(self) -> String {
        match self {
            Self::Off => "off".into(),
            Self::Auto => "auto (just below what the path carries)".into(),
            Self::Rate(bps) => format!("{} (every tunnel)", format_rate(bps)),
        }
    }
}

impl fmt::Display for Shape {
    /// Its value in `local.toml`: `off`, `auto` or a rate (`500mbit`).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Off => f.write_str("off"),
            Self::Auto => f.write_str("auto"),
            Self::Rate(bps) => f.write_str(&format_rate(*bps)),
        }
    }
}

impl std::str::FromStr for Shape {
    type Err = String;

    /// `off`, `auto` or a rate (`500mbit`, `1.5gbit`; also the labels).
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let text = text.trim();
        let word = text.split(" (").next().unwrap_or(text);
        match word {
            "off" => return Ok(Self::Off),
            "auto" => return Ok(Self::Auto),
            _ => {}
        }
        match parse_rate(word) {
            Some(bps) if bps >= SHAPE_MIN => Ok(Self::Rate(bps)),
            Some(_) => Err(format!("\"{text}\" is below the lowest rate, 1kbit")),
            None => Err(format!(
                "\"{text}\" is not off, auto or a rate like 500mbit or 1.5gbit"
            )),
        }
    }
}

/// A limit of the broadcast and multicast frames that go into the tunnels
/// of this box, per VLAN and tunnel (`storm`, `[storm_vlans]`): a storm in
/// one VLAN (a loop behind a trunk port, a device gone wrong) reaches the
/// other sites only up to it (see [`crate::sys::storm`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum Storm {
    /// No limit.
    #[default]
    Off,
    /// At most this many frames per second.
    Limit(u32),
}

/// The highest limit of [`Storm`] (frames per second).
pub const STORM_MAX: u32 = 100_000_000;

impl Storm {
    /// For displays.
    pub fn label(self) -> String {
        match self {
            Self::Off => "off".into(),
            Self::Limit(n) => format!("{n} frames/s"),
        }
    }
}

impl fmt::Display for Storm {
    /// Its value as written: `off` or the number.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Off => f.write_str("off"),
            Self::Limit(n) => write!(f, "{n}"),
        }
    }
}

impl std::str::FromStr for Storm {
    type Err = String;

    /// `off` or frames per second (also the label, `500 frames/s`).
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let text = text.trim();
        let word = text.split(' ').next().unwrap_or(text);
        if word == "off" {
            return Ok(Self::Off);
        }
        match word.parse::<u32>() {
            Ok(n) if (1..=STORM_MAX).contains(&n) => Ok(Self::Limit(n)),
            _ => Err(format!(
                "\"{text}\" is not off or frames per second (1 to {STORM_MAX})"
            )),
        }
    }
}

/// The class of the frames of a VLAN in the shaper of the tunnels
/// (`[priority]`, only with `shape`): its tin of cake (`diffserv4`, see
/// [`crate::sys::prio`]). The VLANs without one are best effort.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Priority {
    /// Telephony: before all others, up to a quarter of the rate.
    Voice,
    /// Video: before best effort, up to half of the rate.
    Video,
    /// Backups, downloads: after best effort, at least a sixteenth.
    Bulk,
}

impl Priority {
    /// The values as written.
    pub const ALL: [Self; 3] = [Self::Voice, Self::Video, Self::Bulk];

    /// Its value as written.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Voice => "voice",
            Self::Video => "video",
            Self::Bulk => "bulk",
        }
    }
}

impl fmt::Display for Priority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for Priority {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let text = text.trim();
        Self::ALL
            .into_iter()
            .find(|p| p.as_str() == text)
            .ok_or_else(|| format!("\"{text}\" is not voice, video or bulk"))
    }
}

/// The units of a rate, in bit/s, the largest first.
const RATE_UNITS: [(&str, u64); 5] = [
    ("tbit", 1_000_000_000_000),
    ("gbit", 1_000_000_000),
    ("mbit", 1_000_000),
    ("kbit", 1_000),
    ("bit", 1),
];

/// A rate as tc writes it: a number (up to three decimals) and `bit`,
/// `kbit`, `mbit`, `gbit` or `tbit` (any case, `/s` allowed): bit/s.
pub fn parse_rate(text: &str) -> Option<u64> {
    let text = text.trim().to_ascii_lowercase();
    let text = text.strip_suffix("/s").unwrap_or(&text);
    let (number, scale) = RATE_UNITS
        .iter()
        .find_map(|(unit, scale)| Some((text.strip_suffix(unit)?.trim_end(), *scale)))?;
    let (whole, part) = number.split_once('.').unwrap_or((number, ""));
    if whole.is_empty()
        || part.len() > 3
        || !(whole.chars().chain(part.chars())).all(|c| c.is_ascii_digit())
    {
        return None;
    }
    let thousandths: u64 = format!("{part:0<3}").parse().ok()?;
    whole
        .parse::<u64>()
        .ok()?
        .checked_mul(1000)?
        .checked_add(thousandths)?
        .checked_mul(scale)
        .map(|v| v / 1000)
}

/// A rate in bit/s as [`parse_rate`] reads it, in the largest unit it can
/// be said in exactly with up to three decimals: `500mbit`, `1.5gbit`.
pub fn format_rate(bps: u64) -> String {
    for (unit, scale) in RATE_UNITS {
        let thousandths = u128::from(bps) * 1000 / u128::from(scale);
        if bps >= scale && thousandths * u128::from(scale) == u128::from(bps) * 1000 {
            let (whole, part) = (thousandths / 1000, thousandths % 1000);
            return if part == 0 {
                format!("{whole}{unit}")
            } else {
                let part = format!("{part:03}");
                format!("{whole}.{}{unit}", part.trim_end_matches('0'))
            };
        }
    }
    format!("{bps}bit")
}

/// The ports of one site; `None`: the default of the network.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct SitePorts {
    /// UDP and TCP port of its daemon: probes, sync, joining.
    pub control: Option<u16>,
    /// UDP port of its tunnels (VXLAN).
    pub tunnel: Option<u16>,
}

/// The tunnel port that goes with a control port: the one after it, for
/// the last control ports the one before. A tunnel port is at most 65534:
/// a tunnel through NAT sends from it, and the kernel takes the range of
/// its source ports with an end one above (which it never sends from).
pub const fn tunnel_port_for(control: u16) -> u16 {
    if control < u16::MAX - 1 {
        control + 1
    } else {
        control - 1
    }
}

/// The UDP port of the WireGuard device that goes with a tunnel port: the
/// one after it (the encrypted tunnels of the site arrive there). Every
/// site keeps it free, with or without encrypted tunnels. At the top of
/// the range it stays at 65535.
pub const fn wireguard_port_for(tunnel: u16) -> u16 {
    tunnel.saturating_add(1)
}

/// The UDP port of the VXLAN tunnels inside WireGuard that goes with a
/// tunnel port: the second one after it. A VXLAN socket tells its tunnels
/// apart by the VNI alone, so the encrypted ones get a port of their own,
/// which takes only what came out of the WireGuard device. Every site
/// keeps it free. At the top of the range it stays at 65535.
pub const fn inner_port_for(tunnel: u16) -> u16 {
    tunnel.saturating_add(2)
}

/// The lanes whose port is beside the tunnel port ([`lane_port_for`]), lane
/// 0 (which has none of its own) included.
const LANES_BESIDE: u8 = 4;
/// The first port of the blocks of the lanes above them: past the ports
/// Linux gives to sockets that ask for any (32768 to 60999), so no program
/// of the box gets one by chance.
const LANE_BLOCKS: u16 = 61000;
/// The ports between two of these blocks, and how many blocks there are.
const LANE_BLOCK: u16 = 16;
const LANE_BLOCK_COUNT: u16 = 64;

/// The UDP port the device of WireGuard lane `lane` (1 or more,
/// [`crate::lanes`]) listens on and sends from that goes with a tunnel
/// port. Lanes 1 to 3: the tunnel port + 2 + the lane (51825 to 51827 by
/// default), in the step of 10 ports a network of the box has; `None` past
/// 65535. The others would meet the ports of the next network there: they
/// have a block for each step of 10 tunnel ports (61004 to 61015 by
/// default, 61020 to 61031 for the next network). On the box only: between
/// the ends of a tunnel the programs of the uplinks translate it. Such a
/// port yields to the ports of the other networks of the box and to a
/// program that has it: the lane is not built then.
pub const fn lane_port_for(tunnel: u16, lane: u8) -> Option<u16> {
    if lane < LANES_BESIDE {
        return tunnel.checked_add(2 + lane as u16);
    }
    if lane >= crate::lanes::LANES_MAX {
        return None;
    }
    // (Tunnel ports far from each other may share a block: then the lanes
    // of one of the networks yield.)
    let default = tunnel_port_for(DEFAULT_CONTROL_PORT);
    let block = (tunnel.wrapping_sub(default) / 10) % LANE_BLOCK_COUNT;
    Some(LANE_BLOCKS + LANE_BLOCK * block + lane as u16)
}

/// What a site has a port for ([`ports_for`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortUse {
    /// Its daemon: the control port.
    Control,
    /// Its tunnels: the tunnel port.
    Tunnel,
    /// Its WireGuard device ([`wireguard_port_for`]).
    Wireguard,
    /// The VXLAN tunnels inside WireGuard ([`inner_port_for`]).
    Inner,
    /// The device of this WireGuard lane, 1 or more ([`lane_port_for`]).
    Lane(u8),
}

/// Every port of a site with the control port `control` and the tunnel port
/// `tunnel`, and what for, taken now or not: what lists the ports of a site
/// picks them from here.
pub fn ports_for(control: u16, tunnel: u16) -> impl Iterator<Item = (PortUse, u16)> {
    let lanes = (1..crate::lanes::LANES_MAX)
        .filter_map(move |lane| Some((PortUse::Lane(lane), lane_port_for(tunnel, lane)?)));
    [
        (PortUse::Control, control),
        (PortUse::Tunnel, tunnel),
        (PortUse::Wireguard, wireguard_port_for(tunnel)),
        (PortUse::Inner, inner_port_for(tunnel)),
    ]
    .into_iter()
    .chain(lanes)
}

/// The control ports whose site needs `port` for something else of its own,
/// with the tunnel port that goes with each: a site that moved its control
/// port from `port` to one of them no longer listens at `port`.
pub fn control_ports_needing(port: u16) -> impl Iterator<Item = u16> {
    // Its ports go up from its control port, one per use (but for the last
    // control ports of all, and for the lanes in a block of their own,
    // where no site has its control port).
    let span = u16::from(LANES_BESIDE) + 3;
    (port.saturating_sub(span).max(1)..=port.saturating_add(span)).filter(move |control| {
        *control != port
            && ports_for(*control, tunnel_port_for(*control)).any(|(_, needed)| needed == port)
    })
}

/// The VLANs of a site with a local breakout, by VLAN ID in the network.
pub type Breakouts = BTreeMap<u16, Breakout>;

/// The local internet breakout of one VLAN at a site: frames of the VLAN
/// that arrive at the site's trunk with a public IPv4 or IPv6 destination
/// leave through the box's own uplink (masqueraded) instead of the tunnel.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Breakout {
    /// The interface of the box they leave through; `None`: the one of the
    /// default route.
    pub uplink: Option<String>,
    /// Public destinations that still go through the tunnel.
    pub except: BTreeSet<IpNet>,
    /// The devices of the VLAN may open ports on the uplink (UPnP IGD and
    /// NAT-PMP, answered by the box itself; the IGD of the network is
    /// hidden for the VLAN then).
    pub upnp: bool,
    /// With `upnp`, NAT-PMP too. NAT-PMP trusts the source address of its
    /// requests (UDP): off, only UPnP (over TCP) is left. A file that does
    /// not say it means on, as it always did; what switches UPnP on writes
    /// off (see [`Breakout::switch_upnp`]).
    pub natpmp: bool,
    /// The breakout check: whether the firewall of the server site would
    /// let each new connection of the breakout out (see
    /// [`crate::fwcheck`]). Off by default.
    pub check: BreakoutCheck,
}

impl Default for Breakout {
    fn default() -> Self {
        Self {
            uplink: None,
            except: BTreeSet::new(),
            upnp: false,
            natpmp: true,
            check: BreakoutCheck::default(),
        }
    }
}

impl Breakout {
    /// Switches UPnP. Where it was off, it comes on without NAT-PMP, which
    /// whoever wants it switches on too; where it was on already, NAT-PMP
    /// stays as it is.
    pub fn switch_upnp(&mut self, on: bool) {
        if on && !self.upnp {
            self.natpmp = false;
        }
        self.upnp = on;
    }
}

/// The breakout check of one VLAN (`check`, `check_mode`, `check_silent`,
/// `check_remember`, `check_outage`, `check_wait`, `check_gateway` in its
/// entry of `breakout`): for every new connection that leaves through the
/// breakout the client sends a test packet of the same device to the same
/// destination into its tunnel, through the gateway of the VLAN at the
/// server site. The connection passes at once and is cut when that
/// firewall refuses it, or (`check_mode = "strict"`) waits for the verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct BreakoutCheck {
    /// Where the test packet ends; `Off`: no check.
    pub mode: CheckMode,
    /// What a new connection does until the verdict (`check_mode`).
    pub pace: super::CheckPace,
    /// What no answer within `wait_ms` means.
    pub silent: CheckSilent,
    /// How long a verdict holds for new connections of the same device to
    /// the same destination (seconds).
    pub remember_secs: u32,
    /// `check_outage`: how long after its last test an "allowed" still
    /// counts while the server is away (seconds, 0: not at all; `None`: as
    /// `remember_secs`; see [`BreakoutCheck::outage`]).
    pub outage_secs: Option<u32>,
    /// How long a test waits for an answer (milliseconds).
    pub wait_ms: u32,
    /// The gateways of the VLAN at the server site that decide; none: the
    /// gateway each device uses.
    pub gateway: super::CheckGateway,
}

impl BreakoutCheck {
    /// The default of `check_remember`.
    pub const REMEMBER_SECS: u32 = 60;
    /// The default of `check_wait`.
    pub const WAIT_MS: u32 = 1000;
    /// The range of `check_remember`.
    pub const REMEMBER_RANGE: std::ops::RangeInclusive<u32> = 1..=86_400;
    /// The range of `check_wait`.
    pub const WAIT_RANGE: std::ops::RangeInclusive<u32> = 100..=10_000;

    /// The check runs.
    pub const fn on(&self) -> bool {
        !matches!(self.mode, CheckMode::Off)
    }

    /// Every value is the default one (written as nothing).
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

impl Default for BreakoutCheck {
    fn default() -> Self {
        Self {
            mode: CheckMode::Off,
            pace: super::CheckPace::Fast,
            silent: CheckSilent::Block,
            remember_secs: Self::REMEMBER_SECS,
            outage_secs: None,
            wait_ms: Self::WAIT_MS,
            gateway: super::CheckGateway::default(),
        }
    }
}

/// Where the test packet of the breakout check ends.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum CheckMode {
    /// No check.
    #[default]
    Off,
    /// At the gateway itself (TTL 1): a firewall that filters before it
    /// looks at the TTL (pf: pfSense, OPNsense) answers "time exceeded"
    /// only for what its rules let through. Wrong for a Linux firewall,
    /// which answers before its rules.
    Firewall,
    /// At the router behind the gateway (TTL 2): any firewall; routers
    /// limit these answers (about one a second per address on Linux).
    Behind,
    /// At the destination: a real attempt (SYN, echo request, empty
    /// datagram), closed again; the destination sees it.
    Destination,
}

impl CheckMode {
    /// All of them, as the configuration writes them.
    pub const ALL: [Self; 4] = [Self::Off, Self::Firewall, Self::Behind, Self::Destination];

    /// The word in the configuration.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Firewall => "firewall",
            Self::Behind => "behind",
            Self::Destination => "destination",
        }
    }

    /// From the word in the configuration (`on`: the default way).
    pub fn parse(word: &str) -> Option<Self> {
        match word.trim() {
            "off" => Some(Self::Off),
            "on" | "firewall" => Some(Self::Firewall),
            "behind" => Some(Self::Behind),
            "destination" => Some(Self::Destination),
            _ => None,
        }
    }

    /// The TTL (IPv4) or hop limit (IPv6) of the test packet; `None`: off.
    pub const fn ttl(self) -> Option<u8> {
        match self {
            Self::Off => None,
            Self::Firewall => Some(1),
            Self::Behind => Some(2),
            Self::Destination => Some(64),
        }
    }
}

/// What the breakout check makes of a test that got no answer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum CheckSilent {
    /// Refused: a firewall rule that drops without an answer ("block" in
    /// pfSense) works this way.
    #[default]
    Block,
    /// Let through: only an answer that refuses ("reject": TCP RST, ICMP
    /// unreachable) cuts.
    Allow,
}

impl CheckSilent {
    /// The word in the configuration.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Block => "block",
            Self::Allow => "allow",
        }
    }

    /// From the word in the configuration.
    pub fn parse(word: &str) -> Option<Self> {
        match word.trim() {
            "block" => Some(Self::Block),
            "allow" => Some(Self::Allow),
            _ => None,
        }
    }
}

/// How a tunnel runs. Both are VXLAN on the tunnel port; they differ in who
/// may send first. Servers among each other always run direct; the tunnel
/// of a client runs direct once its server reached it directly (the daemons
/// find out by themselves, see `wanderlan_core::nat`), else through NAT.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum TunnelMode {
    /// The client may sit behind NAT: it sends from a fixed port and keeps
    /// the mapping open with keepalives; its server answers where the
    /// client's packets come from and never sends first.
    #[default]
    Nat,
    /// The client is reachable at its address: its server sends there
    /// directly, from a port per flow (spreads the load over the receive
    /// queues), without keepalives.
    Direct,
}

impl TunnelMode {
    /// The word in the status.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nat => "nat",
            Self::Direct => "direct",
        }
    }
}

impl fmt::Display for TunnelMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for TunnelMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "nat" => Ok(Self::Nat),
            "direct" => Ok(Self::Direct),
            other => Err(format!("\"{other}\" is no tunnel mode (nat or direct)")),
        }
    }
}

/// How a tunnel may run, set at this site (`[tunnels."<id>"] mode` in
/// `local.toml`). One end is enough for a client tunnel; between two
/// servers each end sets how it sends.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum TunnelPin {
    /// As the daemons find out (the default): a client tunnel direct where
    /// its server reaches the client, else through NAT; between servers
    /// direct.
    #[default]
    Auto,
    /// Always through NAT: one flow from the tunnel port to the tunnel
    /// port, both ways (no test of a client tunnel; between servers from
    /// the tunnel port to the address of the peer).
    Nat,
}

impl TunnelPin {
    /// The word in `local.toml` and on the command line.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Nat => "nat",
        }
    }
}

impl fmt::Display for TunnelPin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for TunnelPin {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "auto" => Ok(Self::Auto),
            "nat" => Ok(Self::Nat),
            other => Err(format!(
                "\"{other}\" is no tunnel mode: \"nat\" (always through NAT, one flow) or \"auto\""
            )),
        }
    }
}

/// The share of the segments the pacer of a tunnel may see sent again
/// (`[tunnels."<id>"] loss_budget` in `local.toml`): its law holds the TCP
/// through the tunnel to a window that loses no more than that, and the
/// status puts the retransmissions next to it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum LossBudget {
    /// The default, [`LossBudget::AUTO_HUNDREDTHS`] (never written).
    #[default]
    Auto,
    /// Hundredths of a percent, [`LossBudget::MIN_HUNDREDTHS`] to
    /// [`LossBudget::MAX_HUNDREDTHS`].
    Percent(u16),
    /// None: the pacer only measures.
    Off,
}

impl LossBudget {
    /// What `auto` stands for: 1 % (hundredths of a percent).
    pub const AUTO_HUNDREDTHS: u16 = 100;
    /// The least budget: 0.1 %.
    pub const MIN_HUNDREDTHS: u16 = 10;
    /// The largest: 10 %.
    pub const MAX_HUNDREDTHS: u16 = 1000;

    /// The budget in percent (`None`: off).
    pub fn percent(self) -> Option<f64> {
        match self {
            Self::Auto => Some(f64::from(Self::AUTO_HUNDREDTHS) / 100.0),
            Self::Percent(h) => Some(f64::from(h) / 100.0),
            Self::Off => None,
        }
    }

    /// For displays: `0.5 %`, `auto (1 %)`, `off`.
    pub fn label(self) -> String {
        match self {
            Self::Auto => format!("auto ({} %)", hundredths(Self::AUTO_HUNDREDTHS)),
            Self::Percent(h) => format!("{} %", hundredths(h)),
            Self::Off => "off".into(),
        }
    }
}

/// Hundredths of a percent as a number of percent: `0.5`, `1`, `1.25`.
fn hundredths(h: u16) -> String {
    let (whole, part) = (h / 100, h % 100);
    if part == 0 {
        whole.to_string()
    } else {
        format!("{whole}.{}", format!("{part:02}").trim_end_matches('0'))
    }
}

impl fmt::Display for LossBudget {
    /// Its value as written: `auto`, `0.5%`, `off`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Auto => f.write_str("auto"),
            Self::Percent(h) => write!(f, "{}%", hundredths(*h)),
            Self::Off => f.write_str("off"),
        }
    }
}

impl std::str::FromStr for LossBudget {
    type Err = String;

    /// `auto`, `off`, or a share in percent with at most two decimals, with
    /// or without `%`: `0.5%`, `0.5 %`, `2`.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let text = text.trim();
        match text {
            "auto" => return Ok(Self::Auto),
            "off" => return Ok(Self::Off),
            _ => {}
        }
        let number = text.strip_suffix('%').unwrap_or(text).trim_end();
        let (whole, part) = number.split_once('.').unwrap_or((number, ""));
        let digits = |s: &str| s.chars().all(|c| c.is_ascii_digit());
        let no = || {
            format!(
                "\"{text}\" is no loss budget: a share of {} % to {} % such as \"1%\", \"auto\" ({} %) or \"off\" (measure only)",
                hundredths(Self::MIN_HUNDREDTHS),
                hundredths(Self::MAX_HUNDREDTHS),
                hundredths(Self::AUTO_HUNDREDTHS)
            )
        };
        if whole.is_empty() || !digits(whole) || !digits(part) {
            return Err(no());
        }
        if part.len() > 2 {
            return Err(format!(
                "\"{text}\": a loss budget has at most two decimals (e.g. 0.25%)"
            ));
        }
        let h = whole
            .parse::<u32>()
            .ok()
            .and_then(|w| w.checked_mul(100))
            .and_then(|w| w.checked_add(format!("{part:0<2}").parse::<u32>().ok()?))
            .ok_or_else(no)?;
        match u16::try_from(h) {
            Ok(h) if (Self::MIN_HUNDREDTHS..=Self::MAX_HUNDREDTHS).contains(&h) => {
                Ok(Self::Percent(h))
            }
            _ => Err(format!(
                "\"{text}\": a loss budget is {} % to {} % (or auto, or off)",
                hundredths(Self::MIN_HUNDREDTHS),
                hundredths(Self::MAX_HUNDREDTHS)
            )),
        }
    }
}

/// The queue the lane relay's connections from this box to a peer (its
/// legs) may keep at the narrowest point of the path (`[tunnels."<id>"]
/// relay_queue` in `local.toml`; [`crate::relay::QUEUE_ENV`]): it caps what
/// this box sends on that tunnel's splits, its upload, so a short round
/// trip both ways needs it at both ends. A cap of about 10 ms (the
/// default, [`crate::relay::QUEUE_DEFAULT_MS`]) keeps a ping beside it
/// short at a small cost in rate; no cap gives one connection the most rate,
/// and the ping all the queue the path has.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum RelayQueue {
    /// The default (never written): the box's
    /// [`crate::relay::QUEUE_ENV`], else
    /// [`crate::relay::QUEUE_DEFAULT_MS`] (latency first).
    #[default]
    Auto,
    /// No cap: the legs send from their buffers (throughput first).
    Off,
    /// About that many milliseconds, 1 to [`crate::relay::QUEUE_MAX_MS`]
    /// (latency first).
    Ms(u32),
}

impl RelayQueue {
    /// The queue for latency first that the docs suggest (and the key in
    /// the peer details sets).
    pub const LATENCY_MS: u32 = 10;

    /// The queue allowance of the tunnel (ms; 0: no cap); `None`: the
    /// box's.
    pub fn ms(self) -> Option<u32> {
        match self {
            Self::Auto => None,
            Self::Off => Some(0),
            Self::Ms(n) => Some(n),
        }
    }

    /// For displays: `auto (box default, else 10 ms)`, `off (throughput
    /// first)`, `10 ms (latency first)`.
    pub fn label(self) -> String {
        match self {
            Self::Auto => format!(
                "auto (box default, else {} ms)",
                crate::relay::QUEUE_DEFAULT_MS
            ),
            Self::Off => "off (throughput first)".into(),
            Self::Ms(n) => format!("{n} ms (latency first)"),
        }
    }

    /// The next of `auto`, `off` and [`Self::LATENCY_MS`] (another queue:
    /// `auto`).
    pub fn next(self) -> Self {
        match self {
            Self::Auto => Self::Off,
            Self::Off => Self::Ms(Self::LATENCY_MS),
            Self::Ms(_) => Self::Auto,
        }
    }
}

impl fmt::Display for RelayQueue {
    /// Its value as written: `auto`, `off`, `10ms`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Auto => f.write_str("auto"),
            Self::Off => f.write_str("off"),
            Self::Ms(n) => write!(f, "{n}ms"),
        }
    }
}

impl std::str::FromStr for RelayQueue {
    type Err = String;

    /// `auto`, `off`, or milliseconds with or without `ms`: `10ms`,
    /// `10 ms`, `10` (`0` is `off`).
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let text = text.trim();
        match text {
            "auto" => return Ok(Self::Auto),
            "off" => return Ok(Self::Off),
            _ => {}
        }
        let (max, default) = (crate::relay::QUEUE_MAX_MS, crate::relay::QUEUE_DEFAULT_MS);
        let number = text.strip_suffix("ms").unwrap_or(text).trim_end();
        if number.is_empty() || !number.chars().all(|c| c.is_ascii_digit()) {
            return Err(format!(
                "\"{text}\" is no relay queue: \"off\" (no cap, throughput first), 1 to {max} ms such as \"10ms\" (latency first), or \"auto\" (the box's default, else {default} ms)"
            ));
        }
        match number.parse::<u32>() {
            Ok(0) => Ok(Self::Off),
            Ok(n) if n <= max => Ok(Self::Ms(n)),
            _ => Err(format!(
                "\"{text}\": a relay queue is 1 to {max} ms (or off, or auto)"
            )),
        }
    }
}

/// How large the packets are into which this box cuts the frames to a peer
/// that do not fit the path, as IP packets on it
/// (`[tunnels."<id>"] split_size` in `local.toml`; [`crate::sys::bundle`]).
/// Some paths take full packets and still cut them on the way, out of sight:
/// they arrive out of order there, smaller ones do not (the prober of the
/// daemon measures it). What fits the path goes as it is, and so does TCP.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum SplitSize {
    /// As large as arrives in order there, measured by this box; the path
    /// MTU where that keeps the order, or no size does. The default, never
    /// written.
    #[default]
    Auto,
    /// As large as the path takes (the path MTU), without a measurement.
    Off,
    /// That many bytes at most, [`Self::MIN`] to [`Self::MAX`] (the path
    /// MTU where that is less).
    Bytes(u16),
}

impl SplitSize {
    /// The smallest (the least MTU of IPv6) and the largest of one's own.
    pub const MIN: u16 = 1280;
    /// See [`Self::MIN`].
    pub const MAX: u16 = 1500;

    /// For displays: `auto (as large as arrives in order)`, `off (as large
    /// as the path takes)`, `1452 bytes`.
    pub fn label(self) -> String {
        match self {
            Self::Auto => "auto (as large as arrives in order)".into(),
            Self::Off => "off (as large as the path takes)".into(),
            Self::Bytes(n) => format!("{n} bytes"),
        }
    }
}

impl fmt::Display for SplitSize {
    /// Its value as written: `auto`, `off`, `1452`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Auto => f.write_str("auto"),
            Self::Off => f.write_str("off"),
            Self::Bytes(n) => write!(f, "{n}"),
        }
    }
}

impl std::str::FromStr for SplitSize {
    type Err = String;

    /// `auto`, `off`, or a number of bytes.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (min, max) = (Self::MIN, Self::MAX);
        match text.trim() {
            "auto" => Ok(Self::Auto),
            "off" => Ok(Self::Off),
            text => match text.parse::<u16>() {
                Ok(n) if (min..=max).contains(&n) => Ok(Self::Bytes(n)),
                _ => Err(format!(
                    "\"{text}\" is no split size: \"auto\" (as large as arrives in order), \"off\" (as large as the path takes), or {min} to {max} bytes"
                )),
            },
        }
    }
}

/// The local side of a VLAN mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum LocalVid {
    /// Untagged traffic on the local trunk.
    Native,
    /// A local VLAN ID that is translated.
    Vid(u16),
}

impl fmt::Display for LocalVid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Native => f.write_str("native"),
            Self::Vid(v) => write!(f, "{v}"),
        }
    }
}

/// A per-site VLAN mapping (`[[map]]`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct VlanMap {
    /// Site the mapping applies to.
    pub site: SiteId,
    /// Local side: untagged or a local VLAN ID.
    pub local: LocalVid,
    /// VLAN ID in the shared network.
    pub shared: u16,
}

/// The VLANs one tunnel carries at most (`[[tunnel]]`): a limit on top of
/// the VLANs of its two sites.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TunnelVlans {
    /// The two sites, the smaller identity first.
    pub sites: [SiteId; 2],
    /// The VLANs; empty: none at all.
    pub vlans: VlanSet,
}

impl TunnelVlans {
    /// The limit of the tunnel between `a` and `b`.
    pub fn new(a: SiteId, b: SiteId, vlans: VlanSet) -> Self {
        Self {
            sites: site_pair(a, b),
            vlans,
        }
    }

    /// True for the tunnel between `a` and `b` (in any order).
    pub fn is(&self, a: SiteId, b: SiteId) -> bool {
        self.sites == site_pair(a, b)
    }

    /// True if `site` is one of its ends.
    pub fn touches(&self, site: SiteId) -> bool {
        self.sites.contains(&site)
    }

    /// The other end of the tunnel, seen from `site`.
    pub fn other(&self, site: SiteId) -> SiteId {
        if self.sites[0] == site {
            self.sites[1]
        } else {
            self.sites[0]
        }
    }
}

/// Two sites, the smaller identity first.
pub fn site_pair(a: SiteId, b: SiteId) -> [SiteId; 2] {
    if a <= b { [a, b] } else { [b, a] }
}

/// The site-local configuration (`local.toml`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Local {
    /// Identity of this site in `network.toml`. `None` means "not
    /// configured yet".
    pub self_id: Option<SiteId>,
    /// Trunk ports of the default segment (in [`Local::bridge`]), the main
    /// port first: local interfaces that carry the VLANs, bridged like the
    /// ports of a switch.
    pub trunk: Vec<String>,
    /// The name of the bridge of the default trunk; `None`:
    /// [`crate::BRIDGE_NAME`]. Only the default network of a box has one.
    pub bridge: Option<String>,
    /// Trunk ports of single tunnels (peer site → interfaces). Each such list
    /// is a segment of its own at this site (own bridge); all other tunnels
    /// use `trunk`.
    pub tunnel_trunks: BTreeMap<SiteId, Vec<String>>,
    /// How single tunnels may run (peer site → its setting here); every
    /// other tunnel is [`TunnelPin::Auto`], which is never kept here.
    pub tunnel_modes: BTreeMap<SiteId, TunnelPin>,
    /// The loss budgets of single tunnels (peer site → its budget here);
    /// every other tunnel has [`LossBudget::Auto`], which is never kept
    /// here.
    pub loss_budgets: BTreeMap<SiteId, LossBudget>,
    /// The queue of the lane relay's legs of single tunnels (peer site →
    /// its setting here); every other tunnel has [`RelayQueue::Auto`],
    /// which is never kept here.
    pub relay_queues: BTreeMap<SiteId, RelayQueue>,
    /// The packets for what does not fit the path of single tunnels (peer
    /// site → its setting here); every other tunnel has the default, which is
    /// never kept here.
    pub split_sizes: BTreeMap<SiteId, SplitSize>,
    /// What the box sends into single tunnels at most (peer site → its
    /// setting here); every other tunnel has that of the box
    /// ([`Local::shape`], no entry). `off` is kept: it is not the same as
    /// following the box.
    pub shapes: BTreeMap<SiteId, Shape>,
    /// Default for tunnels without a choice of their own. None means auto.
    pub box_lanes: Option<u8>,
    /// A tunnel can explicitly select auto (None) even on a box with a
    /// fixed default. Only an absent entry inherits the box's choice.
    pub lanes: BTreeMap<SiteId, Option<u8>>,
    /// How the tunnels without such a number find theirs, where the tunnel
    /// has no setting of its own ([`Local::lane_auto`]).
    pub lane_settings: super::LaneSettings,
    /// The same for single tunnels (peer site → what is set for it; none
    /// without any).
    pub tunnel_lane_settings: BTreeMap<SiteId, super::LaneSettings>,
    /// Where this box reaches single peers (peer site → address), instead
    /// of at their address in the network: e.g. the public address of a
    /// router in front of a server that forwards its ports. Never synced
    /// (it depends on where this box is); see [`super::Config::reach`].
    pub tunnel_addresses: BTreeMap<SiteId, IpAddr>,
    /// Time to confirm a change on this site; `None`: the network's.
    pub commit_timeout: Option<Duration>,
    /// How often this site measures the path MTU; `None`: the network's.
    pub mtu_probe_interval: Option<Duration>,
    /// A fixed TCP MSS on this site's tunnels; `None`: the network's (by
    /// default measured).
    pub mss: Option<u16>,
    /// RPS on the interfaces the tunnel packets come in by.
    pub rps_transport: RpsMode,
    /// RPS on the trunk ports.
    pub rps_trunk: RpsMode,
    /// RPS on the tunnel interfaces (the frames after they are unpacked;
    /// spreads the flows inside one tunnel through NAT, whose packets all
    /// come in on one core).
    pub rps_tunnel: RpsMode,
    /// Which tunnel packets skip connection tracking.
    pub skip_conntrack: ConntrackSkip,
    /// Where packets too large for the path are split.
    pub fragments: Fragments,
    /// What the box sends into each tunnel at most, where the tunnel has
    /// no setting of its own ([`Local::shapes`]).
    pub shape: Shape,
    /// The fast path of the local breakouts (only in `local.toml`: older
    /// sites refuse a key they do not know in the network).
    pub breakout_fastpath: Fastpath,
    /// The mode of the breakout checks on this box (only ever stricter
    /// than the network says).
    pub breakout_check_mode: super::OwnPace,
    /// The longest `check_outage` of the breakout checks on this box.
    pub breakout_check_outage: super::OwnOutage,
    /// How long the connections of the local breakouts outlive a stop.
    pub breakout_keep: super::BreakoutKeep,
    /// Whether the kernel hurries while wanderlan stops.
    pub fast_stop: super::FastStop,
    /// Whether the spanning tree messages of the switches are compared
    /// (`spanning_tree`; [`crate::sys::spantree`]).
    pub spanning_tree: super::SpanningTree,
    /// The TCP congestion control of the box.
    pub tcp_congestion: TcpCongestion,
    /// The limit of the broadcast and multicast frames into the tunnels,
    /// per VLAN and tunnel.
    pub storm: Storm,
    /// VLANs with a limit of their own (`[storm_vlans]`); the others have
    /// `storm`.
    pub storm_vlans: BTreeMap<u16, Storm>,
    /// From how many broadcasts a second the loop guard shuts a port down.
    pub loop_guard: super::LoopLimit,
    /// When such a port comes up again on its own.
    pub loop_guard_return: super::LoopReturn,
    /// Whether other users of the box are kept from the tunnels.
    pub user_guard: super::UserGuard,
    /// Whether ICMP may lower the path MTU below the measured one.
    pub pmtu_guard: super::PathGuard,
    /// How many connections the lane relay carries for one peer at most.
    pub relay_share: super::RelayShare,
    /// Whether the lane relay looks at the MAC a server here answers to.
    pub relay_mac_check: super::RelayMacCheck,
    /// Whether the lane relay lets a connection that BBR would keep slow
    /// begin anew.
    pub relay_fresh_start: super::RelayFreshStart,
    /// Whether this box asks for its public address while an invitation is
    /// shown.
    pub ask_public_address: super::AskPublicAddress,
    /// The classes of VLANs in the shaper of the tunnels (`[priority]`;
    /// only with `shape`); the others are best effort.
    pub priority: BTreeMap<u16, Priority>,
    /// The addresses of this box in VLANs of the default trunk
    /// (`[interfaces.<VLAN>]`, see [`crate::boxif`]).
    pub interfaces: BoxInterfaces,
    /// The same in VLANs of the tunnels with a trunk of their own (peer
    /// site → its interfaces; no empty entry).
    pub tunnel_interfaces: BTreeMap<SiteId, BoxInterfaces>,
}

impl Local {
    /// The bridge of the default trunk: `bridge`, or [`crate::BRIDGE_NAME`].
    pub fn bridge(&self) -> &str {
        self.bridge.as_deref().unwrap_or(crate::BRIDGE_NAME)
    }

    /// The main trunk port.
    pub fn main_trunk(&self) -> Option<&str> {
        self.trunk.first().map(String::as_str)
    }

    /// The trunk ports of the tunnel to `peer`: its own, or the default ones.
    pub fn trunk_ports_for(&self, peer: SiteId) -> &[String] {
        self.tunnel_trunks.get(&peer).unwrap_or(&self.trunk)
    }

    /// The ports of each trunk here (`None`: the default one, else that of
    /// the tunnel to a site) that a change from `before` (the confirmed
    /// configuration; all of them without it) attaches. A port is attached
    /// already where it is in a trunk of `before` and a port of a bridge now
    /// (`bridged`): also while it keeps an address of its own for a while,
    /// and in another trunk than before (tunnels with the same ports share
    /// a segment). One of `before` that is not bridged is not: the trunk of
    /// a tunnel that is not built has no segment.
    pub fn new_trunk_ports(
        &self,
        before: Option<&Local>,
        bridged: &BTreeSet<String>,
    ) -> Vec<(Option<SiteId>, Vec<String>)> {
        let attached = |port: &String| {
            bridged.contains(port)
                && before.is_some_and(|b| {
                    b.trunk.contains(port) || b.tunnel_trunks.values().any(|t| t.contains(port))
                })
        };
        std::iter::once((None, &self.trunk))
            .chain(
                self.tunnel_trunks
                    .iter()
                    .map(|(site, ports)| (Some(*site), ports)),
            )
            .map(|(site, ports)| {
                let new = ports.iter().filter(|p| !attached(p)).cloned();
                (site, new.collect())
            })
            .collect()
    }

    /// The first trunk port of the tunnel to `peer` (it names the segment).
    pub fn trunk_for(&self, peer: SiteId) -> Option<&str> {
        self.trunk_ports_for(peer).first().map(String::as_str)
    }

    /// Returns true if this site has been configured (`self` is set).
    pub fn is_configured(&self) -> bool {
        self.self_id.is_some()
    }

    /// How the tunnel to `peer` may run, as set here.
    pub fn tunnel_pin(&self, peer: SiteId) -> TunnelPin {
        self.tunnel_modes.get(&peer).copied().unwrap_or_default()
    }

    /// The tunnel to `peer` is set to run through NAT here.
    pub fn pinned_nat(&self, peer: SiteId) -> bool {
        self.tunnel_pin(peer) == TunnelPin::Nat
    }

    /// Sets how the tunnel to `peer` may run (`auto` is no entry).
    pub fn set_tunnel_pin(&mut self, peer: SiteId, pin: TunnelPin) {
        if pin == TunnelPin::Auto {
            self.tunnel_modes.remove(&peer);
        } else {
            self.tunnel_modes.insert(peer, pin);
        }
    }

    /// The loss budget of the tunnel to `peer`, as set here.
    pub fn loss_budget(&self, peer: SiteId) -> LossBudget {
        self.loss_budgets.get(&peer).copied().unwrap_or_default()
    }

    /// Sets the loss budget of the tunnel to `peer` (`auto` is no entry).
    pub fn set_loss_budget(&mut self, peer: SiteId, budget: LossBudget) {
        if budget == LossBudget::Auto {
            self.loss_budgets.remove(&peer);
        } else {
            self.loss_budgets.insert(peer, budget);
        }
    }

    /// The queue of the lane relay's legs of the tunnel to `peer`, as set
    /// here.
    pub fn relay_queue(&self, peer: SiteId) -> RelayQueue {
        self.relay_queues.get(&peer).copied().unwrap_or_default()
    }

    /// Sets the queue of the lane relay's legs of the tunnel to `peer`
    /// (`auto` is no entry).
    pub fn set_relay_queue(&mut self, peer: SiteId, queue: RelayQueue) {
        if queue == RelayQueue::Auto {
            self.relay_queues.remove(&peer);
        } else {
            self.relay_queues.insert(peer, queue);
        }
    }

    /// How large the packets are into which frames to `peer` are cut, as set
    /// here.
    pub fn split_size(&self, peer: SiteId) -> SplitSize {
        self.split_sizes.get(&peer).copied().unwrap_or_default()
    }

    /// Sets how large the packets are into which frames to `peer` are cut
    /// (the default is no entry).
    pub fn set_split_size(&mut self, peer: SiteId, size: SplitSize) {
        if size == SplitSize::default() {
            self.split_sizes.remove(&peer);
        } else {
            self.split_sizes.insert(peer, size);
        }
    }

    /// What the box sends into the tunnel to `peer` at most: its setting
    /// here, else that of the box.
    pub fn shape_of(&self, peer: SiteId) -> Shape {
        self.shapes.get(&peer).copied().unwrap_or(self.shape)
    }

    /// A tunnel of the box may have a limit: its setting, or one of a
    /// tunnel's own, is not `off`.
    pub fn shapes_any(&self) -> bool {
        self.shape != Shape::Off || self.shapes.values().any(|s| *s != Shape::Off)
    }

    /// Sets what the box sends into the tunnel to `peer` at most (`None`:
    /// as the box, no entry).
    pub fn set_shape(&mut self, peer: SiteId, shape: Option<Shape>) {
        match shape {
            Some(shape) => self.shapes.insert(peer, shape),
            None => self.shapes.remove(&peer),
        };
    }

    /// The effective choice here. None means auto.
    pub fn lanes(&self, peer: SiteId) -> Option<u8> {
        self.lanes.get(&peer).copied().unwrap_or(self.box_lanes)
    }

    /// Overrides the box on a tunnel, including an explicit auto.
    pub fn set_lanes(&mut self, peer: SiteId, lanes: Option<u8>) {
        self.lanes.insert(peer, lanes);
    }

    /// The address this box reaches `peer` at, as set here (`None`: its
    /// address in the network).
    pub fn tunnel_address(&self, peer: SiteId) -> Option<IpAddr> {
        self.tunnel_addresses.get(&peer).copied()
    }

    /// The address set here at which this box reaches `peer`, which is at
    /// `home` for it, where it is used ([`super::Config::reach`]): not for a
    /// client of this site, which is answered where its packets come from,
    /// nor one of another family than `home` (a tunnel needs one family at
    /// both ends). The validation warns about both.
    pub fn reach_set(&self, peer: &Site, home: IpAddr) -> Option<IpAddr> {
        self.tunnel_address(peer.id)
            .filter(|a| a.is_ipv6() == home.is_ipv6())
            .filter(|_| peer.uplink.is_none() || peer.uplink != self.self_id)
    }

    /// Sets the address this box reaches `peer` at (`None`: its address in
    /// the network, no entry).
    pub fn set_tunnel_address(&mut self, peer: SiteId, address: Option<IpAddr>) {
        match address {
            Some(address) => self.tunnel_addresses.insert(peer, address),
            None => self.tunnel_addresses.remove(&peer),
        };
    }

    /// Every box interface: the peer whose tunnel has the trunk of its own
    /// it is at (`None`: the default trunk), its VLAN and its settings.
    pub fn box_interfaces(&self) -> impl Iterator<Item = (Option<SiteId>, u16, &BoxInterface)> {
        let own = self
            .tunnel_interfaces
            .iter()
            .flat_map(|(peer, all)| all.iter().map(|(vid, i)| (Some(*peer), *vid, i)));
        self.interfaces
            .iter()
            .map(|(vid, i)| (None, *vid, i))
            .chain(own)
    }

    /// The box interface in VLAN `vid` of the default trunk, or of that of
    /// the tunnel to a site.
    pub fn box_interface(&self, tunnel: Option<SiteId>, vid: u16) -> Option<&BoxInterface> {
        match tunnel {
            None => self.interfaces.get(&vid),
            Some(peer) => self.tunnel_interfaces.get(&peer)?.get(&vid),
        }
    }

    /// Sets or removes (`None`) the box interface there.
    pub fn set_box_interface(
        &mut self,
        tunnel: Option<SiteId>,
        vid: u16,
        interface: Option<BoxInterface>,
    ) {
        let all = match tunnel {
            None => &mut self.interfaces,
            Some(peer) => self.tunnel_interfaces.entry(peer).or_default(),
        };
        match interface {
            Some(interface) => all.insert(vid, interface),
            None => all.remove(&vid),
        };
        self.tunnel_interfaces.retain(|_, all| !all.is_empty());
    }

    /// Draws the MAC addresses of the box interfaces that ask for a random
    /// one and have none yet, with `draw`. True if there was one.
    pub fn draw_macs(&mut self, mut draw: impl FnMut() -> [u8; 6]) -> bool {
        let mut drawn = false;
        let own = self.tunnel_interfaces.values_mut();
        for i in std::iter::once(&mut self.interfaces)
            .chain(own)
            .flat_map(BTreeMap::values_mut)
        {
            if i.mac == super::box_interface::BoxMac::Random(None) {
                i.mac = super::box_interface::BoxMac::Random(Some(draw()));
                drawn = true;
            }
        }
        drawn
    }

    /// Follows a site that got another identity ([`Network::rekey`]): this
    /// site itself, or the trunk, the mode, the loss budget, the relay
    /// queue, the shape, the lanes, the address and the box interfaces of
    /// the tunnel to it.
    pub fn rekey(&mut self, old: SiteId, new: SiteId) {
        if self.self_id == Some(old) {
            self.self_id = Some(new);
        }
        if let Some(trunk) = self.tunnel_trunks.remove(&old) {
            self.tunnel_trunks.insert(new, trunk);
        }
        if let Some(mode) = self.tunnel_modes.remove(&old) {
            self.tunnel_modes.insert(new, mode);
        }
        if let Some(budget) = self.loss_budgets.remove(&old) {
            self.loss_budgets.insert(new, budget);
        }
        if let Some(queue) = self.relay_queues.remove(&old) {
            self.relay_queues.insert(new, queue);
        }
        if let Some(size) = self.split_sizes.remove(&old) {
            self.split_sizes.insert(new, size);
        }
        if let Some(shape) = self.shapes.remove(&old) {
            self.shapes.insert(new, shape);
        }
        if let Some(lanes) = self.lanes.remove(&old) {
            self.lanes.insert(new, lanes);
        }
        if let Some(settings) = self.tunnel_lane_settings.remove(&old) {
            self.tunnel_lane_settings.insert(new, settings);
        }
        if let Some(address) = self.tunnel_addresses.remove(&old) {
            self.tunnel_addresses.insert(new, address);
        }
        if let Some(interfaces) = self.tunnel_interfaces.remove(&old) {
            self.tunnel_interfaces.insert(new, interfaces);
        }
    }

    /// Sets the trunk ports of the default trunk (`tunnel` `None`) or of the
    /// tunnel to a site (empty: the default trunk). A port belongs to one
    /// segment: ports another segment has move here, that segment keeps the
    /// rest, and a tunnel left without ports uses the default trunk. The
    /// same list as another tunnel shares its segment. Returns what changed
    /// elsewhere, or why it cannot be (the default trunk needs a port).
    pub fn assign_trunk(
        &mut self,
        tunnel: Option<SiteId>,
        ports: Vec<String>,
        label: impl Fn(SiteId) -> String,
    ) -> Result<Vec<String>, String> {
        // The same ports in another order are the same segment.
        let same =
            |a: &[String], b: &[String]| a.len() == b.len() && a.iter().all(|p| b.contains(p));
        let mut notes = Vec::new();
        let list = |p: &[String]| p.join(", ");
        match tunnel {
            None => {
                if ports.is_empty() {
                    return Err("the default trunk needs at least one port".into());
                }
                for (id, own) in &mut self.tunnel_trunks {
                    let site = label(*id);
                    if same(own, &ports) {
                        notes.push(format!(
                            "the tunnel to {site} has the same ports and uses the default trunk then"
                        ));
                        continue;
                    }
                    let taken: Vec<String> =
                        own.iter().filter(|p| ports.contains(p)).cloned().collect();
                    if taken.is_empty() {
                        continue;
                    }
                    own.retain(|p| !ports.contains(p));
                    notes.push(if own.is_empty() {
                        format!(
                            "{} moves from the tunnel to {site}, which uses the default trunk then",
                            list(&taken)
                        )
                    } else {
                        format!(
                            "{} moves from the tunnel to {site}, which keeps {}",
                            list(&taken),
                            list(own)
                        )
                    });
                }
                self.trunk = ports;
            }
            Some(site) if ports.is_empty() || same(&ports, &self.trunk) => {
                self.tunnel_trunks.remove(&site);
            }
            Some(site) => {
                // Shared with another tunnel: its list, in its order.
                let ports = self
                    .tunnel_trunks
                    .iter()
                    .find(|(other, own)| **other != site && same(own, &ports))
                    .map_or(ports, |(_, own)| own.clone());
                let taken: Vec<String> = self
                    .trunk
                    .iter()
                    .filter(|p| ports.contains(p))
                    .cloned()
                    .collect();
                if !taken.is_empty() {
                    let left: Vec<String> = self
                        .trunk
                        .iter()
                        .filter(|p| !ports.contains(p))
                        .cloned()
                        .collect();
                    if left.is_empty() {
                        return Err(format!(
                            "{} is all of the default trunk; give the default trunk another port first",
                            list(&taken)
                        ));
                    }
                    let main = if self.trunk.first() == left.first() {
                        String::new()
                    } else {
                        format!("; {} becomes its main port", left[0])
                    };
                    notes.push(format!(
                        "{} moves from the default trunk, which keeps {} for the other tunnels{main}",
                        list(&taken),
                        list(&left)
                    ));
                    self.trunk = left;
                }
                for (other, own) in &mut self.tunnel_trunks {
                    if *other == site || same(own, &ports) {
                        continue;
                    }
                    let other = label(*other);
                    let taken: Vec<String> =
                        own.iter().filter(|p| ports.contains(p)).cloned().collect();
                    if taken.is_empty() {
                        continue;
                    }
                    own.retain(|p| !ports.contains(p));
                    notes.push(if own.is_empty() {
                        format!(
                            "{} moves from the tunnel to {other}, which uses the default trunk then",
                            list(&taken)
                        )
                    } else {
                        format!(
                            "{} moves from the tunnel to {other}, which keeps {}",
                            list(&taken),
                            list(own)
                        )
                    });
                }
                self.tunnel_trunks.insert(site, ports);
            }
        }
        // Tunnels left without ports, or with the default ones, use the
        // default trunk.
        let default = self.trunk.clone();
        self.tunnel_trunks
            .retain(|_, own| !own.is_empty() && !same(own, &default));
        Ok(notes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn ports(p: &[&str]) -> Vec<String> {
        p.iter().map(|s| (*s).to_string()).collect()
    }

    fn id(name: &str) -> SiteId {
        SiteId::provisional(name)
    }

    /// The name of the test sites, by their provisional identity.
    fn name(site: SiteId) -> String {
        ["lab", "dc"]
            .into_iter()
            .find(|n| id(n) == site)
            .unwrap_or("?")
            .to_string()
    }

    /// The ports of the lanes: the first three beside the tunnel port, the
    /// others in a block of their own, which no network of the box 10 ports
    /// on shares, above the ports the kernel gives out by itself and below
    /// the end of the range, for every tunnel port.
    #[test]
    fn the_lanes_of_the_networks_of_a_box_have_ports_of_their_own() {
        let ports = |tunnel: u16| -> Vec<u16> {
            (1..crate::lanes::LANES_MAX)
                .filter_map(|lane| lane_port_for(tunnel, lane))
                .collect()
        };
        let default: Vec<u16> = (51825..=51827).chain(61004..=61015).collect();
        assert_eq!(ports(51822), default);
        assert_eq!(ports(51832)[3..], (61020..=61031).collect::<Vec<u16>>());
        assert_eq!(lane_port_for(51822, crate::lanes::LANES_MAX), None);
        let mut seen = BTreeSet::new();
        for network in 0..32 {
            let (control, tunnel) = (51821 + 10 * network, 51822 + 10 * network);
            for (what, port) in ports_for(control, tunnel) {
                assert!(seen.insert(port), "network {network}: {what:?} at {port}");
            }
        }
        for tunnel in [1, 1024, 51821, 60000, 65534, u16::MAX] {
            for port in ports(tunnel).into_iter().filter(|p| p.abs_diff(tunnel) > 5) {
                assert!((61004..=62023).contains(&port), "{tunnel}: {port}");
            }
        }
    }

    #[test]
    fn a_site_needs_the_ports_above_its_control_port() {
        let needing = |port| control_ports_needing(port).collect::<Vec<u16>>();
        assert_eq!(needing(51821), [51815, 51816, 51817, 51818, 51819, 51820]);
        // (At the ends of the range: no port 0, and the last control ports
        // of all have the tunnel port below them.)
        assert_eq!(needing(2), [1]);
        assert!(needing(1).is_empty());
        assert_eq!(needing(65533).last(), Some(&65534));
    }

    #[test]
    fn the_order_of_the_chosen_ports_does_not_split_a_segment() {
        let mut local = Local {
            trunk: ports(&["ens19", "ens20"]),
            ..Local::default()
        };
        local
            .tunnel_trunks
            .insert(id("lab"), ports(&["ens21", "ens22"]));
        // The default ports in another order: the default trunk.
        local
            .assign_trunk(Some(id("dc")), ports(&["ens20", "ens19"]), name)
            .unwrap();
        assert!(!local.tunnel_trunks.contains_key(&id("dc")));
        // The ports of lab in another order: lab's segment, in lab's order.
        local
            .assign_trunk(Some(id("dc")), ports(&["ens22", "ens21"]), name)
            .unwrap();
        assert_eq!(local.tunnel_trunks[&id("dc")], ports(&["ens21", "ens22"]));
        assert_eq!(local.tunnel_trunks[&id("lab")], ports(&["ens21", "ens22"]));
        // The default trunk with lab's ports: lab merges into it, said so.
        let notes = local
            .assign_trunk(None, ports(&["ens22", "ens21"]), name)
            .unwrap();
        assert!(local.tunnel_trunks.is_empty(), "{:?}", local.tunnel_trunks);
        assert!(
            notes
                .iter()
                .any(|n| n.contains("the tunnel to lab has the same ports")),
            "{notes:?}"
        );
    }

    #[test]
    fn a_trunk_port_is_attached_where_it_was_confirmed_and_is_bridged() {
        let confirmed = Local {
            trunk: ports(&["eth1"]),
            tunnel_trunks: BTreeMap::from([(id("lab"), ports(&["eth2"]))]),
            ..Local::default()
        };
        let new = |local: &Local, before, bridged: &[&str]| {
            let bridged: BTreeSet<String> = ports(bridged).into_iter().collect();
            local
                .new_trunk_ports(before, &bridged)
                .into_iter()
                .flat_map(|(_, p)| p)
                .collect::<Vec<_>>()
        };
        // The trunk of a tunnel not built is on no bridge: its port is new
        // once the tunnel comes.
        assert_eq!(new(&confirmed, Some(&confirmed), &["eth1"]), ["eth2"]);
        // A bridged port that moves to another trunk stays attached.
        let mut local = confirmed.clone();
        local.tunnel_trunks.insert(id("dc"), ports(&["eth1"]));
        local.trunk = ports(&["eth2"]);
        local.tunnel_trunks.remove(&id("lab"));
        assert!(new(&local, Some(&confirmed), &["eth1", "eth2"]).is_empty());
        // A port only in the running configuration (a change that waits)
        // is new, though bridged.
        local.trunk.push("eth3".into());
        assert_eq!(
            new(&local, Some(&confirmed), &["eth1", "eth2", "eth3"]),
            ["eth3"]
        );
        // Without a confirmed configuration all of them are.
        assert_eq!(
            new(&local, None, &["eth1", "eth2", "eth3"]),
            ["eth2", "eth3", "eth1"]
        );
    }

    #[test]
    fn taking_the_main_port_says_which_one_follows() {
        let mut local = Local {
            trunk: ports(&["ens19", "ens20"]),
            ..Local::default()
        };
        let notes = local
            .assign_trunk(Some(id("dc")), ports(&["ens19"]), name)
            .unwrap();
        assert_eq!(local.trunk, ports(&["ens20"]));
        assert!(
            notes[0].contains("ens20 becomes its main port"),
            "{notes:?}"
        );
    }

    #[test]
    fn network_lookups_and_site_vlans() {
        let mut network = Network::new(VlanSet::from_range(10, 20));
        network
            .sites
            .push(Site::new("a", Ipv4Addr::new(10, 0, 0, 1)));
        network.sites.push(Site {
            vlans: Some(VlanSet::from_range(14, 14)),
            ..Site::new("b", Ipv4Addr::new(10, 0, 0, 2))
        });
        assert!(network.site(id("c")).is_none());
        let a = network.site(id("a")).unwrap();
        let b = network.site(id("b")).unwrap();
        assert_eq!(network.vlans_of(a).len(), 11);
        assert_eq!(network.vlans_of(b).iter().collect::<Vec<_>>(), [14]);
        assert!(!a.has_identity(), "provisional");
    }

    #[test]
    fn a_client_tunnel_is_encrypted_at_the_client_a_server_pair_in_the_list() {
        let mut network = Network::new(VlanSet::from_range(10, 20));
        for name in ["hq", "dc"] {
            network
                .sites
                .push(Site::new(name, Ipv4Addr::new(10, 0, 0, 1)));
        }
        network.sites.push(Site {
            uplink: Some(id("hq")),
            ..Site::new("c1", Ipv4Addr::new(10, 0, 0, 3))
        });
        assert!(!network.tunnel_encrypted(id("hq"), id("c1")));
        network.set_tunnel_encrypted(id("hq"), id("c1"), true);
        assert!(network.site(id("c1")).unwrap().encrypted);
        assert!(network.tunnel_encrypted(id("c1"), id("hq")));
        assert!(network.encrypted.is_empty(), "the client has the flag");
        network.set_tunnel_encrypted(id("dc"), id("hq"), true);
        network.set_tunnel_encrypted(id("hq"), id("dc"), true);
        assert_eq!(network.encrypted, [site_pair(id("hq"), id("dc"))]);
        assert!(network.tunnel_encrypted(id("hq"), id("dc")));
        network.set_tunnel_encrypted(id("hq"), id("dc"), false);
        assert!(network.encrypted.is_empty());
        assert!(!network.tunnel_encrypted(id("dc"), id("hq")));
    }

    #[test]
    fn sites_with_the_same_name_are_told_apart_by_their_identity() {
        let real = |n: u8| SiteId::from_bytes([n; 32]);
        let mut network = Network::new(VlanSet::from_range(10, 20));
        for (n, last) in [(1, 1), (2, 2)] {
            network.sites.push(Site {
                id: real(n),
                ..Site::new("c1", Ipv4Addr::new(10, 0, 0, last))
            });
        }
        network.sites.push(Site {
            id: real(3),
            ..Site::new("hq", Ipv4Addr::new(10, 0, 0, 3))
        });
        assert!(!network.names_unique());
        assert!(network.all_identified());
        assert_eq!(network.label(real(3)), "hq");
        assert_eq!(
            network.label(real(1)),
            format!("c1#{}", real(1).fingerprint())
        );
        assert_eq!(network.find("hq").unwrap().id, real(3));
        let err = network.find("c1").unwrap_err();
        assert!(err.contains("names 2 sites"), "{err}");
        let short = &real(2).to_string()[..6];
        assert_eq!(network.find(&format!("c1#{short}")).unwrap().id, real(2));
        assert_eq!(network.find(&real(1).to_string()).unwrap().id, real(1));
        assert!(network.find("nobody").is_err());
        assert!(network.by_name("c1").is_none());
        // Renamed: the identity stays.
        network.rename_site(real(1), "c2");
        assert_eq!(network.find("c2").unwrap().id, real(1));
        assert!(network.names_unique());
        // A site of an older version is known by its name: its provisional
        // identity follows a rename.
        network
            .sites
            .push(Site::new("old", Ipv4Addr::new(10, 0, 0, 9)));
        network.sites[0].uplink = Some(id("old"));
        network.rename_site(id("old"), "older");
        assert_eq!(network.sites[0].uplink, Some(id("older")));
        assert!(network.site(id("older")).is_some());
    }

    #[test]
    fn rates_read_and_write_as_tc_has_them() {
        for (text, bps) in [
            ("500mbit", 500_000_000),
            ("1.5gbit", 1_500_000_000),
            ("100Mbit", 100_000_000),
            ("2 Gbit/s", 2_000_000_000),
            ("64kbit", 64_000),
            ("1234.567kbit", 1_234_567),
            ("999bit", 999),
            ("0.25gbit", 250_000_000),
        ] {
            assert_eq!(parse_rate(text), Some(bps), "{text}");
            assert_eq!(parse_rate(&format_rate(bps)), Some(bps), "{text}");
        }
        assert_eq!(format_rate(1_500_000_000), "1.5gbit");
        assert_eq!(format_rate(500_000_000), "500mbit");
        assert_eq!(format_rate(250_000_000), "250mbit");
        assert_eq!(format_rate(1_234_567), "1234.567kbit");
        for wrong in [
            "",
            "500",
            "mbit",
            "1.2345gbit",
            "-5mbit",
            "5 mbits",
            "1e3mbit",
            ".5gbit",
        ] {
            assert_eq!(parse_rate(wrong), None, "{wrong}");
        }
        assert_eq!(parse_rate("99999999999tbit"), None, "too large");

        assert_eq!("off".parse::<Shape>(), Ok(Shape::Off));
        assert_eq!("auto".parse::<Shape>(), Ok(Shape::Auto));
        assert_eq!(" 1.5gbit ".parse::<Shape>(), Ok(Shape::Rate(1_500_000_000)));
        for shape in [Shape::Off, Shape::Auto, Shape::Rate(100_000_000)] {
            assert_eq!(shape.to_string().parse::<Shape>(), Ok(shape));
            assert_eq!(shape.label().parse::<Shape>(), Ok(shape), "the label too");
        }
        assert!(
            "500bit"
                .parse::<Shape>()
                .unwrap_err()
                .contains("lowest rate")
        );
        assert!(
            "fast"
                .parse::<Shape>()
                .unwrap_err()
                .contains("not off, auto or a rate")
        );
    }
}
