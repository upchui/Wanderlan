//! What the services of a network get: the probes and the sync server learn
//! the peers, the views of the network and the addresses to answer at (also
//! the former control ports), the keepalives their tunnels.

use wanderlan_core::config::render_network;
use wanderlan_core::mtu::wire::Announce;
use wanderlan_core::signed::Records;

use super::*;
use crate::probe::Me;

/// Former control ports that answer on at most (after several changes).
const MAX_FORMER: usize = 4;

/// What the peers get of the confirmed network, made once per network, what
/// it was made from and its signatures: [`Controller::publish`] runs often,
/// and the view of a client costs much with many sites. A refusal goes
/// before a view afterwards (it is none of the network's).
#[derive(Default)]
pub(super) struct ViewCache {
    /// The network, what it was made from, its version and the generation
    /// of its signatures (the rest is of them). The network itself: its
    /// fingerprint leaves out the revision.
    key: Option<(Network, Ancestry, Version, u64)>,
    /// The signatures of the network.
    records: Records,
    /// What the views were made from.
    base: Ancestry,
    /// The network as the servers and the uplink get it.
    own: String,
    /// The version and the text of the view of each client, once asked for.
    views: BTreeMap<SiteId, (Version, String)>,
}

impl ViewCache {
    /// The version of `network`, made from `ancestry`, signed by `records`
    /// (of the `generation`); the views start over where one of them is
    /// another than theirs.
    fn keep(
        &mut self,
        network: &Network,
        ancestry: &Ancestry,
        records: &Records,
        generation: u64,
    ) -> Version {
        if let Some((n, a, version, g)) = &self.key
            && n == network
            && a == ancestry
            && *g == generation
        {
            return version.clone();
        }
        let version = Version::of(network);
        *self = Self {
            base: ancestry.child(&version.fingerprint, version.revision),
            own: with_records(with_base(render_network(network), ancestry), records),
            key: Some((
                network.clone(),
                ancestry.clone(),
                version.clone(),
                generation,
            )),
            records: records.clone(),
            views: BTreeMap::new(),
        };
        version
    }

    /// The version and the text of the view of client `site` of `network`
    /// (that of [`ViewCache::keep`]). Made from the whole network: a site
    /// that took it for a server's sees whether it holds its changes.
    fn view(&mut self, network: &Network, site: SiteId) -> &(Version, String) {
        let (base, records) = (&self.base, &self.records);
        self.views.entry(site).or_insert_with(|| {
            let v = view::view_for(network, site);
            let text = with_base(render_network(&v), base);
            (
                Version::of(&v),
                with_records(text, &records.for_view(&v, site)),
            )
        })
    }
}

/// A hex fingerprint as raw bytes.
fn fingerprint_bytes(hex: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = hex
            .get(2 * i..2 * i + 2)
            .and_then(|h| u8::from_str_radix(h, 16).ok())
            .unwrap_or(0);
    }
    out
}

impl Controller {
    /// Updates the probe service and the sync server.
    pub(super) fn publish(&mut self) {
        // (Once the signatures of the new network are settled.)
        if self.publish_held {
            self.publish_due = true;
            return;
        }
        self.refresh_lane_offers();
        let peers = self.direct_peers();
        // The addresses in the network of the peers this box reaches at
        // another one (`peers` has where it reaches them, `local.toml` may
        // set that apart): what they send from there counts as theirs too.
        let homes: BTreeMap<SiteId, IpAddr> =
            self.config.as_ref().map_or_else(BTreeMap::new, |cfg| {
                topology::tunnels_for(&cfg.network, cfg.self_id())
                    .into_iter()
                    .filter(|t| peers.get(&t.peer.id) != Some(&t.peer.address))
                    .map(|t| (t.peer.id, t.peer.address))
                    .collect()
            });
        let now = Instant::now();
        // Former peers still answer for a while; a current peer at the same
        // address (renamed) wins.
        let responders: BTreeMap<SiteId, IpAddr> = self
            .sync
            .grace
            .iter()
            .filter(|(n, (_, until))| *until > now && !peers.contains_key(*n))
            .map(|(n, (a, _))| (*n, *a))
            .collect();
        // A client over IPv4 listens on every address: behind NAT the
        // address in the network (its NAT's) is not its own. A server on its
        // address, and over IPv6 every site (no NAT there; a client's probes
        // must leave from the address its tunnel packets come from, see
        // `nat::choose_endpoint`, not from a temporary one): a client whose
        // address is gone from the box on the one its tunnel takes instead
        // (`follow_own_address`). Not while another network of the box has
        // the ports of this one.
        let bind = self
            .config
            .as_ref()
            .filter(|_| self.has_ports)
            .and_then(|cfg| {
                cfg.self_site().map(|s| {
                    let ip = if s.uplink.is_some() && s.address.is_ipv4() {
                        crate::net::unspecified(s.address)
                    } else {
                        self.runtime.source6.map_or(s.address, IpAddr::V6)
                    };
                    SocketAddr::new(ip, cfg.control_port())
                })
            });
        self.follow_bind(bind);
        let former: Vec<SocketAddr> = self.former_binds.iter().map(|(a, _)| *a).collect();
        // The clients with a key are never contacted first: they come.
        let passive: BTreeSet<SiteId> = self.config.as_ref().map_or_else(BTreeSet::new, |cfg| {
            topology::tunnels_for(&cfg.network, cfg.self_id())
                .into_iter()
                .filter(|t| t.kind == TunnelKind::Client && self.peer_keys.contains_key(&t.peer.id))
                .map(|t| t.peer.id)
                .collect()
        });
        let version = |v: &Version| Announce {
            revision: v.revision,
            fingerprint: fingerprint_bytes(&v.fingerprint),
        };
        // Servers and the uplink get what this site knows; a client (of
        // this site, or one in grace that became a client elsewhere) and a
        // removed site only its own view of the network.
        let mut announce_to = BTreeMap::new();
        let mut texts: BTreeMap<SiteId, String> = BTreeMap::new();
        let mut expected = BTreeMap::new();
        let announce = match &self.confirmed {
            None => Announce::default(),
            Some(c) => {
                // Peers get the network in the form every version reads,
                // with what it was made from (made once per network).
                let own_version = self.view_cache.keep(
                    &c.network,
                    &self.sync.ancestry,
                    &self.signing.records,
                    self.signing.generation,
                );
                let uplink = c.self_site().and_then(|s| s.uplink);
                // Each gets it with its key (`SYNC`), none by its address.
                for name in peers.keys().chain(responders.keys()) {
                    let client = c
                        .network
                        .site(*name)
                        .is_none_or(|s| s.uplink.is_some() && Some(*name) != uplink);
                    if client {
                        let (v, wire) = self.view_cache.view(&c.network, *name);
                        announce_to.insert(*name, version(v));
                        expected.insert(*name, v.clone());
                        // A refused change: the client learns why.
                        let text = match self.sync.refused.get(name) {
                            Some(r) => format!(
                                "{REFUSED_MARKER}{}\n{}{wire}",
                                r.reason.replace('\n', " "),
                                r.fingerprint.as_ref().map_or_else(String::new, |fp| {
                                    format!("{REFUSED_FP_MARKER}{fp}\n")
                                }),
                            ),
                            None => wire.clone(),
                        };
                        texts.insert(*name, text);
                    } else {
                        texts.insert(*name, self.view_cache.own.clone());
                    }
                }
                version(&own_version)
            }
        };
        self.sync.expected = expected;
        let mtu_interval = self
            .config
            .as_ref()
            .and_then(|c| c.mss().is_none().then_some(c.mtu_probe_interval()));
        // The test whether a client tunnel can run direct: the VNIs of the
        // clients (for the test frames), the tunnel to the uplink. Not of
        // a tunnel set to run through NAT here, nor of an encrypted one
        // (WireGuard finds its way through NAT itself).
        let encrypted =
            |cfg: &config::Config, peer: SiteId| cfg.network.tunnel_encrypted(cfg.self_id(), peer);
        let nat: BTreeSet<SiteId> = self.config.as_ref().map_or_else(BTreeSet::new, |cfg| {
            cfg.local
                .tunnel_modes
                .keys()
                .copied()
                .filter(|peer| cfg.local.pinned_nat(*peer))
                .collect()
        });
        let tests = self.config.as_ref().map_or_else(BTreeMap::new, |cfg| {
            self.runtime
                .vnis
                .iter()
                .filter(|(peer, _)| {
                    passive.contains(*peer) && !nat.contains(*peer) && !encrypted(cfg, **peer)
                })
                .map(|(peer, vni)| {
                    (
                        *peer,
                        (*vni, self.runtime.tunnel_port_of(&cfg.network, *peer)),
                    )
                })
                .collect()
        });
        let uplink = self.config.as_ref().and_then(|cfg| {
            let peer = cfg.self_site()?.uplink?;
            if !self.peer_keys.contains_key(&peer) || encrypted(cfg, peer) {
                return None;
            }
            Some(probe::UplinkTunnel {
                interface: topology::tunnel_name(self.tag, cfg.network.site(peer)?),
                peer,
                direct: self.runtime.uplink_direct && !nat.contains(&peer),
                port: cfg.tunnel_port(),
                nat: nat.contains(&peer),
            })
        });
        let probe_peers = self.config.as_ref().map_or_else(BTreeMap::new, |cfg| {
            peers
                .iter()
                .map(|(name, addr)| {
                    (
                        *name,
                        SocketAddr::new(*addr, self.runtime.control_port_of(&cfg.network, *name)),
                    )
                })
                .collect()
        });
        self.probe_config.send_replace(ProbeConfig {
            other_ports: self.host.ports_of_others(&self.network),
            bind,
            former: former.clone(),
            // In every request: the peers follow a change at once.
            ports: self.config.as_ref().map(|cfg| wire::Ports {
                control: cfg.control_port(),
                tunnel: cfg.tunnel_port(),
            }),
            peers: probe_peers,
            homes: homes.clone(),
            responders: responders.clone(),
            generation: self.generation,
            mtu_interval,
            announce,
            announce_to,
            me: self.identity.clone().map(Me),
            // Former peers (in grace) are told apart by their key too.
            keys: self
                .peer_keys
                .iter()
                .chain(
                    self.sync
                        .grace_keys
                        .iter()
                        .filter(|(n, _)| responders.contains_key(*n)),
                )
                .map(|(n, k)| (*n, k.clone()))
                .collect(),
            names: peers
                .keys()
                .chain(responders.keys())
                .map(|id| (*id, self.peer_label(*id)))
                .collect(),
            passive,
            tests,
            direct: self
                .runtime
                .direct
                .iter()
                .filter(|(peer, _)| !nat.contains(*peer))
                .map(|(peer, ip)| (*peer, *ip))
                .collect(),
            uplink,
            nat,
            encrypted: self.config.as_ref().map_or_else(BTreeSet::new, |cfg| {
                peers
                    .keys()
                    .filter(|peer| encrypted(cfg, **peer))
                    .copied()
                    .collect()
            }),
            no_wireguard: self.runtime.wg_unavailable.is_some(),
            lanes: self.runtime.lane_offers.clone(),
        });
        let clients: BTreeSet<SiteId> = self.config.as_ref().map_or_else(BTreeSet::new, |cfg| {
            topology::tunnels_for(&cfg.network, cfg.self_id())
                .into_iter()
                .filter(|t| t.kind == TunnelKind::Client)
                .map(|t| t.peer.id)
                .collect()
        });
        // The tunnel interface to each peer (for a speed test).
        let tunnels: BTreeMap<SiteId, String> =
            self.config.as_ref().map_or_else(BTreeMap::new, |cfg| {
                topology::tunnels_for(&cfg.network, cfg.self_id())
                    .into_iter()
                    .map(|t| (t.peer.id, t.ifname(self.tag)))
                    .collect()
            });
        let keyed = self
            .peer_keys
            .iter()
            .filter_map(|(name, k)| {
                // Its address in the network, and where this box reaches it
                // where that is another one.
                let reached = *peers.get(name)?;
                let home = homes.get(name).copied();
                Some((
                    k.id,
                    sync_net::Keyed {
                        name: self.peer_label(*name),
                        address: home.unwrap_or(reached),
                        reached: home.map(|_| reached),
                        client: clients.contains(name),
                        view: Arc::from(texts.get(name)?.as_str()),
                        keys: k.keys.clone(),
                        tunnel: tunnels.get(name).cloned(),
                        underlay: self.underlay_by_peer.get(name).cloned(),
                    },
                ))
            })
            // Former peers (in grace) fetch what they get with their key,
            // from where they are now (a former client behind NAT).
            .chain(responders.iter().filter_map(|(name, address)| {
                let k = self.sync.grace_keys.get(name)?;
                Some((
                    k.id,
                    sync_net::Keyed {
                        name: self.peer_label(*name),
                        address: *address,
                        reached: None,
                        client: true,
                        view: Arc::from(texts.get(name)?.as_str()),
                        keys: k.keys.clone(),
                        tunnel: None,
                        underlay: None,
                    },
                ))
            }))
            .collect();
        let unnamed = self.unnamed_peers(&peers, &homes, &texts);
        self.offer.send_replace(Offer {
            bind,
            former,
            me: self.identity.clone().map(crate::probe::Me),
            keyed: Arc::new(keyed),
            unnamed: Arc::new(unnamed),
        });
        // Keepalives through the tunnel to the uplink through NAT (not
        // inside WireGuard: its keepalives keep the NAT open).
        let interfaces: Vec<String> = self.config.as_ref().map_or_else(Vec::new, |cfg| {
            topology::tunnels_for(&cfg.network, cfg.self_id())
                .into_iter()
                .filter(|t| {
                    t.kind == TunnelKind::Uplink
                        && self.runtime.mode(t, &cfg.local) == config::TunnelMode::Nat
                        && !encrypted(cfg, t.peer.id)
                })
                .map(|t| t.ifname(self.tag))
                .collect()
        });
        let fingerprint = self.own_id().map(|id| id.fingerprint()).unwrap_or_default();
        self.keepalive.send_if_modified(|k| {
            let changed = k.interfaces != interfaces || k.fingerprint != fingerprint;
            k.interfaces = interfaces;
            k.fingerprint = fingerprint;
            changed
        });
        self.keep_direct();
    }

    /// Notes the address given to the probes and the sync: after another
    /// control port the old one answers on (see [`Self::retire_former_binds`]).
    fn follow_bind(&mut self, bind: Option<SocketAddr>) {
        let Some(new) = bind else {
            self.former_binds.clear();
            self.last_bind = None;
            return;
        };
        if let Some(old) = self.last_bind
            && old.port() != new.port()
        {
            self.former_binds.retain(|(a, _)| *a != old);
            self.former_binds.push((old, Instant::now()));
            if self.former_binds.len() > MAX_FORMER {
                self.former_binds.remove(0);
            }
            self.events.info(format!(
                "The control port of this site is {} now; the old one ({}) answers until every peer uses the new one",
                new.port(),
                old.port()
            ));
        }
        // Never on a port this site takes now: its control port, its tunnel
        // port and the one above (an address change keeps the port).
        let tunnel = self.config.as_ref().map(Config::tunnel_port);
        let taken = |port: u16| {
            port == new.port() || tunnel.is_some_and(|t| port == t || port == t.saturating_add(1))
        };
        self.former_binds.retain(|(a, _)| !taken(a.port()));
        self.last_bind = Some(new);
    }

    /// The direct peers this site knows only by their name, with what each
    /// gets (`texts`; see [`sync_net::Unnamed`]), at where this box reaches
    /// them (`peers`) and at their address in the network where that is
    /// another one (`homes`). None while the own entry does not carry this
    /// box's identity (its claim is not in the network yet, or another box
    /// joined as this site).
    fn unnamed_peers(
        &self,
        peers: &BTreeMap<SiteId, IpAddr>,
        homes: &BTreeMap<SiteId, IpAddr>,
        texts: &BTreeMap<SiteId, String>,
    ) -> sync_net::Unnamed {
        let (Some(identity), Some(cfg)) = (&self.identity, &self.config) else {
            return sync_net::Unnamed::default();
        };
        if cfg.self_id() != identity.id() {
            return sync_net::Unnamed::default();
        }
        let sites = peers
            .iter()
            .filter(|(id, _)| id.is_provisional())
            .filter_map(|(id, address)| {
                let view: Arc<str> = Arc::from(texts.get(id)?.as_str());
                let label = self.peer_label(*id);
                Some(
                    std::iter::once(*address)
                        .chain(homes.get(id).copied())
                        .map(move |at| (at, (label.clone(), view.clone()))),
                )
            })
            .flatten()
            .collect();
        let taken = cfg
            .network
            .sites
            .iter()
            .filter_map(config::Site::own_id)
            .collect();
        sync_net::Unnamed {
            me: Some(Me(identity.clone())),
            sites,
            taken: Arc::new(taken),
        }
    }

    /// A former control port is closed once every direct peer has sent a
    /// request to the new one since: no peer probes it any more. One that
    /// is off keeps it open (it finds this site there when it comes back).
    pub(super) fn retire_former_binds(&mut self) {
        if self.former_binds.is_empty() {
            return;
        }
        let peers: Vec<SiteId> = self.direct_peers().into_keys().collect();
        let Ok(table) = self.probes.read() else {
            return;
        };
        let moved = |since: Instant| {
            peers.iter().all(|p| {
                table
                    .get(p)
                    .and_then(|e| e.requested_at)
                    .is_some_and(|at| at > since.into_std())
            })
        };
        // A port another network of this box takes now is its own.
        let others = self.host.ports_of_others(&self.network);
        let before = self.former_binds.len();
        self.former_binds
            .retain(|(addr, since)| !moved(*since) && !others.contains(&addr.port()));
        drop(table);
        if self.former_binds.len() != before {
            debug!("Every peer uses the control port of this site now");
            self.publish();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_views_kept_are_those_made_anew() {
        let text = "[network]\nvlans = \"10\"\nrevision = 3\n\n[site.a]\naddress = \"10.0.0.1\"\n\n[site.b]\naddress = \"10.0.0.2\"\nserver = \"a\"\n\n[site.c]\naddress = \"10.0.0.3\"\nserver = \"b\"\n\n[site.d]\naddress = \"10.0.0.4\"\nserver = \"a\"\n";
        let network = config::parse_network(text).unwrap().network.unwrap();
        // The same content at another revision (the same fingerprint), from
        // something else, without a site.
        let later = Network {
            revision: 4,
            ..network.clone()
        };
        let mut smaller = later.clone();
        smaller.sites.retain(|s| s.name != "c");
        let ancestry = Ancestry::parse(&"ab".repeat(32));
        let mut cache = ViewCache::default();
        for (network, ancestry) in [
            (&network, &Ancestry::default()),
            (&network, &Ancestry::default()),
            (&later, &Ancestry::default()),
            (&later, &ancestry),
            (&smaller, &ancestry),
        ] {
            let records = Records::default();
            assert_eq!(
                cache.keep(network, ancestry, &records, 0),
                Version::of(network)
            );
            assert_eq!(cache.own, with_base(render_network(network), ancestry));
            let base = ancestry.child(&config::fingerprint(network), network.revision);
            let gone = SiteId::provisional("gone");
            for site in network.sites.iter().map(|s| s.id).chain([gone]) {
                let v = view::view_for(network, site);
                let fresh = (Version::of(&v), with_base(render_network(&v), &base));
                assert_eq!(*cache.view(network, site), fresh);
                assert_eq!(*cache.view(network, site), fresh, "kept");
            }
        }
    }
}
