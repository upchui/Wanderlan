//! What the services of a network get: the probes and the sync server learn
//! the peers, the views of the network and the addresses to answer at (also
//! the former control ports), the keepalives their tunnels.

use wanderlan_core::config::{Diagnostic, render_network};
use wanderlan_core::mtu::wire::Announce;
use wanderlan_core::signed::{self, Records};

use super::signing::some_of;
use super::*;
use crate::probe::Me;
use crate::sync_net::MAX_SIZE;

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
    /// Its names, as header lines.
    names: String,
    /// What the views were made from.
    base: Ancestry,
    /// The network as the servers and the uplink get it.
    own: String,
    /// The version and the text of the view of each client, once asked for.
    views: BTreeMap<SiteId, (Version, String)>,
}

impl ViewCache {
    /// The version of `network`, made from `ancestry`, signed by `records`,
    /// with the header lines of its `names` (both of the `generation`); the
    /// views start over where one of them is another than theirs.
    fn keep(
        &mut self,
        network: &Network,
        ancestry: &Ancestry,
        records: &Records,
        names: &str,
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
            own: with_names(
                with_records(with_base(render_network(network), ancestry), records),
                names,
            ),
            key: Some((
                network.clone(),
                ancestry.clone(),
                version.clone(),
                generation,
            )),
            records: records.clone(),
            names: names.to_string(),
            views: BTreeMap::new(),
        };
        version
    }

    /// The version and the text of the view of client `site` of `network`
    /// (that of [`ViewCache::keep`]). Made from the whole network: a site
    /// that took it for a server's sees whether it holds its changes.
    fn view(&mut self, network: &Network, site: SiteId) -> &(Version, String) {
        let (base, records, names) = (&self.base, &self.records, &self.names);
        self.views.entry(site).or_insert_with(|| {
            let v = view::view_for(network, site);
            let text = with_base(render_network(&v), base);
            (
                Version::of(&v),
                with_names(with_records(text, &records.for_view(&v, site)), names),
            )
        })
    }
}

/// A hex fingerprint as raw bytes.
pub(super) fn fingerprint_bytes(hex: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = hex
            .get(2 * i..2 * i + 2)
            .and_then(|h| u8::from_str_radix(h, 16).ok())
            .unwrap_or(0);
    }
    out
}

/// A warning where `network` becomes longer than sites take from each other
/// with the signatures of all its parts (`records`: those so far) and the
/// site `me` has one that gets all of it (a client gets its view).
pub(super) fn too_long(network: &Network, me: SiteId, records: &Records) -> Option<Diagnostic> {
    if !topology::tunnels_for(network, me)
        .iter()
        .any(|t| matches!(t.kind, TunnelKind::Server | TunnelKind::Uplink))
    {
        return None;
    }
    let lines = with_records(String::new(), records).len();
    let each = lines.checked_div(records.len()).unwrap_or(0);
    let length = render_network(network).len() + signed::units(network).len() * each;
    (length as u64 > MAX_SIZE).then(|| {
        Diagnostic::warning(
            config::ConfigFile::Network,
            config::FieldPath::root(),
            format!(
                "with its signatures the network becomes some {} KiB long, more than the {} KiB that sites take from each other: no other site can take it over",
                length.div_ceil(1024),
                MAX_SIZE / 1024
            ),
        )
    })
}

impl Controller {
    /// Warns once where the network is longer than sites take from each
    /// other: the peers that get one of the `texts` cannot take it over.
    fn warn_too_long(&mut self, texts: &BTreeMap<SiteId, String>) {
        let mut longest = 0;
        let mut peers = BTreeSet::new();
        for (peer, text) in texts {
            if text.len() as u64 > MAX_SIZE {
                longest = longest.max(text.len());
                peers.insert(*peer);
            }
        }
        if !peers.is_subset(&self.sync.too_long) {
            let names: Vec<String> = peers
                .iter()
                .map(|id| format!("\"{}\"", self.peer_label(*id)))
                .collect();
            self.events.warn(format!(
                "The network is {} KiB long with its signatures, more than the {} KiB that sites take from each other: {} cannot take it over until it is smaller",
                longest.div_ceil(1024),
                MAX_SIZE / 1024,
                some_of(&names, ", ")
            ));
        }
        self.sync.too_long = peers;
    }

    /// Notes the control port of the server of this site, where it may be
    /// again later ([`Runtime::control_ports_elsewhere`]), for the next
    /// start too.
    fn note_server_ports(&mut self) {
        let Some(cfg) = &self.config else { return };
        match cfg.self_site().and_then(|s| s.uplink) {
            Some(server) => self.runtime.note_server_ports(&cfg.network, server),
            None => self.runtime.server_ports.clear(),
        }
        if self.runtime.server_ports == self.server_ports_kept {
            return;
        }
        let path = self.paths.server_ports();
        match crate::former::save(&path, &self.runtime.server_ports) {
            Ok(()) => self
                .server_ports_kept
                .clone_from(&self.runtime.server_ports),
            Err(e) => self.error_once(format!(
                "Cannot keep the control ports of the server of this site for the next start in {}: {e:#}",
                path.display()
            )),
        }
    }

    /// The other site of a join that waits to be confirmed here: the new
    /// site, or for a box that joins the inviting one.
    fn join_waits_for(&self) -> Option<SiteId> {
        let admitted = self
            .pending
            .as_ref()
            .filter(|p| matches!(p.source, ChangeSource::Join { .. }))
            .and_then(|p| p.peer);
        // (A box that joins has no confirmed network until the join is.)
        admitted.or_else(|| self.joins_via.filter(|_| self.confirmed.is_none()))
    }

    /// Updates the probe service and the sync server.
    pub(super) fn publish(&mut self) {
        self.note_server_ports();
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
                    .map(|t| (t.peer.id, cfg.home_of(t.peer)))
                    .filter(|(id, home)| peers.get(id) != Some(home))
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
        let second = self.second_bind();
        // (The clients at the second address look for it at the former
        // ports there.)
        let former: Vec<SocketAddr> = self
            .former_binds
            .iter()
            .flat_map(|(at, _)| {
                let there = second.map(|s| SocketAddr::new(s.ip(), at.port()));
                std::iter::once(*at).chain(there)
            })
            .collect();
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
                let names = self.names_header();
                let own_version = self.view_cache.keep(
                    &c.network,
                    &self.sync.ancestry,
                    &self.signing.records,
                    &names,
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
                            Some(r) => format!("{}{wire}", r.header()),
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
        self.warn_too_long(&texts);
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
        let encrypted_peers: BTreeSet<SiteId> =
            self.config.as_ref().map_or_else(BTreeSet::new, |cfg| {
                peers
                    .keys()
                    .filter(|peer| encrypted(cfg, **peer))
                    .copied()
                    .collect()
            });
        // The encrypted peers may send their tunnel packets split between
        // the boxes where this box's reassembly can take them
        // ([`crate::reasm`]).
        let reassembles = if crate::reasm::want(&self.network, !encrypted_peers.is_empty()) {
            encrypted_peers.clone()
        } else {
            BTreeSet::new()
        };
        let takes_bundles = encrypted_peers.clone();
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
        // A client looks for its server elsewhere where that is silent.
        let elsewhere = self
            .config
            .as_ref()
            .and_then(|cfg| {
                let server = cfg.self_site()?.uplink?;
                let ports = self.runtime.control_ports_elsewhere(&cfg.network, server);
                Some((server, ports))
            })
            .into_iter()
            .collect();
        self.probe_config.send_replace(ProbeConfig {
            other_ports: self.host.ports_of_others(&self.network),
            bind,
            second,
            former: former.clone(),
            // In every request: the peers follow a change at once.
            ports: self.config.as_ref().map(|cfg| wire::Ports {
                control: cfg.control_port(),
                tunnel: cfg.tunnel_port(),
            }),
            peers: probe_peers,
            homes: homes.clone(),
            elsewhere,
            responders: responders.clone(),
            generation: self.generation,
            mtu_interval,
            announce,
            announce_to,
            joining: self.join_waits_for(),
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
            vouched: passive
                .iter()
                .map(|peer| {
                    let vouched = probe::Vouched {
                        wireguard: self.wg_endpoints.get(peer).copied(),
                        channel: self.channel_from.get(peer).copied(),
                    };
                    (*peer, vouched)
                })
                .filter(|(_, v)| *v != probe::Vouched::default())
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
            // (Only what is bundled goes by it.)
            order: self.config.as_ref().map_or_else(BTreeMap::new, |cfg| {
                encrypted_peers
                    .iter()
                    .filter(|peer| self.runtime.unbundlers.contains(*peer))
                    .filter(|peer| cfg.local.split_size(**peer) == config::SplitSize::Auto)
                    .map(|peer| (*peer, self.runtime.in_order.get(peer).copied()))
                    .collect()
            }),
            encrypted: encrypted_peers.clone(),
            no_wireguard: self.runtime.wg_unavailable.is_some(),
            lanes: self.runtime.lane_offers.clone(),
            decodes: match &self.config {
                Some(_) if self.decodes && !self.runtime.compress_off => encrypted_peers,
                _ => BTreeSet::new(),
            },
            tables: match &self.config {
                Some(cfg)
                    if self.decodes && !self.runtime.compress_off && !self.runtime.table_off =>
                {
                    peers
                        .keys()
                        .filter(|peer| {
                            encrypted(cfg, **peer) && self.runtime.table_slots.contains_key(*peer)
                        })
                        .copied()
                        .collect()
                }
                _ => BTreeSet::new(),
            },
            reassembles,
            unbundles: if self.unbundles && !self.runtime.bundle_off {
                takes_bundles
            } else {
                BTreeSet::new()
            },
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
            second,
            door: self.door(),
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
    /// control port the old one answers on (see [`Self::retire_former_binds`]),
    /// but not where this site needs that port itself
    /// ([`Config::ports_needed`]).
    fn follow_bind(&mut self, bind: Option<SocketAddr>) {
        let Some(new) = bind else {
            self.former_binds.clear();
            self.last_bind = None;
            return;
        };
        let needed = self
            .config
            .as_ref()
            .map(Config::ports_needed)
            .unwrap_or_default();
        if let Some(old) = self.last_bind
            && old.port() != new.port()
        {
            self.former_binds.retain(|(a, _)| *a != old);
            self.former_binds.push((old, Instant::now()));
            if self.former_binds.len() > MAX_FORMER {
                self.former_binds.remove(0);
            }
            let rest = if needed.contains(&old.port()) {
                "closes at once (this site needs it itself)"
            } else {
                "answers until every peer uses the new one"
            };
            self.events.info(format!(
                "The control port of this site is {} now; the old one ({}) {rest}",
                new.port(),
                old.port()
            ));
        }
        // Those of the run before this one: a client that was off all along
        // looks for this site there.
        if let Some(before) = self.former_before.take() {
            let at = |port| (SocketAddr::new(new.ip(), port), Instant::now());
            self.former_binds.extend(before.iter().copied().map(at));
            self.former_kept = before;
        }
        // Never on a port this site needs now (an address change keeps the
        // port): its tunnels do not come up where the daemon listens.
        self.former_binds
            .retain(|(a, _)| !needed.contains(&a.port()));
        self.last_bind = Some(new);
        self.keep_former();
    }

    /// Keeps the former control ports for the next start.
    fn keep_former(&mut self) {
        let now: BTreeSet<u16> = self.former_binds.iter().map(|(a, _)| a.port()).collect();
        if now == self.former_kept {
            return;
        }
        let path = self.paths.former();
        match crate::former::save(&path, &now) {
            Ok(()) => self.former_kept = now,
            Err(e) => self.error_once(format!(
                "Cannot keep the former control ports for the next start in {}: {e:#}",
                path.display()
            )),
        }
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

    /// The files of a site a with a neighbour b, and its daemon.
    struct TestBox {
        dir: std::path::PathBuf,
        paths: Paths,
        shared: Shared,
        a: SiteId,
        b: SiteId,
    }

    impl Drop for TestBox {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    impl TestBox {
        fn new(name: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("wl-publish-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            let paths = Paths::new(dir.join("etc"), dir.join("state"));
            Self {
                dir,
                shared: Shared::for_tests(),
                a: paths.create_identity().unwrap().id(),
                b: Identity::from_secret([2; 32]).id(),
                paths,
            }
        }

        /// The configuration with a's control port at `port`, a server, or
        /// (`client`) a client of b.
        fn config(&self, port: u16, client: bool) -> Config {
            let (a, b) = (self.a, self.b);
            let server = if client {
                format!("server = \"{b}\"\n")
            } else {
                String::new()
            };
            let network = format!(
                "[network]\nvlans = \"10\"\nrevision = 5\n\n[site.a]\nid = \"{a}\"\naddress = \"192.0.2.1\"\ncontrol_port = {port}\n{server}\n[site.b]\nid = \"{b}\"\naddress = \"192.0.2.2\"\n"
            );
            match config::load(&network, "self = \"a\"\ntrunk = \"eth1\"\n").map(|o| o.loaded) {
                Ok(Loaded::Configured(cfg)) => cfg,
                other => panic!("not a configuration: {other:?}"),
            }
        }

        /// The daemon starts with `cfg`.
        fn start(&self, cfg: &Config) -> Controller {
            self.paths.write_files(cfg).unwrap();
            let (mut ctl, ..) = Controller::new(
                api::DEFAULT_NETWORK.into(),
                topology::DEFAULT_TAG,
                self.paths.clone(),
                &self.shared,
            );
            ctl.startup();
            ctl
        }
    }

    /// The interface announced for tuning comes from the same route as
    /// the tunnel. A client's public IPv4 address can be its NAT's. Only
    /// IPv6 selects a source, following the client to a new prefix.
    #[tokio::test]
    async fn the_transport_route_uses_the_source_of_the_tunnel() {
        let this = TestBox::new("transport-route");
        let cfg = this.config(51821, true);
        let mut ctl = this.start(&cfg);
        let own = cfg.self_site().unwrap().address;
        let peer = cfg.network.site(this.b).unwrap().address;
        // The kernel has no route from the address on the NAT.
        let now = Instant::now();
        *ctl.routes_cache.get_mut().unwrap() = BTreeMap::from([
            ((peer, Some(own)), (now, None)),
            ((peer, None), (now, Some(2))),
        ]);
        let via = |index| BTreeMap::from([(index, vec![this.b])]);
        assert_eq!(ctl.tunnel_interfaces().await, via(2));

        let own = "2001:db8::1".parse().unwrap();
        let peer = "2001:db8::2".parse().unwrap();
        let moved = "2001:db8:1::1".parse().unwrap();
        for site in &mut ctl.config.as_mut().unwrap().network.sites {
            site.address = if site.id == this.a { own } else { peer };
        }
        *ctl.routes_cache.get_mut().unwrap() = BTreeMap::from([
            ((peer, None), (now, None)),
            ((peer, Some(own)), (now, Some(3))),
            ((peer, Some(IpAddr::V6(moved))), (now, Some(4))),
        ]);
        assert_eq!(ctl.tunnel_interfaces().await, via(3));
        ctl.runtime.source6 = Some(moved);
        assert_eq!(ctl.tunnel_interfaces().await, via(4));
    }

    /// The former control ports of the probes.
    fn former(ctl: &Controller) -> Vec<u16> {
        let config = ctl.probe_config.borrow();
        config.former.iter().map(SocketAddr::port).collect()
    }

    /// The old control port answers until every neighbour uses the new one,
    /// over a start of the daemon too: a client that is off meanwhile finds
    /// the site there.
    #[tokio::test]
    async fn a_former_control_port_answers_over_a_start() {
        let this = TestBox::new("former");
        let mut ctl = this.start(&this.config(51821, false));
        assert!(former(&ctl).is_empty());
        ctl.set_config(Some(this.config(51841, false)));
        assert_eq!(former(&ctl), [51821]);
        drop(ctl);
        let mut ctl = this.start(&this.config(51841, false));
        assert_eq!(former(&ctl), [51821]);

        // b has followed: it closes, and the next start leaves it so.
        ctl.probes
            .write()
            .unwrap()
            .entry(this.b)
            .or_default()
            .requested_at = Some(std::time::Instant::now());
        ctl.retire_former_binds();
        assert!(former(&ctl).is_empty());
        drop(ctl);
        let mut ctl = this.start(&this.config(51841, false));
        assert!(former(&ctl).is_empty());

        // A port the site needs now is never kept (moved back before the
        // start, or near it).
        ctl.set_config(Some(this.config(51821, false)));
        assert_eq!(former(&ctl), [51841]);
        drop(ctl);
        for port in [51841, 51840] {
            let ctl = this.start(&this.config(port, false));
            assert!(former(&ctl).is_empty(), "{port}");
            drop(ctl);
            crate::former::save(&this.paths.former(), &BTreeSet::from([51841_u16])).unwrap();
        }
    }

    /// The order of the packets to a peer is measured from when it says that
    /// it takes bundles, a while after the start, and no longer than it
    /// does; nothing else has to change for it.
    #[tokio::test]
    async fn the_order_is_measured_once_the_peer_takes_bundles() {
        let this = TestBox::new("order");
        let mut cfg = this.config(51821, false);
        cfg.network.set_tunnel_encrypted(this.a, this.b, true);
        let mut ctl = this.start(&cfg);
        let measured = |ctl: &Controller| ctl.probe_config.borrow().order.contains_key(&this.b);
        assert!(!measured(&ctl));
        for bundles in [true, false, true] {
            let peer = this.b;
            let takes = crate::probe::Takes {
                bundles,
                ..crate::probe::Takes::default()
            };
            ctl.handle(Input::Probe(ProbeEvent::Takes { peer, takes }))
                .await;
            assert_eq!(measured(&ctl), bundles);
        }
    }

    /// The size up to which the packets to a peer arrive in order is in use
    /// from the start on, as the run before found it, until this one finds
    /// another.
    #[tokio::test]
    async fn the_size_that_keeps_the_order_outlives_a_start() {
        let this = TestBox::new("sizes");
        let mut cfg = this.config(51821, false);
        cfg.network.set_tunnel_encrypted(this.a, this.b, true);
        let peer = this.b;
        let sizes = |ctl: &Controller| ctl.runtime.in_order.clone();
        let mut ctl = this.start(&cfg);
        assert!(sizes(&ctl).is_empty());
        for (kept, size) in [
            (probe::Kept::UpTo(1452), Some(1452)),
            (probe::Kept::UpTo(1436), Some(1436)),
            (probe::Kept::All, None),
            (probe::Kept::UpTo(1452), Some(1452)),
            (probe::Kept::None, None),
        ] {
            ctl.handle(Input::Probe(ProbeEvent::Order { peer, kept }))
                .await;
            let now: BTreeMap<SiteId, u16> = size.map(|n| (peer, n)).into_iter().collect();
            assert_eq!(sizes(&ctl), now, "{kept:?}");
            drop(ctl);
            ctl = this.start(&cfg);
            assert_eq!(sizes(&ctl), now, "{kept:?} after a start");
        }
        assert!(!this.paths.packet_order().exists());
    }

    /// A client asks its silent server at the other ports where it may be:
    /// those of its entry too, once it said it uses others. No other site
    /// does.
    #[tokio::test]
    async fn a_client_knows_where_else_its_server_may_be() {
        let this = TestBox::new("elsewhere");
        let ctl = this.start(&this.config(51821, false));
        assert!(ctl.probe_config.borrow().elsewhere.is_empty());
        drop(ctl);
        let mut ctl = this.start(&this.config(51821, true));
        let elsewhere = |ctl: &Controller| ctl.probe_config.borrow().elsewhere.clone();
        let near = elsewhere(&ctl);
        assert!(near[&this.b].contains(&51818), "{near:?}");
        assert!(!near[&this.b].contains(&51821), "{near:?}");
        ctl.runtime.peer_ports.insert(this.b, (52821, 52822));
        ctl.publish();
        assert!(elsewhere(&ctl)[&this.b].contains(&51821));
    }

    /// A client whose server moves its control port twice before the client
    /// has fetched the network with the first move, and takes the second one
    /// back: it looks for the server where that was in between too, which
    /// its network never said, and no other port gives away.
    #[tokio::test]
    async fn a_client_looks_for_its_server_where_it_was_in_between() {
        let this = TestBox::new("between");
        let mut ctl = this.start(&this.config(51821, true));
        for control in [51841, 51861] {
            let tunnel = control + 1;
            ctl.peer_ports(this.b, wire::Ports { control, tunnel })
                .await;
        }
        let asked = |ctl: &Controller| {
            let config = ctl.probe_config.borrow();
            let mut ports = config.elsewhere[&this.b].clone();
            ports.insert(config.peers[&this.b].port());
            ports
        };
        let known = |ports: &BTreeSet<u16>| [51821, 51841, 51861].iter().all(|p| ports.contains(p));
        let ports = asked(&ctl);
        assert!(known(&ports), "{ports:?}");
        // Over a start of the daemon too: the network says nothing of them.
        drop(ctl);
        let ctl = this.start(&this.config(51821, true));
        let ports = asked(&ctl);
        assert!(known(&ports), "{ports:?}");
        // Only as a client.
        drop(ctl);
        assert!(this.paths.server_ports().exists());
        drop(this.start(&this.config(51821, false)));
        assert!(!this.paths.server_ports().exists());
    }

    /// A fetch that failed is tried again soon, less and less often where
    /// the server stays away, and at once where it uses another port; what
    /// could not be applied here waits as long as before.
    #[tokio::test]
    async fn a_failed_fetch_is_tried_again_soon() {
        let this = TestBox::new("fetch");
        let mut ctl = this.start(&this.config(51821, true));
        let mut pauses = Vec::new();
        for _ in 0..7 {
            let refused = Err("Connection refused".to_string());
            ctl.fetched(this.b, FetchMode::Replace, refused).await;
            let pause = ctl.sync.fetch_backoff[&this.b] - Instant::now();
            pauses.push(pause.as_secs_f64().round());
        }
        assert_eq!(pauses, [2.0, 4.0, 8.0, 16.0, 30.0, 30.0, 30.0]);
        let ports = |control| wire::Ports {
            control,
            tunnel: control + 1,
        };
        ctl.peer_ports(this.b, ports(51841)).await;
        assert!(!ctl.sync.fetch_backoff.contains_key(&this.b));
        let later = Instant::now() + Duration::from_secs(60);
        ctl.sync.fetch_backoff.insert(this.b, later);
        ctl.peer_ports(this.b, ports(51861)).await;
        assert_eq!(ctl.sync.fetch_backoff.get(&this.b), Some(&later));
    }

    /// The change of a client that is longer than its uplink takes is not
    /// sent every few seconds, each time with a warning: said once, and
    /// tried again after a minute.
    #[tokio::test]
    async fn a_push_longer_than_the_uplink_takes_is_said_once() {
        let this = TestBox::new("push");
        let mut ctl = this.start(&this.config(51821, true));
        let mut cfg = ctl.confirmed.clone().unwrap();
        let with = "[network]\nvlans = \"10\"\n\n[site.c]\naddress = \"192.0.2.3\"\nforward = [{ vlan = 10, proto = \"tcp\", port = 80, to = \"10.0.0.9\" }]\n";
        let forward =
            config::parse_network(with).unwrap().network.unwrap().sites[0].forward[0].clone();
        cfg.network.sites[0].forward = vec![forward; 20000];
        assert!(render_network(&cfg.network).len() as u64 > MAX_SIZE);
        ctl.confirmed = Some(cfg.clone());
        let fingerprint = config::fingerprint(&cfg.network);
        for _ in 0..3 {
            ctl.push_to(this.b, &fingerprint);
            assert!(!ctl.pushing);
        }
        let (events, _) = ctl.events.subscribe();
        let warned = events
            .iter()
            .filter(|e| e.message.starts_with("Cannot send the changes"));
        assert_eq!(warned.count(), 1);
        assert!(ctl.sync.push_retry_at > Instant::now() + Duration::from_secs(50));
    }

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
            let names = "# wanderlan: name x\n";
            assert_eq!(
                cache.keep(network, ancestry, &records, names, 0),
                Version::of(network)
            );
            let own = with_base(render_network(network), ancestry);
            assert_eq!(cache.own, format!("{names}{own}"));
            let base = ancestry.child(&config::fingerprint(network), network.revision);
            let gone = SiteId::provisional("gone");
            for site in network.sites.iter().map(|s| s.id).chain([gone]) {
                let v = view::view_for(network, site);
                let text = with_base(render_network(&v), &base);
                let fresh = (Version::of(&v), format!("{names}{text}"));
                assert_eq!(*cache.view(network, site), fresh);
                assert_eq!(*cache.view(network, site), fresh, "kept");
            }
        }
    }
}
