//! The running configuration and the draft the user edits.
//!
//! All edits go into a [`Draft`], a copy of the running configuration. The
//! draft is validated after every change with the same rules the daemon
//! uses; the diagnostics carry [`FieldPath`]s so the views can mark the
//! offending rows and fields.

use wanderlan_core::api::ConfigTexts;
use wanderlan_core::config::{
    Diagnostic, FieldPath, LaneKey, Local, LocalVid, LossBudget, Network, RelayQueue, Severity,
    Site, TunnelPin, TunnelVlans, VlanMap, VlanSet, parse_local, parse_network, render_local,
    render_network, validate,
};
use wanderlan_core::identity::SiteId;
use wanderlan_core::{rename, topology};

use super::diff::{self, DiffKind, DiffLine};

/// The configuration the daemon runs, as returned by `get_config`.
#[derive(Debug, Clone, PartialEq)]
pub struct Running {
    /// True if the site has a configuration.
    pub configured: bool,
    /// Network revision.
    pub revision: u64,
    /// Network fingerprint.
    pub fingerprint: String,
    /// The network, if there is one.
    pub network: Option<Network>,
    /// The local settings.
    pub local: Local,
}

impl Running {
    /// Parses the texts sent by the daemon.
    pub fn parse(texts: &ConfigTexts) -> Result<Self, String> {
        let first = |file: &str, diags: Vec<Diagnostic>| {
            let detail = diags
                .first()
                .map_or_else(|| "unknown error".to_string(), ToString::to_string);
            format!("cannot read the running {file}: {detail}")
        };
        let network = if texts.network.trim().is_empty() {
            None
        } else {
            parse_network(&texts.network)
                .map_err(|d| first("network.toml", d))?
                .network
        };
        let local = parse_local(&texts.local, network.as_ref())
            .map_err(|d| first("local.toml", d))?
            .local;
        Ok(Self {
            configured: texts.configured,
            revision: texts.revision,
            fingerprint: texts.fingerprint.clone(),
            network,
            local,
        })
    }

    /// Canonical `network.toml` (empty if there is no network).
    pub fn network_text(&self) -> String {
        self.network
            .as_ref()
            .map(render_network)
            .unwrap_or_default()
    }

    /// Canonical `local.toml`.
    pub fn local_text(&self) -> String {
        render_local(&self.local, self.network.as_ref())
    }
}

/// The configuration being edited.
#[derive(Debug, Clone, PartialEq)]
pub struct Draft {
    /// Revision of the running configuration the draft was copied from.
    pub base_revision: u64,
    /// The edited network.
    pub network: Network,
    /// The edited local settings.
    pub local: Local,
    /// Result of validating `network` and `local`.
    pub diagnostics: Vec<Diagnostic>,
    /// The network the draft was copied from (what its edits are against).
    pub base: Option<Box<Network>>,
    /// The `local.toml` the draft was copied from.
    pub base_local: Option<Box<Local>>,
}

/// What happened to edits of a draft that moved onto a configuration that
/// changed meanwhile ([`Draft::rebase_onto`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Rebased {
    /// What both changed: the draft's edit wins.
    pub both: Vec<String>,
    /// The sites removed elsewhere that the draft had edits of: those
    /// edits are gone.
    pub removed: Vec<String>,
    /// The new sites of the draft whose server was removed elsewhere: now
    /// clients of this site, as a new site is where none is chosen.
    pub moved: Vec<String>,
}

impl Draft {
    /// Creates a draft and validates it.
    pub fn new(base_revision: u64, network: Network, local: Local) -> Self {
        let mut draft = Self {
            base_revision,
            network,
            local,
            diagnostics: Vec::new(),
            base: None,
            base_local: None,
        };
        draft.revalidate();
        draft
    }

    /// A draft of the running configuration, if it has a network.
    pub fn from_running(running: &Running) -> Option<Self> {
        running.network.clone().map(|network| {
            let mut draft = Self::new(running.revision, network.clone(), running.local.clone());
            draft.base = Some(Box::new(network));
            draft.base_local = Some(Box::new(running.local.clone()));
            draft
        })
    }

    /// Moves the edits of the draft onto `running`, which changed while the
    /// draft was edited (a sync, another session): per network setting,
    /// site, mapping, tunnel limit and encrypted pair of servers, what the
    /// draft changed wins, the rest is what runs now. A site removed
    /// elsewhere stays removed: what the draft changed of it goes. Returns
    /// what both changed, and the sites whose edits went.
    pub fn rebase_onto(&mut self, running: &Running) -> Rebased {
        let (Some(mut base), Some(now)) = (self.base.as_deref().cloned(), running.network.clone())
        else {
            self.rebase(running);
            return Rebased::default();
        };
        // A site with another identity now (it got its own, its box was
        // reset and joined again, or it has none yet and goes by its name,
        // which is another one now) is not a removed one: its edits follow
        // it.
        for (old, new) in rename::rekeys(&base, &now) {
            let renamed = now
                .site(new)
                .map(|s| s.name.clone())
                .filter(|name| base.site(old).is_some_and(|s| s.name != *name));
            for network in [&mut base, &mut self.network] {
                if let (Some(name), Some(site)) = (&renamed, network.site_mut(old)) {
                    site.name.clone_from(name);
                }
                network.rekey(old, new);
            }
            self.local.rekey(old, new);
            if let Some(local) = &mut self.base_local {
                local.rekey(old, new);
            }
        }
        let mine = &self.network;
        let mut both = Vec::new();
        let mut moved = Vec::new();
        let gone = |id: SiteId| base.site(id).is_some() && now.site(id).is_none();
        let removed = base
            .sites
            .iter()
            .filter(|s| gone(s.id) && edits(&base, mine, s.id))
            .map(|s| base.label(s.id))
            .collect();
        macro_rules! setting {
            ($field:ident, $label:expr) => {
                if mine.$field == base.$field {
                    now.$field.clone()
                } else {
                    if now.$field != base.$field && now.$field != mine.$field {
                        both.push($label.to_string());
                    }
                    mine.$field.clone()
                }
            };
        }
        // (Every field by its name: a new one does not build until it is
        // merged.)
        let mut merged = Network {
            revision: now.revision,
            vlans: setting!(vlans, "the VLANs of the network"),
            control_port: setting!(control_port, "the control port"),
            tunnel_port: setting!(tunnel_port, "the tunnel port"),
            mtu_probe_interval: setting!(mtu_probe_interval, "the path MTU check"),
            commit_timeout: setting!(commit_timeout, "the commit timeout"),
            mss: setting!(mss, "the TCP MSS"),
            // Merged below, entry by entry.
            sites: now.sites.clone(),
            maps: now.maps.clone(),
            tunnels: now.tunnels.clone(),
            encrypted: now.encrypted.clone(),
        };
        merged.sites = now
            .sites
            .iter()
            .filter_map(|n| match (base.site(n.id), mine.site(n.id)) {
                (Some(b), Some(d)) if d != b => {
                    // (Without the ports: they are taken as they run.)
                    let differs = |x: &Site, y: &Site| {
                        Site {
                            ports: y.ports,
                            ..x.clone()
                        } != *y
                    };
                    if differs(n, b) && differs(n, d) {
                        both.push(format!("site {}", now.label(n.id)));
                    }
                    // The ports of another site are its own, and this site's
                    // are applied at once, never kept in the draft: always
                    // as they run now.
                    let mut site = d.clone();
                    site.ports = n.ports;
                    // Its server was removed elsewhere: where it is now.
                    if site.uplink.is_some_and(gone) {
                        site.uplink = n.uplink;
                        site.encrypted = n.encrypted;
                    }
                    Some(site)
                }
                // Removed in the draft.
                (Some(_), None) => None,
                _ => Some(n.clone()),
            })
            .collect();
        for site in &mine.sites {
            if base.site(site.id).is_none() && merged.site(site.id).is_none() {
                let mut site = site.clone();
                // Its server was removed elsewhere: plugged in here, as a
                // new site is where none is chosen.
                let me = self.local.self_id.filter(|me| now.site(*me).is_some());
                if site.uplink.is_some_and(gone) && me.is_some() {
                    site.uplink = me;
                    moved.push(site.name.clone());
                }
                merged.sites.push(site);
            }
        }
        merged
            .maps
            .retain(|m| !(base.maps.contains(m) && !mine.maps.contains(m)));
        for map in &mine.maps {
            if !base.maps.contains(map) && !merged.maps.contains(map) {
                merged.maps.push(map.clone());
            }
        }
        for t in &base.tunnels {
            let [a, b] = t.sites;
            if mine.tunnel_limit(a, b).is_none() {
                merged.set_tunnel_limit(a, b, None);
            }
        }
        for t in &mine.tunnels {
            let [a, b] = t.sites;
            if base.tunnel_limit(a, b) != Some(&t.vlans) {
                merged.set_tunnel_limit(a, b, Some(t.vlans.clone()));
            }
        }
        merged
            .encrypted
            .retain(|p| !(base.encrypted.contains(p) && !mine.encrypted.contains(p)));
        for pair in &mine.encrypted {
            if !base.encrypted.contains(pair) && !merged.encrypted.contains(pair) {
                merged.encrypted.push(*pair);
            }
        }
        // Nothing of a site that is gone: not what was edited here of one
        // removed elsewhere, nor the other way round.
        let without: Vec<SiteId> = base
            .sites
            .iter()
            .map(|s| s.id)
            .filter(|id| merged.site(*id).is_none())
            .collect();
        merged.remove_sites(&without);
        self.network = merged;
        // local.toml the same way, setting by setting.
        if let Some(base_local) = self.base_local.as_deref().cloned() {
            let mine = self.local.clone();
            macro_rules! local_setting {
                ($field:ident) => {
                    if mine.$field == base_local.$field {
                        running.local.$field.clone()
                    } else {
                        mine.$field.clone()
                    }
                };
            }
            self.local = Local {
                // (Applied at once, never kept in the draft.)
                bridge: running.local.bridge.clone(),
                self_id: local_setting!(self_id),
                trunk: local_setting!(trunk),
                tunnel_trunks: local_setting!(tunnel_trunks),
                tunnel_modes: local_setting!(tunnel_modes),
                loss_budgets: local_setting!(loss_budgets),
                relay_queues: local_setting!(relay_queues),
                split_sizes: local_setting!(split_sizes),
                shapes: local_setting!(shapes),
                box_lanes: local_setting!(box_lanes),
                lanes: local_setting!(lanes),
                lane_settings: local_setting!(lane_settings),
                tunnel_lane_settings: local_setting!(tunnel_lane_settings),
                tunnel_addresses: local_setting!(tunnel_addresses),
                commit_timeout: local_setting!(commit_timeout),
                mtu_probe_interval: local_setting!(mtu_probe_interval),
                mss: local_setting!(mss),
                rps_transport: local_setting!(rps_transport),
                rps_trunk: local_setting!(rps_trunk),
                rps_tunnel: local_setting!(rps_tunnel),
                skip_conntrack: local_setting!(skip_conntrack),
                fragments: local_setting!(fragments),
                shape: local_setting!(shape),
                breakout_fastpath: local_setting!(breakout_fastpath),
                breakout_check_mode: local_setting!(breakout_check_mode),
                breakout_check_outage: local_setting!(breakout_check_outage),
                breakout_keep: local_setting!(breakout_keep),
                fast_stop: local_setting!(fast_stop),
                spanning_tree: local_setting!(spanning_tree),
                tcp_congestion: local_setting!(tcp_congestion),
                storm: local_setting!(storm),
                storm_vlans: local_setting!(storm_vlans),
                loop_guard: local_setting!(loop_guard),
                loop_guard_return: local_setting!(loop_guard_return),
                user_guard: local_setting!(user_guard),
                pmtu_guard: local_setting!(pmtu_guard),
                relay_share: local_setting!(relay_share),
                relay_mac_check: local_setting!(relay_mac_check),
                relay_fresh_start: local_setting!(relay_fresh_start),
                ask_public_address: local_setting!(ask_public_address),
                priority: local_setting!(priority),
                interfaces: local_setting!(interfaces),
                tunnel_interfaces: local_setting!(tunnel_interfaces),
            };
        }
        self.rebase(running);
        Rebased {
            both,
            removed,
            moved,
        }
    }

    /// Validates the draft again after a change.
    pub fn revalidate(&mut self) {
        self.diagnostics = validate(&self.network, Some(&self.local));
    }

    /// Bases the draft on `running` (a change of it came back after a
    /// rollback, for example).
    pub fn rebase(&mut self, running: &Running) {
        self.base_revision = running.revision;
        self.base = running.network.clone().map(Box::new);
        self.base_local = Some(Box::new(running.local.clone()));
        self.revalidate();
    }

    /// True if the draft differs from the running configuration (the
    /// revision counter is ignored).
    pub fn differs_from(&self, running: &Running) -> bool {
        match &running.network {
            None => true,
            Some(network) => !same_network(&self.network, network) || self.local != running.local,
        }
    }

    /// Canonical `network.toml` of the draft.
    pub fn network_text(&self) -> String {
        render_network(&self.network)
    }

    /// Canonical `local.toml` of the draft.
    pub fn local_text(&self) -> String {
        render_local(&self.local, Some(&self.network))
    }

    /// Number of errors.
    pub fn errors(&self) -> usize {
        self.diagnostics.iter().filter(|d| d.is_error()).count()
    }

    /// Diagnostics exactly at `path`.
    pub fn at<'a>(&'a self, path: &'a FieldPath) -> impl Iterator<Item = &'a Diagnostic> + 'a {
        self.diagnostics.iter().filter(move |d| d.path == *path)
    }

    /// Diagnostics at `path` or below it (`site[1]` covers `site[1].hub`).
    pub fn within<'a>(&'a self, path: &'a FieldPath) -> impl Iterator<Item = &'a Diagnostic> + 'a {
        self.diagnostics
            .iter()
            .filter(move |d| is_within(&d.path, path))
    }

    /// The worst severity at or below `path`.
    pub fn worst_within(&self, path: &FieldPath) -> Option<Severity> {
        worst(self.within(path))
    }

    /// The worst severity exactly at `path`.
    pub fn worst_at(&self, path: &FieldPath) -> Option<Severity> {
        worst(self.at(path))
    }

    /// Removes a site together with its VLAN mappings and the limits and
    /// encryption of its tunnels.
    pub fn remove_site(&mut self, index: usize) -> Option<Site> {
        let site = self.network.sites.get(index)?.clone();
        self.network.remove_sites(&[site.id]);
        self.revalidate();
        Some(site)
    }

    /// Removes a VLAN mapping.
    pub fn remove_map(&mut self, index: usize) -> bool {
        if index >= self.network.maps.len() {
            return false;
        }
        self.network.maps.remove(index);
        self.revalidate();
        true
    }

    /// Renames the site `id` to `new`. Everything refers to it by its
    /// identity; a site known by its name (no identity of its own yet) gets
    /// the provisional identity of its new name, everywhere.
    pub fn rename_site(&mut self, id: SiteId, new: &str) {
        let provisional = self.network.site(id).is_some_and(|s| !s.has_identity());
        self.network.rename_site(id, new);
        if provisional {
            self.local.rekey(id, SiteId::provisional(new));
        }
    }

    /// How many things the draft changes against `running`: settings,
    /// sites, mappings, tunnel limits, encrypted tunnels between servers and
    /// local settings (an edited mapping or limit counts once).
    pub fn changes(&self, running: Option<&Running>) -> usize {
        let Some(before) = running.and_then(|r| r.network.as_ref()) else {
            return 0;
        };
        let new = &self.network;
        // A site of an older version renamed is one change of its site,
        // though its provisional identity changes.
        let (base, _) = wanderlan_core::rename::rekeyed(before, new);
        let old = &base;
        let settings = [
            old.vlans != new.vlans,
            old.control_port != new.control_port,
            old.tunnel_port != new.tunnel_port,
            old.mtu_probe_interval != new.mtu_probe_interval,
            old.mss != new.mss,
            old.commit_timeout != new.commit_timeout,
        ]
        .iter()
        .filter(|c| **c)
        .count();
        // A site of an older version renamed got another (provisional)
        // identity: still one change.
        let sites = new
            .sites
            .iter()
            .filter(|s| {
                old.site(s.id) != Some(*s)
                    || (before.site(s.id).is_none() && old.site(s.id).is_some())
            })
            .count()
            + old
                .sites
                .iter()
                .filter(|s| new.site(s.id).is_none())
                .count();
        let added = new.maps.iter().filter(|m| !old.maps.contains(m)).count();
        let removed = old.maps.iter().filter(|m| !new.maps.contains(m)).count();
        let maps = added.max(removed);
        let limits = old
            .tunnels
            .iter()
            .chain(new.tunnels.iter())
            .map(|t| t.sites)
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .filter(|[a, b]| old.tunnel_limit(*a, *b) != new.tunnel_limit(*a, *b))
            .count();
        let pairs = old
            .encrypted
            .iter()
            .filter(|p| !new.encrypted.contains(p))
            .chain(new.encrypted.iter().filter(|p| !old.encrypted.contains(p)))
            .count();
        let old_local = running.map(|r| &r.local);
        let local = old_local.map_or(0, |l| {
            usize::from(l.self_id != self.local.self_id)
                + usize::from(l.trunk != self.local.trunk)
                + usize::from(l.commit_timeout != self.local.commit_timeout)
                + usize::from(l.mtu_probe_interval != self.local.mtu_probe_interval)
                + usize::from(l.mss != self.local.mss)
                + usize::from(l.rps_transport != self.local.rps_transport)
                + usize::from(l.rps_trunk != self.local.rps_trunk)
                + usize::from(l.rps_tunnel != self.local.rps_tunnel)
                + usize::from(l.skip_conntrack != self.local.skip_conntrack)
                + usize::from(l.fragments != self.local.fragments)
                + usize::from(l.shape != self.local.shape)
                + usize::from(l.breakout_fastpath != self.local.breakout_fastpath)
                + usize::from(l.breakout_check_mode != self.local.breakout_check_mode)
                + usize::from(l.breakout_check_outage != self.local.breakout_check_outage)
                + usize::from(l.breakout_keep != self.local.breakout_keep)
                + usize::from(l.fast_stop != self.local.fast_stop)
                + usize::from(l.spanning_tree != self.local.spanning_tree)
                + usize::from(l.tcp_congestion != self.local.tcp_congestion)
                + usize::from(l.storm != self.local.storm)
                + usize::from(l.storm_vlans != self.local.storm_vlans)
                + usize::from(l.loop_guard != self.local.loop_guard)
                + usize::from(l.loop_guard_return != self.local.loop_guard_return)
                + usize::from(l.user_guard != self.local.user_guard)
                + usize::from(l.pmtu_guard != self.local.pmtu_guard)
                + usize::from(l.relay_share != self.local.relay_share)
                + usize::from(l.relay_mac_check != self.local.relay_mac_check)
                + usize::from(l.relay_fresh_start != self.local.relay_fresh_start)
                + usize::from(l.ask_public_address != self.local.ask_public_address)
                + usize::from(l.priority != self.local.priority)
                + usize::from(l.box_lanes != self.local.box_lanes)
                + LaneKey::ALL
                    .iter()
                    .filter(|k| l.lane_settings.get(**k) != self.local.lane_settings.get(**k))
                    .count()
                + l.tunnel_trunks
                    .keys()
                    .chain(self.local.tunnel_trunks.keys())
                    .collect::<std::collections::BTreeSet<_>>()
                    .into_iter()
                    .filter(|k| l.tunnel_trunks.get(*k) != self.local.tunnel_trunks.get(*k))
                    .count()
                + l.tunnel_modes
                    .keys()
                    .chain(self.local.tunnel_modes.keys())
                    .collect::<std::collections::BTreeSet<_>>()
                    .into_iter()
                    .filter(|k| l.tunnel_modes.get(*k) != self.local.tunnel_modes.get(*k))
                    .count()
                + l.loss_budgets
                    .keys()
                    .chain(self.local.loss_budgets.keys())
                    .collect::<std::collections::BTreeSet<_>>()
                    .into_iter()
                    .filter(|k| l.loss_budget(**k) != self.local.loss_budget(**k))
                    .count()
                + l.relay_queues
                    .keys()
                    .chain(self.local.relay_queues.keys())
                    .collect::<std::collections::BTreeSet<_>>()
                    .into_iter()
                    .filter(|k| l.relay_queue(**k) != self.local.relay_queue(**k))
                    .count()
                + l.split_sizes
                    .keys()
                    .chain(self.local.split_sizes.keys())
                    .collect::<std::collections::BTreeSet<_>>()
                    .into_iter()
                    .filter(|k| l.split_size(**k) != self.local.split_size(**k))
                    .count()
                + l.shapes
                    .keys()
                    .chain(self.local.shapes.keys())
                    .collect::<std::collections::BTreeSet<_>>()
                    .into_iter()
                    .filter(|k| l.shapes.get(*k) != self.local.shapes.get(*k))
                    .count()
                + l.lanes
                    .keys()
                    .chain(self.local.lanes.keys())
                    .collect::<std::collections::BTreeSet<_>>()
                    .into_iter()
                    .filter(|k| l.lanes.get(*k) != self.local.lanes.get(*k))
                    .count()
                + l.tunnel_lane_settings
                    .keys()
                    .chain(self.local.tunnel_lane_settings.keys())
                    .collect::<std::collections::BTreeSet<_>>()
                    .into_iter()
                    .filter(|k| {
                        l.tunnel_lane_settings.get(*k) != self.local.tunnel_lane_settings.get(*k)
                    })
                    .count()
                + l.tunnel_addresses
                    .keys()
                    .chain(self.local.tunnel_addresses.keys())
                    .collect::<std::collections::BTreeSet<_>>()
                    .into_iter()
                    .filter(|k| l.tunnel_address(**k) != self.local.tunnel_address(**k))
                    .count()
                + l.box_interfaces()
                    .chain(self.local.box_interfaces())
                    .map(|(tunnel, vid, _)| (tunnel, vid))
                    .collect::<std::collections::BTreeSet<_>>()
                    .into_iter()
                    .filter(|(tunnel, vid)| {
                        l.box_interface(*tunnel, *vid) != self.local.box_interface(*tunnel, *vid)
                    })
                    .count()
        });
        settings + sites + maps + limits + pairs + local
    }

    /// The rows of the tunnel table: every tunnel of the network, then the
    /// limits of site pairs without a tunnel (so they can be removed).
    pub fn tunnel_rows(&self) -> Vec<TunnelRow> {
        let mut rows = self.tunnel_rows_by_id();
        // Shown by name: each pair and the rows.
        let network = &self.network;
        for row in &mut rows {
            let [a, b] = row.sites;
            if network.label(b) < network.label(a) {
                row.sites = [b, a];
            }
        }
        rows.sort_by_cached_key(|r| {
            (
                r.servers.is_none(),
                network.label(r.sites[0]),
                network.label(r.sites[1]),
            )
        });
        rows
    }

    fn tunnel_rows_by_id(&self) -> Vec<TunnelRow> {
        let network = &self.network;
        let mut rows: Vec<TunnelRow> = topology::edges(network)
            .into_iter()
            .map(|(a, b, servers)| TunnelRow {
                carries: topology::tunnel_vlans(network, a, b),
                limit: network.tunnel_limit(a, b).cloned(),
                entry: network.tunnels.iter().position(|t| t.is(a, b)),
                servers: Some(servers),
                encrypted: network.tunnel_encrypted(a, b),
                sites: [a, b],
            })
            .collect();
        for (i, tunnel) in network.tunnels.iter().enumerate() {
            if !rows.iter().any(|r| r.sites == tunnel.sites) {
                rows.push(TunnelRow {
                    sites: tunnel.sites,
                    servers: None,
                    carries: None,
                    limit: Some(tunnel.vlans.clone()),
                    entry: Some(i),
                    encrypted: false,
                });
            }
        }
        rows
    }

    /// The tunnels of this box the draft sets to `nat` or back to `auto`,
    /// to another loss budget, relay queue, shape or lanes, or to another address
    /// this box reaches the site at, against `running`, in words ("Tunnel
    /// to lab through NAT (this box)", "Loss budget of the tunnel to lab:
    /// 1 % (this box)", "Reach lab at 203.0.113.20 (this box)"), by name.
    pub fn tunnel_changes(&self, running: Option<&Running>) -> Vec<String> {
        let Some(before) = running.map(|r| &r.local) else {
            return Vec::new();
        };
        let modes = before
            .tunnel_modes
            .keys()
            .chain(self.local.tunnel_modes.keys())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .filter(|id| before.tunnel_pin(**id) != self.local.tunnel_pin(**id))
            .map(|id| {
                let name = self.network.label(*id);
                // (Inside WireGuard it is one flow whatever the mode.)
                let encrypted = self
                    .local
                    .self_id
                    .is_some_and(|me| self.network.tunnel_encrypted(me, *id));
                match (self.local.tunnel_pin(*id), encrypted) {
                    (TunnelPin::Nat, false) => format!("Tunnel to {name} through NAT (this box)"),
                    (TunnelPin::Nat, true) => {
                        format!("Tunnel to {name}: nat (this box; no effect while encrypted)")
                    }
                    (TunnelPin::Auto, _) => format!("Tunnel to {name} auto again (this box)"),
                }
            });
        let budgets = before
            .loss_budgets
            .keys()
            .chain(self.local.loss_budgets.keys())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .filter(|id| before.loss_budget(**id) != self.local.loss_budget(**id))
            .map(|id| {
                let name = self.network.label(*id);
                match self.local.loss_budget(*id) {
                    LossBudget::Auto => {
                        format!("Loss budget of the tunnel to {name} auto again (this box)")
                    }
                    budget => format!(
                        "Loss budget of the tunnel to {name}: {} (this box)",
                        budget.label()
                    ),
                }
            });
        let queues = before
            .relay_queues
            .keys()
            .chain(self.local.relay_queues.keys())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .filter(|id| before.relay_queue(**id) != self.local.relay_queue(**id))
            .map(|id| {
                let name = self.network.label(*id);
                match self.local.relay_queue(*id) {
                    RelayQueue::Auto => {
                        format!("Relay queue of the tunnel to {name} auto again (this box)")
                    }
                    RelayQueue::Off => format!(
                        "Relay queue of the tunnel to {name}: off, throughput first (this box)"
                    ),
                    RelayQueue::Ms(n) => format!(
                        "Relay queue of the tunnel to {name}: {n} ms, latency first (this box)"
                    ),
                }
            });
        let sizes = before
            .split_sizes
            .keys()
            .chain(self.local.split_sizes.keys())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .filter(|id| before.split_size(**id) != self.local.split_size(**id))
            .map(|id| {
                let name = self.network.label(*id);
                let size = self.local.split_size(*id).label();
                format!("Split size of the tunnel to {name}: {size} (this box)")
            });
        let shapes = before
            .shapes
            .keys()
            .chain(self.local.shapes.keys())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .filter(|id| before.shapes.get(*id) != self.local.shapes.get(*id))
            .map(|id| {
                let name = self.network.label(*id);
                match self.local.shapes.get(id) {
                    None => format!("Shape of the tunnel to {name} as the box again (this box)"),
                    Some(shape) => format!("Shape of the tunnel to {name}: {shape} (this box)"),
                }
            });
        let lanes = before
            .lanes
            .keys()
            .chain(self.local.lanes.keys())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .filter(|id| before.lanes.get(*id) != self.local.lanes.get(*id))
            .map(|id| {
                let name = self.network.label(*id);
                match self.local.lanes.get(id) {
                    None => format!("Lanes of the tunnel to {name} as the box (this box)"),
                    Some(None) => format!("Lanes of the tunnel to {name}: auto (this box)"),
                    Some(Some(n)) => format!("Lanes of the tunnel to {name}: {n} (this box)"),
                }
            });
        let lane_settings = before
            .tunnel_lane_settings
            .keys()
            .chain(self.local.tunnel_lane_settings.keys())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .filter(|id| {
                before.tunnel_lane_settings.get(*id) != self.local.tunnel_lane_settings.get(*id)
            })
            .map(|id| {
                let name = self.network.label(*id);
                match self.local.tunnel_lane_settings.get(id) {
                    None => {
                        format!("Auto lanes of the tunnel to {name} as the box again (this box)")
                    }
                    Some(set) => format!(
                        "Auto lanes of the tunnel to {name}: {} (this box)",
                        set.summary()
                    ),
                }
            });
        let addresses = before
            .tunnel_addresses
            .keys()
            .chain(self.local.tunnel_addresses.keys())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .filter(|id| before.tunnel_address(**id) != self.local.tunnel_address(**id))
            .map(|id| {
                let name = self.network.label(*id);
                match self.local.tunnel_address(*id) {
                    Some(at) => format!("Reach {name} at {at} (this box)"),
                    None => format!("Reach {name} at its address again (this box)"),
                }
            });
        let mut changes: Vec<String> = modes
            .chain(budgets)
            .chain(queues)
            .chain(sizes)
            .chain(shapes)
            .chain(lanes)
            .chain(lane_settings)
            .chain(addresses)
            .collect();
        changes.sort();
        changes
    }

    /// Diff of the draft against the running configuration, below what
    /// it changes in the tunnels of this box.
    pub fn diff(&self, running: Option<&Running>) -> Vec<DiffLine> {
        let (old_network, old_local) = running
            .map(|r| (r.network_text(), r.local_text()))
            .unwrap_or_default();
        let old = running.and_then(|r| r.network.as_ref());
        let names = |id: &str| {
            [Some(&self.network), old]
                .into_iter()
                .flatten()
                .find_map(|n| {
                    n.sites
                        .iter()
                        .find(|s| s.id.to_string() == id)
                        .map(|s| n.label(s.id))
                })
        };
        let mut lines: Vec<DiffLine> = self
            .tunnel_changes(running)
            .into_iter()
            .map(|text| DiffLine {
                kind: DiffKind::Header,
                text,
            })
            .collect();
        if !lines.is_empty() {
            lines.push(DiffLine {
                kind: DiffKind::Note,
                text: String::new(),
            });
        }
        lines.extend(diff::config_diff(
            (&old_network, &old_local),
            (&self.network_text(), &self.local_text()),
            ("running", "draft"),
            &names,
        ));
        lines
    }
}

/// One row of the tunnel table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelRow {
    /// The two sites, the smaller name first.
    pub sites: [SiteId; 2],
    /// Between two servers; `None` if there is no tunnel (only a limit).
    pub servers: Option<bool>,
    /// What the tunnel carries; `None` if there is no tunnel.
    pub carries: Option<VlanSet>,
    /// Its own limit, if it has one.
    pub limit: Option<VlanSet>,
    /// Index of the limit in `network.tunnels`.
    pub entry: Option<usize>,
    /// The tunnel runs through WireGuard.
    pub encrypted: bool,
}

/// True if `path` is `parent` or lies below it.
pub fn is_within(path: &FieldPath, parent: &FieldPath) -> bool {
    let (p, q) = (path.as_str(), parent.as_str());
    p == q || p.strip_prefix(q).is_some_and(|rest| rest.starts_with('.'))
}

fn worst<'a>(diags: impl Iterator<Item = &'a Diagnostic>) -> Option<Severity> {
    let mut found = None;
    for d in diags {
        if d.is_error() {
            return Some(Severity::Error);
        }
        found = Some(Severity::Warning);
    }
    found
}

/// True if the draft `mine` changed something of site `id` of `base`, which
/// it still has: the site (but its ports, see [`Draft::rebase_onto`]), its
/// mappings, the limits or the encryption of its tunnels, or what is plugged
/// into it.
fn edits(base: &Network, mine: &Network, id: SiteId) -> bool {
    let (Some(old), Some(new)) = (base.site(id), mine.site(id)) else {
        return false;
    };
    fn differ<T: PartialEq>(a: &[T], b: &[T]) -> bool {
        a.len() != b.len() || a.iter().any(|x| !b.contains(x))
    }
    let maps = |n: &Network| -> Vec<VlanMap> {
        let of = n.maps.iter().filter(|m| m.site == id);
        of.cloned().collect()
    };
    // (Those to a site that the draft removed went with that one.)
    let tunnel =
        |sites: &[SiteId; 2]| sites.contains(&id) && sites.iter().all(|s| mine.site(*s).is_some());
    let limits = |n: &Network| -> Vec<TunnelVlans> {
        let of = n.tunnels.iter().filter(|t| tunnel(&t.sites));
        of.cloned().collect()
    };
    let encrypted = |n: &Network| -> Vec<[SiteId; 2]> {
        let of = n.encrypted.iter().filter(|p| tunnel(p));
        of.copied().collect()
    };
    let plugged_in = mine
        .sites
        .iter()
        .any(|s| s.uplink == Some(id) && base.site(s.id).is_none_or(|b| b.uplink != Some(id)));
    Site {
        ports: old.ports,
        ..new.clone()
    } != *old
        || differ(&maps(base), &maps(mine))
        || differ(&limits(base), &limits(mine))
        || differ(&encrypted(base), &encrypted(mine))
        || plugged_in
}

/// Compares two networks ignoring the revision counter and the order of
/// the mappings, tunnel limits and encrypted pairs (the daemon may return
/// them in another).
pub fn same_network(a: &Network, b: &Network) -> bool {
    fn sorted_maps(list: &[VlanMap]) -> Vec<(SiteId, u16, LocalVid)> {
        let mut list: Vec<_> = list.iter().map(|m| (m.site, m.shared, m.local)).collect();
        list.sort_unstable();
        list
    }
    fn sorted_limits(list: &[TunnelVlans]) -> Vec<&TunnelVlans> {
        let mut list: Vec<_> = list.iter().collect();
        list.sort_unstable_by_key(|x| x.sites);
        list
    }
    fn sorted_pairs(list: &[[SiteId; 2]]) -> Vec<[SiteId; 2]> {
        let mut list = list.to_vec();
        list.sort_unstable();
        list
    }
    // (Every field by its name: a new one does not build until it is here.)
    let Network {
        revision: _,
        control_port,
        tunnel_port,
        vlans,
        mtu_probe_interval,
        mss,
        commit_timeout,
        sites,
        maps,
        tunnels,
        encrypted,
    } = a;
    *control_port == b.control_port
        && *tunnel_port == b.tunnel_port
        && *vlans == b.vlans
        && *mtu_probe_interval == b.mtu_probe_interval
        && *mss == b.mss
        && *commit_timeout == b.commit_timeout
        && *sites == b.sites
        && sorted_maps(maps) == sorted_maps(&b.maps)
        && sorted_limits(tunnels) == sorted_limits(&b.tunnels)
        && sorted_pairs(encrypted) == sorted_pairs(&b.encrypted)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tui::fixtures;
    use crate::tui::fixtures::id;

    #[test]
    fn running_parses_texts() {
        let running = Running::parse(&fixtures::config_texts()).unwrap();
        assert_eq!(running.revision, 7);
        assert_eq!(running.network.as_ref().unwrap().sites.len(), 6);
        assert_eq!(running.local.self_id, Some(id("hq")));
    }

    /// The review names a tunnel of this box set to `nat` or back to
    /// `auto`, or to another loss budget, above the diff.
    #[test]
    fn the_review_names_the_tunnels_set_here() {
        let mut running = Running::parse(&fixtures::config_texts()).unwrap();
        let mut draft = Draft::from_running(&running).unwrap();
        assert!(draft.tunnel_changes(Some(&running)).is_empty());
        draft.local.set_tunnel_pin(id("office"), TunnelPin::Nat);
        draft.local.set_tunnel_pin(id("lab"), TunnelPin::Nat);
        assert_eq!(
            draft.tunnel_changes(Some(&running)),
            [
                "Tunnel to lab through NAT (this box)",
                "Tunnel to office through NAT (this box)"
            ]
        );
        let diff = draft.diff(Some(&running));
        assert_eq!(diff[0].text, "Tunnel to lab through NAT (this box)");
        assert_eq!(diff[0].kind, DiffKind::Header);
        // Inside WireGuard it is one flow whatever the mode.
        draft
            .network
            .set_tunnel_encrypted(id("hq"), id("office"), true);
        assert_eq!(
            draft.tunnel_changes(Some(&running))[1],
            "Tunnel to office: nat (this box; no effect while encrypted)"
        );
        draft
            .network
            .set_tunnel_encrypted(id("hq"), id("office"), false);
        // Running with nat, the draft back to auto.
        running.local.set_tunnel_pin(id("lab"), TunnelPin::Nat);
        draft.local.set_tunnel_pin(id("lab"), TunnelPin::Auto);
        draft.local.set_tunnel_pin(id("office"), TunnelPin::Auto);
        assert_eq!(
            draft.tunnel_changes(Some(&running)),
            ["Tunnel to lab auto again (this box)"]
        );
        // Where this box reaches a site, and back.
        draft
            .local
            .set_tunnel_address(id("office"), "203.0.113.20".parse().ok());
        running
            .local
            .set_tunnel_address(id("lab"), "203.0.113.21".parse().ok());
        assert_eq!(
            draft.tunnel_changes(Some(&running)),
            [
                "Reach lab at its address again (this box)",
                "Reach office at 203.0.113.20 (this box)",
                "Tunnel to lab auto again (this box)"
            ]
        );
        // The loss budget of a tunnel, and back to auto.
        draft
            .local
            .set_loss_budget(id("office"), LossBudget::Percent(100));
        running.local.set_loss_budget(id("lab"), LossBudget::Off);
        assert_eq!(
            draft.tunnel_changes(Some(&running))[..2],
            [
                "Loss budget of the tunnel to lab auto again (this box)",
                "Loss budget of the tunnel to office: 1 % (this box)"
            ]
        );
        // The relay queue of a tunnel.
        draft.local.set_relay_queue(id("lab"), RelayQueue::Ms(10));
        assert!(draft.tunnel_changes(Some(&running)).contains(
            &"Relay queue of the tunnel to lab: 10 ms, latency first (this box)".to_string()
        ));
        // Its split size.
        let before = draft.changes(Some(&running));
        draft
            .local
            .set_split_size(id("lab"), wanderlan_core::config::SplitSize::Bytes(1452));
        assert!(
            draft
                .tunnel_changes(Some(&running))
                .contains(&"Split size of the tunnel to lab: 1452 bytes (this box)".to_string())
        );
        assert_eq!(draft.changes(Some(&running)), before + 1);
    }

    #[test]
    fn a_draft_moves_onto_a_configuration_that_changed_meanwhile() {
        let running = Running::parse(&fixtures::config_texts()).unwrap();
        let mut draft = Draft::from_running(&running).unwrap();
        // Here: home gets VLAN 20 only. Elsewhere (a sync): office goes
        // offline, revision 8.
        draft
            .network
            .sites
            .iter_mut()
            .find(|s| s.name == "home")
            .unwrap()
            .vlans = Some(VlanSet::from_range(20, 20));
        let mut newer = running.clone();
        newer.revision = 8;
        let net = newer.network.as_mut().unwrap();
        net.revision = 8;
        net.sites
            .iter_mut()
            .find(|s| s.name == "office")
            .unwrap()
            .online = false;
        assert_eq!(draft.rebase_onto(&newer), Rebased::default());
        assert_eq!(draft.base_revision, 8);
        let n = &draft.network;
        assert!(
            !n.by_name("office").unwrap().online,
            "the other change stays"
        );
        assert_eq!(
            n.by_name("home").unwrap().vlans,
            Some(VlanSet::from_range(20, 20))
        );
        // The diff shows only the own edit now.
        assert!(draft.differs_from(&newer));

        // Another site's ports and identity are as they run; local.toml
        // setting by setting.
        let mut draft = Draft::from_running(&running).unwrap();
        for s in &mut draft.network.sites {
            if s.name == "office" {
                s.vlans = Some(VlanSet::from_range(30, 30));
            }
        }
        draft.local.mss = Some(1300);
        let mut newer = running.clone();
        newer.revision = 8;
        newer.local.commit_timeout = Some(std::time::Duration::from_secs(120));
        for s in &mut newer.network.as_mut().unwrap().sites {
            if s.name == "office" {
                s.ports.control = Some(52821);
            }
        }
        draft.rebase_onto(&newer);
        let office = draft.network.by_name("office").unwrap();
        assert_eq!(office.ports.control, Some(52821));
        assert_eq!(office.vlans, Some(VlanSet::from_range(30, 30)));
        assert_eq!(draft.local.mss, Some(1300));
        assert_eq!(
            draft.local.commit_timeout,
            Some(std::time::Duration::from_secs(120))
        );
    }

    #[test]
    fn the_encrypted_pairs_of_a_draft_move_onto_what_runs_now() {
        let mut running = Running::parse(&fixtures::config_texts()).unwrap();
        let encrypt = |n: &mut Network, a: &str, b: &str, on: bool| {
            n.set_tunnel_encrypted(id(a), id(b), on);
        };
        let net = running.network.as_mut().unwrap();
        encrypt(net, "hq", "office", true);
        encrypt(net, "hq", "lab", true);
        encrypt(net, "hq", "cabin", true);
        // Here: hq - home on, hq - office off, cabin removed.
        let mut draft = Draft::from_running(&running).unwrap();
        encrypt(&mut draft.network, "hq", "home", true);
        encrypt(&mut draft.network, "hq", "office", false);
        draft.network.remove_sites(&[id("cabin")]);
        // Elsewhere: office - home on.
        let mut newer = running.clone();
        newer.revision = 8;
        encrypt(newer.network.as_mut().unwrap(), "office", "home", true);
        draft.rebase_onto(&newer);
        let n = &draft.network;
        let on = |a: &str, b: &str| n.tunnel_encrypted(id(a), id(b));
        assert!(on("hq", "home"), "switched on here");
        assert!(!on("hq", "office"), "switched off here");
        assert!(on("hq", "lab"), "as it runs");
        assert!(on("office", "home"), "switched on elsewhere");
        assert_eq!(n.encrypted.len(), 3, "none of the removed cabin");
        assert_eq!(draft.errors(), 0, "{:?}", draft.diagnostics);

        // A pair of a site that is removed elsewhere goes with it.
        let mut draft = Draft::from_running(&running).unwrap();
        encrypt(&mut draft.network, "hq", "home", true);
        let mut newer = running.clone();
        newer.revision = 8;
        newer.network.as_mut().unwrap().remove_sites(&[id("home")]);
        draft.rebase_onto(&newer);
        assert!(same_network(
            &draft.network,
            newer.network.as_ref().unwrap()
        ));
    }

    #[test]
    fn a_draft_holds_nothing_of_a_site_removed_elsewhere() {
        let running = Running::parse(&fixtures::config_texts()).unwrap();
        // What runs once home is removed elsewhere.
        let mut newer = running.clone();
        newer.revision = 8;
        newer.network.as_mut().unwrap().remove_sites(&[id("home")]);
        let edited = |edit: &dyn Fn(&mut Network)| {
            let mut draft = Draft::from_running(&running).unwrap();
            edit(&mut draft.network);
            draft.local.mss = Some(1300);
            let rebased = draft.rebase_onto(&newer);
            assert_eq!(draft.errors(), 0, "{:?}", draft.diagnostics);
            (draft, rebased)
        };
        let removed = |names: &[&str]| Rebased {
            removed: names.iter().map(ToString::to_string).collect(),
            ..Rebased::default()
        };
        let twenty = || Some(VlanSet::from_range(20, 20));

        // Edits of home itself, and those that name it.
        let map = VlanMap {
            site: id("home"),
            local: LocalVid::Vid(130),
            shared: 30,
        };
        let edits: [&dyn Fn(&mut Network); 5] = [
            &|n| n.site_mut(id("home")).unwrap().vlans = twenty(),
            &|n| n.maps.push(map.clone()),
            &|n| n.set_tunnel_limit(id("lab"), id("home"), twenty()),
            &|n| n.set_tunnel_encrypted(id("hq"), id("home"), true),
            &|n| n.site_mut(id("cabin")).unwrap().uplink = Some(id("home")),
        ];
        for edit in edits {
            let (draft, rebased) = edited(edit);
            assert_eq!(rebased, removed(&["home"]));
            assert!(same_network(
                &draft.network,
                newer.network.as_ref().unwrap()
            ));
            assert_eq!(draft.local.mss, Some(1300), "the other edits stay");
        }

        // None of home: nothing to tell.
        let (draft, rebased) = edited(&|n| n.site_mut(id("lab")).unwrap().vlans = twenty());
        assert_eq!(rebased, Rebased::default());
        assert_eq!(draft.network.site(id("lab")).unwrap().vlans, twenty());
        // Removed here too.
        let (_, rebased) = edited(&|n| {
            n.remove_sites(&[id("home")]);
        });
        assert_eq!(rebased, Rebased::default());
    }

    #[test]
    fn a_new_site_whose_server_is_removed_elsewhere_is_a_client_of_this_one() {
        let running = Running::parse(&fixtures::config_texts()).unwrap();
        let rebased = |server: &str, gone: &str| {
            let mut draft = Draft::from_running(&running).unwrap();
            let site =
                wanderlan_core::config::Site::new("new", std::net::Ipv4Addr::new(10, 8, 0, 20));
            draft.network.sites.push(wanderlan_core::config::Site {
                changes: wanderlan_core::config::Changes::Server,
                uplink: Some(id(server)),
                encrypted: true,
                ..site
            });
            draft.revalidate();
            assert_eq!(draft.errors(), 0, "{:?}", draft.diagnostics);
            let mut newer = running.clone();
            newer.revision = 8;
            newer.network.as_mut().unwrap().remove_sites(&[id(gone)]);
            let rebased = draft.rebase_onto(&newer);
            assert_eq!(draft.errors(), 0, "{:?}", draft.diagnostics);
            let new = draft.network.site(id("new")).unwrap();
            assert!(new.encrypted);
            (new.uplink, rebased)
        };
        // As a new site is where none is chosen (this one: hq).
        let moved = Rebased {
            removed: vec!["home".into()],
            moved: vec!["new".into()],
            ..Rebased::default()
        };
        assert_eq!(rebased("home", "home"), (Some(id("hq")), moved));
        assert_eq!(
            rebased("lab", "home"),
            (Some(id("lab")), Rebased::default())
        );
    }

    #[test]
    fn a_draft_holds_nothing_elsewhere_set_up_for_a_site_it_removed() {
        let running = Running::parse(&fixtures::config_texts()).unwrap();
        let mut draft = Draft::from_running(&running).unwrap();
        draft.network.remove_sites(&[id("home")]);
        let mut newer = running.clone();
        newer.revision = 8;
        let net = newer.network.as_mut().unwrap();
        net.maps.push(VlanMap {
            site: id("home"),
            local: LocalVid::Vid(130),
            shared: 30,
        });
        net.set_tunnel_limit(id("lab"), id("home"), Some(VlanSet::from_range(20, 20)));
        draft.rebase_onto(&newer);
        assert!(draft.network.site(id("home")).is_none());
        assert_eq!(draft.errors(), 0, "{:?}", draft.diagnostics);
    }

    #[test]
    fn the_edits_of_a_site_follow_it_to_another_identity() {
        let running = Running::parse(&fixtures::config_texts()).unwrap();
        let mut draft = Draft::from_running(&running).unwrap();
        let twenty = Some(VlanSet::from_range(20, 20));
        draft.network.site_mut(id("home")).unwrap().vlans = twenty.clone();
        draft
            .network
            .set_tunnel_limit(id("lab"), id("home"), twenty.clone());
        // Its box was reset and joined again.
        let new = SiteId::from_bytes([7; 32]);
        let mut newer = running.clone();
        newer.revision = 8;
        newer.network.as_mut().unwrap().rekey(id("home"), new);
        assert_eq!(draft.rebase_onto(&newer), Rebased::default());
        assert_eq!(draft.network.site(new).unwrap().vlans, twenty);
        assert_eq!(draft.network.tunnel_limit(id("lab"), new), twenty.as_ref());
        assert!(draft.network.site(id("home")).is_none());
    }

    #[test]
    fn the_edits_of_a_site_without_an_identity_follow_it_to_its_new_name() {
        let running = Running::parse(&fixtures::config_texts()).unwrap();
        let mut newer = running.clone();
        newer.revision = 8;
        newer
            .network
            .as_mut()
            .unwrap()
            .rename_site(id("home"), "heim");
        let twenty = Some(VlanSet::from_range(20, 20));
        // With an edit of it, and with only another one.
        for edited in [true, false] {
            let mut draft = Draft::from_running(&running).unwrap();
            draft.network.mss = Some(1300);
            if edited {
                draft.network.site_mut(id("home")).unwrap().vlans = twenty.clone();
                draft
                    .network
                    .set_tunnel_limit(id("lab"), id("home"), twenty.clone());
            }
            assert_eq!(draft.rebase_onto(&newer), Rebased::default());
            assert_eq!(draft.errors(), 0, "{:?}", draft.diagnostics);
            assert!(draft.network.site(id("home")).is_none());
            let heim = draft.network.site(id("heim")).unwrap();
            assert_eq!(heim.name, "heim");
            if edited {
                assert_eq!(heim.vlans, twenty);
                let limit = draft.network.tunnel_limit(id("lab"), id("heim"));
                assert_eq!(limit, twenty.as_ref());
            }
            assert_eq!(draft.network.mss, Some(1300));
        }
    }

    #[test]
    fn draft_tracks_changes_and_diagnostics() {
        let running = Running::parse(&fixtures::config_texts()).unwrap();
        let mut draft = Draft::from_running(&running).unwrap();
        assert!(!draft.differs_from(&running));
        assert_eq!(draft.errors(), 0);
        // A revision bump alone is not a change.
        draft.network.revision += 1;
        assert!(!draft.differs_from(&running));
        // Removing hq leaves "self" pointing at a site that is gone.
        let removed = draft.remove_site(0).unwrap();
        assert_eq!(removed.name, "hq");
        assert!(draft.differs_from(&running));
        assert!(draft.errors() > 0);
        let self_path = FieldPath::local("self");
        assert_eq!(draft.worst_at(&self_path), Some(Severity::Error));
        // An empty VLAN list of a site is marked on the site.
        draft.network.sites[1].vlans = Some(wanderlan_core::config::VlanSet::new());
        draft.revalidate();
        assert_eq!(
            draft.worst_within(&FieldPath::site(1)),
            Some(Severity::Error)
        );
    }

    #[test]
    fn removing_a_site_removes_its_maps() {
        let running = Running::parse(&fixtures::config_texts()).unwrap();
        let mut draft = Draft::from_running(&running).unwrap();
        let before = draft.network.maps.len();
        let index = draft
            .network
            .sites
            .iter()
            .position(|s| s.name == "shop")
            .unwrap();
        draft.remove_site(index);
        assert_eq!(draft.network.maps.len(), before - 2);
    }

    #[test]
    fn rename_updates_references() {
        let running = Running::parse(&fixtures::config_texts()).unwrap();
        let mut draft = Draft::from_running(&running).unwrap();
        draft
            .local
            .tunnel_trunks
            .insert(id("home"), vec!["ens20".into()]);
        let home = draft
            .network
            .sites
            .iter()
            .position(|s| s.name == "home")
            .unwrap();
        draft.network.sites[home].name = "home2".into();
        draft.rename_site(id("home"), "home2");
        draft.network.sites[0].name = "main".into();
        draft.rename_site(id("hq"), "main");
        draft.network.sites[1].name = "branch".into();
        draft.rename_site(id("office"), "branch");
        let shop = draft
            .network
            .sites
            .iter()
            .position(|s| s.name == "shop")
            .unwrap();
        draft.network.sites[shop].name = "shop2".into();
        draft.rename_site(id("shop"), "shop2");
        draft.revalidate();
        assert_eq!(draft.errors(), 0, "{:?}", draft.diagnostics);
        assert_eq!(draft.local.self_id, Some(id("main")));
        assert!(draft.network.maps.iter().all(|m| m.site == id("shop2")));
        assert_eq!(
            draft
                .local
                .tunnel_trunks
                .get(&id("home2"))
                .and_then(|p| p.first())
                .map(String::as_str),
            Some("ens20")
        );
        let shop = draft.network.by_name("shop2").unwrap();
        assert_eq!(shop.uplink, Some(id("main")));
    }

    #[test]
    fn within_does_not_match_longer_indices() {
        assert!(is_within(
            &FieldPath::site_field(1, "hub"),
            &FieldPath::site(1)
        ));
        assert!(is_within(&FieldPath::site(1), &FieldPath::site(1)));
        assert!(!is_within(
            &FieldPath::site_field(10, "hub"),
            &FieldPath::site(1)
        ));
    }

    #[test]
    fn tunnel_limits_follow_removed_and_renamed_sites() {
        let running = Running::parse(&fixtures::config_texts()).unwrap();
        let mut draft = Draft::from_running(&running).unwrap();
        draft
            .network
            .set_tunnel_limit(id("hq"), id("office"), Some(VlanSet::from_range(20, 20)));
        draft
            .network
            .set_tunnel_limit(id("lab"), id("home"), Some(VlanSet::new()));
        draft.rename_site(id("office"), "zentrale");
        assert!(
            draft
                .network
                .tunnel_limit(id("hq"), id("zentrale"))
                .is_some()
        );
        assert_eq!(
            draft.network.tunnels[0].sites,
            wanderlan_core::config::site_pair(id("hq"), id("zentrale")),
            "the smaller identity first"
        );
        let lab = draft
            .network
            .sites
            .iter()
            .position(|s| s.name == "lab")
            .unwrap();
        draft.remove_site(lab);
        assert_eq!(draft.network.tunnels.len(), 1);
    }
}
