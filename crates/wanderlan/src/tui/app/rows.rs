//! The rows of the lists (those passing the search and the tunnel
//! filter) and the selection in them.

use std::collections::{HashMap, HashSet};

use wanderlan_core::api::SiteSummary;
use wanderlan_core::config::{Forward, VlanMap};
use wanderlan_core::identity::SiteId;
use wanderlan_core::{policy, topology};

use super::*;
use crate::tui::draft::TunnelRow;
use crate::tui::filter::Filter;
use crate::tui::format;

/// A row of a list grouped by tunnel (the VLAN mappings, the breakouts):
/// the head of a group, named by the client at the end of the tunnel (or
/// a server, from an earlier version), or one of its entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Grouped<T> {
    /// The head of the entries of a site.
    Head(SiteId),
    /// An entry.
    Entry(T),
}

/// `entries` (site and entry, each site's in their order) grouped by site:
/// the sites in the order of the Sites view (servers with their clients
/// below), unknown ones last; with `only` just that site's.
fn group_rows<T: Copy>(
    network: &wanderlan_core::config::Network,
    entries: &[(SiteId, T)],
    only: Option<SiteId>,
) -> Vec<Grouped<T>> {
    let mut order: Vec<SiteId> = topology::tree_order(network)
        .into_iter()
        .filter_map(|(i, _)| network.sites.get(i).map(|s| s.id))
        .collect();
    let known: HashSet<SiteId> = order.iter().copied().collect();
    let mut groups: HashMap<SiteId, Vec<T>> = HashMap::new();
    for (site, entry) in entries {
        let group = groups.entry(*site).or_default();
        if group.is_empty() && !known.contains(site) {
            order.push(*site);
        }
        group.push(*entry);
    }
    let mut rows = Vec::new();
    for site in order.into_iter().filter(|s| only.is_none_or(|o| o == *s)) {
        if let Some(group) = groups.remove(&site) {
            rows.push(Grouped::Head(site));
            rows.extend(group.into_iter().map(Grouped::Entry));
        }
    }
    rows
}

/// The heads of grouped rows.
fn heads<T>(rows: &[Grouped<T>]) -> Vec<SiteId> {
    rows.iter()
        .filter_map(|r| match r {
            Grouped::Head(s) => Some(*s),
            Grouped::Entry(_) => None,
        })
        .collect()
}

/// The entries of grouped rows, in their order.
fn entries<T: Copy>(rows: &[Grouped<T>]) -> Vec<T> {
    rows.iter()
        .filter_map(|r| match r {
            Grouped::Entry(e) => Some(*e),
            Grouped::Head(_) => None,
        })
        .collect()
}

/// The selected site, mapping, breakout and port forward (see
/// [`App::selection`]).
pub(super) type Selection = (
    Option<SiteId>,
    Option<VlanMap>,
    Option<(SiteId, u16)>,
    Option<(SiteId, Forward)>,
);

/// The tunnel filter after `f`: from all tunnels to the first, then one
/// after the other; after the last all again.
fn next_tunnel(tunnels: &[SiteId], current: Option<SiteId>) -> Option<SiteId> {
    match current.and_then(|c| tunnels.iter().position(|t| *t == c)) {
        Some(i) => tunnels.get(i + 1).copied(),
        None => tunnels.first().copied(),
    }
}

impl App {
    /// What the cursor of the overview is on: a peer (`true`) or a site of
    /// the network list, by name.
    pub(super) fn overview_item(&self) -> Option<(bool, String)> {
        let status = self.status.as_ref()?;
        let peers = status.peers.len();
        if self.overview_selected < peers {
            status
                .peers
                .get(self.overview_selected)
                .map(|p| (true, p.name.clone()))
        } else {
            self.overview_sites()
                .get(self.overview_selected - peers)
                .map(|s| (false, s.name.clone()))
        }
    }

    /// The selected site, mapping, breakout and port forward, by identity
    /// and content.
    pub(super) fn selection(&self) -> Selection {
        let Some(d) = &self.draft else {
            return (None, None, None, None);
        };
        (
            d.network.sites.get(self.sites_selected).map(|s| s.id),
            d.network.maps.get(self.maps_selected).cloned(),
            self.breakout_rows().get(self.breakouts_selected).cloned(),
            self.selected_forward(),
        )
    }

    /// Finds the selected rows again after the draft was replaced (a sync
    /// may have removed or added rows above them).
    pub(super) fn restore_selection(&mut self, (site, map, breakout, forward): &Selection) {
        if let Some(i) = forward.as_ref().and_then(|f| self.forward_position(f)) {
            self.forwards_selected = i;
        }
        let Some(d) = &self.draft else { return };
        if let Some(i) = site.and_then(|id| d.network.sites.iter().position(|s| s.id == id)) {
            self.sites_selected = i;
        }
        if let Some(i) = map
            .as_ref()
            .and_then(|m| d.network.maps.iter().position(|x| x == m))
        {
            self.maps_selected = i;
        }
        if let Some(i) = breakout
            .as_ref()
            .and_then(|b| self.breakout_rows().iter().position(|x| x == b))
        {
            self.breakouts_selected = i;
        }
    }

    pub(super) fn clamp_selection(&mut self) {
        if let Some(d) = &self.draft {
            self.sites_selected = self
                .sites_selected
                .min(d.network.sites.len().saturating_sub(1));
            self.maps_selected = self
                .maps_selected
                .min(d.network.maps.len().saturating_sub(1));
        }
        // The selection stays on a row that is shown.
        let sites = self.visible_sites();
        if !sites.is_empty() && !sites.iter().any(|(i, _)| *i == self.sites_selected) {
            self.sites_selected = sites[0].0;
        }
        let maps = self.visible_maps();
        if !maps.is_empty() && !maps.contains(&self.maps_selected) {
            self.maps_selected = maps[0];
        }
        self.tunnels_selected = self
            .tunnels_selected
            .min(self.visible_tunnels().len().saturating_sub(1));
        self.breakouts_selected = self
            .breakouts_selected
            .min(self.breakout_rows().len().saturating_sub(1));
        self.forwards_selected = self
            .forwards_selected
            .min(self.forward_rows().len().saturating_sub(1));
        let settings = crate::tui::ui::settings::settings(self.draft.as_ref()).len();
        self.settings_selected = self.settings_selected.min(settings.saturating_sub(1));
    }

    /// The rows of the Sites view: (index in the network, depth in the
    /// tree), in tree order, passing the search.
    pub fn visible_sites(&self) -> Vec<(usize, usize)> {
        let Some(d) = &self.draft else {
            return Vec::new();
        };
        topology::tree_order(&d.network)
            .into_iter()
            .filter(|(i, _)| {
                d.network.sites.get(*i).is_some_and(|s| {
                    let vlans = d.network.vlans_of(s).to_string();
                    let address = s.address.to_string();
                    let uplink = s.uplink.map(|up| d.network.label(up));
                    let role =
                        format::role(uplink.as_deref(), topology::has_clients(&d.network, s.id));
                    let managed = policy::managed_label(&d.network, s);
                    let name = d.network.label(s.id);
                    self.sites_filter
                        .matches(&[&name, &address, &vlans, &role, &managed])
                })
            })
            .collect()
    }

    /// Indices of the VLAN mappings passing the search and the tunnel
    /// filter, in the order of the view.
    pub fn visible_maps(&self) -> Vec<usize> {
        entries(&self.map_rows())
    }

    /// The rows of the VLAN mappings: grouped by tunnel, by source VLAN
    /// inside a group; those passing the search and the tunnel filter.
    pub fn map_rows(&self) -> Vec<Grouped<usize>> {
        self.map_rows_of(self.maps_tunnel())
    }

    /// The tunnel the VLAN mappings are filtered by (`f`), while its site
    /// is there (a sync may have removed it).
    pub fn maps_tunnel(&self) -> Option<SiteId> {
        self.maps_tunnel.filter(|s| self.has_site(*s))
    }

    /// The tunnel the breakouts are filtered by (`f`), while its site is
    /// there.
    pub fn breakouts_tunnel(&self) -> Option<SiteId> {
        self.breakouts_tunnel.filter(|s| self.has_site(*s))
    }

    fn has_site(&self, site: SiteId) -> bool {
        self.draft
            .as_ref()
            .is_some_and(|d| d.network.site(site).is_some())
    }

    fn map_rows_of(&self, tunnel: Option<SiteId>) -> Vec<Grouped<usize>> {
        let Some(d) = &self.draft else {
            return Vec::new();
        };
        let network = &d.network;
        let mut found: Vec<(SiteId, usize)> = network
            .maps
            .iter()
            .enumerate()
            .filter(|(_, m)| {
                let site = network.site(m.site);
                let server = site
                    .and_then(|s| s.uplink)
                    .map_or_else(String::new, |up| network.label(up));
                let kind = format::kind(site.and_then(|s| s.uplink).map(|_| ""));
                self.maps_filter.matches(&[
                    &format::tunnel(network, m.site),
                    &network.label(m.site),
                    &server,
                    kind,
                    &m.shared.to_string(),
                    &m.local.to_string(),
                    &format::map_meaning(network, m),
                ])
            })
            .map(|(i, m)| (m.site, i))
            .collect();
        found.sort_by_key(|(_, i)| network.maps.get(*i).map(|m| (m.shared, m.local)));
        group_rows(network, &found, tunnel)
    }

    /// The rows of the tunnel table passing the search.
    pub fn visible_tunnels(&self) -> Vec<TunnelRow> {
        let Some(d) = &self.draft else {
            return Vec::new();
        };
        let text = |v: &Option<wanderlan_core::config::VlanSet>| {
            v.as_ref().map(ToString::to_string).unwrap_or_default()
        };
        d.tunnel_rows()
            .into_iter()
            .filter(|r| {
                let kind = match r.servers {
                    Some(true) => "servers",
                    Some(false) => "client",
                    None => "no tunnel",
                };
                let (a, b) = (d.network.label(r.sites[0]), d.network.label(r.sites[1]));
                self.tunnels_filter
                    .matches(&[&a, &b, kind, &text(&r.carries), &text(&r.limit)])
            })
            .collect()
    }

    /// The search of the current view while it is typed.
    pub(super) fn typing_filter(&mut self) -> Option<&mut Filter> {
        let filter = match self.view {
            View::Sites => &mut self.sites_filter,
            View::Vlans if self.vlans_tunnels => &mut self.tunnels_filter,
            View::Vlans => &mut self.maps_filter,
            View::Breakout => &mut self.breakouts_filter,
            View::Nat => &mut self.forwards_filter,
            View::Log => &mut self.log.text,
            _ => return None,
        };
        filter.editing.then_some(filter)
    }

    /// True while the search of the current view is typed (see
    /// [`App::typing_filter`]).
    pub fn typing(&self) -> bool {
        let filter = match self.view {
            View::Sites => &self.sites_filter,
            View::Vlans if self.vlans_tunnels => &self.tunnels_filter,
            View::Vlans => &self.maps_filter,
            View::Breakout => &self.breakouts_filter,
            View::Nat => &self.forwards_filter,
            View::Log => &self.log.text,
            View::Macs => return self.macs.editing,
            _ => return false,
        };
        filter.editing
    }

    /// The sites of the overview's network list, in its order (servers
    /// with their clients below).
    pub fn overview_sites(&self) -> Vec<&SiteSummary> {
        let Some(status) = &self.status else {
            return Vec::new();
        };
        let pairs: Vec<(&str, Option<&str>)> = status
            .sites
            .iter()
            .map(|s| (s.name.as_str(), s.uplink.as_deref()))
            .collect();
        topology::tree_order_by(&pairs)
            .into_iter()
            .filter_map(|(i, _)| status.sites.get(i))
            .collect()
    }

    /// The breakouts of the view (site and VLAN), in its order: those
    /// passing the search and the tunnel filter.
    pub fn breakout_rows(&self) -> Vec<(SiteId, u16)> {
        entries(&self.breakout_list())
    }

    /// The rows of the breakout view: grouped by tunnel, by VLAN inside a
    /// group; those passing the search and the tunnel filter.
    pub fn breakout_list(&self) -> Vec<Grouped<(SiteId, u16)>> {
        self.breakout_list_of(self.breakouts_tunnel())
    }

    fn breakout_list_of(&self, tunnel: Option<SiteId>) -> Vec<Grouped<(SiteId, u16)>> {
        let Some(d) = &self.draft else {
            return Vec::new();
        };
        let network = &d.network;
        // Only what is configured (live fields would make the rows jump
        // with every status).
        let found: Vec<(SiteId, (SiteId, u16))> = network
            .sites
            .iter()
            .flat_map(|s| s.breakout.iter().map(move |(vid, b)| (s, *vid, b)))
            .filter(|(site, vid, b)| {
                let server = site.uplink.map_or_else(String::new, |up| network.label(up));
                let mut fields = vec![
                    format::tunnel(network, site.id),
                    network.label(site.id),
                    server,
                    format::vlan_id(*vid),
                    b.uplink.clone().unwrap_or_else(|| "auto".into()),
                ];
                fields.extend(b.except.iter().map(ToString::to_string));
                let fields: Vec<&str> = fields.iter().map(String::as_str).collect();
                self.breakouts_filter.matches(&fields)
            })
            .map(|(site, vid, _)| (site.id, (site.id, vid)))
            .collect();
        group_rows(network, &found, tunnel)
    }

    /// The port forwards of the NAT view (site and place in its forwards),
    /// in its order: those passing the search and the tunnel filter.
    pub fn forward_rows(&self) -> Vec<(SiteId, usize)> {
        entries(&self.forward_list())
    }

    /// The rows of the NAT view: grouped by tunnel, each site's forwards in
    /// their order; those passing the search and the tunnel filter.
    pub fn forward_list(&self) -> Vec<Grouped<(SiteId, usize)>> {
        self.forward_list_of(self.forwards_tunnel())
    }

    fn forward_list_of(&self, tunnel: Option<SiteId>) -> Vec<Grouped<(SiteId, usize)>> {
        let Some(d) = &self.draft else {
            return Vec::new();
        };
        let network = &d.network;
        let found: Vec<(SiteId, (SiteId, usize))> = network
            .sites
            .iter()
            .flat_map(|s| s.forward.iter().enumerate().map(move |(i, f)| (s, i, f)))
            .filter(|(site, _, f)| {
                let server = site.uplink.map_or_else(String::new, |up| network.label(up));
                let mut fields = vec![
                    format::tunnel(network, site.id),
                    network.label(site.id),
                    server,
                    format::vlan_id(f.vlan),
                    f.name.clone().unwrap_or_default(),
                    f.proto.label().to_string(),
                    f.ports.to_string(),
                    f.target(),
                    f.uplink.clone().unwrap_or_default(),
                ];
                fields.extend(f.from.iter().map(ToString::to_string));
                let fields: Vec<&str> = fields.iter().map(String::as_str).collect();
                self.forwards_filter.matches(&fields)
            })
            .map(|(site, i, _)| (site.id, (site.id, i)))
            .collect();
        group_rows(network, &found, tunnel)
    }

    /// The tunnel the port forwards are filtered by (`f`), while its site
    /// is there.
    pub fn forwards_tunnel(&self) -> Option<SiteId> {
        self.forwards_tunnel.filter(|s| self.has_site(*s))
    }

    /// The selected port forward, by its site and content.
    pub fn selected_forward(&self) -> Option<(SiteId, Forward)> {
        let (site, i) = *self.forward_rows().get(self.forwards_selected)?;
        let f = self.draft.as_ref()?.network.site(site)?.forward.get(i)?;
        Some((site, f.clone()))
    }

    /// The row of the port forward `forward` of `site`.
    pub(super) fn forward_position(&self, (site, forward): &(SiteId, Forward)) -> Option<usize> {
        let d = self.draft.as_ref()?;
        let i = d
            .network
            .site(*site)?
            .forward
            .iter()
            .position(|f| f == forward)?;
        self.forward_rows().iter().position(|r| *r == (*site, i))
    }

    /// `f` in the port forwards: the next tunnel filter.
    pub(super) fn next_forwards_tunnel(&mut self) {
        let tunnels = self.tunnels_of(&self.forward_list_of(None));
        let next = next_tunnel(&tunnels, self.forwards_tunnel());
        // The same forward stays selected where it is still shown.
        let before = self.selected_forward();
        self.forwards_tunnel = next;
        self.forwards_selected = before.and_then(|f| self.forward_position(&f)).unwrap_or(0);
        self.clamp_selection();
    }

    /// The tunnels of grouped rows `f` goes through: those of sites that
    /// are there (a group of a missing site cannot be filtered by).
    fn tunnels_of<T>(&self, rows: &[Grouped<T>]) -> Vec<SiteId> {
        heads(rows)
            .into_iter()
            .filter(|s| self.has_site(*s))
            .collect()
    }

    /// `f` in the VLAN mappings: the next tunnel filter.
    pub(super) fn next_maps_tunnel(&mut self) {
        let tunnels = self.tunnels_of(&self.map_rows_of(None));
        self.maps_tunnel = next_tunnel(&tunnels, self.maps_tunnel());
        self.clamp_selection();
    }

    /// `f` in the breakouts: the next tunnel filter.
    pub(super) fn next_breakouts_tunnel(&mut self) {
        let tunnels = self.tunnels_of(&self.breakout_list_of(None));
        let next = next_tunnel(&tunnels, self.breakouts_tunnel());
        // The same breakout stays selected where it is still shown.
        let before = self.breakout_rows().get(self.breakouts_selected).copied();
        self.breakouts_tunnel = next;
        self.breakouts_selected = before
            .and_then(|b| self.breakout_rows().iter().position(|x| *x == b))
            .unwrap_or(0);
        self.clamp_selection();
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use wanderlan_core::config::parse_network;

    use super::*;
    use crate::tui::fixtures::{self, id};

    /// The entries go into the groups of their sites in the order of the
    /// Sites view, unknown sites after them in the order they come, and
    /// in one pass: many entries of many sites are grouped at once.
    #[test]
    fn entries_are_grouped_by_site_in_one_pass() {
        let texts = fixtures::config_texts();
        let network = parse_network(&texts.network).unwrap().network.unwrap();
        let entries = [(id("x"), 1), (id("office"), 2), (id("hq"), 3), (id("x"), 4)];
        let rows = group_rows(&network, &entries, None);
        let ids = |rows: &[Grouped<i32>]| -> Vec<String> {
            rows.iter()
                .map(|r| match r {
                    Grouped::Head(site) => network.label(*site),
                    Grouped::Entry(e) => e.to_string(),
                })
                .collect()
        };
        let hq = network.label(id("hq"));
        let office = network.label(id("office"));
        let x = network.label(id("x"));
        assert_eq!(ids(&rows), [hq.as_str(), "3", &office, "2", &x, "1", "4"]);
        let only = group_rows(&network, &entries, Some(id("x")));
        assert_eq!(ids(&only), [x.as_str(), "1", "4"]);
        let sites: Vec<SiteId> = (0..50_000).map(|n| id(&format!("s{n}"))).collect();
        let many: Vec<(SiteId, usize)> =
            (0..200_000).map(|n| (sites[n % sites.len()], n)).collect();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(group_rows(&network, &many, None).len());
        });
        let rows = rx
            .recv_timeout(Duration::from_secs(60))
            .expect("grouped in time");
        assert_eq!(rows, 250_000);
    }
}
