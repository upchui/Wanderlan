//! Keys of view 3: the VLAN mappings, or (`t`) the tunnels.

use crossterm::event::{KeyCode, KeyEvent};
use wanderlan_core::identity::SiteId;

use super::*;
use crate::tui::form::Form;

impl App {
    pub(in crate::tui::app) fn on_vlans_key(&mut self, key: &KeyEvent) {
        if key.code == KeyCode::Char('t') {
            self.vlans_tunnels = !self.vlans_tunnels;
            self.clamp_selection();
            return;
        }
        if self.vlans_tunnels && !matches!(key.code, KeyCode::Char('v' | 'o')) {
            self.on_tunnels_key(key);
            return;
        }
        let selected_map_site = self
            .draft
            .as_ref()
            .and_then(|d| d.network.maps.get(self.maps_selected))
            .map(|m| m.site);
        let edits = matches!(
            key.code,
            KeyCode::Enter | KeyCode::Char('e' | 'd') | KeyCode::Delete
        );
        if edits && self.draft.is_none() {
            self.not_configured();
            return;
        }
        if edits && !self.visible_maps().contains(&self.maps_selected) {
            self.say(
                MessageKind::Info,
                "Nothing selected: no mapping is shown (n adds one, / changes the search).",
            );
            return;
        }
        if edits
            && let Some(site) = selected_map_site
            && !self.may_change(site)
        {
            return;
        }
        let Some(draft) = &self.draft else {
            self.not_configured();
            return;
        };
        let selected = self.maps_selected;
        let count = draft.network.maps.len();
        let shown = self.visible_maps();
        let row = shown
            .iter()
            .position(|i| *i == selected)
            .unwrap_or_default();
        if let Some(n) = nav(key.code, row, shown.len(), self.scrolls.maps.page()) {
            self.maps_selected = shown.get(n).copied().unwrap_or(selected);
            return;
        }
        let Some(draft) = &self.draft else {
            return;
        };
        let network = &draft.network;
        let client = |s: SiteId| {
            network
                .site(s)
                .is_some_and(|s| !wanderlan_core::topology::is_server(s))
        };
        match key.code {
            KeyCode::Char('/') => self.maps_filter.start(),
            KeyCode::Char('f') => self.next_maps_tunnel(),
            KeyCode::Char('v') => {
                if self.may_change_network_vlans()
                    && let Some(draft) = &self.draft
                {
                    self.modal = Some(Modal::Form(Form::vlans(draft)));
                }
            }
            KeyCode::Char('o') => {
                // Its own VLANs: always this site's own business.
                let me = draft.local.self_id;
                match draft.network.sites.iter().position(|s| Some(s.id) == me) {
                    Some(i) => self.modal = Some(Modal::Form(Form::own_vlans(draft, i))),
                    None => self.not_configured(),
                }
            }
            KeyCode::Char('n') => {
                // In the tunnel shown (else this site's, if a client).
                let hint = self.maps_tunnel().filter(|s| client(*s));
                let mut form = Form::map(draft, None, hint);
                // Only the tunnels of clients (a server has the VLANs of
                // the network), and only those this site may change.
                let draft = draft.clone();
                if form.limit_sites("site", |s| client(s) && self.may_change_quietly(s), &draft) {
                    self.modal = Some(Modal::Form(form));
                } else {
                    self.say(
                        MessageKind::Error,
                        "There is no tunnel whose mappings this site may change (mappings are on the trunk of a client).",
                    );
                }
            }
            KeyCode::Enter | KeyCode::Char('e')
                if selected < count && selected_map_site.is_some_and(|s| !client(s)) =>
            {
                if let Some(site) = selected_map_site {
                    let text = if network.site(site).is_some() {
                        format!(
                            "{} is a server: its mapping still works but cannot be changed; d removes it.",
                            network.label(site)
                        )
                    } else {
                        format!(
                            "Site {} does not exist (any more): d removes its mapping.",
                            network.label(site)
                        )
                    };
                    self.say(MessageKind::Info, text);
                }
            }
            KeyCode::Enter | KeyCode::Char('e') if selected < count => {
                let mut form = Form::map(draft, Some(selected), None);
                // Moved only to a tunnel this site may change (as with `n`).
                let draft = draft.clone();
                form.limit_sites(
                    "site",
                    |s| Some(s) == selected_map_site || (client(s) && self.may_change_quietly(s)),
                    &draft,
                );
                self.modal = Some(Modal::Form(form));
            }
            KeyCode::Char('d') | KeyCode::Delete if selected < count => {
                if let Some(map) = draft.network.maps.get(selected) {
                    self.modal = Some(Modal::Ask(Ask {
                        title: "Delete VLAN mapping".into(),
                        text: format!(
                            "Remove the mapping of {}: source VLAN {} = mapped VLAN {} on its trunk?",
                            draft.network.label(map.site),
                            map.shared,
                            map.local
                        ),
                        action: AskAction::DeleteMap(map.clone()),
                    }));
                }
            }
            _ => {}
        }
    }

    /// Keys of the tunnel table in the VLAN view.
    fn on_tunnels_key(&mut self, key: &KeyEvent) {
        let Some(draft) = &self.draft else {
            self.not_configured();
            return;
        };
        // Also when the search matches nothing.
        if key.code == KeyCode::Char('/') {
            self.tunnels_filter.start();
            return;
        }
        let rows = self.visible_tunnels();
        let count = rows.len();
        let selected = self.tunnels_selected.min(count.saturating_sub(1));
        let Some(row) = rows.into_iter().nth(selected) else {
            return;
        };
        let [a_id, b_id] = row.sites;
        let (a, b) = (draft.network.label(a_id), draft.network.label(b_id));
        if let Some(n) = nav(key.code, selected, count, self.scrolls.tunnels.page()) {
            self.tunnels_selected = n;
            return;
        }
        match key.code {
            KeyCode::Enter | KeyCode::Char('e') => {
                if row.servers.is_none() {
                    self.say(
                        MessageKind::Info,
                        format!("{a} and {b} have no tunnel with each other; d removes the entry."),
                    );
                } else if self.may_change_tunnel(a_id, b_id)
                    && let Some(draft) = &self.draft
                {
                    self.modal = Some(Modal::Form(Form::tunnel_vlans(draft, a_id, b_id)));
                }
            }
            KeyCode::Char('d') | KeyCode::Delete => {
                if row.limit.is_none() {
                    self.say(
                        MessageKind::Info,
                        format!("The tunnel {a} – {b} has no limit of its own."),
                    );
                } else if self.may_change_tunnel(a_id, b_id)
                    && let Some(draft) = &mut self.draft
                {
                    draft.network.set_tunnel_limit(a_id, b_id, None);
                    draft.revalidate();
                    self.clamp_selection();
                    self.say(
                        MessageKind::Info,
                        format!(
                            "The tunnel {a} – {b} carries all VLANs both sites have again (in the draft)."
                        ),
                    );
                }
            }
            _ => {}
        }
    }
}
