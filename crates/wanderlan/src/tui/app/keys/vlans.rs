//! Keys of view 3: the VLAN mappings, or (`t`) the tunnels; `b` the
//! addresses of this box in VLANs.

use crossterm::event::{KeyCode, KeyEvent};
use wanderlan_core::identity::SiteId;

use super::*;
use crate::tui::form::Form;

impl App {
    pub(in crate::tui::app) fn on_vlans_key(&mut self, key: &KeyEvent) {
        if key.code == KeyCode::Char('b') {
            self.show_box_interfaces(None);
            return;
        }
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

    /// The tunnels of the draft this site may switch, and the others.
    fn encryptable(&mut self) -> (Vec<[SiteId; 2]>, Vec<[SiteId; 2]>) {
        let pairs: Vec<[SiteId; 2]> = self
            .draft
            .as_ref()
            .map(|d| {
                d.tunnel_rows()
                    .into_iter()
                    .filter(|r| r.servers.is_some())
                    .map(|r| r.sites)
                    .collect()
            })
            .unwrap_or_default();
        pairs
            .into_iter()
            .partition(|[a, b]| self.may_encrypt(*a, *b, true))
    }

    /// Asks before `W` switches every tunnel this site may change: on if
    /// one of them is plain, else off.
    fn ask_encrypt_all(&mut self) {
        let (mine, _) = self.encryptable();
        let Some(draft) = &self.draft else {
            return;
        };
        if mine.is_empty() {
            self.say(
                MessageKind::Error,
                "There is no tunnel this site may change (as the option Changes of a client says; between servers every server).",
            );
            return;
        }
        let plain = mine
            .iter()
            .filter(|[a, b]| !draft.network.tunnel_encrypted(*a, *b))
            .count();
        let on = plain > 0;
        let (title, text) = if on {
            (
                "Encrypt all tunnels",
                format!(
                    "Let every tunnel this site may change run through WireGuard ({plain} of {} are plain now)? UDP on the tunnel port + 1 must be open where they listen: {}.",
                    mine.len(),
                    open_at(&draft.network, &mine)
                ),
            )
        } else {
            (
                "All tunnels in the clear",
                format!(
                    "Let every tunnel this site may change ({}) run in the clear, without WireGuard?",
                    mine.len()
                ),
            )
        };
        self.modal = Some(Modal::Ask(Ask {
            title: title.into(),
            text,
            action: AskAction::EncryptAll(on),
        }));
    }

    /// Switches every tunnel this site may change in the draft (`W`).
    pub(in crate::tui::app) fn encrypt_all(&mut self, on: bool) {
        let (mine, others) = self.encryptable();
        let Some(draft) = &mut self.draft else {
            return;
        };
        let mut switched = 0;
        for [a, b] in mine {
            if draft.network.tunnel_encrypted(a, b) != on {
                draft.network.set_tunnel_encrypted(a, b, on);
                switched += 1;
            }
        }
        draft.revalidate();
        let state = if on {
            "run through WireGuard"
        } else {
            "run in the clear"
        };
        let rest = if others.is_empty() {
            String::new()
        } else {
            format!(
                "; {} this site may not change stay as they are",
                others.len()
            )
        };
        self.say(
            MessageKind::Info,
            format!("{switched} tunnels {state} when the draft is applied (a){rest}."),
        );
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
            KeyCode::Char('w') => {
                if row.servers.is_none() {
                    self.say(
                        MessageKind::Info,
                        format!("{a} and {b} have no tunnel with each other."),
                    );
                } else if self.may_encrypt(a_id, b_id, false)
                    && let Some(draft) = &mut self.draft
                {
                    let on = !draft.network.tunnel_encrypted(a_id, b_id);
                    draft.network.set_tunnel_encrypted(a_id, b_id, on);
                    draft.revalidate();
                    let text = if on {
                        format!(
                            "The tunnel {a} – {b} runs through WireGuard when the draft is applied (a): UDP {} must be open there.",
                            open_at(&draft.network, &[[a_id, b_id]])
                        )
                    } else {
                        format!(
                            "The tunnel {a} – {b} runs in the clear when the draft is applied (a)."
                        )
                    };
                    self.say(MessageKind::Info, text);
                }
            }
            KeyCode::Char('W') => self.ask_encrypt_all(),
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

/// Where WireGuard listens for the tunnels `pairs`: `51823 at hq, 51833 at
/// dc` (each site once).
fn open_at(network: &wanderlan_core::config::Network, pairs: &[[SiteId; 2]]) -> String {
    let mut at: Vec<String> = Vec::new();
    for [a, b] in pairs {
        for id in network.wireguard_listeners(*a, *b) {
            let port = wanderlan_core::config::wireguard_port_for(network.tunnel_port_of(id));
            let text = format!("{port} at {}", network.label(id));
            if !at.contains(&text) {
                at.push(text);
            }
        }
    }
    at.join(", ")
}
