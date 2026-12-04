//! Keys of view 2: the sites.

use crossterm::event::{KeyCode, KeyEvent};
use wanderlan_core::topology::tunnel_name;

use super::*;
use crate::tui::form::Form;
use crate::tui::ports::PortTarget;

impl App {
    pub(in crate::tui::app) fn on_sites_key(&mut self, key: &KeyEvent, fx: &mut Vec<Effect>) {
        // The keys for the selected row act only on a row that is shown.
        let row_key = matches!(
            key.code,
            KeyCode::Enter | KeyCode::Char('e' | 'N' | 'o' | 'd' | 'u') | KeyCode::Delete
        );
        if row_key && self.draft.is_none() {
            self.not_configured();
            return;
        }
        if row_key
            && !self
                .visible_sites()
                .iter()
                .any(|(i, _)| *i == self.sites_selected)
        {
            self.say(
                MessageKind::Info,
                "Nothing selected: the search matches nothing (/ changes it).",
            );
            return;
        }
        let selected_site = self
            .draft
            .as_ref()
            .and_then(|d| d.network.sites.get(self.sites_selected))
            .map(|s| s.id);
        // Removing it is for its server; editing for whoever may change
        // something of it (the form offers only that).
        if matches!(key.code, KeyCode::Char('d') | KeyCode::Delete)
            && let Some(id) = selected_site
            && !self.may_manage(id)
        {
            return;
        }
        if key.code == KeyCode::Char('e')
            && let Some(id) = selected_site
            && !self.may_edit(id)
        {
            return;
        }
        if key.code == KeyCode::Char('N')
            && let Some(id) = selected_site
            && !self.may_rename(id)
        {
            return;
        }
        let Some(draft) = &self.draft else {
            self.not_configured();
            return;
        };
        let selected = self.sites_selected;
        let count = draft.network.sites.len();
        // Up/Down follow the rows shown (tree order, search).
        let order: Vec<usize> = self.visible_sites().into_iter().map(|(i, _)| i).collect();
        let row = order
            .iter()
            .position(|i| *i == selected)
            .unwrap_or_default();
        if let Some(n) = nav(key.code, row, order.len(), self.scrolls.sites.page()) {
            self.sites_selected = order.get(n).copied().unwrap_or(0);
            return;
        }
        match key.code {
            KeyCode::Char('/') => self.sites_filter.start(),
            KeyCode::Char('n') => self.modal = Some(Modal::Form(Form::site(draft, None))),
            KeyCode::Enter => {
                if let Some(id) = selected_site {
                    let name = draft.network.label(id);
                    self.modal = Some(Modal::Site { name, scroll: 0 });
                }
            }
            KeyCode::Char('e') if selected < count => {
                self.modal = Some(Modal::Form(Form::site(draft, Some(selected))));
            }
            KeyCode::Char('N') if selected < count => {
                self.modal = Some(Modal::Form(Form::rename(draft, selected)));
            }
            // The VLANs of the network (each site sets its own settings).
            KeyCode::Char('m') => {
                if self.may_change_network_vlans()
                    && let Some(draft) = &self.draft
                {
                    self.modal = Some(Modal::Form(Form::vlans(draft)));
                }
            }
            KeyCode::Char('i') => self.invite(),
            KeyCode::Char('I') => self.show_invites(fx),
            KeyCode::Char('o') if selected < count => self.toggle_online(),
            KeyCode::Char('l') => self.open_ports(PortTarget::Default, fx),
            KeyCode::Char('d') | KeyCode::Delete if selected < count => {
                let Some(site) = draft.network.sites.get(selected) else {
                    return;
                };
                let name = draft.network.label(site.id);
                if draft.local.self_id == Some(site.id) {
                    let text = format!(
                        "{name} is this site and cannot be removed (change \"This site\" in the settings, {}, first).",
                        View::Settings.key()
                    );
                    self.say(MessageKind::Error, text);
                    return;
                }
                // Its clients would hang in the air.
                let clients: Vec<String> = draft
                    .network
                    .sites
                    .iter()
                    .filter(|c| c.uplink == Some(site.id))
                    .map(|c| draft.network.label(c.id))
                    .collect();
                if !clients.is_empty() {
                    let text = format!(
                        "{name} still has clients ({}): delete them first.",
                        clients.join(", ")
                    );
                    self.say(MessageKind::Error, text);
                    return;
                }
                let maps = draft.network.maps_of(site.id).count();
                let extra = if maps > 0 {
                    format!(" Its {maps} VLAN mapping(s) are removed too.")
                } else {
                    String::new()
                };
                self.modal = Some(Modal::Ask(Ask {
                    title: "Delete site".into(),
                    text: format!("Remove site {name} from the draft?{extra}"),
                    action: AskAction::DeleteSite(site.id),
                }));
            }
            KeyCode::Char('u') if selected < count => {
                // The tunnel as it runs (its name comes from the identity).
                let id = draft.network.sites.get(selected).map(|s| s.id);
                let port = id
                    .and_then(|id| self.running_entry(id).or_else(|| draft.network.site(id)))
                    .map(|s| tunnel_name(self.tag(), s))
                    .unwrap_or_default();
                let state = self
                    .status
                    .as_ref()
                    .and_then(|s| s.peers.iter().find(|peer| peer.port == port))
                    .map(|peer| peer.port_state);
                match state {
                    Some(state) => self.ask_unblock(Some((port, state))),
                    None => self.say(MessageKind::Info, "There is no tunnel to this site."),
                }
            }
            _ => {}
        }
    }
}
