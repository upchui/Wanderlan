//! Keys of view 8: NAT, the port forwards of the clients.

use crossterm::event::{KeyCode, KeyEvent};
use wanderlan_core::identity::SiteId;

use super::*;
use crate::tui::form::Form;

impl App {
    /// Keys of the NAT view.
    pub(in crate::tui::app) fn on_nat_key(&mut self, key: &KeyEvent) {
        let rows = self.forward_rows();
        if let Some(n) = nav(
            key.code,
            self.forwards_selected,
            rows.len(),
            self.scrolls.forwards.page(),
        ) {
            self.forwards_selected = n;
            return;
        }
        let selected = self.selected_forward();
        let edits = matches!(
            key.code,
            KeyCode::Enter | KeyCode::Char('e' | 'd' | ' ') | KeyCode::Delete
        );
        if edits && selected.is_none() {
            self.say(MessageKind::Info, "No port is forwarded yet: n adds one.");
            return;
        }
        if edits
            && let Some((site, _)) = &selected
            && !self.may_change(*site)
        {
            return;
        }
        let Some(draft) = self.draft.clone() else {
            self.not_configured();
            return;
        };
        let is_server = |id: SiteId| {
            draft
                .network
                .site(id)
                .is_some_and(wanderlan_core::topology::is_server)
        };
        match key.code {
            KeyCode::Char('/') => self.forwards_filter.start(),
            KeyCode::Char('f') => self.next_forwards_tunnel(),
            KeyCode::Char('n') => {
                // In the tunnel shown, or that of the selected forward.
                let site = self
                    .forwards_tunnel()
                    .or(selected.as_ref().map(|(s, _)| *s))
                    .or(draft.local.self_id);
                let mut form = Form::forward(&draft, None, site);
                // Only clients (a server has the gateways), and only those
                // this site may change.
                if form.limit_sites(
                    "site",
                    |s| !is_server(s) && self.may_change_quietly(s),
                    &draft,
                ) {
                    self.modal = Some(Modal::Form(form));
                } else {
                    self.say(
                        MessageKind::Error,
                        "Only clients forward ports, and there is no client whose forwards this site may change.",
                    );
                }
            }
            KeyCode::Enter | KeyCode::Char('e') => {
                if let Some((site, f)) = &selected {
                    let mut form = Form::forward(&draft, Some((*site, f)), None);
                    // Moved only to a client this site may change.
                    form.limit_sites(
                        "site",
                        |s| s == *site || (!is_server(s) && self.may_change_quietly(s)),
                        &draft,
                    );
                    self.modal = Some(Modal::Form(form));
                }
            }
            // On and off at once, in the draft.
            KeyCode::Char(' ') => {
                if let Some((site, f)) = selected
                    && let Some(d) = &mut self.draft
                    && let Some(entry) = d.network.site_mut(site)
                    && let Some(slot) = entry.forward.iter_mut().find(|x| **x == f)
                {
                    slot.enabled = !slot.enabled;
                    let text = format!(
                        "{} {} (in the draft; a applies).",
                        slot.title(),
                        if slot.enabled {
                            "switched on"
                        } else {
                            "switched off: the port closes"
                        }
                    );
                    let toggled = slot.clone();
                    d.revalidate();
                    self.say(MessageKind::Info, text);
                    if let Some(i) = self.forward_position(&(site, toggled)) {
                        self.forwards_selected = i;
                    }
                }
            }
            KeyCode::Char('d') | KeyCode::Delete => {
                if let Some((site, f)) = selected {
                    let name = draft.network.label(site);
                    self.modal = Some(Modal::Ask(Ask {
                        title: "Remove port forward".into(),
                        text: format!("Remove the forward {} of {name}?", f.title()),
                        action: AskAction::DeleteForward(site, f),
                    }));
                }
            }
            _ => {}
        }
    }
}
