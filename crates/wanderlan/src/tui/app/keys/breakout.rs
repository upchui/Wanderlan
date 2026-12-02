//! Keys of view 7: the local internet breakouts.

use crossterm::event::{KeyCode, KeyEvent};
use wanderlan_core::identity::SiteId;

use super::*;
use crate::tui::form::Form;

impl App {
    /// Keys of the breakout view.
    pub(in crate::tui::app) fn on_breakout_key(&mut self, key: &KeyEvent) {
        let rows = self.breakout_rows();
        if let Some(n) = nav(
            key.code,
            self.breakouts_selected,
            rows.len(),
            self.scrolls.breakouts.page(),
        ) {
            self.breakouts_selected = n;
            return;
        }
        let selected = rows.get(self.breakouts_selected).cloned();
        let edits = matches!(
            key.code,
            KeyCode::Enter | KeyCode::Char('e' | 'd') | KeyCode::Delete
        );
        if edits && selected.is_none() {
            self.say(MessageKind::Info, "No VLAN breaks out yet: n chooses one.");
            return;
        }
        if edits
            && let Some((site, _)) = selected
            && !self.may_change(site)
        {
            return;
        }
        let Some(draft) = &self.draft else {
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
            KeyCode::Char('/') => self.breakouts_filter.start(),
            KeyCode::Char('f') => self.next_breakouts_tunnel(),
            KeyCode::Char('n') => {
                // In the tunnel shown, or that of the selected breakout.
                let site = self
                    .breakouts_tunnel()
                    .or(selected.map(|(s, _)| s))
                    .or(draft.local.self_id);
                if let Some(draft) = self.draft.clone() {
                    let mut form = Form::breakout(&draft, None, site);
                    // Only clients (a server is where the gateways are),
                    // and only those this site may change.
                    let client = |s: SiteId| {
                        draft
                            .network
                            .site(s)
                            .is_some_and(|s| !wanderlan_core::topology::is_server(s))
                    };
                    if form.limit_sites("site", |s| client(s) && self.may_change_quietly(s), &draft)
                    {
                        self.modal = Some(Modal::Form(form));
                    } else {
                        self.say(
                            MessageKind::Error,
                            "Only clients break out, and there is no client whose breakouts this site may change.",
                        );
                    }
                }
            }
            KeyCode::Enter | KeyCode::Char('e') if selected.is_some_and(|(s, _)| is_server(s)) => {
                if let Some((site, _)) = &selected {
                    let text = format!(
                        "{} is a server: its breakout is ignored (its devices use their gateway); d removes it.",
                        draft.network.label(*site)
                    );
                    self.say(MessageKind::Info, text);
                }
            }
            KeyCode::Enter | KeyCode::Char('e') => {
                if let Some(selected) = selected {
                    self.edit_breakout(selected);
                }
            }
            KeyCode::Char('p') => self.open_upnp_ports(selected),
            KeyCode::Char('d') | KeyCode::Delete => {
                if let Some((site, vid)) = selected {
                    let name = draft.network.label(site);
                    self.modal = Some(Modal::Ask(Ask {
                        title: "Remove breakout".into(),
                        text: format!(
                            "VLAN {vid} of {name} goes through the tunnel again, also to the internet?"
                        ),
                        action: AskAction::DeleteBreakout(site, vid),
                    }));
                }
            }
            _ => {}
        }
    }
}
