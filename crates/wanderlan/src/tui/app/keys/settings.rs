//! Keys of view 9: the settings of this host.

use crossterm::event::{KeyCode, KeyEvent};

use super::*;
use crate::tui::draft::Draft;
use crate::tui::form::Form;
use crate::tui::ports::PortTarget;

impl App {
    pub(in crate::tui::app) fn on_settings_key(&mut self, key: &KeyEvent, fx: &mut Vec<Effect>) {
        use crate::tui::ui::settings::{ROWS, Scope, Setting, settings};
        let all = settings(self.draft.as_ref());
        if let Some(n) = nav(
            key.code,
            self.settings_selected,
            all.len(),
            self.scrolls.settings.page(),
        ) {
            self.settings_selected = n;
            return;
        }
        match key.code {
            KeyCode::Enter | KeyCode::Char('e') => {
                if self.draft.is_none() {
                    self.not_configured();
                    return;
                }
                match all.get(self.settings_selected).copied() {
                    Some(Setting::Fixed(i)) => {
                        let Some(row) = ROWS.get(i) else { return };
                        if row.key == "trunk" {
                            self.open_ports(PortTarget::Default, fx);
                            return;
                        }
                        // This host only: local.toml or its own ports, as
                        // they run (applied when saved, see `apply_setting`).
                        let Some(running) = self.running.as_ref().and_then(Draft::from_running)
                        else {
                            return;
                        };
                        let fresh = match row.scope {
                            Scope::Local => Form::local(&running, row.key),
                            Scope::OwnSite => Form::own_ports(&running),
                        };
                        // A refused one comes back as it was.
                        let mut form = match self.setting_pending.take() {
                            Some(p)
                                if !self.setting_applying()
                                    && p.kind == fresh.kind
                                    && p.title == fresh.title =>
                            {
                                p
                            }
                            other => {
                                self.setting_pending = other;
                                fresh
                            }
                        };
                        form.focus_on(row.key);
                        self.modal = Some(Modal::Form(form));
                    }
                    // At once, like n in the peer details (c keeps it).
                    Some(Setting::TunnelMode(site)) => {
                        let Some(id) = self
                            .draft
                            .as_ref()
                            .and_then(|d| d.network.sites.get(site))
                            .map(|s| s.id)
                        else {
                            return;
                        };
                        self.toggle_tunnel_mode(&id.to_string(), fx);
                    }
                    Some(Setting::TunnelTrunk(site)) => {
                        let Some(id) = self
                            .draft
                            .as_ref()
                            .and_then(|d| d.network.sites.get(site))
                            .map(|s| s.id)
                        else {
                            return;
                        };
                        self.open_ports(PortTarget::Tunnel(id), fx);
                    }
                    None => {}
                }
            }
            _ => {}
        }
    }
}
