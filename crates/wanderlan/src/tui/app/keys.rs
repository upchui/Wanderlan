//! The keys of every view (switching views, quitting, applying), and
//! those of each view in its own module.

mod box_interfaces;
mod breakout;
mod log;
mod nat;
mod overview;
mod settings;
mod setup;
mod sites;
mod vlans;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use wanderlan_core::api::{ChangeSource, PortState, Request};

use super::*;

impl App {
    /// The graphs show the next time range.
    pub(super) fn next_range(&mut self) {
        self.graph_range = self.graph_range.next();
        self.say(
            MessageKind::Info,
            format!("The graphs show the last {}.", self.graph_range.label()),
        );
    }

    /// Toggles online/offline of the selected site in the draft.
    pub(super) fn toggle_online(&mut self) {
        let Some(id) = self
            .draft
            .as_ref()
            .and_then(|d| d.network.sites.get(self.sites_selected))
            .map(|s| s.id)
        else {
            return;
        };
        if !self.may_change(id) {
            return;
        }
        // No box has joined as it: online only with the identity its box
        // offers, shown and confirmed.
        let waits_for_key = self
            .draft
            .as_ref()
            .and_then(|d| d.network.site(id))
            .is_some_and(|s| !s.online && !s.has_identity());
        if waits_for_key {
            let name = self
                .draft
                .as_ref()
                .map(|d| d.network.label(id))
                .unwrap_or_default();
            match self.offered_identity(&name) {
                Some(key) => {
                    self.modal = Some(Modal::Ask(Ask {
                        title: "Confirm identity".into(),
                        text: format!(
                            "Take {name} online with the identity its box offers?\n\n{key}\n\nCompare it with the identity `wanderlan status` shows on that box: the network and the tunnels of {name} come only from the box that holds it."
                        ),
                        action: AskAction::ConfirmIdentity { site: id, key },
                    }));
                }
                None => self.say(
                    MessageKind::Error,
                    format!(
                        "{name} has offered no identity yet: it goes online with the key of its box (`wanderlan online {name} --identity <key>`, the key `wanderlan status` shows there)."
                    ),
                ),
            }
            return;
        }
        let Some(draft) = &mut self.draft else { return };
        let name = draft.network.label(id);
        let Some(site) = draft.network.site_mut(id) else {
            return;
        };
        site.online = !site.online;
        let state = if site.online { "online" } else { "offline" };
        draft.revalidate();
        self.say(
            MessageKind::Info,
            format!("{name} goes {state} when the draft is applied (a)."),
        );
    }

    /// The identity the box of the site `name` (known by its name only)
    /// offers, as the status of the daemon tells it.
    pub(super) fn offered_identity(&self, name: &str) -> Option<SiteId> {
        self.status
            .as_ref()?
            .peers
            .iter()
            .find(|p| p.name == name)?
            .offered_identity
            .as_deref()?
            .parse()
            .ok()
    }

    pub(super) fn on_global_key(&mut self, key: &KeyEvent, fx: &mut Vec<Effect>) -> bool {
        if key
            .modifiers
            .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT)
        {
            return false;
        }
        match key.code {
            KeyCode::Tab => self.set_view(self.view.offset(1), fx),
            KeyCode::BackTab => self.set_view(self.view.offset(-1), fx),
            KeyCode::Char(c @ '1'..='9') => {
                let index = c.to_digit(10).map_or(0, |d| d as usize - 1);
                if let Some(&view) = View::ALL.get(index) {
                    self.set_view(view, fx);
                }
            }
            // At the section of this view; Up and Home lead to the rest.
            // In the settings: the explanation of the chosen one in full.
            KeyCode::Char('?') => {
                use crate::tui::ui::settings::{ROWS, Setting, settings};
                let setting = match settings(self.draft.as_ref()).get(self.settings_selected) {
                    Some(Setting::Fixed(i)) if self.view == View::Settings => ROWS.get(*i),
                    _ => None,
                };
                self.modal = Some(Modal::Help {
                    scroll: setting.map_or_else(
                        || crate::tui::help::section_line(self.view),
                        |row| crate::tui::help::setting_line(row.label),
                    ),
                });
            }
            KeyCode::Char('M') => self.modal = Some(Modal::Messages { scroll: 0 }),
            KeyCode::Char('F') => self.modal = Some(Modal::Firewall { scroll: 0 }),
            KeyCode::Char('B') => {
                fx.push(Effect::Request(Request::Networks));
                let current = self.network_name();
                let selected = self
                    .networks
                    .iter()
                    .position(|n| n.name == current)
                    .unwrap_or(0);
                self.modal = Some(Modal::Networks { selected });
            }
            KeyCode::Char('q') => self.request_quit(fx),
            KeyCode::Char('a') => self.open_review(),
            KeyCode::Char('x') => self.ask_discard(),
            KeyCode::Char('c') => self.confirm(fx),
            KeyCode::Char('r') => {
                if let Some(ask) = self.ask_rollback() {
                    self.modal = Some(ask);
                }
            }
            _ => return false,
        }
        true
    }

    /// Switches the view.
    pub fn set_view(&mut self, view: View, fx: &mut Vec<Effect>) {
        self.view = view;
        match view {
            View::Macs => self.request_macs(fx),
            View::Setup => self.request_interfaces(fx),
            _ => {}
        }
    }

    /// What would be lost by quitting now, in sentences (empty: nothing).
    pub(super) fn quit_losses(&self) -> Vec<String> {
        let mut lost = Vec::new();
        if self.busy == Some(Busy::Applying) {
            lost.push("An apply is still running.".to_string());
        }
        if self.draft_dirty() {
            lost.push("The draft has changes that are not applied; they are lost.".to_string());
        }
        // A change from a peer or a join is confirmed by the daemon itself:
        // nothing is lost by quitting.
        if let Some(p) = self.pending().filter(|p| p.source == ChangeSource::Local) {
            lost.push(if self.is_connected() {
                format!(
                    "The applied change is rolled back in {} s unless confirmed (c).",
                    p.remaining_secs
                )
            } else {
                "A change was waiting for confirmation; the daemon is not reachable, so it may be rolled back by itself.".to_string()
            });
        }
        lost
    }

    fn request_quit(&mut self, fx: &mut Vec<Effect>) {
        let lost = self.quit_losses();
        if lost.is_empty() {
            fx.push(Effect::Quit);
            return;
        }
        self.modal = Some(Modal::Ask(Ask {
            title: "Quit".into(),
            text: format!("{} Quit anyway?", lost.join(" ")),
            action: AskAction::Quit,
        }));
    }

    pub(super) fn ask_unblock(&mut self, port: Option<(String, PortState)>) {
        match port {
            Some((port, PortState::Blocked)) => {
                self.modal = Some(Modal::Ask(Ask {
                    title: "Unblock port".into(),
                    text: format!(
                        "The loop guard shut {port} down because frames came back in a loop. Enable it again? Do this only after the loop is fixed."
                    ),
                    action: AskAction::Unblock(port),
                }));
            }
            Some((port, _)) => self.say(MessageKind::Info, format!("{port} is not blocked.")),
            None => self.say(MessageKind::Info, "No tunnel port selected."),
        }
    }

    pub(super) fn not_configured(&mut self) {
        self.say(
            MessageKind::Info,
            format!(
                "This site is not configured yet; run the setup ({}) first.",
                View::Setup.key()
            ),
        );
    }
}
