//! Keys of view 7: the event log, and the changes of the network.

use crossterm::event::{KeyCode, KeyEvent};
use wanderlan_core::api::RevisionParams;

use super::*;

impl App {
    pub(in crate::tui::app) fn on_log_key(&mut self, key: &KeyEvent, fx: &mut Vec<Effect>) {
        match key.code {
            KeyCode::Char('h') => {
                self.log.show_changes = !self.log.show_changes;
                if self.log.show_changes {
                    self.request_changes(fx);
                }
            }
            KeyCode::Enter if self.log.show_changes => {
                if let Some(revision) = self.log.selected_change().map(|e| e.revision) {
                    fx.push(Effect::Request(Request::ChangeDiff(RevisionParams {
                        revision,
                    })));
                    self.modal = Some(Modal::Change {
                        revision,
                        lines: None,
                        scroll: 0,
                    });
                }
            }
            // The filters are the events'.
            KeyCode::Char('/' | 'l' | 'p') if self.log.show_changes => {}
            KeyCode::Char('/') => self.log.text.start(),
            KeyCode::Char('t') => {
                if self.log.zone.is_none() {
                    self.say(
                        MessageKind::Info,
                        "No local time zone found (TZ, /etc/localtime): the log shows UTC.",
                    );
                } else {
                    self.log.utc = !self.log.utc;
                }
            }
            KeyCode::Char('l') => self.log.cycle_level(),
            KeyCode::Char('p') => {
                let peers: Vec<String> = self
                    .status
                    .as_ref()
                    .map(|s| s.peers.iter().map(|p| p.name.clone()).collect())
                    .unwrap_or_default();
                self.log.cycle_peer(&peers);
            }
            _ => {
                self.log.handle_key(key);
            }
        }
    }

    /// Asks for the changes of the network (the log shows them).
    pub(in crate::tui::app) fn request_changes(&mut self, fx: &mut Vec<Effect>) {
        if self.is_connected() {
            fx.push(Effect::Request(Request::Changes));
        }
    }
}
