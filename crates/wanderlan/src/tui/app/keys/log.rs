//! Keys of view 7: the event log.

use crossterm::event::{KeyCode, KeyEvent};

use super::*;

impl App {
    pub(in crate::tui::app) fn on_log_key(&mut self, key: &KeyEvent) {
        match key.code {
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
}
