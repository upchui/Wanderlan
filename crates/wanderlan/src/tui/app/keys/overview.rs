//! Keys of view 1: the overview.

use crossterm::event::{KeyCode, KeyEvent};
use wanderlan_core::api::{PortState, Request};

use super::*;

impl App {
    /// A trunk port the loop guard shut down (not the port of a tunnel).
    pub fn blocked_trunk_port(&self) -> Option<String> {
        let s = self.status.as_ref()?;
        s.blocked
            .iter()
            .find(|b| !s.peers.iter().any(|p| p.port == **b))
            .cloned()
    }

    /// Opens the details of a peer and reads its VLANs.
    fn open_peer(&mut self, name: String, fx: &mut Vec<Effect>) {
        self.modal = Some(Modal::Peer {
            name,
            vlan: None,
            scroll: 0,
        });
        self.request_vlan_traffic(fx);
    }

    pub(in crate::tui::app) fn on_overview_key(&mut self, key: &KeyEvent, fx: &mut Vec<Effect>) {
        // One cursor over both lists: the peers, then the sites.
        let peers = self.status.as_ref().map_or(0, |s| s.peers.len());
        let count = peers + self.overview_sites().len();
        let page = if self.overview_selected < peers {
            self.scrolls.peers.page()
        } else {
            self.scrolls.network.page()
        };
        if let Some(n) = nav(key.code, self.overview_selected, count, page) {
            self.overview_selected = n;
            return;
        }
        match key.code {
            KeyCode::Char('u') => {
                let port = self.selected_peer().map(|p| (p.port.clone(), p.port_state));
                self.ask_unblock(port);
            }
            // A trunk port the loop guard shut (no peer row to select).
            KeyCode::Char('U') => match self.blocked_trunk_port() {
                Some(port) => self.ask_unblock(Some((port, PortState::Blocked))),
                None => self.say(MessageKind::Info, "No trunk port is blocked."),
            },
            // A site of the list online or offline: straight to the review.
            KeyCode::Char('o') => {
                let id = self
                    .overview_sites()
                    .get(self.overview_selected.saturating_sub(peers))
                    .filter(|_| self.overview_selected >= peers)
                    .and_then(|s| self.draft_site(&s.name));
                let index = id.and_then(|id| {
                    self.draft
                        .as_ref()?
                        .network
                        .sites
                        .iter()
                        .position(|s| s.id == id)
                });
                match index {
                    Some(i) => {
                        let before = self.draft.clone();
                        self.sites_selected = i;
                        self.toggle_online();
                        if self.draft != before {
                            self.open_review();
                        }
                    }
                    None => self.say(
                        MessageKind::Info,
                        "Select a site of the network list (below the peers).",
                    ),
                }
            }
            KeyCode::Char('z') => self.next_range(),
            KeyCode::Char('p') if self.is_connected() => {
                fx.push(Effect::Request(Request::ProbeNow));
            }
            KeyCode::Char('t') => match self.selected_peer().map(|p| p.name.clone()) {
                Some(name) => self.tune(name, fx),
                None => self.say(MessageKind::Info, "Select a peer (a tunnel) to optimize."),
            },
            KeyCode::Char('S') if self.is_connected() => {
                match self.selected_peer().map(|p| p.name.clone()) {
                    Some(name) => self.speedtest(name, fx),
                    None => self.say(MessageKind::Info, "Select a peer to measure the speed to."),
                }
            }
            KeyCode::Char('P') if self.is_connected() => self.perf(fx),
            KeyCode::Enter => {
                if let Some(peer) = self.selected_peer() {
                    let name = peer.name.clone();
                    self.open_peer(name, fx);
                } else if let Some(name) = self
                    .overview_sites()
                    .get(self.overview_selected.saturating_sub(peers))
                    .map(|s| s.name.clone())
                {
                    // The overview names it as it runs; the window looks it
                    // up in the draft (renamed there, say).
                    let name = self
                        .draft_site(&name)
                        .zip(self.draft.as_ref())
                        .and_then(|(id, d)| d.network.site(id).map(|_| d.network.label(id)))
                        .unwrap_or(name);
                    self.modal = Some(Modal::Site { name, scroll: 0 });
                }
            }
            _ => {}
        }
    }
}
