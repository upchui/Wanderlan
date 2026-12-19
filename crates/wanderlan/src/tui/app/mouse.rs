//! The mouse: the tabs, the help bar and the lists.

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};

use super::*;
use crate::tui::traffic;
use crate::tui::ui::list;

/// A list the mouse can point at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ListId {
    Peers,
    Network,
    Sites,
    Maps,
    Tunnels,
    Macs,
    Invites,
    Ports,
    Uplinks,
    PeerVlans,
    Breakouts,
    /// The port forwards (NAT).
    Forwards,
    /// The ports of the VLAN window (scrolled, nothing to choose).
    VlanPorts,
    /// The ports the devices opened at a breakout.
    UpnpPorts,
    /// The addresses of this box in VLANs.
    BoxInterfaces,
}

/// The key a label of the help bar stands for; `None` for labels that
/// name several keys (Up/Down, 1-9, ...).
fn bar_key(label: &str) -> Option<KeyCode> {
    let first = label.split('/').next().unwrap_or(label);
    match first {
        "Enter" => Some(KeyCode::Enter),
        "Space" => Some(KeyCode::Char(' ')),
        "Esc" => Some(KeyCode::Esc),
        "Tab" => Some(KeyCode::Tab),
        "End" => Some(KeyCode::End),
        "Home" => Some(KeyCode::Home),
        _ if first.chars().count() == 1 => first.chars().next().map(KeyCode::Char),
        _ => None,
    }
}

impl App {
    pub(super) fn on_mouse(&mut self, mouse: MouseEvent, fx: &mut Vec<Effect>) {
        if !self.mouse || self.too_small {
            return;
        }
        let (column, row) = (mouse.column, mouse.row);
        let press = |app: &mut Self, code: KeyCode, fx: &mut Vec<Effect>| {
            app.on_key(&KeyEvent::new(code, KeyModifiers::NONE), fx);
        };
        match mouse.kind {
            MouseEventKind::Down(MouseButton::Left) if row == 0 && self.modal.is_none() => {
                if let Some((view, ..)) = tab_layout(self.scrolls.tabs_width.get())
                    .1
                    .into_iter()
                    .find(|(_, _, start, end)| (*start..*end).contains(&column))
                {
                    self.set_view(view, fx);
                }
            }
            MouseEventKind::Down(MouseButton::Left) if row == self.scrolls.bar_row.get() => {
                let label = self
                    .scrolls
                    .bar
                    .borrow()
                    .iter()
                    .find(|(start, end, _)| (*start..*end).contains(&column))
                    .map(|(_, _, label)| *label);
                if let Some(code) = label.and_then(bar_key) {
                    press(self, code, fx);
                }
            }
            MouseEventKind::Down(MouseButton::Left) => {
                if let Some((list, index)) = self.list_at(column, row) {
                    self.click(list, index, fx);
                }
            }
            MouseEventKind::ScrollUp | MouseEventKind::ScrollDown => {
                let up = mouse.kind == MouseEventKind::ScrollUp;
                let code = if up { KeyCode::Up } else { KeyCode::Down };
                match self.list_at_or_near(column, row) {
                    // The overview's network list has its own part of the cursor.
                    Some(ListId::Network) => {
                        let peers = self.status.as_ref().map_or(0, |s| s.peers.len());
                        let sites = self.overview_sites().len();
                        let at = self.overview_selected.max(peers) - peers;
                        let next = if up {
                            at.saturating_sub(1)
                        } else {
                            (at + 1).min(sites.saturating_sub(1))
                        };
                        self.overview_selected = peers + next;
                    }
                    // The wheel over the ports scrolls them, not the VLAN.
                    Some(ListId::VlanPorts) => {
                        self.scrolls.vlan_ports.scroll_by(if up { -1 } else { 1 });
                    }
                    Some(ListId::Peers) => {
                        let peers = self.status.as_ref().map_or(0, |s| s.peers.len());
                        let at = self.overview_selected.min(peers.saturating_sub(1));
                        self.overview_selected = if up {
                            at.saturating_sub(1)
                        } else {
                            (at + 1).min(peers.saturating_sub(1))
                        };
                    }
                    Some(_) => press(self, code, fx),
                    // Windows and views that scroll as a whole; never the
                    // focus of a form or a setup step.
                    None if matches!(
                        self.modal,
                        Some(
                            Modal::Help { .. }
                                | Modal::Messages { .. }
                                | Modal::Firewall { .. }
                                | Modal::Measurement { .. }
                                | Modal::Change { .. }
                                | Modal::Review(_)
                                | Modal::Peer { .. }
                                | Modal::Vlan { .. }
                                | Modal::Site { .. }
                        )
                    ) || (self.modal.is_none() && self.view == View::Log) =>
                    {
                        press(self, code, fx);
                    }
                    None => {}
                }
            }
            _ => {}
        }
    }

    /// The lists on the screen now.
    fn lists(&self) -> Vec<(ListId, &list::Scroll)> {
        match (&self.modal, self.view) {
            (Some(Modal::Invites { .. }), _) => vec![(ListId::Invites, &self.scrolls.invites)],
            (Some(Modal::UpnpPorts { .. }), _) => {
                vec![(ListId::UpnpPorts, &self.scrolls.upnp_ports)]
            }
            (Some(Modal::BoxInterfaces { .. }), _) => {
                vec![(ListId::BoxInterfaces, &self.scrolls.box_interfaces)]
            }
            (Some(Modal::Ports(_)), _) => vec![(ListId::Ports, &self.scrolls.ports)],
            (Some(Modal::Uplinks(_)), _) => vec![(ListId::Uplinks, &self.scrolls.uplinks)],
            (Some(Modal::Peer { .. }), _) => vec![(ListId::PeerVlans, &self.scrolls.peer_vlans)],
            (Some(Modal::Vlan { .. }), _) => vec![(ListId::VlanPorts, &self.scrolls.vlan_ports)],
            (Some(_), _) => Vec::new(),
            (None, View::Overview) => vec![
                (ListId::Peers, &self.scrolls.peers),
                (ListId::Network, &self.scrolls.network),
            ],
            (None, View::Sites) => vec![(ListId::Sites, &self.scrolls.sites)],
            (None, View::Vlans) if self.vlans_tunnels => {
                vec![(ListId::Tunnels, &self.scrolls.tunnels)]
            }
            (None, View::Vlans) => vec![(ListId::Maps, &self.scrolls.maps)],
            (None, View::Macs) => vec![(ListId::Macs, &self.scrolls.macs)],
            (None, View::Breakout) => vec![(ListId::Breakouts, &self.scrolls.breakouts)],
            (None, View::Nat) => vec![(ListId::Forwards, &self.scrolls.forwards)],
            (None, _) => Vec::new(),
        }
    }

    /// The list and row under the mouse.
    fn list_at(&self, column: u16, row: u16) -> Option<(ListId, usize)> {
        self.lists()
            .into_iter()
            .find_map(|(id, scroll)| scroll.row_at(column, row).map(|r| (id, r)))
    }

    /// The list under the mouse, also below its last row (the wheel).
    fn list_at_or_near(&self, column: u16, row: u16) -> Option<ListId> {
        self.list_at(column, row).map(|(id, _)| id).or_else(|| {
            self.lists()
                .into_iter()
                .find(|(_, scroll)| scroll.contains(column, row.saturating_sub(1)))
                .map(|(id, _)| id)
        })
    }

    /// A click on a row: selects it, or opens it if it is selected.
    fn click(&mut self, list: ListId, index: usize, fx: &mut Vec<Effect>) {
        let peers = self.status.as_ref().map_or(0, |s| s.peers.len());
        let open = match list {
            ListId::Peers | ListId::Network => {
                let target = if list == ListId::Peers {
                    index
                } else {
                    peers + index
                };
                let again = self.overview_selected == target;
                self.overview_selected = target;
                again
            }
            ListId::Sites => {
                let Some(&(site, _)) = self.visible_sites().get(index) else {
                    return;
                };
                let again = self.sites_selected == site;
                self.sites_selected = site;
                again
            }
            // A click on the head of a group does nothing.
            ListId::Maps => {
                let Some(&Grouped::Entry(map)) = self.map_rows().get(index) else {
                    return;
                };
                let again = self.maps_selected == map;
                self.maps_selected = map;
                again
            }
            ListId::Tunnels => {
                let again = self.tunnels_selected == index;
                self.tunnels_selected = index;
                again
            }
            ListId::Breakouts => {
                let Some(&Grouped::Entry(breakout)) = self.breakout_list().get(index) else {
                    return;
                };
                let Some(index) = self.breakout_rows().iter().position(|b| *b == breakout) else {
                    return;
                };
                let again = self.breakouts_selected == index;
                self.breakouts_selected = index;
                again
            }
            ListId::Forwards => {
                let Some(&Grouped::Entry(forward)) = self.forward_list().get(index) else {
                    return;
                };
                let Some(index) = self.forward_rows().iter().position(|f| *f == forward) else {
                    return;
                };
                let again = self.forwards_selected == index;
                self.forwards_selected = index;
                again
            }
            ListId::Macs => {
                self.macs.select_row(index);
                false
            }
            ListId::Invites => {
                self.modal = Some(Modal::Invites { selected: index });
                false
            }
            ListId::UpnpPorts => {
                if let Some(Modal::UpnpPorts { selected, .. }) = &mut self.modal {
                    *selected = index;
                }
                false
            }
            // A click chooses one, a second one opens its form.
            ListId::BoxInterfaces => {
                let rows = self.box_rows();
                let Some(&place) = rows.get(index) else {
                    return;
                };
                let Some(Modal::BoxInterfaces { at }) = &mut self.modal else {
                    return;
                };
                let before = at.filter(|p| rows.contains(p)).or(rows.first().copied());
                *at = Some(place);
                before == Some(place)
            }
            // A click on a VLAN chooses it, a second one opens it.
            ListId::PeerVlans => {
                let Some(Modal::Peer { name, vlan, .. }) = &mut self.modal else {
                    return;
                };
                let vid = self
                    .vlan_traffic
                    .as_ref()
                    .and_then(|t| traffic::peer_vlans(t, name).get(index).map(|p| p.vid));
                let again = vid.is_some() && (*vlan == vid || (vlan.is_none() && index == 0));
                if vid.is_some() {
                    *vlan = vid;
                }
                again
            }
            ListId::VlanPorts => false,
            // A click chooses the row, a second one takes it.
            ListId::Uplinks => {
                let (Some(Modal::Uplinks(picker)), Some(draft)) = (&mut self.modal, &self.draft)
                else {
                    return;
                };
                let rows = picker.rows(draft, self.status.as_ref());
                let again = picker.cursor(&rows) == index;
                picker.select(&rows, index);
                again
            }
            // A click on the row under the cursor ticks it.
            ListId::Ports => {
                let Some(Modal::Ports(picker)) = &mut self.modal else {
                    return;
                };
                let again = picker.cursor == index;
                picker.cursor = index;
                if again {
                    self.on_key(&KeyEvent::new(KeyCode::Char(' '), KeyModifiers::NONE), fx);
                }
                false
            }
        };
        if open {
            self.on_key(&KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE), fx);
        }
    }
}
