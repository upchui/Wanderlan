//! The window of the box interfaces: the addresses of this box itself in
//! VLANs of the network (`b` in the VLANs). They are settings of this host
//! (local.toml): what is changed here is applied at once, `c` keeps it.

use crossterm::event::{KeyCode, KeyEvent};
use wanderlan_core::api::{BoxInterfaceParams, Request};
use wanderlan_core::boxif::{self, status::BoxInterfaceStatus};

use super::*;
use crate::tui::draft::Draft;
use crate::tui::form::{BoxForm, BoxPlace, Form};
use crate::tui::format;

impl App {
    /// Where this box has an interface of its own, as it runs: first those
    /// at the trunk of the network, by VLAN.
    pub fn box_rows(&self) -> Vec<BoxPlace> {
        self.running
            .as_ref()
            .map(|r| {
                r.local
                    .box_interfaces()
                    .map(|(tunnel, vid, _)| (tunnel, vid))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// What the daemon says of the one at `place`.
    pub fn box_status(&self, place: BoxPlace) -> Option<&BoxInterfaceStatus> {
        let (tunnel, vid) = place;
        let peer = tunnel.map(|peer| self.running_name(peer));
        self.status
            .as_ref()?
            .box_interfaces
            .iter()
            .find(|i| i.vid == vid && i.tunnel == peer)
    }

    /// The name of the interface at `place`.
    pub fn box_name(&self, (tunnel, vid): BoxPlace) -> String {
        boxif::names(self.tag(), tunnel, vid).0
    }

    /// The box has an address of its own in VLAN `vid` (or is to get one).
    pub fn box_in_vlan(&self, vid: u16) -> bool {
        self.box_rows().iter().any(|(_, v)| *v == vid)
    }

    /// The window of the box interfaces, on the one at `at`.
    pub(in crate::tui::app) fn show_box_interfaces(&mut self, at: Option<BoxPlace>) {
        if self.running.as_ref().is_none_or(|r| r.network.is_none()) {
            self.not_configured();
            return;
        }
        self.modal = Some(Modal::BoxInterfaces { at });
    }

    /// `b` in the window of VLAN `vid`: the list on the interface there, or
    /// the form of a new one.
    pub(in crate::tui::app) fn box_interface_of(&mut self, vid: u16) -> Option<Modal> {
        match self.box_rows().into_iter().find(|(_, v)| *v == vid) {
            Some(place) => Some(Modal::BoxInterfaces { at: Some(place) }),
            None => self.box_form(None, Some(vid)),
        }
    }

    /// The form of the interface `old`, or of a new one (in VLAN `vid`). A
    /// refused form comes back as it was.
    fn box_form(&mut self, old: Option<BoxPlace>, vid: Option<u16>) -> Option<Modal> {
        let Some(running) = self.running.as_ref().and_then(Draft::from_running) else {
            self.not_configured();
            return None;
        };
        let form = BoxForm {
            old,
            network: self.network_name(),
            tag: self.tag(),
            mac: old
                .and_then(|place| self.box_status(place))
                .and_then(|i| i.mac.clone()),
        };
        let fresh = Form::box_interface(&running, form, vid);
        let form = match self.setting_pending.take() {
            Some(p) if !self.setting_applying() && p.kind == fresh.kind => p,
            other => {
                self.setting_pending = other;
                fresh
            }
        };
        Some(Modal::Form(form))
    }

    /// Keys of the window.
    pub(in crate::tui::app) fn on_box_interfaces_key(
        &mut self,
        at: Option<BoxPlace>,
        key: &KeyEvent,
        fx: &mut Vec<Effect>,
    ) -> Option<Modal> {
        let rows = self.box_rows();
        let index = at
            .and_then(|at| rows.iter().position(|r| *r == at))
            .unwrap_or_default();
        let page = self.scrolls.box_interfaces.page();
        if let Some(n) = nav(key.code, index, rows.len(), page) {
            return Some(Modal::BoxInterfaces {
                at: rows.get(n).copied(),
            });
        }
        let chosen = rows.get(index).copied();
        let stay = Some(Modal::BoxInterfaces { at: chosen });
        match (key.code, chosen) {
            (KeyCode::Esc | KeyCode::Char('q' | 'b'), _) => None,
            (KeyCode::Char('n'), _) => self.box_form(None, None).or(stay),
            (KeyCode::Enter | KeyCode::Char('e'), Some(_)) => self.box_form(chosen, None).or(stay),
            (KeyCode::Char('d') | KeyCode::Delete, Some(place)) => {
                let name = self.box_name(place);
                let vlan = format::vlan_id(place.1);
                Some(Modal::Ask(Ask {
                    title: "Remove the address".into(),
                    text: format!(
                        "Remove {name}, the address of this box in VLAN {vlan}? Whoever is connected to the box through it is cut off. At once; c keeps it."
                    ),
                    action: AskAction::DeleteBoxInterface(place),
                }))
            }
            // (`r` rolls a change back, in every window.)
            (KeyCode::Char('g'), Some(place)) => {
                let name = self.box_name(place);
                if !self.is_connected() {
                    self.say(MessageKind::Error, "Not connected to the daemon.");
                } else {
                    self.say(MessageKind::Info, format!("{name} asks for its address."));
                    fx.push(Effect::Request(Request::RenewBoxInterface(
                        BoxInterfaceParams { name },
                    )));
                }
                stay
            }
            (KeyCode::Enter | KeyCode::Char('e' | 'd' | 'g') | KeyCode::Delete, None) => {
                self.say(
                    MessageKind::Info,
                    "This box has no address in a VLAN yet: n adds one.",
                );
                stay
            }
            _ => stay,
        }
    }

    /// Removes the box interface at `place`, at once.
    pub(in crate::tui::app) fn remove_box_interface(
        &mut self,
        (tunnel, vid): BoxPlace,
        fx: &mut Vec<Effect>,
    ) {
        let Some(mut new) = self.running.as_ref().and_then(Draft::from_running) else {
            self.not_configured();
            return;
        };
        new.local.set_box_interface(tunnel, vid, None);
        new.revalidate();
        self.apply_setting(&new, fx);
    }
}
