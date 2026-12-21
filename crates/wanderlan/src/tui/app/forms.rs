//! Keys of the forms and of their windows to choose trunk ports and
//! uplinks.

use crossterm::event::{KeyCode, KeyEvent};
use wanderlan_core::api::Request;
use wanderlan_core::config::{Diagnostic, Network};
use wanderlan_core::identity::SiteId;

use super::apply::SettingApply;
use super::*;
use crate::tui::draft::Draft;
use crate::tui::form::{Form, FormEvent, FormKind};
use crate::tui::ports::{PortPicker, PortTarget};
use crate::tui::uplinks::UplinkPicker;

/// The forms of the settings of this host (local.toml, its own ports, those
/// of a tunnel, its addresses in VLANs): they are applied when saved, not
/// kept in the draft.
fn applies_at_once(kind: &FormKind) -> bool {
    matches!(
        kind,
        FormKind::Local | FormKind::OwnPorts(_) | FormKind::Tunnel(_) | FormKind::BoxInterface(_)
    )
}

impl App {
    /// Where a form goes once closed: the settings of a tunnel back to the
    /// details of its peer (`s` there), an address of this box to their
    /// list, the others to the view.
    fn form_closed(&self, form: &Form) -> Option<Modal> {
        if let FormKind::BoxInterface(_) = &form.kind {
            let running = self.running.as_ref().and_then(Draft::from_running)?;
            return Some(Modal::BoxInterfaces {
                at: form.box_place(&running),
            });
        }
        let FormKind::Tunnel(site) = &form.kind else {
            return None;
        };
        let name = self.running.as_ref()?.network.as_ref()?.label(*site);
        Some(Modal::Peer {
            name,
            vlan: None,
            scroll: 0,
        })
    }

    /// Why the network `new` of a breakout form is not to be kept: a peer
    /// cannot read its breakout checks yet.
    fn check_too_new(&self, form: &Form, new: &Network) -> Option<String> {
        if !matches!(form.kind, FormKind::Breakout(_)) {
            return None;
        }
        let running = self.running.as_ref()?.network.as_ref()?;
        self.status.as_ref()?.strict_check_too_new(running, new)
    }

    /// The form of the breakout of VLAN `selected.1` of site `selected.0`.
    pub(super) fn edit_breakout(&mut self, selected: (SiteId, u16)) {
        let Some(draft) = self.draft.clone() else {
            return;
        };
        let mut form = Form::breakout(&draft, Some(selected), None);
        // Moved only to a client this site may change (as with `n`).
        let client = |s: SiteId| {
            draft
                .network
                .site(s)
                .is_some_and(|s| !wanderlan_core::topology::is_server(s))
        };
        form.limit_sites(
            "site",
            |s| s == selected.0 || (client(s) && self.may_change_quietly(s)),
            &draft,
        );
        self.modal = Some(Modal::Form(form));
    }

    /// The forward a forward form saves into `new` (where it ends up: in
    /// its place, or the last of its site).
    fn saved_forward(
        &self,
        form: &Form,
        new: &Draft,
    ) -> Option<(SiteId, wanderlan_core::config::Forward)> {
        let FormKind::Forward(old) = &form.kind else {
            return None;
        };
        let draft = self.draft.as_ref()?;
        let site = form.breakout_site(draft)?;
        let forwards = &new.network.site(site)?.forward;
        let before = &draft.network.site(site)?.forward;
        // The one that is new there, else (unchanged) the old one.
        forwards
            .iter()
            .find(|f| !before.contains(f))
            .or_else(|| old.as_ref().map(|(_, f)| f))
            .map(|f| (site, f.clone()))
    }

    /// Opens the window to choose trunk ports (the interfaces come from
    /// the daemon, with the tunnels that run over each).
    /// The trunk ports (local.toml) as they run: applied when chosen.
    pub(super) fn open_ports(&mut self, target: PortTarget, fx: &mut Vec<Effect>) {
        let Some(running) = self.running.as_ref().and_then(Draft::from_running) else {
            self.not_configured();
            return;
        };
        self.modal = Some(Modal::Ports(PortPicker::new(target, &running)));
        self.request_interfaces(fx);
    }

    pub(super) fn on_ports_key(
        &mut self,
        mut picker: PortPicker,
        key: &KeyEvent,
        fx: &mut Vec<Effect>,
    ) -> Option<Modal> {
        let running = self.running.as_ref().and_then(Draft::from_running);
        let draft = running.as_ref()?;
        if !self.interfaces_loaded && self.interfaces_error.is_none() {
            // Still loading: only Esc.
            return (key.code != KeyCode::Esc).then_some(Modal::Ports(picker));
        }
        let rows = picker.rows(draft, &self.interfaces);
        // The rows and "other" below them.
        let count = rows.len() + 1;
        let typing = picker.cursor >= rows.len();
        let moves = if typing {
            matches!(
                key.code,
                KeyCode::Up | KeyCode::Down | KeyCode::PageUp | KeyCode::PageDown
            )
        } else {
            true
        };
        if moves && let Some(n) = nav(key.code, picker.cursor, count, self.scrolls.ports.page()) {
            picker.cursor = n;
            return Some(Modal::Ports(picker));
        }
        match key.code {
            KeyCode::Esc if picker.changed() => {
                return Some(Modal::Ask(Ask {
                    title: "Discard the choice".into(),
                    text: "Close the window and lose the changed trunk ports? n goes back to it."
                        .into(),
                    action: AskAction::DiscardPorts(Box::new(picker)),
                }));
            }
            KeyCode::Esc => return None,
            // Added above "other", which keeps the cursor for the next name.
            KeyCode::Enter if typing && !picker.manual.value().trim().is_empty() => {
                picker.add_manual(&self.interfaces);
                picker.cursor = picker.rows(draft, &self.interfaces).len();
            }
            KeyCode::Enter => match picker.apply(draft) {
                Ok(new) => {
                    if self.apply_setting(&new, fx) != SettingApply::NotNow {
                        return None;
                    }
                }
                Err(e) => picker.error = Some(e),
            },
            _ if typing => picker.type_key(key),
            KeyCode::Char(' ') => {
                if let Some(row) = rows.get(picker.cursor) {
                    picker.toggle(row);
                }
                // A port not on this host leaves the list when taken out.
                let count = picker.rows(draft, &self.interfaces).len();
                picker.cursor = picker.cursor.min(count);
            }
            KeyCode::Char('m') => {
                if let Some(row) = rows.get(picker.cursor) {
                    picker.make_main(&row.name);
                }
            }
            _ => {}
        }
        Some(Modal::Ports(picker))
    }

    /// Keys of the uplink window: choose, type one, take it into the form
    /// (Enter) or go back to the form as it was (Esc).
    pub(super) fn on_uplinks_key(
        &mut self,
        mut picker: UplinkPicker,
        key: &KeyEvent,
    ) -> Option<Modal> {
        let Some(draft) = &self.draft else {
            return None;
        };
        let rows = picker.rows(draft, self.status.as_ref());
        let count = rows.len() + 1;
        let cursor = picker.cursor(&rows);
        let typing = cursor >= rows.len();
        let moves = !typing
            || matches!(
                key.code,
                KeyCode::Up | KeyCode::Down | KeyCode::PageUp | KeyCode::PageDown
            );
        if moves && let Some(n) = nav(key.code, cursor, count, self.scrolls.uplinks.page()) {
            picker.select(&rows, n);
            picker.error = None;
            return Some(Modal::Uplinks(picker));
        }
        match key.code {
            KeyCode::Esc => Some(Modal::Form(*picker.form)),
            KeyCode::Enter => match picker.chosen(&rows, draft) {
                Ok(value) => Some(Modal::Form(picker.take(&value, draft))),
                Err(e) => {
                    picker.error = Some(e);
                    Some(Modal::Uplinks(picker))
                }
            },
            _ if typing => {
                picker.type_key(key);
                Some(Modal::Uplinks(picker))
            }
            _ => Some(Modal::Uplinks(picker)),
        }
    }

    pub(super) fn on_form_key(
        &mut self,
        mut form: Form,
        key: &KeyEvent,
        fx: &mut Vec<Effect>,
    ) -> Option<Modal> {
        // An invitation is for the network that runs, not the draft; a
        // setting of this host is applied to it at once.
        let running = (form.kind == FormKind::Invite || applies_at_once(&form.kind))
            .then(|| self.running.as_ref().and_then(Draft::from_running))
            .flatten();
        let draft = running.as_ref().or(self.draft.as_ref())?;
        match form.handle_key(key) {
            FormEvent::Nothing => {}
            FormEvent::Changed => form.revalidate(draft),
            // The uplink of a breakout or a port forward: chosen from the
            // interfaces.
            FormEvent::Pick
                if matches!(form.kind, FormKind::Breakout(_) | FormKind::Forward(_)) =>
            {
                return Some(Modal::Uplinks(UplinkPicker::new(
                    form,
                    draft,
                    self.status.as_ref(),
                )));
            }
            FormEvent::Pick => {}
            FormEvent::Cancel if form.is_touched() => {
                return Some(Modal::Ask(Ask {
                    title: "Discard input".into(),
                    text: "Close the form and lose what you entered? n goes back to it.".into(),
                    action: AskAction::DiscardInput(Box::new(form)),
                }));
            }
            FormEvent::Cancel => return self.form_closed(&form),
            FormEvent::Submit if form.kind == FormKind::Invite => {
                if form.submit(draft).is_some() {
                    if form.notes.iter().any(Diagnostic::is_error) {
                        self.say(
                            MessageKind::Error,
                            "The rules do not fit the network (see the notes in the form).",
                        );
                    } else {
                        fx.push(Effect::Request(Request::Invite(form.invite_rules())));
                        // Kept until the daemon answers: a refusal brings it back.
                        self.invite_pending = Some(form);
                        return None;
                    }
                }
            }
            FormEvent::Submit if applies_at_once(&form.kind) => {
                if let Some(new) = form.submit(draft) {
                    match self.apply_setting(&new, fx) {
                        // Kept until the daemon answers: a refusal brings it back.
                        SettingApply::Sent => {
                            let back = self.form_closed(&form);
                            self.setting_pending = Some(form);
                            return back;
                        }
                        SettingApply::Unchanged => return self.form_closed(&form),
                        SettingApply::NotNow => {}
                    }
                }
            }
            FormEvent::Submit => {
                if let Some(new) = form.submit(draft) {
                    if let Some(why) = self.check_too_new(&form, &new.network) {
                        form.set_note_error(why);
                        return Some(Modal::Form(form));
                    }
                    match form.kind {
                        FormKind::Site(None) => {
                            self.sites_selected = new.network.sites.len().saturating_sub(1);
                        }
                        FormKind::Map(None) => {
                            self.maps_selected = new.network.maps.len().saturating_sub(1);
                        }

                        _ => {}
                    }
                    let breakouts_before = self.breakout_rows();
                    let forward = self.saved_forward(&form, &new);
                    self.draft = Some(new);
                    // The cursor on the forward just saved.
                    if let Some(i) = forward.and_then(|f| self.forward_position(&f)) {
                        self.forwards_selected = i;
                    }
                    // The cursor on the breakout just saved (rows are by site
                    // and VLAN: a new one may sit above the cursor).
                    if let FormKind::Breakout(old) = &form.kind {
                        let after = self.breakout_rows();
                        let at = after
                            .iter()
                            .position(|r| !breakouts_before.contains(r))
                            .or_else(|| {
                                old.as_ref().and_then(|o| after.iter().position(|r| r == o))
                            });
                        if let Some(i) = at {
                            self.breakouts_selected = i;
                        }
                    }
                    self.clamp_selection();
                    let text = if self.draft.as_ref().is_some_and(|d| d.errors() > 0) {
                        "Saved in the draft. The draft still has errors (marked red)."
                    } else {
                        "Saved in the draft. Press a to review and apply the changes."
                    };
                    self.say(MessageKind::Info, text);
                    return None;
                }
            }
        }
        Some(Modal::Form(form))
    }
}
