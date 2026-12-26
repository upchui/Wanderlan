//! Keys of view 9: the setup wizard.

use crossterm::event::{KeyCode, KeyEvent};
use wanderlan_core::api::Request;
use wanderlan_core::config::{render_local, render_network};
use wanderlan_core::hostinfo;

use super::*;
use crate::tui::diff;
use crate::tui::wizard::{self, Mode, Step};

impl App {
    fn start_join(&mut self, fx: &mut Vec<Effect>) {
        match self.wizard.join_params(&self.interfaces) {
            Ok(params) => fx.push(Effect::Request(Request::Join(params))),
            Err(e) => {
                self.wizard.step = Step::Summary;
                self.wizard.error = Some(e);
            }
        }
    }

    fn ask_reset(&mut self) {
        if !self.is_connected() {
            self.say(MessageKind::Error, "Not connected to the daemon.");
            return;
        }
        if self.refuse_while_busy() {
            return;
        }
        self.modal = Some(Modal::Ask(Ask {
            title: "Reset this site".into(),
            text: "Remove the bridge, all tunnels and rules, the configuration and the invitations of this site? It becomes unconfigured, like after the installation. Other sites keep listing it until it is removed there.".into(),
            action: AskAction::Reset,
        }));
    }

    pub(in crate::tui::app) fn on_setup_key(&mut self, key: &KeyEvent, fx: &mut Vec<Effect>) {
        match key.code {
            KeyCode::Char('i') => self.invite(),
            KeyCode::Char('I') => self.show_invites(fx),
            KeyCode::Char('R') => self.ask_reset(),
            _ => {}
        }
    }

    pub(in crate::tui::app) fn on_wizard_action(
        &mut self,
        action: wizard::Action,
        fx: &mut Vec<Effect>,
    ) {
        match action {
            wizard::Action::None => {}
            wizard::Action::Leave => {
                self.view = View::Overview;
                self.say(
                    MessageKind::Info,
                    format!("Setup left. Press {} to return to it.", View::Setup.key()),
                );
            }
            wizard::Action::LoadInterfaces => {
                // The way to the inviting site (join; a new network's address
                // comes after the trunk) and the default route.
                let via = match self.wizard.mode {
                    Mode::Join => self
                        .wizard
                        .target_address()
                        .and_then(hostinfo::route_interface),
                    Mode::New => None,
                };
                self.wizard.transport = hostinfo::transport_interfaces(via);
                self.request_interfaces(fx);
            }
            wizard::Action::Review => self.open_wizard_review(),
            wizard::Action::Join => self.start_join(fx),
        }
    }

    fn open_wizard_review(&mut self) {
        if self.blocked_by_pending() {
            return;
        }
        let (network, local) = match self.wizard.build(&self.interfaces) {
            Ok(built) => built,
            Err(e) => {
                self.wizard.error = Some(e);
                return;
            }
        };
        let (network_text, local_text) = (
            render_network(&network),
            render_local(&local, Some(&network)),
        );
        let (old_network, old_local) = self
            .running
            .as_ref()
            .map(|r| (r.network_text(), r.local_text()))
            .unwrap_or_default();
        let base_revision = self
            .running
            .as_ref()
            .map(|r| r.revision)
            .or_else(|| self.status.as_ref().map(|s| s.revision))
            .unwrap_or_default();
        self.modal = Some(Modal::Review(Review {
            origin: Origin::Wizard,
            label: "the setup".into(),
            lines: diff::config_diff(
                (&old_network, &old_local),
                (&network_text, &local_text),
                ("running", "setup"),
                &|id: &str| {
                    network
                        .sites
                        .iter()
                        .find(|s| s.id.to_string() == id)
                        .map(|s| network.label(s.id))
                },
            ),
            network: network_text,
            local: local_text,
            base_revision,
            commit_timeout: network.commit_timeout,
            problems: wanderlan_core::config::validate(&network, Some(&local)),
            scroll: 0,
            state: ReviewState::Ready,
        }));
    }
}
