//! The connection to the daemon: connecting (again), and the requests
//! the timer sends.

use wanderlan_core::api::{ApiError, HistoryParams, Request, VlanTrafficParams};

use super::*;
use crate::client::ClientError;
use crate::tui::wizard::Step;

impl App {
    pub(super) fn on_connected(&mut self, fx: &mut Vec<Effect>) {
        self.conn = Conn::Connected;
        self.attempts = 0;
        self.diagnosis = None;
        self.in_flight = InFlight::default();
        self.seen = None;
        self.log.resubscribe();
        self.request_status(fx);
        self.request_config(fx);
        fx.push(Effect::Request(Request::Subscribe));
        if self.view == View::Setup || matches!(self.modal, Some(Modal::Ports(_))) {
            self.request_interfaces(fx);
        }
        // Nothing sent before is answered on the new connection.
        if self.busy.take().is_some()
            && let Some(Modal::Review(review)) = &mut self.modal
            && review.state == ReviewState::Applying
        {
            review.state = ReviewState::Failed(ApiError::new(
                "the connection to the daemon was lost; check the overview",
            ));
        }
    }

    pub(super) fn on_down(&mut self, error: &ClientError, fx: &mut Vec<Effect>) {
        self.attempts += 1;
        // Its answer never comes on this connection.
        if let Some(mut form) = self.invite_pending.take() {
            form.set_note_error(
                "the connection to the daemon was lost: look at the invitations (I) once connected before creating it again"
                    .into(),
            );
            if self.modal.as_ref().is_none_or(Modal::loses_nothing) {
                self.modal = Some(Modal::Form(form));
            } else {
                self.invite_pending = Some(form);
            }
        }
        if self.setting_applying()
            && let Some(mut form) = self.setting_pending.take()
        {
            form.set_note_error(
                "the connection to the daemon was lost: check whether the setting was applied before saving it again"
                    .into(),
            );
            if self.modal.as_ref().is_none_or(Modal::loses_nothing) {
                self.modal = Some(Modal::Form(form));
            } else {
                self.setting_pending = Some(form);
            }
        }
        if self.attempts == 1 || self.attempts.is_multiple_of(5) {
            fx.push(Effect::Diagnose);
        }
        self.conn = Conn::Down {
            error: error.to_string(),
            refused: matches!(error, ClientError::Refused(_)),
            retry_in: RETRY_TICKS,
        };
        self.in_flight = InFlight::default();
        if self.busy.take().is_some()
            && let Some(Modal::Review(review)) = &mut self.modal
            && review.state == ReviewState::Applying
        {
            review.state = ReviewState::Failed(ApiError::new(
                "the connection to the daemon was lost; check the overview after reconnecting",
            ));
        }
        if self.measurement.as_ref().is_some_and(|m| m.lines.is_none()) {
            self.measured(
                None,
                vec![
                    "The connection to the daemon was lost: the result does not come (the measurement may go on there)."
                        .into(),
                ],
            );
        }
        if self.wizard.step == Step::Joining {
            self.wizard.step = Step::Summary;
            self.wizard.error = Some(format!(
                "the connection to the daemon was lost while joining ({error}); check the overview, then try again"
            ));
        }
    }

    pub(super) fn on_tick(&mut self, fx: &mut Vec<Effect>) {
        self.ticks += 1;
        if let Some(m) = &mut self.message {
            m.ttl = m.ttl.saturating_sub(1);
            if m.ttl == 0 {
                self.message = None;
            }
        }
        match &mut self.conn {
            Conn::Down { retry_in, .. } => {
                *retry_in = retry_in.saturating_sub(1);
                if *retry_in == 0 {
                    self.conn = Conn::Connecting;
                    fx.push(Effect::Connect);
                }
            }
            Conn::Connected => {
                let stale = self
                    .in_flight
                    .status
                    .is_none_or(|sent| self.ticks.saturating_sub(sent) >= STATUS_TIMEOUT_TICKS);
                if stale {
                    self.request_status(fx);
                }
                // What the daemon recorded since the last answer.
                if self.may_send(self.in_flight.history) {
                    self.in_flight.history = Some(self.ticks);
                    fx.push(Effect::Request(Request::History(HistoryParams {
                        since_ms: self.recorded.next_since(),
                    })));
                }
                let vlan_open = matches!(self.modal, Some(Modal::Vlan { .. }));
                if (self.view == View::Macs || vlan_open)
                    && self.ticks.is_multiple_of(MAC_REFRESH_TICKS)
                {
                    self.request_macs(fx);
                }
                if matches!(self.modal, Some(Modal::Peer { .. } | Modal::Vlan { .. }))
                    && self.ticks.is_multiple_of(VLAN_REFRESH_TICKS)
                {
                    self.request_vlan_traffic(fx);
                }
            }
            Conn::Connecting => {}
        }
    }

    pub(super) fn request_status(&mut self, fx: &mut Vec<Effect>) {
        self.in_flight.status = Some(self.ticks);
        fx.push(Effect::Request(Request::Status));
    }

    pub(super) fn request_config(&mut self, fx: &mut Vec<Effect>) {
        if self.may_send(self.in_flight.config) {
            self.in_flight.config = Some(self.ticks);
            fx.push(Effect::Request(Request::GetConfig));
        }
    }

    pub(super) fn request_macs(&mut self, fx: &mut Vec<Effect>) {
        if self.is_connected() && self.may_send(self.in_flight.macs) {
            self.in_flight.macs = Some(self.ticks);
            fx.push(Effect::Request(Request::MacTable));
        }
    }

    /// True if a request sent at `sent` (if at all) may be sent again.
    fn may_send(&self, sent: Option<u64>) -> bool {
        sent.is_none_or(|t| self.ticks.saturating_sub(t) >= REQUEST_TIMEOUT_TICKS)
    }

    pub(super) fn request_vlan_traffic(&mut self, fx: &mut Vec<Effect>) {
        if let Some(wanted) = self.vlan_traffic_wanted()
            && self.is_connected()
            && self.may_send(self.in_flight.vlans)
        {
            self.in_flight.vlans = Some(self.ticks);
            fx.push(Effect::Request(Request::VlanTraffic(wanted)));
        }
    }

    /// What the window that is open shows of the traffic per VLAN: the
    /// VLANs of one peer, or one VLAN on every port (all of them are
    /// thousands of entries with every VLAN in the network).
    pub fn vlan_traffic_wanted(&self) -> Option<VlanTrafficParams> {
        match &self.modal {
            Some(Modal::Peer { name, .. }) => Some(VlanTrafficParams {
                peer: Some(name.clone()),
                vid: None,
            }),
            Some(Modal::Vlan { vid, .. }) => Some(VlanTrafficParams {
                vid: Some(*vid),
                peer: None,
            }),
            _ => None,
        }
    }

    /// Another window (another peer or VLAN) than the traffic per VLAN is
    /// for: what was read goes, and that of the window is asked for at once.
    pub(super) fn follow_vlan_window(&mut self, fx: &mut Vec<Effect>) {
        let wanted = self.vlan_traffic_wanted();
        if wanted == self.vlan_traffic_for {
            return;
        }
        self.vlan_traffic = None;
        self.vlan_traffic_error = None;
        let shown = wanted.as_ref().and_then(|w| w.vid);
        self.vlan_history.retain(|vid, _| Some(*vid) == shown);
        self.vlan_traffic_for = wanted;
        if self.vlan_traffic_for.is_some() {
            self.in_flight.vlans = None;
            self.request_vlan_traffic(fx);
        }
    }

    pub(super) fn request_interfaces(&mut self, fx: &mut Vec<Effect>) {
        if self.is_connected() && self.may_send(self.in_flight.interfaces) {
            self.in_flight.interfaces = Some(self.ticks);
            fx.push(Effect::Request(Request::Interfaces));
        }
    }
}
