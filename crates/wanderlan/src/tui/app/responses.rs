//! The answers of the daemon.

use std::fmt::Write as _;

use wanderlan_core::api::{
    ApiError, Applied, ChangeSource, ConfigTexts, Confirmed, Interface, Invitation, Joined,
    Request, ResetReport, SiteState, Status, TrafficPoint, VlanTraffic, VlanTrafficParams,
};
use wanderlan_core::hostinfo;
use wanderlan_core::policy;

use super::types::VLAN_HISTORY_MAX;
use super::*;
use crate::client::ClientError;
use crate::tui::draft::{Draft, Rebased, Running, same_network};
use crate::tui::traffic;
use crate::tui::wizard::{Step, Wizard};

impl App {
    /// Asks for the open invitations: at once as they are known, and while
    /// their window is open again with the public addresses of this site,
    /// which takes up to two seconds.
    pub(super) fn ask_invites(&self, fx: &mut Vec<Effect>) {
        fx.push(Effect::Request(Request::Invites));
        if matches!(self.modal, Some(Modal::Invites { .. })) {
            fx.push(Effect::Request(Request::InvitesPublic));
        }
    }

    pub(super) fn on_response(
        &mut self,
        request: Request,
        result: Result<Reply, ClientError>,
        fx: &mut Vec<Effect>,
    ) {
        if let Err(e @ (ClientError::Closed | ClientError::Refused(_))) = &result {
            self.on_down(e, fx);
            fx.push(Effect::Disconnect);
            return;
        }
        match (request, result) {
            (_, Ok(Reply::Status(status))) => self.on_status(*status, fx),
            (_, Ok(Reply::Config(texts))) => self.on_config(&texts, fx),
            (_, Ok(Reply::History(events))) => self.log.set_history(events),
            (_, Ok(Reply::Changes(list))) => self.log.set_changes(list),
            (_, Ok(Reply::ChangeDiff(answer))) => {
                if let Some(Modal::Change {
                    revision, lines, ..
                }) = &mut self.modal
                    && *revision == answer.revision
                {
                    *lines = Some(crate::tui::diff::unified_lines(&answer.diff));
                }
            }
            (_, Ok(Reply::Interfaces(list))) => self.on_interfaces(list),
            (_, Ok(Reply::Macs(entries))) => {
                self.in_flight.macs = None;
                self.macs.set_entries(entries);
            }
            (Request::VlanTraffic(params), Ok(Reply::VlanTraffic(traffic))) => {
                self.on_vlan_traffic(&params, traffic);
            }
            (_, Ok(Reply::Traffic(history))) => {
                self.in_flight.history = None;
                self.recorded.merge(*history);
            }
            (Request::Apply(_), Ok(Reply::Applied(applied))) => self.on_applied(applied, fx),
            (Request::Apply(_), Err(e)) => self.on_apply_failed(e, fx),
            (Request::Confirm, Ok(Reply::Confirmed(c))) => self.on_confirmed(&c, fx),
            (Request::Rollback, Ok(_)) => self.on_rolled_back(fx),
            (Request::Unblock(p), Ok(_)) => {
                self.say(
                    MessageKind::Success,
                    format!("{} is enabled again.", p.port),
                );
                self.request_status(fx);
            }
            (Request::ProbeNow, Ok(_)) => self.say(
                MessageKind::Info,
                "Measuring the path MTU to all peers; the overview updates shortly.",
            ),
            (Request::Invite(_), Ok(Reply::Invitation(inv))) => {
                self.invite_pending = None;
                self.on_invitation(inv, fx);
            }
            (Request::UpnpClose(_), Ok(Reply::UpnpClosed(answer))) => {
                let text = if answer.closed.is_empty() {
                    "Nothing to close: the port was gone already.".to_string()
                } else {
                    let ports: Vec<String> = answer
                        .closed
                        .iter()
                        .map(|m| format!("{} {}", m.proto.upper(), m.external))
                        .collect();
                    format!(
                        "Closed: {} (a device that still wants a port asks for it again; for good: UPnP off).",
                        ports.join(", ")
                    )
                };
                self.say(MessageKind::Info, text);
                self.request_status(fx);
            }
            (request, Ok(Reply::Perf(perf))) => {
                self.measured(Some(&request), crate::report::perf_lines(&perf));
            }
            (request, Ok(Reply::Speedtest(test))) => {
                self.measured(Some(&request), crate::report::speedtest_lines(&test));
            }
            (_, Ok(Reply::Tuned(tune))) => {
                let side = |s: &wanderlan_core::api::TuneSide| match s.rps {
                    Some(true) if s.noirq => "RPS on without IRQ cores".to_string(),
                    Some(true) => "RPS on".to_string(),
                    Some(false) => "RPS off".to_string(),
                    None => "unchanged".to_string(),
                };
                self.say(
                    MessageKind::Info,
                    format!(
                        "Tunnel to {} optimized: here {}, there {} (details: Enter on the peer)",
                        tune.peer,
                        side(&tune.here),
                        side(&tune.there)
                    ),
                );
            }
            (_, Ok(Reply::Networks(list))) => {
                self.networks = list;
                // The window opened before the list came: on the network
                // shown, not on the first.
                let current = self.network_name();
                if let Some(Modal::Networks { selected }) = &mut self.modal
                    && let Some(i) = self.networks.iter().position(|n| n.name == current)
                {
                    *selected = i;
                }
            }
            (_, Ok(Reply::Invites(list))) => {
                self.invitations = list;
                // A used or deleted code is no longer shown anywhere; an
                // open one with its command as it is now (another port).
                self.invitation = self
                    .invitation
                    .take()
                    .and_then(|i| self.invitations.iter().find(|o| o.code == i.code).cloned());
                let wanted = self
                    .select_invite
                    .take()
                    .and_then(|code| self.invitations.iter().position(|i| i.code == code));
                if let Some(Modal::Invites { selected }) = &mut self.modal {
                    *selected = wanted
                        .unwrap_or(*selected)
                        .min(self.invitations.len().saturating_sub(1));
                }
            }
            (Request::DeleteInvite(p), Ok(_)) => {
                if self.invitation.as_ref().is_some_and(|i| i.code == p.code) {
                    self.invitation = None;
                }
                self.say(
                    MessageKind::Success,
                    format!("Invitation {} deleted.", p.code),
                );
                self.ask_invites(fx);
                self.request_status(fx);
            }
            (Request::Join(_), Ok(Reply::Joined(joined))) => self.on_joined(&joined, fx),
            (Request::Reset, Ok(Reply::Reset(report))) => self.on_reset(&report, fx),
            (Request::Reset, Err(e)) => {
                // Whatever happened, show the real state of the site.
                self.busy = None;
                self.say(MessageKind::Error, format!("reset failed: {e}"));
                if self.is_connected() {
                    self.request_status(fx);
                    self.request_config(fx);
                    self.request_interfaces(fx);
                }
            }
            (request, Err(e)) => {
                let ended = matches!(request, Request::Confirm | Request::Rollback);
                self.on_request_failed(&request, &e);
                if ended {
                    self.request_status(fx);
                    self.request_config(fx);
                }
            }
            (_, Ok(_)) => {}
        }
    }

    fn on_request_failed(&mut self, request: &Request, error: &ClientError) {
        let what = match request {
            Request::Status => {
                self.in_flight.status = None;
                "status"
            }
            Request::GetConfig => {
                self.in_flight.config = None;
                "reading the configuration"
            }
            Request::MacTable => {
                self.in_flight.macs = None;
                self.macs.error = Some(error.to_string());
                return;
            }
            Request::VlanTraffic(_) => {
                self.in_flight.vlans = None;
                self.vlan_traffic_error = Some(error.to_string());
                return;
            }
            // Asked again with the next tick.
            Request::History(_) => {
                self.in_flight.history = None;
                return;
            }
            Request::Interfaces => {
                self.in_flight.interfaces = None;
                self.interfaces_error = Some(error.to_string());
                return;
            }
            // The change may have ended meanwhile (the countdown ran out):
            // what runs now tells.
            Request::Confirm | Request::Rollback => {
                self.busy = None;
                if self.applied_draft.is_some() {
                    self.restore_draft = Some(
                        "Your change was rolled back (not confirmed in time). It is kept in the draft: a applies it again, x discards it."
                            .into(),
                    );
                }
                self.in_flight.config = None;
                if matches!(request, Request::Confirm) {
                    "confirm"
                } else {
                    "rollback"
                }
            }
            Request::Subscribe => "log subscription",
            Request::Unblock(_) => "unblock",
            Request::UpnpClose(_) => "closing a port",
            Request::RenewBoxInterface(_) => "asking for an address",
            Request::BreakoutForget(_) => "forgetting the verdicts of the breakout check",
            Request::Backup | Request::Restore(_) => "backup",
            Request::ProbeNow => "MTU probe",
            Request::Perf(_) | Request::Speedtest(_) => {
                // Said in its window.
                self.measured(
                    Some(request),
                    vec![format!("The measurement failed: {error}")],
                );
                return;
            }
            Request::Tune(_) => "optimizing the tunnel",
            Request::Validate(_) | Request::Apply(_) | Request::ApplyFiles(_) => "apply",
            Request::Invite(_) => {
                if let Some(mut form) = self.invite_pending.take() {
                    form.set_note_error(match error {
                        ClientError::Api(e) => e.message.clone(),
                        other => other.to_string(),
                    });
                    // Over a window that loses nothing; else kept for i.
                    if self.modal.as_ref().is_none_or(Modal::loses_nothing) {
                        self.modal = Some(Modal::Form(form));
                        return;
                    }
                    self.invite_pending = Some(form);
                    self.say(
                        MessageKind::Error,
                        format!("The invitation was refused: {error}. i shows the form again."),
                    );
                    return;
                }
                "invitation"
            }
            // The list has them without the public addresses.
            Request::InvitesPublic => return,
            Request::Invites | Request::DeleteInvite(_) => "invitation",
            Request::Networks | Request::AddNetwork(_) | Request::RemoveNetwork(_) => "networks",
            Request::Join(_) => {
                let text = match error {
                    ClientError::Api(e) => e.message.clone(),
                    other => other.to_string(),
                };
                // Back to the step that fixes it.
                self.wizard.step = if text.contains("another name")
                    || text.contains("already site")
                    || text.contains("site name")
                {
                    Step::Name
                } else {
                    Step::Summary
                };
                self.wizard.error = Some(text);
                return;
            }
            Request::Reset => {
                self.busy = None;
                "reset"
            }
            Request::ChangeDiff(p) => {
                if let Some(Modal::Change {
                    revision, lines, ..
                }) = &mut self.modal
                    && *revision == p.revision
                {
                    *lines = Some(vec![crate::tui::diff::DiffLine {
                        kind: crate::tui::diff::DiffKind::Note,
                        text: error.to_string(),
                    }]);
                    return;
                }
                "the changes of the network"
            }
            Request::Changes | Request::RevisionText(_) => "the changes of the network",
        };
        self.say(MessageKind::Error, format!("{what} failed: {error}"));
    }

    fn on_status(&mut self, mut status: Status, fx: &mut Vec<Effect>) {
        self.in_flight.status = None;
        // Why other sites refuse, as long as a daemon of this version keeps
        // it (an older one does not cut it).
        let cut = |reason: &mut Option<String>| {
            if let Some(r) = reason {
                *r = wanderlan_core::text::cut_bytes(r, wanderlan_core::text::REASON_BYTES);
            }
        };
        cut(&mut status.sync_problem);
        for peer in &mut status.peers {
            cut(&mut peer.refused);
            cut(&mut peer.sync_error);
        }
        self.macs.total = status.mac_table_total;
        // Any change of what runs, also of local.toml alone (by the CLI).
        let seen = (
            status.revision,
            format!("{}{}", status.fingerprint, status.local_fingerprint),
            status.pending.is_some(),
            status.state,
        );
        if self.seen.as_ref() != Some(&seen) {
            if self.seen.is_some() {
                self.request_config(fx);
                // A new revision is in the list of the changes.
                if self.log.show_changes {
                    self.request_changes(fx);
                }
            }
            self.seen = Some(seen);
        }
        let had_pending = self.pending().is_some();
        let join_ended = self.follow_join(&status);
        if had_pending && status.pending.is_none() && !join_ended {
            // A join ended: whether the site is there the configuration
            // tells (requested with the status change).
            if let Some(ChangeSource::Join { site }) = self.pending().map(|p| p.source.clone()) {
                self.join_ended = Some(site);
            }
            if self.busy.is_none() {
                self.on_pending_ended(status.state, fx);
            }
        }
        // The answer to the apply from here belongs to the change that
        // waits since: one in its place (that one confirmed or rolled back
        // elsewhere and another applied between two statuses) runs other
        // content and does not get its label.
        if self.unconfirmed.is_some()
            && status
                .pending
                .as_ref()
                .is_some_and(|p| p.source == ChangeSource::Local)
        {
            let runs = format!(
                "{} {} {}",
                status.revision, status.fingerprint, status.local_fingerprint
            );
            match &self.unconfirmed_runs {
                None => self.unconfirmed_runs = Some(runs),
                Some(before) if *before != runs => self.unconfirmed = None,
                Some(_) => {}
            }
        }
        if status.invites == 0 {
            self.invitation = None;
        }
        // A code was used or deleted elsewhere: which one the list tells.
        let fewer = self
            .status
            .as_ref()
            .is_some_and(|old| status.invites < old.invites);
        if fewer && self.invitation.is_some() {
            self.ask_invites(fx);
        }
        if !self.wizard_offered {
            self.wizard_offered = true;
            if status.state == SiteState::Unconfigured {
                self.view = View::Setup;
                self.wizard
                    .prefill(&hostinfo::hostname(), hostinfo::host_addresses());
                self.request_interfaces(fx);
            }
        }
        self.wizard.bridge.clone_from(&status.bridge);
        self.tuning_ended(&status);
        // The cursor of the overview stays on its peer or site, also when
        // rows come or go above it.
        let item = self.overview_item();
        let count = status.peers.len() + status.sites.len();
        self.lane_rates.update(&status, std::time::Instant::now());
        self.status = Some(status);
        let found = item.and_then(|(peer, name)| {
            let status = self.status.as_ref()?;
            if peer {
                status.peers.iter().position(|p| p.name == name)
            } else {
                self.overview_sites()
                    .iter()
                    .position(|s| s.name == name)
                    .map(|i| status.peers.len() + i)
            }
        });
        self.overview_selected = found
            .unwrap_or(self.overview_selected)
            .min(count.saturating_sub(1));
    }

    /// How the join of this site goes (after the Joined answer): confirmed
    /// once the status is configured without a pending change (to the
    /// overview), rolled back once it is unconfigured again after it was
    /// configured (back to the summary, with what to check). True when it
    /// ended now.
    fn follow_join(&mut self, status: &Status) -> bool {
        if self.wizard.step != Step::Joining {
            self.join_wait = None;
            return false;
        }
        let Some((joined, configured, note)) = &mut self.join_wait else {
            return false;
        };
        if status.state != SiteState::Unconfigured {
            *configured = true;
            if let Some(p) = &status.pending {
                // Kept for the rollback (its status has none).
                if p.note.is_some() {
                    note.clone_from(&p.note);
                }
                return false;
            }
            let text = format!(
                "Joined via {} as {} ({} sites).",
                joined.via, joined.site, joined.sites
            );
            self.join_wait = None;
            self.wizard = Wizard::new();
            self.view = View::Overview;
            self.say(MessageKind::Success, text);
            return true;
        }
        // A status from before the join is unconfigured too.
        if !*configured {
            return false;
        }
        let target = wanderlan_core::join::parse_target(
            self.wizard.target.value(),
            wanderlan_core::config::DEFAULT_CONTROL_PORT,
        )
        .unwrap_or_else(|_| {
            std::net::SocketAddr::from(([0, 0, 0, 0], wanderlan_core::config::DEFAULT_CONTROL_PORT))
        });
        let text = crate::report::join_rolled_back(&joined.via, target, note.as_deref());
        self.join_wait = None;
        self.joined_hint = None;
        self.wizard.step = Step::Summary;
        self.wizard.error = Some(text);
        if self.view != View::Setup {
            self.say(
                MessageKind::Error,
                format!(
                    "The join was rolled back: the setup ({}) says what to check.",
                    View::Setup.key()
                ),
            );
        }
        true
    }

    /// The pending change disappeared without a confirm/rollback from here:
    /// the timer ran out or someone else decided.
    fn on_pending_ended(&mut self, state: SiteState, fx: &mut Vec<Effect>) {
        self.unconfirmed = None;
        if let Some(Modal::Review(review)) = &self.modal
            && matches!(review.state, ReviewState::Applied(_))
        {
            self.modal = None;
        }
        if self.wizard.step == Step::Applied {
            if state == SiteState::Unconfigured {
                self.wizard.step = Step::Summary;
                self.say(
                    MessageKind::Error,
                    "The setup was rolled back because it was not confirmed in time.",
                );
            } else {
                self.setup_done(fx);
            }
            return;
        }
        if self.applied_draft.is_some() {
            // Ours: the configuration (requested with the status) tells
            // whether it is still in effect.
            self.restore_draft = Some(
                "Your change was rolled back (not confirmed in time). It is kept in the draft: a applies it again, x discards it."
                    .into(),
            );
            self.request_config(fx);
            return;
        }
        self.say(
            MessageKind::Info,
            "The pending change was confirmed or rolled back (see the log).",
        );
    }

    /// Our own confirm/rollback ended the pending change.
    fn clear_pending(&mut self) {
        if let Some(status) = &mut self.status {
            status.pending = None;
        }
    }

    fn on_config(&mut self, texts: &ConfigTexts, fx: &mut Vec<Effect>) {
        self.in_flight.config = None;
        let running = match Running::parse(texts) {
            Ok(r) => r,
            Err(e) => {
                self.say(MessageKind::Error, e);
                return;
            }
        };
        let keep = match (&self.draft, &self.running) {
            (Some(d), Some(old)) => d.differs_from(old) && d.differs_from(&running),
            _ => false,
        };
        // The selected rows, to find them again in the new draft.
        let selection = self.selection();
        let before = self.draft.clone();
        let restored = match (self.restore_draft.take(), self.applied_draft.take()) {
            // Not in effect: rolled back; the edits come back, with what
            // was edited during the countdown (the draft builds on it).
            (Some(message), Some(applied)) if applied.differs_from(&running) => {
                let edited_since = self.draft.as_ref().is_some_and(|d| {
                    !same_network(&d.network, &applied.network) || d.local != applied.local
                });
                let mut back = match &self.draft {
                    Some(d) if edited_since => d.clone(),
                    _ => applied,
                };
                back.rebase(&running);
                self.say(MessageKind::Info, message);
                Some(back)
            }
            (Some(_), Some(_)) => {
                self.say(MessageKind::Success, "Your change was confirmed.");
                None
            }
            (None, applied) => {
                self.applied_draft = applied;
                None
            }
            (Some(_), None) => None,
        };
        // Changed in content (not only a new revision, e.g. by a confirm);
        // local.toml alone counts too (`wanderlan settings`).
        let moved_on = self.running.as_ref().is_some_and(|old| {
            old.local != running.local
                || match (&old.network, &running.network) {
                    (Some(a), Some(b)) => !same_network(a, b),
                    (a, b) => a.is_some() != b.is_some(),
                }
        });
        if let Some(draft) = restored {
            self.draft = Some(draft);
        } else if !keep {
            self.draft = Draft::from_running(&running);
        } else if !moved_on && let Some(draft) = &mut self.draft {
            // Only a new revision: the draft builds on it.
            draft.rebase(&running);
        } else if let Some(draft) = &mut self.draft {
            // Changed elsewhere while edited here: the edits move onto it,
            // so the review shows only them and the apply fits.
            let Rebased {
                both,
                removed,
                moved,
            } = draft.rebase_onto(&running);
            // (First: the status line shows the begin of a long message.)
            let mut text = match removed.as_slice() {
                [] => String::new(),
                [site] => {
                    format!("Site {site} was removed elsewhere: your edits of it are gone. ")
                }
                sites => format!(
                    "Sites {} were removed elsewhere: your edits of them are gone. ",
                    sites.join(", ")
                ),
            };
            match moved.as_slice() {
                [] => {}
                [site] => {
                    let _ = write!(text, "{site} is a client of this site now. ");
                }
                sites => {
                    let _ = write!(text, "{} are clients of this site now. ", sites.join(", "));
                }
            }
            let _ = write!(
                text,
                "The configuration changed (revision {}) while you edited; your draft now builds on it",
                running.revision
            );
            if !both.is_empty() {
                let _ = write!(
                    text,
                    ", your edits of {} replace the newer ones",
                    both.join(", ")
                );
            }
            text.push('.');
            self.say(MessageKind::Info, text);
        }
        let configured = running.network.is_some();
        self.running = Some(running);
        self.restore_selection(&selection);
        self.clamp_selection();
        if self.draft != before {
            self.refresh_review();
        }
        self.apply_if_settled(fx);
        if let Some(site) = self.join_ended.take() {
            let me = self.me();
            // Online or not, and whether this site may take it online: with
            // "only the client" only the new site may.
            let joined = self
                .running
                .as_ref()
                .and_then(|r| r.network.as_ref())
                .and_then(|n| {
                    let entry = n.find(&site).ok()?;
                    let may = me.is_none_or(|me| policy::may_change(n, entry, me));
                    Some((entry.online, may))
                });
            match joined {
                Some((false, true)) => self.say(
                    MessageKind::Success,
                    format!(
                        "{site} joined. It starts offline: o on it in the Overview takes it online (then Enter and c)."
                    ),
                ),
                Some((false, false)) => self.say(
                    MessageKind::Success,
                    format!(
                        "{site} joined. It starts offline: only the new site may take itself online (there: o on {site} in the Overview, then Enter and c)."
                    ),
                ),
                Some((true, _)) => self.say(MessageKind::Success, format!("{site} joined.")),
                None => self.say(
                    MessageKind::Info,
                    format!("The join of {site} did not complete (it did not answer in time); its code works again."),
                ),
            }
        }
        self.say_joined_hint();
        if configured && std::mem::take(&mut self.invite_after_setup) {
            self.modal = None;
            self.invite();
        }
    }

    fn on_interfaces(&mut self, list: Vec<Interface>) {
        self.in_flight.interfaces = None;
        self.interfaces = list;
        self.interfaces_loaded = true;
        self.interfaces_error = None;
        // The list may be shorter now: the cursor stays on it ("other").
        if let (Some(Modal::Ports(picker)), Some(draft)) = (&mut self.modal, &self.draft) {
            let rows = picker.rows(draft, &self.interfaces).len();
            picker.cursor = picker.cursor.min(rows);
        }
    }

    fn on_applied(&mut self, applied: Applied, fx: &mut Vec<Effect>) {
        let setting = self.setting_applying();
        if setting {
            self.setting_pending = None;
        }
        self.busy = None;
        let secs = applied.confirm_within_secs;
        let label = self
            .applying
            .take()
            .unwrap_or_else(|| "the change".to_string());
        // Only the review that applies gets the answer (not one opened
        // while a setting was applied).
        let mut shown = None;
        if !setting
            && let Some(Modal::Review(review)) = &mut self.modal
            && review.state == ReviewState::Applying
        {
            review.state = ReviewState::Applied(applied.clone());
            review.scroll = 0;
            shown = Some(review.clone());
        }
        let origin = shown.as_ref().map_or(Origin::Draft, |r| r.origin);
        // Kept for `a` while the change waits (a setting opens no window).
        self.unconfirmed_runs = None;
        self.unconfirmed = Some(shown.unwrap_or_else(|| Review {
            origin,
            label: label.clone(),
            network: String::new(),
            local: String::new(),
            base_revision: 0,
            commit_timeout: std::time::Duration::ZERO,
            lines: Vec::new(),
            problems: Vec::new(),
            scroll: 0,
            state: ReviewState::Applied(applied.clone()),
        }));
        if origin == Origin::Wizard {
            self.wizard.step = Step::Applied;
        }
        let warnings = match applied.warnings.len() {
            0 => String::new(),
            1 => ", 1 warning".to_string(),
            n => format!(", {n} warnings"),
        };
        self.say(
            MessageKind::Success,
            format!(
                "Applied: {label}{warnings}. Press c within {secs} s to keep it (a shows what it did), otherwise it is rolled back."
            ),
        );
        self.request_status(fx);
        self.request_config(fx);
    }

    fn on_apply_failed(&mut self, error: ClientError, fx: &mut Vec<Effect>) {
        let setting = self.setting_applying();
        self.busy = None;
        self.applied_draft = None;
        // Refused because the configuration moved on: the new one, so that
        // the draft builds on it.
        self.request_config(fx);
        let error = match error {
            ClientError::Api(e) => e,
            other => ApiError::new(other.to_string()),
        };
        // A setting: its form comes back with the reason, over a window
        // that loses nothing; else when the setting opens again.
        if setting && let Some(mut form) = self.setting_pending.take() {
            form.set_note_error(error.message.clone());
            form.notes
                .extend(error.diagnostics.iter().filter(|d| d.is_error()).cloned());
            if self.modal.as_ref().is_none_or(Modal::loses_nothing) {
                self.modal = Some(Modal::Form(form));
            } else {
                self.setting_pending = Some(form);
                self.say(
                    MessageKind::Error,
                    format!(
                        "The setting was refused: {error}; opening the setting again shows your input."
                    ),
                );
            }
            return;
        }
        match &mut self.modal {
            Some(Modal::Review(review)) => review.state = ReviewState::Failed(error),
            _ => self.say(MessageKind::Error, format!("apply failed: {error}")),
        }
    }

    fn on_confirmed(&mut self, confirmed: &Confirmed, fx: &mut Vec<Effect>) {
        self.busy = None;
        self.unconfirmed = None;
        self.clear_pending();
        self.applied_draft = None;
        self.restore_draft = None;
        if self.wizard.step == Step::Applied {
            self.setup_done(fx);
        } else {
            self.say(
                MessageKind::Success,
                format!(
                    "Confirmed: network revision {} is in effect.",
                    confirmed.revision
                ),
            );
        }
        self.request_status(fx);
        self.request_config(fx);
    }

    /// The new network is confirmed: the invitation form for the next site
    /// opens as soon as the running configuration arrived (it needs it).
    fn setup_done(&mut self, fx: &mut Vec<Effect>) {
        self.wizard = Wizard::new();
        self.view = View::Sites;
        self.invite_after_setup = true;
        self.say(
            MessageKind::Success,
            "Setup complete. Invite the next site: its rules, and who may change them (Esc: later, i).",
        );
        self.request_config(fx);
    }

    fn on_invitation(&mut self, invitation: Invitation, fx: &mut Vec<Effect>) {
        self.say(
            MessageKind::Success,
            format!(
                "Invitation {} created; the list shows the command for the new site.",
                invitation.code
            ),
        );
        // The list with the new code selected: the command stays readable.
        if self.modal.is_none() {
            self.modal = Some(Modal::Invites { selected: 0 });
            self.select_invite = Some(invitation.code.clone());
            self.ask_invites(fx);
        }
        self.invitation = Some(invitation);
        self.request_status(fx);
    }

    /// Stores the traffic per VLAN and records one sample per VLAN (an
    /// answer without ports, e.g. after a read error, keeps the history).
    fn on_vlan_traffic(&mut self, params: &VlanTrafficParams, traffic: VlanTraffic) {
        // Asked for another window before: not what this one shows.
        if self.vlan_traffic_for.as_ref() != Some(params) {
            return;
        }
        self.in_flight.vlans = None;
        self.vlan_traffic_error = None;
        // Only the VLAN the window shows.
        let shown = params.vid;
        self.vlan_history.retain(|vid, _| Some(*vid) == shown);
        // One point per sample of the daemon, at its time: an answer with
        // the sample before (asked again within 2 s) or without rates adds
        // none.
        if let Some(vid) = shown
            && traffic.available
            && !traffic.ports.is_empty()
            && let Some(at) = traffic.sampled_ms
            && self
                .vlan_history
                .get(&vid)
                .and_then(|h| h.back())
                .is_none_or(|last| at > last.0)
        {
            let oldest = at.saturating_sub(crate::tui::history::KEEP_MS);
            let (rx_bps, tx_bps) = traffic::vlan_tunnel_totals(&traffic)
                .get(&vid)
                .copied()
                .unwrap_or_default();
            let samples = self.vlan_history.entry(vid).or_default();
            samples.push_back(TrafficPoint(at, rx_bps, tx_bps));
            while samples.front().is_some_and(|p| p.0 < oldest) || samples.len() > VLAN_HISTORY_MAX
            {
                samples.pop_front();
            }
        }
        self.vlan_traffic = Some(traffic);
    }

    /// The inviting site took this one in: the setup waits until it is
    /// confirmed (once that site answers) or rolled back, see
    /// [`App::follow_join`].
    fn on_joined(&mut self, joined: &Joined, fx: &mut Vec<Effect>) {
        self.join_wait = Some((joined.clone(), false, None));
        self.say(
            MessageKind::Success,
            format!(
                "{via} accepted: this site is {site} ({} sites); confirmed as soon as {via} answers.",
                joined.sites,
                via = joined.via,
                site = joined.site,
            ),
        );
        // Who may take it online the configuration (requested now) tells.
        self.joined_hint = Some((joined.via.clone(), joined.site.clone()));
        self.request_status(fx);
        self.request_config(fx);
    }

    /// Once the configuration of a site that just joined here arrived: who
    /// may take it online, this site, its server or both (see
    /// [`policy::may_change`]).
    fn say_joined_hint(&mut self) {
        let Some((via, site)) = &self.joined_hint else {
            return;
        };
        let Some(running) = self.running.as_ref() else {
            return;
        };
        let (Some(network), Some(me)) = (running.network.as_ref(), running.local.self_id) else {
            // An answer from before the join: the next one tells.
            return;
        };
        let entry = network.site(me);
        let sides = entry.and_then(|entry| {
            let server = policy::server_of(network, entry)?;
            Some((
                entry.online,
                policy::may_change(network, entry, me),
                policy::may_change(network, entry, server),
            ))
        });
        let how = format!("o on {site} in the Overview, then Enter and c");
        let text = match sides {
            Some((false, true, false)) => Some(format!(
                "{site} starts offline: its tunnel stays down until it is taken online here ({how})."
            )),
            Some((false, true, true)) => Some(format!(
                "{site} starts offline: its tunnel stays down until it is taken online, here or on {via} ({how})."
            )),
            Some((false, false, _)) => Some(format!(
                "{site} starts offline: its tunnel stays down until {via} takes it online (there: {how})."
            )),
            // Online already, or not a client (another network since).
            _ => None,
        };
        self.joined_hint = None;
        if let Some(text) = text {
            self.say(MessageKind::Success, text);
        }
    }

    fn on_reset(&mut self, report: &ResetReport, fx: &mut Vec<Effect>) {
        self.busy = None;
        // Nothing of the old network is left to edit or to apply.
        self.draft = None;
        self.applied_draft = None;
        self.restore_draft = None;
        self.modal = None;
        self.wizard = Wizard::new();
        self.wizard
            .prefill(&hostinfo::hostname(), hostinfo::host_addresses());
        self.invitation = None;
        self.view = View::Setup;
        if report.problems.is_empty() {
            self.say(
                MessageKind::Success,
                "Reset done: this site is unconfigured again.",
            );
        } else {
            self.say(
                MessageKind::Error,
                format!(
                    "Reset incomplete: {}. Press R again; the log ({}) has details.",
                    report.problems.join("; "),
                    View::Log.key()
                ),
            );
        }
        self.request_status(fx);
        self.request_config(fx);
        self.request_interfaces(fx);
    }

    fn on_rolled_back(&mut self, fx: &mut Vec<Effect>) {
        // What was rolled back (the status from before tells it).
        let first = self
            .status
            .as_ref()
            .and_then(|s| s.pending.as_ref())
            .is_some_and(|p| p.first);
        self.busy = None;
        self.unconfirmed = None;
        self.clear_pending();
        if self.wizard.step == Step::Applied {
            self.wizard.step = Step::Summary;
        }
        if self.applied_draft.is_some() {
            self.restore_draft = Some(
                "Rolled back. Your change is kept in the draft: a applies it again, x discards it."
                    .into(),
            );
        }
        self.say(MessageKind::Success, crate::cli::rolled_back(!first));
        self.request_status(fx);
        self.request_config(fx);
    }
}
