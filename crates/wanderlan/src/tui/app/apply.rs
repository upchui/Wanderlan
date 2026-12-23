//! Applying a change, confirming it or rolling it back; the settings of
//! this host are applied at once.

use wanderlan_core::api::{ApplyParams, ChangeSource, ConfigInput, Request, SiteIdentity};
use wanderlan_core::policy;

use super::*;
use crate::tui::draft::Draft;

/// What became of a setting that was saved (see [`App::apply_setting`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SettingApply {
    /// Sent to the daemon: the window closes, the answer tells the rest.
    Sent,
    /// Nothing to apply: the window closes.
    Unchanged,
    /// Not now (offline, busy, a change waits): the window stays open.
    NotNow,
}

impl App {
    /// The review waited for a change of the daemon's own to settle: it is
    /// done, so the draft (rebuilt on what runs now) is applied.
    pub(super) fn apply_if_settled(&mut self, fx: &mut Vec<Effect>) {
        if !self.apply_when_settled || self.pending().is_some() || self.busy.is_some() {
            return;
        }
        self.apply_when_settled = false;
        // Only into the review that waits (another window stays as it is).
        if let Some(Modal::Review(review)) = &mut self.modal
            && review.state == ReviewState::Ready
        {
            let mut review = review.clone();
            self.start_apply(&mut review, fx);
            self.modal = Some(Modal::Review(review));
        }
    }

    /// An open review of the draft that has not been applied yet shows the
    /// draft as it is now (it was rebased or restored).
    pub(super) fn refresh_review(&mut self) {
        if let Some(Modal::Review(r)) = &self.modal
            && r.origin == Origin::Draft
            && matches!(r.state, ReviewState::Ready | ReviewState::Failed(_))
        {
            self.modal = None;
            self.open_review();
        }
    }

    /// True (with a message) while a reset runs: nothing else is sent.
    pub(super) fn refuse_while_busy(&mut self) -> bool {
        if self.busy == Some(Busy::Resetting) {
            self.say(MessageKind::Info, "The reset is still running.");
            return true;
        }
        false
    }

    /// True if c and r reach the pending change in the window that is
    /// open: no text is typed there and nothing would be lost by closing it.
    pub fn confirm_keys_live(&self) -> bool {
        let wizard_text = self.view == View::Setup
            && self.is_connected()
            && self.status.is_some()
            && self.wizard.captures_text(&self.interfaces);
        match &self.modal {
            None => !self.typing() && !wizard_text,
            Some(Modal::Form(_) | Modal::Ask(_) | Modal::Uplinks(_)) => false,
            Some(Modal::Review(r)) => r.state != ReviewState::Applying,
            Some(Modal::Ports(p)) => {
                !p.changed()
                    && self
                        .draft
                        .as_ref()
                        .is_some_and(|d| p.cursor < p.rows(d, &self.interfaces).len())
            }
            Some(_) => true,
        }
    }

    pub(super) fn ask_discard(&mut self) {
        if !self.draft_dirty() {
            self.say(MessageKind::Info, "The draft has no changes.");
            return;
        }
        self.modal = Some(Modal::Ask(Ask {
            title: "Discard draft".into(),
            text: "Throw away all changes in the draft and start again from the running configuration?"
                .into(),
            action: AskAction::Discard,
        }));
    }

    pub(super) fn blocked_by_pending(&mut self) -> bool {
        if let Some(p) = self.pending()
            && p.source != ChangeSource::Local
        {
            let what = match &p.source {
                ChangeSource::Sync { peer } => format!("A change from \"{peer}\""),
                ChangeSource::Join { site } => format!("The join of \"{site}\""),
                ChangeSource::Local => String::new(),
            };
            let text = format!(
                "{what} is confirmed by itself as soon as the other side answers ({} s at most); the apply follows then.",
                p.remaining_secs
            );
            self.say(MessageKind::Info, text);
            return true;
        }
        if let Some(p) = self.pending() {
            let keys = if self.confirm_keys_live() {
                "confirm it (c) or roll it back (r) first"
            } else {
                "close this window (Esc), then confirm it (c) or roll it back (r)"
            };
            let text = format!(
                "A change is waiting for confirmation ({} s left): {keys}.",
                p.remaining_secs
            );
            self.say(MessageKind::Error, text);
            return true;
        }
        false
    }

    pub(super) fn open_review(&mut self) {
        if !self.is_connected() {
            self.say(MessageKind::Error, "Not connected to the daemon.");
            return;
        }
        // A change of this site waits: what it did, again.
        if let Some(p) = self.pending()
            && p.source == ChangeSource::Local
        {
            match self.unconfirmed().cloned() {
                Some(review) => self.modal = Some(Modal::Review(review)),
                None => {
                    let text = format!(
                        "A change is waiting for confirmation ({} s left): c keeps it, r rolls it back; the log ({}) lists what it changed.",
                        p.remaining_secs,
                        View::Log.key()
                    );
                    self.say(MessageKind::Info, text);
                }
            }
            return;
        }
        if self.refuse_while_busy() || self.blocked_by_pending() {
            return;
        }
        let Some(draft) = &self.draft else {
            self.not_configured();
            return;
        };
        if !self.draft_dirty() {
            self.say(
                MessageKind::Info,
                format!(
                    "The draft has no changes. Edit sites ({}) or VLANs ({}) first.",
                    View::Sites.key(),
                    View::Vlans.key()
                ),
            );
            return;
        }
        if let Some(running) = &self.running
            && let Some(old) = &running.network
            && let Some(me) = running.local.self_id
            && let Err(e) = policy::check_edit(old, &draft.network, me)
        {
            self.say(MessageKind::Error, e);
            return;
        }
        let Some(draft) = &self.draft else { return };
        let label = match draft.changes(self.running.as_ref()) {
            0 => "the draft".to_string(),
            1 => "the draft (1 change)".to_string(),
            n => format!("the draft ({n} changes)"),
        };
        self.modal = Some(Modal::Review(Review {
            origin: Origin::Draft,
            label,
            network: draft.network_text(),
            local: draft.local_text(),
            base_revision: draft.base_revision,
            commit_timeout: draft
                .local
                .commit_timeout
                .unwrap_or(draft.network.commit_timeout),
            lines: draft.diff(self.running.as_ref()),
            problems: draft.diagnostics.clone(),
            scroll: 0,
            state: ReviewState::Ready,
        }));
    }

    /// True (with a message) while the daemon is not reachable.
    fn refuse_offline(&mut self) -> bool {
        if self.is_connected() {
            return false;
        }
        self.say(
            MessageKind::Error,
            "Not connected to the daemon; the pending change cannot be confirmed or rolled back now.",
        );
        true
    }

    pub(super) fn confirm(&mut self, fx: &mut Vec<Effect>) {
        if self.refuse_offline() {
            return;
        }
        if self.pending().is_none() {
            self.say(MessageKind::Info, "No change is waiting for confirmation.");
            return;
        }
        if self.busy.is_none() {
            self.busy = Some(Busy::Confirming);
            fx.push(Effect::Request(Request::Confirm));
        }
    }

    /// The question before rolling the pending change back, or a message
    /// that there is none.
    pub(super) fn ask_rollback(&mut self) -> Option<Modal> {
        if self.refuse_offline() {
            return None;
        }
        if self.pending().is_none() {
            self.say(MessageKind::Info, "No change is waiting for confirmation.");
            return None;
        }
        Some(Modal::Ask(Ask {
            title: "Roll back".into(),
            text: "Roll the pending change back now? The configuration before it applies again."
                .into(),
            action: AskAction::Rollback,
        }))
    }

    pub(super) fn rollback(&mut self, fx: &mut Vec<Effect>) {
        if self.pending().is_none() {
            self.say(MessageKind::Info, "No change is waiting for confirmation.");
            return;
        }
        if self.busy.is_none() {
            self.busy = Some(Busy::RollingBack);
            fx.push(Effect::Request(Request::Rollback));
        }
    }

    /// Sends the reviewed configuration to the daemon, unless it is invalid
    /// or another change is still waiting for confirmation.
    pub(super) fn start_apply(&mut self, review: &mut Review, fx: &mut Vec<Effect>) {
        if !review.is_valid() {
            return;
        }
        if self.blocked_by_pending() {
            // A change of the daemon's own: applied once it is done.
            self.apply_when_settled = self
                .pending()
                .is_some_and(|p| p.source != ChangeSource::Local);
            return;
        }
        // One apply at a time: the answer goes to the one that runs.
        if self.busy.is_some() {
            self.say(MessageKind::Info, "Still busy; try again in a moment.");
            return;
        }
        review.state = ReviewState::Applying;
        if review.origin == Origin::Draft {
            // What comes back if the change is rolled back (also when the
            // answer to this request never arrives).
            self.applied_draft = self.draft.clone();
        }
        self.send_apply(
            review.network.clone(),
            review.local.clone(),
            review.base_revision,
            review.label.clone(),
            fx,
        );
    }

    /// Sends a configuration to the daemon; it answers with the countdown.
    /// `label` says what it changes (see [`Review::label`]).
    fn send_apply(
        &mut self,
        network: String,
        local: String,
        base_revision: u64,
        label: String,
        fx: &mut Vec<Effect>,
    ) {
        self.apply_when_settled = false;
        self.applying = Some(label);
        self.busy = Some(Busy::Applying);
        fx.push(Effect::Request(Request::Apply(ApplyParams {
            config: ConfigInput { network, local },
            base_revision: Some(base_revision),
            timeout_secs: None,
            identity: self.confirming.take(),
        })));
    }

    /// Takes the site `id` added by hand online with the identity `key` its
    /// box offers, which the user confirmed (like `wanderlan online <site>
    /// --identity <key>`): at once, from the running configuration (the
    /// draft keeps its own edits). It must be confirmed (c) like every
    /// change.
    pub(super) fn confirm_identity(&mut self, id: SiteId, key: SiteId, fx: &mut Vec<Effect>) {
        if self.refuse_offline() {
            return;
        }
        if let Some(p) = self.pending() {
            let text = format!(
                "A change is waiting for confirmation ({} s left): confirm it (c) or roll it back (r), then take the site online.",
                p.remaining_secs
            );
            self.say(MessageKind::Error, text);
            return;
        }
        if self.busy.is_some() {
            self.say(MessageKind::Info, "Still busy; try again in a moment.");
            return;
        }
        let Some(mut new) = self.running.as_ref().and_then(Draft::from_running) else {
            return;
        };
        let Some(site) = new.network.site_mut(id) else {
            return;
        };
        site.online = true;
        let name = site.name.clone();
        self.confirming = Some(SiteIdentity {
            site: name.clone(),
            identity: key.to_string(),
        });
        self.send_apply(
            new.network_text(),
            new.local_text(),
            new.base_revision,
            format!("{name} online with the identity of its box"),
            fx,
        );
    }

    /// Applies a setting of this host at once (like `wanderlan settings`):
    /// `new` is the running configuration with that change, the draft keeps
    /// its own edits. It must be confirmed (c) like every change. Not now,
    /// with a message, if it cannot be applied now (the form stays open).
    pub(super) fn apply_setting(&mut self, new: &Draft, fx: &mut Vec<Effect>) -> SettingApply {
        if self.refuse_offline() {
            return SettingApply::NotNow;
        }
        if let Some(p) = self.pending() {
            let text = format!(
                "A change is waiting for confirmation ({} s left): confirm it (c) or roll it back (r), then change the setting.",
                p.remaining_secs
            );
            self.say(MessageKind::Error, text);
            return SettingApply::NotNow;
        }
        if self.busy.is_some() {
            self.say(MessageKind::Info, "Still busy; try again in a moment.");
            return SettingApply::NotNow;
        }
        if self.running.as_ref().is_some_and(|r| !new.differs_from(r)) {
            self.say(MessageKind::Info, "Unchanged.");
            return SettingApply::Unchanged;
        }
        // The answer is about this one, not about one refused before.
        self.setting_pending = None;
        let label = self
            .running
            .as_ref()
            .and_then(Draft::from_running)
            .map_or_else(
                || "a setting of this host".to_string(),
                |old| crate::tui::ui::settings::changed(&old, new),
            );
        self.send_apply(
            new.network_text(),
            new.local_text(),
            new.base_revision,
            label,
            fx,
        );
        SettingApply::Sent
    }

    /// The join of this site that waits for the inviting site (see
    /// `App::follow_join`).
    pub fn joined(&self) -> Option<&Joined> {
        self.join_wait.as_ref().map(|(j, ..)| j)
    }

    /// What the change of this site waiting for confirmation did (the
    /// answer to its apply from here), while it waits.
    pub fn unconfirmed(&self) -> Option<&Review> {
        self.pending()
            .filter(|p| p.source == ChangeSource::Local)
            .and(self.unconfirmed.as_ref())
    }

    /// True if the apply that runs is that of a setting (see
    /// [`App::apply_setting`]), not that of a review.
    pub(super) fn setting_applying(&self) -> bool {
        self.busy == Some(Busy::Applying)
            && !matches!(&self.modal, Some(Modal::Review(r)) if r.state == ReviewState::Applying)
    }
}
