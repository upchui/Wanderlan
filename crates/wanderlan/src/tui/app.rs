//! Application state and logic of the TUI.
//!
//! There is no I/O in here: the event loop in `mod.rs` feeds [`Msg`]s
//! (keys, ticks, daemon answers and events) into [`App::update`] and executes
//! the [`Effect`]s it returns (connect, send a request, quit). This keeps all
//! behaviour unit-testable.

mod apply;
mod connection;
mod forms;
mod keys;
mod measure;
mod modals;
mod mouse;
mod responses;
mod rights;
mod rows;
mod types;

use std::collections::{BTreeMap, VecDeque};

use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use wanderlan_core::api::{
    ChangeSource, Interface, Invitation, Joined, PeerStatus, PendingChange, SiteState, Status,
    TrafficPoint, VlanTraffic, VlanTrafficParams,
};
use wanderlan_core::identity::SiteId;

use super::draft::{Draft, Running};
use super::filter::Filter;
use super::form::Form;
use super::history::{HistoryStore, Range};
use super::log::LogState;
use super::macs::MacState;
use super::wizard::{Step, Wizard};
use crate::service::Diagnosis;

pub use rows::Grouped;
use types::InFlight;
pub use types::{
    Ask, AskAction, Busy, Conn, Effect, MESSAGE_HISTORY, Measurement, Message, MessageKind, Modal,
    Msg, Origin, Reply, Review, ReviewState, Scrolls, View, tab_layout,
};

/// Ticks (seconds) between connection attempts while the daemon is down.
pub const RETRY_TICKS: u32 = 2;
/// Ticks a message stays in the status line.
const MESSAGE_TICKS: u32 = 10;
/// Ticks between MAC table refreshes while the MAC view is open.
const MAC_REFRESH_TICKS: u64 = 2;
/// Ticks between refreshes of the traffic per VLAN while a peer or a VLAN
/// is shown (the daemon samples every 2 s).
const VLAN_REFRESH_TICKS: u64 = 2;
/// Ticks after which an unanswered status request is sent again.
const STATUS_TIMEOUT_TICKS: u64 = 5;
/// Ticks after which an unanswered request (config, MACs, interfaces,
/// VLAN traffic) may be sent again.
const REQUEST_TIMEOUT_TICKS: u64 = 5;
/// Seconds left at which the countdown banner turns red.
pub const URGENT_SECS: u64 = 10;

/// Moves a selection in a list of `count` rows: Up/Down (j/k) one row,
/// PgUp/PgDn a `page`, Home/End to the ends. `None` if `code` does not
/// move.
pub fn nav(code: KeyCode, selected: usize, count: usize, page: usize) -> Option<usize> {
    let last = count.saturating_sub(1);
    Some(match code {
        KeyCode::Up | KeyCode::Char('k') => selected.saturating_sub(1),
        KeyCode::Down | KeyCode::Char('j') => (selected + 1).min(last),
        KeyCode::PageUp => selected.saturating_sub(page.max(1)),
        KeyCode::PageDown => (selected + page.max(1)).min(last),
        KeyCode::Home => 0,
        KeyCode::End => last,
        _ => return None,
    })
}

/// The whole state of the TUI.
#[derive(Debug, Clone)]
pub struct App {
    /// Socket path, for messages.
    pub socket: String,
    /// Mouse support enabled.
    pub mouse: bool,
    /// Current view.
    pub view: View,
    /// Connection state.
    pub conn: Conn,
    /// Failed connection attempts in a row.
    pub attempts: u32,
    /// Last status.
    pub status: Option<Status>,
    /// Running configuration.
    pub running: Option<Running>,
    /// The draft (none for an unconfigured site).
    pub draft: Option<Draft>,
    /// Interfaces of the host (wizard, local settings).
    pub interfaces: Vec<Interface>,
    /// True once the interface list arrived.
    pub interfaces_loaded: bool,
    /// Error listing the interfaces.
    pub interfaces_error: Option<String>,
    /// What systemd says about the daemon while it is not reachable.
    pub diagnosis: Option<Diagnosis>,
    /// Open the invitation form once the configuration of a new network
    /// arrived.
    invite_after_setup: bool,
    /// The event log.
    pub log: LogState,
    /// The MAC table.
    pub macs: MacState,
    /// Selected peer in the overview.
    pub overview_selected: usize,
    /// Selected site in the sites view.
    pub sites_selected: usize,
    /// Selected mapping in the VLAN view.
    pub maps_selected: usize,
    /// Selected row in the breakout view.
    pub breakouts_selected: usize,
    /// The VLAN view shows the tunnels instead of the mappings (`t`).
    pub vlans_tunnels: bool,
    /// Search in the Sites view.
    pub sites_filter: Filter,
    /// Search in the VLAN mappings.
    pub maps_filter: Filter,
    /// The VLAN mappings of one tunnel only (`f`): its client.
    pub maps_tunnel: Option<SiteId>,
    /// Search in the tunnels.
    pub tunnels_filter: Filter,
    /// Search in the breakouts.
    pub breakouts_filter: Filter,
    /// The breakouts of one tunnel only (`f`): its client.
    pub breakouts_tunnel: Option<SiteId>,
    /// Selected row in the NAT view (the port forwards).
    pub forwards_selected: usize,
    /// Search in the port forwards.
    pub forwards_filter: Filter,
    /// The port forwards of one tunnel only (`f`): its client.
    pub forwards_tunnel: Option<SiteId>,
    /// Selected tunnel in the VLAN view.
    pub tunnels_selected: usize,
    /// The setup wizard.
    pub wizard: Wizard,
    /// The invitation created last (shown in the overview while open).
    pub invitation: Option<Invitation>,
    /// The open invitations (list popup).
    pub invitations: Vec<Invitation>,
    /// The networks of this box, as listed last.
    pub networks: Vec<wanderlan_core::api::NetworkInfo>,
    /// The code to select once the list arrived (a new invitation).
    select_invite: Option<String>,
    /// The invitation form while its request runs (back if refused).
    invite_pending: Option<Form>,
    /// The form of a setting while its apply runs (back if refused), or
    /// refused while another window was open (back when it opens again).
    setting_pending: Option<Form>,
    /// The last measurement (`P`, `S`).
    pub measurement: Option<Measurement>,
    /// The traffic and round trips the daemon recorded (the graphs).
    pub recorded: HistoryStore,
    /// The traffic of each WireGuard lane now, from the statuses.
    pub lane_rates: crate::tui::lanes::LaneRates,
    /// The time range of the graphs (z).
    pub graph_range: Range,
    /// The traffic per VLAN and port, as read last for the window that is
    /// open (see [`App::vlan_traffic_wanted`]).
    pub vlan_traffic: Option<VlanTraffic>,
    /// What [`App::vlan_traffic`] is for (and asked for).
    vlan_traffic_for: Option<VlanTrafficParams>,
    /// Why it could not be read.
    pub vlan_traffic_error: Option<String>,
    /// Traffic history per VLAN (all ports), oldest first, by the time of
    /// the answers (the daemon counts per VLAN only while asked).
    pub vlan_history: BTreeMap<u16, VecDeque<TrafficPoint>>,
    /// Selected row in the settings view.
    pub settings_selected: usize,
    /// Popup, if any.
    pub modal: Option<Modal>,
    /// Scroll positions of the lists.
    pub scrolls: Scrolls,
    /// Status line message.
    pub message: Option<Message>,
    /// The last messages, newest first (`M`).
    pub messages: VecDeque<Message>,
    /// A running confirm/rollback/apply.
    pub busy: Option<Busy>,
    /// The terminal is smaller than the views need: only q and Ctrl-C act.
    pub too_small: bool,
    /// The draft that was applied last, until the change is confirmed:
    /// back into the draft if it is rolled back.
    applied_draft: Option<Draft>,
    /// The pending change ended without a confirm from here: once the
    /// configuration arrived, the applied draft comes back if it is not in
    /// effect (with this message).
    restore_draft: Option<String>,
    /// The review waits for a change from a peer or a join to settle,
    /// then applies.
    apply_when_settled: bool,
    /// What the apply that runs changes (see [`Review::label`]).
    applying: Option<String>,
    /// The identity a user confirmed for a site added by hand: sent with
    /// the next apply, which takes that site online.
    confirming: Option<wanderlan_core::api::SiteIdentity>,
    /// The answer to the last apply from here, as a review in the state
    /// Applied: `a` shows it again while the change waits.
    unconfirmed: Option<Review>,
    /// What runs while that change waits (revision and fingerprints, from
    /// the first status after its apply): another change in its place runs
    /// something else.
    unconfirmed_runs: Option<String>,
    /// A join to this site ended; the next configuration tells how.
    join_ended: Option<String>,
    /// This site joined (via, site): the configuration it runs tells who
    /// may take it online.
    joined_hint: Option<(String, String)>,
    /// The join of this site went through: the setup waits until it is
    /// confirmed or rolled back (the bool: a configured status was seen;
    /// the text: what the daemon said meanwhile of the inviting site).
    join_wait: Option<(Joined, bool, Option<String>)>,
    wizard_offered: bool,
    in_flight: InFlight,
    seen: Option<(u64, String, bool, SiteState)>,
    ticks: u64,
}

impl App {
    /// Creates the app; call [`App::start`] next.
    pub fn new(socket: impl Into<String>, mouse: bool) -> Self {
        Self {
            socket: socket.into(),
            mouse,
            view: View::Overview,
            conn: Conn::Connecting,
            attempts: 0,
            status: None,
            running: None,
            draft: None,
            interfaces: Vec::new(),
            interfaces_loaded: false,
            interfaces_error: None,
            diagnosis: None,
            invite_after_setup: false,
            log: LogState::default(),
            macs: MacState::default(),
            overview_selected: 0,
            sites_selected: 0,
            maps_selected: 0,
            breakouts_selected: 0,
            vlans_tunnels: false,
            sites_filter: Filter::default(),
            maps_filter: Filter::default(),
            maps_tunnel: None,
            tunnels_filter: Filter::default(),
            breakouts_filter: Filter::default(),
            breakouts_tunnel: None,
            forwards_selected: 0,
            forwards_filter: Filter::default(),
            forwards_tunnel: None,
            tunnels_selected: 0,
            wizard: Wizard::new(),
            invitation: None,
            invitations: Vec::new(),
            networks: Vec::new(),
            select_invite: None,
            invite_pending: None,
            setting_pending: None,
            measurement: None,
            recorded: HistoryStore::default(),
            lane_rates: crate::tui::lanes::LaneRates::default(),
            graph_range: Range::default(),
            vlan_traffic: None,
            vlan_traffic_for: None,
            vlan_traffic_error: None,
            vlan_history: BTreeMap::new(),
            settings_selected: 0,
            modal: None,
            scrolls: Scrolls::default(),
            message: None,
            messages: VecDeque::new(),
            busy: None,
            too_small: false,
            applied_draft: None,
            restore_draft: None,
            apply_when_settled: false,
            applying: None,
            confirming: None,
            unconfirmed: None,
            unconfirmed_runs: None,
            join_ended: None,
            joined_hint: None,
            join_wait: None,
            wizard_offered: false,
            in_flight: InFlight::default(),
            seen: None,
            ticks: 0,
        }
    }

    /// The first effects: connect.
    pub fn start(&mut self) -> Vec<Effect> {
        self.conn = Conn::Connecting;
        vec![Effect::Connect]
    }

    /// Processes one message.
    pub fn update(&mut self, msg: Msg) -> Vec<Effect> {
        let mut fx = Vec::new();
        match msg {
            Msg::Key(key) => self.on_key(&key, &mut fx),
            Msg::Mouse(mouse) => self.on_mouse(mouse, &mut fx),
            Msg::Paste(text) => self.on_paste(&text, &mut fx),
            Msg::Tick => self.on_tick(&mut fx),
            Msg::Connected => self.on_connected(&mut fx),
            Msg::ConnectFailed(e) | Msg::Disconnected(e) => self.on_down(&e, &mut fx),
            Msg::Diagnosis(d) => self.diagnosis = Some(d),
            Msg::Response { request, result } => self.on_response(request, result, &mut fx),
            Msg::Event(event) => self.log.push(event),
        }
        self.follow_vlan_window(&mut fx);
        // A result that came while another window was open: its window
        // once that one is closed.
        if self.modal.is_none()
            && let Some(m) = &mut self.measurement
            && m.unseen
        {
            m.unseen = false;
            self.modal = Some(Modal::Measurement { scroll: 0 });
        }
        fx
    }

    /// True while connected.
    pub fn is_connected(&self) -> bool {
        self.conn == Conn::Connected
    }

    /// True if the draft differs from the running configuration.
    pub fn draft_dirty(&self) -> bool {
        match (&self.draft, &self.running) {
            (Some(d), Some(r)) => d.differs_from(r),
            (Some(_), None) => true,
            (None, _) => false,
        }
    }

    /// True if the running configuration moved on since the draft was made.
    pub fn draft_stale(&self) -> bool {
        match (&self.draft, &self.running) {
            (Some(d), Some(r)) => d.base_revision != r.revision,
            _ => false,
        }
    }

    /// The change waiting for confirmation.
    pub fn pending(&self) -> Option<&PendingChange> {
        self.status.as_ref().and_then(|s| s.pending.as_ref())
    }

    /// Live data of the tunnel to a site.
    pub fn peer(&self, site: &str) -> Option<&PeerStatus> {
        self.status
            .as_ref()
            .and_then(|s| s.peers.iter().find(|p| p.name == site))
    }

    /// The peer selected in the overview.
    pub fn selected_peer(&self) -> Option<&PeerStatus> {
        self.status
            .as_ref()
            .and_then(|s| s.peers.get(self.overview_selected))
    }

    pub(crate) fn say(&mut self, kind: MessageKind, text: impl Into<String>) {
        let message = Message {
            kind,
            text: text.into(),
            ttl: MESSAGE_TICKS,
        };
        if self.messages.front().map(|m| &m.text) != Some(&message.text) {
            self.messages.push_front(message.clone());
            self.messages.truncate(MESSAGE_HISTORY);
        }
        self.message = Some(message);
    }

    /// True if a text field has the keys: that of a form, a search being
    /// typed, or a field of the setup.
    fn takes_text(&self) -> bool {
        match &self.modal {
            Some(Modal::Form(form)) => form.typing(),
            Some(_) => false,
            None => {
                self.typing()
                    || (self.view == View::Setup
                        && self.is_connected()
                        && self.status.is_some()
                        && self.wizard.captures_text(&self.interfaces))
            }
        }
    }

    /// Pasted text goes into the text field that has the keys, as typed
    /// (one line, see [`input::paste_text`]); elsewhere it would act as
    /// keys (a, y: apply the draft), so it is dropped.
    fn on_paste(&mut self, text: &str, fx: &mut Vec<Effect>) {
        if self.too_small {
            return;
        }
        if !self.takes_text() {
            self.say(
                MessageKind::Info,
                "A paste goes into a text field: open a form or press / first.",
            );
            return;
        }
        for c in super::input::paste_text(text).chars() {
            // A field that stops taking text (the setup went on) gets no
            // more of it.
            if !self.takes_text() {
                break;
            }
            self.on_key(&KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE), fx);
        }
    }

    fn on_key(&mut self, key: &KeyEvent, fx: &mut Vec<Effect>) {
        if key.kind == KeyEventKind::Release {
            return;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            fx.push(Effect::Quit);
            return;
        }
        // Too small: the screen says so; only q (and Ctrl-C) act.
        if self.too_small {
            if key.modifiers.is_empty()
                && key.code == KeyCode::Char('q')
                && self.quit_losses().is_empty()
            {
                fx.push(Effect::Quit);
            }
            return;
        }
        // The banner offers c and r: they work in every window that takes
        // no text and loses nothing when closed (forms: Esc first).
        if self.modal.is_some()
            && !matches!(self.modal, Some(Modal::Review(ref r)) if matches!(r.state, ReviewState::Applied(_)))
            && self.confirm_keys_live()
            && key.modifiers.is_empty()
            && self.pending().is_some()
        {
            match key.code {
                KeyCode::Char('c') => {
                    self.modal = None;
                    self.confirm(fx);
                    return;
                }
                KeyCode::Char('r') => {
                    self.modal = self.ask_rollback();
                    return;
                }
                _ => {}
            }
        }
        if let Some(modal) = self.modal.take() {
            self.modal = self.on_modal_key(modal, key, fx);
            return;
        }
        let unconfigured = self
            .status
            .as_ref()
            .is_some_and(|s| s.state == SiteState::Unconfigured);
        if self.view == View::Setup
            && self.is_connected()
            && self.status.is_some()
            && (unconfigured || self.wizard.step != Step::Welcome)
            && let Some(action) = self.wizard.handle_key(key, &self.interfaces)
        {
            self.on_wizard_action(action, fx);
            return;
        }
        if self.view == View::Macs && self.macs.editing {
            self.macs.handle_key(key);
            return;
        }
        if self.typing_filter().is_some() {
            // The selected breakout (port forward) stays selected while it
            // is shown.
            let before = (self.view == View::Breakout)
                .then(|| self.breakout_rows().get(self.breakouts_selected).copied())
                .flatten();
            let forward = (self.view == View::Nat)
                .then(|| self.selected_forward())
                .flatten();
            if let Some(filter) = self.typing_filter() {
                filter.handle_key(key);
            }
            if let Some(i) = before.and_then(|b| self.breakout_rows().iter().position(|x| *x == b))
            {
                self.breakouts_selected = i;
            }
            if let Some(i) = forward.and_then(|f| self.forward_position(&f)) {
                self.forwards_selected = i;
            }
            self.log.scroll = 0;
            self.clamp_selection();
            return;
        }
        if self.on_global_key(key, fx) {
            return;
        }
        match self.view {
            View::Overview => self.on_overview_key(key, fx),
            View::Sites => self.on_sites_key(key, fx),
            View::Vlans => self.on_vlans_key(key),
            View::Macs => {
                self.macs.handle_key(key);
            }
            View::Log => self.on_log_key(key, fx),
            View::Setup => self.on_setup_key(key, fx),
            View::Settings => self.on_settings_key(key, fx),
            View::Breakout => self.on_breakout_key(key),
            View::Nat => self.on_nat_key(key),
        }
    }
}

/// Text of the countdown banner, if a change waits for confirmation, at
/// most `width` long where it can: with what the change did (`label`) and
/// `a` to show it, if known.
pub fn banner_text(
    pending: &PendingChange,
    needs_esc: bool,
    label: Option<&str>,
    width: usize,
) -> String {
    let what = match &pending.source {
        ChangeSource::Local => "UNCONFIRMED CHANGE".to_string(),
        // Confirmed by the daemon itself once the other side answers.
        ChangeSource::Sync { peer } => {
            return format!(
                " CHANGE FROM {peer}: confirmed by itself once {peer} answers (at most {} s) ",
                pending.remaining_secs
            );
        }
        ChangeSource::Join { site } => {
            return format!(
                " SITE {site} JOINING: confirmed by itself once {site} answers (at most {} s) ",
                pending.remaining_secs
            );
        }
    };
    let keys = if needs_esc {
        "Esc, then c confirm / r roll back"
    } else {
        "c confirm  |  r roll back now"
    };
    let secs = pending.remaining_secs;
    let plain = format!(" {what}: rollback in {secs} s  |  {keys} ");
    let Some(label) = label.filter(|_| !needs_esc) else {
        return plain;
    };
    [
        format!(
            " UNCONFIRMED: {label}: rollback in {secs} s  |  c confirm  |  r roll back  |  a: what it did "
        ),
        format!(" {what}: rollback in {secs} s | c confirm | r roll back | a: what "),
    ]
    .into_iter()
    .find(|t| t.chars().count() <= width)
    .unwrap_or(plain)
}

#[cfg(test)]
mod tests;
