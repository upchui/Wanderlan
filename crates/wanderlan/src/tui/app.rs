//! Application state and logic of the TUI.
//!
//! There is no I/O in here: the event loop in `mod.rs` feeds [`Msg`]s
//! (keys, ticks, daemon answers and events) into [`App::update`] and executes
//! the [`Effect`]s it returns (connect, send a request, quit). This keeps all
//! behaviour unit-testable.

use std::time::Duration;

use crossterm::event::{
    KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
};
use std::collections::{BTreeMap, VecDeque};

use wanderlan_core::api::{
    ApiError, Applied, ApplyParams, ChangeSource, ConfigInput, ConfigTexts, Confirmed, Event,
    HistoryParams, Interface, Invitation, InviteParams, Joined, MacEntry, PeerStatus,
    PendingChange, PortState, Request, ResetReport, SiteState, SiteSummary, Status, TrafficPoint,
    UnblockParams, VlanTraffic,
};
use wanderlan_core::config::{Diagnostic, VlanMap, has_errors, render_local, render_network};
use wanderlan_core::identity::SiteId;
use wanderlan_core::policy;
use wanderlan_core::topology::{self, tunnel_name};

use super::diff::{self, DiffLine};
use super::draft::{Draft, Running, TunnelRow, same_network};
use super::filter::Filter;
use super::form::{Form, FormEvent, FormKind};
use super::format;
use super::history::{HistoryStore, Range};
use super::log::LogState;
use super::macs::MacState;
use super::ports::{PortPicker, PortTarget};
use super::traffic;
use super::ui::list;
use super::uplinks::UplinkPicker;
use super::wizard::{self, Mode, Step, Wizard};
use crate::client::ClientError;
use crate::hostinfo;
use crate::service::Diagnosis;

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

/// The views, reachable with the digit keys 1-8.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum View {
    /// Sites and live peer status.
    Overview,
    /// Sites, network and local settings.
    Sites,
    /// Shared VLANs and mappings.
    Vlans,
    /// Learned MAC addresses.
    Macs,
    /// Event log.
    Log,
    /// Setup wizard.
    Setup,
    /// All settings of the network and of this host.
    Settings,
    /// The local internet breakouts of the sites, per VLAN.
    Breakout,
}

impl View {
    /// All views in tab order.
    pub const ALL: [Self; 8] = [
        Self::Overview,
        Self::Sites,
        Self::Vlans,
        Self::Macs,
        Self::Log,
        Self::Setup,
        Self::Breakout,
        Self::Settings,
    ];

    /// Tab title.
    pub fn title(self) -> &'static str {
        match self {
            Self::Overview => "Overview",
            Self::Sites => "Sites",
            Self::Vlans => "VLANs",
            Self::Macs => "MACs",
            Self::Log => "Log",
            Self::Setup => "Setup",
            Self::Settings => "Settings",
            Self::Breakout => "Breakout",
        }
    }

    /// Position in [`View::ALL`].
    pub fn index(self) -> usize {
        Self::ALL
            .iter()
            .position(|v| *v == self)
            .unwrap_or_default()
    }

    fn offset(self, by: isize) -> Self {
        let n = Self::ALL.len().cast_signed();
        let i = (self.index().cast_signed() + by).rem_euclid(n);
        Self::ALL[i.cast_unsigned()]
    }
}

/// Text in front of the tabs.
pub const BRAND: &str = " wanderlan ";

/// One tab: its view, label, first and one-past-last column.
pub type Tab = (View, String, u16, u16);

/// The tabs of a tab bar `width` columns wide, and the brand in front of
/// them where it fits.
pub fn tab_layout(width: u16) -> (Option<&'static str>, Vec<Tab>) {
    let labels: Vec<(View, String)> = View::ALL
        .iter()
        .map(|&view| (view, format!(" {} {} ", view.index() + 1, view.title())))
        .collect();
    let total: usize = labels.iter().map(|(_, l)| l.len()).sum();
    let brand = (BRAND.len() + total <= usize::from(width)).then_some(BRAND);
    let mut x = u16::try_from(brand.map_or(0, str::len)).unwrap_or_default();
    let tabs = labels
        .into_iter()
        .map(|(view, label)| {
            let start = x;
            x += u16::try_from(label.len()).unwrap_or_default();
            (view, label, start, x)
        })
        .collect();
    (brand, tabs)
}

/// Connection to the daemon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Conn {
    /// A connection attempt is running.
    Connecting,
    /// Connected.
    Connected,
    /// Not reachable; retrying.
    Down {
        /// Why (user-friendly message of the client).
        error: String,
        /// Ticks until the next attempt.
        retry_in: u32,
    },
}

/// Kind of a status line message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageKind {
    /// Neutral.
    Info,
    /// Something worked.
    Success,
    /// Something failed.
    Error,
}

/// How many messages [`App::messages`] keeps.
pub const MESSAGE_HISTORY: usize = 20;

/// A message in the status line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// Kind.
    pub kind: MessageKind,
    /// Text.
    pub text: String,
    ttl: u32,
}

/// A request that is running and blocks repeating it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Busy {
    /// `apply` was sent.
    Applying,
    /// `confirm` was sent.
    Confirming,
    /// `rollback` was sent.
    RollingBack,
    /// `reset` was sent.
    Resetting,
}

/// What a confirmation question does when answered with yes.
#[derive(Debug, Clone, PartialEq)]
pub enum AskAction {
    /// Quit the TUI.
    Quit,
    /// Throw the draft away.
    Discard,
    /// Remove a site from the draft (by identity: the draft may change
    /// while the question is open).
    DeleteSite(SiteId),
    /// Remove a VLAN mapping from the draft (by its content).
    DeleteMap(wanderlan_core::config::VlanMap),
    /// Remove the breakout of a VLAN of a site from the draft.
    DeleteBreakout(SiteId, u16),
    /// Re-enable a port blocked by the loop guard.
    Unblock(String),
    /// Remove everything wanderlan set up on this site.
    Reset,
    /// Roll the pending change back now.
    Rollback,
    /// Delete an open invitation (then back to the list).
    DeleteInvite {
        /// The code.
        code: String,
        /// Selected row of the list.
        selected: usize,
    },
    /// Close a form and lose its input (no: back to the form).
    DiscardInput(Box<Form>),
    /// Close the trunk port window and lose the choice (no: back to it).
    DiscardPorts(Box<PortPicker>),
    /// Close ports a device opened at a breakout (then back to them).
    ClosePorts {
        /// The router end of the breakout.
        router: String,
        /// One port.
        port: Option<(wanderlan_core::upnp::Proto, u16)>,
        /// Every port of this device.
        device: Option<String>,
        /// Selected row of the window.
        selected: usize,
    },
}

impl AskAction {
    /// True if Enter means yes. Where a wrong yes loses something that
    /// cannot be had back easily, Enter means no and only `y` is yes.
    pub fn enter_means_yes(&self) -> bool {
        matches!(
            self,
            Self::DeleteSite(_) | Self::DeleteMap(_) | Self::Unblock(_)
        )
    }
}

/// A yes/no question.
#[derive(Debug, Clone, PartialEq)]
pub struct Ask {
    /// Title of the popup.
    pub title: String,
    /// The question.
    pub text: String,
    /// What "yes" does.
    pub action: AskAction,
}

/// Where a reviewed configuration comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// The draft.
    Draft,
    /// The setup wizard.
    Wizard,
}

/// Progress of a review.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReviewState {
    /// Showing the diff.
    Ready,
    /// `apply` is running.
    Applying,
    /// The daemon refused the change.
    Failed(ApiError),
    /// Applied; waiting for confirmation.
    Applied(Applied),
}

/// The diff/apply screen.
#[derive(Debug, Clone, PartialEq)]
pub struct Review {
    /// Source of the configuration.
    pub origin: Origin,
    /// `network.toml` to apply.
    pub network: String,
    /// `local.toml` to apply.
    pub local: String,
    /// Revision the change is based on.
    pub base_revision: u64,
    /// Time to confirm after applying.
    pub commit_timeout: Duration,
    /// Diff against the running configuration.
    pub lines: Vec<DiffLine>,
    /// Validation problems.
    pub problems: Vec<Diagnostic>,
    /// First visible diff line.
    pub scroll: u16,
    /// Progress.
    pub state: ReviewState,
}

impl Review {
    /// True if the configuration has no errors.
    pub fn is_valid(&self) -> bool {
        !has_errors(&self.problems)
    }

    fn scroll_key(&mut self, code: KeyCode) -> bool {
        // What is shown: after applying the changes made, before it the diff.
        let shown = match &self.state {
            ReviewState::Applied(a) => a.changes.len().max(1) + 2 + a.warnings.len(),
            _ => self.lines.len(),
        };
        let max = u16::try_from(shown.saturating_sub(1)).unwrap_or(u16::MAX);
        self.scroll = match code {
            KeyCode::Up | KeyCode::Char('k') => self.scroll.saturating_sub(1),
            KeyCode::Down | KeyCode::Char('j') => self.scroll.saturating_add(1),
            KeyCode::PageUp => self.scroll.saturating_sub(10),
            KeyCode::PageDown => self.scroll.saturating_add(10),
            KeyCode::Home => 0,
            KeyCode::End => max,
            _ => return false,
        }
        .min(max);
        true
    }
}

/// A popup on top of the current view.
#[derive(Debug, Clone, PartialEq)]
pub enum Modal {
    /// The help screen.
    Help {
        /// First visible line.
        scroll: u16,
    },
    /// A form editing the draft.
    Form(Form),
    /// Diff and apply.
    Review(Review),
    /// A yes/no question.
    Ask(Ask),
    /// The open invitations of this site.
    Invites {
        /// Selected row.
        selected: usize,
    },
    /// The last messages of the status line.
    Messages {
        /// First visible line.
        scroll: u16,
    },
    /// Everything about one site: role, VLANs, tunnels, mappings, rights.
    Site {
        /// The site.
        name: String,
        /// First visible line (PgUp/PgDn).
        scroll: u16,
    },
    /// Traffic and details of one peer, with its VLANs.
    Peer {
        /// The peer.
        name: String,
        /// The chosen VLAN of its list (`None`: the first row).
        vlan: Option<u16>,
    },
    /// The live traffic of one VLAN on every port of this site.
    Vlan {
        /// The VLAN of the network (the source VLAN).
        vid: u16,
        /// The peer whose details Esc goes back to.
        back: Option<String>,
    },
    /// Choosing trunk ports from the interfaces of this host.
    Ports(PortPicker),
    /// The networks of this box, to switch to another.
    Networks {
        /// Selected row.
        selected: usize,
    },
    /// Choosing the uplink of a breakout (from its form).
    Uplinks(UplinkPicker),
    /// The window of the measurement ([`App::measurement`]).
    Measurement {
        /// First visible line.
        scroll: u16,
    },
    /// The ports the devices opened at a breakout of this site (UPnP,
    /// NAT-PMP).
    UpnpPorts {
        /// The router end of the breakout.
        router: String,
        /// Selected row.
        selected: usize,
    },
}

/// A measurement (`P`: perf of this box, `S`: speed test to a peer): one at
/// a time, its result kept until the next one.
#[derive(Debug, Clone)]
pub struct Measurement {
    /// The request it answers.
    pub request: Request,
    /// What is measured.
    pub title: String,
    /// How long it takes, about (while it runs).
    pub seconds: u32,
    /// The result as lines; `None` while it runs.
    pub lines: Option<Vec<String>>,
    /// Done while another window was open: its window opens after that.
    pub unseen: bool,
}

impl Modal {
    /// True for a window that only shows something: closing it loses no
    /// input.
    pub fn loses_nothing(&self) -> bool {
        !matches!(
            self,
            Self::Form(_) | Self::Ask(_) | Self::Review(_) | Self::Ports(_) | Self::Uplinks(_)
        )
    }
}

/// The most samples kept of the VLAN the VLAN window shows (an hour of
/// answers every 2 s).
const VLAN_HISTORY_MAX: usize = 1800;

/// A typed answer of the daemon.
#[derive(Debug, Clone, PartialEq)]
pub enum Reply {
    /// Answer to `status`.
    Status(Box<Status>),
    /// Answer to `subscribe`: the history.
    History(Vec<Event>),
    /// Answer to `get_config`.
    Config(ConfigTexts),
    /// Answer to `apply`.
    Applied(Applied),
    /// Answer to `confirm`.
    Confirmed(Confirmed),
    /// Answer to `interfaces`.
    Interfaces(Vec<Interface>),
    /// Answer to `mac_table`.
    Macs(Vec<MacEntry>),
    /// Answer to `vlan_traffic`.
    VlanTraffic(VlanTraffic),
    /// Answer to `history`: what the daemon recorded for the graphs.
    Traffic(Box<wanderlan_core::api::History>),
    /// Answer to `invite`.
    Invitation(Invitation),
    /// Answer to `invites`.
    Invites(Vec<Invitation>),
    /// Answer to `join`.
    Joined(Joined),
    /// Answer to `reset`.
    Reset(ResetReport),
    /// Answer to `networks`.
    Networks(Vec<wanderlan_core::api::NetworkInfo>),
    /// Answer to `tune`: the optimization of a tunnel ended.
    Tuned(wanderlan_core::api::Tune),
    /// Answer to `perf`.
    Perf(Box<wanderlan_core::api::Perf>),
    /// Answer to `speedtest`.
    Speedtest(Box<wanderlan_core::api::Speedtest>),
    /// Answer to `upnp_close`.
    UpnpClosed(wanderlan_core::api::UpnpClosed),
    /// An empty answer.
    Done,
}

/// Input of [`App::update`].
// A message is moved once, into `update`: boxing the answers would only add
// allocations.
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum Msg {
    /// A key press.
    Key(KeyEvent),
    /// A mouse event (only with `--mouse`).
    Mouse(MouseEvent),
    /// One second passed.
    Tick,
    /// The connection to the daemon is established.
    Connected,
    /// Connecting failed.
    ConnectFailed(ClientError),
    /// The connection was lost.
    Disconnected(ClientError),
    /// The daemon answered a request.
    Response {
        /// The request.
        request: Request,
        /// The answer.
        result: Result<Reply, ClientError>,
    },
    /// A live event from the daemon.
    Event(Event),
    /// What systemd knows about the daemon (while it is not reachable).
    Diagnosis(Diagnosis),
}

/// Output of [`App::update`], executed by the event loop.
#[derive(Debug, Clone, PartialEq)]
pub enum Effect {
    /// Connect to the daemon.
    Connect,
    /// Drop the connection (it broke).
    Disconnect,
    /// Send a request.
    Request(Request),
    /// Quit the TUI.
    Quit,
    /// Ask systemd about the daemon (state and last log lines).
    Diagnose,
    /// Show another network of the box (`None`: the default network): a
    /// new connection and a fresh state.
    SwitchNetwork(Option<String>),
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct InFlight {
    status: Option<u64>,
    // The tick a request was sent at; after REQUEST_TIMEOUT_TICKS without
    // an answer it may be sent again.
    config: Option<u64>,
    macs: Option<u64>,
    interfaces: Option<u64>,
    vlans: Option<u64>,
    history: Option<u64>,
}

/// Scroll positions of the lists (see [`list::Scroll`]).
#[derive(Debug, Clone, Default)]
pub struct Scrolls {
    /// Overview: direct peers.
    pub peers: list::Scroll,
    /// Overview: the sites of the network.
    pub network: list::Scroll,
    /// Sites view.
    pub sites: list::Scroll,
    /// VLAN mappings.
    pub maps: list::Scroll,
    /// Tunnels in the VLAN view.
    pub tunnels: list::Scroll,
    /// MAC table.
    pub macs: list::Scroll,
    /// Settings view.
    pub settings: list::Scroll,
    /// Open invitations.
    pub invites: list::Scroll,
    /// Interfaces in the trunk port window.
    pub ports: list::Scroll,
    /// Interfaces in the uplink window of a breakout.
    pub uplinks: list::Scroll,
    /// The VLANs in the peer details.
    pub peer_vlans: list::Scroll,
    /// The ports in the VLAN window.
    pub vlan_ports: list::Scroll,
    /// The breakouts.
    pub breakouts: list::Scroll,
    /// The ports of a breakout (UPnP).
    pub upnp_ports: list::Scroll,
    /// Largest scroll offset of the help screen at its last size.
    pub help_max: std::cell::Cell<u16>,
    /// Largest scroll offset of the measurement window at its last size.
    pub measure_max: std::cell::Cell<u16>,
    /// Largest scroll offset of the site details at their last size.
    pub site_max: std::cell::Cell<u16>,
    /// Keys of the help bar as drawn: first and last column, label.
    pub bar: std::cell::RefCell<Vec<(u16, u16, &'static str)>>,
    /// Screen row of the help bar.
    pub bar_row: std::cell::Cell<u16>,
    /// Width of the tab bar as drawn.
    pub tabs_width: std::cell::Cell<u16>,
}

/// A row of a list grouped by tunnel (the VLAN mappings, the breakouts):
/// the head of a group, named by the client at the end of the tunnel (or
/// a server, from an earlier version), or one of its entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Grouped<T> {
    /// The head of the entries of a site.
    Head(SiteId),
    /// An entry.
    Entry(T),
}

/// `entries` (site and entry, each site's in their order) grouped by site:
/// the sites in the order of the Sites view (servers with their clients
/// below), unknown ones last; with `only` just that site's.
fn group_rows<T: Copy>(
    network: &wanderlan_core::config::Network,
    entries: &[(SiteId, T)],
    only: Option<SiteId>,
) -> Vec<Grouped<T>> {
    let mut order: Vec<SiteId> = topology::tree_order(network)
        .into_iter()
        .filter_map(|(i, _)| network.sites.get(i).map(|s| s.id))
        .collect();
    for (site, _) in entries {
        if !order.contains(site) {
            order.push(*site);
        }
    }
    let mut rows = Vec::new();
    for site in order.into_iter().filter(|s| only.is_none_or(|o| o == *s)) {
        let mut group = entries
            .iter()
            .filter(|(s, _)| *s == site)
            .map(|(_, e)| Grouped::Entry(*e))
            .peekable();
        if group.peek().is_some() {
            rows.push(Grouped::Head(site));
            rows.extend(group);
        }
    }
    rows
}

/// The heads of grouped rows.
fn heads<T>(rows: &[Grouped<T>]) -> Vec<SiteId> {
    rows.iter()
        .filter_map(|r| match r {
            Grouped::Head(s) => Some(*s),
            Grouped::Entry(_) => None,
        })
        .collect()
}

/// The entries of grouped rows, in their order.
fn entries<T: Copy>(rows: &[Grouped<T>]) -> Vec<T> {
    rows.iter()
        .filter_map(|r| match r {
            Grouped::Entry(e) => Some(*e),
            Grouped::Head(_) => None,
        })
        .collect()
}

/// The tunnel filter after `f`: from all tunnels to the first, then one
/// after the other; after the last all again.
fn next_tunnel(tunnels: &[SiteId], current: Option<SiteId>) -> Option<SiteId> {
    match current.and_then(|c| tunnels.iter().position(|t| *t == c)) {
        Some(i) => tunnels.get(i + 1).copied(),
        None => tunnels.first().copied(),
    }
}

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
    /// The ports of the VLAN window (scrolled, nothing to choose).
    VlanPorts,
    /// The ports the devices opened at a breakout.
    UpnpPorts,
}

/// The key a label of the help bar stands for; `None` for labels that
/// name several keys (Up/Down, 1-8, ...).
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

/// The forms of the settings of this host (local.toml, its own ports): they
/// are applied when saved, not kept in the draft.
fn applies_at_once(kind: &FormKind) -> bool {
    matches!(kind, FormKind::Local | FormKind::OwnPorts(_))
}

/// What became of a setting that was saved (see [`App::apply_setting`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SettingApply {
    /// Sent to the daemon: the window closes, the answer tells the rest.
    Sent,
    /// Nothing to apply: the window closes.
    Unchanged,
    /// Not now (offline, busy, a change waits): the window stays open.
    NotNow,
}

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
    /// Why the daemon gave none (an older version).
    pub recorded_error: Option<String>,
    /// The time range of the graphs (z).
    pub graph_range: Range,
    /// The traffic per VLAN and port, as read last.
    pub vlan_traffic: Option<VlanTraffic>,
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
    /// A join to this site ended; the next configuration tells how.
    join_ended: Option<String>,
    /// This site joined (via, site): the configuration it runs tells who
    /// may take it online.
    joined_hint: Option<(String, String)>,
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
            recorded_error: None,
            graph_range: Range::default(),
            vlan_traffic: None,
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
            join_ended: None,
            joined_hint: None,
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
            Msg::Tick => self.on_tick(&mut fx),
            Msg::Connected => self.on_connected(&mut fx),
            Msg::ConnectFailed(e) | Msg::Disconnected(e) => self.on_down(&e, &mut fx),
            Msg::Diagnosis(d) => self.diagnosis = Some(d),
            Msg::Response { request, result } => self.on_response(request, result, &mut fx),
            Msg::Event(event) => self.log.push(event),
        }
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

    // ----- connection -------------------------------------------------

    fn on_connected(&mut self, fx: &mut Vec<Effect>) {
        self.conn = Conn::Connected;
        self.attempts = 0;
        self.diagnosis = None;
        self.in_flight = InFlight::default();
        self.seen = None;
        // Maybe another daemon now: asked for its history again.
        self.recorded_error = None;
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

    fn on_down(&mut self, error: &ClientError, fx: &mut Vec<Effect>) {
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

    fn on_tick(&mut self, fx: &mut Vec<Effect>) {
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
                if self.recorded_error.is_none() && self.may_send(self.in_flight.history) {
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

    fn request_status(&mut self, fx: &mut Vec<Effect>) {
        self.in_flight.status = Some(self.ticks);
        fx.push(Effect::Request(Request::Status));
    }

    fn request_config(&mut self, fx: &mut Vec<Effect>) {
        if self.may_send(self.in_flight.config) {
            self.in_flight.config = Some(self.ticks);
            fx.push(Effect::Request(Request::GetConfig));
        }
    }

    fn request_macs(&mut self, fx: &mut Vec<Effect>) {
        if self.is_connected() && self.may_send(self.in_flight.macs) {
            self.in_flight.macs = Some(self.ticks);
            fx.push(Effect::Request(Request::MacTable));
        }
    }

    /// True if a request sent at `sent` (if at all) may be sent again.
    fn may_send(&self, sent: Option<u64>) -> bool {
        sent.is_none_or(|t| self.ticks.saturating_sub(t) >= REQUEST_TIMEOUT_TICKS)
    }

    fn request_vlan_traffic(&mut self, fx: &mut Vec<Effect>) {
        if self.is_connected() && self.may_send(self.in_flight.vlans) {
            self.in_flight.vlans = Some(self.ticks);
            fx.push(Effect::Request(Request::VlanTraffic));
        }
    }

    fn request_interfaces(&mut self, fx: &mut Vec<Effect>) {
        if self.is_connected() && self.may_send(self.in_flight.interfaces) {
            self.in_flight.interfaces = Some(self.ticks);
            fx.push(Effect::Request(Request::Interfaces));
        }
    }

    // ----- daemon answers ---------------------------------------------

    fn on_response(
        &mut self,
        request: Request,
        result: Result<Reply, ClientError>,
        fx: &mut Vec<Effect>,
    ) {
        if let Err(ClientError::Closed) = result {
            self.on_down(&ClientError::Closed, fx);
            fx.push(Effect::Disconnect);
            return;
        }
        match (request, result) {
            (_, Ok(Reply::Status(status))) => self.on_status(*status, fx),
            (_, Ok(Reply::Config(texts))) => self.on_config(&texts, fx),
            (_, Ok(Reply::History(events))) => self.log.set_history(events),
            (_, Ok(Reply::Interfaces(list))) => self.on_interfaces(list),
            (_, Ok(Reply::Macs(entries))) => {
                self.in_flight.macs = None;
                self.macs.set_entries(entries);
            }
            (_, Ok(Reply::VlanTraffic(traffic))) => self.on_vlan_traffic(traffic),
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
                self.measured(Some(&request), crate::cli::perf_lines(&perf));
            }
            (request, Ok(Reply::Speedtest(test))) => {
                self.measured(Some(&request), crate::cli::speedtest_lines(&test));
            }
            (_, Ok(Reply::Tuned(tune))) => {
                let side = |s: &wanderlan_core::api::TuneSide| match s.rps {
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
                fx.push(Effect::Request(Request::Invites));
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

    /// `P`: what limits the throughput of this box, in a window.
    fn perf(&mut self, fx: &mut Vec<Effect>) {
        let seconds = wanderlan_core::api::PERF_SECONDS;
        let request = Request::Perf(wanderlan_core::api::PerfParams {
            seconds: Some(seconds),
        });
        self.measure(
            request,
            "What limits the throughput of this box".into(),
            seconds,
            fx,
        );
    }

    /// `S`: a speed test to the peer `name`, in a window.
    fn speedtest(&mut self, name: String, fx: &mut Vec<Effect>) {
        let seconds = wanderlan_core::api::SPEEDTEST_SECONDS;
        let title = format!("Speed test with {name}");
        let request = Request::Speedtest(wanderlan_core::api::SpeedtestParams {
            site: name,
            seconds: Some(seconds),
        });
        // As `wanderlan speedtest` says.
        self.measure(request, title, seconds * 6 + 5, fx);
    }

    /// Starts a measurement in its window; while one runs, its window
    /// (one at a time: they would disturb each other).
    fn measure(&mut self, request: Request, title: String, seconds: u32, fx: &mut Vec<Effect>) {
        if let Some(running) = self.measurement.as_ref().filter(|m| m.lines.is_none()) {
            if running.request != request {
                self.say(
                    MessageKind::Info,
                    format!(
                        "One measurement at a time: \"{}\" still runs.",
                        running.title
                    ),
                );
            }
            self.modal = Some(Modal::Measurement { scroll: 0 });
            return;
        }
        self.measurement = Some(Measurement {
            request: request.clone(),
            title,
            seconds,
            lines: None,
            unseen: false,
        });
        self.modal = Some(Modal::Measurement { scroll: 0 });
        fx.push(Effect::Request(request));
    }

    /// The result of the measurement that runs (`request`: what it
    /// answers; `None`: whichever runs). Its window opens where it was
    /// closed: at once without another window, else after that one.
    fn measured(&mut self, request: Option<&Request>, result: Vec<String>) {
        let Some(m) = self
            .measurement
            .as_mut()
            .filter(|m| m.lines.is_none() && request.is_none_or(|r| *r == m.request))
        else {
            return;
        };
        m.lines = Some(result);
        match &self.modal {
            Some(Modal::Measurement { .. }) => {}
            None => self.modal = Some(Modal::Measurement { scroll: 0 }),
            Some(_) => m.unseen = true,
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
            Request::VlanTraffic => {
                self.in_flight.vlans = None;
                self.vlan_traffic_error = Some(error.to_string());
                return;
            }
            // An older daemon does not know the request: not asked again
            // (until the next connection); anything else is tried again.
            Request::History(_) => {
                self.in_flight.history = None;
                if matches!(error, ClientError::Api(_)) {
                    self.recorded_error = Some(error.to_string());
                }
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
        };
        self.say(MessageKind::Error, format!("{what} failed: {error}"));
    }

    fn on_status(&mut self, status: Status, fx: &mut Vec<Effect>) {
        self.in_flight.status = None;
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
            }
            self.seen = Some(seen);
        }
        let had_pending = self.pending().is_some();
        if had_pending && status.pending.is_none() {
            // A join ended: whether the site is there the configuration
            // tells (requested with the status change).
            if let Some(ChangeSource::Join { site }) = self.pending().map(|p| p.source.clone()) {
                self.join_ended = Some(site);
            }
            if self.busy.is_none() {
                self.on_pending_ended(status.state, fx);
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
            fx.push(Effect::Request(Request::Invites));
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
        self.tuning_ended(&status);
        // The cursor of the overview stays on its peer or site, also when
        // rows come or go above it.
        let item = self.overview_item();
        let count = status.peers.len() + status.sites.len();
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

    /// What the cursor of the overview is on: a peer (`true`) or a site of
    /// the network list, by name.
    fn overview_item(&self) -> Option<(bool, String)> {
        let status = self.status.as_ref()?;
        let peers = status.peers.len();
        if self.overview_selected < peers {
            status
                .peers
                .get(self.overview_selected)
                .map(|p| (true, p.name.clone()))
        } else {
            self.overview_sites()
                .get(self.overview_selected - peers)
                .map(|s| (false, s.name.clone()))
        }
    }

    /// The pending change disappeared without a confirm/rollback from here:
    /// the timer ran out or someone else decided.
    fn on_pending_ended(&mut self, state: SiteState, fx: &mut Vec<Effect>) {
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
            let both = draft.rebase_onto(&running);
            let text = if both.is_empty() {
                format!(
                    "The configuration changed (revision {}) while you edited; your draft now builds on it.",
                    running.revision
                )
            } else {
                format!(
                    "The configuration changed (revision {}) while you edited; your draft now builds on it, your edits of {} replace the newer ones.",
                    running.revision,
                    both.join(", ")
                )
            };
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

    /// The selected site, mapping and breakout, by identity and content.
    fn selection(&self) -> (Option<SiteId>, Option<VlanMap>, Option<(SiteId, u16)>) {
        let Some(d) = &self.draft else {
            return (None, None, None);
        };
        (
            d.network.sites.get(self.sites_selected).map(|s| s.id),
            d.network.maps.get(self.maps_selected).cloned(),
            self.breakout_rows().get(self.breakouts_selected).cloned(),
        )
    }

    /// Finds the selected rows again after the draft was replaced (a sync
    /// may have removed or added rows above them).
    fn restore_selection(
        &mut self,
        (site, map, breakout): &(Option<SiteId>, Option<VlanMap>, Option<(SiteId, u16)>),
    ) {
        let Some(d) = &self.draft else { return };
        if let Some(i) = site.and_then(|id| d.network.sites.iter().position(|s| s.id == id)) {
            self.sites_selected = i;
        }
        if let Some(i) = map
            .as_ref()
            .and_then(|m| d.network.maps.iter().position(|x| x == m))
        {
            self.maps_selected = i;
        }
        if let Some(i) = breakout
            .as_ref()
            .and_then(|b| self.breakout_rows().iter().position(|x| x == b))
        {
            self.breakouts_selected = i;
        }
    }

    /// The review waited for a change of the daemon's own to settle: it is
    /// done, so the draft (rebuilt on what runs now) is applied.
    fn apply_if_settled(&mut self, fx: &mut Vec<Effect>) {
        if !self.apply_when_settled || self.pending().is_some() || self.busy.is_some() {
            return;
        }
        self.apply_when_settled = false;
        if let Some(Modal::Review(mut review)) = self.modal.take() {
            if review.state == ReviewState::Ready {
                self.start_apply(&mut review, fx);
            }
            self.modal = Some(Modal::Review(review));
        }
    }

    /// An open review of the draft that has not been applied yet shows the
    /// draft as it is now (it was rebased or restored).
    fn refresh_review(&mut self) {
        if let Some(Modal::Review(r)) = &self.modal
            && r.origin == Origin::Draft
            && matches!(r.state, ReviewState::Ready | ReviewState::Failed(_))
        {
            self.modal = None;
            self.open_review();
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
        if self.setting_applying() {
            self.setting_pending = None;
        }
        self.busy = None;
        let secs = applied.confirm_within_secs;
        let mut origin = Origin::Draft;
        if let Some(Modal::Review(review)) = &mut self.modal {
            origin = review.origin;
            review.state = ReviewState::Applied(applied);
            review.scroll = 0;
        }
        if origin == Origin::Wizard {
            self.wizard.step = Step::Applied;
        }
        self.say(
            MessageKind::Success,
            format!("Applied. Press c within {secs} s to keep it, otherwise it is rolled back."),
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
            fx.push(Effect::Request(Request::Invites));
        }
        self.invitation = Some(invitation);
        self.request_status(fx);
    }

    /// Opens the form for a new invitation.
    fn invite(&mut self) {
        if !self.is_connected() {
            self.say(MessageKind::Error, "Not connected to the daemon.");
            return;
        }
        if self.refuse_while_busy() {
            return;
        }
        // A form that was refused (or cut off) comes back as it was.
        if let Some(form) = self.invite_pending.take() {
            self.modal = Some(Modal::Form(form));
            return;
        }
        // The rules are checked against what runs (not the draft): that is
        // what the new site joins.
        match self.running.as_ref().and_then(Draft::from_running) {
            Some(running) => self.modal = Some(Modal::Form(Form::invite(&running))),
            None => self.not_configured(),
        }
    }

    /// Opens the list of open invitations.
    fn show_invites(&mut self, fx: &mut Vec<Effect>) {
        if !self.is_connected() {
            self.say(MessageKind::Error, "Not connected to the daemon.");
            return;
        }
        self.modal = Some(Modal::Invites { selected: 0 });
        fx.push(Effect::Request(Request::Invites));
    }

    /// Stores the traffic per VLAN and records one sample per VLAN (an
    /// answer without ports, e.g. after a read error, keeps the history).
    fn on_vlan_traffic(&mut self, traffic: VlanTraffic) {
        self.in_flight.vlans = None;
        self.vlan_traffic_error = None;
        // Only the VLAN the window shows (with all VLANs there are thousands).
        let shown = match &self.modal {
            Some(Modal::Vlan { vid, .. }) => Some(*vid),
            _ => None,
        };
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
            let oldest = at.saturating_sub(super::history::KEEP_MS);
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

    /// Optimizes the tunnel to `name` again (RPS measured with the peer,
    /// about 30 s); the status shows it while it runs, a message when it
    /// ends. Also where this site's setting is not `auto`: the peer's side
    /// may be measured (the daemon says if neither may).
    fn tune(&mut self, name: String, fx: &mut Vec<Effect>) {
        if !self.is_connected() {
            self.say(
                MessageKind::Error,
                "Not connected to wanderland: nothing can be measured.",
            );
            return;
        }
        let peer = self
            .status
            .as_ref()
            .and_then(|s| s.peers.iter().find(|p| p.name == name));
        let Some(peer) = peer else {
            return;
        };
        if !peer.reachable {
            self.say(
                MessageKind::Info,
                format!("{name} does not answer: its tunnel cannot be measured now."),
            );
            return;
        }
        let running = peer
            .tuning
            .as_ref()
            .is_some_and(|t| t.state == wanderlan_core::api::TuningState::Running);
        if running {
            self.say(
                MessageKind::Info,
                format!("The tunnel to {name} is being optimized right now."),
            );
            return;
        }
        fx.push(Effect::Request(Request::Tune(
            wanderlan_core::api::TuneParams {
                site: name.clone(),
                detach: true,
            },
        )));
        self.say(
            MessageKind::Info,
            format!(
                "Optimizing the tunnel to {name}: RPS off and on, both ways (about {} s of full load)",
                wanderlan_core::api::TUNING_SECONDS
            ),
        );
    }

    /// An optimization started here ended since the last status: a
    /// message says what came out.
    fn tuning_ended(&mut self, status: &Status) {
        use wanderlan_core::api::TuningState;
        let Some(old) = &self.status else {
            return;
        };
        let ended = status.peers.iter().find_map(|p| {
            let was = old
                .peers
                .iter()
                .find(|o| o.name == p.name)?
                .tuning
                .as_ref()?;
            let now = p.tuning.as_ref();
            let ran_here = was.state == TuningState::Running && !was.by_peer;
            (ran_here && now.is_none_or(|t| t.state != TuningState::Running))
                .then(|| (p.name.clone(), now.cloned()))
        });
        let Some((name, now)) = ended else {
            return;
        };
        match now {
            Some(t) if t.state == TuningState::Done => {
                let kept: Vec<String> = [("here", &t.here), ("there", &t.there)]
                    .into_iter()
                    .filter_map(|(who, side)| side.as_ref().map(|s| format!("{who} {s}")))
                    .collect();
                self.say(
                    MessageKind::Success,
                    format!("Tunnel to {name} optimized: {}", kept.join("; ")),
                );
            }
            Some(t) => self.say(
                MessageKind::Info,
                format!(
                    "Tunnel to {name} not optimized: {}",
                    t.error.unwrap_or_default()
                ),
            ),
            None => {}
        }
    }

    /// The setting `rps_transport` of this site, as it runs.
    pub fn rps_transport(&self) -> wanderlan_core::config::RpsMode {
        self.running
            .as_ref()
            .map(|r| r.local.rps_transport)
            .unwrap_or_default()
    }

    /// The setting `rps_tunnel` of this site, as it runs.
    pub fn rps_tunnel(&self) -> wanderlan_core::config::RpsMode {
        self.running
            .as_ref()
            .map(|r| r.local.rps_tunnel)
            .unwrap_or_default()
    }

    /// Opens the details of a peer and reads its VLANs.
    fn open_peer(&mut self, name: String, fx: &mut Vec<Effect>) {
        self.modal = Some(Modal::Peer { name, vlan: None });
        self.request_vlan_traffic(fx);
    }

    /// The site that manages this one, if this site is restricted: then it
    /// may not change VLAN rules (see [`policy`]).
    pub fn restricted_by(&self) -> Option<String> {
        let running = self.running.as_ref()?;
        let me = running.local.self_id?;
        let network = running.network.as_ref()?;
        policy::restricted_by(network, me).map(|m| network.label(m))
    }

    /// This site, as it runs.
    fn me(&self) -> Option<SiteId> {
        self.running.as_ref()?.local.self_id
    }

    /// True if this site may change `site` (as it runs).
    pub fn may_change_quietly(&self, site: SiteId) -> bool {
        let Some(running) = self.running.as_ref().and_then(|r| r.network.as_ref()) else {
            return true;
        };
        let Some(me) = self.me() else {
            return true;
        };
        match self.running_entry(site) {
            Some(entry) => policy::may_change(running, entry, me),
            // New in the draft.
            None => true,
        }
    }

    /// The entry of `site` as it runs.
    /// The tag of the network in interface names.
    fn tag(&self) -> char {
        self.status
            .as_ref()
            .map_or(wanderlan_core::topology::DEFAULT_TAG, |s| s.tag)
    }

    fn running_entry(&self, site: SiteId) -> Option<&wanderlan_core::config::Site> {
        self.running.as_ref()?.network.as_ref()?.site(site)
    }

    /// The graphs show the next time range.
    fn next_range(&mut self) {
        self.graph_range = self.graph_range.next();
        self.say(
            MessageKind::Info,
            format!("The graphs show the last {}.", self.graph_range.label()),
        );
    }

    /// How a site of the draft is called where it runs: its peer row and
    /// the status have that name (another one while the draft renames it).
    pub fn running_name(&self, site: SiteId) -> String {
        match (
            self.running.as_ref().and_then(|r| r.network.as_ref()),
            self.draft.as_ref(),
        ) {
            (Some(running), _) if running.site(site).is_some() => running.label(site),
            (_, Some(d)) => d.network.label(site),
            _ => site.fingerprint(),
        }
    }

    /// The site of the draft that runs as `running` (a name of the status).
    fn draft_site(&self, running: &str) -> Option<SiteId> {
        self.running
            .as_ref()
            .and_then(|r| r.network.as_ref())
            .and_then(|n| n.find(running).ok())
            .map(|s| s.id)
            .or_else(|| {
                self.draft
                    .as_ref()
                    .and_then(|d| d.network.find(running).ok())
                    .map(|s| s.id)
            })
    }

    fn may_change(&mut self, site: SiteId) -> bool {
        self.allowed(site, false)
    }

    /// True if this site may change anything of `site` the site form
    /// offers: its tunnel, or where it is; otherwise says why not.
    fn may_edit(&mut self, site: SiteId) -> bool {
        let manages = self
            .running
            .as_ref()
            .and_then(|r| r.network.as_ref())
            .zip(self.running_entry(site))
            .zip(self.me())
            .is_some_and(|((n, entry), me)| policy::may_manage(n, entry, me));
        manages || self.may_change(site)
    }

    /// True if this site may remove `site` (or change where it is): its
    /// server; otherwise says why not.
    fn may_manage(&mut self, site: SiteId) -> bool {
        self.allowed(site, true)
    }

    /// True if this site may change the tunnel of `site` (`manage`: where
    /// it is, or remove it) in the running network; otherwise says why not.
    fn allowed(&mut self, site: SiteId, manage: bool) -> bool {
        let Some(running) = self.running.as_ref().and_then(|r| r.network.as_ref()) else {
            return true;
        };
        let Some(entry) = self.running_entry(site) else {
            return true;
        };
        let Some(me) = self.me() else {
            return true;
        };
        let text = if manage {
            if policy::may_manage(running, entry, me) {
                return true;
            }
            policy::why_not_manage(running, entry, me, "remove")
        } else {
            if policy::may_change(running, entry, me) {
                return true;
            }
            policy::why_not(running, entry, me, "change")
        };
        self.say(MessageKind::Error, text);
        false
    }

    /// True if this site may change the VLANs of the tunnel between `a` and
    /// `b`; otherwise says why not.
    fn may_change_tunnel(&mut self, a: SiteId, b: SiteId) -> bool {
        let Some(running) = self.running.as_ref() else {
            return true;
        };
        let (Some(network), Some(me)) = (running.network.as_ref(), running.local.self_id) else {
            return true;
        };
        if policy::may_change_tunnel(network, a, b, me) {
            return true;
        }
        let text = policy::why_not_tunnel(network, a, b, me);
        self.say(MessageKind::Error, text);
        false
    }

    /// True if this site may change the VLANs of the network; otherwise
    /// says why not.
    fn may_change_network_vlans(&mut self) -> bool {
        let Some(running) = self.running.as_ref() else {
            return true;
        };
        let (Some(network), Some(me)) = (running.network.as_ref(), running.local.self_id) else {
            return true;
        };
        if policy::may_change_network_vlans(network, me) {
            return true;
        }
        let text = policy::why_not_network(network, me);
        self.say(MessageKind::Error, text);
        false
    }

    /// Toggles online/offline of the selected site in the draft.
    fn toggle_online(&mut self) {
        let Some(id) = self
            .draft
            .as_ref()
            .and_then(|d| d.network.sites.get(self.sites_selected))
            .map(|s| s.id)
        else {
            return;
        };
        if !self.may_change(id) {
            return;
        }
        let Some(draft) = &mut self.draft else { return };
        let name = draft.network.label(id);
        let Some(site) = draft.network.site_mut(id) else {
            return;
        };
        site.online = !site.online;
        let state = if site.online { "online" } else { "offline" };
        draft.revalidate();
        self.say(
            MessageKind::Info,
            format!("{name} goes {state} when the draft is applied (a)."),
        );
    }

    /// True if this site may rename `site`; otherwise says why not.
    fn may_rename(&mut self, site: SiteId) -> bool {
        let Some(running) = self.running.as_ref().and_then(|r| r.network.as_ref()) else {
            return true;
        };
        if running.site(site).is_none() {
            return true;
        }
        let Some(me) = self.me() else {
            return true;
        };
        if policy::may_rename(running, site, me) {
            return true;
        }
        let text = policy::why_not_rename(running, site, me);
        self.say(MessageKind::Error, text);
        false
    }

    fn start_join(&mut self, fx: &mut Vec<Effect>) {
        match self.wizard.join_params(&self.interfaces) {
            Ok(params) => fx.push(Effect::Request(Request::Join(params))),
            Err(e) => {
                self.wizard.step = Step::Summary;
                self.wizard.error = Some(e);
            }
        }
    }

    fn on_joined(&mut self, joined: &Joined, fx: &mut Vec<Effect>) {
        self.wizard = Wizard::new();
        self.view = View::Overview;
        self.say(
            MessageKind::Success,
            format!(
                "Joined via {via} as {site} ({} sites); confirmed automatically as soon as {via} answers.",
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
                    "Reset incomplete: {}. Press R again; the log (5) has details.",
                    report.problems.join("; ")
                ),
            );
        }
        self.request_status(fx);
        self.request_config(fx);
        self.request_interfaces(fx);
    }

    fn on_setup_key(&mut self, key: &KeyEvent, fx: &mut Vec<Effect>) {
        match key.code {
            KeyCode::Char('i') => self.invite(),
            KeyCode::Char('I') => self.show_invites(fx),
            KeyCode::Char('R') => self.ask_reset(),
            _ => {}
        }
    }

    fn on_rolled_back(&mut self, fx: &mut Vec<Effect>) {
        self.busy = None;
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
        self.say(
            MessageKind::Success,
            "Rolled back to the previous configuration.",
        );
        self.request_status(fx);
        self.request_config(fx);
    }

    fn clamp_selection(&mut self) {
        if let Some(d) = &self.draft {
            self.sites_selected = self
                .sites_selected
                .min(d.network.sites.len().saturating_sub(1));
            self.maps_selected = self
                .maps_selected
                .min(d.network.maps.len().saturating_sub(1));
        }
        // The selection stays on a row that is shown.
        let sites = self.visible_sites();
        if !sites.is_empty() && !sites.iter().any(|(i, _)| *i == self.sites_selected) {
            self.sites_selected = sites[0].0;
        }
        let maps = self.visible_maps();
        if !maps.is_empty() && !maps.contains(&self.maps_selected) {
            self.maps_selected = maps[0];
        }
        self.tunnels_selected = self
            .tunnels_selected
            .min(self.visible_tunnels().len().saturating_sub(1));
        self.breakouts_selected = self
            .breakouts_selected
            .min(self.breakout_rows().len().saturating_sub(1));
        let settings = super::ui::settings::settings(self.draft.as_ref()).len();
        self.settings_selected = self.settings_selected.min(settings.saturating_sub(1));
    }

    // ----- keys -------------------------------------------------------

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
            // The selected breakout stays selected while it is shown.
            let before = (self.view == View::Breakout)
                .then(|| self.breakout_rows().get(self.breakouts_selected).copied())
                .flatten();
            if let Some(filter) = self.typing_filter() {
                filter.handle_key(key);
            }
            if let Some(i) = before.and_then(|b| self.breakout_rows().iter().position(|x| *x == b))
            {
                self.breakouts_selected = i;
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
            View::Log => self.on_log_key(key),
            View::Setup => self.on_setup_key(key, fx),
            View::Settings => self.on_settings_key(key, fx),
            View::Breakout => self.on_breakout_key(key),
        }
    }

    fn on_mouse(&mut self, mouse: MouseEvent, fx: &mut Vec<Effect>) {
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
                                | Modal::Measurement { .. }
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
            ListId::Macs => {
                self.macs.selected = index;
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
            // A click on a VLAN chooses it, a second one opens it.
            ListId::PeerVlans => {
                let Some(Modal::Peer { name, vlan }) = &mut self.modal else {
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

    fn on_global_key(&mut self, key: &KeyEvent, fx: &mut Vec<Effect>) -> bool {
        if key
            .modifiers
            .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT)
        {
            return false;
        }
        match key.code {
            KeyCode::Tab => self.set_view(self.view.offset(1), fx),
            KeyCode::BackTab => self.set_view(self.view.offset(-1), fx),
            KeyCode::Char(c @ '1'..='8') => {
                let index = c.to_digit(10).map_or(0, |d| d as usize - 1);
                if let Some(&view) = View::ALL.get(index) {
                    self.set_view(view, fx);
                }
            }
            // At the section of this view; Up and Home lead to the rest.
            KeyCode::Char('?') => {
                self.modal = Some(Modal::Help {
                    scroll: super::help::section_line(self.view),
                });
            }
            KeyCode::Char('M') => self.modal = Some(Modal::Messages { scroll: 0 }),
            KeyCode::Char('B') => {
                fx.push(Effect::Request(Request::Networks));
                let current = self.network_name();
                let selected = self
                    .networks
                    .iter()
                    .position(|n| n.name == current)
                    .unwrap_or(0);
                self.modal = Some(Modal::Networks { selected });
            }
            KeyCode::Char('q') => self.request_quit(fx),
            KeyCode::Char('a') => self.open_review(),
            KeyCode::Char('x') => self.ask_discard(),
            KeyCode::Char('c') => self.confirm(fx),
            KeyCode::Char('r') => {
                if let Some(ask) = self.ask_rollback() {
                    self.modal = Some(ask);
                }
            }
            _ => return false,
        }
        true
    }

    /// Switches the view.
    pub fn set_view(&mut self, view: View, fx: &mut Vec<Effect>) {
        self.view = view;
        match view {
            View::Macs => self.request_macs(fx),
            View::Setup => self.request_interfaces(fx),
            _ => {}
        }
    }

    /// What would be lost by quitting now, in sentences (empty: nothing).
    fn quit_losses(&self) -> Vec<String> {
        let mut lost = Vec::new();
        if self.busy == Some(Busy::Applying) {
            lost.push("An apply is still running.".to_string());
        }
        if self.draft_dirty() {
            lost.push("The draft has changes that are not applied; they are lost.".to_string());
        }
        // A change from a peer or a join is confirmed by the daemon itself:
        // nothing is lost by quitting.
        if let Some(p) = self.pending().filter(|p| p.source == ChangeSource::Local) {
            lost.push(if self.is_connected() {
                format!(
                    "The applied change is rolled back in {} s unless confirmed (c).",
                    p.remaining_secs
                )
            } else {
                "A change was waiting for confirmation; the daemon is not reachable, so it may be rolled back by itself.".to_string()
            });
        }
        lost
    }

    fn request_quit(&mut self, fx: &mut Vec<Effect>) {
        let lost = self.quit_losses();
        if lost.is_empty() {
            fx.push(Effect::Quit);
            return;
        }
        self.modal = Some(Modal::Ask(Ask {
            title: "Quit".into(),
            text: format!("{} Quit anyway?", lost.join(" ")),
            action: AskAction::Quit,
        }));
    }

    /// True (with a message) while a reset runs: nothing else is sent.
    fn refuse_while_busy(&mut self) -> bool {
        if self.busy == Some(Busy::Resetting) {
            self.say(MessageKind::Info, "The reset is still running.");
            return true;
        }
        false
    }

    /// True if c and r reach the pending change in the window that is
    /// open: no text is typed there and nothing would be lost by closing it.
    pub fn confirm_keys_live(&self) -> bool {
        let typing = [
            &self.sites_filter,
            &self.maps_filter,
            &self.tunnels_filter,
            &self.breakouts_filter,
            &self.log.text,
        ]
        .iter()
        .any(|f| f.editing);
        let wizard_text = self.view == View::Setup
            && self.is_connected()
            && self.status.is_some()
            && self.wizard.captures_text(&self.interfaces);
        match &self.modal {
            None => !typing && !wizard_text && !(self.view == View::Macs && self.macs.editing),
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

    fn ask_discard(&mut self) {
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

    fn blocked_by_pending(&mut self) -> bool {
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

    fn open_review(&mut self) {
        if !self.is_connected() {
            self.say(MessageKind::Error, "Not connected to the daemon.");
            return;
        }
        if self.refuse_while_busy() || self.blocked_by_pending() {
            return;
        }
        let Some(draft) = &self.draft else {
            self.say(
                MessageKind::Info,
                "This site is not configured yet; run the setup (6) first.",
            );
            return;
        };
        if !self.draft_dirty() {
            self.say(
                MessageKind::Info,
                "The draft has no changes. Edit sites (2) or VLANs (3) first.",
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
        self.modal = Some(Modal::Review(Review {
            origin: Origin::Draft,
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

    fn confirm(&mut self, fx: &mut Vec<Effect>) {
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
    fn ask_rollback(&mut self) -> Option<Modal> {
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

    fn rollback(&mut self, fx: &mut Vec<Effect>) {
        if self.pending().is_none() {
            self.say(MessageKind::Info, "No change is waiting for confirmation.");
            return;
        }
        if self.busy.is_none() {
            self.busy = Some(Busy::RollingBack);
            fx.push(Effect::Request(Request::Rollback));
        }
    }

    fn on_modal_key(
        &mut self,
        modal: Modal,
        key: &KeyEvent,
        fx: &mut Vec<Effect>,
    ) -> Option<Modal> {
        match modal {
            Modal::Help { scroll } => {
                let scroll = match key.code {
                    KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q' | '?') => return None,
                    KeyCode::Up | KeyCode::Char('k') => scroll.saturating_sub(1),
                    KeyCode::Down | KeyCode::Char('j') => scroll.saturating_add(1),
                    KeyCode::PageUp => scroll.saturating_sub(10),
                    KeyCode::PageDown => scroll.saturating_add(10),
                    KeyCode::Home => 0,
                    KeyCode::End => u16::MAX,
                    _ => scroll,
                };
                // Known once the help was drawn at the current size.
                let max = match self.scrolls.help_max.get() {
                    0 => super::help::max_scroll(),
                    m => m,
                };
                Some(Modal::Help {
                    scroll: scroll.min(max),
                })
            }
            Modal::Ask(ask) => {
                let yes = match key.code {
                    KeyCode::Char('y' | 'Y') => true,
                    KeyCode::Enter => ask.action.enter_means_yes(),
                    KeyCode::Char('n' | 'N') | KeyCode::Esc => false,
                    _ => return Some(Modal::Ask(ask)),
                };
                match (yes, ask.action) {
                    // No: back where the question came from.
                    (false, AskAction::DiscardInput(form)) => Some(Modal::Form(*form)),
                    (false, AskAction::DiscardPorts(picker)) => Some(Modal::Ports(*picker)),
                    (false, AskAction::DeleteInvite { selected, .. }) => {
                        Some(Modal::Invites { selected })
                    }
                    (
                        false,
                        AskAction::ClosePorts {
                            router, selected, ..
                        },
                    ) => Some(Modal::UpnpPorts { router, selected }),
                    (
                        true,
                        AskAction::ClosePorts {
                            router,
                            port,
                            device,
                            selected,
                        },
                    ) => {
                        fx.push(Effect::Request(Request::UpnpClose(
                            wanderlan_core::api::UpnpCloseParams {
                                router: router.clone(),
                                port,
                                device,
                            },
                        )));
                        Some(Modal::UpnpPorts { router, selected })
                    }
                    (false, _) => None,
                    (true, AskAction::DeleteInvite { code, selected }) => {
                        fx.push(Effect::Request(Request::DeleteInvite(InviteParams {
                            code,
                        })));
                        Some(Modal::Invites { selected })
                    }
                    (true, action) => {
                        self.on_answer(action, fx);
                        None
                    }
                }
            }
            Modal::Form(form) => self.on_form_key(form, key, fx),
            Modal::Invites { selected } => self.on_invites_key(selected, key),
            Modal::UpnpPorts { router, selected } => self.on_upnp_ports_key(router, selected, key),
            Modal::Networks { selected } => self.on_networks_key(selected, key, fx),
            Modal::Measurement { scroll } => {
                // The wrapped lines, as drawn last.
                let max = self.scrolls.measure_max.get();
                let scroll = match key.code {
                    KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q') => return None,
                    KeyCode::Up | KeyCode::Char('k') => scroll.saturating_sub(1),
                    KeyCode::Down | KeyCode::Char('j') => scroll.saturating_add(1).min(max),
                    KeyCode::PageUp => scroll.saturating_sub(10),
                    KeyCode::PageDown => scroll.saturating_add(10).min(max),
                    _ => scroll,
                };
                Some(Modal::Measurement { scroll })
            }
            Modal::Messages { scroll } => match key.code {
                KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q' | 'M') => None,
                KeyCode::Up | KeyCode::Char('k') => Some(Modal::Messages {
                    scroll: scroll.saturating_sub(1),
                }),
                KeyCode::Down | KeyCode::Char('j') => Some(Modal::Messages {
                    scroll: scroll.saturating_add(1).min(
                        u16::try_from(self.messages.len().saturating_sub(1)).unwrap_or(u16::MAX),
                    ),
                }),
                _ => Some(Modal::Messages { scroll }),
            },
            Modal::Peer { name, vlan } => self.on_peer_key(name, vlan, key, fx),
            Modal::Vlan { vid, back } => self.on_vlan_key(vid, back, key, fx),
            Modal::Site { name, scroll } => self.on_site_key(name, scroll, key),
            Modal::Review(review) => self.on_review_key(review, key, fx),
            Modal::Ports(picker) => self.on_ports_key(picker, key, fx),
            Modal::Uplinks(picker) => self.on_uplinks_key(picker, key),
        }
    }

    /// Peer details: Left/Right the previous or next peer, Up/Down a VLAN
    /// of its tunnel, Enter opens it.
    fn on_peer_key(
        &mut self,
        name: String,
        vlan: Option<u16>,
        key: &KeyEvent,
        fx: &mut Vec<Effect>,
    ) -> Option<Modal> {
        let peers: Vec<String> = self
            .status
            .as_ref()
            .map(|s| s.peers.iter().map(|p| p.name.clone()).collect())
            .unwrap_or_default();
        let vids: Vec<u16> = self
            .vlan_traffic
            .as_ref()
            .filter(|t| t.available)
            .map(|t| {
                traffic::peer_vlans(t, &name)
                    .iter()
                    .map(|p| p.vid)
                    .collect()
            })
            .unwrap_or_default();
        let at = vlan
            .and_then(|v| vids.iter().position(|x| *x == v))
            .unwrap_or_default();
        if let Some(n) = nav(key.code, at, vids.len(), self.scrolls.peer_vlans.page()) {
            return Some(Modal::Peer {
                name,
                vlan: vids.get(n).copied(),
            });
        }
        match key.code {
            KeyCode::Esc | KeyCode::Char('q') => None,
            KeyCode::Char('z') => {
                self.next_range();
                Some(Modal::Peer { name, vlan })
            }
            KeyCode::Char('t') => {
                self.tune(name.clone(), fx);
                Some(Modal::Peer { name, vlan })
            }
            KeyCode::Enter => match vids.get(at) {
                Some(&vid) => {
                    self.request_vlan_traffic(fx);
                    self.request_macs(fx);
                    Some(Modal::Vlan {
                        vid,
                        back: Some(name),
                    })
                }
                None => Some(Modal::Peer { name, vlan }),
            },
            KeyCode::Left | KeyCode::Right => {
                let here = peers.iter().position(|p| *p == name).unwrap_or_default();
                let next = if key.code == KeyCode::Left {
                    here.saturating_sub(1)
                } else {
                    (here + 1).min(peers.len().saturating_sub(1))
                };
                match peers.get(next) {
                    Some(other) if *other != name => Some(Modal::Peer {
                        name: other.clone(),
                        vlan: None,
                    }),
                    _ => Some(Modal::Peer { name, vlan }),
                }
            }
            _ => Some(Modal::Peer { name, vlan }),
        }
    }

    /// The VLAN window: Up/Down the previous or next VLAN, m its MAC
    /// addresses, Esc back to the peer.
    fn on_vlan_key(
        &mut self,
        vid: u16,
        back: Option<String>,
        key: &KeyEvent,
        fx: &mut Vec<Effect>,
    ) -> Option<Modal> {
        let page = isize::try_from(self.scrolls.vlan_ports.page()).unwrap_or(1);
        let step = match key.code {
            KeyCode::Up | KeyCode::Char('k') => -1,
            KeyCode::Down | KeyCode::Char('j') => 1,
            // The ports table scrolls (Up/Down choose the VLAN).
            KeyCode::PageUp => {
                self.scrolls.vlan_ports.scroll_by(-page);
                return Some(Modal::Vlan { vid, back });
            }
            KeyCode::PageDown => {
                self.scrolls.vlan_ports.scroll_by(page);
                return Some(Modal::Vlan { vid, back });
            }
            KeyCode::Esc => {
                return back.map(|name| Modal::Peer {
                    name,
                    vlan: Some(vid),
                });
            }
            KeyCode::Char('q') => return None,
            KeyCode::Char('z') => {
                self.next_range();
                return Some(Modal::Vlan { vid, back });
            }
            KeyCode::Char('m') => {
                self.macs.filter.set(format!("vlan:{vid}"));
                self.macs.selected = 0;
                self.set_view(View::Macs, fx);
                return None;
            }
            _ => return Some(Modal::Vlan { vid, back }),
        };
        let vid = self
            .vlan_traffic
            .as_ref()
            .map_or(vid, |t| traffic::next_vlan(t, vid, step));
        Some(Modal::Vlan { vid, back })
    }

    /// The network shown (the default one until the status tells).
    pub fn network_name(&self) -> String {
        self.status.as_ref().map_or_else(
            || wanderlan_core::api::DEFAULT_NETWORK.to_string(),
            |s| s.network.clone(),
        )
    }

    fn on_networks_key(
        &mut self,
        selected: usize,
        key: &KeyEvent,
        fx: &mut Vec<Effect>,
    ) -> Option<Modal> {
        let count = self.networks.len();
        if let Some(n) = nav(key.code, selected, count, count.max(1)) {
            return Some(Modal::Networks { selected: n });
        }
        match key.code {
            KeyCode::Esc | KeyCode::Char('q' | 'B') => None,
            KeyCode::Enter => {
                let Some(chosen) = self.networks.get(selected).map(|n| n.name.clone()) else {
                    return Some(Modal::Networks { selected });
                };
                if chosen == self.network_name() {
                    return None;
                }
                // What would be lost stays: the other network waits.
                let losses = self.quit_losses();
                if !losses.is_empty() {
                    self.say(
                        MessageKind::Error,
                        format!("Not switched to network {chosen}: {}", losses.join(" ")),
                    );
                    return None;
                }
                let default = chosen == wanderlan_core::api::DEFAULT_NETWORK;
                fx.push(Effect::SwitchNetwork((!default).then_some(chosen)));
                None
            }
            _ => Some(Modal::Networks { selected }),
        }
    }

    /// The form of the breakout of VLAN `selected.1` of site `selected.0`.
    fn edit_breakout(&mut self, selected: (SiteId, u16)) {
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

    /// The state of the UPnP gateway of the breakout with router end
    /// `router` (this site).
    pub fn upnp_of(&self, router: &str) -> Option<&wanderlan_core::api::UpnpStatus> {
        self.status
            .as_ref()?
            .breakout
            .iter()
            .find(|b| b.router == router)?
            .upnp
            .as_ref()
    }

    /// `p` in the breakouts: the ports the devices opened at the selected
    /// one (only those of this site are known here).
    fn open_upnp_ports(&mut self, selected: Option<(SiteId, u16)>) {
        let Some((site, vid)) = selected else {
            self.say(MessageKind::Info, "No VLAN breaks out yet: n chooses one.");
            return;
        };
        let Some(draft) = &self.draft else {
            self.not_configured();
            return;
        };
        let label = draft.network.label(site);
        let upnp = draft
            .network
            .site(site)
            .and_then(|s| s.breakout.get(&vid))
            .is_some_and(|b| b.upnp);
        let text = if Some(site) != draft.local.self_id {
            format!(
                "The ports of {label} are known only there: its terminal UI, or wanderlan upnp."
            )
        } else if !upnp {
            format!("UPnP is off for VLAN {vid}: Enter, field UPnP, turns it on.")
        } else {
            let router = self.status.as_ref().and_then(|st| {
                st.breakout
                    .iter()
                    .find(|b| b.vid == vid && b.upnp.is_some())
                    .map(|b| b.router.clone())
            });
            match router {
                Some(router) => {
                    self.modal = Some(Modal::UpnpPorts {
                        router,
                        selected: 0,
                    });
                    return;
                }
                None => {
                    format!("The breakout of VLAN {vid} is not in place yet (see the overview).")
                }
            }
        };
        self.say(MessageKind::Info, text);
    }

    /// Keys of the window of the ports of a breakout.
    fn on_upnp_ports_key(
        &mut self,
        router: String,
        selected: usize,
        key: &KeyEvent,
    ) -> Option<Modal> {
        let mappings = self
            .upnp_of(&router)
            .map(|u| u.mappings.clone())
            .unwrap_or_default();
        if let Some(n) = nav(
            key.code,
            selected,
            mappings.len(),
            self.scrolls.upnp_ports.page(),
        ) {
            return Some(Modal::UpnpPorts {
                router,
                selected: n,
            });
        }
        let chosen = mappings.get(selected);
        match key.code {
            KeyCode::Esc | KeyCode::Char('q' | 'p') => None,
            KeyCode::Char('d') | KeyCode::Delete if chosen.is_some() => {
                let m = chosen?;
                Some(Modal::Ask(Ask {
                    title: "Close port".into(),
                    text: format!(
                        "Close {} {} → {}:{}? A device that still wants it asks for it again.",
                        m.proto.upper(),
                        m.external,
                        m.client,
                        m.port
                    ),
                    action: AskAction::ClosePorts {
                        router,
                        port: Some((m.proto, m.external)),
                        device: None,
                        selected,
                    },
                }))
            }
            KeyCode::Char('D') if chosen.is_some() => {
                let client = chosen?.client;
                let count = mappings.iter().filter(|m| m.client == client).count();
                Some(Modal::Ask(Ask {
                    title: "Close the ports of a device".into(),
                    text: format!(
                        "Close all {count} port{} of {client}?",
                        if count == 1 { "" } else { "s" }
                    ),
                    action: AskAction::ClosePorts {
                        router,
                        port: None,
                        device: Some(client.to_string()),
                        selected,
                    },
                }))
            }
            KeyCode::Char('e') => {
                let vid = self
                    .status
                    .as_ref()
                    .and_then(|st| st.breakout.iter().find(|b| b.router == router))
                    .map(|b| b.vid);
                let me = self.draft.as_ref().and_then(|d| d.local.self_id);
                if let (Some(vid), Some(me)) = (vid, me) {
                    self.edit_breakout((me, vid));
                    return self.modal.take();
                }
                Some(Modal::UpnpPorts { router, selected })
            }
            _ => Some(Modal::UpnpPorts { router, selected }),
        }
    }

    fn on_invites_key(&mut self, selected: usize, key: &KeyEvent) -> Option<Modal> {
        let count = self.invitations.len();
        if let Some(n) = nav(key.code, selected, count, self.scrolls.invites.page()) {
            return Some(Modal::Invites { selected: n });
        }
        let selected = match key.code {
            KeyCode::Esc | KeyCode::Char('q') => return None,
            KeyCode::Char('n' | 'i') => {
                self.invite();
                return self.modal.take();
            }
            KeyCode::Char('d') | KeyCode::Delete => {
                if let Some(inv) = self.invitations.get(selected) {
                    return Some(Modal::Ask(Ask {
                        title: "Delete invitation".into(),
                        text: format!(
                            "Delete the invitation {}? Its code no longer works.",
                            inv.code
                        ),
                        action: AskAction::DeleteInvite {
                            code: inv.code.clone(),
                            selected,
                        },
                    }));
                }
                selected
            }
            _ => selected,
        };
        Some(Modal::Invites { selected })
    }

    /// Opens the window to choose trunk ports (the interfaces come from
    /// the daemon, with the tunnels that run over each).
    /// The trunk ports (local.toml) as they run: applied when chosen.
    fn open_ports(&mut self, target: PortTarget, fx: &mut Vec<Effect>) {
        let Some(running) = self.running.as_ref().and_then(Draft::from_running) else {
            self.not_configured();
            return;
        };
        self.modal = Some(Modal::Ports(PortPicker::new(target, &running)));
        self.request_interfaces(fx);
    }

    fn on_ports_key(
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
    fn on_uplinks_key(&mut self, mut picker: UplinkPicker, key: &KeyEvent) -> Option<Modal> {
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

    fn on_form_key(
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
            // The uplink of a breakout: chosen from the interfaces.
            FormEvent::Pick if matches!(form.kind, FormKind::Breakout(_)) => {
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
            FormEvent::Cancel => return None,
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
                            self.setting_pending = Some(form);
                            return None;
                        }
                        SettingApply::Unchanged => return None,
                        SettingApply::NotNow => {}
                    }
                }
            }
            FormEvent::Submit => {
                if let Some(new) = form.submit(draft) {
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
                    self.draft = Some(new);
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

    fn on_review_key(
        &mut self,
        mut review: Review,
        key: &KeyEvent,
        fx: &mut Vec<Effect>,
    ) -> Option<Modal> {
        match &review.state {
            ReviewState::Applying => {}
            ReviewState::Applied(_) => match key.code {
                KeyCode::Esc | KeyCode::Enter => return None,
                KeyCode::Char('c') => {
                    self.confirm(fx);
                    return None;
                }
                KeyCode::Char('r') => return self.ask_rollback(),
                _ => {}
            },
            ReviewState::Ready | ReviewState::Failed(_) => match key.code {
                KeyCode::Esc | KeyCode::Char('n') => return None,
                KeyCode::Enter | KeyCode::Char('y') => self.start_apply(&mut review, fx),
                _ => {}
            },
        }
        review.scroll_key(key.code);
        Some(Modal::Review(review))
    }

    /// Sends the reviewed configuration to the daemon, unless it is invalid
    /// or another change is still waiting for confirmation.
    fn start_apply(&mut self, review: &mut Review, fx: &mut Vec<Effect>) {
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
            fx,
        );
    }

    /// Sends a configuration to the daemon; it answers with the countdown.
    fn send_apply(
        &mut self,
        network: String,
        local: String,
        base_revision: u64,
        fx: &mut Vec<Effect>,
    ) {
        self.apply_when_settled = false;
        self.busy = Some(Busy::Applying);
        fx.push(Effect::Request(Request::Apply(ApplyParams {
            config: ConfigInput { network, local },
            base_revision: Some(base_revision),
            timeout_secs: None,
        })));
    }

    /// Applies a setting of this host at once (like `wanderlan settings`):
    /// `new` is the running configuration with that change, the draft keeps
    /// its own edits. It must be confirmed (c) like every change. Not now,
    /// with a message, if it cannot be applied now (the form stays open).
    fn apply_setting(&mut self, new: &Draft, fx: &mut Vec<Effect>) -> SettingApply {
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
        self.send_apply(new.network_text(), new.local_text(), new.base_revision, fx);
        SettingApply::Sent
    }

    /// True if the apply that runs is that of a setting (see
    /// [`App::apply_setting`]), not that of a review.
    fn setting_applying(&self) -> bool {
        self.busy == Some(Busy::Applying)
            && !matches!(&self.modal, Some(Modal::Review(r)) if r.state == ReviewState::Applying)
    }

    fn on_answer(&mut self, action: AskAction, fx: &mut Vec<Effect>) {
        match action {
            AskAction::Quit => fx.push(Effect::Quit),
            AskAction::Discard => {
                self.draft = self.running.as_ref().and_then(Draft::from_running);
                self.clamp_selection();
                self.say(MessageKind::Info, "Draft discarded.");
            }
            AskAction::DeleteSite(id) => {
                let index = self
                    .draft
                    .as_ref()
                    .and_then(|d| d.network.sites.iter().position(|s| s.id == id));
                if let Some(site) = index.and_then(|i| self.draft.as_mut()?.remove_site(i)) {
                    self.say(
                        MessageKind::Info,
                        format!("Site {} removed from the draft.", site.name),
                    );
                }
                self.clamp_selection();
            }
            AskAction::DeleteMap(map) => {
                let found = self.draft.as_ref().and_then(|d| {
                    let index = d.network.maps.iter().position(|m| *m == map)?;
                    Some((index, d.network.label(map.site)))
                });
                if let Some((index, name)) = found
                    && self.draft.as_mut().is_some_and(|d| d.remove_map(index))
                {
                    self.say(
                        MessageKind::Info,
                        format!(
                            "The mapping of {name} (source VLAN {} = mapped VLAN {}) is removed from the draft.",
                            map.shared, map.local
                        ),
                    );
                }
                self.clamp_selection();
            }
            AskAction::DeleteBreakout(site, vid) => {
                if let Some(draft) = &mut self.draft
                    && let Some(entry) = draft.network.site_mut(site)
                    && entry.breakout.remove(&vid).is_some()
                {
                    draft.revalidate();
                    let name = draft.network.label(site);
                    self.say(
                        MessageKind::Info,
                        format!(
                            "{name}: VLAN {vid} goes through the tunnel again (in the draft; a applies)."
                        ),
                    );
                }
                self.clamp_selection();
            }
            AskAction::Unblock(port) => {
                fx.push(Effect::Request(Request::Unblock(UnblockParams { port })));
            }
            AskAction::Reset if self.busy.is_none() => {
                self.busy = Some(Busy::Resetting);
                fx.push(Effect::Request(Request::Reset));
            }
            AskAction::Reset => {}
            AskAction::Rollback => self.rollback(fx),
            AskAction::DeleteInvite { code, .. } => {
                fx.push(Effect::Request(Request::DeleteInvite(InviteParams {
                    code,
                })));
            }
            AskAction::ClosePorts {
                router,
                port,
                device,
                ..
            } => {
                fx.push(Effect::Request(Request::UpnpClose(
                    wanderlan_core::api::UpnpCloseParams {
                        router,
                        port,
                        device,
                    },
                )));
            }
            AskAction::DiscardInput(_) | AskAction::DiscardPorts(_) => {}
        }
    }

    fn on_wizard_action(&mut self, action: wizard::Action, fx: &mut Vec<Effect>) {
        match action {
            wizard::Action::None => {}
            wizard::Action::Leave => {
                self.view = View::Overview;
                self.say(MessageKind::Info, "Setup left. Press 6 to return to it.");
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
            lines: diff::config_diff(
                (&old_network, &old_local),
                (&network_text, &local_text),
                "running",
                "setup",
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

    /// The rows of the Sites view: (index in the network, depth in the
    /// tree), in tree order, passing the search.
    pub fn visible_sites(&self) -> Vec<(usize, usize)> {
        let Some(d) = &self.draft else {
            return Vec::new();
        };
        topology::tree_order(&d.network)
            .into_iter()
            .filter(|(i, _)| {
                d.network.sites.get(*i).is_some_and(|s| {
                    let vlans = d.network.vlans_of(s).to_string();
                    let address = s.address.to_string();
                    let uplink = s.uplink.map(|up| d.network.label(up));
                    let role =
                        format::role(uplink.as_deref(), topology::has_clients(&d.network, s.id));
                    let managed = policy::managed_label(&d.network, s);
                    let name = d.network.label(s.id);
                    self.sites_filter
                        .matches(&[&name, &address, &vlans, &role, &managed])
                })
            })
            .collect()
    }

    /// Indices of the VLAN mappings passing the search and the tunnel
    /// filter, in the order of the view.
    pub fn visible_maps(&self) -> Vec<usize> {
        entries(&self.map_rows())
    }

    /// The rows of the VLAN mappings: grouped by tunnel, by source VLAN
    /// inside a group; those passing the search and the tunnel filter.
    pub fn map_rows(&self) -> Vec<Grouped<usize>> {
        self.map_rows_of(self.maps_tunnel())
    }

    /// The tunnel the VLAN mappings are filtered by (`f`), while its site
    /// is there (a sync may have removed it).
    pub fn maps_tunnel(&self) -> Option<SiteId> {
        self.maps_tunnel.filter(|s| self.has_site(*s))
    }

    /// The tunnel the breakouts are filtered by (`f`), while its site is
    /// there.
    pub fn breakouts_tunnel(&self) -> Option<SiteId> {
        self.breakouts_tunnel.filter(|s| self.has_site(*s))
    }

    fn has_site(&self, site: SiteId) -> bool {
        self.draft
            .as_ref()
            .is_some_and(|d| d.network.site(site).is_some())
    }

    fn map_rows_of(&self, tunnel: Option<SiteId>) -> Vec<Grouped<usize>> {
        let Some(d) = &self.draft else {
            return Vec::new();
        };
        let network = &d.network;
        let mut found: Vec<(SiteId, usize)> = network
            .maps
            .iter()
            .enumerate()
            .filter(|(_, m)| {
                let site = network.site(m.site);
                let server = site
                    .and_then(|s| s.uplink)
                    .map_or_else(String::new, |up| network.label(up));
                let kind = format::kind(site.and_then(|s| s.uplink).map(|_| ""));
                self.maps_filter.matches(&[
                    &format::tunnel(network, m.site),
                    &network.label(m.site),
                    &server,
                    kind,
                    &m.shared.to_string(),
                    &m.local.to_string(),
                    &format::map_meaning(network, m),
                ])
            })
            .map(|(i, m)| (m.site, i))
            .collect();
        found.sort_by_key(|(_, i)| network.maps.get(*i).map(|m| (m.shared, m.local)));
        group_rows(network, &found, tunnel)
    }

    /// The rows of the tunnel table passing the search.
    pub fn visible_tunnels(&self) -> Vec<TunnelRow> {
        let Some(d) = &self.draft else {
            return Vec::new();
        };
        let text = |v: &Option<wanderlan_core::config::VlanSet>| {
            v.as_ref().map(ToString::to_string).unwrap_or_default()
        };
        d.tunnel_rows()
            .into_iter()
            .filter(|r| {
                let kind = match r.servers {
                    Some(true) => "servers",
                    Some(false) => "client",
                    None => "no tunnel",
                };
                let (a, b) = (d.network.label(r.sites[0]), d.network.label(r.sites[1]));
                self.tunnels_filter
                    .matches(&[&a, &b, kind, &text(&r.carries), &text(&r.limit)])
            })
            .collect()
    }

    /// The search of the current view while it is typed.
    fn typing_filter(&mut self) -> Option<&mut Filter> {
        let filter = match self.view {
            View::Sites => &mut self.sites_filter,
            View::Vlans if self.vlans_tunnels => &mut self.tunnels_filter,
            View::Vlans => &mut self.maps_filter,
            View::Breakout => &mut self.breakouts_filter,
            View::Log => &mut self.log.text,
            _ => return None,
        };
        filter.editing.then_some(filter)
    }

    /// The sites of the overview's network list, in its order (servers
    /// with their clients below).
    pub fn overview_sites(&self) -> Vec<&SiteSummary> {
        let Some(status) = &self.status else {
            return Vec::new();
        };
        let pairs: Vec<(&str, Option<&str>)> = status
            .sites
            .iter()
            .map(|s| (s.name.as_str(), s.uplink.as_deref()))
            .collect();
        topology::tree_order_by(&pairs)
            .into_iter()
            .filter_map(|(i, _)| status.sites.get(i))
            .collect()
    }

    fn on_overview_key(&mut self, key: &KeyEvent, fx: &mut Vec<Effect>) {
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
            KeyCode::Char('U') => {
                let port = self.status.as_ref().and_then(|s| {
                    s.blocked
                        .iter()
                        .find(|b| !s.peers.iter().any(|p| p.port == **b))
                        .cloned()
                });
                match port {
                    Some(port) => self.ask_unblock(Some((port, PortState::Blocked))),
                    None => self.say(MessageKind::Info, "No trunk port is blocked."),
                }
            }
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

    /// Keys of the site details: Up/Down the previous or next site (as in
    /// Sites), `e` edits it.
    fn on_site_key(&mut self, name: String, scroll: u16, key: &KeyEvent) -> Option<Modal> {
        let names: Vec<String> = self
            .visible_sites()
            .into_iter()
            .filter_map(|(i, _)| {
                let d = self.draft.as_ref()?;
                d.network.sites.get(i).map(|s| d.network.label(s.id))
            })
            .collect();
        // The site of the window, by its label.
        let site = self
            .draft
            .as_ref()
            .and_then(|d| d.network.find(&name).ok())
            .map(|s| s.id);
        let index_of = |app: &Self, id: Option<SiteId>| {
            let id = id?;
            app.draft
                .as_ref()?
                .network
                .sites
                .iter()
                .position(|s| s.id == id)
        };
        match key.code {
            KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q') => None,
            // A long site scrolls; Up/Down stay the next site.
            KeyCode::PageDown => Some(Modal::Site {
                name,
                scroll: scroll.saturating_add(5).min(self.scrolls.site_max.get()),
            }),
            KeyCode::PageUp => Some(Modal::Site {
                name,
                scroll: scroll.saturating_sub(5),
            }),
            KeyCode::Char('e') => {
                let index = index_of(self, site);
                match (index, site) {
                    // As `e` in Sites: where it is, or its tunnel.
                    (Some(i), Some(id)) if self.may_edit(id) => {
                        self.sites_selected = i;
                        let draft = self.draft.as_ref()?;
                        Some(Modal::Form(Form::site(draft, Some(i))))
                    }
                    _ => Some(Modal::Site { name, scroll }),
                }
            }
            KeyCode::Char('N') => {
                let index = index_of(self, site);
                match (index, site) {
                    (Some(i), Some(id)) if self.may_rename(id) => {
                        self.sites_selected = i;
                        let draft = self.draft.as_ref()?;
                        Some(Modal::Form(Form::rename(draft, i)))
                    }
                    _ => Some(Modal::Site { name, scroll }),
                }
            }
            code => {
                let at = names.iter().position(|n| *n == name).unwrap_or_default();
                let next = nav(code, at, names.len(), 1)
                    .and_then(|i| names.get(i).cloned())
                    .unwrap_or_else(|| name.clone());
                if let Some(i) = self.draft.as_ref().and_then(|d| {
                    d.network
                        .sites
                        .iter()
                        .position(|s| d.network.label(s.id) == next)
                }) {
                    self.sites_selected = i;
                }
                // Another site starts at the top; any other key keeps it.
                let scroll = if next == name { scroll } else { 0 };
                Some(Modal::Site { name: next, scroll })
            }
        }
    }

    fn on_settings_key(&mut self, key: &KeyEvent, fx: &mut Vec<Effect>) {
        use super::ui::settings::{ROWS, Scope, Setting, settings};
        let all = settings(self.draft.as_ref());
        if let Some(n) = nav(
            key.code,
            self.settings_selected,
            all.len(),
            self.scrolls.settings.page(),
        ) {
            self.settings_selected = n;
            return;
        }
        match key.code {
            KeyCode::Enter | KeyCode::Char('e') => {
                if self.draft.is_none() {
                    self.not_configured();
                    return;
                }
                match all.get(self.settings_selected).copied() {
                    Some(Setting::Fixed(i)) => {
                        let Some(row) = ROWS.get(i) else { return };
                        if row.key == "trunk" {
                            self.open_ports(PortTarget::Default, fx);
                            return;
                        }
                        // This host only: local.toml or its own ports, as
                        // they run (applied when saved, see `apply_setting`).
                        let Some(running) = self.running.as_ref().and_then(Draft::from_running)
                        else {
                            return;
                        };
                        let fresh = match row.scope {
                            Scope::Local => Form::local(&running, row.key),
                            Scope::OwnSite => Form::own_ports(&running),
                        };
                        // A refused one comes back as it was.
                        let mut form = match self.setting_pending.take() {
                            Some(p)
                                if !self.setting_applying()
                                    && p.kind == fresh.kind
                                    && p.title == fresh.title =>
                            {
                                p
                            }
                            other => {
                                self.setting_pending = other;
                                fresh
                            }
                        };
                        form.focus_on(row.key);
                        self.modal = Some(Modal::Form(form));
                    }
                    Some(Setting::TunnelTrunk(site)) => {
                        let Some(id) = self
                            .draft
                            .as_ref()
                            .and_then(|d| d.network.sites.get(site))
                            .map(|s| s.id)
                        else {
                            return;
                        };
                        self.open_ports(PortTarget::Tunnel(id), fx);
                    }
                    None => {}
                }
            }
            _ => {}
        }
    }

    fn ask_unblock(&mut self, port: Option<(String, PortState)>) {
        match port {
            Some((port, PortState::Blocked)) => {
                self.modal = Some(Modal::Ask(Ask {
                    title: "Unblock port".into(),
                    text: format!(
                        "The loop guard shut {port} down because frames came back in a loop. Enable it again? Do this only after the loop is fixed."
                    ),
                    action: AskAction::Unblock(port),
                }));
            }
            Some((port, _)) => self.say(MessageKind::Info, format!("{port} is not blocked.")),
            None => self.say(MessageKind::Info, "No tunnel port selected."),
        }
    }

    fn not_configured(&mut self) {
        self.say(
            MessageKind::Info,
            "This site is not configured yet; run the setup (6) first.",
        );
    }

    fn on_sites_key(&mut self, key: &KeyEvent, fx: &mut Vec<Effect>) {
        // The keys for the selected row act only on a row that is shown.
        let row_key = matches!(
            key.code,
            KeyCode::Enter | KeyCode::Char('e' | 'N' | 'o' | 'd' | 'u') | KeyCode::Delete
        );
        if row_key && self.draft.is_none() {
            self.not_configured();
            return;
        }
        if row_key
            && !self
                .visible_sites()
                .iter()
                .any(|(i, _)| *i == self.sites_selected)
        {
            self.say(
                MessageKind::Info,
                "Nothing selected: the search matches nothing (/ changes it).",
            );
            return;
        }
        let selected_site = self
            .draft
            .as_ref()
            .and_then(|d| d.network.sites.get(self.sites_selected))
            .map(|s| s.id);
        // Removing it is for its server; editing for whoever may change
        // something of it (the form offers only that).
        if matches!(key.code, KeyCode::Char('d') | KeyCode::Delete)
            && let Some(id) = selected_site
            && !self.may_manage(id)
        {
            return;
        }
        if key.code == KeyCode::Char('e')
            && let Some(id) = selected_site
            && !self.may_edit(id)
        {
            return;
        }
        if key.code == KeyCode::Char('N')
            && let Some(id) = selected_site
            && !self.may_rename(id)
        {
            return;
        }
        let Some(draft) = &self.draft else {
            self.not_configured();
            return;
        };
        let selected = self.sites_selected;
        let count = draft.network.sites.len();
        // Up/Down follow the rows shown (tree order, search).
        let order: Vec<usize> = self.visible_sites().into_iter().map(|(i, _)| i).collect();
        let row = order
            .iter()
            .position(|i| *i == selected)
            .unwrap_or_default();
        if let Some(n) = nav(key.code, row, order.len(), self.scrolls.sites.page()) {
            self.sites_selected = order.get(n).copied().unwrap_or(0);
            return;
        }
        match key.code {
            KeyCode::Char('/') => self.sites_filter.start(),
            KeyCode::Char('n') => self.modal = Some(Modal::Form(Form::site(draft, None))),
            KeyCode::Enter => {
                if let Some(id) = selected_site {
                    let name = draft.network.label(id);
                    self.modal = Some(Modal::Site { name, scroll: 0 });
                }
            }
            KeyCode::Char('e') if selected < count => {
                self.modal = Some(Modal::Form(Form::site(draft, Some(selected))));
            }
            KeyCode::Char('N') if selected < count => {
                self.modal = Some(Modal::Form(Form::rename(draft, selected)));
            }
            // The VLANs of the network (each site sets its own settings).
            KeyCode::Char('m') => {
                if self.may_change_network_vlans()
                    && let Some(draft) = &self.draft
                {
                    self.modal = Some(Modal::Form(Form::vlans(draft)));
                }
            }
            KeyCode::Char('i') => self.invite(),
            KeyCode::Char('I') => self.show_invites(fx),
            KeyCode::Char('o') if selected < count => self.toggle_online(),
            KeyCode::Char('l') => self.open_ports(PortTarget::Default, fx),
            KeyCode::Char('d') | KeyCode::Delete if selected < count => {
                let Some(site) = draft.network.sites.get(selected) else {
                    return;
                };
                let name = draft.network.label(site.id);
                if draft.local.self_id == Some(site.id) {
                    let text = format!(
                        "{name} is this site and cannot be removed (change \"This site\" in the settings, 8, first)."
                    );
                    self.say(MessageKind::Error, text);
                    return;
                }
                // Its clients would hang in the air.
                let clients: Vec<String> = draft
                    .network
                    .sites
                    .iter()
                    .filter(|c| c.uplink == Some(site.id))
                    .map(|c| draft.network.label(c.id))
                    .collect();
                if !clients.is_empty() {
                    let text = format!(
                        "{name} still has clients ({}): delete them first.",
                        clients.join(", ")
                    );
                    self.say(MessageKind::Error, text);
                    return;
                }
                let maps = draft.network.maps_of(site.id).count();
                let extra = if maps > 0 {
                    format!(" Its {maps} VLAN mapping(s) are removed too.")
                } else {
                    String::new()
                };
                self.modal = Some(Modal::Ask(Ask {
                    title: "Delete site".into(),
                    text: format!("Remove site {name} from the draft?{extra}"),
                    action: AskAction::DeleteSite(site.id),
                }));
            }
            KeyCode::Char('u') if selected < count => {
                // The tunnel as it runs (its name comes from the identity).
                let id = draft.network.sites.get(selected).map(|s| s.id);
                let port = id
                    .and_then(|id| self.running_entry(id).or_else(|| draft.network.site(id)))
                    .map(|s| tunnel_name(self.tag(), s))
                    .unwrap_or_default();
                let state = self
                    .status
                    .as_ref()
                    .and_then(|s| s.peers.iter().find(|peer| peer.port == port))
                    .map(|peer| peer.port_state);
                match state {
                    Some(state) => self.ask_unblock(Some((port, state))),
                    None => self.say(MessageKind::Info, "There is no tunnel to this site."),
                }
            }
            _ => {}
        }
    }

    fn on_vlans_key(&mut self, key: &KeyEvent) {
        if key.code == KeyCode::Char('t') {
            self.vlans_tunnels = !self.vlans_tunnels;
            self.clamp_selection();
            return;
        }
        if self.vlans_tunnels && !matches!(key.code, KeyCode::Char('v' | 'o')) {
            self.on_tunnels_key(key);
            return;
        }
        let selected_map_site = self
            .draft
            .as_ref()
            .and_then(|d| d.network.maps.get(self.maps_selected))
            .map(|m| m.site);
        let edits = matches!(
            key.code,
            KeyCode::Enter | KeyCode::Char('e' | 'd') | KeyCode::Delete
        );
        if edits && self.draft.is_none() {
            self.not_configured();
            return;
        }
        if edits && !self.visible_maps().contains(&self.maps_selected) {
            self.say(
                MessageKind::Info,
                "Nothing selected: no mapping is shown (n adds one, / changes the search).",
            );
            return;
        }
        if edits
            && let Some(site) = selected_map_site
            && !self.may_change(site)
        {
            return;
        }
        let Some(draft) = &self.draft else {
            self.not_configured();
            return;
        };
        let selected = self.maps_selected;
        let count = draft.network.maps.len();
        let shown = self.visible_maps();
        let row = shown
            .iter()
            .position(|i| *i == selected)
            .unwrap_or_default();
        if let Some(n) = nav(key.code, row, shown.len(), self.scrolls.maps.page()) {
            self.maps_selected = shown.get(n).copied().unwrap_or(selected);
            return;
        }
        let Some(draft) = &self.draft else {
            return;
        };
        let network = &draft.network;
        let client = |s: SiteId| {
            network
                .site(s)
                .is_some_and(|s| !wanderlan_core::topology::is_server(s))
        };
        match key.code {
            KeyCode::Char('/') => self.maps_filter.start(),
            KeyCode::Char('f') => self.next_maps_tunnel(),
            KeyCode::Char('v') => {
                if self.may_change_network_vlans()
                    && let Some(draft) = &self.draft
                {
                    self.modal = Some(Modal::Form(Form::vlans(draft)));
                }
            }
            KeyCode::Char('o') => {
                // Its own VLANs: always this site's own business.
                let me = draft.local.self_id;
                match draft.network.sites.iter().position(|s| Some(s.id) == me) {
                    Some(i) => self.modal = Some(Modal::Form(Form::own_vlans(draft, i))),
                    None => self.not_configured(),
                }
            }
            KeyCode::Char('n') => {
                // In the tunnel shown (else this site's, if a client).
                let hint = self.maps_tunnel().filter(|s| client(*s));
                let mut form = Form::map(draft, None, hint);
                // Only the tunnels of clients (a server has the VLANs of
                // the network), and only those this site may change.
                let draft = draft.clone();
                if form.limit_sites("site", |s| client(s) && self.may_change_quietly(s), &draft) {
                    self.modal = Some(Modal::Form(form));
                } else {
                    self.say(
                        MessageKind::Error,
                        "There is no tunnel whose mappings this site may change (mappings are on the trunk of a client).",
                    );
                }
            }
            KeyCode::Enter | KeyCode::Char('e')
                if selected < count && selected_map_site.is_some_and(|s| !client(s)) =>
            {
                if let Some(site) = selected_map_site {
                    let text = if network.site(site).is_some() {
                        format!(
                            "{} is a server: its mapping still works but cannot be changed; d removes it.",
                            network.label(site)
                        )
                    } else {
                        format!(
                            "Site {} does not exist (any more): d removes its mapping.",
                            network.label(site)
                        )
                    };
                    self.say(MessageKind::Info, text);
                }
            }
            KeyCode::Enter | KeyCode::Char('e') if selected < count => {
                let mut form = Form::map(draft, Some(selected), None);
                // Moved only to a tunnel this site may change (as with `n`).
                let draft = draft.clone();
                form.limit_sites(
                    "site",
                    |s| Some(s) == selected_map_site || (client(s) && self.may_change_quietly(s)),
                    &draft,
                );
                self.modal = Some(Modal::Form(form));
            }
            KeyCode::Char('d') | KeyCode::Delete if selected < count => {
                if let Some(map) = draft.network.maps.get(selected) {
                    self.modal = Some(Modal::Ask(Ask {
                        title: "Delete VLAN mapping".into(),
                        text: format!(
                            "Remove the mapping of {}: source VLAN {} = mapped VLAN {} on its trunk?",
                            draft.network.label(map.site),
                            map.shared,
                            map.local
                        ),
                        action: AskAction::DeleteMap(map.clone()),
                    }));
                }
            }
            _ => {}
        }
    }

    /// The breakouts of the view (site and VLAN), in its order: those
    /// passing the search and the tunnel filter.
    pub fn breakout_rows(&self) -> Vec<(SiteId, u16)> {
        entries(&self.breakout_list())
    }

    /// The rows of the breakout view: grouped by tunnel, by VLAN inside a
    /// group; those passing the search and the tunnel filter.
    pub fn breakout_list(&self) -> Vec<Grouped<(SiteId, u16)>> {
        self.breakout_list_of(self.breakouts_tunnel())
    }

    fn breakout_list_of(&self, tunnel: Option<SiteId>) -> Vec<Grouped<(SiteId, u16)>> {
        let Some(d) = &self.draft else {
            return Vec::new();
        };
        let network = &d.network;
        // Only what is configured (live fields would make the rows jump
        // with every status).
        let found: Vec<(SiteId, (SiteId, u16))> = network
            .sites
            .iter()
            .flat_map(|s| s.breakout.iter().map(move |(vid, b)| (s, *vid, b)))
            .filter(|(site, vid, b)| {
                let server = site.uplink.map_or_else(String::new, |up| network.label(up));
                let mut fields = vec![
                    format::tunnel(network, site.id),
                    network.label(site.id),
                    server,
                    format::vlan_id(*vid),
                    b.uplink.clone().unwrap_or_else(|| "auto".into()),
                ];
                fields.extend(b.except.iter().map(ToString::to_string));
                let fields: Vec<&str> = fields.iter().map(String::as_str).collect();
                self.breakouts_filter.matches(&fields)
            })
            .map(|(site, vid, _)| (site.id, (site.id, vid)))
            .collect();
        group_rows(network, &found, tunnel)
    }

    /// The tunnels of grouped rows `f` goes through: those of sites that
    /// are there (a group of a missing site cannot be filtered by).
    fn tunnels_of<T>(&self, rows: &[Grouped<T>]) -> Vec<SiteId> {
        heads(rows)
            .into_iter()
            .filter(|s| self.has_site(*s))
            .collect()
    }

    /// `f` in the VLAN mappings: the next tunnel filter.
    fn next_maps_tunnel(&mut self) {
        let tunnels = self.tunnels_of(&self.map_rows_of(None));
        self.maps_tunnel = next_tunnel(&tunnels, self.maps_tunnel());
        self.clamp_selection();
    }

    /// `f` in the breakouts: the next tunnel filter.
    fn next_breakouts_tunnel(&mut self) {
        let tunnels = self.tunnels_of(&self.breakout_list_of(None));
        let next = next_tunnel(&tunnels, self.breakouts_tunnel());
        // The same breakout stays selected where it is still shown.
        let before = self.breakout_rows().get(self.breakouts_selected).copied();
        self.breakouts_tunnel = next;
        self.breakouts_selected = before
            .and_then(|b| self.breakout_rows().iter().position(|x| *x == b))
            .unwrap_or(0);
        self.clamp_selection();
    }

    /// Keys of the breakout view.
    fn on_breakout_key(&mut self, key: &KeyEvent) {
        let rows = self.breakout_rows();
        if let Some(n) = nav(
            key.code,
            self.breakouts_selected,
            rows.len(),
            self.scrolls.breakouts.page(),
        ) {
            self.breakouts_selected = n;
            return;
        }
        let selected = rows.get(self.breakouts_selected).cloned();
        let edits = matches!(
            key.code,
            KeyCode::Enter | KeyCode::Char('e' | 'd') | KeyCode::Delete
        );
        if edits && selected.is_none() {
            self.say(MessageKind::Info, "No VLAN breaks out yet: n chooses one.");
            return;
        }
        if edits
            && let Some((site, _)) = selected
            && !self.may_change(site)
        {
            return;
        }
        let Some(draft) = &self.draft else {
            self.not_configured();
            return;
        };
        let is_server = |id: SiteId| {
            draft
                .network
                .site(id)
                .is_some_and(wanderlan_core::topology::is_server)
        };
        match key.code {
            KeyCode::Char('/') => self.breakouts_filter.start(),
            KeyCode::Char('f') => self.next_breakouts_tunnel(),
            KeyCode::Char('n') => {
                // In the tunnel shown, or that of the selected breakout.
                let site = self
                    .breakouts_tunnel()
                    .or(selected.map(|(s, _)| s))
                    .or(draft.local.self_id);
                if let Some(draft) = self.draft.clone() {
                    let mut form = Form::breakout(&draft, None, site);
                    // Only clients (a server is where the gateways are),
                    // and only those this site may change.
                    let client = |s: SiteId| {
                        draft
                            .network
                            .site(s)
                            .is_some_and(|s| !wanderlan_core::topology::is_server(s))
                    };
                    if form.limit_sites("site", |s| client(s) && self.may_change_quietly(s), &draft)
                    {
                        self.modal = Some(Modal::Form(form));
                    } else {
                        self.say(
                            MessageKind::Error,
                            "Only clients break out, and there is no client whose breakouts this site may change.",
                        );
                    }
                }
            }
            KeyCode::Enter | KeyCode::Char('e') if selected.is_some_and(|(s, _)| is_server(s)) => {
                if let Some((site, _)) = &selected {
                    let text = format!(
                        "{} is a server: its breakout is ignored (its devices use their gateway); d removes it.",
                        draft.network.label(*site)
                    );
                    self.say(MessageKind::Info, text);
                }
            }
            KeyCode::Enter | KeyCode::Char('e') => {
                if let Some(selected) = selected {
                    self.edit_breakout(selected);
                }
            }
            KeyCode::Char('p') => self.open_upnp_ports(selected),
            KeyCode::Char('d') | KeyCode::Delete => {
                if let Some((site, vid)) = selected {
                    let name = draft.network.label(site);
                    self.modal = Some(Modal::Ask(Ask {
                        title: "Remove breakout".into(),
                        text: format!(
                            "VLAN {vid} of {name} goes through the tunnel again, also to the internet?"
                        ),
                        action: AskAction::DeleteBreakout(site, vid),
                    }));
                }
            }
            _ => {}
        }
    }

    /// Keys of the tunnel table in the VLAN view.
    fn on_tunnels_key(&mut self, key: &KeyEvent) {
        let Some(draft) = &self.draft else {
            self.not_configured();
            return;
        };
        // Also when the search matches nothing.
        if key.code == KeyCode::Char('/') {
            self.tunnels_filter.start();
            return;
        }
        let rows = self.visible_tunnels();
        let count = rows.len();
        let selected = self.tunnels_selected.min(count.saturating_sub(1));
        let Some(row) = rows.into_iter().nth(selected) else {
            return;
        };
        let [a_id, b_id] = row.sites;
        let (a, b) = (draft.network.label(a_id), draft.network.label(b_id));
        if let Some(n) = nav(key.code, selected, count, self.scrolls.tunnels.page()) {
            self.tunnels_selected = n;
            return;
        }
        match key.code {
            KeyCode::Enter | KeyCode::Char('e') => {
                if row.servers.is_none() {
                    self.say(
                        MessageKind::Info,
                        format!("{a} and {b} have no tunnel with each other; d removes the entry."),
                    );
                } else if self.may_change_tunnel(a_id, b_id)
                    && let Some(draft) = &self.draft
                {
                    self.modal = Some(Modal::Form(Form::tunnel_vlans(draft, a_id, b_id)));
                }
            }
            KeyCode::Char('d') | KeyCode::Delete => {
                if row.limit.is_none() {
                    self.say(
                        MessageKind::Info,
                        format!("The tunnel {a} – {b} has no limit of its own."),
                    );
                } else if self.may_change_tunnel(a_id, b_id)
                    && let Some(draft) = &mut self.draft
                {
                    draft.network.set_tunnel_limit(a_id, b_id, None);
                    draft.revalidate();
                    self.clamp_selection();
                    self.say(
                        MessageKind::Info,
                        format!(
                            "The tunnel {a} – {b} carries all VLANs both sites have again (in the draft)."
                        ),
                    );
                }
            }
            _ => {}
        }
    }

    fn on_log_key(&mut self, key: &KeyEvent) {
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

/// Text of the countdown banner, if a change waits for confirmation.
pub fn banner_text(pending: &PendingChange, needs_esc: bool) -> String {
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
    format!(
        " {what}: rollback in {} s  |  {keys} ",
        pending.remaining_secs
    )
}

#[cfg(test)]
mod tests;
