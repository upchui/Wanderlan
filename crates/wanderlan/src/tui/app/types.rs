//! The types of the app: the views, the windows, the messages, the input
//! and output of [`App::update`].

use std::time::Duration;

use crossterm::event::{KeyCode, KeyEvent, MouseEvent};
use wanderlan_core::api::{
    ApiError, Applied, ConfigTexts, Confirmed, Event, Interface, Invitation, Joined, MacEntry,
    Request, ResetReport, Status, VlanTraffic,
};
use wanderlan_core::config::{Diagnostic, has_errors};
use wanderlan_core::identity::SiteId;

#[cfg(doc)]
use super::App;
use crate::client::ClientError;
use crate::service::Diagnosis;
use crate::tui::diff::DiffLine;
use crate::tui::form::{BoxPlace, Form};
use crate::tui::ports::PortPicker;
use crate::tui::ui::list;
use crate::tui::uplinks::UplinkPicker;

/// The views, reachable with the digit keys 1-9.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum View {
    /// Sites and live peer status.
    Overview,
    /// Sites, network and local settings.
    Sites,
    /// Shared VLANs and mappings.
    Vlans,
    /// The local internet breakouts of the sites, per VLAN.
    Breakout,
    /// NAT: the port forwards of the clients.
    Nat,
    /// Learned MAC addresses.
    Macs,
    /// Event log.
    Log,
    /// All settings of the network and of this host.
    Settings,
    /// Setup wizard.
    Setup,
}

impl View {
    /// All views in tab order: by task, what is changed most first, the
    /// setup last.
    pub const ALL: [Self; 9] = [
        Self::Overview,
        Self::Sites,
        Self::Vlans,
        Self::Breakout,
        Self::Nat,
        Self::Macs,
        Self::Log,
        Self::Settings,
        Self::Setup,
    ];

    /// Tab title.
    pub fn title(self) -> &'static str {
        match self {
            Self::Overview => "Overview",
            Self::Sites => "Sites",
            Self::Vlans => "VLANs",
            Self::Breakout => "Breakout",
            Self::Nat => "NAT",
            Self::Macs => "MACs",
            Self::Log => "Log",
            Self::Settings => "Settings",
            Self::Setup => "Setup",
        }
    }

    /// Position in [`View::ALL`].
    pub fn index(self) -> usize {
        Self::ALL
            .iter()
            .position(|v| *v == self)
            .unwrap_or_default()
    }

    /// The key that shows it, its number in the tab bar (`1`-`9`).
    pub fn key(self) -> char {
        char::from_digit(u32::try_from(self.index() + 1).unwrap_or_default(), 10).unwrap_or('?')
    }

    pub(super) fn offset(self, by: isize) -> Self {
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
/// them where it fits; where the tabs do not fit as they are, without the
/// space after each.
pub fn tab_layout(width: u16) -> (Option<&'static str>, Vec<Tab>) {
    let labels_with = |after: &str| -> Vec<(View, String)> {
        View::ALL
            .iter()
            .map(|&view| (view, format!(" {} {}{after}", view.key(), view.title())))
            .collect()
    };
    let mut labels = labels_with(" ");
    if labels.iter().map(|(_, l)| l.len()).sum::<usize>() > usize::from(width) {
        labels = labels_with("");
    }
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
        /// The daemon answered and refused the connection (it takes no
        /// more).
        refused: bool,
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
    pub(super) ttl: u32,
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
    /// Remove a port forward of a site from the draft (by its content).
    DeleteForward(SiteId, wanderlan_core::config::Forward),
    /// Re-enable a port blocked by the loop guard.
    Unblock(String),
    /// Let every tunnel this site may change run through WireGuard
    /// (`true`) or in the clear, in the draft.
    EncryptAll(bool),
    /// Take a site added by hand online with the identity its box offers
    /// (at once, see `App::confirm_identity`).
    ConfirmIdentity {
        /// The site (its placeholder).
        site: SiteId,
        /// The identity.
        key: SiteId,
    },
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
    /// Remove an address of this box in a VLAN, at once (then back to the
    /// list).
    DeleteBoxInterface(BoxPlace),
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
            Self::DeleteSite(_) | Self::DeleteMap(_) | Self::Unblock(_) | Self::EncryptAll(_)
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
    /// What it changes in a few words ("the draft (2 changes)", "Commit
    /// timeout 2m"): the banner and the title name it once applied.
    pub label: String,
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

    pub(super) fn scroll_key(&mut self, code: KeyCode) -> bool {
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
    /// What the firewalls must let in: this box, then every other site.
    Firewall {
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
        /// First line of its facts shown.
        scroll: u16,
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
    /// The addresses of this box itself in VLANs (the box interfaces).
    BoxInterfaces {
        /// The chosen one (`None`, or one that is gone: the first row).
        at: Option<BoxPlace>,
    },
    /// What a kept revision of the network changed (from the log, `h`).
    Change {
        /// The revision.
        revision: u64,
        /// The diff; `None` until it came.
        lines: Option<Vec<crate::tui::diff::DiffLine>>,
        /// First visible line.
        scroll: u16,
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
pub(super) const VLAN_HISTORY_MAX: usize = 1800;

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
    Speedtest(Box<wanderlan_core::api::SpeedtestResult>),
    /// Answer to `upnp_close`.
    UpnpClosed(wanderlan_core::api::UpnpClosed),
    /// Answer to `changes`.
    Changes(Vec<wanderlan_core::api::ChangeEntry>),
    /// Answer to `change_diff`.
    ChangeDiff(wanderlan_core::api::RevisionDiff),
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
    /// Text pasted into the terminal (bracketed paste).
    Paste(String),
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
pub(super) struct InFlight {
    pub(super) status: Option<u64>,
    // The tick a request was sent at; after REQUEST_TIMEOUT_TICKS without
    // an answer it may be sent again.
    pub(super) config: Option<u64>,
    pub(super) macs: Option<u64>,
    pub(super) interfaces: Option<u64>,
    pub(super) vlans: Option<u64>,
    pub(super) history: Option<u64>,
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
    /// The port forwards (NAT).
    pub forwards: list::Scroll,
    /// The ports of a breakout (UPnP).
    pub upnp_ports: list::Scroll,
    /// The box interfaces.
    pub box_interfaces: list::Scroll,
    /// The changes of the network (in the log).
    pub changes: list::Scroll,
    /// Largest scroll offset of the help screen at its last size.
    pub help_max: std::cell::Cell<u16>,
    /// Largest scroll offset of the measurement window at its last size.
    pub measure_max: std::cell::Cell<u16>,
    /// Largest scroll offset of the facts in the peer details at their last
    /// size.
    pub peer_max: std::cell::Cell<u16>,
    /// Largest scroll offset of the site details at their last size.
    pub site_max: std::cell::Cell<u16>,
    /// Largest scroll offset of the firewall window at its last size.
    pub firewall_max: std::cell::Cell<u16>,
    /// Keys of the help bar as drawn: first and last column, label.
    pub bar: std::cell::RefCell<Vec<(u16, u16, &'static str)>>,
    /// Screen row of the help bar.
    pub bar_row: std::cell::Cell<u16>,
    /// Width of the tab bar as drawn.
    pub tabs_width: std::cell::Cell<u16>,
}
