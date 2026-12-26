//! API between the TUI/CLI and the daemon.
//!
//! Transport: Unix socket `/run/wanderlan/wanderlan.sock`, one JSON object
//! per line in both directions. A request is `{"id":1,"method":"status"}`
//! (plus `"params":{...}` for methods with parameters); the daemon answers
//! with `{"id":1,"result":...}` or `{"id":1,"error":{...}}`. After a
//! `subscribe` request the daemon also sends `{"event":{...}}` lines on that
//! connection.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::config::{Changes, Diagnostic};

/// Default socket path.
pub const SOCKET_PATH: &str = "/run/wanderlan/wanderlan.sock";
/// Environment variable that overrides the socket path.
pub const SOCKET_ENV: &str = "WANDERLAN_SOCKET";

/// Returns the socket path, honouring [`SOCKET_ENV`].
pub fn socket_path() -> std::path::PathBuf {
    std::env::var_os(SOCKET_ENV).map_or_else(|| SOCKET_PATH.into(), Into::into)
}

/// A request with its id.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RequestEnvelope {
    /// Echoed in the response.
    pub id: u64,
    /// The network of the box the request is for; `None`: the default
    /// network ([`DEFAULT_NETWORK`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    /// The request.
    #[serde(flatten)]
    pub request: Request,
}

/// Requests understood by the daemon.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "method", content = "params", rename_all = "snake_case")]
pub enum Request {
    /// Current status → [`Status`].
    Status,
    /// Event history, then live events on this connection → [`Vec<Event>`].
    Subscribe,
    /// Running configuration → [`ConfigTexts`].
    GetConfig,
    /// Validates a configuration without applying it → [`Validation`].
    Validate(ValidateParams),
    /// Applies a configuration; it must be confirmed in time → [`Applied`].
    Apply(ApplyParams),
    /// Applies the files in `/etc/wanderlan` as they are → [`Applied`].
    ApplyFiles(ApplyFilesParams),
    /// Makes the pending change permanent → [`Confirmed`].
    Confirm,
    /// Reverts the pending change → [`Done`].
    Rollback,
    /// Network interfaces of the host (setup wizard) → [`Vec<Interface>`].
    Interfaces,
    /// Learned MAC addresses → [`Vec<MacEntry>`].
    MacTable,
    /// Traffic per VLAN and bridge port, of one VLAN or one peer →
    /// [`VlanTraffic`].
    VlanTraffic(VlanTrafficParams),
    /// The traffic of the tunnels and trunk ports and the round trips of
    /// the last hour, newer than `since_ms` → [`History`].
    History(HistoryParams),
    /// Re-enables a port shut down by the loop guard → [`Done`].
    Unblock(UnblockParams),
    /// Measures the path MTU to all peers again → [`Done`].
    ProbeNow,
    /// Looks at what limits the throughput of this box, for a few seconds
    /// → [`Perf`].
    Perf(PerfParams),
    /// Measures the throughput to a peer: the transport and the tunnel, in
    /// both directions → [`SpeedtestResult`].
    Speedtest(SpeedtestParams),
    /// Measures with a peer whether spreading the receive work over the
    /// cores (RPS) helps, and keeps the better setting on both → [`Tune`].
    Tune(TuneParams),
    /// Creates an invitation for a new site with rules for it →
    /// [`Invitation`].
    Invite(SiteRules),
    /// Lists the open invitations of this site → [`Vec<Invitation>`].
    Invites,
    /// [`Self::Invites`] with the public addresses of this site, which it
    /// asks two services on the internet for (at most two seconds, not
    /// again within a minute). For who shows an invitation →
    /// [`Vec<Invitation>`].
    InvitesPublic,
    /// Deletes an open invitation → [`Done`].
    DeleteInvite(InviteParams),
    /// Joins an existing network with an invitation (unconfigured sites
    /// only) → [`Joined`].
    Join(JoinParams),
    /// Removes the bridge, the tunnels, all rules, the configuration and the
    /// invitations: the site is unconfigured again → [`ResetReport`].
    Reset,
    /// The networks of the box (for every request the same, whatever
    /// network it names) → [`Vec<NetworkInfo>`].
    Networks,
    /// Adds a network to the box, unconfigured → [`NetworkInfo`].
    AddNetwork(NetworkParams),
    /// Resets a network and removes it from the box (not the default
    /// network) → [`ResetReport`].
    RemoveNetwork(NetworkParams),
    /// Closes ports a device opened at a breakout of this site (UPnP,
    /// NAT-PMP) → [`UpnpClosed`].
    UpnpClose(UpnpCloseParams),
    /// A box interface asks the DHCP server or router of its VLAN for its
    /// address now → [`Done`].
    RenewBoxInterface(BoxInterfaceParams),
    /// The breakouts with the breakout check on this box forget their
    /// verdicts: the next connections are tested again →
    /// [`BreakoutForgotten`].
    BreakoutForget(BreakoutForgetParams),
    /// The confirmed revisions of the network this site keeps, the newest
    /// first → [`Vec<ChangeEntry>`].
    Changes,
    /// What a kept revision changed against the one kept before it →
    /// [`RevisionDiff`].
    ChangeDiff(RevisionParams),
    /// The network of a kept revision as text, with the signatures it had
    /// (header lines) → [`KeptRevision`].
    RevisionText(RevisionParams),
    /// The files of this network for a backup (a configured network only):
    /// the identity of this box in it, the confirmed configuration, the
    /// signatures, the invitations and what was measured → [`NetworkBackup`].
    /// In clear (the command line encrypts it), so for root only: the key
    /// of this box is a file only root reads; a member of the group
    /// `wanderlan` is refused.
    Backup,
    /// Writes the files of a backup into this network (an unconfigured one
    /// only) and starts it with them, as after a restart → [`Restored`].
    /// For root only, like [`Self::Backup`].
    Restore(RestoreParams),
}

/// Parameters of [`Request::ChangeDiff`] and [`Request::RevisionText`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevisionParams {
    /// The revision of the network.
    pub revision: u64,
}

/// How a revision of the network came to this site.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    /// Made here: by a user (TUI/CLI), or by the daemon itself (its
    /// identity claimed, signatures counted on).
    Local,
    /// Taken over from a peer.
    Sync,
    /// A new site joined with an invitation of this site.
    Join,
    /// The files in the configuration directory, edited by hand.
    Files,
}

/// A confirmed revision of the network, as this site keeps it (see
/// [`Request::Changes`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeEntry {
    /// The revision.
    pub revision: u64,
    /// When this site confirmed it (ms since the Unix epoch).
    pub time_ms: u64,
    /// How it came.
    pub source: ChangeKind,
    /// The peer it came through (a sync), or the site that joined.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
    /// The sites that signed its changes (the signatures numbered with
    /// the revision).
    #[serde(default)]
    pub signers: Vec<String>,
    /// The Unix user who made it (a change made here over the API; kept on
    /// this box only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// Lines of `network.toml` added against the revision kept before it.
    pub added: usize,
    /// Lines removed.
    pub removed: usize,
    /// The fingerprint of the network.
    pub fingerprint: String,
}

impl ChangeEntry {
    /// How it came, in words: `here by alex`, `via hq`, `lab joined`,
    /// `files edited`.
    pub fn how(&self) -> String {
        match (self.source, &self.via, &self.user) {
            (ChangeKind::Local, _, Some(user)) => format!("here by {user}"),
            (ChangeKind::Local, _, None) => "here".into(),
            (ChangeKind::Sync, Some(peer), _) => format!("via {peer}"),
            (ChangeKind::Sync, None, _) => "from a peer".into(),
            (ChangeKind::Join, Some(site), _) => format!("{site} joined"),
            (ChangeKind::Join, None, _) => "a site joined".into(),
            (ChangeKind::Files, ..) => "files edited".into(),
        }
    }
}

/// Result of [`Request::ChangeDiff`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevisionDiff {
    /// The revision.
    pub revision: u64,
    /// The revision kept before it (none: it is the oldest kept, the diff
    /// shows all of it).
    pub previous: Option<u64>,
    /// Unified diff of `network.toml` (without the signatures).
    pub diff: String,
}

/// Result of [`Request::RevisionText`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeptRevision {
    /// The revision.
    pub revision: u64,
    /// `network.toml` of that revision, its signatures as header lines.
    pub network: String,
}

impl Request {
    /// The name of the method on the socket (`"method"` of the request), as
    /// `docs/api.md` describes it.
    pub fn method(&self) -> &'static str {
        match self {
            Self::Status => "status",
            Self::Subscribe => "subscribe",
            Self::GetConfig => "get_config",
            Self::Validate(_) => "validate",
            Self::Apply(_) => "apply",
            Self::ApplyFiles(_) => "apply_files",
            Self::Confirm => "confirm",
            Self::Rollback => "rollback",
            Self::Interfaces => "interfaces",
            Self::MacTable => "mac_table",
            Self::VlanTraffic(_) => "vlan_traffic",
            Self::History(_) => "history",
            Self::Unblock(_) => "unblock",
            Self::ProbeNow => "probe_now",
            Self::Perf(_) => "perf",
            Self::Speedtest(_) => "speedtest",
            Self::Tune(_) => "tune",
            Self::Invite(_) => "invite",
            Self::Invites => "invites",
            Self::InvitesPublic => "invites_public",
            Self::DeleteInvite(_) => "delete_invite",
            Self::Join(_) => "join",
            Self::Reset => "reset",
            Self::Networks => "networks",
            Self::AddNetwork(_) => "add_network",
            Self::RemoveNetwork(_) => "remove_network",
            Self::UpnpClose(_) => "upnp_close",
            Self::RenewBoxInterface(_) => "renew_box_interface",
            Self::BreakoutForget(_) => "breakout_forget",
            Self::Changes => "changes",
            Self::ChangeDiff(_) => "change_diff",
            Self::RevisionText(_) => "revision_text",
            Self::Backup => "backup",
            Self::Restore(_) => "restore",
        }
    }
}

/// Parameters of [`Request::VlanTraffic`]: what to report (with neither,
/// every VLAN on every port: thousands of entries with all VLANs).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VlanTrafficParams {
    /// Only this VLAN (of the network), on every port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vid: Option<u16>,
    /// Only the VLANs on the tunnel to this peer (its name as
    /// [`VlanPortTraffic::peer`] has it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer: Option<String>,
}

/// Parameters of [`Request::UpnpClose`]: one port, or every port of a
/// device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpnpCloseParams {
    /// The router end of the breakout ([`BreakoutStatus::router`]).
    pub router: String,
    /// The port outside.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<(crate::upnp::Proto, u16)>,
    /// Every port of this device (its address).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
}

/// Parameters of [`Request::RenewBoxInterface`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoxInterfaceParams {
    /// The name of the interface
    /// ([`crate::boxif::status::BoxInterfaceStatus::name`]).
    pub name: String,
}

/// Parameters of [`Request::BreakoutForget`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BreakoutForgetParams {
    /// The VLANs (in the network) whose breakouts forget their verdicts;
    /// empty: all.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub vlans: BTreeSet<u16>,
    /// End their running connections too: what the devices open anew is
    /// tested.
    #[serde(default)]
    pub cut: bool,
}

/// Answer to [`Request::BreakoutForget`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BreakoutForgotten {
    /// The VLANs of the breakouts with the check that forgot.
    pub vlans: BTreeSet<u16>,
    /// The connections that were ended.
    pub cut: u64,
}

/// Parameters of [`Request::AddNetwork`] and [`Request::RemoveNetwork`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkParams {
    /// The name of the network.
    pub name: String,
}

/// One network of the box.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkInfo {
    /// Its name ([`DEFAULT_NETWORK`] for the one in `/etc/wanderlan`).
    pub name: String,
    /// Its tag in interface names.
    pub tag: char,
    /// The name of this box's site in it, once it is configured.
    pub site: Option<String>,
}

/// A configuration given as TOML texts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigInput {
    /// Contents of `network.toml`.
    #[serde(alias = "mesh")]
    pub network: String,
    /// Contents of `local.toml`.
    pub local: String,
}

/// Parameters of [`Request::Validate`]: a dry run of [`Request::Apply`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidateParams {
    /// The configuration to check.
    #[serde(flatten)]
    pub config: ConfigInput,
    /// Revision the change is based on, as for [`ApplyParams`]: the dry
    /// run is refused where the change would be.
    #[serde(default)]
    pub base_revision: Option<u64>,
    /// The identity a user confirms with the change, as for
    /// [`ApplyParams`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<SiteIdentity>,
}

/// The identity of the box of a site added by hand, confirmed by a user
/// (`wanderlan online <site> --identity <key>`): the daemon takes the
/// network and the tunnels of that site only from the box that holds it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteIdentity {
    /// The site (its name: no box has joined as it yet).
    pub site: String,
    /// The identity ([`crate::identity::SiteId`] as text).
    pub identity: String,
}

/// Parameters of [`Request::Apply`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyParams {
    /// The new configuration.
    #[serde(flatten)]
    pub config: ConfigInput,
    /// Revision the change is based on; the daemon refuses the change if
    /// this site has a newer revision. A newer network of a peer is fetched
    /// first, and the change goes onto it (refused where both changed the
    /// same part, or where it does not come in time).
    #[serde(default)]
    pub base_revision: Option<u64>,
    /// Confirmation timeout in seconds; defaults to `commit_timeout`.
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    /// The identity of the box of a site added by hand that a user
    /// confirms with the change; none: none. A daemon before 1.5.2 ignores
    /// it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<SiteIdentity>,
}

/// Parameters of [`Request::ApplyFiles`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyFilesParams {
    /// Confirmation timeout in seconds; defaults to `commit_timeout`.
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

/// Parameters of [`Request::Unblock`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnblockParams {
    /// Tunnel interface, e.g. `vx-haus2`.
    pub port: String,
}

/// Rules for the site that joins with an invitation; everything is
/// optional.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteRules {
    /// Name of the new site; without it, the host name of the joining site.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// VLANs of the new site, e.g. `native,10-50`; without them, the
    /// network's VLANs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vlans: Option<String>,
    /// Source VLAN that takes the untagged traffic of the new site.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native: Option<u16>,
    /// Mappings: VLAN at the new site (`local`, the mapped VLAN) → VLAN of the
    /// network (`shared`, the source VLAN).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub translations: Vec<Translation>,
    /// Who changes the tunnel of the new site to the inviting site later;
    /// none: only the inviting site (its server).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changes: Option<Changes>,
    /// Invitations of earlier versions: the new site may change itself too
    /// (both). Kept as read, so that saving the invitations again (or the
    /// list over the API) does not drop it; new ones use `changes`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_self: bool,
    /// The tunnel of the new site to the inviting site runs in the clear;
    /// without it through WireGuard (invitations of earlier versions too:
    /// a new tunnel is encrypted).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub plain: bool,
    /// How long the invitation is valid, in seconds (asked for with the
    /// rules, kept with the invitation); 0: until it is used or deleted;
    /// none: [`INVITE_VALID_SECS`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_secs: Option<u64>,
}

/// How long an invitation is valid unless asked otherwise: a day.
pub const INVITE_VALID_SECS: u64 = 24 * 60 * 60;

/// A duration in words, to the minute: `90 min`, `23 h 10 min`, `7 d`.
pub fn duration_words(secs: u64) -> String {
    let (d, h, m) = (secs / 86_400, secs % 86_400 / 3600, secs % 3600 / 60);
    let part = |n: u64, unit: &str| (n > 0).then(|| format!("{n} {unit}"));
    let parts: Vec<String> = match (d, h) {
        (0, 0) if m == 0 => return format!("{secs} s"),
        (0, 0) => vec![format!("{m} min")],
        (0, _) => [part(h, "h"), part(m, "min")]
            .into_iter()
            .flatten()
            .collect(),
        _ => [part(d, "d"), part(h, "h")].into_iter().flatten().collect(),
    };
    parts.join(" ")
}

/// The start of an invitation code, for logs: the whole code lets a box
/// join.
pub fn code_start(code: &str) -> String {
    let start: String = code.chars().take(5).collect();
    format!("{start}-…")
}

/// A VLAN translation of [`SiteRules`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Translation {
    /// VLAN ID on the trunk of the site.
    pub local: u16,
    /// VLAN ID in the shared network.
    pub shared: u16,
}

impl SiteRules {
    /// True if the invitation sets nothing (the network's defaults apply).
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// Who changes the tunnel of the new site: only its server unless the
    /// invitation says otherwise.
    pub fn changes(&self) -> Changes {
        match (self.changes, self.allow_self) {
            (Some(c), _) => c,
            (None, true) => Changes::Both,
            (None, false) => Changes::Server,
        }
    }

    /// Short description, e.g. `name site5, VLANs native,10-50, source VLAN 20 =
    /// untagged, source VLAN 30 = VLAN 130`.
    pub fn summary(&self) -> String {
        let mut parts = Vec::new();
        if let Some(n) = &self.name {
            parts.push(format!("name {n}"));
        }
        if let Some(v) = &self.vlans {
            parts.push(format!("VLANs {v}"));
        }
        if let Some(n) = self.native {
            parts.push(format!("source VLAN {n} = untagged"));
        }
        for t in &self.translations {
            parts.push(format!("source VLAN {} = VLAN {}", t.shared, t.local));
        }
        match self.changes() {
            Changes::Server => {}
            Changes::Client => parts.push("changes its tunnel itself (only the client)".into()),
            Changes::Both => parts.push("may change itself too".into()),
        }
        if self.plain {
            parts.push("its tunnel in the clear (no WireGuard)".into());
        }
        if parts.is_empty() {
            "defaults of the network".into()
        } else {
            parts.join(", ")
        }
    }
}

/// Parameters of [`Request::DeleteInvite`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteParams {
    /// The invitation code.
    pub code: String,
}

/// Without the code.
impl std::fmt::Debug for InviteParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InviteParams")
            .field("code", &"(secret)")
            .finish()
    }
}

/// Parameters of [`Request::Join`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinParams {
    /// Site that created the invitation: `<address>` or `<address>:<port>`.
    pub target: String,
    /// The invitation code.
    pub code: String,
    /// Name of this site.
    pub name: String,
    /// True if the name was not chosen by the user (the host name); the
    /// inviting site then appends `-2`, `-3`, ... if it is taken.
    #[serde(default)]
    pub name_is_default: bool,
    /// Local trunk interface.
    pub trunk: String,
}

/// Without the code.
impl std::fmt::Debug for JoinParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JoinParams")
            .field("target", &self.target)
            .field("code", &"(secret)")
            .field("name", &self.name)
            .field("name_is_default", &self.name_is_default)
            .field("trunk", &self.trunk)
            .finish()
    }
}

/// An address of this site a new one can join at.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinWay {
    /// The address.
    pub address: std::net::IpAddr,
    /// It is one of the internet, not of the LAN or VPN of this site.
    pub public: bool,
    /// The command to run on the new site.
    pub command: String,
}

/// Without the command (it has the code).
impl std::fmt::Debug for JoinWay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JoinWay")
            .field("address", &self.address)
            .field("public", &self.public)
            .field("command", &"(secret)")
            .finish()
    }
}

/// An open invitation.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Invitation {
    /// The code, e.g. `K7F3Q-9QX2M`.
    pub code: String,
    /// The command to run on the new site, with the address this site has in
    /// the network.
    pub command: String,
    /// Every address a new site can join at, at most four: the internal
    /// IPv4 and IPv6 address, then the public ones. A public one behind a
    /// router only where it is known ([`Request::InvitesPublic`]). None: an
    /// older version, or it is not known where joins are served
    /// ([`Self::commands`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ways: Vec<JoinWay>,
    /// With a public address: what the router in front must do for a new
    /// site to get through.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub router: Option<String>,
    /// For an invitation that names an existing site: that the box that
    /// joins with it takes over that site, with the role of a server where
    /// it is one. Where the address in the command is a private one and no
    /// public one is known: that a new site outside the LAN or VPN of this
    /// site joins at the public address of the router in front of it, and
    /// which ports that forwards.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Unix time the invitation was created.
    pub created_secs: u64,
    /// True while a site is joining with it (not used up yet).
    #[serde(default)]
    pub in_use: bool,
    /// Rules for the new site.
    #[serde(default)]
    pub rules: SiteRules,
    /// Unix time it expires; none: valid until it is used or deleted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_secs: Option<u64>,
}

impl Invitation {
    /// The commands for the new site, one per address: those of the LAN or
    /// VPN of this site, or those from the internet (`public`). Where no
    /// address is said, the one of the network.
    pub fn commands(&self, public: bool) -> Vec<&str> {
        if self.ways.is_empty() && !public && !self.command.is_empty() {
            return vec![&self.command];
        }
        self.ways
            .iter()
            .filter(|w| w.public == public)
            .map(|w| w.command.as_str())
            .collect()
    }
}

/// Without the code (also in the command).
impl std::fmt::Debug for Invitation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Invitation")
            .field("code", &"(secret)")
            .field("command", &"(secret)")
            .field("ways", &self.ways)
            .field("router", &self.router)
            .field("note", &self.note)
            .field("created_secs", &self.created_secs)
            .field("in_use", &self.in_use)
            .field("rules", &self.rules)
            .field("expires_secs", &self.expires_secs)
            .finish()
    }
}

/// Result of [`Request::Join`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Joined {
    /// Name this site got in the network.
    pub site: String,
    /// The site that let it join.
    pub via: String,
    /// Number of sites in the network.
    pub sites: usize,
    /// Network revision received.
    pub revision: u64,
    /// The version of wanderlan of the site that let it join (none: a
    /// version before it said one).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// What to tell at once: where this box reaches that site, if not at
    /// its address in the network (where it joined), a join at another
    /// port than its control port.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// What to say where the site that let this one join (`via`) runs another
/// version of wanderlan than this one (`theirs`, another release: see
/// [`crate::release`]; none: an older version that does not say).
pub fn join_version_warning(via: &str, theirs: Option<&str>) -> Option<String> {
    let own = crate::version_line();
    let theirs = match theirs {
        Some(v) if crate::release(v) == crate::release(own) => return None,
        Some(v) => format!("wanderlan {v}"),
        None => "an older version of wanderlan".into(),
    };
    Some(format!(
        "\"{via}\" runs {theirs}; this site runs {own}: update both to the same version"
    ))
}

/// A response with its id.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResponseEnvelope {
    /// Id of the request.
    pub id: u64,
    /// Result on success.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    /// Error otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ApiError>,
}

/// An error answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[error("{message}")]
pub struct ApiError {
    /// Human-readable message.
    pub message: String,
    /// Validation problems, if the error is about an invalid configuration.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<Diagnostic>,
    /// The daemon closes the connection after this error, which is for no
    /// request (id 0): it has no room for the connection, or a request
    /// line was too long or did not end in time.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub closed: bool,
}

impl ApiError {
    /// An error with a message only.
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            diagnostics: Vec::new(),
            closed: false,
        }
    }
}

/// A line sent by the daemon: a response or an event.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ServerMessage {
    /// An asynchronous event (after `subscribe`).
    Event {
        /// The event.
        event: Event,
    },
    /// The answer to a request.
    Response(ResponseEnvelope),
}

/// Empty result.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Done {}

/// Parameters of [`Request::Perf`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PerfParams {
    /// How long to watch (default [`PERF_SECONDS`]).
    #[serde(default)]
    pub seconds: Option<u32>,
}

/// How long `perf` watches by default.
pub const PERF_SECONDS: u32 = 3;
/// The longest `perf` watches.
pub const PERF_MAX_SECONDS: u32 = 30;

/// Result of [`Request::Perf`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Perf {
    /// How long it watched.
    pub seconds: u32,
    /// What it found, the problems first.
    pub findings: Vec<Finding>,
    /// What the network cards take over of the tunnel packets, per
    /// interface they leave by (none from an older daemon).
    #[serde(default)]
    pub offloads: Vec<Offloads>,
}

/// What the network cards take over of the tunnel packets that leave by one
/// interface (`wanderlan perf --json`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Offloads {
    /// The interface the tunnel packets leave by.
    pub interface: String,
    /// The peers whose tunnels leave by it.
    #[serde(default)]
    pub peers: Vec<String>,
    /// The driver of the network cards below it (several: separated by
    /// commas), or of a VPN (`wireguard`, `tun`, `ppp`); none for a virtual
    /// interface without a card of this box.
    #[serde(default)]
    pub driver: Option<String>,
    /// A VPN or another interface without Ethernet (WireGuard, tun, PPP):
    /// no offload of a card applies.
    #[serde(default)]
    pub l3: bool,
    /// The cards segment the tunnel packets (`tx-udp_tnl-segmentation`).
    #[serde(default)]
    pub tunnel_tso: bool,
    /// Also with an outer UDP checksum (`tx-udp_tnl-csum-segmentation`).
    #[serde(default)]
    pub tunnel_csum_tso: bool,
    /// The tunnel port is in the port tables of the cards: they check the
    /// inner checksums and spread by the inner flows. None: they have no
    /// such table, or it cannot be told.
    #[serde(default)]
    pub port_known: Option<bool>,
    /// The receive queues of the card (the fewest of several).
    #[serde(default)]
    pub rx_queues: Option<u32>,
}

/// One thing `perf` found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    /// How bad.
    pub level: FindingLevel,
    /// What it is.
    pub text: String,
    /// What helps.
    #[serde(default)]
    pub fix: Option<String>,
}

/// How bad a [`Finding`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingLevel {
    /// It costs throughput.
    Problem,
    /// It may cost throughput, or something to know.
    Hint,
    /// Fine.
    Ok,
}

/// Parameters of [`Request::Speedtest`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpeedtestParams {
    /// The peer (name or identity).
    pub site: String,
    /// Seconds per measurement (default [`SPEEDTEST_SECONDS`]).
    #[serde(default)]
    pub seconds: Option<u32>,
}

/// Seconds per measurement of a speed test by default.
pub const SPEEDTEST_SECONDS: u32 = 5;
/// The longest measurement of a speed test.
pub const SPEEDTEST_MAX_SECONDS: u32 = 10;

/// Result of [`Request::Speedtest`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Speedtest {
    /// The peer.
    pub peer: String,
    /// Where this box reaches it: its address in the network, or the one
    /// `local.toml` sets.
    pub address: String,
    /// Seconds per measurement.
    pub seconds: u32,
    /// The measured path MTU to it.
    #[serde(default)]
    pub pmtu: Option<u16>,
    /// The tunnel runs inside WireGuard (encrypted): a full frame takes
    /// more of the path ([`crate::mtu::Encap::probe_max`]).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub encrypted: bool,
    /// How this box sends into a plain tunnel: direct (a source port per
    /// inner connection) or through NAT (one flow from tunnel port to
    /// tunnel port). A client tunnel runs so both ways; between servers
    /// ([`Self::between_servers`]) the other end sends as set there.
    /// `None` for an encrypted one (one flow of WireGuard whatever the
    /// mode), and from a daemon before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<crate::config::TunnelMode>,
    /// The peer is a server as this site is: each end sets how it sends
    /// (`tunnel-mode`). Else it is this site's server.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub between_servers: bool,
    /// The UDP port of the peer for the tunnel: its WireGuard port where
    /// the tunnel is encrypted, else its tunnel port. The packets from here
    /// go to it; where the tunnel is one flow, those of the peer come from
    /// it (`None` from a daemon before).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// The measurements.
    pub runs: Vec<SpeedRun>,
}

/// The answer to [`Request::Speedtest`]: the test, and the one before with
/// the same peer (before and after a change).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpeedtestResult {
    /// The test.
    #[serde(flatten)]
    pub test: Speedtest,
    /// The test before with this peer, since the daemon started.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<PreviousSpeedtest>,
}

/// A speed test of before (see [`SpeedtestResult`]).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PreviousSpeedtest {
    /// How long ago it ended, in seconds.
    pub age_secs: u64,
    /// The test.
    pub test: Speedtest,
}

/// Parameters of [`Request::Tune`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TuneParams {
    /// The peer (name or identity).
    pub site: String,
    /// Answer as soon as it measures (with [`Done`]), not when it ends: the
    /// status shows it (the terminal UI).
    #[serde(default)]
    pub detach: bool,
}

/// Result of [`Request::Tune`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tune {
    /// The peer.
    pub peer: String,
    /// This box.
    pub here: TuneSide,
    /// The peer.
    pub there: TuneSide,
    /// The tunnel interface here, where `rps_tunnel` was measured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub here_tunnel: Option<TuneSide>,
    /// That of the peer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub there_tunnel: Option<TuneSide>,
}

/// What a calibration measured for one box.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TuneSide {
    /// The interface its tunnel packets come in by.
    pub nic: Option<String>,
    /// RPS on (none: it could not be changed there).
    pub rps: Option<bool>,
    /// What it received with RPS off (median, bit/s).
    pub off_bps: u64,
    /// What it received with RPS on (median, bit/s).
    pub on_bps: u64,
    /// Why RPS could not be changed there.
    pub why_not: Option<String>,
    /// With `rps` on: on without the cores that take the interrupts of the
    /// card (the third setting of a calibration, where the card has
    /// interrupts of its own). A field of its own, so that an older client
    /// reads it as on.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub noirq: bool,
    /// What it received with that (median, bit/s), where it was measured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub noirq_bps: Option<u64>,
}

/// One measurement of a speed test.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpeedRun {
    /// TCP between the boxes over the transport network, or frames of
    /// `frame` bytes through the tunnel.
    pub frame: Option<u16>,
    /// From this site to the peer (else back).
    pub up: bool,
    /// What arrived, in bit/s (of the frames: their size).
    pub bits_per_second: u64,
    /// Frames sent and arrived (tunnel only): the rest was lost on the way,
    /// or the sender was faster than the way.
    #[serde(default)]
    pub sent: Option<u64>,
    /// Frames that arrived (tunnel only).
    #[serde(default)]
    pub arrived: Option<u64>,
    /// Nearly all frames arrived, and they were sent slower than their pace
    /// allowed (or as fast as the sender could): the sending box set the
    /// rate, not the way (tunnel only).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub sender_limited: bool,
    /// The busiest core of the receiving box: its number and its share of
    /// network work (softirq) in percent.
    #[serde(default)]
    pub busiest_core: Option<(u32, u32)>,
    /// The congestion control of the sending box (TCP only), e.g. `bbr`;
    /// none where an older peer sent and did not tell.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub congestion: Option<String>,
    /// Why it failed.
    #[serde(default)]
    pub error: Option<String>,
}

/// Result of [`Request::Reset`]. Every step runs even if an earlier one
/// failed; afterwards the daemon checks that nothing is left.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResetReport {
    /// System changes made (interfaces, rules removed).
    pub removed: usize,
    /// What could not be undone, one sentence each; empty on success.
    pub problems: Vec<String>,
}

/// Result of [`Request::Validate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Validation {
    /// True if there are no errors.
    pub valid: bool,
    /// Errors and warnings with line numbers.
    pub diagnostics: Vec<Diagnostic>,
    /// Unified diff against the running configuration (canonical form).
    pub diff: String,
}

/// Result of [`Request::Apply`] and [`Request::ApplyFiles`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Applied {
    /// Seconds left to confirm.
    pub confirm_within_secs: u64,
    /// Unified diff against the previous configuration.
    pub diff: String,
    /// Changes made to the system, in plain language.
    pub changes: Vec<String>,
    /// Warnings from the validation.
    pub warnings: Vec<Diagnostic>,
}

/// How the daemon's warning of a trunk port that carries the box itself
/// (its addresses, its default route or the tunnel packets) begins:
/// `{TRUNK_PORT}<port>{TRUNK_CARRIES}<what>: …`. The CLI finds the port
/// by it and holds `--confirm`.
pub const TRUNK_PORT: &str = "trunk port ";
/// What follows the port in that warning (see [`TRUNK_PORT`]).
pub const TRUNK_CARRIES: &str = " carries ";

/// Result of [`Request::Confirm`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Confirmed {
    /// The network revision now in effect.
    pub revision: u64,
}

/// Result of [`Request::GetConfig`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigTexts {
    /// True if the site has a configuration.
    pub configured: bool,
    /// Running `network.toml` in canonical form (empty if none).
    #[serde(alias = "mesh")]
    pub network: String,
    /// Running `local.toml` in canonical form.
    pub local: String,
    /// Network revision.
    pub revision: u64,
    /// Network fingerprint (hex SHA-256).
    pub fingerprint: String,
}

/// Overall state of the site.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SiteState {
    /// No configuration yet (setup wizard).
    Unconfigured,
    /// Configuration applied.
    Running,
    /// The configuration could not be applied.
    Error,
}

/// Who started a pending change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum ChangeSource {
    /// A user on this site (TUI/CLI).
    Local,
    /// The configuration sync, received from a peer.
    Sync {
        /// Peer the configuration came from.
        peer: String,
    },
    /// A new site joined with an invitation of this site.
    Join {
        /// Name of the new site.
        site: String,
    },
}

/// A change waiting for confirmation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingChange {
    /// Seconds until the automatic rollback.
    pub remaining_secs: u64,
    /// Where the change came from.
    pub source: ChangeSource,
    /// For a join of this box: why the inviting site may not answer, once
    /// it did not for a while (what to forward and open).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// The first configuration of this site: a rollback leaves it
    /// unconfigured (missing from older versions).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub first: bool,
}

/// State of a tunnel port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortState {
    /// Up.
    Up,
    /// Down.
    Down,
    /// Shut down by the loop guard.
    Blocked,
    /// Not created (yet).
    Missing,
    /// Down on purpose: this site or the peer is offline (`online = false`).
    Offline,
}

/// Counters of an interface since it was created.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Traffic {
    /// Received bytes.
    pub rx_bytes: u64,
    /// Transmitted bytes.
    pub tx_bytes: u64,
    /// Received packets.
    pub rx_packets: u64,
    /// Transmitted packets.
    pub tx_packets: u64,
    /// Receive errors.
    pub rx_errors: u64,
    /// Transmit errors.
    pub tx_errors: u64,
    /// Received packets dropped.
    pub rx_dropped: u64,
    /// Packets dropped before sending.
    pub tx_dropped: u64,
}

/// Round-trip times of the control probes over the last minutes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct RttStats {
    /// Shortest round trip in milliseconds.
    pub min_ms: f64,
    /// Average round trip in milliseconds.
    pub avg_ms: f64,
    /// Longest round trip in milliseconds.
    pub max_ms: f64,
    /// Jitter: mean difference between consecutive round trips (ms).
    pub jitter_ms: f64,
    /// Probes without answer, in percent.
    pub loss_percent: f64,
    /// Probes in the window.
    pub samples: u32,
}

/// Traffic of a local port (the trunk).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortTraffic {
    /// Interface name.
    pub name: String,
    /// Receive rate in bit/s.
    pub rx_bps: u64,
    /// Transmit rate in bit/s.
    pub tx_bps: u64,
    /// Counters.
    pub traffic: Traffic,
    /// Frames the VLAN rules of its program dropped (tagged with a source
    /// VLAN the port reaches through a mapping: they would merge with it),
    /// since this daemon put the program in place. `None`: it has no such
    /// rule, or the program is of a daemon before (not known until it
    /// changes).
    #[serde(default)]
    pub mapped_drops: Option<u64>,
    /// Frames the bridge would have forwarded out of it untagged with a
    /// VLAN tag (802.1Q or 0x9100) inside, dropped (another switch would
    /// take them into that VLAN), since this daemon put its program in
    /// place. `None`: it carries no tagged VLAN beside its untagged one, or
    /// a daemon before 1.5.2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hop_drops: Option<u64>,
    /// The same with a tag of 802.1ad inside: passed, counted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hop_seen: Option<u64>,
}

impl PortTraffic {
    /// The frames dropped for the mappings, where there were any.
    pub fn mapped_drops_note(&self) -> Option<String> {
        let n = self.mapped_drops.filter(|n| *n > 0)?;
        Some(format!(
            "{n} frame{} tagged with a mapped source VLAN dropped",
            if n == 1 { "" } else { "s" }
        ))
    }

    /// The frames with a VLAN tag inside that would have left untagged,
    /// where there were any.
    pub fn hop_note(&self) -> Option<String> {
        let plural = |n: u64| if n == 1 { "" } else { "s" };
        let dropped = self.hop_drops.filter(|n| *n > 0).map(|n| {
            format!(
                "{n} frame{} with an inner VLAN tag dropped (VLAN hopping)",
                plural(n)
            )
        });
        let seen = self.hop_seen.filter(|n| *n > 0).map(|n| {
            format!(
                "{n} frame{} with an inner 802.1ad tag passed untagged",
                plural(n)
            )
        });
        let notes: Vec<String> = dropped.into_iter().chain(seen).collect();
        (!notes.is_empty()).then(|| notes.join("; "))
    }
}

/// What a measurement of the order of the packets to a peer found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrderFound {
    /// All arrive in order, also the largest the path takes.
    All,
    /// Those up to a size do ([`PeerStatus::in_order`]).
    UpTo,
    /// None do, whatever their size.
    None,
}

/// The measurement of the order of the packets to a peer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrderStatus {
    /// What the last one since the start of the daemon found, and how long
    /// ago (seconds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub found: Option<OrderFound>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub found_secs: Option<u64>,
    /// The size a running one tests now (IP packets on the path).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub testing: Option<u16>,
    /// Its probes of that size: how many were answered, how many of those
    /// came after one sent later, and how many were lost.
    #[serde(default)]
    pub answers: u32,
    #[serde(default)]
    pub late: u32,
    #[serde(default)]
    pub lost: u32,
    /// In how many seconds it goes on, after many were lost.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_secs: Option<u64>,
}

impl OrderStatus {
    /// "all arrive in order, measured 3 min ago; measuring 1500 bytes: 3 of
    /// 96 came late, 12 lost, on in 20 s".
    pub fn text(&self) -> String {
        let found = self.found.map(|found| {
            let what = match found {
                OrderFound::All => "all arrive in order",
                OrderFound::UpTo => "the larger ones arrive out of order",
                OrderFound::None => "they arrive out of order, whatever their size",
            };
            let ago = self.found_secs.map_or_else(String::new, |s| {
                format!(", measured {} ago", duration_words(s))
            });
            format!("{what}{ago}")
        });
        let testing = self.testing.map(|size| {
            let mut out = format!("measuring {size} bytes");
            if self.answers + self.lost > 0 {
                out.push_str(&format!(": {} of {} came late", self.late, self.answers));
            }
            if self.lost > 0 {
                out.push_str(&format!(", {} lost", self.lost));
            }
            if let Some(secs) = self.next_secs {
                out.push_str(&format!(", on in {}", duration_words(secs)));
            }
            out
        });
        match (found, testing) {
            (Some(found), Some(testing)) => format!("{found}; {testing}"),
            (found, testing) => found
                .or(testing)
                .unwrap_or_else(|| "not measured yet".into()),
        }
    }
}

/// Status of one direct peer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PeerStatus {
    /// Site name.
    pub name: String,
    /// Transport address: where this box reaches the peer (its address in
    /// the network, or the one `local.toml` sets for it).
    pub address: String,
    /// Its address in the network, only where this box reaches it at
    /// another one (`address`, set in `local.toml`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_address: Option<String>,
    /// Tunnel interface.
    pub port: String,
    /// Tunnel port state.
    pub port_state: PortState,
    /// VLANs carried by the tunnel (both sites take part in them).
    #[serde(default)]
    pub vlans: String,
    /// The local trunk this tunnel is bridged with.
    #[serde(default)]
    pub trunk: String,
    /// For a client of this site: why its last change was not taken over.
    #[serde(default)]
    pub refused: Option<String>,
    /// Its configuration came but cannot be applied here (changes here wait
    /// for it), or its revision is too far ahead of this one to be taken,
    /// and why.
    #[serde(default)]
    pub sync_error: Option<String>,
    /// The peer answers control probes.
    pub reachable: bool,
    /// Seconds since the last answered probe.
    pub last_reply_secs: Option<u64>,
    /// Round-trip time in milliseconds.
    pub rtt_ms: Option<f64>,
    /// Round-trip statistics over the last minutes.
    #[serde(default)]
    pub rtt_stats: Option<RttStats>,
    /// Measured path MTU.
    pub pmtu: Option<u16>,
    /// TCP MSS clamped on this port.
    pub mss: Option<u16>,
    /// Tunnel packets larger than the path, fragmented, do not reach the
    /// peer (`None`: not tested, or a full frame fits the path).
    #[serde(default)]
    pub fragments_lost: Option<bool>,
    /// The largest packets that arrive in order at the peer, where those of
    /// the path MTU do not (IP packets on the path; `None`: all do, no size
    /// does, or not measured yet, and from a daemon before 1.5.3). After a
    /// start what the run before found, until this one has measured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_order: Option<u16>,
    /// The measurement of that order (`None`: not measured, since the tunnel
    /// cuts no frames that way or its `split_size` is not `auto`; not begun
    /// yet; and from a daemon before 1.5.3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub order: Option<OrderStatus>,
    /// How large the packets are into which this box cuts what does not fit
    /// the path, where that is less than the path MTU (`split_size`; `None`
    /// from a daemon before 1.5.3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub split_size: Option<u16>,
    /// IPv4 packets larger than this (bytes) are split by this box before
    /// the tunnel, instead of the tunnel packets outside (see
    /// [`crate::sys::frag`]).
    #[serde(default)]
    pub split_above: Option<u16>,
    /// Split between the boxes: frames larger than [`Self::split_above`]
    /// (up to a full one) go whole, their tunnel packets are fragmented
    /// inside WireGuard and the peer puts them together (it says it can,
    /// see [`crate::mtu::wire::MORE_REASSEMBLES`]); only IPv4 packets
    /// larger than a full frame are split by this box.
    #[serde(default)]
    pub split_between: bool,
    /// Of those, this box cuts the tunnel packets itself and sends the rest
    /// of one in the packet of the next ([`WgPeerStatus::bundle`]).
    #[serde(default)]
    pub bundled: bool,
    /// Why this box cannot split them where it should.
    #[serde(default)]
    pub split_error: Option<String>,
    /// Frames split by this box (each once) since this daemon put the
    /// program of the tunnel in place. `None`: it splits none, or the
    /// program is of a daemon before (not known until it changes).
    #[serde(default)]
    pub split_frames: Option<u64>,
    /// IPv6 packets too large answered with a Packet Too Big, the same way.
    #[serde(default)]
    pub ptb_sent: Option<u64>,
    /// Frames sent through the detour before their split, the same way
    /// (their checksum still to be computed, or GSO packets of UDP whose
    /// segments are too large: from a VM or container on this box, see
    /// [`crate::sys::detour`]); each is split as it comes back (a GSO
    /// packet as its segments) and counted in [`Self::split_frames`] too.
    #[serde(default)]
    pub detoured: Option<u64>,
    /// Learned MAC addresses behind this port.
    pub macs: usize,
    /// Receive rate in bit/s.
    pub rx_bps: u64,
    /// Transmit rate in bit/s.
    pub tx_bps: u64,
    /// Counters of the tunnel port.
    #[serde(default)]
    pub traffic: Traffic,
    /// Network revision announced by the peer.
    pub revision: Option<u64>,
    /// Whether the peer runs the same network configuration.
    pub in_sync: Option<bool>,
    /// The short form of the peer's identity, if it has one.
    #[serde(default)]
    pub identity: Option<String>,
    /// For a peer known by its name only (added by hand): the identity its
    /// box proved in full, which this site takes only once a user confirms
    /// it (`wanderlan online <site> --identity <key>`). Missing where none
    /// was offered, and from a daemon before 1.5.2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offered_identity: Option<String>,
    /// For a tunnel with a key: whether the peer proved its identity.
    #[serde(default)]
    pub identity_state: Option<IdentityState>,
    /// The version of wanderlan the peer runs, as its probes say
    /// (`1.1.3 (c463aa1)`); empty where they say none (a version before
    /// that), `None` until a probe of it counted.
    #[serde(default)]
    pub version: Option<String>,
    /// Why the tunnel is down (while it is).
    #[serde(default)]
    pub down_reason: Option<String>,
    /// How the tunnel runs (VXLAN): through NAT or direct.
    #[serde(default)]
    pub tunnel: crate::config::TunnelMode,
    /// Why it runs so: "reached directly at …", "not reachable from
    /// outside (NAT or firewall)", …
    #[serde(default)]
    pub tunnel_reason: String,
    /// How the tunnel may run as set here (`[tunnels."<id>"] mode` in
    /// `local.toml`; an older daemon sends none: `auto`).
    #[serde(default)]
    pub tunnel_setting: crate::config::TunnelPin,
    /// The VNI of the tunnel.
    #[serde(default)]
    pub vni: Option<u32>,
    /// For a client (behind NAT): where its tunnel packets come from.
    #[serde(default)]
    pub endpoint: Option<String>,
    /// How long ago the last keepalive of the client came from there (as
    /// last read), seconds.
    #[serde(default)]
    pub endpoint_age_secs: Option<u64>,
    /// The optimization of the tunnel (whether spreading the receive work
    /// over the cores helps), the last or the running one.
    #[serde(default)]
    pub tuning: Option<TuningStatus>,
    /// The shaper of the tunnel (`shape`), where the setting is not `off`.
    #[serde(default)]
    pub shaper: Option<ShaperStatus>,
    /// What the pacer of the tunnel measures of the TCP through it, or why
    /// it measures nothing (`None`: a peer without a tunnel; a daemon
    /// before sends none).
    #[serde(default)]
    pub pacer: Option<PacerStatus>,
    /// The tunnel runs inside WireGuard (encrypted).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub encrypted: bool,
    /// Its peer in the WireGuard device, as the kernel has it (an
    /// encrypted tunnel whose peer is there).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wireguard: Option<WgPeerStatus>,
    /// The broadcasts and multicasts into the tunnel its program dropped
    /// beyond the limits (`storm`), per VLAN with any; sorted by VLAN.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub storm_drops: Vec<StormDrops>,
    /// The lane relay of the tunnel, where it is encrypted: whether it
    /// splits the devices' TCP connections, or why not (also where the
    /// relay does not run on this box: "this box: …"). A daemon before
    /// the relay sends none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<RelayStatus>,
}

/// The peer of an encrypted tunnel in the WireGuard device of its network.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WgPeerStatus {
    /// Seconds since its last handshake; `None`: none yet.
    #[serde(default)]
    pub handshake_secs: Option<u64>,
    /// Seconds since this daemon put the peer into the device (or since
    /// it started), where it knows.
    #[serde(default)]
    pub set_secs: Option<u64>,
    /// Seconds since the peer has been ready for a handshake: it answers
    /// the probes, the tunnel interface is up, both ends run the same
    /// network, no change waits here for confirmation and it does not say
    /// that it has no WireGuard. `None` while it is not (and from a daemon
    /// before).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ready_secs: Option<u64>,
    /// Where it is: set (the servers), or learned from its handshakes.
    #[serde(default)]
    pub endpoint: Option<String>,
    /// Bytes received from it through WireGuard.
    #[serde(default)]
    pub rx_bytes: u64,
    /// Bytes sent to it.
    #[serde(default)]
    pub tx_bytes: u64,
    /// This site waits for the peer to reach it (a client of this site:
    /// where it is is learned from its handshakes).
    #[serde(default)]
    pub waits: bool,
    /// The UDP port of WireGuard the handshakes go to: the peer's, or this
    /// site's own where it waits.
    #[serde(default)]
    pub port: u16,
    /// The peer says in its probes that it has no WireGuard (its kernel
    /// lacks it): its side of the tunnel stays down.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub none_there: bool,
    /// Its WireGuard lanes, where either end offers more than one
    /// ([`LanesStatus`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lanes: Option<LanesStatus>,
    /// The compression of the VXLAN packets between the WireGuard devices
    /// ([`CompressStatus`]); `None` from a daemon before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compress: Option<CompressStatus>,
    /// The bundling of the tunnel packets too large for the path
    /// ([`BundleStatus`]); `None` from a daemon before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle: Option<BundleStatus>,
}

/// The bundling between the WireGuard devices ([`crate::sys::bundle`]): the
/// rest of a tunnel packet too large for the path travels in the packet of
/// the next one. The counters are of this daemon's run, all lanes together.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleStatus {
    /// This box cuts and bundles what goes to the peer (its programs are in
    /// place, the path is smaller than a full frame's tunnel packet).
    #[serde(default)]
    pub sends: bool,
    /// The peer says it takes bundles (its answers to the probes).
    #[serde(default)]
    pub peer_takes: bool,
    /// This box tells the peer that it takes bundles.
    #[serde(default)]
    pub takes: bool,
    /// The bundling is off on this box (`WANDERLAN_BUNDLE=0`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub off: bool,
    /// Tunnel packets cut.
    #[serde(default)]
    pub frames: u64,
    /// Rests that went in the packet of the next one.
    #[serde(default)]
    pub joined: u64,
    /// Rests that went at once in a packet of their own.
    #[serde(default)]
    pub alone: u64,
    /// Rests that waited in vain: sent by the timer.
    #[serde(default)]
    pub late: u64,
    /// How long the rests of `joined` and `late` waited (µs): the mean and
    /// the longest.
    #[serde(default)]
    pub wait_mean_us: u64,
    #[serde(default)]
    pub wait_max_us: u64,
    /// Of `frames`, those cut on their own (their rests in `alone`), because
    /// another CPU was at it.
    #[serde(default)]
    pub apart: u64,
    /// Nothing is bundled to the peer for now: much is lost on the way (the
    /// line gets more than it carries), and more arrives so.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub eased: bool,
    /// Pieces whose other did not come, on the network's WireGuard devices
    /// (all their tunnels).
    #[serde(default)]
    pub lost: u64,
    /// Packets that failed to be cut on those devices, dropped.
    #[serde(default)]
    pub failed: u64,
    /// Bundles that came from the peer, and those lost on the way, by their
    /// sequence numbers (one still to come counts until it is here).
    #[serde(default)]
    pub came: u64,
    #[serde(default)]
    pub missing: u64,
    /// Of those that came: the ones after a later one, and the most packets
    /// one was behind.
    #[serde(default)]
    pub behind: u64,
    #[serde(default)]
    pub behind_most: u64,
}

impl BundleStatus {
    /// One line: "both ways; 16000 packets cut, the rest of 15000 in the
    /// next one (waited 0.1 ms, at most 1.0 ms)".
    pub fn text(&self) -> String {
        let mut out = match (self.sends, self.takes) {
            _ if self.off => "off here (WANDERLAN_BUNDLE=0)".to_string(),
            (true, true) => "both ways".to_string(),
            (true, false) => "to the peer only (this box takes none yet)".to_string(),
            (false, true) if self.peer_takes => {
                "from the peer only (every tunnel packet fits the path, or is fragmented)"
                    .to_string()
            }
            (false, true) => {
                "from the peer only (it takes none: an older version, or off there)".to_string()
            }
            (false, false) => "none (this box takes none yet)".to_string(),
        };
        if self.frames > 0 {
            let ms = |us: u64| format!("{}.{}", us / 1000, us % 1000 / 100);
            out.push_str(&format!(
                "; {} packets cut, the rest of {} in the next one",
                self.frames, self.joined
            ));
            if self.joined + self.late > 0 {
                out.push_str(&format!(
                    " (waited {} ms, at most {} ms)",
                    ms(self.wait_mean_us),
                    ms(self.wait_max_us)
                ));
            }
        }
        if self.eased {
            out.push_str("; every rest on its own for now (the line gets more than it carries, and more arrives so)");
        }
        if self.lost > 0 {
            out.push_str(&format!(
                "; {} pieces came without their other (all tunnels of the network)",
                self.lost
            ));
        }
        if self.failed > 0 {
            out.push_str(&format!(
                "; {} packets failed (dropped, all tunnels of the network)",
                self.failed
            ));
        }
        out
    }
}

/// The compression of the VXLAN packets of an encrypted tunnel between the
/// WireGuard devices ([`crate::sys::compress`]).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompressStatus {
    /// This box compresses what goes to the peer (all but TCP).
    #[serde(default)]
    pub sends: bool,
    /// The peer says it decodes (its answers to the probes).
    #[serde(default)]
    pub peer_decodes: bool,
    /// This box tells the peer that it decodes (its decoder is in place
    /// and the compression is not off here; it decodes either way where
    /// its decoder is in place).
    #[serde(default)]
    pub decodes: bool,
    /// The compression is off on this box (`WANDERLAN_COMPRESS=0`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub off: bool,
    /// Compressed packets that did not decode on the network's WireGuard
    /// devices (all their tunnels), dropped.
    #[serde(default)]
    pub undecodable: u64,
    /// Packets whose compression failed halfway on those devices, dropped.
    #[serde(default)]
    pub failed: u64,
    /// The table of the compression with the peer ([`CompressTable`]);
    /// `None` where the peer has no slot here, or from a daemon before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table: Option<CompressTable>,
}

/// The table of the compression with a peer ([`crate::sys::ctable`]): the
/// conversations (VNI, MACs, VLAN tag) of its frames by short indexes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompressTable {
    /// The table is off on this box (`WANDERLAN_COMPRESS_TABLE=0`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub off: bool,
    /// This box defines entries towards the peer (it decodes the table).
    #[serde(default)]
    pub sends: bool,
    /// The peer says it decodes the table from this box.
    #[serde(default)]
    pub peer_decodes: bool,
    /// Nothing is defined for this many seconds still (a start of the
    /// daemon that is not the first since the boot).
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub waiting_secs: u64,
    /// Entries towards the peer in use (confirmed by it), and defining.
    #[serde(default)]
    pub entries: u64,
    #[serde(default)]
    pub defining: u64,
    /// Entries of the peer's kept here.
    #[serde(default)]
    pub received: u64,
    /// Packets to the peer: short (an entry), definitions, without an
    /// entry (compressed as before).
    #[serde(default)]
    pub sent_short: u64,
    #[serde(default)]
    pub sent_defining: u64,
    #[serde(default)]
    pub sent_without: u64,
    /// Packets from the peer: short ones decoded, definitions decoded.
    #[serde(default)]
    pub received_short: u64,
    #[serde(default)]
    pub received_defining: u64,
    /// Short packets from the peer without their entry here, dropped
    /// (the peer hears of them and defines again).
    #[serde(default)]
    pub dropped: u64,
}

impl CompressTable {
    /// One line: the entries both ways, what was sent and received by
    /// them, the drops.
    pub fn text(&self) -> String {
        if self.off {
            return "off here (WANDERLAN_COMPRESS_TABLE=0)".to_string();
        }
        let mut out = if self.sends {
            format!(
                "{} entries to the peer ({} defining)",
                self.entries, self.defining
            )
        } else if self.peer_decodes {
            "none to the peer (it is not compressed to)".to_string()
        } else {
            "none to the peer (it does not decode the table: an older version, or off there)"
                .to_string()
        };
        out.push_str(&format!(", {} from it", self.received));
        if self.waiting_secs > 0 {
            out.push_str(&format!(
                "; waits {} s before it defines (the daemon ran before since the boot)",
                self.waiting_secs
            ));
        }
        out.push_str(&format!(
            "; sent {} short, {} defining, {} without; received {} short, {} defining",
            self.sent_short,
            self.sent_defining,
            self.sent_without,
            self.received_short,
            self.received_defining
        ));
        if self.dropped > 0 {
            out.push_str(&format!(
                "; {} short packets dropped (no entry here)",
                self.dropped
            ));
        }
        out
    }
}

impl CompressStatus {
    /// One line: "both ways", "this way only (the peer does not decode)",
    /// with the drops where there are any.
    pub fn text(&self) -> String {
        let mut out = match (self.sends, self.decodes) {
            _ if self.off => "off here (WANDERLAN_COMPRESS=0)".to_string(),
            (true, true) => "both ways (all but TCP)".to_string(),
            (true, false) => "to the peer only (this box does not decode yet)".to_string(),
            (false, true) if self.peer_decodes => {
                "from the peer only (the peer decodes, nothing compressed here yet)".to_string()
            }
            (false, true) => {
                "from the peer only (it does not decode: an older version, or off there)"
                    .to_string()
            }
            (false, false) => "none (this box does not decode yet)".to_string(),
        };
        if self.undecodable > 0 {
            out.push_str(&format!(
                "; {} packets did not decode (dropped, all tunnels of the network)",
                self.undecodable
            ));
        }
        if self.failed > 0 {
            out.push_str(&format!(
                "; {} packets failed to compress (dropped, all tunnels of the network)",
                self.failed
            ));
        }
        out
    }
}

impl WgPeerStatus {
    /// Without a handshake this long (seconds) after there were some, the
    /// tunnel counts as stuck: a session lives three minutes at most, and
    /// every peer with a keepalive renews it before (the clients and
    /// servers here all have one, or their peer has).
    pub const SILENT_SECS: u64 = 300;

    /// Without a first handshake this long (seconds) after the peer was
    /// put into the device and became ready ([`Self::ready_secs`]),
    /// WireGuard does not get through where the control traffic does:
    /// where its port is open the first handshake comes within seconds.
    /// The end with an endpoint sends an initiation at once and again
    /// every 5 s, after 90 s in vain with each keepalive (25 s); the
    /// other end waits for it.
    pub const FIRST_SECS: u64 = 30;

    /// Seconds without a handshake: since the last one, or since the peer
    /// was put into the device where that is later; `None` where neither
    /// is known.
    pub fn silent_secs(&self) -> Option<u64> {
        match (self.handshake_secs, self.set_secs) {
            (Some(h), Some(s)) => Some(h.min(s)),
            (h, s) => h.or(s),
        }
    }

    /// No handshake for [`Self::SILENT_SECS`] or longer after there were
    /// some (since the last one, or since the peer was set anew where that
    /// is later), with the peer ready for [`Self::FIRST_SECS`]: not right
    /// after it answers again from an outage, when its WireGuard tries
    /// again with the next keepalive. Without any: [`Self::first_overdue`].
    pub fn stuck(&self) -> bool {
        self.handshake_secs.is_some()
            && self
                .silent_secs()
                .is_some_and(|secs| secs >= Self::SILENT_SECS)
            && self.ready_secs.is_some_and(|secs| secs >= Self::FIRST_SECS)
    }

    /// No handshake at all since the peer was put into the device, for
    /// [`Self::FIRST_SECS`] or longer since it was set and became ready,
    /// whichever was later. Not at the start or right after the peer is
    /// set, nor while it is not ready (a change waits, which the peer may
    /// not have; it runs another network; it does not answer), nor right
    /// after it is ready again (a WireGuard that gave up tries again with
    /// its next keepalive).
    pub fn first_overdue(&self) -> bool {
        self.handshake_secs.is_none()
            && self
                .set_secs
                .zip(self.ready_secs)
                .is_some_and(|(set, ready)| set.min(ready) >= Self::FIRST_SECS)
    }

    /// What holds the tunnel to `peer` up while it answers the probes
    /// (`reachable`) and the tunnel interface is up (`port_state`), as the
    /// status and the log name it: the peer has no WireGuard
    /// ([`Self::none_there`]), or with the port to open no first handshake
    /// ([`Self::first_overdue`]) or none for a while after there were some
    /// ([`Self::stuck`]). `at`: the address this box reaches the peer at,
    /// where `local.toml` sets one.
    pub fn problem(
        &self,
        reachable: bool,
        port_state: PortState,
        peer: &str,
        at: Option<&str>,
    ) -> Option<String> {
        if !reachable || port_state != PortState::Up {
            return None;
        }
        if self.none_there {
            return Some(format!(
                "\"{peer}\" has no WireGuard, its kernel lacks it: the encrypted tunnel stays down there (`wanderlan kernel` on \"{peer}\" says what is missing)"
            ));
        }
        if !self.first_overdue() && !self.stuck() {
            return None;
        }
        let secs = self.silent_secs().unwrap_or_default();
        let at = at.map_or_else(String::new, |at| format!(" ({at})"));
        let port = self.port;
        Some(match (self.handshake_secs.is_none(), self.waits) {
            (true, true) => format!(
                "client \"{peer}\" answers, but its WireGuard has not reached this site {secs} s after it was set: is UDP {port} forwarded to this box at the router in front of this site, and open?"
            ),
            (true, false) => format!(
                "no WireGuard handshake with \"{peer}\" {secs} s after it was set, though its control port answers: is UDP {port} forwarded to it at the router in front of it{at}, and open?"
            ),
            (false, true) => format!(
                "\"{peer}\" has not reached this site over WireGuard for {secs} s: is UDP {port} open here?"
            ),
            (false, false) => format!(
                "no WireGuard handshake with \"{peer}\" for {secs} s: is UDP {port} open at \"{peer}\"{at}?"
            ),
        })
    }

    /// In words: "handshake 12 s ago, endpoint 192.0.2.1:51823"; without
    /// one, from [`Self::FIRST_SECS`] on: "no handshake 45 s after it was
    /// set".
    pub fn text(&self) -> String {
        let mut out = match (self.handshake_secs, self.set_secs) {
            (Some(secs), _) => format!("handshake {secs} s ago"),
            (None, Some(set)) if set >= Self::FIRST_SECS => {
                format!("no handshake {set} s after it was set")
            }
            (None, _) => "no handshake yet".to_string(),
        };
        match &self.endpoint {
            Some(at) => out.push_str(&format!(", endpoint {at}")),
            None if self.waits => out.push_str(", waiting for it to reach this site"),
            None => {}
        }
        out
    }

    /// "WireGuard" with its lanes where it has more than one: "WireGuard,
    /// 3 lanes", "WireGuard, 1 of 3 lanes up".
    pub fn label(&self) -> String {
        match &self.lanes {
            Some(l) if l.agreed > 1 => {
                let up = 1 + l.lanes.iter().filter(|x| x.state == "up").count();
                if up >= usize::from(l.agreed) {
                    format!("WireGuard, {} lanes", l.agreed)
                } else {
                    format!("WireGuard, {up} of {} lanes up", l.agreed)
                }
            }
            _ => "WireGuard".to_string(),
        }
    }
}

/// The WireGuard lanes of an encrypted tunnel ([`crate::lanes`]): what
/// both ends offer and agreed, and each lane beyond lane 0 (lane 0 is the
/// peer itself, [`WgPeerStatus`]).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanesStatus {
    /// What this site offers (1 to [`crate::lanes::LANES_MAX`]).
    pub offer: u8,
    /// This site set nothing for the tunnel: it follows the other end.
    #[serde(default)]
    pub follow: bool,
    /// What is set here for the tunnel (`[tunnels."<id>"] lanes`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set: Option<u8>,
    /// What the peer offers; `None`: it says nothing (a version without
    /// lanes, or nothing heard yet).
    #[serde(default)]
    pub peer_offer: Option<u8>,
    /// The peer follows this site.
    #[serde(default)]
    pub peer_follow: bool,
    /// This site runs the lane relay on the tunnel: the relay bit of its
    /// offer ([`crate::lanes::LaneOffer::relay`]). Set at neither end, the
    /// tunnel has more than one lane only where both ends run it.
    #[serde(default)]
    pub relay: bool,
    /// Why this site does not run the lane relay on the tunnel.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_why: Option<String>,
    /// The peer runs the lane relay on the tunnel: the relay bit of its
    /// offer (`false` too where it says nothing).
    #[serde(default)]
    pub peer_relay: bool,
    /// The lanes both ends agree on, lane 0 included.
    pub agreed: u8,
    /// "client" (this site chooses the ports of the lanes on the wire) or
    /// "server" (all lanes reach it on its WireGuard port).
    #[serde(default)]
    pub role: String,
    /// Why this site offers fewer than it is set to, or than
    /// [`crate::lanes::LANES_REST`] where nothing is set (a lane port in
    /// use, the kernel's programs, a pause of the lanes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fewer: Option<String>,
    /// Who says how many lanes there are: "here" or "peer" (the number set
    /// at that end holds for both directions), "both" (the smaller of the
    /// two set), "auto" (set at neither end: each end finds its own for what
    /// it sends), "rest" (neither, and nothing is found: [`Self::auto`] says
    /// why). Empty: an older daemon.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub decides: String,
    /// The lanes this site gives new flows of what it sends (the first so
    /// many of those that are there), and those the other end says it does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_active: Option<u8>,
    /// What `lanes = auto` does here for what this site sends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto: Option<LanesAutoStatus>,
    /// The lanes beyond lane 0.
    #[serde(default)]
    pub lanes: Vec<LaneStatus>,
}

/// What `lanes = auto` does for a tunnel, for what this site sends.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanesAutoStatus {
    /// It finds the number; else why not.
    pub on: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why_not: Option<String>,
    /// The cores of the end with fewer of them (0: not known), whether one
    /// of either end is full, and how busy the busiest one here is (%;
    /// `None`: no traffic, not looked at).
    #[serde(default)]
    pub cores: u8,
    #[serde(default)]
    pub core_full: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub core_busy: Option<u32>,
    /// Why the number is what it is ("start", "kept", "gain", "no-gain",
    /// "cpu-full", "set"), in words, and since when (s).
    #[serde(default)]
    pub why: String,
    #[serde(default)]
    pub why_text: String,
    #[serde(default)]
    pub since_secs: u64,
    /// The test of another number: "off", "running", "waiting", "no-load",
    /// "lanes", "cores", "memory", "ping", "other"; the two numbers that are compared, and how
    /// long it waits at least (s).
    #[serde(default)]
    pub test: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_of: Option<(u8, u8)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_secs: Option<u64>,
    /// How often the two were compared so far, where the test has begun: it
    /// goes on with them after a break (missing from a daemon before 1.5.1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_pairs: Option<u32>,
    /// Its settings by their key in `local.toml`.
    #[serde(default)]
    pub settings: BTreeMap<String, LaneSettingStatus>,
}

/// A setting of `lanes = auto` as it holds for a tunnel.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaneSettingStatus {
    /// Its value (`None`: no bound).
    #[serde(default)]
    pub value: Option<String>,
    /// "default", "box" (set for every tunnel of the box) or "tunnel".
    pub from: String,
}

impl LanesAutoStatus {
    /// In words: "8 instead of 4 (they carry 23 % more, by 6 comparisons), 12
    /// min ago; tests again in 3 min at the earliest; 4 cores, the busiest
    /// at 63 %; lanes-max 8 (set on the box)".
    pub fn text(&self) -> String {
        if let Some(why) = self.why_not.as_ref().filter(|_| !self.on) {
            let mut out = format!("finds no number: {why}");
            if self.cores > 0 {
                out.push_str(&format!(", usable cores {}", self.cores));
            }
            if let Some(busy) = self.core_busy {
                out.push_str(&format!(", the busiest here at {busy} %"));
            }
            return out;
        }
        let ago = |secs: u64| match secs {
            0..=89 => format!("{secs} s"),
            90..=5399 => format!("{} min", secs.div_ceil(60)),
            _ => format!("{} h", secs / 3600),
        };
        let mut out = format!("{}, {} ago", self.why_text, ago(self.since_secs));
        let pair = self.test_of.map(|(low, high)| format!("{low} and {high}"));
        out.push_str(&match (self.test.as_str(), pair) {
            ("running", Some(pair)) => format!("; compares {pair} lanes right now"),
            ("waiting", _) => format!(
                "; tests again in {} at the earliest",
                ago(self.test_secs.unwrap_or(0))
            ),
            ("no-load", _) => {
                "; the next test waits for a transfer that fills the line for 20 s".to_string()
            }
            ("lanes", _) => "; the next test waits for a connection over as many lanes".to_string(),
            ("ping", _) => {
                "; kept the lane count because ping rose or samples were missing".to_string()
            }
            ("memory", _) => "; waiting for relay buffer space".to_string(),
            ("cores", _) => "; the next test waits for room on the cores".to_string(),
            ("other", _) => {
                "; the next test waits for another measurement, or another upload".to_string()
            }
            _ => "; tests no other number".to_string(),
        });
        match self.test_pairs {
            None | Some(0) => {}
            Some(1) => out.push_str(" (compared once so far)"),
            Some(n) => out.push_str(&format!(" (compared {n} times so far)")),
        }
        if self.cores > 0 {
            out.push_str(&format!(
                "; {} core{} at the end with fewer",
                self.cores,
                if self.cores == 1 { "" } else { "s" }
            ));
        }
        if self.core_full {
            out.push_str(", one is full");
        } else if let Some(busy) = self.core_busy {
            out.push_str(&format!(", the busiest here at {busy} %"));
        }
        let set: Vec<String> = self
            .settings
            .iter()
            .filter(|(_, s)| s.from != "default")
            .map(|(key, s)| {
                let value = s.value.as_deref().unwrap_or("none");
                let at = if s.from == "box" { "box" } else { "tunnel" };
                format!("{key} = {value} (set for the {at})")
            })
            .collect();
        if !set.is_empty() {
            out.push_str(&format!("; {}", set.join(", ")));
        }
        out
    }
}

/// One WireGuard lane (1 on) of an encrypted tunnel.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaneStatus {
    /// The lane, from 0 as in the code (the texts count from 1,
    /// [`crate::lanes::number`]).
    pub lane: u8,
    /// "waiting" (no handshake since it was put into its device), "up"
    /// (takes new flows), "stalled".
    pub state: String,
    /// The UDP port of its device on this box.
    pub port: u16,
    /// At the lane client: the source port it takes on the wire.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wire_port: Option<u16>,
    /// At the lane server: where its handshakes come from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub handshake_secs: Option<u64>,
    #[serde(default)]
    pub rx_bytes: u64,
    #[serde(default)]
    pub tx_bytes: u64,
    /// How long ago its peer was put into its device (s; `None`: not
    /// known, an older daemon).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set_secs: Option<u64>,
    /// The rule of weak lanes found it weak: it takes no new flows until a
    /// re-roll.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub weak: bool,
    /// How often it got a new port on the wire.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub rerolls: u32,
    /// At the lane client, of a lane that waits: how often in a row it got
    /// no handshake within its time while another lane of the tunnel shook
    /// hands (each time it took a new port on the wire; the other lanes
    /// carry on).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub failed: u32,
    /// Seconds it still waits on its port before it fails again (and takes
    /// another), where it failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_secs: Option<u64>,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_zero(n: &u32) -> bool {
    *n == 0
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_zero_u64(n: &u64) -> bool {
    *n == 0
}

impl LanesStatus {
    /// One line on the agreement: "3 lanes (set here 3, the peer
    /// follows), this site the lane client", with why the tunnel has
    /// fewer than [`crate::lanes::LANES_REST`] where the settings in it do
    /// not say so ([`Self::why_fewer`]).
    pub fn text(&self) -> String {
        let here = match self.set {
            Some(n) => format!("set here {n}"),
            None => "not set here".to_string(),
        };
        let there = match (self.peer_offer, self.peer_follow) {
            (None, _) => "the peer says nothing".to_string(),
            (Some(_), true) => "the peer follows".to_string(),
            (Some(n), false) => format!("the peer {n}"),
        };
        let relay = if self.relay && self.peer_relay {
            ", lane relay at both ends"
        } else {
            ""
        };
        let mut out = format!(
            "{} lane{} ({here}, {there}{relay}), this site the lane {}",
            self.agreed,
            if self.agreed == 1 { "" } else { "s" },
            self.role
        );
        // (What holds where the ends say different things.)
        match self.decides.as_str() {
            "here" => out.push_str("; the number set here holds for both directions"),
            "peer" => {
                out.push_str("; the number set at the other end holds for both directions");
            }
            "both" => out.push_str("; set at both ends, the smaller number holds"),
            _ => {}
        }
        if let Some(n) = self.active.filter(|n| *n < self.agreed) {
            out.push_str(&format!("; this site sends on {n} of them"));
        }
        if let Some(n) = self.peer_active.filter(|n| *n < self.agreed) {
            out.push_str(&format!("; the other end on {n}"));
        }
        let why = self.why_fewer();
        if !why.is_empty() {
            out.push_str(&format!(
                "; fewer than {}: {}",
                crate::lanes::LANES_REST,
                why.join("; ")
            ));
        }
        out
    }

    /// Why the tunnel has fewer than [`crate::lanes::LANES_REST`] lanes,
    /// beyond a number set at either end (which [`Self::text`] shows): what
    /// keeps this site or the peer from more, and, set at neither end, the
    /// lane relay missing here or at the peer.
    pub fn why_fewer(&self) -> Vec<String> {
        let max = crate::lanes::LANES_REST;
        let mut why = Vec::new();
        if self.agreed >= max {
            return why;
        }
        if let Some(fewer) = &self.fewer {
            why.push(format!("this site offers {}: {fewer}", self.offer));
        }
        if let Some(n) = self.peer_offer.filter(|n| self.peer_follow && *n < max) {
            why.push(format!("the peer offers {n}"));
        }
        if self.follow && self.peer_follow && self.peer_offer.is_some() {
            if !self.relay {
                why.push(
                    self.relay_why
                        .clone()
                        .unwrap_or_else(|| "this site runs no lane relay on the tunnel".into()),
                );
            }
            if !self.peer_relay {
                why.push("the peer runs no lane relay on the tunnel".into());
            }
        }
        why
    }
}

impl LaneStatus {
    /// In words: "lane 2: up, handshake 40 s ago, 1.2 GB in, 0.9 GB out,
    /// UDP 51826 (61423 on the wire)".
    pub fn text(&self) -> String {
        let mut out = format!("lane {}: {}", crate::lanes::number(self.lane), self.state);
        if self.weak {
            out.push_str(" (weak)");
        }
        if self.failed > 0 {
            out.push_str(&format!(
                " (no handshake in time {}: on a new port{})",
                match self.failed {
                    1 => "once".to_string(),
                    n => format!("{n} times in a row"),
                },
                self.retry_secs
                    .map(|s| format!(", another in {} min without one", s.div_ceil(60).max(1)))
                    .unwrap_or_default()
            ));
        }
        if let Some(secs) = self.handshake_secs {
            out.push_str(&format!(", handshake {secs} s ago"));
        }
        out.push_str(&format!(
            ", {} in, {} out, UDP {}",
            bytes_text(self.rx_bytes),
            bytes_text(self.tx_bytes),
            self.port
        ));
        if let Some(wire) = self.wire_port {
            out.push_str(&format!(" ({wire} on the wire)"));
        }
        if let Some(at) = &self.endpoint {
            out.push_str(&format!(", from {at}"));
        }
        if self.rerolls > 0 {
            out.push_str(&format!(", {} new ports", self.rerolls));
        }
        out
    }
}

/// The lane relay of an encrypted tunnel ([`crate::relay`]: on by default
/// where the box can run it, `WANDERLAN_LANE_RELAY=0` turns it off):
/// whether a device's TCP connection through the tunnel rides one MPTCP
/// connection over all lanes, and what it carried. A box where the relay
/// does not run says why (`why`: "this box: …").
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayStatus {
    /// The relay serves the tunnel: its programs split the devices' new
    /// TCP connections into it (the peer answered a leg once).
    pub on: bool,
    /// The peer is ready now: a warm leg to it answered its hello, new
    /// connections are split.
    pub ready: bool,
    /// Why it is off or not ready.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
    /// The splits that run now (of devices here and there).
    #[serde(default)]
    pub active: u64,
    /// The splits since the daemon started (running and ended), and those
    /// of them that failed (the other box refused or did not answer, no
    /// leg): the device's connection was reset.
    #[serde(default)]
    pub splits: u64,
    #[serde(default)]
    pub failed: u64,
    /// The bytes the splits carried from this box's LAN to the peer and
    /// back (payload, since the daemon started).
    #[serde(default)]
    pub tx_bytes: u64,
    #[serde(default)]
    pub rx_bytes: u64,
    /// The warm legs to the peer now (waiting for a split).
    #[serde(default)]
    pub warm: u64,
    /// The warm legs closed (and dialed anew) since the start because a
    /// lane lacked its subflow a while after the hello.
    #[serde(default)]
    pub replaced: u64,
    /// The legs the peer opened that this box reset since the start
    /// because it had as many splits and legs with this box as one peer
    /// may (its share of the splits, `relay_share`, and a quarter of it
    /// beyond, 64 at least). None from a daemon before 1.5.2.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub capped: u64,
    /// The send buffers of this box's legs to the peer together (bytes as
    /// set; the kernel holds twice that): as much as gives the round trip
    /// aimed at (`rtt_aim_us`), by a transfer lately; none: not capped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cap_bytes: Option<u64>,
    /// The queue allowance of this box's legs to the peer (ms): 0 no cap,
    /// throughput first; else about that much queue at the narrowest point
    /// of the path, latency first (10 by default). None from a daemon
    /// before 1.3.2, or where this box does not split.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queue_ms: Option<u32>,
    /// `queue_ms` is the tunnel's own (`relay_queue` in `local.toml`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub queue_set: bool,
    /// `queue_ms` comes from the box's `WANDERLAN_LANE_RELAY_QUEUE_MS`
    /// ([`crate::relay::QUEUE_ENV`]; the tunnel sets none). Neither this
    /// nor `queue_set`: the default of 10 ms
    /// ([`crate::relay::QUEUE_DEFAULT_MS`]).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub queue_env: bool,
    /// The rate the legs deliver toward the peer (the mean of the last
    /// seconds in which they were the limit, else the best of the last
    /// transfer), the round trip floor of the lanes, and the round trip of a
    /// ping that the cap aims at while they are busy (none from a daemon
    /// before 1.3.28); all where the cap holds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_bps: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_floor_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_aim_us: Option<u64>,
    /// The subflows of the relay's MPTCP connections with the peer, per
    /// lane (by the port of the lane, 0 the first).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lanes: Vec<RelayLaneStatus>,
    /// The devices' connections of IPv6 are split too (both boxes take
    /// them: this one's relay namespace has IPv6, the peer's hello said
    /// so); false: IPv4 only, with why (`ipv6_why`); none from a daemon
    /// before 1.3.29 (IPv4 only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6_why: Option<String>,
    /// Of `splits`, those of IPv6.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub ipv6_splits: u64,
    /// The devices here (`<MAC> in VLAN <n>`, by the MAC they send from)
    /// whose new connections go the plain way: a server answered to another
    /// MAC than that, so the other box refused a split of theirs. A router
    /// with a shared address (VRRP, CARP), a host that sends from another
    /// port than it receives at (teaming), or one with the address of
    /// another device. For a day; none from a daemon before 1.5.2.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub past: Vec<String>,
    /// The packets of the legs go without the MPTCP option both ways, each
    /// with 28 bytes more of data (both boxes take them so), on every lane
    /// whose data gets answers; false: with it, or on some lane that carries
    /// data, with why (`short_why`, also of the lanes without an answer while
    /// this is true); none from a daemon before 1.4.0. Per lane:
    /// [`RelayLaneStatus::short`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub short: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub short_why: Option<String>,
    /// The packets of the legs that the programs dropped since they were put
    /// in place because they did not fit their subflow (of the network's
    /// WireGuard devices, all its tunnels).
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub short_drops: u64,
    /// The outages of the path to the peer since the start after which the
    /// legs' subflows that waited here went on at once
    /// ([`crate::sys::resume`]), and how long the last one took (ms).
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub outages: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outage_ms: Option<u64>,
    /// The box's TCP memory (of all its tunnels): what its sockets hold,
    /// the first mark of `net.ipv4.tcp_mem` (the kernel limits none of
    /// them below it), and of the budget of the splits' buffers (half of
    /// that mark, as set; the kernel doubles them) what their legs have;
    /// none from a daemon before 1.5.0, or before the relay's first look.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory: Option<RelayMemory>,
}

/// The box's TCP memory as the lane relay sees it ([`RelayStatus::memory`]).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayMemory {
    pub used_bytes: u64,
    pub low_bytes: u64,
    pub granted_bytes: u64,
    pub budget_bytes: u64,
    /// New connections go the plain way now (through the tunnel as without
    /// the relay): the kernel is under pressure (its TCP holds more than
    /// the second mark, until less than the first), or the budget has no
    /// room for one more split with the least buffers (128 KiB) beside
    /// those that carry data (idle ones do not count).
    /// Those the relay carries go on.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub plain: bool,
    /// How often that began since the start.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub plain_times: u64,
}

/// The subflows of one lane of the lane relay ([`RelayStatus`]).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayLaneStatus {
    /// The lane, from 0 (the texts count from 1).
    pub lane: u8,
    /// The subflows on it now (each leg has one per lane).
    pub subflows: u64,
    /// The bytes these subflows sent (acknowledged) and received, as
    /// sampled every second (the splits that ended took theirs along).
    #[serde(default)]
    pub tx_bytes: u64,
    #[serde(default)]
    pub rx_bytes: u64,
    /// Its packets are [`crate::sys::headers::ROOM`] bytes larger, without
    /// the MPTCP option ([`RelayStatus::short`]); none from a daemon before
    /// 1.5.1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub short: Option<bool>,
}

impl RelayStatus {
    /// In words: "on, ready; 1 split now, 7 since the start (1 failed);
    /// 64.0 MB to the peer, 1.2 MB from it; 2 warm legs (1 replaced: a
    /// lane lacked its subflow)".
    pub fn text(&self) -> String {
        let mut out = match (self.on, self.ready) {
            (true, true) => "on, ready".to_string(),
            (true, false) => "on, not ready".to_string(),
            (false, _) => "off".to_string(),
        };
        if let Some(why) = &self.why {
            out.push_str(&format!(" ({why})"));
        }
        if !self.on && self.splits == 0 {
            return out;
        }
        out.push_str(&format!(
            "; {} split{} now, {} since the start",
            self.active,
            if self.active == 1 { "" } else { "s" },
            self.splits
        ));
        let mut of = Vec::new();
        if self.failed > 0 {
            of.push(format!("{} failed", self.failed));
        }
        if self.ipv6_splits > 0 {
            of.push(format!("{} of IPv6", self.ipv6_splits));
        }
        if !of.is_empty() {
            out.push_str(&format!(" ({})", of.join(", ")));
        }
        out.push_str(&format!(
            "; {} to the peer, {} from it; {} warm leg{}",
            bytes_text(self.tx_bytes),
            bytes_text(self.rx_bytes),
            self.warm,
            if self.warm == 1 { "" } else { "s" }
        ));
        if self.replaced > 0 {
            out.push_str(&format!(
                " ({} replaced: a lane lacked its subflow)",
                self.replaced
            ));
        }
        if self.capped > 0 {
            out.push_str(&format!(
                "; {} leg{} of the peer reset: it had as many splits and legs as one may",
                self.capped,
                if self.capped == 1 { "" } else { "s" }
            ));
        }
        if let Some(queue) = self.queue_ms {
            let by = match (self.queue_set, self.queue_env) {
                (true, _) => "set here".to_string(),
                (false, true) => format!("set by {}", crate::relay::QUEUE_ENV),
                (false, false) => "the default".to_string(),
            };
            out.push_str(&match queue {
                0 => format!("; throughput first (legs not capped, {by})"),
                q => format!("; latency first ({q} ms of queue, {by})"),
            });
        }
        if let (Some(cap), Some(rate), Some(rtt)) =
            (self.cap_bytes, self.rate_bps, self.rtt_floor_us)
        {
            #[allow(clippy::cast_precision_loss)]
            out.push_str(&format!(
                "; legs capped at {} ({:.1} Mbit/s, round trip floor {:.1} ms",
                bytes_text(cap),
                rate as f64 / 1e6,
                rtt as f64 / 1000.0
            ));
            #[allow(clippy::cast_precision_loss)]
            if let Some(aim) = self.rtt_aim_us {
                out.push_str(&format!(", aimed at {:.1} ms", aim as f64 / 1000.0));
            }
            out.push(')');
        }
        match (self.ipv6, &self.ipv6_why) {
            (Some(true), _) => out.push_str("; IPv4 and IPv6"),
            (Some(false), Some(why)) => out.push_str(&format!("; IPv4 only ({why})")),
            (Some(false), None) => out.push_str("; IPv4 only"),
            (None, _) => {}
        }
        if !self.past.is_empty() {
            out.push_str(&format!(
                "; the plain way for {} (servers answer to another MAC)",
                self.past.join(", ")
            ));
        }
        match (self.short, &self.short_why) {
            (Some(true), Some(why)) => out.push_str(&format!(
                "; packets without the MPTCP option (with it on {why})"
            )),
            (Some(true), None) => out.push_str("; packets without the MPTCP option"),
            (Some(false), Some(why)) => {
                out.push_str(&format!("; packets with the MPTCP option ({why})"));
            }
            (Some(false), None) => out.push_str("; packets with the MPTCP option"),
            (None, _) => {}
        }
        if self.short_drops > 0 {
            out.push_str(&format!(" ({} that did not fit dropped)", self.short_drops));
        }
        if let Some(m) = &self.memory
            && (m.plain || m.plain_times > 0)
        {
            let mib = |b: u64| b >> 20;
            if m.plain {
                out.push_str(&format!(
                    "; new connections go the plain way: the TCP memory of this box is short ({} MiB held, {} MiB the first mark of net.ipv4.tcp_mem; the splits' legs have {} of {} MiB)",
                    mib(m.used_bytes),
                    mib(m.low_bytes),
                    mib(m.granted_bytes),
                    mib(m.budget_bytes)
                ));
            } else {
                out.push_str(&format!(
                    "; new connections went the plain way {} time{} since the start (the TCP memory of this box was short)",
                    m.plain_times,
                    if m.plain_times == 1 { "" } else { "s" }
                ));
            }
        }
        if self.outages > 0 {
            out.push_str(&format!(
                "; went on at once after {} outage{} of the path",
                self.outages,
                if self.outages == 1 { "" } else { "s" }
            ));
            #[allow(clippy::cast_precision_loss)]
            if let Some(ms) = self.outage_ms {
                out.push_str(&format!(" (the last {:.1} s)", ms as f64 / 1000.0));
            }
        }
        out
    }
}

impl RelayLaneStatus {
    /// In words: "lane 2: 2 subflows, 19.0 MB out, 400.0 KB in" (of the
    /// subflows open now).
    pub fn text(&self) -> String {
        format!(
            "lane {}: {} subflow{}, {} out, {} in",
            crate::lanes::number(self.lane),
            self.subflows,
            if self.subflows == 1 { "" } else { "s" },
            bytes_text(self.tx_bytes),
            bytes_text(self.rx_bytes)
        )
    }
}

/// `text` as a sentence of its own (a problem in the log or a line of the
/// terminal UI): with a capital letter.
pub fn sentence(text: &str) -> String {
    let mut chars = text.chars();
    chars.next().map_or_else(String::new, |first| {
        first.to_uppercase().chain(chars).collect()
    })
}

/// A port the loop guard shut down that comes up again on its own: after
/// 1 minute the first time, then twice as long each time, up to an hour, or
/// as the box has it ([`crate::config::LoopReturn`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockedRetry {
    /// The port (as in [`Status::blocked`]).
    pub port: String,
    /// Seconds until it comes up again.
    pub seconds: u64,
    /// How often the loop guard shut it down, the first time 1 (a day
    /// without a shutdown starts the count anew).
    pub count: u32,
}

impl BlockedRetry {
    /// When it comes up again, and the how-many-th time it was shut down:
    /// "again in 4m (3rd)".
    pub fn again(&self) -> String {
        let when = match self.seconds {
            s @ ..60 => format!("{s}s"),
            // (An hour and a half as minutes: "90m".)
            s @ ..7200 => format!("{}m", s.div_ceil(60)),
            s @ ..172_800 => format!("{}h", s.div_ceil(3600)),
            s => format!("{}d", s.div_ceil(86_400)),
        };
        format!("again in {when} ({})", self.ordinal())
    }

    /// The how-many-th time it was shut down: "3rd".
    pub fn ordinal(&self) -> String {
        let n = self.count;
        let suffix = match (n % 10, n % 100) {
            (_, 11..=13) => "th",
            (1, _) => "st",
            (2, _) => "nd",
            (3, _) => "rd",
            _ => "th",
        };
        format!("{n}{suffix}")
    }
}

impl Status {
    /// A port of [`Self::blocked`], with when it comes up again where it
    /// does: "vx-lab, again in 4m (3rd)".
    pub fn blocked_label(&self, port: &str) -> String {
        match self.blocked_retry.iter().find(|r| r.port == port) {
            Some(retry) => format!("{port}, {}", retry.again()),
            None => port.to_string(),
        }
    }
}

/// The broadcasts and multicasts of one VLAN that the program of a tunnel
/// dropped beyond its limit (`storm`, see [`crate::sys::storm`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StormDrops {
    /// The VLAN.
    pub vlan: u16,
    /// Frames dropped since the program of this daemon was put in place.
    pub dropped: u64,
    /// Seconds since the daemon last saw the count grow (it reads the
    /// counters every round, 30 s at most), where it saw that.
    #[serde(default)]
    pub last_secs: Option<u64>,
}

impl StormDrops {
    /// Drops seen within this many seconds count as a storm now.
    pub const RECENT_SECS: u64 = 60;

    /// The VLAN had drops within the last minute.
    pub fn recent(&self) -> bool {
        self.last_secs.is_some_and(|s| s <= Self::RECENT_SECS)
    }
}

/// What `shape` does for a tunnel: the send limit of an encrypted one
/// ([`crate::sys::limit`]), else a shaper ([`crate::sys::shape`]).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShaperStatus {
    /// It is a send limit (a daemon before has none).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub limit: bool,
    /// The rate it holds the tunnel to (bit/s of IP packets on the path),
    /// where it is in place.
    #[serde(default)]
    pub rate_bps: Option<u64>,
    /// Why there is none (not measured yet, a root qdisc of someone else, a
    /// kernel without cake), or how it got its rate.
    #[serde(default)]
    pub note: Option<String>,
    /// Packets it dropped since it was put in place.
    #[serde(default)]
    pub drops: Option<u64>,
    /// Packets it marked with ECN instead of dropping them, the same way.
    #[serde(default)]
    pub ecn_marks: Option<u64>,
    /// The longest a packet waited at the send limit (µs): of the lane
    /// relay's connections (they are held back, nothing of them is
    /// dropped), and of the rest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_relay_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_rest_us: Option<u64>,
}

impl ShaperStatus {
    /// In words: "cake at 450mbit (90 % of 500mbit measured); 12 packets
    /// dropped, 340 marked with ECN", or why there is none.
    pub fn text(&self) -> String {
        let Some(bps) = self.rate_bps else {
            return format!("none: {}", self.note.as_deref().unwrap_or("-"));
        };
        if self.limit {
            return self.limit_text(bps);
        }
        let mut out = format!("cake at {}", crate::config::format_rate(bps));
        if let Some(note) = &self.note {
            out.push_str(&format!(" ({note})"));
        }
        match (self.drops, self.ecn_marks) {
            (Some(drops), Some(marks)) => {
                out.push_str(&format!(
                    "; {drops} packets dropped, {marks} marked with ECN"
                ));
            }
            (Some(drops), None) => out.push_str(&format!("; {drops} packets dropped")),
            _ => {}
        }
        out
    }

    /// ... of a send limit: "send limit 98.4mbit (learned: just below what
    /// the path carries); 12 packets dropped, the longest wait 14 ms".
    fn limit_text(&self, bps: u64) -> String {
        // (What is learned has no round numbers.)
        let shown = if bps >= 10_000_000 {
            bps / 100_000 * 100_000
        } else {
            bps / 1000 * 1000
        };
        let mut out = format!("send limit {}", crate::config::format_rate(shown.max(1)));
        if let Some(note) = &self.note {
            out.push_str(&format!(" ({note})"));
        }
        if let Some(drops) = self.drops {
            out.push_str(&format!("; {drops} packets dropped"));
        }
        let waits: Vec<String> = [
            ("the relay's connections", self.wait_relay_us),
            ("the rest", self.wait_rest_us),
        ]
        .iter()
        .filter_map(|(what, us)| us.map(|us| format!("{what} {} ms", us.div_ceil(1000))))
        .collect();
        if !waits.is_empty() {
            out.push_str(&format!("; the longest wait: {}", waits.join(", ")));
        }
        out
    }
}

/// What the pacer of a tunnel measures of the TCP through it and what it
/// does about it: the blocks of the tunnel's programs follow every
/// connection (sequence numbers, ACKs, SACK), the daemon reads their
/// counters every 100 ms and its law decides how much the tunnel may have
/// in flight (the window), which the programs hold the connections to,
/// and with wanderlan's fq paced. The fields of the law have a default:
/// a daemon before 1.3 sends none of them.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PacerStatus {
    /// Why it measures nothing: the kernel refused the blocks, there are no
    /// maps, a map cannot be read (`None` while it measures).
    #[serde(default)]
    pub note: Option<String>,
    /// TCP payload delivered through the tunnel over the last second
    /// (bit/s); `None` until TCP went through it.
    #[serde(default)]
    pub rate_bps: Option<u64>,
    /// The highest rate of a tick (100 ms) within the last second (bit/s),
    /// leaving out the ticks in which connections the pacer acts on lost
    /// segments, and those right after (none while it only measures).
    #[serde(default)]
    pub bandwidth_bps: Option<u64>,
    /// The lowest round trip of the last 10 s (ms).
    #[serde(default)]
    pub rtt_min_ms: Option<f64>,
    /// The round trip, smoothed (ms): from a segment's departure to its ACK,
    /// one sample per round of a connection.
    #[serde(default)]
    pub rtt_ms: Option<f64>,
    /// Bytes in flight in the tunnel, the mean over the ACKs of the last
    /// tick (without ACKs: the sum the programs keep).
    #[serde(default)]
    pub in_flight_bytes: Option<u64>,
    /// Connections that sent data, the most in a tick of the last second.
    #[serde(default)]
    pub connections: Option<u32>,
    /// ... of them of the box itself (its own sockets).
    #[serde(default)]
    pub own_connections: Option<u32>,
    /// Segments sent again less those the receivers reported twice
    /// (D-SACK), as a share of the segments sent, over the last 60 s (%).
    #[serde(default)]
    pub retrans_percent_60s: Option<f64>,
    /// The same since the tunnel is measured (%).
    #[serde(default)]
    pub retrans_percent_total: Option<f64>,
    /// The loss budget of the tunnel (%; `None`: `off`).
    #[serde(default)]
    pub budget_percent: Option<f64>,
    /// Segments sent again (seen by the box before), over 60 s.
    #[serde(default)]
    pub retrans_segs_60s: Option<u64>,
    /// First sightings after a gap: segments lost or reordered before the
    /// box (in the LAN, a WiFi), never sent again past it; no loss of the
    /// tunnel.
    #[serde(default)]
    pub late_segs_60s: Option<u64>,
    /// Segments the receivers reported as duplicates (D-SACK): sent again
    /// although they had arrived.
    #[serde(default)]
    pub dsack_segs_60s: Option<u64>,
    /// Segments with new data, over 60 s.
    #[serde(default)]
    pub sent_segs_60s: Option<u64>,
    /// Bytes into the tunnel that are no TCP (UDP, QUIC, a VPN inside), as
    /// a share of all, over 60 s (%): what the pacer does not see.
    #[serde(default)]
    pub not_tcp_percent_60s: Option<f64>,
    /// `free` where every connection that sends is of the box itself and
    /// its TCP is BBR, else `cubic` (the senders the pacer will have to
    /// live with).
    #[serde(default)]
    pub class: Option<String>,
    /// The most the 100 ms tick of the daemon was late within the last
    /// 60 s (ms).
    #[serde(default)]
    pub lag_ms: Option<f64>,
    /// How long the last reading of all connections took (every 5 s, ms).
    #[serde(default)]
    pub reconcile_ms: Option<f64>,
    /// The law steers the tunnel: the programs hold its connections to
    /// the window (`None`: a daemon that only measures).
    #[serde(default)]
    pub steering: Option<bool>,
    /// ... and pace them through wanderlan's fq (departure times).
    #[serde(default)]
    pub paced: Option<bool>,
    /// Why it does not steer (`the loss budget is off`, `shape is set: …`,
    /// `a speed test runs`, `stepped aside: …`, `no TCP through it yet`,
    /// `no TCP through it since the loss budget is on again`),
    /// or, steering, why it does not pace (`no loss over the budget within
    /// 10 min`, `fq is not in place yet`, `this kernel has no fq qdisc …`,
    /// `a root qdisc of someone else is on it …`).
    #[serde(default)]
    pub why_not: Option<String>,
    /// The phase of the law: `startup`, `seeded` (the first probe), `refill`
    /// and `up` (a probe), `down`, `cruise`, `measure` (stepped aside).
    #[serde(default)]
    pub phase: Option<String>,
    /// The window: how much the tunnel may have in flight (bytes).
    #[serde(default)]
    pub window_bytes: Option<u64>,
    /// The edge: 0.98 x what was in flight when a probe lost more than the
    /// budget allows (bytes; `None` before one did).
    #[serde(default)]
    pub edge_bytes: Option<u64>,
    /// The box's own BBR yields to an outside upload (more headroom,
    /// probes further apart).
    #[serde(default)]
    pub competition: Option<bool>,
    /// The laws of its WireGuard lanes, beside the tunnel's (empty: a
    /// tunnel without lanes).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lanes: Vec<PacerLaneStatus>,
}

/// The law of one WireGuard lane of a tunnel: for its path what the
/// tunnel's law is for the links all lanes share.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PacerLaneStatus {
    /// The lane, from 0: the network's own WireGuard device (the texts
    /// count from 1).
    pub lane: u8,
    /// Its UDP port on the wire at the lane client (`None`: lane 0, or the
    /// lane server).
    #[serde(default)]
    pub port: Option<u16>,
    /// The phase of its law (`None`: no law yet).
    #[serde(default)]
    pub phase: Option<String>,
    #[serde(default)]
    pub window_bytes: Option<u64>,
    #[serde(default)]
    pub edge_bytes: Option<u64>,
    #[serde(default)]
    pub knee_bytes: Option<u64>,
    /// TCP payload delivered on it in its last tick (bit/s).
    #[serde(default)]
    pub rate_bps: Option<u64>,
    /// Its law's bandwidth estimate (bit/s): what the steering takes for
    /// what the lane carries.
    #[serde(default)]
    pub bandwidth_bps: Option<u64>,
    /// Retransmitted per thousand segments over 60 s.
    #[serde(default)]
    pub loss_permille: Option<f64>,
    /// Its lowest round trip of the last 10 s (ms); while it is quiet the
    /// least it measured before, where the steering compares it.
    #[serde(default)]
    pub rtt_min_ms: Option<f64>,
}

impl PacerLaneStatus {
    /// "lane 2 (UDP 61423): cruise, window 412 KB, edge 431 KB, 288mbit,
    /// loss 0.3 %, RTT 24.1 ms".
    pub fn text(&self) -> String {
        let mut out = format!("lane {}", crate::lanes::number(self.lane));
        if let Some(port) = self.port {
            out.push_str(&format!(" (UDP {port})"));
        }
        out.push_str(": ");
        out.push_str(&self.law());
        out
    }

    /// Its law in words: "cruise, window 412 KB, edge 431 KB, 288mbit,
    /// loss 0.3 %, RTT 24.1 ms", or "no law yet".
    pub fn law(&self) -> String {
        let mut out = self.phase.clone().unwrap_or_else(|| "no law yet".into());
        if let Some(w) = self.window_bytes {
            out.push_str(&format!(", window {}", bytes_text(w)));
        }
        if let Some(w) = self.edge_bytes {
            out.push_str(&format!(", edge {}", bytes_text(w)));
        }
        if let Some(w) = self.knee_bytes {
            out.push_str(&format!(", knee {}", bytes_text(w)));
        }
        if let Some(rate) = self.rate_bps {
            out.push_str(&format!(", {}", rate3(rate)));
        }
        if let Some(loss) = self.loss_permille {
            out.push_str(&format!(", loss {:.1} %", loss / 10.0));
        }
        if let Some(rtt) = self.rtt_min_ms {
            out.push_str(&format!(", RTT {rtt:.1} ms"));
        }
        out
    }
}

impl PacerStatus {
    /// In words: "measuring: 412mbit (best 480mbit), RTT 18.2 ms (min
    /// 17.9 ms), 1.2 MB in flight, 6 connections (2 of this box);
    /// retransmitted 0.31 % over 60 s, 0.12 % since the start (budget
    /// 0.5 %); 40 first sightings, 12 D-SACKs; 3 % not TCP", "measuring; no
    /// TCP through it yet", or why it measures nothing.
    pub fn text(&self) -> String {
        let Some(rate) = self.rate_bps else {
            return match &self.note {
                Some(note) => format!("none: {note}"),
                None => format!("measuring; no TCP through it yet{}", self.late_text()),
            };
        };
        let mut out = format!("measuring: {}", rate3(rate));
        if let Some(best) = self.bandwidth_bps {
            out.push_str(&format!(" (best {})", rate3(best)));
        }
        if let Some(rtt) = self.rtt_ms {
            out.push_str(&format!(", RTT {rtt:.1} ms"));
            if let Some(min) = self.rtt_min_ms {
                out.push_str(&format!(" (min {min:.1} ms)"));
            }
        }
        if let Some(bytes) = self.in_flight_bytes {
            out.push_str(&format!(", {} in flight", bytes_text(bytes)));
        }
        if let Some(n) = self.connections {
            out.push_str(&format!(
                ", {n} connection{}",
                if n == 1 { "" } else { "s" }
            ));
            match self.own_connections {
                Some(own) if own > 0 => out.push_str(&format!(" ({own} of this box)")),
                _ => {}
            }
        }
        if let Some(share) = self.retrans_percent_60s {
            out.push_str(&format!("; retransmitted {share:.2} % over 60 s"));
            if let Some(total) = self.retrans_percent_total {
                out.push_str(&format!(", {total:.2} % since the start"));
            }
            match self.budget_percent {
                Some(budget) => out.push_str(&format!(" (budget {} %)", trimmed(budget))),
                None => out.push_str(" (budget off)"),
            }
        }
        let (late, dsack) = (
            self.late_segs_60s.unwrap_or(0),
            self.dsack_segs_60s.unwrap_or(0),
        );
        if late > 0 || dsack > 0 {
            out.push_str(&format!(
                "; {late} first sighting{}, {dsack} D-SACK{}",
                if late == 1 { "" } else { "s" },
                if dsack == 1 { "" } else { "s" }
            ));
        }
        if let Some(share) = self.not_tcp_percent_60s.filter(|s| *s >= 0.5) {
            out.push_str(&format!("; {share:.0} % not TCP"));
        }
        if let Some(note) = &self.note {
            out.push_str(&format!("; {note}"));
        }
        out + &self.late_text()
    }

    /// What the law does, in words (`None`: a daemon that only measures):
    /// "cruise, window 1.2 MB (edge 1.3 MB), class cubic, paced", "up,
    /// window 840 KB, class free, competition, window only: fq is not in
    /// place yet", "off: the loss budget is off".
    pub fn steering_text(&self) -> Option<String> {
        let steering = self.steering?;
        if !steering {
            let why = self.why_not.as_deref().unwrap_or("measuring only");
            return Some(format!("off: {why}"));
        }
        let mut out = self.phase.clone().unwrap_or_else(|| "steering".to_string());
        if let Some(window) = self.window_bytes {
            out.push_str(&format!(", window {}", bytes_text(window)));
            if let Some(edge) = self.edge_bytes {
                out.push_str(&format!(" (edge {})", bytes_text(edge)));
            }
        }
        if let Some(class) = &self.class {
            out.push_str(&format!(", class {class}"));
        }
        if self.competition == Some(true) {
            out.push_str(", competition");
        }
        match (self.paced, &self.why_not) {
            (Some(true), _) => out.push_str(", paced"),
            (_, Some(why)) => out.push_str(&format!(", window only: {why}")),
            _ => out.push_str(", window only"),
        }
        Some(out)
    }

    /// "; ticks late by up to 40 ms" where the tick was 10 ms late or more
    /// within the last minute (the daemon is short of CPU time).
    fn late_text(&self) -> String {
        match self.lag_ms {
            Some(lag) if lag >= 10.0 => format!("; ticks late by up to {lag:.0} ms"),
            _ => String::new(),
        }
    }
}

/// A measured rate in three digits, in the unit of a setting: `412mbit`,
/// `41.2mbit`, `1.23gbit`.
fn rate3(bps: u64) -> String {
    let mut scale = 1u64;
    while bps / scale >= 1000 {
        scale *= 10;
    }
    let rounded = bps.saturating_add(scale / 2) / scale * scale;
    crate::config::format_rate(rounded)
}

/// A number of percent without trailing zeros: `0.5`, `1`, `1.25`.
fn trimmed(percent: f64) -> String {
    let text = format!("{percent:.2}");
    text.trim_end_matches('0').trim_end_matches('.').to_string()
}

/// A number of bytes, short: `950 B`, `12.5 KB`, `1.2 MB`, `3.4 GB`.
fn bytes_text(n: u64) -> String {
    #[allow(clippy::cast_precision_loss)]
    let v = n as f64;
    match n {
        0..1000 => format!("{n} B"),
        1000..1_000_000 => format!("{:.1} KB", v / 1e3),
        1_000_000..1_000_000_000 => format!("{:.1} MB", v / 1e6),
        _ => format!("{:.1} GB", v / 1e9),
    }
}

impl PeerStatus {
    /// Where this box reaches it, where `local.toml` sets that apart from
    /// its address in the network: "reached at 203.0.113.20, set here (in
    /// the network: 10.8.0.1)".
    pub fn reach_text(&self) -> Option<String> {
        let home = self.network_address.as_deref()?;
        Some(format!(
            "reached at {}, set here (in the network: {home})",
            self.address
        ))
    }

    /// How the tunnel runs, in a word: `wg` inside WireGuard, else as its
    /// VXLAN runs (`nat`, `direct`).
    pub fn mode_label(&self) -> String {
        if self.encrypted {
            "wg".to_string()
        } else {
            self.tunnel.to_string()
        }
    }

    /// What holds its encrypted tunnel up while the peer answers the
    /// probes and its tunnel interface is up: WireGuard does not get
    /// through, or the peer has none ([`WgPeerStatus::problem`]).
    pub fn wireguard_problem(&self) -> Option<String> {
        // (With the address it is reached at where that is set here.)
        let at = self.network_address.as_ref().map(|_| self.address.as_str());
        self.wireguard
            .as_ref()?
            .problem(self.reachable, self.port_state, &self.name, at)
    }

    /// For an encrypted tunnel: "encrypted (WireGuard), handshake 12 s
    /// ago, endpoint 192.0.2.1:51823".
    pub fn encryption_text(&self) -> Option<String> {
        if !self.encrypted {
            return None;
        }
        Some(match &self.wireguard {
            Some(wg) => format!("encrypted ({}), {}", wg.label(), wg.text()),
            None => "encrypted (WireGuard), its peer is not in the device yet".to_string(),
        })
    }

    /// The release of wanderlan the peer runs, for a column (the details
    /// have the commit): `older` where its probes say none, `-` while it is
    /// not known.
    pub fn version_label(&self) -> &str {
        match self.version.as_deref() {
            None => "-",
            Some("") => "older",
            Some(v) => crate::release(v),
        }
    }

    /// The peer runs another version of wanderlan than this site (`own`,
    /// [`Status::version`]; another release, see [`crate::release`]):
    /// `office runs 1.1.40 (c463aa1)`, or `office runs an older version`
    /// where its probes say none.
    pub fn other_version(&self, own: &str) -> Option<String> {
        match self.version.as_deref()? {
            v if crate::release(v) == crate::release(own) => None,
            "" => Some(format!("{} runs an older version", self.name)),
            v => Some(format!("{} runs {v}", self.name)),
        }
    }

    /// What happens to packets larger than the path to the peer, where it
    /// is not the usual (the tunnel packets fragmented outside).
    pub fn fragments_note(&self) -> Option<String> {
        let lost = self.fragments_lost == Some(true);
        let lanes = self
            .wireguard
            .as_ref()
            .and_then(|w| w.lanes.as_ref())
            .is_some_and(|l| l.agreed > 1);
        let why = if lost {
            " (fragments are lost on the way)"
        } else if lanes {
            " (the tunnel has lanes: none depends on fragments of the path, whatever the setting says)"
        } else {
            ""
        };
        match (self.split_above, &self.split_error) {
            (Some(limit), _) if self.split_between => Some(format!(
                "frames larger than {limit} bytes go whole, their tunnel packets split between the boxes{} (the peer puts them together); IPv4 packets larger than 1500 bytes are split by this box, IPv6 senders are told 1500 (Packet Too Big){why}",
                if self.bundled {
                    ", the rest of one in the packet of the next"
                } else {
                    ""
                }
            )),
            (Some(limit), _) => Some(format!(
                "IPv4 packets larger than {limit} bytes are split by this box{}{why}",
                if limit >= 1280 {
                    ", IPv6 senders are told the size (Packet Too Big)"
                } else {
                    ""
                }
            )),
            (None, Some(why)) => Some(format!(
                "fragments are lost on the way, and this box cannot split the packets: {why}"
            )),
            (None, None) if lost => Some(
                "fragments are lost on the way: packets larger than the path are lost (fragments = \"outside\")"
                    .into(),
            ),
            _ => None,
        }
    }

    /// The order of the packets by their size, and how large those are that
    /// carry parts of frames, where it is not simply the path MTU.
    pub fn size_note(&self) -> Option<String> {
        let mixed = self
            .in_order
            .map(|n| format!("packets of more than {n} bytes arrive out of order"));
        let cut = self
            .split_size
            .map(|n| format!("what does not fit the path goes in packets of {n} bytes at most"));
        match (mixed, cut) {
            (Some(mixed), Some(cut)) => Some(format!("{mixed}: {cut}")),
            (mixed, cut) => mixed.or(cut),
        }
    }

    /// How often this box split a frame and told an IPv6 sender the size
    /// (with [`PeerStatus::fragments_note`]), where it splits: "frames split
    /// 12, Packet Too Big sent 3" (`-`: not known), and where frames went
    /// through the detour first ", through the detour 5".
    pub fn split_counts(&self) -> Option<String> {
        let limit = self.split_above?;
        let n = |v: Option<u64>| v.map_or_else(|| "-".to_string(), |n| n.to_string());
        let mut out = format!("frames split {}", n(self.split_frames));
        if limit >= 1280 || self.split_between {
            out.push_str(&format!(", Packet Too Big sent {}", n(self.ptb_sent)));
        }
        if let Some(d) = self.detoured.filter(|d| *d > 0) {
            out.push_str(&format!(", through the detour {d}"));
        }
        Some(out)
    }

    /// The broadcasts dropped beyond the limits, for the status and the
    /// details: "VLAN 20: 1520 (now), VLAN 30: 12".
    pub fn storm_note(&self) -> Option<String> {
        let parts: Vec<String> = self
            .storm_drops
            .iter()
            .map(|d| {
                let now = if d.recent() { " (now)" } else { "" };
                format!("VLAN {}: {}{now}", d.vlan, d.dropped)
            })
            .collect();
        (!parts.is_empty()).then(|| parts.join(", "))
    }
}

/// The optimization of a tunnel: the receive rate through it measured with
/// RPS off and on, on both boxes (`wanderlan tune`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TuningStatus {
    /// Where it is.
    pub state: TuningState,
    /// The peer measures (this box is measured).
    #[serde(default)]
    pub by_peer: bool,
    /// When it started (running) or ended (ms since the Unix epoch).
    pub since_ms: u64,
    /// How long ago that was, in seconds (as the daemon saw it).
    #[serde(default)]
    pub age_secs: u64,
    /// What this box keeps, e.g. "ens18 RPS off (off 1.40 Gbit/s, on 900
    /// Mbit/s)".
    #[serde(default)]
    pub here: Option<String>,
    /// What the peer keeps.
    #[serde(default)]
    pub there: Option<String>,
    /// Why it failed or changed nothing.
    #[serde(default)]
    pub error: Option<String>,
}

/// Where an optimization is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TuningState {
    /// Measuring now (about 30 s of full load on the transport).
    Running,
    /// Measured; each box keeps the better setting.
    Done,
    /// It did not work (e.g. the peer did not answer).
    Failed,
    /// RPS cannot be changed on either box (several receive queues, `/sys`
    /// read-only, set by someone else).
    Unchangeable,
}

/// How long an optimization takes, about.
pub const TUNING_SECONDS: u64 = 30;

/// Whether a peer proved its identity (tunnels with a key).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityState {
    /// No authenticated answer yet: the tunnel waits.
    Waiting,
    /// The peer answered with its key.
    Confirmed,
    /// Something at its address answers with another key.
    WrongKey,
}

impl IdentityState {
    /// The state as shown in the UI.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Waiting => "waiting",
            Self::Confirmed => "confirmed",
            Self::WrongKey => "wrong key",
        }
    }
}

impl From<crate::identity::PeerIdentity> for IdentityState {
    fn from(state: crate::identity::PeerIdentity) -> Self {
        match state {
            crate::identity::PeerIdentity::Waiting => Self::Waiting,
            crate::identity::PeerIdentity::Confirmed => Self::Confirmed,
            crate::identity::PeerIdentity::WrongKey => Self::WrongKey,
        }
    }
}

/// One site of the network (for the overview).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteSummary {
    /// Name.
    pub name: String,
    /// Transport address.
    pub address: String,
    /// Its address of the other family, for its clients there; only where it
    /// has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub second_address: Option<String>,
    /// Shared VLANs the site takes part in.
    #[serde(default)]
    pub vlans: String,
    /// False while the site is offline: its tunnels stay down.
    #[serde(default = "online_default")]
    pub online: bool,
    /// True for this site.
    pub is_self: bool,
    /// True if there is a tunnel to this site.
    pub direct: bool,
    /// The site it is a client of; `None` for a server.
    #[serde(default)]
    pub uplink: Option<String>,
    /// For sites without a tunnel from here: the neighbour traffic to it
    /// passes ("via alex").
    #[serde(default)]
    pub via: Option<String>,
    /// The short form of its identity, if it has one.
    #[serde(default)]
    pub id: Option<String>,
}

/// Entries of the answer to [`Request::MacTable`] at most: the newest.
pub const MAC_TABLE_MAX: usize = 16384;

/// Result of [`Request::Status`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Status {
    /// Daemon version.
    pub version: String,
    /// Overall state.
    pub state: SiteState,
    /// Name of this site.
    pub site: Option<String>,
    /// Transport address of this site.
    pub address: Option<String>,
    /// Its address of the other family, for its clients there; only where it
    /// has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub second_address: Option<String>,
    /// False while this site is offline: its tunnels stay down.
    #[serde(default = "online_default")]
    pub online: bool,
    /// Trunk interface.
    pub trunk: Option<String>,
    /// The bridge of the default trunk (`bridge` in `local.toml`; an older
    /// daemon sends none: [`crate::BRIDGE_NAME`]).
    #[serde(default = "default_bridge")]
    pub bridge: String,
    /// Shared VLANs.
    pub vlans: Option<String>,
    /// Network revision in effect.
    pub revision: u64,
    /// Network fingerprint.
    pub fingerprint: String,
    /// Fingerprint of this site's `local.toml` in effect (it changes
    /// without a new network revision, e.g. `wanderlan settings`).
    #[serde(default)]
    pub local_fingerprint: String,
    /// A change waiting for confirmation.
    pub pending: Option<PendingChange>,
    /// Last error applying the configuration.
    pub last_error: Option<String>,
    /// Direct peers with live data.
    pub peers: Vec<PeerStatus>,
    /// All sites of the network.
    pub sites: Vec<SiteSummary>,
    /// Ports shut down by the loop guard.
    pub blocked: Vec<String>,
    /// Those of [`Self::blocked`] that come up again on their own (all
    /// but those a daemon before 1.5.2 shut down).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocked_retry: Vec<BlockedRetry>,
    /// Addresses the loop guard saw moving between a tunnel and the trunk
    /// (or two tunnels) in the last minutes while the others stayed put:
    /// most likely the same MAC address at two sites (no port is shut down
    /// for them), a sentence each.
    #[serde(default)]
    pub suspect_macs: Vec<String>,
    /// The entries of the MAC table at its last answer (`mac_table`) where
    /// that answer held only the newest [`MAC_TABLE_MAX`] of them; none
    /// where it held all.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac_table_total: Option<usize>,
    /// Open invitations of this site.
    #[serde(default)]
    pub invites: usize,
    /// Every trunk with its traffic: the default trunk first, then the
    /// trunks of single tunnels (each a segment of its own).
    #[serde(default)]
    pub trunks: Vec<PortTraffic>,
    /// On a client: why its own change was not taken over by its server
    /// (the server's state applies again).
    #[serde(default)]
    pub sync_problem: Option<String>,
    /// An address of this site (its IPv6 one, or its second one) is not on
    /// the box: what the site does instead (a client sends from the address
    /// it has now).
    #[serde(default)]
    pub address_problem: Option<String>,
    /// All ports of the default trunk, the main port first.
    #[serde(default)]
    pub trunk_ports: Vec<String>,
    /// Configured trunk ports that do not exist (e.g. unplugged).
    #[serde(default)]
    pub missing_ports: Vec<String>,
    /// The identity of this box (its public key), once it has one.
    #[serde(default)]
    pub site_id: Option<String>,
    /// The local breakouts of this site, by segment and VLAN.
    #[serde(default)]
    pub breakout: Vec<BreakoutStatus>,
    /// The local breakouts of the clients of this site (a server), as they
    /// report them ([`ClientBreakouts`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub client_breakouts: Vec<ClientBreakouts>,
    /// This daemon (a server) started a short while ago: a client without
    /// a report in [`Self::client_breakouts`] may not have sent one yet
    /// (later it is of an older version).
    #[serde(default)]
    pub client_reports_awaited: bool,
    /// The interfaces of this box that can be an uplink (only looked at
    /// while this site has a breakout or a port forward).
    #[serde(default)]
    pub uplinks: Vec<UplinkStatus>,
    /// The port forwards of this site, in the order of its configuration.
    #[serde(default)]
    pub forwards: Vec<ForwardStatus>,
    /// The network of the box this status is of.
    #[serde(default = "default_network")]
    pub network: String,
    /// Its tag in interface names ([`crate::topology::DEFAULT_TAG`] for
    /// the default network).
    #[serde(default = "default_tag")]
    pub tag: char,
    /// The networks of the box, in their order (the default one first).
    #[serde(default)]
    pub networks: Vec<String>,
    /// What this network lost to an earlier network on the box.
    #[serde(default)]
    pub conflicts: Vec<String>,
    /// Tunnels not built because an identity collides with another one:
    /// the same VNI, inner address or WireGuard key as another tunnel of
    /// this site, as this box, or as a tunnel of an earlier network of the
    /// box. Missing where none, and from a daemon before 1.5.2.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub collisions: Vec<String>,
    /// Trunks in one switch network with a peer, by mapped VLAN.
    #[serde(default)]
    pub shared_switch: Vec<SharedSwitch>,
    /// What this kernel lacks for wanderlan and the way it takes instead
    /// (e.g. the VLAN mappings in nftables); see `wanderlan kernel`.
    #[serde(default)]
    pub kernel: Vec<String>,
    /// How the BPF programs get at the frames (none from a daemon that
    /// loads no programs, or an older one).
    #[serde(default)]
    pub bpf_access: Option<BpfAccess>,
    /// Where the BPF programs hang: TCX links or cls_bpf filters (none from
    /// a daemon that loads no programs, or an older one).
    #[serde(default)]
    pub bpf_attach: Option<BpfAttach>,
    /// The BPF programs of wanderlan on the interfaces of the box, by
    /// interface and direction.
    #[serde(default)]
    pub bpf_programs: Vec<BpfProgram>,
    /// How far the network signs its changes (none from an older daemon,
    /// or while this site is not configured).
    #[serde(default)]
    pub signatures: Option<SignatureStatus>,
    /// What is wrong with the directories of the networks of the box, as
    /// the daemon found them at its start: one it could not make writable
    /// by root only, a symbolic link where one belongs, a network left out.
    #[serde(default)]
    pub file_problems: Vec<String>,
    /// The TCP congestion control of the box (`tcp_congestion`; none from an
    /// older daemon, or while no network of the box is configured).
    #[serde(default)]
    pub tcp_congestion: Option<CongestionStatus>,
    /// The addresses of the box itself in VLANs of this network (none from
    /// an older daemon).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub box_interfaces: Vec<crate::boxif::status::BoxInterfaceStatus>,
    /// Why other users of the box are not kept from the tunnels' inner
    /// addresses and ports (no cgroup v2 hierarchy, a kernel without the
    /// cgroup programs); none where they are, or from an older daemon.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guard_problem: Option<String>,
    /// The program that changes wanderlan's rules in nftables again and
    /// again, and which tables (none while no one does, or from an older
    /// daemon).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub firewall_problem: Option<String>,
}

/// The TCP congestion control of the box (`tcp_congestion`): the default
/// of its network namespace, which the connections of the box itself take.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CongestionStatus {
    /// The default now (`net.ipv4.tcp_congestion_control`), e.g. `bbr`.
    pub value: String,
    /// Who set it, or why it is not BBR, e.g. `set by wanderlan; was
    /// cubic, back when it stops`.
    pub note: String,
}

impl CongestionStatus {
    /// In one line: the value and the note.
    pub fn text(&self) -> String {
        format!("{} ({})", self.value, self.note)
    }
}

/// How far the network signs its changes (see [`crate::signed`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureStatus {
    /// 1: every change is signed and checked, what is not signed as it must
    /// be is only reported; 2: a network with such a change is refused.
    pub stage: u8,
    /// The parts of the network this site checks.
    pub units: usize,
    /// How many of them carry a valid signature.
    pub signed: usize,
    /// What stage 2 waits for, a sentence each (stage 1).
    #[serde(default)]
    pub waiting: Vec<String>,
    /// Changes taken over that were not signed as they must be (stage 1),
    /// the newest last.
    #[serde(default)]
    pub problems: Vec<String>,
}

impl SignatureStatus {
    /// One line for the status.
    pub fn summary(&self) -> String {
        let parts = format!("{} of {} parts signed", self.signed, self.units);
        if self.stage >= 2 {
            format!("Signed changes: stage 2, only signed changes are taken ({parts})")
        } else if self.waiting.is_empty() {
            format!("Signed changes: stage 1, checked and reported only ({parts})")
        } else {
            format!(
                "Signed changes: stage 1, checked and reported only ({parts}); stage 2 waits for {}",
                self.waiting.join("; ")
            )
        }
    }
}

/// The way the BPF programs of the daemon read and write the frames,
/// decided once at its start (`crate::sys::caps`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BpfWay {
    /// Read directly, written through helpers; the kernel takes such
    /// programs without `CAP_PERFMON`, which the daemon dropped for good.
    Direct,
    /// Through helpers (`bpf_skb_load_bytes`, `bpf_skb_store_bytes`).
    Helper,
}

/// How the BPF programs of the daemon get at the frames, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BpfAccess {
    /// The way.
    pub way: BpfWay,
    /// Why ("the kernel takes it without CAP_PERFMON", "CAP_PERFMON
    /// missing, …", "WANDERLAN_BPF_ACCESS=helper").
    pub why: String,
    /// The programs the kernel refused in their direct variant, with its
    /// reason: they run with helpers.
    #[serde(default)]
    pub fallbacks: Vec<String>,
}

impl BpfAccess {
    /// One line: the way, why, and how many programs fell back.
    pub fn summary(&self) -> String {
        let way = match self.way {
            BpfWay::Direct => "read directly and written through helpers",
            BpfWay::Helper => "read and written through helpers",
        };
        let mut out = format!("{way} ({})", self.why);
        match self.fallbacks.len() {
            0 => {}
            1 => out.push_str("; 1 program refused that way runs with helpers"),
            n => out.push_str(&format!("; {n} programs refused that way run with helpers")),
        }
        out
    }
}

/// Where the BPF programs of the daemon hang on the interfaces, decided at
/// its start (`crate::sys::tcx`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BpfAttach {
    /// On TCX links (pinned in `/sys/fs/bpf/wanderlan`); else on filters of
    /// `cls_bpf` on a clsact qdisc.
    pub tcx: bool,
    /// Why ("the kernel has TCX; …", "the kernel has no TCX (…)",
    /// "WANDERLAN_BPF_ATTACH=cls_bpf", "TCX failed: …").
    pub why: String,
}

impl BpfAttach {
    /// The way in a word: `tcx` or `cls_bpf`.
    pub fn way(&self) -> &'static str {
        if self.tcx { "tcx" } else { "cls_bpf" }
    }
}

/// A BPF program of wanderlan on an interface, for the status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BpfProgram {
    /// The interface.
    pub interface: String,
    /// `ingress` or `egress`.
    pub direction: String,
    /// `tcx` (a link) or `cls_bpf` (a filter).
    pub attach: String,
    /// What it is and does (`wl i1a2b3c4d vlan=20x,30x,130>30`; on TCX
    /// only `wl i1a2b3c4d` for one a daemon before put there, whose spec
    /// this one does not know).
    pub name: String,
    /// The name of the program in the kernel (`wl_i_1a2b3c4d`; empty where
    /// it is not known).
    pub program: String,
    /// This daemon put it there (one of a daemon before counts into the map
    /// of that one).
    pub own: bool,
    /// The programs and filters of other software that run before it on
    /// its hook, in the order they run (`TCX program 42`, `cil_from_netdev
    /// (tc pref 1)`): a frame one of them lets pass or drops never reaches
    /// it (none from an older daemon).
    #[serde(default)]
    pub before: Vec<String>,
}

impl BpfProgram {
    /// What it means where something of other software runs before it
    /// ([`BpfProgram::before`]), for the status: `None` where nothing does.
    pub fn before_note(&self) -> Option<String> {
        before_note(&self.interface, &self.direction, &self.before)
    }
}

/// What it means that the programs and filters of other software `before`
/// run before the program of wanderlan on `interface` in `direction`
/// (`ingress`, `egress`): `None` where none does.
pub fn before_note(interface: &str, direction: &str, before: &[String]) -> Option<String> {
    let (what, it) = match before.len() {
        0 => return None,
        1 => ("a program of other software runs", "it passes or drops"),
        _ => ("programs of other software run", "they pass or drop"),
    };
    Some(format!(
        "On {interface} {direction} {what} before wanderlan's ({}): frames {it} never reach wanderlan's (no VLAN mapping, split horizon or MSS clamping for them)",
        before.join(", ")
    ))
}

/// A mapped VLAN that also arrives as it is at its trunk: the trunk is in
/// one switch network with a peer. Harmless, unless the switch binds
/// devices to ports (DHCP snooping, port security): then DHCP replies get
/// lost. Once requests went unanswered, they ask for broadcast replies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedSwitch {
    /// The trunk.
    pub trunk: String,
    /// The VLAN of the network.
    pub vid: u16,
    /// The VLAN on the trunk; `None` for untagged.
    pub local: Option<u16>,
    /// Since when (ms since the Unix epoch).
    pub since_ms: u64,
    /// DHCP requests from there ask for broadcast replies (some went
    /// unanswered).
    #[serde(default)]
    pub broadcast: bool,
    /// Clients (MAC addresses) whose DHCP requests go unanswered even so.
    #[serde(default)]
    pub lost: Vec<String>,
}

impl SharedSwitch {
    /// The VLAN on the trunk in words ("VLAN 114", "untagged").
    pub fn here(&self) -> String {
        self.local
            .map_or_else(|| "untagged".to_string(), |l| format!("VLAN {l}"))
    }

    /// The warning, while DHCP replies get lost.
    pub fn warning(&self) -> Option<String> {
        let first = self.lost.first()?;
        let more = match self.lost.len() {
            1 => String::new(),
            n => format!(" and {} more", n - 1),
        };
        Some(format!(
            "DHCP replies for {} (VLAN {} of the network) at trunk {} get lost, also as broadcasts (requests of {first}{more} unanswered): this trunk and a peer's are in one switch network, and the switch sends the replies elsewhere (DHCP snooping, UniFi \"Rogue DHCP Server Detection\", port security). Turn that off for these VLANs.",
            self.here(),
            self.vid,
            self.trunk
        ))
    }

    /// One note per trunk in `list` (harmless as such).
    pub fn notes(list: &[Self]) -> Vec<String> {
        let mut trunks: Vec<&str> = list.iter().map(|s| s.trunk.as_str()).collect();
        trunks.dedup();
        trunks
            .into_iter()
            .map(|trunk| {
                let of: Vec<&Self> = list.iter().filter(|s| s.trunk == trunk).collect();
                let vlans: Vec<String> = of
                    .iter()
                    .map(|s| match s.local {
                        Some(l) => format!("{} ({l} here)", s.vid),
                        None => format!("{} (untagged here)", s.vid),
                    })
                    .collect();
                let mut note = format!(
                    "Trunk {trunk} is in one switch network with a peer: VLAN {} also arrive{} unmapped (harmless without DHCP snooping or port security)",
                    vlans.join(", "),
                    if vlans.len() == 1 { "s" } else { "" }
                );
                let broadcast: Vec<String> =
                    of.iter().filter(|s| s.broadcast).map(|s| s.here()).collect();
                if !broadcast.is_empty() {
                    note.push_str(&format!(
                        "; DHCP from {} asks for broadcast replies (requests went unanswered)",
                        broadcast.join(", ")
                    ));
                }
                note
            })
            .collect()
    }
}

/// The name of the network in `/etc/wanderlan` itself.
pub const DEFAULT_NETWORK: &str = "default";
/// The longest name of a network.
pub const MAX_NETWORK_NAME_LEN: usize = 12;

/// Why `name` cannot be the name of a further network of a box, if it
/// cannot: lowercase letters, digits and `-` (not first), at most
/// [`MAX_NETWORK_NAME_LEN`] characters, not [`DEFAULT_NETWORK`].
pub fn network_name_error(name: &str) -> Option<String> {
    if name == DEFAULT_NETWORK {
        return Some(format!(
            "\"{DEFAULT_NETWORK}\" is the network in /etc/wanderlan itself"
        ));
    }
    let valid = !name.is_empty()
        && name.len() <= MAX_NETWORK_NAME_LEN
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-');
    (!valid).then(|| {
        format!(
            "\"{name}\" is no network name: lowercase letters, digits and - (not first), at most {MAX_NETWORK_NAME_LEN} characters"
        )
    })
}

fn default_network() -> String {
    DEFAULT_NETWORK.to_string()
}

fn default_tag() -> char {
    crate::topology::DEFAULT_TAG
}

fn default_bridge() -> String {
    crate::BRIDGE_NAME.to_string()
}

/// The local breakout of one VLAN in one segment of this site.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BreakoutStatus {
    /// The VLAN (in the network).
    pub vid: u16,
    /// The bridge of the segment.
    pub bridge: String,
    /// The router end (`wlbo<vid>`).
    pub router: String,
    /// The configured uplink; `None`: the default route.
    pub uplink: Option<String>,
    /// The exceptions (through the tunnel).
    pub except: Vec<String>,
    /// How IPv4 leaves.
    pub ipv4: BreakoutFamily,
    /// How IPv6 leaves.
    pub ipv6: BreakoutFamily,
    /// Frames go to its router: the veth pair is in place (up, in its bridge
    /// and VLAN), a family breaks out, and the BPF programs of the trunk
    /// ports send it what leaves the network (only once everything else of
    /// it is in place).
    pub ready: bool,
    /// Another firewall on this box drops forwarded packets: the breakout
    /// cannot work until it accepts them.
    #[serde(default)]
    pub blocked: Option<String>,
    /// Receive rate of the router in bit/s (from the devices, out to the
    /// internet).
    pub rx_bps: u64,
    /// Transmit rate in bit/s (answers to the devices).
    pub tx_bps: u64,
    /// The counters of the router.
    pub traffic: Traffic,
    /// UPnP and NAT-PMP of the VLAN, where it has them.
    #[serde(default)]
    pub upnp: Option<UpnpStatus>,
    /// The IPv6 routers of the VLAN the box learned (where IPv6 breaks
    /// out): IPv6 to them breaks out, the youngest first.
    #[serde(default)]
    pub routers6: Vec<Router6>,
    /// Why the VLAN learns no new IPv6 router for now: it learned as many
    /// new ones within the hour as a VLAN may (forged advertisements?);
    /// missing where it learns them, and from a daemon before 1.5.2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routers6_full: Option<String>,
    /// Its fast path: "on" (established connections skip connection
    /// tracking, routing and the firewall of the box), or "off: <why>"
    /// (the setting, the kernel); `None` from an older daemon.
    #[serde(default)]
    pub fastpath: Option<String>,
    /// Its breakout check, where it is on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check: Option<BreakoutCheckStatus>,
    /// What to know of its settings: the site may switch strict mode off by
    /// itself.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// The breakout check of one VLAN (see `wanderlan_core::fwcheck`): whether
/// the firewall of the server site would let the new connections of the
/// breakout out, tested through the tunnel; what it refuses is cut.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BreakoutCheckStatus {
    /// Where the test packet ends: "firewall" (TTL 1), "behind" (TTL 2) or
    /// "destination".
    pub mode: String,
    /// How it checks: "fast" (a connection runs while it is tested) or
    /// "strict" (it waits for the verdict); `None` from an older daemon,
    /// which knows only the first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check_mode: Option<String>,
    /// What no answer means: "block" or "allow".
    pub silent: String,
    /// How long a verdict holds for new connections (seconds).
    pub remember_secs: u32,
    /// How long an "allowed" holds from its test on while the server is
    /// away (seconds; strict only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outage_secs: Option<u32>,
    /// How long a test waits for an answer (milliseconds).
    pub wait_ms: u32,
    /// The gateways of the server site that decide (`check_gateway`), in
    /// their order; empty: the gateway each device uses.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gateways: Vec<CheckedGateway>,
    /// Why new connections pass without a test right now (the tunnel to
    /// the server is down, the box lacks a kernel module, ...); `None`:
    /// the check runs. Never in strict mode, where nothing passes without a
    /// test ([`Self::closed`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paused: Option<String>,
    /// Why the breakout is closed for new connections right now (strict
    /// only); `None`: it is open.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closed: Option<CheckClosed>,
    /// The connections that wait for their verdict (strict only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub held: Option<CheckHeld>,
    /// New connections refused without a verdict (strict only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refused_closed: Option<CheckRefused>,
    /// The firewall drops in silence what it does not let out (strict
    /// only): each refused connection waits the whole `wait_ms`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub silent_firewall: bool,
    /// Connections tested.
    pub checked: u64,
    /// Of them let through by the firewall.
    pub passed: u64,
    /// Refused by an answer (TCP reset, ICMP unreachable).
    pub refused: u64,
    /// Without an answer (refused or passed as `silent` says).
    pub unanswered: u64,
    /// Connections that passed without a test (too many at once, a
    /// protocol other than TCP, UDP and ICMP, the check paused).
    pub unchecked: u64,
    /// Connections cut.
    pub cut: u64,
    /// The last connections it cut, the newest first (at most
    /// [`BreakoutCheckStatus::RECENT`]).
    #[serde(default)]
    pub recent: Vec<CheckedFlow>,
}

impl Status {
    /// The peers that run a version of wanderlan before `least`, each with
    /// it (`site3 runs 1.4.0 (c463aa1)`): they refuse a network with keys
    /// of that release. A peer whose version is not known is not among them.
    pub fn before_release(&self, least: (u32, u32, u32)) -> Vec<String> {
        self.peers
            .iter()
            .filter_map(|p| {
                let version = p.version.as_deref()?;
                if crate::at_least(version, least) {
                    return None;
                }
                Some(if version.is_empty() {
                    format!("{} runs an older version", p.name)
                } else {
                    format!("{} runs {version}", p.name)
                })
            })
            .collect()
    }

    /// Why a network with `new` breakout checks is not to be applied yet,
    /// where that `running` has none with the keys of release
    /// [`crate::config::BreakoutCheck::KEYS_SINCE`]: the peers that cannot
    /// read them.
    pub fn strict_check_too_new(
        &self,
        running: &crate::config::Network,
        new: &crate::config::Network,
    ) -> Option<String> {
        let has = |n: &crate::config::Network| {
            n.sites
                .iter()
                .any(|s| s.breakout.values().any(|b| b.check.has_new_keys()))
        };
        if has(running) || !has(new) {
            return None;
        }
        let old = self.before_release(crate::config::BreakoutCheck::KEYS_SINCE);
        (!old.is_empty()).then(|| {
            format!(
                "{}, which cannot read check_mode, check_gateway and check_outage and would refuse the whole network: update it first",
                old.join(", ")
            )
        })
    }
}

impl BreakoutCheckStatus {
    /// The most connections in `recent`.
    pub const RECENT: usize = 8;

    /// Whether new connections wait for their verdict.
    pub fn strict(&self) -> bool {
        self.check_mode.as_deref() == Some("strict")
    }
}

/// A strict breakout that is closed for new connections
/// ([`BreakoutCheckStatus::closed`]). Running ones go on.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckClosed {
    /// "server_away" (the server does not answer, no tunnel leads to it),
    /// "no_gateway" (none of `check_gateway` answers) or "not_ready" (the
    /// check does not run on this box).
    pub reason: String,
    /// The reason in words.
    pub text: String,
    /// Since when (seconds since the epoch).
    pub since: u64,
    /// So many targets still work: they were let through within
    /// `outage_secs`.
    pub remembered: u64,
    /// The last of them does for that many seconds.
    pub remembered_secs: u32,
}

/// The new connections of a strict breakout that wait
/// ([`BreakoutCheckStatus::held`]).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckHeld {
    /// Waiting now.
    pub now: u64,
    /// That waited, since the check began.
    pub total: u64,
    /// How long they waited in the last ten minutes, on average and at most
    /// (milliseconds); `None`: none did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_mean_ms: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_max_ms: Option<u32>,
}

/// New connections a strict breakout refused without a verdict, by their
/// reason ([`BreakoutCheckStatus::refused_closed`]). What a device sends
/// again counts again.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckRefused {
    /// The server was away, its tunnel came up a moment ago and a test got no
    /// answer, or the check did not run.
    pub server_away: u64,
    /// No gateway answered.
    pub no_gateway: u64,
    /// Too many at once.
    pub too_many: u64,
    /// Neither TCP, UDP nor a ping.
    pub protocol: u64,
    /// TCP that does not begin a connection (one from before a restart of
    /// the box).
    pub not_syn: u64,
}

impl CheckRefused {
    /// Each reason in words with its count, those that occurred.
    pub fn reasons(&self) -> Vec<(&'static str, u64)> {
        [
            ("server away", self.server_away),
            ("no gateway", self.no_gateway),
            ("too many", self.too_many),
            ("protocol", self.protocol),
            ("not a new connection", self.not_syn),
        ]
        .into_iter()
        .filter(|(_, n)| *n > 0)
        .collect()
    }
}

/// A gateway the breakout check asks.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckedGateway {
    /// As configured: its address, or its MAC address.
    pub gateway: String,
    /// Its MAC address; `None`: it does not answer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
}

/// A connection the breakout check cut.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckedFlow {
    /// When (seconds since the epoch).
    pub at: u64,
    /// The device (its IP address).
    pub device: String,
    /// "tcp", "udp", "icmp" or "icmpv6".
    pub proto: String,
    /// The destination: address, and port for TCP and UDP
    /// (`203.0.113.5:25`, `[2001:db8::5]:25`).
    pub destination: String,
    /// What the firewall answered: "tcp reset", "icmp unreachable
    /// <type>/<code>", "no answer".
    pub answer: String,
}

/// One local breakout of a client as the client reports it to its server
/// (with the control port, see `wanderland`'s `sync_net`): only the client
/// knows what it does, its server shows it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportedBreakout {
    /// The VLAN (in the network).
    pub vid: u16,
    /// The bridge of its segment, where that is not the default one of the
    /// client.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub segment: Option<String>,
    /// How IPv4 leaves.
    pub ipv4: BreakoutFamily,
    /// How IPv6 leaves.
    pub ipv6: BreakoutFamily,
    /// Frames go to its router ([`BreakoutStatus::ready`]).
    pub ready: bool,
    /// Another firewall on the client drops forwarded packets
    /// ([`BreakoutStatus::blocked`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked: Option<String>,
    /// Its breakout check ([`BreakoutStatus::check`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check: Option<BreakoutCheckStatus>,
    /// What this site (the server) has to say of it: the client runs fast
    /// where the network says strict, or may switch strict mode off by
    /// itself. (Not from the client: it reports none.)
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

impl ReportedBreakout {
    /// What a client reports of one of its breakouts; `bridge` is the
    /// client's default one.
    pub fn of(b: &BreakoutStatus, bridge: &str) -> Self {
        Self {
            vid: b.vid,
            segment: (b.bridge != bridge).then(|| b.bridge.clone()),
            ipv4: b.ipv4.clone(),
            ipv6: b.ipv6.clone(),
            ready: b.ready,
            blocked: b.blocked.clone(),
            check: b.check.clone(),
            notes: Vec::new(),
        }
    }
}

/// The local breakouts of a client of this site, as it reported them last.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientBreakouts {
    /// The client (its name).
    pub site: String,
    /// Its identity.
    pub site_id: String,
    /// Seconds since its report.
    pub age_secs: u64,
    /// No report came for a long time (the client is gone, or stopped):
    /// what it says may be old.
    pub stale: bool,
    /// Its breakouts, by segment and VLAN.
    pub breakouts: Vec<ReportedBreakout>,
}

/// A port forward of this site as it is on this box.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForwardStatus {
    /// Its place in the forwards of the site (from 0), in the running
    /// configuration.
    pub index: usize,
    /// `TCP 443 → 10.20.0.5:8443`.
    pub summary: String,
    /// In place: its router is ready and the uplink takes it.
    pub active: bool,
    /// Why it is not (switched off, IPv6 without a breakout, no uplink, its
    /// router not ready yet).
    #[serde(default)]
    pub reason: Option<String>,
    /// The interface it comes in at.
    #[serde(default)]
    pub uplink: Option<String>,
    /// The addresses of that interface it is reached at (its family).
    #[serde(default)]
    pub addresses: Vec<String>,
    /// What to know: only a private address (forward the port at the
    /// router in front too), the box listens on the port itself, another
    /// firewall drops forwarded packets.
    #[serde(default)]
    pub notes: Vec<String>,
}

/// An IPv6 router of the VLAN of a breakout, learned from its router
/// advertisements or its neighbour advertisements with the router flag.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Router6 {
    /// Its MAC address.
    pub mac: String,
    /// How long ago it was seen first, in seconds (it counts for 2 hours
    /// from then, and is learned anew with its next advertisement).
    pub age_secs: u64,
}

/// The gateway of a breakout with UPnP: what its devices opened, and how
/// that reaches the internet.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpnpStatus {
    /// The ports the devices opened.
    pub mappings: Vec<crate::upnp::PortMapping>,
    /// The address outside, as the devices are told.
    pub external: Option<String>,
    /// How the ports reach the internet: directly (a public address), or
    /// through the router in front (its UPnP), or why only up to it.
    pub upstream: String,
    /// NAT-PMP answered too (else only UPnP).
    #[serde(default = "nat_pmp_default")]
    pub natpmp: bool,
    /// The devices with ports, as the box last saw them.
    #[serde(default)]
    pub devices: Vec<UpnpDevice>,
}

/// Answer to [`Request::UpnpClose`]: the ports that were closed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpnpClosed {
    /// The ports closed.
    pub closed: Vec<crate::upnp::PortMapping>,
}

/// The files of one network in a backup ([`Request::Backup`],
/// [`Request::Restore`]), as they are in its state directory. Their
/// `Debug` leaves out the secrets.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkFiles {
    /// `identity`: the private key of this box in the network.
    pub identity: String,
    /// The confirmed `network.toml`.
    pub network: String,
    /// The confirmed `local.toml`.
    pub local: String,
    /// `signatures`.
    #[serde(default)]
    pub signatures: String,
    /// `network-names`: the names of the network (a backup of an older
    /// version has none).
    #[serde(default)]
    pub network_names: String,
    /// `invites.json`: the open invitations of this site.
    #[serde(default)]
    pub invites: String,
    /// `measured.json`: the rates measured towards the peers.
    #[serde(default)]
    pub measured: String,
}

impl std::fmt::Debug for NetworkFiles {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetworkFiles")
            .field("identity", &"(secret)")
            .field("network", &self.network)
            .field("local", &self.local)
            .field("signatures", &self.signatures)
            .field("network_names", &self.network_names)
            .field("invites", &"(secret)")
            .field("measured", &self.measured)
            .finish()
    }
}

/// Answer to [`Request::Backup`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkBackup {
    /// The name of this box's site in the network.
    pub site: String,
    /// The revision of the confirmed network.
    pub revision: u64,
    /// The files.
    #[serde(flatten)]
    pub files: NetworkFiles,
}

/// Parameters of [`Request::Restore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreParams {
    /// The files of the backup.
    #[serde(flatten)]
    pub files: NetworkFiles,
    /// The trunk of this box instead of the default trunk of the backup
    /// (other hardware); the trunks of single tunnels with a port this box
    /// does not have are dropped (those tunnels use the default trunk).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trunk: Option<String>,
}

/// Answer to [`Request::Restore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Restored {
    /// The name of this box's site in the network.
    pub site: String,
    /// The revision of the network as restored.
    pub revision: u64,
    /// How many sites the network has.
    pub sites: usize,
    /// What was changed on the way in (`trunk`) and what this box lacks,
    /// a sentence each.
    #[serde(default)]
    pub notes: Vec<String>,
}

/// A device with ports at a breakout: whether it is still there (it
/// answers ARP). One gone for 10 minutes loses its ports.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpnpDevice {
    /// Its address in the VLAN.
    pub address: String,
    /// Its MAC address, once it answered.
    pub mac: Option<String>,
    /// Since when it does not answer (seconds since the epoch).
    pub missing_since: Option<u64>,
}

fn nat_pmp_default() -> bool {
    true
}

/// One family of a breakout: the interface it leaves by, or why it goes
/// through the tunnel.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BreakoutFamily {
    /// The interface it leaves by.
    pub dev: Option<String>,
    /// The next hop of a fixed uplink.
    pub gateway: Option<String>,
    /// Why it does not break out (it goes through the tunnel).
    pub reason: Option<String>,
}

/// An interface of this box as an uplink.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UplinkStatus {
    /// Interface name.
    pub name: String,
    /// Operationally up.
    pub up: bool,
    /// Its addresses.
    pub addresses: Vec<String>,
    /// The gateway of its IPv4 default route (`"direct"` without one).
    pub gateway4: Option<String>,
    /// The same for IPv6.
    pub gateway6: Option<String>,
    /// The box's own traffic leaves by it (IPv4, IPv6).
    pub default4: bool,
    /// The same for IPv6.
    pub default6: bool,
    /// A point-to-point link (e.g. a WireGuard interface): an uplink
    /// without a default route of its own.
    #[serde(default)]
    pub pointopoint: bool,
}

fn online_default() -> bool {
    true
}

/// Severity of an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    /// Informational.
    Info,
    /// Something needs attention.
    Warn,
    /// Something failed.
    Error,
}

/// An entry of the event log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    /// Unix time in milliseconds.
    pub time_ms: u64,
    /// Severity.
    pub level: Level,
    /// Peer the event is about, if any.
    pub peer: Option<String>,
    /// Message in plain language.
    pub message: String,
}

/// A network interface of the host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Interface {
    /// Name.
    pub name: String,
    /// Kernel kind ("" for physical interfaces).
    pub kind: String,
    /// Administratively up.
    pub up: bool,
    /// Master device, if attached to a bridge or bond.
    pub master: Option<String>,
    /// MTU.
    pub mtu: u32,
    /// True if the interface was created by wanderlan.
    pub managed: bool,
    /// The peers whose tunnel leaves this host through this interface, as
    /// the kernel routes it. Bridged, it no longer carries this host's own
    /// traffic, so these tunnels would drop.
    #[serde(default)]
    pub carries: Vec<String>,
}

/// Devices the kernel creates by itself when a tunnel module is loaded
/// (`ip_gre` creates `gre0`, `gretap0` and `erspan0`). They carry no traffic
/// and are never offered as a trunk.
pub const KERNEL_FALLBACK_DEVICES: [&str; 9] = [
    "gre0", "gretap0", "erspan0", "ip6gre0", "ip6tnl0", "sit0", "tunl0", "ip_vti0", "ip6_vti0",
];

impl Interface {
    /// True for an interface worth showing in a list of possible trunks:
    /// not the loopback, not created by wanderlan, not a kernel fallback
    /// device.
    pub fn is_listed(&self) -> bool {
        self.name != "lo" && !self.managed && !KERNEL_FALLBACK_DEVICES.contains(&self.name.as_str())
    }

    /// True for an interface that can be the trunk: physical or a VLAN,
    /// bond or veth device, not created by wanderlan, not attached to another
    /// bridge or bond (attached to one of wanderlan's own bridges is fine).
    /// `interfaces` are those of the host: they tell which are wanderlan's.
    pub fn is_trunk_candidate(&self, interfaces: &[Interface]) -> bool {
        let kind_ok = matches!(self.kind.as_str(), "" | "vlan" | "bond" | "veth");
        self.is_listed() && kind_ok && self.foreign_master(interfaces).is_none()
    }

    /// The bridge or bond it is attached to, unless that is one of
    /// wanderlan's own (by its alias, whatever its name: `bridge` in
    /// `local.toml` names the one of the default trunk). `interfaces` are
    /// those of the host.
    pub fn foreign_master(&self, interfaces: &[Interface]) -> Option<&str> {
        self.master
            .as_deref()
            .filter(|m| !interfaces.iter().any(|i| i.name == *m && i.managed))
    }
}

/// Parameters of [`Request::History`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryParams {
    /// Only what came after this time (ms since the Unix epoch); without
    /// it, the whole hour.
    #[serde(default)]
    pub since_ms: Option<u64>,
}

/// What the daemon recorded for the graphs ([`Request::History`]).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct History {
    /// The daemon's clock now (ms since the Unix epoch).
    pub now_ms: u64,
    /// When the daemon started (ms): another value means another history.
    pub started_ms: u64,
    /// How often the traffic is sampled (ms).
    pub interval_ms: u64,
    /// Per direct peer: the traffic of its tunnel and its round trips.
    pub peers: Vec<PeerHistory>,
    /// Per trunk port: its traffic.
    pub trunks: Vec<PortHistory>,
}

/// The history of one peer.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PeerHistory {
    /// The peer.
    pub name: String,
    /// The traffic of its tunnel: in = from the peer, out = to it.
    pub traffic: Vec<TrafficPoint>,
    /// Every control probe: its round trip, or lost.
    pub rtt: Vec<RttPoint>,
}

/// The history of one trunk port.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PortHistory {
    /// The port.
    pub port: String,
    /// Its traffic: in = into the bridge, out = out of it.
    pub traffic: Vec<TrafficPoint>,
}

/// One sample: `[at_ms, rx_bps, tx_bps]` (an array on the wire).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficPoint(pub u64, pub u64, pub u64);

impl TrafficPoint {
    /// When (ms since the Unix epoch).
    pub fn at(&self) -> u64 {
        self.0
    }
}

/// One probe: `[at_ms, round trip in ms]`, `null` for a lost one.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct RttPoint(pub u64, pub Option<f32>);

/// Traffic per VLAN on the ports of this site's bridges.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VlanTraffic {
    /// True if the bridges count per VLAN and port.
    pub available: bool,
    /// Why not, or what is missing.
    pub note: Option<String>,
    /// One entry per port and VLAN, sorted by port, then VLAN.
    pub ports: Vec<VlanPortTraffic>,
    /// When the rates were sampled (ms since the Unix epoch); `None` for
    /// counters without rates (the sampler had not caught up yet).
    #[serde(default)]
    pub sampled_ms: Option<u64>,
}

/// Traffic of one VLAN on one bridge port. Received: from the port into the
/// bridge (e.g. from the peer); sent: from the bridge out of the port.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VlanPortTraffic {
    /// Bridge port (`vx-<peer>` or a trunk port).
    pub port: String,
    /// The peer behind a tunnel port; `None` for a trunk port.
    pub peer: Option<String>,
    /// The VLAN of the network (the source VLAN).
    pub vid: u16,
    /// Receive rate in bit/s.
    pub rx_bps: u64,
    /// Transmit rate in bit/s.
    pub tx_bps: u64,
    /// Bytes received.
    pub rx_bytes: u64,
    /// Bytes sent.
    pub tx_bytes: u64,
    /// Packets received.
    pub rx_packets: u64,
    /// Packets sent.
    pub tx_packets: u64,
}

/// A learned MAC address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacEntry {
    /// MAC address (lowercase, colon separated).
    pub mac: String,
    /// VLAN.
    pub vlan: Option<u16>,
    /// Bridge port.
    pub port: String,
    /// Seconds since the entry was last updated.
    pub age_secs: Option<u64>,
    /// The site behind a tunnel port; `None` for a port of this site.
    #[serde(default)]
    pub peer: Option<String>,
    /// The IP addresses the device sent from (ARP, neighbour discovery),
    /// the latest first.
    #[serde(default)]
    pub ips: Vec<String>,
    /// The name the device gave in its DHCP request.
    #[serde(default)]
    pub name: Option<String>,
    /// The vendor of its network card (from the IEEE list of the package
    /// ieee-data); none for a random (locally administered) MAC.
    #[serde(default)]
    pub vendor: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_compression_reads_as_a_line() {
        let both = CompressStatus {
            sends: true,
            peer_decodes: true,
            decodes: true,
            ..Default::default()
        };
        assert_eq!(both.text(), "both ways (all but TCP)");
        let old_peer = CompressStatus {
            decodes: true,
            ..Default::default()
        };
        assert_eq!(
            old_peer.text(),
            "from the peer only (it does not decode: an older version, or off there)"
        );
        let off = CompressStatus {
            decodes: true,
            off: true,
            undecodable: 3,
            ..Default::default()
        };
        assert_eq!(
            off.text(),
            "off here (WANDERLAN_COMPRESS=0); 3 packets did not decode (dropped, all tunnels of the network)"
        );
        let waiting = CompressStatus {
            sends: true,
            peer_decodes: true,
            failed: 1,
            ..Default::default()
        };
        assert_eq!(
            waiting.text(),
            "to the peer only (this box does not decode yet); 1 packets failed to compress (dropped, all tunnels of the network)"
        );
    }

    #[test]
    fn the_table_reads_as_a_line() {
        let off = CompressTable {
            off: true,
            ..Default::default()
        };
        assert_eq!(off.text(), "off here (WANDERLAN_COMPRESS_TABLE=0)");
        let on = CompressTable {
            sends: true,
            peer_decodes: true,
            entries: 12,
            defining: 1,
            received: 9,
            sent_short: 1000,
            sent_defining: 20,
            sent_without: 5,
            received_short: 900,
            received_defining: 18,
            dropped: 2,
            ..Default::default()
        };
        assert_eq!(
            on.text(),
            "12 entries to the peer (1 defining), 9 from it; sent 1000 short, 20 defining, 5 without; received 900 short, 18 defining; 2 short packets dropped (no entry here)"
        );
        let old = CompressTable {
            waiting_secs: 0,
            ..Default::default()
        };
        assert!(
            old.text()
                .starts_with("none to the peer (it does not decode the table")
        );
    }

    #[test]
    fn the_lanes_of_a_tunnel_read_as_a_line_and_one_per_lane() {
        let lane = |lane, state: &str| LaneStatus {
            lane,
            state: state.into(),
            port: 51824 + u16::from(lane),
            wire_port: Some(61000 + u16::from(lane)),
            handshake_secs: Some(40),
            rx_bytes: 1_200_000_000,
            tx_bytes: 900_000_000,
            ..LaneStatus::default()
        };
        let mut wg = WgPeerStatus {
            handshake_secs: Some(12),
            lanes: Some(LanesStatus {
                offer: 3,
                set: Some(3),
                peer_offer: Some(4),
                peer_follow: true,
                agreed: 3,
                role: "client".into(),
                lanes: vec![lane(1, "up"), lane(2, "waiting")],
                ..LanesStatus::default()
            }),
            ..WgPeerStatus::default()
        };
        assert_eq!(wg.label(), "WireGuard, 2 of 3 lanes up");
        let lanes = wg.lanes.as_mut().unwrap();
        lanes.lanes[1].state = "up".into();
        assert_eq!(wg.label(), "WireGuard, 3 lanes");
        let lanes = wg.lanes.as_ref().unwrap();
        assert_eq!(
            lanes.text(),
            "3 lanes (set here 3, the peer follows), this site the lane client"
        );
        // One end has a number, the other one none: what holds.
        let fixed = |decides: &str, set| LanesStatus {
            set,
            decides: decides.into(),
            ..lanes.clone()
        };
        assert_eq!(
            fixed("here", Some(3)).text(),
            "3 lanes (set here 3, the peer follows), this site the lane client; the number set here holds for both directions"
        );
        let peer = LanesStatus {
            peer_follow: false,
            peer_offer: Some(3),
            ..fixed("peer", None)
        };
        assert_eq!(
            peer.text(),
            "3 lanes (not set here, the peer 3), this site the lane client; the number set at the other end holds for both directions"
        );
        // Set at neither end: four with the lane relay at both ends, else
        // one, and why.
        let neither = LanesStatus {
            offer: 4,
            follow: true,
            peer_offer: Some(4),
            peer_follow: true,
            relay: true,
            peer_relay: true,
            agreed: 4,
            role: "server".into(),
            ..LanesStatus::default()
        };
        assert_eq!(
            neither.text(),
            "4 lanes (not set here, the peer follows, lane relay at both ends), this site the lane server"
        );
        let fewer = LanesStatus {
            decides: "auto".into(),
            active: Some(2),
            peer_active: Some(4),
            ..neither.clone()
        };
        assert_eq!(
            fewer.text(),
            "4 lanes (not set here, the peer follows, lane relay at both ends), this site the lane server; this site sends on 2 of them"
        );
        let unshaped = LanesStatus {
            relay: false,
            relay_why: Some("this box shapes its tunnels (shape)".into()),
            agreed: 1,
            ..neither.clone()
        };
        assert_eq!(
            unshaped.text(),
            "1 lane (not set here, the peer follows), this site the lane server; fewer than 4: this box shapes its tunnels (shape)"
        );
        let port = LanesStatus {
            offer: 3,
            fewer: Some("UDP 51827 is in use on this box".into()),
            peer_offer: Some(2),
            peer_relay: false,
            agreed: 1,
            ..neither
        };
        assert_eq!(
            port.why_fewer(),
            [
                "this site offers 3: UDP 51827 is in use on this box",
                "the peer offers 2",
                "the peer runs no lane relay on the tunnel"
            ]
        );
        assert_eq!(
            lanes.lanes[0].text(),
            "lane 2: up, handshake 40 s ago, 1.2 GB in, 900.0 MB out, UDP 51825 (61001 on the wire)"
        );
        // A lane that failed alone says so, and when it takes another port.
        let failed = LaneStatus {
            handshake_secs: None,
            rx_bytes: 0,
            tx_bytes: 1480,
            failed: 2,
            retry_secs: Some(200),
            ..lane(2, "waiting")
        };
        assert_eq!(
            failed.text(),
            "lane 3: waiting (no handshake in time 2 times in a row: on a new port, another in 4 min without one), 0 B in, 1.5 KB out, UDP 51826 (61002 on the wire)"
        );
        // What auto does.
        let auto = LanesAutoStatus {
            on: true,
            cores: 4,
            core_busy: Some(63),
            why: "gain".into(),
            why_text: "8 instead of 4 (they carry 23 % more, by 6 comparisons)".into(),
            since_secs: 700,
            test: "waiting".into(),
            test_secs: Some(45),
            settings: BTreeMap::from([
                (
                    "lanes_max".into(),
                    LaneSettingStatus {
                        value: Some("8".into()),
                        from: "box".into(),
                    },
                ),
                (
                    "lanes_gain".into(),
                    LaneSettingStatus {
                        value: Some("10%".into()),
                        from: "default".into(),
                    },
                ),
            ]),
            ..LanesAutoStatus::default()
        };
        assert_eq!(
            auto.text(),
            "8 instead of 4 (they carry 23 % more, by 6 comparisons), 12 min ago; tests again in 45 s at the earliest; 4 cores at the end with fewer, the busiest here at 63 %; lanes_max = 8 (set for the box)"
        );
        let test = |test: &str, secs, pairs| {
            let auto = LanesAutoStatus {
                on: true,
                why_text: "4 (to start with, nothing is measured yet)".into(),
                since_secs: 80,
                test: test.into(),
                test_of: (test == "running").then_some((2, 4)),
                test_secs: secs,
                test_pairs: pairs,
                ..LanesAutoStatus::default()
            };
            auto.text()
        };
        let start = "4 (to start with, nothing is measured yet), 80 s ago";
        assert_eq!(
            [
                test("running", None, Some(0)),
                test("running", None, Some(5)),
                test("waiting", Some(8), Some(6)),
                test("no-load", None, Some(1)),
            ],
            [
                format!("{start}; compares 2 and 4 lanes right now"),
                format!("{start}; compares 2 and 4 lanes right now (compared 5 times so far)"),
                format!("{start}; tests again in 8 s at the earliest (compared 6 times so far)"),
                format!(
                    "{start}; the next test waits for a transfer that fills the line for 20 s (compared once so far)"
                ),
            ]
        );
        let none = LanesAutoStatus {
            why_not: Some("4 is set at the other end".into()),
            ..LanesAutoStatus::default()
        };
        assert_eq!(none.text(), "finds no number: 4 is set at the other end");
        // Without lanes nothing of them is in the JSON (older clients and
        // daemons read the rest as before).
        let plain = serde_json::to_value(WgPeerStatus::default()).unwrap();
        assert!(plain.get("lanes").is_none());
        let back: WgPeerStatus =
            serde_json::from_value(serde_json::to_value(&wg).unwrap()).unwrap();
        assert_eq!(back, wg);
    }

    /// docs/api.md names every method, with an example request the daemon
    /// reads as that method ([`Request::method`] names it so too).
    #[test]
    fn the_api_reference_names_every_method() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/api.md");
        let doc = std::fs::read_to_string(&path).expect("docs/api.md");
        // Every method there is: serde lists them for an unknown one.
        let unknown = serde_json::from_str::<Request>(r#"{"method":"?"}"#)
            .unwrap_err()
            .to_string();
        let (_, listed) = unknown.split_once("expected one of ").expect(&unknown);
        let methods: Vec<&str> = listed.split('`').skip(1).step_by(2).collect();
        assert!(methods.len() > 20, "{unknown}");
        let mut examples = std::collections::BTreeSet::new();
        for line in doc.lines().map(str::trim) {
            if !line.starts_with(r#"{"id":"#) || !line.contains(r#""method""#) {
                continue;
            }
            let envelope: RequestEnvelope =
                serde_json::from_str(line).unwrap_or_else(|e| panic!("{line}: {e}"));
            let raw: serde_json::Value = serde_json::from_str(line).unwrap();
            assert_eq!(raw["method"], envelope.request.method(), "{line}");
            examples.insert(envelope.request.method());
        }
        let missing: Vec<&str> = methods
            .iter()
            .copied()
            .filter(|m| !examples.contains(m) || !doc.contains(&format!("| `{m}` |")))
            .collect();
        assert!(
            missing.is_empty(),
            "docs/api.md lacks a row and an example request of {missing:?}"
        );
        // A method with parameters needs them, also where all are optional.
        assert!(serde_json::from_str::<Request>(r#"{"method":"perf"}"#).is_err());
        assert!(serde_json::from_str::<Request>(r#"{"method":"perf","params":{}}"#).is_ok());
    }

    #[test]
    fn durations_and_codes_in_words() {
        assert_eq!(duration_words(INVITE_VALID_SECS), "1 d");
        assert_eq!(duration_words(23 * 3600 + 10 * 60 + 5), "23 h 10 min");
        assert_eq!(duration_words(2 * 3600), "2 h");
        assert_eq!(duration_words(8 * 86_400 + 3 * 3600), "8 d 3 h");
        assert_eq!(duration_words(90 * 60), "1 h 30 min");
        assert_eq!(duration_words(59), "59 s");
        assert_eq!(code_start("K7F3Q-9QX2M"), "K7F3Q-…");
    }

    #[test]
    fn request_json_shape() {
        let req = RequestEnvelope {
            id: 1,
            network: None,
            request: Request::Status,
        };
        assert_eq!(
            serde_json::to_string(&req).unwrap(),
            r#"{"id":1,"method":"status"}"#
        );
        let req = RequestEnvelope {
            network: Some("lab".into()),
            ..req
        };
        assert_eq!(
            serde_json::to_string(&req).unwrap(),
            r#"{"id":1,"network":"lab","method":"status"}"#
        );
        let req: RequestEnvelope =
            serde_json::from_str(r#"{"id":2,"method":"unblock","params":{"port":"vx-a"}}"#)
                .unwrap();
        assert_eq!(
            req.request,
            Request::Unblock(UnblockParams {
                port: "vx-a".into()
            })
        );
        let req: RequestEnvelope = serde_json::from_str(
            r#"{"id":3,"method":"apply","params":{"network":"m","local":"l","timeout_secs":10}}"#,
        )
        .unwrap();
        match req.request {
            Request::Apply(p) => {
                assert_eq!(p.config.network, "m");
                assert_eq!(p.timeout_secs, Some(10));
                assert_eq!(p.base_revision, None);
            }
            other => panic!("unexpected {other:?}"),
        }
        // A dry run of an older client: without its base.
        let req: RequestEnvelope = serde_json::from_str(
            r#"{"id":4,"method":"validate","params":{"network":"m","local":"l"}}"#,
        )
        .unwrap();
        let texts = ConfigInput {
            network: "m".into(),
            local: "l".into(),
        };
        assert_eq!(
            req.request,
            Request::Validate(ValidateParams {
                config: texts.clone(),
                base_revision: None,
                identity: None,
            })
        );
        let with_base = Request::Validate(ValidateParams {
            config: texts.clone(),
            base_revision: Some(7),
            identity: None,
        });
        let text = serde_json::to_string(&with_base).unwrap();
        assert_eq!(
            text,
            r#"{"method":"validate","params":{"network":"m","local":"l","base_revision":7}}"#
        );
        assert_eq!(serde_json::from_str::<Request>(&text).unwrap(), with_base);
        // An older daemon reads the texts alone.
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        let old: ConfigInput = serde_json::from_value(value["params"].clone()).unwrap();
        assert_eq!(old, texts);
    }

    #[test]
    fn server_messages_are_distinguishable() {
        let ev = ServerMessage::Event {
            event: Event {
                time_ms: 1,
                level: Level::Warn,
                peer: Some("a".into()),
                message: "m".into(),
            },
        };
        let text = serde_json::to_string(&ev).unwrap();
        assert!(text.starts_with(r#"{"event":"#));
        assert_eq!(serde_json::from_str::<ServerMessage>(&text).unwrap(), ev);
        let resp = ServerMessage::Response(ResponseEnvelope {
            id: 4,
            result: None,
            error: Some(ApiError::new("nope")),
        });
        let text = serde_json::to_string(&resp).unwrap();
        assert_eq!(text, r#"{"id":4,"error":{"message":"nope"}}"#);
        assert_eq!(serde_json::from_str::<ServerMessage>(&text).unwrap(), resp);
    }

    /// What the programs counted: where this box splits, how often (`-`:
    /// not known, a program of a daemon before or a daemon without
    /// counters); the drops of a trunk only where there were any.
    #[test]
    fn the_counters_in_words() {
        let peer = |more: &str| -> PeerStatus {
            serde_json::from_str(&format!(
                r#"{{"name":"a","address":"192.0.2.1","port":"vx-a","port_state":"up","reachable":true,"macs":0,"rx_bps":0,"tx_bps":0{more}}}"#
            ))
            .unwrap()
        };
        assert_eq!(peer("").split_counts(), None);
        // The size of the packets, only where there is something to say.
        let size = |more: &str| peer(more).size_note();
        assert_eq!(size(r#","pmtu":1500"#), None);
        assert_eq!(
            size(r#","pmtu":1500,"in_order":1452,"split_size":1452"#).as_deref(),
            Some(
                "packets of more than 1452 bytes arrive out of order: what does not fit the path goes in packets of 1452 bytes at most"
            )
        );
        assert_eq!(
            size(r#","pmtu":1500,"in_order":1452"#).as_deref(),
            Some("packets of more than 1452 bytes arrive out of order")
        );
        assert_eq!(
            size(r#","pmtu":1500,"split_size":1400"#).as_deref(),
            Some("what does not fit the path goes in packets of 1400 bytes at most")
        );
        // Its measurement: found, running, both, neither.
        let order = |text: &str| {
            let more = format!(r#","order":{text}"#);
            peer(&more).order.unwrap().text()
        };
        assert_eq!(order("{}"), "not measured yet");
        assert_eq!(
            order(r#"{"found":"all","found_secs":200}"#),
            "all arrive in order, measured 3 min ago"
        );
        assert_eq!(order(r#"{"testing":1500}"#), "measuring 1500 bytes");
        assert_eq!(
            order(
                r#"{"found":"up_to","found_secs":7200,"testing":1500,"answers":84,"late":3,"lost":12,"next_secs":20}"#
            ),
            "the larger ones arrive out of order, measured 2 h ago; measuring 1500 bytes: 3 of 84 came late, 12 lost, on in 20 s"
        );
        assert_eq!(
            order(r#"{"found":"none","found_secs":5}"#),
            "they arrive out of order, whatever their size, measured 5 s ago"
        );
        assert_eq!(peer("").order, None);

        let counted = peer(r#","split_above":1446,"split_frames":12,"ptb_sent":3"#);
        assert_eq!(
            counted.split_counts().as_deref(),
            Some("frames split 12, Packet Too Big sent 3")
        );
        assert_eq!(
            peer(r#","split_above":1446"#).split_counts().as_deref(),
            Some("frames split -, Packet Too Big sent -")
        );
        // Below the IPv6 minimum no Packet Too Big.
        assert_eq!(
            peer(r#","split_above":1000,"split_frames":0"#)
                .split_counts()
                .as_deref(),
            Some("frames split 0")
        );
        // The detour where frames went through it.
        assert_eq!(
            peer(r#","split_above":1386,"split_frames":7,"ptb_sent":0,"detoured":5"#)
                .split_counts()
                .as_deref(),
            Some("frames split 7, Packet Too Big sent 0, through the detour 5")
        );
        assert_eq!(
            peer(r#","split_above":1386,"split_frames":7,"ptb_sent":0,"detoured":0"#)
                .split_counts()
                .as_deref(),
            Some("frames split 7, Packet Too Big sent 0")
        );
        // Split between the boxes, with the bundling and without.
        let between = |more: &str| {
            peer(&format!(
                r#","split_above":1386,"split_between":true{more}"#
            ))
            .fragments_note()
            .unwrap()
        };
        assert!(between("").contains("split between the boxes (the peer puts"));
        assert!(
            between(r#","bundled":true"#)
                .contains("between the boxes, the rest of one in the packet of the next (the peer")
        );
        let bundle = BundleStatus {
            sends: true,
            peer_takes: true,
            takes: true,
            ..BundleStatus::default()
        };
        assert_eq!(bundle.text(), "both ways");
        let bundle = BundleStatus {
            frames: 16_000,
            joined: 15_000,
            alone: 900,
            late: 100,
            wait_mean_us: 140,
            wait_max_us: 1030,
            lost: 3,
            ..bundle
        };
        assert_eq!(
            bundle.text(),
            "both ways; 16000 packets cut, the rest of 15000 in the next one (waited 0.1 ms, at most 1.0 ms); 3 pieces came without their other (all tunnels of the network)"
        );
        let off = BundleStatus {
            off: true,
            peer_takes: true,
            ..BundleStatus::default()
        };
        assert_eq!(off.text(), "off here (WANDERLAN_BUNDLE=0)");
        assert_eq!(peer("").storm_note(), None);
        let storm = peer(
            r#","storm_drops":[{"vlan":20,"dropped":1520,"last_secs":5},{"vlan":30,"dropped":12,"last_secs":300}]"#,
        );
        assert_eq!(
            storm.storm_note().as_deref(),
            Some("VLAN 20: 1520 (now), VLAN 30: 12")
        );
        let trunk = |mapped_drops| PortTraffic {
            name: "ens19".into(),
            rx_bps: 0,
            tx_bps: 0,
            traffic: Traffic::default(),
            mapped_drops,
            hop_drops: None,
            hop_seen: None,
        };
        assert_eq!(trunk(None).mapped_drops_note(), None);
        assert_eq!(trunk(Some(0)).mapped_drops_note(), None);
        assert_eq!(
            trunk(Some(1)).mapped_drops_note().as_deref(),
            Some("1 frame tagged with a mapped source VLAN dropped")
        );
        assert_eq!(
            trunk(Some(7)).mapped_drops_note().as_deref(),
            Some("7 frames tagged with a mapped source VLAN dropped")
        );
        // The guard against VLAN hopping: only what it saw, missing from a
        // daemon before.
        let hops = |hop_drops, hop_seen| PortTraffic {
            hop_drops,
            hop_seen,
            ..trunk(None)
        };
        assert_eq!(hops(None, None).hop_note(), None);
        assert_eq!(hops(Some(0), Some(0)).hop_note(), None);
        assert_eq!(
            hops(Some(2), Some(1)).hop_note().as_deref(),
            Some(
                "2 frames with an inner VLAN tag dropped (VLAN hopping); 1 frame with an inner 802.1ad tag passed untagged"
            )
        );
        let json = serde_json::to_string(&hops(None, None)).unwrap();
        assert!(!json.contains("hop_"), "{json}");
    }

    /// The pacer in words: why it measures nothing, nothing to measure yet,
    /// or what it measures, with the parts it has (from a daemon before:
    /// none of it).
    #[test]
    fn the_pacer_in_words() {
        let none: PacerStatus = serde_json::from_str(r#"{"note":"no maps"}"#).unwrap();
        assert_eq!(none.text(), "none: no maps");
        let idle = PacerStatus {
            budget_percent: Some(0.5),
            lag_ms: Some(3.0),
            ..PacerStatus::default()
        };
        assert_eq!(idle.text(), "measuring; no TCP through it yet");
        let busy = PacerStatus {
            rate_bps: Some(412_345_678),
            bandwidth_bps: Some(479_600_000),
            rtt_ms: Some(18.24),
            rtt_min_ms: Some(17.9),
            in_flight_bytes: Some(1_234_567),
            connections: Some(6),
            own_connections: Some(2),
            retrans_percent_60s: Some(0.314),
            retrans_percent_total: Some(0.12),
            late_segs_60s: Some(40),
            dsack_segs_60s: Some(12),
            not_tcp_percent_60s: Some(3.2),
            lag_ms: Some(42.0),
            ..idle
        };
        assert_eq!(
            busy.text(),
            "measuring: 412mbit (best 480mbit), RTT 18.2 ms (min 17.9 ms), 1.2 MB in flight, \
             6 connections (2 of this box); retransmitted 0.31 % over 60 s, 0.12 % since the \
             start (budget 0.5 %); 40 first sightings, 12 D-SACKs; 3 % not TCP; ticks late by \
             up to 42 ms"
        );
        let quiet = PacerStatus {
            rate_bps: Some(41_234),
            connections: Some(1),
            retrans_percent_60s: Some(0.0),
            ..PacerStatus::default()
        };
        assert_eq!(
            quiet.text(),
            "measuring: 41.2kbit, 1 connection; retransmitted 0.00 % over 60 s (budget off)"
        );
        // What the law does.
        assert_eq!(quiet.steering_text(), None);
        let steered = PacerStatus {
            steering: Some(true),
            paced: Some(true),
            phase: Some("cruise".into()),
            window_bytes: Some(1_234_567),
            edge_bytes: Some(1_300_000),
            class: Some("cubic".into()),
            ..PacerStatus::default()
        };
        assert_eq!(
            steered.steering_text().unwrap(),
            "cruise, window 1.2 MB (edge 1.3 MB), class cubic, paced"
        );
        let unpaced = PacerStatus {
            paced: Some(false),
            why_not: Some("this kernel has no fq qdisc (module sch_fq)".into()),
            competition: Some(true),
            ..steered
        };
        assert_eq!(
            unpaced.steering_text().unwrap(),
            "cruise, window 1.2 MB (edge 1.3 MB), class cubic, competition, window only: this kernel has no fq qdisc (module sch_fq)"
        );
        let off = PacerStatus {
            steering: Some(false),
            why_not: Some("the loss budget is off".into()),
            ..PacerStatus::default()
        };
        assert_eq!(off.steering_text().unwrap(), "off: the loss budget is off");
    }

    /// No first WireGuard handshake while the control port answers: named
    /// after 30 s on both ends, not before the peer was set and ready that
    /// long; after handshakes from 300 s without one, with the peer ready
    /// for 30 s too. A peer without WireGuard says so.
    #[test]
    fn wireguard_without_a_first_handshake_is_named_early() {
        let peer = |wg: WgPeerStatus| -> PeerStatus {
            let mut p: PeerStatus = serde_json::from_str(
                r#"{"name":"hq","address":"192.0.2.1","port":"vx-hq","port_state":"up","reachable":true,"macs":0,"rx_bps":0,"tx_bps":0}"#,
            )
            .unwrap();
            p.encrypted = true;
            p.wireguard = Some(wg);
            p
        };
        let sends = |set, ready| WgPeerStatus {
            set_secs: Some(set),
            ready_secs: ready,
            endpoint: Some("192.0.2.1:51823".into()),
            port: 51823,
            ..WgPeerStatus::default()
        };
        // Not at the start or right after the peer was set, nor right after
        // it became ready (it answers again, a change was confirmed).
        assert_eq!(peer(sends(29, Some(600))).wireguard_problem(), None);
        assert_eq!(peer(sends(600, Some(29))).wireguard_problem(), None);
        // Nor while it is not ready (a change waits, it runs another
        // network): no handshake is due then, however long.
        assert_eq!(peer(sends(900, None)).wireguard_problem(), None);
        assert_eq!(
            peer(sends(31, Some(31))).wireguard_problem().as_deref(),
            Some(
                "no WireGuard handshake with \"hq\" 31 s after it was set, though its control port answers: is UDP 51823 forwarded to it at the router in front of it, and open?"
            )
        );
        assert_eq!(
            sends(31, Some(31)).text(),
            "no handshake 31 s after it was set, endpoint 192.0.2.1:51823"
        );
        assert_eq!(
            sends(29, Some(29)).text(),
            "no handshake yet, endpoint 192.0.2.1:51823"
        );
        // Reached at an address set here: that of the router in front.
        let mut there = peer(sends(31, Some(31)));
        there.network_address = Some("10.8.0.1".into());
        assert!(
            there
                .wireguard_problem()
                .is_some_and(|p| p.ends_with("in front of it (192.0.2.1), and open?"))
        );
        // Only where the control port answers and the tunnel is up.
        let mut lost = peer(sends(600, Some(600)));
        lost.reachable = false;
        assert_eq!(lost.wireguard_problem(), None);
        // The end that waits: a server for its client.
        let waits = WgPeerStatus {
            set_secs: Some(45),
            ready_secs: Some(40),
            waits: true,
            port: 51823,
            ..WgPeerStatus::default()
        };
        assert_eq!(
            peer(waits.clone()).wireguard_problem().as_deref(),
            Some(
                "client \"hq\" answers, but its WireGuard has not reached this site 45 s after it was set: is UDP 51823 forwarded to this box at the router in front of this site, and open?"
            )
        );
        assert_eq!(
            waits.text(),
            "no handshake 45 s after it was set, waiting for it to reach this site"
        );
        // After handshakes: from 300 s without one; a peer set anew is not
        // silent, nor one right after it answers again from an outage (its
        // WireGuard tries again with the next keepalive).
        let had = |handshake, set, ready| WgPeerStatus {
            handshake_secs: Some(handshake),
            ..sends(set, Some(ready))
        };
        assert_eq!(peer(had(299, 900, 900)).wireguard_problem(), None);
        assert_eq!(peer(had(900, 10, 10)).wireguard_problem(), None);
        assert_eq!(peer(had(900, 900, 5)).wireguard_problem(), None);
        assert_eq!(
            peer(had(300, 900, 30)).wireguard_problem().as_deref(),
            Some("no WireGuard handshake with \"hq\" for 300 s: is UDP 51823 open at \"hq\"?")
        );
        // A peer that says it has no WireGuard: that, not a port.
        let none = WgPeerStatus {
            none_there: true,
            ..sends(5, None)
        };
        assert_eq!(
            peer(none).wireguard_problem().as_deref(),
            Some(
                "\"hq\" has no WireGuard, its kernel lacks it: the encrypted tunnel stays down there (`wanderlan kernel` on \"hq\" says what is missing)"
            )
        );
    }

    #[test]
    fn the_relay_of_a_tunnel_in_words() {
        let off = RelayStatus {
            why: Some("the tunnel has one lane".into()),
            ..RelayStatus::default()
        };
        assert_eq!(off.text(), "off (the tunnel has one lane)");
        let on = RelayStatus {
            on: true,
            ready: true,
            active: 1,
            splits: 7,
            failed: 1,
            tx_bytes: 64_000_000,
            rx_bytes: 1_200_000,
            warm: 2,
            ..RelayStatus::default()
        };
        assert_eq!(
            on.text(),
            "on, ready; 1 split now, 7 since the start (1 failed); 64.0 MB to the peer, 1.2 MB from it; 2 warm legs"
        );
        let replaced = RelayStatus {
            replaced: 1,
            ..on.clone()
        };
        assert_eq!(
            replaced.text(),
            "on, ready; 1 split now, 7 since the start (1 failed); 64.0 MB to the peer, 1.2 MB from it; 2 warm legs (1 replaced: a lane lacked its subflow)"
        );
        // The devices that go past the relay.
        let past = RelayStatus {
            past: vec![
                "02:00:5e:00:53:01 in VLAN 10".into(),
                "02:00:5e:00:53:02 in VLAN 20".into(),
            ],
            ..on.clone()
        };
        assert!(past.text().ends_with(
            "; the plain way for 02:00:5e:00:53:01 in VLAN 10, 02:00:5e:00:53:02 in VLAN 20 (servers answer to another MAC)"
        ));
        // The box's TCP memory: said where new connections go the plain
        // way now or did.
        let mut memory = RelayMemory {
            used_bytes: 24 << 20,
            low_bytes: 40 << 20,
            granted_bytes: 9 << 20,
            budget_bytes: 10 << 20,
            plain: true,
            plain_times: 1,
        };
        let short = RelayStatus {
            ready: false,
            why: Some(
                "the TCP memory of this box is short: new connections go the plain way".into(),
            ),
            memory: Some(memory.clone()),
            ..on.clone()
        };
        assert_eq!(
            short.text(),
            "on, not ready (the TCP memory of this box is short: new connections go the plain way); 1 split now, 7 since the start (1 failed); 64.0 MB to the peer, 1.2 MB from it; 2 warm legs; new connections go the plain way: the TCP memory of this box is short (24 MiB held, 40 MiB the first mark of net.ipv4.tcp_mem; the splits' legs have 9 of 10 MiB)"
        );
        memory.plain = false;
        memory.plain_times = 3;
        let was = RelayStatus {
            memory: Some(memory.clone()),
            ..on.clone()
        };
        assert!(was.text().ends_with(
            "; new connections went the plain way 3 times since the start (the TCP memory of this box was short)"
        ));
        memory.plain_times = 0;
        let fine = RelayStatus {
            memory: Some(memory),
            ..on.clone()
        };
        assert_eq!(fine.text(), on.text());
        let reset = RelayStatus {
            capped: 3,
            ..on.clone()
        };
        assert_eq!(
            reset.text(),
            "on, ready; 1 split now, 7 since the start (1 failed); 64.0 MB to the peer, 1.2 MB from it; 2 warm legs; 3 legs of the peer reset: it had as many splits and legs as one may"
        );
        let capped = RelayStatus {
            cap_bytes: Some(302_250),
            rate_bps: Some(100_000_000),
            rtt_floor_us: Some(30_300),
            ..on.clone()
        };
        assert!(
            capped.text().ends_with(
                "; 2 warm legs; legs capped at 302.2 KB (100.0 Mbit/s, round trip floor 30.3 ms)"
            ),
            "{}",
            capped.text()
        );
        let aimed = RelayStatus {
            rtt_aim_us: Some(45_000),
            ..capped.clone()
        };
        assert!(
            aimed.text().ends_with(
                "; legs capped at 302.2 KB (100.0 Mbit/s, round trip floor 30.3 ms, aimed at 45.0 ms)"
            ),
            "{}",
            aimed.text()
        );
        // Throughput or latency first, and where that comes from.
        let latency = RelayStatus {
            queue_ms: Some(10),
            queue_set: true,
            ..capped.clone()
        };
        assert!(
            latency.text().ends_with(
                "; 2 warm legs; latency first (10 ms of queue, set here); legs capped at 302.2 KB (100.0 Mbit/s, round trip floor 30.3 ms)"
            ),
            "{}",
            latency.text()
        );
        let throughput = RelayStatus {
            queue_ms: Some(0),
            queue_set: true,
            ..on.clone()
        };
        assert!(
            throughput
                .text()
                .ends_with("; 2 warm legs; throughput first (legs not capped, set here)"),
            "{}",
            throughput.text()
        );
        // Nothing set: the default caps.
        let default = RelayStatus {
            queue_ms: Some(10),
            ..on.clone()
        };
        assert!(
            default
                .text()
                .ends_with("; 2 warm legs; latency first (10 ms of queue, the default)"),
            "{}",
            default.text()
        );
        let boxwide = RelayStatus {
            queue_ms: Some(20),
            queue_env: true,
            ..on.clone()
        };
        assert!(
            boxwide.text().ends_with(
                "; latency first (20 ms of queue, set by WANDERLAN_LANE_RELAY_QUEUE_MS)"
            ),
            "{}",
            boxwide.text()
        );
        let uncapped = RelayStatus {
            queue_ms: Some(0),
            queue_env: true,
            ..on.clone()
        };
        assert!(
            uncapped.text().ends_with(
                "; throughput first (legs not capped, set by WANDERLAN_LANE_RELAY_QUEUE_MS)"
            ),
            "{}",
            uncapped.text()
        );
        // The JSON names where the queue comes from only where it is not
        // the default.
        let json = serde_json::to_value(&default).unwrap();
        assert_eq!(json["queue_ms"], 10);
        assert!(json.get("queue_set").is_none() && json.get("queue_env").is_none());
        assert_eq!(serde_json::to_value(&boxwide).unwrap()["queue_env"], true);
        // An older daemon's JSON has none of them.
        let old: RelayStatus = serde_json::from_str(r#"{"on":true,"ready":true}"#).unwrap();
        assert_eq!(
            (old.queue_ms, old.queue_set, old.queue_env),
            (None, false, false)
        );
        // IPv6: split too, or IPv4 only with why; nothing from a daemon
        // before 1.3.29. The splits of IPv6 among those since the start.
        assert_eq!((old.ipv6, old.ipv6_why, old.ipv6_splits), (None, None, 0));
        assert!(!on.text().contains("IPv"), "{}", on.text());
        let both = RelayStatus {
            ipv6: Some(true),
            ipv6_splits: 3,
            ..on.clone()
        };
        assert!(
            both.text()
                .contains(" since the start (1 failed, 3 of IPv6); "),
            "{}",
            both.text()
        );
        assert!(both.text().ends_with("; IPv4 and IPv6"), "{}", both.text());
        let json = serde_json::to_value(&both).unwrap();
        assert_eq!(
            (json["ipv6"].clone(), json["ipv6_splits"].clone()),
            (true.into(), 3.into())
        );
        assert!(json.get("ipv6_why").is_none());
        // The outages after which the legs went on at once: only where there
        // were some (none from a daemon before it counts them).
        assert!(!both.text().contains("outage"), "{}", both.text());
        assert!(json.get("outages").is_none() && json.get("outage_ms").is_none());
        let back = RelayStatus {
            outages: 2,
            outage_ms: Some(3210),
            ..both.clone()
        };
        assert!(
            back.text().ends_with(
                "; IPv4 and IPv6; went on at once after 2 outages of the path (the last 3.2 s)"
            ),
            "{}",
            back.text()
        );
        let once = RelayStatus {
            outages: 1,
            outage_ms: None,
            ..both.clone()
        };
        assert!(
            once.text()
                .ends_with("; went on at once after 1 outage of the path"),
            "{}",
            once.text()
        );
        let only = RelayStatus {
            ipv6: Some(false),
            ipv6_why: Some("the peer does not take IPv6".into()),
            ..on.clone()
        };
        assert!(
            only.text()
                .ends_with("; IPv4 only (the peer does not take IPv6)"),
            "{}",
            only.text()
        );
        assert!(
            serde_json::to_value(&only)
                .unwrap()
                .get("ipv6_splits")
                .is_none()
        );
        let waiting = RelayStatus {
            on: true,
            why: Some("no warm leg".into()),
            warm: 1,
            ..RelayStatus::default()
        };
        assert_eq!(
            waiting.text(),
            "on, not ready (no warm leg); 0 splits now, 0 since the start; 0 B to the peer, 0 B from it; 1 warm leg"
        );
        let lane = RelayLaneStatus {
            lane: 1,
            subflows: 2,
            tx_bytes: 19_000_000,
            rx_bytes: 400_000,
            short: None,
        };
        assert_eq!(lane.text(), "lane 2: 2 subflows, 19.0 MB out, 400.0 KB in");
        assert!(serde_json::to_value(&lane).unwrap().get("short").is_none());
        // The packets without the MPTCP option: on all lanes, on those whose
        // data gets answers, on none.
        let of = |short, why: Option<&str>| {
            let s = RelayStatus {
                short: Some(short),
                short_why: why.map(Into::into),
                ..waiting.clone()
            };
            let text = s.text();
            text.split_once("1 warm leg").unwrap().1.to_string()
        };
        assert_eq!(of(true, None), "; packets without the MPTCP option");
        assert_eq!(
            of(true, Some("lane 4: 1 subflow got no answer for a second")),
            "; packets without the MPTCP option (with it on lane 4: 1 subflow got no answer for a second)"
        );
        assert_eq!(
            of(false, Some("no leg yet")),
            "; packets with the MPTCP option (no leg yet)"
        );
    }

    #[test]
    fn a_blocked_port_says_when_it_comes_up_again() {
        let retry = |seconds, count| BlockedRetry {
            port: "vx-lab".into(),
            seconds,
            count,
        };
        assert_eq!(retry(230, 3).again(), "again in 4m (3rd)");
        assert_eq!(retry(45, 1).again(), "again in 45s (1st)");
        assert_eq!(retry(3600, 12).again(), "again in 60m (12th)");
        assert_eq!(retry(60, 22).again(), "again in 1m (22nd)");
        // (As long as `loop_guard_return` has it.)
        assert_eq!(retry(7200, 1).again(), "again in 2h (1st)");
        assert_eq!(retry(604_800, 1).again(), "again in 7d (1st)");
        let json = serde_json::to_value(retry(230, 3)).unwrap();
        assert_eq!(
            json,
            serde_json::json!({"port": "vx-lab", "seconds": 230, "count": 3})
        );
    }

    /// Older clients reject a status that holds a variant they do not know,
    /// so new states go into new fields. Each match is exhaustive: a new
    /// variant fails to compile here.
    #[test]
    fn status_enums_keep_the_variants_older_clients_read() {
        macro_rules! pinned {
            ($ty:ident { $($variant:ident => $name:literal),+ $(,)? }) => {{
                let name = |v: $ty| match v {
                    $($ty::$variant => $name),+
                };
                for v in [$($ty::$variant),+] {
                    assert_eq!(serde_json::to_value(v).unwrap(), name(v));
                }
            }};
        }
        pinned!(SiteState { Unconfigured => "unconfigured", Running => "running", Error => "error" });
        pinned!(PortState {
            Up => "up",
            Down => "down",
            Blocked => "blocked",
            Missing => "missing",
            Offline => "offline",
        });
        pinned!(IdentityState { Waiting => "waiting", Confirmed => "confirmed", WrongKey => "wrong_key" });
        pinned!(TuningState {
            Running => "running",
            Done => "done",
            Failed => "failed",
            Unchangeable => "unchangeable",
        });
        pinned!(FindingLevel { Problem => "problem", Hint => "hint", Ok => "ok" });
        pinned!(Level { Info => "info", Warn => "warn", Error => "error" });
        pinned!(BpfWay { Direct => "direct", Helper => "helper" });
        pinned!(ChangeKind { Local => "local", Sync => "sync", Join => "join", Files => "files" });
    }
}
