//! Raw TOML structures with source spans and their conversion into the model.
//!
//! All keys are optional at this level so that missing values produce our own
//! messages with line numbers instead of generic serde errors. Unknown keys are
//! rejected to catch typos.
//!
//! `network.toml` comes in three formats with the same model:
//! * format 3, the one the daemon writes and the sites exchange:
//!   `[site."<identity>"]` tables with the site's `name` inside; every
//!   reference to a site (`server`, `tunnel_vlans`, `encrypted_tunnels`) is
//!   its identity, so several sites may have the same name. A site without a
//!   box yet has a placeholder ([`SiteId::provisional`]) that follows its
//!   name.
//! * format 2 (written by 1.0.21 and later): `[site.<name>]` tables with
//!   the mappings and tunnel limits inside the site; references are names.
//! * format 1: `[[site]]`, `[[map]]` and `[[tunnel]]` arrays, references
//!   are names.
//!
//! Names are for people: written by hand, a file may name a site by its
//! name anywhere (also as the key of a new site, next to tables named by
//! identities); older versions wrote formats 1 and 2. All of it is read,
//! and written back in format 3. A name no site of the file has stands for
//! its provisional identity, which keeps the name.

use std::net::IpAddr;
use std::ops::Range;
use std::time::Duration;

use serde::Deserialize;
use toml::Spanned;

use super::check_gateway::CheckGateway;
use super::diag::{ConfigFile, Diagnostic, FieldPath, SpanMap};
use super::guards::{
    AskPublicAddress, LoopLimit, LoopReturn, PathGuard, RelayFreshStart, RelayMacCheck, RelayShare,
    UserGuard,
};
use super::lanes::{LaneKey, LaneSettings};
use super::limits::{Limits, forwards};
use super::model::{
    Breakout, BreakoutCheck, Breakouts, Changes, CheckMode, CheckSilent, ConntrackSkip,
    DEFAULT_COMMIT_TIMEOUT, DEFAULT_CONTROL_PORT, DEFAULT_MTU_PROBE_INTERVAL, Fastpath, Forward,
    ForwardProto, Fragments, Local, LocalVid, LossBudget, Network, PortRange, Priority, RelayQueue,
    RpsMode, STORM_MAX, Shape, Site, SitePorts, SplitSize, Storm, TcpCongestion, TunnelPin,
    TunnelVlans, VlanMap, site_pair,
};
use super::spantree::SpanningTree;
use super::stop::FastStop;
use super::strict::{BreakoutKeep, CheckPace, OwnOutage, OwnPace};
use super::vlan::{NATIVE_VID, VID_MAX, VID_MIN, VlanSet};
use crate::identity::SiteId;
use crate::times;

mod box_interfaces;
mod nesting;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawNetworkFile {
    /// `[network]`; files and sites of older versions call it `[mesh]`.
    #[serde(alias = "mesh")]
    network: Option<Spanned<RawNetworkSection>>,
    #[serde(default)]
    site: Vec<Spanned<RawSite>>,
    #[serde(default)]
    map: Vec<Spanned<RawMap>>,
    #[serde(default)]
    tunnel: Vec<Spanned<RawTunnel>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawNetworkSection {
    revision: Option<Spanned<i64>>,
    control_port: Option<Spanned<i64>>,
    tunnel_port: Option<Spanned<i64>>,
    vlans: Option<Spanned<RawVlans>>,
    mtu_probe_interval: Option<Spanned<String>>,
    mss: Option<Spanned<i64>>,
    commit_timeout: Option<Spanned<String>>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum RawVlans {
    Text(String),
    List(Vec<RawVlanItem>),
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum RawVlanItem {
    Num(i64),
    Text(String),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSite {
    name: Option<Spanned<String>>,
    address: Option<Spanned<String>>,
    /// Its address of the other family.
    second_address: Option<Spanned<String>>,
    id: Option<Spanned<String>>,
    vlans: Option<Spanned<RawVlans>>,
    own_vlans: Option<Spanned<RawVlans>>,
    online: Option<Spanned<bool>>,
    /// Of a client: its tunnel to its server runs through WireGuard.
    encrypted: Option<Spanned<bool>>,
    changes: Option<Spanned<String>>,
    /// Before `changes`: read to take its meaning over, never written.
    managed_by: Option<Spanned<String>>,
    self_managed: Option<Spanned<bool>>,
    rename_by_manager: Option<Spanned<bool>>,
    uplink: Option<Spanned<String>>,
    tunnel_mode: Option<Spanned<String>>,
    /// VLAN ID (key) = its local breakout.
    breakout: Option<Spanned<Ordered<Spanned<RawBreakout>>>>,
    /// Its port forwards.
    forward: Option<Spanned<Vec<Spanned<RawForward>>>>,
    control_port: Option<Spanned<i64>>,
    tunnel_port: Option<Spanned<i64>>,
    /// Since 0.2 there are no roles; read and ignored with a warning.
    role: Option<Spanned<String>>,
    /// Since 0.2 there are no hubs; read and ignored with a warning.
    hub: Option<Spanned<String>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMap {
    site: Option<Spanned<String>>,
    local: Option<Spanned<RawLocalVid>>,
    shared: Option<Spanned<i64>>,
}

/// One VLAN of `breakout = { <VLAN> = { uplink = "ens20", except = [..],
/// upnp = true, natpmp = false, check = "firewall", check_mode = "strict",
/// check_silent = "block", check_remember = 300, check_outage = 600,
/// check_wait = 2000, check_gateway = "10.20.0.1" } }`
/// (`natpmp`: on unless `false`; the check: off unless `check` is set, see
/// [`super::BreakoutCheck`]).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBreakout {
    uplink: Option<Spanned<String>>,
    except: Option<Spanned<Vec<Spanned<String>>>>,
    #[serde(default)]
    upnp: bool,
    natpmp: Option<bool>,
    check: Option<Spanned<String>>,
    check_mode: Option<Spanned<String>>,
    check_silent: Option<Spanned<String>>,
    check_remember: Option<Spanned<i64>>,
    check_outage: Option<Spanned<i64>>,
    check_wait: Option<Spanned<i64>>,
    check_gateway: Option<Spanned<RawWords>>,
}

/// One word, or a list of them.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum RawWords {
    One(String),
    Many(Vec<String>),
}

/// One port forward of `forward = [{ vlan = 20, proto = "tcp", port = 443,
/// to = "10.20.0.5:8443", name = "web", from = [..], uplink = "ens20",
/// reflection = false, enabled = false }]`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawForward {
    name: Option<Spanned<String>>,
    vlan: Option<Spanned<RawLocalVid>>,
    proto: Option<Spanned<String>>,
    port: Option<Spanned<RawLocalVid>>,
    to: Option<Spanned<String>>,
    from: Option<Spanned<Vec<Spanned<String>>>>,
    uplink: Option<Spanned<String>>,
    reflection: Option<bool>,
    enabled: Option<bool>,
}

/// `[[tunnel]]`: the VLANs one tunnel carries at most.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTunnel {
    between: Option<Spanned<Vec<String>>>,
    vlans: Option<Spanned<RawVlans>>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum RawLocalVid {
    Num(i64),
    Text(String),
}

/// A TOML table read in the order of the file (sites keep their order),
/// with the position of every key.
#[derive(Debug)]
struct Ordered<V>(Vec<(Spanned<String>, V)>);

impl<'de, V: Deserialize<'de>> Deserialize<'de> for Ordered<V> {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Visit<V>(std::marker::PhantomData<V>);
        impl<'de, V: Deserialize<'de>> serde::de::Visitor<'de> for Visit<V> {
            type Value = Ordered<V>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a table")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                let mut entries = Vec::new();
                while let Some(entry) = map.next_entry()? {
                    entries.push(entry);
                }
                Ok(Ordered(entries))
            }
        }
        d.deserialize_map(Visit(std::marker::PhantomData))
    }
}

/// `network.toml` in format 2.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawNetworkFile2 {
    network: Option<Spanned<RawNetworkSection>>,
    site: Option<Ordered<Spanned<RawSite2>>>,
    /// `[[map]]` of format 1 next to `[site.<name>]`: explained, not read.
    map: Option<Spanned<toml::Value>>,
    /// `[[tunnel]]` of format 1 next to `[site.<name>]`: explained.
    tunnel: Option<Spanned<toml::Value>>,
}

/// `[site.<name>]` in format 2, `[site."<identity>"]` in format 3.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSite2 {
    /// Format 3: the name of the site (the key is its identity).
    name: Option<Spanned<String>>,
    address: Option<Spanned<String>>,
    /// Its address of the other family.
    second_address: Option<Spanned<String>>,
    id: Option<Spanned<String>>,
    server: Option<Spanned<String>>,
    changes: Option<Spanned<String>>,
    managed_by: Option<Spanned<String>>,
    self_managed: Option<Spanned<bool>>,
    rename_by_manager: Option<Spanned<bool>>,
    online: Option<Spanned<bool>>,
    /// Of a client: its tunnel to its server runs through WireGuard.
    encrypted: Option<Spanned<bool>>,
    tunnel_mode: Option<Spanned<String>>,
    vlans: Option<Spanned<RawVlans>>,
    own_vlans: Option<Spanned<RawVlans>>,
    /// Source VLAN (key) = VLAN on the trunk of the site, or `"native"`.
    map: Option<Spanned<Ordered<Spanned<RawLocalVid>>>>,
    /// Other site (key) = the most the tunnel to it carries.
    tunnel_vlans: Option<Spanned<Ordered<Spanned<RawVlans>>>>,
    /// The other servers whose tunnel with this one runs through
    /// WireGuard (format 3: by identity).
    encrypted_tunnels: Option<Spanned<Vec<Spanned<String>>>>,
    /// VLAN ID (key) = its local breakout.
    breakout: Option<Spanned<Ordered<Spanned<RawBreakout>>>>,
    /// Its port forwards.
    forward: Option<Spanned<Vec<Spanned<RawForward>>>>,
    control_port: Option<Spanned<i64>>,
    tunnel_port: Option<Spanned<i64>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLocal {
    #[serde(rename = "self")]
    self_name: Option<Spanned<String>>,
    trunk: Option<Spanned<RawPorts>>,
    bridge: Option<Spanned<String>>,
    tunnels: Option<std::collections::BTreeMap<String, RawLocalTunnel>>,
    commit_timeout: Option<Spanned<String>>,
    mtu_probe_interval: Option<Spanned<String>>,
    mss: Option<Spanned<i64>>,
    rps_transport: Option<Spanned<String>>,
    rps_trunk: Option<Spanned<String>>,
    rps_tunnel: Option<Spanned<String>>,
    skip_conntrack: Option<Spanned<String>>,
    fragments: Option<Spanned<String>>,
    shape: Option<Spanned<String>>,
    breakout_fastpath: Option<Spanned<String>>,
    breakout_check_mode: Option<Spanned<String>>,
    breakout_check_outage: Option<Spanned<RawLimit>>,
    breakout_keep: Option<Spanned<RawLimit>>,
    fast_stop: Option<Spanned<String>>,
    spanning_tree: Option<Spanned<String>>,
    tcp_congestion: Option<Spanned<String>>,
    storm: Option<Spanned<RawLimit>>,
    /// VLAN ID (key) = its limit.
    storm_vlans: Option<Spanned<Ordered<Spanned<RawLimit>>>>,
    loop_guard: Option<Spanned<RawLimit>>,
    loop_guard_return: Option<Spanned<String>>,
    user_guard: Option<Spanned<String>>,
    pmtu_guard: Option<Spanned<String>>,
    relay_share: Option<Spanned<RawLimit>>,
    relay_mac_check: Option<Spanned<String>>,
    relay_fresh_start: Option<Spanned<String>>,
    ask_public_address: Option<Spanned<String>>,
    /// VLAN ID (key) = its class in the shaper.
    priority: Option<Spanned<Ordered<Spanned<String>>>>,
    /// VLAN ID (key) = the address of the box there.
    interfaces: Option<box_interfaces::RawBoxInterfaces>,
    lanes: Option<Spanned<RawLimit>>,
    lanes_min: Option<Spanned<RawLane>>,
    lanes_max: Option<Spanned<RawLane>>,
    lanes_start: Option<Spanned<RawLane>>,
    lanes_cpu: Option<Spanned<RawLane>>,
    lanes_retest: Option<Spanned<RawLane>>,
    lanes_gain: Option<Spanned<RawLane>>,
}

/// A setting of `lanes = auto`: a number, a word, or a switch (`true` for
/// `"on"`).
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum RawLane {
    Num(i64),
    Switch(bool),
    Text(String),
}

impl RawLane {
    fn into_text(self) -> String {
        match self {
            Self::Num(n) => n.to_string(),
            Self::Switch(true) => "on".into(),
            Self::Switch(false) => "off".into(),
            Self::Text(text) => text,
        }
    }
}

/// A limit: a number, or a word (`off`).
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum RawLimit {
    Num(i64),
    Text(String),
}

/// `[tunnels.<site>]` in `local.toml`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLocalTunnel {
    trunk: Option<Spanned<RawPorts>>,
    mode: Option<Spanned<String>>,
    loss_budget: Option<Spanned<String>>,
    relay_queue: Option<Spanned<String>>,
    split_size: Option<Spanned<RawLimit>>,
    shape: Option<Spanned<String>>,
    lanes: Option<Spanned<RawLimit>>,
    lanes_min: Option<Spanned<RawLane>>,
    lanes_max: Option<Spanned<RawLane>>,
    lanes_start: Option<Spanned<RawLane>>,
    lanes_cpu: Option<Spanned<RawLane>>,
    lanes_retest: Option<Spanned<RawLane>>,
    lanes_gain: Option<Spanned<RawLane>>,
    address: Option<Spanned<String>>,
    interfaces: Option<box_interfaces::RawBoxInterfaces>,
}

/// One interface or a list of them.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum RawPorts {
    One(String),
    Many(Vec<String>),
}

impl RawPorts {
    fn into_vec(self) -> Vec<String> {
        match self {
            Self::One(port) => vec![port],
            Self::Many(ports) => ports,
        }
    }
}

/// Result of parsing `network.toml`.
#[derive(Debug, Clone)]
pub struct ParsedNetwork {
    /// The network, or `None` if the file contains no configuration at all
    /// (e.g. the commented template shipped with the package).
    pub network: Option<Network>,
    /// Source positions for line numbers in later diagnostics.
    pub spans: SpanMap,
    /// Warnings found while reading (e.g. keys that are no longer used).
    pub warnings: Vec<Diagnostic>,
    /// The format of the file: 1 (`[[site]]`, `[[map]]`, `[[tunnel]]`), 2
    /// (`[site.<name>]`), 3 (`[site."<identity>"]`), 0 for tables of both
    /// format 2 and 3.
    pub format: u8,
    /// Sites without a box renamed by hand: their placeholders as written
    /// and as they follow the names now (`local.toml` follows too).
    pub rekeyed: Vec<(SiteId, SiteId)>,
}

impl ParsedNetwork {
    /// The file is in format 1 (`[[site]]`, `[[map]]`, `[[tunnel]]`).
    pub fn old_format(&self) -> bool {
        self.format == 1
    }
}

/// A reference to a site as written: its identity or its name.
struct Ref {
    text: String,
    path: FieldPath,
    /// Who refers, for messages: `site "x": server`.
    what: String,
}

/// The references of one site, resolved once all sites are read.
struct SiteRefs {
    uplink: Option<Ref>,
    /// `changes` as written; without it, taken from `managed_by` and
    /// `self_managed` (files of earlier versions).
    changes: Option<Changes>,
    managed_by: Option<Ref>,
    self_managed: bool,
    /// `uplink` was given at all (format 1: `uplink = ""` marks a server).
    uplink_given: bool,
}

/// The site of a mapping or a tunnel limit.
enum Target {
    /// The site whose table it is in.
    Known(SiteId),
    /// Written in it.
    Named(Ref),
}

/// A mapping before its site is known.
struct PendingMap {
    site: Target,
    local: LocalVid,
    shared: u16,
}

/// A tunnel limit before its sites are known.
struct PendingTunnel {
    index: usize,
    sites: [Target; 2],
    vlans: VlanSet,
}

/// An encrypted tunnel between two servers before the other site is known:
/// in the table of `site`.
struct PendingPair {
    index: usize,
    site: SiteId,
    other: Ref,
}

/// Result of parsing `local.toml`.
#[derive(Debug, Clone)]
pub struct ParsedLocal {
    /// The local configuration.
    pub local: Local,
    /// Source positions for line numbers in later diagnostics.
    pub spans: SpanMap,
}

/// Collects diagnostics and spans while lowering one file.
struct Lowering {
    file: ConfigFile,
    spans: SpanMap,
    diags: Vec<Diagnostic>,
}

impl Lowering {
    fn new(file: ConfigFile, text: &str) -> Self {
        Self {
            file,
            spans: SpanMap::new(text),
            diags: Vec::new(),
        }
    }

    fn span(&mut self, path: &FieldPath, span: Range<usize>) {
        self.spans.insert(path.clone(), span);
    }

    fn warning(&mut self, path: FieldPath, message: impl Into<String>) {
        let mut diag = Diagnostic::warning(self.file, path, message);
        diag.line = self.spans.line(&diag.path);
        self.diags.push(diag);
    }

    fn error(&mut self, path: FieldPath, message: impl Into<String>) {
        let mut diag = Diagnostic::error(self.file, path, message);
        diag.line = self.spans.line(&diag.path);
        self.diags.push(diag);
    }

    /// Records the span of an optional value and returns the inner value.
    fn take<T>(&mut self, path: &FieldPath, value: Option<Spanned<T>>) -> Option<T> {
        value.map(|v| {
            self.span(path, v.span());
            v.into_inner()
        })
    }

    fn required<T>(&mut self, path: FieldPath, value: Option<T>, what: &str) -> Option<T> {
        if value.is_none() {
            self.error(path, format!("{what} is missing"));
        }
        value
    }

    fn int_in_range(&mut self, path: &FieldPath, value: i64, min: i64, max: i64) -> Option<u64> {
        if (min..=max).contains(&value) {
            u64::try_from(value).ok()
        } else {
            self.error(
                path.clone(),
                format!("{path} must be between {min} and {max}, got {value}"),
            );
            None
        }
    }

    fn duration(&mut self, path: &FieldPath, text: &str) -> Option<Duration> {
        match times::parse_duration(text) {
            Ok(d) => Some(d),
            Err(e) => {
                self.error(
                    path.clone(),
                    format!("{path}: \"{text}\" is not a duration like \"60s\" or \"5m\" ({e})"),
                );
                None
            }
        }
    }
}

/// Converts a `toml` deserialization error into a diagnostic.
fn toml_error(file: ConfigFile, spans: &SpanMap, err: &toml::de::Error) -> Diagnostic {
    let mut diag = Diagnostic::error(file, FieldPath::root(), err.message().trim().to_string());
    diag.line = err.span().map(|s| spans.line_of_offset(s.start));
    diag
}

/// Parses `network.toml` in any format. Returns all syntax and type errors
/// at once.
pub fn parse_network(text: &str) -> Result<ParsedNetwork, Vec<Diagnostic>> {
    parse_network_in(text, None)
}

/// [`parse_network`] for a part of `context`: a name the text has no site
/// for is the site of that name in `context` (the view a client sends back
/// lacks the sites it does not see, but names them).
pub fn parse_network_in(
    text: &str,
    context: Option<&Network>,
) -> Result<ParsedNetwork, Vec<Diagnostic>> {
    parse_any(text, context, None)
}

/// Why a network that another site sent cannot be taken.
#[derive(Debug)]
pub enum Unreadable {
    /// It is larger than this site takes: why.
    TooLarge(String),
    /// Its errors.
    Invalid(Vec<Diagnostic>),
}

impl std::fmt::Display for Unreadable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLarge(why) => f.write_str(why),
            Self::Invalid(diags) => {
                f.write_str("it cannot be read: ")?;
                diags.first().map_or(Ok(()), |d| d.fmt(f))
            }
        }
    }
}

/// [`parse_network_in`] for a text another site sent: one larger than
/// `limits` is refused before anything is done with it.
pub fn parse_received(
    text: &str,
    context: Option<&Network>,
    limits: Limits,
) -> Result<ParsedNetwork, Unreadable> {
    parse_any(text, context, Some(limits)).map_err(|diags| {
        match diags.iter().find(|d| d.path == too_large()) {
            Some(diag) => Unreadable::TooLarge(diag.message.clone()),
            None => Unreadable::Invalid(diags),
        }
    })
}

/// Where an error says that a network is larger than the limits.
fn too_large() -> FieldPath {
    FieldPath::network("size")
}

fn parse_any(
    text: &str,
    context: Option<&Network>,
    limits: Option<Limits>,
) -> Result<ParsedNetwork, Vec<Diagnostic>> {
    // (Before toml reads it, which goes through the levels recursively.)
    if nesting::nesting(text) > nesting::MAX_DEPTH {
        return Err(vec![Diagnostic::error(
            ConfigFile::Network,
            FieldPath::root(),
            format!(
                "the file nests tables, keys and arrays deeper than {} levels",
                nesting::MAX_DEPTH
            ),
        )]);
    }
    if is_format_1(text) {
        parse_network_1(text, context, limits)
    } else {
        parse_network_2(text, context, limits)
    }
}

/// Resolves a reference: an identity as it is; a name to the site of that
/// name in `sites`, else to the one in `context`, else to its provisional
/// identity (which keeps the name: the validation tells if it is missing).
/// A name several sites have is an error.
fn resolve(
    lw: &mut Lowering,
    sites: &[Site],
    context: Option<&Network>,
    r: &Ref,
) -> Option<SiteId> {
    let text = r.text.trim();
    if let Ok(id) = text.parse::<SiteId>() {
        return Some(id);
    }
    let mut named = sites.iter().filter(|s| s.name == text);
    match (named.next(), named.next()) {
        (Some(one), None) => Some(one.id),
        (Some(_), Some(_)) => {
            lw.error(
                r.path.clone(),
                format!(
                    "{}: \"{text}\" names several sites; write the identity of the one it means",
                    r.what
                ),
            );
            None
        }
        (None, _) => Some(
            context
                .and_then(|c| c.by_name(text))
                .map_or_else(|| SiteId::provisional(text), |s| s.id),
        ),
    }
}

/// Fills in the references once all sites are read.
#[allow(clippy::too_many_arguments)]
fn link(
    lw: &mut Lowering,
    network: &mut Network,
    refs: Vec<SiteRefs>,
    maps: Vec<PendingMap>,
    tunnels: Vec<PendingTunnel>,
    pairs: Vec<PendingPair>,
    context: Option<&Network>,
    limits: Option<Limits>,
    format_1: bool,
) -> Vec<(SiteId, SiteId)> {
    // Too large: nothing more is done with it.
    let entries = maps.len() + tunnels.len() + pairs.len() + forwards(network);
    if let Some(Err(why)) = limits.map(|l| l.check_counts(network.sites.len(), entries)) {
        lw.error(too_large(), why);
        return Vec::new();
    }
    // Sites without an identity are known by their name alone.
    for (i, site) in network.sites.iter().enumerate() {
        if site.has_identity() {
            continue;
        }
        if let Some(first) = network.sites[..i]
            .iter()
            .position(|s| s.name == site.name && !s.has_identity())
        {
            lw.error(
                FieldPath::site_field(i, "name"),
                format!(
                    "site \"{}\" is defined twice (also site #{}); two sites may only share a name once both have an identity (a wanderlan version that has one)",
                    site.name,
                    first + 1
                ),
            );
        }
    }
    for (i, r) in refs.into_iter().enumerate() {
        let uplink = r
            .uplink
            .and_then(|u| resolve(lw, &network.sites, context, &u));
        let managed_by = r
            .managed_by
            .and_then(|m| resolve(lw, &network.sites, context, &m));
        let me = network.sites[i].id;
        // Configurations from before uplinks: a site that joined with an
        // invitation (it has a manager) hangs off that site.
        let uplink = match (uplink, managed_by) {
            (None, Some(m))
                if format_1 && !r.uplink_given && m != me && network.site(m).is_some() =>
            {
                Some(m)
            }
            (uplink, _) => uplink,
        };
        // Before `changes`: the manager (usually the server) alone, with the
        // site itself if released, or the site alone if it managed itself;
        // no manager: anyone (both).
        let changes = r.changes.unwrap_or(match managed_by {
            Some(m) if m == me => Changes::Client,
            Some(_) if r.self_managed => Changes::Both,
            Some(_) => Changes::Server,
            None => Changes::Both,
        });
        let site = &mut network.sites[i];
        site.uplink = uplink;
        // A server has no such option.
        site.changes = if uplink.is_some() {
            changes
        } else {
            Changes::default()
        };
    }
    let target = |lw: &mut Lowering, network: &Network, t: &Target| match t {
        Target::Known(id) => Some(*id),
        Target::Named(r) => resolve(lw, &network.sites, context, r),
    };
    for m in maps {
        if let Some(site) = target(lw, network, &m.site) {
            network.maps.push(VlanMap {
                site,
                local: m.local,
                shared: m.shared,
            });
        }
    }
    for t in tunnels {
        let [a, b] = &t.sites;
        let (Some(a), Some(b)) = (target(lw, network, a), target(lw, network, b)) else {
            continue;
        };
        let path = FieldPath::tunnel_field(t.index, "between");
        if a == b {
            let name = network.label(a);
            lw.error(
                path,
                format!("tunnel limit: a tunnel connects two sites, not \"{name}\" with itself"),
            );
            continue;
        }
        let sites = site_pair(a, b);
        // Format 2: written at both of its sites.
        if !format_1 && network.tunnels.iter().any(|t| t.sites == sites) {
            let (a, b) = (network.label(a), network.label(b));
            lw.error(
                path,
                format!(
                    "the tunnel between \"{a}\" and \"{b}\" is limited at both sites; keep one `tunnel_vlans` entry"
                ),
            );
            continue;
        }
        network.tunnels.push(TunnelVlans {
            sites,
            vlans: t.vlans,
        });
    }
    for p in pairs {
        let Some(other) = resolve(lw, &network.sites, context, &p.other) else {
            continue;
        };
        let path = FieldPath::encrypted(p.index);
        if other == p.site {
            let name = network.label(other);
            lw.error(
                path,
                format!(
                    "{}: a tunnel connects two sites, not \"{name}\" with itself",
                    p.other.what
                ),
            );
            continue;
        }
        let pair = site_pair(p.site, other);
        // Written twice, or at both of its sites.
        if network.encrypted.contains(&pair) {
            let (a, b) = (network.label(p.site), network.label(other));
            lw.error(
                path,
                format!(
                    "the tunnel between \"{a}\" and \"{b}\" is listed as encrypted twice; keep one entry in `encrypted_tunnels`"
                ),
            );
            continue;
        }
        network.encrypted.push(pair);
    }
    // A site without a box that was renamed by hand: its placeholder
    // follows its name, with every reference to it (two such sites with
    // one name are reported above).
    let renamed: Vec<(SiteId, SiteId)> = network
        .sites
        .iter()
        .filter(|s| s.id.is_provisional() && s.id != SiteId::provisional(&s.name))
        .map(|s| (s.id, SiteId::provisional(&s.name)))
        .collect();
    // All at once (two sites may have swapped their names): first to
    // placeholders no name has, then to those of the names.
    for (i, (old, _)) in renamed.iter().enumerate() {
        network.rekey(*old, SiteId::provisional(&format!("\0{i}")));
    }
    for (i, (_, new)) in renamed.iter().enumerate() {
        network.rekey(SiteId::provisional(&format!("\0{i}")), *new);
    }
    renamed
}

/// Format 1: `[[site]]` is an array, or there are only `[[map]]` or
/// `[[tunnel]]` entries. A file that does not parse at all goes to format 2,
/// whose parser reports the same syntax error.
fn is_format_1(text: &str) -> bool {
    toml::from_str::<toml::Table>(text).is_ok_and(|t| match t.get("site") {
        Some(site) => site.is_array(),
        None => t.contains_key("map") || t.contains_key("tunnel"),
    })
}

fn parse_network_1(
    text: &str,
    context: Option<&Network>,
    limits: Option<Limits>,
) -> Result<ParsedNetwork, Vec<Diagnostic>> {
    let mut lw = Lowering::new(ConfigFile::Network, text);
    let raw: RawNetworkFile = match toml::from_str(text) {
        Ok(raw) => raw,
        Err(e) => return Err(vec![toml_error(ConfigFile::Network, &lw.spans, &e)]),
    };

    if raw.network.is_none() && raw.site.is_empty() && raw.map.is_empty() && raw.tunnel.is_empty() {
        return Ok(ParsedNetwork {
            network: None,
            spans: lw.spans,
            warnings: Vec::new(),
            format: 1,
            rekeyed: Vec::new(),
        });
    }

    let network_path = FieldPath::network("");
    let section = lw.take(&network_path, raw.network);
    let mut network = Network::new(VlanSet::new());
    match section {
        None => lw.error(
            FieldPath::root(),
            "the [network] table is missing (it needs at least `vlans = \"10-50\"`)",
        ),
        Some(section) => lower_section(&mut lw, section, &mut network),
    }

    let mut refs = Vec::new();
    for (i, raw_site) in raw.site.into_iter().enumerate() {
        let path = FieldPath::site(i);
        if let Some((site, r)) = lw
            .take(&path, Some(raw_site))
            .and_then(|s| lower_site(&mut lw, i, s))
        {
            network.sites.push(site);
            refs.push(r);
        }
    }
    let mut maps = Vec::new();
    for (i, raw_map) in raw.map.into_iter().enumerate() {
        let path = FieldPath::map(i);
        if let Some(map) = lw
            .take(&path, Some(raw_map))
            .and_then(|m| lower_map(&mut lw, i, m))
        {
            maps.push(map);
        }
    }
    let mut tunnels = Vec::new();
    for (i, raw_tunnel) in raw.tunnel.into_iter().enumerate() {
        let path = FieldPath::tunnel(i);
        if let Some(tunnel) = lw
            .take(&path, Some(raw_tunnel))
            .and_then(|t| lower_tunnel(&mut lw, i, t))
        {
            tunnels.push(tunnel);
        }
    }
    let rekeyed = link(
        &mut lw,
        &mut network,
        refs,
        maps,
        tunnels,
        Vec::new(),
        context,
        limits,
        true,
    );

    if lw.diags.iter().any(Diagnostic::is_error) {
        Err(lw.diags)
    } else {
        Ok(ParsedNetwork {
            network: Some(network),
            spans: lw.spans,
            warnings: lw.diags,
            format: 1,
            rekeyed,
        })
    }
}

fn parse_network_2(
    text: &str,
    context: Option<&Network>,
    limits: Option<Limits>,
) -> Result<ParsedNetwork, Vec<Diagnostic>> {
    let mut lw = Lowering::new(ConfigFile::Network, text);
    let raw: RawNetworkFile2 = match toml::from_str(text) {
        Ok(raw) => raw,
        Err(e) => return Err(vec![toml_error(ConfigFile::Network, &lw.spans, &e)]),
    };
    let sites = raw.site.map(|s| s.0).unwrap_or_default();
    if raw.network.is_none() && sites.is_empty() && raw.map.is_none() && raw.tunnel.is_none() {
        return Ok(ParsedNetwork {
            network: None,
            spans: lw.spans,
            warnings: Vec::new(),
            format: 2,
            rekeyed: Vec::new(),
        });
    }
    for (key, value, example) in [
        ("map", raw.map, "map = { 30 = 130 }"),
        ("tunnel", raw.tunnel, "tunnel_vlans = { lab = \"30-40\" }"),
    ] {
        if let Some(value) = value {
            let path = FieldPath::network(key);
            lw.span(&path, value.span());
            lw.error(
                path,
                format!(
                    "[[{key}]] belongs to an older format of this file; write it into the table of its site instead, e.g. {example}"
                ),
            );
        }
    }

    let network_path = FieldPath::network("");
    let section = lw.take(&network_path, raw.network);
    let mut network = Network::new(VlanSet::new());
    match section {
        None => lw.error(
            FieldPath::root(),
            "the [network] table is missing (it needs at least `vlans = \"10-50\"`)",
        ),
        Some(section) => lower_section(&mut lw, section, &mut network),
    }

    let (mut by_id, mut by_name) = (0usize, 0usize);
    let mut refs = Vec::new();
    let mut maps = Vec::new();
    let mut tunnels = Vec::new();
    let mut pairs = Vec::new();
    let (mut map_index, mut tunnel_index) = (0, 0);
    for (i, (key, raw_site)) in sites.into_iter().enumerate() {
        lw.span(&FieldPath::site(i), raw_site.span());
        let raw_site = raw_site.into_inner();
        // Format 3: the key is the identity, the name is inside.
        let keyed_by_id = key.get_ref().trim().parse::<SiteId>().is_ok();
        let (name, id) = if keyed_by_id {
            by_id += 1;
            if let Some(id) = &raw_site.id {
                let path = FieldPath::site_field(i, "id");
                lw.span(&path, id.span());
                lw.error(
                    path,
                    "`id` is not needed: the identity of the site is the name of its table, [site.\"<identity>\"]",
                );
            }
            (raw_site.name, Some(key))
        } else {
            by_name += 1;
            if let Some(name) = &raw_site.name {
                let path = FieldPath::site_field(i, "name");
                lw.span(&path, name.span());
                lw.error(
                    path,
                    format!(
                        "site \"{}\": `name` belongs to a table named by the identity of the site, [site.\"<identity>\"]; here the name of the table is the name",
                        key.get_ref()
                    ),
                );
            }
            (Some(key), raw_site.id)
        };
        let site_name = name
            .as_ref()
            .map(|n| n.get_ref().clone())
            .unwrap_or_default();
        let label = format!("site \"{site_name}\"");
        if let Some(server) = &raw_site.server
            && server.get_ref().trim().is_empty()
        {
            let path = FieldPath::site_field(i, "uplink");
            lw.span(&path, server.span());
            lw.error(
                path,
                format!(
                    "{label}: `server = \"\"` is not needed: a site without `server` is a server"
                ),
            );
        }
        let site = RawSite {
            name,
            address: raw_site.address,
            second_address: raw_site.second_address,
            id,
            vlans: raw_site.vlans,
            own_vlans: raw_site.own_vlans,
            online: raw_site.online,
            encrypted: raw_site.encrypted,
            changes: raw_site.changes,
            managed_by: raw_site.managed_by,
            self_managed: raw_site.self_managed,
            rename_by_manager: raw_site.rename_by_manager,
            uplink: raw_site.server,
            tunnel_mode: raw_site.tunnel_mode,
            breakout: raw_site.breakout,
            forward: raw_site.forward,
            control_port: raw_site.control_port,
            tunnel_port: raw_site.tunnel_port,
            role: None,
            hub: None,
        };
        let owner = match lower_site(&mut lw, i, site) {
            Some((site, r)) => {
                let id = site.id;
                network.sites.push(site);
                refs.push(r);
                Some(id)
            }
            None => None,
        };
        if let Some(map) = raw_site.map {
            let table = map.span();
            for (source, mapped) in map.into_inner().0 {
                if let Some((local, shared)) = lower_map_2(
                    &mut lw,
                    map_index,
                    &site_name,
                    table.clone(),
                    source,
                    mapped,
                ) && let Some(owner) = owner
                {
                    maps.push(PendingMap {
                        site: Target::Known(owner),
                        local,
                        shared,
                    });
                }
                map_index += 1;
            }
        }
        if let Some(limits) = raw_site.tunnel_vlans {
            let table = limits.span();
            for (other, vlans) in limits.into_inner().0 {
                if let Some((other, vlans)) = lower_tunnel_2(
                    &mut lw,
                    tunnel_index,
                    &site_name,
                    table.clone(),
                    other,
                    vlans,
                ) && let Some(owner) = owner
                {
                    tunnels.push(PendingTunnel {
                        index: tunnel_index,
                        sites: [Target::Known(owner), Target::Named(other)],
                        vlans,
                    });
                }
                tunnel_index += 1;
            }
        }
        if let Some(others) = raw_site.encrypted_tunnels {
            for other in others.into_inner() {
                let index = pairs.len();
                let path = FieldPath::encrypted(index);
                lw.span(&path, other.span());
                if let Some(owner) = owner {
                    pairs.push(PendingPair {
                        index,
                        site: owner,
                        other: Ref {
                            text: other.into_inner(),
                            path,
                            what: format!("site \"{site_name}\": encrypted_tunnels"),
                        },
                    });
                }
            }
        }
    }
    let rekeyed = link(
        &mut lw,
        &mut network,
        refs,
        maps,
        tunnels,
        pairs,
        context,
        limits,
        false,
    );

    let format = match (by_id, by_name) {
        (_, 0) if by_id > 0 => 3,
        (0, _) => 2,
        _ => 0,
    };
    if lw.diags.iter().any(Diagnostic::is_error) {
        Err(lw.diags)
    } else {
        Ok(ParsedNetwork {
            network: Some(network),
            spans: lw.spans,
            warnings: lw.diags,
            format,
            rekeyed,
        })
    }
}

/// The same choice at box and tunnel level. The caller handles absence.
fn lane_count(lw: &mut Lowering, path: &FieldPath, raw: RawLimit, who: &str) -> Option<u8> {
    let most = crate::lanes::LANES_MAX;
    match raw {
        RawLimit::Num(n) => lw
            .int_in_range(path, n, 1, i64::from(most))
            .and_then(|n| u8::try_from(n).ok()),
        RawLimit::Text(text) => {
            if text.trim() != "auto" {
                lw.error(
                    path.clone(),
                    format!(
                        "the lanes of {who}: \"{text}\" is not \"auto\" (it finds its number by itself); a fixed number is 1 to {most}, without quotes"
                    ),
                );
            }
            None
        }
    }
}

/// The settings of `lanes = auto`, of the box or of the tunnel whose table
/// is at `at` (`tunnels.<id>.`), named by `of` in an error.
fn lane_settings(
    lw: &mut Lowering,
    at: &str,
    of: &str,
    raw: [(LaneKey, Option<Spanned<RawLane>>); 6],
) -> LaneSettings {
    let mut settings = LaneSettings::default();
    for (key, value) in raw {
        let path = FieldPath::local(&format!("{at}{}", key.key()));
        let Some(value) = lw.take(&path, value) else {
            continue;
        };
        if let Err(e) = settings.set(key, &value.into_text()) {
            lw.error(path, format!("{}{of}: {e}", key.key()));
        }
    }
    settings
}

/// A storm limit (`storm`, an entry of `[storm_vlans]`, named `what`):
/// frames per second or `"off"`.
fn limit(lw: &mut Lowering, path: FieldPath, what: &str, value: RawLimit) -> Option<Storm> {
    let text = match value {
        RawLimit::Num(n) => {
            return lw
                .int_in_range(&path, n, 1, i64::from(STORM_MAX))
                .and_then(|n| u32::try_from(n).ok())
                .map(Storm::Limit);
        }
        RawLimit::Text(text) => text,
    };
    // (A number in quotes is one all the same.)
    match text.parse::<Storm>() {
        Ok(limit) => Some(limit),
        Err(e) => {
            lw.error(path, format!("{what}: {e}"));
            None
        }
    }
}

/// One entry of `map = { <source VLAN> = <VLAN on the trunk> | "native" }`.
fn lower_map_2(
    lw: &mut Lowering,
    i: usize,
    site: &str,
    table: Range<usize>,
    source: Spanned<String>,
    mapped: Spanned<RawLocalVid>,
) -> Option<(LocalVid, u16)> {
    lw.span(&FieldPath::map(i), table.clone());
    lw.span(&FieldPath::map_field(i, "site"), table);
    let shared_path = FieldPath::map_field(i, "shared");
    lw.span(&shared_path, source.span());
    let local_path = FieldPath::map_field(i, "local");
    lw.span(&local_path, mapped.span());
    let label = format!("site \"{site}\": map");
    let source = source.into_inner();
    let shared = match source.trim().parse::<u16>() {
        Ok(v) if (VID_MIN..=VID_MAX).contains(&v) => Some(v),
        _ => {
            lw.error(
                shared_path,
                format!(
                    "{label}: \"{source}\" is not a VLAN ID ({VID_MIN}-{VID_MAX}); write map = {{ <source VLAN> = <VLAN on the trunk> }}, e.g. {{ 30 = 130 }}"
                ),
            );
            None
        }
    };
    let local = match mapped.into_inner() {
        RawLocalVid::Text(t) if t == "native" => Some(LocalVid::Native),
        RawLocalVid::Text(t) => {
            lw.error(
                local_path,
                format!(
                    "{label}: {source} = \"{t}\": the VLAN on the trunk must be a VLAN ID or \"native\""
                ),
            );
            None
        }
        RawLocalVid::Num(n) => lw
            .int_in_range(&local_path, n, i64::from(VID_MIN), i64::from(VID_MAX))
            .and_then(|v| u16::try_from(v).ok())
            .map(LocalVid::Vid),
    };
    Some((local?, shared?))
}

/// One entry of `tunnel_vlans = { <other site> = "<VLANs>" | "none" }`.
fn lower_tunnel_2(
    lw: &mut Lowering,
    i: usize,
    site: &str,
    table: Range<usize>,
    other: Spanned<String>,
    vlans: Spanned<RawVlans>,
) -> Option<(Ref, VlanSet)> {
    lw.span(&FieldPath::tunnel(i), table);
    let between_path = FieldPath::tunnel_field(i, "between");
    lw.span(&between_path, other.span());
    let vlans_path = FieldPath::tunnel_field(i, "vlans");
    lw.span(&vlans_path, vlans.span());
    let other = other.into_inner();
    let label = format!("site \"{site}\": tunnel_vlans");
    let other_ref = Ref {
        text: other.clone(),
        path: between_path,
        what: label.clone(),
    };
    let vlans = match vlans.into_inner() {
        RawVlans::Text(t) if t.trim() == "none" => Some(VlanSet::new()),
        RawVlans::Text(t) if t.trim().is_empty() => Some(VlanSet::all()),
        v => match parse_vlans(v) {
            Ok(set) => Some(set),
            Err(e) => {
                lw.error(vlans_path, format!("{label}: {other}: {e}"));
                None
            }
        },
    };
    Some((other_ref, vlans?))
}

fn lower_section(lw: &mut Lowering, s: RawNetworkSection, network: &mut Network) {
    let path = FieldPath::network("revision");
    if let Some(v) = lw.take(&path, s.revision) {
        network.revision = lw.int_in_range(&path, v, 0, i64::MAX).unwrap_or(0);
    }

    let path = FieldPath::network("control_port");
    network.control_port = match lw.take(&path, s.control_port) {
        Some(v) => lw
            .int_in_range(&path, v, 1, 65535)
            .and_then(|v| u16::try_from(v).ok())
            .unwrap_or(DEFAULT_CONTROL_PORT),
        None => DEFAULT_CONTROL_PORT,
    };

    let path = FieldPath::network("tunnel_port");
    if let Some(v) = lw.take(&path, s.tunnel_port) {
        network.tunnel_port = lw
            .int_in_range(&path, v, 1, 65534)
            .and_then(|v| u16::try_from(v).ok());
    }

    // Without (or with an empty) `vlans` every VLAN and the untagged
    // traffic pass, like on a trunk between two switches.
    let path = FieldPath::network("vlans");
    network.vlans = match lw.take(&path, s.vlans) {
        None => VlanSet::all(),
        Some(RawVlans::Text(t)) if t.trim().is_empty() => VlanSet::all(),
        Some(vlans) => match parse_vlans(vlans) {
            Ok(set) => set,
            Err(e) => {
                lw.error(path, format!("network.vlans: {e}"));
                VlanSet::all()
            }
        },
    };

    let path = FieldPath::network("mtu_probe_interval");
    network.mtu_probe_interval = match lw.take(&path, s.mtu_probe_interval) {
        Some(text) => lw
            .duration(&path, &text)
            .unwrap_or(DEFAULT_MTU_PROBE_INTERVAL),
        None => DEFAULT_MTU_PROBE_INTERVAL,
    };

    let path = FieldPath::network("commit_timeout");
    network.commit_timeout = match lw.take(&path, s.commit_timeout) {
        Some(text) => lw.duration(&path, &text).unwrap_or(DEFAULT_COMMIT_TIMEOUT),
        None => DEFAULT_COMMIT_TIMEOUT,
    };

    let path = FieldPath::network("mss");
    if let Some(v) = lw.take(&path, s.mss) {
        network.mss = lw
            .int_in_range(&path, v, 1, 65535)
            .and_then(|v| u16::try_from(v).ok());
    }
}

/// Parses `"10-50"`, `"10,20,30-40"` or a list `[10, "20-30"]`.
fn parse_vlans(vlans: RawVlans) -> Result<VlanSet, super::vlan::VlanSetError> {
    match vlans {
        RawVlans::Text(text) => text.parse::<VlanSet>(),
        RawVlans::List(items) => {
            let mut set = VlanSet::new();
            items.iter().try_for_each(|item| match item {
                RawVlanItem::Num(n) => set.insert_checked(*n),
                RawVlanItem::Text(t) => set.insert_item(t),
            })?;
            if set.is_empty() {
                Err(super::vlan::VlanSetError::Empty)
            } else {
                Ok(set)
            }
        }
    }
}

/// Lowers one site; its references are resolved once all sites are read.
fn lower_site(lw: &mut Lowering, i: usize, s: RawSite) -> Option<(Site, SiteRefs)> {
    let name_path = FieldPath::site_field(i, "name");
    let name = lw.take(&name_path, s.name);
    let addr_path = FieldPath::site_field(i, "address");
    let address = lw.take(&addr_path, s.address);
    let second_path = FieldPath::site_field(i, "second_address");
    let second = lw.take(&second_path, s.second_address);
    let id_path = FieldPath::site_field(i, "id");
    let id_text = lw.take(&id_path, s.id);
    let vlans_path = FieldPath::site_field(i, "vlans");
    let vlans = lw.take(&vlans_path, s.vlans);
    let own_path = FieldPath::site_field(i, "own_vlans");
    let own_vlans = lw.take(&own_path, s.own_vlans);
    let breakout = lw.take(&FieldPath::site_field(i, "breakout"), s.breakout);
    let forward_path = FieldPath::site_field(i, "forward");
    let forward = lw.take(&forward_path, s.forward);
    let mut port = |field: &str, value: Option<Spanned<i64>>, max: i64| {
        let path = FieldPath::site_field(i, field);
        let value = lw.take(&path, value)?;
        lw.int_in_range(&path, value, 1, max)
            .and_then(|v| u16::try_from(v).ok())
    };
    let ports = SitePorts {
        control: port("control_port", s.control_port, 65535),
        tunnel: port("tunnel_port", s.tunnel_port, 65534),
    };
    let online = lw
        .take(&FieldPath::site_field(i, "online"), s.online)
        .unwrap_or(true);
    let encrypted = lw
        .take(&FieldPath::site_field(i, "encrypted"), s.encrypted)
        .unwrap_or(false);
    let changes_path = FieldPath::site_field(i, "changes");
    let changes = lw.take(&changes_path, s.changes);
    let managed_path = FieldPath::site_field(i, "managed_by");
    let managed_by = lw.take(&managed_path, s.managed_by);
    let self_managed = lw
        .take(&FieldPath::site_field(i, "self_managed"), s.self_managed)
        .unwrap_or(false);
    // Written by 1.0.23 and 1.0.24; the mode is detected now.
    let mode_path = FieldPath::site_field(i, "tunnel_mode");
    let tunnel_mode = lw.take(&mode_path, s.tunnel_mode).is_some();
    // Written by 1.0.22; its server may rename a site now.
    let rename_path = FieldPath::site_field(i, "rename_by_manager");
    let rename_by_manager = lw.take(&rename_path, s.rename_by_manager).is_some();
    // `uplink = ""` marks a server explicitly.
    let uplink_given = s.uplink.is_some();
    let uplink_path = FieldPath::site_field(i, "uplink");
    let uplink = lw
        .take(&uplink_path, s.uplink)
        .map(|u| u.trim().to_string())
        .filter(|u| !u.is_empty());

    let label = name
        .as_deref()
        .map_or_else(|| format!("site #{}", i + 1), |n| format!("site \"{n}\""));
    for (field, value) in [("role", s.role), ("hub", s.hub)] {
        let path = FieldPath::site_field(i, field);
        if lw.take(&path, value).is_some() {
            lw.warning(
                path,
                format!(
                    "{label}: `{field}` is no longer used and is ignored; use `server` to make a site a client of another"
                ),
            );
        }
    }
    if tunnel_mode {
        lw.warning(
            mode_path,
            format!(
                "{label}: `tunnel_mode` is no longer used and is ignored; the tunnel finds out by itself whether its server reaches it directly"
            ),
        );
    }
    if rename_by_manager {
        lw.warning(
            rename_path,
            format!(
                "{label}: `rename_by_manager` is no longer used and is ignored; its server may rename it"
            ),
        );
    }
    let name = lw.required(name_path, name, &format!("{label}: name"));
    let vlans = vlans.and_then(|v| match v {
        // Empty: the default VLANs of the network.
        RawVlans::Text(t) if t.trim().is_empty() => None,
        v => match parse_vlans(v) {
            Ok(set) => Some(set),
            Err(e) => {
                lw.error(vlans_path, format!("{label}: vlans: {e}"));
                None
            }
        },
    });
    let own_vlans = own_vlans.and_then(|v| match v {
        RawVlans::Text(t) if t.trim().is_empty() || t.trim() == "none" => None,
        v => match parse_vlans(v) {
            Ok(set) => Some(set),
            Err(e) => {
                lw.error(own_path, format!("{label}: own_vlans: {e}"));
                None
            }
        },
    });
    let address = lw
        .required(addr_path.clone(), address, &format!("{label}: address"))
        .and_then(|a| match a.trim().parse::<IpAddr>() {
            Ok(ip) => Some(ip),
            Err(_) => {
                lw.error(
                    addr_path,
                    format!(
                        "{label}: address \"{a}\" is not an IP address (IPv4 like 10.8.0.1 or IPv6 like 2001:db8::1)"
                    ),
                );
                None
            }
        });
    // A placeholder of a site without a box follows its name (see `link`).
    let id = match id_text.map(|text| (text.parse::<SiteId>(), text)) {
        None => Some(None),
        Some((Ok(id), _)) => Some(Some(id)),
        Some((Err(e), text)) => {
            lw.error(id_path, format!("{label}: id \"{text}\" is {e}"));
            None
        }
    };
    let breakout = breakout.map_or_else(Breakouts::new, |b| lower_breakout(lw, i, &label, b));
    let forward = forward.map_or_else(Vec::new, |f| lower_forward(lw, i, &label, f));
    let changes = changes.and_then(|c| match c.parse::<Changes>() {
        Ok(c) => Some(c),
        Err(e) => {
            lw.error(
                changes_path,
                format!("{label}: changes: {e} (who changes its tunnel to its server)"),
            );
            None
        }
    });
    let second_address = match second.map(|t| (t.trim().parse::<IpAddr>(), t)) {
        None => None,
        Some((Ok(a), _)) => Some(a),
        Some((Err(_), text)) => {
            lw.error(
                second_path,
                format!("{label}: second_address \"{text}\" is not an IP address"),
            );
            None
        }
    };
    let name = name?;
    let refs = SiteRefs {
        uplink: uplink.map(|text| Ref {
            text,
            path: uplink_path,
            what: format!("site \"{name}\": server"),
        }),
        changes,
        managed_by: managed_by.map(|text| Ref {
            text,
            path: managed_path,
            what: format!("site \"{name}\": managed_by"),
        }),
        self_managed,
        uplink_given,
    };
    Some((
        Site {
            id: id?.unwrap_or_else(|| SiteId::provisional(&name)),
            name,
            address: address?,
            second_address,
            vlans,
            own_vlans,
            online,
            encrypted,
            changes: Changes::default(),
            uplink: None,
            breakout,
            forward,
            ports,
        },
        refs,
    ))
}

/// `breakout = { <VLAN> = { uplink = "<interface>", except = [<networks>] } }`.
fn lower_breakout(
    lw: &mut Lowering,
    i: usize,
    label: &str,
    raw: Ordered<Spanned<RawBreakout>>,
) -> Breakouts {
    let mut breakouts = Breakouts::new();
    for (key, entry) in raw.0 {
        let key_span = key.span();
        let key = key.into_inner();
        let vid = match key.trim().parse::<u16>() {
            Ok(v) if (VID_MIN..=VID_MAX).contains(&v) => v,
            _ => {
                let path = FieldPath::site_field(i, "breakout");
                lw.span(&path, key_span);
                lw.error(
                    path,
                    format!(
                        "{label}: breakout: \"{key}\" is not a VLAN ID ({VID_MIN}-{VID_MAX}); write breakout = {{ <VLAN> = {{}} }}, e.g. {{ 10 = {{}} }} (untagged traffic: 1)"
                    ),
                );
                continue;
            }
        };
        let path = FieldPath::site_field(i, &format!("breakout.{vid}"));
        lw.span(&path, entry.span());
        if breakouts.contains_key(&vid) {
            lw.error(
                path,
                format!("{label}: breakout: VLAN {vid} is listed twice"),
            );
            continue;
        }
        let entry = entry.into_inner();
        let uplink_path = FieldPath::site_field(i, &format!("breakout.{vid}.uplink"));
        let uplink = lw
            .take(&uplink_path, entry.uplink)
            .map(|u| u.trim().to_string())
            .filter(|u| !u.is_empty() && u != "auto");
        let except_path = FieldPath::site_field(i, &format!("breakout.{vid}.except"));
        let mut except = std::collections::BTreeSet::new();
        for item in lw.take(&except_path, entry.except).unwrap_or_default() {
            let span = item.span();
            let text = item.into_inner();
            match crate::breakout::parse_net(&text) {
                Some(net) => {
                    except.insert(net);
                }
                None => {
                    lw.span(&except_path, span);
                    lw.error(
                        except_path.clone(),
                        format!(
                            "{label}: breakout {vid}: except \"{text}\" is not an address or a network like 203.0.113.0/24 or 2001:db8::/32"
                        ),
                    );
                }
            }
        }
        let check = lower_check(
            lw,
            i,
            label,
            vid,
            entry.check,
            entry.check_mode,
            entry.check_silent,
            entry.check_remember,
            entry.check_outage,
            entry.check_wait,
            entry.check_gateway,
        );
        breakouts.insert(
            vid,
            Breakout {
                uplink,
                except,
                upnp: entry.upnp,
                natpmp: entry.natpmp.unwrap_or(true),
                check,
            },
        );
    }
    breakouts
}

/// `check` and the keys that begin with `check_` of one VLAN of `breakout`
/// (each left out: its default).
#[allow(clippy::too_many_arguments)]
fn lower_check(
    lw: &mut Lowering,
    i: usize,
    label: &str,
    vid: u16,
    mode: Option<Spanned<String>>,
    pace: Option<Spanned<String>>,
    silent: Option<Spanned<String>>,
    remember: Option<Spanned<i64>>,
    outage: Option<Spanned<i64>>,
    wait: Option<Spanned<i64>>,
    gateway: Option<Spanned<RawWords>>,
) -> BreakoutCheck {
    let mut check = BreakoutCheck::default();
    let field = |name: &str| FieldPath::site_field(i, &format!("breakout.{vid}.{name}"));
    if let Some(text) = lw.take(&field("check"), mode) {
        match CheckMode::parse(&text) {
            Some(m) => check.mode = m,
            None => lw.error(
                field("check"),
                format!(
                    "{label}: breakout {vid}: check \"{text}\" is none of firewall, behind, destination, off"
                ),
            ),
        }
    }
    if let Some(text) = lw.take(&field("check_mode"), pace) {
        match CheckPace::parse(&text) {
            Some(p) => check.pace = p,
            None => lw.error(
                field("check_mode"),
                format!(
                    "{label}: breakout {vid}: check_mode \"{text}\" is neither fast nor strict"
                ),
            ),
        }
    }
    if let Some(text) = lw.take(&field("check_silent"), silent) {
        match CheckSilent::parse(&text) {
            Some(s) => check.silent = s,
            None => lw.error(
                field("check_silent"),
                format!(
                    "{label}: breakout {vid}: check_silent \"{text}\" is neither block nor allow"
                ),
            ),
        }
    }
    let number = |lw: &mut Lowering,
                  name: &str,
                  raw: Option<Spanned<i64>>,
                  range: std::ops::RangeInclusive<u32>,
                  unit: &str|
     -> Option<u32> {
        let value = lw.take(&field(name), raw)?;
        match u32::try_from(value).ok().filter(|v| range.contains(v)) {
            Some(v) => Some(v),
            None => {
                lw.error(
                    field(name),
                    format!(
                        "{label}: breakout {vid}: {name} {value} is not between {} and {} {unit}",
                        range.start(),
                        range.end()
                    ),
                );
                None
            }
        }
    };
    if let Some(v) = number(
        lw,
        "check_remember",
        remember,
        BreakoutCheck::REMEMBER_RANGE,
        "seconds",
    ) {
        check.remember_secs = v;
    }
    check.outage_secs = number(
        lw,
        "check_outage",
        outage,
        BreakoutCheck::OUTAGE_RANGE,
        "seconds",
    );
    if let Some(v) = number(
        lw,
        "check_wait",
        wait,
        BreakoutCheck::WAIT_RANGE,
        "milliseconds",
    ) {
        check.wait_ms = v;
    }
    if let Some(words) = lw.take(&field("check_gateway"), gateway) {
        let read = match &words {
            RawWords::One(text) => CheckGateway::parse(text),
            RawWords::Many(list) => CheckGateway::from_words(list.iter().map(String::as_str)),
        };
        match read {
            Ok(gateway) => check.gateway = gateway,
            Err(why) => lw.error(
                field("check_gateway"),
                format!("{label}: breakout {vid}: check_gateway: {why}"),
            ),
        }
    }
    check
}

/// `forward = [{ vlan = 20, proto = "tcp", port = 443, to = "10.20.0.5" }]`.
fn lower_forward(
    lw: &mut Lowering,
    i: usize,
    label: &str,
    raw: Vec<Spanned<RawForward>>,
) -> Vec<Forward> {
    let mut forwards = Vec::new();
    for (j, entry) in raw.into_iter().enumerate() {
        let path = |field: &str| {
            if field.is_empty() {
                FieldPath::site_field(i, &format!("forward.{j}"))
            } else {
                FieldPath::site_field(i, &format!("forward.{j}.{field}"))
            }
        };
        lw.span(&path(""), entry.span());
        let entry = entry.into_inner();
        let what = format!("{label}: forward {}", j + 1);
        let mut ok = true;
        let name = lw
            .take(&path("name"), entry.name)
            .map(|n| n.trim().to_string())
            .filter(|n| !n.is_empty());
        let vlan_path = path("vlan");
        let vlan = match lw.take(&vlan_path, entry.vlan) {
            Some(RawLocalVid::Text(t)) if t.trim() == "native" => Some(NATIVE_VID),
            Some(RawLocalVid::Num(n)) => lw
                .int_in_range(&vlan_path, n, i64::from(VID_MIN), i64::from(VID_MAX))
                .and_then(|v| u16::try_from(v).ok()),
            Some(RawLocalVid::Text(t)) => {
                lw.error(
                    vlan_path,
                    format!(
                        "{what}: vlan \"{t}\" is no VLAN ID ({VID_MIN}-{VID_MAX}) or \"native\""
                    ),
                );
                None
            }
            None => {
                lw.error(
                    vlan_path,
                    format!("{what}: vlan is missing (the VLAN of the device)"),
                );
                None
            }
        };
        let proto_path = path("proto");
        let proto = match lw.take(&proto_path, entry.proto) {
            None => Some(ForwardProto::Tcp),
            Some(text) => ForwardProto::parse(&text).or_else(|| {
                lw.error(
                    proto_path,
                    format!("{what}: proto \"{text}\" is not \"tcp\", \"udp\" or \"both\""),
                );
                None
            }),
        };
        let port_path = path("port");
        let ports = match lw.take(&port_path, entry.port) {
            Some(RawLocalVid::Num(n)) => lw
                .int_in_range(&port_path, n, 1, 65535)
                .and_then(|p| u16::try_from(p).ok())
                .map(PortRange::single),
            Some(RawLocalVid::Text(t)) => PortRange::parse(&t)
                .map_err(|e| lw.error(port_path, format!("{what}: port: {e}")))
                .ok(),
            None => {
                lw.error(
                    port_path,
                    format!("{what}: port is missing (e.g. 443 or \"8000-8010\")"),
                );
                None
            }
        };
        let to_path = path("to");
        let target = match lw.take(&to_path, entry.to) {
            Some(text) => crate::forward::parse_target(&text)
                .map_err(|e| lw.error(to_path, format!("{what}: to: {e}")))
                .ok(),
            None => {
                lw.error(
                    to_path,
                    format!("{what}: to is missing (the device, e.g. \"10.20.0.5\" or \"10.20.0.5:8080\")"),
                );
                None
            }
        };
        let from_path = path("from");
        let mut from = std::collections::BTreeSet::new();
        for item in lw.take(&from_path, entry.from).unwrap_or_default() {
            let span = item.span();
            let text = item.into_inner();
            match crate::breakout::parse_net(&text) {
                Some(net) => {
                    from.insert(net);
                }
                None => {
                    ok = false;
                    lw.span(&from_path, span);
                    lw.error(
                        from_path.clone(),
                        format!(
                            "{what}: from \"{text}\" is not an address or a network like 198.51.100.0/24 or 2001:db8::/32"
                        ),
                    );
                }
            }
        }
        let uplink = lw
            .take(&path("uplink"), entry.uplink)
            .map(|u| u.trim().to_string())
            .filter(|u| !u.is_empty() && u != "auto");
        let (Some(vlan), Some(proto), Some(ports), Some((to, to_port)), true) =
            (vlan, proto, ports, target, ok)
        else {
            continue;
        };
        // The same port inside is no other port.
        let to_port = to_port.filter(|p| ports.is_range() || *p != ports.first);
        forwards.push(Forward {
            name,
            vlan,
            proto,
            ports,
            to,
            to_port,
            from,
            uplink,
            reflection: entry.reflection.unwrap_or(true),
            enabled: entry.enabled.unwrap_or(true),
        });
    }
    forwards
}

fn lower_map(lw: &mut Lowering, i: usize, m: RawMap) -> Option<PendingMap> {
    let site_path = FieldPath::map_field(i, "site");
    let site = lw.take(&site_path, m.site);
    let local_path = FieldPath::map_field(i, "local");
    let local = lw.take(&local_path, m.local);
    let shared_path = FieldPath::map_field(i, "shared");
    let shared = lw.take(&shared_path, m.shared);

    let label = format!("map #{}", i + 1);
    let site = lw
        .required(site_path.clone(), site, &format!("{label}: site"))
        .map(|text| Ref {
            text,
            path: site_path,
            what: label.clone(),
        });
    let local = lw
        .required(
            local_path.clone(),
            local,
            &format!("{label}: local (\"native\" or a VLAN ID)"),
        )
        .and_then(|l| match l {
            RawLocalVid::Text(t) if t == "native" => Some(LocalVid::Native),
            RawLocalVid::Text(t) => {
                lw.error(
                    local_path,
                    format!("{label}: local must be \"native\" or a VLAN ID, got \"{t}\""),
                );
                None
            }
            RawLocalVid::Num(n) => lw
                .int_in_range(&local_path, n, i64::from(VID_MIN), i64::from(VID_MAX))
                .and_then(|v| u16::try_from(v).ok())
                .map(LocalVid::Vid),
        });
    let shared = lw
        .required(shared_path.clone(), shared, &format!("{label}: shared"))
        .and_then(|n| {
            lw.int_in_range(&shared_path, n, i64::from(VID_MIN), i64::from(VID_MAX))
                .and_then(|v| u16::try_from(v).ok())
        });

    Some(PendingMap {
        site: Target::Named(site?),
        local: local?,
        shared: shared?,
    })
}

fn lower_tunnel(lw: &mut Lowering, i: usize, t: RawTunnel) -> Option<PendingTunnel> {
    let label = format!("tunnel #{}", i + 1);
    let between_path = FieldPath::tunnel_field(i, "between");
    let between = lw.take(&between_path, t.between);
    let vlans_path = FieldPath::tunnel_field(i, "vlans");
    let vlans = lw.take(&vlans_path, t.vlans);
    let sites = lw
        .required(
            between_path.clone(),
            between,
            &format!("{label}: between (the two sites, e.g. [\"hq\", \"lab\"])"),
        )
        .and_then(|names| match names.as_slice() {
            [a, b] if a != b => Some([a, b].map(|text| {
                Target::Named(Ref {
                    text: text.clone(),
                    path: between_path.clone(),
                    what: label.clone(),
                })
            })),
            [a, _] => {
                lw.error(
                    between_path.clone(),
                    format!("{label}: a tunnel connects two sites, not \"{a}\" with itself"),
                );
                None
            }
            _ => {
                lw.error(
                    between_path.clone(),
                    format!(
                        "{label}: between needs exactly two site names, e.g. [\"hq\", \"lab\"]"
                    ),
                );
                None
            }
        });
    let vlans = lw
        .required(
            vlans_path.clone(),
            vlans,
            &format!("{label}: vlans (e.g. \"10-20\" or \"none\")"),
        )
        .and_then(|v| match v {
            RawVlans::Text(t) if t.trim() == "none" => Some(VlanSet::new()),
            RawVlans::Text(t) if t.trim().is_empty() => Some(VlanSet::all()),
            v => match parse_vlans(v) {
                Ok(set) => Some(set),
                Err(e) => {
                    lw.error(vlans_path, format!("{label}: vlans: {e}"));
                    None
                }
            },
        });
    Some(PendingTunnel {
        index: i,
        sites: sites?,
        vlans: vlans?,
    })
}

/// True if `local.toml` names a site by its name, not by its identity (a
/// file of an older version).
pub fn local_uses_names(text: &str) -> bool {
    let Ok(table) = toml::from_str::<toml::Table>(text) else {
        return false;
    };
    let is_name = |s: &str| s.trim().parse::<SiteId>().is_err();
    table
        .get("self")
        .and_then(toml::Value::as_str)
        .is_some_and(is_name)
        || table
            .get("tunnels")
            .and_then(toml::Value::as_table)
            .is_some_and(|t| t.keys().any(|k| is_name(k)))
}

/// Parses `local.toml`. Its sites (`self`, `[tunnels.<site>]`) are
/// identities, or names (files of older versions) of sites of `network`.
pub fn parse_local(text: &str, network: Option<&Network>) -> Result<ParsedLocal, Vec<Diagnostic>> {
    let mut lw = Lowering::new(ConfigFile::Local, text);
    let raw: RawLocal = match toml::from_str(text) {
        Ok(raw) => raw,
        Err(e) => return Err(vec![toml_error(ConfigFile::Local, &lw.spans, &e)]),
    };
    let sites = network.map_or(&[][..], |n| n.sites.as_slice());
    let self_path = FieldPath::local("self");
    let self_id = lw.take(&self_path, raw.self_name).and_then(|text| {
        let r = Ref {
            text,
            path: self_path,
            what: "self".into(),
        };
        resolve(&mut lw, sites, None, &r)
    });
    let trunk_path = FieldPath::local("trunk");
    let trunk = lw
        .take(&trunk_path, raw.trunk)
        .map(RawPorts::into_vec)
        .unwrap_or_default();
    // The default name is no setting of its own (written back without it).
    let bridge = lw
        .take(&FieldPath::local("bridge"), raw.bridge)
        .filter(|b| b != crate::BRIDGE_NAME);
    let mut tunnel_trunks = std::collections::BTreeMap::new();
    let mut tunnel_modes = std::collections::BTreeMap::new();
    let mut loss_budgets = std::collections::BTreeMap::new();
    let mut relay_queues = std::collections::BTreeMap::new();
    let mut split_sizes = std::collections::BTreeMap::new();
    let mut shapes = std::collections::BTreeMap::new();
    let mut lanes = std::collections::BTreeMap::new();
    let mut tunnel_lane_settings = std::collections::BTreeMap::new();
    let mut tunnel_addresses = std::collections::BTreeMap::new();
    let mut tunnel_interfaces = std::collections::BTreeMap::new();
    for (site, tunnel) in raw.tunnels.unwrap_or_default() {
        // (The first key of the table names it in an error.)
        let key = [
            (tunnel.trunk.is_some(), "trunk"),
            (tunnel.mode.is_some(), "mode"),
            (tunnel.loss_budget.is_some(), "loss_budget"),
            (tunnel.relay_queue.is_some(), "relay_queue"),
            (tunnel.split_size.is_some(), "split_size"),
            (tunnel.shape.is_some(), "shape"),
            (tunnel.lanes.is_some(), "lanes"),
            (tunnel.lanes_min.is_some(), "lanes_min"),
            (tunnel.lanes_max.is_some(), "lanes_max"),
            (tunnel.lanes_start.is_some(), "lanes_start"),
            (tunnel.lanes_cpu.is_some(), "lanes_cpu"),
            (tunnel.lanes_retest.is_some(), "lanes_retest"),
            (tunnel.lanes_gain.is_some(), "lanes_gain"),
            (tunnel.address.is_some(), "address"),
            (tunnel.interfaces.is_some(), "interfaces"),
        ]
        .into_iter()
        .find(|(there, _)| *there)
        .map_or("trunk", |(_, key)| key);
        let r = Ref {
            path: FieldPath::local(&format!("tunnels.{site}.{key}")),
            text: site,
            what: "tunnels".into(),
        };
        let Some(id) = resolve(&mut lw, sites, None, &r) else {
            continue;
        };
        let name = sites
            .iter()
            .find(|s| s.id == id)
            .map_or_else(|| id.to_string(), |s| s.name.clone());
        let twice = |lw: &mut Lowering, path: FieldPath| {
            lw.error(
                path,
                format!(
                    "the tunnel to \"{name}\" is listed twice (by its name and by its identity)"
                ),
            );
        };
        // The validation names the entry by the identity.
        let path = FieldPath::local(&format!("tunnels.{id}.trunk"));
        if let Some(t) = lw.take(&path, tunnel.trunk)
            && tunnel_trunks.insert(id, t.into_vec()).is_some()
        {
            twice(&mut lw, path);
        }
        // `auto` (the default) is no entry, as it is written back.
        let path = FieldPath::local(&format!("tunnels.{id}.mode"));
        if let Some(text) = lw.take(&path, tunnel.mode) {
            match text.parse::<TunnelPin>() {
                Ok(TunnelPin::Auto) => {}
                Ok(pin) => {
                    if tunnel_modes.insert(id, pin).is_some() {
                        twice(&mut lw, path);
                    }
                }
                Err(e) => lw.error(path, format!("the mode of the tunnel to \"{name}\": {e}")),
            }
        }
        // Its loss budget: `auto` (the default) is no entry either.
        let path = FieldPath::local(&format!("tunnels.{id}.loss_budget"));
        if let Some(text) = lw.take(&path, tunnel.loss_budget) {
            match text.parse::<LossBudget>() {
                Ok(LossBudget::Auto) => {}
                Ok(budget) => {
                    if loss_budgets.insert(id, budget).is_some() {
                        twice(&mut lw, path);
                    }
                }
                Err(e) => lw.error(
                    path,
                    format!("the loss budget of the tunnel to \"{name}\": {e}"),
                ),
            }
        }
        // The queue of its relay legs: `auto` (the default) is no entry.
        let path = FieldPath::local(&format!("tunnels.{id}.relay_queue"));
        if let Some(text) = lw.take(&path, tunnel.relay_queue) {
            match text.parse::<RelayQueue>() {
                Ok(RelayQueue::Auto) => {}
                Ok(queue) => {
                    if relay_queues.insert(id, queue).is_some() {
                        twice(&mut lw, path);
                    }
                }
                Err(e) => lw.error(
                    path,
                    format!("the relay queue of the tunnel to \"{name}\": {e}"),
                ),
            }
        }
        // The packets for what does not fit its path: the default is no
        // entry.
        let path = FieldPath::local(&format!("tunnels.{id}.split_size"));
        if let Some(raw) = lw.take(&path, tunnel.split_size) {
            let text = match raw {
                RawLimit::Num(n) => n.to_string(),
                RawLimit::Text(text) => text,
            };
            match text.parse::<SplitSize>() {
                Ok(size) if size == SplitSize::default() => {}
                Ok(size) => {
                    if split_sizes.insert(id, size).is_some() {
                        twice(&mut lw, path);
                    }
                }
                Err(e) => lw.error(
                    path,
                    format!("the split size of the tunnel to \"{name}\": {e}"),
                ),
            }
        }
        // What the box sends into it at most: kept as written (`off` is not
        // the same as following the box, which is no entry).
        let path = FieldPath::local(&format!("tunnels.{id}.shape"));
        if let Some(text) = lw.take(&path, tunnel.shape) {
            match text.parse::<Shape>() {
                Ok(shape) => {
                    if shapes.insert(id, shape).is_some() {
                        twice(&mut lw, path);
                    }
                }
                Err(e) => lw.error(path, format!("the shape of the tunnel to \"{name}\": {e}")),
            }
        }
        let path = FieldPath::local(&format!("tunnels.{id}.lanes"));
        if let Some(raw) = lw.take(&path, tunnel.lanes) {
            let fixed = lane_count(&mut lw, &path, raw, &format!("the tunnel to \"{name}\""));
            if lanes.insert(id, fixed).is_some() {
                twice(&mut lw, path);
            }
        }
        // How it finds its number, where that differs from the box's.
        let at = format!("tunnels.{id}.");
        let own = lane_settings(
            &mut lw,
            &at,
            &format!(" of the tunnel to \"{name}\""),
            [
                (LaneKey::Min, tunnel.lanes_min),
                (LaneKey::Max, tunnel.lanes_max),
                (LaneKey::Start, tunnel.lanes_start),
                (LaneKey::Cpu, tunnel.lanes_cpu),
                (LaneKey::Retest, tunnel.lanes_retest),
                (LaneKey::Gain, tunnel.lanes_gain),
            ],
        );
        if let Some((first, _)) = own.written().next()
            && tunnel_lane_settings.insert(id, own).is_some()
        {
            twice(&mut lw, FieldPath::local(&format!("{at}{}", first.key())));
        }
        // Where this box reaches that site (the validation checks it
        // against the network).
        let path = FieldPath::local(&format!("tunnels.{id}.address"));
        if let Some(text) = lw.take(&path, tunnel.address) {
            match text.trim().parse::<IpAddr>() {
                Ok(address) => {
                    if tunnel_addresses.insert(id, address).is_some() {
                        twice(&mut lw, path);
                    }
                }
                Err(_) => lw.error(
                    path,
                    format!(
                        "the address of the tunnel to \"{name}\": \"{text}\" is not an IP address (IPv4 like 203.0.113.7 or IPv6 like 2001:db8::7)"
                    ),
                ),
            }
        }
        // The addresses of this box in VLANs of its trunk.
        let table = format!("tunnels.{id}.interfaces");
        let own = box_interfaces::lower(&mut lw, &table, tunnel.interfaces);
        if !own.is_empty() && tunnel_interfaces.insert(id, own).is_some() {
            twice(&mut lw, FieldPath::local(&table));
        }
    }
    let path = FieldPath::local("commit_timeout");
    let commit_timeout = lw
        .take(&path, raw.commit_timeout)
        .and_then(|text| lw.duration(&path, &text));
    let path = FieldPath::local("mtu_probe_interval");
    let mtu_probe_interval = lw
        .take(&path, raw.mtu_probe_interval)
        .and_then(|text| lw.duration(&path, &text));
    let path = FieldPath::local("mss");
    let mss = lw.take(&path, raw.mss).and_then(|v| {
        lw.int_in_range(&path, v, 1, 65535)
            .and_then(|v| u16::try_from(v).ok())
    });
    // The tuning of the box: words of a few options.
    fn choice<T: std::str::FromStr<Err = String> + Default>(
        lw: &mut Lowering,
        key: &str,
        value: Option<Spanned<String>>,
    ) -> T {
        let path = FieldPath::local(key);
        lw.take(&path, value)
            .and_then(|text| match text.parse::<T>() {
                Ok(v) => Some(v),
                Err(e) => {
                    lw.error(path, format!("{key}: {e}"));
                    None
                }
            })
            .unwrap_or_default()
    }
    let rps_transport: RpsMode = choice(&mut lw, "rps_transport", raw.rps_transport);
    let rps_trunk: RpsMode = choice(&mut lw, "rps_trunk", raw.rps_trunk);
    let rps_tunnel: RpsMode = choice(&mut lw, "rps_tunnel", raw.rps_tunnel);
    let skip_conntrack: ConntrackSkip = choice(&mut lw, "skip_conntrack", raw.skip_conntrack);
    let fragments: Fragments = choice(&mut lw, "fragments", raw.fragments);
    let shape: Shape = choice(&mut lw, "shape", raw.shape);
    let breakout_fastpath: Fastpath = choice(&mut lw, "breakout_fastpath", raw.breakout_fastpath);
    let breakout_check_mode: OwnPace =
        choice(&mut lw, "breakout_check_mode", raw.breakout_check_mode);
    let path = FieldPath::local("breakout_check_outage");
    let breakout_check_outage = lw
        .take(&path, raw.breakout_check_outage)
        .and_then(|value| {
            let text = match value {
                RawLimit::Num(n) => n.to_string(),
                RawLimit::Text(text) => text,
            };
            text.parse::<OwnOutage>()
                .map_err(|e| lw.error(path, format!("breakout_check_outage: {e}")))
                .ok()
        })
        .unwrap_or_default();
    let path = FieldPath::local("breakout_keep");
    let breakout_keep = lw
        .take(&path, raw.breakout_keep)
        .and_then(|value| {
            let text = match value {
                RawLimit::Num(n) => n.to_string(),
                RawLimit::Text(text) => text,
            };
            text.parse::<BreakoutKeep>()
                .map_err(|e| lw.error(path, format!("breakout_keep: {e}")))
                .ok()
        })
        .unwrap_or_default();
    let tcp_congestion: TcpCongestion = choice(&mut lw, "tcp_congestion", raw.tcp_congestion);
    // The storm limits: one for every VLAN, and those of single VLANs.
    let path = FieldPath::local("storm");
    let storm = lw
        .take(&path, raw.storm)
        .and_then(|v| limit(&mut lw, path, "storm", v))
        .unwrap_or_default();
    let mut storm_vlans = std::collections::BTreeMap::new();
    if let Some(table) = raw.storm_vlans {
        lw.span(&FieldPath::local("storm_vlans"), table.span());
        for (vlan, value) in table.into_inner().0 {
            let path = FieldPath::local(&format!("storm_vlans.{}", vlan.get_ref().trim()));
            lw.span(&path, vlan.span());
            let vlan = vlan.into_inner();
            let Some(vid) = vlan
                .trim()
                .parse::<u16>()
                .ok()
                .filter(|v| (VID_MIN..=VID_MAX).contains(v))
            else {
                lw.error(
                    path,
                    format!(
                        "storm_vlans: \"{vlan}\" is not a VLAN ID ({VID_MIN}-{VID_MAX}); write e.g. 20 = 5000 or 40 = \"off\""
                    ),
                );
                continue;
            };
            let value = lw.take(&path, Some(value));
            if let Some(v) =
                value.and_then(|v| limit(&mut lw, path, &format!("storm_vlans {vid}"), v))
            {
                storm_vlans.insert(vid, v);
            }
        }
    }
    // What the guards of the box do on their own.
    let path = FieldPath::local("loop_guard");
    let loop_guard = lw
        .take(&path, raw.loop_guard)
        .and_then(|value| {
            let text = match value {
                RawLimit::Num(n) => n.to_string(),
                RawLimit::Text(text) => text,
            };
            text.parse::<LoopLimit>()
                .map_err(|e| lw.error(path, format!("loop_guard: {e}")))
                .ok()
        })
        .unwrap_or_default();
    let loop_guard_return: LoopReturn = choice(&mut lw, "loop_guard_return", raw.loop_guard_return);
    let fast_stop: FastStop = choice(&mut lw, "fast_stop", raw.fast_stop);
    let spanning_tree: SpanningTree = choice(&mut lw, "spanning_tree", raw.spanning_tree);
    let user_guard: UserGuard = choice(&mut lw, "user_guard", raw.user_guard);
    let pmtu_guard: PathGuard = choice(&mut lw, "pmtu_guard", raw.pmtu_guard);
    let path = FieldPath::local("relay_share");
    let relay_share = lw
        .take(&path, raw.relay_share)
        .and_then(|value| {
            let text = match value {
                RawLimit::Num(n) => n.to_string(),
                RawLimit::Text(text) => text,
            };
            text.parse::<RelayShare>()
                .map_err(|e| lw.error(path, format!("relay_share: {e}")))
                .ok()
        })
        .unwrap_or_default();
    let relay_mac_check: RelayMacCheck = choice(&mut lw, "relay_mac_check", raw.relay_mac_check);
    let relay_fresh_start: RelayFreshStart =
        choice(&mut lw, "relay_fresh_start", raw.relay_fresh_start);
    let ask_public_address: AskPublicAddress =
        choice(&mut lw, "ask_public_address", raw.ask_public_address);
    // The classes of VLANs in the shaper.
    let mut priority = std::collections::BTreeMap::new();
    if let Some(table) = raw.priority {
        lw.span(&FieldPath::local("priority"), table.span());
        for (vlan, value) in table.into_inner().0 {
            let path = FieldPath::local(&format!("priority.{}", vlan.get_ref().trim()));
            lw.span(&path, vlan.span());
            let vlan = vlan.into_inner();
            let Some(vid) = vlan
                .trim()
                .parse::<u16>()
                .ok()
                .filter(|v| (VID_MIN..=VID_MAX).contains(v))
            else {
                lw.error(
                    path,
                    format!(
                        "priority: \"{vlan}\" is not a VLAN ID ({VID_MIN}-{VID_MAX}); write e.g. 20 = \"voice\""
                    ),
                );
                continue;
            };
            let Some(value) = lw.take(&path, Some(value)) else {
                continue;
            };
            match value.parse::<Priority>() {
                Ok(p) => {
                    priority.insert(vid, p);
                }
                Err(e) => lw.error(path, format!("priority {vid}: {e}")),
            }
        }
    }
    let interfaces = box_interfaces::lower(&mut lw, "interfaces", raw.interfaces);
    let path = FieldPath::local("lanes");
    let box_lanes = lw
        .take(&path, raw.lanes)
        .and_then(|v| lane_count(&mut lw, &path, v, "this box"));
    let lane_settings = lane_settings(
        &mut lw,
        "",
        "",
        [
            (LaneKey::Min, raw.lanes_min),
            (LaneKey::Max, raw.lanes_max),
            (LaneKey::Start, raw.lanes_start),
            (LaneKey::Cpu, raw.lanes_cpu),
            (LaneKey::Retest, raw.lanes_retest),
            (LaneKey::Gain, raw.lanes_gain),
        ],
    );
    let local = Local {
        self_id,
        trunk,
        bridge,
        tunnel_trunks,
        tunnel_modes,
        loss_budgets,
        relay_queues,
        split_sizes,
        shapes,
        lanes,
        box_lanes,
        lane_settings,
        tunnel_lane_settings,
        tunnel_addresses,
        commit_timeout,
        mtu_probe_interval,
        mss,
        rps_transport,
        rps_trunk,
        rps_tunnel,
        skip_conntrack,
        fragments,
        shape,
        breakout_fastpath,
        breakout_check_mode,
        breakout_check_outage,
        breakout_keep,
        fast_stop,
        spanning_tree,
        tcp_congestion,
        storm,
        storm_vlans,
        loop_guard,
        loop_guard_return,
        user_guard,
        pmtu_guard,
        relay_share,
        relay_mac_check,
        relay_fresh_start,
        ask_public_address,
        priority,
        interfaces,
        tunnel_interfaces,
    };
    if lw.diags.is_empty() {
        Ok(ParsedLocal {
            local,
            spans: lw.spans,
        })
    } else {
        Err(lw.diags)
    }
}

#[cfg(test)]
mod manual;
