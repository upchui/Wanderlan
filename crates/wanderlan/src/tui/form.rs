//! Modal forms that edit the draft: sites, VLAN mappings, network settings and
//! the local settings.
//!
//! Every change re-runs the field parsers and then the full validation on a
//! candidate draft with the edit applied. Diagnostics whose [`FieldPath`]
//! points at one of the form's fields are shown next to that field; other
//! new problems the edit would cause are listed as notes.

mod box_interface;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr as _;

use crossterm::event::{KeyCode, KeyEvent};
use wanderlan_core::api::{Interface, SiteRules, Translation};
use wanderlan_core::config::settings::{self, Setting};
use wanderlan_core::config::{
    BreakoutCheck, Changes, CheckGateway, CheckMode, CheckPace, CheckSilent, Diagnostic, FieldPath,
    Forward, ForwardProto, LaneAuto, LaneKey, Local, LocalVid, LossBudget, Network, PortRange,
    RelayQueue, Severity, Shape, Site, SplitSize, TunnelPin, VID_MAX, VID_MIN, VlanMap, VlanSet,
    site_name_error,
};
use wanderlan_core::identity::SiteId;
use wanderlan_core::{policy, topology};

use super::draft::{Draft, is_within};
use super::format;
use super::input::{Outcome, TextInput};

pub use box_interface::{BoxForm, BoxPlace};

/// What a form edits, by name (or content): a sync or a rollback may
/// replace the draft while the form is open, the entry is found again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FormKind {
    /// A site; `None` adds a new one.
    Site(Option<SiteId>),
    /// A VLAN mapping (as it was); `None` adds a new one.
    Map(Option<VlanMap>),
    /// The ports of this site (its own entry in the network).
    OwnPorts(SiteId),
    /// Only the shared VLANs.
    Vlans,
    /// `local.toml`.
    Local,
    /// Rules for a new invitation (the draft is not changed).
    Invite,
    /// The VLANs of the tunnel between two sites.
    TunnelVlans(SiteId, SiteId),
    /// A new name for a site (everything refers to it by its identity).
    Rename(SiteId),
    /// The local breakout of a VLAN of a site (as it was: site and VLAN);
    /// `None` adds one.
    Breakout(Option<(SiteId, u16)>),
    /// A port forward of a site (as it was: site and forward); `None` adds
    /// one.
    Forward(Option<(SiteId, Forward)>),
    /// The settings of the tunnel of this box to a site (local.toml): its
    /// relay queue, shape, loss budget, split size, lanes, mode and
    /// address.
    Tunnel(SiteId),
    /// An address of this box in a VLAN (local.toml).
    BoxInterface(BoxForm),
}

/// The editable value of a field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Input {
    /// Free text.
    Text(TextInput),
    /// One of a fixed list of values.
    Choice {
        /// The values.
        options: Vec<String>,
        /// Index of the chosen value.
        selected: usize,
    },
}

/// One field of a form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    /// Key in the configuration file (`name`, `hub`, `vlans`, ...).
    pub key: &'static str,
    /// Label shown in the form.
    pub label: &'static str,
    /// Help text shown below the field.
    pub hint: String,
    /// The value.
    pub input: Input,
    /// Disabled fields are skipped (e.g. `hub` of a hub).
    pub enabled: bool,
    /// Not shown at all (and disabled): it belongs to a choice not made.
    pub hidden: bool,
    /// The user changed the field.
    pub touched: bool,
    /// Error from parsing or validation.
    pub error: Option<String>,
    /// Warning from validation.
    pub warning: Option<String>,
    /// Enter on the field opens a list to choose its value from (instead
    /// of saving the form).
    pub pick: bool,
}

impl Field {
    fn text(
        key: &'static str,
        label: &'static str,
        hint: impl Into<String>,
        value: impl Into<String>,
    ) -> Self {
        Self {
            key,
            label,
            hint: hint.into(),
            input: Input::Text(TextInput::new(value)),
            enabled: true,
            hidden: false,
            touched: false,
            error: None,
            warning: None,
            pick: false,
        }
    }

    fn choice(
        key: &'static str,
        label: &'static str,
        hint: impl Into<String>,
        options: Vec<String>,
        value: &str,
    ) -> Self {
        let selected = options.iter().position(|o| o == value).unwrap_or(0);
        Self {
            input: Input::Choice { options, selected },
            ..Self::text(key, label, hint, "")
        }
    }

    /// The current value as text.
    pub fn value(&self) -> &str {
        match &self.input {
            Input::Text(t) => t.value(),
            Input::Choice { options, selected } => {
                options.get(*selected).map_or("", String::as_str)
            }
        }
    }

    /// The error to show. Errors of empty fields the user has not touched
    /// yet (a new form) wait for the first submit.
    pub fn visible_error(&self, submitted: bool) -> Option<&str> {
        let shown = self.touched || submitted || !self.value().is_empty();
        self.error.as_deref().filter(|_| self.enabled && shown)
    }
}

/// Result of a key press in a form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormEvent {
    /// Nothing to do.
    Nothing,
    /// A value changed; the form must be revalidated.
    Changed,
    /// The user cancelled.
    Cancel,
    /// The user wants to save.
    Submit,
    /// The user wants to choose the value of the focused field from a list
    /// ([`Field::pick`]).
    Pick,
}

/// A modal form.
#[derive(Debug, Clone, PartialEq)]
pub struct Form {
    /// What the form edits.
    pub kind: FormKind,
    /// Title of the popup.
    pub title: String,
    /// The fields.
    pub fields: Vec<Field>,
    /// Index of the focused field.
    pub focus: usize,
    /// Problems the edit causes that belong to no single field.
    pub notes: Vec<Diagnostic>,
    /// The user tried to save at least once.
    pub submitted: bool,
    candidate: Option<Box<Draft>>,
}

impl Form {
    fn new(kind: FormKind, title: impl Into<String>, fields: Vec<Field>, draft: &Draft) -> Self {
        let mut form = Self {
            kind,
            title: title.into(),
            fields,
            focus: 0,
            notes: Vec::new(),
            submitted: false,
            candidate: None,
        };
        form.update_enabled();
        // On the first field that can be changed (a site whose rights
        // leave only the tunnel from here).
        form.focus = form.fields.iter().position(|f| f.enabled).unwrap_or(0);
        form.revalidate(draft);
        form
    }

    /// Form for a new site (`None`) or an existing one.
    pub fn site(draft: &Draft, index: Option<usize>) -> Self {
        let existing = index.and_then(|i| draft.network.sites.get(i));
        let (name, address, second, vlans) = match existing {
            Some(s) => (
                s.name.clone(),
                s.address.to_string(),
                s.second_address.map(|a| a.to_string()).unwrap_or_default(),
                s.vlans
                    .as_ref()
                    .map(ToString::to_string)
                    .unwrap_or_default(),
            ),
            None => Default::default(),
        };
        let network = &draft.network;
        let title = match existing {
            Some(s) => format!("Edit site {}", network.label(s.id)),
            None => "New site".to_string(),
        };
        let me = draft.local.self_id;
        let my_name = me.map(|id| network.label(id)).unwrap_or_default();
        let choices: Vec<String> = Changes::ALL.iter().map(|c| c.label().to_string()).collect();
        // A new site: like an invitation, only its server.
        let current = existing.map_or(Changes::Server, |s| s.changes).label();
        // What it is plugged into: a server, or a client of another site.
        let mut servers = vec![NO_SERVER.to_string()];
        servers.extend(
            network
                .sites
                .iter()
                .filter(|s| Some(s.id) != existing.map(|e| e.id))
                .map(|s| network.label(s.id)),
        );
        let server = match existing {
            Some(s) => s
                .uplink
                .map_or_else(|| NO_SERVER.to_string(), |up| network.label(up)),
            None => my_name.clone(),
        };
        // Where it is, only its server decides; its tunnel as its option
        // says. By the rights of the network the draft's edits are checked
        // against, not by edits in the draft.
        let rights = draft.base.as_deref().unwrap_or(network);
        let (may_manage, may_change, may_rename) =
            match (existing.and_then(|s| rights.site(s.id)), me) {
                (Some(s), Some(me)) => (
                    policy::may_manage(rights, s, me),
                    policy::may_change(rights, s, me),
                    policy::may_rename(rights, s.id, me),
                ),
                _ => (true, true, true),
            };
        let itself = existing.is_some_and(|s| Some(s.id) == me);
        // A client: its tunnel; a new site or a server: its new tunnels.
        let encrypted = existing.is_none_or(|s| s.uplink.is_none() || s.encrypted);
        let mut fields = vec![
            Field::text(
                "name",
                "Name",
                "a-z, 0-9 and '-', at most 12 characters",
                name,
            ),
            Field::text(
                "address",
                "Address",
                "IPv4 or IPv6 address the other sites reach it at",
                address,
            ),
            Field::text(
                "second_address",
                "Second address",
                "of the other family (IPv6 beside IPv4), for its clients over it; empty: none",
                second,
            ),
            Field::text(
                "vlans",
                "VLANs",
                format!(
                    "empty: the network's VLANs ({}); or e.g. native,20,30",
                    draft.network.vlans
                ),
                vlans,
            ),
            Field::choice(
                "server",
                "Server",
                "none: a server (connected with all servers); or the site it is a client of",
                servers,
                &server,
            ),
            Field::choice(
                "changes",
                "Changes",
                "of a client: who changes its tunnel (VLANs, mappings, breakouts, port forwards, online); a server: every server",
                choices,
                current,
            ),
            encryption_field(
                encrypted,
                "of a client: its tunnel; made a server: its tunnels to the other servers (those of a server: w in VLANs, t)",
            ),
            own_vlans_field(existing),
        ];
        // How this box's tunnel to it runs (local.toml), whatever the
        // rights: only for a site this box has a tunnel to.
        if let (Some(site), Some(me)) = (existing, me)
            && topology::tunnels_for(network, me)
                .iter()
                .any(|t| t.peer.id == site.id)
        {
            fields.push(tunnel_mode_field(
                "Tunnel from here",
                draft.local.tunnel_pin(site.id),
            ));
            fields.push(loss_budget_field(draft.local.loss_budget(site.id)));
            fields.push(split_size_field(draft.local.split_size(site.id)));
            fields.extend(relay_queue_fields(draft.local.relay_queue(site.id)));
            fields.extend(shape_fields(&draft.local, site.id));
            fields.extend(lanes_fields(&draft.local, site.id));
        }
        // Where this box reaches it (local.toml): only for a site this box
        // sends to, its server or another server (a client is answered
        // where its packets come from).
        if let (Some(site), Some(me)) = (existing, me)
            && topology::tunnels_for(network, me)
                .iter()
                .any(|t| t.peer.id == site.id && t.kind != topology::TunnelKind::Client)
        {
            fields.push(tunnel_address_field(
                "Address from here",
                draft.local.tunnel_address(site.id),
            ));
        }
        for f in &mut fields {
            let (allowed, who) = match f.key {
                "address" | "server" => (may_manage, "its server decides this"),
                "vlans" | "changes" | "encrypted" => {
                    (may_change, "only as its option Changes says")
                }
                "name" => (may_rename, "only the site itself or its server renames it"),
                "second_address" => (
                    itself || may_manage,
                    "the site itself or its server decides this",
                ),
                "own_vlans" => (
                    itself || may_change,
                    "the site itself, or as its option Changes says",
                ),
                _ => (true, ""),
            };
            if !allowed {
                f.enabled = false;
                f.hint = who.into();
            }
        }
        let id = existing.map(|s| s.id);
        Self::new(FormKind::Site(id), title, fields, draft)
    }

    /// Form for a new invitation: rules for the site that joins with it.
    pub fn invite(draft: &Draft) -> Self {
        let fields = vec![
            Field::text("name", "Name", "empty: the host name of the new site", ""),
            Field::text(
                "vlans",
                "VLANs",
                format!("empty: the network's VLANs ({})", draft.network.vlans),
                "",
            ),
            Field::text(
                "native",
                "Native",
                "empty: none; or the source VLAN that is untagged (native) on its trunk",
                "",
            ),
            Field::text(
                "translations",
                "Mappings",
                "source:mapped, e.g. 30:130, 40:140 (source VLAN 30 is VLAN 130 on its trunk)",
                "",
            ),
            Field::choice(
                "changes",
                "Changes",
                "who changes its VLANs, mappings, breakouts, port forwards, online",
                Changes::ALL.iter().map(|c| c.label().to_string()).collect(),
                Changes::Server.label(),
            ),
            encryption_field(
                true,
                "its tunnel to this site; plain: in a LAN, for full speed",
            ),
            Field::text(
                "valid",
                "Valid",
                "how long the code works: 2h, 7d, never; empty: a day",
                "",
            ),
        ];
        let title = match draft.local.self_id {
            Some(me) => format!(
                "Invite a new site (it becomes a client of {})",
                draft.network.label(me)
            ),
            None => "Invite a new site".to_string(),
        };
        Self::new(FormKind::Invite, title, fields, draft)
    }

    /// The rules of an invitation form.
    pub fn invite_rules(&self) -> SiteRules {
        let text = |key: &str| {
            let v = self.value(key);
            (!v.trim().is_empty()).then(|| v.trim().to_string())
        };
        SiteRules {
            name: text("name"),
            vlans: text("vlans"),
            native: text("native").and_then(|v| v.parse().ok()),
            translations: parse_translations(&self.value("translations")).unwrap_or_default(),
            changes: self.value("changes").parse().ok(),
            valid_secs: text("valid").and_then(|v| crate::cli::parse_validity(&v).ok()),
            plain: self.value("encrypted") == PLAIN,
            ..SiteRules::default()
        }
    }

    /// Offers in the choice `key` only the sites `keep` says yes to (the
    /// sites this site may change). False if none is left.
    pub fn limit_sites(&mut self, key: &str, keep: impl Fn(SiteId) -> bool, draft: &Draft) -> bool {
        let Some(field) = self.field_mut(key) else {
            return true;
        };
        let Input::Choice { options, selected } = &mut field.input else {
            return true;
        };
        let current = options.get(*selected).cloned();
        // "office (client)": the site is the first word.
        options.retain(|o| site_choice(&draft.network, o).is_some_and(&keep));
        *selected = current
            .and_then(|c| options.iter().position(|o| *o == c))
            .unwrap_or(0);
        let any = !options.is_empty();
        self.revalidate(draft);
        any
    }

    /// Moves the focus to the field `key` (Settings view).
    pub fn focus_on(&mut self, key: &str) {
        if let Some(i) = self.fields.iter().position(|f| f.key == key) {
            self.focus = i;
        }
    }

    /// Form for a new VLAN mapping (`None`) or an existing one.
    pub fn map(draft: &Draft, index: Option<usize>, site_hint: Option<SiteId>) -> Self {
        let network = &draft.network;
        let existing = index.and_then(|i| network.maps.get(i));
        // "hq → office": the tunnels of the clients, the mapping is at
        // their end (a server has the VLANs of the network); the site of
        // the mapping as it is, should it be a server of an earlier version.
        let sites: Vec<String> = network
            .sites
            .iter()
            .filter(|s| {
                !wanderlan_core::topology::is_server(s) || existing.is_some_and(|m| m.site == s.id)
            })
            .map(|s| format::tunnel(network, s.id))
            .collect();
        let site = existing
            .map(|m| m.site)
            .or(site_hint)
            .or(draft.local.self_id)
            .filter(|id| network.site(*id).is_some())
            .map(|id| format::tunnel(network, id))
            .unwrap_or_default();
        let (local, shared) = existing.map_or_else(
            || ("native".to_string(), String::new()),
            |m| (m.local.to_string(), m.shared.to_string()),
        );
        let title = match index {
            Some(i) => format!("Edit VLAN mapping #{}", i + 1),
            None => "New VLAN mapping".to_string(),
        };
        let fields = vec![
            Field::choice(
                "site",
                "Tunnel",
                "server → client: the trunk of the client uses other VLAN IDs",
                sites,
                &site,
            ),
            Field::text(
                "shared",
                "Source VLAN",
                "the VLAN in the network (one of the site's VLANs)",
                shared,
            ),
            Field::text(
                "local",
                "Mapped VLAN",
                "\"native\" (untagged) or the VLAN ID on this site's trunk",
                local,
            ),
        ];
        Self::new(FormKind::Map(existing.cloned()), title, fields, draft)
    }

    /// Form for the local breakout of a VLAN of a site (`existing`), or a
    /// new one (at `site_hint`). Enter on the uplink lists the interfaces
    /// of this box to choose from.
    pub fn breakout(
        draft: &Draft,
        existing: Option<(SiteId, u16)>,
        site_hint: Option<SiteId>,
    ) -> Self {
        let network = &draft.network;
        let sites: Vec<String> = network
            .sites
            .iter()
            .map(|s| format::site_with_kind(network, s))
            .collect();
        let site = existing
            .map(|(s, _)| s)
            .or(site_hint)
            .or(draft.local.self_id);
        let entry =
            existing.and_then(|(s, vid)| network.site(s).and_then(|site| site.breakout.get(&vid)));
        let shown = site
            .and_then(|id| network.site(id))
            .map(|s| format::site_with_kind(network, s))
            .unwrap_or_default();
        let vid = existing
            .as_ref()
            .map(|(_, v)| {
                if *v == wanderlan_core::config::NATIVE_VID {
                    "native".to_string()
                } else {
                    v.to_string()
                }
            })
            .unwrap_or_default();
        let uplink = entry.and_then(|b| b.uplink.clone()).unwrap_or_default();
        let except: Vec<String> = entry
            .map(|b| b.except.iter().map(ToString::to_string).collect())
            .unwrap_or_default();
        let upnp = if entry.is_some_and(|b| b.upnp) {
            "on"
        } else {
            "off"
        };
        // UPnP comes on without it.
        let natpmp = if entry.is_some_and(|b| b.upnp && b.natpmp) {
            "on"
        } else {
            "off"
        };
        let check = entry.map(|b| b.check).unwrap_or_default();
        let title = match &existing {
            Some((s, v)) => format!("Breakout of VLAN {v} at {}", network.label(*s)),
            None => "New local breakout".to_string(),
        };
        let fields = vec![
            Field::choice(
                "site",
                "Site",
                "the site whose devices go to the internet through its own uplink",
                sites,
                &shown,
            ),
            Field::text(
                "vlan",
                "VLAN",
                "the VLAN in the network: native (untagged), or a VLAN ID (a mapped one: its source VLAN)",
                vid,
            ),
            Field {
                pick: true,
                ..Field::text(
                    "uplink",
                    "Uplink",
                    "empty: the site's default route; Enter: choose from the interfaces",
                    uplink,
                )
            },
            Field::text(
                "except",
                "Except",
                "public destinations that still go through the tunnel, e.g. 203.0.113.0/24, 2001:db8::/32",
                except.join(", "),
            ),
            Field::choice(
                "upnp",
                "UPnP",
                UPNP_HINT,
                vec!["off".into(), "on".into()],
                upnp,
            ),
            Field::choice(
                "natpmp",
                "NAT-PMP",
                NATPMP_HINT,
                vec!["off".into(), "on".into()],
                natpmp,
            ),
            Field::choice(
                "check",
                "Breakout check",
                CHECK_HINT,
                CheckMode::ALL
                    .iter()
                    .map(|m| m.as_str().to_string())
                    .collect(),
                check.mode.as_str(),
            ),
            Field::choice(
                "check_mode",
                "Check mode",
                CHECK_PACE_HINT,
                CheckPace::ALL
                    .iter()
                    .map(|p| p.as_str().to_string())
                    .collect(),
                check.pace.as_str(),
            ),
            Field::choice(
                "check_silent",
                "No answer",
                CHECK_SILENT_HINT,
                vec![
                    CheckSilent::Block.as_str().into(),
                    CheckSilent::Allow.as_str().into(),
                ],
                check.silent.as_str(),
            ),
            Field::text(
                "check_remember",
                "Verdict holds (s)",
                CHECK_REMEMBER_HINT,
                check.remember_secs.to_string(),
            ),
            Field::text(
                "check_outage",
                "Server away (s)",
                CHECK_OUTAGE_HINT,
                check
                    .outage_secs
                    .map(|secs| secs.to_string())
                    .unwrap_or_default(),
            ),
            Field::text(
                "check_wait",
                "Answer wait (ms)",
                CHECK_WAIT_HINT,
                check.wait_ms.to_string(),
            ),
            Field::text(
                "check_gateway",
                "Gateway asked",
                CHECK_GATEWAY_HINT,
                check.gateway.to_string(),
            ),
        ];
        Self::new(FormKind::Breakout(existing), title, fields, draft)
    }

    /// Form for a port forward of a site (`existing`), or a new one (at
    /// `site_hint`). Enter on the uplink lists the interfaces of this box.
    pub fn forward(
        draft: &Draft,
        existing: Option<(SiteId, &Forward)>,
        site_hint: Option<SiteId>,
    ) -> Self {
        let network = &draft.network;
        let sites: Vec<String> = network
            .sites
            .iter()
            .map(|s| format::site_with_kind(network, s))
            .collect();
        let site = existing
            .map(|(s, _)| s)
            .or(site_hint)
            .or(draft.local.self_id);
        let shown = site
            .and_then(|id| network.site(id))
            .map(|s| format::site_with_kind(network, s))
            .unwrap_or_default();
        let f = existing.map(|(_, f)| f);
        let vlan = f
            .map(|f| {
                if f.vlan == wanderlan_core::config::NATIVE_VID {
                    "native".to_string()
                } else {
                    f.vlan.to_string()
                }
            })
            .unwrap_or_default();
        let on_off = |on: bool| if on { "on" } else { "off" };
        let title = match existing {
            Some((s, f)) => format!("Port forward {} at {}", f.summary(), network.label(s)),
            None => "New port forward".to_string(),
        };
        let fields = vec![
            Field::choice(
                "site",
                "Site",
                "the client whose uplink takes the port (only clients forward ports)",
                sites,
                &shown,
            ),
            Field::text(
                "name",
                "Name",
                "what it is called, e.g. camera (optional)",
                f.and_then(|f| f.name.clone()).unwrap_or_default(),
            ),
            Field::choice(
                "proto",
                "Protocol",
                "TCP, UDP or both",
                ForwardProto::ALL
                    .iter()
                    .map(|p| p.label().to_string())
                    .collect(),
                f.map_or(ForwardProto::Tcp, |f| f.proto).label(),
            ),
            Field::text(
                "port",
                "Port outside",
                "at the uplink: 443, or a range like 8000-8010",
                f.map(|f| f.ports.to_string()).unwrap_or_default(),
            ),
            Field::text(
                "vlan",
                "VLAN",
                "the VLAN of the device: native (untagged), or a VLAN ID in the network",
                vlan,
            ),
            Field::text(
                "to",
                "Device",
                "its address, e.g. 10.20.0.5 (IPv6 only with a breakout of the VLAN); at the trunk of this site",
                f.map(|f| f.to.to_string()).unwrap_or_default(),
            ),
            Field::text(
                "to_port",
                "Port inside",
                FORWARD_PORT_HINT,
                f.and_then(|f| f.to_port)
                    .map(|p| p.to_string())
                    .unwrap_or_default(),
            ),
            Field::text(
                "from",
                "Only from",
                "senders it takes, e.g. 198.51.100.0/24, 203.0.113.7; empty: anyone",
                f.filter(|f| !f.from.is_empty())
                    .map(|f| wanderlan_core::forward::from_text(&f.from))
                    .unwrap_or_default(),
            ),
            Field::choice(
                "reflection",
                "NAT reflection",
                REFLECTION_HINT,
                vec!["on".into(), "off".into()],
                on_off(f.is_none_or(|f| f.reflection)),
            ),
            Field {
                pick: true,
                ..Field::text(
                    "uplink",
                    "Uplink",
                    FORWARD_UPLINK_HINT,
                    f.and_then(|f| f.uplink.clone()).unwrap_or_default(),
                )
            },
            Field::choice(
                "enabled",
                "Switched",
                "off: kept in the list, but the port is closed",
                vec!["on".into(), "off".into()],
                on_off(f.is_none_or(|f| f.enabled)),
            ),
        ];
        Self::new(
            FormKind::Forward(existing.map(|(s, f)| (s, f.clone()))),
            title,
            fields,
            draft,
        )
    }

    /// Form for the ports of this site (its own entry: the other sites
    /// connect there). Empty: the default of the network.
    pub fn own_ports(draft: &Draft) -> Self {
        let me = draft
            .local
            .self_id
            .unwrap_or_else(|| SiteId::provisional(""));
        let ports = draft.network.site(me).map(|s| s.ports).unwrap_or_default();
        let shown = |p: Option<u16>| p.map(|p| p.to_string()).unwrap_or_default();
        let fields = vec![
            Field::text(
                Setting::ControlPort.key(),
                "Control port",
                format!(
                    "UDP/TCP port of this site's daemon; empty: the network's ({})",
                    draft.network.control_port
                ),
                shown(ports.control),
            ),
            Field::text(
                Setting::TunnelPort.key(),
                "Tunnel port",
                "UDP port of this site's tunnels (NAT also the one above); empty: control port + 1",
                shown(ports.tunnel),
            ),
        ];
        Self::new(FormKind::OwnPorts(me), "Ports of this site", fields, draft)
    }

    /// Form for a new name of a site.
    pub fn rename(draft: &Draft, site: usize) -> Self {
        let entry = draft.network.sites.get(site);
        let name = entry.map(|s| s.name.clone()).unwrap_or_default();
        let id = entry.map_or_else(|| SiteId::provisional(""), |s| s.id);
        let fields = vec![Field::text(
            "name",
            "New name",
            "a-z, 0-9 and -, at most 12 characters; another site may have it too (they are told apart by their identities)",
            name,
        )];
        Self::new(
            FormKind::Rename(id),
            format!("Rename site {}", draft.network.label(id)),
            fields,
            draft,
        )
    }

    /// Form for the settings of the tunnel of this box to `site`
    /// (local.toml), all in one place: `s` in the details of a peer (`b`
    /// there goes to the loss budget).
    pub fn tunnel(draft: &Draft, site: SiteId) -> Self {
        let local = &draft.local;
        let mut fields = relay_queue_fields(local.relay_queue(site));
        fields.extend(shape_fields(local, site));
        fields.push(loss_budget_field(local.loss_budget(site)));
        fields.push(split_size_field(local.split_size(site)));
        fields.extend(lanes_fields(local, site));
        fields.push(tunnel_mode_field("Mode", local.tunnel_pin(site)));
        // Where this box reaches it: not for a client of this site, as in
        // the form of the site.
        if local.self_id.is_some_and(|me| {
            topology::tunnels_for(&draft.network, me)
                .iter()
                .any(|t| t.peer.id == site && t.kind != topology::TunnelKind::Client)
        }) {
            fields.push(tunnel_address_field("Address", local.tunnel_address(site)));
        }
        Self::new(
            FormKind::Tunnel(site),
            format!("Tunnel settings: to {}", draft.network.label(site)),
            fields,
            draft,
        )
    }

    /// The form where the box sets a relay queue of its own for its tunnels
    /// without one (`ms`; [`wanderlan_core::relay::QUEUE_ENV`], as the
    /// status says): the default, `auto`, is that queue.
    pub fn with_box_queue(mut self, ms: Option<u32>) -> Self {
        if let (Some(ms), Some(field)) = (ms, self.field_mut("relay_queue"))
            && let Input::Choice { options, .. } = &mut field.input
        {
            options[0] = box_queue_label(ms);
        }
        self
    }

    /// Form for the VLANs of the tunnel between the sites `a` and `b`.
    pub fn tunnel_vlans(draft: &Draft, a: SiteId, b: SiteId) -> Self {
        let value = draft
            .network
            .tunnel_limit(a, b)
            .map(|v| {
                if v.is_empty() {
                    "none".to_string()
                } else {
                    v.to_string()
                }
            })
            .unwrap_or_default();
        let fields = vec![
            Field::text(
                "vlans",
                "VLANs",
                "empty: all VLANs both sites have; e.g. 30-40 or none",
                value,
            ),
            encryption_field(
                draft.network.tunnel_encrypted(a, b),
                "WireGuard: UDP on the tunnel port + 1 open where it listens (w in the table switches it)",
            ),
        ];
        let (la, lb) = (draft.network.label(a), draft.network.label(b));
        Self::new(
            FormKind::TunnelVlans(a, b),
            format!("Tunnel {la} – {lb}"),
            fields,
            draft,
        )
    }

    /// Form for the shared VLANs only.
    pub fn vlans(draft: &Draft) -> Self {
        let fields = vec![vlans_field(&draft.network.vlans)];
        Self::new(FormKind::Vlans, "VLANs of the network", fields, draft)
    }

    /// Form for `local.toml` opened on the setting `key`: which site this
    /// host is (a form of its own: it changes the identity), or the timings
    /// of this host. The trunk ports have a window of their own (`ports.rs`).
    pub fn local(draft: &Draft, key: &str) -> Self {
        if key == "self" {
            let network = &draft.network;
            let sites: Vec<String> = network.sites.iter().map(|s| network.label(s.id)).collect();
            let own = draft
                .local
                .self_id
                .map(|id| network.label(id))
                .unwrap_or_default();
            let fields = vec![Field::choice(
                "self",
                "This site",
                "which site of the network this host is",
                sites,
                &own,
            )];
            return Self::new(FormKind::Local, "This site (local.toml)", fields, draft);
        }
        let l = &draft.local;
        let n = &draft.network;
        let mut fields = vec![
            Field::text(
                Setting::CommitTimeout.key(),
                "Commit timeout",
                format!(
                    "time to confirm a change here, e.g. 60s; empty: the network's ({})",
                    format::duration(n.commit_timeout)
                ),
                l.commit_timeout.map(format::duration).unwrap_or_default(),
            ),
            Field::text(
                Setting::MtuCheck.key(),
                "Path MTU check",
                format!(
                    "how often this site measures the path MTU, e.g. 5m; empty: the network's ({})",
                    format::duration(n.mtu_probe_interval)
                ),
                l.mtu_probe_interval
                    .map(format::duration)
                    .unwrap_or_default(),
            ),
            Field::text(
                Setting::Mss.key(),
                "TCP MSS",
                "empty: derive from the measured path MTU; or 536-1460",
                l.mss.map(|v| v.to_string()).unwrap_or_default(),
            ),
            setting_choice(
                Setting::RpsTransport,
                "RPS transport",
                "receive work of the transport interface over the cores: off, on, auto (local load)",
                l.rps_transport.as_str(),
            ),
            setting_choice(
                Setting::RpsTrunk,
                "RPS trunk",
                "receive work of the trunk ports over the cores: off, on, auto (local load)",
                l.rps_trunk.as_str(),
            ),
            setting_choice(
                Setting::RpsTunnel,
                "RPS tunnel",
                "frames of the tunnel interfaces over the cores after unpacking: off, on, auto (local load)",
                l.rps_tunnel.as_str(),
            ),
            setting_choice(
                Setting::SkipConntrack,
                "Skip conntrack",
                "tunnel packets past connection tracking: clients, all (a server), off",
                l.skip_conntrack.as_str(),
            ),
            setting_choice(
                Setting::Fragments,
                "Fragments",
                "packets too large for the path: auto (split here where fragments are lost), inside, outside; with lanes always split here",
                l.fragments.as_str(),
            ),
            Field::text(
                Setting::Shape.key(),
                "Shape",
                "the most this box sends into each tunnel: off, auto (just below what the path carries), or a rate like 90mbit",
                l.shape.to_string(),
            ),
            setting_choice(
                Setting::BreakoutFastpath,
                "Breakout fast path",
                "established connections of the local breakouts past conntrack and the firewall: on, off",
                l.breakout_fastpath.as_str(),
            ),
            setting_choice(
                Setting::BreakoutCheckMode,
                "Breakout checks",
                "network: as each VLAN says; strict: every check of this box holds new connections until the firewall answered",
                l.breakout_check_mode.as_str(),
            ),
            Field::text(
                Setting::BreakoutCheckOutage.key(),
                "Check outage (s)",
                "strict checks: how long remembered targets count at most while the server is away, 0 to 86400; empty: as the network says",
                l.breakout_check_outage
                    .0
                    .map(|secs| secs.to_string())
                    .unwrap_or_default(),
            ),
            Field::text(
                Setting::BreakoutKeep.key(),
                "Breakout keep (s)",
                "how long connections of the local breakouts outlive a stop, for a restart or an update: 0 to 60, 0: they end with it",
                l.breakout_keep.to_string(),
            ),
            setting_choice(
                Setting::FastStop,
                "Fast stop",
                "auto: the kernel hurries while wanderlan stops (rcu_expedited, whole box); off: left alone, slower",
                l.fast_stop.as_str(),
            ),
            setting_choice(
                Setting::SpanningTree,
                "Spanning tree",
                "auto: a switch with a worse root waits for the better one, at most 10 s; pass: every message at once",
                l.spanning_tree.as_str(),
            ),
            setting_choice(
                Setting::TcpCongestion,
                "TCP congestion",
                "of the TCP of this box itself, not of the devices behind it: bbr, system (the box's own)",
                l.tcp_congestion.as_str(),
            ),
            Field::text(
                Setting::Storm.key(),
                "Storm limit",
                "broadcast and multicast frames/s of a VLAN into each tunnel: off, or e.g. 1000",
                l.storm.to_string(),
            ),
            Field::text(
                Setting::StormVlans.key(),
                "Storm VLANs",
                "VLANs with a limit of their own, e.g. 20=5000, 40=off; empty: none",
                if l.storm_vlans.is_empty() {
                    String::new()
                } else {
                    settings::show_per_vlan(&l.storm_vlans)
                },
            ),
            Field::text(
                Setting::LoopGuard.key(),
                "Loop guard",
                "shuts the port of a loop down from this many broadcasts/s in: auto (1000, less with a storm limit), off (only warns), or a number",
                l.loop_guard.to_string(),
            ),
            Field::text(
                Setting::LoopGuardReturn.key(),
                "Loop guard return",
                "when such a port comes up again on its own: auto (1m up to 1h), never, or a time like 5m",
                l.loop_guard_return.to_string(),
            ),
            setting_choice(
                Setting::UserGuard,
                "User guard",
                "on: only root of this box reaches the tunnels; off: every user does",
                l.user_guard.as_str(),
            ),
            setting_choice(
                Setting::PmtuGuard,
                "Path MTU guard",
                "on: no ICMP lowers the path MTU below the measured one; off: every such message counts",
                l.pmtu_guard.as_str(),
            ),
            Field::text(
                Setting::RelayShare.key(),
                "Relay share",
                "connections the lane relay carries for one peer at most: auto (by the open files of the box) or a number",
                l.relay_share.to_string(),
            ),
            setting_choice(
                Setting::RelayMacCheck,
                "Relay MAC check",
                "on: a server here has to answer to the MAC of the device that asked; off: every answer counts",
                l.relay_mac_check.as_str(),
            ),
            setting_choice(
                Setting::RelayFreshStart,
                "Relay fresh start",
                "auto: connections start fast again after a rest or losses; off: left to the kernel",
                l.relay_fresh_start.as_str(),
            ),
            Field::text(
                Setting::Priority.key(),
                "Priority",
                "classes of VLANs in the shaper (with Shape), e.g. 20=voice, 30=video, 40=bulk; empty: none",
                if l.priority.is_empty() {
                    String::new()
                } else {
                    settings::show_per_vlan(&l.priority)
                },
            ),
        ];
        fields.push(Field::text(
            "lanes",
            "Lanes",
            "WireGuard lanes on this box unless set for a tunnel. Use auto or 1 to 16.",
            l.box_lanes
                .map_or_else(|| "auto".to_string(), |n| n.to_string()),
        ));
        // How the tunnels without a fixed number of lanes find theirs.
        let default = LaneAuto::default();
        fields.extend(LaneKey::ALL.map(|key| {
            let setting = Setting::Lanes(key);
            if setting.choices().is_empty() {
                let hint = format!("{}; empty: {}", key.hint(), default.label(key));
                let own = l.lane_settings.get(key).unwrap_or_default();
                Field::text(setting.key(), key.label(), hint, own)
            } else {
                let own = l.lane_settings.get(key).or_else(|| default.get(key));
                setting_choice(setting, key.label(), key.hint(), &own.unwrap_or_default())
            }
        }));
        fields.push(Field::text(
            Setting::Bridge.key(),
            "Bridge",
            "the bridge of the trunk and the tunnels; empty: br0",
            l.bridge.clone().unwrap_or_default(),
        ));
        Self::new(FormKind::Local, "This host (local.toml)", fields, draft)
    }

    /// Looks up a field by key.
    pub fn field(&self, key: &str) -> Option<&Field> {
        self.fields.iter().find(|f| f.key == key)
    }

    fn field_mut(&mut self, key: &str) -> Option<&mut Field> {
        self.fields.iter_mut().find(|f| f.key == key)
    }

    fn value(&self, key: &str) -> String {
        self.field(key)
            .map(|f| f.value().trim().to_string())
            .unwrap_or_default()
    }

    fn set_error(&mut self, key: &str, message: impl Into<String>) {
        if let Some(f) = self.field_mut(key) {
            f.error.get_or_insert_with(|| message.into());
        }
    }

    /// True if the focused field takes text (a paste goes there).
    pub fn typing(&self) -> bool {
        self.fields
            .get(self.focus)
            .is_some_and(|f| f.enabled && matches!(f.input, Input::Text(_)))
    }

    /// Handles a key. The caller revalidates on [`FormEvent::Changed`].
    pub fn handle_key(&mut self, key: &KeyEvent) -> FormEvent {
        match key.code {
            KeyCode::Esc => return FormEvent::Cancel,
            KeyCode::Enter => {
                let pick = self
                    .fields
                    .get(self.focus)
                    .is_some_and(|f| f.pick && f.enabled);
                return if pick {
                    FormEvent::Pick
                } else {
                    FormEvent::Submit
                };
            }
            KeyCode::Tab | KeyCode::Down => {
                self.move_focus(true);
                return FormEvent::Nothing;
            }
            KeyCode::BackTab | KeyCode::Up => {
                self.move_focus(false);
                return FormEvent::Nothing;
            }
            _ => {}
        }
        let Some(field) = self.fields.get_mut(self.focus) else {
            return FormEvent::Nothing;
        };
        let changed = match &mut field.input {
            Input::Choice { options, selected } if !options.is_empty() => match key.code {
                KeyCode::Left => {
                    *selected = (*selected + options.len() - 1) % options.len();
                    true
                }
                KeyCode::Right | KeyCode::Char(' ') => {
                    *selected = (*selected + 1) % options.len();
                    true
                }
                _ => false,
            },
            Input::Choice { .. } => false,
            Input::Text(text) => text.handle(key) == Outcome::Edited,
        };
        if changed {
            field.touched = true;
            FormEvent::Changed
        } else {
            FormEvent::Nothing
        }
    }

    fn move_focus(&mut self, forward: bool) {
        let n = self.fields.len();
        for step in 1..=n {
            let i = if forward {
                (self.focus + step) % n
            } else {
                (self.focus + n - step) % n
            };
            if self.fields.get(i).is_some_and(|f| f.enabled) {
                self.focus = i;
                return;
            }
        }
    }

    /// Fields that depend on another one: the milliseconds of a relay queue
    /// and the rate of a shape only with a value of one's own, the settings
    /// of `lanes = auto` only without a fixed number, NAT-PMP of a breakout
    /// only with UPnP on, the settings of its breakout check only with the
    /// check on, those of strict mode only there.
    fn update_enabled(&mut self) {
        self.update_box_interface();
        if matches!(self.kind, FormKind::Forward(_)) {
            // A range keeps its numbers.
            let range = PortRange::parse(&self.value("port")).is_ok_and(PortRange::is_range);
            if let Some(field) = self.field_mut("to_port") {
                field.enabled = !range;
                field.hint = if range {
                    "a range keeps its numbers at the device"
                } else {
                    FORWARD_PORT_HINT
                }
                .into();
            }
        }
        if matches!(self.kind, FormKind::Site(_) | FormKind::Tunnel(_)) {
            let own = self.value("relay_queue") == QUEUE_OWN;
            if let Some(field) = self.field_mut("relay_queue_ms") {
                field.enabled = own;
                field.hint = if own {
                    QUEUE_MS_HINT
                } else {
                    "only with a value of your own"
                }
                .into();
            }
            let own = self.value("shape") == SHAPE_OWN;
            if let Some(field) = self.field_mut("shape_rate") {
                field.enabled = own;
                field.hint = if own {
                    SHAPE_RATE_HINT
                } else {
                    "only with a rate of your own"
                }
                .into();
            }
            let fixed = self.value("lanes").parse::<u8>().is_ok();
            for key in LaneKey::ALL {
                if let Some(field) = self.field_mut(key.key()) {
                    field.enabled = !fixed;
                    let hint = field.hint.strip_prefix(LANES_FIXED).unwrap_or(&field.hint);
                    field.hint = if fixed {
                        format!("{LANES_FIXED}{hint}")
                    } else {
                        hint.to_string()
                    };
                }
            }
        }
        if matches!(self.kind, FormKind::Breakout(_)) {
            let upnp = self.value("upnp") == "on";
            if let Some(field) = self.field_mut("natpmp") {
                field.enabled = upnp;
                field.hint = if upnp {
                    NATPMP_HINT
                } else {
                    "only with UPnP on"
                }
                .into();
            }
            let check = self.value("check") != CheckMode::Off.as_str();
            let strict = check && self.value("check_mode") == CheckPace::Strict.as_str();
            for (key, hint, strict_hint) in [
                ("check_mode", CHECK_PACE_HINT, CHECK_PACE_HINT),
                ("check_silent", CHECK_SILENT_HINT, CHECK_SILENT_STRICT_HINT),
                (
                    "check_remember",
                    CHECK_REMEMBER_HINT,
                    CHECK_REMEMBER_STRICT_HINT,
                ),
                ("check_wait", CHECK_WAIT_HINT, CHECK_WAIT_STRICT_HINT),
                (
                    "check_gateway",
                    CHECK_GATEWAY_HINT,
                    CHECK_GATEWAY_STRICT_HINT,
                ),
            ] {
                if let Some(field) = self.field_mut(key) {
                    // (Without an answer strict mode lets nothing out.)
                    field.enabled = check && !(strict && key == "check_silent");
                    field.hint = if strict {
                        strict_hint
                    } else if check {
                        hint
                    } else {
                        "only with the breakout check on"
                    }
                    .into();
                }
            }
            if let Some(field) = self.field_mut("check_outage") {
                field.enabled = strict;
                field.hidden = !strict;
            }
        }
    }

    /// Shows an error that belongs to no single field (the daemon refused
    /// what the form sent).
    pub fn set_note_error(&mut self, message: String) {
        self.notes.push(Diagnostic::error(
            wanderlan_core::config::ConfigFile::Network,
            FieldPath::root(),
            message,
        ));
    }

    /// Parses the fields and validates the draft with the edit applied.
    pub fn revalidate(&mut self, draft: &Draft) {
        self.update_enabled();
        for f in &mut self.fields {
            f.error = None;
            f.warning = None;
        }
        self.notes.clear();
        self.candidate = self.build(draft).map(Box::new);
        let Some(candidate) = self.candidate.take() else {
            return;
        };
        let entity = self.entity_path(draft);
        for diag in &candidate.diagnostics {
            let key = self
                .fields
                .iter()
                .find(|f| f.enabled && self.path_of(f.key, draft) == diag.path)
                .map(|f| f.key);
            match key {
                Some(key) => {
                    if let Some(field) = self.field_mut(key) {
                        let slot = match diag.severity {
                            Severity::Error => &mut field.error,
                            Severity::Warning => &mut field.warning,
                        };
                        slot.get_or_insert_with(|| diag.message.clone());
                    }
                }
                None => {
                    let own = entity.as_ref().is_some_and(|e| is_within(&diag.path, e));
                    let new = !draft.diagnostics.iter().any(|d| d.message == diag.message);
                    if own || new {
                        self.notes.push(diag.clone());
                    }
                }
            }
        }
        self.candidate = Some(candidate);
    }

    /// True if all fields are valid.
    pub fn is_valid(&self) -> bool {
        self.candidate.is_some() && self.fields.iter().all(|f| !f.enabled || f.error.is_none())
    }

    /// Tries to save: returns the new draft if all fields are valid.
    pub fn submit(&mut self, draft: &Draft) -> Option<Draft> {
        self.submitted = true;
        self.revalidate(draft);
        if self.is_valid() {
            self.candidate.take().map(|d| *d)
        } else {
            if let Some(i) = self
                .fields
                .iter()
                .position(|f| f.enabled && f.error.is_some())
            {
                self.focus = i;
            }
            None
        }
    }

    /// Where the edited site is in `draft`.
    fn site_index(draft: &Draft, id: SiteId) -> Option<usize> {
        draft.network.sites.iter().position(|s| s.id == id)
    }

    /// Index of the edited entity in the candidate draft.
    fn index(&self, draft: &Draft) -> Option<usize> {
        match &self.kind {
            FormKind::Site(None) | FormKind::Invite => Some(draft.network.sites.len()),
            FormKind::Site(Some(id)) | FormKind::Rename(id) | FormKind::OwnPorts(id) => {
                Self::site_index(draft, *id)
            }
            FormKind::Breakout(_) | FormKind::Forward(_) => {
                Self::site_index(draft, self.breakout_site(draft)?)
            }
            FormKind::Map(None) => Some(draft.network.maps.len()),
            FormKind::Map(Some(map)) => draft.network.maps.iter().position(|m| m == map),
            FormKind::TunnelVlans(a, b) => {
                let (a, b) = (*a, *b);
                Some(
                    draft
                        .network
                        .tunnels
                        .iter()
                        .position(|t| t.is(a, b))
                        .unwrap_or(draft.network.tunnels.len()),
                )
            }
            FormKind::Vlans | FormKind::Local | FormKind::Tunnel(_) | FormKind::BoxInterface(_) => {
                None
            }
        }
    }

    fn entity_path(&self, draft: &Draft) -> Option<FieldPath> {
        if matches!(self.kind, FormKind::BoxInterface(_)) {
            return Some(self.box_path("", draft));
        }
        let i = self.index(draft)?;
        match &self.kind {
            FormKind::Site(_) | FormKind::Invite | FormKind::Rename(_) | FormKind::OwnPorts(_) => {
                Some(FieldPath::site(i))
            }
            FormKind::Map(_) => Some(FieldPath::map(i)),
            FormKind::TunnelVlans(..) => Some(FieldPath::tunnel(i)),
            FormKind::Breakout(_) => Some(FieldPath::site_field(i, "breakout")),
            FormKind::Forward(_) => Some(FieldPath::site_field(
                i,
                &format!("forward.{}", self.forward_index(draft)),
            )),
            FormKind::Vlans | FormKind::Local | FormKind::Tunnel(_) | FormKind::BoxInterface(_) => {
                None
            }
        }
    }

    /// Where the edited forward is in the forwards of its site once saved:
    /// in its place, or (new, or moved to another site) at the end.
    fn forward_index(&self, draft: &Draft) -> usize {
        let site = self.breakout_site(draft);
        let forwards = site
            .and_then(|s| draft.network.site(s))
            .map(|s| s.forward.as_slice())
            .unwrap_or_default();
        match &self.kind {
            FormKind::Forward(Some((old_site, old))) if Some(*old_site) == site => forwards
                .iter()
                .position(|f| f == old)
                .unwrap_or(forwards.len()),
            _ => forwards.len(),
        }
    }

    /// Path of a field in the candidate draft.
    fn path_of(&self, key: &str, draft: &Draft) -> FieldPath {
        let i = self.index(draft).unwrap_or_default();
        match &self.kind {
            FormKind::Site(Some(id)) | FormKind::Tunnel(id) if key == "tunnel_mode" => {
                FieldPath::local(&format!("tunnels.{id}.mode"))
            }
            FormKind::Site(Some(id)) | FormKind::Tunnel(id) if key == "tunnel_address" => {
                FieldPath::local(&format!("tunnels.{id}.address"))
            }
            FormKind::Site(Some(id)) | FormKind::Tunnel(id) if key == "loss_budget" => {
                FieldPath::local(&format!("tunnels.{id}.loss_budget"))
            }
            FormKind::Site(Some(id)) | FormKind::Tunnel(id) if key == "relay_queue" => {
                FieldPath::local(&format!("tunnels.{id}.relay_queue"))
            }
            FormKind::Site(Some(id)) | FormKind::Tunnel(id) if key == "split_size" => {
                FieldPath::local(&format!("tunnels.{id}.split_size"))
            }
            FormKind::Site(Some(id)) | FormKind::Tunnel(id) if key == "shape" => {
                FieldPath::local(&format!("tunnels.{id}.shape"))
            }
            FormKind::Site(Some(id)) | FormKind::Tunnel(id) if key == "lanes" => {
                FieldPath::local(&format!("tunnels.{id}.lanes"))
            }
            FormKind::Site(Some(id)) | FormKind::Tunnel(id)
                if LaneKey::ALL.iter().any(|k| k.key() == key) =>
            {
                FieldPath::local(&format!("tunnels.{id}.{key}"))
            }
            FormKind::Site(_) | FormKind::Invite | FormKind::Rename(_) | FormKind::OwnPorts(_) => {
                FieldPath::site_field(i, key)
            }
            FormKind::Map(_) => FieldPath::map_field(i, key),
            FormKind::TunnelVlans(..) => FieldPath::tunnel_field(i, key),
            FormKind::Breakout(_) => {
                // As the diagnostics name it: the untagged traffic is VLAN 1.
                let vid = match self.value("vlan").trim() {
                    "native" => wanderlan_core::config::NATIVE_VID.to_string(),
                    other => other.to_string(),
                };
                match key {
                    "vlan" => FieldPath::site_field(i, &format!("breakout.{vid}")),
                    "site" => FieldPath::site_field(i, "name"),
                    _ => FieldPath::site_field(i, &format!("breakout.{vid}.{key}")),
                }
            }
            FormKind::Forward(_) => {
                let j = self.forward_index(draft);
                match key {
                    "site" => FieldPath::site_field(i, "name"),
                    _ => FieldPath::site_field(i, &format!("forward.{j}.{key}")),
                }
            }
            FormKind::Vlans => FieldPath::network(key),
            FormKind::Local | FormKind::Tunnel(_) => FieldPath::local(key),
            FormKind::BoxInterface(_) => self.box_path(key, draft),
        }
    }

    /// True once something was typed or chosen in the form.
    pub fn is_touched(&self) -> bool {
        self.fields.iter().any(|f| f.touched)
    }

    /// The edited entry is no longer in the draft (a sync or a rollback
    /// replaced it): nothing to save.
    fn gone(&mut self, what: &str) -> Option<Draft> {
        self.notes.clear();
        self.set_note_error(format!(
            "{what} is no longer in the network (the configuration changed); Esc closes"
        ));
        None
    }

    /// Builds the candidate draft; records parse errors on the fields.
    fn build(&mut self, draft: &Draft) -> Option<Draft> {
        let mut candidate = draft.clone();
        match self.kind.clone() {
            FormKind::Site(id) => {
                let index = match id {
                    Some(id) => match Self::site_index(draft, id) {
                        Some(i) => Some(i),
                        None => {
                            return self.gone(&format!("Site {}", draft.network.label(id)));
                        }
                    },
                    None => None,
                };
                let site = self.parse_site()?;
                // Who may change it and where it is plugged in change only
                // when the field was changed.
                let changes_touched = self.field("changes").is_some_and(|f| f.touched);
                let changes: Changes = self.value("changes").parse().unwrap_or(Changes::Server);
                let server_touched = self.field("server").is_some_and(|f| f.touched);
                let server = self.value("server");
                let uplink = (server != NO_SERVER && !server.is_empty())
                    .then(|| site_choice(&draft.network, &server))
                    .flatten();
                let own_vlans = self.parse_own_vlans()?;
                let old_name = id
                    .and_then(|id| draft.network.site(id))
                    .map(|s| s.name.clone());
                if let (Some(old), Some(me)) = (id, draft.local.self_id)
                    && old_name.as_deref() != Some(site.name.as_str())
                    && !policy::may_rename(&draft.network, old, me)
                {
                    self.set_error("name", policy::why_not_rename(&draft.network, old, me));
                    return None;
                }
                // Known by its name until its box has an identity: a name of
                // its own (as in the rename form).
                if let Some(old) = id.and_then(|id| draft.network.site(id))
                    && old.name != site.name
                    && !old.has_identity()
                    && draft.network.named(&site.name).next().is_some()
                {
                    self.set_error(
                        "name",
                        format!(
                            "\"{}\" is already a site of the network, and this one is known by its name until its box has an identity",
                            site.name
                        ),
                    );
                    return None;
                }
                let encrypt = self.value("encrypted") != PLAIN;
                // The tunnel from here: settings of this box in the draft
                // (before a rename moves them to a new identity).
                if let Some(id) = id {
                    let entry = Site {
                        id,
                        uplink: draft.network.site(id).and_then(|s| s.uplink),
                        ..site.clone()
                    };
                    let home = home_of(draft, &entry);
                    self.tunnel_from_here(draft, &mut candidate, id, home)?;
                }
                // What was not touched stays as it is now: a sync may have
                // changed it since the form was opened.
                let touched = |key: &str| self.field(key).is_some_and(|f| f.touched);
                let kept = |key: &str| !touched(key);
                let (keep_name, keep_address, keep_second, keep_vlans, keep_own) = (
                    kept("name"),
                    kept("address"),
                    kept("second_address"),
                    kept("vlans"),
                    kept("own_vlans"),
                );
                match index.and_then(|i| candidate.network.sites.get_mut(i)) {
                    Some(slot) => {
                        let mut site = site;
                        site.online = slot.online;
                        site.changes = if changes_touched {
                            changes
                        } else {
                            slot.changes
                        };
                        site.uplink = if server_touched { uplink } else { slot.uplink };
                        // A server has no such option.
                        if site.uplink.is_none() {
                            site.changes = Changes::default();
                        }
                        // The tunnel of a client as chosen; one made a
                        // client or a server gets its new tunnels so below.
                        site.encrypted = if touched("encrypted") && site.uplink.is_some() {
                            encrypt
                        } else {
                            slot.encrypted
                        };
                        let role = match (slot.uplink, site.uplink) {
                            (None, Some(up)) => Some(Some(up)),
                            (Some(_), None) => Some(None),
                            _ => None,
                        };
                        // Its identity is the box's, its ports are its own,
                        // its breakouts and port forwards have views of
                        // their own: kept; only as a server it has none
                        // (the gateways are there).
                        site.id = slot.id;
                        site.ports = slot.ports;
                        (site.breakout, site.forward) = if site.uplink.is_some() {
                            (slot.breakout.clone(), slot.forward.clone())
                        } else {
                            Default::default()
                        };
                        site.own_vlans = if keep_own {
                            slot.own_vlans.clone()
                        } else {
                            own_vlans
                        };
                        if keep_address {
                            site.address = slot.address;
                        }
                        if keep_second {
                            site.second_address = slot.second_address;
                        }
                        if keep_vlans {
                            site.vlans.clone_from(&slot.vlans);
                        }
                        let name = if keep_name {
                            slot.name.clone()
                        } else {
                            site.name.clone()
                        };
                        site.name.clone_from(&slot.name);
                        let old = std::mem::replace(slot, site);
                        match role {
                            Some(Some(up)) => candidate.network.make_client(old.id, up, encrypt),
                            Some(None) => candidate.network.make_server(old.id, encrypt),
                            None => {}
                        }
                        if old.name != name {
                            candidate.rename_site(old.id, &name);
                        }
                    }
                    // A new site: a client of this one unless chosen; known
                    // by its name until its box joins.
                    None => {
                        if candidate.network.named(&site.name).next().is_some() {
                            self.set_error(
                                "name",
                                format!(
                                    "\"{}\" is already a site of the network (a site added by hand is known by its name; a box that joins with an invitation may share it)",
                                    site.name
                                ),
                            );
                            return None;
                        }
                        let id = site.id;
                        candidate.network.sites.push(Site {
                            changes: if uplink.is_some() {
                                changes
                            } else {
                                Changes::default()
                            },
                            uplink,
                            own_vlans,
                            encrypted: uplink.is_some() && encrypt,
                            ..site
                        });
                        if uplink.is_none() {
                            candidate.network.make_server(id, encrypt);
                        }
                    }
                }
            }
            FormKind::Map(old) => {
                let index = match &old {
                    Some(m) => match candidate.network.maps.iter().position(|x| x == m) {
                        Some(i) => Some(i),
                        None => {
                            return self.gone(&format!(
                                "The mapping of {} (source VLAN {} = mapped VLAN {})",
                                draft.network.label(m.site),
                                m.shared,
                                m.local
                            ));
                        }
                    },
                    None => None,
                };
                let map = self.parse_map(draft)?;
                match index.and_then(|i| candidate.network.maps.get_mut(i)) {
                    Some(slot) => *slot = map,
                    None => candidate.network.maps.push(map),
                }
            }
            FormKind::OwnPorts(id) => {
                if Self::site_index(draft, id).is_none() {
                    return self.gone(&format!("Site {}", draft.network.label(id)));
                }
                self.apply_settings(&mut candidate, id)?;
            }
            FormKind::Vlans => {
                let vlans = self.parse_vlans()?;
                candidate.network.vlans = self.guard_network_vlans(draft, vlans)?;
            }
            FormKind::Invite => self.build_invite(&mut candidate)?,
            FormKind::Rename(id) => {
                let Some(site) = draft.network.site(id) else {
                    return self.gone(&format!("Site {}", draft.network.label(id)));
                };
                let new = self.value("name").trim().to_string();
                if let Some(msg) = site_name_error(&new) {
                    self.set_error("name", msg);
                    return None;
                }
                if new != site.name {
                    // Known by its name until its box has an identity: a
                    // name of its own.
                    if !site.has_identity() && candidate.network.named(&new).next().is_some() {
                        self.set_error(
                            "name",
                            format!(
                                "\"{new}\" is already a site of the network, and this one is known by its name until its box has an identity"
                            ),
                        );
                        return None;
                    }
                    candidate.rename_site(id, &new);
                }
            }
            FormKind::TunnelVlans(a, b) => {
                if let Some(gone) = [a, b]
                    .into_iter()
                    .find(|n| Self::site_index(draft, *n).is_none())
                {
                    return self.gone(&format!("Site {}", draft.network.label(gone)));
                }
                let text = self.value("vlans");
                let limit = match text.trim() {
                    "" | "all" => None,
                    "none" => Some(VlanSet::new()),
                    t => match t.parse::<VlanSet>() {
                        Ok(v) if v.is_all() => None,
                        Ok(v) => Some(v),
                        Err(e) => {
                            self.set_error("vlans", e.to_string());
                            return None;
                        }
                    },
                };
                candidate.network.set_tunnel_limit(a, b, limit);
                // As it is now unless chosen (a sync may have switched it).
                if self.field("encrypted").is_some_and(|f| f.touched) {
                    let on = self.value("encrypted") != PLAIN;
                    candidate.network.set_tunnel_encrypted(a, b, on);
                }
            }
            // Only the fields of the form (see `Form::local`).
            FormKind::Local if self.field("self").is_some() => {
                let own = self.value("self");
                candidate.local.self_id = site_choice(&draft.network, &own);
            }
            FormKind::Local => {
                let me = draft
                    .local
                    .self_id
                    .unwrap_or_else(|| SiteId::provisional(""));
                self.apply_settings(&mut candidate, me)?;
            }
            FormKind::Tunnel(id) => {
                let Some(site) = draft.network.site(id) else {
                    return self.gone(&format!("Site {}", draft.network.label(id)));
                };
                let home = home_of(draft, site);
                self.tunnel_from_here(draft, &mut candidate, id, home)?;
            }
            FormKind::BoxInterface(form) => {
                self.build_box_interface(&form, draft, &mut candidate)?;
            }
            FormKind::Breakout(old) => {
                if let Some((site, vid)) = &old {
                    let still = draft
                        .network
                        .site(*site)
                        .is_some_and(|s| s.breakout.contains_key(vid));
                    if !still {
                        return self.gone(&format!(
                            "The breakout of VLAN {vid} at {}",
                            draft.network.label(*site)
                        ));
                    }
                }
                let Some(site) = self.breakout_site(draft) else {
                    self.set_error("site", "the network has no sites");
                    return None;
                };
                // "native": the untagged traffic (VLAN 1 in the network).
                let vlan = self.value("vlan");
                let vlan = if vlan.trim() == "native" {
                    "1".to_string()
                } else {
                    vlan
                };
                let vid = match parse_vid(&vlan) {
                    Ok(v) => Some(v),
                    Err(msg) => {
                        self.set_error("vlan", msg);
                        None
                    }
                };
                let uplink = self.value("uplink").trim().to_string();
                let uplink = (!uplink.is_empty() && uplink != "auto").then_some(uplink);
                let except = match wanderlan_core::breakout::parse_except(&self.value("except")) {
                    Ok(except) => except,
                    Err(msg) => {
                        self.set_error("except", msg);
                        return None;
                    }
                };
                let check = self.parse_check();
                let vid = vid?;
                let check = check?;
                let mut before = None;
                if let Some((old_site, old_vid)) = &old
                    && let Some(entry) = candidate.network.site_mut(*old_site)
                {
                    before = entry.breakout.remove(old_vid);
                }
                let label = candidate.network.label(site);
                let Some(entry) = candidate.network.site_mut(site) else {
                    self.set_error("site", "the network has no sites");
                    return None;
                };
                if old != Some((site, vid)) && entry.breakout.contains_key(&vid) {
                    self.set_error(
                        "vlan",
                        format!("VLAN {vid} of {label} breaks out already (Enter on it edits it)"),
                    );
                    return None;
                }
                let upnp = self.value("upnp") == "on";
                // Without UPnP it says nothing, and stays as it was.
                let natpmp = if upnp {
                    self.value("natpmp") == "on"
                } else {
                    before.unwrap_or_default().natpmp
                };
                entry.breakout.insert(
                    vid,
                    wanderlan_core::config::Breakout {
                        uplink,
                        except,
                        upnp,
                        natpmp,
                        check,
                    },
                );
            }
            FormKind::Forward(old) => {
                if let Some((site, f)) = &old
                    && !draft
                        .network
                        .site(*site)
                        .is_some_and(|s| s.forward.contains(f))
                {
                    return self.gone(&format!(
                        "The forward {} at {}",
                        f.summary(),
                        draft.network.label(*site)
                    ));
                }
                let Some(site) = self.breakout_site(draft) else {
                    self.set_error("site", "the network has no sites");
                    return None;
                };
                let forward = self.parse_forward()?;
                match &old {
                    Some((old_site, old)) if *old_site == site => {
                        let entry = candidate.network.site_mut(site)?;
                        let i = entry.forward.iter().position(|f| f == old)?;
                        entry.forward[i] = forward;
                    }
                    _ => {
                        if let Some((old_site, old)) = &old
                            && let Some(entry) = candidate.network.site_mut(*old_site)
                        {
                            entry.forward.retain(|f| f != old);
                        }
                        let Some(entry) = candidate.network.site_mut(site) else {
                            self.set_error("site", "the network has no sites");
                            return None;
                        };
                        entry.forward.push(forward);
                    }
                }
            }
        }
        candidate.revalidate();
        Some(candidate)
    }

    /// The forward of the fields, or `None` with the errors on them.
    fn parse_forward(&mut self) -> Option<Forward> {
        let vlan = self.value("vlan");
        let vlan = match vlan.trim() {
            "native" => Ok(wanderlan_core::config::NATIVE_VID),
            "" => Err("the VLAN of the device, e.g. 20 (native: untagged)".to_string()),
            other => parse_vid(other),
        };
        let vlan = vlan.map_err(|e| self.set_error("vlan", e)).ok();
        let proto = ForwardProto::parse(&self.value("proto")).unwrap_or_default();
        let ports = PortRange::parse(&self.value("port"))
            .map_err(|e| self.set_error("port", e))
            .ok();
        let to = match wanderlan_core::forward::parse_target(&self.value("to")) {
            Ok((_, Some(_))) => {
                self.set_error("to", "only the address: the port goes in Port inside");
                None
            }
            Ok((to, None)) => Some(to),
            Err(e) => {
                self.set_error("to", e);
                None
            }
        };
        let range = ports.is_some_and(PortRange::is_range);
        let to_port = match self.value("to_port").trim() {
            _ if range => Ok(None),
            "" => Ok(None),
            text => text
                .parse::<u16>()
                .ok()
                .filter(|p| *p > 0)
                .map(Some)
                .ok_or_else(|| format!("\"{text}\" is no port (1-65535)")),
        };
        let to_port = to_port.map_err(|e| self.set_error("to_port", e)).ok();
        let from = wanderlan_core::forward::parse_from(&self.value("from"))
            .map_err(|e| self.set_error("from", e))
            .ok();
        let (Some(vlan), Some(ports), Some(to), Some(to_port), Some(from)) =
            (vlan, ports, to, to_port, from)
        else {
            return None;
        };
        let name = self.value("name").trim().to_string();
        let uplink = self.value("uplink").trim().to_string();
        Some(Forward {
            name: (!name.is_empty()).then_some(name),
            to_port: to_port.filter(|p| range || *p != ports.first),
            from,
            uplink: (!uplink.is_empty() && uplink != "auto").then_some(uplink),
            reflection: self.value("reflection") != "off",
            enabled: self.value("enabled") != "off",
            ..Forward::new(vlan, proto, ports, to)
        })
    }

    /// The breakout check of a breakout form. Its settings are kept while
    /// the check is off (as written); one that is not a number then falls
    /// back to its default. Strict mode, which needs a check, is not kept,
    /// nor is in fast mode what only strict has.
    fn parse_check(&mut self) -> Option<BreakoutCheck> {
        let mut check = BreakoutCheck {
            mode: CheckMode::parse(&self.value("check")).unwrap_or_default(),
            ..BreakoutCheck::default()
        };
        let on = check.on();
        if on {
            check.pace = CheckPace::parse(&self.value("check_mode")).unwrap_or_default();
        }
        let strict = check.strict();
        // (Strict mode lets nothing out without an answer.)
        if !strict {
            check.silent = CheckSilent::parse(&self.value("check_silent")).unwrap_or_default();
        }
        let mut number = |key: &str, range: std::ops::RangeInclusive<u32>, unit: &str| {
            let text = self.value(key);
            match text
                .trim()
                .parse::<u32>()
                .ok()
                .filter(|v| range.contains(v))
            {
                Some(v) => Ok(Some(v)),
                None if !on => Ok(None),
                None => {
                    let msg = format!("{} to {} {unit}", range.start(), range.end());
                    self.set_error(key, msg);
                    Err(())
                }
            }
        };
        let remember = number("check_remember", BreakoutCheck::REMEMBER_RANGE, "seconds");
        let wait = number("check_wait", BreakoutCheck::WAIT_RANGE, "milliseconds");
        let outage = self.value("check_outage");
        if strict && !outage.is_empty() {
            let range = BreakoutCheck::OUTAGE_RANGE;
            let secs = outage.parse::<u32>().ok().filter(|v| range.contains(v));
            if secs.is_none() {
                let msg = format!(
                    "{} to {} seconds, or empty: as long as a verdict holds",
                    range.start(),
                    range.end()
                );
                self.set_error("check_outage", msg);
                return None;
            }
            check.outage_secs = secs;
        }
        if let Some(v) = remember.ok()? {
            check.remember_secs = v;
        }
        if let Some(v) = wait.ok()? {
            check.wait_ms = v;
        }
        match CheckGateway::parse(&self.value("check_gateway")) {
            Ok(gateway) => check.gateway = gateway,
            Err(_) if !on => {}
            Err(why) => {
                self.set_error("check_gateway", why);
                return None;
            }
        }
        Some(check)
    }

    /// The site chosen in a breakout form ("office (client)" → office).
    pub fn breakout_site(&self, draft: &Draft) -> Option<SiteId> {
        site_choice(&draft.network, &self.value("site"))
    }

    /// The value of field `key` (trimmed).
    pub fn field_value(&self, key: &str) -> String {
        self.value(key)
    }

    /// Sets field `key` of text to `value` (a choice from a list), as if
    /// typed.
    pub fn set_field_value(&mut self, key: &str, value: &str, draft: &Draft) {
        if let Some(field) = self.fields.iter_mut().find(|f| f.key == key)
            && let Input::Text(text) = &mut field.input
        {
            text.set(value);
            field.touched = true;
        }
        self.revalidate(draft);
    }

    /// The network as it would be with the invited site (at an address no
    /// site has), to check the rules before the invitation is created.
    fn build_invite(&mut self, candidate: &mut Draft) -> Option<()> {
        let name = self.value("name");
        let name = name.trim();
        if !name.is_empty()
            && let Some(msg) = site_name_error(name)
        {
            self.set_error("name", msg);
        }
        let vlans_text = self.value("vlans");
        let vlans = if vlans_text.trim().is_empty() {
            None
        } else {
            match VlanSet::from_str(&vlans_text) {
                Ok(set) => Some(set),
                Err(e) => {
                    self.set_error(
                        "vlans",
                        format!("{e} (e.g. native,10-50; empty: the network's)"),
                    );
                    return None;
                }
            }
        };
        let native_text = self.value("native");
        let native = if native_text.trim().is_empty() {
            None
        } else {
            match parse_vid(native_text.trim()) {
                Ok(v) => Some(v),
                Err(msg) => {
                    self.set_error("native", msg);
                    return None;
                }
            }
        };
        let translations = match parse_translations(&self.value("translations")) {
            Ok(t) => t,
            Err(msg) => {
                self.set_error("translations", msg);
                return None;
            }
        };
        let valid = self.value("valid");
        if !valid.trim().is_empty()
            && let Err(msg) = crate::cli::parse_validity(&valid)
        {
            self.set_error("valid", msg);
            return None;
        }
        if self.fields.iter().any(|f| f.error.is_some()) {
            return None;
        }
        let site_name = if name.is_empty() {
            (1..)
                .map(|n| format!("new-site{n}"))
                .find(|n| candidate.network.named(n).next().is_none())
                .unwrap_or_default()
        } else {
            name.to_string()
        };
        // Of the family of the first address of this site.
        let v6 = candidate
            .local
            .self_id
            .and_then(|id| candidate.network.site(id))
            .is_some_and(|s| s.address.is_ipv6());
        let free = |last: u8| -> IpAddr {
            if v6 {
                Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, u16::from(last)).into()
            } else {
                Ipv4Addr::new(192, 0, 2, last).into()
            }
        };
        let address = (1..=254u8)
            .map(free)
            .find(|a| {
                let mut taken = candidate.network.sites.iter().flat_map(Site::addresses);
                taken.all(|b| b != *a)
            })
            .unwrap_or_else(|| free(255));
        // An identity of its own (the joining box brings one): it may share
        // a name.
        let id = (0..=u8::MAX)
            .map(|n| SiteId::from_bytes([n; 32]))
            .find(|id| candidate.network.site(*id).is_none())
            .unwrap_or(SiteId::from_bytes([0xa5; 32]));
        let rules = self.invite_rules();
        candidate.network.sites.push(Site {
            id,
            vlans,
            online: false,
            changes: rules.changes(),
            encrypted: !rules.plain,
            uplink: candidate.local.self_id,
            ..Site::new(&site_name, address)
        });
        if let Some(shared) = native {
            candidate.network.maps.push(VlanMap {
                site: id,
                local: LocalVid::Native,
                shared,
            });
        }
        for t in translations {
            candidate.network.maps.push(VlanMap {
                site: id,
                local: LocalVid::Vid(t.local),
                shared: t.shared,
            });
        }
        Some(())
    }

    fn parse_site(&mut self) -> Option<Site> {
        let name = self.value("name");
        let name_ok = match site_name_error(&name) {
            Some(msg) => {
                self.set_error("name", msg);
                false
            }
            None => true,
        };
        let vlans_text = self.value("vlans");
        let vlans = if vlans_text.trim().is_empty() {
            Some(None)
        } else {
            match VlanSet::from_str(&vlans_text) {
                Ok(set) => Some(Some(set)),
                Err(e) => {
                    self.set_error("vlans", format!("{e} (e.g. 10-50,60; empty for all)"));
                    None
                }
            }
        };
        let address = self.value("address");
        let address = match address.parse::<IpAddr>() {
            Ok(ip) => Some(ip),
            Err(_) => {
                let msg = if address.is_empty() {
                    "address is required".to_string()
                } else {
                    format!("\"{address}\" is not an IP address (e.g. 10.8.0.1 or fd00:8::1)")
                };
                self.set_error("address", msg);
                None
            }
        };
        let second = self.value("second_address");
        let second = match second.trim() {
            "" => None,
            text => match text.parse::<IpAddr>() {
                Ok(ip) => Some(ip),
                Err(_) => {
                    let msg = format!(
                        "\"{text}\" is not an IP address (e.g. 10.8.0.1 or fd00:8::1); empty for none"
                    );
                    self.set_error("second_address", msg);
                    return None;
                }
            },
        };
        let address = address?;
        let vlans = vlans?;
        // Offline until the identity of its box is confirmed (o).
        name_ok.then(|| Site {
            vlans,
            second_address: second,
            online: false,
            ..Site::new(&name, address)
        })
    }

    fn parse_map(&mut self, draft: &Draft) -> Option<VlanMap> {
        // The choice reads "office (client)".
        let site = site_choice(&draft.network, &self.value("site"));
        if site.is_none() {
            self.set_error("site", "the network has no sites");
        }
        let local_text = self.value("local");
        let local = if local_text.eq_ignore_ascii_case("native") {
            Some(LocalVid::Native)
        } else {
            match parse_vid(&local_text) {
                Ok(v) => Some(LocalVid::Vid(v)),
                Err(msg) => {
                    self.set_error("local", format!("\"native\" or {msg}"));
                    None
                }
            }
        };
        let shared = match parse_vid(&self.value("shared")) {
            Ok(v) => Some(v),
            Err(msg) => {
                self.set_error("shared", msg);
                None
            }
        };
        Some(VlanMap {
            site: site?,
            local: local?,
            shared: shared?,
        })
    }

    /// The VLANs of the network; empty means all VLANs and untagged.
    /// The network's VLANs may only change on a site that is not restricted
    /// (see [`policy`]).
    fn guard_network_vlans(&mut self, draft: &Draft, vlans: VlanSet) -> Option<VlanSet> {
        let me = draft
            .local
            .self_id
            .unwrap_or_else(|| SiteId::provisional(""));
        if vlans != draft.network.vlans && !policy::may_change_network_vlans(&draft.network, me) {
            self.set_error("vlans", policy::why_not_network(&draft.network, me));
            return None;
        }
        Some(vlans)
    }

    /// The loss budget field: empty is `auto`.
    fn parse_loss_budget(&mut self) -> Option<LossBudget> {
        let text = self.value("loss_budget");
        if text.is_empty() {
            return Some(LossBudget::Auto);
        }
        match text.parse() {
            Ok(budget) => Some(budget),
            Err(e) => {
                self.set_error("loss_budget", e);
                None
            }
        }
    }

    /// The relay queue fields: one of the choices, or a queue of one's own
    /// in the field beside it.
    fn parse_relay_queue(&mut self) -> Option<RelayQueue> {
        match self.value("relay_queue").as_str() {
            QUEUE_OWN => {}
            QUEUE_OFF => return Some(RelayQueue::Off),
            _ => return Some(RelayQueue::Auto),
        }
        match self.value("relay_queue_ms").parse() {
            Ok(queue @ RelayQueue::Ms(_)) => Some(queue),
            _ => {
                self.set_error(
                    "relay_queue_ms",
                    format!("1 to {} ms", wanderlan_core::relay::QUEUE_MAX_MS),
                );
                None
            }
        }
    }

    /// The split size field: empty is the default.
    fn parse_split_size(&mut self) -> Option<SplitSize> {
        let text = self.value("split_size");
        let parsed = match text.trim() {
            "" | "default" => Ok(SplitSize::default()),
            other => other.parse(),
        };
        parsed
            .map_err(|e: String| self.set_error("split_size", e))
            .ok()
    }

    /// The shape fields: one of the choices, or a rate of one's own in the
    /// field beside it (`None` within: as the box).
    fn parse_shape(&mut self) -> Option<Option<Shape>> {
        match self.value("shape").as_str() {
            SHAPE_OWN => {}
            SHAPE_OFF => return Some(Some(Shape::Off)),
            SHAPE_AUTO => return Some(Some(Shape::Auto)),
            _ => return Some(None),
        }
        match self.value("shape_rate").parse() {
            Ok(shape @ Shape::Rate(_)) => Some(Some(shape)),
            _ => {
                self.set_error("shape_rate", "a rate such as 90mbit or 1.5gbit");
                None
            }
        }
    }

    /// The settings of this box's tunnel to the site `id` (local.toml) that
    /// were changed, into `candidate`; the others stay as they are there.
    /// `home`: its address in the network.
    fn tunnel_from_here(
        &mut self,
        draft: &Draft,
        candidate: &mut Draft,
        id: SiteId,
        home: IpAddr,
    ) -> Option<()> {
        let touched = |form: &Self, key: &str| form.field(key).is_some_and(|f| f.touched);
        let local = &mut candidate.local;
        if touched(self, "relay_queue") || touched(self, "relay_queue_ms") {
            local.set_relay_queue(id, self.parse_relay_queue()?);
        }
        if touched(self, "shape") || touched(self, "shape_rate") {
            local.set_shape(id, self.parse_shape()?);
        }
        if touched(self, "loss_budget") {
            local.set_loss_budget(id, self.parse_loss_budget()?);
        }
        if touched(self, "split_size") {
            local.set_split_size(id, self.parse_split_size()?);
        }
        if touched(self, "lanes") {
            if matches!(self.value("lanes").trim(), "" | "default") {
                local.lanes.remove(&id);
            } else {
                local.set_lanes(id, self.parse_lanes()?);
            }
        }
        // (Whether they go together the validation says.)
        for key in LaneKey::ALL {
            let open = |f: &Field| f.touched && f.enabled;
            if !self.field(key.key()).is_some_and(open) {
                continue;
            }
            let text = self.value(key.key());
            let own = if text.starts_with(AS_THE_BOX) {
                ""
            } else {
                text.as_str()
            };
            if let Err(e) = local.set_lane_setting(Some(id), key, own) {
                self.set_error(key.key(), e);
                return None;
            }
        }
        if touched(self, "tunnel_mode") {
            local.set_tunnel_pin(id, self.value("tunnel_mode").parse().unwrap_or_default());
        }
        // Where this box reaches it: empty, or its address in the network,
        // is no entry; refused as by `wanderlan settings tunnel-address`
        // (not one of its own, another family).
        if touched(self, "tunnel_address") {
            let text = self.value("tunnel_address");
            let text = text.trim();
            let at = if text.is_empty() {
                None
            } else if let Ok(at) = text.parse::<IpAddr>() {
                let label = draft.network.label(id);
                if at == home {
                    None
                } else if let Some(why) = settings::tunnel_address_error(&label, home, at) {
                    self.set_error("tunnel_address", why);
                    return None;
                } else {
                    Some(at)
                }
            } else {
                self.set_error(
                    "tunnel_address",
                    format!(
                        "\"{text}\" is not an IP address (IPv4 like 203.0.113.7 or IPv6 like 2001:db8::7); empty: its address in the network"
                    ),
                );
                return None;
            };
            local.set_tunnel_address(id, at);
        }
        Some(())
    }

    /// The lanes field: empty, `auto` or `default` (it finds its number by
    /// itself, or follows the other end), or a fixed number.
    fn parse_lanes(&mut self) -> Option<Option<u8>> {
        let text = self.value("lanes");
        let text = text.trim();
        if matches!(text, "" | "auto" | "default") {
            return Some(None);
        }
        let max = wanderlan_core::lanes::LANES_MAX;
        match text.parse::<u8>() {
            Ok(n) if (1..=max).contains(&n) => Some(Some(n)),
            _ => {
                self.set_error("lanes", format!("1 to {max} lanes, or auto"));
                None
            }
        }
    }

    /// The own VLANs field: empty or "none" for none.
    fn parse_own_vlans(&mut self) -> Option<Option<VlanSet>> {
        let text = self.value("own_vlans");
        let text = text.trim();
        if text.is_empty() || text == "none" {
            return Some(None);
        }
        match VlanSet::from_str(text) {
            Ok(set) => Some(Some(set)),
            Err(e) => {
                self.set_error("own_vlans", format!("{e} (e.g. 50,60-70; empty for none)"));
                None
            }
        }
    }

    fn parse_vlans(&mut self) -> Option<VlanSet> {
        let text = self.value("vlans");
        if text.trim().is_empty() {
            return Some(VlanSet::all());
        }
        match VlanSet::from_str(&text) {
            Ok(set) => Some(set),
            Err(e) => {
                self.set_error("vlans", e.to_string());
                None
            }
        }
    }

    /// Parses the fields that are settings of this host (see
    /// [`settings`]) and writes them into `candidate`, the ports into the
    /// entry of the site `me`; records parse errors on the fields.
    fn apply_settings(&mut self, candidate: &mut Draft, me: SiteId) -> Option<()> {
        let mut values = Vec::new();
        let keys: Vec<&'static str> = self.fields.iter().map(|f| f.key).collect();
        for key in keys {
            let Some(setting) = Setting::from_key(key) else {
                continue;
            };
            // (Those that were changed, all of them at once: whether they go
            // together the validation says.)
            if let Setting::Lanes(lane) = setting {
                if self.field(key).is_some_and(|f| f.touched)
                    && let Err(msg) = candidate
                        .local
                        .set_lane_setting(None, lane, &self.value(key))
                {
                    self.set_error(key, msg);
                }
                continue;
            }
            match settings::parse(setting, &self.value(key)) {
                Ok(value) => values.push(value),
                Err(msg) => self.set_error(key, msg),
            }
        }
        if self.fields.iter().any(|f| f.error.is_some()) {
            return None;
        }
        for value in values {
            if let Err(msg) =
                settings::apply(&mut candidate.network, &mut candidate.local, me, value)
            {
                self.set_note_error(msg);
                return None;
            }
        }
        Some(())
    }
}

fn vlans_field(vlans: &VlanSet) -> Field {
    let value = if vlans.is_all() {
        String::new()
    } else {
        vlans.to_string()
    };
    Field::text(
        "vlans",
        "VLANs",
        "empty: all VLANs and untagged; or e.g. native,10-50",
        value,
    )
}

/// Parses `30:130, 40:140`: source VLAN first, as everywhere.
fn parse_translations(text: &str) -> Result<Vec<Translation>, String> {
    text.split(',')
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(|t| {
            let (shared, local) = t
                .split_once(':')
                .ok_or_else(|| format!("\"{t}\" is not source:mapped, e.g. 30:130"))?;
            Ok(Translation {
                local: parse_vid(local.trim())?,
                shared: parse_vid(shared.trim())?,
            })
        })
        .collect()
}

fn parse_vid(text: &str) -> Result<u16, String> {
    text.parse::<u16>()
        .ok()
        .filter(|v| (VID_MIN..=VID_MAX).contains(v))
        .ok_or_else(|| format!("a VLAN ID between {VID_MIN} and {VID_MAX}"))
}

/// A setting of this host that is one of a few values (see
/// [`Setting::choices`]).
fn setting_choice(setting: Setting, label: &'static str, hint: &str, value: &str) -> Field {
    let options = setting.choices().into_iter().map(String::from).collect();
    Field::choice(setting.key(), label, hint, options, value)
}

/// Interfaces that can serve as trunk: no loopback, nothing wanderlan
/// created; sorted by name.
pub fn trunk_candidates(interfaces: &[Interface]) -> Vec<&Interface> {
    let mut list: Vec<&Interface> = interfaces.iter().filter(|i| i.is_listed()).collect();
    list.sort_by(|a, b| a.name.cmp(&b.name));
    list
}

/// The own VLANs of a site as a form field.
fn own_vlans_field(site: Option<&Site>) -> Field {
    Field::text(
        "own_vlans",
        "Own VLANs",
        "its trunk and its own clients only, never its server; empty: none",
        site.and_then(|s| s.own_vlans.as_ref())
            .map(ToString::to_string)
            .unwrap_or_default(),
    )
}

/// The "Server" choice of a server.
const NO_SERVER: &str = "none (a server)";

/// The choices of the field of the encryption of a tunnel.
const ENCRYPTED: &str = "encrypted (WireGuard)";
const PLAIN: &str = "plain";

/// The field `encrypted`: encrypted (WireGuard) or plain.
fn encryption_field(encrypted: bool, hint: &str) -> Field {
    Field::choice(
        "encrypted",
        "Encryption",
        hint,
        vec![ENCRYPTED.to_string(), PLAIN.to_string()],
        if encrypted { ENCRYPTED } else { PLAIN },
    )
}

/// What "Tunnel from here" of a site sets.
const TUNNEL_FROM_HERE_HINT: &str = "this box's tunnel to it: auto (direct where the other end \
    is reached, else through NAT) or nat (always through NAT, one flow); only on this box";

/// The field `loss_budget`: the loss budget of a tunnel of this box, as
/// written (`auto`, `1%`, `off`).
fn loss_budget_field(budget: LossBudget) -> Field {
    Field::text(
        "loss_budget",
        "Loss budget",
        "the share of retransmitted segments this box's tunnel to it may have: auto (1 %), \
         0.1% to 10%, or off (only measured); only on this box",
        budget.to_string(),
    )
}

/// The field `split_size`: the packets into which this box cuts what does not
/// fit the path to a site.
fn split_size_field(size: SplitSize) -> Field {
    Field::text(
        "split_size",
        "Split size",
        "how large the packets are for what does not fit the path whole (UDP, not TCP): auto (as \
         large as arrives in order there, measured), off (as large as the path takes), or 1280 \
         to 1500 bytes; only what this box sends",
        size.to_string(),
    )
}

/// The choices of the field `relay_queue`. The first is that of a tunnel
/// with nothing set; where the box sets a default of its own it says so
/// ([`Form::with_box_queue`]).
const QUEUE_AUTO: &str = "auto (default)";
const QUEUE_OFF: &str = "off";
const QUEUE_OWN: &str = "own value";

/// `auto` where the box sets its queue (`ms`; 0: no cap).
pub fn box_queue_label(ms: u32) -> String {
    match ms {
        0 => "auto (off, set on the box)".to_string(),
        ms => format!("auto ({ms} ms, set on the box)"),
    }
}

/// What the relay queue trades, in a line, then its choices.
const QUEUE_HINT: &str = "rate against ping, for what this box sends\n\
    auto: a short ping, a transfer a little slower\n\
    off: the most rate, a ping beside a transfer waits\n\
    own value: as auto, with a queue of your own\n\
    both ways: set it at the other end too\n\
    (the lane relay's: TCP through an encrypted tunnel)";

/// The milliseconds of a relay queue of one's own.
const QUEUE_MS_HINT: &str = "1 to 1000 ms of queue on the path; the default is 10";

/// The fields of the relay queue of a tunnel of this box: `relay_queue`,
/// one of the choices, and `relay_queue_ms`, the queue of one's own.
fn relay_queue_fields(queue: RelayQueue) -> Vec<Field> {
    let (chosen, ms) = match queue {
        RelayQueue::Auto => (QUEUE_AUTO, String::new()),
        RelayQueue::Off => (QUEUE_OFF, String::new()),
        RelayQueue::Ms(n) => (QUEUE_OWN, n.to_string()),
    };
    vec![
        Field::choice(
            "relay_queue",
            "Relay queue",
            QUEUE_HINT,
            [QUEUE_AUTO, QUEUE_OFF, QUEUE_OWN]
                .map(String::from)
                .to_vec(),
            chosen,
        ),
        Field::text("relay_queue_ms", "Own value (ms)", QUEUE_MS_HINT, ms),
    ]
}

/// The choices of the field `shape`. The first is a tunnel with nothing set
/// (it names what the box has).
const SHAPE_OFF: &str = "off";
const SHAPE_AUTO: &str = "auto";
const SHAPE_OWN: &str = "own rate";

/// What the shape does, in a line, then its choices.
const SHAPE_HINT: &str = "the most this box sends into the tunnel\n\
    off: no limit\n\
    auto: just below the rate above which the path drops,\n  \
    learned in running traffic (a plain tunnel: from a speed test)\n\
    own rate: never above it\n\
    both ways: set it at the other end too\n\
    (all lanes and the lane relay of an encrypted tunnel together)";

/// The rate of a shape of one's own.
const SHAPE_RATE_HINT: &str = "such as 90mbit or 1.5gbit, IP packets on the path; \
    tunnels on one upload: together below it";

/// The fields of the shape of the tunnel of this box to `site`: `shape`,
/// one of the choices, and `shape_rate`, the rate of one's own.
fn shape_fields(local: &Local, site: SiteId) -> Vec<Field> {
    let box_has = format!("as the box ({})", local.shape);
    let (chosen, rate) = match local.shapes.get(&site) {
        None => (box_has.as_str(), String::new()),
        Some(Shape::Off) => (SHAPE_OFF, String::new()),
        Some(Shape::Auto) => (SHAPE_AUTO, String::new()),
        Some(own @ Shape::Rate(_)) => (SHAPE_OWN, own.to_string()),
    };
    vec![
        Field::choice(
            "shape",
            "Shape",
            SHAPE_HINT,
            [&box_has, SHAPE_OFF, SHAPE_AUTO, SHAPE_OWN]
                .map(String::from)
                .to_vec(),
            chosen,
        ),
        Field::text("shape_rate", "Own rate", SHAPE_RATE_HINT, rate),
    ]
}

/// The field `tunnel_mode`: how this box's tunnel to a site runs.
fn tunnel_mode_field(label: &'static str, pin: TunnelPin) -> Field {
    Field::choice(
        "tunnel_mode",
        label,
        TUNNEL_FROM_HERE_HINT,
        [TunnelPin::Auto, TunnelPin::Nat]
            .iter()
            .map(ToString::to_string)
            .collect(),
        pin.as_str(),
    )
}

/// The field `tunnel_address`: where this box reaches a site.
fn tunnel_address_field(label: &'static str, address: Option<IpAddr>) -> Field {
    Field::text(
        "tunnel_address",
        label,
        ADDRESS_FROM_HERE_HINT,
        address.map_or_else(String::new, |a| a.to_string()),
    )
}

/// What the field `lanes` takes.
const LANES_HINT: &str = "WireGuard lanes of this box's tunnel to it (each its own UDP flow on \
    the path): auto (as many as the other end sets; set at neither end, as many as bring \
    something where both boxes run the lane relay, else one), or a fixed number from 1 to 16; \
    the tunnel gets as many as both ends can; only on this box";

/// Before the hint of a setting of auto while the tunnel has a fixed number.
const LANES_FIXED: &str = "not used with a fixed number of lanes; ";

/// The start of a choice that is none of the tunnel's own.
const AS_THE_BOX: &str = "as the box";

/// The fields of the lanes of the tunnel of this box to `site`: `lanes`, a
/// number or `auto`, and how auto finds one ([`LaneKey`]), empty where the
/// box's holds.
fn lanes_fields(local: &Local, site: SiteId) -> Vec<Field> {
    let lanes = Field::text(
        "lanes",
        "Lanes",
        if local.box_lanes.is_some() {
            "WireGuard lanes. Use default to inherit the box, auto to measure or 1 to 16 to fix."
        } else {
            LANES_HINT
        },
        local
            .lanes(site)
            .map_or_else(|| "auto".to_string(), |n| n.to_string()),
    );
    let own = local.tunnel_lane_settings.get(&site).copied();
    let own = own.unwrap_or_default();
    let of_box = LaneAuto::of(&local.lane_settings, None);
    let settings = LaneKey::ALL.map(|key| {
        let as_box = format!("{AS_THE_BOX} ({})", of_box.label(key));
        let choices = Setting::Lanes(key).choices();
        if choices.is_empty() {
            let hint = format!("{}; empty: {as_box}", key.hint());
            Field::text(
                key.key(),
                key.label(),
                hint,
                own.get(key).unwrap_or_default(),
            )
        } else {
            let value = own.get(key).unwrap_or_else(|| as_box.clone());
            let options = std::iter::once(as_box)
                .chain(choices.into_iter().map(String::from))
                .collect();
            Field::choice(key.key(), key.label(), key.hint(), options, &value)
        }
    });
    std::iter::once(lanes).chain(settings).collect()
}

/// What "Address from here" of a site sets.
const ADDRESS_FROM_HERE_HINT: &str = "where this box reaches it, if not at its address in the \
    network: e.g. the public address of a router in front of it that forwards its ports with \
    the same numbers; empty: its address in the network; only on this box";

/// What UPnP of a breakout does (a line break starts a new line).
const UPNP_HINT: &str = "on: devices of this VLAN (game consoles, NAS, torrent clients) \
    open ports on the uplink themselves, and the internet reaches them there (a router in \
    front is asked too). A port closes when its device lets go of it, is away for 10 \
    minutes, or after 7 days at most.\noff: nothing from outside gets in (going out works)";

/// The port of the device of a forward.
const FORWARD_PORT_HINT: &str = "the port at the device; empty: the same as outside";

/// What NAT reflection of a forward does.
const REFLECTION_HINT: &str = "on: the devices of the VLAN reach it by the public address (or \
    name) of the site too, as from outside; with a breakout the box does it, without one the \
    gateway of the network sends them out to the internet and back";

/// The uplink of a forward.
const FORWARD_UPLINK_HINT: &str = "empty: that of the VLAN (its breakout's, else the default \
    route); Enter: choose from the interfaces";

/// What the breakout check does, and which way suits which firewall.
const CHECK_HINT: &str = "for every new connection of the VLAN that breaks out a test packet \
    of the same device to the same destination goes through the tunnel and the firewall of \
    the server site: what that firewall refuses does not leave here either.\n\
    firewall: the test ends at the gateway (TTL 1); right only for pfSense/OPNsense, \
    for Linux firewalls use behind or destination\n\
    behind: it ends at the router behind the gateway (TTL 2); any firewall, but routers \
    limit these answers\n\
    destination: a real attempt, closed again; the destination sees it\n\
    Set the firewall's Block rules to Reject: wanderlan then sees a refusal at once and \
    unambiguously (Block drops silently)";

/// `check_mode` of the breakout check.
const CHECK_PACE_HINT: &str = "fast: no delay; a forbidden connection is cut shortly after it \
    began; open and unchecked when the server fails\n\
    strict: a new connection waits one round through the tunnel for the verdict; the breakout \
    is closed for new ones when the server fails (running ones go on)";

/// What strict mode does without an answer.
const CHECK_SILENT_STRICT_HINT: &str = "strict: always refused, after the whole wait. With \
    Reject rules instead of Block the firewall answers and nothing waits longer than one round";

/// How long a target the firewall let through works while the server is
/// away (strict mode).
const CHECK_OUTAGE_HINT: &str = "while the server does not answer: seconds after its last test \
    that a target the firewall let through still works (0 to 86400). 0: nothing new leaves any \
    more; empty: as long as a verdict holds. A long time keeps more working, also what the \
    firewall has forbidden since. It works only as long as the device still knows the address of \
    its gateway, in the lab about 12 s after the outage began";

/// How long a verdict holds in strict mode.
const CHECK_REMEMBER_STRICT_HINT: &str = "seconds a verdict holds: within them a new connection \
    of the same device to the same destination and port does not wait (1 to 86400; default 60)";

/// How long a new connection waits in strict mode.
const CHECK_WAIT_STRICT_HINT: &str = "milliseconds a new connection waits for its verdict at \
    most; without an answer it is then refused (100 to 10000; default 1000)";

/// The gateway strict mode needs.
const CHECK_GATEWAY_STRICT_HINT: &str = "needed with strict: the gateway of the VLAN at the \
    server site, by its address or MAC address (with commas: of a pair of firewalls the shared \
    address, then those of both): the tests go to the first, and only they answer";

/// What a test of the breakout check without an answer means.
const CHECK_SILENT_HINT: &str = "a test without an answer within the wait: block = refused \
    (a Block rule drops silently), allow = passed (only an answer that refuses cuts)";

/// How long a verdict of the breakout check holds.
const CHECK_REMEMBER_HINT: &str = "seconds a verdict holds for new connections of the same \
    device to the same destination and port (1 to 86400; default 60)";

/// How long a test of the breakout check waits.
const CHECK_WAIT_HINT: &str = "milliseconds a test waits for an answer (100 to 10000; \
    default 1000)";

/// Whose firewall the breakout check asks.
const CHECK_GATEWAY_HINT: &str = "empty: the gateway each device uses; else the gateway of \
    the VLAN at the server site, by its address or MAC address (with commas: of a pair of \
    firewalls the shared address, then those of both): the tests go to the first, and only \
    they answer";

/// What NAT-PMP of a breakout does.
const NATPMP_HINT: &str = "on: devices may also ask by NAT-PMP (Apple devices, many torrent \
    clients); it is UDP and trusts the sender address: one device can open a port to \
    another.\noff: UPnP alone (TCP, cannot be forged)";

/// The address of `site` in the network for this box (see
/// [`settings::home_of`]).
fn home_of(draft: &Draft, site: &Site) -> IpAddr {
    let me = draft.local.self_id;
    me.map_or(site.address, |me| {
        settings::home_of(&draft.network, me, site)
    })
}

/// The site of a choice: its label (`c1`, `c1#Ab3dK9xQ`), maybe with its
/// kind (`office (client)`), or the tunnel to it (`hq → office`).
fn site_choice(network: &Network, value: &str) -> Option<SiteId> {
    let site = value.rsplit(" → ").next().unwrap_or_default();
    let label = site.split(" (").next().unwrap_or_default().trim();
    network.find(label).ok().map(|s| s.id)
}

#[cfg(test)]
mod tests {
    use crossterm::event::KeyModifiers;

    use super::*;
    use crate::tui::draft::Running;
    use crate::tui::fixtures;
    use crate::tui::fixtures::id;

    fn draft() -> Draft {
        Draft::from_running(&Running::parse(&fixtures::config_texts()).unwrap()).unwrap()
    }

    fn type_text(form: &mut Form, draft: &Draft, text: &str) {
        for c in text.chars() {
            let ev = form.handle_key(&KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE));
            if ev == FormEvent::Changed {
                form.revalidate(draft);
            }
        }
    }

    fn press(form: &mut Form, draft: &Draft, code: KeyCode) -> FormEvent {
        let ev = form.handle_key(&KeyEvent::new(code, KeyModifiers::NONE));
        if ev == FormEvent::Changed {
            form.revalidate(draft);
        }
        ev
    }

    #[test]
    fn a_new_site_starts_empty() {
        let d = draft();
        let form = Form::site(&d, None);
        assert_eq!(
            form.fields.iter().map(|f| f.key).collect::<Vec<_>>(),
            [
                "name",
                "address",
                "second_address",
                "vlans",
                "server",
                "changes",
                "encrypted",
                "own_vlans"
            ]
        );
        assert_eq!(
            form.value("changes"),
            "only the server",
            "like an invitation"
        );
        assert_eq!(form.value("server"), "hq", "a client of this site");
        // Empty required fields are errors, but hidden until touched.
        let name = form.field("name").unwrap();
        assert!(name.error.is_some());
        assert_eq!(name.visible_error(false), None);
        assert!(
            form.field("vlans").unwrap().error.is_none(),
            "empty: all VLANs"
        );
        assert!(!form.is_valid());
    }

    /// Presses Right on the choice `key` until it has `value`.
    fn choose(form: &mut Form, draft: &Draft, key: &'static str, value: &str) {
        form.focus_on(key);
        for _ in 0..4 {
            if form.value(key) != value {
                press(form, draft, KeyCode::Right);
            }
        }
        assert_eq!(form.value(key), value, "{key}");
    }

    #[test]
    fn strict_shows_its_own_settings_and_needs_a_gateway() {
        let d = draft();
        let shop = id("shop");
        let mut form = Form::breakout(&d, None, Some(shop));
        form.set_field_value("vlan", "30", &d);
        let field = |form: &Form, key: &str| form.field(key).cloned().unwrap();
        // Without a check, and with a fast one, nothing of strict.
        assert!(!field(&form, "check_mode").enabled);
        assert!(field(&form, "check_outage").hidden);
        choose(&mut form, &d, "check", "firewall");
        assert!(field(&form, "check_mode").enabled);
        assert!(field(&form, "check_silent").enabled);
        assert!(field(&form, "check_outage").hidden);
        assert!(form.is_valid(), "{form:?}");
        // Strict: the time of an outage, no choice about silence, and the
        // gateway it needs.
        choose(&mut form, &d, "check_mode", "strict");
        let outage = field(&form, "check_outage");
        assert!(outage.enabled && !outage.hidden);
        assert!(!field(&form, "check_silent").enabled);
        assert!(form.submit(&d).is_none());
        assert!(
            field(&form, "check_gateway")
                .error
                .is_some_and(|e| e.contains("check_gateway"))
        );
        assert_eq!(form.fields[form.focus].key, "check_gateway");
        form.set_field_value("check_gateway", "10.20.0.1", &d);
        form.set_field_value("check_outage", "-5", &d);
        assert!(field(&form, "check_outage").error.is_some());
        let check = |form: &mut Form| {
            let new = form.submit(&d).unwrap();
            new.network.site(shop).unwrap().breakout[&30].check
        };
        for (text, secs, runs) in [("600", Some(600), 600), ("0", Some(0), 0), ("", None, 60)] {
            form.set_field_value("check_outage", text, &d);
            let saved = check(&mut form);
            assert!(saved.strict());
            assert_eq!((saved.outage_secs, saved.outage()), (secs, runs), "{text}");
        }
        // UPnP does not go with it.
        choose(&mut form, &d, "upnp", "on");
        assert!(form.submit(&d).is_none());
        assert!(field(&form, "upnp").error.is_some());
        choose(&mut form, &d, "upnp", "off");
        // Fast again, or the check off: nothing of strict is left.
        form.set_field_value("check_outage", "600", &d);
        choose(&mut form, &d, "check_mode", "fast");
        let saved = check(&mut form);
        assert!(saved.on() && !saved.strict() && saved.outage_secs.is_none());
        choose(&mut form, &d, "check_mode", "strict");
        choose(&mut form, &d, "check", "off");
        let saved = check(&mut form);
        assert!(!saved.on() && saved.pace == CheckPace::Fast && saved.outage_secs.is_none());
    }

    #[test]
    fn upnp_comes_on_without_nat_pmp_unless_it_is_chosen() {
        use wanderlan_core::config::Breakout;
        let mut d = draft();
        let shop = id("shop");
        // VLAN 10: UPnP from before, as a file without `natpmp` has it.
        if let Some(site) = d.network.site_mut(shop) {
            site.breakout.insert(
                10,
                Breakout {
                    upnp: true,
                    ..Breakout::default()
                },
            );
            site.breakout.insert(20, Breakout::default());
        }
        let saved = |existing: Option<u16>, upnp: &str, natpmp: Option<&str>| {
            let mut form = Form::breakout(&d, existing.map(|vid| (shop, vid)), Some(shop));
            let vid = existing.unwrap_or(30);
            if existing.is_none() {
                form.set_field_value("vlan", "30", &d);
            }
            choose(&mut form, &d, "upnp", upnp);
            if let Some(natpmp) = natpmp {
                choose(&mut form, &d, "natpmp", natpmp);
            }
            let candidate = form.submit(&d).unwrap();
            let b = &candidate.network.site(shop).unwrap().breakout[&vid];
            (b.upnp, b.natpmp)
        };
        // Switched on, at a new breakout and at one that had it off.
        for existing in [None, Some(20)] {
            assert_eq!(saved(existing, "on", None), (true, false));
            assert_eq!(saved(existing, "on", Some("on")), (true, true));
            // Off: nothing is said of it, as before.
            assert_eq!(saved(existing, "off", None), (false, true));
        }
        // One that has both keeps both.
        assert_eq!(saved(Some(10), "on", None), (true, true));
        assert_eq!(saved(Some(10), "on", Some("off")), (true, false));
    }

    #[test]
    fn the_changes_field_sets_who_changes_the_tunnel() {
        let d = draft();
        let shop = d
            .network
            .sites
            .iter()
            .position(|s| s.name == "shop")
            .unwrap();
        let mut form = Form::site(&d, Some(shop));
        assert_eq!(form.value("changes"), "only the server");
        assert_eq!(
            form.field("changes").map(|f| match &f.input {
                Input::Choice { options, .. } => options.clone(),
                _ => Vec::new(),
            }),
            Some(vec![
                "only the server".to_string(),
                "only the client".to_string(),
                "both".to_string()
            ])
        );
        form.focus_on("changes");
        press(&mut form, &d, KeyCode::Right);
        let candidate = form.submit(&d).unwrap();
        assert_eq!(
            candidate.network.by_name("shop").unwrap().changes,
            Changes::Client
        );
        // A new site: only its server, like an invitation.
        let mut form = Form::site(&d, None);
        type_text(&mut form, &d, "neu");
        press(&mut form, &d, KeyCode::Tab);
        type_text(&mut form, &d, "10.8.0.99");
        let candidate = form.submit(&d).unwrap();
        let neu = candidate.network.by_name("neu").unwrap();
        assert_eq!(neu.uplink, Some(id("hq")));
        assert_eq!(neu.changes, Changes::Server);

        // Its own ports and its breakouts (as a client) stay; the server can
        // be chosen.
        let mut with = d.clone();
        let i = with
            .network
            .sites
            .iter()
            .position(|s| s.name == "home")
            .unwrap();
        with.network.sites[i].uplink = Some(id("hq"));
        with.network.sites[i].ports.control = Some(52821);
        with.network.sites[i]
            .breakout
            .insert(20, wanderlan_core::config::Breakout::default());
        let mut form = Form::site(&with, Some(i));
        form.focus_on("vlans");
        type_text(&mut form, &with, "20");
        let edited = form.submit(&with).unwrap();
        let home = edited.network.by_name("home").unwrap();
        assert_eq!(home.ports.control, Some(52821));
        assert!(home.breakout.contains_key(&20));
        assert_eq!(home.uplink, with.network.sites[i].uplink, "untouched");
    }

    /// "Tunnel from here" sets how this box's tunnel to the site runs, in
    /// local.toml of the draft; only for a site this box has a tunnel to.
    #[test]
    fn the_tunnel_from_here_is_a_setting_of_this_box() {
        let d = draft();
        let at = |d: &Draft, name: &str| d.network.sites.iter().position(|s| s.name == name);
        let mut form = Form::site(&d, at(&d, "lab"));
        let keys: Vec<&str> = form.fields.iter().rev().take(5).map(|f| f.key).collect();
        assert_eq!(
            keys,
            [
                "tunnel_address",
                "lanes_gain",
                "lanes_retest",
                "lanes_cpu",
                "lanes_start"
            ]
        );
        assert_eq!(form.value("tunnel_mode"), "auto");
        form.focus_on("tunnel_mode");
        press(&mut form, &d, KeyCode::Right);
        let candidate = form.submit(&d).unwrap();
        assert!(candidate.local.pinned_nat(id("lab")));
        assert_eq!(candidate.network_text(), d.network_text(), "only this box");
        // Back to auto: no entry.
        let mut form = Form::site(&candidate, at(&candidate, "lab"));
        assert_eq!(form.value("tunnel_mode"), "nat");
        form.focus_on("tunnel_mode");
        press(&mut form, &candidate, KeyCode::Left);
        assert!(
            form.submit(&candidate)
                .unwrap()
                .local
                .tunnel_modes
                .is_empty()
        );
        // Untouched, it stays as it is.
        let mut form = Form::site(&candidate, at(&candidate, "lab"));
        form.focus_on("vlans");
        type_text(&mut form, &candidate, ",40");
        assert!(form.submit(&candidate).unwrap().local.pinned_nat(id("lab")));
        // Not for this site itself, a new site or a client of another
        // server (no tunnel from here).
        assert!(Form::site(&d, at(&d, "hq")).field("tunnel_mode").is_none());
        assert!(Form::site(&d, None).field("tunnel_mode").is_none());
        let mut other = d.clone();
        let cabin = at(&other, "cabin").unwrap();
        other.network.sites[cabin].uplink = Some(id("office"));
        assert!(
            Form::site(&other, Some(cabin))
                .field("tunnel_mode")
                .is_none()
        );
        // "Address from here": where this box reaches it, only on this box;
        // empty again: no entry. Not for a client of this site.
        let mut form = Form::site(&d, at(&d, "lab"));
        form.focus_on("tunnel_address");
        type_text(&mut form, &d, "203.0.113.20");
        let candidate = form.submit(&d).unwrap();
        assert_eq!(
            candidate.local.tunnel_address(id("lab")),
            "203.0.113.20".parse().ok()
        );
        assert_eq!(candidate.network_text(), d.network_text(), "only this box");
        let mut form = Form::site(&candidate, at(&candidate, "lab"));
        assert_eq!(form.value("tunnel_address"), "203.0.113.20");
        form.focus_on("tunnel_address");
        press(&mut form, &candidate, KeyCode::Char('x'));
        assert!(form.submit(&candidate).is_none(), "not an IP address");
        // Another family than the network's: refused as by the command.
        let mut form = Form::site(&d, at(&d, "lab"));
        form.focus_on("tunnel_address");
        type_text(&mut form, &d, "2001:db8::7");
        assert!(form.submit(&d).is_none(), "another family");
        let error = form.field("tunnel_address").and_then(|f| f.error.clone());
        assert!(
            error
                .as_deref()
                .is_some_and(|e| e.contains("it needs one family at both ends")),
            "{error:?}"
        );
        let shop = at(&d, "shop");
        assert!(Form::site(&d, shop).field("tunnel_address").is_none());
    }

    /// The loss budget of this box's tunnel to a site: a row of the site
    /// form and of the tunnel settings (`b` in the details of the peer), in
    /// local.toml of the draft; empty is auto again, a share out of range an
    /// error on the field.
    #[test]
    fn the_loss_budget_is_a_setting_of_this_box() {
        let d = draft();
        let lab = d.network.sites.iter().position(|s| s.name == "lab");
        let ctrl_u = KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL);
        let mut form = Form::site(&d, lab);
        assert_eq!(form.value("loss_budget"), "auto");
        form.focus_on("loss_budget");
        form.handle_key(&ctrl_u);
        type_text(&mut form, &d, "1.5%");
        let candidate = form.submit(&d).unwrap();
        assert_eq!(
            candidate.local.loss_budget(id("lab")),
            LossBudget::Percent(150)
        );
        assert_eq!(candidate.network_text(), d.network_text(), "only this box");
        let mut form = Form::tunnel(&candidate, id("lab"));
        assert_eq!(form.title, "Tunnel settings: to lab");
        assert_eq!(form.value("loss_budget"), "1.5%");
        form.focus_on("loss_budget");
        form.handle_key(&ctrl_u);
        let back = form.submit(&candidate).unwrap();
        assert!(back.local.loss_budgets.is_empty());
        type_text(&mut form, &candidate, "20");
        assert!(form.submit(&candidate).is_none(), "above 10 %");
        let error = form.field("loss_budget").and_then(|f| f.error.clone());
        assert!(
            error
                .as_deref()
                .is_some_and(|e| e.contains("0.1 % to 10 %")),
            "{error:?}"
        );
        // The lanes beside it: default removes the entry.
        let mut form = Form::tunnel(&candidate, id("lab"));
        assert_eq!(form.value("lanes"), "auto");
        form.focus_on("lanes");
        form.handle_key(&ctrl_u);
        type_text(&mut form, &candidate, "3");
        let three = form.submit(&candidate).unwrap();
        assert_eq!(three.local.lanes(id("lab")), Some(3));
        assert_eq!(
            three.network_text(),
            candidate.network_text(),
            "only this box"
        );
        form.handle_key(&ctrl_u);
        type_text(&mut form, &candidate, "17");
        assert!(form.submit(&candidate).is_none(), "above 16");
        for auto in ["default", "auto"] {
            form.focus_on("lanes");
            form.handle_key(&ctrl_u);
            type_text(&mut form, &candidate, auto);
            let back = form.submit(&three).unwrap();
            assert_eq!(back.local.lanes.is_empty(), auto == "default");
        }
    }

    #[test]
    fn auto_can_override_a_fixed_box_and_default_restores_it() {
        let d = draft();
        let ctrl_u = KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL);
        let mut form = Form::local(&d, "lanes");
        form.focus_on("lanes");
        form.handle_key(&ctrl_u);
        type_text(&mut form, &d, "16");
        let fixed = form.submit(&d).unwrap();
        assert_eq!(fixed.local.box_lanes, Some(16));
        assert_eq!(fixed.local.lanes(id("lab")), Some(16));

        let mut form = Form::tunnel(&fixed, id("lab"));
        form.focus_on("lanes");
        form.handle_key(&ctrl_u);
        type_text(&mut form, &fixed, "auto");
        let auto = form.submit(&fixed).unwrap();
        assert_eq!(auto.local.lanes(id("lab")), None);
        assert_eq!(auto.local.box_lanes, Some(16));

        let mut form = Form::tunnel(&auto, id("lab"));
        form.focus_on("lanes");
        form.handle_key(&ctrl_u);
        type_text(&mut form, &auto, "default");
        let back = form.submit(&auto).unwrap();
        assert_eq!(back.local.lanes(id("lab")), Some(16));
        assert!(back.local.lanes.is_empty());
    }

    /// How auto finds the number of lanes: fields of the tunnel (empty: as
    /// the box) that rest with a fixed number, and of the box; what
    /// contradicts another one is an error on its field.
    #[test]
    fn the_settings_of_auto_are_set_for_a_tunnel_and_for_the_box() {
        let d = draft();
        let ctrl_u = KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL);
        let error = |form: &Form, key: &str| {
            let field = form.field(key).expect("the field");
            field.error.clone().unwrap_or_default()
        };
        let mut form = Form::tunnel(&d, id("lab"));
        assert_eq!(form.value("lanes_min"), "");
        assert_eq!(form.value("lanes_cpu"), "as the box (on)");
        form.focus_on("lanes_max");
        type_text(&mut form, &d, "8");
        form.focus_on("lanes_cpu");
        press(&mut form, &d, KeyCode::Right);
        press(&mut form, &d, KeyCode::Right);
        let own = form.submit(&d).unwrap();
        let set = own.local.tunnel_lane_settings[&id("lab")];
        assert_eq!(set.summary(), "most 8, CPU rule off");
        assert_eq!(own.network_text(), d.network_text(), "only this box");
        // Above the most: said at the field, both together go.
        let mut form = Form::tunnel(&own, id("lab"));
        assert_eq!(form.value("lanes_max"), "8");
        form.focus_on("lanes_min");
        type_text(&mut form, &own, "12");
        assert!(form.submit(&own).is_none());
        assert!(
            error(&form, "lanes_min").contains("is above the most, 8"),
            "{}",
            error(&form, "lanes_min")
        );
        form.focus_on("lanes_max");
        form.handle_key(&ctrl_u);
        type_text(&mut form, &own, "16");
        let both = form.submit(&own).unwrap();
        let set = both.local.tunnel_lane_settings[&id("lab")];
        assert_eq!((set.min, set.max), (Some(12), Some(16)));
        // With a fixed number they rest: shown so, and kept.
        form.focus_on("lanes");
        form.handle_key(&ctrl_u);
        type_text(&mut form, &both, "3");
        for key in LaneKey::ALL {
            let field = form.field(key.key()).unwrap();
            assert!(!field.enabled, "{key:?}");
            assert!(field.hint.starts_with(LANES_FIXED), "{}", field.hint);
        }
        let fixed = form.submit(&both).unwrap();
        assert_eq!(fixed.local.lanes(id("lab")), Some(3));
        assert_eq!(
            fixed.local.tunnel_lane_settings,
            both.local.tunnel_lane_settings
        );
        form.focus_on("lanes");
        form.handle_key(&ctrl_u);
        form.revalidate(&both);
        let field = form.field("lanes_min").unwrap();
        assert!(field.enabled && !field.hint.contains(LANES_FIXED));
        // The box's: for every tunnel without one of its own.
        let mut form = Form::local(&d, "lanes_min");
        form.focus_on("lanes_min");
        type_text(&mut form, &d, "4");
        form.focus_on("lanes_retest");
        type_text(&mut form, &d, "often");
        assert!(form.submit(&d).is_none());
        assert!(error(&form, "lanes_retest").contains("\"never\""));
        form.handle_key(&ctrl_u);
        type_text(&mut form, &d, "never");
        let of_box = form.submit(&d).unwrap();
        assert_eq!(
            of_box.local.lane_settings.summary(),
            "least 4, test again never"
        );
        let form = Form::tunnel(&of_box, id("lab"));
        assert!(
            form.field("lanes_min")
                .unwrap()
                .hint
                .ends_with("empty: as the box (4)")
        );
        // Emptied at the tunnel: no entry, the box's holds again.
        let mut form = Form::tunnel(&own, id("lab"));
        form.focus_on("lanes_max");
        form.handle_key(&ctrl_u);
        form.focus_on("lanes_cpu");
        press(&mut form, &own, KeyCode::Right);
        let back = form.submit(&own).unwrap();
        assert!(back.local.tunnel_lane_settings.is_empty());
    }

    /// The choices of the field `relay_queue` of `form`.
    fn queues(form: &Form) -> Vec<String> {
        match form.field("relay_queue").map(|f| &f.input) {
            Some(Input::Choice { options, .. }) => options.clone(),
            other => panic!("{other:?}"),
        }
    }

    /// Takes the choice `name` of the relay queue, with the keys.
    fn choose_queue(form: &mut Form, draft: &Draft, name: &str) {
        form.focus_on("relay_queue");
        for _ in 0..queues(form).len() {
            if form.value("relay_queue") == name {
                return;
            }
            press(form, draft, KeyCode::Right);
        }
        panic!("no {name}: {:?}", queues(form));
    }

    /// The relay queue in the tunnel settings (`s` in the details of the
    /// peer) and in the form of the site: auto (default), off and a value
    /// of one's own in ms; auto is no line in local.toml.
    #[test]
    fn the_relay_queue_is_a_choice_of_the_tunnel_settings() {
        let d = draft();
        let ctrl_u = KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL);
        let mut form = Form::tunnel(&d, id("lab"));
        // The first field, with what it trades in its first line.
        assert_eq!(form.fields[form.focus].key, "relay_queue");
        assert_eq!(queues(&form), ["auto (default)", "off", "own value"]);
        assert_eq!(form.value("relay_queue"), "auto (default)");
        assert!(
            form.fields[0]
                .hint
                .starts_with("rate against ping, for what this box sends\n")
        );
        assert!(!form.field("relay_queue_ms").unwrap().enabled);
        choose_queue(&mut form, &d, "off");
        let off = form.submit(&d).unwrap();
        assert_eq!(off.local.relay_queue(id("lab")), RelayQueue::Off);
        assert_eq!(off.network_text(), d.network_text(), "only this box");
        // Another change leaves it as it is.
        let mut form = Form::tunnel(&off, id("lab"));
        assert_eq!(form.value("relay_queue"), "off");
        form.focus_on("lanes");
        form.handle_key(&ctrl_u);
        type_text(&mut form, &off, "2");
        let lanes = form.submit(&off).unwrap();
        assert_eq!(lanes.local.relay_queue(id("lab")), RelayQueue::Off);
        assert_eq!(lanes.local.lanes(id("lab")), Some(2));
        // A value of one's own: the field beside it; none or one out of
        // range is an error there.
        let mut form = Form::tunnel(&off, id("lab"));
        choose_queue(&mut form, &off, "own value");
        assert!(form.field("relay_queue_ms").unwrap().enabled);
        assert!(form.submit(&off).is_none(), "no value yet");
        assert_eq!(form.fields[form.focus].key, "relay_queue_ms");
        for wrong in ["2000", "0", "auto", "ten"] {
            form.handle_key(&ctrl_u);
            type_text(&mut form, &off, wrong);
            assert!(form.submit(&off).is_none(), "{wrong}");
            let error = form.field("relay_queue_ms").and_then(|f| f.error.clone());
            assert_eq!(error.as_deref(), Some("1 to 1000 ms"), "{wrong}");
        }
        form.handle_key(&ctrl_u);
        type_text(&mut form, &off, "25");
        let own = form.submit(&off).unwrap();
        assert_eq!(own.local.relay_queue(id("lab")), RelayQueue::Ms(25));
        // It comes back as set; another value of it alone is a change too.
        let mut form = Form::tunnel(&own, id("lab"));
        assert_eq!(form.value("relay_queue"), "own value");
        assert_eq!(form.value("relay_queue_ms"), "25");
        form.focus_on("relay_queue_ms");
        type_text(&mut form, &own, "0");
        let more = form.submit(&own).unwrap();
        assert_eq!(more.local.relay_queue(id("lab")), RelayQueue::Ms(250));
        // The default again: no line.
        let mut form = Form::tunnel(&own, id("lab"));
        choose_queue(&mut form, &own, "auto (default)");
        let back = form.submit(&own).unwrap();
        assert!(back.local.relay_queues.is_empty(), "auto is no entry");
        // The same in the form of the site.
        let lab = d.network.sites.iter().position(|s| s.name == "lab");
        let mut form = Form::site(&d, lab);
        assert_eq!(form.value("relay_queue"), "auto (default)");
        choose_queue(&mut form, &d, "off");
        let off = form.submit(&d).unwrap();
        assert_eq!(off.local.relay_queue(id("lab")), RelayQueue::Off);
    }

    /// The shape in the tunnel settings: as the box (no line in
    /// local.toml), off, auto and a rate of one's own.
    #[test]
    fn the_shape_is_a_choice_of_the_tunnel_settings() {
        let mut d = draft();
        d.local.shape = Shape::Auto;
        let choose = |form: &mut Form, d: &Draft, name: &str| {
            form.focus_on("shape");
            for _ in 0..4 {
                if form.value("shape") == name {
                    return;
                }
                press(form, d, KeyCode::Right);
            }
            panic!("no {name}");
        };
        let mut form = Form::tunnel(&d, id("lab"));
        assert_eq!(form.value("shape"), "as the box (auto)");
        assert!(!form.field("shape_rate").unwrap().enabled);
        choose(&mut form, &d, "off");
        let off = form.submit(&d).unwrap();
        assert_eq!(off.local.shape_of(id("lab")), Shape::Off);
        assert_eq!(off.network_text(), d.network_text(), "only this box");
        let mut form = Form::tunnel(&off, id("lab"));
        assert_eq!(form.value("shape"), "off");
        choose(&mut form, &off, "own rate");
        assert!(form.submit(&off).is_none(), "no rate yet");
        assert_eq!(form.fields[form.focus].key, "shape_rate");
        type_text(&mut form, &off, "90mbit");
        let own = form.submit(&off).unwrap();
        assert_eq!(own.local.shape_of(id("lab")), Shape::Rate(90_000_000));
        let mut form = Form::tunnel(&own, id("lab"));
        assert_eq!(form.value("shape_rate"), "90mbit");
        choose(&mut form, &own, "as the box (auto)");
        let back = form.submit(&own).unwrap();
        assert!(back.local.shapes.is_empty(), "as the box is no entry");
    }

    /// Where the box's environment sets the relay queue, the default says
    /// which.
    #[test]
    fn the_relay_queue_of_the_box_is_the_default_in_the_tunnel_settings() {
        let d = draft();
        let plain = Form::tunnel(&d, id("lab"));
        assert_eq!(queues(&plain.clone().with_box_queue(None)), queues(&plain));
        let none = plain.clone().with_box_queue(Some(0));
        assert_eq!(none.value("relay_queue"), "auto (off, set on the box)");
        let mut form = plain.with_box_queue(Some(20));
        let auto = "auto (20 ms, set on the box)";
        assert_eq!(queues(&form), [auto, "off", "own value"]);
        assert_eq!(form.value("relay_queue"), auto);
        choose_queue(&mut form, &d, "off");
        let off = form.submit(&d).unwrap();
        assert_eq!(off.local.relay_queue(id("lab")), RelayQueue::Off);
        choose_queue(&mut form, &off, auto);
        let back = form.submit(&off).unwrap();
        assert!(back.local.relay_queues.is_empty());
    }

    /// The tunnel settings have the mode and the address of the tunnel
    /// too, and leave what was not changed as it is.
    #[test]
    fn the_tunnel_settings_hold_the_mode_and_the_address() {
        let d = draft();
        let keys = |f: &Form| f.fields.iter().map(|f| f.key).collect::<Vec<_>>();
        let mut form = Form::tunnel(&d, id("lab"));
        assert_eq!(
            keys(&form),
            [
                "relay_queue",
                "relay_queue_ms",
                "shape",
                "shape_rate",
                "loss_budget",
                "split_size",
                "lanes",
                "lanes_min",
                "lanes_max",
                "lanes_start",
                "lanes_cpu",
                "lanes_retest",
                "lanes_gain",
                "tunnel_mode",
                "tunnel_address"
            ]
        );
        form.focus_on("tunnel_mode");
        press(&mut form, &d, KeyCode::Right);
        form.focus_on("tunnel_address");
        type_text(&mut form, &d, "203.0.113.20");
        let new = form.submit(&d).unwrap();
        assert!(new.local.pinned_nat(id("lab")));
        assert_eq!(
            new.local.tunnel_address(id("lab")),
            "203.0.113.20".parse().ok()
        );
        assert!(new.local.relay_queues.is_empty() && new.local.loss_budgets.is_empty());
        assert_eq!(new.network_text(), d.network_text(), "only this box");
        // What something else changed since the form was opened stays.
        let mut form = Form::tunnel(&d, id("lab"));
        form.focus_on("lanes");
        form.handle_key(&KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
        type_text(&mut form, &new, "2");
        let both = form.submit(&new).unwrap();
        assert!(both.local.pinned_nat(id("lab")));
        assert_eq!(both.local.lanes(id("lab")), Some(2));
        // Another family: refused as by the command; a client of this site
        // is answered where its packets come from.
        form.focus_on("tunnel_address");
        type_text(&mut form, &d, "2001:db8::7");
        assert!(form.submit(&d).is_none(), "another family");
        assert!(!keys(&Form::tunnel(&d, id("shop"))).contains(&"tunnel_address"));
    }

    #[test]
    fn the_split_size_is_set_in_the_tunnel_settings() {
        let d = draft();
        let mut form = Form::tunnel(&d, id("lab"));
        assert_eq!(form.value("split_size"), "auto");
        form.focus_on("split_size");
        let clear = KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL);
        form.handle_key(&clear);
        type_text(&mut form, &d, "1600");
        assert!(form.submit(&d).is_none());
        let error = form.field("split_size").and_then(|f| f.error.clone());
        assert!(error.is_some_and(|e| e.contains("1280 to 1500 bytes")));
        form.handle_key(&clear);
        type_text(&mut form, &d, "off");
        let off = form.submit(&d).unwrap();
        assert_eq!(off.local.split_size(id("lab")), SplitSize::Off);
        // Back: no entry (an empty field too).
        for back in ["auto", ""] {
            let mut form = Form::tunnel(&off, id("lab"));
            assert_eq!(form.value("split_size"), "off");
            form.focus_on("split_size");
            form.handle_key(&clear);
            type_text(&mut form, &off, back);
            let gone = form.submit(&off).unwrap();
            assert!(gone.local.split_sizes.is_empty(), "{back:?}");
        }
    }

    #[test]
    fn a_new_site_is_a_client_of_this_site_and_an_edit_keeps_the_role() {
        let d = draft();
        let shop = d
            .network
            .sites
            .iter()
            .position(|s| s.name == "shop")
            .unwrap();
        assert!(Form::site(&d, Some(shop)).field("uplink").is_none());
        // Editing keeps the role: shop a client of hq, office a server.
        for (index, uplink) in [(shop, Some("hq")), (1, None)] {
            let mut form = Form::site(&d, Some(index));
            let name = d.network.sites[index].name.clone();
            let candidate = form.submit(&d).unwrap();
            assert_eq!(
                candidate.network.by_name(&name).unwrap().uplink,
                uplink.map(id)
            );
        }
        // A new site is a client of this site.
        let mut form = Form::site(&d, None);
        type_text(&mut form, &d, "neu");
        press(&mut form, &d, KeyCode::Tab);
        type_text(&mut form, &d, "10.8.0.99");
        let candidate = form.submit(&d).unwrap();
        assert_eq!(
            candidate.network.by_name("neu").unwrap().uplink,
            Some(id("hq"))
        );
    }

    #[test]
    fn duplicate_name_is_marked_on_the_name_field() {
        let d = draft();
        let mut form = Form::site(&d, None);
        type_text(&mut form, &d, "office");
        press(&mut form, &d, KeyCode::Tab);
        type_text(&mut form, &d, "10.8.0.20");
        let name = form.field("name").unwrap();
        assert!(
            name.visible_error(false)
                .unwrap()
                .contains("already a site of the network"),
            "{name:?}"
        );
        assert!(form.submit(&d).is_none());
        assert_eq!(form.focus, 0, "focus moves to the first invalid field");
    }

    #[test]
    fn adding_a_valid_site() {
        let d = draft();
        let mut form = Form::site(&d, None);
        type_text(&mut form, &d, "annex");
        form.focus = 1;
        type_text(&mut form, &d, "10.8.0.14");
        let new = form.submit(&d).expect("valid");
        let site = new.network.by_name("annex").unwrap();
        assert_eq!(site.vlans, None);
        assert_eq!(new.errors(), 0);
    }

    #[test]
    fn site_vlans_are_parsed_and_checked_against_mappings() {
        let d = draft();
        // shop maps native traffic to VLAN 20 and local 130 to 30.
        let index = d.network.sites.iter().position(|s| s.name == "shop");
        let mut form = Form::site(&d, index);
        form.focus_on("vlans");
        type_text(&mut form, &d, "x");
        assert!(
            form.field("vlans")
                .unwrap()
                .visible_error(false)
                .is_some_and(|e| e.contains("not a VLAN ID")),
            "{:?}",
            form.field("vlans")
        );
        press(&mut form, &d, KeyCode::Backspace);
        type_text(&mut form, &d, "30");
        assert!(form.field("vlans").unwrap().error.is_none());
        assert!(
            form.notes
                .iter()
                .any(|n| n.message.contains("source VLAN 20 is not one of the VLANs")),
            "{:?}",
            form.notes
        );
    }

    #[test]
    fn invalid_address_and_vlan_mapping_conflict() {
        let d = draft();
        let mut form = Form::site(&d, Some(1));
        form.focus = 1;
        press(&mut form, &d, KeyCode::Backspace);
        type_text(&mut form, &d, "x");
        assert!(
            form.field("address")
                .unwrap()
                .visible_error(false)
                .unwrap()
                .contains("not an IP address")
        );

        // A second native mapping for shop conflicts with map #1.
        let mut map = Form::map(&d, None, Some(id("shop")));
        // Only the tunnels of clients: no server to choose.
        let Input::Choice { options, .. } = &map.fields[0].input else {
            panic!("a choice");
        };
        assert_eq!(options, &["hq → shop"]);
        map.focus = 1;
        type_text(&mut map, &d, "40");
        let local = map.field("local").unwrap();
        assert!(
            local
                .error
                .as_deref()
                .unwrap()
                .contains("more than one native mapping"),
            "{local:?}"
        );
    }

    #[test]
    fn rps_choices_are_independent_and_default_to_auto() {
        use wanderlan_core::config::RpsMode::{Auto, Off, On};
        let d = draft();
        let mut form = Form::local(&d, "rps_trunk");
        for key in ["rps_transport", "rps_trunk", "rps_tunnel"] {
            assert_eq!(form.field_value(key), "auto");
            for mode in ["on", "off", "auto"] {
                choose(&mut form, &d, key, mode);
                assert_eq!(form.field_value(key), mode);
            }
        }
        choose(&mut form, &d, "rps_trunk", "on");
        choose(&mut form, &d, "rps_tunnel", "off");
        let local = form.submit(&d).unwrap().local;
        assert_eq!(
            [local.rps_transport, local.rps_trunk, local.rps_tunnel],
            [Auto, On, Off]
        );
    }

    #[test]
    fn the_settings_of_this_host_parse_and_validate() {
        let d = draft();
        let mut form = Form::local(&d, "mss");
        form.focus = form.fields.iter().position(|f| f.key == "mss").unwrap();
        type_text(&mut form, &d, "100");
        let mss = form.field("mss").unwrap();
        assert!(
            mss.error
                .as_deref()
                .unwrap()
                .contains("between 536 and 1460")
        );
        press(&mut form, &d, KeyCode::Backspace);
        press(&mut form, &d, KeyCode::Backspace);
        press(&mut form, &d, KeyCode::Backspace);
        type_text(&mut form, &d, "1300");
        let new = form.submit(&d).expect("valid");
        assert_eq!(new.local.mss, Some(1300));
        assert_eq!(new.network, d.network, "nothing of the other sites");
        // The ports: only the own entry.
        let mut form = Form::own_ports(&d);
        type_text(&mut form, &d, "52821");
        let new = form.submit(&d).expect("valid");
        let me = d.local.self_id.unwrap();
        assert_eq!(new.network.control_port_of(me), 52821);
        assert_eq!(new.network.control_port, d.network.control_port);
    }

    #[test]
    fn shrinking_vlans_reports_broken_mappings() {
        let d = draft();
        let mut form = Form::vlans(&d);
        let ctrl_u = KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL);
        assert_eq!(form.handle_key(&ctrl_u), FormEvent::Changed);
        type_text(&mut form, &d, "10-25");
        assert!(form.is_valid());
        assert!(
            form.notes
                .iter()
                .any(|n| n.message.contains("source VLAN 30 is not one of the VLANs")),
            "{:?}",
            form.notes
        );
    }

    #[test]
    fn the_local_form_chooses_the_site_and_this_host_s_settings() {
        let d = draft();
        let mut form = Form::local(&d, "self");
        assert_eq!(
            form.fields.iter().map(|f| f.key).collect::<Vec<_>>(),
            ["self"],
            "the identity has a form of its own, the trunk a window"
        );
        assert_eq!(form.value("self"), "hq");
        form.handle_key(&KeyEvent::new(KeyCode::Right, KeyModifiers::NONE));
        let saved = form.submit(&d).expect("valid");
        assert_ne!(saved.local.self_id, Some(id("hq")));
        assert_eq!(saved.local.trunk, d.local.trunk, "the trunk is kept");
        let form = Form::local(&d, "commit_timeout");
        assert_eq!(
            form.fields.iter().map(|f| f.key).collect::<Vec<_>>(),
            [
                "commit_timeout",
                "mtu_probe_interval",
                "mss",
                "rps_transport",
                "rps_trunk",
                "rps_tunnel",
                "skip_conntrack",
                "fragments",
                "shape",
                "breakout_fastpath",
                "breakout_check_mode",
                "breakout_check_outage",
                "breakout_keep",
                "fast_stop",
                "spanning_tree",
                "tcp_congestion",
                "storm",
                "storm_vlans",
                "loop_guard",
                "loop_guard_return",
                "user_guard",
                "pmtu_guard",
                "relay_share",
                "relay_mac_check",
                "relay_fresh_start",
                "priority",
                "lanes",
                "lanes_min",
                "lanes_max",
                "lanes_start",
                "lanes_cpu",
                "lanes_retest",
                "lanes_gain",
                "bridge"
            ]
        );
    }
}
