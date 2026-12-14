//! UPnP (Internet Gateway Device v1) and NAT-PMP for a local breakout with
//! `upnp = true`: the box answers the devices of the VLAN itself and maps
//! ports of its uplink to them. This is the part without sockets: the table
//! of mappings and its rules, SSDP, the descriptions, SOAP and NAT-PMP.
//!
//! The devices reach the service at [`crate::breakout::ROUTER_ADDRESS`]
//! (192.0.0.8, off-link for them: through their gateway's MAC address,
//! which the bridge rewrites to the router's); NAT-PMP, which goes to their
//! gateway address, is taken there too. Only IPv4 (IGD v1 and NAT-PMP have
//! no IPv6 port mappings).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::{Ipv4Addr, SocketAddrV4};

use serde::{Deserialize, Serialize};

/// TCP port of the description and the control of the gateway device.
pub const IGD_PORT: u16 = 2869;
/// UDP port of SSDP.
pub const SSDP_PORT: u16 = 1900;
/// The SSDP group.
pub const SSDP_GROUP: Ipv4Addr = Ipv4Addr::new(239, 255, 255, 250);
/// UDP port of NAT-PMP (and PCP).
pub const NATPMP_PORT: u16 = 5351;
/// Connection mark of the connections of a mapping: `UPNP_MARK_BASE | id`
/// (not the mark of the breakout connections: they come in at the uplink).
pub const UPNP_MARK_BASE: u32 = 0x5744_0000;
/// The lowest outside port a device may map.
pub const MIN_PORT: u16 = 1024;
/// Mappings of one breakout at most.
pub const MAX_MAPPINGS: usize = 64;
/// Mappings of one device at most.
pub const MAX_PER_DEVICE: usize = 16;
/// The longest lease of a UPnP mapping; one without end (0) gets it too,
/// as UPnP IGD 2 says: no port stays open for ever after its device
/// forgot it.
pub const MAX_UPNP_LEASE: u64 = 7 * 86_400;
/// The longest lease of a NAT-PMP mapping.
pub const MAX_NATPMP_LEASE: u64 = 86_400;

/// The protocol of a mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Proto {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
}

impl Proto {
    /// As UPnP and nftables write it (`TCP`, `tcp`).
    pub fn upper(self) -> &'static str {
        match self {
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
        }
    }

    /// As nftables writes it.
    pub fn lower(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }

    /// `TCP` / `UDP` (any case).
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_uppercase().as_str() {
            "TCP" => Some(Self::Tcp),
            "UDP" => Some(Self::Udp),
            _ => None,
        }
    }
}

/// Who asked for a mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Via {
    /// UPnP (`AddPortMapping`).
    Upnp,
    /// NAT-PMP.
    NatPmp,
}

/// A port of the uplink forwarded to a device of the VLAN.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PortMapping {
    /// TCP or UDP.
    pub proto: Proto,
    /// The port outside (on the uplink).
    pub external: u16,
    /// The device.
    pub client: Ipv4Addr,
    /// Its port.
    pub port: u16,
    /// What the device called it.
    pub description: String,
    /// Until when (seconds since the epoch); `None`: until the breakout or
    /// the daemon ends.
    pub expires: Option<u64>,
    /// How it was asked for.
    pub via: Via,
}

/// Why a mapping is refused, with the UPnP error code and the NAT-PMP
/// result code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MapError {
    /// For another device than the one asking (also what it asks about:
    /// the port of another one), or a port below [`MIN_PORT`] / of the box.
    NotAuthorized,
    /// The port is taken (by another device, or the box).
    Conflict,
    /// Too many mappings.
    NoneLeft,
    /// No such mapping.
    NoSuchEntry,
    /// A wrong argument.
    InvalidArgs,
}

impl MapError {
    /// UPnP error code and text.
    pub fn upnp(self) -> (u16, &'static str) {
        match self {
            Self::NotAuthorized => (606, "Action not authorized"),
            Self::Conflict => (718, "ConflictInMappingEntry"),
            Self::NoneLeft => (728, "NoPortMapsAvailable"),
            Self::NoSuchEntry => (714, "NoSuchEntryInArray"),
            Self::InvalidArgs => (402, "Invalid Args"),
        }
    }

    /// NAT-PMP result code (RFC 6886).
    pub fn natpmp(self) -> u16 {
        match self {
            Self::NotAuthorized | Self::Conflict | Self::NoSuchEntry | Self::InvalidArgs => 2,
            Self::NoneLeft => 4,
        }
    }
}

/// True if `address` may be a device of the VLAN, as far as the box knows:
/// no address of the box itself (`own`, its router end included), and one a
/// device can have at all ([`crate::forward::target_error`]). Not by the
/// networks of the uplink: the VLAN may well use the same ones.
fn is_device(address: Ipv4Addr, own: fn(Ipv4Addr) -> bool) -> bool {
    crate::forward::target_error(address.into()).is_none() && !own(address)
}

/// The mappings of one breakout, and its rules.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Table {
    /// The mappings, in the order they came.
    pub mappings: Vec<PortMapping>,
}

impl Table {
    /// Adds `m` for `requester`: only for itself, ports from [`MIN_PORT`]
    /// that are not the box's (`reserved`), no port another device has;
    /// the same port of the same device is renewed. An address that is no
    /// device's gets none (see [`is_device`]): the sender of a request may
    /// be forged (NAT-PMP is UDP; the gateway acts on a request of
    /// [`natpmp_changes`] only from the MAC address it knows for the
    /// sender).
    pub fn add(
        &mut self,
        m: PortMapping,
        requester: Ipv4Addr,
        reserved: &BTreeSet<(Proto, u16)>,
        own: fn(Ipv4Addr) -> bool,
    ) -> Result<(), MapError> {
        if m.client != requester || m.external < MIN_PORT || m.port == 0 {
            return Err(MapError::NotAuthorized);
        }
        if !is_device(m.client, own) {
            return Err(MapError::NotAuthorized);
        }
        if reserved.contains(&(m.proto, m.external)) {
            return Err(MapError::Conflict);
        }
        if let Some(old) = self
            .mappings
            .iter_mut()
            .find(|o| o.proto == m.proto && o.external == m.external)
        {
            if old.client != m.client {
                return Err(MapError::Conflict);
            }
            *old = m;
            return Ok(());
        }
        if self.mappings.len() >= MAX_MAPPINGS
            || self
                .mappings
                .iter()
                .filter(|o| o.client == m.client)
                .count()
                >= MAX_PER_DEVICE
        {
            return Err(MapError::NoneLeft);
        }
        self.mappings.push(m);
        Ok(())
    }

    /// Removes the mapping of `proto` `external` of `requester`.
    pub fn remove(
        &mut self,
        proto: Proto,
        external: u16,
        requester: Ipv4Addr,
    ) -> Result<PortMapping, MapError> {
        let i = self
            .mappings
            .iter()
            .position(|m| m.proto == proto && m.external == external)
            .ok_or(MapError::NoSuchEntry)?;
        if self.mappings[i].client != requester {
            return Err(MapError::NotAuthorized);
        }
        Ok(self.mappings.remove(i))
    }

    /// The mapping of `proto` `external`.
    pub fn get(&self, proto: Proto, external: u16) -> Option<&PortMapping> {
        self.mappings
            .iter()
            .find(|m| m.proto == proto && m.external == external)
    }

    /// The first free outside port from `wanted` on (wrapping at the end),
    /// for port `internal` of `client` (its own mapping of that port counts
    /// as free, one of another of its ports does not).
    pub fn free_port(
        &self,
        proto: Proto,
        wanted: u16,
        client: Ipv4Addr,
        internal: u16,
        reserved: &BTreeSet<(Proto, u16)>,
    ) -> Option<u16> {
        let start = wanted.max(MIN_PORT);
        (start..=u16::MAX).chain(MIN_PORT..start).find(|p| {
            !reserved.contains(&(proto, *p))
                && self
                    .get(proto, *p)
                    .is_none_or(|m| m.client == client && m.port == internal)
        })
    }

    /// Removes the expired ones; true if any went.
    pub fn expire(&mut self, now: u64) -> bool {
        let before = self.mappings.len();
        self.mappings.retain(|m| m.expires.is_none_or(|t| t > now));
        self.mappings.len() != before
    }
}

// ----- SSDP ----------------------------------------------------------------

/// The types this gateway answers for, with the device they belong to (an
/// index into [`DEVICES`]); `upnp:rootdevice` is the root's.
const TYPES: &[(&str, usize)] = &[
    ("upnp:rootdevice", 0),
    ("urn:schemas-upnp-org:device:InternetGatewayDevice:1", 0),
    ("urn:schemas-upnp-org:device:WANDevice:1", 1),
    ("urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1", 1),
    ("urn:schemas-upnp-org:device:WANConnectionDevice:1", 2),
    ("urn:schemas-upnp-org:service:WANIPConnection:1", 2),
];

/// The service of the port mappings.
pub const WANIP: &str = "urn:schemas-upnp-org:service:WANIPConnection:1";
/// The service clients check to take a device for a gateway (`miniupnpc`
/// does).
pub const WANCIF: &str = "urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1";

/// The devices of the gateway (root, WAN device, WAN connection device).
const DEVICES: usize = 3;

/// The identity of the gateway of one breakout: `uuid:` + `base` + device.
pub fn udn(base: &str, device: usize) -> String {
    format!("uuid:{base}-000{device}")
}

/// A stable UUID body for the gateway of a breakout: from the identity of
/// the site and the breakout (8-4-4-4 of 12 more).
pub fn uuid_base(seed: &[u8]) -> String {
    use sha2::Digest as _;
    let h = sha2::Sha256::digest(seed);
    let hex: String = h.iter().take(16).map(|b| format!("{b:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

/// The search target of an `M-SEARCH` request, if `text` is one.
pub fn parse_msearch(text: &str) -> Option<String> {
    let mut lines = text.split("\r\n").flat_map(|l| l.split('\n'));
    let first = lines.next()?.trim();
    if !first.eq_ignore_ascii_case("M-SEARCH * HTTP/1.1") {
        return None;
    }
    let mut st = None;
    let mut discover = false;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        match name.trim().to_ascii_uppercase().as_str() {
            "ST" => st = Some(value.to_string()),
            "MAN" => {
                discover = value
                    .trim_matches('"')
                    .eq_ignore_ascii_case("ssdp:discover")
            }
            _ => {}
        }
    }
    discover.then_some(st).flatten()
}

/// The answers to a search for `st`: (search target, USN) each.
pub fn search_answers(st: &str, base: &str) -> Vec<(String, String)> {
    let usn = |t: &str, device: usize| {
        if t.starts_with("uuid:") {
            udn(base, device)
        } else {
            format!("{}::{t}", udn(base, device))
        }
    };
    if st.eq_ignore_ascii_case("ssdp:all") {
        let mut out: Vec<(String, String)> = TYPES
            .iter()
            .map(|(t, d)| ((*t).to_string(), usn(t, *d)))
            .collect();
        out.extend((0..DEVICES).map(|d| (udn(base, d), udn(base, d))));
        return out;
    }
    if let Some(d) = (0..DEVICES).find(|d| udn(base, *d) == st) {
        return vec![(st.to_string(), udn(base, d))];
    }
    TYPES
        .iter()
        .filter(|(t, _)| t.eq_ignore_ascii_case(st))
        .map(|(t, d)| ((*t).to_string(), usn(t, *d)))
        .collect()
}

/// What the gateway calls itself.
pub const SERVER: &str = "Linux UPnP/1.1 wanderlan/1";

/// The location of the description.
pub fn location() -> String {
    format!(
        "http://{}:{IGD_PORT}/rootDesc.xml",
        crate::breakout::ROUTER_ADDRESS
    )
}

/// The answer to a search (unicast).
pub fn search_response(st: &str, usn: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nEXT:\r\nLOCATION: {}\r\nSERVER: {SERVER}\r\nST: {st}\r\nUSN: {usn}\r\n\r\n",
        location()
    )
}

/// The announcements of the gateway (`ssdp:alive`, or `ssdp:byebye` when
/// it goes).
pub fn notifications(base: &str, alive: bool) -> Vec<String> {
    let mut out: Vec<(String, String)> = TYPES
        .iter()
        .map(|(t, d)| ((*t).to_string(), format!("{}::{t}", udn(base, *d))))
        .collect();
    out.extend((0..DEVICES).map(|d| (udn(base, d), udn(base, d))));
    out.into_iter()
        .map(|(nt, usn)| {
            if alive {
                format!(
                    "NOTIFY * HTTP/1.1\r\nHOST: {SSDP_GROUP}:{SSDP_PORT}\r\nCACHE-CONTROL: max-age=1800\r\nLOCATION: {}\r\nNT: {nt}\r\nNTS: ssdp:alive\r\nSERVER: {SERVER}\r\nUSN: {usn}\r\n\r\n",
                    location()
                )
            } else {
                format!(
                    "NOTIFY * HTTP/1.1\r\nHOST: {SSDP_GROUP}:{SSDP_PORT}\r\nNT: {nt}\r\nNTS: ssdp:byebye\r\nUSN: {usn}\r\n\r\n"
                )
            }
        })
        .collect()
}

// ----- Descriptions ----------------------------------------------------------

/// The description of the gateway (`/rootDesc.xml`).
pub fn root_description(base: &str) -> String {
    format!(
        r#"<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
<specVersion><major>1</major><minor>0</minor></specVersion>
<device>
<deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
<friendlyName>wanderlan local breakout</friendlyName>
<manufacturer>wanderlan</manufacturer>
<modelName>wanderlan</modelName>
<UDN>{root}</UDN>
<deviceList>
<device>
<deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType>
<friendlyName>WAN device</friendlyName>
<manufacturer>wanderlan</manufacturer>
<modelName>wanderlan</modelName>
<UDN>{wan}</UDN>
<serviceList>
<service>
<serviceType>urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1</serviceType>
<serviceId>urn:upnp-org:serviceId:WANCommonIFC1</serviceId>
<SCPDURL>/WANCfg.xml</SCPDURL>
<controlURL>/ctl/CmnIfCfg</controlURL>
<eventSubURL>/evt/CmnIfCfg</eventSubURL>
</service>
</serviceList>
<deviceList>
<device>
<deviceType>urn:schemas-upnp-org:device:WANConnectionDevice:1</deviceType>
<friendlyName>WAN connection device</friendlyName>
<manufacturer>wanderlan</manufacturer>
<modelName>wanderlan</modelName>
<UDN>{conn}</UDN>
<serviceList>
<service>
<serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
<serviceId>urn:upnp-org:serviceId:WANIPConn1</serviceId>
<SCPDURL>/WANIPCn.xml</SCPDURL>
<controlURL>/ctl/IPConn</controlURL>
<eventSubURL>/evt/IPConn</eventSubURL>
</service>
</serviceList>
</device>
</deviceList>
</device>
</deviceList>
</device>
</root>
"#,
        root = udn(base, 0),
        wan = udn(base, 1),
        conn = udn(base, 2),
    )
}

/// The actions of `WANIPConnection` this gateway has, with their arguments
/// (in, out).
const ACTIONS: &[(&str, &[&str], &[&str])] = &[
    ("GetExternalIPAddress", &[], &["NewExternalIPAddress"]),
    (
        "GetStatusInfo",
        &[],
        &["NewConnectionStatus", "NewLastConnectionError", "NewUptime"],
    ),
    (
        "GetConnectionTypeInfo",
        &[],
        &["NewConnectionType", "NewPossibleConnectionTypes"],
    ),
    (
        "AddPortMapping",
        &[
            "NewRemoteHost",
            "NewExternalPort",
            "NewProtocol",
            "NewInternalPort",
            "NewInternalClient",
            "NewEnabled",
            "NewPortMappingDescription",
            "NewLeaseDuration",
        ],
        &[],
    ),
    (
        "DeletePortMapping",
        &["NewRemoteHost", "NewExternalPort", "NewProtocol"],
        &[],
    ),
    (
        "GetSpecificPortMappingEntry",
        &["NewRemoteHost", "NewExternalPort", "NewProtocol"],
        &[
            "NewInternalPort",
            "NewInternalClient",
            "NewEnabled",
            "NewPortMappingDescription",
            "NewLeaseDuration",
        ],
    ),
    (
        "GetGenericPortMappingEntry",
        &["NewPortMappingIndex"],
        &[
            "NewRemoteHost",
            "NewExternalPort",
            "NewProtocol",
            "NewInternalPort",
            "NewInternalClient",
            "NewEnabled",
            "NewPortMappingDescription",
            "NewLeaseDuration",
        ],
    ),
];

/// The state variable of an argument (the SCPD names one per argument).
fn variable_of(arg: &str) -> &'static str {
    match arg {
        "NewExternalIPAddress" => "ExternalIPAddress",
        "NewConnectionStatus" => "ConnectionStatus",
        "NewLastConnectionError" => "LastConnectionError",
        "NewUptime" => "Uptime",
        "NewConnectionType" => "ConnectionType",
        "NewPossibleConnectionTypes" => "PossibleConnectionTypes",
        "NewRemoteHost" => "RemoteHost",
        "NewExternalPort" => "ExternalPort",
        "NewProtocol" => "PortMappingProtocol",
        "NewInternalPort" => "InternalPort",
        "NewInternalClient" => "InternalClient",
        "NewEnabled" => "PortMappingEnabled",
        "NewPortMappingDescription" => "PortMappingDescription",
        "NewLeaseDuration" => "PortMappingLeaseDuration",
        "NewPortMappingIndex" => "PortMappingNumberOfEntries",
        _ => "ExternalIPAddress",
    }
}

/// The description of `WANIPConnection` (`/WANIPCn.xml`).
pub fn service_description() -> String {
    let mut out = String::from(
        "<?xml version=\"1.0\"?>\n<scpd xmlns=\"urn:schemas-upnp-org:service-1-0\">\n<specVersion><major>1</major><minor>0</minor></specVersion>\n<actionList>\n",
    );
    for (name, ins, outs) in ACTIONS {
        let _ = write!(out, "<action><name>{name}</name><argumentList>");
        for (dir, args) in [("in", ins), ("out", outs)] {
            for arg in args.iter() {
                let _ = write!(
                    out,
                    "<argument><name>{arg}</name><direction>{dir}</direction><relatedStateVariable>{}</relatedStateVariable></argument>",
                    variable_of(arg)
                );
            }
        }
        out.push_str("</argumentList></action>\n");
    }
    out.push_str("</actionList>\n<serviceStateTable>\n");
    for (name, kind) in [
        ("ConnectionType", "string"),
        ("PossibleConnectionTypes", "string"),
        ("ConnectionStatus", "string"),
        ("Uptime", "ui4"),
        ("LastConnectionError", "string"),
        ("ExternalIPAddress", "string"),
        ("PortMappingNumberOfEntries", "ui2"),
        ("PortMappingEnabled", "boolean"),
        ("PortMappingLeaseDuration", "ui4"),
        ("RemoteHost", "string"),
        ("ExternalPort", "ui2"),
        ("InternalPort", "ui2"),
        ("PortMappingProtocol", "string"),
        ("InternalClient", "string"),
        ("PortMappingDescription", "string"),
    ] {
        let events = if name == "ExternalIPAddress" || name == "ConnectionStatus" {
            "yes"
        } else {
            "no"
        };
        let _ = writeln!(
            out,
            "<stateVariable sendEvents=\"{events}\"><name>{name}</name><dataType>{kind}</dataType></stateVariable>"
        );
    }
    out.push_str("</serviceStateTable>\n</scpd>\n");
    out
}

/// An output argument: its name, its state variable, the variable's type.
type OutArg = (&'static str, &'static str, &'static str);

/// The actions of `WANCommonInterfaceConfig` (outputs only).
const CIF_ACTIONS: &[(&str, &[OutArg])] = &[
    (
        "GetCommonLinkProperties",
        &[
            ("NewWANAccessType", "WANAccessType", "string"),
            (
                "NewLayer1UpstreamMaxBitRate",
                "Layer1UpstreamMaxBitRate",
                "ui4",
            ),
            (
                "NewLayer1DownstreamMaxBitRate",
                "Layer1DownstreamMaxBitRate",
                "ui4",
            ),
            ("NewPhysicalLinkStatus", "PhysicalLinkStatus", "string"),
        ],
    ),
    (
        "GetTotalBytesSent",
        &[("NewTotalBytesSent", "TotalBytesSent", "ui4")],
    ),
    (
        "GetTotalBytesReceived",
        &[("NewTotalBytesReceived", "TotalBytesReceived", "ui4")],
    ),
    (
        "GetTotalPacketsSent",
        &[("NewTotalPacketsSent", "TotalPacketsSent", "ui4")],
    ),
    (
        "GetTotalPacketsReceived",
        &[("NewTotalPacketsReceived", "TotalPacketsReceived", "ui4")],
    ),
];

/// The description of `WANCommonInterfaceConfig` (`/WANCfg.xml`).
pub fn cif_description() -> String {
    let mut out = String::from(
        "<?xml version=\"1.0\"?>\n<scpd xmlns=\"urn:schemas-upnp-org:service-1-0\">\n<specVersion><major>1</major><minor>0</minor></specVersion>\n<actionList>\n",
    );
    for (name, outs) in CIF_ACTIONS {
        let _ = write!(out, "<action><name>{name}</name><argumentList>");
        for (arg, var, _) in outs.iter() {
            let _ = write!(
                out,
                "<argument><name>{arg}</name><direction>out</direction><relatedStateVariable>{var}</relatedStateVariable></argument>"
            );
        }
        out.push_str("</argumentList></action>\n");
    }
    out.push_str("</actionList>\n<serviceStateTable>\n");
    for (_, outs) in CIF_ACTIONS {
        for (_, var, kind) in outs.iter() {
            let _ = writeln!(
                out,
                "<stateVariable sendEvents=\"no\"><name>{var}</name><dataType>{kind}</dataType></stateVariable>"
            );
        }
    }
    out.push_str("</serviceStateTable>\n</scpd>\n");
    out
}

/// The answer of `WANCommonInterfaceConfig` to `action`: an Ethernet link
/// that is up; no counters. `None` for an unknown action.
pub fn cif_handle(action: &str) -> Option<Vec<(&'static str, String)>> {
    let (_, outs) = CIF_ACTIONS.iter().find(|(name, _)| *name == action)?;
    Some(
        outs.iter()
            .map(|(arg, _, _)| {
                let value = match *arg {
                    "NewWANAccessType" => "Ethernet",
                    "NewPhysicalLinkStatus" => "Up",
                    "NewLayer1UpstreamMaxBitRate" | "NewLayer1DownstreamMaxBitRate" => "1000000000",
                    _ => "0",
                };
                (*arg, value.to_string())
            })
            .collect(),
    )
}

/// The action a control request names in its `SOAPAction` header
/// (`"urn:…:WANIPConnection:1#AddPortMapping"`), which every UPnP client
/// sends; `None` without one. Never from the body: a browser sends any body
/// here for a web page, but such a header only where the gateway lets it
/// (CORS), and this one never does.
pub fn soap_action(header: Option<&str>) -> Option<&str> {
    header?
        .trim()
        .trim_matches('"')
        .rsplit('#')
        .next()
        .filter(|action| !action.is_empty())
}

/// True for a control request that may come from a web page in the browser
/// of a device, not from a program on it: one with an `Origin`, which
/// browsers add and UPnP clients do not know, or with a `Host` that is not
/// this gateway (a name of the page that leads here: DNS rebinding).
/// Without a `Host` it is from no browser (these always send one), so that
/// a simple client may leave it out.
pub fn from_web_page(origin: Option<&str>, host: Option<&str>) -> bool {
    let address = crate::breakout::ROUTER_ADDRESS.to_string();
    let here = |host: &str| host == address || host == format!("{address}:{IGD_PORT}");
    origin.is_some() || host.is_some_and(|host| !here(host))
}

// ----- SOAP ------------------------------------------------------------------

/// A control request: the action and its arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoapCall {
    /// E.g. `AddPortMapping`.
    pub action: String,
    /// By name.
    pub args: BTreeMap<String, String>,
}

/// `&amp;` and the others back to their characters.
fn unescape(text: &str) -> String {
    text.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// The characters XML needs escaped.
pub fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// The text of the first element `name` (with or without a prefix) in
/// `xml`; an empty element gives "".
fn element(xml: &str, name: &str) -> Option<String> {
    let mut from = 0;
    while let Some(pos) = xml[from..].find('<') {
        let start = from + pos + 1;
        let end = start + xml[start..].find('>')?;
        let tag = &xml[start..end];
        from = end + 1;
        if tag.starts_with('/') || tag.starts_with('?') || tag.starts_with('!') {
            continue;
        }
        let self_closing = tag.ends_with('/');
        let tag_name = tag
            .trim_end_matches('/')
            .split_whitespace()
            .next()
            .unwrap_or_default();
        let local = tag_name.rsplit(':').next().unwrap_or_default();
        if local != name {
            continue;
        }
        if self_closing {
            return Some(String::new());
        }
        let close = format!("</{tag_name}>");
        let stop = xml[from..].find(&close)?;
        return Some(unescape(xml[from..from + stop].trim()));
    }
    None
}

/// The call in a control request: the action from its `SOAPAction` header
/// (see [`soap_action`]), the arguments from the body.
pub fn parse_soap(soap_action_header: Option<&str>, body: &str) -> Option<SoapCall> {
    let action = soap_action(soap_action_header)?;
    let (_, ins, _) = ACTIONS.iter().find(|(name, _, _)| *name == action)?;
    let args = ins
        .iter()
        .filter_map(|a| element(body, a).map(|v| ((*a).to_string(), v)))
        .collect();
    Some(SoapCall {
        action: action.to_string(),
        args,
    })
}

/// The answer to `action` with its values.
pub fn soap_response(service: &str, action: &str, values: &[(&str, String)]) -> String {
    let mut args = String::new();
    for (name, value) in values {
        let _ = write!(args, "<{name}>{}</{name}>", escape(value));
    }
    format!(
        "<?xml version=\"1.0\"?>\r\n<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><u:{action}Response xmlns:u=\"{service}\">{args}</u:{action}Response></s:Body></s:Envelope>\r\n"
    )
}

/// The fault of a refused call.
pub fn soap_fault(code: u16, text: &str) -> String {
    format!(
        "<?xml version=\"1.0\"?>\r\n<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring><detail><UPnPError xmlns=\"urn:schemas-upnp-org:control-1-0\"><errorCode>{code}</errorCode><errorDescription>{text}</errorDescription></UPnPError></detail></s:Fault></s:Body></s:Envelope>\r\n"
    )
}

/// What a call needs to be answered.
#[derive(Debug)]
pub struct Context<'a> {
    /// The mappings of the breakout.
    pub table: &'a mut Table,
    /// The device that asks.
    pub requester: Ipv4Addr,
    /// The address outside (the uplink's, or that of the router in front).
    pub external: Option<Ipv4Addr>,
    /// Ports of the box that no device gets.
    pub reserved: &'a BTreeSet<(Proto, u16)>,
    /// Whether an address is one of the box itself.
    pub own: fn(Ipv4Addr) -> bool,
    /// Now (seconds since the epoch).
    pub now: u64,
    /// Seconds the service runs.
    pub uptime: u64,
}

/// The values of the answer to `call`, or why not. A change of the table
/// is the caller's to put into the rules.
pub fn handle(
    call: &SoapCall,
    ctx: &mut Context<'_>,
) -> Result<Vec<(&'static str, String)>, MapError> {
    let arg = |name: &str| call.args.get(name).map_or("", String::as_str).trim();
    let port = |name: &str| arg(name).parse::<u16>().ok().filter(|p| *p != 0);
    let entry = |m: &PortMapping, now: u64| {
        vec![
            ("NewInternalPort", m.port.to_string()),
            ("NewInternalClient", m.client.to_string()),
            ("NewEnabled", "1".to_string()),
            ("NewPortMappingDescription", m.description.clone()),
            (
                "NewLeaseDuration",
                m.expires.map_or(0, |t| t.saturating_sub(now)).to_string(),
            ),
        ]
    };
    match call.action.as_str() {
        "GetExternalIPAddress" => Ok(vec![(
            "NewExternalIPAddress",
            ctx.external.map(|a| a.to_string()).unwrap_or_default(),
        )]),
        "GetStatusInfo" => Ok(vec![
            (
                "NewConnectionStatus",
                if ctx.external.is_some() {
                    "Connected"
                } else {
                    "Disconnected"
                }
                .into(),
            ),
            ("NewLastConnectionError", "ERROR_NONE".into()),
            ("NewUptime", ctx.uptime.to_string()),
        ]),
        "GetConnectionTypeInfo" => Ok(vec![
            ("NewConnectionType", "IP_Routed".into()),
            ("NewPossibleConnectionTypes", "IP_Routed".into()),
        ]),
        "AddPortMapping" => {
            let (Some(external), Some(internal), Some(proto)) = (
                port("NewExternalPort"),
                port("NewInternalPort"),
                Proto::parse(arg("NewProtocol")),
            ) else {
                return Err(MapError::InvalidArgs);
            };
            // Only for anyone outside (a remote host of its own is not
            // supported, as by most gateways).
            if !matches!(arg("NewRemoteHost"), "" | "*" | "0.0.0.0") {
                return Err(MapError::NotAuthorized);
            }
            let client = match arg("NewInternalClient") {
                "" => ctx.requester,
                text => text.parse().map_err(|_| MapError::InvalidArgs)?,
            };
            let lease = match arg("NewLeaseDuration").parse::<u64>().unwrap_or(0) {
                0 => MAX_UPNP_LEASE,
                lease => lease.min(MAX_UPNP_LEASE),
            };
            let mapping = PortMapping {
                proto,
                external,
                client,
                port: internal,
                // Only what can be shown (no escape sequences for the
                // terminal of whoever looks at it).
                description: arg("NewPortMappingDescription")
                    .chars()
                    .filter(|c| !c.is_control())
                    .take(64)
                    .collect(),
                expires: Some(ctx.now + lease),
                via: Via::Upnp,
            };
            ctx.table
                .add(mapping, ctx.requester, ctx.reserved, ctx.own)?;
            Ok(Vec::new())
        }
        "DeletePortMapping" => {
            let (Some(external), Some(proto)) =
                (port("NewExternalPort"), Proto::parse(arg("NewProtocol")))
            else {
                return Err(MapError::InvalidArgs);
            };
            ctx.table.remove(proto, external, ctx.requester)?;
            Ok(Vec::new())
        }
        "GetSpecificPortMappingEntry" => {
            let (Some(external), Some(proto)) =
                (port("NewExternalPort"), Proto::parse(arg("NewProtocol")))
            else {
                return Err(MapError::InvalidArgs);
            };
            let m = ctx
                .table
                .get(proto, external)
                .ok_or(MapError::NoSuchEntry)?;
            // The port of another device: not whose it is, but that it is
            // taken (a client that looks for a free one takes another).
            if m.client != ctx.requester {
                return Err(MapError::NotAuthorized);
            }
            Ok(entry(m, ctx.now))
        }
        "GetGenericPortMappingEntry" => {
            let index: usize = arg("NewPortMappingIndex")
                .parse()
                .map_err(|_| MapError::InvalidArgs)?;
            // The ports of the device that asks, one by one; UPnP says 713
            // (SpecifiedArrayIndexInvalid) at the end.
            let m = ctx
                .table
                .mappings
                .iter()
                .filter(|m| m.client == ctx.requester)
                .nth(index)
                .ok_or(MapError::NoSuchEntry)?;
            let mut out = vec![
                ("NewRemoteHost", String::new()),
                ("NewExternalPort", m.external.to_string()),
                ("NewProtocol", m.proto.upper().to_string()),
            ];
            out.extend(entry(m, ctx.now));
            Ok(out)
        }
        _ => Err(MapError::InvalidArgs),
    }
}

/// The UPnP error of a refused call; past the end of the table
/// `GetGenericPortMappingEntry` gets 713, as clients expect.
pub fn fault_of(call: &SoapCall, error: MapError) -> (u16, &'static str) {
    if call.action == "GetGenericPortMappingEntry" && error == MapError::NoSuchEntry {
        (713, "SpecifiedArrayIndexInvalid")
    } else {
        error.upnp()
    }
}

// ----- As a client of the router in front (double NAT) -----------------------

/// The services that map the ports of a gateway.
const WAN_SERVICES: [&str; 4] = [
    "urn:schemas-upnp-org:service:WANIPConnection:1",
    "urn:schemas-upnp-org:service:WANIPConnection:2",
    "urn:schemas-upnp-org:service:WANPPPConnection:1",
    "urn:schemas-upnp-org:service:WANPPPConnection:2",
];

/// A URL at the router in front of the box: `http` at the very address
/// that is asked, never at another host, and a path that a request line
/// can take as it is (visible ASCII: no line break starts another line, no
/// space ends it). What the daemon connects to is always one of these.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouterUrl {
    at: SocketAddrV4,
    path: String,
}

impl RouterUrl {
    /// `url`, if it is one at the address `router`.
    pub fn parse(url: &str, router: Ipv4Addr) -> Option<Self> {
        let (host, port, path) = split_url(url)?;
        if host.parse() != Ok(router) {
            return None;
        }
        Self::new(SocketAddrV4::new(router, port), path)
    }

    /// `url` in the description that is here: absolute, or relative.
    pub fn join(&self, url: &str) -> Option<Self> {
        if url.starts_with("http://") {
            return Self::parse(url, *self.at.ip());
        }
        let slash = if url.starts_with('/') { "" } else { "/" };
        Self::new(self.at, format!("{slash}{url}"))
    }

    fn new(at: SocketAddrV4, path: String) -> Option<Self> {
        path.bytes()
            .all(|b| b.is_ascii_graphic())
            .then_some(Self { at, path })
    }

    /// The address and port of the router.
    pub fn at(&self) -> SocketAddrV4 {
        self.at
    }

    /// The path.
    pub fn path(&self) -> &str {
        &self.path
    }
}

impl std::fmt::Display for RouterUrl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "http://{}{}", self.at, self.path)
    }
}

/// The WAN connection service of a gateway description (of the router in
/// front of the box, found at `location`): its type, one of
/// [`WAN_SERVICES`], and its control URL; `WANIPConnection` first, else
/// `WANPPPConnection`.
pub fn wan_service(description: &str, location: &RouterUrl) -> Option<(&'static str, RouterUrl)> {
    let mut found: Vec<(&'static str, RouterUrl)> = Vec::new();
    let mut rest = description;
    while let Some(start) = rest.find("<service>") {
        let after = &rest[start + "<service>".len()..];
        let Some(end) = after.find("</service>") else {
            break;
        };
        let block = &after[..end];
        let kind = element(block, "serviceType")
            .and_then(|kind| WAN_SERVICES.into_iter().find(|s| *s == kind));
        let control = element(block, "controlURL").and_then(|url| location.join(&url));
        if let (Some(kind), Some(control)) = (kind, control) {
            found.push((kind, control));
        }
        rest = &after[end..];
    }
    let pick = |name: &str| found.iter().find(|(k, _)| k.contains(name)).cloned();
    pick(":WANIPConnection:").or_else(|| pick(":WANPPPConnection:"))
}

/// A control request for `action` of `service`, with its arguments.
pub fn soap_request(service: &str, action: &str, args: &[(&str, String)]) -> String {
    let mut body = String::new();
    for (name, value) in args {
        let _ = write!(body, "<{name}>{}</{name}>", escape(value));
    }
    format!(
        "<?xml version=\"1.0\"?>\r\n<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><u:{action} xmlns:u=\"{service}\">{body}</u:{action}></s:Body></s:Envelope>\r\n"
    )
}

/// The value of element `name` in an answer.
pub fn value(xml: &str, name: &str) -> Option<String> {
    element(xml, name)
}

/// The UPnP error code of a fault answer.
pub fn fault_code(xml: &str) -> Option<u16> {
    element(xml, "errorCode").and_then(|c| c.parse().ok())
}

/// `http://host:port/path` → host, port (80 without one), path.
fn split_url(url: &str) -> Option<(String, u16, String)> {
    let rest = url.strip_prefix("http://")?;
    let (authority, path) = rest
        .split_once('/')
        .map_or((rest, "/".to_string()), |(a, p)| (a, format!("/{p}")));
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h, p.parse().ok()?),
        None => (authority, 80),
    };
    Some((host.to_string(), port, path))
}

/// The location of a search answer.
pub fn location_of(answer: &str) -> Option<String> {
    answer.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.trim()
            .eq_ignore_ascii_case("LOCATION")
            .then(|| value.trim().to_string())
    })
}

// ----- NAT-PMP (RFC 6886) ----------------------------------------------------

/// Whether a NAT-PMP packet may change the table ([`natpmp`]): a mapping,
/// its renewal or its deletion (version 0, opcode 1 or 2, the whole
/// request). The others (the address outside, PCP, what is too short) only
/// get an answer. Its sender address is a claim (UDP): the gateway takes it
/// for these only together with the MAC address it knows for it.
pub fn natpmp_changes(packet: &[u8]) -> bool {
    matches!(packet, [0, 1 | 2, ..] if packet.len() >= 12)
}

/// The answer to a NAT-PMP (or PCP) request, if it is one: a mapping
/// changes the table (the caller puts it into the rules), only one that
/// [`natpmp_changes`] names.
pub fn natpmp(packet: &[u8], ctx: &mut Context<'_>, epoch: u32) -> Option<Vec<u8>> {
    let (&version, &opcode) = (packet.first()?, packet.get(1)?);
    // Answers (bit 7) are not requests.
    if opcode & 0x80 != 0 {
        return None;
    }
    let head = |op: u8, result: u16| -> Vec<u8> {
        let mut out = vec![0, 0x80 | op];
        out.extend_from_slice(&result.to_be_bytes());
        out.extend_from_slice(&epoch.to_be_bytes());
        out
    };
    // PCP (version 2) and others: unsupported, so that a PCP client falls
    // back to NAT-PMP.
    if version != 0 {
        return Some(head(opcode & 0x7f, 1));
    }
    match opcode {
        0 => {
            let Some(external) = ctx.external else {
                return Some(head(0, 3));
            };
            let mut out = head(0, 0);
            out.extend_from_slice(&external.octets());
            Some(out)
        }
        1 | 2 if packet.len() >= 12 => {
            let proto = if opcode == 1 { Proto::Udp } else { Proto::Tcp };
            let internal = u16::from_be_bytes([packet[4], packet[5]]);
            let suggested = u16::from_be_bytes([packet[6], packet[7]]);
            let lifetime = u32::from_be_bytes([packet[8], packet[9], packet[10], packet[11]]);
            let answer = |result: u16, external: u16, lifetime: u32| {
                let mut out = head(opcode, result);
                out.extend_from_slice(&internal.to_be_bytes());
                out.extend_from_slice(&external.to_be_bytes());
                out.extend_from_slice(&lifetime.to_be_bytes());
                out
            };
            if lifetime == 0 {
                // Delete: that port of the device, or (port 0) all its
                // mappings of the protocol.
                ctx.table.mappings.retain(|m| {
                    !(m.client == ctx.requester
                        && m.proto == proto
                        && m.via == Via::NatPmp
                        && (internal == 0 || m.port == internal))
                });
                return Some(answer(0, 0, 0));
            }
            if internal == 0 {
                return Some(answer(2, 0, 0));
            }
            // The device's mapping of this port, renewed; else a free one
            // near the one it suggests.
            let existing = ctx
                .table
                .mappings
                .iter()
                .find(|m| m.client == ctx.requester && m.proto == proto && m.port == internal)
                .map(|m| m.external);
            let wanted = existing.unwrap_or(if suggested == 0 { internal } else { suggested });
            let Some(external) =
                ctx.table
                    .free_port(proto, wanted, ctx.requester, internal, ctx.reserved)
            else {
                return Some(answer(4, 0, 0));
            };
            let lifetime = u64::from(lifetime).min(MAX_NATPMP_LEASE);
            let mapping = PortMapping {
                proto,
                external,
                client: ctx.requester,
                port: internal,
                description: "NAT-PMP".into(),
                expires: Some(ctx.now + lifetime),
                via: Via::NatPmp,
            };
            match ctx.table.add(mapping, ctx.requester, ctx.reserved, ctx.own) {
                Ok(()) => Some(answer(
                    0,
                    external,
                    u32::try_from(lifetime).unwrap_or(u32::MAX),
                )),
                Err(e) => Some(answer(e.natpmp(), 0, 0)),
            }
        }
        op => Some(head(op, 5)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEVICE: Ipv4Addr = Ipv4Addr::new(10, 30, 0, 13);
    const OTHER: Ipv4Addr = Ipv4Addr::new(10, 30, 0, 14);
    const OUTSIDE: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 7);
    /// An address of the box itself (its LAN).
    const BOX: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 2);

    fn ctx<'a>(table: &'a mut Table, reserved: &'a BTreeSet<(Proto, u16)>) -> Context<'a> {
        Context {
            table,
            requester: DEVICE,
            external: Some(OUTSIDE),
            reserved,
            own: |a| a == BOX,
            now: 1000,
            uptime: 5,
        }
    }

    fn add(external: &str, client: &str) -> SoapCall {
        let body = format!(
            "<?xml version=\"1.0\"?><s:Envelope><s:Body><u:AddPortMapping xmlns:u=\"urn:schemas-upnp-org:service:WANIPConnection:1\"><NewRemoteHost></NewRemoteHost><NewExternalPort>{external}</NewExternalPort><NewProtocol>TCP</NewProtocol><NewInternalPort>8080</NewInternalPort><NewInternalClient>{client}</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>game &amp; chat</NewPortMappingDescription><NewLeaseDuration>3600</NewLeaseDuration></u:AddPortMapping></s:Body></s:Envelope>"
        );
        parse_soap(
            Some("\"urn:schemas-upnp-org:service:WANIPConnection:1#AddPortMapping\""),
            &body,
        )
        .unwrap()
    }

    #[test]
    fn ssdp_finds_the_gateway() {
        let msearch = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n";
        let st = parse_msearch(msearch).unwrap();
        let base = uuid_base(b"site breakout 10");
        let answers = search_answers(&st, &base);
        assert_eq!(answers.len(), 1);
        let text = search_response(&answers[0].0, &answers[0].1);
        assert!(
            text.contains("LOCATION: http://192.0.0.8:2869/rootDesc.xml"),
            "{text}"
        );
        assert!(text.contains(&format!(
            "USN: uuid:{base}-0000::urn:schemas-upnp-org:device:InternetGatewayDevice:1"
        )));
        assert_eq!(search_answers("ssdp:all", &base).len(), 9);
        // The service clients look for to take it for a gateway.
        assert!(root_description(&base).contains(WANCIF));
        assert!(cif_description().contains("<name>GetCommonLinkProperties</name>"));
        assert_eq!(
            cif_handle("GetCommonLinkProperties").unwrap()[3],
            ("NewPhysicalLinkStatus", "Up".to_string())
        );
        assert!(search_answers("urn:schemas-upnp-org:device:MediaServer:1", &base).is_empty());
        // Not a search: nothing.
        assert!(parse_msearch("NOTIFY * HTTP/1.1\r\nNT: upnp:rootdevice\r\n\r\n").is_none());
        assert!(root_description(&base).contains("<controlURL>/ctl/IPConn</controlURL>"));
        assert!(service_description().contains("<name>AddPortMapping</name>"));
    }

    #[test]
    fn soap_maps_only_for_the_device_itself() {
        let reserved = BTreeSet::from([51821, 51822].map(|port| (Proto::Tcp, port)));
        let mut table = Table::default();
        let call = add("18080", "10.30.0.13");
        assert_eq!(call.args["NewPortMappingDescription"], "game & chat");
        assert_eq!(
            handle(&call, &mut ctx(&mut table, &reserved)),
            Ok(Vec::new())
        );
        let m = &table.mappings[0];
        assert_eq!(
            (m.proto, m.external, m.client, m.port),
            (Proto::Tcp, 18080, DEVICE, 8080)
        );
        assert_eq!(m.expires, Some(4600));
        // Again: renewed, not twice; without end: 7 days.
        let mut forever = call.clone();
        forever.args.insert("NewLeaseDuration".into(), "0".into());
        handle(&forever, &mut ctx(&mut table, &reserved)).unwrap();
        assert_eq!(table.mappings.len(), 1);
        assert_eq!(table.mappings[0].expires, Some(1000 + MAX_UPNP_LEASE));
        // Another device, a port of the box, a low port: refused.
        let other = add("18081", "10.30.0.14");
        assert_eq!(
            handle(&other, &mut ctx(&mut table, &reserved)),
            Err(MapError::NotAuthorized)
        );
        assert_eq!(fault_of(&other, MapError::NotAuthorized).0, 606);
        assert_eq!(
            handle(&add("51822", ""), &mut ctx(&mut table, &reserved)),
            Err(MapError::Conflict)
        );
        assert_eq!(
            handle(&add("80", ""), &mut ctx(&mut table, &reserved)),
            Err(MapError::NotAuthorized)
        );
        // The port of another device: a conflict.
        let mut theirs = ctx(&mut table, &reserved);
        theirs.requester = OTHER;
        assert_eq!(
            handle(&add("18080", ""), &mut theirs),
            Err(MapError::Conflict)
        );
        // The address outside, and the entries.
        let get = parse_soap(Some("urn:x#GetExternalIPAddress"), "").unwrap();
        assert_eq!(
            handle(&get, &mut ctx(&mut table, &reserved)).unwrap(),
            [("NewExternalIPAddress", "203.0.113.7".to_string())]
        );
        let generic = SoapCall {
            action: "GetGenericPortMappingEntry".into(),
            args: BTreeMap::from([("NewPortMappingIndex".into(), "1".into())]),
        };
        let err = handle(&generic, &mut ctx(&mut table, &reserved)).unwrap_err();
        assert_eq!(fault_of(&generic, err).0, 713);
        assert!(soap_fault(606, "Action not authorized").contains("<errorCode>606</errorCode>"));
        // Delete: only its own.
        let delete = SoapCall {
            action: "DeletePortMapping".into(),
            args: BTreeMap::from([
                ("NewExternalPort".into(), "18080".into()),
                ("NewProtocol".into(), "TCP".into()),
            ]),
        };
        let mut theirs = ctx(&mut table, &reserved);
        theirs.requester = OTHER;
        assert_eq!(handle(&delete, &mut theirs), Err(MapError::NotAuthorized));
        handle(&delete, &mut ctx(&mut table, &reserved)).unwrap();
        assert!(table.mappings.is_empty());
    }

    #[test]
    fn only_a_device_gets_a_port() {
        let reserved = BTreeSet::new();
        let mut table = Table::default();
        let no_device = [
            // The box: its router end, an address it has elsewhere.
            crate::breakout::ROUTER_ADDRESS,
            BOX,
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::BROADCAST,
            SSDP_GROUP,
            Ipv4Addr::new(169, 254, 3, 4),
            Ipv4Addr::new(240, 0, 0, 1),
        ];
        for address in no_device {
            // By UPnP, for itself and by naming itself.
            for client in [String::new(), address.to_string()] {
                let mut ctx = ctx(&mut table, &reserved);
                ctx.requester = address;
                assert_eq!(
                    handle(&add("18080", &client), &mut ctx),
                    Err(MapError::NotAuthorized),
                    "{address}"
                );
            }
            // By NAT-PMP: refused (2), with no port.
            let mut ctx = ctx(&mut table, &reserved);
            ctx.requester = address;
            let mut req = vec![0, 2, 0, 0];
            req.extend_from_slice(&8080u16.to_be_bytes());
            req.extend_from_slice(&18080u16.to_be_bytes());
            req.extend_from_slice(&3600u32.to_be_bytes());
            let answer = natpmp(&req, &mut ctx, 7).unwrap();
            assert_eq!(&answer[2..4], &2u16.to_be_bytes(), "{address}");
            assert_eq!(&answer[10..12], &[0, 0], "{address}");
        }
        assert_eq!(table.mappings, []);
        // A device, also one in the same network as the box elsewhere.
        for (device, port) in [
            (DEVICE, "18080"),
            (Ipv4Addr::new(192, 168, 1, 3), "18081"),
            (Ipv4Addr::new(100, 64, 0, 3), "18082"),
        ] {
            let mut ctx = ctx(&mut table, &reserved);
            ctx.requester = device;
            handle(&add(port, ""), &mut ctx).unwrap();
        }
        assert_eq!(table.mappings.len(), 3);
    }

    #[test]
    fn a_device_sees_only_its_own_ports() {
        let reserved = BTreeSet::new();
        let mut table = Table::default();
        // What `requester` gets for a call, or the UPnP error.
        let mut ask = |requester, call: &SoapCall| {
            let mut ctx = ctx(&mut table, &reserved);
            ctx.requester = requester;
            handle(call, &mut ctx).map_err(|e| fault_of(call, e).0)
        };
        let nth = |index: usize| SoapCall {
            action: "GetGenericPortMappingEntry".into(),
            args: BTreeMap::from([("NewPortMappingIndex".into(), index.to_string())]),
        };
        let of = |external: u16| SoapCall {
            action: "GetSpecificPortMappingEntry".into(),
            args: BTreeMap::from([
                ("NewExternalPort".into(), external.to_string()),
                ("NewProtocol".into(), "TCP".into()),
            ]),
        };
        for (device, port) in [
            (OTHER, "18080"),
            (DEVICE, "18081"),
            (OTHER, "18082"),
            (DEVICE, "18083"),
        ] {
            ask(device, &add(port, "")).unwrap();
        }
        // A list, until the fault at its end.
        for (device, ports) in [(DEVICE, [18081, 18083]), (OTHER, [18080, 18082])] {
            for (i, port) in ports.into_iter().enumerate() {
                let entry = ask(device, &nth(i)).unwrap();
                assert!(
                    entry.contains(&("NewExternalPort", port.to_string())),
                    "{entry:?}"
                );
                assert!(
                    entry.contains(&("NewInternalClient", device.to_string())),
                    "{entry:?}"
                );
            }
            assert_eq!(ask(device, &nth(ports.len())), Err(713));
        }
        // One without ports: an empty list.
        assert_eq!(ask(Ipv4Addr::new(10, 30, 0, 15), &nth(0)), Err(713));
        // A port: its own; none (714); one of another device, which is
        // taken (606: whose and for what it does not say).
        assert!(ask(DEVICE, &of(18081)).is_ok());
        assert_eq!(ask(DEVICE, &of(18084)), Err(714));
        assert_eq!(ask(DEVICE, &of(18080)), Err(606));
        // It wants that one all the same: a conflict, and the next is its.
        assert_eq!(ask(DEVICE, &add("18080", "")), Err(718));
        assert_eq!(ask(DEVICE, &add("18084", "")), Ok(Vec::new()));
        assert!(ask(DEVICE, &of(18084)).is_ok());
    }

    #[test]
    fn natpmp_maps_and_pcp_falls_back() {
        let reserved = BTreeSet::new();
        let mut table = Table::default();
        // The address outside.
        let answer = natpmp(&[0, 0], &mut ctx(&mut table, &reserved), 7).unwrap();
        assert_eq!(answer, [0, 128, 0, 0, 0, 0, 0, 7, 203, 0, 113, 7]);
        // TCP 8081 for an hour, suggested 18081.
        let mut req = vec![0, 2, 0, 0];
        req.extend_from_slice(&8081u16.to_be_bytes());
        req.extend_from_slice(&18081u16.to_be_bytes());
        req.extend_from_slice(&3600u32.to_be_bytes());
        let answer = natpmp(&req, &mut ctx(&mut table, &reserved), 7).unwrap();
        assert_eq!(&answer[..4], &[0, 130, 0, 0]);
        assert_eq!(u16::from_be_bytes([answer[10], answer[11]]), 18081);
        assert_eq!(table.mappings[0].via, Via::NatPmp);
        // Lifetime 0: gone.
        req[8..12].copy_from_slice(&0u32.to_be_bytes());
        natpmp(&req, &mut ctx(&mut table, &reserved), 7).unwrap();
        assert!(table.mappings.is_empty());
        // PCP: unsupported version.
        let answer = natpmp(&[2, 1, 0, 0], &mut ctx(&mut table, &reserved), 7).unwrap();
        assert_eq!(&answer[..4], &[0, 129, 0, 1]);
        // An answer is no request.
        assert!(natpmp(&[0, 128, 0, 0], &mut ctx(&mut table, &reserved), 7).is_none());
    }

    /// Only the requests that `natpmp_changes` names change the table: the
    /// gateway checks the sender of those, and answers the others as they
    /// come.
    #[test]
    fn natpmp_names_the_requests_that_change_the_table() {
        let reserved = BTreeSet::new();
        let request = |version: u8, opcode: u8, internal: u16, lifetime: u32| {
            let mut req = vec![version, opcode, 0, 0];
            req.extend_from_slice(&internal.to_be_bytes());
            req.extend_from_slice(&18081u16.to_be_bytes());
            req.extend_from_slice(&lifetime.to_be_bytes());
            req
        };
        let mut packets = vec![
            vec![0, 0],
            vec![0, 0, 0, 0],
            vec![0],
            vec![],
            vec![0, 1, 0, 0, 0x1f, 0x91],
            vec![0, 3, 0, 0],
            vec![0, 128, 0, 0],
            request(2, 1, 8081, 3600),
            request(1, 2, 8081, 3600),
            request(0, 3, 8081, 3600),
            request(0, 0x81, 8081, 3600),
        ];
        let changes = [
            request(0, 1, 8081, 3600),
            request(0, 2, 8081, 3600),
            request(0, 2, 8081, 0),
            request(0, 1, 0, 0),
            [request(0, 2, 8082, 60), vec![0; 4]].concat(),
        ];
        for packet in &changes {
            assert!(natpmp_changes(packet), "{packet:?}");
        }
        for packet in &packets {
            assert!(!natpmp_changes(packet), "{packet:?}");
        }
        // Mapped, then every other packet leaves the table as it is: the
        // deletions only where they are named.
        let mut table = Table::default();
        for packet in &changes[..2] {
            natpmp(packet, &mut ctx(&mut table, &reserved), 7);
        }
        let before = table.clone();
        assert_eq!(before.mappings.len(), 2);
        packets.push(request(0, 2, 8081, 0)[..11].to_vec());
        for packet in &packets {
            natpmp(packet, &mut ctx(&mut table, &reserved), 7);
            assert_eq!(table, before, "{packet:?}");
        }
        natpmp(&changes[2], &mut ctx(&mut table, &reserved), 7);
        assert_eq!(table.mappings.len(), 1);
    }

    #[test]
    fn the_router_in_front_is_found() {
        let description = "<root><device><serviceList><service><serviceType>urn:schemas-upnp-org:service:Layer3Forwarding:1</serviceType><controlURL>/l3</controlURL></service></serviceList><deviceList><device><serviceList><service><serviceType>urn:schemas-upnp-org:service:WANPPPConnection:1</serviceType><controlURL>/ppp</controlURL></service><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>/igdupnp/control/WANIPConn1</controlURL></service></serviceList></device></deviceList></device></root>";
        let location = location_of(
            "HTTP/1.1 200 OK\r\nLocation: http://192.168.178.1:49000/igddesc.xml\r\n\r\n",
        );
        let router = Ipv4Addr::new(192, 168, 178, 1);
        let location = RouterUrl::parse(&location.unwrap(), router).unwrap();
        assert_eq!(location.at(), SocketAddrV4::new(router, 49000));
        assert_eq!(location.path(), "/igddesc.xml");
        let (kind, control) = wan_service(description, &location).unwrap();
        assert_eq!(kind, "urn:schemas-upnp-org:service:WANIPConnection:1");
        assert_eq!(
            control.to_string(),
            "http://192.168.178.1:49000/igdupnp/control/WANIPConn1"
        );
        let request = soap_request(kind, "GetExternalIPAddress", &[]);
        assert!(request.contains(
            "<u:GetExternalIPAddress xmlns:u=\"urn:schemas-upnp-org:service:WANIPConnection:1\">"
        ));
        let answer = soap_response(
            WANIP,
            "GetExternalIPAddress",
            &[("NewExternalIPAddress", "198.51.100.4".into())],
        );
        assert_eq!(
            value(&answer, "NewExternalIPAddress").as_deref(),
            Some("198.51.100.4")
        );
        assert_eq!(
            fault_code(&soap_fault(718, "ConflictInMappingEntry")),
            Some(718)
        );
    }

    #[test]
    fn a_url_of_the_router_in_front_leads_to_it_alone() {
        let router = Ipv4Addr::new(192, 168, 1, 1);
        let parse = |url: &str| RouterUrl::parse(url, router).map(|u| u.to_string());
        for (url, is) in [
            ("http://192.168.1.1/x", "http://192.168.1.1:80/x"),
            ("http://192.168.1.1", "http://192.168.1.1:80/"),
            (
                "http://192.168.1.1:5000/a?b=c",
                "http://192.168.1.1:5000/a?b=c",
            ),
        ] {
            assert_eq!(parse(url).as_deref(), Some(is));
        }
        for url in [
            "http://127.0.0.1:6379/x",
            "http://192.168.1.2/x",
            "http://192.168.1.1@192.168.1.2/x",
            "http://192.168.1.2?@192.168.1.1/x",
            "http://192.168.1.1.example/x",
            "http://router/x",
            "http://[::1]/x",
            "https://192.168.1.1/x",
            "http:// 192.168.1.1/x",
            "http://192.168.1.1\r\nX: y/x",
            "http://192.168.1.1/x y",
            "http://192.168.1.1/x\ry",
            "http://192.168.1.1/x\ny",
            "http://192.168.1.1/x\0",
            "http://192.168.1.1/x\u{1b}[2J",
            "http://192.168.1.1/x\u{85}y",
            "/x",
            "",
        ] {
            assert_eq!(parse(url), None, "{url:?}");
        }
        // What a description names, from where it was.
        let location = RouterUrl::parse("http://192.168.1.1:5000/d/rootDesc.xml", router).unwrap();
        let join = |url: &str| location.join(url).map(|u| u.to_string());
        for (url, is) in [
            ("/ctl/IPConn", "http://192.168.1.1:5000/ctl/IPConn"),
            ("ctl/IPConn", "http://192.168.1.1:5000/ctl/IPConn"),
            ("http://192.168.1.1:1780/ctl", "http://192.168.1.1:1780/ctl"),
            // (At the router, whatever it looks like.)
            (
                "//192.168.1.2/ctl",
                "http://192.168.1.1:5000//192.168.1.2/ctl",
            ),
        ] {
            assert_eq!(join(url).as_deref(), Some(is));
        }
        for url in [
            "http://192.168.1.2:1780/ctl",
            "http://localhost/ctl",
            "/ctl HTTP/1.0\r\n\r\nX: y",
            "ctl\nx",
            "/c tl",
        ] {
            assert_eq!(join(url), None, "{url:?}");
        }
    }

    #[test]
    fn the_router_in_front_has_one_of_the_known_services() {
        let router = Ipv4Addr::new(192, 168, 1, 1);
        let location = RouterUrl::parse("http://192.168.1.1:5000/rootDesc.xml", router).unwrap();
        let service = |kind: &str, control: &str| {
            format!(
                "<service><serviceType>{kind}</serviceType><controlURL>{control}</controlURL></service>"
            )
        };
        let found = |text: &str| wan_service(text, &location).map(|(k, u)| (k, u.to_string()));
        let at = "http://192.168.1.1:5000/ctl".to_string();
        for kind in WAN_SERVICES {
            assert_eq!(found(&service(kind, "/ctl")), Some((kind, at.clone())));
            assert_eq!(
                found(&service(kind, "http://192.168.1.1:5000/ctl")),
                Some((kind, at.clone()))
            );
            assert_eq!(found(&service(kind, "http://192.168.1.2:5000/ctl")), None);
        }
        for kind in [
            "urn:x:WANIPConnection:1",
            "urn:schemas-upnp-org:service:WANIPConnection:1\r\nX: y",
            "urn:schemas-upnp-org:service:WANIPConnection:1&quot; x=&quot;",
            "urn:schemas-upnp-org:service:WANIPConnection:",
            "urn:schemas-upnp-org:service:Layer3Forwarding:1",
        ] {
            assert_eq!(found(&service(kind, "/ctl")), None, "{kind:?}");
        }
        // One that leads elsewhere does not hide one that does not.
        let [ip, _, ppp, _] = WAN_SERVICES;
        let both = service(ip, "http://192.168.1.2/ctl") + &service(ppp, "/ctl");
        assert_eq!(found(&both), Some((ppp, at)));
    }

    #[test]
    fn natpmp_keeps_the_other_mappings_of_a_device() {
        let reserved = BTreeSet::new();
        let mut table = Table::default();
        let map = |table: &mut Table, internal: u16, suggested: u16| {
            let mut req = vec![0, 2, 0, 0];
            req.extend_from_slice(&internal.to_be_bytes());
            req.extend_from_slice(&suggested.to_be_bytes());
            req.extend_from_slice(&3600u32.to_be_bytes());
            let answer = natpmp(&req, &mut ctx(table, &reserved), 1).unwrap();
            u16::from_be_bytes([answer[10], answer[11]])
        };
        // 5000 → 5001 (5001 was asked for), then its port 5001: not on top
        // of the first one.
        assert_eq!(map(&mut table, 5000, 5001), 5001);
        assert_ne!(map(&mut table, 5001, 5001), 5001);
        assert_eq!(table.mappings.len(), 2);
        // A description is shown as text only.
        let mut call = add("18090", "");
        call.args
            .insert("NewPortMappingDescription".into(), "a\u{1b}[2Jb".into());
        handle(&call, &mut ctx(&mut table, &reserved)).unwrap();
        assert_eq!(table.get(Proto::Tcp, 18090).unwrap().description, "a[2Jb");
    }

    #[test]
    fn mappings_expire() {
        let mut table = Table::default();
        let m = |external, expires| PortMapping {
            proto: Proto::Udp,
            external,
            client: DEVICE,
            port: 5000,
            description: String::new(),
            expires,
            via: Via::Upnp,
        };
        table.mappings = vec![m(2000, Some(50)), m(2001, None)];
        assert!(table.expire(60));
        assert_eq!(table.mappings.len(), 1);
        assert!(!table.expire(60));
    }
}
