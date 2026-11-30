//! The local internet breakout in the kernel (see [`crate::breakout`]).
//!
//! Its veth pairs are links like the others (created, attached, given their
//! VLAN by the reconciliation). Everything else is one piece, written and
//! compared as a whole ([`BreakoutState`]):
//! * the nftables tables `bridge wanderlan-breakout` (which frames go to a
//!   router, and that nothing of a router reaches a tunnel) and `inet
//!   wanderlan-breakout` (marks, MSS, masquerade), written in the syntax of
//!   `nft -f`, recognised by the hash in their comment;
//! * the routing rules and routes back to the routers (and out of a fixed
//!   uplink), recognised by their protocol ([`crate::breakout::RT_PROTOCOL`]);
//! * the address of each router ([`crate::breakout::ROUTER_ADDRESS`]) and the
//!   static forwarding entry of its MAC address on its bridge port;
//! * the sysctls: forwarding on the routers and the uplinks, IPv6
//!   forwarding. What wanderlan changes on interfaces that are not its own
//!   (and globally) is written down first (with the boot, in
//!   [`RESTORE_FILE`]) and put back when it is no longer needed.
//!
//! The bridge table finds the segment and the VLAN of a frame with the
//! bridge meta of nftables (`meta ibrname`, `meta ibrpvid`, module
//! `nft_meta_bridge`). A kernel without it (Raspberry Pi kernels do not
//! build it) gets rules that name the trunk ports instead (see
//! [`nft_body`]); it is found by the first table it refuses
//! ([`BreakoutOps::bridge_meta`]).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

use ipnet::IpNet;
use sha2::{Digest, Sha256};

use super::{SysError, SysResult};
use crate::breakout::{
    BACK_TABLE_BASE, MARK_BASE, MARK_MASK, OUT_TABLE_BASE, mac_text, not_public_v4, not_public_v6,
};

/// The MAC address of the SSDP group (239.255.255.250).
const SSDP_MAC: &str = "01:00:5e:7f:ff:fa";
/// How long a learned IPv6 router stays without a new advertisement.
const ROUTER_TIMEOUT_SECS: u32 = 7200;

/// Name of both nftables tables (families bridge and inet).
pub const TABLE: &str = "wanderlan-breakout";
/// Set to `1`, the daemon acts as if nftables had no bridge meta (the
/// integration tests: their kernels have it).
pub const NO_BRIDGE_META_ENV: &str = "WANDERLAND_NO_BRIDGE_META";

/// True if `error` (of `nft -f`) is that of a kernel without the bridge
/// meta of nftables.
pub fn lacks_bridge_meta(error: &str) -> bool {
    error.contains("Operation not supported")
        && (error.contains("ibrname") || error.contains("ibrpvid"))
}
/// Start of the comment of the tables; the hash of their rules follows.
const COMMENT_PREFIX: &str = "wanderlan breakout ";
/// Where the sysctls are.
pub const SYSCTL_ROOT: &str = "/proc/sys/net";
/// What wanderlan changed on interfaces that are not its own, to put back.
pub const RESTORE_FILE: &str = "/var/lib/wanderlan/breakout-sysctl";
/// The boot the restore file belongs to (after a reboot the kernel has its
/// own values again).
const BOOT_ID: &str = "/proc/sys/kernel/random/boot_id";

/// How the traffic of one family of a breakout leaves the box.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Egress {
    /// Like the box's own traffic: by the main routing table, which sends
    /// it out `dev` now (the default route).
    Main {
        /// The interface the default route leaves by.
        dev: String,
    },
    /// Out of `dev`, whatever the main table says: via `gateway` (the
    /// gateway of the default route of `dev`), or straight out of a
    /// point-to-point interface.
    Fixed {
        /// The interface.
        dev: String,
        /// The next hop; `None`: point to point.
        gateway: Option<IpAddr>,
    },
}

impl Egress {
    /// The interface it leaves by.
    pub fn dev(&self) -> &str {
        match self {
            Self::Main { dev } | Self::Fixed { dev, .. } => dev,
        }
    }
}

/// One VLAN of a segment with a local breakout.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct BreakoutSpec {
    /// The bridge of the segment.
    pub bridge: String,
    /// The VLAN (in the network).
    pub vid: u16,
    /// Its number in marks and tables ([`crate::breakout::id`]).
    pub id: u16,
    /// The router end (in the IP stack).
    pub router: String,
    /// The bridge port end.
    pub port: String,
    /// The MAC address of the router end.
    pub mac: [u8; 6],
    /// The trunk ports of the segment: only frames from them break out.
    pub trunks: Vec<String>,
    /// Those of them where the VLAN is the native one (untagged frames
    /// belong to it there).
    pub untagged: Vec<String>,
    /// Destinations that still go through the tunnel.
    pub except: BTreeSet<IpNet>,
    /// How IPv4 leaves, or why it does not break out.
    pub v4: Result<Egress, String>,
    /// How IPv6 leaves, or why it does not break out.
    pub v6: Result<Egress, String>,
    /// The sysctls it needs (path below [`SYSCTL_ROOT`] → value).
    pub sysctls: BTreeMap<String, String>,
    /// Its devices may open ports on the uplink: the box answers UPnP and
    /// NAT-PMP (see [`crate::upnp`]).
    pub upnp: bool,
    /// NAT-PMP too (with `upnp`): it trusts the source address of its
    /// requests, so it can be switched off on its own.
    pub natpmp: bool,
    /// The ports they opened (IPv4).
    pub mappings: Vec<crate::upnp::PortMapping>,
}

impl BreakoutSpec {
    /// The connection mark of its connections (and the number of its way
    /// back).
    pub fn mark(&self) -> u32 {
        MARK_BASE | u32::from(self.id)
    }

    /// The connection mark of the connections of its port mappings.
    pub fn upnp_mark(&self) -> u32 {
        crate::upnp::UPNP_MARK_BASE | u32::from(self.id)
    }

    /// The uplink of its UPnP: the one IPv4 leaves by, where it has UPnP.
    pub fn upnp_uplink(&self) -> Option<&str> {
        self.v4.as_ref().ok().filter(|_| self.upnp).map(Egress::dev)
    }

    /// True if it answers NAT-PMP (with UPnP, unless switched off).
    pub fn natpmp_on(&self) -> bool {
        self.upnp_uplink().is_some() && self.natpmp
    }

    /// True if at least one family breaks out.
    pub fn active(&self) -> bool {
        self.v4.is_ok() || self.v6.is_ok()
    }
}

/// A routing rule of the breakout (priority [`crate::breakout::RULE_PRIORITY`]).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RuleSpec {
    /// IPv6 instead of IPv4.
    pub v6: bool,
    /// Packets with this mark (the answers of a breakout).
    pub fwmark: Option<u32>,
    /// Packets from this interface (a router with a fixed uplink).
    pub iif: Option<String>,
    /// The table they are looked up in.
    pub table: u32,
}

/// A default route of the breakout.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RouteSpec {
    /// IPv6 instead of IPv4.
    pub v6: bool,
    /// The table.
    pub table: u32,
    /// The interface.
    pub dev: String,
    /// The next hop; `None`: straight out of `dev`.
    pub gateway: Option<IpAddr>,
}

/// The static forwarding entry of a router's MAC address on its port.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct StaticFdb {
    /// The bridge port.
    pub port: String,
    /// The MAC address of the router.
    pub mac: [u8; 6],
    /// The VLAN.
    pub vid: u16,
}

/// A sysctl wanderlan changed: what it was and what wanderlan set.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Changed {
    /// The value before.
    pub original: String,
    /// The value wanderlan wrote.
    pub set: String,
    /// For IPv4 forwarding of an interface: whether forwarding was on for
    /// the whole box then (`ip_forward`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub global: Option<String>,
}

/// Everything of the breakouts besides their veth pairs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BreakoutState {
    /// The hash of the nftables tables; `None` without them.
    pub nft: Option<String>,
    /// The hash of the table of the port mappings ([`UPNP_TABLE`]); `None`
    /// without it.
    pub upnp: Option<String>,
    /// The routing rules.
    pub rules: BTreeSet<RuleSpec>,
    /// The routes.
    pub routes: BTreeSet<RouteSpec>,
    /// The routers with their address.
    pub addresses: BTreeSet<String>,
    /// The static forwarding entries.
    pub fdb: BTreeSet<StaticFdb>,
    /// The values of the sysctls asked for.
    pub sysctls: BTreeMap<String, String>,
    /// What wanderlan changed outside its own interfaces, to put back.
    pub changed: BTreeMap<String, Changed>,
}

impl BreakoutState {
    /// True if nothing of the breakout is left outside its own interfaces.
    pub fn is_empty(&self) -> bool {
        self.nft.is_none()
            && self.upnp.is_none()
            && self.rules.is_empty()
            && self.routes.is_empty()
            && self.changed.is_empty()
    }

    /// True if `self` (observed) is what `want` asks for: the same rules,
    /// and nothing changed that `want` no longer needs.
    pub fn satisfies(&self, want: &Self) -> bool {
        self.nft == want.nft
            && self.upnp == want.upnp
            && self.rules == want.rules
            && self.routes == want.routes
            && self.addresses == want.addresses
            && self.fdb == want.fdb
            && want
                .sysctls
                .iter()
                .all(|(path, value)| self.sysctls.get(path) == Some(value))
            && self
                .changed
                .keys()
                .all(|path| want.sysctls.contains_key(path))
    }
}

/// What the system should hold for `specs` (the breakouts whose veth pairs
/// are in place), with or without the bridge meta of nftables.
pub fn wanted(specs: &[BreakoutSpec], bridge_meta: bool) -> BreakoutState {
    let upnp = upnp_body(specs);
    let mut state = BreakoutState {
        nft: (!specs.is_empty()).then(|| nft_hash(&nft_body(specs, bridge_meta))),
        upnp: (!upnp.is_empty()).then(|| nft_hash(&upnp)),
        ..BreakoutState::default()
    };
    for spec in specs {
        state.addresses.insert(spec.router.clone());
        state.fdb.insert(StaticFdb {
            port: spec.port.clone(),
            mac: spec.mac,
            vid: spec.vid,
        });
        state.sysctls.extend(spec.sysctls.clone());
        for (v6, egress) in [(false, &spec.v4), (true, &spec.v6)] {
            let Ok(egress) = egress else { continue };
            let back = BACK_TABLE_BASE | u32::from(spec.id);
            // The answers come in from the uplink; the box's own messages
            // about them (ICMP errors) from itself. Packets with the mark
            // from elsewhere (a tool that copies conntrack marks to all
            // packets) keep their way.
            for iif in [egress.dev(), "lo"] {
                state.rules.insert(RuleSpec {
                    v6,
                    fwmark: Some(spec.mark()),
                    iif: Some(iif.to_string()),
                    table: back,
                });
            }
            state.routes.insert(RouteSpec {
                v6,
                table: back,
                dev: spec.router.clone(),
                gateway: None,
            });
            if let Egress::Fixed { dev, gateway } = egress {
                let out = OUT_TABLE_BASE | u32::from(spec.id);
                state.rules.insert(RuleSpec {
                    v6,
                    fwmark: None,
                    iif: Some(spec.router.clone()),
                    table: out,
                });
                state.routes.insert(RouteSpec {
                    v6,
                    table: out,
                    dev: dev.clone(),
                    gateway: *gateway,
                });
            }
        }
    }
    state
}

/// A set of interface names in nft syntax.
fn names<'a>(names: impl IntoIterator<Item = &'a str>) -> String {
    let unique: BTreeSet<&str> = names.into_iter().collect();
    let quoted: Vec<String> = unique.iter().map(|n| format!("\"{n}\"")).collect();
    quoted.join(", ")
}

/// The destinations of a breakout that go through the tunnel, per family.
fn keep(spec: &BreakoutSpec) -> (Vec<String>, Vec<String>) {
    let mut v4: Vec<String> = not_public_v4().iter().map(ToString::to_string).collect();
    let mut v6: Vec<String> = not_public_v6().iter().map(ToString::to_string).collect();
    for net in &spec.except {
        match net {
            IpNet::V4(n) => v4.push(n.to_string()),
            IpNet::V6(n) => v6.push(n.to_string()),
        }
    }
    (v4, v6)
}

/// The rules of both tables, without their comment. Without `bridge_meta`
/// the segment and the VLAN of a frame come from its port: the trunk ports
/// of the segment, and those where the VLAN is the native one for untagged
/// frames (a tunnel carries every VLAN tagged). The routers are then learned
/// from the VLAN on every port: one of the same VLAN of another segment
/// only counts for a frame from this trunk addressed to it.
fn nft_body(specs: &[BreakoutSpec], bridge_meta: bool) -> String {
    let mut out = String::new();
    let trunks = names(
        specs
            .iter()
            .flat_map(|s| s.trunks.iter().map(String::as_str)),
    );
    let ports = names(specs.iter().map(|s| s.port.as_str()));
    let routers = names(specs.iter().map(|s| s.router.as_str()));
    let portmacs: Vec<String> = specs
        .iter()
        .map(|s| format!("\"{}\" . {}", s.port, mac_text(&s.mac)))
        .collect();
    let routermacs: Vec<String> = specs.iter().map(|s| mac_text(&s.mac)).collect();

    // The bridge: which frames go to a router, and that nothing of a
    // router reaches a tunnel (or a router anything but its own frames).
    let _ = writeln!(out, "table bridge {TABLE} {{");
    let _ = writeln!(out, "  comment \"@COMMENT@\"");
    if !trunks.is_empty() {
        let _ = writeln!(
            out,
            "  set trunks {{ type ifname; elements = {{ {trunks} }} }}"
        );
    } else {
        let _ = writeln!(out, "  set trunks {{ type ifname; }}");
    }
    let _ = writeln!(
        out,
        "  set ports {{ type ifname; elements = {{ {ports} }} }}"
    );
    let _ = writeln!(
        out,
        "  set portmacs {{ type ifname . ether_addr; elements = {{ {} }} }}",
        portmacs.join(", ")
    );
    let _ = writeln!(
        out,
        "  set routermacs {{ type ether_addr; elements = {{ {} }} }}",
        routermacs.join(", ")
    );
    for spec in specs {
        let (v4, v6) = keep(spec);
        let _ = writeln!(
            out,
            "  set keep4_{} {{ type ipv4_addr; flags interval; auto-merge; elements = {{ {} }} }}",
            spec.id,
            v4.join(", ")
        );
        let _ = writeln!(
            out,
            "  set keep6_{} {{ type ipv6_addr; flags interval; auto-merge; elements = {{ {} }} }}",
            spec.id,
            v6.join(", ")
        );
        // The routers of the VLAN (IPv6): learned from their router
        // advertisements and their neighbour advertisements with the
        // router flag.
        let _ = writeln!(
            out,
            "  set gw6_{} {{ type ether_addr; size 64; flags dynamic,timeout; timeout {}s; }}",
            spec.id, ROUTER_TIMEOUT_SECS
        );
    }
    // Before the VLAN of an untagged frame is known (its port's PVID) and
    // before the forwarding lookup.
    out.push_str("  chain prerouting {\n");
    out.push_str("    type filter hook prerouting priority -200; policy accept;\n");
    // The frames of the VLAN of `spec` (tagged, untagged): on its bridge, or
    // (only for the jumps) from its trunk ports.
    let vlan = |spec: &BreakoutSpec, jump: bool| -> Vec<String> {
        if bridge_meta {
            return vec![
                format!("meta ibrname \"{}\" vlan id {}", spec.bridge, spec.vid),
                format!(
                    "meta ibrname \"{}\" ether type != 8021q meta ibrpvid {}",
                    spec.bridge, spec.vid
                ),
            ];
        }
        let mut out = vec![if jump {
            format!(
                "iifname {{ {} }} vlan id {}",
                names(spec.trunks.iter().map(String::as_str)),
                spec.vid
            )
        } else {
            format!("vlan id {}", spec.vid)
        }];
        if !spec.untagged.is_empty() {
            out.push(format!(
                "iifname {{ {} }} ether type != 8021q",
                names(spec.untagged.iter().map(String::as_str))
            ));
        }
        out
    };
    for spec in specs.iter().filter(|s| s.v6.is_ok()) {
        for this in vlan(spec, false) {
            let _ = writeln!(
                out,
                "    {this} icmpv6 type nd-router-advert add @gw6_{} {{ ether saddr }}",
                spec.id
            );
            let _ = writeln!(
                out,
                "    {this} icmpv6 type nd-neighbor-advert @th,32,1 1 add @gw6_{} {{ ether saddr }}",
                spec.id
            );
        }
    }
    out.push_str("    iifname != @trunks accept\n");
    out.push_str("    meta pkttype { broadcast, multicast } accept\n");
    for spec in specs.iter().filter(|s| s.active()) {
        for this in vlan(spec, true) {
            let _ = writeln!(out, "    {this} jump bo_{}", spec.id);
        }
    }
    out.push_str("  }\n");
    for spec in specs.iter().filter(|s| s.active()) {
        let _ = writeln!(out, "  chain bo_{} {{", spec.id);
        let mac = mac_text(&spec.mac);
        // Its own gateway (UPnP at the router address, NAT-PMP at the
        // gateway address of the device): to the router too.
        if spec.upnp_uplink().is_some() {
            let _ = writeln!(
                out,
                "    meta protocol ip ip daddr {} tcp dport {} ether daddr set {mac} accept",
                crate::breakout::ROUTER_ADDRESS,
                crate::upnp::IGD_PORT
            );
            if spec.natpmp {
                let _ = writeln!(
                    out,
                    "    meta protocol ip udp dport {} ether daddr set {mac} accept",
                    crate::upnp::NATPMP_PORT
                );
            }
        }
        if spec.v4.is_ok() {
            let _ = writeln!(
                out,
                "    meta protocol ip ip daddr != @keep4_{} ether daddr set {mac} accept",
                spec.id
            );
        }
        // IPv6 only what goes to a router (not to another device of the
        // VLAN with a global address).
        if spec.v6.is_ok() {
            let _ = writeln!(
                out,
                "    meta protocol ip6 ether daddr @gw6_{id} ip6 daddr != @keep6_{id} ether daddr set {mac} accept",
                id = spec.id
            );
        }
        out.push_str("  }\n");
    }
    out.push_str("  chain forward {\n");
    out.push_str("    type filter hook forward priority 0; policy accept;\n");
    // A frame for a router goes to its port and nowhere else: also while
    // the port is gone and a rewrite is still in place (it would flood the
    // tunnels).
    out.push_str("    ether daddr @routermacs oifname != @ports drop\n");
    // A VLAN with UPnP of its own: the SSDP of the gateway of the network
    // (through the tunnels) does not reach its devices, nor theirs it.
    for spec in specs.iter().filter(|s| s.upnp_uplink().is_some()) {
        let trunks = names(spec.trunks.iter().map(String::as_str));
        let _ = writeln!(
            out,
            "    iifname {{ {trunks} }} vlan id {} udp dport {} oifname != @trunks oifname != @ports drop",
            spec.vid,
            crate::upnp::SSDP_PORT
        );
        let _ = writeln!(
            out,
            "    oifname {{ {trunks} }} vlan id {} udp sport {} iifname != @trunks iifname != @ports drop",
            spec.vid,
            crate::upnp::SSDP_PORT
        );
    }
    out.push_str("    iifname @ports jump from_port\n");
    out.push_str("    oifname @ports jump to_port\n");
    out.push_str("  }\n");
    // What a router sends goes to the trunk only: its answers, ARP and
    // neighbour discovery; never into a tunnel.
    out.push_str("  chain from_port {\n");
    out.push_str("    oifname != @trunks drop\n");
    // The announcements of its own gateway (SSDP).
    for spec in specs.iter().filter(|s| s.upnp_uplink().is_some()) {
        let _ = writeln!(
            out,
            "    iifname \"{}\" ether daddr {SSDP_MAC} udp sport {} accept",
            spec.port,
            crate::upnp::SSDP_PORT
        );
    }
    out.push_str("    meta pkttype broadcast meta protocol != arp drop\n");
    out.push_str("    meta pkttype multicast meta l4proto != 58 drop\n");
    out.push_str(
        "    meta pkttype multicast icmpv6 type != { nd-neighbor-solicit, nd-neighbor-advert } drop\n",
    );
    out.push_str("  }\n");
    // A router gets only the frames for it, from the trunk.
    out.push_str("  chain to_port {\n");
    out.push_str("    iifname != @trunks drop\n");
    // The searches for its own gateway (SSDP).
    for spec in specs.iter().filter(|s| s.upnp_uplink().is_some()) {
        let _ = writeln!(
            out,
            "    oifname \"{}\" ether daddr {SSDP_MAC} udp dport {} accept",
            spec.port,
            crate::upnp::SSDP_PORT
        );
    }
    out.push_str("    oifname . ether daddr != @portmacs drop\n");
    out.push_str("  }\n");
    out.push_str("}\n");

    // The IP stack: marks for the way back, MSS, masquerade.
    let _ = writeln!(out, "table inet {TABLE} {{");
    let _ = writeln!(out, "  comment \"@COMMENT@\"");
    let _ = writeln!(
        out,
        "  set routers {{ type ifname; elements = {{ {routers} }} }}"
    );
    for spec in specs {
        let (v4, v6) = keep(spec);
        let _ = writeln!(
            out,
            "  set keep4_{} {{ type ipv4_addr; flags interval; auto-merge; elements = {{ {} }} }}",
            spec.id,
            v4.join(", ")
        );
        let _ = writeln!(
            out,
            "  set keep6_{} {{ type ipv6_addr; flags interval; auto-merge; elements = {{ {} }} }}",
            spec.id,
            v6.join(", ")
        );
    }
    out.push_str("  chain prerouting {\n");
    out.push_str("    type filter hook prerouting priority mangle; policy accept;\n");
    for spec in specs {
        let _ = writeln!(
            out,
            "    iifname \"{}\" ct state new ct mark set 0x{:08x}",
            spec.router,
            spec.mark()
        );
    }
    let _ = writeln!(
        out,
        "    ct direction reply ct mark and 0x{MARK_MASK:08x} == 0x{MARK_BASE:08x} meta mark set ct mark"
    );
    out.push_str("  }\n");
    out.push_str("  chain forward {\n");
    out.push_str("    type filter hook forward priority filter; policy accept;\n");
    out.push_str("    iifname @routers oifname @routers drop\n");
    // Only to the public destinations: a device of the VLAN never reaches
    // the networks of the box this way.
    for spec in specs {
        let _ = writeln!(
            out,
            "    iifname \"{}\" ip daddr @keep4_{} drop",
            spec.router, spec.id
        );
        let _ = writeln!(
            out,
            "    iifname \"{}\" ip6 daddr @keep6_{} drop",
            spec.router, spec.id
        );
    }
    // Only out of its uplink (not into other networks of the box).
    for spec in specs {
        for (family, egress) in [("ipv4", &spec.v4), ("ipv6", &spec.v6)] {
            if let Ok(egress) = egress {
                let _ = writeln!(
                    out,
                    "    iifname \"{}\" meta nfproto {family} oifname != \"{}\" drop",
                    spec.router,
                    egress.dev()
                );
            }
        }
    }
    out.push_str("    iifname @routers tcp flags syn tcp option maxseg size set rt mtu\n");
    out.push_str("    oifname @routers tcp flags syn tcp option maxseg size set rt mtu\n");
    out.push_str("  }\n");
    // What the box itself says about a breakout packet (an ICMP error,
    // e.g. "packet too big") takes the way back to the device too.
    out.push_str("  chain output {\n");
    out.push_str("    type route hook output priority mangle; policy accept;\n");
    let _ = writeln!(
        out,
        "    ct state related ct mark and 0x{MARK_MASK:08x} == 0x{MARK_BASE:08x} meta mark set ct mark"
    );
    out.push_str("  }\n");
    // The box itself is not reachable from the VLAN (only its neighbour
    // discovery answers).
    out.push_str("  chain input {\n");
    out.push_str("    type filter hook input priority filter; policy accept;\n");
    out.push_str(
        "    iifname @routers icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept\n",
    );
    // Its own gateway, where the VLAN has UPnP.
    for spec in specs.iter().filter(|s| s.upnp_uplink().is_some()) {
        let _ = writeln!(
            out,
            "    iifname \"{}\" tcp dport {} accept",
            spec.router,
            crate::upnp::IGD_PORT
        );
        if spec.natpmp {
            let _ = writeln!(
                out,
                "    iifname \"{}\" udp dport {{ {}, {} }} accept",
                spec.router,
                crate::upnp::SSDP_PORT,
                crate::upnp::NATPMP_PORT
            );
        } else {
            let _ = writeln!(
                out,
                "    iifname \"{}\" udp dport {} accept",
                spec.router,
                crate::upnp::SSDP_PORT
            );
        }
    }
    out.push_str("    iifname @routers drop\n");
    out.push_str("  }\n");
    // NAT-PMP to the gateway address of a device to the box itself (the
    // port mappings are in a table of their own, see [`upnp_body`]).
    if specs.iter().any(BreakoutSpec::natpmp_on) {
        out.push_str("  chain prerouting_nat {\n");
        out.push_str("    type nat hook prerouting priority dstnat; policy accept;\n");
        for spec in specs.iter().filter(|s| s.natpmp_on()) {
            let _ = writeln!(
                out,
                "    iifname \"{}\" udp dport {} dnat ip to {}",
                spec.router,
                crate::upnp::NATPMP_PORT,
                crate::breakout::ROUTER_ADDRESS
            );
        }
        out.push_str("  }\n");
    }
    out.push_str("  chain postrouting {\n");
    out.push_str("    type nat hook postrouting priority srcnat; policy accept;\n");
    let _ = writeln!(
        out,
        "    ct mark and 0x{MARK_MASK:08x} == 0x{MARK_BASE:08x} oifname != @routers masquerade"
    );
    out.push_str("  }\n");
    out.push_str("}\n");
    out
}

/// Name of the table of the port mappings (family inet): a table of its
/// own, so that a mapping that comes or goes does not rewrite the tables
/// of the breakout (their learned IPv6 routers would go with them).
pub const UPNP_TABLE: &str = "wanderlan-upnp";
/// Start of the comment of that table; the hash of its rules follows.
const UPNP_COMMENT_PREFIX: &str = "wanderlan upnp ";

/// The rules of the port mappings (empty without any): connections to the
/// box itself on a mapped port of the uplink get a mark of their own and
/// the way to the router of their breakout, and go to their device.
fn upnp_body(specs: &[BreakoutSpec]) -> String {
    let with: Vec<(&BreakoutSpec, &str)> = specs
        .iter()
        .filter(|s| !s.mappings.is_empty())
        .filter_map(|s| s.upnp_uplink().map(|dev| (s, dev)))
        .collect();
    if with.is_empty() {
        return String::new();
    }
    let mut out = String::new();
    let _ = writeln!(out, "table inet {UPNP_TABLE} {{");
    let _ = writeln!(out, "  comment \"@COMMENT@\"");
    out.push_str("  chain mapped_mark {\n");
    out.push_str("    type filter hook prerouting priority mangle; policy accept;\n");
    for (spec, dev) in &with {
        for m in &spec.mappings {
            let _ = writeln!(
                out,
                "    iifname \"{dev}\" fib daddr type local {} dport {} ct state new ct mark set 0x{:08x}",
                m.proto.lower(),
                m.external,
                spec.upnp_mark()
            );
        }
        let _ = writeln!(
            out,
            "    ct direction original ct mark 0x{:08x} meta mark set 0x{:08x}",
            spec.upnp_mark(),
            spec.mark()
        );
    }
    out.push_str("  }\n");
    out.push_str("  chain mapped_nat {\n");
    out.push_str("    type nat hook prerouting priority dstnat; policy accept;\n");
    for (spec, dev) in &with {
        for m in &spec.mappings {
            let _ = writeln!(
                out,
                "    iifname \"{dev}\" fib daddr type local {} dport {} dnat ip to {}:{}",
                m.proto.lower(),
                m.external,
                m.client,
                m.port
            );
        }
    }
    out.push_str("  }\n");
    out.push_str("}\n");
    out
}

/// The `nft -f` script that replaces the table of the port mappings by
/// that of `specs` (or removes it, without mappings).
pub fn upnp_script(specs: &[BreakoutSpec]) -> String {
    let body = upnp_body(specs);
    let mut out = delete_upnp_script();
    if !body.is_empty() {
        let comment = format!("{UPNP_COMMENT_PREFIX}{}", nft_hash(&body));
        out.push_str(&body.replace("@COMMENT@", &comment));
    }
    out
}

/// Removes the table of the port mappings (also when there is none).
pub fn delete_upnp_script() -> String {
    format!("table inet {UPNP_TABLE}\ndelete table inet {UPNP_TABLE}\n")
}

/// The hash of the table of the port mappings in the output of `nft -j
/// list tables`, if it is there.
pub fn parse_upnp_table(json: &str) -> Option<String> {
    let value: serde_json::Value = serde_json::from_str(json).ok()?;
    value
        .get("nftables")?
        .as_array()?
        .iter()
        .find_map(|object| {
            let table = object.get("table")?;
            (table.get("name").and_then(|n| n.as_str()) == Some(UPNP_TABLE)).then(|| {
                table
                    .get("comment")
                    .and_then(|c| c.as_str())
                    .and_then(|c| c.strip_prefix(UPNP_COMMENT_PREFIX))
                    .unwrap_or("?")
                    .to_string()
            })
        })
}

/// The base chains of other tables on the forward hook that drop what they
/// do not accept (Docker, ufw): a packet must pass all of them, so the
/// breakout's forwarding does not work through them. From `nft -j list
/// chains`.
pub fn forward_drops(json: &str) -> Vec<String> {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(json) else {
        return Vec::new();
    };
    value
        .get("nftables")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|item| item.get("chain"))
        .filter(|c| {
            c.get("hook").and_then(serde_json::Value::as_str) == Some("forward")
                && c.get("policy").and_then(serde_json::Value::as_str) == Some("drop")
                && c.get("table").and_then(serde_json::Value::as_str) != Some(TABLE)
        })
        .map(|c| {
            let text = |k: &str| c.get(k).and_then(serde_json::Value::as_str).unwrap_or("?");
            format!(
                "table {} {} chain {}",
                text("family"),
                text("table"),
                text("name")
            )
        })
        .collect()
}

/// Reads [`forward_drops`] from the system.
pub async fn read_forward_drops() -> Vec<String> {
    match nftables::helper::get_current_ruleset_raw_async(
        nftables::helper::DEFAULT_NFT,
        ["list", "chains"],
    )
    .await
    {
        Ok(json) => forward_drops(&json),
        Err(_) => Vec::new(),
    }
}

/// The hash of the rules (16 hex digits).
fn nft_hash(body: &str) -> String {
    let digest = Sha256::digest(body.as_bytes());
    digest.iter().take(8).map(|b| format!("{b:02x}")).collect()
}

/// The `nft -f` script that replaces both tables by those of `specs`.
pub fn nft_script(specs: &[BreakoutSpec], bridge_meta: bool) -> String {
    let body = nft_body(specs, bridge_meta);
    let comment = format!("{COMMENT_PREFIX}{}", nft_hash(&body));
    let mut out = delete_script();
    out.push_str(&body.replace("@COMMENT@", &comment));
    out
}

/// The script that removes both tables (whether they exist or not).
pub fn delete_script() -> String {
    format!(
        "table bridge {TABLE}\ndelete table bridge {TABLE}\ntable inet {TABLE}\ndelete table inet {TABLE}\n"
    )
}

/// The hash of the tables from `nft -j list tables`: `None` without them,
/// `"?"` if they do not belong together.
pub fn parse_tables(json: &str) -> Option<String> {
    let value: serde_json::Value = serde_json::from_str(json).ok()?;
    let mut found: BTreeMap<String, String> = BTreeMap::new();
    for object in value.get("nftables")?.as_array()? {
        let Some(table) = object.get("table") else {
            continue;
        };
        if table.get("name").and_then(|n| n.as_str()) != Some(TABLE) {
            continue;
        }
        let family = table
            .get("family")
            .and_then(|f| f.as_str())
            .unwrap_or_default()
            .to_string();
        let hash = table
            .get("comment")
            .and_then(|c| c.as_str())
            .and_then(|c| c.strip_prefix(COMMENT_PREFIX))
            .unwrap_or("?")
            .to_string();
        found.insert(family, hash);
    }
    if found.is_empty() {
        return None;
    }
    match (found.get("bridge"), found.get("inet")) {
        (Some(a), Some(b)) if a == b => Some(a.clone()),
        _ => Some("?".into()),
    }
}

/// The interfaces the uplinks can be: what the box knows about each.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Uplinks {
    /// Every interface by name.
    pub by_name: BTreeMap<String, Uplink>,
    /// The interface of the default route for IPv4 (as the kernel routes a
    /// public address), if there is one.
    pub auto4: Option<String>,
    /// The same for IPv6.
    pub auto6: Option<String>,
}

/// One interface as an uplink.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Uplink {
    /// Operationally up.
    pub up: bool,
    /// A point-to-point interface (WireGuard, PPP, ...): routes need no
    /// gateway.
    pub pointopoint: bool,
    /// Its IPv4 addresses.
    pub v4: Vec<Ipv4Addr>,
    /// Its global IPv6 addresses.
    pub v6: Vec<Ipv6Addr>,
    /// Its default route in the main table (the one with the smallest
    /// metric): `Some(None)` without a gateway.
    pub default4: Option<Option<Ipv4Addr>>,
    /// The same for IPv6.
    pub default6: Option<Option<Ipv6Addr>>,
}

/// The kernel parts of the breakout.
pub trait BreakoutOps: Send + Sync {
    /// The interfaces with their addresses and default routes.
    fn uplinks(&self) -> impl Future<Output = SysResult<Uplinks>> + Send;

    /// What is in place, with the values of the sysctls `sysctls`.
    fn breakout_state(
        &self,
        sysctls: &[String],
    ) -> impl Future<Output = SysResult<BreakoutState>> + Send;

    /// Puts everything of `specs` in place (their veth pairs exist and are
    /// attached) and removes the rest: sysctls first, the nftables tables
    /// last (frames only go to routers that can take them).
    fn set_breakout(&self, specs: &[BreakoutSpec]) -> impl Future<Output = SysResult<()>> + Send;

    /// Removes everything of the breakouts (but their veth pairs) and puts
    /// the sysctls back.
    fn delete_breakout(&self) -> impl Future<Output = SysResult<()>> + Send;

    /// False once nftables turned out to have no bridge meta (the tables
    /// then name the trunk ports).
    fn bridge_meta(&self) -> bool {
        true
    }
}

/// The sysctls under a root (normally [`SYSCTL_ROOT`]) and the record of
/// what was changed.
#[derive(Debug, Clone)]
pub struct Sysctls {
    root: PathBuf,
    record: PathBuf,
    boot_id: PathBuf,
}

impl Default for Sysctls {
    fn default() -> Self {
        Self::new(SYSCTL_ROOT, RESTORE_FILE, BOOT_ID)
    }
}

/// The record of changed sysctls.
#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
struct Record {
    boot_id: String,
    changed: BTreeMap<String, Changed>,
}

impl Sysctls {
    /// Sysctls below `root`, recorded in `record`.
    pub fn new(
        root: impl Into<PathBuf>,
        record: impl Into<PathBuf>,
        boot_id: impl Into<PathBuf>,
    ) -> Self {
        Self {
            root: root.into(),
            record: record.into(),
            boot_id: boot_id.into(),
        }
    }

    fn path(&self, path: &str) -> PathBuf {
        self.root.join(path)
    }

    /// The value of a sysctl (`ipv4/conf/ens18/forwarding`), if it exists.
    pub fn read(&self, path: &str) -> Option<String> {
        std::fs::read_to_string(self.path(path))
            .ok()
            .map(|v| v.trim().to_string())
    }

    /// True if the sysctls can be written (not in a container or a unit
    /// that makes them read-only).
    pub fn writable(&self) -> bool {
        std::fs::OpenOptions::new()
            .write(true)
            .open(self.path("ipv4/conf/all/forwarding"))
            .is_ok()
    }

    fn write(&self, path: &str, value: &str) -> SysResult<()> {
        std::fs::write(self.path(path), value).map_err(|e| {
            SysError::new(
                format!("set sysctl net.{} = {value}", path.replace('/', ".")),
                e,
            )
        })
    }

    fn boot(&self) -> String {
        std::fs::read_to_string(&self.boot_id)
            .map(|b| b.trim().to_string())
            .unwrap_or_default()
    }

    fn load(&self) -> Record {
        let boot = self.boot();
        std::fs::read_to_string(&self.record)
            .ok()
            .and_then(|text| serde_json::from_str::<Record>(&text).ok())
            // From another boot: the kernel has its own values again.
            .filter(|r| r.boot_id == boot)
            .unwrap_or(Record {
                boot_id: boot,
                changed: BTreeMap::new(),
            })
    }

    fn save(&self, record: &Record) -> SysResult<()> {
        if record.changed.is_empty() {
            return match std::fs::remove_file(&self.record) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(SysError::new(
                    format!("remove {}", self.record.display()),
                    e,
                )),
                _ => Ok(()),
            };
        }
        let text = serde_json::to_string_pretty(record)
            .map_err(|e| SysError::new("write the changed sysctls", e))?;
        let tmp = self.record.with_extension("new");
        std::fs::write(&tmp, text)
            .and_then(|()| std::fs::rename(&tmp, &self.record))
            .map_err(|e| SysError::new(format!("write {}", self.record.display()), e))
    }

    /// What wanderlan changed (and has not put back yet).
    pub fn changed(&self) -> BTreeMap<String, Changed> {
        self.load().changed
    }

    /// Sets `wanted` and puts back what was changed and is no longer
    /// wanted. Sysctls of wanderlan's own interfaces are not recorded (they
    /// go with the interface).
    pub fn apply(&self, wanted: &BTreeMap<String, String>) -> SysResult<()> {
        let mut record = self.load();
        let gone: Vec<String> = record
            .changed
            .keys()
            .filter(|p| !wanted.contains_key(*p))
            .cloned()
            .collect();
        for path in gone {
            if let Some(changed) = record.changed.remove(&path) {
                self.put_back(&path, &changed);
            }
        }
        self.save(&record)?;
        // `accept_ra` first: IPv6 forwarding on drops the default routes
        // learned from router advertisements where they do not count with
        // forwarding (accept_ra 2).
        let ra_first = wanted
            .iter()
            .filter(|(p, _)| p.ends_with("/accept_ra"))
            .chain(wanted.iter().filter(|(p, _)| !p.ends_with("/accept_ra")));
        for (path, value) in ra_first {
            let current = self.read(path);
            if current.as_deref() == Some(value.as_str()) {
                continue;
            }
            if !own_interface(path) && !record.changed.contains_key(path) {
                record.changed.insert(
                    path.clone(),
                    Changed {
                        original: current.unwrap_or_default(),
                        set: value.clone(),
                        global: is_v4_forwarding(path)
                            .then(|| self.read(IP_FORWARD))
                            .flatten(),
                    },
                );
                // Written down before it is changed.
                self.save(&record)?;
            }
            self.write(path, value)?;
        }
        Ok(())
    }

    /// Puts back everything that was changed.
    pub fn restore(&self) -> SysResult<()> {
        let record = self.load();
        for (path, changed) in &record.changed {
            self.put_back(path, changed);
        }
        self.save(&Record::default())
    }

    /// A value goes back only if it is still the one wanderlan set (and the
    /// interface is still there).
    fn put_back(&self, path: &str, changed: &Changed) {
        // IPv4 forwarding switched on for the whole box since (by another
        // tool, e.g. Docker; wanderlan never does): its forwarding per
        // interface stays.
        let switched_on = is_v4_forwarding(path)
            && changed.global.as_deref() == Some("0")
            && self.read(IP_FORWARD).as_deref() == Some("1");
        if switched_on {
            return;
        }
        if self.read(path).as_deref() == Some(changed.set.as_str())
            && let Err(e) = self.write(path, &changed.original)
        {
            tracing::warn!("{e}");
        }
    }
}

/// IPv4 forwarding of the whole box.
const IP_FORWARD: &str = "ipv4/ip_forward";

/// True for IPv4 forwarding of one interface.
fn is_v4_forwarding(path: &str) -> bool {
    path.starts_with("ipv4/conf/") && path.ends_with("/forwarding")
}

/// True for the sysctls of the breakout's own interfaces.
fn own_interface(path: &str) -> bool {
    path.split('/')
        .nth(2)
        .is_some_and(crate::breakout::is_breakout_name)
}

/// The sysctl path of a key of interface `dev`.
pub fn conf(v6: bool, dev: &str, key: &str) -> String {
    format!("{}/conf/{dev}/{key}", if v6 { "ipv6" } else { "ipv4" })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(id: u16) -> BreakoutSpec {
        BreakoutSpec {
            bridge: "br0".into(),
            vid: id,
            id,
            router: format!("wlbo{id}"),
            port: format!("wlbp{id}"),
            mac: crate::breakout::mac(0, id),
            trunks: vec!["ens19".into()],
            untagged: Vec::new(),
            except: ["203.0.113.0/24".parse().unwrap()].into(),
            v4: Ok(Egress::Main {
                dev: "ens18".into(),
            }),
            v6: Err("no IPv6 default route".into()),
            sysctls: [(conf(false, "ens18", "forwarding"), "1".to_string())].into(),
            upnp: false,
            natpmp: true,
            mappings: Vec::new(),
        }
    }

    #[test]
    fn the_script_diverts_only_active_families_and_carries_its_hash() {
        let script = nft_script(&[spec(10)], true);
        assert!(script.starts_with(&delete_script()));
        assert!(script.contains("meta ibrname \"br0\" vlan id 10 jump bo_10"));
        assert!(script.contains("ip daddr != @keep4_10 ether daddr set 02:77:6c:00:00:0a"));
        assert!(!script.contains("ip6 daddr != @keep6_10 ether daddr set"));
        assert!(script.contains("203.0.113.0/24"));
        assert!(script.contains("ct mark set 0x5742000a"));
        let hash = nft_hash(&nft_body(&[spec(10)], true));
        assert!(script.contains(&format!("comment \"wanderlan breakout {hash}\"")));
        // Another exception: other rules.
        let mut other = spec(10);
        other.except.clear();
        assert_ne!(nft_hash(&nft_body(&[other], true)), hash);
    }

    #[test]
    fn with_upnp_the_box_is_the_gateway_of_the_vlan() {
        use crate::upnp::{PortMapping, Proto, Via};
        let mut s = spec(10);
        let plain = nft_body(std::slice::from_ref(&s), true);
        s.upnp = true;
        s.mappings = vec![PortMapping {
            proto: Proto::Tcp,
            external: 18080,
            client: "10.30.0.13".parse().unwrap(),
            port: 8080,
            description: "game".into(),
            expires: None,
            via: Via::Upnp,
        }];
        let body = nft_body(std::slice::from_ref(&s), true);
        let mac = "02:77:6c:00:00:0a";
        for needle in [
            // The gateway at the router address, NAT-PMP at the device's.
            format!("meta protocol ip ip daddr 192.0.0.8 tcp dport 2869 ether daddr set {mac} accept"),
            format!("meta protocol ip udp dport 5351 ether daddr set {mac} accept"),
            // SSDP to and from its own gateway, not that of the network.
            "oifname \"wlbp10\" ether daddr 01:00:5e:7f:ff:fa udp dport 1900 accept".to_string(),
            "iifname \"wlbp10\" ether daddr 01:00:5e:7f:ff:fa udp sport 1900 accept".to_string(),
            "iifname { \"ens19\" } vlan id 10 udp dport 1900 oifname != @trunks oifname != @ports drop".to_string(),
            // The box answers it.
            "iifname \"wlbo10\" tcp dport 2869 accept".to_string(),
            "iifname \"wlbo10\" udp dport { 1900, 5351 } accept".to_string(),
            "iifname \"wlbo10\" udp dport 5351 dnat ip to 192.0.0.8".to_string(),
        ] {
            assert!(body.contains(&needle), "{needle}\n{body}");
        }
        assert_ne!(nft_hash(&plain), nft_hash(&body));
        assert!(!plain.contains("1900") && !plain.contains("prerouting_nat"));
        // The mapping is in a table of its own (the breakout's stay as they
        // are): only to the box itself, to the device, by the way back to the
        // router.
        assert!(!body.contains("18080"), "{body}");
        let upnp = upnp_script(std::slice::from_ref(&s));
        assert!(upnp.starts_with(&delete_upnp_script()));
        for needle in [
            "iifname \"ens18\" fib daddr type local tcp dport 18080 ct state new ct mark set 0x5744000a",
            "ct direction original ct mark 0x5744000a meta mark set 0x5742000a",
            "iifname \"ens18\" fib daddr type local tcp dport 18080 dnat ip to 10.30.0.13:8080",
        ] {
            assert!(upnp.contains(needle), "{needle}\n{upnp}");
        }
        let with = wanted(std::slice::from_ref(&s), true);
        let hash = with.upnp.clone().expect("a table of the mappings");
        assert!(upnp.contains(&format!("comment \"wanderlan upnp {hash}\"")));
        // Another mapping: only that table changes.
        let mut more = s.clone();
        more.mappings[0].external = 18081;
        let after = wanted(std::slice::from_ref(&more), true);
        assert_eq!(after.nft, with.nft);
        assert_ne!(after.upnp, with.upnp);
        // NAT-PMP off: UPnP stays, NAT-PMP goes.
        s.natpmp = false;
        let body = nft_body(std::slice::from_ref(&s), true);
        assert!(
            body.contains("tcp dport 2869 accept") && !body.contains("5351"),
            "{body}"
        );
    }

    #[test]
    fn without_bridge_meta_the_rules_name_the_trunk_ports() {
        let mut s = spec(10);
        s.v6 = Ok(Egress::Main {
            dev: "ens18".into(),
        });
        let with = nft_body(std::slice::from_ref(&s), true);
        let without = nft_body(std::slice::from_ref(&s), false);
        assert!(
            !without.contains("ibrname") && !without.contains("ibrpvid"),
            "{without}"
        );
        assert!(
            without.contains("iifname { \"ens19\" } vlan id 10 jump bo_10"),
            "{without}"
        );
        // The routers of the VLAN from every port, no untagged rules
        // without a native trunk port.
        assert!(without.contains("    vlan id 10 icmpv6 type nd-router-advert add @gw6_10"));
        assert!(!without.contains("ether type != 8021q"), "{without}");
        assert_ne!(nft_hash(&with), nft_hash(&without));
        // The native VLAN of a trunk port: its untagged frames too.
        s.untagged = vec!["ens19".into()];
        let without = nft_body(&[s], false);
        assert!(
            without.contains("iifname { \"ens19\" } ether type != 8021q jump bo_10"),
            "{without}"
        );
        assert!(without.contains(
            "iifname { \"ens19\" } ether type != 8021q icmpv6 type nd-router-advert add @gw6_10"
        ));
        assert!(lacks_bridge_meta(
            "Error: Could not process rule: Operation not supported meta ibrname \"br0\" vlan id 11"
        ));
        assert!(!lacks_bridge_meta(
            "Error: Could not process rule: No such file or directory"
        ));
    }

    #[test]
    fn other_firewalls_that_drop_forwarded_packets_are_found() {
        let json = r#"{"nftables": [{"metainfo": {}},
            {"chain": {"family": "ip", "table": "filter", "name": "FORWARD", "hook": "forward", "policy": "drop"}},
            {"chain": {"family": "inet", "table": "wanderlan-breakout", "name": "forward", "hook": "forward", "policy": "drop"}},
            {"chain": {"family": "inet", "table": "x", "name": "fw", "hook": "forward", "policy": "accept"}}]}"#;
        assert_eq!(forward_drops(json), ["table ip filter chain FORWARD"]);
    }

    #[test]
    fn routers_are_guarded_ipv6_goes_by_the_learned_router_out_of_the_uplink() {
        let mut s = spec(10);
        s.v6 = Ok(Egress::Main {
            dev: "ens18".into(),
        });
        let script = nft_script(&[s], true);
        // Nothing for a router floods the tunnels (its port gone).
        assert!(script.contains("ether daddr @routermacs oifname != @ports drop"));
        // IPv6 only to a router of the VLAN, learned from its advertisements.
        assert!(script.contains("icmpv6 type nd-router-advert add @gw6_10 { ether saddr }"));
        assert!(script.contains("icmpv6 type nd-neighbor-advert @th,32,1 1 add @gw6_10"));
        assert!(script.contains("ether daddr @gw6_10 ip6 daddr != @keep6_10 ether daddr set"));
        // Only out of the uplink, ICMP errors back to the device.
        assert!(script.contains("iifname \"wlbo10\" meta nfproto ipv4 oifname != \"ens18\" drop"));
        assert!(script.contains("type route hook output priority mangle"));
    }

    #[test]
    fn the_wanted_state_has_a_way_back_per_family() {
        let mut s = spec(10);
        s.v6 = Ok(Egress::Fixed {
            dev: "wg0".into(),
            gateway: None,
        });
        let state = wanted(&[s], true);
        // Per family the way back from the uplink and from the box itself,
        // and the way out of wg0.
        assert_eq!(state.rules.len(), 5, "{:?}", state.rules);
        assert!(state.rules.contains(&RuleSpec {
            v6: true,
            fwmark: Some(MARK_BASE | 10),
            iif: Some("wg0".into()),
            table: BACK_TABLE_BASE | 10,
        }));
        assert!(state.rules.contains(&RuleSpec {
            v6: true,
            fwmark: None,
            iif: Some("wlbo10".into()),
            table: OUT_TABLE_BASE | 10,
        }));
        assert!(state.routes.contains(&RouteSpec {
            v6: true,
            table: OUT_TABLE_BASE | 10,
            dev: "wg0".into(),
            gateway: None,
        }));
        assert!(wanted(&[], true).is_empty());
    }

    #[test]
    fn the_tables_are_found_by_their_comment() {
        let json = r#"{"nftables": [{"metainfo": {}},
            {"table": {"family": "bridge", "name": "wanderlan-breakout", "comment": "wanderlan breakout abc"}},
            {"table": {"family": "inet", "name": "wanderlan-breakout", "comment": "wanderlan breakout abc"}}]}"#;
        assert_eq!(parse_tables(json).as_deref(), Some("abc"));
        let half = r#"{"nftables": [{"table": {"family": "inet", "name": "wanderlan-breakout"}}]}"#;
        assert_eq!(parse_tables(half).as_deref(), Some("?"));
        assert_eq!(parse_tables(r#"{"nftables": []}"#), None);
    }

    #[test]
    fn changed_sysctls_are_recorded_and_put_back() {
        let dir = std::env::temp_dir().join(format!("wl-sysctl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let root = dir.join("net");
        for p in ["ipv4/conf/ens18", "ipv4/conf/wlbo10", "ipv6/conf/all"] {
            std::fs::create_dir_all(root.join(p)).unwrap();
        }
        std::fs::write(root.join("ipv4/conf/ens18/forwarding"), "0\n").unwrap();
        std::fs::write(root.join("ipv4/conf/wlbo10/forwarding"), "0\n").unwrap();
        std::fs::write(root.join("ipv6/conf/all/forwarding"), "1\n").unwrap();
        std::fs::write(dir.join("boot"), "b1\n").unwrap();
        let sysctls = Sysctls::new(&root, dir.join("record"), dir.join("boot"));
        let wanted: BTreeMap<String, String> = [
            (conf(false, "ens18", "forwarding"), "1".to_string()),
            (conf(false, "wlbo10", "forwarding"), "1".to_string()),
            (conf(true, "all", "forwarding"), "1".to_string()),
        ]
        .into();
        sysctls.apply(&wanted).unwrap();
        assert_eq!(
            sysctls.read("ipv4/conf/ens18/forwarding").as_deref(),
            Some("1")
        );
        // Only what was changed outside its own interfaces is recorded.
        let changed = sysctls.changed();
        assert_eq!(
            changed.keys().collect::<Vec<_>>(),
            ["ipv4/conf/ens18/forwarding"]
        );
        // No longer wanted: put back.
        sysctls.apply(&BTreeMap::new()).unwrap();
        assert_eq!(
            sysctls.read("ipv4/conf/ens18/forwarding").as_deref(),
            Some("0")
        );
        assert!(!dir.join("record").exists());
        // Changed by someone else in between: left as it is.
        std::fs::write(root.join("ipv4/conf/ens18/rp_filter"), "1\n").unwrap();
        let strict: BTreeMap<String, String> =
            [(conf(false, "ens18", "rp_filter"), "2".to_string())].into();
        sysctls.apply(&strict).unwrap();
        std::fs::write(root.join("ipv4/conf/ens18/rp_filter"), "0\n").unwrap();
        sysctls.restore().unwrap();
        assert_eq!(
            sysctls.read("ipv4/conf/ens18/rp_filter").as_deref(),
            Some("0")
        );
        // After a reboot the record is void.
        sysctls.apply(&wanted).unwrap();
        assert!(!sysctls.changed().is_empty());
        std::fs::write(dir.join("boot"), "b2\n").unwrap();
        assert!(sysctls.changed().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
