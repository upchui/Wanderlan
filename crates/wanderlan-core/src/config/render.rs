//! Canonical TOML rendering of the configuration.
//!
//! `network.toml` has one form, canonical (the same network always gives the
//! same bytes): every site in a table named by its identity, with its name
//! inside, and every reference an identity (the name in a comment). Names
//! are for people: the daemon writes, sends and fingerprints only this
//! form; files written by hand may name sites by their names (and older
//! forms are read), they are written back in this form.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::time::Duration;

use sha2::{Digest, Sha256};

use super::box_interface::BoxInterfaces;
use super::guards::{
    AskPublicAddress, LoopLimit, LoopReturn, PathGuard, RelayFreshStart, RelayMacCheck, UserGuard,
};
use super::model::{
    Breakouts, ConntrackSkip, Fastpath, Forward, Fragments, Local, LocalVid, LossBudget, Network,
    RelayQueue, RpsMode, Shape, SitePorts, SplitSize, Storm, TcpCongestion, TunnelPin, TunnelVlans,
};
use super::spantree::SpanningTree;
use super::stop::FastStop;
use super::strict::{BreakoutKeep, OwnPace};
use crate::identity::SiteId;
use crate::times;

const NETWORK_HEADER: &str = "\
# wanderlan network configuration, shared by all sites.
# This file is kept identical on all sites by the wanderlan daemon.
# Change it with the `wanderlan` TUI or edit it and run `wanderlan apply`.
#
# [site.\"<identity>\"]: a site, `name` is what it is called (several sites
# may have the same name); every other site is referred to by its identity.
# `server` is the site it is a client of (none: a server); changes = who
# changes the tunnel to it (\"server\", \"client\" or \"both\");
# map = { <source VLAN> = <VLAN on its trunk, or \"native\"> };
# tunnel_vlans = { \"<other site>\" = <the most that tunnel carries> };
# encrypted = true: the tunnel of a client to its server runs through WireGuard;
# encrypted_tunnels = [\"<other server>\"]: so do these tunnels of a server.
# breakout = { <VLAN> = { uplink = <interface>, except = [<networks>], upnp = true,
# natpmp = false, check = \"firewall\" } }:
# at a client, the public destinations of the VLAN leave through its own uplink
# (check: the firewall of the server site decides on them too).
# forward = [{ vlan = <VLAN>, proto = \"tcp\", port = 443, to = \"<device>[:<port>]\" }]:
# at a client, ports of its own uplink lead to devices of its VLANs.
# By hand a site may be named by its name instead (`server = \"hq\"`, a new
# site as [site.hq]): the daemon writes it back with the identities.
";

const LOCAL_HEADER: &str = "\
# wanderlan site-local configuration (never synchronised).
";

fn quote(s: &str) -> String {
    toml::Value::String(s.to_string()).to_string()
}

fn duration(d: Duration) -> String {
    quote(&times::format_duration(d).to_string())
}

/// The site that holds what is said of the tunnel between the two sites
/// (its limit, its encryption) in its table: the client of the tunnel,
/// between two servers the one listed first, never a site that is not in
/// the list.
fn holder(network: &Network, sites: [SiteId; 2]) -> SiteId {
    let [a, b] = sites;
    let position = |id: SiteId| network.sites.iter().position(|s| s.id == id);
    let uplink = |id: SiteId| network.site(id).and_then(|s| s.uplink);
    if uplink(a) == Some(b) {
        a
    } else if uplink(b) == Some(a) {
        b
    } else {
        match (position(a), position(b)) {
            (Some(pa), Some(pb)) if pb < pa => b,
            (None, Some(_)) => b,
            _ => a,
        }
    }
}

/// Renders `network.toml` as the daemon writes it to disk, as the sites
/// exchange it, as the TUI and the CLI show and send it.
pub fn render_network(network: &Network) -> String {
    render_form(network, true)
}

/// The form of `network.toml`: the sites by their identity, every
/// reference an identity with the name as a comment. Not `annotated`: the
/// body the fingerprint is made of, without the revision and without any
/// comment (a change of their wording changes no fingerprint).
fn render_form(network: &Network, annotated: bool) -> String {
    let mut out = String::from(if annotated { NETWORK_HEADER } else { "" });
    network_section(&mut out, network, annotated);
    // A comment after a line, if annotated.
    let note = |text: String| {
        if annotated {
            format!("  # {}", comment(&text))
        } else {
            String::new()
        }
    };
    let holders: Vec<SiteId> = network
        .tunnels
        .iter()
        .map(|t| holder(network, t.sites))
        .collect();
    let pair_holders: Vec<SiteId> = network
        .encrypted
        .iter()
        .map(|p| holder(network, *p))
        .collect();
    let mut owners: Vec<SiteId> = network.sites.iter().map(|s| s.id).collect();
    for id in network
        .maps
        .iter()
        .map(|m| m.site)
        .chain(holders.iter().copied())
        .chain(pair_holders.iter().copied())
    {
        if !owners.contains(&id) {
            owners.push(id);
        }
    }
    let mut written = std::collections::BTreeSet::new();
    for id in owners {
        if !written.insert(id) {
            continue;
        }
        let site = network.site(id);
        // A placeholder until a box joins as the site (it has no key).
        let placeholder = if site.is_some_and(|s| !s.has_identity()) {
            note("no box has joined as this site yet".into())
        } else {
            String::new()
        };
        let _ = writeln!(out, "\n[site.{}]{placeholder}", quote(&id.to_string()));
        if let Some(site) = site {
            let _ = writeln!(out, "name = {}", quote(&site.name));
            let _ = writeln!(out, "address = {}", quote(&site.address.to_string()));
            // (Only where there is one: the file of a network over one
            // family stays as it was, and versions before 1.5.4 read it.)
            if let Some(second) = site.second_address {
                let _ = writeln!(out, "second_address = {}", quote(&second.to_string()));
            }
            if let Some(up) = site.uplink {
                let _ = writeln!(
                    out,
                    "server = {}{}",
                    quote(&up.to_string()),
                    note(network.label(up))
                );
            }
            // Who changes the tunnel to its server: only a client has one.
            if site.uplink.is_some() {
                let _ = writeln!(out, "changes = {}", quote(site.changes.as_str()));
            }
            site_rules(&mut out, site);
        }
        site_maps(&mut out, network, id);
        // In the order of `canonicalize` (as are the mappings).
        let position = |id: SiteId| network.sites.iter().position(|s| s.id == id);
        let order = |sites: [SiteId; 2]| {
            let (a, b) = (position(sites[0]), position(sites[1]));
            let unknown = |p: Option<usize>| p.unwrap_or(usize::MAX);
            (
                unknown(a).min(unknown(b)),
                unknown(a).max(unknown(b)),
                sites,
            )
        };
        let mut held: Vec<&TunnelVlans> = network
            .tunnels
            .iter()
            .zip(&holders)
            .filter(|(_, h)| **h == id)
            .map(|(t, _)| t)
            .collect();
        held.sort_by_cached_key(|t| order(t.sites));
        let limits: Vec<(String, String)> = held
            .into_iter()
            .map(|t| {
                let other = t.other(id);
                (
                    format!("{} = {}", quote(&other.to_string()), quote(&limit_text(t))),
                    network.label(other),
                )
            })
            .collect();
        if !limits.is_empty() {
            let (entries, names): (Vec<String>, Vec<String>) = limits.into_iter().unzip();
            let _ = writeln!(
                out,
                "tunnel_vlans = {{ {} }}{}",
                entries.join(", "),
                note(names.join(", "))
            );
        }
        let mut pairs: Vec<[SiteId; 2]> = network
            .encrypted
            .iter()
            .zip(&pair_holders)
            .filter(|(_, h)| **h == id)
            .map(|(p, _)| *p)
            .collect();
        pairs.sort_by_cached_key(|p| order(*p));
        if !pairs.is_empty() {
            let others = pairs.iter().map(|p| if p[0] == id { p[1] } else { p[0] });
            let (entries, names): (Vec<String>, Vec<String>) = others
                .map(|other| (quote(&other.to_string()), network.label(other)))
                .unzip();
            let _ = writeln!(
                out,
                "encrypted_tunnels = [{}]{}",
                entries.join(", "),
                note(names.join(", "))
            );
        }
    }
    out
}

/// A name in a comment: one line, whatever it holds.
fn comment(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

/// `[network]` with its settings.
fn network_section(out: &mut String, network: &Network, with_revision: bool) {
    out.push_str("\n[network]\n");
    if with_revision {
        let _ = writeln!(out, "revision = {}", network.revision);
    }
    let _ = writeln!(out, "vlans = {}", quote(&network.vlans.to_string()));
    let _ = writeln!(out, "control_port = {}", network.control_port);
    if let Some(port) = network.tunnel_port {
        let _ = writeln!(out, "tunnel_port = {port}");
    }
    let _ = writeln!(
        out,
        "mtu_probe_interval = {}",
        duration(network.mtu_probe_interval)
    );
    let _ = writeln!(out, "commit_timeout = {}", duration(network.commit_timeout));
    if let Some(mss) = network.mss {
        let _ = writeln!(out, "mss = {mss}");
    }
}

/// The rules of a site, after its references.
fn site_rules(out: &mut String, site: &super::model::Site) {
    if !site.online {
        out.push_str("online = false\n");
    }
    // Only where it is set: a plain tunnel is written as before.
    if site.encrypted {
        out.push_str("encrypted = true\n");
    }
    if let Some(vlans) = &site.vlans {
        let _ = writeln!(out, "vlans = {}", quote(&vlans.to_string()));
    }
    if let Some(own) = site.own_vlans.as_ref().filter(|v| !v.is_empty()) {
        let _ = writeln!(out, "own_vlans = {}", quote(&own.to_string()));
    }
    if let Some(line) = breakout_line(&site.breakout) {
        out.push_str(&line);
    }
    out.push_str(&forward_lines(&site.forward));
    out.push_str(&ports_lines(site.ports));
}

/// `map = { .. }` of a site.
fn site_maps(out: &mut String, network: &Network, id: SiteId) {
    let mut maps: Vec<&super::model::VlanMap> = network.maps_of(id).collect();
    maps.sort_by_key(|m| (m.shared, m.local));
    let maps: Vec<String> = maps
        .into_iter()
        .map(|m| match m.local {
            LocalVid::Native => format!("{} = \"native\"", m.shared),
            LocalVid::Vid(v) => format!("{} = {v}", m.shared),
        })
        .collect();
    if !maps.is_empty() {
        let _ = writeln!(out, "map = {{ {} }}", maps.join(", "));
    }
}

/// The VLANs of a tunnel limit as written.
fn limit_text(tunnel: &TunnelVlans) -> String {
    if tunnel.vlans.is_empty() {
        "none".to_string()
    } else {
        tunnel.vlans.to_string()
    }
}

/// `breakout = { 10 = {}, 20 = { uplink = "ens20", except = [..] } }`, or
/// nothing without a breakout.
fn breakout_line(breakouts: &Breakouts) -> Option<String> {
    if breakouts.is_empty() {
        return None;
    }
    let entries: Vec<String> = breakouts
        .iter()
        .map(|(vid, b)| {
            let mut fields = Vec::new();
            if let Some(uplink) = &b.uplink {
                fields.push(format!("uplink = {}", quote(uplink)));
            }
            if !b.except.is_empty() {
                let nets: Vec<String> = b.except.iter().map(|n| quote(&n.to_string())).collect();
                fields.push(format!("except = [{}]", nets.join(", ")));
            }
            if b.upnp {
                fields.push("upnp = true".into());
            }
            if !b.natpmp {
                fields.push("natpmp = false".into());
            }
            fields.extend(check_fields(&b.check));
            if fields.is_empty() {
                format!("{vid} = {{}}")
            } else {
                format!("{vid} = {{ {} }}", fields.join(", "))
            }
        })
        .collect();
    Some(format!("breakout = {{ {} }}\n", entries.join(", ")))
}

/// The breakout check of one VLAN of `breakout`: only what differs from the
/// default (all of it off: nothing).
fn check_fields(check: &super::BreakoutCheck) -> Vec<String> {
    let default = super::BreakoutCheck::default();
    let mut fields = Vec::new();
    if check.mode != default.mode {
        fields.push(format!("check = {}", quote(check.mode.as_str())));
    }
    if check.pace != default.pace {
        fields.push(format!("check_mode = {}", quote(check.pace.as_str())));
    }
    if check.silent != default.silent {
        fields.push(format!("check_silent = {}", quote(check.silent.as_str())));
    }
    if check.remember_secs != default.remember_secs {
        fields.push(format!("check_remember = {}", check.remember_secs));
    }
    if let Some(secs) = check.outage_secs {
        fields.push(format!("check_outage = {secs}"));
    }
    if check.wait_ms != default.wait_ms {
        fields.push(format!("check_wait = {}", check.wait_ms));
    }
    let gateways: Vec<String> = check
        .gateway
        .iter()
        .map(|g| quote(&g.to_string()))
        .collect();
    match &gateways[..] {
        [] => {}
        [one] => fields.push(format!("check_gateway = {one}")),
        more => fields.push(format!("check_gateway = [{}]", more.join(", "))),
    }
    fields
}

/// `forward = [ .. ]`, one forward per line (a TOML array may span lines,
/// also in a table), or nothing without forwards.
fn forward_lines(forwards: &[Forward]) -> String {
    if forwards.is_empty() {
        return String::new();
    }
    let mut out = String::from("forward = [\n");
    for f in forwards {
        let mut fields = Vec::new();
        if let Some(name) = &f.name {
            fields.push(format!("name = {}", quote(name)));
        }
        fields.push(format!("vlan = {}", f.vlan));
        fields.push(format!("proto = {}", quote(f.proto.as_str())));
        if f.ports.is_range() {
            fields.push(format!("port = {}", quote(&f.ports.to_string())));
        } else {
            fields.push(format!("port = {}", f.ports.first));
        }
        fields.push(format!("to = {}", quote(&f.target())));
        if !f.from.is_empty() {
            let nets: Vec<String> = f.from.iter().map(|n| quote(&n.to_string())).collect();
            fields.push(format!("from = [{}]", nets.join(", ")));
        }
        if let Some(uplink) = &f.uplink {
            fields.push(format!("uplink = {}", quote(uplink)));
        }
        if !f.reflection {
            fields.push("reflection = false".into());
        }
        if !f.enabled {
            fields.push("enabled = false".into());
        }
        let _ = writeln!(out, "  {{ {} }},", fields.join(", "));
    }
    out.push_str("]\n");
    out
}

/// Renders `local.toml` in canonical form; the names of the sites (from
/// `network`) go into comments.
pub fn render_local(local: &Local, network: Option<&Network>) -> String {
    let mut out = String::from(LOCAL_HEADER);
    out.push('\n');
    let name = |id: SiteId| {
        network.map_or_else(
            || {
                id.provisional_name()
                    .map_or_else(|| id.fingerprint(), str::to_string)
            },
            |n| n.label(id),
        )
    };
    if let Some(id) = local.self_id {
        let _ = writeln!(
            out,
            "self = {}  # {}",
            quote(&id.to_string()),
            comment(&name(id))
        );
    }
    if !local.trunk.is_empty() {
        let _ = writeln!(out, "trunk = {}", ports(&local.trunk));
    }
    if let Some(bridge) = &local.bridge {
        let _ = writeln!(out, "bridge = {}", quote(bridge));
    }
    if let Some(t) = local.commit_timeout {
        let _ = writeln!(out, "commit_timeout = {}", duration(t));
    }
    if let Some(t) = local.mtu_probe_interval {
        let _ = writeln!(out, "mtu_probe_interval = {}", duration(t));
    }
    if let Some(mss) = local.mss {
        let _ = writeln!(out, "mss = {mss}");
    }
    if local.rps_transport != RpsMode::default() {
        let _ = writeln!(out, "rps_transport = \"{}\"", local.rps_transport.as_str());
    }
    if local.rps_trunk != RpsMode::default() {
        let _ = writeln!(out, "rps_trunk = \"{}\"", local.rps_trunk.as_str());
    }
    if local.rps_tunnel != RpsMode::default() {
        let _ = writeln!(out, "rps_tunnel = \"{}\"", local.rps_tunnel.as_str());
    }
    if local.skip_conntrack != ConntrackSkip::default() {
        let _ = writeln!(
            out,
            "skip_conntrack = \"{}\"",
            local.skip_conntrack.as_str()
        );
    }
    if local.fragments != Fragments::default() {
        let _ = writeln!(out, "fragments = \"{}\"", local.fragments.as_str());
    }
    if local.shape != Shape::default() {
        let _ = writeln!(out, "shape = \"{}\"", local.shape);
    }
    if local.breakout_fastpath != Fastpath::default() {
        let _ = writeln!(
            out,
            "breakout_fastpath = \"{}\"",
            local.breakout_fastpath.as_str()
        );
    }
    if local.breakout_check_mode != OwnPace::default() {
        let _ = writeln!(
            out,
            "breakout_check_mode = \"{}\"",
            local.breakout_check_mode.as_str()
        );
    }
    if let Some(secs) = local.breakout_check_outage.0 {
        let _ = writeln!(out, "breakout_check_outage = {secs}");
    }
    if local.breakout_keep != BreakoutKeep::default() {
        let _ = writeln!(out, "breakout_keep = {}", local.breakout_keep);
    }
    if local.fast_stop != FastStop::default() {
        let _ = writeln!(out, "fast_stop = \"{}\"", local.fast_stop.as_str());
    }
    if local.spanning_tree != SpanningTree::default() {
        let _ = writeln!(out, "spanning_tree = \"{}\"", local.spanning_tree.as_str());
    }
    if local.tcp_congestion != TcpCongestion::default() {
        let _ = writeln!(
            out,
            "tcp_congestion = \"{}\"",
            local.tcp_congestion.as_str()
        );
    }
    if local.storm != Storm::default() {
        let _ = writeln!(out, "storm = {}", storm(local.storm));
    }
    match local.loop_guard {
        LoopLimit::Auto => {}
        LoopLimit::Off => out.push_str("loop_guard = \"off\"\n"),
        LoopLimit::Rate(n) => {
            let _ = writeln!(out, "loop_guard = {n}");
        }
    }
    if local.loop_guard_return != LoopReturn::default() {
        let _ = writeln!(out, "loop_guard_return = \"{}\"", local.loop_guard_return);
    }
    if local.user_guard != UserGuard::default() {
        let _ = writeln!(out, "user_guard = \"{}\"", local.user_guard.as_str());
    }
    if local.pmtu_guard != PathGuard::default() {
        let _ = writeln!(out, "pmtu_guard = \"{}\"", local.pmtu_guard.as_str());
    }
    if let Some(n) = local.relay_share.count() {
        let _ = writeln!(out, "relay_share = {n}");
    }
    if local.relay_mac_check != RelayMacCheck::default() {
        let check = local.relay_mac_check.as_str();
        let _ = writeln!(out, "relay_mac_check = \"{check}\"");
    }
    if local.relay_fresh_start != RelayFreshStart::default() {
        let fresh = local.relay_fresh_start.as_str();
        let _ = writeln!(out, "relay_fresh_start = \"{fresh}\"");
    }
    if local.ask_public_address != AskPublicAddress::default() {
        let ask = local.ask_public_address.as_str();
        let _ = writeln!(out, "ask_public_address = \"{ask}\"");
    }
    if let Some(n) = local.box_lanes {
        let _ = writeln!(out, "lanes = {n}");
    }
    for (key, value) in local.lane_settings.written() {
        let _ = writeln!(out, "{} = {value}", key.key());
    }
    if !local.storm_vlans.is_empty() {
        out.push_str(
            "\n# Broadcast and multicast limits of single VLANs (frames/s, or \"off\").\n[storm_vlans]\n",
        );
        for (vid, limit) in &local.storm_vlans {
            let _ = writeln!(out, "{vid} = {}", storm(*limit));
        }
    }
    if !local.priority.is_empty() {
        out.push_str(
            "\n# The classes of VLANs in the shaper of the tunnels (voice, video, bulk).\n[priority]\n",
        );
        for (vid, class) in &local.priority {
            let _ = writeln!(out, "{vid} = \"{class}\"");
        }
    }
    // One table per tunnel with a setting of its own (`auto` is none).
    let sites: BTreeSet<SiteId> = local
        .tunnel_trunks
        .keys()
        .chain(
            local
                .tunnel_modes
                .iter()
                .filter(|(_, m)| **m != TunnelPin::Auto)
                .map(|(s, _)| s),
        )
        .chain(local.tunnel_addresses.keys())
        .chain(
            local
                .loss_budgets
                .iter()
                .filter(|(_, b)| **b != LossBudget::Auto)
                .map(|(s, _)| s),
        )
        .chain(
            local
                .relay_queues
                .iter()
                .filter(|(_, q)| **q != RelayQueue::Auto)
                .map(|(s, _)| s),
        )
        .chain(
            local
                .split_sizes
                .iter()
                .filter(|(_, p)| **p != SplitSize::default())
                .map(|(s, _)| s),
        )
        .chain(local.shapes.keys())
        .chain(local.lanes.keys())
        .chain(local.tunnel_interfaces.keys())
        .chain(
            local
                .tunnel_lane_settings
                .iter()
                .filter(|(_, s)| !s.is_empty())
                .map(|(s, _)| s),
        )
        .copied()
        .collect();
    if !local.interfaces.is_empty() {
        out.push_str("\n# Addresses of this box in VLANs of the network (wanderlan interface).\n");
        box_interfaces(&mut out, "interfaces", &local.interfaces);
    }
    for site in sites {
        let trunk = local.tunnel_trunks.get(&site);
        let mode = local.tunnel_pin(site);
        let budget = local.loss_budget(site);
        let queue = local.relay_queue(site);
        let size = local.split_size(site);
        let shape = local.shapes.get(&site).copied();
        let lanes = local.lanes.get(&site).copied();
        let lane_settings = local.tunnel_lane_settings.get(&site);
        let lane_settings = lane_settings.copied().unwrap_or_default();
        let address = local.tunnel_address(site);
        let label = comment(&name(site));
        out.push('\n');
        let _ = match (trunk, mode) {
            (Some(_), TunnelPin::Auto) => writeln!(
                out,
                "# The tunnel to \"{label}\" has its own trunk (a segment of its own)."
            ),
            (Some(_), _) => writeln!(
                out,
                "# The tunnel to \"{label}\" has its own trunk (a segment of its own)\n# and always runs through NAT (one flow)."
            ),
            (None, TunnelPin::Nat) => writeln!(
                out,
                "# The tunnel to \"{label}\" always runs through NAT (one flow)."
            ),
            (None, TunnelPin::Auto) => Ok(()),
        };
        match budget {
            LossBudget::Auto => {}
            LossBudget::Off => {
                let _ = writeln!(
                    out,
                    "# The pacer of the tunnel to \"{label}\" only measures (no loss budget)."
                );
            }
            LossBudget::Percent(_) => {
                let _ = writeln!(
                    out,
                    "# The tunnel to \"{label}\" has a loss budget of its own (retransmitted segments)."
                );
            }
        }
        match queue {
            RelayQueue::Auto => {}
            RelayQueue::Off => {
                let _ = writeln!(
                    out,
                    "# The lane relay sends to \"{label}\" uncapped (throughput first)."
                );
            }
            RelayQueue::Ms(_) => {
                let _ = writeln!(
                    out,
                    "# The lane relay keeps its queue toward \"{label}\" short (latency first)."
                );
            }
        }
        if size != SplitSize::default() {
            let _ = writeln!(
                out,
                "# How large the packets are for what does not fit the path to \"{label}\" whole."
            );
        }
        match shape {
            None => {}
            Some(Shape::Off) => {
                let _ = writeln!(out, "# No limit of what this box sends to \"{label}\".");
            }
            Some(_) => {
                let _ = writeln!(
                    out,
                    "# What this box sends to \"{label}\" at most (into the tunnel)."
                );
            }
        }
        if let Some(Some(n)) = lanes {
            let _ = writeln!(
                out,
                "# The tunnel to \"{label}\" has {n} WireGuard lane{} (set here).",
                if n == 1 { "" } else { "s" }
            );
        }
        if !lane_settings.is_empty() {
            let _ = writeln!(
                out,
                "# How the tunnel to \"{label}\" finds its number of WireGuard lanes by itself{}.",
                if local.lanes(site).is_some() {
                    " (not used with the fixed number)"
                } else {
                    ""
                }
            );
        }
        // (No address of the network here: it would go stale with it.)
        if address.is_some() {
            let _ = writeln!(
                out,
                "# This box reaches \"{label}\" at the address below, not at its address in the network."
            );
        }
        let _ = writeln!(out, "[tunnels.{}]", quote(&site.to_string()));
        if let Some(trunk) = trunk {
            let _ = writeln!(out, "trunk = {}", ports(trunk));
        }
        if mode != TunnelPin::Auto {
            let _ = writeln!(out, "mode = \"{}\"", mode.as_str());
        }
        if budget != LossBudget::Auto {
            let _ = writeln!(out, "loss_budget = \"{budget}\"");
        }
        if queue != RelayQueue::Auto {
            let _ = writeln!(out, "relay_queue = \"{queue}\"");
        }
        if size != SplitSize::default() {
            let _ = writeln!(out, "split_size = \"{size}\"");
        }
        if let Some(shape) = shape {
            let _ = writeln!(out, "shape = \"{shape}\"");
        }
        if let Some(Some(n)) = lanes {
            let _ = writeln!(out, "lanes = {n}");
        } else if lanes == Some(None) {
            out.push_str("lanes = \"auto\"\n");
        }
        for (key, value) in lane_settings.written() {
            let _ = writeln!(out, "{} = {value}", key.key());
        }
        if let Some(address) = address {
            let _ = writeln!(out, "address = \"{address}\"");
        }
        if let Some(interfaces) = local.tunnel_interfaces.get(&site) {
            out.push_str("\n# Addresses of this box in VLANs of its trunk.\n");
            let table = format!("tunnels.{}.interfaces", quote(&site.to_string()));
            box_interfaces(&mut out, &table, interfaces);
        }
    }
    out
}

/// The box interfaces of one segment, each a table of its own below
/// `table`.
fn box_interfaces(out: &mut String, table: &str, interfaces: &BoxInterfaces) {
    for (i, (vid, interface)) in interfaces.iter().enumerate() {
        if i > 0 {
            out.push('\n');
        }
        let _ = writeln!(out, "[{table}.{vid}]");
        interface.render(out);
    }
}

/// The own ports of a site (nothing for the default ones).
fn ports_lines(ports: SitePorts) -> String {
    let mut out = String::new();
    if let Some(port) = ports.control {
        let _ = writeln!(out, "control_port = {port}");
    }
    if let Some(port) = ports.tunnel {
        let _ = writeln!(out, "tunnel_port = {port}");
    }
    out
}

/// A storm limit as written: the number, or `"off"`.
fn storm(limit: Storm) -> String {
    match limit {
        Storm::Off => "\"off\"".into(),
        Storm::Limit(n) => n.to_string(),
    }
}

/// One port as a string, several as a list.
fn ports(ports: &[String]) -> String {
    match ports {
        [one] => quote(one),
        many => format!(
            "[{}]",
            many.iter().map(|p| quote(p)).collect::<Vec<_>>().join(", ")
        ),
    }
}

/// SHA-256 over the canonical network form without the revision and
/// without comments (the help at the top, the names after the
/// identities), hex encoded.
///
/// Two networks with the same content have the same fingerprint regardless of
/// their revision counter, of formatting or comments in the source file and
/// of the order of their mappings and tunnel limits; another wording of the
/// comments the daemon writes changes none.
pub fn fingerprint(network: &Network) -> String {
    let mut canonical = network.clone();
    canonical.canonicalize();
    let text = render_form(&canonical, false);
    hex(&Sha256::digest(text.as_bytes()))
}

/// SHA-256 over the canonical `local.toml`, hex encoded (without the names
/// of the sites, which are only comments).
pub fn local_fingerprint(local: &Local) -> String {
    hex(&Sha256::digest(render_local(local, None).as_bytes()))
}

fn hex(digest: &[u8]) -> String {
    let mut hex = String::with_capacity(64);
    for byte in digest {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

/// Unified diff between two texts (empty if they are equal).
pub fn unified_diff(old_label: &str, old: &str, new_label: &str, new: &str) -> String {
    if old == new {
        return String::new();
    }
    similar::TextDiff::from_lines(old, new)
        .unified_diff()
        .context_radius(3)
        .header(old_label, new_label)
        .to_string()
}
