//! Looking at this site: `wanderlan status` and `wanderlan vlan`.

use std::path::Path;
use std::process::ExitCode;

use anyhow::{Result, anyhow};
use wanderlan_core::api::{
    self, MacEntry, PortState, Request, Status, VlanPortTraffic, VlanTraffic, VlanTrafficParams,
};
use wanderlan_core::config;
use wanderlan_core::times;

use super::breakout::print_breakouts;
use crate::cli::{connect, role_text, wl};
use crate::report::{program_lines, rate};
use crate::tui::format::bytes;
use crate::tui::macs::{self as tui_macs, Group, MacRow, SortKey, main_ip};

pub(crate) async fn status(socket: &Path, json: bool) -> Result<ExitCode> {
    let client = connect(socket).await?;
    let st: Status = client.call(Request::Status).await?;
    if json {
        println!("{}", serde_json::to_string_pretty(&st)?);
        return Ok(ExitCode::SUCCESS);
    }
    // A site with clients of its own is their server.
    let serves = |name: &str| st.sites.iter().any(|s| s.uplink.as_deref() == Some(name));
    let own_role = st.sites.iter().find(|s| s.is_self).map_or_else(
        || role_text(None, false),
        |s| role_text(s.uplink.as_deref(), serves(&s.name)),
    );
    match &st.site {
        Some(site) => println!(
            "Site {site} ({}){}, address {}{}, trunk {}, VLANs {}",
            own_role,
            if st.online { "" } else { " (OFFLINE)" },
            st.address.as_deref().unwrap_or("?"),
            st.second_address
                .as_ref()
                .map_or_else(String::new, |a| format!(" and {a}")),
            if st.trunk_ports.is_empty() {
                st.trunk.clone().unwrap_or_else(|| "?".into())
            } else {
                st.trunk_ports.join(", ")
            },
            st.vlans.as_deref().unwrap_or("?"),
        ),
        None => println!(
            "This site is not configured yet: run {} to start a new network, or {} with an invitation.",
            wl(""),
            wl("join <address> <code>")
        ),
    }
    if st.network != api::DEFAULT_NETWORK {
        println!("Network {} of this box (tag {})", st.network, st.tag);
    }
    let others: Vec<&str> = st
        .networks
        .iter()
        .map(String::as_str)
        .filter(|n| *n != st.network)
        .collect();
    if !others.is_empty() {
        println!(
            "Other networks on this box: {} (`wanderlan --net <name> status`)",
            others.join(", ")
        );
    }
    for collision in &st.collisions {
        println!("CRITICAL: an identity collides, its tunnels are not built: {collision}");
    }
    for conflict in &st.conflicts {
        println!("LEFT OUT (another network of this box has it): {conflict}");
    }
    if let Some(id) = &st.site_id {
        println!("Identity of this box: {id}");
    }
    println!("Daemon version {}", st.version);
    println!(
        "Network revision {} ({})",
        st.revision,
        short(&st.fingerprint)
    );
    if let Some(p) = &st.pending {
        let secs = p.remaining_secs;
        match &p.source {
            api::ChangeSource::Local => println!(
                "PENDING CHANGE: rolled back in {secs} s unless confirmed ({})",
                wl("confirm")
            ),
            // Confirmed by the daemon itself once the other side answers,
            // as the banner of the terminal UI says: also the network a
            // joining box got from the inviting site.
            api::ChangeSource::Sync { peer } => println!(
                "PENDING CHANGE from \"{peer}\": confirmed by itself once \"{peer}\" answers, else rolled back in {secs} s"
            ),
            api::ChangeSource::Join { site } => println!(
                "PENDING CHANGE: site \"{site}\" joining, confirmed by itself once it answers, else rolled back in {secs} s"
            ),
        }
        // The join of this box, once the inviting site did not answer for a
        // while: what to forward and open.
        if let Some(note) = &p.note {
            println!("  {note}");
        }
    }
    if let Some(e) = &st.last_error {
        println!("ERROR: {e}");
    }
    if let Some(problem) = &st.sync_problem {
        println!("WARNING: {problem}");
    }
    if let Some(problem) = &st.address_problem {
        println!("WARNING: {problem}");
    }
    for problem in &st.file_problems {
        println!("WARNING: files of the box: {problem}");
    }
    if let Some(why) = &st.guard_problem {
        println!("WARNING: other users of the box are not kept from the tunnels: {why}");
    }
    if let Some(problem) = &st.firewall_problem {
        println!("WARNING: {problem}");
    }
    if let Some(signatures) = &st.signatures {
        println!("{}", signatures.summary());
        for problem in &signatures.problems {
            println!("WARNING: not signed as it must be: {problem}");
        }
    }
    if let Some(tcp) = &st.tcp_congestion {
        println!("TCP congestion control of this box: {}", tcp.text());
    }
    for suspect in &st.suspect_macs {
        println!("WARNING: {suspect}");
    }
    // Sites added by hand: the identity a box offers, in full on a line of
    // its own, to compare with the one `wanderlan status` shows there.
    for peer in &st.peers {
        if let Some(key) = &peer.offered_identity {
            println!(
                "WARNING: site \"{}\" offers an identity that is not confirmed here:",
                peer.name
            );
            println!("    {key}");
            println!(
                "  Compare it with the identity `wanderlan status` shows on that box, then {}",
                wl(&format!("online {} --identity <key>", peer.name))
            );
        }
    }
    for site in st
        .sites
        .iter()
        .filter(|s| s.online && !s.is_self && s.id.is_none())
    {
        println!(
            "WARNING: site \"{}\" is online without a confirmed identity: its tunnels come up once a user confirms the key of its box ({})",
            site.name,
            wl(&format!("online {} --identity <key>", site.name))
        );
    }
    for other in st.peers.iter().filter_map(|p| p.other_version(&st.version)) {
        println!("WARNING: {other}; this site runs {}", st.version);
    }
    for problem in st
        .peers
        .iter()
        .filter_map(wanderlan_core::api::PeerStatus::wireguard_problem)
    {
        println!("WARNING: {problem}");
    }
    for warning in st.shared_switch.iter().filter_map(|s| s.warning()) {
        println!("WARNING: {warning}");
    }
    for note in wanderlan_core::api::SharedSwitch::notes(&st.shared_switch) {
        println!("Note: {note}");
    }
    for peer in &st.peers {
        let Some(t) = peer
            .tuning
            .as_ref()
            .filter(|t| t.state == wanderlan_core::api::TuningState::Running)
        else {
            continue;
        };
        let who = if t.by_peer {
            format!("{} is optimizing the tunnel to this site", peer.name)
        } else {
            format!("Optimizing the tunnel to {}", peer.name)
        };
        println!(
            "{who}: RPS off/on, both ways, {} s of ~{} s (full load on the transport meanwhile)",
            t.age_secs,
            wanderlan_core::api::TUNING_SECONDS
        );
    }
    if st.invites > 0 {
        println!("{} open invitation(s) ({})", st.invites, wl("invite list"));
    }
    for t in &st.trunks {
        for note in t.mapped_drops_note().into_iter().chain(t.hop_note()) {
            println!("Trunk {}: {note}", t.name);
        }
    }
    if !st.breakout.is_empty() {
        println!("Local breakout ({}):", wl("breakout"));
        print_breakouts(&st);
    }
    if !st.forwards.is_empty() {
        println!("Port forwards ({}):", wl("forward"));
        super::forward::print_forwards(&st);
    }
    if !st.box_interfaces.is_empty() {
        println!("Addresses of this box in VLANs ({}):", wl("interface"));
        super::interface::print_interfaces(&st);
    }
    // As wide as the longest address (one of IPv6 is longer).
    let aw = st
        .sites
        .iter()
        .flat_map(|s| std::iter::once(&s.address).chain(&s.second_address))
        .map(String::len)
        .chain(st.peers.iter().map(|p| p.address.len()))
        .max()
        .unwrap_or(0)
        .max(15);
    if !st.sites.is_empty() {
        println!(
            "\n{:<12} {:<aw$} {:<9} {:<26} LINK",
            "SITE", "ADDRESS", "ID", "ROLE"
        );
        // Servers, each with its clients below.
        let pairs: Vec<(&str, Option<&str>)> = st
            .sites
            .iter()
            .map(|s| (s.name.as_str(), s.uplink.as_deref()))
            .collect();
        for (i, depth) in wanderlan_core::topology::tree_order_by(&pairs) {
            let s = &st.sites[i];
            let link = if s.is_self {
                "this site".to_string()
            } else if let Some(hop) = &s.via {
                format!("via {hop}")
            } else if s.direct {
                "tunnel".to_string()
            } else {
                "-".to_string()
            };
            println!(
                "{:<12} {:<aw$} {:<9} {:<26} {link}",
                wanderlan_core::topology::tree_name(&s.name, depth),
                s.address,
                s.id.as_deref().unwrap_or("-"),
                role_text(s.uplink.as_deref(), serves(&s.name))
            );
            if let Some(second) = &s.second_address {
                println!("{:<12} {second}", "");
            }
        }
    }
    if st.peers.is_empty() {
        return Ok(ExitCode::SUCCESS);
    }
    println!(
        "\n{:<12} {:<aw$} {:<8} {:<4} {:>7} {:>8} {:>5} {:>5} {:>5} {:>10} {:>10}  {:<8} VLANS",
        "PEER",
        "ADDRESS",
        "PORT",
        "SYNC",
        "REPLY",
        "RTT",
        "PMTU",
        "MSS",
        "MACS",
        "RX",
        "TX",
        "VERSION"
    );
    for p in &st.peers {
        let sync = match p.in_sync {
            Some(true) => "yes",
            Some(false) => "NO",
            None => "-",
        };
        // The release only (the commit is in the tunnel's lines below).
        let version = p.version_label();
        println!(
            "{:<12} {:<aw$} {:<8} {:<4} {:>7} {:>8} {:>5} {:>5} {:>5} {:>10} {:>10}  {version:<8} {}",
            p.name,
            p.address,
            port_state(p.port_state),
            sync,
            p.last_reply_secs.map_or("-".into(), |s| format!("{s}s")),
            p.rtt_ms.map_or("-".into(), |r| format!("{r:.1}ms")),
            p.pmtu.map_or("-".into(), |v| v.to_string()),
            p.mss.map_or("-".into(), |v| v.to_string()),
            p.macs,
            rate(p.rx_bps),
            rate(p.tx_bps),
            p.vlans,
        );
    }
    for p in st.peers.iter().filter(|p| p.refused.is_some()) {
        println!(
            "CHANGE REFUSED from {}: {}",
            p.name,
            p.refused.as_deref().unwrap_or_default()
        );
    }
    for p in st.peers.iter().filter(|p| p.sync_error.is_some()) {
        println!(
            "SYNC FAILED from {}: {}",
            p.name,
            p.sync_error.as_deref().unwrap_or_default()
        );
    }
    for note in &st.kernel {
        println!("Kernel: {note}");
    }
    if let Some(access) = &st.bpf_access {
        println!("BPF programs: the frames are {}", access.summary());
        for program in &access.fallbacks {
            println!("  with helpers: {program}");
        }
    }
    if let Some(attach) = &st.bpf_attach {
        let way = if attach.tcx {
            "TCX links"
        } else {
            "filters of cls_bpf"
        };
        println!("BPF programs: on {way} ({})", attach.why);
    }
    for line in program_lines(&st.bpf_programs) {
        println!("{line}");
    }
    println!();
    for p in &st.peers {
        let how = if p.tunnel_reason.is_empty() {
            p.tunnel.to_string()
        } else {
            p.tunnel_reason.clone()
        };
        println!("Tunnel to {}: VXLAN {how}", p.name);
        if let Some(text) = p.reach_text() {
            println!("  {text}");
        }
        let sync = match (p.in_sync, p.revision) {
            (Some(true), _) => "the same network as here".to_string(),
            (Some(false), Some(r)) => format!(
                "network revision {r} (here {}): not the same yet",
                st.revision
            ),
            _ => "its network is not known yet".to_string(),
        };
        println!("  interface {}; {sync}", p.port);
        if let Some(text) = p.encryption_text() {
            println!("  {text}");
        }
        if let Some(lanes) = p.wireguard.as_ref().and_then(|w| w.lanes.as_ref()) {
            println!("  lanes: {}", lanes.text());
            if let Some(auto) = &lanes.auto {
                println!("  lanes = auto: {}", auto.text());
            }
            for lane in &lanes.lanes {
                println!("    {}", lane.text());
            }
        }
        if let Some(c) = p.wireguard.as_ref().and_then(|w| w.compress.as_ref()) {
            println!("  compression: {}", c.text());
            if let Some(t) = &c.table {
                println!("    table: {}", t.text());
            }
        }
        if let Some(b) = p.wireguard.as_ref().and_then(|w| w.bundle.as_ref()) {
            println!("  bundling: {}", b.text());
        }
        if let Some(relay) = &p.relay {
            println!("  lane relay: {}", relay.text());
            for lane in &relay.lanes {
                println!("    relay {}", lane.text());
            }
        }
        match p.version.as_deref() {
            Some("") => println!("  runs an older version of wanderlan (its probes do not say)"),
            Some(v) => println!("  runs wanderlan {v}"),
            None => {}
        }
        if let Some(at) = &p.endpoint {
            match p.endpoint_age_secs {
                Some(age) => println!("  tunnel packets from {at} (keepalive {age} s ago)"),
                None => println!("  tunnel packets from {at}"),
            }
        }
        if let Some(why) = &p.down_reason {
            println!("  down: {why}");
        }
        if let Some(note) = p.size_note() {
            println!("  {note}");
        }
        if let Some(order) = &p.order {
            println!("  order of the packets to it: {}", order.text());
        }
        if let Some(note) = p.fragments_note() {
            println!("  {note}");
        }
        if let Some(counts) = p.split_counts() {
            println!("  {counts}");
        }
        if let Some(shaper) = &p.shaper {
            println!("  shaper: {}", shaper.text());
        }
        if let Some(pacer) = &p.pacer {
            println!("  pacer: {}", pacer.text());
            if let Some(steering) = pacer.steering_text() {
                println!("  steering: {steering}");
            }
            for lane in &pacer.lanes {
                println!("    {}", lane.text());
            }
        }
        if let Some(note) = p.storm_note() {
            println!("  broadcasts dropped (storm): {note}");
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn short(fingerprint: &str) -> &str {
    fingerprint.get(..12).unwrap_or(fingerprint)
}

fn port_state(s: PortState) -> &'static str {
    match s {
        PortState::Up => "up",
        PortState::Down => "down",
        PortState::Blocked => "BLOCKED",
        PortState::Missing => "missing",
        PortState::Offline => "offline",
    }
}

/// `wanderlan vlan <vid>`: the traffic of one VLAN per port and its MACs.
pub(crate) async fn vlan(socket: &Path, vid: &str, json: bool) -> Result<ExitCode> {
    let vid = match vid.trim() {
        "native" => config::NATIVE_VID,
        text => text
            .parse::<u16>()
            .ok()
            .filter(|v| (config::VID_MIN..=config::VID_MAX).contains(v))
            .ok_or_else(|| {
                anyhow!(
                    "{text}: a VLAN ID between {} and {}, or native",
                    config::VID_MIN,
                    config::VID_MAX
                )
            })?,
    };
    let client = connect(socket).await?;
    let only = || {
        Request::VlanTraffic(VlanTrafficParams {
            vid: Some(vid),
            peer: None,
        })
    };
    let mut traffic: VlanTraffic = client.call(only()).await?;
    // The daemon counts per VLAN only while someone asks: without rates yet,
    // ask again once it has measured (two of its 2 s samples).
    if traffic.available && traffic.sampled_ms.is_none() {
        if !json {
            eprintln!("Measuring the traffic for 4 s ...");
        }
        tokio::time::sleep(std::time::Duration::from_millis(4500)).await;
        traffic = client.call(only()).await?;
    }
    let macs: Vec<MacEntry> = client.call(Request::MacTable).await?;
    say_if_newest_only(&client, &macs).await;
    let ports: Vec<&VlanPortTraffic> = traffic.ports.iter().filter(|p| p.vid == vid).collect();
    let macs: Vec<&MacEntry> = macs.iter().filter(|m| m.vlan == Some(vid)).collect();
    // No traffic per VLAN, or the VLAN on no port: a failure, in JSON too.
    let failed = traffic.note.is_some() || ports.is_empty();
    if json {
        let out = serde_json::json!({
            "vid": vid,
            "available": traffic.available,
            "note": traffic.note,
            "ports": ports,
            "macs": macs,
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(if failed {
            ExitCode::FAILURE
        } else {
            ExitCode::SUCCESS
        });
    }
    if let Some(note) = &traffic.note {
        println!("No traffic per VLAN: {note}.");
        return Ok(ExitCode::FAILURE);
    }
    if ports.is_empty() {
        println!("VLAN {vid} is on no port of this site.");
        return Ok(ExitCode::FAILURE);
    }
    println!("VLAN {vid} (in: from the port into the bridge, out: from the bridge to the port)");
    println!(
        "{:<16} {:>11} {:>11} {:>10} {:>10} {:>21}  MACS",
        "PORT", "IN", "OUT", "RECEIVED", "SENT", "PACKETS IN/OUT"
    );
    // A tunnel by the site it leads to (its interface is named by the
    // identity of that site).
    let shown = |port: &str| {
        ports
            .iter()
            .find(|p| p.port == port)
            .and_then(|p| p.peer.clone())
            .unwrap_or_else(|| port.to_string())
    };
    for p in &ports {
        let name = match &p.peer {
            Some(peer) => peer.clone(),
            None => format!("{} (trunk)", p.port),
        };
        let count = macs.iter().filter(|m| m.port == p.port).count();
        println!(
            "{name:<16} {:>11} {:>11} {:>10} {:>10} {:>21}  {count}",
            rate(p.rx_bps),
            rate(p.tx_bps),
            bytes(p.rx_bytes),
            bytes(p.tx_bytes),
            format!("{} / {}", p.rx_packets, p.tx_packets),
        );
    }
    if !macs.is_empty() {
        println!("MAC addresses in VLAN {vid}:");
        for m in &macs {
            let device = [main_ip(m), m.name.clone(), m.vendor.clone()]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
                .join(", ");
            let device = if device.is_empty() {
                device
            } else {
                format!(": {device}")
            };
            println!("  {} on {}{device}", m.mac, shown(&m.port));
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// Says on stderr where the MAC table holds the newest entries of the
/// daemon only ([`api::MAC_TABLE_MAX`]), and how many it has (the status).
async fn say_if_newest_only(client: &crate::client::Client, entries: &[MacEntry]) {
    if entries.len() < api::MAC_TABLE_MAX {
        return;
    }
    let total = client
        .call::<Status>(Request::Status)
        .await
        .ok()
        .and_then(|st| st.mac_table_total);
    let of = total.map_or_else(|| "more".to_string(), |n| n.to_string());
    eprintln!(
        "The daemon lists the newest {} of {of} MAC addresses only.",
        entries.len()
    );
}

/// `wanderlan macs [FILTER]`: the learned MAC addresses with the IP
/// addresses, names and vendors of the devices, grouped by VLAN, those
/// that match the search of the MAC table of the terminal UI.
pub(crate) async fn macs(socket: &Path, filter: &[String], json: bool) -> Result<ExitCode> {
    let client = connect(socket).await?;
    let entries: Vec<MacEntry> = client.call(Request::MacTable).await?;
    say_if_newest_only(&client, &entries).await;
    let words = tui_macs::words(&filter.join(" "));
    let list = tui_macs::arrange(&entries, &words, Group::Vlan, SortKey::Mac, false);
    if json {
        println!("{}", serde_json::to_string_pretty(&list)?);
        return Ok(ExitCode::SUCCESS);
    }
    if list.is_empty() {
        if entries.is_empty() {
            println!("No MAC addresses learned.");
        } else {
            println!("No MAC address matches {}.", filter.join(" "));
        }
        return Ok(ExitCode::SUCCESS);
    }
    let cells = |e: &MacEntry| {
        [
            e.mac.clone(),
            main_ip(e).unwrap_or_default(),
            e.name.clone().unwrap_or_default(),
            e.vendor.clone().unwrap_or_default(),
            tui_macs::entry_site(e).unwrap_or("this site").to_string(),
            e.port.clone(),
            e.age_secs
                .map_or_else(|| "-".into(), crate::tui::format::age),
        ]
    };
    let header = ["MAC", "IP", "NAME", "VENDOR", "SITE", "PORT", "AGE"].map(str::to_string);
    let rows: Vec<[String; 7]> = list.iter().map(|e| cells(e)).collect();
    // On the terminal (a wide character, as in a name, takes two columns).
    let width = |text: &str| unicode_width::UnicodeWidthStr::width(text);
    let mut widths = header.clone().map(|h| width(&h));
    for row in &rows {
        for (w, text) in widths.iter_mut().zip(row) {
            *w = (*w).max(width(text));
        }
    }
    let line = |row: &[String; 7]| {
        let texts: Vec<String> = row
            .iter()
            .zip(widths)
            .map(|(text, w)| format!("{text}{}", " ".repeat(w.saturating_sub(width(text)))))
            .collect();
        format!("  {}", texts.join("  ").trim_end())
    };
    println!("{}", line(&header));
    let mut rows = rows.iter();
    for row in tui_macs::with_heads(&list, Group::Vlan) {
        match row {
            MacRow::Head(head, count) => println!("{head} · {}", tui_macs::devices(count)),
            MacRow::Entry(_) => {
                if let Some(row) = rows.next() {
                    println!("{}", line(row));
                }
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// The levels of a monitoring check, with their exit codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Level {
    Ok,
    Warning,
    Critical,
    Unknown,
}

impl Level {
    fn code(self) -> u8 {
        match self {
            Self::Ok => 0,
            Self::Warning => 1,
            Self::Critical => 2,
            Self::Unknown => 3,
        }
    }

    fn word(self) -> &'static str {
        match self {
            Self::Ok => "OK",
            Self::Warning => "WARNING",
            Self::Critical => "CRITICAL",
            Self::Unknown => "UNKNOWN",
        }
    }
}

/// `wanderlan check`: the problems of this site (see
/// [`crate::problems::problems`]) as a monitoring check. Never an error:
/// what goes wrong is its answer.
pub(crate) async fn check(socket: &Path, json: bool, timeout: std::time::Duration) -> ExitCode {
    use crate::client::ClientError;
    use crate::problems::Problem;
    let reply = tokio::time::timeout(timeout, async {
        let client = connect(socket).await?;
        Ok::<Status, anyhow::Error>(client.call(Request::Status).await?)
    })
    .await;
    let (level, summary, list): (Level, String, Vec<Problem>) = match reply {
        Err(_) => (
            Level::Critical,
            format!(
                "the daemon did not answer within {}",
                times::format_duration(timeout)
            ),
            Vec::new(),
        ),
        // Not running or gone: the site does not work. Anything else (no
        // permission, no such network, the daemon cannot choose it) says
        // nothing about it.
        Ok(Err(e)) => {
            let level = match e.downcast_ref::<ClientError>() {
                Some(
                    ClientError::NotRunning { .. }
                    | ClientError::KernelTooOld { .. }
                    | ClientError::Connect { .. }
                    | ClientError::Closed
                    | ClientError::Refused(_),
                ) => Level::Critical,
                _ => Level::Unknown,
            };
            (level, format!("{e:#}"), Vec::new())
        }
        Ok(Ok(st)) => judge(&st),
    };
    answer(level, &summary, &list, json)
}

/// What `wanderlan check` says of a site with status `st`.
fn judge(st: &Status) -> (Level, String, Vec<crate::problems::Problem>) {
    use crate::problems::{Severity, problems};
    let list = problems(st);
    let level = match list.iter().map(|p| p.severity).max() {
        None => Level::Ok,
        Some(Severity::Warning) => Level::Warning,
        Some(Severity::Critical) => Level::Critical,
    };
    let summary = if list.is_empty() {
        let up = st.peers.iter().filter(|p| p.reachable).count();
        format!(
            "site {}, {up} tunnel{} up",
            st.site.as_deref().unwrap_or("?"),
            if up == 1 { "" } else { "s" }
        )
    } else {
        list.iter()
            .map(|p| p.short.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    };
    (level, summary, list)
}

/// `wanderlan check --json` of a site with status `st` (the support
/// bundle).
pub(crate) fn check_json(st: &Status) -> serde_json::Value {
    let (level, summary, list) = judge(st);
    answer_json(level, &summary, &list)
}

/// `wanderlan check` that failed before it asked the daemon (its command
/// line, `--net`): UNKNOWN, exit code 3.
pub(crate) fn check_unknown(why: &str, json: bool) -> ExitCode {
    answer(Level::Unknown, why, &[], json)
}

/// The answer of `wanderlan check --json`.
fn answer_json(
    level: Level,
    summary: &str,
    list: &[crate::problems::Problem],
) -> serde_json::Value {
    use crate::problems::Severity;
    let severity = |s: Severity| match s {
        Severity::Warning => "warning",
        Severity::Critical => "critical",
    };
    let problems: Vec<serde_json::Value> = list
        .iter()
        .map(|p| {
            serde_json::json!({
                "level": severity(p.severity),
                "short": p.short,
                "text": p.text,
            })
        })
        .collect();
    serde_json::json!({
        "level": level.word().to_lowercase(),
        "code": level.code(),
        "summary": summary,
        "problems": problems,
    })
}

/// Prints the answer of `wanderlan check` and gives its exit code.
fn answer(level: Level, summary: &str, list: &[crate::problems::Problem], json: bool) -> ExitCode {
    if json {
        let out = answer_json(level, summary, list);
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
    } else {
        println!("{}: {summary}", level.word());
        for p in list {
            println!("  {}", p.text);
        }
    }
    ExitCode::from(level.code())
}
