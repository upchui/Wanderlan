//! View 1: this site, live status of the direct peers, all sites.

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Cell, Paragraph, Row, Table, Wrap};
use wanderlan_core::api::{PeerStatus, PortState, SiteState, SiteSummary, Status, TuningState};
use wanderlan_core::topology;

use super::{health_style, list, port_state, titled, wrapped_rows};
use crate::tui::app::{App, View};
use crate::tui::{format, theme};

/// Seconds without a reply after which a reachable peer counts as degraded.
const LATE_REPLY_SECS: u64 = 15;

/// Overall state of a peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Health {
    /// Reachable, port up, same configuration.
    Good,
    /// Reachable but something is off.
    Degraded,
    /// Unreachable or blocked.
    Bad,
}

/// Classifies a peer for colouring.
pub fn health(peer: &PeerStatus) -> Health {
    if !peer.reachable || peer.port_state == PortState::Blocked {
        Health::Bad
    } else if peer.port_state != PortState::Up
        || peer.in_sync == Some(false)
        || peer.refused.is_some()
        || peer.sync_error.is_some()
        || peer.last_reply_secs.is_some_and(|s| s > LATE_REPLY_SECS)
    {
        Health::Degraded
    } else {
        Health::Good
    }
}

pub fn draw(frame: &mut Frame, app: &App, status: &Status, area: Rect) {
    let want_peers = u16::try_from(status.peers.len().max(1) + 3).unwrap_or(u16::MAX);
    let want_sites = u16::try_from(status.sites.len().max(1) + 3).unwrap_or(u16::MAX);
    // Header lines wrap instead of being cut, in about a third of the view
    // at most (more where the lists leave room): the peers stay in view
    // however many problems there are.
    let room = (area.height / 3).max(
        area.height
            .saturating_sub(want_peers.saturating_add(want_sites)),
    );
    let header = capped(
        header_lines(app, status),
        area.width,
        usize::from(room.max(1)),
    );
    let head_height = u16::try_from(wrapped_rows(&header, area.width)).unwrap_or_default();
    // The traffic of all tunnels, where there is room for it besides the
    // lists.
    let graph_height = if area.height.saturating_sub(head_height) >= GRAPH_FROM {
        GRAPH_HEIGHT
    } else {
        0
    };
    let rest = area.height.saturating_sub(head_height + graph_height);
    // Both lists get what they need if it fits, otherwise a share of it.
    let peers_height = if want_peers.saturating_add(want_sites) <= rest {
        want_peers
    } else {
        let share = u32::from(rest) * u32::from(want_peers)
            / (u32::from(want_peers) + u32::from(want_sites)).max(1);
        // The peers (the live state) get at least half.
        u16::try_from(share)
            .unwrap_or(want_peers)
            .max(rest / 2)
            .clamp(4.min(rest), want_peers)
    };
    let [head, graph, peers, sites] = Layout::vertical([
        Constraint::Length(head_height),
        Constraint::Length(graph_height),
        Constraint::Length(peers_height),
        Constraint::Min(4),
    ])
    .areas(area);
    frame.render_widget(Paragraph::new(header).wrap(Wrap { trim: false }), head);
    if graph_height > 0 {
        super::graph::traffic(
            frame,
            graph,
            "All tunnels",
            &app.recorded.total.iter().copied().collect::<Vec<_>>(),
            app.recorded.step_ms(),
            app.recorded.now_ms,
            app.graph_range,
        );
    }
    draw_peers(frame, app, status, peers);
    draw_sites(frame, app, status, sites);
}

/// How much a line of the header matters where they do not all fit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Weight {
    /// The site itself: always there.
    Site,
    /// A problem that keeps the network from working.
    Critical,
    /// A problem worth a look.
    Warning,
    /// What runs, as it should.
    Info,
}

/// `lines` in `rows` rows at most, wrapped at `width`, in their order:
/// where they do not all fit, the site, then the problems (the worst
/// first), then the rest as far as there is room, and how many more there
/// are.
fn capped(lines: Vec<(Weight, Line<'static>)>, width: u16, rows: usize) -> Vec<Line<'static>> {
    let height = |line: &Line<'static>| wrapped_rows(std::slice::from_ref(line), width);
    if lines.iter().map(|(_, l)| height(l)).sum::<usize>() <= rows {
        return lines.into_iter().map(|(_, l)| l).collect();
    }
    let mut order: Vec<usize> = (0..lines.len()).collect();
    order.sort_by_key(|&i| lines[i].0);
    // One row is for the note.
    let mut room = rows.saturating_sub(1);
    let mut kept = vec![false; lines.len()];
    for i in order {
        let h = height(&lines[i].1);
        if h <= room {
            room -= h;
            kept[i] = true;
        }
    }
    let left: Vec<Weight> = lines
        .iter()
        .zip(&kept)
        .filter(|(_, k)| !**k)
        .map(|((w, _), _)| *w)
        .collect();
    let problems = left.iter().filter(|w| **w < Weight::Info).count();
    let mut out: Vec<Line<'static>> = lines
        .into_iter()
        .zip(kept)
        .filter_map(|((_, line), k)| k.then_some(line))
        .collect();
    let plural = |n: usize| if n == 1 { "" } else { "s" };
    let of_them = match problems {
        0 => String::new(),
        n => format!(" ({n} problem{})", plural(n)),
    };
    out.push(Line::styled(
        format!(
            " … {} more line{}{of_them}: `wanderlan status` shows all of them",
            left.len(),
            plural(left.len())
        ),
        if problems > 0 {
            theme::warn()
        } else {
            theme::dim()
        },
    ));
    out
}

fn header_lines(app: &App, status: &Status) -> Vec<(Weight, Line<'static>)> {
    let mut lines = Vec::new();
    match &status.site {
        Some(site) => {
            let value = |v: &Option<String>| v.clone().unwrap_or_else(|| "?".into());
            let role = status
                .sites
                .iter()
                .find(|s| s.is_self)
                .map_or_else(String::new, |s| {
                    format::role(s.uplink.as_deref(), format::serves(&status.sites, &s.name))
                });
            lines.push((Weight::Site, Line::from(vec![
                Span::styled(format!(" {site}"), theme::bold()),
                Span::styled(format!("  {role}"), theme::title()),
                Span::styled("  address ", theme::dim()),
                Span::raw(both(&value(&status.address), status.second_address.as_ref())),
                Span::styled("  trunk ", theme::dim()),
                Span::raw(if status.trunk_ports.len() > 1 {
                    status.trunk_ports.join(", ")
                } else {
                    value(&status.trunk)
                }),
                Span::styled("  VLANs ", theme::dim()),
                Span::raw(value(&status.vlans)),
            ])));
        }
        None => lines.push((Weight::Site, Line::styled(
            format!(
                " This site is not configured yet. Press {} to start a new network or join one.",
                View::Setup.key()
            ),
            theme::warn(),
        ))),
    }
    if status.site.is_some() && !status.online {
        let how = app.restricted_by().map_or_else(
            || "Sites (2): o, then a".to_string(),
            |manager| format!("only its server {manager} takes it online: ask there"),
        );
        lines.push((
            Weight::Warning,
            Line::styled(
                format!(" This site is OFFLINE: its tunnels stay down ({how})."),
                theme::warn(),
            ),
        ));
    }
    // Other sites that are offline (a site that just joined starts so).
    let offline: Vec<&str> = status
        .sites
        .iter()
        .filter(|s| !s.online && !s.is_self)
        .map(|s| s.name.as_str())
        .collect();
    if !offline.is_empty() {
        lines.push((
            Weight::Warning,
            Line::from(vec![
                Span::styled(format!(" Offline: {}", offline.join(", ")), theme::warn()),
                Span::styled("  (o on the site below takes it online)", theme::dim()),
            ]),
        ));
    }
    if let Some(manager) = app.restricted_by() {
        lines.push((Weight::Info, Line::styled(
            format!(" Only the server {manager} changes the tunnel of this site: VLANs, mappings and online state change there."),
            theme::warn(),
        )));
    }
    let (state, style) = match status.state {
        SiteState::Running => ("running", theme::ok()),
        SiteState::Error => ("error", theme::bad()),
        SiteState::Unconfigured => ("not configured", theme::warn()),
    };
    lines.push((
        Weight::Info,
        Line::from(vec![
            Span::styled(" state ", theme::dim()),
            Span::styled(state, style),
            Span::styled("  network revision ", theme::dim()),
            Span::raw(format!(
                "{} ({})",
                status.revision,
                format::short_fingerprint(&status.fingerprint)
            )),
            // The identity of this box (what the other sites know it by).
            Span::styled("  identity ", theme::dim()),
            Span::raw(
                status
                    .site_id
                    .as_deref()
                    .and_then(|t| t.parse::<wanderlan_core::identity::SiteId>().ok())
                    .map_or_else(|| "-".to_string(), |id| id.fingerprint()),
            ),
            Span::styled("  daemon ", theme::dim()),
            Span::raw(status.version.clone()),
        ]),
    ));
    // How far the network signs its changes (see `wanderlan status`).
    if let Some(sig) = &status.signatures
        && let Some((_, line)) = lines.last_mut()
    {
        line.spans
            .push(Span::styled("  signed changes ", theme::dim()));
        line.spans.push(if sig.stage >= 2 {
            Span::raw("stage 2")
        } else {
            Span::styled(
                format!("stage 1 ({} of {} parts)", sig.signed, sig.units),
                theme::warn(),
            )
        });
    }
    if !status.peers.is_empty() {
        let rx: u64 = status.peers.iter().map(|p| p.rx_bps).sum();
        let tx: u64 = status.peers.iter().map(|p| p.tx_bps).sum();
        let mut spans = vec![
            Span::styled(" tunnels ", theme::dim()),
            Span::styled(format!("in {}bit/s", format::rate(rx)), theme::ok()),
            Span::styled(format!("  out {}bit/s", format::rate(tx)), theme::warn()),
        ];
        if let Some(t) = status.trunks.first() {
            spans.push(Span::styled(format!("  trunk {} ", t.name), theme::dim()));
            spans.push(Span::raw(format!(
                "in {}bit/s out {}bit/s",
                format::rate(t.rx_bps),
                format::rate(t.tx_bps)
            )));
        }
        spans.push(Span::styled("  (Enter: details)", theme::dim()));
        lines.push((Weight::Info, Line::from(spans)));
        // Further trunks (tunnels with a trunk of their own).
        for t in status.trunks.iter().skip(1) {
            let peers: Vec<&str> = status
                .peers
                .iter()
                .filter(|p| p.trunk.split('+').any(|port| port == t.name))
                .map(|p| p.name.as_str())
                .collect();
            let of = if status.trunk_ports.contains(&t.name) {
                "  a port of the default trunk".to_string()
            } else {
                format!("  segment of {}", peers.join(", "))
            };
            lines.push((
                Weight::Info,
                Line::from(vec![
                    Span::styled(format!(" trunk {} ", t.name), theme::dim()),
                    Span::raw(format!(
                        "in {}bit/s out {}bit/s",
                        format::rate(t.rx_bps),
                        format::rate(t.tx_bps)
                    )),
                    Span::styled(of, theme::dim()),
                ]),
            ));
        }
    }
    // What the VLAN rules of a trunk dropped (only where they did).
    for t in &status.trunks {
        for note in t.mapped_drops_note().into_iter().chain(t.hop_note()) {
            lines.push((
                Weight::Info,
                Line::styled(format!(" Trunk {}: {note}", t.name), theme::dim()),
            ));
        }
    }
    if !status.missing_ports.is_empty() {
        lines.push((
            Weight::Warning,
            Line::styled(
                format!(
                    " Trunk port {} missing (unplugged?); the other ports keep working",
                    status.missing_ports.join(", ")
                ),
                theme::warn(),
            ),
        ));
    }
    match (&app.invitation, status.invites) {
        (_, 0) => {}
        (Some(inv), _) => {
            let mut commands = inv.commands(false);
            commands.extend(inv.commands(true));
            let mut line = vec![
                Span::styled(" Invitation: ", theme::warn()),
                Span::styled(
                    commands.first().copied().unwrap_or_default().to_string(),
                    theme::bold(),
                ),
            ];
            if let more @ 1.. = commands.len().saturating_sub(1) {
                let more = format!("  or at {more} more address(es) (Sites: I)");
                line.push(Span::styled(more, theme::dim()));
            }
            lines.push((Weight::Info, Line::from(line)));
        }
        (None, n) => lines.push((
            Weight::Info,
            Line::from(vec![
                Span::styled(format!(" {n} open invitation(s)"), theme::warn()),
                Span::styled("  (Sites: I)", theme::dim()),
            ]),
        )),
    }
    // Optimizations that run now: about 30 s of full load on the transport.
    for peer in &status.peers {
        let Some(t) = peer
            .tuning
            .as_ref()
            .filter(|t| t.state == TuningState::Running)
        else {
            continue;
        };
        let who = if t.by_peer {
            format!(" ⟳ {} is optimizing the tunnel to this site", peer.name)
        } else {
            format!(" ⟳ Optimizing the tunnel to {}", peer.name)
        };
        lines.push((
            Weight::Info,
            Line::from(vec![
                Span::styled(who, theme::title().patch(theme::bold())),
                Span::styled(
                    format!(
                        ": RPS off/on, both ways, {} s of ~{} s",
                        t.age_secs,
                        wanderlan_core::api::TUNING_SECONDS
                    ),
                    theme::title(),
                ),
                Span::styled("  (full load on the transport meanwhile)", theme::dim()),
            ]),
        ));
    }
    // Tunnels not built: an identity collides with another one.
    for collision in &status.collisions {
        lines.push((
            Weight::Critical,
            Line::styled(
                format!(" Tunnel not built, its identity collides: {collision}"),
                theme::bad(),
            ),
        ));
    }
    // Tunnel ports are unblocked at their peer row, trunk ports with U.
    let (tunnels, trunks): (Vec<&String>, Vec<&String>) = status
        .blocked
        .iter()
        .partition(|b| status.peers.iter().any(|p| p.port == **b));
    for (ports, how) in [(tunnels, "  (peer row: u)"), (trunks, "  (trunk: U)")] {
        if !ports.is_empty() {
            let names: Vec<String> = ports.iter().map(|p| status.blocked_label(p)).collect();
            lines.push((
                Weight::Critical,
                Line::from(vec![
                    Span::styled(" Blocked by the loop guard: ", theme::bad()),
                    Span::styled(names.join("; "), theme::bad().patch(theme::bold())),
                    Span::styled(how, theme::dim()),
                ]),
            ));
        }
    }
    if let Some(e) = &status.last_error {
        lines.push((
            Weight::Critical,
            Line::styled(format!(" Last error: {e}"), theme::bad()),
        ));
    }
    if let Some(problem) = &status.sync_problem {
        lines.push((
            Weight::Warning,
            Line::styled(format!(" {problem}"), theme::warn()),
        ));
    }
    if let Some(problem) = &status.address_problem {
        lines.push((
            Weight::Warning,
            Line::styled(format!(" {problem}"), theme::warn()),
        ));
    }
    // WireGuard that does not get through, with the port to open (as a
    // sentence).
    for problem in status
        .peers
        .iter()
        .filter_map(PeerStatus::wireguard_problem)
    {
        lines.push((
            Weight::Warning,
            Line::styled(
                format!(" {}", wanderlan_core::api::sentence(&problem)),
                theme::warn(),
            ),
        ));
    }
    if let Some(why) = &status.guard_problem {
        lines.push((
            Weight::Warning,
            Line::styled(
                format!(" Other users of the box are not kept from the tunnels: {why}"),
                theme::warn(),
            ),
        ));
    }
    if let Some(problem) = &status.firewall_problem {
        lines.push((
            Weight::Warning,
            Line::styled(
                format!(" {}", wanderlan_core::api::sentence(problem)),
                theme::warn(),
            ),
        ));
    }
    // Sites added by hand: the identity their box offers waits for a user
    // to confirm it; one online without any came from before 1.5.2.
    for peer in status.peers.iter().filter(|p| p.offered_identity.is_some()) {
        lines.push((
            Weight::Warning,
            Line::from(vec![
                Span::styled(
                    format!(" {} offers an identity, not confirmed yet", peer.name),
                    theme::warn(),
                ),
                Span::styled("  (Sites: o shows it)", theme::dim()),
            ]),
        ));
    }
    for site in status
        .sites
        .iter()
        .filter(|s| s.online && !s.is_self && s.id.is_none())
    {
        lines.push((Weight::Warning, Line::styled(
            format!(
                " {0} is online without a confirmed identity (`wanderlan online {0} --identity <key>`)",
                site.name
            ),
            theme::warn(),
        )));
    }
    for suspect in &status.suspect_macs {
        lines.push((
            Weight::Warning,
            Line::styled(format!(" {suspect}"), theme::warn()),
        ));
    }
    for conflict in &status.conflicts {
        lines.push((
            Weight::Warning,
            Line::styled(
                format!(" Left out, another network of this box has it: {conflict}"),
                theme::warn(),
            ),
        ));
    }
    for warning in status.shared_switch.iter().filter_map(|s| s.warning()) {
        lines.push((
            Weight::Warning,
            Line::styled(format!(" {warning}"), theme::warn()),
        ));
    }
    for note in wanderlan_core::api::SharedSwitch::notes(&status.shared_switch) {
        lines.push((Weight::Info, Line::styled(format!(" {note}"), theme::dim())));
    }
    lines
}

fn config_cell(peer: &PeerStatus) -> String {
    use wanderlan_core::api::IdentityState;
    if peer.refused.is_some() {
        return "refused".into();
    }
    if peer.sync_error.is_some() {
        return "not applied".into();
    }
    match peer.identity_state {
        Some(IdentityState::WrongKey) => return "wrong key".into(),
        Some(IdentityState::Waiting) => return "no key yet".into(),
        _ => {}
    }
    match (peer.revision, peer.in_sync) {
        (Some(r), Some(true)) => format!("r{r} ok"),
        (Some(r), Some(false)) => format!("r{r} diff"),
        (Some(r), None) => format!("r{r}"),
        (None, _) => "-".into(),
    }
}

/// `own`: this site's version, where the table shows the versions.
fn peer_row(
    peer: &PeerStatus,
    wide: bool,
    own: Option<&str>,
    load: Option<String>,
) -> Row<'static> {
    let opt = |v: Option<String>| v.unwrap_or_else(|| "-".into());
    let reply = if peer.reachable {
        opt(peer.last_reply_secs.map(format::age))
    } else {
        "lost".into()
    };
    let mut cells = vec![
        Cell::from(peer.name.clone()),
        Cell::from(port_state(peer.port_state)),
        Cell::from(reply),
        Cell::from(opt(peer.rtt_ms.map(format::rtt))),
        Cell::from(opt(peer.pmtu.map(|v| v.to_string()))),
        Cell::from(opt(peer.mss.map(|v| v.to_string()))),
        Cell::from(Line::raw(peer.macs.to_string()).right_aligned()),
        Cell::from(Line::raw(format::rate(peer.rx_bps)).right_aligned()),
        Cell::from(Line::raw(format::rate(peer.tx_bps)).right_aligned()),
    ];
    if let Some(load) = load {
        cells.push(Cell::from(Span::styled(load, theme::title())));
    }
    if peer
        .tuning
        .as_ref()
        .is_some_and(|t| t.state == TuningState::Running)
    {
        cells.push(Cell::from(Span::styled(
            "tuning…",
            theme::title().patch(theme::bold()),
        )));
    } else {
        cells.push(Cell::from(config_cell(peer)));
    }
    if wide {
        cells.push(Cell::from(peer.vlans.clone()));
    }
    if let Some(own) = own {
        let version = peer.version_label();
        cells.push(Cell::from(if peer.other_version(own).is_some() {
            Span::styled(version.to_string(), theme::warn())
        } else {
            Span::raw(version.to_string())
        }));
    }
    if wide {
        cells.push(Cell::from(peer.trunk.clone()));
    }
    Row::new(cells).style(health_style(peer))
}

/// From this width on, the peer table also shows VLANs and trunk.
const WIDE: u16 = 110;
/// From this width on, it shows the version of each peer too.
const VERSION_FROM: u16 = 128;
/// From this width on, it shows the load of each tunnel over time.
const LOAD_FROM: u16 = 88;
/// Rows of the graph of all tunnels.
const GRAPH_HEIGHT: u16 = 9;
/// From this height (below the head) on, the overview shows it.
const GRAPH_FROM: u16 = 26;

/// The traffic (in + out) of each peer's tunnel over the time range, in
/// `width` characters, all on one scale: who has load stands out.
fn loads(app: &App, status: &Status, width: usize) -> Vec<String> {
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let parts: Vec<Vec<Option<u64>>> = status
        .peers
        .iter()
        .map(|p| {
            let points: Vec<_> = app
                .recorded
                .peers
                .get(&p.name)
                .map(|r| r.traffic.iter().copied().collect())
                .unwrap_or_default();
            super::graph::grid(
                &points,
                app.recorded.step_ms(),
                app.graph_range.ms(),
                width,
                app.recorded.now_ms,
                |t: &wanderlan_core::api::TrafficPoint| t.0,
                |t| Some(((t.1 + t.2) as f64, 0.0)),
            )
            .into_iter()
            .map(|b| b.map(|(v, _)| v as u64))
            .collect()
        })
        .collect();
    // A round scale: it changes only when a peak comes or goes.
    #[allow(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss
    )]
    let max = super::graph::nice(parts.iter().flatten().flatten().copied().max().unwrap_or(0) as f64)
        as u64;
    parts
        .iter()
        .map(|values| super::graph::spark(values, max))
        .collect()
}

fn draw_peers(frame: &mut Frame, app: &App, status: &Status, area: Rect) {
    let wide = area.width >= WIDE;
    let own = (area.width >= VERSION_FROM).then_some(status.version.as_str());
    let load_width: u16 = if wide {
        16
    } else if area.width >= LOAD_FROM {
        10
    } else {
        0
    };
    let mut names = vec![
        "PEER", "PORT", "REPLY", "RTT", "PMTU", "MSS", "MACS", "RX b/s", "TX b/s",
    ];
    if load_width > 0 {
        names.push("LOAD");
    }
    names.push("CONFIG");
    if wide {
        names.push("VLANS");
    }
    if own.is_some() {
        names.push("VERSION");
    }
    if wide {
        names.push("TRUNK");
    }
    let header = Row::new(names).style(theme::header());
    let mut loads = if load_width > 0 {
        loads(app, status, usize::from(load_width))
    } else {
        Vec::new()
    }
    .into_iter();
    let rows: Vec<Row> = if status.peers.is_empty() {
        vec![Row::new(vec![Cell::from("no direct peers")]).style(theme::dim())]
    } else {
        status
            .peers
            .iter()
            .map(|p| peer_row(p, wide, own, loads.next()))
            .collect()
    };
    let mut widths = vec![
        Constraint::Length(12),
        Constraint::Length(7),
        Constraint::Length(5),
        Constraint::Length(6),
        Constraint::Length(4),
        Constraint::Length(4),
        Constraint::Length(4),
        Constraint::Length(6),
        Constraint::Length(6),
    ];
    if load_width > 0 {
        widths.push(Constraint::Length(load_width));
    }
    widths.push(if wide {
        Constraint::Length(12)
    } else {
        Constraint::Min(7)
    });
    if wide {
        widths.push(Constraint::Length(14));
    }
    if own.is_some() {
        widths.push(Constraint::Length(8));
    }
    if wide {
        widths.push(Constraint::Min(8));
    }
    let table = Table::new(rows, widths)
        .header(header)
        .block(titled(" Direct peers (live) "))
        .row_highlight_style(theme::selected());
    let selected = (app.overview_selected < status.peers.len()).then_some(app.overview_selected);
    list::show(
        frame,
        table,
        area,
        &app.scrolls.peers,
        selected,
        status.peers.len(),
        list::BOXED,
    );
}

/// A site's address, with the one of the other family behind it.
fn both(address: &str, second: Option<&String>) -> String {
    match second {
        Some(second) => format!("{address}, {second}"),
        None => address.to_string(),
    }
}

/// How traffic reaches a site from here.
fn link(status: &Status, site: &SiteSummary) -> (String, Style) {
    if site.is_self {
        return ("this site".into(), theme::bold());
    }
    if let Some(peer) = status.peers.iter().find(|p| p.name == site.name) {
        return (
            format!("tunnel {}", port_state(peer.port_state)),
            health_style(peer),
        );
    }
    if site.direct {
        return ("tunnel".into(), Style::new());
    }
    match &site.via {
        Some(hop) => (format!("via {hop}"), theme::dim()),
        None => ("-".into(), theme::dim()),
    }
}

fn draw_sites(frame: &mut Frame, app: &App, status: &Status, area: Rect) {
    let header = Row::new(vec!["SITE", "ADDRESS", "VLANS", "ROLE", "LINK"]).style(theme::header());
    let pairs: Vec<(&str, Option<&str>)> = status
        .sites
        .iter()
        .map(|s| (s.name.as_str(), s.uplink.as_deref()))
        .collect();
    // Widths from the texts; the VLANs get the rest, "…" where cut.
    let entries: Vec<(Vec<String>, Style)> = topology::tree_order_by(&pairs)
        .into_iter()
        .filter_map(|(i, depth)| status.sites.get(i).map(|s| (s, depth)))
        .map(|(site, depth)| {
            let (link, style) = link(status, site);
            (
                vec![
                    topology::tree_name(&site.name, depth),
                    both(&site.address, site.second_address.as_ref()),
                    site.vlans.clone(),
                    format::role(
                        site.uplink.as_deref(),
                        format::serves(&status.sites, &site.name),
                    ),
                    link,
                ],
                style,
            )
        })
        .collect();
    let headers = ["SITE", "ADDRESS", "VLANS", "ROLE", "LINK"];
    let texts: Vec<Vec<String>> = entries.iter().map(|e| e.0.clone()).collect();
    let widths = list::fit_widths(
        area.width.saturating_sub(3),
        &headers,
        &texts,
        // An address of IPv6 takes up to 39 characters.
        &[16, 39, 40, 30, 16],
        2,
    );
    let rows: Vec<Row> = entries
        .into_iter()
        .map(|(texts, style)| {
            let cell = |c: usize| list::fit(&texts[c], widths[c]);
            Row::new(vec![
                Cell::from(cell(0)),
                Cell::from(cell(1)),
                Cell::from(cell(2)),
                Cell::from(cell(3)),
                Cell::from(cell(4)).style(style),
            ])
        })
        .collect();
    let widths: Vec<Constraint> = widths.into_iter().map(Constraint::Length).collect();
    let title = format!(" Network: {} sites (Enter: show) ", status.sites.len());
    let total = rows.len();
    let selected = app
        .overview_selected
        .checked_sub(status.peers.len())
        .filter(|i| *i < total);
    let table = Table::new(rows, widths)
        .header(header)
        .block(titled(title))
        .row_highlight_style(theme::selected());
    list::show(
        frame,
        table,
        area,
        &app.scrolls.network,
        selected,
        total,
        list::BOXED,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tui::fixtures;

    #[test]
    fn health_classes() {
        let peers = fixtures::status().peers;
        let by_name = |n: &str| peers.iter().find(|p| p.name == n).unwrap();
        assert_eq!(health(by_name("office")), Health::Good);
        assert_eq!(health(by_name("lab")), Health::Bad);
        assert_eq!(health(by_name("cabin")), Health::Degraded);
        assert_eq!(health(by_name("shop")), Health::Bad);
    }

    #[test]
    fn sites_without_a_tunnel_show_the_next_hop() {
        let mut status = fixtures::status();
        let mut far = status.sites[1].clone();
        far.name = "far".into();
        far.direct = false;
        far.uplink = Some("office".into());
        far.via = Some("office".into());
        status.sites.push(far.clone());
        assert_eq!(link(&status, &far).0, "via office");
        assert_eq!(
            format::role(far.uplink.as_deref(), false),
            "client of office"
        );
        // A client with clients of its own is a server for them.
        let mut below = far.clone();
        below.name = "below".into();
        below.uplink = Some("far".into());
        status.sites.push(below);
        assert!(format::serves(&status.sites, "far"));
        assert_eq!(
            format::role(far.uplink.as_deref(), true),
            "client of office + server"
        );
    }
}
