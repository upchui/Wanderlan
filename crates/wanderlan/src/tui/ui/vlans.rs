//! View 3: the VLANs of the network and the mapping table, or (`t`) the
//! tunnels with the VLANs each carries. Conflicts are marked from the draft's
//! diagnostics, which are recomputed on every edit.

use std::collections::{HashMap, HashSet};

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Cell, Paragraph, Row, Table, Wrap};
use wanderlan_core::config::{FieldPath, LocalVid, Severity, VlanMap, VlanSet};
use wanderlan_core::identity::SiteId;

use super::{box_interfaces, diagnostic_line, list, not_configured, severity_style, titled};
use crate::tui::app::{App, Grouped};
use crate::tui::draft::Draft;
use crate::tui::{format, theme};

pub fn draw(frame: &mut Frame, app: &App, area: Rect) {
    let Some(draft) = &app.draft else {
        not_configured(frame, area);
        return;
    };
    let own = own_vlans_line(draft);
    let [vlans, table, detail] = Layout::vertical([
        Constraint::Length(if own.is_some() { 6 } else { 5 }),
        Constraint::Min(4),
        Constraint::Length(3),
    ])
    .areas(area);
    draw_vlans(frame, app, draft, own, vlans);
    if app.vlans_tunnels {
        draw_tunnels(frame, app, draft, table, detail);
        return;
    }
    draw_maps(frame, app, draft, table);
    let selected = FieldPath::map(app.maps_selected);
    let mut lines: Vec<Line> = draft.within(&selected).map(diagnostic_line).collect();
    if lines.is_empty() {
        // Conflicts elsewhere in the table are shown right away, not only
        // when their row is selected.
        let paths: Vec<FieldPath> = (0..draft.network.maps.len()).map(FieldPath::map).collect();
        lines = paths
            .iter()
            .flat_map(|p| draft.within(p))
            .filter(|d| d.is_error())
            .map(diagnostic_line)
            .collect();
    }
    if lines.is_empty() {
        lines.push(Line::styled(
            " A mapping changes the VLAN ID on the trunk of a client; all other sites see the source VLAN.",
            theme::dim(),
        ));
    }
    lines.truncate(3);
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), detail);
}

/// The own VLANs of this site, only where it has some: no key of this view
/// sets them (the command line and the form of the site do).
fn own_vlans_line(draft: &Draft) -> Option<Line<'static>> {
    let me = draft.network.site(draft.local.self_id?)?;
    let own = me.own_vlans.as_ref()?;
    let up = me.uplink.map_or_else(String::new, |u| {
        format!(", never to {}", draft.network.label(u))
    });
    Some(Line::from(vec![
        Span::styled(
            format!(" Own VLANs of {}: ", draft.network.label(me.id)),
            theme::dim(),
        ),
        Span::styled(own.to_string(), theme::bold()),
        Span::styled(format!("  trunk and own clients only{up}"), theme::dim()),
    ]))
}

fn draw_vlans(frame: &mut Frame, app: &App, draft: &Draft, own: Option<Line<'static>>, area: Rect) {
    let restricted_by = app.restricted_by();
    let restricted_by = restricted_by.as_deref();
    let path = FieldPath::network("vlans");
    let vlans = &draft.network.vlans;
    let mut lines = vec![Line::from(vec![
        Span::styled(
            format!(" {vlans}"),
            severity_style(draft.worst_at(&path)).patch(theme::bold()),
        ),
        Span::styled(
            if vlans.is_all() {
                "  (every VLAN and the untagged traffic)".to_string()
            } else {
                format!("  ({} VLANs)", vlans.len())
            },
            theme::dim(),
        ),
    ])];
    match (draft.at(&path).next(), restricted_by) {
        (Some(d), _) => lines.push(diagnostic_line(d)),
        (None, Some(manager)) => lines.push(Line::styled(
            format!(" Only the server {manager} changes the tunnel of this site: VLANs and mappings change there."),
            theme::warn(),
        )),
        (None, None) => lines.push(Line::styled(
            " Default of every site (native = untagged); limit a site in Sites (2).",
            theme::dim(),
        )),
    }
    lines.extend(own);
    lines.push(box_interfaces::summary(app));
    let title = if restricted_by.is_some() {
        " VLANs of the network (read only) "
    } else {
        " VLANs of the network (v) "
    };
    frame.render_widget(Paragraph::new(lines).block(titled(title)), area);
}

/// A cell that is marked when a diagnostic points at it.
fn marked(text: String, severity: Option<Severity>) -> Cell<'static> {
    match severity {
        Some(s) => Cell::from(format!("{text} !")).style(theme::severity(s)),
        None => Cell::from(text),
    }
}

fn vlans_text(vlans: &VlanSet) -> String {
    if vlans.is_empty() {
        "none".into()
    } else {
        vlans.to_string()
    }
}

fn draw_tunnels(frame: &mut Frame, app: &App, draft: &Draft, area: Rect, detail: Rect) {
    let rows = app.visible_tunnels();
    let selected = app.tunnels_selected.min(rows.len().saturating_sub(1));
    let area = if app.tunnels_filter.is_shown() {
        let [filter, rest] =
            Layout::vertical([Constraint::Length(1), Constraint::Min(3)]).areas(area);
        app.tunnels_filter
            .draw(frame, filter, rows.len(), draft.tunnel_rows().len());
        rest
    } else {
        area
    };
    let header =
        Row::new(vec!["", "TUNNEL", "KIND", "DATA", "CARRIES", "LIMIT"]).style(theme::header());
    let running = app.running.as_ref().and_then(|r| r.network.as_ref());
    let table_rows: Vec<Row> = rows
        .iter()
        .map(|r| {
            let [a_id, b_id] = r.sites;
            let (a, b) = (draft.network.label(a_id), draft.network.label(b_id));
            let kind = match r.servers {
                Some(true) => "servers",
                Some(false) => "client",
                None => "-",
            };
            let carries = r
                .carries
                .as_ref()
                .map_or_else(|| "no tunnel".to_string(), vlans_text);
            let limit = r.limit.as_ref().map_or_else(|| "-".to_string(), vlans_text);
            let style = severity_style(
                r.entry
                    .and_then(|i| draft.worst_within(&FieldPath::tunnel(i))),
            );
            let before = running.and_then(|n| n.tunnel_limit(a_id, b_id));
            let marker = match (before, r.limit.as_ref()) {
                (None, Some(_)) => Span::styled("+", theme::ok()),
                (Some(x), Some(y)) if x != y => Span::styled("*", theme::warn()),
                (Some(_), None) => Span::styled("*", theme::warn()),
                _ => Span::raw(" "),
            };
            // How its packets go, with `*` where the draft switches it.
            let data = match r.servers {
                None => Line::raw("-"),
                Some(_) => {
                    let word = if r.encrypted { "encrypted" } else { "plain" };
                    let switched =
                        running.is_some_and(|n| n.tunnel_encrypted(a_id, b_id) != r.encrypted);
                    Line::from(vec![
                        Span::raw(word),
                        Span::styled(if switched { " *" } else { "" }, theme::warn()),
                    ])
                }
            };
            Row::new(vec![
                Cell::from(marker),
                Cell::from(format!("{a} – {b}")),
                Cell::from(kind),
                Cell::from(data),
                Cell::from(carries),
                Cell::from(limit),
            ])
            .style(style)
        })
        .collect();
    let limited = rows.iter().filter(|r| r.limit.is_some()).count();
    let encrypted = rows.iter().filter(|r| r.encrypted).count();
    let title = format!(
        " Tunnels: {} ({limited} limited, {encrypted} encrypted; t: mappings) ",
        rows.len()
    );
    if table_rows.is_empty() {
        frame.render_widget(
            Paragraph::new(if app.tunnels_filter.is_shown() {
                " No tunnel matches the search (/ changes it)."
            } else {
                " No tunnels: this site is alone in the network."
            })
            .style(theme::dim())
            .block(titled(title)),
            area,
        );
    } else {
        let widths = [
            Constraint::Length(1),
            Constraint::Length(27),
            Constraint::Length(8),
            Constraint::Length(11),
            Constraint::Min(10),
            Constraint::Length(14),
        ];
        let total = table_rows.len();
        let table = Table::new(table_rows, widths)
            .header(header)
            .block(titled(title))
            .row_highlight_style(theme::selected());
        list::show(
            frame,
            table,
            area,
            &app.scrolls.tunnels,
            Some(selected),
            total,
            list::BOXED,
        );
    }
    let mut lines: Vec<Line> = rows
        .get(selected)
        .and_then(|r| r.entry)
        .map(|i| {
            draft
                .within(&FieldPath::tunnel(i))
                .map(diagnostic_line)
                .collect()
        })
        .unwrap_or_default();
    lines.extend(
        draft
            .within(&FieldPath::network("forwarding"))
            .map(diagnostic_line),
    );
    let me_id = draft
        .local
        .self_id
        .unwrap_or_else(|| wanderlan_core::identity::SiteId::provisional(""));
    let me = draft.network.label(me_id);
    for (vlans, groups) in wanderlan_core::forwarding::forwarding(&draft.network, me_id).passes {
        let groups: Vec<String> = groups
            .iter()
            .map(|g| {
                g.iter()
                    .map(|id| draft.network.label(*id))
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .collect();
        lines.push(Line::styled(
            format!(
                " {me} passes VLANs {vlans} on between {}",
                groups.join(" / ")
            ),
            theme::dim(),
        ));
    }
    if lines.is_empty() {
        lines.push(Line::styled(
            " A tunnel carries the VLANs of both sites; Enter limits it, d lifts the limit, w encrypts it (W: all).",
            theme::dim(),
        ));
    }
    lines.truncate(3);
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), detail);
}

fn draw_maps(frame: &mut Frame, app: &App, draft: &Draft, area: Rect) {
    let network = &draft.network;
    let running = app.running.as_ref().and_then(|r| r.network.as_ref());
    let rows = app.map_rows();
    let total = network.maps.len();
    let shown = rows
        .iter()
        .filter(|r| matches!(r, Grouped::Entry(_)))
        .count();
    let area = if app.maps_filter.is_shown() {
        let [filter, rest] =
            Layout::vertical([Constraint::Length(1), Constraint::Min(3)]).areas(area);
        app.maps_filter.draw(frame, filter, shown, total);
        rest
    } else {
        area
    };
    let errors = (0..total)
        .filter(|&i| draft.worst_within(&FieldPath::map(i)) == Some(Severity::Error))
        .count();
    let title = match app.maps_tunnel() {
        Some(site) => format!(
            " VLAN mappings of {}: {shown} of {total} - f: next tunnel ",
            format::tunnel(network, site)
        ),
        None if errors > 0 => {
            format!(" VLAN mappings: {total} ({errors} with conflicts) - t: tunnels ")
        }
        None => format!(" VLAN mappings: {total} - t: tunnels "),
    };
    if rows.is_empty() {
        let text = if total == 0 {
            " No mappings: every site uses the VLAN IDs of the network. n adds one to the tunnel of a client."
        } else {
            " No mapping matches (/ changes the search, f the tunnel)."
        };
        frame.render_widget(
            Paragraph::new(text)
                .style(theme::dim())
                .wrap(Wrap { trim: false })
                .block(titled(title)),
            area,
        );
        return;
    }
    // The texts first: the tunnel column is as wide as its longest head
    // (at most 30), the meaning gets the rest.
    let number = |i: usize| format!("  #{}", i + 1);
    let head = |site| format::tunnel(network, site);
    let summary = |site, count: usize| match network.site(site) {
        None => "the site does not exist".to_string(),
        Some(s) if wanderlan_core::topology::is_server(s) => {
            "a server: remove them (new ones are refused)".to_string()
        }
        Some(_) => format!(
            "{count} mapping{} on the trunk of {}",
            if count == 1 { "" } else { "s" },
            network.label(site)
        ),
    };
    let mark = |i: usize, key: &str| draft.worst_at(&FieldPath::map_field(i, key));
    let tunnel_width = rows
        .iter()
        .map(|r| match r {
            Grouped::Head(site) => head(*site).chars().count(),
            Grouped::Entry(i) => number(*i).chars().count() + mark(*i, "site").map_or(0, |_| 2),
        })
        .chain(std::iter::once("TUNNEL".len()))
        .max()
        .unwrap_or_default()
        .min(30);
    let mut counts: HashMap<SiteId, usize> = HashMap::new();
    for r in &rows {
        if let Grouped::Entry(i) = r
            && let Some(m) = network.maps.get(*i)
        {
            *counts.entry(m.site).or_default() += 1;
        }
    }
    let count_of = |site| counts.get(&site).copied().unwrap_or_default();
    // What runs: the mappings, and by site the VLANs they take.
    let old = running.map(|old| {
        let maps: HashSet<&VlanMap> = old.maps.iter().collect();
        let local: HashSet<(SiteId, LocalVid)> =
            old.maps.iter().map(|m| (m.site, m.local)).collect();
        let shared: HashSet<(SiteId, u16)> = old.maps.iter().map(|m| (m.site, m.shared)).collect();
        (maps, local, shared)
    });
    let meaning_of = |r: &Grouped<usize>| match r {
        Grouped::Head(site) => summary(*site, count_of(*site)),
        Grouped::Entry(i) => network
            .maps
            .get(*i)
            .map(|m| format::map_meaning(network, m))
            .unwrap_or_default(),
    };
    // Inside the border and the scrollbar; room between the columns: two
    // spaces, as long as the longest meaning still fits.
    let inner = usize::from(area.width.saturating_sub(3));
    let longest = rows
        .iter()
        .map(|r| meaning_of(r).chars().count())
        .max()
        .unwrap_or_default();
    let fixed = 1 + tunnel_width + 11 + 11;
    let spacing: u16 = if fixed + longest + 8 <= inner { 2 } else { 1 };
    let meaning_width = inner.saturating_sub(fixed + 4 * usize::from(spacing));
    let fit = |text: &str, width: usize| list::fit(text, u16::try_from(width).unwrap_or(u16::MAX));
    let table_rows: Vec<Row> = rows
        .iter()
        .map(|r| match r {
            Grouped::Head(site) => Row::new(vec![
                Cell::from(""),
                Cell::from(Span::styled(fit(&head(*site), tunnel_width), theme::bold())),
                Cell::from(""),
                Cell::from(""),
                Cell::from(Span::styled(
                    fit(&meaning_of(r), meaning_width),
                    theme::dim(),
                )),
            ]),
            Grouped::Entry(i) => {
                let Some(map) = network.maps.get(*i) else {
                    return Row::new(Vec::<Cell>::new());
                };
                let marker = match &old {
                    Some((maps, _, _)) if maps.contains(map) => Span::raw(" "),
                    Some((_, local, shared))
                        if local.contains(&(map.site, map.local))
                            || shared.contains(&(map.site, map.shared)) =>
                    {
                        Span::styled("*", theme::warn())
                    }
                    Some(_) => Span::styled("+", theme::ok()),
                    None => Span::raw(" "),
                };
                Row::new(vec![
                    Cell::from(marker),
                    marked(number(*i), mark(*i, "site")),
                    marked(map.shared.to_string(), mark(*i, "shared")),
                    marked(map.local.to_string(), mark(*i, "local")),
                    Cell::from(fit(&meaning_of(r), meaning_width)),
                ])
                .style(severity_style(draft.worst_within(&FieldPath::map(*i))))
            }
        })
        .collect();
    let header = Row::new(vec!["", "TUNNEL", "SOURCE VLAN", "MAPPED VLAN", "MEANING"])
        .style(theme::header());
    let widths = [
        Constraint::Length(1),
        Constraint::Length(u16::try_from(tunnel_width).unwrap_or(30)),
        Constraint::Length(11),
        Constraint::Length(11),
        Constraint::Min(10),
    ];
    let selected = rows
        .iter()
        .position(|r| *r == Grouped::Entry(app.maps_selected));
    let count = table_rows.len();
    let table = Table::new(table_rows, widths)
        .column_spacing(spacing)
        .header(header)
        .block(titled(title))
        .row_highlight_style(theme::selected());
    list::show(
        frame,
        table,
        area,
        &app.scrolls.maps,
        selected,
        count,
        list::BOXED,
    );
}
