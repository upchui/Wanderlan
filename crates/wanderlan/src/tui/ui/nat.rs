//! View 8: NAT, the port forwards of the clients. A port of the uplink of
//! a client leads to a device of one of its VLANs; for this site with
//! whether it is open now.

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Cell, Paragraph, Row, Table, Wrap};
use wanderlan_core::api::{ForwardStatus, Status};
use wanderlan_core::config::{FieldPath, Forward, Network};
use wanderlan_core::identity::SiteId;

use super::{diagnostic_line, list, not_configured, severity_style, titled};
use crate::tui::app::{App, Grouped};
use crate::tui::{format, theme};

pub fn draw(frame: &mut Frame, app: &App, area: Rect) {
    let Some(draft) = &app.draft else {
        not_configured(frame, area);
        return;
    };
    let [uplinks, table_rect, detail] = Layout::vertical([
        Constraint::Length(4),
        Constraint::Min(4),
        Constraint::Length(3),
    ])
    .areas(area);
    draw_uplinks(frame, app, uplinks);

    let network = &draft.network;
    let me = draft.local.self_id;
    let running = app.running.as_ref().and_then(|r| r.network.as_ref());
    let rows = app.forward_rows();
    let grouped = app.forward_list();
    let selected = app.forwards_selected.min(rows.len().saturating_sub(1));
    let total: usize = network.sites.iter().map(|s| s.forward.len()).sum();
    let table_rect = if app.forwards_filter.is_shown() {
        let [filter, rest] =
            Layout::vertical([Constraint::Length(1), Constraint::Min(3)]).areas(table_rect);
        app.forwards_filter.draw(frame, filter, rows.len(), total);
        rest
    } else {
        table_rect
    };
    // Wide enough: the senders too.
    let wide = table_rect.width >= 100;
    let mut columns = vec![
        "",
        "TUNNEL / FORWARD",
        "PROTO",
        "OUTSIDE",
        "DEVICE",
        "VLAN",
        "STATE",
    ];
    if wide {
        columns.push("FROM");
    }
    let header = Row::new(columns).style(theme::header());
    let head = |site| format::tunnel(network, site);
    let name = |site: SiteId, i: usize| {
        let f = network.site(site).and_then(|s| s.forward.get(i));
        match f.and_then(|f| f.name.as_deref()) {
            Some(n) => format!("  {n}"),
            None => format!("  forward {}", i + 1),
        }
    };
    let first_width = grouped
        .iter()
        .map(|r| match r {
            Grouped::Head(site) => head(*site).chars().count(),
            Grouped::Entry((site, i)) => name(*site, *i).chars().count(),
        })
        .chain(std::iter::once("TUNNEL / FORWARD".len()))
        .max()
        .unwrap_or_default()
        .min(24);
    let first = |text: &str| list::fit(text, u16::try_from(first_width).unwrap_or(24));
    let table_rows: Vec<Row> = grouped
        .iter()
        .map(|r| {
            let (site, i) = match r {
                Grouped::Head(site) => {
                    let count = grouped
                        .iter()
                        .filter(|r| matches!(r, Grouped::Entry((s, _)) if s == site))
                        .count();
                    let what = match network.site(*site) {
                        // A server forwards nothing (the validation says so).
                        Some(s) if wanderlan_core::topology::is_server(s) => "ignored".to_string(),
                        _ => format!("{count} forward{}", if count == 1 { "" } else { "s" }),
                    };
                    return Row::new(vec![
                        Cell::from(""),
                        Cell::from(Span::styled(first(&head(*site)), theme::bold())),
                        Cell::from(""),
                        Cell::from(Span::styled(what, theme::dim())),
                    ]);
                }
                Grouped::Entry(entry) => *entry,
            };
            let index = network
                .sites
                .iter()
                .position(|s| s.id == site)
                .unwrap_or_default();
            let Some(f) = network.site(site).and_then(|s| s.forward.get(i)) else {
                return Row::new(vec![Cell::from("")]);
            };
            let applied = running
                .and_then(|n| n.site(site))
                .map(|s| s.forward.contains(f));
            let marker = match applied {
                Some(true) => Span::raw(" "),
                Some(false) => Span::styled("*", theme::warn()),
                None => Span::raw(" "),
            };
            let state = state(f, site, me, running, app.status.as_ref());
            let mut cells = vec![
                Cell::from(marker),
                Cell::from(first(&name(site, i))),
                Cell::from(f.proto.label()),
                Cell::from(f.ports.to_string()),
                Cell::from(f.target()),
                Cell::from(format::vlan_id(f.vlan)),
                Cell::from(state),
            ];
            if wide {
                cells.push(Cell::from(wanderlan_core::forward::from_text(&f.from)));
            }
            let row = Row::new(cells);
            let worst = draft.worst_within(&FieldPath::site_field(index, &format!("forward.{i}")));
            if worst.is_none() && !f.enabled {
                row.style(theme::dim())
            } else {
                row.style(severity_style(worst))
            }
        })
        .collect();
    let count = table_rows.len();
    let device = if wide {
        let longest = rows
            .iter()
            .filter_map(|(s, i)| network.site(*s).and_then(|s| s.forward.get(*i)))
            .map(|f| f.target().chars().count())
            .max()
            .unwrap_or_default();
        Constraint::Length(u16::try_from(longest.clamp(6, 41)).unwrap_or(41))
    } else {
        Constraint::Min(14)
    };
    let mut widths = vec![
        Constraint::Length(1),
        Constraint::Length(u16::try_from(first_width).unwrap_or(24)),
        Constraint::Length(7),
        Constraint::Length(11),
        device,
        Constraint::Length(6),
        Constraint::Length(6),
    ];
    if wide {
        widths.push(Constraint::Min(8));
    }
    let title = match app.forwards_tunnel() {
        Some(site) => format!(
            " NAT: port forwards of {}: {} of {total} - f: next tunnel ",
            format::tunnel(network, site),
            rows.len()
        ),
        None => format!(" NAT: port forwards: {total} "),
    };
    let table = Table::new(table_rows, widths)
        .header(header)
        .block(titled(title.clone()))
        .row_highlight_style(theme::selected());
    if total == 0 {
        frame.render_widget(
            Paragraph::new(vec![
                Line::raw(""),
                Line::styled(" No port is forwarded.", theme::dim()),
                Line::styled(
                    " n forwards a port of a client's uplink to a device of one of its VLANs.",
                    theme::dim(),
                ),
            ])
            .block(titled(" NAT: port forwards ")),
            table_rect,
        );
    } else if count == 0 {
        frame.render_widget(
            Paragraph::new(" No port forward matches (/ changes the search, f the tunnel).")
                .style(theme::dim())
                .block(titled(title)),
            table_rect,
        );
    } else {
        let row = rows
            .get(selected)
            .and_then(|f| grouped.iter().position(|r| *r == Grouped::Entry(*f)));
        list::show(
            frame,
            table,
            table_rect,
            &app.scrolls.forwards,
            row,
            count,
            list::BOXED,
        );
    }

    // The selected forward: its problems, how it is on this box, and what
    // else it says.
    let mut lines: Vec<Line> = Vec::new();
    if let Some(&(site, i)) = rows.get(selected)
        && let Some(f) = network.site(site).and_then(|s| s.forward.get(i))
    {
        if let Some(index) = network.sites.iter().position(|s| s.id == site) {
            let path = FieldPath::site_field(index, &format!("forward.{i}"));
            lines.extend(draft.within(&path).map(diagnostic_line));
        }
        if let Some(live) = live_of(f, site, me, running, app.status.as_ref()) {
            match (&live.reason, live.active) {
                (_, true) => lines.push(Line::styled(
                    format!(
                        " Open at {}{}",
                        live.uplink.as_deref().unwrap_or("?"),
                        if live.addresses.is_empty() {
                            String::new()
                        } else {
                            format!(" ({})", live.addresses.join(", "))
                        }
                    ),
                    theme::ok(),
                )),
                (Some(why), false) => {
                    lines.push(Line::styled(format!(" Not open: {why}"), theme::warn()));
                }
                (None, false) => {}
            }
            lines.extend(
                live.notes
                    .iter()
                    .map(|n| Line::styled(format!(" {n}"), theme::warn())),
            );
        }
        lines.push(Line::styled(about(f, site, network), theme::dim()));
    }
    if lines.is_empty() {
        lines.push(Line::styled(
            " As a router at home: a port of the uplink of a client leads to a device of a VLAN at its trunk.",
            theme::dim(),
        ));
    }
    lines.truncate(3);
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), detail);
}

/// What the configuration says of a forward besides its columns.
fn about(f: &Forward, site: SiteId, network: &Network) -> String {
    let uplink = match (
        &f.uplink,
        network.site(site).and_then(|s| s.breakout.get(&f.vlan)),
    ) {
        (Some(u), _) => format!("comes in at {u}"),
        (None, Some(b)) => format!(
            "comes in at {} (the breakout of VLAN {})",
            b.uplink.as_deref().unwrap_or("the default route"),
            f.vlan
        ),
        (None, None) => "comes in at the default route".to_string(),
    };
    format!(
        " From {}; {uplink}; NAT reflection {}{}",
        wanderlan_core::forward::from_text(&f.from),
        if f.reflection { "on" } else { "off" },
        if f.enabled { "" } else { "; switched off" }
    )
}

/// How the forward `f` of `site` is on this box (only those of this site,
/// once applied: the status counts the running ones).
fn live_of<'a>(
    f: &Forward,
    site: SiteId,
    me: Option<SiteId>,
    running: Option<&Network>,
    status: Option<&'a Status>,
) -> Option<&'a ForwardStatus> {
    if Some(site) != me {
        return None;
    }
    let index = running?.site(site)?.forward.iter().position(|r| r == f)?;
    status?.forwards.iter().find(|s| s.index == index)
}

/// The STATE column: open, closed or off on this box; another site's only
/// on or off (only it knows).
fn state(
    f: &Forward,
    site: SiteId,
    me: Option<SiteId>,
    running: Option<&Network>,
    status: Option<&Status>,
) -> Span<'static> {
    if !f.enabled {
        return Span::styled("off", theme::dim());
    }
    match live_of(f, site, me, running, status) {
        Some(live) if live.active => Span::styled("open", theme::ok()),
        Some(_) => Span::styled("closed", theme::warn()),
        None if Some(site) == me => Span::styled("-", theme::dim()),
        None => Span::raw("on"),
    }
}

/// Where the ports come in: the uplinks of this box with their addresses
/// (a private one: forward the ports at the router in front too). A
/// server forwards nothing: it says so instead.
fn draw_uplinks(frame: &mut Frame, app: &App, area: Rect) {
    let server = app.draft.as_ref().is_some_and(|d| {
        d.local
            .self_id
            .and_then(|me| d.network.site(me))
            .is_some_and(wanderlan_core::topology::is_server)
    });
    if server {
        frame.render_widget(
            Paragraph::new(vec![
                Line::styled(
                    " This site is a server: the gateways of its VLANs forward its ports.",
                    theme::dim(),
                ),
                Line::styled(" Port forwards are for its clients.", theme::dim()),
            ])
            .block(titled(" Uplinks of this box ")),
            area,
        );
        return;
    }
    let status = app.status.as_ref();
    let uplinks = status.map_or(&[][..], |s| &s.uplinks[..]);
    let with_gateway: Vec<_> = uplinks
        .iter()
        .filter(|u| u.gateway4.is_some() || u.gateway6.is_some())
        .collect();
    let more = with_gateway.len().saturating_sub(2);
    let mut lines: Vec<Line> = with_gateway
        .into_iter()
        .take(2)
        .map(|u| {
            let default = if u.default4 || u.default6 {
                " (default route)"
            } else {
                ""
            };
            let public = u.addresses.iter().any(|a| {
                a.split('/')
                    .next()
                    .and_then(|a| a.parse().ok())
                    .is_some_and(wanderlan_core::breakout::is_public)
            });
            Line::from(vec![
                Span::styled(format!(" {}", u.name), theme::bold()),
                Span::styled(default.to_string(), theme::dim()),
                Span::raw(format!("  {}", u.addresses.join(", "))),
                if public || u.addresses.is_empty() {
                    Span::raw("")
                } else {
                    Span::styled(
                        "  private: forward at the router in front too",
                        theme::warn(),
                    )
                },
                Span::styled(if u.up { "" } else { "  down" }.to_string(), theme::bad()),
            ])
        })
        .collect();
    if more > 0
        && let Some(last) = lines.last_mut()
    {
        last.spans
            .push(Span::styled(format!("  (+{more} more)"), theme::dim()));
    }
    if lines.is_empty() {
        lines.push(Line::styled(
            " No interface of this box has a gateway (an uplink to the internet).",
            theme::dim(),
        ));
    }
    // The ports the devices opened themselves are in Breakout (p).
    let upnp: usize = status.map_or(0, |s| {
        s.breakout
            .iter()
            .filter_map(|b| b.upnp.as_ref())
            .map(|u| u.mappings.len())
            .sum()
    });
    let title = if upnp > 0 {
        format!(" Uplinks of this box - {upnp} more opened by devices (UPnP): Breakout, p ")
    } else {
        " Uplinks of this box ".to_string()
    };
    frame.render_widget(Paragraph::new(lines).block(titled(title)), area);
}
