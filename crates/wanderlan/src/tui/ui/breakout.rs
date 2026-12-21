//! View 4: the local internet breakouts, per site and VLAN. Their public
//! IPv4 and IPv6 destinations leave through that site's own uplink instead
//! of the tunnel; for this site with what it does now.

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Cell, Paragraph, Row, Table, Wrap};
use wanderlan_core::api::{BreakoutFamily, BreakoutStatus, ClientBreakouts, ReportedBreakout};
use wanderlan_core::config::{BreakoutCheck, CheckMode, FieldPath};
use wanderlan_core::identity::SiteId;

use super::{diagnostic_line, list, not_configured, severity_style, titled};
use crate::tui::app::{App, Grouped};
use crate::tui::{format, theme};

pub fn draw(frame: &mut Frame, app: &App, area: Rect) {
    let Some(draft) = &app.draft else {
        not_configured(frame, area);
        return;
    };
    // With a breakout check somewhere, room for its lines below (a strict
    // one has more to say).
    let checks = |which: fn(&BreakoutCheck) -> bool| {
        let sites = &draft.network.sites;
        sites
            .iter()
            .any(|s| s.breakout.values().any(|b| which(&b.check)))
    };
    let detail_height: u16 = if checks(BreakoutCheck::strict) {
        9
    } else if checks(BreakoutCheck::on) {
        7
    } else {
        3
    };
    let [uplinks, table_rect, detail] = Layout::vertical([
        Constraint::Length(4),
        Constraint::Min(4),
        Constraint::Length(detail_height),
    ])
    .areas(area);
    draw_uplinks(frame, app, uplinks);

    let me = draft.local.self_id;
    let live: &[BreakoutStatus] = app.status.as_ref().map_or(&[], |s| &s.breakout);
    let running = app.running.as_ref().and_then(|r| r.network.as_ref());
    let rows = app.breakout_rows();
    let grouped = app.breakout_list();
    let selected = app.breakouts_selected.min(rows.len().saturating_sub(1));
    let total: usize = draft.network.sites.iter().map(|s| s.breakout.len()).sum();
    let table_rect = if app.breakouts_filter.is_shown() {
        let [filter, rest] =
            Layout::vertical([Constraint::Length(1), Constraint::Min(3)]).areas(table_rect);
        app.breakouts_filter.draw(frame, filter, rows.len(), total);
        rest
    } else {
        table_rect
    };
    let header = Row::new(vec![
        "",
        "TUNNEL / VLAN",
        "UPLINK",
        "IPV4",
        "IPV6",
        "EXC",
        "UPNP",
        "CHECK",
        "OUT/BACK",
    ])
    .style(theme::header());
    let family = |f: &BreakoutFamily| match &f.dev {
        Some(dev) => Span::styled(format!("out {dev}"), theme::ok()),
        None => Span::styled("tunnel", theme::warn()),
    };
    let network = &draft.network;
    // What the clients of this site (a server) report of their breakouts:
    // only a client knows what its breakouts do.
    let clients: &[ClientBreakouts] = app
        .status
        .as_ref()
        .map_or(&[], |s| s.client_breakouts.as_slice());
    let report = |site: SiteId| {
        let id = site.to_string();
        clients.iter().find(|c| c.site_id == id)
    };
    let reported = |site: SiteId, vid: u16| -> Vec<BreakoutStatus> {
        report(site).map_or_else(Vec::new, |c| {
            c.breakouts
                .iter()
                .filter(|b| b.vid == vid)
                .map(as_status)
                .collect()
        })
    };
    // (Shortly after the start of this site, a client may not have
    // reported yet.)
    let awaited = app
        .status
        .as_ref()
        .is_some_and(|s| s.client_reports_awaited);
    let client_here = |site: SiteId| {
        me.is_some_and(|me| network.site(site).is_some_and(|s| s.uplink == Some(me)))
    };
    // A breakout as the draft has it runs: what it reports is of these
    // settings.
    let unchanged = |site: SiteId, vid: u16| {
        let of = |n: &wanderlan_core::config::Network| {
            n.site(site).and_then(|s| s.breakout.get(&vid)).cloned()
        };
        running.is_some_and(|n| of(n) == of(network))
    };
    let vlan = |vid: u16| format!("  {}", format::vlan_id(vid));
    let head = |site| format::tunnel(network, site);
    let first_width = grouped
        .iter()
        .map(|r| match r {
            Grouped::Head(site) => head(*site).chars().count(),
            Grouped::Entry((_, vid)) => vlan(*vid).chars().count(),
        })
        .chain(std::iter::once("TUNNEL / VLAN".len()))
        .max()
        .unwrap_or_default()
        .min(30);
    let first = |text: &str| list::fit(text, u16::try_from(first_width).unwrap_or(30));
    let table_rows: Vec<Row> = grouped
        .iter()
        .map(|r| {
            let (site, vid) = match r {
                Grouped::Head(site) => {
                    let count = grouped
                        .iter()
                        .filter(|r| matches!(r, Grouped::Entry((s, _)) if s == site))
                        .count();
                    let what = match network.site(*site) {
                        // A server breaks out nothing (the validation says
                        // so).
                        Some(s) if wanderlan_core::topology::is_server(s) => "ignored".to_string(),
                        _ => format!("{count} VLAN{}", if count == 1 { "" } else { "s" }),
                    };
                    return Row::new(vec![
                        Cell::from(""),
                        Cell::from(Span::styled(first(&head(*site)), theme::bold())),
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
            let entry = network.site(site).and_then(|s| s.breakout.get(&vid));
            let marker = match running
                .and_then(|n| n.site(site))
                .map(|s| s.breakout.get(&vid))
            {
                Some(Some(old)) if Some(old) == entry => Span::raw(" "),
                Some(Some(_)) => Span::styled("*", theme::warn()),
                Some(None) | None if running.is_some() => Span::styled("+", theme::ok()),
                _ => Span::raw(" "),
            };
            let uplink = entry
                .and_then(|b| b.uplink.clone())
                .unwrap_or_else(|| "auto".into());
            let except = entry.map_or(0, |b| b.except.len());
            // Off, on, or the ports its devices opened (this site).
            let upnp = match entry.filter(|b| b.upnp) {
                None => "-".to_string(),
                Some(_) => live
                    .iter()
                    .filter(|b| Some(site) == me && b.vid == vid)
                    .find_map(|b| b.upnp.as_ref())
                    .filter(|u| !u.mappings.is_empty())
                    .map_or_else(|| "on".to_string(), |u| u.mappings.len().to_string()),
            };
            // One per segment (bridge) of this site with the VLAN; of a
            // client of this site as it reports them.
            let own = Some(site) == me;
            let reported = reported(site, vid);
            let states: Vec<&BreakoutStatus> = if own {
                live.iter().filter(|b| b.vid == vid).collect()
            } else {
                reported.iter().collect()
            };
            // The breakout check: fast or strict, that it is closed or
            // pauses; one that runs fast where it is to be strict stands
            // out.
            let check = match entry.map(|b| b.check).filter(|c| c.on()) {
                None => Span::styled("-", theme::dim()),
                Some(c) => {
                    let mut runs = states.iter().filter_map(|s| s.check.as_ref());
                    if runs.clone().any(|c| c.closed.is_some()) {
                        Span::styled("CLOSED", theme::bad())
                    } else if runs.clone().any(|c| c.paused.is_some()) {
                        Span::styled("paused", theme::warn())
                    } else if !unchanged(site, vid) || runs.clone().next().is_none() {
                        Span::raw(c.pace.as_str())
                    } else if runs.all(wanderlan_core::api::BreakoutCheckStatus::strict) {
                        Span::raw("strict")
                    } else if c.strict() {
                        Span::styled("fast", theme::warn())
                    } else {
                        Span::raw("fast")
                    }
                }
            };
            let (v4, v6, traffic) = match states.first() {
                Some(b) => (
                    family(&b.ipv4),
                    family(&b.ipv6),
                    if let Some(c) = report(site).filter(|c| !own && c.stale) {
                        format!("old: {}", format::age(c.age_secs))
                    } else if !own && states.iter().all(|s| s.ready) {
                        "in place".into()
                    } else if states.iter().all(|s| s.ready) {
                        let rx: u64 = states.iter().map(|s| s.rx_bps).sum();
                        let tx: u64 = states.iter().map(|s| s.tx_bps).sum();
                        let segments = if states.len() > 1 {
                            format!(" ({} segments)", states.len())
                        } else {
                            String::new()
                        };
                        format!("{}/{}{segments}", format::rate(rx), format::rate(tx))
                    } else if states
                        .iter()
                        .any(|s| s.ipv4.dev.is_some() || s.ipv6.dev.is_some())
                    {
                        "setting up".into()
                    } else {
                        // Nothing breaks out (the families say why).
                        "-".into()
                    },
                ),
                // Another site: only it knows what it does (a client of
                // this site reports it).
                None => (
                    Span::styled("-", theme::dim()),
                    Span::styled("-", theme::dim()),
                    match report(site) {
                        Some(c) if c.stale => format!("old: {}", format::age(c.age_secs)),
                        Some(_) => "not set up".into(),
                        None if client_here(site) && awaited => "no report yet".into(),
                        None if client_here(site) => "no report".into(),
                        None => String::new(),
                    },
                ),
            };
            Row::new(vec![
                Cell::from(marker),
                Cell::from(first(&vlan(vid))),
                Cell::from(uplink),
                Cell::from(v4),
                Cell::from(v6),
                Cell::from(if except == 0 {
                    String::new()
                } else {
                    except.to_string()
                }),
                Cell::from(upnp),
                Cell::from(check),
                Cell::from(traffic),
            ])
            .style(severity_style(
                draft.worst_within(&FieldPath::site_field(index, &format!("breakout.{vid}"))),
            ))
        })
        .collect();
    let count = table_rows.len();
    let widths = [
        Constraint::Length(1),
        Constraint::Length(u16::try_from(first_width).unwrap_or(30)),
        Constraint::Length(9),
        Constraint::Length(10),
        Constraint::Length(10),
        Constraint::Length(3),
        Constraint::Length(4),
        Constraint::Length(8),
        Constraint::Min(8),
    ];
    let title = match app.breakouts_tunnel() {
        Some(site) => format!(
            " Local breakout of {}: {} of {total} - f: next tunnel ",
            format::tunnel(network, site),
            rows.len()
        ),
        None => format!(" Local breakout: {total} VLAN(s) "),
    };
    let table = Table::new(table_rows, widths)
        .header(header)
        .block(titled(title.clone()))
        .row_highlight_style(theme::selected());
    if total == 0 {
        frame.render_widget(
            Paragraph::new(vec![
                Line::raw(""),
                Line::styled(
                    " No VLAN breaks out: everything goes through the tunnels.",
                    theme::dim(),
                ),
                Line::styled(
                    " n lets a VLAN of a client reach the internet through the client's own uplink.",
                    theme::dim(),
                ),
            ])
            .block(titled(" Local breakout ")),
            table_rect,
        );
    } else if count == 0 {
        frame.render_widget(
            Paragraph::new(" No breakout matches (/ changes the search, f the tunnel).")
                .style(theme::dim())
                .block(titled(title)),
            table_rect,
        );
    } else {
        let row = rows
            .get(selected)
            .and_then(|b| grouped.iter().position(|r| *r == Grouped::Entry(*b)));
        list::show(
            frame,
            table,
            table_rect,
            &app.scrolls.breakouts,
            row,
            count,
            list::BOXED,
        );
    }

    // The selected row: its problems, or why a family goes through the
    // tunnel, or what the view is about.
    let mut lines: Vec<Line> = Vec::new();
    if let Some((site, vid)) = rows.get(selected) {
        if let Some(i) = draft.network.sites.iter().position(|s| s.id == *site) {
            let path = FieldPath::site_field(i, &format!("breakout.{vid}"));
            lines.extend(draft.within(&path).map(diagnostic_line));
        }
        let own = Some(*site) == me;
        let reported = reported(*site, *vid);
        let states: Vec<&BreakoutStatus> = if own {
            live.iter().filter(|b| b.vid == *vid).collect()
        } else {
            reported.iter().collect()
        };
        let several = states.len() > 1;
        // A client of this site: as it reported it, and when.
        let name = format::tunnel(network, *site);
        match report(*site) {
            _ if own => {}
            Some(c) if c.stale => lines.push(Line::styled(
                format!(
                    " No report from {name} for {}: what it said may be old",
                    format::age(c.age_secs)
                ),
                theme::warn(),
            )),
            Some(_) if states.is_empty() => lines.push(Line::styled(
                format!(" {name} reports no breakout of this VLAN (not taken over, or skipped)"),
                theme::warn(),
            )),
            None if client_here(*site) && awaited => lines.push(Line::styled(
                format!(" No report from {name} yet (this site started a short while ago)"),
                theme::dim(),
            )),
            None if client_here(*site) => lines.push(Line::styled(
                format!(" No report from {name} (an older version reports nothing)"),
                theme::dim(),
            )),
            _ => {}
        }
        // Another firewall drops what is forwarded: first, it stops it all.
        if let Some(why) = states.iter().find_map(|b| b.blocked.clone()) {
            lines.push(Line::styled(format!(" {why}"), theme::bad()));
        }
        // What does not work first, then its UPnP, its breakout check, how
        // it leaves.
        let runs = states
            .iter()
            .find_map(|b| b.check.as_ref())
            .filter(|_| unchanged(*site, *vid))
            .map(format::check_runs);
        let mut info = Vec::new();
        let mut checked = Vec::new();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        for b in states {
            // Several segments: each named by its bridge.
            let at = if several {
                format!(" [{}]", b.bridge)
            } else {
                String::new()
            };
            for (name, f) in [("IPv4", &b.ipv4), ("IPv6", &b.ipv6)] {
                match (&f.dev, &f.reason) {
                    (Some(dev), _) => {
                        let via = f
                            .gateway
                            .as_ref()
                            .filter(|g| *g != "direct")
                            .map_or_else(String::new, |g| format!(" via {g}"));
                        info.push(Line::styled(
                            format!(
                                "{at} {name}: public destinations leave out of {dev}{via}, masqueraded"
                            ),
                            theme::dim(),
                        ));
                        // IPv6 only to the routers learned in the VLAN
                        // (known here of this site only).
                        if name == "IPv6" && b.ready && own {
                            info.push(Line::styled(
                                format!("{at} {}", format::routers6(&b.routers6)),
                                theme::dim(),
                            ));
                        }
                        // It learns no new router for now (forged
                        // advertisements?).
                        if name == "IPv6"
                            && let Some(why) = &b.routers6_full
                        {
                            lines.push(Line::styled(format!("{at} {why}"), theme::warn()));
                        }
                    }
                    (None, Some(why)) => lines.push(Line::styled(
                        format!("{at} {name} goes through the tunnel: {why}"),
                        theme::warn(),
                    )),
                    (None, None) => {}
                }
            }
            // The summary; the ports themselves in their window (p).
            if let Some(upnp) = &b.upnp
                && let Some(first) = format::upnp_lines(upnp, 0).into_iter().next()
            {
                lines.push(Line::styled(
                    format!("{at} {first} (p: the ports)"),
                    theme::dim(),
                ));
            }
            if !b.except.is_empty() {
                info.push(Line::styled(
                    format!(" Through the tunnel also: {}", b.except.join(", ")),
                    theme::dim(),
                ));
            }
            // The breakout check: why it is closed or pauses, what it did,
            // the advice to reject, the connections it cut lately.
            checked.extend(
                b.notes
                    .iter()
                    .map(|note| Line::styled(format!("{at} {note}"), theme::warn())),
            );
            if let Some(c) = &b.check {
                if let Some(closed) = format::check_closed(c, now) {
                    lines.push(Line::styled(format!("{at} {closed}"), theme::bad()));
                }
                if let Some(why) = &c.paused {
                    checked.push(Line::styled(
                        format!(
                            "{at} Breakout check paused: {why} (new connections pass untested)"
                        ),
                        theme::warn(),
                    ));
                }
                if let Some(gateways) = format::check_gateways(c) {
                    checked.push(Line::styled(format!("{at} {gateways}"), theme::dim()));
                }
                let counted = [
                    Some(format::check_counters(c)),
                    format::check_held(c),
                    format::check_refusals(c),
                ];
                checked.extend(
                    counted
                        .into_iter()
                        .flatten()
                        .map(|l| Line::styled(format!("{at} {l}"), theme::dim())),
                );
                let tip = if c.strict() {
                    c.silent_firewall
                        .then(|| format::check_strict_tip(c.wait_ms))
                } else {
                    (c.unanswered > 0).then(|| format::CHECK_REJECT_TIP.to_string())
                };
                checked.extend(tip.map(|tip| Line::styled(format!("{at} {tip}"), theme::warn())));
                for f in c.recent.iter().take(2) {
                    checked.push(Line::styled(
                        format!("{at} {}", format::check_cut(f, c.strict(), now)),
                        theme::dim(),
                    ));
                }
            }
        }
        // The breakout check as it runs (a changed one: as the draft has
        // it) first; which firewalls its way suits, last.
        if let Some(c) = network
            .site(*site)
            .and_then(|s| s.breakout.get(vid))
            .map(|b| b.check)
            .filter(|c| c.on())
        {
            let setting = runs.unwrap_or_else(|| {
                format::check_setting(
                    c.mode.as_str(),
                    c.silent.as_str(),
                    c.remember_secs,
                    c.wait_ms,
                    c.strict().then(|| c.outage()),
                )
            });
            checked.insert(
                0,
                Line::styled(format!(" Breakout check {setting}"), theme::dim()),
            );
            if c.mode == CheckMode::Firewall {
                checked.push(Line::styled(
                    format!(" {}", format::CHECK_MODE_HINT),
                    theme::dim(),
                ));
            }
        }
        // The check before how the families leave (the table shows that).
        lines.extend(checked);
        lines.extend(info);
    }
    if lines.is_empty() {
        lines.push(Line::styled(
            " Devices keep their gateway and DHCP; only public destinations leave locally (private ones and the exceptions use the tunnel).",
            theme::dim(),
        ));
    }
    lines.truncate(usize::from(detail_height));
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), detail);
}

/// A breakout a client reported, shown as one of this site.
fn as_status(b: &ReportedBreakout) -> BreakoutStatus {
    BreakoutStatus {
        vid: b.vid,
        bridge: b.segment.clone().unwrap_or_else(|| "default".into()),
        router: String::new(),
        uplink: None,
        except: Vec::new(),
        ipv4: b.ipv4.clone(),
        ipv6: b.ipv6.clone(),
        ready: b.ready,
        blocked: b.blocked.clone(),
        rx_bps: 0,
        tx_bps: 0,
        traffic: wanderlan_core::api::Traffic::default(),
        upnp: None,
        routers6: Vec::new(),
        routers6_full: None,
        fastpath: None,
        check: b.check.clone(),
        notes: b.notes.clone(),
    }
}

/// The uplinks of this box: the interfaces with a gateway. A server breaks
/// out nothing: it says so instead.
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
                    " This site is a server: its devices reach the internet through their gateway.",
                    theme::dim(),
                ),
                Line::styled(" Breakouts are for its clients.", theme::dim()),
            ])
            .block(titled(" Uplinks of this box ")),
            area,
        );
        return;
    }
    let uplinks = app.status.as_ref().map_or(&[][..], |s| &s.uplinks[..]);
    let with_gateway: Vec<_> = uplinks
        .iter()
        .filter(|u| u.gateway4.is_some() || u.gateway6.is_some())
        .collect();
    let more = with_gateway.len().saturating_sub(2);
    let mut lines: Vec<Line> = with_gateway
        .into_iter()
        .take(2)
        .map(|u| {
            let default = match (u.default4, u.default6) {
                (true, true) => " (default route)",
                (true, false) => " (IPv4 default route)",
                (false, true) => " (IPv6 default route)",
                (false, false) => "",
            };
            let addresses = u.addresses.join(", ");
            Line::from(vec![
                Span::styled(format!(" {}", u.name), theme::bold()),
                Span::styled(default.to_string(), theme::dim()),
                Span::raw(format!("  {addresses}")),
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
    frame.render_widget(
        Paragraph::new(lines).block(titled(" Uplinks of this box ")),
        area,
    );
}

/// The window of the ports the devices opened at a breakout of this site
/// (UPnP, NAT-PMP): how they reach the internet, each port with its device
/// and whether that is still there.
pub fn ports(frame: &mut Frame, app: &App, router: &str, selected: usize, area: Rect) {
    let live = app
        .status
        .as_ref()
        .and_then(|s| s.breakout.iter().find(|b| b.router == router));
    let upnp = live.and_then(|b| b.upnp.as_ref());
    let mappings = upnp.map_or(&[][..], |u| u.mappings.as_slice());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let width = usize::from(area.width.min(110).saturating_sub(4)).max(20);
    let mut head: Vec<String> = Vec::new();
    if let Some(u) = upnp {
        head.extend(format::wrap(
            &format!(
                "UPnP on, NAT-PMP {}; outside {}",
                if u.natpmp { "on" } else { "off" },
                u.external.as_deref().unwrap_or("unknown")
            ),
            width,
        ));
        head.extend(format::wrap(&u.upstream, width));
    } else {
        head.push("UPnP is off here (or the breakout is not in place).".into());
    }
    let rows = mappings.len().max(1);
    let below: u16 = 2;
    let height = u16::try_from(head.len() + rows + 5)
        .unwrap_or(u16::MAX)
        .saturating_add(below);
    let popup = area.centered(Constraint::Max(110), Constraint::Max(height));
    super::clear_around(frame, popup);
    let title = live.map_or_else(
        || " Ports ".to_string(),
        |b| format!(" Ports of VLAN {} (UPnP, NAT-PMP) ", b.vid),
    );
    let block = titled(title);
    let inner = block.inner(popup);
    frame.render_widget(block, popup);
    let [head_area, rows_area, below_area] = Layout::vertical([
        Constraint::Length(u16::try_from(head.len() + 1).unwrap_or(u16::MAX)),
        Constraint::Min(2),
        Constraint::Length(below),
    ])
    .areas(inner);
    frame.render_widget(
        Paragraph::new(
            head.iter()
                .map(|l| Line::styled(format!(" {l}"), theme::dim()))
                .collect::<Vec<_>>(),
        ),
        head_area,
    );
    let devices = upnp.map_or(&[][..], |u| u.devices.as_slice());
    let device =
        |client: &std::net::Ipv4Addr| devices.iter().find(|d| d.address == client.to_string());
    let table_rows: Vec<Row> = if mappings.is_empty() {
        vec![Row::new(vec![Cell::from("no device opened a port")]).style(theme::dim())]
    } else {
        mappings
            .iter()
            .map(|m| {
                let d = device(&m.client);
                let (state, style) = match d.and_then(|d| d.missing_since) {
                    Some(since) => (
                        format!(
                            "not seen {}",
                            wanderlan_core::api::duration_words(now.saturating_sub(since))
                        ),
                        theme::warn(),
                    ),
                    None => ("there".to_string(), ratatui::style::Style::new()),
                };
                let left = m.expires.map_or_else(
                    || "-".to_string(),
                    |t| wanderlan_core::api::duration_words(t.saturating_sub(now)),
                );
                let via = match m.via {
                    wanderlan_core::upnp::Via::Upnp => "UPnP",
                    wanderlan_core::upnp::Via::NatPmp => "NAT-PMP",
                };
                Row::new(vec![
                    Cell::from(format!("{} {}", m.proto.upper(), m.external)),
                    Cell::from(format!("{}:{}", m.client, m.port)),
                    Cell::from(d.and_then(|d| d.mac.clone()).unwrap_or_else(|| "?".into())),
                    Cell::from(Span::styled(state, style)),
                    Cell::from(via),
                    Cell::from(left),
                    Cell::from(m.description.clone()),
                ])
            })
            .collect()
    };
    let total = table_rows.len();
    list::show(
        frame,
        Table::new(
            table_rows,
            [
                Constraint::Length(10),
                Constraint::Length(21),
                Constraint::Length(17),
                Constraint::Length(14),
                Constraint::Length(7),
                Constraint::Length(10),
                Constraint::Min(8),
            ],
        )
        .header(
            Row::new(vec![
                "PORT", "DEVICE", "MAC", "STATE", "VIA", "LEFT", "NAME",
            ])
            .style(theme::header()),
        )
        .row_highlight_style(theme::selected()),
        rows_area,
        &app.scrolls.upnp_ports,
        (!mappings.is_empty()).then_some(selected),
        total,
        list::Chrome {
            bordered: false,
            header: true,
        },
    );
    frame.render_widget(
        Paragraph::new(vec![Line::styled(
            " A device that does not answer for 10 minutes loses its ports; every lease ends after 7 days at most.",
            theme::dim(),
        )])
        .wrap(Wrap { trim: false }),
        below_area,
    );
}
