//! View 6: learned MAC addresses with the IP addresses, names and vendors
//! of the devices, grouped by VLAN or by site, searchable and sortable.

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Position, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Paragraph, Row, Table, Wrap};
use wanderlan_core::api::MacEntry;

use super::{list, titled};
use crate::tui::macs::{Group, MacRow, MacState, devices, entry_site, main_ip};
use crate::tui::{format, theme};

/// Width of the search input.
const FILTER_WIDTH: u16 = 20;

/// Height of the details of the selected device (with the border).
const DETAILS_HEIGHT: u16 = 5;

/// The widest a column gets (the vendor takes what is left).
const MAX_WIDTHS: [usize; 6] = [17, 19, 14, usize::MAX, 12, 4];

pub fn draw(frame: &mut Frame, state: &MacState, scroll: &list::Scroll, area: Rect) {
    let [filter, table, details] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(3),
        Constraint::Length(DETAILS_HEIGHT),
    ])
    .areas(area);
    let visible = state.visible();
    let (text, cursor) = state.filter.window(usize::from(FILTER_WIDTH - 1));
    let input_style = if state.editing {
        theme::focused()
    } else {
        theme::field()
    };
    let order = if state.descending { "desc" } else { "asc" };
    let line = Line::from(vec![
        Span::styled(" Search ", theme::dim()),
        Span::styled(
            format!("{text:<width$}", width = usize::from(FILTER_WIDTH)),
            input_style,
        ),
        Span::styled("  by ", theme::dim()),
        Span::raw(state.group.name()),
        Span::styled(" · sorted by ", theme::dim()),
        Span::raw(format!("{} ({order})", state.sort.name())),
        Span::styled(
            match state.total {
                // The daemon sent the newest of them only: the search ran
                // over those.
                Some(total) => format!(
                    "  {} of {total} (newest {} only)",
                    visible.len(),
                    state.entries.len()
                ),
                None => format!("  {} of {}", visible.len(), state.entries.len()),
            },
            theme::dim(),
        ),
    ]);
    frame.render_widget(Paragraph::new(line), filter);
    if state.editing {
        let x = filter.x + 8 + u16::try_from(cursor).unwrap_or_default();
        frame.set_cursor_position(Position::new(x, filter.y));
    }

    let block = titled(" Learned MAC addresses ");
    if let Some(e) = &state.error {
        frame.render_widget(
            Paragraph::new(Line::styled(format!(" {e}"), theme::bad())).block(block),
            table,
        );
        return;
    }
    if !state.loaded {
        frame.render_widget(
            Paragraph::new(Line::styled(" Loading ...", theme::dim())).block(block),
            table,
        );
        return;
    }
    // The other of VLAN and site in the column next to the vendor.
    let other = match state.group {
        Group::Vlan => "SITE",
        Group::Site => "VLAN",
    };
    let headers = ["MAC", "IP", "NAME", "VENDOR", other, "AGE"];
    let cells: Vec<Vec<String>> = visible.iter().map(|e| cells(e, state.group)).collect();
    // Inside the border, one column for the scrollbar.
    let width = table.width.saturating_sub(3);
    let widths = list::fit_widths(width, &headers, &cells, &MAX_WIDTHS, 3);
    let line_of = |texts: &[String]| -> Line<'static> {
        let spans: Vec<Span> = texts
            .iter()
            .zip(&widths)
            .enumerate()
            .map(|(c, (text, w))| {
                let text = format!("{} ", list::pad(text, *w));
                if c == 3 {
                    Span::styled(text, theme::dim())
                } else {
                    Span::raw(text)
                }
            })
            .collect();
        Line::from(spans)
    };
    let header = Row::new(vec![line_of(&headers.map(str::to_string))]).style(theme::header());
    let mut texts = cells.iter();
    let rows: Vec<Row> = state
        .rows()
        .iter()
        .map(|r| match r {
            MacRow::Head(head, count) => Row::new(vec![Line::from(vec![
                Span::styled(head.clone(), theme::bold()),
                Span::styled(format!(" · {}", devices(*count)), theme::dim()),
            ])]),
            MacRow::Entry(_) => {
                Row::new(vec![line_of(texts.next().map_or(&[][..], Vec::as_slice))])
            }
        })
        .collect();
    let total = rows.len();
    list::show(
        frame,
        Table::new(rows, [Constraint::Min(1)])
            .header(header)
            .block(block)
            .row_highlight_style(theme::selected()),
        table,
        scroll,
        state.selected_row(),
        total,
        list::BOXED,
    );
    let lines = visible.get(state.selected).map_or_else(
        || vec![Line::styled(" No device", theme::dim())],
        |e| facts(e),
    );
    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(titled(" Device ")),
        details,
    );
}

/// The cells of an entry: MAC, IP, name, vendor, site or VLAN (the one it
/// is not grouped by), age.
fn cells(e: &MacEntry, group: Group) -> Vec<String> {
    let other = match group {
        Group::Vlan => entry_site(e).unwrap_or("this site").to_string(),
        Group::Site => e.vlan.map_or_else(|| "-".into(), |v| v.to_string()),
    };
    vec![
        e.mac.clone(),
        main_ip(e).unwrap_or_default(),
        e.name.clone().unwrap_or_default(),
        e.vendor.clone().unwrap_or_default(),
        other,
        e.age_secs.map_or_else(|| "-".into(), format::age),
    ]
}

/// The details of the selected device: MAC, name and vendor; VLAN, port,
/// site and age; all its IP addresses.
fn facts(e: &MacEntry) -> Vec<Line<'static>> {
    let mut first = vec![Span::styled(format!(" {}", e.mac), theme::bold())];
    if let Some(name) = &e.name {
        first.push(Span::raw(format!("  {name}")));
    }
    if let Some(vendor) = &e.vendor {
        first.push(Span::styled(format!("  {vendor}"), theme::dim()));
    }
    let vlan = e
        .vlan
        .map_or_else(|| "no VLAN".into(), |v| format!("VLAN {v}"));
    let site = entry_site(e).unwrap_or("this site");
    let age = e
        .age_secs
        .map_or_else(String::new, |s| format!(" · seen {} ago", format::age(s)));
    let ips = if e.ips.is_empty() {
        Span::styled("none seen yet", theme::dim())
    } else {
        Span::raw(e.ips.join(", "))
    };
    vec![
        Line::from(first),
        Line::raw(format!(" {vlan} · port {} · {site}{age}", e.port)),
        Line::from(vec![Span::styled(" IP ", theme::dim()), ips]),
    ]
}
