//! The window of the box interfaces: the addresses of this box itself in
//! VLANs of the network, with how they are, and what the other views say of
//! them.

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Cell, Paragraph, Row, Table, Wrap};
use wanderlan_core::boxif::status::{BoxHealth, BoxInterfaceStatus};

use super::{list, titled};
use crate::tui::app::App;
use crate::tui::form::BoxPlace;
use crate::tui::{format, theme};

/// The mark of a VLAN where this box has an address of its own.
pub const MARK: &str = "⌂";

const HEADERS: [&str; 7] = ["", "VLAN", "INTERFACE", "MAC", "MODE", "ADDRESS", "STATE"];
/// The column that takes the room left: the address.
const FLEX: usize = 5;

/// The colour and the word of how one is: green with its address, yellow
/// while it waits for one, red with an error.
fn state(i: Option<&BoxInterfaceStatus>) -> (Style, &'static str) {
    match i.map(|i| i.state) {
        Some(BoxHealth::Ok) => (theme::ok(), "ok"),
        Some(BoxHealth::Waiting) => (theme::warn(), "waiting"),
        Some(BoxHealth::Error) => (theme::bad(), "error"),
        Some(BoxHealth::Idle) | None => (theme::dim(), "not there"),
    }
}

/// The cells of a row but the dot.
fn cells(app: &App, place: BoxPlace) -> Vec<String> {
    let (tunnel, vid) = place;
    let vlan = match tunnel {
        None => format::vlan_id(vid),
        Some(peer) => format!("{} ({})", format::vlan_id(vid), app.running_name(peer)),
    };
    let status = app.box_status(place);
    let mac = status.map_or_else(String::new, |i| {
        format!("{} ({})", i.mac.as_deref().unwrap_or("-"), i.mac_kind)
    });
    // One address fits; the rest is in the lines below.
    let address = status.map_or_else(String::new, |i| match i.addresses.as_slice() {
        [first, rest @ ..] if !rest.is_empty() => format!("{} +{}", first.address, rest.len()),
        _ => i.address_text(),
    });
    vec![
        "●".into(),
        vlan,
        app.box_name(place),
        mac,
        status.map(BoxInterfaceStatus::mode).unwrap_or_default(),
        address,
        state(status).1.into(),
    ]
}

/// What is to be said of the chosen one.
fn detail(app: &App, place: BoxPlace, width: usize) -> Vec<Line<'static>> {
    let Some(i) = app.box_status(place) else {
        return vec![Line::styled(
            " The daemon does not know it yet.",
            theme::dim(),
        )];
    };
    let mut texts = vec![(i.state_text(), state(Some(i)).0)];
    if i.addresses.len() > 1 {
        texts.push((format!("addresses: {}", i.address_text()), Style::new()));
    }
    texts.extend(i.details().into_iter().map(|line| {
        let style = if line.starts_with("note:") {
            theme::warn()
        } else {
            Style::new()
        };
        (line, style)
    }));
    texts
        .into_iter()
        .flat_map(|(text, style)| {
            format::wrap(&text, width)
                .into_iter()
                .enumerate()
                .map(move |(n, part)| {
                    let indent = if n == 0 { " " } else { "   " };
                    Line::styled(format!("{indent}{part}"), style)
                })
                .collect::<Vec<_>>()
        })
        .collect()
}

/// Draws the window over `area`, on the interface at `at`.
pub fn draw(frame: &mut Frame, app: &App, at: Option<BoxPlace>, area: Rect) {
    let places = app.box_rows();
    let selected = at
        .and_then(|at| places.iter().position(|p| *p == at))
        .unwrap_or_default();
    let width = area.width.min(120);
    let inner_width = width.saturating_sub(2);
    let below = match places.get(selected) {
        Some(place) => detail(app, *place, usize::from(inner_width.saturating_sub(4))),
        None => Vec::new(),
    };
    let title = format!(
        " {MARK} Addresses of this box in VLANs: network {} ",
        app.network_name()
    );
    if places.is_empty() {
        let popup = area.centered(Constraint::Length(width), Constraint::Max(8));
        super::clear_around(frame, popup);
        let text = " This box has no address in a VLAN of the network: it only carries the frames. With one it is reached there itself, also through the tunnels (ssh, ping), and reaches the VLAN. n adds one.";
        frame.render_widget(
            Paragraph::new(text)
                .style(theme::dim())
                .wrap(Wrap { trim: false })
                .block(titled(title)),
            popup,
        );
        return;
    }
    let height = u16::try_from(places.len() + below.len() + 4).unwrap_or(u16::MAX);
    let popup = area.centered(Constraint::Length(width), Constraint::Max(height));
    super::clear_around(frame, popup);
    let block = titled(title);
    let inner = block.inner(popup);
    frame.render_widget(block, popup);
    // The list keeps a few rows where the lines below are many.
    let room = inner
        .height
        .saturating_sub(u16::try_from(places.len().min(3) + 2).unwrap_or(5));
    let below_height = u16::try_from(below.len()).unwrap_or(u16::MAX).min(room);
    let [rows_area, _, below_area] = Layout::vertical([
        Constraint::Min(2),
        Constraint::Length(1),
        Constraint::Length(below_height),
    ])
    .areas(inner);
    let texts: Vec<Vec<String>> = places.iter().map(|p| cells(app, *p)).collect();
    let max = [1, 18, 14, 27, 20, usize::MAX, 9];
    let widths = list::fit_widths(inner_width, &HEADERS, &texts, &max, FLEX);
    let rows: Vec<Row> = places
        .iter()
        .zip(&texts)
        .map(|(place, texts)| {
            let style = state(app.box_status(*place)).0;
            Row::new(
                texts
                    .iter()
                    .zip(&widths)
                    .enumerate()
                    .map(|(n, (text, width))| {
                        let cell = Cell::from(list::fit(text, *width));
                        if n == 0 || n + 1 == HEADERS.len() {
                            cell.style(style)
                        } else {
                            cell
                        }
                    }),
            )
        })
        .collect();
    let total = rows.len();
    list::show(
        frame,
        Table::new(rows, widths.iter().map(|w| Constraint::Length(*w)))
            .header(Row::new(HEADERS.to_vec()).style(theme::header()))
            .row_highlight_style(theme::selected()),
        rows_area,
        &app.scrolls.box_interfaces,
        Some(selected),
        total,
        list::Chrome {
            bordered: false,
            header: true,
        },
    );
    frame.render_widget(Paragraph::new(below), below_area);
}

/// The addresses of this box in one line, for the VLANs view: `10
/// 192.0.2.57/24, 20 waiting`, each in the colour of its state.
pub fn summary(app: &App) -> Line<'static> {
    let places = app.box_rows();
    let mut spans = vec![Span::styled(
        format!(" {MARK} This box itself (b): "),
        theme::dim(),
    )];
    if places.is_empty() {
        spans.push(Span::styled("no address in a VLAN", theme::dim()));
        return Line::from(spans);
    }
    for (n, place) in places.into_iter().enumerate() {
        if n > 0 {
            spans.push(Span::raw(", "));
        }
        let status = app.box_status(place);
        let (style, word) = state(status);
        let what = match status.and_then(|i| i.addresses.first()) {
            Some(first) => first.address.to_string(),
            None => word.to_string(),
        };
        spans.push(Span::raw(format!("{} ", format::vlan_id(place.1))));
        spans.push(Span::styled(what, style));
    }
    Line::from(spans)
}

/// What the window of VLAN `vid` says of this box there, one line for each
/// interface (one more with every trunk of its own).
pub fn in_vlan(app: &App, vid: u16) -> Vec<Line<'static>> {
    let lines: Vec<Line> = app
        .box_rows()
        .into_iter()
        .filter(|(_, v)| *v == vid)
        .map(|place| {
            let status = app.box_status(place);
            let (style, word) = state(status);
            let text = status.map_or_else(|| word.to_string(), BoxInterfaceStatus::state_text);
            let address = status.map_or_else(|| "-".into(), BoxInterfaceStatus::address_text);
            Line::from(vec![
                Span::styled(format!(" {:<12}", format!("This box {MARK}")), theme::dim()),
                Span::raw(format!("{address} ({}), ", app.box_name(place))),
                Span::styled(text, style),
            ])
        })
        .collect();
    if lines.is_empty() {
        return vec![Line::from(vec![
            Span::styled(format!(" {:<12}", "This box"), theme::dim()),
            Span::styled("no address here (b adds one)", theme::dim()),
        ])];
    }
    lines
}

#[cfg(test)]
mod tests {
    use crossterm::event::KeyCode;
    use wanderlan_core::api::Request;
    use wanderlan_core::boxif::status::BoxAddress;
    use wanderlan_core::config::{BoxInterface, parse_local, render_local};

    use super::super::tests::{connected, key, render_size, reply};
    use super::*;
    use crate::tui::app::{Effect, Modal, Msg, Reply};
    use crate::tui::fixtures;

    /// `hq` with an address in VLAN 10 and one that waits in VLAN 20.
    fn with_two() -> App {
        let mut app = connected();
        let mut texts = fixtures::config_texts();
        let mut local = parse_local(&texts.local, None).unwrap().local;
        for vid in [10, 20] {
            local.set_box_interface(None, vid, Some(BoxInterface::default()));
        }
        texts.local = render_local(&local, None);
        reply(&mut app, Request::GetConfig, Reply::Config(texts));
        let mut status = fixtures::status();
        let one = BoxInterfaceStatus {
            vid: 10,
            name: "wlh10".into(),
            mac: Some("0a:00:5e:00:53:01".into()),
            mac_kind: "derived".into(),
            mac_parts: vec!["machine id".into(), "serial number of the board".into()],
            ipv4: "dhcp".into(),
            ipv6: "off".into(),
            addresses: vec![BoxAddress {
                address: "192.0.2.57/24".parse().unwrap(),
                from: "dhcp".into(),
                valid_secs: Some(40_000),
            }],
            gateways: vec!["192.0.2.1".parse().unwrap()],
            renew_secs: Some(18_720),
            allow: vec!["ssh".into(), "ping".into()],
            state: BoxHealth::Ok,
            ..BoxInterfaceStatus::default()
        };
        let two = BoxInterfaceStatus {
            vid: 20,
            name: "wlh20".into(),
            mac: Some("0a:00:5e:00:53:02".into()),
            addresses: Vec::new(),
            gateways: Vec::new(),
            renew_secs: None,
            state: BoxHealth::Waiting,
            reason: Some("no answer of a DHCP server for 4m".into()),
            ..one.clone()
        };
        status.box_interfaces = vec![one, two];
        reply(&mut app, Request::Status, Reply::Status(Box::new(status)));
        app
    }

    fn press(app: &mut App, c: char) -> Vec<Effect> {
        app.update(Msg::Key(crossterm::event::KeyEvent::new(
            KeyCode::Char(c),
            crossterm::event::KeyModifiers::NONE,
        )))
    }

    #[test]
    fn the_list_says_how_each_is_and_from_where_it_is_reached() {
        let mut app = with_two();
        key(&mut app, KeyCode::Char('3'));
        let view = render_size(&app, 80, 24);
        assert!(view.contains("⌂ This box itself (b): 10 192.0.2.57/24, 20 waiting"));
        key(&mut app, KeyCode::Char('b'));
        for (width, height) in [(80, 24), (120, 30)] {
            let list = render_size(&app, width, height);
            for text in [
                "wlh10",
                "0a:00:5e:00:53:01 (derived)",
                "192.0.2.57/24",
                "ssh, ping reachable from any network routed to the VLAN.",
                "MAC address from: machine id and serial number",
                "gateway 192.0.2.1 for replies beyond the subnet",
                "ok, renews in 5h 12m",
            ] {
                assert!(list.contains(text), "{text}\n{list}");
            }
        }
        key(&mut app, KeyCode::Down);
        let list = render_size(&app, 80, 24);
        assert!(
            list.contains("waiting: no answer of a DHCP server for 4m"),
            "{list}"
        );
        // Asked again, by the name the daemon knows.
        let effects = press(&mut app, 'g');
        assert!(
            effects.iter().any(|e| matches!(
                e,
                Effect::Request(Request::RenewBoxInterface(p)) if p.name == "wlh20"
            )),
            "{effects:?}"
        );
    }

    #[test]
    fn one_is_removed_after_a_question_and_at_once() {
        let mut app = with_two();
        key(&mut app, KeyCode::Char('3'));
        key(&mut app, KeyCode::Char('b'));
        key(&mut app, KeyCode::Down);
        press(&mut app, 'd');
        assert!(matches!(app.modal, Some(Modal::Ask(_))));
        // No: back on the one it was about.
        press(&mut app, 'n');
        assert_eq!(
            app.modal,
            Some(Modal::BoxInterfaces {
                at: Some((None, 20))
            })
        );
        press(&mut app, 'd');
        let effects = press(&mut app, 'y');
        let sent = effects.iter().find_map(|e| match e {
            Effect::Request(Request::Apply(p)) => {
                Some(parse_local(&p.config.local, None).unwrap().local)
            }
            _ => None,
        });
        let local = sent.unwrap();
        assert!(local.box_interface(None, 10).is_some());
        assert!(local.box_interface(None, 20).is_none());
        assert!(matches!(app.modal, Some(Modal::BoxInterfaces { .. })));
    }

    #[test]
    fn a_new_one_comes_from_the_form_and_goes_back_to_the_list() {
        let mut app = connected();
        key(&mut app, KeyCode::Char('3'));
        key(&mut app, KeyCode::Char('b'));
        let empty = render_size(&app, 80, 24);
        assert!(
            empty.contains("This box has no address in a VLAN"),
            "{empty}"
        );
        key(&mut app, KeyCode::Char('n'));
        press(&mut app, '2');
        press(&mut app, '0');
        let form = render_size(&app, 80, 40);
        assert!(
            form.contains("in the network default; the interface is wlh20"),
            "{form}"
        );
        let effects = app.update(Msg::Key(crossterm::event::KeyEvent::new(
            KeyCode::Enter,
            crossterm::event::KeyModifiers::NONE,
        )));
        assert!(
            effects.iter().any(|e| matches!(
                e,
                Effect::Request(Request::Apply(p)) if p.config.local.contains("[interfaces.20]")
            )),
            "{effects:?}"
        );
        assert_eq!(
            app.modal,
            Some(Modal::BoxInterfaces {
                at: Some((None, 20))
            })
        );
    }
}
