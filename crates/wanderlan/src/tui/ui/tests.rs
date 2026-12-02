//! Snapshot tests of every screen at 80×24.

use std::path::PathBuf;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use wanderlan_core::api::{
    ChangeSource, Invitation, PendingChange, Request, SiteRules, Translation,
};
use wanderlan_core::config::{VlanSet, parse_network, render_network};

use super::draw;
use crate::client::ClientError;
use crate::tui::app::{App, MessageKind, Modal, Msg, Reply};
use crate::tui::fixtures::{self, id};

fn render(app: &App) -> String {
    let mut terminal = Terminal::new(TestBackend::new(80, 24)).expect("terminal");
    terminal.draw(|f| draw(f, app)).expect("draw");
    terminal.backend().to_string()
}

fn key(app: &mut App, code: KeyCode) {
    app.update(Msg::Key(KeyEvent::new(code, KeyModifiers::NONE)));
}

fn reply(app: &mut App, request: Request, reply: Reply) {
    app.update(Msg::Response {
        request,
        result: Ok(reply),
    });
}

fn connected() -> App {
    let mut app = App::new("/run/wanderlan/wanderlan.sock", false);
    app.start();
    app.update(Msg::Connected);
    reply(
        &mut app,
        Request::Status,
        Reply::Status(Box::new(fixtures::status())),
    );
    reply(
        &mut app,
        Request::GetConfig,
        Reply::Config(fixtures::config_texts()),
    );
    reply(
        &mut app,
        Request::Subscribe,
        Reply::History(fixtures::events()),
    );
    // What the daemon recorded for the graphs.
    reply(
        &mut app,
        Request::History(wanderlan_core::api::HistoryParams::default()),
        Reply::Traffic(Box::new(fixtures::history())),
    );
    app
}

#[test]
fn overview() {
    insta::assert_snapshot!(render(&connected()));
}

#[test]
fn overview_with_pending_change() {
    let mut app = connected();
    let mut status = fixtures::status();
    status.pending = Some(PendingChange {
        remaining_secs: 37,
        source: ChangeSource::Sync {
            peer: "buero".into(),
        },
    });
    reply(&mut app, Request::Status, Reply::Status(Box::new(status)));
    insta::assert_snapshot!(render(&app));
}

#[test]
fn sites() {
    let mut app = connected();
    key(&mut app, KeyCode::Char('2'));
    insta::assert_snapshot!(render(&app));
}

#[test]
fn vlans_with_conflict() {
    let mut app = connected();
    if let Some(d) = &mut app.draft {
        // Source VLAN 20 mapped twice at haus3.
        d.network.maps[1].shared = 20;
        d.revalidate();
    }
    key(&mut app, KeyCode::Char('3'));
    insta::assert_snapshot!(render(&app));
}

#[test]
fn mac_table() {
    let mut app = connected();
    key(&mut app, KeyCode::Char('4'));
    reply(&mut app, Request::MacTable, Reply::Macs(fixtures::macs()));
    insta::assert_snapshot!(render(&app));
}

#[test]
fn log() {
    let mut app = connected();
    key(&mut app, KeyCode::Char('5'));
    insta::assert_snapshot!(render(&app));
}

#[test]
fn help() {
    let mut app = connected();
    key(&mut app, KeyCode::Char('?'));
    insta::assert_snapshot!(render(&app));
}

#[test]
fn review_diff() {
    let mut app = connected();
    if let Some(d) = &mut app.draft {
        d.network.vlans = VlanSet::from_range(10, 60);
        d.revalidate();
    }
    key(&mut app, KeyCode::Char('a'));
    insta::assert_snapshot!(render(&app));
}

#[test]
fn wizard_welcome() {
    let mut app = App::new("/run/wanderlan/wanderlan.sock", false);
    app.start();
    app.update(Msg::Connected);
    reply(
        &mut app,
        Request::Status,
        Reply::Status(Box::new(fixtures::unconfigured_status())),
    );
    reply(
        &mut app,
        Request::GetConfig,
        Reply::Config(fixtures::unconfigured_texts()),
    );
    reply(
        &mut app,
        Request::Interfaces,
        Reply::Interfaces(fixtures::interfaces()),
    );
    insta::assert_snapshot!(render(&app));
}

#[test]
fn daemon_not_running() {
    let mut app = App::new("/run/wanderlan/wanderlan.sock", false);
    app.start();
    app.update(Msg::ConnectFailed(ClientError::NotRunning {
        path: PathBuf::from("/run/wanderlan/wanderlan.sock"),
    }));
    insta::assert_snapshot!(render(&app));
}

#[test]
fn settings_view() {
    let mut app = connected();
    key(&mut app, KeyCode::Char('8'));
    key(&mut app, KeyCode::Down);
    insta::assert_snapshot!(render(&app));
}

#[test]
fn settings_trunk_per_tunnel() {
    let mut app = connected();
    if let Some(d) = &mut app.draft {
        d.local
            .tunnel_trunks
            .insert(id("haus2"), vec!["ens20".into()]);
    }
    key(&mut app, KeyCode::Char('8'));
    // Down to "to haus2": the fixed rows, then buero, then haus2.
    for _ in 0..super::settings::ROWS.len() + 1 {
        key(&mut app, KeyCode::Down);
    }
    insta::assert_snapshot!(render(&app));
}

#[test]
fn peer_details() {
    let mut app = connected();
    for _ in 0..30 {
        reply(
            &mut app,
            Request::Status,
            Reply::Status(Box::new(fixtures::status())),
        );
    }
    key(&mut app, KeyCode::Enter);
    insta::assert_snapshot!(render(&app));
}

#[test]
fn invitations() {
    let mut app = connected();
    key(&mut app, KeyCode::Char('2'));
    key(&mut app, KeyCode::Char('I'));
    let invitation = |code: &str, rules: SiteRules| Invitation {
        code: code.into(),
        command: format!("wanderlan join 10.8.0.1 {code}"),
        created_secs: 1_795_514_400,
        in_use: false,
        rules,
        expires_secs: None,
    };
    reply(
        &mut app,
        Request::Invites,
        Reply::Invites(vec![
            invitation("K7F3Q-9QX2M", SiteRules::default()),
            invitation(
                "M0K8J-S8T4F",
                SiteRules {
                    name: Some("haus7".into()),
                    vlans: Some("native,20,30".into()),
                    native: None,
                    translations: vec![Translation {
                        local: 130,
                        shared: 30,
                    }],
                    changes: Some(wanderlan_core::config::Changes::Both),
                    allow_self: false,
                    valid_secs: None,
                },
            ),
        ]),
    );
    key(&mut app, KeyCode::Down);
    insta::assert_snapshot!(render(&app));
}

#[test]
fn invite_form() {
    let mut app = connected();
    key(&mut app, KeyCode::Char('2'));
    key(&mut app, KeyCode::Char('i'));
    insta::assert_snapshot!(render(&app));
}

#[test]
fn overview_with_refused_client() {
    let mut app = connected();
    let mut status = fixtures::status();
    status.peers[3].refused = Some("site \"heim\" is already used".into());
    reply(&mut app, Request::Status, Reply::Status(Box::new(status)));
    insta::assert_snapshot!(render(&app));
}

#[test]
fn peer_details_refused() {
    let mut app = connected();
    let mut status = fixtures::status();
    status.peers[0].refused = Some("site \"heim\" is already used".into());
    reply(&mut app, Request::Status, Reply::Status(Box::new(status)));
    key(&mut app, KeyCode::Enter);
    insta::assert_snapshot!(render(&app));
}

#[test]
fn overview_with_sync_problem() {
    let mut app = connected();
    let mut status = fixtures::status();
    status.sync_problem =
        Some("Your change was not taken over by \"buero\": site \"haus9\" is already used".into());
    // And what another network of the box has.
    status.conflicts = vec!["VLANs 20 in bridge br0: network \"lab\" has them there".into()];
    reply(&mut app, Request::Status, Reply::Status(Box::new(status)));
    insta::assert_snapshot!(render(&app));
}

#[test]
fn sites_as_tree() {
    let mut app = connected();
    if let Some(d) = &mut app.draft {
        // haus2 becomes a client of heim: it moves up below heim, next to haus6.
        d.network.sites[2].uplink = Some(id("heim"));
        d.revalidate();
    }
    key(&mut app, KeyCode::Char('2'));
    // Down twice from heim: haus2, then haus6 (the tree order, not the file order).
    key(&mut app, KeyCode::Down);
    key(&mut app, KeyCode::Down);
    assert_eq!(app.sites_selected, 5);
    key(&mut app, KeyCode::Down);
    assert_eq!(
        app.sites_selected, 1,
        "after the clients of heim comes buero"
    );
    key(&mut app, KeyCode::Up);
    insta::assert_snapshot!(render(&app));
}

#[test]
fn vlans_tunnels() {
    let mut app = connected();
    if let Some(d) = &mut app.draft {
        d.network
            .set_tunnel_limit(id("heim"), id("buero"), Some(VlanSet::from_range(20, 30)));
        d.revalidate();
    }
    key(&mut app, KeyCode::Char('3'));
    key(&mut app, KeyCode::Char('t'));
    insta::assert_snapshot!(render(&app));
    // d lifts the limit of the selected tunnel (buero – heim is the fourth).
    for _ in 0..3 {
        key(&mut app, KeyCode::Down);
    }
    key(&mut app, KeyCode::Char('d'));
    assert!(
        app.draft
            .as_ref()
            .is_some_and(|d| d.network.tunnels.is_empty()),
        "the limit is gone"
    );
}

#[test]
fn tunnel_vlans_form() {
    let mut app = connected();
    key(&mut app, KeyCode::Char('3'));
    key(&mut app, KeyCode::Char('t'));
    key(&mut app, KeyCode::Enter);
    insta::assert_snapshot!(render(&app));
}

#[test]
fn a_renamed_site_is_changed_not_new() {
    let mut app = connected();
    if let Some(d) = &mut app.draft {
        d.rename_site(id("haus3"), "hausx");
        d.revalidate();
    }
    key(&mut app, KeyCode::Char('2'));
    let screen = render(&app);
    assert!(!screen.contains("removed"), "{screen}");
    insta::assert_snapshot!(screen);
}

#[test]
fn rename_window() {
    let mut app = connected();
    key(&mut app, KeyCode::Char('2'));
    key(&mut app, KeyCode::Char('N'));
    insta::assert_snapshot!(render(&app));
}

#[test]
fn vlan_mappings_wide() {
    // With room to spare, three spaces between the columns.
    let mut app = connected();
    key(&mut app, KeyCode::Char('3'));
    insta::assert_snapshot!(render_size(&app, 120, 24));
}

#[test]
fn edit_vlan_mapping_form() {
    // Site, then the source VLAN, then the mapped VLAN.
    let mut app = connected();
    key(&mut app, KeyCode::Char('3'));
    key(&mut app, KeyCode::Down);
    key(&mut app, KeyCode::Enter);
    insta::assert_snapshot!(render(&app));
}

#[test]
fn peer_details_limited() {
    let mut app = connected();
    let mut texts = fixtures::config_texts();
    let mut network = parse_network(&texts.network).unwrap().network.unwrap();
    network.set_tunnel_limit(id("heim"), id("buero"), Some(VlanSet::from_range(20, 30)));
    texts.network = render_network(&network);
    reply(&mut app, Request::GetConfig, Reply::Config(texts));
    key(&mut app, KeyCode::Enter);
    insta::assert_snapshot!(render(&app));
}

fn render_size(app: &App, width: u16, height: u16) -> String {
    let mut terminal = Terminal::new(TestBackend::new(width, height)).expect("terminal");
    terminal.draw(|f| draw(f, app)).expect("draw");
    terminal.backend().to_string()
}

#[test]
fn the_help_bar_always_offers_help_and_quit() {
    let mut app = connected();
    if let Some(d) = &mut app.draft {
        // A modified draft adds a and x to every bar.
        d.network.sites[2].uplink = Some(id("heim"));
        d.revalidate();
    }
    for view in ['1', '2', '3', '4', '5', '6', '7', '8'] {
        key(&mut app, KeyCode::Char(view));
        let screen = render(&app);
        let bar = screen.lines().last().unwrap_or_default();
        assert!(
            bar.contains("?  help") && bar.contains("q  quit"),
            "view {view}: {bar}"
        );
        if view != '6' {
            assert!(bar.contains("a  apply"), "view {view}: {bar}");
        }
    }
}

#[test]
fn a_long_message_gets_two_lines() {
    let mut app = connected();
    app.say(
        MessageKind::Error,
        "this site (\"haus5\") may not change site \"buero\": its VLANs, mappings and online state are managed by only \"heim\"; make the change there",
    );
    insta::assert_snapshot!(render(&app));
}

#[test]
fn messages_window() {
    let mut app = connected();
    app.say(MessageKind::Info, "first message");
    app.say(MessageKind::Success, "second message");
    app.say(MessageKind::Error, "third message");
    key(&mut app, KeyCode::Char('M'));
    insta::assert_snapshot!(render(&app));
}

#[test]
fn terminal_too_small() {
    insta::assert_snapshot!(render_size(&connected(), 60, 20));
}

/// The fixture network with six more clients of heim.
fn crowded() -> App {
    let mut app = connected();
    let mut status = fixtures::status();
    for i in 0..6 {
        let mut s = fixtures::summary(&format!("lab{i}"), &format!("10.8.1.{i}"), "10-50");
        s.uplink = Some("heim".into());
        status.sites.push(s);
    }
    reply(&mut app, Request::Status, Reply::Status(Box::new(status)));
    app
}

#[test]
fn overview_with_many_sites_scrolls() {
    let mut app = crowded();
    // Down through the five peers into the sites, to the last one.
    key(&mut app, KeyCode::End);
    insta::assert_snapshot!(render(&app));
}

/// The tunnel to buero is being optimized (12 s in), haus3 optimized the
/// tunnel to this site before.
fn optimizing() -> App {
    use wanderlan_core::api::{TuningState, TuningStatus};
    let mut app = connected();
    let mut status = fixtures::status();
    status.peers[0].tuning = Some(TuningStatus {
        state: TuningState::Running,
        by_peer: false,
        since_ms: 0,
        age_secs: 12,
        here: None,
        there: None,
        error: None,
    });
    status.peers[2].tuning = Some(TuningStatus {
        state: TuningState::Done,
        by_peer: true,
        since_ms: 0,
        age_secs: 180,
        here: Some("ens18 RPS off (off 1.40 Gbit/s, on 900 Mbit/s)".into()),
        there: None,
        error: None,
    });
    reply(&mut app, Request::Status, Reply::Status(Box::new(status)));
    app
}

#[test]
fn overview_while_a_tunnel_is_optimized() {
    insta::assert_snapshot!(render_size(&optimizing(), 120, 30));
}

#[test]
fn peer_details_while_optimized_and_after() {
    let mut app = optimizing();
    key(&mut app, KeyCode::Enter);
    let running = render_size(&app, 120, 30);
    key(&mut app, KeyCode::Esc);
    key(&mut app, KeyCode::Down);
    key(&mut app, KeyCode::Down);
    key(&mut app, KeyCode::Enter);
    insta::assert_snapshot!(format!("{running}\n{}", render_size(&app, 120, 30)));
    // Elsewhere the status line says it.
    key(&mut app, KeyCode::Esc);
    key(&mut app, KeyCode::Char('2'));
    assert!(render_size(&app, 120, 30).contains("⟳ optimizing buero"));
}

#[test]
fn overview_on_a_wide_terminal() {
    insta::assert_snapshot!(render_size(&crowded(), 120, 40));
}

#[test]
fn peer_details_on_a_tall_terminal_with_the_round_trips() {
    let mut app = connected();
    key(&mut app, KeyCode::Enter);
    insta::assert_snapshot!(render_size(&app, 100, 40));
}

#[test]
fn a_long_form_hint_wraps() {
    let mut app = connected();
    key(&mut app, KeyCode::Char('2'));
    key(&mut app, KeyCode::Char('n'));
    // Down to "Tunnel", whose hint is longer than a line.
    for _ in 0..5 {
        key(&mut app, KeyCode::Tab);
    }
    insta::assert_snapshot!(render(&app));
}

fn typed(app: &mut App, text: &str) {
    for c in text.chars() {
        key(app, KeyCode::Char(c));
    }
}

#[test]
fn sites_search() {
    let mut app = connected();
    key(&mut app, KeyCode::Char('2'));
    key(&mut app, KeyCode::Char('/'));
    typed(&mut app, "haus 10-50");
    insta::assert_snapshot!(render(&app));
    // Enter keeps the filter; Up/Down move among the rows shown.
    key(&mut app, KeyCode::Enter);
    key(&mut app, KeyCode::End);
    let d = app.draft.as_ref().unwrap();
    assert_eq!(d.network.sites[app.sites_selected].name, "haus5");
}

#[test]
fn log_search_in_local_time() {
    let mut app = connected();
    app.log.zone = crate::tui::localtime::from_rule("CET-1CEST,M3.5.0,M10.5.0/3");
    key(&mut app, KeyCode::Char('5'));
    key(&mut app, KeyCode::Char('/'));
    typed(&mut app, "loop");
    key(&mut app, KeyCode::Enter);
    insta::assert_snapshot!(render(&app));
    key(&mut app, KeyCode::Char('t'));
    assert!(render(&app).contains("times in UTC"), "t switches to UTC");
}

#[test]
fn site_details() {
    let mut app = connected();
    key(&mut app, KeyCode::Char('2'));
    key(&mut app, KeyCode::Enter);
    insta::assert_snapshot!(render(&app));
    // Down: the next site of the tree (haus6, the client of heim).
    key(&mut app, KeyCode::Down);
    assert!(render(&app).contains(" haus6 "), "{}", render(&app));
}

#[test]
fn the_mouse_selects_opens_and_scrolls() {
    use crossterm::event::{MouseButton, MouseEvent, MouseEventKind};
    let mut app = App::new("/run/wanderlan/wanderlan.sock", true);
    app.start();
    app.update(Msg::Connected);
    reply(
        &mut app,
        Request::Status,
        Reply::Status(Box::new(fixtures::status())),
    );
    reply(
        &mut app,
        Request::GetConfig,
        Reply::Config(fixtures::config_texts()),
    );
    let mouse = |app: &mut App, kind, column, row| {
        app.update(Msg::Mouse(MouseEvent {
            kind,
            column,
            row,
            modifiers: KeyModifiers::NONE,
        }));
        render(app);
    };
    key(&mut app, KeyCode::Char('2'));
    render(&app);
    // Row 5 of the screen is the third site row (buero).
    mouse(&mut app, MouseEventKind::Down(MouseButton::Left), 10, 5);
    let name = |app: &App| {
        app.draft.as_ref().unwrap().network.sites[app.sites_selected]
            .name
            .clone()
    };
    assert_eq!(name(&app), "buero");
    assert!(app.modal.is_none());
    // A click on the selected row opens it.
    mouse(&mut app, MouseEventKind::Down(MouseButton::Left), 10, 5);
    assert!(matches!(&app.modal, Some(Modal::Site { name, .. }) if name == "buero"));
    key(&mut app, KeyCode::Esc);
    render(&app);
    // The wheel over the list moves the selection.
    mouse(&mut app, MouseEventKind::ScrollDown, 10, 5);
    assert_eq!(name(&app), "haus2");
    // A click on "?" in the help bar opens the help.
    let bar = app.scrolls.bar.borrow().clone();
    let (start, _, _) = bar
        .iter()
        .find(|(_, _, k)| *k == "?")
        .copied()
        .expect("? in the bar");
    mouse(
        &mut app,
        MouseEventKind::Down(MouseButton::Left),
        start + 1,
        23,
    );
    assert!(matches!(app.modal, Some(Modal::Help { .. })));
}

#[test]
fn several_trunk_ports_in_the_settings() {
    let mut app = connected();
    key(&mut app, KeyCode::Char('8'));
    // The trunk row: the fixed network rows, then "This site", then "Trunk".
    let trunk_row = super::settings::ROWS
        .iter()
        .position(|r| r.key == "trunk")
        .unwrap();
    for _ in 0..trunk_row {
        key(&mut app, KeyCode::Down);
    }
    key(&mut app, KeyCode::Enter);
    assert!(render(&app).contains("Loading the interfaces"));
    reply(
        &mut app,
        Request::Interfaces,
        Reply::Interfaces(fixtures::interfaces()),
    );
    // A second port typed in "other", then made the main port.
    key(&mut app, KeyCode::End);
    typed(&mut app, "ens20");
    key(&mut app, KeyCode::Enter);
    key(&mut app, KeyCode::Up);
    key(&mut app, KeyCode::Char('m'));
    insta::assert_snapshot!(render(&app));
    key(&mut app, KeyCode::Enter);
    // Applied at once, not kept in the draft; shown once it runs.
    assert!(!app.draft_dirty());
    let mut texts = fixtures::config_texts();
    texts.local = texts
        .local
        .replace("trunk = \"ens19\"", "trunk = [\"ens20\", \"ens19\"]");
    reply(&mut app, Request::GetConfig, Reply::Config(texts));
    assert!(render(&app).contains("ens20, ens19"));
}

#[test]
fn the_interface_of_the_tunnels_as_a_trunk_port() {
    let mut app = connected();
    reply(
        &mut app,
        Request::Interfaces,
        Reply::Interfaces(fixtures::interfaces()),
    );
    key(&mut app, KeyCode::Char('2'));
    key(&mut app, KeyCode::Char('l'));
    // ens18 carries the tunnel to buero: marked, chosen anyway.
    key(&mut app, KeyCode::Down);
    key(&mut app, KeyCode::Char(' '));
    insta::assert_snapshot!(render(&app));
}

#[test]
fn trunk_ports_of_a_tunnel() {
    let mut app = connected();
    reply(
        &mut app,
        Request::Interfaces,
        Reply::Interfaces(fixtures::interfaces()),
    );
    key(&mut app, KeyCode::Char('8'));
    // "to haus2": the fixed rows, then buero, then haus2.
    for _ in 0..=super::settings::ROWS.len() {
        key(&mut app, KeyCode::Down);
    }
    key(&mut app, KeyCode::Enter);
    insta::assert_snapshot!(render(&app));
}

#[test]
fn peer_details_with_its_vlans() {
    let mut app = connected();
    key(&mut app, KeyCode::Enter);
    reply(
        &mut app,
        Request::VlanTraffic,
        Reply::VlanTraffic(fixtures::vlan_traffic()),
    );
    key(&mut app, KeyCode::Down);
    insta::assert_snapshot!(render(&app));
}

#[test]
fn one_vlan_live() {
    let mut app = connected();
    reply(&mut app, Request::MacTable, Reply::Macs(fixtures::macs()));
    key(&mut app, KeyCode::Enter);
    reply(
        &mut app,
        Request::VlanTraffic,
        Reply::VlanTraffic(fixtures::vlan_traffic()),
    );
    // 10, then 20.
    key(&mut app, KeyCode::Down);
    key(&mut app, KeyCode::Enter);
    assert!(matches!(app.modal, Some(Modal::Vlan { vid: 20, .. })));
    // The window records what comes while it is open.
    reply(
        &mut app,
        Request::VlanTraffic,
        Reply::VlanTraffic(fixtures::vlan_traffic()),
    );
    insta::assert_snapshot!(render(&app));
}

#[test]
fn no_traffic_per_vlan_without_counters() {
    let mut app = connected();
    key(&mut app, KeyCode::Enter);
    let mut traffic = fixtures::vlan_traffic();
    traffic.available = false;
    traffic.note = Some("the kernel has no per-VLAN counters per port".into());
    reply(&mut app, Request::VlanTraffic, Reply::VlanTraffic(traffic));
    assert!(render(&app).contains("No traffic per VLAN"));
}

/// heim breaks out VLAN 10 by its default route and VLAN 20 out of ens20
/// (IPv6 there has no uplink); buero breaks out VLAN 30.
fn with_breakouts() -> App {
    use wanderlan_core::api::{BreakoutFamily, BreakoutStatus, Traffic, UplinkStatus};
    let mut app = connected();
    let mut texts = fixtures::config_texts();
    let mut network = parse_network(&texts.network).unwrap().network.unwrap();
    let breakout = |uplink: Option<&str>, except: &[&str]| wanderlan_core::config::Breakout {
        uplink: uplink.map(Into::into),
        except: except
            .iter()
            .filter_map(|e| wanderlan_core::breakout::parse_net(e))
            .collect(),
        upnp: false,
        natpmp: true,
    };
    // Only clients break out: heim is a client of buero here (and the
    // server of haus6).
    for site in &mut network.sites {
        match site.name.as_str() {
            "heim" => {
                site.uplink = Some(id("buero"));
                site.breakout.insert(10, breakout(None, &[]));
                site.breakout
                    .insert(20, breakout(Some("ens20"), &["203.0.113.0/24"]));
            }
            "haus6" => {
                site.breakout.insert(30, breakout(None, &[]));
            }
            _ => {}
        }
    }
    texts.network = render_network(&network);
    reply(&mut app, Request::GetConfig, Reply::Config(texts));
    let out = |dev: &str| BreakoutFamily {
        dev: Some(dev.into()),
        ..BreakoutFamily::default()
    };
    let mut status = fixtures::status();
    status.breakout = vec![
        BreakoutStatus {
            vid: 10,
            bridge: "br0".into(),
            router: "wlbo10".into(),
            uplink: None,
            except: Vec::new(),
            ipv4: out("ens18"),
            ipv6: out("ens18"),
            ready: true,
            blocked: None,
            rx_bps: 12_400_000,
            tx_bps: 98_000_000,
            traffic: Traffic::default(),
            upnp: None,
            routers6: vec![wanderlan_core::api::Router6 {
                mac: "00:00:5e:00:02:01".into(),
                age_secs: 310,
            }],
            fastpath: Some("on".into()),
        },
        BreakoutStatus {
            vid: 20,
            bridge: "br0".into(),
            router: "wlbo20".into(),
            uplink: Some("ens20".into()),
            except: vec!["203.0.113.0/24".into()],
            ipv4: BreakoutFamily {
                gateway: Some("192.0.2.1".into()),
                ..out("ens20")
            },
            ipv6: BreakoutFamily {
                reason: Some("ens20 has no global IPv6 address".into()),
                ..BreakoutFamily::default()
            },
            ready: true,
            blocked: None,
            rx_bps: 0,
            tx_bps: 0,
            traffic: Traffic::default(),
            upnp: None,
            routers6: Vec::new(),
            fastpath: Some("on".into()),
        },
    ];
    status.uplinks = vec![
        UplinkStatus {
            name: "ens18".into(),
            up: true,
            addresses: vec!["192.168.1.50".into(), "2001:db8:51::2".into()],
            gateway4: Some("192.168.1.1".into()),
            gateway6: Some("fe80::1".into()),
            default4: true,
            default6: true,
            pointopoint: false,
        },
        UplinkStatus {
            name: "ens20".into(),
            up: true,
            addresses: vec!["192.0.2.2".into()],
            gateway4: Some("192.0.2.1".into()),
            ..UplinkStatus::default()
        },
    ];
    reply(&mut app, Request::Status, Reply::Status(Box::new(status)));
    app
}

#[test]
fn breakout_view() {
    let mut app = with_breakouts();
    key(&mut app, KeyCode::Char('7'));
    key(&mut app, KeyCode::Down);
    insta::assert_snapshot!(render(&app));
}

#[test]
fn the_breakout_search_keeps_the_selection() {
    let mut app = with_breakouts();
    key(&mut app, KeyCode::Char('7'));
    let selected = |app: &App| {
        app.breakout_rows()
            .get(app.breakouts_selected)
            .map(|(_, vid)| *vid)
    };
    key(&mut app, KeyCode::Char('/'));
    for c in "haus6".chars() {
        key(&mut app, KeyCode::Char(c));
    }
    assert_eq!(selected(&app), Some(30));
    // All rows again: still VLAN 30 of haus6, not the first row.
    for _ in 0..5 {
        key(&mut app, KeyCode::Backspace);
    }
    assert_eq!(app.breakout_rows().len(), 3);
    assert_eq!(selected(&app), Some(30));
    // While it is typed, c and r type.
    assert!(!app.confirm_keys_live());
}

#[test]
fn breakout_form() {
    let mut app = with_breakouts();
    key(&mut app, KeyCode::Char('7'));
    key(&mut app, KeyCode::Char('n'));
    insta::assert_snapshot!(render(&app));
    // NAT-PMP only with UPnP on.
    let natpmp = |app: &App| match &app.modal {
        Some(Modal::Form(form)) => form.field("natpmp").is_some_and(|f| f.enabled),
        other => panic!("the form: {other:?}"),
    };
    assert!(!natpmp(&app));
    for _ in 0..4 {
        key(&mut app, KeyCode::Tab);
    }
    key(&mut app, KeyCode::Right);
    assert!(natpmp(&app));
    key(&mut app, KeyCode::Tab);
    insta::assert_snapshot!(render(&app));
}

/// Enter on the uplink of a breakout lists the interfaces of this box (not
/// its trunk port); the one chosen goes into the form, Esc changes nothing.
#[test]
fn upnp_ports_window() {
    use wanderlan_core::api::{UpnpDevice, UpnpStatus};
    use wanderlan_core::upnp::{PortMapping, Proto, Via};
    let mut app = with_breakouts();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let device: std::net::Ipv4Addr = "10.10.0.23".parse().unwrap();
    let mapping = |proto, external, via| PortMapping {
        proto,
        external,
        client: device,
        port: external,
        description: "game".into(),
        expires: Some(now + 3 * 86_400 + 100),
        via,
    };
    if let Some(status) = app.status.as_mut() {
        status.breakout[0].upnp = Some(UpnpStatus {
            mappings: vec![
                mapping(Proto::Tcp, 18080, Via::Upnp),
                mapping(Proto::Udp, 3074, Via::NatPmp),
            ],
            external: Some("203.0.113.7".into()),
            upstream: "203.0.113.7 of ens18 is public: the ports are open to the internet".into(),
            natpmp: true,
            devices: vec![UpnpDevice {
                address: device.to_string(),
                mac: Some("aa:bb:cc:00:00:23".into()),
                missing_since: Some(now - 240),
            }],
        });
    }
    let heim = id("heim");
    if let Some(site) = app.draft.as_mut().and_then(|d| d.network.site_mut(heim)) {
        site.breakout.entry(10).or_default().upnp = true;
    }
    key(&mut app, KeyCode::Char('7'));
    app.breakouts_selected = app
        .breakout_rows()
        .iter()
        .position(|r| *r == (heim, 10))
        .expect("VLAN 10 of heim");
    key(&mut app, KeyCode::Char('p'));
    assert!(matches!(&app.modal, Some(Modal::UpnpPorts { router, .. }) if router == "wlbo10"));
    insta::assert_snapshot!(render_size(&app, 120, 24));
    // D: every port of the device, after a question.
    key(&mut app, KeyCode::Char('D'));
    let fx = app.update(Msg::Key(KeyEvent::new(
        KeyCode::Char('y'),
        KeyModifiers::NONE,
    )));
    assert!(
        fx.iter().any(|e| matches!(
            e,
            crate::tui::app::Effect::Request(Request::UpnpClose(p))
                if p.router == "wlbo10" && p.device.as_deref() == Some("10.10.0.23")
        )),
        "{fx:?}"
    );
    assert!(matches!(&app.modal, Some(Modal::UpnpPorts { .. })));
}

#[test]
fn breakout_uplinks() {
    use wanderlan_core::api::UplinkStatus;
    let mut app = with_breakouts();
    if let Some(status) = app.status.as_mut() {
        status.uplinks.push(UplinkStatus {
            name: "ens19".into(),
            up: true,
            gateway4: Some("192.0.2.1".into()),
            ..UplinkStatus::default()
        });
        status.uplinks.push(UplinkStatus {
            name: "wg0".into(),
            up: true,
            addresses: vec!["10.66.0.2".into()],
            pointopoint: true,
            ..UplinkStatus::default()
        });
    }
    key(&mut app, KeyCode::Char('7'));
    key(&mut app, KeyCode::Char('n'));
    // Site, VLAN, then the uplink.
    key(&mut app, KeyCode::Tab);
    key(&mut app, KeyCode::Tab);
    key(&mut app, KeyCode::Enter);
    assert!(
        matches!(app.modal, Some(Modal::Uplinks(_))),
        "{:?}",
        app.modal
    );
    insta::assert_snapshot!(render(&app));
    let uplink = |app: &App| match &app.modal {
        Some(Modal::Form(form)) => form.field_value("uplink"),
        other => panic!("the form: {other:?}"),
    };
    // default route, ens18, ens20, wg0: the trunk port ens19 is not listed.
    key(&mut app, KeyCode::Down);
    key(&mut app, KeyCode::Down);
    key(&mut app, KeyCode::Enter);
    assert_eq!(uplink(&app), "ens20");
    key(&mut app, KeyCode::Enter);
    key(&mut app, KeyCode::Down);
    key(&mut app, KeyCode::Esc);
    assert_eq!(uplink(&app), "ens20", "Esc keeps it");
    // A trunk port typed in is refused.
    key(&mut app, KeyCode::Enter);
    key(&mut app, KeyCode::End);
    for c in "ens19".chars() {
        key(&mut app, KeyCode::Char(c));
    }
    key(&mut app, KeyCode::Enter);
    match &app.modal {
        Some(Modal::Uplinks(p)) => {
            assert!(p.error.as_deref().is_some_and(|e| e.contains("trunk port")));
        }
        other => panic!("still the window: {other:?}"),
    }
}

/// Every key the help bar offers in a view is explained in the section of
/// that view (or in "Everywhere"), and `?` opens the help there.
#[test]
fn help_bar_keys_are_explained() {
    use crate::tui::app::View;
    use crate::tui::help;
    let mut app = connected();
    let views = [
        View::Overview,
        View::Sites,
        View::Vlans,
        View::Macs,
        View::Log,
        View::Breakout,
        View::Settings,
    ];
    for (view, tunnels) in views
        .iter()
        .map(|v| (*v, false))
        .chain(std::iter::once((View::Vlans, true)))
    {
        app.view = view;
        app.vlans_tunnels = tunnels;
        let number = format!("{} ", view.index() + 1);
        let explained: Vec<&str> = help::SECTIONS
            .iter()
            .filter(|s| s.title.starts_with(&number) || s.title == "Everywhere")
            .flat_map(|s| s.keys.iter())
            .flat_map(|(k, _)| k.split([',', ' ']).chain(std::iter::once(*k)))
            .collect();
        for (key, _) in help::bar(&app) {
            assert!(
                key == "1-8" || explained.contains(&key),
                "{view:?}: the bar offers {key}, the help does not explain it"
            );
        }
        key(&mut app, KeyCode::Char('?'));
        let line = usize::from(help::section_line(view));
        assert!(
            matches!(&help::lines()[line], help::HelpLine::Title(t) if t.starts_with(&number)),
            "{view:?}"
        );
        key(&mut app, KeyCode::Esc);
    }
}

#[test]
fn speed_test_window() {
    use wanderlan_core::api::{SpeedRun, Speedtest, SpeedtestParams};
    let mut app = connected();
    let name = app.selected_peer().map(|p| p.name.clone()).expect("a peer");
    // S on a peer: a window that waits for the result.
    let fx = app.update(Msg::Key(KeyEvent::new(
        KeyCode::Char('S'),
        KeyModifiers::NONE,
    )));
    assert!(
        fx.iter().any(|e| matches!(
            e,
            crate::tui::app::Effect::Request(Request::Speedtest(p)) if p.site == name
        )),
        "{fx:?}"
    );
    assert!(matches!(&app.modal, Some(Modal::Measurement { .. })));
    assert!(app.measurement.as_ref().is_some_and(|m| m.lines.is_none()));
    // Closed, P meanwhile: its window again, no second measurement.
    key(&mut app, KeyCode::Esc);
    let fx = app.update(Msg::Key(KeyEvent::new(
        KeyCode::Char('P'),
        KeyModifiers::NONE,
    )));
    assert!(
        !fx.iter()
            .any(|e| matches!(e, crate::tui::app::Effect::Request(Request::Perf(_)))),
        "{fx:?}"
    );
    assert!(matches!(&app.modal, Some(Modal::Measurement { .. })));
    // The result comes while the help is open: its window after that.
    key(&mut app, KeyCode::Esc);
    key(&mut app, KeyCode::Char('?'));
    assert!(matches!(&app.modal, Some(Modal::Help { .. })));
    let run = |frame, up, bits_per_second| SpeedRun {
        frame,
        up,
        bits_per_second,
        sent: frame.map(|_| 1000),
        arrived: frame.map(|_| 990),
        busiest_core: None,
        error: None,
    };
    let test = Speedtest {
        peer: name.clone(),
        address: "10.8.0.2".into(),
        seconds: 5,
        pmtu: None,
        runs: vec![
            run(None, true, 940_000_000),
            run(None, false, 610_000_000),
            run(Some(1400), true, 880_000_000),
            run(Some(1400), false, 590_000_000),
        ],
    };
    reply(
        &mut app,
        Request::Speedtest(SpeedtestParams {
            site: name,
            seconds: Some(5),
        }),
        Reply::Speedtest(Box::new(test)),
    );
    assert!(matches!(&app.modal, Some(Modal::Help { .. })));
    key(&mut app, KeyCode::Esc);
    insta::assert_snapshot!(render_size(&app, 120, 24));
}
