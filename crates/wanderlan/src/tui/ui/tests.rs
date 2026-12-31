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
use crate::tui::app::{App, MessageKind, Modal, Msg, Reply, View};
use crate::tui::fixtures::{self, id};

fn render(app: &App) -> String {
    let mut terminal = Terminal::new(TestBackend::new(80, 24)).expect("terminal");
    terminal.draw(|f| draw(f, app)).expect("draw");
    terminal.backend().to_string()
}

pub(super) fn key(app: &mut App, code: KeyCode) {
    app.update(Msg::Key(KeyEvent::new(code, KeyModifiers::NONE)));
}

pub(super) fn reply(app: &mut App, request: Request, reply: Reply) {
    app.update(Msg::Response {
        request,
        result: Ok(reply),
    });
}

/// The answer to the traffic per VLAN the open window asks for.
pub(super) fn vlan_reply(app: &mut App, traffic: wanderlan_core::api::VlanTraffic) {
    let request = Request::VlanTraffic(app.vlan_traffic_wanted().unwrap_or_default());
    reply(app, request, Reply::VlanTraffic(traffic));
}

pub(super) fn connected() -> App {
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

/// The overview names every problem of the site: identities that
/// collide, other users the box does not keep from the tunnels, a program
/// that takes wanderlan's rules away, and identities a box offers that are
/// not confirmed yet.
#[test]
fn the_overview_shows_collisions_the_guard_and_unconfirmed_identities() {
    let mut app = connected();
    let mut status = fixtures::status();
    status.collisions = vec!["\"lab\": the VNI of \"office\"".into()];
    status.guard_problem = Some("no cgroup v2 hierarchy".into());
    status.firewall_problem = Some("another program (nft) changes the rules".into());
    status.peers[0].offered_identity = Some("x".repeat(44));
    reply(&mut app, Request::Status, Reply::Status(Box::new(status)));
    let screen = render_size(&app, 160, 40);
    for text in [
        "Tunnel not built, its identity collides: \"lab\": the VNI of \"office\"",
        "Other users of the box are not kept from the tunnels: no cgroup v2 hierarchy",
        "Another program (nft) changes the rules",
        "office offers an identity, not confirmed yet",
    ] {
        assert!(screen.contains(text), "{text}\n{screen}");
    }
}

/// Where the header does not fit, it keeps the site and its problems and
/// leaves out lines about what runs first; it says how many it leaves
/// out.
#[test]
fn a_capped_header_keeps_the_problems() {
    let mut app = connected();
    let mut status = fixtures::status();
    status.sync_problem =
        Some("Your change was not taken over by \"office\": site \"depot\" is already used".into());
    status.conflicts = vec!["VLANs 20 in bridge br0: network \"iot\" has them there".into()];
    reply(&mut app, Request::Status, Reply::Status(Box::new(status)));
    let screen = render(&app);
    for text in [
        " hq  server",
        "Blocked by the loop guard",
        "Your change was not taken over",
        "Left out, another network of this box has it",
        "more lines: `wanderlan status` shows all of them",
    ] {
        assert!(screen.contains(text), "{text}\n{screen}");
    }
}

/// Many problems at once (here VLANs that another network of the box
/// has) take about a third of the overview at most, more only where the
/// lists leave room: the peers stay in view, and the header says that
/// there is more.
#[test]
fn many_problems_leave_the_peers_in_view() {
    let mut app = connected();
    let mut status = fixtures::status();
    status.conflicts = (1..=30)
        .map(|n| format!("VLANs {n} in bridge br0: network \"iot\" has them there"))
        .collect();
    reply(&mut app, Request::Status, Reply::Status(Box::new(status)));
    for (name, width, height) in [
        ("many_problems_80x24", 80, 24),
        ("many_problems_160x40", 160, 40),
    ] {
        let screen = render_size(&app, width, height);
        assert!(screen.contains("Direct peers"), "{screen}");
        assert!(screen.contains("more lines"), "{screen}");
        insta::assert_snapshot!(name, screen);
    }
}

/// A port the loop guard blocked, when it comes back and how to unblock
/// it take one row of 80 columns, also with the longest name of an
/// interface and the longest wait.
#[test]
fn a_blocked_port_takes_one_row() {
    let app = connected();
    let line = " Blocked by the loop guard: vx-lab, again in 4m (3rd)  (peer row: u)";
    for (name, width, height) in [
        ("a_blocked_port_80x24", 80, 24),
        ("a_blocked_port_160x40", 160, 40),
    ] {
        let screen = render_size(&app, width, height);
        assert!(screen.lines().any(|l| l.contains(line)), "{screen}");
        insta::assert_snapshot!(name, screen);
    }
    let mut app = connected();
    let mut status = fixtures::status();
    let port = "vx-abcdefghijkl";
    status.peers[0].port = port.into();
    status.blocked = vec![port.into()];
    status.blocked_retry = vec![wanderlan_core::api::BlockedRetry {
        port: port.into(),
        seconds: 3600,
        count: 12,
    }];
    reply(&mut app, Request::Status, Reply::Status(Box::new(status)));
    let line = format!(" Blocked by the loop guard: {port}, again in 60m (12th)  (peer row: u)");
    assert!(line.len() <= 80);
    let screen = render(&app);
    assert!(screen.lines().any(|l| l.contains(&line)), "{screen}");
}

#[test]
fn overview_with_pending_change() {
    let mut app = connected();
    let mut status = fixtures::status();
    status.pending = Some(PendingChange {
        remaining_secs: 37,
        source: ChangeSource::Sync {
            peer: "office".into(),
        },
        note: None,
        first: false,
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
        // Source VLAN 20 mapped twice at home.
        d.network.maps[1].shared = 20;
        d.revalidate();
    }
    key(&mut app, KeyCode::Char('3'));
    insta::assert_snapshot!(render(&app));
}

#[test]
fn mac_table() {
    let mut app = connected();
    key(&mut app, KeyCode::Char(View::Macs.key()));
    reply(&mut app, Request::MacTable, Reply::Macs(fixtures::macs()));
    insta::assert_snapshot!(render(&app));
}

/// Where the daemon sent the newest of its MAC addresses only, the view
/// says how many there are.
#[test]
fn the_mac_table_says_how_many_there_are() {
    let mut app = connected();
    let mut status = fixtures::status();
    status.mac_table_total = Some(9812);
    reply(&mut app, Request::Status, Reply::Status(Box::new(status)));
    key(&mut app, KeyCode::Char(View::Macs.key()));
    reply(&mut app, Request::MacTable, Reply::Macs(fixtures::macs()));
    let screen = render(&app);
    let shown = format!("{} of 9812", fixtures::macs().len());
    assert!(screen.contains(&shown), "{screen}");
}

#[test]
fn log() {
    let mut app = connected();
    key(&mut app, KeyCode::Char(View::Log.key()));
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
    key(&mut app, KeyCode::Char(View::Settings.key()));
    key(&mut app, KeyCode::Down);
    insta::assert_snapshot!(render(&app));
}

/// A long explanation is shown in full where it fits (the help area grows
/// with it), and the mode of each tunnel has a row of its own.
#[test]
fn settings_explained_in_full_with_the_mode_per_tunnel() {
    use super::settings::{ROWS, Setting, settings};
    let mut app = connected();
    if let Some(d) = &mut app.draft {
        d.local
            .set_tunnel_pin(id("lab"), wanderlan_core::config::TunnelPin::Nat);
    }
    key(&mut app, KeyCode::Char(View::Settings.key()));
    app.settings_selected = ROWS
        .iter()
        .position(|r| r.key == "fragments")
        .expect("fragments");
    let screen = render(&app);
    assert!(screen.contains("clamped."), "{screen}");
    let lab = app
        .draft
        .as_ref()
        .and_then(|d| d.network.sites.iter().position(|s| s.name == "lab"))
        .expect("lab");
    app.settings_selected = settings(app.draft.as_ref())
        .iter()
        .position(|s| *s == Setting::TunnelMode(lab))
        .expect("a mode row for lab");
    insta::assert_snapshot!(render(&app));
}

#[test]
fn settings_trunk_per_tunnel() {
    let mut app = connected();
    if let Some(d) = &mut app.draft {
        d.local
            .tunnel_trunks
            .insert(id("lab"), vec!["ens20".into()]);
    }
    key(&mut app, KeyCode::Char(View::Settings.key()));
    // Down to "to lab": the fixed rows, then office, then lab.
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

/// The tunnel settings of a peer: named in its details with their key, on
/// the smallest terminal too, and a window of their own.
#[test]
fn the_tunnel_settings_of_a_peer() {
    let mut app = connected();
    key(&mut app, KeyCode::Enter);
    let details = render(&app);
    assert!(
        details.contains("│ Settings      s  Tunnel settings: relay queue auto (default)"),
        "{details}"
    );
    key(&mut app, KeyCode::Char('s'));
    insta::assert_snapshot!("tunnel_settings", render(&app));
    insta::assert_snapshot!("tunnel_settings_wide", render_size(&app, 100, 40));
    // A value of one's own: the field beside it.
    key(&mut app, KeyCode::Right);
    key(&mut app, KeyCode::Right);
    key(&mut app, KeyCode::Down);
    for c in "25".chars() {
        key(&mut app, KeyCode::Char(c));
    }
    insta::assert_snapshot!("tunnel_settings_own_value", render_size(&app, 100, 40));
}

#[test]
fn invitations() {
    let mut app = connected();
    key(&mut app, KeyCode::Char('2'));
    key(&mut app, KeyCode::Char('I'));
    let invitation = |code: &str, rules: SiteRules| Invitation {
        code: code.into(),
        command: format!("wanderlan join 10.8.0.1 {code}"),
        ways: Vec::new(),
        router: None,
        // (A private address: where a box outside its LAN or VPN joins.)
        note: wanderlan_core::join::invitation_note([10, 8, 0, 1].into(), 51821, 51822),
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
                    name: Some("barn".into()),
                    vlans: Some("native,20,30".into()),
                    native: None,
                    translations: vec![Translation {
                        local: 130,
                        shared: 30,
                    }],
                    changes: Some(wanderlan_core::config::Changes::Both),
                    allow_self: false,
                    plain: false,
                    valid_secs: None,
                },
            ),
        ]),
    );
    key(&mut app, KeyCode::Down);
    insta::assert_snapshot!(render(&app));
}

/// Up to four commands, one per address; what does not fit in a line goes on
/// in the next.
#[test]
fn an_invitation_with_every_address() {
    let mut app = connected();
    key(&mut app, KeyCode::Char('2'));
    key(&mut app, KeyCode::Char('I'));
    let code = "K7F3Q-9QX2M";
    let way = |address: &str, public: bool| {
        let address = address.parse().unwrap();
        let target = wanderlan_core::join::target_text(address, 41821, 51821);
        wanderlan_core::api::JoinWay {
            address,
            public,
            command: format!("wanderlan --net office join {target} {code}"),
        }
    };
    let invitation = Invitation {
        code: code.into(),
        command: format!("wanderlan --net office join 10.8.0.1:41821 {code}"),
        ways: vec![
            way("10.8.0.1", false),
            way("fd00:8::1", false),
            way("203.0.113.20", true),
            way("2001:db8:1234:5678:9abc:def0:1234:5678", true),
        ],
        router: Some(wanderlan_core::join::router_note(41821, 41822)),
        note: None,
        created_secs: 1_795_514_400,
        in_use: false,
        rules: SiteRules::default(),
        expires_secs: None,
    };
    reply(
        &mut app,
        Request::InvitesPublic,
        Reply::Invites(vec![invitation.clone()]),
    );
    insta::assert_snapshot!("invitation_with_every_address", render(&app));
    // The overview has room for one, and says that there are more.
    key(&mut app, KeyCode::Esc);
    key(&mut app, KeyCode::Char('1'));
    app.invitation = Some(invitation);
    let screen = render_size(&app, 120, 30);
    assert!(
        screen.contains("join 10.8.0.1:41821 K7F3Q-9QX2M  or at 3 more address(es)"),
        "{screen}"
    );
}

#[test]
fn invite_form() {
    let mut app = connected();
    key(&mut app, KeyCode::Char('2'));
    key(&mut app, KeyCode::Char('i'));
    insta::assert_snapshot!(render(&app));
}

#[test]
fn the_notes_of_a_form_stay_in_view_and_wrap() {
    let mut app = connected();
    key(&mut app, KeyCode::Char('2'));
    key(&mut app, KeyCode::Char('i'));
    for _ in 0..3 {
        key(&mut app, KeyCode::Tab);
    }
    // No VLAN of the network: no field of the form is wrong by itself.
    typed(&mut app, "60:130");
    key(&mut app, KeyCode::Enter);
    let screen = render(&app);
    assert!(
        screen.contains("error: map #3: source VLAN 60 is not one of the VLANs of site")
            && screen.contains("nor of its own VLANs"),
        "{screen}"
    );
    // Also with the focus at the last field, and what the daemon says.
    for _ in 0..3 {
        key(&mut app, KeyCode::Tab);
    }
    if let Some(crate::tui::app::Modal::Form(form)) = &mut app.modal {
        form.notes.clear();
        form.set_note_error(format!("{}the end", "a long reason ".repeat(12)));
    }
    let screen = render(&app);
    assert!(
        screen.contains("how long the code works") && screen.contains("the end"),
        "{screen}"
    );
}

#[test]
fn overview_with_refused_client() {
    let mut app = connected();
    let mut status = fixtures::status();
    status.peers[3].refused = Some("site \"hq\" is already used".into());
    reply(&mut app, Request::Status, Reply::Status(Box::new(status)));
    insta::assert_snapshot!(render(&app));
}

#[test]
fn peer_details_refused() {
    let mut app = connected();
    let mut status = fixtures::status();
    status.peers[0].refused = Some("site \"hq\" is already used".into());
    reply(&mut app, Request::Status, Reply::Status(Box::new(status)));
    key(&mut app, KeyCode::Enter);
    insta::assert_snapshot!(render(&app));
}

/// How the measurement of the order of the packets stands, where there is
/// one.
#[test]
fn peer_details_say_how_the_order_is_measured() {
    use wanderlan_core::api::{OrderFound, OrderStatus};
    let mut app = connected();
    key(&mut app, KeyCode::Enter);
    let whole = |app: &App| render_size(app, 80, 60);
    let details = whole(&app);
    assert!(
        details.contains("│ Sent") && !details.contains("│ Order"),
        "{details}"
    );
    let mut status = fixtures::status();
    status.peers[0].order = Some(OrderStatus {
        found: Some(OrderFound::All),
        found_secs: Some(200),
        testing: None,
        answers: 0,
        late: 0,
        lost: 0,
        next_secs: None,
    });
    reply(&mut app, Request::Status, Reply::Status(Box::new(status)));
    let details = whole(&app);
    assert!(
        details.contains("│ Order        all arrive in order, measured 3 min ago"),
        "{details}"
    );
}

#[test]
fn the_facts_of_the_peer_details_scroll_on_a_small_terminal() {
    let mut app = connected();
    let mut status = fixtures::status();
    status.peers[0].sync_error = Some(format!("{}the end", "a long reason ".repeat(12)));
    reply(&mut app, Request::Status, Reply::Status(Box::new(status)));
    key(&mut app, KeyCode::Enter);
    // What is wrong comes first, in full.
    let top = render(&app);
    assert!(
        top.contains("│ Sync         a long") && top.contains("the end") && !top.contains("│ Sent"),
        "{top}"
    );
    for _ in 0..10 {
        key(&mut app, KeyCode::PageDown);
    }
    let end = render(&app);
    assert!(!end.contains("│ Sync") && end.contains("│ Sent"), "{end}");
    // From the last line, not from ten pages down.
    key(&mut app, KeyCode::PageUp);
    assert_ne!(render(&app), end);
}

#[test]
fn peer_details_name_the_wireguard_port_of_an_encrypted_tunnel() {
    let mut app = connected();
    let mut status = fixtures::status();
    // office (a server): this site sends to its WireGuard port; shop (a
    // client of hq, never answered): its WireGuard comes here.
    status.peers[0].encrypted = true;
    status.peers[0].wireguard = Some(wanderlan_core::api::WgPeerStatus {
        handshake_secs: Some(12),
        set_secs: Some(600),
        endpoint: Some("10.8.0.2:51823".into()),
        port: 51823,
        ..Default::default()
    });
    status.peers[4].encrypted = true;
    status.peers[4].last_reply_secs = None;
    // Its lane relay, with the subflows of one lane.
    status.peers[0].relay = Some(wanderlan_core::api::RelayStatus {
        on: true,
        ready: true,
        active: 1,
        splits: 7,
        warm: 2,
        tx_bytes: 3_000_000,
        rx_bytes: 250_000_000,
        lanes: vec![wanderlan_core::api::RelayLaneStatus {
            lane: 1,
            subflows: 2,
            ..Default::default()
        }],
        ..Default::default()
    });
    reply(&mut app, Request::Status, Reply::Status(Box::new(status)));
    key(&mut app, KeyCode::Enter);
    // Between two servers both ends listen: their control and WireGuard
    // ports, marked where the probes checked them (with one lane, a
    // handshake tells nothing of one end's WireGuard port), and what the
    // tunnel does not need.
    let office = render_size(&app, 130, 50);
    for line in [
        "│ Probes       to 10.8.0.2 UDP/TCP 51821 ",
        "│ Open ports   at hq, this site: UDP+TCP 51821  UDP 51823 WireGuard   (a router in front forwards them, same numbers) ",
        "│              at office: UDP+TCP 51821 ✓  UDP 51823 WireGuard ",
        "│              not needed: UDP 51822 (plain tunnels only), 51824-51827 (inside the boxes) ",
        "│              each box's firewall lets in what comes from wlg* (nftables: iifname \"wlg*\" accept) ",
        "│ Encryption   encrypted (WireGuard), handshake 12 s ago, endpoint 10.8.0.2:51823",
        "│ Lane relay   on, ready; 1 split now, 7 since the start;",
    ] {
        assert!(office.contains(line), "{line}\n{office}");
    }
    // Its rates count what the relay carried past the tunnel's device,
    // whose counts it has beside them.
    for line in [
        ", and 250.0 MB by the lane relay",
        ", and 3.0 MB by the lane relay",
    ] {
        assert!(office.contains(line), "{line}\n{office}");
    }
    for _ in 0..4 {
        key(&mut app, KeyCode::Right);
    }
    // A client of this site: its ports here, what to check on a line of
    // its own, so that they are in view.
    let shop = render_size(&app, 130, 50);
    for line in [
        "│ Probes       to 10.8.0.16 UDP/TCP 51821 ",
        "│              never answered: check the route to it and that this site lets UDP/TCP 51821 and UDP 51823 in (log: 7, p)",
        "│ Open ports   at hq, this site: UDP+TCP 51821 ✗  UDP 51823 … WireGuard ",
        "│              at shop: nothing (a client only sends) ",
    ] {
        assert!(shop.contains(line), "{line}\n{shop}");
    }
}

/// The firewall window (F, from any view): the ports of this box by what
/// they carry, with the peers that come to them and what shows they get
/// through, what is not needed, and every other site in short.
#[test]
fn the_firewall_window_lists_what_this_box_and_every_site_must_let_in() {
    let mut app = connected();
    let mut status = fixtures::status();
    // office (a server): encrypted, its handshake came; shop (a client of
    // hq, never answered): encrypted too.
    status.peers[0].encrypted = true;
    status.peers[0].wireguard = Some(wanderlan_core::api::WgPeerStatus {
        handshake_secs: Some(12),
        set_secs: Some(600),
        endpoint: Some("10.8.0.2:51823".into()),
        port: 51823,
        ..Default::default()
    });
    status.peers[4].encrypted = true;
    status.peers[4].last_reply_secs = None;
    reply(&mut app, Request::Status, Reply::Status(Box::new(status)));
    key(&mut app, KeyCode::Char('3'));
    key(&mut app, KeyCode::Char('F'));
    let screen = render_size(&app, 120, 50);
    for line in [
        "Firewall: what to let in",
        "│ This box: hq (server) ",
        "│ Let these in, or forward them with the same numbers on a router in front: ",
        // Between servers this box cannot tell its own end; a client of
        // it can: shop never answered.
        "│   UDP+TCP 51821   control: probes, sync, joins (always encrypted) ",
        "│                   for cabin, home, lab, office, shop (offline) ✗ ",
        "│   UDP 51823       WireGuard of the encrypted tunnels, all their lanes ",
        "│                   for office, shop (offline) … ",
        "│   UDP 51822       VXLAN of the plain tunnels ",
        "│                   for cabin, home, lab ",
        "Not needed: UDP and TCP 51824-51827 (inside the box:",
        "by the prefix (the lanes are wlgx1 to ",
        "│ wlgx15): ",
        "│   nftables  iifname \"wlg*\" accept ",
        "│ The other sites (their firewall or router; ✓ checked from here) ",
        // office's other tunnels are plain.
        "UDP+TCP 51821 ✓   UDP 51823 WireGuard   UDP 51822 VXLAN ",
        "│   shop (client of hq, offline)  nothing: a client only connects out ",
    ] {
        assert!(screen.contains(line), "{line}\n{screen}");
    }
    // Esc closes it.
    key(&mut app, KeyCode::Esc);
    assert!(app.modal.is_none());
}

/// An encrypted tunnel with four lanes: a row per lane, counted from 1,
/// with its traffic now, its way on the wire (every lane to the lane
/// server's WireGuard port), the relay's subflows on it and its law.
#[test]
fn peer_details_show_the_lanes_in_a_table() {
    use std::time::{Duration, Instant};
    use wanderlan_core::api::{
        LaneStatus, LanesStatus, PacerLaneStatus, RelayLaneStatus, RelayStatus, WgPeerStatus,
    };
    let mut app = connected();
    let status = |grown: u64| {
        let mut status = fixtures::status();
        let office = &mut status.peers[0];
        office.encrypted = true;
        office.wireguard = Some(WgPeerStatus {
            handshake_secs: Some(12),
            set_secs: Some(600),
            endpoint: Some("10.8.0.2:51823".into()),
            port: 51823,
            rx_bytes: 1_000_000 + grown,
            tx_bytes: 40_000_000 + 30 * grown,
            lanes: Some(LanesStatus {
                offer: 4,
                follow: true,
                peer_offer: Some(4),
                peer_follow: true,
                relay: true,
                peer_relay: true,
                agreed: 4,
                role: "client".into(),
                lanes: (1..4)
                    .map(|lane| LaneStatus {
                        lane,
                        state: if lane == 3 { "waiting" } else { "up" }.into(),
                        port: 51824 + u16::from(lane),
                        wire_port: Some(61000 + u16::from(lane)),
                        handshake_secs: (lane != 3).then_some(20 + u64::from(lane)),
                        rx_bytes: 900_000 + grown,
                        tx_bytes: 38_000_000 + 25 * grown,
                        failed: u32::from(lane == 3),
                        ..LaneStatus::default()
                    })
                    .collect(),
                ..LanesStatus::default()
            }),
            ..WgPeerStatus::default()
        });
        office.relay = Some(RelayStatus {
            on: true,
            ready: true,
            active: 1,
            splits: 3,
            warm: 2,
            lanes: (0..4)
                .map(|lane| RelayLaneStatus {
                    lane,
                    subflows: if lane == 3 { 0 } else { 2 },
                    ..RelayLaneStatus::default()
                })
                .collect(),
            ..RelayStatus::default()
        });
        if let Some(pacer) = office.pacer.as_mut() {
            pacer.lanes = (0..4)
                .map(|lane| PacerLaneStatus {
                    lane,
                    phase: (lane != 3).then(|| "cruise".into()),
                    window_bytes: (lane != 3).then_some(412_000),
                    loss_permille: Some(3.0),
                    rtt_min_ms: (lane != 3).then_some(24.1),
                    ..PacerLaneStatus::default()
                })
                .collect();
        }
        status
    };
    reply(
        &mut app,
        Request::Status,
        Reply::Status(Box::new(status(0))),
    );
    // Two statuses a second apart: the rates of the lanes.
    app.lane_rates = crate::tui::lanes::LaneRates::default();
    let t0 = Instant::now();
    app.lane_rates.update(&status(0), t0);
    app.lane_rates
        .update(&status(125_000), t0 + Duration::from_secs(1));
    key(&mut app, KeyCode::Enter);
    let wide = render_size(&app, 160, 50);
    for line in [
        // Between servers the lanes beyond 1 reach the lane server (office)
        // at its WireGuard port: their handshakes check it; nothing tells
        // of the lane client's.
        "│ Open ports   at hq, this site: UDP+TCP 51821  UDP 51823 WireGuard, lane 1 ",
        "│              at office: UDP+TCP 51821 ✓  UDP 51823 ✓ WireGuard, all 4 lanes ",
        "│ Encryption   encrypted (WireGuard, 3 of 4 lanes up)",
        "│ Lanes        4 lanes (not set here, the peer follows, lane relay at both ends), this site the lane client",
        "│              1    up    ",
        "here :51823 ↔ 10.8.0.2:51823",
        "│              2    up    ",
        "here :61001 ↔ 10.8.0.2:51823",
        "│              4    waiting, failed 1×",
        "│ Lane relay   on, ready; 1 split now, 3 since the start;",
    ] {
        assert!(wide.contains(line), "{line}\n{wide}");
    }
    insta::assert_snapshot!("peer_details_lanes_wide", wide);
    // Narrower: the totals, the subflows and the handshake go first.
    insta::assert_snapshot!("peer_details_lanes_narrow", render_size(&app, 100, 40));
}

#[test]
fn the_overview_says_where_wireguard_does_not_get_through() {
    let mut app = connected();
    let mut status = fixtures::status();
    status.peers[0].encrypted = true;
    status.peers[0].wireguard = Some(wanderlan_core::api::WgPeerStatus {
        set_secs: Some(45),
        ready_secs: Some(45),
        endpoint: Some("10.8.0.2:51823".into()),
        port: 51823,
        ..Default::default()
    });
    reply(&mut app, Request::Status, Reply::Status(Box::new(status)));
    let overview = render_size(&app, 120, 40);
    assert!(
        overview.contains(" No WireGuard handshake with \"office\" 45 s after it was set, though"),
        "{overview}"
    );
    key(&mut app, KeyCode::Enter);
    let details = render_size(&app, 120, 40);
    assert!(
        details.contains(
            "Encryption   encrypted (WireGuard), no handshake 45 s after it was set, endpoint 10.8.0.2:51823"
        ),
        "{details}"
    );
}

#[test]
fn overview_with_sync_problem() {
    let mut app = connected();
    let mut status = fixtures::status();
    status.sync_problem =
        Some("Your change was not taken over by \"office\": site \"depot\" is already used".into());
    // And what another network of the box has.
    status.conflicts = vec!["VLANs 20 in bridge br0: network \"iot\" has them there".into()];
    reply(&mut app, Request::Status, Reply::Status(Box::new(status)));
    insta::assert_snapshot!(render(&app));
}

#[test]
fn the_overview_shows_the_last_line_of_a_wrapped_problem() {
    let mut app = connected();
    let mut status = fixtures::status();
    // One such word on a row: more rows than its width alone takes.
    let word = "x".repeat(45);
    status.sync_problem = Some(format!("{}last", format!("{word} ").repeat(5)));
    reply(&mut app, Request::Status, Reply::Status(Box::new(status)));
    // (Tall enough for all of the header.)
    let screen = render_size(&app, 80, 40);
    assert!(screen.contains("xxx last"), "{screen}");
}

#[test]
fn sites_as_tree() {
    let mut app = connected();
    if let Some(d) = &mut app.draft {
        // lab becomes a client of hq: it moves up below hq, next to shop.
        d.network.sites[2].uplink = Some(id("hq"));
        d.revalidate();
    }
    key(&mut app, KeyCode::Char('2'));
    // Down twice from hq: lab, then shop (the tree order, not the file order).
    key(&mut app, KeyCode::Down);
    key(&mut app, KeyCode::Down);
    assert_eq!(app.sites_selected, 5);
    key(&mut app, KeyCode::Down);
    assert_eq!(
        app.sites_selected, 1,
        "after the clients of hq comes office"
    );
    key(&mut app, KeyCode::Up);
    insta::assert_snapshot!(render(&app));
}

#[test]
fn the_own_vlans_of_this_site_are_shown_where_it_has_some() {
    let mut app = connected();
    key(&mut app, KeyCode::Char('3'));
    let own = |app: &App| render(app).contains("wn VLANs");
    assert!(!own(&app), "none: {}", render(&app));
    if let Some(d) = &mut app.draft {
        // Those of another site are not shown here.
        d.network.sites[1].own_vlans = Some(VlanSet::from_range(80, 80));
        d.revalidate();
    }
    assert!(!own(&app), "of office: {}", render(&app));
    if let Some(d) = &mut app.draft {
        d.network.sites[0].own_vlans = Some(VlanSet::from_range(60, 70));
        d.revalidate();
    }
    insta::assert_snapshot!(render(&app));
    key(&mut app, KeyCode::Char('t'));
    assert!(own(&app), "with the tunnels: {}", render(&app));
}

#[test]
fn vlans_tunnels() {
    let mut app = connected();
    if let Some(d) = &mut app.draft {
        d.network
            .set_tunnel_limit(id("hq"), id("office"), Some(VlanSet::from_range(20, 30)));
        d.revalidate();
    }
    key(&mut app, KeyCode::Char('3'));
    key(&mut app, KeyCode::Char('t'));
    insta::assert_snapshot!(render(&app));
    // d lifts the limit of the selected tunnel (hq – office is the ninth).
    for _ in 0..8 {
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
        d.rename_site(id("home"), "house");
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
    network.set_tunnel_limit(id("hq"), id("office"), Some(VlanSet::from_range(20, 30)));
    texts.network = render_network(&network);
    reply(&mut app, Request::GetConfig, Reply::Config(texts));
    key(&mut app, KeyCode::Enter);
    insta::assert_snapshot!(render(&app));
}

pub(super) fn render_size(app: &App, width: u16, height: u16) -> String {
    let mut terminal = Terminal::new(TestBackend::new(width, height)).expect("terminal");
    terminal.draw(|f| draw(f, app)).expect("draw");
    terminal.backend().to_string()
}

#[test]
fn the_help_bar_always_offers_help_and_quit() {
    let mut app = connected();
    if let Some(d) = &mut app.draft {
        // A modified draft adds a and x to every bar.
        d.network.sites[2].uplink = Some(id("hq"));
        d.revalidate();
    }
    for view in View::ALL {
        key(&mut app, KeyCode::Char(view.key()));
        let screen = render(&app);
        let bar = screen.lines().last().unwrap_or_default();
        assert!(
            (bar.contains("? help") || bar.contains("? more")) && bar.contains("q quit"),
            "{view:?}: {bar}"
        );
        if view != View::Setup {
            assert!(bar.contains("a apply"), "{view:?}: {bar}");
        }
    }
    // At 80 columns the search stays, and "more" says that keys are left
    // out (? lists them).
    for (view, tunnels) in [
        (View::Sites, false),
        (View::Vlans, false),
        (View::Vlans, true),
        (View::Breakout, false),
        (View::Nat, false),
        (View::Log, false),
    ] {
        key(&mut app, KeyCode::Char(view.key()));
        app.vlans_tunnels = tunnels;
        let screen = render(&app);
        let bar = screen.lines().last().unwrap_or_default();
        assert!(bar.contains("/ search"), "{view:?}: {bar}");
        assert!(bar.contains("? more"), "{view:?}: {bar}");
        if tunnels {
            assert!(bar.contains("t mappings"), "{bar}");
        }
    }
}

/// The overview's bar offers what the selected row can do: a peer (and u
/// only on a blocked one), or a site of the network list.
#[test]
fn the_overview_bar_follows_the_selected_row() {
    let mut app = connected();
    let bar = |app: &App| crate::tui::help::bar(app);
    let peers = app.status.as_ref().map_or(0, |s| s.peers.len());
    let keys = |app: &App| bar(app).iter().map(|(k, _)| *k).collect::<Vec<_>>();
    assert!(keys(&app).contains(&"S"));
    assert!(!keys(&app).contains(&"o"));
    // lab is blocked by the loop guard.
    app.overview_selected = app
        .status
        .as_ref()
        .and_then(|s| s.peers.iter().position(|p| p.name == "lab"))
        .expect("lab");
    assert!(keys(&app).contains(&"u"));
    app.overview_selected = peers;
    let on_site = keys(&app);
    assert!(on_site.contains(&"o"), "{on_site:?}");
    for no in ["t", "S", "u"] {
        assert!(!on_site.contains(&no), "{on_site:?}");
    }
}

/// The texts (of the terminal UI and the docs) that send the user to a
/// view by its number name the number of that view: "Settings 8",
/// "(Settings, 8)", "Sites (2)", "the NAT view (`5`)", "Log
/// (<code>7</code>)", and the first line of the module of a view ("View 8:",
/// "Keys of view 8:"). A number after "Press" names no view to check it
/// against: it comes from `View::key()`.
#[test]
fn views_are_named_by_their_key() {
    fn files(dir: &std::path::Path, out: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.is_dir() {
                files(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs" || e == "md") {
                out.push(path);
            }
        }
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut paths = Vec::new();
    files(&root.join("src/tui"), &mut paths);
    files(&root.join("../../docs"), &mut paths);
    paths.push(root.join("../../README.md"));
    let mut wrong = Vec::new();
    for path in paths {
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        let first = text.lines().next().unwrap_or_default();
        if let Some(digit) = first
            .strip_prefix("//! View ")
            .or_else(|| first.strip_prefix("//! Keys of view "))
            .and_then(|n| n.chars().next())
            && let Some(view) = View::ALL.iter().find(|v| {
                v.title().to_lowercase() == stem || (stem == "wizard" && **v == View::Setup)
            })
            && digit != view.key()
        {
            wrong.push(format!(
                "{}: \"{first}\" (it is {})",
                path.display(),
                view.key()
            ));
        }
        let lower = text.to_lowercase();
        // "Press <n> to ...": the text names no view to check the number
        // against, so it must come from `View::key()` ("Press {}").
        for (at, word) in lower.match_indices("press ") {
            if lower[at + word.len()..]
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_digit())
            {
                let line = lower[..at].lines().count().max(1);
                wrong.push(format!(
                    "{}:{line}: a view number after \"press\" (take it from View::key())",
                    path.display()
                ));
            }
        }
        for view in View::ALL {
            let title = view.title().to_lowercase();
            for (at, _) in lower.match_indices(&title) {
                if lower[..at]
                    .chars()
                    .next_back()
                    .is_some_and(char::is_alphanumeric)
                {
                    continue;
                }
                // (Lowercase has the same length here: the titles are ASCII.)
                let Some(rest) = text.get(at + title.len()..) else {
                    continue;
                };
                // " view", a comma, then a space or a line break, "(" and
                // "`" or "<code>" before the digit.
                let rest = rest.strip_prefix(" view").unwrap_or(rest);
                let rest = rest.strip_prefix(',').unwrap_or(rest);
                let after = rest.trim_start_matches([' ', '\n']);
                if after.len() == rest.len() {
                    continue;
                }
                let after = after.strip_prefix('(').unwrap_or(after);
                let after = after
                    .strip_prefix('`')
                    .or_else(|| after.strip_prefix("<code>"))
                    .unwrap_or(after);
                let mut chars = after.chars();
                if let (Some(digit), Some(end)) = (chars.next(), chars.next())
                    && digit.is_ascii_digit()
                    && "):,`<".contains(end)
                    && digit != view.key()
                {
                    wrong.push(format!(
                        "{}: \"{} {digit}\" (it is {})",
                        path.display(),
                        view.title(),
                        view.key()
                    ));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn a_long_message_gets_two_lines() {
    let mut app = connected();
    app.say(
        MessageKind::Error,
        "this site (\"cabin\") may not change site \"office\": its VLANs, mappings and online state are managed by only \"hq\"; make the change there",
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

/// The fixture network with six more clients of hq.
fn crowded() -> App {
    let mut app = connected();
    let mut status = fixtures::status();
    for i in 0..6 {
        let mut s = fixtures::summary(&format!("kiosk{i}"), &format!("10.8.1.{i}"), "10-50");
        s.uplink = Some("hq".into());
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

/// The tunnel to office is being optimized (12 s in), home optimized the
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
    assert!(render_size(&app, 120, 30).contains("⟳ optimizing office"));
}

#[test]
fn overview_on_a_wide_terminal() {
    insta::assert_snapshot!(render_size(&crowded(), 120, 40));
    // Wider still, the version of each peer.
    let wider = render_size(&crowded(), 130, 40);
    assert!(
        wider.contains("VLANS          VERSION  TRUNK")
            && wider.contains("10-50          0.1.0    ens19"),
        "{wider}"
    );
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
    for _ in 0..6 {
        key(&mut app, KeyCode::Tab);
    }
    insta::assert_snapshot!(render(&app));
}

pub(super) fn typed(app: &mut App, text: &str) {
    for c in text.chars() {
        key(app, KeyCode::Char(c));
    }
}

#[test]
fn sites_search() {
    let mut app = connected();
    key(&mut app, KeyCode::Char('2'));
    key(&mut app, KeyCode::Char('/'));
    typed(&mut app, "0.1 10-50");
    insta::assert_snapshot!(render(&app));
    // Enter keeps the filter; Up/Down move among the rows shown.
    key(&mut app, KeyCode::Enter);
    key(&mut app, KeyCode::End);
    let d = app.draft.as_ref().unwrap();
    assert_eq!(d.network.sites[app.sites_selected].name, "cabin");
}

#[test]
fn log_search_in_local_time() {
    let mut app = connected();
    app.log.zone = crate::tui::localtime::from_rule("CET-1CEST,M3.5.0,M10.5.0/3");
    key(&mut app, KeyCode::Char(View::Log.key()));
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
    // Down: the next site of the tree (shop, the client of hq).
    key(&mut app, KeyCode::Down);
    assert!(render(&app).contains(" shop "), "{}", render(&app));
}

/// "Tunnel from here" in the form of a site: a setting of this box that
/// goes into the draft, is named in the review and shown in the details
/// of the site.
#[test]
fn the_tunnel_from_here_in_the_site_form() {
    let mut app = connected();
    key(&mut app, KeyCode::Char(View::Sites.key()));
    app.sites_selected = app
        .draft
        .as_ref()
        .and_then(|d| d.network.sites.iter().position(|s| s.name == "lab"))
        .expect("lab");
    key(&mut app, KeyCode::Enter);
    let details = render(&app);
    assert!(details.contains("Tunnel from here: direct"), "{details}");
    key(&mut app, KeyCode::Char('e'));
    if let Some(Modal::Form(form)) = &mut app.modal {
        form.focus_on("tunnel_mode");
    }
    key(&mut app, KeyCode::Right);
    insta::assert_snapshot!(render(&app));
    key(&mut app, KeyCode::Enter);
    assert!(
        app.draft
            .as_ref()
            .is_some_and(|d| d.local.pinned_nat(id("lab")))
    );
    key(&mut app, KeyCode::Enter);
    let details = render(&app);
    assert!(
        details.contains("Tunnel from here: through NAT (set here)"),
        "{details}"
    );
    key(&mut app, KeyCode::Esc);
    key(&mut app, KeyCode::Char('a'));
    let review = render(&app);
    assert!(
        review.contains("Tunnel to lab through NAT (this box)"),
        "{review}"
    );
    insta::assert_snapshot!(review);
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
    // Row 5 of the screen is the third site row (office).
    mouse(&mut app, MouseEventKind::Down(MouseButton::Left), 10, 5);
    let name = |app: &App| {
        app.draft.as_ref().unwrap().network.sites[app.sites_selected]
            .name
            .clone()
    };
    assert_eq!(name(&app), "office");
    assert!(app.modal.is_none());
    // A click on the selected row opens it.
    mouse(&mut app, MouseEventKind::Down(MouseButton::Left), 10, 5);
    assert!(matches!(&app.modal, Some(Modal::Site { name, .. }) if name == "office"));
    key(&mut app, KeyCode::Esc);
    render(&app);
    // The wheel over the list moves the selection.
    mouse(&mut app, MouseEventKind::ScrollDown, 10, 5);
    assert_eq!(name(&app), "lab");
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
    key(&mut app, KeyCode::Char(View::Settings.key()));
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
    // ens18 carries the tunnel to office: marked, chosen anyway.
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
    key(&mut app, KeyCode::Char(View::Settings.key()));
    // "to lab": the fixed rows, then office, then lab.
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
    vlan_reply(&mut app, fixtures::vlan_traffic());
    key(&mut app, KeyCode::Down);
    insta::assert_snapshot!(render(&app));
}

#[test]
fn one_vlan_live() {
    let mut app = connected();
    reply(&mut app, Request::MacTable, Reply::Macs(fixtures::macs()));
    key(&mut app, KeyCode::Enter);
    vlan_reply(&mut app, fixtures::vlan_traffic());
    // 10, then 20.
    key(&mut app, KeyCode::Down);
    key(&mut app, KeyCode::Enter);
    assert!(matches!(app.modal, Some(Modal::Vlan { vid: 20, .. })));
    // The window records what comes while it is open.
    vlan_reply(&mut app, fixtures::vlan_traffic());
    insta::assert_snapshot!(render(&app));
}

#[test]
fn no_traffic_per_vlan_without_counters() {
    let mut app = connected();
    key(&mut app, KeyCode::Enter);
    let mut traffic = fixtures::vlan_traffic();
    traffic.available = false;
    traffic.note = Some("there is no bridge yet".into());
    vlan_reply(&mut app, traffic);
    assert!(render(&app).contains("No traffic per VLAN"));
}

/// hq breaks out VLAN 10 by its default route and VLAN 20 out of ens20
/// (IPv6 there has no uplink); office breaks out VLAN 30.
pub(super) fn with_breakouts() -> App {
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
        check: wanderlan_core::config::BreakoutCheck::default(),
    };
    // Only clients break out: hq is a client of office here (and the
    // server of shop).
    for site in &mut network.sites {
        match site.name.as_str() {
            "hq" => {
                site.uplink = Some(id("office"));
                site.breakout.insert(10, breakout(None, &[]));
                site.breakout
                    .insert(20, breakout(Some("ens20"), &["203.0.113.0/24"]));
            }
            "shop" => {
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
            routers6_full: None,
            fastpath: Some("on".into()),
            check: None,
            notes: Vec::new(),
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
            routers6_full: None,
            fastpath: Some("on".into()),
            check: None,
            notes: Vec::new(),
        },
    ];
    // shop, a client of hq, reports its breakout.
    status.client_breakouts = vec![wanderlan_core::api::ClientBreakouts {
        site: "shop".into(),
        site_id: id("shop").to_string(),
        age_secs: 12,
        stale: false,
        breakouts: vec![wanderlan_core::api::ReportedBreakout {
            vid: 30,
            segment: None,
            ipv4: out("ens18"),
            ipv6: BreakoutFamily {
                reason: Some("this box has no IPv6 default route".into()),
                ..BreakoutFamily::default()
            },
            ready: true,
            blocked: Some(
                "table ip filter chain FORWARD drops forwarded packets (its policy): it must accept those of wlbo30".into(),
            ),
            check: None,
            notes: Vec::new(),
        }],
    }];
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

/// A VLAN that learns no new IPv6 router for now (too many came within
/// the hour) says so at its breakout.
#[test]
fn a_breakout_says_when_it_learns_no_new_ipv6_router() {
    let mut app = with_breakouts();
    let mut status = app.status.clone().unwrap();
    let full = "16 new IPv6 routers learned within the hour (forged advertisements?): no new one is learned for 12 more minutes";
    status.breakout[0].routers6_full = Some(full.into());
    reply(&mut app, Request::Status, Reply::Status(Box::new(status)));
    key(&mut app, KeyCode::Char(View::Breakout.key()));
    let screen = render_size(&app, 160, 40);
    assert!(screen.contains(full), "{screen}");
}

/// The breakouts, and port forwards of hq (this site) and shop.
pub(super) fn with_forwards() -> App {
    use wanderlan_core::api::ForwardStatus;
    use wanderlan_core::config::{Forward, ForwardProto, PortRange};
    let mut app = with_breakouts();
    let mut texts = fixtures::config_texts();
    let mut network = app.draft.as_ref().unwrap().network.clone();
    let forward = |vlan, proto, ports: &str, to: &str| {
        Forward::new(
            vlan,
            proto,
            PortRange::parse(ports).unwrap(),
            to.parse().unwrap(),
        )
    };
    for site in &mut network.sites {
        match site.name.as_str() {
            "hq" => {
                site.forward = vec![
                    Forward {
                        name: Some("camera".into()),
                        to_port: Some(8443),
                        ..forward(10, ForwardProto::Tcp, "443", "10.10.0.5")
                    },
                    Forward {
                        name: Some("games".into()),
                        reflection: false,
                        ..forward(20, ForwardProto::Both, "27015-27030", "10.20.0.7")
                    },
                    Forward {
                        enabled: false,
                        from: ["198.51.100.0/24".parse().unwrap()].into(),
                        ..forward(10, ForwardProto::Tcp, "2222", "10.10.0.9")
                    },
                ];
            }
            "shop" => {
                site.forward = vec![forward(30, ForwardProto::Udp, "51900", "10.30.0.2")];
            }
            _ => {}
        }
    }
    texts.network = render_network(&network);
    reply(&mut app, Request::GetConfig, Reply::Config(texts));
    let mut status = app.status.clone().unwrap();
    status.forwards = vec![
        ForwardStatus {
            index: 0,
            summary: "TCP 443 → 10.10.0.5:8443".into(),
            active: true,
            uplink: Some("ens18".into()),
            addresses: vec!["192.168.1.50".into()],
            notes: vec![
                "ens18 has only a private address: forward TCP 443 at the router in front to 192.168.1.50 too".into(),
            ],
            ..ForwardStatus::default()
        },
        ForwardStatus {
            index: 1,
            summary: "TCP+UDP 27015-27030 → 10.20.0.7".into(),
            active: false,
            reason: Some("its router wlbo20 is not in place yet".into()),
            ..ForwardStatus::default()
        },
        ForwardStatus {
            index: 2,
            summary: "TCP 2222 → 10.10.0.9".into(),
            reason: Some("switched off".into()),
            ..ForwardStatus::default()
        },
    ];
    reply(&mut app, Request::Status, Reply::Status(Box::new(status)));
    app
}

#[test]
fn nat_view() {
    let mut app = with_forwards();
    key(&mut app, KeyCode::Char(View::Nat.key()));
    insta::assert_snapshot!(render(&app));
    // The one without NAT reflection, not open yet.
    key(&mut app, KeyCode::Down);
    let text = render(&app);
    assert!(
        text.contains("Not open: its router wlbo20 is not in place yet"),
        "{text}"
    );
    assert!(text.contains("NAT reflection off"), "{text}");
    insta::assert_snapshot!(render_size(&app, 120, 24));
}

#[test]
fn a_port_forward_is_added_switched_and_removed() {
    let mut app = with_forwards();
    key(&mut app, KeyCode::Char(View::Nat.key()));
    key(&mut app, KeyCode::Char('n'));
    insta::assert_snapshot!(render(&app));
    // Port outside a range: the port inside goes.
    let to_port = |app: &App| match &app.modal {
        Some(crate::tui::app::Modal::Form(form)) => form
            .fields
            .iter()
            .find(|f| f.key == "to_port")
            .is_some_and(|f| f.enabled),
        _ => panic!("the form"),
    };
    for _ in 0..3 {
        key(&mut app, KeyCode::Tab);
    }
    typed(&mut app, "8000-8010");
    assert!(!to_port(&app));
    key(&mut app, KeyCode::Tab);
    typed(&mut app, "10");
    key(&mut app, KeyCode::Tab);
    typed(&mut app, "10.10.0.20");
    key(&mut app, KeyCode::Enter);
    let hq = |app: &App| {
        app.draft
            .as_ref()
            .unwrap()
            .network
            .by_name("hq")
            .unwrap()
            .forward
            .clone()
    };
    let added = hq(&app);
    assert_eq!(added.len(), 4, "{:?}", app.modal);
    assert_eq!(added[3].ports.to_string(), "8000-8010");
    // The cursor on it; Space switches it off, d removes it.
    assert_eq!(
        app.selected_forward().map(|(_, f)| f),
        Some(added[3].clone())
    );
    key(&mut app, KeyCode::Char(' '));
    assert!(!hq(&app)[3].enabled);
    key(&mut app, KeyCode::Char('d'));
    key(&mut app, KeyCode::Char('y'));
    assert_eq!(hq(&app).len(), 3);
}

#[test]
fn breakout_view() {
    let mut app = with_breakouts();
    key(&mut app, KeyCode::Char(View::Breakout.key()));
    key(&mut app, KeyCode::Down);
    insta::assert_snapshot!(render(&app));
}

#[test]
fn a_stale_empty_report_of_a_client_is_old() {
    let mut app = with_breakouts();
    // shop reported 20 minutes ago that none of its breakouts is in place.
    if let Some(status) = app.status.as_mut() {
        let shop = &mut status.client_breakouts[0];
        shop.breakouts.clear();
        shop.stale = true;
        shop.age_secs = 1200;
    }
    key(&mut app, KeyCode::Char(View::Breakout.key()));
    let text = render(&app);
    assert!(
        text.contains("old: 20m") && !text.contains("not set up"),
        "{text}"
    );
}

#[test]
fn the_breakout_search_keeps_the_selection() {
    let mut app = with_breakouts();
    key(&mut app, KeyCode::Char(View::Breakout.key()));
    let selected = |app: &App| {
        app.breakout_rows()
            .get(app.breakouts_selected)
            .map(|(_, vid)| *vid)
    };
    key(&mut app, KeyCode::Char('/'));
    for c in "shop".chars() {
        key(&mut app, KeyCode::Char(c));
    }
    assert_eq!(selected(&app), Some(30));
    // All rows again: still VLAN 30 of shop, not the first row.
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
    key(&mut app, KeyCode::Char(View::Breakout.key()));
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

/// A breakout check shows in its column and below the table, and the form
/// that edits its breakout keeps it.
#[test]
fn a_breakout_check_is_shown_and_kept() {
    use wanderlan_core::api::{BreakoutCheckStatus, CheckedFlow, CheckedGateway};
    use wanderlan_core::config::{BreakoutCheck, CheckGateway, CheckMode, CheckSilent};
    let mut app = with_breakouts();
    let hq = id("hq");
    let check = BreakoutCheck {
        mode: CheckMode::Behind,
        silent: CheckSilent::Allow,
        remember_secs: 300,
        wait_ms: 2000,
        gateway: CheckGateway::parse("10.20.0.1, 10.20.0.2").unwrap(),
        ..BreakoutCheck::default()
    };
    let mut texts = fixtures::config_texts();
    let mut network = app.draft.as_ref().unwrap().network.clone();
    if let Some(site) = network.site_mut(hq) {
        site.breakout.entry(20).or_default().check = check;
    }
    texts.network = render_network(&network);
    reply(&mut app, Request::GetConfig, Reply::Config(texts));
    let now = 1_800_000_000;
    crate::tui::format::set_now(now);
    if let Some(status) = app.status.as_mut() {
        status.breakout[1].check = Some(BreakoutCheckStatus {
            mode: "behind".into(),
            silent: "allow".into(),
            remember_secs: 300,
            wait_ms: 2000,
            gateways: vec![
                CheckedGateway {
                    gateway: "10.20.0.1".into(),
                    mac: Some("02:00:5e:00:01:0a".into()),
                },
                CheckedGateway {
                    gateway: "10.20.0.2".into(),
                    mac: None,
                },
            ],
            paused: None,
            checked: 40,
            passed: 35,
            refused: 3,
            unanswered: 2,
            unchecked: 1,
            cut: 3,
            recent: vec![CheckedFlow {
                at: now - 120,
                device: "10.20.0.5".into(),
                proto: "tcp".into(),
                destination: "203.0.113.5:25".into(),
                answer: "tcp reset".into(),
            }],
            ..BreakoutCheckStatus::default()
        });
    }
    key(&mut app, KeyCode::Char(View::Breakout.key()));
    key(&mut app, KeyCode::Down);
    insta::assert_snapshot!(render(&app));
    // Edited and saved as it is: the check stays.
    key(&mut app, KeyCode::Enter);
    assert!(matches!(app.modal, Some(Modal::Form(_))), "{:?}", app.modal);
    // Site, VLAN, uplink, except, UPnP (NAT-PMP only with UPnP on), then
    // the check.
    for _ in 0..5 {
        key(&mut app, KeyCode::Tab);
    }
    insta::assert_snapshot!(render(&app));
    key(&mut app, KeyCode::Enter);
    assert!(app.modal.is_none(), "{:?}", app.modal);
    let kept = app
        .draft
        .as_ref()
        .and_then(|d| d.network.site(hq))
        .map(|s| s.breakout[&20].check);
    assert_eq!(kept, Some(check));
}

/// A strict breakout: closed and why, what waits, what was refused; and the
/// form does not keep strict mode while a peer cannot read it.
#[test]
fn a_strict_breakout_is_shown_and_waits_for_old_peers() {
    use wanderlan_core::api::{BreakoutCheckStatus, CheckClosed, CheckHeld, CheckRefused};
    use wanderlan_core::config::{BreakoutCheck, CheckGateway, CheckMode, CheckPace};
    let now = 1_800_000_000;
    crate::tui::format::set_now(now);
    let closed = BreakoutCheckStatus {
        mode: "firewall".into(),
        check_mode: Some("strict".into()),
        silent: "block".into(),
        remember_secs: 60,
        outage_secs: Some(600),
        wait_ms: 1000,
        closed: Some(CheckClosed {
            reason: "server_away".into(),
            text: "the server does not answer".into(),
            since: now - 12,
            remembered: 3,
            remembered_secs: 480,
        }),
        held: Some(CheckHeld {
            now: 0,
            total: 412,
            wait_mean_ms: Some(14),
            wait_max_ms: Some(61),
        }),
        refused_closed: Some(CheckRefused {
            server_away: 4,
            too_many: 1,
            ..CheckRefused::default()
        }),
        silent_firewall: true,
        checked: 412,
        passed: 390,
        refused: 20,
        unanswered: 2,
        ..BreakoutCheckStatus::default()
    };
    let mut app = with_breakouts();
    // Strict at a new network with peers of before: the form stays.
    key(&mut app, KeyCode::Char(View::Breakout.key()));
    key(&mut app, KeyCode::Enter);
    let draft = app.draft.clone().unwrap();
    let Some(Modal::Form(form)) = &mut app.modal else {
        panic!("{:?}", app.modal);
    };
    form.focus_on("check");
    key(&mut app, KeyCode::Right);
    if let Some(Modal::Form(form)) = &mut app.modal {
        form.set_field_value("check_gateway", "10.10.0.1", &draft);
        form.focus_on("check_mode");
    }
    key(&mut app, KeyCode::Right);
    key(&mut app, KeyCode::Enter);
    match &app.modal {
        Some(Modal::Form(form)) => assert!(
            form.notes
                .iter()
                .any(|n| n.message.contains("office runs 0.1.0") && n.is_error()),
            "{:?}",
            form.notes
        ),
        other => panic!("{other:?}"),
    }
    // Once they are up to date it is kept.
    if let Some(status) = app.status.as_mut() {
        for peer in &mut status.peers {
            let (major, minor, patch) = wanderlan_core::config::BreakoutCheck::KEYS_SINCE;
            peer.version = Some(format!("{major}.{minor}.{patch}"));
        }
    }
    key(&mut app, KeyCode::Enter);
    assert!(app.modal.is_none(), "{:?}", app.modal);
    let kept = app
        .draft
        .as_ref()
        .and_then(|d| d.network.site(id("hq")))
        .map(|s| s.breakout[&10].check)
        .unwrap();
    assert!(kept.strict());

    // And as it runs.
    let mut app = with_breakouts();
    let mut texts = fixtures::config_texts();
    let mut network = app.draft.as_ref().unwrap().network.clone();
    if let Some(site) = network.site_mut(id("hq")) {
        site.breakout.entry(10).or_default().check = BreakoutCheck {
            mode: CheckMode::Firewall,
            pace: CheckPace::Strict,
            outage_secs: Some(600),
            gateway: CheckGateway::parse("10.10.0.1").unwrap(),
            ..BreakoutCheck::default()
        };
    }
    texts.network = render_network(&network);
    reply(&mut app, Request::GetConfig, Reply::Config(texts));
    let set = |app: &mut App, check: BreakoutCheckStatus| {
        if let Some(status) = app.status.as_mut() {
            status.breakout[0].check = Some(check);
        }
    };
    set(&mut app, closed.clone());
    key(&mut app, KeyCode::Char(View::Breakout.key()));
    insta::assert_snapshot!(render(&app));
    // Open again: strict in the column. One that reports no mode (or fast)
    // stands out.
    let open = BreakoutCheckStatus {
        closed: None,
        ..closed
    };
    let row = |app: &App| {
        let text = render(app);
        let row = text.lines().find(|l| l.contains("10          auto"));
        row.map(str::to_string).unwrap_or(text)
    };
    set(&mut app, open.clone());
    assert!(row(&app).contains(" strict "), "{}", row(&app));
    set(
        &mut app,
        BreakoutCheckStatus {
            check_mode: None,
            ..open
        },
    );
    assert!(row(&app).contains(" fast "), "{}", row(&app));
}

/// Enter on the uplink of a breakout lists the interfaces of this box (not
/// its trunk port); the one chosen goes into the form, Esc changes nothing.
#[test]
fn upnp_ports_window() {
    use wanderlan_core::api::{UpnpDevice, UpnpStatus};
    use wanderlan_core::upnp::{PortMapping, Proto, Via};
    let mut app = with_breakouts();
    let now = 1_800_000_000;
    crate::tui::format::set_now(now);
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
    let hq = id("hq");
    if let Some(site) = app.draft.as_mut().and_then(|d| d.network.site_mut(hq)) {
        site.breakout.entry(10).or_default().upnp = true;
    }
    key(&mut app, KeyCode::Char(View::Breakout.key()));
    app.breakouts_selected = app
        .breakout_rows()
        .iter()
        .position(|r| *r == (hq, 10))
        .expect("VLAN 10 of hq");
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
    key(&mut app, KeyCode::Char(View::Breakout.key()));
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
    use crate::tui::help;
    let mut app = connected();
    let views = [
        View::Overview,
        View::Sites,
        View::Vlans,
        View::Breakout,
        View::Nat,
        View::Macs,
        View::Log,
        View::Settings,
    ];
    for (view, tunnels) in views
        .iter()
        .map(|v| (*v, false))
        .chain(std::iter::once((View::Vlans, true)))
    {
        app.view = view;
        app.vlans_tunnels = tunnels;
        let number = format!("{} ", view.key());
        let explained: Vec<&str> = help::SECTIONS
            .iter()
            .filter(|s| s.title.starts_with(&number) || s.title == "Everywhere")
            .flat_map(|s| s.keys.iter())
            .flat_map(|(k, _)| k.split([',', ' ']).chain(std::iter::once(*k)))
            .collect();
        for (key, _) in help::bar(&app) {
            assert!(
                key == "1-9" || explained.contains(&key),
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
    use wanderlan_core::api::{
        PreviousSpeedtest, SpeedRun, Speedtest, SpeedtestParams, SpeedtestResult,
    };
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
        sender_limited: false,
        busiest_core: None,
        congestion: None,
        error: None,
    };
    let test = Speedtest {
        peer: name.clone(),
        address: "10.8.0.2".into(),
        seconds: 5,
        pmtu: None,
        encrypted: false,
        mode: None,
        between_servers: false,
        port: None,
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
        Reply::Speedtest(Box::new(SpeedtestResult {
            previous: Some(PreviousSpeedtest {
                age_secs: 720,
                test: Speedtest {
                    runs: vec![
                        run(None, true, 930_000_000),
                        run(None, false, 600_000_000),
                        run(Some(1400), true, 60_000_000),
                        run(Some(1400), false, 580_000_000),
                    ],
                    ..test.clone()
                },
            }),
            test,
        })),
    );
    assert!(matches!(&app.modal, Some(Modal::Help { .. })));
    key(&mut app, KeyCode::Esc);
    insta::assert_snapshot!(render_size(&app, 120, 24));
}
