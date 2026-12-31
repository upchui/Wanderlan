use std::path::PathBuf;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use wanderlan_core::api::{
    ApiError, Applied, ApplyParams, ChangeSource, ConfigInput, Confirmed, Event, HistoryParams,
    Level, PendingChange, Request, ResetReport, SiteState, Status,
};
use wanderlan_core::config::VlanSet;

use super::*;
use crate::client::ClientError;
use crate::tui::fixtures::{self, id};
use crate::tui::form::FormKind;
use crate::tui::ports::{PortPicker, PortTarget};

fn key(code: KeyCode) -> Msg {
    Msg::Key(KeyEvent::new(code, KeyModifiers::NONE))
}

fn ch(c: char) -> Msg {
    key(KeyCode::Char(c))
}

fn reply(request: Request, reply: Reply) -> Msg {
    Msg::Response {
        request,
        result: Ok(reply),
    }
}

/// The answer to the traffic per VLAN the open window asks for.
fn vlan_reply(app: &App, traffic: VlanTraffic) -> Msg {
    reply(
        Request::VlanTraffic(app.vlan_traffic_wanted().unwrap_or_default()),
        Reply::VlanTraffic(traffic),
    )
}

/// An app connected to a daemon that reports the fixture status and config.
fn connected() -> App {
    let mut app = App::new("/run/wanderlan/wanderlan.sock", false);
    app.start();
    app.update(Msg::Connected);
    app.update(reply(
        Request::Status,
        Reply::Status(Box::new(fixtures::status())),
    ));
    app.update(reply(
        Request::GetConfig,
        Reply::Config(fixtures::config_texts()),
    ));
    app
}

fn with_pending(app: &mut App, source: ChangeSource) {
    let mut status = fixtures::status();
    status.pending = Some(PendingChange {
        remaining_secs: 42,
        source,
        note: None,
        first: false,
    });
    app.update(reply(Request::Status, Reply::Status(Box::new(status))));
}

fn requests(fx: &[Effect]) -> Vec<&Request> {
    fx.iter()
        .filter_map(|e| match e {
            Effect::Request(r) => Some(r),
            _ => None,
        })
        .collect()
}

#[test]
fn connects_and_retries_when_the_daemon_is_down() {
    let mut app = App::new("/run/wanderlan/wanderlan.sock", false);
    assert_eq!(app.start(), vec![Effect::Connect]);
    let fx = app.update(Msg::ConnectFailed(ClientError::NotRunning {
        path: PathBuf::from("/run/wanderlan/wanderlan.sock"),
    }));
    assert_eq!(fx, vec![Effect::Diagnose], "asks systemd why");
    match &app.conn {
        Conn::Down { error, .. } => assert!(error.contains("daemon is not running")),
        other => panic!("unexpected {other:?}"),
    }
    let mut reconnect = Vec::new();
    for _ in 0..RETRY_TICKS {
        reconnect.extend(app.update(Msg::Tick));
    }
    assert_eq!(reconnect, vec![Effect::Connect]);
    assert_eq!(app.conn, Conn::Connecting);
    let fx = app.update(Msg::ConnectFailed(ClientError::NotRunning {
        path: PathBuf::from("/run/wanderlan/wanderlan.sock"),
    }));
    assert!(fx.is_empty(), "not on every attempt");
    app.update(Msg::Diagnosis(crate::service::Diagnosis {
        state: Some("failed".into()),
        journal: vec!["boom".into()],
    }));
    assert!(app.diagnosis.is_some());
    app.update(Msg::Connected);
    assert_eq!(app.diagnosis, None, "forgotten once connected");
}

#[test]
fn after_a_reset_everything_is_reloaded_and_the_old_draft_is_gone() {
    let mut app = connected();
    if let Some(d) = &mut app.draft {
        d.network.vlans = VlanSet::from_range(10, 60);
        d.revalidate();
    }
    let fx = app.update(Msg::Response {
        request: Request::Reset,
        result: Ok(Reply::Reset(ResetReport::default())),
    });
    let reqs = requests(&fx);
    assert!(reqs.contains(&&Request::Interfaces));
    assert!(reqs.contains(&&Request::Status));
    assert!(app.draft.is_none(), "nothing of the old network to apply");
    let fx = app.update(Msg::Response {
        request: Request::Interfaces,
        result: Ok(Reply::Interfaces(vec![])),
    });
    assert!(fx.is_empty());
    // A failed reset also reloads the real state.
    let fx = app.update(Msg::Response {
        request: Request::Reset,
        result: Err(ClientError::Api(ApiError::new("boom"))),
    });
    assert!(requests(&fx).contains(&&Request::Interfaces));
}

#[test]
fn connecting_requests_status_config_and_events() {
    let mut app = App::new("/s", false);
    app.start();
    let fx = app.update(Msg::Connected);
    let reqs = requests(&fx);
    assert!(reqs.contains(&&Request::Status));
    assert!(reqs.contains(&&Request::GetConfig));
    assert!(reqs.contains(&&Request::Subscribe));
    assert!(app.is_connected());
}

#[test]
fn unconfigured_site_opens_the_wizard() {
    let mut app = App::new("/s", false);
    app.start();
    app.update(Msg::Connected);
    let fx = app.update(reply(
        Request::Status,
        Reply::Status(Box::new(fixtures::unconfigured_status())),
    ));
    assert_eq!(app.view, View::Setup);
    assert!(requests(&fx).contains(&&Request::Interfaces));
    assert_eq!(
        app.status.as_ref().map(|s| s.state),
        Some(SiteState::Unconfigured)
    );
}

#[test]
fn configured_site_starts_on_the_overview() {
    let app = connected();
    assert_eq!(app.view, View::Overview);
    assert!(app.draft.is_some());
    assert!(!app.draft_dirty());
}

#[test]
fn digits_tab_and_help_switch_views() {
    let mut app = connected();
    app.update(ch('2'));
    assert_eq!(app.view, View::Sites);
    app.update(key(KeyCode::Tab));
    assert_eq!(app.view, View::Vlans);
    let fx = app.update(ch('6'));
    assert_eq!(app.view, View::Macs);
    assert!(requests(&fx).contains(&&Request::MacTable));
    app.update(key(KeyCode::BackTab));
    assert_eq!(app.view, View::Nat);
    app.update(ch('?'));
    assert!(matches!(app.modal, Some(Modal::Help { .. })));
    app.update(key(KeyCode::Esc));
    assert!(app.modal.is_none());
    // By task: the network, then what a client does with its uplink, then
    // what is looked up, the settings of this box and the setup last.
    let order = [
        View::Overview,
        View::Sites,
        View::Vlans,
        View::Breakout,
        View::Nat,
        View::Macs,
        View::Log,
        View::Settings,
        View::Setup,
    ];
    for (digit, view) in ('1'..='9').zip(order) {
        app.update(ch(digit));
        assert_eq!(app.view, view, "{digit}");
        assert_eq!(view.key(), digit);
    }
}

#[test]
fn ctrl_c_quits_immediately() {
    let mut app = connected();
    let fx = app.update(Msg::Key(KeyEvent::new(
        KeyCode::Char('c'),
        KeyModifiers::CONTROL,
    )));
    assert!(fx.contains(&Effect::Quit));
}

#[test]
fn quit_asks_first_when_the_draft_has_changes() {
    let mut app = connected();
    assert!(app.update(ch('q')).contains(&Effect::Quit));

    let mut app = connected();
    if let Some(d) = &mut app.draft {
        d.network.vlans = VlanSet::from_range(10, 60);
        d.revalidate();
    }
    assert!(app.draft_dirty());
    let fx = app.update(ch('q'));
    assert!(!fx.contains(&Effect::Quit));
    assert!(matches!(app.modal, Some(Modal::Ask(_))));
    assert!(app.update(ch('y')).contains(&Effect::Quit));
}

#[test]
fn review_shows_the_diff_and_applies_with_the_base_revision() {
    let mut app = connected();
    if let Some(d) = &mut app.draft {
        d.network.vlans = VlanSet::from_range(10, 60);
        d.revalidate();
    }
    app.update(ch('a'));
    let Some(Modal::Review(review)) = &app.modal else {
        panic!("review expected, got {:?}", app.modal);
    };
    assert_eq!(review.state, ReviewState::Ready);
    assert!(review.is_valid());
    assert!(!review.lines.is_empty());
    let fx = app.update(key(KeyCode::Enter));
    let apply = requests(&fx)
        .into_iter()
        .find_map(|r| match r {
            Request::Apply(p) => Some(p.clone()),
            _ => None,
        })
        .expect("apply request");
    assert_eq!(apply.base_revision, Some(7));
    assert!(apply.config.network.contains("vlans = \"10-60\""));
    assert!(
        apply
            .config
            .local
            .contains(&format!("self = \"{}\"  # hq", id("hq")))
    );
    assert_eq!(app.busy, Some(Busy::Applying));
}

#[test]
fn a_change_that_was_rolled_back_comes_back_into_the_draft() {
    let mut app = connected();
    if let Some(d) = &mut app.draft {
        d.network.vlans = VlanSet::from_range(10, 60);
        d.revalidate();
    }
    app.update(ch('a'));
    app.update(key(KeyCode::Enter));
    app.update(reply(
        Request::Apply(ApplyParams {
            config: ConfigInput {
                network: String::new(),
                local: String::new(),
            },
            base_revision: None,
            timeout_secs: None,
            identity: None,
        }),
        Reply::Applied(Applied {
            confirm_within_secs: 60,
            diff: String::new(),
            changes: Vec::new(),
            warnings: Vec::new(),
        }),
    ));
    with_pending(&mut app, ChangeSource::Local);
    // The countdown ran out: no pending change, the old configuration runs.
    app.update(reply(
        Request::Status,
        Reply::Status(Box::new(fixtures::status())),
    ));
    app.update(reply(
        Request::GetConfig,
        Reply::Config(fixtures::config_texts()),
    ));
    assert!(app.draft_dirty(), "the edit is back");
    assert_eq!(
        app.draft.as_ref().map(|d| d.network.vlans.to_string()),
        Some("10-60".into())
    );
    assert!(
        app.message
            .as_ref()
            .is_some_and(|m| m.text.contains("rolled back")),
        "{:?}",
        app.message
    );
}

#[test]
fn n_in_the_peer_details_sets_its_tunnel_to_nat_at_once() {
    let mut app = connected();
    app.update(key(KeyCode::Enter));
    assert!(matches!(&app.modal, Some(Modal::Peer { name, .. }) if name == "office"));
    let fx = app.update(ch('n'));
    let apply = requests(&fx)
        .into_iter()
        .find_map(|r| match r {
            Request::Apply(p) => Some(p.clone()),
            _ => None,
        })
        .expect("apply request");
    assert!(
        apply
            .config
            .local
            .contains(&format!("[tunnels.\"{}\"]\nmode = \"nat\"\n", id("office"))),
        "{}",
        apply.config.local
    );
    // A setting of this host: not in the draft, the window stays.
    assert!(!app.draft_dirty());
    assert!(matches!(&app.modal, Some(Modal::Peer { .. })));
    assert_eq!(app.busy, Some(Busy::Applying));
}

#[test]
fn b_in_the_peer_details_sets_its_loss_budget_at_once() {
    let mut app = connected();
    app.update(key(KeyCode::Enter));
    app.update(ch('b'));
    assert!(
        matches!(&app.modal, Some(Modal::Form(f)) if f.title == "Tunnel settings: to office" && f.fields[f.focus].key == "loss_budget")
    );
    app.update(Msg::Key(KeyEvent::new(
        KeyCode::Char('u'),
        KeyModifiers::CONTROL,
    )));
    app.update(ch('1'));
    let fx = app.update(key(KeyCode::Enter));
    let apply = requests(&fx)
        .into_iter()
        .find_map(|r| match r {
            Request::Apply(p) => Some(p.clone()),
            _ => None,
        })
        .expect("apply request");
    assert!(
        apply.config.local.contains(&format!(
            "[tunnels.\"{}\"]\nloss_budget = \"1%\"\n",
            id("office")
        )),
        "{}",
        apply.config.local
    );
    // A setting of this host: not in the draft, back to the peer.
    assert!(!app.draft_dirty());
    assert!(matches!(&app.modal, Some(Modal::Peer { name, .. }) if name == "office"));
    assert_eq!(app.busy, Some(Busy::Applying));
}

#[test]
fn l_in_the_peer_details_switches_its_relay_queue_at_once() {
    let mut app = connected();
    app.update(key(KeyCode::Enter));
    // auto, then off (throughput first).
    let fx = app.update(ch('l'));
    let apply = requests(&fx)
        .into_iter()
        .find_map(|r| match r {
            Request::Apply(p) => Some(p.clone()),
            _ => None,
        })
        .expect("apply request");
    assert!(
        apply.config.local.contains(&format!(
            "[tunnels.\"{}\"]\nrelay_queue = \"off\"\n",
            id("office")
        )),
        "{}",
        apply.config.local
    );
    // A setting of this host: not in the draft, the window stays.
    assert!(!app.draft_dirty());
    assert!(matches!(&app.modal, Some(Modal::Peer { name, .. }) if name == "office"));
    assert_eq!(app.busy, Some(Busy::Applying));
}

#[test]
fn s_in_the_peer_details_opens_the_tunnel_settings() {
    let mut app = connected();
    app.update(key(KeyCode::Enter));
    app.update(ch('s'));
    assert!(
        matches!(&app.modal, Some(Modal::Form(f)) if f.title == "Tunnel settings: to office" && f.fields[f.focus].key == "relay_queue")
    );
    // Right: auto (default), off.
    app.update(key(KeyCode::Right));
    let fx = app.update(key(KeyCode::Enter));
    let apply = requests(&fx)
        .into_iter()
        .find_map(|r| match r {
            Request::Apply(p) => Some(p.clone()),
            _ => None,
        })
        .expect("apply request");
    assert!(
        apply.config.local.contains(&format!(
            "[tunnels.\"{}\"]\nrelay_queue = \"off\"\n",
            id("office")
        )),
        "{}",
        apply.config.local
    );
    // Applied at once, not in the draft, back to the peer.
    assert!(!app.draft_dirty());
    assert!(matches!(&app.modal, Some(Modal::Peer { name, .. }) if name == "office"));
    assert_eq!(app.busy, Some(Busy::Applying));
}

#[test]
fn the_tunnel_settings_name_the_relay_queue_of_the_box() {
    let mut app = connected();
    let mut status = fixtures::status();
    status.peers[0].relay = Some(wanderlan_core::api::RelayStatus {
        queue_ms: Some(20),
        queue_env: true,
        ..Default::default()
    });
    app.update(reply(Request::Status, Reply::Status(Box::new(status))));
    app.update(key(KeyCode::Enter));
    app.update(ch('s'));
    match &app.modal {
        Some(Modal::Form(f)) => {
            let queue = f.fields.iter().find(|x| x.key == "relay_queue");
            assert_eq!(
                queue.map(|x| x.value()),
                Some("auto (20 ms, set on the box)")
            );
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn enter_on_a_tunnel_mode_in_the_settings_sets_it_at_once() {
    use crate::tui::ui::settings::{Setting, settings};
    let mut app = connected();
    app.update(ch(View::Settings.key()));
    let office = app
        .draft
        .as_ref()
        .and_then(|d| d.network.sites.iter().position(|s| s.name == "office"))
        .expect("office");
    app.settings_selected = settings(app.draft.as_ref())
        .iter()
        .position(|s| *s == Setting::TunnelMode(office))
        .expect("a mode row for office");
    let fx = app.update(key(KeyCode::Enter));
    let apply = requests(&fx)
        .into_iter()
        .find_map(|r| match r {
            Request::Apply(p) => Some(p.clone()),
            _ => None,
        })
        .expect("apply request");
    assert!(
        apply
            .config
            .local
            .contains(&format!("[tunnels.\"{}\"]\nmode = \"nat\"\n", id("office"))),
        "{}",
        apply.config.local
    );
    assert!(!app.draft_dirty());
}

#[test]
fn question_mark_in_the_settings_explains_the_chosen_one_in_full() {
    use crate::tui::help::{HelpLine, lines, setting_line};
    use crate::tui::ui::settings::ROWS;
    let mut app = connected();
    app.update(ch(View::Settings.key()));
    let fragments = ROWS
        .iter()
        .position(|r| r.key == "fragments")
        .expect("fragments");
    app.settings_selected = fragments;
    app.update(ch('?'));
    let Some(Modal::Help { scroll }) = app.modal else {
        panic!("{:?}", app.modal);
    };
    assert_eq!(scroll, setting_line("Fragments"));
    assert_eq!(
        lines()[usize::from(scroll)],
        HelpLine::Key(ROWS[fragments].label, "")
    );
}

#[test]
fn a_paste_goes_into_a_text_field_and_nowhere_else() {
    let mut app = connected();
    if let Some(d) = &mut app.draft {
        d.network.vlans = VlanSet::from_range(10, 60);
        d.revalidate();
    }
    app.update(ch(View::Sites.key()));
    let before = app.draft.clone();
    // Outside a text field it would be keys: a, y applies the draft.
    let fx = app.update(Msg::Paste("fd00::1\nay\n".into()));
    assert!(fx.is_empty(), "{fx:?}");
    assert!(app.modal.is_none());
    assert_eq!(app.draft, before);
    assert!(
        app.message
            .as_ref()
            .is_some_and(|m| m.text.contains("text field"))
    );
    // In the search: one line.
    app.update(ch('/'));
    app.update(Msg::Paste("off\nice\n".into()));
    assert_eq!(app.sites_filter.input.value(), "off, ice");
    assert!(app.sites_filter.editing, "the newline did not press Enter");
}

#[test]
fn t_optimizes_the_tunnel_to_the_selected_peer() {
    use wanderlan_core::api::{TuneParams, TuningState, TuningStatus};
    let mut app = connected();
    // Also with the setting off here (the peer's side may be measured); the
    // UI does not wait for the end.
    let fx = app.update(ch('t'));
    assert_eq!(
        requests(&fx),
        [&Request::Tune(TuneParams {
            site: "office".into(),
            detach: true,
        })]
    );
    assert!(
        app.message
            .as_ref()
            .is_some_and(|m| m.text.contains("Optimizing the tunnel to office")),
        "{:?}",
        app.message
    );
    // The status shows it running, then done: a message says what was kept.
    let tuning = |state, here: Option<&str>| TuningStatus {
        state,
        by_peer: false,
        since_ms: 0,
        age_secs: 3,
        here: here.map(Into::into),
        there: Some("ens18 RPS on (off 1.00 Gbit/s, on 1.30 Gbit/s)".into()),
        error: None,
    };
    for t in [
        tuning(TuningState::Running, None),
        tuning(
            TuningState::Done,
            Some("ens18 RPS off (off 1.40 Gbit/s, on 900 Mbit/s)"),
        ),
    ] {
        let mut status = fixtures::status();
        status.peers[0].tuning = Some(t);
        app.update(reply(Request::Status, Reply::Status(Box::new(status))));
    }
    assert!(
        app.message.as_ref().is_some_and(|m| m
            .text
            .contains("Tunnel to office optimized: here ens18 RPS off")),
        "{:?}",
        app.message
    );
}

#[test]
fn edits_made_during_the_countdown_survive_a_rollback() {
    let mut app = connected();
    let mut applied = fixtures::config_texts();
    if let Some(d) = &mut app.draft {
        d.network.vlans = VlanSet::from_range(10, 60);
        d.revalidate();
        applied.network = wanderlan_core::config::render_network(&d.network);
        applied.revision = 8;
    }
    app.update(ch('a'));
    app.update(key(KeyCode::Enter));
    app.update(reply(
        Request::Apply(ApplyParams {
            config: ConfigInput {
                network: String::new(),
                local: String::new(),
            },
            base_revision: None,
            timeout_secs: None,
            identity: None,
        }),
        Reply::Applied(Applied {
            confirm_within_secs: 60,
            diff: String::new(),
            changes: Vec::new(),
            warnings: Vec::new(),
        }),
    ));
    with_pending(&mut app, ChangeSource::Local);
    // The applied change runs; during the countdown office gets VLAN 20.
    app.update(reply(Request::GetConfig, Reply::Config(applied)));
    if let Some(d) = &mut app.draft {
        let office = d
            .network
            .sites
            .iter_mut()
            .find(|s| s.name == "office")
            .unwrap();
        office.vlans = Some(VlanSet::from_range(20, 20));
        d.revalidate();
    }
    // Rolled back by the timer: both edits are in the draft again.
    app.update(reply(
        Request::Status,
        Reply::Status(Box::new(fixtures::status())),
    ));
    app.update(reply(
        Request::GetConfig,
        Reply::Config(fixtures::config_texts()),
    ));
    let d = app.draft.as_ref().unwrap();
    assert_eq!(d.network.vlans.to_string(), "10-60");
    assert_eq!(
        d.network.by_name("office").unwrap().vlans,
        Some(VlanSet::from_range(20, 20))
    );
    assert_eq!(d.base_revision, 7, "it builds on what runs");
}

/// The answer of `get_config` once another site or session removed `gone`.
fn without(gone: &str) -> Msg {
    let mut texts = fixtures::config_texts();
    let mut network = wanderlan_core::config::parse_network(&texts.network)
        .unwrap()
        .network
        .unwrap();
    network.revision = 8;
    network.remove_sites(&[id(gone)]);
    texts.network = wanderlan_core::config::render_network(&network);
    texts.revision = 8;
    reply(Request::GetConfig, Reply::Config(texts))
}

#[test]
fn edits_of_a_site_removed_elsewhere_go_and_the_message_says_so() {
    type Edit<'a> = &'a dyn Fn(&mut Draft);
    let home = |d: &mut Draft| {
        let at = |s: &wanderlan_core::config::Site| s.name == "home";
        let index = d.network.sites.iter().position(at).unwrap();
        d.network.sites[index].vlans = Some(VlanSet::from_range(20, 20));
    };
    let mapping = |d: &mut Draft| {
        d.network.maps.push(wanderlan_core::config::VlanMap {
            site: id("home"),
            local: wanderlan_core::config::LocalVid::Vid(130),
            shared: 30,
        });
    };
    let limit = |d: &mut Draft| {
        let vlans = Some(VlanSet::from_range(20, 20));
        d.network.set_tunnel_limit(id("lab"), id("home"), vlans);
    };
    let encrypted = |d: &mut Draft| {
        d.network.set_tunnel_encrypted(id("hq"), id("home"), true);
    };
    let edits: [(&str, Edit); 4] = [
        ("the site", &home),
        ("a mapping", &mapping),
        ("a tunnel limit", &limit),
        ("an encrypted tunnel", &encrypted),
    ];
    for (what, edit) in edits {
        let mut app = connected();
        // (Another edit too, which stays.)
        let draft = app.draft.as_mut().unwrap();
        draft.network.mss = Some(1300);
        edit(draft);
        draft.revalidate();
        assert_eq!(draft.errors(), 0, "{what}: {:?}", draft.diagnostics);
        app.update(without("home"));
        let text = app.message.as_ref().map(|m| m.text.clone());
        assert_eq!(
            text.as_deref(),
            Some(
                "Site home was removed elsewhere: your edits of it are gone. The configuration changed (revision 8) while you edited; your draft now builds on it."
            ),
            "{what}"
        );
        let draft = app.draft.as_ref().unwrap();
        assert_eq!(draft.errors(), 0, "{what}: {:?}", draft.diagnostics);
        assert_eq!(draft.network.mss, Some(1300), "{what}");
    }
    // A new site plugged into it has another server now.
    let mut app = connected();
    let draft = app.draft.as_mut().unwrap();
    draft.network.sites.push(wanderlan_core::config::Site {
        uplink: Some(id("home")),
        ..wanderlan_core::config::Site::new("new", std::net::Ipv4Addr::new(10, 8, 0, 20))
    });
    app.update(without("home"));
    assert_eq!(
        app.message.as_ref().map(|m| m.text.as_str()),
        Some(
            "Site home was removed elsewhere: your edits of it are gone. new is a client of this site now. The configuration changed (revision 8) while you edited; your draft now builds on it."
        )
    );
    // One without an edit here is only part of what changed.
    let mut app = connected();
    home(app.draft.as_mut().unwrap());
    app.update(without("lab"));
    assert_eq!(
        app.message.as_ref().map(|m| m.text.as_str()),
        Some(
            "The configuration changed (revision 8) while you edited; your draft now builds on it."
        )
    );
}

#[test]
fn a_failed_confirm_after_the_countdown_brings_the_change_back() {
    let mut app = connected();
    if let Some(d) = &mut app.draft {
        d.network.vlans = VlanSet::from_range(10, 60);
        d.revalidate();
    }
    app.update(ch('a'));
    app.update(key(KeyCode::Enter));
    app.update(reply(
        Request::Apply(ApplyParams {
            config: ConfigInput {
                network: String::new(),
                local: String::new(),
            },
            base_revision: None,
            timeout_secs: None,
            identity: None,
        }),
        Reply::Applied(Applied {
            confirm_within_secs: 60,
            diff: String::new(),
            changes: Vec::new(),
            warnings: Vec::new(),
        }),
    ));
    with_pending(&mut app, ChangeSource::Local);
    // c at the last second: the daemon rolled back meanwhile.
    app.update(ch('c'));
    let fx = app.update(Msg::Response {
        request: Request::Confirm,
        result: Err(ClientError::Api(ApiError::new(
            "there is no change to confirm",
        ))),
    });
    assert!(requests(&fx).contains(&&Request::GetConfig));
    app.update(reply(
        Request::GetConfig,
        Reply::Config(fixtures::config_texts()),
    ));
    assert_eq!(
        app.draft.as_ref().map(|d| d.network.vlans.to_string()),
        Some("10-60".into()),
        "the change is kept in the draft"
    );
}

#[test]
fn invalid_draft_is_not_applied() {
    let mut app = connected();
    if let Some(d) = &mut app.draft {
        d.network.sites[2].vlans = Some(wanderlan_core::config::VlanSet::new());
        d.revalidate();
        assert!(d.errors() > 0);
    }
    app.update(ch('a'));
    let fx = app.update(key(KeyCode::Enter));
    assert!(!requests(&fx).iter().any(|r| matches!(r, Request::Apply(_))));
}

#[test]
fn pending_change_can_be_confirmed_or_rolled_back() {
    let mut app = connected();
    with_pending(&mut app, ChangeSource::Local);
    assert_eq!(app.pending().map(|p| p.remaining_secs), Some(42));
    let fx = app.update(ch('c'));
    assert_eq!(requests(&fx), vec![&Request::Confirm]);
    assert_eq!(app.busy, Some(Busy::Confirming));

    let mut app = connected();
    with_pending(&mut app, ChangeSource::Local);
    // r asks first; y rolls back.
    let fx = app.update(ch('r'));
    assert!(requests(&fx).is_empty());
    let fx = app.update(ch('y'));
    assert_eq!(requests(&fx), vec![&Request::Rollback]);
}

/// A rollback says what it did: the previous configuration is back, or the
/// first one is gone and the site is unconfigured again.
#[test]
fn a_rollback_says_whether_there_was_a_configuration_before() {
    for first in [false, true] {
        let mut app = connected();
        let mut status = fixtures::status();
        status.pending = Some(PendingChange {
            remaining_secs: 42,
            source: ChangeSource::Local,
            note: None,
            first,
        });
        app.update(reply(Request::Status, Reply::Status(Box::new(status))));
        app.update(reply(Request::Rollback, Reply::Done));
        let said = app.message.as_ref().map(|m| m.text.clone());
        let said = said.unwrap_or_default();
        assert_eq!(said.contains("previous configuration"), !first, "{said}");
        assert_eq!(said.contains("not configured any more"), first, "{said}");
    }
}

#[test]
fn confirm_without_pending_change_only_informs() {
    let mut app = connected();
    let fx = app.update(ch('c'));
    assert!(requests(&fx).is_empty());
    assert!(app.message.is_some());
}

#[test]
fn banner_names_the_source_and_the_remaining_time() {
    let local = PendingChange {
        remaining_secs: 9,
        source: ChangeSource::Local,
        note: None,
        first: false,
    };
    let text = banner_text(&local, false, None, 80);
    assert!(text.contains("UNCONFIRMED CHANGE: rollback in 9 s"));
    assert!(text.contains("c confirm"));
    let synced = PendingChange {
        remaining_secs: 30,
        source: ChangeSource::Sync {
            peer: "office".into(),
        },
        note: None,
        first: false,
    };
    assert!(banner_text(&synced, false, None, 80).contains("CHANGE FROM office"));
    assert!(banner_text(&local, true, None, 80).contains("Esc, then c"));
    // A change from a peer settles by itself: no keys offered.
    assert!(
        banner_text(&synced, false, None, 80).contains("confirmed by itself once office answers")
    );
    assert!(!banner_text(&synced, false, None, 80).contains("c confirm"));
    // What the change did, where it fits; a shows it.
    let named = banner_text(&local, false, Some("Commit timeout 2m"), 120);
    assert!(
        named.contains("UNCONFIRMED: Commit timeout 2m: rollback in 9 s"),
        "{named}"
    );
    assert!(named.contains("a: what it did"), "{named}");
    let short = banner_text(&local, false, Some("Commit timeout 2m"), 80);
    assert!(
        short.contains("UNCONFIRMED CHANGE") && short.contains("a: what"),
        "{short}"
    );
    assert!(short.chars().count() <= 80, "{short}");
}

#[test]
fn live_events_reach_the_log() {
    let mut app = connected();
    app.update(reply(
        Request::Subscribe,
        Reply::History(fixtures::events()),
    ));
    let before = app.log.events.len();
    app.update(Msg::Event(Event {
        time_ms: fixtures::T0,
        level: Level::Warn,
        peer: Some("lab".into()),
        message: "Loop detected".into(),
    }));
    assert_eq!(app.log.events.len(), before + 1);
}

/// `h` in the log lists the changes of the network; Enter shows what the
/// chosen one changed.
#[test]
fn the_log_shows_the_changes_and_what_one_changed() {
    use wanderlan_core::api::{ChangeEntry, ChangeKind, RevisionDiff, RevisionParams};
    let mut app = connected();
    app.update(ch('7'));
    assert_eq!(app.view, View::Log);
    let fx = app.update(ch('h'));
    assert_eq!(requests(&fx), [&Request::Changes]);
    let entry = |revision| ChangeEntry {
        revision,
        time_ms: fixtures::T0,
        source: ChangeKind::Sync,
        via: Some("hq".into()),
        signers: vec!["office".into()],
        user: None,
        added: 1,
        removed: 1,
        fingerprint: String::new(),
    };
    app.update(reply(
        Request::Changes,
        Reply::Changes(vec![entry(42), entry(41)]),
    ));
    app.update(key(KeyCode::Down));
    let fx = app.update(key(KeyCode::Enter));
    let asked = Request::ChangeDiff(RevisionParams { revision: 41 });
    assert_eq!(requests(&fx), [&asked]);
    assert!(matches!(
        app.modal,
        Some(Modal::Change {
            revision: 41,
            lines: None,
            ..
        })
    ));
    app.update(reply(
        asked,
        Reply::ChangeDiff(RevisionDiff {
            revision: 41,
            previous: Some(40),
            diff: "--- a\n+++ b\n@@ -1 +1 @@\n-mss = 1300\n+mss = 1200\n".into(),
        }),
    ));
    let Some(Modal::Change {
        lines: Some(lines), ..
    }) = &app.modal
    else {
        panic!("no diff: {:?}", app.modal);
    };
    assert_eq!(lines[4].kind, crate::tui::diff::DiffKind::Added);
    // Esc closes it, h goes back to the events.
    app.update(key(KeyCode::Esc));
    app.update(ch('h'));
    assert!(app.modal.is_none() && !app.log.show_changes);
}

#[test]
fn lost_connection_while_applying_marks_the_review_failed() {
    let mut app = connected();
    if let Some(d) = &mut app.draft {
        d.network.vlans = VlanSet::from_range(10, 60);
        d.revalidate();
    }
    app.update(ch('a'));
    app.update(key(KeyCode::Enter));
    app.update(Msg::Disconnected(ClientError::Closed));
    let Some(Modal::Review(review)) = &app.modal else {
        panic!("review expected");
    };
    assert!(matches!(review.state, ReviewState::Failed(_)));
    assert!(matches!(app.conn, Conn::Down { .. }));
}

#[test]
fn the_apply_waits_for_a_change_from_a_peer_in_its_review_only() {
    let draft_vlans = |app: &mut App| {
        if let Some(d) = &mut app.draft {
            d.network.vlans = VlanSet::from_range(10, 60);
            d.revalidate();
        }
    };
    let settled = |app: &mut App| {
        let mut fx = app.update(reply(
            Request::Status,
            Reply::Status(Box::new(fixtures::status())),
        ));
        fx.extend(app.update(reply(
            Request::GetConfig,
            Reply::Config(fixtures::config_texts()),
        )));
        fx
    };
    let office = ChangeSource::Sync {
        peer: "office".into(),
    };
    // The review stays open: applied once the change settled.
    let mut app = connected();
    draft_vlans(&mut app);
    app.update(ch('a'));
    with_pending(&mut app, office.clone());
    app.update(key(KeyCode::Enter));
    let fx = settled(&mut app);
    assert!(
        requests(&fx).iter().any(|r| matches!(r, Request::Apply(_))),
        "{fx:?}"
    );
    // Closed: no apply, and a window opened meanwhile keeps its input.
    let mut app = connected();
    draft_vlans(&mut app);
    app.update(ch('a'));
    with_pending(&mut app, office);
    app.update(key(KeyCode::Enter));
    app.update(key(KeyCode::Esc));
    app.update(ch('2'));
    app.update(ch('e'));
    assert!(matches!(app.modal, Some(Modal::Form(_))));
    let fx = settled(&mut app);
    assert!(matches!(app.modal, Some(Modal::Form(_))), "{:?}", app.modal);
    assert!(!requests(&fx).iter().any(|r| matches!(r, Request::Apply(_))));
}

#[test]
fn the_banner_offers_no_c_while_the_nat_search_is_typed() {
    let mut app = connected();
    with_pending(&mut app, ChangeSource::Local);
    app.update(ch(View::Nat.key()));
    assert!(app.confirm_keys_live());
    app.update(ch('/'));
    app.update(ch('c'));
    assert!(!app.confirm_keys_live(), "c and r go into the search");
    assert_eq!(app.forwards_filter.input.value(), "c");
}

#[test]
fn a_shows_what_the_unconfirmed_change_did() {
    let mut app = connected();
    if let Some(d) = &mut app.draft {
        d.network.vlans = VlanSet::from_range(10, 60);
        d.revalidate();
    }
    app.update(ch('a'));
    app.update(key(KeyCode::Enter));
    let applied = Applied {
        confirm_within_secs: 60,
        diff: String::new(),
        changes: vec!["VLANs 51-60 added to br0".into()],
        warnings: Vec::new(),
    };
    app.update(reply(
        Request::Apply(ApplyParams {
            config: ConfigInput {
                network: String::new(),
                local: String::new(),
            },
            base_revision: Some(7),
            timeout_secs: None,
            identity: None,
        }),
        Reply::Applied(applied.clone()),
    ));
    assert!(
        app.message
            .as_ref()
            .is_some_and(|m| m.text.contains("Applied: the draft (1 change)")),
        "{:?}",
        app.message
    );
    app.update(key(KeyCode::Esc));
    with_pending(&mut app, ChangeSource::Local);
    // Closed: a opens it again, with what the daemon did.
    app.update(ch('a'));
    let Some(Modal::Review(review)) = &app.modal else {
        panic!("{:?}", app.modal);
    };
    assert_eq!(review.state, ReviewState::Applied(applied));
    assert_eq!(review.label, "the draft (1 change)");
    app.update(key(KeyCode::Esc));
    // Confirmed: nothing to show any more.
    app.update(reply(
        Request::Confirm,
        Reply::Confirmed(Confirmed { revision: 8 }),
    ));
    assert!(app.unconfirmed().is_none());
}

#[test]
fn a_change_in_place_of_the_one_applied_here_does_not_get_its_label() {
    let mut app = connected();
    if let Some(d) = &mut app.draft {
        d.network.vlans = VlanSet::from_range(10, 60);
        d.revalidate();
    }
    app.update(ch('a'));
    app.update(key(KeyCode::Enter));
    app.update(reply(
        Request::Apply(ApplyParams {
            config: ConfigInput {
                network: String::new(),
                local: String::new(),
            },
            base_revision: Some(7),
            timeout_secs: None,
            identity: None,
        }),
        Reply::Applied(Applied {
            confirm_within_secs: 60,
            diff: String::new(),
            changes: Vec::new(),
            warnings: Vec::new(),
        }),
    ));
    app.update(key(KeyCode::Esc));
    with_pending(&mut app, ChangeSource::Local);
    with_pending(&mut app, ChangeSource::Local);
    assert_eq!(
        app.unconfirmed().map(|r| r.label.as_str()),
        Some("the draft (1 change)")
    );
    // Confirmed elsewhere and another one applied (by the command line)
    // between two statuses: it runs something else.
    let mut status = fixtures::status();
    status.local_fingerprint = "another".into();
    status.pending = Some(PendingChange {
        remaining_secs: 60,
        source: ChangeSource::Local,
        note: None,
        first: false,
    });
    app.update(reply(Request::Status, Reply::Status(Box::new(status))));
    assert!(app.unconfirmed().is_none());
}

#[test]
fn an_invitation_carries_the_rules_of_the_form() {
    let mut app = connected();
    app.update(ch('2'));
    app.update(ch('i'));
    assert!(matches!(app.modal, Some(Modal::Form(_))));
    for c in "barn".chars() {
        app.update(ch(c));
    }
    app.update(key(KeyCode::Tab));
    for c in "native,20,30".chars() {
        app.update(ch(c));
    }
    app.update(key(KeyCode::Tab));
    app.update(key(KeyCode::Tab));
    for c in "30:130".chars() {
        app.update(ch(c));
    }
    // Past "Changes", its tunnel plain: valid for a week.
    app.update(key(KeyCode::Tab));
    app.update(key(KeyCode::Tab));
    app.update(ch(' '));
    app.update(key(KeyCode::Tab));
    for c in "7d".chars() {
        app.update(ch(c));
    }
    let fx = app.update(key(KeyCode::Enter));
    let sent: Vec<_> = requests(&fx)
        .into_iter()
        .filter_map(|r| match r {
            Request::Invite(rules) => Some(rules.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(sent.len(), 1, "{fx:?}");
    assert_eq!(sent[0].name.as_deref(), Some("barn"));
    assert_eq!(sent[0].vlans.as_deref(), Some("native,20,30"));
    // Source VLAN first: 30 is VLAN 130 on its trunk.
    assert_eq!(
        sent[0].translations,
        [wanderlan_core::api::Translation {
            local: 130,
            shared: 30
        }]
    );
    assert_eq!(sent[0].changes(), wanderlan_core::config::Changes::Server);
    assert_eq!(sent[0].valid_secs, Some(7 * 86_400));
    assert!(sent[0].plain);
    assert!(app.modal.is_none());
    assert!(
        !app.draft_dirty(),
        "an invitation does not change the draft"
    );
}

#[test]
fn invalid_invitation_rules_stay_in_the_form() {
    let mut app = connected();
    app.update(ch('2'));
    app.update(ch('i'));
    // A name that exists already.
    for c in "office".chars() {
        app.update(ch(c));
    }
    let fx = app.update(key(KeyCode::Enter));
    assert!(
        !requests(&fx)
            .iter()
            .any(|r| matches!(r, Request::Invite(_)))
    );
    assert!(matches!(app.modal, Some(Modal::Form(_))));
}

#[test]
fn a_site_goes_online_through_the_draft() {
    let mut app = connected();
    app.update(ch('2'));
    let home = app
        .draft
        .as_ref()
        .and_then(|d| d.network.sites.iter().position(|s| s.name == "home"))
        .unwrap();
    app.sites_selected = home;
    app.update(ch('o'));
    assert!(app.draft_dirty());
    let site = app.draft.as_ref().unwrap().network.by_name("home").unwrap();
    assert!(!site.online);
}

#[test]
fn a_client_that_changes_its_tunnel_itself_is_not_changed_by_its_server() {
    let mut app = connected();
    let mut texts = fixtures::config_texts();
    assert!(texts.network.contains("changes = \"server\""));
    texts.network = texts
        .network
        .replace("changes = \"server\"", "changes = \"client\"");
    app.update(reply(Request::GetConfig, Reply::Config(texts)));
    app.update(ch('2'));
    let shop = app
        .draft
        .as_ref()
        .and_then(|d| d.network.sites.iter().position(|s| s.name == "shop"))
        .unwrap();
    app.sites_selected = shop;
    app.update(ch('o'));
    assert!(!app.draft_dirty(), "only shop changes its tunnel");
    assert!(
        app.message
            .as_ref()
            .is_some_and(|m| m.text.contains("only \"shop\" itself")),
        "{:?}",
        app.message
    );
    // Where it is stays for its server: the form opens for that.
    app.update(ch('e'));
    assert!(matches!(app.modal, Some(Modal::Form(_))));
}

/// The fixture app on a site that is managed by "office" (restricted).
fn restricted() -> App {
    let mut app = connected();
    let mut texts = fixtures::config_texts();
    // hq a client of office, which alone changes its tunnel.
    let hq = "name = \"hq\"\naddress = \"10.8.0.1\"\n";
    assert!(texts.network.contains(hq), "{}", texts.network);
    texts.network = texts.network.replace(
        hq,
        &format!("{hq}server = \"office\"\nchanges = \"server\"\n"),
    );
    app.update(reply(Request::GetConfig, Reply::Config(texts)));
    app
}

#[test]
fn a_restricted_site_changes_no_vlans() {
    let mut app = restricted();
    assert_eq!(app.restricted_by().as_deref(), Some("office"));
    let refused = |app: &App| {
        app.modal.is_none()
            && app
                .message
                .as_ref()
                .is_some_and(|m| m.text.contains("\"office\""))
    };
    // The network's VLANs, in the VLAN view and in Sites (m).
    app.update(ch('3'));
    app.update(ch('v'));
    assert!(refused(&app));
    app.message = None;
    app.update(ch('2'));
    app.update(ch('m'));
    assert!(refused(&app));
    // Its server (a client changes nothing above it): only how the tunnel
    // from here runs, its loss budget and where this box reaches it,
    // settings of this box.
    app.message = None;
    app.update(ch('2'));
    app.sites_selected = 1;
    app.update(ch('e'));
    match &app.modal {
        Some(Modal::Form(form)) => {
            let enabled: Vec<&str> = form
                .fields
                .iter()
                .filter(|f| f.enabled)
                .map(|f| f.key)
                .collect();
            assert_eq!(
                enabled,
                [
                    "tunnel_mode",
                    "loss_budget",
                    "split_size",
                    "relay_queue",
                    "shape",
                    "lanes",
                    "lanes_min",
                    "lanes_max",
                    "lanes_start",
                    "lanes_cpu",
                    "lanes_retest",
                    "lanes_gain",
                    "tunnel_address"
                ]
            );
            assert_eq!(form.fields[form.focus].key, "tunnel_mode");
        }
        other => panic!("{other:?}"),
    }
    app.modal = None;
    // Another server, without a tunnel from here: nothing.
    app.sites_selected = 2;
    app.update(ch('e'));
    assert!(app.modal.is_none());
    // The settings of this host stay its own.
    app.update(ch(View::Settings.key()));
    app.settings_selected = 2;
    app.update(key(KeyCode::Enter));
    assert!(matches!(app.modal, Some(Modal::Form(_))));
}

#[test]
fn after_the_setup_the_invitation_form_opens() {
    let mut app = connected();
    app.wizard.step = Step::Applied;
    let fx = app.update(reply(
        Request::Confirm,
        Reply::Confirmed(Confirmed { revision: 1 }),
    ));
    assert!(requests(&fx).contains(&&Request::GetConfig));
    assert!(
        !requests(&fx)
            .iter()
            .any(|r| matches!(r, Request::Invite(_))),
        "no invitation without its rules"
    );
    app.update(reply(
        Request::GetConfig,
        Reply::Config(fixtures::config_texts()),
    ));
    assert!(matches!(&app.modal, Some(Modal::Form(f)) if f.kind == FormKind::Invite));
}

#[test]
fn enter_on_a_peer_opens_its_details_and_history_grows() {
    let mut app = connected();
    // The graphs: first the whole recorded hour, then what is new.
    let asked = |fx: &[Effect]| {
        fx.iter().find_map(|e| match e {
            Effect::Request(Request::History(p)) => Some(p.since_ms),
            _ => None,
        })
    };
    let fx = app.update(Msg::Tick);
    assert_eq!(asked(&fx), Some(None));
    app.update(reply(
        Request::History(HistoryParams::default()),
        Reply::Traffic(Box::new(fixtures::history())),
    ));
    assert_eq!(
        app.recorded.peers.get("office").map(|p| p.traffic.len()),
        Some(300)
    );
    let fx = app.update(Msg::Tick);
    assert_eq!(asked(&fx), Some(Some(fixtures::HISTORY_NOW_MS)));
    // z: another time range.
    app.update(ch('z'));
    assert_eq!(app.graph_range, crate::tui::history::Range::Long);
    app.update(key(KeyCode::Enter));
    assert!(matches!(&app.modal, Some(Modal::Peer { name, .. }) if name == "office"));
    app.update(key(KeyCode::Esc));
    assert!(app.modal.is_none());
}

#[test]
fn settings_open_the_form_at_the_chosen_setting() {
    let mut app = connected();
    app.update(ch(View::Settings.key()));
    // This site, Trunk, Bridge, then Commit timeout: a setting of this host.
    app.update(key(KeyCode::Down));
    app.update(key(KeyCode::Down));
    app.update(key(KeyCode::Down));
    app.update(key(KeyCode::Enter));
    match &app.modal {
        Some(Modal::Form(form)) => {
            assert_eq!(form.kind, FormKind::Local);
            assert_eq!(form.fields[form.focus].key, "commit_timeout");
        }
        other => panic!("expected the form of this host, got {other:?}"),
    }
    // The ports (after the tuning of this host): the own entry of this site.
    app.update(key(KeyCode::Esc));
    app.settings_selected = crate::tui::ui::settings::ROWS
        .iter()
        .position(|r| r.key == "control_port")
        .expect("the control port");
    app.update(key(KeyCode::Enter));
    assert!(
        matches!(&app.modal, Some(Modal::Form(f)) if f.kind == FormKind::OwnPorts(id("hq"))),
        "{:?}",
        app.modal
    );
}

fn picker(app: &App) -> &PortPicker {
    match &app.modal {
        Some(Modal::Ports(p)) => p,
        other => panic!("expected the trunk port window, got {other:?}"),
    }
}

#[test]
fn a_tunnel_gets_its_own_trunk_in_the_settings() {
    let mut app = connected();
    app.update(ch(View::Settings.key()));
    // The fixed settings come first, then one row per tunnel (office, lab, ...).
    app.settings_selected = crate::tui::ui::settings::ROWS.len() + 1;
    let fx = app.update(key(KeyCode::Enter));
    assert!(
        requests(&fx).contains(&&Request::Interfaces),
        "the list is read"
    );
    assert_eq!(picker(&app).target, PortTarget::Tunnel(id("lab")));
    app.update(reply(
        Request::Interfaces,
        Reply::Interfaces(fixtures::interfaces()),
    ));
    // Rows: br-lan, ens18, ens19, eth1, then "other". The tunnel to office
    // runs over ens18: it can be chosen all the same, with a warning.
    app.update(key(KeyCode::Down));
    app.update(ch(' '));
    assert_eq!(picker(&app).chosen, ["ens18"]);
    assert!(picker(&app).warning(&app.interfaces).is_some());
    app.update(ch(' '));
    assert!(picker(&app).chosen.is_empty(), "and taken out again");
    // The default trunk's only port can be chosen, which is the default
    // trunk itself; taken out again.
    app.update(key(KeyCode::Down));
    app.update(ch(' '));
    assert_eq!(picker(&app).chosen, ["ens19"]);
    app.update(ch(' '));
    assert!(picker(&app).chosen.is_empty());
    // A name that is not there yet: typed in the last row.
    app.update(key(KeyCode::End));
    for c in "ens20".chars() {
        app.update(ch(c));
    }
    app.update(key(KeyCode::Enter));
    assert_eq!(picker(&app).chosen, ["ens20"], "Enter adds it");
    // A setting of this host: applied at once, the draft stays as it was.
    let fx = app.update(key(KeyCode::Enter));
    assert!(app.modal.is_none(), "applied");
    let local = applied_local(&fx);
    assert!(
        local.contains(&format!("[tunnels.\"{}\"]\ntrunk = \"ens20\"", id("lab"))),
        "{local}"
    );
    assert!(!app.draft_dirty());
}

/// The local.toml of the configuration applied with `fx`.
fn applied_local(fx: &[Effect]) -> String {
    requests(fx)
        .into_iter()
        .find_map(|r| match r {
            Request::Apply(p) => Some(p.config.local.clone()),
            _ => None,
        })
        .expect("an apply")
}

#[test]
fn a_setting_is_applied_when_saved_and_the_draft_keeps_its_edits() {
    let mut app = connected();
    // An edit in the draft, not applied.
    let running = app.running.as_ref().and_then(Draft::from_running).unwrap();
    let site = &mut app.draft.as_mut().unwrap().network.sites[1];
    site.online = !site.online;
    let draft = app.draft.clone();
    app.update(ch(View::Settings.key()));
    app.update(key(KeyCode::Down));
    app.update(key(KeyCode::Down));
    app.update(key(KeyCode::Down));
    app.update(key(KeyCode::Enter));
    for c in "2m".chars() {
        app.update(ch(c));
    }
    let fx = app.update(key(KeyCode::Enter));
    assert!(app.modal.is_none(), "{:?}", app.message);
    let Some(Request::Apply(params)) = requests(&fx).into_iter().next() else {
        panic!("an apply: {fx:?}");
    };
    // The running configuration with that one change.
    assert!(params.config.local.contains("commit_timeout = \"2m\""));
    assert_eq!(params.config.network, running.network_text());
    assert_eq!(params.base_revision, Some(7));
    assert_eq!(app.draft, draft, "the draft keeps its edits");
    // While a change waits for confirmation, a setting is not applied.
    app.update(reply(
        Request::Apply(params.clone()),
        Reply::Applied(Applied {
            confirm_within_secs: 60,
            diff: String::new(),
            changes: Vec::new(),
            warnings: Vec::new(),
        }),
    ));
    with_pending(&mut app, ChangeSource::Local);
    app.update(key(KeyCode::Enter));
    for c in "3m".chars() {
        app.update(ch(c));
    }
    let fx = app.update(key(KeyCode::Enter));
    assert!(
        requests(&fx)
            .iter()
            .all(|r| !matches!(r, Request::Apply(_)))
    );
    assert!(
        matches!(app.modal, Some(Modal::Form(_))),
        "the form stays open"
    );
}

/// A setting the daemon refuses comes back in its form, with the input and
/// the reason.
#[test]
fn a_refused_setting_comes_back_in_its_form() {
    let mut app = connected();
    app.update(ch(View::Settings.key()));
    app.update(key(KeyCode::Down));
    app.update(key(KeyCode::Down));
    app.update(key(KeyCode::Down));
    app.update(key(KeyCode::Enter));
    for c in "2m".chars() {
        app.update(ch(c));
    }
    let fx = app.update(key(KeyCode::Enter));
    assert!(app.modal.is_none(), "{:?}", app.message);
    let Some(Request::Apply(params)) = requests(&fx).into_iter().next() else {
        panic!("an apply: {fx:?}");
    };
    app.update(Msg::Response {
        request: Request::Apply(params.clone()),
        result: Err(ClientError::Api(ApiError::new(
            "network lab of this box uses control port 51830",
        ))),
    });
    let Some(Modal::Form(form)) = &app.modal else {
        panic!("the form again: {:?}", app.modal);
    };
    assert_eq!(form.field("commit_timeout").map(|f| f.value()), Some("2m"));
    assert!(
        form.notes
            .iter()
            .any(|n| n.message.contains("uses control port 51830")),
        "{:?}",
        form.notes
    );
}

#[test]
fn several_trunk_ports_with_a_main_port() {
    let mut app = connected();
    app.update(reply(
        Request::Interfaces,
        Reply::Interfaces(fixtures::interfaces()),
    ));
    app.update(ch('2'));
    app.update(ch('l'));
    assert_eq!(picker(&app).target, PortTarget::Default);
    assert_eq!(picker(&app).chosen, ["ens19"]);
    // eth1 is in br-lan: not a port.
    app.update(key(KeyCode::Down));
    app.update(key(KeyCode::Down));
    app.update(key(KeyCode::Down));
    app.update(ch(' '));
    assert!(picker(&app).error.as_deref().unwrap().contains("in br-lan"));
    app.update(key(KeyCode::Down));
    for c in "usb0".chars() {
        app.update(ch(c));
    }
    app.update(key(KeyCode::Enter));
    // usb0 now sits above "other"; m makes it the main port.
    app.update(key(KeyCode::Up));
    app.update(ch('m'));
    assert_eq!(picker(&app).chosen, ["usb0", "ens19"]);
    // Esc asks first; n goes back to the window.
    app.update(key(KeyCode::Esc));
    assert!(matches!(
        &app.modal,
        Some(Modal::Ask(a)) if matches!(a.action, AskAction::DiscardPorts(_))
    ));
    app.update(ch('n'));
    assert_eq!(picker(&app).chosen, ["usb0", "ens19"], "nothing lost");
    let fx = app.update(key(KeyCode::Enter));
    assert!(app.modal.is_none());
    assert!(applied_local(&fx).contains("trunk = [\"usb0\", \"ens19\"]"));
    // The daemon has not answered yet: the picker shows what runs.
    app.busy = None;
    // The default trunk needs a port. Rows: br-lan, ens18, ens19, eth1.
    app.update(ch('l'));
    app.update(key(KeyCode::Down));
    app.update(key(KeyCode::Down));
    app.update(ch(' '));
    assert!(picker(&app).chosen.is_empty());
    app.update(key(KeyCode::Enter));
    assert!(
        picker(&app)
            .error
            .as_deref()
            .unwrap()
            .contains("at least one port")
    );
}

/// Puts the cursor of the open form on the field `name`.
fn focus(app: &mut App, name: &str) {
    let Some(Modal::Form(form)) = &mut app.modal else {
        panic!("a form: {:?}", app.modal);
    };
    form.focus = form
        .fields
        .iter()
        .position(|f| f.key == name && f.enabled)
        .unwrap_or_else(|| panic!("no field {name} to change"));
}

fn typed(app: &mut App, text: &str) {
    for c in text.chars() {
        app.update(ch(c));
    }
}

/// Where this site may change its own entry, its form has the field; a
/// restricted site sets them with `wanderlan own-vlans` only.
#[test]
fn a_client_sets_its_own_vlans_in_its_form() {
    let mut app = restricted();
    app.update(ch('2'));
    app.sites_selected = 0;
    app.update(ch('e'));
    assert!(app.modal.is_none(), "restricted: {:?}", app.modal);
    let mut app = changes_itself();
    app.update(ch('2'));
    app.sites_selected = 0;
    app.update(ch('e'));
    focus(&mut app, "own_vlans");
    typed(&mut app, "50");
    app.update(key(KeyCode::Enter));
    assert!(app.modal.is_none(), "saved: {:?}", app.message);
    let hq = app
        .draft
        .as_ref()
        .unwrap()
        .network
        .by_name("hq")
        .unwrap()
        .clone();
    assert_eq!(hq.own_vlans.map(|v| v.to_string()).as_deref(), Some("50"));
    // The rights allow it: the review opens.
    app.update(ch('a'));
    assert!(
        matches!(app.modal, Some(Modal::Review(_))),
        "{:?}",
        app.message
    );
}

/// The fixture app in a network whose sites hq and shop have own VLANs, set
/// in the file or by the command line.
fn with_own_vlans() -> App {
    let mut app = connected();
    let mut texts = fixtures::config_texts();
    for (site, own) in [
        ("name = \"hq\"\naddress = \"10.8.0.1\"\n", "60-70"),
        ("name = \"shop\"\naddress = \"10.8.0.16\"\n", "80"),
    ] {
        assert!(texts.network.contains(site), "{}", texts.network);
        texts.network = texts
            .network
            .replace(site, &format!("{site}own_vlans = \"{own}\"\n"));
    }
    app.update(reply(Request::GetConfig, Reply::Config(texts)));
    app
}

/// The own VLANs of every site that has some, as a `network.toml` says.
fn own_vlans_in(text: &str) -> Vec<(String, String)> {
    let network = wanderlan_core::config::parse_network(text)
        .unwrap()
        .network
        .unwrap();
    network
        .sites
        .iter()
        .filter_map(|s| Some((s.name.clone(), s.own_vlans.as_ref()?.to_string())))
        .collect()
}

#[test]
fn the_vlans_view_has_no_key_for_own_vlans() {
    let mut app = with_own_vlans();
    app.update(ch('3'));
    let before = app.draft.clone();
    for tunnels in [false, true] {
        assert_eq!(app.vlans_tunnels, tunnels);
        app.update(ch('o'));
        assert!(app.modal.is_none(), "{:?}", app.modal);
        assert_eq!(app.draft, before);
        app.update(ch('t'));
    }
}

/// No key of the VLANs view sets the own VLANs of a site any more: what the
/// file or the command line set stays as it is, whatever else is changed.
#[test]
fn own_vlans_stay_when_other_changes_are_saved() {
    let expected = [("hq", "60-70"), ("shop", "80")].map(|(s, v)| (s.to_string(), v.to_string()));
    let mut app = with_own_vlans();
    let kept = |app: &App, what: &str| {
        assert!(app.modal.is_none(), "{what}: {:?}", app.modal);
        let text = app.draft.as_ref().unwrap().network_text();
        assert_eq!(own_vlans_in(&text), expected, "{what}");
        text
    };
    let mut last = kept(&app, "as it runs");
    let mut changed = |app: &App, what: &str| {
        let text = kept(app, what);
        assert_ne!(text, last, "{what} changes something");
        last = text;
    };
    // The VLANs of the network, a mapping removed, a tunnel limited.
    app.update(ch('3'));
    app.update(ch('v'));
    typed(&mut app, ",55");
    app.update(key(KeyCode::Enter));
    changed(&app, "the VLANs of the network");
    app.update(ch('d'));
    app.update(ch('y'));
    changed(&app, "a mapping");
    app.update(ch('t'));
    app.update(key(KeyCode::Enter));
    focus(&mut app, "vlans");
    typed(&mut app, "20-30");
    app.update(key(KeyCode::Enter));
    changed(&app, "the limit of a tunnel");
    // The sites that have them: the form (which has a field for them), and
    // online or offline.
    let shop = app.draft.as_ref().unwrap().network.sites.len() - 1;
    app.update(ch('2'));
    app.sites_selected = shop;
    app.update(ch('e'));
    focus(&mut app, "vlans");
    typed(&mut app, "10-30");
    app.update(key(KeyCode::Enter));
    changed(&app, "the VLANs of a site");
    // No box has joined as shop: it stays offline without a confirmed
    // identity. hq, online, goes offline.
    let before = app.draft.as_ref().unwrap().network_text();
    app.update(ch('o'));
    assert_eq!(app.draft.as_ref().unwrap().network_text(), before);
    app.sites_selected = 0;
    assert_eq!(app.draft.as_ref().unwrap().network.sites[0].name, "hq");
    app.update(ch('o'));
    changed(&app, "a site offline");
    // What goes to the daemon, with the key older versions know.
    app.update(ch('a'));
    let fx = app.update(key(KeyCode::Enter));
    let Some(Request::Apply(params)) = requests(&fx).into_iter().next() else {
        panic!("an apply: {fx:?} {:?}", app.modal);
    };
    assert_eq!(own_vlans_in(&params.config.network), expected);
    assert!(params.config.network.contains("own_vlans = \"60-70\"\n"));

    // A setting of this box is applied with the network that runs.
    let mut app = with_own_vlans();
    app.update(ch(View::Settings.key()));
    for _ in 0..3 {
        app.update(key(KeyCode::Down));
    }
    app.update(key(KeyCode::Enter));
    typed(&mut app, "2m");
    let fx = app.update(key(KeyCode::Enter));
    let Some(Request::Apply(params)) = requests(&fx).into_iter().next() else {
        panic!("an apply: {fx:?}");
    };
    assert!(params.config.local.contains("commit_timeout = \"2m\""));
    assert_eq!(own_vlans_in(&params.config.network), expected);
}

/// The fixture app on a client that alone changes its tunnel ("only the
/// client").
fn changes_itself() -> App {
    let mut app = connected();
    let mut texts = fixtures::config_texts();
    let hq = "name = \"hq\"\naddress = \"10.8.0.1\"\n";
    texts.network = texts.network.replace(
        hq,
        &format!("{hq}server = \"office\"\nchanges = \"client\"\n"),
    );
    app.update(reply(Request::GetConfig, Reply::Config(texts)));
    app
}

#[test]
fn a_client_that_changes_its_own_tunnel_edits_vlans_and_mappings() {
    let mut app = changes_itself();
    assert_eq!(app.restricted_by(), None);
    app.update(ch('3'));
    app.update(ch('v'));
    assert!(matches!(&app.modal, Some(Modal::Form(f)) if f.kind == FormKind::Vlans));
    app.update(key(KeyCode::Esc));
    app.update(ch('n'));
    assert!(matches!(&app.modal, Some(Modal::Form(f)) if f.kind == FormKind::Map(None)));
    // Site hq, source VLAN 30, mapped VLAN "native" (prefilled).
    app.update(key(KeyCode::Tab));
    for c in "30".chars() {
        app.update(ch(c));
    }
    app.update(key(KeyCode::Enter));
    assert!(app.modal.is_none(), "saved: {:?}", app.message);
    app.update(ch('a'));
    assert!(
        matches!(app.modal, Some(Modal::Review(_))),
        "{:?}",
        app.message
    );
}

#[test]
fn page_keys_and_the_overview_cursor() {
    let press = |app: &mut App, code| {
        app.update(key(code));
    };
    let mut app = connected();
    // The cursor runs from the peers into the sites of the network.
    let peers = app.status.as_ref().map_or(0, |s| s.peers.len());
    press(&mut app, KeyCode::End);
    let sites = app.overview_sites().len();
    assert_eq!(app.overview_selected, peers + sites - 1);
    press(&mut app, KeyCode::Home);
    assert_eq!(app.overview_selected, 0);
    // Enter on a site shows its details.
    for _ in 0..peers {
        press(&mut app, KeyCode::Down);
    }
    press(&mut app, KeyCode::Enter);
    let first = app.overview_sites()[0].name.clone();
    assert!(matches!(&app.modal, Some(Modal::Site { name, .. }) if *name == first));
    press(&mut app, KeyCode::Esc);
    press(&mut app, KeyCode::Char('2'));
    // End and Home in the sites (tree order: shop is the second row).
    press(&mut app, KeyCode::End);
    assert_eq!(
        app.draft.as_ref().unwrap().network.sites[app.sites_selected].name,
        "cabin"
    );
    press(&mut app, KeyCode::Home);
    assert_eq!(app.sites_selected, 0);
}

#[test]
fn confirm_and_roll_back_work_in_windows() {
    let mut app = connected();
    with_pending(&mut app, ChangeSource::Local);
    app.update(ch('?'));
    assert!(matches!(app.modal, Some(Modal::Help { .. })));
    let fx = app.update(ch('c'));
    assert!(
        requests(&fx).contains(&&Request::Confirm),
        "c confirms from the help"
    );
    assert!(app.modal.is_none());
    // r asks first, also from a window.
    app.busy = None;
    app.update(ch('?'));
    app.update(ch('r'));
    assert!(matches!(
        &app.modal,
        Some(Modal::Ask(a)) if a.action == AskAction::Rollback
    ));
    let fx = app.update(key(KeyCode::Enter));
    assert!(requests(&fx).is_empty(), "Enter is no for a roll back");
    app.update(ch('r'));
    let fx = app.update(ch('y'));
    assert!(requests(&fx).contains(&&Request::Rollback));
}

#[test]
fn enter_is_no_where_a_wrong_yes_hurts() {
    let mut app = connected();
    app.update(ch(View::Setup.key()));
    app.update(ch('R'));
    assert!(matches!(
        &app.modal,
        Some(Modal::Ask(a)) if a.action == AskAction::Reset
    ));
    let fx = app.update(key(KeyCode::Enter));
    assert!(requests(&fx).is_empty(), "Enter does not reset");
    assert!(app.modal.is_none());
}

#[test]
fn a_form_with_input_asks_before_it_closes() {
    let mut app = connected();
    app.update(ch('2'));
    app.update(ch('n'));
    // Esc on an untouched form closes it.
    app.update(key(KeyCode::Esc));
    assert!(app.modal.is_none());
    app.update(ch('n'));
    app.update(ch('x'));
    app.update(key(KeyCode::Esc));
    assert!(matches!(&app.modal, Some(Modal::Ask(_))));
    app.update(ch('n'));
    match &app.modal {
        Some(Modal::Form(form)) => {
            assert_eq!(form.fields[0].value(), "x", "the input is still there")
        }
        other => panic!("back to the form, got {other:?}"),
    }
    app.update(key(KeyCode::Esc));
    app.update(ch('y'));
    assert!(app.modal.is_none());
}

/// The public addresses are asked for while the window of the invitations is
/// open, and nothing is said where they cannot be told.
#[test]
fn the_window_of_the_invitations_asks_for_the_public_addresses() {
    let asks = |fx: &[Effect]| {
        fx.iter()
            .any(|e| matches!(e, Effect::Request(Request::InvitesPublic)))
    };
    let mut app = connected();
    app.update(ch('2'));
    let fx = app.update(ch('I'));
    assert!(asks(&fx));
    let before = app.message.clone();
    app.update(Msg::Response {
        request: Request::InvitesPublic,
        result: Err(ClientError::Api(ApiError::new("unknown method"))),
    });
    assert_eq!(app.message, before);
    app.update(key(KeyCode::Esc));
    let mut fx = Vec::new();
    app.ask_invites(&mut fx);
    assert!(!asks(&fx), "no window, no question");
}

#[test]
fn deleting_an_invitation_asks() {
    let mut app = connected();
    app.update(ch('2'));
    app.update(ch('I'));
    app.update(reply(
        Request::Invites,
        Reply::Invites(vec![wanderlan_core::api::Invitation {
            ways: Vec::new(),
            router: None,
            code: "K7F3Q-9QX2M".into(),
            command: "wanderlan join 10.8.0.1 K7F3Q-9QX2M".into(),
            note: None,
            created_secs: 0,
            in_use: false,
            rules: wanderlan_core::api::SiteRules::default(),
            expires_secs: None,
        }]),
    ));
    app.update(ch('d'));
    assert!(matches!(&app.modal, Some(Modal::Ask(_))));
    app.update(ch('n'));
    assert!(
        matches!(&app.modal, Some(Modal::Invites { .. })),
        "no: back to the list"
    );
    app.update(ch('d'));
    let fx = app.update(ch('y'));
    assert!(
        requests(&fx)
            .iter()
            .any(|r| matches!(r, Request::DeleteInvite(_)))
    );
    assert!(
        matches!(&app.modal, Some(Modal::Invites { .. })),
        "yes: back to the list"
    );
}

#[test]
fn deleting_a_site_removes_that_site_even_if_the_draft_changed_meanwhile() {
    let mut app = connected();
    app.update(ch('2'));
    let at = |app: &App, name: &str| {
        app.draft
            .as_ref()
            .unwrap()
            .network
            .sites
            .iter()
            .position(|s| s.name == name)
    };
    app.sites_selected = at(&app, "home").unwrap();
    app.update(ch('d'));
    assert!(matches!(
        &app.modal,
        Some(Modal::Ask(a)) if a.action == AskAction::DeleteSite(id("home"))
    ));
    // Meanwhile another site goes (e.g. a sync): the indices move.
    let office = at(&app, "office").unwrap();
    app.draft.as_mut().unwrap().remove_site(office);
    app.update(ch('y'));
    assert_eq!(at(&app, "home"), None, "home is gone");
    assert!(at(&app, "lab").is_some(), "not the site at its old index");
}

#[test]
fn the_tunnel_search_can_be_changed_when_nothing_matches() {
    let mut app = connected();
    app.update(ch('3'));
    app.update(ch('t'));
    app.update(ch('/'));
    for c in "zzz".chars() {
        app.update(ch(c));
    }
    app.update(key(KeyCode::Enter));
    assert!(app.visible_tunnels().is_empty());
    assert!(!app.tunnels_filter.editing);
    app.update(ch('/'));
    assert!(app.tunnels_filter.editing, "/ works without a row");
}

#[test]
fn w_and_capital_w_switch_the_encryption_of_tunnels_in_the_draft() {
    let mut app = connected();
    app.update(ch('3'));
    app.update(ch('t'));
    let encrypted = |app: &App, a: &str, b: &str| {
        app.draft
            .as_ref()
            .is_some_and(|d| d.network.tunnel_encrypted(id(a), id(b)))
    };
    // The first row: cabin – home, between servers.
    app.update(ch('w'));
    assert!(encrypted(&app, "cabin", "home"));
    assert!(
        app.message
            .as_ref()
            .is_some_and(|m| m.text.contains("WireGuard") && m.text.contains("51823")),
        "{:?}",
        app.message
    );
    app.update(ch('w'));
    assert!(!encrypted(&app, "cabin", "home"), "w switches it back");
    // All of them, after a question.
    app.update(ch('W'));
    assert!(matches!(
        &app.modal,
        Some(Modal::Ask(a)) if a.action == AskAction::EncryptAll(true)
    ));
    app.update(key(KeyCode::Enter));
    assert!(encrypted(&app, "cabin", "home") && encrypted(&app, "hq", "shop"));
    app.update(ch('W'));
    assert!(matches!(
        &app.modal,
        Some(Modal::Ask(a)) if a.action == AskAction::EncryptAll(false)
    ));
}

#[test]
fn the_encryption_of_a_tunnel_between_servers_is_a_change_of_the_draft() {
    let mut app = connected();
    app.update(ch('3'));
    app.update(ch('t'));
    app.update(ch('w'));
    assert!(app.draft_dirty());
    // A configuration that comes again leaves it in the draft.
    app.update(reply(
        Request::GetConfig,
        Reply::Config(fixtures::config_texts()),
    ));
    assert!(app.draft_dirty());
    app.update(ch('a'));
    let Some(Modal::Review(review)) = &app.modal else {
        panic!("review expected, got {:?}", app.message);
    };
    assert!(review.is_valid());
    let fx = app.update(key(KeyCode::Enter));
    let apply = requests(&fx)
        .into_iter()
        .find_map(|r| match r {
            Request::Apply(p) => Some(p.clone()),
            _ => None,
        })
        .expect("apply request");
    assert!(apply.config.network.contains("encrypted_tunnels"));
}

#[test]
fn the_setup_says_how_a_join_ended() {
    use wanderlan_core::api::{JoinParams, Joined};
    let status = |app: &mut App, s: Status| {
        app.update(reply(Request::Status, Reply::Status(Box::new(s))));
    };
    let start = || {
        let mut app = App::new("/run/wanderlan/wanderlan.sock", false);
        app.start();
        app.update(Msg::Connected);
        status(&mut app, fixtures::unconfigured_status());
        app.wizard.target.set("10.8.0.1");
        app.wizard.step = Step::Joining;
        app.update(reply(
            Request::Join(JoinParams {
                target: "10.8.0.1".into(),
                code: "K7F3Q-9QX2M".into(),
                name: "barn".into(),
                name_is_default: false,
                trunk: "ens19".into(),
            }),
            Reply::Joined(Joined {
                site: "barn".into(),
                via: "hq".into(),
                sites: 7,
                revision: 8,
                version: None,
                notes: Vec::new(),
            }),
        ));
        // A status from before the join changes nothing.
        status(&mut app, fixtures::unconfigured_status());
        assert_eq!(app.wizard.step, Step::Joining);
        let mut joining = fixtures::status();
        joining.pending = Some(PendingChange {
            remaining_secs: 37,
            source: ChangeSource::Sync { peer: "hq".into() },
            note: None,
            first: false,
        });
        status(&mut app, joining);
        assert_eq!(app.wizard.step, Step::Joining, "still waiting for hq");
        app
    };
    // hq did not answer: rolled back, back to the summary with what to check.
    let mut app = start();
    status(&mut app, fixtures::unconfigured_status());
    assert_eq!(app.wizard.step, Step::Summary);
    let error = app.wizard.error.clone().unwrap_or_default();
    assert!(
        error.contains("\"hq\" did not answer")
            && error.contains("reaches it at 10.8.0.1")
            && error.contains("UDP 51823 for an encrypted tunnel"),
        "{error}"
    );
    assert_eq!(app.wizard.target.value(), "10.8.0.1", "the fields stay");
    // What the daemon said meanwhile comes again with the rollback.
    let mut app = start();
    let mut silent = fixtures::status();
    silent.pending = Some(PendingChange {
        remaining_secs: 27,
        source: ChangeSource::Sync { peer: "hq".into() },
        note: Some("\"hq\" does not answer at 10.8.0.1: forward UDP 51821.".into()),
        first: false,
    });
    status(&mut app, silent);
    status(&mut app, fixtures::unconfigured_status());
    assert_eq!(
        app.wizard.error.as_deref(),
        Some(
            "The join was rolled back: \"hq\" does not answer at 10.8.0.1: forward UDP 51821. Join again once that is fixed (the invitation works again)."
        )
    );
    // hq answered: confirmed, to the overview.
    let mut app = start();
    status(&mut app, fixtures::status());
    assert_eq!(app.view, View::Overview);
    assert!(
        app.message
            .as_ref()
            .is_some_and(|m| m.text.contains("Joined via hq as barn")),
        "{:?}",
        app.message
    );
}

#[test]
fn joining_ends_with_a_message_when_the_connection_is_lost() {
    let mut app = connected();
    app.wizard.step = Step::Joining;
    app.update(Msg::Disconnected(ClientError::Closed));
    assert_eq!(app.wizard.step, Step::Summary);
    assert!(app.wizard.error.as_deref().unwrap().contains("connection"));
}

#[test]
fn an_unanswered_request_is_sent_again_after_a_while() {
    let mut app = connected();
    let fx = app.update(ch(View::Macs.key()));
    assert!(requests(&fx).contains(&&Request::MacTable));
    // No answer: after a few seconds it is asked again.
    let again = (0..6)
        .flat_map(|_| app.update(Msg::Tick))
        .filter(|e| matches!(e, Effect::Request(Request::MacTable)))
        .count();
    assert!(again >= 1, "asked again");
}

#[test]
fn the_peer_details_go_to_the_next_peer() {
    let mut app = connected();
    app.update(key(KeyCode::Enter));
    assert!(matches!(&app.modal, Some(Modal::Peer { name, .. }) if name == "office"));
    app.update(key(KeyCode::Right));
    assert!(matches!(&app.modal, Some(Modal::Peer { name, .. }) if name == "lab"));
    app.update(key(KeyCode::Left));
    app.update(key(KeyCode::Left));
    assert!(matches!(&app.modal, Some(Modal::Peer { name, .. }) if name == "office"));
}

#[test]
fn from_the_peer_details_to_one_vlan_and_back() {
    let mut app = connected();
    let fx = app.update(key(KeyCode::Enter));
    assert!(
        requests(&fx)
            .iter()
            .any(|r| matches!(r, Request::VlanTraffic(p) if p.peer.as_deref() == Some("office"))),
        "the VLANs are read right away"
    );
    app.update(vlan_reply(&app, fixtures::vlan_traffic()));
    // office's VLANs, those that carried traffic first: 10, 20, then 30.
    app.update(key(KeyCode::Down));
    assert!(matches!(
        &app.modal,
        Some(Modal::Peer { vlan: Some(20), .. })
    ));
    app.update(key(KeyCode::Up));
    assert!(matches!(
        &app.modal,
        Some(Modal::Peer { vlan: Some(10), .. })
    ));
    let fx = app.update(key(KeyCode::Enter));
    assert!(
        matches!(&app.modal, Some(Modal::Vlan { vid: 10, back: Some(b) }) if b == "office"),
        "{:?}",
        app.modal
    );
    assert!(requests(&fx).contains(&&Request::MacTable), "its MACs");
    // Up/Down: the VLANs of this site in order (10-50), each read at once.
    let fx = app.update(key(KeyCode::Down));
    assert!(matches!(&app.modal, Some(Modal::Vlan { vid: 11, .. })));
    assert!(
        requests(&fx)
            .iter()
            .any(|r| matches!(r, Request::VlanTraffic(p) if p.vid == Some(11))),
        "only that VLAN"
    );
    app.update(key(KeyCode::Down));
    app.update(key(KeyCode::Up));
    app.update(key(KeyCode::Up));
    assert!(matches!(&app.modal, Some(Modal::Vlan { vid: 10, .. })));
    // An answer for the VLAN before is not this one's.
    app.update(reply(
        Request::VlanTraffic(VlanTrafficParams {
            vid: Some(12),
            peer: None,
        }),
        Reply::VlanTraffic(fixtures::vlan_traffic()),
    ));
    assert!(app.vlan_traffic.is_none());
    // Refreshed while open (once the last request is answered).
    app.update(vlan_reply(&app, fixtures::vlan_traffic()));
    assert!(app.vlan_traffic.is_some());
    let polled = (0..4)
        .flat_map(|_| app.update(Msg::Tick))
        .filter(|e| matches!(e, Effect::Request(Request::VlanTraffic(_))))
        .count();
    assert!(polled >= 1, "polled while the window is open");
    // Esc goes back to the peer, with the VLAN chosen.
    app.update(key(KeyCode::Esc));
    assert!(
        matches!(&app.modal, Some(Modal::Peer { name, vlan: Some(10), .. }) if name == "office")
    );
    app.update(vlan_reply(&app, fixtures::vlan_traffic()));
    app.update(key(KeyCode::Down));
    // m in the VLAN window: the MAC table of this VLAN.
    app.update(key(KeyCode::Enter));
    app.update(ch('m'));
    assert!(app.modal.is_none());
    assert_eq!(app.view, View::Macs);
    assert_eq!(app.macs.filter.value(), "vlan:20");
}

#[test]
fn the_vlan_history_follows_the_answers() {
    let mut app = connected();
    // Only the VLAN the window shows is recorded.
    app.modal = Some(Modal::Vlan {
        vid: 20,
        back: None,
    });
    app.update(Msg::Tick);
    // One point per sample of the daemon: the same sample again, or one
    // without rates, adds none.
    let sampled = |at: Option<u64>| VlanTraffic {
        sampled_ms: at,
        ..fixtures::vlan_traffic()
    };
    for at in [Some(2_000), Some(2_000), None, Some(4_000), Some(6_000)] {
        app.update(vlan_reply(&app, sampled(at)));
    }
    let samples = app.vlan_history.get(&20).expect("VLAN 20");
    assert_eq!(samples.len(), 3);
    assert_eq!(samples[1].0, 4_000, "at the time of the sample");
    // Over the tunnels: vx-office 2.4M + vx-lab 300k in, 1.8M + 300k out
    // (the trunk ens19 is not counted: in and out would be the same).
    assert_eq!(samples[0].1, 2_700_000);
    assert_eq!(samples[0].2, 2_100_000);
    // An answer without ports (a read error) keeps the history.
    app.update(vlan_reply(&app, VlanTraffic::default()));
    assert_eq!(app.vlan_history.get(&20).map(VecDeque::len), Some(3));
    assert_eq!(app.vlan_history.len(), 1, "only VLAN 20");
    // Closed: nothing kept.
    app.modal = None;
    app.update(vlan_reply(&app, fixtures::vlan_traffic()));
    assert!(app.vlan_history.is_empty());
}

#[test]
fn a_restricted_site_renames_itself_but_not_its_manager() {
    let mut app = restricted();
    app.update(ch('2'));
    let index = |app: &App, name: &str| {
        app.draft
            .as_ref()
            .and_then(|d| d.network.sites.iter().position(|s| s.name == name))
            .unwrap()
    };
    // hq is managed by office (restricted), but its name is its own.
    let hq = index(&app, "hq");
    app.sites_selected = hq;
    app.update(ch('N'));
    assert!(
        matches!(&app.modal, Some(Modal::Form(f)) if f.kind == FormKind::Rename(id("hq"))),
        "{:?}",
        app.message
    );
    app.update(key(KeyCode::Esc));
    assert!(app.modal.is_none());
    // office may not be renamed from here.
    app.sites_selected = index(&app, "office");
    app.update(ch('N'));
    assert!(app.modal.is_none());
    assert!(
        app.message
            .as_ref()
            .is_some_and(|m| m.text.contains("only \"office\" itself may")),
        "{:?}",
        app.message
    );
}

#[test]
fn mappings_and_breakouts_are_grouped_by_tunnel_and_filtered() {
    use wanderlan_core::config::{Breakout, LocalVid, VlanMap};
    let mut app = connected();
    // Two clients of hq with mappings: cabin and shop.
    let d = app.draft.as_mut().unwrap();
    d.network.site_mut(id("cabin")).unwrap().uplink = Some(id("hq"));
    d.network.maps.push(VlanMap {
        site: id("cabin"),
        local: LocalVid::Vid(150),
        shared: 40,
    });
    for site in ["cabin", "shop"] {
        let site = d.network.site_mut(id(site)).unwrap();
        site.breakout.insert(10, Breakout::default());
        site.breakout.insert(20, Breakout::default());
    }
    app.update(ch('3'));
    // Grouped in the order of the Sites view, by source VLAN inside.
    assert_eq!(
        app.map_rows(),
        [
            Grouped::Head(id("cabin")),
            Grouped::Entry(2),
            Grouped::Head(id("shop")),
            Grouped::Entry(0),
            Grouped::Entry(1),
        ]
    );
    // f: one tunnel after the other, then all again.
    app.update(ch('f'));
    assert_eq!(app.visible_maps(), [2]);
    assert_eq!(app.maps_selected, 2, "the selection follows");
    app.update(ch('f'));
    assert_eq!(app.visible_maps(), [0, 1]);
    app.update(ch('f'));
    assert_eq!(app.visible_maps(), [2, 0, 1]);
    // The search looks into the tunnel and the meaning too.
    app.update(ch('/'));
    for c in "untagged".chars() {
        app.update(ch(c));
    }
    app.update(key(KeyCode::Enter));
    assert_eq!(app.visible_maps(), [0]);

    app.update(ch(View::Breakout.key()));
    assert_eq!(app.breakout_rows().len(), 4);
    app.update(ch('f'));
    assert_eq!(app.breakout_rows(), [(id("cabin"), 10), (id("cabin"), 20)]);
    app.update(ch('/'));
    for c in "20".chars() {
        app.update(ch(c));
    }
    app.update(key(KeyCode::Enter));
    assert_eq!(app.breakout_rows(), [(id("cabin"), 20)]);
    assert_eq!(
        app.breakout_list(),
        [
            Grouped::Head(id("cabin")),
            Grouped::Entry((id("cabin"), 20))
        ]
    );
}
