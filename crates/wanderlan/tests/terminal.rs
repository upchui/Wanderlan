//! What the commands print: no text of another site, however it gets into
//! an answer of the daemon, reaches the terminal with a control character
//! (or anything else of [`wanderlan_core::text`]) in it. The program runs
//! against a daemon of the test that answers with such texts everywhere.

#![allow(clippy::unwrap_used)]

use std::io::{BufRead as _, BufReader, Write as _};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::{Value, json};
use wanderlan_core::api::{
    BreakoutCheckStatus, BreakoutFamily, CheckClosed, CheckedFlow, CheckedGateway,
    ReportedBreakout,
};
use wanderlan_core::text::shown_as_is;

/// A text with what a terminal acts on (an escape sequence, its start as
/// one character, the direction of the line, a character nobody sees, a
/// bell), and one that is shown as it is.
const ROGUE: &str = "x\u{1b}[2J\u{9b}2J\u{202e}\u{200b}\u{7}y";
const FINE: &str = "Zürich → Größe ≥ 5 µs, naïve \"東京\"";

fn text() -> String {
    format!("{ROGUE} {FINE}")
}

fn status() -> Value {
    let text = text();
    let family = || BreakoutFamily {
        dev: Some(text.clone()),
        gateway: Some(text.clone()),
        reason: Some(text.clone()),
    };
    let check = || BreakoutCheckStatus {
        mode: text.clone(),
        silent: text.clone(),
        gateways: vec![CheckedGateway {
            gateway: text.clone(),
            mac: Some(text.clone()),
        }],
        paused: Some(text.clone()),
        closed: Some(CheckClosed {
            reason: text.clone(),
            text: text.clone(),
            ..CheckClosed::default()
        }),
        cut: 1,
        recent: vec![CheckedFlow {
            at: 1,
            device: text.clone(),
            proto: text.clone(),
            destination: text.clone(),
            answer: text.clone(),
        }],
        ..BreakoutCheckStatus::default()
    };
    let traffic = serde_json::to_value(wanderlan_core::api::Traffic::default()).unwrap();
    let reported = ReportedBreakout {
        vid: 13,
        segment: Some(text.clone()),
        ipv4: family(),
        ipv6: BreakoutFamily {
            reason: Some(text.clone()),
            ..BreakoutFamily::default()
        },
        ready: true,
        blocked: Some(text.clone()),
        check: Some(check()),
        notes: vec![text.clone()],
    };
    json!({
        "version": "1.3.4", "state": "running", "site": text, "address": "10.0.0.1",
        "trunk": text, "bridge": "br0", "vlans": "10-50", "revision": 3, "fingerprint": "00",
        "last_error": text, "sync_problem": text, "suspect_macs": [text], "conflicts": [text],
        "blocked": [], "kernel": [text],
        "peers": [{
            "name": text, "address": "10.0.0.2", "port": "vx-lab", "port_state": "up",
            "refused": text, "sync_error": text, "down_reason": text, "version": text,
            "tunnel_reason": text, "reachable": true, "macs": 0, "rx_bps": 0, "tx_bps": 0,
        }],
        "sites": [
            {"name": text, "address": "10.0.0.2", "vlans": "10", "online": true,
             "is_self": false, "direct": true, "uplink": text, "id": text, "via": text},
        ],
        // An uplink by the name another site gave it in the network.
        "breakout": [{
            "vid": 10, "bridge": "br0", "router": "wlbo10", "uplink": text, "except": [],
            "ipv4": family(), "ipv6": family(), "ready": true, "blocked": text,
            "rx_bps": 0, "tx_bps": 0, "traffic": traffic, "fastpath": text, "check": check(),
            "notes": [text],
        }],
        "client_breakouts": [{
            "site": text, "site_id": text, "age_secs": 1, "stale": false,
            "breakouts": [reported],
        }],
        "uplinks": [{
            "name": text, "up": true, "addresses": ["192.0.2.1/24"], "gateway4": "192.0.2.254",
            "gateway6": null, "default4": true, "default6": false,
        }],
    })
}

/// The answer to a request, `result` or `error`.
fn answer(method: &str) -> (&'static str, Value) {
    let text = text();
    let network = format!("# {text}\n[network]\n\trevision = 3\n");
    let result = match method {
        "status" => status(),
        "subscribe" => json!([{"time_ms": 1, "level": "warn", "peer": text, "message": text}]),
        "changes" => json!([{
            "revision": 3, "time_ms": 1, "source": "sync", "via": text, "signers": [text],
            "added": 1, "removed": 1, "fingerprint": "00",
        }]),
        "change_diff" => json!({"revision": 3, "previous": 2, "diff": network}),
        "get_config" => json!({
            "network": network, "local": "", "configured": true, "revision": 3, "fingerprint": "00",
        }),
        _ => return ("error", json!({"message": text, "diagnostics": []})),
    };
    ("result", result)
}

/// A daemon (of the test `name`) that answers every request like this; its
/// socket.
fn daemon(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("wanderlan-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let socket = dir.join("api.sock");
    let _ = std::fs::remove_file(&socket);
    let listener = UnixListener::bind(&socket).unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            for line in BufReader::new(stream.try_clone().unwrap()).lines() {
                let request: Value = serde_json::from_str(&line.unwrap()).unwrap();
                let (key, value) = answer(request["method"].as_str().unwrap());
                let reply = json!({"id": request["id"], key: value});
                if writeln!(stream, "{reply}").is_err() {
                    break;
                }
            }
        }
    });
    socket
}

fn wanderlan(socket: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_wanderlan"))
        .arg("--socket")
        .arg(socket)
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn no_text_of_another_site_moves_the_cursor_or_hides() {
    let socket = daemon("terminal");
    let commands: [&[&str]; 8] = [
        &["status"],
        &["status", "--json"],
        &["breakout"],
        &["breakout", "--json"],
        &["log"],
        &["history"],
        &["history", "3"],
        // An error of the daemon (it quotes another site: a join, a test).
        &["probe"],
    ];
    for args in commands {
        let out = wanderlan(&socket, args);
        let (out, err) = (
            String::from_utf8(out.stdout).unwrap(),
            String::from_utf8(out.stderr).unwrap(),
        );
        for c in out.chars().chain(err.chars()) {
            assert!(
                shown_as_is(c) || matches!(c, '\n' | '\t'),
                "{args:?} prints {c:?}:\n{out:?}\n{err:?}"
            );
        }
        // It is printed, and what is fine in it is as it was.
        let fine = if args.contains(&"--json") {
            FINE.replace('"', "\\\"")
        } else {
            FINE.to_string()
        };
        assert!(
            format!("{out}{err}").contains(&fine),
            "{args:?}:\n{out}\n{err}"
        );
    }
    // Into a file or a pipe the network goes as it is.
    let out = wanderlan(&socket, &["export"]);
    let network = answer("get_config").1["network"].clone();
    assert_eq!(
        String::from_utf8(out.stdout).ok().as_deref(),
        network.as_str()
    );
    let _ = std::fs::remove_dir_all(socket.parent().unwrap());
}

/// A reader that goes before the end (`| head`) ends the command, as it
/// ends any other.
#[test]
fn a_reader_that_goes_ends_the_command_without_a_panic() {
    let socket = daemon("pipe");
    let gone = || {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        writer
    };
    let commands: [Vec<&str>; 8] = [
        "--help",
        "apply --help",
        "status",
        "status --json",
        "log",
        "history",
        "history 3",
        "export",
    ]
    .map(|c| c.split(' ').collect());
    for args in &commands {
        let run = |stderr: Stdio| {
            Command::new(env!("CARGO_BIN_EXE_wanderlan"))
                .arg("--socket")
                .arg(&socket)
                .args(args)
                .stdout(gone())
                .stderr(stderr)
                .output()
                .unwrap()
        };
        let out = run(Stdio::piped());
        let said = String::from_utf8(out.stderr).unwrap();
        assert!(!said.contains("panicked"), "{args:?}: {said}");
        // (What the shell says of a program that SIGPIPE ends; clap says
        // that all is well.)
        let ended = if args.contains(&"--help") { 0 } else { 141 };
        assert_eq!(out.status.code(), Some(ended), "{args:?}: {said}");
        // With `2>&1` as well.
        assert_eq!(run(gone().into()).status.code(), Some(ended), "{args:?}");
    }
    // An error that nobody reads is one all the same.
    let failed = Command::new(env!("CARGO_BIN_EXE_wanderlan"))
        .arg("--socket")
        .arg(&socket)
        .arg("probe")
        .stderr(gone())
        .status()
        .unwrap();
    assert_eq!(failed.code(), Some(1));
    let _ = std::fs::remove_dir_all(socket.parent().unwrap());
}

/// Why the daemon refuses something is said once, also that it cannot be
/// reached.
#[test]
fn an_error_is_said_once() {
    let socket = daemon("once");
    let said = |socket: &Path| {
        let out = wanderlan(socket, &["probe"]);
        assert_eq!(out.status.code(), Some(1));
        String::from_utf8(out.stderr).unwrap()
    };
    let refused = said(&socket);
    assert!(refused.starts_with("wanderlan: "), "{refused}");
    assert_eq!(refused.matches(FINE).count(), 1, "{refused}");
    // A socket nobody listens on.
    let nobody = socket.with_file_name("nobody.sock");
    drop(UnixListener::bind(&nobody).unwrap());
    let refused = said(&nobody);
    let (_, why) = refused.split_once(": cannot connect to ").unwrap();
    assert_eq!(why.matches("(os error").count(), 1, "{refused}");
    let _ = std::fs::remove_dir_all(socket.parent().unwrap());
}
