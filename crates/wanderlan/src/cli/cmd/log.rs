//! `wanderlan log`: the event log, also followed across restarts of the
//! daemon.

use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use anyhow::Result;
use wanderlan_core::api::{Event, Level, Request};
use wanderlan_core::times;

use crate::cli::chosen_network;
use crate::client::{Client, ClientError};

/// `json`: each event as a JSON object on a line of its own ([`Event`]).
pub(crate) async fn log(socket: &Path, follow: bool, json: bool) -> Result<ExitCode> {
    let network = chosen_network();
    let (client, mut events) = Client::connect(socket).await?;
    let client = client.for_network(network.clone());
    let history: Vec<Event> = client.call(Request::Subscribe).await?;
    // Kept, though not called again: the events end with the connection.
    let mut _client = client;
    let mut seen = Seen::default();
    for e in &history {
        print_event(e, json);
        seen.note(e);
    }
    if !follow {
        return Ok(ExitCode::SUCCESS);
    }
    loop {
        while let Some(e) = events.recv().await {
            print_event(&e, json);
            seen.note(&e);
        }
        // The daemon restarted or stopped: wait for it, as `journalctl -f`
        // does; Ctrl-C ends it.
        eprintln!("The connection to the daemon was closed; waiting for it …");
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let again = async {
                let (client, events) = Client::connect(socket).await?;
                let client = client.for_network(network.clone());
                let history: Vec<Event> = client.call(Request::Subscribe).await?;
                Ok::<_, ClientError>((client, events, history))
            };
            match again.await {
                Ok((new_client, new_events, history)) => {
                    // What it remembers from before is printed already.
                    for e in history.iter().filter(|e| seen.is_new(e)) {
                        print_event(e, json);
                    }
                    (_client, events) = (new_client, new_events);
                    eprintln!("Connected again.");
                    break;
                }
                // No permission, or the network is gone: waiting does not
                // help.
                Err(e @ (ClientError::PermissionDenied { .. } | ClientError::Api(_))) => {
                    return Err(e.into());
                }
                Err(_) => {}
            }
        }
    }
}

/// The events `wanderlan log -f` printed, so that the history of a daemon
/// it connects to again prints only what is new. Events have no sequence
/// number: those of the last millisecond are told apart by what they say.
#[derive(Debug, Default)]
struct Seen {
    last_ms: u64,
    at_last: Vec<(Level, Option<String>, String)>,
}

impl Seen {
    /// Notes `e` as printed.
    fn note(&mut self, e: &Event) {
        if e.time_ms > self.last_ms {
            self.last_ms = e.time_ms;
            self.at_last.clear();
        }
        if e.time_ms == self.last_ms {
            self.at_last
                .push((e.level, e.peer.clone(), e.message.clone()));
        }
    }

    /// True if `e` was not printed yet; it is noted as printed then.
    fn is_new(&mut self, e: &Event) -> bool {
        let new = e.time_ms > self.last_ms
            || (e.time_ms == self.last_ms
                && !self
                    .at_last
                    .iter()
                    .any(|(l, p, m)| *l == e.level && *p == e.peer && *m == e.message));
        if new {
            self.note(e);
        }
        new
    }
}

fn print_event(e: &Event, json: bool) {
    if json {
        println!("{}", serde_json::to_string(e).unwrap_or_default());
        return;
    }
    let level = match e.level {
        Level::Info => "info",
        Level::Warn => "warn",
        Level::Error => "error",
    };
    let time = std::time::UNIX_EPOCH + Duration::from_millis(e.time_ms);
    let stamp = times::format_rfc3339_seconds(time);
    match &e.peer {
        Some(peer) => println!("{stamp} {level:<5} [{peer}] {}", e.message),
        None => println!("{stamp} {level:<5} {}", e.message),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// After a reconnect, the history prints only what was not printed:
    /// later events, and those of the last millisecond not seen yet.
    #[test]
    fn the_history_after_a_reconnect_prints_only_the_new_events() {
        let event = |time_ms, message: &str| Event {
            time_ms,
            level: Level::Info,
            peer: Some("hq".into()),
            message: message.into(),
        };
        let mut seen = Seen::default();
        for e in [event(5, "a"), event(7, "b"), event(7, "c")] {
            seen.note(&e);
        }
        let history = [
            event(5, "a"),
            event(7, "b"),
            event(7, "c"),
            event(7, "d"),
            event(9, "e"),
        ];
        let new: Vec<&str> = history
            .iter()
            .filter(|e| seen.is_new(e))
            .map(|e| e.message.as_str())
            .collect();
        assert_eq!(new, ["d", "e"]);
        assert!(!seen.is_new(&event(9, "e")));
    }
}
