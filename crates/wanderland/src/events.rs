//! Event log: every noteworthy event is logged with tracing and kept in a
//! ring buffer that the TUI can subscribe to.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use tokio::sync::broadcast;
use tracing::{error, info, warn};
use wanderlan_core::api::{Event, Level};
use wanderlan_core::text;

use crate::logging::log_change;

/// Number of events kept for new subscribers.
const CAPACITY: usize = 1000;

/// The event log.
#[derive(Debug)]
pub struct EventLog {
    history: Mutex<VecDeque<Event>>,
    tx: broadcast::Sender<Event>,
}

impl EventLog {
    /// Creates an empty log.
    pub fn new() -> Arc<Self> {
        let (tx, _) = broadcast::channel(256);
        Arc::new(Self {
            history: Mutex::new(VecDeque::with_capacity(CAPACITY)),
            tx,
        })
    }

    /// Records an event: one line, with nothing in it that a terminal acts
    /// on (many quote what another site sent), of [`text::EVENT_CHARS`] at
    /// most.
    pub fn emit(&self, level: Level, peer: Option<&str>, message: impl Into<String>) {
        let message = text::cut(&text::line(&message.into()), text::EVENT_CHARS);
        match level {
            Level::Info => info!("{message}"),
            Level::Warn => warn!("{message}"),
            Level::Error => error!("{message}"),
        }
        self.keep(level, peer, message);
    }

    /// Informational event, cleaned as [`Self::emit`] does: a change to the
    /// box ([`log_change`]).
    pub fn change(&self, message: impl Into<String>) {
        let message = text::cut(&text::line(&message.into()), text::EVENT_CHARS);
        log_change!("{message}");
        self.keep(Level::Info, None, message);
    }

    /// Keeps an event, for the subscribers and the history.
    fn keep(&self, level: Level, peer: Option<&str>, message: String) {
        let time_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let event = Event {
            time_ms,
            level,
            peer: peer.map(|p| text::cut(&text::line(p), text::EVENT_CHARS)),
            message,
        };
        // Sent while the history is locked: a subscriber gets an event either
        // in the history or from the channel, never both.
        let mut history = self.history.lock();
        if let Ok(h) = &mut history {
            if h.len() == CAPACITY {
                h.pop_front();
            }
            h.push_back(event.clone());
        }
        let _ = self.tx.send(event);
        drop(history);
    }

    /// Informational event.
    pub fn info(&self, message: impl Into<String>) {
        self.emit(Level::Info, None, message);
    }

    /// Warning.
    pub fn warn(&self, message: impl Into<String>) {
        self.emit(Level::Warn, None, message);
    }

    /// Error.
    pub fn error(&self, message: impl Into<String>) {
        self.emit(Level::Error, None, message);
    }

    /// The history and a receiver for new events, without gaps in between.
    pub fn subscribe(&self) -> (Vec<Event>, broadcast::Receiver<Event>) {
        let guard = self.history.lock();
        let rx = self.tx.subscribe();
        let history = guard
            .map(|h| h.iter().cloned().collect())
            .unwrap_or_default();
        (history, rx)
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use tracing_subscriber::fmt::MakeWriter;

    use super::*;

    /// What a logger writes, kept.
    #[derive(Clone, Default)]
    struct Kept(Arc<Mutex<Vec<u8>>>);

    impl io::Write for Kept {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl MakeWriter<'_> for Kept {
        type Writer = Self;

        fn make_writer(&self) -> Self {
            self.clone()
        }
    }

    /// What another site sent goes into an event of 2048 characters at
    /// most (the log of the system too): a longer one is cut at a
    /// character, with "…" at the end.
    #[test]
    fn a_long_event_is_cut() {
        let log = EventLog::new();
        log.warn(format!("refused: {}", "\u{fc}".repeat(5000)));
        let (history, _) = log.subscribe();
        let message = &history[0].message;
        assert_eq!(message.chars().count(), 2048);
        assert!(message.starts_with("refused: \u{fc}"), "{message}");
        assert!(message.ends_with("\u{fc}\u{2026}"), "{message}");
    }

    /// The tests of the repository count the lines of the log that end so
    /// (`changes_since` in tests/integration/lib.sh).
    #[test]
    fn only_the_line_of_a_change_has_the_mark() {
        let kept = Kept::default();
        let logger = || {
            tracing::Dispatch::new(
                tracing_subscriber::fmt()
                    .with_ansi(false)
                    .with_target(false)
                    .with_writer(kept.clone())
                    .finish(),
            )
        };
        // Two, one of them without use: while there is a single one, tracing
        // turns off for all threads what a thread without it (that of
        // another test) is the first to log.
        let (logger, _unused) = (logger(), logger());
        let events = EventLog::new();
        tracing::dispatcher::with_default(&logger, || {
            events.change("Creating bridge br0");
            events.info("Loaded configuration");
            log_change!("Cleanup: {}", "Deleting interface br0");
        });
        let log = String::from_utf8(kept.0.lock().unwrap().clone()).unwrap();
        let lines: Vec<&str> = log.lines().collect();
        assert_eq!(lines.len(), 3, "{log}");
        assert!(
            lines[0].ends_with(" INFO Creating bridge br0 change=true"),
            "{log}"
        );
        assert!(lines[1].ends_with(" INFO Loaded configuration"), "{log}");
        assert!(
            lines[2].ends_with(" INFO Cleanup: Deleting interface br0 change=true"),
            "{log}"
        );
        // Who reads the events sees the text alone.
        let (history, _) = events.subscribe();
        let texts: Vec<&str> = history.iter().map(|e| e.message.as_str()).collect();
        assert_eq!(texts, ["Creating bridge br0", "Loaded configuration"]);
        assert!(history.iter().all(|e| e.level == Level::Info));
    }

    /// The reason of a refused change quotes what the other site sent: it
    /// goes to the terminal of `wanderlan log` and into the journal.
    #[test]
    fn an_event_is_one_line_with_nothing_for_the_terminal_in_it() {
        let log = EventLog::new();
        let (_, mut live) = log.subscribe();
        let name = "x\u{1b}[2J\u{9b}m\nü";
        let why = wanderlan_core::config::site_name_error(name).unwrap();
        assert!(why.contains('\u{1b}'), "{why:?}");
        log.emit(
            Level::Warn,
            Some("l\u{7}ab"),
            format!("Not taking over the changes of client \"lab\": {why}"),
        );
        let kept = log.subscribe().0.pop().unwrap();
        assert_eq!(live.try_recv().unwrap(), kept);
        assert_eq!(kept.peer.as_deref(), Some("l?ab"));
        assert!(
            kept.message.contains("site name \"x?[2J?m ü\" may only"),
            "{:?}",
            kept.message
        );
        // What is fine stays as it is.
        log.info("Größe → ≥ 5 µs");
        assert_eq!(log.subscribe().0[1].message, "Größe → ≥ 5 µs");
        // Nor has a change, which names the site of a tunnel.
        log.change("Creating a tunnel to site \"x\u{1b}[2J\n\"");
        assert_eq!(
            log.subscribe().0[2].message,
            "Creating a tunnel to site \"x?[2J \""
        );
    }
}
