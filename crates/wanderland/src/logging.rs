//! Logging to journald (under systemd) or stderr.

use tracing_subscriber::filter::{LevelFilter, Targets};
use tracing_subscriber::layer::SubscriberExt as _;
use tracing_subscriber::util::SubscriberInitExt as _;

/// `info!` for a change to the box: an interface, an address, a route, a
/// rule, a program, a setting of the kernel. Its line has the mark
/// `change=true`: a field, which the journal keeps beside the text
/// (`journalctl -u wanderland F_CHANGE=true`) and stderr has at the end of
/// the line. By it the tests see whether the daemon changes anything.
macro_rules! log_change {
    ($($arg:tt)+) => { tracing::info!(change = true, $($arg)+) };
}
pub(crate) use log_change;

/// Sets up logging. Uses journald when started by systemd (JOURNAL_STREAM is
/// set) and falls back to stderr otherwise. `RUST_LOG` overrides the level.
pub fn init() {
    let level = std::env::var("RUST_LOG").ok();
    let registry = tracing_subscriber::registry().with(filter(level.as_deref()));
    if std::env::var_os("JOURNAL_STREAM").is_some()
        && let Ok(journald) = tracing_journald::layer()
    {
        registry
            .with(journald.with_syslog_identifier("wanderland".into()))
            .init();
        return;
    }
    registry
        .with(tracing_subscriber::fmt::layer().with_target(false))
        .init();
}

/// What is logged: a level for all, and levels for modules, as `RUST_LOG`
/// has them (`info,wanderland::relay=debug`); `info` where it says nothing
/// or cannot be read.
fn filter(text: Option<&str>) -> Targets {
    let info = || Targets::new().with_default(LevelFilter::INFO);
    let Some(text) = text else { return info() };
    // (Without its empty parts: to Targets one is the level `error`.)
    let parts: Vec<&str> = text.split(',').filter(|p| !p.trim().is_empty()).collect();
    parts.join(",").parse().unwrap_or_else(|_| info())
}

#[cfg(test)]
mod tests {
    use tracing::Level;

    use super::*;

    #[test]
    fn rust_log_sets_the_level_for_all_and_for_modules() {
        // The most each of them logs: a module of the daemon, its relay, and
        // a crate it uses.
        let most = |text: Option<&str>| {
            let filter = filter(text);
            ["wanderland::daemon", "wanderland::relay::split", "netlink"].map(|module| {
                [
                    Level::TRACE,
                    Level::DEBUG,
                    Level::INFO,
                    Level::WARN,
                    Level::ERROR,
                ]
                .into_iter()
                .find(|level| filter.would_enable(module, level))
            })
        };
        let [info, debug, warn] = [Level::INFO, Level::DEBUG, Level::WARN].map(Some);
        let error = Some(Level::ERROR);
        for (text, expected) in [
            (None, [info; 3]),
            (Some("info,wanderland::relay=debug"), [info, debug, info]),
            (Some("wanderland::relay=debug,info,"), [info, debug, info]),
            (Some("wanderland=debug"), [debug, debug, None]),
            (Some("WARN"), [warn; 3]),
            (Some("off"), [None; 3]),
            (Some(""), [error; 3]),
            // (Not to be read: the level without it.)
            (Some("info,wanderland::relay=loud"), [info; 3]),
        ] {
            assert_eq!(most(text), expected, "{text:?}");
        }
    }
}
