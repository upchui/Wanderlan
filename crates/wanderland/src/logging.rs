//! Logging to journald (under systemd) or stderr.

use tracing_subscriber::EnvFilter;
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
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let registry = tracing_subscriber::registry().with(filter);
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
