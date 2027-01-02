//! `wanderland`, the wanderlan daemon.
//!
//! It reads `/etc/wanderlan/{network,local}.toml`, derives the desired layer-2
//! setup of this site (bridge, VXLAN tunnels, VLANs) and keeps the system in
//! that state. On SIGTERM/SIGINT it removes everything it created;
//! `wanderland --cleanup` (systemd runs it after every end of the service
//! and before every start) removes whatever a crashed or killed daemon left.

mod ack_hold;
mod api_server;
mod args;
mod boxif;
mod bundle;
mod congestion;
mod daemon;
mod detour;
mod devices;
mod direct;
mod events;
mod fdb_guard;
mod files;
mod firewall;
mod former;
mod fwcheck;
mod guard;
mod history;
mod host;
mod hurry;
mod invites;
mod keepalive;
mod lanes;
mod link_watch;
mod logging;
mod net;
mod offload;
mod pacer;
mod perf;
mod probe;
mod public;
mod random;
mod rate;
mod rawframe;
mod reasm;
mod relay;
mod reseq;
mod reserved;
mod revisions;
mod roots;
mod secure;
mod sendlimit;
mod shaping;
mod shared_switch;
mod sockdiag;
mod sockopt;
mod speedtest;
mod stats;
mod storm;
mod sync_net;
mod table;
mod trunk_check;
mod tuning;
mod upnp;
mod wg_watch;

use std::fs::File;
use std::io::IsTerminal as _;
use std::path::Path;
use std::process::ExitCode;

use clap::Parser;
use wanderlan_core::kernel;
use wanderlan_core::sys::{bpf, caps, tcx};

use args::Args;

/// Printed when the daemon is started from a shell, usually by mistake.
const TERMINAL_HINT: &str = "\
wanderland is the wanderlan daemon. It runs as the systemd service `wanderland`
(see `systemctl status wanderland`); it is not meant to be started by hand.

The user interface is `wanderlan` (without d).

To run a daemon in this terminal anyway (for debugging, with the service
stopped), use `wanderland --foreground`.";

/// The exit code on a kernel too old for wanderlan: the unit does not start
/// the daemon again then (`RestartPreventExitStatus`), another start would
/// end the same until the box boots another kernel.
const KERNEL_TOO_OLD: u8 = 78;

fn main() -> ExitCode {
    let args = Args::parse();
    // (No lock: the daemon may start, and ends the pause itself.)
    if args.end_pause {
        logging::init();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build();
        return match runtime.map(|r| r.block_on(wanderlan_core::sys::pause::end())) {
            Ok(Ok(())) => ExitCode::SUCCESS,
            Ok(Err(e)) => {
                tracing::error!("{e}");
                ExitCode::FAILURE
            }
            Err(e) => {
                tracing::error!("Cannot start the async runtime: {e}");
                ExitCode::FAILURE
            }
        };
    }
    let under_systemd = std::env::var_os("INVOCATION_ID").is_some();
    if !args.foreground && !args.cleanup && !under_systemd && std::io::stdin().is_terminal() {
        eprintln!("{TERMINAL_HINT}");
        return ExitCode::from(2);
    }
    // No program the daemon starts gets more than it has (as under the
    // unit's NoNewPrivileges, also without it): before any other thread.
    if let Err(e) = caps::no_new_privs() {
        eprintln!("wanderland: {e}");
        return ExitCode::FAILURE;
    }
    // First of all: on a kernel too old nothing of the box is touched. (The
    // cleanup runs on any.)
    if !args.cleanup
        && let Some(why) = kernel::too_old()
    {
        logging::init();
        tracing::error!("wanderland does not start: {why}");
        return ExitCode::from(KERNEL_TOO_OLD);
    }
    // The network namespace of the lane relay (wanderlan_core::sys::relay_net)
    // where it may run (its switch is not 0, the box passes relay::can_try):
    // first of all, in a thread of its own, with CAP_SYS_ADMIN (the unit
    // grants it for this), which that thread and then this one drop for
    // good (it would count as CAP_PERFMON below), also where no namespace
    // is made. A daemon that cannot drop it does not run. Where it cannot
    // be made (no CAP_SYS_ADMIN, a container), the relay says why at its
    // start and does not run.
    let relay_on =
        wanderlan_core::relay::switch(std::env::var(wanderlan_core::relay::ENV).ok().as_deref())
            == Ok(true);
    if relay_on && !args.cleanup && relay::can_try().is_ok() {
        let _ = wanderlan_core::sys::relay_net::start();
    }
    if !args.cleanup
        && let Err(e) = caps::drop_caps(1 << caps::CAP_SYS_ADMIN)
    {
        eprintln!("wanderland: CAP_SYS_ADMIN not dropped: {e}");
        return ExitCode::FAILURE;
    }
    // Before any other thread (capabilities belong to a thread, and a new
    // one inherits those of the thread that makes it): CAP_PERFMON dropped
    // for good (an override of the unit may grant it), and the way the BPF
    // programs get at the frames decided (wanderlan_core::sys::caps).
    let access = if args.cleanup {
        let _ = caps::drop_perfmon();
        None
    } else {
        let force = std::env::var(caps::ACCESS_ENV).ok();
        Some(caps::start(force.as_deref(), bpf::probe, bpf::probe_direct))
    };
    logging::init();
    log_panics();
    if let Some(access) = access {
        tracing::info!("BPF programs: the frames are {}", access.summary());
    }
    // Held until the process ends: a second daemon would steal the API
    // socket and tear down the network of the running one when it stops.
    // (Errors go to stderr or the journal through the log, once.)
    let _lock = match lock(Path::new(LOCK)) {
        Ok(lock) => lock,
        Err(e) => {
            tracing::error!("{e:#}");
            return ExitCode::FAILURE;
        }
    };
    // Where the programs hang: TCX links or filters of cls_bpf
    // (wanderlan_core::sys::tcx; its probe pins in the directory of the
    // running daemon, so only once the lock is held).
    if access.is_some() {
        let force = std::env::var(tcx::TCX_ENV).ok();
        let attach = tcx::start(force.as_deref());
        tracing::info!(
            "BPF programs: on {} ({})",
            if attach.tcx {
                "TCX links"
            } else {
                "filters of cls_bpf"
            },
            attach.why
        );
        stripe_lanes();
        reseq_lanes();
        compress_switch();
        headers_switch();
        bundle_switch();
        // Before the daemon binds its ports: local users are kept from them
        // and from the tunnels from the start.
        guard::start();
    }
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            tracing::error!("Cannot start the async runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    if args.cleanup {
        return match runtime.block_on(daemon::cleanup(&args)) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                tracing::error!("{e:#}");
                ExitCode::FAILURE
            }
        };
    }
    let result = runtime.block_on(daemon::run(args));
    // Dropped, the runtime would wait for its blocking tasks (a speed test
    // that sends, say) without end, past systemd's TimeoutStopSec.
    runtime.shutdown_timeout(daemon::stop_left());
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!("{e:#}");
            ExitCode::FAILURE
        }
    }
}

/// The experiment of striping the flows over the WireGuard lanes
/// ([`wanderlan_core::sys::lanes::STRIPE_ENV`]): read once, said once
/// where it is on (or where its value is none).
fn stripe_lanes() {
    use wanderlan_core::sys::lanes::{STRIPE_ENV, start_stripe};
    let value = std::env::var(STRIPE_ENV).ok();
    let stripe = start_stripe(value.as_deref());
    if stripe > 0 {
        tracing::info!(
            "WireGuard lanes: each flow goes round the lanes of its tunnel, {stripe} packets (skbs) on each ({STRIPE_ENV}={stripe}, an experiment; the pacer runs such a tunnel as one path)"
        );
    } else if let Some(v) = value.filter(|v| !matches!(v.trim(), "" | "0")) {
        tracing::warn!(
            "{STRIPE_ENV}={v} is no number of 1 to 255; each flow stays on its WireGuard lane"
        );
    }
}

/// The switch of the compression between the WireGuard devices
/// ([`wanderlan_core::sys::compress::ENV`]): read once, said once where it
/// is off (or where its value is none).
fn compress_switch() {
    use wanderlan_core::sys::compress::{ENV, start};
    match start(std::env::var(ENV).ok().as_deref()) {
        Ok(true) => tracing::info!(
            "Compression between the WireGuard devices: off ({ENV}=0): this box compresses nothing and tells its peers it does not decode (it still decodes)"
        ),
        Ok(false) => {}
        Err(e) => tracing::warn!("{e}; the compression stays on"),
    }
    use wanderlan_core::sys::ctable;
    match ctable::start(std::env::var(ctable::ENV).ok().as_deref()) {
        Ok(true) => tracing::info!(
            "The table of the compression: off ({}=0): this box sends and keeps no entries; the compression without it stays",
            ctable::ENV
        ),
        Ok(false) => {}
        Err(e) => tracing::warn!("{e}; the table of the compression stays on"),
    }
}

/// The switch of the legs' packets without the MPTCP option
/// ([`wanderlan_core::sys::headers::ENV`]): read once, said once where it is
/// off (or where its value is none).
fn headers_switch() {
    use wanderlan_core::sys::headers::{ENV, start};
    match start(std::env::var(ENV).ok().as_deref()) {
        Ok(true) => tracing::info!(
            "Lane relay: the packets of the legs keep their MPTCP option, both ways ({ENV}=0)"
        ),
        Ok(false) => {}
        Err(e) => tracing::warn!("{e}; the packets of the legs go without the MPTCP option"),
    }
}

/// The switches of the bundling between the WireGuard devices
/// ([`wanderlan_core::sys::bundle::ENV`] and its longest wait): read once,
/// said once where one is set (or its value is none).
fn bundle_switch() {
    use wanderlan_core::sys::bundle::{ENV, HOLD_ENV, HOLD_NS, start};
    let (off, hold) = start(
        std::env::var(ENV).ok().as_deref(),
        std::env::var(HOLD_ENV).ok().as_deref(),
    );
    match off {
        Ok(true) => tracing::info!(
            "The bundling between the WireGuard devices: off ({ENV}=0): this box sends no bundles and tells its peers it takes none"
        ),
        Ok(false) => {}
        Err(e) => tracing::warn!("{e}; the bundling stays on"),
    }
    match hold {
        Ok(HOLD_NS) => {}
        Ok(0) => tracing::info!(
            "The bundling between the WireGuard devices: no rest waits for the next frame ({HOLD_ENV}=0)"
        ),
        Ok(ns) => tracing::info!(
            "The bundling between the WireGuard devices: a rest waits at most {} µs ({HOLD_ENV})",
            ns / 1000
        ),
        Err(e) => tracing::warn!("{e}; a rest waits at most {} µs", HOLD_NS / 1000),
    }
}

/// The experiment of resequencing the striped lanes
/// ([`wanderlan_core::sys::lanes::reseq::RESEQ_ENV`]): read once, said once
/// where it is on (or where its value is none).
fn reseq_lanes() {
    use wanderlan_core::sys::lanes::reseq::{DELAY_MAX_MS, RESEQ_ENV, start};
    let value = std::env::var(RESEQ_ENV).ok();
    let delay = start(value.as_deref());
    if delay > 0 {
        tracing::info!(
            "WireGuard lanes: the stamps of striped flows are sent and received, those received held up to {delay} ms ({RESEQ_ENV}={delay}, an experiment; it stamps only where the lanes stripe, and the other box needs it too)"
        );
    } else if let Some(v) = value.filter(|v| !matches!(v.trim(), "" | "0")) {
        tracing::warn!(
            "{RESEQ_ENV}={v} is no number of 1 to {DELAY_MAX_MS}; nothing is stamped or resequenced"
        );
    }
}

/// Panics go to the journal with their location before the default hook
/// prints them; systemd restarts the daemon afterwards.
fn log_panics() {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        tracing::error!("Internal error: {info}");
        previous(info);
    }));
}

/// The lock that makes sure only one daemon runs on the box (also one with
/// another `--socket`: the box, its interfaces and programs are the same).
const LOCK: &str = "/run/wanderlan/wanderland.lock";

/// Takes the lock at `path` that makes sure only one daemon runs.
fn lock(path: &Path) -> anyhow::Result<File> {
    use anyhow::Context as _;
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
    let dir = path.parent().unwrap_or_else(|| Path::new("/run"));
    std::fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    // Only root: whoever can open the lock can hold it and keep the daemon
    // from starting. Older versions left it writable by the group. (A
    // symbolic link there is refused: the mode would go to its target.)
    let file = File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .and_then(|file| {
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
            Ok(file)
        })
        .with_context(|| format!("cannot open {}", path.display()))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => anyhow::bail!(
            "wanderland is already running (usually as the systemd service `wanderland`); \
             this one stops without changing anything. The user interface is `wanderlan` (without d)."
        ),
        Err(std::fs::TryLockError::Error(e)) => {
            Err(e).with_context(|| format!("cannot lock {}", path.display()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_second_daemon_cannot_take_the_lock() {
        let dir = std::env::temp_dir().join(format!("wl-lock-{}", std::process::id()));
        let path = dir.join("wanderland.lock");
        let first = lock(&path).unwrap();
        let second = lock(&path).unwrap_err().to_string();
        assert!(second.contains("already running"), "{second}");
        drop(first);
        let again = lock(&path);
        assert!(again.is_ok(), "the lock is free again");
        drop(again);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn only_root_may_open_the_lock_even_where_it_was_open_to_the_group() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!("wl-lock-mode-{}", std::process::id()));
        let path = dir.join("wanderland.lock");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(&path, "").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o660)).unwrap();
        let held = lock(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        drop(held);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_symbolic_link_in_place_of_the_lock_is_refused() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!("wl-lock-link-{}", std::process::id()));
        let path = dir.join("wanderland.lock");
        let target = dir.join("elsewhere");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(&target, "").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();
        let e = lock(&path).unwrap_err();
        assert!(format!("{e:#}").contains("cannot open"), "{e:#}");
        let mode = std::fs::metadata(&target).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o644, "the target stays as it was");
        std::fs::remove_dir_all(dir).unwrap();
    }
}
