//! The detour of the frames the split cannot cut as they are
//! ([`detour`]): the daemon puts its devices in place at its start
//! ([`detour::ensure`]) and turns it on for the programs of the tunnels
//! that split ([`detour::set`]). A watch looks at the devices every
//! [`CHECK_EVERY`]: it puts them back where they went (and the program of
//! their other end) and turns the detour off while it cannot (the programs
//! follow with the reconcile it asks for); without it such frames leave
//! unsplit, as before. At a clean stop the devices go, after the teardown;
//! `wanderland --cleanup` (after every end of the service, a crash too)
//! removes them in any case ([`detour::remove`]).

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::task::JoinHandle;
use tracing::{error, info, warn};
use wanderlan_core::sys::detour;
use wanderlan_core::sys::netlink::Netlink;

use crate::host::Host;

/// How often the watch looks at the devices.
pub const CHECK_EVERY: Duration = Duration::from_secs(5);

/// The detour of a run, shared by its watch and its stop.
#[derive(Debug, Clone, Default)]
pub struct Detour {
    state: Arc<Mutex<State>>,
}

#[derive(Debug, Default)]
struct State {
    /// Why the detour is off meanwhile (logged once).
    off: Option<String>,
}

impl Detour {
    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// At the start of the daemon (before the networks make their programs):
/// the devices of the detour in place, the detour on; else an error in the
/// log, the watch tries again.
pub async fn start(net: &Netlink) -> Detour {
    let d = Detour::default();
    let found = detour::ensure(net).await;
    check(&d, found);
    if let Some(on) = detour::current() {
        info!(
            "The detour of the split through {} (index {}) and {} (index {})",
            detour::SEND_DEVICE,
            on.to,
            detour::BACK_DEVICE,
            on.back
        );
    }
    d
}

/// The watch of the devices (it never ends).
pub fn spawn(net: Netlink, host: Arc<Host>, d: Detour) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(CHECK_EVERY);
        tick.tick().await;
        loop {
            tick.tick().await;
            let found = detour::ensure(&net).await;
            if check(&d, found) {
                host.links_changed();
            }
        }
    })
}

/// What the start and the watch make of `found` (what [`detour::ensure`]
/// did): true where the detour changed for the programs (on or off, other
/// devices).
fn check(d: &Detour, found: Result<detour::DetourDevices, String>) -> bool {
    let mut s = d.lock();
    let before = detour::current();
    let devices = match found {
        Ok(devices) => devices,
        Err(e) => {
            if s.off.is_none() {
                error!(
                    "The detour of the frames the split cannot cut as they are: {e}; such frames leave unsplit until it is in place"
                );
                s.off = Some(e);
            }
            detour::set(None);
            return before.is_some();
        }
    };
    if devices.made && (before.is_some() || s.off.is_some()) {
        warn!(
            change = true,
            "The detour of the split: {} was gone, it is made anew",
            detour::SEND_DEVICE
        );
    }
    if s.off.take().is_some() {
        info!(
            "The detour of the split: {} is in place again",
            detour::SEND_DEVICE
        );
    }
    let now = Some(devices.detour);
    detour::set(now);
    before != now
}

/// At a clean stop, after the teardown (no program redirects to them any
/// more): the devices go.
pub async fn stop(net: &Netlink) {
    detour::set(None);
    if let Err(e) = detour::remove(net).await {
        warn!("The detour of the split: {e}");
    }
}
