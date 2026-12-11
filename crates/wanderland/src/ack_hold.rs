//! The hold of the ACKs, an experiment ([`win::HOLD_ENV`], off unless set):
//! the daemon decides at its start whether it runs, puts its device in
//! place ([`hold_dev::ensure`], [`win::HOLD_DEVICE`]) and turns it on for
//! the programs of the tunnels ([`win::set_hold`]). A watch looks at the
//! device every [`CHECK_EVERY`]: it puts it back where it went (made anew
//! with its index, set up, its fq back) and turns the hold off while it
//! cannot (the programs follow with the reconcile it asks for). Frames the
//! device drops (an ifb drops what a redirect did not mark; the box itself
//! sends nothing out of it, its IPv6 is off) are in the log once. At a
//! clean stop the device goes where this run made it; `wanderland
//! --cleanup` (after every end of the service, a crash too) removes an ifb
//! of its name in any case ([`hold_dev::remove`]).

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::task::JoinHandle;
use tracing::{error, info, warn};
use wanderlan_core::sys::hold_dev::{self, HoldDevice};
use wanderlan_core::sys::hook::AckHold;
use wanderlan_core::sys::netlink::Netlink;
use wanderlan_core::sys::{NetOps as _, caps, win};

use crate::host::Host;

/// How often the watch looks at the device of the hold.
pub const CHECK_EVERY: Duration = Duration::from_secs(5);

/// The hold of a run, shared by its watch and its stop.
#[derive(Debug, Clone)]
pub struct Hold {
    /// The target and the window (ns).
    target_ns: u32,
    window_ns: u64,
    state: Arc<Mutex<State>>,
}

#[derive(Debug)]
struct State {
    /// The index of the device (the one the programs redirect to while
    /// the hold is on).
    index: u32,
    /// This run made the device (at its start or since).
    made: bool,
    /// Its `rx_dropped` as last read.
    dropped: u64,
    /// Why the hold is off meanwhile (logged once).
    off: Option<String>,
    /// The log told of frames the device dropped.
    told_drops: bool,
}

impl Hold {
    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The hold for the programs through device `index`.
    fn on(&self, index: u32) -> AckHold {
        AckHold {
            ifindex: index,
            target_ns: self.target_ns,
            window_ns: self.window_ns,
        }
    }
}

/// At the start of the daemon (before the networks make their programs):
/// the hold where [`win::HOLD_ENV`] asks for it, the programs set departure
/// times with the helper (`bpf_skb_set_tstamp`, whose clock the redirect
/// keeps), the kernel is [`win::HOLD_KERNEL_MIN`] or later and its device
/// is in place; else an error in the log and no ACK is held. Unset:
/// nothing.
pub async fn start(net: &Netlink) -> Option<Hold> {
    let value = std::env::var_os(win::HOLD_ENV)?;
    let env = win::HOLD_ENV;
    let value = value.to_string_lossy();
    let (target_ms, window_ms, device) = match win::parse_hold(&value) {
        Ok(hold) => hold,
        Err(e) => {
            error!("{env}={value}: {e}; no ACKs are held");
            return None;
        }
    };
    if let Some(device) = device {
        warn!(
            "{env}={value}: the device {device} is not taken any more, the daemon makes its own ({})",
            win::HOLD_DEVICE
        );
    }
    if !matches!(caps::tstamp_decided(), Some(caps::Tstamp::Helper)) {
        error!(
            "{env}={value}: the programs do not set departure times with the helper (bpf_skb_set_tstamp) on this box; no ACKs are held"
        );
        return None;
    }
    if let Err(e) = win::hold_kernel(crate::offload::kernel()) {
        error!("{env}={value}: {e}; no ACKs are held");
        return None;
    }
    let device = match hold_dev::ensure(net, 0).await {
        Ok(device) => device,
        Err(e) => {
            error!("{env}={value}: {e}; no ACKs are held");
            return None;
        }
    };
    let hold = Hold {
        target_ns: target_ms * 1_000_000,
        window_ns: window_ms * 1_000_000,
        state: Arc::new(Mutex::new(State {
            index: device.index,
            made: device.made,
            dropped: device.rx_dropped,
            off: None,
            told_drops: false,
        })),
    };
    win::set_hold(Some(hold.on(device.index)));
    warn!(
        "{env}: an experiment: the ACKs of the TCP connections out of the tunnels are held to a round trip of {target_ms} ms for the first {window_ms} ms of each, through {} (index {}{})",
        win::HOLD_DEVICE,
        device.index,
        if device.made { ", made now" } else { "" }
    );
    Some(hold)
}

/// The watch of the device of the hold (it never ends).
pub fn spawn(net: Netlink, host: Arc<Host>, hold: Hold) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(CHECK_EVERY);
        tick.tick().await;
        loop {
            tick.tick().await;
            let index = hold.lock().index;
            let found = hold_dev::ensure(&net, index).await;
            if check(&hold, found) {
                host.links_changed();
            }
        }
    })
}

/// What the watch makes of `found` (what [`hold_dev::ensure`] did): true
/// where the hold changed for the programs (on or off, another device).
fn check(hold: &Hold, found: Result<HoldDevice, String>) -> bool {
    let mut s = hold.lock();
    let before = win::hold_acks();
    let device = match found {
        Ok(device) => device,
        Err(e) => {
            if s.off.is_none() {
                error!("The hold of the ACKs: {e}; no ACKs are held until it is back");
                s.off = Some(e);
            }
            win::set_hold(None);
            return before.is_some();
        }
    };
    if device.made {
        warn!(
            change = true,
            "The hold of the ACKs: {} was gone, it is made anew (index {})",
            win::HOLD_DEVICE,
            device.index
        );
        s.made = true;
        s.dropped = device.rx_dropped;
    }
    // Frames it dropped: those an ifb takes for not redirected (a kernel
    // that does not mark a redirect from the incoming side: every held ACK
    // is lost), or something sent out of it.
    let dropped = device.rx_dropped.saturating_sub(s.dropped);
    s.dropped = device.rx_dropped;
    if dropped > 0 && device.index == s.index && !s.told_drops {
        s.told_drops = true;
        warn!(
            "The hold of the ACKs: {} dropped {dropped} frames (frames sent out of it, or held ones this kernel did not mark redirected: then their connections wait for their timeouts)",
            win::HOLD_DEVICE
        );
    }
    s.index = device.index;
    if s.off.take().is_some() {
        info!(
            "The hold of the ACKs: {} is in place again (index {})",
            win::HOLD_DEVICE,
            device.index
        );
    }
    let now = Some(hold.on(device.index));
    win::set_hold(now);
    before != now
}

/// At a clean stop, after the teardown (no program redirects to it any
/// more): the device of the hold goes where this run made it.
pub async fn stop(net: &Netlink, hold: &Hold) {
    win::set_hold(None);
    let (index, made) = {
        let s = hold.lock();
        (s.index, s.made)
    };
    if !made {
        return;
    }
    let ours = net.links().await.is_ok_and(|links| {
        links.iter().any(|l| {
            l.index == index
                && l.name == win::HOLD_DEVICE
                && l.kind == wanderlan_core::sys::LinkKind::Other("ifb".into())
        })
    });
    if ours && let Err(e) = net.delete_link(index).await {
        warn!("The hold of the ACKs: {e}");
    }
}
