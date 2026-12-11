//! The resequencing of striped lanes, an experiment
//! ([`reseq::RESEQ_ENV`], off unless set; read at the start, `main`): the
//! daemon puts the device of the hold in place ([`hold_dev::ensure`], the
//! one of the hold of the ACKs, [`win::HOLD_DEVICE`]) and gives it to the
//! programs of the lanes ([`reseq::set_hold`]); where it cannot (no
//! `bpf_skb_set_tstamp`, a kernel before [`win::HOLD_KERNEL_MIN`], no ifb)
//! the programs only clear the stamps the other box sends, so that its
//! packets still arrive. A watch looks at the device every [`CHECK_EVERY`]
//! (put back where it went, the programs follow with the reconcile it asks
//! for) and logs the counters of each tunnel every [`LOG_EVERY`]. At a
//! clean stop the device goes where this run made it (and no hold of the
//! ACKs uses it); `wanderland --cleanup` removes it in any case.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::task::JoinHandle;
use tracing::{error, info, warn};
use wanderlan_core::sys::hold_dev;
use wanderlan_core::sys::lanes::reseq::{self, ReseqStat};
use wanderlan_core::sys::netlink::Netlink;
use wanderlan_core::sys::{NetOps as _, caps, win};

use crate::host::Host;

/// How often the watch looks at the device of the hold.
pub const CHECK_EVERY: Duration = Duration::from_secs(5);
/// How often it logs the counters (in checks).
const LOG_EVERY: u32 = 2;

/// The resequencing of a run, shared by its watch and its stop.
#[derive(Debug, Clone)]
pub struct Reseq {
    state: Arc<Mutex<State>>,
}

#[derive(Debug, Default)]
struct State {
    /// The device of the hold: its index, this run made it; `None`: only
    /// cleared (for the run).
    device: Option<(u32, bool)>,
    /// Why the device is not there meanwhile (logged once).
    off: Option<String>,
    /// The counters of each tunnel at the last line.
    logged: BTreeMap<(u32, Ipv4Addr), ReseqStat>,
}

impl Reseq {
    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// At the start of the daemon (before the networks make their programs),
/// where [`reseq::RESEQ_ENV`] turned it on: the device of the hold in place
/// and given to the programs, or an error in the log and the stamps only
/// cleared.
pub async fn start(net: &Netlink) -> Option<Reseq> {
    let delay = reseq::delay_ms();
    if delay == 0 {
        return None;
    }
    let env = reseq::RESEQ_ENV;
    let only_cleared = |why: &str| {
        error!(
            "{env}={delay}: {why}; the stamps of the other box are only cleared, nothing is held (its striped flows arrive out of order)"
        );
        Some(Reseq {
            state: Arc::new(Mutex::new(State::default())),
        })
    };
    if !matches!(caps::tstamp_decided(), Some(caps::Tstamp::Helper)) {
        return only_cleared(
            "the programs do not set departure times with the helper (bpf_skb_set_tstamp) on this box",
        );
    }
    if let Err(e) = win::hold_kernel(crate::offload::kernel()) {
        return only_cleared(&e);
    }
    let device = match hold_dev::ensure(net, 0).await {
        Ok(device) => device,
        Err(e) => return only_cleared(&e),
    };
    reseq::set_hold(Some(device.index));
    warn!(
        "{env}={delay}: an experiment: the large packets of striped flows carry the time they leave, and those that come are held until {delay} ms after the earliest they could have come, through {} (index {}{})",
        win::HOLD_DEVICE,
        device.index,
        if device.made { ", made now" } else { "" }
    );
    Some(Reseq {
        state: Arc::new(Mutex::new(State {
            device: Some((device.index, device.made)),
            ..State::default()
        })),
    })
}

/// The watch of the device of the hold and the log of the counters (it
/// never ends).
pub fn spawn(net: Netlink, host: Arc<Host>, r: Reseq) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(CHECK_EVERY);
        tick.tick().await;
        let mut n = 0u32;
        loop {
            tick.tick().await;
            let device = r.lock().device;
            if let Some((index, _)) = device {
                let found = hold_dev::ensure(&net, index).await;
                if check(&r, found) {
                    host.links_changed();
                }
            }
            n += 1;
            if n.is_multiple_of(LOG_EVERY) {
                log(&net, &r).await;
            }
        }
    })
}

/// What the watch makes of `found` (what [`hold_dev::ensure`] did): true
/// where the hold changed for the programs.
fn check(r: &Reseq, found: Result<hold_dev::HoldDevice, String>) -> bool {
    let before = reseq::state().and_then(|s| s.hold);
    let mut s = r.lock();
    let now = match found {
        Ok(device) => {
            if device.made {
                warn!(
                    change = true,
                    "Lane resequencing: {} was gone, it is made anew (index {})",
                    win::HOLD_DEVICE,
                    device.index
                );
            }
            let made = device.made || s.device.is_some_and(|(_, m)| m);
            s.device = Some((device.index, made));
            if s.off.take().is_some() {
                info!(
                    "Lane resequencing: {} is in place again (index {})",
                    win::HOLD_DEVICE,
                    device.index
                );
            }
            Some(device.index)
        }
        Err(e) => {
            if s.off.is_none() {
                error!("Lane resequencing: {e}; the stamps are only cleared until it is back");
                s.off = Some(e);
            }
            None
        }
    };
    reseq::set_hold(now);
    before != now
}

/// A line per tunnel whose counters moved since the last one (info): the
/// stamped packets, those held (mean wait; the longest so far), late, only
/// cleared, the lags behind the fastest lane (mean; the largest so far).
#[allow(clippy::cast_precision_loss)]
async fn log(net: &Netlink, r: &Reseq) {
    let maps = match reseq::kernel_maps() {
        Ok(maps) => maps,
        Err(_) => return,
    };
    let stats = match maps.stats() {
        Ok(stats) => stats,
        Err(e) => {
            warn!("Lane resequencing: {e}");
            return;
        }
    };
    let names: BTreeMap<u32, String> = net
        .links()
        .await
        .map(|links| links.into_iter().map(|l| (l.index, l.name)).collect())
        .unwrap_or_default();
    let ms = |ticks: u64| ticks as f64 * 1.024e-3;
    let mut s = r.lock();
    for (key, st) in stats {
        let before = s.logged.insert(key, st).unwrap_or_default();
        let d = |f: fn(&ReseqStat) -> u64| f(&st).wrapping_sub(f(&before));
        let seen = d(|s| s.seen);
        if seen == 0 {
            continue;
        }
        let held = d(|s| s.held);
        let came = held + d(|s| s.late);
        let mean = |sum: u64, n: u64| if n == 0 { 0.0 } else { ms(sum) / n as f64 };
        let (base, peer) = key;
        let device = names.get(&base).map_or("?", String::as_str);
        info!(
            "Lane resequencing {device} {peer}: {seen} stamped packets since the last line, {held} held (mean {:.2} ms, longest so far {:.2} ms), {} late, {} only cleared; behind the fastest lane by {:.2} ms on average (most so far {:.2} ms)",
            mean(d(|s| s.hold_ticks), held),
            ms(st.hold_max),
            d(|s| s.late),
            d(|s| s.cleared),
            mean(d(|s| s.lag_ticks), came),
            ms(st.lag_max),
        );
    }
}

/// At a clean stop, after the teardown (no program redirects to it any
/// more): the device of the hold goes where this run made it, unless the
/// hold of the ACKs still has it (its own stop removes it then).
pub async fn stop(net: &Netlink, r: &Reseq) {
    reseq::set_hold(None);
    let Some((index, true)) = r.lock().device else {
        return;
    };
    if win::hold_acks().is_some() {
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
        warn!("Lane resequencing: {e}");
    }
}
