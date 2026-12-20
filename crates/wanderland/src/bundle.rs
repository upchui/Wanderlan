//! The timer of the bundling between the WireGuard devices
//! ([`bundle`]): the daemon puts its devices in place at its start
//! ([`bundle::ensure`]) and turns the bundling on for the programs of the
//! WireGuard devices ([`bundle::set`]). A watch looks at the devices every
//! [`CHECK_EVERY`]: it puts them back where they went (and their qdisc and
//! program) and turns the bundling off while it cannot (the programs follow
//! with the reconcile it asks for); without it the kernel fragments the
//! tunnel packets between the boxes, as to a peer that takes no bundles. At
//! a clean stop the devices go, after the teardown; `wanderland --cleanup`
//! (after every end of the service, a crash too) removes them in any case
//! ([`bundle::remove`]).
//!
//! The daemon also looks after the loss ([`judge`]): as a receiver it finds
//! out, per peer, where many pieces of its bundles are lost, whether more
//! frames come without them ([`bundle::Judge`]), and tells the peer so ([`bundle::LossNote`], on the
//! way of the messages of the table of the compression); as a sender it
//! bundles nothing to a peer that says so ([`heard`]).
//!
//! Nothing of it where the bundling is off here ([`bundle::ENV`]); no
//! devices where no rest waits ([`bundle::HOLD_ENV`]`=0`).

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{debug, error, info, warn};
use wanderlan_core::identity::SiteId;
use wanderlan_core::sys::bundle;
use wanderlan_core::sys::hook::BundleHold;
use wanderlan_core::sys::netlink::Netlink;

use crate::host::Host;
use crate::probe::Teller;

/// How often the watch looks at the devices.
pub const CHECK_EVERY: Duration = Duration::from_secs(5);

/// The timer of a run, for its watch.
#[derive(Debug, Default)]
pub struct Timer {
    /// Why the bundling is off meanwhile (logged once).
    off: Option<String>,
}

/// At the start of the daemon (before the networks make their programs):
/// the devices of the timer in place, the bundling on; else an error in the
/// log, the watch tries again. `None`: nothing to watch.
pub async fn start(net: &Netlink) -> Option<Timer> {
    if bundle::off() {
        return None;
    }
    let ns = bundle::hold_ns();
    if ns == 0 {
        bundle::set(Some(BundleHold { to: 0, ns }));
        return None;
    }
    let mut t = Timer::default();
    let found = bundle::ensure(net).await;
    check(&mut t, found);
    if let Some(on) = bundle::current() {
        info!(
            "The bundling between the WireGuard devices: a rest waits at most {} µs, its timer is {} (index {})",
            on.ns / 1000,
            bundle::SEND_DEVICE,
            on.to
        );
    }
    Some(t)
}

/// The watch of the devices (it never ends).
pub fn spawn(net: Netlink, host: std::sync::Arc<Host>, mut t: Timer) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(CHECK_EVERY);
        tick.tick().await;
        loop {
            tick.tick().await;
            let found = bundle::ensure(&net).await;
            if check(&mut t, found) {
                host.links_changed();
            }
        }
    })
}

/// What the start and the watch make of `found` (what [`bundle::ensure`]
/// did): true where the timer changed for the programs (on or off, another
/// device).
fn check(t: &mut Timer, found: Result<(u32, bool), String>) -> bool {
    let before = bundle::current();
    let (to, made) = match found {
        Ok(found) => found,
        Err(e) => {
            if t.off.is_none() {
                error!(
                    "The timer of the bundling between the WireGuard devices: {e}; the kernel fragments the tunnel packets until it is in place"
                );
                t.off = Some(e);
            }
            bundle::set(None);
            return before.is_some();
        }
    };
    if made && (before.is_some() || t.off.is_some()) {
        warn!(
            change = true,
            "The bundling between the WireGuard devices: {} was gone, it is made anew",
            bundle::SEND_DEVICE
        );
    }
    if t.off.take().is_some() {
        info!(
            "The bundling between the WireGuard devices: {} is in place again",
            bundle::SEND_DEVICE
        );
    }
    let now = Some(BundleHold {
        to,
        ns: bundle::hold_ns(),
    });
    bundle::set(now);
    before != now
}

/// At a clean stop, after the teardown (no program sends to them any more):
/// the devices go.
pub async fn stop(net: &Netlink) {
    bundle::set(None);
    if let Err(e) = bundle::remove(net).await {
        warn!("The timer of the bundling: {e}");
    }
}

/// The peers of a network whose bundles this box takes, by their inner
/// address there.
pub type Peers = BTreeMap<SiteId, Ipv4Addr>;

/// Judges the loss of the bundles from `peers` ([`bundle::Judge`]) and
/// tells each peer where its rests shall go on their own: at once, again
/// every [`bundle::EASE_AGAIN`] while they shall, and when that is over.
/// Ends with the channel.
pub fn judge(peers: watch::Receiver<Peers>, teller: Teller) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut judges: BTreeMap<SiteId, (bundle::Judge, Option<Instant>)> = BTreeMap::new();
        let mut tick = tokio::time::interval(bundle::JUDGE_EVERY);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        while peers.has_changed().is_ok() {
            tick.tick().await;
            let Some(maps) = bundle::made_maps() else {
                continue;
            };
            let now = peers.borrow().clone();
            judges.retain(|id, _| now.contains_key(id));
            for (id, inner) in now {
                let (judge, told) = judges.entry(id).or_default();
                let alone = judge.look(maps.arrived(inner));
                let due = match (alone, &told) {
                    (true, Some(at)) => at.elapsed() >= bundle::EASE_AGAIN,
                    (true, None) | (false, Some(_)) => true,
                    (false, None) => false,
                };
                if due && teller.tell(id, bundle::LossNote { alone }.encode()) {
                    if told.is_some() != alone {
                        debug!(
                            "The bundles from {inner}: {}",
                            if alone {
                                "many pieces are lost, it shall send the rests on their own"
                            } else {
                                "it shall bundle the rests again"
                            }
                        );
                    }
                    *told = alone.then(Instant::now);
                }
            }
        }
    })
}

/// The peer at `inner` said whether the rests to it shall go on their own.
pub fn heard(inner: Ipv4Addr, note: bundle::LossNote) {
    let Some(maps) = bundle::made_maps() else {
        return;
    };
    let keep = note.alone.then_some(bundle::EASE_KEEP);
    if let Err(e) = maps.ease(inner, keep) {
        debug!("The bundles to {inner}: {e}");
    }
}
