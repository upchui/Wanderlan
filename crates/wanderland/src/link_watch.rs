//! The link watch: changes of the interfaces of the box and of their
//! addresses that wanderlan did not make (a PPP or WireGuard interface made
//! anew, an address that came) make every network reconcile once they
//! settled, so that a new uplink gets its BPF program and the learning of
//! its NAT within a second or two, not only at the next periodic reconcile.
//! One watch for the box ([`crate::host::Host::links_changed`]). Every
//! change it hears, wanderlan's own too, also tells the networks that the
//! links they read before are old ([`crate::host::Host::link_generation`]):
//! what reads them every second (the health of the lanes) reads them again
//! only then.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::task::JoinHandle;
use tracing::{debug, info, warn};
use wanderlan_core::boxif::is_box_name;
use wanderlan_core::desired::is_own_name;
use wanderlan_core::sys::linux::LinuxSystem;
use wanderlan_core::sys::observe::{LinkChange, LinkEvent, ObserveOps as _};

use crate::host::{Host, OwnChanges};

/// The networks are told once no change came for this long.
pub const SETTLE: Duration = Duration::from_secs(1);
/// What changes while a reconcile changes the box, and this long after, is
/// its own doing.
pub const OWN_QUIET: Duration = Duration::from_secs(1);
/// Delay before the watch is set up again after it ended or failed.
const RESTART_DELAY: Duration = Duration::from_secs(10);

/// An interface as the watch heard of it last.
#[derive(Debug, Default)]
struct Known {
    name: Option<String>,
    /// It has wanderlan's alias (the bridge of the default trunk, whatever
    /// its name).
    owned: bool,
    /// Up (with a carrier), set up (with or without), and its master. Set
    /// up counts of its own: an interface's `accept_ra` is to be in place
    /// before its carrier comes (see
    /// [`wanderlan_core::desired::breakout_sysctl_paths`]).
    state: Option<(bool, bool, Option<u32>)>,
}

/// What the watch knows of the interfaces, and when the networks are told.
#[derive(Debug, Default)]
pub struct Filter {
    links: BTreeMap<u32, Known>,
    /// The addresses heard of: interface, address, tentative.
    addresses: BTreeSet<(u32, IpAddr, bool)>,
    /// When the networks are told (no change came since for [`SETTLE`]).
    due: Option<Instant>,
}

impl Filter {
    /// Takes `event`, heard at `now` while wanderlan changes the box as
    /// `own` says. True if it counts: a change (not what was heard before:
    /// an address renewed, a wireless event) of an interface that is not
    /// wanderlan's, not made by a reconcile; the networks are told
    /// [`SETTLE`] after the last one ([`Self::due`]).
    pub fn event(&mut self, event: &LinkEvent, own: &OwnChanges, now: Instant) -> bool {
        // Changes were lost: whatever they were, the networks look anew.
        if event.change == LinkChange::Lost {
            self.due = Some(now + SETTLE);
            return true;
        }
        let known = self.links.entry(event.index).or_default();
        if event.name.is_some() {
            known.name.clone_from(&event.name);
        }
        if let LinkChange::New { owned, .. } = event.change {
            known.owned = owned;
        }
        let name = known.name.clone();
        let own_link = known.owned || name.as_deref().is_some_and(is_own_name);
        let changed = match event.change {
            LinkChange::New {
                up,
                admin_up,
                master,
                ..
            } => {
                let state = (up, admin_up, master);
                known.state.replace(state) != Some(state)
            }
            LinkChange::Del => {
                self.links.remove(&event.index);
                self.addresses.retain(|(i, ..)| *i != event.index);
                true
            }
            LinkChange::Lost => true,
            LinkChange::Addr {
                address,
                added,
                tentative,
            } => {
                let key = (event.index, address, tentative);
                let had = self.addresses.contains(&key);
                self.addresses
                    .retain(|(i, a, _)| (*i, *a) != (event.index, address));
                if added {
                    self.addresses.insert(key);
                }
                !(added && had)
            }
        };
        if !changed || own_link || own.busy(now, OWN_QUIET) {
            return false;
        }
        self.due = Some(now + SETTLE);
        true
    }

    /// True for a change at a box interface (also wanderlan's own: that
    /// look finds nothing to do) and where changes were lost. Asked before
    /// [`Self::event`], which forgets an interface that went.
    pub fn box_touched(&self, event: &LinkEvent) -> bool {
        if event.change == LinkChange::Lost {
            return true;
        }
        let known = || self.links.get(&event.index)?.name.as_deref();
        event
            .name
            .as_deref()
            .or_else(known)
            .is_some_and(is_box_name)
    }

    /// The IPv4 address an interface that is no box interface got with
    /// `event`: none of those may have it too. Asked after
    /// [`Self::box_touched`], which says whose it is.
    pub fn elsewhere(&self, event: &LinkEvent) -> Option<Ipv4Addr> {
        match event.change {
            LinkChange::Addr {
                address: IpAddr::V4(address),
                added: true,
                ..
            } if !self.box_touched(event) => Some(address),
            _ => None,
        }
    }

    /// When the networks are to be told.
    pub fn due(&self) -> Option<Instant> {
        self.due
    }

    /// True once the changes settled (at `now`): the networks are told, the
    /// next change waits again.
    pub fn fire(&mut self, now: Instant) -> bool {
        if self.due.is_some_and(|due| now >= due) {
            self.due = None;
            return true;
        }
        false
    }
}

/// Starts the link watch of the box. If it cannot be set up (or ends), that
/// is logged once and it is tried again now and then; meanwhile the
/// periodic reconcile does the rest. It never ends.
pub fn spawn(sys: &LinuxSystem, host: Arc<Host>) -> JoinHandle<()> {
    let sys = sys.clone();
    tokio::spawn(async move {
        // A problem was logged (the next one of a failing setup is not).
        let mut failing = false;
        loop {
            match sys.watch_links() {
                Ok(mut events) => {
                    if failing {
                        info!("The interfaces of the box are watched again");
                    }
                    // (What the networks read of the links from now on is
                    // current until the next event.)
                    host.link_watch(true);
                    let mut filter = Filter::default();
                    loop {
                        let due = filter.due();
                        tokio::select! {
                            event = events.recv() => {
                                let Some(event) = event else { break };
                                host.link_event();
                                if filter.box_touched(&event) {
                                    host.boxes.touched();
                                } else if let Some(address) = filter.elsewhere(&event) {
                                    host.boxes.elsewhere(address);
                                }
                                if filter.event(&event, &host.own_changes(), Instant::now()) {
                                    debug!("Interface changed: {event:?}");
                                }
                            }
                            () = sleep_until(due) => {
                                if filter.fire(Instant::now()) {
                                    host.links_changed();
                                }
                            }
                        }
                    }
                    host.link_watch(false);
                    warn!(
                        "The watch of the interfaces of the box ended; a new uplink is taken \
                         up by the periodic reconcile until it runs again"
                    );
                    failing = true;
                }
                Err(e) => {
                    if !failing {
                        warn!(
                            "Cannot watch the interfaces of the box ({e}); a new uplink is \
                             taken up by the periodic reconcile"
                        );
                        failing = true;
                    }
                }
            }
            tokio::time::sleep(RESTART_DELAY).await;
        }
    })
}

/// Waits until `at`, or forever.
async fn sleep_until(at: Option<Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at.into()).await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn new(index: u32, name: &str, up: bool) -> LinkEvent {
        LinkEvent {
            index,
            name: Some(name.to_string()),
            change: LinkChange::New {
                up,
                admin_up: up,
                master: None,
                owned: false,
            },
        }
    }

    fn addr(index: u32, tentative: bool) -> LinkEvent {
        LinkEvent {
            index,
            name: None,
            change: LinkChange::Addr {
                address: "2001:db8::2".parse().unwrap(),
                added: true,
                tentative,
            },
        }
    }

    #[test]
    fn changes_of_others_settle_then_the_networks_are_told() {
        let mut f = Filter::default();
        let quiet = OwnChanges::default();
        let t = Instant::now();
        let at = |ms: u64| t + Duration::from_millis(ms);
        // A PPP interface comes, and comes up: told a second after the last.
        assert!(f.event(&new(7, "ppp0", false), &quiet, t));
        assert!(f.event(&new(7, "ppp0", true), &quiet, at(500)));
        assert_eq!(f.due(), Some(at(1500)));
        assert!(!f.fire(at(1400)));
        assert!(f.fire(at(1500)));
        assert!(!f.fire(at(1600)), "once");
        // The same again (a wireless event, say) is no change.
        assert!(!f.event(&new(7, "ppp0", true), &quiet, at(2000)));
        // Set up, its carrier still to come (a cable plugged in later): a
        // change of its own (its accept_ra before the carrier).
        assert!(f.event(&new(11, "eth2", false), &quiet, at(2000)));
        let set_up = LinkEvent {
            change: LinkChange::New {
                up: false,
                admin_up: true,
                master: None,
                owned: false,
            },
            ..new(11, "eth2", false)
        };
        assert!(f.event(&set_up, &quiet, at(2000)));
        assert!(!f.event(&set_up, &quiet, at(2000)));
        assert!(f.event(&new(11, "eth2", true), &quiet, at(2000)));
        // Its address (named by the index): tentative, renewed, usable.
        assert!(f.event(&addr(7, true), &quiet, at(2000)));
        assert!(!f.event(&addr(7, true), &quiet, at(2100)));
        assert!(f.event(&addr(7, false), &quiet, at(3000)));
        // wanderlan's own interfaces do not count: by their names, the
        // bridge of the default trunk by its alias.
        for name in [
            "wl-ens20",
            "vbabcdefghijklm",
            "vx-lab",
            "wlbo20",
            "wlr12",
            "wlsum",
        ] {
            assert!(!f.event(&new(9, name, true), &quiet, at(3000)), "{name}");
            assert!(!f.event(&addr(9, false), &quiet, at(3000)), "{name}");
        }
        let mut bridge = new(10, "lan0", true);
        bridge.change = LinkChange::New {
            up: true,
            admin_up: true,
            master: None,
            owned: true,
        };
        assert!(!f.event(&bridge, &quiet, at(3000)));
        assert!(!f.event(&addr(10, false), &quiet, at(3000)));
        // Nor what changes while a reconcile changes the box, and a second
        // after.
        let changing = OwnChanges {
            changing: true,
            ended: None,
        };
        assert!(!f.event(&new(8, "wg0", true), &changing, at(4000)));
        let ended = OwnChanges {
            changing: false,
            ended: Some(at(4000)),
        };
        assert!(!f.event(&new(8, "wg0", false), &ended, at(4900)));
        assert!(f.event(&new(8, "wg0", true), &ended, at(5000)));
        let del = LinkEvent {
            change: LinkChange::Del,
            ..new(8, "wg0", false)
        };
        assert!(f.event(&del, &quiet, at(6000)));
        // A box interface is looked at, by its name or its index.
        assert!(f.box_touched(&new(12, "wlh10", true)));
        assert!(!f.box_touched(&addr(12, false)), "not heard of yet");
        assert!(!f.event(&new(12, "wlh10", true), &quiet, at(6000)));
        assert!(f.box_touched(&addr(12, false)));
        assert!(!f.box_touched(&new(11, "eth2", false)));
        // An IPv4 address of another interface: no box interface keeps it.
        let v4 = |index, added| LinkEvent {
            change: LinkChange::Addr {
                address: "198.51.100.7".parse().unwrap(),
                added,
                tentative: false,
            },
            ..addr(index, false)
        };
        assert_eq!(
            f.elsewhere(&v4(11, true)),
            Some("198.51.100.7".parse().unwrap())
        );
        assert_eq!(f.elsewhere(&v4(11, false)), None, "it went");
        assert_eq!(f.elsewhere(&v4(12, true)), None, "that of wlh10");
        assert_eq!(f.elsewhere(&addr(11, false)), None);
        // Lost changes count (also while a reconcile changes the box).
        let lost = LinkEvent {
            index: 0,
            name: None,
            change: LinkChange::Lost,
        };
        assert!(f.fire(at(7000)));
        assert!(f.event(&lost, &changing, at(8000)));
        assert_eq!(f.due(), Some(at(9000)));
    }
}
