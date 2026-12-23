//! Loop guard: watches the FDB of wanderlan's bridges and reports MAC
//! addresses that keep moving between ports of one bridge (tunnels, or a
//! tunnel and the trunk). It tells the lane relay of every address learned
//! behind a tunnel ([`crate::relay::Relay::learned`]), and of those that
//! moved or that the bridge forgot ([`crate::relay::Relay::left`]).

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tracing::{info, warn};
use wanderlan_core::loopguard::{self, Finding, LoopGuard};
use wanderlan_core::sys::linux::LinuxSystem;
use wanderlan_core::sys::observe::{FdbEvent, ObserveOps as _};
use wanderlan_core::sys::relay_hook::FdbKey;

use crate::daemon::Input;
use crate::relay::Relay;

/// The bridges and their tunnel ports, by interface index.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PortMap {
    /// Indices of wanderlan's bridges (br0 and the bridges of further trunks).
    pub bridges: std::collections::BTreeSet<u32>,
    /// Tunnel ports: index → (name, isolated).
    pub tunnels: BTreeMap<u32, (String, bool)>,
    /// Further trunk ports (not the first of their list): index → name.
    pub trunks: BTreeMap<u32, String>,
}

/// A loop was detected, or an address that is most likely at two sites.
#[derive(Debug)]
pub struct LoopReport {
    /// A loop: the port is shut down. Else only a warning.
    pub block: bool,
    /// The port to shut down; of a suspect address the one that would be
    /// (it names the peer).
    pub port: String,
    /// The address.
    pub mac: [u8; 6],
    /// Its VLAN.
    pub vlan: Option<u16>,
    /// The address, its VLAN and the ports it moves between, for the
    /// status (a suspect address).
    pub hint: String,
    /// Description for the log.
    pub message: String,
}

/// How long the status names a suspect address after its last warning
/// (one a while after [`loopguard::SUSPECT_HOLD_OFF`]: one that still
/// moves stays named).
pub const SUSPECT_SHOWN: Duration = Duration::from_secs(900);

/// Delay before the FDB watch is set up again after it ended or failed.
const RESTART_DELAY: Duration = Duration::from_secs(1);

/// Starts watching the FDB. If the watch cannot be set up or ends, it is set
/// up again after a short delay, so the loop guard never stays silent. It
/// ends when the controller is gone (the watch of the ports closes).
pub fn spawn(
    sys: &LinuxSystem,
    ports: watch::Receiver<PortMap>,
    inputs: mpsc::Sender<Input>,
    relay: Option<Relay>,
) -> JoinHandle<()> {
    let sys = sys.clone();
    tokio::spawn(async move {
        // One guard per bridge: the same MAC in two segments is no loop.
        let mut guards: BTreeMap<u32, LoopGuard> = BTreeMap::new();
        let mut failing = false;
        let mut ports = ports;
        let mut map = ports.borrow_and_update().clone();
        loop {
            match sys.watch_fdb() {
                Ok(mut events) => {
                    if failing {
                        info!("Loop guard is watching the bridge again");
                        failing = false;
                    }
                    loop {
                        tokio::select! {
                            // The ports first: an event is judged with them.
                            biased;
                            changed = ports.changed() => {
                                if changed.is_err() {
                                    return;
                                }
                                map = ports.borrow_and_update().clone();
                                guards.retain(|b, _| map.bridges.contains(b));
                            }
                            event = events.recv() => {
                                let Some(event) = event else { break };
                                if let Some(relay) = &relay {
                                    if let Some((key, at)) = tunnel_of(&event, &map) {
                                        relay.left(key, at);
                                    }
                                    if let Some(port) = learned_behind(&event, &map) {
                                        relay.learned(port);
                                    }
                                }
                                if !handle(&mut guards, event, &map, &inputs).await {
                                    return;
                                }
                            }
                        }
                    }
                    warn!("The FDB watch of the loop guard ended; restarting it");
                }
                Err(e) => {
                    if !failing {
                        warn!("Loop guard cannot watch the bridge ({e}); retrying");
                        failing = true;
                    }
                }
            }
            guards.clear();
            tokio::select! {
                () = tokio::time::sleep(RESTART_DELAY) => {}
                changed = ports.changed() => {
                    if changed.is_err() {
                        return;
                    }
                    map = ports.borrow_and_update().clone();
                }
            }
        }
    })
}

/// The tunnel port at which one of the bridges learned an address, where
/// `event` says so.
fn learned_behind(event: &FdbEvent, map: &PortMap) -> Option<u32> {
    let FdbEvent::Learned(entry) = event else {
        return None;
    };
    let ours = entry.bridge.is_some_and(|b| map.bridges.contains(&b));
    (ours && !entry.permanent && map.tunnels.contains_key(&entry.port)).then_some(entry.port)
}

/// The address `event` is about, in a bridge of ours, and the tunnel port it
/// is behind now (`None`: at a port of this box, or forgotten).
fn tunnel_of(event: &FdbEvent, map: &PortMap) -> Option<(FdbKey, Option<u32>)> {
    let (mac, vlan, bridge, at) = match event {
        FdbEvent::Learned(e) => (e.mac, e.vlan, e.bridge, Some(e.port)),
        FdbEvent::Removed { mac, vlan, bridge } => (*mac, *vlan, *bridge, None),
    };
    let net = bridge.filter(|b| map.bridges.contains(b))?;
    let at = at.filter(|port| map.tunnels.contains_key(port));
    vlan.map(|vlan| (FdbKey { net, vlan, mac }, at))
}

/// Processes one FDB event. Returns false once the controller is gone.
async fn handle(
    guards: &mut BTreeMap<u32, LoopGuard>,
    event: FdbEvent,
    map: &PortMap,
    inputs: &mpsc::Sender<Input>,
) -> bool {
    let entry = match event {
        FdbEvent::Learned(entry) => entry,
        // Only in the bridge it was removed from.
        FdbEvent::Removed { mac, vlan, bridge } => {
            for (b, guard) in guards.iter_mut() {
                if bridge.is_none_or(|x| x == *b) {
                    guard.forget(mac, vlan);
                }
            }
            return true;
        }
    };
    let Some(bridge) = entry.bridge.filter(|b| map.bridges.contains(b)) else {
        return true;
    };
    if entry.permanent {
        return true;
    }
    let guard = guards.entry(bridge).or_default();
    // Moves count if a tunnel or a further trunk port takes part.
    let found = guard.learned(Instant::now(), entry.mac, entry.vlan, entry.port, |p| {
        map.tunnels.contains_key(&p) || map.trunks.contains_key(&p)
    });
    let (block, detected) = match found {
        Some(Finding::Loop(detected)) => (true, detected),
        Some(Finding::Suspect(detected)) => (false, detected),
        None => return true,
    };
    // A tunnel first; between trunk ports only, the further one (never
    // the main trunk port).
    let is_tunnel = |p: u32| map.tunnels.contains_key(&p);
    let name_of = |p: u32| {
        map.tunnels
            .get(&p)
            .map(|(n, _)| n.clone())
            .or_else(|| map.trunks.get(&p).cloned())
    };
    let Some(port) = loopguard::choose_port(&detected, is_tunnel)
        .or_else(|| loopguard::choose_port(&detected, |p| map.trunks.contains_key(&p)))
        .and_then(name_of)
    else {
        return true;
    };
    let mut involved: Vec<String> = detected
        .moves
        .iter()
        .flat_map(|m| [m.from, m.to])
        .map(|p| name_of(p).unwrap_or_else(|| "the trunk".to_string()))
        .collect();
    involved.sort();
    involved.dedup();
    let vlan = detected
        .vlan
        .map_or_else(String::new, |v| format!(" in VLAN {v}"));
    let hint = format!(
        "MAC {}{vlan} moves between {}",
        loopguard::format_mac(&detected.mac),
        involved.join(" and ")
    );
    let within = format!(
        "{} times within {} s",
        detected.moves.len(),
        loopguard::WINDOW.as_secs()
    );
    let message = if !block {
        format!(
            "{hint} ({within}), the other addresses stay put: the same MAC address at two sites? \
             If it is a loop, more addresses will follow and the port is blocked"
        )
    } else if detected.flapping >= loopguard::LOOP_MACS {
        format!(
            "Loop detected: {} addresses move, {hint} ({within}); shutting down {port}",
            detected.flapping
        )
    } else {
        format!(
            "Loop detected: {} moves within {} s, {hint} ({within}); shutting down {port}",
            detected.total,
            loopguard::WINDOW.as_secs()
        )
    };
    let report = LoopReport {
        block,
        port,
        mac: detected.mac,
        vlan: detected.vlan,
        hint,
        message,
    };
    inputs.send(Input::Loop(report)).await.is_ok()
}

#[cfg(test)]
mod tests {
    use wanderlan_core::sys::observe::FdbEntry;

    use super::*;

    /// Three MACs that keep moving between `a` and `b` of bridge 1: the
    /// port shut down.
    async fn moves(map: PortMap, a: u32, b: u32) -> Option<String> {
        let (inputs, mut out) = mpsc::channel(4);
        let mut guards = BTreeMap::new();
        for mac in 1..=3 {
            for i in 0..10 {
                let entry = FdbEntry {
                    mac: [2, 0, 0, 0, 0, mac],
                    vlan: Some(20),
                    port: if i % 2 == 0 { a } else { b },
                    bridge: Some(1),
                    permanent: false,
                    updated_secs: None,
                };
                handle(&mut guards, FdbEvent::Learned(entry), &map, &inputs).await;
            }
        }
        match out.try_recv() {
            Ok(Input::Loop(report)) if report.block => Some(report.port),
            _ => None,
        }
    }

    fn map() -> PortMap {
        PortMap {
            bridges: [1].into(),
            tunnels: [(10, ("vx-lab".to_string(), false))].into(),
            // 2 is the main trunk port ens19, 3 the further port ens20.
            trunks: [(3, "ens20".to_string())].into(),
        }
    }

    #[test]
    fn only_an_address_learned_behind_a_tunnel_goes_to_the_relay() {
        let entry = |port, bridge, permanent| FdbEntry {
            mac: [2, 0, 0, 0, 0, 1],
            vlan: Some(20),
            port,
            bridge,
            permanent,
            updated_secs: None,
        };
        let learned = |e| learned_behind(&FdbEvent::Learned(e), &map());
        assert_eq!(learned(entry(10, Some(1), false)), Some(10));
        // At a trunk port, in another bridge, the port's own address.
        assert_eq!(learned(entry(3, Some(1), false)), None);
        assert_eq!(learned(entry(10, Some(2), false)), None);
        assert_eq!(learned(entry(10, None, false)), None);
        assert_eq!(learned(entry(10, Some(1), true)), None);
        let removed = FdbEvent::Removed {
            mac: [2, 0, 0, 0, 0, 1],
            vlan: Some(20),
            bridge: Some(1),
        };
        assert_eq!(learned_behind(&removed, &map()), None);
    }

    #[test]
    fn the_relay_hears_which_tunnel_an_address_is_behind_now() {
        let mac = [2, 0, 0, 0, 0, 1];
        let learned = |port, bridge, vlan| {
            FdbEvent::Learned(FdbEntry {
                mac,
                vlan,
                port,
                bridge,
                permanent: false,
                updated_secs: None,
            })
        };
        let removed = |bridge| FdbEvent::Removed {
            mac,
            vlan: Some(20),
            bridge,
        };
        let now = |e: FdbEvent| tunnel_of(&e, &map());
        let key = FdbKey {
            net: 1,
            vlan: 20,
            mac,
        };
        // At a trunk port, or nowhere any more.
        assert_eq!(now(learned(3, Some(1), Some(20))), Some((key, None)));
        assert_eq!(now(removed(Some(1))), Some((key, None)));
        // Behind a tunnel.
        assert_eq!(now(learned(10, Some(1), Some(20))), Some((key, Some(10))));
        // In another bridge, or without a VLAN.
        assert_eq!(now(learned(3, Some(2), Some(20))), None);
        assert_eq!(now(removed(Some(2))), None);
        assert_eq!(now(removed(None)), None);
        assert_eq!(now(learned(3, Some(1), None)), None);
    }

    #[tokio::test]
    async fn a_loop_between_two_trunk_ports_shuts_the_further_one() {
        assert_eq!(moves(map(), 2, 3).await.as_deref(), Some("ens20"));
    }

    #[tokio::test]
    async fn a_tunnel_goes_before_a_trunk_port() {
        assert_eq!(moves(map(), 3, 10).await.as_deref(), Some("vx-lab"));
        // Main trunk and tunnel: the tunnel, as always.
        assert_eq!(moves(map(), 2, 10).await.as_deref(), Some("vx-lab"));
    }

    #[tokio::test]
    async fn without_further_ports_the_trunk_is_never_shut() {
        let mut only_main = map();
        only_main.trunks.clear();
        assert_eq!(moves(only_main, 2, 3).await, None);
    }
}
