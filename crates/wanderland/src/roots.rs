//! The root the switches agreed on, kept for the next start.
//!
//! The programs of the ports keep the message of a switch that takes
//! itself for the root of the spanning tree back while a better claim is
//! known ([`wanderlan_core::sys::spantree`]). A box that starts knows none
//! yet: its own switch says hello every 2 s, and the wrong message may come
//! through the tunnel before that. So the daemon keeps the best claim of
//! every bridge and VLAN that came from a switch of its own site in
//! `spanning-tree.json` and puts it into the map of the programs before the
//! first of them is attached. Such an entry only keeps others back, and only
//! for a moment; nothing is ever sent for it.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tracing::debug;
use wanderlan_core::sys::spantree::{self, Best, Held};

/// How often the claims are read.
pub const EVERY: Duration = Duration::from_secs(10);
/// A claim that waited is told once its switch was silent for this long
/// (it says hello every 2 s), in nanoseconds.
const SILENT_NS: u64 = 5_000_000_000;
/// At most as many lines, then none for [`QUIET`].
const LINES: usize = 5;
/// See [`LINES`].
pub const QUIET: Duration = Duration::from_secs(60);

/// The best claims, as the file has them: by bridge and VLAN.
pub type Roots = BTreeMap<(String, u16), u64>;

/// One of them in the file.
#[derive(Debug, Serialize, Deserialize)]
struct Entry {
    bridge: String,
    vlan: u16,
    root: String,
}

/// Reads them (none where there is no file or it cannot be read).
pub fn load(path: &Path) -> Roots {
    let entries: Vec<Entry> = std::fs::read_to_string(path)
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default();
    entries
        .into_iter()
        .filter_map(|e| Some(((e.bridge, e.vlan), spantree::parse_root(&e.root)?)))
        .collect()
}

/// Keeps them in `path` (removes the file where there are none).
pub fn save(path: &Path, roots: &Roots) -> anyhow::Result<()> {
    if roots.is_empty() {
        return match std::fs::remove_file(path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        };
    }
    let entries: Vec<Entry> = roots
        .iter()
        .map(|((bridge, vlan), root)| Entry {
            bridge: bridge.clone(),
            vlan: *vlan,
            root: spantree::root_text(*root),
        })
        .collect();
    crate::files::write_atomic(path, &serde_json::to_string_pretty(&entries)?)
}

/// Puts them into the map of the programs, which is made for that (before
/// the first program is attached).
pub fn remember(roots: &Roots) {
    if roots.is_empty() {
        return;
    }
    let put = spantree::claim_map().and_then(|map| {
        let now = wanderlan_core::sys::pacer::monotonic_ns();
        for ((bridge, vid), root) in roots {
            let best = Best {
                bridge: spantree::bridge_id(bridge),
                vid: *vid,
                root: *root,
            };
            spantree::remember(&map, &best, now)?;
        }
        Ok(())
    });
    if let Err(e) = put {
        debug!("The spanning tree roots of before are not known to the programs: {e}");
    }
}

/// The roots after a look at the map: those `heard` of the `bridges` of
/// this network (each with whether a switch of this site named it) in place
/// of the ones `kept`. One nobody names now stays (a box whose switch is off
/// for a while); one of a bridge that is gone goes, and one where the root
/// is behind a tunnel now.
pub fn updated(kept: &Roots, heard: &[(Best, bool)], bridges: &BTreeSet<String>) -> Roots {
    let mut out: Roots = kept
        .iter()
        .filter(|((bridge, _), _)| bridges.contains(bridge))
        .map(|(key, root)| (key.clone(), *root))
        .collect();
    for (best, here) in heard {
        if let Some(bridge) = bridges
            .iter()
            .find(|b| spantree::bridge_id(b) == best.bridge)
        {
            let key = (bridge.clone(), best.vid);
            if *here {
                out.insert(key, best.root);
            } else {
                out.remove(&key);
            }
        }
    }
    out
}

/// The lines for the log about the claims of the `bridges` that waited and
/// whose switch is silent since: those not told yet (`told`: the bridge,
/// VLAN and root, and since when), `port` the name of an interface.
pub fn lines(
    held: &[Held],
    told: &mut BTreeMap<Best, u64>,
    bridges: &BTreeSet<String>,
    now: u64,
    port: impl Fn(u32) -> String,
) -> Vec<String> {
    told.retain(|claim, _| held.iter().any(|h| h.claim == *claim));
    let mut out = Vec::new();
    for h in held {
        if out.len() == LINES {
            break;
        }
        if now.saturating_sub(h.heard) < SILENT_NS
            || told.get(&h.claim) == Some(&h.since)
            || !bridges
                .iter()
                .any(|b| spantree::bridge_id(b) == h.claim.bridge)
        {
            continue;
        }
        told.insert(h.claim, h.since);
        let secs = h.heard.saturating_sub(h.since).min(spantree::HOLD_NS) as f64 / 1e9;
        out.push(format!(
            "Spanning tree: a switch behind {} took itself for the root of VLAN {} ({}) while a better one is known; {}",
            port(h.ifindex),
            h.claim.vid,
            spantree::root_text(h.claim.root),
            if h.two_ports {
                "it was passed on, since a second port named the same root".to_string()
            } else if h.heard - h.since > spantree::HOLD_NS {
                "it was kept back for 10 s, then passed on".to_string()
            } else {
                format!("it was kept back until the switch heard the better one ({secs:.0} s)")
            }
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: u64 = 1_000_000_000;

    fn best(bridge: &str, vid: u16, root: u64) -> Best {
        Best {
            bridge: spantree::bridge_id(bridge),
            vid,
            root,
        }
    }

    #[test]
    fn the_roots_outlive_a_restart() {
        let dir = std::env::temp_dir().join(format!("wl-roots-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("spanning-tree.json");
        assert!(load(&path).is_empty());
        let roots: Roots = [
            (("br0".into(), 1), 0x1000_0200_005e_0001),
            (("wl-lab".into(), 30), 0x8000_0200_005e_0002),
        ]
        .into();
        save(&path, &roots).unwrap();
        assert_eq!(load(&path), roots);
        save(&path, &Roots::new()).unwrap();
        assert!(!path.exists());
        std::fs::write(&path, "[{\"bridge\":\"br0\",\"vlan\":1,\"root\":\"x\"}]").unwrap();
        assert!(load(&path).is_empty(), "no root");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_silent_root_stays_and_a_new_one_replaces_it() {
        let bridges: BTreeSet<String> = ["br0".to_string(), "wl-lab".to_string()].into();
        let kept: Roots = [
            (("br0".into(), 1), 5),
            (("wl-lab".into(), 30), 6),
            (("old".into(), 1), 7),
        ]
        .into();
        let heard = [(best("br0", 1, 9), true), (best("elsewhere", 1, 3), true)];
        assert_eq!(
            updated(&kept, &heard, &bridges),
            [(("br0".into(), 1), 9), (("wl-lab".into(), 30), 6)].into()
        );
        // The root is at another site now: this box keeps nothing back.
        assert_eq!(
            updated(&kept, &[(best("br0", 1, 2), false)], &bridges),
            [(("wl-lab".into(), 30), 6)].into()
        );
    }

    #[test]
    fn a_claim_that_waited_is_told_once() {
        let bridges: BTreeSet<String> = ["br0".to_string()].into();
        let mut told = BTreeMap::new();
        let held = |since: u64, heard: u64, two_ports: bool| Held {
            claim: best("br0", 1, 0x8000_0200_005e_0009),
            ifindex: 7,
            since: since * S,
            heard: heard * S,
            two_ports,
        };
        let mut say =
            |h: Held, now: u64| lines(&[h], &mut told, &bridges, now * S, |i| format!("port{i}"));
        assert!(say(held(100, 102, false), 104).is_empty(), "it still waits");
        let line = say(held(100, 102, false), 110);
        assert_eq!(line.len(), 1);
        assert!(
            line[0].contains("behind port7 took itself for the root of VLAN 1 (8000.0200005e0009)")
                && line[0].contains("(2 s)"),
            "{line:?}"
        );
        assert!(say(held(100, 102, false), 120).is_empty(), "once");
        assert!(say(held(200, 212, false), 230)[0].contains("for 10 s, then passed on"));
        assert!(say(held(300, 302, true), 330)[0].contains("second port"));
        let other = Held {
            claim: best("elsewhere", 1, 4),
            ..held(400, 402, false)
        };
        assert!(say(other, 430).is_empty(), "of another network");
    }
}
