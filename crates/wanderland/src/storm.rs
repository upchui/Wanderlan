//! Broadcast storms into the tunnels: what the programs of the tunnels
//! dropped beyond the limits (`storm`, see
//! [`wanderlan_core::sys::storm`]), read every round. While drops go on, a
//! warning per tunnel and VLAN at most once a minute; the status shows when
//! the last ones were.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use wanderlan_core::sys::hook::Count;

/// The least time between two warnings of one tunnel and VLAN.
pub const WARN_EVERY: Duration = Duration::from_secs(60);

/// What the counters of one tunnel and VLAN said.
#[derive(Debug, Clone, Copy)]
struct Seen {
    /// The count read last.
    count: u64,
    /// When it grew last.
    grew: Option<Instant>,
    /// When the last warning was, and the count then.
    told: Option<(Instant, u64)>,
}

/// The drops of every tunnel and VLAN, by interface index and VLAN.
#[derive(Debug, Default)]
pub struct StormWatch {
    seen: BTreeMap<(u32, u16), Seen>,
}

/// A warning due: the interface of the tunnel, the VLAN, the frames
/// dropped since the warning before (or since the start).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Storm {
    pub index: u32,
    pub vlan: u16,
    pub dropped: u64,
}

impl StormWatch {
    /// The counters as read at `now` (all of them; those of a VLAN that is
    /// not there any more were removed with the program): the warnings due.
    /// A count lower than before (the counters started anew) counts from 0.
    pub fn feed(&mut self, counts: &BTreeMap<(u32, Count), u64>, now: Instant) -> Vec<Storm> {
        let mut out = Vec::new();
        let mut kept = BTreeMap::new();
        for (&(index, what), &count) in counts {
            let Count::StormDrop(vlan) = what else {
                continue;
            };
            let mut seen = self.seen.get(&(index, vlan)).copied().unwrap_or(Seen {
                count: 0,
                grew: None,
                told: None,
            });
            if count < seen.count {
                seen.count = 0;
                seen.told = seen.told.map(|(at, _)| (at, 0));
            }
            if count > seen.count {
                seen.grew = Some(now);
                let (last, before) = seen.told.map_or((None, 0), |(at, n)| (Some(at), n));
                if last.is_none_or(|at| now.duration_since(at) >= WARN_EVERY) {
                    out.push(Storm {
                        index,
                        vlan,
                        dropped: count - before,
                    });
                    seen.told = Some((now, count));
                }
            }
            seen.count = count;
            kept.insert((index, vlan), seen);
        }
        self.seen = kept;
        out
    }

    /// How long ago at `now` the drops of the tunnel `index` in `vlan` grew
    /// last, where they did: `count` as read now, newer than the last round
    /// where it is larger.
    pub fn last(&self, index: u32, vlan: u16, count: u64, now: Instant) -> Option<Duration> {
        let seen = self.seen.get(&(index, vlan));
        if count > seen.map_or(0, |s| s.count) {
            return Some(Duration::ZERO);
        }
        seen.and_then(|s| s.grew).map(|at| now.duration_since(at))
    }
}

/// The least time between two events of one trunk port about frames with a
/// VLAN tag inside ([`HopWatch`]).
pub const HOPS_EVERY: Duration = Duration::from_secs(3600);

/// The frames with a VLAN tag inside that the trunk ports dropped as they
/// would have left untagged ([`Count::HopDrop`]), by interface: an event
/// per port at most once an hour while more come.
#[derive(Debug, Default)]
pub struct HopWatch {
    /// The count at the last event and when it was, by interface.
    told: BTreeMap<u32, (u64, Option<Instant>)>,
}

impl HopWatch {
    /// The counters as read at `now`: the ports with an event due, with
    /// the frames dropped since the event before (or since the start). A
    /// count lower than before (the program is new) counts from 0.
    pub fn feed(&mut self, counts: &BTreeMap<(u32, Count), u64>, now: Instant) -> Vec<(u32, u64)> {
        let mut out = Vec::new();
        let mut kept = BTreeMap::new();
        for (&(index, what), &count) in counts {
            if what != Count::HopDrop {
                continue;
            }
            let (mut before, at) = self.told.get(&index).copied().unwrap_or((0, None));
            if count < before {
                before = 0;
            }
            if count > before && at.is_none_or(|at| now.duration_since(at) >= HOPS_EVERY) {
                out.push((index, count - before));
                kept.insert(index, (count, Some(now)));
            } else {
                kept.insert(index, (before, at));
            }
        }
        self.told = kept;
        out
    }
}

/// The text of a warning: "VLAN 20: broadcast storm toward buero, 1520
/// frames dropped (limit 50 frames/s)".
pub fn warning(storm: &Storm, peer: &str, limit: Option<u32>) -> String {
    let limit = limit.map_or_else(String::new, |n| format!(" (limit {n} frames/s)"));
    format!(
        "VLAN {}: broadcast storm toward {peer}, {} frames dropped{limit}",
        storm.vlan, storm.dropped
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn frames_with_a_tag_inside_are_told_once_an_hour() {
        let start = Instant::now();
        let mut watch = HopWatch::default();
        let counts = |n| BTreeMap::from([((7, Count::HopDrop), n), ((7, Count::HopSeen), 50)]);
        assert!(watch.feed(&counts(0), start).is_empty());
        assert_eq!(watch.feed(&counts(3), start), [(7, 3)]);
        let later = start + Duration::from_secs(1800);
        assert!(watch.feed(&counts(9), later).is_empty(), "within the hour");
        let hour = start + HOPS_EVERY;
        assert_eq!(watch.feed(&counts(10), hour), [(7, 7)]);
        assert!(
            watch.feed(&counts(10), hour + HOPS_EVERY).is_empty(),
            "no more"
        );
        // A new program counts from 0.
        assert_eq!(watch.feed(&counts(2), hour + HOPS_EVERY), [(7, 2)]);
    }

    use super::*;

    /// A warning when the drops start, then at most once a minute while
    /// they go on, with the frames since the one before; none while they
    /// stand still; again from 0 where the counters started anew.
    #[test]
    fn a_storm_is_told_once_a_minute() {
        let mut watch = StormWatch::default();
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let counts = |n: u64| -> BTreeMap<(u32, Count), u64> {
            [((7, Count::StormDrop(20)), n), ((7, Count::Split), 99)].into()
        };
        let storm = |dropped| Storm {
            index: 7,
            vlan: 20,
            dropped,
        };
        assert_eq!(watch.feed(&BTreeMap::new(), at(0)), []);
        assert_eq!(watch.last(7, 20, 0, at(0)), None);
        assert_eq!(watch.feed(&counts(100), at(30)), [storm(100)]);
        assert_eq!(watch.feed(&counts(300), at(60)), [], "within the minute");
        assert_eq!(
            watch.last(7, 20, 300, at(75)),
            Some(Duration::from_secs(15))
        );
        assert_eq!(
            watch.last(7, 20, 310, at(75)),
            Some(Duration::ZERO),
            "grew since"
        );
        assert_eq!(watch.feed(&counts(500), at(90)), [storm(400)]);
        assert_eq!(watch.feed(&counts(500), at(180)), [], "it stopped");
        assert_eq!(
            watch.feed(&counts(20), at(210)),
            [storm(20)],
            "counted anew"
        );
        assert_eq!(watch.feed(&BTreeMap::new(), at(240)), []);
        assert_eq!(watch.last(7, 20, 0, at(240)), None, "gone with its program");
        assert_eq!(
            warning(&storm(1520), "buero", Some(50)),
            "VLAN 20: broadcast storm toward buero, 1520 frames dropped (limit 50 frames/s)"
        );
    }
}
