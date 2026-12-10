//! The traffic of each WireGuard lane of the encrypted tunnels now: bit/s
//! from the byte counters of two statuses (the status has the counters of
//! each lane, not their rates).

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use wanderlan_core::api::{PeerStatus, Status};

/// Two statuses closer than this give no rates (they come about once a
/// second; another one between, as after an apply, would give noise).
const MIN_GAP: Duration = Duration::from_millis(500);

/// The bytes received and sent of each lane of one peer (lane 0 the
/// network's own device), as one status had them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Sample {
    at: Option<Instant>,
    bytes: BTreeMap<u8, (u64, u64)>,
}

/// The rates of the lanes of every peer, by the statuses so far.
#[derive(Debug, Clone, Default)]
pub struct LaneRates {
    samples: BTreeMap<String, Sample>,
    /// Bit/s received and sent, per peer and lane.
    rates: BTreeMap<(String, u8), (u64, u64)>,
}

/// The byte counters of the lanes of `peer`, where its tunnel has lanes.
fn counters(peer: &PeerStatus) -> BTreeMap<u8, (u64, u64)> {
    let Some(wg) = &peer.wireguard else {
        return BTreeMap::new();
    };
    let Some(lanes) = &wg.lanes else {
        return BTreeMap::new();
    };
    std::iter::once((0, (wg.rx_bytes, wg.tx_bytes)))
        .chain(
            lanes
                .lanes
                .iter()
                .map(|l| (l.lane, (l.rx_bytes, l.tx_bytes))),
        )
        .collect()
}

/// Bit/s from two byte counters `secs` apart; `None` where the counter
/// went back (the lane was built anew).
fn rate(new: u64, old: u64, secs: f64) -> Option<u64> {
    let bytes = new.checked_sub(old)?;
    #[allow(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss
    )]
    let bps = (bytes as f64 * 8.0 / secs) as u64;
    Some(bps)
}

impl LaneRates {
    /// Takes the counters of `status`, read at `at`: the rates since the
    /// status before, where that was at least [`MIN_GAP`] earlier.
    pub fn update(&mut self, status: &Status, at: Instant) {
        let mut seen = Vec::new();
        for peer in &status.peers {
            let bytes = counters(peer);
            if bytes.is_empty() {
                continue;
            }
            seen.push(peer.name.clone());
            let before = self.samples.entry(peer.name.clone()).or_default();
            let gap = before.at.map(|t| at.saturating_duration_since(t));
            if gap.is_some_and(|g| g < MIN_GAP) {
                continue;
            }
            if let Some(gap) = gap {
                let secs = gap.as_secs_f64();
                self.rates.retain(|(name, _), _| *name != peer.name);
                for (lane, (rx, tx)) in &bytes {
                    let Some((old_rx, old_tx)) = before.bytes.get(lane) else {
                        continue;
                    };
                    if let (Some(rx), Some(tx)) =
                        (rate(*rx, *old_rx, secs), rate(*tx, *old_tx, secs))
                    {
                        self.rates.insert((peer.name.clone(), *lane), (rx, tx));
                    }
                }
            }
            *before = Sample {
                at: Some(at),
                bytes,
            };
        }
        // Peers gone, or without lanes now.
        self.samples.retain(|name, _| seen.contains(name));
        self.rates.retain(|(name, _), _| seen.contains(name));
    }

    /// Bit/s received from `peer` and sent to it on `lane` (from 0), once
    /// two statuses had its counters.
    pub fn get(&self, peer: &str, lane: u8) -> Option<(u64, u64)> {
        self.rates.get(&(peer.to_string(), lane)).copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wanderlan_core::api::{LaneStatus, LanesStatus, WgPeerStatus};

    fn status(lane0: (u64, u64), lane1: (u64, u64)) -> Status {
        let mut status = crate::tui::fixtures::status();
        status.peers[0].wireguard = Some(WgPeerStatus {
            rx_bytes: lane0.0,
            tx_bytes: lane0.1,
            lanes: Some(LanesStatus {
                agreed: 2,
                lanes: vec![LaneStatus {
                    lane: 1,
                    state: "up".into(),
                    rx_bytes: lane1.0,
                    tx_bytes: lane1.1,
                    ..LaneStatus::default()
                }],
                ..LanesStatus::default()
            }),
            ..WgPeerStatus::default()
        });
        status
    }

    #[test]
    fn the_rate_of_each_lane_comes_from_two_statuses() {
        let mut rates = LaneRates::default();
        let t0 = Instant::now();
        let office = crate::tui::fixtures::status().peers[0].name.clone();
        rates.update(&status((1000, 2000), (0, 0)), t0);
        // One status: no rate yet.
        assert_eq!(rates.get(&office, 0), None);
        rates.update(
            &status((1000 + 125_000, 2000 + 250_000), (12_500, 0)),
            t0 + Duration::from_secs(1),
        );
        assert_eq!(rates.get(&office, 0), Some((1_000_000, 2_000_000)));
        assert_eq!(rates.get(&office, 1), Some((100_000, 0)));
        // A status right after (an apply) leaves the rates as they are.
        rates.update(
            &status((9_000_000, 9_000_000), (9_000_000, 0)),
            t0 + Duration::from_millis(1100),
        );
        assert_eq!(rates.get(&office, 0), Some((1_000_000, 2_000_000)));
        // A lane built anew (its counters start again): no rate for it,
        // the other lanes go on.
        rates.update(
            &status((1000 + 250_000, 2000 + 250_000), (0, 0)),
            t0 + Duration::from_secs(2),
        );
        assert_eq!(rates.get(&office, 0), Some((1_000_000, 0)));
        assert_eq!(rates.get(&office, 1), None);
        // Without lanes, nothing of the peer is kept.
        rates.update(&crate::tui::fixtures::status(), t0 + Duration::from_secs(3));
        assert_eq!(rates.get(&office, 0), None);
    }
}
