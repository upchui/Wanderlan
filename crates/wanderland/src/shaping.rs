//! The shapers of the tunnels on the daemon's side (setting `shape`, see
//! `wanderlan_core::sys::shape`): what was measured through each tunnel
//! towards its peer (the capacity `auto` shapes below), the shapers lifted
//! while a tunnel is measured, and the status of each tunnel's shaper.
//!
//! A measurement through a shaped tunnel would see the shaper's rate, not
//! the tunnel's (and `auto` would then shape ever lower): while a speed
//! test or calibration sends through a tunnel, from this box or from the
//! peer, its shaper is lifted ([`Lifted`]), and it comes back
//! [`LIFT_GRACE`] after the last measurement.

use std::collections::BTreeMap;
use std::time::Duration;

use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;
use wanderlan_core::api::{ShaperStatus, Speedtest};
use wanderlan_core::config::{SHAPE_AUTO_PERCENT, Shape, format_rate};
use wanderlan_core::identity::SiteId;
use wanderlan_core::sys::shape::ShapeState;

use crate::daemon::Input;

/// A lifted shaper comes back at the latest after this, should nobody say
/// that the measurement ended (a speed test takes a few minutes at most).
const LIFT_MAX: Duration = Duration::from_secs(600);
/// ... and this long after a measurement ended: the next one of a
/// calibration, a few seconds later, still finds it lifted.
const LIFT_GRACE: Duration = Duration::from_secs(10);
/// How long a measurement waits for the shaper to go.
const LIFT_WAIT: Duration = Duration::from_secs(5);

/// The shapers lifted while their tunnel is measured, until when.
#[derive(Debug, Default)]
pub struct Lifts(BTreeMap<SiteId, Instant>);

impl Lifts {
    /// A measurement of the tunnel to `peer` begins.
    pub fn lift(&mut self, peer: SiteId) {
        self.0.insert(peer, Instant::now() + LIFT_MAX);
    }

    /// It ended: the shaper comes back after [`LIFT_GRACE`].
    pub fn release(&mut self, peer: SiteId) {
        if let Some(until) = self.0.get_mut(&peer) {
            *until = (Instant::now() + LIFT_GRACE).min(*until);
        }
    }

    /// The peers whose shaper comes back now.
    pub fn expired(&mut self) -> Vec<SiteId> {
        let now = Instant::now();
        let back: Vec<SiteId> = self
            .0
            .iter()
            .filter(|(_, until)| **until <= now)
            .map(|(peer, _)| *peer)
            .collect();
        for peer in &back {
            self.0.remove(peer);
        }
        back
    }
}

/// The shaper of the tunnel to a peer, lifted while this lives (a
/// measurement through the tunnel).
pub struct Lifted {
    peer: SiteId,
    inputs: mpsc::Sender<Input>,
}

impl Lifted {
    /// Lifts it, and waits (a moment at most) until it is gone.
    pub async fn take(inputs: &mpsc::Sender<Input>, peer: SiteId) -> Self {
        let (ready, gone) = oneshot::channel();
        if inputs.send(Input::Unshape { peer, ready }).await.is_ok() {
            let _ = tokio::time::timeout(LIFT_WAIT, gone).await;
        }
        Self {
            peer,
            inputs: inputs.clone(),
        }
    }
}

impl Drop for Lifted {
    fn drop(&mut self) {
        // (Lost where the queue is full: it comes back after LIFT_MAX.)
        let _ = self.inputs.try_send(Input::Reshape { peer: self.peer });
    }
}

/// What a speed test measured through the tunnel (`up`: towards the peer),
/// in bit/s of the frames in it: with the frames that fit the path where
/// those were measured (TCP is clamped to them), else with full ones.
pub fn measured(test: &Speedtest, up: bool) -> Option<u64> {
    test.runs
        .iter()
        .filter(|r| r.up == up && r.error.is_none() && r.bits_per_second > 0)
        .filter_map(|r| Some((r.frame?, r.bits_per_second)))
        .min_by_key(|(frame, _)| *frame)
        .map(|(_, bps)| bps)
}

/// The shaper of one tunnel, as far as the status tells it.
#[derive(Debug, Clone)]
pub struct Tunnel {
    /// The interface.
    pub port: String,
    /// The peer, as the network calls it.
    pub peer: String,
    /// The setting `shape`.
    pub setting: Shape,
    /// What was measured towards the peer.
    pub measured: Option<u64>,
    /// Lifted while the tunnel is measured.
    pub lifted: bool,
    /// How to measure it, for a tunnel not measured yet.
    pub hint: String,
}

impl Tunnel {
    /// For the status, with its root qdisc (other than the kernel's
    /// default) and why this kernel has no cake.
    pub fn status(&self, state: &ShapeState, index: Option<u32>) -> ShaperStatus {
        let note = |text: String| ShaperStatus {
            note: Some(text),
            ..ShaperStatus::default()
        };
        let root = index.and_then(|i| state.roots.get(&i));
        match (root, self.measured) {
            (Some(root), _) if !root.ours() => note(format!(
                "a root qdisc of someone else is on {} ({}): wanderlan leaves it alone",
                self.port,
                root.describe()
            )),
            (Some(root), measured) => ShaperStatus {
                rate_bps: root.rate.map(|bytes| bytes.saturating_mul(8)),
                note: measured
                    .filter(|_| self.setting == Shape::Auto)
                    .map(|bps| format!("{SHAPE_AUTO_PERCENT} % of {} measured", format_rate(bps))),
                drops: Some(root.counts.drops),
                ecn_marks: root.counts.ecn_marks,
            },
            (None, _) if self.lifted => note("lifted while the tunnel is measured".into()),
            (None, _) if state.unavailable.is_some() => note(format!(
                "{}: the setting shape has no effect",
                state.unavailable.as_deref().unwrap_or_default()
            )),
            (None, _) if state.error.is_some() => note(format!(
                "the qdiscs cannot be read: {}",
                state.error.as_deref().unwrap_or_default()
            )),
            (None, None) if self.setting == Shape::Auto => {
                note(format!("not measured yet ({})", self.hint))
            }
            (None, _) => note("not in place yet".into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use wanderlan_core::api::SpeedRun;
    use wanderlan_core::sys::shape::{CAKE_HANDLE, QdiscCounts, RootQdisc};

    use super::*;

    fn run(frame: Option<u16>, up: bool, bps: u64) -> SpeedRun {
        SpeedRun {
            frame,
            up,
            bits_per_second: bps,
            sent: None,
            arrived: None,
            busiest_core: None,
            error: None,
        }
    }

    #[test]
    fn the_frames_that_fit_the_path_count() {
        let test = Speedtest {
            peer: "b".into(),
            address: "10.0.0.2".into(),
            seconds: 1,
            pmtu: Some(1400),
            runs: vec![
                run(None, true, 900),
                run(Some(1514), true, 500),
                run(Some(1514), false, 600),
                run(Some(1364), true, 450),
                run(Some(1364), false, 0),
            ],
        };
        assert_eq!(measured(&test, true), Some(450));
        assert_eq!(
            measured(&test, false),
            Some(600),
            "where the fitting failed"
        );
    }

    #[test]
    fn the_status_says_why_there_is_none() {
        let ours = RootQdisc {
            kind: "cake".into(),
            handle: CAKE_HANDLE,
            rate: Some(56_250_000),
            counts: QdiscCounts {
                drops: 3,
                ecn_marks: Some(7),
            },
        };
        let mut t = Tunnel {
            port: "vxb".into(),
            peer: "b".into(),
            setting: Shape::Auto,
            measured: Some(500_000_000),
            lifted: false,
            hint: "`wanderlan speedtest b`".into(),
        };
        let mut state = ShapeState {
            roots: [(7, ours.clone())].into(),
            ..ShapeState::default()
        };
        assert_eq!(
            t.status(&state, Some(7)).text(),
            "cake at 450mbit (90 % of 500mbit measured); 3 packets dropped, 7 marked with ECN"
        );
        let theirs = RootQdisc {
            kind: "fq_codel".into(),
            handle: 0x1_0000,
            ..ours
        };
        state.roots.insert(7, theirs);
        assert_eq!(
            t.status(&state, Some(7)).text(),
            "none: a root qdisc of someone else is on vxb (fq_codel 1:): wanderlan leaves it alone"
        );
        t.measured = None;
        assert_eq!(
            t.status(&state, None).text(),
            "none: not measured yet (`wanderlan speedtest b`)"
        );
        t.lifted = true;
        assert_eq!(
            t.status(&state, None).text(),
            "none: lifted while the tunnel is measured"
        );
    }
}
