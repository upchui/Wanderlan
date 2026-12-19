//! The shapers of the tunnels on the daemon's side (setting `shape`, see
//! `wanderlan_core::sys::shape`): what was measured through each tunnel
//! towards its peer (the capacity `auto` shapes below), the shapers lifted
//! while a tunnel is measured, and the status of each tunnel's shaper.
//!
//! A measurement through a shaped tunnel would see the shaper's rate, not
//! the tunnel's (and `auto` would then shape ever lower): while a speed
//! test or calibration sends through a tunnel, from this box or from the
//! peer, its shaper is lifted ([`Lifted`]), and it comes back
//! [`LIFT_GRACE`] after the last measurement. What was measured is kept for
//! the next start ([`load`], [`save`]).

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;
use wanderlan_core::api::{ShaperStatus, SpeedRun, Speedtest};
use wanderlan_core::config::{SHAPE_AUTO_PERCENT, Shape, format_rate};
use wanderlan_core::identity::SiteId;
use wanderlan_core::mtu::Encap;
use wanderlan_core::sys::shape::{Owner, ShapeState};

use crate::daemon::Input;

/// A lifted shaper comes back at the latest after this, should nobody say
/// that the measurement ended (a speed test takes a few minutes at most).
const LIFT_MAX: Duration = Duration::from_secs(600);
/// ... and this long after a measurement ended: the next one of a
/// calibration, a few seconds later, still finds it lifted.
const LIFT_GRACE: Duration = Duration::from_secs(10);
/// How long a measurement waits for the shaper to go.
const LIFT_WAIT: Duration = Duration::from_secs(5);

/// The shapers lifted while their tunnel is measured: how many
/// measurements hold each, and until when.
#[derive(Debug, Default)]
pub struct Lifts(BTreeMap<SiteId, (usize, Instant)>);

impl Lifts {
    /// A measurement of the tunnel to `peer` begins.
    pub fn lift(&mut self, peer: SiteId) {
        let now = Instant::now();
        let (holders, until) = self.0.entry(peer).or_insert((0, now));
        *holders += 1;
        *until = now + LIFT_MAX;
    }

    /// One ended: once none holds it any more, the shaper comes back after
    /// [`LIFT_GRACE`].
    pub fn release(&mut self, peer: SiteId) {
        if let Some((holders, until)) = self.0.get_mut(&peer) {
            *holders = holders.saturating_sub(1);
            if *holders == 0 {
                *until = (Instant::now() + LIFT_GRACE).min(*until);
            }
        }
    }

    /// A measurement of the tunnel to `peer` runs, or ended within the
    /// grace (the next of a calibration may follow).
    pub fn holds(&self, peer: SiteId) -> bool {
        self.0.contains_key(&peer)
    }

    /// The peers whose shaper comes back at `now`.
    pub fn expired(&mut self, now: Instant) -> Vec<SiteId> {
        let back: Vec<SiteId> = self
            .0
            .iter()
            .filter(|(_, (_, until))| *until <= now)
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
    gone: bool,
}

impl Lifted {
    /// Lifts it, and waits (a moment at most) until it is gone.
    pub async fn take(inputs: &mpsc::Sender<Input>, peer: SiteId) -> Self {
        let (ready, gone) = oneshot::channel();
        let gone = inputs.send(Input::Unshape { peer, ready }).await.is_ok()
            && matches!(tokio::time::timeout(LIFT_WAIT, gone).await, Ok(Ok(true)));
        Self {
            peer,
            inputs: inputs.clone(),
            gone,
        }
    }

    /// The shaper is gone (or there was none): what is measured meanwhile is
    /// the tunnel's rate, not the shaper's. Else (it could not be removed,
    /// or not in time) `auto` must not take it.
    pub fn gone(&self) -> bool {
        self.gone
    }
}

impl Drop for Lifted {
    fn drop(&mut self) {
        // (Lost where the queue is full: it comes back after LIFT_MAX.)
        let _ = self.inputs.try_send(Input::Reshape { peer: self.peer });
    }
}

/// What TCP carried in a speed test (`up`: towards the peer), bit/s; none
/// where it failed.
pub fn tcp_of(runs: &[SpeedRun], up: bool) -> Option<u64> {
    runs.iter()
        .find(|r| r.frame.is_none() && r.up == up && r.error.is_none())
        .map(|r| r.bits_per_second)
        .filter(|bps| *bps > 0)
}

/// The Ethernet header of the frames in a tunnel (the test frames have no
/// VLAN tag).
const ETHERNET: u64 = 14;

/// `bps` of frames of `frame` bytes through a tunnel wrapped as `encap`
/// (its family, inside WireGuard or not), in bit/s of its tunnel packets
/// on the transport: the outer IP packets, as the shapers count them (see
/// `wanderlan_core::sys::shape`).
pub fn on_the_wire(bps: u64, frame: u16, encap: Encap) -> u64 {
    let frame = u64::from(frame).max(ETHERNET + 1);
    let packet = frame - ETHERNET + u64::from(encap.overhead());
    u64::try_from(u128::from(bps) * u128::from(packet) / u128::from(frame)).unwrap_or(u64::MAX)
}

/// What `shape = "auto"` takes of `bps` measured through a tunnel of
/// `family` with frames of `frame` bytes, where TCP carried `tcp` the same
/// way ([`on_the_wire`]): nothing where nothing arrived, and an error (why)
/// where it collapsed under the test frames: they were `lost` on the way
/// (see [`crate::speedtest::frames_lost`]), and less than half of TCP's
/// rate arrived (a router or policer that gave way under them: the tunnel
/// carries more than that). Where nearly all of them arrived, nothing gave
/// way, however far below TCP: the sender sent no more (single frames cost
/// a box more than TCP with its offloads). Where the sender `limited`
/// them so ([`wanderlan_core::api::SpeedRun::sender_limited`]) below TCP
/// through a plain tunnel, TCP's rate counts as that of the frames: the
/// way carried at least that, and a plain tunnel costs a box next to
/// nothing (VXLAN with the offloads of the card). Through WireGuard the
/// frames' rate stays: the encryption costs a box more than the frames,
/// and its TCP did not pay it.
pub fn for_auto(
    bps: u64,
    lost: bool,
    limited: bool,
    frame: u16,
    encap: Encap,
    tcp: Option<u64>,
) -> Result<Option<u64>, String> {
    match tcp {
        _ if bps == 0 => Ok(None),
        Some(tcp) if lost && bps.saturating_mul(2) < tcp => Err(format!(
            "{} through the tunnel, {} over TCP",
            format_rate(bps),
            format_rate(tcp)
        )),
        Some(tcp) if limited && !lost && !encap.wireguard => {
            Ok(Some(on_the_wire(bps.max(tcp), frame, encap)))
        }
        _ => Ok(Some(on_the_wire(bps, frame, encap))),
    }
}

/// What a speed test measured through the tunnel (`up`: towards the peer)
/// for `shape = "auto"` ([`for_auto`]): with the frames that fit the path
/// where those were measured (TCP is clamped to them), else with full ones.
pub fn measured(test: &Speedtest, up: bool, encap: Encap) -> Result<Option<u64>, String> {
    let tunnel = test
        .runs
        .iter()
        .filter(|r| r.up == up && r.error.is_none() && r.bits_per_second > 0)
        .filter_map(|r| Some((r.frame?, r)))
        .min_by_key(|(frame, _)| *frame);
    let tcp = tcp_of(&test.runs, up);
    tunnel.map_or(Ok(None), |(frame, run)| {
        let lost = crate::speedtest::frames_lost(run);
        for_auto(
            run.bits_per_second,
            lost,
            run.sender_limited,
            frame,
            encap,
            tcp,
        )
    })
}

/// What was measured through the tunnels towards each peer (bit/s), as
/// kept in `path` (nothing where it is missing or unreadable).
pub fn load(path: &Path) -> BTreeMap<SiteId, u64> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
}

/// Keeps it in `path` for the next start (removes the file where nothing
/// was measured).
pub fn save(path: &Path, measured: &BTreeMap<SiteId, u64>) -> anyhow::Result<()> {
    if measured.is_empty() {
        return match std::fs::remove_file(path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        };
    }
    crate::files::write_atomic(path, &serde_json::to_string_pretty(measured)?)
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
        // (wanderlan's fq, the pacer, is no shaper.)
        let root = index
            .and_then(|i| state.roots.get(&i))
            .filter(|r| r.owner() != Owner::Fq);
        match (root, self.measured) {
            (Some(root), _) if root.owner() == Owner::Foreign => note(format!(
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
                ..ShaperStatus::default()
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
    use wanderlan_core::mtu::Family;
    use wanderlan_core::sys::shape::{CAKE_HANDLE, FQ_HANDLE, FqOptions, QdiscCounts, RootQdisc};

    use super::*;

    fn run(frame: Option<u16>, up: bool, bps: u64) -> SpeedRun {
        SpeedRun {
            frame,
            up,
            bits_per_second: bps,
            sent: None,
            arrived: None,
            sender_limited: false,
            busiest_core: None,
            congestion: None,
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
            encrypted: false,
            mode: None,
            between_servers: false,
            port: None,
            runs: vec![
                run(None, true, 900),
                run(Some(1514), true, 500),
                run(Some(1514), false, 600),
                run(Some(1364), true, 450),
                run(Some(1364), false, 0),
            ],
        };
        // In bit/s of the tunnel packets: 1364 - 14 + 54 = 1404 bytes per
        // frame of 1364.
        assert_eq!(measured(&test, true, Family::V4.into()), Ok(Some(463)));
        assert_eq!(
            measured(&test, false, Family::V4.into()),
            Ok(Some(615)),
            "where the fitting failed"
        );
        assert_eq!(on_the_wire(1514, 1514, Family::V4.into()), 1554);
        assert_eq!(on_the_wire(1514, 1514, Family::V6.into()), 1574);
        // A TCP ACK of 66 bytes: a tunnel packet of 106.
        assert_eq!(on_the_wire(66, 66, Family::V4.into()), 106);
    }

    #[test]
    fn a_rate_that_collapsed_under_the_frames_is_not_taken() {
        let runs = |tunnel| Speedtest {
            peer: "b".into(),
            address: "10.0.0.2".into(),
            seconds: 5,
            pmtu: None,
            encrypted: false,
            mode: None,
            between_servers: false,
            port: None,
            runs: vec![
                run(None, true, 92_000_000),
                run(Some(1514), true, tunnel),
                run(None, false, 0),
                run(Some(1514), false, 100_000),
            ],
        };
        let v6: Encap = Family::V6.into();
        // Less through the tunnel than TCP: its encapsulation, a slower way.
        assert_eq!(measured(&runs(65_000_000), true, v6), Ok(Some(67_575_957)));
        // Less than half: it gave way under the frames.
        assert_eq!(
            measured(&runs(100_000), true, v6),
            Err("100kbit through the tunnel, 92mbit over TCP".into())
        );
        // Without a TCP rate to compare with: taken.
        assert_eq!(measured(&runs(1), false, v6).map(|m| m.is_some()), Ok(true));
        assert_eq!(for_auto(0, true, false, 1514, v6, Some(1)), Ok(None));
    }

    #[test]
    fn a_rate_whose_frames_all_arrived_is_taken_however_far_below_tcp() {
        // A box in front of a fast way: TCP with its offloads carries twice
        // what the sender gets out in single frames, and every one arrives.
        let counted = |sent, arrived| SpeedRun {
            sent: Some(sent),
            arrived: Some(arrived),
            ..run(Some(1364), true, 18_000_000_000)
        };
        let test = |frames| Speedtest {
            peer: "b".into(),
            address: "10.0.0.2".into(),
            seconds: 2,
            pmtu: Some(1400),
            encrypted: false,
            mode: None,
            between_servers: false,
            port: None,
            runs: vec![run(None, true, 38_000_000_000), frames],
        };
        let v4: Encap = Family::V4.into();
        assert_eq!(
            measured(&test(counted(3_000_000, 3_000_000)), true, v4),
            Ok(Some(on_the_wire(18_000_000_000, 1364, v4)))
        );
        // Nearly all (90 %): nothing gave way either.
        assert!(measured(&test(counted(3_000_000, 2_700_000)), true, v4).is_ok());
        // Fewer: it gave way under them.
        assert!(measured(&test(counted(3_000_000, 2_699_999)), true, v4).is_err());
        // The calibration says so of its runs.
        assert!(for_auto(100, false, false, 1364, v4, Some(1000)).is_ok_and(|m| m.is_some()));
        assert!(for_auto(100, true, false, 1364, v4, Some(1000)).is_err());
    }

    #[test]
    fn a_plain_tunnel_whose_sender_limited_the_frames_takes_tcp() {
        // The sending box got 18 Gbit/s out in single frames, all of them
        // arrived, and it sent slower than its pace: the way carried more,
        // as TCP showed.
        let limited = SpeedRun {
            sent: Some(3_000_000),
            arrived: Some(3_000_000),
            sender_limited: true,
            ..run(Some(1364), true, 18_000_000_000)
        };
        let test = |frames, encrypted| Speedtest {
            peer: "b".into(),
            address: "10.0.0.2".into(),
            seconds: 2,
            pmtu: Some(1400),
            encrypted,
            mode: None,
            between_servers: false,
            port: None,
            runs: vec![run(None, true, 38_000_000_000), frames],
        };
        let v4: Encap = Family::V4.into();
        assert_eq!(
            measured(&test(limited.clone(), false), true, v4),
            Ok(Some(on_the_wire(38_000_000_000, 1364, v4)))
        );
        // Above TCP: the frames' rate.
        let above = SpeedRun {
            bits_per_second: 40_000_000_000,
            ..limited.clone()
        };
        assert_eq!(
            measured(&test(above, false), true, v4),
            Ok(Some(on_the_wire(40_000_000_000, 1364, v4)))
        );
        // Through WireGuard: the frames' rate, as before.
        let wg = Encap {
            wireguard: true,
            ..v4
        };
        assert_eq!(
            measured(&test(limited, true), true, wg),
            Ok(Some(on_the_wire(18_000_000_000, 1364, wg)))
        );
        // Not limited by the sender (the way took no more at its pace):
        // the frames' rate.
        assert_eq!(
            for_auto(18_000_000_000, false, false, 1364, v4, Some(38_000_000_000)),
            Ok(Some(on_the_wire(18_000_000_000, 1364, v4)))
        );
        // Without TCP to compare with: the frames' rate.
        assert_eq!(
            for_auto(18_000_000_000, false, true, 1364, v4, None),
            Ok(Some(on_the_wire(18_000_000_000, 1364, v4)))
        );
    }

    #[test]
    fn the_shaper_stays_lifted_while_any_measurement_runs() {
        let peer = SiteId::provisional("b");
        let after_grace = || Instant::now() + LIFT_GRACE + Duration::from_secs(1);
        let mut lifts = Lifts::default();
        lifts.lift(peer);
        lifts.lift(peer);
        lifts.release(peer);
        assert!(
            lifts.expired(after_grace()).is_empty(),
            "one still measures"
        );
        lifts.release(peer);
        assert!(lifts.expired(Instant::now()).is_empty(), "the grace");
        assert_eq!(lifts.expired(after_grace()), [peer]);
    }

    #[test]
    fn what_was_measured_is_kept_for_the_next_start() {
        let dir = std::env::temp_dir().join(format!("wl-measured-{}", std::process::id()));
        let path = dir.join("measured.json");
        let measured = BTreeMap::from([
            (SiteId::provisional("b"), 450_000_000),
            (SiteId::provisional("c"), 90_000_000),
        ]);
        save(&path, &measured).unwrap();
        assert_eq!(load(&path), measured);
        save(&path, &BTreeMap::new()).unwrap();
        assert!(!path.exists(), "nothing measured: no file");
        assert!(load(&path).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_status_says_why_there_is_none() {
        let ours = RootQdisc {
            kind: "cake".into(),
            handle: CAKE_HANDLE,
            rate: Some(56_250_000),
            overhead: Some(54),
            diffserv: Some(wanderlan_core::sys::shape::CAKE_DIFFSERV_BESTEFFORT),
            fq: None,
            counts: QdiscCounts {
                drops: 3,
                ecn_marks: Some(7),
                ..Default::default()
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
        // wanderlan's fq, the pacer, is no shaper (nor its drops a shaper's).
        let pacer = RootQdisc {
            kind: "fq".into(),
            handle: FQ_HANDLE,
            rate: None,
            overhead: None,
            diffserv: None,
            fq: Some(FqOptions::default()),
            ..ours.clone()
        };
        state.roots.insert(7, pacer);
        assert_eq!(t.status(&state, Some(7)).text(), "none: not in place yet");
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
