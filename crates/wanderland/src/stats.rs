//! Throughput of the interfaces (tunnels and trunk), sampled from the
//! interface counters (`/proc/net/dev`: the byte counters of every
//! interface, without a dump of everything netlink knows of each), and of
//! every VLAN on every bridge port, sampled from the bridge's per-VLAN
//! counters.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use tokio::task::JoinHandle;
use wanderlan_core::sys::NetOps as _;
use wanderlan_core::sys::linux::LinuxSystem;
use wanderlan_core::sys::observe::{ObserveOps as _, VlanCounters};

/// Sampling interval.
pub const INTERVAL: Duration = Duration::from_secs(2);

/// Receive and transmit rate in bit/s per interface.
pub type Rates = Arc<RwLock<BTreeMap<String, (u64, u64)>>>;

/// The traffic per VLAN, shared between the sampler and the API.
pub type VlanRates = Arc<RwLock<VlanTraffic>>;

/// How long after the last request the counters per VLAN are still read
/// (nobody watching: no dump every 2 s).
const VLAN_WATCH: Duration = Duration::from_secs(10);

/// The traffic per VLAN as sampled last.
#[derive(Debug, Clone, Default)]
pub struct VlanTraffic {
    /// Per port name and VLAN: rates and counters.
    pub rates: BTreeMap<(String, u16), VlanRate>,
    /// When it was sampled.
    pub at: Option<Instant>,
    /// The same on the wall clock (ms since the Unix epoch), once there are
    /// rates (the first sample has none).
    pub at_ms: Option<u64>,
    /// When someone asked for it last.
    pub wanted: Option<Instant>,
}

impl VlanTraffic {
    /// True if the sample is recent enough to answer with.
    pub fn is_fresh(&self) -> bool {
        self.at.is_some_and(|at| at.elapsed() < INTERVAL * 2)
    }
}

/// The counters of one sample without one before it (rates 0): an answer
/// before the sampler has caught up.
pub fn counters_only(
    counters: &[VlanCounters],
    name_of: impl Fn(u32) -> Option<String>,
) -> BTreeMap<(String, u16), VlanRate> {
    vlan_rates(counters, &VlanSample::new(), 0.0, name_of)
}

/// The traffic of one VLAN on one port.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VlanRate {
    /// Receive rate in bit/s.
    pub rx_bps: u64,
    /// Transmit rate in bit/s.
    pub tx_bps: u64,
    /// The counters.
    pub counters: VlanCounters,
}

/// The VLAN counters of one sample, by port index and VLAN.
type VlanSample = BTreeMap<(u32, u16), VlanCounters>;

/// Hardware or kernel receive counters, before adding traffic of the relay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rx {
    pub bytes: u64,
    pub packets: u64,
}

/// Receive counters and bytes sent of every interface, from the text of
/// `/proc/net/dev`: `<name>: <rx bytes> <rx packets> … (8 columns) <tx
/// bytes> …`.
fn dev_counters(text: &str) -> Vec<(String, Rx, u64)> {
    text.lines()
        .filter_map(|line| {
            let (name, values) = line.split_once(':')?;
            let values: Vec<u64> = values
                .split_whitespace()
                .map(|v| v.parse().ok())
                .collect::<Option<_>>()?;
            let rx = Rx {
                bytes: *values.first()?,
                packets: *values.get(1)?,
            };
            Some((name.trim().to_string(), rx, *values.get(8)?))
        })
        .collect()
}

/// Bit/s from two byte counters `secs` apart (0 if the counter went back).
fn rate(new: u64, old: u64, secs: f64) -> u64 {
    #[allow(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss
    )]
    let bps = (new.saturating_sub(old) as f64 * 8.0 / secs.max(0.001)) as u64;
    bps
}

/// The VLAN rates from two samples `secs` apart; ports are named by
/// `name_of` (index → name), unknown ones are left out.
fn vlan_rates(
    now: &[VlanCounters],
    before: &VlanSample,
    secs: f64,
    name_of: impl Fn(u32) -> Option<String>,
) -> BTreeMap<(String, u16), VlanRate> {
    now.iter()
        .filter_map(|c| {
            let name = name_of(c.port)?;
            let (rx_bps, tx_bps) = before.get(&(c.port, c.vid)).map_or((0, 0), |b| {
                (
                    rate(c.rx_bytes, b.rx_bytes, secs),
                    rate(c.tx_bytes, b.tx_bytes, secs),
                )
            });
            Some((
                (name, c.vid),
                VlanRate {
                    rx_bps,
                    tx_bps,
                    counters: *c,
                },
            ))
        })
        .collect()
}

/// What the lane relay moved for each tunnel as sampled last: per device,
/// out and back (bytes since the start).
type RelaySample = BTreeMap<String, (u64, u64)>;

/// Adds what the lane relay moved for each tunnel between two samples
/// `secs` apart to the rates of its device (receive: what came back from
/// the peer, transmit: what went out to it): a connection the relay
/// splits does not pass the device's counters (those of the bridge per
/// VLAN count it: no addition there). A tunnel the sample before lacks
/// adds nothing yet (its bytes since the start are no rate).
fn add_relay(
    rates: &mut BTreeMap<String, (u64, u64)>,
    before: &RelaySample,
    now: &RelaySample,
    secs: f64,
) {
    for (key, (out, back)) in now {
        let Some((out_before, back_before)) = before.get(key) else {
            continue;
        };
        let e = rates.entry(key.clone()).or_default();
        e.0 = e.0.saturating_add(rate(*back, *back_before, secs));
        e.1 = e.1.saturating_add(rate(*out, *out_before, secs));
    }
}

/// The relay's bytes per device.
fn relay_sample(tunnels: &[crate::relay::TunnelBytes]) -> RelaySample {
    tunnels
        .iter()
        .map(|t| (t.device.clone(), (t.out, t.back)))
        .collect()
}

/// Starts the sampler. `relay` tells what the lane relay moved for each
/// tunnel ([`crate::relay::Relay::tunnel_bytes`]): the traffic of a
/// tunnel counts it beside that of its device.
pub fn spawn(
    sys: LinuxSystem,
    rates: Rates,
    vlans: VlanRates,
    history: crate::history::SharedHistory,
    relay: impl Fn() -> Vec<crate::relay::TunnelBytes> + Send + 'static,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut last: BTreeMap<String, (Instant, u64, u64)> = BTreeMap::new();
        let mut last_vlans: Option<(Instant, VlanSample)> = None;
        let mut last_relay: Option<(Instant, RelaySample)> = None;
        let mut ticker = tokio::time::interval(INTERVAL);
        // After a stall, no burst of ticks with tiny intervals (noisy rates).
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            let Ok(text) = std::fs::read_to_string("/proc/net/dev") else {
                continue;
            };
            let now = Instant::now();
            let mut out = BTreeMap::new();
            let mut next = BTreeMap::new();
            let devices = dev_counters(&text);
            crate::tuning::observe(now, &devices);
            for (name, received, tx_bytes) in devices {
                let rx_bytes = received.bytes;
                if let Some((then, rx, tx)) = last.get(&name) {
                    let secs = now.duration_since(*then).as_secs_f64();
                    out.insert(
                        name.clone(),
                        (rate(rx_bytes, *rx, secs), rate(tx_bytes, *tx, secs)),
                    );
                }
                next.insert(name, (now, rx_bytes, tx_bytes));
            }
            last = next;
            let relayed = relay_sample(&relay());
            if let Some((then, before)) = &last_relay {
                let secs = now.duration_since(*then).as_secs_f64();
                add_relay(&mut out, before, &relayed, secs);
            }
            last_relay = Some((now, relayed));
            if let Ok(mut h) = history.write() {
                h.record(crate::history::now_ms(), &out);
            }
            if let Ok(mut r) = rates.write() {
                *r = out;
            }
            // Per VLAN only while someone watches; only ports of a bridge
            // have such counters.
            let watched = vlans
                .read()
                .ok()
                .and_then(|v| v.wanted)
                .is_some_and(|w| w.elapsed() < VLAN_WATCH);
            if !watched {
                last_vlans = None;
                continue;
            }
            let counters = match sys.vlan_stats().await {
                Ok(c) => c,
                Err(e) => {
                    tracing::debug!("{e}");
                    Vec::new()
                }
            };
            // The names of the ports (only while someone watches).
            let links = sys.links().await.unwrap_or_default();
            let secs = last_vlans
                .as_ref()
                .map_or(0.0, |(then, _)| now.duration_since(*then).as_secs_f64());
            let before = last_vlans.map(|(_, b)| b).unwrap_or_default();
            let names: HashMap<u32, &str> =
                links.iter().map(|l| (l.index, l.name.as_str())).collect();
            let name_of = |index: u32| names.get(&index).map(|n| (*n).to_string());
            let out = vlan_rates(&counters, &before, secs, name_of);
            last_vlans = Some((
                now,
                counters.iter().map(|c| ((c.port, c.vid), *c)).collect(),
            ));
            if let Ok(mut v) = vlans.write() {
                v.rates = out;
                v.at = Some(now);
                v.at_ms = (secs > 0.0).then(crate::history::now_ms);
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_byte_counters_of_every_interface_are_read() {
        let text = "Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo:  123456     100    0    0    0     0          0         0   123456     100    0    0    0     0       0          0
vx-buero: 98765432 70000 0 3 0 0 0 12 4321 50 0 0 0 0 0 0
";
        assert_eq!(
            dev_counters(text),
            [
                (
                    "lo".to_string(),
                    Rx {
                        bytes: 123_456,
                        packets: 100
                    },
                    123_456
                ),
                (
                    "vx-buero".to_string(),
                    Rx {
                        bytes: 98_765_432,
                        packets: 70_000
                    },
                    4321
                ),
            ]
        );
    }

    #[test]
    fn what_the_relay_moved_counts_to_the_tunnel() {
        let tunnel = |out, back| crate::relay::TunnelBytes {
            device: "vx-office".into(),
            out,
            back,
        };
        let before = relay_sample(&[tunnel(1_000, 500)]);
        let now = relay_sample(&[tunnel(251_000, 125_500)]);
        // The device itself carried 1 Mbit/s each way meanwhile.
        let mut rates = BTreeMap::from([("vx-office".to_string(), (1_000_000, 1_000_000))]);
        add_relay(&mut rates, &before, &now, 2.0);
        assert_eq!(rates["vx-office"], (1_500_000, 2_000_000));
        // A tunnel new to the relay (or back): its bytes since the start
        // are no rate.
        let mut rates = BTreeMap::new();
        add_relay(&mut rates, &BTreeMap::new(), &now, 2.0);
        assert!(rates.is_empty());
    }

    #[test]
    fn vlan_rates_from_two_samples() {
        let c = |vid, rx_bytes, tx_bytes| VlanCounters {
            port: 3,
            vid,
            rx_bytes,
            tx_bytes,
            ..VlanCounters::default()
        };
        let before = BTreeMap::from([((3, 20), c(20, 1000, 0))]);
        let now = [
            c(20, 3000, 500),
            c(30, 100, 0),
            VlanCounters {
                port: 9,
                ..c(20, 1, 1)
            },
        ];
        let name_of = |i: u32| (i == 3).then(|| "vx-buero".to_string());
        let got = vlan_rates(&now, &before, 2.0, name_of);
        assert_eq!(got.len(), 2, "port 9 is unknown");
        let r = got[&("vx-buero".to_string(), 20)];
        assert_eq!((r.rx_bps, r.tx_bps), (8000, 2000));
        assert_eq!(r.counters.rx_bytes, 3000);
        // A VLAN seen the first time has no rate yet.
        let r = got[&("vx-buero".to_string(), 30)];
        assert_eq!((r.rx_bps, r.tx_bps), (0, 0));
    }
}
