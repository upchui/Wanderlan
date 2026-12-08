//! The WireGuard lanes of the encrypted tunnels ([`wanderlan_core::lanes`]):
//! what this box offers per tunnel and what the peers offer, the health of
//! the lanes (which take new flows), the pauses of the two failure rules,
//! and the lanes in the status.

use std::collections::BTreeMap;
use tokio::time::Instant;

use tracing::debug;
use wanderlan_core::api;
use wanderlan_core::desired::WgSpec;
use wanderlan_core::identity::SiteId;
use wanderlan_core::lanes::{self, LaneOffer};
use wanderlan_core::sys::{LinkState, NetOps as _, WgDevice};
use wanderlan_core::{config, topology};

use super::Controller;
use crate::lanes::{FAILURE_PAUSE, LaneSample, TunnelSample};

/// How many lanes this box can build for a tunnel, and why not more where
/// it is fewer than [`lanes::LANES_MAX`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct LaneCap {
    pub n: u8,
    pub fewer: Option<String>,
}

/// The lane devices of a network as read, by lane: up, and the device.
pub(super) type LaneDevices = BTreeMap<u8, (bool, WgDevice)>;

impl Controller {
    /// How many lanes this box can build for every tunnel of the network.
    pub(super) fn lane_cap(&self) -> LaneCap {
        let one = |why: &str| LaneCap {
            n: 1,
            fewer: Some(why.to_string()),
        };
        if !lanes::DATAPATH {
            return one(lanes::OFFER_NO_DATAPATH);
        }
        if let Some(why) = &self.runtime.wg_unavailable {
            return one(why);
        }
        if let Some(why) = &self.runtime.bpf_unavailable {
            return one(why);
        }
        if let Some(dev) = &self.lane_gro_list {
            return one(&format!(
                "{dev} has rx-gro-list on (a list of packets comes in as one, the lanes' programs would rewrite only its first)"
            ));
        }
        if self.runtime.wg_private.is_none() {
            return one("this site has no WireGuard key");
        }
        let Some(cfg) = &self.config else {
            return one("this site has no configuration");
        };
        let mut cap = LaneCap {
            n: lanes::LANES_MAX,
            fewer: None,
        };
        // Each lane takes a port of its own on the box (the tunnel port +
        // 2 + the lane), which yields to the ports of the other networks.
        let tunnel = cfg.tunnel_port();
        let owners = self.host.port_owners(&self.network);
        for lane in 1..lanes::LANES_MAX {
            let fewer = match config::lane_port_for(tunnel, lane) {
                None => Some(format!(
                    "the tunnel port {tunnel} leaves no port for lane {lane}"
                )),
                Some(port) => owners
                    .get(&port)
                    .map(|n| format!("UDP {port} belongs to network \"{n}\"")),
            };
            if fewer.is_some() {
                cap = LaneCap { n: lane, fewer };
                break;
            }
        }
        match &self.lane_failure {
            Some((lane, why)) if *lane < cap.n => LaneCap {
                n: *lane,
                fewer: Some(format!("lane {lane} failed: {why}")),
            },
            _ => cap,
        }
    }

    /// How many lanes this box can build for its tunnel to `peer`: the
    /// box's cap, one while a failure rule pauses the lanes of the tunnel.
    pub(super) fn tunnel_lane_cap(&self, peer: SiteId, now: Instant) -> LaneCap {
        match self.lane_paused.get(&peer) {
            Some((until, why)) if *until > now => LaneCap {
                n: 1,
                fewer: Some(format!(
                    "lanes off for {} min more: {why}",
                    until.saturating_duration_since(now).as_secs().div_ceil(60)
                )),
            },
            _ => self.lane_cap(),
        }
    }

    /// What is set here for the tunnel to `peer` (`None`: nothing, follow
    /// the other end).
    pub(super) fn lane_setting(&self, peer: SiteId) -> Option<u8> {
        self.config.as_ref()?.local.lanes(peer)
    }

    /// The lanes of the network that failed in the last reconcile (by
    /// lane): this box offers fewer from the lowest on.
    pub(super) fn lanes_failed(&mut self, failed: &BTreeMap<u8, String>) {
        let Some((lane, why)) = failed.first_key_value() else {
            return;
        };
        if self.lane_failure.as_ref().is_some_and(|(l, _)| l <= lane) {
            return;
        }
        self.events.warn(format!(
            "WireGuard lane {lane} of network \"{}\" failed, this site offers {} lane{} from now on: {why}",
            self.network,
            lane,
            if *lane == 1 { "" } else { "s" }
        ));
        self.lane_failure = Some((*lane, why.clone()));
        if self.refresh_lane_offers() {
            self.publish();
        }
    }

    /// What this box offers of lanes to each peer of an encrypted tunnel.
    pub(super) fn lane_offers(&self) -> BTreeMap<SiteId, LaneOffer> {
        let Some(cfg) = &self.config else {
            return BTreeMap::new();
        };
        let now = Instant::now();
        topology::tunnels_for(&cfg.network, cfg.self_id())
            .into_iter()
            .filter(|t| cfg.network.tunnel_encrypted(cfg.self_id(), t.peer.id))
            .map(|t| {
                let cap = self.tunnel_lane_cap(t.peer.id, now);
                (
                    t.peer.id,
                    LaneOffer::new(self.lane_setting(t.peer.id), cap.n),
                )
            })
            .collect()
    }

    /// Takes this box's offers anew ([`Self::lane_offers`]); whether they
    /// changed (the probes tell the peers).
    pub(super) fn refresh_lane_offers(&mut self) -> bool {
        let offers = self.lane_offers();
        if offers == self.runtime.lane_offers {
            return false;
        }
        self.runtime.lane_offers = offers;
        true
    }

    /// A peer offers `offer` of lanes for its tunnel (`None`: it says
    /// nothing): reconciles where the agreement changes.
    pub(super) async fn peer_lanes(&mut self, peer: SiteId, offer: Option<LaneOffer>) {
        let before = self.runtime.lanes_agreed(peer);
        match offer {
            Some(offer) => self.runtime.peer_lanes.insert(peer, offer),
            None => self.runtime.peer_lanes.remove(&peer),
        };
        let now = self.runtime.lanes_agreed(peer);
        if now != before {
            debug!(
                "\"{}\" offers {offer:?} WireGuard lanes: {now} agreed",
                self.peer_label(peer)
            );
            self.reconcile().await;
        }
    }

    /// Reads the lane devices of the network `spec` (among `links`).
    pub(super) async fn read_lane_devices(
        &self,
        spec: &WgSpec,
        links: &[LinkState],
    ) -> LaneDevices {
        let mut out = BTreeMap::new();
        for link in links {
            let Some((tag, lane)) = topology::lane_of_name(&link.name) else {
                continue;
            };
            if topology::wireguard_name(tag) != spec.name
                || !wanderlan_core::desired::is_owner_alias(link.alias.as_deref())
            {
                continue;
            }
            match self.sys.wireguard(link.index).await {
                Ok(Some(device)) => {
                    out.insert(lane, (link.admin_up, device));
                }
                Ok(None) => {}
                Err(e) => debug!("{e}"),
            }
        }
        out
    }

    /// The lanes of the tunnel to `peer` for the status, where either end
    /// offers more than one or something is set here; `devices` as read.
    pub(super) fn lanes_status(
        &self,
        peer: SiteId,
        spec: &WgSpec,
        devices: &LaneDevices,
    ) -> Option<api::LanesStatus> {
        let own = self.runtime.lane_offers.get(&peer).copied()?;
        let theirs = self.runtime.peer_lanes.get(&peer).copied();
        let set = self.lane_setting(peer);
        if own.n <= 1 && theirs.is_none_or(|t| t.n <= 1 || t.follow) && set.is_none() {
            return None;
        }
        let cfg = self.config.as_ref()?;
        let kind = topology::tunnels_for(&cfg.network, cfg.self_id())
            .into_iter()
            .find(|t| t.peer.id == peer)?
            .kind;
        let role = lanes::role(kind, cfg.self_id(), peer);
        let wanted = set.unwrap_or_else(|| theirs.map_or(1, |t| t.n));
        let cap = self.tunnel_lane_cap(peer, Instant::now());
        let lanes = spec
            .lanes
            .iter()
            .filter_map(|l| {
                let p = l.peers.iter().find(|p| p.peer == peer)?;
                let state = devices
                    .get(&l.lane)
                    .and_then(|(_, d)| d.peer(&p.set.public_key));
                Some(api::LaneStatus {
                    lane: l.lane,
                    state: self
                        .lane_health
                        .state(peer, l.lane)
                        .map_or("waiting", crate::lanes::LaneState::as_str)
                        .to_string(),
                    port: l.listen_port,
                    wire_port: self.runtime.lane_ports.get(&(peer, l.lane)).copied(),
                    endpoint: (role == lanes::Role::Server)
                        .then(|| state.and_then(|s| s.endpoint).map(|e| e.to_string()))
                        .flatten(),
                    handshake_secs: state
                        .and_then(|s| s.handshake)
                        .map(|t| t.elapsed().unwrap_or_default().as_secs()),
                    rx_bytes: state.map_or(0, |s| s.rx_bytes),
                    tx_bytes: state.map_or(0, |s| s.tx_bytes),
                    weak: self.lane_weak.contains_key(&(peer, l.lane)),
                    rerolls: self.lane_rerolls.count(peer, l.lane),
                })
            })
            .collect();
        Some(api::LanesStatus {
            offer: own.n,
            follow: own.follow,
            set,
            peer_offer: theirs.map(|t| t.n),
            peer_follow: theirs.is_some_and(|t| t.follow),
            agreed: self.runtime.lanes_agreed(peer),
            role: role.as_str().to_string(),
            fewer: (own.n < wanted.min(lanes::LANES_MAX))
                .then_some(cap.fewer)
                .flatten(),
            lanes,
        })
    }

    /// The health of the lanes, with the WireGuard watch: which lanes of
    /// each tunnel take new flows (a change reconciles: the steering
    /// follows), and the failure rules, which pause the lanes of a tunnel
    /// for [`FAILURE_PAUSE`].
    pub(super) async fn tick_lanes(
        &mut self,
        spec: &WgSpec,
        links: &[LinkState],
        base: Option<&WgDevice>,
        devices: &LaneDevices,
    ) {
        let now = Instant::now();
        let mut again = self.gro_list_seen(links);
        again |= self.choose_lane_ports(spec);
        if let Some(index) = links.iter().find(|l| l.name == spec.name).map(|l| l.index) {
            self.write_lane_weights(spec, index, base, devices, now);
        }
        let mut tunnels = BTreeMap::new();
        for t in &spec.lane_tunnels {
            let Some(lane0) = spec.peer(t.peer) else {
                continue;
            };
            let state0 = base.and_then(|d| d.peer(&lane0.set.public_key));
            let lanes = spec
                .lanes
                .iter()
                .filter(|l| l.lane < t.lanes)
                .filter_map(|l| {
                    let p = l.peers.iter().find(|p| p.peer == t.peer)?;
                    let set_at = self
                        .lane_set
                        .get(&(t.peer, l.lane))
                        .copied()
                        .unwrap_or(self.started)
                        .into_std();
                    let sample = devices.get(&l.lane).and_then(|(up, d)| {
                        let s = d.peer(&p.set.public_key)?;
                        Some(LaneSample {
                            device_up: *up,
                            handshake_ago: s.handshake.map(|h| h.elapsed().unwrap_or_default()),
                            rx: s.rx_bytes,
                            tx: s.tx_bytes,
                        })
                    });
                    Some((l.lane, (set_at, sample)))
                })
                .collect();
            tunnels.insert(
                t.peer,
                TunnelSample {
                    role: t.role,
                    lane0_up: state0
                        .and_then(|s| s.handshake)
                        .is_some_and(|h| h.elapsed().unwrap_or_default() < crate::lanes::ADMIT),
                    lane0_endpoint: state0.and_then(|s| s.endpoint),
                    lanes,
                },
            );
        }
        let tick = self.lane_health.tick(now.into_std(), &tunnels);
        let mut offers_changed = false;
        for (peer, failure) in tick.failures {
            let why = failure.reason();
            self.events.warn(format!(
                "WireGuard lanes to \"{}\" off for {} min: {why}",
                self.peer_label(peer),
                FAILURE_PAUSE.as_secs() / 60
            ));
            self.lane_paused.insert(peer, (now + FAILURE_PAUSE, why));
            offers_changed = true;
        }
        // A pause that ended.
        let before = self.lane_paused.len();
        self.lane_paused.retain(|_, (until, _)| *until > now);
        offers_changed |= self.lane_paused.len() != before;
        if offers_changed && self.refresh_lane_offers() {
            self.publish();
            again = true;
        }
        let live = self.lane_health.live();
        if tick.changed || live != self.runtime.lanes_live {
            self.runtime.lanes_live = live;
            again = true;
        }
        if again {
            self.reconcile().await;
        }
    }

    /// Looks for an interface with `rx-gro-list` on (not one of wanderlan):
    /// whether that changed what this box offers.
    fn gro_list_seen(&mut self, links: &[LinkState]) -> bool {
        let seen = links
            .iter()
            .filter(|l| {
                l.admin_up && l.oper_up && l.link_type != wanderlan_core::sys::ARPHRD_LOOPBACK
            })
            .filter(|l| !wanderlan_core::reconcile::is_owned(l))
            .find(|l| crate::offload::features(&l.name).is_ok_and(|f| f.get("rx-gro-list").active))
            .map(|l| l.name.clone());
        if seen == self.lane_gro_list {
            return false;
        }
        self.lane_gro_list = seen;
        if self.refresh_lane_offers() {
            self.publish();
        }
        true
    }

    /// The ports on the wire of the lanes this box is the lane client of
    /// that have none: one kept from before where young enough, else one
    /// at random in 49152–65535 that nothing on the box binds and no
    /// network of wanderlan takes. Whether any was chosen (the lane peers
    /// get their endpoints with it).
    fn choose_lane_ports(&mut self, spec: &WgSpec) -> bool {
        let path = self.paths.lanes();
        let mut file: crate::lanes::PortsFile = crate::files::read_optional(&path)
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default();
        let unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let owners = self.host.port_owners(&self.network);
        let mut chosen = false;
        for t in spec
            .lane_tunnels
            .iter()
            .filter(|t| t.role == lanes::Role::Client)
        {
            let key = t.peer.to_string();
            let kept = file.young(&key, unix);
            for lane in 1..t.lanes {
                if self.runtime.lane_ports.contains_key(&(t.peer, lane)) {
                    continue;
                }
                let taken: Vec<u16> = self.runtime.lane_ports.values().copied().collect();
                let free = |port: u16| {
                    !taken.contains(&port)
                        && !owners.contains_key(&port)
                        && std::net::UdpSocket::bind(("0.0.0.0", port)).is_ok()
                };
                let port = kept.get(&lane).copied().filter(|p| free(*p)).or_else(|| {
                    (0..32).find_map(|_| {
                        let r = crate::random::bytes::<2>().ok()?;
                        let port = 49152 + u16::from_ne_bytes(r) % 16384;
                        free(port).then_some(port)
                    })
                });
                let Some(port) = port else {
                    continue;
                };
                debug!(
                    "WireGuard lane {lane} to \"{}\" takes port {port} on the wire",
                    self.peer_label(t.peer)
                );
                self.runtime.lane_ports.insert((t.peer, lane), port);
                let peer = file.peers.entry(key.clone()).or_default();
                peer.retain(|k| k.lane != lane);
                peer.push(crate::lanes::KeptPort {
                    lane,
                    port,
                    score_bps: 0.0,
                    base_rtt_ms: 0.0,
                    t: unix,
                });
                chosen = true;
            }
        }
        if chosen
            && let Ok(text) = serde_json::to_string_pretty(&file)
            && let Err(e) = crate::files::write_atomic(&path, &text)
        {
            debug!("{e:#}");
        }
        chosen
    }

    /// The weights of the steering of each tunnel with live lanes
    /// ([`wanderlan_core::sys::lanes::Weights`]), a new generation every
    /// watch: each live lane's score is its room, what its lane law says
    /// it carries (before it has one: a ceiling) less the rate it sent
    /// since the last watch (all its traffic, from WireGuard's counters),
    /// weighed by its round trip ([`weights`]), so that new flows go where
    /// there is room near the least round trip.
    fn write_lane_weights(
        &mut self,
        spec: &WgSpec,
        index: u32,
        base: Option<&WgDevice>,
        devices: &LaneDevices,
        now: Instant,
    ) {
        use wanderlan_core::sys::lanes::{Weights, kernel_maps};
        if spec.lane_tunnels.iter().all(|t| t.live.is_empty()) {
            return;
        }
        let maps = match kernel_maps() {
            Ok(maps) => maps,
            Err(e) => {
                debug!("{e}");
                return;
            }
        };
        self.lane_gen = self.lane_gen.wrapping_add(1).max(1);
        for t in &spec.lane_tunnels {
            let Some(lane0) = spec.peer(t.peer) else {
                continue;
            };
            let mut w = Weights {
                generation: self.lane_gen,
                ..Weights::default()
            };
            let sent = |lane: u8| -> Option<u64> {
                if lane == 0 {
                    return base?.peer(&lane0.set.public_key).map(|s| s.tx_bytes);
                }
                let key = spec
                    .lane(lane)?
                    .peers
                    .iter()
                    .find(|p| p.peer == t.peer)?
                    .set
                    .public_key;
                devices.get(&lane)?.1.peer(&key).map(|s| s.tx_bytes)
            };
            // What the pacer's lane laws measured of each lane.
            let laws = self
                .pacer
                .status(&t.tunnel)
                .map(|s| s.lanes)
                .unwrap_or_default();
            let live: Vec<u8> = std::iter::once(0).chain(t.live.iter().copied()).collect();
            let mut lanes = Vec::with_capacity(live.len());
            for &lane in &live {
                let rate = sent(lane).map_or(0, |tx| {
                    let before = self.lane_tx.insert((t.peer, lane), (now, tx));
                    before.map_or(0, |(at, b)| {
                        let secs = now.saturating_duration_since(at).as_secs_f64();
                        if secs > 0.0 {
                            ((tx.saturating_sub(b) as f64 / secs) / 1024.0) as u32
                        } else {
                            0
                        }
                    })
                });
                let law = laws.iter().find(|l| l.lane == lane);
                lanes.push(LaneRoom {
                    lane,
                    rate,
                    cap: law
                        .and_then(|l| l.bandwidth_bps)
                        .map(|bps| u32::try_from(bps / 8 / 1024).unwrap_or(u32::MAX)),
                    rtt_ms: law.and_then(|l| l.rtt_min_ms),
                });
            }
            for (lane, (score, step)) in lanes.iter().zip(weights(&lanes)) {
                let i = usize::from(lane.lane.min(3));
                w.score[i] = score;
                w.step[i] = step;
            }
            if let Err(e) = maps.set_weights(index, t.inner, &w) {
                debug!("{e}");
            }
        }
    }
}

/// The room the steering gives a lane that sends nothing, KiB/s (about
/// 8 Gbit/s): above what one lane carries.
const CEILING_KIB: u32 = 1 << 20;

/// A live lane at the weights: what it sent lately (KiB/s, WireGuard's
/// counters: all its traffic), what its law says it carries (KiB/s; `None`:
/// no law yet) and its least round trip (ms).
#[derive(Debug, Clone, Copy, PartialEq)]
struct LaneRoom {
    lane: u8,
    rate: u32,
    cap: Option<u32>,
    rtt_ms: Option<f64>,
}

/// The steering's score and step of each lane (delta §3.6): its room (what
/// its law says it carries, else the ceiling, less what it sent) times f,
/// 1 where its least round trip is within max(2 ms, 8 %) of the least of
/// the lanes, else 1/4 (a lane on a slower path gets new flows only where
/// it has four times the room: new flows, small ones above all, go to the
/// lanes near the least round trip); each new flow takes an eighth of its
/// cap times f off its score until the next weights.
fn weights(lanes: &[LaneRoom]) -> Vec<(u32, u32)> {
    let least = lanes
        .iter()
        .filter_map(|l| l.rtt_ms)
        .fold(f64::INFINITY, f64::min);
    lanes
        .iter()
        .map(|l| {
            let near = l
                .rtt_ms
                .is_none_or(|r| r <= least + (0.08 * least).max(2.0));
            let cap = l.cap.unwrap_or(CEILING_KIB);
            let room = cap.saturating_sub(l.rate);
            let (score, step) = match (near, l.cap) {
                (true, Some(cap)) => (room, (cap / 8).max(1)),
                (false, Some(cap)) => (room / 4, (cap / 32).max(1)),
                (true, None) => (room, STEP_KIB),
                (false, None) => (room / 4, STEP_KIB / 4),
            };
            (score, step)
        })
        .collect()
}

/// What each new flow takes off its lane's score until the next weights,
/// KiB/s (about 128 Mbit/s): a lane that sends that much more than
/// another gets one new flow less.
const STEP_KIB: u32 = 16 << 10;

#[cfg(test)]
mod weight_tests {
    use super::*;

    fn room(lane: u8, rate: u32, cap: Option<u32>, rtt_ms: Option<f64>) -> LaneRoom {
        LaneRoom {
            lane,
            rate,
            cap,
            rtt_ms,
        }
    }

    /// New flows go where the room is, near the least round trip: a lane
    /// 6 ms slower needs four times the room for the same score; before the
    /// laws know a lane, the ceiling less what it sent.
    #[test]
    fn the_weights_are_the_room_near_the_least_round_trip() {
        let w = weights(&[
            room(0, 10_000, Some(40_000), Some(24.0)),
            room(1, 0, Some(45_000), Some(30.0)),
            room(2, 30_000, Some(40_000), Some(25.0)),
        ]);
        assert_eq!(w[0], (30_000, 5_000));
        assert_eq!(w[1], (11_250, 1_406));
        assert_eq!(w[2], (10_000, 5_000));
        let w = weights(&[room(0, 100, None, None), room(1, 0, None, Some(20.0))]);
        assert_eq!(w[0], (CEILING_KIB - 100, STEP_KIB));
        assert_eq!(w[1], (CEILING_KIB, STEP_KIB));
    }
}
