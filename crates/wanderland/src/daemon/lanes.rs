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
        base: Option<&WgDevice>,
        devices: &LaneDevices,
    ) {
        let now = Instant::now();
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
        let mut again = false;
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
}
