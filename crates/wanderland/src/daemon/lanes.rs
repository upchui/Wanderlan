//! The WireGuard lanes of the encrypted tunnels ([`wanderlan_core::lanes`]):
//! what this box offers per tunnel, and what the peers offer.

use std::collections::BTreeMap;

use tracing::debug;
use wanderlan_core::identity::SiteId;
use wanderlan_core::lanes::{self, LaneOffer};
use wanderlan_core::{config, topology};

use super::Controller;

/// How many lanes this box can build for its tunnels, and why not more
/// where it is fewer than [`lanes::LANES_MAX`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct LaneCap {
    pub n: u8,
    pub fewer: Option<String>,
}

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
        // Each lane takes a port of its own on the box (the tunnel port +
        // 2 + the lane), which yields to the ports of the other networks.
        let Some(cfg) = &self.config else {
            return one("this site has no configuration");
        };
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
                return LaneCap { n: lane, fewer };
            }
        }
        match &self.lane_failure {
            Some((lane, why)) => LaneCap {
                n: *lane,
                fewer: Some(format!("lane {lane} failed: {why}")),
            },
            None => LaneCap {
                n: lanes::LANES_MAX,
                fewer: None,
            },
        }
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
        let cap = self.lane_cap();
        topology::tunnels_for(&cfg.network, cfg.self_id())
            .into_iter()
            .filter(|t| cfg.network.tunnel_encrypted(cfg.self_id(), t.peer.id))
            .map(|t| (t.peer.id, LaneOffer::new(None, cap.n)))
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
}
