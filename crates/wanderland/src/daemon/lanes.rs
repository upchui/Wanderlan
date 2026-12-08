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
        if let Some(why) = &self.runtime.wg_unavailable {
            return one(why);
        }
        if let Some(why) = &self.runtime.bpf_unavailable {
            return one(why);
        }
        if let Some(why) = &self.lanes_refused {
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
        // 2 + the lane), which yields to the ports of the other networks
        // and to the network's own control port.
        let tunnel = cfg.tunnel_port();
        let control = cfg.control_port();
        let owners = self.host.port_owners(&self.network);
        for lane in 1..lanes::LANES_MAX {
            let fewer = match config::lane_port_for(tunnel, lane) {
                None => Some(format!(
                    "the tunnel port {tunnel} leaves no port for lane {lane}"
                )),
                Some(port) if port == control => {
                    Some(format!("UDP {port} is the control port of this site"))
                }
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
            Some((lane, why, at)) if *lane < cap.n && at.elapsed() < FAILURE_PAUSE => LaneCap {
                n: *lane,
                fewer: Some(format!(
                    "lane {lane} failed: {why}; tried again in {} min",
                    FAILURE_PAUSE
                        .saturating_sub(at.elapsed())
                        .as_secs()
                        .div_ceil(60)
                )),
            },
            _ => cap,
        }
    }

    /// How many lanes this box can build for its tunnel to `peer`, where
    /// it has the part `role`: the box's cap, one while a failure rule
    /// pauses the lanes of the tunnel, and one at the lane server where
    /// connection tracking takes the packets of its WireGuard port
    /// (`skip_conntrack = "off"`): the kernel's NAT drops the socket the
    /// lane server's program chose for a tracked packet (its check that
    /// early demux found the right one takes the reply's port for the
    /// socket's, and an unconnected socket has none), and UDP hands it to
    /// lane 0.
    pub(super) fn tunnel_lane_cap(&self, peer: SiteId, role: lanes::Role, now: Instant) -> LaneCap {
        if let Some((until, why)) = self.lane_paused.get(&peer)
            && *until > now
        {
            return LaneCap {
                n: 1,
                fewer: Some(format!(
                    "lanes off for {} min more: {why}",
                    until.saturating_duration_since(now).as_secs().div_ceil(60)
                )),
            };
        }
        if role == lanes::Role::Server
            && self.runtime.conntrack
            && self
                .config
                .as_ref()
                .is_some_and(|c| c.local.skip_conntrack == config::ConntrackSkip::Off)
        {
            return LaneCap {
                n: 1,
                fewer: Some(
                    "skip_conntrack is off and this site is the lane server: the kernel's NAT would hand the lanes' packets to lane 0"
                        .to_string(),
                ),
            };
        }
        self.lane_cap()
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
        if self
            .lane_failure
            .as_ref()
            .is_some_and(|(l, _, at)| l <= lane && at.elapsed() < FAILURE_PAUSE)
        {
            return;
        }
        self.events.warn(format!(
            "WireGuard lane {lane} of network \"{}\" failed, this site offers {} lane{} for {} min: {why}",
            self.network,
            lane,
            if *lane == 1 { "" } else { "s" },
            FAILURE_PAUSE.as_secs() / 60
        ));
        self.lane_failure = Some((*lane, why.clone(), Instant::now()));
        if self.refresh_lane_offers() {
            self.publish();
        }
    }

    /// What a reconcile left of the lanes' programs: the marks in place
    /// (a lane peer of the lane client gets its endpoint with its mark,
    /// right after: one more reconcile), and whether the box can run lanes
    /// at all (else it offers one).
    pub(super) fn lanes_applied(&mut self, applied: wanderlan_core::datapath::LanesApplied) {
        if applied.marked != self.runtime.lane_marked {
            self.runtime.lane_marked = applied.marked;
            self.lanes_again = true;
        }
        if applied.refused != self.lanes_refused {
            match &applied.refused {
                Some(why) => self.events.warn(format!(
                    "This site offers one WireGuard lane per tunnel: {why}"
                )),
                None => debug!("the programs of the lanes are in place again"),
            }
            self.lanes_refused = applied.refused;
            if self.refresh_lane_offers() {
                self.publish();
            }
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
                let role = lanes::role(t.kind, cfg.self_id(), t.peer.id);
                let cap = self.tunnel_lane_cap(t.peer.id, role, now);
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
        let before: BTreeMap<SiteId, u8> = offers
            .keys()
            .map(|peer| (*peer, self.runtime.lanes_built(*peer)))
            .collect();
        self.runtime.lane_offers = offers;
        // Fewer lanes from here: the devices of the others stay a while
        // ([`KEEP_AFTER_DROP`]), until the peer heard it and stopped
        // sending there.
        let until = Instant::now() + KEEP_AFTER_DROP;
        for (peer, built) in before {
            if self.runtime.lanes_agreed(peer) < built {
                self.runtime.lanes_kept.insert(peer, built);
                self.lane_kept_until.insert(peer, until);
            }
        }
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
        // Nothing set at either end (a box that sets nothing follows, and
        // offers what it could build): no lanes to show.
        let theirs_set = theirs.is_some_and(|t| t.n > 1 && !t.follow);
        let own_set = own.n > 1 && !own.follow;
        if set.is_none() && !own_set && !theirs_set && self.runtime.lanes_agreed(peer) <= 1 {
            return None;
        }
        let cfg = self.config.as_ref()?;
        let kind = topology::tunnels_for(&cfg.network, cfg.self_id())
            .into_iter()
            .find(|t| t.peer.id == peer)?
            .kind;
        let role = lanes::role(kind, cfg.self_id(), peer);
        let wanted = set.unwrap_or_else(|| theirs.map_or(1, |t| t.n));
        let cap = self.tunnel_lane_cap(peer, role, Instant::now());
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
                    set_secs: self
                        .lane_set
                        .get(&(peer, l.lane))
                        .map(|at| at.elapsed().as_secs()),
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
        // A lane device just made took its reverse path filtering from
        // `default` when the reconcile read it, and udev may set its own
        // right after (`net.ipv4.conf.*.rp_filter`): the lanes deliver as
        // the filtering now says.
        let strict = wanderlan_core::sys::lanes::rp_strict(std::path::Path::new(
            wanderlan_core::sys::breakout::SYSCTL_ROOT,
        ));
        if strict != self.runtime.lanes_rp_strict {
            self.runtime.lanes_rp_strict = strict;
            again = true;
        }
        // A failed lane is tried again after its pause.
        if self
            .lane_failure
            .as_ref()
            .is_some_and(|(_, _, at)| at.elapsed() >= FAILURE_PAUSE)
        {
            self.lane_failure = None;
            if self.refresh_lane_offers() {
                self.publish();
                again = true;
            }
        }
        // Lanes kept after a drop go once the peer had time to hear it.
        let kept = self.lane_kept_until.len();
        self.lane_kept_until.retain(|_, until| *until > now);
        if self.lane_kept_until.len() != kept {
            let until = &self.lane_kept_until;
            self.runtime
                .lanes_kept
                .retain(|peer, _| until.contains_key(peer));
            again = true;
        }
        // What is kept of lanes that no tunnel has any more goes.
        let tunnels: BTreeMap<SiteId, &wanderlan_core::desired::LaneTunnelSpec> =
            spec.lane_tunnels.iter().map(|t| (t.peer, t)).collect();
        self.runtime.lane_ports.retain(|(peer, _), _| {
            tunnels
                .get(peer)
                .is_some_and(|t| t.role == lanes::Role::Client)
        });
        self.lane_tx
            .retain(|(peer, _), _| tunnels.contains_key(peer));
        // At the lane server, where each client's lane comes from (a new
        // port there is a new path: the pacer's lane law starts anew).
        let mut endpoints = BTreeMap::new();
        for t in spec
            .lane_tunnels
            .iter()
            .filter(|t| t.role == lanes::Role::Server)
        {
            for l in spec.lanes.iter().filter(|l| l.lane < t.lanes) {
                let port = l
                    .peers
                    .iter()
                    .find(|p| p.peer == t.peer)
                    .and_then(|p| devices.get(&l.lane)?.1.peer(&p.set.public_key))
                    .and_then(|s| s.endpoint)
                    .map(|e| e.port());
                if let Some(port) = port {
                    endpoints.insert((t.peer, l.lane), port);
                }
            }
        }
        if endpoints != self.lane_endpoints {
            self.lane_endpoints = endpoints;
            again = true;
        }
        again |= self.lane_first(spec);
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
            // The next try takes new ports on the wire (the path of these
            // may be what failed).
            if matches!(failure, crate::lanes::Failure::NoHandshake(_)) {
                self.forget_lane_ports(peer);
            }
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
        let wanted = spec
            .lane_tunnels
            .iter()
            .filter(|t| t.role == lanes::Role::Client)
            .any(|t| (1..t.lanes).any(|l| !self.runtime.lane_ports.contains_key(&(t.peer, l))));
        if !wanted {
            return false;
        }
        let path = self.paths.lanes();
        let mut file = self.read_lane_ports();
        let unix = unix_now();
        // What is too old to take again goes from the file.
        for kept in file.peers.values_mut() {
            kept.retain(|k| unix.saturating_sub(k.t) < crate::lanes::PORTS_MAX_AGE.as_secs());
        }
        file.peers.retain(|_, kept| !kept.is_empty());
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

    /// The ports file of the lanes, as it is (empty where it is not).
    fn read_lane_ports(&self) -> crate::lanes::PortsFile {
        crate::files::read_optional(&self.paths.lanes())
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default()
    }

    /// The tunnel to `peer` takes new ports on the wire for its lanes next
    /// time: none kept, here or in the file.
    fn forget_lane_ports(&mut self, peer: SiteId) {
        self.runtime.lane_ports.retain(|(p, _), _| *p != peer);
        let mut file = self.read_lane_ports();
        if file.peers.remove(&peer.to_string()).is_some()
            && let Ok(text) = serde_json::to_string_pretty(&file)
            && let Err(e) = crate::files::write_atomic(&self.paths.lanes(), &text)
        {
            debug!("{e:#}");
        }
    }

    /// The lane each tunnel's new flows take before the weights: the one
    /// with the least round trip by its lane law, where one is clearly
    /// below lane 0's (by max(1 ms, 4 %): the steering's program changes
    /// with it). Whether it changed.
    fn lane_first(&mut self, spec: &WgSpec) -> bool {
        let mut first = BTreeMap::new();
        for t in &spec.lane_tunnels {
            let laws = self
                .pacer
                .status(&t.tunnel)
                .map(|s| s.lanes)
                .unwrap_or_default();
            let rtt = |lane: u8| laws.iter().find(|l| l.lane == lane)?.rtt_min_ms;
            let best = std::iter::once(0)
                .chain(t.live.iter().copied())
                .filter_map(|l| Some((l, rtt(l)?)))
                .min_by(|a, b| a.1.total_cmp(&b.1));
            let now = self
                .runtime
                .lane_first
                .get(&t.peer)
                .copied()
                .filter(|l| t.live.contains(l))
                .unwrap_or(0);
            let lane = match (best, rtt(now)) {
                (Some((lane, r)), Some(now_rtt)) if r + (0.04 * now_rtt).max(1.0) < now_rtt => lane,
                (Some((lane, _)), None) => lane,
                _ => now,
            };
            if lane != 0 {
                first.insert(t.peer, lane);
            }
        }
        if first == self.runtime.lane_first {
            return false;
        }
        self.runtime.lane_first = first;
        true
    }

    /// The weights of the steering of each tunnel with live lanes
    /// ([`wanderlan_core::sys::lanes::Weights`]), a new generation every
    /// watch: a new flow goes to the live lane with the fewest connections
    /// (those that sent data in the last second, as the pacer counts them
    /// per lane, and the new flows of this generation), a lane on a slower
    /// path counting one more; among as many, to the one that sent the
    /// least since the last watch ([`weights`]). Connections of the same
    /// size thus go round the lanes, one each, and a short one lands where
    /// the least waits.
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
                lanes.push(LaneLoad {
                    lane,
                    rate,
                    connections: law.and_then(|l| l.connections).unwrap_or(0),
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

/// How long a tunnel keeps the devices of lanes it no longer agrees on:
/// two rounds of the probes that tell the peer.
const KEEP_AFTER_DROP: std::time::Duration = std::time::Duration::from_secs(12);

/// Seconds since the epoch.
fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// A live lane at the weights: what it sent lately (KiB/s, WireGuard's
/// counters: all its traffic), its connections (as the pacer counts them:
/// TCP that sent data in the last second) and its least round trip (ms).
#[derive(Debug, Clone, Copy, PartialEq)]
struct LaneLoad {
    lane: u8,
    rate: u32,
    connections: u32,
    rtt_ms: Option<f64>,
}

/// The steering's score and step of each lane: the fewer connections the
/// more score, one [`STEP`] each, one more for a lane whose least round
/// trip is not within max(2 ms, 8 %) of the least of the lanes (a lane
/// whose round trip is not known yet counts as near: it gets flows to
/// learn it); below one step, the less it sent the more. Each new flow
/// takes a step off its lane's score until the next weights: new flows
/// go round the lanes with the fewest connections, the least busy first.
fn weights(lanes: &[LaneLoad]) -> Vec<(u32, u32)> {
    let least = lanes
        .iter()
        .filter_map(|l| l.rtt_ms)
        .fold(f64::INFINITY, f64::min);
    let busiest = lanes.iter().map(|l| l.rate).max().unwrap_or(0);
    lanes
        .iter()
        .map(|l| {
            let far = l
                .rtt_ms
                .is_some_and(|r| r > least + (0.08 * least).max(2.0));
            let n = l
                .connections
                .saturating_add(u32::from(far))
                .min(MOST_CONNECTIONS);
            // Below a step: how much less than the busiest lane it sent.
            let idle = if busiest == 0 {
                STEP - 1
            } else {
                let share = u64::from(busiest - l.rate) * u64::from(STEP - 1) / u64::from(busiest);
                u32::try_from(share).unwrap_or(STEP - 1)
            };
            (SCORE - n * STEP + idle, STEP)
        })
        .collect()
}

/// The score of a lane without connections.
const SCORE: u32 = 1 << 24;
/// What a connection takes off its lane's score.
const STEP: u32 = 1 << 12;
/// The most connections a lane's score tells apart (its score stays above
/// a step: the program's sums stay positive).
const MOST_CONNECTIONS: u32 = SCORE / STEP - 2;

#[cfg(test)]
mod weight_tests {
    use super::*;

    fn load(lane: u8, rate: u32, connections: u32, rtt_ms: Option<f64>) -> LaneLoad {
        LaneLoad {
            lane,
            rate,
            connections,
            rtt_ms,
        }
    }

    /// The lane a new flow takes after `new` new flows per lane.
    fn pick(w: &[(u32, u32)], new: [u8; 4]) -> u8 {
        let mut weights = wanderlan_core::sys::lanes::Weights::default();
        for (i, (score, step)) in w.iter().enumerate() {
            weights.score[i] = *score;
            weights.step[i] = *step;
        }
        let live: Vec<u8> = (0..w.len()).filter_map(|i| u8::try_from(i).ok()).collect();
        weights.choose(&live, new)
    }

    /// New connections go round the lanes: four at once one per lane, the
    /// fifth to the least busy; a lane with more connections gets new ones
    /// only once the others have as many.
    #[test]
    fn new_flows_go_to_the_lane_with_the_fewest_connections() {
        let idle = [
            load(0, 0, 0, Some(20.0)),
            load(1, 0, 0, Some(20.5)),
            load(2, 0, 0, Some(21.0)),
            load(3, 0, 0, None),
        ];
        let w = weights(&idle);
        let mut new = [0u8; 4];
        let mut order = Vec::new();
        for _ in 0..8 {
            let l = pick(&w, new);
            new[usize::from(l)] += 1;
            order.push(l);
        }
        assert_eq!(order, [0, 1, 2, 3, 0, 1, 2, 3]);
        // Lane 1 has three connections, the others one: the next three new
        // ones go to 0, 2 and 3 (the least busy of them first).
        let w = weights(&[
            load(0, 30_000, 1, Some(20.0)),
            load(1, 40_000, 3, Some(20.0)),
            load(2, 10_000, 1, Some(20.0)),
            load(3, 20_000, 1, Some(20.0)),
        ]);
        let mut new = [0u8; 4];
        let mut order = Vec::new();
        for _ in 0..4 {
            let l = pick(&w, new);
            new[usize::from(l)] += 1;
            order.push(l);
        }
        assert_eq!(order, [2, 3, 0, 2]);
    }

    /// A lane on a slower path counts one connection more; one the laws do
    /// not know yet counts as near.
    #[test]
    fn a_lane_on_a_slower_path_counts_one_connection_more() {
        let w = weights(&[
            load(0, 0, 0, Some(24.0)),
            load(1, 0, 0, Some(30.0)),
            load(2, 0, 0, None),
        ]);
        assert_eq!(w[0], (SCORE + STEP - 1, STEP));
        assert_eq!(w[1], (SCORE - STEP + STEP - 1, STEP));
        assert_eq!(w[2], (SCORE + STEP - 1, STEP));
        let mut new = [0u8; 4];
        let mut order = Vec::new();
        for _ in 0..5 {
            let l = pick(&w, new);
            new[usize::from(l)] += 1;
            order.push(l);
        }
        assert_eq!(order, [0, 2, 0, 1, 2]);
        // As many connections as there are: still below the program's sums.
        let w = weights(&[load(0, 0, u32::MAX, Some(24.0)), load(1, 0, 0, Some(40.0))]);
        assert!(w[0].0 >= STEP);
    }
}
