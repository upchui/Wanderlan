//! The WireGuard lanes of the encrypted tunnels ([`wanderlan_core::lanes`]):
//! what this box offers per tunnel and what the peers offer, the health of
//! the lanes (which take new flows), the pauses of the two failure rules,
//! and the lanes in the status.

use std::collections::BTreeMap;
use tokio::time::Instant;

use tracing::debug;
use wanderlan_core::api;
use wanderlan_core::datapath::{LanesApplied, LanesRefused};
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
        if let Some(cap) = refused_cap(self.lanes_refused.as_ref(), Instant::now()) {
            return cap;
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
        // 2 + the lane), which yields to the ports of the other networks,
        // to the network's own control port and to any other program that
        // binds it (tried with a socket of its own where this network has
        // no lane device on it: its device would fail, and its lanes pause
        // for a while, again and again).
        let tunnel = cfg.tunnel_port();
        let control = cfg.control_port();
        let owners = self.host.port_owners(&self.network);
        let own = self.host.own_ports(&self.network);
        for lane in 1..lanes::LANES_MAX {
            let fewer = match config::lane_port_for(tunnel, lane) {
                None => Some(format!(
                    "the tunnel port {tunnel} leaves no port for lane {}",
                    lanes::number(lane)
                )),
                Some(port) if port == control => {
                    Some(format!("UDP {port} is the control port of this site"))
                }
                Some(port) => match owners.get(&port) {
                    Some(n) => Some(format!("UDP {port} belongs to network \"{n}\"")),
                    None if !own.contains(&port) && udp_port_in_use(port) => {
                        Some(format!("UDP {port} is in use on this box"))
                    }
                    None => None,
                },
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
                    "lane {} failed: {why}; tried again in {} min",
                    lanes::number(*lane),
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
    /// it has the part `role`: the box's cap (`cap`, [`Self::lane_cap`]),
    /// one while a failure rule pauses the lanes of the tunnel, and one at
    /// the lane server where connection tracking takes the packets of its
    /// WireGuard port (`skip_conntrack = "off"`): the kernel's NAT drops
    /// the socket the lane server's program chose for a tracked packet
    /// (its check that early demux found the right one takes the reply's
    /// port for the socket's, and an unconnected socket has none), and UDP
    /// hands it to lane 0.
    pub(super) fn tunnel_lane_cap(
        &self,
        peer: SiteId,
        role: lanes::Role,
        now: Instant,
        cap: &LaneCap,
    ) -> LaneCap {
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
                    "skip_conntrack is off and this site is the lane server: the kernel's NAT would hand the lanes' packets to lane 1"
                        .to_string(),
                ),
            };
        }
        cap.clone()
    }

    /// Whether this box runs the lane relay on its tunnel to `peer` (the
    /// relay bit of its lane offer, [`LaneOffer::relay`]; set at neither
    /// end, the tunnel has more than one lane only where both ends run
    /// it), else why not: the relay runs on the box ([`crate::relay`]), it
    /// serves this network (one of the box: the first by name with
    /// encrypted tunnels, [`crate::relay::Relay::serves`]), and the box
    /// shapes no tunnel (`shape`; the VLAN priority classes act in the
    /// shaper only): the relay's legs would pass by the shaper.
    pub(super) fn relay_on(&self, _peer: SiteId) -> Result<(), String> {
        let Some(relay) = &self.relay else {
            return Err("the lane relay does not run on this box".to_string());
        };
        relay.serves(&self.network)?;
        if self
            .config
            .as_ref()
            .is_some_and(|c| c.local.shape != config::Shape::Off)
        {
            return Err(
                "this box shapes its tunnels (shape), and the lane relay's connections would pass by the shaper"
                    .to_string(),
            );
        }
        Ok(())
    }

    /// Whether the lane relay runs on the tunnel to `peer`, else why not:
    /// both ends run it there ([`relayed`]).
    fn relayed(&self, peer: SiteId) -> Result<(), String> {
        relayed(
            self.relay_on(peer),
            self.runtime.peer_lanes.get(&peer).copied(),
        )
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
            "WireGuard lane {} of network \"{}\" failed, this site offers {} lane{} for {} min: {why}",
            lanes::number(*lane),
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
    /// at all (else it offers one, [`lanes_refusal`]).
    pub(super) fn lanes_applied(&mut self, applied: LanesApplied) {
        let before = self.lanes_refused.as_ref().map(|(why, _)| why.clone());
        self.lanes_refused = lanes_refusal(self.lanes_refused.take(), &applied, Instant::now());
        if applied.marked != self.runtime.lane_marked {
            self.runtime.lane_marked = applied.marked;
            self.lanes_again = true;
        }
        let now = self.lanes_refused.as_ref().map(|(why, _)| why);
        if now != before.as_ref() {
            match now {
                Some(why) => self.events.warn(format!(
                    "This site offers one WireGuard lane per tunnel: {why}"
                )),
                None => debug!("this site offers its WireGuard lanes again"),
            }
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
        let tunnels: Vec<_> = topology::tunnels_for(&cfg.network, cfg.self_id())
            .into_iter()
            .filter(|t| cfg.network.tunnel_encrypted(cfg.self_id(), t.peer.id))
            .collect();
        if tunnels.is_empty() {
            return BTreeMap::new();
        }
        let cap = self.lane_cap();
        tunnels
            .into_iter()
            .map(|t| {
                let role = lanes::role(t.kind, cfg.self_id(), t.peer.id);
                let cap = self.tunnel_lane_cap(t.peer.id, role, now, &cap);
                (
                    t.peer.id,
                    LaneOffer::new(self.lane_setting(t.peer.id), cap.n)
                        .with_relay(self.relay_on(t.peer.id).is_ok()),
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

    /// The lanes of the tunnel to `peer` for the status, of every encrypted
    /// tunnel (with one lane too: why it has no more); `devices` as read.
    pub(super) fn lanes_status(
        &self,
        peer: SiteId,
        spec: &WgSpec,
        devices: &LaneDevices,
    ) -> Option<api::LanesStatus> {
        let own = self.runtime.lane_offers.get(&peer).copied()?;
        let theirs = self.runtime.peer_lanes.get(&peer).copied();
        let set = self.lane_setting(peer);
        let cfg = self.config.as_ref()?;
        let kind = topology::tunnels_for(&cfg.network, cfg.self_id())
            .into_iter()
            .find(|t| t.peer.id == peer)?
            .kind;
        let role = lanes::role(kind, cfg.self_id(), peer);
        // What this site would offer were nothing in the way: the number
        // set here, else the most.
        let wanted = set.unwrap_or(lanes::LANES_MAX);
        let now = Instant::now();
        let cap = self.tunnel_lane_cap(peer, role, now, &self.lane_cap());
        let lanes = spec
            .lanes
            .iter()
            .filter_map(|l| {
                let p = l.peers.iter().find(|p| p.peer == peer)?;
                let state = devices
                    .get(&l.lane)
                    .and_then(|(_, d)| d.peer(&p.set.public_key));
                let failed = self.lane_health.failed(peer, l.lane, now.into_std());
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
                    failed: failed.map_or(0, |(n, _)| n),
                    retry_secs: failed.map(|(_, left)| left.as_secs()),
                })
            })
            .collect();
        Some(api::LanesStatus {
            offer: own.n,
            follow: own.follow,
            set,
            peer_offer: theirs.map(|t| t.n),
            peer_follow: theirs.is_some_and(|t| t.follow),
            relay: own.relay,
            relay_why: if own.relay {
                None
            } else {
                self.relay_on(peer).err()
            },
            peer_relay: theirs.is_some_and(|t| t.relay),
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
    /// follows), the rule that gives a lane without a handshake another
    /// port on the wire, and the failure rules, which pause the lanes of a
    /// tunnel for [`FAILURE_PAUSE`].
    pub(super) async fn tick_lanes(
        &mut self,
        spec: &WgSpec,
        (links, generation): (&[LinkState], Option<u64>),
        base: Option<&WgDevice>,
        devices: &LaneDevices,
    ) {
        let now = Instant::now();
        let mut again = self.gro_list_seen(links, generation);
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
        // The replies to the port a lane left go after their while, or
        // with the lane's port (`reroll_lane_port`).
        let old = self.runtime.lane_ports_old.len();
        let ports = &self.runtime.lane_ports;
        self.lane_old_until
            .retain(|key, until| *until > now && ports.contains_key(key));
        let until = &self.lane_old_until;
        self.runtime
            .lane_ports_old
            .retain(|key, _| until.contains_key(key));
        again |= self.runtime.lane_ports_old.len() != old;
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
            let (Some(lane0), Some(cfg)) = (spec.peer(t.peer), &self.config) else {
                continue;
            };
            let peer_port = self.runtime.tunnel_port_of(&cfg.network, t.peer);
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
                    ports: (spec.listen_port, config::wireguard_port_for(peer_port)),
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
            if failure == crate::lanes::Failure::NoHandshake {
                self.forget_lane_ports(peer);
            }
            offers_changed = true;
        }
        // A lane that failed alone takes a new port on the wire at once
        // (its 5-tuple may be what the path drops); it keeps its peer and
        // waits there, out of the steering, and the tunnel keeps its other
        // lanes and its agreement (the lanes are counted from lane 0 on:
        // one less would take the lanes above it with it).
        for f in tick.lanes_failed {
            self.events.warn(format!(
                "WireGuard lane {} to \"{}\": {}",
                lanes::number(f.lane),
                self.peer_label(f.peer),
                f.reason()
            ));
            again |= self.reroll_lane_port(f.peer, f.lane, now);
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
        if let Some(relay) = self.relay.clone() {
            relay.feed(&self.network, self.relay_input(spec, links));
            // The peers whose tunnels split into the relay changed: their
            // programs (B1, B2) follow.
            let hooks = relay.hooks();
            if hooks != self.relay_hooks {
                self.relay_hooks = hooks;
                again = true;
            }
            // The network the relay serves changed: the relay bit of the
            // offers follows.
            let claim = relay.claim();
            if claim != self.relay_claim {
                self.relay_claim = claim;
                if self.refresh_lane_offers() {
                    self.publish();
                    again = true;
                }
            }
        }
        if again {
            self.reconcile().await;
        }
    }

    /// What the lane relay needs of this network ([`crate::relay`]): its
    /// inner address, its lane devices, its tunnels with lanes that both
    /// ends relay on (the lanes live as the steering takes them, the MTU of
    /// the leg by the path to the peer; none where no tunnel has lanes yet:
    /// the network still counts for the relay's choice of the network it
    /// serves), and why those with lanes that do not.
    fn relay_input(&self, spec: &WgSpec, links: &[LinkState]) -> Option<crate::relay::NetInput> {
        let cfg = self.config.as_ref()?;
        let desired = self.derived().desired;
        // The tunnels with lanes that relay: a number set at an end gives a
        // tunnel its lanes without the relay too.
        let mut relaying = Vec::new();
        let mut unrelayed = BTreeMap::new();
        for t in &spec.lane_tunnels {
            match self.relayed(t.peer) {
                Ok(()) => relaying.push(t),
                Err(why) => {
                    unrelayed.insert(t.inner, why);
                }
            }
        }
        // The bridges of those, with the VLANs they carry (the
        // interception's veths).
        let mut segments: BTreeMap<u32, crate::relay::Segment> = BTreeMap::new();
        for t in &relaying {
            let Some(tunnel) = desired
                .as_ref()
                .and_then(|d| d.tunnels.iter().find(|x| x.name == t.tunnel))
            else {
                continue;
            };
            // (In the bridge of an earlier network where it shares one.)
            let on_box = self.on_box(&tunnel.bridge);
            let Some(bridge) = links.iter().find(|l| l.name == on_box) else {
                continue;
            };
            segments
                .entry(bridge.index)
                .or_insert_with(|| crate::relay::Segment {
                    mtu: bridge.mtu,
                    vlans: std::collections::BTreeSet::new(),
                })
                .vlans
                .extend(tunnel.vlans.keys().copied());
        }
        let mut devices: BTreeMap<u8, String> = spec
            .lanes
            .iter()
            .map(|l| (l.lane, l.name.clone()))
            .collect();
        devices.insert(0, spec.name.clone());
        // A tunnel's ports on this box (the splits of its peer need them
        // at the server's side).
        let ports_of = |name: &str| {
            let tunnel = desired.as_ref()?.tunnels.iter().find(|x| x.name == name)?;
            let index = |n: &str| links.iter().find(|l| l.name == n).map(|l| l.index);
            Some(crate::relay::TunnelPorts {
                bridge: index(self.on_box(&tunnel.bridge))?,
                vx: index(&tunnel.name)?,
                vlans: tunnel.vlans.keys().copied().collect(),
            })
        };
        let peers = relaying
            .into_iter()
            .filter_map(|t| {
                let site = cfg.network.site(t.peer)?;
                let v6 = cfg.reach(site).is_ipv6();
                Some(crate::relay::PeerInput {
                    tunnel: ports_of(&t.tunnel),
                    inner: t.inner,
                    role: t.role,
                    lanes: t.lanes,
                    live: t.live.clone(),
                    mtu: {
                        let mtu = wanderlan_core::relay::leg_mtu(
                            self.runtime.pmtu.get(&t.peer).copied(),
                            v6,
                        );
                        // PROTOTYPE (prototypes/relay-headers).
                        let on = std::env::var(wanderlan_core::relay::HEADERS_ENV);
                        if on.as_deref() == Ok("1") {
                            wanderlan_core::relay::leg_mtu_headers(mtu)
                        } else {
                            mtu
                        }
                    },
                    // (Read anew at every lanes tick: a change of
                    // local.toml holds without a restart.)
                    queue_ms: cfg.local.relay_queue(t.peer).ms(),
                    probed: self.probes.read().ok().and_then(|probes| {
                        let p = probes.get(&t.peer)?;
                        let rtt = std::time::Duration::try_from_secs_f64(p.rtt_ms? / 1e3).ok()?;
                        Some((p.last_reply_at?, rtt))
                    }),
                    round_trips: Some(self.asker.round_trips(t.peer)),
                })
            })
            .collect();
        Some(crate::relay::NetInput {
            own: spec.address,
            rp_strict: self.runtime.lanes_rp_strict,
            devices,
            peers,
            segments,
            unrelayed,
        })
    }

    /// Looks for an interface with `rx-gro-list` on (not one of wanderlan):
    /// whether that changed what this box offers. A few ioctls per
    /// interface: not again while the link watch's count `generation` of
    /// the links stays the same (a change of the features of an interface
    /// is a change it hears, `NETDEV_FEAT_CHANGE`), up to
    /// [`super::LINKS_WATCHED_TTL`].
    fn gro_list_seen(&mut self, links: &[LinkState], generation: Option<u64>) -> bool {
        let unchanged = self.lane_gro_list_at.is_some_and(|(at, seen)| {
            generation == Some(seen) && at.elapsed() < super::LINKS_WATCHED_TTL
        });
        if unchanged {
            return false;
        }
        self.lane_gro_list_at = generation.map(|g| (Instant::now(), g));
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
        let mut file = self.read_lane_ports();
        let unix = unix_now();
        // What is too old to take again goes from the file.
        for kept in file.peers.values_mut() {
            kept.retain(|k| unix.saturating_sub(k.t) < crate::lanes::PORTS_MAX_AGE.as_secs());
        }
        file.peers.retain(|_, kept| !kept.is_empty());
        let owners = self.host.port_owners(&self.network);
        let own = self.own_ports();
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
                let taken = self.taken_lane_ports();
                let Some(port) = free_lane_port(kept.get(&lane).copied(), &taken, &own, &owners)
                else {
                    continue;
                };
                debug!(
                    "WireGuard lane {} to \"{}\" takes port {port} on the wire",
                    lanes::number(lane),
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
        if chosen {
            self.write_lane_ports(&file);
        }
        chosen
    }

    /// The ports of this network on the box, bound now or not: every one of
    /// this site ([`config::ports_for`]), and those its last reconcile took.
    /// No lane takes one on the wire: the programs of the uplinks would take
    /// what comes back to it for the lane's.
    fn own_ports(&self) -> Vec<u16> {
        let mut ports: Vec<u16> = self.host.own_ports(&self.network).into_iter().collect();
        if let Some(cfg) = &self.config {
            let every = config::ports_for(cfg.control_port(), cfg.tunnel_port());
            ports.extend(every.map(|(_, port)| port));
        }
        ports
    }

    /// The ports on the wire the lanes take: their own, and those they
    /// left whose replies are still taken.
    fn taken_lane_ports(&self) -> Vec<u16> {
        self.runtime
            .lane_ports
            .values()
            .chain(self.runtime.lane_ports_old.values())
            .copied()
            .collect()
    }

    /// The ports file of the lanes, as it is (empty where it is not).
    fn read_lane_ports(&self) -> crate::lanes::PortsFile {
        crate::files::read_optional(&self.paths.lanes())
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default()
    }

    /// Writes the ports file of the lanes.
    fn write_lane_ports(&self, file: &crate::lanes::PortsFile) {
        if let Ok(text) = serde_json::to_string_pretty(file)
            && let Err(e) = crate::files::write_atomic(&self.paths.lanes(), &text)
        {
            debug!("{e:#}");
        }
    }

    /// The tunnel to `peer` takes new ports on the wire for its lanes next
    /// time: none kept, here or in the file.
    fn forget_lane_ports(&mut self, peer: SiteId) {
        self.runtime.lane_ports.retain(|(p, _), _| *p != peer);
        let mut file = self.read_lane_ports();
        if file.peers.remove(&peer.to_string()).is_some() {
            self.write_lane_ports(&file);
        }
    }

    /// Lane `lane` of the tunnel to `peer` takes another port on the wire
    /// at once, here and in the file (where none is free it keeps its
    /// own): its peer stays as it is (the lane device's peer knows the
    /// server's lane by its port on the server's box; only the programs of
    /// the uplinks rewrite to the port on the wire), so its next
    /// handshake leaves from the new port, and the lane server learns it
    /// from there. The replies to its old port are taken for it
    /// [`crate::lanes::OLD_PORT_KEPT`] longer: the lane server sends there
    /// until a packet from the new port reached it. Whether it took one
    /// (the programs follow).
    fn reroll_lane_port(&mut self, peer: SiteId, lane: u8, now: Instant) -> bool {
        let owners = self.host.port_owners(&self.network);
        // (Its own port is among those taken: never the same again.)
        let taken = self.taken_lane_ports();
        let Some(port) = free_lane_port(None, &taken, &self.own_ports(), &owners) else {
            return false;
        };
        debug!(
            "WireGuard lane {} to \"{}\" takes port {port} on the wire",
            lanes::number(lane),
            self.peer_label(peer)
        );
        if let Some(old) = self.runtime.lane_ports.insert((peer, lane), port) {
            self.runtime.lane_ports_old.insert((peer, lane), old);
            self.lane_old_until
                .insert((peer, lane), now + crate::lanes::OLD_PORT_KEPT);
        }
        let mut file = self.read_lane_ports();
        let kept = file.peers.entry(peer.to_string()).or_default();
        kept.retain(|k| k.lane != lane);
        kept.push(crate::lanes::KeptPort {
            lane,
            port,
            score_bps: 0.0,
            base_rtt_ms: 0.0,
            t: unix_now(),
        });
        self.write_lane_ports(&file);
        true
    }

    /// The lane each tunnel's new flows take before the weights
    /// ([`first_lane`]), by the least round trips the pacer measured.
    /// Whether it changed (the steering's program changes with it).
    fn lane_first(&mut self, spec: &WgSpec) -> bool {
        let mut first = BTreeMap::new();
        for t in &spec.lane_tunnels {
            let laws = self
                .pacer
                .status(&t.tunnel)
                .map(|s| s.lanes)
                .unwrap_or_default();
            let rtt = |lane: u8| laws.iter().find(|l| l.lane == lane)?.rtt_min_ms;
            let rtts: Vec<(u8, Option<f64>)> = std::iter::once(0)
                .chain(t.live.iter().copied())
                .map(|l| (l, rtt(l)))
                .collect();
            let now = self
                .runtime
                .lane_first
                .get(&t.peer)
                .copied()
                .filter(|l| t.live.contains(l))
                .unwrap_or(0);
            let lane = first_lane(now, &rtts);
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
    /// watch: each live lane's score is its room, what its lane law says
    /// it carries (before it has one: a ceiling) less the rate it sent
    /// since the last watch (all its traffic, from WireGuard's counters),
    /// weighed by its round trip ([`weights`]), so that new flows go where
    /// there is room near the least round trip; and the stripe of its flows
    /// (an experiment, [`wanderlan_core::desired::LaneTunnelSpec::stripe`]).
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
                stripe: u32::from(t.stripe),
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
                // What it carries: the law's edge over its least round
                // trip (where the lane's path loses), or what it delivered
                // at most lately where that is more.
                let kib = |bps: f64| (bps / 8.0 / 1024.0).clamp(0.0, f64::from(u32::MAX)) as u32;
                let edge = law.and_then(|l| {
                    let rtt = l.rtt_min_ms.filter(|r| *r > 0.0)?;
                    Some(kib(l.edge_bytes? as f64 * 8.0 / (rtt / 1e3)))
                });
                let delivered = law.and_then(|l| l.bandwidth_bps).map(|b| kib(b as f64));
                lanes.push(LaneRoom {
                    lane,
                    rate,
                    cap: edge.max(delivered),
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

/// Whether the lane relay runs on a tunnel: this box runs it there (`own`,
/// [`Controller::relay_on`]) and so does the peer (the relay bit of its
/// last offer `peer`); else why not.
fn relayed(own: Result<(), String>, peer: Option<LaneOffer>) -> Result<(), String> {
    own?;
    if peer.is_some_and(|o| o.relay) {
        Ok(())
    } else {
        Err("the peer runs no lane relay on the tunnel".to_string())
    }
}

/// How long a tunnel keeps the devices of lanes it no longer agrees on:
/// two rounds of the probes that tell the peer.
const KEEP_AFTER_DROP: std::time::Duration = std::time::Duration::from_secs(12);

/// What is left at `now` of the refusal of the lanes `held` (since when)
/// after a reconcile that left `applied`. The box offers one lane for a
/// refusal, so the tunnels drop their lanes and the reconciles after judge
/// none: a refusal stands until a judgement says otherwise, else the full
/// offer would come back at once, the next reconcile would refuse the
/// lanes again, and they would come and go with every reconcile. The
/// kernel's stands for as long as the daemon runs (it refuses the program
/// as long, [`LanesRefused::Kernel`]); one for want of an uplink ends after
/// [`FAILURE_PAUSE`], and the lanes are tried once more: an uplink may be
/// there by then, and without lanes nothing looks for one for them.
fn lanes_refusal(
    held: Option<(LanesRefused, Instant)>,
    applied: &LanesApplied,
    now: Instant,
) -> Option<(LanesRefused, Instant)> {
    match held {
        Some((LanesRefused::Kernel(why), at)) => Some((LanesRefused::Kernel(why), at)),
        _ if applied.judged => applied.refused.clone().map(|why| (why, now)),
        Some((LanesRefused::NoUplink, at))
            if now.saturating_duration_since(at) >= FAILURE_PAUSE =>
        {
            None
        }
        held => held,
    }
}

/// What a box whose lanes are refused (`refused`, since when;
/// [`lanes_refusal`]) can build for a tunnel at `now`: one lane, and why.
fn refused_cap(refused: Option<&(LanesRefused, Instant)>, now: Instant) -> Option<LaneCap> {
    let (why, at) = refused?;
    let fewer = match why {
        LanesRefused::Kernel(_) => format!("{why}; until wanderland starts again"),
        LanesRefused::NoUplink => format!(
            "{why}; tried again in {} min",
            FAILURE_PAUSE
                .saturating_sub(now.saturating_duration_since(*at))
                .as_secs()
                .div_ceil(60)
        ),
    };
    Some(LaneCap {
        n: 1,
        fewer: Some(fewer),
    })
}

/// A port on the wire for a lane: `kept` where it is free, else one at
/// random in 49152–65535 that is: no other lane takes it (`taken`), none
/// of its network's own ports (`own`, bound now or not), no other network
/// of wanderlan (`owners`), nothing on the box binds it.
fn free_lane_port(
    kept: Option<u16>,
    taken: &[u16],
    own: &[u16],
    owners: &BTreeMap<u16, String>,
) -> Option<u16> {
    let free = |port: u16| {
        !taken.contains(&port)
            && !own.contains(&port)
            && !owners.contains_key(&port)
            && std::net::UdpSocket::bind(("0.0.0.0", port)).is_ok()
    };
    kept.filter(|p| free(*p)).or_else(|| {
        (0..32).find_map(|_| {
            let r = crate::random::bytes::<2>().ok()?;
            let port = 49152 + u16::from_ne_bytes(r) % 16384;
            free(port).then_some(port)
        })
    })
}

/// Something on the box binds UDP `port`, in IPv4 or IPv6: a socket of
/// its own cannot (as a WireGuard device there could not).
fn udp_port_in_use(port: u16) -> bool {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
    let in_use = |at: SocketAddr| {
        UdpSocket::bind(at).is_err_and(|e| e.kind() == std::io::ErrorKind::AddrInUse)
    };
    in_use(SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)))
        || in_use(SocketAddr::from((Ipv6Addr::UNSPECIFIED, port)))
}

/// Seconds since the epoch.
fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The lane a tunnel's new flows take before the weights: of its lanes with
/// the least round trip of each (ms; `None`: not known) the one with the
/// least, where it is clearly below that of `now`, the one so far (by
/// max(1 ms, 4 %)); else `now`, also where its own is not known.
fn first_lane(now: u8, rtts: &[(u8, Option<f64>)]) -> u8 {
    let known = |(lane, rtt): &(u8, Option<f64>)| Some((*lane, (*rtt)?));
    let Some((_, so_far)) = rtts.iter().filter_map(known).find(|(l, _)| *l == now) else {
        return now;
    };
    rtts.iter()
        .filter_map(known)
        .min_by(|a, b| a.1.total_cmp(&b.1))
        .filter(|(_, r)| r + (0.04 * so_far).max(1.0) < so_far)
        .map_or(now, |(lane, _)| lane)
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
/// its law says it carries, less what it sent) times f, 1 where its least
/// round trip is within max(2 ms, 8 %) of the least of the lanes, else 1/4
/// (a lane on a slower path gets new flows only where it has four times
/// the room: new flows, small ones above all, go to the lanes near the
/// least round trip); each new flow takes an eighth of its cap times f off
/// its score until the next weights. A lane its law does not know yet
/// counts as carrying what the best known lane carries (none known: the
/// ceiling), and, where the round trip of another is known, as far: it
/// gets new flows to learn it, but not ahead of a lane known to be near.
fn weights(lanes: &[LaneRoom]) -> Vec<(u32, u32)> {
    let least = lanes
        .iter()
        .filter_map(|l| l.rtt_ms)
        .fold(f64::INFINITY, f64::min);
    let known = lanes.iter().filter_map(|l| l.cap).max();
    lanes
        .iter()
        .map(|l| {
            let near = match l.rtt_ms {
                Some(r) => r <= least + (0.08 * least).max(2.0),
                None => least.is_infinite(),
            };
            let cap = l.cap.or(known).unwrap_or(CEILING_KIB);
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
mod relay_tests {
    use super::*;

    /// A tunnel with lanes set at an end relays only where both ends run
    /// the relay on it: not from or to a box that shapes its tunnels, whose
    /// offer has no relay bit, however many lanes they agree on.
    #[test]
    fn a_tunnel_relays_only_where_both_ends_run_the_relay_on_it() {
        let with = |relay| LaneOffer::new(Some(4), lanes::LANES_MAX).with_relay(relay);
        let shaped = || Err("this box shapes its tunnels".to_string());
        assert_eq!(lanes::agreed(with(false), Some(with(true))), 4);
        assert_eq!(relayed(Ok(()), Some(with(true))), Ok(()));
        assert_eq!(relayed(shaped(), Some(with(true))), shaped());
        let peer = Err("the peer runs no lane relay on the tunnel".to_string());
        assert_eq!(relayed(Ok(()), Some(with(false))), peer);
        assert_eq!(relayed(Ok(()), None), peer);
    }
}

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

    /// New flows first take the lane with the least round trip, but leave
    /// the one so far only for one clearly below it, and not while its own
    /// is not known (a lane that carried nothing yet).
    #[test]
    fn the_first_lane_changes_only_for_one_clearly_below() {
        let both = |a: Option<f64>, b: Option<f64>| [(0, a), (2, b)];
        assert_eq!(first_lane(0, &both(Some(30.0), Some(24.0))), 2);
        assert_eq!(first_lane(2, &both(Some(24.0), Some(30.0))), 0);
        assert_eq!(first_lane(0, &both(Some(24.5), Some(24.0))), 0);
        for now in [0, 2] {
            assert_eq!(first_lane(now, &both(None, None)), now);
            assert_eq!(first_lane(now, &both(Some(24.0), Some(24.0))), now);
        }
        assert_eq!(first_lane(0, &both(None, Some(24.0))), 0);
        assert_eq!(first_lane(2, &both(Some(24.0), None)), 2);
    }

    /// A lane's port seen in use by another program, and a lane's port on
    /// the wire never one of its network's own (kept or not).
    #[test]
    fn a_lane_port_in_use_is_seen_and_the_wire_takes_no_port_of_the_network() {
        let held = std::net::UdpSocket::bind(("0.0.0.0", 0)).unwrap();
        let port = held.local_addr().unwrap().port();
        assert!(udp_port_in_use(port));
        let own = [60_001, 60_002];
        let chosen = free_lane_port(Some(60_001), &[], &own, &BTreeMap::new());
        assert!(
            chosen.is_some_and(|p| p >= 49_152 && !own.contains(&p)),
            "{chosen:?}"
        );
    }

    /// New flows go where the room is, near the least round trip: a lane
    /// 6 ms slower needs four times the room for the same score; a lane the
    /// laws do not know yet never ahead of one known to be near.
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
        // Before the laws know a lane: the ceiling less what it sent.
        let w = weights(&[room(0, 100, None, None), room(1, 0, None, None)]);
        assert_eq!(w[0], (CEILING_KIB - 100, STEP_KIB));
        assert_eq!(w[1], (CEILING_KIB, STEP_KIB));
        // Both known, one of them quiet: the new flow takes the quiet one.
        let w = weights(&[
            room(0, 16_000, Some(40_000), Some(24.0)),
            room(1, 0, Some(40_000), Some(25.0)),
        ]);
        assert!(w[1].0 > w[0].0, "{w:?}");
        // One known: the other counts as carrying as much, but far.
        let w = weights(&[room(0, 0, Some(40_000), Some(24.0)), room(1, 0, None, None)]);
        assert_eq!(w[0], (40_000, 5_000));
        assert_eq!(w[1], (10_000, STEP_KIB / 4));
    }
}

#[cfg(test)]
mod refusal_tests {
    use super::*;
    use std::time::Duration;

    /// What a reconcile leaves: lanes judged (refused or not), or none.
    fn judged(refused: Option<LanesRefused>) -> LanesApplied {
        LanesApplied {
            judged: true,
            refused,
            ..LanesApplied::default()
        }
    }

    /// The lanes the box offers with `refused` at `now` (cap 4 else).
    fn offer(refused: Option<&(LanesRefused, Instant)>, now: Instant) -> u8 {
        refused_cap(refused, now).map_or(lanes::LANES_MAX, |c| c.n)
    }

    /// The kernel refused the lanes' programs: the box offers one lane,
    /// the tunnels drop their lanes, and the reconciles after judge none;
    /// the offer stays at one (it went back to four with every such
    /// reconcile, and the lanes came and went), for as long as the daemon
    /// runs, whatever comes after.
    #[test]
    fn a_kernel_refusal_holds_the_offer_at_one_while_nothing_is_judged() {
        let t0 = Instant::now();
        let kernel = LanesRefused::Kernel("load the BPF program: refused".into());
        let mut held = lanes_refusal(None, &judged(Some(kernel.clone())), t0);
        assert_eq!(held, Some((kernel.clone(), t0)));
        assert_eq!(offer(held.as_ref(), t0), 1);
        for secs in [1, 30, 60, 3600, 86_400] {
            let at = t0 + Duration::from_secs(secs);
            held = lanes_refusal(held, &LanesApplied::default(), at);
            assert_eq!(held, Some((kernel.clone(), t0)), "{secs} s");
            assert_eq!(offer(held.as_ref(), at), 1, "{secs} s");
        }
        // A tunnel that keeps its lanes a while, whose program the kernel
        // took: still the kernel's refusal.
        held = lanes_refusal(held, &judged(None), t0 + Duration::from_secs(5));
        assert_eq!(held, Some((kernel, t0)));
    }

    /// No uplink took the lanes' programs: the offer stays at one while
    /// nothing is judged, and the lanes are tried once more after the
    /// pause; refused again, the next try is a pause later, not at the next
    /// reconcile. Lanes judged fine end it at once.
    #[test]
    fn a_refusal_for_want_of_an_uplink_is_tried_again_after_its_pause() {
        let t0 = Instant::now();
        let none = LanesApplied::default();
        let mut held = lanes_refusal(None, &judged(Some(LanesRefused::NoUplink)), t0);
        assert_eq!(offer(held.as_ref(), t0), 1);
        let fewer = refused_cap(held.as_ref(), t0).and_then(|c| c.fewer);
        assert_eq!(
            fewer.as_deref(),
            Some("no uplink of the box takes the programs of the lanes; tried again in 30 min")
        );
        let almost = t0 + FAILURE_PAUSE - Duration::from_secs(1);
        for at in [t0 + Duration::from_secs(30), almost] {
            held = lanes_refusal(held, &none, at);
            assert_eq!(held, Some((LanesRefused::NoUplink, t0)));
            assert_eq!(offer(held.as_ref(), at), 1);
        }
        let t1 = t0 + FAILURE_PAUSE;
        held = lanes_refusal(held, &none, t1);
        assert_eq!(held, None, "tried again");
        assert_eq!(offer(held.as_ref(), t1), lanes::LANES_MAX);
        // Still no uplink: one lane for another pause.
        held = lanes_refusal(held, &judged(Some(LanesRefused::NoUplink)), t1);
        held = lanes_refusal(held, &none, t1 + Duration::from_secs(30));
        assert_eq!(held, Some((LanesRefused::NoUplink, t1)));
        // An uplink while the lanes are still kept: they run.
        held = lanes_refusal(held, &judged(None), t1 + Duration::from_secs(40));
        assert_eq!(held, None);
        // Nothing judged leaves no refusal where there was none.
        assert_eq!(lanes_refusal(None, &none, t1), None);
    }
}
