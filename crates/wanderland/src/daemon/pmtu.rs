//! A DF search ignores the kernel's cached path MTU. WireGuard and VXLAN
//! still use it. Frame splitting and MSS clamping happen before a lane is
//! selected, so all lanes of one tunnel must admit the same outer size.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::time::Instant;

use tokio::time::timeout_at;
use tracing::{debug, info};
use wanderlan_core::config::Config;
use wanderlan_core::desired::{Desired, Runtime, TunnelSpec, WgSpec};
use wanderlan_core::identity::SiteId;
use wanderlan_core::sys::observe::RoutePath;
use wanderlan_core::sys::{LinkState, WgDevice};
use wanderlan_core::{mtu, relay};

use super::Controller;

/// Ports as seen by routing. A lane client's source port on the wire
/// changes at tc egress, after routing, but changes its path too.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Flow {
    source: Option<IpAddr>,
    sport: Option<u16>,
    dst: SocketAddr,
    wire_port: Option<u16>,
}

/// The actual outer destinations. No route to the inner VXLAN address
/// says anything about WireGuard's route to the peer. Include lanes that
/// are still finding their endpoints, even if they take no new flows.
fn outer_flows(
    tunnel: &TunnelSpec,
    wg: Option<&WgSpec>,
    devices: &BTreeMap<String, WgDevice>,
) -> Vec<Option<Flow>> {
    if !tunnel.encap.wireguard {
        return vec![tunnel.remote.map(|dst| Flow {
            source: tunnel.params.local,
            sport: tunnel.params.source_port,
            dst,
            wire_port: None,
        })];
    }
    let Some(wg) = wg else {
        return vec![None];
    };
    let peer = tunnel.peer;
    let lanes = wg.lane_tunnels.iter().find(|t| t.peer == peer);
    let count = wg
        .lanes
        .iter()
        .filter(|l| l.peers.iter().any(|p| p.peer == peer))
        .map(|l| l.lane + 1)
        .max()
        .unwrap_or(1)
        .max(lanes.map_or(1, |t| t.lanes));
    (0..count)
        .map(|lane| {
            let (name, listen, spec) = if lane == 0 {
                (&wg.name, wg.listen_port, wg.peer(peer)?)
            } else {
                let l = wg.lane(lane)?;
                (
                    &l.name,
                    l.listen_port,
                    l.peers.iter().find(|p| p.peer == peer)?,
                )
            };
            let device = devices.get(name)?;
            // The current reconcile may be about to move this socket.
            if device.listen_port != listen || listen == 0 {
                return None;
            }
            let dst = device.peer(&spec.set.public_key)?.endpoint?;
            Some(Flow {
                source: None,
                sport: Some(device.listen_port),
                dst,
                wire_port: lanes.and_then(|t| t.wire_ports.get(&lane).copied()),
            })
        })
        .collect()
}

type Path = Vec<(Flow, RoutePath)>;

/// The control route first, followed by every data route. Even a partial
/// observation can lower the limit. Only a complete one can raise it.
#[derive(Default)]
struct Routes {
    target: Option<SocketAddr>,
    paths: Path,
    limit: Option<u16>,
    missing: bool,
}

impl Routes {
    fn record(&mut self, flow: Flow, route: RoutePath, mtu: u16) {
        self.paths.push((flow, route));
        self.limit = Some(self.limit.map_or(mtu, |m| m.min(mtu)));
    }

    fn confirmed(&self) -> bool {
        // A probe to another address or via another next hop is no proof
        // for this lane. Keep the smaller size in that case.
        !self.missing
            && self.paths.len() >= 2
            && self.target == Some(self.paths[0].0.dst)
            && self.paths.iter().all(|(flow, route)| {
                let (control, first) = self.paths[0];
                flow.dst.ip() == control.dst.ip() && *route == first
            })
    }
}

/// A probe result is independent of the effective limit. In particular,
/// an unchanged result after the local PMTU expires matters.
#[derive(Default)]
pub(super) struct Recovery {
    sample: Option<(SocketAddr, Instant, u16)>,
    path: Option<Path>,
    ceiling: Option<u16>,
    confirm_after: Option<Instant>,
}

impl Recovery {
    pub(super) fn measured(&mut self, to: SocketAddr, started: Instant, size: u16) -> bool {
        if self.sample.is_some_and(|(_, at, _)| at > started) {
            return false;
        }
        let changed = self.sample.is_none_or(|(old, _, n)| old != to || n != size);
        self.sample = Some((to, started, size));
        changed || self.confirm_after.is_some()
    }

    /// Returns (usable size, held locally, ask this peer to probe again).
    /// The kernel sets the lifetime of an exception. When its ceiling
    /// rises, require a search begun after that observation before growing.
    fn update(
        &mut self,
        routes: Routes,
        current: Option<u16>,
        family: mtu::Family,
        now: Instant,
    ) -> (u16, bool, bool) {
        // The relay's existing unmeasured budget, in outer bytes. A
        // missing observation must never lift a known smaller limit.
        let initial = relay::leg_mtu(None, family.is_v6()) + family.ip_udp() + mtu::WIREGUARD;
        let old = current.unwrap_or(initial);
        let complete = routes.confirmed();
        let moved = self.path.as_ref().is_some_and(|p| *p != routes.paths);
        let released =
            self.ceiling.is_some_and(|m| m <= old) && routes.limit.is_some_and(|m| m > old);
        let recovered = self.ceiling.is_none() && self.confirm_after.is_some();
        let again = complete && (moved || released || recovered);
        if again || !complete {
            self.confirm_after = Some(now);
        }
        self.ceiling = routes.limit.filter(|_| complete);
        let sample = self.sample.filter(|(to, _, _)| routes.target == Some(*to));
        // A missing reply on a known route keeps its last limit. A new
        // destination or next hop has no such proof, even if a different
        // lane's lookup failed in the same round.
        let unproven = self.path.as_ref().is_none_or(|previous| {
            Some(previous[0].0.dst) != routes.target
                || routes.paths.iter().any(|entry| !previous.contains(entry))
        });
        if complete {
            self.path = Some(routes.paths);
        }
        let room = routes.limit.unwrap_or(old);
        if complete
            && let Some((_, started, size)) = sample
            && self.confirm_after.is_none_or(|after| started > after)
        {
            self.confirm_after = None;
            return (size.min(room), room < size, again);
        }
        let mut limit = old.min(room);
        if unproven || (moved && !routes.missing) {
            limit = limit.min(initial);
        }
        if let Some((_, _, size)) = sample {
            limit = limit.min(size);
        }
        (limit, true, again)
    }

    /// Publish the same budget to the relay, split, bundles and MSS. The
    /// address-only lookup may differ from the actual UDP route. Use it
    /// only to lower an incomplete observation, never to confirm a path.
    /// Returns (derive the desired state again, probe again).
    fn apply(
        &mut self,
        runtime: &mut Runtime,
        peer: SiteId,
        routes: Routes,
        family: mtu::Family,
        now: Instant,
    ) -> (bool, bool) {
        let old = runtime.pmtu.get(&peer).copied();
        let was_held = runtime.mtu_held.contains(&peer);
        let was_provisional = runtime.provisional_pmtu.contains(&peer);
        let complete = routes.confirmed();
        let measured = self
            .sample
            .is_some_and(|(to, _, _)| routes.target == Some(to));
        let (mut limit, held, again) = self.update(routes, old, family, now);
        if !complete && let Some(&mtu) = runtime.underlay_mtu.get(&peer) {
            limit = limit.min(mtu);
        }
        // A successful initial measurement can leave the size unchanged.
        // Derive the MSS again even then, to retire the preliminary clamp.
        let provisional = (old.is_none() || was_provisional)
            && !(complete && measured && self.confirm_after.is_none());
        let changed = old != Some(limit) || held != was_held || provisional != was_provisional;
        if changed {
            runtime.pmtu.insert(peer, limit);
            if held {
                runtime.mtu_held.insert(peer);
            } else {
                runtime.mtu_held.remove(&peer);
            }
            if provisional {
                runtime.provisional_pmtu.insert(peer);
            } else {
                runtime.provisional_pmtu.remove(&peer);
            }
        }
        (changed, again)
    }
}

impl Controller {
    /// Recheck during the regular reconcile even if the DF result never
    /// changes. A route-cache expiry need not generate a link event.
    pub(super) async fn refresh_path_mtus(&mut self, cfg: &Config, desired: &Desired) -> bool {
        if cfg.mss().is_some() || desired.tunnels.is_empty() {
            return false;
        }
        // Bound the extra lookups for the whole round by the freshness
        // budget for a kernel read. A timeout is a missing observation.
        let deadline = tokio::time::Instant::now() + super::KERNEL_TTL;
        let links = timeout_at(deadline, self.links(super::KERNEL_TTL))
            .await
            .ok()
            .and_then(Result::ok);
        let links = links.as_deref().map(Vec::as_slice).unwrap_or_default();
        let wg = desired.wireguard.first();
        let mut devices = BTreeMap::new();
        if let Some(wg) = wg {
            for name in wg.devices() {
                if let Some(link) = links.iter().find(|l| l.name == name)
                    && let Ok(Ok(Some(device))) =
                        timeout_at(deadline, self.sys.net.wg_transport(link.index)).await
                {
                    devices.insert(name.to_owned(), device);
                }
            }
        }

        let bind = self.probe_config.borrow().bind;
        let mut changed = false;
        for tunnel in &desired.tunnels {
            let peer = tunnel.peer;
            let Some(site) = cfg.network.site(peer) else {
                continue;
            };
            let target = if site.uplink == Some(cfg.self_id()) {
                self.control_endpoints.get(&peer).copied()
            } else {
                Some(SocketAddr::new(
                    cfg.reach(site),
                    self.runtime.control_port_of(&cfg.network, peer),
                ))
            };
            let control = target.zip(bind).map(|(dst, local)| Flow {
                source: (!local.ip().is_unspecified()).then_some(local.ip()),
                sport: Some(local.port()),
                dst,
                wire_port: None,
            });
            let outer = outer_flows(tunnel, wg, &devices);
            let mut routes = Routes {
                target,
                ..Routes::default()
            };
            for flow in std::iter::once(control).chain(outer) {
                if tokio::time::Instant::now() >= deadline {
                    routes.missing = true;
                    break;
                }
                if let Some(flow) = flow
                    && let Ok(Some((path, limit))) =
                        timeout_at(deadline, self.route_mtu(flow, links)).await
                {
                    routes.record(flow, path, limit);
                } else {
                    routes.missing = true;
                }
            }
            let state = self.path_mtus.entry(peer).or_default();
            let (updated, again) = state.apply(
                &mut self.runtime,
                peer,
                routes,
                tunnel.encap.family,
                Instant::now(),
            );
            if again && let Ok(mut probes) = self.probes.write() {
                probes.entry(peer).or_default().mtu_again = true;
            }
            if updated {
                let limit = self.runtime.pmtu[&peer];
                changed = true;
                info!(
                    "Usable outer MTU to \"{}\" is {limit} bytes (DF {:?}, local {:?})",
                    tunnel.peer_name,
                    state.sample.map(|(_, _, n)| n),
                    state.ceiling
                );
            }
        }
        changed
    }

    async fn route_mtu(&self, flow: Flow, links: &[LinkState]) -> Option<(RoutePath, u16)> {
        let (path, metric) = self
            .sys
            .net
            .udp_route(flow.dst, flow.source, flow.sport)
            .await
            .map_err(|e| debug!("{e}"))
            .ok()??;
        let link = links.iter().find(|l| l.index == path.index)?;
        let mtu = u16::try_from(link.mtu).ok().filter(|v| *v != 0)?;
        Some((path, metric.unwrap_or(mtu).min(mtu)))
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use mtu::Family::V4;
    use wanderlan_core::desired::derive;

    fn target(host: u8) -> SocketAddr {
        ([192, 0, 2, host], 51821).into()
    }

    fn routes(host: u8, lanes: &[u16]) -> Routes {
        let control = target(host);
        let mut routes = Routes {
            target: Some(control),
            ..Routes::default()
        };
        let route = RoutePath {
            index: 4,
            table: 254,
            source: None,
            gateway: None,
        };
        let flow = Flow {
            source: None,
            sport: Some(51821),
            dst: control,
            wire_port: None,
        };
        routes.record(flow, route, 1500);
        for (i, &size) in lanes.iter().enumerate() {
            let port = 51823 + i as u16;
            let data = Flow {
                sport: Some(port),
                dst: SocketAddr::new(control.ip(), port),
                ..flow
            };
            routes.record(data, route, size);
        }
        routes
    }

    #[test]
    fn one_cached_lane_holds_only_its_peer_until_a_fresh_df_success() {
        let start = Instant::now();
        let at = |s| start + Duration::from_secs(s);
        let full = || routes(1, &[1500; 4]);
        let cached = || routes(1, &[1500, 1500, 1492, 1500]);
        let mut a = Recovery::default();
        let mut b = Recovery::default();
        assert!(a.measured(target(1), at(0), 1500));
        assert_eq!(a.update(full(), None, V4, at(1)), (1500, false, false));
        // A smaller probe wins before an ICMP exception is visible.
        a.measured(target(1), at(2), 1492);
        assert_eq!(a.update(full(), Some(1500), V4, at(3)).0, 1492);
        a.measured(target(1), at(4), 1500);
        for s in [5, 35, 605, 900] {
            assert_eq!(
                a.update(cached(), Some(1492), V4, at(s)),
                (1492, true, false)
            );
        }
        b.measured(target(2), at(4), 1500);
        assert_eq!(b.update(routes(2, &[1500]), None, V4, at(5)).0, 1500);
        // The exception went away. A search already in flight, or one
        // that went silent and supplied no result, does not lift the cap.
        assert_eq!(
            a.update(full(), Some(1492), V4, at(901)),
            (1492, true, true)
        );
        a.measured(target(1), at(900), 1500);
        assert_eq!(
            a.update(full(), Some(1492), V4, at(902)),
            (1492, true, false)
        );
        assert!(a.measured(target(1), at(903), 1500));
        assert_eq!(
            a.update(full(), Some(1492), V4, at(904)),
            (1500, false, false)
        );
    }

    #[test]
    fn a_local_drop_alone_is_enough_and_expiry_has_no_minimum_wait() {
        let now = Instant::now();
        let at = |s| now + Duration::from_secs(s);
        let full = || routes(1, &[1500; 2]);
        let mut state = Recovery::default();
        state.measured(target(1), now, 1500);
        let mut size = state.update(full(), None, V4, now).0;
        size = state
            .update(routes(1, &[1492, 1500]), Some(size), V4, at(1))
            .0;
        assert_eq!(size, 1492);
        assert_eq!(
            state.update(full(), Some(size), V4, at(2)),
            (1492, true, true)
        );
        state.measured(target(1), at(3), 1500);
        assert_eq!(
            state.update(full(), Some(size), V4, at(4)),
            (1500, false, false)
        );
    }

    #[test]
    fn a_failed_lookup_allows_decreases_but_cannot_release_an_exception() {
        let now = Instant::now();
        let mut state = Recovery::default();
        let full = || routes(1, &[1500; 2]);
        state.measured(target(1), now, 1500);
        assert_eq!(
            state.update(routes(1, &[1492, 1500]), None, V4, now).0,
            1492
        );
        let mut partial = routes(1, &[1500]);
        partial.missing = true;
        assert_eq!(
            state.update(partial, Some(1492), V4, now),
            (1492, true, false)
        );
        let next = now + Duration::from_secs(1);
        state.measured(target(1), next, 1400);
        let failed = Routes {
            target: Some(target(1)),
            missing: true,
            ..Routes::default()
        };
        assert_eq!(state.update(failed, Some(1492), V4, next).0, 1400);
        assert_eq!(state.update(full(), Some(1400), V4, next).0, 1400);
        assert_eq!(
            Recovery::default()
                .update(Routes::default(), None, V4, now)
                .0,
            1480
        );
    }

    fn encrypted_tunnel() -> (Config, Runtime, SiteId) {
        use wanderlan_core::config::{Loaded, load};
        use wanderlan_core::identity::{PeerIdentity, WgSecret};
        use wanderlan_core::lanes::LaneOffer;

        let network = r#"
            [network]
            vlans = "10-50"
            [site.hub]
            address = "10.8.0.1"
            [site.branch]
            address = "10.8.0.2"
            server = "hub"
        "#;
        let local = "self = \"hub\"\ntrunk = \"ens19\"\n";
        let Loaded::Configured(mut cfg) = load(network, local).unwrap().loaded else {
            panic!("configured")
        };
        let peer = SiteId::provisional("branch");
        let me = cfg.self_id();
        cfg.network.set_tunnel_encrypted(me, peer, true);
        let mut runtime = Runtime::default();
        runtime.vnis.insert(peer, 42);
        runtime.identity.insert(peer, PeerIdentity::Confirmed);
        runtime.wg_private = Some(WgSecret::from_bytes([1; 32]));
        runtime.wg_keys.insert(peer, [2; 32]);
        runtime.wg_psks.insert(peer, WgSecret::from_bytes([3; 32]));
        runtime.lane_offers.insert(peer, LaneOffer::new(Some(4), 4));
        runtime.peer_lanes.insert(peer, LaneOffer::new(None, 4));
        runtime.reassemblers.insert(peer);
        runtime.unbundlers.insert(peer);
        (cfg, runtime, peer)
    }

    #[test]
    fn a_failed_initial_udp_lookup_preserves_the_smaller_interface_budget() {
        let (cfg, mut runtime, peer) = encrypted_tunnel();
        let mut state = Recovery::default();
        let now = Instant::now();
        runtime.underlay_mtu.insert(peer, 1420);
        let before = derive(&cfg, &runtime);
        assert_eq!(before.frag[&before.tunnels[0].name], 1306);
        let missing = Routes {
            target: Some(target(1)),
            missing: true,
            ..Routes::default()
        };
        assert_eq!(
            state.apply(&mut runtime, peer, missing, V4, now),
            (true, false)
        );
        assert_eq!(runtime.pmtu[&peer], 1420);
        assert!(runtime.provisional_pmtu.contains(&peer));
        assert!(runtime.mtu_held.contains(&peer));
        let d = derive(&cfg, &runtime);
        assert_eq!(d.frag[&d.tunnels[0].name], 1306);
        assert!(d.mss.iter().any(|r| !r.ipv6 && r.mss == 1266));
        assert_eq!(d.wireguard[0].bundle[0].room, 1360);
        assert_eq!(d.wireguard[0].route_mtu.values().next(), Some(&1360));
        assert_eq!(
            relay::leg_mtu(runtime.pmtu.get(&peer).copied(), false),
            1360
        );
    }

    #[test]
    fn a_new_underlay_bounds_a_partial_lookup_until_fresh_udp_and_df_evidence() {
        let (cfg, mut runtime, peer) = encrypted_tunnel();
        let mut state = Recovery::default();
        let now = Instant::now();
        let at = |s| now + Duration::from_secs(s);
        let full = || routes(1, &[1500; 4]);
        let partial = |size| {
            let mut r = routes(1, &[size; 3]);
            r.missing = true;
            r
        };
        state.measured(target(1), now, 1500);
        state.apply(&mut runtime, peer, full(), V4, at(1));
        assert_eq!(runtime.pmtu[&peer], 1500);
        runtime.underlay_mtu.insert(peer, 1420);
        // A timeout before the very first UDP lookup on the new link.
        let mut timeout = runtime.clone();
        let mut previous = Recovery::default();
        previous.measured(target(1), now, 1500);
        previous.apply(&mut timeout, peer, full(), V4, at(1));
        assert_eq!(timeout.pmtu[&peer], 1500);
        let missing = Routes {
            target: Some(target(1)),
            missing: true,
            ..Routes::default()
        };
        previous.apply(&mut timeout, peer, missing, V4, at(2));
        assert_eq!(timeout.pmtu[&peer], 1420);
        // Or the last lane could be missing while the rest still say 1500.
        state.apply(&mut runtime, peer, partial(1500), V4, at(2));
        assert_eq!(runtime.pmtu[&peer], 1420);
        let d = derive(&cfg, &runtime);
        assert_eq!(d.frag[&d.tunnels[0].name], 1306);
        assert!(d.mss.iter().any(|r| !r.ipv6 && r.mss == 1266));
        state.apply(&mut runtime, peer, partial(1380), V4, at(3));
        assert_eq!(runtime.pmtu[&peer], 1380);
        state.apply(&mut runtime, peer, Routes::default(), V4, at(4));
        assert_eq!(runtime.pmtu[&peer], 1380);
        state.measured(target(1), at(5), 1500);
        assert!(state.apply(&mut runtime, peer, full(), V4, at(6)).1);
        assert_eq!(runtime.pmtu[&peer], 1380);
        // The address lookup still says 1420. The socket tuples have
        // their own routes and now a search started after their return.
        state.measured(target(1), at(7), 1500);
        state.apply(&mut runtime, peer, full(), V4, at(8));
        assert_eq!(runtime.pmtu[&peer], 1500);
        assert!(!runtime.mtu_held.contains(&peer));
        let d = derive(&cfg, &runtime);
        assert_eq!(d.frag[&d.tunnels[0].name], 1386);
        assert!(d.mss.iter().any(|r| !r.ipv6 && r.mss == 1346));
    }

    #[test]
    fn the_first_confirmed_budget_retires_the_preliminary_mss_even_at_the_same_size() {
        let (_, mut runtime, peer) = encrypted_tunnel();
        let mut state = Recovery::default();
        let now = Instant::now();
        let full = || routes(1, &[1480; 4]);
        state.apply(&mut runtime, peer, full(), V4, now);
        assert!(runtime.provisional_pmtu.contains(&peer));
        assert_eq!(runtime.pmtu[&peer], 1480);
        state.measured(target(1), now, 1500);
        assert!(state.apply(&mut runtime, peer, full(), V4, now).0);
        assert!(!runtime.provisional_pmtu.contains(&peer));
        assert!(runtime.mtu_held.contains(&peer));
        assert_eq!(runtime.pmtu[&peer], 1480);
    }

    #[test]
    fn learned_lane_endpoints_drive_the_limits_for_tcp_and_full_udp_frames() {
        use wanderlan_core::identity::WgSecret;
        use wanderlan_core::sys::WgPeerState;

        let (cfg, mut runtime, peer) = encrypted_tunnel();
        let d = derive(&cfg, &runtime);
        let wg = &d.wireguard[0];
        let mut devices = BTreeMap::new();
        for (i, name) in wg.devices().enumerate() {
            let mut device = WgDevice {
                listen_port: wg.lane(i as u8).map_or(wg.listen_port, |l| l.listen_port),
                ..WgDevice::default()
            };
            device.peers.push(WgPeerState {
                public_key: [2; 32],
                psk: WgSecret::from_bytes([3; 32]),
                endpoint: Some(SocketAddr::new(target(1).ip(), 61000 + i as u16)),
                endpoint_set: None,
                keepalive: 0,
                allowed: Vec::new(),
                handshake: None,
                rx_bytes: 0,
                tx_bytes: 0,
            });
            devices.insert(name.to_owned(), device);
        }
        let flows = outer_flows(&d.tunnels[0], Some(wg), &devices);
        assert_eq!(flows.len(), 4);
        let mut observation = routes(1, &[]);
        let path = observation.paths[0].1;
        for (i, flow) in flows.into_iter().enumerate() {
            let flow = flow.unwrap();
            assert_eq!(flow.sport, Some([51823, 51825, 51826, 51827][i]));
            assert_eq!(flow.dst, SocketAddr::new(target(1).ip(), 61000 + i as u16));
            let mtu = if i == 3 { 1492 } else { 1500 };
            observation.record(flow, path, mtu);
        }
        devices.remove(&wg.lanes[1].name);
        assert!(outer_flows(&d.tunnels[0], Some(wg), &devices)[2].is_none());
        let now = Instant::now();
        let mut state = Recovery::default();
        state.measured(target(1), now, 1500);
        runtime.pmtu.insert(peer, 1500);
        state.apply(&mut runtime, peer, observation, V4, now);
        assert!(runtime.mtu_held.contains(&peer));
        let limit = runtime.pmtu[&peer];
        let capped = derive(&cfg, &runtime);
        assert_eq!(capped.frag[&d.tunnels[0].name], 1370);
        assert!(capped.mss.iter().any(|r| !r.ipv6 && r.mss == 1330));
        assert_eq!(capped.wireguard[0].bundle[0].room, 1424);
        let leg = relay::leg_mtu(Some(limit), false);
        assert_eq!((leg, relay::leg_mtu_short(leg)), (1432, 1452));
        assert_eq!(capped.wireguard[0].route_mtu.values().next(), Some(&leg));
    }

    #[test]
    fn a_move_or_a_new_lane_does_not_inherit_the_old_probe() {
        let now = Instant::now();
        let later = now + Duration::from_secs(1);
        for change in 0..4 {
            let mut state = Recovery::default();
            state.measured(target(1), now, 1500);
            assert_eq!(state.update(routes(1, &[1500]), None, V4, now).0, 1500);
            let host = if change == 0 { 2 } else { 1 };
            let moved = || {
                let mut r = routes(host, &[1500]);
                match change {
                    1 => r.paths.iter_mut().for_each(|(_, p)| p.index = 9),
                    2 => r.paths[1].0.wire_port = Some(62001),
                    3 => r = routes(host, &[1500; 4]),
                    _ => {}
                }
                r
            };
            let (limit, held, again) = state.update(moved(), Some(1500), V4, later);
            assert!(held && again && limit < 1492);
            state.measured(target(host), later + Duration::from_secs(1), 1500);
            let at = later + Duration::from_secs(2);
            assert_eq!(state.update(moved(), Some(limit), V4, at).0, 1500);
            assert!(!state.measured(target(1), now, 1492), "late result");
        }
        let mut mismatch = routes(1, &[1500; 2]);
        mismatch.paths[2].0.dst = target(2);
        assert!(!mismatch.confirmed());
        let mut diverging = routes(1, &[1500; 2]);
        diverging.paths[2].1.index = 7;
        assert!(!diverging.confirmed());
    }
}
