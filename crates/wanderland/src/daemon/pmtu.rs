//! A DF search ignores the kernel's cached path MTU. WireGuard and VXLAN
//! still use it. Frame splitting and MSS clamping happen before a lane is
//! selected, so all lanes of one tunnel must admit the same outer size.
//!
//! The first search comes before the tunnel is built (`probe_peer` in
//! `crate::probe`), so a start needs no remembered size: the tunnel begins
//! with what the path takes now. What is not known yet about a lane (its
//! device, its endpoint) is no sign of a smaller path. Only a limit that
//! was seen lowers the size, and only one seen gone lets it grow again.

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

/// Ports as seen by routing (tc rewrites the source port of a client's
/// lane only after that).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Flow {
    source: Option<IpAddr>,
    sport: Option<u16>,
    dst: SocketAddr,
}

/// The actual outer destinations. No route to the inner VXLAN address
/// says anything about WireGuard's route to the peer. Include lanes that
/// are still finding their endpoints, even if they take no new flows.
/// `source`: the address the control port is bound to, if any. WireGuard
/// answers from the address its peer sends to, which is the same one.
fn outer_flows(
    tunnel: &TunnelSpec,
    wg: Option<&WgSpec>,
    devices: &BTreeMap<String, WgDevice>,
    source: Option<IpAddr>,
) -> Vec<Option<Flow>> {
    if !tunnel.encap.wireguard {
        return vec![tunnel.remote.map(|dst| Flow {
            source: tunnel.params.local,
            sport: tunnel.params.source_port,
            dst,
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
                source: source.filter(|s| s.is_ipv6() == dst.is_ipv6()),
                sport: Some(device.listen_port),
                dst,
            })
        })
        .collect()
}

/// Where packets to an address go. The kernel keeps its path MTU per next
/// hop and address, whatever the ports, and a route that depends on a port
/// shows as another [`RoutePath`]. So a DF search holds for every lane that
/// goes this way, also for one that comes up later or gets another port
/// from a NAT.
type Hop = (IpAddr, RoutePath);

/// Whether the packets of a tunnel go where the DF probes go, as far as
/// their routes are known.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Way {
    /// The route of the probes is not known.
    Unknown,
    /// A packet goes elsewhere: the probes say nothing about it.
    Apart,
    Shared(Hop),
}

/// The control route first, followed by every data route. Any observation
/// can lower the limit. That a limit is gone shows only where no less is
/// known than when it was seen.
#[derive(Default)]
struct Routes {
    target: Option<SocketAddr>,
    paths: Vec<(Flow, RoutePath)>,
    limit: Option<u16>,
    missing: bool,
}

impl Routes {
    fn record(&mut self, flow: Flow, route: RoutePath, mtu: u16) {
        self.paths.push((flow, route));
        self.bound(mtu);
    }

    fn bound(&mut self, mtu: u16) {
        self.limit = Some(self.limit.map_or(mtu, |m| m.min(mtu)));
    }

    fn way(&self) -> Way {
        let Some((control, first)) = self.paths.first() else {
            return Way::Unknown;
        };
        if self.target != Some(control.dst) {
            return Way::Unknown;
        }
        // (An unencrypted tunnel may leave from another address of the box
        // than the probes. A rule for that address shows in the rest.)
        let same = |(flow, route): &(Flow, RoutePath)| {
            flow.dst.ip() == control.dst.ip()
                && (route.index, route.table, route.gateway)
                    == (first.index, first.table, first.gateway)
        };
        if self.paths.iter().all(same) {
            Way::Shared((control.dst.ip(), *first))
        } else {
            Way::Apart
        }
    }

    /// Every route is known and goes the way of the probes.
    fn complete(&self) -> bool {
        !self.missing && self.paths.len() >= 2 && matches!(self.way(), Way::Shared(_))
    }
}

/// What a round found for a tunnel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Verdict {
    limit: u16,
    /// The limit is a local one, or not proven by a DF search.
    held: bool,
    /// Ask this peer to probe again.
    again: bool,
    /// A DF search proves that the path takes `limit`.
    proven: bool,
}

/// A probe result is independent of the effective limit. In particular,
/// an unchanged result after the local PMTU expires matters.
#[derive(Default)]
pub(super) struct Recovery {
    sample: Option<(SocketAddr, Instant, u16)>,
    /// The way of the packets when it was last known.
    hop: Option<Hop>,
    /// The smallest local limit not yet seen gone, and how many routes
    /// were known then.
    ceiling: Option<u16>,
    known: usize,
    /// Only a search begun after this counts.
    confirm_after: Option<Instant>,
    /// The tunnel stayed up from the run before, with the size it has.
    adopted: bool,
}

impl Recovery {
    /// The tunnel of a run before is there and carries packets of the size
    /// it was given then. It keeps that until the first DF search, which
    /// comes with the first answer of the peer. A local limit counts at
    /// once.
    pub(super) fn adopt(&mut self) {
        self.adopted = true;
    }

    /// The port of a tunnel is down until its peer proved who it is, and
    /// nothing was measured by then: there is no size to tell. The round
    /// that brings the port up tells one first ([`Self::apply`]), with a
    /// search or without.
    fn waits(&self, tunnel: &TunnelSpec, runtime: &Runtime) -> bool {
        !tunnel.enabled && self.sample.is_none() && !runtime.pmtu.contains_key(&tunnel.peer)
    }

    pub(super) fn measured(&mut self, to: SocketAddr, started: Instant, size: u16) -> bool {
        if self.sample.is_some_and(|(_, at, _)| at > started) {
            return false;
        }
        let changed = self.sample.is_none_or(|(old, _, n)| old != to || n != size);
        self.sample = Some((to, started, size));
        self.adopted = false;
        changed || self.confirm_after.is_some()
    }

    /// The last search, where it went to the address the probes go to now.
    /// (The port may be another one: a NAT gave it anew.)
    fn sample_of(&self, routes: &Routes) -> Option<(SocketAddr, Instant, u16)> {
        self.sample
            .filter(|(to, _, _)| routes.target.is_some_and(|t| t.ip() == to.ip()))
    }

    /// The kernel sets the lifetime of an exception. When its ceiling
    /// rises, require a search begun after that observation before growing.
    /// So too after the route changed.
    fn update(
        &mut self,
        routes: &Routes,
        current: Option<u16>,
        family: mtu::Family,
        now: Instant,
    ) -> Verdict {
        // The relay's existing unmeasured budget, in outer bytes. A
        // missing observation must never lift a known smaller limit.
        let initial = relay::leg_mtu(None, family.is_v6()) + family.ip_udp() + mtu::WIREGUARD;
        let old = current.unwrap_or(initial);
        let way = routes.way();
        let sample = self.sample_of(routes);

        let before = self.hop;
        let mut moved = false;
        let mut again = false;
        match way {
            Way::Shared(hop) => {
                moved = before.is_some_and(|b| b != hop);
                // A search towards a new address is evidence of its own.
                if before.is_some_and(|b| b.0 != hop.0) {
                    self.confirm_after = None;
                } else if moved {
                    self.confirm_after = Some(now);
                }
                again = moved || (before.is_none() && self.confirm_after.is_some());
                self.hop = Some(hop);
            }
            Way::Apart => {
                self.confirm_after = Some(now);
                self.hop = None;
            }
            Way::Unknown => {}
        }
        if moved || way == Way::Apart {
            self.adopted = false;
        }

        // (A lane that never finds its endpoint must not keep a limit.)
        let shared = matches!(way, Way::Shared(_));
        let as_much = routes.complete() || (shared && routes.paths.len() >= self.known);
        if moved {
            self.ceiling = routes.limit;
            self.known = routes.paths.len();
        } else if as_much {
            let released = self.ceiling.is_some_and(|m| {
                routes.limit.is_some_and(|r| r > m) && sample.is_none_or(|(_, _, size)| m <= size)
            });
            if released {
                self.confirm_after = Some(now);
                again = true;
            }
            self.ceiling = routes.limit;
            self.known = routes.paths.len();
        } else if let Some(limit) = routes.limit {
            self.ceiling = Some(self.ceiling.map_or(limit, |m| m.min(limit)));
        }
        let room = self.ceiling.unwrap_or(u16::MAX);

        if shared
            && let Some((_, started, size)) = sample
            && self.confirm_after.is_none_or(|after| started > after)
        {
            self.confirm_after = None;
            return Verdict {
                limit: size.min(room),
                held: room < size,
                again,
                proven: true,
            };
        }
        // A missing reply on a known route keeps its last limit. A new
        // address or next hop has no such proof.
        let mut limit = old.min(room);
        if self.adopted {
            return Verdict {
                limit,
                held: room < old,
                again,
                proven: false,
            };
        }
        if self.hop.is_none() || moved {
            limit = limit.min(initial);
        }
        if let Some((_, _, size)) = sample {
            limit = limit.min(size);
        }
        Verdict {
            limit,
            held: true,
            again,
            proven: false,
        }
    }

    /// Publish the same budget to the relay, split, bundles and MSS. The
    /// address-only lookup may differ from the actual UDP route. Use it
    /// only to lower an incomplete observation, never to confirm a path.
    /// Returns (derive the desired state again, probe again).
    fn apply(
        &mut self,
        runtime: &mut Runtime,
        peer: SiteId,
        mut routes: Routes,
        family: mtu::Family,
        now: Instant,
    ) -> (bool, bool) {
        let old = runtime.pmtu.get(&peer).copied();
        let was_held = runtime.mtu_held.contains(&peer);
        let was_provisional = runtime.provisional_pmtu.contains(&peer);
        if !routes.complete()
            && let Some(&mtu) = runtime.underlay_mtu.get(&peer)
        {
            routes.bound(mtu);
        }
        let v = self.update(&routes, old, family, now);
        // A successful initial measurement can leave the size unchanged.
        // Derive the MSS again even then, to retire the preliminary clamp.
        let provisional = (old.is_none() || was_provisional) && !v.proven;
        let changed = old != Some(v.limit) || v.held != was_held || provisional != was_provisional;
        if changed {
            runtime.pmtu.insert(peer, v.limit);
            if v.held {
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
        // The floor of the guard of the path MTU follows the search alone.
        let found = match self.sample_of(&routes) {
            Some((to, _, size)) => {
                let moved = runtime.df_address.insert(peer, to.ip()) != Some(to.ip());
                runtime.df_pmtu.insert(peer, size) != Some(size) || moved
            }
            None => {
                runtime.df_address.remove(&peer);
                runtime.df_pmtu.remove(&peer).is_some()
            }
        };
        (changed || found, v.again)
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
            let state = self.path_mtus.entry(peer).or_default();
            if state.waits(tunnel, &self.runtime) {
                continue;
            }
            let target = if site.uplink == Some(cfg.self_id()) {
                self.control_endpoints.get(&peer).copied()
            } else {
                Some(SocketAddr::new(
                    cfg.reach(site),
                    self.runtime.control_port_of(&cfg.network, peer),
                ))
            };
            let source = bind.map(|b| b.ip()).filter(|ip| !ip.is_unspecified());
            let control = target.zip(bind).map(|(dst, local)| Flow {
                source,
                sport: Some(local.port()),
                dst,
            });
            let outer = outer_flows(tunnel, wg, &devices, source);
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

    impl Recovery {
        /// (Usable size, held locally, ask this peer to probe again.)
        fn see(
            &mut self,
            routes: Routes,
            current: Option<u16>,
            family: mtu::Family,
            now: Instant,
        ) -> (u16, bool, bool) {
            let v = self.update(&routes, current, family, now);
            (v.limit, v.held, v.again)
        }
    }

    /// The control route and `lanes` of a tunnel whose other lanes have no
    /// endpoint yet.
    fn partly(lanes: &[u16]) -> Routes {
        Routes {
            missing: true,
            ..routes(1, lanes)
        }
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
        assert_eq!(a.see(full(), None, V4, at(1)), (1500, false, false));
        // A smaller probe wins before an ICMP exception is visible.
        a.measured(target(1), at(2), 1492);
        assert_eq!(a.see(full(), Some(1500), V4, at(3)).0, 1492);
        a.measured(target(1), at(4), 1500);
        for s in [5, 35, 605, 900] {
            assert_eq!(a.see(cached(), Some(1492), V4, at(s)), (1492, true, false));
        }
        b.measured(target(2), at(4), 1500);
        assert_eq!(b.see(routes(2, &[1500]), None, V4, at(5)).0, 1500);
        // The exception went away. A search already in flight, or one
        // that went silent and supplied no result, does not lift the cap.
        assert_eq!(a.see(full(), Some(1492), V4, at(901)), (1492, true, true));
        a.measured(target(1), at(900), 1500);
        assert_eq!(a.see(full(), Some(1492), V4, at(902)), (1492, true, false));
        assert!(a.measured(target(1), at(903), 1500));
        assert_eq!(a.see(full(), Some(1492), V4, at(904)), (1500, false, false));
    }

    #[test]
    fn a_local_drop_alone_is_enough_and_expiry_has_no_minimum_wait() {
        let now = Instant::now();
        let at = |s| now + Duration::from_secs(s);
        let full = || routes(1, &[1500; 2]);
        let mut state = Recovery::default();
        state.measured(target(1), now, 1500);
        let mut size = state.see(full(), None, V4, now).0;
        size = state.see(routes(1, &[1492, 1500]), Some(size), V4, at(1)).0;
        assert_eq!(size, 1492);
        assert_eq!(state.see(full(), Some(size), V4, at(2)), (1492, true, true));
        state.measured(target(1), at(3), 1500);
        assert_eq!(
            state.see(full(), Some(size), V4, at(4)),
            (1500, false, false)
        );
    }

    #[test]
    fn a_failed_lookup_allows_decreases_but_cannot_release_an_exception() {
        let now = Instant::now();
        let mut state = Recovery::default();
        let full = || routes(1, &[1500; 2]);
        state.measured(target(1), now, 1500);
        assert_eq!(state.see(routes(1, &[1492, 1500]), None, V4, now).0, 1492);
        let mut partial = routes(1, &[1500]);
        partial.missing = true;
        assert_eq!(state.see(partial, Some(1492), V4, now), (1492, true, false));
        let next = now + Duration::from_secs(1);
        state.measured(target(1), next, 1400);
        let failed = Routes {
            target: Some(target(1)),
            missing: true,
            ..Routes::default()
        };
        assert_eq!(state.see(failed, Some(1492), V4, next).0, 1400);
        assert_eq!(state.see(full(), Some(1400), V4, next).0, 1400);
        assert_eq!(
            Recovery::default().see(Routes::default(), None, V4, now).0,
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

    /// The kernel keeps what an ICMP message says for the route, and the
    /// usable size follows that. Would the floor follow it too, each forged
    /// message just above it would make room for the next, 80 bytes lower.
    #[test]
    fn what_the_kernel_keeps_for_a_route_does_not_lower_the_floor() {
        let (cfg, mut runtime, peer) = encrypted_tunnel();
        let floor = |runtime: &Runtime| {
            let pmtu = derive(&cfg, runtime).learn.shield.pmtu;
            pmtu.map(|guard| guard.floor(false))
        };
        let mut state = Recovery::default();
        let now = Instant::now();
        let at = |s| now + Duration::from_secs(s);
        state.apply(&mut runtime, peer, routes(1, &[1500; 4]), V4, now);
        assert_eq!(floor(&runtime), Some(1280), "no search yet");
        state.measured(target(1), now, 1500);
        assert!(
            state
                .apply(&mut runtime, peer, routes(1, &[1500; 4]), V4, at(1))
                .0
        );
        assert_eq!(floor(&runtime), Some(1420));
        for (s, forged) in [(2, 1420), (3, 1340)] {
            state.apply(&mut runtime, peer, routes(1, &[forged; 4]), V4, at(s));
            assert_eq!(runtime.pmtu[&peer], forged);
            assert_eq!(floor(&runtime), Some(1420), "after {forged}");
        }
        // The path itself got narrower, and a search says so.
        state.measured(target(1), at(4), 1400);
        state.apply(&mut runtime, peer, routes(1, &[1400; 4]), V4, at(5));
        assert_eq!(floor(&runtime), Some(1320));
        // Another address: what was found towards the one before is over.
        state.apply(&mut runtime, peer, routes(2, &[1500; 4]), V4, at(6));
        assert_eq!(floor(&runtime), Some(1280));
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
        let flows = outer_flows(&d.tunnels[0], Some(wg), &devices, None);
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
        let own = Some([192, 0, 2, 9].into());
        let from = outer_flows(&d.tunnels[0], Some(wg), &devices, own);
        assert_eq!(from[1].unwrap().source, own);
        assert!(from[2].is_none());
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
    fn a_move_does_not_inherit_the_old_probe() {
        let now = Instant::now();
        let later = now + Duration::from_secs(1);
        for host in [2, 1] {
            let mut state = Recovery::default();
            state.measured(target(1), now, 1500);
            assert_eq!(state.see(routes(1, &[1500]), None, V4, now).0, 1500);
            // Another address, or another interface to the same one.
            let moved = || {
                let mut r = routes(host, &[1500]);
                r.paths.iter_mut().for_each(|(_, p)| p.index = 9);
                r
            };
            let (limit, held, again) = state.see(moved(), Some(1500), V4, later);
            assert!(held && again && limit < 1492);
            state.measured(target(host), later + Duration::from_secs(1), 1500);
            let at = later + Duration::from_secs(2);
            assert_eq!(state.see(moved(), Some(limit), V4, at).0, 1500);
            assert!(!state.measured(target(1), now, 1492), "late result");
        }
    }

    /// The probes come from the control port alone. Once more for a lane
    /// that is new, or behind another port of its NAT, they would say
    /// nothing else, and running tunnels went to 1480 for it.
    #[test]
    fn another_port_or_lane_on_the_same_way_keeps_the_size() {
        let now = Instant::now();
        let later = now + Duration::from_secs(1);
        let mut state = Recovery::default();
        state.measured(target(1), now, 1500);
        let same = (1500, false, false);
        assert_eq!(state.see(routes(1, &[1500; 2]), None, V4, now), same);
        let mut port = routes(1, &[1500; 2]);
        port.paths[2].0.dst.set_port(62001);
        port.paths[0].0.dst.set_port(62002);
        port.target = Some(port.paths[0].0.dst);
        assert_eq!(state.see(port, Some(1500), V4, later), same);
        assert_eq!(
            state.see(routes(1, &[1500; 4]), Some(1500), V4, later),
            same
        );
        // The daemon of the peer starts again: its WireGuard peer is made
        // anew here, without an endpoint for a moment.
        assert_eq!(state.see(partly(&[]), Some(1500), V4, later), same);
        assert_eq!(state.see(partly(&[1500]), Some(1500), V4, later), same);
    }

    #[test]
    fn a_lane_that_goes_another_way_is_not_proven_by_the_probes() {
        let mut mismatch = routes(1, &[1500; 2]);
        mismatch.paths[2].0.dst = target(2);
        assert_eq!(mismatch.way(), Way::Apart);
        let diverging = || {
            let mut r = routes(1, &[1500; 2]);
            r.paths[2].1.index = 7;
            r
        };
        assert_eq!(diverging().way(), Way::Apart);
        let now = Instant::now();
        let at = |s| now + Duration::from_secs(s);
        let mut state = Recovery::default();
        state.measured(target(1), now, 1500);
        assert_eq!(state.see(diverging(), None, V4, at(1)), (1480, true, false));
        // Back on the way of the probes: a search begun since then.
        let back = || routes(1, &[1500; 2]);
        assert_eq!(state.see(back(), Some(1480), V4, at(2)), (1480, true, true));
        assert_eq!(
            state.see(back(), Some(1480), V4, at(3)),
            (1480, true, false)
        );
        state.measured(target(1), at(4), 1500);
        assert_eq!(
            state.see(back(), Some(1480), V4, at(5)),
            (1500, false, false)
        );
        // The address a packet leaves from is no other way by itself.
        let mut address = routes(1, &[1500]);
        address.paths[1].1.source = Some([192, 0, 2, 77].into());
        assert!(address.complete());
    }

    /// What the tunnel and the relay get for a tunnel with four lanes: the
    /// split, the MSS and the MTU of the legs.
    fn sizes(cfg: &Config, runtime: &Runtime, peer: SiteId) -> (u16, u16, u16) {
        let d = derive(cfg, runtime);
        let mss = d.mss.iter().find(|r| !r.ipv6).unwrap().mss;
        assert!(d.mss.iter().all(|r| r.ipv6 || r.mss == mss));
        let leg = relay::leg_mtu(runtime.pmtu.get(&peer).copied(), false);
        (d.frag[&d.tunnels[0].name], mss, leg)
    }

    /// A start, as the daemon goes through it: the search of the first
    /// contact comes first, then the tunnel is built, and its lanes find
    /// their endpoints one after the other. `path` is the DF result, `local`
    /// what the kernel says. Returns every size on the way.
    fn start(path: u16, local: u16) -> (Vec<u16>, (u16, u16, u16)) {
        let (cfg, mut runtime, peer) = encrypted_tunnel();
        let mut state = Recovery::default();
        let now = Instant::now();
        runtime.underlay_mtu.insert(peer, 1500);
        state.measured(target(1), now, path);
        let mut seen = Vec::new();
        for (s, lanes) in [(1, 0), (2, 1), (3, 3), (8, 4), (9, 4)] {
            let mut r = partly(&vec![local; lanes]);
            r.missing = lanes < 4;
            r.bound(local);
            let (_, again) = state.apply(&mut runtime, peer, r, V4, now + Duration::from_secs(s));
            assert!(!again, "a search more after {s} s");
            assert!(!runtime.provisional_pmtu.contains(&peer));
            assert_eq!(runtime.mtu_held.contains(&peer), local < path);
            seen.push(runtime.pmtu[&peer]);
        }
        (seen, sizes(&cfg, &runtime, peer))
    }

    #[test]
    fn a_start_on_a_path_of_1500_never_goes_below_it() {
        assert_eq!(start(1500, 1500), (vec![1500; 5], (1386, 1346, 1440)));
    }

    #[test]
    fn a_start_on_a_path_of_1492_begins_with_it() {
        assert_eq!(start(1492, 1500), (vec![1492; 5], (1370, 1330, 1432)));
        // The path takes 1500 again, the kernel still cuts at 1492.
        assert_eq!(start(1500, 1492), (vec![1492; 5], (1370, 1330, 1432)));
    }

    /// Nothing answered the sizes of the first contact: the small budget
    /// until the search is through, whatever the lanes do.
    #[test]
    fn a_start_without_a_size_waits_only_for_the_search() {
        let (_, mut runtime, peer) = encrypted_tunnel();
        let mut state = Recovery::default();
        let now = Instant::now();
        let at = |s| now + Duration::from_secs(s);
        state.apply(&mut runtime, peer, partly(&[]), V4, at(1));
        assert_eq!(runtime.pmtu[&peer], 1480);
        assert!(runtime.provisional_pmtu.contains(&peer));
        assert!(state.measured(target(1), now, 1500));
        state.apply(&mut runtime, peer, partly(&[1500]), V4, at(2));
        assert_eq!(runtime.pmtu[&peer], 1500);
        assert!(!runtime.provisional_pmtu.contains(&peer));
    }

    /// The rounds before the peer proved who it is tell no size. The one
    /// that brings the port up has one, measured or not, before the port is
    /// up (the plan has the programs first).
    #[test]
    fn a_tunnel_that_is_down_and_not_measured_has_no_size() {
        let (cfg, up, peer) = encrypted_tunnel();
        let mut down = up.clone();
        down.identity.remove(&peer);
        let tunnel = |runtime: &Runtime| derive(&cfg, runtime).tunnels[0].clone();
        assert!(!tunnel(&down).enabled && tunnel(&up).enabled);
        let now = Instant::now();
        let mut state = Recovery::default();
        assert!(state.waits(&tunnel(&down), &down));
        // Nothing answered the first sizes: the small budget from the start.
        assert!(!state.waits(&tunnel(&up), &up));
        // The search was through first.
        state.measured(target(1), now, 1500);
        assert!(!state.waits(&tunnel(&down), &down));
        // One of a run before has the size of then, also while it is down.
        down.pmtu.insert(peer, 1500);
        let mut state = Recovery::default();
        state.adopt();
        assert!(!state.waits(&tunnel(&down), &down));
    }

    /// The size a run before left on a tunnel that stayed up (a crash).
    #[test]
    fn a_remembered_size_holds_until_the_first_search_and_no_longer() {
        let (cfg, runtime, peer) = encrypted_tunnel();
        let now = Instant::now();
        let at = |s| now + Duration::from_secs(s);
        let adopted = || {
            let mut runtime = runtime.clone();
            runtime.underlay_mtu.insert(peer, 1500);
            runtime.pmtu.insert(peer, 1500);
            let mut state = Recovery::default();
            state.adopt();
            (runtime, state)
        };
        // Not where the probes go yet, then that, then every lane.
        let rounds = || {
            [
                Routes {
                    missing: true,
                    ..Routes::default()
                },
                partly(&[]),
                routes(1, &[1500; 4]),
            ]
        };
        // It is still right: nothing changes, before and after the search.
        let (mut runtime, mut state) = adopted();
        for (s, r) in rounds().into_iter().enumerate() {
            let done = state.apply(&mut runtime, peer, r, V4, at(s as u64));
            assert_eq!(done, (false, false));
        }
        state.measured(target(1), at(3), 1500);
        // (Only the floor of the guard of the path MTU follows: it knows no
        // size before a search.)
        assert_eq!(runtime.df_pmtu.get(&peer), None);
        let done = state.apply(&mut runtime, peer, routes(1, &[1500; 4]), V4, at(4));
        assert_eq!(done, (true, false));
        assert_eq!(runtime.df_pmtu.get(&peer), Some(&1500));
        assert_eq!(runtime.df_address.get(&peer), Some(&target(1).ip()));
        let guard = derive(&cfg, &runtime).learn.shield.pmtu.unwrap();
        assert!(guard.peers.contains(&target(1).ip()), "{guard:?}");
        let done = state.apply(&mut runtime, peer, routes(1, &[1500; 4]), V4, at(5));
        assert_eq!(done, (false, false));
        assert_eq!(sizes(&cfg, &runtime, peer), (1386, 1346, 1440));
        // The path is smaller by now: the first search says so.
        for known in 0..3 {
            let (mut runtime, mut state) = adopted();
            for (s, r) in rounds().into_iter().take(known).enumerate() {
                state.apply(&mut runtime, peer, r, V4, at(s as u64));
            }
            assert!(state.measured(target(1), at(3), 1492));
            state.apply(&mut runtime, peer, partly(&[]), V4, at(4));
            assert_eq!(runtime.pmtu[&peer], 1492);
            assert_eq!(sizes(&cfg, &runtime, peer), (1370, 1330, 1432));
        }
        // The kernel knows of it: no search is needed.
        let (mut runtime, mut state) = adopted();
        let mut cached = partly(&[]);
        cached.bound(1492);
        state.apply(&mut runtime, peer, cached, V4, now);
        assert_eq!(runtime.pmtu[&peer], 1492);
        assert!(runtime.mtu_held.contains(&peer));
        // The box is elsewhere by now: it says nothing there.
        let (mut runtime, mut state) = adopted();
        state.apply(&mut runtime, peer, routes(1, &[1500; 4]), V4, now);
        state.apply(&mut runtime, peer, routes(2, &[1500; 4]), V4, at(1));
        assert_eq!(runtime.pmtu[&peer], 1480);
    }

    /// From 1492 back to 1500 right after a start: the kernel's limit was
    /// there before the lanes. It counts until it is seen gone and a search
    /// begun after that found 1500, also while a lane has no endpoint.
    #[test]
    fn a_limit_from_before_the_start_still_takes_a_fresh_search() {
        let now = Instant::now();
        let at = |s| now + Duration::from_secs(s);
        for all in [true, false] {
            let known = |size: u16| {
                let mut r = routes(1, &vec![size; if all { 4 } else { 3 }]);
                r.missing = !all;
                r.bound(size);
                r
            };
            let mut state = Recovery::default();
            state.measured(target(1), now, 1492);
            assert_eq!(state.see(partly(&[]), None, V4, at(1)).0, 1492);
            assert_eq!(state.see(known(1492), Some(1492), V4, at(2)).0, 1492);
            // The path is back, the kernel does not know yet.
            state.measured(target(1), at(30), 1500);
            let held = (1492, true, false);
            assert_eq!(state.see(known(1492), Some(1492), V4, at(31)), held);
            // Less is known for a moment: that lifts nothing.
            assert_eq!(state.see(partly(&[1500]), Some(1492), V4, at(32)), held);
            assert_eq!(
                state.see(known(1500), Some(1492), V4, at(33)),
                (1492, true, true)
            );
            state.measured(target(1), at(32), 1500);
            assert_eq!(state.see(known(1500), Some(1492), V4, at(34)), held);
            state.measured(target(1), at(35), 1500);
            assert_eq!(
                state.see(known(1500), Some(1492), V4, at(36)),
                (1500, false, false)
            );
        }
    }
}
