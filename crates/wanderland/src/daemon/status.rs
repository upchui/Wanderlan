//! The status of a network for the API, with what it reads of the kernel.

use wanderlan_core::api::{
    BreakoutFamily, BreakoutStatus, ForwardStatus, PeerStatus, PendingChange, PortState,
    PortTraffic, SiteState, SiteSummary, Status, UplinkStatus,
};
use wanderlan_core::sys::breakout::Egress;
use wanderlan_core::sys::shape::ShapeOps as _;
use wanderlan_core::sys::tc::TcAction;

use super::*;

/// One shared WG watch. Only an early outer call can request a deferred
/// turn. The ordinary and deferred paths consume the same deadline.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum WatchAt {
    Regular(Instant),
    Auto(Instant),
    Pending(Instant),
}

impl WatchAt {
    pub(super) fn wake(self) -> Option<Instant> {
        match self {
            Self::Pending(at) => Some(at),
            _ => None,
        }
    }

    fn enter(&mut self, now: Instant, deferred: bool) -> bool {
        if deferred && self.wake().is_none() {
            return false;
        }
        let (Self::Regular(at) | Self::Auto(at) | Self::Pending(at)) = *self;
        if now < at {
            if matches!(*self, Self::Auto(_)) {
                *self = Self::Pending(at);
            }
            return false;
        }
        // Consume once, even on a failed read. Never chain retries.
        *self = Self::Regular(now + WG_WATCH_EVERY);
        true
    }

    fn lanes(gate: Instant, observed: Instant, any_auto: bool, defer: bool) -> Self {
        let due = gate + LANE_WATCH_EVERY;
        if !any_auto {
            return Self::Regular(due);
        }
        // The last lane may have returned long after the gate.
        let due = due.max(observed + LANE_WATCH_EVERY / 2);
        if defer {
            Self::Auto(due)
        } else {
            Self::Regular(due)
        }
    }
}

/// How old the FDB snapshot used for the status may be.
const FDB_CACHE_TTL: Duration = Duration::from_secs(5);

/// What the status reads of the kernel besides the links, shared by the
/// requests of [`KERNEL_TTL`] and read again after a reconcile that changed
/// something.
pub(super) struct KernelView {
    at: Instant,
    /// [`Host::applied_count`] before it was read.
    applied: u64,
    /// The programs of wanderlan in place, by interface index and
    /// direction, on TCX (true) or a filter.
    programs: Vec<(u32, Direction, bool, wanderlan_core::sys::tc::HookState)>,
    /// What they counted.
    counts: BTreeMap<(u32, hook::Count), u64>,
    /// The shapers of the tunnels (read where asked for).
    shapes: Option<wanderlan_core::sys::shape::ShapeState>,
    /// The IPv6 routers the programs learned (read where asked for).
    routers6: Option<Vec<wanderlan_core::sys::breakout::Router6>>,
}

impl KernelView {
    /// The program of ours on interface `index` in `direction`, as
    /// `hook_state` tells it: on TCX before one on a filter (it runs
    /// first).
    fn hook(
        &self,
        index: u32,
        direction: Direction,
    ) -> Option<&wanderlan_core::sys::tc::HookState> {
        let mut there = self
            .programs
            .iter()
            .filter(|(i, d, ..)| (*i, *d) == (index, direction));
        there
            .clone()
            .find(|(_, _, tcx, _)| *tcx)
            .or_else(|| there.next())
            .map(|(.., state)| state)
    }
}

/// Why a tunnel runs as it does, for the status (`pinned`: set to run
/// through NAT here).
fn tunnel_reason(
    t: &topology::Tunnel<'_>,
    runtime: &desired::Runtime,
    test: Option<probe::DirectTest>,
    port: u16,
    pinned: bool,
) -> String {
    let peer = &t.peer.name;
    let id = t.peer.id;
    if pinned {
        return match t.kind {
            TunnelKind::Server => {
                "nat: one flow from tunnel port to tunnel port (set here)".to_string()
            }
            _ => "nat: through NAT (set here)".to_string(),
        };
    }
    let test = test.unwrap_or_default();
    let next = test.next.map(|at| {
        let secs = at
            .saturating_duration_since(std::time::Instant::now())
            .as_secs();
        if secs >= 120 {
            format!("; next test in {} min", secs / 60)
        } else {
            format!("; next test in {secs} s")
        }
    });
    match t.kind {
        TunnelKind::Server => "direct: the servers reach each other".to_string(),
        TunnelKind::Client => match runtime.direct.get(&id) {
            Some(ip) => format!(
                "direct: reached at {}",
                std::net::SocketAddr::new(*ip, port)
            ),
            None if test.tested => format!(
                "nat: not reachable from here at UDP {port} (behind NAT or a firewall); it opens the flows"
            ),
            None => "nat: not tested yet (a client tests once it is connected)".to_string(),
        },
        TunnelKind::Uplink => {
            if runtime.uplink_direct {
                format!("direct: \"{peer}\" reaches this site at UDP {port}")
            } else if test.reached {
                format!(
                    "nat: reached at UDP {port}, waiting for \"{peer}\" to run direct (or it is set to nat there)"
                )
            } else if test.tested {
                format!(
                    "nat: \"{peer}\" cannot reach this site at UDP {port} (NAT, a firewall, or set to nat there){}",
                    next.unwrap_or_default()
                )
            } else {
                "nat: not tested yet".to_string()
            }
        }
    }
}

/// One family of a breakout for the status: the interface it leaves by, or
/// why it goes through the tunnel.
fn breakout_family(r: &Result<Egress, String>) -> BreakoutFamily {
    match r {
        Ok(egress) => BreakoutFamily {
            dev: Some(egress.dev().to_string()),
            gateway: match egress {
                Egress::Fixed {
                    gateway: Some(g), ..
                } => Some(g.to_string()),
                Egress::Fixed { gateway: None, .. } => Some("direct".into()),
                Egress::Main { .. } => None,
            },
            reason: None,
        },
        Err(why) => BreakoutFamily {
            reason: Some(why.clone()),
            ..BreakoutFamily::default()
        },
    }
}

/// Whether frames go to the router of a breakout: the pair is in place, and
/// the program of each trunk port of its segment there is sends them (which
/// it does only while everything else of it is in place); as `links` and
/// the programs of `view` tell.
fn breakout_ready<'a>(
    desired: &'a desired::Desired,
    links: &'a [wanderlan_core::sys::LinkState],
    view: &KernelView,
) -> impl Fn(&wanderlan_core::sys::breakout::BreakoutSpec) -> bool + 'a {
    // The VLANs the programs of the trunk ports of the segments with a
    // breakout send to their routers (as their names say).
    let mut diverted: BTreeMap<&str, Vec<u16>> = BTreeMap::new();
    for trunk in desired
        .trunks
        .iter()
        .filter(|t| desired.breakout.iter().any(|b| b.bridge == t.bridge))
    {
        if let Some(link) = links.iter().find(|l| l.name == trunk.name) {
            // (Its name where it is one of a program: as `hook_name`.)
            let name = view
                .hook(link.index, Direction::Ingress)
                .filter(|h| hook::parse_name(&h.name).is_some())
                .map_or("", |h| h.name.as_str());
            diverted.insert(
                trunk.name.as_str(),
                wanderlan_core::datapath::diverted_vlans(name),
            );
        }
    }
    move |b: &wanderlan_core::sys::breakout::BreakoutSpec| {
        let router = links.iter().find(|l| l.name == b.router);
        let port = links.iter().find(|l| l.name == b.port);
        router.is_some_and(|l| l.admin_up)
            && port.is_some_and(|l| l.admin_up && l.master.is_some())
            && b.active()
            && {
                let mut trunks = desired
                    .trunks
                    .iter()
                    .filter(|t| t.bridge == b.bridge)
                    .filter_map(|t| diverted.get(t.name.as_str()))
                    .peekable();
                trunks.peek().is_some() && trunks.all(|vids| vids.contains(&b.vid))
            }
    }
}

impl Controller {
    pub(super) async fn status(&self) -> Status {
        let links = self.links(KERNEL_TTL).await.unwrap_or_default();
        let macs_per_port = self.macs_per_port().await;
        let derived = self.derived();
        let probes = self.probes.read().map(|t| t.clone()).unwrap_or_default();
        let rates = self.rates.read().map(|r| r.clone()).unwrap_or_default();
        let confirmed_fp = derived
            .confirmed
            .as_ref()
            .map(|v| v.fingerprint.clone())
            .unwrap_or_default();
        let pending = self.pending.as_ref().map(|p| PendingChange {
            remaining_secs: p
                .deadline
                .saturating_duration_since(Instant::now())
                .as_secs(),
            source: p.source.clone(),
            note: p.join.as_ref().and_then(|j| j.note.clone()),
            first: p.previous.is_none(),
        });
        let blocked: Vec<String> = self.runtime.blocked.iter().cloned().collect();
        let blocked_retry: Vec<api::BlockedRetry> = self
            .loop_retries
            .waiting(std::time::Instant::now())
            .into_iter()
            .filter(|r| self.runtime.blocked.contains(&r.port))
            .collect();
        let suspect_macs: Vec<String> = self
            .suspects
            .values()
            .filter(|(at, _)| at.elapsed() < crate::fdb_guard::SUSPECT_SHOWN)
            .map(|(_, hint)| hint.clone())
            .collect();
        let Some(cfg) = &self.config else {
            let view = self.kernel_view(false, false).await;
            let programs = self.bpf_programs(&links, &view);
            return Status {
                version: wanderlan_core::version_line().into(),
                state: SiteState::Unconfigured,
                site: None,
                address: None,
                second_address: None,
                online: false,
                trunk: None,
                bridge: self
                    .bridge_on_disk()
                    .unwrap_or_else(|| wanderlan_core::BRIDGE_NAME.to_string()),
                vlans: None,
                revision: 0,
                fingerprint: String::new(),
                local_fingerprint: String::new(),
                pending,
                last_error: self.last_error.clone(),
                peers: Vec::new(),
                sites: Vec::new(),
                blocked,
                blocked_retry,
                suspect_macs,
                mac_table_total: self.mac_table_total,
                invites: 0,
                trunks: Vec::new(),
                trunk_ports: Vec::new(),
                missing_ports: Vec::new(),
                sync_problem: None,
                address_problem: None,
                site_id: self.own_id().map(|id| id.to_string()),
                breakout: Vec::new(),
                client_breakouts: Vec::new(),
                client_reports_awaited: false,
                forwards: Vec::new(),
                uplinks: Vec::new(),
                network: self.network.clone(),
                tag: self.tag,
                networks: self.host.networks(),
                conflicts: Vec::new(),
                collisions: Vec::new(),
                shared_switch: Vec::new(),
                kernel: self.kernel_notes(&programs),
                bpf_access: self.sys.bpf_access(),
                bpf_attach: self.sys.bpf_attach(),
                bpf_programs: programs,
                signatures: None,
                file_problems: self.host.file_problems(),
                tcp_congestion: crate::congestion::status(&self.network),
                box_interfaces: Vec::new(),
                guard_problem: crate::guard::problem(),
                firewall_problem: crate::firewall::problem(),
            };
        };
        let desired = derived
            .desired
            .clone()
            .unwrap_or_else(|| Arc::new(desired::derive(cfg, &self.runtime)));
        let me = cfg.self_site();
        let tunnels = topology::tunnels_for(&cfg.network, cfg.self_id());
        let direct: BTreeSet<SiteId> = tunnels.iter().map(|t| t.peer.id).collect();
        // (IPv6 routers learned only where IPv6 breaks out.)
        let wants_routers6 = desired.breakout.iter().any(|b| b.v6.is_ok());
        let view = self.kernel_view(self.shaping(), wants_routers6).await;
        let programs = self.bpf_programs(&links, &view);
        let counted = self.counted(&desired, &links, &view);
        // The shapers of the tunnels, read where the setting is on.
        let shapes = view.shapes.as_ref().filter(|_| self.shaping());
        // The WireGuard device of the encrypted tunnels, read once.
        let wg_spec = desired.wireguard.first();
        let wg_device = match wg_spec.and_then(|w| links.iter().find(|l| l.name == w.name)) {
            Some(link) => self.sys.wireguard(link.index).await.unwrap_or_else(|e| {
                debug!("{e}");
                None
            }),
            None => None,
        };
        let lane_devices = match wg_spec {
            Some(spec) if !spec.lanes.is_empty() => self.read_lane_devices(spec, &links).await,
            _ => super::lanes::LaneDevices::new(),
        };
        // What the compression dropped on the network's WireGuard devices
        // (all their tunnels), where the programs are this daemon's; what the
        // programs dropped of the legs' packets without the MPTCP option; and
        // what the bundling did not put together, or failed to cut.
        let mut short_drops = 0;
        let mut bundle_drops = (0, 0);
        let mut wg_indexes = Vec::new();
        let compress_drops = wg_spec.map_or((0, 0), |spec| {
            let mut drops = (0, 0);
            let devices = std::iter::once(&spec.name).chain(spec.lanes.iter().map(|l| &l.name));
            for link in devices.filter_map(|name| links.iter().find(|l| l.name == *name)) {
                wg_indexes.push(link.index);
                for direction in [Direction::Ingress, Direction::Egress] {
                    if view
                        .hook(link.index, direction)
                        .is_some_and(|state| state.own)
                    {
                        let n = |what| view.counts.get(&(link.index, what)).copied().unwrap_or(0);
                        match direction {
                            Direction::Ingress => {
                                drops.0 += n(hook::Count::Undecodable);
                                short_drops += n(hook::Count::HeadersRefused);
                                bundle_drops.0 += n(hook::Count::BundleLost);
                            }
                            Direction::Egress => {
                                drops.1 += n(hook::Count::CompressFailed);
                                short_drops += n(hook::Count::HeadersFailed);
                                bundle_drops.1 += n(hook::Count::BundleFailed);
                            }
                        }
                    }
                }
            }
            drops
        });
        // Why the programs of a tunnel measure nothing, read once.
        let unmeasured = wanderlan_core::sys::pacer::missing();
        let peers = tunnels
            .iter()
            .map(|t| {
                let port = t.ifname(self.tag);
                let link = links.iter().find(|l| l.name == port);
                let self_online = me.is_none_or(|s| s.online);
                let port_state = self.port_state(t, link, self_online);
                let macs = link.map_or(0, |l| macs_per_port.get(&l.index).copied().unwrap_or(0));
                let id = t.peer.id;
                let probe = probes.get(&id);
                let mss = desired
                    .mss
                    .iter()
                    .find(|r| r.port == port && r.dir == PortDir::Out && !r.ipv6)
                    .map(|r| r.mss)
                    // (Clamped by the BPF programs: none without them.)
                    .filter(|_| self.sys.bpf_unavailable().is_none());
                let (rx_bps, tx_bps) = rates.get(&port).copied().unwrap_or_default();
                let announce = probe.and_then(|p| p.announce);
                let vni = desired
                    .tunnels
                    .iter()
                    .find(|d| d.name == port)
                    .map(|d| d.params.vni);
                let vlans = desired
                    .tunnels
                    .iter()
                    .find(|d| d.name == port)
                    .map(|d| {
                        d.vlans
                            .keys()
                            .copied()
                            .collect::<config::VlanSet>()
                            .to_string()
                    })
                    .unwrap_or_default();
                let down_reason = desired
                    .tunnels
                    .iter()
                    .find(|d| d.name == port)
                    .and_then(|d| d.down_reason.clone())
                    .or_else(|| desired.unbuilt.get(&id).cloned())
                    .or_else(|| self.wg_key_refused.get(&id).cloned());
                // Packets split by this box before the tunnel, or why not.
                let split_error = desired
                    .frag
                    .contains_key(&port)
                    .then(|| self.sys.bpf_unavailable())
                    .flatten();
                let split_above = desired
                    .frag
                    .get(&port)
                    .copied()
                    .filter(|_| split_error.is_none());
                // Split between the boxes (IPv6 answered above a full
                // frame, whatever the limit).
                let split_between = split_above.is_some() && desired.whole.contains(&port);
                let bundled = split_between
                    && wg_spec
                        .and_then(|s| s.peer(id))
                        .is_some_and(|p| self.bundling.contains(&p.set.inner));
                // (A Packet Too Big only where IPv6 may be that large.)
                let split_count = |what, min: u16| {
                    split_above
                        .filter(|limit| *limit >= min)
                        .and(link)
                        .and_then(|l| counted(l.index, Direction::Egress, what))
                };
                // (A plain tunnel without the setting has none of either.)
                let shaper = if desired::limited(cfg, id) {
                    Some(self.limits.status(&self.network, id).unwrap_or_else(|| {
                        api::ShaperStatus {
                            limit: true,
                            note: Some("not in place yet".into()),
                            ..api::ShaperStatus::default()
                        }
                    }))
                } else {
                    shapes
                        .as_ref()
                        .filter(|_| cfg.local.shape_of(id) != config::Shape::Off)
                        .map(|state| self.shaper_of(cfg, t).status(state, link.map(|l| l.index)))
                };
                // The broadcasts dropped beyond the limits, where this daemon
                // put the program of the tunnel in place.
                let limited = desired
                    .tunnels
                    .iter()
                    .any(|d| d.name == port && d.storm.is_some());
                let storm_drops = link
                    .filter(|l| {
                        limited
                            && view
                                .hook(l.index, Direction::Egress)
                                .is_some_and(|state| state.own)
                    })
                    .map(|l| self.storm_drops(l.index, &view))
                    .unwrap_or_default();
                let encrypted = cfg.network.tunnel_encrypted(cfg.self_id(), id);
                let reachable = probe.is_some_and(|p| p.reachable);
                let in_sync = self.in_sync(t, announce.as_ref(), &confirmed_fp);
                // Since when it may shake hands (as the watch saw it last,
                // or now).
                let ready = self
                    .wg_ready_now(probe, port_state, in_sync)
                    .then(|| self.wg_ready.get(&id).copied().unwrap_or_else(Instant::now));
                let wireguard = wg_spec.zip(wg_device.as_ref()).and_then(|(spec, device)| {
                    let mut wg =
                        self.wg_peer_status(id, spec, device, ready, probe, &lane_devices)?;
                    wg.compress = Some(self.compress_status(id, spec, compress_drops));
                    wg.bundle = Some(self.bundle_status(id, spec, &wg_indexes, bundle_drops));
                    Some(wg)
                });
                let pacer = desired
                    .tunnels
                    .iter()
                    .find(|d| d.name == port)
                    .map(|d| self.pacer_status(cfg, d, &unmeasured));
                // The lane relay of an encrypted tunnel, or why this box
                // runs none.
                let relay = encrypted
                    .then(|| {
                        let inner = wg_spec
                            .and_then(|s| s.lane_tunnels.iter().find(|l| l.peer == id))
                            .map(|l| l.inner);
                        crate::relay::status(self.relay.as_ref(), &self.network, inner)
                    })
                    .flatten()
                    .map(|status| wanderlan_core::api::RelayStatus {
                        short_drops,
                        ..status
                    });
                PeerStatus {
                    shaper,
                    pacer,
                    storm_drops,
                    encrypted,
                    wireguard,
                    relay,
                    name: cfg.network.label(id),
                    address: cfg.reach(t.peer).to_string(),
                    network_address: (cfg.reach(t.peer) != cfg.home_of(t.peer))
                        .then(|| cfg.home_of(t.peer).to_string()),
                    port,
                    port_state,
                    vlans,
                    trunk: cfg.trunk_ports_for(id).join("+"),
                    reachable,
                    last_reply_secs: probe
                        .and_then(|p| p.last_reply)
                        .and_then(|r| r.elapsed().ok())
                        .map(|d| d.as_secs()),
                    // The last answer's, only while it answers.
                    rtt_ms: probe.filter(|p| p.reachable).and_then(|p| p.rtt_ms),
                    rtt_stats: probe.and_then(probe::PeerProbe::rtt_stats),
                    traffic: link.map(|l| l.traffic).unwrap_or_default(),
                    pmtu: probe.and_then(|p| p.pmtu),
                    mss,
                    fragments_lost: probe.and_then(|p| p.fragments_lost),
                    in_order: self.runtime.in_order.get(&id).copied(),
                    order: probe.and_then(|p| p.order.clone()),
                    split_size: desired::split_size(cfg, &self.runtime, id).filter(|_| bundled),
                    split_between,
                    bundled,
                    split_above,
                    split_error,
                    split_frames: split_count(hook::Count::Split, 0),
                    ptb_sent: split_count(
                        hook::Count::PacketTooBig,
                        if split_between { 0 } else { 1280 },
                    ),
                    detoured: split_count(hook::Count::Detoured, 0),
                    macs,
                    rx_bps,
                    tx_bps,
                    revision: announce.map(|a| a.revision),
                    in_sync,
                    refused: self.sync.refused.get(&id).map(|r| {
                        wanderlan_core::text::cut_bytes(
                            &r.reason,
                            wanderlan_core::text::REASON_BYTES,
                        )
                    }),
                    sync_error: self.sync_error(id, announce.map(|a| a.revision)),
                    identity: t.peer.own_id().map(|id| id.fingerprint()),
                    offered_identity: self.sync.offered.get(&id).map(ToString::to_string),
                    version: self.runtime.peer_versions.get(&id).cloned(),
                    identity_state: self.peer_keys.contains_key(&id).then(|| {
                        self.runtime
                            .identity
                            .get(&id)
                            .copied()
                            .unwrap_or_default()
                            .into()
                    }),
                    down_reason,
                    tunnel: self.runtime.mode(t, &cfg.local),
                    tunnel_reason: if encrypted {
                        "wg: inside WireGuard, encrypted".to_string()
                    } else {
                        tunnel_reason(
                            t,
                            &self.runtime,
                            probe.and_then(|p| p.direct_test),
                            // A client is tested at its port, this site at its own.
                            if t.kind == TunnelKind::Client {
                                self.runtime.tunnel_port_of(&cfg.network, id)
                            } else {
                                desired.tunnel_port
                            },
                            cfg.local.pinned_nat(id),
                        )
                    },
                    tunnel_setting: cfg.local.tunnel_pin(id),
                    vni,
                    endpoint: self.runtime.endpoints.get(&id).map(ToString::to_string),
                    endpoint_age_secs: self
                        .runtime
                        .endpoints
                        .contains_key(&id)
                        .then(|| self.endpoint_seen.get(&id))
                        .flatten()
                        .map(|at| at.elapsed().as_secs()),
                    tuning: self.tuning.get(&id).map(|(t, _)| api::TuningStatus {
                        age_secs: history::now_ms().saturating_sub(t.since_ms) / 1000,
                        ..t.clone()
                    }),
                }
            })
            .collect();
        let sites = cfg
            .network
            .sites
            .iter()
            .map(|s| SiteSummary {
                name: cfg.network.label(s.id),
                address: s.address.to_string(),
                second_address: s.second_address.map(|a| a.to_string()),
                vlans: {
                    // Own VLANs (towards its own clients only) with a "+".
                    let own = cfg.network.own_vlans(s);
                    let vlans = cfg.network.effective_vlans(s);
                    if own.is_empty() {
                        vlans.to_string()
                    } else {
                        format!("{vlans} +{own}")
                    }
                },
                online: s.online,
                is_self: s.id == cfg.self_id(),
                direct: direct.contains(&s.id),
                uplink: s.uplink.map(|up| cfg.network.label(up)),
                id: s.own_id().map(|id| id.fingerprint()),
                via: topology::via(&cfg.network, cfg.self_id(), s.id).map(|v| cfg.network.label(v)),
            })
            .collect();
        let trunks: Vec<PortTraffic> = desired
            .trunks
            .iter()
            .filter_map(|t| Some((t, links.iter().find(|l| l.name == t.name)?)))
            .map(|(t, l)| {
                let (rx_bps, tx_bps) = rates.get(&l.name).copied().unwrap_or_default();
                // The frames its VLAN rules drop, both ways where they do
                // (not known where one way is not).
                let drops: Vec<Option<u64>> = [
                    (Direction::Ingress, hook::Count::MappedDropIn),
                    (Direction::Egress, hook::Count::MappedDropOut),
                ]
                .into_iter()
                .filter(|(direction, _)| {
                    t.tc.iter()
                        .any(|r| r.direction == *direction && r.action == TcAction::Drop)
                })
                .map(|(direction, what)| counted(l.index, direction, what))
                .collect();
                // What its guard against VLAN hopping saw, where it has one.
                let hops = |what| {
                    wanderlan_core::datapath::guards_hops(t)
                        .then(|| counted(l.index, Direction::Egress, what))
                        .flatten()
                };
                PortTraffic {
                    hop_drops: hops(hook::Count::HopDrop),
                    hop_seen: hops(hook::Count::HopSeen),
                    name: l.name.clone(),
                    rx_bps,
                    tx_bps,
                    traffic: l.traffic,
                    mapped_drops: (!drops.is_empty())
                        .then(|| drops.into_iter().sum::<Option<u64>>())
                        .flatten(),
                }
            })
            .collect();
        // The IPv6 routers the programs learned (only where IPv6 breaks out).
        let routers6 = if wants_routers6 {
            view.routers6.as_deref().unwrap_or_default()
        } else {
            &[]
        };
        let ready = breakout_ready(&desired, &links, &view);
        let breakout = self.breakout_status(cfg, &desired, &links, &ready, &rates, routers6);
        let forwards = self.forward_status(me, &desired, &ready);
        let trunk_names: BTreeSet<&str> = desired.trunks.iter().map(|t| t.name.as_str()).collect();
        // The trunk ports of the other networks of the box are none either.
        let box_trunks = self.host.trunk_ports();
        let uplinks = &self.runtime.uplinks;
        let uplinks: Vec<UplinkStatus> = uplinks
            .by_name
            .iter()
            .filter(|(name, _)| {
                name.as_str() != "lo"
                    && !trunk_names.contains(name.as_str())
                    && !box_trunks.contains(name.as_str())
                    && !links
                        .iter()
                        .any(|l| l.name == **name && reconcile::is_owned(l))
            })
            .map(|(name, u)| UplinkStatus {
                name: name.clone(),
                up: u.up,
                addresses: u
                    .v4
                    .iter()
                    .map(ToString::to_string)
                    .chain(u.v6.iter().map(ToString::to_string))
                    .collect(),
                gateway4: u
                    .default4
                    .map(|g| g.map_or_else(|| "direct".to_string(), |g| g.to_string())),
                gateway6: u
                    .default6
                    .map(|g| g.map_or_else(|| "direct".to_string(), |g| g.to_string())),
                default4: uplinks.auto4.as_deref() == Some(name.as_str()),
                default6: uplinks.auto6.as_deref() == Some(name.as_str()),
                pointopoint: u.pointopoint,
            })
            .collect();
        Status {
            version: wanderlan_core::version_line().into(),
            state: if self.last_error.is_some() {
                SiteState::Error
            } else {
                SiteState::Running
            },
            site: Some(cfg.self_name().to_string()),
            address: me.map(|s| s.address.to_string()),
            second_address: me.and_then(|s| Some(s.second_address?.to_string())),
            online: me.is_none_or(|s| s.online),
            trunk: Some(cfg.trunk().to_string()),
            bridge: cfg.local.bridge().to_string(),
            vlans: me.map(|s| cfg.network.effective_vlans(s).to_string()),
            revision: cfg.network.revision,
            fingerprint: derived.fingerprint.clone(),
            local_fingerprint: config::local_fingerprint(&cfg.local),
            pending,
            last_error: self.last_error.clone(),
            peers,
            sites,
            blocked,
            blocked_retry,
            suspect_macs,
            mac_table_total: self.mac_table_total,
            invites: self.invites.list().len(),
            trunks,
            sync_problem: self.sync.sync_problem.clone(),
            address_problem: self.address_problem.clone(),
            trunk_ports: cfg.local.trunk.clone(),
            missing_ports: desired
                .trunks
                .iter()
                .filter(|t| !links.iter().any(|l| l.name == t.name))
                .map(|t| t.name.clone())
                .collect(),
            site_id: self.own_id().map(|id| id.to_string()),
            breakout,
            client_breakouts: self.client_breakouts(cfg),
            client_reports_awaited: self.client_reports_awaited(),
            forwards,
            uplinks,
            network: self.network.clone(),
            tag: self.tag,
            networks: self.host.networks(),
            conflicts: self.conflicts.clone(),
            collisions: desired
                .collisions
                .iter()
                .filter_map(|id| {
                    let why = desired.unbuilt.get(id)?;
                    Some(format!("\"{}\": {why}", cfg.network.label(*id)))
                })
                .chain(
                    self.wg_key_refused
                        .iter()
                        .filter(|(id, _)| cfg.network.site(**id).is_some())
                        .map(|(id, why)| format!("\"{}\": {why}", cfg.network.label(*id))),
                )
                .chain(self.box_collisions.iter().cloned())
                .collect(),
            shared_switch: self.shared_switch_status(),
            bpf_access: self.sys.bpf_access(),
            kernel: {
                let mut notes = self.kernel_notes(&programs);
                if let Some(why) = shapes.as_ref().and_then(|s| s.unavailable.as_ref()) {
                    notes.push(format!("Shaper: {why}: the setting shape has no effect"));
                }
                notes
            },
            bpf_attach: self.sys.bpf_attach(),
            bpf_programs: programs,
            signatures: self.signature_status(),
            file_problems: self.host.file_problems(),
            tcp_congestion: crate::congestion::status(&self.network),
            box_interfaces: self.box_status(),
            guard_problem: crate::guard::problem(),
            firewall_problem: crate::firewall::problem(),
        }
    }

    /// What the pacer measures in the tunnel `spec`, with its loss budget
    /// from `local.toml`: why nothing where its programs run without the
    /// blocks of the pacer (`unmeasured`, by interface) or there are no maps;
    /// else what the thread measured, and before it measures the tunnel
    /// (down, or just made) that it waits.
    fn pacer_status(
        &self,
        cfg: &Config,
        spec: &desired::TunnelSpec,
        unmeasured: &BTreeMap<String, String>,
    ) -> api::PacerStatus {
        let mut status = match unmeasured.get(&spec.name) {
            Some(why) => api::PacerStatus {
                note: Some(why.clone()),
                ..api::PacerStatus::default()
            },
            None => self
                .pacer
                .status(&spec.name)
                .unwrap_or_else(|| api::PacerStatus {
                    note: (!spec.enabled).then(|| "the tunnel is down".to_string()),
                    ..api::PacerStatus::default()
                }),
        };
        status.budget_percent = cfg.local.loss_budget(spec.peer).percent();
        status
    }

    /// The state of the tunnel interface `link` to the peer of `t`
    /// (`self_online`: this site is online).
    fn port_state(
        &self,
        t: &topology::Tunnel,
        link: Option<&wanderlan_core::sys::LinkState>,
        self_online: bool,
    ) -> PortState {
        if self.runtime.blocked.contains(&t.ifname(self.tag)) {
            PortState::Blocked
        } else if !self_online || !t.peer.online {
            PortState::Offline
        } else {
            match link {
                None => PortState::Missing,
                Some(l) if l.admin_up => PortState::Up,
                Some(_) => PortState::Down,
            }
        }
    }

    /// Whether the peer of `t` runs the network of this site, by what it
    /// announced last: a client what this site sent it, the others what is
    /// confirmed here (`confirmed`, its fingerprint). `None` before it
    /// announced anything.
    fn in_sync(
        &self,
        t: &topology::Tunnel,
        announce: Option<&wire::Announce>,
        confirmed: &str,
    ) -> Option<bool> {
        announce.map(|a| {
            let theirs = fingerprint_hex(&a.fingerprint);
            if t.kind == TunnelKind::Client {
                self.sync
                    .expected
                    .get(&t.peer.id)
                    .is_some_and(|v| v.fingerprint == theirs)
            } else {
                theirs == confirmed
            }
        })
    }

    /// The peer of an encrypted tunnel may shake hands with WireGuard now:
    /// it answers the probes (`probe`) and does not say that it has no
    /// WireGuard, the tunnel interface is up, it runs the network of this
    /// site and no change waits here for confirmation (the peer may not
    /// have it).
    fn wg_ready_now(
        &self,
        probe: Option<&probe::PeerProbe>,
        port_state: PortState,
        in_sync: Option<bool>,
    ) -> bool {
        probe.is_some_and(|p| p.reachable && !p.no_wireguard)
            && port_state == PortState::Up
            && in_sync != Some(false)
            && self.pending.is_none()
    }

    /// The peer `id` in the WireGuard `device` of the network (built
    /// after `spec`): the handshakes, and the port they go to (the
    /// peer's, or this site's own where it waits for the peer). `ready`:
    /// since when it may shake hands, where it may; `probe`: what its
    /// probes say.
    fn wg_peer_status(
        &self,
        id: SiteId,
        spec: &desired::WgSpec,
        device: &wanderlan_core::sys::WgDevice,
        ready: Option<Instant>,
        probe: Option<&probe::PeerProbe>,
        lanes: &super::lanes::LaneDevices,
    ) -> Option<api::WgPeerStatus> {
        let peer = spec.peer(id)?;
        let state = device.peer(&peer.set.public_key)?;
        let set_at = self.wg_set.get(&id).copied().unwrap_or(self.started);
        Some(api::WgPeerStatus {
            // (The kernel's wall clock: one stepped back puts the last
            // handshake ahead, which counts as just now.)
            handshake_secs: state
                .handshake
                .map(|t| t.elapsed().unwrap_or_default().as_secs()),
            set_secs: Some(set_at.elapsed().as_secs()),
            ready_secs: ready.map(|at| at.elapsed().as_secs()),
            endpoint: state.endpoint.map(|e| e.to_string()),
            rx_bytes: state.rx_bytes,
            tx_bytes: state.tx_bytes,
            waits: peer.set.endpoint.is_none(),
            port: peer.set.endpoint.map_or(spec.listen_port, |e| e.port()),
            none_there: probe.is_some_and(|p| p.no_wireguard),
            lanes: self.lanes_status(id, spec, lanes),
            compress: None,
            bundle: None,
        })
    }

    /// The bundling of the tunnel to `id` on the network's WireGuard
    /// devices (`spec`, their indexes in `devices`), with what the
    /// programs of this daemon dropped there (`drops`: pieces without their
    /// other, packets that failed; all tunnels of the devices).
    fn bundle_status(
        &self,
        id: SiteId,
        spec: &desired::WgSpec,
        devices: &[u32],
        drops: (u64, u64),
    ) -> api::BundleStatus {
        use wanderlan_core::sys::bundle::{TxStats, made_maps};
        let inner = spec.peer(id).map(|p| p.set.inner);
        let sends = inner.is_some_and(|inner| self.bundling.contains(&inner));
        let t = inner
            .zip(made_maps())
            .map(|(inner, maps)| {
                devices
                    .iter()
                    .filter_map(|index| maps.stats(*index, inner))
                    .fold(TxStats::default(), TxStats::plus)
            })
            .unwrap_or_default();
        let waited = t.joined.saturating_add(t.late);
        let eased = inner
            .zip(made_maps())
            .is_some_and(|(inner, maps)| maps.eased(inner));
        let from = inner
            .zip(made_maps())
            .map(|(inner, maps)| maps.arrived(inner))
            .unwrap_or_default();
        api::BundleStatus {
            sends,
            peer_takes: self.runtime.unbundlers.contains(&id),
            takes: self.unbundles && !self.runtime.bundle_off,
            off: self.runtime.bundle_off,
            frames: t.frames,
            joined: t.joined,
            alone: t.alone,
            late: t.late,
            wait_mean_us: t.held_ns.checked_div(waited).unwrap_or(0) / 1000,
            wait_max_us: t.held_max_ns / 1000,
            apart: t.apart,
            eased: sends && eased,
            lost: drops.0,
            failed: drops.1,
            came: from.came,
            missing: from.missing(),
            behind: from.behind,
            behind_most: from.farthest,
        }
    }

    /// The compression of the tunnel to `id` in the network's WireGuard
    /// device (`spec`), with what it dropped there (`drops`: undecodable,
    /// failed; all tunnels of the device).
    fn compress_status(
        &self,
        id: SiteId,
        spec: &desired::WgSpec,
        drops: (u64, u64),
    ) -> api::CompressStatus {
        let off = self.runtime.compress_off;
        let peer_decodes = self.runtime.decoders.contains(&id);
        api::CompressStatus {
            sends: peer_decodes && !off && !spec.compress.is_empty(),
            peer_decodes,
            decodes: self.decodes && !off,
            off,
            undecodable: drops.0,
            failed: drops.1,
            table: self.table_status(id),
        }
    }

    /// The table of the compression with `id`: off here, or what its slot
    /// stands at (none without one).
    fn table_status(&self, id: SiteId) -> Option<api::CompressTable> {
        use wanderlan_core::sys::ctable::Stat;
        if self.runtime.table_off {
            return Some(api::CompressTable {
                off: true,
                ..api::CompressTable::default()
            });
        }
        let status = self.table_status.borrow();
        let t = status.get(&id)?;
        let count = |s: Stat| t.counters[s as usize];
        let n = |v: usize| u64::try_from(v).unwrap_or(u64::MAX);
        Some(api::CompressTable {
            off: false,
            sends: t.send,
            peer_decodes: self.runtime.table_peers.contains(&id),
            waiting_secs: if t.send { t.waiting_s } else { 0 },
            entries: n(t.confirmed),
            defining: n(t.defining),
            received: n(t.entries),
            sent_short: count(Stat::TxShort),
            sent_defining: count(Stat::TxDef),
            sent_without: count(Stat::TxPlain),
            received_short: count(Stat::RxShort),
            received_defining: count(Stat::RxDef),
            dropped: count(Stat::RxDropped),
        })
    }

    // A fixed tunnel (even a single lane) must not be read more often
    // because it shares a device with an automatic one. Check again at wake.
    fn can_defer_watch(&self, spec: &wanderlan_core::desired::WgSpec) -> bool {
        !spec.peers.is_empty()
            && spec.peers.len() == spec.lane_tunnels.len()
            && spec.peers.iter().all(|p| {
                self.lane_laws.contains_key(&p.peer)
                    && !self.lane_force.contains_key(&p.peer)
                    && self.lane_auto_on(p.peer).is_ok()
            })
            && std::env::var_os(crate::lanes::FORCE_ENV).is_none()
    }

    /// The WireGuard of the encrypted tunnels, every
    /// [`WG_WATCH_EVERY`]: keeps since when each peer may shake hands
    /// ([`Self::wg_ready_now`]), and logs a problem the status names once
    /// when it starts and the handshake that ends it ([`crate::wg_watch`]).
    pub(super) async fn watch_wireguard(&mut self, deferred: bool) {
        let now = Instant::now();
        if !self.wg_watch_next.enter(now, deferred) {
            return;
        }
        let derived = self.derived();
        if deferred
            && !derived
                .desired
                .as_ref()
                .and_then(|d| d.wireguard.first())
                .is_some_and(|s| self.can_defer_watch(s))
        {
            // The mode changed while waiting. Leave the regular call due.
            self.wg_watch_next = WatchAt::Regular(now);
            return;
        }
        // (No encrypted tunnel: nothing to look at.)
        let (Some(cfg), Some(spec)) = (
            &self.config,
            derived
                .desired
                .as_ref()
                .and_then(|d| d.wireguard.first().cloned()),
        ) else {
            self.wg_ready.clear();
            self.wg_watch.feed(&[]);
            if !self.wg_endpoints.is_empty() {
                self.wg_endpoints.clear();
                self.publish();
            }
            if let Some(relay) = &self.relay {
                relay.feed(&self.network, None);
            }
            return;
        };
        // (Read again next time: without the links every tunnel would look
        // missing, and the watch would start over. Read anew only where an
        // interface changed since: with lanes this runs every second.)
        let (links, generation) = match self.links_watched(KERNEL_TTL).await {
            Ok(links) => links,
            Err(e) => {
                debug!("{e}");
                return;
            }
        };
        let device = match links.iter().find(|l| l.name == spec.name) {
            Some(link) => match self.sys.wireguard(link.index).await {
                Ok(device) => device,
                Err(e) => {
                    // (Read again next time.)
                    debug!("{e}");
                    return;
                }
            },
            None => None,
        };
        let lane_devices = if spec.lane_tunnels.is_empty() && spec.lanes.is_empty() {
            super::lanes::LaneDevices::new()
        } else {
            self.read_lane_devices(&spec, &links).await
        };
        let probes = self.probes.read().map(|t| t.clone()).unwrap_or_default();
        let confirmed = derived
            .confirmed
            .as_ref()
            .map(|v| v.fingerprint.clone())
            .unwrap_or_default();
        let self_online = cfg.self_site().is_none_or(|s| s.online);
        let mut ready = BTreeMap::new();
        let mut seen = Vec::new();
        for t in topology::tunnels_for(&cfg.network, cfg.self_id()) {
            let id = t.peer.id;
            if !cfg.network.tunnel_encrypted(cfg.self_id(), id) {
                continue;
            }
            let port = t.ifname(self.tag);
            let port_state =
                self.port_state(&t, links.iter().find(|l| l.name == port), self_online);
            let probe = probes.get(&id);
            let reachable = probe.is_some_and(|p| p.reachable);
            let in_sync = self.in_sync(&t, probe.and_then(|p| p.announce.as_ref()), &confirmed);
            if self.wg_ready_now(probe, port_state, in_sync) {
                ready.insert(id, self.wg_ready.get(&id).copied().unwrap_or(now));
            }
            let Some(wg) = device.as_ref().and_then(|device| {
                self.wg_peer_status(
                    id,
                    &spec,
                    device,
                    ready.get(&id).copied(),
                    probe,
                    &lane_devices,
                )
            }) else {
                continue;
            };
            let name = cfg.network.label(id);
            // (With the address it is reached at where that is set here.)
            let reach = cfg.reach(t.peer);
            let at = (reach != cfg.home_of(t.peer)).then(|| reach.to_string());
            let problem = wg.problem(reachable, port_state, &name, at.as_deref());
            seen.push(crate::wg_watch::Seen {
                peer: id,
                name,
                wg,
                problem,
            });
        }
        self.wg_ready = ready;
        // Where WireGuard found the peers (their handshakes prove their
        // keys): their probes from there are challenged first.
        let endpoints: BTreeMap<SiteId, std::net::IpAddr> = seen
            .iter()
            .filter_map(|s| {
                let at = s.wg.endpoint.as_deref()?.parse::<std::net::SocketAddr>();
                Some((s.peer, at.ok()?.ip().to_canonical()))
            })
            .collect();
        if endpoints != self.wg_endpoints {
            self.wg_endpoints = endpoints;
            self.publish();
        }
        for news in self.wg_watch.feed(&seen) {
            let level = if news.warn { Level::Warn } else { Level::Info };
            self.events.emit(level, Some(&news.peer), news.text);
        }
        self.tick_lanes(&spec, (&links, generation), device.as_ref(), &lane_devices)
            .await;
        if !spec.lane_tunnels.is_empty() {
            // tick_lane_auto refreshed the laws and stamped the CPU counters
            // after the whole series of WG reads. No retry on partial reads.
            let any = !self.lane_laws.is_empty()
                && spec.lane_tunnels.iter().any(|t| {
                    self.lane_laws.contains_key(&t.peer) && !self.lane_force.contains_key(&t.peer)
                });
            let complete = any
                && device.is_some()
                && spec
                    .lanes
                    .iter()
                    .all(|l| lane_devices.contains_key(&l.lane));
            let observed = self.lane_moved.map_or_else(Instant::now, |(at, _)| at);
            self.wg_watch_next =
                WatchAt::lanes(now, observed, any, complete && self.can_defer_watch(&spec));
        }
    }

    /// The local breakouts of this site as the status has them, without
    /// the rest of the status (the FDB, the peers): for its report to its
    /// server, which takes neither their traffic nor their IPv6 routers.
    pub(super) async fn breakout_now(&self) -> Vec<BreakoutStatus> {
        let Some(cfg) = &self.config else {
            return Vec::new();
        };
        let links = self.links(KERNEL_TTL).await.unwrap_or_default();
        let desired = self
            .derived()
            .desired
            .unwrap_or_else(|| Arc::new(desired::derive(cfg, &self.runtime)));
        let view = self.kernel_view(false, false).await;
        let ready = breakout_ready(&desired, &links, &view);
        let all = self.breakout_status(cfg, &desired, &links, &ready, &BTreeMap::new(), &[]);
        // One that does not run is not in place, as one whose VLAN is not on
        // the trunk: the server is told nothing of it (nor of the network
        // that has the breakouts of the box).
        let runs = desired
            .breakout
            .iter()
            .filter(|b| b.public)
            .map(|b| self.runs(b));
        all.into_iter()
            .zip(runs)
            .filter_map(|(b, runs)| runs.then_some(b))
            .collect()
    }

    /// Whether the local breakout `b` of this network runs on the box (each
    /// until the first reconcile): those of one network of the box do.
    fn runs(&self, b: &wanderlan_core::sys::breakout::BreakoutSpec) -> bool {
        self.breakouts
            .as_ref()
            .is_none_or(|ids| ids.contains(&b.id))
    }

    /// The local breakouts of this site as they are on this box (`links`;
    /// `ready` as [`breakout_ready`] tells), with their traffic of `rates`
    /// and the IPv6 routers learned (`routers6`). One that does not run
    /// shows nothing of the box: the router of its name, if any, is that of
    /// another network's breakout.
    pub(super) fn breakout_status(
        &self,
        cfg: &config::Config,
        desired: &desired::Desired,
        links: &[wanderlan_core::sys::LinkState],
        ready: &dyn Fn(&wanderlan_core::sys::breakout::BreakoutSpec) -> bool,
        rates: &BTreeMap<String, (u64, u64)>,
        routers6: &[wanderlan_core::sys::breakout::Router6],
    ) -> Vec<BreakoutStatus> {
        let me = cfg.self_site();
        // Another network has the breakouts of the box: these go through
        // the tunnel.
        let lost = self
            .breakouts_lost_to
            .as_deref()
            .map(wanderlan_core::merge::breakout_taken);
        let family = |f| match &lost {
            Some(why) => BreakoutFamily {
                reason: Some(why.clone()),
                ..BreakoutFamily::default()
            },
            None => breakout_family(f),
        };
        desired
            .breakout
            .iter()
            .filter(|b| b.public)
            .map(|b| {
                let runs = self.runs(b);
                let router = links.iter().find(|l| runs && l.name == b.router);
                let full = wanderlan_core::sys::hook::ROUTERS6_FULL;
                let mut learned: Vec<&wanderlan_core::sys::breakout::Router6> =
                    routers6.iter().filter(|r| runs && r.id == b.id).collect();
                learned.sort_by_key(|r| r.age);
                let routers6_full = learned
                    .iter()
                    .find(|r| r.mac == full)
                    .map(|r| routers6_full_text(r.age));
                learned.retain(|r| r.mac != full);
                let rate = rates.get(&b.router).filter(|_| runs);
                let (rx_bps, tx_bps) = rate.copied().unwrap_or_default();
                BreakoutStatus {
                    vid: b.vid,
                    bridge: self.on_box(&b.bridge).to_string(),
                    router: b.router.clone(),
                    uplink: me
                        .and_then(|s| s.breakout.get(&b.vid))
                        .and_then(|c| c.uplink.clone()),
                    except: b.except.iter().map(ToString::to_string).collect(),
                    ipv4: family(&b.v4),
                    ipv6: family(&b.v6),
                    ready: runs && ready(b),
                    blocked: (runs && !self.forward_drops.is_empty()).then(|| {
                        format!(
                            "{} drops forwarded packets (its policy): it must accept those of {} (e.g. ufw: route allow; Docker's chain DOCKER-USER wanderlan fills itself where iptables runs on nftables)",
                            self.forward_drops.join(", "),
                            b.router
                        )
                    }),
                    rx_bps,
                    tx_bps,
                    traffic: router.map(|l| l.traffic).unwrap_or_default(),
                    upnp: b
                        .upnp
                        .then(|| self.upnp_status.get(&b.router).cloned().unwrap_or_default()),
                    routers6: learned
                        .iter()
                        .map(|r| api::Router6 {
                            mac: wanderlan_core::breakout::mac_text(&r.mac),
                            age_secs: r.age.as_secs(),
                        })
                        .collect(),
                    routers6_full,
                    fastpath: Some(super::fastpath_status(
                        b.fastpath,
                        cfg.local.breakout_fastpath,
                    )),
                    check: runs.then(|| crate::fwcheck::status(&b.router)).flatten(),
                    notes: me.and_then(|s| b.check.left_to(s)).into_iter().collect(),
                }
            })
            .collect()
    }

    /// The port forwards of this site (`me`) as they are on this box; a
    /// router is `ready` as the breakouts say it.
    fn forward_status(
        &self,
        me: Option<&config::Site>,
        desired: &desired::Desired,
        ready: &dyn Fn(&wanderlan_core::sys::breakout::BreakoutSpec) -> bool,
    ) -> Vec<ForwardStatus> {
        let Some(me) = me else {
            return Vec::new();
        };
        let listening = crate::upnp::listening_recent();
        me.forward
            .iter()
            .enumerate()
            .map(|(index, f)| {
                let mut status = ForwardStatus {
                    index,
                    summary: f.summary(),
                    ..ForwardStatus::default()
                };
                if !f.enabled {
                    status.reason = Some("switched off".into());
                    return status;
                }
                if topology::is_server(me) {
                    status.reason = Some("this site is a server: only clients forward ports".into());
                    return status;
                }
                let Some(spec) = desired.breakout.iter().find(|b| b.vid == f.vlan) else {
                    status.reason = Some(format!(
                        "VLAN {} is not on a trunk of this box in the segment of the tunnel to its server",
                        f.vlan
                    ));
                    return status;
                };
                let dev = match spec.forward_egress(f) {
                    Ok(egress) => egress.dev().to_string(),
                    Err(why) => {
                        status.reason = Some(why);
                        return status;
                    }
                };
                if let Some(u) = self.runtime.uplinks.by_name.get(&dev) {
                    status.addresses = if f.is_v6() {
                        u.v6.iter().map(ToString::to_string).collect()
                    } else {
                        u.v4.iter().map(ToString::to_string).collect()
                    };
                    let public = if f.is_v6() {
                        u.v6.iter()
                            .any(|a| wanderlan_core::breakout::is_public(std::net::IpAddr::V6(*a)))
                    } else {
                        u.v4.iter()
                            .any(|a| wanderlan_core::breakout::is_public(std::net::IpAddr::V4(*a)))
                    };
                    if !public && !status.addresses.is_empty() {
                        status.notes.push(format!(
                            "{dev} has only a private address: forward {} {} at the router in front to {} too",
                            f.proto.label(),
                            f.ports,
                            status.addresses[0]
                        ));
                    }
                }
                status.uplink = Some(dev);
                let used: Vec<u16> = listening
                    .iter()
                    .copied()
                    .filter(|p| f.ports.contains(*p))
                    .take(5)
                    .collect();
                if !used.is_empty() {
                    let list: Vec<String> = used.iter().map(ToString::to_string).collect();
                    status.notes.push(format!(
                        "this box uses port {} itself: from the uplink the forward takes it",
                        list.join(", ")
                    ));
                }
                if !self.forward_drops.is_empty() {
                    status.notes.push(format!(
                        "{} drops forwarded packets (its policy): it must accept those of {}",
                        self.forward_drops.join(", "),
                        spec.router
                    ));
                }
                status.active = self.runs(spec) && ready(spec);
                if !status.active {
                    status.reason = Some(self.breakouts_lost_to.as_deref().map_or_else(
                        || format!("its router {} is not in place yet", spec.router),
                        wanderlan_core::merge::breakout_taken,
                    ));
                }
                status
            })
            .collect()
    }

    /// What the status reads of the kernel besides the links, at most
    /// [`KERNEL_TTL`] old and never from before a reconcile that changed
    /// something; with the shapers (`shapes`) and the IPv6 routers the
    /// programs learned (`routers6`) where asked for.
    async fn kernel_view(&self, shapes: bool, routers6: bool) -> Arc<KernelView> {
        let applied = self.host.applied_count();
        let cached = self
            .kernel_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .filter(|v| {
                v.at.elapsed() < KERNEL_TTL
                    && v.applied == applied
                    && (!shapes || v.shapes.is_some())
                    && (!routers6 || v.routers6.is_some())
            })
            .cloned();
        if let Some(view) = cached {
            return view;
        }
        let at = Instant::now();
        let programs = self.sys.net.programs_in_place().await.unwrap_or_else(|e| {
            debug!("{e}");
            Vec::new()
        });
        let counts = self.sys.hook_counts().await.unwrap_or_else(|e| {
            debug!("{e}");
            BTreeMap::new()
        });
        let shapes = if shapes {
            Some(self.sys.shape_state().await)
        } else {
            None
        };
        let routers6 = if routers6 {
            Some(self.sys.routers6().await.unwrap_or_else(|e| {
                debug!("{e}");
                Vec::new()
            }))
        } else {
            None
        };
        let view = Arc::new(KernelView {
            at,
            applied,
            programs,
            counts,
            shapes,
            routers6,
        });
        *self
            .kernel_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(view.clone());
        view
    }

    /// The BPF programs of wanderlan on the interfaces of the box (`links`),
    /// on TCX links and on filters, for the status (as `view` holds them).
    fn bpf_programs(
        &self,
        links: &[wanderlan_core::sys::LinkState],
        view: &KernelView,
    ) -> Vec<api::BpfProgram> {
        let mut out: Vec<api::BpfProgram> = view
            .programs
            .iter()
            .filter_map(|&(index, direction, tcx, ref state)| {
                let link = links.iter().find(|l| l.index == index)?;
                Some(api::BpfProgram {
                    interface: link.name.clone(),
                    direction: match direction {
                        Direction::Ingress => "ingress",
                        Direction::Egress => "egress",
                    }
                    .into(),
                    attach: if tcx { "tcx" } else { "cls_bpf" }.into(),
                    program: state
                        .hash
                        .map(|hash| hook::program_name(direction, hash))
                        .unwrap_or_default(),
                    name: state.name.clone(),
                    own: state.own,
                    before: state.before.clone(),
                })
            })
            .collect();
        out.sort_by(|a, b| (&a.interface, &a.direction).cmp(&(&b.interface, &b.direction)));
        out
    }

    /// What the programs counted that the status shows (frames split,
    /// Packet Too Big sent, frames the VLAN rules drop), as `counted(index,
    /// direction, what)` says it: `None` where this daemon did not put the
    /// program there (that of a daemon before counts into the map of that
    /// one, until it changes). As `view` holds them.
    fn counted(
        &self,
        desired: &desired::Desired,
        links: &[wanderlan_core::sys::LinkState],
        view: &KernelView,
    ) -> impl Fn(u32, Direction, hook::Count) -> Option<u64> + use<> {
        let counts = view.counts.clone();
        // Where something is counted: the tunnels that split, the trunk
        // ports whose VLAN rules drop or that guard against VLAN hopping.
        let places: BTreeSet<(&str, Direction)> = desired
            .frag
            .keys()
            .map(|port| (port.as_str(), Direction::Egress))
            .chain(desired.trunks.iter().flat_map(|t| {
                t.tc.iter()
                    .filter(|r| r.action == TcAction::Drop)
                    .map(|r| (t.name.as_str(), r.direction))
            }))
            .chain(
                desired
                    .trunks
                    .iter()
                    .filter(|t| wanderlan_core::datapath::guards_hops(t))
                    .map(|t| (t.name.as_str(), Direction::Egress)),
            )
            .collect();
        let mut own = BTreeSet::new();
        for (name, direction) in places {
            let Some(link) = links.iter().find(|l| l.name == name) else {
                continue;
            };
            if view
                .hook(link.index, direction)
                .is_some_and(|state| state.own)
            {
                own.insert((link.index, direction));
            }
        }
        move |index, direction, what| {
            own.contains(&(index, direction))
                .then(|| counts.get(&(index, what)).copied().unwrap_or(0))
        }
    }

    /// The broadcasts the program of the tunnel `index` dropped beyond the
    /// limits, per VLAN with any (as `view` holds them), with when the last
    /// ones were ([`crate::storm::StormWatch::last`]).
    fn storm_drops(&self, index: u32, view: &KernelView) -> Vec<api::StormDrops> {
        let now = std::time::Instant::now();
        view.counts
            .iter()
            .filter_map(|(&(i, what), &dropped)| match what {
                hook::Count::StormDrop(vlan) if i == index && dropped > 0 => {
                    Some(api::StormDrops {
                        vlan,
                        dropped,
                        last_secs: self
                            .storm
                            .last(index, vlan, dropped, now)
                            .map(|d| d.as_secs()),
                    })
                }
                _ => None,
            })
            .collect()
    }

    /// What the kernel lacks and the way wanderlan takes instead: what the
    /// system found out while setting up, the functions the check at the
    /// start found missing, and its hints (what else on the box gets in the
    /// way, e.g. dhcpcd, or runs before the `programs` of wanderlan).
    fn kernel_notes(&self, programs: &[api::BpfProgram]) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(why) = self.sys.bpf_unavailable() {
            out.push(format!(
                "BPF: no MSS clamping, no VLAN mappings, no split horizon where VLANs pass on between servers, no splitting of packets too large for the path, no broadcast DHCP replies, no clients behind NAT, no local breakout ({why})"
            ));
        }
        if let Some((missing, hints)) = KERNEL_MISSING.get() {
            let encrypted = self.has_encrypted();
            out.extend(
                missing
                    .iter()
                    .filter(|m| encrypted || !wireguard_note(m))
                    .chain(hints)
                    .cloned(),
            );
        }
        out.extend(programs.iter().filter_map(api::BpfProgram::before_note));
        // The programs of the tunnels the kernel refused (their split
        // horizon alone in place).
        out.extend(wanderlan_core::reconcile::reduced_notes());
        out
    }

    /// MAC addresses per bridge port (learned ones), at most
    /// `FDB_CACHE_TTL` old: the FDB can be large and the status is asked
    /// for every second.
    async fn macs_per_port(&self) -> MacCounts {
        let cached = self
            .fdb_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .filter(|(at, _)| at.elapsed() < FDB_CACHE_TTL)
            .map(|(_, counts)| counts.clone());
        if let Some(counts) = cached {
            return counts;
        }
        let fdb = self.sys.fdb().await.unwrap_or_default();
        self.count_macs(&fdb)
    }

    /// The trunks in one switch network with a peer, for the status.
    fn shared_switch_status(&self) -> Vec<api::SharedSwitch> {
        self.shared
            .iter()
            .map(|(key, state)| state.status(key, self.runtime.dhcp_broadcast.contains(key)))
            .collect()
    }
}

/// Why a VLAN learns no new IPv6 router for now, its share used up `since`
/// ago ([`wanderlan_core::sys::hook::ROUTERS6_PER_VLAN`] in half of
/// [`wanderlan_core::sys::hook::ROUTERS6_TIMEOUT_SECS`]).
fn routers6_full_text(since: std::time::Duration) -> String {
    let window = wanderlan_core::sys::hook::ROUTERS6_TIMEOUT_SECS / 2;
    let left = window.saturating_sub(since.as_secs()).div_ceil(60);
    format!(
        "{} new IPv6 routers learned within the hour (forged advertisements?): no new one is learned for {left} more minutes",
        wanderlan_core::sys::hook::ROUTERS6_PER_VLAN
    )
}

#[cfg(test)]
mod watch_tests;
