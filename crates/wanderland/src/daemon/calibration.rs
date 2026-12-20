//! Measurements of the tunnels: speed tests, the calibration (optimization)
//! of the receive work with a peer, the shapers lifted meanwhile, and what
//! limits the throughput of the box (`perf`).

use wanderlan_core::sys::shape::{Owner, ShapeOps as _};

use super::*;

/// How long after a tunnel came up its receive work is calibrated (both
/// ends of the tunnel up).
const CALIBRATE_DELAY: Duration = Duration::from_secs(10);
/// An interface is calibrated (or tried) at most this often by itself.
const CALIBRATE_AGAIN: Duration = Duration::from_secs(600);
/// Tries of a calibration by itself.
const CALIBRATE_ATTEMPTS: u32 = 3;
/// How often a calibration asks again while a box is busy with another one
/// (not a try): by itself, and asked for by hand.
const CALIBRATE_WAITS: (u32, u32) = (20, 2);
/// The pause between two tries.
const CALIBRATE_RETRY: Duration = Duration::from_secs(30);
/// A peer that optimizes the tunnel to this box and says nothing for so
/// long has stopped.
pub(super) const TUNING_SILENT: Duration = Duration::from_secs(90);
/// A calibration takes about this long at most (longer where the pace of
/// its frames is raised): the result of the tunnel interface comes within
/// it after the transport's of the same one.
const CALIBRATION_SPAN: Duration = Duration::from_secs(300);

/// What the calibrations of the peers kept here of the transport, and
/// when: the tunnel interface's result of the same calibration comes right
/// after it, and the status shows both.
#[derive(Debug, Default)]
pub(super) struct KeptHere(BTreeMap<SiteId, (String, Instant)>);

impl KeptHere {
    /// The transport's result of a calibration by `peer`, in words.
    fn transport(&mut self, peer: SiteId, text: String, now: Instant) -> String {
        self.0.insert(peer, (text.clone(), now));
        text
    }

    /// The tunnel interface's: with the transport's of the same calibration
    /// (younger than [`CALIBRATION_SPAN`], once), else alone (the transport
    /// here is fixed by the setting: none of it comes).
    fn tunnel(&mut self, peer: SiteId, text: String, now: Instant) -> String {
        match self.0.remove(&peer) {
            Some((transport, at)) if now.duration_since(at) < CALIBRATION_SPAN => {
                format!("{transport}; {text}")
            }
            _ => text,
        }
    }
}

/// What a calibration found for one box, in words.
fn tuning_side(s: &crate::speedtest::Side) -> String {
    let nic = s.nic.as_deref().unwrap_or("?");
    let measured = crate::speedtest::summary(&s.rates);
    match (s.rps, s.card, &s.why_not) {
        // Not measured (only the tunnel interfaces were).
        (None, _, Some(why)) if s.rates.best() == 0 => {
            format!("{nic} unchanged: {why}")
        }
        (Some(rps), Some(card), _) => crate::speedtest::side_text(nic, rps, s.rates, card),
        // Kept from before (the calibration did not decide).
        (Some(rps), None, Some(why)) => crate::speedtest::as_before(nic, rps, why, s.rates),
        (Some(rps), None, _) => format!("{nic} RPS {} ({measured})", rps.words()),
        (None, _, Some(why)) => format!("{nic} unchanged: {why} ({measured})"),
        (None, _, None) => format!("{nic} unchanged ({measured})"),
    }
}

/// RPS of this site is measured with the peers (`rps_transport` or
/// `rps_tunnel` is `auto`).
fn auto_rps(local: &config::Local) -> bool {
    local.rps_transport == config::RpsMode::Auto || local.rps_tunnel == config::RpsMode::Auto
}

/// One side of a calibration for the API.
fn tune_side(s: crate::speedtest::Side) -> api::TuneSide {
    use crate::tuning::Rps;
    api::TuneSide {
        nic: s.nic,
        rps: s.rps.map(|rps| rps != Rps::Off),
        off_bps: s.rates.off,
        on_bps: s.rates.on,
        why_not: s.why_not,
        noirq: s.rps == Some(Rps::NoIrq),
        noirq_bps: s.rates.noirq,
    }
}

impl Controller {
    /// A speed test with a peer, in a task of its own (it takes a while).
    pub(super) fn start_speedtest(
        &self,
        params: &api::SpeedtestParams,
        reply: oneshot::Sender<Result<serde_json::Value, ApiError>>,
    ) {
        let peer = self.speedtest_peer(&params.site);
        let seconds = params
            .seconds
            .unwrap_or(api::SPEEDTEST_SECONDS)
            .clamp(1, api::SPEEDTEST_MAX_SECONDS);
        let inputs = self.inputs.clone();
        let last = self.speedtests.clone();
        tokio::spawn(async move {
            let result = match peer {
                // Its shaper is lifted meanwhile; what the tunnel carried
                // towards the peer is what `auto` shapes below.
                Ok(peer) => {
                    let id = peer.id;
                    crate::speedtest::run(peer, seconds, Some(inputs))
                        .await
                        .map_err(ApiError::new)
                        .and_then(|test| {
                            // The one before with this peer, to compare.
                            let previous = last
                                .lock()
                                .ok()
                                .and_then(|mut l| l.insert(id, (test.clone(), Instant::now())))
                                .map(|(test, at)| api::PreviousSpeedtest {
                                    age_secs: at.elapsed().as_secs(),
                                    test,
                                });
                            to_value(&api::SpeedtestResult { test, previous })
                        })
                }
                Err(e) => Err(e),
            };
            let _ = reply.send(result);
        });
    }

    /// Who a speed test with `site` is with.
    fn speedtest_peer(&self, site: &str) -> Result<crate::speedtest::Peer, ApiError> {
        let cfg = self
            .config
            .as_ref()
            .ok_or_else(|| ApiError::new("this site is not part of a network yet"))?;
        let target = cfg.network.find(site).map_err(ApiError::new)?;
        let label = cfg.network.label(target.id);
        let tunnel = topology::tunnels_for(&cfg.network, cfg.self_id())
            .into_iter()
            .find(|t| t.peer.id == target.id)
            .ok_or_else(|| {
                ApiError::new(format!(
                    "\"{label}\" is no direct peer of this site (no tunnel to it)"
                ))
            })?;
        // Where a client is (behind NAT, or its address now) only it knows
        // for sure: it asks.
        if tunnel.kind == TunnelKind::Client {
            return Err(ApiError::new(format!(
                "\"{label}\" is a client of this site: start it there (`wanderlan speedtest {}`, `wanderlan tune {}`)",
                cfg.self_name(),
                cfg.self_name()
            )));
        }
        let me = self
            .identity
            .clone()
            .ok_or_else(|| ApiError::new("this box has no identity yet"))?;
        let keys = self.peer_keys.get(&target.id).ok_or_else(|| {
            ApiError::new(format!(
                "the identity of \"{label}\" is not confirmed yet (see `wanderlan status`)"
            ))
        })?;
        // Where this box reaches it (its address, or the one set here).
        let at = cfg.reach(target);
        let encrypted = cfg.network.tunnel_encrypted(cfg.self_id(), target.id);
        let tunnel_port = self.runtime.tunnel_port_of(&cfg.network, target.id);
        Ok(crate::speedtest::Peer {
            name: label,
            control: SocketAddr::new(at, self.runtime.control_port_of(&cfg.network, target.id)),
            local: self.own_address(),
            me,
            id: target.id,
            keys: keys.keys.clone(),
            tunnel: tunnel.ifname(self.tag),
            pmtu: self.runtime.pmtu.get(&target.id).copied(),
            encap: wanderlan_core::mtu::Encap {
                family: wanderlan_core::mtu::Family::of(at),
                wireguard: encrypted,
            },
            // A plain tunnel direct or through NAT (between servers this
            // end); WireGuard is one flow to its port whatever the mode.
            mode: (!encrypted).then(|| self.runtime.mode(&tunnel, &cfg.local)),
            between_servers: tunnel.kind == TunnelKind::Server,
            port: if encrypted {
                config::wireguard_port_for(tunnel_port)
            } else {
                tunnel_port
            },
        })
    }

    /// An optimization of the tunnel to a peer on request (`wanderlan
    /// tune`, `t` in the terminal UI); the answer comes when it ends, or
    /// (`detach`) when it measures. Also where this box's setting is not
    /// `auto`: the peer's side may be measured.
    pub(super) fn start_tune(&mut self, params: &api::TuneParams, reply: ApiReply) {
        let peer = self
            .config
            .as_ref()
            .ok_or_else(|| ApiError::new("this site is not part of a network yet"))
            .and_then(|cfg| cfg.network.find(&params.site).map_err(ApiError::new))
            .map(|site| site.id);
        match peer {
            Ok(peer) => self.start_calibration(peer, false, Some((params.detach, reply))),
            Err(e) => {
                let _ = reply.send(Err(e));
            }
        }
    }

    /// Starts the optimization of the tunnel to `peer`: by itself
    /// (`automatic`: after [`CALIBRATE_DELAY`], with a few tries) or on
    /// request (at once, `reply` gets the result). One at a time on this
    /// box; one that finds a box busy with another asks again later.
    fn start_calibration(
        &mut self,
        peer: SiteId,
        automatic: bool,
        reply: Option<(bool, ApiReply)>,
    ) {
        let refuse = |reply: Option<(bool, ApiReply)>, e: ApiError| {
            if let Some((_, reply)) = reply {
                let _ = reply.send(Err(e));
            }
        };
        if self.tuning_running_here(peer) || self.tuning_waiters.contains_key(&peer) {
            refuse(
                reply,
                ApiError::new("the tunnel to that site is being optimized already"),
            );
            return;
        }
        let target = match self.speedtest_peer(&peer.to_string()) {
            Ok(target) => target,
            Err(e) => return refuse(reply, e),
        };
        // One by itself waits already, or this one by hand makes it
        // needless.
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        if automatic {
            if self.calibrations_waiting.contains_key(&peer) {
                return;
            }
            self.calibrations_waiting.insert(peer, stop.clone());
        } else if let Some(waiting) = self.calibrations_waiting.remove(&peer) {
            waiting.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        let nic = self.underlay_by_peer.get(&peer).cloned();
        if let Some(nic) = &nic {
            self.calibration_tried
                .insert((nic.clone(), peer), Instant::now());
        }
        if let Some(reply) = reply {
            self.tuning_waiters.insert(peer, reply);
        }
        if !automatic {
            self.tuning_running(peer, false);
        }
        let inputs = self.inputs.clone();
        let turn = self.calibration_turn.clone();
        tokio::spawn(async move {
            let (attempts, waits) = if automatic {
                // Both ends of the tunnel up first.
                tokio::time::sleep(CALIBRATE_DELAY).await;
                (CALIBRATE_ATTEMPTS, CALIBRATE_WAITS.0)
            } else {
                (1, CALIBRATE_WAITS.1)
            };
            let name = target.name.clone();
            let (mut failed, mut waited) = (0, 0);
            let result = loop {
                let result = {
                    // The turn is given back for the pause.
                    let _turn = turn.acquire().await;
                    if stop.load(std::sync::atomic::Ordering::Relaxed) {
                        debug!("Calibration with \"{name}\" not needed: one by hand measured it");
                        return;
                    }
                    // The frames that fit the path as it is measured now.
                    let mut target = target.clone();
                    let (pmtu, now) = oneshot::channel();
                    if inputs
                        .send(Input::PmtuOf { peer, reply: pmtu })
                        .await
                        .is_ok()
                        && let Ok(pmtu) = now.await
                    {
                        target.pmtu = pmtu;
                    }
                    crate::speedtest::calibrate(target, nic.clone(), Some(inputs.clone())).await
                };
                match &result {
                    Err(why) if crate::speedtest::is_busy(why) && waited < waits => {
                        waited += 1;
                        debug!("Calibration with \"{name}\" waits: {why}");
                    }
                    Err(why)
                        if failed + 1 < attempts
                            && !why.contains("cannot be changed")
                            && !why.contains(crate::speedtest::BOTH_FIXED) =>
                    {
                        failed += 1;
                        debug!("Calibration with \"{name}\" failed ({why}); trying again");
                    }
                    // (Its transport's stage kept what it measured; the last
                    // attempt's result stays where they all fail.)
                    Ok(c) if failed + 1 < attempts && c.tunnel_failed.is_some() => {
                        failed += 1;
                        debug!(
                            "Calibration with \"{name}\": its tunnel interfaces failed; trying again"
                        );
                    }
                    _ => break result,
                }
                tokio::time::sleep(CALIBRATE_RETRY).await;
            };
            let _ = inputs
                .send(Input::Calibrated {
                    peer,
                    automatic,
                    result: result.map(Box::new),
                })
                .await;
        });
    }

    /// True while this box optimizes the tunnel to `peer`.
    fn tuning_running_here(&self, peer: SiteId) -> bool {
        self.tuning
            .get(&peer)
            .is_some_and(|(t, _)| t.state == api::TuningState::Running && !t.by_peer)
    }

    /// The optimization of the tunnel to `peer` runs (started here, or by
    /// the peer).
    pub(super) fn tuning_running(&mut self, peer: SiteId, by_peer: bool) {
        let now = Instant::now();
        match self.tuning.get_mut(&peer) {
            Some((t, news)) if t.state == api::TuningState::Running && t.by_peer == by_peer => {
                *news = now;
            }
            _ => {
                self.tuning.insert(
                    peer,
                    (
                        api::TuningStatus {
                            state: api::TuningState::Running,
                            by_peer,
                            since_ms: history::now_ms(),
                            age_secs: 0,
                            here: None,
                            there: None,
                            error: None,
                        },
                        now,
                    ),
                );
            }
        }
    }

    /// An optimization started here ended: kept for the status, logged
    /// (one that cannot change anything on either side only in the debug
    /// log), and the answer to who asked for it.
    pub(super) fn calibrated(
        &mut self,
        peer: SiteId,
        automatic: bool,
        result: Result<Box<crate::speedtest::Calibration>, String>,
    ) {
        if automatic {
            self.calibrations_waiting.remove(&peer);
        }
        let name = self
            .config
            .as_ref()
            .map_or_else(|| peer.fingerprint(), |c| c.network.label(peer));
        // Asked by itself where this box does not measure, for the peer's
        // side: only what was measured counts (a peer that is not reachable
        // yet, the settings at both ends are not news).
        let quiet = automatic && self.config.as_ref().is_none_or(|c| !auto_rps(&c.local));
        let status = |state, here, there, error| api::TuningStatus {
            state,
            by_peer: false,
            since_ms: history::now_ms(),
            age_secs: 0,
            here,
            there,
            error,
        };
        let tuning = match &result {
            Ok(c) => {
                let both = |side: &crate::speedtest::Side,
                            tunnel: Option<&crate::speedtest::Side>| {
                    let mut text = tuning_side(side);
                    if let Some(tunnel) = tunnel {
                        text.push_str("; ");
                        text.push_str(&tuning_side(tunnel));
                    }
                    text
                };
                let here = both(&c.here, c.here_tunnel.as_ref());
                let there = both(&c.there, c.there_tunnel.as_ref());
                self.events.info(format!(
                    "Calibrated the receive work with \"{name}\": here {here}; there {there}"
                ));
                Some(status(
                    api::TuningState::Done,
                    Some(here),
                    Some(there),
                    None,
                ))
            }
            // Fixed by the settings at both ends: nothing to show.
            Err(why) if quiet || why.contains(crate::speedtest::BOTH_FIXED) => {
                debug!("No calibration with \"{name}\": {why}");
                None
            }
            Err(why) if why.contains("cannot be changed") => {
                debug!("No calibration with \"{name}\": {why}");
                Some(status(
                    api::TuningState::Unchangeable,
                    None,
                    None,
                    Some(why.clone()),
                ))
            }
            Err(why) => {
                self.events
                    .info(format!("No calibration with \"{name}\": {why}"));
                Some(status(
                    api::TuningState::Failed,
                    None,
                    None,
                    Some(why.clone()),
                ))
            }
        };
        match tuning {
            Some(tuning) => {
                self.tuning.insert(peer, (tuning, Instant::now()));
            }
            // What was there before stays, but not a "running".
            None => {
                if self.tuning_running_here(peer) {
                    self.tuning.remove(&peer);
                }
            }
        }
        if let Some((_, reply)) = self.tuning_waiters.remove(&peer) {
            let answer = result.map_err(ApiError::new).and_then(|c| {
                let c = *c;
                to_value(&api::Tune {
                    peer: name,
                    here: tune_side(c.here),
                    there: tune_side(c.there),
                    here_tunnel: c.here_tunnel.map(tune_side),
                    there_tunnel: c.there_tunnel.map(tune_side),
                })
            });
            let _ = reply.send(answer);
        }
    }

    /// The peer optimizes the tunnel to this box.
    pub(super) fn tuned_by(&mut self, peer: SiteId, event: crate::speedtest::TunedBy) {
        use crate::speedtest::TunedBy;
        // One this box runs with the same peer wins.
        if self.tuning_running_here(peer) {
            return;
        }
        let done = |state, here: Option<String>, error: Option<String>| api::TuningStatus {
            state,
            by_peer: true,
            since_ms: history::now_ms(),
            age_secs: 0,
            here,
            there: None,
            error,
        };
        match event {
            TunedBy::Measuring => self.tuning_running(peer, true),
            TunedBy::Kept(here) => {
                let here = self.kept_here.transport(peer, here, Instant::now());
                self.tuning.insert(
                    peer,
                    (
                        done(api::TuningState::Done, Some(here), None),
                        Instant::now(),
                    ),
                );
            }
            TunedBy::KeptTunnel(tunnel) => {
                let here = self.kept_here.tunnel(peer, tunnel, Instant::now());
                self.tuning.insert(
                    peer,
                    (
                        done(api::TuningState::Done, Some(here), None),
                        Instant::now(),
                    ),
                );
            }
            TunedBy::Refused(why) => {
                self.tuning.insert(
                    peer,
                    (
                        done(api::TuningState::Unchangeable, None, Some(why)),
                        Instant::now(),
                    ),
                );
            }
        }
    }

    /// The setting `shape` is on, for the box or for a tunnel.
    pub(super) fn shaping(&self) -> bool {
        self.config.as_ref().is_some_and(|c| c.local.shapes_any())
    }

    /// The shaper of tunnel `t`, as far as this daemon knows it.
    pub(super) fn shaper_of(
        &self,
        cfg: &Config,
        t: &topology::Tunnel<'_>,
    ) -> crate::shaping::Tunnel {
        let id = t.peer.id;
        let name = cfg.network.label(id);
        crate::shaping::Tunnel {
            port: t.ifname(self.tag),
            peer: name.clone(),
            setting: cfg.local.shape_of(id),
            measured: self.runtime.measured_up.get(&id).copied(),
            lifted: self.runtime.unshaped.contains(&id),
            // A client measures the tunnel to its server. `tune` measures
            // nothing where RPS is fixed at both ends (the defaults): only
            // where it is `auto` here (the peer's setting is not known).
            hint: if t.kind == TunnelKind::Client {
                format!("`wanderlan speedtest {}` on \"{name}\"", cfg.self_name())
            } else if auto_rps(&cfg.local) {
                format!("`wanderlan speedtest {name}` or `wanderlan tune {name}`")
            } else {
                format!("`wanderlan speedtest {name}`")
            },
        }
    }

    /// The tunnel to `peer` has no shaper of this box now: `shape` is off,
    /// or its interface has no cake of wanderlan as root qdisc (none of the
    /// tunnel either). False where that cannot be read.
    pub(super) async fn shaper_gone(&self, peer: SiteId) -> bool {
        let Some(cfg) = self.config.as_ref().filter(|_| self.shaping()) else {
            return true;
        };
        let Some(tunnel) = topology::tunnels_for(&cfg.network, cfg.self_id())
            .into_iter()
            .find(|t| t.peer.id == peer)
        else {
            return true;
        };
        let port = tunnel.ifname(self.tag);
        let Ok(links) = self.sys.links().await else {
            return false;
        };
        let Some(link) = links.iter().find(|l| l.name == port) else {
            return true;
        };
        let state = self.sys.shape_state().await;
        state.error.is_none()
            && !state
                .roots
                .get(&link.index)
                .is_some_and(|r| r.owner() == Owner::Cake)
    }

    /// What the tunnel to `peer` carries towards it, as measured: with
    /// `shape = "auto"` its shaper follows. Kept for the next start.
    pub(super) async fn measured_up(&mut self, peer: SiteId, bps: u64) {
        let old = self.runtime.measured_up.insert(peer, bps);
        if old == Some(bps) {
            return;
        }
        self.save_measured();
        // (A send limit learns by itself.)
        let auto = self.config.as_ref().is_some_and(|c| {
            c.local.shape_of(peer) == config::Shape::Auto && !desired::limited(c, peer)
        });
        if !auto {
            return;
        }
        self.events.info(format!(
            "The tunnel to \"{}\" carries {} towards it (measured): {}",
            self.peer_label(peer),
            config::format_rate(bps),
            desired::auto_shape(bps).map_or_else(
                || "too little to shape".to_string(),
                |rate| format!("shaped to {} (shape = auto)", config::format_rate(rate))
            )
        ));
        self.reconcile().await;
    }

    /// What limits the throughput of this box, in a task of its own (it
    /// watches for a few seconds).
    pub(super) fn start_perf(
        &self,
        params: &api::PerfParams,
        reply: oneshot::Sender<Result<serde_json::Value, ApiError>>,
    ) {
        let seconds = params
            .seconds
            .unwrap_or(api::PERF_SECONDS)
            .clamp(1, api::PERF_MAX_SECONDS);
        let mut input = crate::perf::Input {
            underlay: self.underlay_nics.iter().cloned().collect(),
            conntrack: self.runtime.conntrack,
            bridge_netfilter: bridge_netfilter_warning(),
            sys: Some(self.sys.clone()),
            ..crate::perf::Input::default()
        };
        if let Some(cfg) = &self.config {
            input.rps_transport = cfg.local.rps_transport;
            input.rps_trunk = cfg.local.rps_trunk;
            input.rps_tunnel = cfg.local.rps_tunnel;
            input.skip_conntrack = cfg.local.skip_conntrack;
        }
        if let Some(cfg) = &self.config {
            let desired = desired::derive_in(&self.scope(), cfg, &self.runtime);
            input.trunks = desired
                .trunks
                .iter()
                .filter(|t| self.segments.contains_key(&t.bridge))
                .map(|t| t.name.clone())
                .collect();
            input.tunnels = desired.tunnels.iter().map(|t| t.name.clone()).collect();
            input.peer_tunnels = desired
                .tunnels
                .iter()
                .map(|t| (t.peer_name.clone(), t.name.clone()))
                .collect();
            input.nat_tunnels = desired
                .tunnels
                .iter()
                .filter(|t| t.params.source_port.is_some())
                .map(|t| (t.name.clone(), t.peer_name.clone()))
                .collect();
            // Inside WireGuard a tunnel is one flow from port to port.
            input.direct_peers = desired
                .tunnels
                .iter()
                .filter(|t| t.params.source_port.is_none() && !t.encap.wireguard)
                .map(|t| t.peer_name.clone())
                .collect();
            input.encrypted = desired
                .tunnels
                .iter()
                .filter(|t| t.encap.wireguard)
                .map(|t| t.peer_name.clone())
                .collect();
            input.wireguard = desired.wireguard.iter().map(|w| w.name.clone()).collect();
            input.notrack = !desired.learn.notrack.is_empty();
            if self.shaping() {
                let tunnels = topology::tunnels_for(&cfg.network, cfg.self_id())
                    .iter()
                    .map(|t| self.shaper_of(cfg, t))
                    .collect();
                input.shapers = Some(tunnels);
            }
            input.pmtu = self
                .runtime
                .pmtu
                .iter()
                .map(|(id, pmtu)| (cfg.network.label(*id), *pmtu))
                .collect();
            input.over_ipv6 = cfg
                .network
                .sites
                .iter()
                .filter(|s| s.address.is_ipv6())
                .map(|s| cfg.network.label(s.id))
                .collect();
            input.tunnel_port = cfg.tunnel_port();
            for (peer, nic) in &self.underlay_by_peer {
                input
                    .underlay_peers
                    .entry(nic.clone())
                    .or_default()
                    .push(cfg.network.label(*peer));
            }
            for peers in input.underlay_peers.values_mut() {
                peers.sort();
            }
        }
        tokio::spawn(async move {
            let perf = crate::perf::run(input, seconds).await;
            let _ = reply.send(to_value(&perf));
        });
    }

    /// A tunnel that came up: the receive work is calibrated with its peer
    /// (see `speedtest::calibrate`), by the side that can reach the other
    /// (see [`starts_calibration`]), at most every [`CALIBRATE_AGAIN`] per
    /// interface. Also where this
    /// box's setting is not `auto` (the peer's may be); with `auto` on
    /// neither side nothing is measured.
    pub(super) fn calibrate_new_tunnels(&mut self, cfg: &Config, desired: &desired::Desired) {
        let configured: BTreeSet<SiteId> = desired.tunnels.iter().map(|t| t.peer).collect();
        let up: BTreeSet<SiteId> = desired
            .tunnels
            .iter()
            .filter(|t| t.enabled)
            .map(|t| t.peer)
            .collect();
        // A tunnel that is down keeps its measurement but does not count
        // for its NIC meanwhile; one no longer configured loses it.
        let names = |set: &mut dyn Iterator<Item = &SiteId>| -> BTreeSet<String> {
            set.map(ToString::to_string).collect()
        };
        // Where the packets of each tunnel come in now (where known): a
        // tunnel that moved to another card leaves the old one's decision.
        let carried: BTreeMap<String, BTreeSet<String>> = desired
            .tunnels
            .iter()
            .filter_map(|t| {
                let under = self.underlay_by_peer.get(&t.peer)?;
                let mut nics: BTreeSet<String> =
                    crate::tuning::real_nics(under).into_iter().collect();
                nics.insert(t.name.clone());
                Some((t.peer.to_string(), nics))
            })
            .collect();
        crate::tuning::tunnels(
            &names(&mut up.iter()),
            &names(&mut configured.difference(&up)),
            &names(&mut self.tunnel_peers.difference(&configured)),
            &carried,
        );
        // Set to `auto` just now: the tunnels that are up are measured too.
        let auto = config::RpsMode::Auto;
        let now = (cfg.local.rps_transport, cfg.local.rps_tunnel);
        let to_auto = self
            .last_rps_transport
            .is_some_and(|(t, v)| (now.0 == auto && t != auto) || (now.1 == auto && v != auto));
        // Also those that moved to another interface: measured there.
        let moved = std::mem::take(&mut self.underlay_moved);
        let new: Vec<SiteId> = if to_auto {
            self.calibration_tried.retain(|(_, p), _| !up.contains(p));
            up.iter().copied().collect()
        } else {
            up.difference(&self.tunnels_up)
                .chain(moved.intersection(&up))
                .copied()
                .collect()
        };
        self.tunnels_up = up;
        self.tunnel_peers = configured;
        self.last_rps_transport = Some(now);
        let me = self.own_id();
        for tunnel in topology::tunnels_for(&cfg.network, cfg.self_id()) {
            let peer = tunnel.peer.id;
            if !starts_calibration(tunnel.kind, me, peer, moved.contains(&peer))
                || !new.contains(&peer)
            {
                continue;
            }
            let Some(nic) = self.underlay_by_peer.get(&peer).cloned() else {
                continue;
            };
            // Each tunnel at most every CALIBRATE_AGAIN by itself.
            if self
                .calibration_tried
                .get(&(nic, peer))
                .is_some_and(|at| at.elapsed() < CALIBRATE_AGAIN)
            {
                continue;
            }
            self.start_calibration(peer, true, None);
        }
    }
}

/// This box starts the calibration of its tunnel of `kind` to `peer` by
/// itself: a client towards its uplink, between servers the smaller
/// identity, or the one whose interface for the tunnel changed (`moved`:
/// the other end does not learn of it, and its setting for the new
/// interface comes only from a measurement there). A server never starts
/// one with its client: it cannot reach it (behind NAT).
fn starts_calibration(kind: TunnelKind, me: Option<SiteId>, peer: SiteId, moved: bool) -> bool {
    match kind {
        TunnelKind::Uplink => true,
        TunnelKind::Client => false,
        TunnelKind::Server => moved || me.is_some_and(|me| me < peer),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_server_whose_interface_for_a_tunnel_changed_calibrates_it() {
        let (a, b) = (SiteId::provisional("a"), SiteId::provisional("b"));
        let (small, big) = (a.min(b), a.max(b));
        let starts = |kind, me, peer, moved| starts_calibration(kind, Some(me), peer, moved);
        // Between servers the smaller identity starts.
        assert!(starts(TunnelKind::Server, small, big, false));
        assert!(!starts(TunnelKind::Server, big, small, false));
        // The other one too where its interface for the tunnel changed.
        assert!(starts(TunnelKind::Server, big, small, true));
        // A client towards its uplink, never a server towards its client.
        assert!(starts(TunnelKind::Uplink, big, small, false));
        assert!(!starts(TunnelKind::Client, small, big, true));
    }

    #[test]
    fn the_tunnel_result_of_a_peer_joins_only_the_transport_result_of_its_calibration() {
        let (peer, now) = (SiteId::provisional("b"), Instant::now());
        let mut kept = KeptHere::default();
        // The transport is fixed here: each calibration's alone.
        assert_eq!(
            kept.tunnel(peer, "vxb RPS on (1)".into(), now),
            "vxb RPS on (1)"
        );
        assert_eq!(
            kept.tunnel(peer, "vxb RPS off (2)".into(), now),
            "vxb RPS off (2)"
        );
        // Right after the transport's of the same calibration: both, once.
        kept.transport(peer, "eth0 RPS on (3)".into(), now);
        assert_eq!(
            kept.tunnel(peer, "vxb RPS on (4)".into(), now),
            "eth0 RPS on (3); vxb RPS on (4)"
        );
        assert_eq!(
            kept.tunnel(peer, "vxb RPS on (5)".into(), now),
            "vxb RPS on (5)"
        );
        // One from long before belongs to another calibration.
        kept.transport(peer, "eth0 RPS on (6)".into(), now);
        let later = now + CALIBRATION_SPAN;
        assert_eq!(
            kept.tunnel(peer, "vxb RPS on (7)".into(), later),
            "vxb RPS on (7)"
        );
    }
}
