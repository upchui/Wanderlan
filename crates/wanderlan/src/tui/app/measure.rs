//! Measurements (`P`: this box, `S`: a speed test to a peer) and the
//! optimization of a tunnel (`t`).

use wanderlan_core::api::{Request, Status};

use super::*;

impl App {
    /// `P`: what limits the throughput of this box, in a window.
    pub(super) fn perf(&mut self, fx: &mut Vec<Effect>) {
        let seconds = wanderlan_core::api::PERF_SECONDS;
        let request = Request::Perf(wanderlan_core::api::PerfParams {
            seconds: Some(seconds),
        });
        self.measure(
            request,
            "What limits the throughput of this box".into(),
            seconds,
            fx,
        );
    }

    /// `S`: a speed test to the peer `name`, in a window.
    pub(super) fn speedtest(&mut self, name: String, fx: &mut Vec<Effect>) {
        let seconds = wanderlan_core::api::SPEEDTEST_SECONDS;
        let title = format!("Speed test with {name}");
        let request = Request::Speedtest(wanderlan_core::api::SpeedtestParams {
            site: name,
            seconds: Some(seconds),
        });
        // As `wanderlan speedtest` says.
        self.measure(request, title, seconds * 6 + 5, fx);
    }

    /// Starts a measurement in its window; while one runs, its window
    /// (one at a time: they would disturb each other).
    fn measure(&mut self, request: Request, title: String, seconds: u32, fx: &mut Vec<Effect>) {
        if let Some(running) = self.measurement.as_ref().filter(|m| m.lines.is_none()) {
            if running.request != request {
                self.say(
                    MessageKind::Info,
                    format!(
                        "One measurement at a time: \"{}\" still runs.",
                        running.title
                    ),
                );
            }
            self.modal = Some(Modal::Measurement { scroll: 0 });
            return;
        }
        self.measurement = Some(Measurement {
            request: request.clone(),
            title,
            seconds,
            lines: None,
            unseen: false,
        });
        self.modal = Some(Modal::Measurement { scroll: 0 });
        fx.push(Effect::Request(request));
    }

    /// The result of the measurement that runs (`request`: what it
    /// answers; `None`: whichever runs). Its window opens where it was
    /// closed: at once without another window, else after that one.
    pub(super) fn measured(&mut self, request: Option<&Request>, result: Vec<String>) {
        let Some(m) = self
            .measurement
            .as_mut()
            .filter(|m| m.lines.is_none() && request.is_none_or(|r| *r == m.request))
        else {
            return;
        };
        m.lines = Some(result);
        match &self.modal {
            Some(Modal::Measurement { .. }) => {}
            None => self.modal = Some(Modal::Measurement { scroll: 0 }),
            Some(_) => m.unseen = true,
        }
    }

    /// Optimizes the tunnel to `name` again (RPS measured with the peer,
    /// about 30 s); the status shows it while it runs, a message when it
    /// ends. Also where this site's setting is not `auto`: the peer's side
    /// may be measured (the daemon says if neither may).
    pub(super) fn tune(&mut self, name: String, fx: &mut Vec<Effect>) {
        if !self.is_connected() {
            self.say(
                MessageKind::Error,
                "Not connected to wanderland: nothing can be measured.",
            );
            return;
        }
        let peer = self
            .status
            .as_ref()
            .and_then(|s| s.peers.iter().find(|p| p.name == name));
        let Some(peer) = peer else {
            return;
        };
        if !peer.reachable {
            self.say(
                MessageKind::Info,
                format!("{name} does not answer: its tunnel cannot be measured now."),
            );
            return;
        }
        let running = peer
            .tuning
            .as_ref()
            .is_some_and(|t| t.state == wanderlan_core::api::TuningState::Running);
        if running {
            self.say(
                MessageKind::Info,
                format!("The tunnel to {name} is being optimized right now."),
            );
            return;
        }
        fx.push(Effect::Request(Request::Tune(
            wanderlan_core::api::TuneParams {
                site: name.clone(),
                detach: true,
            },
        )));
        self.say(
            MessageKind::Info,
            format!(
                "Optimizing the tunnel to {name}: RPS off and on, both ways (about {} s of full load)",
                wanderlan_core::api::TUNING_SECONDS
            ),
        );
    }

    /// An optimization started here ended since the last status: a
    /// message says what came out.
    pub(super) fn tuning_ended(&mut self, status: &Status) {
        use wanderlan_core::api::TuningState;
        let Some(old) = &self.status else {
            return;
        };
        let ended = status.peers.iter().find_map(|p| {
            let was = old
                .peers
                .iter()
                .find(|o| o.name == p.name)?
                .tuning
                .as_ref()?;
            let now = p.tuning.as_ref();
            let ran_here = was.state == TuningState::Running && !was.by_peer;
            (ran_here && now.is_none_or(|t| t.state != TuningState::Running))
                .then(|| (p.name.clone(), now.cloned()))
        });
        let Some((name, now)) = ended else {
            return;
        };
        match now {
            Some(t) if t.state == TuningState::Done => {
                let kept: Vec<String> = [("here", &t.here), ("there", &t.there)]
                    .into_iter()
                    .filter_map(|(who, side)| side.as_ref().map(|s| format!("{who} {s}")))
                    .collect();
                self.say(
                    MessageKind::Success,
                    format!("Tunnel to {name} optimized: {}", kept.join("; ")),
                );
            }
            Some(t) => self.say(
                MessageKind::Info,
                format!(
                    "Tunnel to {name} not optimized: {}",
                    t.error.unwrap_or_default()
                ),
            ),
            None => {}
        }
    }

    /// The setting `rps_transport` of this site, as it runs.
    pub fn rps_transport(&self) -> wanderlan_core::config::RpsMode {
        self.running
            .as_ref()
            .map(|r| r.local.rps_transport)
            .unwrap_or_default()
    }

    /// The setting `rps_tunnel` of this site, as it runs.
    pub fn rps_tunnel(&self) -> wanderlan_core::config::RpsMode {
        self.running
            .as_ref()
            .map(|r| r.local.rps_tunnel)
            .unwrap_or_default()
    }
}
