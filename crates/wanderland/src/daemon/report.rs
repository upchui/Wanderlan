//! The state of the local breakouts of a client for its server: only the
//! client knows what they do (where IPv4 and IPv6 leave, or why they go
//! through the tunnel, and whether another firewall stops them); its server
//! shows what it reports (`STATE`, see [`sync_net::report_state`]).
//!
//! A client looks at its breakouts every [`REPORT_CHECK`] and sends them
//! when they changed, else every [`REPORT_REFRESH`]; an empty report once
//! they are gone (or after a start: the server may still have one from
//! before). Where the server does not take it (an older one), it tries again
//! after [`REPORT_REFRESH`] (an empty one not at all), or once the report
//! changed. The server keeps
//! the reports in memory only; one older than [`REPORT_STALE`] is shown as
//! stale.

use wanderlan_core::api::{ClientBreakouts, ReportedBreakout};

use super::*;

/// How often a client looks at its breakouts.
const REPORT_CHECK: Duration = Duration::from_secs(10);
/// How often an unchanged report goes again (the server would else take it
/// for stale), and how long a client waits after a server did not take one.
const REPORT_REFRESH: Duration = Duration::from_secs(300);
/// A report older than this is stale (three refreshes missed).
const REPORT_STALE: Duration = Duration::from_secs(3 * 300 + 60);

/// What a client reported to its server.
#[derive(Debug, Default)]
pub(super) struct Reporting {
    /// When it looked at its breakouts last.
    checked: Option<Instant>,
    /// What its server took last: the server, the report and when.
    taken: Option<(SiteId, Vec<ReportedBreakout>, Instant)>,
    /// What its server did not take last, and when.
    failed: Option<(Vec<ReportedBreakout>, Instant)>,
    /// A report is on its way.
    sending: bool,
}

impl Controller {
    /// A client: sends the state of its breakouts to its server where it is
    /// due (see the top of this module).
    pub(super) async fn report_breakouts(&mut self) {
        let now = Instant::now();
        if self.reporting.sending
            || self
                .reporting
                .checked
                .is_some_and(|at| now.duration_since(at) < REPORT_CHECK)
        {
            return;
        }
        self.reporting.checked = Some(now);
        let Some(cfg) = self.config.clone() else {
            return;
        };
        let Some(site) = cfg.self_site() else {
            return;
        };
        let Some(server) = site.uplink else {
            // A server reports nothing (and a client that became one
            // starts anew).
            self.reporting = Reporting {
                checked: Some(now),
                ..Reporting::default()
            };
            return;
        };
        let report: Vec<ReportedBreakout> = if site.breakout.is_empty() {
            Vec::new()
        } else {
            // (As many as a server takes.)
            let status = self.status().await;
            status
                .breakout
                .iter()
                .take(sync_net::MAX_REPORTED)
                .map(|b| ReportedBreakout::of(b, &status.bridge))
                .collect()
        };
        let due = match &self.reporting.taken {
            Some((to, last, at)) if *to == server && *last == report => {
                !report.is_empty() && now.duration_since(*at) >= REPORT_REFRESH
            }
            _ => true,
        };
        // Not taken: the same again only after a while; an empty one not
        // at all (an older server keeps nothing to clear).
        let waits = self.reporting.failed.as_ref().is_some_and(|(what, at)| {
            *what == report && (report.is_empty() || now.duration_since(*at) < REPORT_REFRESH)
        });
        if !due || waits {
            return;
        }
        let Some(target) = self.control_target(server) else {
            return;
        };
        let (Some(me), Some(k)) = (self.own_id(), self.peer_keys.get(&server).cloned()) else {
            return;
        };
        let Ok(text) = serde_json::to_string(&report) else {
            return;
        };
        self.reporting.sending = true;
        let inputs = self.inputs.clone();
        let local = self.own_address();
        tokio::spawn(async move {
            let result = sync_net::report_state(target, local, me, k.id, &k.keys, &text)
                .await
                .map_err(|e| format!("{e:#}"));
            let _ = inputs
                .send(Input::Reported {
                    server,
                    report,
                    result,
                })
                .await;
        });
    }

    /// The server answered a report of this site's breakouts.
    pub(super) fn reported(
        &mut self,
        server: SiteId,
        report: Vec<ReportedBreakout>,
        result: Result<sync_net::PushAnswer, String>,
    ) {
        self.reporting.sending = false;
        let now = Instant::now();
        match result {
            Ok(sync_net::PushAnswer::Ok) => {
                self.reporting.taken = Some((server, report, now));
                self.reporting.failed = None;
            }
            Ok(answer) => {
                debug!(
                    "\"{}\" did not take the state of the breakouts of this site: {answer:?}",
                    self.peer_label(server)
                );
                self.reporting.failed = Some((report, now));
            }
            // (An older server does not know the report: debug only.)
            Err(e) => {
                debug!(
                    "Cannot report the state of the breakouts of this site to \"{}\": {e}",
                    self.peer_label(server)
                );
                self.reporting.failed = Some((report, now));
            }
        }
    }

    /// A server: a client (`peer`, its identity) reported its breakouts.
    /// Kept for a client of this site only, in memory; an empty report
    /// removes its entry.
    pub(super) fn breakout_report(&mut self, peer: SiteId, breakouts: Vec<ReportedBreakout>) {
        let Some(cfg) = &self.config else { return };
        let me = cfg.self_id();
        let site = self
            .peer_keys
            .iter()
            .find(|(_, k)| k.id == peer)
            .map(|(site, _)| *site);
        let client = site.filter(|s| cfg.network.site(*s).is_some_and(|s| s.uplink == Some(me)));
        // (And none of a site that is no longer a client.)
        self.client_reports
            .retain(|s, _| cfg.network.site(*s).is_some_and(|s| s.uplink == Some(me)));
        let Some(client) = client else {
            debug!(
                "A report of breakouts from {}, no client of this site",
                peer.fingerprint()
            );
            return;
        };
        if breakouts.is_empty() {
            self.client_reports.remove(&client);
        } else {
            self.client_reports
                .insert(client, (Instant::now(), breakouts));
        }
    }

    /// The breakouts of the clients of this site as they reported them, for
    /// the status.
    pub(super) fn client_breakouts(&self, cfg: &config::Config) -> Vec<ClientBreakouts> {
        let me = cfg.self_id();
        self.client_reports
            .iter()
            .filter(|(site, _)| {
                cfg.network
                    .site(**site)
                    .is_some_and(|s| s.uplink == Some(me))
            })
            .map(|(site, (at, breakouts))| {
                let age = at.elapsed();
                ClientBreakouts {
                    site: cfg.network.label(*site),
                    site_id: site.to_string(),
                    age_secs: age.as_secs(),
                    stale: age > REPORT_STALE,
                    breakouts: breakouts.clone(),
                }
            })
            .collect()
    }
}
