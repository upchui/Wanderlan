//! The state of the local breakouts of a client for its server: only the
//! client knows what they do (where IPv4 and IPv6 leave, or why they go
//! through the tunnel, and whether another firewall stops them); its server
//! shows what it reports (`STATE`, see [`sync_net::report_state`]).
//!
//! A client looks at its breakouts every [`REPORT_CHECK`] and sends them
//! when they changed, else every [`REPORT_REFRESH`] while it has a breakout
//! (an empty report too: none of them is in place, as where its VLAN is not
//! on the trunk). A site without breakouts sends an empty report once (after
//! a start: the server may still have one from before); its server shows
//! nothing of it. Where the server does not take a report (an older one),
//! the client tries again after [`REPORT_REFRESH`] (a site without
//! breakouts not), once the report changed, or at once to another server.
//! The server keeps the reports in memory only, empty ones too; one older
//! than [`REPORT_STALE`] is shown as stale.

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
    /// What its server did not take last: the server, the report and when.
    failed: Option<(SiteId, Vec<ReportedBreakout>, Instant)>,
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
        let has_breakout = !site.breakout.is_empty();
        let report: Vec<ReportedBreakout> = if has_breakout {
            // (As many as a server takes.)
            let status = self.status().await;
            status
                .breakout
                .iter()
                .take(sync_net::MAX_REPORTED)
                .map(|b| ReportedBreakout::of(b, &status.bridge))
                .collect()
        } else {
            Vec::new()
        };
        // The same report again after a while, taken or not; not that of a
        // site without breakouts (its server shows nothing of it).
        let again = |at: Instant| has_breakout && now.duration_since(at) >= REPORT_REFRESH;
        let same = |to: &SiteId, what: &Vec<ReportedBreakout>| *to == server && *what == report;
        let due = match &self.reporting.taken {
            Some((to, last, at)) if same(to, last) => again(*at),
            _ => true,
        };
        let waits = self
            .reporting
            .failed
            .as_ref()
            .is_some_and(|(to, what, at)| same(to, what) && !again(*at));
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
                self.reporting.failed = Some((server, report, now));
            }
            // (An older server does not know the report: debug only.)
            Err(e) => {
                debug!(
                    "Cannot report the state of the breakouts of this site to \"{}\": {e}",
                    self.peer_label(server)
                );
                self.reporting.failed = Some((server, report, now));
            }
        }
    }

    /// A server: a client (`peer`, its identity) reported its breakouts.
    /// Kept for a client of this site only, in memory; an empty report too
    /// (none of its breakouts is in place).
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
        self.client_reports
            .insert(client, (Instant::now(), breakouts));
    }

    /// The breakouts of the clients of this site with a breakout as they
    /// reported them, for the status (the empty report of one without says
    /// nothing).
    pub(super) fn client_breakouts(&self, cfg: &config::Config) -> Vec<ClientBreakouts> {
        let me = cfg.self_id();
        self.client_reports
            .iter()
            .filter(|(site, _)| {
                cfg.network
                    .site(**site)
                    .is_some_and(|s| s.uplink == Some(me) && !s.breakout.is_empty())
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
