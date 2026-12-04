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
//! than [`REPORT_STALE`] is shown as stale. Until [`REPORT_AWAITED`] after
//! its start, a client without a report may not have sent it yet; after
//! that, it is of an older version.

use wanderlan_core::api::{ClientBreakouts, ReportedBreakout};

use super::*;

/// How often a client looks at its breakouts.
const REPORT_CHECK: Duration = Duration::from_secs(10);
/// How often an unchanged report goes again (the server would else take it
/// for stale), and how long a client waits after a server did not take one.
const REPORT_REFRESH: Duration = Duration::from_secs(300);
/// A report older than this is stale (three refreshes missed).
const REPORT_STALE: Duration = Duration::from_secs(3 * 300 + 60);
/// How long a server waits after its start for the reports of its clients
/// (a refresh, and a minute to spare).
const REPORT_AWAITED: Duration = Duration::from_secs(300 + 60);

/// What a client reported to its server.
#[derive(Debug, Default)]
pub(super) struct Reporting {
    /// When it looked at its breakouts last.
    checked: Option<Instant>,
    /// What its server took last: the server, the report and when. None
    /// after one that failed: the server may have taken that one (it
    /// answered too late, or busy), and the one before is to go again.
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
            self.breakout_now()
                .await
                .iter()
                .take(sync_net::MAX_REPORTED)
                .map(|b| ReportedBreakout::of(b, cfg.local.bridge()))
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
                return;
            }
            Ok(answer) => debug!(
                "\"{}\" did not take the state of the breakouts of this site: {answer:?}",
                self.peer_label(server)
            ),
            // (An older server does not know the report: debug only.)
            Err(e) => debug!(
                "Cannot report the state of the breakouts of this site to \"{}\": {e}",
                self.peer_label(server)
            ),
        }
        self.reporting.taken = None;
        self.reporting.failed = Some((server, report, now));
    }

    /// A server: a client (`peer`, its identity) reported its breakouts.
    /// Kept for a client of this site only, in memory; an empty report too
    /// (none of its breakouts is in place). The answer to the client.
    pub(super) fn breakout_report(
        &mut self,
        peer: SiteId,
        breakouts: Vec<ReportedBreakout>,
    ) -> sync_net::PushAnswer {
        let Some(cfg) = &self.config else {
            return sync_net::PushAnswer::Refused("this site is not configured".into());
        };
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
            return sync_net::PushAnswer::Refused("not a client of this site".into());
        };
        self.client_reports
            .insert(client, (Instant::now(), breakouts));
        sync_net::PushAnswer::Ok
    }

    /// A server started a short while ago: a client of it without a report
    /// may not have sent one yet ([`REPORT_AWAITED`]).
    pub(super) fn client_reports_awaited(&self) -> bool {
        self.started.elapsed() < REPORT_AWAITED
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
