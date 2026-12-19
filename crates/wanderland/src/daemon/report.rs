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

impl Reporting {
    /// Whether a client sends `report` to `server` now (see the top of this
    /// module): not what that server took, or did not take, less than
    /// [`REPORT_REFRESH`] ago; that of a site without breakouts not again.
    fn due(
        &self,
        server: SiteId,
        report: &[ReportedBreakout],
        has_breakout: bool,
        now: Instant,
    ) -> bool {
        // The same report again after a while, taken or not; not that of a
        // site without breakouts (its server shows nothing of it).
        let again = |at: Instant| has_breakout && now.duration_since(at) >= REPORT_REFRESH;
        let same = |to: &SiteId, what: &Vec<ReportedBreakout>| *to == server && *what == report;
        let due = match &self.taken {
            Some((to, last, at)) if same(to, last) => again(*at),
            _ => true,
        };
        let waits = self
            .failed
            .as_ref()
            .is_some_and(|(to, what, at)| same(to, what) && !again(*at));
        due && !waits
    }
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
        if !self.reporting.due(server, &report, has_breakout, now) {
            return;
        }
        let Some(target) = self.control_target(server) else {
            return;
        };
        let (Some(me), Some(k)) = (self.identity.clone(), self.peer_keys.get(&server).cloned())
        else {
            return;
        };
        let Ok(text) = serde_json::to_string(&report) else {
            return;
        };
        self.reporting.sending = true;
        let inputs = self.inputs.clone();
        let local = self.own_address();
        tokio::spawn(async move {
            let result = sync_net::report_state(target, local, &me, k.id, &k.keys, &text)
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
                let mut breakouts = breakouts.clone();
                if let Some(client) = cfg.network.site(*site) {
                    let version = self.runtime.peer_versions.get(site).map(String::as_str);
                    for b in &mut breakouts {
                        b.notes = notes(client, version, b);
                    }
                }
                ClientBreakouts {
                    site: cfg.network.label(*site),
                    site_id: site.to_string(),
                    age_secs: age.as_secs(),
                    stale: age > REPORT_STALE,
                    breakouts,
                }
            })
            .collect()
    }
}

/// What a server says of a breakout its client `site` (which runs
/// `version`) reported: that it runs fast, or without the check, where the
/// network says strict, and that the client may switch strict mode off by
/// itself.
fn notes(site: &config::Site, version: Option<&str>, b: &ReportedBreakout) -> Vec<String> {
    let Some(wanted) = site.breakout.get(&b.vid).map(|w| w.check) else {
        return Vec::new();
    };
    let mut notes = Vec::new();
    // (What has no way out yet, or none any more, lets nothing out.)
    let runs = match &b.check {
        Some(c) if c.strict() => None,
        Some(_) => Some("runs fast"),
        None => b.ready.then_some("runs without the check"),
    };
    if let Some(runs) = runs.filter(|_| wanted.strict()) {
        let old = version
            .is_some_and(|v| !wanderlan_core::at_least(v, config::BreakoutCheck::KEYS_SINCE));
        notes.push(match version {
            Some("") if old => {
                format!("it {runs}: its version of wanderlan does not know strict")
            }
            Some(v) if old => format!(
                "it {runs}: {} does not know strict",
                wanderlan_core::release(v)
            ),
            _ => format!("it still {runs}: it has not taken over the network with strict yet"),
        });
    }
    notes.extend(wanted.left_to(site));
    notes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_server_says_where_a_client_runs_fast_or_may_end_strict() {
        let mut site = config::Site {
            uplink: Some(SiteId::from_bytes([1; 32])),
            changes: config::Changes::Server,
            ..config::Site::new("site3", std::net::Ipv4Addr::new(192, 0, 2, 3))
        };
        let mut check = config::BreakoutCheck {
            mode: config::CheckMode::Firewall,
            pace: config::CheckPace::Strict,
            ..config::BreakoutCheck::default()
        };
        site.breakout.entry(20).or_default().check = check;
        let reported = |mode: Option<&str>| ReportedBreakout {
            vid: 20,
            check: Some(wanderlan_core::api::BreakoutCheckStatus {
                check_mode: mode.map(str::to_string),
                ..Default::default()
            }),
            ..Default::default()
        };
        let said = |site: &config::Site, version, mode| notes(site, version, &reported(mode));
        assert!(said(&site, Some("1.4.0"), Some("strict")).is_empty());
        let old = said(&site, Some("1.3.30 (c463aa1)"), None);
        assert_eq!(old, ["it runs fast: 1.3.30 does not know strict"]);
        assert!(said(&site, Some(""), None)[0].contains("does not know strict"));
        assert!(said(&site, Some("1.4.0"), Some("fast"))[0].contains("not taken over"));
        // Without any check, where it lets something out.
        let mut none = ReportedBreakout {
            ready: true,
            ..reported(None)
        };
        none.check = None;
        assert_eq!(
            notes(&site, Some("1.3.30 (c463aa1)"), &none),
            ["it runs without the check: 1.3.30 does not know strict"]
        );
        none.ready = false;
        assert!(notes(&site, Some("1.3.30"), &none).is_empty());
        // It may change its own tunnel.
        site.changes = config::Changes::Both;
        let left = said(&site, Some("1.4.0"), Some("strict"));
        assert!(
            left.len() == 1 && left[0].contains("changes = \"server\""),
            "{left:?}"
        );
        // Not where the network says fast.
        check.pace = config::CheckPace::Fast;
        site.breakout.entry(20).or_default().check = check;
        assert!(said(&site, Some("1.3.30"), None).is_empty());
    }

    #[test]
    fn a_client_sends_its_report_when_it_is_due() {
        let server = SiteId::from_bytes([1; 32]);
        let other = SiteId::from_bytes([2; 32]);
        let one = vec![ReportedBreakout {
            vid: 13,
            ready: true,
            ..Default::default()
        }];
        let two = vec![ReportedBreakout {
            vid: 13,
            ..Default::default()
        }];
        let start = Instant::now();
        let later = |d: Duration| start + d;
        let soon = REPORT_REFRESH - Duration::from_secs(1);
        // Its server took one: the same goes again only after a refresh,
        // another one, or to another server, at once.
        let mut reporting = Reporting {
            taken: Some((server, one.clone(), start)),
            ..Reporting::default()
        };
        assert!(!reporting.due(server, &one, true, start));
        assert!(!reporting.due(server, &one, true, later(soon)));
        assert!(reporting.due(server, &one, true, later(REPORT_REFRESH)));
        assert!(reporting.due(server, &two, true, start));
        assert!(reporting.due(other, &one, true, start));
        // It did not take the next one (it may have): the one before goes
        // again at once, the same only after a refresh, to another server at
        // once.
        reporting.taken = None;
        reporting.failed = Some((server, two.clone(), start));
        assert!(reporting.due(server, &one, true, start));
        assert!(!reporting.due(server, &two, true, start));
        assert!(!reporting.due(server, &two, true, later(soon)));
        assert!(reporting.due(server, &two, true, later(REPORT_REFRESH)));
        assert!(reporting.due(other, &two, true, start));
        // A site without breakouts sends its empty report once, taken or
        // not; to another server at once.
        let none = Vec::new();
        let long = later(10 * REPORT_REFRESH);
        assert!(Reporting::default().due(server, &none, false, start));
        for reporting in [
            Reporting {
                taken: Some((server, none.clone(), start)),
                ..Reporting::default()
            },
            Reporting {
                failed: Some((server, none.clone(), start)),
                ..Reporting::default()
            },
        ] {
            assert!(!reporting.due(server, &none, false, long));
            assert!(reporting.due(other, &none, false, start));
        }
    }
}
