//! The WireGuard of the encrypted tunnels in the log: a problem the status
//! names ([`wanderlan_core::api::WgPeerStatus::problem`]: no first
//! handshake although the peer answers, none for minutes after there were
//! some, or no WireGuard at the peer) is logged once when it starts, as a
//! warning, and the handshake that ends it once, as news. Nothing in
//! between, however long it lasts, whether the peer stops answering
//! meanwhile or is put into the device anew (after it restarted, say); a
//! peer that leaves the device is forgotten.

use std::collections::BTreeMap;

use wanderlan_core::api::{WgPeerStatus, sentence};
use wanderlan_core::identity::SiteId;

/// One encrypted peer in the WireGuard device, as the status shows it.
#[derive(Debug, Clone)]
pub struct Seen {
    pub peer: SiteId,
    /// How it is called.
    pub name: String,
    pub wg: WgPeerStatus,
    /// The problem the status names for it, where it names one.
    pub problem: Option<String>,
}

/// A line for the log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct News {
    /// The peer it is about.
    pub peer: String,
    /// A warning (else news).
    pub warn: bool,
    pub text: String,
}

/// A problem the log named, until a handshake ends it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Named {
    /// No handshake when it was named (else: none for a while after there
    /// were some).
    first: bool,
}

/// The problems named, per peer.
#[derive(Debug, Default)]
pub struct WgWatch {
    named: BTreeMap<SiteId, Named>,
}

impl WgWatch {
    /// The encrypted peers in the device now (all of them): what to log.
    pub fn feed(&mut self, seen: &[Seen]) -> Vec<News> {
        let mut out = Vec::new();
        let mut kept = BTreeMap::new();
        for s in seen {
            let news = |text: String| News {
                peer: s.name.clone(),
                warn: false,
                text,
            };
            // A handshake ends a problem, but not while the peer says it
            // has no WireGuard: one then is from before (this site keeps
            // its time where it waits for the peer).
            let ends = !s.wg.none_there;
            match self.named.get(&s.peer) {
                // (Also where the peer was set anew meanwhile: after it
                // was set, then.)
                Some(named) if ends && named.first && s.wg.handshake_secs.is_some() => {
                    let after =
                        s.wg.set_secs
                            .zip(s.wg.handshake_secs)
                            .map_or(0, |(set, ago)| set.saturating_sub(ago));
                    out.push(news(format!(
                        "First WireGuard handshake with \"{}\", {after} s after it was set",
                        s.name
                    )));
                }
                Some(named)
                    if ends
                        && !named.first
                        && s.wg
                            .handshake_secs
                            .is_some_and(|ago| ago < WgPeerStatus::SILENT_SECS) =>
                {
                    out.push(news(format!(
                        "WireGuard handshake with \"{}\" again",
                        s.name
                    )));
                }
                Some(named) => {
                    kept.insert(s.peer, *named);
                }
                None => {
                    if let Some(problem) = &s.problem {
                        out.push(News {
                            peer: s.name.clone(),
                            warn: true,
                            text: sentence(problem),
                        });
                        kept.insert(
                            s.peer,
                            Named {
                                first: s.wg.handshake_secs.is_none(),
                            },
                        );
                    }
                }
            }
        }
        self.named = kept;
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One warning when the problem starts, one line when the handshake
    /// ends it; none in between, also not after the peer stopped
    /// answering for a while or was set anew.
    #[test]
    fn a_problem_is_logged_once_and_its_end_once() {
        let peer = SiteId::provisional("hq");
        let seen = |set_secs, handshake_secs, problem: Option<&str>| Seen {
            peer,
            name: "hq".into(),
            wg: WgPeerStatus {
                set_secs: Some(set_secs),
                handshake_secs,
                port: 51823,
                ..WgPeerStatus::default()
            },
            problem: problem.map(str::to_string),
        };
        let first = "no WireGuard handshake with \"hq\" 35 s after it was set, though its control port answers: is UDP 51823 forwarded to it at the router in front of it, and open?";
        let mut watch = WgWatch::default();
        assert_eq!(watch.feed(&[seen(10, None, None)]), []);
        let warned = watch.feed(&[seen(35, None, Some(first))]);
        assert_eq!(
            warned,
            [News {
                peer: "hq".into(),
                warn: true,
                text: "No WireGuard handshake with \"hq\" 35 s after it was set, though its control port answers: is UDP 51823 forwarded to it at the router in front of it, and open?".into(),
            }]
        );
        assert_eq!(watch.feed(&[seen(40, None, Some(first))]), []);
        // It stops answering (no problem named) and answers again.
        assert_eq!(watch.feed(&[seen(60, None, None)]), []);
        assert_eq!(watch.feed(&[seen(90, None, Some(first))]), []);
        let ended = watch.feed(&[seen(95, Some(3), None)]);
        assert_eq!(ended.len(), 1);
        assert!(!ended[0].warn);
        assert_eq!(
            ended[0].text,
            "First WireGuard handshake with \"hq\", 92 s after it was set"
        );
        assert_eq!(watch.feed(&[seen(100, Some(8), None)]), []);
        // Silent for 300 s after handshakes, then one again.
        let silent = "no WireGuard handshake with \"hq\" for 300 s: is UDP 51823 open at \"hq\"?";
        assert_eq!(watch.feed(&[seen(900, Some(300), Some(silent))]).len(), 1);
        assert_eq!(watch.feed(&[seen(905, Some(305), Some(silent))]), []);
        assert_eq!(
            watch.feed(&[seen(910, Some(2), None)])[0].text,
            "WireGuard handshake with \"hq\" again"
        );
        // Named, then set anew (the peer restarted): not named again while
        // it lasts, and the handshake that ends it is logged.
        assert_eq!(watch.feed(&[seen(35, None, Some(first))]).len(), 1);
        assert_eq!(watch.feed(&[seen(5, None, None)]), []);
        assert_eq!(watch.feed(&[seen(35, None, Some(first))]), []);
        assert_eq!(
            watch.feed(&[seen(40, Some(2), None)])[0].text,
            "First WireGuard handshake with \"hq\", 38 s after it was set"
        );
        // Gone from the device: forgotten.
        assert_eq!(watch.feed(&[seen(35, None, Some(first))]).len(), 1);
        assert_eq!(watch.feed(&[]), []);
        assert_eq!(watch.feed(&[seen(40, None, Some(first))]).len(), 1);
        assert_eq!(watch.feed(&[]), []);
        // No WireGuard there, with the handshake from before it lost it
        // (kept where this site waits for the peer): that one ends nothing,
        // one once it has WireGuard again does.
        let none = "\"hq\" has no WireGuard, its kernel lacks it: the encrypted tunnel stays down there (`wanderlan kernel` on \"hq\" says what is missing)";
        let lacks = |handshake_secs| {
            let mut s = seen(900, Some(handshake_secs), Some(none));
            s.wg.none_there = true;
            s
        };
        assert_eq!(watch.feed(&[lacks(40)]).len(), 1);
        assert_eq!(watch.feed(&[lacks(45)]), []);
        assert_eq!(watch.feed(&[lacks(50)]), []);
        assert_eq!(
            watch.feed(&[seen(900, Some(1), None)])[0].text,
            "WireGuard handshake with \"hq\" again"
        );
    }
}
