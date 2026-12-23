//! What is wrong at a site, read from its status: the status line of the
//! terminal UI and `wanderlan check` say it in the same words.

use wanderlan_core::api::{ChangeSource, PortState, SiteState, Status, WgPeerStatus};
use wanderlan_core::boxif::status::BoxHealth;

/// How bad a problem is (the levels of a monitoring check).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    /// Something to look at; the site works.
    Warning,
    /// The site does not work as it should.
    Critical,
}

/// One problem of a site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    /// How bad it is.
    pub severity: Severity,
    /// In a few words, for a status line ("2 blocked").
    pub short: String,
    /// In full, with what to do.
    pub text: String,
}

impl Problem {
    fn new(severity: Severity, short: impl Into<String>, text: impl Into<String>) -> Self {
        Self {
            severity,
            short: short.into(),
            text: text.into(),
        }
    }
}

/// The tunnels that should run but do not: down, missing, or without
/// answers (a site taken offline is meant so).
fn down(status: &Status) -> Vec<&str> {
    status
        .peers
        .iter()
        .filter(|p| matches!(p.port_state, PortState::Down | PortState::Missing) || !p.reachable)
        .filter(|p| p.port_state != PortState::Offline)
        .map(|p| p.name.as_str())
        .collect()
}

/// The problems of the site, the worst kinds first. A change waiting for
/// confirmation and an unconfigured site are among them; the terminal UI
/// shows those elsewhere ([`status_line`] leaves them out).
pub fn problems(status: &Status) -> Vec<Problem> {
    use Severity::{Critical, Warning};
    let mut out = Vec::new();
    if status.state == SiteState::Unconfigured {
        out.push(Problem::new(
            Critical,
            "not configured",
            "this site is not part of a network",
        ));
    }
    if status.state == SiteState::Error || status.last_error.is_some() {
        let why = status
            .last_error
            .clone()
            .unwrap_or_else(|| "the site is in error".into());
        out.push(Problem::new(Critical, "error", why));
    }
    if !status.collisions.is_empty() {
        out.push(Problem::new(
            Critical,
            format!(
                "{} collision{}",
                status.collisions.len(),
                if status.collisions.len() == 1 {
                    ""
                } else {
                    "s"
                }
            ),
            format!(
                "identities that collide (their tunnels are not built): {}",
                status.collisions.join("; ")
            ),
        ));
    }
    if !status.blocked.is_empty() {
        let ports: Vec<String> = status
            .blocked
            .iter()
            .map(|p| status.blocked_label(p))
            .collect();
        out.push(Problem::new(
            Critical,
            format!("{} blocked", status.blocked.len()),
            format!(
                "shut down by the loop guard: {} (`wanderlan unblock <port>` once the loop is gone)",
                ports.join("; ")
            ),
        ));
    }
    if let Some(p) = &status.sync_problem {
        out.push(Problem::new(Warning, "not taken over", p.clone()));
    }
    if let Some(p) = &status.address_problem {
        out.push(Problem::new(Warning, "address not here", p.clone()));
    }
    if !status.missing_ports.is_empty() {
        out.push(Problem::new(
            Warning,
            format!("{} port missing", status.missing_ports.len()),
            format!(
                "trunk port missing (unplugged?): {}; the other ports keep working",
                status.missing_ports.join(", ")
            ),
        ));
    }
    if !status.conflicts.is_empty() {
        out.push(Problem::new(
            Warning,
            format!("{} left out", status.conflicts.len()),
            format!("left out: {}", status.conflicts.join("; ")),
        ));
    }
    if let Some(why) = &status.guard_problem {
        out.push(Problem::new(
            Warning,
            "user guard",
            format!("other users of the box are not kept from the tunnels: {why}"),
        ));
    }
    if let Some(problem) = &status.firewall_problem {
        out.push(Problem::new(Warning, "firewall", problem.clone()));
    }
    if !status.file_problems.is_empty() {
        out.push(Problem::new(
            Warning,
            "files",
            format!("files of the box: {}", status.file_problems.join("; ")),
        ));
    }
    if !status.suspect_macs.is_empty() {
        out.push(Problem::new(
            Warning,
            format!("{} MAC at two sites?", status.suspect_macs.len()),
            status.suspect_macs.join("; "),
        ));
    }
    let lost: Vec<String> = status
        .shared_switch
        .iter()
        .filter(|x| !x.lost.is_empty())
        .map(|x| format!("{} ({})", x.here(), x.lost.join(", ")))
        .collect();
    if !lost.is_empty() {
        out.push(Problem::new(
            Warning,
            "DHCP lost",
            format!(
                "DHCP lost in a switch network shared with a peer: {}",
                lost.join("; ")
            ),
        ));
    }
    let boxes: Vec<String> = status
        .box_interfaces
        .iter()
        .filter(|i| i.state == BoxHealth::Error)
        .map(|i| format!("{}: {}", i.name, i.reason.as_deref().unwrap_or("unknown")))
        .collect();
    if !boxes.is_empty() {
        out.push(Problem::new(
            Warning,
            format!("{} box interface", boxes.len()),
            format!(
                "the address of this box in a VLAN does not work: {}",
                boxes.join("; ")
            ),
        ));
    }
    let refused: Vec<String> = status
        .peers
        .iter()
        .filter_map(|p| p.refused.as_ref().map(|why| format!("{}: {why}", p.name)))
        .collect();
    if !refused.is_empty() {
        out.push(Problem::new(
            Warning,
            format!("{} refused", refused.len()),
            format!("changes refused by peers: {}", refused.join("; ")),
        ));
    }
    let not_applied: Vec<String> = status
        .peers
        .iter()
        .filter_map(|p| {
            p.sync_error
                .as_ref()
                .map(|why| format!("{}: {why}", p.name))
        })
        .collect();
    if !not_applied.is_empty() {
        out.push(Problem::new(
            Warning,
            format!("{} not applied", not_applied.len()),
            format!("sync failed: {}", not_applied.join("; ")),
        ));
    }
    // Sites added by hand: a box offers an identity, or one is online
    // without one confirmed (added before 1.5.2).
    let unconfirmed: Vec<String> = status
        .peers
        .iter()
        .filter(|p| p.offered_identity.is_some())
        .map(|p| format!("{} offers an identity", p.name))
        .chain(
            status
                .sites
                .iter()
                .filter(|s| s.online && !s.is_self && s.id.is_none())
                .map(|s| format!("{} is online without one", s.name)),
        )
        .collect();
    if !unconfirmed.is_empty() {
        out.push(Problem::new(
            Warning,
            format!("{} unconfirmed", unconfirmed.len()),
            format!(
                "sites added by hand without a confirmed identity: {} (`wanderlan status` shows the key; `wanderlan online <site> --identity <key>`)",
                unconfirmed.join("; ")
            ),
        ));
    }
    let versions: Vec<String> = status
        .peers
        .iter()
        .filter_map(|p| p.other_version(&status.version))
        .collect();
    if !versions.is_empty() {
        out.push(Problem::new(
            Warning,
            format!(
                "{} other version{}",
                versions.len(),
                if versions.len() == 1 { "" } else { "s" }
            ),
            format!(
                "{}; this site runs {}: update every site to the same version",
                versions.join(", "),
                status.version
            ),
        ));
    }
    // Broadcasts dropped beyond the limits within the last minute.
    let storms: Vec<String> = status
        .peers
        .iter()
        .flat_map(|p| {
            p.storm_drops
                .iter()
                .filter(|d| d.recent())
                .map(|d| format!("VLAN {} toward {} ({} dropped)", d.vlan, p.name, d.dropped))
        })
        .collect();
    if !storms.is_empty() {
        out.push(Problem::new(
            Warning,
            "broadcast storm",
            format!(
                "broadcasts beyond the limit (storm) dropped within the last minute: {}",
                storms.join(", ")
            ),
        ));
    }
    // VLANs that learn no new IPv6 router for now: too many came within
    // the hour (forged advertisements?).
    let held: Vec<String> = status
        .breakout
        .iter()
        .filter_map(|b| {
            b.routers6_full
                .as_ref()
                .map(|why| format!("VLAN {}: {why}", b.vid))
        })
        .collect();
    if !held.is_empty() {
        out.push(Problem::new(
            Warning,
            "IPv6 routers held",
            format!(
                "the breakout learns no new IPv6 router: {}",
                held.join("; ")
            ),
        ));
    }
    // Encrypted tunnels whose peer answers the probes but not WireGuard:
    // its port is closed somewhere (no first handshake within seconds, or
    // none for minutes: a session is renewed every few minutes).
    let silent: Vec<String> = status
        .peers
        .iter()
        .filter_map(wanderlan_core::api::PeerStatus::wireguard_problem)
        .collect();
    if !silent.is_empty() {
        out.push(Problem::new(
            Warning,
            format!("{} no WireGuard", silent.len()),
            silent.join("; "),
        ));
    }
    // WireGuard lanes that never shook hands, or a tunnel whose lanes are
    // off for a while: the tunnel runs on lane 1 (and its other lanes).
    let lanes: Vec<String> = status
        .peers
        .iter()
        .filter_map(|p| {
            let l = p.wireguard.as_ref()?.lanes.as_ref()?;
            // Those set long enough ago (an older daemon says nothing of
            // a lane's own: then that of lane 1).
            let wg_set = p.wireguard.as_ref()?.set_secs;
            let waiting: Vec<String> = l
                .lanes
                .iter()
                .filter(|x| x.state != "up" && x.handshake_secs.is_none())
                .filter(|x| {
                    x.set_secs
                        .or(wg_set)
                        .is_some_and(|s| s >= WgPeerStatus::SILENT_SECS)
                })
                .map(|x| wanderlan_core::lanes::number(x.lane).to_string())
                .collect();
            let paused = l.fewer.as_deref().filter(|f| f.starts_with("lanes off"));
            match (waiting.is_empty(), paused) {
                (_, Some(why)) => Some(format!("\"{}\": {why}", p.name)),
                (false, None) => {
                    Some(format!(
                        "lane {} to \"{}\": no WireGuard handshake for {} s (the tunnel runs on its other lanes)",
                        waiting.join(", "),
                        p.name,
                        WgPeerStatus::SILENT_SECS
                    ))
                }
                _ => None,
            }
        })
        .collect();
    if !lanes.is_empty() {
        out.push(Problem::new(
            Warning,
            format!("{} lanes", lanes.len()),
            lanes.join("; "),
        ));
    }
    let down = down(status);
    // Every tunnel that should run is down: the site is cut off.
    let expected = status
        .peers
        .iter()
        .filter(|p| p.port_state != PortState::Offline)
        .count();
    if !down.is_empty() {
        let severity = if down.len() == expected {
            Critical
        } else {
            Warning
        };
        out.push(Problem::new(
            severity,
            format!("{} down", down.len()),
            format!("down or without answers: {}", down.join(", ")),
        ));
    }
    if let Some(p) = &status.pending {
        let what = match &p.source {
            ChangeSource::Local => "a change of this site".to_string(),
            ChangeSource::Sync { peer } => format!("a change from {peer}"),
            ChangeSource::Join { site } => format!("the join of {site}"),
        };
        // (A join of this box: why its inviting site may not answer.)
        let note = p
            .note
            .as_ref()
            .map_or_else(String::new, |n| format!(": {n}"));
        out.push(Problem::new(
            Warning,
            "change pending",
            format!(
                "{what} waits for confirmation ({} s left){note}",
                p.remaining_secs
            ),
        ));
    }
    out.sort_by_key(|p| std::cmp::Reverse(p.severity));
    out
}

/// The problems in a few words for the status line of the terminal UI,
/// and the worst level; `None` without any. A pending change and an
/// unconfigured site are not among them (the banner and the setup show
/// those).
pub fn status_line(status: &Status) -> Option<(String, Severity)> {
    let list: Vec<Problem> = problems(status)
        .into_iter()
        .filter(|p| p.short != "change pending" && p.short != "not configured")
        .collect();
    let worst = list.iter().map(|p| p.severity).max()?;
    let words: Vec<&str> = list.iter().map(|p| p.short.as_str()).collect();
    Some((words.join(", "), worst))
}

#[cfg(test)]
mod tests {
    use wanderlan_core::api::PendingChange;

    use super::*;
    use crate::tui::fixtures;

    /// A VLAN that learns no new IPv6 router for now is a warning.
    #[test]
    fn a_vlan_that_learns_no_new_ipv6_router_is_a_problem() {
        let mut status = fixtures::status();
        status.breakout = vec![wanderlan_core::api::BreakoutStatus {
            vid: 20,
            bridge: "br0".into(),
            router: "wlbo20".into(),
            uplink: None,
            except: Vec::new(),
            ipv4: Default::default(),
            ipv6: Default::default(),
            ready: true,
            blocked: None,
            rx_bps: 0,
            tx_bps: 0,
            traffic: Default::default(),
            upnp: None,
            routers6: Vec::new(),
            routers6_full: Some("16 new IPv6 routers learned within the hour".into()),
            fastpath: None,
            check: None,
            notes: Vec::new(),
        }];
        let full = problems(&status)
            .into_iter()
            .find(|p| p.short == "IPv6 routers held")
            .expect("a problem");
        assert_eq!(full.severity, Severity::Warning);
        assert!(
            full.text.contains("VLAN 20: 16 new IPv6 routers"),
            "{full:?}"
        );
    }

    #[test]
    fn the_status_line_and_the_check_say_the_same() {
        let status = fixtures::status();
        let (line, worst) = status_line(&status).expect("problems");
        // lab is blocked by the loop guard, shop does not answer.
        assert_eq!(line, "1 blocked, 1 down");
        assert_eq!(worst, Severity::Critical);
        let all = problems(&status);
        assert!(all[0].text.contains("vx-lab"), "{all:?}");
        assert!(
            all.iter()
                .any(|p| p.text.contains("shop") && p.short == "1 down")
        );
        // Peers on another version: one whose probes say none runs an
        // older one, one not heard yet does not count, nor one of the same
        // release built from another commit.
        let mut status = status;
        status.version = "0.1.0 (0f3e5d1)".into();
        status.peers[3].version = Some("0.0.9 (c463aa1)".into());
        status.peers[4].version = Some(String::new());
        status.peers[1].version = None;
        status.peers[2].version = Some("0.1.0 (c463aa1-modified)".into());
        let all = problems(&status);
        let other = all.iter().find(|p| p.short == "2 other versions");
        assert_eq!(
            other.map(|p| (p.severity, p.text.as_str())),
            Some((
                Severity::Warning,
                "cabin runs 0.0.9 (c463aa1), shop runs an older version; this site runs 0.1.0 (0f3e5d1): update every site to the same version"
            ))
        );
    }

    #[test]
    fn a_configuration_of_a_peer_that_cannot_be_applied_is_a_problem() {
        let mut status = fixtures::status();
        status.peers[0].sync_error =
            Some("its configuration (revision 8) cannot be applied here: no module vxlan".into());
        let failed = problems(&status)
            .into_iter()
            .find(|p| p.short == "1 not applied")
            .expect("a problem");
        assert_eq!(failed.severity, Severity::Warning);
        assert_eq!(
            failed.text,
            "sync failed: office: its configuration (revision 8) cannot be applied here: no module vxlan"
        );
    }

    #[test]
    fn an_identity_offered_by_a_site_added_by_hand_is_a_problem() {
        let mut status = fixtures::status();
        status.peers[0].offered_identity =
            Some("YeWr6CBY3LsKwD4DLOsL/LX5AT0Fc0ICaFOYuETS1DQ=".into());
        let offered = problems(&status)
            .into_iter()
            .find(|p| p.short == "1 unconfirmed")
            .expect("a problem");
        assert_eq!(offered.severity, Severity::Warning);
        assert!(
            offered.text.contains("office offers an identity"),
            "{offered:?}"
        );
    }

    #[test]
    fn a_site_cut_off_is_critical() {
        let mut status = fixtures::status();
        status.blocked.clear();
        assert_eq!(
            status_line(&status).map(|(_, s)| s),
            Some(Severity::Warning),
            "one tunnel of several down"
        );
        // Broadcasts dropped within the last minute, not those before.
        let drops = |last_secs| wanderlan_core::api::StormDrops {
            vlan: 20,
            dropped: 1520,
            last_secs: Some(last_secs),
        };
        status.peers[0].storm_drops = vec![drops(300)];
        assert!(
            !problems(&status)
                .iter()
                .any(|p| p.short == "broadcast storm")
        );
        status.peers[0].storm_drops = vec![drops(20)];
        let storm = problems(&status)
            .into_iter()
            .find(|p| p.short == "broadcast storm")
            .expect("a storm");
        assert_eq!(storm.severity, Severity::Warning);
        assert!(
            storm.text.ends_with("VLAN 20 toward office (1520 dropped)"),
            "{}",
            storm.text
        );
        status.peers[0].storm_drops.clear();
        for p in &mut status.peers {
            p.reachable = false;
        }
        let worst = problems(&status).first().map(|p| p.severity);
        assert_eq!(worst, Some(Severity::Critical));
        // A pending change is for the check only.
        status.pending = Some(PendingChange {
            remaining_secs: 30,
            source: ChangeSource::Local,
            note: None,
            first: false,
        });
        assert!(
            problems(&status)
                .iter()
                .any(|p| p.short == "change pending")
        );
        assert!(!status_line(&status).is_some_and(|(l, _)| l.contains("pending")));
    }
}
