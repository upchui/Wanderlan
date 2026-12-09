//! Popups with details: the traffic and round trips of one peer, and the
//! open invitations of this site.

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Cell, Clear, Paragraph, Row, Table, Wrap};
use wanderlan_core::api::{PeerStatus, Traffic};
use wanderlan_core::config::{LocalVid, wireguard_port_for};
use wanderlan_core::{policy, topology};

use super::{health_style, list, port_state, titled};
use crate::tui::app::{App, View};
use crate::tui::{format, theme, traffic};

fn label(text: &str) -> Span<'static> {
    Span::styled(format!(" {text:<13}"), theme::dim())
}

fn counters(t: &Traffic, rx: bool) -> String {
    let (bytes, packets, errors, dropped) = if rx {
        (t.rx_bytes, t.rx_packets, t.rx_errors, t.rx_dropped)
    } else {
        (t.tx_bytes, t.tx_packets, t.tx_errors, t.tx_dropped)
    };
    format!(
        "{} in {packets} pkts, {errors} err, {dropped} drop",
        format::bytes(bytes)
    )
}

/// The round trip now and over the last probes (about 5 minutes), with
/// the share of lost probes.
fn rtt_line(peer: &PeerStatus) -> Line<'static> {
    let Some(s) = peer.rtt_stats else {
        return Line::from(vec![label("Round trip"), Span::raw("no answers yet")]);
    };
    let now = peer.rtt_ms.map_or_else(|| "-".into(), format::rtt);
    let loss_style = if s.loss_percent > 0.0 {
        theme::warn()
    } else {
        theme::dim()
    };
    Line::from(vec![
        label("Round trip"),
        Span::styled(now, theme::bold()),
        Span::raw(format!(
            "  min {} avg {} max {} jitter {}",
            format::rtt(s.min_ms),
            format::rtt(s.avg_ms),
            format::rtt(s.max_ms),
            format::rtt(s.jitter_ms)
        )),
        Span::styled(
            format!("  lost {:.0} % of {}", s.loss_percent, s.samples),
            loss_style,
        ),
    ])
}

/// Traffic graph and everything known about one peer.
/// The VLANs on the tunnel to `peer` with their live traffic; `vlan` is
/// the chosen one (`None`: the first).
fn peer_vlans(frame: &mut Frame, app: &App, peer: &str, vlan: Option<u16>, area: Rect) {
    let block = titled(" VLANs  Enter: open ");
    let message = |frame: &mut Frame, text: String, style| {
        let inner = block.inner(area);
        frame.render_widget(block.clone(), area);
        let lines: Vec<Line> = format::wrap(&text, usize::from(inner.width.saturating_sub(1)))
            .into_iter()
            .map(|l| Line::styled(format!(" {l}"), style))
            .collect();
        frame.render_widget(Paragraph::new(lines), inner);
    };
    let traffic = match (&app.vlan_traffic, &app.vlan_traffic_error) {
        (_, Some(e)) => return message(frame, format!("Cannot read: {e}"), theme::bad()),
        (None, None) => return message(frame, "Loading ...".into(), theme::dim()),
        (Some(t), _) if !t.available => {
            let why = t.note.clone().unwrap_or_default();
            return message(frame, format!("No traffic per VLAN: {why}."), theme::dim());
        }
        (Some(t), None) => t,
    };
    let list = traffic::peer_vlans(traffic, peer);
    if list.is_empty() {
        return message(frame, "No VLAN on this tunnel.".into(), theme::dim());
    }
    let selected = vlan
        .and_then(|v| list.iter().position(|p| p.vid == v))
        .unwrap_or_default();
    let rows: Vec<Row> = list
        .iter()
        .map(|p| {
            let idle = p.rx_bps == 0 && p.tx_bps == 0;
            Row::new(vec![
                Cell::from(p.vid.to_string()),
                Cell::from(format::rate(p.rx_bps)),
                Cell::from(format::rate(p.tx_bps)),
            ])
            .style(if idle { theme::dim() } else { Style::new() })
        })
        .collect();
    let total = rows.len();
    list::show(
        frame,
        Table::new(
            rows,
            [
                Constraint::Length(5),
                Constraint::Length(8),
                Constraint::Length(8),
            ],
        )
        .header(Row::new(vec!["VLAN", "IN b/s", "OUT b/s"]).style(theme::header()))
        .block(block)
        .row_highlight_style(theme::selected()),
        area,
        &app.scrolls.peer_vlans,
        Some(selected),
        total,
        list::BOXED,
    );
}

/// Where the peer is probed (its own ports), where its tunnel goes and,
/// without answers, the ports to check on a line of their own: those of
/// the peer, or this site's own for a client of this site, which comes to
/// them. Only the control port is probed: an encrypted tunnel goes to a
/// WireGuard port, which its handshakes check, that of the peer, or this
/// site's own where it waits for a client.
fn probes_lines(app: &App, peer: &PeerStatus) -> Vec<Line<'static>> {
    let network = app.running.as_ref().and_then(|r| r.network.as_ref());
    let me = app.running.as_ref().and_then(|r| r.local.self_id);
    let site = network.and_then(|n| n.find(&peer.name).ok());
    let ports_of = |id: Option<wanderlan_core::identity::SiteId>| {
        network.zip(id).map_or((0, 0), |(n, id)| {
            (n.control_port_of(id), n.tunnel_port_of(id))
        })
    };
    let (control, tunnel) = ports_of(site.map(|s| s.id));
    let client = site.is_some_and(|s| s.uplink.is_some() && s.uplink == me);
    let (own_control, own_tunnel) = ports_of(me);
    // (As the status has it; before the peer is in the device, as the
    // network says.)
    let wireguard = peer.encrypted.then(|| {
        peer.wireguard.as_ref().map_or_else(
            || {
                let at = if client { me } else { site.map(|s| s.id) };
                (client, wireguard_port_for(ports_of(at).1))
            },
            |wg| (wg.waits, wg.port),
        )
    });
    let (tunnel, check) = match wireguard {
        None if client => (
            format!(", tunnel UDP {tunnel}"),
            format!("that this site lets UDP/TCP {own_control} and UDP {own_tunnel} in"),
        ),
        None => (
            format!(", tunnel UDP {tunnel}"),
            format!("that its firewall lets UDP/TCP {control} and UDP {tunnel} in"),
        ),
        Some((false, port)) => (
            format!(", WireGuard UDP {port} (checked by its handshakes, not probed)"),
            format!("that its firewall lets UDP/TCP {control} and UDP {port} in"),
        ),
        Some((true, port)) => (
            format!(
                "; its WireGuard comes to UDP {port} here (checked by its handshakes, not probed)"
            ),
            format!("that this site lets UDP/TCP {own_control} and UDP {port} in"),
        ),
    };
    // (Where this box reaches it, if `local.toml` sets that apart.)
    let set_here = peer
        .network_address
        .as_ref()
        .map_or_else(String::new, |home| {
            format!(" (set here; in the network {home})")
        });
    let mut lines = vec![Line::from(vec![
        label("Probes"),
        Span::raw(format!(
            "to {}{set_here} UDP/TCP {control}{tunnel}",
            peer.address
        )),
    ])];
    if !peer.reachable {
        let since = peer.last_reply_secs.map_or_else(
            || "never answered".to_string(),
            |s| format!("last answer {}", format::age(s)),
        );
        lines.push(Line::from(vec![
            label(""),
            Span::styled(
                format!("{since}: check the route to it and {check} (log: 5, p)"),
                theme::warn(),
            ),
        ]));
    }
    lines
}

/// The optimization of the tunnel (RPS measured with the peer, setting
/// `rps_transport` or `rps_tunnel` = `auto`): running, or what it kept; `t`
/// starts it again. With other settings: those.
fn tuning_line(
    peer: &PeerStatus,
    mode: wanderlan_core::config::RpsMode,
    tunnel: wanderlan_core::config::RpsMode,
) -> Line<'static> {
    use wanderlan_core::api::TuningState;
    use wanderlan_core::config::RpsMode;
    let again = Span::styled("   (t: optimize again)", theme::dim());
    // Fixed by the settings here: only the peer's side may be measured.
    if mode != RpsMode::Auto && tunnel != RpsMode::Auto && peer.tuning.is_none() {
        let tunnel = match tunnel {
            RpsMode::Off => String::new(),
            other => format!(", tunnel {}", other.as_str()),
        };
        return Line::from(vec![
            label("Tuning"),
            Span::raw(format!("RPS transport {}{tunnel} (setting)", mode.as_str())),
            Span::styled(
                format!(
                    "   (Settings {}: auto measures it; t: the peer's side)",
                    View::Settings.key()
                ),
                theme::dim(),
            ),
        ]);
    }
    let Some(t) = &peer.tuning else {
        return Line::from(vec![
            label("Tuning"),
            Span::styled("not measured yet", theme::dim()),
            Span::styled("   (t: optimize now)", theme::dim()),
        ]);
    };
    let ago = format::age(t.age_secs);
    let mut spans = vec![label("Tuning")];
    match t.state {
        TuningState::Running => {
            let who = if t.by_peer {
                format!("{} is measuring", peer.name)
            } else {
                "measuring".to_string()
            };
            spans.push(Span::styled(
                format!(
                    "⟳ {who}: RPS off/on, both ways, {} s of ~{} s",
                    t.age_secs,
                    wanderlan_core::api::TUNING_SECONDS
                ),
                theme::title().patch(theme::bold()),
            ));
            return Line::from(spans);
        }
        TuningState::Done => {
            let mut kept = Vec::new();
            if let Some(here) = &t.here {
                kept.push(format!("here {here}"));
            }
            if let Some(there) = &t.there {
                kept.push(format!("there {there}"));
            }
            spans.push(Span::styled(format!("{ago} ago: "), theme::dim()));
            spans.push(Span::styled(kept.join("; "), theme::ok()));
        }
        TuningState::Unchangeable => {
            spans.push(Span::styled(format!("{ago} ago: "), theme::dim()));
            spans.push(Span::raw(format!(
                "nothing to change ({})",
                t.error.as_deref().unwrap_or("-")
            )));
        }
        TuningState::Failed => {
            spans.push(Span::styled(format!("{ago} ago: "), theme::dim()));
            spans.push(Span::styled(
                format!("failed: {}", t.error.as_deref().unwrap_or("-")),
                theme::warn(),
            ));
        }
    }
    spans.push(again);
    Line::from(spans)
}

/// The peer's identity and the version of wanderlan it runs (marked where
/// it is another than this site's, `own`).
fn identity_line(peer: &PeerStatus, own: &str) -> Line<'static> {
    use wanderlan_core::api::IdentityState;
    let id = peer.identity.clone().unwrap_or_else(|| "none".into());
    let (state, style) = match peer.identity_state {
        Some(IdentityState::Confirmed) => ("confirmed", theme::ok()),
        Some(IdentityState::Waiting) => ("not confirmed yet", theme::warn()),
        Some(IdentityState::WrongKey) => ("WRONG KEY at its address", theme::bad()),
        None => ("no key yet (known by its name)", theme::dim()),
    };
    let mut spans = vec![
        label("Identity"),
        Span::raw(format!("{id}   ")),
        Span::styled(state, style),
    ];
    if let Some(v) = peer.version.as_deref() {
        spans.push(Span::styled("   version ", theme::dim()));
        let version = if v.is_empty() { "older (says none)" } else { v };
        spans.push(if peer.other_version(own).is_some() {
            Span::styled(version.to_string(), theme::warn())
        } else {
            Span::raw(version.to_string())
        });
    }
    Line::from(spans)
}

/// How the tunnel runs (found out by the daemons) and why, its VNI and
/// where a client's packets come from.
fn vxlan_line(peer: &PeerStatus) -> Line<'static> {
    let reason = peer
        .tunnel_reason
        .split_once(": ")
        .map_or("", |(_, why)| why)
        .to_string();
    let mut spans = vec![label("VXLAN"), Span::styled(peer.mode_label(), theme::ok())];
    // "through NAT (set here)" reads as it is.
    if !reason.is_empty() {
        let pinned = peer.tunnel_setting == wanderlan_core::config::TunnelPin::Nat;
        spans.push(Span::raw(if pinned {
            format!(": {reason}")
        } else {
            format!(" ({reason})")
        }));
    }
    let mut extra = Vec::new();
    if let Some(vni) = peer.vni {
        extra.push(format!("VNI {vni}"));
    }
    if let Some(at) = &peer.endpoint {
        match peer.endpoint_age_secs {
            Some(age) => extra.push(format!("from {at} (keepalive {age} s ago)")),
            None => extra.push(format!("from {at}")),
        }
    }
    if !extra.is_empty() {
        spans.push(Span::styled(
            format!("   {}", extra.join("   ")),
            theme::dim(),
        ));
    }
    Line::from(spans)
}

/// How the tunnel may run as set here, with the key that changes it (an
/// encrypted one is one flow of WireGuard whatever its mode).
fn mode_line(peer: &PeerStatus) -> Line<'static> {
    use wanderlan_core::config::TunnelPin;
    let encrypted = if peer.encrypted {
        "no effect while encrypted; "
    } else {
        ""
    };
    match peer.tunnel_setting {
        TunnelPin::Nat => Line::from(vec![
            label("Mode"),
            Span::styled("nat (set here)", theme::bold()),
            Span::styled(format!("   ({encrypted}n: back to auto)"), theme::dim()),
        ]),
        TunnelPin::Auto => Line::from(vec![
            label("Mode"),
            Span::raw("auto"),
            Span::styled(
                if peer.encrypted {
                    format!("   ({encrypted}n pins it to NAT)")
                } else {
                    "   (direct where reached; n pins it to NAT)".to_string()
                },
                theme::dim(),
            ),
        ]),
    }
}

pub fn peer(frame: &mut Frame, app: &App, name: &str, vlan: Option<u16>, area: Rect) {
    frame.render_widget(Clear, area);
    let Some(peer) = app
        .status
        .as_ref()
        .and_then(|s| s.peers.iter().find(|p| p.name == name))
    else {
        frame.render_widget(
            Paragraph::new(format!(" {name} is no longer a peer. Esc closes."))
                .block(titled(" Peer ")),
            area,
        );
        return;
    };
    let block = titled(format!(
        " {} ({}) via {}   Left/Right: other peer  Esc: close ",
        peer.name, peer.address, peer.port
    ));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let config = match (&peer.refused, peer.revision, peer.in_sync) {
        (Some(_), _, _) => "change REFUSED".to_string(),
        (None, Some(r), Some(true)) => format!("revision {r}, same as here"),
        (None, Some(r), Some(false)) => format!("revision {r}, DIFFERS"),
        (None, Some(r), None) => format!("revision {r}"),
        (None, None, _) => "-".into(),
    };
    let limited = app.running.as_ref().is_some_and(|r| {
        r.network
            .as_ref()
            .zip(r.local.self_id)
            .is_some_and(|(network, me)| {
                network
                    .find(&peer.name)
                    .is_ok_and(|p| network.tunnel_limit(me, p.id).is_some())
            })
    });
    let mut lines = vec![
        Line::from(vec![
            label("Tunnel"),
            Span::styled(port_state(peer.port_state).to_string(), health_style(peer)),
            Span::raw(format!(
                "   {}   config {config}",
                if peer.reachable {
                    "reachable"
                } else {
                    "NOT reachable"
                }
            )),
        ]),
        rtt_line(peer),
    ];
    lines.extend(probes_lines(app, peer));
    lines.extend([
        identity_line(peer, app.status.as_ref().map_or("", |s| s.version.as_str())),
        vxlan_line(peer),
        mode_line(peer),
        Line::from(vec![
            label("Path MTU"),
            Span::raw(format!(
                "{}   TCP MSS {}   MACs behind it {}",
                peer.pmtu.map_or_else(|| "-".into(), |v| v.to_string()),
                peer.mss.map_or_else(|| "-".into(), |v| v.to_string()),
                peer.macs
            )),
        ]),
        tuning_line(peer, app.rps_transport(), app.rps_tunnel()),
        Line::from(vec![
            label("VLANs"),
            Span::raw(peer.vlans.clone()),
            Span::styled(
                if limited {
                    " (limited on this tunnel)"
                } else {
                    ""
                },
                theme::dim(),
            ),
            Span::styled("   trunk ", theme::dim()),
            Span::raw(if peer.trunk.is_empty() {
                "-".to_string()
            } else {
                peer.trunk.clone()
            }),
        ]),
        Line::from(vec![
            label("Received"),
            Span::styled(format!("{}bit/s", format::rate(peer.rx_bps)), theme::rx()),
            Span::raw(format!(" now, {}", counters(&peer.traffic, true))),
        ]),
        Line::from(vec![
            label("Sent"),
            Span::styled(format!("{}bit/s", format::rate(peer.tx_bps)), theme::tx()),
            Span::raw(format!(" now, {}", counters(&peer.traffic, false))),
        ]),
    ]);
    if let Some(reason) = &peer.down_reason {
        lines.insert(
            1,
            Line::from(vec![
                label("Down"),
                Span::styled(reason.clone(), theme::warn()),
            ]),
        );
    }
    if let Some(note) = peer.fragments_note() {
        let style = if peer.split_above.is_some() {
            theme::dim()
        } else {
            theme::warn()
        };
        lines.push(Line::from(vec![
            label("Fragments"),
            Span::styled(note, style),
        ]));
    }
    if let Some(counts) = peer.split_counts() {
        lines.push(Line::from(vec![label("Counted"), Span::raw(counts)]));
    }
    if let Some(shaper) = &peer.shaper {
        let style = if shaper.rate_bps.is_some() {
            theme::dim()
        } else {
            theme::warn()
        };
        lines.push(Line::from(vec![
            label("Shaper"),
            Span::styled(shaper.text(), style),
        ]));
    }
    if let Some(steering) = peer.pacer.as_ref().and_then(|p| p.steering_text()) {
        // What the pacer does: one line (cut where it is too long).
        lines.push(Line::from(vec![
            label("Steering"),
            Span::styled(steering, theme::dim()),
        ]));
        // The laws of its lanes, one line each.
        for lane in peer.pacer.iter().flat_map(|p| &p.lanes) {
            lines.push(Line::from(vec![
                label(""),
                Span::styled(lane.text(), theme::dim()),
            ]));
        }
    }
    if let Some(pacer) = &peer.pacer {
        // (A long line: wrapped below its label.)
        let style = if pacer.note.is_some() {
            theme::warn()
        } else {
            theme::dim()
        };
        let width = usize::from(inner.width.saturating_sub(15));
        for (i, text) in format::wrap(&pacer.text(), width).into_iter().enumerate() {
            let head = if i == 0 { label("Pacer") } else { label("") };
            lines.push(Line::from(vec![head, Span::styled(text, style)]));
        }
    }
    if let Some(text) = peer.encryption_text() {
        // (What to open, in the overview and the status line.)
        let stuck = peer.wireguard_problem().is_some();
        lines.push(Line::from(vec![
            label("Encryption"),
            Span::styled(text, if stuck { theme::warn() } else { theme::dim() }),
        ]));
        // Its WireGuard lanes: the agreement, then a line per lane.
        if let Some(lanes) = peer.wireguard.as_ref().and_then(|w| w.lanes.as_ref()) {
            let mut texts = vec![lanes.text()];
            texts.extend(
                lanes
                    .lanes
                    .iter()
                    .map(wanderlan_core::api::LaneStatus::text),
            );
            for (i, text) in texts.into_iter().enumerate() {
                let head = if i == 0 { label("Lanes") } else { label("") };
                lines.push(Line::from(vec![head, Span::styled(text, theme::dim())]));
            }
        }
        // Its lane relay: on and ready with its splits, or why not
        // (wrapped below its label), then the subflows of its legs per
        // lane.
        if let Some(relay) = &peer.relay {
            let width = usize::from(inner.width.saturating_sub(15));
            let mut texts = format::wrap(&relay.text(), width);
            texts.extend(
                relay
                    .lanes
                    .iter()
                    .map(wanderlan_core::api::RelayLaneStatus::text),
            );
            for (i, text) in texts.into_iter().enumerate() {
                let head = if i == 0 {
                    label("Lane relay")
                } else {
                    label("")
                };
                lines.push(Line::from(vec![head, Span::styled(text, theme::dim())]));
            }
        }
    }
    if let Some(note) = peer.storm_note() {
        let style = if peer.storm_drops.iter().any(|d| d.recent()) {
            theme::warn()
        } else {
            theme::dim()
        };
        lines.push(Line::from(vec![
            label("Storm"),
            Span::styled(format!("broadcasts dropped: {note}"), style),
        ]));
    }
    if let Some(reason) = &peer.refused {
        lines.push(Line::from(vec![
            label("Refused"),
            Span::styled(reason.clone(), theme::bad()),
        ]));
    }
    if let Some(reason) = &peer.sync_error {
        lines.push(Line::from(vec![
            label("Sync"),
            Span::styled(reason.clone(), theme::bad()),
        ]));
    }
    // As many fact lines as there are, the graphs get the rest.
    let [facts, graphs] = Layout::vertical([
        Constraint::Length(u16::try_from(lines.len() + 1).unwrap_or(9)),
        Constraint::Min(6),
    ])
    .areas(inner);
    frame.render_widget(Paragraph::new(lines), facts);

    let [graphs, vlans] =
        Layout::horizontal([Constraint::Min(30), Constraint::Length(28)]).areas(graphs);
    // The round trips below the traffic where there is room for both.
    let rtt_height = if graphs.height >= 13 { 6 } else { 0 };
    let [traffic, rtt] =
        Layout::vertical([Constraint::Min(6), Constraint::Length(rtt_height)]).areas(graphs);
    let recorded = app.recorded.peers.get(name);
    let points: Vec<_> = recorded
        .map(|r| r.traffic.iter().copied().collect())
        .unwrap_or_default();
    super::graph::traffic(
        frame,
        traffic,
        "Traffic",
        &points,
        app.recorded.step_ms(),
        app.recorded.now_ms,
        app.graph_range,
    );
    let probes: Vec<_> = recorded
        .map(|r| r.rtt.iter().copied().collect())
        .unwrap_or_default();
    if rtt_height > 0 {
        super::graph::rtt(frame, rtt, &probes, app.recorded.now_ms, app.graph_range);
    }
    peer_vlans(frame, app, name, vlan, vlans);
}

/// Everything about one site of the draft.
pub fn site(frame: &mut Frame, app: &App, name: &str, scroll: u16, area: Rect) {
    frame.render_widget(Clear, area);
    let Some((network, site)) = app
        .draft
        .as_ref()
        .and_then(|d| d.network.find(name).ok().map(|s| (&d.network, s)))
    else {
        frame.render_widget(
            Paragraph::new(format!(" {name} is not in the draft. Esc closes."))
                .block(titled(" Site ")),
            area,
        );
        return;
    };
    let me = app.draft.as_ref().and_then(|d| d.local.self_id);
    let id = site.id;
    let dim = |t: &str| Span::styled(t.to_string(), theme::dim());
    let vlans_text = |v: &wanderlan_core::config::VlanSet| {
        if v.is_empty() {
            "none".to_string()
        } else {
            v.to_string()
        }
    };
    let mut lines = vec![
        Line::from(vec![
            label("Role"),
            Span::raw(format::role(
                site.uplink.map(|up| network.label(up)).as_deref(),
                topology::has_clients(network, id),
            )),
            if Some(id) == me {
                dim("   this site")
            } else {
                Span::raw("")
            },
        ]),
        Line::from(vec![
            label("Address"),
            Span::raw(site.address.to_string()),
            if site.online {
                dim("   online")
            } else if app.may_change_quietly(site.id) {
                Span::styled(
                    "   OFFLINE (o in Sites or the Overview takes it online)",
                    theme::warn(),
                )
            } else {
                Span::styled(
                    format!(
                        "   OFFLINE ({} takes it online)",
                        wanderlan_core::policy::managers(network, site)
                    ),
                    theme::warn(),
                )
            },
        ]),
        // Where the other sites reach it (each site has its own ports).
        Line::from(vec![
            label("Ports"),
            Span::raw(format!(
                "control {} (UDP/TCP), tunnel {} (UDP)",
                network.control_port_of(id),
                network.tunnel_port_of(id)
            )),
        ]),
        Line::from(vec![
            label("Identity"),
            Span::raw(site.own_id().map_or_else(
                || "none yet: no box has joined as it".into(),
                |id| id.to_string(),
            )),
        ]),
        Line::from(vec![
            label("VLANs"),
            Span::raw(network.vlans_of(site).to_string()),
            dim("   own VLANs "),
            Span::raw(
                site.own_vlans
                    .as_ref()
                    .map_or_else(|| "none".into(), ToString::to_string),
            ),
        ]),
        Line::from(vec![
            label("Changes"),
            Span::raw(policy::managers(network, site)),
        ]),
        Line::from(vec![
            label("Renamed by"),
            Span::raw(policy::renamers(network, site)),
        ]),
    ];
    let clients: Vec<String> = network
        .sites
        .iter()
        .filter(|s| s.uplink == Some(id))
        .map(|s| network.label(s.id))
        .collect();
    if !clients.is_empty() {
        lines.push(Line::from(vec![
            label("Clients"),
            Span::raw(clients.join(", ")),
        ]));
    }
    lines.push(Line::raw(""));
    lines.push(Line::styled(" Tunnels", theme::header()));
    let tunnels = topology::tunnels_for(network, id);
    if tunnels.is_empty() {
        lines.push(Line::styled("   none", theme::dim()));
    }
    for t in &tunnels {
        let kind = match t.kind {
            topology::TunnelKind::Server => "server",
            topology::TunnelKind::Uplink => "its server",
            topology::TunnelKind::Client => "its client",
        };
        let carries = topology::tunnel_vlans(network, id, t.peer.id).unwrap_or_default();
        let mut spans = vec![
            Span::raw(format!("   to {:<13}", network.label(t.peer.id))),
            Span::styled(format!("{kind:<12}"), theme::dim()),
            Span::raw(format!("carries {}", vlans_text(&carries))),
        ];
        if let Some(limit) = network.tunnel_limit(id, t.peer.id) {
            spans.push(dim(&format!("  (limited to {})", vlans_text(limit))));
        }
        lines.push(Line::from(spans));
    }
    let maps: Vec<String> = network
        .maps_of(id)
        .map(|m| match m.local {
            LocalVid::Native => format!("source VLAN {} = untagged", m.shared),
            LocalVid::Vid(v) => format!("source VLAN {} = VLAN {v}", m.shared),
        })
        .collect();
    if !maps.is_empty() {
        lines.push(Line::raw(""));
        lines.push(Line::from(vec![
            label("Mappings"),
            Span::raw(maps.join(", ")),
        ]));
    }
    // How the tunnel from this box to the site runs: set here (in the
    // draft), else as the daemons found out.
    let from_here = app.has_tunnel_to(id).then(|| {
        let pinned = app.draft.as_ref().is_some_and(|d| d.local.pinned_nat(id));
        match app.peer(&app.running_name(id)) {
            _ if pinned => "through NAT (set here)",
            Some(p) if p.tunnel == wanderlan_core::config::TunnelMode::Direct => "direct",
            Some(_) => "through NAT",
            None => "auto",
        }
    });
    let trunk = app
        .draft
        .as_ref()
        .and_then(|d| d.local.tunnel_trunks.get(&id));
    // Where this box reaches it, where that is set here (in the draft) and
    // used: not for a client of this site, as in the form.
    let reached = app
        .draft
        .as_ref()
        .and_then(|d| d.local.reach_set(site))
        .filter(|_| from_here.is_some());
    if from_here.is_some() || trunk.is_some() {
        lines.push(Line::raw(""));
    }
    if let Some(state) = from_here {
        lines.push(Line::from(vec![
            dim(" Tunnel from here: "),
            Span::raw(state),
            dim("   e: auto or nat"),
        ]));
    }
    if let Some(at) = reached {
        lines.push(Line::from(vec![
            dim(" Address from here: "),
            Span::raw(at.to_string()),
            dim("   e: edit"),
        ]));
    }
    // Which ports of this host carry the tunnel to the site.
    if let Some(ports) = trunk {
        lines.push(Line::from(vec![
            label("Trunk here"),
            Span::raw(ports.join(", ")),
            dim(&format!(
                "   a segment of its own on this host (Settings, {})",
                View::Settings.key()
            )),
        ]));
    }
    let title = format!(" {name}   Up/Down: next site   PgUp/PgDn: scroll   e: edit   Esc: close ");
    let block = titled(title);
    let inner = block.inner(area);
    frame.render_widget(block, area);
    // Wrapped lines count: the scroll ends with the last line in view.
    let width = usize::from(inner.width.max(1));
    let total: usize = lines.iter().map(|l| l.width().max(1).div_ceil(width)).sum();
    let paragraph = Paragraph::new(lines).wrap(Wrap { trim: false });
    let max = total.saturating_sub(usize::from(inner.height));
    app.scrolls
        .site_max
        .set(u16::try_from(max).unwrap_or(u16::MAX));
    let scroll = scroll.min(u16::try_from(max).unwrap_or(u16::MAX));
    frame.render_widget(paragraph.scroll((scroll, 0)), inner);
    list::scrollbar(
        frame,
        area,
        1,
        1,
        total,
        usize::from(scroll),
        usize::from(inner.height),
    );
}

/// The open invitations with their rules.
/// The networks of the box, to switch to another (`N`).
pub fn networks(frame: &mut Frame, app: &App, selected: usize, area: Rect) {
    let rows = app.networks.len().max(1);
    let height = u16::try_from(rows + 5).unwrap_or(u16::MAX);
    let popup = area.centered(Constraint::Max(60), Constraint::Max(height));
    super::clear_around(frame, popup);
    let block = titled(" Networks of this box ");
    let inner = block.inner(popup);
    frame.render_widget(block, popup);
    let current = app.network_name();
    let table_rows: Vec<Row> = if app.networks.is_empty() {
        vec![Row::new(vec![Cell::from("asking the daemon...")]).style(theme::dim())]
    } else {
        app.networks
            .iter()
            .enumerate()
            .map(|(i, n)| {
                let mark = if n.name == current { "* " } else { "  " };
                let row = Row::new(vec![
                    Cell::from(format!("{mark}{}", n.name)),
                    Cell::from(n.site.clone().unwrap_or_else(|| "not configured".into())),
                ]);
                if i == selected {
                    row.style(theme::selected())
                } else {
                    row
                }
            })
            .collect()
    };
    let [list_area, hint] =
        Layout::vertical([Constraint::Min(1), Constraint::Length(2)]).areas(inner);
    frame.render_widget(
        Table::new(table_rows, [Constraint::Length(16), Constraint::Min(10)])
            .header(Row::new(vec!["  NETWORK", "THIS SITE"]).style(theme::header())),
        list_area,
    );
    frame.render_widget(
        Paragraph::new(" `wanderlan networks add <name>` adds one.").style(theme::dim()),
        hint,
    );
}

pub fn invites(frame: &mut Frame, app: &App, selected: usize, area: Rect) {
    let rows = app.invitations.len().max(1);
    // The selected invitation in full below the list (a row is cut at 80
    // columns): its rules, wrapped, and the command for the new site.
    let width = usize::from(area.width.min(100).saturating_sub(4)).max(20);
    let rules = app
        .invitations
        .get(selected)
        .map(|inv| format::wrap(&format!("Rules: {}", inv.rules.summary()), width))
        .unwrap_or_default();
    // Below the command: where a box outside the LAN or VPN joins, for a
    // site at a private address.
    let note = app
        .invitations
        .get(selected)
        .and_then(|inv| inv.note.as_deref())
        .map(|n| format::wrap(n, width))
        .unwrap_or_default();
    let below = rules.len() + 2 + note.len();
    let height = u16::try_from(rows + 4 + below).unwrap_or(u16::MAX);
    // Wider than the other windows: the rules of an invitation can be long.
    let popup = area.centered(Constraint::Max(100), Constraint::Max(height));
    super::clear_around(frame, popup);
    let block = titled(" Open invitations ");
    let inner = block.inner(popup);
    frame.render_widget(block, popup);
    let [rows_area, command] = Layout::vertical([
        Constraint::Min(2),
        Constraint::Length(u16::try_from(below).unwrap_or(u16::MAX)),
    ])
    .areas(inner);
    let table_rows: Vec<Row> = if app.invitations.is_empty() {
        vec![Row::new(vec![Cell::from("no open invitations")]).style(theme::dim())]
    } else {
        app.invitations
            .iter()
            .map(|inv| {
                // The state first: the rules may be cut off.
                let state = if inv.in_use {
                    "JOINING  ".to_string()
                } else {
                    left(inv.expires_secs)
                };
                Row::new(vec![
                    Cell::from(inv.code.clone()),
                    Cell::from(format!("{state}{}", inv.rules.summary())),
                ])
            })
            .collect()
    };
    let total = table_rows.len();
    list::show(
        frame,
        Table::new(table_rows, [Constraint::Length(12), Constraint::Min(20)])
            .header(Row::new(vec!["CODE", "RULES FOR THE NEW SITE"]).style(theme::header()))
            .row_highlight_style(theme::selected()),
        rows_area,
        &app.scrolls.invites,
        (!app.invitations.is_empty()).then_some(selected),
        total,
        list::Chrome {
            bordered: false,
            header: true,
        },
    );
    let cmd = app
        .invitations
        .get(selected)
        .map(|inv| inv.command.clone())
        .unwrap_or_default();
    let mut lines: Vec<Line> = rules
        .into_iter()
        .map(|l| Line::raw(format!(" {l}")))
        .collect();
    lines.push(Line::styled(" On the new site run:", theme::dim()));
    lines.push(Line::styled(format!(" {cmd}"), theme::bold()));
    lines.extend(
        note.into_iter()
            .map(|l| Line::styled(format!(" {l}"), theme::dim())),
    );
    frame.render_widget(Paragraph::new(lines), command);
}

/// How long an invitation that expires at `expires_secs` is still valid
/// (nothing if it never does).
fn left(expires_secs: Option<u64>) -> String {
    let Some(at) = expires_secs else {
        return String::new();
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    if at <= now {
        "EXPIRED  ".into()
    } else {
        format!("{} left  ", wanderlan_core::api::duration_words(at - now))
    }
}
