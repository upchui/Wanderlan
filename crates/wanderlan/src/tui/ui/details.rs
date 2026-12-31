//! Popups with details: the traffic and round trips of one peer, and the
//! open invitations of this site.

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Cell, Clear, Paragraph, Row, Table, Wrap};
use unicode_width::UnicodeWidthStr as _;
use wanderlan_core::api::{Invitation, PeerStatus, Traffic};
use wanderlan_core::config::{LocalVid, Network, Site, settings, wireguard_port_for};
use wanderlan_core::identity::SiteId;
use wanderlan_core::{policy, topology};

use super::{box_interfaces, health_style, list, port_state, titled, wrapped_rows};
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

/// What the lane relay carried from the peer (`rx`) or to it beside the
/// tunnel's device (whose counts miss it; the rate counts it).
fn relayed(peer: &PeerStatus, rx: bool) -> Span<'static> {
    let bytes = peer
        .relay
        .as_ref()
        .map_or(0, |r| if rx { r.rx_bytes } else { r.tx_bytes });
    if bytes == 0 {
        return Span::raw("");
    }
    Span::styled(
        format!(", and {} by the lane relay", format::bytes(bytes)),
        theme::dim(),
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
                // (Marked where this box has an address itself.)
                Cell::from(if app.box_in_vlan(p.vid) {
                    format!("{}{}", p.vid, box_interfaces::MARK)
                } else {
                    p.vid.to_string()
                }),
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

/// Where the peer is probed (its address and control port) and, without
/// answers, what to check on a line of its own: the ports of the peer, or
/// this site's own for a client of this site, which comes to them (an
/// encrypted tunnel goes to a WireGuard port, which its handshakes check:
/// that of the peer, or this site's own where it waits for a client).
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
    let check = match wireguard {
        None if client => {
            format!("that this site lets UDP/TCP {own_control} and UDP {own_tunnel} in")
        }
        None => format!("that its firewall lets UDP/TCP {control} and UDP {tunnel} in"),
        Some((false, port)) => {
            format!("that its firewall lets UDP/TCP {control} and UDP {port} in")
        }
        Some((true, port)) => {
            format!("that this site lets UDP/TCP {own_control} and UDP {port} in")
        }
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
        Span::raw(format!("to {}{set_here} UDP/TCP {control}", peer.address)),
    ])];
    if !peer.reachable {
        let since = peer.last_reply_secs.map_or_else(
            || "never answered".to_string(),
            |s| format!("last answer {}", format::age(s)),
        );
        lines.push(Line::from(vec![
            label(""),
            Span::styled(
                format!(
                    "{since}: check the route to it and {check} (log: {}, p)",
                    View::Log.key()
                ),
                theme::warn(),
            ),
        ]));
    }
    lines
}

/// Whether a port is known to get through: the probes are answered (the
/// control port), WireGuard shook hands (its port).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Mark {
    Ok,
    Bad,
    Waiting,
}

pub(super) fn mark(m: Option<Mark>) -> Span<'static> {
    match m {
        Some(Mark::Ok) => Span::styled(" ✓", theme::ok()),
        Some(Mark::Bad) => Span::styled(" ✗", theme::bad()),
        Some(Mark::Waiting) => Span::styled(" …", theme::dim()),
        None => Span::raw(""),
    }
}

/// What one end of a tunnel must let in, as this box can tell
/// ([`end_ports`]).
pub(super) struct EndPorts {
    /// It listens: the server of a client tunnel, both ends between
    /// servers (a client only sends and needs nothing open).
    pub listens: bool,
    /// The control port (UDP and TCP) and its mark.
    pub control: (u16, Option<Mark>),
    /// The port the tunnel's packets arrive at (the WireGuard port of an
    /// encrypted tunnel, the tunnel port of a plain one), what it is
    /// (` WireGuard, all 4 lanes`, ` tunnel`) and its mark.
    pub data: (u16, String, Option<Mark>),
}

/// [`EndPorts`] of `end`, one end of the tunnel between this site (`me`)
/// and `site`, whose status is `peer`, marked as [`ports_lines`] says.
pub(super) fn end_ports(
    network: &Network,
    me: SiteId,
    site: &Site,
    peer: &PeerStatus,
    end: SiteId,
) -> EndPorts {
    let listeners = network.wireguard_listeners(me, site.id);
    let both = listeners.len() > 1;
    let here = end == me;
    let wg = peer.wireguard.as_ref();
    let problem = peer.wireguard_problem().is_some();
    let lanes = wg.and_then(|w| w.lanes.as_ref()).filter(|l| l.agreed > 1);
    // Lane 1's handshakes, and those of the lanes beyond it.
    let wg_mark = if problem {
        Mark::Bad
    } else if wg.is_some_and(|w| w.handshake_secs.is_some() && !w.stuck()) {
        Mark::Ok
    } else {
        Mark::Waiting
    };
    let lanes_mark = lanes.map(|l| {
        if problem {
            Mark::Bad
        } else if l.lanes.iter().any(|x| {
            (x.state == "up" && x.handshake_secs.is_some())
                // A lane counts as failed only after another one beyond
                // lane 1 shook hands at the lane server's port since.
                || x.failed > 0
        }) {
            Mark::Ok
        } else {
            Mark::Waiting
        }
    });
    let reached = if peer.reachable { Mark::Ok } else { Mark::Bad };
    // The probes check the peer's control port, and this site's own
    // where the peer is its client (it probes only where the probes of
    // its clients come from).
    let control_mark = (!here || site.uplink == Some(me)).then_some(reached);
    let data = if peer.encrypted {
        // (The port the handshakes go to as the status has it: the
        // peer's, or this site's own where it waits.)
        let port = match wg {
            Some(w) if w.port != 0 && w.waits == here => w.port,
            _ => wireguard_port_for(network.tunnel_port_of(end)),
        };
        let lane_server = lanes.map(|l| (l.role == "server") == here);
        let (note, m) = match (lane_server, lanes_mark) {
            (Some(true), Some(lanes_mark)) => (
                format!(" WireGuard, all {} lanes", lanes.map_or(1, |l| l.agreed)),
                if both {
                    lanes_mark
                } else {
                    // (A client tunnel: lane 1 checks it too.)
                    match (wg_mark, lanes_mark) {
                        (Mark::Bad, _) | (_, Mark::Bad) => Mark::Bad,
                        (Mark::Ok, Mark::Ok) => Mark::Ok,
                        _ => Mark::Waiting,
                    }
                },
            ),
            (Some(false), _) => (
                " WireGuard, lane 1".to_string(),
                if problem { Mark::Bad } else { Mark::Waiting },
            ),
            _ => (" WireGuard".to_string(), wg_mark),
        };
        // Between servers lane 1 shakes hands where either end is
        // reached: that tells nothing of one end's port; the lanes
        // beyond it tell of the lane server's. The server of a client
        // tunnel: lane 1 tells of its port too.
        let told = lane_server == Some(true) || (lane_server.is_none() && !both);
        (port, note, (told || m == Mark::Bad).then_some(m))
    } else {
        (network.tunnel_port_of(end), " tunnel".to_string(), None)
    };
    EndPorts {
        listens: listeners.contains(&end),
        control: (network.control_port_of(end), control_mark),
        data,
    }
}

/// The ports the tunnel to `peer` needs open, or forwarded by a router in
/// front with the same numbers: at the ends that listen (the server of a
/// client tunnel, both ends between servers; a client only sends), the
/// control port (UDP and TCP) and the WireGuard port of an encrypted
/// tunnel, or the tunnel port of a plain one. The lanes beyond lane 1
/// arrive on the wire at the WireGuard port of the lane server, so that
/// end says "all lanes". Marked where known: ✓ the control port where the
/// probes are answered (this site's own where a client of it comes to it);
/// the WireGuard port of a client tunnel's server where it shook hands,
/// with the lanes beyond 1 too where there are some; between servers, the
/// lane server's where those lanes shook hands (lane 1 shakes hands where
/// either end is reached, which says nothing of one end's port; with one
/// lane, either is enough); ✗ where not, `…` while it waits. An encrypted
/// tunnel needs neither the tunnel port nor the ports after the WireGuard
/// port (on the boxes only), but the firewall of each box must let in what
/// comes out of WireGuard. The long lines are wrapped to `width`.
fn ports_lines(app: &App, peer: &PeerStatus, width: usize) -> Vec<Line<'static>> {
    let Some(running) = app.running.as_ref() else {
        return Vec::new();
    };
    let (Some(network), Some(me)) = (running.network.as_ref(), running.local.self_id) else {
        return Vec::new();
    };
    let Ok(site) = network.find(&peer.name) else {
        return Vec::new();
    };
    let listeners = network.wireguard_listeners(me, site.id);
    let wide = |spans: &[Span<'static>]| spans.iter().map(Span::width).sum::<usize>();
    let mut lines: Vec<Vec<Span<'static>>> = Vec::new();
    for end in [me, site.id] {
        let here = end == me;
        let name = if here {
            format!("{}, this site", network.label(me))
        } else {
            network.label(end)
        };
        let ports = end_ports(network, me, site, peer, end);
        if !ports.listens {
            let mut text = format!("at {name}: nothing (a client only sends)");
            if !peer.encrypted {
                text.push_str(&format!(
                    " (UDP {} open there makes the tunnel direct)",
                    network.tunnel_port_of(end)
                ));
            }
            lines.push(vec![Span::styled(text, theme::dim())]);
            continue;
        }
        let head = format!("at {name}: ");
        let control = vec![
            Span::raw(head.clone()),
            Span::styled(format!("UDP+TCP {}", ports.control.0), theme::bold()),
            mark(ports.control.1),
        ];
        let (port, note, m) = ports.data;
        let data = vec![
            Span::styled(format!("  UDP {port}"), theme::bold()),
            mark(m),
            Span::styled(note, theme::dim()),
        ];
        // Both on one line where they fit, else the data port below.
        if wide(&control) + wide(&data) <= width {
            lines.push(control.into_iter().chain(data).collect());
        } else {
            lines.push(control);
            let mut below = vec![Span::raw(" ".repeat(head.width().saturating_sub(2)))];
            below.extend(data);
            lines.push(below);
        }
    }
    // A router in front: on the first line where it fits, else below.
    let mut notes = Vec::new();
    let forward = "   (a router in front forwards them, same numbers)";
    match lines.first_mut() {
        Some(first) if wide(first) + forward.width() <= width => {
            first.push(Span::styled(forward, theme::dim()));
        }
        _ => notes.push("a router in front forwards them with the same numbers".to_string()),
    }
    if peer.encrypted {
        let mut plain: Vec<u16> = listeners
            .iter()
            .map(|s| network.tunnel_port_of(*s))
            .collect();
        plain.dedup();
        // (The inner VXLAN port, the tunnel port + 2, and those of the
        // lanes' devices beyond lane 1 as far as a tunnel has them where
        // nothing is set, + 3 to + 1 + their number.)
        let inside: Vec<String> = plain
            .iter()
            .map(|t| {
                format!(
                    "{}-{}",
                    t.saturating_add(2),
                    t.saturating_add(1 + u16::from(wanderlan_core::lanes::LANES_REST))
                )
            })
            .collect();
        let plain: Vec<String> = plain.iter().map(ToString::to_string).collect();
        notes.push(format!(
            "not needed: UDP {} (plain tunnels only), {} (inside the boxes)",
            plain.join(" and "),
            inside.join(" and ")
        ));
        notes.push(
            "each box's firewall lets in what comes from wlg* (nftables: iifname \"wlg*\" accept)"
                .to_string(),
        );
    }
    for note in notes {
        lines.extend(
            format::wrap(&note, width)
                .into_iter()
                .map(|l| vec![Span::styled(l, theme::dim())]),
        );
    }
    lines
        .into_iter()
        .enumerate()
        .map(|(i, spans)| {
            let mut line = vec![if i == 0 {
                label("Open ports")
            } else {
                label("")
            }];
            line.extend(spans);
            Line::from(line)
        })
        .collect()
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
                    "   (Settings {}: auto follows load, t tests the peer)",
                    View::Settings.key()
                ),
                theme::dim(),
            ),
        ]);
    }
    let Some(t) = &peer.tuning else {
        return Line::from(vec![
            label("Tuning"),
            Span::raw(format!(
                "RPS transport {}, tunnel {}",
                mode.as_str(),
                tunnel.as_str()
            )),
            Span::styled("   (local load, t to test)", theme::dim()),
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

/// The identity the box of a site added by hand offers, in full on a line
/// of its own, and what to do with it.
fn offered_lines(offered: Option<&str>, width: usize) -> Vec<Line<'static>> {
    let Some(key) = offered else {
        return Vec::new();
    };
    let mut lines = vec![Line::from(vec![
        label("Offers"),
        Span::styled(key.to_string(), theme::warn()),
    ])];
    lines.extend(labelled(
        "",
        "not confirmed: compare it with the identity `wanderlan status` shows on that box; o in Sites takes the site online with it",
        width,
        theme::dim(),
    ));
    lines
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

/// The settings of this box's tunnel to the peer (local.toml), with the key
/// that opens all of them: the relay queue, the shape, the loss budget, the
/// split size and the lanes, each as it holds and where it comes from. (The
/// mode and the address have rows of their own.)
fn settings_lines(app: &App, peer: &PeerStatus, width: usize) -> Vec<Line<'static>> {
    use wanderlan_core::config::RelayQueue;
    let Some(running) = app.running.as_ref() else {
        return Vec::new();
    };
    let Some(id) = running
        .network
        .as_ref()
        .and_then(|n| n.find(&peer.name).ok())
        .map(|s| s.id)
    else {
        return Vec::new();
    };
    let local = &running.local;
    let queue = match (local.relay_queue(id), app.box_queue(&peer.name)) {
        (RelayQueue::Auto, Some(ms)) => crate::tui::form::box_queue_label(ms),
        (RelayQueue::Auto, None) => "auto (default)".to_string(),
        (RelayQueue::Off, _) => "off (set here)".to_string(),
        (RelayQueue::Ms(ms), _) => format!("{ms} ms (set here)"),
    };
    let lanes = match (local.lanes(id), local.tunnel_lane_settings.get(&id)) {
        (Some(n), _) => format!("{n} (set here)"),
        (None, Some(set)) => format!("auto ({}, set here)", set.summary()),
        (None, None) => "auto".to_string(),
    };
    let shape = local.shapes.get(&id).map_or_else(
        || format!("{} (as the box)", local.shape),
        |shape| format!("{shape} (set here)"),
    );
    let text = format!(
        "relay queue {queue}, shape {shape}, loss budget {}, split size {}, lanes {lanes}",
        local.loss_budget(id).label(),
        local.split_size(id)
    );
    let name = "Tunnel settings: ";
    // (The key and the name once, the values wrapped beside them.)
    let indent = 4;
    format::wrap(&format!("{name}{text}"), width.saturating_sub(indent))
        .into_iter()
        .enumerate()
        .map(|(i, part)| match part.strip_prefix(name) {
            Some(values) if i == 0 => Line::from(vec![
                label("Settings"),
                Span::styled(" s ", theme::key()),
                Span::raw(" "),
                Span::styled(name, theme::bold()),
                Span::raw(values.to_string()),
            ]),
            _ => Line::from(vec![
                label(""),
                Span::raw(" ".repeat(indent)),
                Span::raw(part),
            ]),
        })
        .collect()
}

/// `text` below `head`, wrapped to `width`.
fn labelled(head: &str, text: &str, width: usize, style: Style) -> Vec<Line<'static>> {
    format::wrap(text, width)
        .into_iter()
        .enumerate()
        .map(|(i, t)| {
            let head = if i == 0 { label(head) } else { label("") };
            Line::from(vec![head, Span::styled(t, style)])
        })
        .collect()
}

/// What `lanes = auto` does, where no number is set at either end (else the
/// line of the lanes says what holds).
fn lanes_auto(lanes: &wanderlan_core::api::LanesStatus, width: usize) -> Vec<Line<'static>> {
    let found = matches!(lanes.decides.as_str(), "auto" | "rest");
    let auto = lanes.auto.as_ref().filter(|_| found);
    auto.map(|auto| labelled("Lanes auto", &auto.text(), width, theme::dim()))
        .unwrap_or_default()
}

/// The encryption of the tunnel, its WireGuard lanes and its lane relay:
/// with more than one lane, the agreement and a table of the lanes
/// ([`lane_table`]), else the handshake on the line `Encryption`.
fn encryption_lines(app: &App, peer: &PeerStatus, width: usize) -> Vec<Line<'static>> {
    let Some(text) = peer.encryption_text() else {
        return Vec::new();
    };
    // (What to open, in the overview and the status line.)
    let stuck = peer.wireguard_problem().is_some();
    let style = if stuck { theme::warn() } else { theme::dim() };
    let wg = peer.wireguard.as_ref();
    let lanes = wg
        .and_then(|w| w.lanes.as_ref())
        .filter(|l| l.agreed > 1 || !l.lanes.is_empty());
    let mut lines = Vec::new();
    match (wg, lanes) {
        (Some(wg), Some(lanes)) => {
            // The handshake and endpoint of lane 1 are in its row.
            lines.extend(labelled(
                "Encryption",
                &format!("encrypted ({})", wg.label()),
                width,
                style,
            ));
            lines.extend(labelled("Lanes", &lanes.text(), width, theme::dim()));
            lines.extend(lanes_auto(lanes, width));
            lines.extend(lane_table(app, peer, wg, lanes, width));
        }
        _ => {
            lines.extend(labelled("Encryption", &text, width, style));
            // One lane: why not more.
            if let Some(lanes) = wg.and_then(|w| w.lanes.as_ref()) {
                lines.extend(labelled("Lanes", &lanes.text(), width, theme::dim()));
                lines.extend(lanes_auto(lanes, width));
            }
        }
    }
    // The compression between the WireGuard devices.
    if let Some(c) = wg.and_then(|w| w.compress.as_ref()) {
        let style = if c.undecodable + c.failed > 0 {
            theme::warn()
        } else {
            theme::dim()
        };
        lines.extend(labelled("Compression", &c.text(), width, style));
        if let Some(t) = &c.table {
            let style = if t.dropped > 0 {
                theme::warn()
            } else {
                theme::dim()
            };
            lines.extend(labelled("Table", &t.text(), width, style));
        }
    }
    // The bundling of the tunnel packets too large for the path, where
    // there is something to say of it.
    if let Some(b) = wg.and_then(|w| w.bundle.as_ref()) {
        let style = if b.failed > 0 {
            theme::warn()
        } else {
            theme::dim()
        };
        lines.extend(labelled("Bundling", &b.text(), width, style));
    }
    // Its lane relay: on and ready with its splits, or why not (its
    // subflows per lane are in the table).
    if let Some(relay) = &peer.relay {
        lines.extend(labelled("Lane relay", &relay.text(), width, theme::dim()));
    }
    lines
}

/// A column of the table of the lanes: its head, its cells, and when it
/// goes where the table is too wide (`None`: never; the higher, the
/// earlier; the columns of one rank go together).
struct Column {
    head: &'static str,
    cells: Vec<(String, Style)>,
    drop: Option<u8>,
}

/// The narrowest the last column of the table (the law) gets before
/// others go.
const LAW_MIN: usize = 12;

/// The lanes of an encrypted tunnel as a table, a row per lane (counted
/// from 1, lane 1 the network's own WireGuard device): its state, its
/// traffic now ([`crate::tui::lanes`]), its way on the wire (all lanes
/// arrive at the lane server's WireGuard port: the ports of the lane
/// devices are on the boxes only), its last handshake, its traffic since
/// it was set up, the subflows of the lane relay on it and the law of the
/// pacer for it. Where `width` is too narrow, the totals go first, then
/// the subflows, the handshake and the way on the wire; the law is cut.
fn lane_table(
    app: &App,
    peer: &PeerStatus,
    wg: &wanderlan_core::api::WgPeerStatus,
    lanes: &wanderlan_core::api::LanesStatus,
    width: usize,
) -> Vec<Line<'static>> {
    use wanderlan_core::lanes::number;
    let network = app.running.as_ref().and_then(|r| r.network.as_ref());
    let me = app.running.as_ref().and_then(|r| r.local.self_id);
    let site = network.and_then(|n| n.find(&peer.name).ok());
    let wg_port_of = |id: Option<wanderlan_core::identity::SiteId>| {
        network
            .zip(id)
            .map(|(n, id)| wireguard_port_for(n.tunnel_port_of(id)))
    };
    // This box's WireGuard port and the peer's (as the status has it where
    // it can: the port the handshakes go to).
    let own_port = if wg.waits && wg.port != 0 {
        Some(wg.port)
    } else {
        wg_port_of(me)
    };
    let peer_port = if !wg.waits && wg.port != 0 {
        Some(wg.port)
    } else {
        wg_port_of(site.map(|s| s.id))
    };
    let here =
        |port: Option<u16>| port.map_or_else(|| "here".to_string(), |p| format!("here :{p}"));
    let peer_ip = wg
        .endpoint
        .as_deref()
        .and_then(|e| e.parse::<std::net::SocketAddr>().ok())
        .map(|a| a.ip())
        .or_else(|| peer.address.parse().ok());
    let server = lanes.role == "server";
    let relay = peer.relay.as_ref().filter(|r| !r.lanes.is_empty());
    let laws = peer
        .pacer
        .as_ref()
        .map(|p| &p.lanes)
        .filter(|l| !l.is_empty());
    let state_style = |state: &str, odd: bool| match state {
        "up" if !odd => theme::ok(),
        _ => theme::warn(),
    };
    // (lane, state, style, wire, handshake, rx, tx)
    let mut rows = vec![{
        let state = if wg.handshake_secs.is_none() {
            "waiting"
        } else if wg.stuck() {
            "stalled"
        } else {
            "up"
        };
        let wire = format!(
            "{} ↔ {}",
            here(own_port),
            wg.endpoint.as_deref().unwrap_or("-")
        );
        (
            0u8,
            state.to_string(),
            state_style(state, false),
            wire,
            wg.handshake_secs,
            wg.rx_bytes,
            wg.tx_bytes,
        )
    }];
    for l in &lanes.lanes {
        let mut state = l.state.clone();
        if l.weak {
            state.push_str(", weak");
        }
        if l.failed > 0 {
            state.push_str(&format!(", failed {}×", l.failed));
        }
        let mut wire = if server {
            format!(
                "{} ↔ {}",
                here(own_port),
                l.endpoint.as_deref().unwrap_or("-")
            )
        } else {
            let there = match (peer_ip, peer_port) {
                (Some(ip), Some(port)) => std::net::SocketAddr::new(ip, port).to_string(),
                (Some(ip), None) => ip.to_string(),
                _ => "-".to_string(),
            };
            format!("{} ↔ {there}", here(l.wire_port))
        };
        if l.rerolls > 0 {
            wire.push_str(&format!(" ({} new ports)", l.rerolls));
        }
        let style = state_style(&l.state, l.weak || l.failed > 0);
        rows.push((
            l.lane,
            state,
            style,
            wire,
            l.handshake_secs,
            l.rx_bytes,
            l.tx_bytes,
        ));
    }
    let plain = |t: String| (t, Style::new());
    let rates: Vec<Option<(u64, u64)>> = rows
        .iter()
        .map(|r| app.lane_rates.get(&peer.name, r.0))
        .collect();
    let mut columns = vec![
        Column {
            head: "LANE",
            cells: rows
                .iter()
                .map(|r| plain(number(r.0).to_string()))
                .collect(),
            drop: None,
        },
        Column {
            head: "STATE",
            cells: rows.iter().map(|r| (r.1.clone(), r.2)).collect(),
            drop: None,
        },
        Column {
            head: "IN b/s",
            cells: rates
                .iter()
                .map(|r| {
                    r.map_or_else(
                        || ("-".into(), theme::dim()),
                        |(rx, _)| (format::rate(rx), theme::rx()),
                    )
                })
                .collect(),
            drop: None,
        },
        Column {
            head: "OUT b/s",
            cells: rates
                .iter()
                .map(|r| {
                    r.map_or_else(
                        || ("-".into(), theme::dim()),
                        |(_, tx)| (format::rate(tx), theme::tx()),
                    )
                })
                .collect(),
            drop: None,
        },
        Column {
            head: "ON THE WIRE",
            cells: rows.iter().map(|r| plain(r.3.clone())).collect(),
            drop: Some(1),
        },
        Column {
            head: "HANDSHAKE",
            cells: rows
                .iter()
                .map(|r| plain(r.4.map_or_else(|| "-".into(), |s| format!("{s} s ago"))))
                .collect(),
            drop: Some(2),
        },
        Column {
            head: "IN",
            cells: rows.iter().map(|r| plain(format::bytes(r.5))).collect(),
            drop: Some(4),
        },
        Column {
            head: "OUT",
            cells: rows.iter().map(|r| plain(format::bytes(r.6))).collect(),
            drop: Some(4),
        },
    ];
    if let Some(relay) = relay {
        columns.push(Column {
            head: "RELAY",
            cells: rows
                .iter()
                .map(|r| {
                    plain(relay.lanes.iter().find(|x| x.lane == r.0).map_or_else(
                        || "-".into(),
                        |x| {
                            format!(
                                "{} subflow{}",
                                x.subflows,
                                if x.subflows == 1 { "" } else { "s" }
                            )
                        },
                    ))
                })
                .collect(),
            drop: Some(3),
        });
    }
    if let Some(laws) = laws {
        columns.push(Column {
            head: "LAW",
            cells: rows
                .iter()
                .map(|r| {
                    plain(
                        laws.iter()
                            .find(|x| x.lane == r.0)
                            .map_or_else(|| "-".into(), wanderlan_core::api::PacerLaneStatus::law),
                    )
                })
                .collect(),
            drop: None,
        });
    }
    let has_law = laws.is_some();
    // The widest a column is; the law counts with its least.
    let natural = |c: &Column, last: bool| {
        let w = c
            .cells
            .iter()
            .map(|(t, _)| t.width())
            .chain(std::iter::once(c.head.width()))
            .max()
            .unwrap_or_default();
        if last && has_law { w.min(LAW_MIN) } else { w }
    };
    loop {
        let n = columns.len();
        let total: usize = columns
            .iter()
            .enumerate()
            .map(|(i, c)| natural(c, i + 1 == n))
            .sum::<usize>()
            + n.saturating_sub(1);
        if total <= width {
            break;
        }
        // The columns to go: those dropped first, together (both totals).
        let Some(first) = columns.iter().filter_map(|c| c.drop).max() else {
            break;
        };
        columns.retain(|c| c.drop != Some(first));
    }
    let heads: Vec<&str> = columns.iter().map(|c| c.head).collect();
    let texts: Vec<Vec<String>> = (0..rows.len())
        .map(|r| columns.iter().map(|c| c.cells[r].0.clone()).collect())
        .collect();
    let widths = list::fit_widths(
        u16::try_from(width).unwrap_or(u16::MAX),
        &heads,
        &texts,
        &[],
        columns.len().saturating_sub(1),
    );
    let line = |cells: Vec<(String, Style)>| {
        let mut spans = vec![label("")];
        let last = cells.len().saturating_sub(1);
        for (i, ((text, style), w)) in cells.into_iter().zip(&widths).enumerate() {
            let text = if i == last {
                list::fit(&text, *w)
            } else {
                format!("{} ", list::pad(&text, *w))
            };
            spans.push(Span::styled(text, style));
        }
        Line::from(spans)
    };
    let mut out = vec![line(
        heads
            .iter()
            .map(|h| ((*h).to_string(), theme::header()))
            .collect(),
    )];
    for r in 0..rows.len() {
        out.push(line(columns.iter().map(|c| c.cells[r].clone()).collect()));
    }
    out
}

/// Traffic graph and everything known about one peer.
pub fn peer(frame: &mut Frame, app: &App, name: &str, vlan: Option<u16>, scroll: u16, area: Rect) {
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
    let inner = titled("").inner(area);
    // (Long lines: wrapped below their label.)
    let width = usize::from(inner.width.saturating_sub(15));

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
    let mut lines = vec![Line::from(vec![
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
    ])];
    // What is wrong comes first.
    for (head, reason, style) in [
        ("Down", &peer.down_reason, theme::warn()),
        ("Refused", &peer.refused, theme::bad()),
        ("Sync", &peer.sync_error, theme::bad()),
    ] {
        if let Some(reason) = reason {
            lines.extend(labelled(head, reason, width, style));
        }
    }
    lines.extend(settings_lines(app, peer, width));
    lines.push(rtt_line(peer));
    lines.extend(probes_lines(app, peer));
    lines.extend(ports_lines(app, peer, width));
    lines.push(identity_line(
        peer,
        app.status.as_ref().map_or("", |s| s.version.as_str()),
    ));
    lines.extend(offered_lines(peer.offered_identity.as_deref(), width));
    lines.extend([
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
            relayed(peer, true),
        ]),
        Line::from(vec![
            label("Sent"),
            Span::styled(format!("{}bit/s", format::rate(peer.tx_bps)), theme::tx()),
            Span::raw(format!(" now, {}", counters(&peer.traffic, false))),
            relayed(peer, false),
        ]),
    ]);
    if let Some(note) = peer.size_note() {
        lines.push(Line::from(vec![
            label("Packets"),
            Span::styled(note, theme::dim()),
        ]));
    }
    if let Some(order) = &peer.order {
        lines.push(Line::from(vec![
            label("Order"),
            Span::styled(order.text(), theme::dim()),
        ]));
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
    lines.extend(encryption_lines(app, peer, width));
    if let Some(pacer) = &peer.pacer {
        let style = if pacer.note.is_some() {
            theme::warn()
        } else {
            theme::dim()
        };
        lines.extend(labelled("Pacer", &pacer.text(), width, style));
        // What it does, for the tunnel (the laws of its lanes are in the
        // table of the lanes).
        if let Some(steering) = pacer.steering_text() {
            lines.extend(labelled("Steering", &steering, width, theme::dim()));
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
    // As many fact lines as there are, the graphs get the rest; where the
    // graphs keep too little, the facts scroll.
    let total = lines.len();
    let [facts, graphs] = Layout::vertical([
        Constraint::Length(u16::try_from(total + 1).unwrap_or(9)),
        Constraint::Min(6),
    ])
    .areas(inner);
    let visible = usize::from(facts.height);
    let max = u16::try_from(total.saturating_sub(visible)).unwrap_or(u16::MAX);
    app.scrolls.peer_max.set(max);
    let scroll = scroll.min(max);
    let keys = if max > 0 {
        "PgUp/PgDn: scroll"
    } else {
        "Left/Right: other peer"
    };
    frame.render_widget(
        titled(format!(
            " {} ({}) via {}   {keys}  Esc: close ",
            peer.name, peer.address, peer.port
        )),
        area,
    );
    frame.render_widget(Paragraph::new(lines).scroll((scroll, 0)), facts);
    list::scrollbar(
        frame,
        Rect {
            height: facts.height + 2,
            ..area
        },
        1,
        1,
        total,
        usize::from(scroll),
        visible,
    );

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
            Span::raw(site.addresses_text()),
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
    // Added by hand: the identity its box offers.
    if !site.has_identity() {
        let name = network.label(id);
        let offered = app
            .status
            .as_ref()
            .and_then(|s| s.peers.iter().find(|p| p.name == name))
            .and_then(|p| p.offered_identity.as_deref());
        let width = usize::from(area.width.saturating_sub(16)).max(20);
        lines.extend(offered_lines(offered, width));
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
        .and_then(|d| {
            let home = settings::home_of(&d.network, d.local.self_id?, site);
            d.local.reach_set(site, home)
        })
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
    let total = wrapped_rows(&lines, inner.width);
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

/// The networks of the box, to switch to another (`B`).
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

/// The open invitations with their rules.
pub fn invites(frame: &mut Frame, app: &App, selected: usize, area: Rect) {
    let rows = app.invitations.len().max(1);
    // The selected invitation in full below the list (a row is cut at 80
    // columns).
    let width = usize::from(area.width.min(100).saturating_sub(4)).max(20);
    let full = app
        .invitations
        .get(selected)
        .map(|inv| in_full(inv, width))
        .unwrap_or_default();
    let below = full.len();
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
    frame.render_widget(Paragraph::new(full), command);
}

/// An invitation in lines of at most `width`: its rules, a command for the
/// new site per address it can join at, and what there is to say of them.
fn in_full(inv: &Invitation, width: usize) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    let mut add = |text: &str, style: Style| {
        let wrapped = format::wrap(text, width).into_iter();
        lines.extend(wrapped.map(|l| Line::styled(format!(" {l}"), style)));
    };
    add(&format!("Rules: {}", inv.rules.summary()), Style::default());
    let (internal, public) = (inv.commands(false), inv.commands(true));
    let router = inv.router.as_deref();
    if !internal.is_empty() {
        let one_of = if internal.len() > 1 { " one of" } else { "" };
        add(&format!("On the new site run{one_of}:"), theme::dim());
        internal.iter().for_each(|c| add(c, theme::bold()));
    }
    if !public.is_empty() {
        let from = if internal.is_empty() {
            "On the new site run"
        } else {
            "From the internet"
        };
        let router = router.map_or_else(String::new, |r| format!(" ({r})"));
        add(&format!("{from}{router}:"), theme::dim());
        public.iter().for_each(|c| add(c, theme::bold()));
    }
    let over = |v6: bool| inv.ways.iter().any(|w| w.address.is_ipv6() == v6);
    if over(false) && over(true) {
        add(
            "Its tunnel runs over IPv4 or IPv6, as the address it joins with.",
            theme::dim(),
        );
    }
    if let Some(note) = &inv.note {
        add(note, theme::dim());
    }
    lines
}

/// How long an invitation that expires at `expires_secs` is still valid
/// (nothing if it never does).
fn left(expires_secs: Option<u64>) -> String {
    let Some(at) = expires_secs else {
        return String::new();
    };
    let now = format::now();
    if at <= now {
        "EXPIRED  ".into()
    } else {
        format!("{} left  ", wanderlan_core::api::duration_words(at - now))
    }
}
