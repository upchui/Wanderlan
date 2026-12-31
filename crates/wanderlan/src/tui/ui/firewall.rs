//! The window of what the firewalls must let in (`F`): this box exactly,
//! marked where a probe or a handshake tells it gets through, and every
//! other site in short.

use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Clear, Paragraph, Wrap};
use unicode_width::UnicodeWidthStr as _;
use wanderlan_core::api::PeerStatus;
use wanderlan_core::config::{Network, Site, wireguard_port_for};
use wanderlan_core::identity::SiteId;
use wanderlan_core::{lanes, relay, topology};

use super::details::{EndPorts, Mark, end_ports, mark};
use super::{list, titled, wrapped_rows};
use crate::tui::app::App;
use crate::tui::{format, theme};

/// What a port carries, in the order shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    Control,
    WireGuard,
    Plain,
}

impl Kind {
    fn port(self, port: u16) -> String {
        match self {
            Self::Control => format!("UDP+TCP {port}"),
            Self::WireGuard | Self::Plain => format!("UDP {port}"),
        }
    }

    fn what(self) -> &'static str {
        match self {
            Self::Control => "control: probes, sync, joins (always encrypted)",
            Self::WireGuard => "WireGuard of the encrypted tunnels, all their lanes",
            Self::Plain => "VXLAN of the plain tunnels",
        }
    }

    fn short(self) -> &'static str {
        match self {
            Self::Control => "",
            Self::WireGuard => " WireGuard",
            Self::Plain => " VXLAN",
        }
    }
}

/// The status of the peer `site`, if the daemon reports it.
fn status_of<'a>(app: &'a App, network: &Network, site: SiteId) -> Option<&'a PeerStatus> {
    app.status
        .as_ref()?
        .peers
        .iter()
        .find(|p| network.find(&p.name).is_ok_and(|s: &Site| s.id == site))
}

/// [`end_ports`] of `end` on the tunnel between `me` and `site`, without
/// marks where the daemon reports no status of it.
fn ports_at(
    network: &Network,
    me: SiteId,
    site: &Site,
    peer: Option<&PeerStatus>,
    end: SiteId,
) -> EndPorts {
    if let Some(peer) = peer {
        return end_ports(network, me, site, peer, end);
    }
    let data = if network.tunnel_encrypted(me, site.id) {
        (
            wireguard_port_for(network.tunnel_port_of(end)),
            " WireGuard".to_string(),
            None,
        )
    } else {
        (network.tunnel_port_of(end), " tunnel".to_string(), None)
    };
    EndPorts {
        listens: network.wireguard_listeners(me, site.id).contains(&end),
        control: (network.control_port_of(end), None),
        data,
    }
}

/// `items` after `head`, joined by `sep` and wrapped to `width`, the lines
/// after the first indented to where the items begin.
fn flow(
    head: Vec<Span<'static>>,
    items: Vec<Vec<Span<'static>>>,
    sep: &'static str,
    width: usize,
) -> Vec<Line<'static>> {
    let wide = |spans: &[Span<'static>]| spans.iter().map(Span::width).sum::<usize>();
    let indent = wide(&head);
    let mut lines = Vec::new();
    let mut line = head;
    let mut first = true;
    for item in items {
        if !first && wide(&line) + sep.width() + wide(&item) > width {
            lines.push(Line::from(std::mem::take(&mut line)));
            line.push(Span::raw(" ".repeat(indent)));
        } else if !first {
            line.push(Span::raw(sep));
        }
        line.extend(item);
        first = false;
    }
    lines.push(Line::from(line));
    lines
}

/// The lines of the window, wrapped to `width`.
pub fn lines(app: &App, width: usize) -> Vec<Line<'static>> {
    let Some(running) = app.running.as_ref() else {
        return vec![Line::styled(
            " Not connected to the daemon yet: nothing is known.",
            theme::dim(),
        )];
    };
    let (Some(network), Some(me)) = (running.network.as_ref(), running.local.self_id) else {
        return vec![Line::styled(
            " This box is in no network yet: nothing to open.",
            theme::dim(),
        )];
    };
    let Some(this) = network.site(me) else {
        return vec![Line::styled(
            " This box is no site of the network: nothing to open.",
            theme::dim(),
        )];
    };
    let dim = |t: String| Span::styled(t, theme::dim());
    let wrapped = |text: &str, indent: usize| -> Vec<Line<'static>> {
        format::wrap(text, width.saturating_sub(indent))
            .into_iter()
            .map(|l| Line::styled(format!("{}{l}", " ".repeat(indent)), theme::dim()))
            .collect()
    };
    let role = |site: &Site| {
        let mut role = format::role(
            site.uplink.map(|up| network.label(up)).as_deref(),
            topology::has_clients(network, site.id),
        );
        if !site.online {
            role.push_str(", offline");
        }
        role
    };
    let mut out = vec![Line::from(vec![
        Span::styled(" This box: ", theme::header()),
        Span::styled(network.label(me), theme::bold()),
        dim(format!(" ({})", role(this))),
    ])];

    // This box: every port, by what it carries, with the peers that come
    // to it there.
    let mut ports: Vec<(Kind, u16, Vec<Vec<Span<'static>>>)> = Vec::new();
    let mut add = |kind: Kind, port: u16, item: Vec<Span<'static>>| match ports
        .iter_mut()
        .find(|(k, p, _)| *k == kind && *p == port)
    {
        Some((_, _, items)) => items.push(item),
        None => ports.push((kind, port, vec![item])),
    };
    let mut encrypted_any = false;
    let mut plain_any = false;
    let mut direct = Vec::new();
    for tunnel in topology::tunnels_for(network, me) {
        let site = tunnel.peer;
        let peer = status_of(app, network, site.id);
        let encrypted = peer.map_or_else(|| network.tunnel_encrypted(me, site.id), |p| p.encrypted);
        encrypted_any |= encrypted;
        plain_any |= !encrypted;
        let at = ports_at(network, me, site, peer, me);
        let mut name = network.label(site.id);
        if !site.online {
            name.push_str(" (offline)");
        }
        if !at.listens {
            if !encrypted {
                direct.push(name);
            }
            continue;
        }
        let item = |m: Option<Mark>| vec![Span::raw(name.clone()), mark(m)];
        add(Kind::Control, at.control.0, item(at.control.1));
        let kind = if encrypted {
            Kind::WireGuard
        } else {
            Kind::Plain
        };
        add(kind, at.data.0, item(at.data.2));
    }
    ports.sort_by_key(|(k, p, _)| (*k, *p));
    out.push(Line::raw(""));
    if ports.is_empty() {
        out.extend(wrapped(
            "Nothing to open here: a client only connects out, and its NAT or \
             firewall lets the answers in by itself.",
            1,
        ));
    } else {
        out.extend(wrapped(
            "Let these in, or forward them with the same numbers on a router in \
             front:",
            1,
        ));
        let column = ports
            .iter()
            .map(|(k, p, _)| k.port(*p).width())
            .max()
            .unwrap_or(0)
            + 3;
        for (kind, port, items) in ports {
            out.push(Line::from(vec![
                Span::styled(format!("   {:<column$}", kind.port(port)), theme::bold()),
                Span::raw(kind.what()),
            ]));
            out.extend(flow(
                vec![dim(format!("   {:<column$}for ", ""))],
                items,
                ", ",
                width,
            ));
        }
        out.push(Line::raw(""));
        out.extend(wrapped(
            "✓ came through (the probes are answered, WireGuard shook hands), \
             ✗ nothing came through, … waiting; without a mark this box cannot \
             tell it (the peer's own probes check it).",
            1,
        ));
    }
    for name in &direct {
        out.extend(wrapped(
            &format!(
                "(UDP {} open here lets the plain tunnel to {name} run direct, not \
                 through NAT.)",
                network.tunnel_port_of(me)
            ),
            1,
        ));
    }
    if encrypted_any {
        let tunnel = network.tunnel_port_of(me);
        let first = tunnel.saturating_add(2);
        let last = tunnel.saturating_add(1 + u16::from(lanes::LANES_REST));
        // (Those of the lanes above them, for a tunnel that has more.)
        let above: Vec<u16> = (lanes::LANES_REST..lanes::LANES_MAX)
            .filter_map(|lane| wanderlan_core::config::lane_port_for(tunnel, lane))
            .collect();
        let above = match (above.first(), above.last()) {
            (Some(first), Some(last)) => format!(
                "; with more than {} lanes UDP {first}-{last} and TCP {}-{} too",
                lanes::LANES_REST,
                relay::PORT_RANGES[1].0,
                relay::PORT_RANGES[1].1
            ),
            _ => String::new(),
        };
        let inside = if (first, last) == (relay::PORT_FIRST, relay::PORT_LAST) {
            format!("UDP and TCP {first}-{last}")
        } else {
            format!(
                "UDP {first}-{last} and TCP {}-{}",
                relay::PORT_FIRST,
                relay::PORT_LAST
            )
        };
        out.push(Line::raw(""));
        let mut not_needed = Vec::new();
        if !plain_any {
            not_needed.push(format!("UDP {tunnel} (plain tunnels only)"));
        }
        not_needed.push(format!(
            "{inside} (inside the box: VXLAN inside WireGuard, the lanes, the lane \
             relay{above}; never on the wire, forward nothing)"
        ));
        out.extend(wrapped(
            &format!("Not needed: {}.", not_needed.join("; ")),
            1,
        ));
        out.extend(wrapped(
            &format!(
                "The firewall on this box (if it filters) lets in what comes out of \
                 WireGuard, by the prefix (the lanes are wlgx1 to wlgx{}):",
                lanes::LANES_MAX - 1
            ),
            1,
        ));
        for rule in [
            "nftables  iifname \"wlg*\" accept",
            "iptables  -A INPUT -i wlg+ -j ACCEPT",
            "ufw       allow in on wlg+",
        ] {
            out.push(Line::styled(format!("   {rule}"), theme::bold()));
        }
    }

    // Every other site in short: the ports its own firewall or router lets
    // in, marked where the tunnel to this box tells it.
    let mut others: Vec<&Site> = network.sites.iter().filter(|s| s.id != me).collect();
    if others.is_empty() {
        return out;
    }
    others.sort_by_key(|s| network.label(s.id));
    out.push(Line::raw(""));
    out.push(Line::styled(
        " The other sites (their firewall or router; ✓ checked from here)",
        theme::header(),
    ));
    let name_width = others
        .iter()
        .map(|s| network.label(s.id).width() + role(s).width() + 3)
        .max()
        .unwrap_or(0)
        .min(width / 2);
    let mine: Vec<SiteId> = topology::tunnels_for(network, me)
        .iter()
        .map(|t| t.peer.id)
        .collect();
    for site in others {
        let peer = status_of(app, network, site.id);
        let to_me = mine
            .contains(&site.id)
            .then(|| ports_at(network, me, site, peer, site.id));
        let mut needs: Vec<(Kind, u16, Option<Mark>)> = Vec::new();
        for tunnel in topology::tunnels_for(network, site.id) {
            if !network
                .wireguard_listeners(site.id, tunnel.peer.id)
                .contains(&site.id)
            {
                continue;
            }
            let encrypted = if tunnel.peer.id == me {
                peer.map_or_else(|| network.tunnel_encrypted(me, site.id), |p| p.encrypted)
            } else {
                network.tunnel_encrypted(site.id, tunnel.peer.id)
            };
            let (kind, port) = if encrypted {
                (
                    Kind::WireGuard,
                    wireguard_port_for(network.tunnel_port_of(site.id)),
                )
            } else {
                (Kind::Plain, network.tunnel_port_of(site.id))
            };
            for (kind, port) in [
                (Kind::Control, network.control_port_of(site.id)),
                (kind, port),
            ] {
                if !needs.iter().any(|(k, p, _)| *k == kind && *p == port) {
                    needs.push((kind, port, None));
                }
            }
        }
        // The marks of the tunnel to this box, on the ports it uses there.
        if let Some(at) = to_me.filter(|at| at.listens) {
            let data_kind =
                if peer.map_or_else(|| network.tunnel_encrypted(me, site.id), |p| p.encrypted) {
                    Kind::WireGuard
                } else {
                    Kind::Plain
                };
            for (kind, port, m) in &mut needs {
                if *kind == Kind::Control && *port == at.control.0 {
                    *m = at.control.1;
                } else if *kind == data_kind && *port == at.data.0 {
                    *m = at.data.2;
                }
            }
        }
        needs.sort_by_key(|(k, p, _)| (*k, *p));
        let head = format!("   {} ({})", network.label(site.id), role(site));
        let head = vec![Span::raw(format!(
            "{head:<name_width$}  ",
            name_width = name_width + 3
        ))];
        if needs.is_empty() {
            let mut line = head;
            line.push(dim("nothing: a client only connects out".to_string()));
            out.push(Line::from(line));
            continue;
        }
        let items = needs
            .into_iter()
            .map(|(kind, port, m)| {
                vec![
                    Span::styled(kind.port(port), theme::bold()),
                    mark(m),
                    dim(kind.short().to_string()),
                ]
            })
            .collect();
        out.extend(flow(head, items, "   ", width));
    }
    out
}

/// The window: [`lines`], scrolled by `scroll` (at most to the last line).
pub fn draw(frame: &mut Frame, app: &App, scroll: u16, area: Rect) {
    frame.render_widget(Clear, area);
    let block = titled(" Firewall: what to let in   Up/Down/PgUp/PgDn: scroll   Esc: close ");
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let width = usize::from(inner.width.max(1));
    let lines = lines(app, width);
    // Wrapped lines count: the scroll ends with the last line in view.
    let total = wrapped_rows(&lines, inner.width);
    let max = u16::try_from(total.saturating_sub(usize::from(inner.height))).unwrap_or(u16::MAX);
    app.scrolls.firewall_max.set(max);
    let scroll = scroll.min(max);
    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .scroll((scroll, 0)),
        inner,
    );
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
