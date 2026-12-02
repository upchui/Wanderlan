//! View 8: the settings of this host only, each with an explanation
//! (every site sets its own). Enter opens the form with the focus on that setting; saved,
//! a setting is applied at once (c keeps it, like every change), not kept in the draft.

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Cell, Paragraph, Row, Table};
use wanderlan_core::config::FieldPath;
use wanderlan_core::desired::bridge_for;
use wanderlan_core::identity::SiteId;
use wanderlan_core::policy;

use super::{list, not_configured, severity_style, titled};
use crate::tui::app::App;
use crate::tui::draft::Draft;
use crate::tui::{format, theme};

/// Where a setting of this host is kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// `local.toml`: this host alone, never synchronised.
    Local,
    /// The own entry of this site in the network: synchronised (the other
    /// sites connect there), changed only by this site.
    OwnSite,
}

/// One row of the settings list.
pub struct SettingRow {
    /// Key of the field in its form.
    pub key: &'static str,
    /// Label.
    pub label: &'static str,
    /// Where it is kept.
    pub scope: Scope,
    /// What it does.
    pub help: &'static str,
}

/// The settings of this host, in display order. Every one changes this
/// host only: what other sites do they decide themselves.
pub const ROWS: [SettingRow; 13] = [
    SettingRow {
        key: "self",
        label: "This site",
        scope: Scope::Local,
        help: "Which site of the network this host is (local.toml, never synchronised).",
    },
    SettingRow {
        key: "trunk",
        label: "Trunk",
        scope: Scope::Local,
        help: "The interfaces that carry the VLANs to the switch or hypervisor (ports of br0; Enter lists those of this host). Several act like switch ports, the first is the main port. The one the tunnels run over is marked.",
    },
    SettingRow {
        key: "commit_timeout",
        label: "Commit timeout",
        scope: Scope::Local,
        help: "Every change on this site must be confirmed (c) within this time, otherwise it is rolled back, so nobody locks themselves out. 10 s to 1 h; empty: the network's default.",
    },
    SettingRow {
        key: "mtu_probe_interval",
        label: "Path MTU check",
        scope: Scope::Local,
        help: "How often this site measures the path MTU to its peers (at least 10 s); it determines the TCP MSS. Also measured at start and when a peer comes back. Empty: the network's default.",
    },
    SettingRow {
        key: "mss",
        label: "TCP MSS",
        scope: Scope::Local,
        help: "Empty: clamp TCP on this site's tunnels to the MSS that fits the measured path MTU (path MTU - 94). A fixed value (536-1460) replaces the measurement, e.g. if probes are filtered.",
    },
    SettingRow {
        key: "rps_transport",
        label: "RPS transport",
        scope: Scope::Local,
        help: "Spread the receive work of the interface the tunnel packets come in by over the cores (RPS; only a card with one receive queue). off: as the system has it. on: always. auto: measured with each peer when its tunnel comes up (about 30 s of full load on the transport), the card keeps what all its tunnels speak for. On real hardware it can double the throughput, in a VM with few cores it cost a third: Multiqueue on the VM's network device is better.",
    },
    SettingRow {
        key: "rps_trunk",
        label: "RPS trunk",
        scope: Scope::Local,
        help: "The same for the trunk ports (off or on; a measurement between the boxes cannot show their part). Compare with a speed test (S on a peer in the overview) before keeping it on.",
    },
    SettingRow {
        key: "rps_tunnel",
        label: "RPS tunnel",
        scope: Scope::Local,
        help: "Spread the frames of the tunnel interfaces over the cores after they are unpacked (RPS on each vx interface, by the flows inside the tunnel). A tunnel through NAT has one outer source port, so all its packets come in on one core of the transport, which RPS there cannot change; this spreads the rest of their work (bridge, trunk, tc) by their own flows. off: as the system has it. on: always. auto: measured with each peer on top of rps_transport (about 30 s more of full load). Costs a hand-off between cores per frame: worth it with several cores and a tunnel through NAT that carries most of the traffic.",
    },
    SettingRow {
        key: "skip_conntrack",
        label: "Skip conntrack",
        scope: Scope::Local,
        help: "Which tunnel packets skip connection tracking where it is loaded (it would look at every one of them). clients: on a site with clients those that come in at its tunnel port (from clients and servers alike). all: on a server every tunnel packet, both ways. off: all are tracked. A stateful firewall must accept the tunnel port by its port for those that skip it.",
    },
    SettingRow {
        key: "fragments",
        label: "Fragments",
        scope: Scope::Local,
        help: "Where an IPv4 packet too large for the path to a peer is split (TCP is clamped; UDP, ESP of a VPN or a ping are not). outside: the tunnel packet is fragmented on the way and put together by the peer. inside: this box splits the packet itself (in the kernel, DF cleared), the destination puts it together; for paths that lose fragments (some NATs, firewalls, providers). auto: inside towards the peers where the probes find fragments lost, else outside. IPv6 may only be split by its sender: inside, a sender of a packet too large is told the size (ICMPv6 Packet Too Big) and sends smaller. TCP needs none of it, it is clamped.",
    },
    SettingRow {
        key: "shape",
        label: "Shape",
        scope: Scope::Local,
        help: "A shaper (cake) on every tunnel, slightly below what the tunnel carries: the queue is then in this box, where cake drops early and per flow (or marks with ECN where both ends of a connection use it), instead of a buffer on the way that overflows (TCP retransmits in bursts, e.g. VMs on a busy host). off. auto: 90 % of what a speed test measured towards each peer (S on a peer in the overview; an optimization, t, measures it too where RPS is auto), kept across restarts; a tunnel not measured yet has none. Or a rate like 500mbit for every tunnel. It costs a little of the peak throughput.",
    },
    SettingRow {
        key: "control_port",
        label: "Control port",
        scope: Scope::OwnSite,
        help: "UDP and TCP port of this site's daemon: probes, configuration sync and joining. The other sites learn it with the network and connect there. The tunnel port follows it unless set.",
    },
    SettingRow {
        key: "tunnel_port",
        label: "Tunnel port",
        scope: Scope::OwnSite,
        help: "UDP port of this site's VXLAN tunnels (a tunnel through NAT also sends from the one above). Empty: its own control port + 1, without one the network's tunnel port. The other sites send there; open it towards them.",
    },
];

fn value(draft: &Draft, key: &str) -> String {
    let m = &draft.network;
    let l = &draft.local;
    let me = l.self_id.unwrap_or_else(|| SiteId::provisional(""));
    let ports = m.site(me).map(|s| s.ports).unwrap_or_default();
    // Its own value, or the default of the network.
    let from = |own: bool| if own { "" } else { "  (network default)" };
    match key {
        "commit_timeout" => format!(
            "{}{}",
            format::duration(l.commit_timeout.unwrap_or(m.commit_timeout)),
            from(l.commit_timeout.is_some())
        ),
        // A fixed MSS: nothing is measured.
        "mtu_probe_interval" if l.mss.or(m.mss).is_some() => "off (fixed MSS)".to_string(),
        "mtu_probe_interval" => format!(
            "every {}{}",
            format::duration(l.mtu_probe_interval.unwrap_or(m.mtu_probe_interval)),
            from(l.mtu_probe_interval.is_some())
        ),
        "mss" => match l.mss.or(m.mss) {
            Some(v) => format!("fixed {v}{}", from(l.mss.is_some())),
            None => "from the path MTU".into(),
        },
        "control_port" => format!(
            "{} (UDP, TCP){}",
            m.control_port_of(me),
            from(ports.control.is_some())
        ),
        "tunnel_port" => format!(
            "{} (UDP){}",
            m.tunnel_port_of(me),
            match (ports.tunnel, ports.control, m.tunnel_port) {
                (Some(_), _, _) => "",
                // Follows the control port (of its own, or the network's).
                (None, Some(_), _) | (None, None, None) => "  (follows the control port)",
                (None, None, Some(_)) => "  (network default)",
            }
        ),
        "rps_transport" => l.rps_transport.label().to_string(),
        "rps_trunk" => l.rps_trunk.label().to_string(),
        "rps_tunnel" => l.rps_tunnel.label().to_string(),
        "skip_conntrack" => l.skip_conntrack.label().to_string(),
        "fragments" => l.fragments.label().to_string(),
        "shape" => l.shape.label(),
        "self" => draft
            .local
            .self_id
            .map_or_else(|| "-".into(), |id| draft.network.label(id)),
        "trunk" if draft.local.trunk.is_empty() => "-".into(),
        "trunk" => draft.local.trunk.join(", "),
        _ => String::new(),
    }
}

/// The role of this site, who manages it, which sites it manages and which
/// sites are its clients.
fn permissions(draft: &Draft) -> [(&'static str, String); 4] {
    let network = &draft.network;
    let me = draft
        .local
        .self_id
        .unwrap_or_else(|| SiteId::provisional(""));
    let site = network.site(me);
    let role = site.map_or_else(
        || "-".to_string(),
        |s| {
            let clients: Vec<String> = network
                .sites
                .iter()
                .filter(|c| c.uplink == Some(me))
                .map(|c| network.label(c.id))
                .collect();
            match s.uplink.map(|up| network.label(up)) {
                // A client in the tunnel up, the server in those down.
                Some(up) if !clients.is_empty() => format!(
                    "client of {up} (tunnel up) + server of its clients ({})",
                    clients.join(", ")
                ),
                Some(up) => format!("client of {up} (its only tunnel leads there)"),
                None => "server (connected with the other servers)".to_string(),
            }
        },
    );
    // Who changes the tunnel of this site to its server, and the tunnels
    // of which clients this site changes.
    let managed = match (site, policy::restricted_by(network, me)) {
        (_, Some(m)) => format!("only its server {}: no VLAN changes here", network.label(m)),
        (Some(site), None) => policy::managers(network, site),
        (None, None) => "-".to_string(),
    };
    let list = |names: Vec<String>| {
        if names.is_empty() {
            "-".to_string()
        } else {
            names.join(", ")
        }
    };
    let manages = list(
        network
            .sites
            .iter()
            .filter(|s| s.uplink == Some(me) && s.changes.server())
            .map(|s| network.label(s.id))
            .collect(),
    );
    let clients = list(
        network
            .sites
            .iter()
            .filter(|s| s.uplink == Some(me))
            .map(|s| network.label(s.id))
            .collect(),
    );
    [
        ("Role", role),
        ("Clients", clients),
        ("Changed by", managed),
        ("Changes", manages),
    ]
}

/// A row of the settings list that can be selected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Setting {
    /// One of [`ROWS`].
    Fixed(usize),
    /// The trunk of the tunnel to a site (index in the network).
    TunnelTrunk(usize),
}

/// Every selectable setting: the fixed ones, then the trunk of every tunnel.
pub fn settings(draft: Option<&Draft>) -> Vec<Setting> {
    let mut out: Vec<Setting> = (0..ROWS.len()).map(Setting::Fixed).collect();
    if let Some(d) = draft {
        // Only the sites this site has a tunnel to.
        let me = d.local.self_id.unwrap_or_else(|| SiteId::provisional(""));
        let peers: Vec<SiteId> = wanderlan_core::topology::tunnels_for(&d.network, me)
            .iter()
            .map(|t| t.peer.id)
            .collect();
        out.extend(
            d.network
                .sites
                .iter()
                .enumerate()
                .filter(|(_, s)| peers.contains(&s.id))
                .map(|(i, _)| Setting::TunnelTrunk(i)),
        );
    }
    out
}

/// The trunk of the tunnel to `site`, for display.
fn tunnel_trunk(draft: &Draft, site: SiteId) -> String {
    let default = draft.local.main_trunk().unwrap_or("-");
    match draft.local.tunnel_trunks.get(&site) {
        Some(ports) if *ports != draft.local.trunk => format!(
            "{} (own segment {})",
            ports.join(", "),
            bridge_for(ports.first().map_or("", String::as_str), default)
        ),
        _ => format!("default ({})", draft.local.trunk.join(", ")),
    }
}

fn help_text(draft: &Draft, setting: Option<Setting>) -> String {
    match setting {
        Some(Setting::Fixed(i)) => ROWS.get(i).map_or("", |r| r.help).to_string(),
        Some(Setting::TunnelTrunk(i)) => {
            let name = draft.network.sites.get(i).map_or("", |s| s.name.as_str());
            format!(
                "Local interfaces bridged with the tunnel to {name} (Enter lists those of this host); none: the default trunk. Others make it a segment of its own (bridge wl-<first>): only their network reaches {name}."
            )
        }
        None => String::new(),
    }
}

pub fn draw(frame: &mut Frame, app: &App, area: Rect) {
    let Some(draft) = &app.draft else {
        not_configured(frame, area);
        return;
    };
    let [table, help] = Layout::vertical([Constraint::Min(8), Constraint::Length(5)]).areas(area);
    let selectable = settings(Some(draft));
    let selected = selectable.get(app.settings_selected).copied();
    // Only this host: what other sites do they decide themselves.
    let mut rows = vec![Row::new(vec![
        Cell::from(Span::styled("This host", theme::header())),
        Cell::from(Span::styled(
            "every setting here changes this site only",
            theme::dim(),
        )),
    ])];
    let mut selected_row = 0;
    let me = draft.local.self_id;
    let own = draft.network.sites.iter().position(|s| Some(s.id) == me);
    for (i, row) in ROWS.iter().enumerate() {
        if selected == Some(Setting::Fixed(i)) {
            selected_row = rows.len();
        }
        let path = match (row.scope, own) {
            (Scope::OwnSite, Some(own)) => FieldPath::site_field(own, row.key),
            _ => FieldPath::local(row.key),
        };
        rows.push(
            Row::new(vec![
                Cell::from(format!("  {}", row.label)),
                Cell::from(value(draft, row.key)),
            ])
            .style(severity_style(draft.worst_at(&path))),
        );
    }
    rows.push(Row::new(vec![
        Cell::from(Span::styled("Role and rights", theme::header())),
        Cell::from(Span::styled(
            "read only here; Sites (2), e on a site changes them",
            theme::dim(),
        )),
    ]));
    for (label, value) in permissions(draft) {
        rows.push(Row::new(vec![
            Cell::from(Span::styled(format!("  {label}"), theme::dim())),
            Cell::from(Span::styled(value, theme::dim())),
        ]));
    }
    // What the kernel lacks and the way wanderlan takes instead; how the
    // BPF programs get at the frames, and where they hang.
    let kernel = app.status.as_ref().map_or(&[][..], |s| &s.kernel[..]);
    let access = app.status.as_ref().and_then(|s| s.bpf_access.as_ref());
    let attach = app.status.as_ref().and_then(|s| s.bpf_attach.as_ref());
    if !kernel.is_empty() || access.is_some() || attach.is_some() {
        rows.push(Row::new(vec![
            Cell::from(Span::styled("Kernel", theme::header())),
            Cell::from(Span::styled(
                "what it lacks, and the way taken instead; wanderlan kernel tells all",
                theme::dim(),
            )),
        ]));
        if let Some(access) = access {
            rows.push(Row::new(vec![
                Cell::from(Span::styled("  BPF access", theme::dim())),
                Cell::from(Span::styled(access.summary(), theme::dim())),
            ]));
            for program in &access.fallbacks {
                rows.push(Row::new(vec![
                    Cell::from(Span::styled("  with helpers", theme::dim())),
                    Cell::from(Span::styled(program.clone(), theme::warn())),
                ]));
            }
        }
        if let Some(attach) = attach {
            let way = if attach.tcx {
                "TCX links"
            } else {
                "filters of cls_bpf"
            };
            rows.push(Row::new(vec![
                Cell::from(Span::styled("  BPF attached", theme::dim())),
                Cell::from(Span::styled(
                    format!("on {way} ({})", attach.why),
                    theme::dim(),
                )),
            ]));
        }
        for note in kernel {
            let (what, how) = note.split_once(": ").unwrap_or(("", note));
            rows.push(Row::new(vec![
                Cell::from(Span::styled(format!("  {what}"), theme::dim())),
                Cell::from(Span::styled(how.to_string(), theme::warn())),
            ]));
        }
    }

    rows.push(Row::new(vec![
        Cell::from(Span::styled("Trunk per tunnel", theme::header())),
        Cell::from(Span::styled(
            "this host only; another trunk = own segment",
            theme::dim(),
        )),
    ]));
    for setting in &selectable {
        let Setting::TunnelTrunk(i) = *setting else {
            continue;
        };
        let Some(site) = draft.network.sites.get(i) else {
            continue;
        };
        if selected == Some(*setting) {
            selected_row = rows.len();
        }
        let path = FieldPath::local(&format!("tunnels.{}.trunk", site.id));
        rows.push(
            Row::new(vec![
                Cell::from(format!("  to {}", draft.network.label(site.id))),
                Cell::from(tunnel_trunk(draft, site.id)),
            ])
            .style(severity_style(draft.worst_at(&path))),
        );
    }
    let widths = [Constraint::Length(22), Constraint::Min(20)];
    let total = rows.len();
    let title = if total > usize::from(table.height.saturating_sub(2)) {
        " Settings (Enter: change, Up/Down: more) "
    } else {
        " Settings (Enter: change) "
    };
    list::show(
        frame,
        Table::new(rows, widths)
            .block(titled(title))
            .row_highlight_style(theme::selected()),
        table,
        &app.scrolls.settings,
        Some(selected_row),
        total,
        list::Chrome {
            bordered: true,
            header: false,
        },
    );
    let text = help_text(draft, selected);
    let mut lines: Vec<Line> = format::wrap(&text, usize::from(help.width.saturating_sub(2)))
        .into_iter()
        .map(|l| Line::raw(format!(" {l}")))
        .collect();
    lines.truncate(3);
    lines.extend([Line::styled(
        " Saved, a setting is applied at once; c keeps it, otherwise it is rolled back.",
        theme::dim(),
    )]);
    frame.render_widget(Paragraph::new(lines), help);
}
