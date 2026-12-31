//! View 8: the settings of this host only, each with an explanation
//! (every site sets its own). Enter opens the form with the focus on that setting; saved,
//! a setting is applied at once (c keeps it, like every change), not kept in the draft.

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Cell, Paragraph, Row, Table};
use wanderlan_core::config::settings as config_settings;
use wanderlan_core::config::{FieldPath, LaneKey};
use wanderlan_core::desired::bridge_for;
use wanderlan_core::identity::SiteId;
use wanderlan_core::policy;

use super::{list, not_configured, severity_style, titled};
use crate::tui::app::{App, View};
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
pub const ROWS: [SettingRow; 38] = [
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
        help: "The interfaces that carry the VLANs to the switch or hypervisor (ports of the bridge below; Enter lists those of this host). Several act like switch ports, the first is the main port. The one the tunnels run over is marked.",
    },
    SettingRow {
        key: "bridge",
        label: "Bridge",
        scope: Scope::Local,
        help: "The name of the bridge of the trunk and the tunnels: br0, or another where this host has a br0 of its own (at most 15 characters, not wl-*, not the name of a trunk port). A new name makes a new bridge: the trunk and the tunnels are off a bridge for a moment.",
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
        help: "Empty: clamp TCP on this site's tunnels to the MSS that fits the measured path MTU (on a path of 1500 bytes 1406 in the clear, 1346 through WireGuard; less over IPv6). A fixed value (536-1460) replaces the measurement, e.g. if probes are filtered.",
    },
    SettingRow {
        key: "rps_transport",
        label: "RPS transport",
        scope: Scope::Local,
        help: "RPS spreads incoming tunnel traffic across cores on a single-queue card. Auto (default) watches local traffic and CPU load and waits for a pause to switch. It sends no test traffic. On always spreads flows, off leaves the system setting alone. A single encrypted flow stays on one core.",
    },
    SettingRow {
        key: "rps_trunk",
        label: "RPS trunk",
        scope: Scope::Local,
        help: "RPS on the trunk ports. Auto (default) watches local receive and CPU load and waits for a pause to switch. On always spreads flows, off leaves the system setting alone. Compare with traffic between devices behind the trunks.",
    },
    SettingRow {
        key: "rps_tunnel",
        label: "RPS tunnel",
        scope: Scope::Local,
        help: "RPS on each tunnel interface spreads the flows inside a NAT or encrypted tunnel after unpacking. Auto (default) watches local receive and CPU load and waits for a pause to switch. On always spreads flows, off leaves the system setting alone. Only t starts a calibration with a peer.",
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
        help: "Where an IPv4 packet too large for the path to a peer is split (TCP is clamped; UDP, ESP of a VPN or a ping are not). outside: the tunnel packet is fragmented on the way and put together by the peer. inside: this box splits the packet itself (in the kernel, DF cleared), the destination puts it together; for paths that lose fragments (some NATs, firewalls, providers). auto: inside towards the peers where the probes find fragments lost, else outside; a network over IPv6 always inside (no router splits IPv6). A tunnel with several lanes never sends its packets in fragments on the path, whatever is set here: it splits inside, or between the boxes. IPv6 may only be split by its sender: inside, a sender of a packet too large is told the size (ICMPv6 Packet Too Big) and sends smaller. TCP needs none of it, it is clamped.",
    },
    SettingRow {
        key: "shape",
        label: "Shape",
        scope: Scope::Local,
        help: "The most this box sends into each of its tunnels, counted as IP packets on the path: the queue is then in this box, where a ping or a call passes the bulk, instead of a buffer on the way that overflows. Every tunnel without a shape of its own has it (overview, Enter on a peer, s). Encrypted tunnels: over all lanes and for everything in them, the lane relay too; TCP of the relay waits, nothing of it is lost. off: no limit. auto: learned in running traffic, just below the rate above which the path drops; no limit until it is known, kept across restarts. Or a rate like 90mbit. Plain tunnels (and encrypted ones where VLANs have a class, Priority) have a shaper instead (cake, which drops early and per flow); auto there is 90 % of what a speed test measured towards the peer (S on a peer in the overview; an optimization, t, measures it too where RPS is auto), none before. Tunnels on one upload: keep the sum of rates of your own below it.",
    },
    SettingRow {
        key: "breakout_fastpath",
        label: "Breakout fast path",
        scope: Scope::Local,
        help: "A fast path for the local breakouts (a flowtable of nftables, in software): once a connection of a device is established and the firewall of the box let it through, its packets skip connection tracking, routing and the firewall rules (several times faster per core) until it ends or has been idle for 30 s. on: where the kernel has flowtables (the breakout's status says whether). off: every packet the full way.",
    },
    SettingRow {
        key: "breakout_check_mode",
        label: "Breakout checks",
        scope: Scope::Local,
        help: "The mode of the breakout checks on this box. network: as each VLAN says it (Breakout, 4). strict: every check of this box holds the first packet of a new connection until the firewall at the server site has answered; what it refuses never leaves, and without an answer nothing leaves. A box can only be stricter than the network, never less. A VLAN whose check names no gateway (check_gateway), or with UPnP, then stays in the tunnel; its status says so.",
    },
    SettingRow {
        key: "breakout_check_outage",
        label: "Check outage",
        scope: Scope::Local,
        help: "With a strict breakout check: how long after its last test a target the firewall allowed still counts while the server is away, at most on this box, in seconds. 0: every new connection is refused as soon as the server counts as away. Empty: as the network says (check_outage of the VLAN). A box can only shorten it. It works only as long as the device still knows the address of its gateway, in the lab about 12 s after the outage began: nobody tells it that address while the server is away.",
    },
    SettingRow {
        key: "breakout_keep",
        label: "Breakout keep",
        scope: Scope::Local,
        help: "How long the connections of the local breakouts of this box outlive a stop of wanderlan, in seconds (0 to 60, default 60), so that a restart or an update does not end them. Until the next start nothing of them passes: what the far end sends meanwhile is dropped without a word, and it sends it again. After that time nothing of them is left on the box. 0: they end with the stop.",
    },
    SettingRow {
        key: "fast_stop",
        label: "Fast stop",
        scope: Scope::Local,
        help: "Whether the kernel hurries while wanderlan starts and makes its interfaces and programs, and while it stops and removes them. auto: /sys/kernel/rcu_expedited is 1 for that second, then as before (also after a crash); a stop with many VLANs takes about 1 s. It is a setting of the whole box: the kernel interrupts all CPUs more often meanwhile, for some microseconds each. off: wanderlan leaves it alone, for a box where that disturbs something; a stop then takes up to 4 s longer, and after a start new connections use all lanes up to 3 s later. With several networks off in one of them is enough.",
    },
    SettingRow {
        key: "spanning_tree",
        label: "Spanning tree",
        scope: Scope::Local,
        help: "The spanning tree messages of the switches: the tunnels pass them on, so the switches of all sites make one tree and block a second way between the sites. auto: a switch that names a worse root than one on another port waits until it heard the better one, at most 10 s. That happens after a restart of a box: a switch that missed the messages for some seconds takes itself for the root, and the switch at the other site would block its port for about 4 s, with the uplink of the box behind it. All else goes through at once. pass: every message goes through at once, as before 1.5.5.",
    },
    SettingRow {
        key: "tcp_congestion",
        label: "TCP congestion",
        scope: Scope::Local,
        help: "The congestion control of what this box itself sends over TCP (the TCP of a speed test, the sync, a service on the box), not of the devices behind it: the box only carries their frames, their TCP is their own, and what comes to the box its sender paces. bbr: in place of the kernel's own default (cubic), where the kernel has BBR. CUBIC cuts its window to 70 % at each loss and grows it back slowly; BBR sends at the rate it measured, so one connection fills a line whose provider drops early. A value someone chose on the box (also in a sysctl file) stays. system: the box's own; what wanderlan set goes back, as when it stops (with several networks, system in one of them is enough). A connection keeps what it started with, a container the default it was made with.",
    },
    SettingRow {
        key: "storm",
        label: "Storm limit",
        scope: Scope::Local,
        help: "The most broadcast and multicast frames per second of a VLAN that go into each tunnel; the rest is dropped (in the kernel, as they leave), so a loop or a device gone wrong at one site does not flood the others. off (the default), or e.g. 1000. While frames are dropped, the log warns once a minute and the tunnel's details count them. Unicast to an unknown address, which the bridge floods too, is not limited.",
    },
    SettingRow {
        key: "storm_vlans",
        label: "Storm VLANs",
        scope: Scope::Local,
        help: "VLANs with a limit of their own instead of the one above, e.g. 20=5000, 40=off (off: none for that VLAN). Empty: every VLAN has the limit above.",
    },
    SettingRow {
        key: "loop_guard",
        label: "Loop guard",
        scope: Scope::Local,
        help: "Addresses that keep moving between a tunnel and the trunk are a sign of a loop through another path. The guard then counts the broadcast and multicast frames that come in through the port for a second, and shuts it down from this many on; below it only warns, and counts again every few seconds while the addresses move. auto: 1000, in a VLAN with a storm limit half of the limit where that is less. off: it only warns. Or a number of your own, whatever the storm limit is.",
    },
    SettingRow {
        key: "loop_guard_return",
        label: "Loop guard return",
        scope: Scope::Local,
        help: "When a port the loop guard shut down comes up again on its own. auto: after a minute, after each further shutdown twice as long, up to an hour; a day without one starts at a minute again. never: only by hand (u on the peer, U for a trunk port) or with a confirmed change. Or a time like 5m (10s to 7days), always the same.",
    },
    SettingRow {
        key: "user_guard",
        label: "User guard",
        scope: Scope::Local,
        help: "Whether other users of this box are kept from the tunnels. on: only root sends to the inner addresses (240.0.0.0/4) and to the peers of plain tunnels, and only root binds a port of wanderlan; needs cgroup programs in the kernel, else the status says so. off: for a box where a program without root has to reach the inner addresses, such as a monitoring agent. The box has one guard: with several networks it goes once each of them has off.",
    },
    SettingRow {
        key: "pmtu_guard",
        label: "Path MTU guard",
        scope: Scope::Local,
        help: "Whether ICMP messages that a packet was too big are dropped where they would lower the path MTU of wanderlan's own packets below what this box measured. on: they are, so a forged one cannot slow the tunnels down; where one is dropped the paths are measured again. off: every such message counts, for a path whose MTU often changes. Messages about other traffic (IPsec, GRE, 6in4, TCP) are affected only where it goes to the address of a peer.",
    },
    SettingRow {
        key: "relay_share",
        label: "Relay share",
        scope: Scope::Local,
        help: "How many connections the lane relay of this box carries for one peer at once at most. auto: what the open files the box allows leave room for, shared alike among the peers, at least 64. Or a number (16 to 1000000) for each peer. The lower number of the two boxes counts. New connections beyond it go through the tunnel unsplit, on one lane.",
    },
    SettingRow {
        key: "relay_mac_check",
        label: "Relay MAC check",
        scope: Scope::Local,
        help: "Whether the lane relay opens a connection to a server at this site only where the server answers to the MAC of the device that asked. on: a device cannot connect with the address of another one of its VLAN. One that sends from another MAC than it is answered at (a router with VRRP or CARP, some bonded network cards) has a connection reset once, then its connections go past the relay for 24 hours, at the speed of one lane. off: every answer counts, and such a device keeps the speed of all lanes; only where every device of the VLANs is trusted.",
    },
    SettingRow {
        key: "relay_fresh_start",
        label: "Relay fresh start",
        scope: Scope::Local,
        help: "Whether the lane relay lets the congestion control of a connection begin anew where BBR holds one of its lanes at a low rate. auto: where a lane lost so many packets in the first 10 seconds that BBR takes the line for a limited one and holds the lane at 1 Mbit/s or less, it begins anew within about a second, instead of after 48 round trips. off: such a lane is left to the kernel, as before. For what this box sends; the other box has its own setting.",
    },
    SettingRow {
        key: "priority",
        label: "Priority",
        scope: Scope::Local,
        help: "The class of VLANs in the shaper of the tunnels (only with Shape), e.g. 20=voice, 30=video, 40=bulk: cake gets four tins, and every frame goes into that of its VLAN. voice: before all others, up to a quarter of the rate. video: before best effort, up to half. bulk: last, at least a sixteenth. Every other VLAN is best effort, whatever DSCP its devices set. Empty: one tin for all.",
    },
    SettingRow {
        key: "lanes",
        label: "Lanes",
        scope: Scope::Local,
        help: "WireGuard lanes for tunnels without their own setting. Use auto or a fixed number from 1 to 16. In a tunnel, default restores this choice.",
    },
    SettingRow {
        key: "lanes_min",
        label: LaneKey::Min.label(),
        scope: Scope::Local,
        help: "How few WireGuard lanes a tunnel of this box without a fixed number goes down to while it finds its own (auto): 2 to 16; 2 where nothing is set. Every tunnel without one of its own has it (overview, Enter on a peer, s). Each box goes by its own for what it sends.",
    },
    SettingRow {
        key: "lanes_max",
        label: LaneKey::Max.label(),
        scope: Scope::Local,
        help: "The most WireGuard lanes a tunnel of this box without a fixed number gets: 2 to 16; where nothing is set, as many as both boxes can. Of the two ends the smaller number holds, so this one also bounds what the other box sends. Every tunnel without one of its own has it (overview, Enter on a peer, s).",
    },
    SettingRow {
        key: "lanes_start",
        label: LaneKey::Start.label(),
        scope: Scope::Local,
        help: "How many WireGuard lanes auto starts with, before it measured anything: cores (the smaller usable count, up to 8), or 2 to 16. Within the least and the most.",
    },
    SettingRow {
        key: "lanes_cpu",
        label: LaneKey::Cpu.label(),
        scope: Scope::Local,
        help: "on: auto takes more WireGuard lanes than cores only while no core of the two boxes is full, and goes back to the cores where one is and the lanes above them bring nothing. off: it goes by the measured gain alone. A fixed number of lanes never looks at the cores.",
    },
    SettingRow {
        key: "lanes_retest",
        label: LaneKey::Retest.label(),
        scope: Scope::Local,
        help: "When auto tests another number of lanes again (a test runs in the traffic that is there, in turns of a few seconds). auto: 30 minutes after the last one, then twice as long each time up to 8 hours, and at once where the line became another one. A time like 30m: always after it. never: the first result stays until the line is another one.",
    },
    SettingRow {
        key: "lanes_gain",
        label: LaneKey::Gain.label(),
        scope: Scope::Local,
        help: "From which gain on auto keeps more lanes: 3% to 100%; 10% where nothing is set. Less than 3 % no test tells from how a line varies by itself; a small gain needs more and longer tests.",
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

/// The value of the row `key`: a setting of this site as `wanderlan
/// settings` shows it, or which site this host is and its trunk.
fn value(draft: &Draft, key: &str) -> String {
    if let Some(setting) = config_settings::Setting::from_key(key) {
        let me = draft
            .local
            .self_id
            .unwrap_or_else(|| SiteId::provisional(""));
        return config_settings::show(&draft.network, &draft.local, me, setting);
    }
    match key {
        "self" => draft
            .local
            .self_id
            .map_or_else(|| "-".into(), |id| draft.network.label(id)),
        "trunk" if draft.local.trunk.is_empty() => "-".into(),
        "trunk" => draft.local.trunk.join(", "),
        _ => String::new(),
    }
}

/// What a setting of this host changed from `old` to `new`, in words for
/// the banner ("Commit timeout 2m", "the trunk to lab").
pub fn changed(old: &Draft, new: &Draft) -> String {
    let mut out: Vec<String> = ROWS
        .iter()
        .filter(|r| value(old, r.key) != value(new, r.key))
        .map(|r| format!("{} {}", r.label, value(new, r.key)))
        .collect();
    for site in &new.network.sites {
        let name = new.network.label(site.id);
        if old.local.tunnel_trunks.get(&site.id) != new.local.tunnel_trunks.get(&site.id) {
            out.push(format!("the trunk to {name}"));
        }
        if old.local.pinned_nat(site.id) != new.local.pinned_nat(site.id) {
            let encrypted = new
                .local
                .self_id
                .is_some_and(|me| new.network.tunnel_encrypted(me, site.id));
            let how = match (new.local.pinned_nat(site.id), encrypted) {
                (true, false) => "through NAT",
                (true, true) => "nat (no effect while encrypted)",
                (false, _) => "auto",
            };
            out.push(format!("the tunnel to {name} {how}"));
        }
        if old.local.loss_budget(site.id) != new.local.loss_budget(site.id) {
            let budget = new.local.loss_budget(site.id).label();
            out.push(format!("the loss budget of the tunnel to {name} {budget}"));
        }
        if old.local.relay_queue(site.id) != new.local.relay_queue(site.id) {
            let queue = new.local.relay_queue(site.id).label();
            out.push(format!("the relay queue of the tunnel to {name} {queue}"));
        }
        if old.local.split_size(site.id) != new.local.split_size(site.id) {
            let size = new.local.split_size(site.id).label();
            out.push(format!("the split size of the tunnel to {name} {size}"));
        }
        if old.local.shapes.get(&site.id) != new.local.shapes.get(&site.id) {
            out.push(match new.local.shapes.get(&site.id) {
                Some(shape) => format!("the shape of the tunnel to {name} {shape}"),
                None => format!("the shape of the tunnel to {name} as the box"),
            });
        }
        if old.local.lanes.get(&site.id) != new.local.lanes.get(&site.id) {
            out.push(match new.local.lanes(site.id) {
                Some(n) => format!("the tunnel to {name} {n} lanes"),
                None => format!("the tunnel to {name} auto lanes"),
            });
        }
        let own = |d: &Draft| d.local.tunnel_lane_settings.get(&site.id).copied();
        if own(old) != own(new) {
            out.push(match own(new) {
                Some(set) => format!("the auto lanes of the tunnel to {name}: {}", set.summary()),
                None => format!("the auto lanes of the tunnel to {name} as the box"),
            });
        }
    }
    out.extend(box_interfaces_changed(old, new));
    match out.len() {
        0 => "a setting of this host".to_string(),
        1 | 2 => out.join(", "),
        n => format!("{} and {} more", out[0], n - 1),
    }
}

/// The addresses of this box in VLANs that changed, in words.
fn box_interfaces_changed(old: &Draft, new: &Draft) -> Vec<String> {
    let places: std::collections::BTreeSet<_> = old
        .local
        .box_interfaces()
        .chain(new.local.box_interfaces())
        .map(|(tunnel, vid, _)| (tunnel, vid))
        .collect();
    places
        .into_iter()
        .filter_map(|(tunnel, vid)| {
            let vlan = format::vlan_id(vid);
            match (
                old.local.box_interface(tunnel, vid),
                new.local.box_interface(tunnel, vid),
            ) {
                (None, Some(_)) => Some(format!("an address of this box in VLAN {vlan}")),
                (Some(_), None) => Some(format!("no address of this box in VLAN {vlan}")),
                (Some(a), Some(b)) if a != b => {
                    Some(format!("the address of this box in VLAN {vlan}"))
                }
                _ => None,
            }
        })
        .collect()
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
    /// How the tunnel to a site runs: `auto` or always through NAT (index
    /// in the network).
    TunnelMode(usize),
}

/// Every selectable setting: the fixed ones, then the trunk of every
/// tunnel, then the mode of every tunnel.
pub fn settings(draft: Option<&Draft>) -> Vec<Setting> {
    let mut out: Vec<Setting> = (0..ROWS.len()).map(Setting::Fixed).collect();
    if let Some(d) = draft {
        // Only the sites this site has a tunnel to.
        let me = d.local.self_id.unwrap_or_else(|| SiteId::provisional(""));
        let peers: Vec<SiteId> = wanderlan_core::topology::tunnels_for(&d.network, me)
            .iter()
            .map(|t| t.peer.id)
            .collect();
        let tunnels: Vec<usize> = d
            .network
            .sites
            .iter()
            .enumerate()
            .filter(|(_, s)| peers.contains(&s.id))
            .map(|(i, _)| i)
            .collect();
        out.extend(tunnels.iter().map(|i| Setting::TunnelTrunk(*i)));
        out.extend(tunnels.iter().map(|i| Setting::TunnelMode(*i)));
    }
    out
}

/// How the tunnel to `site` runs as set here, and (`auto`) how it runs now.
fn tunnel_mode(app: &App, draft: &Draft, site: SiteId) -> String {
    // Inside WireGuard it is one flow whatever the mode.
    let encrypted = draft
        .local
        .self_id
        .is_some_and(|me| draft.network.tunnel_encrypted(me, site));
    match (draft.local.pinned_nat(site), encrypted) {
        (true, false) => return "nat (set here): always through NAT, one flow".into(),
        (true, true) => return "nat (set here): no effect while encrypted".into(),
        (false, true) => return "auto (encrypted: one WireGuard flow)".into(),
        (false, false) => {}
    }
    match app.peer(&draft.network.label(site)) {
        Some(peer) if peer.tunnel == wanderlan_core::config::TunnelMode::Direct => {
            "auto (direct now)".into()
        }
        Some(_) => "auto (through NAT now)".into(),
        None => "auto".into(),
    }
}

/// The trunk of the tunnel to `site`, for display.
fn tunnel_trunk(draft: &Draft, site: SiteId) -> String {
    let default = draft.local.main_trunk().unwrap_or("-");
    match draft.local.tunnel_trunks.get(&site) {
        Some(ports) if *ports != draft.local.trunk => format!(
            "{} (own segment {})",
            ports.join(", "),
            bridge_for(
                ports.first().map_or("", String::as_str),
                default,
                draft.local.bridge()
            )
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
        Some(Setting::TunnelMode(i)) => {
            let Some(site) = draft.network.sites.get(i) else {
                return String::new();
            };
            let name = draft.network.label(site.id);
            let me = draft.local.self_id;
            let servers = site.uplink.is_none()
                && me
                    .and_then(|me| draft.network.site(me))
                    .is_some_and(|s| s.uplink.is_none());
            let both = if servers {
                format!(" Between servers it sets how this end sends: set it on {name} too.")
            } else {
                String::new()
            };
            let encrypted = if me.is_some_and(|me| draft.network.tunnel_encrypted(me, site.id)) {
                " While the tunnel is encrypted the mode has no effect: WireGuard carries it as one UDP flow from port to port either way."
            } else {
                ""
            };
            format!(
                "This box's tunnel to {name}: auto (direct where the other end is reached, else through NAT; direct is a flow per connection, spread over the cores) or nat (always through NAT, one flow from tunnel port to tunnel port); only on this box. Enter switches at once (c keeps it); compare with a speed test (S in {overview}) before and after.{both}{encrypted} The tunnel's other settings (relay queue, shape, loss budget, split size, lanes): {overview}, Enter on {name}, s.",
                overview = View::Overview.key()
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
    let selectable = settings(Some(draft));
    let selected = selectable.get(app.settings_selected).copied();
    // The explanation in full where it fits: the area grows with it (the
    // list keeps 8 rows); what is cut says so.
    let text_width = usize::from(area.width.saturating_sub(2));
    let mut wrapped = format::wrap(&help_text(draft, selected), text_width);
    let help_height = u16::try_from(wrapped.len() + 1)
        .unwrap_or(u16::MAX)
        .min(area.height.saturating_sub(8))
        .max(5);
    let room = usize::from(help_height - 1);
    if wrapped.len() > room {
        wrapped.truncate(room);
        if let Some(last) = wrapped.last_mut() {
            let more = "… ? shows all";
            let keep = text_width.saturating_sub(more.chars().count() + 1);
            *last = format!("{} {more}", last.chars().take(keep).collect::<String>());
        }
    }
    let [table, help] =
        Layout::vertical([Constraint::Min(8), Constraint::Length(help_height)]).areas(area);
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
        // What the box has: a kernel without BBR, a value chosen on the box
        // or a read-only /proc/sys keep it from the setting.
        if row.key == config_settings::Setting::TcpCongestion.key()
            && let Some(tcp) = app.status.as_ref().and_then(|s| s.tcp_congestion.as_ref())
        {
            rows.push(Row::new(vec![
                Cell::from(Span::styled("    now", theme::dim())),
                Cell::from(Span::styled(tcp.text(), theme::dim())),
            ]));
        }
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
    if selectable
        .iter()
        .any(|s| matches!(s, Setting::TunnelMode(_)))
    {
        rows.push(Row::new(vec![
            Cell::from(Span::styled("Mode per tunnel", theme::header())),
            Cell::from(Span::styled(
                "this host only; Enter: nat or auto, at once",
                theme::dim(),
            )),
        ]));
    }
    for setting in &selectable {
        let Setting::TunnelMode(i) = *setting else {
            continue;
        };
        let Some(site) = draft.network.sites.get(i) else {
            continue;
        };
        if selected == Some(*setting) {
            selected_row = rows.len();
        }
        let path = FieldPath::local(&format!("tunnels.{}.mode", site.id));
        rows.push(
            Row::new(vec![
                Cell::from(format!("  to {}", draft.network.label(site.id))),
                Cell::from(tunnel_mode(app, draft, site.id)),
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
    let mut lines: Vec<Line> = wrapped
        .into_iter()
        .map(|l| Line::raw(format!(" {l}")))
        .collect();
    lines.extend([Line::styled(
        " Saved, a setting is applied at once; c keeps it, otherwise it is rolled back.",
        theme::dim(),
    )]);
    frame.render_widget(Paragraph::new(lines), help);
}
