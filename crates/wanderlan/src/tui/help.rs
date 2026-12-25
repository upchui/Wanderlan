//! Key bindings: the help bar of each context and the full help screen.

use super::app::{App, Conn, Modal, ReviewState, View};
use super::form::FormKind;
use super::format;
use super::wizard::Step;

/// One key binding: key and what it does.
pub type Binding = (&'static str, &'static str);

/// A section of the help screen.
#[derive(Debug)]
pub struct Section {
    /// Heading.
    pub title: &'static str,
    /// Key bindings.
    pub keys: &'static [Binding],
    /// Explanation below the keys.
    pub text: &'static str,
}

/// Content of the help screen.
pub const SECTIONS: &[Section] = &[
    Section {
        title: "Everywhere",
        keys: &[
            ("1-9, Tab", "switch view (Shift-Tab: previous)"),
            ("a", "review the draft (diff); Enter or y there applies it"),
            ("x", "discard the draft"),
            ("c", "confirm a pending change"),
            ("r", "roll a pending change back now (asks first)"),
            ("?", "this help"),
            ("M", "the last messages of the status line"),
            (
                "F",
                "the firewall: what this box and every site must let in",
            ),
            ("B", "the networks of this box: switch to another"),
            ("q", "quit (asks if the draft has unapplied changes)"),
            ("Ctrl-C", "quit immediately"),
        ],
        text: "",
    },
    Section {
        title: "1 Overview",
        keys: &[
            ("Up/Down", "select a peer, below them a site of the network"),
            ("Enter", "details: traffic graph, round trips, counters"),
            ("o", "the selected site online or offline (to the review)"),
            ("u", "unblock the port of the peer (loop guard)"),
            ("U", "unblock a trunk port (loop guard)"),
            ("p", "measure the path MTU to all peers now"),
            ("t", "optimize the selected tunnel (RPS auto here or there)"),
            ("S", "speed test to the selected peer (TCP and the tunnel)"),
            ("P", "what limits the throughput of this box"),
            ("z", "the graphs: the last 2 min, 10 min or 1 h"),
        ],
        text: "Green: reachable and up. Yellow: degraded (port down or offline, \
               config differs, late replies). Red: unreachable or blocked by the loop guard. \
               The graphs show what came in above the line (green) and what went out \
               below it (magenta), each on its own scale; the daemon records the last hour, \
               LOAD compares the tunnels. RPS auto (Settings 8) follows local receive and CPU \
               load on transport, trunk and tunnel without sending test traffic. Press t to \
               measure RPS with the peer at full load (about 30 s per stage). A line above \
               the peers, \"tuning…\" in its row and the status line show it. The details \
               (Enter) show what was kept. \
               In the details, n pins the tunnel to NAT: nat (always through NAT, one flow \
               from tunnel port to tunnel port) instead of auto (direct where the other end \
               is reached, else through NAT), or back to auto; only on this box, applied at \
               once, c keeps it. s there opens the tunnel settings, all this box sets for \
               that tunnel in one window, applied at once too. The relay queue trades rate \
               against ping for what this box sends: auto (the default: a short queue on the \
               path, 10 ms unless the daemon's environment sets another, at a small cost in \
               rate), off (the lane relay sends uncapped, a ping beside a transfer waits) or \
               a value of your own in ms; set it at both ends for both ways; l switches it \
               without the window (auto, off, 10 ms). The shape is the most this box \
               sends into the tunnel: off, auto (learned: just below the rate above which \
               the path drops) or a rate of your own. The loss \
               budget is the share of retransmitted segments the tunnel may have (auto: 1 %; \
               0.1 % to 10 %; or off: only measured), which the pacer holds its TCP to; b \
               opens the window there. The split size is how large the packets are for what does \
               not fit the path whole (UDP, not TCP): auto (as large as arrives in order there, \
               measured), off (as large as the path takes) or a number of bytes. Beside them \
               the lanes, the mode and, for a server, the address this box reaches it at. \
               The rows Open ports show which ports the tunnel needs open, or forwarded \
               with the same numbers by a router in front, at the ends that listen (a \
               client needs none; all lanes arrive at the lane server's WireGuard port): ✓ \
               where the probes are answered or WireGuard shook hands, ✗ where not. \
               The rates count what the lane relay carries. The row Pacer shows what the pacer measures, the row \
               Steering what it does (its phase, the window, whether fq paces the tunnel, or \
               why it does not steer). Of an encrypted tunnel, the row Lanes shows its \
               WireGuard lanes (what both ends offer and agreed) and a table with a row per \
               lane, counted from 1 (its state, its traffic now, its way on the wire: every \
               lane reaches the lane server at its WireGuard port; its handshake, its bytes, \
               the subflows of the lane relay on it, its law); the row Lane relay whether a \
               device's TCP connection through it rides one MPTCP connection over all lanes \
               (on and ready, its splits and bytes; or why not).",
    },
    Section {
        title: "2 Sites",
        keys: &[
            ("Up/Down", "select a site"),
            ("/", "search (name, address, VLANs, role, changes)"),
            ("i", "invite a new site with its own rules (code + command)"),
            ("I", "open invitations: show, delete"),
            ("o", "take the site online / offline (in the draft)"),
            (
                "",
                "site added by hand: its box's identity, applied at once",
            ),
            ("n", "new site by hand"),
            ("Enter", "details: role, VLANs, tunnels, mappings, rights"),
            ("e", "edit the site; \"Changes\": who changes its tunnel"),
            (
                "i/n/e: Encryption",
                "its tunnel through WireGuard, or plain (in a LAN)",
            ),
            ("N", "new name: this site always, and its clients"),
            ("d, Del", "delete the site and its VLAN mappings"),
            ("m", "the VLANs of the network"),
            ("l", "trunk ports of this host"),
            ("u", "unblock the tunnel port to the site"),
        ],
        text: "Servers are connected with each other; a client has one tunnel, to its \
               server. Edit a site to limit it to some VLANs (like the allowed VLANs \
               of a switch port), to choose who may change it and what it is connected to. \
               \"Changes\" of a client says who changes its tunnel: its VLANs, mappings, \
               breakouts, port forwards and online state (a client allowed to may open \
               ports of its uplink to its VLANs). \"Tunnel from here\" (only for a site \
               this box has a tunnel to) sets this box's tunnel to it: auto (direct where \
               the other end is reached, else through NAT) or nat (always through NAT, one \
               flow); only on this box, into the draft like the rest. \"Address from here\" \
               (only for its server or another server) sets where this box reaches it, e.g. \
               the public address of a router in front of it that forwards its ports with \
               the same numbers; empty: its address in the network; only on this box too.",
    },
    Section {
        title: "3 VLANs",
        keys: &[
            ("v", "VLANs of the network (empty: all; e.g. native,10-50)"),
            ("n", "new mapping on a tunnel (source -> mapped or native)"),
            ("e, Enter", "edit the mapping"),
            ("d, Del", "delete the mapping"),
            ("f", "one tunnel after the other, then all again"),
            ("t", "tunnels: what each carries (Enter: limit it)"),
            (
                "w (tunnels)",
                "the tunnel through WireGuard or in the clear",
            ),
            (
                "W (tunnels)",
                "all tunnels this site may change (asks first)",
            ),
            ("b", "⌂ the addresses of this box itself in VLANs"),
            ("/", "search in the mappings or the tunnels"),
        ],
        text: "The mappings are grouped by tunnel (server → client): a mapping \
               gives a VLAN of the network another ID on the trunk of the client. \
               In the tunnel list (t): Enter limits what a tunnel carries, d lifts \
               the limit; below it says which VLANs this site passes on. DATA says \
               whether a tunnel runs through WireGuard (encrypted) or in the clear, \
               * where the draft differs; w switches it, W all this site may change. \
               WireGuard listens on the tunnel port + 1 (UDP, open it there): at the \
               server of a client, at both servers between servers. Where this site \
               has own VLANs (only on its trunk and towards its own clients), a line \
               above names them; wanderlan own-vlans changes them.",
    },
    Section {
        title: "Addresses of this box in VLANs (b in VLANs)",
        keys: &[
            ("n", "an address in another VLAN (DHCP or static)"),
            ("Enter, e", "its settings: services, MAC, address, routes"),
            ("d, Del", "remove it (asks first)"),
            ("g", "ask for the address again (DHCP, router)"),
        ],
        text: "With an address in a VLAN this box is reached there like a device of it, \
               also through the tunnels (ssh from another site), and reaches the VLAN \
               itself; without one it only carries the frames. Open are ssh and ping, \
               unless you choose other services. With a gateway any network routed to \
               the VLAN can reach them. Without one only the local subnet can. Use \
               Only from to limit access. Other networks selects destinations for new \
               connections from this box. The route to its uplink never changes, also \
               not with Default route on: the tunnels keep it. Nothing is forwarded \
               between such an address and the uplink. The derived MAC is computed from \
               the machine id and a serial number of the hardware: the DHCP server sees \
               the same one after a restart and a new installation of the package, and \
               another one when the disk moves to another board. A VLAN where this box \
               has an address is marked ⌂. It is a setting of this host only, applied at \
               once: c keeps it, else it goes back.",
    },
    Section {
        title: "4 Breakout",
        keys: &[
            ("Up/Down", "select a breakout"),
            ("n", "a VLAN of a client uses its own uplink"),
            (
                "e, Enter",
                "edit: uplink (empty: default route), exceptions",
            ),
            ("d, Del", "the VLAN goes through the tunnel again"),
            ("Enter on Uplink", "choose from the interfaces of this box"),
            (
                "UPnP (in the form)",
                "on: devices open ports to the internet themselves",
            ),
            (
                "NAT-PMP (form)",
                "on: a 2nd way to ask (it trusts the sender address)",
            ),
            (
                "Breakout check",
                "form: the server site's firewall decides on connections",
            ),
            (
                "Check mode (form)",
                "fast: no delay; strict: wait for its verdict",
            ),
            ("p", "the ports opened here (d closes one, D a device's)"),
            ("f", "one tunnel after the other, then all again"),
            ("/", "search (tunnel, VLAN, uplink, exceptions)"),
        ],
        text: "Public IPv4 and IPv6 destinations of the VLAN leave through the uplink of \
               that client (masqueraded) instead of the tunnel to its server; its devices \
               keep their gateway and DHCP. Private destinations and the exceptions still \
               go through the tunnel. Only clients break out: a server is where the \
               gateways are. Who changes the client's tunnel decides. With UPnP on, the \
               devices of the VLAN (game consoles, NAS, torrent clients) open ports on the \
               uplink themselves and are reached there from the internet, for at most 7 \
               days; p lists and closes them. NAT-PMP is a second way to ask, by UDP, off \
               unless you switch it on: one device can give another one's address. A breakout bypasses the firewall of \
               the server site; with the breakout check (column CHECK) the client sends a \
               test packet of the same device to the same destination through the tunnel \
               for each new connection. fast: the connection passes at once and is cut when \
               that firewall refuses it; while the server does not answer, all pass \
               untested. strict: its first packet waits in the client until the verdict, one \
               round through the tunnel; what the firewall refuses never leaves, and while \
               the server does not answer the breakout is CLOSED for new connections \
               (running ones go on, and what was let through before works for \"Server \
               away\" seconds). The verdict holds for new connections as long as \
               set (\"Verdict holds\"). firewall (TTL 1) is right only for pfSense/OPNsense; \
               for Linux firewalls use behind or destination. Switch the Block rules of the \
               firewall to Reject: then it answers what it refuses, and wanderlan sees a \
               refusal at once and unambiguously (Block drops silently, no answer counts \
               as \"No answer\" says, with strict always refused). Below the table: the \
               counters, why the check pauses or is closed, the connections it cut lately.",
    },
    Section {
        title: "5 NAT",
        keys: &[
            ("Up/Down", "select a port forward"),
            ("n", "forward a port of a client to a device"),
            ("e, Enter", "edit: protocol, ports, device, senders"),
            ("Space", "switch it off and on again (kept)"),
            ("d, Del", "remove it"),
            ("Enter on Uplink", "choose from the interfaces of this box"),
            (
                "NAT reflection",
                "on: the VLAN reaches it by the public address too",
            ),
            ("f", "one tunnel after the other, then all again"),
            ("/", "search (tunnel, VLAN, name, ports, device)"),
        ],
        text: "Port forwards, as a router at home has them: a port (or a range) of the \
               uplink of a client leads to a device of one of its VLANs, at its trunk; \
               with or without a local breakout. Only clients forward ports: a server has \
               the gateways. Without a breakout the device sees the box (192.0.0.8) as the \
               sender; with one the real sender. IPv6 needs a breakout of the VLAN. Behind \
               a router of its own (a private address on the uplink) forward the port there \
               too. Who changes the client's tunnel decides. The ports devices opened by \
               UPnP are under Breakout, p.",
    },
    Section {
        title: "6 MAC table",
        keys: &[
            (
                "/",
                "search (all words must match; Enter keeps, Esc clears)",
            ),
            ("g", "group by VLAN or by site"),
            ("s", "sort the groups by MAC, IP, name, vendor, port, age"),
            ("o", "reverse the order"),
            ("Up/Down, PgUp/PgDn", "scroll"),
        ],
        text: "Each device with the IP addresses it sent from (ARP, neighbour discovery), \
               the name of its DHCP request and the vendor of its card (with the package \
               ieee-data); below, the details of the selected one. The search finds a MAC \
               (also as 5254.0012.3456 or 52-54-00-12-34-56), a part of an IP address, a \
               name, vendor, port or site; a word vlan:20 shows VLAN 20 only.",
    },
    Section {
        title: "7 Log",
        keys: &[
            ("l", "level filter: all, warn and error, error"),
            ("p", "peer filter: all, then each peer"),
            ("/", "search the messages"),
            ("t", "local time / UTC"),
            ("Up/Down, PgUp/PgDn", "scroll"),
            ("End / Home", "follow new events / oldest event"),
            ("h", "the changes of the network instead (and back)"),
            (
                "Changes: Enter",
                "what the chosen revision changed (a diff)",
            ),
        ],
        text: "The changes are the revisions of the network this site kept (the last \
               100): when each was confirmed here, how it came (made here and by which \
               user, via a peer, a join, the files), which sites signed it and how many \
               lines it changed. `wanderlan revert` takes one back.",
    },
    Section {
        title: "8 Settings",
        keys: &[
            ("Up/Down", "choose a setting"),
            ("Enter", "change it"),
            (
                "Enter on a mode",
                "nat or auto for that tunnel, at once (c keeps it)",
            ),
            ("?", "the explanation of the chosen setting in full"),
        ],
        text: "The settings of this host only, each with an explanation: every site sets \
               its own. Trunk and the trunk per tunnel open a list of the interfaces of this host; \
               the mode per tunnel switches between auto and always through NAT. \
               Saved, a setting is applied at once, not kept in the draft: c keeps it, otherwise \
               it is rolled back after the commit timeout. The other sites follow new ports at once.",
    },
    Section {
        title: "9 Setup",
        keys: &[
            ("Enter", "next step"),
            ("Esc", "previous step; leave on the first"),
            ("i", "on a configured site: invite a new site"),
            ("I", "on a configured site: the open invitations"),
            ("R", "on a configured site: reset it (removes everything)"),
        ],
        text: "Unconfigured: start a new network, or join one with an invitation \
               (address of the inviting site and the code).",
    },
    Section {
        title: "Forms",
        keys: &[
            ("Tab, Up/Down", "next / previous field"),
            ("Left/Right, Space", "change a choice"),
            ("Enter", "save into the draft"),
            ("Esc", "cancel"),
        ],
        text: "Problems are marked at the field as you type.",
    },
    Section {
        title: "Trunk ports",
        keys: &[
            (
                "Space",
                "choose an interface or take it out; several are fine",
            ),
            ("m", "main port (number 1, never shut by the loop guard)"),
            ("other", "last row: a name not there yet, Enter adds it"),
            ("Enter", "apply the choice at once (c keeps it)"),
        ],
        text: "Grey interfaces cannot be a trunk port, the note says why: they are in \
               a bridge of someone else. A port of another segment moves here when chosen \
               (that segment keeps the rest; below the list it says what changes). A yellow note names the \
               tunnels that run over an interface: it can be chosen, but bridged it no \
               longer carries this host's own traffic. If the tunnels drop, do not confirm. \
               For a tunnel, nothing chosen means the default trunk.",
    },
    Section {
        title: "Windows",
        keys: &[
            ("Esc", "close the window (a form with input asks first)"),
            ("c, r", "confirm / roll back also in windows without text"),
            ("n, d", "open invitations: new, delete"),
            ("q", "also closes the peer, site and VLAN windows"),
            ("Up/Down", "site details: the previous / next site"),
        ],
        text: "",
    },
    Section {
        title: "Peer details and VLANs",
        keys: &[
            ("Up/Down", "a VLAN of the tunnel (those with traffic first)"),
            ("Enter", "that VLAN live: every port, its MACs, a graph"),
            ("Left/Right", "the previous / next peer"),
            ("PgUp/PgDn", "scroll the facts about the peer"),
            ("VLAN: Up/Down", "the previous / next VLAN of this site"),
            ("z", "the graphs: the last 2 min, 10 min or 1 h"),
            ("VLAN: PgUp/PgDn", "scroll its ports (also the mouse wheel)"),
            ("VLAN: m", "the MAC table of this VLAN"),
            ("VLAN: b", "the address of this box in this VLAN"),
            ("VLAN: Esc", "back to the peer"),
        ],
        text: "IN is what the bridge receives from a port (the peer or the trunk), \
               OUT what it sends there. The bridge counts per VLAN and port; after \
               the update it is built anew once for that (a short interruption).",
    },
    Section {
        title: "How changes work",
        keys: &[],
        text: "Edits go into a draft, a copy of the running configuration. `a` shows \
               the diff and applies it. The daemon then waits for confirmation (c) \
               for commit_timeout and rolls the change back otherwise, so a change \
               that cuts you off undoes itself. Changes received from other sites \
               show the same countdown.",
    },
];

/// Width the help text is wrapped to.
pub const TEXT_WIDTH: usize = 74;

/// One line of the help screen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HelpLine {
    /// Section heading.
    Title(&'static str),
    /// A key binding.
    Key(&'static str, &'static str),
    /// Explanation.
    Text(String),
    /// Empty line.
    Blank,
}

/// Heading of the explanations of the settings at the end of the help.
const SETTINGS_TITLE: &str = "Every setting of this host (Settings)";

/// The help screen as lines: the sections, then every setting of this
/// host with its explanation in full (`?` in the settings opens it there).
pub fn lines() -> Vec<HelpLine> {
    let mut out = Vec::new();
    for section in SECTIONS {
        out.push(HelpLine::Title(section.title));
        out.extend(section.keys.iter().map(|(k, w)| HelpLine::Key(k, w)));
        if !section.text.is_empty() {
            out.extend(
                format::wrap(section.text, TEXT_WIDTH)
                    .into_iter()
                    .map(HelpLine::Text),
            );
        }
        out.push(HelpLine::Blank);
    }
    out.push(HelpLine::Title(SETTINGS_TITLE));
    for row in &super::ui::settings::ROWS {
        out.push(HelpLine::Key(row.label, ""));
        out.extend(
            format::wrap(row.help, TEXT_WIDTH)
                .into_iter()
                .map(HelpLine::Text),
        );
    }
    out
}

/// The line of the help screen that explains the setting `label` (see
/// [`lines`]); the start of the help if there is none.
pub fn setting_line(label: &str) -> u16 {
    let lines = lines();
    let block = lines
        .iter()
        .position(|l| *l == HelpLine::Title(SETTINGS_TITLE))
        .unwrap_or_default();
    lines
        .iter()
        .skip(block)
        .position(|l| matches!(l, HelpLine::Key(k, "") if *k == label))
        .and_then(|i| u16::try_from(block + i).ok())
        .unwrap_or(0)
}

/// The line of the help screen where the section of `view` starts (the
/// help opens there).
pub fn section_line(view: View) -> u16 {
    let number = format!("{} ", view.key());
    lines()
        .iter()
        .position(|l| matches!(l, HelpLine::Title(t) if t.starts_with(&number)))
        .and_then(|i| u16::try_from(i).ok())
        .unwrap_or(0)
}

/// Largest useful scroll offset of the help screen.
pub fn max_scroll() -> u16 {
    u16::try_from(lines().len().saturating_sub(1)).unwrap_or(u16::MAX)
}

/// How much a key of the help bar matters: lower is shown first when the
/// bar is too narrow for all keys. Help, quit and close always fit; the
/// draft keys and the search come right after the most important key of
/// the view; moving the cursor (which every list does) comes last.
pub fn priority(index: usize, (key, what): &Binding) -> usize {
    match (*key, *what) {
        ("?" | "q" | "Esc" | "Ctrl-C", _) => 0,
        _ if index == 0 => 2,
        ("a" | "x" | "/", _) => 3,
        ("Up/Down", "choose") | ("PgUp/PgDn" | "Home", _) => 1000 + index,
        _ => 2 * index + 2,
    }
}

/// The width of a key of the help bar: ` key ` and `what `.
pub fn bar_width((key, what): &Binding) -> usize {
    key.chars().count() + what.chars().count() + 3
}

/// Keys shown in the help bar for the current context, most important
/// first (see [`priority`]).
pub fn bar(app: &App) -> Vec<Binding> {
    if let Some(modal) = &app.modal {
        return match modal {
            Modal::Help { .. } => vec![("Up/Down", "scroll"), ("Esc", "close")],
            Modal::Ask(ask) if ask.action.enter_means_yes() => {
                vec![("y/Enter", "yes"), ("n/Esc", "no")]
            }
            Modal::Ask(_) => vec![("y", "yes"), ("n/Enter/Esc", "no")],
            Modal::Messages { .. }
            | Modal::Firewall { .. }
            | Modal::Measurement { .. }
            | Modal::Change { .. } => {
                vec![("Up/Down", "scroll"), ("Esc", "close")]
            }
            Modal::Uplinks(_) => vec![("Up/Down", "choose"), ("Enter", "take it"), ("Esc", "back")],
            Modal::Networks { .. } => {
                vec![("Up/Down", "choose"), ("Enter", "switch"), ("Esc", "close")]
            }
            Modal::Invites { .. } => vec![
                ("Up/Down", "choose"),
                ("n", "new"),
                ("d", "delete"),
                ("Esc", "close"),
            ],
            Modal::BoxInterfaces { .. } => vec![
                ("n", "new"),
                ("Enter", "edit"),
                ("d", "remove"),
                ("g", "ask again"),
                ("Up/Down", "choose"),
                ("Esc", "close"),
            ],
            Modal::UpnpPorts { .. } => vec![
                ("Up/Down", "choose"),
                ("d", "close port"),
                ("D", "all of device"),
                ("e", "UPnP settings"),
                ("Esc", "close"),
            ],
            Modal::Peer { .. } => vec![
                ("s", "tunnel settings"),
                ("Up/Down", "VLAN"),
                ("Enter", "open VLAN"),
                ("Left/Right", "other peer"),
                ("t", "optimize"),
                ("n", "NAT/auto"),
                ("b", "loss budget"),
                ("z", "range"),
                ("l", "relay queue"),
                ("Esc", "close"),
            ],
            Modal::Vlan { back, .. } => vec![
                ("Up/Down", "other VLAN"),
                ("m", "its MACs"),
                ("b", "this box"),
                ("z", "range"),
                ("Esc", if back.is_some() { "back" } else { "close" }),
            ],
            Modal::Site { .. } => vec![
                ("Up/Down", "next site"),
                ("e", "edit"),
                ("N", "rename"),
                ("Esc", "close"),
            ],
            Modal::Ports(_) => vec![
                ("Space", "choose"),
                ("m", "main port"),
                ("Enter", "apply"),
                ("Esc", "cancel"),
            ],
            // The settings of this host are applied when saved.
            Modal::Form(f)
                if matches!(
                    f.kind,
                    FormKind::Local
                        | FormKind::OwnPorts(_)
                        | FormKind::Tunnel(_)
                        | FormKind::BoxInterface(_)
                ) =>
            {
                vec![
                    ("Tab", "next field"),
                    ("Left/Right", "choose"),
                    ("Enter", "apply"),
                    ("Esc", "cancel"),
                ]
            }
            Modal::Form(f) if f.kind == FormKind::Invite => vec![
                ("Tab", "next field"),
                ("Left/Right", "choose"),
                ("Enter", "create invitation"),
                ("Esc", "cancel"),
            ],
            Modal::Form(_) => vec![
                ("Tab", "next field"),
                ("Left/Right", "choose"),
                ("Enter", "save to draft"),
                ("Esc", "cancel"),
            ],
            Modal::Review(review) => match &review.state {
                ReviewState::Applying => vec![("Up/Down", "scroll")],
                ReviewState::Applied(_) => {
                    vec![("c", "confirm"), ("r", "roll back"), ("Esc", "close")]
                }
                ReviewState::Ready | ReviewState::Failed(_) if review.is_valid() => {
                    vec![("Enter", "apply"), ("Up/Down", "scroll"), ("Esc", "back")]
                }
                ReviewState::Ready | ReviewState::Failed(_) => {
                    vec![("Up/Down", "scroll"), ("Esc", "back to the draft")]
                }
            },
        };
    }
    if app.typing() {
        return vec![("Enter", "keep filter"), ("Esc", "clear filter")];
    }
    let common: [Binding; 2] = [("?", "help"), ("q", "quit")];
    let mut keys: Vec<Binding> = if !matches!(app.conn, Conn::Connected) {
        // Every view shows the same "not reachable" box.
        Vec::new()
    } else {
        match app.view {
            View::Overview => {
                // What the selected row offers: a peer, or a site of the
                // network list.
                let mut keys = vec![("Enter", "details")];
                match app.selected_peer() {
                    Some(peer) => {
                        if peer.port_state == wanderlan_core::api::PortState::Blocked {
                            keys.push(("u", "unblock"));
                        }
                        keys.extend([("t", "optimize"), ("S", "speed test")]);
                    }
                    None => keys.push(("o", "on/offline")),
                }
                if app.blocked_trunk_port().is_some() {
                    keys.push(("U", "unblock trunk"));
                }
                keys.extend([
                    ("p", "probe MTU"),
                    ("P", "perf"),
                    ("Up/Down", "choose"),
                    ("z", "range"),
                ]);
                keys
            }
            View::Sites => vec![
                ("Enter", "details"),
                ("e", "edit"),
                ("i", "invite"),
                ("o", "on/off"),
                ("N", "rename"),
                ("n", "new"),
                ("d", "delete"),
                ("I", "invites"),
                ("m", "network VLANs"),
                ("l", "trunk ports"),
                ("/", "search"),
            ],
            View::Settings => {
                use super::ui::settings::{Setting, settings};
                let mode = matches!(
                    settings(app.draft.as_ref()).get(app.settings_selected),
                    Some(Setting::TunnelMode(_))
                );
                vec![
                    ("Enter", if mode { "nat/auto" } else { "change" }),
                    ("Up/Down", "choose"),
                ]
            }
            View::Breakout => vec![
                ("n", "new"),
                ("Enter", "edit"),
                ("d", "remove"),
                ("p", "ports"),
                ("f", "tunnel"),
                ("/", "search"),
                ("Up/Down", "choose"),
            ],
            View::Nat => vec![
                ("n", "new"),
                ("Enter", "edit"),
                ("Space", "on/off"),
                ("d", "remove"),
                ("f", "tunnel"),
                ("/", "search"),
                ("Up/Down", "choose"),
            ],
            View::Vlans if app.vlans_tunnels => vec![
                ("t", "mappings"),
                ("Enter", "limit"),
                ("d", "no limit"),
                ("w", "encrypt"),
                ("b", "this box"),
                ("v", "VLANs"),
                ("/", "search"),
            ],
            View::Vlans => vec![
                ("t", "tunnels"),
                ("n", "new"),
                ("Enter", "edit"),
                ("d", "delete"),
                ("f", "tunnel"),
                ("b", "this box"),
                ("v", "VLANs"),
                ("/", "search"),
            ],
            View::Macs => vec![
                ("/", "search"),
                ("g", "group"),
                ("s", "sort"),
                ("o", "order"),
                ("PgUp/PgDn", "page"),
            ],
            View::Log if app.log.show_changes => vec![
                ("Enter", "diff"),
                ("h", "events"),
                ("t", "UTC/local"),
                ("Up/Down", "choose"),
            ],
            View::Log => vec![
                ("h", "changes"),
                ("l", "level"),
                ("p", "peer"),
                ("t", "UTC/local"),
                ("End", "follow"),
                ("/", "search"),
                ("PgUp/PgDn", "page"),
                ("Home", "oldest"),
            ],
            View::Setup if app.wizard.captures_text(&app.interfaces) => {
                // Letters and digits go into the field: only special keys.
                let mut keys = vec![("Enter", "next"), ("Esc", "back")];
                if app.wizard.step == Step::Trunk {
                    keys.insert(0, ("Up/Down", "choose"));
                }
                keys.push(("Ctrl-C", "quit"));
                return keys;
            }
            View::Setup
                if app.status.as_ref().is_some_and(|s| s.site.is_some())
                    && app.wizard.step == Step::Welcome =>
            {
                vec![("i", "invite a site"), ("R", "reset this site")]
            }
            View::Setup => match app.wizard.step {
                Step::Welcome => vec![
                    ("Up/Down", "choose"),
                    ("Enter", "start"),
                    ("Esc", "leave setup"),
                ],
                Step::Summary => vec![("Enter", "apply / join"), ("Esc", "back")],
                Step::Applied => vec![("c", "confirm"), ("r", "roll back")],
                Step::Joining => vec![("1-9", "views")],
                _ => vec![("Up/Down", "choose"), ("Enter", "next"), ("Esc", "back")],
            },
        }
    };
    if app.view != View::Setup && matches!(app.conn, Conn::Connected) {
        if app.draft_dirty() {
            keys.push(("a", "apply"));
            keys.push(("x", "discard"));
        } else {
            keys.push(("1-9", "views"));
        }
    }
    keys.dedup();
    keys.extend(common);
    keys
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn help_fits_and_scrolls() {
        assert!(lines().len() > 20);
        assert!(max_scroll() > 0);
        for s in SECTIONS {
            for (key, what) in s.keys {
                assert!(key.len() <= 20, "{key}");
                assert!(what.len() <= 56, "{what}");
            }
        }
    }
}
