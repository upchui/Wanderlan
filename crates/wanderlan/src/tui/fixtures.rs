//! Test data: site `hq` in a network of six sites, with peers in
//! different states.

use wanderlan_core::api::{
    BlockedRetry, ConfigTexts, CongestionStatus, Event, History, Interface, Level, MacEntry,
    PacerStatus, PeerHistory, PeerStatus, PortState, RttPoint, SiteState, SiteSummary, Status,
    TrafficPoint, VlanPortTraffic, VlanTraffic,
};
use wanderlan_core::config::{Local, fingerprint, parse_network, render_local, render_network};
use wanderlan_core::identity::SiteId;

/// `network.toml` of the fixture network (revision 7).
pub const NETWORK: &str = r#"
[network]
revision = 7
vlans = "10-50"
mtu_probe_interval = "5m"
commit_timeout = "60s"

[[site]]
name = "hq"
address = "10.8.0.1"

[[site]]
name = "office"
address = "10.8.0.2"

[[site]]
name = "lab"
address = "10.8.0.11"
vlans = "20,30"

[[site]]
name = "home"
address = "10.8.0.12"

[[site]]
name = "cabin"
address = "10.8.0.15"

[[site]]
name = "shop"
address = "10.8.0.16"
online = false
uplink = "hq"
changes = "server"

[[map]]
site = "shop"
local = "native"
shared = 20

[[map]]
site = "shop"
local = 130
shared = 30
"#;

/// The identity of a site of the fixture network: they have none of their
/// own (a network of an older version), so their provisional one.
pub fn id(name: &str) -> SiteId {
    SiteId::provisional(name)
}

/// The running configuration as the daemon sends it (canonical form).
pub fn config_texts() -> ConfigTexts {
    let network = parse_network(NETWORK).unwrap().network.unwrap();
    let local = Local {
        self_id: Some(id("hq")),
        trunk: vec!["ens19".into()],
        ..Default::default()
    };
    ConfigTexts {
        configured: true,
        network: render_network(&network),
        local: render_local(&local, Some(&network)),
        revision: 7,
        fingerprint: fingerprint(&network),
    }
}

/// The answer of `get_config` on a site without configuration.
/// The draft of [`config_texts`].
pub fn draft() -> super::draft::Draft {
    let running = super::draft::Running::parse(&config_texts()).unwrap();
    super::draft::Draft::from_running(&running).unwrap()
}

pub fn unconfigured_texts() -> ConfigTexts {
    ConfigTexts {
        configured: false,
        network: String::new(),
        local: "# wanderlan site-local configuration.\n".into(),
        revision: 0,
        fingerprint: String::new(),
    }
}

fn peer(name: &str, address: &str) -> PeerStatus {
    PeerStatus {
        name: name.into(),
        address: address.into(),
        network_address: None,
        port: format!("vx-{name}"),
        port_state: PortState::Up,
        vlans: "10-50".into(),
        trunk: "ens19".into(),
        reachable: true,
        last_reply_secs: Some(1),
        rtt_ms: Some(12.4),
        rtt_stats: Some(wanderlan_core::api::RttStats {
            min_ms: 11.2,
            avg_ms: 12.6,
            max_ms: 15.9,
            jitter_ms: 0.7,
            loss_percent: 0.0,
            samples: 60,
        }),
        traffic: wanderlan_core::api::Traffic {
            rx_bytes: 1_234_567_890,
            tx_bytes: 345_678_901,
            rx_packets: 1_000_000,
            tx_packets: 400_000,
            ..wanderlan_core::api::Traffic::default()
        },
        pmtu: Some(1420),
        mss: Some(1326),
        fragments_lost: Some(false),
        in_order: None,
        order: None,
        split_size: None,
        split_above: None,
        split_between: false,
        bundled: false,
        split_error: None,
        split_frames: None,
        ptb_sent: None,
        detoured: None,
        macs: 0,
        rx_bps: 0,
        tx_bps: 0,
        revision: Some(7),
        in_sync: Some(true),
        refused: None,
        sync_error: None,
        identity: Some(format!("{}Ab3dE", &name[..name.len().min(3)])),
        offered_identity: None,
        identity_state: Some(wanderlan_core::api::IdentityState::Confirmed),
        version: Some("0.1.0".into()),
        down_reason: None,
        tunnel: wanderlan_core::config::TunnelMode::Direct,
        tuning: None,
        shaper: None,
        pacer: Some(PacerStatus {
            budget_percent: Some(0.5),
            lag_ms: Some(0.4),
            reconcile_ms: Some(1.1),
            ..PacerStatus::default()
        }),
        encrypted: false,
        wireguard: None,
        storm_drops: Vec::new(),
        relay: None,
        tunnel_reason: "direct: the servers reach each other".into(),
        tunnel_setting: wanderlan_core::config::TunnelPin::Auto,
        vni: Some(0x12_3456),
        endpoint: None,
        endpoint_age_secs: None,
    }
}

/// What the pacer measured in the tunnel to office (its traffic in the
/// screenshots: about 500 kbit/s out, now and then a transfer), and what
/// its law does: it cruises below the edge a probe found, paced by fq.
fn pacer_measuring() -> PacerStatus {
    PacerStatus {
        steering: Some(true),
        paced: Some(true),
        phase: Some("cruise".into()),
        window_bytes: Some(61_800),
        edge_bytes: Some(66_400),
        competition: Some(false),
        rate_bps: Some(498_000),
        bandwidth_bps: Some(5_180_000),
        rtt_min_ms: Some(11.3),
        rtt_ms: Some(12.6),
        in_flight_bytes: Some(812),
        connections: Some(3),
        own_connections: Some(1),
        retrans_percent_60s: Some(0.039),
        retrans_percent_total: Some(0.021),
        budget_percent: Some(0.5),
        retrans_segs_60s: Some(2),
        late_segs_60s: Some(2),
        dsack_segs_60s: Some(1),
        sent_segs_60s: Some(2_580),
        not_tcp_percent_60s: Some(4.2),
        class: Some("cubic".into()),
        lag_ms: Some(0.4),
        reconcile_ms: Some(1.1),
        note: None,
        ..PacerStatus::default()
    }
}

/// The pacer of a tunnel that is down.
fn pacer_down() -> Option<PacerStatus> {
    Some(PacerStatus {
        note: Some("the tunnel is down".into()),
        budget_percent: Some(0.5),
        ..PacerStatus::default()
    })
}

pub fn summary(name: &str, address: &str, vlans: &str) -> SiteSummary {
    SiteSummary {
        name: name.into(),
        address: address.into(),
        second_address: None,
        vlans: vlans.into(),
        online: true,
        is_self: name == "hq",
        direct: name != "hq",
        uplink: (name == "shop").then(|| "hq".to_string()),
        via: None,
        id: Some(format!("{}Ab3dE", &name[..name.len().min(3)])),
    }
}

/// Status of `hq`: office and home fine, lab blocked by the loop guard,
/// cabin on an older configuration, shop unreachable.
pub fn status() -> Status {
    Status {
        version: "0.1.0".into(),
        state: SiteState::Running,
        site: Some("hq".into()),
        address: Some("10.8.0.1".into()),
        second_address: None,
        online: true,
        trunk: Some("ens19".into()),
        bridge: "br0".into(),
        vlans: Some("10-50".into()),
        revision: 7,
        fingerprint: "3f2a9c1b04de5566778899aabbccddeeff0011223344556677".into(),
        local_fingerprint: String::new(),
        pending: None,
        last_error: None,
        sync_problem: None,
        address_problem: None,
        trunk_ports: Vec::new(),
        missing_ports: Vec::new(),
        site_id: Some("hEiM1x2y3z4w5v6u7t8s9r0qPoNmLkJiHgFeDcBa0Q8=".into()),
        breakout: Vec::new(),
        client_breakouts: Vec::new(),
        client_reports_awaited: false,
        box_interfaces: Vec::new(),
        forwards: Vec::new(),
        uplinks: Vec::new(),
        network: "default".into(),
        tag: 'x',
        networks: vec!["default".into()],
        conflicts: Vec::new(),
        collisions: Vec::new(),
        shared_switch: Vec::new(),
        kernel: Vec::new(),
        bpf_access: None,
        bpf_attach: None,
        bpf_programs: Vec::new(),
        signatures: None,
        file_problems: Vec::new(),
        tcp_congestion: Some(CongestionStatus {
            value: "bbr".into(),
            note: "set by wanderlan; was cubic, back when it stops".into(),
        }),
        guard_problem: None,
        firewall_problem: None,
        peers: vec![
            PeerStatus {
                macs: 12,
                rx_bps: 1_234_000,
                tx_bps: 345_600,
                pacer: Some(pacer_measuring()),
                ..peer("office", "10.8.0.2")
            },
            PeerStatus {
                port_state: PortState::Blocked,
                last_reply_secs: Some(2),
                rtt_ms: Some(3.1),
                vlans: "20,30".into(),
                pacer: pacer_down(),
                ..peer("lab", "10.8.0.11")
            },
            PeerStatus {
                rtt_ms: Some(8.7),
                macs: 4,
                rx_bps: 96_000,
                tx_bps: 31_000,
                ..peer("home", "10.8.0.12")
            },
            PeerStatus {
                last_reply_secs: Some(3),
                rtt_ms: Some(25.0),
                pmtu: Some(1392),
                mss: Some(1298),
                macs: 3,
                rx_bps: 52_000,
                tx_bps: 18_000,
                revision: Some(6),
                in_sync: Some(false),
                ..peer("cabin", "10.8.0.15")
            },
            PeerStatus {
                port_state: PortState::Down,
                reachable: false,
                last_reply_secs: Some(340),
                rtt_ms: None,
                pmtu: None,
                mss: None,
                revision: None,
                in_sync: None,
                pacer: pacer_down(),
                ..peer("shop", "10.8.0.16")
            },
        ],
        sites: vec![
            summary("hq", "10.8.0.1", "10-50"),
            summary("office", "10.8.0.2", "10-50"),
            summary("lab", "10.8.0.11", "20,30"),
            summary("home", "10.8.0.12", "10-50"),
            summary("cabin", "10.8.0.15", "10-50"),
            summary("shop", "10.8.0.16", "10-50"),
        ],
        blocked: vec!["vx-lab".into()],
        blocked_retry: vec![BlockedRetry {
            port: "vx-lab".into(),
            seconds: 230,
            count: 3,
        }],
        suspect_macs: Vec::new(),
        mac_table_total: None,
        invites: 1,
        trunks: Vec::new(),
    }
}

/// Status of a site that still waits for the setup wizard.
pub fn unconfigured_status() -> Status {
    Status {
        version: "0.1.0".into(),
        state: SiteState::Unconfigured,
        site: None,
        address: None,
        second_address: None,
        online: false,
        trunk: None,
        bridge: "br0".into(),
        vlans: None,
        revision: 0,
        fingerprint: String::new(),
        local_fingerprint: String::new(),
        pending: None,
        last_error: None,
        sync_problem: None,
        address_problem: None,
        trunk_ports: Vec::new(),
        missing_ports: Vec::new(),
        site_id: None,
        breakout: Vec::new(),
        client_breakouts: Vec::new(),
        client_reports_awaited: false,
        box_interfaces: Vec::new(),
        forwards: Vec::new(),
        uplinks: Vec::new(),
        network: "default".into(),
        tag: 'x',
        networks: vec!["default".into()],
        conflicts: Vec::new(),
        collisions: Vec::new(),
        shared_switch: Vec::new(),
        kernel: Vec::new(),
        bpf_access: None,
        bpf_attach: None,
        bpf_programs: Vec::new(),
        signatures: None,
        file_problems: Vec::new(),
        tcp_congestion: None,
        guard_problem: None,
        firewall_problem: None,
        peers: Vec::new(),
        sites: Vec::new(),
        blocked: Vec::new(),
        blocked_retry: Vec::new(),
        suspect_macs: Vec::new(),
        mac_table_total: None,
        invites: 0,
        trunks: Vec::new(),
    }
}

fn iface(name: &str, kind: &str, up: bool, master: Option<&str>, managed: bool) -> Interface {
    Interface {
        name: name.into(),
        kind: kind.into(),
        up,
        master: master.map(str::to_string),
        mtu: 1500,
        managed,
        carries: Vec::new(),
    }
}

/// Interfaces of the host, including some that must not be offered.
pub fn interfaces() -> Vec<Interface> {
    vec![
        iface("lo", "", true, None, false),
        Interface {
            carries: vec!["office".into()],
            ..iface("ens18", "", true, None, false)
        },
        iface("ens19", "", true, None, false),
        iface("eth1", "", false, Some("br-lan"), false),
        iface("br-lan", "bridge", true, None, false),
        iface("br0", "bridge", true, None, true),
        iface("vx-office", "vxlan", true, Some("br0"), true),
    ]
}

/// The traffic per VLAN: office carries 10, 20 and 30, lab 20 and 30,
/// the trunk ens19 all three.
pub fn vlan_traffic() -> VlanTraffic {
    let port = |port: &str, vid: u16, rx_bps: u64, tx_bps: u64| VlanPortTraffic {
        port: port.into(),
        peer: port.strip_prefix("vx-").map(str::to_string),
        vid,
        rx_bps,
        tx_bps,
        rx_bytes: rx_bps * 300,
        tx_bytes: tx_bps * 300,
        rx_packets: rx_bps / 4,
        tx_packets: tx_bps / 4,
    };
    VlanTraffic {
        available: true,
        note: None,
        ports: vec![
            port("ens19", 10, 64_000, 120_000),
            port("ens19", 20, 2_100_000, 2_700_000),
            port("ens19", 30, 0, 9_000),
            port("vx-office", 10, 56_000, 64_000),
            port("vx-office", 20, 2_400_000, 1_800_000),
            port("vx-office", 30, 0, 0),
            port("vx-lab", 20, 300_000, 300_000),
            port("vx-lab", 30, 9_000, 0),
        ],
        sampled_ms: Some(HISTORY_NOW_MS),
    }
}

fn mac(mac: &str, vlan: Option<u16>, port: &str, age: Option<u64>) -> MacEntry {
    MacEntry {
        mac: mac.into(),
        vlan,
        port: port.into(),
        age_secs: age,
        peer: port.strip_prefix("vx-").map(str::to_string),
        ips: Vec::new(),
        name: None,
        vendor: None,
    }
}

/// `entry` with these IP addresses (the latest first), name and vendor.
fn device(entry: MacEntry, ips: &[&str], name: Option<&str>, vendor: Option<&str>) -> MacEntry {
    MacEntry {
        ips: ips.iter().map(|ip| (*ip).to_string()).collect(),
        name: name.map(str::to_string),
        vendor: vendor.map(str::to_string),
        ..entry
    }
}

/// A small MAC table.
pub fn macs() -> Vec<MacEntry> {
    vec![
        device(
            mac("52:54:00:12:34:56", Some(20), "vx-office", Some(12)),
            &["10.20.0.5", "fe80::5054:ff:fe12:3456"],
            Some("printer-3"),
            None,
        ),
        device(
            mac("02:00:00:00:00:01", Some(10), "ens19", Some(0)),
            &["10.10.0.1"],
            None,
            None,
        ),
        device(
            mac("52:54:00:ab:cd:ef", Some(20), "vx-lab", Some(45)),
            &["fe80::5054:ff:feab:cdef", "fd00:20::7"],
            Some("lab-pc"),
            None,
        ),
        device(
            mac("52:54:00:aa:00:01", Some(30), "vx-office", Some(130)),
            &["10.30.0.9"],
            None,
            None,
        ),
        device(
            mac("3c:ec:ef:00:11:22", None, "ens19", None),
            &[],
            Some("nas"),
            Some("Super Micro Computer, Inc."),
        ),
        device(
            mac("b8:27:eb:3a:00:01", Some(10), "vx-cabin", Some(5)),
            &["10.10.0.23"],
            Some("cabin-pi"),
            Some("Raspberry Pi Foundation"),
        ),
    ]
}

/// Base time of the fixture events: 2026-11-24 10:00:00 UTC.
pub const T0: u64 = 1_795_514_400_000;

/// A short event history.
pub fn events() -> Vec<Event> {
    let ev = |secs: u64, level, peer: Option<&str>, message: &str| Event {
        time_ms: T0 + secs * 1000,
        level,
        peer: peer.map(str::to_string),
        message: message.into(),
    };
    vec![
        ev(0, Level::Info, None, "daemon started, network revision 7"),
        ev(2, Level::Info, Some("office"), "tunnel vx-office is up"),
        ev(
            3,
            Level::Info,
            Some("office"),
            "path MTU to office is 1420, MSS 1326",
        ),
        ev(
            65,
            Level::Warn,
            Some("cabin"),
            "cabin runs network revision 6 with a different configuration; it will be updated by the sync",
        ),
        ev(
            130,
            Level::Error,
            Some("lab"),
            "loop detected on vx-lab: own frames came back; the port is blocked",
        ),
        ev(
            400,
            Level::Warn,
            Some("shop"),
            "shop does not answer control probes",
        ),
    ]
}

/// The clock of [`history`] (ms since the Unix epoch).
pub const HISTORY_NOW_MS: u64 = 1_800_000_000_000;

/// What the daemon recorded: the last 10 minutes of office (busy), home and
/// cabin, every 2 s; office's probes every 5 s, some lost.
pub fn history() -> History {
    let traffic = |rx: u64, tx: u64, step: u64| -> Vec<TrafficPoint> {
        (0..300u64)
            .map(|i| {
                TrafficPoint(
                    HISTORY_NOW_MS - (299 - i) * 2_000,
                    rx + (i % 60) * step,
                    tx + ((i * 7) % 40) * step / 4,
                )
            })
            .collect()
    };
    #[allow(clippy::cast_precision_loss)]
    let rtt: Vec<RttPoint> = (0..120u64)
        .map(|i| {
            let ms = (i % 37 != 5).then_some(4.0 + (i % 5) as f32 * 0.5);
            RttPoint(HISTORY_NOW_MS - (119 - i) * 5_000, ms)
        })
        .collect();
    let peer = |name: &str, traffic: Vec<TrafficPoint>, rtt: Vec<RttPoint>| PeerHistory {
        name: name.into(),
        traffic,
        rtt,
    };
    History {
        now_ms: HISTORY_NOW_MS,
        started_ms: HISTORY_NOW_MS - 3_600_000,
        interval_ms: 2_000,
        peers: vec![
            peer("office", traffic(1_000_000, 300_000, 50_000), rtt),
            peer("home", traffic(60_000, 20_000, 1_000), Vec::new()),
            peer("cabin", traffic(40_000, 15_000, 500), Vec::new()),
        ],
        trunks: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use wanderlan_core::api::Status;

    /// A status as a 1.4.0 daemon sends it still reads, and reads back
    /// unchanged: new fields need a default and stay out while unset.
    #[test]
    fn a_status_of_version_1_4_0_still_reads() {
        let frozen: serde_json::Value =
            serde_json::from_str(include_str!("testdata/status-1.4.0.json")).unwrap();
        let status: Status = serde_json::from_value(frozen.clone()).unwrap();
        assert_eq!(serde_json::to_value(&status).unwrap(), frozen);
    }
}
