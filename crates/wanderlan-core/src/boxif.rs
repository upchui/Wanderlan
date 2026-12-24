//! Box interfaces: an address of its own for the box in a VLAN of one of
//! its networks (`[interfaces.<VLAN>]` in `local.toml`).
//!
//! The box is else only transport and has no address in the VLANs. Per box
//! interface there is a veth pair: `wlhp<vid>` is a port of the bridge of
//! the segment (only in that VLAN, untagged), `wlh<vid>` its other end, an
//! ordinary network card of the box. To the bridge, the tunnels and the
//! lanes the box is one more device of the VLAN; no BPF program is on
//! either end.
//!
//! The main routing table stays as it is, whatever the VLAN says (a subnet
//! or a default route there could take the tunnel's own packets): every
//! box interface has a routing table of its own, with its subnet, its
//! gateway for replies and an `unreachable` at the end, and rules that
//! lead there ([`route`]). So an answer to a sender elsewhere never leaves
//! by the uplink with the address of the VLAN either.
//!
//! What the VLAN reaches on the box is up to the filter of the interface
//! ([`filter`]): chains of its own device, so the packets of the tunnels
//! never see them, and no connection tracking.
//!
//! This module holds what the configuration, the daemon and the views
//! share: names, MAC addresses ([`derived_mac`], [`hardware`]), the numbers
//! of the routing tables and what one interface is to be ([`BoxSpec`]).

use std::collections::BTreeSet;
use std::net::IpAddr;

use hmac::{Hmac, KeyInit as _, Mac as _};
pub use ipnet::IpNet;
use sha2::Sha256;

use crate::config::{BoxInterface, BoxMac, Config, Network, PortUse, ports_for};
use crate::desired::{Runtime, Scope, TrunkSpec, TunnelSpec};
use crate::identity::{IFNAME_PART_LEN, SiteId};
use crate::topology::{DEFAULT_TAG, is_tag};

pub mod arp;
pub mod dhcp;
pub mod filter;
pub mod hardware;
pub mod iface;
pub mod plan;
pub mod reserved;
pub mod route;
pub mod slaac;
pub mod status;

/// Prefix of the end in the IP stack of the box.
pub const HOST_PREFIX: &str = "wlh";
/// Prefix of the bridge port end.
pub const PORT_PREFIX: &str = "wlhp";
/// Characters of the identity of a peer in the names of the box interfaces
/// at the trunk of its tunnel.
const PEER_LEN: usize = 4;
const _: () = assert!(PEER_LEN < IFNAME_PART_LEN);
/// Start of the MAC addresses of wanderlan's other devices
/// ([`crate::breakout::mac`]): none of a box interface begins so.
pub const RESERVED_MACS: [u8; 3] = [0x02, 0x77, 0x6c];
/// MTU of both ends: a full frame fits (the tunnels take it whole or split
/// it).
pub const MTU: u32 = 1500;
/// The first of the routing tables ([`table`]). Those of the breakouts are
/// from `0x5742_0000` to `0x5743_ffff`.
pub const TABLE_BASE: u32 = 0x5780_0000;
/// Tunnels with a trunk of their own that can have box interfaces, per
/// network (the numbers of the tables last for them).
pub const MAX_OWN_TRUNKS: usize = 27;

/// The names of the box interface in VLAN `vid`: its end in the IP stack
/// and its bridge port. `tag` is that of the network, `tunnel` the peer
/// whose tunnel has the trunk of its own it is at. At most 14 characters:
/// `wlh10`, `wlh10-a` (a further network), `wlh10-k7mq` (a trunk of its
/// own), `wlhp4094-ak7mq`.
pub fn names(tag: char, tunnel: Option<SiteId>, vid: u16) -> (String, String) {
    let mut suffix = String::new();
    if tag != DEFAULT_TAG {
        suffix.push(tag);
    }
    if let Some(peer) = tunnel {
        suffix.extend(peer.ifname_part().chars().take(PEER_LEN));
    }
    let name = |prefix: &str| {
        if suffix.is_empty() {
            format!("{prefix}{vid}")
        } else {
            format!("{prefix}{vid}-{suffix}")
        }
    };
    (name(HOST_PREFIX), name(PORT_PREFIX))
}

/// True for the names of box interfaces (either end).
pub fn is_box_name(name: &str) -> bool {
    let rest = name
        .strip_prefix(PORT_PREFIX)
        .or_else(|| name.strip_prefix(HOST_PREFIX));
    let Some(rest) = rest else {
        return false;
    };
    let (vid, suffix) = rest.split_once('-').unwrap_or((rest, "x"));
    (1..=4).contains(&vid.len())
        && vid.bytes().all(|b| b.is_ascii_digit())
        && matches!(suffix.len(), 1 | 4 | 5)
        && suffix.chars().all(is_tag)
}

/// True for the bridge port end of a box interface.
pub fn is_port_name(name: &str) -> bool {
    is_box_name(name) && name.starts_with(PORT_PREFIX)
}

/// The other end of a box interface.
pub fn peer_name(name: &str) -> String {
    if let Some(rest) = name.strip_prefix(PORT_PREFIX) {
        format!("{HOST_PREFIX}{rest}")
    } else if let Some(rest) = name.strip_prefix(HOST_PREFIX) {
        format!("{PORT_PREFIX}{rest}")
    } else {
        String::new()
    }
}

/// The routing table of the box interface in VLAN `vid`: by the tag of its
/// network and, at a trunk of its own, by the position of its tunnel among
/// those ([`MAX_OWN_TRUNKS`]; `None` beyond).
pub fn table(tag: char, own_trunk: Option<usize>, vid: u16) -> Option<u32> {
    let tag = match tag {
        '0'..='9' => u32::from(tag) - u32::from('0'),
        'a'..='z' => u32::from(tag) - u32::from('a') + 10,
        _ => return None,
    };
    let segment = match own_trunk {
        None => 0,
        Some(i) if i < MAX_OWN_TRUNKS => u32::try_from(i).ok()? + 1,
        Some(_) => return None,
    };
    Some(TABLE_BASE + ((tag + segment * 36) << 12) + u32::from(vid & 0x0fff))
}

/// True for the number of a routing table of a box interface.
pub fn is_table(table: u32) -> bool {
    let last = TABLE_BASE + ((35 + 27 * 36) << 12) + 0x0fff;
    (TABLE_BASE..=last).contains(&table)
}

/// What a derived MAC address is computed from besides the box
/// ([`hardware::Hardware`]): the place of the interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MacPlace<'a> {
    /// The name of the network (empty: the default one).
    pub network: &'a str,
    /// The main port of the trunk of its own, for one at such a trunk.
    pub trunk: Option<&'a str>,
    /// The VLAN (in the network).
    pub vid: u16,
    /// The identity of the site: goes in only where the box has no usable
    /// serial number.
    pub site: SiteId,
}

/// The derived MAC address: the same after a restart, a new installation
/// of the package, a purge and a new join, as it depends on the box and the
/// place alone; another one with a new image (a new machine id) or on
/// another board (another serial number). Locally administered, unicast,
/// and never one of wanderlan's other devices.
pub fn derived_mac(hardware: &hardware::Hardware, place: MacPlace<'_>) -> [u8; 6] {
    let key = hardware.machine_id.as_deref().unwrap_or_default();
    for round in 0..=u8::MAX {
        // (A key of any length is fine for HMAC.)
        let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(key.as_bytes()) else {
            break;
        };
        let mut put = |part: &[u8]| {
            mac.update(&u64::try_from(part.len()).unwrap_or_default().to_be_bytes());
            mac.update(part);
        };
        put(b"wanderlan box interface 1");
        match &hardware.serial {
            Some(serial) => {
                put(b"serial");
                put(serial.value.as_bytes());
            }
            None => {
                put(b"site");
                put(place.site.as_bytes());
            }
        }
        put(place.network.as_bytes());
        put(place.trunk.unwrap_or_default().as_bytes());
        put(&place.vid.to_be_bytes());
        put(&[round]);
        let hash = mac.finalize().into_bytes();
        let mut out = [0u8; 6];
        out.copy_from_slice(&hash[..6]);
        out[0] = (out[0] & 0xfc) | 0x02;
        if !out.starts_with(&RESERVED_MACS) {
            return out;
        }
    }
    // (256 hits in a row of a chance of 1 in 4 million.)
    [0x02, 0, 0, 0, 0, 1]
}

/// A random MAC address from `random`: locally administered, unicast, none
/// of wanderlan's other devices.
pub fn random_mac(mut random: impl FnMut() -> [u8; 6]) -> [u8; 6] {
    loop {
        let mut mac = random();
        mac[0] = (mac[0] & 0xfc) | 0x02;
        if !mac.starts_with(&RESERVED_MACS) {
            return mac;
        }
    }
}

/// The ports `site` uses itself: never open in a VLAN.
pub fn own_ports(network: &Network, site: SiteId) -> BTreeSet<u16> {
    ports_for(network.control_port_of(site), network.tunnel_port_of(site))
        .map(|(_, port)| port)
        .chain(crate::relay::PORTS)
        .chain([crate::relay::LISTEN_PORT])
        .collect()
}

/// One box interface as it is to be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoxSpec {
    /// The network it belongs to (`None`: the default one).
    pub network: Option<String>,
    /// The peer whose tunnel has the trunk of its own it is at.
    pub tunnel: Option<SiteId>,
    /// How that peer is called.
    pub tunnel_name: Option<String>,
    /// Its VLAN in the network.
    pub vid: u16,
    /// The end in the IP stack ([`names`]).
    pub name: String,
    /// The bridge port end.
    pub port: String,
    /// The bridge of its segment.
    pub bridge: String,
    /// Its routing table ([`table`]).
    pub table: u32,
    /// Its MAC address; `None`: a random one not drawn yet.
    pub mac: Option<[u8; 6]>,
    /// What a derived one was computed from, for the status.
    pub mac_parts: Vec<&'static str>,
    /// What `local.toml` says of it.
    pub settings: BoxInterface,
    /// Why it is not there (the VLAN is not at this site, belongs to
    /// another network on the box, ...); `None`: it is.
    pub idle: Option<String>,
    /// A tunnel with the VLAN passes packets now: without one, new
    /// connections of the box do not take a default route here.
    pub carried: bool,
}

/// What the box interfaces leave alone: what wanderlan itself needs, of
/// every network of the box.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Common {
    /// Where the tunnels go (and may go): never through a box interface.
    pub peers: BTreeSet<IpAddr>,
    /// The ports of wanderlan: never open in a VLAN, whatever `allow` says.
    pub own_ports: BTreeSet<u16>,
    /// The UDP ports wanderlan's packets outside the tunnels come from:
    /// they leave by the uplink also with a default route here.
    pub uplink_ports: BTreeSet<u16>,
}

/// The box interfaces of one network, or of the box.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Boxes {
    /// What they leave alone (also of a network without one).
    pub common: Common,
    /// The interfaces, in the order of `local.toml`; of the box: the
    /// networks in theirs.
    pub interfaces: Vec<BoxSpec>,
}

impl Boxes {
    /// Puts those of a later network of the box behind these.
    pub fn extend(&mut self, later: Self) {
        self.common.peers.extend(later.common.peers);
        self.common.own_ports.extend(later.common.own_ports);
        self.common.uplink_ports.extend(later.common.uplink_ports);
        self.interfaces.extend(later.interfaces);
    }
}

/// The box interfaces of the network `scope`, given what else it wants.
pub fn derive(
    scope: &Scope,
    cfg: &Config,
    runtime: &Runtime,
    trunks: &[TrunkSpec],
    tunnels: &[TunnelSpec],
) -> Boxes {
    let me = cfg.self_id();
    let network = &cfg.network;
    let neighbours = crate::topology::tunnels_for(network, me);
    let peers = neighbours
        .iter()
        .flat_map(|t| [t.peer.address, cfg.reach(t.peer)])
        .chain(runtime.endpoints.values().map(std::net::SocketAddr::ip))
        .chain(runtime.direct.values().copied())
        .map(|a| a.to_canonical())
        .filter(|a| !a.is_unspecified())
        .collect();
    let ports = || ports_for(cfg.control_port(), cfg.tunnel_port());
    let common = Common {
        peers,
        own_ports: own_ports(network, me),
        uplink_ports: ports()
            .filter(|(what, _)| *what != PortUse::Inner)
            .map(|(_, port)| port)
            .collect(),
    };
    let default_trunk = if scope.tag == DEFAULT_TAG {
        cfg.trunk()
    } else {
        ""
    };
    let own_trunks: Vec<SiteId> = cfg.local.tunnel_interfaces.keys().copied().collect();
    let interfaces = cfg.local.box_interfaces().map(|(tunnel, vid, settings)| {
        let (name, port) = names(scope.tag, tunnel, vid);
        let trunk = tunnel.map_or(cfg.trunk(), |peer| cfg.trunk_for(peer));
        let bridge = crate::desired::bridge_for(trunk, default_trunk, cfg.local.bridge());
        let position = tunnel.and_then(|peer| own_trunks.iter().position(|p| *p == peer));
        let table = table(scope.tag, position, vid);
        let idle = match tunnel.map(|peer| (peer, network.label(peer))) {
            Some((peer, label)) if !neighbours.iter().any(|t| t.peer.id == peer) => {
                Some(format!("there is no tunnel to \"{label}\""))
            }
            Some((peer, label)) if !cfg.local.tunnel_trunks.contains_key(&peer) => {
                Some(format!("the tunnel to \"{label}\" has no trunk of its own"))
            }
            // (A trunk of its own is there with its tunnel.)
            Some((_, label)) if !trunks.iter().any(|t| t.bridge == bridge) => {
                Some(format!("the tunnel to \"{label}\" is not there yet"))
            }
            _ if !trunks
                .iter()
                .any(|t| t.bridge == bridge && t.vlans.contains_key(&vid)) =>
            {
                Some(format!("this site has no VLAN {vid}"))
            }
            _ if table.is_none() => Some(format!(
                "more than {MAX_OWN_TRUNKS} tunnels with a trunk of their own have box interfaces"
            )),
            _ => None,
        };
        let mac = match settings.mac {
            BoxMac::Derived => Some(derived_mac(
                &runtime.hardware,
                MacPlace {
                    network: scope.name.as_deref().unwrap_or_default(),
                    trunk: tunnel.map(|_| trunk),
                    vid,
                    site: me,
                },
            )),
            other => other.address(),
        };
        BoxSpec {
            network: scope.name.clone(),
            tunnel,
            tunnel_name: tunnel.map(|peer| network.label(peer)),
            vid,
            name,
            port,
            carried: tunnels.iter().any(|t| {
                t.bridge == bridge
                    && t.enabled
                    && t.vlans.contains_key(&vid)
                    && runtime.carrying.contains(&t.peer)
            }),
            bridge,
            table: table.unwrap_or_default(),
            mac,
            mac_parts: runtime.hardware.parts(),
            settings: settings.clone(),
            idle,
        }
    });
    Boxes {
        common,
        interfaces: interfaces.collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::hardware::{Hardware, Serial, SerialFrom};
    use super::*;

    fn hardware(machine: &str, serial: Option<&str>) -> Hardware {
        Hardware {
            machine_id: Some(machine.into()),
            serial: serial.map(|value| Serial {
                from: SerialFrom::DeviceTree,
                value: value.into(),
            }),
        }
    }

    #[test]
    fn the_names_fit_and_are_told_from_others() {
        let peer = SiteId::from_bytes([0; 32]);
        assert_eq!(names('x', None, 10), ("wlh10".into(), "wlhp10".into()));
        assert_eq!(names('a', None, 10), ("wlh10-a".into(), "wlhp10-a".into()));
        assert_eq!(names('x', Some(peer), 4094).1, "wlhp4094-aaaa");
        let mut seen = BTreeSet::new();
        for tag in ['x', 'a', '3'] {
            for tunnel in [None, Some(peer)] {
                let (host, port) = names(tag, tunnel, 4094);
                for name in [&host, &port] {
                    assert!(name.len() <= 15 && is_box_name(name), "{name}");
                    assert!(seen.insert(name.clone()), "{name} twice");
                }
                assert!(is_port_name(&port) && !is_port_name(&host));
                assert_eq!(peer_name(&host), port);
                assert_eq!(peer_name(&port), host);
            }
        }
        for other in [
            "wlh", "wlhp", "wlh0abc", "wlho10", "wlan0", "wlp3s0", "wl-ens20", "wlbo10", "wlh10-",
            "wlh10-ab", "wlh10000",
        ] {
            assert!(!is_box_name(other), "{other}");
        }
    }

    #[test]
    fn every_interface_has_a_table_of_its_own() {
        let mut seen = BTreeSet::new();
        for tag in ['0', '9', 'a', 'x', 'z'] {
            for trunk in [None, Some(0), Some(MAX_OWN_TRUNKS - 1)] {
                for vid in [1, 4094] {
                    let table = table(tag, trunk, vid).unwrap();
                    assert!(is_table(table) && seen.insert(table), "{table:#x}");
                }
            }
        }
        assert_eq!(table('x', Some(MAX_OWN_TRUNKS), 1), None);
        // None of the breakouts'.
        assert!(!is_table(crate::breakout::OUT_TABLE_BASE | 0xffff));
        assert!(!is_table(crate::breakout::BACK_TABLE_BASE));
    }

    #[test]
    fn a_derived_mac_depends_on_the_box_and_the_place() {
        let site = SiteId::from_bytes([7; 32]);
        let place = MacPlace {
            network: "",
            trunk: None,
            vid: 10,
            site,
        };
        let pi = hardware("0123", Some("10000000abcd"));
        let mac = derived_mac(&pi, place);
        assert_eq!(mac[0] & 0x03, 0x02, "locally administered, unicast");
        assert_eq!(mac, derived_mac(&pi, place), "the same every time");
        // A purge or a new join gives another identity, not another MAC.
        let joined = MacPlace {
            site: SiteId::from_bytes([8; 32]),
            ..place
        };
        assert_eq!(mac, derived_mac(&pi, joined));
        // Two boxes from one image, a new image, another place.
        let mut seen = BTreeSet::from([mac]);
        assert!(seen.insert(derived_mac(&hardware("0123", Some("10000000abce")), place)));
        assert!(seen.insert(derived_mac(&hardware("0124", Some("10000000abcd")), place)));
        for other in [
            MacPlace { vid: 11, ..place },
            MacPlace {
                network: "lab",
                ..place
            },
            MacPlace {
                trunk: Some("eth1"),
                ..place
            },
        ] {
            assert!(seen.insert(derived_mac(&pi, other)), "{other:?}");
        }
        // Without a usable serial number the identity tells boxes apart.
        let bare = hardware("0123", None);
        assert_ne!(derived_mac(&bare, place), derived_mac(&bare, joined));
    }

    /// The site `home` with interfaces in VLANs 10 and 30, and in VLAN 10 at
    /// the trunk of its own of the tunnel to `hq`.
    fn derived(runtime: &Runtime) -> Boxes {
        let text = r#"
[network]
vlans = "10,20"
[site.hq]
address = "203.0.113.1"
[site.home]
address = "203.0.113.2"
"#;
        let local = r#"
self = "home"
trunk = "eth1"
[interfaces.10]
[interfaces.30]
[tunnels.hq]
trunk = "eth2"
[tunnels.hq.interfaces.10]
mac = "02:00:5e:00:53:01"
"#;
        let crate::config::Loaded::Configured(cfg) =
            crate::config::load(text, local).unwrap().loaded
        else {
            panic!()
        };
        crate::desired::derive(&cfg, runtime).boxes
    }

    #[test]
    fn the_interfaces_follow_from_the_configuration() {
        let hq = SiteId::from("hq");
        let boxes = derived(&Runtime {
            hardware: hardware("0123", Some("10000000abcd")),
            endpoints: [(hq, "198.51.100.9:51822".parse().unwrap())].into(),
            vnis: [(hq, 4711)].into(),
            ..Runtime::default()
        });
        let part: String = hq.ifname_part().chars().take(4).collect();
        let found: Vec<(String, String, Option<&str>)> = boxes
            .interfaces
            .iter()
            .map(|i| (i.name.clone(), i.bridge.clone(), i.idle.as_deref()))
            .collect();
        assert_eq!(
            found,
            [
                ("wlh10".into(), "br0".into(), None),
                (
                    "wlh30".into(),
                    "br0".into(),
                    Some("this site has no VLAN 30")
                ),
                (format!("wlh10-{part}"), "wl-eth2".into(), None),
            ]
        );
        assert!(!boxes.interfaces[0].carried, "no tunnel is up");
        // A trunk of its own is there with its tunnel.
        let none = derived(&Runtime::default());
        assert_eq!(none.interfaces[0].idle, None);
        assert_eq!(
            none.interfaces[2].idle.as_deref(),
            Some("the tunnel to \"hq\" is not there yet")
        );
        assert_ne!(boxes.interfaces[0].mac, boxes.interfaces[1].mac);
        assert_eq!(boxes.interfaces[2].mac, Some([2, 0, 0x5e, 0, 0x53, 1]));
        // The address in the network and the one it was seen at.
        assert_eq!(
            boxes.common.peers,
            [
                "198.51.100.9".parse().unwrap(),
                "203.0.113.1".parse().unwrap()
            ]
            .into()
        );
        // 51823: WireGuard; 51824: VXLAN inside it, which never leaves.
        assert!(boxes.common.uplink_ports.contains(&51823));
        assert!(!boxes.common.uplink_ports.contains(&51824));
        assert!(boxes.common.own_ports.contains(&51824));
    }

    #[test]
    fn a_random_mac_is_local_and_unicast() {
        let mut draws = vec![[0xff; 6], [0x02, 0x77, 0x6c, 1, 2, 3]];
        let mac = random_mac(|| draws.pop().unwrap());
        assert_eq!(mac, [0xfe, 0xff, 0xff, 0xff, 0xff, 0xff]);
    }
}
