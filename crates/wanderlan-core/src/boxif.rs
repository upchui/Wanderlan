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
//! box interface has a routing table of its own, with its subnet, the
//! networks of its `routes` and an `unreachable` at the end, and rules that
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
use sha2::Sha256;

use crate::config::{BoxInterface, Network, ports_for};
use crate::identity::{IFNAME_PART_LEN, SiteId};
use crate::topology::{DEFAULT_TAG, is_tag};

pub mod hardware;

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
    /// The network it belongs to (`default` or its name).
    pub network: String,
    /// The peer whose tunnel has the trunk of its own it is at.
    pub tunnel: Option<SiteId>,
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
    /// What `local.toml` says of it.
    pub settings: BoxInterface,
    /// Why it is not there (the VLAN is not at this site, belongs to
    /// another network on the box, ...); `None`: it is.
    pub idle: Option<String>,
    /// Where the tunnels of the network go (and may go): never through a
    /// box interface.
    pub peers: BTreeSet<IpAddr>,
    /// The ports of wanderlan itself: never open here, whatever `allow`
    /// says.
    pub own_ports: BTreeSet<u16>,
    /// The UDP ports wanderlan's own packets outside the tunnels come from:
    /// they leave by the uplink also with a default route here.
    pub uplink_ports: BTreeSet<u16>,
    /// A tunnel with the VLAN is up: with none, new connections of the box
    /// do not take a default route here.
    pub carried: bool,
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

    #[test]
    fn a_random_mac_is_local_and_unicast() {
        let mut draws = vec![[0xff; 6], [0x02, 0x77, 0x6c, 1, 2, 3]];
        let mac = random_mac(|| draws.pop().unwrap());
        assert_eq!(mac, [0xfe, 0xff, 0xff, 0xff, 0xff, 0xff]);
    }
}
