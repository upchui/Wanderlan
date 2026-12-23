//! The IPv4 addresses a box interface takes from no DHCP server: those the
//! box has, or needs, elsewhere.
//!
//! The address of a box interface gets a rule that leads every packet with
//! it into the routing table of the VLAN ([`super::route::OWN`]), and an ARP
//! table that keeps the other interfaces from answering for it
//! ([`super::filter`]). With the address of the uplink both would cut the
//! uplink off, and every tunnel with it, so whoever answers DHCP in a VLAN
//! could do that. With the address of a peer, of the box's router or of a
//! site inside WireGuard the box would talk to itself instead of to them.
//!
//! What is there changes: the uplink often gets its address after the VLAN.
//! So the daemon looks before every round that puts an address in place, and
//! an address in use goes too ([`super::iface::reserve`]).

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

use super::Common;
use super::plan::BoxState;
use crate::topology::is_inner_address;

/// The addresses, each with what it is (`the address of eth0 on this box`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Reserved(BTreeMap<Ipv4Addr, String>);

impl Reserved {
    /// Those of the box as `state` has it, and what wanderlan itself needs.
    /// (The other box interfaces: [`super::iface::reserve`].)
    pub fn of(state: &BoxState, common: &Common) -> Self {
        let mut out = Self::default();
        for (address, name) in &state.others {
            out.add(*address, format!("the address of {name} on this box"));
        }
        for (address, name) in &state.far_ends {
            out.add(*address, format!("the other end of {name} on this box"));
        }
        for gateway in &state.gateways {
            out.add(*gateway, "a gateway of this box".into());
        }
        for peer in &common.peers {
            if let IpAddr::V4(peer) = peer.to_canonical() {
                out.add(peer, "the address of another site".into());
            }
        }
        out
    }

    /// `address` is `what`, unless it is something already.
    pub fn add(&mut self, address: Ipv4Addr, what: String) {
        self.0.entry(address).or_insert(what);
    }

    /// What `address` is; `None`: a box interface can have it.
    pub fn what(&self, address: Ipv4Addr) -> Option<&str> {
        self.0.get(&address).map(String::as_str).or_else(|| {
            is_inner_address(&address)
                .then_some("in 240.0.0.0/5, where the sites have their addresses inside WireGuard")
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_knows_what_the_box_has_and_needs() {
        let a = |text: &str| text.parse::<Ipv4Addr>().unwrap();
        let state = BoxState {
            others: [(a("198.51.100.7"), "eth0".to_string())].into(),
            far_ends: [(a("198.51.100.65"), "ppp0".to_string())].into(),
            gateways: [a("198.51.100.1"), a("198.51.100.7")].into(),
            ..BoxState::default()
        };
        let common = Common {
            peers: [
                "203.0.113.1".parse().unwrap(),
                "::ffff:203.0.113.2".parse().unwrap(),
                "2001:db8::1".parse().unwrap(),
            ]
            .into(),
            ..Common::default()
        };
        let reserved = Reserved::of(&state, &common);
        for (address, what) in [
            ("198.51.100.7", "the address of eth0 on this box"),
            ("198.51.100.65", "the other end of ppp0 on this box"),
            ("198.51.100.1", "a gateway of this box"),
            ("203.0.113.1", "the address of another site"),
            ("203.0.113.2", "the address of another site"),
        ] {
            assert_eq!(reserved.what(a(address)), Some(what), "{address}");
        }
        assert!(reserved.what(a("241.2.3.4")).unwrap().contains("WireGuard"));
        // The network of the uplink is no reason: a VLAN can be the same.
        for free in ["198.51.100.8", "192.0.2.57", "248.0.0.1"] {
            assert_eq!(reserved.what(a(free)), None, "{free}");
        }
    }
}
