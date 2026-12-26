use std::net::Ipv4Addr;

use super::*;
use crate::config::{Site, VlanSet};
use crate::identity::Identity;
use crate::signed::{Record, units};
use crate::xeddsa::RANDOM_LEN;

fn key(n: u8) -> Identity {
    Identity::from_secret([n; 32])
}

fn id(n: u8) -> SiteId {
    key(n).id()
}

/// Servers a (1) and b (2); c (3), a client of a or a server.
fn network(up: Option<u8>) -> Network {
    let site = |name: &str, n: u8, up: Option<u8>| Site {
        id: id(n),
        uplink: up.map(id),
        ..Site::new(name, Ipv4Addr::new(192, 0, 2, n))
    };
    let mut network = Network::new(VlanSet::from_range(10, 50));
    network.revision = 12;
    network.sites = vec![site("a", 1, None), site("b", 2, None), site("c", 3, up)];
    network
}

/// Every part of `network` signed by a with the number 4, the tunnel of c
/// with `seq`.
fn signed(network: &Network, seq: u64) -> Records {
    let mut records = Records::default();
    for unit in units(network) {
        let seq = if unit == Unit::Tunnel(id(3)) { seq } else { 4 };
        records.insert(Record::sign(&key(1), unit, seq, network, &[3; RANDOM_LEN]));
    }
    records
}

/// b sends a network with VLANs of c from before, with the signature they
/// had then (and says it was made from what a has): a does not sign them
/// anew for a client of its own, which b may not change. For another server,
/// which b may change, it does.
#[test]
fn an_older_state_is_signed_anew_only_for_a_site_that_may_change_it() {
    for (up, signs) in [(Some(1), false), (None, true)] {
        let ours = network(up);
        let mut theirs = ours.clone();
        theirs.revision = 20;
        theirs.site_mut(id(3)).unwrap().vlans = Some(VlanSet::from_range(10, 20));
        let (our, their) = (signed(&ours, 9), signed(&theirs, 5));
        let mut merged = theirs.clone();
        merged.revision = 21;
        let sites = (id(1), id(2));
        let out = settle(&mut merged, (&ours, &our), (&theirs, &their), sites, false);
        assert!(out.open.is_empty() && out.left_to.is_none(), "{out:?}");
        assert!(out.kept_theirs.is_empty(), "{out:?}");
        let vlans = merged.site(id(3)).unwrap().vlans.clone();
        if signs {
            assert_eq!(out.sign, [Unit::Tunnel(id(3))]);
            assert_eq!(vlans, Some(VlanSet::from_range(10, 20)));
        } else {
            assert!(out.sign.is_empty(), "{out:?}");
            assert_eq!(vlans, None);
            assert_eq!(out.kept_ours.len(), 1, "{out:?}");
        }
    }
}
