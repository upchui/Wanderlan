//! The questions for the MAC address of a gateway (`check_gateway`) as
//! frames for the tunnel to the server, and their answers; and those to a
//! device behind a tunnel ([`question_to`]).
//!
//! The box has no address in the VLAN. By IPv6 it asks from the link-local
//! address that goes with the MAC address it asks from: every stack answers
//! that, and the answer goes there. By IPv4 it asks for a gateway as one that
//! has no address yet does, with an ARP probe (the sender's address 0.0.0.0,
//! RFC 5227): a gateway with strict reverse path filtering answers that, but
//! maybe no address it has no way to.
//!
//! A probe also says that the box is about to take that address, and so does a
//! solicitation from `::` (RFC 4862). A device that is just checking whether
//! its own is free gives it up then: a DHCP client gets another one, and every
//! system checks its IPv6 addresses when it starts. A device behind a tunnel
//! does so right when it is asked: it is a box that started again, say. So
//! that is asked by IPv4 from [`NOBODY`].

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::{PROTO_ICMPV6, checksum};
use crate::boxif::filter::link_local;

/// The Ethernet types.
pub const ETH_ARP: u16 = 0x0806;
const ETH_IPV6: u16 = 0x86dd;
const ETH_VLAN: u16 = 0x8100;
/// Ethernet and IPv4 in ARP, how the first bytes behind the Ethernet type
/// of a frame of it read.
pub const ARP_START: [u8; 4] = [0, 1, 8, 0];
/// Whom a question to one device comes from in ARP ([`question_to`]): an
/// address that no node anywhere has (RFC 8880: only the name `ipv4only.arpa`
/// has it), so what the device notes of it does no harm. Not that of the router of
/// the breakouts ([`crate::breakout::ROUTER_ADDRESS`]): a box with a breakout
/// has that itself and answers nobody who asks from it, and the devices there
/// know it with the MAC address of their router.
pub const NOBODY: Ipv4Addr = Ipv4Addr::new(192, 0, 0, 170);
/// Neighbour solicitation, and advertisement.
const SOLICIT: u8 = 135;
pub const ADVERT: u8 = 136;

/// The question for the MAC address of `address`: from `source` (a MAC
/// address of this box only), tagged with VLAN `vid`.
pub fn question(address: IpAddr, source: [u8; 6], vid: u16) -> Vec<u8> {
    match address {
        IpAddr::V4(v4) => arp([0xff; 6], (source, Ipv4Addr::UNSPECIFIED), v4, vid),
        IpAddr::V6(v6) => {
            // To the group of the address, and its MAC address.
            let [.., x, y, z] = v6.octets();
            let group = [0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff, x, y, z];
            let to = ([0x33, 0x33, 0xff, x, y, z], group.into());
            solicitation(to, (source, link_local(source)), v6, vid)
        }
    }
}

/// The question for `address` to the device with the MAC address `mac` alone,
/// which had it lately: only its own answer says where it is now. Never a
/// probe (see the module doc): it comes from [`NOBODY`], or from the
/// link-local address that goes with `source`.
pub fn question_to(address: IpAddr, mac: [u8; 6], source: [u8; 6], vid: u16) -> Vec<u8> {
    match address {
        IpAddr::V4(v4) => arp(mac, (source, NOBODY), v4, vid),
        IpAddr::V6(v6) => solicitation((mac, v6), (source, link_local(source)), v6, vid),
    }
}

/// The start of a frame: addresses, tag, type.
fn ethernet(to: [u8; 6], from: [u8; 6], vid: u16, kind: u16) -> Vec<u8> {
    let mut f = Vec::with_capacity(90);
    f.extend_from_slice(&to);
    f.extend_from_slice(&from);
    f.extend_from_slice(&ETH_VLAN.to_be_bytes());
    f.extend_from_slice(&(vid & 0x0fff).to_be_bytes());
    f.extend_from_slice(&kind.to_be_bytes());
    f
}

/// The ARP request for `address` to the MAC address `to`.
fn arp(to: [u8; 6], from: ([u8; 6], Ipv4Addr), address: Ipv4Addr, vid: u16) -> Vec<u8> {
    let (source, sender) = from;
    let mut f = ethernet(to, source, vid, ETH_ARP);
    f.extend_from_slice(&ARP_START);
    f.extend_from_slice(&[6, 4, 0, 1]);
    f.extend_from_slice(&source);
    f.extend_from_slice(&sender.octets());
    f.extend_from_slice(&[0; 6]);
    f.extend_from_slice(&address.octets());
    // The least an Ethernet frame has, with its tag.
    f.resize(64, 0);
    f
}

/// The neighbour solicitation for `address`, `to` and `from`: the MAC address
/// and the address of each.
fn solicitation(
    to: ([u8; 6], Ipv6Addr),
    from: ([u8; 6], Ipv6Addr),
    address: Ipv6Addr,
    vid: u16,
) -> Vec<u8> {
    let ((to, dest), (source, sender)) = (to, from);
    let mut f = ethernet(to, source, vid, ETH_IPV6);
    let mut icmp = vec![SOLICIT, 0, 0, 0, 0, 0, 0, 0];
    icmp.extend_from_slice(&address.octets());
    // Where the answer goes.
    icmp.extend_from_slice(&[1, 1]);
    icmp.extend_from_slice(&source);
    let len = u16::try_from(icmp.len()).unwrap_or(0).to_be_bytes();
    let (sender, dest) = (sender.octets(), dest.octets());
    let pseudo = [&sender[..], &dest, &[0, 0], &len, &[0, 0, 0, PROTO_ICMPV6]].concat();
    let sum = checksum(&[&pseudo, &icmp]);
    icmp[2..4].copy_from_slice(&sum.to_be_bytes());
    f.extend_from_slice(&[0x60, 0, 0, 0]);
    f.extend_from_slice(&len);
    // A hop limit of 255: it was not routed.
    f.extend_from_slice(&[PROTO_ICMPV6, 255]);
    f.extend_from_slice(&sender);
    f.extend_from_slice(&dest);
    f.extend_from_slice(&icmp);
    f
}

/// The address and the MAC address an answer names: of `frame` without its
/// tag, as a packet socket gives it. `None`: no answer.
pub fn answer(frame: &[u8]) -> Option<(IpAddr, [u8; 6])> {
    let bytes = |at: usize, len: usize| frame.get(at..at + len);
    let mac = |at: usize| -> Option<[u8; 6]> {
        let mac: [u8; 6] = bytes(at, 6)?.try_into().ok()?;
        (mac[0] & 1 == 0 && mac != [0; 6]).then_some(mac)
    };
    let kind = u16::from_be_bytes(bytes(12, 2)?.try_into().ok()?);
    match kind {
        ETH_ARP => {
            // A reply: the sender's MAC address and address.
            if bytes(14, 8)? != [0, 1, 8, 0, 6, 4, 0, 2] {
                return None;
            }
            let address: [u8; 4] = bytes(28, 4)?.try_into().ok()?;
            Some((Ipv4Addr::from(address).into(), mac(22)?))
        }
        ETH_IPV6 => {
            // An advertisement that was not routed.
            if bytes(14, 1)?[0] >> 4 != 6
                || bytes(20, 2)? != [PROTO_ICMPV6, 255]
                || bytes(54, 2)? != [ADVERT, 0]
            {
                return None;
            }
            let address: [u8; 16] = bytes(62, 16)?.try_into().ok()?;
            // Its link-layer address, the first option (the only one this
            // message has); without one, who sent it.
            let named = if bytes(78, 2) == Some(&[2, 1][..]) {
                mac(80)?
            } else {
                mac(6)?
            };
            Some((Ipv6Addr::from(address).into(), named))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BOX: [u8; 6] = [2, 0, 0, 0, 0, 9];
    const GATEWAY: [u8; 6] = [2, 0, 0, 0, 0, 1];

    /// A frame as a packet socket gives it: its tag is in its metadata.
    fn untagged(frame: &[u8]) -> Vec<u8> {
        assert_eq!(&frame[12..16], &[0x81, 0, 0, 44]);
        [&frame[..12], &frame[16..]].concat()
    }

    /// A device that starts (a box whose daemon was started again) asks
    /// whether its address is free. The question of the box at the other end
    /// for that very address must not say that it is not: a probe does, and
    /// the box took another address from the DHCP server.
    #[test]
    fn a_question_to_one_device_claims_nothing() {
        use crate::boxif::arp::{Arp, Check};
        let address = Ipv4Addr::new(10, 44, 0, 57);
        let check = Check::new(address, GATEWAY, std::time::Instant::now());
        let one = untagged(&question_to(address.into(), GATEWAY, BOX, 44));
        let arp = Arp::parse(&one).unwrap();
        assert_eq!(one[..12], [GATEWAY, BOX].concat());
        assert_eq!((arp.mac, arp.from, arp.about), (BOX, NOBODY, address));
        assert_eq!(check.taken(&arp), None);
        assert_ne!(arp.from, crate::breakout::ROUTER_ADDRESS);
        // (The question for a gateway is a probe.)
        let probe = untagged(&question(address.into(), BOX, 44));
        assert_eq!(check.taken(&Arp::parse(&probe).unwrap()), Some(BOX));

        // IPv6: from an address, to the device's own, with the MAC address
        // for the answer.
        let address: Ipv6Addr = "2001:db8::57".parse().unwrap();
        let one = untagged(&question_to(address.into(), GATEWAY, BOX, 44));
        assert_eq!(one[..12], [GATEWAY, BOX].concat());
        assert_eq!(one[18..22], [0, 32, 58, 255]);
        let from: Ipv6Addr = "fe80::ff:fe00:9".parse().unwrap();
        assert_eq!(one[22..38], from.octets());
        assert_eq!(one[38..54], address.octets());
        assert_eq!(one[54], SOLICIT);
        assert_eq!(one[62..78], address.octets());
        assert_eq!(one[78..], [1, 1, 2, 0, 0, 0, 0, 9]);
        let pseudo = [&one[22..54], &[0, 0, 0, 32, 0, 0, 0, 58]].concat();
        assert_eq!(checksum(&[&pseudo, &one[54..]]), 0);
        assert_eq!(answer(&one), None, "a question");
    }

    #[test]
    fn arp_asks_without_an_address_of_its_own() {
        let f = question("10.44.0.1".parse().unwrap(), BOX, 44);
        assert_eq!(f.len(), 64);
        let f = untagged(&f);
        assert_eq!(
            &f[..14],
            &[255, 255, 255, 255, 255, 255, 2, 0, 0, 0, 0, 9, 8, 6]
        );
        assert_eq!(&f[14..22], &[0, 1, 8, 0, 6, 4, 0, 1]);
        assert_eq!(&f[22..28], &BOX);
        assert_eq!(&f[28..38], &[0; 10]);
        assert_eq!(&f[38..42], &[10, 44, 0, 1]);
        // A question is no answer.
        assert_eq!(answer(&f), None);
        // The reply: the gateway's own.
        let mut reply = f.clone();
        reply[21] = 2;
        reply[22..28].copy_from_slice(&GATEWAY);
        reply[28..32].copy_from_slice(&[10, 44, 0, 1]);
        assert_eq!(
            answer(&reply),
            Some(("10.44.0.1".parse().unwrap(), GATEWAY))
        );
        assert_eq!(answer(&reply[..30]), None, "cut off");
        reply[22] = 0xff;
        assert_eq!(answer(&reply), None, "a group");
    }

    #[test]
    fn neighbour_discovery_asks_from_an_address() {
        let address: Ipv6Addr = "fe80::12:3456".parse().unwrap();
        let f = untagged(&question(address.into(), BOX, 44));
        assert_eq!(
            &f[..14],
            &[
                0x33, 0x33, 0xff, 0x12, 0x34, 0x56, 2, 0, 0, 0, 0, 9, 0x86, 0xdd
            ]
        );
        assert_eq!(&f[18..22], &[0, 32, 58, 255]);
        // (From `::` it would say that the box takes the address itself: a
        // gateway that starts gives it up.)
        assert_eq!(f[22..38], link_local(BOX).octets());
        let group: Ipv6Addr = "ff02::1:ff12:3456".parse().unwrap();
        assert_eq!(&f[38..54], &group.octets());
        assert_eq!(f[54], SOLICIT);
        assert_eq!(&f[62..78], &address.octets());
        assert_eq!(f[78..], [&[1, 1][..], &BOX].concat());
        let pseudo = [&f[22..54], &[0, 0, 0, 32, 0, 0, 0, 58]].concat();
        assert_eq!(checksum(&[&pseudo, &f[54..]]), 0);
        assert_eq!(answer(&f), None, "a question");

        let mut advert = f.clone();
        advert[6..12].copy_from_slice(&GATEWAY);
        advert[54] = ADVERT;
        assert_eq!(answer(&advert), Some((address.into(), GATEWAY)));
        // With the MAC address as an option: that one.
        advert.truncate(78);
        advert.extend_from_slice(&[2, 1, 2, 0, 0, 0, 0, 7]);
        assert_eq!(answer(&advert), Some((address.into(), [2, 0, 0, 0, 0, 7])));
        // Routed: not from the segment.
        advert[21] = 64;
        assert_eq!(answer(&advert), None);
    }
}
