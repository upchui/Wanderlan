//! The questions for the MAC address of a gateway (`check_gateway`) as
//! frames for the tunnel to the server, and their answers; and those to a
//! device behind a tunnel ([`question_to`]).
//!
//! The box has no address in the VLAN. By IPv6 it asks from the link-local
//! address that goes with the MAC address it asks from: every stack answers
//! that, and the answer goes there. By IPv4 it asks from [`NOBODY`]. A
//! gateway that filters by the way back (`rp_filter = 1`), or answers only
//! who is in its own subnet (`arp_ignore = 2`, some routers always), keeps
//! silent then: it is asked in the name of a [`Device`] of the VLAN too, as
//! that asks for its gateway itself.
//!
//! Never with an ARP probe (the sender's address 0.0.0.0, RFC 5227), which
//! every gateway answers, nor with a solicitation from `::` (RFC 4862): they
//! say that the box is about to take that address. A device that is just
//! checking whether its own is free gives it up then: a DHCP client gets
//! another one, a system with a fixed one goes without, and every system
//! checks its IPv6 addresses when it starts. A gateway that starts again does
//! so right while the box asks for it all the time (1.5.4 and older asked
//! with a probe), and so does a device behind a tunnel: it is a box that
//! started again, say.
//!
//! A device that has no way to [`NOBODY`] and filters like that is asked in the
//! name of one it does have a way to ([`question_for`]).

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
/// Whom a question of the box comes from in ARP: an address that no node
/// anywhere has (RFC 8880: only the name `ipv4only.arpa`
/// has it), so what the device notes of it does no harm. Not that of the router of
/// the breakouts ([`crate::breakout::ROUTER_ADDRESS`]): a box with a breakout
/// has that itself and answers nobody who asks from it, and the devices there
/// know it with the MAC address of their router.
pub const NOBODY: Ipv4Addr = Ipv4Addr::new(192, 0, 0, 170);
/// What a question in the name of a device has where the MAC address of who
/// answers would be: nothing reads that in a request (RFC 826), but the
/// programs that learn the devices know the question by it
/// ([`crate::sys::neigh`]). Its frame comes from the box, so they would take
/// the MAC address of the box for that of the device.
pub const IN_ITS_NAME: [u8; 6] = *b"\x02asked";
/// Neighbour solicitation, and advertisement.
const SOLICIT: u8 = 135;
pub const ADVERT: u8 = 136;

/// A device of the VLAN behind this box, in whose name a gateway is asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Device {
    /// Its MAC address,
    pub mac: [u8; 6],
    /// and its own IPv4 address.
    pub address: Ipv4Addr,
}

impl Device {
    /// The device with these, where a question may come from it: an address
    /// that one device has and that is no other's by its kind (none, a
    /// group, everyone, the link-local ones, which each takes by itself).
    pub fn new(mac: [u8; 6], address: Ipv4Addr) -> Option<Self> {
        let one = mac[0] & 1 == 0 && mac != [0; 6];
        let [first, ..] = address.octets();
        let usable = !matches!(first, 0 | 127 | 224..)
            && !address.is_link_local()
            && address != NOBODY
            && address != crate::breakout::ROUTER_ADDRESS;
        (one && usable).then_some(Self { mac, address })
    }
}

/// The question for the MAC address of `address`: from `source` (a MAC
/// address of this box only), tagged with VLAN `vid`. By IPv4 from
/// [`NOBODY`].
pub fn question(address: IpAddr, source: [u8; 6], vid: u16) -> Vec<u8> {
    match address {
        IpAddr::V4(v4) => arp([0xff; 6], source, (source, NOBODY), v4, vid),
        IpAddr::V6(v6) => {
            // To the group of the address, and its MAC address.
            let [.., x, y, z] = v6.octets();
            let group = [0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff, x, y, z];
            let to = ([0x33, 0x33, 0xff, x, y, z], group.into());
            solicitation(to, (source, link_local(source)), v6, vid)
        }
    }
}

/// The question for `address` in the name of `device`, as that asks itself:
/// the answer goes to it, through the tunnel of this box. (The frame is from
/// `source` all the same: a bridge on the way learns no other place of the
/// device from it.)
pub fn question_as(address: Ipv4Addr, device: Device, source: [u8; 6], vid: u16) -> Vec<u8> {
    let sender = (device.mac, device.address);
    arp([0xff; 6], source, sender, address, vid)
}

/// The question for `address` to the device with the MAC address `mac` alone,
/// which had it lately: only its own answer says where it is now. From
/// [`NOBODY`], or from the link-local address that goes with `source`.
pub fn question_to(address: IpAddr, mac: [u8; 6], source: [u8; 6], vid: u16) -> Vec<u8> {
    match address {
        IpAddr::V4(v4) => arp(mac, source, (source, NOBODY), v4, vid),
        IpAddr::V6(v6) => solicitation((mac, v6), (source, link_local(source)), v6, vid),
    }
}

/// The same for a device that answers nobody it has no way to: in the name
/// of `other`, a device that is in its network with this address and this MAC
/// address, so that what it notes is true. The answer goes there, past the
/// bridge of this box on its way. The frame itself comes from `source` as
/// ever: no bridge or switch learns the MAC address of `other` from it, where
/// it may have moved meanwhile. The other boxes learn nothing from it
/// ([`IN_ITS_NAME`]); those with 1.5.4 and older do.
pub fn question_for(
    address: Ipv4Addr,
    mac: [u8; 6],
    other: ([u8; 6], Ipv4Addr),
    source: [u8; 6],
    vid: u16,
) -> Vec<u8> {
    arp(mac, source, other, address, vid)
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

/// The ARP request for `address` to the MAC address `to`, in a frame from
/// `source`: who asks, by its MAC and its own address.
fn arp(
    to: [u8; 6],
    source: [u8; 6],
    (asks, sender): ([u8; 6], Ipv4Addr),
    address: Ipv4Addr,
    vid: u16,
) -> Vec<u8> {
    let mut f = ethernet(to, source, vid, ETH_ARP);
    f.extend_from_slice(&ARP_START);
    f.extend_from_slice(&[6, 4, 0, 1]);
    f.extend_from_slice(&asks);
    f.extend_from_slice(&sender.octets());
    f.extend_from_slice(if asks == source {
        &[0; 6]
    } else {
        &IN_ITS_NAME
    });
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

/// Who asked, where `frame` is an answer in ARP ([`answer`]): its MAC
/// address.
pub fn asked_by(frame: &[u8]) -> Option<[u8; 6]> {
    let arp = frame.get(12..14)? == ETH_ARP.to_be_bytes();
    (arp).then(|| frame.get(32..38)?.try_into().ok()).flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    const BOX: [u8; 6] = [2, 0, 0, 0, 0, 9];
    const GATEWAY: [u8; 6] = [2, 0, 0, 0, 0, 1];
    const DEVICE: Device = Device {
        mac: [2, 0, 0, 0, 0, 5],
        address: Ipv4Addr::new(10, 44, 0, 5),
    };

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
        // In the name of another device: its address and its MAC address,
        // which are true of it, in a frame from the box.
        let (other, named) = ([2, 0, 0, 0, 0, 7], Ipv4Addr::new(10, 44, 0, 7));
        let one = untagged(&question_for(address, GATEWAY, (other, named), BOX, 44));
        let arp = Arp::parse(&one).unwrap();
        assert_eq!(one[..12], [GATEWAY, BOX].concat());
        assert_eq!((arp.mac, arp.from, arp.about), (other, named, address));
        assert_eq!(check.taken(&arp), None);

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

    /// A gateway that starts again checks whether its address is free, right
    /// while the box asks for it: no question says that it is not, whoever
    /// it comes from (up to 1.5.4 it was a probe, and the gateway gave its
    /// address up). By IPv6 neither: from an address, not from `::`.
    #[test]
    fn a_gateway_that_starts_keeps_its_address() {
        use crate::boxif::arp::{Arp, Check};
        let address = Ipv4Addr::new(10, 44, 0, 1);
        let check = Check::new(address, GATEWAY, std::time::Instant::now());
        for (one, mac, from) in [
            (question(address.into(), BOX, 44), BOX, NOBODY),
            (
                question_as(address, DEVICE, BOX, 44),
                DEVICE.mac,
                DEVICE.address,
            ),
        ] {
            let one = untagged(&one);
            let arp = Arp::parse(&one).unwrap();
            assert_eq!(check.taken(&arp), None);
            assert_eq!((arp.mac, arp.from, arp.about), (mac, from, address));
            // The frame is this box's, to all.
            assert_eq!(one[..12], [[0xff; 6], BOX].concat());
        }
        let v6 = untagged(&question("fe80::1".parse().unwrap(), BOX, 44));
        assert_ne!(v6[22..38], [0; 16]);
    }

    /// In whose name a gateway is asked: a device with an address of its
    /// own, not everyone's.
    #[test]
    fn a_device_that_asks_has_an_address_of_its_own() {
        let mac = DEVICE.mac;
        assert_eq!(Device::new(mac, DEVICE.address), Some(DEVICE));
        for address in [
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::BROADCAST,
            Ipv4Addr::LOCALHOST,
            NOBODY,
            crate::breakout::ROUTER_ADDRESS,
            [169, 254, 1, 2].into(),
            [224, 0, 0, 1].into(),
        ] {
            assert_eq!(Device::new(mac, address), None, "{address}");
        }
        for mac in [[0; 6], [0xff; 6], [1, 0, 0x5e, 0, 0, 1]] {
            assert_eq!(Device::new(mac, DEVICE.address), None, "{mac:?}");
        }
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
        assert_eq!(&f[28..32], &NOBODY.octets());
        assert_eq!(&f[32..38], &[0; 6]);
        assert_eq!(&f[38..42], &[10, 44, 0, 1]);
        // A question is no answer.
        assert_eq!(answer(&f), None);
        // The reply: the gateway's own.
        let mut reply = f.clone();
        reply[21] = 2;
        reply[22..28].copy_from_slice(&GATEWAY);
        reply[28..32].copy_from_slice(&[10, 44, 0, 1]);
        reply[32..38].copy_from_slice(&DEVICE.mac);
        assert_eq!(asked_by(&reply), Some(DEVICE.mac));
        assert_eq!(asked_by(&reply[..34]), None);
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
