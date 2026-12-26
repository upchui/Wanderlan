//! What this box looks like from the internet, asked by STUN (RFC 8489):
//! the packet of a question, and what an answer says. An answer comes from a
//! foreign service, perhaps from someone who only claims to be it: its
//! length, the mark of the question and every field are checked, and only an
//! address comes out of it.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Bytes of the transaction id: random in every question, the answer repeats
/// it.
pub const ID_LEN: usize = 12;
/// The transaction id of a question.
pub type Id = [u8; ID_LEN];

/// Bytes of the header, all of a question.
pub const HEADER_LEN: usize = 20;
/// The longest answer read: more no service sends to a bare question, and
/// UDP carries it unsplit.
pub const MAX_ANSWER: usize = 1280;

const BINDING_REQUEST: u16 = 0x0001;
const BINDING_SUCCESS: u16 = 0x0101;
const MAGIC_COOKIE: [u8; 4] = 0x2112_a442_u32.to_be_bytes();
const XOR_MAPPED_ADDRESS: u16 = 0x0020;
const FAMILY_V4: u8 = 1;
const FAMILY_V6: u8 = 2;

/// The question where this box's packets come from, with the mark `id`. It
/// says nothing about the box.
pub fn question(id: &Id) -> [u8; HEADER_LEN] {
    let mut out = [0; HEADER_LEN];
    out[..2].copy_from_slice(&BINDING_REQUEST.to_be_bytes());
    // (Bytes 2 and 3: no attribute follows.)
    out[4..8].copy_from_slice(&MAGIC_COOKIE);
    out[8..].copy_from_slice(id);
    out
}

/// The address an answer to the question `id` gives, `None` for anything
/// that is not one: too short or too long, another length than it says,
/// another mark, an error, cut off within an attribute, or without the
/// address.
pub fn answer(packet: &[u8], id: &Id) -> Option<IpAddr> {
    if packet.len() > MAX_ANSWER {
        return None;
    }
    let (header, mut rest) = packet.split_at_checked(HEADER_LEN)?;
    let length = usize::from(u16::from_be_bytes([header[2], header[3]]));
    if header[..2] != BINDING_SUCCESS.to_be_bytes()
        || header[4..8] != MAGIC_COOKIE
        || header[8..] != *id
        || length != rest.len()
        || !length.is_multiple_of(4)
    {
        return None;
    }
    let mut found = None;
    while !rest.is_empty() {
        let (head, after) = rest.split_at_checked(4)?;
        let kind = u16::from_be_bytes([head[0], head[1]]);
        let len = usize::from(u16::from_be_bytes([head[2], head[3]]));
        let value = after.get(..len)?;
        // (Filled up to four bytes.)
        rest = after.get(len.next_multiple_of(4)..)?;
        // The first one counts, as the standard has it.
        if kind == XOR_MAPPED_ADDRESS && found.is_none() {
            found = Some(unmask(value, id)?);
        }
    }
    found
}

/// The address of an XOR-MAPPED-ADDRESS.
fn unmask(value: &[u8], id: &Id) -> Option<IpAddr> {
    let [_, family, _, _, address @ ..] = value else {
        return None;
    };
    let mut mask = [0; 16];
    mask[..4].copy_from_slice(&MAGIC_COOKIE);
    mask[4..].copy_from_slice(id);
    match *family {
        FAMILY_V4 => {
            let mut a = <[u8; 4]>::try_from(address).ok()?;
            a.iter_mut().zip(mask).for_each(|(a, m)| *a ^= m);
            Some(Ipv4Addr::from(a).into())
        }
        FAMILY_V6 => {
            let mut a = <[u8; 16]>::try_from(address).ok()?;
            a.iter_mut().zip(mask).for_each(|(a, m)| *a ^= m);
            Some(Ipv6Addr::from(a).into())
        }
        _ => None,
    }
}

/// True for an address that a box on the internet can have: not a private
/// one, one of a link, of a group, or one that is set aside. (Those of the
/// documentation count: nobody has them, and the tests need some.)
pub fn is_public(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(a) => {
            let [first, second, third, _] = a.octets();
            let set_aside = first == 0
                || first >= 224
                || (first, second, third) == (192, 0, 0)
                || (first == 198 && (18..20).contains(&second));
            !(set_aside || a.is_loopback() || a.is_link_local() || crate::join::is_private(address))
        }
        // What is given out on the internet (2000::/3).
        IpAddr::V6(a) => a.segments()[0] & 0xe000 == 0x2000,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: Id = [7, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 250];

    /// An answer to the question [`ID`] with `attributes`.
    fn packet(attributes: &[u8]) -> Vec<u8> {
        let mut out = BINDING_SUCCESS.to_be_bytes().to_vec();
        out.extend(u16::try_from(attributes.len()).unwrap().to_be_bytes());
        out.extend(MAGIC_COOKIE);
        out.extend(ID);
        out.extend(attributes);
        out
    }

    fn attribute(kind: u16, value: &[u8]) -> Vec<u8> {
        let mut out = kind.to_be_bytes().to_vec();
        out.extend(u16::try_from(value.len()).unwrap().to_be_bytes());
        out.extend(value);
        out.resize(out.len().next_multiple_of(4), 0);
        out
    }

    /// The attribute with `address`, masked.
    fn mapped(address: &str) -> Vec<u8> {
        let mask: Vec<u8> = MAGIC_COOKIE.iter().chain(&ID).copied().collect();
        let (family, bytes) = match address.parse::<IpAddr>().unwrap() {
            IpAddr::V4(a) => (FAMILY_V4, a.octets().to_vec()),
            IpAddr::V6(a) => (FAMILY_V6, a.octets().to_vec()),
        };
        let mut value = vec![0, family, 0x12, 0x34];
        value.extend(bytes.iter().zip(mask).map(|(a, m)| a ^ m));
        attribute(XOR_MAPPED_ADDRESS, &value)
    }

    #[test]
    fn a_question_says_only_its_mark() {
        let mut expected = vec![0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42];
        expected.extend(ID);
        assert_eq!(question(&ID).to_vec(), expected);
    }

    /// The samples of RFC 5769 (2.2 and 2.3), without what follows the
    /// address there.
    #[test]
    fn the_samples_of_the_standard_read_back() {
        let id: Id = [
            0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34, 0xd6, 0x86, 0xfa, 0x87, 0xdf, 0xae,
        ];
        let sample = |value: &[u8]| {
            let mut p = packet(&attribute(XOR_MAPPED_ADDRESS, value));
            p[8..20].copy_from_slice(&id);
            answer(&p, &id)
        };
        assert_eq!(
            sample(&[0, 1, 0xa1, 0x47, 0xe1, 0x12, 0xa6, 0x43]),
            Some("192.0.2.1".parse().unwrap())
        );
        assert_eq!(
            sample(&[
                0, 2, 0xa1, 0x47, 0x01, 0x13, 0xa9, 0xfa, 0xa5, 0xd3, 0xf1, 0x79, 0xbc, 0x25, 0xf4,
                0xb5, 0xbe, 0xd2, 0xb9, 0xd9
            ]),
            Some("2001:db8:1234:5678:11:2233:4455:6677".parse().unwrap())
        );
    }

    #[test]
    fn an_answer_counts_only_whole_and_with_the_mark_of_its_question() {
        let good = "203.0.113.20";
        let expected = Some(good.parse().unwrap());
        assert_eq!(answer(&packet(&mapped(good)), &ID), expected);
        // Behind another attribute, whose length is no multiple of four.
        let mut software = attribute(0x8022, b"a service");
        software.extend(mapped(good));
        assert_eq!(answer(&packet(&software), &ID), expected);
        // Two: the first.
        let mut two = mapped(good);
        two.extend(mapped("203.0.113.99"));
        assert_eq!(answer(&packet(&two), &ID), expected);

        let mut other_id = ID;
        other_id[11] ^= 1;
        assert_eq!(answer(&packet(&mapped(good)), &other_id), None);
        // Cut off anywhere, or with more behind it than it says.
        let whole = packet(&mapped(good));
        for n in 0..whole.len() {
            assert_eq!(answer(&whole[..n], &ID), None, "{n} bytes");
        }
        let mut longer = whole.clone();
        longer.extend([0; 4]);
        assert_eq!(answer(&longer, &ID), None);
        // No answer but a question, an error, another protocol.
        for (at, value) in [(0, 0), (1, 0x11), (4, 0)] {
            let mut p = whole.clone();
            p[at] = value;
            assert_eq!(answer(&p, &ID), None);
        }
        // An attribute that says it is longer than the packet.
        let mut lying = whole.clone();
        lying[23] = 200;
        assert_eq!(answer(&lying, &ID), None);
        // An address of another length than its family has, no family.
        for value in [
            &[0, 1, 0, 0, 1, 2, 3][..],
            &[0, 2, 0, 0, 1, 2, 3, 4],
            &[0, 3, 0, 0],
            &[0],
        ] {
            let p = packet(&attribute(XOR_MAPPED_ADDRESS, value));
            assert_eq!(answer(&p, &ID), None, "{value:?}");
        }
        assert_eq!(answer(&packet(&[]), &ID), None, "no address");
        // Too long, though every length in it is right.
        let mut long = mapped(good);
        long.extend(attribute(0x8022, &[b'x'; MAX_ANSWER]));
        assert_eq!(answer(&packet(&long), &ID), None);
    }

    #[test]
    fn only_an_address_of_the_internet_is_a_public_one() {
        let public = |a: &str| is_public(a.parse().unwrap());
        for yes in ["203.0.113.20", "8.8.8.8", "100.128.0.1", "2001:db8::1"] {
            assert!(public(yes), "{yes}");
        }
        for no in [
            "0.0.0.0",
            "10.8.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.1.1",
            "172.16.0.1",
            "192.0.0.8",
            "192.168.1.1",
            "198.18.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:203.0.113.20",
            "fd00:8::1",
            "fe80::1",
            "ff02::1",
            "64:ff9b::808:808",
        ] {
            assert!(!public(no), "{no}");
        }
    }
}
