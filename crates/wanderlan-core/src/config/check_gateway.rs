//! `check_gateway` of a breakout: the gateways of the VLAN at the server
//! site whose firewall the breakout check asks.

use std::fmt;
use std::net::IpAddr;

/// One of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Gateway {
    /// By its address in the VLAN: the box asks for its MAC address through
    /// the tunnel to the server.
    Address(IpAddr),
    /// By its MAC address: nothing is asked.
    Mac([u8; 6]),
}

impl Gateway {
    /// From an address or a MAC address as written.
    pub fn parse(text: &str) -> Result<Self, String> {
        let text = text.trim();
        if let Some(mac) = crate::breakout::parse_mac(text) {
            return if mac[0] & 1 == 1 || mac == [0; 6] {
                Err(format!("\"{text}\" is not the MAC address of one device"))
            } else {
                Ok(Self::Mac(mac))
            };
        }
        let Ok(address) = text.parse::<IpAddr>() else {
            return Err(format!(
                "\"{text}\" is neither an address nor a MAC address"
            ));
        };
        let broadcast = matches!(address, IpAddr::V4(v4) if v4.is_broadcast());
        if broadcast || address.is_multicast() || address.is_unspecified() || address.is_loopback()
        {
            return Err(format!("\"{text}\" is not the address of a gateway"));
        }
        Ok(Self::Address(address))
    }
}

impl fmt::Display for Gateway {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Address(address) => address.fmt(f),
            Self::Mac(mac) => f.write_str(&crate::breakout::mac_text(mac)),
        }
    }
}

/// `check_gateway`: the gateways in their order. The tests go to the first
/// one of their family; an answer counts from each of them (a pair of
/// firewalls with one shared address answers with the addresses of its
/// own: all of them belong here). None: every device's own gateway, any
/// answer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CheckGateway {
    list: [Option<Gateway>; Self::MAX],
}

impl CheckGateway {
    /// The most gateways of one breakout.
    pub const MAX: usize = 8;

    /// The gateways of `words`, each once.
    pub fn from_words<'a>(words: impl IntoIterator<Item = &'a str>) -> Result<Self, String> {
        let mut out = Self::default();
        let mut free = 0;
        for word in words {
            let gateway = Gateway::parse(word)?;
            if out.iter().any(|g| g == gateway) {
                continue;
            }
            let Some(place) = out.list.get_mut(free) else {
                return Err(format!("at most {} gateways", Self::MAX));
            };
            *place = Some(gateway);
            free += 1;
        }
        Ok(out)
    }

    /// From a list with commas, as a command line and a form have it; none
    /// for an empty text and for `none`.
    pub fn parse(text: &str) -> Result<Self, String> {
        let text = text.trim();
        if text == "none" {
            return Ok(Self::default());
        }
        Self::from_words(text.split(',').map(str::trim).filter(|w| !w.is_empty()))
    }

    /// Some are named.
    pub fn is_set(&self) -> bool {
        self.list[0].is_some()
    }

    /// Them, in their order.
    pub fn iter(&self) -> impl Iterator<Item = Gateway> + '_ {
        self.list.iter().copied().flatten()
    }

    /// Those named by an address.
    pub fn addresses(&self) -> impl Iterator<Item = IpAddr> + '_ {
        self.iter().filter_map(|g| match g {
            Gateway::Address(address) => Some(address),
            Gateway::Mac(_) => None,
        })
    }

    /// Those named by a MAC address.
    pub fn macs(&self) -> impl Iterator<Item = [u8; 6]> + '_ {
        self.iter().filter_map(|g| match g {
            Gateway::Mac(mac) => Some(mac),
            Gateway::Address(_) => None,
        })
    }
}

/// With commas, as [`CheckGateway::parse`] reads it.
impl fmt::Display for CheckGateway {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (n, gateway) in self.iter().enumerate() {
            if n > 0 {
                f.write_str(", ")?;
            }
            gateway.fmt(f)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gateways_are_read_and_written() {
        let text = "10.20.0.1, fe80::1, 02:00:5e:00:01:0a";
        let gateways = CheckGateway::parse(text).unwrap();
        assert_eq!(gateways.to_string(), text);
        assert!(gateways.is_set());
        assert_eq!(gateways.addresses().count(), 2);
        assert_eq!(
            gateways.macs().collect::<Vec<_>>(),
            [[2, 0, 0x5e, 0, 1, 10]]
        );
        // Each once, in its place.
        let twice = CheckGateway::parse("10.20.0.1,10.20.0.1 ,fe80::1,").unwrap();
        assert_eq!(twice.to_string(), "10.20.0.1, fe80::1");
        for none in ["", " ", "none"] {
            let none = CheckGateway::parse(none).unwrap();
            assert!(!none.is_set());
            assert_eq!(none, CheckGateway::default());
            assert_eq!(none.to_string(), "");
        }
    }

    #[test]
    fn what_is_no_gateway_is_refused() {
        for (text, message) in [
            (
                "gateway",
                "\"gateway\" is neither an address nor a MAC address",
            ),
            ("10.20.0.0/24", "neither an address"),
            ("224.0.0.1", "not the address of a gateway"),
            ("255.255.255.255", "not the address of a gateway"),
            ("0.0.0.0", "not the address of a gateway"),
            ("ff02::1", "not the address of a gateway"),
            ("ff:ff:ff:ff:ff:ff", "not the MAC address of one device"),
            ("01:00:5e:00:00:01", "not the MAC address of one device"),
            ("00:00:00:00:00:00", "not the MAC address of one device"),
        ] {
            let err = CheckGateway::parse(text).unwrap_err();
            assert!(err.contains(message), "{text}: {err}");
        }
        let many: Vec<String> = (1..=9).map(|n| format!("10.20.0.{n}")).collect();
        assert!(CheckGateway::parse(&many[..8].join(",")).is_ok());
        assert_eq!(
            CheckGateway::parse(&many.join(",")).unwrap_err(),
            "at most 8 gateways"
        );
    }
}
