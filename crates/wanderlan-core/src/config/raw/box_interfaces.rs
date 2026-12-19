//! The box interfaces of `local.toml`: `[interfaces.<VLAN>]` and
//! `[tunnels.<site>.interfaces.<VLAN>]`.

use std::collections::BTreeSet;
use std::str::FromStr;

use serde::Deserialize;
use serde_spanned::Spanned;

use super::{FieldPath, Lowering, Ordered};
use crate::config::box_interface::{self, BoxInterface, BoxInterfaces};
use crate::config::vlan::{NATIVE_VID, VID_MAX, VID_MIN};

/// The table of one segment: VLAN in the network (key) = its box interface.
pub(super) type RawBoxInterfaces = Spanned<Ordered<Spanned<RawBoxInterface>>>;

/// One box interface.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawBoxInterface {
    mac: Option<Spanned<String>>,
    ipv4: Option<Spanned<String>>,
    gateway: Option<Spanned<String>>,
    ipv6: Option<Spanned<String>>,
    gateway6: Option<Spanned<String>>,
    routes: Option<Spanned<RawList>>,
    default_route: Option<Spanned<bool>>,
    dns: Option<Spanned<RawList>>,
    dns_domains: Option<Spanned<RawList>>,
    allow: Option<Spanned<RawList>>,
    allow_from: Option<Spanned<RawList>>,
}

/// One entry or a list of them.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum RawList {
    One(String),
    Many(Vec<String>),
}

impl RawList {
    /// The entries, joined as the readers of a list take them. (A single
    /// string may be a list itself: `"ssh, ping"`.)
    fn text(self) -> String {
        match self {
            Self::One(text) => text,
            Self::Many(texts) => texts.join(","),
        }
    }
}

/// The VLAN a table is for: its ID, or `native`.
fn vlan(text: &str) -> Option<u16> {
    let text = text.trim();
    if text == "native" {
        return Some(NATIVE_VID);
    }
    text.parse()
        .ok()
        .filter(|v| (VID_MIN..=VID_MAX).contains(v))
}

/// Reads the box interfaces of one segment; `table` is their path
/// (`interfaces`, `tunnels.<identity>.interfaces`).
pub(super) fn lower(lw: &mut Lowering, table: &str, raw: Option<RawBoxInterfaces>) -> BoxInterfaces {
    let mut out = BoxInterfaces::new();
    let Some(raw) = lw.take(&FieldPath::local(table), raw) else {
        return out;
    };
    for (key, value) in raw.0 {
        let written = FieldPath::local(&format!("{table}.{}", key.get_ref().trim()));
        lw.span(&written, key.span());
        let key = key.into_inner();
        let Some(vid) = vlan(&key) else {
            lw.error(
                written,
                format!(
                    "{table}: \"{key}\" is not a VLAN ID ({VID_MIN}-{VID_MAX}, or native); write e.g. [{table}.10]"
                ),
            );
            continue;
        };
        let path = format!("{table}.{vid}");
        lw.span(&FieldPath::local(&path), value.span());
        let interface = interface(lw, &path, vid, value.into_inner());
        if out.insert(vid, interface).is_some() {
            lw.error(
                written,
                format!("{table}: VLAN {vid} is listed twice (by its number and as native)"),
            );
        }
    }
    out
}

fn interface(lw: &mut Lowering, path: &str, vid: u16, raw: RawBoxInterface) -> BoxInterface {
    let default = BoxInterface::default();
    // Reads one key with `read`; an error names the key.
    let mut read = Reader { lw, path, vid };
    BoxInterface {
        mac: read.value("mac", raw.mac).unwrap_or(default.mac),
        ipv4: read.value("ipv4", raw.ipv4).unwrap_or(default.ipv4),
        gateway: read.address("gateway", raw.gateway, "IPv4"),
        ipv6: read.value("ipv6", raw.ipv6).unwrap_or(default.ipv6),
        gateway6: read.address("gateway6", raw.gateway6, "IPv6"),
        routes: read
            .list("routes", raw.routes, box_interface::parse_networks)
            .unwrap_or_else(BTreeSet::new),
        default_route: read
            .lw
            .take(
                &FieldPath::local(&format!("{path}.default_route")),
                raw.default_route,
            )
            .unwrap_or_default(),
        dns: read
            .list("dns", raw.dns, box_interface::parse_servers)
            .unwrap_or_default(),
        dns_domains: read
            .list("dns_domains", raw.dns_domains, box_interface::parse_domains)
            .unwrap_or_default(),
        allow: read
            .list("allow", raw.allow, box_interface::parse_services)
            .unwrap_or(default.allow),
        allow_from: read
            .list("allow_from", raw.allow_from, box_interface::parse_networks)
            .unwrap_or_default(),
    }
}

/// Reads the keys of one box interface.
struct Reader<'a> {
    lw: &'a mut Lowering,
    path: &'a str,
    vid: u16,
}

impl Reader<'_> {
    fn text(&mut self, key: &str, raw: Option<Spanned<String>>) -> Option<(FieldPath, String)> {
        let path = FieldPath::local(&format!("{}.{key}", self.path));
        self.lw.take(&path, raw).map(|text| (path, text))
    }

    fn wrong(&mut self, path: FieldPath, key: &str, why: &str) {
        let vid = self.vid;
        self.lw
            .error(path, format!("the interface of VLAN {vid}: {key}: {why}"));
    }

    fn value<T: FromStr<Err = String>>(
        &mut self,
        key: &str,
        raw: Option<Spanned<String>>,
    ) -> Option<T> {
        let (path, text) = self.text(key, raw)?;
        match text.parse() {
            Ok(value) => Some(value),
            Err(why) => {
                self.wrong(path, key, &why);
                None
            }
        }
    }

    fn address<T: FromStr>(
        &mut self,
        key: &str,
        raw: Option<Spanned<String>>,
        family: &str,
    ) -> Option<T> {
        let (path, text) = self.text(key, raw)?;
        let address = text.trim().parse().ok();
        if address.is_none() {
            self.wrong(path, key, &format!("\"{text}\" is not an {family} address"));
        }
        address
    }

    fn list<T>(
        &mut self,
        key: &str,
        raw: Option<Spanned<RawList>>,
        parse: fn(&str) -> Result<T, String>,
    ) -> Option<T> {
        let path = FieldPath::local(&format!("{}.{key}", self.path));
        let list = self.lw.take(&path, raw)?;
        match parse(&list.text()) {
            Ok(value) => Some(value),
            Err(why) => {
                self.wrong(path, key, &why);
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::config::{BoxInterface, BoxIpv4, BoxIpv6, BoxMac, Local, parse_local, show_list};
    use crate::identity::SiteId;

    fn local(text: &str) -> Local {
        parse_local(text, None).unwrap().local
    }

    fn errors(text: &str) -> Vec<String> {
        parse_local(text, None)
            .unwrap_err()
            .into_iter()
            .map(|d| d.to_string())
            .collect()
    }

    #[test]
    fn an_empty_table_is_dhcp_with_ssh_and_ping() {
        let local = local("[interfaces.10]\n");
        assert_eq!(local.interfaces[&10], BoxInterface::default());
        assert_eq!(show_list(&local.interfaces[&10].allow), "ssh,ping");
    }

    #[test]
    fn every_key_is_read_and_written_back() {
        let id = SiteId::provisional("hq");
        let text = format!(
            r#"
[interfaces.native]
[interfaces.10]
mac = "random:da:4c:31:7e:05:9b"
ipv4 = "192.0.2.57/24"
gateway = "192.0.2.1"
ipv6 = "2001:db8:10::57/64"
gateway6 = "fe80::1"
routes = ["198.51.100.0/24", "2001:db8:20::/64"]
default_route = true
dns = ["192.0.2.1", "2001:db8:10::1"]
dns_domains = ["corp.example"]
allow = ["ssh", "tcp/8443"]
allow_from = "192.0.2.0/28, 198.51.100.7"
[tunnels."{id}".interfaces.30]
ipv6 = "slaac"
allow = []
"#
        );
        let read = local(&text);
        assert_eq!(read.interfaces.keys().collect::<Vec<_>>(), [&1, &10]);
        let i = &read.interfaces[&10];
        assert_eq!(
            i.mac,
            BoxMac::Random(Some([0xda, 0x4c, 0x31, 0x7e, 0x05, 0x9b]))
        );
        assert_eq!(i.ipv4, BoxIpv4::Static("192.0.2.57/24".parse().unwrap()));
        assert_eq!(show_list(&i.routes), "198.51.100.0/24,2001:db8:20::/64");
        assert_eq!(show_list(&i.allow), "ssh,tcp/8443");
        assert_eq!(show_list(&i.allow_from), "192.0.2.0/28,198.51.100.7/32");
        assert!(i.default_route);
        let own = &read.tunnel_interfaces[&id][&30];
        assert_eq!(own.ipv6, BoxIpv6::Slaac);
        assert!(own.allow.is_empty(), "an empty list opens nothing");

        let written = crate::config::render_local(&read);
        assert_eq!(local(&written), read, "{written}");
        assert_eq!(
            read.box_interfaces()
                .map(|(tunnel, vid, _)| (tunnel, vid))
                .collect::<Vec<_>>(),
            [(None, 1), (None, 10), (Some(id), 30)]
        );
    }

    #[test]
    fn the_errors_name_the_vlan_and_the_key() {
        let e = errors("[interfaces.10]\nipv4 = \"192.0.2.57\"\nallow = [\"telnet\"]\n");
        assert_eq!(e.len(), 2, "{e:?}");
        assert!(e[0].contains("VLAN 10: ipv4"), "{e:?}");
        assert!(e[0].contains(":2"), "the line: {e:?}");
        assert!(e[1].contains("VLAN 10: allow"), "{e:?}");
        let e = errors("[interfaces.4095]\n");
        assert!(e[0].contains("\"4095\" is not a VLAN ID"), "{e:?}");
        let e = errors("[interfaces.1]\n[interfaces.native]\n");
        assert!(e[0].contains("listed twice"), "{e:?}");
        let e = errors("[interfaces.10]\naddress = \"192.0.2.57/24\"\n");
        assert!(e[0].contains("address"), "{e:?}");
    }

    #[test]
    fn a_random_mac_is_drawn_once() {
        let mut read = local("[interfaces.10]\nmac = \"random\"\n[interfaces.20]\n");
        let draw = || [0xda, 1, 2, 3, 4, 5];
        assert!(read.draw_macs(draw));
        assert!(!read.draw_macs(draw));
        assert_eq!(read.interfaces[&20].mac, BoxMac::Derived);
        let written = crate::config::render_local(&read);
        assert!(
            written.contains("mac = \"random:da:01:02:03:04:05\""),
            "{written}"
        );
    }
}
