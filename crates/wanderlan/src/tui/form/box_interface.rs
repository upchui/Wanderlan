//! The form of a box interface (`[interfaces.<VLAN>]` in `local.toml`): an
//! address of this box itself in a VLAN.

use wanderlan_core::boxif;
use wanderlan_core::config::{
    BoxInterface, BoxIpv4, BoxIpv6, BoxMac, FieldPath, NATIVE_VID, Network,
};
use wanderlan_core::identity::SiteId;

use super::{Field, Form, FormKind, parse_vid};
use crate::tui::draft::Draft;
use crate::tui::format;

/// Where a box interface is: the peer whose tunnel has the trunk of its own
/// (`None`: the trunk of the network), and the VLAN.
pub type BoxPlace = (Option<SiteId>, u16);

/// What a form of a box interface edits, and what its texts say of the
/// network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoxForm {
    /// Where it is now; `None` adds one.
    pub old: Option<BoxPlace>,
    /// The name of the network.
    pub network: String,
    /// The tag of the network in interface names.
    pub tag: char,
    /// The MAC address it has now.
    pub mac: Option<String>,
}

/// The trunk of the network, in the choice of the trunk.
const NETWORK_TRUNK: &str = "of the network";
const DERIVED: &str = "derived";
const RANDOM: &str = "random";
const MANUAL: &str = "manual";
const STATIC: &str = "static";
const DHCP: &str = "dhcp";
const SLAAC: &str = "slaac";
const OFF: &str = "off";

const ADDRESS_HINT: &str = "with the prefix of the subnet, e.g. 192.0.2.57/24";
const ADDRESS6_HINT: &str = "with the prefix of the subnet, e.g. 2001:db8:10::57/64";
const ALLOW_HINT: &str = "what the VLAN reaches on this box: ssh, ping, http, https, snmp, \
                          tcp/8443, udp/5000-5010; none: nothing";
const ALLOW_FROM_HINT: &str =
    "only these senders, e.g. 192.0.2.10/32; empty: all the box answers there";

/// The trunk of the tunnel to `peer`, in the choice of the trunk.
fn trunk_label(network: &Network, peer: SiteId) -> String {
    format!("of the tunnel to {}", network.label(peer))
}

/// A list of the interface as the form shows it: nothing for an empty one.
fn list_text(i: &BoxInterface, key: &str) -> String {
    match i.show(key).as_str() {
        "none" => String::new(),
        text => text.replace(',', ", "),
    }
}

/// A gateway as entered, or nothing.
fn gateway_text(i: &BoxInterface, key: &str) -> String {
    match i.show(key).as_str() {
        "auto" => String::new(),
        text => text.to_string(),
    }
}

fn options(list: &[&str]) -> Vec<String> {
    list.iter().map(|o| (*o).to_string()).collect()
}

impl Form {
    /// Form for an address of this box in a VLAN, as `form` says; a new one
    /// in VLAN `vid`, if the caller has one.
    pub fn box_interface(draft: &Draft, form: BoxForm, vid: Option<u16>) -> Self {
        let existing = form
            .old
            .and_then(|(tunnel, vid)| draft.local.box_interface(tunnel, vid))
            .cloned();
        let tunnel = form.old.and_then(|(tunnel, _)| tunnel);
        let vid = form.old.map(|(_, vid)| vid).or(vid);
        let i = existing.unwrap_or_default();
        let mut fields = Vec::new();
        // Only with a trunk of its own somewhere is there a choice.
        let mut trunks = vec![NETWORK_TRUNK.to_string()];
        let own = draft.local.tunnel_trunks.keys().copied();
        for peer in own.chain(tunnel) {
            let label = trunk_label(&draft.network, peer);
            if !trunks.contains(&label) {
                trunks.push(label);
            }
        }
        if trunks.len() > 1 {
            let now = tunnel.map_or_else(
                || NETWORK_TRUNK.to_string(),
                |peer| trunk_label(&draft.network, peer),
            );
            fields.push(Field::choice(
                "trunk",
                "Trunk",
                "a tunnel with a trunk of its own has the VLANs on that trunk for itself",
                trunks,
                &now,
            ));
        }
        let mac = match i.mac {
            BoxMac::Derived => DERIVED,
            BoxMac::Random(_) => RANDOM,
            BoxMac::Manual(_) => MANUAL,
        };
        let manual = match i.mac {
            BoxMac::Manual(_) => i.mac.to_string(),
            _ => String::new(),
        };
        let (ipv4, address) = match i.ipv4 {
            BoxIpv4::Dhcp => (DHCP, String::new()),
            BoxIpv4::Static(net) => (STATIC, net.to_string()),
            BoxIpv4::Off => (OFF, String::new()),
        };
        let (ipv6, address6) = match i.ipv6 {
            BoxIpv6::Off => (OFF, String::new()),
            BoxIpv6::Slaac => (SLAAC, String::new()),
            BoxIpv6::Static(net) => (STATIC, net.to_string()),
        };
        fields.extend([
            Field::text(
                "vlan",
                "VLAN",
                "",
                vid.map(format::vlan_id).unwrap_or_default(),
            ),
            Field::text("allow", "Services", ALLOW_HINT, list_text(&i, "allow")),
            Field::text(
                "allow_from",
                "Only from",
                ALLOW_FROM_HINT,
                list_text(&i, "allow_from"),
            ),
            Field::choice("mac", "MAC", "", options(&[DERIVED, RANDOM, MANUAL]), mac),
            Field::text("mac_address", "MAC address", "", manual),
            Field::choice(
                "ipv4",
                "IPv4",
                "dhcp: from the DHCP server of the VLAN; static: the one entered below",
                options(&[DHCP, STATIC, OFF]),
                ipv4,
            ),
            Field::text("address", "IPv4 address", "", address),
            Field::text("gateway", "IPv4 gateway", "", gateway_text(&i, "gateway")),
            Field::choice(
                "ipv6",
                "IPv6",
                "slaac: from the router advertisements of the VLAN; static: entered below",
                options(&[OFF, SLAAC, STATIC]),
                ipv6,
            ),
            Field::text("address6", "IPv6 address", "", address6),
            Field::text("gateway6", "IPv6 gateway", "", gateway_text(&i, "gateway6")),
            Field::text("routes", "Other networks", "", list_text(&i, "routes")),
            Field::choice(
                "default_route",
                "Default route",
                "on: what this box itself opens to everywhere else leaves here too; the tunnels \
                 always keep the uplink",
                options(&[OFF, "on"]),
                &i.show("default_route"),
            ),
            Field::text(
                "dns",
                "DNS servers",
                "empty: those DHCP names; asked only for the domains below",
                list_text(&i, "dns"),
            ),
            Field::text(
                "dns_domains",
                "DNS domains",
                "e.g. example.com: only names in them are asked there; empty: none",
                list_text(&i, "dns_domains"),
            ),
        ]);
        let title = match form.old {
            Some((tunnel, vid)) => format!(
                "Address of this box in VLAN {} ({})",
                format::vlan_id(vid),
                boxif::names(form.tag, tunnel, vid).0
            ),
            None => "New address of this box in a VLAN".to_string(),
        };
        Self::new(FormKind::BoxInterface(form), title, fields, draft)
    }

    /// The trunk chosen in the form; `None`: that of the network.
    fn box_tunnel(&self, draft: &Draft) -> Option<SiteId> {
        let chosen = self.value("trunk");
        let old = match &self.kind {
            FormKind::BoxInterface(form) => form.old.and_then(|(tunnel, _)| tunnel),
            _ => None,
        };
        draft
            .local
            .tunnel_trunks
            .keys()
            .copied()
            .chain(old)
            .find(|peer| trunk_label(&draft.network, *peer) == chosen)
    }

    /// The VLAN entered.
    fn box_vid(&self) -> Result<u16, String> {
        match self.value("vlan").as_str() {
            "native" => Ok(NATIVE_VID),
            text => parse_vid(text),
        }
    }

    /// Where the interface of the form is once saved, if the VLAN is one.
    pub fn box_place(&self, draft: &Draft) -> Option<BoxPlace> {
        Some((self.box_tunnel(draft), self.box_vid().ok()?))
    }

    /// The path of the setting `key` of the interface (of its table:
    /// empty), as the diagnostics name it.
    pub(super) fn box_path(&self, key: &str, draft: &Draft) -> FieldPath {
        let vid = self.box_vid().unwrap_or_default();
        let table = match self.box_tunnel(draft) {
            None => format!("interfaces.{vid}"),
            Some(peer) => format!("tunnels.{peer}.interfaces.{vid}"),
        };
        let chosen = |field: &str, value: &str| self.value(field) == value;
        // What is wrong with an address is said where it was entered.
        let key = match key {
            "" | "vlan" => return FieldPath::local(&table),
            "mac" if chosen("mac", MANUAL) => "-",
            "ipv4" if chosen("ipv4", STATIC) => "-",
            "ipv6" if chosen("ipv6", STATIC) => "-",
            "mac_address" => "mac",
            "address" => "ipv4",
            "address6" => "ipv6",
            "trunk" => "-",
            key => key,
        };
        FieldPath::local(&format!("{table}.{key}"))
    }

    /// The fields that follow from others, and the texts that say what the
    /// choice means.
    pub(super) fn update_box_interface(&mut self) {
        let FormKind::BoxInterface(form) = self.kind.clone() else {
            return;
        };
        // The peer is not known here (without the draft): its trunk by the
        // label, its part of the name only for the one there is.
        let trunk = self.value("trunk");
        let of_network = trunk.is_empty() || trunk == NETWORK_TRUNK;
        let place = match self.box_vid() {
            Err(_) => "a VLAN of the network (1-4094), or native for the untagged one".to_string(),
            Ok(vid) => {
                let name = match form.old {
                    Some((Some(peer), _)) if !of_network => {
                        Some(boxif::names(form.tag, Some(peer), vid).0)
                    }
                    _ if of_network => Some(boxif::names(form.tag, None, vid).0),
                    _ => None,
                };
                let at = if of_network {
                    String::new()
                } else {
                    format!(", trunk {trunk}")
                };
                let called = name.map_or_else(String::new, |n| format!("; the interface is {n}"));
                format!("in the network {}{at}{called}", form.network)
            }
        };
        let now = form
            .mac
            .map(|mac| format!("; now {mac}"))
            .unwrap_or_default();
        let mac = self.value("mac");
        let mac_hint = match mac.as_str() {
            DERIVED => format!(
                "computed from this box (machine id and serial number) and the VLAN: the same \
                 after a restart or a new installation of the package, another one on other \
                 hardware{now}"
            ),
            RANDOM => format!("drawn once and kept in local.toml{now}"),
            _ => "entered below".to_string(),
        };
        let (ipv4, ipv6) = (self.value("ipv4"), self.value("ipv6"));
        let default_route = self.value("default_route") == "on";
        let routed = !self.value("routes").is_empty() || default_route;
        let gateway = |how: &str, from: &str| match how {
            OFF => String::new(),
            STATIC if routed => format!("the gateway of the VLAN{from}"),
            STATIC => "only for other networks and the default route below".to_string(),
            _ if routed => format!("empty: the one {from}"),
            _ => format!(
                "empty: the one {from}; only for other networks and the default route below"
            ),
        };
        let gateway4 = match ipv4.as_str() {
            STATIC => gateway(STATIC, ", e.g. 192.0.2.1"),
            how => gateway(how, "DHCP names"),
        };
        let gateway6 = match ipv6.as_str() {
            STATIC => gateway(STATIC, ", e.g. fe80::1"),
            how => gateway(how, "that advertises itself"),
        };
        let routes = if default_route {
            "with the default route: senders from everywhere are answered through the gateway"
        } else if routed {
            "reached and answered through the gateway, beside the subnet of the VLAN"
        } else {
            "empty: this box is reachable from the subnet of the VLAN only; networks behind its \
             gateway that are to reach it too, e.g. 198.51.100.0/24"
        };
        let only = |on: bool, hint: &str, why: &str| {
            (
                on,
                if on {
                    hint.to_string()
                } else {
                    why.to_string()
                },
            )
        };
        let set = [
            ("vlan", (true, place)),
            ("mac", (true, mac_hint)),
            (
                "mac_address",
                only(
                    mac == MANUAL,
                    "e.g. 02:00:5e:00:53:01",
                    "only with a manual MAC",
                ),
            ),
            (
                "address",
                only(ipv4 == STATIC, ADDRESS_HINT, "only with static"),
            ),
            ("gateway", only(ipv4 != OFF, &gateway4, "only with IPv4")),
            (
                "address6",
                only(ipv6 == STATIC, ADDRESS6_HINT, "only with static"),
            ),
            ("gateway6", only(ipv6 != OFF, &gateway6, "only with IPv6")),
            ("routes", (true, routes.to_string())),
        ];
        for (key, (enabled, hint)) in set {
            if let Some(field) = self.field_mut(key) {
                field.enabled = enabled;
                field.hint = hint;
            }
        }
    }

    /// Puts the interface of the form into `candidate`, or `None` with the
    /// errors on the fields.
    pub(super) fn build_box_interface(
        &mut self,
        form: &BoxForm,
        draft: &Draft,
        candidate: &mut Draft,
    ) -> Option<()> {
        let old = match form.old {
            Some((tunnel, vid)) => match draft.local.box_interface(tunnel, vid) {
                Some(i) => Some(i.clone()),
                None => {
                    self.gone(&format!("The interface in VLAN {}", format::vlan_id(vid)));
                    return None;
                }
            },
            None => None,
        };
        let mut i = old.unwrap_or_default();
        let drawn = match i.mac {
            BoxMac::Random(_) => i.mac.to_string(),
            _ => RANDOM.to_string(),
        };
        // What each setting is, and the field an error of it belongs to.
        let typed = |choice: &str, text: &str, empty: &str| {
            let text = self.value(text);
            match self.value(choice).as_str() {
                STATIC | MANUAL if text.is_empty() => Err(empty.to_string()),
                STATIC | MANUAL => Ok(text),
                other => Ok(other.to_string()),
            }
        };
        let mac = match self.value("mac").as_str() {
            RANDOM => Ok(drawn),
            _ => typed("mac", "mac_address", "the MAC address is missing"),
        };
        let enabled = |key: &str| {
            if self.field(key).is_some_and(|f| f.enabled) {
                self.value(key)
            } else {
                String::new()
            }
        };
        let given = [
            ("mac", "mac_address", mac),
            (
                "ipv4",
                "address",
                typed("ipv4", "address", "the address is missing"),
            ),
            ("gateway", "gateway", Ok(enabled("gateway"))),
            (
                "ipv6",
                "address6",
                typed("ipv6", "address6", "the address is missing"),
            ),
            ("gateway6", "gateway6", Ok(enabled("gateway6"))),
            ("routes", "routes", Ok(self.value("routes"))),
            (
                "default_route",
                "default_route",
                Ok(self.value("default_route")),
            ),
            ("dns", "dns", Ok(self.value("dns"))),
            ("dns_domains", "dns_domains", Ok(self.value("dns_domains"))),
            ("allow", "allow", Ok(self.value("allow"))),
            ("allow_from", "allow_from", Ok(self.value("allow_from"))),
        ];
        let mut wrong = false;
        for (key, field, text) in given {
            if let Err(e) = text.and_then(|text| i.set(key, &text)) {
                self.set_error(field, e);
                wrong = true;
            }
        }
        let place = match self.box_vid() {
            Ok(vid) => (self.box_tunnel(draft), vid),
            Err(e) => {
                self.set_error("vlan", e);
                return None;
            }
        };
        if wrong {
            return None;
        }
        if form.old != Some(place) && draft.local.box_interface(place.0, place.1).is_some() {
            self.set_error(
                "vlan",
                format!(
                    "this box has an address in VLAN {} already (Enter in the list edits it)",
                    format::vlan_id(place.1)
                ),
            );
            return None;
        }
        if let Some((tunnel, vid)) = form.old {
            candidate.local.set_box_interface(tunnel, vid, None);
        }
        candidate.local.set_box_interface(place.0, place.1, Some(i));
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::Input;
    use super::*;
    use crate::tui::fixtures::{self, draft};

    fn form(draft: &Draft, old: Option<BoxPlace>, vid: Option<u16>) -> Form {
        let form = BoxForm {
            old,
            network: "default".into(),
            tag: 'x',
            mac: None,
        };
        Form::box_interface(draft, form, vid)
    }

    /// Chooses `value` in the choice `key`.
    fn choose(form: &mut Form, key: &str, value: &str, draft: &Draft) {
        if let Input::Choice { options, selected } = &mut form.field_mut(key).unwrap().input {
            *selected = options.iter().position(|o| o == value).unwrap();
        }
        form.revalidate(draft);
    }

    fn hint(form: &Form, key: &str) -> String {
        form.field(key).unwrap().hint.clone()
    }

    #[test]
    fn a_vlan_is_all_a_new_one_needs() {
        let draft = draft();
        let mut empty = form(&draft, None, None);
        assert!(empty.field("trunk").is_none(), "no trunk of its own");
        assert!(empty.submit(&draft).is_none());
        assert!(empty.field("vlan").unwrap().error.is_some());
        let mut form = form(&draft, None, Some(20));
        assert_eq!(
            hint(&form, "vlan"),
            "in the network default; the interface is wlh20"
        );
        assert!(hint(&form, "routes").contains("from the subnet of the VLAN only"));
        let new = form.submit(&draft).unwrap();
        assert_eq!(
            new.local.box_interface(None, 20),
            Some(&BoxInterface::default()),
            "DHCP, ssh and ping, the derived MAC"
        );
    }

    #[test]
    fn an_address_is_asked_for_only_where_one_is_used() {
        let draft = draft();
        let mut form = form(&draft, None, Some(20));
        let enabled = |f: &Form, key: &str| f.field(key).unwrap().enabled;
        assert!(!enabled(&form, "address") && !enabled(&form, "mac_address"));
        assert!(enabled(&form, "gateway") && !enabled(&form, "gateway6"));
        choose(&mut form, "ipv4", STATIC, &draft);
        assert!(enabled(&form, "address"));
        assert!(form.submit(&draft).is_none());
        assert!(form.field("address").unwrap().error.is_some());
        // What is wrong with it is said where it was entered.
        form.set_field_value("address", "192.0.2.0/24", &draft);
        assert!(form.field("address").unwrap().error.is_some());
        assert!(form.field("ipv4").unwrap().error.is_none());
        form.set_field_value("address", "192.0.2.57/24", &draft);
        form.set_field_value("gateway", "192.0.2.1", &draft);
        form.set_field_value("routes", "198.51.100.0/24", &draft);
        form.set_field_value("allow", "ssh, tcp/8443", &draft);
        let new = form.submit(&draft).unwrap();
        let i = new.local.box_interface(None, 20).unwrap();
        assert_eq!(i.show("ipv4"), "192.0.2.57/24");
        assert_eq!(i.show("gateway"), "192.0.2.1");
        assert_eq!(i.show("routes"), "198.51.100.0/24");
        assert_eq!(i.show("allow"), "ssh,tcp/8443");
    }

    #[test]
    fn an_existing_one_keeps_what_the_form_does_not_change() {
        let mut draft = draft();
        let mut i = BoxInterface::default();
        i.set("mac", "random:0a:00:5e:00:53:01").unwrap();
        i.set("dns_domains", "example.com").unwrap();
        draft.local.set_box_interface(None, 20, Some(i.clone()));
        draft
            .local
            .set_box_interface(None, 30, Some(BoxInterface::default()));
        let mut form = form(&draft, Some((None, 20)), None);
        let same = form.submit(&draft).unwrap();
        assert_eq!(same.local.box_interface(None, 20), Some(&i));
        // Not onto another one; to a VLAN of its own it moves.
        form.set_field_value("vlan", "30", &draft);
        assert!(form.submit(&draft).is_none());
        form.set_field_value("vlan", "40", &draft);
        let moved = form.submit(&draft).unwrap();
        assert_eq!(moved.local.box_interface(None, 20), None);
        assert_eq!(moved.local.box_interface(None, 40), Some(&i));
        assert_eq!(form.box_place(&draft), Some((None, 40)));
    }

    #[test]
    fn a_trunk_of_its_own_is_a_choice() {
        let mut draft = draft();
        let office = fixtures::id("office");
        draft
            .local
            .tunnel_trunks
            .insert(office, vec!["ens20".into()]);
        let mut form = form(&draft, None, Some(20));
        let label = trunk_label(&draft.network, office);
        choose(&mut form, "trunk", &label, &draft);
        assert!(hint(&form, "vlan").contains(&label));
        let new = form.submit(&draft).unwrap();
        assert!(new.local.box_interface(Some(office), 20).is_some());
        assert!(new.local.box_interface(None, 20).is_none());
        assert_eq!(form.box_place(&draft), Some((Some(office), 20)));
    }
}
