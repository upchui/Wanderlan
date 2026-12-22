//! The filter of the box interfaces: what their VLANs reach on the box.
//!
//! The table `netdev wanderlan-box` has two chains per interface, at the
//! ingress and egress hook of that device alone. So the packets of the
//! tunnels never see a rule of it, and it needs no connection tracking,
//! which would be switched on for the whole box:
//!
//! * TCP: what is no first packet of a connection (`SYN` without `ACK`) may
//!   come in. The box answers such a packet of no connection with a reset.
//! * UDP: what the box sends is noted (who to, both ports) for
//!   [`ASKED`]; an answer from there to there may come in.
//! * ICMP: echo replies and errors may come in.
//!
//! Only from the networks the box can answer through this interface, and
//! only to the address of the interface. The daemon takes DHCP and the
//! router advertisements from packet sockets, which see a frame before the
//! filter.
//!
//! The table `inet wanderlan-box` keeps packets from being forwarded from
//! or to a box interface, also where another program translates addresses
//! (a port Docker publishes). The table `arp wanderlan-box` keeps the other
//! interfaces from answering for the address of one ([`arp_body`]); a
//! kernel without that family goes without.

use std::collections::BTreeSet;
use std::fmt::{Display, Write as _};
use std::net::{IpAddr, Ipv6Addr};

use ipnet::IpNet;

use super::route::Live;
use super::{BoxSpec, Common};
use crate::config::BoxService;

/// The name of the tables (families netdev, inet and arp).
pub const TABLE: &str = "wanderlan-box";
/// Start of the comment of the tables; the hash of their rules follows.
pub const COMMENT_PREFIX: &str = "wanderlan box ";
/// How long an answer to a UDP packet of the box may take.
pub const ASKED: &str = "60s";
/// UDP packets of the box per interface and family noted at a time (the
/// next ones are sent, but their answers do not come in).
const ASKED_MAX: usize = 4096;

/// The filter with its tables, from [`script`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Filter {
    /// The hash of the tables `netdev` and `inet`.
    pub hash: String,
    /// The script of `nft -f` that puts them in place in one go.
    pub script: String,
    /// The hash of the table `arp`.
    pub arp_hash: String,
    /// Its script.
    pub arp_script: String,
}

/// The name of an interface in the names of its chains and sets.
fn ident(name: &str) -> String {
    name.replace('-', "_")
}

/// The chain of what comes in at interface `name`.
pub fn chain_in(name: &str) -> String {
    format!("in_{}", ident(name))
}

fn set<T: Display>(items: impl IntoIterator<Item = T>) -> String {
    let items: Vec<String> = items.into_iter().map(|i| i.to_string()).collect();
    format!("{{ {} }}", items.join(", "))
}

/// The link-local address the kernel gives an interface with `mac`.
pub fn link_local(mac: [u8; 6]) -> Ipv6Addr {
    super::slaac::eui64(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), mac)
}

fn interface(out: &mut String, spec: &BoxSpec, live: &Live, common: &Common) {
    let (name, id) = (&spec.name, ident(&spec.name));
    for (family, kind) in [("4", "ipv4_addr"), ("6", "ipv6_addr")] {
        let _ = writeln!(
            out,
            "  set asked{family}_{id} {{\n    type {kind} . inet_service . inet_service\n    size {ASKED_MAX}\n    flags dynamic,timeout\n    timeout {ASKED}\n  }}"
        );
    }
    let _ = writeln!(
        out,
        "  chain {} {{\n    type filter hook ingress device \"{name}\" priority 0; policy drop;",
        chain_in(name)
    );
    let mut rule = |text: String| {
        let _ = writeln!(out, "    {text}");
    };
    rule("meta protocol arp accept".into());
    let v4 = live.v4.map(|net| IpAddr::V4(net.addr()));
    let v6 = live.v6.map(|net| IpAddr::V6(net.addr()));
    if v6.is_some() {
        // Neighbour discovery, and the questions of a switch about the
        // groups of the box. (Router advertisements: the daemon reads them.)
        rule(
            "icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, mld-listener-query } accept"
                .into(),
        );
    }
    match v4 {
        Some(address) => rule(format!("ip daddr != {address} drop")),
        None => rule("meta protocol ip drop".into()),
    }
    match (v6, spec.mac) {
        (Some(address), Some(mac)) => rule(format!(
            "ip6 daddr != {} drop",
            set([address, IpAddr::V6(link_local(mac))])
        )),
        (Some(address), None) => rule(format!("ip6 daddr != {address} drop")),
        (None, _) => rule("meta protocol ip6 drop".into()),
    }
    // Errors may come from any router on the way (a path MTU).
    if v4.is_some() {
        rule(
            "icmp type { destination-unreachable, time-exceeded, parameter-problem } accept".into(),
        );
    }
    if v6.is_some() {
        rule(
            "icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } accept"
                .into(),
        );
    }
    // With a return path through the gateway only allow_from narrows
    // the senders of new connections. Without it stay on the link.
    if let Some(net) = live.v4
        && live.gateway(false).is_none()
    {
        rule(format!("ip saddr != {{ {} }} drop", net.trunc()));
    }
    if let Some(net) = live.v6
        && live.gateway(true).is_none()
    {
        rule(format!(
            "ip6 saddr != {{ {}, fe80::/10 }} drop",
            net.trunc()
        ));
    }
    // Later fragments: nothing without the first one, which the rules see.
    if v4.is_some() {
        rule("ip frag-off & 0x1fff != 0 accept".into());
        rule("icmp type echo-reply accept".into());
    }
    if v6.is_some() {
        rule("frag frag-off != 0 accept".into());
        rule("icmpv6 type echo-reply accept".into());
    }
    rule("tcp flags & (syn | ack) != syn accept".into());
    if v4.is_some() {
        rule(format!(
            "ip saddr . udp sport . udp dport @asked4_{id} accept"
        ));
    }
    if v6.is_some() {
        rule(format!(
            "ip6 saddr . udp sport . udp dport @asked6_{id} accept"
        ));
    }
    let closed = set(&common.own_ports);
    rule(format!("tcp dport {closed} drop"));
    rule(format!("udp dport {closed} drop"));
    for (from, v6) in allowed_from(spec, v4.is_some(), v6.is_some()) {
        for service in services(&spec.settings.allow, v6) {
            rule(format!("{from}{service} accept"));
        }
    }
    let _ = writeln!(out, "  }}");
    let _ = writeln!(
        out,
        "  chain out_{id} {{\n    type filter hook egress device \"{name}\" priority 0; policy accept;\n    meta protocol ip meta l4proto udp update @asked4_{id} {{ ip daddr . udp dport . udp sport }}\n    meta protocol ip6 meta l4proto udp update @asked6_{id} {{ ip6 daddr . udp dport . udp sport }}\n  }}"
    );
}

/// The start of the rules of the services, per family with an address:
/// who may (`allow_from`). A family none of them is of gets no rule.
fn allowed_from(spec: &BoxSpec, v4: bool, v6: bool) -> Vec<(String, bool)> {
    let from = &spec.settings.allow_from;
    [(v4, false, "ip"), (v6, true, "ip6")]
        .into_iter()
        .filter(|(there, ..)| *there)
        .filter_map(|(_, v6, key)| {
            if from.is_empty() {
                let protocol = if v6 { "ip6" } else { "ip" };
                return Some((format!("meta protocol {protocol} "), v6));
            }
            let nets: Vec<&IpNet> = from
                .iter()
                .filter(|n| matches!(n, IpNet::V6(_)) == v6)
                .collect();
            (!nets.is_empty()).then(|| (format!("{key} saddr {} ", set(nets)), v6))
        })
        .collect()
}

/// The matches of the services.
fn services(allow: &BTreeSet<BoxService>, v6: bool) -> Vec<String> {
    let mut out = Vec::new();
    if allow.contains(&BoxService::Ping) {
        out.push(format!(
            "{} type echo-request",
            if v6 { "icmpv6" } else { "icmp" }
        ));
    }
    let tcp = merged(allow.iter().filter_map(|s| s.tcp()));
    let udp = merged(allow.iter().filter_map(|s| s.udp()));
    for (proto, ports) in [("tcp", tcp), ("udp", udp)] {
        if !ports.is_empty() {
            out.push(format!("{proto} dport {}", set(ports)));
        }
    }
    out
}

/// Port ranges without overlaps (nft takes none in a set).
fn merged(ports: impl Iterator<Item = crate::config::PortRange>) -> Vec<crate::config::PortRange> {
    let mut sorted: Vec<_> = ports.collect();
    sorted.sort_unstable();
    let mut out: Vec<crate::config::PortRange> = Vec::new();
    for range in sorted {
        match out.last_mut() {
            Some(last) if range.first <= last.last.saturating_add(1) => {
                last.last = last.last.max(range.last);
            }
            _ => out.push(range),
        }
    }
    out
}

fn hash(body: &str) -> String {
    use sha2::{Digest as _, Sha256};
    let digest = Sha256::digest(body.as_bytes());
    digest[..8].iter().map(|b| format!("{b:02x}")).collect()
}

/// The filter of `boxes` (none: the tables go).
pub fn filter(boxes: &[(&BoxSpec, &Live)], common: &Common) -> Filter {
    if boxes.is_empty() {
        return Filter {
            hash: String::new(),
            script: delete_script(),
            arp_hash: String::new(),
            arp_script: delete_arp_script(),
        };
    }
    let mut body = format!("table netdev {TABLE} {{\n  comment \"@COMMENT@\"\n");
    for (spec, live) in boxes {
        interface(&mut body, spec, live, common);
    }
    let names = set(boxes.iter().map(|(spec, _)| format!("\"{}\"", spec.name)));
    let _ = write!(
        body,
        "}}\ntable inet {TABLE} {{\n  comment \"@COMMENT@\"\n  chain forward {{\n    type filter hook forward priority filter - 10; policy accept;\n    iifname {names} drop\n    oifname {names} drop\n  }}\n}}\n"
    );
    let arp = arp_body(boxes);
    let whole = |delete: String, body: &str, hash: &str| {
        delete + &body.replace("@COMMENT@", &format!("{COMMENT_PREFIX}{hash}"))
    };
    let (body_hash, arp_hash) = (hash(&body), hash(&arp));
    Filter {
        script: whole(delete_script(), &body, &body_hash),
        hash: body_hash,
        arp_script: whole(delete_arp_script(), &arp, &arp_hash),
        arp_hash,
    }
}

/// By default the kernel answers ARP for every address of the box on every
/// interface: where the uplink and the VLAN are in one switch network, the
/// uplink would answer for the box interface too. Not with this table (the
/// settings of the uplink are not wanderlan's to change).
fn arp_body(boxes: &[(&BoxSpec, &Live)]) -> String {
    let mut out = format!(
        "table arp {TABLE} {{\n  comment \"@COMMENT@\"\n  chain input {{\n    type filter hook input priority filter; policy accept;\n"
    );
    for (spec, live) in boxes {
        if let Some(net) = live.v4 {
            let _ = writeln!(
                out,
                "    iifname != \"{}\" arp operation request arp daddr ip {} drop",
                spec.name,
                net.addr()
            );
        }
    }
    out.push_str("  }\n}\n");
    out
}

/// Removes the tables `netdev` and `inet`, there or not.
pub fn delete_script() -> String {
    ["netdev", "inet"]
        .map(|f| format!("table {f} {TABLE}\ndelete table {f} {TABLE}\n"))
        .concat()
}

/// Removes the table `arp`, there or not.
pub fn delete_arp_script() -> String {
    format!("table arp {TABLE}\ndelete table arp {TABLE}\n")
}

#[cfg(test)]
mod tests {
    use super::super::route::tests::{common, live, spec};
    use super::*;
    use crate::config::{BoxInterface, parse_networks, parse_services};

    /// The rules of the chain of what comes in, in their order.
    fn chain(spec: &BoxSpec, live: &Live) -> Vec<String> {
        let script = filter(&[(spec, live)], &common()).script;
        script
            .lines()
            .skip_while(|l| !l.contains("chain in_wlh10"))
            .skip(2)
            .take_while(|l| l.trim() != "}")
            .map(|l| l.trim().to_string())
            .collect()
    }

    #[test]
    fn by_default_ssh_and_ping_from_any_network_with_a_gateway() {
        let spec = spec(BoxInterface::default());
        assert_eq!(
            chain(&spec, &live()),
            [
                "meta protocol arp accept",
                "ip daddr != 192.0.2.57 drop",
                "meta protocol ip6 drop",
                "icmp type { destination-unreachable, time-exceeded, parameter-problem } accept",
                "ip frag-off & 0x1fff != 0 accept",
                "icmp type echo-reply accept",
                "tcp flags & (syn | ack) != syn accept",
                "ip saddr . udp sport . udp dport @asked4_wlh10 accept",
                "tcp dport { 51821, 51822 } drop",
                "udp dport { 51821, 51822 } drop",
                "meta protocol ip icmp type echo-request accept",
                "meta protocol ip tcp dport { 22 } accept",
            ]
        );
    }

    #[test]
    fn without_an_address_nothing_but_arp() {
        let spec = spec(BoxInterface::default());
        let rules = chain(&spec, &Live::default());
        assert_eq!(
            rules[..3],
            [
                "meta protocol arp accept",
                "meta protocol ip drop",
                "meta protocol ip6 drop"
            ]
        );
        assert!(
            !rules.iter().any(|r| r.contains("dport { 22 }")),
            "{rules:#?}"
        );
    }

    #[test]
    fn who_may_and_what_is_open() {
        let mut spec = spec(BoxInterface {
            allow: parse_services("tcp/8000-8010,http,tcp/8005-8020,snmp").unwrap(),
            allow_from: parse_networks("192.0.2.0/28,2001:db8:10::/64").unwrap(),
            routes: parse_networks("198.51.100.0/24").unwrap(),
            ..BoxInterface::default()
        });
        let rules = chain(&spec, &live());
        assert!(!rules.iter().any(|r| r.contains("saddr !=")), "{rules:#?}");
        assert_eq!(
            rules[rules.len() - 2..],
            [
                "ip saddr { 192.0.2.0/28 } tcp dport { 80, 8000-8020 } accept",
                "ip saddr { 192.0.2.0/28 } udp dport { 161 } accept"
            ]
        );
        // A closed one lets in answers only.
        spec.settings = BoxInterface {
            allow: BTreeSet::new(),
            ..BoxInterface::default()
        };
        let rules = chain(&spec, &live());
        assert!(!rules.iter().any(|r| r.contains("saddr !=")), "{rules:#?}");
        assert_eq!(rules.last().unwrap(), "udp dport { 51821, 51822 } drop");
    }

    #[test]
    fn each_family_needs_its_own_gateway_and_source_permission() {
        let spec = spec(BoxInterface {
            allow_from: parse_networks("198.51.100.0/24").unwrap(),
            ..BoxInterface::default()
        });
        let mut both = Live {
            v6: Some("2001:db8:10::57/64".parse().unwrap()),
            ..live()
        };
        let rules = chain(&spec, &both);
        assert!(rules.contains(&"ip saddr { 198.51.100.0/24 } tcp dport { 22 } accept".into()));
        assert!(!rules.iter().any(|r| r.starts_with("ip saddr !=")));
        assert!(rules.contains(&"ip6 saddr != { 2001:db8:10::/64, fe80::/10 } drop".into()));

        both.gateway = None;
        both.gateway6 = Some("fe80::1".parse().unwrap());
        let rules = chain(&spec, &both);
        assert!(rules.contains(&"ip saddr != { 192.0.2.0/24 } drop".into()));
        assert!(!rules.iter().any(|r| r.starts_with("ip6 saddr !=")));
        assert!(!rules.iter().any(|r| r.contains("ip6 tcp dport")));
    }

    #[test]
    fn ipv6_takes_its_neighbours_and_its_two_addresses() {
        let spec = spec(BoxInterface::default());
        let live = Live {
            v6: Some("2001:db8:10::57/64".parse().unwrap()),
            ..Live::default()
        };
        let rules = chain(&spec, &live);
        assert!(
            rules.contains(
                &"ip6 daddr != { 2001:db8:10::57, fe80::85e:21ff:fe9c:44b7 } drop".into()
            ),
            "{rules:#?}"
        );
        assert!(rules.contains(&"ip6 saddr != { 2001:db8:10::/64, fe80::/10 } drop".into()));
        assert!(rules.contains(&"meta protocol ip6 tcp dport { 22 } accept".into()));
    }

    #[test]
    fn the_hash_follows_the_rules() {
        let spec = spec(BoxInterface::default());
        let of = |spec: &BoxSpec| filter(&[(spec, &live())], &common());
        let one = of(&spec);
        assert_eq!(one, of(&spec));
        assert!(
            one.script
                .contains(&format!("\"wanderlan box {}\"", one.hash))
        );
        let mut other = spec.clone();
        other.settings.allow = BTreeSet::new();
        assert_ne!(one.hash, of(&other).hash);
        assert!(
            one.arp_script.contains(
                "iifname != \"wlh10\" arp operation request arp daddr ip 192.0.2.57 drop"
            )
        );
        assert!(filter(&[], &common()).hash.is_empty());
    }
}
