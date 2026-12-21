//! Strict mode of the breakout check (`check_mode = "strict"`, see
//! [`crate::config::CheckPace`]): the first packet of a new connection
//! waits in the kernel until the firewall at the server site has answered.
//!
//! Two parts, each enough by itself to keep in what nobody let through:
//!
//! * **the gate**, in the table of the breakout ([`crate::sys::breakout`]):
//!   a new connection of a strict router gets the connection mark
//!   [`HELD_MARK_BASE`]; only one with the mark of the breakout
//!   ([`crate::breakout::MARK_BASE`]), which the second part gives, or with
//!   that of a port forward passes its forward chain, and only such a one
//!   is masqueraded and takes the fast path. Its last step before the
//!   route gives the packets of such a connection the mark
//!   [`GUARD_MARK_BASE`], and one without has no route ([`GUARD_BIT`]):
//!   where the table is gone (`nft flush ruleset`), and with it the gate
//!   and the address translation, nothing has a route, whatever the second
//!   part or the daemon lets through;
//! * **the table of strict mode** ([`TABLE`], [`script`]): its chain comes
//!   between these two steps. A running connection
//!   passes its first rules (its mark) and meets nothing else: no set, no
//!   counter, no limit. A new one to a remembered target passes or is
//!   refused there; any other goes into a queue of the kernel ([`QUEUE`],
//!   [`crate::sys::nfqueue`]). The kernel keeps the packet, the daemon
//!   tests and gives its verdict: the packet goes through the same chain
//!   again with the mark [`RELEASED`] or [`REFUSED`], and the rules there
//!   give the connection its mark or make the refusal. Nobody listens at
//!   the queue (the daemon is gone): the kernel drops.
//!
//! While the server is away its router is in the set `closed`: only what is
//! in the sets `away…` passes then (a remembered "allowed" counts there
//! `check_outage` seconds from its last test), everything else is refused
//! at once. An element of `closed` lasts [`CLOSED_SECS`] and the daemon
//! renews it; with the first answer of the server it goes. So a verdict
//! older than `check_remember` does not count once the server has answered.
//! Where the daemon dies while the server is away, the element ends by
//! itself: at most [`CLOSED_SECS`] later.

use std::fmt::Write as _;

use super::{NFLOG_SNAPLEN, VERDICTS_MAX, VerdictKey};
use crate::breakout::{FWD_MARK_BASE, MARK_BASE, MARK_MASK, REFLECT_MARK_BASE};

/// Connection mark of a connection of a strict router that nobody let
/// through yet: `HELD_MARK_BASE | id`.
pub const HELD_MARK_BASE: u32 = 0x574a_0000;
/// What tells [`HELD_MARK_BASE`] from [`MARK_BASE`]: without it the mark is
/// that of the breakout.
const HELD_BIT: u32 = 0x0008_0000;
/// Packet mark of a packet of a strict router that may leave, until its
/// route is found: `GUARD_MARK_BASE | id`. Only the table of the breakout
/// gives it ([`gate_route`]).
pub const GUARD_MARK_BASE: u32 = 0x574b_0000;
/// The bit that tells a packet our rules let through: what comes from a
/// strict router without it is not routed. All marks of the breakout have
/// it (NAT reflection sets another one than the guard).
pub const GUARD_BIT: u32 = 0x4000_0000;
/// Packet mark of one nobody let through yet: `ASKING_MARK_BASE | id`.
pub const ASKING_MARK_BASE: u32 = GUARD_MARK_BASE & !GUARD_BIT;
const _: () = {
    assert!(HELD_MARK_BASE & !HELD_BIT == MARK_BASE && MARK_BASE & HELD_BIT == 0);
    assert!(GUARD_MARK_BASE & GUARD_BIT != 0 && MARK_BASE & GUARD_BIT != 0);
    // The marks of the daemon let nothing through by themselves: the table
    // of the breakout does.
    assert!(RELEASED & GUARD_BIT == 0 && REFUSED & GUARD_BIT == 0 && FOLLOWS & GUARD_BIT == 0);
    assert!(FOLLOWING == FOLLOWS | GUARD_BIT);
};

/// The table of strict mode (family `inet`).
pub const TABLE: &str = "wanderlan-strict";
/// The queue of the waiting packets.
pub const QUEUE: u16 = 0x5748;
/// How many bytes of a waiting packet the daemon sees (the kernel keeps all
/// of it).
pub const SNAPLEN: u32 = NFLOG_SNAPLEN;
/// Packet mark of a verdict: the connection passes.
pub const RELEASED: u32 = 0x1748_0002;
/// Packet mark of a verdict: the packet is refused.
pub const REFUSED: u32 = 0x1748_0003;
/// Packet mark of a verdict: the connection passes, and this is a further
/// datagram of it ([`gate_postrouting`]).
pub const FOLLOWS: u32 = 0x1748_0004;
/// Packet mark of such a datagram from its route to its address translation.
const FOLLOWING: u32 = 0x5748_0004;

/// How long an element of `closed` lasts (seconds); the daemon renews it
/// every [`CLOSED_RENEW_SECS`] while the server is away.
pub const CLOSED_SECS: u32 = 10;
/// See [`CLOSED_SECS`].
pub const CLOSED_RENEW_SECS: u32 = 3;

/// New targets per second of one device (by its MAC address), and how many
/// at once: a device beyond it is refused in the kernel, the others keep
/// their share of the tests.
const NEW_PER_SEC: u32 = 50;
const NEW_BURST: u32 = 200;
/// Packets per second of one device to targets without a verdict that
/// reach the daemon at all; what is beyond is dropped.
const WAITING_PER_SEC: u32 = 2000;
const WAITING_BURST: u32 = 1000;
/// Refusals per second one device gets (a TCP reset or an ICMP message
/// each); what is beyond is dropped without one.
const REFUSALS_PER_SEC: u32 = 100;
/// Targets that wait for a verdict (further packets to them do not count
/// as new ones).
const WAITING_MAX: u32 = 8192;
/// Devices with a limit of their own.
const DEVICES_MAX: u32 = 4096;

/// The marks of the packets of a strict router, in the prerouting chain of
/// the table of the breakout: the packet mark of one that has no route yet,
/// and the connection mark of one that has none of the breakout's yet.
pub fn gate_prerouting(router: &str, id: u16) -> String {
    let id = u32::from(id);
    let (asking, held) = (ASKING_MARK_BASE | id, HELD_MARK_BASE | id);
    let (own, reflect) = (MARK_BASE | id, REFLECT_MARK_BASE | id);
    format!(
        "    iifname \"{router}\" meta mark set 0x{asking:08x}\n    iifname \"{router}\" ct mark != 0x{own:08x} ct mark != 0x{reflect:08x} ct direction original ct mark set 0x{held:08x}\n"
    )
}

/// The chain of the table of the breakout that comes last before the route,
/// behind the table of strict mode: a packet of a connection that was let
/// through, or the answer of a port forward, gets the mark for it. (A packet
/// of NAT reflection has the mark of that.)
///
/// It is in the table with the gate and the address translation, so that
/// nothing is routed while those are gone.
pub fn gate_route(routers: &[(&str, u16)]) -> String {
    let mut s = String::from(
        "  chain route {\n    type filter hook prerouting priority mangle + 10; policy accept;\n",
    );
    for (router, id) in routers {
        let id = u32::from(*id);
        let (own, forward, guard) = (MARK_BASE | id, FWD_MARK_BASE | id, GUARD_MARK_BASE | id);
        let _ = write!(
            s,
            "    iifname \"{router}\" ct mark 0x{own:08x} meta mark 0x{FOLLOWS:08x} meta mark set 0x{FOLLOWING:08x} accept\n    iifname \"{router}\" ct mark {{ 0x{own:08x}, 0x{forward:08x} }} meta mark set 0x{guard:08x}\n"
        );
    }
    s.push_str("  }\n");
    s
}

/// The chain behind the address translation: what a strict router lets out
/// has the address of the box. A connection whose first packet left while
/// the table was not there has no translation, and would go on without one.
pub fn gate_masked(ids: &[u16]) -> String {
    let mut s = String::from(
        "  chain masked {\n    type filter hook postrouting priority srcnat + 10; policy accept;\n",
    );
    for id in ids {
        let _ = writeln!(
            s,
            "    oifname != @routers ct mark 0x{:08x} ct status and snat != snat drop",
            MARK_BASE | u32::from(*id)
        );
    }
    s.push_str("  }\n");
    s
}

/// At the top of its forward chain: the route is found, the packet mark
/// has done its work (other rules of the box and the fast path see the
/// packet as without strict mode).
pub fn gate_unmark(router: &str, id: u16) -> String {
    format!(
        "    iifname \"{router}\" meta mark 0x{:08x} meta mark set 0x00000000\n",
        GUARD_MARK_BASE | u32::from(id)
    )
}

/// Before the masquerade of the breakout: the datagrams that waited behind
/// the first one of their connection.
///
/// Each came before connection tracking knew the first, so each has an
/// entry of its own there. When they leave, the entry of the first has its
/// port at the uplink: the address translation would give the others
/// another port, and the far end would see one connection from several
/// ports. With the port said here (the one the device uses, which the first
/// one kept) their entries are the same as that of the first, and the
/// kernel puts them together (`nf_ct_match`). Where the first one could not
/// keep its port, they are dropped, and the device sends them again.
pub fn gate_postrouting() -> String {
    format!(
        "    meta mark 0x{FOLLOWING:08x} meta l4proto udp ct mark and 0x{MARK_MASK:08x} == 0x{MARK_BASE:08x} masquerade to :udp sport\n"
    )
}

/// The gate itself, after the rules that let the port forwards through and
/// the one that drops what has no connection.
pub fn gate_forward(router: &str, id: u16) -> String {
    format!(
        "    iifname \"{router}\" ct mark != 0x{:08x} drop\n",
        MARK_BASE | u32::from(id)
    )
}

/// In its output chain: the refusal of a held connection (a TCP reset, an
/// ICMP message of the box) takes the way back to its router.
pub fn gate_output(id: u16) -> String {
    let id = u32::from(id);
    format!(
        "    ct state related ct mark 0x{:08x} meta mark set 0x{:08x}\n",
        HELD_MARK_BASE | id,
        MARK_BASE | id
    )
}

/// A router in strict mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Router {
    /// Its name.
    pub name: String,
    /// Its number ([`crate::breakout::id`]).
    pub id: u16,
}

/// What a remembered verdict is about: the device and its target
/// ([`VerdictKey`]), in the VLAN of a router (the same addresses in another
/// VLAN are other devices).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Target {
    /// The number of the router.
    pub id: u16,
    /// The device and where it goes.
    pub key: VerdictKey,
}

impl Target {
    /// The element of the sets.
    fn element(&self) -> String {
        format!(
            "0x{:08x} . {}",
            ASKING_MARK_BASE | u32::from(self.id),
            self.key.element()
        )
    }
}

/// What the daemon puts into the sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Put {
    /// The firewall lets it out: for `remember` seconds, and (0: not)
    /// `outage` seconds while the server is away.
    Allow { remember: u32, outage: u32 },
    /// It does not, for that many seconds.
    Block { secs: u32 },
}

/// A reason a new connection is refused for without a verdict, counted in
/// the kernel for each router.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Counted {
    /// The server is away.
    ServerAway,
    /// Its device is beyond its limit.
    TooMany,
    /// Neither TCP, UDP nor a ping.
    Protocol,
    /// TCP without a connection that does not begin one.
    NotSyn,
}

impl Counted {
    /// All of them.
    pub const ALL: [Self; 4] = [
        Self::ServerAway,
        Self::TooMany,
        Self::Protocol,
        Self::NotSyn,
    ];

    fn word(self) -> &'static str {
        match self {
            Self::ServerAway => "server_away",
            Self::TooMany => "too_many",
            Self::Protocol => "protocol",
            Self::NotSyn => "not_syn",
        }
    }

    /// The name of its counter for the router `id`.
    pub fn counter(self, id: u16) -> String {
        format!("{}_{id}", self.word())
    }

    /// From the name of a counter.
    pub fn parse(name: &str) -> Option<(Self, u16)> {
        Self::ALL.into_iter().find_map(|c| {
            let id = name.strip_prefix(c.word())?.strip_prefix('_')?;
            Some((c, id.parse().ok()?))
        })
    }
}

/// The key of a packet in the sets, per family: TCP and UDP, ICMP.
fn keys(ip: &str) -> (String, String) {
    (
        format!("meta mark . {ip} saddr . meta l4proto . {ip} daddr . th dport"),
        format!("meta mark . {ip} saddr . {ip} daddr"),
    )
}

/// One line for each kind of packet with `{match}` (which packets), `{key}`
/// (its key), `{set}` (what follows the name of a set: `4`, `6`, `4i`,
/// `6i`) filled in.
fn per_kind(out: &mut String, line: &str) {
    for (v, ip, icmp) in [("4", "ip", "icmp"), ("6", "ip6", "icmpv6")] {
        let (ports, pair) = keys(ip);
        for (which, key, set) in [
            (
                "meta l4proto { tcp, udp }".to_string(),
                &ports,
                v.to_string(),
            ),
            (format!("{icmp} type echo-request"), &pair, format!("{v}i")),
        ] {
            let _ = writeln!(
                out,
                "    {}",
                line.replace("{match}", &which)
                    .replace("{key}", key)
                    .replace("{set}", &set)
            );
        }
    }
}

/// The table for `routers`, written anew as a whole, with the verdicts and
/// the closed routers the daemon remembers (`remembered` in the form of
/// [`put_script`], `closed`): applied with `nft -f` in one transaction.
/// What waits in the queue goes with the old table (the kernel drops it).
pub fn script(routers: &[Router], remembered: &[(Target, Put)], closed: &[&str]) -> String {
    let mut s = delete_script();
    let _ = writeln!(s, "table inet {TABLE} {{");
    let names: Vec<String> = routers.iter().map(|r| format!("\"{}\"", r.name)).collect();
    let _ = writeln!(
        s,
        "  set strict {{ type ifname; elements = {{ {} }} }}",
        names.join(", ")
    );
    let _ = writeln!(
        s,
        "  set closed {{ type ifname; size {DEVICES_MAX}; flags timeout; }}"
    );
    for (v, addr) in [("4", "ipv4_addr"), ("6", "ipv6_addr")] {
        let ports = format!("type mark . {addr} . inet_proto . {addr} . inet_service");
        let pair = format!("type mark . {addr} . {addr}");
        for (kind, flags, size) in [
            ("allow", "timeout", VERDICTS_MAX),
            ("away", "timeout", VERDICTS_MAX),
            ("block", "timeout", VERDICTS_MAX),
            ("waiting", "dynamic, timeout", WAITING_MAX),
        ] {
            for (set, types) in [("", &ports), ("i", &pair)] {
                let _ = writeln!(
                    s,
                    "  set {kind}{v}{set} {{ {types}; size {size}; flags {flags}; }}"
                );
            }
        }
    }
    for set in ["new_targets", "packets", "refusals"] {
        let _ = writeln!(
            s,
            "  set {set} {{ type ether_addr; size {DEVICES_MAX}; flags dynamic, timeout; timeout 10s; }}"
        );
    }
    for r in routers {
        for c in Counted::ALL {
            let _ = writeln!(s, "  counter {} {{ packets 0 bytes 0 }}", c.counter(r.id));
        }
    }
    // Let through: the connection gets the mark of the breakout, and with
    // that the packet the one for its route ([`gate_route`]).
    let _ = writeln!(s, "  chain release {{");
    let _ = writeln!(s, "    ct mark set ct mark and 0x{:08x}", !HELD_BIT);
    let _ = writeln!(s, "    accept");
    let _ = writeln!(s, "  }}");
    let _ = writeln!(s, "  chain cut {{");
    let _ = writeln!(
        s,
        "    update @refusals {{ ether saddr limit rate over {REFUSALS_PER_SEC}/second burst {REFUSALS_PER_SEC} packets }} drop"
    );
    let _ = writeln!(s, "    meta l4proto tcp reject with tcp reset");
    let _ = writeln!(s, "    reject with icmpx admin-prohibited");
    let _ = writeln!(s, "  }}");
    for r in routers {
        router_chains(&mut s, r);
    }
    let _ = writeln!(s, "  chain prerouting {{");
    let _ = writeln!(
        s,
        "    type filter hook prerouting priority mangle + 5; policy accept;"
    );
    let _ = writeln!(s, "    iifname != @strict accept");
    // Running connections: nothing but these comparisons.
    for base in [MARK_BASE, FWD_MARK_BASE, REFLECT_MARK_BASE] {
        let _ = writeln!(
            s,
            "    ct mark and 0x{MARK_MASK:08x} == 0x{base:08x} accept"
        );
    }
    // To the box itself (neighbour discovery, a port it forwards): without
    // the mark of the guard that has no other way than to the box.
    let _ = writeln!(s, "    fib daddr type != unicast accept");
    for r in routers {
        let _ = writeln!(s, "    iifname \"{}\" goto new_{}", r.name, r.id);
    }
    // (Only a router of the set without a chain, which there is not.)
    let _ = writeln!(s, "    drop");
    let _ = writeln!(s, "  }}");
    let _ = writeln!(s, "}}");
    s.push_str(&put_script(remembered));
    for router in closed {
        s.push_str(&close_script(router));
    }
    s
}

/// The chains of one router: what has no mark of the breakout yet.
fn router_chains(s: &mut String, r: &Router) {
    let id = r.id;
    let counter = |c: Counted| format!("counter name \"{}\"", c.counter(id));
    let _ = writeln!(s, "  chain away_{id} {{");
    per_kind(s, "{match} {key} @away{set} goto release");
    let _ = writeln!(s, "    {} goto cut", counter(Counted::ServerAway));
    let _ = writeln!(s, "  }}");
    let _ = writeln!(s, "  chain new_{id} {{");
    // The verdict of the daemon: the packet comes again from the queue.
    let _ = writeln!(
        s,
        "    meta mark {{ 0x{RELEASED:08x}, 0x{FOLLOWS:08x} }} goto release"
    );
    let _ = writeln!(s, "    meta mark 0x{REFUSED:08x} goto cut");
    // No connection: nothing to let through or to answer. A late or double
    // packet of a running connection keeps its connection and never gets
    // here.
    let _ = writeln!(s, "    ct state invalid,untracked drop");
    let _ = writeln!(
        s,
        "    meta l4proto tcp tcp flags & (fin | syn | rst | ack) != syn {} goto cut",
        counter(Counted::NotSyn)
    );
    // A test has no extension headers and says nothing about a packet with
    // them. (A fragment arrives here put together.)
    let protocol = counter(Counted::Protocol);
    for which in [
        "meta l4proto != { tcp, udp, icmp, icmpv6 }",
        "meta nfproto ipv4 meta l4proto icmpv6",
        "meta nfproto ipv6 meta l4proto icmp",
        "meta nfproto ipv6 ip6 nexthdr != { tcp, udp, icmpv6 }",
        "icmp type != echo-request",
        "icmpv6 type != echo-request",
    ] {
        let _ = writeln!(s, "    {which} {protocol} goto cut");
    }
    per_kind(s, "{match} {key} @block{set} goto cut");
    let _ = writeln!(s, "    iifname @closed goto away_{id}");
    per_kind(s, "{match} {key} @allow{set} goto release");
    per_kind(
        s,
        &format!(
            "{{match}} {{key}} != @waiting{{set}} update @new_targets {{ ether saddr limit rate over {NEW_PER_SEC}/second burst {NEW_BURST} packets }} {} goto cut",
            counter(Counted::TooMany)
        ),
    );
    per_kind(s, "{match} add @waiting{set} { {key} timeout 1s }");
    let _ = writeln!(
        s,
        "    update @packets {{ ether saddr limit rate over {WAITING_PER_SEC}/second burst {WAITING_BURST} packets }} drop"
    );
    // Without `bypass`: where nobody listens, the kernel drops.
    let _ = writeln!(s, "    queue num {QUEUE}");
    let _ = writeln!(s, "  }}");
}

/// Removes the table (also when there is none).
pub fn delete_script() -> String {
    format!("table inet {TABLE}\ndelete table inet {TABLE}\n")
}

/// Puts an element with a time of its own into a set. One that is there
/// already would keep its old time: it goes first (added before, as
/// deleting one that is not there would be an error).
fn renew(out: &mut String, set: &str, element: &str, secs: u32) {
    let _ = writeln!(
        out,
        "add element inet {TABLE} {set} {{ {element} timeout {secs}s }}"
    );
    let _ = writeln!(out, "delete element inet {TABLE} {set} {{ {element} }}");
    let _ = writeln!(
        out,
        "add element inet {TABLE} {set} {{ {element} timeout {secs}s }}"
    );
}

/// Takes an element out of a set, whether it is there or not.
fn forget(out: &mut String, set: &str, element: &str) {
    let _ = writeln!(
        out,
        "add element inet {TABLE} {set} {{ {element} timeout 1s }}"
    );
    let _ = writeln!(out, "delete element inet {TABLE} {set} {{ {element} }}");
}

/// Puts verdicts into the sets. A new one takes the place of the other
/// kind: what the firewall refuses now is in no set that lets it through.
pub fn put_script(verdicts: &[(Target, Put)]) -> String {
    let mut s = String::new();
    for (target, put) in verdicts {
        let element = target.element();
        let set = |kind: &str| target.key.set(kind);
        match *put {
            Put::Allow { remember, outage } => {
                forget(&mut s, &set("block"), &element);
                if remember > 0 {
                    renew(&mut s, &set("allow"), &element, remember);
                }
                if outage > 0 {
                    renew(&mut s, &set("away"), &element, outage);
                } else {
                    forget(&mut s, &set("away"), &element);
                }
            }
            Put::Block { secs } => {
                forget(&mut s, &set("allow"), &element);
                forget(&mut s, &set("away"), &element);
                if secs > 0 {
                    renew(&mut s, &set("block"), &element, secs);
                }
            }
        }
    }
    s
}

/// Closes a router for [`CLOSED_SECS`] from now (again).
pub fn close_script(router: &str) -> String {
    let mut s = String::new();
    renew(&mut s, "closed", &format!("\"{router}\""), CLOSED_SECS);
    s
}

/// Opens a router again: what only counted while the server was away does
/// not count from this transaction on.
pub fn open_script(router: &str) -> String {
    let mut s = String::new();
    forget(&mut s, "closed", &format!("\"{router}\""));
    s
}

/// Takes every remembered verdict out of the sets.
pub fn forget_script() -> String {
    let mut s = String::new();
    for kind in ["allow", "away", "block"] {
        for set in ["4", "4i", "6", "6i"] {
            let _ = writeln!(s, "flush set inet {TABLE} {kind}{set}");
        }
    }
    s
}

/// A script that asks the kernel and nft for everything strict mode needs
/// (the queue, the refusals, limits per device, [`gate_postrouting`]) in a
/// table of its own that it removes again.
pub fn probe_script() -> String {
    let probe = "wanderlan-strict-probe";
    let router = Router {
        name: "wlbo0".into(),
        id: 0,
    };
    let script = script(std::slice::from_ref(&router), &[], &[]);
    format!(
        "{}table inet {probe} {{\n  chain postrouting {{\n    type nat hook postrouting priority srcnat; policy accept;\n{}  }}\n}}\ndelete table inet {probe}\n",
        script.replace(&format!("inet {TABLE}"), &format!("inet {probe}")),
        gate_postrouting()
    )
}

/// The packets and the counters of `nft -j list counters` ([`Counted`]), by
/// the number of the router.
pub fn parse_counters(json: &serde_json::Value) -> Vec<((Counted, u16), u64)> {
    json.get("nftables")
        .and_then(|n| n.as_array())
        .into_iter()
        .flatten()
        .filter_map(|o| {
            let c = o.get("counter")?;
            if c.get("table")?.as_str()? != TABLE {
                return None;
            }
            let which = Counted::parse(c.get("name")?.as_str()?)?;
            Some((which, c.get("packets")?.as_u64()?))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fwcheck::{PROTO_ICMPV6, PROTO_TCP};

    fn router(id: u16) -> Router {
        Router {
            name: format!("wlbo{id}"),
            id,
        }
    }

    fn target() -> Target {
        Target {
            id: 20,
            key: VerdictKey {
                device: "10.20.0.5".parse().unwrap(),
                proto: PROTO_TCP,
                remote: "203.0.113.5".parse().unwrap(),
                port: 443,
            },
        }
    }

    /// The rules of a chain, each without its indentation.
    fn chain<'a>(script: &'a str, name: &str) -> Vec<&'a str> {
        let start = script.find(&format!("  chain {name} {{\n")).unwrap();
        script[start..]
            .lines()
            .skip(1)
            .take_while(|l| *l != "  }")
            .map(str::trim)
            .collect()
    }

    /// A running connection meets the set of the routers and the
    /// comparisons of its mark, and nothing that counts, limits or looks
    /// something up.
    #[test]
    fn a_running_connection_meets_only_comparisons() {
        let s = script(&[router(20), router(30)], &[], &[]);
        let first = chain(&s, "prerouting");
        assert_eq!(
            first[..5],
            [
                "type filter hook prerouting priority mangle + 5; policy accept;",
                "iifname != @strict accept",
                "ct mark and 0xffff0000 == 0x57420000 accept",
                "ct mark and 0xffff0000 == 0x57450000 accept",
                "ct mark and 0xffff0000 == 0x57460000 accept",
            ]
        );
        assert_eq!(
            first[5..],
            [
                "fib daddr type != unicast accept",
                "iifname \"wlbo20\" goto new_20",
                "iifname \"wlbo30\" goto new_30",
                "drop"
            ]
        );
    }

    #[test]
    fn a_new_connection_passes_only_with_a_verdict() {
        let s = script(&[router(20)], &[], &[]);
        let new = chain(&s, "new_20");
        let at = |needle: &str| {
            new.iter()
                .position(|l| l.contains(needle))
                .unwrap_or_else(|| panic!("{needle}: {new:#?}"))
        };
        // What passes goes through `release`, and only these lead there.
        let released: Vec<&&str> = new.iter().filter(|l| l.ends_with("release")).collect();
        assert_eq!(released.len(), 5, "{released:#?}");
        assert_eq!(
            *released[0],
            "meta mark { 0x17480002, 0x17480004 } goto release"
        );
        assert!(released[1..].iter().all(|l| l.contains("@allow")));
        assert!(!new.iter().any(|l| l.ends_with(" accept") || *l == "accept"));
        // While the server is away the ordinary verdicts are not asked.
        assert!(at("@block4 goto cut") < at("@closed goto away_20"));
        assert!(at("@closed goto away_20") < at("@allow4 goto release"));
        let away = chain(&s, "away_20");
        assert_eq!(away.len(), 5);
        assert!(away[..4].iter().all(|l| l.contains("@away")));
        assert_eq!(away[4], "counter name \"server_away_20\" goto cut");
        // The last resort is the queue, and nobody there means dropped.
        assert_eq!(new.last(), Some(&"queue num 22344"));
        assert!(!s.contains("bypass"));
        // The limits come after everything that decides by itself.
        assert!(at("@allow4 goto release") < at("update @new_targets"));
        assert!(at("update @new_targets") < at("add @waiting4"));
    }

    #[test]
    fn released_connections_get_the_mark_of_the_breakout() {
        let s = script(&[router(20)], &[], &[]);
        assert_eq!(
            chain(&s, "release"),
            ["ct mark set ct mark and 0xfff7ffff", "accept"]
        );
        assert_eq!((HELD_MARK_BASE | 20) & 0xfff7_ffff, MARK_BASE | 20);
        // A further datagram has a packet mark of its own until its address
        // translation, where it gets the port of the first one.
        let route = gate_route(&[("wlbo20", 20)]);
        assert_eq!(
            chain(&route, "route"),
            [
                "type filter hook prerouting priority mangle + 10; policy accept;",
                "iifname \"wlbo20\" ct mark 0x57420014 meta mark 0x17480004 meta mark set 0x57480004 accept",
                "iifname \"wlbo20\" ct mark { 0x57420014, 0x57450014 } meta mark set 0x574b0014",
            ]
        );
        assert_eq!(
            gate_postrouting().trim(),
            "meta mark 0x57480004 meta l4proto udp ct mark and 0xffff0000 == 0x57420000 masquerade to :udp sport"
        );
        assert!(!gate_unmark("wlbo20", 20).contains("57480004"));
    }

    /// No packet has a route by the table of strict mode alone: where the
    /// table of the breakout is gone, so are the gate and the address
    /// translation.
    #[test]
    fn the_table_of_strict_mode_gives_no_route() {
        let s = script(&[router(20), router(30)], &[], &[]);
        assert!(!s.contains("meta mark set"), "{s}");
        // The marks its sets know and the daemon gives have none either.
        for mark in [ASKING_MARK_BASE | 20, RELEASED, REFUSED, FOLLOWS] {
            assert_eq!(mark & GUARD_BIT, 0);
        }
        if std::env::var_os("WANDERLAN_PRINT_NFT").is_some() {
            println!("{s}");
        }
    }

    #[test]
    fn what_leaves_has_the_address_of_the_box() {
        let masked = gate_masked(&[20]);
        assert_eq!(
            chain(&masked, "masked"),
            [
                "type filter hook postrouting priority srcnat + 10; policy accept;",
                "oifname != @routers ct mark 0x57420014 ct status and snat != snat drop",
            ]
        );
    }

    #[test]
    fn verdicts_replace_each_other_and_renew_their_time() {
        let element = "0x174b0014 . 10.20.0.5 . tcp . 203.0.113.5 . 443";
        let put = put_script(&[(
            target(),
            Put::Allow {
                remember: 60,
                outage: 600,
            },
        )]);
        let lines: Vec<&str> = put.lines().collect();
        let table = "element inet wanderlan-strict";
        assert_eq!(
            lines,
            [
                format!("add {table} block4 {{ {element} timeout 1s }}"),
                format!("delete {table} block4 {{ {element} }}"),
                format!("add {table} allow4 {{ {element} timeout 60s }}"),
                format!("delete {table} allow4 {{ {element} }}"),
                format!("add {table} allow4 {{ {element} timeout 60s }}"),
                format!("add {table} away4 {{ {element} timeout 600s }}"),
                format!("delete {table} away4 {{ {element} }}"),
                format!("add {table} away4 {{ {element} timeout 600s }}"),
            ]
        );
        // No time during an outage: nothing stays there either.
        let none = put_script(&[(
            target(),
            Put::Allow {
                remember: 60,
                outage: 0,
            },
        )]);
        assert!(none.ends_with(&format!("delete {table} away4 {{ {element} }}\n")));
        // Refused: gone from what lets through.
        let block = put_script(&[(target(), Put::Block { secs: 10 })]);
        for set in ["allow4", "away4"] {
            assert!(
                block.contains(&format!("delete {table} {set} {{ {element} }}\n")),
                "{block}"
            );
        }
        assert!(block.ends_with(&format!("add {table} block4 {{ {element} timeout 10s }}\n")));
        // A ping has no ports.
        let ping = Target {
            id: 20,
            key: VerdictKey {
                device: "2001:db8:20::5".parse().unwrap(),
                proto: PROTO_ICMPV6,
                remote: "2001:db8::5".parse().unwrap(),
                port: 0,
            },
        };
        let put = put_script(&[(ping, Put::Block { secs: 10 })]);
        assert!(
            put.ends_with("block6i { 0x174b0014 . 2001:db8:20::5 . 2001:db8::5 timeout 10s }\n")
        );
    }

    #[test]
    fn a_closed_router_opens_by_itself_and_in_one_step() {
        let close = close_script("wlbo20");
        assert!(close.ends_with("closed { \"wlbo20\" timeout 10s }\n"));
        let open = open_script("wlbo20");
        assert!(open.ends_with("delete element inet wanderlan-strict closed { \"wlbo20\" }\n"));
        const { assert!(CLOSED_RENEW_SECS * 3 < CLOSED_SECS) };
        // A table written anew is as closed as the one before.
        let s = script(&[router(20)], &[], &["wlbo20"]);
        assert!(s.ends_with(&close));
    }

    #[test]
    fn the_counters_are_read_back() {
        for c in Counted::ALL {
            assert_eq!(Counted::parse(&c.counter(4116)), Some((c, 4116)));
        }
        assert_eq!(Counted::parse("new_targets"), None);
        let json = serde_json::json!({ "nftables": [
            { "metainfo": { "version": "1.1.0" } },
            { "counter": { "family": "inet", "name": "not_syn_20", "table": TABLE, "handle": 3, "packets": 7, "bytes": 420 } },
            { "counter": { "family": "inet", "name": "not_syn_20", "table": "other", "handle": 3, "packets": 9, "bytes": 420 } },
        ]});
        assert_eq!(parse_counters(&json), [((Counted::NotSyn, 20), 7)]);
    }

    /// The probe asks for the same rules, in a table that is gone after it.
    #[test]
    fn the_probe_leaves_nothing() {
        let probe = probe_script();
        assert!(
            !probe.contains("inet wanderlan-strict\n")
                && !probe.contains("inet wanderlan-strict {")
        );
        assert!(probe.contains("queue num"));
        assert!(probe.ends_with("delete table inet wanderlan-strict-probe\n"));
    }
}
