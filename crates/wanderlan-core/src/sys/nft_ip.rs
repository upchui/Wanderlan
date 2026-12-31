//! Where the clients of this site are, and the nftables tables
//! `ip wanderlan` and `ip6 wanderlan`.
//!
//! A client behind NAT sends its tunnel packets (VXLAN) from a port the NAT
//! chooses; to answer, its server needs that port. Every few seconds the
//! client sends a keepalive frame through its tunnel (untagged, ethertype
//! `0x88b5`, see [`crate::nat`]). The BPF program on the way in of each
//! uplink of the server ([`super::learn`], [`crate::datapath`]) puts the
//! source address and port of such a packet, with its tunnel port and VNI,
//! into the map [`LEARN_MAP`], with the time it came. The daemon reads the
//! map ([`LearnOps::learned`]) and finds the endpoints of each client by
//! the tunnel port and VNI of its tunnel ([`endpoints`]).
//!
//! The table holds what no program of tc can do: where connection tracking
//! is loaded, the tunnel packets of a server (and of a site with clients)
//! skip it (`notrack`): tracking them would cost every packet and gain
//! nothing (its firewall accepts the tunnel port by port). A client keeps
//! it for its uplink: its firewall may let the answers in by it. The rules
//! of a network over IPv6 are the same, in the table `ip6 wanderlan` (but
//! those of the tunnels inside WireGuard, which run over IPv4); each table,
//! and each of its base chains (`pre`, `out`), is there only while it has
//! rules: a base chain hooks every packet, even without rules. A chain that
//! is not there is not missed; an empty one (older versions kept both)
//! goes with the next reconcile.
//!
//! The VXLAN tunnels inside WireGuard (the encrypted ones) have a port of
//! their own (the inner port, [`crate::config::inner_port_for`]); a VXLAN
//! socket takes every packet to its port, whatever interface it came in
//! by. In the table `ip wanderlan` (they run over IPv4, whatever the family
//! of their network) a guard per inner port drops what did not come out of
//! the WireGuard device of its network ([`Guard`]): else a packet from
//! outside with the inner address of a peer would reach the bridge
//! unencrypted. Only packets to this box: to one of its addresses, or to a
//! broadcast or multicast address (the socket is bound to 0.0.0.0 and takes
//! those too). What the box forwards (it may route a LAN) passes.
//!
//! Base chains of their own ([`Shield`], written in a transaction of their
//! own) keep the tunnels from what the cgroup programs of
//! [`super::sock_guard`] do not see: nothing is forwarded into a WireGuard
//! device or to the peer of a plain tunnel, nothing the box sends to either
//! carries IP options, and nothing the box sends to itself reaches the port
//! of a plain tunnel. No rule asks for the user of a socket (`meta skuid`):
//! a tunnel packet still has the socket of the packet inside it, so such a
//! rule would drop what every program without root sends over the tunnel
//! from an interface of the box in a VLAN. At an inner port
//! only the peers' own tunnels come in ([`Senders`]): WireGuard lets a peer
//! send only from its inner address, but a VXLAN socket tells its tunnels
//! apart by the VNI alone. ICMP that would lower the path MTU of the box's
//! sockets below what the paths to the peers take is dropped
//! ([`PmtuGuard`]).
//!
//! Older versions learned the endpoints here too (a rule per client that put
//! the keepalives into a set `ep-<tunnel>`, behind a gate per tunnel port),
//! and put the tunnel port back into the packets of the tunnels through NAT
//! (`wl fixed …`, now the program of the tunnel, [`super::nat`]): those
//! rules, the chain and the sets go with the next reconcile, after the
//! programs are in place.
//!
//! The table is written in the syntax of `nft -f`; it is read back as JSON.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;
use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use tokio::io::AsyncWriteExt as _;

pub use super::hook::{LEARN_MAP, LearnKey};
use super::{SysError, SysResult};

/// Name of the tables (families ip and ip6).
pub const TABLE: &str = "wanderlan";
/// The base chain (prerouting).
const CHAIN: &str = "pre";
/// The chain of older versions with one rule per client, reached by
/// keepalives only.
const LEARN_CHAIN: &str = "wl-learn";
/// The base chain of the packets this site sends (output), for `notrack`.
const OUT_CHAIN: &str = "out";
/// The base chain at input that builds between 1.5.2 and 1.5.3 had: it goes.
/// Nothing is there now: a base chain at that hook costs every packet to the
/// box a call, those of WireGuard and those out of it.
const IN_CHAIN: &str = "wl-in";
/// The chain of the lane relay behind [`IN_CHAIN`]: it goes with it.
const RELAY_IN_CHAIN: &str = "wl-relay-in";
/// Comment prefix of the rules that lead from a base chain to the rules for
/// one kind of packet ([`Way`]).
const WAY_PREFIX: &str = "wl way ";
/// Comment of the rules that exempt the tunnel packets from tracking, then
/// [`PORTS`] (older versions: the tunnel port, a rule for each). Tunnel
/// packets to the box itself skip connection tracking (forwarded ones, of a
/// local breakout, keep it: they are masqueraded).
const NOTRACK: &str = "wl notrack local";
/// Comment of the rules that exempt the tunnel packets a server sends to
/// the tunnel port of a peer (from a port per flow), then [`PORTS`] (or
/// the port).
const NOTRACK_OUT: &str = "wl notrack out ";
/// The end of the comment of a rule for all its ports: they are read from
/// the rule itself (a comment holds 127 bytes).
const PORTS: &str = "ports";
/// Comment prefix of the rules of older versions that set the source port:
/// port and VNI.
const FIXED_PREFIX: &str = "wl fixed ";
/// Comment prefix of the guards of the inner ports: port and device.
const GUARD_PREFIX: &str = "wl guard ";
/// Name of the chain of the guards of the fragments ([`FragGuard`]): at
/// prerouting before the defragmenting of connection tracking (-400).
const FRAG_CHAIN: &str = "wl-fragments";
/// The comment of a guard of the fragments.
const FRAG_PREFIX: &str = "wl fguard ";
/// Prefix of the sets of older versions, one per client.
const SET_PREFIX: &str = "ep-";
/// The base chain of [`Shield`] on what the box forwards.
const FORWARD_CHAIN: &str = "wl-forward";
/// The chain of [`Shield`] on what the box sends, behind [`OUT_CHAIN`].
/// (At the raw priority, so before a DNAT of the box's own output: a rule of
/// its administrator that sends something to an inner address or to a plain
/// tunnel's port comes after it.)
const LOCAL_CHAIN: &str = "wl-local";
/// Comment of the rule that drops what would be forwarded into WireGuard.
const FORWARD: &str = "wl forward";
/// Comment of the rule that drops IP options to the inner addresses.
const OPTIONS: &str = "wl options";
/// Comment prefix of the rules that drop what the box sends to itself at
/// the port of a plain tunnel: the port.
const PLAIN_PREFIX: &str = "wl plain ";
/// Comment of the rules that keep what the box forwards from the peers of
/// the plain tunnels.
const PEERS: &str = "wl peers";
/// Comment of the rule that drops IP options to the peers of the plain
/// tunnels.
const PEER_OPTIONS: &str = "wl peer options";
/// The inner addresses of the tunnels and of the relay's legs: 240.0.0.0/4
/// but the limited broadcast, which is no address of a tunnel (as for the
/// cgroup programs of [`super::sock_guard`]).
const INNER: &str = "240.0.0.0-255.255.255.254";
/// The chain of [`Senders`], behind [`CHAIN`].
const INPUT_CHAIN: &str = "wl-input";
/// Comment prefix of the rule of [`Senders`]: the inner port.
const SENDERS_PREFIX: &str = "wl senders ";
/// Comment of the rule after those of [`Senders`]: what is left goes.
const OTHERS: &str = "wl others";
/// The chain of [`PmtuGuard`], behind [`CHAIN`]: its rules alone, so that
/// a new floor rewrites them alone ([`pmtu_script`]).
const PMTU_CHAIN: &str = "wl-pmtu";
/// Comment prefix of the rules of [`PmtuGuard`]: the floor, then the kind.
const PMTU_PREFIX: &str = "wl pmtu ";
/// How far the floor of [`PmtuGuard`] stays below the smallest path MTU
/// measured to a peer.
pub const PMTU_MARGIN: u16 = 80;
/// The floor of [`PmtuGuard`] moves only by this much or more: a rule
/// within it stays as written.
pub const PMTU_STEP: u16 = 8;
/// How long a learned endpoint stays without a new keepalive.
pub const ENDPOINT_TIMEOUT_SECS: u32 = 90;
/// Endpoints kept per client (a NAT that rebinds leaves the old one), as
/// many as the sets of older versions held.
pub const KEPT: usize = 8;
/// Ethertype of the keepalive frames (IEEE local experimental).
pub const KEEPALIVE_ETHERTYPE: u16 = 0x88b5;

/// One client whose endpoint is learned: by the VNI of its tunnel, on the
/// tunnel port of its network.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LearnRule {
    /// The client's tunnel interface (names it among the endpoints).
    pub client: String,
    /// The VNI of its tunnel.
    pub vni: u32,
    /// The tunnel port its packets arrive at (0: a rule of a version
    /// without the port).
    pub port: u16,
}

impl LearnRule {
    /// The rule of an older version, by its comment (`wl learn <client>
    /// <vni> [<port>]`).
    fn from_comment(comment: &str) -> Option<Self> {
        let mut parts = comment.split_whitespace();
        if parts.next() != Some("wl") || parts.next() != Some("learn") {
            return None;
        }
        let client = parts.next()?.to_string();
        let vni = parts.next()?.parse().ok()?;
        let port = match parts.next() {
            Some(p) => p.parse().ok()?,
            None => 0,
        };
        parts.next().is_none().then_some(Self { client, vni, port })
    }
}

/// The guard of an inner port (table `ip wanderlan`): UDP packets to it,
/// addressed to this box (its addresses, broadcast, multicast), that did
/// not come in by the WireGuard device `dev` or one of its `lanes` are
/// dropped. Forwarded ones pass.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Guard {
    /// The inner port of a network.
    pub port: u16,
    /// Its WireGuard device.
    pub dev: String,
    /// Its lane devices that hand what they decrypt on where it comes in
    /// ([`crate::desired::WgLaneSpec::local`]), by name (each named, no
    /// wildcard: another network's device may begin alike).
    pub lanes: Vec<String>,
}

impl Guard {
    /// The guard by the comment of its rule (`wl guard <port> <dev>`, with
    /// lanes `wl guard <port> <dev>,<lane>,...`).
    fn from_comment(comment: &str) -> Option<Self> {
        let mut parts = comment.strip_prefix(GUARD_PREFIX)?.split_whitespace();
        let port = parts.next()?.parse().ok()?;
        let mut devs = parts.next()?.split(',').map(str::to_string);
        let dev = devs.next().filter(|d| !d.is_empty())?;
        let lanes: Vec<String> = devs.collect();
        (parts.next().is_none() && lanes.iter().all(|l| !l.is_empty())).then_some(Self {
            port,
            dev,
            lanes,
        })
    }

    /// The devices it lets in, as nftables writes them after `iifname !=`:
    /// one name, or an anonymous set of them.
    fn devices(&self) -> String {
        if self.lanes.is_empty() {
            format!("\"{}\"", self.dev)
        } else {
            let names: Vec<String> = std::iter::once(&self.dev)
                .chain(&self.lanes)
                .map(|d| format!("\"{d}\""))
                .collect();
            format!("{{ {} }}", names.join(", "))
        }
    }

    /// The text of its comment after [`GUARD_PREFIX`].
    fn label(&self) -> String {
        let mut out = format!("{} {}", self.port, self.dev);
        for lane in &self.lanes {
            out.push(',');
            out.push_str(lane);
        }
        out
    }
}

/// The guard of the fragments to an inner address (table `ip wanderlan`,
/// chain [`FRAG_CHAIN`]): IPv4 fragments to the box's address inside
/// WireGuard that did not come in by the WireGuard device `dev` or one of
/// its `lanes` are dropped, before any reassembly. The tunnel packets a
/// peer splits between the boxes come as fragments; the guard of the inner
/// port ([`Guard`]) sees the port only in the first of them, and one from
/// outside could complete a packet that came out of WireGuard.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FragGuard {
    /// The address of the box inside WireGuard (of a network).
    pub address: Ipv4Addr,
    /// Its WireGuard device.
    pub dev: String,
    /// Its lane devices that hand on what they decrypt where it comes in.
    pub lanes: Vec<String>,
}

impl FragGuard {
    /// The guard by the comment of its rule (`wl fguard <address>
    /// <dev>[,<lane>...]`).
    fn from_comment(comment: &str) -> Option<Self> {
        let mut parts = comment.strip_prefix(FRAG_PREFIX)?.split_whitespace();
        let address = parts.next()?.parse().ok()?;
        let mut devs = parts.next()?.split(',').map(str::to_string);
        let dev = devs.next().filter(|d| !d.is_empty())?;
        let lanes: Vec<String> = devs.collect();
        (parts.next().is_none() && lanes.iter().all(|l| !l.is_empty())).then_some(Self {
            address,
            dev,
            lanes,
        })
    }

    /// The guard of a port with the same devices, for its texts.
    fn as_port(&self) -> Guard {
        Guard {
            port: 0,
            dev: self.dev.clone(),
            lanes: self.lanes.clone(),
        }
    }

    /// The text of its comment after [`FRAG_PREFIX`].
    fn label(&self) -> String {
        let devices = self.as_port().label();
        let devices = devices.split_once(' ').map_or("", |(_, d)| d);
        format!("{} {devices}", self.address)
    }
}

/// Who sends to an inner port (table `ip wanderlan`, chain
/// [`INPUT_CHAIN`]): the packets to it pass where they come out of a
/// WireGuard device of the network to the box's inner address, from the
/// inner address of a peer with the VNI of the tunnel to that peer (in the
/// VXLAN header, 12 bytes into UDP); all others to the box are dropped.
/// WireGuard lets a peer send only from its own inner address, and the guard
/// of the port ([`Guard`]) only what came out of WireGuard; without this a
/// peer could still send into the tunnel to another peer, whose VNI the
/// VXLAN socket takes from anyone. The relay's legs (TCP) and ICMP pass.
///
/// What the rule knows leaves the base chain there: a packet of a tunnel
/// meets no other. It is made before the box puts fragments together (unless
/// connection tracking did), so it looks at the first fragment alone, and
/// reads the reserved byte after the VNI too (0, else VXLAN drops the
/// packet): what matches has 16 bytes. The kernel cuts every fragment but the
/// last to a multiple of 8 bytes and throws a packet away whose fragments
/// overlap, so it keeps those 16, and no later fragment brings another VNI.
/// (One of 15 bytes has the VNI, but the kernel keeps only 8 of them.)
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Senders {
    /// The inner port of a network.
    pub port: u16,
    /// The inner address of the box in it.
    pub address: Ipv4Addr,
    /// The devices its packets come in by: those of the [`Guard`] of the
    /// port.
    pub devices: BTreeSet<String>,
    /// The inner address of each peer with an encrypted tunnel, and the
    /// VNI of that tunnel (never empty: a network without one has none).
    pub peers: BTreeMap<Ipv4Addr, u32>,
    /// They skip connection tracking too: the port is in
    /// [`LearnTable::notrack`] ([`LearnTable::exceptions`] sets it).
    pub notrack: bool,
}

impl Senders {
    /// The rule (after `add rule <table> wl-input`): one lookup, of a set
    /// with every peer behind every device. (The port is not in the set: nft
    /// 1.0.6 to 1.1.3 take one of all five fields, but stop with an assertion
    /// at every list of a table that has it.)
    fn rule(&self) -> String {
        let elements: Vec<String> = (self.devices.iter())
            .flat_map(|device| {
                (self.peers.iter()).map(move |(peer, vni)| {
                    format!("\"{device}\" . {} . {peer} . {}", self.address, vni << 8)
                })
            })
            .collect();
        format!(
            "udp dport {port} iifname . ip daddr . ip saddr . @th,96,32 {{ {} }} {}accept comment \"{SENDERS_PREFIX}{port}\"",
            elements.join(", "),
            if self.notrack { "notrack " } else { "" },
            port = self.port,
        )
    }

    /// The senders of the inner port `port` (the comment of a rule) as
    /// nftables lists that rule (JSON): its set of device, address, peer and
    /// VNI with the byte after it. Anything else (a rule of an older version,
    /// a peer that is not behind every device) gives senders that are never
    /// wanted (no peers), so that the rule is written anew.
    fn from_rule(port: u16, rule: &serde_json::Value) -> Self {
        let read = || {
            let expr = rule.get("expr")?.as_array()?;
            let right = expr.iter().find_map(|e| {
                let m = e.get("match")?;
                let vni = m.get("left")?.get("concat")?.as_array()?.last()?;
                let bits = vni.get("payload")?.get("len")?.as_u64()?;
                (m.get("op")?.as_str()? != "!=" && bits == 32).then(|| m.get("right"))?
            })?;
            let elements: Vec<&serde_json::Value> = match right.get("set") {
                Some(set) => set.as_array()?.iter().collect(),
                None => vec![right],
            };
            let mut address = None;
            let mut devices = BTreeSet::new();
            let mut peers = BTreeMap::new();
            for element in &elements {
                let [device, to, from, vni] = element.get("concat")?.as_array()?.as_slice() else {
                    return None;
                };
                let to: Ipv4Addr = to.as_str()?.parse().ok()?;
                let vni = match vni.as_str() {
                    Some(hex) => u32::from_str_radix(hex.strip_prefix("0x")?, 16).ok()?,
                    None => u32::try_from(vni.as_u64()?).ok()?,
                };
                (vni & 0xff == 0).then_some(())?;
                let vni = vni >> 8;
                let from: Ipv4Addr = from.as_str()?.parse().ok()?;
                if *address.get_or_insert(to) != to || *peers.entry(from).or_insert(vni) != vni {
                    return None;
                }
                devices.insert(device.as_str()?.to_string());
            }
            // (A set has no element twice.)
            (elements.len() == devices.len() * peers.len()).then_some(())?;
            Some(Self {
                port,
                address: address?,
                devices,
                peers,
                notrack: expr.iter().any(|e| e.get("notrack").is_some()),
            })
        };
        read().unwrap_or(Self {
            port,
            address: Ipv4Addr::UNSPECIFIED,
            devices: BTreeSet::new(),
            peers: BTreeMap::new(),
            notrack: false,
        })
    }
}

/// The guard of the path MTU of the box's sockets (table of the family,
/// chain [`PMTU_CHAIN`]): an ICMP "fragmentation needed" (ICMPv6 "packet
/// too big") to the box that reports a path MTU below the floor is dropped
/// where it quotes a UDP packet from one of `ports`. So is one that quotes
/// what anyone can make up to the same end, since the kernel takes it
/// without a look at a socket's sequence numbers or keys: a ping of the box
/// (ICMP), and UDP behind IP options or extension headers, where the rule
/// would not find the port. The kernel keeps the path MTU per destination,
/// whatever the quoted packet was: a forged message from anywhere would
/// lower it towards a peer for every tunnel there for ten minutes. So one
/// that quotes any packet to one of `peers` is dropped too: many a socket
/// or module of the box takes it with no more proof (a UDP socket open to
/// everyone, GRE). What quotes something else to other addresses passes:
/// other tunnels of the box (ESP, AH, GRE, 6in4, IP in IP), TCP, other UDP
/// ports. Each dropped message is
/// counted ([`pmtu_drops`]): a real path that got narrower would be
/// dropped too, so the daemon measures the paths again (at most once in a
/// few minutes). The rules see the messages to the box before it puts
/// fragments together: one that comes in fragments is dropped whole, or what
/// it quotes would be past the first of them (no router sends one so: they
/// hold 576 bytes at most, over IPv6 1280).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PmtuGuard {
    /// The UDP ports of the box's sockets of wanderlan: the control, tunnel,
    /// WireGuard and lane ports of each network.
    pub ports: BTreeSet<u16>,
    /// Where this box sends to its peers, as far as it knows (outer
    /// addresses, of the family of the table).
    pub peers: BTreeSet<std::net::IpAddr>,
    /// The floor from the smallest path MTU the DF probes found to a peer
    /// ([`pmtu_floor`]); `None` before they found one (1280 bytes, 1281
    /// over IPv6). Never from what the kernel keeps for a route: a message
    /// that passed would lower the floor for the next one.
    pub floor: Option<u16>,
}

impl PmtuGuard {
    /// The floor written (over IPv6 with `v6`).
    pub fn floor(&self, v6: bool) -> u16 {
        self.floor.unwrap_or(if v6 { 1281 } else { 1280 })
    }

    /// The rules (after `add rule <table> wl-pmtu`): a message in
    /// fragments, what quotes a ping or
    /// UDP with options, then what quotes the ports, then what quotes a
    /// packet to a peer. In the message: the reported MTU, then the quoted
    /// IP header at byte 8 (version and length, protocol at byte 17, the
    /// next header at byte 14 over IPv6; the destination at byte 24, over
    /// IPv6 at 32), its UDP source port at byte 28 (48; behind a fragment
    /// header, whose next header is at byte 48, 56).
    fn rules(&self, v6: bool) -> Vec<String> {
        let floor = self.floor(v6);
        let ports: Vec<String> = self.ports.iter().map(u16::to_string).collect();
        let ports = ports.join(", ");
        let comment = |kind: &str| format!("counter drop comment \"{PMTU_PREFIX}{floor} {kind}\"");
        let peers: Vec<String> = self.peers.iter().filter_map(|p| quoted(*p, v6)).collect();
        let to_peers = |head: &str| {
            let at = if v6 {
                "@th,256,32 . @th,288,32 . @th,320,32 . @th,352,32"
            } else {
                "@th,192,32"
            };
            let to = (!peers.is_empty()).then(|| peers.join(", "));
            to.map(|to| format!("{head} {at} {{ {to} }} {}", comment("peers")))
        };
        if v6 {
            let head = format!("icmpv6 type packet-too-big icmpv6 mtu < {floor}");
            // Hop-by-hop options, a routing header and destination options,
            // with UDP or ICMPv6 or another extension header after them; a
            // fragment header with all of these but UDP.
            let behind: Vec<String> = [0u8, 43, 44, 60]
                .iter()
                .flat_map(|first| [0u8, 17, 43, 44, 58, 60].map(|next| (*first, next)))
                .filter(|pair| *pair != (44, 17))
                .map(|(first, next)| format!("{first} . {next}"))
                .collect();
            let mut out = vec![
                format!(
                    "exthdr frag exists icmpv6 type packet-too-big {}",
                    comment("fragments")
                ),
                format!("{head} @th,112,8 58 {}", comment("other")),
                format!(
                    "{head} @th,112,8 . @th,384,8 {{ {} }} {}",
                    behind.join(", "),
                    comment("other")
                ),
                format!(
                    "{head} @th,112,8 17 @th,384,16 {{ {ports} }} {}",
                    comment("ports")
                ),
                format!(
                    "{head} @th,112,8 44 @th,384,8 17 @th,448,16 {{ {ports} }} {}",
                    comment("ports")
                ),
            ];
            out.extend(to_peers(&head));
            out
        } else {
            let head = format!(
                "icmp type destination-unreachable icmp code frag-needed icmp mtu < {floor}"
            );
            // The first byte of an IPv4 header: 0x45 without options, up to
            // 0x4f with the most.
            let quoted: Vec<String> = (0x45..=0x4fu8)
                .flat_map(|first| [(first, 1u8), (first, 17)])
                .filter(|pair| *pair != (0x45, 17))
                .map(|(first, protocol)| format!("{first} . {protocol}"))
                .collect();
            let mut out = vec![
                format!(
                    "ip frag-off & 0x3fff != 0 icmp type destination-unreachable icmp code frag-needed {}",
                    comment("fragments")
                ),
                format!(
                    "{head} @th,64,8 . @th,136,8 {{ {} }} {}",
                    quoted.join(", "),
                    comment("other")
                ),
                format!(
                    "{head} @th,136,8 17 @th,224,16 {{ {ports} }} {}",
                    comment("ports")
                ),
            ];
            out.extend(to_peers(&head));
            out
        }
    }

    /// Takes over the ports and peers of `other` (another network, over
    /// IPv6 with `v6`) and its floor where that is lower; one without a
    /// measurement counts with the default.
    fn extend(&mut self, other: &Self, v6: bool) {
        self.ports.extend(&other.ports);
        self.peers.extend(&other.peers);
        if self.floor.is_some() || other.floor.is_some() {
            self.floor = Some(self.floor(v6).min(other.floor(v6)));
        }
    }
}

/// The address `peer` as the destination in a quoted IP header, the way
/// [`PmtuGuard::rules`] compares it (32 bits, over IPv6 four times); `None`
/// where it is of the other family.
fn quoted(peer: std::net::IpAddr, v6: bool) -> Option<String> {
    match peer {
        std::net::IpAddr::V4(ip) if !v6 => Some(u32::from(ip).to_string()),
        std::net::IpAddr::V6(ip) if v6 => {
            let all = u128::from(ip);
            // (32 bits at a time, by design.)
            let words = [96, 64, 32, 0].map(|by| ((all >> by) & 0xffff_ffff).to_string());
            Some(words.join(" . "))
        }
        _ => None,
    }
}

/// The floor of [`PmtuGuard`] for the smallest path MTU `pmtu` measured to
/// a peer: [`PMTU_MARGIN`] below it, at least 553 bytes (the kernel takes
/// no less than 552 anyway) or over IPv6 1281, but never above the path
/// itself (a report of the measured path MTU passes: an IPv6 path of 1280
/// gets 1280).
pub fn pmtu_floor(pmtu: u16, v6: bool) -> u16 {
    pmtu.saturating_sub(PMTU_MARGIN)
        .max(if v6 { 1281 } else { 553 })
        .min(pmtu)
}

/// What nftables keeps from the tunnels beside the cgroup programs of
/// [`super::sock_guard`], which see only the calls of local processes: in
/// chains of their own, written in a transaction of their own
/// ([`shield_script`]); but for what is forwarded they hang behind the base
/// chains of [`learn_script`] ([`Way`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Shield {
    /// There are WireGuard devices of wanderlan: nothing is forwarded into
    /// one (`wlg*`), and what the box sends to an inner address carries no
    /// IP options (a source route would take it there past the programs).
    pub wireguard: bool,
    /// The ports of the plain tunnels over IPv4: what the box sends to
    /// itself there is dropped (their VXLAN sockets take every packet to
    /// their port).
    pub plain: BTreeSet<u16>,
    /// The same over IPv6.
    pub plain6: BTreeSet<u16>,
    /// The peers of the plain tunnels, their address and tunnel port (of
    /// both families): nothing the box forwards goes there (a peer takes
    /// what comes from this box's address at its port as this box's), and
    /// over IPv4 nothing it sends there carries IP options.
    pub peers: BTreeSet<SocketAddr>,
    /// Who sends to the inner ports, one per network with encrypted
    /// tunnels.
    pub senders: BTreeSet<Senders>,
    /// The guard of the path MTU of the networks over IPv4.
    pub pmtu: Option<PmtuGuard>,
    /// The same over IPv6.
    pub pmtu6: Option<PmtuGuard>,
}

impl Shield {
    /// It has rules for the table `ip wanderlan`.
    fn has_v4(&self) -> bool {
        self.wireguard
            || !self.plain.is_empty()
            || self.peers.iter().any(SocketAddr::is_ipv4)
            || !self.senders.is_empty()
            || self.pmtu.is_some()
    }

    /// It has rules for the table `ip6 wanderlan`.
    fn has_v6(&self) -> bool {
        !self.plain6.is_empty()
            || self.peers.iter().any(SocketAddr::is_ipv6)
            || self.pmtu6.is_some()
    }

    /// Takes over the rules of `other` (another network).
    fn extend(&mut self, other: &Self) {
        self.wireguard |= other.wireguard;
        self.plain.extend(&other.plain);
        self.plain6.extend(&other.plain6);
        self.peers.extend(&other.peers);
        self.senders.extend(other.senders.iter().cloned());
        for (mine, theirs, v6) in [
            (&mut self.pmtu, &other.pmtu, false),
            (&mut self.pmtu6, &other.pmtu6, true),
        ] {
            match (mine.as_mut(), theirs) {
                (Some(mine), Some(theirs)) => mine.extend(theirs, v6),
                (None, Some(theirs)) => *mine = Some(theirs.clone()),
                _ => {}
            }
        }
    }

    /// Takes the floors of `written` where the wanted ones are within
    /// [`PMTU_STEP`] of them (the same ports and peers): such rules stay.
    fn keep_floors(&mut self, written: &Self) {
        let pairs = [
            (&mut self.pmtu, &written.pmtu, false),
            (&mut self.pmtu6, &written.pmtu6, true),
        ];
        for (want, have, v6) in pairs {
            if let (Some(want), Some(have)) = (want.as_mut(), have)
                && want.ports == have.ports
                && want.peers == have.peers
                && want.floor(v6).abs_diff(have.floor(v6)) < PMTU_STEP
            {
                want.floor = have.floor;
            }
        }
    }

    /// Without the rules that look into the packets past their headers
    /// (raw payload, which an older nftables may refuse): what is written
    /// where nftables refuses the whole.
    pub fn essential(&self) -> Self {
        Self {
            senders: BTreeSet::new(),
            pmtu: None,
            pmtu6: None,
            ..self.clone()
        }
    }
}

/// A tunnel through NAT whose packets leave from the tunnel port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FixedRule {
    /// The tunnel port.
    pub port: u16,
    /// The VNI of the tunnel.
    pub vni: u32,
}

/// What the box does for the clients behind NAT and for connection
/// tracking, per tunnel port (one per network on the box). The table holds
/// only the exceptions of connection tracking ([`LearnTable::exceptions`]);
/// the clients and the tunnels through NAT are the BPF programs'
/// ([`crate::datapath`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LearnTable {
    /// The clients whose endpoints are learned (on the uplinks).
    pub rules: BTreeSet<LearnRule>,
    /// The tunnel ports whose packets skip connection tracking (0: a rule
    /// of a version without the port, rewritten).
    pub notrack: BTreeSet<u16>,
    /// The tunnel ports of peers whose packets from here (from a port per
    /// flow) skip connection tracking.
    pub notrack_out: BTreeSet<u16>,
    /// [`Self::notrack`] of the networks over IPv6 (table `ip6 wanderlan`).
    pub notrack6: BTreeSet<u16>,
    /// [`Self::notrack_out`] of the networks over IPv6.
    pub notrack_out6: BTreeSet<u16>,
    /// The tunnels through NAT (they send from the tunnel port).
    pub fixed: BTreeSet<FixedRule>,
    /// The guards of the inner ports (table `ip wanderlan`, whether
    /// connection tracking is loaded or not).
    pub guards: BTreeSet<Guard>,
    /// The guards of the fragments to the inner addresses (the same).
    pub frag_guards: BTreeSet<FragGuard>,
    /// What else keeps the tunnels (both tables).
    pub shield: Shield,
}

impl LearnTable {
    /// Nothing to do.
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty() && !self.has_v4() && !self.has_v6() && self.fixed.is_empty()
    }

    /// It has rules for the table `ip wanderlan`.
    pub fn has_v4(&self) -> bool {
        !self.notrack.is_empty()
            || !self.notrack_out.is_empty()
            || !self.guards.is_empty()
            || !self.frag_guards.is_empty()
            || self.shield.has_v4()
    }

    /// It has rules for the table `ip6 wanderlan`.
    pub fn has_v6(&self) -> bool {
        !self.notrack6.is_empty() || !self.notrack_out6.is_empty() || self.shield.has_v6()
    }

    /// The VNIs of the learned clients by tunnel port: what the uplinks
    /// watch for.
    pub fn ports(&self) -> BTreeMap<u16, BTreeSet<u32>> {
        let mut out: BTreeMap<u16, BTreeSet<u32>> = BTreeMap::new();
        for rule in &self.rules {
            out.entry(rule.port).or_default().insert(rule.vni);
        }
        out
    }

    /// What goes into the table: the exceptions of connection tracking,
    /// the guards of the inner ports and the shield (its [`Senders`] with
    /// their exception).
    pub fn exceptions(&self) -> LearnTable {
        let mut shield = self.shield.clone();
        shield.senders = shield
            .senders
            .into_iter()
            .map(|s| Senders {
                notrack: self.notrack.contains(&s.port),
                ..s
            })
            .collect();
        LearnTable {
            notrack: self.notrack.clone(),
            notrack_out: self.notrack_out.clone(),
            notrack6: self.notrack6.clone(),
            notrack_out6: self.notrack_out6.clone(),
            guards: self.guards.clone(),
            frag_guards: self.frag_guards.clone(),
            shield,
            ..LearnTable::default()
        }
    }

    /// Takes over the rules of `other` (another network).
    pub fn extend(&mut self, other: &LearnTable) {
        self.rules.extend(other.rules.iter().cloned());
        self.notrack.extend(other.notrack.iter().copied());
        self.notrack_out.extend(other.notrack_out.iter().copied());
        self.notrack6.extend(other.notrack6.iter().copied());
        self.notrack_out6.extend(other.notrack_out6.iter().copied());
        self.fixed.extend(other.fixed.iter().copied());
        self.guards.extend(other.guards.iter().cloned());
        self.frag_guards.extend(other.frag_guards.iter().cloned());
        self.shield.extend(&other.shield);
    }
}

/// What the tables hold.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LearnState {
    /// The rules (those that learn and those that fix the source port: of
    /// older versions).
    pub table: LearnTable,
    /// The UDP ports the gates of older versions watch, and those of the
    /// guards in the table `ip6 wanderlan` (where the encrypted tunnels ran
    /// over IPv6): both go with the flush of their chain.
    pub gates: BTreeSet<u16>,
    /// The sets of older versions, by client.
    pub sets: BTreeSet<String>,
    /// The chain of older versions that learned where the clients are.
    pub learn_chain: bool,
    /// A base chain or a chain of the shield without rules is there (older
    /// versions kept both `pre` and `out` while the table was there; another
    /// program may flush one), or a rule in the form of an older version; or
    /// this process did not write the tables yet, or another program changed
    /// them since ([`LearnCli`]): to be written anew.
    pub empty_chain: bool,
    /// The chain of the guards of the fragments is there.
    pub frag_chain: bool,
    /// The rules that lead to the chains behind the base chains ([`Way`]),
    /// by family (IPv6 or not) and label.
    pub ways: BTreeSet<(bool, String)>,
    /// The chains there of those behind the base chains, by family and
    /// name, and whether each is a base chain itself (as builds before the
    /// ways made them: it goes, no rule can lead to one).
    pub behind: BTreeMap<(bool, String), bool>,
    /// The table `ip wanderlan` is there.
    pub ip: bool,
    /// The table `ip6 wanderlan` is there.
    pub ip6: bool,
}

impl LearnState {
    /// The state after `table` was written ([`LearnOps::set_learn`]): its
    /// exceptions, each table there that has some.
    pub fn written(table: &LearnTable) -> Self {
        Self {
            table: table.exceptions(),
            frag_chain: !table.frag_guards.is_empty(),
            ways: ways_of(table),
            behind: behind_of(table),
            ip: table.has_v4(),
            ip6: table.has_v6(),
            ..Self::default()
        }
    }

    /// The tables hold the exceptions of connection tracking of `want`
    /// (each table and each base chain there only with rules), and nothing
    /// older versions had there.
    pub fn holds(&self, want: &LearnTable) -> bool {
        let mut want = want.exceptions();
        want.shield.keep_floors(&self.table.shield);
        self.table == want
            && self.gates.is_empty()
            && self.sets.is_empty()
            && !self.learn_chain
            && !self.empty_chain
            && self.ways == ways_of(&want)
            && self.behind == behind_of(&want)
            && self.ip == want.has_v4()
            && self.ip6 == want.has_v6()
    }

    /// [`Self::holds`] but for the rules of [`PmtuGuard`] (a new floor or
    /// other ports): [`pmtu_script`] writes those alone. Not where a table
    /// comes or goes with them (nothing else is in it): that is for the
    /// whole.
    pub fn holds_but_pmtu(&self, want: &LearnTable) -> bool {
        if (self.ip, self.ip6) != (want.has_v4(), want.has_v6()) || self.ways != ways_of(want) {
            return false;
        }
        let mut want = want.clone();
        want.shield.pmtu.clone_from(&self.table.shield.pmtu);
        want.shield.pmtu6.clone_from(&self.table.shield.pmtu6);
        self.holds(&want)
    }

    /// Takes over what `other` read (the other table).
    fn absorb(&mut self, other: Self) {
        self.table.extend(&other.table);
        self.gates.extend(other.gates);
        self.sets.extend(other.sets);
        self.learn_chain |= other.learn_chain;
        self.empty_chain |= other.empty_chain;
        self.frag_chain |= other.frag_chain;
        self.ways.extend(other.ways);
        self.behind.extend(other.behind);
        self.ip |= other.ip;
        self.ip6 |= other.ip6;
    }
}

/// One learned endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Learned {
    /// Source address and port of the client's tunnel packets (an IPv4
    /// address as such, never mapped).
    pub addr: SocketAddr,
    /// How long ago its last keepalive came (the smallest is the newest).
    pub age: Duration,
}

/// A keepalive in the map [`LEARN_MAP`]: the packet it came in, and how
/// long ago the last one came.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Seen {
    /// Source address and port, tunnel port and VNI.
    pub key: LearnKey,
    /// How long ago.
    pub age: Duration,
}

/// The endpoints of the clients of `rules` (by the name of their tunnel),
/// found by the tunnel port and VNI of their keepalives: those from the
/// address the control traffic of the client comes from (`control`, by the
/// name of its tunnel) first, then the others, each the newest first; at
/// most [`KEPT`] each, none older than [`ENDPOINT_TIMEOUT_SECS`]. (Anyone
/// may send a keepalive with the VNI of a client: those never push its own
/// out.)
pub fn endpoints(
    seen: &[Seen],
    rules: &BTreeSet<LearnRule>,
    control: &BTreeMap<String, std::net::IpAddr>,
) -> BTreeMap<String, Vec<Learned>> {
    let timeout = Duration::from_secs(ENDPOINT_TIMEOUT_SECS.into());
    let clients: BTreeMap<(u16, u32), &str> = rules
        .iter()
        .map(|r| ((r.port, r.vni), r.client.as_str()))
        .collect();
    let mut out: BTreeMap<String, Vec<Learned>> = BTreeMap::new();
    for s in seen.iter().filter(|s| s.age < timeout) {
        // Over either family: the tunnel of a client runs over that of its
        // network (an endpoint of the other one is never its own).
        let addr = s.key.source();
        if let Some(client) = clients.get(&(s.key.port(), s.key.vni)) {
            out.entry((*client).to_string())
                .or_default()
                .push(Learned { addr, age: s.age });
        }
    }
    for (client, learned) in &mut out {
        let control = control.get(client).map(|ip| ip.to_canonical());
        learned.sort_by_key(|l| (Some(l.addr.ip().to_canonical()) != control, l.age));
        learned.truncate(KEPT);
    }
    out
}

/// The tables `ip wanderlan` and `ip6 wanderlan`, and the map of the
/// learned endpoints.
pub trait LearnOps: Send + Sync {
    /// What the tables hold, or `None` without either.
    fn learn_state(&self) -> impl Future<Output = SysResult<Option<LearnState>>> + Send;

    /// Writes the exceptions of connection tracking of `table` (the tunnel
    /// packets to and from the ports in `notrack` skip it; those of
    /// `notrack6` in the table `ip6 wanderlan`), and removes what older
    /// versions had there (their rules, gates and sets) and a chain or a
    /// table without rules.
    fn set_learn(&self, table: &LearnTable) -> impl Future<Output = SysResult<()>> + Send;

    /// Writes the rules of the guard of the path MTU of `table` alone, in a
    /// transaction of their own ([`pmtu_script`]): all else holds.
    fn set_pmtu(&self, table: &LearnTable) -> impl Future<Output = SysResult<()>> + Send;

    /// Deletes the tables.
    fn delete_learn(&self) -> impl Future<Output = SysResult<()>> + Send;

    /// The ICMP messages the guard of the path MTU dropped so far
    /// ([`pmtu_drops`]).
    fn pmtu_drops(&self) -> impl Future<Output = SysResult<PmtuDrops>> + Send;

    /// The keepalives the programs of the uplinks saw within
    /// [`ENDPOINT_TIMEOUT_SECS`] (map [`LEARN_MAP`]); older ones are
    /// deleted. None while no program learns.
    fn learned(&self) -> impl Future<Output = SysResult<Vec<Seen>>> + Send;
}

/// A rule in a base chain that leads the packets of one kind to the chain
/// with the rules for them. Each base chain costs every packet of the box a
/// call, with rules or without, and most packets are WireGuard's own (UDP
/// without IP options), which no rule behind a way is for: so there is one
/// base chain at each hook, also for the rules of [`Shield`] and of the lane
/// relay ([`crate::relay::nft_script`]), and such a packet passes it after a
/// few comparisons. At input there is none: what comes in is looked at
/// where it comes in, at prerouting, where the exceptions of connection
/// tracking need a base chain anyway.
struct Way {
    /// The base chain.
    base: &'static str,
    /// What the rule matches, and how it leads there (`goto` only where
    /// nothing after it in the base chain is for these packets).
    rule: String,
    /// The chain with the rules.
    to: &'static str,
    /// The kind of packet, for the comment.
    kind: String,
}

impl Way {
    /// The text of its comment after [`WAY_PREFIX`].
    fn label(&self) -> String {
        format!("{} {}", self.base, self.kind)
    }
}

/// The ways of `table` in the table `ip wanderlan` (`ip6 wanderlan` with
/// `v6`), those of a base chain in their order.
fn ways(table: &LearnTable, v6: bool) -> Vec<Way> {
    let shield = &table.shield;
    let [relay_pre, relay_out] = crate::relay::NFT_CHAINS;
    let mut out = Vec::new();
    let mut way = |base, rule: String, to, kind: String| {
        out.push(Way {
            base,
            rule,
            to,
            kind,
        });
    };
    // First what comes out of the tunnels. (Back here where the chain has no
    // rules, as nftables refuses them, or none for the packet: the guard of
    // the port is after it.)
    for s in shield.senders.iter().filter(|s| !v6 && !s.peers.is_empty()) {
        let port = s.port;
        way(
            CHAIN,
            format!("udp dport {port} jump"),
            INPUT_CHAIN,
            format!("udp {port}"),
        );
    }
    // (The legs of the relay run inside WireGuard: where a network has the
    // guard of its inner port.)
    let relay = !v6 && !table.guards.is_empty();
    // (`ip protocol` and the header's length are read without a call.)
    let tcp = || "ip protocol tcp goto".to_string();
    if relay {
        way(CHAIN, tcp(), relay_pre, "tcp".into());
        // (Whatever protocol a peer writes into them. Back here after it:
        // UDP from such an address has to pass the guards too.)
        let (net, len) = super::headers::NET;
        let short = format!("ip saddr {net}/{len} jump");
        way(CHAIN, short, relay_pre, "short".into());
    }
    if !v6 && (shield.wireguard || shield.peers.iter().any(SocketAddr::is_ipv4)) {
        let options = "ip hdrlength != 5 jump".into();
        way(OUT_CHAIN, options, LOCAL_CHAIN, "options".into());
    }
    let plain = if v6 { &shield.plain6 } else { &shield.plain };
    if !plain.is_empty() {
        let own = "oifname \"lo\" jump".into();
        way(OUT_CHAIN, own, LOCAL_CHAIN, "lo".into());
    }
    if relay {
        way(OUT_CHAIN, tcp(), relay_out, "tcp".into());
    }
    let pmtu = if v6 { &shield.pmtu6 } else { &shield.pmtu };
    if pmtu.as_ref().is_some_and(|g| !g.ports.is_empty()) {
        // (By number: the name takes a list of protocols on the box. What
        // the box forwards is not its own. IPv6 takes such a message at a
        // multicast address and at the anycast address of a prefix too,
        // IPv4 at no broadcast or multicast address.)
        let (icmp, kind) = if v6 {
            ("meta l4proto 58 fib daddr type != unicast goto", "icmpv6")
        } else {
            ("ip protocol 1 fib daddr type local goto", "icmp")
        };
        way(CHAIN, icmp.into(), PMTU_CHAIN, kind.into());
    }
    out
}

/// The labels of all [`ways`] of `table`, by family.
fn ways_of(table: &LearnTable) -> BTreeSet<(bool, String)> {
    [false, true]
        .into_iter()
        .flat_map(|v6| ways(table, v6).into_iter().map(move |w| (v6, w.label())))
        .collect()
}

/// The chains the [`ways`] of `table` lead to, by family: none a base chain.
fn behind_of(table: &LearnTable) -> BTreeMap<(bool, String), bool> {
    [false, true]
        .into_iter()
        .flat_map(|v6| {
            ways(table, v6)
                .into_iter()
                .map(move |w| ((v6, w.to.to_string()), false))
        })
        .collect()
}

/// The chains behind the base chains that a table can have.
fn is_behind(name: &str) -> bool {
    [LOCAL_CHAIN, INPUT_CHAIN, PMTU_CHAIN, RELAY_IN_CHAIN].contains(&name)
        || crate::relay::NFT_CHAINS.contains(&name)
}

/// The script that writes the exceptions of connection tracking of
/// `table`. The table and the chains are created if missing (`add` keeps
/// what exists) and flushed (with them the gates and the rules that fixed
/// the source port of older versions); what else older versions had there
/// (`left`: the chain that learned, the sets of the clients) is deleted.
/// The rules of the networks over IPv6 go into the table `ip6 wanderlan`
/// the same way; a chain without rules goes after its flush, a table
/// without rules goes. The base chains lead to the chains of
/// [`shield_script`] and of the lane relay ([`Way`]), which are made here
/// (what they hold stays), and go here once nothing leads there.
pub fn learn_script(table: &LearnTable, left: &LearnState) -> String {
    let mut out = String::new();
    if table.has_v4() {
        let (notrack, notrack_out) = (&table.notrack, &table.notrack_out);
        let guards = (&table.guards, &table.frag_guards);
        let ways = ways(table, false);
        family_script(&mut out, "ip", notrack, notrack_out, guards, &ways, left);
    } else if left.ip {
        let _ = writeln!(out, "delete table ip {TABLE}");
    }
    if table.has_v6() {
        // No guards (the tunnels inside WireGuard run over IPv4); older
        // versions had no chain that learned and no sets there.
        let (no_guards, no_frag) = (BTreeSet::new(), BTreeSet::new());
        let none = LearnState {
            behind: left.behind.clone(),
            ..LearnState::default()
        };
        let (notrack, notrack_out) = (&table.notrack6, &table.notrack_out6);
        let guards = (&no_guards, &no_frag);
        let ways = ways(table, true);
        family_script(&mut out, "ip6", notrack, notrack_out, guards, &ways, &none);
    } else if left.ip6 {
        let _ = writeln!(out, "delete table ip6 {TABLE}");
    }
    out
}

/// Ports as nftables writes them in a rule: one, or an anonymous set.
fn ports_of(ports: &[u16]) -> String {
    match ports {
        [one] => one.to_string(),
        _ => {
            let ports: Vec<String> = ports.iter().map(u16::to_string).collect();
            format!("{{ {} }}", ports.join(", "))
        }
    }
}

/// The part of [`learn_script`] for the table of `family` (`ip`, `ip6`),
/// with the guards of the inner ports and of the fragments to the inner
/// addresses (only in the table `ip`). A base
/// chain hooks every packet, with rules or without: one that gets none
/// goes in the same transaction, after its flush (the `add` before makes
/// sure the delete finds it, whether it was there or not).
fn family_script(
    out: &mut String,
    family: &str,
    notrack: &BTreeSet<u16>,
    notrack_out: &BTreeSet<u16>,
    (guards, frag_guards): (&BTreeSet<Guard>, &BTreeSet<FragGuard>),
    ways: &[Way],
    left: &LearnState,
) {
    let t = format!("{family} {TABLE}");
    let local: Vec<u16> = notrack.iter().copied().filter(|p| *p != 0).collect();
    let _ = writeln!(out, "add table {t}");
    // The raw priority: before connection tracking.
    let _ = writeln!(
        out,
        "add chain {t} {CHAIN} {{ type filter hook prerouting priority -300; policy accept; }}"
    );
    let _ = writeln!(
        out,
        "add chain {t} {OUT_CHAIN} {{ type filter hook output priority -300; policy accept; }}"
    );
    let _ = writeln!(
        out,
        "add chain {t} {IN_CHAIN} {{ type filter hook input priority 0; policy accept; }}"
    );
    // Before the defragmenting of connection tracking (-400); only where
    // it is wanted or there (older versions never had it).
    let frag_chain = !frag_guards.is_empty() || left.frag_chain;
    if frag_chain {
        let _ = writeln!(
            out,
            "add chain {t} {FRAG_CHAIN} {{ type filter hook prerouting priority -450; policy accept; }}"
        );
    }
    for chain in [CHAIN, OUT_CHAIN, IN_CHAIN] {
        let _ = writeln!(out, "flush chain {t} {chain}");
    }
    // (Nothing leads to them now.)
    let behind: BTreeSet<&str> = ways.iter().map(|w| w.to).collect();
    for ((_, chain), base) in left
        .behind
        .iter()
        .filter(|((v6, _), _)| *v6 == (family == "ip6"))
    {
        if *base || !behind.contains(chain.as_str()) {
            let _ = writeln!(out, "flush chain {t} {chain}");
            let _ = writeln!(out, "delete chain {t} {chain}");
        }
    }
    for chain in &behind {
        let _ = writeln!(out, "add chain {t} {chain}");
    }
    if frag_chain {
        let _ = writeln!(out, "flush chain {t} {FRAG_CHAIN}");
    }
    if frag_chain && frag_guards.is_empty() {
        let _ = writeln!(out, "delete chain {t} {FRAG_CHAIN}");
    }
    for guard in frag_guards {
        let (address, devices) = (guard.address, guard.as_port().devices());
        let _ = writeln!(
            out,
            "add rule {t} {FRAG_CHAIN} ip daddr {address} ip frag-off & 0x3fff != 0 iifname != {devices} drop comment \"{FRAG_PREFIX}{}\"",
            guard.label()
        );
    }
    // Its rules use the sets: emptied first (the gates that jumped there
    // are gone with the flush above).
    if left.learn_chain {
        let _ = writeln!(out, "flush chain {t} {LEARN_CHAIN}");
        let _ = writeln!(out, "delete chain {t} {LEARN_CHAIN}");
    }
    for set in &left.sets {
        let _ = writeln!(out, "delete set {t} {set}");
    }
    let leads = |base: &str| ways.iter().any(|w| w.base == base);
    if local.is_empty() && guards.is_empty() && !leads(CHAIN) {
        let _ = writeln!(out, "delete chain {t} {CHAIN}");
    }
    if local.is_empty() && notrack_out.is_empty() && !leads(OUT_CHAIN) {
        let _ = writeln!(out, "delete chain {t} {OUT_CHAIN}");
    }
    if !leads(IN_CHAIN) {
        let _ = writeln!(out, "delete chain {t} {IN_CHAIN}");
    }
    // First: what a way takes needs no look at the rest.
    for way in ways {
        let (base, rule, to, label) = (way.base, &way.rule, way.to, way.label());
        let _ = writeln!(
            out,
            "add rule {t} {base} {rule} {to} comment \"{WAY_PREFIX}{label}\""
        );
    }
    // (All ports in one lookup: a packet of WireGuard meets one rule here,
    // however many lanes there are.)
    if !local.is_empty() {
        let ports = ports_of(&local);
        let _ = writeln!(
            out,
            "add rule {t} {CHAIN} udp dport {ports} fib daddr type local notrack comment \"{NOTRACK} {PORTS}\""
        );
        let _ = writeln!(
            out,
            "add rule {t} {OUT_CHAIN} udp sport {ports} notrack comment \"{NOTRACK} {PORTS}\""
        );
    }
    if !notrack_out.is_empty() {
        let ports: Vec<u16> = notrack_out.iter().copied().collect();
        let _ = writeln!(
            out,
            "add rule {t} {OUT_CHAIN} udp dport {} notrack comment \"{NOTRACK_OUT}{PORTS}\"",
            ports_of(&ports)
        );
    }
    // (Of UDP alone, as are the exceptions.)
    for guard in guards {
        let (port, devices, label) = (guard.port, guard.devices(), guard.label());
        let _ = writeln!(
            out,
            "add rule {t} {CHAIN} udp dport {port} iifname != {devices} fib daddr type {{ local, broadcast, multicast }} drop comment \"{GUARD_PREFIX}{label}\""
        );
    }
}

/// The script that writes the rules of [`Shield`] into the tables
/// [`learn_script`] keeps (each table with rules). Run after it, in a
/// transaction of its own: where nftables refuses one of these rules, the
/// guards and the exceptions stay in place. A chain that gets no rules
/// goes after its flush.
pub fn shield_script(table: &LearnTable) -> String {
    shield_text(table, &table.shield)
}

/// [`shield_script`] with the rules of `shield` alone, in the chains the
/// base chains lead to for `table`.
fn shield_text(table: &LearnTable, shield: &Shield) -> String {
    let mut out = String::new();
    let senders: BTreeSet<Senders> = (table.exceptions().shield.senders)
        .into_iter()
        .filter(|s| shield.senders.iter().any(|w| w.port == s.port))
        .collect();
    let shield = &Shield {
        senders,
        ..shield.clone()
    };
    for (family, there) in [("ip", table.has_v4()), ("ip6", table.has_v6())] {
        if there {
            let ways = ways(table, family == "ip6");
            let behind: BTreeSet<&str> = ways.iter().map(|w| w.to).collect();
            shield_family(&mut out, family, shield, &behind);
        }
    }
    out
}

/// The part of [`shield_script`] for the table of `family`, where the base
/// chains lead to the chains `behind`.
fn shield_family(out: &mut String, family: &str, shield: &Shield, behind: &BTreeSet<&str>) {
    let t = format!("{family} {TABLE}");
    // (WireGuard carries the inner addresses over IPv4 only.)
    let v4 = family == "ip";
    let wireguard = v4 && shield.wireguard;
    let plain = if v4 { &shield.plain } else { &shield.plain6 };
    let senders: Vec<&Senders> = shield
        .senders
        .iter()
        .filter(|s| v4 && !s.peers.is_empty())
        .collect();
    let peers: Vec<String> = shield
        .peers
        .iter()
        .filter(|p| p.is_ipv4() == v4)
        .map(|p| format!("{} . {}", p.ip(), p.port()))
        .collect();
    let peers = (!peers.is_empty()).then(|| peers.join(", "));
    let _ = writeln!(
        out,
        "add chain {t} {FORWARD_CHAIN} {{ type filter hook forward priority 0; policy accept; }}"
    );
    let _ = writeln!(out, "flush chain {t} {FORWARD_CHAIN}");
    if !wireguard && peers.is_none() {
        let _ = writeln!(out, "delete chain {t} {FORWARD_CHAIN}");
    }
    // (These are there: [`learn_script`] ran before.)
    for chain in [LOCAL_CHAIN, INPUT_CHAIN, PMTU_CHAIN] {
        if behind.contains(chain) {
            let _ = writeln!(out, "flush chain {t} {chain}");
        }
    }
    if wireguard {
        let _ = writeln!(
            out,
            "add rule {t} {FORWARD_CHAIN} oifname \"wlg*\" drop comment \"{FORWARD}\""
        );
        let _ = writeln!(
            out,
            "add rule {t} {LOCAL_CHAIN} ip daddr {INNER} ip hdrlength != 5 drop comment \"{OPTIONS}\""
        );
    }
    if let Some(peers) = &peers {
        let ip = if v4 { "ip" } else { "ip6" };
        let _ = writeln!(
            out,
            "add rule {t} {FORWARD_CHAIN} {ip} daddr . udp dport {{ {peers} }} drop comment \"{PEERS}\""
        );
        if v4 {
            let _ = writeln!(
                out,
                "add rule {t} {LOCAL_CHAIN} ip daddr . udp dport {{ {peers} }} ip hdrlength != 5 drop comment \"{PEER_OPTIONS}\""
            );
        }
    }
    // What the box sends to one of its own addresses leaves by `lo`.
    for port in plain {
        let _ = writeln!(
            out,
            "add rule {t} {LOCAL_CHAIN} oifname \"lo\" udp dport {port} drop comment \"{PLAIN_PREFIX}{port}\""
        );
    }
    // (What none of them knows goes, unless the box forwards it.)
    for s in &senders {
        let _ = writeln!(out, "add rule {t} {INPUT_CHAIN} {}", s.rule());
    }
    if !senders.is_empty() {
        let _ = writeln!(
            out,
            "add rule {t} {INPUT_CHAIN} fib daddr type {{ local, broadcast, multicast }} drop comment \"{OTHERS}\""
        );
    }
    pmtu_family(out, family, shield);
}

/// The script that writes the rules of [`PmtuGuard`] alone, into the
/// tables there are ([`PMTU_CHAIN`]): a new floor or other ports, where
/// all else holds ([`LearnState::holds_but_pmtu`]). [`shield_script`] has
/// it at its end.
pub fn pmtu_script(table: &LearnTable) -> String {
    let mut out = String::new();
    if table.has_v4() {
        pmtu_family(&mut out, "ip", &table.shield);
    }
    if table.has_v6() {
        pmtu_family(&mut out, "ip6", &table.shield);
    }
    out
}

/// The part of [`pmtu_script`] for the table of `family`.
fn pmtu_family(out: &mut String, family: &str, shield: &Shield) {
    let t = format!("{family} {TABLE}");
    let v6 = family == "ip6";
    let pmtu = if v6 { &shield.pmtu6 } else { &shield.pmtu };
    let pmtu = pmtu.as_ref().filter(|g| !g.ports.is_empty());
    if let Some(guard) = pmtu {
        let _ = writeln!(out, "flush chain {t} {PMTU_CHAIN}");
        for rule in guard.rules(v6) {
            let _ = writeln!(out, "add rule {t} {PMTU_CHAIN} {rule}");
        }
    }
}

/// The scripts of [`shield_script`] to try in turn: the whole, then (where
/// it has rules that look into the packets) without those
/// ([`Shield::essential`]), so that an nftables that refuses them keeps
/// the rest.
pub fn shield_scripts(table: &LearnTable) -> Vec<String> {
    let mut out = vec![shield_script(table)];
    let essential = table.shield.essential();
    if essential != table.shield {
        out.push(shield_text(table, &essential));
    }
    out.retain(|s| !s.is_empty());
    out
}

/// How long one `nft` call may take (a stuck lock would block the
/// reconciliation).
const NFT_TIMEOUT: Duration = Duration::from_secs(30);
/// The program of nftables.
const NFT: &str = "nft";

/// The result of a run of `nft` within [`NFT_TIMEOUT`] (killed after it).
fn nft_output(
    what: &str,
    output: Result<std::io::Result<std::process::Output>, tokio::time::error::Elapsed>,
) -> SysResult<Vec<u8>> {
    let output = output
        .map_err(|_| {
            SysError::new(
                what,
                format!("nft did not answer within {} s", NFT_TIMEOUT.as_secs()),
            )
        })?
        .map_err(|e| SysError::new(what, e))?;
    if output.status.success() {
        Ok(output.stdout)
    } else {
        Err(SysError::new(
            what,
            String::from_utf8_lossy(&output.stderr).trim().to_string(),
        ))
    }
}

/// What `nft -j <args>` prints (a read: `list …`), within [`NFT_TIMEOUT`].
pub(crate) async fn nft_json(what: &str, args: &[&str]) -> SysResult<String> {
    let run = tokio::process::Command::new(NFT)
        .arg("-j")
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .output();
    let out = nft_output(what, tokio::time::timeout(NFT_TIMEOUT, run).await)?;
    String::from_utf8(out).map_err(|e| SysError::new(what, e))
}

/// How long the list of the tables is taken from memory ([`list_tables`]):
/// within one round of the reconciliation, which asks for it for the
/// tables of the learning, of the breakout and of the port mappings.
const TABLES_TTL: Duration = Duration::from_secs(2);
/// The list of the tables as last read: when, and the count of the writes
/// ([`WRITES`]) it was read after.
static TABLES: Mutex<Option<(Instant, u64, String)>> = Mutex::new(None);
/// Writes through [`apply_script`] (begun) and changes of other programs
/// ([`forget`]): a list read before one is old.
static WRITES: AtomicU64 = AtomicU64::new(0);
/// Changes of other programs that may be some of the tables [`TABLE`]
/// ([`forget`]): what [`LearnCli`] remembers of them from before is old.
static CHANGES: AtomicU64 = AtomicU64::new(0);
/// The tables another program changed, which this process did not write anew
/// since: each with the count of [`WRITES`] at that.
static TOUCHED: Mutex<BTreeMap<&'static str, u64>> = Mutex::new(BTreeMap::new());
/// What tells of the last runs of `nft` that change something, and when it
/// began: the process of each, and its mark ([`marked`]).
static RUNS: Mutex<VecDeque<(Sign, Instant)>> = Mutex::new(VecDeque::new());
/// How many of them are kept, and how long one is taken for this process's
/// ([`NFT_TIMEOUT`] and the moment the watch takes to hear of it): the
/// number of a process may be another's later.
const RUNS_KEPT: usize = 128;
const RUN_COUNTS: Duration = Duration::from_secs(40);

fn touched_lock() -> std::sync::MutexGuard<'static, BTreeMap<&'static str, u64>> {
    TOUCHED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// What was read of the tables is old: another program changed something.
/// Where it is known what, those `tables` count as changed until they are
/// written anew ([`apply_script`], [`LearnCli::set_learn`]), also where the
/// table itself is there still: what is judged by the hash in its comment
/// ([`list_tables`]) or by its presence ([`is_touched`]) lacks a chain or a
/// rule, or has another one. So do the tables [`TABLE`] where it is not known
/// (`None`): most of their rules are known by their comment alone.
pub(super) fn forget(tables: Option<&BTreeSet<&'static str>>) {
    let now = WRITES.fetch_add(1, Ordering::SeqCst);
    let mut touched = touched_lock();
    touched.extend(tables.into_iter().flatten().map(|table| (*table, now)));
    if tables.is_none_or(|t| t.contains(TABLE)) {
        touched.insert(TABLE, now);
        CHANGES.fetch_add(1, Ordering::SeqCst);
    }
}

/// Another program changed the table `name`, which was not written anew
/// since.
pub(super) fn is_touched(name: &str) -> bool {
    touched_lock().contains_key(name)
}

/// A script that began at the count `began` and went through: the tables it
/// makes anew are as they should be, but for what was changed since. (Not
/// [`TABLE`]: that takes more than one, [`LearnCli::set_learn`].)
fn written_anew(touched: &mut BTreeMap<&'static str, u64>, script: &str, began: u64) {
    touched.retain(|table, at| {
        *at >= began
            || *table == TABLE
            || !script.lines().any(|line| {
                line.strip_prefix("delete table ")
                    .and_then(|rest| rest.split_once(' '))
                    .is_some_and(|(_, name)| name == *table)
            })
    });
}

/// What a transaction of nftables says of who made it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Sign {
    /// The process, or the port of its socket (the same in one PID
    /// namespace).
    Process(u32),
    /// The name of a table it made and deleted again that begins with
    /// [`MARK`].
    Mark(String),
}

/// How the marks of the scripts of this process begin ([`marked`]).
pub(super) const MARK: &str = "wl-own-";

/// `script` with a mark of its own at the end, and that: a table with a
/// random name, made and deleted in the same transaction. The kernel tells
/// of both, so the watch ([`super::nft_watch`]) knows the transaction
/// whatever process it came from: `nft` may be a script that starts the
/// real one, whose number nobody here knows. The table is never there for
/// anyone, before the transaction or after it.
///
/// Only for such a script ([`is_script`]): to delete a table the kernel waits
/// until no CPU looks at it any more, and `nft` ends only then, so each write
/// takes some 9 ms longer.
pub(super) fn marked(script: &str) -> (String, Sign) {
    // (The keys of each are random.)
    let number = std::hash::BuildHasher::hash_one(&std::hash::RandomState::new(), 0_u8);
    let mark = format!("{MARK}{number:016x}");
    let script = format!(
        "{}\nadd table ip {mark}\ndelete table ip {mark}\n",
        script.trim_end_matches('\n')
    );
    (script, Sign::Mark(mark))
}

/// True where `name` runs a script and not a program itself: the first
/// executable file of that name in the folders of `path`, as the one that is
/// started, does not begin as programs do. Also where that cannot be read.
/// (Looked at before each write, some microseconds: it may be put in place
/// at any time.)
fn is_script(name: &str, path: Option<&std::ffi::OsStr>) -> bool {
    use std::io::Read as _;
    use std::os::unix::fs::PermissionsExt as _;
    let Some(file) = std::env::split_paths(path.unwrap_or("/bin:/usr/bin".as_ref()))
        .map(|dir| dir.join(name))
        .find(|file| {
            file.metadata()
                .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        })
    else {
        return false;
    };
    let mut magic = [0; 4];
    !std::fs::File::open(file)
        .and_then(|mut f| f.read_exact(&mut magic))
        .is_ok_and(|()| magic == *b"\x7fELF")
}

/// True if `sign` is that of a run of `nft` of this process that changes
/// something, or was a moment ago.
pub(super) fn is_own_run(sign: &Sign) -> bool {
    RUNS.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .any(|(own, began)| own == sign && began.elapsed() < RUN_COUNTS)
}

pub(super) fn own_run(sign: Sign) {
    let mut runs = RUNS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    runs.truncate(RUNS_KEPT - 1);
    runs.push_front((sign, Instant::now()));
}

/// The list of the tables `json` with those of `touched` shown as changed:
/// their comment, which has the hash of their rules, is not wanderlan's.
fn with_touched(json: String, touched: &BTreeMap<&'static str, u64>) -> String {
    if touched.is_empty() {
        return json;
    }
    let Ok(mut value) = serde_json::from_str::<serde_json::Value>(&json) else {
        return json;
    };
    let objects = value.get_mut("nftables").and_then(|n| n.as_array_mut());
    for table in objects
        .into_iter()
        .flatten()
        .filter_map(|o| o.get_mut("table")?.as_object_mut())
    {
        let name = table.get("name").and_then(|n| n.as_str());
        if name.is_some_and(|n| touched.contains_key(n)) {
            table.insert("comment".into(), "changed by another program".into());
        }
    }
    value.to_string()
}

/// `nft -j list tables`: at most one run within [`TABLES_TTL`] and none
/// after a write of this process ([`apply_script`]) or a change of another
/// program ([`forget`]), whose tables have another comment than theirs.
pub(crate) async fn list_tables() -> SysResult<String> {
    let json = read_list().await?;
    Ok(with_touched(json, &touched_lock()))
}

async fn read_list() -> SysResult<String> {
    let lock = || {
        TABLES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    };
    let writes = WRITES.load(Ordering::SeqCst);
    if let Some((at, read_after, json)) = lock().as_ref()
        && *read_after == writes
        && at.elapsed() < TABLES_TTL
    {
        return Ok(json.clone());
    }
    let json = nft_json("list nftables tables", &["list", "tables"]).await?;
    if WRITES.load(Ordering::SeqCst) == writes {
        *lock() = Some((Instant::now(), writes, json.clone()));
    }
    Ok(json)
}

/// Runs `nft -f -` with `script`, marked as this process's ([`marked`])
/// where `nft` is a script.
pub(crate) async fn apply_script(what: &str, script: &str) -> SysResult<()> {
    let began = WRITES.fetch_add(1, Ordering::SeqCst);
    let args = ["-f", "-"];
    let result = if is_script(NFT, std::env::var_os("PATH").as_deref()) {
        let (own, mark) = marked(script);
        own_run(mark);
        run_script(what, &own, &args).await
    } else {
        run_script(what, script, &args).await
    };
    WRITES.fetch_add(1, Ordering::SeqCst);
    if result.is_ok() {
        written_anew(&mut touched_lock(), script, began);
    }
    result
}

/// Runs nft with `args`, which read `script` from its input.
async fn run_script(what: &str, script: &str, args: &[&str]) -> SysResult<()> {
    let run = async {
        let mut child = tokio::process::Command::new(NFT)
            .args(args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        // (Before it has its script: its changes are known as its own.)
        if let Some(pid) = child.id() {
            own_run(Sign::Process(pid));
        }
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(script.as_bytes()).await?;
        }
        child.wait_with_output().await
    };
    nft_output(what, tokio::time::timeout(NFT_TIMEOUT, run).await).map(drop)
}

/// Reads the state from `nft -j list table ip wanderlan` (or `ip6`, whose
/// rules go to the fields of IPv6).
pub fn parse_state(json: &str) -> Option<LearnState> {
    let value: serde_json::Value = serde_json::from_str(json).ok()?;
    let mut state = LearnState::default();
    let family = |object: &serde_json::Value| {
        object
            .get("family")
            .and_then(|f| f.as_str())
            .unwrap_or("ip")
            .to_string()
    };
    // The base chains there, and the chains with rules (by family).
    let mut base = BTreeSet::new();
    let mut used = BTreeSet::new();
    // The rules of the guard of the path MTU by family (IPv6 or not): their
    // floors, kinds and ports.
    let mut pmtu: BTreeMap<bool, PmtuRead> = BTreeMap::new();
    // The rule after those of the senders is there.
    let mut others = false;
    for object in value.get("nftables")?.as_array()? {
        if let Some(table) = object.get("table")
            && table.get("name").and_then(|n| n.as_str()) == Some(TABLE)
        {
            match family(table).as_str() {
                "ip" => state.ip = true,
                "ip6" => state.ip6 = true,
                _ => {}
            }
        } else if let Some(rule) = object.get("rule") {
            if let Some(chain) = rule.get("chain").and_then(|c| c.as_str()) {
                used.insert((family(rule), chain.to_string()));
            }
            let comment = rule.get("comment").and_then(|c| c.as_str()).unwrap_or("");
            let v6 = family(rule) == "ip6";
            if let Some(label) = comment.strip_prefix(WAY_PREFIX) {
                state.ways.insert((v6, label.to_string()));
            } else if let Some(port) = comment.strip_prefix("wl learn gate ") {
                state.gates.extend(port.trim().parse::<u16>().ok());
            } else if let Some(guard) = FragGuard::from_comment(comment) {
                state.table.frag_guards.insert(guard);
            } else if let Some(guard) = Guard::from_comment(comment) {
                if v6 {
                    state.gates.insert(guard.port);
                } else {
                    state.table.guards.insert(guard);
                }
            } else if let Some(port) = comment.strip_prefix(NOTRACK_OUT) {
                let ports = if v6 {
                    &mut state.table.notrack_out6
                } else {
                    &mut state.table.notrack_out
                };
                if port == PORTS {
                    ports.extend(udp_ports(rule));
                } else {
                    // (A rule for each port, as older versions wrote them:
                    // written anew.)
                    state.empty_chain = true;
                    ports.extend(port.trim().parse::<u16>().ok());
                }
            } else if let Some(rest) = comment.strip_prefix(NOTRACK) {
                let ports = if v6 {
                    &mut state.table.notrack6
                } else {
                    &mut state.table.notrack
                };
                if rest.trim() == PORTS {
                    ports.extend(udp_ports(rule));
                } else {
                    // (The same. Without a port: of a version before
                    // networks.)
                    state.empty_chain = true;
                    ports.insert(rest.trim().parse().unwrap_or(0));
                }
            } else if let Some(rest) = comment.strip_prefix(FIXED_PREFIX) {
                let mut parts = rest.split_whitespace();
                if let (Some(port), Some(vni)) = (
                    parts.next().and_then(|p| p.parse().ok()),
                    parts.next().and_then(|v| v.parse().ok()),
                ) {
                    state.table.fixed.insert(FixedRule { port, vni });
                }
            } else if let Some(rule) = LearnRule::from_comment(comment) {
                state.table.rules.insert(rule);
            } else if let Some(port) = comment.strip_prefix(SENDERS_PREFIX)
                && let Ok(port) = port.parse()
                && !v6
            {
                let senders = Senders::from_rule(port, rule);
                state.table.shield.senders.insert(senders);
            } else if comment == OTHERS && !v6 {
                others = true;
            } else if let Some(rest) = comment.strip_prefix(PMTU_PREFIX) {
                // (Built before the rules had a chain of their own: written
                // anew.)
                if rule.get("chain").and_then(|c| c.as_str()) != Some(PMTU_CHAIN) {
                    state.empty_chain = true;
                }
                let read = pmtu.entry(v6).or_default();
                let mut parts = rest.split_whitespace();
                read.floors
                    .insert(parts.next().and_then(|f| f.parse().ok()));
                let kind = parts.next().unwrap_or_default();
                match kind {
                    "ports" => read.ports.extend(quoted_ports(rule)),
                    "peers" => read.peers.extend(quoted_peers(rule)),
                    _ => {}
                }
                read.kinds.insert(kind.to_string());
            } else if [FORWARD, OPTIONS].contains(&comment) && !v6 {
                state.table.shield.wireguard = true;
            } else if [PEERS, PEER_OPTIONS].contains(&comment) {
                state.table.shield.peers.extend(peers_of(rule));
            } else if let Some(port) = comment.strip_prefix(PLAIN_PREFIX) {
                let ports = if v6 {
                    &mut state.table.shield.plain6
                } else {
                    &mut state.table.shield.plain
                };
                ports.extend(port.parse::<u16>().ok());
            }
        } else if let Some(set) = object.get("set")
            && let Some(name) = set.get("name").and_then(|n| n.as_str())
            && name.starts_with(SET_PREFIX)
        {
            state.sets.insert(name.to_string());
        } else if let Some(chain) = object.get("chain")
            && let Some(name) = chain.get("name").and_then(|n| n.as_str())
        {
            if name == LEARN_CHAIN {
                state.learn_chain = true;
            } else if name == FRAG_CHAIN {
                state.frag_chain = true;
                base.insert((family(chain), name.to_string()));
            } else if [CHAIN, OUT_CHAIN, IN_CHAIN, FORWARD_CHAIN].contains(&name) {
                base.insert((family(chain), name.to_string()));
            } else if is_behind(name) {
                let key = (family(chain) == "ip6", name.to_string());
                state.behind.insert(key, chain.get("hook").is_some());
            }
        }
    }
    state.empty_chain |= !base.is_subset(&used);
    // (Nor does one of the shield's behind them go without rules: its ways
    // are there only where it has some. The relay looks after its own.)
    let shield = [LOCAL_CHAIN, INPUT_CHAIN, PMTU_CHAIN];
    let unfilled = state.behind.keys().any(|(v6, name)| {
        let family = if *v6 { "ip6" } else { "ip" };
        shield.contains(&name.as_str()) && !used.contains(&(family.to_string(), name.clone()))
    });
    state.empty_chain |= unfilled;
    state.empty_chain |= others == state.table.shield.senders.is_empty();
    // All rules with one floor, else written anew (never wanted: no
    // ports).
    for (v6, mut read) in pmtu {
        // (Those of the peers only where there are some.)
        let peers = read.kinds.remove("peers") != read.peers.is_empty();
        let all = read.kinds.iter().eq(["fragments", "other", "ports"]) && peers;
        let guard = match read.floors.into_iter().collect::<Vec<_>>().as_slice() {
            [Some(floor)] if all => PmtuGuard {
                ports: read.ports,
                peers: read.peers,
                floor: Some(*floor),
            },
            _ => PmtuGuard::default(),
        };
        if v6 {
            state.table.shield.pmtu6 = Some(guard);
        } else {
            state.table.shield.pmtu = Some(guard);
        }
    }
    Some(state)
}

/// What [`parse_state`] reads of the rules of [`PmtuGuard`] in a table.
#[derive(Debug, Default)]
struct PmtuRead {
    floors: BTreeSet<Option<u16>>,
    kinds: BTreeSet<String>,
    ports: BTreeSet<u16>,
    peers: BTreeSet<std::net::IpAddr>,
}

/// The UDP ports a rule of the exceptions of connection tracking matches,
/// as nftables lists it (JSON).
fn udp_ports(rule: &serde_json::Value) -> BTreeSet<u16> {
    set_of(rule, |l| {
        let field = l.get("payload").and_then(|p| p.get("field"));
        field
            .and_then(|f| f.as_str())
            .is_some_and(|f| f.ends_with("port"))
    })
    .iter()
    .filter_map(|p| u16::try_from(p.as_u64()?).ok())
    .collect()
}

/// The quoted source ports a rule of [`PmtuGuard`] matches, as nftables
/// lists it (JSON): the set (or the one value) its 16 bits of raw payload
/// are compared with.
fn quoted_ports(rule: &serde_json::Value) -> BTreeSet<u16> {
    let right = rule
        .get("expr")
        .and_then(|e| e.as_array())
        .into_iter()
        .flatten()
        .filter_map(|e| e.get("match"))
        .find(|m| {
            m.get("left")
                .and_then(|l| l.get("payload"))
                .and_then(|p| p.get("len"))
                .and_then(serde_json::Value::as_u64)
                == Some(16)
        })
        .and_then(|m| m.get("right"));
    let values = match right.and_then(|r| r.get("set")) {
        Some(set) => set.as_array().cloned().unwrap_or_default(),
        None => right.cloned().into_iter().collect(),
    };
    values
        .iter()
        .filter_map(serde_json::Value::as_u64)
        .filter_map(|p| u16::try_from(p).ok())
        .collect()
}

/// The elements of the set (or the one value) that the first match of a
/// rule compares with whose left side passes `left`, as nftables lists the
/// rule (JSON).
fn set_of(
    rule: &serde_json::Value,
    left: impl Fn(&serde_json::Value) -> bool,
) -> Vec<serde_json::Value> {
    let right = rule
        .get("expr")
        .and_then(|e| e.as_array())
        .into_iter()
        .flatten()
        .filter_map(|e| e.get("match"))
        .find(|m| m.get("left").is_some_and(&left))
        .and_then(|m| m.get("right"));
    match right.and_then(|r| r.get("set")) {
        Some(set) => set.as_array().cloned().unwrap_or_default(),
        None => right.cloned().into_iter().collect(),
    }
}

/// The quoted destinations a rule of [`PmtuGuard`] matches ([`quoted`]).
fn quoted_peers(rule: &serde_json::Value) -> BTreeSet<std::net::IpAddr> {
    let word = |v: &serde_json::Value| u32::try_from(v.as_u64()?).ok();
    set_of(rule, |l| {
        let len = l.get("payload").and_then(|p| p.get("len"));
        l.get("concat").is_some() || len.and_then(serde_json::Value::as_u64) == Some(32)
    })
    .iter()
    .filter_map(|e| match e.get("concat").and_then(|c| c.as_array()) {
        None => Some(std::net::Ipv4Addr::from(word(e)?).into()),
        Some(words) if words.len() == 4 => {
            let all = words
                .iter()
                .try_fold(0u128, |all, w| Some((all << 32) | u128::from(word(w)?)))?;
            Some(std::net::Ipv6Addr::from(all).into())
        }
        Some(_) => None,
    })
    .collect()
}

/// The peers a rule of [`PEERS`] keeps (address and port).
fn peers_of(rule: &serde_json::Value) -> BTreeSet<SocketAddr> {
    set_of(rule, |l| l.get("concat").is_some())
        .iter()
        .filter_map(|e| {
            let [ip, port] = e.get("concat")?.as_array()?.as_slice() else {
                return None;
            };
            let ip: std::net::IpAddr = ip.as_str()?.parse().ok()?;
            Some(SocketAddr::new(ip, u16::try_from(port.as_u64()?).ok()?))
        })
        .collect()
}

/// The ICMP messages the rules of [`PmtuGuard`] dropped in the JSON of a
/// table (their counters).
fn pmtu_drops_of(json: &str) -> u64 {
    let value: serde_json::Value = serde_json::from_str(json).unwrap_or_default();
    value
        .get("nftables")
        .and_then(|n| n.as_array())
        .into_iter()
        .flatten()
        .filter_map(|o| o.get("rule"))
        .filter(|r| {
            r.get("comment")
                .and_then(|c| c.as_str())
                .is_some_and(|c| c.starts_with(PMTU_PREFIX))
        })
        .filter_map(|r| r.get("expr")?.as_array())
        .flatten()
        .filter_map(|e| e.get("counter")?.get("packets")?.as_u64())
        .sum()
}

/// The writes of the rules of [`PmtuGuard`] by this process: each starts
/// their counters anew.
static PMTU_WRITES: AtomicU64 = AtomicU64::new(0);

/// What the counters of the guard of the path MTU say ([`pmtu_drops`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PmtuDrops {
    /// The ICMP messages dropped, both tables (0 without them).
    pub dropped: u64,
    /// How often the rules were written: where this differs from the read
    /// before, the counters started anew in between (so a count above the
    /// one before is not more drops).
    pub written: u64,
}

/// The ICMP messages the guard of the path MTU dropped ([`PmtuGuard`]).
pub async fn pmtu_drops() -> SysResult<PmtuDrops> {
    let written = PMTU_WRITES.load(Ordering::SeqCst);
    let (ip, ip6) = present().await?;
    let mut dropped = 0;
    for (family, there) in [("ip", ip), ("ip6", ip6)] {
        if there {
            dropped += pmtu_drops_of(&read_table(family).await?);
        }
    }
    Ok(PmtuDrops { dropped, written })
}

/// How long the state read from (or written to) the table is trusted while
/// the table is there (or not) as it was.
const STATE_TTL: Duration = Duration::from_secs(120);
/// How long it is trusted without a look whether the table is there: `nft
/// flush ruleset` (a reload of nftables.service) removes it.
const CHECK_TTL: Duration = Duration::from_secs(5);

/// The state as last read or written (`None`: no table).
#[derive(Debug, Clone)]
struct CachedState {
    /// When, and when it was last seen that the tables are there (or not)
    /// as it says.
    full_at: Instant,
    checked_at: Instant,
    /// The count of [`CHANGES`] before that.
    changes: u64,
    state: Option<LearnState>,
}

/// The tables there are, as a state says: (`ip`, `ip6`).
fn presence(state: Option<&LearnState>) -> (bool, bool) {
    state.map_or((false, false), |s| (s.ip, s.ip6))
}

/// The tables with the `nft` binary ([`LearnOps`] but the map). The state
/// is remembered for a while (every reconcile asks for it, and a read runs
/// `nft` twice), with a look at the list of the tables (one run of `nft`)
/// every few seconds; not beyond a change of another program ([`forget`]).
///
/// Many rules are told by their comment, not by what they do. So what
/// another program changed is written anew whole, whatever is read, and so
/// are once the rules this process finds at its start: another version may
/// have written them.
#[derive(Debug, Clone, Default)]
pub struct LearnCli {
    cache: std::sync::Arc<std::sync::Mutex<Option<CachedState>>>,
    /// This process wrote the tables.
    written: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl LearnCli {
    fn lock(&self) -> std::sync::MutexGuard<'_, Option<CachedState>> {
        self.cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Remembers `state`, read or written after the count `changes`.
    fn store(&self, changes: u64, state: Option<LearnState>) {
        let now = Instant::now();
        *self.lock() = Some(CachedState {
            full_at: now,
            checked_at: now,
            changes,
            state,
        });
    }

    fn forget(&self) {
        *self.lock() = None;
    }

    /// What is remembered, unless another program changed something since.
    fn remembered(&self) -> Option<CachedState> {
        let changes = CHANGES.load(Ordering::SeqCst);
        self.lock().clone().filter(|c| c.changes == changes)
    }

    /// What the tables hold, or `None` without either.
    pub async fn learn_state(&self) -> SysResult<Option<LearnState>> {
        let now = Instant::now();
        let changes = CHANGES.load(Ordering::SeqCst);
        let there = match self.remembered() {
            Some(c) if now.duration_since(c.checked_at) < CHECK_TTL => return Ok(c.state),
            Some(c) => {
                let there = present().await?;
                if there == presence(c.state.as_ref()) && now.duration_since(c.full_at) < STATE_TTL
                {
                    // (Unless it was read or written meanwhile.)
                    if let Some(kept) = self.lock().as_mut()
                        && kept.full_at == c.full_at
                    {
                        kept.checked_at = now;
                    }
                    return Ok(c.state);
                }
                there
            }
            None => present().await?,
        };
        let mut state = read_tables(there).await?;
        if let Some(state) = &mut state {
            state.empty_chain |= self.foreign();
        }
        self.store(changes, state.clone());
        Ok(state)
    }

    /// The rules there are not all this process's.
    fn foreign(&self) -> bool {
        !self.written.load(Ordering::SeqCst) || is_touched(TABLE)
    }

    /// The tables were written whole, from the count `began` of [`WRITES`]
    /// on: they are this process's, but for what was changed since.
    fn wrote(&self, began: u64) {
        self.written.store(true, Ordering::SeqCst);
        touched_lock().retain(|table, at| *table != TABLE || *at >= began);
    }

    /// See [`LearnOps::set_learn`].
    pub async fn set_learn(&self, table: &LearnTable) -> SysResult<()> {
        let result = self.write_learn(table).await;
        // Another program may delete the tables between the two
        // transactions of a write: then the whole goes in once more.
        if result.is_err()
            && present()
                .await
                .is_ok_and(|(ip, ip6)| (table.has_v4() && !ip) || (table.has_v6() && !ip6))
        {
            return self.write_learn(table).await;
        }
        result
    }

    async fn write_learn(&self, table: &LearnTable) -> SysResult<()> {
        let changes = CHANGES.load(Ordering::SeqCst);
        let began = WRITES.load(Ordering::SeqCst);
        let left = read_tables(present().await?).await?.unwrap_or_default();
        let script = learn_script(table, &left);
        let what = if table.has_v6() || left.ip6 {
            "apply nftables tables ip and ip6 wanderlan"
        } else {
            "apply nftables table ip wanderlan"
        };
        if let Err(e) = apply_script(what, &script).await {
            self.forget();
            return Err(e);
        }
        // Where nftables refuses the whole, what it takes goes in all the
        // same; the refusal is reported (and the whole tried again with
        // the next reconcile).
        let mut shielded = Ok(());
        PMTU_WRITES.fetch_add(1, Ordering::SeqCst);
        for script in shield_scripts(table) {
            let what = "apply the nftables chains that keep the tunnels";
            match apply_script(what, &script).await {
                Ok(()) => break,
                Err(e) => {
                    shielded = shielded.and(Err(e));
                }
            }
        }
        match &shielded {
            Ok(()) => {
                self.wrote(began);
                self.store(changes, Some(LearnState::written(table)));
            }
            Err(_) => self.forget(),
        }
        shielded
    }

    /// See [`LearnOps::set_pmtu`].
    pub async fn set_pmtu(&self, table: &LearnTable) -> SysResult<()> {
        PMTU_WRITES.fetch_add(1, Ordering::SeqCst);
        let what = "apply the nftables chain that guards the path MTU";
        let result = apply_script(what, &pmtu_script(table)).await;
        match &result {
            Ok(()) => {
                if let Some(state) = self.lock().as_mut().and_then(|c| c.state.as_mut()) {
                    state.table.shield.pmtu.clone_from(&table.shield.pmtu);
                    state.table.shield.pmtu6.clone_from(&table.shield.pmtu6);
                }
            }
            Err(_) => self.forget(),
        }
        result
    }

    /// Deletes the tables (`ip wanderlan` also where neither seems there).
    pub async fn delete_learn(&self) -> SysResult<()> {
        let changes = CHANGES.load(Ordering::SeqCst);
        let (ip, ip6) = present().await?;
        let mut script = String::new();
        if ip || !ip6 {
            let _ = writeln!(script, "delete table ip {TABLE}");
        }
        if ip6 {
            let _ = writeln!(script, "delete table ip6 {TABLE}");
        }
        let result = apply_script("delete nftables table ip wanderlan", &script).await;
        match &result {
            Ok(()) => self.store(changes, None),
            Err(_) => self.forget(),
        }
        result
    }
}

/// What the tables there are hold, `None` without either.
async fn read_tables((ip, ip6): (bool, bool)) -> SysResult<Option<LearnState>> {
    let mut state: Option<LearnState> = None;
    for (family, there) in [("ip", ip), ("ip6", ip6)] {
        if !there {
            continue;
        }
        if let Some(read) = parse_state(&read_table(family).await?) {
            match state.as_mut() {
                Some(s) => s.absorb(read),
                None => state = Some(read),
            }
        }
    }
    Ok(state)
}

/// Which of the tables are there: (`ip wanderlan`, `ip6 wanderlan`).
async fn present() -> SysResult<(bool, bool)> {
    Ok(tables_there(&list_tables().await?))
}

/// The tables of wanderlan in the JSON of `nft -j list tables`: (`ip`,
/// `ip6`).
fn tables_there(json: &str) -> (bool, bool) {
    let state = parse_state(json).unwrap_or_default();
    (state.ip, state.ip6)
}

/// The table of `family` as JSON (it is there).
async fn read_table(family: &str) -> SysResult<String> {
    nft_json(
        &format!("list nftables table {family} wanderlan"),
        &["list", "table", family, TABLE],
    )
    .await
}

/// What the table `ip wanderlan` has of the lane relay.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RelayChains {
    /// The base chains lead to its chains ([`crate::relay::NFT_CHAINS`]).
    pub led: bool,
    /// Those of its chains that hold rules, and the base chains of older
    /// versions ([`crate::relay::NFT_CHAINS_OLD`]).
    pub chains: BTreeSet<String>,
}

/// The chains of the lane relay in the table `ip wanderlan`; `None` without
/// the table (the relay never makes it: the reconcile does, for the guards
/// of the inner ports, and would remove a table without its own rules).
pub async fn relay_chains() -> SysResult<Option<RelayChains>> {
    if !present().await?.0 {
        return Ok(None);
    }
    Ok(Some(relay_chains_of(&read_table("ip").await?)))
}

/// The relay's chains in the JSON of a table.
fn relay_chains_of(json: &str) -> RelayChains {
    use crate::relay::{NFT_CHAINS, NFT_CHAINS_OLD};
    let value: serde_json::Value = serde_json::from_str(json).unwrap_or_default();
    let objects = || {
        let all = value.get("nftables").and_then(|n| n.as_array());
        all.into_iter().flatten()
    };
    let text = |v: &serde_json::Value, key: &str| Some(v.get(key)?.as_str()?.to_string());
    let rules = || objects().filter_map(|o| o.get("rule"));
    let ways: BTreeSet<String> = rules()
        .filter_map(|r| Some(text(r, "comment")?.strip_prefix(WAY_PREFIX)?.to_string()))
        .collect();
    let old = objects()
        .filter_map(|o| text(o.get("chain")?, "name"))
        .filter(|n| NFT_CHAINS_OLD.contains(&n.as_str()));
    RelayChains {
        led: [CHAIN, OUT_CHAIN]
            .iter()
            .all(|base| ways.contains(&format!("{base} tcp"))),
        chains: rules()
            .filter_map(|r| text(r, "chain"))
            .filter(|n| NFT_CHAINS.contains(&n.as_str()))
            .chain(old)
            .collect(),
    }
}

/// Runs a script of the lane relay ([`crate::relay::nft_script`],
/// [`crate::relay::nft_delete_script`]).
pub async fn apply_relay(what: &str, script: &str) -> SysResult<()> {
    apply_script(what, script).await
}

/// Whether nftables and the kernel would take a script of the lane relay
/// ([`crate::relay::nft_announce_check`]): nothing is changed.
pub async fn check_relay(what: &str, script: &str) -> SysResult<()> {
    run_script(what, script, &["--check", "-f", "-"]).await
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A table another program took a rule out of keeps its comment with
    /// the hash: it counts as changed until it is written anew, by a script
    /// that began after that.
    #[test]
    fn a_table_another_program_changed_is_written_anew() {
        use crate::sys::breakout;
        let hash = "0123456789abcdef";
        let json = format!(
            r#"{{"nftables": [{{"metainfo": {{}}}},
            {{"table": {{"family": "inet", "name": "wanderlan-breakout", "handle": 1, "comment": "{}{hash}"}}}},
            {{"table": {{"family": "inet", "name": "firewalld", "handle": 2, "comment": "theirs"}}}}]}}"#,
            breakout::COMMENT_PREFIX,
        );
        let judged = |touched: &BTreeMap<&'static str, u64>| {
            breakout::parse_tables(&with_touched(json.clone(), touched)).unwrap()
        };
        let mut touched = BTreeMap::new();
        assert_eq!(judged(&touched).as_deref(), Some(hash));
        touched.insert(breakout::TABLE, 7);
        assert_eq!(judged(&touched).as_deref(), Some("?"), "there, not its own");
        assert!(with_touched(json.clone(), &touched).contains("theirs"));
        // Not by a script for another table, nor by one that began before.
        let script = breakout::delete_script(false);
        written_anew(&mut touched, "delete table inet wanderlan-box\n", 8);
        written_anew(
            &mut touched,
            "add element inet wanderlan-breakout a { 1 }",
            8,
        );
        written_anew(&mut touched, &script, 7);
        assert_eq!(touched.len(), 1);
        written_anew(&mut touched, &script, 8);
        assert!(touched.is_empty());
        assert_eq!(judged(&touched).as_deref(), Some(hash));
        assert_eq!(
            with_touched("no json".into(), &[("a", 1)].into()),
            "no json"
        );
    }

    /// For the tests of what is remembered, which is one for the process.
    static MEMORY: Mutex<()> = Mutex::new(());

    /// Every reconcile asks for the state, mostly from memory: after another
    /// program took something out of the tables it is read again at once.
    /// (The reconcile after a second `nft flush ruleset` within 5 s took the
    /// tables for there, and they stayed away until the next.)
    #[test]
    fn what_is_remembered_of_the_tables_ends_with_a_change_of_another_program() {
        let _one = MEMORY.lock();
        let cli = LearnCli::default();
        let changes = || CHANGES.load(Ordering::SeqCst);
        cli.store(changes(), Some(LearnState::written(&table())));
        assert!(cli.remembered().is_some());
        // Another table of wanderlan is none of it.
        forget(Some(&[crate::boxif::filter::TABLE].into()));
        assert!(cli.remembered().is_some());
        forget(Some(&[TABLE].into()));
        assert!(cli.remembered().is_none());
        // Nor may a write be trusted that began before the change.
        let before = changes();
        forget(None);
        cli.store(before, None);
        assert!(cli.remembered().is_none());
        cli.store(changes(), None);
        assert!(cli.remembered().is_some_and(|c| c.state.is_none()));
    }

    /// A rule with other content under the same comment (of another version,
    /// of a saved ruleset, put in by hand) is not seen by reading: the whole
    /// is written anew after each change, and once after the start.
    #[test]
    fn the_rules_are_written_anew_at_the_start_and_after_a_change_of_another_program() {
        let _one = MEMORY.lock();
        let cli = LearnCli::default();
        let writes = || WRITES.load(Ordering::SeqCst);
        assert!(cli.foreign(), "whoever wrote them");
        cli.wrote(writes());
        assert!(!cli.foreign());
        forget(Some(&[crate::boxif::filter::TABLE].into()));
        assert!(!cli.foreign(), "another table");
        for change in [Some(&[TABLE].into()), None] {
            // A write that began before the change may not have it.
            let before = writes();
            forget(change);
            cli.wrote(before);
            assert!(cli.foreign());
            cli.wrote(writes());
            assert!(!cli.foreign());
        }
        // Nor does one transaction of several count for all of them.
        let mut touched = BTreeMap::from([(TABLE, 1)]);
        written_anew(&mut touched, "delete table ip wanderlan\n", 2);
        assert_eq!(touched.len(), 1);
    }

    fn table() -> LearnTable {
        LearnTable {
            rules: [LearnRule {
                client: "lab".into(),
                vni: 0x12_3456,
                port: 51822,
            }]
            .into(),
            notrack: [51822].into(),
            notrack_out: [51822, 51900].into(),
            notrack6: BTreeSet::new(),
            notrack_out6: BTreeSet::new(),
            fixed: [FixedRule {
                port: 51822,
                vni: 0x12_3456,
            }]
            .into(),
            guards: BTreeSet::new(),
            frag_guards: BTreeSet::new(),
            shield: Shield::default(),
        }
    }

    /// The relay's chains are found by name, those of older versions (base
    /// chains) too; its rules are none of the reconcile's (their comments).
    #[test]
    fn the_chains_of_the_relay_are_its_own() {
        let json = r#"{"nftables": [
          {"metainfo": {"json_schema_version": 1}},
          {"table": {"family": "ip", "name": "wanderlan", "handle": 1}},
          {"chain": {"family": "ip", "table": "wanderlan", "name": "pre", "handle": 1, "type": "filter", "hook": "prerouting", "prio": -300, "policy": "accept"}},
          {"chain": {"family": "ip", "table": "wanderlan", "name": "relay-pre", "handle": 2, "type": "filter", "hook": "prerouting", "prio": -300, "policy": "accept"}},
          {"chain": {"family": "ip", "table": "wanderlan", "name": "relay-in", "handle": 3, "type": "filter", "hook": "input", "prio": 0, "policy": "accept"}},
          {"rule": {"family": "ip", "table": "wanderlan", "chain": "pre", "handle": 4, "comment": "wl guard 51824 wlgx", "expr": []}},
          {"rule": {"family": "ip", "table": "wanderlan", "chain": "relay-pre", "handle": 5, "comment": "wl relay in", "expr": []}},
          {"rule": {"family": "ip", "table": "wanderlan", "chain": "relay-in", "handle": 6, "comment": "wl relay join", "expr": []}}
        ]}"#;
        let read = relay_chains_of(json);
        assert!(read.chains.iter().eq(["relay-in", "relay-pre"]));
        assert!(!read.led, "nothing leads to its chains of this version");
        let state = parse_state(json).unwrap();
        assert!(state.ip && !state.empty_chain && state.behind.is_empty());
        assert_eq!(state.table.guards.len(), 1);
        assert!(state.table.rules.is_empty() && state.table.notrack.is_empty());
        // What this version writes: led there, one of the chains filled.
        for (ip, _) in SHIELDED {
            let none = RelayChains {
                led: true,
                chains: BTreeSet::new(),
            };
            assert_eq!(relay_chains_of(ip), none);
            let filled = ip.replacen(
                r#""chain": "wl-fragments""#,
                r#""chain": "wl-relay-out""#,
                1,
            );
            assert!(relay_chains_of(&filled).chains.iter().eq(["wl-relay-out"]));
            let cut = ip.replace("wl way pre tcp", "wl other");
            assert!(!relay_chains_of(&cut).led);
        }
    }

    /// A packet passes one base chain at each hook, which leads it on by its
    /// kind: the packets of WireGuard, UDP without IP options, meet a few
    /// comparisons there and nothing else.
    #[test]
    fn one_base_chain_at_each_hook_leads_to_the_rules_for_a_packet() {
        let table = shielded();
        let whole = learn_script(&table, &LearnState::default()) + &shield_script(&table);
        for family in ["ip", "ip6"] {
            // (One that is made to be deleted, for older builds, is none.)
            let hooks = |hook: &str| {
                let hook = format!("hook {hook} ");
                let base = format!("add chain {family} wanderlan ");
                whole
                    .lines()
                    .filter_map(|l| l.strip_prefix(&base).filter(|l| l.contains(&hook)))
                    .filter_map(|l| l.split_once(' '))
                    .filter(|(name, _)| {
                        !whole.contains(&format!("delete chain {family} wanderlan {name}\n"))
                    })
                    .count()
            };
            // (The fragments need one before connection tracking.)
            let fragments = usize::from(family == "ip");
            assert_eq!(
                ["prerouting", "input", "output", "forward"].map(hooks),
                [1 + fragments, 0, 1, 1],
                "{family}"
            );
        }
        // `goto` leaves out what comes after it: only for what no rule there
        // is for (TCP and ICMP; the guards, the exceptions of connection
        // tracking are of UDP).
        for v6 in [false, true] {
            for way in ways(&table, v6) {
                let own = ["tcp", "icmp", "icmpv6"].contains(&way.kind.as_str());
                assert_eq!(way.rule.ends_with(" goto"), own, "{}", way.label());
            }
        }
        // (The relay's chains are none, whatever its guards.)
        let own = Ipv4Addr::new(240, 1, 2, 3);
        let guards = crate::relay::Guards::default();
        assert!(!crate::relay::nft_script(own, &guards, true, true).contains(" hook "));
        // A way that is missing, a chain that is one too many or a base
        // chain itself (as builds before had them): written anew.
        let (ip, ip6) = SHIELDED[2];
        let read = |ip: &str| {
            let mut state = parse_state(ip).unwrap();
            state.absorb(parse_state(ip6).unwrap());
            state
        };
        assert!(read(ip).holds(&table));
        let cut = read(&ip.replace("wl way out options", "wl other"));
        assert!(!cut.holds(&table) && !cut.holds_but_pmtu(&table));
        let mut more = read(ip);
        more.behind.insert((true, "wl-input".into()), false);
        assert!(!more.holds(&table));
        let script = learn_script(&table, &more);
        assert!(script.contains("delete chain ip6 wanderlan wl-input\n"));
        assert_eq!(script.matches(" wl-input\n").count(), 3, "{script}");
        let mut based = read(ip);
        based.behind.insert((false, "wl-pmtu".into()), true);
        assert!(!based.holds(&table));
        let script = learn_script(&table, &based);
        let at = |line: &str| {
            script
                .find(line)
                .unwrap_or_else(|| panic!("{line}: {script}"))
        };
        assert!(
            at("flush chain ip wanderlan pre\n") < at("flush chain ip wanderlan wl-pmtu\n")
                && at("delete chain ip wanderlan wl-pmtu\n")
                    < at("add chain ip wanderlan wl-pmtu\n")
                && at("add chain ip wanderlan wl-pmtu\n") < at("goto wl-pmtu")
        );
        // Another program emptied one of the shield's: written anew, also
        // where its rules are told by those of another chain (`wl options`
        // by `wl forward`). The relay looks after its own.
        let emptied = |chain: &str| {
            let mut value: serde_json::Value = serde_json::from_str(ip).unwrap();
            let objects = value["nftables"].as_array_mut().unwrap();
            objects.retain(|o| o["rule"]["chain"] != chain);
            read(&value.to_string())
        };
        let encrypted = LearnTable {
            shield: Shield {
                plain: BTreeSet::new(),
                ..table.shield.clone()
            },
            ..table.clone()
        };
        for chain in [LOCAL_CHAIN, INPUT_CHAIN, PMTU_CHAIN, FORWARD_CHAIN] {
            let mut state = emptied(chain);
            assert!(!state.holds(&table), "{chain}");
            assert!(
                !state.holds_but_pmtu(&table) || chain == PMTU_CHAIN,
                "{chain}"
            );
            // (Without plain tunnels nothing else tells of it.)
            state.ways.remove(&(false, "out lo".into()));
            state.table.shield.plain.clear();
            assert!(!state.holds(&encrypted), "{chain}");
        }
        // Without encrypted tunnels nothing leads to the relay's.
        let plain = LearnTable {
            guards: BTreeSet::new(),
            ..table.clone()
        };
        let script = learn_script(&plain, &read(ip));
        assert!(script.contains("delete chain ip wanderlan wl-relay-out\n"));
        assert!(!script.contains("goto wl-relay"));
    }

    #[test]
    fn the_script_writes_the_exceptions_and_removes_what_older_versions_had() {
        let left = LearnState {
            sets: ["ep-lab".to_string()].into(),
            learn_chain: true,
            ..LearnState::default()
        };
        let script = learn_script(&table(), &left);
        // Prerouting and output at the raw priority, notrack both ways.
        for needle in [
            "add chain ip wanderlan pre { type filter hook prerouting priority -300; policy accept; }",
            "add chain ip wanderlan out { type filter hook output priority -300; policy accept; }",
            "flush chain ip wanderlan pre",
            "flush chain ip wanderlan out",
            "add rule ip wanderlan pre udp dport 51822 fib daddr type local notrack comment \"wl notrack local ports\"",
            "add rule ip wanderlan out udp sport 51822 notrack comment \"wl notrack local ports\"",
            // To the tunnel ports of the peers (a server's own flows).
            "add rule ip wanderlan out udp dport { 51822, 51900 } notrack comment \"wl notrack out ports\"",
            // What 1.1.x learned with: emptied, then gone.
            "flush chain ip wanderlan wl-learn\ndelete chain ip wanderlan wl-learn\ndelete set ip wanderlan ep-lab",
        ] {
            assert!(script.contains(needle), "{needle} not in\n{script}");
        }
        // The clients and the tunnels through NAT are the programs'.
        for not in ["add set", "jump", "goto", "update @", "sport set"] {
            assert!(!script.contains(not), "{not} in\n{script}");
        }
        // Nothing left: nothing deleted but the base chain that gets no
        // rules.
        let fresh = learn_script(&table(), &LearnState::default());
        let deleted: Vec<&str> = fresh.lines().filter(|l| l.contains("delete")).collect();
        assert_eq!(deleted, ["delete chain ip wanderlan wl-in"]);
        let tracked = LearnTable {
            notrack: BTreeSet::new(),
            notrack_out: BTreeSet::new(),
            ..table()
        };
        assert!(!learn_script(&tracked, &left).contains("notrack"));
    }

    #[test]
    fn what_older_versions_had_is_read_back() {
        // As nft 1.0/1.1 print a table of 1.1.x.
        let json = r#"{"nftables": [
            {"metainfo": {"version": "1.1.3", "json_schema_version": 1}},
            {"table": {"family": "ip", "name": "wanderlan", "handle": 1}},
            {"chain": {"family": "ip", "table": "wanderlan", "name": "pre", "handle": 1}},
            {"chain": {"family": "ip", "table": "wanderlan", "name": "wl-learn", "handle": 2}},
            {"set": {"family": "ip", "name": "ep-lab", "table": "wanderlan", "type": ["ipv4_addr", "inet_service"], "handle": 3, "size": 8, "flags": ["timeout", "dynamic"], "timeout": 90,
              "elem": [{"elem": {"val": {"concat": ["203.0.113.7", 40001]}, "timeout": 90, "expires": 61}}]}},
            {"rule": {"family": "ip", "table": "wanderlan", "chain": "pre", "handle": 5, "comment": "wl learn gate 51822", "expr": []}},
            {"rule": {"family": "ip", "table": "wanderlan", "chain": "wl-learn", "handle": 6, "comment": "wl learn lab 1193046 51822", "expr": []}},
            {"rule": {"family": "ip", "table": "wanderlan", "chain": "pre", "handle": 7, "comment": "wl notrack local 51822", "expr": []}},
            {"rule": {"family": "ip", "table": "wanderlan", "chain": "out", "handle": 8, "comment": "wl fixed 51822 1193046", "expr": []}},
            {"rule": {"family": "ip", "table": "wanderlan", "chain": "out", "handle": 9, "comment": "wl notrack out 51822", "expr": []}},
            {"rule": {"family": "ip", "table": "wanderlan", "chain": "out", "handle": 10, "comment": "wl notrack out 51900", "expr": []}}
        ]}"#;
        let old = parse_state(json).unwrap();
        assert_eq!(old.table.rules, table().rules);
        assert_eq!(old.table.fixed, table().fixed);
        assert_eq!(
            (old.gates.clone(), old.sets.clone(), old.learn_chain),
            ([51822].into(), ["ep-lab".to_string()].into(), true)
        );
        assert!(old.ip && !old.ip6);
        assert!(!old.holds(&table()), "rewritten without them");
        // Only the exceptions: held.
        let now = LearnState::written(&table());
        assert!(now.holds(&table()));
        // Rules of a version before networks (no ports) are rewritten.
        let before =
            parse_state(&json.replace("wl notrack local 51822", "wl notrack local")).unwrap();
        assert!(before.table.notrack.contains(&0));
        // A base chain without rules (older versions kept both) is
        // rewritten away; one that is not there is not missed.
        let guarded = LearnTable {
            guards: [Guard {
                port: 51824,
                dev: "wlgx".into(),
                lanes: Vec::new(),
            }]
            .into(),
            ..LearnTable::default()
        };
        let json = r#"{"nftables": [
            {"table": {"family": "ip", "name": "wanderlan", "handle": 1}},
            {"chain": {"family": "ip", "table": "wanderlan", "name": "pre", "handle": 1, "type": "filter", "hook": "prerouting", "prio": -300, "policy": "accept"}},
            {"chain": {"family": "ip", "table": "wanderlan", "name": "out", "handle": 2, "type": "filter", "hook": "output", "prio": -300, "policy": "accept"}},
            {"rule": {"family": "ip", "table": "wanderlan", "chain": "pre", "handle": 3, "comment": "wl guard 51824 wlgx", "expr": []}}
        ]}"#;
        let old = parse_state(json).unwrap();
        assert!(old.empty_chain && !old.holds(&guarded), "{old:?}");
        let without_out: Vec<&str> = json
            .lines()
            .filter(|l| !l.contains(r#""name": "out""#))
            .collect();
        let now = parse_state(&without_out.join("\n")).unwrap();
        assert!(!now.empty_chain && !now.holds(&guarded), "no ways: {now:?}");
        assert_eq!(now.table, guarded);
        assert!(LearnState::written(&guarded).holds(&guarded));
    }

    /// The tables as nft 1.0.6, 1.0.9 and 1.1.3 print them once
    /// [`learn_script`] and [`shield_script`] of [`shielded`] ran.
    const SHIELDED: [(&str, &str); 3] = [
        (
            include_str!("testdata/shield/1.0.6-ip.json"),
            include_str!("testdata/shield/1.0.6-ip6.json"),
        ),
        (
            include_str!("testdata/shield/1.0.9-ip.json"),
            include_str!("testdata/shield/1.0.9-ip6.json"),
        ),
        (
            include_str!("testdata/shield/1.1.3-ip.json"),
            include_str!("testdata/shield/1.1.3-ip6.json"),
        ),
    ];

    fn shielded() -> LearnTable {
        let [wlgx, lane] = [0, 1].map(|n| move || devices()[n].clone());
        LearnTable {
            notrack: [51823, 51824, 51825].into(),
            guards: [Guard {
                port: 51824,
                dev: wlgx(),
                lanes: vec![lane()],
            }]
            .into(),
            frag_guards: [FragGuard {
                address: "240.1.2.3".parse().unwrap(),
                dev: wlgx(),
                lanes: vec![lane()],
            }]
            .into(),
            shield: Shield {
                wireguard: true,
                plain: [51822].into(),
                plain6: [52822].into(),
                peers: [
                    "192.0.2.7:51822".parse().unwrap(),
                    "198.51.100.9:51822".parse().unwrap(),
                    "[2001:db8::7]:52822".parse().unwrap(),
                ]
                .into(),
                senders: [senders()].into(),
                pmtu: Some(PmtuGuard {
                    ports: [51821, 51822, 51823, 51825].into(),
                    peers: ["192.0.2.7", "198.51.100.9"]
                        .map(|p| p.parse().unwrap())
                        .into(),
                    floor: Some(1420),
                }),
                pmtu6: Some(PmtuGuard {
                    ports: [52821, 52822].into(),
                    peers: ["2001:db8::7", "2001:db8:1::9"]
                        .map(|p| p.parse().unwrap())
                        .into(),
                    floor: None,
                }),
            },
            ..LearnTable::default()
        }
    }

    /// The WireGuard device of the network and a lane of it.
    fn devices() -> [String; 2] {
        ["wlgx".to_string(), "wlgx1".to_string()]
    }

    /// Two peers at the inner port 51824, one with the largest VNI.
    fn senders() -> Senders {
        Senders {
            port: 51824,
            address: "240.1.2.3".parse().unwrap(),
            devices: devices().into(),
            peers: [
                ("240.0.0.2".parse().unwrap(), 100),
                ("247.1.2.3".parse().unwrap(), 0xff_ffff),
            ]
            .into(),
            notrack: true,
        }
    }

    #[test]
    fn the_shield_has_chains_and_a_transaction_of_its_own() {
        let table = shielded();
        let learn = learn_script(&table, &LearnState::default());
        assert_eq!(
            learn,
            "add table ip wanderlan\n\
             add chain ip wanderlan pre { type filter hook prerouting priority -300; policy accept; }\n\
             add chain ip wanderlan out { type filter hook output priority -300; policy accept; }\n\
             add chain ip wanderlan wl-in { type filter hook input priority 0; policy accept; }\n\
             add chain ip wanderlan wl-fragments { type filter hook prerouting priority -450; policy accept; }\n\
             flush chain ip wanderlan pre\n\
             flush chain ip wanderlan out\n\
             flush chain ip wanderlan wl-in\n\
             add chain ip wanderlan wl-input\n\
             add chain ip wanderlan wl-local\n\
             add chain ip wanderlan wl-pmtu\n\
             add chain ip wanderlan wl-relay-out\n\
             add chain ip wanderlan wl-relay-pre\n\
             flush chain ip wanderlan wl-fragments\n\
             add rule ip wanderlan wl-fragments ip daddr 240.1.2.3 ip frag-off & 0x3fff != 0 iifname != { \"wlgx\", \"wlgx1\" } drop comment \"wl fguard 240.1.2.3 wlgx,wlgx1\"\n\
             delete chain ip wanderlan wl-in\n\
             add rule ip wanderlan pre udp dport 51824 jump wl-input comment \"wl way pre udp 51824\"\n\
             add rule ip wanderlan pre ip protocol tcp goto wl-relay-pre comment \"wl way pre tcp\"\n\
             add rule ip wanderlan pre ip saddr 248.0.0.0/5 jump wl-relay-pre comment \"wl way pre short\"\n\
             add rule ip wanderlan out ip hdrlength != 5 jump wl-local comment \"wl way out options\"\n\
             add rule ip wanderlan out oifname \"lo\" jump wl-local comment \"wl way out lo\"\n\
             add rule ip wanderlan out ip protocol tcp goto wl-relay-out comment \"wl way out tcp\"\n\
             add rule ip wanderlan pre ip protocol 1 fib daddr type local goto wl-pmtu comment \"wl way pre icmp\"\n\
             add rule ip wanderlan pre udp dport { 51823, 51824, 51825 } fib daddr type local notrack comment \"wl notrack local ports\"\n\
             add rule ip wanderlan out udp sport { 51823, 51824, 51825 } notrack comment \"wl notrack local ports\"\n\
             add rule ip wanderlan pre udp dport 51824 iifname != { \"wlgx\", \"wlgx1\" } fib daddr type { local, broadcast, multicast } drop comment \"wl guard 51824 wlgx,wlgx1\"\n\
             add table ip6 wanderlan\n\
             add chain ip6 wanderlan pre { type filter hook prerouting priority -300; policy accept; }\n\
             add chain ip6 wanderlan out { type filter hook output priority -300; policy accept; }\n\
             add chain ip6 wanderlan wl-in { type filter hook input priority 0; policy accept; }\n\
             flush chain ip6 wanderlan pre\n\
             flush chain ip6 wanderlan out\n\
             flush chain ip6 wanderlan wl-in\n\
             add chain ip6 wanderlan wl-local\n\
             add chain ip6 wanderlan wl-pmtu\n\
             delete chain ip6 wanderlan wl-in\n\
             add rule ip6 wanderlan out oifname \"lo\" jump wl-local comment \"wl way out lo\"\n\
             add rule ip6 wanderlan pre meta l4proto 58 fib daddr type != unicast goto wl-pmtu comment \"wl way pre icmpv6\"\n"
        );
        assert_eq!(
            shield_script(&table),
            "add chain ip wanderlan wl-forward { type filter hook forward priority 0; policy accept; }\n\
             flush chain ip wanderlan wl-forward\n\
             flush chain ip wanderlan wl-local\n\
             flush chain ip wanderlan wl-input\n\
             flush chain ip wanderlan wl-pmtu\n\
             add rule ip wanderlan wl-forward oifname \"wlg*\" drop comment \"wl forward\"\n\
             add rule ip wanderlan wl-local ip daddr 240.0.0.0-255.255.255.254 ip hdrlength != 5 drop comment \"wl options\"\n\
             add rule ip wanderlan wl-forward ip daddr . udp dport { 192.0.2.7 . 51822, 198.51.100.9 . 51822 } drop comment \"wl peers\"\n\
             add rule ip wanderlan wl-local ip daddr . udp dport { 192.0.2.7 . 51822, 198.51.100.9 . 51822 } ip hdrlength != 5 drop comment \"wl peer options\"\n\
             add rule ip wanderlan wl-local oifname \"lo\" udp dport 51822 drop comment \"wl plain 51822\"\n\
             add rule ip wanderlan wl-input udp dport 51824 iifname . ip daddr . ip saddr . @th,96,32 { \"wlgx\" . 240.1.2.3 . 240.0.0.2 . 25600, \"wlgx\" . 240.1.2.3 . 247.1.2.3 . 4294967040, \"wlgx1\" . 240.1.2.3 . 240.0.0.2 . 25600, \"wlgx1\" . 240.1.2.3 . 247.1.2.3 . 4294967040 } notrack accept comment \"wl senders 51824\"\n\
             add rule ip wanderlan wl-input fib daddr type { local, broadcast, multicast } drop comment \"wl others\"\n\
             flush chain ip wanderlan wl-pmtu\n\
             add rule ip wanderlan wl-pmtu ip frag-off & 0x3fff != 0 icmp type destination-unreachable icmp code frag-needed counter drop comment \"wl pmtu 1420 fragments\"\n\
             add rule ip wanderlan wl-pmtu icmp type destination-unreachable icmp code frag-needed icmp mtu < 1420 @th,64,8 . @th,136,8 { 69 . 1, 70 . 1, 70 . 17, 71 . 1, 71 . 17, 72 . 1, 72 . 17, 73 . 1, 73 . 17, 74 . 1, 74 . 17, 75 . 1, 75 . 17, 76 . 1, 76 . 17, 77 . 1, 77 . 17, 78 . 1, 78 . 17, 79 . 1, 79 . 17 } counter drop comment \"wl pmtu 1420 other\"\n\
             add rule ip wanderlan wl-pmtu icmp type destination-unreachable icmp code frag-needed icmp mtu < 1420 @th,136,8 17 @th,224,16 { 51821, 51822, 51823, 51825 } counter drop comment \"wl pmtu 1420 ports\"\n\
             add rule ip wanderlan wl-pmtu icmp type destination-unreachable icmp code frag-needed icmp mtu < 1420 @th,192,32 { 3221225991, 3325256713 } counter drop comment \"wl pmtu 1420 peers\"\n\
             add chain ip6 wanderlan wl-forward { type filter hook forward priority 0; policy accept; }\n\
             flush chain ip6 wanderlan wl-forward\n\
             flush chain ip6 wanderlan wl-local\n\
             flush chain ip6 wanderlan wl-pmtu\n\
             add rule ip6 wanderlan wl-forward ip6 daddr . udp dport { 2001:db8::7 . 52822 } drop comment \"wl peers\"\n\
             add rule ip6 wanderlan wl-local oifname \"lo\" udp dport 52822 drop comment \"wl plain 52822\"\n\
             flush chain ip6 wanderlan wl-pmtu\n\
             add rule ip6 wanderlan wl-pmtu exthdr frag exists icmpv6 type packet-too-big counter drop comment \"wl pmtu 1281 fragments\"\n\
             add rule ip6 wanderlan wl-pmtu icmpv6 type packet-too-big icmpv6 mtu < 1281 @th,112,8 58 counter drop comment \"wl pmtu 1281 other\"\n\
             add rule ip6 wanderlan wl-pmtu icmpv6 type packet-too-big icmpv6 mtu < 1281 @th,112,8 . @th,384,8 { 0 . 0, 0 . 17, 0 . 43, 0 . 44, 0 . 58, 0 . 60, 43 . 0, 43 . 17, 43 . 43, 43 . 44, 43 . 58, 43 . 60, 44 . 0, 44 . 43, 44 . 44, 44 . 58, 44 . 60, 60 . 0, 60 . 17, 60 . 43, 60 . 44, 60 . 58, 60 . 60 } counter drop comment \"wl pmtu 1281 other\"\n\
             add rule ip6 wanderlan wl-pmtu icmpv6 type packet-too-big icmpv6 mtu < 1281 @th,112,8 17 @th,384,16 { 52821, 52822 } counter drop comment \"wl pmtu 1281 ports\"\n\
             add rule ip6 wanderlan wl-pmtu icmpv6 type packet-too-big icmpv6 mtu < 1281 @th,112,8 44 @th,384,8 17 @th,448,16 { 52821, 52822 } counter drop comment \"wl pmtu 1281 ports\"\n\
             add rule ip6 wanderlan wl-pmtu icmpv6 type packet-too-big icmpv6 mtu < 1281 @th,256,32 . @th,288,32 . @th,320,32 . @th,352,32 { 536939960 . 0 . 0 . 7, 536939960 . 65536 . 0 . 9 } counter drop comment \"wl pmtu 1281 peers\"\n"
        );
        // No rule asks for the user of a socket: the tunnel packets have
        // that of the packet inside them.
        assert!(!shield_script(&table).contains("skuid"));
        // Read back as written, whichever version of nft prints it.
        for (ip, ip6) in SHIELDED {
            let mut state = parse_state(ip).unwrap();
            state.absorb(parse_state(ip6).unwrap());
            // (The floor written where none is measured yet: 1281.)
            let mut want = table.exceptions();
            want.shield.keep_floors(&state.table.shield);
            assert_eq!(state.table, want);
            assert!(state.holds(&table), "{state:?}");
        }
        // Older versions take none of its rules for theirs.
        for comment in [
            FORWARD,
            OPTIONS,
            PEERS,
            PEER_OPTIONS,
            "wl plain 51822",
            "wl senders 51824",
            OTHERS,
            "wl pmtu 1420 fragments",
            "wl pmtu 1420 ports",
            "wl pmtu 1420 other",
            "wl pmtu 1420 peers",
        ] {
            assert_eq!(LearnRule::from_comment(comment), None);
            assert_eq!(Guard::from_comment(comment), None);
            assert_eq!(FragGuard::from_comment(comment), None);
            assert!(
                [NOTRACK, NOTRACK_OUT, FIXED_PREFIX, "wl learn gate "]
                    .iter()
                    .all(|p| !comment.starts_with(p))
            );
        }
        // A table with nothing but the shield stays; a chain without rules
        // goes.
        let plain = LearnTable {
            shield: Shield {
                plain: [51822].into(),
                ..Shield::default()
            },
            ..LearnTable::default()
        };
        let there = LearnState {
            ip: true,
            ..LearnState::default()
        };
        assert!(!learn_script(&plain, &there).contains("delete table"));
        let script = shield_script(&plain);
        assert!(
            script.contains("delete chain ip wanderlan wl-forward\n"),
            "{script}"
        );
        assert!(
            script.contains("flush chain ip wanderlan wl-local\n"),
            "{script}"
        );
        let bare = shield_script(&LearnTable {
            notrack: [51822].into(),
            ..LearnTable::default()
        });
        assert_eq!(
            bare,
            "add chain ip wanderlan wl-forward { type filter hook forward priority 0; policy accept; }\n\
             flush chain ip wanderlan wl-forward\ndelete chain ip wanderlan wl-forward\n"
        );
        assert_eq!(shield_script(&LearnTable::default()), "");
    }

    #[test]
    fn a_peer_sends_to_the_inner_port_only_in_its_own_tunnel() {
        let table = shielded();
        // One rule per inner port: out of a WireGuard device of the network,
        // to the box's inner address, from a peer's with the VNI of its
        // tunnel and the 0 after it (16 bytes: a first fragment of 15 would
        // lose the VNI as the kernel puts the packet together); anything else
        // at the port drops.
        let script = shield_script(&table);
        assert!(
            script.contains("add rule ip wanderlan wl-input udp dport 51824 iifname . ip daddr . ip saddr . @th,96,32 { \"wlgx\" . 240.1.2.3 . 240.0.0.2 . 25600, \"wlgx\" . 240.1.2.3 . 247.1.2.3 . 4294967040, \"wlgx1\" . 240.1.2.3 . 240.0.0.2 . 25600, \"wlgx1\" . 240.1.2.3 . 247.1.2.3 . 4294967040 } notrack accept comment \"wl senders 51824\"\nadd rule ip wanderlan wl-input fib daddr type { local, broadcast, multicast } drop comment \"wl others\"\n"),
            "{script}"
        );
        assert!(
            !script.contains("rule ip6 wanderlan wl-input udp"),
            "{script}"
        );
        // Read back by its set, whichever version of nft prints it.
        for (ip, _) in SHIELDED {
            let state = parse_state(ip).unwrap();
            assert_eq!(state.table.shield.senders, [senders()].into());
            assert!(!state.empty_chain, "{state:?}");
        }
        // Another peer, another VNI, a rule listed otherwise: written anew.
        let other = |change: fn(&mut Senders)| {
            let mut want = table.clone();
            let mut senders = senders();
            change(&mut senders);
            want.shield.senders = [senders].into();
            want
        };
        let (ip, ip6) = SHIELDED[2];
        let mut read = parse_state(ip).unwrap();
        read.absorb(parse_state(ip6).unwrap());
        assert!(read.holds(&table));
        assert!(!read.holds(&other(|s| {
            s.peers.insert("240.0.0.9".parse().unwrap(), 7);
        })));
        assert!(!read.holds(&other(|s| {
            s.peers.insert("240.0.0.2".parse().unwrap(), 101);
        })));
        assert!(!read.holds(&other(|s| s.address = "240.1.2.4".parse().unwrap())));
        assert!(!read.holds(&other(|s| {
            s.devices.remove("wlgx1");
        })));
        // Tracked connections: written anew without the exception.
        let tracked = LearnTable {
            notrack: BTreeSet::new(),
            ..table.clone()
        };
        assert!(!read.holds(&tracked));
        assert!(!shield_script(&tracked).contains("notrack"));
        // Without the rule after it the rest would only meet the guard.
        let mut open = parse_state(&ip.replace(OTHERS, "wl other")).unwrap();
        open.absorb(parse_state(ip6).unwrap());
        assert!(open.empty_chain && !open.holds(&table));
        // One element is listed without a set. Written anew: the forms of
        // other versions, a look at the VNI alone, a byte after it, and a set
        // that lacks a peer behind a device.
        let rule = |port: u16, op: &str, bits: u8, right: &str| {
            format!(
                r#"{{"rule": {{"family": "ip", "table": "wanderlan", "chain": "wl-input", "handle": 2, "comment": "wl senders {port}", "expr": [{{"match": {{"op": "{op}", "left": {{"concat": [{{"payload": {{"base": "th", "offset": 96, "len": {bits}}}}}]}}, "right": {right}}}}}, {{"accept": null}}]}}}}"#
            )
        };
        let own = r#"{"concat": ["wlgx", "240.1.2.3", "240.0.0.2", "0x6400"]}"#;
        let old = r#"{"concat": ["240.1.2.3", "240.0.0.2", "0x64"]}"#;
        let byte = r#"{"concat": ["wlgx", "240.1.2.3", "240.0.0.2", "0x6401"]}"#;
        let lacks = r#"{"set": [{"concat": ["wlgx", "240.1.2.3", "240.0.0.2", "0x6400"]}, {"concat": ["wlgx1", "240.1.2.3", "240.0.0.2", "0x6400"]}, {"concat": ["wlgx", "240.1.2.3", "247.1.2.3", "0x6500"]}]}"#;
        let rules = [
            rule(51824, "==", 32, own),
            rule(51834, "!=", 24, old),
            rule(51844, "==", 24, old),
            rule(51854, "==", 32, lacks),
            rule(51864, "==", 24, own),
            rule(51874, "==", 32, byte),
        ];
        let listed = format!(
            r#"{{"nftables": [{{"table": {{"family": "ip", "name": "wanderlan", "handle": 1}}}}, {}]}}"#,
            rules.join(", ")
        );
        let read = parse_state(&listed).unwrap().table.shield.senders;
        let one = Senders {
            devices: ["wlgx".to_string()].into(),
            peers: [("240.0.0.2".parse().unwrap(), 100)].into(),
            notrack: false,
            ..senders()
        };
        let unknown = |port| Senders {
            port,
            address: Ipv4Addr::UNSPECIFIED,
            devices: BTreeSet::new(),
            peers: BTreeMap::new(),
            notrack: false,
        };
        let mut want: BTreeSet<Senders> = (1..6).map(|n| unknown(51824 + 10 * n)).collect();
        want.insert(one);
        assert_eq!(read, want);
        // Where nftables refuses the rule, the rest of the shield goes in
        // all the same (and a rule written before goes).
        let scripts = shield_scripts(&table);
        assert_eq!(scripts.len(), 2);
        assert_eq!(scripts[0], shield_script(&table));
        assert!(!scripts[1].contains("@th") && scripts[1].contains("wl options"));
        assert!(!scripts[1].contains("wl pmtu"));
        assert!(scripts[1].contains("flush chain ip wanderlan wl-input\n"));
        assert!(scripts[1].contains("flush chain ip wanderlan wl-pmtu\n"));
        let plain = LearnTable {
            shield: table.shield.essential(),
            ..table.clone()
        };
        assert_eq!(shield_scripts(&plain), [shield_script(&plain)]);
    }

    #[test]
    fn icmp_that_would_lower_the_path_mtu_below_the_floor_is_dropped() {
        // 80 bytes below the smallest path measured, at least 553 (IPv6
        // 1281); before a measurement 1280 (1281).
        assert_eq!(pmtu_floor(1500, false), 1420);
        assert_eq!(pmtu_floor(600, false), 553);
        assert_eq!(pmtu_floor(1400, true), 1320);
        assert_eq!(pmtu_floor(1300, true), 1281);
        let guard = |floor| PmtuGuard {
            ports: [51822].into(),
            floor,
            ..PmtuGuard::default()
        };
        assert_eq!(
            (guard(None).floor(false), guard(None).floor(true)),
            (1280, 1281)
        );
        // Read back by its comments and its set of ports, whichever version
        // of nft prints it (and counted: none dropped yet).
        let table = shielded();
        for (ip, ip6) in SHIELDED {
            let mut state = parse_state(ip).unwrap();
            state.absorb(parse_state(ip6).unwrap());
            assert_eq!(state.table.shield.pmtu, table.shield.pmtu);
            assert_eq!(
                state.table.shield.pmtu6,
                Some(PmtuGuard {
                    floor: Some(1281),
                    ..table.shield.pmtu6.clone().unwrap()
                })
            );
            assert!(state.holds(&table), "{state:?}");
            assert_eq!(pmtu_drops_of(ip) + pmtu_drops_of(ip6), 0);
        }
        // The floor moves by 8 bytes or more, or a port comes or goes: the
        // rules are written anew; less leaves them as they are.
        let (ip, ip6) = SHIELDED[0];
        let mut read = parse_state(ip).unwrap();
        read.absorb(parse_state(ip6).unwrap());
        let with = |floor: Option<u16>, port: u16| {
            let mut want = table.clone();
            let pmtu = want.shield.pmtu.as_mut().unwrap();
            pmtu.floor = floor;
            pmtu.ports.insert(port);
            want
        };
        assert!(read.holds(&with(Some(1413), 51821)));
        assert!(read.holds(&with(Some(1427), 51821)));
        assert!(!read.holds(&with(Some(1412), 51821)));
        assert!(!read.holds(&with(Some(1428), 51821)));
        assert!(!read.holds(&with(Some(1420), 51831)));
        assert!(!read.holds(&with(None, 51821)));
        // Two floors, or one of the rules alone: written anew.
        let one = ip.replace("wl pmtu 1420 other", "wl pmtu 1412 other");
        assert!(!parse_state(&one).unwrap().holds(&table));
        // The ports and the floor of all networks: the lower floor, one
        // without a measurement with the default.
        let mut both = guard(Some(1420));
        both.extend(
            &PmtuGuard {
                ports: [51832].into(),
                peers: ["192.0.2.7".parse().unwrap()].into(),
                floor: Some(1300),
            },
            false,
        );
        assert_eq!(
            (both.ports, both.peers.len(), both.floor),
            ([51822, 51832].into(), 1, Some(1300))
        );
        // A peer that comes or goes: written anew, those rules alone.
        let mut moved = table.clone();
        let peers = &mut moved.shield.pmtu.as_mut().unwrap().peers;
        peers.remove(&"192.0.2.7".parse::<std::net::IpAddr>().unwrap());
        assert!(!read.holds(&moved) && read.holds_but_pmtu(&moved));
        // Without one there is no rule for them, and none is missed.
        let mut none = guard(Some(1420));
        assert!(none.rules(false).iter().all(|r| !r.contains("peers")));
        assert_eq!((none.rules(false).len(), none.rules(true).len()), (3, 5));
        // (One of the other family is none.)
        none.peers = ["2001:db8::7".parse().unwrap()].into();
        assert_eq!((none.rules(false).len(), none.rules(true).len()), (3, 6));
        let bare = ip.replace("wl pmtu 1420 peers", "wl other");
        assert_ne!(bare, ip);
        let bare = parse_state(&bare).unwrap().table.shield.pmtu.unwrap();
        assert!(bare.peers.is_empty() && bare.floor == Some(1420));
        let mut first = guard(None);
        first.extend(&guard(Some(1400)), false);
        assert_eq!(first.floor, Some(1280));
        // The drops, as the counters of both rules have them.
        let counted = r#"{"nftables": [
            {"rule": {"family": "ip", "table": "wanderlan", "chain": "wl-input", "handle": 7, "comment": "wl pmtu 1420 other", "expr": [{"counter": {"packets": 2, "bytes": 116}}, {"drop": null}]}},
            {"rule": {"family": "ip", "table": "wanderlan", "chain": "wl-input", "handle": 8, "comment": "wl pmtu 1420 ports", "expr": [{"counter": {"packets": 3, "bytes": 168}}, {"drop": null}]}},
            {"rule": {"family": "ip", "table": "wanderlan", "chain": "wl-local", "handle": 9, "comment": "wl options", "expr": [{"counter": {"packets": 5, "bytes": 300}}, {"drop": null}]}}
        ]}"#;
        assert_eq!(pmtu_drops_of(counted), 5);
        // A new floor: its rules alone are written anew, in their chain.
        let mut lower = table.clone();
        lower.shield.pmtu.as_mut().unwrap().floor = Some(1320);
        assert!(!read.holds(&lower) && read.holds_but_pmtu(&lower));
        let script = pmtu_script(&lower);
        assert!(
            script.starts_with("flush chain ip wanderlan wl-pmtu\nadd rule ip wanderlan wl-pmtu "),
            "{script}"
        );
        assert!(
            script.contains("icmp mtu < 1320") && script.contains("rule ip6 wanderlan wl-pmtu")
        );
        for other in ["wl-input", "wl-local", "wl-forward", " pre ", " out "] {
            assert!(!script.contains(other), "{other} in {script}");
        }
        // Where they come or go in a table that stays, so does what leads
        // to them: the whole.
        let mut unguarded = table.clone();
        unguarded.shield.pmtu = None;
        assert!(!read.holds_but_pmtu(&unguarded));
        // (The whole writes them too, after the other chains of each table.)
        let whole = shield_script(&table);
        assert!(pmtu_script(&table).lines().all(|l| whole.contains(l)));
        // The rules alone make the table of a family (no peer over it has
        // an encrypted tunnel): where they come first or go last, the table
        // does too, which the whole writes.
        let mut only6 = LearnTable::default();
        only6.shield.wireguard = true;
        let without = LearnState::written(&only6);
        only6.shield.pmtu6 = Some(guard(Some(1400)));
        let with = LearnState::written(&only6);
        assert!(with.ip6 && !without.ip6);
        assert!(!without.holds_but_pmtu(&only6), "no table ip6 yet");
        let mut off = only6.clone();
        off.shield.pmtu6 = None;
        assert!(!with.holds_but_pmtu(&off), "the table ip6 has to go");
        only6.shield.pmtu6 = Some(guard(Some(1300)));
        assert!(with.holds_but_pmtu(&only6));
        // Anything else that differs: the whole.
        let mut more = lower.clone();
        more.shield.plain.insert(51900);
        assert!(!read.holds_but_pmtu(&more));
        // Rules of the floor outside their chain (written before they had
        // it): the whole is written anew.
        let elsewhere = ip.replace(r#""chain": "wl-pmtu""#, r#""chain": "wl-input""#);
        assert_ne!(elsewhere, ip);
        assert!(parse_state(&elsewhere).unwrap().empty_chain);
    }

    #[test]
    fn the_rules_of_ipv6_networks_go_into_their_own_table() {
        let six = LearnTable {
            notrack6: [52822].into(),
            notrack_out6: [52900].into(),
            ..LearnTable::default()
        };
        // Only the table ip6: an empty table ip goes.
        let left = LearnState {
            ip: true,
            ..LearnState::default()
        };
        let script = learn_script(&six, &left);
        for needle in [
            "delete table ip wanderlan\n",
            "add table ip6 wanderlan",
            "add chain ip6 wanderlan pre { type filter hook prerouting priority -300; policy accept; }",
            "add rule ip6 wanderlan pre udp dport 52822 fib daddr type local notrack comment \"wl notrack local ports\"",
            "add rule ip6 wanderlan out udp sport 52822 notrack",
            "add rule ip6 wanderlan out udp dport 52900 notrack comment \"wl notrack out ports\"",
        ] {
            assert!(script.contains(needle), "{needle} not in\n{script}");
        }
        assert!(!script.contains("add table ip wanderlan"), "{script}");
        // Only what came out of the WireGuard device reaches the inner
        // port of this box: the tunnels inside run over IPv4, in any
        // network. What it forwards passes.
        let guarded = LearnTable {
            guards: [Guard {
                port: 51824,
                dev: "wlgx".into(),
                lanes: Vec::new(),
            }]
            .into(),
            ..six.clone()
        };
        let script = learn_script(&guarded, &LearnState::default());
        assert!(
            script.contains("add table ip wanderlan\n")
                && script.contains("add rule ip wanderlan pre udp dport 51824 iifname != \"wlgx\" fib daddr type { local, broadcast, multicast } drop comment \"wl guard 51824 wlgx\""),
            "{script}"
        );
        assert!(
            !script.contains("rule ip6 wanderlan pre udp dport 51824"),
            "{script}"
        );
        // Lane devices that hand on where it comes in are let in too, each
        // by its name; the comment names them, and reads back the same.
        let laned = Guard {
            port: 51824,
            dev: "wlgx".into(),
            lanes: vec!["wlgx1".into(), "wlgx2".into()],
        };
        let script = learn_script(
            &LearnTable {
                guards: [laned.clone()].into(),
                ..LearnTable::default()
            },
            &LearnState::default(),
        );
        assert!(
            script.contains("add rule ip wanderlan pre udp dport 51824 iifname != { \"wlgx\", \"wlgx1\", \"wlgx2\" } fib daddr type { local, broadcast, multicast } drop comment \"wl guard 51824 wlgx,wlgx1,wlgx2\""),
            "{script}"
        );
        assert_eq!(
            Guard::from_comment("wl guard 51824 wlgx,wlgx1,wlgx2"),
            Some(laned)
        );
        assert_eq!(Guard::from_comment("wl guard 51824 wlgx,"), None);
        // The fragments to the inner address: a chain of their own before
        // connection tracking's defragmenting, read back by its comment;
        // it goes with the last of them (one there is flushed first).
        let port = Guard {
            port: 51824,
            dev: "wlgx".into(),
            lanes: vec!["wlgx1".into()],
        };
        let fragments = FragGuard {
            address: "240.1.2.3".parse().unwrap(),
            dev: "wlgx".into(),
            lanes: vec!["wlgx1".into()],
        };
        let guarded = LearnTable {
            guards: [port.clone()].into(),
            frag_guards: [fragments.clone()].into(),
            ..LearnTable::default()
        };
        let with = learn_script(&guarded, &LearnState::default());
        assert!(
            with.contains("add chain ip wanderlan wl-fragments { type filter hook prerouting priority -450; policy accept; }\n"),
            "{with}"
        );
        assert!(
            with.contains("add rule ip wanderlan wl-fragments ip daddr 240.1.2.3 ip frag-off & 0x3fff != 0 iifname != { \"wlgx\", \"wlgx1\" } drop comment \"wl fguard 240.1.2.3 wlgx,wlgx1\""),
            "{with}"
        );
        assert_eq!(
            FragGuard::from_comment("wl fguard 240.1.2.3 wlgx,wlgx1"),
            Some(fragments)
        );
        assert_eq!(FragGuard::from_comment("wl fguard wlgx"), None);
        let written = LearnState::written(&guarded);
        assert!(written.frag_chain && written.holds(&guarded));
        let without = learn_script(
            &LearnTable {
                guards: [port.clone()].into(),
                ..LearnTable::default()
            },
            &written,
        );
        assert!(
            without.contains(
                "flush chain ip wanderlan wl-fragments\ndelete chain ip wanderlan wl-fragments\n"
            ),
            "{without}"
        );
        assert!(!script.contains("wl-fragments"), "never there: {script}");
        // Each base chain leads to the relay's rules, so all stay but that
        // of input; one that gets no rules goes in the same transaction
        // (whether it was there or not), after its flush.
        let gone: Vec<_> = script.lines().filter(|l| l.starts_with("delete")).collect();
        assert_eq!(gone, ["delete chain ip wanderlan wl-in"], "{script}");
        let peers = learn_script(
            &LearnTable {
                notrack_out: [51900].into(),
                ..LearnTable::default()
            },
            &LearnState::default(),
        );
        for (chain, stays) in [("pre", false), ("out", true), ("wl-in", false)] {
            let flush = peers.find(&format!("flush chain ip wanderlan {chain}\n"));
            let delete = peers.find(&format!("delete chain ip wanderlan {chain}\n"));
            assert_eq!(delete.is_none(), stays, "{chain}: {peers}");
            assert!(stays || flush < delete, "{chain}: {peers}");
        }
        // Both: each its own; an IPv4 one alone leaves the IPv6 table out
        // (and removes one that is there).
        let both = LearnTable {
            notrack: [51822].into(),
            ..six.clone()
        };
        let script = learn_script(&both, &LearnState::default());
        assert!(script.contains("add rule ip wanderlan pre udp dport 51822"));
        assert!(script.contains("add rule ip6 wanderlan pre udp dport 52822"));
        let four = learn_script(&table(), &LearnState::default());
        assert!(!four.contains("ip6"), "{four}");
        let gone = LearnState {
            ip6: true,
            ..LearnState::default()
        };
        assert!(learn_script(&table(), &gone).contains("delete table ip6 wanderlan"));
        // Read back by family; a guard in the table ip6 (where the tunnels
        // inside WireGuard ran over IPv6) goes with the flush.
        let json = r#"{"nftables": [
            {"table": {"family": "ip6", "name": "wanderlan", "handle": 4}},
            {"table": {"family": "bridge", "name": "wanderlan", "handle": 5}},
            {"rule": {"family": "ip6", "table": "wanderlan", "chain": "pre", "handle": 7, "comment": "wl notrack local ports", "expr": [
                {"match": {"op": "==", "left": {"payload": {"protocol": "udp", "field": "dport"}}, "right": 52822}}, {"notrack": null}]}},
            {"rule": {"family": "ip6", "table": "wanderlan", "chain": "out", "handle": 9, "comment": "wl notrack out ports", "expr": [
                {"match": {"op": "==", "left": {"payload": {"protocol": "udp", "field": "dport"}}, "right": 52900}}, {"notrack": null}]}}
        ]}"#;
        let read = parse_state(json).unwrap();
        assert_eq!((read.ip, read.ip6), (false, true));
        assert!(read.holds(&six));
        assert!(!read.holds(&both));
        assert!(LearnState::written(&both).holds(&both));
        assert_eq!(tables_there(json), (false, true));
        let stale = r#"{"nftables": [
            {"table": {"family": "ip6", "name": "wanderlan", "handle": 4}},
            {"rule": {"family": "ip6", "table": "wanderlan", "chain": "pre", "handle": 7, "comment": "wl notrack local ports", "expr": [
                {"match": {"op": "==", "left": {"payload": {"protocol": "udp", "field": "dport"}}, "right": 52822}}, {"notrack": null}]}},
            {"rule": {"family": "ip6", "table": "wanderlan", "chain": "out", "handle": 9, "comment": "wl notrack out ports", "expr": [
                {"match": {"op": "==", "left": {"payload": {"protocol": "udp", "field": "dport"}}, "right": 52900}}, {"notrack": null}]}},
            {"rule": {"family": "ip6", "table": "wanderlan", "chain": "pre", "handle": 10, "comment": "wl guard 51824 wlgx", "expr": []}}
        ]}"#;
        let read = parse_state(stale).unwrap();
        assert!(read.table.guards.is_empty() && !read.holds(&six));
        assert!(learn_script(&six, &read).contains("flush chain ip6 wanderlan pre"));
    }

    #[test]
    fn the_keepalives_give_each_client_its_endpoints() {
        let seen = |ip: [u8; 4], sport: u16, dport: u16, vni: u32, age: u64| Seen {
            key: LearnKey::new(SocketAddr::from((ip, sport)), dport, vni),
            age: Duration::from_secs(age),
        };
        let rules: BTreeSet<LearnRule> = [
            LearnRule {
                client: "vx-lab".into(),
                vni: 7,
                port: 51822,
            },
            // The same VNI in another network (its own tunnel port).
            LearnRule {
                client: "vx-other".into(),
                vni: 7,
                port: 51900,
            },
        ]
        .into();
        let mut all = vec![
            seen([203, 0, 113, 7], 40001, 51822, 7, 30),
            seen([203, 0, 113, 7], 40500, 51822, 7, 2),
            seen([198, 51, 100, 9], 5000, 51900, 7, 1),
            // Expired, of no client.
            seen([203, 0, 113, 7], 40002, 51822, 7, 90),
            seen([203, 0, 113, 8], 40003, 51822, 8, 1),
        ];
        // More than a set of 1.1.x held: the newest.
        all.extend((0..10).map(|i| seen([192, 0, 2, 1], 1000 + i, 51822, 7, 40 + u64::from(i))));
        // Over IPv6 (a client of a network over IPv6).
        all.push(Seen {
            key: LearnKey::new("[2001:db8::9]:5000".parse().unwrap(), 51900, 7),
            age: Duration::from_secs(0),
        });
        let out = endpoints(&all, &rules, &BTreeMap::new());
        assert_eq!(out.len(), 2);
        let lab = &out["vx-lab"];
        assert_eq!(lab.len(), KEPT);
        assert_eq!(lab[0].addr, "203.0.113.7:40500".parse().unwrap());
        assert_eq!(lab[0].age, Duration::from_secs(2));
        assert_eq!(lab[1].addr, "203.0.113.7:40001".parse().unwrap());
        assert_eq!(lab[KEPT - 1].addr, "192.0.2.1:1005".parse().unwrap());
        assert_eq!(
            out["vx-other"][0].addr,
            "[2001:db8::9]:5000".parse().unwrap()
        );
        assert_eq!(
            out["vx-other"][1].addr,
            "198.51.100.9:5000".parse().unwrap()
        );
    }

    /// Keepalives from other addresses with the VNI of a client (anyone on
    /// the path sees it in a plain tunnel) never push out the newest one
    /// from where its control traffic comes.
    #[test]
    fn forged_keepalives_keep_the_endpoint_of_the_control_address() {
        let rules: BTreeSet<LearnRule> = [LearnRule {
            client: "vx-lab".into(),
            vni: 7,
            port: 51822,
        }]
        .into();
        let seen = |ip: [u8; 4], sport: u16, age: u64| Seen {
            key: LearnKey::new(SocketAddr::from((ip, sport)), 51822, 7),
            age: Duration::from_secs(age),
        };
        let mut all = vec![seen([203, 0, 113, 7], 40001, 20)];
        all.extend((0..12).map(|i| seen([198, 51, 100, 1 + i], 6000, u64::from(i))));
        let control = std::net::IpAddr::from([203, 0, 113, 7]);
        let out = endpoints(&all, &rules, &[("vx-lab".into(), control)].into());
        assert_eq!(out["vx-lab"].len(), KEPT);
        assert_eq!(
            crate::nat::choose_endpoint(&out["vx-lab"], crate::nat::Control::At(control)),
            Ok("203.0.113.7:40001".parse().unwrap())
        );
    }

    #[test]
    fn a_measured_path_gets_a_floor_its_own_reports_pass() {
        // The rule drops `mtu < floor`: a report of the measured path MTU
        // itself passes, from the smallest probe of each family on.
        for pmtu in [576u16, 600, 632, 633, 1280, 1400, 1500, 9000] {
            assert!(pmtu_floor(pmtu, false) <= pmtu, "IPv4 path {pmtu}");
        }
        for pmtu in [1280u16, 1281, 1360, 1361, 1500, 9000] {
            assert!(
                pmtu_floor(pmtu, true) <= pmtu,
                "IPv6 path {pmtu}: floor {}",
                pmtu_floor(pmtu, true)
            );
        }
        assert_eq!(pmtu_floor(1280, true), 1280);
    }

    #[test]
    fn a_network_without_a_measurement_keeps_its_default_floor_beside_another() {
        // Network a has measured 1500 (floor 1420); network b nothing yet,
        // which on its own writes 1280. Together the lower one counts.
        let guard = |port, floor| PmtuGuard {
            ports: [port].into(),
            floor,
            ..PmtuGuard::default()
        };
        let mut a = Shield {
            pmtu: Some(guard(51821, Some(pmtu_floor(1500, false)))),
            pmtu6: Some(guard(52821, Some(pmtu_floor(1500, true)))),
            ..Shield::default()
        };
        let b = Shield {
            pmtu: Some(guard(53821, None)),
            pmtu6: Some(guard(54821, None)),
            ..Shield::default()
        };
        a.extend(&b);
        let floors =
            [(&a.pmtu, false), (&a.pmtu6, true)].map(|(g, v6)| g.as_ref().unwrap().floor(v6));
        assert_eq!(floors, [1280, 1281], "merged floors for the ports of b");
        // Both without a measurement: the default stays.
        let mut c = b.clone();
        c.extend(&b);
        assert_eq!(c.pmtu.unwrap().floor, None);
    }

    /// Only a script in the place of nft gets the marks, which cost time:
    /// the first file of the name counts that can be run.
    #[test]
    fn a_script_in_the_place_of_a_program_is_known() {
        use std::os::unix::fs::PermissionsExt as _;
        let top = std::env::temp_dir().join(format!("wl-nft-script-{}", std::process::id()));
        let folder = |name: &str, content: &[u8], mode: u32| {
            let dir = top.join(name);
            std::fs::create_dir_all(&dir).unwrap();
            let file = dir.join("nft");
            std::fs::write(&file, content).unwrap();
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).unwrap();
            dir
        };
        let real = folder("real", b"\x7fELF\x02\x01\x01", 0o755);
        let script = folder("script", b"#!/bin/sh\n/usr/sbin/nft \"$@\"\n", 0o755);
        let bare = folder("bare", b":", 0o755);
        let off = folder("off", b"#!/bin/sh\n", 0o644);
        let none = top.join("none");
        for (dirs, want) in [
            (vec![&real], false),
            (vec![&script], true),
            (vec![&bare], true),
            (vec![&script, &real], true),
            (vec![&real, &script], false),
            (vec![&none, &off, &real], false),
            (vec![&none, &off, &script], true),
            // Nothing to run: that says the run itself.
            (vec![&none, &off], false),
        ] {
            let path = std::env::join_paths(&dirs).unwrap();
            assert_eq!(is_script("nft", Some(&path)), want, "{dirs:?}");
        }
        std::fs::remove_dir_all(&top).unwrap();
    }
}
