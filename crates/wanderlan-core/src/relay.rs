//! The lane relay (on by default on every box that can run it; [`ENV`]
//! `=0` in the daemon's environment turns it off, and then nothing of it
//! is made): one TCP connection of a device through an encrypted tunnel
//! uses all WireGuard lanes ([`crate::lanes`]). The box on the device's side ends the
//! device's connection and carries it as one MPTCP connection (the *leg*,
//! one subflow per lane) to the box on the other side, which opens the
//! connection on to the server. The payload stays in the kernel: the relay
//! joins the sockets with `splice(2)` through a pipe, never with a read and
//! a write of its own.
//!
//! This module holds what is pure: the ports, tables and rule priorities of
//! the leg, its routes and rules, the guards of nftables, the header that
//! opens a leg and its reply, and the settings of the relay.
//!
//! The leg (between the inner addresses `I` of two boxes, IPv4):
//!
//! | What | Where |
//! |---|---|
//! | the daemon's MPTCP listener | `I:`[`PORTS`]`[0]` (51824), accepting only the inner addresses of the peers it relays with |
//! | the path manager's signal endpoints on a lane server | `I:`[`PORTS`]`[1..n]` (51825 to 51827, then 51804 on), `n` the most subflows a leg of this box can have, announced on every leg in this order as far as the peer's leg has them; limits [`limits`] |
//! | subflow `S` | port [`PORTS`]`[S]` at one end, routed by port into table [`table`]`(S)` at both ends ([`rules`]), where the peer's inner address leaves through the device of the lane that carries it ([`lane_for`], [`routes`]) |
//! | the join guard | the lane client's joins survive, the lane server's are reset; the lane client announces nothing, and no peer hears of more than the leg's subflows ([`nft_script`]): one subflow per number |
//!
//! Nothing of the leg leaves but through WireGuard: every lane table ends
//! in `unreachable 240.0.0.0/5`, and the guards of nftables drop what of
//! its ports comes in or goes out on another device.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, Ordering};

use crate::mtu;

/// The switch of the relay: unset, empty or `1` on (a tunnel is split only
/// where both boxes run it), `0` off (a switch for a diagnosis).
pub const ENV: &str = "WANDERLAN_LANE_RELAY";
/// Which relay sockets send at once (`TCP_NODELAY`) instead of coalescing
/// with Nagle: `none`, `msk` (the legs), `lan` (the device's and the
/// server's connections; the default, [`NODELAY_DEFAULT`]), `all`.
pub const NODELAY_ENV: &str = "WANDERLAN_LANE_RELAY_NODELAY";
/// The size of the relay's pipes (bytes; default [`PIPE_DEFAULT`]).
pub const PIPE_ENV: &str = "WANDERLAN_LANE_RELAY_PIPE";
/// The warm legs per peer, 1 to [`POOL_MAX`] (unset: each peer's pool
/// sized by its splits, [`POOL_MIN`] to [`POOL_MAX`]).
pub const POOL_ENV: &str = "WANDERLAN_LANE_RELAY_POOL";
/// `SO_SNDBUF` of the legs (bytes; default [`LEG_SNDBUF`]; [`leg_buffer`]).
pub const SNDBUF_ENV: &str = "WANDERLAN_LANE_RELAY_SNDBUF";
/// `SO_RCVBUF` of the legs (bytes; default [`LEG_RCVBUF`]; [`leg_buffer`]).
pub const RCVBUF_ENV: &str = "WANDERLAN_LANE_RELAY_RCVBUF";
/// The congestion control of the legs (default: the first of [`LEG_CC`]
/// the kernel has; [`cc`]): a name the kernel knows (`bbr`, `cubic`, ...).
pub const CC_ENV: &str = "WANDERLAN_LANE_RELAY_CC";
/// The destination ports of the devices' connections the relay takes
/// ([`ports`]): a comma list, or `all` (the default).
pub const PORTS_ENV: &str = "WANDERLAN_LANE_RELAY_PORTS";
/// The queue the legs to a peer may keep at the bottleneck of the path, in
/// milliseconds ([`queue_ms`]; unset: [`QUEUE_DEFAULT_MS`]);
/// `0`: no cap, every leg sends from [`leg_buffers`]. The box's default:
/// a tunnel's `relay_queue` in `local.toml`
/// ([`crate::config::RelayQueue`]) wins over it.
pub const QUEUE_ENV: &str = "WANDERLAN_LANE_RELAY_QUEUE_MS";
/// The relay's devices' connections of IPv6: unset, empty or `1` split as
/// those of IPv4 where both boxes can (their relay namespaces have IPv6,
/// the peer's hello said it takes them); `0`: this box splits none of its
/// devices' IPv6 connections and takes none of the peer's (its hello says
/// so, as one of 1.3.28 or older): they go through VXLAN as before, those
/// of IPv4 through the relay. A switch for a diagnosis ([`ipv6_switch`]).
pub const IPV6_ENV: &str = "WANDERLAN_LANE_RELAY_IPV6";
/// After a short outage of the path the legs go on at once (unset, empty or
/// `1`; [`crate::sys::resume`]); `0`: when the kernel's retransmission
/// timers run out, up to some seconds later. A switch for a diagnosis
/// ([`resume_switch`]).
pub const RESUME_ENV: &str = "WANDERLAN_LANE_RELAY_RESUME";
/// `1`: the legs keep their TCP timestamps; unset, empty or `0`: a box
/// takes them out of the SYNs that come to its leg ports
/// ([`timestamps`], [`strips_timestamps`], [`nft_script`]).
pub const TIMESTAMPS_ENV: &str = "WANDERLAN_LANE_RELAY_TIMESTAMPS";

/// The TCP ports of the leg on a box's inner address, by subflow: the
/// daemon's listener (subflow 0), the path manager's endpoints (the
/// others). The first four are the TCP twins of the default inner and lane
/// UDP ports, the only ones of 1.4.0 and older; those above come from the
/// block below (51831, the next after them but one, is the control port of
/// a second network). Fixed, never reachable but through WireGuard.
pub const PORTS: [u16; crate::lanes::LANES_MAX as usize] = [
    51824, 51825, 51826, 51827, 51804, 51805, 51806, 51807, 51808, 51809, 51810, 51811, 51812,
    51813, 51814, 51815,
];
/// The subflows of a leg to or from a box of 1.4.0 or older at most, and
/// those whose packets may leave their MPTCP option at home
/// ([`crate::sys::headers`]): the first of [`PORTS`].
pub const SUBFLOWS_OLD: u8 = 4;
/// The first and the last port of those [`SUBFLOWS_OLD`].
pub const PORT_FIRST: u16 = PORTS[0];
/// See [`PORT_FIRST`].
pub const PORT_LAST: u16 = PORTS[SUBFLOWS_OLD as usize - 1];
/// The ports of the leg as ranges (first, last).
pub const PORT_RANGES: [(u16, u16); 2] = [(PORT_FIRST, PORT_LAST), (PORTS[4], PORTS[15])];
/// The routing table of subflow `S` is `TABLE_BASE + S` (the breakout's are
/// `0x5742…` to `0x5746…`).
pub const TABLE_BASE: u32 = 0x5747_0000;
/// The priority of the rule of subflow `S` by source port (one this box
/// accepted) is `PREF_SPORT + S`; by destination port (one it opened)
/// `PREF_DPORT + S`. Before the breakout's 1100. (1.4.0 and older: 1090 and
/// 1094 on; the rules of the relay's protocol that are none of these go.)
pub const PREF_SPORT: u32 = 1060;
/// See [`PREF_SPORT`].
pub const PREF_DPORT: u32 = 1076;
/// The routing protocol of the relay's rules and routes (`proto 88`; the
/// breakout's are 87 and its reconcile removes every other of 87).
pub const RT_PROTOCOL: u8 = 88;
/// The inner addresses of all sites ([`crate::topology::inner_address`]).
pub const INNER_NET: (Ipv4Addr, u8) = (Ipv4Addr::new(240, 0, 0, 0), 5);

/// `addr` is in [`INNER_NET`].
pub fn in_inner_net(addr: Ipv4Addr) -> bool {
    let (net, len) = INNER_NET;
    u32::from(addr) >> (32 - len) == u32::from(net) >> (32 - len)
}
/// The MTU of a leg's route while the path to the peer is not measured,
/// over IPv4: a subflow's packet fragments never on a path of 1480 bytes
/// or more (1420 + 32 + 28). Once the path is measured, [`leg_mtu`] takes
/// what it carries.
pub const MTU_UNMEASURED: u16 = 1420;
/// [`MTU_UNMEASURED`] over IPv6: a path of 1488 or more (1408 + 32 + 48),
/// as one of PPPoE.
pub const MTU_UNMEASURED_V6: u16 = 1408;
/// The MTU of a leg's route at least.
pub const MTU_MIN: u16 = 576;
/// The MSS a leg's SYN announces (the `advmss` of its routes): the most a
/// packet of the WireGuard device carries, 1514. What each end sends is
/// bound by its own route's MTU ([`leg_mtu`]), so a leg follows the path
/// as measured for its whole life: one opened before the first
/// measurement (at [`MTU_UNMEASURED`]) grows to the path's room once the
/// route has it, where an MSS of the route's MTU less 40 in its SYN held it
/// there. A peer of 1.3.27 or older announces its route's (1380 there):
/// what this box sends to it stays below that.
pub const LEG_ADVMSS: u16 = mtu::WIREGUARD_MTU - 40;
/// The kernel from which on an MPTCP connection may have more than
/// [`JOINS_BEFORE`] subflows beside its first (`MPTCP_PM_ADDR_MAX` 64, 8
/// before).
pub const JOINS_KERNEL: (u32, u32) = (7, 2);
/// See [`JOINS_KERNEL`].
pub const JOINS_BEFORE: u32 = 8;
/// The most subflows of a leg before [`JOINS_KERNEL`]: a step of `lanes =
/// auto`, within those 8 and the first.
pub const SUBFLOWS_BEFORE: u8 = 8;
/// The most subflows of a leg on this box ([`most_subflows`]): a switch for
/// a diagnosis (1 to 16; 4 is the relay of 1.4.0).
pub const SUBFLOWS_ENV: &str = "WANDERLAN_LANE_RELAY_SUBFLOWS";

/// The most subflows of a leg that a box with Linux `kernel` can have:
/// [`SUBFLOWS_BEFORE`], from [`JOINS_KERNEL`] on one for every lane; at most
/// what `value` says ([`SUBFLOWS_ENV`]), or what is wrong with it.
pub fn most_subflows(kernel: Option<(u32, u32)>, value: Option<&str>) -> Result<u8, String> {
    let most = match kernel {
        Some(k) if k >= JOINS_KERNEL => crate::lanes::LANES_MAX,
        _ => SUBFLOWS_BEFORE,
    };
    let Some(v) = value.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(most);
    };
    match v.parse::<u8>() {
        Ok(n) if (1..=crate::lanes::LANES_MAX).contains(&n) => Ok(n.min(most)),
        _ => Err(format!(
            "{SUBFLOWS_ENV}={v} is no number from 1 to {}",
            crate::lanes::LANES_MAX
        )),
    }
}

/// What this box's legs may have at most, as found at the relay's start.
static MOST_SUBFLOWS: std::sync::OnceLock<u8> = std::sync::OnceLock::new();

/// Called by the daemon at the relay's start ([`most_subflows`]).
pub fn set_subflows(most: u8) {
    let _ = MOST_SUBFLOWS.set(most);
}

/// The most subflows of a leg of this box ([`SUBFLOWS_OLD`] where the
/// daemon found none: what every version can).
pub fn subflows() -> u8 {
    MOST_SUBFLOWS.get().copied().unwrap_or(SUBFLOWS_OLD)
}

/// The path manager's limits (subflows beside the first, announcements a
/// connection takes) for legs of `n` subflows ([`SUBFLOWS_OLD`] at least):
/// the joins of the lane client, and as many again for those of the lane
/// server of 1.4.0 and older, which the join guard resets, as far as the
/// kernel takes it.
pub fn limits(n: u8) -> (u32, u32) {
    let joins = u32::from(n.clamp(SUBFLOWS_OLD, crate::lanes::LANES_MAX)) - 1;
    let most = if joins < JOINS_BEFORE {
        JOINS_BEFORE
    } else {
        64
    };
    ((2 * joins).min(most), joins)
}
/// `SO_SNDBUF` of a leg by default ([`SNDBUF_ENV`]; the kernel doubles
/// it), kept well below what the other end's [`LEG_RCVBUF`] offers. Up to
/// 7.4 the MPTCP sender can take a window larger than the one its peer
/// announced (a subflow's stale `snd_wnd` with a newer DATA_ACK, or one
/// it raised itself: upstream ec7cb74c1a7e, "mptcp: do not use a raised
/// snd_wnd for the send window", not in 6.12.y as of 2026-12). What it
/// sends past the peer's window the peer drops after its subflow acked it
/// (`MPTcpExtNoDSSInWindow`), and only the MPTCP retransmission brings it,
/// one fragment per 200 ms tick: the connection crawls for seconds. With
/// 8 MiB each way, runs on a real line went at 5 to 45 Mbit/s with 400 to
/// 1500 such drops where the line gave 80. A sender holds at most its send
/// buffer of data the peer has not acked at the MPTCP level, so with that
/// a quarter of the peer's window it never comes near the window's edge;
/// 4 MiB (8 MiB in the kernel) carries 500 Mbit/s at more than 100 ms
/// of round trip. On a real line (a client with 1 Gbit/s, about 30 ms
/// idle and 60-80 ms under load) one split carried about 72 % of what ten
/// direct connections did with 2 MiB and about 93 % with 4 MiB (8 MiB
/// gave no more); the legs' cap ([`QUEUE_ENV`]) lowers it to what the path
/// needs, so the larger default costs no queue.
pub const LEG_SNDBUF: u32 = 4 << 20;
/// `SO_RCVBUF` of a leg by default ([`RCVBUF_ENV`]; the kernel doubles it,
/// and about half of that is the window): see [`LEG_SNDBUF`].
pub const LEG_RCVBUF: u32 = 32 << 20;
// (The default send buffer is a quarter of the receive buffer or less.)
const _: () = assert!(LEG_SNDBUF * 4 <= LEG_RCVBUF);

/// The legs' buffers at least and at most (bytes, as set).
pub const LEG_BUFFER_MIN: u32 = 64 << 10;
/// See [`LEG_BUFFER_MIN`].
pub const LEG_BUFFER_MAX: u32 = 256 << 20;
/// The pipes of the relay by default (1 MiB, as measured).
pub const PIPE_DEFAULT: usize = 1 << 20;
/// The size of a pipe at least and at most.
pub const PIPE_MIN: usize = 4096;
/// See [`PIPE_MIN`].
pub const PIPE_MAX: usize = 64 << 20;
/// Warm legs per peer where nothing sets them: the most splits to the peer
/// begun within a second lately ([`POOL_HOLD`]), at least [`POOL_MIN`],
/// at most [`POOL_MAX`]; [`POOL_DEFAULT`] until the peer's splits had a
/// [`POOL_HOLD`] to show it. (Beyond the warm legs a split waits for a
/// leg: the lane client dials its own, the lane server waits for the
/// refill, some three round trips.)
pub const POOL_DEFAULT: usize = 4;
/// See [`POOL_DEFAULT`].
pub const POOL_MIN: usize = 2;
/// See [`POOL_DEFAULT`]; also the most [`POOL_ENV`] sets.
pub const POOL_MAX: usize = 8;
/// How long the most splits begun within a second size a pool.
pub const POOL_HOLD: std::time::Duration = std::time::Duration::from_secs(600);
/// The congestion controls of the legs by default, the first the kernel
/// has (set on the MPTCP socket only: the kernel syncs it to every
/// subflow): BBR where the kernel has it, else CUBIC, which every kernel
/// has.
pub const LEG_CC: [&str; 2] = ["bbr", "cubic"];
/// The congestion control of the legs where none was chosen at the start
/// (the last of [`LEG_CC`]).
pub const LEG_CC_FALLBACK: &str = LEG_CC[1];

/// The mark of the frames the relay hands back to a tunnel's ingress
/// ([`crate::sys::relay_hook`], B3): the program there (B2) clears it and
/// lets them pass without its other blocks. Below 2^31, apart from the
/// breakout's marks (`0x5742…` to `0x5746…`).
pub const RELAY_MARK: u32 = 0x5747_0052;
/// The port of the listeners in the relay's network namespace (one per
/// network VLAN, each bound to its veth there): a device's SYN is handed
/// to the listener of its VLAN whatever its destination port
/// ([`crate::sys::relay_hook`], B4).
pub const LISTEN_PORT: u16 = 51830;
/// The address of those listeners of IPv4: one no device can have, not the
/// wildcard. A listener of the wildcard would hold [`LISTEN_PORT`] for every
/// address on its veth, and the onward socket of a device whose source port
/// is that one could not be bound (its connection was reset). The program
/// looks the listener up by this address ([`crate::sys::relay_hook`], B4);
/// what it takes is for any address all the same.
pub const LISTEN_V4: std::net::Ipv4Addr = std::net::Ipv4Addr::LOCALHOST;
/// The address of those listeners of IPv6, as [`LISTEN_V4`].
pub const LISTEN_V6: std::net::Ipv6Addr = std::net::Ipv6Addr::LOCALHOST;
/// The veth pairs of the relay at most (one per VLAN of the network it
/// serves): `wlr<k>` in the box's namespace, `rv<k>` in the relay's.
pub const VETHS_MAX: u8 = 64;
/// The alias of the relay's veth devices (not the owner's: the reconcile
/// leaves them alone; the cleanup removes them by it).
pub const VETH_ALIAS: &str = "wanderlan-relay";
/// The routing table of the relay's network namespace that makes every
/// address local for what comes in through an `rv<k>` (`local 0.0.0.0/0
/// dev lo`), and the priority of the rule per `rv<k>` that leads there
/// (`RULE_PREF + k`).
pub const NS_TABLE: u32 = 100;
/// See [`NS_TABLE`].
pub const NS_RULE_PREF: u32 = 100;
/// The TTL a device's SYN needs at least to be relayed.
pub const TTL_MIN: u8 = 32;

/// The name of the relay's veth device `k` in the box's namespace.
pub fn wlr_name(k: u8) -> String {
    format!("wlr{k}")
}

/// True for the name of a relay veth in the box's namespace
/// ([`wlr_name`]).
pub fn is_wlr_name(name: &str) -> bool {
    name.strip_prefix("wlr")
        .is_some_and(|k| !k.is_empty() && k.bytes().all(|b| b.is_ascii_digit()))
}

/// The name of its peer in the relay's namespace.
pub fn rv_name(k: u8) -> String {
    format!("rv{k}")
}

/// The MACs of the veth pair `k` (`wlr<k>`, `rv<k>`): locally
/// administered, never seen outside the box (B3 writes the real ones).
pub fn veth_macs(k: u8) -> ([u8; 6], [u8; 6]) {
    (
        [0x02, 0x77, 0x6c, 0x72, 0x01, k],
        [0x02, 0x77, 0x6c, 0x72, 0x02, k],
    )
}

/// The destination ports of [`PORTS_ENV`]: `None` for all (unset, empty or
/// `all`), else the ports listed (sorted, without duplicates); a list with
/// anything but ports from 1 to 65535 is an error.
pub fn ports(value: Option<&str>) -> Result<Option<Vec<u16>>, String> {
    let v = match value.map(str::trim) {
        None | Some("" | "all") => return Ok(None),
        Some(v) => v,
    };
    let mut out = BTreeSet::new();
    for p in v.split(',').map(str::trim) {
        match p.parse::<u16>() {
            Ok(n) if n > 0 => {
                out.insert(n);
            }
            _ => {
                return Err(format!(
                    "{PORTS_ENV}={v} is neither all nor a comma list of ports"
                ));
            }
        }
    }
    Ok(Some(out.into_iter().collect()))
}

/// The routing table of lane `lane`.
pub const fn table(lane: u8) -> u32 {
    TABLE_BASE + lane as u32
}

/// The subflow whose port `port` is.
pub fn lane_of_port(port: u16) -> Option<u8> {
    PORTS
        .iter()
        .position(|p| *p == port)
        .and_then(|l| u8::try_from(l).ok())
}

/// The number of the subflow between the ports `a` and `b`: that of the end
/// that listens. The other end's port is any its box had free, so it may be
/// one of [`PORTS`] too: one above all the subflows of the leg, since the
/// listeners of both boxes hold the ports of those. The lower of the two
/// then.
pub fn subflow_of_ports(a: u16, b: u16) -> Option<u8> {
    match (lane_of_port(a), lane_of_port(b)) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

/// The ports of the subflows from `from` on, as a set of nftables.
fn ports_from(from: u8) -> String {
    format!("{{ {} }}", port_ranges(from).join(", "))
}

/// The ports of the subflows from `from` on, as ranges of nftables (a port
/// alone, or `first-last`).
fn port_ranges(from: u8) -> Vec<String> {
    let mut ranges: Vec<(u16, u16)> = Vec::new();
    for port in PORTS.iter().skip(usize::from(from)) {
        match ranges.last_mut() {
            Some((_, last)) if *last + 1 == *port => *last = *port,
            _ => ranges.push((*port, *port)),
        }
    }
    ranges
        .iter()
        .map(|(first, last)| {
            if first == last {
                first.to_string()
            } else {
                format!("{first}-{last}")
            }
        })
        .collect()
}

/// The relay is on for `value` of [`ENV`]: unset, empty or `1`; `0`:
/// off; anything else is an error (and off).
pub fn switch(value: Option<&str>) -> Result<bool, String> {
    match value.map(str::trim) {
        None | Some("" | "1") => Ok(true),
        Some("0") => Ok(false),
        Some(v) => Err(format!("{ENV}={v} is neither 1 nor 0")),
    }
}

/// Whether the relay takes the devices' connections of IPv6 too
/// ([`IPV6_ENV`]; unset: yes).
pub fn ipv6_switch(value: Option<&str>) -> Result<bool, String> {
    match value.map(str::trim) {
        None | Some("" | "1") => Ok(true),
        Some("0") => Ok(false),
        Some(v) => Err(format!("{IPV6_ENV}={v} is neither 1 nor 0")),
    }
}

/// Whether the legs go on at once after an outage ([`RESUME_ENV`]; unset:
/// yes).
pub fn resume_switch(value: Option<&str>) -> Result<bool, String> {
    match value.map(str::trim) {
        None | Some("" | "1") => Ok(true),
        Some("0") => Ok(false),
        Some(v) => Err(format!("{RESUME_ENV}={v} is neither 1 nor 0")),
    }
}

/// Whether the legs keep their TCP timestamps ([`TIMESTAMPS_ENV`]; unset:
/// no).
pub fn timestamps(value: Option<&str>) -> Result<bool, String> {
    match value.map(str::trim) {
        None | Some("" | "0") => Ok(false),
        Some("1") => Ok(true),
        Some(v) => Err(format!("{TIMESTAMPS_ENV}={v} is neither 1 nor 0")),
    }
}

/// Whether a box takes the TCP timestamps out of the SYNs that come to its
/// leg ports, so that the legs run without them: 12 bytes more payload in
/// every segment (1360 → 1372 of 1440 on a path of 1500), where nothing
/// needs them. What they protect against, an old segment of the
/// connection arriving after its sequence numbers wrapped (PAWS), cannot
/// come through WireGuard, whose replay window drops a packet that old,
/// and Linux measures the round trip from when it sent each segment
/// (RACK, BBR and the retransmission timer go without them; the legs'
/// receive buffers are fixed, so no autotuning needs them either). Not
/// where `keep` ([`timestamps`]), and not where the box sends SYN cookies
/// for every connection (`net.ipv4.tcp_syncookies` = 2, `syncookies`):
/// a cookie without timestamps cannot carry the window scale, and such a
/// leg would get a window of 64 KiB. (With the default 1 the kernel sends
/// cookies only while its queue of handshakes is full, which the relay's
/// listener, accepting at once, never lets it be.)
pub fn strips_timestamps(keep: bool, syncookies: Option<&str>) -> bool {
    !keep && syncookies.map(str::trim) != Some("2")
}

/// Which relay sockets send at once ([`NODELAY_ENV`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Nodelay {
    /// The legs (MPTCP).
    pub msk: bool,
    /// The device's and the server's connections.
    pub lan: bool,
}

/// The sockets that send at once where [`NODELAY_ENV`] is unset: the
/// device's and the server's connections. Their endpoints set
/// `TCP_NODELAY` for what they write in pieces (SSH, RDP, databases,
/// HTTP/2), but their connections end at the relay: with Nagle there, the
/// second piece of a message waited until the endpoint acknowledged the
/// first, and an endpoint that waits for the rest of the message does that
/// only with its delayed ACK (40 ms on Linux).
/// The legs keep Nagle, which coalesces what several splices bring: a
/// message in two pieces waited for nothing there when measured.
pub const NODELAY_DEFAULT: Nodelay = Nodelay {
    msk: false,
    lan: true,
};

/// [`Nodelay`] of `value` (unset: [`NODELAY_DEFAULT`]).
pub fn nodelay(value: Option<&str>) -> Result<Nodelay, String> {
    let (msk, lan) = match value.map(str::trim) {
        None | Some("") => return Ok(NODELAY_DEFAULT),
        Some("none") => (false, false),
        Some("msk") => (true, false),
        Some("lan") => (false, true),
        Some("all") => (true, true),
        Some(v) => return Err(format!("{NODELAY_ENV}={v} is none of none, msk, lan, all")),
    };
    Ok(Nodelay { msk, lan })
}

/// The size of the pipes ([`PIPE_ENV`], bytes; unset: [`PIPE_DEFAULT`]).
pub fn pipe(value: Option<&str>) -> Result<usize, String> {
    let Some(v) = value.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(PIPE_DEFAULT);
    };
    match v.parse::<usize>() {
        Ok(n) if (PIPE_MIN..=PIPE_MAX).contains(&n) => Ok(n),
        _ => Err(format!(
            "{PIPE_ENV}={v} is no number of bytes from {PIPE_MIN} to {PIPE_MAX}"
        )),
    }
}

/// A buffer of the legs as `env` names it (bytes; unset or empty:
/// `default`), or what is wrong with it.
pub fn leg_buffer(env: &str, value: Option<&str>, default: u32) -> Result<u32, String> {
    let Some(v) = value.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(default);
    };
    match v.parse::<u32>() {
        Ok(n) if (LEG_BUFFER_MIN..=LEG_BUFFER_MAX).contains(&n) => Ok(n),
        _ => Err(format!(
            "{env}={v} is no number of bytes from {LEG_BUFFER_MIN} to {LEG_BUFFER_MAX}"
        )),
    }
}

/// The legs' buffers (send, receive), read at the relay's start.
static LEG_BUFFERS: std::sync::OnceLock<(u32, u32)> = std::sync::OnceLock::new();

/// Called by the daemon at the relay's start: the legs' buffers (send,
/// receive; [`leg_buffer`]).
pub fn set_leg_buffers(send: u32, receive: u32) {
    let _ = LEG_BUFFERS.set((send, receive));
}

/// The legs' buffers (send, receive): as set at the start, else
/// [`LEG_SNDBUF`] and [`LEG_RCVBUF`].
pub fn leg_buffers() -> (u32, u32) {
    LEG_BUFFERS
        .get()
        .copied()
        .unwrap_or((LEG_SNDBUF, LEG_RCVBUF))
}

/// The queue allowance of the legs by default (where neither the tunnel's
/// `relay_queue` nor [`QUEUE_ENV`] sets one, ms): latency first, the legs
/// keep the round trip of what else crosses the path short, at about the
/// rate of the uncapped ones (the daemon's `relay::cap` says how, and
/// `docs/how-it-works.md`, *The legs' cap*, what it costs). A tunnel that
/// wants the last percents of one connection's rate more than that round
/// trip sets `relay_queue = "off"` (the box: [`QUEUE_ENV`] `0`).
pub const QUEUE_DEFAULT_MS: u32 = 10;
/// The queue allowance at most ([`QUEUE_ENV`], ms).
pub const QUEUE_MAX_MS: u32 = 1000;
/// The send buffer of a capped leg at least (as set).
pub const LEG_CAP_MIN: u32 = 32 << 10;

/// The queue allowance of [`QUEUE_ENV`] (ms; unset or empty:
/// [`QUEUE_DEFAULT_MS`]; `0`: no cap).
pub fn queue_ms(value: Option<&str>) -> Result<u32, String> {
    let Some(v) = value.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(QUEUE_DEFAULT_MS);
    };
    match v.parse::<u32>() {
        Ok(n) if n <= QUEUE_MAX_MS => Ok(n),
        _ => Err(format!(
            "{QUEUE_ENV}={v} is no number of milliseconds from 0 to {QUEUE_MAX_MS}"
        )),
    }
}

/// The warm legs per peer ([`POOL_ENV`]; unset: `None`, each peer's pool
/// sized by its splits, see [`POOL_DEFAULT`]).
pub fn pool(value: Option<&str>) -> Result<Option<usize>, String> {
    let Some(v) = value.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    match v.parse::<usize>() {
        Ok(n) if (1..=POOL_MAX).contains(&n) => Ok(Some(n)),
        _ => Err(format!("{POOL_ENV}={v} is no number from 1 to {POOL_MAX}")),
    }
}

/// The congestion control [`CC_ENV`] names (unset or empty: `None`, the
/// first of [`LEG_CC`] the kernel has), or what is wrong with it. Whether
/// the kernel has it the daemon tries at the relay's start.
pub fn cc(value: Option<&str>) -> Result<Option<String>, String> {
    let Some(v) = value.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    // (The kernel's names are short: `TCP_CA_NAME_MAX` is 16 with the NUL.)
    let name = v.len() < 16
        && v.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    if name {
        Ok(Some(v.to_string()))
    } else {
        Err(format!("{CC_ENV}={v} is no name of a congestion control"))
    }
}

/// The congestion control of the legs ([`cc`], read at the relay's start).
static LEG_CC_NAME: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// Called by the daemon at the relay's start: the congestion control of
/// the legs ([`cc`]).
pub fn set_leg_cc(name: String) {
    let _ = LEG_CC_NAME.set(name);
}

/// The congestion control of the legs: as set at the start, else
/// [`LEG_CC_FALLBACK`].
pub fn leg_cc() -> &'static str {
    LEG_CC_NAME.get().map_or(LEG_CC_FALLBACK, String::as_str)
}

/// The relay runs on this box: the programs of the lanes keep the leg's
/// subflows where they come in ([`kept_ports`]).
static ON: AtomicBool = AtomicBool::new(false);

/// Called by the daemon once the relay passed its checks, before the
/// networks make their programs.
pub fn set_on() {
    ON.store(true, Ordering::SeqCst);
}

/// The destination ports the relay takes ([`ports`], read at its start).
static TAKEN_PORTS: std::sync::OnceLock<Option<Vec<u16>>> = std::sync::OnceLock::new();

/// Called by the daemon at the relay's start: the ports it takes
/// ([`ports`]; `None`: all).
pub fn set_ports(ports: Option<Vec<u16>>) {
    let _ = TAKEN_PORTS.set(ports);
}

/// The destination ports the relay takes: `None` for all.
pub fn taken_ports() -> Option<Vec<u16>> {
    TAKEN_PORTS.get().cloned().flatten()
}

/// The peers (inner addresses) whose tunnels' programs intercept the
/// devices' SYNs ([`crate::sys::relay_hook`]): those that answered the
/// relay's hello; `None` while the relay intercepts nothing (off, or no
/// relay namespace).
static HOOKED: std::sync::Mutex<Option<BTreeSet<Ipv4Addr>>> = std::sync::Mutex::new(None);

/// Sets the peers whose tunnels intercept: whether that changed them.
pub fn set_hooked(peers: Option<BTreeSet<Ipv4Addr>>) -> bool {
    let mut hooked = HOOKED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if *hooked == peers {
        return false;
    }
    // (A peer that is no longer hooked is no longer attached either; the
    // next reconcile says which still are.)
    let mut attached = ATTACHED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    match &peers {
        Some(p) => attached.retain(|a| p.contains(a)),
        None => attached.clear(),
    }
    drop(attached);
    *hooked = peers;
    true
}

/// The peers whose tunnels intercept ([`set_hooked`]); `None`: none at
/// all, the programs are those of before the relay.
pub fn hooked() -> Option<BTreeSet<Ipv4Addr>> {
    HOOKED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

/// Of the peers with the relay's blocks ([`hooked`]), those whose tunnels'
/// programs have them in the kernel, both ways: what the daemon's
/// reconcile found in place last ([`crate::datapath::relay_attached`]).
/// Only they are served (a split to the server's side, a hello answered
/// with OK) and only to them new connections are split.
static ATTACHED: std::sync::Mutex<BTreeSet<Ipv4Addr>> = std::sync::Mutex::new(BTreeSet::new());

/// Sets the peers whose tunnels have the relay's blocks in place
/// ([`attached`]); none while nothing is hooked.
pub fn set_attached(peers: BTreeSet<Ipv4Addr>) {
    let peers = match hooked() {
        Some(h) => peers.intersection(&h).copied().collect(),
        None => BTreeSet::new(),
    };
    *ATTACHED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = peers;
}

/// The peers whose tunnels have the relay's blocks in place
/// ([`set_attached`]).
pub fn attached() -> BTreeSet<Ipv4Addr> {
    ATTACHED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

/// The TCP ports (first, last) that a lane device's program keeps on the
/// lane where it would hand everything to the network's device (strict
/// reverse path filtering, [`crate::sys::lanes::emit_to_base`]): the
/// leg's subflows, whose reverse path is their lane. `None`: the relay
/// does not run (nothing is kept, the programs are those of before).
pub fn kept_ports() -> Option<(u16, u16)> {
    ON.load(Ordering::SeqCst).then_some((PORT_FIRST, PORT_LAST))
}

// --- The header and its reply ------------------------------------------------

/// The first bytes of a header.
pub const MAGIC: [u8; 4] = *b"WLR1";
/// The version of the header and of the reply.
pub const VERSION: u8 = 1;
/// The bytes of a header (the box that opens the leg writes them first).
pub const HEADER_LEN: usize = 96;
/// The bytes of a reply (the other box's answer to a header).
pub const REPLY_LEN: usize = 8;

/// What a header asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Whether the other box relays: a warm leg that waits for a split.
    Hello,
    /// A device's connection to relay.
    Split,
}

impl Kind {
    const fn byte(self) -> u8 {
        match self {
            Self::Hello => 1,
            Self::Split => 2,
        }
    }
}

/// The header that opens a leg (or a split on a warm leg), network byte
/// order:
///
/// | Off | Size | Field |
/// |---|---|---|
/// | 0 | 4 | [`MAGIC`] |
/// | 4 | 1 | [`VERSION`] |
/// | 5 | 1 | [`Kind`]: 1 hello, 2 split |
/// | 6 | 2 | the flags of the device's SYN ([`SYN_SACK`] …) |
/// | 8 | 8 | split id |
/// | 16 | 8 | network: the inner addresses of the two boxes ([`network_id`]) |
/// | 24 | 2 | VLAN (in the network) |
/// | 26 | 1 | family of the device's connection: 4, or 6 (1.3.29 on; 1.3.28 and older refuse it with [`Status::Version`], so a box sends it only to a peer whose hello said it takes it, [`Takes::ipv6`]) |
/// | 27 | 1 | TTL (hop limit) of the SYN |
/// | 28 | 16 + 16 | device address, server address (IPv4: IPv4-mapped; IPv6: as they are, never IPv4-mapped) |
/// | 60 | 2 + 2 | device port, server port |
/// | 64 | 6 + 6 | device MAC (the SYN's source), next hop MAC (its destination) |
/// | 76 | 2 + 1 + 1 | MSS, window scale, TOS (traffic class) of the SYN |
/// | 80 | 1 | the receive buffer of the opener's leg ([`Header::receive`]; 0 from 1.4.0 and older) |
/// | 81 | 15 | zero |
///
/// The device's and the server's addresses are of one family (a hello has
/// IPv4's unspecified ones).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub kind: Kind,
    pub syn_flags: u16,
    pub split_id: u64,
    pub network: [u8; 8],
    pub vlan: u16,
    pub ttl: u8,
    pub device: SocketAddr,
    pub server: SocketAddr,
    pub device_mac: [u8; 6],
    pub next_mac: [u8; 6],
    pub mss: u16,
    pub wscale: u8,
    pub tos: u8,
    /// The receive buffer of the opener's leg (`SO_RCVBUF` as set; a hello:
    /// of its legs, a split: of this one), which bounds what the other box
    /// sends into it ([`send_buffer_to`]). Byte 80, its log2; boxes of
    /// 1.4.0 and older write 0 there and say nothing (and read nothing of
    /// it).
    pub receive: Option<u32>,
}

/// SYN flags of a [`Header`]: SACK permitted.
pub const SYN_SACK: u16 = 1;
/// Timestamps.
pub const SYN_TS: u16 = 2;
/// Window scale.
pub const SYN_WS: u16 = 4;
/// ECN setup.
pub const SYN_ECN: u16 = 8;

/// The network field of a header: the inner address of the box that opens
/// the leg, then that of the other (identities of one network, never
/// names).
pub fn network_id(opener: Ipv4Addr, other: Ipv4Addr) -> [u8; 8] {
    let mut out = [0; 8];
    out[..4].copy_from_slice(&opener.octets());
    out[4..].copy_from_slice(&other.octets());
    out
}

/// An IPv4 address as the 16 bytes of an IPv4-mapped IPv6 address.
fn mapped(a: Ipv4Addr) -> [u8; 16] {
    a.to_ipv6_mapped().octets()
}

/// The IPv4 address of 16 IPv4-mapped bytes.
fn unmapped(b: &[u8]) -> Option<Ipv4Addr> {
    let b: [u8; 16] = b.try_into().ok()?;
    Ipv6Addr::from(b).to_ipv4_mapped()
}

/// The family byte of a header for an address, and its 16 bytes.
fn family_bytes(a: IpAddr) -> (u8, [u8; 16]) {
    match a {
        IpAddr::V4(v4) => (4, mapped(v4)),
        IpAddr::V6(v6) => (6, v6.octets()),
    }
}

/// The IPv6 address of 16 bytes that are no IPv4-mapped address (that is
/// family 4).
fn v6_of(b: &[u8]) -> Option<Ipv6Addr> {
    let b: [u8; 16] = b.try_into().ok()?;
    let a = Ipv6Addr::from(b);
    a.to_ipv4_mapped().is_none().then_some(a)
}

impl Header {
    /// A hello with `split_id` (its low 4 bytes come back in the reply) in
    /// the network `network`, of a box whose legs receive with `receive`.
    pub fn hello(split_id: u64, network: [u8; 8], receive: Option<u32>) -> Self {
        let none = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0));
        Self {
            kind: Kind::Hello,
            syn_flags: 0,
            split_id,
            network,
            vlan: 0,
            ttl: 0,
            device: none,
            server: none,
            device_mac: [0; 6],
            next_mac: [0; 6],
            mss: 0,
            wscale: 0,
            tos: 0,
            receive,
        }
    }

    /// Its bytes.
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut b = [0u8; HEADER_LEN];
        b[0..4].copy_from_slice(&MAGIC);
        b[4] = VERSION;
        b[5] = self.kind.byte();
        b[6..8].copy_from_slice(&self.syn_flags.to_be_bytes());
        b[8..16].copy_from_slice(&self.split_id.to_be_bytes());
        b[16..24].copy_from_slice(&self.network);
        b[24..26].copy_from_slice(&self.vlan.to_be_bytes());
        let (family, device) = family_bytes(self.device.ip());
        let (_, server) = family_bytes(self.server.ip());
        b[26] = family;
        b[27] = self.ttl;
        b[28..44].copy_from_slice(&device);
        b[44..60].copy_from_slice(&server);
        b[60..62].copy_from_slice(&self.device.port().to_be_bytes());
        b[62..64].copy_from_slice(&self.server.port().to_be_bytes());
        b[64..70].copy_from_slice(&self.device_mac);
        b[70..76].copy_from_slice(&self.next_mac);
        b[76..78].copy_from_slice(&self.mss.to_be_bytes());
        b[78] = self.wscale;
        b[79] = self.tos;
        b[80] = receive_byte(self.receive);
        b
    }

    /// Whether it is of IPv6 (a split of a device's IPv6 connection).
    pub fn is_ipv6(&self) -> bool {
        self.device.is_ipv6()
    }

    /// The header of `b`, or the status that refuses it: [`Status::Version`]
    /// for another magic, version, kind or family (4 and 6 are known; an
    /// IPv6 header with an IPv4-mapped address is none).
    pub fn decode(b: &[u8; HEADER_LEN]) -> Result<Self, Status> {
        if b[0..4] != MAGIC || b[4] != VERSION || !matches!(b[26], 4 | 6) {
            return Err(Status::Version);
        }
        let kind = match b[5] {
            1 => Kind::Hello,
            2 => Kind::Split,
            _ => return Err(Status::Version),
        };
        let u16_at = |at: usize| u16::from_be_bytes([b[at], b[at + 1]]);
        let v6 = b[26] == 6;
        let addr = |at: usize, port: usize| -> Result<SocketAddr, Status> {
            let ip = if v6 {
                IpAddr::V6(v6_of(&b[at..at + 16]).ok_or(Status::Version)?)
            } else {
                IpAddr::V4(unmapped(&b[at..at + 16]).ok_or(Status::Version)?)
            };
            Ok(SocketAddr::new(ip, u16_at(port)))
        };
        let mut split_id = [0u8; 8];
        split_id.copy_from_slice(&b[8..16]);
        let mut network = [0u8; 8];
        network.copy_from_slice(&b[16..24]);
        let mut device_mac = [0u8; 6];
        device_mac.copy_from_slice(&b[64..70]);
        let mut next_mac = [0u8; 6];
        next_mac.copy_from_slice(&b[70..76]);
        Ok(Self {
            kind,
            syn_flags: u16_at(6),
            split_id: u64::from_be_bytes(split_id),
            network,
            vlan: u16_at(24),
            ttl: b[27],
            device: addr(28, 60)?,
            server: addr(44, 62)?,
            device_mac,
            next_mac,
            mss: u16_at(76),
            wscale: b[78],
            tos: b[79],
            receive: receive_of(b[80]),
        })
    }
}

/// What a box answers to a header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// Relayed (a split: the connection to the server is open; a hello:
    /// this box relays).
    Ok,
    /// The server refused the connection.
    Refused,
    /// An ICMP error came back (its type and code in the reply).
    Unreachable,
    /// No answer of the server in time.
    Timeout,
    /// The next hop is not on this box's trunk.
    NotLocal,
    /// This box takes no more now.
    Busy,
    /// Not allowed (another network, a VLAN the opener may not reach).
    Policy,
    /// A header of another version (or none).
    Version,
    /// The server answers to another MAC than the one the device's SYN came
    /// from (1.5.2 on; an older box counts it as a refusal of the peer).
    OtherMac,
    /// A status of a later version.
    Other(u8),
}

impl Status {
    /// Its byte.
    pub const fn byte(self) -> u8 {
        match self {
            Self::Ok => 0,
            Self::Refused => 1,
            Self::Unreachable => 2,
            Self::Timeout => 3,
            Self::NotLocal => 4,
            Self::Busy => 5,
            Self::Policy => 6,
            Self::Version => 7,
            Self::OtherMac => 8,
            Self::Other(b) => b,
        }
    }

    /// The status of `b`.
    pub const fn of(b: u8) -> Self {
        match b {
            0 => Self::Ok,
            1 => Self::Refused,
            2 => Self::Unreachable,
            3 => Self::Timeout,
            4 => Self::NotLocal,
            5 => Self::Busy,
            6 => Self::Policy,
            7 => Self::Version,
            8 => Self::OtherMac,
            b => Self::Other(b),
        }
    }

    /// As the log says it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Refused => "refused",
            Self::Unreachable => "unreachable",
            Self::Timeout => "timeout",
            Self::NotLocal => "not local",
            Self::Busy => "busy",
            Self::Policy => "policy",
            Self::Version => "version",
            Self::OtherMac => "the server answers to another MAC",
            Self::Other(_) => "unknown",
        }
    }
}

/// What a box says in its OK to a hello beyond that it relays (byte 2 of
/// the reply, where the reply to a split has the ICMP type): it takes the
/// splits of IPv6 connections ([`Takes::ipv6`]; 1.3.29 on). Boxes of
/// 1.3.28 and older write 0 there and never read it in the reply to their
/// own hello.
pub const HELLO_IPV6: u8 = 1;

/// The same: it restores the packets of the legs that leave their MPTCP
/// option at home ([`crate::sys::headers`], [`Takes::headers`]). Boxes
/// of 1.3.31 and older never say so, and do not look at it.
pub const HELLO_HEADERS: u8 = 2;

/// The same byte from this bit on: how many splits the box runs with the
/// other one at once ([`Takes::share`]; 0: nothing said, as boxes of 1.5.1
/// and older, which do not look at it either).
const HELLO_SHARE_SHIFT: u32 = 2;
/// The highest code those bits hold.
const HELLO_SHARE_MAX: u8 = u8::MAX >> HELLO_SHARE_SHIFT;

/// What a box takes, as it says in its OK to a hello.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Takes {
    /// The splits of IPv6 connections ([`HELLO_IPV6`]).
    pub ipv6: bool,
    /// The packets of the legs without the MPTCP option
    /// ([`HELLO_HEADERS`]).
    pub headers: bool,
    /// The receive buffer of its legs (`SO_RCVBUF` as set, a power of two;
    /// byte 3 of the OK, its log2), which bounds what this box may send
    /// into one of them ([`send_buffer_to`]). Boxes of 1.4.0 and older say
    /// nothing (they write 0 there): theirs is [`LEG_RCVBUF`], or what
    /// their environment sets.
    pub receive: Option<u32>,
    /// The splits it runs with the other box at once (rounded down to one
    /// of the steps [`share_of`] knows): beyond them the other one lets new
    /// connections pass unsplit.
    pub share: Option<u32>,
}

/// The send buffer of this box's legs to a peer whose legs receive with
/// `receive` (as set; `None`: one of 1.4.0 or older, [`LEG_RCVBUF`]):
/// `own`, but a quarter of the peer's at most, as [`LEG_SNDBUF`] is of
/// [`LEG_RCVBUF`], and [`LEG_BUFFER_MIN`] at least.
pub fn send_buffer_to(own: u32, receive: Option<u32>) -> u32 {
    own.min(receive.unwrap_or(LEG_RCVBUF) / 4)
        .max(LEG_BUFFER_MIN)
}

/// The reply to a header: version, status, ICMP type and code (of
/// [`Status::Unreachable`]; in the OK to a hello, what the box takes:
/// [`Takes`], its flags in the type, the log2 of its legs' receive buffer
/// in the code), the low 4 bytes of the split id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reply {
    pub version: u8,
    pub status: Status,
    pub icmp_type: u8,
    pub icmp_code: u8,
    pub id_low: u32,
}

impl Reply {
    /// The reply of this version with `status` to the header with
    /// `split_id`.
    pub fn new(status: Status, split_id: u64) -> Self {
        Self {
            version: VERSION,
            status,
            icmp_type: 0,
            icmp_code: 0,
            // (The low 4 bytes, by design.)
            id_low: (split_id & 0xffff_ffff) as u32,
        }
    }

    /// Its bytes.
    pub fn encode(&self) -> [u8; REPLY_LEN] {
        let mut b = [0u8; REPLY_LEN];
        b[0] = self.version;
        b[1] = self.status.byte();
        b[2] = self.icmp_type;
        b[3] = self.icmp_code;
        b[4..8].copy_from_slice(&self.id_low.to_be_bytes());
        b
    }

    /// The reply of `b`.
    pub fn decode(b: &[u8; REPLY_LEN]) -> Self {
        Self {
            version: b[0],
            status: Status::of(b[1]),
            icmp_type: b[2],
            icmp_code: b[3],
            id_low: u32::from_be_bytes([b[4], b[5], b[6], b[7]]),
        }
    }

    /// The answer with `status` to the hello with `split_id` of a box that
    /// takes `takes` (said in an OK only).
    pub fn hello(status: Status, split_id: u64, takes: Takes) -> Self {
        let (mut said, mut receive) = (0, 0);
        if status == Status::Ok {
            if takes.ipv6 {
                said |= HELLO_IPV6;
            }
            if takes.headers {
                said |= HELLO_HEADERS;
            }
            said |= share_code(takes.share) << HELLO_SHARE_SHIFT;
            // (A power of two: its log2; one that is none says nothing.)
            receive = receive_byte(takes.receive);
        }
        Self {
            icmp_type: said,
            icmp_code: receive,
            ..Self::new(status, split_id)
        }
    }

    /// It answers the header with `split_id` with OK, in this version.
    pub fn ok_for(&self, split_id: u64) -> bool {
        self.version == VERSION
            && self.status == Status::Ok
            && u64::from(self.id_low) == split_id & 0xffff_ffff
    }

    /// As the OK to a hello: what the box takes (one of 1.3.28 or older
    /// says nothing).
    pub fn takes(&self) -> Takes {
        let says =
            |bit| self.version == VERSION && self.status == Status::Ok && self.icmp_type & bit != 0;
        Takes {
            ipv6: says(HELLO_IPV6),
            headers: says(HELLO_HEADERS),
            receive: self.receive(),
            share: (self.version == VERSION && self.status == Status::Ok)
                .then(|| share_of(self.icmp_type >> HELLO_SHARE_SHIFT))
                .flatten(),
        }
    }

    /// The OK to the split header with `split_id` of a box whose leg of it
    /// receives with `receive` (as set; byte 3, its log2).
    pub fn split_ok(split_id: u64, receive: Option<u32>) -> Self {
        Self {
            icmp_code: receive_byte(receive),
            ..Self::new(Status::Ok, split_id)
        }
    }

    /// As an OK (to a hello or a split header): the receive buffer of the
    /// box's legs, or of the leg of the split ([`Takes::receive`]; boxes of
    /// 1.4.0 and older say nothing).
    pub fn receive(&self) -> Option<u32> {
        (self.version == VERSION && self.status == Status::Ok)
            .then(|| receive_of(self.icmp_code))
            .flatten()
    }
}

/// The code of [`Takes::share`]: that of the highest step within it; 0,
/// which says nothing, for none and for less than the first step.
fn share_code(share: Option<u32>) -> u8 {
    share
        .and_then(|n| {
            (1..=HELLO_SHARE_MAX)
                .rev()
                .find(|c| share_of(*c).is_some_and(|s| s <= n))
        })
        .unwrap_or(0)
}

/// The splits the code `code` of [`Takes::share`] says: four steps to each
/// power of two, 16, 20, 24, 28, 32, 40 and so on up to 786432.
fn share_of(code: u8) -> Option<u32> {
    let step = u32::from(code.checked_sub(1)?);
    Some((4 + step % 4) << (step / 4 + 2))
}

/// The byte that says a receive buffer of a leg (`SO_RCVBUF` as set): its
/// log2 where it is a power of two, else (and for none) 0, which says
/// nothing.
fn receive_byte(receive: Option<u32>) -> u8 {
    receive
        .filter(|r| r.is_power_of_two())
        .map_or(0, |r| u8::try_from(r.ilog2()).unwrap_or(0))
}

/// The receive buffer a byte of [`receive_byte`] says: within the bounds
/// of a leg's buffer ([`LEG_BUFFER_MIN`] to [`LEG_BUFFER_MAX`]), else none.
fn receive_of(byte: u8) -> Option<u32> {
    (LEG_BUFFER_MIN.ilog2()..=LEG_BUFFER_MAX.ilog2())
        .contains(&u32::from(byte))
        .then(|| 1u32 << byte)
}

// --- Splits -------------------------------------------------------------------
//
// A split: the box on the device's side (A) took the device's connection
// in its relay namespace, writes a split header on a leg to the other box
// (B), and splices the device's bytes into the leg at once; B connects on
// to the server as the device, answers with a reply, and splices. A splices
// the leg's bytes to the device after the reply only (it reads exactly its
// 8 bytes); a reply but OK resets the device's connection.

/// The id of a split: the generation of the daemon (its start, high 32
/// bits) and a count of its splits (low 32 bits, which the reply returns).
pub fn split_id(generation: u32, count: u32) -> u64 {
    u64::from(generation) << 32 | u64::from(count)
}

/// What the device's SYN had, as its box reads it back from the socket that
/// took it (`TCP_INFO`): the flags of a [`Header`] ([`SYN_SACK`] …), its
/// MSS, its window scale.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Syn {
    pub flags: u16,
    pub mss: u16,
    pub wscale: u8,
}

/// `TCPI_OPT_TIMESTAMPS`, `_SACK`, `_WSCALE`, `_ECN` of `struct tcp_info`.
const TCPI_OPT_TIMESTAMPS: u8 = 1;
const TCPI_OPT_SACK: u8 = 2;
const TCPI_OPT_WSCALE: u8 = 4;
const TCPI_OPT_ECN: u8 = 8;
/// The bytes of the timestamps option in every segment.
const TS_LEN: u32 = 12;

/// [`Syn`] of the bytes of `TCP_INFO` (`struct tcp_info`, little endian as
/// on x86) of an accepted connection: `tcpi_options` (byte 5), the window
/// scale the other end announced (`tcpi_snd_wscale`, the low 4 bits of byte
/// 6), its MSS (`tcpi_snd_mss`, bytes 16 to 19, less the timestamps where
/// they are on: added back). `None` where the bytes are too few.
pub fn syn_of_tcp_info(b: &[u8]) -> Option<Syn> {
    let options = *b.get(5)?;
    let wscale = b.get(6)? & 0x0f;
    let mss = u32::from_le_bytes(b.get(16..20)?.try_into().ok()?);
    let mut flags = 0;
    for (bit, flag) in [
        (TCPI_OPT_SACK, SYN_SACK),
        (TCPI_OPT_TIMESTAMPS, SYN_TS),
        (TCPI_OPT_WSCALE, SYN_WS),
        (TCPI_OPT_ECN, SYN_ECN),
    ] {
        if options & bit != 0 {
            flags |= flag;
        }
    }
    let mss = if options & TCPI_OPT_TIMESTAMPS != 0 {
        mss + TS_LEN
    } else {
        mss
    };
    Some(Syn {
        flags,
        mss: u16::try_from(mss).unwrap_or(u16::MAX),
        wscale: if flags & SYN_WS != 0 { wscale } else { 0 },
    })
}

/// The reply of B to a split whose connection to the server ended with
/// `error` (an errno of the connect; `None`: no answer in time): the
/// status, with the ICMP type and code it stands for where it is
/// [`Status::Unreachable`] (the kernel says no more than the errno).
pub fn connect_status(error: Option<i32>) -> (Status, u8, u8) {
    match error {
        None | Some(libc::ETIMEDOUT) => (Status::Timeout, 0, 0),
        Some(libc::ECONNREFUSED) => (Status::Refused, 0, 0),
        Some(libc::ENETUNREACH | libc::ENETDOWN) => (Status::Unreachable, 3, 0),
        Some(libc::EHOSTUNREACH | libc::EHOSTDOWN) => (Status::Unreachable, 3, 1),
        Some(libc::ENOPROTOOPT) => (Status::Unreachable, 3, 2),
        Some(libc::EMSGSIZE) => (Status::Unreachable, 3, 4),
        Some(libc::EACCES | libc::EPERM) => (Status::Unreachable, 3, 13),
        Some(libc::EADDRINUSE | libc::EADDRNOTAVAIL | libc::ENOBUFS | libc::ENOMEM) => {
            (Status::Busy, 0, 0)
        }
        Some(_) => (Status::Unreachable, 0, 0),
    }
}

/// The sockets of a split.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SplitSocket {
    /// The leg (MPTCP): [`LEG_CC`], [`LEG_SNDBUF`] and [`LEG_RCVBUF`] it has
    /// as a leg.
    Leg,
    /// The device's connection (A) or the server's (B), in the relay's
    /// namespace: autotuned buffers, the namespace's CUBIC.
    Lan,
}

/// The options of a socket of a split (set when the split begins).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SplitOpts {
    /// `TCP_NODELAY` ([`NODELAY_ENV`]); else Nagle coalesces.
    pub nodelay: bool,
    /// The keepalive: idle, interval (s), count. A split lives as long as
    /// its connection: half an hour idle before the first probe, a quarter
    /// of an hour of silence before it ends. (No `TCP_USER_TIMEOUT`: with
    /// one the first probe without an answer ends the connection, and so
    /// does an end that answers but reads nothing for that long.)
    pub keepalive: (u32, u32, u32),
    /// `SO_LINGER` {1, 0}: a socket the relay closes on an error (or that
    /// a stopped relay leaves) resets its connection (MPTCP: a fast close),
    /// never ends it as if complete; cleared at an orderly end.
    pub linger0: bool,
}

/// The options of `socket` with `nodelay` ([`NODELAY_ENV`]).
pub fn split_opts(socket: SplitSocket, nodelay: Nodelay) -> SplitOpts {
    SplitOpts {
        nodelay: match socket {
            SplitSocket::Leg => nodelay.msk,
            SplitSocket::Lan => nodelay.lan,
        },
        keepalive: (1800, 60, 15),
        linger0: true,
    }
}

// --- Routing ------------------------------------------------------------------

/// A routing rule of the relay (`proto` [`RT_PROTOCOL`], TCP only).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RelayRule {
    /// Its priority.
    pub pref: u32,
    /// The table it looks up.
    pub table: u32,
    /// From this address (/32).
    pub from: Option<Ipv4Addr>,
    /// To this prefix.
    pub to: Option<(Ipv4Addr, u8)>,
    /// TCP from this port.
    pub sport: Option<u16>,
    /// TCP to this port.
    pub dport: Option<u16>,
    /// Only what the box sends itself (`iif lo`; see [`rules`]).
    pub iif_lo: bool,
}

/// The rules of a box whose inner address is `own` and whose legs have up
/// to `subflows` subflows ([`SUBFLOWS_OLD`] at least), the same for every
/// number of tunnels: per subflow `S`, what leaves from `own` and port `P_S`
/// (one this box accepted) and what goes to an inner address and port `P_S`
/// (one it opened) looks up the table of `S`. The rules by source port come
/// first: a box's own ephemeral ports never are one of its `P_S` (its
/// listeners hold them), while a peer's may be (one of an older version
/// holds the first four only).
///
/// They take only what the box sends itself (`iif lo`, the legs' own
/// lookups), unless reverse path filtering is strict on the lane devices
/// (`rp_strict`, [`crate::sys::lanes::rp_strict`]): its check of a subflow
/// that comes in on a lane device needs them, with the ports of the
/// packet. A rule by IP protocol or port without `iif lo` makes the
/// kernel take apart every packet the box routes on the way in (the flow
/// dissector, for the ports): every packet of WireGuard and VXLAN that
/// comes in, every one forwarded.
pub fn rules(own: Ipv4Addr, rp_strict: bool, subflows: u8) -> Vec<RelayRule> {
    let iif_lo = !rp_strict;
    let ports = || (0u8..subflows.max(SUBFLOWS_OLD)).zip(PORTS);
    let mut out = Vec::new();
    for (lane, port) in ports() {
        out.push(RelayRule {
            pref: PREF_SPORT + u32::from(lane),
            table: table(lane),
            from: Some(own),
            to: None,
            sport: Some(port),
            dport: None,
            iif_lo,
        });
    }
    for (lane, port) in ports() {
        out.push(RelayRule {
            pref: PREF_DPORT + u32::from(lane),
            table: table(lane),
            from: None,
            to: Some(INNER_NET),
            sport: None,
            dport: Some(port),
            iif_lo,
        });
    }
    out
}

/// Where a route of a lane table leads.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RouteTarget {
    /// Out of a device (a WireGuard device of the network), from the inner
    /// address `src`, with the MTU `mtu` (and the MSS 40 less).
    Dev {
        dev: String,
        src: Ipv4Addr,
        mtu: u16,
    },
    /// Nowhere (`unreachable`): a connect fails at once.
    Unreachable,
}

/// A route of the relay in a lane table (`proto` [`RT_PROTOCOL`]).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RelayRoute {
    /// The table.
    pub table: u32,
    /// The destination and its prefix length.
    pub dst: (Ipv4Addr, u8),
    /// Where it leads.
    pub target: RouteTarget,
}

/// A peer this box relays with, as the routes need it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegPeer {
    /// Its inner address.
    pub inner: Ipv4Addr,
    /// The lanes this box sends on (1 or more, lane 0 included): the
    /// subflows share them ([`lane_for`]).
    pub active: u8,
    /// The lanes (beyond 0) that are live.
    pub live: BTreeSet<u8>,
    /// The MTU of the leg's routes to it ([`leg_mtu`]), and that of each of
    /// the first subflows, whose packets may leave their MPTCP option at home
    /// ([`leg_mtu_short`]); those above them always have it.
    pub mtu: u16,
    pub mtus: LegMtus,
}

/// The MTU of the routes of each of the first [`SUBFLOWS_OLD`] subflows.
pub type LegMtus = [u16; SUBFLOWS_OLD as usize];

/// The lane whose device carries subflow `slot` where a box sends on the
/// first `active` lanes of a tunnel, `live` of them live: the lane `slot`
/// modulo `active`, so that the subflows spread evenly over those lanes,
/// each on its own where there are as many; lane 0 always on lane 0; another
/// while it is live on itself, else on the next live one above among the
/// active (round to 1), else on lane 0. So a running leg that has more
/// subflows than the tunnel has lanes by now goes on over those there are.
pub fn lane_for(slot: u8, active: u8, live: &BTreeSet<u8>) -> u8 {
    let active = active.max(1);
    let lane = slot % active;
    if lane == 0 || live.contains(&lane) {
        return lane;
    }
    let mut above = (lane + 1..active).chain(1..lane);
    above.find(|l| live.contains(l)).unwrap_or(0)
}

/// The routes of the tables of `subflows` subflows ([`SUBFLOWS_OLD`] at
/// least) of a box whose inner address is `own`: for each peer the route of
/// each to its inner address out of the device of the lane that carries it
/// ([`lane_for`]; `device(0)` is the network's device), and in every table
/// `unreachable 240.0.0.0/5`.
pub fn routes(
    own: Ipv4Addr,
    device: impl Fn(u8) -> String,
    peers: &[LegPeer],
    subflows: u8,
) -> BTreeSet<RelayRoute> {
    let mut out = BTreeSet::new();
    for slot in 0..subflows.max(SUBFLOWS_OLD) {
        out.insert(RelayRoute {
            table: table(slot),
            dst: INNER_NET,
            target: RouteTarget::Unreachable,
        });
        for p in peers {
            out.insert(RelayRoute {
                table: table(slot),
                dst: (p.inner, 32),
                target: RouteTarget::Dev {
                    dev: device(lane_for(slot, p.active, &p.live)),
                    src: own,
                    mtu: p.mtus.get(usize::from(slot)).copied().unwrap_or(p.mtu),
                },
            });
        }
    }
    out
}

/// The MTU of a leg's routes over a path of `pmtu` bytes as the probes
/// measured it (`v6`: an underlay of IPv6): what WireGuard can carry
/// without a fragment, padding included: the path less the outer IP and
/// UDP headers and WireGuard's 32 bytes, at most the MTU of the WireGuard
/// devices: 1440 on a path of 1500 over IPv4 (1420 over IPv6), 1432 over
/// PPPoE (1492), 1554 where every frame fits (1614, 1634 over IPv6).
/// WireGuard pads a packet to a multiple of 16 only up to the MTU of the
/// route it took (`dst_mtu`, drivers/net/wireguard/device.c), so a segment
/// of a leg, never larger than its route's MTU, stays within it padded
/// too; the tunnel's own traffic, whose route is the device's MTU, keeps
/// a multiple of 16 ([`mtu::Encap::inner_limit`]: up to 15 bytes less).
/// Not measured yet (`None`): [`MTU_UNMEASURED`], [`MTU_UNMEASURED_V6`].
pub fn leg_mtu(pmtu: Option<u16>, v6: bool) -> u16 {
    let family = if v6 { mtu::Family::V6 } else { mtu::Family::V4 };
    match pmtu {
        Some(pmtu) => pmtu
            .saturating_sub(family.ip_udp() + mtu::WIREGUARD)
            .clamp(MTU_MIN, mtu::WIREGUARD_MTU),
        None if v6 => MTU_UNMEASURED_V6,
        None => MTU_UNMEASURED,
    }
}

/// The MTU of a subflow's routes whose MTU is `mtu` ([`leg_mtu`]) while every
/// packet of theirs leaves its MPTCP option at home
/// ([`crate::sys::headers`]): that much more ([`crate::sys::headers::ROOM`]).
/// WireGuard pads what is left to a multiple of 16, now below its route's
/// MTU: counted from the last multiple within `mtu`. At most what the
/// WireGuard devices carry.
pub fn leg_mtu_short(mtu: u16) -> u16 {
    (mtu / 16 * 16)
        .saturating_add(crate::sys::headers::ROOM)
        .min(mtu::WIREGUARD_MTU)
        .max(mtu)
}

// --- nftables -----------------------------------------------------------------

/// The chains of the relay in the table `ip wanderlan`: what comes in, goes
/// out, and the join guard. The base chains there, the reconcile's, lead the
/// TCP to them ([`crate::sys::nft_ip`]).
pub const NFT_CHAINS: [&str; 3] = ["wl-relay-pre", "wl-relay-out", "wl-relay-in"];
/// The base chains older versions had instead: every packet of the box
/// passed them.
pub const NFT_CHAINS_OLD: [&str; 3] = ["relay-pre", "relay-out", "relay-in"];
/// The comment prefix of the relay's rules.
pub const NFT_COMMENT: &str = "wl relay";

/// The script that puts the relay's guards into the table `ip wanderlan`
/// for the inner address `own`:
/// - TCP to `own` at the leg's ports that did not come in on a WireGuard
///   device of wanderlan is dropped;
/// - a packet of a leg without its MPTCP option ([`crate::sys::headers`])
///   that comes out of a WireGuard device of wanderlan as it is (the program
///   that restores it is not there) is dropped, never forwarded;
/// - TCP from `own` from or to the leg's ports that would leave on another
///   device is dropped;
/// - the join guard: a SYN from a peer this box is the lane client of
///   ([`Guards::clients_of`]) to a lane port of `own` is reset (`reject`;
///   else dropped), so that only the lane client's joins survive on every
///   leg, one subflow per number. Without such peers its chain is empty;
/// - where a leg may have more than [`SUBFLOWS_OLD`] subflows
///   ([`Guards::announce`]), the box announces its endpoints to no peer it is
///   the lane client of (whose joins it resets: while they are under way
///   they would fill the [`JOINS_BEFORE`] of a kernel before
///   [`JOINS_KERNEL`]), and to each other peer only those of the subflows of
///   a leg to it; the echo of a peer's announcement passes;
/// - a join to a port above the subflows of a leg to that peer
///   ([`Guards::peers`]) is refused as it leaves (an older version announces
///   four, however few lanes the tunnel has);
/// - where `strip` ([`strips_timestamps`]), the TCP timestamps of a SYN
///   that comes to the leg's ports of `own` through WireGuard are made
///   NOPs (`reset tcp option timestamp`; every kernel the relay runs on
///   has it, an nftables too old to write it fails the script, and the
///   caller tries again without): this box answers without them, and the
///   subflow, whichever version opened it, runs without them.
pub fn nft_script(own: Ipv4Addr, guards: &Guards, reject: bool, strip: bool) -> String {
    let t = "ip wanderlan";
    let [pre, out, input] = NFT_CHAINS;
    let ports = ports_from(0);
    let lanes = ports_from(1);
    let verdict = if reject {
        "reject with tcp reset"
    } else {
        "drop"
    };
    let mut s = String::new();
    // (No `add table`, no `add chain`: the reconcile makes them; where they
    // went meanwhile the script fails and is tried again, instead of chains
    // that nothing leads to.)
    for chain in NFT_CHAINS {
        let _ = writeln!(s, "flush chain {t} {chain}");
    }
    let _ = writeln!(
        s,
        "add rule {t} {pre} ip daddr {own} tcp dport {ports} iifname != \"wlg*\" drop comment \"{NFT_COMMENT} in\""
    );
    // (The programs of the WireGuard devices restore them or drop them.)
    let (short, len) = crate::sys::headers::NET;
    let _ = writeln!(
        s,
        "add rule {t} {pre} ip saddr {short}/{len} iifname \"wlg*\" drop comment \"{NFT_COMMENT} in\""
    );
    if strip {
        let _ = writeln!(
            s,
            "add rule {t} {pre} ip daddr {own} tcp dport {ports} tcp flags & (syn | ack) == syn reset tcp option timestamp comment \"{NFT_COMMENT} ts\""
        );
    }
    for dir in ["sport", "dport"] {
        let _ = writeln!(
            s,
            "add rule {t} {out} ip saddr {own} tcp {dir} {ports} oifname != \"wlg*\" drop comment \"{NFT_COMMENT} out\""
        );
    }
    // A subflow a foreign endpoint of the box opens on a leg (one that only
    // opens subflows, as NetworkManager adds) starts from another address:
    // bound to its device it would leave by it toward the peer's inner
    // address (the box's own inner addresses are on `lo`); unbound it goes
    // into WireGuard, whose peer takes no other source. Refused at once
    // (it would hold one of the leg's subflows for two minutes).
    let (inner, len) = INNER_NET;
    let _ = writeln!(
        s,
        "add rule {t} {out} ip daddr {inner}/{len} tcp flags & (syn | ack) == syn oifname != \"lo\" oifname != \"wlg*\" {verdict} comment \"{NFT_COMMENT} out\""
    );
    let _ = writeln!(
        s,
        "add rule {t} {out} ip daddr {inner}/{len} ip saddr != {inner}/{len} tcp flags & (syn | ack) == syn oifname != \"lo\" {verdict} comment \"{NFT_COMMENT} out\""
    );
    let set = |peers: &BTreeSet<Ipv4Addr>| {
        let peers: Vec<String> = peers.iter().map(ToString::to_string).collect();
        format!("{{ {} }}", peers.join(", "))
    };
    // The peers by the subflows of their legs (those with every port need no
    // rule).
    let mut by_subflows: BTreeMap<u8, BTreeSet<Ipv4Addr>> = BTreeMap::new();
    for (peer, n) in &guards.peers {
        if usize::from(*n) < PORTS.len() {
            by_subflows.entry((*n).max(1)).or_default().insert(*peer);
        }
    }
    for (n, peers) in &by_subflows {
        let _ = writeln!(
            s,
            "add rule {t} {out} ip daddr {} tcp dport {} tcp flags & (syn | ack) == syn {verdict} comment \"{NFT_COMMENT} beyond\"",
            set(peers),
            ports_from(*n)
        );
    }
    if guards.announce {
        if !guards.clients_of.is_empty() {
            let _ = writeln!(
                s,
                "add rule {t} {out} ip daddr {} {ANNOUNCEMENT} drop comment \"{NFT_COMMENT} announce\"",
                set(&guards.clients_of)
            );
        }
        // (One rule for each range: nftables 1.1.3 crashes as it reads a
        // table with a set of more than one beside these raw bytes of an
        // option, `nft list` and every read of the daemon with it.)
        for (n, peers) in &by_subflows {
            let others: BTreeSet<Ipv4Addr> =
                peers.difference(&guards.clients_of).copied().collect();
            if others.is_empty() {
                continue;
            }
            for ports in port_ranges(*n) {
                let _ = writeln!(
                    s,
                    "add rule {t} {out} ip daddr {} {ANNOUNCEMENT} tcp option @30,64,16 {ports} drop comment \"{NFT_COMMENT} announce\"",
                    set(&others),
                );
            }
        }
    }
    if !guards.clients_of.is_empty() {
        let _ = writeln!(
            s,
            "add rule {t} {input} ip daddr {own} ip saddr {} tcp dport {lanes} tcp flags & (syn | ack) == syn {verdict} comment \"{NFT_COMMENT} join\"",
            set(&guards.clients_of)
        );
    }
    s
}

/// What the guards need to know of the peers ([`nft_script`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Guards {
    /// The peers this box is the lane client of (their inner addresses).
    pub clients_of: BTreeSet<Ipv4Addr>,
    /// The subflows of a leg to each peer.
    pub peers: BTreeMap<Ipv4Addr, u8>,
    /// What a box announces is guarded too (nftables can tell it:
    /// [`nft_announce_check`]).
    pub announce: bool,
}

/// How nftables tells an announcement of an address (`ADD_ADDR`, RFC 8684,
/// 3.4.1) that is no echo of one: the third byte of the MPTCP option (kind
/// 30) is the subtype 3 with the echo flag clear. The kernel sends it on a
/// pure ACK (beside the mapping of data there is no room): the size first,
/// so that data packets end there.
const ANNOUNCEMENT: &str = "meta length < 120 tcp option @30,16,8 0x30";

/// A script to check only (`nft --check`): whether the box's nftables and
/// kernel can tell an announcement and the port in it.
pub fn nft_announce_check() -> String {
    format!(
        "add table ip wanderlan-check\nadd chain ip wanderlan-check out {{ type filter hook output priority -300; policy accept; }}\nadd rule ip wanderlan-check out {ANNOUNCEMENT} tcp option @30,64,16 {} drop\n",
        port_ranges(4)[0]
    )
}

/// The script that removes what `present` names of the relay's rules
/// ([`crate::sys::nft_ip::RelayChains`]): its chains are emptied (the base
/// chains lead there as long as there are encrypted tunnels), those of older
/// versions go.
pub fn nft_delete_script(present: &BTreeSet<String>) -> String {
    let mut s = String::new();
    for chain in NFT_CHAINS.iter().filter(|c| present.contains(**c)) {
        let _ = writeln!(s, "flush chain ip wanderlan {chain}");
    }
    for chain in NFT_CHAINS_OLD.iter().filter(|c| present.contains(**c)) {
        let _ = writeln!(s, "delete chain ip wanderlan {chain}");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_legs_lose_their_timestamps_unless_kept_or_every_syn_gets_a_cookie() {
        assert_eq!(timestamps(None), Ok(false));
        assert_eq!(timestamps(Some(" 0 ")), Ok(false));
        assert_eq!(timestamps(Some("1")), Ok(true));
        assert!(timestamps(Some("yes")).is_err());
        assert!(strips_timestamps(false, Some("1\n")));
        assert!(strips_timestamps(false, Some("0")));
        assert!(strips_timestamps(false, None));
        assert!(!strips_timestamps(false, Some("2\n")));
        assert!(!strips_timestamps(true, Some("1")));
    }

    #[test]
    fn the_legs_go_on_at_once_unless_the_switch_is_0() {
        for on in [None, Some(""), Some(" 1 ")] {
            assert_eq!(resume_switch(on), Ok(true));
        }
        assert_eq!(resume_switch(Some("0")), Ok(false));
        assert!(resume_switch(Some("no")).is_err());
    }

    #[test]
    fn the_relay_takes_ipv6_unless_its_switch_is_0() {
        for on in [None, Some(""), Some("1"), Some(" 1 ")] {
            assert_eq!(ipv6_switch(on), Ok(true), "{on:?}");
        }
        assert_eq!(ipv6_switch(Some("0")), Ok(false));
        assert!(ipv6_switch(Some("yes")).is_err());
    }

    #[test]
    fn the_relay_is_on_unless_its_switch_is_0() {
        assert_eq!(switch(None), Ok(true));
        assert_eq!(switch(Some("")), Ok(true));
        assert_eq!(switch(Some("1")), Ok(true));
        assert_eq!(switch(Some(" 1 ")), Ok(true));
        assert_eq!(switch(Some("0")), Ok(false));
        assert_eq!(switch(Some(" 0 ")), Ok(false));
        assert!(switch(Some("yes")).is_err());
    }

    #[test]
    fn the_settings_have_their_defaults_and_bounds() {
        assert_eq!(nodelay(None), Ok(NODELAY_DEFAULT));
        assert_eq!(nodelay(Some(" ")), Ok(NODELAY_DEFAULT));
        assert_eq!(nodelay(Some("none")), Ok(Nodelay::default()));
        assert_eq!(
            nodelay(Some("msk")),
            Ok(Nodelay {
                msk: true,
                lan: false
            })
        );
        assert_eq!(
            nodelay(Some("lan")),
            Ok(Nodelay {
                msk: false,
                lan: true
            })
        );
        assert_eq!(
            nodelay(Some("all")),
            Ok(Nodelay {
                msk: true,
                lan: true
            })
        );
        assert!(nodelay(Some("some")).is_err());
        assert_eq!(pipe(None), Ok(1 << 20));
        assert_eq!(pipe(Some("65536")), Ok(65536));
        assert!(pipe(Some("100")).is_err());
        assert!(pipe(Some("1g")).is_err());
        assert_eq!(pool(None), Ok(None));
        assert_eq!(pool(Some(" ")), Ok(None));
        assert_eq!(pool(Some("1")), Ok(Some(1)));
        assert_eq!(pool(Some("8")), Ok(Some(8)));
        assert!(pool(Some("0")).is_err());
        assert!(pool(Some("9")).is_err());
        assert_eq!(ports(None), Ok(None));
        assert_eq!(ports(Some(" all ")), Ok(None));
        assert_eq!(ports(Some("")), Ok(None));
        assert_eq!(ports(Some("443, 80,443")), Ok(Some(vec![80, 443])));
        assert!(ports(Some("80,http")).is_err());
        assert!(ports(Some("0")).is_err());
        assert!(ports(Some("70000")).is_err());
        assert_eq!(leg_buffer(SNDBUF_ENV, None, LEG_SNDBUF), Ok(LEG_SNDBUF));
        assert_eq!(
            leg_buffer(RCVBUF_ENV, Some(" 33554432 "), LEG_RCVBUF),
            Ok(32 << 20)
        );
        assert!(leg_buffer(SNDBUF_ENV, Some("1m"), LEG_SNDBUF).is_err());
        assert!(leg_buffer(SNDBUF_ENV, Some("1024"), LEG_SNDBUF).is_err());
        // What goes into the legs to a peer: a quarter of its receive
        // buffer at most (one of 1.4.0 or older: of the default).
        assert_eq!(send_buffer_to(LEG_SNDBUF, None), LEG_SNDBUF);
        assert_eq!(send_buffer_to(LEG_SNDBUF, Some(LEG_RCVBUF)), LEG_SNDBUF);
        assert_eq!(send_buffer_to(LEG_SNDBUF, Some(4 << 20)), 1 << 20);
        assert_eq!(send_buffer_to(1 << 20, Some(LEG_RCVBUF)), 1 << 20);
        assert_eq!(send_buffer_to(LEG_SNDBUF, Some(128 << 10)), LEG_BUFFER_MIN);
        assert_eq!(cc(None), Ok(None));
        assert_eq!(cc(Some(" ")), Ok(None));
        assert_eq!(cc(Some(" cubic ")), Ok(Some("cubic".to_string())));
        assert!(cc(Some("BBR")).is_err());
        assert!(cc(Some("bbr; x")).is_err());
        assert!(cc(Some("a_name_too_long_x")).is_err());
        assert_eq!(queue_ms(None), Ok(QUEUE_DEFAULT_MS));
        assert_eq!(QUEUE_DEFAULT_MS, 10, "latency first by default");
        assert_eq!(queue_ms(Some("")), Ok(QUEUE_DEFAULT_MS));
        assert_eq!(queue_ms(Some(" 0 ")), Ok(0));
        assert_eq!(queue_ms(Some("15")), Ok(15));
        assert!(queue_ms(Some("1001")).is_err());
        assert!(queue_ms(Some("10ms")).is_err());
    }

    #[test]
    fn the_interception_keeps_out_of_the_way_of_the_rest() {
        // The mark: below 2^31 (an immediate of the programs) and none of
        // the breakout's.
        const { assert!(RELAY_MARK < 1 << 31) };
        assert_ne!(
            RELAY_MARK & crate::breakout::MARK_MASK,
            crate::breakout::MARK_BASE
        );
        assert_eq!((wlr_name(3), rv_name(31)), ("wlr3".into(), "rv31".into()));
        let (wlr, rv) = veth_macs(7);
        assert_ne!(wlr, rv);
        assert_eq!(wlr[0] & 3, 2, "locally administered, unicast");
        assert!(!crate::desired::is_owner_alias(Some(VETH_ALIAS)));
        assert!(!crate::topology::is_tunnel_name(&wlr_name(0)));
        assert!((0..VETHS_MAX).all(|k| is_wlr_name(&wlr_name(k))));
        for name in ["wlr", "wlrest", "wlr0x", "wlp3s0", "rv0"] {
            assert!(!is_wlr_name(name), "{name}");
        }
    }

    #[test]
    fn the_ports_tables_and_priorities_are_those_of_the_design() {
        assert_eq!(PORTS[..4], [51824, 51825, 51826, 51827]);
        let above: Vec<u16> = (51804..51816).collect();
        assert_eq!(PORTS[4..], above[..]);
        assert_eq!((PORT_FIRST, PORT_LAST), (51824, 51827));
        assert_eq!(PORT_RANGES, [(51824, 51827), (51804, 51815)]);
        // Nothing else of a box is there: no control port, no tunnel port
        // or inner port of a network whose ports are the next ones.
        assert!(!PORTS.contains(&crate::config::DEFAULT_CONTROL_PORT));
        assert!(!PORTS.contains(&LISTEN_PORT));
        assert_eq!(table(0), 0x5747_0000);
        assert_eq!(table(3), 0x5747_0003);
        assert_eq!(table(15), 0x5747_000f);
        assert_eq!(lane_of_port(51826), Some(2));
        assert_eq!(lane_of_port(51804), Some(4));
        assert_eq!(lane_of_port(51815), Some(15));
        assert_eq!(lane_of_port(51828), None);
        assert_eq!(lane_of_port(51803), None);
        // Before the breakout's rules, and apart from each other.
        const { assert!(PREF_DPORT + 15 < crate::breakout::RULE_PRIORITY) };
        const { assert!(PREF_SPORT + 15 < PREF_DPORT) };
        assert_ne!(RT_PROTOCOL, crate::breakout::RT_PROTOCOL);
        // The inner port of the default tunnel port, and its lanes.
        assert_eq!(crate::config::inner_port_for(51822), PORTS[0]);
        for lane in 1..4u8 {
            assert_eq!(
                crate::config::lane_port_for(51822, lane),
                Some(PORTS[usize::from(lane)])
            );
        }
        assert!(crate::topology::is_inner_address(&INNER_NET.0));
        assert!(crate::topology::is_inner_address(&Ipv4Addr::new(
            247, 255, 255, 255
        )));
    }

    #[test]
    fn a_header_and_its_reply_are_their_bytes() {
        let h = Header {
            kind: Kind::Split,
            syn_flags: SYN_SACK | SYN_WS,
            split_id: 0x0102_0304_0506_0708,
            network: network_id(Ipv4Addr::new(241, 1, 2, 3), Ipv4Addr::new(242, 4, 5, 6)),
            vlan: 20,
            ttl: 64,
            device: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 20, 0, 31), 40000)),
            server: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 20, 0, 11), 5201)),
            device_mac: [2, 0, 0, 0, 0, 1],
            next_mac: [2, 0, 0, 0, 0, 2],
            mss: 1460,
            wscale: 7,
            tos: 0x10,
            receive: None,
        };
        let b = h.encode();
        assert_eq!(b.len(), 96);
        assert_eq!(&b[0..4], b"WLR1");
        assert_eq!(b[4], 1);
        assert_eq!(b[5], 2);
        assert_eq!(&b[6..8], &[0, 5]);
        assert_eq!(&b[8..16], &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(&b[16..24], &[241, 1, 2, 3, 242, 4, 5, 6]);
        assert_eq!(&b[24..26], &[0, 20]);
        assert_eq!(b[26], 4);
        assert_eq!(b[27], 64);
        assert_eq!(
            &b[28..44],
            &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 20, 0, 31]
        );
        assert_eq!(
            &b[44..60],
            &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 20, 0, 11]
        );
        assert_eq!(&b[60..64], &[0x9c, 0x40, 0x14, 0x51]);
        assert_eq!(&b[64..76], &[2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2]);
        assert_eq!(&b[76..80], &[0x05, 0xb4, 7, 0x10]);
        assert_eq!(&b[80..], &[0; 16]);
        assert_eq!(Header::decode(&b), Ok(h));
        // A hello: everything but the id and the network zero.
        let hello = Header::hello(9, [1; 8], None);
        let hb = hello.encode();
        assert_eq!(hb[5], 1);
        assert_eq!(Header::decode(&hb), Ok(hello));
        // The receive buffer of the opener's leg: its log2 in byte 80 (0
        // from a box of 1.4.0 or older: nothing said; one beyond the
        // bounds of a leg's buffer says nothing either).
        let told = Header {
            receive: Some(1 << 20),
            ..h
        };
        let tb = told.encode();
        assert_eq!(tb[80], 20);
        assert_eq!(&tb[81..], &[0; 15]);
        assert_eq!(Header::decode(&tb), Ok(told));
        let told = Header::hello(9, [1; 8], Some(32 << 20));
        assert_eq!(Header::decode(&told.encode()), Ok(told));
        for byte in [15, 29, 255] {
            let mut odd = tb;
            odd[80] = byte;
            assert_eq!(Header::decode(&odd).map(|h| h.receive), Ok(None), "{byte}");
        }
        assert!(!h.is_ipv6());
        // Another magic, version, kind or family: VERSION (family 6 with
        // IPv4-mapped addresses too: that is family 4).
        for (at, value) in [(0, b'X'), (4, 2), (5, 3), (26, 5), (26, 6)] {
            let mut bad = b;
            bad[at] = value;
            assert_eq!(Header::decode(&bad), Err(Status::Version), "byte {at}");
        }
        let r = Reply::new(Status::Ok, h.split_id);
        let rb = r.encode();
        assert_eq!(rb, [1, 0, 0, 0, 5, 6, 7, 8]);
        assert_eq!(Reply::decode(&rb), r);
        assert!(r.ok_for(h.split_id));
        assert!(!r.ok_for(h.split_id + 1));
        assert!(!Reply::new(Status::Busy, h.split_id).ok_for(h.split_id));
        // The OK to a hello says whether the box takes IPv6 (byte 2, 0 in
        // the reply of a box of 1.3.28 or older), which the check of an OK
        // ignores; only an OK says it.
        assert_eq!(r.takes(), Takes::default());
        let v6 = Takes {
            ipv6: true,
            ..Takes::default()
        };
        let both = Takes {
            ipv6: true,
            headers: true,
            ..Takes::default()
        };
        let said = Reply::hello(Status::Ok, h.split_id, v6);
        assert_eq!(said.encode(), [1, 0, 1, 0, 5, 6, 7, 8]);
        assert!(said.ok_for(h.split_id) && said.takes() == v6);
        let said = Reply::hello(Status::Ok, h.split_id, both);
        assert_eq!(said.encode(), [1, 0, 3, 0, 5, 6, 7, 8]);
        assert!(said.ok_for(h.split_id) && said.takes() == both);
        assert_eq!(Reply::hello(Status::Ok, h.split_id, Takes::default()), r);
        assert_eq!(
            Reply::hello(Status::Busy, h.split_id, both),
            Reply::new(Status::Busy, h.split_id)
        );
        assert_eq!(
            Reply::decode(&[2, 0, 3, 0, 5, 6, 7, 8]).takes(),
            Takes::default()
        );
        assert_eq!(
            Reply::decode(&[1, 5, 3, 0, 5, 6, 7, 8]).takes(),
            Takes::default()
        );
        // The receive buffer of its legs, as its log2 in byte 3 (0 from a
        // box of 1.4.0 or older, and in anything but an OK to a hello).
        let small = Takes {
            receive: Some(4 << 20),
            ..both
        };
        let said = Reply::hello(Status::Ok, h.split_id, small);
        assert_eq!(said.encode(), [1, 0, 3, 22, 5, 6, 7, 8]);
        assert!(said.ok_for(h.split_id) && said.takes() == small);
        assert_eq!(
            Reply::hello(Status::Busy, h.split_id, small),
            Reply::new(Status::Busy, h.split_id)
        );
        assert_eq!(Reply::decode(&[1, 0, 3, 0, 5, 6, 7, 8]).takes(), both);
        // (Beyond what a leg's buffer may be: nothing said.)
        for code in [1, 15, 29, 31, 200] {
            assert_eq!(Reply::decode(&[1, 0, 3, code, 5, 6, 7, 8]).takes(), both);
        }
        // The splits it runs with the other box: four steps to each power of
        // two above the flags, rounded down; none for less than the first.
        for (share, code, said) in [
            (16, 1, Some(16)),
            (19, 1, Some(16)),
            (20, 2, Some(20)),
            (64, 9, Some(64)),
            (873, 23, Some(768)),
            (87_338, 50, Some(81_920)),
            (1_000_000, 63, Some(786_432)),
            (15, 0, None),
        ] {
            let ok = Reply::hello(
                Status::Ok,
                h.split_id,
                Takes {
                    share: Some(share),
                    ..both
                },
            );
            assert_eq!(ok.encode()[2], 3 | (code << 2), "{share}");
            assert_eq!(
                ok.takes(),
                Takes {
                    share: said,
                    ..both
                },
                "{share}"
            );
        }
        // The OK to a split says the receive buffer of its leg so too.
        let ok = Reply::split_ok(h.split_id, Some(256 << 10));
        assert_eq!(ok.encode(), [1, 0, 0, 18, 5, 6, 7, 8]);
        assert!(ok.ok_for(h.split_id));
        assert_eq!(Reply::decode(&ok.encode()).receive(), Some(256 << 10));
        assert_eq!(Reply::split_ok(h.split_id, None), r);
        assert_eq!(r.receive(), None);
        // (A refusal says none, whatever its code.)
        let refused = Reply {
            icmp_code: 20,
            ..Reply::new(Status::Unreachable, h.split_id)
        };
        assert_eq!(refused.receive(), None);
        for s in 0..=9u8 {
            assert_eq!(Status::of(s).byte(), s);
        }
        assert_eq!(Status::of(4), Status::NotLocal);
    }

    #[test]
    fn a_header_of_ipv6_carries_the_addresses_as_they_are() {
        let dev: Ipv6Addr = "fd00:20::31".parse().unwrap();
        let srv: Ipv6Addr = "2001:db8::11".parse().unwrap();
        let h = Header {
            kind: Kind::Split,
            syn_flags: SYN_SACK | SYN_WS | SYN_TS,
            split_id: 0x0102_0304_0506_0708,
            network: network_id(Ipv4Addr::new(241, 1, 2, 3), Ipv4Addr::new(242, 4, 5, 6)),
            vlan: 20,
            ttl: 0,
            device: SocketAddr::new(IpAddr::V6(dev), 40000),
            server: SocketAddr::new(IpAddr::V6(srv), 443),
            device_mac: [2, 0, 0, 0, 0, 1],
            next_mac: [2, 0, 0, 0, 0, 2],
            mss: 1440,
            wscale: 9,
            tos: 0,
            receive: None,
        };
        assert!(h.is_ipv6());
        let b = h.encode();
        assert_eq!(b[26], 6);
        assert_eq!(&b[28..44], &dev.octets());
        assert_eq!(&b[44..60], &srv.octets());
        assert_eq!(&b[60..64], &[0x9c, 0x40, 0x01, 0xbb]);
        assert_eq!(Header::decode(&b), Ok(h));
        // An IPv4-mapped address in a header of IPv6 is refused, and so
        // is family 4 with a plain IPv6 address.
        let mut bad = b;
        bad[44..60].copy_from_slice(&mapped(Ipv4Addr::new(10, 0, 0, 1)));
        assert_eq!(Header::decode(&bad), Err(Status::Version));
        let mut bad = b;
        bad[26] = 4;
        assert_eq!(Header::decode(&bad), Err(Status::Version));
    }

    #[test]
    fn a_split_id_returns_its_count_in_the_reply() {
        let id = split_id(0x6789_abcd, 7);
        assert_eq!(id, 0x6789_abcd_0000_0007);
        let r = Reply::new(Status::Refused, id);
        assert_eq!(r.id_low, 7);
        assert!(!r.ok_for(id));
        assert!(Reply::new(Status::Ok, id).ok_for(id));
        assert!(!Reply::new(Status::Ok, split_id(0x6789_abcd, 8)).ok_for(id));
    }

    #[test]
    fn the_syn_comes_back_from_tcp_info() {
        let mut b = [0u8; 104];
        // SACK, timestamps, window scale; the peer's scale 7 (ours 9 in
        // the high bits); MSS 1448 (1460 less the timestamps).
        b[5] = TCPI_OPT_SACK | TCPI_OPT_TIMESTAMPS | TCPI_OPT_WSCALE;
        b[6] = 0x97;
        b[16..20].copy_from_slice(&1448u32.to_le_bytes());
        assert_eq!(
            syn_of_tcp_info(&b),
            Some(Syn {
                flags: SYN_SACK | SYN_TS | SYN_WS,
                mss: 1460,
                wscale: 7,
            })
        );
        // No options: the MSS as it is, no scale.
        b[5] = 0;
        b[16..20].copy_from_slice(&1460u32.to_le_bytes());
        assert_eq!(
            syn_of_tcp_info(&b),
            Some(Syn {
                flags: 0,
                mss: 1460,
                wscale: 0,
            })
        );
        b[5] = TCPI_OPT_ECN;
        assert_eq!(syn_of_tcp_info(&b).map(|s| s.flags), Some(SYN_ECN));
        assert_eq!(syn_of_tcp_info(&b[..19]), None);
    }

    #[test]
    fn the_end_of_a_connect_becomes_the_status() {
        assert_eq!(connect_status(None), (Status::Timeout, 0, 0));
        assert_eq!(
            connect_status(Some(libc::ETIMEDOUT)),
            (Status::Timeout, 0, 0)
        );
        assert_eq!(
            connect_status(Some(libc::ECONNREFUSED)),
            (Status::Refused, 0, 0)
        );
        assert_eq!(
            connect_status(Some(libc::EHOSTUNREACH)),
            (Status::Unreachable, 3, 1)
        );
        assert_eq!(
            connect_status(Some(libc::ENETUNREACH)),
            (Status::Unreachable, 3, 0)
        );
        assert_eq!(
            connect_status(Some(libc::EACCES)),
            (Status::Unreachable, 3, 13)
        );
        assert_eq!(connect_status(Some(libc::EADDRINUSE)), (Status::Busy, 0, 0));
        assert_eq!(connect_status(Some(libc::EIO)), (Status::Unreachable, 0, 0));
    }

    #[test]
    fn the_lan_sockets_send_at_once_and_the_legs_coalesce_by_default() {
        let default = nodelay(None).unwrap();
        let leg = split_opts(SplitSocket::Leg, default);
        let lan = split_opts(SplitSocket::Lan, default);
        assert!(!leg.nodelay && lan.nodelay);
        // Every socket resets on an error, keeps alive the same way.
        assert!(leg.linger0 && lan.linger0);
        assert_eq!(leg.keepalive, (1800, 60, 15));
        assert_eq!(lan.keepalive, leg.keepalive);
        for (value, msk, lan_nd) in [
            ("msk", true, false),
            ("lan", false, true),
            ("all", true, true),
            ("none", false, false),
        ] {
            let n = nodelay(Some(value)).unwrap();
            assert_eq!(split_opts(SplitSocket::Leg, n).nodelay, msk, "{value}");
            assert_eq!(split_opts(SplitSocket::Lan, n).nodelay, lan_nd, "{value}");
        }
    }

    #[test]
    fn the_rules_send_each_lane_port_to_its_table_source_ports_first() {
        let own = Ipv4Addr::new(241, 1, 2, 3);
        // Only the box's own packets, but under strict reverse path
        // filtering.
        assert!(rules(own, false, 8).iter().all(|r| r.iif_lo));
        assert!(rules(own, true, 8).iter().all(|r| !r.iif_lo));
        // Four subflows at least: a running leg may have them.
        assert_eq!(rules(own, false, 1), rules(own, false, 4));
        for subflows in [4, 8, 16] {
            let n = usize::from(subflows);
            let r = rules(own, false, subflows);
            assert_eq!(r.len(), 2 * n);
            for (i, rule) in r.iter().enumerate() {
                let slot = i % n;
                assert_eq!(rule.table, table(slot as u8));
                if i < n {
                    assert_eq!(rule.pref, 1060 + slot as u32);
                    assert_eq!(rule.from, Some(own));
                    assert_eq!(rule.sport, Some(PORTS[slot]));
                    assert_eq!((rule.to, rule.dport), (None, None));
                } else {
                    assert_eq!(rule.pref, 1076 + slot as u32);
                    assert_eq!(rule.to, Some((Ipv4Addr::new(240, 0, 0, 0), 5)));
                    assert_eq!(rule.dport, Some(PORTS[slot]));
                    assert_eq!((rule.from, rule.sport), (None, None));
                }
            }
        }
    }

    #[test]
    fn a_leg_has_as_many_subflows_as_the_kernel_takes() {
        assert_eq!(most_subflows(Some((7, 2)), None), Ok(16));
        assert_eq!(most_subflows(Some((8, 0)), Some("")), Ok(16));
        for k in [None, Some((6, 12)), Some((7, 1))] {
            assert_eq!(most_subflows(k, None), Ok(8), "{k:?}");
            // The switch never takes it above what the kernel can.
            assert_eq!(most_subflows(k, Some("16")), Ok(8), "{k:?}");
            assert_eq!(most_subflows(k, Some(" 4 ")), Ok(4), "{k:?}");
        }
        for bad in ["0", "17", "all", "-1"] {
            assert!(most_subflows(Some((7, 2)), Some(bad)).is_err(), "{bad}");
        }
        // The kernel's limits: never above 8 where that is its most; those
        // of 1.4.0 for four.
        assert_eq!(limits(1), (6, 3));
        assert_eq!(limits(4), (6, 3));
        assert_eq!(limits(8), (8, 7));
        assert_eq!(limits(16), (30, 15));
        for n in 1..=SUBFLOWS_BEFORE {
            assert!(limits(n).0 <= JOINS_BEFORE && limits(n).1 <= JOINS_BEFORE);
        }
    }

    #[test]
    fn a_subflow_is_told_by_the_end_that_listens() {
        assert_eq!(subflow_of_ports(40000, 51824), Some(0));
        assert_eq!(subflow_of_ports(51804, 40000), Some(4));
        // The port of the opener is any that was free: one of a subflow
        // above those of the leg too.
        assert_eq!(subflow_of_ports(51811, 51825), Some(1));
        assert_eq!(subflow_of_ports(51825, 51811), Some(1));
        assert_eq!(subflow_of_ports(40000, 443), None);
    }

    #[test]
    fn the_ports_as_sets_of_nftables() {
        assert_eq!(ports_from(0), "{ 51824-51827, 51804-51815 }");
        assert_eq!(ports_from(1), "{ 51825-51827, 51804-51815 }");
        assert_eq!(ports_from(3), "{ 51827, 51804-51815 }");
        assert_eq!(ports_from(4), "{ 51804-51815 }");
        assert_eq!(ports_from(8), "{ 51808-51815 }");
        assert_eq!(ports_from(15), "{ 51815 }");
    }

    #[test]
    fn a_lane_that_is_down_is_carried_by_the_next_live_one() {
        let live = |l: &[u8]| l.iter().copied().collect::<BTreeSet<u8>>();
        assert_eq!(lane_for(0, 4, &live(&[])), 0);
        assert_eq!(lane_for(1, 4, &live(&[1, 2, 3])), 1);
        assert_eq!(lane_for(1, 4, &live(&[2, 3])), 2);
        assert_eq!(lane_for(3, 4, &live(&[1, 2])), 1);
        assert_eq!(lane_for(2, 4, &live(&[])), 0);
        // A leg with more subflows than lanes by now goes on over those.
        assert_eq!(lane_for(3, 3, &live(&[1, 2])), 0);
        assert_eq!(lane_for(1, 1, &live(&[])), 0);
    }

    #[test]
    fn the_subflows_share_the_active_lanes_evenly() {
        let live: BTreeSet<u8> = (1..16).collect();
        let on = |subflows: u8, active: u8, live: &BTreeSet<u8>| -> Vec<u8> {
            (0..subflows)
                .map(|slot| lane_for(slot, active, live))
                .collect()
        };
        assert_eq!(on(4, 4, &live), [0, 1, 2, 3]);
        assert_eq!(on(4, 2, &live), [0, 1, 0, 1]);
        assert_eq!(on(8, 4, &live), [0, 1, 2, 3, 0, 1, 2, 3]);
        assert_eq!(on(8, 2, &live), [0, 1, 0, 1, 0, 1, 0, 1]);
        assert_eq!(on(4, 1, &live), [0, 0, 0, 0]);
        // More lanes than subflows: the first ones. None: lane 0.
        assert_eq!(on(4, 9, &live), [0, 1, 2, 3]);
        assert_eq!(on(4, 0, &live), [0, 0, 0, 0]);
        // An active lane that is down: the next active one, never one that
        // is not (lane 2 is live, and not active).
        assert_eq!(on(4, 2, &[2, 3].into()), [0, 0, 0, 0]);
        assert_eq!(on(8, 4, &[1, 3, 5].into()), [0, 1, 3, 3, 0, 1, 3, 3]);
        // Each active lane gets as many subflows as another, or one more.
        for lanes in 1..=16 {
            for active in 1..=lanes {
                let on = on(lanes, active, &live);
                let of = |l: u8| on.iter().filter(|x| **x == l).count();
                let (least, most) = (0..active)
                    .map(of)
                    .fold((usize::MAX, 0), |(a, b), n| (a.min(n), b.max(n)));
                assert!(most - least <= 1, "{lanes} {active}: {on:?}");
                assert!(on.iter().all(|l| *l < active));
            }
        }
    }

    #[test]
    fn the_routes_lead_each_lane_out_of_its_device_and_nowhere_else() {
        let own = Ipv4Addr::new(241, 1, 2, 3);
        let a = Ipv4Addr::new(242, 0, 0, 1);
        let b = Ipv4Addr::new(243, 0, 0, 2);
        let peers = [
            LegPeer {
                inner: a,
                active: 3,
                live: [1, 2].into(),
                mtu: 1420,
                mtus: [1440, 1440, 1420, 1440],
            },
            LegPeer {
                inner: b,
                active: 4,
                live: [1, 3].into(),
                mtu: 1408,
                mtus: [1408; 4],
            },
        ];
        let dev = |l: u8| {
            if l == 0 {
                "wlgx".to_string()
            } else {
                format!("wlgx{l}")
            }
        };
        let got = routes(own, dev, &peers, 5);
        let route = |lane: u8, to: Ipv4Addr, on: &str, mtu: u16| RelayRoute {
            table: table(lane),
            dst: (to, 32),
            target: RouteTarget::Dev {
                dev: on.into(),
                src: own,
                mtu,
            },
        };
        let nowhere = |n: u8| {
            (0..n).map(|l| RelayRoute {
                table: table(l),
                dst: INNER_NET,
                target: RouteTarget::Unreachable,
            })
        };
        let mut want: BTreeSet<RelayRoute> = nowhere(5).collect();
        want.extend([
            route(0, a, "wlgx", 1440),
            route(1, a, "wlgx1", 1440),
            // (That subflow keeps the room for its option: its data gets no
            // answer, say.)
            route(2, a, "wlgx2", 1420),
            // More subflows than lanes: over those there are; the subflow
            // above the first four keeps its MPTCP option.
            route(3, a, "wlgx", 1440),
            route(4, a, "wlgx1", 1420),
            route(4, b, "wlgx", 1408),
            route(0, b, "wlgx", 1408),
            route(1, b, "wlgx1", 1408),
            // Lane 2 of b is down: lane 3 carries it.
            route(2, b, "wlgx3", 1408),
            route(3, b, "wlgx3", 1408),
        ]);
        assert_eq!(got, want);
        // No peer: nowhere, in the tables of four subflows at least.
        assert_eq!(routes(own, dev, &[], 0), nowhere(4).collect());
    }

    #[test]
    fn the_mtu_of_a_leg_fills_its_path_and_never_fragments_its_lane() {
        // Not measured yet: as before (a path of 1480 over IPv4, 1488 over
        // IPv6).
        assert_eq!(leg_mtu(None, false), 1420);
        assert_eq!(leg_mtu(None, true), 1408);
        // A path of 1500 over IPv4: 1440 + 32 + 8 + 20 = 1500, no padding
        // (1420 left 20 bytes of the path unused).
        assert_eq!(leg_mtu(Some(1500), false), 1440);
        // PPPoE: 1424 → 1432, 1492 on the wire (padded to its route's MTU).
        assert_eq!(leg_mtu(Some(1492), false), 1432);
        // DS-Lite (1460): 1392 → 1400.
        assert_eq!(leg_mtu(Some(1460), false), 1400);
        // An underlay of IPv6: 1408 → 1420 + 80 = 1500.
        assert_eq!(leg_mtu(Some(1500), true), 1420);
        assert_eq!(leg_mtu(Some(1400), false), 1340);
        // Every frame fits (the probes go no higher): the device's MTU.
        assert_eq!(leg_mtu(Some(1614), false), mtu::WIREGUARD_MTU);
        assert_eq!(leg_mtu(Some(1634), true), mtu::WIREGUARD_MTU);
        assert_eq!(leg_mtu(Some(9000), false), mtu::WIREGUARD_MTU);
        assert_eq!(leg_mtu(Some(100), false), MTU_MIN);
        // WireGuard's padding: to a multiple of 16, at most the route's MTU.
        let padded = |len: u16, route: u16| len.next_multiple_of(16).min(route);
        for pmtu in 700..=1700u16 {
            for v6 in [false, true] {
                let m = leg_mtu(Some(pmtu), v6);
                let headers = if v6 { 80 } else { 60 };
                // Every segment up to the route's MTU, padded, fits.
                for len in m - 40..=m {
                    assert!(padded(len, m) + headers <= pmtu, "{pmtu} {v6}: {m} {len}");
                }
                assert!(m <= mtu::WIREGUARD_MTU, "{pmtu} {v6}: {m}");
                // Fills the path: a byte more would not fit (or exceed the
                // device).
                assert!(
                    m + 1 + headers > pmtu || m == mtu::WIREGUARD_MTU,
                    "{pmtu} {v6}: {m}"
                );
                // The room the tunnel's own traffic gets (its MSS clamp and
                // split, rounded down to 16 for a route of the device's
                // MTU): up to 15 bytes less.
                let family = if v6 { mtu::Family::V6 } else { mtu::Family::V4 };
                let encap = mtu::Encap {
                    family,
                    wireguard: true,
                };
                if let Some(limit) = encap.inner_limit(pmtu) {
                    let vxlan = limit + mtu::Family::V4.encap();
                    assert!(vxlan <= m && m - vxlan < 16, "{pmtu} {v6}: {m} {vxlan}");
                }
            }
        }
    }

    /// The MTU of routes whose packets lose the option: what is left of a
    /// full one, padded, fits the path as a whole one of the MTU before.
    #[test]
    fn the_mtu_of_the_legs_without_the_option_fills_the_path_and_no_more() {
        assert_eq!(leg_mtu_short(1440), 1468);
        assert_eq!(leg_mtu_short(1420), 1436);
        assert_eq!(leg_mtu_short(1432), 1452);
        assert_eq!(leg_mtu_short(mtu::WIREGUARD_MTU), mtu::WIREGUARD_MTU);
        for mtu in MTU_MIN..=mtu::WIREGUARD_MTU {
            let short = leg_mtu_short(mtu);
            assert!(short >= mtu && short <= mtu::WIREGUARD_MTU, "{mtu}");
            let left = short - crate::sys::headers::ROOM;
            assert!(left.next_multiple_of(16).min(short) <= mtu, "{mtu}");
        }
    }

    #[test]
    fn the_guards_drop_the_leg_outside_wireguard_and_reset_the_servers_joins() {
        let own = Ipv4Addr::new(241, 1, 2, 3);
        let all = "{ 51824-51827, 51804-51815 }";
        let of = |clients: &BTreeSet<Ipv4Addr>| Guards {
            clients_of: clients.clone(),
            ..Guards::default()
        };
        let s = nft_script(own, &Guards::default(), true, false);
        // Its chains are the reconcile's, which leads the TCP to them.
        assert!(!s.contains("add chain") && !s.contains("delete chain"));
        assert!(s.starts_with("flush chain ip wanderlan wl-relay-pre\n"));
        assert!(s.contains("add rule ip wanderlan wl-relay-pre ip daddr 241.1.2.3 tcp dport { 51824-51827, 51804-51815 } iifname != \"wlg*\" drop comment \"wl relay in\""));
        assert!(s.contains("add rule ip wanderlan wl-relay-pre ip saddr 248.0.0.0/5 iifname \"wlg*\" drop comment \"wl relay in\""));
        let out: Vec<&str> = s
            .lines()
            .filter(|l| l.starts_with("add rule ip wanderlan wl-relay-out"))
            .collect();
        assert_eq!(out.len(), 4);
        assert!(s.contains(&format!("add rule ip wanderlan wl-relay-out ip saddr 241.1.2.3 tcp sport {all} oifname != \"wlg*\" drop")));
        assert!(s.contains(&format!("add rule ip wanderlan wl-relay-out ip saddr 241.1.2.3 tcp dport {all} oifname != \"wlg*\" drop")));
        assert!(s.contains("add rule ip wanderlan wl-relay-out ip daddr 240.0.0.0/5 tcp flags & (syn | ack) == syn oifname != \"lo\" oifname != \"wlg*\" reject with tcp reset comment \"wl relay out\""));
        assert!(s.contains("add rule ip wanderlan wl-relay-out ip daddr 240.0.0.0/5 ip saddr != 240.0.0.0/5 tcp flags & (syn | ack) == syn oifname != \"lo\" reject with tcp reset comment \"wl relay out\""));
        assert!(s.contains("flush chain ip wanderlan wl-relay-in\n"));
        assert!(!s.contains("relay join") && !s.contains("wl-relay-in ip"));
        // Never the reconcile's own chains, nor its table.
        assert!(!s.contains(" pre ") && !s.contains(" out "));
        assert!(!s.contains("add table"));
        assert!(in_inner_net(own) && in_inner_net(Ipv4Addr::new(247, 255, 0, 1)));
        assert!(
            !in_inner_net(Ipv4Addr::new(248, 0, 0, 1)) && !in_inner_net(Ipv4Addr::new(10, 0, 0, 1))
        );
        let servers: BTreeSet<Ipv4Addr> =
            [Ipv4Addr::new(242, 0, 0, 1), Ipv4Addr::new(243, 0, 0, 2)].into();
        let s = nft_script(own, &of(&servers), true, false);
        assert!(s.contains("add rule ip wanderlan wl-relay-in ip daddr 241.1.2.3 ip saddr { 242.0.0.1, 243.0.0.2 } tcp dport { 51825-51827, 51804-51815 } tcp flags & (syn | ack) == syn reject with tcp reset comment \"wl relay join\""));
        let s = nft_script(own, &of(&servers), false, false);
        assert!(s.contains("== syn drop comment"));
        assert!(!s.contains("timestamp"));
        // Taking the timestamps out: SYNs to the leg's ports only, after
        // the guard (what is left came through WireGuard).
        let s = nft_script(own, &of(&servers), true, true);
        let pre: Vec<&str> = s
            .lines()
            .filter(|l| l.starts_with("add rule ip wanderlan wl-relay-pre"))
            .collect();
        assert_eq!(pre.len(), 3);
        assert!(
            pre[..2]
                .iter()
                .all(|r| r.ends_with("drop comment \"wl relay in\""))
        );
        assert_eq!(
            pre[2],
            "add rule ip wanderlan wl-relay-pre ip daddr 241.1.2.3 tcp dport { 51824-51827, 51804-51815 } tcp flags & (syn | ack) == syn reset tcp option timestamp comment \"wl relay ts\""
        );
        let present: BTreeSet<String> =
            ["wl-relay-pre".to_string(), "wl-relay-in".to_string()].into();
        assert_eq!(
            nft_delete_script(&present),
            "flush chain ip wanderlan wl-relay-pre\nflush chain ip wanderlan wl-relay-in\n"
        );
        // Those of older versions were base chains: they go.
        let older: BTreeSet<String> = NFT_CHAINS_OLD.map(str::to_string).into();
        assert_eq!(
            nft_delete_script(&older),
            "delete chain ip wanderlan relay-pre\ndelete chain ip wanderlan relay-out\ndelete chain ip wanderlan relay-in\n"
        );
    }

    /// Joins beyond the subflows of a leg are refused, and where a leg may
    /// have more than four, a peer hears only of the endpoints it may join.
    #[test]
    fn the_guards_keep_each_peer_to_the_subflows_of_its_leg() {
        let own = Ipv4Addr::new(241, 1, 2, 3);
        let [old, server, full, two] = [1, 2, 3, 4].map(|h| Ipv4Addr::new(242, 0, 0, h));
        let mut guards = Guards {
            clients_of: [server].into(),
            peers: [(old, 4), (server, 8), (full, 16), (two, 2)].into(),
            announce: false,
        };
        let out = |g: &Guards| -> Vec<String> {
            nft_script(own, g, true, false)
                .lines()
                .filter(|l| l.contains(" wl-relay-out "))
                .filter(|l| l.contains(" beyond\"") || l.contains(" announce\""))
                .map(|l| {
                    l.trim_start_matches("add rule ip wanderlan wl-relay-out ")
                        .to_string()
                })
                .collect()
        };
        let beyond = [
            "ip daddr { 242.0.0.4 } tcp dport { 51826-51827, 51804-51815 } tcp flags & (syn | ack) == syn reject with tcp reset comment \"wl relay beyond\"",
            "ip daddr { 242.0.0.1 } tcp dport { 51804-51815 } tcp flags & (syn | ack) == syn reject with tcp reset comment \"wl relay beyond\"",
            "ip daddr { 242.0.0.2 } tcp dport { 51808-51815 } tcp flags & (syn | ack) == syn reject with tcp reset comment \"wl relay beyond\"",
        ];
        assert_eq!(out(&guards), beyond);
        guards.announce = true;
        let told = out(&guards);
        assert_eq!(told[..3], beyond);
        assert_eq!(
            told[3..],
            [
                // The box resets the joins of the peer whose lane client it
                // is: it tells it nothing.
                "ip daddr { 242.0.0.2 } meta length < 120 tcp option @30,16,8 0x30 drop comment \"wl relay announce\"",
                // (One rule per range, no set of them: see the script.)
                "ip daddr { 242.0.0.4 } meta length < 120 tcp option @30,16,8 0x30 tcp option @30,64,16 51826-51827 drop comment \"wl relay announce\"",
                "ip daddr { 242.0.0.4 } meta length < 120 tcp option @30,16,8 0x30 tcp option @30,64,16 51804-51815 drop comment \"wl relay announce\"",
                "ip daddr { 242.0.0.1 } meta length < 120 tcp option @30,16,8 0x30 tcp option @30,64,16 51804-51815 drop comment \"wl relay announce\"",
            ]
        );
        let check = nft_announce_check();
        assert!(check.contains(ANNOUNCEMENT) && !check.contains("ip wanderlan "));
        assert!(check.contains("@30,64,16 51804-51815 drop"), "{check}");
    }
}
