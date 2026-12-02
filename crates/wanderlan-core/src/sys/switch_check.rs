//! The BPF programs of the switch check (the daemon's `shared_switch`): is a
//! trunk with a VLAN mapping in one switch network with a peer, and do the
//! DHCP replies of the mapped VLAN get lost there? Two small programs on the
//! ingress of an interface, at [`SWITCH_PRIO`] right before the program of
//! wanderlan ([`super::hook`]; the counter of a speed test, [`super::speed`],
//! has a place there too): they see every frame that comes in before it
//! (also those it drops), note what they look for in a map, and let every
//! frame go on (`TC_ACT_UNSPEC`). Nothing is queued anywhere, as it was
//! with a tap (AF_PACKET), which the daemon still uses where they cannot be
//! put in place (no BPF).
//!
//! * The marker ([`Marker`]; `tc filter show dev <trunk> ingress`: `wl
//!   marker <VLAN>`, handle [`MARKER_HANDLE`]) is there only while a check
//!   waits for its marker frame (2 s at most). It looks for that frame as
//!   the tap did: tagged with the source VLAN (the receive path moved the
//!   tag into the metadata), its ethertype (both in the metadata), then, in
//!   what one `bpf_skb_load_bytes` read, its destination, the magic, the
//!   version and the nonce of the check; and notes it in a map of its own
//!   (an array with a value per CPU).
//! * The DHCP watch ([`Watch`]; `wl watch <VLANs>`, handle
//!   [`WATCH_HANDLE`]) is there while a trunk is shared: on the trunk (the
//!   requests and replies in its VLAN of the mapping) and on the tunnels
//!   that carry the source VLAN (`wl watch <VLAN> replies`). The metadata
//!   decide first (the VLAN, IPv4, at least the fixed part of a BOOTP
//!   message: the 236 bytes before its options, RFC 2131; a whole one has
//!   300, RFC 951); only such a frame is read,
//!   with one `bpf_skb_load_bytes` (the IPv4 header, UDP, BOOTP up to the
//!   address of the client; behind IPv4 options a second one). A BOOTP
//!   request or reply (UDP to port 67 or 68, no later fragment; as the tap
//!   and the daemon took them) counts into a map by interface, VLAN and
//!   client (`chaddr`): the requests, the replies and when the last of each
//!   came ([`DhcpSeen`]). The daemon reads it every second.
//!
//! Where the programs of wanderlan hang on TCX links ([`super::tcx::on`]),
//! these do too, before the link of the program of the interface (still
//! first): TCX links of the daemon, not pinned, no qdisc; they go when the
//! check or the watch ends, or with the daemon (nothing is left to
//! remove). The rest of this doc is about their filters elsewhere.
//!
//! A filter this process holds counts as one of someone else
//! ([`super::tc::IfTc::foreign`], [`super::tc::IfTc::held_switch`]): the
//! reconcile leaves it alone, and it keeps the qdisc; only the teardown
//! removes it, with everything else. One this process does not hold (a
//! daemon stopped while it checked or watched left it) is removed by the
//! next reconcile and by `wanderland --cleanup`
//! ([`super::tc::IfTc::old_switch`]). A filter of someone else in their
//! place is never replaced (the daemon uses a tap then). An interface
//! without a clsact qdisc gets one; the qdisc goes with the filter where
//! nothing else is on it by then (also one that was there before: the
//! reconcile kept it for this filter alone after the last program of
//! wanderlan there went). The rules of the programs of wanderlan hold (see
//! [`super::hookgen`]).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::os::fd::{AsFd as _, AsRawFd as _, OwnedFd};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use super::bpf::*;
use super::hook::HOOK_PRIO;
use super::netlink::Netlink;
use super::netlink_tc::errno;
use super::speed::index_of;
use super::tc::{Direction, TcOps as _};

/// tc priority of the filters: right before the program of wanderlan.
pub const SWITCH_PRIO: u16 = HOOK_PRIO - 1;
/// tc handle of the marker (on a trunk).
pub const MARKER_HANDLE: u32 = 2;
/// tc handle of the DHCP watch (on a trunk and its tunnels).
pub const WATCH_HANDLE: u32 = 3;
// Not in the place of the counter of a speed test (on a tunnel).
const _: () = assert!(
    SWITCH_PRIO == super::speed::SPEED_PRIO
        && MARKER_HANDLE != super::speed::SPEED_HANDLE
        && WATCH_HANDLE != super::speed::SPEED_HANDLE
        && MARKER_HANDLE != WATCH_HANDLE
);

/// Name of the program and map of the marker.
const MARKER_PROGRAM: &str = "wl_marker";
/// Name of the program and map of the DHCP watch.
const WATCH_PROGRAM: &str = "wl_watch";
/// The entries of the map of the DHCP watch (clients per interface and
/// VLAN; the oldest go first).
const WATCH_MAP_SIZE: u32 = 1024;
/// `EEXIST`: the qdisc is there already.
const EEXIST: i32 = 17;
/// `ENOENT`, `ENODEV`, `EINVAL`: a filter or qdisc that is not there (any
/// more), also with its interface.
const ENOENT: i32 = 2;
const ENODEV: i32 = 19;
const EINVAL: i32 = 22;

/// A filter of the switch check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SwitchFilter {
    /// The marker of a check ([`Marker`]).
    Marker,
    /// The DHCP watch of a shared trunk ([`Watch`]).
    Watch,
}

impl SwitchFilter {
    /// Its tc handle (at [`SWITCH_PRIO`] on the ingress).
    pub fn handle(self) -> u32 {
        match self {
            Self::Marker => MARKER_HANDLE,
            Self::Watch => WATCH_HANDLE,
        }
    }

    /// The start of the names of its filters.
    fn prefix(self) -> &'static str {
        match self {
            Self::Marker => "wl marker",
            Self::Watch => "wl watch",
        }
    }

    /// The filter of the switch check at `handle` named `name`, if it is
    /// one.
    pub fn of(handle: u32, name: &str) -> Option<Self> {
        [Self::Marker, Self::Watch].into_iter().find(|f| {
            f.handle() == handle
                && name
                    .trim_end_matches('\0')
                    .strip_prefix(f.prefix())
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with(' '))
        })
    }
}

impl fmt::Display for SwitchFilter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Marker => write!(f, "the marker of the switch check"),
            Self::Watch => write!(f, "the DHCP watch of the switch check"),
        }
    }
}

/// The programs of this process in place: their ids.
static LIVE: Mutex<BTreeSet<u32>> = Mutex::new(BTreeSet::new());

fn live() -> MutexGuard<'static, BTreeSet<u32>> {
    LIVE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// True if the program `id` is one of this process (a check runs, or a
/// shared trunk is watched).
pub(super) fn is_live(id: u32) -> bool {
    live().contains(&id)
}

/// A program of this process; it is no longer one when dropped.
#[derive(Debug)]
struct Held(u32);

impl Held {
    fn new(id: u32) -> Self {
        live().insert(id);
        Self(id)
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        live().remove(&self.0);
    }
}

// --- The programs -----------------------------------------------------------

const ETH: i32 = 14;
/// Where the marker program puts the frame on the stack (at most 32
/// bytes), then the key and the value of its map.
const M_HEAD: i16 = -32;
const M_KEY: i16 = -40;
const M_VAL: i16 = -48;
/// The most of a marker the program compares.
pub const MARKER_HEAD_MAX: usize = 32;

/// A 16-bit value as `__sk_buff` and the frame hold it.
fn be16(v: u16) -> i32 {
    i32::from(v.to_be())
}

/// Jumps to `fail` unless the bytes on the stack at `at` are `bytes`: four,
/// two or one at a time, as their place on the stack is aligned (the
/// verifier takes no other access to the stack). r2 is used.
fn expect(a: &mut Asm, at: i16, bytes: &[u8], fail: Label) {
    let mut k = 0;
    while k < bytes.len() {
        let off = at + i16::try_from(k).unwrap_or(i16::MAX);
        let rest = bytes.len() - k;
        if off.rem_euclid(4) == 0 && rest >= 4 {
            let v = [bytes[k], bytes[k + 1], bytes[k + 2], bytes[k + 3]];
            a.ldx(Size::W, R2, R10, off);
            a.jmp32i(JNE, R2, u32::from_ne_bytes(v), fail);
            k += 4;
        } else if off.rem_euclid(2) == 0 && rest >= 2 {
            a.ldx(Size::H, R2, R10, off);
            let v = u16::from_ne_bytes([bytes[k], bytes[k + 1]]);
            a.jmpi(JNE, R2, i32::from(v), fail);
            k += 2;
        } else {
            a.ldx(Size::B, R2, R10, off);
            a.jmpi(JNE, R2, i32::from(bytes[k]), fail);
            k += 1;
        }
    }
}

/// The program that looks for the marker `head` in VLAN `vid` (the map a
/// placeholder, [`MAP_SEEN`]): `head` is the frame as it comes in without
/// its tag, from the destination to the end of the nonce (14 to
/// [`MARKER_HEAD_MAX`] bytes); its source address (bytes 6 to 12) is not
/// compared, its ethertype also in the metadata.
pub(super) fn marker_program(vid: u16, head: &[u8]) -> Vec<Insn> {
    let mut a = Asm::default();
    let pass = a.label();
    a.mov(R6, R1);
    if (14..=MARKER_HEAD_MAX).contains(&head.len()) {
        // Tagged with the VLAN (the receive path moved the tag into the
        // metadata), the ethertype.
        a.ldx(Size::W, R2, R6, SKB_VLAN_PRESENT);
        a.jmpi(JEQ, R2, 0, pass);
        a.ldx(Size::W, R2, R6, SKB_VLAN_TCI);
        a.alui(AND, R2, 0x0fff);
        a.jmpi(JNE, R2, i32::from(vid & 0x0fff), pass);
        a.ldx(Size::W, R2, R6, SKB_PROTOCOL);
        a.jmpi(
            JNE,
            R2,
            be16(u16::from_be_bytes([head[12], head[13]])),
            pass,
        );
        // The frame up to the end of the head onto the stack (a shorter
        // one is none).
        a.mov(R1, R6);
        a.movi(R2, 0);
        a.mov(R3, R10);
        a.alui(ADD, R3, i32::from(M_HEAD));
        a.movi(R4, i32::try_from(head.len()).unwrap_or(0));
        a.call(SKB_LOAD_BYTES);
        a.jmpi(JNE, R0, 0, pass);
        // Every byte of it but the source address.
        expect(&mut a, M_HEAD, &head[..6], pass);
        expect(&mut a, M_HEAD + 12, &head[12..], pass);
        // Seen: 1 in the value of this CPU (key 0), written through the
        // helper (nothing is stored but onto the stack).
        a.sti(Size::DW, R10, M_KEY, 0);
        a.sti(Size::DW, R10, M_VAL, 1);
        a.ld_map_fd(R1, MAP_SEEN);
        a.mov(R2, R10);
        a.alui(ADD, R2, i32::from(M_KEY));
        a.mov(R3, R10);
        a.alui(ADD, R3, i32::from(M_VAL));
        a.movi(R4, 0);
        a.call(MAP_UPDATE_ELEM);
    }
    // Every frame on to the program of wanderlan.
    a.bind(pass);
    a.movi(R0, TC_ACT_UNSPEC);
    a.exit();
    a.finish()
}

/// What the DHCP watch looks for on one interface.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WatchSpec {
    /// The VLANs, as the frames come in (`None`: untagged).
    pub vlans: BTreeSet<Option<u16>>,
    /// The requests count too (on a trunk: those of the clients of the
    /// site), else only the replies (a tunnel).
    pub requests: bool,
}

impl WatchSpec {
    /// The name of its filter: `wl watch 130`, `wl watch untagged,30
    /// replies`.
    fn name(&self) -> String {
        let vlans: Vec<String> = self
            .vlans
            .iter()
            .map(|v| v.map_or_else(|| "untagged".to_string(), |v| v.to_string()))
            .collect();
        let replies = if self.requests { "" } else { " replies" };
        format!(
            "{} {}{replies}",
            SwitchFilter::Watch.prefix(),
            vlans.join(",")
        )
    }
}

/// What the watch reads, from the IPv4 header on: the header without
/// options, UDP, BOOTP up to the end of the address of the client.
const W_READ: i32 = 62;
/// Where it puts that on the stack (every field it reads aligned), the
/// key of its map (12 bytes), the value (32).
const W_HDR: i16 = -64;
const W_KEY: i16 = -80;
const W_VAL: i16 = -112;
/// Offsets in what it read.
const IP_FRAG: i16 = 6;
const IP_PROTOCOL: i16 = 9;
const IP_LEN: i16 = 20;
const UDP_DPORT: i16 = 22;
const BOOTP_OP: i16 = 28;
const BOOTP_CHADDR: i16 = 56;
/// The shortest frame that holds the fixed part of a BOOTP message (its
/// 236 bytes before the options, RFC 2131) behind IPv4 and UDP (as it comes
/// in: the tag in the metadata).
const BOOTP_MIN_FRAME: i32 = 14 + 20 + 8 + 236;
/// The sizes of a key of the map of the watch and of its values.
const WATCH_KEY_SIZE: u32 = 12;
const WATCH_VALUE_SIZE: u32 = 32;

/// The program of the DHCP watch for `spec` (the map a placeholder,
/// [`MAP_DHCP`]): one entry per client (`chaddr`), VLAN and interface
/// (`__sk_buff.ifindex`; the key: the address of the client in the low 48
/// bits of a u64 of the host as in the frame, the VLAN above, 0 untagged,
/// then the interface), its value four u64: requests, replies, the times
/// of the last of each (`bpf_ktime_get_ns`).
pub(super) fn watch_program(spec: &WatchSpec) -> Vec<Insn> {
    let mut a = Asm::default();
    let pass = a.label();
    a.mov(R6, R1);
    if !spec.vlans.is_empty() {
        watch_block(&mut a, spec, pass);
    }
    // Every frame on to the program of wanderlan.
    a.bind(pass);
    a.movi(R0, TC_ACT_UNSPEC);
    a.exit();
    a.finish()
}

/// The watch, r6 the skb; every frame ends at `pass`.
fn watch_block(a: &mut Asm, spec: &WatchSpec, pass: Label) {
    // The VLAN from the metadata (the receive path moved a tag there): r8
    // its number, 0 untagged.
    let untagged = spec.vlans.contains(&None);
    let tagged: Vec<u16> = spec.vlans.iter().flatten().copied().collect();
    let vlan = a.label();
    a.ldx(Size::W, R2, R6, SKB_VLAN_PRESENT);
    if tagged.is_empty() {
        a.jmpi(JNE, R2, 0, pass);
        a.movi(R8, 0);
    } else {
        if untagged {
            let tag = a.label();
            a.jmpi(JNE, R2, 0, tag);
            a.movi(R8, 0);
            a.ja(vlan);
            a.bind(tag);
        } else {
            a.jmpi(JEQ, R2, 0, pass);
        }
        a.ldx(Size::W, R8, R6, SKB_VLAN_TCI);
        a.alui(AND, R8, 0x0fff);
        for vid in tagged {
            a.jmpi(JEQ, R8, i32::from(vid & 0x0fff), vlan);
        }
        a.ja(pass);
    }
    a.bind(vlan);
    // IPv4, long enough for BOOTP.
    a.ldx(Size::W, R2, R6, SKB_PROTOCOL);
    a.jmpi(JNE, R2, be16(0x0800), pass);
    a.ldx(Size::W, R2, R6, SKB_LEN);
    a.jmpi(JLT, R2, BOOTP_MIN_FRAME, pass);
    // The headers and BOOTP onto the stack.
    a.mov(R1, R6);
    a.movi(R2, ETH);
    a.mov(R3, R10);
    a.alui(ADD, R3, i32::from(W_HDR));
    a.movi(R4, W_READ);
    a.call(SKB_LOAD_BYTES);
    a.jmpi(JNE, R0, 0, pass);
    // No later fragment (an offset in the low 13 bits of flags and
    // offset), UDP.
    a.ldx(Size::H, R2, R10, W_HDR + IP_FRAG);
    a.alui(AND, R2, be16(0x1fff));
    a.jmpi(JNE, R2, 0, pass);
    a.ldx(Size::B, R2, R10, W_HDR + IP_PROTOCOL);
    a.jmpi(JNE, R2, 17, pass);
    // Behind IPv4 options UDP and BOOTP come later: read again, to the
    // same place on the stack.
    let udp = a.label();
    a.ldx(Size::B, R2, R10, W_HDR);
    a.alui(AND, R2, 0x0f);
    a.jmpi(JEQ, R2, 5, udp);
    a.jmpi(JLT, R2, 5, pass);
    a.alui(LSH, R2, 2);
    a.alui(ADD, R2, ETH);
    a.mov(R1, R6);
    a.mov(R3, R10);
    a.alui(ADD, R3, i32::from(W_HDR + IP_LEN));
    a.movi(R4, W_READ - i32::from(IP_LEN));
    a.call(SKB_LOAD_BYTES);
    a.jmpi(JNE, R0, 0, pass);
    a.bind(udp);
    // To port 67 or 68.
    let port = a.label();
    a.ldx(Size::H, R2, R10, W_HDR + UDP_DPORT);
    a.jmpi(JEQ, R2, be16(67), port);
    a.jmpi(JNE, R2, be16(68), pass);
    a.bind(port);
    // A request (where they count) or a reply: r9.
    let op = a.label();
    a.ldx(Size::B, R9, R10, W_HDR + BOOTP_OP);
    if spec.requests {
        a.jmpi(JEQ, R9, 1, op);
    }
    a.jmpi(JNE, R9, 2, pass);
    a.bind(op);
    // The key: the client and the VLAN, the interface.
    a.ldx(Size::W, R2, R10, W_HDR + BOOTP_CHADDR);
    a.ldx(Size::H, R3, R10, W_HDR + BOOTP_CHADDR + 4);
    a.alui(LSH, R3, 32);
    a.alu(OR, R2, R3);
    a.mov(R3, R8);
    a.alui(LSH, R3, 48);
    a.alu(OR, R2, R3);
    a.stx(Size::DW, R10, W_KEY, R2);
    a.ldx(Size::W, R2, R6, SKB_IFINDEX);
    a.stx(Size::W, R10, W_KEY + 8, R2);
    // Now (r7), and what the client had so far (r2 to r5; nothing: 0).
    a.call(KTIME_GET_NS);
    a.mov(R7, R0);
    let new = a.label();
    let count = a.label();
    a.ld_map_fd(R1, MAP_DHCP);
    a.mov(R2, R10);
    a.alui(ADD, R2, i32::from(W_KEY));
    a.call(MAP_LOOKUP_ELEM);
    a.jmpi(JEQ, R0, 0, new);
    a.ldx(Size::DW, R2, R0, 0);
    a.ldx(Size::DW, R3, R0, 8);
    a.ldx(Size::DW, R4, R0, 16);
    a.ldx(Size::DW, R5, R0, 24);
    a.ja(count);
    a.bind(new);
    for r in [R2, R3, R4, R5] {
        a.movi(r, 0);
    }
    a.bind(count);
    // One more, and its time; written back through the helper (nothing is
    // stored but onto the stack).
    let write = a.label();
    if spec.requests {
        let reply = a.label();
        a.jmpi(JNE, R9, 1, reply);
        a.alui(ADD, R2, 1);
        a.mov(R4, R7);
        a.ja(write);
        a.bind(reply);
    }
    a.alui(ADD, R3, 1);
    a.mov(R5, R7);
    a.bind(write);
    for (k, r) in [R2, R3, R4, R5].into_iter().enumerate() {
        a.stx(Size::DW, R10, W_VAL + 8 * i16::try_from(k).unwrap_or(0), r);
    }
    a.ld_map_fd(R1, MAP_DHCP);
    a.mov(R2, R10);
    a.alui(ADD, R2, i32::from(W_KEY));
    a.mov(R3, R10);
    a.alui(ADD, R3, i32::from(W_VAL));
    a.movi(R4, 0);
    a.call(MAP_UPDATE_ELEM);
}

// --- In place ---------------------------------------------------------------

/// A filter of the switch check this process put on an interface.
#[derive(Debug)]
struct Attached {
    index: u32,
    filter: SwitchFilter,
    /// The name of the filter.
    name: String,
    /// The program (the filter holds a reference of its own).
    _prog: OwnedFd,
    /// The clsact qdisc was added for it.
    added_clsact: bool,
    /// Its TCX link, instead of a filter ([`super::tcx`]).
    link: Option<OwnedFd>,
    /// While it is in place.
    _held: Held,
}

/// Loads `insns` (the maps put in) as `program` and puts the filter
/// `filter` named `name` on the ingress of interface `index`: not over a
/// filter of someone else, over one of the switch check (also one a daemon
/// before left). Adds a clsact qdisc where there is none.
async fn attach(
    net: &Netlink,
    index: u32,
    filter: SwitchFilter,
    insns: &[Insn],
    (program, name): (&str, String),
) -> Result<Attached, String> {
    let prog = load(insns, program)?;
    let held = Held::new(prog_id(prog.as_fd())?);
    if super::tcx::on() {
        let link = super::tcx::attach_before_main(index, Direction::Ingress, prog.as_fd())
            .map_err(|e| format!("attach a TCX link: {e}"))?;
        return Ok(Attached {
            index,
            filter,
            name,
            _prog: prog,
            added_clsact: false,
            link: Some(link),
            _held: held,
        });
    }
    let fd = u32::try_from(prog.as_raw_fd()).map_err(|e| e.to_string())?;
    let added_clsact = match net.add_clsact(index).await {
        Ok(()) => true,
        Err(e) if errno(&e) == Some(EEXIST) => false,
        Err(e) => return Err(e.to_string()),
    };
    let place = (SWITCH_PRIO, filter.handle());
    let result = async {
        let there = net
            .filters(index, Direction::Ingress)
            .await
            .map_err(|e| e.to_string())?;
        if there.iter().any(|(at, n)| {
            *at == place && n.as_deref().and_then(|n| SwitchFilter::of(place.1, n)) != Some(filter)
        }) {
            return Err(format!(
                "another filter is in its place (tc priority {SWITCH_PRIO:#x}, handle {})",
                place.1
            ));
        }
        net.set_bpf(
            &format!("put {filter} in place"),
            index,
            Direction::Ingress,
            place,
            fd,
            name.clone(),
        )
        .await
        .map_err(|e| e.to_string())
    }
    .await;
    let attached = Attached {
        index,
        filter,
        name,
        _prog: prog,
        added_clsact,
        link: None,
        _held: held,
    };
    match result {
        Ok(()) => Ok(attached),
        Err(e) => {
            if added_clsact {
                remove_qdisc(net, index).await;
            }
            Err(e)
        }
    }
}

impl Attached {
    /// The filter goes (one that is gone already, also with its interface,
    /// is no error), then the qdisc where nothing else is on it.
    async fn remove(self, net: &Netlink) {
        if let Some(link) = &self.link {
            if let Err(e) = super::tcx::link_detach(link.as_fd()) {
                tracing::warn!("remove {}: {e}", self.filter);
            }
            return;
        }
        if let Err(e) = net.del_switch(self.index, self.filter).await {
            tracing::warn!("{e}");
        }
        remove_qdisc(net, self.index).await;
    }
}

/// The clsact qdisc of interface `index` goes where nothing is on it (any
/// more); one that is not there is no error.
async fn remove_qdisc(net: &Netlink, index: u32) {
    for direction in [Direction::Ingress, Direction::Egress] {
        match net.filters(index, direction).await {
            Ok(filters) if filters.is_empty() => {}
            Ok(_) => return,
            Err(e) if matches!(errno(&e), Some(ENOENT | ENODEV | EINVAL)) => return,
            Err(e) => {
                tracing::warn!("{e}");
                return;
            }
        }
    }
    match net.del_clsact(index).await {
        Err(e) if !matches!(errno(&e), Some(ENOENT | ENODEV | EINVAL)) => tracing::warn!("{e}"),
        _ => {}
    }
}

impl Netlink {
    /// Removes the filter `filter` of the switch check from interface
    /// `index` (one that is not there, also with its interface, is no
    /// error).
    pub(super) async fn del_switch(
        &self,
        index: u32,
        filter: SwitchFilter,
    ) -> super::SysResult<()> {
        let op = format!("remove {filter}");
        let place = (SWITCH_PRIO, filter.handle());
        match self.del_bpf(&op, index, Direction::Ingress, place).await {
            Err(e) if matches!(errno(&e), Some(ENOENT | ENODEV | EINVAL)) => Ok(()),
            other => other,
        }
    }
}

// --- The marker -------------------------------------------------------------

/// The marker of one check on a trunk, from [`Marker::start`] to
/// [`Marker::stop`]. Dropped before (a check that failed), it is removed in
/// the background (within a tokio runtime; else by the next reconcile).
#[derive(Debug)]
pub struct Marker {
    inner: Option<MarkerInner>,
}

#[derive(Debug)]
struct MarkerInner {
    net: Netlink,
    map: Map,
    filter: Attached,
}

impl Marker {
    /// Starts looking for the marker `head` (see [`marker_program`]) in VLAN
    /// `vid` at `ifname`. The error says why not: the marker is to be
    /// looked for another way.
    pub async fn start(ifname: &str, vid: u16, head: &[u8]) -> Result<Self, String> {
        let fail = |e: &dyn fmt::Display| format!("look for the marker on {ifname} in BPF: {e}");
        if !(14..=MARKER_HEAD_MAX).contains(&head.len()) {
            return Err(fail(&format!("a marker of {} bytes", head.len())));
        }
        let index = index_of(ifname).map_err(|e| fail(&e))?;
        let map = Map::percpu_array(MARKER_PROGRAM, 8, 1).map_err(|e| fail(&e))?;
        let mut insns = marker_program(vid, head);
        set_maps(&mut insns, &[(MAP_SEEN, map.fd().as_raw_fd())]);
        let net = Netlink::connect().map_err(|e| fail(&e))?;
        let name = format!("{} {vid}", SwitchFilter::Marker.prefix());
        let filter = attach(
            &net,
            index,
            SwitchFilter::Marker,
            &insns,
            (MARKER_PROGRAM, name),
        )
        .await
        .map_err(|e| fail(&e))?;
        Ok(Self {
            inner: Some(MarkerInner { net, map, filter }),
        })
    }

    /// True once the marker came.
    pub fn seen(&self) -> Result<bool, String> {
        self.inner.as_ref().map_or(Ok(false), MarkerInner::seen)
    }

    /// Stops looking: whether the marker came. The filter goes, and the
    /// qdisc where nothing else is on it by now.
    pub async fn stop(mut self) -> Result<bool, String> {
        let Some(inner) = self.inner.take() else {
            return Ok(false);
        };
        let seen = inner.seen();
        inner.filter.remove(&inner.net).await;
        seen
    }
}

impl Drop for Marker {
    fn drop(&mut self) {
        if let Some(inner) = self.inner.take()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            runtime.spawn(async move { inner.filter.remove(&inner.net).await });
        }
    }
}

impl MarkerInner {
    fn seen(&self) -> Result<bool, String> {
        let values = self
            .map
            .per_cpu(&0u32.to_ne_bytes())
            .map_err(|e| format!("read the map of the marker: {e}"))?;
        Ok(values.iter().any(|v| v.iter().any(|b| *b != 0)))
    }
}

// --- The DHCP watch ---------------------------------------------------------

/// What the DHCP watch saw of one client in one VLAN of one interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DhcpSeen {
    /// The interface.
    pub index: u32,
    /// The VLAN (`None`: untagged).
    pub vlan: Option<u16>,
    /// The client (`chaddr`).
    pub client: [u8; 6],
    /// Its requests and the replies for it, since the entry was made (it
    /// may be made anew: the map drops the oldest when full).
    pub requests: u64,
    pub replies: u64,
    /// How long ago the last request and the last reply came (`None`:
    /// none yet).
    pub last_request: Option<Duration>,
    pub last_reply: Option<Duration>,
}

/// The entry of the map, from its bytes (as the program writes them),
/// `now` the time of `CLOCK_MONOTONIC` in nanoseconds.
fn dhcp_seen(key: &[u8], value: &[u8], now: u64) -> Option<DhcpSeen> {
    let key: [u8; 12] = key.try_into().ok()?;
    let value: [u8; 32] = value.try_into().ok()?;
    let u64_at = |k: usize| {
        let mut b = [0; 8];
        b.copy_from_slice(&value[k..k + 8]);
        u64::from_ne_bytes(b)
    };
    let age = |at: u64| (at != 0).then(|| Duration::from_nanos(now.saturating_sub(at)));
    let vlan = u16::from_ne_bytes([key[6], key[7]]);
    Some(DhcpSeen {
        index: u32::from_ne_bytes([key[8], key[9], key[10], key[11]]),
        vlan: (vlan != 0).then_some(vlan),
        client: [key[0], key[1], key[2], key[3], key[4], key[5]],
        requests: u64_at(0),
        replies: u64_at(8),
        last_request: age(u64_at(16)),
        last_reply: age(u64_at(24)),
    })
}

/// The DHCP watch of the shared trunks of a daemon: one filter per
/// interface ([`WatchSpec`]), one map for all of them. Dropped, its filters
/// are removed in the background (within a tokio runtime; else by the next
/// reconcile).
#[derive(Debug)]
pub struct Watch {
    net: Netlink,
    map: Map,
    /// The filters in place, by interface, and what they look for.
    on: BTreeMap<String, (WatchSpec, Attached)>,
}

impl Watch {
    /// The map of the watch, no filter yet. The error says why not (no
    /// BPF): the DHCP is to be watched another way.
    pub fn new() -> Result<Self, String> {
        let fail = |e: &dyn fmt::Display| format!("watch the DHCP in BPF: {e}");
        let map = Map::lru_hash(
            WATCH_PROGRAM,
            WATCH_KEY_SIZE,
            WATCH_VALUE_SIZE,
            WATCH_MAP_SIZE,
        )
        .map_err(|e| fail(&e))?;
        let net = Netlink::connect().map_err(|e| fail(&e))?;
        Ok(Self {
            net,
            map,
            on: BTreeMap::new(),
        })
    }

    /// Puts the filters of `wanted` in place (an interface not there is
    /// left out until it is), removes the others; the errors by interface
    /// (its frames are to be watched another way). A filter that stays as
    /// it is costs a lookup of the interface.
    pub async fn set(&mut self, wanted: &BTreeMap<String, WatchSpec>) -> BTreeMap<String, String> {
        let gone: Vec<String> = self
            .on
            .keys()
            .filter(|name| !wanted.contains_key(*name))
            .cloned()
            .collect();
        for name in gone {
            if let Some((_, filter)) = self.on.remove(&name) {
                filter.remove(&self.net).await;
            }
        }
        let mut errors = BTreeMap::new();
        for (name, spec) in wanted {
            let Ok(index) = index_of(name) else {
                // Not there (yet): a filter of ours went with it.
                self.on.remove(name);
                continue;
            };
            if self
                .on
                .get(name)
                .is_some_and(|(s, f)| f.index == index && s == spec)
            {
                continue;
            }
            // Replaced in place on the same interface (one on an interface
            // made anew went with the old one).
            let before = self.on.remove(name).filter(|(_, f)| f.index == index);
            let mut insns = watch_program(spec);
            set_maps(&mut insns, &[(MAP_DHCP, self.map.fd().as_raw_fd())]);
            let program = (WATCH_PROGRAM, spec.name());
            match attach(&self.net, index, SwitchFilter::Watch, &insns, program).await {
                Ok(mut filter) => {
                    filter.added_clsact |= before.is_some_and(|(_, f)| f.added_clsact);
                    self.on.insert(name.clone(), (spec.clone(), filter));
                }
                // Gone meanwhile.
                Err(_) if index_of(name).ok() != Some(index) => {}
                Err(e) => {
                    if let Some((_, filter)) = before {
                        filter.remove(&self.net).await;
                    }
                    errors.insert(
                        name.clone(),
                        format!("watch the DHCP at {name} in BPF: {e}"),
                    );
                }
            }
        }
        errors
    }

    /// The indexes of the interfaces with a filter, by name.
    pub fn indexes(&self) -> BTreeMap<String, u32> {
        self.on
            .iter()
            .map(|(name, (_, f))| (name.clone(), f.index))
            .collect()
    }

    /// Forgets the filters that are no longer in place (taken away with
    /// their qdisc): the next [`Watch::set`] puts them there again.
    pub async fn verify(&mut self) {
        let mut lost = Vec::new();
        for (name, (_, f)) in &self.on {
            // (A TCX link goes with its interface only.)
            if let Some(link) = &f.link {
                if !super::tcx::attached(link.as_fd()) {
                    lost.push(name.clone());
                }
                continue;
            }
            let place = (SWITCH_PRIO, WATCH_HANDLE);
            let there = self
                .net
                .filters(f.index, Direction::Ingress)
                .await
                .is_ok_and(|all| {
                    all.iter()
                        .any(|(at, n)| *at == place && n.as_deref() == Some(f.name.as_str()))
                });
            if !there {
                lost.push(name.clone());
            }
        }
        for name in lost {
            self.on.remove(&name);
        }
    }

    /// What the filters saw, client by client; the entries without a
    /// frame for `forget` go.
    pub fn seen(&self, forget: Duration) -> Result<Vec<DhcpSeen>, String> {
        let now = super::netlink_tc::monotonic_ns();
        let fail = |e: String| format!("read the BPF map {WATCH_PROGRAM}: {e}");
        let mut out = Vec::new();
        for (key, value) in self.map.entries().map_err(fail)? {
            let Some(seen) = dhcp_seen(&key, &value, now) else {
                continue;
            };
            let old = |age: Option<Duration>| age.is_none_or(|a| a >= forget);
            if old(seen.last_request) && old(seen.last_reply) {
                let _ = self.map.delete(&key);
            } else {
                out.push(seen);
            }
        }
        Ok(out)
    }

    /// Stops watching: the filters go, and their qdiscs where nothing else
    /// is on them by now.
    pub async fn stop(mut self) {
        for (_, (_, filter)) in std::mem::take(&mut self.on) {
            filter.remove(&self.net).await;
        }
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        let on = std::mem::take(&mut self.on);
        if !on.is_empty()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            let net = self.net.clone();
            runtime.spawn(async move {
                for (_, (_, filter)) in on {
                    filter.remove(&net).await;
                }
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Their filters are never taken for a program of wanderlan or the
    /// counter of a speed test, nor one for the other.
    #[test]
    fn the_filters_are_known_by_place_and_name() {
        let spec = WatchSpec {
            vlans: [None, Some(30)].into(),
            requests: false,
        };
        assert_eq!(spec.name(), "wl watch untagged,30 replies");
        let trunk = WatchSpec {
            vlans: [Some(130)].into(),
            requests: true,
        };
        assert_eq!(trunk.name(), "wl watch 130");
        for name in [spec.name(), trunk.name()] {
            assert_eq!(
                SwitchFilter::of(WATCH_HANDLE, &format!("{name}\0")),
                Some(SwitchFilter::Watch)
            );
            assert_eq!(SwitchFilter::of(MARKER_HANDLE, &name), None);
            assert_eq!(super::super::hook::parse_name(&name), None);
            assert!(!super::super::speed::is_name(&name));
        }
        assert_eq!(
            SwitchFilter::of(MARKER_HANDLE, "wl marker 30"),
            Some(SwitchFilter::Marker)
        );
        assert_eq!(SwitchFilter::of(MARKER_HANDLE, "wl markers"), None);
        assert_eq!(SwitchFilter::of(WATCH_HANDLE, "wl speed 01020304"), None);
        assert_eq!(super::super::hook::parse_name("wl marker 30"), None);
    }

    /// An entry of the map as the program writes it.
    #[test]
    fn the_entries_of_the_watch_read_back() {
        let client = [2, 0, 0, 0, 0x13, 0x30];
        // The key: the client in the low 48 bits, the VLAN above, then the
        // interface.
        let mut key = client.to_vec();
        key.extend(130u16.to_ne_bytes());
        key.extend(7u32.to_ne_bytes());
        let mut value = Vec::new();
        for v in [3u64, 1, 9_000_000_000, 0] {
            value.extend(v.to_ne_bytes());
        }
        let seen = dhcp_seen(&key, &value, 10_000_000_000).unwrap();
        assert_eq!(
            seen,
            DhcpSeen {
                index: 7,
                vlan: Some(130),
                client,
                requests: 3,
                replies: 1,
                last_request: Some(Duration::from_secs(1)),
                last_reply: None,
            }
        );
        key[6..8].copy_from_slice(&[0, 0]);
        assert_eq!(dhcp_seen(&key, &value, 0).unwrap().vlan, None);
        assert_eq!(dhcp_seen(&key[..8], &value, 0), None);
    }

    /// The tests that need a real kernel (see the tests of
    /// [`crate::sys::frag`]).
    #[allow(unsafe_code)]
    mod in_kernel {
        use std::os::fd::FromRawFd as _;

        use super::*;
        use crate::sys::bpf::restricted_async;
        use crate::sys::{LinkUpdate, NetOps as _};

        const VID: u16 = 30;
        const CLIENT: [u8; 6] = [2, 0, 0, 0, 0x13, 0x30];
        const OTHER: [u8; 6] = [2, 0, 0, 0, 0x13, 0x31];

        fn socket(index: u32) -> OwnedFd {
            // SAFETY: plain socket calls; results checked.
            unsafe {
                let fd = libc::socket(libc::AF_PACKET, libc::SOCK_RAW, 0);
                assert!(fd >= 0, "socket");
                let mut addr: libc::sockaddr_ll = std::mem::zeroed();
                addr.sll_family = libc::AF_PACKET as u16;
                addr.sll_ifindex = i32::try_from(index).unwrap();
                let len = std::mem::size_of::<libc::sockaddr_ll>() as u32;
                assert_eq!(libc::bind(fd, (&raw const addr).cast(), len), 0, "bind");
                OwnedFd::from_raw_fd(fd)
            }
        }

        fn send(fd: &OwnedFd, frame: &[u8]) {
            // SAFETY: `frame` lives for the call.
            let n = unsafe { libc::write(fd.as_raw_fd(), frame.as_ptr().cast(), frame.len()) };
            assert_eq!(usize::try_from(n).ok(), Some(frame.len()), "send");
        }

        /// `frame` with a tag of `vid` after the addresses (`None`: as it
        /// is).
        fn tagged(vid: Option<u16>, frame: &[u8]) -> Vec<u8> {
            let mut f = frame.to_vec();
            if let Some(vid) = vid {
                let tag = [0x81, 0x00, (vid >> 8) as u8, vid as u8];
                f.splice(12..12, tag);
            }
            f
        }

        /// A veth pair, both ends up: the index of the second.
        async fn veth(net: &Netlink, a: &str, b: &str, mac: u8) -> (u32, u32) {
            net.create_veth(a, b, [2, 0, 0, 0, 0x5e, mac])
                .await
                .unwrap();
            let mut out = (0, 0);
            for link in net.links().await.unwrap() {
                if link.name == a {
                    out.0 = link.index;
                } else if link.name == b {
                    out.1 = link.index;
                }
            }
            for i in [out.0, out.1] {
                let update = LinkUpdate {
                    up: Some(true),
                    ..LinkUpdate::default()
                };
                net.update_link(i, &update).await.unwrap();
            }
            out
        }

        /// Puts a filter named `name` in the place of `filter`, as a
        /// daemon before (or someone else) left it.
        async fn left(net: &Netlink, index: u32, filter: SwitchFilter, name: &str) -> OwnedFd {
            let mut a = Asm::default();
            a.movi(R0, TC_ACT_UNSPEC);
            a.exit();
            let prog = load(&a.finish(), "test_left").unwrap();
            let fd = u32::try_from(prog.as_raw_fd()).unwrap();
            let place = (SWITCH_PRIO, filter.handle());
            net.set_bpf(
                "put a filter there",
                index,
                Direction::Ingress,
                place,
                fd,
                name.into(),
            )
            .await
            .unwrap();
            prog
        }

        /// The marker as it comes in without its tag, up to the end of its
        /// nonce (as the daemon builds it).
        fn head(nonce: u8) -> Vec<u8> {
            let mut h = vec![2, 0x77, 0x6c, 0x73, 0x68, 0, 6, 0x77, 1, 2, 3, 4];
            h.extend([0x88, 0xb5]);
            h.extend(b"WLSH");
            h.push(1);
            h.extend([nonce; 8]);
            h
        }

        /// The marker as it goes out, in VLAN `vid`: tagged, padded.
        fn marker(vid: Option<u16>, head: &[u8]) -> Vec<u8> {
            let mut f = tagged(vid, head);
            f.resize(64, 0);
            f
        }

        /// Markers through a veth pair, with the capabilities of the
        /// service: only the one with the nonce in the VLAN is seen. The
        /// filter is held (a filter of someone else for the reconcile) and
        /// goes with its qdisc; one left behind is found and removed, one
        /// of someone else in its place stays.
        #[test]
        #[ignore = "needs CAP_NET_ADMIN, CAP_NET_RAW and CAP_BPF"]
        fn the_marker_with_its_nonce_is_seen() {
            restricted_async(|| async {
                let net = Netlink::connect().unwrap();
                let (a, b) = veth(&net, "wlka", "wlkb", 2).await;
                let tc = async || net.tc_state().await.unwrap().get(&b).cloned();
                let out = socket(a);
                let right = head(7);
                let marker_now = Marker::start("wlkb", VID, &right).await.unwrap();
                let state = tc().await.unwrap();
                assert!(state.clsact && state.foreign == 1);
                assert_eq!(state.held_switch, [SwitchFilter::Marker].into());
                assert!(state.old_switch.is_empty() && state.nothing_ours());
                // Another nonce, VLAN, destination, ethertype, version;
                // untagged; cut short.
                let mut others = vec![
                    marker(Some(VID), &head(8)),
                    marker(Some(VID + 1), &right),
                    marker(None, &right),
                    marker(Some(VID), &right)[..30].to_vec(),
                ];
                for (at, v) in [(0, 0x12), (12, 0x86), (18, 2)] {
                    let mut h = right.clone();
                    h[at] = v;
                    others.push(marker(Some(VID), &h));
                }
                for other in &others {
                    send(&out, other);
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
                assert!(!marker_now.seen().unwrap());
                // Another source: the same marker.
                let mut from = right.clone();
                from[11] = 9;
                send(&out, &marker(Some(VID), &from));
                for _ in 0..40 {
                    if marker_now.seen().unwrap() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                assert_eq!(marker_now.stop().await, Ok(true));
                assert_eq!(tc().await, None, "the marker went with its qdisc");

                // A marker a daemon before left: found and removed (twice:
                // no error); one in place takes it over.
                net.add_clsact(b).await.unwrap();
                let _prog = left(&net, b, SwitchFilter::Marker, "wl marker 14").await;
                let state = tc().await.unwrap();
                assert_eq!(state.old_switch, [SwitchFilter::Marker].into());
                assert!(state.foreign == 0 && !state.nothing_ours());
                net.del_switch(b, SwitchFilter::Marker).await.unwrap();
                net.del_switch(b, SwitchFilter::Marker).await.unwrap();
                assert!(tc().await.unwrap().old_switch.is_empty());
                let _prog = left(&net, b, SwitchFilter::Marker, "wl marker 14").await;
                let marker_now = Marker::start("wlkb", VID, &right).await.unwrap();
                let state = tc().await.unwrap();
                assert!(state.old_switch.is_empty() && state.foreign == 1);
                // Dropped (a check that failed): removed, the empty qdisc
                // too.
                drop(marker_now);
                tokio::time::sleep(Duration::from_millis(200)).await;
                assert_eq!(tc().await, None);
                // A filter of someone else in its place stays.
                net.add_clsact(b).await.unwrap();
                let _prog = left(&net, b, SwitchFilter::Marker, "someone").await;
                let refused = Marker::start("wlkb", VID, &right).await.err();
                assert!(
                    refused
                        .as_ref()
                        .is_some_and(|e| e.contains("another filter")),
                    "{refused:?}"
                );
                assert_eq!(tc().await.unwrap().foreign, 1);
                net.delete_link(a).await.unwrap();
            });
        }

        /// A DHCP message of `client`, `op` 1 (request) or 2 (reply), to UDP
        /// port `port`, untagged, with a BOOTP message of `bootp` bytes.
        fn dhcp(op: u8, client: [u8; 6], port: u16, bootp: usize) -> Vec<u8> {
            let mut f = vec![0xff; 6];
            f.extend([2, 0, 0, 0, 0x99, 1]);
            f.extend([0x08, 0x00]);
            let mut ip = vec![0u8; 20];
            ip[0] = 0x45;
            let total = u16::try_from(20 + 8 + bootp).unwrap();
            ip[2..4].copy_from_slice(&total.to_be_bytes());
            ip[8] = 64;
            ip[9] = 17;
            ip[16..20].copy_from_slice(&[255; 4]);
            f.extend(ip);
            let sport: u16 = if port == 67 { 68 } else { 67 };
            f.extend(sport.to_be_bytes());
            f.extend(port.to_be_bytes());
            f.extend(u16::try_from(8 + bootp).unwrap().to_be_bytes());
            f.extend([0, 0]);
            let mut b = vec![0u8; bootp];
            b[0] = op;
            b[1] = 1;
            b[2] = 6;
            b[28..34].copy_from_slice(&client);
            f.extend(b);
            f
        }

        /// DHCP through two veth pairs (a trunk: requests and replies of
        /// VLAN 130 and untagged; a tunnel: replies of VLAN 30), with other
        /// frames among them: counted per client, VLAN and interface, the
        /// rest left alone; with the capabilities of the service. The
        /// filters are held and go with their qdiscs.
        #[test]
        #[ignore = "needs CAP_NET_ADMIN, CAP_NET_RAW and CAP_BPF"]
        fn dhcp_requests_and_replies_are_counted_per_client() {
            restricted_async(|| async {
                let net = Netlink::connect().unwrap();
                let (ta, trunk) = veth(&net, "wlwa", "wlwb", 3).await;
                let (ua, tunnel) = veth(&net, "wlwc", "wlwd", 4).await;
                let mut watch = Watch::new().unwrap();
                let wanted: BTreeMap<String, WatchSpec> = [
                    (
                        "wlwb".to_string(),
                        WatchSpec {
                            vlans: [None, Some(130)].into(),
                            requests: true,
                        },
                    ),
                    (
                        "wlwd".to_string(),
                        WatchSpec {
                            vlans: [Some(30)].into(),
                            requests: false,
                        },
                    ),
                ]
                .into();
                assert_eq!(watch.set(&wanted).await, BTreeMap::new());
                assert_eq!(watch.set(&wanted).await, BTreeMap::new(), "as it is");
                assert_eq!(
                    watch.indexes(),
                    [("wlwb".into(), trunk), ("wlwd".into(), tunnel)].into()
                );
                let state = net.tc_state().await.unwrap();
                for index in [trunk, tunnel] {
                    assert_eq!(state[&index].held_switch, [SwitchFilter::Watch].into());
                    assert_eq!(state[&index].foreign, 1);
                }

                let request = |client| dhcp(1, client, 67, 300);
                let reply = |client| dhcp(2, client, 68, 300);
                // IPv4 options; a later fragment; another port; another op;
                // too short for BOOTP; not UDP.
                let mut options = request(CLIENT);
                options.splice(34..34, [1, 1, 1, 0]);
                options[14] = 0x46;
                let mut fragment = request(CLIENT);
                fragment[21] = 1;
                let mut op3 = request(CLIENT);
                op3[42] = 3;
                let mut tcp = request(CLIENT);
                tcp[23] = 6;
                let out = socket(ta);
                for frame in [
                    tagged(Some(130), &request(CLIENT)),
                    tagged(Some(130), &request(CLIENT)),
                    tagged(Some(130), &options),
                    tagged(Some(130), &reply(CLIENT)),
                    tagged(None, &request(OTHER)),
                    // Not counted.
                    tagged(Some(30), &request(CLIENT)),
                    tagged(Some(130), &fragment),
                    tagged(Some(130), &dhcp(1, CLIENT, 53, 300)),
                    tagged(Some(130), &op3),
                    tagged(Some(130), &dhcp(1, CLIENT, 67, 200)),
                    tagged(Some(130), &tcp),
                ] {
                    send(&out, &frame);
                }
                let out = socket(ua);
                for frame in [
                    tagged(Some(30), &reply(CLIENT)),
                    // Not counted: requests on a tunnel, another VLAN.
                    tagged(Some(30), &request(OTHER)),
                    tagged(Some(130), &reply(OTHER)),
                ] {
                    send(&out, &frame);
                }
                tokio::time::sleep(Duration::from_millis(300)).await;
                let mut seen = watch.seen(Duration::from_secs(600)).unwrap();
                seen.sort_by_key(|s| (s.index, s.vlan, s.client));
                let counts: Vec<_> = seen
                    .iter()
                    .map(|s| (s.index, s.vlan, s.client, s.requests, s.replies))
                    .collect();
                assert_eq!(
                    counts,
                    [
                        (trunk, None, OTHER, 1, 0),
                        (trunk, Some(130), CLIENT, 3, 1),
                        (tunnel, Some(30), CLIENT, 0, 1),
                    ]
                );
                let recent =
                    |age: Option<Duration>| age.is_some_and(|a| a < Duration::from_secs(5));
                assert!(recent(seen[1].last_request) && recent(seen[1].last_reply));
                assert!(recent(seen[0].last_request) && seen[0].last_reply.is_none());
                // Forgotten after a while.
                assert_eq!(watch.seen(Duration::ZERO).unwrap(), []);
                assert_eq!(watch.seen(Duration::from_secs(600)).unwrap(), []);

                // The tunnel no longer: its filter goes with its qdisc.
                let trunk_only: BTreeMap<String, WatchSpec> = wanted
                    .iter()
                    .filter(|(n, _)| *n == "wlwb")
                    .map(|(n, s)| (n.clone(), s.clone()))
                    .collect();
                assert_eq!(watch.set(&trunk_only).await, BTreeMap::new());
                let state = net.tc_state().await.unwrap();
                assert!(!state.contains_key(&tunnel));
                // Taken away: put in place again.
                net.del_switch(trunk, SwitchFilter::Watch).await.unwrap();
                watch.verify().await;
                assert!(watch.indexes().is_empty());
                assert_eq!(watch.set(&trunk_only).await, BTreeMap::new());
                assert_eq!(
                    net.tc_state().await.unwrap()[&trunk].held_switch,
                    [SwitchFilter::Watch].into()
                );
                watch.stop().await;
                assert!(!net.tc_state().await.unwrap().contains_key(&trunk));
                for index in [ta, ua] {
                    net.delete_link(index).await.unwrap();
                }
            });
        }
    }
}
