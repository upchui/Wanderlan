//! The packets of the lane relay's legs without the MPTCP option, between
//! the WireGuard devices.
//!
//! A full data segment of a leg ([`crate::relay`]) carries 20 bytes of
//! IPv4, 20 of TCP and 28 of MPTCP: the mapping of its bytes into the
//! connection and the data ACK. Between two boxes that both have the
//! programs here, the 28 (or 24) stay at home: what they say travels in
//! fields of the two headers that are constant on these connections, and
//! the program of the receiving box writes the option back before its
//! kernel sees the packet. A packet of 1500 bytes outside then carries 1400
//! of data, not 1372. The pure ACKs leave as packets of their own protocol
//! ([`ACK_PROTO`]), 32 bytes for 52.
//!
//! The kernel's MPTCP knows nothing of it. The daemon gives the routes of
//! the legs to a peer 28 bytes more MTU while every subflow to it goes this
//! way (`relay::headers` of the daemon), so that the kernel fills the packet:
//! per lane, without those whose data gets no answer.
//!
//! # Addresses
//!
//! The inner addresses of the tunnels are from 240.0.0.0/5. The packets
//! here have addresses from 248.0.0.0/5, which nothing else uses:
//! `11111 iiiiiii dddddddddddddddddddd`, an index of 7 bits and 20 bits of
//! data. Each box gives each peer an index ([`set_peers`]) and lets it have
//! that /12 besides its own address (the allowed IPs, [`range_of`]): WireGuard finds the peer of a packet to send
//! by the destination (this box's index of the peer), and takes a packet
//! from it only from the source range it has here (the peer learns that
//! index from the stamps, below). So a peer can send as little in the name
//! of another as before. A packet from 248.0.0.0/5 that is none of this
//! format is dropped.
//!
//! # Who takes it: the stamp
//!
//! Nothing is configured or negotiated between the daemons. Every
//! uncompressed packet of a subflow this box can restore packets of (it saw
//! both SYNs) carries a stamp in the urgent pointer, whose flag is not set
//! (so every TCP ignores it, and older boxes leave it 0): `vvvv ttt iiiiiii
//! 00`, the version ([`VERSION`]), the token (below) and the index of the
//! peer here. A box sends compressed packets on a subflow only once it got
//! a stamped one there. One without a stamp after that ends it on this
//! subflow for good, both ways: the programs of the peer are gone or were,
//! or a box that knows the connection but not its SYNs took their place.
//! This box then sends whole packets without a stamp, so that the peer does
//! the same. New legs start anew.
//!
//! The daemon of the box whose programs were gone forgets its entries
//! before it puts them back ([`attaching`]), which comes to the same: no
//! stamp without an entry.
//!
//! # A data packet
//!
//! `delta` is the data sequence number less the offset in the subflow, in
//! 64 bits: constant over a mapping, whatever the packet. GSO copies the
//! header of a block into each of its segments, and GRO at the other end
//! merges only segments whose fields agree.
//!
//! | Field | Carries |
//! |---|---|
//! | source address, low 20 bits | `delta` bits 31 to 12 |
//! | source port | direction (1), lane (2), `delta` bits 11 to 4, the number of a round (5) |
//! | reserved bits of TCP | `delta` bits 3 to 0 |
//! | destination port | the port of the subflow that is no lane's |
//! | destination address, low 20 bits; TTL; DSCP, high 4 bits | `x` (32 bits) |
//! | DSCP, low 2 bits | PSH was set, DATA_FIN |
//! | IP ID | token (3), layout (1: with the data ACK), `y` (6), 0 (6: GSO counts the segments there) |
//! | urgent pointer | a check ([`check`]) |
//!
//! The number of a round is not of this format: the send limit writes it
//! there and counts by it ([`super::limit`]), it says nothing here. Which bits
//! of the packets inside WireGuard belong to whom: [`super::inner`].
//!
//! Two layouts: with the data ACK (its low 38 bits in `y` and `x`; the
//! receiver knows the rest, it is near the data it sent itself), where the
//! peer is known to know the high half of `delta`; else by itself, with the
//! high half of `delta` in `x`, in `y` whether the sender's block goes past
//! a multiple of 4 GB of the subflow, and without a data ACK (which every
//! ACK carries anyway). The token says which high half a box knows: a bit that
//! it knows one, and its low two bits. Every retransmission goes by itself,
//! so nothing that a box believes of the other can stop a connection.
//!
//! A packet by itself still gets a data ACK when it is restored, one long
//! past ([`PAST`]), which the kernel ignores. It needs one: where the first
//! packet in order that the active end gets on a subflow has none (the ACK
//! before it was lost), its kernel takes the whole connection for plain TCP
//! (`check_fully_established`) while the other end goes on with MPTCP. The
//! connection then stands still, or ends early without an error.
//!
//! # One mapping at a time
//!
//! A mapping of the kernel covers a block of up to 64 KB, that of a
//! restored packet its own bytes. The two must not meet: bytes that lie in
//! the mapping in force and bring another one are invalid to the kernel
//! (`get_mapping_status`), which resets the subflow. So on a subflow that
//! goes without the option a whole packet gets the mapping of its own bytes
//! too, when it comes in. Where the subflow ends that (no stamp, above),
//! each direction has a last place up to which packets went without the
//! option: those sent again from before it still get their own mapping,
//! everything after it keeps the kernel's. Only the first block of a
//! connection, which has `MP_CAPABLE`, cannot be cut: the legs start with a
//! hello of one packet, and nothing follows before it is answered.
//!
//! That cannot be done to a packet the kernel cut into fragments: the rest of
//! it is not there. The kernel does that for one block of each subflow where the
//! route of the legs gets a smaller MTU (the path did, or a subflow has no answer
//! and the room for [`ROOM`] goes), because TCP looks at the route only as it
//! sends. The first fragment of such a packet does not leave the box, and TCP
//! sends the block again in the new size.
//!
//! The check is over the first sequence number of the sender, how often
//! the numbers of the subflow have wrapped and the high half of `delta`: a
//! packet of another subflow with these ports, or one so late that its
//! numbers mean something else by now, is dropped and never guessed. The
//! data sequence number is always restored in 64 bits: an old mapping sent
//! again after the connection went on by 4 GB (a lane that was down) is old
//! to the kernel, not new.
//!
//! Every block is sent with PSH, so that GRO hands it up at once: blocks of
//! different fields are different flows to it, and one must not overtake
//! another. Whether it was set travels along.
//!
//! # A pure ACK
//!
//! 32 bytes and 8 per block of SACK (up to three): the IP header with the
//! sequence number in the ID and fragment fields, the window in the
//! checksum, the version, direction and lane in the TTL, the token in the
//! DSCP and the high half of the data ACK in the addresses; then 11 bits of
//! 0, the number of a round (5, as above), the port, the ACK, the low half of
//! the data ACK and the blocks. It needs no state to be restored, and is
//! restored to what it was.
//!
//! # What is kept
//!
//! An entry per subflow ([`Subflow`], [`SUBFLOW_MAP`]), made by its SYN.
//! Each field has one writer, the program of one direction. Not keyed by
//! the device: the relay moves the subflow of a lane to another device
//! while the lane is down. The daemon removes the entries whose subflow has
//! no socket any more. A compressed packet without an entry goes on as a
//! pure ACK from before the window: the kernel answers it (a reset where
//! there is no connection, as today; else an ACK without a stamp, after
//! which the peer sends whole packets).

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::os::fd::BorrowedFd;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use super::bpf::*;
use super::hook::{Count, Headers};
use super::tc::Direction;
use crate::relay::PORT_FIRST;
use tracing::{info, warn};

/// The switch: `0` turns it off on this box (unset or `1`: on), for both
/// directions: the box stamps nothing, so no peer sends it compressed
/// packets, and sends none.
pub const ENV: &str = "WANDERLAN_LANE_RELAY_HEADERS";

/// The IP protocol of the pure ACKs (253 and 254 are the compression of the
/// VXLAN packets, [`super::compress`]).
pub const ACK_PROTO: u8 = 252;
/// The version of the format, in the stamps and the pure ACKs. Another one
/// is "not this format": whole packets.
pub const VERSION: u8 = 4;
/// What the option of a full data segment takes: the kernel's data ACK and
/// data sequence number of 64 bits each. The MTU of a leg's route grows by
/// this much.
pub const ROOM: u16 = 28;
/// The addresses of the format.
pub const NET: (Ipv4Addr, u8) = (Ipv4Addr::new(248, 0, 0, 0), 5);
/// The prefix of the range of a peer.
pub const RANGE_PREFIX: u8 = 12;
/// The most peers of a device with a range (the last index would hold
/// 255.255.255.255); those beyond send and get whole packets.
pub const PEERS_MAX: usize = 127;

/// A segment without GSO of at most this much data stays whole where it
/// could go only without its data ACK.
const SMALL: i32 = 1000;
/// The most segments of a block (their number fits the 6 bits of the ID).
const SEGS_MAX: i32 = 64;
/// How far before what this box sent last the data ACK lies of a restored
/// packet that came without one: older than anything in flight, so the
/// kernel ignores it (`ack_update_msk`). (Where this box sent nothing yet,
/// the value may lie anywhere; the kernel ignores it outside the window,
/// and it lies inside once in 2^38 connections.)
const PAST: u64 = 1 << 62;
/// How long data may wait for any packet of the peer before it is sent
/// again whole (ns): the last resort against a peer that cannot restore it
/// any more and does not say so.
const SILENT_NS: u64 = 500_000_000;

/// The map of the subflows (a hash): key the peer's inner address (4
/// bytes), this box's port and the peer's (2 each), all as on the wire;
/// value [`Subflow`].
pub const SUBFLOW_MAP: &str = "wl_hdr_subflow";
/// Its size: several thousand connections over four lanes.
pub const SUBFLOW_MAX: u32 = 65536;
pub const KEY_LEN: usize = 8;
pub const VALUE_LEN: usize = 144;
/// The map of the MSS (a hash): key a peer's inner address, value the
/// largest MSS (u32) a SYN of it without a stamp may carry.
pub const MSS_MAP: &str = "wl_hdr_mss";
const MSS_MAX: u32 = 1024;

/// The fields of [`Subflow`] (written by the program of the way in).
const E_ISN: i16 = 0;
const E_IN: i16 = 4;
const E_ISEQ: i16 = 8;
const E_RX: i16 = 16;
const E_IN_NS: i16 = 24;
/// (Written by that of the way out.)
const E_OWN: i16 = 32;
const E_OUT: i16 = 36;
const E_OSEQ: i16 = 40;
const E_DREF: i16 = 48;
const E_TX: i16 = 56;
/// The counters: blocks and ACKs out, blocks and ACKs in.
const E_N_OUT: i16 = 64;
const E_N_OUT_SELF: i16 = 72;
const E_N_OUT_WHOLE: i16 = 80;
const E_N_OUT_BIG: i16 = 88;
const E_N_OUT_ACK: i16 = 96;
const E_N_IN: i16 = 104;
const E_N_IN_ACK: i16 = 112;
/// Once a subflow goes whole for good, the bytes before these offsets keep
/// the mapping of their own packets: those that came here, those sent.
const E_ICUT: i16 = 120;
const E_OCUT: i16 = 128;
/// When the first data was sent since the last packet came in.
const E_OUT_NS: i16 = 136;

/// The flags of [`E_IN`]: the peer's first sequence number is known;
const IN_HAVE: i32 = 1;
/// the subflow goes whole for good (timestamps, packets that do not fit
/// what is known of it, or a peer that restored no more);
const IN_BROKEN: i32 = 2;
/// its last packet here was stamped or compressed: it restores.
const IN_RESTORES: i32 = 4;
/// This box's index at the peer, its token.
const IN_IDX: i32 = 8;
const IN_TOKEN: i32 = 16;

/// The flag of IP: this is not the last fragment.
const MORE_FRAGMENTS: u16 = 0x2000;
/// The flags of TCP.
const FIN: i32 = 0x01;
const SYN: i32 = 0x02;
const PSH: i32 = 0x08;
const ACK: i32 = 0x10;
const URG: i32 = 0x20;
const ECE_CWR: i32 = 0xc0;

/// The layout of a data packet, a bit of its ID: `x` and `y` are the data ACK.
const WITH_ACK: i32 = 1;
const LAYOUT_AT: i32 = 12;
/// The bits of `y` where it is a part of the data ACK, and of that all.
const Y_BITS: i32 = 6;
const ACK_BITS: i32 = 32 + Y_BITS;
/// The bits of `delta` in the reserved bits of TCP, those before them in the
/// source port, and where they are there (below them the number of a round,
/// [`super::inner::SHORT`]).
const DELTA_TCP: i32 = 4;
const DELTA_PORT: i32 = 8;
const DELTA_AT: i32 = 5;

/// `0xf8000000`, the first address of [`NET`].
const NET_BITS: u32 = 0xf800_0000;

const CHECK_A: u32 = 0x9e37_79b1;
const CHECK_B: u32 = 0x85eb_ca77;

/// What a data packet says of its subflow (see the module doc): `isn` the
/// sender's first sequence number, `rel_hi` how often its numbers have
/// wrapped, `delta_hi` the high half of `delta`.
pub fn check(isn: u32, rel_hi: u32, delta_hi: u32) -> u16 {
    let h = isn
        .wrapping_add(rel_hi)
        .wrapping_mul(CHECK_A)
        .wrapping_add(delta_hi.wrapping_mul(CHECK_B));
    (h >> 16) as u16
}

/// The value of [`SUBFLOW_MAP`], as far as the daemon reads it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Subflow {
    /// Both first sequence numbers are known, and nothing speaks against
    /// this subflow: this box restores its packets.
    pub ready: bool,
    /// The peer restores them: it goes compressed.
    pub peer: bool,
    /// Data blocks sent without the option, of them by themselves, and
    /// whole ones, of them large.
    pub sent: u64,
    pub by_itself: u64,
    pub whole: u64,
    pub whole_large: u64,
    /// Pure ACKs sent short.
    pub acks: u64,
    /// Data blocks and ACKs restored.
    pub restored: u64,
    pub restored_acks: u64,
    /// When its last packet came in, and when the first data was sent since
    /// then (ns of the monotonic clock).
    pub heard_ns: u64,
    pub sent_ns: u64,
}

impl Subflow {
    /// A value of the map; `None` for one of another size.
    pub fn from_bytes(v: &[u8]) -> Option<Self> {
        if v.len() != VALUE_LEN {
            return None;
        }
        let u32_at = |at: i16| {
            let at = usize::try_from(at).unwrap_or(0);
            u32::from_ne_bytes([v[at], v[at + 1], v[at + 2], v[at + 3]])
        };
        let u64_at = |at: i16| {
            let at = usize::try_from(at).unwrap_or(0);
            let mut b = [0; 8];
            b.copy_from_slice(&v[at..at + 8]);
            u64::from_ne_bytes(b)
        };
        let flags = u32_at(E_IN).cast_signed();
        Some(Self {
            ready: flags & (IN_HAVE | IN_BROKEN) == IN_HAVE && u32_at(E_OUT) != 0,
            peer: flags & IN_RESTORES != 0,
            sent: u64_at(E_N_OUT),
            by_itself: u64_at(E_N_OUT_SELF),
            whole: u64_at(E_N_OUT_WHOLE),
            whole_large: u64_at(E_N_OUT_BIG),
            acks: u64_at(E_N_OUT_ACK),
            restored: u64_at(E_N_IN),
            restored_acks: u64_at(E_N_IN_ACK),
            heard_ns: u64_at(E_IN_NS),
            sent_ns: u64_at(E_OUT_NS),
        })
    }

    /// Data waits for any packet of the peer.
    pub fn unanswered(&self) -> bool {
        self.sent_ns > self.heard_ns
    }
}

/// The key of a subflow in [`SUBFLOW_MAP`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Key {
    pub peer: Ipv4Addr,
    /// This box's port, the peer's.
    pub local: u16,
    pub remote: u16,
}

impl Key {
    pub fn to_bytes(self) -> [u8; KEY_LEN] {
        let mut k = [0; KEY_LEN];
        k[..4].copy_from_slice(&self.peer.octets());
        k[4..6].copy_from_slice(&self.local.to_be_bytes());
        k[6..].copy_from_slice(&self.remote.to_be_bytes());
        k
    }

    pub fn from_bytes(k: &[u8]) -> Option<Self> {
        let k: [u8; KEY_LEN] = k.try_into().ok()?;
        Some(Self {
            peer: Ipv4Addr::new(k[0], k[1], k[2], k[3]),
            local: u16::from_be_bytes([k[4], k[5]]),
            remote: u16::from_be_bytes([k[6], k[7]]),
        })
    }
}

/// The maps of the programs.
#[derive(Debug)]
pub struct HeaderMaps {
    subflows: Map,
    mss: Map,
}

/// Their descriptors.
#[derive(Debug, Clone, Copy)]
pub struct HeaderFds<'a> {
    pub subflows: BorrowedFd<'a>,
    pub mss: BorrowedFd<'a>,
}

impl HeaderMaps {
    pub fn create() -> Result<Self, String> {
        Ok(Self {
            subflows: Map::hash_sparse(SUBFLOW_MAP, KEY_LEN as u32, VALUE_LEN as u32, SUBFLOW_MAX)?,
            mss: Map::hash(MSS_MAP, 4, 4, MSS_MAX)?,
        })
    }

    pub fn fds(&self) -> HeaderFds<'_> {
        HeaderFds {
            subflows: self.subflows.fd(),
            mss: self.mss.fd(),
        }
    }

    /// The subflows known.
    pub fn subflows(&self) -> Result<BTreeMap<Key, Subflow>, String> {
        Ok(self
            .subflows
            .entries()?
            .iter()
            .filter_map(|(k, v)| Some((Key::from_bytes(k)?, Subflow::from_bytes(v)?)))
            .collect())
    }

    /// Forgets a subflow.
    pub fn forget(&self, key: Key) -> Result<(), String> {
        self.subflows.delete(&key.to_bytes())
    }

    /// The largest MSS a SYN of `peer` without a stamp may carry: what its
    /// packets can be whole.
    pub fn set_mss(&self, peer: Ipv4Addr, mss: u16) -> Result<(), String> {
        self.mss
            .update(&peer.octets(), &u32::from(mss).to_ne_bytes())
    }
}

/// The maps of this process, where a program that uses them was loaded.
static MAPS: Mutex<Option<Arc<HeaderMaps>>> = Mutex::new(None);

/// The maps of this process: made by the first call (again after one that
/// failed), kept until it ends.
pub fn header_maps() -> Result<Arc<HeaderMaps>, String> {
    let mut maps = MAPS.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(m) = &*maps {
        return Ok(Arc::clone(m));
    }
    let m = Arc::new(HeaderMaps::create()?);
    *maps = Some(Arc::clone(&m));
    Ok(m)
}

/// The maps of this process where they were made; `None` before.
pub fn made_header_maps() -> Option<Arc<HeaderMaps>> {
    MAPS.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .as_ref()
        .map(Arc::clone)
}

/// The peers whose legs the program has that this process last put on a
/// device, by its name and direction.
static ATTACHED: Mutex<BTreeMap<(String, Direction), BTreeSet<Ipv4Addr>>> =
    Mutex::new(BTreeMap::new());

/// Whose entries are no longer true when a program for `peers` comes onto a
/// device: the one before it was for `had` and is still `there`, or not.
/// Where it is gone, packets passed that the entries know nothing of.
fn forgotten(
    had: Option<&BTreeSet<Ipv4Addr>>,
    peers: &BTreeSet<Ipv4Addr>,
    there: bool,
) -> BTreeSet<Ipv4Addr> {
    match had {
        None => BTreeSet::new(),
        Some(had) if there => peers.difference(had).copied().collect(),
        Some(had) => peers.union(had).copied().collect(),
    }
}

/// Before the reconcile puts a program onto the device `dev` (`headers`:
/// what it has of this; `None` too where it takes the program away), or
/// before it replaces the one there (`there`: the kernel had one). Where
/// the packets of a peer's legs passed without a program meanwhile, its
/// entries go first: the subflows that run go whole for good, both ways.
/// (A program that comes back in the middle would give the packets another
/// mapping than those before them, and the kernel resets a subflow for
/// that.)
pub fn attaching(dev: &str, direction: Direction, headers: Option<&Headers>, there: bool) {
    let peers: BTreeSet<Ipv4Addr> = headers
        .map(|h| h.peers.iter().map(|(p, _)| *p).collect())
        .unwrap_or_default();
    let mut attached = lock(&ATTACHED);
    let key = (dev.to_string(), direction);
    if peers.is_empty() && !attached.contains_key(&key) {
        return;
    }
    let gone = forgotten(attached.get(&key), &peers, there);
    attached.insert(key, peers);
    drop(attached);
    let Some(maps) = made_header_maps().filter(|_| !gone.is_empty()) else {
        return;
    };
    let keys: Vec<Key> = match maps.subflows() {
        Ok(all) => all.into_keys().filter(|k| gone.contains(&k.peer)).collect(),
        Err(e) => {
            warn!("Lane relay: the table of the legs' packets is not read: {e}");
            return;
        }
    };
    if keys.is_empty() {
        return;
    }
    for key in &keys {
        if let Err(e) = maps.forget(*key) {
            warn!("Lane relay: an entry of the table of the legs' packets stays: {e}");
        }
    }
    info!(
        "Lane relay: the program for the legs' packets was not on {dev}: {} subflows go on with their MPTCP option",
        keys.len()
    );
}

/// The switch of this process, as its start read it.
static OFF: OnceLock<bool> = OnceLock::new();

/// Whether a value of [`ENV`] turns it off, or what is wrong with it.
pub fn off_of(value: Option<&str>) -> Result<bool, String> {
    match value.map(str::trim) {
        None | Some("" | "1") => Ok(false),
        Some("0") => Ok(true),
        Some(v) => Err(format!("{ENV}={v} is neither 1 nor 0")),
    }
}

/// Reads the switch once, at the start of the daemon (a value that is
/// neither leaves it on; the error says so).
pub fn start(value: Option<&str>) -> Result<bool, String> {
    let read = off_of(value);
    let off = *OFF.get_or_init(|| read.clone().unwrap_or(false));
    read.map(|_| off)
}

/// Whether it is off in this process.
pub fn off() -> bool {
    OFF.get().copied().unwrap_or(false)
}

/// The indexes of the peers, by their inner address: kept while the daemon
/// runs, because the other end learned them. (The relay serves one network
/// of the box: one space for all.)
static INDEXES: Mutex<BTreeMap<Ipv4Addr, u8>> = Mutex::new(BTreeMap::new());

/// The index of each of `peers`: the one it had, else the lowest free one,
/// none beyond [`PEERS_MAX`]. Those of peers no longer there are given out
/// again only when no other is free.
fn assign(all: &mut BTreeMap<Ipv4Addr, u8>, peers: &BTreeSet<Ipv4Addr>) -> BTreeMap<Ipv4Addr, u8> {
    let free = |all: &BTreeMap<Ipv4Addr, u8>| {
        let used: BTreeSet<u8> = all.values().copied().collect();
        (0..PEERS_MAX)
            .filter_map(|i| u8::try_from(i).ok())
            .find(|i| !used.contains(i))
    };
    for peer in peers {
        if all.contains_key(peer) {
            continue;
        }
        if free(all).is_none() {
            all.retain(|a, _| peers.contains(a));
        }
        if let Some(i) = free(all) {
            all.insert(*peer, i);
        }
    }
    peers
        .iter()
        .filter_map(|p| Some((*p, *all.get(p)?)))
        .collect()
}

/// The peers whose legs go without the option, with their index: those that
/// said they restore them, where this box does ([`set_peers`]).
static PEERS: Mutex<BTreeMap<Ipv4Addr, u8>> = Mutex::new(BTreeMap::new());
/// Of them, those for whom everything of it is in the kernel
/// ([`set_in_place`]).
static IN_PLACE: Mutex<BTreeSet<Ipv4Addr>> = Mutex::new(BTreeSet::new());
/// The kernel refused a program of it ([`set_refused`]).
static REFUSED: Mutex<Option<String>> = Mutex::new(None);

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Sets the peers whose legs go without the option: the next reconcile
/// gives them their range and puts the programs in place, or takes both
/// away. Whether that changed.
pub fn set_peers(peers: &BTreeSet<Ipv4Addr>) -> bool {
    let next = assign(&mut lock(&INDEXES), peers);
    let mut now = lock(&PEERS);
    if *now == next {
        return false;
    }
    lock(&IN_PLACE).retain(|p| next.contains_key(p));
    *now = next;
    true
}

/// The peers as [`set_peers`] left them.
pub fn peers() -> BTreeMap<Ipv4Addr, u8> {
    lock(&PEERS).clone()
}

/// Sets the peers for whom the last reconcile found everything in place
/// ([`crate::datapath::headers_in_place`]).
pub fn set_in_place(found: BTreeSet<Ipv4Addr>) {
    let peers = lock(&PEERS);
    *lock(&IN_PLACE) = found
        .into_iter()
        .filter(|p| peers.contains_key(p))
        .collect();
}

/// The peers for whom everything is in place ([`set_in_place`]).
pub fn in_place() -> BTreeSet<Ipv4Addr> {
    lock(&IN_PLACE).clone()
}

/// Says whether the kernel refused a program of it, with why
/// ([`crate::datapath::headers_refused`]): this box then tells its peers
/// no more that it restores the packets.
pub fn set_refused(why: Option<String>) {
    *lock(&REFUSED) = why;
}

/// Why this box does not restore the packets of the legs (`None`: it does):
/// the switch, or the kernel refused a program.
pub fn missing() -> Option<String> {
    if off() {
        return Some(format!("{ENV}=0 here"));
    }
    lock(&REFUSED)
        .as_ref()
        .map(|why| format!("the kernel of this box refuses the programs: {why}"))
}

/// The range of the peer with the index `index` (a /[`RANGE_PREFIX`]).
pub fn range_of(index: u8) -> Ipv4Addr {
    Ipv4Addr::from(NET_BITS | u32::from(index & 0x7f) << 20)
}

// --- The programs ------------------------------------------------------------

/// The headers of the packet on the stack (80 bytes: IP, TCP and the most
/// options; they leave from here).
const S_H: i16 = -504;
/// The option (28 bytes; its 64-bit numbers aligned).
const S_D: i16 = -420;
/// The key of the subflow.
const S_K: i16 = -392;
/// Values of 8 bytes.
const S_IDX: i16 = -384;
const S_HL: i16 = -376;
const S_PAY: i16 = -368;
const S_RTX: i16 = -360;
const S_FIN: i16 = -352;
const S_DELTA: i16 = -344;
const S_X: i16 = -336;
const S_Y: i16 = -328;
/// A new entry, or the packet of a pure ACK.
const S_NEW: i16 = -320;
/// (After it, above -176.)
const S_STRIP: i16 = -168;
/// Whether the mapping at [`S_D`] was cut to the packet's own bytes.
const S_CUT: i16 = -144;
const S_LAY: i16 = -160;
const S_NHL: i16 = -152;
/// (The way in.)
const S_DACK: i16 = S_NHL;

const BPF_ADJ_ROOM_NET: i32 = 0;
const BPF_F_ADJ_ROOM_FIXED_GSO: i32 = 1;
const BPF_F_ADJ_ROOM_NO_CSUM_RESET: i32 = 1 << 5;

/// The first 4 bytes of the options as the program loads them.
const fn word(b: [u8; 4]) -> u32 {
    u32::from_le_bytes(b)
}

/// DSS with a data ACK and a mapping, of 64 bits both.
const DSS_28: u32 = word([0x1e, 0x1a, 0x20, 0x0f]);
/// DSS with a data ACK of 32 bits and a mapping of 64.
const DSS_24: u32 = word([0x1e, 0x16, 0x20, 0x0d]);
/// DSS with a data ACK of 64 bits alone.
const DSS_ACK: u32 = word([0x1e, 0x0c, 0x20, 0x03]);
/// DATA_FIN in it.
const DSS_FIN: u32 = word([0, 0, 0, 0x10]);

fn offset(h: &Headers) -> i32 {
    if h.l3 { 0 } else { ETH }
}

/// Done with the packet: on to the send limit of its tunnel (`limit`,
/// [`super::limit`]: it counts what leaves), else to the filters after ours.
/// A packet of a leg meets no other block of the program: all of them are
/// for the tunnel packets, and the redirect of a lane device leaves the
/// legs' alone.
fn pass(a: &mut Asm, limit: Option<Label>) {
    if let Some(limit) = limit {
        a.ja(limit);
        return;
    }
    a.movi(R0, TC_ACT_UNSPEC);
    a.exit();
}

/// r0 = the entry of the key at [`S_K`].
fn lookup(a: &mut Asm) {
    a.ld_map_fd(R1, MAP_HDR);
    a.mov(R2, R10);
    a.alui(ADD, R2, i32::from(S_K));
    a.call(MAP_LOOKUP_ELEM);
}

/// One more in the counter at `at` of the entry in r9 (r2 used).
fn bump(a: &mut Asm, at: i16) {
    a.ldx(Size::DW, R2, R9, at);
    a.alui(ADD, R2, 1);
    a.stx(Size::DW, R9, at, R2);
}

/// The new entry at [`S_NEW`], all 0.
fn clear_new(a: &mut Asm) {
    for at in (0..VALUE_LEN as i16).step_by(8) {
        a.sti(Size::DW, R10, S_NEW + at, 0);
    }
}

/// The new entry into the map; on to `failed` where it does not take it.
fn insert_new(a: &mut Asm, failed: Label) {
    a.ld_map_fd(R1, MAP_HDR);
    a.mov(R2, R10);
    a.alui(ADD, R2, i32::from(S_K));
    a.mov(R3, R10);
    a.alui(ADD, R3, i32::from(S_NEW));
    a.movi(R4, 0);
    a.call(MAP_UPDATE_ELEM);
    a.jmpi(JNE, R0, 0, failed);
}

/// `to` = the 64-bit number nearest to that in `near` whose low half is
/// that of `low` (which changes).
fn expand(a: &mut Asm, low: u8, near: u8) {
    a.alu32(SUB, low, near);
    a.alui(LSH, low, 32);
    a.alui(ARSH, low, 32);
    a.alu(ADD, low, near);
}

/// `hi` (the high half of the offset) and `delta_hi` become [`check`] with
/// the first sequence number in `isn`, in `isn` (all three change).
fn check_of(a: &mut Asm, isn: u8, hi: u8, delta_hi: u8) {
    a.alu32(ADD, isn, hi);
    a.alu32i(MUL, isn, CHECK_A);
    a.alu32i(MUL, delta_hi, CHECK_B);
    a.alu32(ADD, isn, delta_hi);
    a.alui(RSH, isn, 16);
}

/// The checksum of the IP header at `at` of the stack into it (r2, r3
/// used).
fn ip_checksum(a: &mut Asm, at: i16) {
    a.sti(Size::H, R10, at + 10, 0);
    a.ldx(Size::W, R2, R10, at);
    for k in [4, 8, 12, 16] {
        a.ldx(Size::W, R3, R10, at + k);
        a.alu(ADD, R2, R3);
    }
    a.mov(R3, R2);
    a.alui(RSH, R3, 32);
    a.zext32(R2);
    a.alu(ADD, R2, R3);
    for _ in 0..3 {
        a.mov(R3, R2);
        a.alui(RSH, R3, 16);
        a.alui(AND, R2, 0xffff);
        a.alu(ADD, R2, R3);
    }
    a.alui(XOR, R2, 0xffff);
    a.stx(Size::H, R10, at + 10, R2);
}

/// `bpf_skb_adjust_room` after the IP header by what r2 says.
fn adjust(a: &mut Asm, failed: Label) {
    a.mov(R1, R6);
    a.movi(R3, BPF_ADJ_ROOM_NET);
    a.movi(R4, BPF_F_ADJ_ROOM_FIXED_GSO | BPF_F_ADJ_ROOM_NO_CSUM_RESET);
    a.call(SKB_ADJUST_ROOM);
    a.jmpi(JNE, R0, 0, failed);
}

/// `len` bytes of the stack from `from` into the packet at `at`.
fn store(a: &mut Asm, at: i32, from: i16, len: i32, failed: Label) {
    a.mov(R1, R6);
    a.movi(R2, at);
    a.mov(R3, R10);
    a.alui(ADD, R3, i32::from(from));
    a.movi(R4, len);
    a.movi(R5, 0);
    a.call(SKB_STORE_BYTES);
    a.jmpi(JNE, R0, 0, failed);
}

/// `dst` = the token for the peer: which high half of its `delta` this box
/// knows (the entry in r9).
fn token(a: &mut Asm, dst: u8) {
    let none = a.label();
    a.ldx(Size::DW, dst, R9, E_RX);
    a.jmpi(JEQ, dst, 0, none);
    a.alui(ADD, dst, -1);
    a.alui(AND, dst, 3);
    a.alui(OR, dst, 4);
    a.bind(none);
}

/// `addr` (its low 20 bits the data, in host order) becomes the address of
/// the range with the index in `index` (which changes), as on the wire.
fn address(a: &mut Asm, addr: u8, index: u8) {
    a.alui(LSH, index, 20);
    a.alu(OR, addr, index);
    a.alu32i(OR, addr, NET_BITS);
    a.swap32(addr);
}

/// The ports at `h` + 20 from the direction and lane in `way` (which
/// changes) and the other port (as on the wire) in `other` (r0 used).
fn ports(a: &mut Asm, h: i16, way: u8, other: u8) {
    let here = a.label();
    let done = a.label();
    a.mov(R0, way);
    a.alui(AND, R0, 3);
    a.alui(ADD, R0, i32::from(PORT_FIRST));
    a.swap16(R0);
    a.jmpi(JGT, way, 3, here);
    a.stx(Size::H, R10, h + 20, R0);
    a.stx(Size::H, R10, h + 22, other);
    a.ja(done);
    a.bind(here);
    a.stx(Size::H, R10, h + 20, other);
    a.stx(Size::H, R10, h + 22, R0);
    a.bind(done);
}

/// The mapping of the data packet whose headers are at [`S_H`] and whose
/// first byte has the offset in r7: the option onto [`S_D`], its length to
/// [`S_STRIP`], whether this packet has the DATA_FIN to [`S_FIN`], and in
/// r5 where in its mapping the packet starts. On to `none` where it has
/// none the kernel writes on an established subflow.
fn mapping(a: &mut Asm, off: i32, none: Label) {
    // (Both written in any case, though read only where there is a mapping:
    // without CAP_PERFMON the verifier follows a branch also the way the
    // processor may guess it, and kernel 6.6 refuses what is not written
    // there.)
    a.sti(Size::DW, R10, S_STRIP, 0);
    for at in (0..28).step_by(4) {
        a.sti(Size::W, R10, S_D + at, 0);
    }
    // The option, last in the header (one block of SACK may come before
    // it): its last 24 bytes lie at the same place either way.
    let wide = a.label();
    let narrow = a.label();
    let dss = a.label();
    a.ldx(Size::DW, R2, R10, S_HL);
    for (hl, to) in [(68, wide), (80, wide), (64, narrow), (76, narrow)] {
        a.jmpi(JEQ, R2, hl, to);
    }
    a.ja(none);
    for (label, strip, what) in [(wide, 28, DSS_28), (narrow, 24, DSS_24)] {
        let at = S_D + 28 - i16::try_from(strip).unwrap_or(28);
        a.bind(label);
        a.alui(ADD, R2, off - strip);
        load_at(a, at, strip, none);
        a.ldx(Size::W, R2, R10, at);
        a.mov(R3, R2);
        a.alu32i(AND, R2, !DSS_FIN);
        a.jmp32i(JNE, R2, what, none);
        a.alui(RSH, R3, 28);
        a.alui(AND, R3, 1);
        a.stx(Size::DW, R10, S_FIN, R3);
        a.movi(R2, strip);
        a.stx(Size::DW, R10, S_STRIP, R2);
        if strip == 28 {
            a.ja(dss);
        }
    }
    a.bind(dss);
    a.ldx(Size::H, R2, R10, S_D + 26);
    a.jmpi(JNE, R2, 0x0101, none);
    a.ldx(Size::H, R3, R10, S_D + 24);
    a.swap16(R3);
    a.jmpi(JEQ, R3, 0, none);
    a.ldx(Size::W, R4, R10, S_D + 20);
    a.swap32(R4);
    a.jmpi(JEQ, R4, 0, none);
    // r5: where in its mapping the packet starts. All of it lies there.
    a.mov(R5, R7);
    a.alu32(SUB, R5, R4);
    a.jmpi(JGT, R5, 0xffff, none);
    a.ldx(Size::DW, R2, R10, S_FIN);
    a.alu(SUB, R3, R2);
    a.ldx(Size::DW, R2, R10, S_PAY);
    a.alu(ADD, R2, R5);
    a.jmp(JGT, R2, R3, none);
    // (DATA_FIN goes with the last byte of the mapping.)
    let last = a.label();
    a.jmp(JEQ, R2, R3, last);
    a.movi(R2, 0);
    a.stx(Size::DW, R10, S_FIN, R2);
    a.bind(last);
}

/// Cuts the mapping at [`S_D`] to the bytes of the packet itself (after
/// [`mapping`]; see the module doc); on to `same` where it is that already.
fn own_mapping(a: &mut Asm, same: Label) {
    let cut = a.label();
    let narrow = a.label();
    let fin = a.label();
    a.ldx(Size::DW, R3, R10, S_PAY);
    a.ldx(Size::DW, R2, R10, S_FIN);
    a.alu(ADD, R3, R2);
    a.swap16(R3);
    a.jmpi(JNE, R5, 0, cut);
    a.ldx(Size::H, R2, R10, S_D + 24);
    a.jmp(JEQ, R2, R3, same);
    a.bind(cut);
    a.stx(Size::H, R10, S_D + 24, R3);
    a.mov(R2, R7);
    a.swap32(R2);
    a.stx(Size::W, R10, S_D + 20, R2);
    a.ldx(Size::DW, R2, R10, S_D + 12);
    a.swap64(R2);
    a.alu(ADD, R2, R5);
    a.swap64(R2);
    a.stx(Size::DW, R10, S_D + 12, R2);
    a.ldx(Size::DW, R2, R10, S_FIN);
    a.jmpi(JNE, R2, 0, fin);
    a.ldx(Size::DW, R2, R10, S_STRIP);
    a.jmpi(JEQ, R2, 24, narrow);
    for at in [S_D, S_D + 4] {
        if at != S_D {
            a.bind(narrow);
        }
        a.ldx(Size::W, R2, R10, at);
        a.alu32i(AND, R2, !DSS_FIN);
        a.stx(Size::W, R10, at, R2);
        if at == S_D {
            a.ja(fin);
        }
    }
    a.bind(fin);
}

/// The option at [`S_D`] back into the packet; on to `done` in any case.
fn put_mapping(a: &mut Asm, off: i32, done: Label) {
    let narrow = a.label();
    a.ldx(Size::DW, R2, R10, S_HL);
    a.ldx(Size::DW, R3, R10, S_STRIP);
    a.jmpi(JEQ, R3, 24, narrow);
    for strip in [28, 24] {
        if strip == 24 {
            a.bind(narrow);
        }
        a.mov(R1, R6);
        a.alui(ADD, R2, off - strip);
        a.mov(R3, R10);
        a.alui(ADD, R3, i32::from(S_D) + 28 - strip);
        a.movi(R4, strip);
        a.movi(R5, 0);
        a.call(SKB_STORE_BYTES);
        a.ja(done);
    }
}

/// The way out (r6 the skb): first in the program of a network's WireGuard
/// device and of its lane devices. Packets of no leg go on to `next`; those
/// of a leg leave from here, without the option, or stamped, or as they
/// are, on to `limit` where there is one; one half rewritten goes to `drop`
/// (counted with `count`), and so does a fragment among short ones. No code
/// without peers.
pub(super) fn emit_out(
    a: &mut Asm,
    access: Access,
    h: &Headers,
    count: bool,
    limit: Option<Label>,
    next: Label,
    drop: Label,
) {
    if h.peers.is_empty() {
        return;
    }
    let off = offset(h);
    let lane = a.label();
    let peer = a.label();
    let as_is = a.label();
    let syn = a.label();
    let ack = a.label();
    let whole = a.label();
    let stamp = a.label();
    let stamp_new = a.label();
    let failed = a.label();

    // IPv4 without options, TCP, at most the first one of fragments, from this
    // box to a peer, from or to the port of a lane.
    a.ldx(Size::W, R2, R6, SKB_PROTOCOL);
    a.jmpi(JNE, R2, be16(0x0800), next);
    let b = read(a, access, (off, 24), S_H, R5, next);
    b.ldx(a, Size::B, R2, 9);
    a.jmpi(JNE, R2, 6, next);
    b.ldx(a, Size::B, R2, 0);
    a.jmpi(JNE, R2, 0x45, next);
    b.ldx(a, Size::H, R2, 6);
    a.alui(AND, R2, be16(0x1fff));
    a.jmpi(JNE, R2, 0, next);
    b.ldx(a, Size::W, R2, 12);
    a.jmp32i(JNE, R2, u32::from_ne_bytes(h.own.octets()), next);
    // r8: the direction (4: to the lane's port) and the lane.
    b.ldx(a, Size::H, R2, 20);
    a.swap16(R2);
    a.alui(SUB, R2, i32::from(PORT_FIRST));
    a.movi(R8, 0);
    a.jmpi(JLT, R2, 4, lane);
    b.ldx(a, Size::H, R2, 22);
    a.swap16(R2);
    a.alui(SUB, R2, i32::from(PORT_FIRST));
    a.movi(R8, 4);
    a.jmpi(JGE, R2, 4, next);
    a.bind(lane);
    a.alu(OR, R8, R2);
    b.ldx(a, Size::W, R2, 16);
    for (addr, index) in &h.peers {
        let other = a.label();
        a.jmp32i(JNE, R2, u32::from_ne_bytes(addr.octets()), other);
        a.movi(R9, i32::from(*index));
        a.ja(peer);
        a.bind(other);
    }
    a.ja(next);
    a.bind(peer);
    a.stx(Size::DW, R10, S_IDX, R9);
    load_bytes(a, off, 40, S_H, as_is);
    // The key; r7 the sequence number.
    a.ldx(Size::W, R2, R10, S_H + 16);
    a.stx(Size::W, R10, S_K, R2);
    a.ldx(Size::W, R2, R10, S_H + 20);
    a.stx(Size::W, R10, S_K + 4, R2);
    a.ldx(Size::W, R7, R10, S_H + 24);
    a.swap32(R7);
    // (The urgent pointer is ours only where TCP does not use it.)
    a.ldx(Size::H, R2, R10, S_H + 38);
    a.jmpi(JNE, R2, 0, as_is);
    a.ldx(Size::B, R2, R10, S_H + 33);
    a.mov(R3, R2);
    a.alui(AND, R3, URG);
    a.jmpi(JNE, R3, 0, as_is);
    a.alui(AND, R2, SYN);
    a.jmpi(JNE, R2, 0, syn);
    // r9: the entry, both first sequence numbers known.
    lookup(a);
    a.jmpi(JEQ, R0, 0, as_is);
    a.mov(R9, R0);
    a.ldx(Size::W, R2, R9, E_IN);
    a.alui(AND, R2, IN_HAVE);
    a.jmpi(JEQ, R2, 0, as_is);
    a.ldx(Size::W, R2, R9, E_OUT);
    a.jmpi(JEQ, R2, 0, as_is);
    // The headers' length, the payload's.
    a.ldx(Size::B, R2, R10, S_H + 32);
    a.alui(RSH, R2, 4);
    a.alui(LSH, R2, 2);
    a.alui(ADD, R2, 20);
    a.stx(Size::DW, R10, S_HL, R2);
    a.ldx(Size::W, R3, R6, SKB_LEN);
    if off != 0 {
        a.alui(SUB, R3, off);
    }
    a.jmp(JLT, R3, R2, as_is);
    a.alu(SUB, R3, R2);
    a.stx(Size::DW, R10, S_PAY, R3);
    a.jmpi(JEQ, R3, 0, ack);

    // Data. r7: the offset of its first byte in the subflow, in 64 bits.
    a.ldx(Size::DW, R4, R9, E_OSEQ);
    a.ldx(Size::W, R2, R9, E_OWN);
    a.alu32(SUB, R7, R2);
    expand(a, R7, R4);
    // Sent before?
    let fresh = a.label();
    a.movi(R2, 0);
    a.jmp(JSLE, R4, R7, fresh);
    a.movi(R2, 1);
    a.bind(fresh);
    a.stx(Size::DW, R10, S_RTX, R2);
    let old = a.label();
    a.ldx(Size::DW, R3, R10, S_PAY);
    a.alu(ADD, R3, R7);
    a.jmp(JSLE, R3, R4, old);
    a.stx(Size::DW, R9, E_OSEQ, R3);
    a.bind(old);
    // Whole for good: only what was sent before that, and after others left
    // without the option, is touched.
    let sound = a.label();
    let map = a.label();
    a.ldx(Size::W, R2, R9, E_IN);
    a.alui(AND, R2, IN_BROKEN);
    a.jmpi(JEQ, R2, 0, sound);
    a.ldx(Size::DW, R2, R9, E_N_OUT);
    a.jmpi(JEQ, R2, 0, as_is);
    let set = a.label();
    a.ldx(Size::DW, R2, R9, E_OCUT);
    a.jmpi(JNE, R2, 0, set);
    a.mov(R2, R4);
    a.stx(Size::DW, R9, E_OCUT, R2);
    a.bind(set);
    a.jmp(JSLE, R2, R7, as_is);
    a.ja(map);
    // Since when the peer owes an answer.
    a.bind(sound);
    a.ldx(Size::DW, R2, R9, E_IN_NS);
    a.ldx(Size::DW, R3, R9, E_OUT_NS);
    a.jmp(JGT, R3, R2, map);
    a.call(KTIME_GET_NS);
    a.stx(Size::DW, R9, E_OUT_NS, R0);
    a.bind(map);
    // A fragment (see the module doc): not where the peer gives these bytes
    // the mapping of their own packet.
    let one = a.label();
    a.ldx(Size::H, R2, R10, S_H + 6);
    a.alui(AND, R2, be16(MORE_FRAGMENTS));
    a.jmpi(JEQ, R2, 0, one);
    a.ldx(Size::W, R2, R9, E_IN);
    a.alui(AND, R2, IN_RESTORES | IN_BROKEN);
    a.jmpi(JEQ, R2, 0, as_is);
    a.ja(drop);
    a.bind(one);
    a.sti(Size::DW, R10, S_CUT, 0);
    mapping(a, off, whole);
    a.ldx(Size::DW, R2, R10, S_D + 12);
    a.swap64(R2);
    a.alu(ADD, R2, R5);
    a.stx(Size::DW, R9, E_DREF, R2);
    a.alu(SUB, R2, R7);
    a.stx(Size::DW, R10, S_DELTA, R2);
    let same = a.label();
    own_mapping(a, same);
    a.sti(Size::DW, R10, S_CUT, 1);
    a.bind(same);
    // The peer restores; nothing unusual in the headers.
    a.ldx(Size::W, R3, R9, E_IN);
    a.alui(AND, R3, IN_RESTORES | IN_BROKEN);
    a.jmpi(JNE, R3, IN_RESTORES, whole);
    a.ldx(Size::B, R3, R10, S_H + 32);
    a.alui(AND, R3, 0x0f);
    a.jmpi(JNE, R3, 0, whole);
    a.ldx(Size::B, R3, R10, S_H + 33);
    a.alui(AND, R3, 0xff & !(PSH | FIN | ECE_CWR));
    a.jmpi(JNE, R3, ACK, whole);
    a.ldx(Size::B, R3, R10, S_H + 1);
    a.alui(AND, R3, 0xfc);
    a.jmpi(JNE, R3, 0, whole);
    a.ldx(Size::W, R3, R6, SKB_GSO_SEGS);
    a.jmpi(JGT, R3, SEGS_MAX, whole);
    a.ldx(Size::DW, R3, R10, S_PAY);
    a.jmpi(JGT, R3, 0xffff - 80, whole);
    // r2: the high half of delta. The first packet of a higher one goes by
    // itself: the peer learns it there.
    let by_itself = a.label();
    let build = a.label();
    a.ldx(Size::DW, R2, R10, S_DELTA);
    a.alui(RSH, R2, 32);
    // (A block that goes past 4 GB of the subflow says so, by itself: the
    // check of all its segments is that of its first byte.)
    a.ldx(Size::DW, R3, R10, S_PAY);
    a.alu(ADD, R3, R7);
    a.alui(ADD, R3, -1);
    a.alui(RSH, R3, 32);
    a.mov(R4, R7);
    a.alui(RSH, R4, 32);
    a.alu(SUB, R3, R4);
    a.stx(Size::DW, R10, S_Y, R3);
    a.mov(R5, R3);
    a.mov(R3, R2);
    a.alui(ADD, R3, 1);
    a.ldx(Size::DW, R4, R9, E_TX);
    let known = a.label();
    a.jmp(JLE, R3, R4, known);
    a.stx(Size::DW, R9, E_TX, R3);
    a.ja(by_itself);
    a.bind(known);
    // With the data ACK: the first time sent, the option had one in 64
    // bits, and the peer knows this high half (no higher one was sent,
    // which it would know instead).
    a.jmp(JNE, R3, R4, by_itself);
    a.jmpi(JNE, R5, 0, by_itself);
    a.ldx(Size::DW, R5, R10, S_STRIP);
    a.jmpi(JNE, R5, 28, by_itself);
    a.ldx(Size::DW, R5, R10, S_RTX);
    a.jmpi(JNE, R5, 0, by_itself);
    a.ldx(Size::W, R5, R9, E_IN);
    a.alui(RSH, R5, IN_TOKEN);
    a.alui(AND, R5, 7);
    a.mov(R3, R2);
    a.alui(AND, R3, 3);
    a.alui(OR, R3, 4);
    a.jmp(JNE, R5, R3, by_itself);
    a.ldx(Size::DW, R2, R10, S_D + 4);
    a.swap64(R2);
    a.mov(R3, R2);
    a.alui(RSH, R3, 32);
    a.alui(AND, R3, (1 << Y_BITS) - 1);
    a.stx(Size::DW, R10, S_Y, R3);
    a.zext32(R2);
    a.stx(Size::DW, R10, S_X, R2);
    a.movi(R2, WITH_ACK);
    a.stx(Size::DW, R10, S_LAY, R2);
    a.ja(build);
    a.bind(by_itself);
    a.stx(Size::DW, R10, S_X, R2);
    a.movi(R2, 0);
    a.stx(Size::DW, R10, S_LAY, R2);
    let large = a.label();
    a.ldx(Size::W, R3, R6, SKB_GSO_SIZE);
    a.jmpi(JNE, R3, 0, large);
    a.ldx(Size::DW, R3, R10, S_PAY);
    a.jmpi(JLE, R3, SMALL, whole);
    a.bind(large);
    a.ldx(Size::DW, R3, R10, S_RTX);
    a.jmpi(JEQ, R3, 0, build);
    a.call(KTIME_GET_NS);
    a.ldx(Size::DW, R2, R9, E_OUT_NS);
    a.alu(SUB, R0, R2);
    a.ld_imm64(R2, SILENT_NS);
    a.jmp(JSGT, R0, R2, whole);

    // The headers, in place.
    a.bind(build);
    a.ldx(Size::DW, R2, R10, S_DELTA);
    a.zext32(R2);
    a.mov(R3, R2);
    a.alui(RSH, R3, 12);
    a.ldx(Size::W, R4, R9, E_IN);
    a.alui(RSH, R4, IN_IDX);
    a.alui(AND, R4, 0x7f);
    address(a, R3, R4);
    a.stx(Size::W, R10, S_H + 12, R3);
    let here = a.label();
    let other = a.label();
    a.jmpi(JGT, R8, 3, here);
    a.ldx(Size::H, R3, R10, S_H + 22);
    a.ja(other);
    a.bind(here);
    a.ldx(Size::H, R3, R10, S_H + 20);
    a.bind(other);
    a.stx(Size::H, R10, S_H + 22, R3);
    a.alui(RSH, R2, DELTA_TCP);
    a.alui(AND, R2, (1 << DELTA_PORT) - 1);
    a.alui(LSH, R2, DELTA_AT);
    a.mov(R4, R8);
    a.alui(LSH, R4, 13);
    a.alu(OR, R2, R4);
    a.swap16(R2);
    a.stx(Size::H, R10, S_H + 20, R2);
    a.ldx(Size::DW, R2, R10, S_X);
    a.mov(R3, R2);
    a.alui(RSH, R3, 12);
    a.ldx(Size::DW, R4, R10, S_IDX);
    address(a, R3, R4);
    a.stx(Size::W, R10, S_H + 16, R3);
    a.mov(R3, R2);
    a.alui(RSH, R3, 4);
    a.stx(Size::B, R10, S_H + 8, R3);
    a.alui(AND, R2, 0x0f);
    a.alui(LSH, R2, 4);
    a.ldx(Size::B, R3, R10, S_H + 33);
    a.mov(R4, R3);
    a.alui(AND, R4, PSH);
    a.alu(OR, R2, R4);
    a.alui(OR, R3, PSH);
    a.stx(Size::B, R10, S_H + 33, R3);
    a.ldx(Size::DW, R3, R10, S_FIN);
    a.alui(LSH, R3, 2);
    a.alu(OR, R2, R3);
    a.ldx(Size::B, R3, R10, S_H + 1);
    a.alu(OR, R2, R3);
    a.stx(Size::B, R10, S_H + 1, R2);
    token(a, R2);
    a.alui(LSH, R2, 13);
    a.ldx(Size::DW, R3, R10, S_LAY);
    a.alui(LSH, R3, LAYOUT_AT);
    a.alu(OR, R2, R3);
    a.ldx(Size::DW, R3, R10, S_Y);
    a.alui(LSH, R3, 6);
    a.alu(OR, R2, R3);
    a.swap16(R2);
    a.stx(Size::H, R10, S_H + 4, R2);
    a.sti(Size::H, R10, S_H + 6, be16(0x4000));
    a.ldx(Size::DW, R2, R10, S_HL);
    a.ldx(Size::DW, R3, R10, S_STRIP);
    a.alu(SUB, R2, R3);
    a.stx(Size::DW, R10, S_NHL, R2);
    a.ldx(Size::DW, R3, R10, S_PAY);
    a.alu(ADD, R3, R2);
    a.swap16(R3);
    a.stx(Size::H, R10, S_H + 2, R3);
    a.alui(ADD, R2, -20);
    a.alui(LSH, R2, 2);
    a.ldx(Size::DW, R3, R10, S_DELTA);
    a.alui(AND, R3, (1 << DELTA_TCP) - 1);
    a.alu(OR, R2, R3);
    a.stx(Size::B, R10, S_H + 32, R2);
    a.ldx(Size::W, R2, R9, E_OWN);
    a.mov(R3, R7);
    a.alui(RSH, R3, 32);
    a.ldx(Size::DW, R4, R10, S_DELTA);
    a.alui(RSH, R4, 32);
    check_of(a, R2, R3, R4);
    a.swap16(R2);
    a.stx(Size::H, R10, S_H + 38, R2);
    ip_checksum(a, S_H);
    let sack = a.label();
    a.ldx(Size::DW, R2, R10, S_NHL);
    a.jmpi(JEQ, R2, 52, sack);
    for hl in [40, 52] {
        if hl == 52 {
            a.bind(sack);
            load_bytes(a, off + 40, 12, S_H + 40, stamp);
        }
        a.ldx(Size::DW, R3, R10, S_STRIP);
        a.movi(R2, 0);
        a.alu(SUB, R2, R3);
        adjust(a, stamp);
        store(a, off, S_H, hl, failed);
        let done = a.label();
        bump(a, E_N_OUT);
        a.ldx(Size::DW, R2, R10, S_LAY);
        a.jmpi(JNE, R2, 0, done);
        bump(a, E_N_OUT_SELF);
        a.bind(done);
        pass(a, limit);
    }

    // A pure ACK: nothing but the data ACK, and SACK before it.
    a.bind(ack);
    a.ldx(Size::W, R3, R9, E_IN);
    a.alui(AND, R3, IN_RESTORES | IN_BROKEN);
    a.jmpi(JNE, R3, IN_RESTORES, stamp);
    a.ldx(Size::B, R3, R10, S_H + 33);
    a.jmpi(JNE, R3, ACK, stamp);
    a.ldx(Size::B, R3, R10, S_H + 1);
    a.jmpi(JNE, R3, 0, stamp);
    a.ldx(Size::B, R3, R10, S_H + 32);
    a.alui(AND, R3, 0x0f);
    a.jmpi(JNE, R3, 0, stamp);
    let blocks: Vec<(i32, Label)> = (0..4).map(|n| (n, a.label())).collect();
    let short = a.label();
    // (As many blocks as there may be: the verifier follows also the ways
    // that store more than were read.)
    for at in [32, 40, 48] {
        a.sti(Size::DW, R10, S_NEW + at, 0);
    }
    a.ldx(Size::DW, R2, R10, S_HL);
    for (n, label) in &blocks {
        a.jmpi(JEQ, R2, ack_len(*n), *label);
    }
    a.ja(stamp);
    for (n, label) in &blocks {
        a.bind(*label);
        if *n > 0 {
            load_bytes(a, off + 40, 4, S_D, stamp);
            a.ldx(Size::W, R2, R10, S_D);
            a.jmp32i(JNE, R2, sack_word(*n), stamp);
            load_bytes(a, off + 44, 8 * n, S_NEW + 32, stamp);
        }
        load_bytes(a, off + ack_len(*n) - 12, 12, S_D + 4, stamp);
        a.movi(R7, 8 * n);
        if *n < 3 {
            a.ja(short);
        }
    }
    a.bind(short);
    a.ldx(Size::W, R2, R10, S_D + 4);
    a.jmp32i(JNE, R2, DSS_ACK, stamp);
    a.sti(Size::B, R10, S_NEW, 0x45);
    token(a, R2);
    a.alui(LSH, R2, 5);
    a.stx(Size::B, R10, S_NEW + 1, R2);
    a.mov(R2, R7);
    a.alui(ADD, R2, 32);
    a.swap16(R2);
    a.stx(Size::H, R10, S_NEW + 2, R2);
    a.ldx(Size::W, R2, R10, S_H + 24);
    a.stx(Size::W, R10, S_NEW + 4, R2);
    a.mov(R2, R8);
    a.alui(OR, R2, i32::from(VERSION) << 4);
    a.stx(Size::B, R10, S_NEW + 8, R2);
    a.sti(Size::B, R10, S_NEW + 9, i32::from(ACK_PROTO));
    a.ldx(Size::H, R2, R10, S_H + 34);
    a.stx(Size::H, R10, S_NEW + 10, R2);
    a.ldx(Size::W, R2, R10, S_D + 8);
    a.swap32(R2);
    a.mov(R3, R2);
    a.alui(RSH, R3, 12);
    a.ldx(Size::W, R4, R9, E_IN);
    a.alui(RSH, R4, IN_IDX);
    a.alui(AND, R4, 0x7f);
    address(a, R3, R4);
    a.stx(Size::W, R10, S_NEW + 12, R3);
    a.alui(AND, R2, 0xfff);
    a.ldx(Size::DW, R4, R10, S_IDX);
    address(a, R2, R4);
    a.stx(Size::W, R10, S_NEW + 16, R2);
    a.sti(Size::H, R10, S_NEW + 20, 0);
    let here = a.label();
    let other = a.label();
    a.jmpi(JGT, R8, 3, here);
    a.ldx(Size::H, R2, R10, S_H + 22);
    a.ja(other);
    a.bind(here);
    a.ldx(Size::H, R2, R10, S_H + 20);
    a.bind(other);
    a.stx(Size::H, R10, S_NEW + 22, R2);
    a.ldx(Size::W, R2, R10, S_H + 28);
    a.stx(Size::W, R10, S_NEW + 24, R2);
    a.ldx(Size::W, R2, R10, S_D + 12);
    a.stx(Size::W, R10, S_NEW + 28, R2);
    // Down to 24 bytes and up again: the kernel forgets the checksum still
    // to be computed only where more than the IP header's 20 bytes go; else
    // it would write it into the fields here.
    a.ldx(Size::DW, R3, R10, S_HL);
    a.movi(R2, 24);
    a.alu(SUB, R2, R3);
    adjust(a, stamp);
    a.mov(R2, R7);
    a.alui(ADD, R2, 8);
    adjust(a, failed);
    let stores: Vec<(i32, Label)> = (1..4).map(|n| (n, a.label())).collect();
    for (n, label) in &stores {
        a.jmpi(JEQ, R7, 8 * n, *label);
    }
    let sent = a.label();
    store(a, off, S_NEW, 32, failed);
    a.ja(sent);
    for (n, label) in &stores {
        a.bind(*label);
        store(a, off, S_NEW, 32 + 8 * n, failed);
        if *n < 3 {
            a.ja(sent);
        }
    }
    a.bind(sent);
    bump(a, E_N_OUT_ACK);
    pass(a, limit);

    // A SYN: a new entry, or (again) the one it has.
    a.bind(syn);
    let answer = a.label();
    let new = a.label();
    a.ldx(Size::B, R2, R10, S_H + 33);
    a.alui(AND, R2, ACK);
    a.jmpi(JNE, R2, 0, answer);
    lookup(a);
    a.jmpi(JEQ, R0, 0, new);
    a.ldx(Size::W, R2, R0, E_OUT);
    a.jmpi(JEQ, R2, 0, new);
    a.ldx(Size::W, R2, R0, E_OWN);
    a.jmp(JEQ, R2, R7, stamp_new);
    a.bind(new);
    clear_new(a);
    a.stx(Size::W, R10, S_NEW + E_OWN, R7);
    a.sti(Size::W, R10, S_NEW + E_OUT, 1);
    insert_new(a, as_is);
    a.ja(stamp_new);
    // The answer to one: this box's number into its entry.
    a.bind(answer);
    let numbered = a.label();
    let plain = a.label();
    lookup(a);
    a.jmpi(JEQ, R0, 0, as_is);
    a.mov(R9, R0);
    a.ldx(Size::W, R2, R9, E_IN);
    a.alui(AND, R2, IN_HAVE | IN_BROKEN);
    a.jmpi(JNE, R2, IN_HAVE, as_is);
    timestamps(a, off, plain, as_is);
    a.bind(plain);
    a.ldx(Size::W, R2, R9, E_OUT);
    a.jmpi(JEQ, R2, 0, numbered);
    a.ldx(Size::W, R2, R9, E_OWN);
    a.jmp(JEQ, R2, R7, stamp_new);
    a.bind(numbered);
    a.stx(Size::W, R9, E_OWN, R7);
    a.movi(R2, 0);
    a.stx(Size::DW, R9, E_OSEQ, R2);
    a.movi(R2, 1);
    a.stx(Size::W, R9, E_OUT, R2);
    a.ja(stamp_new);

    a.bind(whole);
    let small = a.label();
    let by_size = a.label();
    a.ldx(Size::W, R2, R9, E_IN);
    a.alui(AND, R2, IN_BROKEN);
    a.jmpi(JNE, R2, 0, small);
    bump(a, E_N_OUT_WHOLE);
    a.ldx(Size::W, R2, R6, SKB_GSO_SIZE);
    a.jmpi(JNE, R2, 0, by_size);
    a.ldx(Size::DW, R2, R10, S_PAY);
    a.bind(by_size);
    a.jmpi(JLE, R2, SMALL, small);
    bump(a, E_N_OUT_BIG);
    a.bind(small);
    a.ldx(Size::DW, R2, R10, S_CUT);
    a.jmpi(JEQ, R2, 0, stamp);
    a.ldx(Size::DW, R2, R9, E_N_OUT);
    a.jmpi(JEQ, R2, 0, stamp);
    put_mapping(a, off, stamp);
    // (None on a subflow that goes whole for good: the peer shall do so too.)
    a.bind(stamp);
    let put = a.label();
    a.ldx(Size::W, R2, R9, E_IN);
    a.alui(AND, R2, IN_BROKEN);
    a.jmpi(JNE, R2, 0, as_is);
    token(a, R7);
    a.ja(put);
    a.bind(stamp_new);
    a.movi(R7, 0);
    a.bind(put);
    a.alui(LSH, R7, 9);
    a.alui(OR, R7, i32::from(VERSION) << 12);
    a.ldx(Size::DW, R2, R10, S_IDX);
    a.alui(LSH, R2, 2);
    a.alu(OR, R7, R2);
    a.swap16(R7);
    a.stx(Size::H, R10, S_K, R7);
    store(a, off + 38, S_K, 2, as_is);
    a.bind(as_is);
    pass(a, limit);

    a.bind(failed);
    if count {
        super::hookgen::count(a, Count::HeadersFailed);
    }
    a.ja(drop);
}

/// The length of the headers of a pure ACK with `n` blocks of SACK as the
/// kernel writes it.
const fn ack_len(n: i32) -> i32 {
    if n == 0 { 52 } else { 56 + 8 * n }
}

/// The option before the blocks of SACK: two of nothing, its kind and
/// length.
fn sack_word(n: i32) -> u32 {
    word([1, 1, 5, u8::try_from(2 + 8 * n).unwrap_or(0)])
}

/// The answer to a SYN says whether both ends use the timestamps of TCP,
/// which leave no room in the headers for what comes here: on to `with` or
/// `without` (r0 to r4 used).
fn timestamps(a: &mut Asm, off: i32, without: Label, with: Label) {
    load_bytes(a, off + 44, 4, S_D, without);
    a.ldx(Size::W, R2, R10, S_D);
    a.jmp32i(JEQ, R2, word([4, 2, 8, 10]), with);
    a.jmp32i(JEQ, R2, word([1, 1, 8, 10]), with);
    a.ja(without);
}

/// The way in (r6 the skb): first in the program of the devices, after the
/// parts of bundled packets are put together. What is no packet of a leg
/// goes on to `next`; a compressed one goes up as it was sent, or to `drop`
/// (counted with `count`).
pub(super) fn emit_in(
    a: &mut Asm,
    access: Access,
    h: &Headers,
    count: bool,
    next: Label,
    drop: Label,
) {
    let off = offset(h);
    let own = i32::from_ne_bytes(h.own.octets());
    let ours = a.label();
    let bad = a.label();
    let up = a.label();
    a.ldx(Size::W, R2, R6, SKB_PROTOCOL);
    a.jmpi(JNE, R2, be16(0x0800), next);
    let b = read(a, access, (off, 20), S_H, R5, next);
    b.ldx(a, Size::B, R2, 12);
    a.jmpi(JGE, R2, 0xf8, ours);
    b.ldx(a, Size::B, R2, 9);
    a.jmpi(JNE, R2, 6, next);
    b.ldx(a, Size::B, R2, 0);
    a.jmpi(JNE, R2, 0x45, next);
    b.ldx(a, Size::H, R2, 6);
    a.alui(AND, R2, be16(0x3fff));
    a.jmpi(JNE, R2, 0, next);
    if h.peers.is_empty() {
        a.ja(next);
    } else {
        whole_in(a, off, next, up);
    }

    // From here on: restored, or dropped.
    a.bind(ours);
    let short = a.label();
    let peer = a.label();
    b.ldx(a, Size::B, R2, 0);
    a.jmpi(JNE, R2, 0x45, bad);
    // r7: the length.
    b.ldx(a, Size::H, R7, 2);
    a.swap16(R7);
    a.ldx(Size::W, R2, R6, SKB_LEN);
    if off != 0 {
        a.alui(SUB, R2, off);
    }
    a.jmp(JNE, R2, R7, bad);
    b.ldx(a, Size::W, R2, 12);
    a.swap32(R2);
    a.alui(RSH, R2, 20);
    a.alui(AND, R2, 0x7f);
    if h.peers.is_empty() {
        a.ja(bad);
    } else {
        for (addr, index) in &h.peers {
            let other = a.label();
            a.jmpi(JNE, R2, i32::from(*index), other);
            a.movi(R9, i32::from_ne_bytes(addr.octets()));
            a.ja(peer);
            a.bind(other);
        }
        a.ja(bad);
        a.bind(peer);
        a.stx(Size::W, R10, S_K, R9);
        b.ldx(a, Size::B, R2, 9);
        a.jmpi(JEQ, R2, i32::from(ACK_PROTO), short);
        a.jmpi(JNE, R2, 6, bad);
        data_in(a, off, own, up, bad);
        a.bind(short);
        ack_in(a, off, own, up, bad);
        a.bind(up);
        pass(a, None);
    }
    a.bind(bad);
    if count {
        super::hookgen::count(a, Count::HeadersRefused);
    }
    a.ja(drop);
}

/// A whole TCP packet from a peer: where it is of a leg, what it says of
/// its subflow goes into the entry, and a SYN of a box without the format
/// asks for no packets larger than it can take. On to `up`, or to `next`
/// where it is of no leg.
fn whole_in(a: &mut Asm, off: i32, next: Label, up: Label) {
    let leg = a.label();
    load_bytes(a, off, 40, S_H, next);
    for at in [20, 22] {
        a.ldx(Size::H, R2, R10, S_H + at);
        a.swap16(R2);
        a.alui(SUB, R2, i32::from(PORT_FIRST));
        a.jmpi(JLT, R2, 4, leg);
    }
    a.ja(next);
    a.bind(leg);
    a.ldx(Size::W, R2, R10, S_H + 12);
    a.stx(Size::W, R10, S_K, R2);
    a.ldx(Size::H, R2, R10, S_H + 22);
    a.stx(Size::H, R10, S_K + 4, R2);
    a.ldx(Size::H, R2, R10, S_H + 20);
    a.stx(Size::H, R10, S_K + 6, R2);
    a.ldx(Size::W, R7, R10, S_H + 24);
    a.swap32(R7);
    // r8: what the stamp says, as the flags of the entry.
    // (TCP itself uses the pointer: it says nothing.)
    let none = a.label();
    let syn = a.label();
    a.movi(R8, 0);
    a.ldx(Size::B, R2, R10, S_H + 33);
    a.alui(AND, R2, URG);
    a.jmpi(JNE, R2, 0, up);
    a.ldx(Size::H, R2, R10, S_H + 38);
    a.swap16(R2);
    a.mov(R3, R2);
    a.alui(RSH, R3, 12);
    a.jmpi(JNE, R3, i32::from(VERSION), none);
    a.mov(R8, R2);
    a.alui(RSH, R8, 2);
    a.alui(AND, R8, 0x7f);
    a.alui(LSH, R8, IN_IDX);
    a.alui(RSH, R2, 9);
    a.alui(AND, R2, 7);
    a.alui(LSH, R2, IN_TOKEN);
    a.alu(OR, R8, R2);
    a.alui(OR, R8, IN_RESTORES);
    a.bind(none);
    a.ldx(Size::B, R2, R10, S_H + 33);
    a.alui(AND, R2, SYN);
    a.jmpi(JNE, R2, 0, syn);
    lookup(a);
    a.jmpi(JEQ, R0, 0, up);
    a.mov(R9, R0);
    a.ldx(Size::W, R2, R9, E_IN);
    a.alui(AND, R2, IN_HAVE);
    a.jmpi(JEQ, R2, 0, up);
    a.call(KTIME_GET_NS);
    a.stx(Size::DW, R9, E_IN_NS, R0);
    // What the stamp says. None, where there were some before: the programs
    // of the peer are gone, or it goes whole for good; so does this box.
    let known = a.label();
    let without = a.label();
    a.ldx(Size::W, R2, R9, E_IN);
    a.mov(R3, R2);
    a.alui(AND, R3, IN_BROKEN);
    a.jmpi(JNE, R3, 0, known);
    a.jmpi(JEQ, R8, 0, without);
    a.mov(R2, R8);
    a.alui(OR, R2, IN_HAVE);
    a.stx(Size::W, R9, E_IN, R2);
    a.ja(known);
    a.bind(without);
    a.alui(AND, R2, IN_RESTORES);
    a.jmpi(JEQ, R2, 0, known);
    a.ldx(Size::DW, R2, R9, E_ISEQ);
    a.stx(Size::DW, R9, E_ICUT, R2);
    a.movi(R2, IN_HAVE | IN_BROKEN);
    a.stx(Size::W, R9, E_IN, R2);
    a.bind(known);
    // How far the subflow is.
    a.ldx(Size::B, R2, R10, S_H + 32);
    a.alui(RSH, R2, 4);
    a.alui(LSH, R2, 2);
    a.alui(ADD, R2, 20);
    a.stx(Size::DW, R10, S_HL, R2);
    a.ldx(Size::W, R3, R6, SKB_LEN);
    if off != 0 {
        a.alui(SUB, R3, off);
    }
    a.jmp(JSLE, R3, R2, up);
    a.alu(SUB, R3, R2);
    a.stx(Size::DW, R10, S_PAY, R3);
    a.ldx(Size::W, R2, R9, E_ISN);
    a.alu32(SUB, R7, R2);
    a.ldx(Size::DW, R4, R9, E_ISEQ);
    expand(a, R7, R4);
    a.alu(ADD, R3, R7);
    let old = a.label();
    a.jmp(JSLE, R3, R4, old);
    a.stx(Size::DW, R9, E_ISEQ, R3);
    a.bind(old);
    // The mapping of its own bytes: where others come restored, or came so
    // before these.
    let mixed = a.label();
    let sound = a.label();
    a.ldx(Size::W, R2, R9, E_IN);
    a.alui(AND, R2, IN_BROKEN);
    a.jmpi(JEQ, R2, 0, sound);
    a.ldx(Size::DW, R2, R9, E_ICUT);
    a.jmp(JSLE, R2, R7, up);
    a.ja(mixed);
    a.bind(sound);
    a.jmpi(JEQ, R8, 0, up);
    a.bind(mixed);
    mapping(a, off, up);
    own_mapping(a, up);
    put_mapping(a, off, up);

    // A SYN: a new entry (or, again, the one it has).
    a.bind(syn);
    let answer = a.label();
    let new = a.label();
    let clamp = a.label();
    a.ldx(Size::B, R2, R10, S_H + 33);
    a.alui(AND, R2, ACK);
    a.jmpi(JNE, R2, 0, answer);
    lookup(a);
    a.jmpi(JEQ, R0, 0, new);
    a.ldx(Size::W, R2, R0, E_IN);
    a.alui(AND, R2, IN_HAVE);
    a.jmpi(JEQ, R2, 0, new);
    a.ldx(Size::W, R2, R0, E_ISN);
    a.jmp(JEQ, R2, R7, clamp);
    a.bind(new);
    clear_new(a);
    a.stx(Size::W, R10, S_NEW + E_ISN, R7);
    a.mov(R2, R8);
    a.alui(OR, R2, IN_HAVE);
    a.stx(Size::W, R10, S_NEW + E_IN, R2);
    insert_new(a, clamp);
    a.ja(clamp);
    // The answer to this box's.
    a.bind(answer);
    let plain = a.label();
    let stamped = a.label();
    lookup(a);
    a.jmpi(JEQ, R0, 0, clamp);
    a.mov(R9, R0);
    a.ldx(Size::W, R2, R9, E_IN);
    a.alui(AND, R2, IN_HAVE);
    a.jmpi(JNE, R2, 0, clamp);
    a.ldx(Size::W, R2, R10, S_H + 28);
    a.swap32(R2);
    a.ldx(Size::W, R3, R9, E_OWN);
    a.alu32i(ADD, R3, 1);
    a.jmp(JNE, R2, R3, clamp);
    a.stx(Size::W, R9, E_ISN, R7);
    timestamps(a, off, plain, stamped);
    a.bind(stamped);
    a.alui(OR, R8, IN_BROKEN);
    a.bind(plain);
    a.mov(R2, R8);
    a.alui(OR, R2, IN_HAVE);
    a.stx(Size::W, R9, E_IN, R2);
    // Without a stamp: the largest segment it asks for.
    a.bind(clamp);
    a.alui(AND, R8, IN_RESTORES);
    a.jmpi(JNE, R8, 0, up);
    a.ld_map_fd(R1, MAP_HDR_MSS);
    a.mov(R2, R10);
    a.alui(ADD, R2, i32::from(S_K));
    a.call(MAP_LOOKUP_ELEM);
    a.jmpi(JEQ, R0, 0, up);
    a.ldx(Size::W, R7, R0, 0);
    load_bytes(a, off + 40, 4, S_D, up);
    a.ldx(Size::H, R2, R10, S_D);
    a.jmpi(JNE, R2, be16(0x0204), up);
    a.ldx(Size::H, R2, R10, S_D + 2);
    a.swap16(R2);
    a.jmp(JLE, R2, R7, up);
    a.swap16(R7);
    a.stx(Size::H, R10, S_K, R7);
    store(a, off + 42, S_K, 2, up);
    a.ja(up);
}

/// The way in of a compressed data packet (r7 its length; its peer at
/// [`S_K`]).
fn data_in(a: &mut Asm, off: i32, own: i32, up: Label, bad: Label) {
    let cut = a.label();
    load_bytes(a, off, 40, S_H, bad);
    a.ldx(Size::H, R2, R10, S_H + 6);
    a.jmpi(JNE, R2, be16(0x4000), bad);
    a.ldx(Size::H, R3, R10, S_H + 4);
    a.swap16(R3);
    a.alui(RSH, R3, LAYOUT_AT);
    a.alui(AND, R3, WITH_ACK);
    a.stx(Size::DW, R10, S_LAY, R3);
    a.ldx(Size::B, R2, R10, S_H + 32);
    a.alui(RSH, R2, 4);
    a.alui(LSH, R2, 2);
    a.alui(ADD, R2, 20);
    let long = a.label();
    a.jmpi(JEQ, R2, 40, long);
    a.jmpi(JNE, R2, 52, bad);
    a.bind(long);
    a.stx(Size::DW, R10, S_HL, R2);
    a.jmp(JLE, R7, R2, bad);
    a.alu(SUB, R7, R2);
    a.stx(Size::DW, R10, S_PAY, R7);
    // delta's low half, x, the ports.
    a.ldx(Size::H, R4, R10, S_H + 20);
    a.swap16(R4);
    a.mov(R2, R4);
    a.alui(RSH, R2, DELTA_AT);
    a.alui(AND, R2, (1 << DELTA_PORT) - 1);
    a.alui(LSH, R2, DELTA_TCP);
    a.ldx(Size::B, R3, R10, S_H + 32);
    a.alui(AND, R3, (1 << DELTA_TCP) - 1);
    a.alu(OR, R2, R3);
    a.ldx(Size::W, R3, R10, S_H + 12);
    a.swap32(R3);
    a.alui(AND, R3, 0xf_ffff);
    a.alui(LSH, R3, 12);
    a.alu(OR, R3, R2);
    a.stx(Size::DW, R10, S_DELTA, R3);
    a.ldx(Size::W, R2, R10, S_H + 16);
    a.swap32(R2);
    a.alui(AND, R2, 0xf_ffff);
    a.alui(LSH, R2, 12);
    a.ldx(Size::B, R3, R10, S_H + 8);
    a.alui(LSH, R3, 4);
    a.alu(OR, R2, R3);
    a.ldx(Size::B, R3, R10, S_H + 1);
    a.alui(RSH, R3, 4);
    a.alu(OR, R2, R3);
    a.stx(Size::DW, R10, S_X, R2);
    a.alui(RSH, R4, 13);
    a.ldx(Size::H, R3, R10, S_H + 22);
    ports(a, S_H, R4, R3);
    key_ports(a);
    lookup(a);
    a.jmpi(JEQ, R0, 0, cut);
    a.mov(R9, R0);
    a.ldx(Size::W, R2, R9, E_IN);
    a.alui(AND, R2, IN_HAVE | IN_BROKEN);
    a.jmpi(JNE, R2, IN_HAVE, cut);
    // r7: the offset of its first byte, r8: the high half of delta.
    let itself = a.label();
    let half = a.label();
    let right = a.label();
    let wrong = a.label();
    a.ldx(Size::W, R7, R10, S_H + 24);
    a.swap32(R7);
    a.ldx(Size::W, R2, R9, E_ISN);
    a.alu32(SUB, R7, R2);
    a.ldx(Size::DW, R4, R9, E_ISEQ);
    expand(a, R7, R4);
    a.ldx(Size::DW, R2, R10, S_LAY);
    a.jmpi(JEQ, R2, 0, itself);
    a.ldx(Size::DW, R8, R9, E_RX);
    a.jmpi(JEQ, R8, 0, bad);
    a.alui(ADD, R8, -1);
    a.ja(half);
    a.bind(itself);
    a.ldx(Size::DW, R8, R10, S_X);
    a.bind(half);
    // (The check is that of the first byte of the sender's block: of one
    // that goes past 4 GB, this segment may lie behind them. Only of such
    // a one: any other segment there that fits the numbers before came more
    // than 2 GB late.)
    for back in [0, 0xffff] {
        if back != 0 {
            a.ldx(Size::DW, R2, R10, S_LAY);
            a.jmpi(JNE, R2, 0, wrong);
            a.ldx(Size::H, R2, R10, S_H + 4);
            a.alui(AND, R2, be16(1 << 6));
            a.jmpi(JEQ, R2, 0, wrong);
        }
        a.mov(R3, R7);
        if back != 0 {
            a.alui(SUB, R3, back);
            a.movi(R2, 0);
            a.jmp(JSGT, R2, R3, wrong);
        }
        a.alui(RSH, R3, 32);
        a.ldx(Size::W, R2, R9, E_ISN);
        a.mov(R4, R8);
        check_of(a, R2, R3, R4);
        a.ldx(Size::H, R3, R10, S_H + 38);
        a.swap16(R3);
        a.jmp(JEQ, R2, R3, right);
    }
    // One that came late or with a high half this box no longer (or not
    // yet) knows is lost; it is sent again by itself. One by itself that
    // does not fit: the entry is wrong, the subflow goes whole from now on.
    a.bind(wrong);
    a.ldx(Size::DW, R2, R10, S_LAY);
    a.jmpi(JNE, R2, 0, bad);
    a.ldx(Size::W, R2, R9, E_IN);
    a.alui(OR, R2, IN_BROKEN);
    a.stx(Size::W, R9, E_IN, R2);
    a.ja(cut);

    a.bind(right);
    let lower = a.label();
    let old = a.label();
    a.mov(R2, R8);
    a.alui(ADD, R2, 1);
    a.ldx(Size::DW, R3, R9, E_RX);
    a.jmp(JLE, R2, R3, lower);
    a.stx(Size::DW, R9, E_RX, R2);
    a.bind(lower);
    a.ldx(Size::DW, R2, R10, S_PAY);
    a.alu(ADD, R2, R7);
    a.ldx(Size::DW, R3, R9, E_ISEQ);
    a.jmp(JSLE, R2, R3, old);
    a.stx(Size::DW, R9, E_ISEQ, R2);
    a.bind(old);
    a.ldx(Size::H, R3, R10, S_H + 4);
    a.swap16(R3);
    a.alui(RSH, R3, 13);
    heard(a, R3);
    // The numbers of the mapping; its data ACK, or one long past.
    let past = a.label();
    let acked = a.label();
    let ready = a.label();
    a.alui(LSH, R8, 32);
    a.ldx(Size::DW, R2, R10, S_DELTA);
    a.alu(OR, R8, R2);
    a.alu(ADD, R8, R7);
    a.ldx(Size::DW, R4, R9, E_DREF);
    a.ldx(Size::DW, R2, R10, S_LAY);
    a.jmpi(JEQ, R2, 0, past);
    a.jmpi(JEQ, R4, 0, past);
    a.ldx(Size::H, R2, R10, S_H + 4);
    a.swap16(R2);
    a.alui(RSH, R2, 6);
    a.alui(AND, R2, (1 << Y_BITS) - 1);
    a.alui(LSH, R2, 32);
    a.ldx(Size::DW, R3, R10, S_X);
    a.alu(OR, R2, R3);
    a.alu(SUB, R2, R4);
    a.alui(LSH, R2, 64 - ACK_BITS);
    a.alui(ARSH, R2, 64 - ACK_BITS);
    a.alu(ADD, R2, R4);
    a.ja(acked);
    a.bind(past);
    a.ld_imm64(R2, PAST.wrapping_neg());
    a.alu(ADD, R2, R4);
    a.bind(acked);
    a.swap64(R2);
    a.stx(Size::DW, R10, S_DACK, R2);
    // DATA_FIN, where the end of the sender's block came; PSH as it was.
    let no_fin = a.label();
    a.ldx(Size::B, R2, R10, S_H + 33);
    a.mov(R3, R2);
    a.alui(AND, R3, PSH);
    a.movi(R4, 0);
    a.jmpi(JEQ, R3, 0, no_fin);
    a.ldx(Size::B, R4, R10, S_H + 1);
    a.alui(RSH, R4, 2);
    a.alui(AND, R4, 1);
    a.bind(no_fin);
    a.stx(Size::DW, R10, S_FIN, R4);
    a.ldx(Size::B, R3, R10, S_H + 1);
    a.alui(AND, R3, PSH);
    a.jmpi(JNE, R3, 0, ready);
    a.alui(AND, R2, 0xff & !PSH);
    a.stx(Size::B, R10, S_H + 33, R2);
    a.bind(ready);
    // The headers, in place.
    a.ldx(Size::DW, R4, R10, S_HL);
    a.alui(ADD, R4, i32::from(ROOM));
    a.mov(R2, R4);
    a.alui(ADD, R2, -20);
    a.alui(LSH, R2, 2);
    a.stx(Size::B, R10, S_H + 32, R2);
    a.ldx(Size::DW, R3, R10, S_PAY);
    a.alu(ADD, R3, R4);
    a.jmpi(JGT, R3, 0xffff, bad);
    restored(a, own, R3);
    // The option behind them.
    let sack = a.label();
    a.ldx(Size::DW, R2, R10, S_HL);
    a.jmpi(JEQ, R2, 52, sack);
    for hl in [40i16, 52] {
        if hl == 52 {
            a.bind(sack);
            load_bytes(a, off + 40, 12, S_H + 40, bad);
        }
        let p = S_H + hl;
        a.ldx(Size::DW, R2, R10, S_DACK);
        a.stx(Size::W, R10, p + 4, R2);
        a.alui(RSH, R2, 32);
        a.stx(Size::W, R10, p + 8, R2);
        a.ldx(Size::DW, R2, R10, S_FIN);
        a.mov(R3, R2);
        a.alui(LSH, R3, 28);
        a.alu32i(OR, R3, DSS_28);
        a.stx(Size::W, R10, p, R3);
        a.mov(R3, R8);
        a.swap64(R3);
        a.stx(Size::W, R10, p + 12, R3);
        a.alui(RSH, R3, 32);
        a.stx(Size::W, R10, p + 16, R3);
        a.mov(R3, R7);
        a.swap32(R3);
        a.stx(Size::W, R10, p + 20, R3);
        a.ldx(Size::DW, R3, R10, S_PAY);
        a.alu(ADD, R3, R2);
        a.swap16(R3);
        a.stx(Size::H, R10, p + 24, R3);
        a.sti(Size::H, R10, p + 26, 0x0101);
        a.movi(R2, i32::from(ROOM));
        adjust(a, bad);
        store(a, off, S_H, i32::from(hl) + i32::from(ROOM), bad);
        bump(a, E_N_IN);
        a.ja(up);
    }

    // Nothing here says what it means: a pure ACK of it, from before the
    // window, which the kernel answers.
    a.bind(cut);
    a.ldx(Size::W, R2, R10, S_H + 24);
    a.swap32(R2);
    a.alu32i(SUB, R2, 1);
    a.swap32(R2);
    a.stx(Size::W, R10, S_H + 24, R2);
    a.sti(Size::B, R10, S_H + 32, 5 << 4);
    a.sti(Size::B, R10, S_H + 33, ACK);
    a.movi(R3, 40);
    restored(a, own, R3);
    a.mov(R1, R6);
    a.movi(R2, off + 40);
    a.movi(R3, 0);
    a.call(SKB_CHANGE_TAIL);
    a.jmpi(JNE, R0, 0, bad);
    store(a, off, S_H, 40, bad);
    a.ja(up);
}

/// The ports of the key at [`S_K`] from those of the header at [`S_H`] of a
/// packet that came in (r2 used).
fn key_ports(a: &mut Asm) {
    a.ldx(Size::H, R2, R10, S_H + 22);
    a.stx(Size::H, R10, S_K + 4, R2);
    a.ldx(Size::H, R2, R10, S_H + 20);
    a.stx(Size::H, R10, S_K + 6, R2);
}

/// A packet of the format came on the subflow in r9, with the peer's token
/// in `token` (r0 to r5 used).
fn heard(a: &mut Asm, token: u8) {
    a.alui(LSH, token, IN_TOKEN);
    a.ldx(Size::W, R2, R9, E_IN);
    a.alu32i(AND, R2, !(7 << IN_TOKEN));
    a.alu(OR, R2, token);
    a.alui(OR, R2, IN_RESTORES);
    a.stx(Size::W, R9, E_IN, R2);
    a.call(KTIME_GET_NS);
    a.stx(Size::DW, R9, E_IN_NS, R0);
}

/// The IP header at [`S_H`] of a packet restored, of the length in `len`
/// (which changes), from the peer at [`S_K`] to this box; no urgent
/// pointer. Its ECN stays (r2, r3 used).
fn restored(a: &mut Asm, own: i32, len: u8) {
    a.swap16(len);
    a.stx(Size::H, R10, S_H + 2, len);
    a.sti(Size::H, R10, S_H + 4, 0);
    a.ldx(Size::B, R2, R10, S_H + 1);
    a.alui(AND, R2, 3);
    a.stx(Size::B, R10, S_H + 1, R2);
    a.sti(Size::B, R10, S_H + 8, 64);
    a.ldx(Size::W, R2, R10, S_K);
    a.stx(Size::W, R10, S_H + 12, R2);
    a.sti(Size::W, R10, S_H + 16, own);
    a.sti(Size::H, R10, S_H + 38, 0);
    ip_checksum(a, S_H);
}

/// The way in of a pure ACK (r7 its length; its peer at [`S_K`]).
fn ack_in(a: &mut Asm, off: i32, own: i32, up: Label, bad: Label) {
    let blocks: Vec<(i32, Label)> = (0..4).map(|n| (n, a.label())).collect();
    let unknown = a.label();
    load_bytes(a, off, 32, S_NEW, bad);
    a.ldx(Size::B, R8, R10, S_NEW + 8);
    a.mov(R2, R8);
    a.alui(AND, R2, 0xf8);
    a.jmpi(JNE, R2, i32::from(VERSION) << 4, bad);
    a.alui(AND, R8, 7);
    a.sti(Size::B, R10, S_H, 0x45);
    a.sti(Size::B, R10, S_H + 1, 0);
    a.sti(Size::H, R10, S_H + 6, be16(0x4000));
    a.sti(Size::B, R10, S_H + 9, 6);
    a.ldx(Size::H, R3, R10, S_NEW + 22);
    ports(a, S_H, R8, R3);
    key_ports(a);
    a.ldx(Size::W, R2, R10, S_NEW + 4);
    a.stx(Size::W, R10, S_H + 24, R2);
    a.ldx(Size::W, R2, R10, S_NEW + 24);
    a.stx(Size::W, R10, S_H + 28, R2);
    a.sti(Size::B, R10, S_H + 33, ACK);
    a.ldx(Size::H, R2, R10, S_NEW + 10);
    a.stx(Size::H, R10, S_H + 34, R2);
    a.sti(Size::H, R10, S_H + 36, 0);
    // r8: the high half of the data ACK.
    a.ldx(Size::W, R8, R10, S_NEW + 12);
    a.swap32(R8);
    a.alui(AND, R8, 0xf_ffff);
    a.alui(LSH, R8, 12);
    a.ldx(Size::W, R2, R10, S_NEW + 16);
    a.swap32(R2);
    a.alui(AND, R2, 0xfff);
    a.alu(OR, R8, R2);
    a.swap32(R8);
    lookup(a);
    a.jmpi(JEQ, R0, 0, unknown);
    a.mov(R9, R0);
    a.ldx(Size::W, R2, R9, E_IN);
    a.alui(AND, R2, IN_HAVE | IN_BROKEN);
    a.jmpi(JNE, R2, IN_HAVE, unknown);
    a.ldx(Size::B, R3, R10, S_NEW + 1);
    a.alui(RSH, R3, 5);
    heard(a, R3);
    bump(a, E_N_IN_ACK);
    a.bind(unknown);
    for (n, label) in &blocks {
        a.jmpi(JEQ, R7, 32 + 8 * n, *label);
    }
    a.ja(bad);
    for (n, label) in &blocks {
        a.bind(*label);
        let hl = ack_len(*n);
        if *n > 0 {
            load_bytes(a, off + 32, 8 * n, S_H + 44, bad);
            a.sti(Size::W, R10, S_H + 40, sack_word(*n).cast_signed());
        }
        let p = S_H + i16::try_from(hl).unwrap_or(52) - 12;
        a.sti(Size::W, R10, p, DSS_ACK.cast_signed());
        a.stx(Size::W, R10, p + 4, R8);
        a.ldx(Size::W, R2, R10, S_NEW + 28);
        a.stx(Size::W, R10, p + 8, R2);
        a.sti(Size::B, R10, S_H + 32, (hl - 20) << 2);
        a.movi(R3, hl);
        restored(a, own, R3);
        a.movi(R2, hl - (32 + 8 * n));
        adjust(a, bad);
        store(a, off, S_H, hl, bad);
        a.ja(up);
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    #[test]
    fn the_check_tells_neighbours_apart() {
        for isn in [0, 1, 0x7fff_ffff, 0xffff_ffff, 0x1234_5678] {
            for d in [0, 1, 5, 0xffff_ffff] {
                let c = check(isn, 3, d);
                for (hi, delta) in [
                    (4, d),
                    (2, d),
                    (3, d.wrapping_add(1)),
                    (3, d.wrapping_sub(1)),
                    (3, d.wrapping_add(4)),
                    (4, d.wrapping_sub(1)),
                    (2, d.wrapping_add(1)),
                ] {
                    assert_ne!(check(isn, hi, delta), c, "{isn} {d}: {hi} {delta}");
                }
            }
        }
    }

    #[test]
    fn the_switch() {
        assert_eq!(off_of(None), Ok(false));
        assert_eq!(off_of(Some(" 1 ")), Ok(false));
        assert_eq!(off_of(Some("0")), Ok(true));
        assert!(off_of(Some("no")).is_err());
        assert!(!off());
    }

    #[test]
    fn what_passed_without_a_program_is_forgotten() {
        let ip = |n: u32| Ipv4Addr::from(0xf000_0001 + n);
        let set = |r: &[u32]| r.iter().map(|n| ip(*n)).collect::<BTreeSet<_>>();
        // A device seen for the first time.
        assert_eq!(forgotten(None, &set(&[1, 2]), false), set(&[]));
        // Another program in the place of the one there: nothing passed, but
        // for a peer that program was not for.
        assert_eq!(
            forgotten(Some(&set(&[1, 2])), &set(&[1, 2]), true),
            set(&[])
        );
        assert_eq!(forgotten(Some(&set(&[1])), &set(&[1, 2]), true), set(&[2]));
        // It was gone; taken away, and back later.
        assert_eq!(
            forgotten(Some(&set(&[1, 3])), &set(&[1, 2]), false),
            set(&[1, 2, 3])
        );
        assert_eq!(forgotten(Some(&set(&[])), &set(&[1]), true), set(&[1]));
    }

    #[test]
    fn a_peer_keeps_its_index() {
        let ip = |n: u32| Ipv4Addr::from(0xf000_0001 + n);
        let set = |r: std::ops::Range<u32>| r.map(ip).collect::<BTreeSet<_>>();
        let mut all = BTreeMap::new();
        let first = assign(&mut all, &set(5..8));
        assert_eq!(first.values().copied().collect::<Vec<_>>(), [0, 1, 2]);
        // Another peer before them; one gone and back.
        let more = assign(&mut all, &set(4..7));
        assert_eq!(more[&ip(4)], 3);
        assert_eq!((more[&ip(5)], more[&ip(6)]), (0, 1));
        assert_eq!(assign(&mut all, &set(7..8))[&ip(7)], 2);
        // The most: none has the last index, those beyond have none.
        let full = assign(&mut all, &set(0..200));
        assert_eq!(full.len(), PEERS_MAX);
        assert_eq!(full.values().max(), Some(&126));
        assert_eq!(full.values().collect::<BTreeSet<_>>().len(), PEERS_MAX);
        // None free: those of peers that are gone.
        assert_eq!(assign(&mut all, &set(300..301)).len(), 1);
    }

    #[test]
    fn the_ranges_are_apart_from_the_inner_addresses() {
        assert_eq!(range_of(0), Ipv4Addr::new(248, 0, 0, 0));
        assert_eq!(range_of(1), Ipv4Addr::new(248, 16, 0, 0));
        assert_eq!(range_of(126), Ipv4Addr::new(255, 224, 0, 0));
        for i in 0..127 {
            assert!(!crate::relay::in_inner_net(range_of(i)));
        }
    }

    #[test]
    fn keys_and_values_come_back() {
        let key = Key {
            peer: Ipv4Addr::new(240, 1, 2, 3),
            local: 51825,
            remote: 40001,
        };
        assert_eq!(Key::from_bytes(&key.to_bytes()), Some(key));
        let mut v = [0u8; VALUE_LEN];
        assert_eq!(Subflow::from_bytes(&v[1..]), None);
        assert_eq!(Subflow::from_bytes(&v), Some(Subflow::default()));
        v[4..8].copy_from_slice(&5u32.to_ne_bytes());
        v[36..40].copy_from_slice(&1u32.to_ne_bytes());
        v[88..96].copy_from_slice(&9u64.to_ne_bytes());
        let s = Subflow::from_bytes(&v).unwrap();
        assert!(s.ready && s.peer);
        assert_eq!(s.whole_large, 9);
        v[4] = 7;
        assert!(!Subflow::from_bytes(&v).unwrap().ready);
    }

    /// The tests that need a real kernel (see the tests of
    /// [`crate::sys::frag`]): the programs of two boxes on random packets
    /// of many subflows, what comes out of one way in compared with what
    /// went into the other way out.
    pub(in crate::sys) mod in_kernel;
}
