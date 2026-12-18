//! The table of the compression between the WireGuard devices: per peer
//! and direction, the boxes agree on a number (an index, one byte) for each
//! conversation, the VNI, both MACs and the VLAN tag of its frames, and a
//! frame that has a confirmed entry carries only that number instead of
//! them. On top of the stateless compression ([`super::compress`], "v1",
//! IP protocol 253), which stays what goes to boxes without the table and
//! what a frame without an entry takes.
//!
//! # Format (IP protocol [`PROTO`], 254)
//!
//! The IPv4 header stays as in v1 (its length and checksum adjusted).
//! After it a kind byte, `V V T D G R c c`: the version (`VV`, 0), the frame
//! had a VLAN tag (`T`, only in a definition), the packet defines its entry
//! (`D`), the generation bit of the entry (`G`), a reserved bit (`R`, 0),
//! the code of the EtherType (`cc`, as in v1: 1 IPv4, 2 IPv6, 3 ARP, 0 one
//! that follows). Then:
//!
//! | Packet | Bytes after the kind |
//! |---|---|
//! | short (`D` 0) | index, [EtherType] |
//! | definition (`D` 1) | VNI (3), index, destination and source MAC (12), [TCI (2)], [EtherType] |
//!
//! A short packet of a tagged IPv4, IPv6 or ARP frame carries 2 bytes where
//! v1 carries 20 and the plain VXLAN packet 34 (UDP, VXLAN, Ethernet and
//! tag). A definition decodes by itself (19 bytes with a tag). Neither
//! carries the UDP source port: the receiver puts its own tunnel port
//! there (nothing on the way in reads it: `vxlan_rcv` only in metadata
//! mode, GRO and RPS run before tc on the WireGuard device, and none of the
//! programs of wanderlan there).
//!
//! # Entries
//!
//! An entry is a conversation ([`Conv`]) of one direction to one peer. Each
//! peer has a slot ([`assign`], [`SLOTS`] per box), each slot [`ENTRIES`]
//! indexes; a handle is `slot * ENTRIES + index`.
//!
//! The sender: its program looks the conversation up in [`TX_MAP`] (key
//! [`Key`]: the conversation and the slot; value the handle; only the
//! daemon writes it) and the state of the handle in [`STATE_MAP`] (one
//! byte, only the daemon writes it: free, defining, confirmed, with the
//! generation): confirmed sends short packets, defining definitions, no
//! entry v1 and counts the conversation in [`WANT_MAP`]. The daemon gives a
//! conversation with enough packets a free index ([`Sender`]), as defining.
//!
//! The receiver: its program finds the slot by the source address (in its
//! code) and the entry in [`RX_MAP`], an array updated in place. A
//! definition is decoded from the packet and written into the entry where
//! it differs; a short packet is decoded only from an entry that is valid,
//! of its generation and whole ([`RxEntry`]: three words of 8 bytes, each
//! written and read with one access and carrying the same version byte):
//! else it is dropped and counted, never guessed. The daemon reads the
//! entries that definitions came for and confirms them to the sender
//! ([`Receiver`], [`Message`]); the sender's entry becomes confirmed only
//! where index, generation and the whole conversation are what it defined.
//! Short packets that miss are reported the same way, and the sender
//! defines again.
//!
//! An index freed is given out again only [`HOLD`] later, with the other
//! generation (WireGuard keeps a packet it cannot send yet up to about 107
//! s; a short packet of the meaning before can no longer come then, and
//! one that came would meet the other generation). After a start of the
//! daemon that is not the first since the boot nothing is given out for
//! [`HOLD`] (the run before may have sent any index with any generation).

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use super::bpf::Map;
use crate::identity::SiteId;

/// The IP protocol of a packet of the table.
pub const PROTO: u8 = 254;
/// The indexes of a slot (one byte).
pub const ENTRIES: u32 = 256;
/// The peers with a table on a box.
pub const SLOTS: u32 = 128;
/// Where the counters of packets from a source without a slot go.
pub const NO_SLOT: u32 = SLOTS;

/// The version bits of the kind (0).
pub const KIND_VERSION: u8 = 0xc0;
/// The kind's bit: the frame had a VLAN tag (in a definition).
pub const KIND_TAGGED: u8 = 0x20;
/// The kind's bit: the packet defines its entry.
pub const KIND_DEF: u8 = 0x10;
/// The kind's bit: the generation of the entry.
pub const KIND_GEN: u8 = 0x08;
/// The kind's reserved bit.
pub const KIND_RESERVED: u8 = 0x04;
/// The kind's code of the EtherType.
pub const KIND_CODE: u8 = 0x03;

/// The state of a handle ([`STATE_MAP`], its first byte): free.
pub const ST_FREE: u8 = 0;
/// Defining (with the generation in [`ST_GEN`]).
pub const ST_DEFINING: u8 = 0x10;
/// Confirmed (with the generation in [`ST_GEN`]).
pub const ST_CONFIRMED: u8 = 0x20;
/// The generation bit of a state.
pub const ST_GEN: u8 = 0x01;
/// The byte of a state's value the programs set where a packet used it.
pub const ST_TOUCHED: usize = 4;
/// The bytes of a state's value.
pub const ST_VALUE: u32 = 8;

/// The bytes of an entry of [`RX_MAP`] ([`RxEntry`]).
pub const RX_VALUE: u32 = 32;
/// The flag byte of an entry: valid.
pub const RX_VALID: u8 = 0x80;
/// The flag byte of an entry: the frames have a VLAN tag.
pub const RX_TAGGED: u8 = 0x10;
/// The flag byte of an entry: its generation.
pub const RX_GEN: u8 = 0x01;
/// Where an entry has the time the last definition came (u32, `ktime >>
/// 20`: about ms).
pub const RX_DSEEN: usize = 24;
/// Where an entry has the time the last short packet missed it.
pub const RX_MISSED: usize = 28;
/// The least time between two writes of those times (units of about a
/// ms): so that not every packet writes the entry.
pub const RX_STAMP_EVERY: i32 = 8;

/// The counters per slot ([`COUNT_MAP`], per CPU).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stat {
    /// Short packets sent.
    TxShort = 0,
    /// Definitions sent.
    TxDef = 1,
    /// Packets to the peer without an entry (v1).
    TxPlain = 2,
    /// Short packets decoded.
    RxShort = 3,
    /// Definitions decoded.
    RxDef = 4,
    /// Short packets dropped: no entry, another generation, not whole.
    RxDropped = 5,
    /// Definitions written into the entry (it differed).
    RxWritten = 6,
}

/// The counters of a slot.
pub const STATS: usize = 8;
/// The bytes of the counters of a slot.
pub const COUNT_VALUE: u32 = 64;

/// The names of the maps (at most 15 characters).
pub const TX_MAP: &str = "wl_ctab_tx";
pub const STATE_MAP: &str = "wl_ctab_st";
pub const WANT_MAP: &str = "wl_ctab_want";
pub const RX_MAP: &str = "wl_ctab_rx";
pub const COUNT_MAP: &str = "wl_ctab_cnt";
/// The bytes of a key of [`TX_MAP`] and [`WANT_MAP`].
pub const KEY_LEN: usize = 20;
/// The conversations without an entry the programs note at most.
pub const WANT_MAX: u32 = 1024;

/// How long an index (and a slot) waits after it was freed, and nothing is
/// given out after a start that is not the first since the boot.
pub const HOLD: Duration = Duration::from_secs(150);
/// The switch of the table ([`ENV`] `0`: off, the stateless compression
/// stays).
pub const ENV: &str = "WANDERLAN_COMPRESS_TABLE";
/// [`HOLD`] in seconds instead, for tests.
pub const HOLD_ENV: &str = "WANDERLAN_COMPRESS_TABLE_HOLD";

/// The packets a conversation without an entry needs within
/// [`WANT_WINDOW`] to get one.
pub const WANT_MIN: u64 = 3;
/// See [`WANT_MIN`].
pub const WANT_WINDOW: Duration = Duration::from_secs(1);
/// How often the daemon looks at the entries for the times they were used
/// ([`Sender::scanned`]).
pub const IDLE_SCAN: Duration = Duration::from_secs(10);
/// The scans without a packet after which an entry may go where the
/// table is full.
pub const IDLE_SCANS: u32 = 3;
/// The scans without a packet after which an entry goes anyway.
pub const IDLE_SCANS_MAX: u32 = 60;
/// The epochs of a receiver before that a sender keeps, so that their
/// messages count no more.
const OLD_EPOCHS: usize = 8;

/// What a frame of a conversation has the same in every packet: the VNI,
/// both MACs, the VLAN tag (its TCI) or none. What an entry stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Conv {
    pub vni: u32,
    pub dst: [u8; 6],
    pub src: [u8; 6],
    pub tci: Option<u16>,
}

/// A key of [`TX_MAP`]: the conversation to the peer of `slot`, as the
/// program puts it together from the packet: VNI (3 bytes), slot, the
/// MACs, `81 00` and the TCI with a tag (else 4 zero bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Key {
    pub slot: u8,
    pub conv: Conv,
}

impl Key {
    pub fn to_bytes(&self) -> [u8; KEY_LEN] {
        let mut k = [0u8; KEY_LEN];
        k[..3].copy_from_slice(&self.conv.vni.to_be_bytes()[1..]);
        k[3] = self.slot;
        k[4..10].copy_from_slice(&self.conv.dst);
        k[10..16].copy_from_slice(&self.conv.src);
        if let Some(tci) = self.conv.tci {
            k[16..18].copy_from_slice(&[0x81, 0]);
            k[18..20].copy_from_slice(&tci.to_be_bytes());
        }
        k
    }

    /// The key in `b`; `None` for one no program puts together.
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        let b: &[u8; KEY_LEN] = b.try_into().ok()?;
        let tci = match b[16..18] {
            [0x81, 0] => Some(u16::from_be_bytes([b[18], b[19]])),
            [0, 0] if b[18..20] == [0, 0] => None,
            _ => return None,
        };
        Some(Self {
            slot: b[3],
            conv: Conv {
                vni: u32::from_be_bytes([0, b[0], b[1], b[2]]),
                dst: b[4..10].try_into().ok()?,
                src: b[10..16].try_into().ok()?,
                tci,
            },
        })
    }
}

/// The handle of `index` of `slot` (the key of [`STATE_MAP`] and
/// [`RX_MAP`]).
pub fn handle(slot: u8, index: u8) -> u32 {
    u32::from(slot) * ENTRIES + u32::from(index)
}

/// An entry of [`RX_MAP`] as the programs write it: three words of 8 bytes
/// (in the order of the host, little-endian), each with the version of the
/// write in its first byte; then the times of the last definition and of
/// the last short packet that missed.
///
/// | Word | Bytes |
/// |---|---|
/// | 0 | version, flags ([`RX_VALID`], [`RX_TAGGED`], [`RX_GEN`]), VNI (3), TCI (2), 0 |
/// | 1 | version, destination MAC, 0 |
/// | 2 | version, source MAC, 0 |
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RxEntry {
    pub words: [[u8; 8]; 3],
    pub dseen: u32,
    pub missed: u32,
}

impl RxEntry {
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        let w = |i: usize| -> Option<[u8; 8]> { b.get(i * 8..i * 8 + 8)?.try_into().ok() };
        let u = |at: usize| -> Option<u32> {
            Some(u32::from_ne_bytes(b.get(at..at + 4)?.try_into().ok()?))
        };
        Some(Self {
            words: [w(0)?, w(1)?, w(2)?],
            dseen: u(RX_DSEEN)?,
            missed: u(RX_MISSED)?,
        })
    }

    /// The entry the program writes for `conv` of generation `generation`, with
    /// the version `version`.
    pub fn of(conv: &Conv, generation: bool, version: u8) -> Self {
        let mut w0 = [0u8; 8];
        w0[0] = version;
        w0[1] = RX_VALID | if conv.tci.is_some() { RX_TAGGED } else { 0 } | u8::from(generation);
        w0[2..5].copy_from_slice(&conv.vni.to_be_bytes()[1..]);
        w0[5..7].copy_from_slice(&conv.tci.unwrap_or(0).to_be_bytes());
        let mac = |m: &[u8; 6]| {
            let mut w = [0u8; 8];
            w[0] = version;
            w[1..7].copy_from_slice(m);
            w
        };
        Self {
            words: [w0, mac(&conv.dst), mac(&conv.src)],
            dseen: 0,
            missed: 0,
        }
    }

    pub fn to_bytes(&self) -> [u8; RX_VALUE as usize] {
        let mut b = [0u8; RX_VALUE as usize];
        for (i, w) in self.words.iter().enumerate() {
            b[i * 8..i * 8 + 8].copy_from_slice(w);
        }
        b[RX_DSEEN..RX_DSEEN + 4].copy_from_slice(&self.dseen.to_ne_bytes());
        b[RX_MISSED..RX_MISSED + 4].copy_from_slice(&self.missed.to_ne_bytes());
        b
    }

    /// Whether the three words are of one write (the same version).
    pub fn whole(&self) -> bool {
        self.words[0][0] == self.words[1][0] && self.words[0][0] == self.words[2][0]
    }

    /// The conversation and generation of a valid entry that is whole.
    pub fn conv(&self) -> Option<(Conv, bool)> {
        let [w0, w1, w2] = &self.words;
        if !self.whole() || w0[1] & RX_VALID == 0 {
            return None;
        }
        Some((
            Conv {
                vni: u32::from_be_bytes([0, w0[2], w0[3], w0[4]]),
                dst: w1[1..7].try_into().ok()?,
                src: w2[1..7].try_into().ok()?,
                tci: (w0[1] & RX_TAGGED != 0).then(|| u16::from_be_bytes([w0[5], w0[6]])),
            },
            w0[1] & RX_GEN != 0,
        ))
    }
}

/// True if the time `t` (units of about a ms, wrapping) is after `than`.
pub fn after(t: u32, than: u32) -> bool {
    i32::from_ne_bytes(t.wrapping_sub(than).to_ne_bytes()) > 0
}

/// The time the programs write (`bpf_ktime_get_ns() >> 20`).
pub fn now_units() -> u32 {
    u32::try_from((super::netlink_tc::monotonic_ns() >> 20) & u64::from(u32::MAX)).unwrap_or(0)
}

// --- The switch -----------------------------------------------------------

/// The switch of this process ([`start`]): the table off.
static OFF: OnceLock<bool> = OnceLock::new();

/// Whether a value of [`ENV`] turns the table off, or what is wrong with it.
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

/// Whether the table is off in this process.
pub fn off() -> bool {
    OFF.get().copied().unwrap_or(false)
}

/// [`HOLD`], or what [`HOLD_ENV`] says (seconds).
pub fn hold() -> Duration {
    static HELD: OnceLock<Duration> = OnceLock::new();
    *HELD.get_or_init(|| {
        std::env::var(HOLD_ENV)
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .map_or(HOLD, Duration::from_secs)
    })
}

// --- The slots -----------------------------------------------------------

/// The slots of the peers of this process (all its networks): by the
/// network's WireGuard device and the peer's identity; freed ones with the
/// time they were freed.
#[derive(Debug, Default)]
struct Registry {
    by: BTreeMap<(String, SiteId), u8>,
    freed: BTreeMap<u8, Instant>,
}

fn registry() -> std::sync::MutexGuard<'static, Registry> {
    static R: OnceLock<Mutex<Registry>> = OnceLock::new();
    R.get_or_init(Mutex::default)
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

/// The slot of `peer` on the network's device `device`: the one it has, or
/// a free one (freed [`hold`] ago or never used); `None` where all are
/// taken.
pub fn assign(device: &str, peer: SiteId) -> Option<u8> {
    let mut r = registry();
    if let Some(s) = r.by.get(&(device.to_string(), peer)) {
        return Some(*s);
    }
    let now = Instant::now();
    let held = hold();
    let taken: std::collections::BTreeSet<u8> = r.by.values().copied().collect();
    let slot = (0..u8::try_from(SLOTS).unwrap_or(u8::MAX))
        .find(|s| !taken.contains(s) && r.freed.get(s).is_none_or(|t| now >= *t + held))?;
    r.freed.remove(&slot);
    r.by.insert((device.to_string(), peer), slot);
    Some(slot)
}

/// The slot `peer` has on `device`, without giving one.
pub fn slot_of(device: &str, peer: SiteId) -> Option<u8> {
    registry().by.get(&(device.to_string(), peer)).copied()
}

/// Frees the slots of `device` whose peers `keep` does not keep: their
/// slots (cleared before another peer gets them, [`TableMaps::clear`]).
pub fn release(device: &str, keep: impl Fn(SiteId) -> bool) -> Vec<u8> {
    let mut r = registry();
    let gone: Vec<(String, SiteId)> =
        r.by.keys()
            .filter(|(d, p)| d == device && !keep(*p))
            .cloned()
            .collect();
    let now = Instant::now();
    let mut out = Vec::new();
    for k in gone {
        if let Some(s) = r.by.remove(&k) {
            r.freed.insert(s, now);
            out.push(s);
        }
    }
    out
}

// --- The maps -------------------------------------------------------------

/// What the daemon changes in the maps of the sender.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    /// The state of a handle (and its touched byte cleared).
    State { handle: u32, state: u8 },
    /// A conversation gets the handle (a key that is not there yet).
    Insert { key: Key, handle: u32 },
    /// A conversation loses its entry.
    Delete { key: Key },
}

/// The descriptors of the maps, for [`super::hookgen::load`].
#[derive(Debug, Clone, Copy)]
pub struct TableFds<'a> {
    pub tx: std::os::fd::BorrowedFd<'a>,
    pub st: std::os::fd::BorrowedFd<'a>,
    pub want: std::os::fd::BorrowedFd<'a>,
    pub rx: std::os::fd::BorrowedFd<'a>,
    pub cnt: std::os::fd::BorrowedFd<'a>,
}

/// The maps of the table of this process (all networks; made at the first
/// program that uses them, never pinned, as those of the lanes).
#[derive(Debug)]
pub struct TableMaps {
    tx: Map,
    st: Map,
    want: Map,
    rx: Map,
    cnt: Map,
    /// Held while the keys of [`TX_MAP`] change: a deleted element of a
    /// hash is handed out again by the next insert at once, so between a
    /// delete and an insert every program that may have read the old
    /// element must be done ([`super::bpf::membarrier`]).
    writes: Mutex<()>,
}

impl TableMaps {
    pub fn create() -> Result<Self, String> {
        let entries = SLOTS * ENTRIES;
        Ok(Self {
            tx: Map::hash_sparse(TX_MAP, KEY_LEN as u32, 4, entries)?,
            st: Map::array(STATE_MAP, ST_VALUE, entries)?,
            want: Map::lru_hash(WANT_MAP, KEY_LEN as u32, 8, WANT_MAX)?,
            rx: Map::array(RX_MAP, RX_VALUE, entries)?,
            cnt: Map::percpu_array(COUNT_MAP, COUNT_VALUE, SLOTS + 1)?,
            writes: Mutex::new(()),
        })
    }

    pub fn fds(&self) -> TableFds<'_> {
        TableFds {
            tx: self.tx.fd(),
            st: self.st.fd(),
            want: self.want.fd(),
            rx: self.rx.fd(),
            cnt: self.cnt.fd(),
        }
    }

    /// Changes the maps of the sender: the deletes, a grace period where
    /// there were any, the states, the inserts (a new key finds its state
    /// in place).
    pub fn apply(&self, ops: &[Op]) -> Result<(), String> {
        let _held = self.writes.lock().unwrap_or_else(PoisonError::into_inner);
        let mut deleted = false;
        for op in ops {
            if let Op::Delete { key } = op {
                self.tx
                    .delete(&key.to_bytes())
                    .map_err(|e| format!("{TX_MAP}: {e}"))?;
                deleted = true;
            }
        }
        if deleted && !super::bpf::membarrier()? {
            // (Refused: a program of tc runs for microseconds.)
            std::thread::sleep(Duration::from_millis(50));
        }
        for op in ops {
            if let Op::State { handle, state } = op {
                let mut v = [0u8; ST_VALUE as usize];
                v[0] = *state;
                self.st
                    .update(&handle.to_ne_bytes(), &v)
                    .map_err(|e| format!("{STATE_MAP}: {e}"))?;
            }
        }
        for op in ops {
            if let Op::Insert { key, handle } = op {
                self.tx
                    .insert(&key.to_bytes(), &handle.to_ne_bytes())
                    .map_err(|e| format!("{TX_MAP}: {e}"))?;
            }
        }
        Ok(())
    }

    /// The conversations without an entry the programs noted, with their
    /// packets; taken out of the map.
    pub fn take_wants(&self) -> Result<Vec<(Key, u64)>, String> {
        let entries = self
            .want
            .lookup_batch()
            .map_err(|e| format!("{WANT_MAP}: {e}"))?;
        let mut out = Vec::new();
        for (k, v) in entries {
            let _ = self.want.delete(&k);
            let n = v
                .get(..8)
                .and_then(|b| b.try_into().ok())
                .map_or(0, u64::from_ne_bytes);
            if let Some(key) = Key::from_bytes(&k) {
                out.push((key, n));
            }
        }
        Ok(out)
    }

    /// The states of the indexes of `slot` (the state, whether a packet
    /// used it since the last write).
    pub fn states(&self, slot: u8) -> Result<Vec<(u8, bool)>, String> {
        Ok(self
            .st
            .array_range(handle(slot, 0), ENTRIES)
            .map_err(|e| format!("{STATE_MAP}: {e}"))?
            .iter()
            .map(|v| (v[0], v.get(ST_TOUCHED).is_some_and(|t| *t != 0)))
            .collect())
    }

    /// The entries of `slot` the receiver decodes by.
    pub fn received(&self, slot: u8) -> Result<Vec<RxEntry>, String> {
        Ok(self
            .rx
            .array_range(handle(slot, 0), ENTRIES)
            .map_err(|e| format!("{RX_MAP}: {e}"))?
            .iter()
            .filter_map(|v| RxEntry::from_bytes(v))
            .collect())
    }

    /// Clears `slot` (a slot given to another peer): its entries of both
    /// directions, its keys.
    pub fn clear(&self, slot: u8) -> Result<(), String> {
        let keys: Vec<Key> = self
            .tx
            .keys()
            .map_err(|e| format!("{TX_MAP}: {e}"))?
            .iter()
            .filter_map(|k| Key::from_bytes(k))
            .filter(|k| k.slot == slot)
            .collect();
        let mut ops: Vec<Op> = keys.into_iter().map(|key| Op::Delete { key }).collect();
        ops.extend((0..ENTRIES).map(|i| Op::State {
            handle: u32::from(slot) * ENTRIES + i,
            state: ST_FREE,
        }));
        self.apply(&ops)?;
        let zero = [0u8; RX_VALUE as usize];
        for i in 0..ENTRIES {
            self.rx
                .update(&(u32::from(slot) * ENTRIES + i).to_ne_bytes(), &zero)
                .map_err(|e| format!("{RX_MAP}: {e}"))?;
        }
        Ok(())
    }

    /// Writes the entry `handle` of the receiver (the tests).
    #[cfg(test)]
    pub(crate) fn set_received(&self, handle: u32, entry: &RxEntry) -> Result<(), String> {
        self.rx.update(&handle.to_ne_bytes(), &entry.to_bytes())
    }

    /// The counters of `slot` ([`Stat`]), summed over the CPUs.
    pub fn counters(&self, slot: u32) -> Result<[u64; STATS], String> {
        let mut out = [0u64; STATS];
        for v in self
            .cnt
            .per_cpu(&slot.to_ne_bytes())
            .map_err(|e| format!("{COUNT_MAP}: {e}"))?
        {
            for (i, c) in v.chunks(8).take(STATS).enumerate() {
                out[i] += c.try_into().map_or(0, u64::from_ne_bytes);
            }
        }
        Ok(out)
    }
}

/// The maps of this process, where a program that uses them was loaded.
static MAPS: Mutex<Option<Arc<TableMaps>>> = Mutex::new(None);

/// The maps of this process: made by the first call (again after one that
/// failed), kept until it ends.
pub fn table_maps() -> Result<Arc<TableMaps>, String> {
    let mut maps = MAPS.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(m) = &*maps {
        return Ok(Arc::clone(m));
    }
    let m = Arc::new(TableMaps::create()?);
    *maps = Some(Arc::clone(&m));
    Ok(m)
}

/// The maps of this process where they were made; `None` before.
pub fn made_table_maps() -> Option<Arc<TableMaps>> {
    MAPS.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .as_ref()
        .map(Arc::clone)
}

// --- The sender -------------------------------------------------------------

/// An entry of the sender.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SendEntry {
    conv: Conv,
    generation: bool,
    confirmed: bool,
    /// The scans in a row ([`Sender::scanned`]) that found it unused.
    idle: u32,
}

/// The entries of one peer's slot as the sender keeps them: which index
/// stands for which conversation, of which generation, confirmed or not;
/// which indexes are free since when. Every change returns what to write
/// into the maps ([`Op`], [`TableMaps::apply`]).
#[derive(Debug, Clone)]
pub struct Sender {
    pub slot: u8,
    entries: Vec<Option<SendEntry>>,
    /// Per index: when it was freed (and nothing given before then, at a
    /// start that waits: the start), with the generation it had last.
    freed: Vec<Option<Instant>>,
    gens: Vec<bool>,
    by_conv: HashMap<Conv, u8>,
    /// The receiver's epoch its confirmations are of, with the number of
    /// its last message taken.
    epoch: Option<(u64, u32)>,
    /// The epochs of the receiver's tables before (the last first, at most
    /// [`OLD_EPOCHS`]): their messages count no more.
    old_epochs: std::collections::VecDeque<u64>,
    /// The peer decodes the table now: new entries are given.
    pub active: bool,
    /// Packets of conversations without an entry: how many since when.
    wanted: HashMap<Conv, (u64, Instant)>,
    /// Packets of conversations that found the table full.
    pub full: u64,
}

impl Sender {
    /// The entries of `slot`, none; where `wait_from` is given (a start
    /// that is not the first since the boot), no index before [`hold`]
    /// after it.
    pub fn new(slot: u8, wait_from: Option<Instant>) -> Self {
        let n = ENTRIES as usize;
        Self {
            slot,
            entries: vec![None; n],
            freed: vec![wait_from; n],
            gens: vec![false; n],
            by_conv: HashMap::new(),
            epoch: None,
            old_epochs: std::collections::VecDeque::new(),
            active: false,
            wanted: HashMap::new(),
            full: 0,
        }
    }

    fn handle(&self, index: usize) -> u32 {
        u32::from(self.slot) * ENTRIES + u32::try_from(index).unwrap_or(0)
    }

    fn state(&self, index: usize) -> u8 {
        match self.entries[index] {
            None => ST_FREE,
            Some(e) => {
                (if e.confirmed {
                    ST_CONFIRMED
                } else {
                    ST_DEFINING
                }) | u8::from(e.generation)
            }
        }
    }

    /// The confirmed and the defining entries.
    pub fn counts(&self) -> (usize, usize) {
        let confirmed = self
            .entries
            .iter()
            .flatten()
            .filter(|e| e.confirmed)
            .count();
        let all = self.entries.iter().flatten().count();
        (confirmed, all - confirmed)
    }

    /// `packets` more of `conv` without an entry: an index for it where it
    /// has enough and one is free.
    pub fn want(&mut self, conv: Conv, packets: u64, now: Instant) -> Vec<Op> {
        if self.by_conv.contains_key(&conv) || !self.active {
            return Vec::new();
        }
        let (n, since) = self.wanted.entry(conv).or_insert((0, now));
        if now.duration_since(*since) > WANT_WINDOW {
            *n = 0;
            *since = now;
        }
        *n += packets;
        if *n < WANT_MIN {
            return Vec::new();
        }
        let held = hold();
        let Some(index) = (0..self.entries.len())
            .find(|i| self.entries[*i].is_none() && self.freed[*i].is_none_or(|t| now >= t + held))
        else {
            self.full += packets;
            return Vec::new();
        };
        self.wanted.remove(&conv);
        // An index used before gets the other generation.
        if self.freed[index].take().is_some() {
            self.gens[index] = !self.gens[index];
        }
        self.entries[index] = Some(SendEntry {
            conv,
            generation: self.gens[index],
            confirmed: false,
            idle: 0,
        });
        let i = u8::try_from(index).unwrap_or(0);
        self.by_conv.insert(conv, i);
        let handle = self.handle(index);
        vec![
            Op::State {
                handle,
                state: self.state(index),
            },
            Op::Insert {
                key: Key {
                    slot: self.slot,
                    conv,
                },
                handle,
            },
        ]
    }

    /// A message of the receiver: of an epoch it replaced, or not newer
    /// than the last of its epoch, nothing (a copy, or overtaken on the
    /// way); of another epoch (a new table there) every confirmed entry
    /// defines again first, as with a reset; then the entries it confirms
    /// exactly as this box defines them become confirmed, those it missed
    /// define again.
    pub fn message(&mut self, m: &Message) -> Vec<Op> {
        let mut ops = Vec::new();
        if self.old_epochs.contains(&m.epoch) {
            return ops;
        }
        match self.epoch {
            Some((epoch, seq)) if epoch == m.epoch => {
                if m.seq <= seq {
                    return ops;
                }
            }
            before => {
                if let Some((epoch, _)) = before {
                    self.old_epochs.push_front(epoch);
                    self.old_epochs.truncate(OLD_EPOCHS);
                }
                ops.extend(self.demote_all());
            }
        }
        self.epoch = Some((m.epoch, m.seq));
        if m.reset {
            ops.extend(self.demote_all());
        }
        for (index, generation, conv) in &m.confirm {
            let i = usize::from(*index);
            if let Some(e) = &mut self.entries[i]
                && !e.confirmed
                && e.generation == *generation
                && e.conv == *conv
            {
                e.confirmed = true;
                ops.push(Op::State {
                    handle: self.handle(i),
                    state: self.state(i),
                });
            }
        }
        for index in &m.missed {
            let i = usize::from(*index);
            if let Some(e) = &mut self.entries[i]
                && e.confirmed
            {
                e.confirmed = false;
                ops.push(Op::State {
                    handle: self.handle(i),
                    state: self.state(i),
                });
            }
        }
        ops
    }

    fn demote_all(&mut self) -> Vec<Op> {
        let mut ops = Vec::new();
        for i in 0..self.entries.len() {
            if let Some(e) = &mut self.entries[i]
                && e.confirmed
            {
                e.confirmed = false;
                ops.push(Op::State {
                    handle: self.handle(i),
                    state: self.state(i),
                });
            }
        }
        ops
    }

    /// This box stops sending short packets to the peer (it says it no
    /// longer decodes the table, or the compression went off): every entry
    /// defines again, with its index and generation. The receiver's table
    /// may well be the same when it decodes again, so its epoch still
    /// counts: its next messages confirm what it holds (else a peer that
    /// said so for one answer would never confirm anything again).
    pub fn demote(&mut self) -> Vec<Op> {
        self.demote_all()
    }

    /// The receiver's table is gone (the peer's daemon started again):
    /// every entry defines again, with its index and generation; the epoch
    /// of the table before counts no more (a message of the run before
    /// that comes late confirms nothing).
    pub fn reset(&mut self) -> Vec<Op> {
        if let Some((epoch, _)) = self.epoch.take() {
            self.old_epochs.push_front(epoch);
            self.old_epochs.truncate(OLD_EPOCHS);
        }
        self.demote_all()
    }

    /// What a look at the states found (per index: a packet used it since
    /// the last look): the unused count up; returns the touched bytes to
    /// clear and the entries that go (the table is full and they are
    /// unused for [`IDLE_SCANS`], or unused for [`IDLE_SCANS_MAX`]).
    pub fn scanned(&mut self, touched: &[bool], now: Instant) -> Vec<Op> {
        let mut clear = Vec::new();
        let full = self.entries.iter().all(Option::is_some) || self.full > 0;
        let mut gone = Vec::new();
        for i in 0..self.entries.len() {
            let Some(e) = &mut self.entries[i] else {
                continue;
            };
            if touched.get(i).copied().unwrap_or(false) {
                e.idle = 0;
                clear.push(i);
            } else {
                e.idle += 1;
                if e.idle >= IDLE_SCANS_MAX || (full && e.idle >= IDLE_SCANS) {
                    gone.push(i);
                }
            }
        }
        self.full = 0;
        let mut ops: Vec<Op> = clear
            .into_iter()
            .map(|i| Op::State {
                handle: self.handle(i),
                state: self.state(i),
            })
            .collect();
        for i in gone {
            ops.extend(self.free(i, now));
        }
        ops
    }

    /// Frees `index`: its key goes, its state free, given out again
    /// [`hold`] later.
    fn free(&mut self, index: usize, now: Instant) -> Vec<Op> {
        let Some(e) = self.entries[index].take() else {
            return Vec::new();
        };
        self.by_conv.remove(&e.conv);
        self.freed[index] = Some(now);
        vec![
            Op::Delete {
                key: Key {
                    slot: self.slot,
                    conv: e.conv,
                },
            },
            Op::State {
                handle: self.handle(index),
                state: ST_FREE,
            },
        ]
    }

    /// Frees every entry (the peer is gone).
    pub fn free_all(&mut self, now: Instant) -> Vec<Op> {
        (0..self.entries.len())
            .flat_map(|i| self.free(i, now))
            .collect()
    }
}

// --- The receiver -----------------------------------------------------------

/// What the receiver of one peer's slot keeps: its epoch (new with every
/// run, and with every slot given anew), the number of its last message,
/// when it last looked.
#[derive(Debug, Clone)]
pub struct Receiver {
    pub slot: u8,
    pub epoch: u64,
    seq: u32,
    last: Option<u32>,
    /// The peer is to hear that this table is new.
    pub reset: bool,
}

impl Receiver {
    pub fn new(slot: u8, epoch: u64) -> Self {
        Self {
            slot,
            epoch,
            seq: 0,
            last: None,
            reset: true,
        }
    }

    /// What to tell the peer after a look at the entries at `now` (each
    /// message at most [`MSG_CONFIRM_MAX`] entries and [`MSG_MISSED_MAX`]
    /// misses, numbered): the entries definitions came for since the last
    /// look (whole and valid), those short packets missed since; that the
    /// table is new, once.
    pub fn looked(&mut self, entries: &[RxEntry], now: u32) -> Vec<Message> {
        // (At the first look: what came in the last half second.)
        let since = self.last.unwrap_or(now.wrapping_sub(500));
        self.last = Some(now);
        let mut confirm = Vec::new();
        let mut missed = Vec::new();
        for (i, e) in entries.iter().enumerate() {
            let index = u8::try_from(i).unwrap_or(u8::MAX);
            if after(e.dseen, since)
                && let Some((conv, generation)) = e.conv()
            {
                confirm.push((index, generation, conv));
            }
            if after(e.missed, since) {
                missed.push(index);
            }
        }
        let mut out = Vec::new();
        let mut reset = std::mem::take(&mut self.reset);
        let mut confirm = confirm.chunks(MSG_CONFIRM_MAX);
        let mut missed = missed.chunks(MSG_MISSED_MAX);
        loop {
            let c = confirm.next().unwrap_or_default();
            let m = missed.next().unwrap_or_default();
            if c.is_empty() && m.is_empty() && !reset {
                break;
            }
            self.seq = self.seq.wrapping_add(1);
            out.push(Message {
                reset: std::mem::take(&mut reset),
                epoch: self.epoch,
                seq: self.seq,
                confirm: c.to_vec(),
                missed: m.to_vec(),
            });
        }
        out
    }
}

// --- The messages -------------------------------------------------------------

/// What a receiver tells the sender (sealed, [`crate::mtu::wire::table`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// The receiver's table is new: the sender defines everything again.
    pub reset: bool,
    /// The epoch of the receiver's table.
    pub epoch: u64,
    /// The number of the message in its epoch (from 1 on).
    pub seq: u32,
    /// The receiver has these entries (index, generation, conversation;
    /// at most [`MSG_CONFIRM_MAX`]).
    pub confirm: Vec<(u8, bool, Conv)>,
    /// Short packets of these indexes missed (at most [`MSG_MISSED_MAX`]).
    pub missed: Vec<u8>,
}

/// The version of the messages.
const MSG_VERSION: u8 = 1;
/// The entries one message confirms at most.
pub const MSG_CONFIRM_MAX: usize = 48;
/// The misses one message tells at most.
pub const MSG_MISSED_MAX: usize = 64;
/// The bytes of a confirmed entry in a message.
const MSG_ENTRY: usize = 19;
/// The bytes before the entries: version, flags, epoch, number, the counts.
const MSG_HEAD: usize = 1 + 1 + 8 + 4 + 1 + 1;

impl Message {
    /// The message as it goes (at most 16 + 48 * 19 + 64 bytes, below
    /// [`crate::mtu::wire::TABLE_MAX`]); more than it may carry is cut.
    pub fn encode(&self) -> Vec<u8> {
        let confirm = &self.confirm[..self.confirm.len().min(MSG_CONFIRM_MAX)];
        let missed = &self.missed[..self.missed.len().min(MSG_MISSED_MAX)];
        let mut b = Vec::with_capacity(MSG_HEAD + confirm.len() * MSG_ENTRY + missed.len());
        b.push(MSG_VERSION);
        b.push(u8::from(self.reset));
        b.extend_from_slice(&self.epoch.to_be_bytes());
        b.extend_from_slice(&self.seq.to_be_bytes());
        b.push(u8::try_from(confirm.len()).unwrap_or(0));
        b.push(u8::try_from(missed.len()).unwrap_or(0));
        for (index, generation, conv) in confirm {
            b.push(*index);
            b.push(u8::from(*generation) | if conv.tci.is_some() { RX_TAGGED } else { 0 });
            b.extend_from_slice(&conv.vni.to_be_bytes()[1..]);
            b.extend_from_slice(&conv.dst);
            b.extend_from_slice(&conv.src);
            b.extend_from_slice(&conv.tci.unwrap_or(0).to_be_bytes());
        }
        b.extend_from_slice(missed);
        b
    }

    /// The message in `b`; `None` for anything else.
    pub fn decode(b: &[u8]) -> Option<Self> {
        if *b.first()? != MSG_VERSION || b.len() < MSG_HEAD || b[1] & !1 != 0 {
            return None;
        }
        let n = usize::from(b[14]);
        let m = usize::from(b[15]);
        if n > MSG_CONFIRM_MAX || m > MSG_MISSED_MAX || b.len() != MSG_HEAD + n * MSG_ENTRY + m {
            return None;
        }
        let mut confirm = Vec::with_capacity(n);
        for e in b[MSG_HEAD..MSG_HEAD + n * MSG_ENTRY].chunks(MSG_ENTRY) {
            let flags = e[1];
            if flags & !(RX_TAGGED | 1) != 0 {
                return None;
            }
            confirm.push((
                e[0],
                flags & 1 != 0,
                Conv {
                    vni: u32::from_be_bytes([0, e[2], e[3], e[4]]),
                    dst: e[5..11].try_into().ok()?,
                    src: e[11..17].try_into().ok()?,
                    tci: (flags & RX_TAGGED != 0).then(|| u16::from_be_bytes([e[17], e[18]])),
                },
            ));
        }
        Some(Self {
            reset: b[1] & 1 != 0,
            epoch: u64::from_be_bytes(b[2..10].try_into().ok()?),
            seq: u32::from_be_bytes(b[10..14].try_into().ok()?),
            confirm,
            missed: b[MSG_HEAD + n * MSG_ENTRY..].to_vec(),
        })
    }
}

/// What the programs do, in plain Rust, for the tests: the formats as
/// [`super::compress::emit_encode`] and [`super::compress::emit_decode`]
/// write and read them with the table.
#[cfg(test)]
pub(crate) mod reference {
    use std::collections::HashMap;
    use std::net::Ipv4Addr;

    use super::super::compress::reference as v1;
    use super::*;

    /// What the sender's table holds, as the programs see it: the slot of
    /// each peer that takes the table, the handle and state of each key.
    #[derive(Debug, Default, Clone)]
    pub(crate) struct SendTable {
        pub slots: HashMap<Ipv4Addr, u8>,
        pub keys: HashMap<Key, (u8, u8)>,
    }

    /// How a packet left.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) enum Out {
        /// As it was.
        Plain,
        /// v1, a peer without a table.
        V1(Vec<u8>),
        /// v1, the conversation (key) without an entry: noted.
        Wanted(Vec<u8>, Key),
        /// A definition.
        Def(Vec<u8>),
        /// A short packet.
        Short(Vec<u8>),
    }

    impl Out {
        pub(crate) fn bytes<'a>(&'a self, plain: &'a [u8]) -> &'a [u8] {
            match self {
                Self::Plain => plain,
                Self::V1(b) | Self::Wanted(b, _) | Self::Def(b) | Self::Short(b) => b,
            }
        }
    }

    /// The conversation of the VXLAN packet `ip` (from its IP header on)
    /// and the code of its EtherType (0: none, it follows).
    pub(crate) fn conv_of(ip: &[u8]) -> (Conv, u8, u16) {
        let be = |at: usize| u16::from_be_bytes([ip[at], ip[at + 1]]);
        let tagged = be(48) == 0x8100;
        let ether_type = if tagged { be(52) } else { be(48) };
        let code = [(1u8, 0x0800u16), (2, 0x86dd), (3, 0x0806)]
            .iter()
            .find(|(_, t)| *t == ether_type)
            .map_or(0, |(c, _)| *c);
        (
            Conv {
                vni: u32::from_be_bytes([0, ip[32], ip[33], ip[34]]),
                dst: ip[36..42].try_into().unwrap(),
                src: ip[42..48].try_into().unwrap(),
                tci: tagged.then(|| be(50)),
            },
            code,
            ether_type,
        )
    }

    fn set_len_proto(h: &mut [u8], len: usize, proto: u8) {
        h[2..4].copy_from_slice(&u16::try_from(len).unwrap().to_be_bytes());
        h[9] = proto;
        let c = v1::ip_checksum(h);
        h[10..12].copy_from_slice(&c.to_be_bytes());
    }

    /// The packet `ip` to the peers `peers` (that decode v1) with the
    /// table `t`.
    pub(crate) fn encode(ip: &[u8], peers: &[(Ipv4Addr, u16)], t: &SendTable) -> Out {
        let Some(squeezed) = v1::encode(ip, peers) else {
            return Out::Plain;
        };
        let dst = Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]);
        let Some(slot) = t.slots.get(&dst).copied() else {
            return Out::V1(squeezed);
        };
        let (conv, code, ether_type) = conv_of(ip);
        let key = Key { slot, conv };
        let Some((index, state)) = t.keys.get(&key).copied() else {
            return Out::Wanted(squeezed, key);
        };
        let generation = state & ST_GEN != 0;
        let inner = if conv.tci.is_some() { 54 } else { 50 };
        let mut out = ip[..20].to_vec();
        let kind = if generation { KIND_GEN } else { 0 } | code;
        if state & ST_CONFIRMED != 0 {
            out.push(kind);
            out.push(index);
        } else if state & ST_DEFINING != 0 {
            out.push(kind | KIND_DEF | if conv.tci.is_some() { KIND_TAGGED } else { 0 });
            out.extend_from_slice(&ip[32..35]);
            out.push(index);
            out.extend_from_slice(&ip[36..48]);
            if let Some(tci) = conv.tci {
                out.extend_from_slice(&tci.to_be_bytes());
            }
        } else {
            return Out::V1(squeezed);
        }
        if code == 0 {
            out.extend_from_slice(&ether_type.to_be_bytes());
        }
        out.extend_from_slice(&ip[inner..]);
        let n = out.len();
        set_len_proto(&mut out, n, PROTO);
        if state & ST_CONFIRMED != 0 {
            Out::Short(out)
        } else {
            Out::Def(out)
        }
    }

    /// Why a packet of the table is dropped.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Dropped {
        /// Malformed.
        Undecodable,
        /// A short packet without its entry (none, another generation, not
        /// whole, a source without a slot).
        Missed,
    }

    /// The entry a definition writes: its handle, conversation and
    /// generation.
    pub(crate) type Install = Option<(u32, Conv, bool)>;

    /// The packet `ip` of the table decoded with the tunnel port `port`,
    /// the slots of the sources `slots` and the entries `rx` (by handle):
    /// the packet, and the entry a definition writes (handle, conversation,
    /// generation).
    pub(crate) fn decode(
        ip: &[u8],
        port: u16,
        slots: &HashMap<Ipv4Addr, u8>,
        rx: &HashMap<u32, RxEntry>,
    ) -> Result<(Vec<u8>, Install), Dropped> {
        let be = |at: usize| u16::from_be_bytes([ip[at], ip[at + 1]]);
        if ip.len() < 22
            || ip[9] != PROTO
            || ip[0] != 0x45
            || be(6) & 0x3fff != 0
            || usize::from(be(2)) != ip.len()
        {
            return Err(Dropped::Undecodable);
        }
        let kind = ip[20];
        if kind & (KIND_VERSION | KIND_RESERVED) != 0 {
            return Err(Dropped::Undecodable);
        }
        let code = kind & KIND_CODE;
        let generation = kind & KIND_GEN != 0;
        let src = Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]);
        let slot = slots.get(&src).copied();
        let (conv, mut at, install) = if kind & KIND_DEF != 0 {
            let tagged = kind & KIND_TAGGED != 0;
            let need = 21 + 16 + usize::from(tagged) * 2 + usize::from(code == 0) * 2;
            if ip.len() < need {
                return Err(Dropped::Undecodable);
            }
            let index = ip[24];
            let conv = Conv {
                vni: u32::from_be_bytes([0, ip[21], ip[22], ip[23]]),
                dst: ip[25..31].try_into().unwrap(),
                src: ip[31..37].try_into().unwrap(),
                tci: tagged.then(|| be(37)),
            };
            let at = 37 + usize::from(tagged) * 2;
            (conv, at, slot.map(|s| (handle(s, index), conv, generation)))
        } else {
            if kind & KIND_TAGGED != 0 {
                return Err(Dropped::Undecodable);
            }
            let need = 22 + usize::from(code == 0) * 2;
            if ip.len() < need {
                return Err(Dropped::Undecodable);
            }
            let Some(slot) = slot else {
                return Err(Dropped::Missed);
            };
            let e = rx.get(&handle(slot, ip[21])).ok_or(Dropped::Missed)?;
            let (conv, g) = e.conv().ok_or(Dropped::Missed)?;
            if g != generation {
                return Err(Dropped::Missed);
            }
            (conv, 22, None)
        };
        let ether_type = match code {
            1 => 0x0800,
            2 => 0x86dd,
            3 => 0x0806,
            _ => {
                let t = be(at);
                at += 2;
                t
            }
        };
        let mut out = ip[..20].to_vec();
        out.extend_from_slice(&port.to_be_bytes());
        out.extend_from_slice(&port.to_be_bytes());
        out.extend_from_slice(&[0, 0, 0, 0, 8, 0, 0, 0]);
        out.extend_from_slice(&conv.vni.to_be_bytes()[1..]);
        out.push(0);
        out.extend_from_slice(&conv.dst);
        out.extend_from_slice(&conv.src);
        if let Some(tci) = conv.tci {
            out.extend_from_slice(&[0x81, 0]);
            out.extend_from_slice(&tci.to_be_bytes());
        }
        out.extend_from_slice(&ether_type.to_be_bytes());
        out.extend_from_slice(&ip[at..]);
        let n = out.len();
        out[24..26].copy_from_slice(&u16::try_from(n - 20).unwrap().to_be_bytes());
        set_len_proto(&mut out, n, 17);
        Ok((out, install))
    }
}

#[cfg(test)]
mod tests;
