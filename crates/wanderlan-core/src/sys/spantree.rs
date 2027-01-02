//! Which spanning tree messages of the switches go through, in eBPF.
//!
//! The bridge runs no spanning tree of its own and passes the messages
//! (BPDUs, frames to 01:80:c2:00:00:00) of the switches on, so that the
//! switches of all sites make one tree and block a second way between
//! them. Of all switches the one with the lowest identifier is the root.
//!
//! A restart of a box leaves a gap of a few seconds in these messages.
//! The switch that heard of the root through the tunnel then takes itself
//! for the root and says so. That message is wrong as soon as the tunnel
//! is back, but a switch of RSTP that hears it answers with care: it takes
//! its port out of forwarding (802.1D-2004, "dispute") until the other one
//! agreed, some 4 s, and with it whatever hangs there, the uplink of the
//! box too.
//!
//! So the block here ([`emit`], in that of [`super::neigh`] on the
//! incoming frames of every trunk port and tunnel) keeps such a message
//! back until its switch heard the better one. Per bridge and VLAN it
//! notes the best claim: the lowest root a designated port named, where it
//! came in and when. A message is dropped only if
//!
//! * it is a claim, i.e. of a designated port (a configuration message of
//!   802.1D always is),
//! * its root is a worse one than that of the best claim, which came in
//!   through another port at most [`VALID_NS`] ago (three hellos, as long
//!   as a switch itself believes it),
//! * that other port is a trunk port: only the switch that sent the best
//!   claim shuts its port, so each box looks after the switches of its own
//!   site, and a claim waits at one box on its way, not at each,
//! * no two ports name this root (see below), and
//! * it was not dropped for [`HOLD_NS`] yet.
//!
//! Everything else goes through: a better claim at once, one with the same
//! root always (cost, sender and port of the standard only decide between
//! those), the answers of root and alternate ports, topology changes, and
//! the messages of a site whose own root failed (they come in through the
//! port of the best claim). While all switches agree nothing is dropped.
//!
//! *No loop from this.* Two switches with a second way between them agree
//! over that way on one root, so what they say through the tunnel names
//! the same root and passes. If that root is worse than a best claim that
//! is no longer true, the second port that names it proves the second way:
//! from then on it passes. The program counts the time itself, so a claim
//! passes after [`HOLD_NS`] whatever became of the daemon.
//!
//! *The start.* A box that starts has not heard its own switch yet, and
//! the wrong claim may come first. The daemon therefore puts the root the
//! switches agreed on before into the map ([`remember`], from its state
//! directory). Such an entry only holds others back, for [`GRACE_NS`] from
//! the first claim on that meets it (a switch says hello every 2 s); it is
//! never sent, and the first true claim replaces it.
//!
//! *Cost.* None for ARP, IPv4 and IPv6: the block of the devices reads the
//! protocol of the frame anyway, and what is none of these goes on to one
//! more comparison. Only a frame of 802.2 is read.

use std::sync::{Arc, Mutex, PoisonError};

use super::bpf::*;
use super::hook::Claims;

/// The map of the claims: per bridge and VLAN the best one (root 0 in the
/// key), and those that were dropped, by their root.
pub const CLAIM_MAP: &str = "wl_stp";
/// The bridge ([`bridge_id`]) and the VLAN (4 bytes each), the root.
pub const CLAIM_KEY_SIZE: u32 = 16;
/// The best claim: its root, when it came last, its port, and where it is
/// from ([`TRUNK`], [`REMEMBERED`], [`TUNNEL`]). A dropped one: since when,
/// when it came last, its port, 1 where a second port names that root.
pub const CLAIM_VALUE_SIZE: u32 = 24;
/// At most as many.
pub const CLAIM_MAP_SIZE: u32 = 2048;

/// The best claim came in through a trunk port,
const TRUNK: u32 = 0;
/// did so before the start of the daemon, which remembered it,
const REMEMBERED: u32 = 1;
/// or came through a tunnel: the box at the other end keeps others back.
const TUNNEL: u32 = 2;

const SEC: u64 = 1_000_000_000;
/// How long the best claim holds after it came last: three hellos.
pub const VALID_NS: u64 = 6 * SEC;
/// How long a worse claim is kept back at most.
pub const HOLD_NS: u64 = 10 * SEC;
/// How long a remembered root holds from the first claim on that meets it.
pub const GRACE_NS: u64 = 5 * SEC / 2;
/// How long after the start such a claim may come.
pub const REMEMBERED_NS: u64 = 60 * SEC;

/// The protocol of a frame of 802.2 (`ETH_P_802_2`), as the kernel gives it
/// to a frame with a length where others have their EtherType.
pub(super) const ETH_P_802_2: u16 = 0x0004;
/// What is read of the frame: to the end of the root.
pub(super) const READ: i32 = 30;
/// The type of a configuration message, and of one of RSTP and MSTP.
const CONFIG: i32 = 0;
const RAPID: i32 = 2;
/// The role in the flags, and that of a designated port.
const ROLE: i32 = 0x0c;
const DESIGNATED: i32 = 0x0c;

// The stack: where the block of the devices has its keys and values (a
// frame is looked at by one of the two).
const S_KEY: i16 = -264;
const S_VAL: i16 = -304;
// The value of the map.
const V_ROOT: i16 = 0;
const V_SINCE: i16 = 0;
const V_HEARD: i16 = 8;
const V_PORT: i16 = 16;
const V_FLAG: i16 = 20;

/// The bridge named `name` in the keys of the map: the same before and
/// after it is made anew (FNV-1a).
pub fn bridge_id(name: &str) -> u32 {
    name.bytes().fold(0x811c_9dc5, |h, b| {
        (h ^ u32::from(b)).wrapping_mul(0x0100_0193)
    })
}

/// The block for a frame of 802.2 read to [`READ`] (`h`), its VLAN in r7,
/// r6 the skb: on to `next`, or to `drop` with a claim that waits.
pub(super) fn emit(a: &mut Asm, h: Bytes, port: Claims, next: Label, drop: Label) {
    let claim = a.label();
    let take = a.label();
    let fresh = a.label();
    let worse = a.label();
    let new = a.label();
    let one_port = a.label();
    // To 01:80:c2:00:00:00, the LLC of the spanning tree, its protocol 0.
    h.ldx(a, Size::H, R2, 0);
    a.jmpi(JNE, R2, i32::from(u16::from_ne_bytes([0x01, 0x80])), next);
    h.ldx(a, Size::W, R2, 2);
    a.jmpi(JNE, R2, i32::from_ne_bytes([0xc2, 0, 0, 0]), next);
    h.ldx(a, Size::W, R2, 14);
    a.jmpi(JNE, R2, i32::from_ne_bytes([0x42, 0x42, 0x03, 0]), next);
    h.ldx(a, Size::B, R2, 18);
    a.jmpi(JNE, R2, 0, next);
    // A designated port.
    h.ldx(a, Size::B, R2, 20);
    a.jmpi(JEQ, R2, CONFIG, claim);
    a.jmpi(JNE, R2, RAPID, next);
    h.ldx(a, Size::B, R2, 21);
    a.alui(AND, R2, ROLE);
    a.jmpi(JNE, R2, DESIGNATED, next);
    // r9 = the root: the priority, then the MAC address; the lower number
    // is the better one.
    a.bind(claim);
    h.ldx(a, Size::DW, R9, 22);
    a.swap64(R9);
    a.call(KTIME_GET_NS);
    a.mov(R8, R0);

    // The best claim of this bridge and VLAN.
    a.mov(R2, R7);
    a.alui(LSH, R2, 32);
    a.ld_imm64(R3, u64::from(port.bridge));
    a.alu(OR, R2, R3);
    a.stx(Size::DW, R10, S_KEY, R2);
    a.movi(R2, 0);
    a.stx(Size::DW, R10, S_KEY + 8, R2);
    lookup(a);
    a.jmpi(JEQ, R0, 0, take);
    a.ldx(Size::W, R2, R0, V_PORT);
    a.ldx(Size::W, R3, R6, SKB_IFINDEX);
    a.jmp(JEQ, R2, R3, take);
    a.ldx(Size::DW, R3, R0, V_ROOT);
    a.jmp(JLT, R9, R3, take);
    if port.trunk {
        // The switch of this site names it: the entry is its, whoever was
        // first (another site, or the daemon with what it remembered).
        a.jmp(JEQ, R9, R3, take);
    }
    a.ldx(Size::DW, R2, R0, V_HEARD);
    a.mov(R5, R8);
    a.alu(SUB, R5, R2);
    a.ldx(Size::W, R4, R0, V_FLAG);
    a.jmpi(JNE, R4, REMEMBERED as i32, fresh);
    // Remembered from before the start: from the first claim on that it
    // keeps back it is one that ends in `GRACE_NS`.
    a.jmp(JEQ, R9, R3, next);
    a.jmp64(JGT, R5, REMEMBERED_NS, R2, take);
    a.mov(R2, R8);
    a.ld_imm64(R3, VALID_NS - GRACE_NS);
    a.alu(SUB, R2, R3);
    a.stx(Size::DW, R0, V_HEARD, R2);
    a.movi(R2, TRUNK as i32);
    a.stx(Size::W, R0, V_FLAG, R2);
    a.ja(worse);
    a.bind(fresh);
    a.jmp64(JGT, R5, VALID_NS, R2, take);
    a.jmpi(JEQ, R4, TUNNEL as i32, next);
    a.jmp(JEQ, R9, R3, next);

    // A worse one: since when, and does another port name this root too?
    a.bind(worse);
    a.stx(Size::DW, R10, S_KEY + 8, R9);
    lookup(a);
    a.jmpi(JEQ, R0, 0, new);
    a.ldx(Size::DW, R2, R0, V_HEARD);
    a.mov(R5, R8);
    a.alu(SUB, R5, R2);
    a.jmp64(JGT, R5, VALID_NS, R2, new);
    a.stx(Size::DW, R0, V_HEARD, R8);
    a.ldx(Size::W, R2, R0, V_PORT);
    a.ldx(Size::W, R3, R6, SKB_IFINDEX);
    a.jmp(JEQ, R2, R3, one_port);
    a.movi(R2, 1);
    a.stx(Size::W, R0, V_FLAG, R2);
    a.bind(one_port);
    a.ldx(Size::W, R2, R0, V_FLAG);
    a.jmpi(JNE, R2, 0, next);
    a.ldx(Size::DW, R2, R0, V_SINCE);
    a.mov(R5, R8);
    a.alu(SUB, R5, R2);
    a.jmp64(JGT, R5, HOLD_NS, R2, next);
    a.ja(drop);

    a.bind(new);
    put(a, R8, 0);
    a.ja(drop);

    // The best one now.
    a.bind(take);
    put(a, R9, if port.trunk { TRUNK } else { TUNNEL });
    a.ja(next);
}

/// r0 = the entry of the key on the stack, 0 without one.
fn lookup(a: &mut Asm) {
    a.ld_map_fd(R1, MAP_CLAIMS);
    a.mov(R2, R10);
    a.alui(ADD, R2, i32::from(S_KEY));
    a.call(MAP_LOOKUP_ELEM);
}

/// The entry of the key on the stack: `first` its first number, heard now
/// (r8) on this interface, with `flag`. (If the map takes none, the next
/// claim is again the first.)
fn put(a: &mut Asm, first: u8, flag: u32) {
    a.stx(Size::DW, R10, S_VAL + V_ROOT, first);
    a.stx(Size::DW, R10, S_VAL + V_HEARD, R8);
    // (The port and the flag at once: see `st8` in [`super::frag`].)
    const { assert!(V_FLAG == V_PORT + 4) };
    a.ldx(Size::W, R2, R6, SKB_IFINDEX);
    if flag != 0 {
        a.movi(R3, flag as i32);
        a.alui(LSH, R3, 32);
        a.alu(OR, R2, R3);
    }
    a.stx(Size::DW, R10, S_VAL + V_PORT, R2);
    a.ld_map_fd(R1, MAP_CLAIMS);
    a.mov(R2, R10);
    a.alui(ADD, R2, i32::from(S_KEY));
    a.mov(R3, R10);
    a.alui(ADD, R3, i32::from(S_VAL));
    a.movi(R4, 0);
    a.call(MAP_UPDATE_ELEM);
}

// --- What the daemon does with the map ---------------------------------------------

static MAP: Mutex<Option<Arc<Map>>> = Mutex::new(None);

/// The map of this process: made by the first call (again after one that
/// failed), kept until it ends.
pub fn claim_map() -> Result<Arc<Map>, String> {
    let mut made = MAP.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(m) = &*made {
        return Ok(Arc::clone(m));
    }
    let m = Arc::new(new_map()?);
    *made = Some(Arc::clone(&m));
    Ok(m)
}

/// The map of this process where it was made; `None` before.
pub fn made_claim_map() -> Option<Arc<Map>> {
    MAP.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .as_ref()
        .map(Arc::clone)
}

fn new_map() -> Result<Map, String> {
    Map::lru_hash(CLAIM_MAP, CLAIM_KEY_SIZE, CLAIM_VALUE_SIZE, CLAIM_MAP_SIZE)
}

/// The best claim of a bridge and VLAN.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Best {
    /// The bridge ([`bridge_id`]).
    pub bridge: u32,
    /// The VLAN.
    pub vid: u16,
    /// The root: its priority, then its MAC address.
    pub root: u64,
}

/// A claim that was kept back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Held {
    /// What it named.
    pub claim: Best,
    /// The interface it came in on first.
    pub ifindex: u32,
    /// The time of the first one (`CLOCK_MONOTONIC`, nanoseconds).
    pub since: u64,
    /// The time of the last one.
    pub heard: u64,
    /// A second port names that root: it passes.
    pub two_ports: bool,
}

/// What the programs know ([`read`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Seen {
    /// The best claims that hold (not the remembered ones), each with
    /// whether it came in through a trunk port.
    pub best: Vec<(Best, bool)>,
    /// The claims that were kept back.
    pub held: Vec<Held>,
}

/// What is in the map at `now` (`CLOCK_MONOTONIC`, nanoseconds).
pub fn read(map: &Map, now: u64) -> Result<Seen, String> {
    let Seen { mut best, mut held } = Seen::default();
    for (key, value) in map.entries()? {
        let Some((claim, [first, heard], [ifindex, flag])) = entry(&key, &value) else {
            continue;
        };
        if claim.root != 0 {
            held.push(Held {
                claim,
                ifindex,
                since: first,
                heard,
                two_ports: flag != 0,
            });
        } else if flag != REMEMBERED && ifindex != 0 && now.saturating_sub(heard) <= VALID_NS {
            best.push((
                Best {
                    root: first,
                    ..claim
                },
                flag == TRUNK,
            ));
        }
    }
    best.sort_unstable();
    held.sort_unstable_by_key(|h| (h.since, h.claim));
    Ok(Seen { best, held })
}

/// An entry: the key (`root` 0: the best claim), the two times or the root
/// and a time, the port and the flag.
fn entry(key: &[u8], value: &[u8]) -> Option<(Best, [u64; 2], [u32; 2])> {
    let u32_at =
        |b: &[u8], at: usize| Some(u32::from_ne_bytes(b.get(at..at + 4)?.try_into().ok()?));
    let u64_at =
        |b: &[u8], at: usize| Some(u64::from_ne_bytes(b.get(at..at + 8)?.try_into().ok()?));
    Some((
        Best {
            bridge: u32_at(key, 0)?,
            vid: u16::try_from(u32_at(key, 4)?).ok()?,
            root: u64_at(key, 8)?,
        },
        [u64_at(value, 0)?, u64_at(value, 8)?],
        [u32_at(value, 16)?, u32_at(value, 20)?],
    ))
}

/// Puts the root the switches agreed on before the start into the map, at
/// `now` (`CLOCK_MONOTONIC`, nanoseconds), where nothing was heard yet: it
/// keeps worse claims back for a moment (see the module doc).
pub fn remember(map: &Map, best: &Best, now: u64) -> Result<bool, String> {
    let mut key = [0u8; CLAIM_KEY_SIZE as usize];
    key[..4].copy_from_slice(&best.bridge.to_ne_bytes());
    key[4..8].copy_from_slice(&u32::from(best.vid).to_ne_bytes());
    let mut value = [0u8; CLAIM_VALUE_SIZE as usize];
    value[..8].copy_from_slice(&best.root.to_ne_bytes());
    value[8..16].copy_from_slice(&now.to_ne_bytes());
    value[20..].copy_from_slice(&REMEMBERED.to_ne_bytes());
    map.insert(&key, &value)
}

/// A root as switches show it: `8000.0200005e0001`.
pub fn root_text(root: u64) -> String {
    format!("{:04x}.{:012x}", root >> 48, root & 0xffff_ffff_ffff)
}

/// The root of [`root_text`].
pub fn parse_root(text: &str) -> Option<u64> {
    let (priority, mac) = text.split_once('.')?;
    let hex = |t: &str, len: usize| {
        (t.len() == len && t.bytes().all(|b| b.is_ascii_hexdigit()))
            .then(|| u64::from_str_radix(t, 16).ok())
            .flatten()
    };
    Some(hex(priority, 4)? << 48 | hex(mac, 12)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: u64 = 0x1000_0200_005e_0001;
    const B: u64 = 0x8000_0200_005e_0002;

    #[test]
    fn a_root_reads_back_as_switches_show_it() {
        assert_eq!(root_text(A), "1000.0200005e0001");
        for root in [A, B, 1, u64::MAX] {
            assert_eq!(parse_root(&root_text(root)), Some(root));
        }
        for bad in [
            "",
            "8000",
            "8000.",
            "8000.0200005e000",
            "+800.0200005e0002",
            "8000.0200005e00020",
        ] {
            assert_eq!(parse_root(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_bridge_keeps_its_number() {
        // (The state file outlives an update only with the same numbers in
        // the programs of one run: they are made from the name each time.)
        assert_eq!(bridge_id("br0"), bridge_id("br0"));
        assert_ne!(bridge_id("br0"), bridge_id("br1"));
        assert_ne!(bridge_id("wl-a"), bridge_id("wl-b"));
    }

    /// The tests that need a real kernel (see the tests of
    /// [`crate::sys::frag`]).
    mod in_kernel {
        use std::os::fd::{AsRawFd as _, OwnedFd};

        use super::*;
        use crate::sys::bpf::{restricted, test_run_from};
        use crate::sys::hook::{
            DHCP_KEY_SIZE, DHCP_MAP, DHCP_MAP_SIZE, DHCP_SCRATCH_MAP, DHCP_VALUE_SIZE, HookSpec,
            NEIGH_KEY_SIZE, NEIGH_MAP, NEIGH_MAP_SIZE, NEIGH_VALUE_SIZE, Neigh,
        };
        use crate::sys::hookgen;
        use crate::sys::tc::Direction;

        const PASS: u32 = TC_ACT_UNSPEC as u32;
        const HELD: u32 = TC_ACT_SHOT as u32;
        const BRIDGE: u32 = 0x9000_0007;
        /// The ports: a trunk port, two tunnels.
        const SWITCH: u32 = 11;
        const FAR: u32 = 12;
        const OTHER: u32 = 13;

        /// The role of the port that sends a message.
        #[derive(Clone, Copy)]
        enum Says {
            Config,
            Designated,
            Root,
            Alternate,
            Change,
        }

        fn bpdu(says: Says, root: u64) -> Vec<u8> {
            let mut f = vec![1, 0x80, 0xc2, 0, 0, 0, 2, 0, 0, 0, 0, 9, 0, 39];
            f.extend_from_slice(&[0x42, 0x42, 3, 0, 0]);
            f.extend_from_slice(&match says {
                Says::Config => [0, 0, 0],
                Says::Designated => [2, 2, 0x3c],
                Says::Root => [2, 2, 0x38],
                Says::Alternate => [2, 2, 0x34],
                Says::Change => [0, 0x80, 0],
            });
            f.extend_from_slice(&root.to_be_bytes());
            f.extend_from_slice(&[0, 0, 0, 0]);
            f.extend_from_slice(&root.to_be_bytes());
            f.extend_from_slice(&[0x80, 1, 0, 0, 20, 0, 2, 0, 15, 0, 0]);
            f.resize(60, 0);
            f
        }

        /// The program of the ports of a bridge and its maps. A test run
        /// has one interface (the loopback, 1): the entries of the port a
        /// message comes in on have its number meanwhile.
        struct Bridge {
            claims: Map,
            others: [Map; 3],
            trunk: OwnedFd,
            tunnel: OwnedFd,
        }

        impl Bridge {
            fn new(bridge: Option<u32>, access: Access) -> Self {
                restricted(|| {
                    let map = new_map().unwrap();
                    let others = [
                        Map::lru_hash(NEIGH_MAP, NEIGH_KEY_SIZE, NEIGH_VALUE_SIZE, NEIGH_MAP_SIZE)
                            .unwrap(),
                        Map::lru_hash(DHCP_MAP, DHCP_KEY_SIZE, DHCP_VALUE_SIZE, DHCP_MAP_SIZE)
                            .unwrap(),
                        Map::percpu_array(DHCP_SCRATCH_MAP, DHCP_VALUE_SIZE, 1).unwrap(),
                    ];
                    let load = |trunk| {
                        let claims = bridge.map(|bridge| Claims { bridge, trunk });
                        Self::load(claims, 30, &map, &others, access)
                    };
                    Self {
                        trunk: load(true),
                        tunnel: load(false),
                        claims: map,
                        others,
                    }
                })
            }

            fn load(
                claims: Option<Claims>,
                pvid: u16,
                map: &Map,
                [neigh, dhcp, scratch]: &[Map; 3],
                access: Access,
            ) -> OwnedFd {
                let spec = HookSpec {
                    neigh: Some(Neigh {
                        untagged_vid: Some(pvid),
                        claims,
                    }),
                    access,
                    ..HookSpec::new(Direction::Ingress)
                };
                let mut insns = hookgen::program(&spec);
                let mut fds = vec![
                    (MAP_NEIGH, neigh.fd().as_raw_fd()),
                    (MAP_DHCP_SEEN, dhcp.fd().as_raw_fd()),
                    (MAP_DHCP_SCRATCH, scratch.fd().as_raw_fd()),
                ];
                if claims.is_some() {
                    fds.push((MAP_CLAIMS, map.fd().as_raw_fd()));
                }
                set_maps(&mut insns, &fds).unwrap();
                crate::sys::bpf::load(&insns, "test_stp").unwrap_or_else(|e| panic!("{e}"))
            }

            /// Every entry through `f` (its key, its two times or the root
            /// and a time, its port).
            fn change(&self, f: impl Fn(&[u8], &mut [u64; 2], &mut u32)) {
                for (key, mut value) in self.claims.entries().unwrap() {
                    let (_, mut times, [mut port, _]) = entry(&key, &value).unwrap();
                    f(&key, &mut times, &mut port);
                    value[..8].copy_from_slice(&times[0].to_ne_bytes());
                    value[8..16].copy_from_slice(&times[1].to_ne_bytes());
                    value[16..20].copy_from_slice(&port.to_ne_bytes());
                    self.claims.update(&key, &value).unwrap();
                }
            }

            /// The message comes in on `port`: what becomes of it (always
            /// as it was).
            fn hears(&self, port: u32, says: Says, root: u64) -> u32 {
                let swap = |from: u32, to: u32| {
                    self.change(|_, _, p| {
                        if *p == from {
                            *p = to;
                        }
                    });
                };
                swap(port, 1);
                let frame = bpdu(says, root);
                let prog = if port == SWITCH {
                    &self.trunk
                } else {
                    &self.tunnel
                };
                let (ret, out) = test_run_from(prog, &frame, 0).unwrap();
                assert_eq!(out, frame);
                swap(1, port);
                ret
            }

            /// `tenths` of a second go by. (The clock starts at the boot:
            /// the times may pass 0, the programs only use differences.)
            fn wait(&self, tenths: u64) {
                let ago = tenths * SEC / 10;
                self.change(|key, times, _| {
                    times[1] = times[1].wrapping_sub(ago);
                    // (The first number of the best claim is its root.)
                    if key[8..] != [0; 8] {
                        times[0] = times[0].wrapping_sub(ago);
                    }
                });
            }
        }

        fn all(f: impl Fn(&Bridge, Access)) {
            for access in Access::ALL {
                f(&Bridge::new(Some(BRIDGE), access), access);
            }
        }

        #[test]
        #[ignore = "needs CAP_BPF"]
        fn a_worse_claim_waits_until_its_switch_agrees() {
            all(|b, access| {
                assert_eq!(b.hears(SWITCH, Says::Designated, A), PASS, "{access:?}");
                b.wait(5);
                // The switch behind the tunnel took itself for the root.
                assert_eq!(b.hears(FAR, Says::Designated, B), HELD, "{access:?}");
                assert_eq!(b.hears(FAR, Says::Config, B), HELD, "802.1D");
                b.wait(10);
                assert_eq!(b.hears(SWITCH, Says::Designated, A), PASS, "the better one");
                // It heard that one: its answers, then its claims go through.
                assert_eq!(b.hears(FAR, Says::Root, A), PASS);
                assert_eq!(b.hears(FAR, Says::Alternate, A), PASS);
                assert_eq!(b.hears(FAR, Says::Designated, A), PASS, "the same root");
                assert_eq!(b.hears(FAR, Says::Change, 0), PASS, "topology change");
                // What is no claim passes, whatever root it names.
                assert_eq!(b.hears(FAR, Says::Root, B), PASS);
            });
        }

        #[test]
        #[ignore = "needs CAP_BPF"]
        fn a_box_looks_after_its_own_switches_only() {
            all(|b, _| {
                assert_eq!(b.hears(SWITCH, Says::Designated, B), PASS);
                assert_eq!(b.hears(FAR, Says::Designated, A), PASS, "the better one");
                // The box at the other end keeps it back, not each on the way.
                assert_eq!(b.hears(SWITCH, Says::Designated, B), PASS);
                assert_eq!(b.hears(OTHER, Says::Designated, B), PASS);
                assert_eq!(b.hears(SWITCH, Says::Root, A), PASS);
                let now = crate::sys::pacer::monotonic_ns();
                let far = Best {
                    bridge: BRIDGE,
                    vid: 30,
                    root: A,
                };
                assert_eq!(read(&b.claims, now).unwrap().best, [(far, false)]);
            });
        }

        #[test]
        #[ignore = "needs CAP_BPF"]
        fn the_switch_of_the_site_counts_where_two_ports_name_one_root() {
            all(|b, _| {
                assert_eq!(b.hears(FAR, Says::Designated, A), PASS);
                assert_eq!(b.hears(OTHER, Says::Designated, B), PASS, "not ours");
                assert_eq!(b.hears(SWITCH, Says::Designated, A), PASS);
                assert_eq!(b.hears(FAR, Says::Designated, A), PASS);
                assert_eq!(b.hears(OTHER, Says::Designated, B), HELD);
                b.wait(40);
                assert_eq!(b.hears(SWITCH, Says::Designated, A), PASS);
                b.wait(40);
                assert_eq!(b.hears(OTHER, Says::Designated, B), HELD, "heard since");
            });
        }

        #[test]
        #[ignore = "needs CAP_BPF"]
        fn a_claim_waits_ten_seconds_at_most() {
            all(|b, _| {
                let mut held = 0;
                for _ in 0..8 {
                    assert_eq!(b.hears(SWITCH, Says::Designated, A), PASS);
                    if b.hears(FAR, Says::Designated, B) == HELD {
                        held += 1;
                    }
                    b.wait(20);
                }
                // At 0, 2, 4, 6, 8 s (at 10 s a moment has passed too).
                assert_eq!(held, 5);
                // Silent for a while, then again: it waits anew.
                b.wait(70);
                assert_eq!(b.hears(SWITCH, Says::Designated, A), PASS);
                assert_eq!(b.hears(FAR, Says::Designated, B), HELD);
            });
        }

        #[test]
        #[ignore = "needs CAP_BPF"]
        fn a_new_root_at_the_same_site_passes_at_once() {
            all(|b, _| {
                assert_eq!(b.hears(SWITCH, Says::Designated, A), PASS);
                b.wait(20);
                // The old root is gone: the switches there chose another.
                assert_eq!(b.hears(SWITCH, Says::Designated, B), PASS);
                assert_eq!(b.hears(FAR, Says::Designated, B + 1), HELD);
                // The best one is silent: after three hellos it is void.
                b.wait(61);
                assert_eq!(b.hears(FAR, Says::Designated, B + 1), PASS);
            });
        }

        #[test]
        #[ignore = "needs CAP_BPF"]
        fn two_ports_that_name_one_root_have_a_second_way() {
            all(|b, _| {
                // The root of this site is gone; the switches behind two
                // tunnels agreed over a way of their own.
                assert_eq!(b.hears(SWITCH, Says::Designated, A), PASS);
                b.wait(40);
                assert_eq!(b.hears(FAR, Says::Designated, B), HELD);
                assert_eq!(b.hears(OTHER, Says::Designated, B), PASS, "the second port");
                assert_eq!(b.hears(FAR, Says::Designated, B), PASS, "from then on");
                assert_eq!(b.hears(FAR, Says::Designated, B + 1), HELD, "another root");
            });
        }

        #[test]
        #[ignore = "needs CAP_BPF"]
        fn a_remembered_root_holds_a_moment_and_no_longer() {
            all(|b, access| {
                let known = Best {
                    bridge: BRIDGE,
                    vid: 30,
                    root: A,
                };
                let start = || {
                    for (key, _) in b.claims.entries().unwrap() {
                        b.claims.delete(&key).unwrap();
                    }
                    let now = crate::sys::pacer::monotonic_ns();
                    assert_eq!(remember(&b.claims, &known, now), Ok(true));
                    assert_eq!(read(&b.claims, now).unwrap().best, [], "not heard now");
                };
                start();
                b.wait(80);
                assert_eq!(b.hears(FAR, Says::Designated, B), HELD, "{access:?}");
                b.wait(20);
                assert_eq!(b.hears(FAR, Says::Designated, B), HELD);
                b.wait(6);
                assert_eq!(b.hears(FAR, Says::Designated, B), PASS, "2.5 s");
                // The switch of the box speaks: from then on it is real.
                start();
                assert_eq!(b.hears(FAR, Says::Designated, B), HELD);
                assert_eq!(b.hears(SWITCH, Says::Designated, A), PASS);
                b.wait(50);
                assert_eq!(b.hears(FAR, Says::Designated, B), HELD);
                // Before any worse claim: at once.
                start();
                assert_eq!(b.hears(SWITCH, Says::Designated, A), PASS);
                assert_eq!(
                    read(&b.claims, crate::sys::pacer::monotonic_ns())
                        .unwrap()
                        .best,
                    [(known, true)]
                );
                // A better one than the remembered passes, and long after
                // the start none is held back.
                start();
                assert_eq!(b.hears(FAR, Says::Designated, A - 1), PASS);
                start();
                b.wait(610);
                assert_eq!(b.hears(FAR, Says::Designated, B), PASS);
                // Never over what a switch said.
                assert_eq!(remember(&b.claims, &known, 0), Ok(false));
            });
        }

        #[test]
        #[ignore = "needs CAP_BPF"]
        fn bridges_and_vlans_have_trees_of_their_own() {
            all(|b, access| {
                assert_eq!(b.hears(SWITCH, Says::Designated, A), PASS);
                for (bridge, pvid) in [(BRIDGE, 31), (BRIDGE + 1, 30)] {
                    let claims = Some(Claims {
                        bridge,
                        trunk: false,
                    });
                    let prog =
                        restricted(|| Bridge::load(claims, pvid, &b.claims, &b.others, access));
                    let frame = bpdu(Says::Designated, B);
                    assert_eq!(test_run_from(&prog, &frame, 0).unwrap().0, PASS);
                }
                assert_eq!(b.hears(FAR, Says::Designated, B), HELD);
                // Another protocol of 802.2, or to another address: no
                // message of the spanning tree.
                for (at, byte) in [(14, 0xaa), (5, 2), (18, 1)] {
                    let mut frame = bpdu(Says::Designated, B);
                    frame[at] = byte;
                    assert_eq!(test_run_from(&b.tunnel, &frame, 0).unwrap().0, PASS, "{at}");
                }
                let short = &bpdu(Says::Designated, B)[..28];
                assert_eq!(
                    test_run_from(&b.tunnel, short, 0).unwrap().0,
                    PASS,
                    "cut off"
                );
            });
        }

        #[test]
        #[ignore = "needs CAP_BPF"]
        fn with_the_setting_off_everything_passes() {
            for access in Access::ALL {
                let b = Bridge::new(None, access);
                assert_eq!(b.hears(SWITCH, Says::Designated, A), PASS);
                assert_eq!(b.hears(FAR, Says::Designated, B), PASS);
                assert_eq!(b.claims.entries().unwrap().len(), 0);
            }
        }
    }
}
