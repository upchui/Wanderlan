//! Broadcast storm control on the tunnels, in eBPF (settings `storm` and
//! `[storm_vlans]`).
//!
//! A loop behind a trunk port or a device gone wrong can flood a VLAN with
//! broadcasts; the bridge floods every one of them into every tunnel, and
//! so to every other site. This block ([`emit`]) of the program on the
//! egress of every tunnel ([`super::hook`]) lets at most the limit of
//! broadcast and multicast frames of a VLAN through per second; the rest
//! is dropped and counted ([`Count::StormDrop`], with the VLAN). Each tunnel
//! has a window per VLAN of its own: a storm toward one site leaves the
//! others their share.
//!
//! * **Which frames:** broadcast and multicast as `skb->pkt_type` says it
//!   (`eth_type_trans` set it from the destination MAC where the frame came
//!   in, as the local breakouts read it). Unicast to an address the bridge
//!   has not learned is flooded too, but leaves a tunnel like any other
//!   unicast: it cannot be told apart here and is never limited.
//! * **Which VLAN:** the tag in the metadata of the frame (every frame
//!   leaves a tunnel tagged by the bridge, see [`super::split`]), the
//!   limit of the VLAN a decision tree of immediates (those of single
//!   VLANs, else that of every VLAN; none: the frame goes on). A frame
//!   without such a tag (one the box sends itself, a keepalive) is never
//!   limited.
//! * **The window:** an entry per interface and VLAN in the map
//!   [`STORM_MAP`] of the daemon: the start of the window (ns of
//!   `CLOCK_MONOTONIC`) and the frames in it. A frame more than a second
//!   after the start starts a new window; one beyond the limit within it is
//!   dropped. The map is shared by the CPUs and written without atomic
//!   operations: two CPUs at once may count one frame less, or both start
//!   a window. The limit is a rate, not exact.
//!
//! It comes right after the split horizon and the drops of the local
//! breakouts (a frame they drop is no part of the flood toward the tunnel)
//! and before the split of packets too large ([`super::frag`]): a frame it
//! drops is not split first. The copies of the split run through the whole
//! program again and are counted as frames of their own (a broadcast that
//! large is rare).
//!
//! Unicast costs three instructions (`pkt_type`), a broadcast in a VLAN
//! without a limit a few more; one with a limit a lookup of the map and,
//! once per window, an update.

use std::collections::BTreeMap;

use super::bpf::*;
use super::hook::Count;
use crate::config::Storm;

/// Name of the map of the windows (LRU hash, owned by the daemon, not
/// pinned): key the interface (`__sk_buff.ifindex`, u32) in the low half
/// of a u64 of the host and the VLAN in the high; value the start of the
/// window (u64, ns of `CLOCK_MONOTONIC`) and the frames in it (u64). A
/// window that goes when the map is full starts anew.
pub const STORM_MAP: &str = "wl_storm";
/// Entries of the map (a tunnel and VLAN with broadcasts each).
pub const STORM_MAP_SIZE: u32 = 4096;
/// The size of a key of the map.
pub const STORM_KEY_SIZE: u32 = 8;
/// The size of a value of the map.
pub const STORM_VALUE_SIZE: u32 = 16;
/// The length of a window.
const WINDOW_NS: i32 = 1_000_000_000;
/// The key and a new value on the stack: below where every other block
/// writes in parts or by a helper after this one (the split of packets
/// down to -456), so no later write meets a slot these stores of 8 bytes
/// spilled into (see `st8` in [`super::frag`]).
const S_KEY: i16 = -472;
const S_VALUE: i16 = -488;

/// The limits of the broadcast and multicast frames out of a tunnel, per
/// VLAN (frames per second).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct StormLimits {
    /// The limit of every VLAN not in `vlans`; `None`: none.
    pub limit: Option<u32>,
    /// The VLANs with a limit of their own (`None`: none), sorted; none
    /// with that of every VLAN.
    pub vlans: Vec<(u16, Option<u32>)>,
}

impl StormLimits {
    /// The limits of the settings `storm` (`every`) and `[storm_vlans]`;
    /// `None` where no VLAN has one.
    pub fn of(every: Storm, vlans: &BTreeMap<u16, Storm>) -> Option<Self> {
        let per_second = |s: Storm| match s {
            Storm::Off => None,
            Storm::Limit(n) => Some(n),
        };
        let limit = per_second(every);
        let vlans: Vec<(u16, Option<u32>)> = vlans
            .iter()
            .map(|(vid, s)| (*vid, per_second(*s)))
            .filter(|(_, l)| *l != limit)
            .collect();
        (limit.is_some() || vlans.iter().any(|(_, l)| l.is_some())).then_some(Self { limit, vlans })
    }

    /// The limit of the VLAN `vid`, if it has one.
    pub fn of_vlan(&self, vid: u16) -> Option<u32> {
        self.vlans
            .iter()
            .find(|(v, _)| *v == vid)
            .map_or(self.limit, |(_, l)| *l)
    }

    /// As the name of the filter says it: `storm=50`, `storm=50,20:5000,40:off`.
    pub fn token(&self) -> String {
        let n = |l: Option<u32>| l.map_or_else(|| "off".to_string(), |n| n.to_string());
        let mut out = format!("storm={}", n(self.limit));
        for (vid, l) in &self.vlans {
            out.push_str(&format!(",{vid}:{}", n(*l)));
        }
        out
    }

    /// For the log: "broadcast and multicast limited to 50 frames/s per
    /// VLAN (VLAN 20: 5000, VLAN 40: none)".
    pub fn describe(&self) -> String {
        let n = |l: Option<u32>| l.map_or_else(|| "none".to_string(), |n| n.to_string());
        let vlans: Vec<String> = self
            .vlans
            .iter()
            .map(|(vid, l)| format!("VLAN {vid}: {}", n(*l)))
            .collect();
        let mut out = match self.limit {
            Some(limit) => format!("broadcast and multicast limited to {limit} frames/s per VLAN"),
            None => "broadcast and multicast limited per VLAN in frames/s".to_string(),
        };
        if !vlans.is_empty() {
            out.push_str(&format!(" ({})", vlans.join(", ")));
        }
        out
    }
}

/// The block of a tunnel: a broadcast or multicast frame beyond the limit
/// of its VLAN in its window goes to `drop` (counted where `count`), every
/// other one on to `next`, r6 the skb. Nothing is left in the registers.
pub(super) fn emit(a: &mut Asm, limits: &StormLimits, count: bool, next: Label, drop: Label) {
    if limits.limit.is_none() && limits.vlans.iter().all(|(_, l)| l.is_none()) {
        // (No VLAN with a limit: [`StormLimits::of`] gives none such.)
        return;
    }
    let flood = a.label();
    let limited = a.label();
    let same = a.label();
    let new = a.label();
    a.ldx(Size::W, R2, R6, SKB_PKT_TYPE);
    a.jmpi(JEQ, R2, PACKET_BROADCAST, flood);
    a.jmpi(JNE, R2, PACKET_MULTICAST, next);
    a.bind(flood);
    // The VLAN of the tag in the metadata (none: never limited) into r7.
    a.ldx(Size::W, R2, R6, SKB_VLAN_PRESENT);
    a.jmpi(JEQ, R2, 0, next);
    a.ldx(Size::W, R7, R6, SKB_VLAN_TCI);
    a.alui(AND, R7, 0x0fff);
    // Its limit into r8: a leaf per limit, the VLANs of one in ranges.
    let mut leaves: BTreeMap<u32, Label> = BTreeMap::new();
    let mut leaf = |a: &mut Asm, l: Option<u32>| match l {
        Some(n) => *leaves.entry(n).or_insert_with(|| a.label()),
        None => next,
    };
    let mut ranges: Vec<(i32, i32, Label)> = Vec::new();
    let mut last: Option<(u16, Option<u32>)> = None;
    for &(vid, l) in &limits.vlans {
        let to = leaf(a, l);
        let joins = last.is_some_and(|(v, before)| v + 1 == vid && before == l);
        match ranges.last_mut() {
            Some(range) if joins => range.1 = i32::from(vid),
            _ => ranges.push((i32::from(vid), i32::from(vid), to)),
        }
        last = Some((vid, l));
    }
    let every = leaf(a, limits.limit);
    a.tree(R7, &ranges, every);
    for (n, at) in leaves {
        a.bind(at);
        a.movi(R8, i32::try_from(n).unwrap_or(i32::MAX));
        a.ja(limited);
    }
    a.bind(limited);
    // The key: the interface in the low half, the VLAN in the high.
    a.ldx(Size::W, R2, R6, SKB_IFINDEX);
    a.mov(R3, R7);
    a.alui(LSH, R3, 32);
    a.alu(OR, R2, R3);
    a.stx(Size::DW, R10, S_KEY, R2);
    a.call(KTIME_GET_NS);
    a.mov(R9, R0);
    a.ld_map_fd(R1, MAP_STORM);
    a.mov(R2, R10);
    a.alui(ADD, R2, i32::from(S_KEY));
    a.call(MAP_LOOKUP_ELEM);
    a.jmpi(JEQ, R0, 0, new);
    // A window more than a second old: a new one with this frame.
    a.ldx(Size::DW, R3, R0, 0);
    a.mov(R4, R9);
    a.alu(SUB, R4, R3);
    a.jmpi(JLT, R4, WINDOW_NS, same);
    a.stx(Size::DW, R0, 0, R9);
    a.movi(R3, 1);
    a.stx(Size::DW, R0, 8, R3);
    a.ja(next);
    // One more in the window: beyond the limit, dropped.
    a.bind(same);
    a.ldx(Size::DW, R3, R0, 8);
    a.alui(ADD, R3, 1);
    a.stx(Size::DW, R0, 8, R3);
    a.jmp(JLE, R3, R8, next);
    if count {
        // (The kind with the VLAN: its code, see `Count::code`.)
        let kind = i32::try_from(Count::StormDrop(0).code()).unwrap_or(0);
        super::hookgen::count_by(a, |a| {
            a.mov(R3, R7);
            a.alui(LSH, R3, 16);
            a.alui(OR, R3, kind);
        });
    }
    a.ja(drop);
    // The first frame of this interface and VLAN (or since its entry went).
    a.bind(new);
    a.stx(Size::DW, R10, S_VALUE, R9);
    a.sti(Size::DW, R10, S_VALUE + 8, 1);
    a.ld_map_fd(R1, MAP_STORM);
    a.mov(R2, R10);
    a.alui(ADD, R2, i32::from(S_KEY));
    a.mov(R3, R10);
    a.alui(ADD, R3, i32::from(S_VALUE));
    a.movi(R4, 0);
    a.call(MAP_UPDATE_ELEM);
    a.ja(next);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::hook::HookSpec;
    use crate::sys::hookgen;
    use crate::sys::tc::Direction;

    /// Every VLAN at 50, VLAN 20 at 5000, VLAN 40 none.
    fn limits() -> StormLimits {
        StormLimits::of(
            Storm::Limit(50),
            &[
                (20, Storm::Limit(5000)),
                (30, Storm::Limit(50)),
                (40, Storm::Off),
            ]
            .into(),
        )
        .unwrap()
    }

    #[test]
    fn the_limits_come_from_the_settings() {
        // A VLAN with the limit of every VLAN is none of its own.
        assert_eq!(
            limits(),
            StormLimits {
                limit: Some(50),
                vlans: vec![(20, Some(5000)), (40, None)],
            }
        );
        assert_eq!(limits().token(), "storm=50,20:5000,40:off");
        let of = |vid| limits().of_vlan(vid);
        assert_eq!(
            (of(10), of(20), of(30), of(40)),
            (Some(50), Some(5000), Some(50), None)
        );
        assert_eq!(
            limits().describe(),
            "broadcast and multicast limited to 50 frames/s per VLAN (VLAN 20: 5000, VLAN 40: none)"
        );
        // Nothing limited: no block.
        assert_eq!(StormLimits::of(Storm::Off, &BTreeMap::new()), None);
        assert_eq!(
            StormLimits::of(Storm::Off, &[(40, Storm::Off)].into()),
            None
        );
        let one = StormLimits::of(Storm::Off, &[(20, Storm::Limit(10))].into()).unwrap();
        assert_eq!(one.token(), "storm=off,20:10");
    }

    /// The program of a tunnel with the limits: the frames the block lets
    /// pass without the map (unicast, untagged, a VLAN without a limit)
    /// leave before its key is made; the limit of each VLAN is the
    /// immediate of the leaf it reaches.
    #[test]
    fn only_limited_broadcasts_reach_the_map() {
        let spec = HookSpec {
            storm: Some(limits()),
            ..HookSpec::new(Direction::Egress)
        };
        let insns = hookgen::program(&spec);
        // The leaves: one per limit (50 and 5000), each into r8.
        let leaves: Vec<i32> = insns
            .iter()
            .filter(|i| i.code == ALU64 | MOV | K && i.regs & 0x0f == R8)
            .map(|i| i.imm)
            .collect();
        assert_eq!(leaves, [50, 5000]);
        // pkt_type first: unicast leaves after three instructions.
        assert_eq!(insns[1].off, SKB_PKT_TYPE);
        assert_eq!(
            (insns[2].imm, insns[3].imm),
            (PACKET_BROADCAST, PACKET_MULTICAST)
        );
        // Many VLANs of their own in ranges: a tree.
        let many = StormLimits {
            limit: None,
            vlans: (100..400)
                .map(|v| (v, Some(u32::from(v % 3) + 1)))
                .collect(),
        };
        let insns = hookgen::program(&HookSpec {
            storm: Some(many),
            ..HookSpec::new(Direction::Egress)
        });
        assert!(insns.len() < 2000, "{}", insns.len());
    }

    /// The tests that need a real kernel (see the tests of
    /// [`crate::sys::frag`]).
    mod in_kernel {
        use std::os::fd::{AsRawFd as _, OwnedFd};

        use super::*;
        use crate::sys::bpf::{Map, restricted, test_run};
        use crate::sys::hook::{COUNT_MAP, COUNT_MAP_SIZE};

        /// The program for `spec`, the frame tagged first in VLAN `vid`
        /// (in its metadata as the bridge leaves it; a test run's frame
        /// has none there).
        fn tagged_first(spec: &HookSpec, vid: Option<u16>) -> Vec<Insn> {
            let mut a = Asm::default();
            if let Some(vid) = vid {
                a.mov(R6, R1);
                a.movi(R2, be16(0x8100));
                a.movi(R3, i32::from(vid));
                a.call(SKB_VLAN_PUSH);
                a.mov(R1, R6);
            }
            let mut insns = a.finish().unwrap();
            insns.extend(hookgen::program(spec));
            insns
        }

        /// A frame to `to` (broadcast, multicast or unicast).
        fn frame(to: [u8; 6]) -> Vec<u8> {
            let mut f = to.to_vec();
            f.extend_from_slice(&[2, 0, 0, 0, 0x5a, 1, 8, 6]);
            f.resize(60, 0);
            f
        }

        /// The drops counted per VLAN (of every interface).
        fn drops(count: &Map) -> BTreeMap<u16, u64> {
            let mut out = BTreeMap::new();
            for (key, values) in count.entries().unwrap() {
                let key = u64::from_ne_bytes(key.try_into().unwrap());
                let kind = u32::try_from(key >> 32).unwrap();
                if let Some(Count::StormDrop(vid)) = Count::from_u32(kind) {
                    let n: u64 = values
                        .chunks(8)
                        .map(|v| u64::from_ne_bytes(v.try_into().unwrap()))
                        .sum();
                    *out.entry(vid).or_default() += n;
                }
            }
            out
        }

        /// Broadcasts in VLAN 30 (limit 50): the first 50 of a second
        /// pass, the rest is dropped and counted under the VLAN, the next
        /// second 50 pass again; VLAN 20 has 5000, VLAN 40 none; multicast
        /// counts, unicast and untagged frames never. With the
        /// capabilities of the service.
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn broadcasts_beyond_the_limit_are_dropped_and_counted() {
            let shot = TC_ACT_SHOT as u32;
            let pass = TC_ACT_UNSPEC as u32;
            restricted(|| {
                let storm =
                    Map::lru_hash(STORM_MAP, STORM_KEY_SIZE, STORM_VALUE_SIZE, STORM_MAP_SIZE)
                        .unwrap();
                let count = Map::percpu_hash(COUNT_MAP, 8, 8, COUNT_MAP_SIZE).unwrap();
                let spec = HookSpec {
                    storm: Some(limits()),
                    count: true,
                    ..HookSpec::new(Direction::Egress)
                };
                // The programs first (the window of a VLAN is a second).
                let fds = [
                    (MAP_STORM, storm.fd().as_raw_fd()),
                    (MAP_COUNTERS, count.fd().as_raw_fd()),
                ];
                let progs: BTreeMap<Option<u16>, OwnedFd> = [None, Some(20), Some(30), Some(40)]
                    .into_iter()
                    .map(|vid| {
                        let mut insns = tagged_first(&spec, vid);
                        assert_eq!(set_maps(&mut insns, &fds).unwrap(), 4);
                        (vid, crate::sys::bpf::load(&insns, "test_storm").unwrap())
                    })
                    .collect();
                let bcast = frame([0xff; 6]);
                let mcast = frame([1, 0, 0x5e, 0, 0, 0xfb]);
                let ucast = frame([2, 0, 0, 0, 0x5a, 2]);
                let runs = |vid, f: &[u8], n: usize| -> (usize, usize) {
                    let mut out = (0, 0);
                    for _ in 0..n {
                        let (ret, _) = test_run(&progs[&vid], f).unwrap();
                        match ret {
                            r if r == pass => out.0 += 1,
                            r if r == shot => out.1 += 1,
                            other => panic!("returned {other}"),
                        }
                    }
                    out
                };
                assert_eq!(runs(Some(30), &bcast, 70), (50, 20), "VLAN 30");
                assert_eq!(runs(Some(30), &mcast, 5), (0, 5), "multicast counts too");
                assert_eq!(runs(Some(30), &ucast, 20), (20, 0), "unicast never");
                assert_eq!(runs(None, &bcast, 80), (80, 0), "untagged never");
                assert_eq!(runs(Some(20), &bcast, 80), (80, 0), "VLAN 20: 5000");
                assert_eq!(runs(Some(40), &bcast, 80), (80, 0), "VLAN 40: none");
                assert_eq!(drops(&count), [(30, 25)].into());
                // The next second: a new window.
                std::thread::sleep(std::time::Duration::from_millis(1100));
                assert_eq!(runs(Some(30), &bcast, 60), (50, 10), "a second later");
                assert_eq!(drops(&count), [(30, 35)].into());
            });
        }
    }
}
