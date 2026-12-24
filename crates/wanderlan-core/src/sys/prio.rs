//! The class of the frames of each VLAN in the shaper of a tunnel
//! (`[priority]`, with `shape`; [`super::shape`]), in eBPF.
//!
//! The block ([`emit`]) of the program on the egress of a tunnel sets
//! `skb->priority` of every frame to the handle of wanderlan's cake
//! ([`CAKE_HANDLE`]) with a minor number for the class of its VLAN (the tag
//! in the metadata of the frame, a decision tree of immediates): voice 4,
//! video 3, bulk 1, every other VLAN (and a frame without a tag) best
//! effort, 2. The program runs on the egress of the `clsact` qdisc, before
//! the root qdisc: cake with `diffserv4` (where a VLAN has a class) takes
//! the tin from it (`cake_select_tin`: a priority whose major number is the
//! handle of the qdisc and whose minor is 1 to 4 picks `tin_order[minor -
//! 1]`, of diffserv4 `{1, 0, 2, 3}`), before it would read the DSCP of the
//! packet. So the DSCP inside the tunnel changes nothing: a VLAN without a
//! class is best effort whatever its devices mark. The tins of diffserv4
//! (`tc -s qdisc` lists them in this order): Bulk (at least a sixteenth of
//! the rate), Best Effort (all of it), Video (up to half before Best
//! Effort), Voice (up to a quarter before all others).
//!
//! It comes after the drops (the split horizon, the breakouts, the broadcast
//! limits) and before the split of packets too large ([`super::frag`]): the
//! copies of the split carry the priority of their frame (and run through
//! the program again). One load of the metadata, a comparison or a few,
//! and a store into the skb per frame.

use std::collections::BTreeMap;

use super::bpf::*;
use super::shape::CAKE_HANDLE;
use crate::config::Priority;

/// The minor number of a class (`None`: best effort): the tin of cake's
/// `diffserv4` that `skb->priority` with it selects.
pub fn minor(class: Option<Priority>) -> u32 {
    match class {
        Some(Priority::Bulk) => 1,
        None => 2,
        Some(Priority::Video) => 3,
        Some(Priority::Voice) => 4,
    }
}

/// `skb->priority` of a class (`None`: best effort).
pub fn priority(class: Option<Priority>) -> u32 {
    CAKE_HANDLE | minor(class)
}

/// As the name of the filter says it: `prio=20:voice,40:bulk`.
pub fn token(classes: &[(u16, Priority)]) -> String {
    let parts: Vec<String> = classes.iter().map(|(v, c)| format!("{v}:{c}")).collect();
    format!("prio={}", parts.join(","))
}

/// For the log: "the frames of VLAN 20 are voice, of VLAN 40 bulk in the
/// shaper (the others best effort)".
pub fn describe(classes: &[(u16, Priority)]) -> String {
    let parts: Vec<String> = classes
        .iter()
        .enumerate()
        .map(|(i, (v, c))| {
            if i == 0 {
                format!("the frames of VLAN {v} are {c}")
            } else {
                format!("of VLAN {v} {c}")
            }
        })
        .collect();
    format!(
        "{} in the shaper (the others best effort)",
        parts.join(", ")
    )
}

/// The block of a tunnel with the classes `classes` (sorted by VLAN): every
/// frame gets its priority, then the next block; r6 the skb. Nothing is
/// left in the registers.
pub(super) fn emit(a: &mut Asm, classes: &[(u16, Priority)]) {
    let plain = a.label();
    let set = a.label();
    let value = |class| i32::try_from(priority(class)).unwrap_or(0);
    a.ldx(Size::W, R2, R6, SKB_VLAN_PRESENT);
    a.jmpi(JEQ, R2, 0, plain);
    a.ldx(Size::W, R2, R6, SKB_VLAN_TCI);
    a.alui(AND, R2, 0x0fff);
    // A leaf per class, the VLANs of one in ranges.
    let mut leaves: BTreeMap<Priority, Label> = BTreeMap::new();
    let mut ranges: Vec<(i32, i32, Label)> = Vec::new();
    let mut last: Option<(u16, Priority)> = None;
    for &(vid, class) in classes {
        let to = *leaves.entry(class).or_insert_with(|| a.label());
        let joins = last.is_some_and(|(v, before)| v + 1 == vid && before == class);
        match ranges.last_mut() {
            Some(range) if joins => range.1 = i32::from(vid),
            _ => ranges.push((i32::from(vid), i32::from(vid), to)),
        }
        last = Some((vid, class));
    }
    a.tree(R2, &ranges, plain);
    for (class, at) in leaves {
        a.bind(at);
        a.movi(R3, value(Some(class)));
        a.ja(set);
    }
    a.bind(plain);
    a.movi(R3, value(None));
    a.bind(set);
    a.stx(Size::W, R6, SKB_PRIORITY, R3);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::hook::HookSpec;
    use crate::sys::hookgen;
    use crate::sys::tc::Direction;

    fn classes() -> Vec<(u16, Priority)> {
        vec![
            (20, Priority::Voice),
            (21, Priority::Voice),
            (30, Priority::Video),
            (40, Priority::Bulk),
        ]
    }

    /// The priorities of the classes are the handle of cake and the minor
    /// number of the tin; the program stores the one of the VLAN into the
    /// skb, once, from a register (a store of an immediate into the skb is
    /// refused).
    #[test]
    fn every_frame_gets_the_priority_of_its_vlan() {
        assert_eq!(priority(Some(Priority::Voice)), 0x574c_0004);
        assert_eq!(priority(Some(Priority::Video)), 0x574c_0003);
        assert_eq!(priority(None), 0x574c_0002);
        assert_eq!(priority(Some(Priority::Bulk)), 0x574c_0001);
        assert_eq!(token(&classes()), "prio=20:voice,21:voice,30:video,40:bulk");
        assert_eq!(
            describe(&classes()[2..]),
            "the frames of VLAN 30 are video, of VLAN 40 bulk in the shaper (the others best effort)"
        );
        let insns = hookgen::program(&HookSpec {
            prio: classes(),
            ..HookSpec::new(Direction::Egress)
        });
        let values: Vec<i32> = insns
            .iter()
            .filter(|i| i.code == ALU64 | MOV | K && i.regs & 0x0f == R3)
            .map(|i| i.imm)
            .collect();
        assert_eq!(values, [0x574c_0004, 0x574c_0003, 0x574c_0001, 0x574c_0002]);
        let stores: Vec<&Insn> = insns
            .iter()
            .filter(|i| i.code & 0x07 == STX && i.regs & 0x0f == R6)
            .collect();
        assert_eq!(stores.len(), 1);
        assert_eq!(stores[0].off, SKB_PRIORITY);
    }

    /// The tests that need a real kernel (see the tests of
    /// [`crate::sys::frag`]).
    mod in_kernel {
        use std::os::fd::{AsRawFd as _, OwnedFd};

        use super::*;
        use crate::sys::bpf::restricted;

        /// The program for `spec`, the frame tagged first in VLAN `vid`
        /// (in its metadata as the bridge leaves it).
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

        /// Runs `prog` on `frame` (`BPF_PROG_TEST_RUN`): what it returned
        /// and `skb->priority` as it left (the `__sk_buff` back: room for
        /// all of it, else the kernel says `ENOSPC`).
        fn run(prog: &OwnedFd, frame: &[u8]) -> (u32, u32) {
            const BPF_PROG_TEST_RUN: libc::c_long = 10;
            let mut out = vec![0u8; frame.len() + 512];
            let mut ctx = [0u8; 256];
            let mut attr = [0u8; ATTR_SIZE];
            put32(&mut attr, 0, u32::try_from(prog.as_raw_fd()).unwrap());
            put32(&mut attr, 8, u32::try_from(frame.len()).unwrap());
            put32(&mut attr, 12, u32::try_from(out.len()).unwrap());
            put64(&mut attr, 16, frame.as_ptr() as u64);
            put64(&mut attr, 24, out.as_mut_ptr() as u64);
            put32(&mut attr, 32, 1);
            put32(&mut attr, 44, u32::try_from(ctx.len()).unwrap());
            put64(&mut attr, 56, ctx.as_mut_ptr() as u64);
            sys_bpf(BPF_PROG_TEST_RUN, &mut attr).unwrap();
            let get32 = |b: &[u8], at: usize| u32::from_ne_bytes(b[at..at + 4].try_into().unwrap());
            let at = usize::try_from(SKB_PRIORITY).unwrap();
            (get32(&attr, 4), get32(&ctx, at))
        }

        /// The kernel takes the store into the skb with the capabilities
        /// of the service, and every frame leaves with the priority of
        /// its VLAN: voice, video, bulk, the others and the untagged ones
        /// best effort.
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn the_kernel_sets_the_priority_of_each_vlan() {
            let spec = HookSpec {
                prio: classes(),
                ..HookSpec::new(Direction::Egress)
            };
            let mut frame = vec![0xff; 6];
            frame.extend_from_slice(&[2, 0, 0, 0, 0x5a, 1, 8, 6]);
            frame.resize(60, 0);
            for (vid, want) in [
                (Some(20), Some(Priority::Voice)),
                (Some(21), Some(Priority::Voice)),
                (Some(30), Some(Priority::Video)),
                (Some(40), Some(Priority::Bulk)),
                (Some(22), None),
                (None, None),
            ] {
                let prog =
                    restricted(|| crate::sys::bpf::load(&tagged_first(&spec, vid), "test_prio"))
                        .unwrap_or_else(|e| panic!("VLAN {vid:?}: {e}"));
                let (ret, prio) = run(&prog, &frame);
                assert_eq!(ret, TC_ACT_UNSPEC as u32, "VLAN {vid:?}");
                assert_eq!(prio, priority(want), "VLAN {vid:?}");
            }
        }
    }
}
