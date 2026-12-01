//! The program of one interface and direction ([`super::hook`]), put
//! together from the blocks its spec asks for.
//!
//! Every block gets the skb in r6 (set once at the start) and two places to
//! go: the next block, and `drop` (`TC_ACT_SHOT`). Nothing stays in a
//! register from one block to the next. The blocks, in this order:
//!
//! * the split horizon of a tunnel, outgoing ([`super::split`]), the first:
//!   a frame it drops needs nothing more (no part, no Packet Too Big that
//!   would teach the bridge a wrong port), and it matches the VLAN in the
//!   bridge (before the VLAN rules translate it); the copies of the split
//!   below keep the tag and the interface of their frame, the same decision
//!   for every part;
//! * splitting packets on a tunnel ([`super::frag`]): the copies it sends
//!   go through the whole program again and are trimmed to their part there
//!   (after the split horizon, which lets them pass as their frame), so
//!   every later block meets every part once;
//! * broadcast DHCP replies, outgoing ([`super::dhcp`]): before the VLAN
//!   rules, as it matches the VLAN in the bridge (the forward hook of
//!   nftables saw it before a trunk translated it);
//! * clamping the MSS of TCP SYNs on a tunnel ([`super::mss`]; the copies
//!   of the split are fragments, never clamped);
//! * the VLAN rules of a trunk port ([`super::vlan`]).
//!
//! A frame the program lets pass leaves with `TC_ACT_UNSPEC`: the filters
//! after ours (of other software) still see it. The packet is only written
//! through helpers (`bpf_skb_store_bytes`, `bpf_l4_csum_replace`,
//! `bpf_skb_vlan_push` …), never directly: for a program that writes
//! directly the verifier adds a prologue that copies every cloned frame
//! (floods, taps) before it runs. The programs are loaded with only the
//! capabilities of the service (`CAP_BPF`, not `CAP_PERFMON`): no variable
//! offsets on the stack or added to packet pointers, and on 5.15 and early
//! 6.1 (Raspberry Pi OS 11) no comparison of a packet pointer with
//! `data_end`, so no direct packet access; and on 5.15 and 6.1 no narrow
//! store and no write of a helper into an 8-byte slot of the stack that
//! holds a spilled register: after a store of 8 bytes of a constant or
//! bounded value, or (Debian 12) a narrow one at its start, also across the
//! blocks (see `st8` in [`super::frag`]). No loops (unrolled), no tail
//! calls; immediates are sign-extended to 64 bits, so none is negative where
//! it stands for a value of 32 bits.

use std::os::fd::OwnedFd;

use super::bpf::*;
use super::hook::HookSpec;
use super::{dhcp, frag, mss, split, vlan};

/// The program for `spec`.
pub fn program(spec: &HookSpec) -> Vec<Insn> {
    let mut a = Asm::default();
    let drop = a.label();
    a.mov(R6, R1);
    if !spec.split.is_empty() {
        let next = a.label();
        split::emit(&mut a, &spec.split, next, drop);
        a.bind(next);
    }
    if let Some(limit) = spec.frag {
        let next = a.label();
        frag::emit(&mut a, limit, next, drop);
        a.bind(next);
    }
    if !spec.dhcp.is_empty() {
        let next = a.label();
        dhcp::emit(&mut a, &spec.dhcp, next);
        a.bind(next);
    }
    if let Some(clamp) = spec.mss {
        let next = a.label();
        mss::emit(&mut a, clamp, spec.direction, next, drop);
        a.bind(next);
    }
    if !spec.vlan.is_empty() {
        let next = a.label();
        vlan::emit(&mut a, &spec.vlan, next, drop);
        a.bind(next);
    }
    // Nothing (more) to do: on to the filters after ours.
    a.movi(R0, TC_ACT_UNSPEC);
    a.exit();
    // (Only where a block drops: the verifier takes no code that is never
    // reached.)
    if a.is_used(drop) {
        a.bind(drop);
        a.movi(R0, TC_ACT_SHOT);
        a.exit();
    }
    a.finish()
}

/// Loads the program for `spec` into the kernel, named
/// [`HookSpec::program_name`]. The error says why not.
pub fn load(spec: &HookSpec) -> Result<OwnedFd, String> {
    super::bpf::load(&program(spec), &spec.program_name())
}

/// The priority of the filter the tests put after ours.
#[cfg(test)]
pub(super) const MARKER_PRIO: u16 = super::hook::HOOK_PRIO + 0x100;
/// What it writes into the last byte of the source MAC of every frame it
/// sees.
#[cfg(test)]
pub(super) const MARKED: u8 = 0x77;

/// The program of the tests' filter after ours: it marks every frame it
/// sees ([`MARKED`]) and lets it pass.
#[cfg(test)]
pub(super) fn marker() -> Vec<Insn> {
    let mut a = Asm::default();
    a.mov(R6, R1);
    a.sti(Size::B, R10, -8, i32::from(MARKED));
    a.mov(R1, R6);
    a.movi(R2, 11);
    a.mov(R3, R10);
    a.alui(ADD, R3, -8);
    a.movi(R4, 1);
    a.movi(R5, 0);
    a.call(SKB_STORE_BYTES);
    a.movi(R0, TC_ACT_OK);
    a.exit();
    a.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::hook::{DhcpFrom, Mss, SplitFrom};
    use crate::sys::tc::{Direction, TcAction};

    const MSS: Mss = Mss { v4: 1406, v6: 1386 };

    /// DHCP requests from two trunk ports, one of them in two VLANs.
    fn dhcp() -> Vec<DhcpFrom> {
        [("ens19", 7, 30), ("ens19", 7, 40), ("ens20", 12, 30)]
            .into_iter()
            .map(|(port, ifindex, vid)| DhcpFrom {
                port: port.into(),
                ifindex,
                vid,
            })
            .collect()
    }

    /// The split horizon of a tunnel: from two others of its group, or
    /// from many in groups of their own (in many VLAN ranges).
    fn split(many: bool) -> Vec<SplitFrom> {
        let ranges = |k: u16| -> Vec<(u16, u16)> {
            if many {
                (0..1 + k % 20)
                    .map(|j| (200 * j + k, 200 * j + k + 50))
                    .collect()
            } else {
                vec![(10, 19), (21, 21), (100, 4094)]
            }
        };
        (0..if many { 40 } else { 2 })
            .map(|k: u16| SplitFrom {
                port: format!("vx-{k}"),
                ifindex: 3 * u32::from(k) + 2,
                vlans: ranges(k),
            })
            .collect()
    }

    fn specs() -> Vec<HookSpec> {
        let many: Vec<(u16, TcAction)> = (1..=300)
            .map(|v| {
                (
                    v,
                    if v % 7 == 0 {
                        TcAction::Drop
                    } else {
                        TcAction::Translate(v + 1000)
                    },
                )
            })
            .collect();
        let mut out = Vec::new();
        for direction in [Direction::Ingress, Direction::Egress] {
            for vlan in [
                vec![(30, TcAction::Translate(130))],
                vec![(20, TcAction::Drop), (30, TcAction::Drop)],
                many.clone(),
            ] {
                out.push(HookSpec {
                    vlan,
                    ..HookSpec::new(direction)
                });
            }
            // A tunnel: the MSS clamped (incoming, outgoing).
            out.push(HookSpec {
                mss: Some(MSS),
                ..HookSpec::new(direction)
            });
        }
        for limit in [500, 1346, 1446] {
            out.push(HookSpec {
                frag: Some(limit),
                ..HookSpec::new(Direction::Egress)
            });
            // The outgoing frames of a tunnel: split, the MSS clamped.
            out.push(HookSpec {
                mss: Some(MSS),
                frag: Some(limit),
                ..HookSpec::new(Direction::Egress)
            });
            out.push(HookSpec {
                vlan: vec![(30, TcAction::Translate(130)), (40, TcAction::Drop)],
                frag: Some(limit),
                ..HookSpec::new(Direction::Egress)
            });
            // A tunnel to a site whose switch sees a mapped VLAN twice.
            out.push(HookSpec {
                dhcp: dhcp(),
                mss: Some(MSS),
                frag: Some(limit),
                ..HookSpec::new(Direction::Egress)
            });
            // A tunnel of a group (split horizon), the same.
            out.push(HookSpec {
                split: split(false),
                dhcp: dhcp(),
                mss: Some(MSS),
                frag: Some(limit),
                ..HookSpec::new(Direction::Egress)
            });
        }
        // The split horizon alone: a small group, many sources and ranges.
        for many in [false, true] {
            out.push(HookSpec {
                split: split(many),
                ..HookSpec::new(Direction::Egress)
            });
        }
        // The outgoing frames of a trunk port in such a switch.
        for vlan in [vec![(30, TcAction::Translate(130))], many] {
            out.push(HookSpec {
                vlan,
                dhcp: dhcp(),
                ..HookSpec::new(Direction::Egress)
            });
        }
        // Every block.
        out.push(HookSpec {
            vlan: vec![(30, TcAction::Translate(130)), (40, TcAction::Drop)],
            split: split(true),
            dhcp: dhcp(),
            mss: Some(MSS),
            frag: Some(1446),
            ..HookSpec::new(Direction::Egress)
        });
        out
    }

    /// The return values the program sets (`mov r0, imm`).
    fn returns(insns: &[Insn]) -> Vec<i32> {
        insns
            .iter()
            .filter(|i| i.code == ALU64 | MOV | K && i.regs & 0x0f == R0)
            .map(|i| i.imm)
            .collect()
    }

    #[test]
    fn programs_are_whole_and_never_say_ok() {
        for spec in specs() {
            let insns = program(&spec);
            let what = spec.name();
            assert_eq!(insns[0].bytes()[..2], [ALU64 | MOV | X, (R1 << 4) | R6]);
            assert_eq!(insns.last().map(|i| i.code), Some(JMP | EXIT), "{what}");
            for (at, insn) in insns.iter().enumerate() {
                let op = insn.code & 0xf0;
                if insn.code & 0x07 == JMP && op != CALL && op != EXIT {
                    let target = i64::try_from(at).unwrap() + 1 + i64::from(insn.off);
                    assert!(
                        (0..i64::try_from(insns.len()).unwrap()).contains(&target),
                        "{what}: jump at {at} leaves the program"
                    );
                    // Forward only: no loops.
                    assert!(insn.off >= 0, "{what}: jump back at {at}");
                    // A comparison of 64 bits with a negative immediate
                    // (sign-extended) is one with a value of 32 bits gone
                    // wrong.
                    if op != JA && insn.code & X == 0 {
                        assert!(insn.imm >= 0, "{what}: comparison at {at}");
                    }
                }
                if insn.code & 0x07 == ALU64 && [AND, OR, XOR].contains(&op) && insn.code & X == 0 {
                    assert!(insn.imm >= 0, "{what}: mask at {at}");
                }
                // No tail calls (bpf_tail_call).
                assert_ne!((insn.code, insn.imm), (JMP | CALL, 12), "{what}");
            }
            // Pass on (UNSPEC) or drop: never end the classification with
            // OK (the filters after ours would not see the frame).
            let returns = returns(&insns);
            assert!(returns.contains(&TC_ACT_UNSPEC), "{what}");
            assert!(
                returns
                    .iter()
                    .all(|r| [TC_ACT_UNSPEC, TC_ACT_SHOT].contains(r)),
                "{what}: {returns:?}"
            );
        }
        // Nothing to do: pass on, no unreachable drop.
        let empty = program(&HookSpec::new(Direction::Ingress));
        assert_eq!(returns(&empty), [TC_ACT_UNSPEC]);
        assert_eq!(empty.len(), 3);
    }

    #[test]
    fn splitting_comes_first_after_the_split_horizon() {
        // Its copies run through the program again: whatever comes after it
        // acts once on every part, never twice on a copy. Only the split
        // horizon comes before (it drops a frame before it is split).
        let alone = HookSpec {
            frag: Some(1446),
            ..HookSpec::new(Direction::Egress)
        };
        let after = [
            HookSpec {
                vlan: vec![(30, TcAction::Translate(130))],
                ..alone.clone()
            },
            HookSpec {
                mss: Some(MSS),
                ..alone.clone()
            },
        ];
        // The program of the split alone, but its end, starts the other
        // (the same instructions; the jumps to the drop at the end go
        // further).
        let ops = |insns: &[Insn]| -> Vec<(u8, u8, i32)> {
            insns.iter().map(|i| (i.code, i.regs, i.imm)).collect()
        };
        let frag = program(&alone);
        let start = frag.len() - 4;
        for both in after {
            let both = program(&both);
            assert_eq!(ops(&both[..start]), ops(&frag[..start]));
            assert!(both.len() > frag.len());
        }
        // The split horizon first: its program, but its end, starts the one
        // with both.
        let horizon = HookSpec {
            split: split(false),
            ..HookSpec::new(Direction::Egress)
        };
        let first = program(&horizon);
        let start = first.len() - 4;
        let both = program(&HookSpec {
            frag: Some(1446),
            ..horizon
        });
        assert_eq!(ops(&both[..start]), ops(&first[..start]));
    }

    #[test]
    fn packets_are_only_written_through_helpers() {
        // A store to memory (ST, STX, in any mode) goes to the stack (r10)
        // only: a direct write into the packet would make the verifier copy
        // every cloned frame before the program runs. Nor is the packet read
        // directly (see the module doc).
        for spec in specs() {
            for (at, insn) in program(&spec).iter().enumerate() {
                let class = insn.code & 0x07;
                assert!(
                    class != LDX
                        || insn.regs >> 4 != R6
                        || ![SKB_DATA, SKB_DATA_END].contains(&insn.off),
                    "{}: the packet read directly at {at}",
                    spec.name()
                );
                if class == ST || class == STX {
                    assert_eq!(
                        insn.regs & 0x0f,
                        R10,
                        "{}: a store at {at} not to the stack",
                        spec.name()
                    );
                }
            }
        }
    }

    /// What [`spill_conflicts`] knows of a register: a place on the stack
    /// (r10 and this), a constant, or nothing.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Val {
        Stack(i64),
        Const(i64),
        Unknown,
    }

    /// The state before an instruction, of all the runs that reach it: the
    /// registers, and the 8-byte slots of the stack that may hold a spilled
    /// register.
    #[derive(Debug, Clone)]
    struct Flow {
        regs: [Val; 11],
        spilled: std::collections::BTreeSet<i64>,
    }

    /// The helpers that do not write onto the stack (they may read it):
    /// store bytes, l4 checksum, clone redirect, VLAN push and pop,
    /// redirect, csum diff, change tail, adjust room.
    const READ_ONLY: [i32; 9] = [9, 11, 13, 18, 19, 23, 28, 38, 50];

    /// The writes onto the stack of a program that the verifier refuses
    /// without `CAP_PERFMON` on 5.15 and 6.1 (6.1.21, 6.1.192): a narrow
    /// store, or a write of a helper (byte by byte, `bpf_skb_load_bytes`),
    /// into an 8-byte slot that may hold a spilled register. A slot holds
    /// one after a store of 8 bytes (a bounded value is spilled; counted
    /// for every store of 8 bytes here) or a narrow one at its start, until
    /// a helper writes it. On every run through the program, all its
    /// blocks: jumps go forward only, so one pass in order sees every
    /// instruction after all that lead to it.
    fn spill_conflicts(insns: &[Insn]) -> Vec<String> {
        let mut flows: Vec<Option<Flow>> = vec![None; insns.len() + 1];
        let mut regs = [Val::Unknown; 11];
        regs[usize::from(R10)] = Val::Stack(0);
        flows[0] = Some(Flow {
            regs,
            spilled: std::collections::BTreeSet::new(),
        });
        let mut out = Vec::new();
        for at in 0..insns.len() {
            let Some(mut f) = flows[at].take() else {
                continue;
            };
            let i = insns[at];
            let (dst, src) = (usize::from(i.regs & 0x0f), usize::from(i.regs >> 4));
            let (class, op) = (i.code & 0x07, i.code & 0xf0);
            let to = at + 1 + usize::try_from(i.off.max(0)).unwrap();
            let mut next = vec![at + 1];
            match class {
                ST | STX => {
                    let off = i64::from(i.off);
                    let slot = off.div_euclid(8);
                    if i.code & 0x18 == Size::DW as u8 {
                        f.spilled.insert(slot);
                    } else {
                        if f.spilled.contains(&slot) {
                            out.push(format!(
                                "a narrow store at {at} into a spilled slot ({off})"
                            ));
                        }
                        if off % 8 == 0 {
                            f.spilled.insert(slot);
                        }
                    }
                }
                LDX => f.regs[dst] = Val::Unknown,
                ALU64 if op == MOV => {
                    f.regs[dst] = if i.code & X == 0 {
                        Val::Const(i64::from(i.imm))
                    } else {
                        f.regs[src]
                    };
                }
                ALU64 if op == ADD && i.code & X == 0 => {
                    f.regs[dst] = match f.regs[dst] {
                        Val::Stack(o) => Val::Stack(o + i64::from(i.imm)),
                        Val::Const(c) => Val::Const(c + i64::from(i.imm)),
                        Val::Unknown => Val::Unknown,
                    };
                }
                ALU | ALU64 => f.regs[dst] = Val::Unknown,
                _ if op == CALL => {
                    if i.imm == SKB_LOAD_BYTES {
                        match (f.regs[3], f.regs[4]) {
                            (Val::Stack(off), Val::Const(len)) => {
                                for slot in off.div_euclid(8)..=(off + len - 1).div_euclid(8) {
                                    if f.spilled.remove(&slot) {
                                        out.push(format!(
                                            "a helper at {at} writes into a spilled slot ({})",
                                            slot * 8
                                        ));
                                    }
                                }
                            }
                            other => out.push(format!("a helper at {at} writes {other:?}")),
                        }
                    } else {
                        assert!(READ_ONLY.contains(&i.imm), "helper {} at {at}", i.imm);
                    }
                    for r in &mut f.regs[..=5] {
                        *r = Val::Unknown;
                    }
                }
                _ if op == EXIT => next.clear(),
                _ if op == JA => next = vec![to],
                _ => next.push(to),
            }
            for n in next {
                match &mut flows[n] {
                    Some(there) => {
                        for (a, b) in there.regs.iter_mut().zip(f.regs) {
                            if *a != b {
                                *a = Val::Unknown;
                            }
                        }
                        there.spilled.extend(f.spilled.iter().copied());
                    }
                    none => *none = Some(f.clone()),
                }
            }
        }
        out
    }

    #[test]
    fn nothing_writes_into_a_spilled_slot() {
        // See `st8` in `frag`.
        for spec in specs() {
            let conflicts = spill_conflicts(&program(&spec));
            assert!(
                conflicts.is_empty(),
                "{}:\n{}",
                spec.name(),
                conflicts.join("\n")
            );
        }
    }

    /// The tests that need a real kernel (see the tests of
    /// [`crate::sys::frag`]).
    mod in_kernel {
        use super::*;

        /// The verifier of the running kernel takes every program, also
        /// blocks together that no interface has yet (VLAN rules and
        /// splitting), with only the capabilities of the service (its rules
        /// are stricter than for root).
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn the_kernel_takes_the_programs() {
            let refused: Vec<String> = crate::sys::bpf::restricted(|| {
                specs()
                    .iter()
                    .filter_map(|spec| load(spec).err().map(|e| format!("{}: {e}", spec.name())))
                    .collect()
            });
            assert!(refused.is_empty(), "refused:\n{}", refused.join("\n"));
            if let Err(e) = crate::sys::bpf::load(&marker(), "test_marker") {
                panic!("the marker of the tests: {e}");
            }
            // The probe of whether the kernel runs programs at all.
            if let Err(e) = crate::sys::bpf::restricted(crate::sys::bpf::probe) {
                panic!("the probe: {e}");
            }
        }

        /// A refused program: the error says why, in the verifier's words.
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn a_refused_program_says_why() {
            let mut a = Asm::default();
            a.exit();
            let e = crate::sys::bpf::load(&a.finish(), "test_refused").unwrap_err();
            assert!(e.contains("R0 !read_ok"), "{e}");
        }
    }
}
