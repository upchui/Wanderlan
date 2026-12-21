//! The VLAN mappings of the trunk ports, in eBPF on every kernel.
//!
//! A mapping rewrites the VLAN ID of a frame where it enters the trunk port
//! (the mapped VLAN of the trunk to the VLAN of the network) and where it
//! leaves (back), and drops a tagged frame whose VLAN the mapping already
//! stands for (it would merge with it). The rules come from the desired
//! state ([`TcRule`], per direction); they are a block ([`emit`]) of the
//! program of the port and direction ([`super::hook`]).
//!
//! The VLAN tag is in the metadata of the frame there: the receive path
//! takes it out of the frame before the ingress hook, the bridge puts it
//! there for the egress. The block looks the VLAN ID up in a decision tree
//! over the VLANs of its rules (a few comparisons also for many) and
//! rewrites it (`bpf_skb_vlan_pop`, `bpf_skb_vlan_push`, its priority bits
//! kept) or drops the frame. A frame without a tag, with an 802.1ad tag
//! (a service tag, as the flower rules of older versions matched only
//! 802.1Q), or with a VLAN no rule names, goes on untouched. Where the
//! program counts
//! ([`super::hook::HookSpec::count`]), a frame a rule drops adds one to the
//! counter of the port and direction first ([`super::hookgen::count`]).
//!
//! A trunk port that carries tagged VLANs beside its untagged one has a
//! guard on its egress against VLAN hopping ([`emit_hops`]).
//!
//! Older versions had a filter of their own per direction, at the place of
//! the programs now, named after its rules: `wl-vlan i5a0c11f3 130>30 30x`
//! (the direction, a hash of the rules, the rules). It is recognised by
//! that name and replaced in place.

use super::bpf::*;
use super::hook::Count;
use super::tc::{Direction, TcAction, TcRule};

const NAME_PREFIX: &str = "wl-vlan ";
/// What tc keeps of a filter's name.
const NAME_MAX: usize = 255;
/// The protocol of the tags the rules act on (802.1Q; that of `__sk_buff`
/// is in network order).
const ETH_P_8021Q: u16 = 0x8100;
/// The tag of 802.1ad (a service tag) and the one of QinQ before it.
const ETH_P_8021AD: u16 = 0x88a8;
const ETH_P_QINQ_OLD: u16 = 0x9100;

/// The rules of one direction: (VLAN ID, action), sorted.
pub fn rules_of(direction: Direction, rules: &[TcRule]) -> Vec<(u16, TcAction)> {
    let mut out: Vec<(u16, TcAction)> = rules
        .iter()
        .filter(|r| r.direction == direction)
        .map(|r| (r.vid, r.action))
        .collect();
    out.sort_unstable();
    out.dedup_by_key(|(vid, _)| *vid);
    out
}

/// The hash in the name of a filter of an older version (FNV-1a over the
/// rules).
pub fn hash(rules: &[(u16, TcAction)]) -> u32 {
    let mut h = 0x811c_9dc5_u32;
    for (vid, action) in rules {
        let to = match action {
            TcAction::Translate(to) => *to,
            TcAction::Drop => u16::MAX,
        };
        for b in vid.to_be_bytes().into_iter().chain(to.to_be_bytes()) {
            h = (h ^ u32::from(b)).wrapping_mul(0x0100_0193);
        }
    }
    h
}

fn dir_char(direction: Direction) -> char {
    match direction {
        Direction::Ingress => 'i',
        Direction::Egress => 'e',
    }
}

/// The name an older version gave the filter of a direction with these
/// rules.
pub fn filter_name(direction: Direction, rules: &[(u16, TcAction)]) -> String {
    let mut name = format!("{NAME_PREFIX}{}{:08x}", dir_char(direction), hash(rules));
    for (vid, action) in rules {
        let rule = match action {
            TcAction::Translate(to) => format!(" {vid}>{to}"),
            TcAction::Drop => format!(" {vid}x"),
        };
        if name.len() + rule.len() > NAME_MAX {
            break;
        }
        name.push_str(&rule);
    }
    name
}

/// The direction and the hash of the rules of a filter of an older
/// version, by its name.
pub fn parse_name(name: &str) -> Option<(Direction, u32)> {
    let rest = name.trim_end_matches('\0').strip_prefix(NAME_PREFIX)?;
    let word = rest.split(' ').next()?;
    let direction = match word.chars().next()? {
        'i' => Direction::Ingress,
        'e' => Direction::Egress,
        _ => return None,
    };
    let hash = u32::from_str_radix(word.get(1..)?, 16).ok()?;
    Some((direction, hash))
}

/// The block of the rules of a direction (sorted by VLAN, see
/// [`rules_of`]; at least one), r6 the skb: a frame a rule drops goes to
/// `drop` (counted as `dropped` says), every other one (rewritten or not) on
/// to `next`. Nothing is left in the registers.
pub(super) fn emit(
    a: &mut Asm,
    rules: &[(u16, TcAction)],
    dropped: Option<Count>,
    next: Label,
    drop: Label,
) {
    let rewrite = a.label();
    // Where the frames the rules drop go: counted first, or dropped.
    let drops = if dropped.is_some() { a.label() } else { drop };
    // r7: the tag (TCI). Without one, or with one of 802.1ad (a service
    // tag, not that of a VLAN of the bridge): untouched.
    a.ldx(Size::W, R2, R6, SKB_VLAN_PRESENT);
    a.jmpi(JEQ, R2, 0, next);
    a.ldx(Size::W, R2, R6, SKB_VLAN_PROTO);
    a.jmpi(JNE, R2, i32::from(ETH_P_8021Q.to_be()), next);
    a.ldx(Size::W, R7, R6, SKB_VLAN_TCI);
    a.mov(R2, R7);
    a.alui(AND, R2, 0x0fff);
    let leaves: Vec<Label> = rules
        .iter()
        .map(|(_, action)| match action {
            TcAction::Drop => drops,
            TcAction::Translate(_) => a.label(),
        })
        .collect();
    // The decision tree over the VLANs of the rules, one value each.
    let vids: Vec<(i32, i32, Label)> = rules
        .iter()
        .zip(&leaves)
        .map(|((vid, _), leaf)| (i32::from(*vid), i32::from(*vid), *leaf))
        .collect();
    a.tree(R2, &vids, next);
    // A translation: r8 = the new tag, its priority bits kept.
    for ((_, action), leaf) in rules.iter().zip(&leaves) {
        if let TcAction::Translate(to) = action {
            a.bind(*leaf);
            a.mov(R8, R7);
            a.alui(AND, R8, 0xf000);
            a.alui(OR, R8, i32::from(*to & 0x0fff));
            a.ja(rewrite);
        }
    }
    // (Only where a rule translates: the verifier takes no code that is
    // never reached.) A frame in the wrong VLAN is worse than none.
    if rules
        .iter()
        .any(|(_, action)| matches!(action, TcAction::Translate(_)))
    {
        a.bind(rewrite);
        a.mov(R1, R6);
        a.call(SKB_VLAN_POP);
        a.jmpi(JNE, R0, 0, drop);
        // (802.1Q: no other tag gets here.)
        a.mov(R1, R6);
        a.movi(R2, i32::from(ETH_P_8021Q.to_be()));
        a.mov(R3, R8);
        a.call(SKB_VLAN_PUSH);
        a.jmpi(JNE, R0, 0, drop);
        a.ja(next);
    }
    if let Some(what) = dropped
        && a.is_used(drops)
    {
        a.bind(drops);
        super::hookgen::count(a, what);
        a.ja(drop);
    }
}

/// The guard of a trunk port's untagged egress against VLAN hopping, r6
/// the skb: a frame the bridge forwards (`ingress_ifindex`) that leaves
/// without a tag in its metadata but with a tag of 802.1Q or 0x9100 as its
/// Ethernet type (`protocol`: what follows the tag the bridge took off)
/// goes to `drop`, counted with `count`; one with a tag of 802.1ad there is
/// only counted. A sender that put two tags on a frame of the untagged
/// VLAN would else reach the VLAN of the inner one on the next switch. A
/// frame of the box itself, a tagged one and any other leave after 2 to 6
/// instructions, from the metadata; r2 to r5 and r0 used.
pub(super) fn emit_hops(a: &mut Asm, count: bool, next: Label, drop: Label) {
    let hop = a.label();
    a.ldx(Size::W, R2, R6, SKB_INGRESS_IFINDEX);
    a.jmpi(JEQ, R2, 0, next);
    a.ldx(Size::W, R2, R6, SKB_VLAN_PRESENT);
    a.jmpi(JNE, R2, 0, next);
    a.ldx(Size::W, R2, R6, SKB_PROTOCOL);
    a.jmpi(JEQ, R2, be16(ETH_P_8021Q), hop);
    a.jmpi(JEQ, R2, be16(ETH_P_QINQ_OLD), hop);
    a.jmpi(JNE, R2, be16(ETH_P_8021AD), next);
    if count {
        super::hookgen::count(a, Count::HopSeen);
    }
    a.ja(next);
    a.bind(hop);
    if count {
        super::hookgen::count(a, Count::HopDrop);
    }
    a.ja(drop);
}

/// The program of an older version (a filter of its own per direction,
/// `TC_ACT_OK` at the end): for the tests of the migration.
#[cfg(test)]
pub(super) fn legacy_program(rules: &[(u16, TcAction)]) -> Vec<Insn> {
    let mut a = Asm::default();
    let ok = a.label();
    let drop = a.label();
    a.mov(R6, R1);
    emit(&mut a, rules, None, ok, drop);
    a.bind(drop);
    a.movi(R0, TC_ACT_SHOT);
    a.exit();
    a.bind(ok);
    a.movi(R0, TC_ACT_OK);
    a.exit();
    a.finish().unwrap_or_else(|e| panic!("{e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::hook::HookSpec;
    use crate::sys::hookgen;

    fn rule(direction: Direction, vid: u16, action: TcAction) -> TcRule {
        TcRule {
            direction,
            vid,
            action,
        }
    }

    #[test]
    fn names_say_the_rules_and_their_hash() {
        let all = [
            rule(Direction::Ingress, 130, TcAction::Translate(30)),
            rule(Direction::Egress, 30, TcAction::Translate(130)),
            rule(Direction::Ingress, 30, TcAction::Drop),
        ];
        let ingress = rules_of(Direction::Ingress, &all);
        assert_eq!(
            ingress,
            vec![(30, TcAction::Drop), (130, TcAction::Translate(30))]
        );
        let name = filter_name(Direction::Ingress, &ingress);
        assert!(
            name.starts_with("wl-vlan i") && name.ends_with(" 30x 130>30"),
            "{name}"
        );
        assert_eq!(
            parse_name(&name),
            Some((Direction::Ingress, hash(&ingress)))
        );
        let egress = rules_of(Direction::Egress, &all);
        assert_ne!(hash(&egress), hash(&ingress));
        assert_eq!(parse_name("wl-frag-1446"), None);
        // Many rules: the name is cut, the hash still says them.
        let many: Vec<(u16, TcAction)> = (1..=300)
            .map(|v| (v, TcAction::Translate(v + 1000)))
            .collect();
        let name = filter_name(Direction::Egress, &many);
        assert!(name.len() <= NAME_MAX);
        assert_eq!(parse_name(&name), Some((Direction::Egress, hash(&many))));
    }

    /// Runs the decision tree of a program for VLAN `vid`: the
    /// instruction it reaches (`None`: `none`, no rule).
    fn lookup(insns: &[Insn], vid: u16, none: usize) -> Option<usize> {
        // The tree starts after the 8 instructions of the head (r6 = the
        // skb, the tag and its protocol) and ends with the jump to `none`
        // (or to a leaf); follow its comparisons.
        let mut pc = 8;
        loop {
            let i = insns[pc];
            let class = i.code & 0x07;
            let op = i.code & 0xf0;
            assert_eq!(class, JMP, "only jumps in the tree (at {pc})");
            let target =
                usize::try_from(i64::try_from(pc).unwrap() + 1 + i64::from(i.off)).unwrap();
            let taken = match op {
                JEQ => u32::from(vid) == i.imm as u32,
                JGT => u32::from(vid) > i.imm as u32,
                JA => true,
                _ => panic!("unexpected jump {op:#x} at {pc}"),
            };
            if !taken {
                pc += 1;
                continue;
            }
            if op == JEQ {
                return Some(target);
            }
            if op == JA && target == none {
                return None;
            }
            pc = target;
        }
    }

    #[test]
    fn the_tree_finds_every_rule_and_nothing_else() {
        for n in [1u16, 2, 3, 4, 7, 40, 300] {
            let rules: Vec<(u16, TcAction)> = (0..n)
                .map(|k| (10 + 3 * k, TcAction::Translate(2000 + k)))
                .collect();
            let spec = HookSpec {
                vlan: rules.clone(),
                ..HookSpec::new(Direction::Ingress)
            };
            let program = hookgen::program(&spec);
            // Where a frame no rule names goes on: the end of the block,
            // the end of the program here.
            let end = program
                .iter()
                .position(|i| i.code == ALU64 | MOV | K && i.imm == TC_ACT_UNSPEC)
                .unwrap();
            let legacy = legacy_program(&rules);
            for (insns, none) in [(&program, end), (&legacy, legacy.len() - 2)] {
                assert_eq!(insns.last().map(|i| i.code), Some(JMP | EXIT));
                let mut leaves = std::collections::BTreeSet::new();
                for (vid, _) in &rules {
                    let leaf = lookup(insns, *vid, none)
                        .unwrap_or_else(|| panic!("{vid} of {n} not found"));
                    assert!(leaves.insert(leaf), "two rules share a leaf");
                }
                for vid in [1u16, 11, 12, 4094] {
                    assert_eq!(lookup(insns, vid, none), None, "{vid} of {n}");
                }
                // Every jump stays in the program.
                for (at, insn) in insns.iter().enumerate() {
                    let op = insn.code & 0xf0;
                    if insn.code & 0x07 == JMP && op != CALL && op != EXIT {
                        let target = i64::try_from(at).unwrap() + 1 + i64::from(insn.off);
                        assert!((0..i64::try_from(insns.len()).unwrap()).contains(&target));
                    }
                }
            }
        }
    }

    /// The tests that need a real kernel (CAP_NET_ADMIN and CAP_BPF; the
    /// filter `::in_kernel::`, see the tests of [`crate::sys::frag`]).
    #[allow(unsafe_code)]
    mod in_kernel {
        use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};

        use rtnetlink::LinkVlan;

        use super::*;
        use crate::sys::bpf::{restricted, restricted_async, test_run};
        use crate::sys::hook::{HOOK_HANDLE, HOOK_PRIO};
        use crate::sys::hookgen::{self, MARKED, MARKER_PRIO};
        use crate::sys::netlink::Netlink;
        use crate::sys::tc::TcOps as _;
        use crate::sys::{LinkUpdate, NetOps as _};

        const SRC: [u8; 4] = [10, 98, 0, 1];

        fn socket(index: u32) -> OwnedFd {
            // SAFETY: plain socket calls; results checked.
            unsafe {
                let fd = libc::socket(
                    libc::AF_PACKET,
                    libc::SOCK_RAW,
                    i32::from((libc::ETH_P_ALL as u16).to_be()),
                );
                assert!(fd >= 0, "socket");
                let mut addr: libc::sockaddr_ll = std::mem::zeroed();
                addr.sll_family = libc::AF_PACKET as u16;
                addr.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
                addr.sll_ifindex = i32::try_from(index).unwrap();
                let len = std::mem::size_of::<libc::sockaddr_ll>() as u32;
                assert_eq!(libc::bind(fd, (&raw const addr).cast(), len), 0, "bind");
                let tv = libc::timeval {
                    tv_sec: 0,
                    tv_usec: 300_000,
                };
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_RCVTIMEO,
                    (&raw const tv).cast(),
                    std::mem::size_of::<libc::timeval>() as u32,
                );
                OwnedFd::from_raw_fd(fd)
            }
        }

        /// An untagged IPv4 frame from SRC (its last byte says which).
        fn frame(mark: u8) -> Vec<u8> {
            let mut f = vec![0u8; 14 + 60];
            f[0..6].copy_from_slice(&[2, 0, 0, 0, 0, 2]);
            f[6..12].copy_from_slice(&[2, 0, 0, 0, 0, 1]);
            f[12..14].copy_from_slice(&[8, 0]);
            f[14] = 0x45;
            f[16..18].copy_from_slice(&60u16.to_be_bytes());
            f[22] = 64;
            f[23] = 17;
            f[26..30].copy_from_slice(&SRC);
            f[73] = mark;
            f
        }

        fn send(fd: &OwnedFd, frame: &[u8]) {
            // SAFETY: `frame` lives for the call.
            let n = unsafe { libc::send(fd.as_raw_fd(), frame.as_ptr().cast(), frame.len(), 0) };
            assert_eq!(
                usize::try_from(n).ok(),
                Some(frame.len()),
                "send: {}",
                std::io::Error::last_os_error()
            );
        }

        /// Sends a frame that is dropped on its way out (the kernel says
        /// so: ENOBUFS).
        fn send_dropped(fd: &OwnedFd, frame: &[u8]) {
            // SAFETY: the frame lives for the call.
            unsafe {
                libc::send(fd.as_raw_fd(), frame.as_ptr().cast(), frame.len(), 0);
            }
        }

        /// The frames from SRC that arrive within the timeout: their mark,
        /// and whether the filter after ours marked them
        /// ([`hookgen::marker`]).
        fn arrived(fd: &OwnedFd) -> Vec<(u8, bool)> {
            let mut out = Vec::new();
            loop {
                let mut buf = vec![0u8; 2048];
                // SAFETY: `buf` lives for the call, with its length.
                let n =
                    unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
                let Ok(n) = usize::try_from(n) else { break };
                if n >= 74 && buf[12..14] == [8, 0] && buf[26..30] == SRC {
                    out.push((buf[73], buf[11] == MARKED));
                }
            }
            out
        }

        /// The marks of the frames from SRC that arrive within the timeout.
        fn marks(fd: &OwnedFd) -> Vec<u8> {
            arrived(fd).into_iter().map(|(mark, _)| mark).collect()
        }

        async fn up(net: &Netlink, index: u32) {
            let update = LinkUpdate {
                up: Some(true),
                ..LinkUpdate::default()
            };
            net.update_link(index, &update).await.unwrap();
        }

        async fn index(net: &Netlink, name: &str) -> u32 {
            net.links()
                .await
                .unwrap()
                .into_iter()
                .find(|l| l.name == name)
                .unwrap()
                .index
        }

        /// A socket on the 8021q interface `<parent>.<vid>`.
        async fn on(net: &Netlink, parent: &str, vid: u16) -> OwnedFd {
            socket(index(net, &format!("{parent}.{vid}")).await)
        }

        /// The 8021q interfaces `<parent>.<vid>`, up, without IPv6 (an MTU
        /// below its minimum): the frames of the tests are the only tagged
        /// ones.
        async fn vlans(net: &Netlink, parent: &str, vids: &[u16]) {
            let p = index(net, parent).await;
            for vid in vids {
                let name = format!("{parent}.{vid}");
                net.handle()
                    .link()
                    .add(LinkVlan::new(&name, p, *vid).build())
                    .execute()
                    .await
                    .unwrap();
                let i = index(net, &name).await;
                let mtu = LinkUpdate {
                    mtu: Some(1000),
                    ..LinkUpdate::default()
                };
                net.update_link(i, &mtu).await.unwrap();
                up(net, i).await;
            }
        }

        /// A veth pair `<a>`/`<b>`, both ends up: their indexes.
        async fn pair(net: &Netlink, a: &str, b: &str) -> (u32, u32) {
            net.create_veth(a, b, [2, 0, 0, 0, 0, 1]).await.unwrap();
            let (a, b) = (index(net, a).await, index(net, b).await);
            up(net, a).await;
            up(net, b).await;
            (a, b)
        }

        fn spec(direction: Direction, rules: &[(u16, TcAction)]) -> HookSpec {
            HookSpec {
                vlan: rules.to_vec(),
                ..HookSpec::new(direction)
            }
        }

        /// The verifier of the running kernel takes it.
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn the_kernel_takes_the_program() {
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
            for rules in [
                vec![(30, TcAction::Translate(130))],
                vec![(30, TcAction::Drop)],
                many,
            ] {
                for direction in [Direction::Ingress, Direction::Egress] {
                    if let Err(e) =
                        hookgen::load(&spec(direction, &rules), hookgen::Maps::default())
                    {
                        panic!("{} rules: {e}", rules.len());
                    }
                }
                if let Err(e) = crate::sys::bpf::load(&legacy_program(&rules), "wl_vlan") {
                    panic!("{} rules, the program of older versions: {e}", rules.len());
                }
            }
        }

        /// The program for `spec`, the frame tagged first (`tag`: protocol
        /// and TCI, in its metadata as the bridge leaves it; a test run's
        /// frame has none there).
        fn tagged_first(spec: &HookSpec, tag: Option<(u16, u16)>) -> Vec<Insn> {
            let mut a = Asm::default();
            if let Some((proto, tci)) = tag {
                a.mov(R6, R1);
                a.movi(R2, i32::from(proto.to_be()));
                a.movi(R3, i32::from(tci));
                a.call(SKB_VLAN_PUSH);
                a.mov(R1, R6);
            }
            let mut insns = a.finish().unwrap();
            insns.extend(hookgen::program(spec));
            insns
        }

        /// Only the tags of 802.1Q count (`BPF_PROG_TEST_RUN`): a frame
        /// with an 802.1ad tag of a VLAN a rule drops passes untouched, as
        /// it did the flower rules of older versions.
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn an_802_1ad_tag_passes_untouched() {
            let drop30 = spec(Direction::Egress, &[(30, TcAction::Drop)]);
            for (what, tag, want) in [
                ("802.1Q", Some((0x8100, 30)), TC_ACT_SHOT as u32),
                ("802.1ad", Some((0x88a8, 30)), TC_ACT_UNSPEC as u32),
            ] {
                let prog =
                    restricted(|| crate::sys::bpf::load(&tagged_first(&drop30, tag), "test_vlan"))
                        .unwrap_or_else(|e| panic!("{what}: {e}"));
                let sent = frame(1);
                let (ret, out) = test_run(&prog, &sent).unwrap();
                assert_eq!(ret, want, "{what}");
                if ret != TC_ACT_SHOT as u32 {
                    assert_eq!(out, sent, "{what}: as it was");
                }
            }
        }

        /// The frame `inner` behind an outer 802.1Q tag of `outer` and, where
        /// `ethertype` is a tag, a tag of that protocol with VLAN 30.
        fn double(outer: u16, ethertype: u16) -> Vec<u8> {
            let inner = frame(1);
            let mut f = inner[..12].to_vec();
            f.extend_from_slice(&0x8100u16.to_be_bytes());
            f.extend_from_slice(&outer.to_be_bytes());
            f.extend_from_slice(&ethertype.to_be_bytes());
            f.extend_from_slice(&30u16.to_be_bytes());
            f.extend_from_slice(&inner[12..]);
            f
        }

        /// The guard against VLAN hopping (`BPF_PROG_TEST_RUN`, with the
        /// capabilities of the service): a forwarded frame without a tag
        /// in its metadata whose type is a tag of 802.1Q or 0x9100 is
        /// dropped and counted, one of 802.1ad counted; one of the box, one
        /// tagged in its metadata and any other pass as they were.
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn frames_with_a_tag_inside_do_not_leave_untagged() {
            use std::collections::BTreeMap;

            use crate::sys::bpf::{Map, test_run_from};
            use crate::sys::hook::{COUNT_MAP, COUNT_MAP_SIZE};
            restricted(|| {
                let count = Map::percpu_hash(COUNT_MAP, 8, 8, COUNT_MAP_SIZE).unwrap();
                let spec = HookSpec {
                    hops: true,
                    count: true,
                    ..HookSpec::new(Direction::Egress)
                };
                let load = |tag| {
                    let mut insns = tagged_first(&spec, tag);
                    set_maps(&mut insns, &[(MAP_COUNTERS, count.fd().as_raw_fd())]).unwrap();
                    crate::sys::bpf::load(&insns, "test_hops").unwrap()
                };
                let (plain, tagged) = (load(None), load(Some((0x8100, 30))));
                let shot = TC_ACT_SHOT as u32;
                let pass = TC_ACT_UNSPEC as u32;
                // (A test run's frame without a tag in its metadata: its
                // type is the first tag, as after the bridge took the
                // outer one off.)
                let inside = |proto: u16| {
                    let mut f = frame(1);
                    f.splice(12..12, proto.to_be_bytes().into_iter().chain([0, 30]));
                    f
                };
                for (what, prog, f, came_in_on, want) in [
                    ("802.1Q inside", &plain, inside(0x8100), 7, shot),
                    ("0x9100 inside", &plain, inside(0x9100), 7, shot),
                    ("802.1ad inside", &plain, inside(0x88a8), 7, pass),
                    ("of the box", &plain, inside(0x8100), 0, pass),
                    ("plain IPv4", &plain, frame(1), 7, pass),
                    ("tagged in the metadata", &tagged, inside(0x8100), 7, pass),
                ] {
                    let (ret, out) = test_run_from(prog, &f, came_in_on).unwrap();
                    assert_eq!(ret, want, "{what}");
                    if ret == pass && what != "tagged in the metadata" {
                        assert_eq!(out, f, "{what}: as it was");
                    }
                }
                let counted: BTreeMap<Count, u64> = count
                    .entries()
                    .unwrap()
                    .into_iter()
                    .filter_map(|(key, values)| {
                        let key = u64::from_ne_bytes(key[..].try_into().unwrap());
                        let what = Count::from_u32(u32::try_from(key >> 32).unwrap())?;
                        let n = values
                            .chunks(8)
                            .map(|v| u64::from_ne_bytes(v.try_into().unwrap()))
                            .sum();
                        Some((what, n))
                    })
                    .collect();
                assert_eq!(counted, [(Count::HopDrop, 2), (Count::HopSeen, 1)].into());
            });
        }

        /// Turns the offload of the VLAN tags on sending off on `dev` (as
        /// `ethtool -K <dev> txvlan off`).
        fn txvlan_off(dev: &str) {
            const ETHTOOL_GFLAGS: u32 = 0x25;
            const ETHTOOL_SFLAGS: u32 = 0x26;
            const ETH_FLAG_TXVLAN: u32 = 1 << 7;
            let socket = crate::sys::detour::ethtool_socket().unwrap();
            let flags = crate::sys::detour::ethtool_value(&socket, dev, ETHTOOL_GFLAGS, 0).unwrap();
            crate::sys::detour::ethtool_value(
                &socket,
                dev,
                ETHTOOL_SFLAGS,
                flags & !ETH_FLAG_TXVLAN,
            )
            .unwrap();
            let now = crate::sys::detour::ethtool_value(&socket, dev, ETHTOOL_GFLAGS, 0).unwrap();
            assert_eq!(now & ETH_FLAG_TXVLAN, 0, "txvlan of {dev} off");
        }

        /// A bridge with the port A (untagged VLAN 1, tagged 30) and the
        /// trunk port T (the same) with the guard on its egress: a frame of
        /// A with two tags (1 outside, 30 inside) is dropped where it would
        /// leave T untagged; one tagged 30 leaves T tagged, an untagged one
        /// untagged; also with the offload of the tags off on T (the guard
        /// sees the tag in the metadata before the kernel writes it into
        /// the frame).
        #[tokio::test]
        #[ignore = "needs CAP_NET_ADMIN and CAP_BPF"]
        async fn a_frame_with_two_tags_does_not_hop_into_the_inner_vlan() {
            use crate::sys::{BridgeOptions, VlanFlags};
            for offload in [true, false] {
                let net = Netlink::connect().unwrap();
                let (a0, a) = pair(&net, "wlha0", "wlha").await;
                let (t0, t) = pair(&net, "wlht0", "wlht").await;
                if !offload {
                    txvlan_off("wlht");
                }
                let options = BridgeOptions {
                    vlan_filtering: true,
                    stp: false,
                    default_pvid: 0,
                    nf_call: false,
                    vlan_stats: false,
                };
                net.create_bridge("wlhbr", &options).await.unwrap();
                let bridge = index(&net, "wlhbr").await;
                for port in [a, t] {
                    let update = LinkUpdate {
                        master: Some(Some(bridge)),
                        ..LinkUpdate::default()
                    };
                    net.update_link(port, &update).await.unwrap();
                    let vlans = [(1, VlanFlags::NATIVE), (30, VlanFlags::TAGGED)];
                    net.add_vlans(port, false, &vlans).await.unwrap();
                }
                up(&net, bridge).await;
                net.add_clsact(t).await.unwrap();
                let spec = HookSpec {
                    hops: true,
                    count: true,
                    ..HookSpec::new(Direction::Egress)
                };
                net.set_hook(t, &spec).await.unwrap();
                vlans(&net, "wlht0", &[30]).await;
                let (at_a, at_t, at_t30) = (socket(a0), socket(t0), on(&net, "wlht0", 30).await);
                // As soon as the ports forward: an untagged frame.
                let mut got = Vec::new();
                for _ in 0..20 {
                    send(&at_a, &frame(1));
                    got = marks(&at_t);
                    if !got.is_empty() {
                        break;
                    }
                }
                assert!(got.contains(&1), "untagged: forwarded ({offload})");
                send(&at_a, &double(1, 0x8100));
                send(&at_a, &double(1, 0x9100));
                assert!(
                    marks(&at_t30).is_empty(),
                    "two tags: not in VLAN 30 ({offload})"
                );
                let mut tagged = frame(2);
                tagged.splice(12..12, [0x81, 0, 0, 30]);
                send(&at_a, &tagged);
                assert_eq!(marks(&at_t30), [2], "tagged 30: tagged ({offload})");
                let counts = net.hook_counts().await.unwrap();
                assert_eq!(counts.get(&(t, Count::HopDrop)), Some(&2), "{offload}");
                for link in [a0, t0, bridge] {
                    net.delete_link(link).await.unwrap();
                }
            }
        }

        /// Frames through a veth pair with the programs on its ends. The tags
        /// come and go through 8021q interfaces, so that they are in the
        /// metadata of the frames, as the bridge and the receive path put
        /// them there.
        #[tokio::test]
        #[ignore = "needs CAP_NET_ADMIN and CAP_BPF"]
        async fn tags_are_rewritten_and_dropped() {
            let net = Netlink::connect().unwrap();
            let (a, b) = pair(&net, "wlva", "wlvb").await;
            vlans(&net, "wlva", &[30, 40, 50, 130, 7]).await;
            vlans(&net, "wlvb", &[30, 40, 50, 130, 7, 1007]).await;

            // Leaving wlva: 30 becomes 130, 40 is dropped, 50 passes.
            net.add_clsact(a).await.unwrap();
            let egress = spec(
                Direction::Egress,
                &[(30, TcAction::Translate(130)), (40, TcAction::Drop)],
            );
            net.set_hook(a, &egress).await.unwrap();
            let state = net.tc_state().await.unwrap();
            assert_eq!(
                state
                    .get(&a)
                    .and_then(|t| t.hooks.get(&Direction::Egress))
                    .and_then(|h| h.hash),
                Some(egress.hash())
            );
            let (to30, to130, to40, to50) = (
                on(&net, "wlvb", 30).await,
                on(&net, "wlvb", 130).await,
                on(&net, "wlvb", 40).await,
                on(&net, "wlvb", 50).await,
            );
            send(&on(&net, "wlva", 30).await, &frame(1));
            send_dropped(&on(&net, "wlva", 40).await, &frame(2));
            send(&on(&net, "wlva", 50).await, &frame(3));
            let plain = socket(b);
            send(&socket(a), &frame(4));
            assert_eq!(marks(&to130), [1], "30 left as 130");
            assert!(marks(&to30).is_empty());
            assert!(marks(&to40).is_empty(), "40 dropped");
            assert_eq!(marks(&to50), [3], "50 untouched");
            assert!(marks(&plain).contains(&4), "untagged untouched");
            net.del_hook(a, Direction::Egress).await.unwrap();

            // Entering wlvb: 130 becomes 30.
            net.add_clsact(b).await.unwrap();
            let ingress = spec(Direction::Ingress, &[(130, TcAction::Translate(30))]);
            net.set_hook(b, &ingress).await.unwrap();
            send(&on(&net, "wlva", 130).await, &frame(5));
            assert_eq!(marks(&to30), [5], "130 came in as 30");
            assert!(marks(&to130).is_empty());

            // Many rules: the right ones.
            let many: Vec<(u16, TcAction)> = (1..=300)
                .map(|v| (v, TcAction::Translate(v + 1000)))
                .collect();
            net.set_hook(b, &spec(Direction::Ingress, &many))
                .await
                .unwrap();
            let to1007 = on(&net, "wlvb", 1007).await;
            send(&on(&net, "wlva", 7).await, &frame(6));
            assert_eq!(marks(&to1007), [6], "7 came in as 1007");

            net.delete_link(a).await.unwrap();
        }

        /// What the rules drop is counted by the port and direction, with
        /// the capabilities of the service; what they translate or leave
        /// alone not.
        #[test]
        #[ignore = "needs CAP_NET_ADMIN, CAP_NET_RAW and CAP_BPF"]
        fn drops_are_counted() {
            restricted_async(|| async {
                let net = Netlink::connect().unwrap();
                let (a, b) = pair(&net, "wlda", "wldb").await;
                vlans(&net, "wlda", &[30, 40, 130]).await;
                vlans(&net, "wldb", &[30]).await;
                // Entering wldb: tagged 30 dropped, 130 becomes 30; leaving
                // wlda: 40 dropped.
                net.add_clsact(a).await.unwrap();
                net.add_clsact(b).await.unwrap();
                let ingress = HookSpec {
                    count: true,
                    ..spec(
                        Direction::Ingress,
                        &[(30, TcAction::Drop), (130, TcAction::Translate(30))],
                    )
                };
                let egress = HookSpec {
                    count: true,
                    ..spec(Direction::Egress, &[(40, TcAction::Drop)])
                };
                net.set_hook(b, &ingress).await.unwrap();
                net.set_hook(a, &egress).await.unwrap();
                let to30 = on(&net, "wldb", 30).await;
                let from30 = on(&net, "wlda", 30).await;
                send(&from30, &frame(1));
                send(&from30, &frame(2));
                send(&on(&net, "wlda", 130).await, &frame(3));
                send_dropped(&on(&net, "wlda", 40).await, &frame(4));
                send(&socket(a), &frame(5));
                assert_eq!(marks(&to30), [3], "130 came in as 30, tagged 30 dropped");
                assert_eq!(
                    net.hook_counts().await.unwrap(),
                    [
                        ((a, Count::MappedDropOut), 1),
                        ((b, Count::MappedDropIn), 2)
                    ]
                    .into()
                );
                net.delete_link(a).await.unwrap();
            });
        }

        /// A program replaced by another on the same interface counts on
        /// where the one before stopped: the counters are the daemon's,
        /// by interface and kind, and go only where the interface has no
        /// counting program any more.
        #[test]
        #[ignore = "needs CAP_NET_ADMIN and CAP_BPF"]
        fn a_replaced_program_counts_on() {
            restricted_async(|| async {
                let net = Netlink::connect().unwrap();
                let (a, _b) = pair(&net, "wlra", "wlrb").await;
                vlans(&net, "wlra", &[30, 40]).await;
                net.add_clsact(a).await.unwrap();
                let drop40 = HookSpec {
                    count: true,
                    ..spec(Direction::Egress, &[(40, TcAction::Drop)])
                };
                net.set_hook(a, &drop40).await.unwrap();
                send_dropped(&on(&net, "wlra", 40).await, &frame(1));
                let other = HookSpec {
                    count: true,
                    ..spec(
                        Direction::Egress,
                        &[(30, TcAction::Translate(130)), (40, TcAction::Drop)],
                    )
                };
                net.set_hook(a, &other).await.unwrap();
                send_dropped(&on(&net, "wlra", 40).await, &frame(2));
                assert_eq!(
                    net.hook_counts()
                        .await
                        .unwrap()
                        .get(&(a, Count::MappedDropOut)),
                    Some(&2)
                );
                net.delete_link(a).await.unwrap();
            });
        }

        /// The filter of an older version in the place of the program
        /// (`wl-vlan …`, at the end `TC_ACT_OK`) is replaced in place: a
        /// frame is never translated twice. A filter of someone else after
        /// ours sees the frames the program lets pass (`TC_ACT_UNSPEC`).
        #[tokio::test]
        #[ignore = "needs CAP_NET_ADMIN and CAP_BPF"]
        async fn the_old_filter_is_replaced_and_filters_after_ours_see_the_frames() {
            let net = Netlink::connect().unwrap();
            let (a, b) = pair(&net, "wlma", "wlmb").await;
            vlans(&net, "wlma", &[30, 40]).await;
            vlans(&net, "wlmb", &[40, 130, 230]).await;
            net.add_clsact(a).await.unwrap();
            // Leaving wlma: 30 becomes 130, 40 is dropped; a frame
            // translated twice would arrive in 230.
            let rules = [
                (30, TcAction::Translate(130)),
                (40, TcAction::Drop),
                (130, TcAction::Translate(230)),
            ];
            let old = crate::sys::bpf::load(&legacy_program(&rules), "wl_vlan").unwrap();
            net.set_bpf(
                "put the filter of an older version",
                a,
                Direction::Egress,
                (HOOK_PRIO, HOOK_HANDLE),
                u32::try_from(old.as_raw_fd()).unwrap(),
                filter_name(Direction::Egress, &rules),
            )
            .await
            .unwrap();
            let marker = crate::sys::bpf::load(&hookgen::marker(), "test_marker").unwrap();
            net.set_bpf(
                "put the marker",
                a,
                Direction::Egress,
                (MARKER_PRIO, 1),
                u32::try_from(marker.as_raw_fd()).unwrap(),
                "test marker".into(),
            )
            .await
            .unwrap();
            let state = net.tc_state().await.unwrap()[&a].clone();
            assert_eq!(
                state.hooks.get(&Direction::Egress).map(|h| h.hash),
                Some(None),
                "the filter of an older version, in our place"
            );
            assert_eq!(state.foreign, 1, "the marker");
            let (to40, to130, to230) = (
                on(&net, "wlmb", 40).await,
                on(&net, "wlmb", 130).await,
                on(&net, "wlmb", 230).await,
            );
            send(&on(&net, "wlma", 30).await, &frame(1));
            assert_eq!(
                arrived(&to130),
                [(1, false)],
                "30 left as 130; the old filter ends the classification (the marker never saw it)"
            );
            assert!(arrived(&to230).is_empty());

            // The program in its place.
            let program = spec(Direction::Egress, &rules);
            net.set_hook(a, &program).await.unwrap();
            let state = net.tc_state().await.unwrap()[&a].clone();
            assert_eq!(
                state.hooks.get(&Direction::Egress).and_then(|h| h.hash),
                Some(program.hash())
            );
            assert_eq!(
                (state.foreign, state.taken.len()),
                (1, 0),
                "replaced in place: the program and the marker"
            );
            drop(old);
            send(&on(&net, "wlma", 30).await, &frame(2));
            send_dropped(&on(&net, "wlma", 40).await, &frame(3));
            let plain = socket(b);
            send(&socket(a), &frame(4));
            assert_eq!(
                arrived(&to130),
                [(2, true)],
                "30 left as 130, once, and the marker after ours saw it"
            );
            assert!(arrived(&to230).is_empty(), "never translated twice");
            assert!(arrived(&to40).is_empty(), "40 dropped");
            assert!(
                arrived(&plain).contains(&(4, true)),
                "untagged: untouched, on to the marker"
            );
            // A filter of someone else at a lower priority runs before
            // ours: named (the marker after ours is not).
            assert!(state.hooks[&Direction::Egress].before.is_empty());
            net.set_bpf(
                "put the marker first",
                a,
                Direction::Egress,
                (1, 1),
                u32::try_from(marker.as_raw_fd()).unwrap(),
                "test marker".into(),
            )
            .await
            .unwrap();
            let state = net.tc_state().await.unwrap()[&a].clone();
            assert_eq!(
                state.hooks[&Direction::Egress].before,
                ["test marker (tc pref 1)"]
            );
            net.delete_link(a).await.unwrap();
        }

        /// The programs on TCX links (a BPF file system at /sys/fs/bpf: scripts/kernel-tests.sh and scripts/pi-kernels.sh
        /// mount one), with the capabilities of the service: in place
        /// without a qdisc, replaced in place (the same link), before the
        /// filters of tc and after a program put first (as the counter of a
        /// speed test is), found again by a new daemon (by its pins, what
        /// it does by the file of the names) and replaced from there with
        /// the pinned program as the old one, a pin of an interface that is
        /// gone removed, one of a link of another interface left alone,
        /// nothing left after the cleanup. The line `BPF attach on …` says which way the
        /// daemon takes here (scripts/pi-kernels.sh shows it per kernel).
        #[test]
        #[ignore = "needs CAP_NET_ADMIN and CAP_BPF, and a BPF file system"]
        fn tcx_links_carry_the_programs() {
            use std::os::fd::AsFd as _;

            use crate::sys::tcx;
            let dir = std::path::PathBuf::from("/sys/fs/bpf/wltest");
            let probe = restricted(|| tcx::probe(&dir));
            {
                // (Past the capture of the test's output.)
                use std::io::Write as _;
                let way = match &probe {
                    Ok(()) => "TCX links".to_string(),
                    Err(e) => format!("cls_bpf ({e})"),
                };
                let release = crate::kernel::release(std::path::Path::new("/"));
                let _ = writeln!(std::io::stderr(), "BPF attach on {release}: {way}");
            }
            probe.unwrap();
            tcx::set_dir(Some(dir.clone()));
            // (The file of the names of the tests is there; the initramfs
            // of scripts/pi-kernels.sh has no /tmp.)
            std::fs::create_dir_all(std::env::temp_dir()).unwrap();
            restricted_async(|| async {
                let net = Netlink::connect().unwrap();
                let (a, _) = pair(&net, "wlta", "wltb").await;
                vlans(&net, "wlta", &[30, 40]).await;
                vlans(&net, "wltb", &[30, 40, 130]).await;
                let (to30, to40, to130) = (
                    on(&net, "wltb", 30).await,
                    on(&net, "wltb", 40).await,
                    on(&net, "wltb", 130).await,
                );
                let egress = spec(
                    Direction::Egress,
                    &[(30, TcAction::Translate(130)), (40, TcAction::Drop)],
                );
                net.set_tcx_hook(a, &egress).await.unwrap();
                let tc = net.tc_state().await.unwrap()[&a].clone();
                assert!(!tc.clsact && tc.hooks.is_empty(), "no qdisc: {tc:?}");
                assert_eq!(
                    tc.tcx
                        .get(&Direction::Egress)
                        .map(|h| (h.hash, h.own, h.name.clone())),
                    Some((Some(egress.hash()), true, egress.name()))
                );
                send(&on(&net, "wlta", 30).await, &frame(1));
                send_dropped(&on(&net, "wlta", 40).await, &frame(2));
                assert_eq!(marks(&to130), [1], "30 left as 130");
                assert!(marks(&to30).is_empty() && marks(&to40).is_empty());
                let link = tcx::pinned_one(&dir, a, Direction::Egress).unwrap().link;

                // Replaced in place: the same link, another program.
                let egress2 = spec(Direction::Egress, &[(30, TcAction::Translate(130))]);
                net.set_tcx_hook(a, &egress2).await.unwrap();
                let again = tcx::pinned_one(&dir, a, Direction::Egress).unwrap();
                assert_eq!(again.link.id, link.id);
                assert_ne!(again.link.prog_id, link.prog_id);
                send(&on(&net, "wlta", 40).await, &frame(3));
                assert_eq!(marks(&to40), [3], "40 passes now");

                // Before the filters of tc: one that marks every frame
                // still sees them, translated.
                net.add_clsact(a).await.unwrap();
                let marker = crate::sys::bpf::load(&hookgen::marker(), "test_marker").unwrap();
                net.set_bpf(
                    "put the marker",
                    a,
                    Direction::Egress,
                    (MARKER_PRIO, 1),
                    u32::try_from(marker.as_raw_fd()).unwrap(),
                    "test marker".into(),
                )
                .await
                .unwrap();
                send(&on(&net, "wlta", 30).await, &frame(4));
                assert_eq!(arrived(&to130), [(4, true)], "translated, then marked");
                net.del_clsact(a).await.unwrap();

                // A program put first (as the counter of a speed test)
                // runs before ours: this one ends it (TC_ACT_OK is
                // TCX_PASS), so ours never sees the frame.
                let first = tcx::attach_before_main(a, Direction::Egress, marker.as_fd()).unwrap();
                let (progs, _) = tcx::query(a, Direction::Egress).unwrap();
                assert_eq!(progs.len(), 2);
                assert_eq!(progs[1], again.link.prog_id, "ours after it");
                assert_eq!(
                    net.tc_state().await.unwrap()[&a].tcx[&Direction::Egress].before,
                    [format!("TCX program {}", progs[0])],
                    "named as running before ours"
                );
                send(&on(&net, "wlta", 30).await, &frame(5));
                assert_eq!(arrived(&to30), [(5, true)], "marked, never translated");
                tcx::link_detach(first.as_fd()).unwrap();
                drop(first);

                // A new daemon finds it (what it does too), not as its own,
                // and puts its program in place of it.
                let new = Netlink::connect().unwrap();
                let found = new.tc_state().await.unwrap()[&a].tcx[&Direction::Egress].clone();
                assert_eq!(
                    (found.hash, found.own, found.name),
                    (Some(egress2.hash()), false, egress2.name())
                );
                new.set_tcx_hook(a, &egress2).await.unwrap();
                assert_eq!(
                    tcx::pinned_one(&dir, a, Direction::Egress).unwrap().link.id,
                    link.id
                );
                assert!(new.tc_state().await.unwrap()[&a].tcx[&Direction::Egress].own);

                // Stale pins, those of an interface that is gone, go. One
                // whose link is alive but of another interface (that of
                // wlta under the index of wltc, as a daemon in another
                // network namespace may have pinned it) is left alone, and
                // so is the link of wlta.
                let (c, _) = pair(&net, "wltc", "wltd").await;
                let ingress = spec(Direction::Ingress, &[(40, TcAction::Drop)]);
                new.set_tcx_hook(c, &ingress).await.unwrap();
                let of_a = tcx::get(&tcx::link_path(&dir, a, Direction::Egress)).unwrap();
                let wrong = tcx::link_path(&dir, c, Direction::Egress);
                tcx::pin(of_a.as_fd(), &wrong).unwrap();
                drop(of_a);
                net.delete_link(c).await.unwrap();
                let state = new.tc_state().await.unwrap();
                assert!(!state.contains_key(&c), "{state:?}");
                for path in [
                    tcx::link_path(&dir, c, Direction::Ingress),
                    tcx::prog_path(&dir, c, Direction::Ingress),
                ] {
                    assert!(!path.exists(), "{} left", path.display());
                }
                assert!(wrong.exists(), "left alone");
                std::fs::remove_file(&wrong).unwrap();
                assert!(state[&a].tcx.contains_key(&Direction::Egress));
                send(&on(&net, "wlta", 30).await, &frame(6));
                assert_eq!(marks(&to130), [6]);

                // Taken away; then put there again and everything cleared:
                // no link, no pin, no directory.
                new.del_tcx_hook(a, Direction::Egress).await.unwrap();
                assert!(tcx::query(a, Direction::Egress).unwrap().0.is_empty());
                send(&on(&net, "wlta", 30).await, &frame(7));
                assert_eq!(marks(&to30), [7], "no program");
                new.set_tcx_hook(a, &egress2).await.unwrap();
                assert_eq!(tcx::clear(&dir, true), Ok(1));
                assert!(!dir.exists());
                assert!(tcx::query(a, Direction::Egress).unwrap().0.is_empty());
                net.delete_link(a).await.unwrap();
            });
            tcx::set_dir(None);
        }
    }
}
