//! The VLAN mappings of the trunk ports, in eBPF on every kernel.
//!
//! A mapping rewrites the VLAN ID of a frame where it enters the trunk port
//! (the mapped VLAN of the trunk to the VLAN of the network) and where it
//! leaves (back), and drops a tagged frame whose VLAN the mapping already
//! stands for (it would merge with it). The rules come from the desired
//! state ([`TcRule`], per direction); a program per direction and port on
//! its clsact qdisc (`cls_bpf` in direct action) carries them out.
//!
//! The VLAN tag is in the metadata of the frame there: the receive path
//! takes it out of the frame before the ingress hook, the bridge puts it
//! there for the egress. The program looks the VLAN ID up in a decision tree
//! over the VLANs of its rules (a few comparisons also for many) and
//! rewrites it (`bpf_skb_vlan_pop`, `bpf_skb_vlan_push`, its priority bits
//! kept) or drops the frame. A frame without a tag, or with a VLAN no rule
//! names, passes untouched.
//!
//! The rules of a direction are the constants of its program: one program
//! per rule set, loaded once (see [`super::bpf`]). The filter's name says
//! them (`tc filter show`): `wl-vlan i5a0c11f3 130>30 30x`, the direction,
//! a hash of the rules (what is compared), and the rules themselves.

use std::os::fd::OwnedFd;

use super::bpf::*;
use super::tc::{Direction, TcAction, TcRule};

/// The tc priority of the filters (old flower rules used
/// [`super::tc::TC_PRIO_BASE`] with another protocol, which tc does not
/// allow at one priority).
pub const VLAN_PRIO: u16 = 0xC200;
/// Their handle.
pub const VLAN_HANDLE: u32 = 1;
const NAME_PREFIX: &str = "wl-vlan ";
/// What tc keeps of a filter's name.
const NAME_MAX: usize = 255;

// Fields of `struct __sk_buff` and helpers.
const SKB_VLAN_PRESENT: i16 = 20;
const SKB_VLAN_TCI: i16 = 24;
const SKB_VLAN_PROTO: i16 = 28;
const SKB_VLAN_PUSH: i32 = 18;
const SKB_VLAN_POP: i32 = 19;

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

/// The hash that identifies a rule set (FNV-1a over the rules).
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

/// The name of the filter of a direction with these rules.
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

/// The direction and the hash of the rules of a filter of ours, by its name.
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

/// The decision tree over `rules` (sorted) for the VLAN ID in r2: jumps to
/// the leaf of the rule it finds, else to `none`.
fn tree(a: &mut Asm, rules: &[(u16, TcAction)], leaves: &[Label], none: Label) {
    if rules.len() <= 3 {
        for ((vid, _), leaf) in rules.iter().zip(leaves) {
            a.jmpi(JEQ, R2, i32::from(*vid), *leaf);
        }
        a.ja(none);
        return;
    }
    let mid = rules.len() / 2;
    let right = a.label();
    a.jmpi(JEQ, R2, i32::from(rules[mid].0), leaves[mid]);
    a.jmpi(JGT, R2, i32::from(rules[mid].0), right);
    tree(a, &rules[..mid], &leaves[..mid], none);
    a.bind(right);
    tree(a, &rules[mid + 1..], &leaves[mid + 1..], none);
}

/// The program of a direction with these rules (sorted by VLAN, see
/// [`rules_of`]).
pub fn program(rules: &[(u16, TcAction)]) -> Vec<Insn> {
    let mut a = Asm::default();
    let ok = a.label();
    let drop = a.label();
    let rewrite = a.label();
    // r6: the skb; r7: the tag (TCI). Without one: untouched.
    a.mov(R6, R1);
    a.ldx(Size::W, R2, R6, SKB_VLAN_PRESENT);
    a.jmpi(JEQ, R2, 0, ok);
    a.ldx(Size::W, R7, R6, SKB_VLAN_TCI);
    a.mov(R2, R7);
    a.alui(AND, R2, 0x0fff);
    let leaves: Vec<Label> = rules
        .iter()
        .map(|(_, action)| match action {
            TcAction::Drop => drop,
            TcAction::Translate(_) => a.label(),
        })
        .collect();
    tree(&mut a, rules, &leaves, ok);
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
    // never reached.)
    if rules
        .iter()
        .any(|(_, action)| matches!(action, TcAction::Translate(_)))
    {
        a.bind(rewrite);
        a.ldx(Size::W, R9, R6, SKB_VLAN_PROTO);
        a.mov(R1, R6);
        a.call(SKB_VLAN_POP);
        a.jmpi(JNE, R0, 0, drop);
        a.mov(R1, R6);
        a.mov(R2, R9);
        a.mov(R3, R8);
        a.call(SKB_VLAN_PUSH);
        a.jmpi(JNE, R0, 0, drop);
        a.ja(ok);
    }
    // A frame in the wrong VLAN is worse than none.
    a.bind(drop);
    a.movi(R0, TC_ACT_SHOT);
    a.exit();
    a.bind(ok);
    a.movi(R0, TC_ACT_OK);
    a.exit();
    a.finish()
}

/// Loads the program for these rules into the kernel. The error says why
/// not.
pub fn load(rules: &[(u16, TcAction)]) -> Result<OwnedFd, String> {
    super::bpf::load(&program(rules), "wl_vlan")
}

#[cfg(test)]
mod tests {
    use super::*;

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

    /// Runs the decision tree of a program for VLAN `vid`: the label it
    /// reaches, as the index of the rule (`None`: no rule).
    fn lookup(insns: &[Insn], vid: u16) -> Option<usize> {
        // The tree starts after the 6 instructions of the head and ends
        // with the jump to `ok` (or to a leaf); follow its comparisons.
        let mut pc = 6;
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
            if op == JA {
                // `ok` is the last two instructions.
                if target == insns.len() - 2 {
                    return None;
                }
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
            let insns = program(&rules);
            assert_eq!(insns.last().map(|i| i.code), Some(JMP | EXIT));
            let mut leaves = std::collections::BTreeSet::new();
            for (vid, _) in &rules {
                let leaf = lookup(&insns, *vid).unwrap_or_else(|| panic!("{vid} of {n} not found"));
                assert!(leaves.insert(leaf), "two rules share a leaf");
            }
            for vid in [1u16, 11, 12, 4094] {
                assert_eq!(lookup(&insns, vid), None, "{vid} of {n}");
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

    /// The tests that need a real kernel (CAP_NET_ADMIN and CAP_BPF; the
    /// filter `::in_kernel::`, see the tests of [`crate::sys::frag`]).
    #[allow(unsafe_code)]
    mod in_kernel {
        use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};

        use rtnetlink::LinkVlan;

        use super::*;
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

        /// The marks of the frames from SRC that arrive within the timeout.
        fn marks(fd: &OwnedFd) -> Vec<u8> {
            let mut out = Vec::new();
            loop {
                let mut buf = vec![0u8; 2048];
                // SAFETY: `buf` lives for the call, with its length.
                let n =
                    unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
                let Ok(n) = usize::try_from(n) else { break };
                if n >= 74 && buf[12..14] == [8, 0] && buf[26..30] == SRC {
                    out.push(buf[73]);
                }
            }
            out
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

        /// The 8021q interfaces `<parent>.<vid>`, up.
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
                up(net, index(net, &name).await).await;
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
                if let Err(e) = load(&rules) {
                    panic!("{} rules: {e}", rules.len());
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
            net.create_veth("wlva", "wlvb", [2, 0, 0, 0, 0, 1])
                .await
                .unwrap();
            let (a, b) = (index(&net, "wlva").await, index(&net, "wlvb").await);
            up(&net, a).await;
            up(&net, b).await;
            vlans(&net, "wlva", &[30, 40, 50, 130, 7]).await;
            vlans(&net, "wlvb", &[30, 40, 50, 130, 7, 1007]).await;

            // Leaving wlva: 30 becomes 130, 40 is dropped, 50 passes.
            net.add_clsact(a).await.unwrap();
            let egress = vec![(30, TcAction::Translate(130)), (40, TcAction::Drop)];
            net.set_vlan(a, Direction::Egress, &egress).await.unwrap();
            let state = net.tc_state().await.unwrap();
            assert_eq!(
                state.get(&a).and_then(|t| t.vlan.get(&Direction::Egress)),
                Some(&hash(&egress))
            );
            let (to30, to130, to40, to50) = (
                on(&net, "wlvb", 30).await,
                on(&net, "wlvb", 130).await,
                on(&net, "wlvb", 40).await,
                on(&net, "wlvb", 50).await,
            );
            send(&on(&net, "wlva", 30).await, &frame(1));
            // Dropped on its way out: the kernel says so (ENOBUFS).
            let dropped = on(&net, "wlva", 40).await;
            // SAFETY: the frame lives for the call.
            unsafe {
                let f = frame(2);
                libc::send(dropped.as_raw_fd(), f.as_ptr().cast(), f.len(), 0);
            }
            send(&on(&net, "wlva", 50).await, &frame(3));
            let plain = socket(b);
            send(&socket(a), &frame(4));
            assert_eq!(marks(&to130), [1], "30 left as 130");
            assert!(marks(&to30).is_empty());
            assert!(marks(&to40).is_empty(), "40 dropped");
            assert_eq!(marks(&to50), [3], "50 untouched");
            assert!(marks(&plain).contains(&4), "untagged untouched");
            net.del_vlan(a, Direction::Egress).await.unwrap();

            // Entering wlvb: 130 becomes 30.
            net.add_clsact(b).await.unwrap();
            let ingress = vec![(130, TcAction::Translate(30))];
            net.set_vlan(b, Direction::Ingress, &ingress).await.unwrap();
            send(&on(&net, "wlva", 130).await, &frame(5));
            assert_eq!(marks(&to30), [5], "130 came in as 30");
            assert!(marks(&to130).is_empty());

            // Many rules: the right ones.
            let many: Vec<(u16, TcAction)> = (1..=300)
                .map(|v| (v, TcAction::Translate(v + 1000)))
                .collect();
            net.set_vlan(b, Direction::Ingress, &many).await.unwrap();
            let to1007 = on(&net, "wlvb", 1007).await;
            send(&on(&net, "wlva", 7).await, &frame(6));
            assert_eq!(marks(&to1007), [6], "7 came in as 1007");

            net.delete_link(a).await.unwrap();
        }
    }
}
