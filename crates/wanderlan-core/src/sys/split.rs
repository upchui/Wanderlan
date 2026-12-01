//! The split horizon of the tunnels, in eBPF.
//!
//! The tunnels of a site that are in one block of a VLAN's graph (a group,
//! [`crate::forwarding`]) do not pass the VLAN on to each other: every pair
//! of sites there has its own tunnel, or the block is a ring. Where all
//! server tunnels form one group for every VLAN, the port flag `isolated`
//! does it; a site that passes VLANs on between server tunnels needs this
//! block ([`emit`]) of the program on the outgoing frames of every tunnel of
//! a group ([`super::hook`]).
//!
//! It does what the rule of older versions did (nftables, bridge family,
//! forward hook, one per group of tunnels P and its VLAN ranges R, `wl split
//! …`): `iifname P oifname P vlan id R drop`, as nftables compiles it (with
//! the dependency `ether type 8021q`) and the kernel evaluates it
//! (`nft_payload_eval`, `nft_payload_copy_vlan`).
//!
//! Outgoing, because the bridge applies the VLAN settings of the port a
//! frame leaves through (`br_handle_vlan` in `__br_forward`: it takes the
//! tag off where the port is an untagged member) before the forward hook,
//! which sees every copy of a flooded frame on its own: the rule acted on
//! each copy as it left its port. So the program of a tunnel X acts on the copies that
//! leave X. Its spec lists the other tunnels of X's groups (the sources),
//! each with the VLANs of the groups it shares with X. A frame is dropped
//! where:
//!
//! * it came in through a source (`ingress_ifindex`: the interface `iifname`
//!   names at the forward hook; the index, not the name). A frame of the box
//!   itself came in on no interface (0) and is never dropped: the bridge
//!   sent it through its local output hook, never the forward hook;
//! * it has a VLAN ID as `vlan id` reads it. With a tag in the metadata of
//!   the frame (the bridge's, or the one the frame came with where the
//!   bridge does not filter VLANs), nftables reads that tag in the place of
//!   the Ethernet type: its protocol must be 802.1Q (`ether type 8021q`; not
//!   802.1ad), its VLAN ID is that of the tag. Without one, nftables reads
//!   the frame itself: an Ethernet type of 802.1Q (a tag in the frame) and
//!   the VLAN ID of that tag. The priority bits never count;
//! * that VLAN ID is in the ranges of the source.
//!
//! The tunnels carry every VLAN tagged, so a frame leaves them with the tag
//! of the bridge in its metadata. Where a port carried a VLAN untagged, its
//! frames would leave without a tag and pass, as with nftables.
//!
//! Every frame that leaves a tunnel of a group passes the block, so it
//! starts with what costs least: a frame that came in through no source
//! leaves after the comparisons of its interface (a tree over the sources,
//! a few also for many), all from the metadata. One from a source with a tag
//! in its metadata takes six more and a tree over the ranges of the
//! source. Only a frame from a source without one calls a helper: one
//! `bpf_skb_load_bytes` of its Ethernet type and the two bytes after it.
//! The frame is never read directly (see [`super::hookgen`]) nor written.

use std::collections::BTreeMap;

use super::bpf::*;
use super::hook::SplitFrom;

/// Where the Ethernet type is in the frame (a tag in the frame follows).
const ETH_TYPE: i32 = 12;
/// The Ethernet type and the TCI of a tag in the frame, on the stack.
const S_TAG: i16 = -8;
/// The protocol of the tags that count (802.1Q).
const TPID: u16 = 0x8100;

/// A 16-bit value as `__sk_buff` and the frame hold it.
fn be16(v: u16) -> i32 {
    i32::from(v.to_be())
}

/// `vlans` sorted, overlapping and touching ranges merged into one (empty
/// ones left out).
fn merged(mut vlans: Vec<(u16, u16)>) -> Vec<(i32, i32)> {
    vlans.retain(|(from, to)| from <= to);
    vlans.sort_unstable();
    let mut out: Vec<(i32, i32)> = Vec::new();
    for (from, to) in vlans {
        let (from, to) = (i32::from(from), i32::from(to));
        match out.last_mut() {
            Some((_, last)) if from <= *last + 1 => *last = (*last).max(to),
            _ => out.push((from, to)),
        }
    }
    out
}

/// The VLAN ID of the frame as `vlan id` of nftables reads it, into r2; on
/// to `none` where it has none (no tag of 802.1Q, or the frame too short
/// for one).
fn vid(a: &mut Asm, none: Label) {
    let tagged = a.label();
    let id = a.label();
    a.ldx(Size::W, R2, R6, SKB_VLAN_PRESENT);
    a.jmpi(JNE, R2, 0, tagged);
    // No tag in the metadata: the Ethernet type of the frame and, behind
    // 802.1Q, the TCI of its tag.
    a.mov(R1, R6);
    a.movi(R2, ETH_TYPE);
    a.mov(R3, R10);
    a.alui(ADD, R3, i32::from(S_TAG));
    a.movi(R4, 4);
    a.call(SKB_LOAD_BYTES);
    a.jmpi(JNE, R0, 0, none);
    a.ldx(Size::H, R2, R10, S_TAG);
    a.jmpi(JNE, R2, be16(TPID), none);
    a.ldx(Size::H, R2, R10, S_TAG + 2);
    a.swap16(R2);
    a.ja(id);
    // The tag in the metadata, in the place of the Ethernet type.
    a.bind(tagged);
    a.ldx(Size::W, R2, R6, SKB_VLAN_PROTO);
    a.jmpi(JNE, R2, be16(TPID), none);
    a.ldx(Size::W, R2, R6, SKB_VLAN_TCI);
    a.bind(id);
    a.alui(AND, R2, 0x0fff);
}

/// The block of the split horizon of a tunnel: a frame from one of the
/// sources `from` in one of its VLANs goes to `drop`, every other one on to
/// `next` (as it was), r6 the skb. Nothing is left in the registers.
pub(super) fn emit(a: &mut Asm, from: &[SplitFrom], next: Label, drop: Label) {
    // The VLANs per interface. (A port index that is no `int` is no
    // interface; 0 would match the frames of the box itself, which no
    // tunnel has.)
    let mut vlans: BTreeMap<i32, Vec<(u16, u16)>> = BTreeMap::new();
    for f in from {
        if let Ok(ifindex) = i32::try_from(f.ifindex) {
            vlans.entry(ifindex).or_default().extend(&f.vlans);
        }
    }
    // A leaf per set of VLANs: the sources of a group share one.
    let mut leaves: BTreeMap<Vec<(i32, i32)>, Label> = BTreeMap::new();
    let mut sources = Vec::new();
    for (ifindex, vlans) in vlans {
        let ranges = merged(vlans);
        if ranges.is_empty() {
            continue;
        }
        let leaf = *leaves.entry(ranges).or_insert_with(|| a.label());
        sources.push((ifindex, ifindex, leaf));
    }
    if sources.is_empty() {
        return;
    }
    a.ldx(Size::W, R2, R6, SKB_INGRESS_IFINDEX);
    a.tree(R2, &sources, next);
    for (ranges, leaf) in leaves {
        a.bind(leaf);
        vid(a, next);
        let ranges: Vec<(i32, i32, Label)> = ranges
            .into_iter()
            .map(|(from, to)| (from, to, drop))
            .collect();
        a.tree(R2, &ranges, next);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::hook::HookSpec;
    use crate::sys::hookgen;
    use crate::sys::tc::Direction;

    fn from(port: &str, ifindex: u32, vlans: &[(u16, u16)]) -> SplitFrom {
        SplitFrom {
            port: port.into(),
            ifindex,
            vlans: vlans.to_vec(),
        }
    }

    fn spec(from: Vec<SplitFrom>) -> HookSpec {
        HookSpec {
            split: from,
            ..HookSpec::new(Direction::Egress)
        }
    }

    /// A frame leaving the tunnel: the interface it came in on, the tag in
    /// its metadata (protocol, TCI), the frame itself.
    #[derive(Debug, Clone)]
    struct Frame {
        came_in_on: u32,
        tag: Option<(u16, u16)>,
        data: Vec<u8>,
    }

    /// An IPv4 frame, behind a tag (protocol, TCI) in the frame where given.
    fn data(inner: Option<(u16, u16)>) -> Vec<u8> {
        let mut f = vec![0xff; 6];
        f.extend_from_slice(&[2, 0, 0, 0, 0x5a, 1]);
        if let Some((proto, tci)) = inner {
            f.extend_from_slice(&proto.to_be_bytes());
            f.extend_from_slice(&tci.to_be_bytes());
        }
        f.extend_from_slice(&[8, 0, 0x45]);
        f.resize(f.len() + 45, 0);
        f
    }

    /// The rule of nftables for the frame leaving through the tunnel whose
    /// sources are `from`: whether it drops it.
    fn nftables(from: &[SplitFrom], f: &Frame) -> bool {
        // `ether type 8021q` and `vlan id`: from the tag in the metadata
        // where there is one, else from the frame.
        let (proto, tci) = match (f.tag, f.data.get(12..16)) {
            (Some(tag), _) => tag,
            (None, Some(b)) => (
                u16::from_be_bytes([b[0], b[1]]),
                u16::from_be_bytes([b[2], b[3]]),
            ),
            (None, None) => return false,
        };
        let vid = tci & 0x0fff;
        proto == TPID
            && from
                .iter()
                .filter(|s| s.ifindex == f.came_in_on)
                .any(|s| s.vlans.iter().any(|&(a, b)| (a..=b).contains(&vid)))
    }

    /// Runs the program `insns` on `f`: what it returned, the instructions
    /// it took and the calls of `bpf_skb_load_bytes` (the only helper it
    /// may call; the frame is not read otherwise).
    fn run(insns: &[Insn], f: &Frame) -> (i32, usize, usize) {
        const CTX: u64 = 1 << 40;
        const STACK: u64 = 3 << 40;
        let mut stack = [0u8; 512];
        let mut r = [0u64; 11];
        r[1] = CTX;
        r[10] = STACK;
        let (mut pc, mut n, mut loads) = (0usize, 0usize, 0usize);
        loop {
            let i = insns[pc];
            pc += 1;
            n += 1;
            let (dst, src) = (usize::from(i.regs & 0x0f), usize::from(i.regs >> 4));
            let v = if i.code & X != 0 {
                r[src]
            } else {
                i64::from(i.imm) as u64
            };
            match (i.code & 0x07, i.code & 0xf0) {
                (ALU, END) => r[dst] = u64::from((r[dst] as u16).swap_bytes()),
                (ALU64, MOV) => r[dst] = v,
                (ALU64, AND) => r[dst] &= v,
                (ALU64, ADD) => r[dst] = r[dst].wrapping_add(v),
                (LDX, _) => {
                    let at = r[src].wrapping_add(i64::from(i.off) as u64);
                    r[dst] = if r[src] == STACK {
                        let k = usize::try_from(at - (STACK - 512)).unwrap();
                        let len = if i.code & 0x18 == Size::H as u8 { 2 } else { 4 };
                        let mut b = [0u8; 8];
                        b[..len].copy_from_slice(&stack[k..k + len]);
                        u64::from_le_bytes(b)
                    } else {
                        assert_eq!(r[src], CTX, "only the skb and the stack read");
                        let (proto, tci) = f.tag.unwrap_or_default();
                        u64::from(match i.off {
                            SKB_INGRESS_IFINDEX => f.came_in_on,
                            SKB_VLAN_PRESENT => u32::from(f.tag.is_some()),
                            SKB_VLAN_PROTO => u32::from(proto.to_be()),
                            SKB_VLAN_TCI => u32::from(tci),
                            off => panic!("__sk_buff field {off} at {}", pc - 1),
                        })
                    };
                }
                (JMP, CALL) => {
                    assert_eq!(i.imm, SKB_LOAD_BYTES, "helper at {}", pc - 1);
                    loads += 1;
                    let (at, len) = (
                        usize::try_from(r[2]).unwrap(),
                        usize::try_from(r[4]).unwrap(),
                    );
                    let to = usize::try_from(r[3] - (STACK - 512)).unwrap();
                    match f.data.get(at..at + len) {
                        Some(bytes) => {
                            stack[to..to + len].copy_from_slice(bytes);
                            r[0] = 0;
                        }
                        None => r[0] = (-14i64) as u64,
                    }
                    r[1..=5].fill(0xdead);
                }
                (JMP, EXIT) => return (r[0] as i32, n, loads),
                (JMP, op) => {
                    let taken = match op {
                        JA => true,
                        JEQ => r[dst] == v,
                        JNE => r[dst] != v,
                        JGT => r[dst] > v,
                        JGE => r[dst] >= v,
                        JLT => r[dst] < v,
                        JLE => r[dst] <= v,
                        _ => panic!("jump {op:#x} at {}", pc - 1),
                    };
                    if taken {
                        pc =
                            usize::try_from(i64::try_from(pc).unwrap() + i64::from(i.off)).unwrap();
                    }
                }
                (class, op) => panic!("{class:#x}/{op:#x} at {}", pc - 1),
            }
        }
    }

    /// The block decides as the rule of nftables did, for frames from every
    /// source and none, with and without a tag in the metadata or in the
    /// frame, of 802.1Q and 802.1ad, in and out of the ranges and at their
    /// ends.
    #[test]
    fn frames_are_dropped_as_nftables_dropped_them() {
        // Two groups: 7 and 11 share one with this tunnel, 9 another; 11
        // shares both (its entries are joined).
        let sources = vec![
            from("vx-a", 7, &[(10, 19), (21, 21), (100, 4000)]),
            from("vx-b", 9, &[(30, 30)]),
            from("vx-c", 11, &[(10, 19), (21, 21), (100, 4000)]),
            from("vx-c", 11, &[(30, 30)]),
        ];
        let insns = hookgen::program(&spec(sources.clone()));
        let vids = [0u16, 9, 10, 19, 20, 21, 22, 30, 99, 4000, 4001, 4095];
        let mut tags = vec![None];
        for vid in vids {
            for proto in [0x8100, 0x88a8] {
                tags.push(Some((proto, vid)));
            }
            tags.push(Some((0x8100, 0xe000 | vid)));
        }
        let mut dropped = 0;
        for came_in_on in [7, 9, 11, 8, 0] {
            for tag in &tags {
                for inner in &tags {
                    let f = Frame {
                        came_in_on,
                        tag: *tag,
                        data: data(*inner),
                    };
                    let want = nftables(&sources, &f);
                    let (ret, _, _) = run(&insns, &f);
                    let got = match ret {
                        TC_ACT_SHOT => true,
                        TC_ACT_UNSPEC => false,
                        other => panic!("{f:?}: returned {other}"),
                    };
                    assert_eq!(got, want, "{f:?}");
                    dropped += usize::from(want);
                }
            }
        }
        assert!(dropped > 100, "{dropped}");
        // Too short for a tag in the frame: no VLAN ID.
        let f = Frame {
            came_in_on: 7,
            tag: None,
            data: [&data(None)[..12], &[0x81, 0, 0]].concat(),
        };
        assert_eq!(run(&insns, &f).0, TC_ACT_UNSPEC);
        // No interface: no block.
        let none = spec(vec![from("vx-a", u32::MAX, &[(10, 19)])]);
        assert_eq!(hookgen::program(&none).len(), 3);
    }

    /// What it costs: a frame from no source leaves after its interface is
    /// compared, one from a source with a tag in its metadata after a few
    /// more, all before any helper; only one without such a tag loads the
    /// start of the frame. Also among many sources and ranges.
    #[test]
    fn frames_from_elsewhere_leave_at_once() {
        // A tunnel of a group of three.
        let insns = hookgen::program(&spec(vec![
            from("vx-a", 7, &[(10, 19), (21, 21)]),
            from("vx-b", 9, &[(10, 19), (21, 21)]),
        ]));
        // 3 instructions of the program (r6, the return value, exit).
        let cost = |came_in_on, tag, inner| {
            let (ret, n, loads) = run(
                &insns,
                &Frame {
                    came_in_on,
                    tag,
                    data: data(inner),
                },
            );
            (ret, n - 3, loads)
        };
        let q = |tci: u16| Some((0x8100, tci));
        assert_eq!(cost(5, q(10), None), (TC_ACT_UNSPEC, 4, 0), "no source");
        assert_eq!(cost(0, q(10), None), (TC_ACT_UNSPEC, 4, 0), "the box");
        assert_eq!(cost(9, q(30), None), (TC_ACT_UNSPEC, 13, 0), "another VLAN");
        assert_eq!(cost(9, q(15), None), (TC_ACT_SHOT, 11, 0), "in a range");
        assert_eq!(cost(7, None, None), (TC_ACT_UNSPEC, 13, 1), "no tag");
        assert_eq!(
            cost(7, None, q(21)),
            (TC_ACT_SHOT, 20, 1),
            "a tag in the frame"
        );

        // Many sources in groups of their own, many ranges.
        let ranges = |k: u16| -> Vec<(u16, u16)> {
            (0..1 + k % 20)
                .map(|j| (100 * j + k, 100 * j + k + j % 3))
                .collect()
        };
        let many: Vec<SplitFrom> = (0..40)
            .map(|k: u16| from(&format!("vx-{k}"), 3 * u32::from(k) + 2, &ranges(k)))
            .collect();
        let insns = hookgen::program(&spec(many.clone()));
        let longest = |came_in_on, tag| {
            let f = Frame {
                came_in_on,
                tag,
                data: data(None),
            };
            let (ret, n, _) = run(&insns, &f);
            assert_eq!(ret == TC_ACT_SHOT, nftables(&many, &f), "{f:?}");
            n - 3
        };
        let mut worst = (0, 0);
        for source in &many {
            for vid in 0..4096 {
                worst.1 = worst.1.max(longest(source.ifindex, q(vid)));
            }
            worst.0 = worst.0.max(longest(source.ifindex + 1, q(5)));
        }
        assert!(worst.0 <= 14, "no source: {}", worst.0);
        assert!(worst.1 <= 28, "a source: {}", worst.1);
    }

    /// The tests that need a real kernel (see the tests of
    /// [`crate::sys::frag`]).
    #[allow(unsafe_code)]
    mod in_kernel {
        use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};

        use super::*;
        use crate::sys::bpf::{restricted, test_run};
        use crate::sys::netlink::Netlink;
        use crate::sys::tc::TcOps as _;
        use crate::sys::{BridgeOptions, LinkUpdate, NetOps as _, VlanFlags};

        /// The program for `spec`, the frame tagged first (`tag`: protocol
        /// and TCI, in its metadata as the bridge leaves it; a test run's
        /// frame has none there).
        fn tagged_first(spec: &HookSpec, tag: Option<(u16, u16)>) -> Vec<Insn> {
            let mut a = Asm::default();
            if let Some((proto, tci)) = tag {
                a.mov(R6, R1);
                a.movi(R2, be16(proto));
                a.movi(R3, i32::from(tci));
                a.call(SKB_VLAN_PUSH);
                a.mov(R1, R6);
            }
            let mut insns = a.finish();
            insns.extend(hookgen::program(spec));
            insns
        }

        /// Frames through the program (`BPF_PROG_TEST_RUN`), as from a
        /// source in VLANs 25 to 35: dropped where the rule of nftables
        /// dropped them, else passed on as they were. A test run's frame came
        /// in on no interface (0): the source here, unlike in the kernel.
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn the_kernel_drops_frames_as_nftables_did() {
            let ranges = [(25, 35)];
            let source = spec(vec![from("none", 0, &ranges)]);
            let other = spec(vec![from("wlt5", 5, &ranges)]);
            let q = |tci: u16| Some((0x8100, tci));
            let ad = |tci: u16| Some((0x88a8, tci));
            let shot = TC_ACT_SHOT as u32;
            let pass = TC_ACT_UNSPEC as u32;
            for (what, spec, tag, inner, want) in [
                ("tagged, in the range", &source, q(30), None, shot),
                ("at its end", &source, q(35), None, shot),
                ("priority bits", &source, q(0xe000 | 25), None, shot),
                ("out of the range", &source, q(36), None, pass),
                ("untagged", &source, None, None, pass),
                ("from another source", &other, q(30), None, pass),
                ("802.1ad", &source, ad(30), None, pass),
                ("a tag in the frame", &source, None, q(30), shot),
                (
                    "a tag in the frame, out of the range",
                    &source,
                    None,
                    q(40),
                    pass,
                ),
                ("an 802.1ad tag in the frame", &source, None, ad(30), pass),
                (
                    "the tag in the metadata counts",
                    &source,
                    q(40),
                    q(30),
                    pass,
                ),
                ("802.1ad before 802.1Q", &source, ad(30), q(30), pass),
            ] {
                let prog =
                    restricted(|| crate::sys::bpf::load(&tagged_first(spec, tag), "test_split"))
                        .unwrap_or_else(|e| panic!("{what}: {e}"));
                let frame = data(inner);
                let (ret, out) = test_run(&prog, &frame).unwrap();
                assert_eq!(ret, want, "{what}");
                if ret == pass {
                    assert_eq!(out, frame, "{what}: as it was");
                }
            }
        }

        const SRC: [u8; 4] = [10, 96, 0, 1];

        /// An untagged IPv4 frame from SRC to everyone (its last byte says
        /// which).
        fn frame(mark: u8) -> Vec<u8> {
            let mut f = vec![0xff; 6];
            f.extend_from_slice(&[2, 0, 0, 0, 0x5a, 2]);
            f.extend_from_slice(&[8, 0, 0x45, 0, 0, 60, 0, 0, 0, 0, 64, 17, 0, 0]);
            f.extend_from_slice(&SRC);
            f.resize(74, 0);
            f[73] = mark;
            f
        }

        /// `frame` with the tag of `vid` in it.
        fn tagged(frame: &[u8], vid: u16) -> Vec<u8> {
            let [high, low] = vid.to_be_bytes();
            [&frame[..12], &[0x81, 0, high, low], &frame[12..]].concat()
        }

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

        fn send(fd: &OwnedFd, frame: &[u8]) {
            // SAFETY: `frame` lives for the call.
            let n = unsafe { libc::send(fd.as_raw_fd(), frame.as_ptr().cast(), frame.len(), 0) };
            assert_eq!(usize::try_from(n).ok(), Some(frame.len()), "send");
        }

        /// The marks of the untagged frames from SRC that arrive within the
        /// timeout (the receive path takes the tag off).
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

        async fn index(net: &Netlink, name: &str) -> u32 {
            net.links()
                .await
                .unwrap()
                .into_iter()
                .find(|l| l.name == name)
                .unwrap()
                .index
        }

        async fn up(net: &Netlink, index: u32) {
            let update = LinkUpdate {
                up: Some(true),
                ..LinkUpdate::default()
            };
            net.update_link(index, &update).await.unwrap();
        }

        /// A veth pair `<a>`/`<b>` (`<a>` with the MAC address ending in
        /// `mac`), both ends up: their indexes.
        async fn pair(net: &Netlink, a: &str, b: &str, mac: u8) -> (u32, u32) {
            net.create_veth(a, b, [2, 0, 0, 0, 2, mac]).await.unwrap();
            let (a, b) = (index(net, a).await, index(net, b).await);
            up(net, a).await;
            up(net, b).await;
            (a, b)
        }

        /// Through a bridge with VLAN filtering, ports A and B (tunnels of a
        /// group, VLANs 25 to 35 kept apart) and T (a trunk), all tagged
        /// members of VLANs 30 and 40, the program on B: a frame from A in
        /// VLAN 30 does not leave B (it still reaches T), one in VLAN 40
        /// does, as do one from T in VLAN 30 and one of the box itself. All
        /// with only the capabilities of the service. (Kernels without VLAN
        /// filtering in the bridge skip it: Raspberry Pi OS 11.)
        #[test]
        #[ignore = "needs CAP_NET_ADMIN, CAP_NET_RAW and CAP_BPF"]
        fn frames_from_another_tunnel_of_the_group_are_dropped() {
            restricted(|| {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                runtime.block_on(async {
                    let net = Netlink::connect().unwrap();
                    // wlsa0 -> wlsa, a port of wlsbr; wlsb, wlst likewise.
                    let (a0, a) = pair(&net, "wlsa0", "wlsa", 1).await;
                    let (b0, b) = pair(&net, "wlsb0", "wlsb", 2).await;
                    let (t0, t) = pair(&net, "wlst0", "wlst", 3).await;
                    let options = BridgeOptions {
                        vlan_filtering: true,
                        stp: false,
                        default_pvid: 0,
                        nf_call: false,
                        vlan_stats: false,
                    };
                    if let Err(e) = net.create_bridge("wlsbr", &options).await {
                        for link in [a0, b0, t0] {
                            net.delete_link(link).await.unwrap();
                        }
                        // The kernels of Raspberry Pi OS 11 have none.
                        assert!(e.to_string().contains("os error 95"), "{e}");
                        eprintln!("no VLAN filtering in this kernel: the bridge test skipped");
                        return;
                    }
                    let bridge = index(&net, "wlsbr").await;
                    let both = [(30, VlanFlags::TAGGED), (40, VlanFlags::TAGGED)];
                    for port in [a, b, t] {
                        let update = LinkUpdate {
                            master: Some(Some(bridge)),
                            ..LinkUpdate::default()
                        };
                        net.update_link(port, &update).await.unwrap();
                        net.add_vlans(port, false, &both).await.unwrap();
                    }
                    // The box itself sends untagged into VLAN 30.
                    net.add_vlans(bridge, true, &[(30, VlanFlags::NATIVE)])
                        .await
                        .unwrap();
                    up(&net, bridge).await;
                    let spec = spec(vec![from("wlsa", a, &[(25, 35)])]);
                    net.add_clsact(b).await.unwrap();
                    net.set_hook(b, &spec).await.unwrap();
                    let (at_a, at_b, at_t) = (socket(a0), socket(b0), socket(t0));

                    // From T in VLAN 30: no source (as soon as the ports
                    // forward).
                    let mut got = Vec::new();
                    for _ in 0..10 {
                        send(&at_t, &tagged(&frame(1), 30));
                        got = marks(&at_b);
                        if !got.is_empty() {
                            break;
                        }
                    }
                    assert!(got.contains(&1), "from T: passed on");
                    // From A in VLAN 30: dropped on B, not on T.
                    send(&at_a, &tagged(&frame(2), 30));
                    assert!(!marks(&at_b).contains(&2), "from A in VLAN 30: dropped");
                    assert!(marks(&at_t).contains(&2), "from A in VLAN 30: on to T");
                    // From A in VLAN 40.
                    send(&at_a, &tagged(&frame(3), 40));
                    assert_eq!(marks(&at_b), [3], "from A in VLAN 40: passed on");
                    // Of the box itself, in VLAN 30.
                    send(&socket(bridge), &frame(4));
                    assert_eq!(marks(&at_b), [4], "of the box: passed on");

                    for link in [a0, b0, t0, bridge] {
                        net.delete_link(link).await.unwrap();
                    }
                });
            });
        }
    }
}
