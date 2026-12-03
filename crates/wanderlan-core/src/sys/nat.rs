//! The source port of the tunnels through NAT, in eBPF.
//!
//! Through NAT both ends of a tunnel send from the tunnel port P: a NAT
//! keeps one mapping per source port, and the answers must reach the port
//! the tunnel listens on. A VXLAN interface picks the source port of every
//! packet from its range by the hash of the frame (`udp_flow_src_port` in
//! `vxlan_xmit_one`): `h = skb_get_hash(skb)` (where that is 0, a hash of
//! the MAC addresses), then `h ^= h << 16`, then
//!
//! * up to Linux 7.0: `((u64) h * (max - min) >> 32) + min`;
//! * since Linux 7.1 (an off-by-one fixed in March 2026):
//!   `((u64) h * (max - min + 1) >> 32) + min`.
//!
//! A range of one port means "any" (`min >= max`: the range of the
//! system), so the interface has the range P, P+1. Up to 7.0 every packet
//! leaves from P; since 7.1 those whose `h` has bit 31 set leave from P+1.
//!
//! This block ([`emit`]) of the program on the outgoing frames of such a
//! tunnel ([`super::hook`]), which runs before `vxlan_xmit`, gives every
//! frame a hash whose bit 31 is its bit 15: then bit 31 of `h ^ (h << 16)`
//! is 0, and both formulas give P. It reads the hash of the frame
//! (`bpf_get_hash_recalc`: computed where the frame has none yet), puts bit
//! 15 into bit 31, makes 0 into 1 (for 0 the kernel would hash the MAC
//! addresses instead) and sets it (`bpf_set_hash`: a software hash of layer
//! 4, which `skb_get_hash` returns as it is, and the tunnel packet keeps).
//! A hash that has that form already (half of them) is left as it is: the
//! frame has it once `bpf_get_hash_recalc` returned it, and the tunnel
//! takes it as it is (only its flags of a hash of layer 4 and of software
//! stay what they were; nothing between the program and the tunnel looks
//! at them). Flows keep hashes of their own (all bits but bit 31), for the
//! queues of the uplink.
//!
//! Every frame gets it: those the bridge forwards, those the box sends
//! itself (the keepalives, through AF_PACKET: no gate on the interface a
//! frame came in on, unlike [`super::mss`]), every part of a packet split
//! by [`super::frag`] (its copies run through the program again), a GSO
//! packet (one hash and one port for the packet; its segments are cut from
//! it after the encapsulation and keep its UDP header). It replaces the
//! rule of older versions (table `ip wanderlan`, output hook, per tunnel
//! through NAT: `udp sport P+1 @th,64,8 0x08 @th,96,24 <VNI> udp sport set
//! P`): no packet leaves from P+1 any more, on no kernel. The port itself
//! is not in the code: the block is the same for every tunnel. 8
//! instructions and one helper per frame whose hash has the form already,
//! else 15 to 17 and two helpers; none of them reads or writes the packet.

use super::bpf::*;

/// The block that gives every frame a hash from which the tunnel picks the
/// lower port of its range, r6 the skb: on to the instructions after it.
/// Nothing is left in the registers.
pub(super) fn emit(a: &mut Asm) {
    let fix = a.label();
    let set = a.label();
    let done = a.label();
    a.mov(R1, R6);
    a.call(GET_HASH_RECALC);
    // A hash whose bit 31 is its bit 15 already, and not 0, stays as it is
    // (setting it would not change it).
    a.mov(R2, R0);
    a.alui(RSH, R2, 16);
    a.alu(XOR, R2, R0);
    a.alui(AND, R2, 0x8000);
    a.jmpi(JNE, R2, 0, fix);
    a.jmpi(JNE, R0, 0, done);
    // r2: bit 15 of the hash as bit 31, then the other 31 bits. (Masks of
    // 31 bits: as immediates they are positive, nothing is sign-extended.)
    a.bind(fix);
    a.mov(R2, R0);
    a.alui(AND, R2, 0x8000);
    a.alui(LSH, R2, 16);
    a.alui(AND, R0, 0x7fff_ffff);
    a.alu(OR, R2, R0);
    a.jmpi(JNE, R2, 0, set);
    a.movi(R2, 1);
    a.bind(set);
    a.mov(R1, R6);
    a.call(SET_HASH);
    a.bind(done);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::hook::HookSpec;
    use crate::sys::hookgen;
    use crate::sys::tc::Direction;

    const PORT: u16 = 51822;

    /// The port `udp_flow_src_port` picks from P, P+1 for `hash`: up to
    /// Linux 7.0 (`fixed` false) and since 7.1.
    fn picked(hash: u32, fixed: bool) -> u16 {
        let h = hash ^ (hash << 16);
        let range = 1 + u64::from(fixed);
        PORT + u16::try_from((u64::from(h) * range) >> 32).unwrap()
    }

    /// Runs the program `insns` for a frame whose hash is `hash`: the hash
    /// it sets (none: `None`) and the instructions it took.
    fn run(insns: &[Insn], hash: u32) -> (Option<u32>, usize) {
        let mut r = [0u64; 11];
        let mut set = None;
        let (mut pc, mut n) = (0usize, 0usize);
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
                (ALU64, MOV) => r[dst] = v,
                (ALU64, AND) => r[dst] &= v,
                (ALU64, OR) => r[dst] |= v,
                (ALU64, XOR) => r[dst] ^= v,
                (ALU64, LSH) => r[dst] <<= v,
                (ALU64, RSH) => r[dst] >>= v,
                (JMP, CALL) => {
                    match i.imm {
                        GET_HASH_RECALC => r[0] = u64::from(hash),
                        SET_HASH => {
                            set = Some(u32::try_from(r[2]).expect("a hash of 32 bits"));
                            r[0] = 0;
                        }
                        other => panic!("helper {other} at {}", pc - 1),
                    }
                    r[1..=5].fill(0xdead);
                }
                (JMP, EXIT) => return (set, n),
                (JMP, JNE) => {
                    if r[dst] != v {
                        pc =
                            usize::try_from(i64::try_from(pc).unwrap() + i64::from(i.off)).unwrap();
                    }
                }
                (class, op) => panic!("{class:#x}/{op:#x} at {}", pc - 1),
            }
        }
    }

    /// Every hash becomes one from which both formulas pick P; it differs
    /// from the frame's own in bit 31 at most (0 becomes 1). One that has
    /// that form already is not set again: 8 instructions, else 15 to 17.
    #[test]
    fn every_frame_leaves_from_the_lower_port() {
        let insns = hookgen::program(&HookSpec {
            nat: Some(PORT),
            ..HookSpec::new(Direction::Egress)
        });
        let mut hashes: Vec<u32> = vec![0, 1, 0x8000, 0x8000_0000, 0xffff_ffff, 0x7fff_7fff];
        let mut x: u32 = 0x9e37_79b9;
        for _ in 0..10_000 {
            // xorshift: hashes of every kind.
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            hashes.push(x);
        }
        let mut upper = 0;
        for hash in hashes {
            upper += usize::from(picked(hash, true) == PORT + 1);
            let (set, n) = run(&insns, hash);
            let has = set.unwrap_or(hash);
            assert_eq!(picked(has, false), PORT, "{hash:#x}: up to 7.0");
            assert_eq!(picked(has, true), PORT, "{hash:#x}: since 7.1");
            // The block, and 3 of the program (r6, the return value, exit).
            let formed = hash != 0 && (hash >> 31) == (hash >> 15) & 1;
            if formed {
                assert_eq!((set, n - 3), (None, 8), "{hash:#x}");
            } else if hash & 0x7fff_ffff == 0 {
                assert_eq!(set, Some(1), "{hash:#x}");
                assert!((16..=17).contains(&(n - 3)), "{hash:#x}: {n}");
            } else {
                assert_eq!(set, Some(hash ^ 0x8000_0000), "{hash:#x}");
                assert_eq!(n - 3, 15, "{hash:#x}");
            }
        }
        // Without it about half of them would leave from P+1 since 7.1.
        assert!(upper > 4000, "{upper}");
    }

    /// The tests that need a real kernel (see the tests of
    /// [`crate::sys::frag`]).
    #[allow(unsafe_code)]
    mod in_kernel {
        use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};
        use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};

        use super::*;
        use crate::sys::bpf::restricted;
        use crate::sys::netlink::Netlink;
        use crate::sys::tc::TcOps as _;
        use crate::sys::{LinkUpdate, NetOps as _, VxlanParams};

        /// The tunnel port (where the packets go), the source port P.
        const DPORT: u16 = 47891;
        const SPORT: u16 = 47900;
        const LOCAL: Ipv4Addr = Ipv4Addr::new(10, 98, 0, 1);
        const REMOTE: Ipv4Addr = Ipv4Addr::new(10, 98, 0, 2);
        /// The inner frames: from this address (and a port per flow).
        const INNER: [u8; 4] = [10, 97, 0, 1];
        const PACKET_VNET_HDR: libc::c_int = 15;

        fn socket(index: u32, vnet: bool) -> OwnedFd {
            // SAFETY: plain socket calls; results checked.
            unsafe {
                let fd = libc::socket(
                    libc::AF_PACKET,
                    libc::SOCK_RAW,
                    i32::from((libc::ETH_P_ALL as u16).to_be()),
                );
                assert!(fd >= 0, "socket");
                if vnet {
                    let on: libc::c_int = 1;
                    let rc = libc::setsockopt(
                        fd,
                        libc::SOL_PACKET,
                        PACKET_VNET_HDR,
                        (&raw const on).cast(),
                        4,
                    );
                    assert_eq!(rc, 0, "PACKET_VNET_HDR");
                }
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

        /// The tunnel packets of the inner frames from `inner` that arrive
        /// within the timeout: their source ports, and the length of
        /// each.
        fn received(fd: &OwnedFd, inner: [u8; 4]) -> Vec<(u16, usize)> {
            let mut out = Vec::new();
            loop {
                let mut buf = vec![0u8; 65536];
                // SAFETY: `buf` lives for the call, with its length.
                let n =
                    unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
                let Ok(n) = usize::try_from(n) else { break };
                // Outer Ethernet, IPv4 (no options) and UDP, VXLAN, the inner
                // Ethernet header, its IPv4 header.
                if n >= 84
                    && buf[12..14] == [8, 0]
                    && buf[14] == 0x45
                    && buf[23] == 17
                    && buf[30..34] == REMOTE.octets()
                    && buf[36..38] == DPORT.to_be_bytes()
                    && buf[62..64] == [8, 0]
                    && buf[76..80] == inner
                {
                    out.push((u16::from_be_bytes([buf[34], buf[35]]), n));
                }
            }
            out
        }

        /// An inner IPv4 frame from `src` and port `port` (UDP, or TCP
        /// with `payload` bytes behind its header).
        fn inner(src: [u8; 4], port: u16, tcp: Option<usize>) -> Vec<u8> {
            let mut l4 = Vec::new();
            l4.extend_from_slice(&port.to_be_bytes());
            l4.extend_from_slice(&9u16.to_be_bytes());
            match tcp {
                None => {
                    l4.extend_from_slice(&16u16.to_be_bytes());
                    l4.extend_from_slice(&[0; 2 + 8]);
                }
                Some(payload) => {
                    l4.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x10, 0xff, 0xff]);
                    l4.extend_from_slice(&[0; 4]);
                    l4.extend((0..payload).map(|i| (i % 253) as u8));
                }
            }
            let proto = if tcp.is_some() { 6 } else { 17 };
            let mut f = vec![2, 0, 0, 0, 9, 1, 2, 0, 0, 0, 9, 2, 8, 0];
            f.extend_from_slice(&[0x45, 0]);
            f.extend_from_slice(&u16::try_from(20 + l4.len()).unwrap().to_be_bytes());
            f.extend_from_slice(&[0, 0, 0x40, 0, 64, proto, 0, 0]);
            f.extend_from_slice(&src);
            f.extend_from_slice(&[10, 97, 0, 2]);
            f.extend(l4);
            f
        }

        /// The kernel version: (major, minor).
        fn version() -> (u32, u32) {
            // SAFETY: `uts` is plain old data, filled by the call.
            let release = unsafe {
                let mut uts: libc::utsname = std::mem::zeroed();
                assert_eq!(libc::uname(&raw mut uts), 0);
                std::ffi::CStr::from_ptr(uts.release.as_ptr())
                    .to_string_lossy()
                    .into_owned()
            };
            let mut parts = release.split(|c: char| !c.is_ascii_digit());
            let mut next = || parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
            (next(), next())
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

        /// A VXLAN interface with the range P, P+1 over a veth pair: 64
        /// flows, and a GSO packet, leave from P with the program; without
        /// it, since Linux 7.1, some flows leave from P+1. All with only
        /// the capabilities of the service.
        #[test]
        #[ignore = "needs CAP_NET_ADMIN, CAP_NET_RAW and CAP_BPF"]
        fn tunnel_packets_leave_from_the_port() {
            restricted(|| {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                runtime.block_on(async {
                    let net = Netlink::connect().unwrap();
                    // wlna (10.98.0.1/24) -> wlnb; the remote a neighbour
                    // behind wlna.
                    net.create_veth("wlna", "wlnb", [2, 0, 0, 0, 9, 3])
                        .await
                        .unwrap();
                    let (a, b) = (index(&net, "wlna").await, index(&net, "wlnb").await);
                    up(&net, a).await;
                    up(&net, b).await;
                    net.handle()
                        .address()
                        .add(a, IpAddr::V4(LOCAL), 24)
                        .execute()
                        .await
                        .unwrap();
                    net.handle()
                        .neighbours()
                        .add(a, IpAddr::V4(REMOTE))
                        .link_layer_address(&[2, 0, 0, 0, 9, 4])
                        .execute()
                        .await
                        .unwrap();
                    let params = VxlanParams {
                        vni: 4242,
                        port: DPORT,
                        source_port: Some(SPORT),
                        local6: None,
                    };
                    net.create_vxlan("wlnvx", &params, false, 1450)
                        .await
                        .unwrap();
                    let vx = index(&net, "wlnvx").await;
                    up(&net, vx).await;
                    net.set_tunnel_remote(
                        vx,
                        "wlnvx",
                        DPORT,
                        Some(SocketAddrV4::new(REMOTE, DPORT).into()),
                    )
                    .await
                    .unwrap();
                    let (tx, rx) = (socket(vx, false), socket(b, false));
                    let flows = |rx: &OwnedFd| -> Vec<u16> {
                        for k in 0..64 {
                            send(&tx, &inner(INNER, 1000 + k, None));
                        }
                        received(rx, INNER)
                            .into_iter()
                            .map(|(port, _)| port)
                            .collect()
                    };

                    // Without the program: P, and since 7.1 also P+1.
                    let ports = flows(&rx);
                    assert_eq!(ports.len(), 64, "every flow through the tunnel");
                    assert!(
                        ports.iter().all(|p| [SPORT, SPORT + 1].contains(p)),
                        "{ports:?}"
                    );
                    let upper = ports.iter().filter(|p| **p == SPORT + 1).count();
                    eprintln!(
                        "kernel {:?}: without the program {upper} of 64 flows from P+1",
                        version()
                    );
                    if version() >= (7, 1) {
                        assert!(upper > 0, "since 7.1 the range has two ports");
                    }

                    // With it: P only.
                    net.add_clsact(vx).await.unwrap();
                    let spec = HookSpec {
                        nat: Some(SPORT),
                        ..HookSpec::new(Direction::Egress)
                    };
                    net.set_hook(vx, &spec).await.unwrap();
                    let ports = flows(&rx);
                    assert_eq!(ports.len(), 64, "every flow through the tunnel");
                    assert!(ports.iter().all(|p| *p == SPORT), "{ports:?}");

                    // A GSO packet (TCP, 3000 bytes in segments of 1000):
                    // one port for all of it.
                    let gso = socket(vx, true);
                    let src = [10, 97, 0, 3];
                    let frame = inner(src, 2000, Some(3000));
                    let mut hdr = vec![1u8, 1];
                    for v in [54u16, 1000, 34, 16] {
                        hdr.extend_from_slice(&v.to_ne_bytes());
                    }
                    send(&gso, &[hdr, frame].concat());
                    let got = received(&rx, src);
                    assert!(!got.is_empty(), "the GSO packet through the tunnel");
                    assert_eq!(
                        got.iter().map(|(_, n)| n - 50).sum::<usize>(),
                        14 + 20 + 20 + 3000 + (got.len() - 1) * 54,
                        "all of it: {got:?}"
                    );
                    assert!(got.iter().all(|(p, _)| *p == SPORT), "{got:?}");

                    for link in [vx, a] {
                        net.delete_link(link).await.unwrap();
                    }
                });
            });
        }

        /// The parts of a packet split by the program of a tunnel (any
        /// source port, one per flow: [`crate::sys::frag`]) leave from the
        /// port of their flow, that of its packets that fit: they have its
        /// hash, not one of their own headers (fragments: the addresses
        /// alone).
        #[test]
        #[ignore = "needs CAP_NET_ADMIN, CAP_NET_RAW and CAP_BPF"]
        fn the_parts_of_a_packet_leave_from_the_port_of_its_flow() {
            /// An inner UDP frame of the flow from INNER and `port`, with
            /// `payload` bytes.
            fn udp(port: u16, payload: usize) -> Vec<u8> {
                let mut f = inner(INNER, port, None);
                f.truncate(14 + 20 + 8);
                f.extend((0..payload).map(|i| (i % 251) as u8));
                let len = |n: usize| u16::try_from(n).unwrap().to_be_bytes();
                f[16..18].copy_from_slice(&len(20 + 8 + payload));
                f[38..40].copy_from_slice(&len(8 + payload));
                f
            }
            restricted(|| {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                runtime.block_on(async {
                    let net = Netlink::connect().unwrap();
                    net.create_veth("wlfa", "wlfb", [2, 0, 0, 0, 9, 5])
                        .await
                        .unwrap();
                    let (a, b) = (index(&net, "wlfa").await, index(&net, "wlfb").await);
                    up(&net, a).await;
                    up(&net, b).await;
                    net.handle()
                        .address()
                        .add(a, IpAddr::V4(LOCAL), 24)
                        .execute()
                        .await
                        .unwrap();
                    net.handle()
                        .neighbours()
                        .add(a, IpAddr::V4(REMOTE))
                        .link_layer_address(&[2, 0, 0, 0, 9, 6])
                        .execute()
                        .await
                        .unwrap();
                    let params = VxlanParams {
                        vni: 4243,
                        port: DPORT,
                        source_port: None,
                        local6: None,
                    };
                    net.create_vxlan("wlfvx", &params, false, 1450)
                        .await
                        .unwrap();
                    let vx = index(&net, "wlfvx").await;
                    up(&net, vx).await;
                    net.set_tunnel_remote(
                        vx,
                        "wlfvx",
                        DPORT,
                        Some(SocketAddrV4::new(REMOTE, DPORT).into()),
                    )
                    .await
                    .unwrap();
                    net.add_clsact(vx).await.unwrap();
                    let spec = HookSpec {
                        frag: Some(1000),
                        ..HookSpec::new(Direction::Egress)
                    };
                    net.set_hook(vx, &spec).await.unwrap();
                    let (tx, rx) = (socket(vx, false), socket(b, false));
                    let mut ports = std::collections::BTreeSet::new();
                    for flow in 0..8 {
                        // A datagram that fits, then one in two parts.
                        send(&tx, &udp(3000 + flow, 100));
                        send(&tx, &udp(3000 + flow, 1300));
                        let got = received(&rx, INNER);
                        assert_eq!(got.len(), 3, "flow {flow}: {got:?}");
                        assert!(got.iter().all(|(p, _)| *p == got[0].0), "{got:?}");
                        ports.insert(got[0].0);
                    }
                    // (The flows themselves leave from ports of their own.)
                    assert!(ports.len() > 1, "{ports:?}");

                    for link in [vx, a] {
                        net.delete_link(link).await.unwrap();
                    }
                });
            });
        }
    }
}
