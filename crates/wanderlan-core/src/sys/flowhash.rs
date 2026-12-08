//! The hash of its flow for every frame that leaves through a tunnel,
//! asked for while its VLAN tag is still beside it (eBPF).
//!
//! A VXLAN interface picks the source port of each tunnel packet from the
//! hash of the frame (`udp_flow_src_port` in `vxlan_xmit_one`, which
//! computes one where the frame has none yet), and the tunnel packet keeps
//! that hash on its way out. Every frame through a tunnel has a tag, and
//! the bridge hands it over beside the frame (`skb->vlan_tci`). A VXLAN
//! interface cannot send a tag that way, so the kernel moves it into the
//! frame just before `vxlan_xmit` (`validate_xmit_vlan`): the protocol of
//! the skb becomes 802.1Q, but its network header stays at the IP header.
//! The flow dissector reads a tag in the frame at the network header: it
//! takes the first four bytes of the IP header for the tag, the total
//! length for the protocol inside it, and stops. The hash it gives is one
//! of the length and the TOS of the packet, not of its flow, and not one of
//! layer 4: the encapsulation clears it (`iptunnel_xmit`), and the next one
//! is that of the tunnel packet, of the port picked from the wrong one.
//!
//! So the packets of one TCP connection left from as many source ports as
//! it had sizes of GSO packets, one per number of segments, and every
//! connection of the box sent its packets of one size from the same port:
//! on a real line (Linux 6.12, 2026-12-08), a single connection left from
//! seven ports in 6 s, its packets of one segment always from one, those of
//! two from another, and so on. Where the port picks the path (the RSS
//! queue of the receiving card, a router's ECMP, a steering by the hash), a
//! connection's packets took several and came in out of order.
//!
//! This block ([`emit`]) of the program on the outgoing frames of every
//! tunnel ([`super::hook`]), which runs before the tag goes in, asks for the
//! hash (`bpf_get_hash_recalc`). The dissector reads the frame right then
//! (the tag beside it, its network header at the IP header) and gives the
//! hash of the flow, which the skb keeps: `udp_flow_src_port` takes it as
//! it is. For TCP, UDP and every flow with ports or an IPv6 flow label it
//! is one of layer 4, and the encapsulation keeps it too; that of a frame
//! without (ICMP, a fragment, ARP) is one of its addresses, from which the
//! port is still picked per flow, and which the encapsulation clears as
//! before. A frame with a hash already keeps that: one of the box itself
//! (its socket's), a part of a split packet (that of its flow,
//! [`super::frag`]), and a frame that came in through another tunnel and
//! kept the hash of layer 4 of its tunnel packet (`__iptunnel_pull_header`
//! clears only others; [`super::rehash`] clears it on the uplinks where RPS
//! on the tunnels asks for it): those of one tunnel through NAT then leave
//! the box's other tunnels from one port, as before. A tunnel through NAT
//! gets its hash from [`super::nat`], which asks for it the same way. Two
//! instructions and one helper per packet: the dissector runs once per
//! packet as it did, only before the tag goes in.

use super::bpf::*;

/// The block that gives the frame the hash of its flow, r6 the skb: on to
/// the instructions after it. Nothing is left in the registers.
pub(super) fn emit(a: &mut Asm) {
    a.mov(R1, R6);
    a.call(GET_HASH_RECALC);
}

#[cfg(test)]
mod tests {
    use crate::sys::bpf::*;
    use crate::sys::hook::HookSpec;
    use crate::sys::hookgen;
    use crate::sys::tc::Direction;

    /// The helpers the program of `spec` calls, in order.
    fn helpers(spec: &HookSpec) -> Vec<i32> {
        hookgen::program(spec)
            .iter()
            .filter(|i| i.code == JMP | CALL)
            .map(|i| i.imm)
            .collect()
    }

    /// A tunnel's program on its outgoing frames asks for the hash after
    /// everything else it does, once: also with the pacer, and through NAT
    /// (where the block of the NAT asks for it).
    #[test]
    fn every_frame_of_a_tunnel_gets_the_hash_of_its_flow_once() {
        let plain = HookSpec {
            flow_hash: true,
            ..HookSpec::new(Direction::Egress)
        };
        assert_eq!(helpers(&plain), vec![GET_HASH_RECALC]);
        let paced = HookSpec {
            pacer: true,
            ..plain.clone()
        };
        let calls = helpers(&paced);
        assert_eq!(calls.last(), Some(&GET_HASH_RECALC), "{calls:?}");
        assert_eq!(
            calls.iter().filter(|c| **c == GET_HASH_RECALC).count(),
            1,
            "{calls:?}"
        );
        let nat = HookSpec {
            nat: Some(51822),
            ..paced.clone()
        };
        let calls = helpers(&nat);
        assert_eq!(
            calls.iter().filter(|c| **c == GET_HASH_RECALC).count(),
            1,
            "{calls:?}"
        );
        assert!(calls.contains(&SET_HASH), "{calls:?}");
        // Not on the frames coming in.
        let incoming = HookSpec {
            pacer: true,
            ..HookSpec::new(Direction::Ingress)
        };
        assert!(!helpers(&incoming).contains(&GET_HASH_RECALC));
    }

    /// The tests that need a real kernel (see the tests of
    /// [`crate::sys::frag`]).
    #[allow(unsafe_code)]
    mod in_kernel {
        use std::collections::{BTreeMap, BTreeSet};
        use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};
        use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};

        use super::*;
        use crate::sys::bpf::restricted_async;
        use crate::sys::netlink::Netlink;
        use crate::sys::tc::TcOps as _;
        use crate::sys::{BridgeOptions, LinkUpdate, NetOps as _, VlanFlags, VxlanParams};

        /// The tunnel port (where the tunnel packets go).
        const DPORT: u16 = 47895;
        const VNI: u32 = 4245;
        /// The VLAN of the frames: untagged on the port they come in on,
        /// tagged on the tunnel.
        const VID: u16 = 14;
        const LOCAL: Ipv4Addr = Ipv4Addr::new(10, 95, 0, 1);
        const REMOTE: Ipv4Addr = Ipv4Addr::new(10, 95, 0, 2);
        /// The inner frames: UDP from SRC and the port of their flow to
        /// DST, port 9.
        const SRC: [u8; 4] = [10, 94, 0, 1];
        const DST: [u8; 4] = [10, 94, 0, 2];
        /// The flows (their source ports), and the sizes of the frames of
        /// each (bytes of UDP payload).
        const FLOWS: [u16; 8] = [6000, 6001, 6002, 6003, 6004, 6005, 6006, 6007];
        const SIZES: [usize; 6] = [10, 100, 300, 600, 1000, 1400];

        /// The source port of the tunnel packet of each frame, by flow and
        /// size.
        type Ports = BTreeMap<(u16, usize), u16>;

        /// A packet socket on the interface `index`.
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

        /// An untagged frame of the flow from port `flow` with `size` bytes
        /// of payload, to a MAC address the bridge does not know (it floods
        /// the frame, into the tunnel too).
        fn udp(flow: u16, size: usize) -> Vec<u8> {
            let len = |n: usize| u16::try_from(n).unwrap().to_be_bytes();
            let mut f = vec![2, 0, 0, 0, 0x0f, 0x11, 2, 0, 0, 0, 0x0f, 0x10, 8, 0];
            f.extend_from_slice(&[0x45, 0]);
            f.extend_from_slice(&len(20 + 8 + size));
            f.extend_from_slice(&[0, 0, 0x40, 0, 64, 17, 0, 0]);
            f.extend_from_slice(&SRC);
            f.extend_from_slice(&DST);
            f.extend_from_slice(&flow.to_be_bytes());
            f.extend_from_slice(&9u16.to_be_bytes());
            f.extend_from_slice(&len(8 + size));
            f.extend_from_slice(&[0, 0]);
            f.extend((0..size).map(|i| (i % 251) as u8));
            f
        }

        /// The tunnel packets of the frames from SRC in VLAN VID that
        /// arrive within the timeout: the flow and size of the frame inside
        /// each, and its source port.
        fn received(fd: &OwnedFd) -> Vec<(u16, usize, u16)> {
            let mut out = Vec::new();
            loop {
                let mut buf = vec![0u8; 4096];
                // SAFETY: `buf` lives for the call, with its length.
                let n =
                    unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
                let Ok(n) = usize::try_from(n) else { break };
                let be = |at: usize| u16::from_be_bytes([buf[at], buf[at + 1]]);
                // Outer Ethernet, IPv4 (no options) and UDP, VXLAN; the
                // inner Ethernet header with its tag, IPv4 and UDP.
                if n >= 96
                    && be(12) == 0x0800
                    && buf[14] == 0x45
                    && buf[23] == 17
                    && buf[30..34] == REMOTE.octets()
                    && be(36) == DPORT
                    && be(62) == 0x8100
                    && be(64) & 0x0fff == VID
                    && be(66) == 0x0800
                    && buf[80..84] == SRC
                {
                    out.push((be(88), usize::from(be(92)) - 8, be(34)));
                }
            }
            out
        }

        /// Sends a frame of every flow in every size into the bridge
        /// through `tx`, flow by flow: the source ports of their tunnel
        /// packets, captured through `rx`.
        fn ports(tx: &OwnedFd, rx: &OwnedFd) -> Ports {
            let mut out = Ports::new();
            for flow in FLOWS {
                for size in SIZES {
                    send(tx, &udp(flow, size));
                }
                for (flow, size, port) in received(rx) {
                    assert!(out.insert((flow, size), port).is_none(), "{flow}/{size}");
                }
            }
            assert_eq!(
                out.len(),
                FLOWS.len() * SIZES.len(),
                "every frame through the tunnel: {out:?}"
            );
            out
        }

        /// The source ports of each flow (over its sizes).
        fn by_flow(ports: &Ports) -> BTreeMap<u16, BTreeSet<u16>> {
            let mut out: BTreeMap<u16, BTreeSet<u16>> = BTreeMap::new();
            for ((flow, _), port) in ports {
                out.entry(*flow).or_default().insert(*port);
            }
            out
        }

        /// The source ports of each size (over the flows).
        fn by_size(ports: &Ports) -> BTreeMap<usize, BTreeSet<u16>> {
            let mut out: BTreeMap<usize, BTreeSet<u16>> = BTreeMap::new();
            for ((_, size), port) in ports {
                out.entry(*size).or_default().insert(*port);
            }
            out
        }

        /// In words: the ports of the first flow by size, those of the
        /// flows in the second size, and how many ports each flow and each
        /// size had.
        fn describe(ports: &Ports) -> String {
            let first: Vec<String> = SIZES
                .iter()
                .map(|s| format!("{s} B {}", ports[&(FLOWS[0], *s)]))
                .collect();
            let one: Vec<u16> = FLOWS.iter().map(|f| ports[&(*f, SIZES[1])]).collect();
            let flows: Vec<usize> = by_flow(ports).values().map(BTreeSet::len).collect();
            let sizes: Vec<usize> = by_size(ports).values().map(BTreeSet::len).collect();
            format!(
                "flow {} by size [{}]; the {} flows at {} B {one:?}; ports per flow {flows:?}, per size {sizes:?}",
                FLOWS[0],
                first.join(", "),
                FLOWS.len(),
                SIZES[1]
            )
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

        /// Frames that come into a bridge untagged on a port of VLAN 14
        /// and go on into a tunnel that carries it tagged (any source
        /// port, one per flow), as on a site: with the program on the way
        /// out of the tunnel every frame of a flow leaves from one source
        /// port, whatever its size, and the flows from ports of their own.
        /// Without it the kernel picks the port by the length of the frame
        /// (the dissector reads the IP header as the tag, see the module;
        /// Linux 7.3 still does): the test shows what the running kernel
        /// does there, and fails only where the program does not help. The
        /// frames come in from a packet socket through a veth pair, without
        /// a hash, as from a card that gives none. All with only the
        /// capabilities of the service. (Kernels without VLAN filtering in
        /// the bridge skip it: Raspberry Pi OS 11.)
        #[test]
        #[ignore = "needs CAP_NET_ADMIN, CAP_NET_RAW and CAP_BPF"]
        fn the_frames_of_a_flow_leave_from_one_source_port() {
            let release = std::fs::read_to_string("/proc/sys/kernel/osrelease")
                .unwrap_or_default()
                .trim()
                .to_string();
            restricted_async(|| async move {
                let net = Netlink::connect().unwrap();
                // The underlay: wlha (LOCAL/24) -> wlhb, the remote a
                // neighbour behind wlha.
                net.create_veth("wlha", "wlhb", [2, 0, 0, 0, 0x0f, 1])
                    .await
                    .unwrap();
                let (a, b) = (index(&net, "wlha").await, index(&net, "wlhb").await);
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
                    .link_layer_address(&[2, 0, 0, 0, 0x0f, 2])
                    .execute()
                    .await
                    .unwrap();
                let params = VxlanParams {
                    vni: VNI,
                    port: DPORT,
                    source_port: None,
                    local: None,
                };
                net.create_vxlan("wlhvx", &params, false, 1450)
                    .await
                    .unwrap();
                let vx = index(&net, "wlhvx").await;
                net.set_tunnel_remote(
                    vx,
                    "wlhvx",
                    DPORT,
                    Some(SocketAddrV4::new(REMOTE, DPORT).into()),
                )
                .await
                .unwrap();
                // wlhp0 -> wlhp, a port of wlhbr with the tunnel.
                net.create_veth("wlhp0", "wlhp", [2, 0, 0, 0, 0x0f, 3])
                    .await
                    .unwrap();
                let (p0, p) = (index(&net, "wlhp0").await, index(&net, "wlhp").await);
                let options = BridgeOptions {
                    vlan_filtering: true,
                    stp: false,
                    default_pvid: 0,
                    nf_call: false,
                    vlan_stats: false,
                };
                if let Err(e) = net.create_bridge("wlhbr", &options).await {
                    for link in [vx, a, p0] {
                        net.delete_link(link).await.unwrap();
                    }
                    // The kernels of Raspberry Pi OS 11 have none.
                    assert!(e.to_string().contains("os error 95"), "{e}");
                    eprintln!("no VLAN filtering in this kernel: the test skipped");
                    return;
                }
                let bridge = index(&net, "wlhbr").await;
                for (port, flags) in [(p, VlanFlags::NATIVE), (vx, VlanFlags::TAGGED)] {
                    let update = LinkUpdate {
                        master: Some(Some(bridge)),
                        ..LinkUpdate::default()
                    };
                    net.update_link(port, &update).await.unwrap();
                    net.add_vlans(port, false, &[(VID, flags)]).await.unwrap();
                }
                for link in [p0, p, vx, bridge] {
                    up(&net, link).await;
                }
                let (tx, rx) = (socket(p0), socket(b));
                // (The bridge forwards as soon as its ports do.)
                let mut through = false;
                for _ in 0..20 {
                    send(&tx, &udp(5999, 10));
                    if !received(&rx).is_empty() {
                        through = true;
                        break;
                    }
                }
                assert!(through, "through the bridge into the tunnel");

                // Without the program: where the kernel misreads the frame,
                // a flow leaves from a port per size, and all flows of one
                // size from the same one.
                let without = ports(&tx, &rx);
                let by_length = by_flow(&without).values().all(|p| p.len() > 1)
                    && by_size(&without).values().all(|p| p.len() == 1);
                eprintln!(
                    "kernel {release}, without the program: {}",
                    describe(&without)
                );
                eprintln!(
                    "kernel {release}: {}",
                    if by_length {
                        "picks the source port by the length of the frame, not by its flow"
                    } else {
                        "keeps the flows apart without the program (no misread tag)"
                    }
                );

                // With it: one port per flow, the flows on ports of their own.
                net.add_clsact(vx).await.unwrap();
                let spec = HookSpec {
                    flow_hash: true,
                    ..HookSpec::new(Direction::Egress)
                };
                net.set_hook(vx, &spec).await.unwrap();
                let with = ports(&tx, &rx);
                eprintln!("kernel {release}, with the program: {}", describe(&with));
                for (flow, p) in by_flow(&with) {
                    assert_eq!(p.len(), 1, "flow {flow}: {}", describe(&with));
                }
                let all: BTreeSet<u16> = with.values().copied().collect();
                assert!(all.len() > FLOWS.len() / 2, "{}", describe(&with));

                for link in [bridge, vx, a, p0] {
                    net.delete_link(link).await.unwrap();
                }
            });
        }
    }
}
