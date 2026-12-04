//! The flow hash of the tunnel packets cleared as they come in, so that
//! RPS on the tunnel interfaces spreads their frames by the flows inside
//! (`rps_tunnel`).
//!
//! A tunnel through NAT sends all its packets from one source port: at the
//! receiver they have one outer flow, one receive queue and one core,
//! which neither more queues nor RPS on the transport change. Once a
//! packet is unpacked, RPS on the tunnel interface (its one receive queue)
//! could hand its frame to the core of its own flow: the VXLAN driver
//! passes it through its GRO cells to `netif_receive_skb_list_internal`,
//! which calls `get_rps_cpu` for the tunnel interface. But that takes the
//! hash the skb already has: `__iptunnel_pull_header` (from `vxlan_rcv`)
//! clears only a hash that is not one of layer 4
//! (`skb_clear_hash_if_not_l4`), and the hash of the outer packet is one
//! (the NIC's RSS hash of UDP, or that the flow dissector computed for RPS
//! on the transport): every frame of the tunnel would keep the hash of its
//! one outer flow. This block ([`emit`]) of the program on the incoming
//! frames of every uplink clears it (`bpf_set_hash_invalid`) for UDP to a
//! tunnel port: the first `skb_get_hash` after that, that of `get_rps_cpu`
//! on the tunnel interface, hashes the inner frame (the flow dissector
//! walks its Ethernet header, a VLAN tag, IP and the ports).
//!
//! It does not change where the transport hands the packet: RPS of the
//! transport interface picks the core in `netif_receive_skb_internal` /
//! `netif_receive_skb_list_internal` (`get_rps_cpu`, `enqueue_to_backlog`),
//! before `__netif_receive_skb_core` runs tc ingress on that core; the
//! NIC's RSS picked the queue before that. Between tc ingress and the
//! tunnel interface nothing reads the hash (IP, UDP and the VXLAN socket do
//! not; GRO takes `skb_get_hash_raw`, which computes nothing), and
//! `__iptunnel_pull_header` puts the queue of the frame to 0, the one
//! queue of the tunnel interface. Nor does the rest of the uplink's
//! program need it: learning where the clients behind NAT are reads the
//! frame only, and the hash from which a tunnel through NAT picks its
//! source port is set on the tunnel's egress ([`super::nat`]), on other
//! skbs.
//!
//! Without RPS on the tunnel interface the cleared hash costs one more run
//! of the flow dissector where something asks for a hash later (a qdisc
//! such as fq on the way out of a trunk port). A direct tunnel (a source
//! port per flow) is spread as before: by the inner flow now instead of the
//! outer one, the same split.
//!
//! What it looks at, IPv4, and IPv6 where the box has tunnels over it
//! ([`TunnelPackets::v6`]): the protocol of the frame, the protocol of the
//! IP header and the destination port of UDP (behind IP options too, with
//! the helper: options are rare in tunnel packets); over IPv6 the next
//! header, UDP right after the header (a tunnel packet behind an extension
//! header keeps its hash: no tunnel of wanderlan sends one, and a fragment
//! has no port). Neither the version, the checksum nor a fragment are
//! checked: a frame it takes for a tunnel packet by mistake only loses its
//! hash, which is computed again where it is needed. A frame that is no
//! IPv4 leaves after two instructions (where it looks at IPv6, one that is
//! no IPv6 either after three); the direct variant (see
//! [`super::hookgen`]) reads the 24 bytes it needs in the frame (44 over
//! IPv6), the other one loads them onto the stack. The code for IPv6 lies
//! after a jump of the way of IPv4: an IPv4 frame costs the same with it
//! as without. On an uplink of IP without Ethernet
//! ([`TunnelPackets::l3`]) the packet starts at offset 0.

use super::bpf::*;
use super::hook::TunnelPackets;

/// What it reads: the IPv4 header without options and the ports of UDP.
const LEN: i32 = 24;
/// The same over IPv6: its header and the ports.
const LEN6: i32 = 44;
/// Where it loads the header (as the block that learns does: no 8-byte
/// store of the programs of an uplink is there).
const S_HDR: i16 = -480;
/// The destination port behind IP options.
const S_PORT: i16 = -456;
// Where the fields are in the header.
const PROTOCOL: i16 = 9;
const DPORT: i16 = 22;
// Those of IPv6.
const NEXT_HEADER: i16 = 6;
const DPORT6: i16 = 42;

/// Clears the hash of a tunnel packet for this host, else on to `next`
/// (one for another host, to a macvlan of the uplink, keeps it: another
/// decapsulator unpacks it). Only after the port matched: no other frame
/// pays for it.
fn clear(a: &mut Asm, next: Label) {
    a.ldx(Size::W, R2, R6, SKB_PKT_TYPE);
    a.jmpi(JEQ, R2, PACKET_OTHERHOST, next);
    a.mov(R1, R6);
    a.call(SET_HASH_INVALID);
}

/// The block that clears the hash of the tunnel packets `rehash` names,
/// r6 the skb: on to `next` with the frame as it was. Nothing is left in
/// the registers.
pub(super) fn emit(a: &mut Asm, access: Access, rehash: &TunnelPackets, next: Label) {
    let mut ports: Vec<i32> = rehash.ports.iter().map(|p| be16(*p)).collect();
    if ports.is_empty() {
        return;
    }
    ports.sort_unstable();
    let off = if rehash.l3 { 0 } else { ETH };
    let options = a.label();
    let hit = a.label();
    let hit_options = a.label();
    // Where a frame that is no IPv4 goes: IPv6 where it is looked at.
    let v6 = rehash.v6.then(|| a.label());

    a.ldx(Size::W, R2, R6, SKB_PROTOCOL);
    a.jmpi(JNE, R2, be16(0x0800), v6.unwrap_or(next));
    let h = read(a, access, (off, LEN), S_HDR, R5, next);
    h.ldx(a, Size::B, R2, PROTOCOL);
    a.jmpi(JNE, R2, PROTO_UDP, next);
    h.ldx(a, Size::B, R2, 0);
    a.jmpi(JNE, R2, 0x45, options);
    h.ldx(a, Size::H, R2, DPORT);
    port_of(a, R2, &ports, hit, next);
    clear(a, next);
    a.ja(next);

    // IPv6 (r2 the protocol of the frame): UDP right after the header.
    if let Some(v6) = v6 {
        let hit6 = a.label();
        a.bind(v6);
        a.jmpi(JNE, R2, be16(0x86dd), next);
        let h = read(a, access, (off, LEN6), S_HDR, R5, next);
        h.ldx(a, Size::B, R2, NEXT_HEADER);
        a.jmpi(JNE, R2, PROTO_UDP, next);
        h.ldx(a, Size::H, R2, DPORT6);
        port_of(a, R2, &ports, hit6, next);
        clear(a, next);
        a.ja(next);
    }

    // IP options: the port behind them (its offset varies: the helper).
    a.bind(options);
    a.mov(R3, R2);
    a.alui(RSH, R3, 4);
    a.jmpi(JNE, R3, 4, next);
    a.alui(AND, R2, 0x0f);
    a.jmpi(JLT, R2, 5, next);
    a.alui(LSH, R2, 2);
    a.alui(ADD, R2, off + 2);
    load_at(a, S_PORT, 2, next);
    a.ldx(Size::H, R2, R10, S_PORT);
    port_of(a, R2, &ports, hit_options, next);
    clear(a, next);
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    /// The ports in the code: each compared as on the wire; the way of
    /// IPv6 only where it is asked for.
    #[test]
    fn the_ports_are_compared_as_on_the_wire() {
        for v6 in [false, true] {
            for ports in [vec![51820u16], vec![51820, 4789, 51822]] {
                let rehash = TunnelPackets {
                    l3: false,
                    v6,
                    ports: ports.iter().copied().collect::<BTreeSet<u16>>(),
                };
                let mut a = Asm::default();
                let next = a.label();
                emit(&mut a, Access::Helper, &rehash, next);
                a.bind(next);
                a.exit();
                let insns = a.finish();
                for port in ports {
                    assert!(
                        insns.iter().any(|i| i.imm == be16(port)),
                        "port {port} in the code"
                    );
                }
                assert_eq!(
                    insns
                        .iter()
                        .filter(|i| i.code == JMP | CALL && i.imm == SET_HASH_INVALID)
                        .count(),
                    2 + usize::from(v6)
                );
                assert_eq!(insns.iter().any(|i| i.imm == be16(0x86dd)), v6);
            }
        }
        // Without ports: nothing.
        let mut a = Asm::default();
        let next = a.label();
        let empty = TunnelPackets {
            l3: false,
            v6: true,
            ports: BTreeSet::new(),
        };
        emit(&mut a, Access::Direct, &empty, next);
        a.bind(next);
        a.exit();
        assert_eq!(a.finish().len(), 1);
    }

    /// The tests that need a real kernel (see the tests of
    /// [`crate::sys::frag`]).
    mod in_kernel {
        use std::os::fd::OwnedFd;

        use super::*;
        use crate::sys::bpf::{TEST_RUN_HOST, restricted, restricted_perfmon, test_run};

        /// `__sk_buff.hash`.
        const SKB_HASH: i16 = 68;
        /// The hash the frames have before the block (as RPS of the
        /// transport or the NIC left it).
        const BEFORE: i32 = 0x1234_5678;

        /// The block alone between a hash set (of layer 4, as the NIC's or
        /// the flow dissector's of a UDP packet) and the program's answer,
        /// the hash after it; over IPv6 too where `v6`.
        fn program(access: Access, v6: bool) -> Vec<Insn> {
            let rehash = TunnelPackets {
                l3: false,
                v6,
                ports: [4789, 51822].into(),
            };
            let mut a = Asm::default();
            let next = a.label();
            a.mov(R6, R1);
            a.movi(R2, BEFORE);
            a.call(SET_HASH);
            emit(&mut a, access, &rehash, next);
            a.bind(next);
            a.ldx(Size::W, R0, R6, SKB_HASH);
            a.exit();
            a.finish()
        }

        /// An Ethernet frame for this host with IPv4 (`options` words of
        /// them) and UDP to `dport`, `payload` bytes.
        fn frame(dport: u16, options: u8, payload: usize) -> Vec<u8> {
            let mut f = [&TEST_RUN_HOST[..], &[2, 0, 0, 0, 0, 1, 8, 0]].concat();
            let ihl = 5 + options;
            let total = 4 * usize::from(ihl) + 8 + payload;
            f.extend_from_slice(&[0x40 | ihl, 0]);
            f.extend_from_slice(&u16::try_from(total).unwrap().to_be_bytes());
            f.extend_from_slice(&[0, 0, 0x40, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2]);
            f.extend(std::iter::repeat_n(1u8, 4 * usize::from(options)));
            f.extend_from_slice(&40000u16.to_be_bytes());
            f.extend_from_slice(&dport.to_be_bytes());
            f.extend_from_slice(&u16::try_from(8 + payload).unwrap().to_be_bytes());
            f.extend_from_slice(&[0, 0]);
            f.extend(std::iter::repeat_n(0x5au8, payload));
            f
        }

        /// An Ethernet frame for this host with IPv6 (an extension header
        /// of 8 bytes before UDP where `ext`) and UDP to `dport`, `payload`
        /// bytes.
        fn frame6(dport: u16, ext: bool, payload: usize) -> Vec<u8> {
            let mut f = [&TEST_RUN_HOST[..], &[2, 0, 0, 0, 0, 1, 0x86, 0xdd]].concat();
            let len = 8 * usize::from(ext) + 8 + payload;
            f.extend_from_slice(&[0x60, 0, 0, 0]);
            f.extend_from_slice(&u16::try_from(len).unwrap().to_be_bytes());
            f.extend_from_slice(&[if ext { 0 } else { 17 }, 64]);
            f.extend_from_slice(&[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
            f.extend_from_slice(&[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
            if ext {
                f.extend_from_slice(&[17, 0, 1, 4, 0, 0, 0, 0]);
            }
            f.extend_from_slice(&40000u16.to_be_bytes());
            f.extend_from_slice(&dport.to_be_bytes());
            f.extend_from_slice(&u16::try_from(8 + payload).unwrap().to_be_bytes());
            f.extend_from_slice(&[0x12, 0x34]);
            f.extend(std::iter::repeat_n(0x5au8, payload));
            f
        }

        /// A tunnel packet for this host loses its hash (with and without
        /// IP options, to either port; over IPv6 where the block looks at
        /// it), any other frame keeps it: one for another host (each way),
        /// UDP to another port, TCP, IPv6 behind an extension header, a
        /// frame too short. Both variants (the direct one with
        /// `CAP_PERFMON` where the kernel takes it only so), without and
        /// with the way of IPv6.
        #[test]
        #[ignore = "needs CAP_BPF and CAP_PERFMON"]
        fn tunnel_packets_lose_their_hash() {
            let direct_without = restricted(crate::sys::bpf::probe_direct).is_ok();
            let mut tcp = frame(4789, 0, 1400);
            tcp[23] = 6;
            let mut v4_as_v6 = frame(4789, 0, 64);
            v4_as_v6[12..14].copy_from_slice(&[0x86, 0xdd]);
            let mut tcp6 = frame6(4789, false, 1400);
            tcp6[20] = 6;
            // To another MAC address (a macvlan of the uplink).
            let other = |mut f: Vec<u8>| {
                f[..6].copy_from_slice(&[2, 0, 0, 0, 0, 2]);
                f
            };
            // What it is, and whether it loses its hash without and with
            // the way of IPv6.
            let cases: Vec<(&str, Vec<u8>, [bool; 2])> = vec![
                ("tunnel packet", frame(4789, 0, 1400), [true; 2]),
                ("to the other port", frame(51822, 0, 100), [true; 2]),
                ("behind IP options", frame(51822, 3, 100), [true; 2]),
                ("for another host", other(frame(4789, 0, 1400)), [false; 2]),
                (
                    "behind IP options, for another host",
                    other(frame(51822, 3, 100)),
                    [false; 2],
                ),
                ("UDP to another port", frame(4790, 0, 1400), [false; 2]),
                (
                    "behind options, another port",
                    frame(4790, 3, 100),
                    [false; 2],
                ),
                ("TCP", tcp, [false; 2]),
                ("IPv4 as IPv6", v4_as_v6, [false; 2]),
                // (An IPv4 header whole: the kernel takes no test run with less.)
                ("too short", frame(4789, 0, 0)[..36].to_vec(), [false; 2]),
                ("IPv6", frame6(4789, false, 1400), [false, true]),
                (
                    "IPv6 to the other port",
                    frame6(51822, false, 100),
                    [false, true],
                ),
                (
                    "IPv6 for another host",
                    other(frame6(4789, false, 1400)),
                    [false; 2],
                ),
                (
                    "IPv6 UDP to another port",
                    frame6(4790, false, 100),
                    [false; 2],
                ),
                (
                    "IPv6 behind an extension header",
                    frame6(4789, true, 100),
                    [false; 2],
                ),
                ("IPv6 TCP", tcp6, [false; 2]),
                (
                    "IPv6 too short",
                    frame6(4789, false, 0)[..56].to_vec(),
                    [false; 2],
                ),
            ];
            for access in Access::ALL {
                for v6 in [false, true] {
                    let insns = program(access, v6);
                    let load = || crate::sys::bpf::load(&insns, "test_rehash").unwrap();
                    let prog: OwnedFd = if access == Access::Direct && !direct_without {
                        restricted_perfmon(load)
                    } else {
                        restricted(load)
                    };
                    for (what, frame, cleared) in &cases {
                        let what = format!("{access:?}, IPv6 {v6}, {what}");
                        let (hash, out) =
                            test_run(&prog, frame).unwrap_or_else(|e| panic!("{what}: {e}"));
                        let expected = if cleared[usize::from(v6)] {
                            0
                        } else {
                            BEFORE as u32
                        };
                        assert_eq!(hash, expected, "{what}: {hash:#x}");
                        assert_eq!(&out, frame, "{what}: the frame as it was");
                    }
                }
            }
        }
    }
}
