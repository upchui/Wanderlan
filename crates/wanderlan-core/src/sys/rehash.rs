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
//! What it looks at, IPv4 only (the tunnel packets are, see
//! docs/OPEN-QUESTIONS.md): the protocol of the frame, the protocol of the
//! IP header and the destination port of UDP (behind IP options too, with
//! the helper: options are rare in tunnel packets). Neither the version,
//! the checksum nor a fragment are checked: a frame it takes for a tunnel
//! packet by mistake only loses its hash, which is computed again where it
//! is needed. A frame that is no IPv4 leaves after two instructions; the
//! direct variant (see [`super::hookgen`]) reads the 24 bytes it needs in
//! the frame, the other one loads them onto the stack. On an uplink of IP
//! without Ethernet ([`TunnelPackets::l3`]) the packet starts at offset 0.

use super::bpf::*;
use super::hook::TunnelPackets;

/// The Ethernet header in front of the IP header (an uplink with one).
const ETH: i32 = 14;
/// What it reads: the IPv4 header without options and the ports of UDP.
const LEN: i32 = 24;
const PROTO_UDP: i32 = 17;
/// Where it loads the header (as the block that learns does: no 8-byte
/// store of the programs of an uplink is there).
const S_HDR: i16 = -488;
/// The destination port behind IP options.
const S_PORT: i16 = -464;
// Where the fields are in the header.
const PROTOCOL: i16 = 9;
const DPORT: i16 = 22;

/// A 16-bit value as `__sk_buff` and the frame hold it.
fn be16(v: u16) -> i32 {
    i32::from(v.to_be())
}

/// On to `hit` (right after) where the port in `reg` (as on the wire) is
/// one of `ports` (as on the wire, sorted), else to `miss`.
fn port_of(a: &mut Asm, reg: u8, ports: &[i32], hit: Label, miss: Label) {
    if let [port] = ports {
        a.jmpi(JNE, reg, *port, miss);
    } else {
        let ranges: Vec<(i32, i32, Label)> = ports.iter().map(|&p| (p, p, hit)).collect();
        a.tree(reg, &ranges, miss);
    }
    a.bind(hit);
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

    a.ldx(Size::W, R2, R6, SKB_PROTOCOL);
    a.jmpi(JNE, R2, be16(0x0800), next);
    let h = read(a, access, (off, LEN), S_HDR, R5, next);
    h.ldx(a, Size::B, R2, PROTOCOL);
    a.jmpi(JNE, R2, PROTO_UDP, next);
    h.ldx(a, Size::B, R2, 0);
    a.jmpi(JNE, R2, 0x45, options);
    h.ldx(a, Size::H, R2, DPORT);
    port_of(a, R2, &ports, hit, next);
    a.mov(R1, R6);
    a.call(SET_HASH_INVALID);
    a.ja(next);

    // IP options: the port behind them (its offset varies: the helper).
    a.bind(options);
    a.mov(R3, R2);
    a.alui(RSH, R3, 4);
    a.jmpi(JNE, R3, 4, next);
    a.alui(AND, R2, 0x0f);
    a.jmpi(JLT, R2, 5, next);
    a.alui(LSH, R2, 2);
    a.alui(ADD, R2, off + 2);
    a.mov(R1, R6);
    a.mov(R3, R10);
    a.alui(ADD, R3, i32::from(S_PORT));
    a.movi(R4, 2);
    a.call(SKB_LOAD_BYTES);
    a.jmpi(JNE, R0, 0, next);
    a.ldx(Size::H, R2, R10, S_PORT);
    port_of(a, R2, &ports, hit_options, next);
    a.mov(R1, R6);
    a.call(SET_HASH_INVALID);
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    /// The ports in the code: each compared as on the wire.
    #[test]
    fn the_ports_are_compared_as_on_the_wire() {
        for ports in [vec![51820u16], vec![51820, 4789, 51822]] {
            let rehash = TunnelPackets {
                l3: false,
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
                2
            );
        }
        // Without ports: nothing.
        let mut a = Asm::default();
        let next = a.label();
        let empty = TunnelPackets {
            l3: false,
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
        use crate::sys::bpf::{restricted, restricted_perfmon, test_run};

        /// `__sk_buff.hash`.
        const SKB_HASH: i16 = 68;
        /// The hash the frames have before the block (as RPS of the
        /// transport or the NIC left it).
        const BEFORE: i32 = 0x1234_5678;

        /// The block alone between a hash set (of layer 4, as the NIC's or
        /// the flow dissector's of a UDP packet) and the program's answer,
        /// the hash after it.
        fn program(access: Access) -> Vec<Insn> {
            let rehash = TunnelPackets {
                l3: false,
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

        /// An Ethernet frame with IPv4 (`options` words of them) and UDP
        /// to `dport`, `payload` bytes.
        fn frame(dport: u16, options: u8, payload: usize) -> Vec<u8> {
            let mut f = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 8, 0];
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

        /// A tunnel packet loses its hash (with and without IP options,
        /// to either port), any other frame keeps it: UDP to another port,
        /// TCP, IPv6, a frame too short. Both variants (the direct one
        /// with `CAP_PERFMON` where the kernel takes it only so).
        #[test]
        #[ignore = "needs CAP_BPF and CAP_PERFMON"]
        fn tunnel_packets_lose_their_hash() {
            let direct_without = restricted(crate::sys::bpf::probe_direct).is_ok();
            let mut tcp = frame(4789, 0, 1400);
            tcp[23] = 6;
            let mut v6 = frame(4789, 0, 64);
            v6[12..14].copy_from_slice(&[0x86, 0xdd]);
            let cases: Vec<(&str, Vec<u8>, bool)> = vec![
                ("tunnel packet", frame(4789, 0, 1400), true),
                ("to the other port", frame(51822, 0, 100), true),
                ("behind IP options", frame(51822, 3, 100), true),
                ("UDP to another port", frame(4790, 0, 1400), false),
                ("behind options, another port", frame(4790, 3, 100), false),
                ("TCP", tcp, false),
                ("IPv6", v6, false),
                // (An IPv4 header whole: the kernel takes no test run with less.)
                ("too short", frame(4789, 0, 0)[..36].to_vec(), false),
            ];
            for access in Access::ALL {
                let insns = program(access);
                let load = || crate::sys::bpf::load(&insns, "test_rehash").unwrap();
                let prog: OwnedFd = if access == Access::Direct && !direct_without {
                    restricted_perfmon(load)
                } else {
                    restricted(load)
                };
                for (what, frame, cleared) in &cases {
                    let (hash, out) = test_run(&prog, frame)
                        .unwrap_or_else(|e| panic!("{access:?}, {what}: {e}"));
                    let expected = if *cleared { 0 } else { BEFORE as u32 };
                    assert_eq!(hash, expected, "{access:?}, {what}: {hash:#x}");
                    assert_eq!(&out, frame, "{access:?}, {what}: the frame as it was");
                }
            }
        }
    }
}
