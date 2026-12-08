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
//! queue of the receiving card, a router's ECMP, a WireGuard lane), a
//! connection's packets took several and came in out of order; the lanes of
//! a tunnel ([`super::lanes`]) steered one connection onto all of them.
//!
//! This block ([`emit`]) of the program on the outgoing frames of every
//! tunnel ([`super::hook`]), which runs before the tag goes in, asks for the
//! hash (`bpf_get_hash_recalc`). The dissector reads the frame right then
//! (the tag beside it, its network header at the IP header) and gives the
//! hash of the flow, one of layer 4 (addresses and ports, or the IPv6 flow
//! label), which the skb keeps: `udp_flow_src_port` takes it as it is, and
//! the encapsulation keeps it. A frame with a hash already (one of the box
//! itself, its socket's; a part of a split packet, that of its flow,
//! [`super::frag`]) keeps that. A tunnel through NAT gets its hash from
//! [`super::nat`], which asks for it the same way. Two instructions and one
//! helper per packet: the dissector runs once per packet as it did, only
//! before the tag goes in.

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
}
