//! Broadcast DHCP replies, in eBPF.
//!
//! Where both sites of a VLAN mapping are in one switch network, the switch
//! sees a device twice: in the mapped VLAN at the port it is at, in the
//! source VLAN at the port of the site the tunnel leads to. A switch that
//! binds a device to one port (DHCP snooping) may then send a reply meant
//! for it to the wrong port. So DHCP requests that came in through such a
//! trunk port in a VLAN ask for a broadcast reply (the broadcast flag of
//! BOOTP), which reaches every port: a block ([`emit`]) of the program on
//! the outgoing frames of the other ports of the bridge ([`super::hook`]).
//!
//! It does what the rule of older versions did (nftables, bridge family,
//! forward hook, one per trunk port T and VLAN V, `wl dhcp-bcast iif T vlan
//! V`): `iifname T vlan id V meta protocol ip ip daddr 255.255.255.255 udp
//! dport 67 @th,144,16 set 0x8000 udp checksum set 0`, as nftables compiles
//! it (with the dependencies `ether type 8021q` and `meta l4proto udp`) and
//! the kernel evaluates it (`nft_do_chain_bridge`,
//! `nft_set_pktinfo_ipv4_validate`, `nft_payload`, `nft_meta`).
//!
//! Outgoing, because the bridge takes the tag off a frame that leaves a
//! port untagged (`br_handle_vlan` in `__br_forward`) before the forward
//! hook, which sees every copy of a flooded frame on its own: the rule
//! acted on the copies that leave a port tagged with V, and only on those.
//! Here the tag of the bridge is in the metadata of the frame. A frame
//! matches where:
//!
//! * it came in on T (`ingress_ifindex`, the interface `iifname` names at
//!   the forward hook; the index, not the name);
//! * it leaves tagged with the protocol 802.1Q (`ether type 8021q`, read
//!   from the metadata as nftables reads it there: `nft_payload_copy_vlan`)
//!   and the VLAN ID V (the priority bits do not count);
//! * the protocol behind the tag (`__sk_buff.protocol`, `meta protocol`)
//!   and the Ethernet type in the frame (on which the bridge chain validates
//!   IPv4) are IPv4, its header right after the Ethernet header;
//! * IPv4 as nftables validates it: version 4, a header of at least 20
//!   bytes, the length of the packet not below it and within the frame (the
//!   header checksum is not checked); to 255.255.255.255; UDP, fragment
//!   offset 0 (the first fragment counts); destination port 67, within the
//!   frame (not necessarily within the packet).
//!
//! Then the two writes, in the order of the rule, with
//! `bpf_skb_store_bytes`: 0x8000 into the flags of BOOTP (18 bytes into
//! UDP), then 0 into the UDP checksum (none: right whatever it was before,
//! as the flags changed). Where the frame is too short for the flags,
//! nftables stops (`NFT_BREAK`) before the second: the frame stays as it
//! was. No other checksum changes, and neither does `skb->csum` (no
//! `BPF_F_RECOMPUTE_CSUM`): nftables writes the flags as a raw payload,
//! without any checksum update, and the checksum after it updated that
//! field for its own change (nftables 1.0: checksum type inet; 1.1: the
//! flag of the pseudo header, which also updates `skb->csum` on
//! `CHECKSUM_COMPLETE`, a state no frame at the forward hook is in:
//! `skb_forward_csum` in `__br_forward`). Only requests to the broadcast
//! address: those a client sends without an address (from a raw socket,
//! the checksum complete). A frame whose checksum the card still has to
//! finish (`CHECKSUM_PARTIAL`) would come out wrong with the field 0, as
//! with nftables.
//!
//! Where it differs, harmless: a frame the box routes into the bridge
//! keeps the interface it came in on, though the forward hook never saw
//! it; no request to the broadcast address is routed.
//!
//! A frame without a tag leaves after two instructions, a tagged one of
//! another VLAN after five and one per entry, one of an entry's VLAN from
//! another port after two more for that entry: all from the metadata,
//! before any helper. Only a frame from a port in its VLAN is looked at
//! further: one `bpf_skb_load_bytes` of its headers (two behind IP
//! options). The direct variant reads the headers in the frame (see
//! [`super::hookgen`]); the flag and the checksum are written with the
//! helper in both (behind options the offset varies).

use super::bpf::*;
use super::hook::DhcpFrom;

/// The Ethernet header (the VLAN tag is not in the frame here).
const ETH: i32 = 14;
/// The IPv4 header without options.
const IP: i32 = 20;
const PROTO_UDP: i32 = 17;
/// The DHCP server port.
const SERVER_PORT: u16 = 67;
/// The UDP checksum and the flags of BOOTP (8 bytes of UDP header, then
/// op, htype, hlen, hops, xid, secs: 10 bytes), from the UDP header.
const UDP_CHECK: i32 = 6;
const BOOTP_FLAGS: i32 = 18;
/// The broadcast flag, in the order of the frame on the stack: one store of
/// 8 bytes (a narrow one at the start of a slot is a spill to the verifier
/// of Debian 12, see `st8` in [`super::frag`]) gives it and 0 after it.
const BROADCAST: i32 = 0x80;

// The stack (every field aligned to its size).
/// The Ethernet type, then the IP header and 4 bytes after it (the ports of
/// UDP behind a header without options).
const S_ETH: i16 = -42;
const S_IP: i16 = -40;
/// What is written: the flags (0x8000), then 0 for the checksum. Below
/// where the blocks after this one write (`mss` up to -104): this slot
/// holds a spill once written.
const S_SET: i16 = -112;

/// A 16-bit value as `__sk_buff` and the frame hold it.
fn be16(v: u16) -> i32 {
    i32::from(v.to_be())
}

/// Loads `len` bytes of the frame, at the offset in r2, onto the stack at
/// `to`; on to `failed` where the frame is shorter.
fn load(a: &mut Asm, to: i16, len: i32, failed: Label) {
    a.mov(R1, R6);
    a.mov(R3, R10);
    a.alui(ADD, R3, i32::from(to));
    a.movi(R4, len);
    a.call(SKB_LOAD_BYTES);
    a.jmpi(JNE, R0, 0, failed);
}

/// Writes 2 bytes from the stack at `from` into the frame at `at` bytes
/// after r7 (the UDP header), as they are (flags 0).
fn store(a: &mut Asm, at: i32, from: i16) {
    a.mov(R1, R6);
    a.mov(R2, R7);
    a.alui(ADD, R2, at);
    a.mov(R3, R10);
    a.alui(ADD, R3, i32::from(from));
    a.movi(R4, 2);
    a.movi(R5, 0);
    a.call(SKB_STORE_BYTES);
}

/// The block that sets the broadcast flag of DHCP requests from the ports
/// and VLANs `from` (in order, the first that matches acts: they all do the
/// same), r6 the skb: on to `next` with the frame, rewritten or as it was.
/// Nothing is left in the registers.
pub(super) fn emit(a: &mut Asm, access: Access, from: &[DhcpFrom], next: Label) {
    // (A port index that is no `int` is no interface; 0 would match the
    // frames of the box itself, which no port has.)
    let from: Vec<(i32, i32)> = from
        .iter()
        .filter_map(|d| Some((i32::try_from(d.ifindex).ok()?, i32::from(d.vid))))
        .collect();
    if from.is_empty() {
        return;
    }
    let found = a.label();
    let ports = a.label();

    // r2: the VLAN ID of the tag; without one: on.
    a.ldx(Size::W, R2, R6, SKB_VLAN_PRESENT);
    a.jmpi(JEQ, R2, 0, next);
    a.ldx(Size::W, R2, R6, SKB_VLAN_TCI);
    a.alui(AND, R2, 0x0fff);
    for (ifindex, vid) in from {
        let other = a.label();
        a.jmpi(JNE, R2, vid, other);
        a.ldx(Size::W, R3, R6, SKB_INGRESS_IFINDEX);
        a.jmpi(JEQ, R3, ifindex, found);
        a.bind(other);
    }
    a.ja(next);

    // From the port in the VLAN: the protocol of the tag and behind it.
    a.bind(found);
    a.ldx(Size::W, R2, R6, SKB_VLAN_PROTO);
    a.jmpi(JNE, R2, be16(0x8100), next);
    a.ldx(Size::W, R2, R6, SKB_PROTOCOL);
    a.jmpi(JNE, R2, be16(0x0800), next);
    // The headers onto the stack (a frame shorter than that has no port
    // of UDP for nftables either).
    let h = read(a, access, (ETH - 2, 2 + IP + 4), S_ETH, R9, next);
    h.ldx(a, Size::H, R2, 0);
    a.jmpi(JNE, R2, be16(0x0800), next);
    h.ldx(a, Size::H, R2, 18);
    a.jmpi(JNE, R2, 0xffff, next);
    h.ldx(a, Size::H, R2, 20);
    a.jmpi(JNE, R2, 0xffff, next);
    // IPv4: r2 the length of the header; the length of the packet not
    // below it, within the frame.
    h.ldx(a, Size::B, R2, 2);
    a.mov(R3, R2);
    a.alui(RSH, R3, 4);
    a.jmpi(JNE, R3, 4, next);
    a.alui(AND, R2, 0x0f);
    a.jmpi(JLT, R2, 5, next);
    a.alui(LSH, R2, 2);
    h.ldx(a, Size::H, R3, 4);
    a.swap16(R3);
    a.jmp(JLT, R3, R2, next);
    a.alui(ADD, R3, ETH);
    a.ldx(Size::W, R4, R6, SKB_LEN);
    a.jmp(JGT, R3, R4, next);
    // UDP, fragment offset 0.
    h.ldx(a, Size::B, R3, 11);
    a.jmpi(JNE, R3, PROTO_UDP, next);
    h.ldx(a, Size::H, R3, 8);
    a.swap16(R3);
    a.alui(AND, R3, 0x1fff);
    a.jmpi(JNE, R3, 0, next);
    // r7: the UDP header; behind options its ports read where they are.
    a.mov(R7, R2);
    a.alui(ADD, R7, ETH);
    a.jmpi(JEQ, R2, IP, ports);
    a.mov(R2, R7);
    load(a, S_IP + 20, 4, next);
    h.now_on_stack(a, S_ETH);
    a.bind(ports);
    h.ldx(a, Size::H, R2, 24);
    a.jmpi(JNE, R2, be16(SERVER_PORT), next);

    // The flags, then (only where they were written) the checksum.
    a.sti(Size::DW, R10, S_SET, BROADCAST);
    store(a, BOOTP_FLAGS, S_SET);
    a.jmpi(JNE, R0, 0, next);
    store(a, UDP_CHECK, S_SET + 2);
    a.ja(next);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::hook::HookSpec;
    use crate::sys::hookgen;
    use crate::sys::tc::{Direction, TcAction};

    const VID: u16 = 30;
    const CLIENT: [u8; 6] = [2, 0, 0, 0, 0x0d, 1];
    /// Where UDP starts in a frame without IP options.
    const UDP_AT: usize = 34;

    fn from(port: &str, ifindex: u32, vid: u16) -> DhcpFrom {
        DhcpFrom {
            port: port.into(),
            ifindex,
            vid,
        }
    }

    /// Runs the program `insns` on a frame whose `__sk_buff` has the fields
    /// `skb` (offset, value) up to the first helper it calls: `Ok` with the
    /// instructions it took where it ends before, `Err` with those up to the
    /// call.
    fn before_helpers(insns: &[Insn], skb: &[(i16, u32)]) -> Result<usize, usize> {
        const CTX: u64 = 1 << 40;
        let mut r = [0u64; 11];
        r[1] = CTX;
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
                (LDX, _) => {
                    assert_eq!(r[src], CTX, "only the skb read, at {}", pc - 1);
                    r[dst] = skb
                        .iter()
                        .find(|(off, _)| *off == i.off)
                        .map(|(_, v)| u64::from(*v))
                        .unwrap_or_else(|| panic!("__sk_buff field {} at {}", i.off, pc - 1));
                }
                (ALU64, MOV) => r[dst] = v,
                (ALU64, AND) => r[dst] &= v,
                (ALU64, ADD) => r[dst] = r[dst].wrapping_add(v),
                (JMP, CALL) => return Err(n),
                (JMP, EXIT) => return Ok(n),
                (JMP, op) => {
                    let taken = match op {
                        JA => true,
                        JEQ => r[dst] == v,
                        JNE => r[dst] != v,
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

    /// The fields of a frame tagged `tag` (protocol, TCI) that came in on
    /// `came_in_on` with `protocol` behind the tag.
    fn skb(tag: Option<(u16, u16)>, came_in_on: u32, protocol: u16) -> Vec<(i16, u32)> {
        let (proto, tci) = tag.unwrap_or_default();
        vec![
            (SKB_VLAN_PRESENT, u32::from(tag.is_some())),
            (SKB_VLAN_TCI, u32::from(tci)),
            (SKB_VLAN_PROTO, u32::from(proto.to_be())),
            (SKB_INGRESS_IFINDEX, came_in_on),
            (SKB_PROTOCOL, u32::from(protocol.to_be())),
        ]
    }

    /// The block runs on every frame leaving the other ports: one without a
    /// tag leaves after two instructions, one of another VLAN or port after
    /// a few more, all before any helper. Only IPv4 in the VLAN from the
    /// port, behind a tag of 802.1Q, reaches the first load.
    #[test]
    fn frames_of_other_vlans_and_ports_leave_at_once() {
        let spec = HookSpec {
            dhcp: vec![from("ens19", 7, VID), from("ens20", 9, 40)],
            ..HookSpec::new(Direction::Egress)
        };
        let insns = hookgen::program(&spec);
        let q = |tci: u16| Some((0x8100, tci));
        // 3 instructions of the program (r6, the return value, exit).
        let run = |tag, came_in_on, protocol| {
            before_helpers(&insns, &skb(tag, came_in_on, protocol)).map(|n| n - 3)
        };
        assert_eq!(run(None, 7, 0x0800), Ok(2), "no tag");
        assert_eq!(run(q(50), 7, 0x0800), Ok(7), "another VLAN");
        assert_eq!(run(q(VID), 9, 0x0800), Ok(9), "another port");
        assert_eq!(run(Some((0x88a8, VID)), 7, 0x0800), Ok(9), "802.1ad");
        assert_eq!(run(q(VID), 7, 0x86dd), Ok(11), "IPv6");
        assert!(run(q(VID), 7, 0x0800).is_err(), "IPv4 from the port");
        assert!(run(q(0xe000 | 40), 9, 0x0800).is_err(), "priority bits");
        // A port without a valid index: no block at all.
        let none = HookSpec {
            dhcp: vec![from("ens19", u32::MAX, VID)],
            ..HookSpec::new(Direction::Egress)
        };
        assert_eq!(hookgen::program(&none).len(), 3);
    }

    /// The ones' complement of the ones' complement sum.
    fn checksum(data: &[u8]) -> u16 {
        let mut sum: u32 = data
            .chunks(2)
            .map(|c| u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)])))
            .sum();
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    /// A DHCP request (DISCOVER) of a client without an address, from port
    /// 68.
    #[derive(Debug, Clone)]
    struct Request {
        /// Where to, and to which port.
        dst: [u8; 4],
        port: u16,
        /// Flags and fragment offset of IPv4.
        frag: u16,
        /// Options in the IP header (a multiple of 4 bytes).
        options: Vec<u8>,
        /// How much of BOOTP is in the frame (300 bytes: all).
        bootp: usize,
        /// Its transaction (tells frames apart).
        xid: u32,
    }

    impl Default for Request {
        fn default() -> Self {
            Self {
                dst: [255; 4],
                port: 67,
                frag: 0,
                options: Vec::new(),
                bootp: 300,
                xid: 0x1234_5678,
            }
        }
    }

    impl Request {
        /// The frame (untagged), its checksums set.
        fn frame(&self) -> Vec<u8> {
            let mut bootp = vec![0u8; 300];
            bootp[..4].copy_from_slice(&[1, 1, 6, 0]);
            bootp[4..8].copy_from_slice(&self.xid.to_be_bytes());
            bootp[28..34].copy_from_slice(&CLIENT);
            bootp[236..244].copy_from_slice(&[99, 130, 83, 99, 53, 1, 1, 255]);
            bootp.truncate(self.bootp);
            let len = u16::try_from(8 + bootp.len()).unwrap();
            let mut udp = [68u16, self.port, len, 0]
                .iter()
                .flat_map(|v| v.to_be_bytes())
                .collect::<Vec<u8>>();
            udp.extend(bootp);
            let mut pseudo = [&[0, 0, 0, 0][..], &self.dst, &[0, 17], &len.to_be_bytes()].concat();
            pseudo.extend_from_slice(&udp);
            let sum = match checksum(&pseudo) {
                0 => 0xffff,
                sum => sum,
            };
            udp[6..8].copy_from_slice(&sum.to_be_bytes());
            let header = 20 + self.options.len();
            let mut ip = vec![0x40 | u8::try_from(header / 4).unwrap(), 0x10];
            ip.extend_from_slice(&u16::try_from(header + udp.len()).unwrap().to_be_bytes());
            ip.extend_from_slice(&[0, 0]);
            ip.extend_from_slice(&self.frag.to_be_bytes());
            ip.extend_from_slice(&[64, 17, 0, 0, 0, 0, 0, 0]);
            ip.extend_from_slice(&self.dst);
            ip.extend_from_slice(&self.options);
            let sum = checksum(&ip);
            ip[10..12].copy_from_slice(&sum.to_be_bytes());
            let mut f = vec![0xff; 6];
            f.extend_from_slice(&CLIENT);
            f.extend_from_slice(&[8, 0]);
            f.extend(ip);
            f.extend(udp);
            f
        }
    }

    /// `frame` as the rule leaves it, UDP at `udp`: the broadcast flag set,
    /// the checksum 0.
    fn rewritten(frame: &[u8], udp: usize) -> Vec<u8> {
        let mut f = frame.to_vec();
        f[udp + 18..udp + 20].copy_from_slice(&[0x80, 0]);
        f[udp + 6..udp + 8].copy_from_slice(&[0, 0]);
        f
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

        /// The outgoing frames of a trunk port: requests from the port with
        /// the index 5 in VLAN 30, and from 0 (a test run's frame came in on
        /// no interface) in VLAN 40, which leaves as 140.
        fn trunk_out() -> HookSpec {
            HookSpec {
                dhcp: vec![from("wlt5", 5, VID), from("none", 0, 40)],
                vlan: vec![(40, TcAction::Translate(140))],
                ..HookSpec::new(Direction::Egress)
            }
        }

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

        /// A frame, its tag, and where UDP starts where it is rewritten.
        struct Case {
            what: &'static str,
            tag: Option<(u16, u16)>,
            frame: Vec<u8>,
            udp: Option<usize>,
        }

        fn cases() -> Vec<Case> {
            let q = |tci: u16| Some((0x8100, tci));
            let case = |what, tag, request: Request, udp| Case {
                what,
                tag,
                frame: request.frame(),
                udp,
            };
            let request = Request::default();
            // The packet one byte longer than the frame.
            let mut truncated = request.frame();
            let longer = u16::try_from(truncated.len() - 14 + 1).unwrap();
            truncated[16..18].copy_from_slice(&longer.to_be_bytes());
            vec![
                case("a request", q(40), request.clone(), Some(UDP_AT)),
                case(
                    "priority bits",
                    q(0xa000 | 40),
                    request.clone(),
                    Some(UDP_AT),
                ),
                case(
                    "IP options",
                    q(40),
                    Request {
                        options: vec![1, 1, 1, 1],
                        ..request.clone()
                    },
                    Some(UDP_AT + 4),
                ),
                case(
                    "first fragment",
                    q(40),
                    Request {
                        frag: 0x2000,
                        ..request.clone()
                    },
                    Some(UDP_AT),
                ),
                case(
                    "later fragment",
                    q(40),
                    Request {
                        frag: 0x2000 | 1,
                        ..request.clone()
                    },
                    None,
                ),
                case(
                    "unicast",
                    q(40),
                    Request {
                        dst: [10, 99, 0, 1],
                        ..request.clone()
                    },
                    None,
                ),
                case(
                    "another port",
                    q(40),
                    Request {
                        port: 68,
                        ..request.clone()
                    },
                    None,
                ),
                case(
                    "too short for the flags",
                    q(40),
                    Request {
                        bootp: 10,
                        ..request.clone()
                    },
                    None,
                ),
                Case {
                    what: "the packet longer than the frame",
                    tag: q(40),
                    frame: truncated,
                    udp: None,
                },
                case("another VLAN", q(50), request.clone(), None),
                case("802.1ad", Some((0x88a8, 40)), request.clone(), None),
                case("no tag", None, request.clone(), None),
                case("from another port", q(VID), request, None),
            ]
        }

        /// Requests through the program (`BPF_PROG_TEST_RUN`): rewritten
        /// exactly where the rule of nftables did, nothing else changed; the
        /// program never ends the classification. In VLAN 40 before the
        /// VLAN rules translate it.
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn requests_are_rewritten_as_nftables_did() {
            let spec = trunk_out();
            for Case {
                what,
                tag,
                frame,
                udp,
            } in cases()
            {
                let prog =
                    restricted(|| crate::sys::bpf::load(&tagged_first(&spec, tag), "test_dhcp"))
                        .unwrap_or_else(|e| panic!("{what}: {e}"));
                let (ret, out) = test_run(&prog, &frame).unwrap();
                assert_eq!(ret, TC_ACT_UNSPEC as u32, "{what}");
                let want = udp.map_or_else(|| frame.clone(), |at| rewritten(&frame, at));
                assert_eq!(out, want, "{what}");
            }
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

        /// The untagged requests of transaction `xid` that arrive within the
        /// timeout.
        fn receive(fd: &OwnedFd, xid: u32) -> Vec<Vec<u8>> {
            let mut out = Vec::new();
            loop {
                let mut buf = vec![0u8; 2048];
                // SAFETY: `buf` lives for the call, with its length.
                let n =
                    unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
                let Ok(n) = usize::try_from(n) else { break };
                buf.truncate(n);
                if n >= 50
                    && buf[12..14] == [8, 0]
                    && buf[23] == 17
                    && buf[46..50] == xid.to_be_bytes()
                {
                    out.push(buf);
                }
            }
            out
        }

        /// `frame` with the tag of `vid` in it.
        fn tagged(frame: &[u8], vid: u16) -> Vec<u8> {
            let [high, low] = vid.to_be_bytes();
            [&frame[..12], &[0x81, 0, high, low], &frame[12..]].concat()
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
            net.create_veth(a, b, [2, 0, 0, 0, 1, mac]).await.unwrap();
            let (a, b) = (index(net, a).await, index(net, b).await);
            up(net, a).await;
            up(net, b).await;
            (a, b)
        }

        /// Through a bridge with VLAN filtering, ports T, X (VLAN 30 tagged)
        /// and Y (30 untagged), the program on X and Y: a request that came
        /// in on T is rewritten where it leaves tagged (X), not where the
        /// bridge took the tag off (Y); one that came in on another port is
        /// not. All with only the capabilities of the service. (Kernels
        /// without VLAN filtering in the bridge skip it: Raspberry Pi OS
        /// 11.)
        #[test]
        #[ignore = "needs CAP_NET_ADMIN, CAP_NET_RAW and CAP_BPF"]
        fn requests_are_rewritten_where_they_leave_tagged() {
            restricted(|| {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                runtime.block_on(async {
                    let net = Netlink::connect().unwrap();
                    // wldt0 -> wldt, a port of wldbr; wldx, wldy likewise.
                    let (t0, t) = pair(&net, "wldt0", "wldt", 1).await;
                    let (x0, x) = pair(&net, "wldx0", "wldx", 2).await;
                    let (y0, y) = pair(&net, "wldy0", "wldy", 3).await;
                    let options = BridgeOptions {
                        vlan_filtering: true,
                        stp: false,
                        default_pvid: 0,
                        nf_call: false,
                        vlan_stats: false,
                    };
                    if let Err(e) = net.create_bridge("wldbr", &options).await {
                        for link in [t0, x0, y0] {
                            net.delete_link(link).await.unwrap();
                        }
                        // The kernels of Raspberry Pi OS 11 have none.
                        assert!(e.to_string().contains("os error 95"), "{e}");
                        eprintln!("no VLAN filtering in this kernel: the bridge test skipped");
                        return;
                    }
                    let bridge = index(&net, "wldbr").await;
                    for (port, flags) in [
                        (t, VlanFlags::TAGGED),
                        (x, VlanFlags::TAGGED),
                        (y, VlanFlags::NATIVE),
                    ] {
                        let update = LinkUpdate {
                            master: Some(Some(bridge)),
                            ..LinkUpdate::default()
                        };
                        net.update_link(port, &update).await.unwrap();
                        net.add_vlans(port, false, &[(VID, flags)]).await.unwrap();
                    }
                    up(&net, bridge).await;
                    let spec = HookSpec {
                        dhcp: vec![from("wldt", t, VID)],
                        ..HookSpec::new(Direction::Egress)
                    };
                    for port in [x, y] {
                        net.add_clsact(port).await.unwrap();
                        net.set_hook(port, &spec).await.unwrap();
                    }
                    let (at_t, at_x, at_y) = (socket(t0), socket(x0), socket(y0));

                    // In on T (as soon as the ports forward).
                    let request = |xid| {
                        Request {
                            xid,
                            ..Request::default()
                        }
                        .frame()
                    };
                    let from_t = request(0xa);
                    let mut got = Vec::new();
                    for _ in 0..10 {
                        send(&at_t, &tagged(&from_t, VID));
                        got = receive(&at_x, 0xa);
                        if !got.is_empty() {
                            break;
                        }
                    }
                    assert!(!got.is_empty(), "forwarded");
                    let want = rewritten(&from_t, UDP_AT);
                    assert!(got.iter().all(|f| *f == want), "tagged: rewritten");
                    let got = receive(&at_y, 0xa);
                    assert!(!got.is_empty(), "forwarded");
                    assert!(got.iter().all(|f| *f == from_t), "untagged: as it was");

                    // In on Y, out of X tagged; in on X, out of Y.
                    let from_y = request(0xb);
                    send(&at_y, &from_y);
                    assert_eq!(receive(&at_x, 0xb), [from_y], "from Y: as it was");
                    let from_x = request(0xc);
                    send(&at_x, &tagged(&from_x, VID));
                    assert_eq!(receive(&at_y, 0xc), [from_x], "from X: as it was");

                    for link in [t0, x0, y0, bridge] {
                        net.delete_link(link).await.unwrap();
                    }
                });
            });
        }
    }
}
