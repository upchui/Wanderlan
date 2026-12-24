use super::*;

const DEV: Ipv4Addr = Ipv4Addr::new(10, 96, 0, 1);
const SRV: Ipv4Addr = Ipv4Addr::new(10, 96, 0, 2);

fn flow() -> Flow {
    Flow {
        saddr: DEV,
        daddr: SRV,
        sport: 40000,
        dport: 8080,
    }
}

/// No pin stays behind: neither that of [`PAST_MAP`], which came later than
/// the others, nor one of a version that has other maps.
#[test]
fn every_pin_goes_with_its_directory() {
    let dir = std::env::temp_dir().join(format!("wl-relay-pins-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(!remove_pins(&dir), "there is none");
    std::fs::create_dir_all(&dir).unwrap();
    for name in [DIV_MAP, CNT_MAP, PAST_MAP, "wl_rl_of_later"] {
        std::fs::write(dir.join(name), "").unwrap();
    }
    assert!(remove_pins(&dir));
    assert!(!dir.exists());
    assert!(!remove_pins(&dir));
}

/// The entries are laid out as the blocks read and write them: the
/// integers in the byte order of the box, the addresses and ports as in
/// the frame; a key of the veths is the start of a key of the flows, and
/// a value of the veths the start of a value of the flows.
#[test]
fn the_entries_are_laid_out_as_the_blocks_read_them() {
    let f = flow();
    let dk = DivKey {
        net: 7,
        vlan: 20,
        flow: f,
    };
    let b = dk.bytes();
    assert_eq!(b[..4], 7u32.to_ne_bytes());
    assert_eq!(b[4..6], 20u16.to_ne_bytes());
    assert_eq!(b[6..8], [0, 0]);
    assert_eq!(b[8..12], DEV.octets());
    assert_eq!(b[12..16], SRV.octets());
    assert_eq!(b[16..18], 40000u16.to_be_bytes());
    assert_eq!(b[18..20], 8080u16.to_be_bytes());
    assert_eq!(b[20..], [0; 4]);
    assert_eq!(DivKey::of(&b), dk);
    assert_eq!(VethKey { net: 7, vlan: 20 }.bytes()[..], b[..8]);

    let dv = DivValue {
        wlr: 11,
        rv_mac: [2, 0x77, 0x6c, 0x72, 2, 0],
        vx: 5,
        check: false,
        other: false,
        t: 99,
    };
    let b = dv.bytes();
    assert_eq!(b[..4], 11u32.to_ne_bytes());
    assert_eq!(b[10..12], [0, 0]);
    assert_eq!(b[12..16], 5u32.to_ne_bytes());
    assert_eq!(DivValue::of(&b), dv);
    // To be checked, it names no tunnel there is; what B1 says of it.
    let checked = DivValue {
        check: true,
        other: true,
        ..dv
    };
    let b = checked.bytes();
    assert_eq!(b[10..12], 1u16.to_ne_bytes());
    assert_eq!(b[12..16], (5u32 | 1 << 31).to_ne_bytes());
    assert_eq!(DivValue::of(&b), checked);
    let vv = VethValue {
        wlr: 11,
        rv_mac: dv.rv_mac,
    };
    assert_eq!(vv.bytes()[..10], b[..10]);

    let ik = InjKey {
        wlr: 11,
        flow: f.reversed(),
    };
    let b = ik.bytes();
    assert_eq!(b[4..8], SRV.octets());
    assert_eq!(b[8..12], DEV.octets());
    assert_eq!(b[12..14], 8080u16.to_be_bytes());
    assert_eq!(InjKey::of(&b), ik);
    assert_eq!(f.reversed().reversed(), f);

    let iv = InjValue {
        peer: Ipv4Addr::new(10, 97, 0, 2),
        vlan: 20,
        dst: [2, 0, 0, 0, 0x0e, 1],
        src: [2, 0, 0, 0, 0x0e, 2],
        vx: 5,
        t: 99,
    };
    let b = iv.bytes();
    assert_eq!(b[..4], [10, 97, 0, 2]);
    assert_eq!(b[8..14], iv.dst);
    assert_eq!(b[14..20], iv.src);
    assert_eq!(InjValue::of(&b), iv);
}

/// The blocks name the peer in the program's name, and the counters have
/// names of their own in the order of their slots.
#[test]
fn the_blocks_and_counters_say_what_they_are() {
    let d = RelayHook::Divert(RelayDivert {
        net: 3,
        peer: Ipv4Addr::new(10, 97, 0, 2),
        trunks: vec![4],
        ports: None,
    });
    assert_eq!(d.token(), "relay=10.97.0.2");
    assert_eq!(RelayHook::Skip.token(), "relay");
    assert!(d.describe().contains("10.97.0.2"));
    let names: std::collections::BTreeSet<&str> = Counter::ALL.iter().map(|c| c.name()).collect();
    assert_eq!(names.len(), Counter::ALL.len());
    for (i, c) in Counter::ALL.iter().enumerate() {
        assert_eq!(*c as usize, i);
    }
}

/// B1 leaves a SYN marked as a test of the breakout check alone: the mark
/// is compared right after the flags, and the frame goes on after the
/// block.
#[test]
fn a_test_of_the_breakout_check_is_never_split() {
    let d = RelayDivert {
        net: 3,
        peer: Ipv4Addr::new(10, 97, 0, 2),
        trunks: vec![4],
        ports: None,
    };
    for access in Access::ALL {
        let mut a = Asm::default();
        let next = a.label();
        let drop = a.label();
        emit_divert(&mut a, access, &d, next, drop);
        a.bind(next);
        a.movi(R0, 42);
        a.exit();
        a.bind(drop);
        a.movi(R0, 2);
        a.exit();
        let insns = a.finish().unwrap();
        let at = insns
            .windows(2)
            .position(|w| {
                w[0].code == LDX | MEM | Size::W as u8
                    && w[0].regs == R6 << 4 | R2
                    && w[0].off == SKB_MARK
                    && w[1].code == JMP | JEQ | K
                    && w[1].regs & 0x0f == R2
                    && w[1].imm == PROBE_MARK
            })
            .expect("B1 compares the mark");
        let to = at + 2 + usize::try_from(insns[at + 1].off).unwrap();
        assert_eq!(
            (insns[to].code, insns[to].imm),
            (ALU64 | MOV | K, 42),
            "{access:?}: on after the block"
        );
    }
}

/// A key of the mirror of the FDBs has the layout B1 builds: the network,
/// the VLAN, the MAC.
#[test]
fn a_key_of_the_fdb_mirror_reads_back() {
    let key = FdbKey {
        net: 7,
        vlan: 20,
        mac: [2, 0, 0, 0, 0x0e, 0x10],
    };
    let b = key.bytes();
    assert_eq!(&b[..4], &7u32.to_ne_bytes());
    assert_eq!(&b[4..6], &20u16.to_ne_bytes());
    assert_eq!(&b[6..], &key.mac);
    assert_eq!(FdbKey::of(&b), key);
}

/// The entries of a split go where there are none, or over those of a
/// split before of the same peer, VLAN, tunnel and veth: not over another
/// peer's, nor over those of a device's connection of this box.
#[test]
fn a_split_goes_only_over_entries_of_its_own() {
    let div = DivValue {
        wlr: 11,
        rv_mac: [2, 0, 0, 0, 0, 1],
        vx: 5,
        check: true,
        other: false,
        t: 1,
    };
    let inj = InjValue {
        peer: Ipv4Addr::new(240, 0, 0, 2),
        vlan: 20,
        dst: [2, 0, 0, 0, 0, 2],
        src: [2, 0, 0, 0, 0, 3],
        vx: 5,
        t: 1,
    };
    assert!(same_split((None, None), &div, &inj));
    let again = (
        DivValue { t: 9, ..div },
        InjValue {
            t: 9,
            dst: [2, 0, 0, 0, 0, 4],
            ..inj
        },
    );
    assert!(same_split((Some(div), Some(inj)), &again.0, &again.1));
    let other = InjValue {
        peer: Ipv4Addr::new(240, 0, 0, 3),
        vx: 6,
        ..inj
    };
    let open = DivValue {
        check: false,
        ..div
    };
    assert!(
        same_split((Some(open), Some(inj)), &again.0, &again.1),
        "over an open one of its own"
    );
    let other_div = DivValue { vx: 6, ..div };
    assert!(
        !same_split((Some(div), Some(inj)), &other_div, &other),
        "another peer's"
    );
    assert!(
        !same_split((None, Some(other)), &div, &inj),
        "another peer's reply"
    );
    let device = DivValue { wlr: 12, ..div };
    assert!(
        !same_split((Some(device), None), &div, &inj),
        "another veth"
    );
}

/// The tests that need a real kernel (see the tests of
/// [`crate::sys::frag`]).
mod in_kernel {
    use std::net::{SocketAddr, SocketAddrV4, SocketAddrV6};
    use std::os::fd::{AsFd as _, FromRawFd as _, OwnedFd};
    use std::time::{Duration, Instant};

    use super::*;
    use crate::relay::LISTEN_PORT;
    use crate::sys::bpf::{restricted, restricted_async, restricted_perfmon};
    use crate::sys::hook::{HookSpec, Mss};
    use crate::sys::netlink::Netlink;
    use crate::sys::relay_net::{self, RelayNs};
    use crate::sys::tc::{Direction, TcOps as _};
    use crate::sys::{BridgeOptions, LinkUpdate, NetOps as _, VlanFlags};

    const PACKET_AUXDATA: libc::c_int = 8;
    const TP_STATUS_VLAN_VALID: u32 = 1 << 4;

    /// The device and the server's router (MACs), a second pair for the
    /// server's side of a split; the peer of the tunnel.
    const D_MAC: [u8; 6] = [2, 0, 0, 0, 0x0e, 1];
    const S_MAC: [u8; 6] = [2, 0, 0, 0, 0x0e, 2];
    const D2_MAC: [u8; 6] = [2, 0, 0, 0, 0x0e, 3];
    const S2_MAC: [u8; 6] = [2, 0, 0, 0, 0x0e, 4];
    /// Another MAC the server may know the second device by.
    const O2_MAC: [u8; 6] = [2, 0, 0, 0, 0x0e, 5];
    const DEV2: Ipv4Addr = Ipv4Addr::new(10, 96, 0, 3);
    const SRV2: Ipv4Addr = Ipv4Addr::new(10, 96, 0, 4);
    const PEER: Ipv4Addr = Ipv4Addr::new(10, 97, 0, 2);
    /// The VLAN with a veth of the relay, one without.
    const VID: u16 = 20;
    const VID_OTHER: u16 = 30;
    const SYN_F: u8 = 0x02;
    const ACK_F: u8 = 0x10;
    const PSH_F: u8 = 0x08;
    /// The options of a device's SYN: MSS 1460, a NOP, the window scale,
    /// SACK permitted, two NOPs.
    const SYN_OPTS: [u8; 12] = [2, 4, 5, 0xb4, 1, 3, 3, 7, 4, 2, 1, 1];
    /// Those of a SYN that asks for a Fast Open cookie.
    const TFO_OPTS: [u8; 8] = [2, 4, 5, 0xb4, 34, 2, 1, 1];

    /// The relay runs on 6.12 and later only (its gates).
    fn relay_kernel() -> bool {
        let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
        let mut v = release
            .split(|c: char| !c.is_ascii_digit())
            .filter_map(|n| n.parse::<u32>().ok());
        (v.next().unwrap_or(0), v.next().unwrap_or(0)) >= (6, 12)
    }

    /// The device and the server of IPv6 (as [`DEV`] and [`SRV`]), those of
    /// the server's side of a split, a device's link-local address.
    const DEV6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x96, 0, 0, 0, 0, 0, 1);
    const SRV6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x96, 0, 0, 0, 0, 0, 2);
    const DEV6_2: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x96, 0, 0, 0, 0, 0, 3);
    const SRV6_2: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x96, 0, 0, 0, 0, 0, 4);
    const DEV6_LL: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);

    /// A TCP segment of IPv4 or IPv6 in a tagged frame.
    #[derive(Debug, Clone)]
    struct Seg {
        vid: u16,
        dst_mac: [u8; 6],
        src_mac: [u8; 6],
        from: SocketAddr,
        to: SocketAddr,
        flags: u8,
        seq: u32,
        ack: u32,
        ttl: u8,
        opts: Vec<u8>,
        data: Vec<u8>,
    }

    fn sum(data: &[u8], mut s: u32) -> u32 {
        for pair in data.chunks(2) {
            s += u32::from(u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)]));
        }
        s
    }

    fn fold(mut s: u32) -> [u8; 2] {
        while s >> 16 != 0 {
            s = (s & 0xffff) + (s >> 16);
        }
        (!u16::try_from(s).unwrap()).to_be_bytes()
    }

    /// The tagged frame of an IPv4 packet of protocol `proto` (checksums
    /// right).
    fn ip_frame(
        vid: u16,
        (dst_mac, src_mac): ([u8; 6], [u8; 6]),
        (from, to): (Ipv4Addr, Ipv4Addr),
        (proto, ttl): (u8, u8),
        l4: &[u8],
    ) -> Vec<u8> {
        let mut f = Vec::new();
        f.extend_from_slice(&dst_mac);
        f.extend_from_slice(&src_mac);
        f.extend_from_slice(&[0x81, 0]);
        f.extend_from_slice(&vid.to_be_bytes());
        f.extend_from_slice(&[8, 0]);
        let total = u16::try_from(20 + l4.len()).unwrap();
        let mut ip = vec![0x45, 0];
        ip.extend_from_slice(&total.to_be_bytes());
        ip.extend_from_slice(&[0, 1, 0x40, 0, ttl, proto, 0, 0]);
        ip.extend_from_slice(&from.octets());
        ip.extend_from_slice(&to.octets());
        let c = fold(sum(&ip, 0));
        ip[10..12].copy_from_slice(&c);
        f.extend_from_slice(&ip);
        let mut l4 = l4.to_vec();
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&from.octets());
        pseudo.extend_from_slice(&to.octets());
        pseudo.extend_from_slice(&[0, proto]);
        pseudo.extend_from_slice(&u16::try_from(l4.len()).unwrap().to_be_bytes());
        let at = if proto == 6 { 16 } else { 6 };
        let c = fold(sum(&l4, sum(&pseudo, 0)));
        l4[at..at + 2].copy_from_slice(&c);
        f.extend_from_slice(&l4);
        f
    }

    /// The tagged frame of an IPv6 packet with the TCP segment `l4`, its
    /// next header `next` (`ext` the extension headers before the TCP
    /// header, the first of them of type `next`), checksum right.
    fn ip6_frame(
        vid: u16,
        (dst_mac, src_mac): ([u8; 6], [u8; 6]),
        (from, to): (Ipv6Addr, Ipv6Addr),
        (next, hops): (u8, u8),
        ext: &[u8],
        l4: &[u8],
    ) -> Vec<u8> {
        let mut f = Vec::new();
        f.extend_from_slice(&dst_mac);
        f.extend_from_slice(&src_mac);
        f.extend_from_slice(&[0x81, 0]);
        f.extend_from_slice(&vid.to_be_bytes());
        f.extend_from_slice(&[0x86, 0xdd]);
        f.extend_from_slice(&[0x60, 0, 0, 0]);
        f.extend_from_slice(&u16::try_from(ext.len() + l4.len()).unwrap().to_be_bytes());
        f.extend_from_slice(&[next, hops]);
        f.extend_from_slice(&from.octets());
        f.extend_from_slice(&to.octets());
        f.extend_from_slice(ext);
        let mut l4 = l4.to_vec();
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&from.octets());
        pseudo.extend_from_slice(&to.octets());
        pseudo.extend_from_slice(&u32::try_from(l4.len()).unwrap().to_be_bytes());
        pseudo.extend_from_slice(&[0, 0, 0, 6]);
        let c = fold(sum(&l4, sum(&pseudo, 0)));
        l4[16..18].copy_from_slice(&c);
        f.extend_from_slice(&l4);
        f
    }

    /// The frame of a segment of IPv6 behind a hop-by-hop header (8 bytes
    /// of padding).
    fn frame_hop_by_hop(s: &Seg) -> Vec<u8> {
        let (SocketAddr::V6(from), SocketAddr::V6(to)) = (s.from, s.to) else {
            panic!("a segment of IPv6");
        };
        ip6_frame(
            s.vid,
            (s.dst_mac, s.src_mac),
            (*from.ip(), *to.ip()),
            (0, s.ttl),
            &[6, 0, 1, 4, 0, 0, 0, 0],
            &tcp_bytes(s),
        )
    }

    fn frame(s: &Seg) -> Vec<u8> {
        let t = tcp_bytes(s);
        match (s.from, s.to) {
            (SocketAddr::V4(from), SocketAddr::V4(to)) => ip_frame(
                s.vid,
                (s.dst_mac, s.src_mac),
                (*from.ip(), *to.ip()),
                (6, s.ttl),
                &t,
            ),
            (SocketAddr::V6(from), SocketAddr::V6(to)) => ip6_frame(
                s.vid,
                (s.dst_mac, s.src_mac),
                (*from.ip(), *to.ip()),
                (6, s.ttl),
                &[],
                &t,
            ),
            _ => panic!("two families"),
        }
    }

    /// The TCP header and data of a segment (its checksum 0).
    fn tcp_bytes(s: &Seg) -> Vec<u8> {
        let mut t = Vec::new();
        t.extend_from_slice(&s.from.port().to_be_bytes());
        t.extend_from_slice(&s.to.port().to_be_bytes());
        t.extend_from_slice(&s.seq.to_be_bytes());
        t.extend_from_slice(&s.ack.to_be_bytes());
        t.push(u8::try_from((20 + s.opts.len()) / 4).unwrap() << 4);
        t.push(s.flags);
        t.extend_from_slice(&64240u16.to_be_bytes());
        t.extend_from_slice(&[0, 0, 0, 0]);
        t.extend_from_slice(&s.opts);
        t.extend_from_slice(&s.data);
        t
    }

    fn udp_frame(vid: u16, from: SocketAddrV4, to: SocketAddrV4) -> Vec<u8> {
        let mut u = Vec::new();
        u.extend_from_slice(&from.port().to_be_bytes());
        u.extend_from_slice(&to.port().to_be_bytes());
        u.extend_from_slice(&16u16.to_be_bytes());
        u.extend_from_slice(&[0, 0]);
        u.extend_from_slice(b"relay v0");
        ip_frame(vid, (S_MAC, D_MAC), (*from.ip(), *to.ip()), (17, 64), &u)
    }

    /// The segment of a tagged frame of TCP over IPv4 or IPv6 (no
    /// extension headers), the MSS it offers.
    fn parse(f: &[u8]) -> Option<(Seg, Option<u16>)> {
        let be = |at: usize| u16::from_be_bytes([f[at], f[at + 1]]);
        let be32 = |at: usize| u32::from_be_bytes([f[at], f[at + 1], f[at + 2], f[at + 3]]);
        if f.len() < 58 || be(12) != 0x8100 {
            return None;
        }
        let ip = |at: usize| Ipv4Addr::new(f[at], f[at + 1], f[at + 2], f[at + 3]);
        let ip6 = |at: usize| {
            let mut a = [0u8; 16];
            a.copy_from_slice(&f[at..at + 16]);
            Ipv6Addr::from(a)
        };
        // Where the TCP header is, the end of the packet, the addresses,
        // the TTL or hop limit.
        let (t, total, from, to, ttl) = match be(16) {
            0x0800 if f[18] == 0x45 && f[27] == 6 => (
                38,
                18 + usize::from(be(20)),
                SocketAddr::V4(SocketAddrV4::new(ip(30), be(38))),
                SocketAddr::V4(SocketAddrV4::new(ip(34), be(40))),
                f[26],
            ),
            0x86dd if f.len() >= 78 && f[18] >> 4 == 6 && f[24] == 6 => (
                58,
                58 + usize::from(be(22)),
                SocketAddr::V6(SocketAddrV6::new(ip6(26), be(58), 0, 0)),
                SocketAddr::V6(SocketAddrV6::new(ip6(42), be(60), 0, 0)),
                f[25],
            ),
            _ => return None,
        };
        let doff = usize::from(f[t + 12] >> 4) * 4;
        let opts = f[t + 20..t + doff].to_vec();
        let mut mss = None;
        let mut i = 0;
        while i + 1 < opts.len() {
            match opts[i] {
                0 => break,
                1 => i += 1,
                k => {
                    if k == 2 && i + 3 < opts.len() {
                        mss = Some(u16::from_be_bytes([opts[i + 2], opts[i + 3]]));
                    }
                    i += usize::from(opts[i + 1]).max(2);
                }
            }
        }
        let mut src_mac = [0; 6];
        src_mac.copy_from_slice(&f[6..12]);
        let mut dst_mac = [0; 6];
        dst_mac.copy_from_slice(&f[..6]);
        Some((
            Seg {
                vid: be(14) & 0x0fff,
                dst_mac,
                src_mac,
                from,
                to,
                flags: f[t + 13],
                seq: be32(t + 4),
                ack: be32(t + 8),
                ttl,
                opts,
                data: f[t + doff..total.min(f.len())].to_vec(),
            },
            mss,
        ))
    }

    /// A packet socket on the interface `index` (the tags in the metadata).
    #[allow(unsafe_code)]
    fn socket(index: u32) -> OwnedFd {
        // SAFETY: plain socket calls; results checked.
        unsafe {
            let fd = libc::socket(
                libc::AF_PACKET,
                libc::SOCK_RAW,
                i32::from((libc::ETH_P_ALL as u16).to_be()),
            );
            assert!(fd >= 0, "socket");
            let on: libc::c_int = 1;
            let rc = libc::setsockopt(
                fd,
                libc::SOL_PACKET,
                PACKET_AUXDATA,
                (&raw const on).cast(),
                4,
            );
            assert_eq!(rc, 0, "PACKET_AUXDATA");
            let rc = libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_TIMESTAMPNS,
                (&raw const on).cast(),
                4,
            );
            assert_eq!(rc, 0, "SO_TIMESTAMPNS");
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

    #[allow(unsafe_code)]
    fn send(fd: &OwnedFd, frame: &[u8]) {
        // SAFETY: `frame` lives for the call.
        let n = unsafe { libc::send(fd.as_raw_fd(), frame.as_ptr().cast(), frame.len(), 0) };
        assert_eq!(usize::try_from(n).ok(), Some(frame.len()), "send");
    }

    /// The incoming frames within the timeout (see [`arrivals`]).
    fn received(fd: &OwnedFd) -> Vec<Vec<u8>> {
        arrivals(fd).into_iter().map(|(_, f)| f).collect()
    }

    /// The incoming frames until none came for the timeout, each with the
    /// kernel's time of its arrival and with the tag in its metadata put
    /// back in. Other frames on the link (the kernel's neighbour discovery)
    /// make it last longer, by chance more than a second.
    #[allow(unsafe_code)]
    fn arrivals(fd: &OwnedFd) -> Vec<(Duration, Vec<u8>)> {
        let mut out = Vec::new();
        loop {
            let mut buf = vec![0u8; 70_000];
            let mut ctl = [0u64; 16];
            // SAFETY: plain old data.
            let mut from: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
            let mut iov = libc::iovec {
                iov_base: buf.as_mut_ptr().cast(),
                iov_len: buf.len(),
            };
            // SAFETY: every buffer lives for the call, with its length.
            let (n, vlan, at) = unsafe {
                let mut msg: libc::msghdr = std::mem::zeroed();
                msg.msg_name = (&raw mut from).cast();
                msg.msg_namelen = std::mem::size_of::<libc::sockaddr_ll>() as u32;
                msg.msg_iov = &raw mut iov;
                msg.msg_iovlen = 1;
                msg.msg_control = ctl.as_mut_ptr().cast();
                msg.msg_controllen = std::mem::size_of_val(&ctl) as _;
                let n = libc::recvmsg(fd.as_raw_fd(), &raw mut msg, 0);
                let (mut vlan, mut at) = (None, Duration::ZERO);
                let mut c = libc::CMSG_FIRSTHDR(&raw const msg);
                while !c.is_null() {
                    if (*c).cmsg_level == libc::SOL_PACKET && (*c).cmsg_type == PACKET_AUXDATA {
                        let d = libc::CMSG_DATA(c).cast::<u32>();
                        let status = d.read_unaligned();
                        let tci = d.add(4).cast::<u16>().read_unaligned();
                        if status & TP_STATUS_VLAN_VALID != 0 {
                            vlan = Some(tci);
                        }
                    }
                    if (*c).cmsg_level == libc::SOL_SOCKET
                        && (*c).cmsg_type == libc::SCM_TIMESTAMPNS
                    {
                        let t = libc::CMSG_DATA(c).cast::<libc::timespec>().read_unaligned();
                        at = Duration::new(t.tv_sec as u64, t.tv_nsec as u32);
                    }
                    c = libc::CMSG_NXTHDR(&raw const msg, c);
                }
                (n, vlan, at)
            };
            let Ok(len) = usize::try_from(n) else { break };
            if from.sll_pkttype == libc::PACKET_OUTGOING {
                continue;
            }
            buf.truncate(len);
            if let Some(tci) = vlan {
                let [high, low] = tci.to_be_bytes();
                buf.splice(12..12, [0x81, 0, high, low]);
            }
            assert!(!at.is_zero(), "the time of a frame");
            out.push((at, buf));
        }
        out
    }

    /// The segments among `arrivals` from `from` to `to` that `wanted`
    /// takes, the first and what came within 500 ms after it: a second copy
    /// comes at once, while the kernel repeats a segment without an answer
    /// a second later.
    fn at_once(
        arrivals: &[(Duration, Vec<u8>)],
        from: SocketAddr,
        to: SocketAddr,
        wanted: impl Fn(&Seg) -> bool,
    ) -> Vec<(Seg, Option<u16>)> {
        let found: Vec<_> = arrivals
            .iter()
            .filter_map(|(at, f)| Some((*at, parse(f)?)))
            .filter(|(_, (s, _))| s.from == from && s.to == to && wanted(s))
            .collect();
        let Some(&(first, _)) = found.first() else {
            return Vec::new();
        };
        found
            .into_iter()
            .filter(|(at, _)| at.saturating_sub(first) < Duration::from_millis(500))
            .map(|(_, s)| s)
            .collect()
    }

    /// The segments among `frames` from `from` to `to`.
    fn segs(frames: &[Vec<u8>], from: SocketAddr, to: SocketAddr) -> Vec<(Seg, Option<u16>)> {
        frames
            .iter()
            .filter_map(|f| parse(f))
            .filter(|(s, _)| s.from == from && s.to == to)
            .collect()
    }

    /// Waits up to 3 s for `events` on `fd`.
    #[allow(unsafe_code)]
    fn wait(fd: &OwnedFd, events: libc::c_short) -> bool {
        let mut p = libc::pollfd {
            fd: fd.as_raw_fd(),
            events,
            revents: 0,
        };
        // SAFETY: one `pollfd` that lives for the call.
        unsafe { libc::poll(&raw mut p, 1, 3000) == 1 }
    }

    /// The next connection of `listener` (non-blocking).
    #[allow(unsafe_code)]
    fn accept(listener: &OwnedFd) -> Option<OwnedFd> {
        if !wait(listener, libc::POLLIN) {
            return None;
        }
        // SAFETY: an open listener; no address asked for.
        let fd = unsafe {
            libc::accept4(
                listener.as_raw_fd(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                libc::SOCK_CLOEXEC,
            )
        };
        // SAFETY: just accepted, owned by nobody else.
        (fd >= 0).then(|| unsafe { OwnedFd::from_raw_fd(fd) })
    }

    /// The local or the remote address of a TCP socket (of IPv6 without
    /// flow label and scope).
    #[allow(unsafe_code)]
    fn address(fd: &OwnedFd, peer: bool) -> SocketAddr {
        // SAFETY: plain old data; the address lives for the call, with its
        // size; read as the family it says it is.
        unsafe {
            let mut a: libc::sockaddr_storage = std::mem::zeroed();
            let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            let rc = if peer {
                libc::getpeername(fd.as_raw_fd(), (&raw mut a).cast(), &raw mut len)
            } else {
                libc::getsockname(fd.as_raw_fd(), (&raw mut a).cast(), &raw mut len)
            };
            assert_eq!(rc, 0, "the address of a socket");
            if i32::from(a.ss_family) == libc::AF_INET6 {
                let a = (&raw const a).cast::<libc::sockaddr_in6>().read();
                SocketAddr::V6(SocketAddrV6::new(
                    Ipv6Addr::from(a.sin6_addr.s6_addr),
                    u16::from_be(a.sin6_port),
                    0,
                    0,
                ))
            } else {
                let a = (&raw const a).cast::<libc::sockaddr_in>().read();
                SocketAddr::V4(SocketAddrV4::new(
                    Ipv4Addr::from(a.sin_addr.s_addr.to_ne_bytes()),
                    u16::from_be(a.sin_port),
                ))
            }
        }
    }

    #[allow(unsafe_code)]
    fn read_some(fd: &OwnedFd) -> Vec<u8> {
        assert!(wait(fd, libc::POLLIN), "nothing to read");
        let mut buf = [0u8; 256];
        // SAFETY: `buf` lives for the call, with its length.
        let n = unsafe { libc::read(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
        buf[..usize::try_from(n).unwrap_or(0)].to_vec()
    }

    #[allow(unsafe_code)]
    fn write_all(fd: &OwnedFd, data: &[u8]) {
        // SAFETY: `data` lives for the call, with its length.
        let n = unsafe { libc::write(fd.as_raw_fd(), data.as_ptr().cast(), data.len()) };
        assert_eq!(usize::try_from(n).ok(), Some(data.len()), "write");
    }

    /// Connects the non-blocking socket `fd` to `to` (it goes on in the
    /// background).
    #[allow(unsafe_code)]
    fn connect_start(fd: &OwnedFd, to: SocketAddr) {
        // SAFETY: plain old data.
        let mut a: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
        let len = match to {
            SocketAddr::V4(to) => {
                let v4 = libc::sockaddr_in {
                    sin_family: libc::AF_INET as libc::sa_family_t,
                    sin_port: to.port().to_be(),
                    sin_addr: libc::in_addr {
                        s_addr: u32::from_ne_bytes(to.ip().octets()),
                    },
                    sin_zero: [0; 8],
                };
                // SAFETY: the smaller address into the larger.
                unsafe { (&raw mut a).cast::<libc::sockaddr_in>().write(v4) };
                std::mem::size_of::<libc::sockaddr_in>()
            }
            SocketAddr::V6(to) => {
                a.sin6_family = libc::AF_INET6 as libc::sa_family_t;
                a.sin6_port = to.port().to_be();
                a.sin6_addr.s6_addr = to.ip().octets();
                std::mem::size_of::<libc::sockaddr_in6>()
            }
        };
        // SAFETY: the address lives for the call, with its size.
        let rc = unsafe {
            libc::connect(
                fd.as_raw_fd(),
                (&raw const a).cast(),
                libc::socklen_t::try_from(len).unwrap(),
            )
        };
        let e = std::io::Error::last_os_error();
        assert!(
            rc == 0 || e.raw_os_error() == Some(libc::EINPROGRESS),
            "connect: {e}"
        );
    }

    #[allow(unsafe_code)]
    fn so_error(fd: &OwnedFd) -> i32 {
        let mut v: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: the value lives for the call, with its size.
        unsafe {
            libc::getsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                (&raw mut v).cast(),
                &raw mut len,
            );
        }
        v
    }

    async fn index(net: &Netlink, name: &str) -> Option<u32> {
        net.links()
            .await
            .unwrap()
            .into_iter()
            .find(|l| l.name == name)
            .map(|l| l.index)
    }

    async fn up(net: &Netlink, index: u32) {
        let update = LinkUpdate {
            up: Some(true),
            ..LinkUpdate::default()
        };
        net.update_link(index, &update).await.unwrap();
    }

    /// The counters now, by name.
    fn counters(maps: &RelayMaps) -> Vec<u64> {
        maps.counters().unwrap()
    }

    fn delta(before: &[u64], after: &[u64], c: Counter) -> u64 {
        after[c as usize] - before[c as usize]
    }

    /// What the tests of a device's connection run on (see
    /// [`a_device_s_connection_ends_in_the_relay_and_the_rest_passes`]).
    struct Bench {
        br: u32,
        t0: u32,
        t1: u32,
        x0: u32,
        x1: u32,
        v: relay_net::Veth,
        maps: Arc<RelayMaps>,
    }

    /// The bridge, its trunk port and its tunnel's port with B1 and B2,
    /// the relay's veth of VLAN 20 in the namespace (its rules and routes,
    /// of IPv6 too where the namespace has it), the peer ready (of IPv4),
    /// the server's MAC behind the tunnel.
    async fn bench(net: &Netlink, inner: &Netlink, ns: &RelayNs) -> Bench {
        for name in ["wlrt0", "wlrx0", "wlrbr", "wlr0"] {
            if let Some(i) = index(net, name).await {
                let _ = net.delete_link(i).await;
            }
        }
        net.create_veth("wlrt0", "wlrt1", [2, 0, 0, 0, 0x0e, 0x10])
            .await
            .unwrap();
        net.create_veth("wlrx0", "wlrx1", [2, 0, 0, 0, 0x0e, 0x11])
            .await
            .unwrap();
        let options = BridgeOptions {
            vlan_filtering: true,
            stp: false,
            default_pvid: 0,
            nf_call: false,
            vlan_stats: false,
        };
        net.create_bridge("wlrbr", &options).await.unwrap();
        let br = index(net, "wlrbr").await.unwrap();
        let [t0, t1, x0, x1] = [
            index(net, "wlrt0").await.unwrap(),
            index(net, "wlrt1").await.unwrap(),
            index(net, "wlrx0").await.unwrap(),
            index(net, "wlrx1").await.unwrap(),
        ];
        for port in [t0, x0] {
            let update = LinkUpdate {
                master: Some(Some(br)),
                ..LinkUpdate::default()
            };
            net.update_link(port, &update).await.unwrap();
            net.add_vlans(
                port,
                false,
                &[(VID, VlanFlags::TAGGED), (VID_OTHER, VlanFlags::TAGGED)],
            )
            .await
            .unwrap();
        }
        for link in [t0, t1, x0, x1, br] {
            up(net, link).await;
        }

        // B1 and B2 on the tunnel's port, as the daemon puts them there.
        net.add_clsact(x0).await.unwrap();
        let out = HookSpec {
            relay: Some(RelayHook::Divert(RelayDivert {
                net: br,
                peer: PEER,
                trunks: vec![t0],
                ports: None,
            })),
            flow_hash: true,
            ..HookSpec::new(Direction::Egress)
        };
        net.set_hook(x0, &out).await.unwrap();
        let into = HookSpec {
            relay: Some(RelayHook::Skip),
            mss: Some(Mss { v4: 1200, v6: 1180 }),
            ..HookSpec::new(Direction::Ingress)
        };
        net.set_hook(x0, &into).await.unwrap();

        // The relay's side.
        let maps = kernel_maps().unwrap();
        relay_net::prepare(inner, ns.ipv6()).await.unwrap();
        let v = relay_net::add_veth(net, inner, ns, 0, 1500).await.unwrap();
        maps.set_veth(
            VethKey { net: br, vlan: VID },
            VethValue {
                wlr: v.wlr,
                rv_mac: v.rv_mac,
            },
        )
        .unwrap();
        maps.set_ready(PEER, now_ns() + 600_000_000_000).unwrap();
        // The server's MAC behind the tunnel (the daemon's mirror of
        // the FDB).
        maps.set_fdb(
            FdbKey {
                net: br,
                vlan: VID,
                mac: S_MAC,
            },
            x0,
        )
        .unwrap();
        Bench {
            br,
            t0,
            t1,
            x0,
            x1,
            v,
            maps,
        }
    }

    /// B3 and B4 pass the verifier of the running kernel in both variants
    /// (the direct one with `CAP_PERFMON` where it needs it), with only
    /// the capabilities of the service.
    #[test]
    #[ignore = "needs CAP_BPF"]
    fn the_kernel_takes_the_relay_s_own_programs() {
        if !relay_kernel() {
            eprintln!("the relay needs 6.12 or later: the test skipped");
            return;
        }
        let maps = restricted(RelayMaps::create).unwrap();
        let direct_without = restricted(crate::sys::bpf::probe_direct).is_ok();
        for access in Access::ALL {
            for (what, mut insns) in [
                ("inject", inject_program(access).unwrap()),
                ("assign", assign_program(access, LISTEN_PORT).unwrap()),
            ] {
                set_maps(
                    &mut insns,
                    &[
                        (MAP_RL_INJ, maps.fds().inj.as_raw_fd()),
                        (MAP_RL_INJ6, maps.fds().inj6.as_raw_fd()),
                        (MAP_RL_CNT, maps.fds().cnt.as_raw_fd()),
                    ],
                )
                .unwrap();
                let load = || crate::sys::bpf::load(&insns, "test_relay");
                let got = if access == Access::Direct && !direct_without {
                    restricted_perfmon(load)
                } else {
                    restricted(load)
                };
                if let Err(e) = got {
                    panic!("{what} {access:?}: {e}");
                }
            }
        }
    }

    /// The server's side writes the entries of a split where there are
    /// none, or over those of a split before of the same peer; where
    /// another peer's split has them, nothing of it. (The maps only: any
    /// kernel.)
    #[test]
    #[ignore = "needs CAP_BPF"]
    fn a_split_writes_no_entries_over_another_flow() {
        let maps = restricted(RelayMaps::create).unwrap();
        let f = flow();
        let dk = DivKey {
            net: 7,
            vlan: 20,
            flow: f,
        };
        let ik = InjKey {
            wlr: 11,
            flow: f.reversed(),
        };
        let keys = FlowKeys::V4(dk, ik);
        let div = |vx, t| DivValue {
            wlr: 11,
            rv_mac: [2, 0, 0, 0, 0, 1],
            vx,
            check: true,
            other: false,
            t,
        };
        let inj = |peer, vx, t| InjValue {
            peer,
            vlan: 20,
            dst: [2, 0, 0, 0, 0, 2],
            src: [2, 0, 0, 0, 0, 3],
            vx,
            t,
        };
        let (a, b) = (Ipv4Addr::new(240, 0, 0, 2), Ipv4Addr::new(240, 0, 0, 3));
        maps.add_flow_keys(&keys, &div(5, 1), &inj(a, 5, 1))
            .unwrap();
        assert!(
            maps.add_flow_keys(&keys, &div(6, 2), &inj(b, 6, 2))
                .is_err(),
            "another peer's split"
        );
        assert_eq!(maps.div_of(&dk).unwrap(), Some(div(5, 1)));
        assert_eq!(maps.inj_of(&ik).unwrap(), Some(inj(a, 5, 1)));
        maps.add_flow_keys(&keys, &div(5, 3), &inj(a, 5, 3))
            .unwrap();
        assert_eq!(maps.div_of(&dk).unwrap(), Some(div(5, 3)), "its own again");
        assert_eq!(maps.inj_of(&ik).unwrap(), Some(inj(a, 5, 3)));
        // Open: checked no more, but only the entry this split wrote.
        assert!(maps.opened(&keys, &div(5, 1)).is_err(), "one before it");
        assert_eq!(maps.div_of(&dk).unwrap(), Some(div(5, 3)));
        maps.opened(&keys, &div(5, 3)).unwrap();
        let open = DivValue {
            check: false,
            ..div(5, 3)
        };
        assert_eq!(maps.div_of(&dk).unwrap(), Some(open));
    }

    /// The devices whose connections go past the relay: a new one takes the
    /// place of the one that would go first where the map is full, and they
    /// go when their time is over. (The map only: any kernel.)
    #[test]
    #[ignore = "needs CAP_BPF"]
    fn the_devices_past_the_relay_are_bounded_and_go_in_time() {
        let maps = restricted(RelayMaps::create).unwrap();
        let key = |n: u32| {
            let [_, _, a, b] = n.to_be_bytes();
            FdbKey {
                net: 7,
                vlan: 20,
                mac: [2, 0, 0, 0, a, b],
            }
        };
        for n in 0..PAST_MAX {
            assert!(maps.set_past(key(n), u64::from(1000 + n)).unwrap());
        }
        assert!(!maps.set_past(key(0), 5000).unwrap(), "there already");
        assert!(maps.set_past(key(PAST_MAX), 6000).unwrap());
        let mut past = maps.past().unwrap();
        past.sort_by_key(|(_, until)| *until);
        assert_eq!(past.len(), PAST_MAX as usize);
        assert_eq!(past[0], (key(2), 1002), "the first to go went");
        assert_eq!(
            past[past.len() - 2..],
            [(key(0), 5000), (key(PAST_MAX), 6000)]
        );
        maps.sweep_past(5000).unwrap();
        assert_eq!(maps.past().unwrap(), [(key(PAST_MAX), 6000)]);
        maps.sweep_past(u64::MAX).unwrap();
        assert_eq!(maps.past().unwrap(), []);
    }

    /// A bridge with a trunk port (`wlrt0`, VLANs 20 and 30 tagged) and a
    /// port as a tunnel's (`wlrx0`, the same; B1 with the hash of the flows
    /// on its way out, B2 and an MSS clamping to 1200 on its way in), the
    /// relay's namespace with the veth of VLAN 20 (B3, B4, the listener),
    /// all made by the product's code with only the capabilities of the
    /// service (the namespace before, with `CAP_SYS_ADMIN`, as the daemon
    /// makes it). A device's SYN through the trunk port does not go into
    /// the tunnel: the listener takes it, and the SYN-ACK goes back to the
    /// device in VLAN 20, from the server's MAC, with the listener's MSS
    /// (B2 skips the clamping); the SYN again gets a SYN-ACK again (no
    /// second split); the ACK and the data of both ways go between device
    /// and relay only. A SYN with a TTL below 32, one that asks for a Fast
    /// Open cookie, an ACK of no flow of the relay, UDP, a SYN of a VLAN
    /// without a veth and one while the peer is not ready all go into the
    /// tunnel as they were. The server's side of a split (the daemon's
    /// entries, an onward socket as the device): its SYN leaves through
    /// the trunk port as the device's, and the server's SYN-ACK comes back
    /// to the socket, which connects; one to another MAC than the device's
    /// goes into the tunnel instead, until the connection is open. The SYN
    /// of a device whose connections go past the relay does so too. The
    /// listener's own port is in the way
    /// of neither side: not as the port of the device, not as the server's.
    #[test]
    #[ignore = "needs CAP_NET_ADMIN, CAP_NET_RAW, CAP_BPF and CAP_SYS_ADMIN"]
    fn a_device_s_connection_ends_in_the_relay_and_the_rest_passes() {
        if !relay_kernel() {
            eprintln!("the relay needs 6.12 or later: the test skipped");
            return;
        }
        let ns = RelayNs::spawn().expect("the relay's namespace (CAP_SYS_ADMIN)");
        if !ns.notes().is_empty() {
            eprintln!("settings of the namespace not made: {:?}", ns.notes());
        }
        let ns = &ns;
        restricted_async(|| async move {
            let net = Netlink::connect().unwrap();
            let inner = ns.netlink(tokio::runtime::Handle::current()).unwrap();
            let Bench {
                br,
                t0,
                t1,
                x0,
                x1,
                v,
                maps,
            } = bench(&net, &inner, ns).await;
            let inject = load_inject(&maps).unwrap();
            let assign = load_assign(&maps, LISTEN_PORT).unwrap();
            let _b3 = relay_net::attach_inject(v.wlr, inject.as_fd()).unwrap();
            let _b4 = relay_net::attach_assign(ns, v.rv, &assign).unwrap();
            let listener = relay_net::listen(ns, 0).unwrap();
            let before = counters(&maps);

            let dev = socket(t1);
            let tun = socket(x1);
            let at = |ip: Ipv4Addr, port: u16| SocketAddr::V4(SocketAddrV4::new(ip, port));
            // UDP goes into the tunnel as it was (and the bridge forwards).
            let udp = udp_frame(VID, SocketAddrV4::new(DEV, 5353), SocketAddrV4::new(SRV, 9));
            let mut through = false;
            for _ in 0..20 {
                send(&dev, &udp);
                if received(&tun).contains(&udp) {
                    through = true;
                    break;
                }
            }
            assert!(through, "UDP through the bridge into the tunnel, untouched");

            // A device's SYN: the relay's SYN-ACK, nothing into the tunnel.
            let (d, s) = (at(DEV, 40000), at(SRV, 8080));
            let syn = Seg {
                vid: VID,
                dst_mac: S_MAC,
                src_mac: D_MAC,
                from: d,
                to: s,
                flags: SYN_F,
                seq: 1000,
                ack: 0,
                ttl: 64,
                opts: SYN_OPTS.to_vec(),
                data: Vec::new(),
            };
            send(&dev, &frame(&syn));
            let synacks = at_once(&arrivals(&dev), s, d, |_| true);
            assert_eq!(synacks.len(), 1, "one SYN-ACK: {synacks:?}");
            let (synack, mss) = &synacks[0];
            assert_eq!(synack.flags, SYN_F | ACK_F);
            assert_eq!(synack.ack, 1001);
            assert_eq!(synack.vid, VID, "the device's VLAN");
            assert_eq!(
                (synack.dst_mac, synack.src_mac),
                (D_MAC, S_MAC),
                "to the device from the server's MAC"
            );
            assert_eq!(*mss, Some(1460), "the listener's MSS, not clamped");
            let in_tunnel = received(&tun);
            assert!(
                segs(&in_tunnel, d, s).is_empty(),
                "the SYN is not in the tunnel"
            );
            let now = counters(&maps);
            assert_eq!(delta(&before, &now, Counter::Split), 1, "{now:?}");
            assert_eq!(delta(&before, &now, Counter::AssignOk), 1, "{now:?}");
            assert!(
                maps.div_of(&DivKey {
                    net: br,
                    vlan: VID,
                    flow: Flow {
                        saddr: DEV,
                        daddr: SRV,
                        sport: 40000,
                        dport: 8080
                    }
                })
                .unwrap()
                .is_some_and(|e| e.wlr == v.wlr && e.vx == x0 && e.rv_mac == v.rv_mac)
            );
            let reply = maps
                .inj_of(&InjKey {
                    wlr: v.wlr,
                    flow: Flow {
                        saddr: SRV,
                        daddr: DEV,
                        sport: 8080,
                        dport: 40000,
                    },
                })
                .unwrap()
                .unwrap();
            assert_eq!(
                (reply.peer, reply.vlan, reply.dst, reply.src, reply.vx),
                (PEER, VID, D_MAC, S_MAC, x0)
            );

            // The SYN again: the SYN-ACK again, no second split.
            send(&dev, &frame(&syn));
            let again = segs(&received(&dev), s, d);
            assert!(
                again
                    .iter()
                    .any(|(a, _)| a.flags == SYN_F | ACK_F && a.seq == synack.seq),
                "a SYN-ACK for the SYN again: {again:?}"
            );
            let now = counters(&maps);
            assert_eq!(delta(&before, &now, Counter::Split), 1, "{now:?}");
            assert_eq!(delta(&before, &now, Counter::SynDup), 0, "{now:?}");

            // The ACK: the connection.
            let ack = Seg {
                flags: ACK_F,
                seq: 1001,
                ack: synack.seq.wrapping_add(1),
                opts: Vec::new(),
                ..syn.clone()
            };
            send(&dev, &frame(&ack));
            let conn = accept(&listener).expect("the relay accepts the device's connection");
            assert_eq!(address(&conn, false), s, "as the server");
            assert_eq!(address(&conn, true), d, "from the device");

            // Data both ways, none of it in the tunnel.
            let data = Seg {
                flags: ACK_F | PSH_F,
                data: b"hello".to_vec(),
                ..ack.clone()
            };
            send(&dev, &frame(&data));
            assert_eq!(read_some(&conn), b"hello");
            write_all(&conn, b"world");
            let mut got = Vec::new();
            let start = Instant::now();
            while got.is_empty() && start.elapsed() < Duration::from_secs(3) {
                got = at_once(&arrivals(&dev), s, d, |a| !a.data.is_empty());
            }
            assert_eq!(got.len(), 1, "the relay's data to the device: {got:?}");
            assert_eq!(got[0].0.data, b"world");
            assert_eq!(
                (got[0].0.vid, got[0].0.dst_mac, got[0].0.src_mac),
                (VID, D_MAC, S_MAC)
            );
            let in_tunnel = received(&tun);
            assert!(
                segs(&in_tunnel, d, s).is_empty() && segs(&in_tunnel, s, d).is_empty(),
                "nothing of the connection in the tunnel"
            );

            // The rest passes into the tunnel as it was.
            let other = |sport: u16, f: &dyn Fn(&mut Seg)| {
                let mut seg = Seg {
                    from: at(DEV, sport),
                    ..syn.clone()
                };
                f(&mut seg);
                frame(&seg)
            };
            let before_rest = counters(&maps);
            let rest = [
                ("a TTL below 32", other(40001, &|s| s.ttl = 16)),
                (
                    "a Fast Open cookie",
                    other(40002, &|s| s.opts = TFO_OPTS.to_vec()),
                ),
                (
                    "an ACK of no flow",
                    other(40003, &|s| {
                        s.flags = ACK_F;
                        s.ack = 77;
                        s.opts = Vec::new();
                    }),
                ),
                (
                    "a VLAN without a veth",
                    other(40004, &|s| s.vid = VID_OTHER),
                ),
                (
                    "a destination MAC not behind the tunnel (a flood)",
                    other(40006, &|s| s.dst_mac = [2, 0, 0, 0, 0x0e, 0x99]),
                ),
            ];
            for (what, f) in &rest {
                send(&dev, f);
                assert!(
                    received(&tun).contains(f),
                    "{what}: into the tunnel as it was"
                );
            }
            maps.clear_ready(PEER).unwrap();
            let unready = other(40005, &|_| {});
            send(&dev, &unready);
            assert!(
                received(&tun).contains(&unready),
                "a SYN while the peer is not ready: into the tunnel as it was"
            );
            maps.set_ready(PEER, now_ns() + 600_000_000_000).unwrap();
            let now = counters(&maps);
            assert_eq!(delta(&before_rest, &now, Counter::NoVeth), 1, "{now:?}");
            assert_eq!(delta(&before_rest, &now, Counter::NotReady), 1, "{now:?}");
            assert_eq!(delta(&before_rest, &now, Counter::Flood), 1, "{now:?}");
            assert_eq!(delta(&before_rest, &now, Counter::Split), 0, "{now:?}");
            // A device whose connections go past the relay, until its time is
            // over: of its MAC and VLAN only.
            let past = |mac, vlan, until| {
                maps.set_past(FdbKey { net: br, vlan, mac }, until).unwrap();
            };
            let far = now_ns() + 600_000_000_000;
            past(D2_MAC, VID, far);
            past(D_MAC, VID_OTHER, far);
            past(D_MAC, VID, far);
            let beside = other(40008, &|_| {});
            send(&dev, &beside);
            assert!(
                received(&tun).contains(&beside),
                "a SYN of a device past the relay: into the tunnel as it was"
            );
            let now = counters(&maps);
            assert_eq!(delta(&before_rest, &now, Counter::Past), 1, "{now:?}");
            assert_eq!(delta(&before_rest, &now, Counter::Split), 0, "{now:?}");
            past(D_MAC, VID, now_ns());

            // A device's SYN to the port the listener itself has: as any
            // other.
            let (d1, s1) = (at(DEV, 40007), at(SRV, LISTEN_PORT));
            send(
                &dev,
                &frame(&Seg {
                    from: d1,
                    to: s1,
                    ..syn.clone()
                }),
            );
            let own = segs(&received(&dev), s1, d1);
            assert!(
                own.iter().any(|(a, _)| a.flags == SYN_F | ACK_F),
                "a SYN-ACK from port {LISTEN_PORT}: {own:?}"
            );

            // The server's side: the daemon's entries, the onward socket; the
            // device's port is the one the listener has, which is in the way
            // of no device.
            let (d2, s2) = (at(DEV2, LISTEN_PORT), at(SRV2, 8080));
            let t = now_ns();
            let key2 = DivKey {
                net: br,
                vlan: VID,
                flow: Flow {
                    saddr: SRV2,
                    daddr: DEV2,
                    sport: 8080,
                    dport: LISTEN_PORT,
                },
            };
            let div2 = DivValue {
                wlr: v.wlr,
                rv_mac: v.rv_mac,
                vx: x0,
                check: true,
                other: false,
                t,
            };
            let back2 = InjKey {
                wlr: v.wlr,
                flow: key2.flow.reversed(),
            };
            let keys2 = FlowKeys::V4(key2, back2);
            maps.add_flow_keys(
                &keys2,
                &div2,
                &InjValue {
                    peer: PEER,
                    vlan: VID,
                    dst: S2_MAC,
                    src: D2_MAC,
                    vx: x0,
                    t,
                },
            )
            .unwrap();
            let onward = relay_net::onward_socket(ns, 0, d2).unwrap();
            connect_start(&onward, s2);
            let out = at_once(&arrivals(&dev), d2, s2, |_| true);
            assert_eq!(out.len(), 1, "the onward SYN at the server: {out:?}");
            let (osyn, _) = &out[0];
            assert_eq!(osyn.flags, SYN_F);
            assert_eq!(
                (osyn.vid, osyn.dst_mac, osyn.src_mac),
                (VID, S2_MAC, D2_MAC),
                "in the VLAN, to the server, as the device"
            );
            let synack2 = Seg {
                vid: VID,
                dst_mac: D2_MAC,
                src_mac: S2_MAC,
                from: s2,
                to: d2,
                flags: SYN_F | ACK_F,
                seq: 5000,
                ack: osyn.seq.wrapping_add(1),
                ttl: 64,
                opts: vec![2, 4, 5, 0xb4],
                data: Vec::new(),
            };
            // The server answers another MAC than the device's: into the
            // tunnel as it was, and the entry says so.
            let elsewhere = frame(&Seg {
                dst_mac: O2_MAC,
                ..synack2.clone()
            });
            send(&dev, &elsewhere);
            assert!(
                received(&tun).contains(&elsewhere),
                "an answer to another MAC: into the tunnel as it was"
            );
            let entry = || maps.div_keys_of(&keys2).unwrap().unwrap();
            assert_eq!(
                entry(),
                DivValue {
                    other: true,
                    ..div2
                }
            );
            let quiet = segs(&received(&dev), d2, s2);
            assert!(
                quiet.iter().all(|(a, _)| a.flags == SYN_F),
                "the onward socket has no answer: {quiet:?}"
            );
            send(&dev, &frame(&synack2));
            assert!(wait(&onward, libc::POLLOUT), "the onward socket connects");
            assert_eq!(so_error(&onward), 0, "the onward socket connects");
            let acks = segs(&received(&dev), d2, s2);
            assert!(
                acks.iter()
                    .any(|(a, _)| a.flags & ACK_F != 0 && a.ack == 5001),
                "its ACK at the server: {acks:?}"
            );
            assert!(
                segs(&received(&tun), s2, d2).is_empty(),
                "the server's SYN-ACK is not in the tunnel"
            );
            // Open, a MAC the server changes to is no matter.
            maps.opened(&keys2, &entry()).unwrap();
            let open = DivValue {
                check: false,
                ..div2
            };
            assert_eq!(entry(), open);
            send(
                &dev,
                &frame(&Seg {
                    dst_mac: O2_MAC,
                    flags: ACK_F | PSH_F,
                    seq: 5001,
                    opts: Vec::new(),
                    data: b"moved".to_vec(),
                    ..synack2.clone()
                }),
            );
            assert_eq!(read_some(&onward), b"moved");
            assert_eq!(entry(), open);

            let now = counters(&maps);
            eprintln!(
                "counters: {}",
                Counter::ALL
                    .iter()
                    .map(|c| format!("{} {}", c.name(), delta(&before, &now, *c)))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            assert_eq!(delta(&before, &now, Counter::InjMiss), 0, "{now:?}");
            assert_eq!(delta(&before, &now, Counter::OtherVx), 0, "{now:?}");
            assert_eq!(delta(&before, &now, Counter::OtherMac), 1, "{now:?}");
            assert_eq!(delta(&before, &now, Counter::AssignMiss), 0, "{now:?}");

            drop((conn, onward, listener));
            relay_net::remove_veth(&net, v.wlr, Some(&inner), 0).await;
            for link in [br, t0, x0] {
                net.delete_link(link).await.unwrap();
            }
        });
    }

    /// The same for a device's connection of IPv6 (unique local addresses):
    /// its SYN through the trunk port ends in the listener of IPv6 (the
    /// SYN-ACK back to the device in its VLAN from the server's MAC), the
    /// entries of IPv6 name the veth and the tunnel, the SYN again gets a
    /// SYN-ACK again, the data of both ways goes between device and relay
    /// only. A SYN with a hop limit below 32, one from a link-local
    /// address, one behind a hop-by-hop header and one while the peer is
    /// ready for IPv4 only go into the tunnel as they were. The server's
    /// side: an onward socket of IPv6 as the device connects through the
    /// trunk port, by an answer to the device's MAC only.
    #[test]
    #[ignore = "needs CAP_NET_ADMIN, CAP_NET_RAW, CAP_BPF and CAP_SYS_ADMIN"]
    fn a_device_s_connection_of_ipv6_ends_in_the_relay_and_the_rest_passes() {
        if !relay_kernel() {
            eprintln!("the relay needs 6.12 or later: the test skipped");
            return;
        }
        let ns = RelayNs::spawn().expect("the relay's namespace (CAP_SYS_ADMIN)");
        assert!(ns.ipv6(), "IPv6 in the relay's namespace: {:?}", ns.notes());
        let ns = &ns;
        restricted_async(|| async move {
            let net = Netlink::connect().unwrap();
            let inner = ns.netlink(tokio::runtime::Handle::current()).unwrap();
            let Bench {
                br,
                t0,
                t1,
                x0,
                x1,
                v,
                maps,
            } = bench(&net, &inner, ns).await;
            maps.set_ready6(PEER, now_ns() + 600_000_000_000).unwrap();
            let inject = load_inject(&maps).unwrap();
            let assign = load_assign(&maps, LISTEN_PORT).unwrap();
            let _b3 = relay_net::attach_inject(v.wlr, inject.as_fd()).unwrap();
            let _b4 = relay_net::attach_assign(ns, v.rv, &assign).unwrap();
            let listener = relay_net::listen6(ns, 0).unwrap();
            let before = counters(&maps);

            let dev = socket(t1);
            let tun = socket(x1);
            let at = |ip: Ipv6Addr, port: u16| SocketAddr::V6(SocketAddrV6::new(ip, port, 0, 0));
            // A device's SYN: the relay's SYN-ACK, nothing into the tunnel.
            let (d, s) = (at(DEV6, 41000), at(SRV6, 8080));
            let syn = Seg {
                vid: VID,
                dst_mac: S_MAC,
                src_mac: D_MAC,
                from: d,
                to: s,
                flags: SYN_F,
                seq: 1000,
                ack: 0,
                ttl: 64,
                opts: SYN_OPTS.to_vec(),
                data: Vec::new(),
            };
            let mut synacks = Vec::new();
            // (The first SYNs may meet the bridge before it knows the
            // device.)
            for _ in 0..3 {
                send(&dev, &frame(&syn));
                synacks = segs(&received(&dev), s, d);
                if !synacks.is_empty() {
                    break;
                }
            }
            assert!(!synacks.is_empty(), "a SYN-ACK: {:?}", counters(&maps));
            let (synack, mss) = &synacks[0];
            assert_eq!(synack.flags, SYN_F | ACK_F);
            assert_eq!(synack.ack, 1001);
            assert_eq!(synack.vid, VID, "the device's VLAN");
            assert_eq!(
                (synack.dst_mac, synack.src_mac),
                (D_MAC, S_MAC),
                "to the device from the server's MAC"
            );
            assert_eq!(*mss, Some(1440), "the listener's MSS of IPv6, not clamped");
            let in_tunnel = received(&tun);
            assert!(
                segs(&in_tunnel, d, s).is_empty(),
                "the SYN is not in the tunnel"
            );
            let now = counters(&maps);
            assert_eq!(delta(&before, &now, Counter::Split6), 1, "{now:?}");
            assert_eq!(delta(&before, &now, Counter::Split), 0, "{now:?}");
            assert_eq!(delta(&before, &now, Counter::AssignOk), 1, "{now:?}");
            let flow = Flow6 {
                saddr: DEV6,
                daddr: SRV6,
                sport: 41000,
                dport: 8080,
            };
            assert!(
                maps.div6_of(&DivKey6 {
                    net: br,
                    vlan: VID,
                    flow
                })
                .unwrap()
                .is_some_and(|e| e.wlr == v.wlr && e.vx == x0 && e.rv_mac == v.rv_mac)
            );
            let reply = maps
                .inj6_of(&InjKey6 {
                    wlr: v.wlr,
                    flow: flow.reversed(),
                })
                .unwrap()
                .unwrap();
            assert_eq!(
                (reply.peer, reply.vlan, reply.dst, reply.src, reply.vx),
                (PEER, VID, D_MAC, S_MAC, x0)
            );

            // The SYN again: the SYN-ACK again, no second split.
            send(&dev, &frame(&syn));
            let again = segs(&received(&dev), s, d);
            assert!(
                again
                    .iter()
                    .any(|(a, _)| a.flags == SYN_F | ACK_F && a.seq == synack.seq),
                "a SYN-ACK for the SYN again: {again:?}"
            );
            let now = counters(&maps);
            assert_eq!(delta(&before, &now, Counter::Split6), 1, "{now:?}");

            // The ACK: the connection.
            let ack = Seg {
                flags: ACK_F,
                seq: 1001,
                ack: synack.seq.wrapping_add(1),
                opts: Vec::new(),
                ..syn.clone()
            };
            send(&dev, &frame(&ack));
            let conn = accept(&listener).expect("the relay accepts the device's connection");
            assert_eq!(address(&conn, false), s, "as the server");
            assert_eq!(address(&conn, true), d, "from the device");

            // Data both ways, none of it in the tunnel.
            let data = Seg {
                flags: ACK_F | PSH_F,
                data: b"hello".to_vec(),
                ..ack.clone()
            };
            send(&dev, &frame(&data));
            assert_eq!(read_some(&conn), b"hello");
            write_all(&conn, b"world");
            let mut got = Vec::new();
            let start = Instant::now();
            while got.is_empty() && start.elapsed() < Duration::from_secs(3) {
                got = at_once(&arrivals(&dev), s, d, |a| !a.data.is_empty());
            }
            assert_eq!(got.len(), 1, "the relay's data to the device: {got:?}");
            assert_eq!(got[0].0.data, b"world");
            assert_eq!(
                (got[0].0.vid, got[0].0.dst_mac, got[0].0.src_mac),
                (VID, D_MAC, S_MAC)
            );
            let in_tunnel = received(&tun);
            assert!(
                segs(&in_tunnel, d, s).is_empty() && segs(&in_tunnel, s, d).is_empty(),
                "nothing of the connection in the tunnel"
            );

            // The rest passes into the tunnel as it was.
            let other = |sport: u16, f: &dyn Fn(&mut Seg)| {
                let mut seg = Seg {
                    from: at(DEV6, sport),
                    ..syn.clone()
                };
                f(&mut seg);
                seg
            };
            let before_rest = counters(&maps);
            let rest = [
                (
                    "a hop limit below 32",
                    frame(&other(41001, &|s| s.ttl = 16)),
                ),
                (
                    "a link-local device",
                    frame(&other(41002, &|s| s.from = at(DEV6_LL, 41002))),
                ),
                (
                    "a hop-by-hop header",
                    frame_hop_by_hop(&other(41003, &|_| {})),
                ),
                (
                    "a Fast Open cookie",
                    frame(&other(41004, &|s| s.opts = TFO_OPTS.to_vec())),
                ),
            ];
            for (what, f) in &rest {
                send(&dev, f);
                assert!(
                    received(&tun).contains(f),
                    "{what}: into the tunnel as it was"
                );
            }
            maps.clear_ready6(PEER).unwrap();
            let unready = frame(&other(41005, &|_| {}));
            send(&dev, &unready);
            assert!(
                received(&tun).contains(&unready),
                "a SYN while the peer takes no IPv6: into the tunnel as it was"
            );
            maps.set_ready6(PEER, now_ns() + 600_000_000_000).unwrap();
            let now = counters(&maps);
            assert_eq!(delta(&before_rest, &now, Counter::NotReady6), 1, "{now:?}");
            assert_eq!(delta(&before_rest, &now, Counter::NotReady), 0, "{now:?}");
            assert_eq!(delta(&before_rest, &now, Counter::Split6), 0, "{now:?}");
            // A device whose connections go past the relay, until its time is
            // over: of its MAC and VLAN only.
            let past = |mac, vlan, until| {
                maps.set_past(FdbKey { net: br, vlan, mac }, until).unwrap();
            };
            let far = now_ns() + 600_000_000_000;
            past(D2_MAC, VID, far);
            past(D_MAC, VID_OTHER, far);
            past(D_MAC, VID, far);
            let beside = frame(&other(41008, &|_| {}));
            send(&dev, &beside);
            assert!(
                received(&tun).contains(&beside),
                "a SYN of a device past the relay: into the tunnel as it was"
            );
            let now = counters(&maps);
            assert_eq!(delta(&before_rest, &now, Counter::Past), 1, "{now:?}");
            assert_eq!(delta(&before_rest, &now, Counter::Split6), 0, "{now:?}");
            past(D_MAC, VID, now_ns());

            // A device's SYN to the port the listener itself has.
            let (d1, s1) = (at(DEV6, 41007), at(SRV6, LISTEN_PORT));
            send(
                &dev,
                &frame(&Seg {
                    from: d1,
                    to: s1,
                    ..syn.clone()
                }),
            );
            let own = segs(&received(&dev), s1, d1);
            assert!(
                own.iter().any(|(a, _)| a.flags == SYN_F | ACK_F),
                "a SYN-ACK from port {LISTEN_PORT}: {own:?}"
            );

            // The server's side: the daemon's entries, the onward socket, from
            // the port of the listener.
            let (d2, s2) = (at(DEV6_2, LISTEN_PORT), at(SRV6_2, 8080));
            let t = now_ns();
            let flow2 = Flow6 {
                saddr: SRV6_2,
                daddr: DEV6_2,
                sport: 8080,
                dport: LISTEN_PORT,
            };
            let keys2 = FlowKeys::V6(
                DivKey6 {
                    net: br,
                    vlan: VID,
                    flow: flow2,
                },
                InjKey6 {
                    wlr: v.wlr,
                    flow: flow2.reversed(),
                },
            );
            let div2 = DivValue {
                wlr: v.wlr,
                rv_mac: v.rv_mac,
                vx: x0,
                check: true,
                other: false,
                t,
            };
            maps.add_flow_keys(
                &keys2,
                &div2,
                &InjValue {
                    peer: PEER,
                    vlan: VID,
                    dst: S2_MAC,
                    src: D2_MAC,
                    vx: x0,
                    t,
                },
            )
            .unwrap();
            let onward = relay_net::onward_socket(ns, 0, d2).unwrap();
            connect_start(&onward, s2);
            let out = at_once(&arrivals(&dev), d2, s2, |_| true);
            assert_eq!(out.len(), 1, "the onward SYN at the server: {out:?}");
            let (osyn, _) = &out[0];
            assert_eq!(osyn.flags, SYN_F);
            assert_eq!(
                (osyn.vid, osyn.dst_mac, osyn.src_mac),
                (VID, S2_MAC, D2_MAC),
                "in the VLAN, to the server, as the device"
            );
            let synack2 = Seg {
                vid: VID,
                dst_mac: D2_MAC,
                src_mac: S2_MAC,
                from: s2,
                to: d2,
                flags: SYN_F | ACK_F,
                seq: 5000,
                ack: osyn.seq.wrapping_add(1),
                ttl: 64,
                opts: vec![2, 4, 5, 0xa0],
                data: Vec::new(),
            };
            // The server answers another MAC than the device's: into the
            // tunnel as it was, and the entry says so.
            let elsewhere = frame(&Seg {
                dst_mac: O2_MAC,
                ..synack2.clone()
            });
            send(&dev, &elsewhere);
            assert!(
                received(&tun).contains(&elsewhere),
                "an answer to another MAC: into the tunnel as it was"
            );
            let entry = || maps.div_keys_of(&keys2).unwrap().unwrap();
            assert_eq!(
                entry(),
                DivValue {
                    other: true,
                    ..div2
                }
            );
            let quiet = segs(&received(&dev), d2, s2);
            assert!(
                quiet.iter().all(|(a, _)| a.flags == SYN_F),
                "the onward socket has no answer: {quiet:?}"
            );
            send(&dev, &frame(&synack2));
            assert!(wait(&onward, libc::POLLOUT), "the onward socket connects");
            assert_eq!(so_error(&onward), 0, "the onward socket connects");
            let acks = segs(&received(&dev), d2, s2);
            assert!(
                acks.iter()
                    .any(|(a, _)| a.flags & ACK_F != 0 && a.ack == 5001),
                "its ACK at the server: {acks:?}"
            );
            assert!(
                segs(&received(&tun), s2, d2).is_empty(),
                "the server's SYN-ACK is not in the tunnel"
            );
            // Open, a MAC the server changes to is no matter.
            maps.opened(&keys2, &entry()).unwrap();
            let open = DivValue {
                check: false,
                ..div2
            };
            assert_eq!(entry(), open);
            send(
                &dev,
                &frame(&Seg {
                    dst_mac: O2_MAC,
                    flags: ACK_F | PSH_F,
                    seq: 5001,
                    opts: Vec::new(),
                    data: b"moved".to_vec(),
                    ..synack2.clone()
                }),
            );
            assert_eq!(read_some(&onward), b"moved");
            assert_eq!(entry(), open);

            let now = counters(&maps);
            eprintln!(
                "counters: {}",
                Counter::ALL
                    .iter()
                    .map(|c| format!("{} {}", c.name(), delta(&before, &now, *c)))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            assert_eq!(delta(&before, &now, Counter::InjMiss), 0, "{now:?}");
            assert_eq!(delta(&before, &now, Counter::OtherVx), 0, "{now:?}");
            assert_eq!(delta(&before, &now, Counter::OtherMac), 1, "{now:?}");
            assert_eq!(delta(&before, &now, Counter::AssignMiss), 0, "{now:?}");

            drop((conn, onward, listener));
            maps.clear_ready6(PEER).unwrap();
            relay_net::remove_veth(&net, v.wlr, Some(&inner), 0).await;
            for link in [br, t0, x0] {
                net.delete_link(link).await.unwrap();
            }
        });
    }
}
