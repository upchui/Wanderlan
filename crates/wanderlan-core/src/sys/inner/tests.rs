use super::*;

/// Who, which byte, which bits of it.
type Field = (&'static str, i16, i32);

/// The kinds, and who has which bits of their headers: the byte and the
/// bits in it. (What the protocol of a plain packet has comes after the IP
/// header: not here.)
const FIELDS: [(&str, &[Field]); 4] = [
    (
        "plain",
        &[
            ("DSCP", 1, 0xfc),
            ("ECN", 1, 0x03),
            ("length", 2, 0xff),
            ("length", 3, 0xff),
            ("round", PLAIN.byte, 0xff & !PLAIN.rest()),
            ("GSO's carry", 4, PLAIN_CARRY),
            ("the kernel's ID", 4, 0x03),
            ("the kernel's ID", 5, 0xff),
            ("flags and fragment", 6, 0xff),
            ("fragment", 7, 0xff),
        ],
    ),
    (
        "bundle",
        &[
            ("DSCP", 1, 0xfc),
            ("ECN", 1, 0x03),
            ("number", 4, 0xff),
            ("number", 5, 0xff),
            ("version", 20, 0xc0),
            ("what it was", 20, 0x30),
            ("epoch", 21, 0xff),
            ("round", BUNDLE.byte, 0xff & !BUNDLE.rest()),
            ("rest", 22, BUNDLE_REST >> 8),
            ("rest", 23, BUNDLE_REST & 0xff),
        ],
    ),
    (
        "short data",
        &[
            ("x", 1, 0xf0),
            ("PSH", 1, 0x08),
            ("DATA_FIN", 1, 0x04),
            ("ECN", 1, 0x03),
            ("token", 4, 0xe0),
            ("layout", 4, 0x10),
            ("y", 4, 0x0f),
            ("y", 5, 0xc0),
            ("GSO's count", 5, 0x3f),
            ("x", 8, 0xff),
            ("direction", 20, 0x80),
            ("lane", 20, 0x60),
            ("delta", 20, 0x1f),
            ("delta", 21, 0xe0),
            ("round", SHORT.byte, 0xff & !SHORT.rest()),
            ("port", 22, 0xff),
            ("port", 23, 0xff),
            ("length of the header", 32, 0xf0),
            ("delta", 32, 0x0f),
        ],
    ),
    (
        "short ACK",
        &[
            ("token", 1, 0xe0),
            ("ECN", 1, 0x03),
            ("sequence number", 4, 0xff),
            ("sequence number", 5, 0xff),
            ("sequence number", 6, 0xff),
            ("sequence number", 7, 0xff),
            ("version", 8, 0xf0),
            ("direction and lane", 8, 0x07),
            ("round", SHORT.byte, 0xff & !SHORT.rest()),
            ("port", 22, 0xff),
            ("port", 23, 0xff),
        ],
    ),
];

/// No bit of a kind of packet has two owners.
#[test]
fn every_bit_has_one_owner() {
    for (kind, fields) in FIELDS {
        let mut taken = std::collections::BTreeMap::new();
        for (who, byte, bits) in fields {
            assert!((1..=0xff).contains(bits), "{kind}: {who}");
            for bit in (0..8).filter(|b| bits >> b & 1 == 1) {
                let before = taken.insert((byte, bit), who);
                assert_eq!(before, None, "{kind}: bit {bit} of byte {byte}, {who}");
            }
        }
        let round = fields.iter().find(|f| f.0 == "round").map(|f| f.2);
        assert_eq!(round.map(i32::count_ones), Some(ROUND_BITS as u32));
    }
    assert_eq!(crate::sys::limit::ROUNDS, 1 << ROUND_BITS);
}

mod in_kernel {
    use std::collections::BTreeMap;
    use std::net::Ipv4Addr;
    use std::os::fd::{AsRawFd as _, OwnedFd};

    use crate::relay::PORT_FIRST;
    use crate::sys::bpf::{Access, restricted_async};
    use crate::sys::bundle::tests::in_kernel::{send, socket};
    use crate::sys::bundle::{self, HOLD_NS};
    use crate::sys::compress::tests::{DST, Inner, PORT, SRC, VNIS, frame, vxlan};
    use crate::sys::ctable::reference::conv_of;
    use crate::sys::ctable::{self, Conv, Key, Op};
    use crate::sys::headers::tests::in_kernel as legs;
    use crate::sys::hook::{Bundle, BundleHold, BundlePeer, Compress, Count, Headers, HookSpec};
    use crate::sys::limit::{self, Ctl, Limit, LimitPeer, OVER_V4, ROUNDS};
    use crate::sys::netlink::Netlink;
    use crate::sys::tc::{Direction, TcOps as _};
    use crate::sys::{LinkUpdate, NetOps as _};

    /// A line past the capture of the test's output.
    macro_rules! say {
        ($($arg:tt)*) => {{
            use std::io::Write as _;
            let _ = writeln!(std::io::stderr(), "inner: {}", format!($($arg)*));
        }};
    }

    /// What can be switched on and off of the blocks, at both boxes.
    #[derive(Debug, Clone, Copy)]
    struct Way {
        /// The legs' packets go without their option.
        short: bool,
        /// Frames too large are cut: 1 each on its own, 2 and bundled.
        cut: u8,
        /// The compression: 1 without the table, 2 with it.
        compress: u8,
        /// The send limit: 1 at a rate, 2 and the packets are numbered.
        limit: u8,
        /// What box 1 gets comes in on a lane that hands it to the
        /// network's device.
        lane: bool,
    }

    /// One of the two boxes: its WireGuard device is one end of a pair, what
    /// its program lets pass goes over a bridge to `up`.
    struct End {
        addr: Ipv4Addr,
        dev: u32,
        /// Sends into the device; gets what comes off the line, before the
        /// program.
        line: OwnedFd,
        up: OwnedFd,
        /// The network's device behind the lane.
        base: u32,
    }

    /// Every slot of box `k`, in all maps (what leaves; what arrives in the
    /// next).
    fn slot(k: usize) -> u8 {
        20 + 2 * k as u8
    }

    #[allow(unsafe_code)]
    fn ignore_outgoing(fd: &OwnedFd) {
        /// `PACKET_IGNORE_OUTGOING` (linux/if_packet.h).
        const IGNORE_OUTGOING: i32 = 23;
        let one: i32 = 1;
        // SAFETY: `one` lives for the call, with its length.
        let rc = unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_PACKET,
                IGNORE_OUTGOING,
                (&raw const one).cast(),
                4,
            )
        };
        assert_eq!(rc, 0, "{}", std::io::Error::last_os_error());
    }

    /// The IPv4 packets that came to `fd` from `from` or from the range of the
    /// packets without their option, until none does for its timeout (or
    /// `most` did).
    #[allow(unsafe_code)]
    fn came(fd: &OwnedFd, from: Ipv4Addr, most: usize) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        while out.len() < most {
            let mut buf = vec![0u8; 4096];
            // SAFETY: `buf` lives for the call, with its length.
            let n = unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
            let Ok(n) = usize::try_from(n) else { break };
            buf.truncate(n);
            if n >= 34 && buf[12..14] == [8, 0] && (buf[26..30] == from.octets() || buf[26] >= 0xf8)
            {
                out.push(buf[14..].to_vec());
            }
        }
        out
    }

    /// The checksum of the IP header of `p`: 0 where it is right.
    fn sum(p: &[u8]) -> u16 {
        let s: u32 = p[..20]
            .chunks(2)
            .map(|w| u32::from(w[0]) << 8 | u32::from(w[1]))
            .sum();
        let s = (s & 0xffff) + (s >> 16);
        !(((s & 0xffff) + (s >> 16)) as u16)
    }

    fn summed(mut p: Vec<u8>) -> Vec<u8> {
        p[10..12].fill(0);
        let c = sum(&p);
        p[10..12].copy_from_slice(&c.to_be_bytes());
        p
    }

    /// An IP packet of `proto` with the ID `id`, its flags `frag`.
    fn other(ends: &[End; 2], from: usize, proto: u8, id: u16, frag: u16, len: usize) -> Vec<u8> {
        let mut p = vec![0x45, 0];
        p.extend_from_slice(&u16::try_from(len).unwrap().to_be_bytes());
        p.extend_from_slice(&id.to_be_bytes());
        p.extend_from_slice(&frag.to_be_bytes());
        p.extend_from_slice(&[64, proto, 0, 0]);
        p.extend_from_slice(&ends[from].addr.octets());
        p.extend_from_slice(&ends[1 - from].addr.octets());
        p.extend((20..len).map(|i| (i * 7) as u8 ^ id as u8));
        p[20..24].copy_from_slice(&[0xca, 0x6d, 0xca, 0x6d]);
        summed(p)
    }

    /// The number of the round a packet on the line has; `None`: a fragment.
    fn number(p: &[u8]) -> Option<usize> {
        let frag = u16::from_be_bytes([p[6], p[7]]) & 0x3fff != 0;
        Some(usize::from(if p[12] >= 0xf8 {
            p[21] & 31
        } else if is_bundle(p) {
            p[22] >> 3
        } else if frag {
            return None;
        } else {
            p[4] >> 3
        }))
    }

    fn is_bundle(p: &[u8]) -> bool {
        p[12] < 0xf8 && p[9] == bundle::PROTO && p[20] & 0xc0 == 0x40
    }

    impl End {
        async fn set(
            &self,
            net: &Netlink,
            ends: [Ipv4Addr; 2],
            k: usize,
            way: Way,
            access: Access,
        ) {
            let peer = ends[1 - k];
            let hold = if way.cut == 2 {
                Some(BundleHold {
                    to: bundle::ensure(net).await.unwrap().0,
                    ns: HOLD_NS,
                })
            } else {
                None
            };
            let spec = |direction| {
                let out = direction == Direction::Egress;
                let table = (peer, slot(k) + u8::from(!out));
                HookSpec {
                    access,
                    count: true,
                    headers: way.short.then(|| Headers {
                        l3: false,
                        own: self.addr,
                        peers: vec![(Ipv4Addr::new(240, 9, 9, 9), 3), (peer, 70 + k as u8)],
                    }),
                    bundle: (way.cut > 0).then(|| Bundle {
                        l3: false,
                        peers: vec![BundlePeer {
                            inner: peer,
                            port: if out { PORT } else { 0 },
                            whole: if out { 1440 } else { 0 },
                            room: if out { 1440 } else { 0 },
                        }],
                        hold: hold.filter(|_| out),
                    }),
                    compress: (way.compress > 0).then(|| Compress {
                        l3: false,
                        port: PORT,
                        peers: if out { vec![(peer, PORT)] } else { Vec::new() },
                        table: if way.compress == 2 {
                            vec![table]
                        } else {
                            Vec::new()
                        },
                    }),
                    limit: (way.limit > 0).then(|| Limit {
                        l3: false,
                        peers: vec![LimitPeer {
                            inner: peer,
                            slot: slot(k) + u8::from(!out),
                            over: OVER_V4,
                        }],
                    }),
                    ..HookSpec::new(direction)
                }
            };
            let come = spec(Direction::Ingress);
            let first = if way.lane && k == 1 {
                HookSpec {
                    compress: None,
                    to_base: Some(self.base),
                    ..come.clone()
                }
            } else {
                come.clone()
            };
            for (dev, spec) in [
                (self.dev, spec(Direction::Egress)),
                (self.dev, first),
                (self.base, come),
            ] {
                if let Err(e) = net.set_hook(dev, &spec).await {
                    assert_eq!(access, Access::Direct, "{way:?}: {e}");
                    let spec = HookSpec {
                        access: Access::Helper,
                        ..spec
                    };
                    net.set_hook(dev, &spec).await.unwrap();
                }
            }
        }
    }

    /// The pair of WireGuard devices and what hangs on them.
    async fn link(net: &Netlink) -> ([End; 2], Vec<u32>) {
        let _ = bundle::remove(net).await;
        let pairs = [
            ("wlin0", "wlin1"),
            ("wlin0u", "wlin0v"),
            ("wlin1u", "wlin1v"),
            ("wlin0b", "wlin0c"),
            ("wlin1b", "wlin1c"),
        ];
        let names = || {
            let all = pairs.iter().flat_map(|(a, b)| [*a, *b]);
            all.chain(["wlin0r", "wlin1r"])
        };
        for l in net.links().await.unwrap() {
            if names().any(|n| n == l.name) {
                let _ = net.delete_link(l.index).await;
            }
        }
        for (n, (a, b)) in pairs.iter().enumerate() {
            net.create_veth(a, b, [2, 0, 0, 0, 2, n as u8])
                .await
                .unwrap();
        }
        let plain = crate::sys::BridgeOptions {
            vlan_filtering: false,
            vlan_stats: false,
            ..crate::desired::BRIDGE_OPTIONS
        };
        for n in ["wlin0r", "wlin1r"] {
            net.create_bridge(n, &plain).await.unwrap();
        }
        let links = net.links().await.unwrap();
        let index = |n: &str| links.iter().find(|l| l.name == n).unwrap().index;
        for n in names() {
            let quiet = format!("/proc/sys/net/ipv6/conf/{n}/disable_ipv6");
            let _ = std::fs::write(quiet, "1");
            let bridge = match n {
                "wlin0" | "wlin0u" | "wlin0b" => Some(index("wlin0r")),
                "wlin1" | "wlin1u" | "wlin1b" => Some(index("wlin1r")),
                _ => None,
            };
            let up = LinkUpdate {
                up: Some(true),
                mtu: Some(1700),
                master: bridge.map(Some),
                ..LinkUpdate::default()
            };
            net.update_link(index(n), &up).await.unwrap();
        }
        let end = |k: usize| End {
            addr: [SRC, DST][k],
            dev: index(["wlin0", "wlin1"][k]),
            line: socket(index(["wlin0", "wlin1"][k])),
            up: socket(index(["wlin0v", "wlin1v"][k])),
            base: index(["wlin0b", "wlin1b"][k]),
        };
        let ends = [end(0), end(1)];
        for e in &ends {
            ignore_outgoing(&e.line);
            ignore_outgoing(&e.up);
            net.add_clsact(e.dev).await.unwrap();
            net.add_clsact(e.base).await.unwrap();
        }
        // (The bridges forward at once: no STP.)
        let t = std::time::Instant::now();
        while [0, 1].iter().any(|to| {
            give(&ends[1 - to], &other(&ends, 1 - to, 1, 1, 0, 60));
            came(&ends[*to].up, ends[1 - to].addr, 1).is_empty()
        }) {
            assert!(t.elapsed().as_secs() < 5, "the bridges forward nothing");
        }
        for e in &ends {
            came(&e.up, SRC, usize::MAX);
            came(&e.up, DST, usize::MAX);
        }
        let mut all: Vec<u32> = pairs.iter().map(|(a, _)| index(a)).collect();
        all.extend([index("wlin0r"), index("wlin1r")]);
        (ends, all)
    }

    /// The IP packet `p` into the device of `end`.
    fn give(end: &End, p: &[u8]) {
        let mut f = vec![0xff; 6];
        f.extend_from_slice(&[2, 0, 0, 0, 0, 1, 8, 0]);
        f.extend_from_slice(p);
        send(&end.line, &f);
    }

    /// The packets of the tunnel from `from`: full frames in a row, between
    /// them one of every other kind, size, tag and VNI; every DSCP, every ECN
    /// but CE (which a bundle hands on to the frame beside).
    fn frames(ends: &[End; 2], from: usize, pass: u32) -> Vec<Vec<u8>> {
        let sizes = [1500, 46, 200, 1386, 1000, 1480];
        (0..110u32)
            .map(|n| {
                let k = n as usize;
                let f = if n % 5 == 4 {
                    let tag = [None, Some(0x0014), Some(0xe7ff)][k / 5 % 3];
                    let of = Inner::ALL[k / 5 % Inner::ALL.len()];
                    frame(of, tag, sizes[k % sizes.len()], n % 10 == 9)
                } else {
                    frame(Inner::Udp4, Some(20), 1500, false)
                };
                let vni = if n % 5 == 4 { VNIS[k / 5 % 4] } else { VNIS[1] };
                let mut p = vxlan(&f, vni, 49152 + (n % 7) as u16);
                let last = p.len() - 4;
                p[last..].copy_from_slice(&(pass << 16 | n | 0x0100_0000).to_be_bytes());
                p[1] = ((n << 2) | (n % 3)) as u8;
                p[4..6].copy_from_slice(&(n.wrapping_mul(40_503) as u16).to_be_bytes());
                p[12..16].copy_from_slice(&ends[from].addr.octets());
                p[16..20].copy_from_slice(&ends[1 - from].addr.octets());
                summed(p)
            })
            .collect()
    }

    /// The conversations of `frames` get their entries in the table of box
    /// `from`: all defined, or (`later`) confirmed, some without one.
    fn entries(from: usize, frames: &[Vec<u8>], later: bool) {
        let table = ctable::table_maps().unwrap();
        let mut seen: BTreeMap<[u8; 24], (Conv, u8)> = BTreeMap::new();
        for p in frames {
            if p[20 + 8 + 8 + 12..].len() < 8 {
                continue;
            }
            let (conv, ..) = conv_of(p);
            let key = Key {
                slot: slot(from),
                conv,
            };
            let mut id = [0; 24];
            let bytes = key.to_bytes();
            id[..bytes.len()].copy_from_slice(&bytes);
            let next = u8::try_from(seen.len()).unwrap();
            seen.entry(id).or_insert((conv, next));
        }
        for (conv, i) in seen.into_values() {
            let key = Key {
                slot: slot(from),
                conv,
            };
            let handle = ctable::handle(slot(from), i);
            let state = if later {
                ctable::ST_CONFIRMED
            } else {
                ctable::ST_DEFINING
            };
            table
                .apply(&[Op::Delete { key }, Op::State { handle, state }])
                .unwrap();
            if !(later && i % 5 == 3) {
                table.apply(&[Op::Insert { key, handle }]).unwrap();
            }
        }
    }

    /// The packet as it has to come out, but for what no block keeps: its ID
    /// where it is no fragment, the source port of a tunnel packet where the
    /// table left it out.
    fn kept(p: &[u8], table: bool) -> Vec<u8> {
        assert_eq!(sum(p), 0, "the checksum of the IP header");
        let mut p = p.to_vec();
        p[10..12].fill(0);
        if u16::from_be_bytes([p[6], p[7]]) & 0x3fff == 0 {
            p[4..6].fill(0);
        }
        if table && p[9] == 17 && p[22..24] == PORT.to_be_bytes() {
            p[20..22].fill(0);
        }
        p
    }

    /// The handshake of a new subflow over the link: its ends.
    fn subflow(ends: &[End; 2], rng: &mut legs::Rng) -> [legs::End; 2] {
        let mut e = legs::ends(rng);
        for k in [0, 1] {
            e[k].addr = ends[k].addr;
        }
        let lane = PORT_FIRST..PORT_FIRST + 4;
        let server = usize::from(lane.contains(&e[1].port));
        for step in 0..3 {
            let from = if step == 1 { server } else { 1 - server };
            let t = legs::Tcp {
                seq: if step == 2 {
                    e[from].seq(1)
                } else {
                    e[from].isn
                },
                ack: if step == 0 { 0 } else { e[1 - from].seq(1) },
                flags: [0x02, 0x12, 0x10][step],
                tos: 0,
            };
            let opts = if step < 2 {
                legs::syn_options(1400, false)
            } else {
                Vec::new()
            };
            let p = legs::packet(&e[from], &e[1 - from], t, &opts, &[], rng);
            give(&ends[from], &p);
            let up = came(&ends[1 - from].up, ends[from].addr, 1);
            assert_eq!(up.len(), 1, "step {step} of the handshake");
            let got = legs::unstamped(&up[0]);
            assert_eq!(kept(&got, false), kept(&p, false), "a SYN");
        }
        e
    }

    /// What was counted: what left for the peer of box `from`, what its peer
    /// got, by round.
    fn counted(from: usize) -> ([u64; ROUNDS], [u64; ROUNDS]) {
        limit::made_limit_maps().map_or(([0; ROUNDS], [0; ROUNDS]), |maps| {
            (
                maps.sent(slot(from)).unwrap().map(|s| s.packets),
                maps.got(slot(1 - from) + 1).unwrap(),
            )
        })
    }

    fn since(now: [u64; ROUNDS], then: [u64; ROUNDS]) -> [u64; ROUNDS] {
        let mut d = now;
        d.iter_mut().zip(then).for_each(|(d, t)| *d -= t);
        d
    }

    /// Whatever of the blocks is on: every packet comes out as it went in, its
    /// DSCP and its ECN too, none is lost; both ends count the packets of the
    /// line, each once, and where they are numbered to the same rounds. The
    /// packets of the line are of the kinds that this way makes.
    #[test]
    #[ignore = "needs CAP_NET_ADMIN, CAP_NET_RAW and CAP_BPF"]
    fn the_blocks_work_together_in_every_combination() {
        let mut ways = Vec::new();
        for n in 0..2 * 3 * 3 * 4 {
            let limit = n % 4;
            ways.push(Way {
                limit: limit.min(2),
                lane: limit == 3,
                compress: n / 4 % 3,
                cut: n / 12 % 3,
                short: n / 36 == 1,
            });
        }
        restricted_async(move || async move {
            let net = Netlink::connect().unwrap();
            let (ends, links) = link(&net).await;
            let addrs = [0, 1].map(|k: usize| ends[k].addr);
            let mut rng = legs::Rng(20_261_219);
            for (n, way) in ways.into_iter().enumerate() {
                let access = [Access::Helper, Access::Direct][n % 2];
                let maps = limit::limit_maps().unwrap();
                for (k, end) in ends.iter().enumerate() {
                    let ctl = match way.limit {
                        0 => Ctl::default(),
                        l => Ctl {
                            stamp: l == 2,
                            ..Ctl::new(20_000_000_000, u64::MAX)
                        },
                    };
                    maps.set(slot(k), ctl).unwrap();
                    end.set(&net, addrs, k, way, access).await;
                }
                let failed = net.hook_counts().await.unwrap();
                let mut e = subflow(&ends, &mut rng);
                let mut kinds = [0usize; 5];
                for pass in 0..2 {
                    for from in [0, 1] {
                        let to = 1 - from;
                        let what = format!("{way:?} {access:?}, pass {pass}, from box {from}");
                        let tunnel = frames(&ends, from, pass);
                        if way.compress == 2 {
                            entries(from, &tunnel, pass == 1);
                        }
                        came(&ends[to].line, ends[from].addr, usize::MAX);
                        let before = counted(from);
                        let (mut sent, mut leg) = (Vec::new(), Vec::new());
                        for (n, p) in tunnel.into_iter().enumerate() {
                            // Between the frames of the tunnel a leg's
                            // packets: full and small ones, ACKs, one with a
                            // DSCP; and what is neither.
                            if n % 3 == 1 {
                                let mut q = match n % 12 {
                                    1 => legs::pure_ack(&e, from, &mut rng),
                                    4 => legs::data(&mut e, from, 300, &mut rng),
                                    _ => legs::data(&mut e, from, 1372, &mut rng),
                                };
                                if n % 12 == 10 {
                                    q[1] = (n as u8) << 2 | 1;
                                    q = summed(q);
                                }
                                give(&ends[from], &q);
                                leg.push(q);
                            }
                            if n % 16 == 7 {
                                let (proto, frag) =
                                    [(1, 0), (17, 0x2000), (17, 0x4000), (17, 185)][n / 16 % 4];
                                let id = (n as u16).wrapping_mul(9377);
                                let mut q = other(&ends, from, proto, id, frag, 120 + n);
                                q[1] = (n * 13) as u8;
                                let q = summed(q);
                                give(&ends[from], &q);
                                sent.push(q);
                            }
                            give(&ends[from], &p);
                            sent.push(p);
                        }
                        let up = came(&ends[to].up, ends[from].addr, usize::MAX);
                        let line = came(&ends[to].line, ends[from].addr, usize::MAX);
                        let (legs_up, mut rest): (Vec<_>, Vec<_>) =
                            up.into_iter().partition(|p| p[9] == 6);
                        let table = way.compress == 2;
                        assert_eq!(legs_up.len(), leg.len(), "{what}: of the leg");
                        for (p, g) in leg.iter().zip(&legs_up) {
                            legs::differs(p, &legs::unstamped(g), e[from].isn)
                                .unwrap_or_else(|e| panic!("{what}: {e}"));
                        }
                        let mut want: Vec<_> = sent.iter().map(|p| kept(p, table)).collect();
                        rest.iter_mut().for_each(|p| *p = kept(p, table));
                        want.sort();
                        rest.sort();
                        let lost = want.iter().filter(|p| !rest.contains(p)).count();
                        assert_eq!((rest.len(), lost), (want.len(), 0), "{what}");
                        // What the line saw, and what was counted of it.
                        let mut rounds = [0u64; ROUNDS];
                        for p in &line {
                            if let Some(n) = number(p) {
                                rounds[n] += 1;
                            }
                            kinds[0] += usize::from(p[12] >= 0xf8 && p[9] == 6);
                            kinds[1] += usize::from(p[12] >= 0xf8 && p[9] != 6);
                            kinds[2] += usize::from(is_bundle(p));
                            kinds[3] += usize::from(p[12] < 0xf8 && p[9] == 253);
                            kinds[4] += usize::from(p[12] < 0xf8 && p[9] == 254 && !is_bundle(p));
                        }
                        let now = counted(from);
                        let none = [0; ROUNDS];
                        assert_eq!(
                            (since(now.0, before.0), since(now.1, before.1)),
                            match way.limit {
                                0 => (none, none),
                                1 => (none, rounds),
                                _ => (rounds, rounds),
                            },
                            "{what}: counted"
                        );
                    }
                }
                let on = [
                    way.short,
                    way.short,
                    way.cut > 0,
                    way.compress > 0,
                    way.compress == 2,
                ];
                say!("{way:?} {access:?}: {kinds:?} on the line");
                assert_eq!(kinds.map(|n| n > 0), on, "{way:?}: the kinds");
                let now = net.hook_counts().await.unwrap();
                for what in [
                    Count::BundleFailed,
                    Count::BundleLost,
                    Count::Undecodable,
                    Count::HeadersFailed,
                    Count::HeadersRefused,
                    Count::CompressFailed,
                    Count::TableMiss,
                ] {
                    let of = |c: &BTreeMap<(u32, Count), u64>| -> u64 {
                        c.iter().filter(|(k, _)| k.1 == what).map(|(_, n)| n).sum()
                    };
                    assert_eq!(of(&now), of(&failed), "{way:?}: {what:?}");
                }
            }
            let maps = limit::limit_maps().unwrap();
            for k in [0, 1] {
                maps.set(slot(k), Ctl::default()).unwrap();
            }
            for i in links {
                let _ = net.delete_link(i).await;
            }
            let _ = bundle::remove(&net).await;
        });
    }
}
