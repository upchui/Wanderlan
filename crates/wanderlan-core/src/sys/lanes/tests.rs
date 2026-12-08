//! The tests of the blocks of the lanes.

use std::net::Ipv6Addr;

use super::*;
use crate::sys::hook::{HookSpec, LaneWire};
use crate::sys::tc::Direction;

/// The server of the tunnels of the tests, by IP version.
pub(crate) fn server(v6: bool) -> IpAddr {
    if v6 {
        IpAddr::V6("2001:db8::3".parse().unwrap())
    } else {
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 3))
    }
}

/// The lanes of an uplink: of a lane server (one network, or several),
/// of a lane client (one tunnel, or several with an old port), and both.
pub(crate) fn uplinks(l3: bool, v6: bool, many: bool) -> Vec<UplinkLanes> {
    let serve = |many: bool| {
        let mut out = vec![LaneServe {
            port: 51821,
            lanes: vec![51825, 51826, 51827],
        }];
        if many {
            out.push(LaneServe {
                port: 51831,
                lanes: vec![51835],
            });
        }
        out
    };
    let peers = |many: bool| {
        let lane = |lane: u8, old: Option<u16>| LaneWire {
            lane,
            local: 51824 + u16::from(lane),
            remote: 51824 + u16::from(lane),
            wire: 61000 + u16::from(lane),
            old,
        };
        let mut out = vec![LanePeer {
            server: server(false),
            port: 51821,
            lanes: vec![lane(1, None)],
        }];
        if many {
            out.push(LanePeer {
                server: server(true),
                port: 51831,
                lanes: vec![lane(1, Some(62001)), lane(2, None), lane(3, None)],
            });
        }
        out
    };
    let up = |serve, peers| UplinkLanes {
        l3,
        v6,
        serve,
        peers,
    };
    vec![
        up(serve(many), Vec::new()),
        up(Vec::new(), peers(many)),
        up(serve(many), peers(many)),
    ]
}

/// The steering of a network's device: one tunnel with lane 1, or three
/// tunnels with up to three lanes.
pub(crate) fn steer(many: bool) -> Steer {
    let mut peers = vec![SteerPeer {
        inner: Ipv4Addr::new(10, 99, 0, 2),
        lanes: vec![(1, 11)],
        first: 1,
    }];
    if many {
        peers.push(SteerPeer {
            inner: Ipv4Addr::new(10, 99, 0, 3),
            lanes: vec![(1, 11), (2, 12), (3, 13)],
            first: 2,
        });
        peers.push(SteerPeer {
            inner: Ipv4Addr::new(10, 99, 0, 4),
            lanes: vec![(2, 12)],
            first: 0,
        });
    }
    Steer { port: 51829, peers }
}

#[test]
fn strict_reverse_path_filtering_of_a_lane_device_is_the_larger_of_all_and_its_own() {
    let dir = std::env::temp_dir().join(format!("wl-lanes-rp-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let set = |dev: &str, v: &str| {
        let path = dir.join("ipv4/conf").join(dev);
        std::fs::create_dir_all(&path).unwrap();
        std::fs::write(path.join("rp_filter"), format!("{v}\n")).unwrap();
    };
    // Loose everywhere (Debian, Ubuntu): taken where it comes in.
    set("all", "0");
    set("default", "2");
    set("wlgx1", "2");
    set("ens18", "1");
    assert!(!rp_strict(&dir), "the uplink's own does not count");
    // A lane device made strict, or new ones (RHEL's default).
    set("wlgx1", "1");
    assert!(rp_strict(&dir));
    set("wlgx1", "2");
    set("default", "1");
    assert!(rp_strict(&dir));
    // `all` loose over a strict device: the larger, loose, holds.
    set("all", "2");
    assert!(!rp_strict(&dir));
    // `all` strict over loose ones.
    set("all", "1");
    set("default", "0");
    set("wlgx1", "0");
    assert!(rp_strict(&dir));
    // Nothing to read (no IPv4 sysctls): not strict.
    assert!(!rp_strict(&dir.join("none")));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The weights choose as the program does: the most score less the steps,
/// ties to the lower lane, only among the live ones.
#[test]
fn weights_choose_the_most_room_less_the_steps() {
    let w = Weights {
        generation: 5,
        score: [100, 400, 300, 900],
        step: [10, 100, 100, 0],
    };
    let live = [0, 1, 2];
    assert_eq!(w.choose(&live, [0; 4]), 1);
    assert_eq!(w.choose(&live, [0, 1, 0, 0]), 1, "a tie: the lower lane");
    assert_eq!(w.choose(&live, [0, 2, 0, 0]), 2);
    assert_eq!(w.choose(&live, [0, 9, 9, 0]), 0, "all used up");
    assert_eq!(w.choose(&[0], [0; 4]), 0);
    let b = w.to_bytes();
    assert_eq!(b.len(), Weights::SIZE);
    assert_eq!(
        u32::from_ne_bytes(b[8 + 4..12 + 4].try_into().unwrap()),
        400
    );
    assert_eq!(
        u32::from_ne_bytes(b[24 + 8..28 + 8].try_into().unwrap()),
        100
    );
}

/// The keys of the maps as the programs build them.
#[test]
fn the_keys_are_those_of_the_programs() {
    let k = PinKey {
        ifindex: 7,
        peer: Ipv4Addr::new(10, 99, 0, 2),
        hash: 0x1234_5678,
    };
    let b = k.to_bytes();
    assert_eq!(b[..4], 7u32.to_ne_bytes());
    assert_eq!(b[4..8], [10, 99, 0, 2]);
    assert_eq!(PinKey::from_bytes(&b), Some(k));
    let t = TrialKey {
        token: 0xdead_beef,
        index: 3,
    };
    assert_eq!(t.to_bytes(), [0xde, 0xad, 0xbe, 0xef, 0, 3, 0, 0]);
    // The counts of two CPUs as one.
    let c = TrialCount::merged([
        TrialCount {
            pkts: 2,
            bytes: 3000,
            first_ns: 50,
            last_ns: 90,
            sport: 0,
        },
        TrialCount::default(),
        TrialCount {
            pkts: 1,
            bytes: 1500,
            first_ns: 40,
            last_ns: 70,
            sport: 61000,
        },
    ]);
    assert_eq!(
        c,
        TrialCount {
            pkts: 3,
            bytes: 4500,
            first_ns: 40,
            last_ns: 90,
            sport: 61000
        }
    );
}

/// A program that reads the pins of the steering is given their map: the
/// pacer's egress block of a tunnel with lanes reads them, and a program
/// loaded without the map would look up whatever the placeholder's number
/// is as a descriptor of the daemon.
#[test]
fn the_pacer_of_a_tunnel_with_lanes_gets_the_map_of_the_pins() {
    use crate::sys::bpf::{IMM, LD, MAP_LANES, PSEUDO_MAP_FD, Size};
    use crate::sys::hook::PacerLanes;
    use crate::sys::hookgen::{program, uses_lanes};
    let reads_pins = |spec: &HookSpec| {
        program(spec).iter().any(|i| {
            i.code == LD | IMM | Size::DW as u8
                && i.regs >> 4 == PSEUDO_MAP_FD
                && i.imm == MAP_LANES
        })
    };
    for direction in [Direction::Ingress, Direction::Egress] {
        let plain = HookSpec::measuring(direction);
        assert!(!reads_pins(&plain) && !uses_lanes(&plain));
        let spec = HookSpec {
            pacer_lanes: Some(PacerLanes {
                base: 6,
                peer: std::net::Ipv4Addr::new(192, 0, 2, 2),
                n: 2,
            }),
            ..HookSpec::measuring(direction)
        };
        assert!(!reads_pins(&spec) || uses_lanes(&spec), "{direction:?}");
    }
}

/// What a spec of the lanes asks for: a program, its tokens, the maps.
#[test]
fn the_programs_of_the_lanes() {
    use crate::sys::hookgen::{program, uses_lanes};
    for lanes in uplinks(false, true, true) {
        for direction in [Direction::Ingress, Direction::Egress] {
            let spec = HookSpec {
                lanes: Some(lanes.clone()),
                ..HookSpec::new(direction)
            };
            assert!(!spec.is_empty());
            assert!(!program(&spec).is_empty());
            assert_eq!(
                uses_lanes(&spec),
                direction == Direction::Ingress && !lanes.serve.is_empty()
            );
        }
    }
    let spec = HookSpec {
        steer: Some(steer(true)),
        ..HookSpec::new(Direction::Egress)
    };
    assert!(
        spec.tokens().contains("steer=10.99.0.2:1,"),
        "{}",
        spec.tokens()
    );
    assert!(uses_lanes(&spec));
    let base = HookSpec {
        to_base: Some(7),
        ..HookSpec::new(Direction::Ingress)
    };
    assert_eq!(base.tokens(), "base=7");
    assert_eq!(program(&base).len(), 5, "a redirect, nothing else");
    // Nothing to do: no program.
    let none = HookSpec {
        steer: Some(Steer {
            port: 1,
            peers: Vec::new(),
        }),
        lanes: Some(UplinkLanes {
            l3: false,
            v6: false,
            serve: Vec::new(),
            peers: Vec::new(),
        }),
        ..HookSpec::new(Direction::Egress)
    };
    assert!(none.is_empty());
}

/// The one's complement sum of `bytes` (16-bit words, big endian).
fn sum16(bytes: &[u8], mut acc: u32) -> u32 {
    for c in bytes.chunks(2) {
        acc += u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]));
    }
    acc
}

/// The UDP checksum of the IP packet `ip` (whose UDP header starts at
/// `udp`; its checksum field zero for the computation).
fn udp_csum(ip: &[u8], v6: bool) -> u16 {
    let udp = if v6 { 40 } else { 20 };
    let len = ip.len() - udp;
    let mut acc = if v6 {
        sum16(&ip[8..40], 0)
    } else {
        sum16(&ip[12..20], 0)
    };
    acc += 17 + u32::try_from(len).unwrap();
    let mut seg = ip[udp..].to_vec();
    seg[6] = 0;
    seg[7] = 0;
    acc = sum16(&seg, acc);
    while acc > 0xffff {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    let c = !(acc as u16);
    if c == 0 { 0xffff } else { c }
}

/// A UDP packet of WireGuard's size (`payload` bytes, its first 4 the
/// header given), from `src` to `dst`, with a valid checksum
/// (`zero`: none), in an Ethernet frame for this host.
pub(crate) fn frame(
    src: (IpAddr, u16),
    dst: (IpAddr, u16),
    head: [u8; 4],
    payload: usize,
    zero: bool,
) -> Vec<u8> {
    let v6 = src.0.is_ipv6();
    let mut f = [&crate::sys::bpf::TEST_RUN_HOST[..], &[2, 0, 0, 0, 0, 1]].concat();
    f.extend_from_slice(if v6 { &[0x86, 0xdd] } else { &[8, 0] });
    let udp_len = 8 + payload;
    match (src.0, dst.0) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            let total = u16::try_from(20 + udp_len).unwrap();
            let mut ip = vec![0x45, 0];
            ip.extend_from_slice(&total.to_be_bytes());
            ip.extend_from_slice(&[0, 0, 0, 0, 64, 17, 0, 0]);
            ip.extend_from_slice(&s.octets());
            ip.extend_from_slice(&d.octets());
            let mut acc = sum16(&ip, 0);
            while acc > 0xffff {
                acc = (acc & 0xffff) + (acc >> 16);
            }
            ip[10..12].copy_from_slice(&(!(acc as u16)).to_be_bytes());
            f.extend(ip);
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            f.extend_from_slice(&[0x60, 0, 0, 0]);
            f.extend_from_slice(&u16::try_from(udp_len).unwrap().to_be_bytes());
            f.extend_from_slice(&[17, 64]);
            f.extend_from_slice(&s.octets());
            f.extend_from_slice(&d.octets());
        }
        _ => panic!("one family"),
    }
    f.extend_from_slice(&src.1.to_be_bytes());
    f.extend_from_slice(&dst.1.to_be_bytes());
    f.extend_from_slice(&u16::try_from(udp_len).unwrap().to_be_bytes());
    f.extend_from_slice(&[0, 0]);
    f.extend_from_slice(&head);
    f.extend((4..payload).map(|i| (i * 7 % 251) as u8));
    if !zero {
        let c = udp_csum(&f[14..], v6);
        let at = 14 + if v6 { 40 } else { 20 } + 6;
        f[at..at + 2].copy_from_slice(&c.to_be_bytes());
    }
    f
}

/// The UDP checksum in the frame is right (or zero, none).
fn checksum_holds(f: &[u8]) -> bool {
    let v6 = f[12] == 0x86;
    let at = 14 + if v6 { 40 } else { 20 } + 6;
    let field = u16::from_be_bytes([f[at], f[at + 1]]);
    field == 0 || field == udp_csum(&f[14..], v6)
}

/// The ports of the UDP packet in the frame.
fn ports(f: &[u8]) -> (u16, u16) {
    let at = 14 + if f[12] == 0x86 { 40 } else { 20 };
    (
        u16::from_be_bytes([f[at], f[at + 1]]),
        u16::from_be_bytes([f[at + 2], f[at + 3]]),
    )
}

/// The first bytes of the UDP payload in the frame.
fn head(f: &[u8]) -> [u8; 4] {
    let at = 14 + if f[12] == 0x86 { 40 } else { 20 } + 8;
    f[at..at + 4].try_into().unwrap()
}

mod in_kernel {
    use std::os::fd::{AsRawFd as _, OwnedFd};

    use super::*;
    use crate::sys::bpf::{restricted, restricted_perfmon, test_run};
    use crate::sys::hookgen::program;

    /// `TC_ACT_REDIRECT`.
    const REDIRECT_ACT: u32 = 7;
    /// `TC_ACT_UNSPEC` as a test run returns it.
    const UNSPEC: u32 = u32::MAX;
    const SHOT: u32 = 2;

    /// The program of `spec` in each variant the kernel takes here (the
    /// direct one with `CAP_PERFMON` where it needs it), with `maps`.
    fn programs(spec: &HookSpec, maps: &LaneMaps) -> Vec<(Access, OwnedFd)> {
        let direct_without = restricted(crate::sys::bpf::probe_direct).is_ok();
        Access::ALL
            .into_iter()
            .map(|access| {
                let spec = HookSpec {
                    access,
                    count: false,
                    ..spec.clone()
                };
                let mut insns = program(&spec);
                set_maps(
                    &mut insns,
                    &[
                        (MAP_LANES, maps.pins.fd().as_raw_fd()),
                        (MAP_LANE_W, maps.weights.fd().as_raw_fd()),
                        (MAP_LANE_TRIAL, maps.trials.fd().as_raw_fd()),
                    ],
                );
                let load = || crate::sys::bpf::load(&insns, "test_lanes").unwrap();
                let fd = if access == Access::Direct && !direct_without {
                    restricted_perfmon(load)
                } else {
                    restricted(load)
                };
                (access, fd)
            })
            .collect()
    }

    fn maps() -> LaneMaps {
        restricted(LaneMaps::create).unwrap()
    }

    /// A client and its lanes, over each IP version.
    fn client(v6: bool) -> IpAddr {
        if v6 {
            IpAddr::V6("2001:db8::5".parse::<Ipv6Addr>().unwrap())
        } else {
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5))
        }
    }

    /// The lane client's blocks: a lane packet to the server gets its port
    /// on the wire, the server's WireGuard port and the mark; the reply
    /// gets the ports of the lane back (also to the old port of a
    /// re-roll); the checksum stays right (and none stays none); other
    /// hosts, ports and fragments pass untouched; a packet marked already
    /// is dropped.
    #[test]
    #[ignore = "needs CAP_BPF"]
    fn the_lane_client_marks_and_unmarks() {
        let maps = maps();
        for v6 in [false, true] {
            let up = uplinks(false, true, true).remove(1);
            // Lane 1 of the tunnel over this version (the first peer is
            // over IPv4, the second over IPv6 with three lanes).
            let peer = &up.peers[usize::from(v6)];
            let s = peer.server;
            let c = client(v6);
            let out = HookSpec {
                lanes: Some(up.clone()),
                ..HookSpec::new(Direction::Egress)
            };
            let into = HookSpec {
                lanes: Some(up.clone()),
                ..HookSpec::new(Direction::Ingress)
            };
            for (access, prog) in programs(&out, &maps) {
                let what = format!("{access:?}, IPv6 {v6}");
                for w in &peer.lanes {
                    for zero in [false, true] {
                        let f = frame((c, w.local), (s, w.remote), [4, 0, 0, 0], 148, zero);
                        let (ret, got) = test_run(&prog, &f).unwrap();
                        assert_eq!(ret, UNSPEC, "{what}");
                        assert_eq!(ports(&got), (w.wire, peer.port), "{what}");
                        assert_eq!(head(&got), [4, MARK | w.lane, 0, 0], "{what}");
                        assert!(checksum_holds(&got), "{what}: checksum");
                        let at = 14 + if v6 { 40 } else { 20 } + 6;
                        assert_eq!(got[at] == 0 && got[at + 1] == 0, zero, "{what}");
                        // All else as it was.
                        let mut same = got.clone();
                        same[at - 6..at - 2].copy_from_slice(&f[at - 6..at - 2]);
                        same[at..at + 2].copy_from_slice(&f[at..at + 2]);
                        same[at + 3] = 0;
                        assert_eq!(same, f, "{what}");
                    }
                    // Marked already: dropped.
                    let f = frame((c, w.local), (s, w.remote), [4, 0xa1, 0, 0], 148, false);
                    assert_eq!(test_run(&prog, &f).unwrap().0, SHOT, "{what}");
                }
                // Another host, another port, a later fragment: untouched.
                let w = peer.lanes[0];
                let other = if v6 {
                    IpAddr::V6("2001:db8::9".parse().unwrap())
                } else {
                    IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9))
                };
                for f in [
                    frame((c, w.local), (other, w.remote), [4, 0, 0, 0], 148, false),
                    frame((c, 40000), (s, w.remote), [4, 0, 0, 0], 148, false),
                ] {
                    assert_eq!(test_run(&prog, &f).unwrap(), (UNSPEC, f.clone()), "{what}");
                }
                if !v6 {
                    let mut f = frame((c, w.local), (s, w.remote), [4, 0, 0, 0], 148, false);
                    f[14 + 6] = 0x00;
                    f[14 + 7] = 0xb9;
                    assert_eq!(test_run(&prog, &f).unwrap(), (UNSPEC, f.clone()), "{what}");
                    // A first fragment (more to come) is marked: its sum
                    // is the full one.
                    let mut f = frame((c, w.local), (s, w.remote), [4, 0, 0, 0], 148, false);
                    f[14 + 6] = 0x20;
                    let (ret, got) = test_run(&prog, &f).unwrap();
                    assert_eq!(ret, UNSPEC);
                    assert!(checksum_holds(&got) && head(&got)[1] == MARK | 1, "{what}");
                }
            }
            for (access, prog) in programs(&into, &maps) {
                let what = format!("{access:?}, IPv6 {v6}");
                for w in &peer.lanes {
                    for port in std::iter::once(w.wire).chain(w.old) {
                        let f = frame((s, peer.port), (c, port), [4, 0, 0, 0], 148, false);
                        let (ret, got) = test_run(&prog, &f).unwrap();
                        assert_eq!(ret, UNSPEC, "{what}");
                        assert_eq!(ports(&got), (w.remote, w.local), "{what}");
                        assert!(checksum_holds(&got), "{what}: checksum");
                    }
                }
                // From another port of the server: untouched.
                let f = frame(
                    (s, 51822),
                    (c, peer.lanes[0].wire),
                    [4, 0, 0, 0],
                    148,
                    false,
                );
                assert_eq!(test_run(&prog, &f).unwrap(), (UNSPEC, f.clone()), "{what}");
            }
        }
    }

    /// The lane server's blocks: a marked message to the WireGuard port
    /// loses its mark (checksum right) and goes to the socket of its
    /// lane's device, which a test run cannot assign (dropped); a lane-0
    /// message, a reserved byte of another tag and a first fragment pass
    /// untouched; a lane the network does not have is dropped. Its
    /// replies leave from the WireGuard port.
    #[test]
    #[ignore = "needs CAP_BPF"]
    fn the_lane_server_muxes_and_unmuxes() {
        let maps = maps();
        for v6 in [false, true] {
            let up = uplinks(false, true, false).remove(0);
            let s = server(v6);
            let c = client(v6);
            let into = HookSpec {
                lanes: Some(up.clone()),
                ..HookSpec::new(Direction::Ingress)
            };
            let out = HookSpec {
                lanes: Some(up.clone()),
                ..HookSpec::new(Direction::Egress)
            };
            // A socket on lane 1's port: the lookup finds it.
            let _sock = std::net::UdpSocket::bind(if v6 { "[::]:51825" } else { "0.0.0.0:51825" });
            for (access, prog) in programs(&into, &maps) {
                let what = format!("{access:?}, IPv6 {v6}");
                for lane in 1..=3u8 {
                    let f = frame((c, 61001), (s, 51821), [1, MARK | lane, 0, 0], 148, false);
                    let (ret, got) = test_run(&prog, &f).unwrap();
                    assert_eq!(ret, SHOT, "{what}: no tc ingress in a test run");
                    assert_eq!(head(&got), [1, 0, 0, 0], "{what}");
                    assert_eq!(ports(&got), (61001, 51821), "{what}: the ports stay");
                    assert!(checksum_holds(&got), "{what}");
                }
                let mut pass: Vec<Vec<u8>> = vec![
                    frame((c, 61001), (s, 51821), [4, 0, 0, 0], 148, false),
                    frame((c, 61001), (s, 51821), [4, 0x31, 0, 0], 148, false),
                    frame((c, 61001), (s, 51822), [4, 0xa1, 0, 0], 148, false),
                ];
                if !v6 {
                    let mut f = frame((c, 61001), (s, 51821), [4, 0xa1, 0, 0], 148, false);
                    f[14 + 6] = 0x20;
                    pass.push(f);
                }
                for f in pass {
                    assert_eq!(test_run(&prog, &f).unwrap(), (UNSPEC, f.clone()), "{what}");
                }
                let f = frame((c, 61001), (s, 51821), [4, MARK | 5, 0, 0], 148, false);
                assert_eq!(test_run(&prog, &f).unwrap().0, SHOT, "{what}");
                // From the wire straight to a lane device's own port (a
                // client whose mark is not in place yet): dropped, only
                // the mux hands packets there.
                for port in [51825, 51826, 51827] {
                    let f = frame((c, 61001), (s, port), [1, 0, 0, 0], 148, false);
                    assert_eq!(test_run(&prog, &f).unwrap().0, SHOT, "{what}: to {port}");
                }
            }
            for (access, prog) in programs(&out, &maps) {
                let what = format!("{access:?}, IPv6 {v6}");
                for port in [51825, 51826, 51827] {
                    let f = frame((s, port), (c, 61001), [2, 0, 0, 0], 92, false);
                    let (ret, got) = test_run(&prog, &f).unwrap();
                    assert_eq!(ret, UNSPEC, "{what}");
                    assert_eq!(ports(&got), (51821, 61001), "{what}");
                    assert!(checksum_holds(&got), "{what}");
                }
                let f = frame((s, 51821), (c, 61001), [4, 0, 0, 0], 92, false);
                assert_eq!(test_run(&prog, &f).unwrap(), (UNSPEC, f.clone()), "{what}");
            }
        }
    }

    /// The trials: a trial packet of an armed candidate is counted (this
    /// CPU's copy, its source port kept) and dropped, one of no armed
    /// candidate dropped uncounted, the warm-up dropped; a ping of an
    /// armed candidate comes back as a pong (addresses, ports and MACs
    /// swapped, the checksum right), one of no armed candidate is dropped.
    #[test]
    #[ignore = "needs CAP_BPF"]
    fn trials_are_counted_and_pings_reflected() {
        let maps = maps();
        for v6 in [false, true] {
            let up = uplinks(false, true, false).remove(0);
            let s = server(v6);
            let c = client(v6);
            let into = HookSpec {
                lanes: Some(up),
                ..HookSpec::new(Direction::Ingress)
            };
            let key = TrialKey {
                token: 0x0102_0304 + u32::from(v6),
                index: 2,
            };
            let trial = |kind: u8, token: u32| {
                let mut f = frame((c, 61002), (s, 51821), [kind, MARK, 0, 0], 1200, false);
                let at = 14 + if v6 { 40 } else { 20 } + 8 + 4;
                f[at..at + 4].copy_from_slice(&token.to_be_bytes());
                f[at + 4..at + 6].copy_from_slice(&key.index.to_be_bytes());
                let csum = udp_csum(&f[14..], v6);
                let ck = 14 + if v6 { 40 } else { 20 } + 6;
                f[ck..ck + 2].copy_from_slice(&csum.to_be_bytes());
                f
            };
            for (access, prog) in programs(&into, &maps) {
                let what = format!("{access:?}, IPv6 {v6}");
                restricted(|| maps.arm(key)).unwrap();
                for _ in 0..3 {
                    assert_eq!(test_run(&prog, &trial(TRIAL, key.token)).unwrap().0, SHOT);
                }
                assert_eq!(test_run(&prog, &trial(WARMUP, key.token)).unwrap().0, SHOT);
                assert_eq!(test_run(&prog, &trial(TRIAL, 99)).unwrap().0, SHOT);
                let count = restricted(|| maps.trial(key)).unwrap().unwrap();
                assert_eq!(count.pkts, 3, "{what}");
                assert_eq!(count.sport, 61002, "{what}");
                assert!(
                    count.bytes >= 3 * 1200 && count.first_ns <= count.last_ns,
                    "{what}"
                );
                // A ping.
                let ping = trial(PING, key.token);
                let (ret, got) = test_run(&prog, &ping).unwrap();
                assert_eq!(ret, REDIRECT_ACT, "{what}");
                assert_eq!(ports(&got), (51821, 61002), "{what}");
                assert_eq!(got[..6], ping[6..12], "{what}: MACs swapped");
                assert_eq!(got[6..12], ping[..6], "{what}");
                let (sa, da) = if v6 { (22, 38) } else { (26, 30) };
                let len = if v6 { 16 } else { 4 };
                assert_eq!(got[sa..sa + len], ping[da..da + len], "{what}");
                assert_eq!(got[da..da + len], ping[sa..sa + len], "{what}");
                assert_eq!(head(&got)[0], PONG, "{what}");
                assert!(checksum_holds(&got), "{what}");
                assert_eq!(test_run(&prog, &trial(PING, 99)).unwrap().0, SHOT, "{what}");
                restricted(|| maps.disarm(key)).unwrap();
                assert_eq!(restricted(|| maps.trial(key)).unwrap(), None);
                assert_eq!(test_run(&prog, &ping).unwrap().0, SHOT, "{what}: disarmed");
            }
        }
    }

    /// The program of a lane device sends everything to the network's
    /// device.
    #[test]
    #[ignore = "needs CAP_BPF"]
    fn a_lane_device_hands_everything_to_the_network_s_device() {
        let maps = maps();
        let spec = HookSpec {
            to_base: Some(1),
            ..HookSpec::new(Direction::Ingress)
        };
        for (_, prog) in programs(&spec, &maps) {
            let f = frame((client(false), 1), (server(false), 2), [0; 4], 64, false);
            assert_eq!(test_run(&prog, &f).unwrap().0, REDIRECT_ACT);
        }
    }

    /// The steering (behind a block that gives each frame the hash in its
    /// UDP source port, as a test run computes none of its own): a new
    /// flow goes to the lane with the most score less its steps, a later
    /// frame of it stays there, a new generation of the weights starts the
    /// counts anew, without weights the static lane; a pin to a lane that
    /// is not live is made anew; other peers, ports and non-UDP pass.
    #[test]
    #[ignore = "needs CAP_BPF"]
    fn new_flows_follow_the_weights_and_stay_where_they_are_pinned() {
        let maps = maps();
        let peer = Ipv4Addr::new(10, 99, 0, 3);
        let steer = steer(true);
        let live = [0u8, 1, 2, 3];
        for access in Access::ALL {
            let spec = HookSpec {
                steer: Some(steer.clone()),
                access,
                count: false,
                ..HookSpec::new(Direction::Egress)
            };
            // The hash from the source port, before the program.
            let mut a = Asm::default();
            a.mov(R6, R1);
            let ok = a.label();
            let h = read(&mut a, Access::Helper, (20, 2), -8, R5, ok);
            h.ldx(&mut a, Size::H, R2, 0);
            a.swap16(R2);
            a.mov(R1, R6);
            a.call(SET_HASH);
            a.bind(ok);
            a.mov(R1, R6);
            let mut insns = a.finish();
            let rest = program(&spec);
            insns.extend(rest.into_iter().skip(1));
            set_maps(
                &mut insns,
                &[
                    (MAP_LANES, maps.pins.fd().as_raw_fd()),
                    (MAP_LANE_W, maps.weights.fd().as_raw_fd()),
                    (MAP_LANE_TRIAL, maps.trials.fd().as_raw_fd()),
                ],
            );
            let direct_without = restricted(crate::sys::bpf::probe_direct).is_ok();
            let load = || crate::sys::bpf::load(&insns, "test_steer").unwrap();
            let prog = if access == Access::Direct && !direct_without {
                restricted_perfmon(load)
            } else {
                restricted(load)
            };
            // An IPv4 packet at offset 0 (a WireGuard device); its source
            // address 8.0.x.y makes the test run's Ethernet type IPv4.
            let packet = |dst: Ipv4Addr, sport: u16, dport: u16, proto: u8| {
                let mut f = vec![0x45, 0, 0, 64, 0, 0, 0, 0, 64, proto, 0, 0, 8, 0, 0, 1];
                f.extend_from_slice(&dst.octets());
                f.extend_from_slice(&sport.to_be_bytes());
                f.extend_from_slice(&dport.to_be_bytes());
                f.extend_from_slice(&[0, 44, 0, 0]);
                f.extend(std::iter::repeat_n(0u8, 36));
                f
            };
            let pin = |hash: u16| {
                restricted(|| maps.pins())
                    .unwrap()
                    .into_iter()
                    .find(|(k, _)| k.peer == peer && k.hash == u32::from(hash))
                    .map(|(_, l)| l)
            };
            let send = |sport: u16| {
                let ret = test_run(&prog, &packet(peer, sport, 51829, 17)).unwrap().0;
                let lane = pin(sport).unwrap();
                assert_eq!(ret, if lane == 0 { UNSPEC } else { REDIRECT_ACT });
                lane
            };
            let base = 1000 * (access as u16 + 1);
            // Without weights: the static lane.
            restricted(|| maps.forget_weights(1, peer)).unwrap();
            assert_eq!(send(base), 2);
            let mut w = Weights {
                generation: 5,
                score: [100, 400, 300, 50],
                step: [10, 100, 100, 10],
            };
            restricted(|| maps.set_weights(1, peer, &w)).unwrap();
            let mut new = [0u8; 4];
            for sport in base + 1..base + 8 {
                let want = w.choose(&live, new);
                assert_eq!(send(sport), u32::from(want), "{access:?} flow {sport}");
                new[usize::from(want)] += 1;
            }
            // A later frame of a flow keeps its lane.
            assert_eq!(send(base + 1), 1);
            // A new generation: the counts start anew.
            w.generation = 6;
            restricted(|| maps.set_weights(1, peer, &w)).unwrap();
            assert_eq!(send(base + 20), 1);
            // A pin to a lane that is not live: made anew.
            let other = Ipv4Addr::new(10, 99, 0, 4);
            let f = packet(other, base + 30, 51829, 17);
            assert_eq!(test_run(&prog, &f).unwrap().0, UNSPEC, "its static lane 0");
            restricted(|| {
                maps.pins.update(
                    &PinKey {
                        ifindex: 1,
                        peer: other,
                        hash: u32::from(base + 31),
                    }
                    .to_bytes(),
                    &[3, 0, 0, 0, 0, 0, 0, 0],
                )
            })
            .unwrap();
            let f = packet(other, base + 31, 51829, 17);
            assert_eq!(test_run(&prog, &f).unwrap().0, UNSPEC);
            // Others pass, unpinned.
            for f in [
                packet(Ipv4Addr::new(10, 99, 0, 9), base + 40, 51829, 17),
                packet(peer, base + 41, 51828, 17),
                packet(peer, base + 42, 51829, 6),
            ] {
                assert_eq!(test_run(&prog, &f).unwrap(), (UNSPEC, f.clone()));
            }
            assert_eq!(pin(base + 41), None);
        }
    }
}
