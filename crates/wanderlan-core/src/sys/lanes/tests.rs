//! The tests of the blocks of the lanes.

use std::net::Ipv6Addr;

use super::*;
use crate::lanes::MOST_TUNNELS;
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
        stripe: 0,
    }];
    if many {
        peers.push(SteerPeer {
            inner: Ipv4Addr::new(10, 99, 0, 3),
            lanes: vec![(1, 11), (2, 12), (3, 13)],
            first: 2,
            stripe: 0,
        });
        peers.push(SteerPeer {
            inner: Ipv4Addr::new(10, 99, 0, 4),
            lanes: vec![(2, 12)],
            first: 0,
            stripe: 0,
        });
    }
    Steer {
        port: 51829,
        peers,
        stamp: false,
    }
}

/// The steering of so many tunnels with so many lanes each (lane 0 too).
fn tunnels(n: u16, lanes: u8) -> Steer {
    let peer = |i: u16| {
        let [a, b] = i.to_be_bytes();
        SteerPeer {
            inner: Ipv4Addr::new(10, 99, a, b),
            lanes: (1..lanes).map(|l| (l, 10 + u32::from(l))).collect(),
            first: 0,
            stripe: 0,
        }
    };
    Steer {
        port: 51829,
        peers: (0..n).map(peer).collect(),
        stamp: false,
    }
}

/// The program of a network's WireGuard device with that steering, or why
/// its jumps do not reach.
fn steering_of(steer: Steer, access: Access) -> Result<Vec<Insn>, String> {
    assembled(steer, access).finish()
}

fn assembled(steer: Steer, access: Access) -> Asm {
    crate::sys::hookgen::assemble(&HookSpec {
        steer: Some(steer),
        access,
        count: false,
        ..HookSpec::new(Direction::Egress)
    })
}

/// The jumps of the program reach over all tunnels with the lanes a box offers
/// for so many ([`crate::lanes::most_for`]), before the kernel adds to it.
#[test]
fn the_steering_has_room_for_many_tunnels() {
    let lanes = |n: usize| crate::lanes::most_for(n);
    for n in MOST_TUNNELS {
        assert!(lanes(n + 1) < lanes(n), "{n} is the last one");
        let (count, lanes) = (u16::try_from(n).unwrap(), lanes(n));
        for access in Access::ALL {
            let program = steering_of(tunnels(count, lanes), access);
            assert!(program.is_ok(), "{n} tunnels, {lanes} lanes, {access:?}");
        }
    }
    // (Twenty more have room only with steps on the way of the jumps.)
    let more = || assembled(tunnels(70, 16), Access::Helper);
    assert!(more().without_steps().is_err());
    assert!(more().finish().is_ok());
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

/// One value per lane, `first` those of the lanes from 0 on, the others 0.
fn by_lane<T: Copy + Default, const N: usize>(first: [T; N]) -> [T; LANES] {
    let mut out = [T::default(); LANES];
    out[..N].copy_from_slice(&first);
    out
}

/// The weights choose as the program does: the most score less the steps,
/// ties to the lower lane, only among the live ones.
#[test]
fn weights_choose_the_most_room_less_the_steps() {
    let w = Weights {
        generation: 5,
        score: by_lane([100, 400, 300, 900]),
        step: by_lane([10, 100, 100, 0]),
        ..Weights::default()
    };
    let live = [0, 1, 2];
    assert_eq!(w.choose(&live, [0; LANES]), 1);
    assert_eq!(
        w.choose(&live, by_lane([0, 1, 0, 0])),
        1,
        "a tie: the lower lane"
    );
    assert_eq!(w.choose(&live, by_lane([0, 2, 0, 0])), 2);
    assert_eq!(w.choose(&live, by_lane([0, 9, 9, 0])), 0, "all used up");
    assert_eq!(w.choose(&[0], [0; LANES]), 0);
    // A lane that takes no new flows, however much room it has; lane 0
    // takes them where no other does.
    let idle = |idle: u32| Weights { idle, ..w };
    assert_eq!(idle(1 << 1).choose(&live, [0; LANES]), 2);
    assert_eq!(idle(1 << 1 | 1 << 2).choose(&live, [0; LANES]), 0);
    assert_eq!(idle(u32::MAX).choose(&live, [0; LANES]), 0);
    // The last lane there can be.
    let mut far = w;
    far.score[LANES - 1] = 1000;
    assert_eq!(far.choose(&[0, 1, 15], [0; LANES]), 15);
}

/// The weights in the map as the program reads them: the generation at 0,
/// the stripe at 4 (zero where there is none), the idle lanes at 8, the
/// counts of new flows at 16 (none yet), the scores at 32, the steps behind
/// them.
#[test]
fn the_weights_are_laid_out_as_the_program_reads_them() {
    let at = |b: &[u8; Weights::SIZE], i: i16| {
        let i = usize::try_from(i).unwrap();
        u32::from_ne_bytes(b[i..i + 4].try_into().unwrap())
    };
    let mut w = Weights {
        generation: 5,
        stripe: 3,
        idle: 0x8002,
        score: by_lane([100, 400, 300, 900]),
        step: by_lane([10, 100, 70, 0]),
    };
    (w.score[LANES - 1], w.step[LANES - 1]) = (77, 7);
    let b = w.to_bytes();
    assert_eq!(b.len(), 160);
    assert_eq!(at(&b, W_GEN), 5);
    assert_eq!(at(&b, W_STRIPE), 3);
    assert_eq!(at(&b, W_IDLE), 0x8002);
    let new = usize::try_from(W_NEW).unwrap();
    assert_eq!(b[new..new + LANES], [0; LANES]);
    assert_eq!(usize::try_from(W_SCORE).unwrap(), new + LANES);
    for l in 0..LANES {
        let off = 4 * i16::try_from(l).unwrap();
        assert_eq!(at(&b, W_SCORE + off), w.score[l]);
        assert_eq!(at(&b, W_STEP + off), w.step[l]);
    }
    let off = Weights { stripe: 0, ..w };
    assert_eq!(off.to_bytes()[4..8], [0; 4]);
    assert_eq!(off.to_bytes()[..4], b[..4]);
    assert_eq!(off.to_bytes()[8..], b[8..]);
}

/// The stripe of the environment: 1 to 255, anything else off.
#[test]
fn the_stripe_is_a_number_of_1_to_255_or_off() {
    for (value, want) in [
        (None, 0),
        (Some(""), 0),
        (Some("0"), 0),
        (Some("1"), 1),
        (Some(" 16\n"), 16),
        (Some("255"), 255),
        (Some("256"), 0),
        (Some("-1"), 0),
        (Some("on"), 0),
    ] {
        assert_eq!(stripe_of(value), want, "{value:?}");
    }
}

/// A striped flow goes round the live lanes `stripe` skbs on each, its
/// first `stripe` on the lane it was pinned to (where its first left), on
/// to the next live lane; without a stripe where its pin says.
#[test]
fn a_striped_flow_goes_round_the_live_lanes_from_its_own() {
    // The lanes of the skbs after the first (which left on `lane`).
    let lanes = |live: &[u8], lane: u8, stripe: u8, n: usize| {
        let mut word = stripe_word(live, lane, stripe);
        let mut out = vec![lane];
        for _ in 1..n {
            match striped(live, word) {
                Some((l, next)) => {
                    out.push(l);
                    word = next;
                }
                None => out.push(lane),
            }
        }
        out
    };
    let live = [0, 1, 2, 3];
    assert_eq!(lanes(&live, 2, 1, 8), [2, 3, 0, 1, 2, 3, 0, 1]);
    assert_eq!(lanes(&live, 0, 2, 9), [0, 0, 1, 1, 2, 2, 3, 3, 0]);
    assert_eq!(lanes(&live, 3, 3, 8), [3, 3, 3, 0, 0, 0, 1, 1]);
    // Lane 1 not live: round lanes 0, 2, 3.
    assert_eq!(lanes(&[0, 2, 3], 2, 1, 5), [2, 3, 0, 2, 3]);
    // No stripe, one lane: where the pin says.
    assert_eq!(lanes(&live, 2, 0, 4), [2; 4]);
    assert_eq!(stripe_word(&live, 2, 0), 0);
    assert_eq!(striped(&[0], stripe_word(&[0], 0, 4)), None);
    // The word: the stripe in the low byte, the count above it.
    assert_eq!(stripe_word(&live, 2, 4), ((2 * 4 + 1) << 8) | 4);
    // The count wraps in its 24 bits, the stripe stays.
    let word = 0xffff_ff05;
    assert_eq!(striped(&live, word).unwrap().1, 5);
}

/// A lost direction need not take a lane out of the live set. Test
/// three ARP attempts a second apart, then the full 40 s of a lane
/// outage. Include a set with a gap in its lane numbers.
#[test]
fn arp_retries_reach_another_lane_during_a_one_way_outage() {
    for mut peer in steer(true).peers {
        for n in (1..=peer.lanes.len()).rev() {
            peer.lanes.truncate(n);
            let lanes = live(&peer);
            for start in (0..(1u64 << ARP_SHIFT)).step_by(1_000_000) {
                let mut last = None;
                let mut lost = 0;
                for sec in 0..40 {
                    let at = start + sec * 1_000_000_000;
                    let lane = lanes[(at >> ARP_SHIFT) as usize % lanes.len()];
                    lost = if last == Some(lane) { lost + 1 } else { 1 };
                    assert!(lost < 3, "{lanes:?}, {start}, {sec}");
                    last = Some(lane);
                }
            }
        }
    }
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
    // With the lane relay its subflows stay.
    let keep = HookSpec {
        to_base_keep: Some((51824, 51827)),
        ..base.clone()
    };
    assert_eq!(keep.tokens(), "base=7 keep=51824-51827");
    assert!(program(&keep).len() > 5);
    assert_ne!(keep.hash(), base.hash());
    // Nothing to do: no program.
    let none = HookSpec {
        steer: Some(Steer {
            port: 1,
            peers: Vec::new(),
            stamp: false,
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
    use crate::sys::bpf::{restricted, test_run};
    use crate::sys::hookgen::program;

    /// `TC_ACT_REDIRECT`.
    const REDIRECT_ACT: u32 = 7;
    /// `TC_ACT_UNSPEC` as a test run returns it.
    const UNSPEC: u32 = u32::MAX;
    const SHOT: u32 = 2;

    /// The program of `spec` in each variant the kernel takes here (the
    /// direct one with `CAP_PERFMON` where it needs it), with `maps`.
    fn programs(spec: &HookSpec, maps: &LaneMaps) -> Vec<(Access, OwnedFd)> {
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
                )
                .unwrap();
                let load = || crate::sys::bpf::load(&insns, "test_lanes").unwrap();
                let fd = restricted(load);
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
                        if !v6 {
                            // A first fragment too (the kernel puts the
                            // packet together for the lane's device).
                            let mut f = f.clone();
                            f[14 + 6] = 0x20;
                            let (ret, got) = test_run(&prog, &f).unwrap();
                            assert_eq!((ret, ports(&got)), (UNSPEC, (w.remote, w.local)));
                            assert!(checksum_holds(&got), "{what}: a first fragment");
                        }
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
    /// lane's device, which a test run cannot assign (dropped); a first
    /// fragment of one loses its mark and gets the port of that device
    /// (the sum of the whole packet right with it), the later ones pass; a
    /// lane-0 message, in fragments too, and a reserved byte of another tag
    /// pass untouched; a lane the network does not have is dropped. Its
    /// replies leave from the WireGuard port, their first fragments too.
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
                    // `frame` as a first fragment, or one at offset 1480.
                    let fragment = |mut f: Vec<u8>, at: u8| {
                        f[14 + 6] = if at == 0 { 0x20 } else { 0 };
                        f[14 + 7] = at;
                        f
                    };
                    let to = |head| frame((c, 61001), (s, 51821), head, 148, false);
                    for lane in 1..=3u8 {
                        for zero in [false, true] {
                            let head4 = [4, MARK | lane, 0, 0];
                            let f = frame((c, 61001), (s, 51821), head4, 148, zero);
                            let f = fragment(f, 0);
                            let (ret, got) = test_run(&prog, &f).unwrap();
                            assert_eq!(ret, UNSPEC, "{what}: lane {lane}");
                            assert_eq!(head(&got), [4, 0, 0, 0], "{what}: lane {lane}");
                            let port = 51824 + u16::from(lane);
                            assert_eq!(ports(&got), (61001, port), "{what}");
                            // (The sum is that of all fragments: here the
                            // first is all of the packet.)
                            assert!(checksum_holds(&got), "{what}: lane {lane}");
                            assert_eq!(got[14 + 26] == 0 && got[14 + 27] == 0, zero);
                            // All else as it was.
                            let mut same = got.clone();
                            same[14 + 22..14 + 28].copy_from_slice(&f[14 + 22..14 + 28]);
                            same[14 + 29] = f[14 + 29];
                            assert_eq!(same, f, "{what}: lane {lane}");
                        }
                    }
                    let f = fragment(to([4, MARK | 5, 0, 0]), 0);
                    assert_eq!(test_run(&prog, &f).unwrap().0, SHOT, "{what}");
                    pass.extend([
                        fragment(to([4, MARK | 1, 0, 0]), 185),
                        fragment(to([4, 0, 0, 0]), 0),
                        fragment(to([4, 0x31, 0, 0]), 0),
                        fragment(to([TRIAL, MARK | 1, 0, 0]), 0),
                        fragment(to([PING, MARK | 1, 0, 0]), 0),
                    ]);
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
                if !v6 {
                    let mut f = frame((s, 51826), (c, 61001), [4, 0, 0, 0], 92, false);
                    f[14 + 6] = 0x20;
                    let (ret, got) = test_run(&prog, &f).unwrap();
                    assert_eq!((ret, ports(&got)), (UNSPEC, (51821, 61001)), "{what}");
                    assert!(checksum_holds(&got), "{what}: a first fragment");
                }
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

    /// An IPv4 packet as a WireGuard device has it (no MAC header; the
    /// source 8.0.0.1 makes a test run's Ethernet type IPv4): protocol
    /// `proto`, ports `sport` and `dport`, the fragment field `frag`.
    fn l3(proto: u8, sport: u16, dport: u16, frag: u16) -> Vec<u8> {
        let mut f = vec![
            0x45, 0, 0, 60, 0, 0, 0, 0, 64, proto, 0, 0, 8, 0, 0, 1, 10, 0, 0, 2,
        ];
        f[6..8].copy_from_slice(&frag.to_be_bytes());
        f.extend_from_slice(&sport.to_be_bytes());
        f.extend_from_slice(&dport.to_be_bytes());
        f.resize(60, 0);
        f
    }

    /// With the lane relay the program of a lane device keeps TCP from or
    /// to the relay's ports on the lane and sends everything else to the
    /// network's device: UDP to those ports, TCP to others, a later
    /// fragment, a header with options.
    #[test]
    #[ignore = "needs CAP_BPF"]
    fn a_lane_device_keeps_the_relay_s_subflows() {
        let maps = maps();
        let spec = HookSpec {
            to_base: Some(1),
            to_base_keep: Some((51824, 51827)),
            ..HookSpec::new(Direction::Ingress)
        };
        for (access, prog) in programs(&spec, &maps) {
            for (what, f, want) in [
                ("to P_0", l3(6, 40000, 51824, 0), UNSPEC),
                ("to P_3", l3(6, 40000, 51827, 0), UNSPEC),
                ("from P_2", l3(6, 51826, 40000, 0x4000), UNSPEC),
                ("UDP to P_0", l3(17, 40000, 51824, 0), REDIRECT_ACT),
                ("TCP elsewhere", l3(6, 40000, 51823, 0), REDIRECT_ACT),
                ("TCP above", l3(6, 51828, 443, 0), REDIRECT_ACT),
                (
                    "a later fragment",
                    l3(6, 40000, 51824, 0x0010),
                    REDIRECT_ACT,
                ),
            ] {
                assert_eq!(test_run(&prog, &f).unwrap().0, want, "{access:?}: {what}");
            }
            let mut options = l3(6, 40000, 51824, 0);
            options[0] = 0x46;
            assert_eq!(
                test_run(&prog, &options).unwrap().0,
                REDIRECT_ACT,
                "{access:?}"
            );
        }
    }

    /// The program of the steering `steer` in the variant `access`, with
    /// `maps`, behind a block that gives each frame the hash in its UDP
    /// source port (a test run computes none of its own). `redirects`:
    /// each redirect returns the index of its device instead (a test run
    /// says nowhere where a packet would go).
    fn steering(maps: &LaneMaps, steer: &Steer, access: Access, redirects: bool) -> OwnedFd {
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
        let mut insns = a.finish().unwrap();
        let rest = program(&spec);
        insns.extend(rest.into_iter().skip(1));
        if redirects {
            let mut a = Asm::default();
            a.mov(R0, R1);
            let ifindex = a.finish().unwrap()[0];
            for i in insns
                .iter_mut()
                .filter(|i| i.code == JMP | CALL && i.imm == REDIRECT)
            {
                *i = ifindex;
            }
        }
        set_maps(
            &mut insns,
            &[
                (MAP_LANES, maps.pins.fd().as_raw_fd()),
                (MAP_LANE_W, maps.weights.fd().as_raw_fd()),
                (MAP_LANE_TRIAL, maps.trials.fd().as_raw_fd()),
            ],
        )
        .unwrap();
        let load = || crate::sys::bpf::load(&insns, "test_steer").unwrap();
        restricted(load)
    }

    /// An IPv4 packet at offset 0 (a WireGuard device); its source address
    /// 8.0.x.y makes the test run's Ethernet type IPv4.
    fn packet(dst: Ipv4Addr, sport: u16, dport: u16, proto: u8) -> Vec<u8> {
        let mut f = vec![0x45, 0, 0, 64, 0, 0, 0, 0, 64, proto, 0, 0, 8, 0, 0, 1];
        f.extend_from_slice(&dst.octets());
        f.extend_from_slice(&sport.to_be_bytes());
        f.extend_from_slice(&dport.to_be_bytes());
        f.extend_from_slice(&[0, 44, 0, 0]);
        f.extend(std::iter::repeat_n(0u8, 36));
        f
    }

    /// The kernel takes the steering of as many tunnels as a box offers lanes
    /// for: its verifier goes through a million instructions at most (340,000
    /// for 64 tunnels with 16 lanes).
    #[test]
    #[ignore = "needs CAP_BPF"]
    fn the_kernel_takes_the_steering_of_many_tunnels() {
        let maps = maps();
        for n in MOST_TUNNELS {
            let (count, lanes) = (u16::try_from(n).unwrap(), crate::lanes::most_for(n));
            for access in Access::ALL {
                let mut insns = steering_of(tunnels(count, lanes), access).unwrap();
                set_maps(
                    &mut insns,
                    &[
                        (MAP_LANES, maps.pins.fd().as_raw_fd()),
                        (MAP_LANE_W, maps.weights.fd().as_raw_fd()),
                        (MAP_LANE_TRIAL, maps.trials.fd().as_raw_fd()),
                    ],
                )
                .unwrap();
                let loaded = restricted(|| crate::sys::bpf::load_stats(&insns, "test_steer"));
                match loaded {
                    Ok((_, log)) => eprintln!("{n} tunnels, {lanes} lanes, {access:?}: {log}"),
                    Err(e) => panic!("{n} tunnels, {lanes} lanes, {access:?}: {e}"),
                }
            }
        }
    }

    /// The steering: a new flow goes to the lane with the most score less
    /// its steps, a later frame of it stays there, a new generation of the
    /// weights starts the counts anew, without weights the static lane; a
    /// pin to a lane that is not live is made anew; other peers, ports and
    /// non-UDP pass.
    #[test]
    #[ignore = "needs CAP_BPF"]
    fn new_flows_follow_the_weights_and_stay_where_they_are_pinned() {
        let maps = maps();
        let peer = Ipv4Addr::new(10, 99, 0, 3);
        let steer = steer(true);
        let live = [0u8, 1, 2, 3];
        for access in Access::ALL {
            let prog = steering(&maps, &steer, access, false);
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
                score: by_lane([100, 400, 300, 50]),
                step: by_lane([10, 100, 100, 10]),
                ..Weights::default()
            };
            restricted(|| maps.set_weights(1, peer, &w)).unwrap();
            let mut new = [0u8; LANES];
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
            // A lane that takes no new flows: the next ones go elsewhere,
            // those pinned to it stay.
            w.generation = 7;
            w.idle = 1 << 1;
            restricted(|| maps.set_weights(1, peer, &w)).unwrap();
            assert_eq!(send(base + 21), 2, "{access:?}: lane 1 is idle");
            assert_eq!(send(base + 20), 1, "{access:?}: a pinned flow stays");
            w.generation = 8;
            w.idle = 0b1110;
            restricted(|| maps.set_weights(1, peer, &w)).unwrap();
            assert_eq!(send(base + 22), 0, "{access:?}: only lane 0 is left");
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

    /// ARP requests and replies use the lane of the clock even if a flow
    /// with the same hash already has a pin. No change to that flow, or
    /// to a short IP fragment whose payload looks like an ARP header.
    #[test]
    #[ignore = "needs CAP_BPF"]
    fn arp_uses_the_clock_instead_of_the_flow_pin() {
        use crate::sys::pacer::monotonic_ns;

        let maps = maps();
        let steer = steer(true);
        for access in Access::ALL {
            let prog = steering(&maps, &steer, access, true);
            for peer in &steer.peers {
                let lanes = live(peer);
                let lane = || lanes[(monotonic_ns() >> ARP_SHIFT) as usize % lanes.len()];
                let send = |f: &[u8]| lane_of(test_run(&prog, f).unwrap().0);
                let mut f = packet(peer.inner, 42, steer.port, 17);
                f.resize(96, 0);
                f[3] = 96;
                f[25] = 76;
                f[28] = 8;
                let pinned = send(&f);
                for tag in [false, true] {
                    let mut frame = f.clone();
                    let at = if tag { 52 } else { 48 };
                    if tag {
                        frame[48..52].copy_from_slice(&[0x81, 0, 0, 20]);
                    }
                    for op in [1, 2] {
                        frame[at..at + 10].copy_from_slice(&[8, 6, 0, 1, 8, 0, 6, 4, 0, op]);
                        let before = lane();
                        let got = send(&frame);
                        assert!(got == before || got == lane(), "{access:?}, {tag}, {op}");
                    }
                    frame[7] = 1;
                    assert_eq!(send(&frame), pinned);
                    frame[7] = 0;
                    frame[at + 1] = 0;
                    assert_eq!(send(&frame), pinned);
                    assert_eq!(pin_of(&maps, peer.inner, 42), (pinned.into(), 0));
                }
            }
        }
    }

    /// With all the lanes there can be: the verifier takes the program, and
    /// 32 new flows go two to each lane where all have the same room; the
    /// upper half idle, the next ones take the lower half.
    #[test]
    #[ignore = "needs CAP_BPF"]
    fn sixteen_lanes_share_the_new_flows() {
        let maps = maps();
        let peer = Ipv4Addr::new(10, 99, 0, 5);
        let last = u8::try_from(LANES - 1).unwrap();
        let steer = Steer {
            port: 51829,
            peers: vec![SteerPeer {
                inner: peer,
                lanes: (1..=last).map(|l| (l, 10 + u32::from(l))).collect(),
                first: 0,
                stripe: 0,
            }],
            stamp: false,
        };
        for access in Access::ALL {
            let prog = steering(&maps, &steer, access, true);
            let lane =
                |sport: u16| match test_run(&prog, &packet(peer, sport, 51829, 17)).unwrap().0 {
                    UNSPEC => 0,
                    index => usize::try_from(index - 10).unwrap(),
                };
            let mut w = Weights {
                generation: 1,
                score: [1000; LANES],
                step: [10; LANES],
                ..Weights::default()
            };
            restricted(|| maps.set_weights(1, peer, &w)).unwrap();
            let base = 10_000 + 1000 * (access as u16 + 1);
            let mut got = [0u8; LANES];
            for sport in base..base + 32 {
                got[lane(sport)] += 1;
            }
            assert_eq!(got, [2; LANES], "{access:?}");
            w.generation = 2;
            w.idle = 0xff00;
            restricted(|| maps.set_weights(1, peer, &w)).unwrap();
            let mut got = [0u8; LANES];
            for sport in base + 32..base + 48 {
                got[lane(sport)] += 1;
            }
            assert_eq!(got, by_lane([2; 8]), "{access:?}: the upper half is idle");
        }
    }

    /// The fragments of a VXLAN packet (the split between the boxes) take
    /// the lane of their flow, as its whole packets do: the first by its
    /// port, the later ones, which have none, by the hash they share with
    /// it; one that opens a flow pins it. To another port a first fragment
    /// passes, and to another host each. With the stamps every fragment
    /// stays on lane 0.
    #[test]
    #[ignore = "needs CAP_BPF"]
    fn the_fragments_of_a_packet_take_the_lane_of_its_flow() {
        let maps = maps();
        let peer = Ipv4Addr::new(10, 99, 0, 3);
        let fragment = |mut f: Vec<u8>, offset: u16, more: bool| {
            let field = (offset / 8) | if more { 0x2000 } else { 0 };
            f[6..8].copy_from_slice(&field.to_be_bytes());
            f
        };
        for access in Access::ALL {
            for stamp in [false, true] {
                let steer = Steer {
                    stamp,
                    ..steer(true)
                };
                // (The hash is that of the bytes where the source port of a
                // whole packet is: the same for all of a packet here, as the
                // kernel's fragments share theirs.)
                let prog = steering(&maps, &steer, access, true);
                let base = 3000 + 1000 * (access as u16 + 1) + 200 * u16::from(stamp);
                let lane = |f: &[u8]| lane_of(test_run(&prog, f).unwrap().0);
                for sport in base..base + 8 {
                    let w = Weights {
                        generation: u32::from(sport),
                        score: by_lane([10, 20, 30, 40]),
                        step: by_lane([1; 4]),
                        ..Weights::default()
                    };
                    restricted(|| maps.set_weights(1, peer, &w)).unwrap();
                    let f = packet(peer, sport, 51829, 17);
                    let parts = [
                        fragment(f.clone(), 0, true),
                        // (Whatever is where a port would be.)
                        fragment(packet(peer, sport, 7, 17), 1416, true),
                        fragment(packet(peer, sport, 7, 17), 2832, false),
                    ];
                    let want = if stamp { 0 } else { 3 };
                    for part in &parts {
                        assert_eq!(lane(part), want, "{access:?}, stamp {stamp}");
                    }
                    assert_eq!(lane(&f), 3, "{access:?}: the whole packet");
                }
                for f in [
                    fragment(packet(peer, base + 40, 51828, 17), 0, true),
                    fragment(packet(peer, base + 41, 51829, 6), 1416, false),
                    fragment(
                        packet(Ipv4Addr::new(10, 99, 0, 9), base + 42, 51829, 17),
                        1416,
                        false,
                    ),
                ] {
                    assert_eq!(test_run(&prog, &f).unwrap(), (UNSPEC, f.clone()));
                }
            }
        }
    }

    /// The lane of what a steering whose redirects return their device's
    /// index ([`steering`]) returned: lane 0 on through the network's
    /// device, the others by the index of their device (as in [`steer`]).
    fn lane_of(ret: u32) -> u8 {
        match ret {
            UNSPEC => 0,
            11 => 1,
            12 => 2,
            13 => 3,
            other => panic!("returned {other}"),
        }
    }

    /// The lanes of `n` frames of the flow `sport` to `peer` through `prog`
    /// (a steering whose redirects return their device's index).
    fn flow(prog: &OwnedFd, peer: Ipv4Addr, sport: u16, n: usize) -> Vec<u8> {
        (0..n)
            .map(|_| lane_of(test_run(prog, &packet(peer, sport, 51829, 17)).unwrap().0))
            .collect()
    }

    /// The pin of the flow `sport` to `peer` through the device 1: its lane
    /// and its stripe word.
    fn pin_of(maps: &LaneMaps, peer: Ipv4Addr, sport: u16) -> (u32, u32) {
        let key = PinKey {
            ifindex: 1,
            peer,
            hash: u32::from(sport),
        };
        let v = restricted(|| maps.pins.lookup(&key.to_bytes()))
            .unwrap()
            .unwrap();
        (
            u32::from_ne_bytes(v[..4].try_into().unwrap()),
            u32::from_ne_bytes(v[4..8].try_into().unwrap()),
        )
    }

    /// The lanes of the first `n` skbs of a flow pinned to `first` among
    /// `live` with `stripe`, as the daemon's reckoning has them
    /// ([`stripe_word`], [`striped`]).
    fn rotation(live: &[u8], first: u8, stripe: u8, n: usize) -> Vec<u8> {
        let mut w = stripe_word(live, first, stripe);
        let mut out = vec![first];
        for _ in 1..n {
            let (lane, next) = striped(live, w).unwrap();
            out.push(lane);
            w = next;
        }
        out
    }

    /// The weights of the striping tests: lane 1 has the most room.
    fn weights(generation: u32, stripe: u32) -> Weights {
        Weights {
            generation,
            stripe,
            score: by_lane([100, 400, 300, 50]),
            step: by_lane([10, 100, 100, 10]),
            ..Weights::default()
        }
    }

    /// The striping (an experiment): with a stripe in the weights the
    /// packets of one flow leave through the live lanes in turn, `stripe`
    /// skbs through each, the first ones through the lane the weights chose
    /// (which its pin keeps: the lane the pacer would read); without one,
    /// all through that lane, also after the weights get one (a pin keeps
    /// the stripe of its weights). Each redirect returns its device's index
    /// here.
    #[test]
    #[ignore = "needs CAP_BPF"]
    fn the_lanes_stripe_a_flow_where_the_weights_say_so() {
        let maps = maps();
        let peer = Ipv4Addr::new(10, 99, 0, 3);
        let steer = steer(true);
        let live = [0u8, 1, 2, 3];
        for access in Access::ALL {
            let prog = steering(&maps, &steer, access, true);
            let flow = |sport: u16, n: usize| flow(&prog, peer, sport, n);
            let word = |sport: u16| pin_of(&maps, peer, sport);
            let base = 100 * (access as u16 + 1);
            // No stripe: one lane, the one with the most room.
            restricted(|| maps.set_weights(1, peer, &weights(1, 0))).unwrap();
            assert_eq!(flow(base, 8), [1; 8], "{access:?}");
            assert_eq!(word(base), (1, 0), "{access:?}");
            // Stripe 1: every skb through the next live lane, from lane 1.
            restricted(|| maps.set_weights(1, peer, &weights(2, 1))).unwrap();
            assert_eq!(flow(base + 1, 9), [1, 2, 3, 0, 1, 2, 3, 0, 1], "{access:?}");
            assert_eq!(
                word(base + 1),
                (1, stripe_word(&live, 1, 1) + 8 * 256),
                "{access:?}: the pin keeps its lane, its count counts"
            );
            // The flow pinned without a stripe stays on its lane.
            assert_eq!(flow(base, 4), [1; 4], "{access:?}");
            // Stripes of 2 and 3, as the daemon's reckoning has it.
            for (k, stripe) in [2u8, 3].into_iter().enumerate() {
                let generation = 3 + u32::try_from(k).unwrap();
                restricted(|| maps.set_weights(1, peer, &weights(generation, stripe.into())))
                    .unwrap();
                let sport = base + 2 + u16::try_from(k).unwrap();
                let first = weights(generation, 0).choose(&live, [0; LANES]);
                let got = flow(sport, 13);
                assert_eq!(
                    got,
                    rotation(&live, first, stripe, 13),
                    "{access:?}: stripe {stripe}"
                );
                for lane in live {
                    assert!(got.contains(&lane), "{access:?}: stripe {stripe}");
                }
            }
        }
    }

    /// The striping before there are weights (the daemon writes the first
    /// ones up to a watch after the lanes go live, and after every start):
    /// a new flow is pinned to the static lane with the program's own
    /// stripe and goes round the live lanes from there, as with weights of
    /// that stripe, and keeps going round once weights come; weights of
    /// generation 0 are none; other weights give the flows pinned after
    /// them their stripe, not the program's.
    #[test]
    #[ignore = "needs CAP_BPF"]
    fn before_there_are_weights_the_lanes_stripe_a_flow_as_the_program_says() {
        let maps = maps();
        let peer = Ipv4Addr::new(10, 99, 0, 3);
        let mut steer = steer(true);
        steer.peers[1].stripe = 2;
        let first = steer.peers[1].first;
        let live = [0u8, 1, 2, 3];
        for access in Access::ALL {
            let prog = steering(&maps, &steer, access, true);
            let flow = |sport: u16, n: usize| flow(&prog, peer, sport, n);
            let word = |sport: u16| pin_of(&maps, peer, sport);
            let base = 100 * (access as u16 + 1);
            // No weights: from the static lane, two skbs on each.
            restricted(|| maps.forget_weights(1, peer)).unwrap();
            let want = rotation(&live, first, 2, 17);
            assert_eq!(flow(base, 13), want[..13], "{access:?}");
            assert_eq!(
                word(base),
                (u32::from(first), stripe_word(&live, first, 2) + 12 * 256),
                "{access:?}: the pin has the static lane and counts"
            );
            // Weights of generation 0: none.
            restricted(|| maps.set_weights(1, peer, &weights(0, 0))).unwrap();
            assert_eq!(flow(base + 1, 9), want[..9], "{access:?}: generation 0");
            // Weights without a stripe: a new flow on the lane with the
            // most room, there only; the flow pinned before goes on round.
            restricted(|| maps.set_weights(1, peer, &weights(1, 0))).unwrap();
            assert_eq!(flow(base + 2, 6), [1; 6], "{access:?}");
            assert_eq!(word(base + 2), (1, 0), "{access:?}");
            assert_eq!(flow(base, 4), want[13..], "{access:?}");
            // Weights with a stripe of their own: theirs.
            restricted(|| maps.set_weights(1, peer, &weights(2, 3))).unwrap();
            assert_eq!(
                flow(base + 3, 13),
                rotation(&live, 1, 3, 13),
                "{access:?}: the weights' stripe"
            );
        }
    }

    /// A VXLAN packet of `len` bytes to `dst` from the source port `sport`
    /// (the flow hash of the tests), its UDP checksum `check` and the flags
    /// of its VXLAN header `flags` (VNI 0x123456), at offset 0 (a WireGuard
    /// device).
    fn vxlan(dst: Ipv4Addr, sport: u16, len: u16, check: u16, flags: u8) -> Vec<u8> {
        let mut f = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0, 8, 0, 0, 1];
        f[2..4].copy_from_slice(&len.to_be_bytes());
        f.extend_from_slice(&dst.octets());
        f.extend_from_slice(&sport.to_be_bytes());
        f.extend_from_slice(&51829u16.to_be_bytes());
        f.extend_from_slice(&(len - 20).to_be_bytes());
        f.extend_from_slice(&check.to_be_bytes());
        f.extend_from_slice(&[flags, 0, 0, 0, 0x12, 0x34, 0x56, 0]);
        f.resize(usize::from(len), 0xab);
        f
    }

    /// The stamps of the resequencing (an experiment, [`reseq`]): the
    /// large packets of a striped flow go round the lanes as before, each
    /// with the time it left in its VXLAN header (the first one too, on
    /// the flow's lane); a small one (a pure ACK), one with a UDP checksum
    /// and one whose VXLAN header is not plain go on the flow's lane as
    /// they are, and leave the count of the stripe as it is. Without the
    /// stamps (or without a stripe) nothing is written.
    #[test]
    #[ignore = "needs CAP_BPF"]
    fn the_large_packets_of_a_striped_flow_carry_the_time_they_leave() {
        use crate::sys::pacer::monotonic_ns;
        let maps = maps();
        let peer = Ipv4Addr::new(10, 99, 0, 3);
        let mut stamping = steer(true);
        stamping.stamp = true;
        stamping.peers[1].stripe = 1;
        let first = stamping.peers[1].first;
        let live = [0u8, 1, 2, 3];
        for access in Access::ALL {
            restricted(|| maps.forget_weights(1, peer)).unwrap();
            let prog = steering(&maps, &stamping, access, true);
            let base = 100 * (access as u16 + 1);
            // One packet through the program: its lane, its VXLAN header,
            // the ticks before and after.
            let send = |f: &[u8]| {
                let before = reseq::tick(monotonic_ns());
                let (ret, out) = test_run(&prog, f).unwrap();
                let after = reseq::tick(monotonic_ns());
                assert_eq!(out.len(), f.len());
                assert_eq!(out[..28], f[..28], "{access:?}: the headers stay");
                assert_eq!(out[36..], f[36..], "{access:?}: the payload stays");
                let h: [u8; 8] = out[28..36].try_into().unwrap();
                (lane_of(ret), h, (before, after))
            };
            let plain = |f: &[u8]| -> [u8; 8] { f[28..36].try_into().unwrap() };
            let big = vxlan(peer, base, 1400, 0, reseq::VXLAN_I);
            let want = rotation(&live, first, 1, 6);
            let mut lanes = Vec::new();
            for (k, len) in [1400u16, 1000, 999, 1400, 1500].into_iter().enumerate() {
                let f = vxlan(peer, base, len, 0, reseq::VXLAN_I);
                let (lane, h, (before, after)) = send(&f);
                if len < 1000 {
                    assert_eq!(lane, first, "{access:?}: small, on the flow's lane");
                    assert_eq!(h, plain(&f), "{access:?}: small, unstamped");
                    continue;
                }
                lanes.push(lane);
                let (stamp, cleared) = reseq::unstamped(h)
                    .unwrap_or_else(|| panic!("{access:?}: packet {k} stamped: {h:02x?}"));
                assert_eq!(cleared, plain(&f), "{access:?}");
                assert!(
                    !reseq::earlier(stamp, before) && !reseq::earlier(after, stamp),
                    "{access:?}: the stamp {stamp} is the time it left ({before} to {after})"
                );
            }
            assert_eq!(
                lanes,
                want[..4],
                "{access:?}: round the lanes, the small one aside"
            );
            // Not plain, with a checksum: on the flow's lane, untouched.
            for f in [
                vxlan(peer, base, 1400, 0x1234, reseq::VXLAN_I),
                vxlan(peer, base, 1400, 0, 0x88),
            ] {
                assert_eq!(send(&f).0, first, "{access:?}");
                assert_eq!(send(&f).1, plain(&f), "{access:?}");
            }
            let (lane, h, _) = send(&big);
            assert_eq!(lane, want[4], "{access:?}: they leave the count as it is");
            assert!(reseq::unstamped(h).is_some(), "{access:?}");
            // A flow without a stripe: its lane, unstamped.
            let mut still = stamping.clone();
            still.peers[1].stripe = 0;
            let prog = steering(&maps, &still, access, true);
            let f = vxlan(peer, base + 50, 1400, 0, reseq::VXLAN_I);
            for _ in 0..3 {
                let (ret, out) = test_run(&prog, &f).unwrap();
                assert_eq!((lane_of(ret), out), (first, f.clone()), "{access:?}");
            }
            // Without the stamps: round the lanes, nothing written.
            let mut unstamped = stamping.clone();
            unstamped.stamp = false;
            let prog = steering(&maps, &unstamped, access, true);
            let f = vxlan(peer, base + 60, 1400, 0, reseq::VXLAN_I);
            let mut lanes = Vec::new();
            for _ in 0..4 {
                let (ret, out) = test_run(&prog, &f).unwrap();
                assert_eq!(out, f, "{access:?}");
                lanes.push(lane_of(ret));
            }
            assert_eq!(lanes, want[..4], "{access:?}");
        }
    }

    /// Without a stripe of its own, a program pins a flow without weights
    /// to its static lane and keeps it there (the steering as before the
    /// experiment).
    #[test]
    #[ignore = "needs CAP_BPF"]
    fn without_weights_or_a_stripe_a_flow_stays_on_the_static_lane() {
        let maps = maps();
        let peer = Ipv4Addr::new(10, 99, 0, 3);
        let steer = steer(true);
        for access in Access::ALL {
            let prog = steering(&maps, &steer, access, true);
            let base = 100 * (access as u16 + 1);
            restricted(|| maps.forget_weights(1, peer)).unwrap();
            assert_eq!(flow(&prog, peer, base, 8), [2; 8], "{access:?}");
            assert_eq!(pin_of(&maps, peer, base), (2, 0), "{access:?}");
        }
    }
}
