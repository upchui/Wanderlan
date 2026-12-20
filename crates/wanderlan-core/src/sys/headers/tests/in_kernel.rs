use std::os::fd::OwnedFd;

use super::super::*;
use crate::sys::bpf::{SKB_SIZE, TC_ACT_SHOT, TEST_RUN_HOST, restricted, test_run, test_run_skb};
use crate::sys::hook::{COUNT_MAP, COUNT_MAP_SIZE, HookSpec};
use crate::sys::hookgen::{self, Maps};
use crate::sys::limit::{Counters, Ctl, Limit, LimitMaps, LimitPeer, OVER_V4, ROUNDS};
use crate::sys::tc::Direction;

/// A line past the capture of the test's output.
macro_rules! say {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stderr(), "headers: {}", format!($($arg)*));
    }};
}

const MSS: u16 = 1400;

pub(in crate::sys) struct Rng(pub(in crate::sys) u64);

impl Rng {
    pub(in crate::sys) fn next(&mut self) -> u32 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 16) as u32
    }

    /// Below `n`.
    pub(in crate::sys) fn upto(&mut self, n: u32) -> u32 {
        ((u64::from(self.next()) * u64::from(n.max(1))) >> 32) as u32
    }

    fn one_in(&mut self, n: u32) -> bool {
        self.upto(n) == 0
    }
}

/// The programs and the maps of one box.
struct BoxOf {
    out: OwnedFd,
    input: OwnedFd,
    maps: HeaderMaps,
    _count: Map,
}

/// The inner address of box `k`.
pub(in crate::sys) fn inner(k: u8) -> Ipv4Addr {
    Ipv4Addr::new(241, 77, k, 9)
}

/// The box `me`, which gave the peers `peers` these indexes; where `limits`
/// is there with a send limit of each tunnel behind it, in the slot of its peer's number, and before it the count of
/// what arrives ([`arrives`]).
fn limited_box(
    me: u8,
    peers: &[(u8, u8)],
    access: Access,
    limits: Option<&LimitMaps>,
) -> Result<BoxOf, String> {
    let maps = HeaderMaps::create()?;
    let count = Map::percpu_hash(COUNT_MAP, 8, 8, COUNT_MAP_SIZE)?;
    for (p, _) in peers {
        maps.set_mss(inner(*p), MSS)?;
    }
    let (out, input) = restricted(|| {
        let load = |direction| {
            let mut spec = HookSpec::new(direction);
            spec.access = access;
            spec.count = true;
            spec.headers = Some(Headers {
                l3: false,
                own: inner(me),
                peers: peers.iter().map(|(p, i)| (inner(*p), *i)).collect(),
            });
            let out = direction == Direction::Egress;
            spec.limit = limits.map(|_| Limit {
                l3: false,
                peers: peers
                    .iter()
                    .map(|(p, _)| LimitPeer {
                        inner: inner(*p),
                        slot: if out { *p } else { arrives(*p) },
                        over: OVER_V4,
                    })
                    .collect(),
            });
            let maps = Maps {
                count: Some(count.fd()),
                headers: Some(maps.fds()),
                limit: limits.map(LimitMaps::fds),
                ..Maps::default()
            };
            hookgen::load(&spec, maps).map_err(|e| e.message)
        };
        Ok::<_, String>((load(Direction::Egress)?, load(Direction::Ingress)?))
    })?;
    Ok(BoxOf {
        out,
        input,
        maps,
        _count: count,
    })
}

/// Both variants of two boxes that know more peers than each other, or
/// `None` where this kernel takes only the helper one.
fn boxes(access: Access) -> Option<[BoxOf; 2]> {
    limited_boxes(access, None)
}

/// [`boxes`], both with the send limit ([`limited_box`]).
fn limited_boxes(access: Access, limits: Option<&LimitMaps>) -> Option<[BoxOf; 2]> {
    let two = || {
        Ok::<_, String>([
            limited_box(0, &[(7, 0), (1, 5), (8, 126)], access, limits)?,
            limited_box(1, &[(0, 93), (9, 94)], access, limits)?,
        ])
    };
    match two() {
        Ok(b) => Some(b),
        Err(e) if access == Access::Direct => {
            say!("direct variant refused here ({e}); the helper one ran");
            None
        }
        Err(e) => panic!("{access:?}: {e}"),
    }
}

/// An IP packet through a program: `None` where it drops it.
fn run(prog: &OwnedFd, ip: &[u8]) -> Option<Vec<u8>> {
    let mut f = TEST_RUN_HOST.to_vec();
    f.extend_from_slice(&[2, 0, 0, 0, 0, 1, 8, 0]);
    f.extend_from_slice(ip);
    let (ret, out) = test_run(prog, &f).unwrap();
    if ret == u32::from_ne_bytes(TC_ACT_SHOT.to_ne_bytes()) {
        return None;
    }
    assert_eq!(ret, u32::MAX, "on to the filters after ours");
    Some(out[14..].to_vec())
}

fn be16_at(p: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([p[at], p[at + 1]])
}

fn be32_at(p: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([p[at], p[at + 1], p[at + 2], p[at + 3]])
}

fn be64_at(p: &[u8], at: usize) -> u64 {
    u64::from(be32_at(p, at)) << 32 | u64::from(be32_at(p, at + 4))
}

fn sum(p: &[u8]) -> u16 {
    let mut s: u32 = (0..p.len())
        .step_by(2)
        .map(|i| u32::from(be16_at(p, i)))
        .sum();
    while s >> 16 != 0 {
        s = (s & 0xffff) + (s >> 16);
    }
    s as u16
}

fn set_len(p: &mut [u8]) {
    let len = u16::try_from(p.len()).unwrap();
    p[2..4].copy_from_slice(&len.to_be_bytes());
    p[10..12].copy_from_slice(&[0, 0]);
    let c = !sum(&p[..20]);
    p[10..12].copy_from_slice(&c.to_be_bytes());
}

pub(in crate::sys) fn compressed(p: &[u8]) -> bool {
    p[16] >= 0xf8
}

/// Whether a compressed data packet has its data ACK.
fn with_ack(p: &[u8]) -> bool {
    p[4] & 0x10 != 0
}

/// The number of the round of a packet on the way.
pub(in crate::sys) fn round(p: &[u8]) -> usize {
    usize::from(if compressed(p) { p[21] & 31 } else { p[4] >> 3 })
}

/// Where the tests count what arrives from box `k`.
fn arrives(k: u8) -> u8 {
    50 + k
}

/// One end of a subflow.
#[derive(Clone)]
pub(in crate::sys) struct End {
    pub addr: Ipv4Addr,
    pub port: u16,
    pub isn: u32,
    /// The next offset in the subflow (1: the first byte), the next byte of
    /// the connection.
    pub rel: u64,
    pub dsn: u64,
    /// What was sent: offset, length, data sequence number.
    pub sent: Vec<(u64, usize, u64)>,
}

impl End {
    pub(in crate::sys) fn seq(&self, rel: u64) -> u32 {
        self.isn.wrapping_add(rel as u32)
    }
}

#[derive(Clone, Copy, Default)]
pub(in crate::sys) struct Tcp {
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub tos: u8,
}

pub(in crate::sys) fn packet(
    from: &End,
    to: &End,
    t: Tcp,
    opts: &[u8],
    payload: &[u8],
    rng: &mut Rng,
) -> Vec<u8> {
    assert_eq!(opts.len() % 4, 0);
    let mut p = vec![0x45, t.tos, 0, 0];
    p.extend_from_slice(&(rng.next() as u16).to_be_bytes());
    p.extend_from_slice(&[0x40, 0, 64, 6, 0, 0]);
    p.extend_from_slice(&from.addr.octets());
    p.extend_from_slice(&to.addr.octets());
    p.extend_from_slice(&from.port.to_be_bytes());
    p.extend_from_slice(&to.port.to_be_bytes());
    p.extend_from_slice(&t.seq.to_be_bytes());
    p.extend_from_slice(&t.ack.to_be_bytes());
    p.push(u8::try_from((20 + opts.len()) << 2).unwrap());
    p.push(t.flags);
    p.extend_from_slice(&rng.next().to_be_bytes());
    p.extend_from_slice(&[0, 0]);
    p.extend_from_slice(opts);
    p.extend_from_slice(payload);
    set_len(&mut p);
    p
}

/// The packet as it was, but for the stamp.
pub(in crate::sys) fn unstamped(p: &[u8]) -> Vec<u8> {
    let mut p = p.to_vec();
    p[38] = 0;
    p[39] = 0;
    p
}

/// The packet `w` on the way without the stamp and with the ID of `p`, which
/// may have the number of its round there.
fn as_sent(w: &[u8], p: &[u8]) -> Vec<u8> {
    let mut w = unstamped(w);
    if w[6..8] == p[6..8] && !compressed(&w) {
        w[4..6].copy_from_slice(&p[4..6]);
        set_len(&mut w);
    }
    w
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Dss {
    ack: Option<u64>,
    /// Data sequence, subflow sequence, length, DATA_FIN.
    map: Option<(u64, u32, u16, bool)>,
}

/// The option of MPTCP and that of SACK of a packet.
fn options(p: &[u8]) -> Result<(Option<Dss>, Vec<u8>), String> {
    let hl = 20 + usize::from(p[32] >> 4) * 4;
    let (mut at, mut dss, mut sack) = (40, None, Vec::new());
    while at < hl {
        match p[at] {
            0 => break,
            1 => at += 1,
            kind => {
                let len = usize::from(p[at + 1]);
                if len < 2 || at + len > hl {
                    return Err(format!("option {kind} of {len} at {at}"));
                }
                if kind == 5 {
                    sack = p[at..at + len].to_vec();
                }
                if kind == 30 && p[at + 2] >> 4 == 2 {
                    let f = p[at + 3];
                    let mut d = Dss::default();
                    let mut o = at + 4;
                    if f & 1 != 0 {
                        if f & 2 != 0 {
                            d.ack = Some(be64_at(p, o));
                            o += 8;
                        } else {
                            d.ack = Some(u64::from(be32_at(p, o)));
                            o += 4;
                        }
                    }
                    if f & 4 != 0 {
                        if f & 8 == 0 {
                            return Err("a data sequence number of 32 bits".into());
                        }
                        d.map = Some((
                            be64_at(p, o),
                            be32_at(p, o + 8),
                            be16_at(p, o + 12),
                            f & 0x10 != 0,
                        ));
                        o += 14;
                    }
                    if o != at + len {
                        return Err(format!("DSS {f:#x} of {len}"));
                    }
                    dss = Some(d);
                }
                at += len;
            }
        }
    }
    Ok((dss, sack))
}

/// What is wrong with `got`, which came out where `sent` went in: nothing
/// where it says the same to TCP and MPTCP, as the kernel needs it: every
/// data packet with a data ACK (that of one that went by itself is long
/// past) and with the mapping of its own bytes, whatever that of the sender
/// covered. (Without the first the kernel takes the connection for plain
/// TCP, with two mappings for a byte it resets the subflow.)
pub(in crate::sys) fn differs(sent: &[u8], got: &[u8], isn: u32) -> Result<(), String> {
    let (hs, hg) = (
        20 + usize::from(sent[32] >> 4) * 4,
        20 + usize::from(got[32] >> 4) * 4,
    );
    let check = |ok: bool, what: &str| if ok { Ok(()) } else { Err(what.to_string()) };
    check(got[0] == 0x45 && got[9] == 6, "no TCP")?;
    check(usize::from(be16_at(got, 2)) == got.len(), "length")?;
    check(sum(&got[..20]) == 0xffff, "checksum of IP")?;
    check(sent[12..32] == got[12..32], "addresses, ports, numbers")?;
    check(got[32] & 0x0f == 0, "reserved bits")?;
    check(sent[33..36] == got[33..36], "flags or window")?;
    check(got[38..40] == [0, 0], "urgent pointer")?;
    check(sent[1] == got[1], "DSCP or ECN")?;
    check(got[6..8] == [0x40, 0], "fragment")?;
    check(sent[hs..] == got[hg..], "payload")?;
    let ((a, sa), (b, sb)) = (options(sent)?, options(got)?);
    check(sa == sb, "SACK")?;
    let (Some(a), Some(b)) = (a, b) else {
        return check(a == b, "DSS");
    };
    if b.map.is_none() {
        return check(a == b, "data ACK alone");
    }
    let Some(ack) = b.ack else {
        return Err("no data ACK".into());
    };
    if a.ack != Some(ack) {
        // (Far from anything in flight, before it or after: the kernel
        // ignores both. 32 bits of the sender's tell nothing here.)
        let sent = a.ack.unwrap_or(0);
        let far = sent.wrapping_sub(ack).cast_signed().unsigned_abs();
        check(sent >> 32 == 0 || far > 1 << 40, "data ACK")?;
    }
    let (Some((dsn, ssn, len, fin)), Some((gdsn, gssn, glen, gfin))) = (a.map, b.map) else {
        return Err("mapping".into());
    };
    // Every byte belongs to the same byte of the connection; DATA_FIN only
    // where the sender's mapping ends.
    let pay = u32::try_from(got.len() - hg).unwrap();
    let rel = be32_at(got, 24).wrapping_sub(isn);
    let at = rel.wrapping_sub(ssn);
    let gat = rel.wrapping_sub(gssn);
    let end = u32::from(len) - u32::from(fin);
    let gend = u32::from(glen) - u32::from(gfin);
    check(
        dsn.wrapping_add(u64::from(at)) == gdsn.wrapping_add(u64::from(gat)),
        "another byte of the connection",
    )?;
    check(gat == 0 && gend == pay, "not the mapping of its own bytes")?;
    check(gfin == (fin && at + pay == end), "DATA_FIN")
}

/// The option of a data segment as the kernel writes it.
pub(in crate::sys) fn dss(
    ack: u64,
    wide: bool,
    dsn: u64,
    ssn: u32,
    len: u16,
    fin: bool,
) -> Vec<u8> {
    let f = if wide { 0x0f } else { 0x0d } | if fin { 0x10 } else { 0 };
    let mut o = vec![30, if wide { 26 } else { 22 }, 0x20, f];
    if wide {
        o.extend_from_slice(&ack.to_be_bytes());
    } else {
        o.extend_from_slice(&(ack as u32).to_be_bytes());
    }
    o.extend_from_slice(&dsn.to_be_bytes());
    o.extend_from_slice(&ssn.to_be_bytes());
    o.extend_from_slice(&len.to_be_bytes());
    o.extend_from_slice(&[1, 1]);
    o
}

fn ack_option(ack: u64) -> Vec<u8> {
    let mut o = vec![30, 12, 0x20, 3];
    o.extend_from_slice(&ack.to_be_bytes());
    o
}

fn sack(n: u32, rng: &mut Rng) -> Vec<u8> {
    if n == 0 {
        return Vec::new();
    }
    let mut o = vec![1, 1, 5, u8::try_from(2 + 8 * n).unwrap()];
    for _ in 0..2 * n {
        o.extend_from_slice(&rng.next().to_be_bytes());
    }
    o
}

/// The two ends of a new subflow: box 0 and box 1, one of them at the port
/// of a lane, with numbers often short of where they wrap.
pub(in crate::sys) fn ends(rng: &mut Rng) -> [End; 2] {
    let server = rng.upto(2) as usize;
    let lane = PORT_FIRST + rng.upto(4) as u16;
    let other = 32768 + rng.upto(28000) as u16;
    [0usize, 1].map(|k| {
        let near = rng.one_in(3);
        let low = if rng.one_in(3) {
            0u32.wrapping_sub(rng.upto(20_000_000))
        } else {
            rng.next()
        };
        End {
            addr: inner(k as u8),
            port: if k == server { lane } else { other },
            isn: if near {
                0u32.wrapping_sub(rng.upto(20_000_000))
            } else {
                rng.next()
            },
            rel: 1,
            dsn: u64::from(rng.next()) << 32 | u64::from(low),
            sent: Vec::new(),
        }
    })
}

/// The options of a SYN as the kernel writes them.
pub(in crate::sys) fn syn_options(mss: u16, timestamps: bool) -> Vec<u8> {
    let mut o = vec![2, 4];
    o.extend_from_slice(&mss.to_be_bytes());
    if timestamps {
        o.extend_from_slice(&[4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0]);
    } else {
        o.extend_from_slice(&[1, 1, 4, 2]);
    }
    o.extend_from_slice(&[1, 3, 3, 7, 30, 4, 1, 0x21]);
    o
}

/// The handshake of a subflow, box `server` at the port of the lane; the
/// box `old` (if any) has no programs. The MSS each end got.
fn handshake(
    boxes: &[BoxOf; 2],
    e: &[End; 2],
    old: Option<usize>,
    timestamps: bool,
    rng: &mut Rng,
) -> [u16; 2] {
    let server = usize::from(e[1].port < 51828 && e[1].port >= PORT_FIRST);
    let mut got = [0; 2];
    for step in 0..3 {
        let from = if step == 1 { server } else { 1 - server };
        let to = 1 - from;
        let t = Tcp {
            seq: if step == 2 {
                e[from].seq(1)
            } else {
                e[from].isn
            },
            ack: if step == 0 { 0 } else { e[to].seq(1) },
            flags: [0x02, 0x12, 0x10][step],
            tos: 0,
        };
        let opts = if step < 2 {
            syn_options(1514, timestamps)
        } else {
            Vec::new()
        };
        let p = packet(&e[from], &e[to], t, &opts, &[], rng);
        let w = if old == Some(from) {
            p.clone()
        } else {
            run(&boxes[from].out, &p).expect("the handshake")
        };
        assert_eq!(as_sent(&w, &p), p, "a SYN goes as it is");
        let r = if old == Some(to) {
            w
        } else {
            run(&boxes[to].input, &w).expect("the handshake")
        };
        if step < 2 {
            got[to] = be16_at(&r, 42);
        }
    }
    got
}

#[derive(Debug, Default)]
struct Seen {
    packets: u64,
    with_ack: u64,
    by_itself: u64,
    whole: u64,
    acks: u64,
    late_lost: u64,
    missed: u64,
    again: u64,
    old_maps: u64,
    cut: u64,
    wrapped: u64,
}

/// The next packet of `e[from]`: a pure ACK, new data, or old data again
/// with its old mapping.
fn next_packet(e: &mut [End; 2], from: usize, rng: &mut Rng, seen: &mut Seen) -> Vec<u8> {
    let to = 1 - from;
    // What the other end sent so far is acknowledged.
    let dack = e[to].dsn;
    let mut t = Tcp {
        ack: e[to].seq(e[to].rel),
        flags: 0x10,
        ..Tcp::default()
    };
    if rng.one_in(3) {
        t.seq = e[from].seq(e[from].rel);
        let mut o = sack(rng.upto(4), rng);
        o.extend_from_slice(&ack_option(dack));
        return packet(&e[from], &e[to], t, &o, &[], rng);
    }
    // (One with a DSCP goes whole, and comes out with it.)
    t.tos = rng.next() as u8 & if rng.one_in(40) { 0xff } else { 3 };
    let payload: Vec<u8> = {
        let n = if rng.one_in(4) {
            1 + rng.upto(1400)
        } else {
            1400
        };
        (0..n).map(|_| rng.next() as u8).collect()
    };
    let fin = rng.one_in(50);
    let mut opts = sack(rng.upto(2), rng);
    // (What is within a window of TCP, which is never larger than 1 GB.)
    let now = e[from].rel;
    e[from].sent.retain(|(rel, ..)| now - rel < 1 << 30);
    let again = !e[from].sent.is_empty() && rng.one_in(5);
    let (rel, len, dsn) = if again {
        // Mostly one of the last, else any (its mapping long over).
        let n = e[from].sent.len();
        let among = if rng.one_in(4) { n } else { n.min(8) };
        let back = rng.upto(among as u32) as usize;
        e[from].sent[n - 1 - back]
    } else {
        // Other lanes carried what is between (a lane that was down: by
        // 4 GB and more; or an old piece another one lost).
        let m = &mut e[from];
        let dsn = match rng.upto(40) {
            0 => m.dsn.wrapping_add(u64::from(rng.next()) << 2),
            1 => m.dsn.wrapping_sub(u64::from(rng.upto(5_000_000))),
            _ => m.dsn.wrapping_add(u64::from(rng.upto(1 << 20))),
        };
        (m.rel, payload.len(), dsn)
    };
    let payload = &payload[..len.min(payload.len())];
    seen.again += u64::from(again);
    if again && dsn.wrapping_add(1 << 32) < e[from].dsn {
        seen.old_maps += 1;
    }
    // The mapping began `before` this packet and goes on `after` it.
    let before = u64::from(rng.upto(3) * 1400).min(rel - 1);
    let after = rng.upto(3) as u16 * 1400;
    opts.extend_from_slice(&dss(
        dack,
        !rng.one_in(4),
        dsn.wrapping_sub(before),
        (rel - before) as u32,
        before as u16 + payload.len() as u16 + after + u16::from(fin),
        fin,
    ));
    t.seq = e[from].seq(rel);
    if rng.one_in(8) {
        t.flags |= 8;
    }
    if rng.one_in(60) {
        t.flags |= 0x40;
    }
    let p = packet(&e[from], &e[to], t, &opts, payload, rng);
    if !again {
        let m = &mut e[from];
        m.sent.push((rel, payload.len(), dsn));
        m.rel += payload.len() as u64;
        m.dsn = dsn.wrapping_add(payload.len() as u64);
        // Time goes by: the numbers of the subflow go on as if much more
        // was sent, often to just before they wrap.
        if rng.one_in(6) {
            let left = u64::from(0u32.wrapping_sub(m.rel as u32));
            m.rel += if (3000..200_000_000).contains(&left) {
                left - 1 - u64::from(rng.upto(1300))
            } else {
                u64::from(rng.upto(400_000_000))
            };
            // (The receiver has seen one of these, or it could not tell.)
            let wraps = m.rel >> 32;
            seen.wrapped = seen.wrapped.max(wraps);
        }
    }
    p
}

/// The packet as a later segment of the sender's block has it: GSO copies
/// the header, the number goes on by `by`.
fn cut_front(p: &[u8], by: usize) -> Vec<u8> {
    let hl = 20 + usize::from(p[32] >> 4) * 4;
    let mut q = p[..hl].to_vec();
    q.extend_from_slice(&p[hl + by..]);
    let seq = be32_at(&q, 24).wrapping_add(by as u32);
    q[24..28].copy_from_slice(&seq.to_be_bytes());
    let id = be16_at(&q, 4).wrapping_add(1);
    q[4..6].copy_from_slice(&id.to_be_bytes());
    set_len(&mut q);
    q
}

/// Random packets of `flows` subflows: what comes in order is always
/// restored, and nothing is ever restored to something else. With `limits`
/// both boxes have the send limit and the count of what arrives, and the
/// packets the numbers of their rounds where the slots say so: each counts
/// to its own at both ends, whatever its headers carry.
fn fuzz(
    access: Access,
    (flows, steps): (u32, u32),
    seed: u64,
    limits: Option<&LimitMaps>,
) -> Option<Seen> {
    struct Late {
        sent: Vec<u8>,
        wire: Vec<u8>,
        to: usize,
        isn: u32,
        rel: u64,
    }
    let boxes = limited_boxes(access, limits)?;
    let mut rng = Rng(seed | 1);
    let mut seen = Seen::default();
    // What was counted of the packets to each box: as they left, as they came.
    let counted = || {
        [0u8, 1].map(|to| {
            limits.map_or(([0; ROUNDS], [0; ROUNDS]), |l| {
                let sent = l.sent(to).unwrap().map(|s| s.packets);
                (sent, l.got(arrives(1 - to)).unwrap())
            })
        })
    };
    let numbered = limits.is_some_and(|l| l.stamps(0) && l.stamps(1));
    for flow in 0..flows {
        let mut e = ends(&mut rng);
        handshake(&boxes, &e, None, false, &mut rng);
        let mut late: Vec<Late> = Vec::new();
        let begun = counted();
        let was = std::cell::RefCell::new([([0u64; ROUNDS], [0u64; ROUNDS]); 2]);
        let send = |from: usize, p: &[u8]| {
            let w = run(&boxes[from].out, p)?;
            was.borrow_mut()[1 - from].0[round(&w)] += u64::from(numbered);
            Some(w)
        };
        let receive = |to: usize, w: &[u8]| {
            was.borrow_mut()[to].1[round(w)] += u64::from(limits.is_some());
            run(&boxes[to].input, w)
        };
        'subflow: for step in 0..steps {
            let from = rng.upto(2) as usize;
            let to = 1 - from;
            let isn = e[from].isn;
            let rel = e[from].rel;
            let mut p = next_packet(&mut e, from, &mut rng, &mut seen);
            let mut w =
                send(from, &p).unwrap_or_else(|| panic!("{flow}/{step}: dropped on the way out"));
            seen.packets += 1;
            let what = if !compressed(&w) {
                // (As it is, or with the mapping of its own bytes.)
                if as_sent(&w, &p) != p {
                    differs(&p, &unstamped(&w), isn)
                        .unwrap_or_else(|e| panic!("{flow}/{step}: whole, sent: {e}"));
                }
                assert_eq!(w[38] >> 4, VERSION, "{flow}/{step}: stamped");
                seen.whole += 1;
                "whole"
            } else if w[9] == ACK_PROTO {
                assert_eq!(w.len() + if p.len() > 52 { 24 } else { 20 }, p.len());
                seen.acks += 1;
                "a pure ACK"
            } else if with_ack(&w) {
                seen.with_ack += 1;
                "with its data ACK"
            } else {
                seen.by_itself += 1;
                "by itself"
            };
            // (A later segment of a block; its first is taken for it too.)
            let pay = p.len() - 20 - usize::from(p[32] >> 4) * 4;
            if compressed(&w) && pay > 1 && rng.one_in(3) {
                let by = 1 + rng.upto(pay as u32 - 1) as usize;
                p = cut_front(&p, by);
                w = cut_front(&w, by);
            }
            if rng.one_in(12) && rel != e[from].rel {
                // Lost, though the peer cannot have missed 2 GB: the
                // numbers stay near.
                if e[from].rel - rel > 1 << 30 {
                    e[from].rel = rel + 1400;
                }
                continue;
            }
            if rng.one_in(8) && e[from].rel - rel < 1 << 20 {
                late.push(Late {
                    sent: p,
                    wire: w,
                    to,
                    isn,
                    rel,
                });
                continue;
            }
            let g = receive(to, &w).or_else(|| {
                // (The peer missed the packet that told it a high half that
                // looks like the one before by its low two bits.)
                assert!(with_ack(&w), "{flow}/{step}: {what}: dropped on the way in");
                seen.missed += 1;
                w = send(from, &p).expect("sent again");
                receive(to, &w)
            });
            let g = g.unwrap_or_else(|| panic!("{flow}/{step}: {what}: dropped when sent again"));
            differs(&unstamped(&p), &unstamped(&g), isn)
                .unwrap_or_else(|e| panic!("{flow}/{step}: {what}: {e}\n{p:02x?}\n{g:02x?}"));
            // One that comes late, maybe twice: right, or not at all. (None from
            // 2 GB ago and more, which the numbers of TCP cannot tell from one
            // to come: a whole one puts the count of the subflow forward, and
            // it goes on without the format.)
            late.retain(|l| e[1 - l.to].rel - l.rel < 1 << 30);
            if !late.is_empty() && rng.one_in(3) {
                let k = rng.upto(late.len() as u32) as usize;
                let l = &late[k];
                match receive(l.to, &l.wire) {
                    None => seen.late_lost += 1,
                    // (One from more than 2 GB ago: it looks as if this
                    // box had the subflow wrong, so that goes on as today.)
                    Some(g) if g.len() == 40 && l.sent.len() > 40 => {
                        let now = e[1 - l.to].rel;
                        assert!(
                            now - l.rel > 1 << 30,
                            "{flow}/{step}: cut, offset {:#x} of {now:#x}, numbers from {:#x}: {:02x?}",
                            l.rel,
                            l.isn,
                            &l.wire[..40]
                        );
                        seen.cut += 1;
                        break 'subflow;
                    }
                    Some(g) => differs(&unstamped(&l.sent), &unstamped(&g), l.isn)
                        .unwrap_or_else(|e| panic!("{flow}/{step}: late: {e}")),
                }
                if !rng.one_in(4) {
                    late.swap_remove(k);
                }
            }
        }
        let now = counted();
        for (to, (sent, got)) in was.into_inner().into_iter().enumerate() {
            let since = |now: [u64; ROUNDS], then: [u64; ROUNDS]| {
                let mut d = now;
                d.iter_mut().zip(then).for_each(|(d, t)| *d -= t);
                d
            };
            assert_eq!(since(now[to].0, begun[to].0), sent, "{flow}: what left");
            assert_eq!(since(now[to].1, begun[to].1), got, "{flow}: what came");
        }
    }
    Some(seen)
}

/// Many subflows, over all their numbers.
#[test]
#[ignore = "needs CAP_BPF"]
fn what_comes_out_is_what_went_in() {
    for access in Access::ALL {
        let runs = [(400, 150, 7), (60, 2000, 1234), (30, 1500, 4321)];
        let seen: Vec<Seen> = runs
            .into_iter()
            .filter_map(|(flows, steps, seed)| fuzz(access, (flows, steps), seed, None))
            .collect();
        for s in &seen {
            say!("{access:?}: {s:?}");
            assert!(s.with_ack * 4 > s.packets && s.acks * 4 > s.packets);
            assert!(s.by_itself > 0 && s.again > 0 && s.old_maps > 0);
            assert!(s.late_lost * 50 < s.packets && s.missed * 500 < s.packets);
        }
        // (The numbers of a subflow went round more than once.)
        assert!(seen.is_empty() || seen.iter().any(|s| s.wrapped > 1));
    }
}

/// The same with the send limit and the count of what arrives in the same
/// programs, the packets with the numbers of their rounds and without.
#[test]
#[ignore = "needs CAP_BPF"]
fn the_numbers_of_the_rounds_change_nothing_else() {
    for access in Access::ALL {
        for stamp in [true, false] {
            let limits = LimitMaps::create().unwrap();
            for slot in [0, 1] {
                let ctl = Ctl {
                    stamp,
                    ..Ctl::default()
                };
                limits.set(slot, ctl).unwrap();
            }
            for (flows, steps, seed) in [(200, 150, 5), (30, 1500, 4321)] {
                let Some(s) = fuzz(access, (flows, steps), seed, Some(&limits)) else {
                    continue;
                };
                say!("{access:?}, numbers {stamp}: {s:?}");
                assert!(s.with_ack * 4 > s.packets && s.acks * 4 > s.packets);
                assert!(s.by_itself > 0 && s.whole > 0 && s.again > 0);
                assert!(s.late_lost * 50 < s.packets && s.missed * 500 < s.packets);
            }
        }
    }
}

/// A large data packet of `from`, the next one in order, with a data ACK.
pub(in crate::sys) fn data(e: &mut [End; 2], from: usize, len: usize, rng: &mut Rng) -> Vec<u8> {
    let to = 1 - from;
    let t = Tcp {
        seq: e[from].seq(e[from].rel),
        ack: e[to].seq(e[to].rel),
        flags: 0x10,
        tos: 2,
    };
    let payload: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
    let m = &e[from];
    let o = dss(
        e[to].dsn,
        true,
        m.dsn,
        m.rel as u32,
        u16::try_from(len).unwrap(),
        false,
    );
    let p = packet(&e[from], &e[to], t, &o, &payload, rng);
    e[from].rel += len as u64;
    e[from].dsn = e[from].dsn.wrapping_add(len as u64);
    p
}

/// A pure ACK of `from`.
pub(in crate::sys) fn pure_ack(e: &[End; 2], from: usize, rng: &mut Rng) -> Vec<u8> {
    let t = Tcp {
        seq: e[from].seq(e[from].rel),
        ack: e[1 - from].seq(e[1 - from].rel),
        flags: 0x10,
        tos: 0,
    };
    packet(
        &e[from],
        &e[1 - from],
        t,
        &ack_option(e[1 - from].dsn),
        &[],
        rng,
    )
}

/// `p` from box `from` to the other one, both with their programs: what it
/// was on the way, as it comes out.
fn over(boxes: &[BoxOf; 2], from: usize, p: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let w = run(&boxes[from].out, p).expect("sent");
    let g = run(&boxes[1 - from].input, &w).expect("received");
    (w, g)
}

fn key_of(e: &[End; 2], of: usize) -> Key {
    Key {
        peer: e[1 - of].addr,
        local: e[of].port,
        remote: e[1 - of].port,
    }
}

/// The first packets of a subflow on both variants: the data without the
/// option from the first large one on, with its data ACK once the peer
/// said what it knows; 28 bytes less in a data packet, 20 in an ACK. What
/// the daemon reads of it.
#[test]
#[ignore = "needs CAP_BPF"]
fn a_subflow_goes_without_the_option() {
    for access in Access::ALL {
        let Some(boxes) = boxes(access) else { continue };
        let mut rng = Rng(99);
        let mut e = ends(&mut rng);
        let mss = handshake(&boxes, &e, None, false, &mut rng);
        assert_eq!(mss, [1514; 2], "a box with the programs takes full ones");
        let p = data(&mut e, 0, 96, &mut rng);
        let (w, g) = over(&boxes, 0, &p);
        assert!(!compressed(&w), "a small one stays whole before that");
        assert_eq!(unstamped(&g), p);
        let p = data(&mut e, 0, 1400, &mut rng);
        let (w, g) = over(&boxes, 0, &p);
        assert!(compressed(&w) && !with_ack(&w), "by itself");
        assert_eq!(w.len() + 28, p.len());
        assert_eq!(differs(&p, &unstamped(&g), e[0].isn), Ok(()));
        assert_eq!(
            options(&g).unwrap().0.unwrap().ack,
            Some(0u64.wrapping_sub(1 << 62)),
            "a data ACK, though long past"
        );
        let p = pure_ack(&e, 1, &mut rng);
        let (w, g) = over(&boxes, 1, &p);
        assert_eq!((w.len(), w[9]), (32, ACK_PROTO));
        // (But for its checksum, which nothing looks at behind WireGuard.)
        assert_eq!(g[20..36], p[20..36], "a pure ACK as it was");
        assert_eq!(g[38..], p[38..], "a pure ACK as it was");
        // The data the peer sends gives the near end of its data ACK.
        let p = data(&mut e, 1, 1400, &mut rng);
        over(&boxes, 1, &p);
        for _ in 0..3 {
            let p = data(&mut e, 0, 1400, &mut rng);
            let (w, g) = over(&boxes, 0, &p);
            assert!(compressed(&w) && with_ack(&w), "with its data ACK");
            assert_eq!(w.len(), 1440);
            let (p, g) = (unstamped(&p), unstamped(&g));
            assert_eq!(g[16..], p[16..], "to the byte");
            // (The comparison sees a bit of delta that is another one.)
            let mut other = w.clone();
            other[15] ^= 1;
            set_len(&mut other);
            let g = run(&boxes[1].input, &other).unwrap();
            assert_eq!(
                differs(&p, &g, e[0].isn),
                Err("another byte of the connection".to_string())
            );
        }
        let p = data(&mut e, 0, 5, &mut rng);
        assert_eq!(over(&boxes, 0, &p).0.len(), 45, "a small one as well");
        for k in [0, 1] {
            let all = boxes[k].maps.subflows().unwrap();
            let s = all[&key_of(&e, k)];
            assert!(s.ready && s.peer, "{s:?}");
            let want = if k == 0 {
                (5, 1, 1, 0, 1, 1)
            } else {
                (1, 1, 0, 1, 8, 0)
            };
            assert_eq!(
                (
                    s.sent,
                    s.by_itself,
                    s.whole,
                    s.acks,
                    s.restored,
                    s.restored_acks
                ),
                want,
                "{s:?}"
            );
            assert_eq!(s.whole_large, 0);
            boxes[k].maps.forget(key_of(&e, k)).unwrap();
            assert!(boxes[k].maps.subflows().unwrap().is_empty());
        }
    }
}

/// With a send limit in the same program: every packet of a leg counts with
/// the size it leaves with, with the option and without it, the ACKs too,
/// and a block not yet cut into segments as these; what goes without the
/// option is still the relay's: what would wait too long its TCP keeps for
/// later, nothing is lost on the way.
#[test]
#[ignore = "needs CAP_BPF"]
fn a_send_limit_counts_a_leg_as_it_leaves() {
    for access in Access::ALL {
        let limits = LimitMaps::create().unwrap();
        let Some(boxes) = limited_boxes(access, Some(&limits)) else {
            continue;
        };
        // What box `from` counted to the other one since `before`.
        let counted = |from: usize, before: Counters| {
            let c = limits.counters(1 - from as u8).unwrap();
            (c.packets - before.packets, c.bytes - before.bytes)
        };
        let line = |len: usize| (len.next_multiple_of(16) + usize::from(OVER_V4)) as u64;
        let mut rng = Rng(4711);
        let mut e = ends(&mut rng);
        handshake(&boxes, &e, None, false, &mut rng);
        // (Either end may open it: two packets of that one, one back.)
        let mut there = [0, 1].map(|slot| limits.counters(slot).unwrap().packets);
        there.sort_unstable();
        assert_eq!(there, [1, 2], "the handshake");
        // (A small one first: whole, with the option.)
        let mut short = 0;
        for (from, len) in [
            (0, 96),
            (0, 1400),
            (1, 1400),
            (0, 1400),
            (0, 5),
            (1, 0),
            (0, 0),
            (0, 777),
        ] {
            let p = if len == 0 {
                pure_ack(&e, from, &mut rng)
            } else {
                data(&mut e, from, len, &mut rng)
            };
            let before = limits.counters(1 - from as u8).unwrap();
            let (w, _) = over(&boxes, from, &p);
            short += usize::from(w.len() < p.len());
            assert_eq!(
                counted(from, before),
                (1, line(w.len())),
                "{access:?}: {len} bytes of {from}, {} on the way",
                w.len()
            );
        }
        assert!(short >= 6, "{short} without the option");
        // A block of three segments, the last one not full: the headers go
        // with each. (In a test run the kernel's helper takes no option out
        // of a block, so it goes whole; one that has none is made from a
        // packet that left without. The kernel knows no number of segments
        // of such a one.)
        let p = data(&mut e, 0, 1400, &mut rng);
        let mut bare = run(&boxes[0].out, &p).unwrap();
        assert!(compressed(&bare) && bare.len() == 1440);
        bare.resize(40 + 2 * 1400 + 600, 7);
        set_len(&mut bare);
        let whole = data(&mut e, 0, 2 * 1400 + 600, &mut rng);
        for (p, segs, headers) in [(&whole, 3u32, 68), (&whole, 0, 68), (&bare, 0, 40)] {
            let mut f = TEST_RUN_HOST.to_vec();
            f.extend_from_slice(&[2, 0, 0, 0, 0, 1, 8, 0]);
            f.extend_from_slice(p);
            let mut skb = [0u8; SKB_SIZE];
            skb[164..168].copy_from_slice(&segs.to_ne_bytes());
            skb[176..180].copy_from_slice(&1400u32.to_ne_bytes());
            let before = limits.counters(1).unwrap();
            let (run, _) = test_run_skb(&boxes[0].out, &f, &skb, 1).unwrap();
            assert_eq!(run.ret, u32::MAX);
            let want = 2 * 1400 + 600 + 3 * (headers + u64::from(OVER_V4));
            assert_eq!(
                counted(0, before),
                (1, want),
                "{access:?}: {segs} segments, headers of {headers}"
            );
        }
        // At a rate: in their turn up to the longest wait, then kept.
        limits.set(1, Ctl::new(1_000_000, u64::MAX)).unwrap();
        let before = limits.counters(1).unwrap();
        let mut sent = 0;
        let held = loop {
            let p = data(&mut e, 0, 1400, &mut rng);
            if run(&boxes[0].out, &p).is_none() {
                break limits.counters(1).unwrap();
            }
            sent += 1;
            assert!(sent < 200, "nothing is held back");
        };
        assert_eq!((held.held - before.held, held.dropped), (1, 0));
        assert!(sent > 10 && held.max_tcp > 0 && held.max_rest == 0);
        assert_eq!(counted(0, before).0, sent);
    }
}

/// Whole and compressed packets of one mapping of the kernel: each comes
/// out with the mapping of its own bytes, also the whole ones, and those
/// leave with it too from the first compressed one on (the other box may
/// have lost its programs meanwhile). Before that they leave as today.
#[test]
#[ignore = "needs CAP_BPF"]
fn a_mapping_in_parts_whole_and_not() {
    for access in Access::ALL {
        let Some(boxes) = boxes(access) else { continue };
        let mut rng = Rng(123);
        for round in 0..64u32 {
            let mut e = ends(&mut rng);
            handshake(&boxes, &e, None, false, &mut rng);
            let (dsn, first) = (e[0].dsn, e[0].rel);
            let (wide, fin) = (round & 8 == 0, round & 16 != 0);
            let opts = dss(
                e[1].dsn,
                wide,
                dsn,
                first as u32,
                3 * 1400 + u16::from(fin),
                fin,
            );
            let mut went = false;
            for part in 0..3u32 {
                // (The way it is marked: a DSCP keeps it whole.)
                let whole = round >> part & 1 == 1;
                let t = Tcp {
                    seq: e[0].seq(e[0].rel),
                    ack: e[1].seq(e[1].rel),
                    flags: 0x10,
                    tos: if whole { 0x20 } else { 0 },
                };
                let payload: Vec<u8> = (0..1400).map(|_| rng.next() as u8).collect();
                let p = packet(&e[0], &e[1], t, &opts, &payload, &mut rng);
                e[0].rel += 1400;
                let (w, g) = over(&boxes, 0, &p);
                assert_eq!(compressed(&w), !whole, "{access:?} {round}/{part}");
                // (The DSCP stays on a whole one; the rest is compared.)
                let plain = |q: &[u8]| {
                    let mut q = unstamped(q);
                    assert_eq!(q[1], t.tos);
                    q[1] = 0;
                    set_len(&mut q);
                    q
                };
                let sent = plain(&p);
                if whole {
                    if went {
                        differs(&sent, &plain(&w), e[0].isn).unwrap();
                    } else {
                        assert_eq!(unstamped(&w), p, "{access:?} {round}/{part}: as today");
                    }
                }
                differs(&sent, &plain(&g), e[0].isn)
                    .unwrap_or_else(|e| panic!("{access:?} {round}/{part}: {e}"));
                went |= !whole;
            }
        }
    }
}

/// A peer without the programs (an older version, or they are missing):
/// everything goes whole, whoever opened the subflow, and its SYN asks for
/// no more than it can take whole.
#[test]
#[ignore = "needs CAP_BPF"]
fn a_peer_without_the_programs_gets_whole_packets() {
    let boxes = boxes(Access::Helper).unwrap();
    let mut rng = Rng(5);
    for round in 0..40 {
        let old = round % 2;
        let new = 1 - old;
        let mut e = ends(&mut rng);
        let mss = handshake(&boxes, &e, Some(old), false, &mut rng);
        assert_eq!((mss[old], mss[new]), (1514, MSS));
        for _ in 0..10 {
            let p = data(&mut e, new, 1400, &mut rng);
            let w = run(&boxes[new].out, &p).unwrap();
            assert_eq!(unstamped(&w), p);
            let p = data(&mut e, old, 1400, &mut rng);
            assert_eq!(run(&boxes[new].input, &p).unwrap(), p);
            let p = pure_ack(&e, new, &mut rng);
            assert_eq!(unstamped(&run(&boxes[new].out, &p).unwrap()), p);
        }
        let s = boxes[new].maps.subflows().unwrap()[&key_of(&e, new)];
        assert!(s.ready && !s.peer && s.sent == 0, "{s:?}");
    }
}

/// The programs of a box go, or what they knew, while the subflow runs:
/// the first packet that comes from there without a stamp ends it for good,
/// the peer's kernel answers what it cannot read, and after half a second
/// of nothing at all a retransmission goes whole.
#[test]
#[ignore = "needs CAP_BPF"]
fn what_goes_missing_ends_it() {
    let boxes = boxes(Access::Helper).unwrap();
    let mut rng = Rng(77);
    let warm = |e: &mut [End; 2], rng: &mut Rng| {
        handshake(&boxes, e, None, false, rng);
        for _ in 0..3 {
            for from in [0, 1] {
                let p = data(e, from, 1400, rng);
                over(&boxes, from, &p);
            }
        }
        let p = data(e, 0, 1400, rng);
        assert!(compressed(&over(&boxes, 0, &p).0));
    };

    // The programs of box 1 are gone: its ACK comes as the kernel made it.
    let mut e = ends(&mut rng);
    warm(&mut e, &mut rng);
    let before = e.clone();
    let p = pure_ack(&e, 1, &mut rng);
    assert_eq!(run(&boxes[0].input, &p).unwrap(), p);
    let p = data(&mut e, 0, 1400, &mut rng);
    assert_eq!(run(&boxes[0].out, &p).unwrap(), p, "without a stamp too");
    // They are back (with what they knew): nothing changes, on neither side.
    let w = run(&boxes[1].out, &pure_ack(&e, 1, &mut rng)).unwrap();
    assert_eq!(w[9], ACK_PROTO);
    run(&boxes[0].input, &w).unwrap();
    for from in [0, 1, 0, 1] {
        let p = data(&mut e, from, 1400, &mut rng);
        let (w, g) = over(&boxes, from, &p);
        assert_eq!(unstamped(&w), p);
        assert_eq!(unstamped(&g), p);
    }
    for k in [0, 1] {
        let s = boxes[k].maps.subflows().unwrap()[&key_of(&e, k)];
        assert!(!s.ready && !s.peer, "{k}: {s:?}");
    }
    // A block of the kernel, its first part sent compressed before that:
    // again, it has the mapping of its own bytes (others of the block may
    // have come restored), the rest that of the block.
    let parts = |e: &End, to: &End, rng: &mut Rng| {
        let o = dss(to.dsn, true, e.dsn, e.rel as u32, 2 * 1400, false);
        [0, 1400].map(|at| {
            let t = Tcp {
                seq: e.seq(e.rel + at),
                ack: to.seq(to.rel),
                flags: 0x10,
                tos: 2,
            };
            packet(e, to, t, &o, &[7; 1400], rng)
        })
    };
    let mut first = before[0].clone();
    first.rel -= 1400;
    first.dsn = first.dsn.wrapping_sub(1400);
    let [again, new] = parts(&first, &before[1], &mut rng);
    let w = run(&boxes[0].out, &again).unwrap();
    assert_ne!(w, again);
    assert_eq!(differs(&again, &w, e[0].isn), Ok(()));
    assert_eq!(run(&boxes[1].input, &w).unwrap(), w);
    assert_eq!(run(&boxes[0].out, &new).unwrap(), new);
    assert_eq!(run(&boxes[1].input, &new).unwrap(), new);
    // As it comes from a box whose programs went: the same at this end.
    let mut first = before[1].clone();
    first.rel -= 1400;
    first.dsn = first.dsn.wrapping_sub(1400);
    let [again, new] = parts(&first, &before[0], &mut rng);
    let g = run(&boxes[0].input, &again).unwrap();
    assert_eq!(differs(&again, &g, e[1].isn), Ok(()));
    assert_eq!(run(&boxes[0].input, &new).unwrap(), new);

    // Box 1 forgot the subflow: what comes is a pure ACK from before the
    // window, which its kernel answers; the answer has no stamp.
    let mut e = ends(&mut rng);
    warm(&mut e, &mut rng);
    boxes[1].maps.forget(key_of(&e, 1)).unwrap();
    let p = data(&mut e, 0, 1400, &mut rng);
    let g = over(&boxes, 0, &p).1;
    assert_eq!((g.len(), g[33], be16_at(&g, 2)), (40, 0x10, 40));
    assert_eq!(sum(&g[..20]), 0xffff);
    assert_eq!(g[12..24], p[12..24]);
    assert_eq!(be32_at(&g, 24), be32_at(&p, 24).wrapping_sub(1));
    let answer = pure_ack(&e, 1, &mut rng);
    let w = run(&boxes[1].out, &answer).unwrap();
    assert_eq!(w, answer, "as today");
    run(&boxes[0].input, &w).unwrap();
    let p = data(&mut e, 0, 1400, &mut rng);
    let (w, g) = over(&boxes, 0, &p);
    assert_eq!((&w, &g), (&p, &p), "as today");

    // Box 1 knows another subflow with these ports: the same, at the first
    // one that goes by itself.
    let mut e = ends(&mut rng);
    warm(&mut e, &mut rng);
    let mut other = e.clone();
    other.iter_mut().for_each(|e| e.isn ^= 0x10_0000);
    let w = run(&boxes[0].out, &data(&mut e, 0, 1400, &mut rng)).unwrap();
    boxes[1].maps.forget(key_of(&e, 1)).unwrap();
    let mut syn = packet(
        &other[0],
        &other[1],
        Tcp {
            seq: other[0].isn,
            flags: 2,
            ..Tcp::default()
        },
        &syn_options(1514, false),
        &[],
        &mut rng,
    );
    syn[38..40].copy_from_slice(&(u16::from(VERSION) << 12).to_be_bytes());
    run(&boxes[1].input, &syn).unwrap();
    assert_eq!(run(&boxes[1].input, &w), None, "not known here: lost");
    e[0].rel -= 1400;
    e[0].dsn = e[0].dsn.wrapping_sub(1400);
    let again = data(&mut e, 0, 1400, &mut rng);
    let w = run(&boxes[0].out, &again).unwrap();
    assert!(compressed(&w) && !with_ack(&w));
    assert_eq!(run(&boxes[1].input, &w).unwrap().len(), 40);
    let s = boxes[1].maps.subflows().unwrap()[&key_of(&e, 1)];
    assert!(!s.ready, "left alone from now on: {s:?}");

    // Nothing comes from box 1 at all.
    let mut e = ends(&mut rng);
    warm(&mut e, &mut rng);
    let p = data(&mut e, 0, 1400, &mut rng);
    assert!(compressed(&run(&boxes[0].out, &p).unwrap()));
    assert!(compressed(&run(&boxes[0].out, &p).unwrap()), "sent again");
    std::thread::sleep(std::time::Duration::from_millis(600));
    assert_eq!(unstamped(&run(&boxes[0].out, &p).unwrap()), p, "whole");
    let p = data(&mut e, 0, 1400, &mut rng);
    assert!(compressed(&run(&boxes[0].out, &p).unwrap()), "a new one");
}

/// `p` as the kernel cuts it for a route whose MTU is `mtu`.
fn fragments(p: &[u8], mtu: usize) -> [Vec<u8>; 2] {
    let at = (mtu - 20) / 8 * 8;
    let mut first = p[..20 + at].to_vec();
    first[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
    let mut rest = p[..20].to_vec();
    rest[6..8].copy_from_slice(&u16::try_from(at / 8).unwrap().to_be_bytes());
    rest.extend_from_slice(&p[20 + at..]);
    set_len(&mut first);
    set_len(&mut rest);
    [first, rest]
}

/// The route of a leg gets a smaller MTU while it runs: one block is still as
/// large as before, and the kernel cuts its packets. The programs cannot give
/// them the mapping of their own bytes, and with that of the whole block among
/// the others the kernel of the peer would reset the subflow. So they do not
/// leave, and TCP sends the block again in the new size. Where the peer gives
/// no packet another mapping they pass.
#[test]
#[ignore = "needs CAP_BPF"]
fn a_packet_cut_into_fragments_does_not_leave_among_short_ones() {
    for access in Access::ALL {
        let Some(boxes) = boxes(access) else { continue };
        let mut rng = Rng(41);
        let mut e = ends(&mut rng);
        handshake(&boxes, &e, None, false, &mut rng);
        for _ in 0..2 {
            for from in [0, 1] {
                let p = data(&mut e, from, 1400, &mut rng);
                over(&boxes, from, &p);
            }
        }
        let before = e.clone();
        let large = data(&mut e, 0, 1400, &mut rng);
        let [first, rest] = fragments(&large, 1440);
        assert_eq!(first.len(), 1436);
        assert_eq!(run(&boxes[0].out, &first), None, "the first one");
        assert_eq!(
            run(&boxes[0].out, &rest).as_ref(),
            Some(&rest),
            "nothing can be told of the rest"
        );
        // The same bytes again, in the size that fits.
        e = before.clone();
        for len in [1372, 28] {
            let p = data(&mut e, 0, len, &mut rng);
            let (w, g) = over(&boxes, 0, &p);
            assert!(compressed(&w) || len == 28);
            assert_eq!(differs(&p, &unstamped(&g), e[0].isn), Ok(()));
        }

        // The subflow goes whole for good: what was sent before that comes with
        // the mapping of its own bytes still, what is new with the kernel's.
        let p = unstamped(&pure_ack(&e, 1, &mut rng));
        run(&boxes[0].input, &p).unwrap();
        let mut old = before;
        old[0].rel -= 1400;
        old[0].dsn = old[0].dsn.wrapping_sub(1400);
        let [first, _] = fragments(&data(&mut old, 0, 1400, &mut rng), 1440);
        let [new, _] = fragments(&data(&mut e, 0, 1400, &mut rng), 1440);
        assert_eq!(run(&boxes[0].out, &new), Some(new), "a new one");
        assert_eq!(run(&boxes[0].out, &first), None, "one sent before");

        // The peer has no programs.
        let mut e = ends(&mut rng);
        handshake(&boxes, &e, Some(1), false, &mut rng);
        let p = data(&mut e, 1, 1400, &mut rng);
        run(&boxes[0].input, &p).unwrap();
        for p in fragments(&data(&mut e, 0, 1400, &mut rng), 1440) {
            assert_eq!(run(&boxes[0].out, &p), Some(p), "no one minds");
        }
    }
}

/// Subflows with the timestamps of TCP are left alone: both ends agree on
/// it at the answer to the SYN.
#[test]
#[ignore = "needs CAP_BPF"]
fn timestamps_leave_it_alone() {
    let boxes = boxes(Access::Helper).unwrap();
    let mut rng = Rng(3);
    for _ in 0..4 {
        let mut e = ends(&mut rng);
        handshake(&boxes, &e, None, true, &mut rng);
        for _ in 0..4 {
            for from in [0, 1] {
                let p = data(&mut e, from, 1400, &mut rng);
                assert_eq!(run(&boxes[from].out, &p).unwrap(), p, "no stamp either");
                assert_eq!(run(&boxes[1 - from].input, &p).unwrap(), p);
            }
        }
    }
}

/// What has nothing to do with it passes untouched both ways; what comes
/// from the addresses of the format and is none of it, or from a peer with
/// no such index here, is dropped.
#[test]
#[ignore = "needs CAP_BPF"]
fn the_rest_is_untouched_and_the_unknown_is_dropped() {
    for access in Access::ALL {
        let Some(boxes) = boxes(access) else { continue };
        let mut rng = Rng(31);
        let mut e = ends(&mut rng);
        handshake(&boxes, &e, None, false, &mut rng);
        for _ in 0..3 {
            for from in [0, 1] {
                let p = data(&mut e, from, 1400, &mut rng);
                over(&boxes, from, &p);
            }
        }
        let good = run(&boxes[0].out, &data(&mut e, 0, 1400, &mut rng)).unwrap();
        let ack = run(&boxes[0].out, &pure_ack(&e, 0, &mut rng)).unwrap();
        assert!(compressed(&good) && compressed(&ack));

        // Not of a leg: other ports, another protocol, an inner address
        // that is no peer, a fragment, options of IP, too short.
        let plain = data(&mut e, 0, 1400, &mut rng);
        let edit = |f: &dyn Fn(&mut Vec<u8>)| {
            let mut p = plain.clone();
            f(&mut p);
            set_len(&mut p);
            p
        };
        let mut rest = vec![
            edit(&|p| p[20..24].copy_from_slice(&[0x9c, 0x40, 0, 80])),
            edit(&|p| p[9] = 17),
            edit(&|p| p[6] = 0x20),
            edit(&|p| p[7] = 5),
            edit(&|p| p[0] = 0x46),
            edit(&|p| p.truncate(21)),
            edit(&|p| p.truncate(20)),
        ];
        // (A packet of a leg that uses the urgent pointer itself.)
        rest.push(edit(&|p| {
            p[33] |= 0x20;
            p[39] = 1;
        }));
        for (k, p) in rest.iter().enumerate() {
            // The first part of a packet that was cut does not leave among
            // short ones.
            let leaves = (p[6] & 0x20 == 0).then_some(p);
            assert_eq!(
                run(&boxes[0].out, p).as_ref(),
                leaves,
                "{access:?} {k}: out"
            );
            assert_eq!(
                run(&boxes[1].input, p).as_ref(),
                Some(p),
                "{access:?} {k}: in"
            );
        }
        let far = edit(&|p| p[16..20].copy_from_slice(&[242, 1, 1, 1]));
        assert_eq!(run(&boxes[0].out, &far), Some(far));

        let edit = |from: &[u8], f: &dyn Fn(&mut Vec<u8>)| {
            let mut p = from.to_vec();
            f(&mut p);
            set_len(&mut p);
            p
        };
        let bad = [
            edit(&good, &|p| p[12] = 0xff),
            edit(&good, &|p| p[9] = 17),
            edit(&good, &|p| p[9] = 253),
            edit(&good, &|p| p[0] = 0x46),
            edit(&good, &|p| p[6] = 0),
            edit(&good, &|p| p[32] = 0x9c),
            edit(&good, &|p| p.truncate(40)),
            edit(&good, &|p| p.truncate(39)),
            edit(&good, &|p| p[38] ^= 0x40),
            edit(&ack, &|p| p[8] ^= 0x10),
            edit(&ack, &|p| p[8] ^= 0x08),
            edit(&ack, &|p| p.extend_from_slice(&[0; 4])),
            edit(&ack, &|p| p.extend_from_slice(&[0; 32])),
            edit(&ack, &|p| p.truncate(28)),
            {
                // Its length is not that of the packet.
                let mut p = good.clone();
                p.pop();
                p
            },
        ];
        for (k, p) in bad.iter().enumerate() {
            assert_eq!(run(&boxes[1].input, p), None, "{access:?} {k}");
        }
        let g = run(&boxes[1].input, &good).expect("the good one");
        assert_eq!(g.len(), 1468, "{access:?}");
        assert!(run(&boxes[1].input, &ack).is_some());
        // Whatever else comes from these addresses: never on as it is.
        for _ in 0..3000 {
            let mut p: Vec<u8> = (0..20 + rng.upto(90)).map(|_| rng.next() as u8).collect();
            p[0] = if rng.one_in(8) { p[0] | 0x40 } else { 0x45 };
            p[9] = [6, ACK_PROTO, p[9]][rng.upto(3) as usize];
            p[12] |= 0xf8;
            if p[0] != 0x45 {
                p[0] = 0x46;
            }
            set_len(&mut p);
            if let Some(g) = run(&boxes[1].input, &p) {
                assert_eq!(g[12..16], inner(0).octets(), "{p:02x?}: {g:02x?}");
                assert_eq!(g[16..20], inner(1).octets());
            }
        }
    }
}
