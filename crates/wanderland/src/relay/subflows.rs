//! The subflows of the relay's legs as the kernel lists them (sock_diag,
//! `NETLINK_SOCK_DIAG`, like `ss -ti`): every established TCP socket of
//! the box's inner address with a port of the leg ([`relay::PORTS`]) at
//! either end is a subflow of a leg; its lane is that port's. The relay's
//! task takes a sample every tick ([`dump`]); [`Tally`] keeps how many
//! subflows each lane of each peer has now and what those sent and
//! received (a split of a fraction of a second may end between two
//! samples: the bytes of the splits are the splice workers' count), and
//! the lowest round trip each subflow saw (`tcpi_min_rtt`, the kernel's
//! over its last five minutes), from which the splits take the round trip
//! floor of each lane for the send caps of the legs ([`floors`]), the
//! smoothed round trip of those that send, from which they take the queue
//! the legs keep ([`sending`]), and what each peer's subflows carried on
//! the line since the last sample ([`Carried`]: the bytes that went into a
//! leg's buffer may wait there for seconds), and over how many subflows
//! its connections go ([`Moved::spread`]). Read only.
//!
//! One thing here does touch sockets: [`clear_time_wait`] destroys
//! (`SOCK_DESTROY`) the sockets in TIME_WAIT whose local end is the inner
//! address and the port of a subflow beside the first. The kernel's listener of a signal
//! endpoint binds without `SO_REUSEADDR`: after a restart, the closed
//! subflows of the run before would keep it from listening there for up
//! to a minute.

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};

use wanderlan_core::api::RelayLaneStatus;
use wanderlan_core::relay::{self, PORT_RANGES, PORTS};

/// `NETLINK_SOCK_DIAG`, `SOCK_DIAG_BY_FAMILY`, `SOCK_DESTROY`.
const NETLINK_SOCK_DIAG: libc::c_int = 4;
const SOCK_DIAG_BY_FAMILY: u16 = 20;
const SOCK_DESTROY: u16 = 21;
/// `NLMSG_ERROR`, `NLMSG_DONE`.
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
/// `NLM_F_REQUEST | NLM_F_DUMP`, `NLM_F_REQUEST | NLM_F_ACK`.
const DUMP: u16 = 0x0001 | 0x0300;
const ACKED: u16 = 0x0001 | 0x0004;
/// `INET_DIAG_REQ_BYTECODE` (request), `INET_DIAG_INFO` (answer).
const REQ_BYTECODE: u16 = 1;
const INFO: u16 = 2;
/// `INET_DIAG_ULP_INFO` (answer; without being asked for), in it
/// `INET_ULP_INFO_MPTCP`, and in that `MPTCP_SUBFLOW_ATTR_TOKEN_LOC`.
const ULP_INFO: u16 = 19;
const ULP_MPTCP: u16 = 3;
const TOKEN_LOC: u16 = 2;
/// The bytecode's operations.
const BC_JMP: u8 = 1;
const BC_S_GE: u8 = 2;
const BC_S_LE: u8 = 3;
const BC_D_GE: u8 = 4;
const BC_D_LE: u8 = 5;
/// `TCP_ESTABLISHED`, `TCP_TIME_WAIT`.
const ESTABLISHED: u32 = 1;
const TIME_WAIT: u32 = 6;
/// The size of `struct inet_diag_msg`.
const DIAG_MSG: usize = 72;
/// `tcpi_bytes_acked` and `tcpi_bytes_received` in `struct tcp_info`.
const ACKED_AT: usize = 120;
const RECEIVED_AT: usize = 128;
/// `tcpi_rtt` and `tcpi_min_rtt` (µs; `~0` before the first sample).
const RTT_AT: usize = 68;
const MIN_RTT_AT: usize = 148;
/// `tcpi_last_data_sent` (ms since).
const SENT_AT: usize = 44;
/// `tcpi_pmtu`.
const PMTU_AT: usize = 60;
/// `tcpi_unacked`.
const UNACKED_AT: usize = 24;
/// `tcpi_total_retrans`.
const RETRANS_AT: usize = 100;
/// `tcpi_bytes_sent`, `tcpi_bytes_retrans` of them.
const BYTES_SENT_AT: usize = 200;
const BYTES_AGAIN_AT: usize = 208;
/// `tcpi_backoff`.
const BACKOFF_AT: usize = 4;
/// A subflow that sent data this recently sends ([`sending`]; ms).
const SENDING_MS: u32 = 500;

/// Per peer the smoothed round trips of the subflows that send (lane, µs).
pub type Rtts = BTreeMap<Ipv4Addr, Vec<(u8, u32)>>;

/// One subflow of a leg, as sampled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Subflow {
    /// The other box (its inner address).
    pub peer: Ipv4Addr,
    pub lane: u8,
    /// Its own port and the other end's.
    pub ports: (u16, u16),
    /// The bytes it sent that were acknowledged, and those it received.
    pub acked: u64,
    pub received: u64,
    /// The lowest round trip it saw (µs; its smoothed one where the kernel
    /// tells no lowest; 0: none yet).
    pub min_rtt_us: u32,
    /// Its smoothed round trip (µs; 0: none yet).
    pub rtt_us: u32,
    /// The time since it last sent data (ms).
    pub sent_ms: u32,
    /// The path MTU it counts with: that of its route when it last sent
    /// (0: not told).
    pub pmtu: u32,
    /// How often its retransmission timer doubled since the peer last
    /// acknowledged something new (0: it does not wait for one).
    pub doublings: u8,
    /// The segments on their way (sent, not acknowledged).
    pub unacked: u32,
    /// The bytes of them (the most there are where the kernel does not tell).
    pub flight: u64,
    /// The segments it sent again since it began, and their bytes.
    pub retrans: u32,
    pub again: u64,
    /// The token of its connection on this box, the same for all of its
    /// subflows (0: not told, which needs `CAP_NET_ADMIN`).
    pub token: u32,
}

/// An operation of the bytecode: its code, where to jump when true and
/// when false (from it; jumping to the end takes the socket, past it
/// drops it).
fn op(code: u8, yes: u8, no: u16) -> Vec<u8> {
    let mut b = vec![code, yes];
    b.extend_from_slice(&no.to_ne_bytes());
    b
}

/// The port of a comparison (the operation after it).
fn port(p: u16) -> Vec<u8> {
    op(0, 0, p)
}

/// A range of ports at one end of a socket: the two comparisons and the
/// ports.
type Range = ((u8, u8), (u16, u16));

/// The bytecode that keeps the sockets with a port in one of `ranges`, as
/// `ss` compiles such a filter: each comparison is an operation with the
/// port in a second; a range that matches jumps to the end (taken), the last
/// one that does not past it.
fn any_of(ranges: &[Range]) -> Vec<u8> {
    let len = (ranges.len() * 20).saturating_sub(4);
    let mut code = Vec::with_capacity(len);
    for ((least, most), (first, last)) in ranges {
        code.extend(op(*least, 8, 20));
        code.extend(port(*first));
        code.extend(op(*most, 8, 12));
        code.extend(port(*last));
        // (Both true: to the end, taken.)
        if code.len() < len {
            let to_end = u16::try_from(len - code.len()).unwrap_or(u16::MAX);
            code.extend(op(BC_JMP, 4, to_end));
        }
    }
    code
}

/// The comparisons of the local port (at least, at most), and of the far one.
const LOCAL: (u8, u8) = (BC_S_GE, BC_S_LE);
const FAR: (u8, u8) = (BC_D_GE, BC_D_LE);

/// The bytecode that keeps the sockets with a port of the leg
/// ([`PORT_RANGES`]) at either end.
fn bytecode() -> Vec<u8> {
    let ends = [LOCAL, FAR].into_iter();
    let ranges: Vec<Range> = ends
        .flat_map(|end| PORT_RANGES.iter().map(move |r| (end, *r)))
        .collect();
    any_of(&ranges)
}

/// The bytecode that keeps the sockets with the local port of a subflow
/// beside the first: those of the signal endpoints.
fn lane_ports() -> Vec<u8> {
    let [(_, last), above] = PORT_RANGES;
    any_of(&[(LOCAL, (PORTS[1], last)), (LOCAL, above)])
}

/// A request of `kind` (sequence number `seq`, `flags`) for the TCP
/// sockets of IPv4 in `states` (a mask), with the extensions `ext` in the
/// answer: the socket `id` (`struct inet_diag_sockid`; zero: any),
/// filtered by the bytecode `code` (empty: none).
fn diag_request(
    seq: u32,
    (kind, flags): (u16, u16),
    ext: u8,
    states: u32,
    id: &[u8; 48],
    code: &[u8],
) -> Vec<u8> {
    let attr_len = if code.is_empty() { 0 } else { 4 + code.len() };
    let len = 16 + 56 + attr_len;
    let mut b = Vec::with_capacity(len);
    b.extend_from_slice(&u32::try_from(len).unwrap_or(0).to_ne_bytes());
    b.extend_from_slice(&kind.to_ne_bytes());
    b.extend_from_slice(&flags.to_ne_bytes());
    b.extend_from_slice(&seq.to_ne_bytes());
    b.extend_from_slice(&0u32.to_ne_bytes());
    // struct inet_diag_req_v2: family, protocol, the extensions, pad, the
    // states, the socket id.
    b.push(u8::try_from(libc::AF_INET).unwrap_or(2));
    b.push(u8::try_from(libc::IPPROTO_TCP).unwrap_or(6));
    b.push(ext);
    b.push(0);
    b.extend_from_slice(&states.to_ne_bytes());
    b.extend_from_slice(id);
    if !code.is_empty() {
        b.extend_from_slice(&u16::try_from(attr_len).unwrap_or(0).to_ne_bytes());
        b.extend_from_slice(&REQ_BYTECODE.to_ne_bytes());
        b.extend_from_slice(code);
    }
    b
}

/// The dump request (sequence number `seq`): the established TCP sockets
/// of IPv4 with a port of the leg, with their `tcp_info` (bit
/// `INET_DIAG_INFO - 1` of the extensions).
pub fn request(seq: u32) -> Vec<u8> {
    diag_request(
        seq,
        (SOCK_DIAG_BY_FAMILY, DUMP),
        1 << (INFO - 1),
        1 << ESTABLISHED,
        &[0; 48],
        &bytecode(),
    )
}

/// The dump request (sequence number `seq`) for the TCP sockets of IPv4
/// in TIME_WAIT with the local port of a subflow beside the first.
fn time_wait_request(seq: u32) -> Vec<u8> {
    diag_request(
        seq,
        (SOCK_DIAG_BY_FAMILY, DUMP),
        0,
        1 << TIME_WAIT,
        &[0; 48],
        &lane_ports(),
    )
}

/// The request (sequence number `seq`, acknowledged) that destroys the
/// socket in TIME_WAIT `id` as dumped (`struct inet_diag_sockid`: ports,
/// addresses, interface and its cookie, so that no other socket that took
/// its addresses since goes).
fn destroy_request(seq: u32, id: &[u8; 48]) -> Vec<u8> {
    diag_request(seq, (SOCK_DESTROY, ACKED), 0, 1 << TIME_WAIT, id, &[])
}

/// What a part of the answer said.
#[derive(Debug, PartialEq, Eq)]
pub enum Part {
    /// More parts follow.
    More,
    /// The dump ended.
    Done,
    /// The kernel refused it (an errno).
    Error(i32),
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_ne_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

/// The id (`struct inet_diag_sockid`) of the socket of one `struct
/// inet_diag_msg`, where it is in TIME_WAIT with its local end at `own`
/// and the port of a subflow beside the first (the kernel's filter again:
/// never another).
fn time_waiting(msg: &[u8], own: Ipv4Addr) -> Option<[u8; 48]> {
    if msg.len() < DIAG_MSG
        || i32::from(msg[0]) != libc::AF_INET
        || u32::from(msg[1]) != TIME_WAIT
        || Ipv4Addr::new(msg[8], msg[9], msg[10], msg[11]) != own
        || !PORTS[1..].contains(&u16::from_be_bytes([msg[4], msg[5]]))
    {
        return None;
    }
    msg[4..52].try_into().ok()
}

/// A part of an answer (`buf`, as received): each `struct inet_diag_msg`
/// (with its attributes) to `each`.
fn walk(buf: &[u8], mut each: impl FnMut(&[u8])) -> Part {
    let mut at = 0;
    while at + 16 <= buf.len() {
        let Some(len) = u32_at(buf, at).and_then(|l| usize::try_from(l).ok()) else {
            break;
        };
        let kind = u16_at(buf, at + 4).unwrap_or(0);
        if len < 16 || at + len > buf.len() {
            break;
        }
        let msg = &buf[at + 16..at + len];
        match kind {
            NLMSG_DONE => return Part::Done,
            NLMSG_ERROR => {
                let e = u32_at(msg, 0).map_or(0, |e| e.cast_signed());
                return if e == 0 { Part::Done } else { Part::Error(-e) };
            }
            SOCK_DIAG_BY_FAMILY => each(msg),
            _ => {}
        }
        at += len.next_multiple_of(4);
    }
    Part::More
}

/// The attributes in `b` (`struct nlattr`, one after the other): the kind of
/// each (without its flags) and what it holds.
fn attrs(b: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    let mut at = 0;
    std::iter::from_fn(move || {
        let len = usize::from(u16_at(b, at)?);
        let kind = u16_at(b, at + 2)? & 0x3fff;
        let value = b.get(at..at + len)?.get(4..)?;
        at += len.next_multiple_of(4);
        Some((kind, value))
    })
}

/// The token of the connection of a subflow, from its `INET_DIAG_ULP_INFO`.
fn token(ulp: &[u8]) -> Option<u32> {
    let (_, mptcp) = attrs(ulp).find(|(kind, _)| *kind == ULP_MPTCP)?;
    let (_, token) = attrs(mptcp).find(|(kind, _)| *kind == TOKEN_LOC)?;
    u32_at(token, 0)
}

/// The subflow of one `struct inet_diag_msg` (with its attributes), where
/// it is one of `own`.
fn subflow(msg: &[u8], own: Ipv4Addr) -> Option<Subflow> {
    if msg.len() < DIAG_MSG || i32::from(msg[0]) != libc::AF_INET {
        return None;
    }
    let sport = u16::from_be_bytes([msg[4], msg[5]]);
    let dport = u16::from_be_bytes([msg[6], msg[7]]);
    let src = Ipv4Addr::new(msg[8], msg[9], msg[10], msg[11]);
    let dst = Ipv4Addr::new(msg[24], msg[25], msg[26], msg[27]);
    if src != own {
        return None;
    }
    let lane = relay::subflow_of_ports(sport, dport)?;
    let mut s = Subflow {
        peer: dst,
        lane,
        ports: (sport, dport),
        acked: 0,
        received: 0,
        min_rtt_us: 0,
        rtt_us: 0,
        sent_ms: u32::MAX,
        pmtu: 0,
        doublings: 0,
        unacked: 0,
        flight: 0,
        retrans: 0,
        again: 0,
        token: 0,
    };
    for (kind, info) in attrs(&msg[DIAG_MSG..]) {
        if kind == ULP_INFO {
            s.token = token(info).unwrap_or(0);
        } else if kind == INFO {
            s.acked = u64_at(info, ACKED_AT).unwrap_or(0);
            s.received = u64_at(info, RECEIVED_AT).unwrap_or(0);
            let rtt = |at| u32_at(info, at).filter(|r| *r != 0 && *r != u32::MAX);
            s.min_rtt_us = rtt(MIN_RTT_AT).or_else(|| rtt(RTT_AT)).unwrap_or(0);
            s.rtt_us = rtt(RTT_AT).unwrap_or(0);
            s.sent_ms = u32_at(info, SENT_AT).unwrap_or(u32::MAX);
            s.pmtu = u32_at(info, PMTU_AT).unwrap_or(0);
            s.doublings = info.get(BACKOFF_AT).copied().unwrap_or(0);
            s.unacked = u32_at(info, UNACKED_AT).unwrap_or(0);
            s.retrans = u32_at(info, RETRANS_AT).unwrap_or(0);
            let sent = u64_at(info, BYTES_SENT_AT).zip(u64_at(info, BYTES_AGAIN_AT));
            s.again = u64_at(info, BYTES_AGAIN_AT).unwrap_or(0);
            // (Its SYN can be among what is acknowledged, never in the other.)
            s.flight = sent.map_or(u64::MAX, |(sent, again)| {
                (sent.saturating_sub(again) + 1).saturating_sub(s.acked)
            });
        }
    }
    Some(s)
}

/// A socket of `NETLINK_SOCK_DIAG`, with a buffer for the answers.
struct Diag {
    fd: OwnedFd,
    buf: Vec<u8>,
}

impl Diag {
    #[allow(unsafe_code)]
    fn open() -> io::Result<Self> {
        // SAFETY: plain arguments; the result is checked.
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
                NETLINK_SOCK_DIAG,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: just opened, owned by nobody else.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        // (The kernel answers at once; never wait long.)
        let wait = libc::timeval {
            tv_sec: 1,
            tv_usec: 0,
        };
        crate::sockopt::set(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVTIMEO, &wait)?;
        Ok(Self {
            fd,
            buf: vec![0u8; 64 << 10],
        })
    }

    /// Sends `req` to the kernel.
    #[allow(unsafe_code)]
    fn send(&self, req: &[u8]) -> io::Result<()> {
        // SAFETY: an all-zero `sockaddr_nl` is valid; the kernel is pid 0.
        let mut to: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        to.nl_family = u16::try_from(libc::AF_NETLINK).unwrap_or(16);
        // SAFETY: an open socket; the request and the address live for the
        // call, with their lengths.
        let sent = unsafe {
            libc::sendto(
                self.fd.as_raw_fd(),
                req.as_ptr().cast(),
                req.len(),
                0,
                (&raw const to).cast(),
                libc::socklen_t::try_from(std::mem::size_of::<libc::sockaddr_nl>()).unwrap_or(12),
            )
        };
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// The next part of the answer, each `struct inet_diag_msg` of it to
    /// `each`.
    #[allow(unsafe_code)]
    fn receive(&mut self, each: impl FnMut(&[u8])) -> io::Result<Part> {
        // SAFETY: an open socket; the buffer lives for the call, with its
        // length.
        let n = unsafe {
            libc::recv(
                self.fd.as_raw_fd(),
                self.buf.as_mut_ptr().cast(),
                self.buf.len(),
                0,
            )
        };
        let n = usize::try_from(n).map_err(|_| io::Error::last_os_error())?;
        if n == 0 {
            return Ok(Part::Done);
        }
        Ok(walk(&self.buf[..n], each))
    }

    /// Sends the dump request `req`; each `struct inet_diag_msg` of the
    /// answer to `each`.
    fn dump(&mut self, req: &[u8], mut each: impl FnMut(&[u8])) -> io::Result<()> {
        self.send(req)?;
        loop {
            match self.receive(&mut each)? {
                Part::More => {}
                Part::Done => return Ok(()),
                Part::Error(e) => return Err(io::Error::from_raw_os_error(e)),
            }
        }
    }
}

/// The subflows of the box's inner address `own` now (a dump of the
/// kernel's TCP sockets in this namespace, filtered by the kernel).
pub fn dump(own: Ipv4Addr) -> io::Result<Vec<Subflow>> {
    let mut out = Vec::new();
    Diag::open()?.dump(&request(1), |msg| out.extend(subflow(msg, own)))?;
    Ok(out)
}

/// A peer's kernel joined at this box's ports after the first (those of its
/// signal endpoints): a subflow of the sample `all` has such a port here.
pub fn joined(all: &[Subflow]) -> bool {
    all.iter().any(|s| PORTS[1..].contains(&s.ports.0))
}

/// The TCP states of a socket that may still send: all but `TCP_CLOSE`
/// (7), `TCP_LISTEN` (10) and TIME_WAIT (which only answers what comes in).
const SENDING: u32 = 0xfff & !(1 << TIME_WAIT | 1 << 7 | 1 << 10);

/// The sockets of legs at the box's inner address `own` that may still
/// send (the subflows of legs that are not closed yet): how many. While
/// there are any, the relay's rules and the lane tables' `unreachable`
/// routes stay ([`super::setup::Setup::settle`]).
pub fn legs_left(own: Ipv4Addr) -> io::Result<usize> {
    let req = diag_request(
        1,
        (SOCK_DIAG_BY_FAMILY, DUMP),
        0,
        SENDING,
        &[0; 48],
        &bytecode(),
    );
    let mut n = 0;
    Diag::open()?.dump(&req, |msg| {
        let ours = msg.len() >= DIAG_MSG
            && i32::from(msg[0]) == libc::AF_INET
            && Ipv4Addr::new(msg[8], msg[9], msg[10], msg[11]) == own;
        n += usize::from(ours);
    })?;
    Ok(n)
}

/// The sockets of legs at the box's inner address `own` in any state but
/// closed, those in TIME_WAIT (which still answer) too: the peer, the port
/// here and there. An entry of the programs without one is nobody's
/// ([`super::headers::Follow::sweep`]).
pub fn any(own: Ipv4Addr) -> io::Result<std::collections::BTreeSet<(Ipv4Addr, u16, u16)>> {
    let req = diag_request(
        1,
        (SOCK_DIAG_BY_FAMILY, DUMP),
        0,
        SENDING | 1 << TIME_WAIT,
        &[0; 48],
        &bytecode(),
    );
    let mut out = std::collections::BTreeSet::new();
    Diag::open()?.dump(&req, |msg| {
        out.extend(subflow(msg, own).map(|s| (s.peer, s.ports.0, s.ports.1)));
    })?;
    Ok(out)
}

/// The ids of the sockets in TIME_WAIT at `own` and the port of a subflow
/// beside the first now.
fn time_wait_dump(diag: &mut Diag, own: Ipv4Addr) -> io::Result<Vec<[u8; 48]>> {
    let mut out = Vec::new();
    diag.dump(&time_wait_request(1), |msg| {
        out.extend(time_waiting(msg, own));
    })?;
    Ok(out)
}

/// Destroys the sockets in TIME_WAIT whose local end is `own` and the
/// port of a subflow beside the first: how many went (one whose time ran out
/// meanwhile does not count). An error where the kernel cannot (`EPERM` without
/// `CAP_NET_ADMIN`; `EOPNOTSUPP` without `CONFIG_INET_DIAG_DESTROY`, or
/// where it destroys no socket in TIME_WAIT): those then go when their
/// time runs out, within a minute.
pub fn clear_time_wait(own: Ipv4Addr) -> io::Result<usize> {
    let mut diag = Diag::open()?;
    let mut cleared = 0;
    for (seq, id) in (2..).zip(time_wait_dump(&mut diag, own)?) {
        diag.send(&destroy_request(seq, &id))?;
        match diag.receive(|_| {})? {
            Part::Done => cleared += 1,
            // (Gone by itself.)
            Part::Error(libc::ENOENT) | Part::More => {}
            Part::Error(e) => return Err(io::Error::from_raw_os_error(e)),
        }
    }
    Ok(cleared)
}

/// The round trip floor of each peer and lane in `sample`: the lowest of
/// its subflows (µs; lanes without a sample of one are not there).
pub fn floors(sample: &[Subflow]) -> BTreeMap<(Ipv4Addr, u8), u32> {
    let mut out = BTreeMap::new();
    for s in sample.iter().filter(|s| s.min_rtt_us > 0) {
        let f = out.entry((s.peer, s.lane)).or_insert(u32::MAX);
        *f = (*f).min(s.min_rtt_us);
    }
    out
}

/// Per peer the smoothed round trips of the subflows that sent data within
/// [`SENDING_MS`] (lane, µs): theirs are fresh, and those of a busy leg
/// carry the queue it keeps at the bottleneck.
pub fn sending(sample: &[Subflow]) -> Rtts {
    let mut out = Rtts::new();
    for s in sample
        .iter()
        .filter(|s| s.rtt_us > 0 && s.sent_ms <= SENDING_MS)
    {
        out.entry(s.peer).or_default().push((s.lane, s.rtt_us));
    }
    out
}

/// A connection that carried at least one part in so many of what the one
/// that carried the most did says how many lanes can be used
/// ([`Moved::spread`]).
const MUCH: u64 = 4;

/// What the subflows of a peer carried between two samples.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Moved {
    /// The bytes they sent (acknowledged) and received.
    pub bytes: [u64; 2],
    /// Those they sent once more.
    pub again: u64,
    /// The fewest subflows of a connection that sent much of it
    /// ([`MUCH`]): it can use no more lanes than that (0: none sent).
    pub spread: u8,
}

/// What the subflows of each peer carried on the line between two samples.
#[derive(Debug, Default)]
pub struct Carried {
    /// By subflow (peer, ports): the bytes it sent that were acknowledged,
    /// those it received, and those it sent again, at the last sample.
    last: HashMap<(Ipv4Addr, (u16, u16)), [u64; 3]>,
}

impl Carried {
    /// Takes a sample: per peer what its subflows sent (acknowledged) and
    /// received since the last one. (One first seen counts from now on: what
    /// it carried before may be of any time.)
    pub fn since(&mut self, sample: &[Subflow]) -> BTreeMap<Ipv4Addr, Moved> {
        let mut out: BTreeMap<Ipv4Addr, Moved> = BTreeMap::new();
        let mut now = HashMap::with_capacity(sample.len());
        // (Per connection: what it sent, its subflows.)
        let mut conns: BTreeMap<(Ipv4Addr, u32), (u64, u8)> = BTreeMap::new();
        for s in sample {
            let key = (s.peer, s.ports);
            let moved = out.entry(s.peer).or_default();
            let conn = conns.entry((s.peer, s.token)).or_default();
            conn.1 = conn.1.saturating_add(1);
            if let Some([acked, received, again]) = self.last.get(&key) {
                let sent = s.acked.saturating_sub(*acked);
                moved.bytes[0] += sent;
                moved.bytes[1] += s.received.saturating_sub(*received);
                moved.again += s.again.saturating_sub(*again);
                conn.0 += sent;
            }
            now.insert(key, [s.acked, s.received, s.again]);
        }
        self.last = now;
        for (peer, moved) in &mut out {
            let of = |((to, token), conn): (&(Ipv4Addr, u32), &(u64, u8))| {
                (to == peer && *token != 0 && conn.0 > 0).then_some(*conn)
            };
            let most = conns.iter().filter_map(of).map(|c| c.0).max().unwrap_or(0);
            moved.spread = conns
                .iter()
                .filter_map(of)
                .filter(|c| c.0.saturating_mul(MUCH) >= most)
                .map(|c| c.1)
                .min()
                .unwrap_or(0);
        }
        out
    }
}

/// The subflows of each peer and lane at the last sample.
#[derive(Debug, Default)]
pub struct Tally {
    /// By peer and lane: the subflows, the bytes they sent (acknowledged)
    /// and received.
    lanes: BTreeMap<(Ipv4Addr, u8), (u64, u64, u64)>,
}

impl Tally {
    /// Takes a sample.
    pub fn update(&mut self, sample: &[Subflow]) {
        self.lanes.clear();
        for s in sample {
            let v = self.lanes.entry((s.peer, s.lane)).or_default();
            v.0 += 1;
            v.1 += s.acked;
            v.2 += s.received;
        }
    }

    /// The lanes `0..lanes` of `peer` for the status.
    pub fn lanes(&self, peer: Ipv4Addr, lanes: u8) -> Vec<RelayLaneStatus> {
        (0..lanes.min(u8::try_from(relay::PORTS.len()).unwrap_or(4)))
            .map(|lane| {
                let (subflows, tx_bytes, rx_bytes) =
                    self.lanes.get(&(peer, lane)).copied().unwrap_or_default();
                RelayLaneStatus {
                    lane,
                    subflows,
                    tx_bytes,
                    rx_bytes,
                    short: None,
                }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs the bytecode as the kernel does (`inet_diag_bc_run`): whether
    /// it takes a socket with these ports.
    fn takes(code: &[u8], sport: u16, dport: u16) -> bool {
        let mut at = 0usize;
        let len = code.len();
        while at < len {
            let (op, yes) = (code[at], usize::from(code[at + 1]));
            let no = usize::from(u16_at(code, at + 2).unwrap());
            let port = || u16_at(code, at + 6).unwrap();
            let hit = match op {
                BC_JMP => false,
                BC_S_GE => sport >= port(),
                BC_S_LE => sport <= port(),
                BC_D_GE => dport >= port(),
                BC_D_LE => dport <= port(),
                _ => panic!("op {op}"),
            };
            at += if hit { yes } else { no };
        }
        at == len
    }

    #[test]
    fn the_filter_takes_a_port_of_the_leg_at_either_end() {
        let code = bytecode();
        assert_eq!(code.len(), 76);
        for p in PORTS {
            assert!(takes(&code, p, 40000) && takes(&code, 40000, p), "{p}");
        }
        for p in [51803, 51816, 51823, 51828] {
            assert!(!takes(&code, p, 40000) && !takes(&code, 40000, p), "{p}");
        }
        assert!(takes(&code, 51824, 40000));
        assert!(takes(&code, 51827, 40000));
        assert!(takes(&code, 40000, 51825));
        assert!(takes(&code, 60000, 51826));
        assert!(!takes(&code, 51828, 443));
        assert!(!takes(&code, 51823, 51828));
        assert!(!takes(&code, 40000, 443));
        let req = request(7);
        assert_eq!(req.len(), 16 + 56 + 80);
        assert_eq!(u32_at(&req, 0), Some(152));
        assert_eq!(u16_at(&req, 4), Some(SOCK_DIAG_BY_FAMILY));
        assert_eq!(u32_at(&req, 8), Some(7));
    }

    /// The subflows of `own` in a part of the answer, into `out`.
    fn parse(buf: &[u8], own: Ipv4Addr, out: &mut Vec<Subflow>) -> Part {
        walk(buf, |msg| out.extend(subflow(msg, own)))
    }

    /// An answer of one `inet_diag_msg` with its `tcp_info`.
    fn answer(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16) -> Vec<u8> {
        answer_in(ESTABLISHED, src, dst, sport, dport)
    }

    /// An answer of one `inet_diag_msg` in `state` with its `tcp_info`.
    fn answer_in(state: u32, src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16) -> Vec<u8> {
        let mut m = vec![0u8; DIAG_MSG];
        m[0] = 2;
        m[1] = u8::try_from(state).unwrap();
        // (The interface and the cookie.)
        m[40..44].copy_from_slice(&3u32.to_ne_bytes());
        m[44..52].copy_from_slice(&0x0123_4567_89ab_cdefu64.to_ne_bytes());
        m[4..6].copy_from_slice(&sport.to_be_bytes());
        m[6..8].copy_from_slice(&dport.to_be_bytes());
        m[8..12].copy_from_slice(&src);
        m[24..28].copy_from_slice(&dst);
        let mut info = vec![0u8; 232];
        info[BACKOFF_AT] = 3;
        info[ACKED_AT..ACKED_AT + 8].copy_from_slice(&1000u64.to_ne_bytes());
        info[RECEIVED_AT..RECEIVED_AT + 8].copy_from_slice(&50u64.to_ne_bytes());
        info[RTT_AT..RTT_AT + 4].copy_from_slice(&31_000u32.to_ne_bytes());
        info[MIN_RTT_AT..MIN_RTT_AT + 4]
            .copy_from_slice(&u32::from(sport % 7 + 28_000).to_ne_bytes());
        info[SENT_AT..SENT_AT + 4].copy_from_slice(&u32::from(dport / 100).to_ne_bytes());
        info[PMTU_AT..PMTU_AT + 4].copy_from_slice(&1468u32.to_ne_bytes());
        info[UNACKED_AT..UNACKED_AT + 4].copy_from_slice(&5u32.to_ne_bytes());
        info[RETRANS_AT..RETRANS_AT + 4].copy_from_slice(&6u32.to_ne_bytes());
        info[BYTES_SENT_AT..BYTES_SENT_AT + 8].copy_from_slice(&9000u64.to_ne_bytes());
        info[BYTES_AGAIN_AT..BYTES_AGAIN_AT + 8].copy_from_slice(&6000u64.to_ne_bytes());
        m.extend_from_slice(&u16::try_from(4 + info.len()).unwrap().to_ne_bytes());
        m.extend_from_slice(&INFO.to_ne_bytes());
        m.extend_from_slice(&info);
        // As the kernel nests them: the name (5 bytes and 3 to fill up), then
        // MPTCP's with the tokens of the other box and of this one.
        let attr = |kind: u16, value: &[u8]| {
            let mut a = u16::try_from(4 + value.len())
                .unwrap()
                .to_ne_bytes()
                .to_vec();
            a.extend_from_slice(&kind.to_ne_bytes());
            a.extend_from_slice(value);
            a.resize(a.len().next_multiple_of(4), 0);
            a
        };
        let tokens = [attr(1, &7u32.to_ne_bytes()), attr(2, &9u32.to_ne_bytes())].concat();
        // (With the flag for nested ones, as newer kernels may set it.)
        let ulp = [attr(1, b"mptcp\0"), attr(ULP_MPTCP | 0x8000, &tokens)].concat();
        m.extend_from_slice(&attr(ULP_INFO, &ulp));
        let mut b = Vec::new();
        b.extend_from_slice(&u32::try_from(16 + m.len()).unwrap().to_ne_bytes());
        b.extend_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
        b.extend_from_slice(&[0u8; 10]);
        b.extend_from_slice(&m);
        b
    }

    #[test]
    fn an_answer_gives_the_subflows_of_the_inner_address_by_lane() {
        let own = Ipv4Addr::new(240, 0, 0, 1);
        let peer = Ipv4Addr::new(240, 0, 0, 2);
        let mut b = answer([240, 0, 0, 1], [240, 0, 0, 2], 40000, 51826);
        b.extend(answer([240, 0, 0, 1], [240, 0, 0, 2], 51824, 40001));
        // (Another address of the box: not the relay's.)
        b.extend(answer([10, 0, 0, 1], [240, 0, 0, 2], 40000, 51826));
        let mut done = vec![0u8; 20];
        done[0..4].copy_from_slice(&20u32.to_ne_bytes());
        done[4..6].copy_from_slice(&NLMSG_DONE.to_ne_bytes());
        let mut out = Vec::new();
        assert_eq!(parse(&b, own, &mut out), Part::More);
        assert_eq!(parse(&done, own, &mut out), Part::Done);
        assert_eq!(
            out,
            vec![
                Subflow {
                    peer,
                    lane: 2,
                    ports: (40000, 51826),
                    acked: 1000,
                    received: 50,
                    min_rtt_us: 28_000 + 40000 % 7,
                    rtt_us: 31_000,
                    sent_ms: 518,
                    pmtu: 1468,
                    doublings: 3,
                    unacked: 5,
                    flight: 2001,
                    retrans: 6,
                    again: 6000,
                    token: 9,
                },
                Subflow {
                    peer,
                    lane: 0,
                    ports: (51824, 40001),
                    acked: 1000,
                    received: 50,
                    min_rtt_us: 28_000 + 51824 % 7,
                    rtt_us: 31_000,
                    sent_ms: 400,
                    pmtu: 1468,
                    doublings: 3,
                    unacked: 5,
                    flight: 2001,
                    retrans: 6,
                    again: 6000,
                    token: 9,
                },
            ]
        );
        assert_eq!(
            floors(&out),
            [
                ((peer, 0), 28_000 + 51824 % 7),
                ((peer, 2), 28_000 + 40000 % 7)
            ]
            .into()
        );
        // (Lane 2's sent 518 ms ago: it does not send.)
        assert_eq!(sending(&out), [(peer, vec![(0, 31_000)])].into());
        // A join of this box at the peer's port and the first subflow of a
        // leg are none at this box's ports of the lanes; one the peer joined.
        assert!(!joined(&out));
        let at_lane_1 = answer([240, 0, 0, 1], [240, 0, 0, 2], 51825, 40002);
        assert_eq!(parse(&at_lane_1, own, &mut out), Part::More);
        assert!(joined(&out));
        let mut error = vec![0u8; 36];
        error[0..4].copy_from_slice(&36u32.to_ne_bytes());
        error[4..6].copy_from_slice(&NLMSG_ERROR.to_ne_bytes());
        error[16..20].copy_from_slice(&(-libc::EINVAL).to_ne_bytes());
        assert_eq!(parse(&error, own, &mut out), Part::Error(libc::EINVAL));
    }

    /// The dump of the running kernel (its audit takes the bytecode): a
    /// connection on the loopback to lane 2's port shows at both ends,
    /// with what it moved. (Skipped where the port is taken or the kernel
    /// has no `tcp_diag`.)
    #[test]
    fn the_kernel_lists_a_connection_to_a_port_of_the_leg() {
        use std::io::{Read as _, Write as _};
        let own = Ipv4Addr::LOCALHOST;
        let Ok(l) = std::net::TcpListener::bind((own, relay::PORTS[2])) else {
            eprintln!("port {} taken: skipped", relay::PORTS[2]);
            return;
        };
        let mut a = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (mut b, _) = l.accept().unwrap();
        a.write_all(&[7u8; 5000]).unwrap();
        let mut got = [0u8; 5000];
        b.read_exact(&mut got).unwrap();
        let sample = match dump(own) {
            Ok(s) => s,
            Err(e) if e.raw_os_error() == Some(libc::EINVAL) => {
                panic!("the kernel refused the request: {e}")
            }
            Err(e) => {
                eprintln!("no dump ({e}): skipped");
                return;
            }
        };
        let mine: Vec<&Subflow> = sample.iter().filter(|s| s.lane == 2).collect();
        assert_eq!(mine.len(), 2, "{sample:?}");
        assert!(mine.iter().all(|s| s.peer == own));
        let acked: u64 = mine.iter().map(|s| s.acked).sum();
        let received: u64 = mine.iter().map(|s| s.received).sum();
        assert!(acked >= 5000 && received >= 5000, "{mine:?}");
        // (Both ends have a round trip: of the handshake at least.)
        assert!(mine.iter().all(|s| s.min_rtt_us > 0), "{mine:?}");
    }

    #[test]
    fn the_time_wait_filter_takes_only_the_local_ports_of_the_endpoints() {
        let code = lane_ports();
        assert_eq!(code.len(), 36);
        for p in &PORTS[1..] {
            assert!(takes(&code, *p, 40000) && !takes(&code, 40000, *p), "{p}");
        }
        assert!(takes(&code, 51825, 40000));
        assert!(takes(&code, 51827, 40000));
        assert!(!takes(&code, 51824, 40000));
        assert!(!takes(&code, 51828, 40000));
        assert!(!takes(&code, 40000, 51825));
        let req = time_wait_request(1);
        assert_eq!(req.len(), 16 + 56 + 40);
        assert_eq!(u16_at(&req, 4), Some(SOCK_DIAG_BY_FAMILY));
        assert_eq!(u16_at(&req, 6), Some(DUMP));
        // (No extensions; the states: TIME_WAIT only.)
        assert_eq!(req[18], 0);
        assert_eq!(u32_at(&req, 20), Some(1 << 6));
        assert_eq!(u16_at(&req, 72), Some(40));
        assert_eq!(u16_at(&req, 74), Some(REQ_BYTECODE));
        assert_eq!(&req[76..], &code[..]);
    }

    /// The ids of the sockets `clear_time_wait` destroys in an answer.
    fn to_clear(buf: &[u8], own: Ipv4Addr) -> Vec<[u8; 48]> {
        let mut out = Vec::new();
        assert_eq!(walk(buf, |m| out.extend(time_waiting(m, own))), Part::More);
        out
    }

    #[test]
    fn only_a_socket_in_time_wait_at_the_inner_address_and_a_lane_port_is_cleared() {
        let own = Ipv4Addr::new(240, 0, 0, 1);
        let (o, p) = ([240, 0, 0, 1], [240, 0, 0, 2]);
        assert_eq!(
            to_clear(&answer_in(TIME_WAIT, o, p, 51825, 40000), own).len(),
            1
        );
        assert_eq!(
            to_clear(&answer_in(TIME_WAIT, o, p, 51827, 40000), own).len(),
            1
        );
        // (Established; another address of the box; lane 0's port; the
        // lane port at the other end; no lane port.)
        assert!(to_clear(&answer_in(ESTABLISHED, o, p, 51825, 40000), own).is_empty());
        assert!(to_clear(&answer_in(TIME_WAIT, [10, 0, 0, 1], p, 51825, 40000), own).is_empty());
        assert!(to_clear(&answer_in(TIME_WAIT, o, p, 51824, 40000), own).is_empty());
        assert!(to_clear(&answer_in(TIME_WAIT, o, p, 40000, 51826), own).is_empty());
        assert!(to_clear(&answer_in(TIME_WAIT, o, p, 51828, 40000), own).is_empty());
    }

    #[test]
    fn the_destroy_request_names_the_dumped_socket_with_its_cookie() {
        let own = Ipv4Addr::new(240, 0, 0, 1);
        let b = answer_in(TIME_WAIT, [240, 0, 0, 1], [240, 0, 0, 2], 51826, 40001);
        let [id] = to_clear(&b, own)[..] else {
            panic!("one socket");
        };
        let req = destroy_request(9, &id);
        assert_eq!(req.len(), 16 + 56);
        assert_eq!(u32_at(&req, 0), Some(72));
        assert_eq!(u16_at(&req, 4), Some(21));
        // NLM_F_REQUEST | NLM_F_ACK.
        assert_eq!(u16_at(&req, 6), Some(0x0005));
        assert_eq!(u32_at(&req, 8), Some(9));
        assert_eq!(&req[16..20], &[2, 6, 0, 0]);
        assert_eq!(u32_at(&req, 20), Some(1 << 6));
        // The socket id as the dump gave it: ports (network order),
        // addresses, interface, cookie.
        let msg = &b[16..];
        assert_eq!(&req[24..72], &msg[4..52]);
        assert_eq!(&req[24..28], &[0xca, 0x72, 0x9c, 0x41]);
        assert_eq!(&req[28..32], &[240, 0, 0, 1]);
        assert_eq!(&req[44..48], &[240, 0, 0, 2]);
        assert_eq!(u32_at(&req, 60), Some(3));
        assert_eq!(u64_at(&req, 64), Some(0x0123_4567_89ab_cdef));
    }

    /// A socket of the running kernel in TIME_WAIT at lane 3's port on the
    /// loopback (the end that closed first, and then got the other's
    /// close): the dump finds it, and where the kernel lets this process
    /// destroy it (`CAP_NET_ADMIN`), a socket without `SO_REUSEADDR` that
    /// could not bind there before binds there after. (Skipped where the
    /// port is taken.)
    #[test]
    fn a_socket_in_time_wait_at_a_lane_port_is_found_and_cleared() {
        use std::io::Read as _;
        let own = Ipv4Addr::LOCALHOST;
        let at = std::net::SocketAddr::from((own, relay::PORTS[3]));
        let Ok(l) = std::net::TcpListener::bind(at) else {
            eprintln!("port {} taken: skipped", relay::PORTS[3]);
            return;
        };
        let mut a = std::net::TcpStream::connect(at).unwrap();
        let (mut b, _) = l.accept().unwrap();
        drop(l);
        b.shutdown(std::net::Shutdown::Write).unwrap();
        assert_eq!(a.read(&mut [0u8; 1]).unwrap(), 0);
        drop(a);
        assert_eq!(b.read(&mut [0u8; 1]).unwrap(), 0);
        drop(b);
        let bind = || {
            let s = tokio::net::TcpSocket::new_v4().unwrap();
            s.bind(at).map(|()| s)
        };
        let mut diag = match Diag::open() {
            Ok(d) => d,
            Err(e) => {
                eprintln!("no sock_diag ({e}): skipped");
                return;
            }
        };
        // (Those of the other tests at lane 2's port may show too.)
        let mut at_lane_3 = || {
            time_wait_dump(&mut diag, own)
                .unwrap()
                .iter()
                .filter(|id| id[0..2] == relay::PORTS[3].to_be_bytes())
                .count()
        };
        assert!(at_lane_3() >= 1);
        assert_eq!(
            bind().err().and_then(|e| e.raw_os_error()),
            Some(libc::EADDRINUSE)
        );
        match clear_time_wait(own) {
            Ok(n) => assert!(n >= 1),
            Err(e) if matches!(e.raw_os_error(), Some(libc::EPERM | libc::EOPNOTSUPP)) => {
                eprintln!("cannot destroy ({e}): the rest skipped");
                return;
            }
            Err(e) => panic!("{e}"),
        }
        assert_eq!(at_lane_3(), 0);
        bind().unwrap();
    }

    #[test]
    fn the_tally_counts_the_subflows_of_each_lane() {
        let peer = Ipv4Addr::new(240, 0, 0, 2);
        let s = |lane: u8, acked, received| Subflow {
            peer,
            lane,
            ports: (40000 + u16::from(lane), PORTS[0]),
            acked,
            received,
            min_rtt_us: 0,
            rtt_us: 0,
            sent_ms: 0,
            pmtu: 0,
            doublings: 0,
            unacked: 0,
            flight: 0,
            retrans: 0,
            again: 0,
            token: 0,
        };
        let mut t = Tally::default();
        t.update(&[s(0, 100, 10), s(1, 200, 20)]);
        t.update(&[s(0, 150, 10), s(1, 260, 25), s(1, 5, 0)]);
        assert_eq!(
            t.lanes(peer, 3)
                .iter()
                .map(|l| (l.lane, l.subflows, l.tx_bytes, l.rx_bytes))
                .collect::<Vec<_>>(),
            vec![(0, 1, 150, 10), (1, 2, 265, 25), (2, 0, 0, 0)]
        );
        t.update(&[]);
        assert_eq!(t.lanes(peer, 1)[0].subflows, 0);
    }

    #[test]
    fn what_the_subflows_carried_counts_each_from_its_second_sample() {
        let peer = Ipv4Addr::new(240, 0, 0, 2);
        let s = |port, acked, received| Subflow {
            peer,
            lane: 0,
            ports: (port, PORTS[0]),
            acked,
            received,
            min_rtt_us: 0,
            rtt_us: 0,
            sent_ms: 0,
            pmtu: 0,
            doublings: 0,
            unacked: 0,
            flight: 0,
            retrans: 0,
            again: 0,
            token: 0,
        };
        let moved = |bytes, again| {
            let spread = 0;
            BTreeMap::from([(
                peer,
                Moved {
                    bytes,
                    again,
                    spread,
                },
            )])
        };
        let mut c = Carried::default();
        // (A start: what they carried before counts for nothing.)
        assert_eq!(c.since(&[s(1, 9 << 30, 5 << 30)]), moved([0, 0], 0));
        // One went on, one is new, none went away.
        let mut one = s(1, (9 << 30) + 700, (5 << 30) + 30);
        one.again = 90;
        let mut two = s(2, 4000, 10);
        two.again = 50;
        assert_eq!(c.since(&[one, two]), moved([700, 30], 90));
        // The first is gone (its bytes do not count against the others).
        two.acked = 5000;
        assert_eq!(c.since(&[two]), moved([1000, 0], 0));
        assert_eq!(c.since(&[]), BTreeMap::new());
    }

    #[test]
    fn the_spread_is_the_fewest_subflows_of_a_connection_that_sent_much() {
        let (a, b) = (Ipv4Addr::new(240, 0, 0, 2), Ipv4Addr::new(240, 0, 0, 3));
        // The connection `token` to `peer` with `n` subflows that sent `sent`
        // each since the start.
        let conn = |peer: Ipv4Addr, token: u32, n: u16, sent: u64| {
            (0..n).map(move |i| Subflow {
                peer,
                lane: u8::try_from(i).unwrap(),
                ports: (40000 + i + 100 * u16::try_from(token).unwrap(), PORTS[0]),
                acked: sent,
                received: 0,
                min_rtt_us: 0,
                rtt_us: 0,
                sent_ms: 0,
                pmtu: 0,
                doublings: 0,
                unacked: 0,
                flight: 0,
                retrans: 0,
                again: 0,
                token,
            })
        };
        let at = |sent: [u64; 4]| -> Vec<Subflow> {
            conn(a, 1, 8, sent[0])
                .chain(conn(a, 2, 4, sent[1]))
                .chain(conn(b, 3, 16, sent[2]))
                .chain(conn(b, 4, 2, sent[3]))
                .collect()
        };
        let mut c = Carried::default();
        let spread = |m: BTreeMap<Ipv4Addr, Moved>| (m[&a].spread, m[&b].spread);
        assert_eq!(spread(c.since(&at([0; 4]))), (0, 0), "nothing sent yet");
        // One with 4 subflows sent next to nothing; of two that sent much the
        // one with fewer counts.
        assert_eq!(spread(c.since(&at([1000, 10, 1000, 4000]))), (8, 2));
        // (Now the one with 4 sent more than a quarter of the other.)
        assert_eq!(spread(c.since(&at([2000, 1010, 2000, 4000]))), (4, 16));
        assert_eq!(spread(c.since(&at([2000, 1010, 2000, 4000]))), (0, 0));
    }
}
