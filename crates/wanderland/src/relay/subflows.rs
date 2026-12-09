//! The subflows of the relay's legs as the kernel lists them (sock_diag,
//! `NETLINK_SOCK_DIAG`, like `ss -ti`): every established TCP socket of
//! the box's inner address with a port of the leg ([`relay::PORTS`]) at
//! either end is a subflow of a leg; its lane is that port's. The relay's
//! task takes a sample every tick ([`dump`]); [`Tally`] keeps how many
//! subflows each lane of each peer has now and what those sent and
//! received (a split of a fraction of a second may end between two
//! samples: the bytes of the splits are the splice workers' count). Read
//! only for the status: nothing here touches a socket.

use std::collections::BTreeMap;
use std::io;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};

use wanderlan_core::api::RelayLaneStatus;
use wanderlan_core::relay::{self, PORT_FIRST, PORT_LAST};

/// `NETLINK_SOCK_DIAG`, `SOCK_DIAG_BY_FAMILY`.
const NETLINK_SOCK_DIAG: libc::c_int = 4;
const SOCK_DIAG_BY_FAMILY: u16 = 20;
/// `NLMSG_ERROR`, `NLMSG_DONE`.
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
/// `NLM_F_REQUEST | NLM_F_DUMP`.
const DUMP: u16 = 0x0001 | 0x0300;
/// `INET_DIAG_REQ_BYTECODE` (request), `INET_DIAG_INFO` (answer).
const REQ_BYTECODE: u16 = 1;
const INFO: u16 = 2;
/// The bytecode's operations.
const BC_JMP: u8 = 1;
const BC_S_GE: u8 = 2;
const BC_S_LE: u8 = 3;
const BC_D_GE: u8 = 4;
const BC_D_LE: u8 = 5;
/// `TCP_ESTABLISHED`.
const ESTABLISHED: u32 = 1;
/// The size of `struct inet_diag_msg`.
const DIAG_MSG: usize = 72;
/// `tcpi_bytes_acked` and `tcpi_bytes_received` in `struct tcp_info`.
const ACKED_AT: usize = 120;
const RECEIVED_AT: usize = 128;

/// One subflow of a leg, as sampled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Subflow {
    /// The other box (its inner address).
    pub peer: Ipv4Addr,
    pub lane: u8,
    /// The bytes it sent that were acknowledged, and those it received.
    pub acked: u64,
    pub received: u64,
}

/// The bytecode that keeps the sockets with a port of the leg at either
/// end (`sport` in [`PORT_FIRST`]..=[`PORT_LAST`] or `dport` so), as `ss`
/// compiles such a filter: each comparison is an operation (code, jump
/// when true, jump when false) with the port in a second; jumping to the
/// end takes the socket, past it drops it.
fn bytecode() -> Vec<u8> {
    let op = |code: u8, yes: u8, no: u16| {
        let mut b = vec![code, yes];
        b.extend_from_slice(&no.to_ne_bytes());
        b
    };
    let port = |p: u16| op(0, 0, p);
    [
        op(BC_S_GE, 8, 20),
        port(PORT_FIRST),
        op(BC_S_LE, 8, 12),
        port(PORT_LAST),
        // (Both true: to the end, taken.)
        op(BC_JMP, 4, 20),
        op(BC_D_GE, 8, 20),
        port(PORT_FIRST),
        op(BC_D_LE, 8, 12),
        port(PORT_LAST),
    ]
    .concat()
}

/// The dump request (sequence number `seq`): the established TCP sockets
/// of IPv4 with a port of the leg, with their `tcp_info`.
pub fn request(seq: u32) -> Vec<u8> {
    let code = bytecode();
    let attr_len = 4 + code.len();
    let len = 16 + 56 + attr_len;
    let mut b = Vec::with_capacity(len);
    b.extend_from_slice(&u32::try_from(len).unwrap_or(0).to_ne_bytes());
    b.extend_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
    b.extend_from_slice(&DUMP.to_ne_bytes());
    b.extend_from_slice(&seq.to_ne_bytes());
    b.extend_from_slice(&0u32.to_ne_bytes());
    // struct inet_diag_req_v2: family, protocol, the extensions (bit
    // INET_DIAG_INFO - 1), pad, the states, the socket id (any).
    b.push(u8::try_from(libc::AF_INET).unwrap_or(2));
    b.push(u8::try_from(libc::IPPROTO_TCP).unwrap_or(6));
    b.push(1 << (INFO - 1));
    b.push(0);
    b.extend_from_slice(&(1u32 << ESTABLISHED).to_ne_bytes());
    b.extend_from_slice(&[0u8; 48]);
    b.extend_from_slice(&u16::try_from(attr_len).unwrap_or(0).to_ne_bytes());
    b.extend_from_slice(&REQ_BYTECODE.to_ne_bytes());
    b.extend_from_slice(&code);
    b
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

/// The subflows of `own` in a part of the answer (`buf`, as received),
/// into `out`.
pub fn parse(buf: &[u8], own: Ipv4Addr, out: &mut Vec<Subflow>) -> Part {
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
            SOCK_DIAG_BY_FAMILY => {
                if let Some(s) = subflow(msg, own) {
                    out.push(s);
                }
            }
            _ => {}
        }
        at += len.next_multiple_of(4);
    }
    Part::More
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
    let lane = relay::lane_of_port(sport).or_else(|| relay::lane_of_port(dport))?;
    let mut s = Subflow {
        peer: dst,
        lane,
        acked: 0,
        received: 0,
    };
    let mut at = DIAG_MSG;
    while at + 4 <= msg.len() {
        let len = usize::from(u16_at(msg, at)?);
        let kind = u16_at(msg, at + 2)?;
        if len < 4 || at + len > msg.len() {
            break;
        }
        if kind == INFO {
            let info = &msg[at + 4..at + len];
            s.acked = u64_at(info, ACKED_AT).unwrap_or(0);
            s.received = u64_at(info, RECEIVED_AT).unwrap_or(0);
        }
        at += len.next_multiple_of(4);
    }
    Some(s)
}

/// The subflows of the box's inner address `own` now (a dump of the
/// kernel's TCP sockets in this namespace, filtered by the kernel).
#[allow(unsafe_code)]
pub fn dump(own: Ipv4Addr) -> io::Result<Vec<Subflow>> {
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
    // (A dump answers at once; never wait long.)
    let wait = libc::timeval {
        tv_sec: 1,
        tv_usec: 0,
    };
    crate::sockopt::set(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVTIMEO, &wait)?;
    let req = request(1);
    // SAFETY: an all-zero `sockaddr_nl` is valid; the kernel is pid 0.
    let mut to: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    to.nl_family = u16::try_from(libc::AF_NETLINK).unwrap_or(16);
    // SAFETY: an open socket; the request and the address live for the
    // call, with their lengths.
    let sent = unsafe {
        libc::sendto(
            fd.as_raw_fd(),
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
    let mut out = Vec::new();
    let mut buf = vec![0u8; 64 << 10];
    loop {
        // SAFETY: an open socket; `buf` lives for the call, with its length.
        let n = unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
        let n = usize::try_from(n).map_err(|_| io::Error::last_os_error())?;
        if n == 0 {
            return Ok(out);
        }
        match parse(&buf[..n], own, &mut out) {
            Part::More => {}
            Part::Done => return Ok(out),
            Part::Error(e) => return Err(io::Error::from_raw_os_error(e)),
        }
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
        assert_eq!(code.len(), 36);
        assert!(takes(&code, 51824, 40000));
        assert!(takes(&code, 51827, 40000));
        assert!(takes(&code, 40000, 51825));
        assert!(takes(&code, 60000, 51826));
        assert!(!takes(&code, 51828, 443));
        assert!(!takes(&code, 51823, 51828));
        assert!(!takes(&code, 40000, 443));
        let req = request(7);
        assert_eq!(req.len(), 16 + 56 + 40);
        assert_eq!(u32_at(&req, 0), Some(112));
        assert_eq!(u16_at(&req, 4), Some(SOCK_DIAG_BY_FAMILY));
        assert_eq!(u32_at(&req, 8), Some(7));
    }

    /// An answer of one `inet_diag_msg` with its `tcp_info`.
    fn answer(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16) -> Vec<u8> {
        let mut m = vec![0u8; DIAG_MSG];
        m[0] = 2;
        m[1] = 1;
        m[4..6].copy_from_slice(&sport.to_be_bytes());
        m[6..8].copy_from_slice(&dport.to_be_bytes());
        m[8..12].copy_from_slice(&src);
        m[24..28].copy_from_slice(&dst);
        let mut info = vec![0u8; 232];
        info[ACKED_AT..ACKED_AT + 8].copy_from_slice(&1000u64.to_ne_bytes());
        info[RECEIVED_AT..RECEIVED_AT + 8].copy_from_slice(&50u64.to_ne_bytes());
        m.extend_from_slice(&u16::try_from(4 + info.len()).unwrap().to_ne_bytes());
        m.extend_from_slice(&INFO.to_ne_bytes());
        m.extend_from_slice(&info);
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
                    acked: 1000,
                    received: 50
                },
                Subflow {
                    peer,
                    lane: 0,
                    acked: 1000,
                    received: 50
                },
            ]
        );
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
    }

    #[test]
    fn the_tally_counts_the_subflows_of_each_lane() {
        let peer = Ipv4Addr::new(240, 0, 0, 2);
        let s = |lane, acked, received| Subflow {
            peer,
            lane,
            acked,
            received,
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
}
