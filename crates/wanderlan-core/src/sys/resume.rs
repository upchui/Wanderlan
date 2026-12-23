//! Makes a TCP connection of this box that waits out its back-off send at
//! once: for the lane relay's legs after a short outage of the path.
//!
//! A connection whose segments go unanswered sends its first one again after
//! its retransmission timeout (RTO, some 200 to 300 ms here), then after
//! twice that, four times, and so on. After an outage of 3 s the next try may
//! be 4 s away, though the path is back. All four subflows of a leg go
//! through that together, and MPTCP moves nothing to another subflow while
//! each still has data on its way (`mptcp_subflow_get_retrans`).
//!
//! The kernel has a way out, RFC 6069 (`tcp_ld_RTO_revert`, in every kernel
//! since 2.6.32): an ICMP "net unreachable" or "host unreachable" for the
//! first segment that is not acknowledged says that it was lost to a path
//! that was not there, not to congestion. Each one takes back one doubling
//! of the RTO, and where the shorter one ran out already, the segment goes
//! out at once. No router says that of an outage beyond it, but the daemon's
//! own probes do. So the daemon gives the kernel these messages itself, one
//! for each doubling ([`Resume::resume`]), from this box to this box, once
//! the peer answers again.
//!
//! What that sends is what the kernel's own timer would send: one segment
//! per subflow, with a congestion window of one. It never sends sooner than
//! one RTO after the last try, and the back-off starts again from there
//! where that segment is lost too.
//!
//! The kernel takes such a message only with the sequence number of the first
//! unacknowledged byte (`snd_una`), which no interface tells a program. A
//! BPF program ([`program`]) does: it looks the connection up by its
//! addresses and ports and reads it. It hangs on no device; the daemon runs
//! it when it needs to know (`BPF_PROG_TEST_RUN`), in its own namespace. It
//! needs no capability beyond those the daemon has for its other programs
//! (`CAP_BPF`, `CAP_NET_ADMIN`) and `CAP_NET_RAW` for the raw socket.
//! A connection that went on meanwhile has another `snd_una`: the kernel
//! ignores the message.
//!
//! A firewall of the box may drop the messages on their way: going out, the
//! send fails; coming in, the kernel does not count them ([`taken`]).

use std::io;
use std::net::SocketAddrV4;
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};

use super::bpf::{
    Asm, ETH, Insn, JEQ, JNE, LoadError, R0, R1, R2, R3, R4, R5, R6, R7, R8, R9, R10,
    SKB_STORE_BYTES, Size, TCP_SOCK, load_bytes, load_program, run_once,
};
use super::lanes::SK_RELEASE;
use super::relay_hook::SK_LOOKUP_TCP;

/// The question to the program, behind an Ethernet header: `struct
/// bpf_sock_tuple` of IPv4 as a packet from the peer has it (the peer's
/// address, the own, the peer's port, the own; network order). Its answer is
/// in the 4 bytes after that (host order).
const TUPLE: i32 = 12;
const ANSWER: i32 = 4;
/// `BPF_F_CURRENT_NETNS`.
const CURRENT_NETNS: i32 = -1;
/// `state` in `struct bpf_sock`, `snd_una` in `struct bpf_tcp_sock`.
const SOCK_STATE: i16 = 72;
const TCP_SND_UNA: i16 = 24;
/// `TCP_ESTABLISHED`.
const ESTABLISHED: i32 = 1;

/// The most doublings taken back at once: the kernel's RTO is at its longest
/// (two minutes) after ten of 200 ms.
const DOUBLINGS_MAX: u8 = 10;

/// ICMP "destination unreachable", "host unreachable".
const UNREACHABLE: u8 = 3;
const HOST: u8 = 1;

/// The program that answers with `snd_una` of the connection asked for: it
/// returns 1 and has it in the frame, or 0 where there is no such connection
/// (gone, or not established).
pub(super) fn program() -> Result<Vec<Insn>, String> {
    let mut a = Asm::default();
    let (none, release, found) = (a.label(), a.label(), a.label());
    let (tuple, answer) = (-16i16, -24i16);
    a.mov(R6, R1);
    // (Without CAP_PERFMON the verifier also follows branches the CPU may
    // only guess, so the answer is read where it was never written: 6.12
    // refuses that.)
    a.sti(Size::W, R10, answer, 0);
    load_bytes(&mut a, ETH, TUPLE, tuple, none);
    a.mov(R1, R6);
    a.mov(R2, R10);
    a.alui(super::bpf::ADD, R2, i32::from(tuple));
    a.movi(R3, TUPLE);
    a.movi(R4, CURRENT_NETNS);
    a.movi(R5, 0);
    a.call(SK_LOOKUP_TCP);
    a.jmpi(JEQ, R0, 0, none);
    a.mov(R7, R0);
    // (1: found.)
    a.movi(R9, 0);
    // (The lookup takes a listener where there is no connection.)
    a.ldx(Size::W, R1, R7, SOCK_STATE);
    a.jmpi(JNE, R1, ESTABLISHED, release);
    a.mov(R1, R7);
    a.call(TCP_SOCK);
    a.jmpi(JEQ, R0, 0, release);
    a.ldx(Size::W, R8, R0, TCP_SND_UNA);
    a.stx(Size::W, R10, answer, R8);
    a.movi(R9, 1);
    a.bind(release);
    a.mov(R1, R7);
    a.call(SK_RELEASE);
    a.jmpi(JNE, R9, 0, found);
    a.bind(none);
    a.movi(R0, 0);
    a.exit();
    a.bind(found);
    a.mov(R1, R6);
    a.movi(R2, ETH + TUPLE);
    a.mov(R3, R10);
    a.alui(super::bpf::ADD, R3, i32::from(answer));
    a.movi(R4, ANSWER);
    a.movi(R5, 0);
    a.call(SKB_STORE_BYTES);
    a.jmpi(JNE, R0, 0, none);
    a.movi(R0, 1);
    a.exit();
    a.finish()
}

/// The frame that asks [`program`] for the connection from `own` to `peer`.
fn question(own: SocketAddrV4, peer: SocketAddrV4) -> Vec<u8> {
    let mut f = vec![0u8; 14];
    f.extend_from_slice(&peer.ip().octets());
    f.extend_from_slice(&own.ip().octets());
    f.extend_from_slice(&peer.port().to_be_bytes());
    f.extend_from_slice(&own.port().to_be_bytes());
    f.extend_from_slice(&[0; 4]);
    f
}

/// The checksum of the Internet (RFC 1071) over `b` (an even length).
fn checksum(b: &[u8]) -> u16 {
    let mut sum: u32 = b
        .chunks(2)
        .map(|w| u32::from(u16::from_be_bytes([w[0], w.get(1).copied().unwrap_or(0)])))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !u16::try_from(sum).unwrap_or(0)
}

/// The ICMP message "host unreachable" for the segment of the connection
/// from `own` to `peer` that begins at `seq`: its IP header and the first 8
/// bytes of its TCP header, as a router quotes them.
fn unreachable(own: SocketAddrV4, peer: SocketAddrV4, seq: u32) -> [u8; 36] {
    let mut b = [0u8; 36];
    b[0] = UNREACHABLE;
    b[1] = HOST;
    let ip = &mut b[8..28];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&40u16.to_be_bytes());
    ip[8] = 64;
    ip[9] = 6;
    ip[12..16].copy_from_slice(&own.ip().octets());
    ip[16..20].copy_from_slice(&peer.ip().octets());
    let sum = checksum(ip);
    ip[10..12].copy_from_slice(&sum.to_be_bytes());
    b[28..30].copy_from_slice(&own.port().to_be_bytes());
    b[30..32].copy_from_slice(&peer.port().to_be_bytes());
    b[32..36].copy_from_slice(&seq.to_be_bytes());
    let sum = checksum(&b);
    b[2..4].copy_from_slice(&sum.to_be_bytes());
    b
}

/// The messages "destination unreachable" that the kernel took in this
/// network namespace so far, behind its firewall (`Icmp: InDestUnreachs` of
/// `/proc/net/snmp`); `None`: not to be read. Those of [`Resume::resume`]
/// count among them, so a number that stays after it says that a firewall
/// dropped them.
pub fn taken() -> Option<u64> {
    // (The namespace of this thread, not of the first one.)
    taken_in(&std::fs::read_to_string("/proc/thread-self/net/snmp").ok()?)
}

/// [`taken`] in the text of `/proc/net/snmp`: a line of names, then one of
/// values.
fn taken_in(snmp: &str) -> Option<u64> {
    let mut lines = snmp.lines().filter(|l| l.starts_with("Icmp: "));
    let (names, values) = (lines.next()?, lines.next()?);
    names
        .split_whitespace()
        .zip(values.split_whitespace())
        .find(|(name, _)| *name == "InDestUnreachs")?
        .1
        .parse()
        .ok()
}

/// What it takes to make connections send at once (see the module).
#[derive(Debug)]
pub struct Resume {
    prog: OwnedFd,
    icmp: OwnedFd,
}

impl Resume {
    /// The program loaded and the raw socket open, or why not (the relay
    /// then runs without).
    #[allow(unsafe_code)]
    pub fn new() -> Result<Self, String> {
        let prog = load_program(&program()?, "wl_snd_una").map_err(|e: LoadError| e.to_string())?;
        // SAFETY: plain arguments; the result is checked.
        let fd = unsafe {
            libc::socket(
                libc::AF_INET,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                libc::IPPROTO_ICMP,
            )
        };
        if fd < 0 {
            return Err(format!("a raw socket: {}", io::Error::last_os_error()));
        }
        // SAFETY: just opened, owned by nobody else.
        let icmp = unsafe { OwnedFd::from_raw_fd(fd) };
        // (It only sends: without the filter every ICMP message of the box
        // would wait in its buffer. `ICMP_FILTER`: a bit per type left out.)
        const ICMP_FILTER: libc::c_int = 1;
        let all = u32::MAX;
        // SAFETY: the mask lives for the call, with its size.
        unsafe {
            libc::setsockopt(
                icmp.as_raw_fd(),
                libc::SOL_RAW,
                ICMP_FILTER,
                (&raw const all).cast(),
                std::mem::size_of::<u32>() as libc::socklen_t,
            );
        }
        Ok(Self { prog, icmp })
    }

    /// The first unacknowledged sequence number of the connection from `own`
    /// to `peer`; `None`: there is none established.
    pub fn snd_una(&self, own: SocketAddrV4, peer: SocketAddrV4) -> Result<Option<u32>, String> {
        let (ret, out) = run_once(&self.prog, &question(own, peer))?;
        let at = usize::try_from(ETH + TUPLE).unwrap_or(26);
        Ok(out
            .get(at..at + 4)
            .filter(|_| ret == 1)
            .and_then(|b| b.try_into().ok())
            .map(u32::from_ne_bytes))
    }

    /// Takes back `doublings` of the RTO of the connection from `own` to
    /// `peer`: where the RTO left ran out since the last try, its first
    /// segment goes out again at once, else when it has. Whether there was
    /// such a connection. `PermissionDenied`: a firewall of the box drops
    /// the messages as they leave.
    #[allow(unsafe_code)]
    pub fn resume(&self, own: SocketAddrV4, peer: SocketAddrV4, doublings: u8) -> io::Result<bool> {
        let Some(seq) = self.snd_una(own, peer).map_err(io::Error::other)? else {
            return Ok(false);
        };
        let message = unreachable(own, peer, seq);
        let to = libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: 0,
            sin_addr: libc::in_addr {
                s_addr: u32::from(*own.ip()).to_be(),
            },
            sin_zero: [0; 8],
        };
        for _ in 0..doublings.min(DOUBLINGS_MAX) {
            // SAFETY: an open socket; the message and the address live for
            // the call, with their sizes.
            let sent = unsafe {
                libc::sendto(
                    self.icmp.as_raw_fd(),
                    message.as_ptr().cast(),
                    message.len(),
                    0,
                    (&raw const to).cast(),
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            };
            if sent < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    const OWN: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 51825);
    const PEER: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 2), 40000);

    #[test]
    fn the_message_quotes_the_segment_as_a_router_does() {
        let m = unreachable(OWN, PEER, 0x0102_0304);
        assert_eq!((m[0], m[1]), (3, 1));
        // (The sum over bytes with their checksum in place is zero.)
        assert_eq!(checksum(&m), 0);
        assert_eq!(checksum(&m[8..28]), 0);
        assert_eq!(m[8], 0x45);
        assert_eq!(m[17], 6);
        assert_eq!(m[20..24], OWN.ip().octets());
        assert_eq!(m[24..28], PEER.ip().octets());
        assert_eq!(m[28..30], OWN.port().to_be_bytes());
        assert_eq!(m[30..32], PEER.port().to_be_bytes());
        assert_eq!(m[32..36], [1, 2, 3, 4]);
    }

    #[test]
    fn the_messages_taken_are_read_by_their_name() {
        let snmp = "Ip: Forwarding DefaultTTL\nIp: 1 64\n\
             Icmp: InMsgs InErrors InCsumErrors InDestUnreachs InTimeExcds\n\
             Icmp: 317 1 0 316 0\n\
             IcmpMsg: InType3\nIcmpMsg: 317\n";
        assert_eq!(taken_in(snmp), Some(316));
        assert_eq!(taken_in("Ip: Forwarding\nIp: 1\n"), None);
        assert_eq!(taken_in("Icmp: InMsgs\nIcmp: 3\n"), None);
        assert_eq!(taken_in("Icmp: InMsgs InDestUnreachs\n"), None);
    }

    #[test]
    fn the_question_is_a_packet_of_the_peers() {
        let q = question(OWN, PEER);
        assert_eq!(q.len(), 14 + 12 + 4);
        assert_eq!(q[14..18], PEER.ip().octets());
        assert_eq!(q[18..22], OWN.ip().octets());
        assert_eq!(q[22..24], PEER.port().to_be_bytes());
        assert_eq!(q[24..26], OWN.port().to_be_bytes());
    }

    #[allow(unsafe_code)]
    mod in_kernel {
        //! A TCP connection over `lo` in a namespace of the thread's own,
        //! with the capabilities of the service. The path goes away for it
        //! as the receiving socket gets a filter that drops every segment
        //! (the kernel answers none), and comes back with the filter gone.

        use std::io::{Read as _, Write as _};
        use std::net::{SocketAddr, TcpListener, TcpStream};
        use std::time::{Duration, Instant};

        use super::*;
        use crate::sys::bpf::restricted;

        fn check(rc: libc::c_int) {
            assert!(rc >= 0, "{}", io::Error::last_os_error());
        }

        fn lo_up() {
            const SIOCGIFFLAGS: libc::Ioctl = 0x8913;
            const SIOCSIFFLAGS: libc::Ioctl = 0x8914;
            let s = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
            // SAFETY: a zeroed ifreq with a name of 2 bytes and its NUL.
            unsafe {
                let mut ifr: libc::ifreq = std::mem::zeroed();
                for (d, s) in ifr.ifr_name.iter_mut().zip(b"lo") {
                    *d = *s as libc::c_char;
                }
                check(libc::ioctl(s.as_raw_fd(), SIOCGIFFLAGS, &raw mut ifr));
                ifr.ifr_ifru.ifru_flags |= libc::IFF_UP as libc::c_short;
                check(libc::ioctl(s.as_raw_fd(), SIOCSIFFLAGS, &raw const ifr));
            }
        }

        /// Drops every segment that comes to `s` from now on, or none.
        fn away(s: &TcpStream, away: bool) {
            let mut none = libc::sock_filter {
                code: 0x06, // BPF_RET | BPF_K: of no length
                jt: 0,
                jf: 0,
                k: 0,
            };
            let prog = libc::sock_fprog {
                len: 1,
                filter: &raw mut none,
            };
            let name = if away {
                libc::SO_ATTACH_FILTER
            } else {
                libc::SO_DETACH_FILTER
            };
            // SAFETY: the program and its instruction live for the call.
            check(unsafe {
                libc::setsockopt(
                    s.as_raw_fd(),
                    libc::SOL_SOCKET,
                    name,
                    (&raw const prog).cast(),
                    std::mem::size_of::<libc::sock_fprog>() as libc::socklen_t,
                )
            });
        }

        /// The doublings of the RTO of `s` now, and the RTO (`tcp_info`).
        fn backoff(s: &TcpStream) -> (u8, Duration) {
            let mut b = [0u8; 104];
            let mut len = 104 as libc::socklen_t;
            // SAFETY: the buffer is valid for its size.
            check(unsafe {
                libc::getsockopt(
                    s.as_raw_fd(),
                    libc::IPPROTO_TCP,
                    libc::TCP_INFO,
                    b.as_mut_ptr().cast(),
                    &raw mut len,
                )
            });
            let rto = u32::from_ne_bytes(b[8..12].try_into().unwrap());
            (b[4], Duration::from_micros(rto.into()))
        }

        fn v4(a: SocketAddr) -> SocketAddrV4 {
            match a {
                SocketAddr::V4(a) => a,
                SocketAddr::V6(_) => unreachable!(),
            }
        }

        /// A connection whose peer goes away until its RTO doubled three
        /// times, and is back right after that try: how long its byte takes
        /// from then on, with the doublings taken back or not.
        fn comes_back(resume: Option<&Resume>) -> Duration {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let mut client = TcpStream::connect(l.local_addr().unwrap()).unwrap();
            let (mut server, _) = l.accept().unwrap();
            let (own, peer) = (
                v4(client.local_addr().unwrap()),
                v4(client.peer_addr().unwrap()),
            );
            let mut b = [0u8];
            client.write_all(b"a").unwrap();
            server.read_exact(&mut b).unwrap();
            let before = resume.map(|r| r.snd_una(own, peer).unwrap().expect("connected"));
            away(&server, true);
            client.write_all(b"b").unwrap();
            let start = Instant::now();
            while backoff(&client).0 < 3 {
                assert!(start.elapsed() < Duration::from_secs(10), "no back-off");
                std::thread::sleep(Duration::from_millis(5));
            }
            // (The path is back one RTO without doublings after the try.)
            let (doublings, rto) = backoff(&client);
            std::thread::sleep(rto / 8 + Duration::from_millis(20));
            away(&server, false);
            let back = Instant::now();
            if let Some(r) = resume {
                assert_eq!(r.snd_una(own, peer).unwrap(), before, "not acknowledged");
                let counted = taken().expect("the kernel's counters");
                assert!(r.resume(own, peer, doublings).unwrap());
                // (The kernel counts each, here on the way back from the send
                // or a moment later.)
                while taken() != Some(counted + u64::from(doublings)) {
                    assert!(back.elapsed() < Duration::from_secs(1), "{:?}", taken());
                }
            }
            server.read_exact(&mut b).unwrap();
            assert_eq!(&b, b"b");
            let took = back.elapsed();
            if let Some(r) = resume {
                // (Its acknowledgement is there: the next byte.)
                let next = before.unwrap().wrapping_add(1);
                let start = Instant::now();
                while r.snd_una(own, peer).unwrap() != Some(next) {
                    assert!(start.elapsed() < Duration::from_secs(1));
                }
                // Nothing to take back: nothing happens; no such connection.
                assert!(r.resume(own, peer, 3).unwrap());
                assert!(!r.resume(own, SocketAddrV4::new(*peer.ip(), 1), 3).unwrap());
                assert_eq!(r.snd_una(peer, SocketAddrV4::new(*own.ip(), 0)), Ok(None));
            }
            took
        }

        #[test]
        #[ignore = "needs CAP_SYS_ADMIN, CAP_BPF, CAP_NET_ADMIN, CAP_NET_RAW"]
        fn a_connection_goes_on_at_once_once_its_peer_is_back() {
            std::thread::spawn(|| {
                // SAFETY: a plain system call; it changes this thread only.
                check(unsafe { libc::unshare(libc::CLONE_NEWNET) });
                lo_up();
                restricted(|| {
                    let resume = Resume::new().unwrap();
                    let (with, without) = (comes_back(Some(&resume)), comes_back(None));
                    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap();
                    println!(
                        "{}: back after 3 doublings: {with:.1?} with them taken back, {without:.1?} without",
                        release.trim()
                    );
                    assert!(with < Duration::from_millis(100), "{with:?}");
                    assert!(without > Duration::from_millis(800), "{without:?}");
                });
            })
            .join()
            .unwrap();
        }
    }
}
