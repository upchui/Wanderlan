//! The settings of MPTCP below `/proc/sys/net/mptcp` that the lane relay
//! changes while it runs ([`MptcpSysctl`]). The kernel has them per network
//! namespace, and gives a thread those of its own: the legs are in the
//! box's namespace, so the daemon reads and writes them from any of its
//! threads but the one of the relay's namespace. The daemon keeps the value
//! before in its record and puts it back after the relay.

use std::io;

/// Where the kernel has them.
pub const ROOT: &str = "/proc/sys/net/mptcp";

/// A setting of MPTCP that the lane relay changes while it runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MptcpSysctl {
    /// `add_addr_timeout`, the path manager's resend time of an
    /// announcement (ADD_ADDR) that was not echoed (120 s by default): 1 s
    /// while the relay runs. The in-kernel path manager holds one received
    /// announcement until its worker takes it; one that comes while
    /// another still waits is dropped (`MPTcpExtAddAddrDrop`) and not
    /// echoed, so the announcer sends it again only after this time. A
    /// leg's three announcements come within a few milliseconds of each
    /// other, and on a real 6.12 box the last one was dropped for most legs
    /// where the lane client is the MPTCP server: that lane's subflow came
    /// two minutes late. Resent after a second, its join comes within the
    /// leg's settle time.
    AddAddrTimeout,
    /// `blackhole_timeout` (Linux 6.12 on; 3600 s by default): 0 while the
    /// relay runs, which keeps the kernel's detection of MPTCP blackholes
    /// from turning MPTCP off for the whole namespace. Where the SYN of an
    /// MPTCP connection with `MP_CAPABLE` goes unanswered three times and
    /// the one without it that the kernel sends next is answered (3 s after
    /// the first: a SYN goes again every second at first,
    /// `net.ipv4.tcp_syn_linear_timeouts`, within a leg's 5 s to connect),
    /// the kernel takes the path for one that drops MPTCP and opens every
    /// MPTCP connection the namespace dials as plain TCP for this long
    /// (`MPTcpExtBlackhole`, then `MPTcpExtMPCapableSYNTXDisabled` for
    /// each; twice as long each time it happens again right after). A peer
    /// away for two or three seconds (its daemon restarts, its line drops
    /// out) when the box dials a leg is enough, and every leg it dialed for
    /// up to an hour after had lane 1 only (on a real 6.12 box: `degraded:
    /// lane 2 has no subflow, …`). The legs run inside WireGuard, where
    /// nothing on the path sees their options: there is no such blackhole
    /// for them, and a leg of plain TCP is of no use to the relay. Without
    /// the detection the connection whose `MP_CAPABLE` went unanswered
    /// still goes on as plain TCP by itself (the legs' pool replaces such a
    /// leg); the next one tries MPTCP again. Writing the setting, with any
    /// value, also ends a period the kernel is in. Both as the test
    /// `in_kernel` below shows on 6.12 and 6.18 (Debian, Raspberry Pi OS)
    /// and 7.3.
    BlackholeTimeout,
}

impl MptcpSysctl {
    /// All of them, in the order the relay sets them.
    pub const ALL: [Self; 2] = [Self::AddAddrTimeout, Self::BlackholeTimeout];

    /// Its name below [`ROOT`] (and after `net.mptcp.` for `sysctl`).
    pub const fn name(self) -> &'static str {
        match self {
            Self::AddAddrTimeout => "add_addr_timeout",
            Self::BlackholeTimeout => "blackhole_timeout",
        }
    }

    /// The value the relay gives it.
    pub const fn relay_value(self) -> u32 {
        match self {
            Self::AddAddrTimeout => 1,
            Self::BlackholeTimeout => 0,
        }
    }

    /// Its file.
    pub fn path(self) -> String {
        format!("{ROOT}/{}", self.name())
    }

    /// Its value in the namespace of this thread (`NotFound`: the kernel
    /// has no such setting).
    pub fn read(self) -> io::Result<u32> {
        let path = self.path();
        let text = std::fs::read_to_string(&path).map_err(|e| with_path(&path, e))?;
        text.trim().parse().map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{path}: {e} ({text:?})"),
            )
        })
    }

    /// Sets it in the namespace of this thread.
    pub fn write(self, value: u32) -> io::Result<()> {
        let path = self.path();
        std::fs::write(&path, value.to_string()).map_err(|e| with_path(&path, e))
    }
}

fn with_path(path: &str, e: io::Error) -> io::Error {
    io::Error::new(e.kind(), format!("{path}: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_relay_turns_the_blackhole_detection_off() {
        assert_eq!(
            MptcpSysctl::ALL.map(|s| (s.path(), s.relay_value())),
            [
                ("/proc/sys/net/mptcp/add_addr_timeout".to_string(), 1),
                ("/proc/sys/net/mptcp/blackhole_timeout".to_string(), 0),
            ]
        );
    }

    #[allow(unsafe_code)]
    mod in_kernel {
        //! In a network namespace of a thread's own (`CAP_SYS_ADMIN`; a
        //! `proc` of its own where `/proc/sys` is read-only), over `lo`: a
        //! leg dialed while its peer is away. The listener's accept queue
        //! is full (a backlog of 0 and a connection not yet accepted), so
        //! the kernel drops the SYNs of the dial without an answer, as for
        //! a peer whose daemon restarts; once the kernel sent the third
        //! SYN with `MP_CAPABLE` (its second retransmission,
        //! `TcpExtTCPSynRetrans`) the queue has room again, as when the
        //! peer is back, and the next SYN, the first without it, is
        //! answered.

        use std::io::{self, Read as _, Write as _};
        use std::net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream};
        use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
        use std::time::{Duration, Instant};

        use super::super::MptcpSysctl;
        use crate::sys::relay_net;

        /// `TCP_IS_MPTCP`: 1 on a connection that is MPTCP, 0 where it
        /// fell back to TCP.
        const TCP_IS_MPTCP: libc::c_int = 43;

        fn check(rc: libc::c_int) -> io::Result<libc::c_int> {
            if rc < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(rc)
            }
        }

        fn socket(protocol: libc::c_int) -> OwnedFd {
            // SAFETY: plain arguments; the result is checked.
            let fd = check(unsafe {
                libc::socket(
                    libc::AF_INET,
                    libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
                    protocol,
                )
            })
            .expect("a socket");
            // SAFETY: just opened, owned by nobody else.
            unsafe { OwnedFd::from_raw_fd(fd) }
        }

        fn sockaddr(addr: SocketAddrV4) -> libc::sockaddr_in {
            libc::sockaddr_in {
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: addr.port().to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from(*addr.ip()).to_be(),
                },
                sin_zero: [0; 8],
            }
        }

        /// An MPTCP listener at `addr` with this backlog.
        fn listener(addr: SocketAddrV4, backlog: libc::c_int) -> TcpListener {
            let fd = socket(libc::IPPROTO_MPTCP);
            let sa = sockaddr(addr);
            let on: libc::c_int = 1;
            // SAFETY: the option and the address are valid for their sizes.
            unsafe {
                check(libc::setsockopt(
                    fd.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_REUSEADDR,
                    std::ptr::from_ref(&on).cast(),
                    size_of::<libc::c_int>() as libc::socklen_t,
                ))
                .unwrap();
                check(libc::bind(
                    fd.as_raw_fd(),
                    std::ptr::from_ref(&sa).cast(),
                    size_of::<libc::sockaddr_in>() as libc::socklen_t,
                ))
                .expect("bind");
                check(libc::listen(fd.as_raw_fd(), backlog)).expect("listen");
            }
            TcpListener::from(fd)
        }

        /// An MPTCP connection to `addr`, its connect begun (non-blocking).
        fn dial(addr: SocketAddrV4) -> OwnedFd {
            let fd = socket(libc::IPPROTO_MPTCP);
            let sa = sockaddr(addr);
            // SAFETY: valid descriptor, flags and address.
            unsafe {
                let flags = check(libc::fcntl(fd.as_raw_fd(), libc::F_GETFL)).unwrap();
                check(libc::fcntl(
                    fd.as_raw_fd(),
                    libc::F_SETFL,
                    flags | libc::O_NONBLOCK,
                ))
                .unwrap();
                let rc = libc::connect(
                    fd.as_raw_fd(),
                    std::ptr::from_ref(&sa).cast(),
                    size_of::<libc::sockaddr_in>() as libc::socklen_t,
                );
                if rc < 0 {
                    let e = io::Error::last_os_error();
                    assert_eq!(e.raw_os_error(), Some(libc::EINPROGRESS), "connect: {e}");
                }
            }
            fd
        }

        /// Waits up to `limit` for the connect of `fd` to end: connected.
        fn connected(fd: &OwnedFd, limit: Duration) -> TcpStream {
            let mut p = libc::pollfd {
                fd: fd.as_raw_fd(),
                events: libc::POLLOUT,
                revents: 0,
            };
            let ms = libc::c_int::try_from(limit.as_millis()).unwrap();
            // SAFETY: one valid pollfd.
            let n = check(unsafe { libc::poll(&raw mut p, 1, ms) }).unwrap();
            assert_eq!(n, 1, "not connected within {limit:?}");
            let mut err: libc::c_int = 0;
            let mut len = size_of::<libc::c_int>() as libc::socklen_t;
            // SAFETY: the option's buffer is valid for its size.
            check(unsafe {
                libc::getsockopt(
                    fd.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_ERROR,
                    (&raw mut err).cast(),
                    &raw mut len,
                )
            })
            .unwrap();
            assert_eq!(err, 0, "connect: {}", io::Error::from_raw_os_error(err));
            let s = TcpStream::from(fd.try_clone().unwrap());
            s.set_nonblocking(false).unwrap();
            s
        }

        fn is_mptcp(s: &TcpStream) -> bool {
            let mut v: libc::c_int = -1;
            let mut len = size_of::<libc::c_int>() as libc::socklen_t;
            // SAFETY: the option's buffer is valid for its size.
            check(unsafe {
                libc::getsockopt(
                    s.as_raw_fd(),
                    libc::IPPROTO_TCP,
                    TCP_IS_MPTCP,
                    (&raw mut v).cast(),
                    &raw mut len,
                )
            })
            .unwrap();
            v == 1
        }

        /// A counter of MPTCP of this thread's namespace.
        fn counter(name: &str) -> u64 {
            counter_of("MPTcpExt:", name)
        }

        /// A counter of `table` (`TcpExt:`, `MPTcpExt:`) of this thread's
        /// namespace.
        fn counter_of(table: &str, name: &str) -> u64 {
            let text = std::fs::read_to_string("/proc/thread-self/net/netstat").unwrap();
            let rows: Vec<Vec<&str>> = text
                .lines()
                .filter(|l| l.starts_with(table))
                .map(|l| l.split_whitespace().collect())
                .collect();
            let [names, values] = rows.as_slice() else {
                panic!("no {table} in /proc/thread-self/net/netstat");
            };
            names
                .iter()
                .position(|n| *n == name)
                .and_then(|i| values.get(i))
                .and_then(|v| v.parse().ok())
                .unwrap_or_else(|| panic!("no counter {name}"))
        }

        /// `lo` up (`SIOCSIFFLAGS`; the request is of another type with
        /// musl).
        fn lo_up() {
            const SIOCGIFFLAGS: libc::Ioctl = 0x8913;
            const SIOCSIFFLAGS: libc::Ioctl = 0x8914;
            let fd = socket(0);
            // SAFETY: a zeroed ifreq with a name of 2 bytes and its NUL.
            unsafe {
                let mut ifr: libc::ifreq = std::mem::zeroed();
                for (d, s) in ifr.ifr_name.iter_mut().zip(b"lo") {
                    *d = *s as libc::c_char;
                }
                check(libc::ioctl(fd.as_raw_fd(), SIOCGIFFLAGS, &raw mut ifr)).unwrap();
                ifr.ifr_ifru.ifru_flags |= libc::IFF_UP as libc::c_short;
                check(libc::ioctl(fd.as_raw_fd(), SIOCSIFFLAGS, &raw const ifr)).unwrap();
            }
        }

        /// One byte each way: the connection works.
        fn ping(client: &mut TcpStream, server: &mut TcpStream) {
            client.write_all(b"x").unwrap();
            let mut b = [0u8];
            server.read_exact(&mut b).unwrap();
            server.write_all(b"y").unwrap();
            client.read_exact(&mut b).unwrap();
            assert_eq!(&b, b"y");
        }

        /// A leg dialed while the peer is away (see the module), to the
        /// listener `away` at `addr`: it connects once the peer is back,
        /// whether as MPTCP, and after how long.
        fn dial_while_away(away: &TcpListener, addr: SocketAddrV4) -> (bool, Duration) {
            // (Plain TCP: a connection with MP_CAPABLE that works resets
            // the kernel's count of blackholes on some kernels.)
            let filler = TcpStream::connect(addr).unwrap();
            let retransmitted = counter_of("TcpExt:", "TCPSynRetrans");
            let start = Instant::now();
            let fd = dial(addr);
            while counter_of("TcpExt:", "TCPSynRetrans") < retransmitted + 2 {
                assert!(
                    start.elapsed() < Duration::from_secs(20),
                    "no retransmissions"
                );
                std::thread::sleep(Duration::from_millis(5));
            }
            // (The SYN is on its way through lo: dropped before the room.)
            std::thread::sleep(Duration::from_millis(200));
            let (queued, _) = away.accept().unwrap();
            drop((queued, filler));
            let mut leg = connected(&fd, Duration::from_secs(20));
            let took = start.elapsed();
            let (mut peer, _) = away.accept().unwrap();
            ping(&mut leg, &mut peer);
            (is_mptcp(&leg), took)
        }

        /// A leg dialed to the peer that is there (`there` at `addr`):
        /// whether it is MPTCP.
        fn dial_now(there: &TcpListener, addr: SocketAddrV4) -> bool {
            let mut leg = connected(&dial(addr), Duration::from_secs(5));
            let (mut peer, _) = there.accept().unwrap();
            ping(&mut leg, &mut peer);
            is_mptcp(&leg)
        }

        /// The test proper, in the thread of the namespace.
        fn run() {
            // SAFETY: a plain system call; it changes this thread only.
            check(unsafe { libc::unshare(libc::CLONE_NEWNET) })
                .expect("a network namespace (CAP_SYS_ADMIN)");
            let blackhole = MptcpSysctl::BlackholeTimeout;
            match blackhole.read() {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    println!("this kernel has no blackhole detection of MPTCP: {e}");
                    return;
                }
                Err(e) => panic!("{e}"),
            }
            if let Err(e) = blackhole.write(3600) {
                assert_eq!(e.kind(), io::ErrorKind::ReadOnlyFilesystem, "{e}");
                relay_net::own_proc().expect("a proc of its own (CAP_SYS_ADMIN)");
                blackhole.write(3600).unwrap();
            }
            lo_up();
            let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap();
            let away_at = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 51824);
            let there_at = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 51828);
            let away = listener(away_at, 0);
            let there = listener(there_at, 16);
            assert!(dial_now(&there, there_at), "MPTCP on lo");

            // The kernel alone: the leg dialed while the peer was away
            // turns MPTCP off.
            let (mptcp, took) = dial_while_away(&away, away_at);
            let blackholes = counter("Blackhole");
            let disabled = counter("MPCapableSYNTXDisabled");
            println!(
                "{}: a leg dialed while the peer was away connected after {took:.1?} as {}; Blackhole {blackholes}",
                release.trim(),
                if mptcp { "MPTCP" } else { "TCP" }
            );
            assert!(!mptcp, "its fourth SYN carried no MP_CAPABLE");
            assert_eq!(blackholes, 1, "the kernel took it for a blackhole");
            assert!(!dial_now(&there, there_at), "MPTCP is off");
            assert_eq!(counter("MPCapableSYNTXDisabled"), disabled + 1);
            // Writing the setting with the value it has ends that.
            blackhole.write(blackhole.read().unwrap()).unwrap();
            assert!(dial_now(&there, there_at), "MPTCP is on again");

            // With the relay's settings the next leg is MPTCP again.
            for s in MptcpSysctl::ALL {
                s.write(s.relay_value()).unwrap();
            }
            let (mptcp, took) = dial_while_away(&away, away_at);
            println!(
                "with the relay's settings: connected after {took:.1?} as {}, then {}",
                if mptcp { "MPTCP" } else { "TCP" },
                if dial_now(&there, there_at) {
                    "MPTCP"
                } else {
                    "TCP"
                }
            );
            assert!(!mptcp, "that one leg falls back by itself");
            assert_eq!(counter("Blackhole"), 1, "no new blackhole");
            assert!(dial_now(&there, there_at), "the next leg is MPTCP");
        }

        #[test]
        #[ignore = "needs CAP_SYS_ADMIN and MPTCP; takes up to 30 s"]
        fn a_peer_away_for_seconds_does_not_turn_mptcp_off() {
            std::thread::spawn(run).join().unwrap();
        }
    }
}
