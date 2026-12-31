//! The guard of the tunnels against local users: cgroup programs on the
//! connect, sendmsg and bind calls of the processes in the daemon's network
//! namespace. A peer takes what comes through its WireGuard tunnel from this
//! box's inner address, or at a plain tunnel's port from this box's
//! address, as this box's own traffic (VXLAN frames, relay legs). So only
//! root sends to the inner addresses (240.0.0.0/4, this box's own and the
//! limited broadcast 255.255.255.255 excepted) and to the address and port
//! of a plain tunnel's peer, and only root binds
//! a port of wanderlan; another user's bind gets `EADDRINUSE`, as for a port
//! in use. They see the destination a program names, never a tunnel packet:
//! what a program sends to another site from an interface of the box in a
//! VLAN, or through a breakout, passes whoever runs it. Nor do they see
//! forwarded traffic or where IP options take a packet: nftables keeps
//! those ([`super::nft_ip::Shield`]), without a look at the user of the
//! socket (a tunnel packet has that of the packet inside it). So where the
//! programs are missing, nothing keeps other users from the tunnels, and
//! the status says so. What else passes them does no harm: the ICMP echo of
//! a ping socket is no tunnel packet, and a subflow MPTCP opens on its own
//! (as root) joins only a connection the other end knows.
//!
//! While the box has tunnels the links are pinned next to those of the
//! tunnels' programs ([`Pins`]), and stay until the tunnels are gone: a stop
//! and `wanderland --cleanup` remove the pins after the tunnels, and a start
//! puts its own links in the place of those it finds.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd, FromRawFd as _, OwnedFd};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

use super::bpf::{
    ADD, ATTR_SIZE, Asm, Insn, JEQ, JNE, Kind, Label, MAP_LOOKUP_ELEM, Map, R0, R1, R2, R6, R7,
    R10, RSH, Size, load_kind, put32, sys_bpf,
};
use super::tcx;

/// What the guard keeps from local users.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Wanted {
    /// This box's inner addresses (of every network): local, open to all.
    pub own_inner: BTreeSet<Ipv4Addr>,
    /// The peers of plain tunnels: their address and tunnel port.
    pub plain: BTreeSet<SocketAddr>,
    /// The ports of wanderlan (of every network), bound by root only.
    pub binds: BTreeSet<u16>,
}

impl Wanted {
    /// The box has tunnels (or gets them now).
    pub fn has_tunnels(&self) -> bool {
        !self.own_inner.is_empty() || !self.plain.is_empty()
    }
}

/// The guard in place: its maps and its links.
#[derive(Debug)]
pub struct Guard {
    own: Map,
    plain: Map,
    binds: Map,
    /// In the order of [`HOOKS`].
    links: Vec<OwnedFd>,
}

/// The calls the programs hang on, as their pins are named.
const HOOKS: [&str; 6] = [
    "connect4", "sendmsg4", "connect6", "sendmsg6", "bind4", "bind6",
];

/// Where the links of the guard of a network namespace are pinned:
/// `guard-<cookie>-<call>` in the directory of the TCX pins
/// ([`tcx::dir`]), which daemons in several namespaces may share.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pins {
    dir: PathBuf,
    netns: u64,
}

impl Pins {
    /// Those of the network namespace with the cookie `netns`.
    pub fn of(netns: u64) -> Self {
        Self {
            dir: tcx::dir(),
            netns,
        }
    }

    fn prefix(&self) -> String {
        format!("guard-{:x}-", self.netns)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(format!("{}{name}", self.prefix()))
    }

    /// Every pin there is, whatever call it names (another version may have
    /// others).
    fn all(&self) -> Vec<PathBuf> {
        let prefix = self.prefix();
        std::fs::read_dir(&self.dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|entry| entry.file_name().to_string_lossy().starts_with(&prefix))
            .map(|entry| entry.path())
            .collect()
    }

    /// Removes them, and with them the guard of a daemon that is gone: how
    /// many.
    pub fn remove(&self) -> usize {
        let pins = self.all().into_iter();
        pins.filter(|pin| std::fs::remove_file(pin).is_ok()).count()
    }
}

const PROG_CGROUP_SOCK: u32 = 9;
const PROG_CGROUP_SOCK_ADDR: u32 = 18;
const INET4_CONNECT: Kind = (PROG_CGROUP_SOCK_ADDR, 10);
const INET6_CONNECT: Kind = (PROG_CGROUP_SOCK_ADDR, 11);
const UDP4_SENDMSG: Kind = (PROG_CGROUP_SOCK_ADDR, 14);
const UDP6_SENDMSG: Kind = (PROG_CGROUP_SOCK_ADDR, 15);
const INET4_POST_BIND: Kind = (PROG_CGROUP_SOCK, 12);
const INET6_POST_BIND: Kind = (PROG_CGROUP_SOCK, 13);
const BPF_LINK_CREATE: libc::c_long = 28;

const GET_CURRENT_UID_GID: i32 = 15;
const GET_NETNS_COOKIE: i32 = 122;
const SET_RETVAL: i32 = 187;

/// `struct bpf_sock_addr`: `user_ip4`, `user_ip6`, `user_port`.
const USER_IP4: i16 = 4;
const USER_IP6: i16 = 8;
const USER_PORT: i16 = 24;
/// `struct bpf_sock`: `src_port`, in host order.
const SRC_PORT: i16 = 44;

/// Entries of each map at most (every network's ports and peers).
const MAX: u32 = 4096;
/// Key of the plain map: an IPv6 address (IPv4 mapped), the port in network
/// order, two bytes of padding.
const PLAIN_KEY: usize = 20;

impl Guard {
    /// Puts the guard on the cgroup `cgroup` (the root of the cgroup v2
    /// hierarchy the daemon sees) for the network namespace with the
    /// cookie `netns`.
    pub fn attach(cgroup: &Path, netns: u64) -> Result<Self, String> {
        let own = Map::hash("wl_guard_own", 4, 1, MAX)?;
        let plain = Map::hash("wl_guard_plain", PLAIN_KEY as u32, 1, MAX)?;
        let binds = Map::hash("wl_guard_binds", 2, 1, MAX)?;
        let dir = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY)
            .open(cgroup)
            .map_err(|e| format!("open {}: {e}", cgroup.display()))?;
        let maps = (own.fd(), plain.fd());
        let programs = [
            (connect_program(netns, maps, false)?, INET4_CONNECT),
            (connect_program(netns, maps, false)?, UDP4_SENDMSG),
            (connect_program(netns, maps, true)?, INET6_CONNECT),
            (connect_program(netns, maps, true)?, UDP6_SENDMSG),
            (bind_program(netns, binds.fd())?, INET4_POST_BIND),
            (bind_program(netns, binds.fd())?, INET6_POST_BIND),
        ];
        let mut links = Vec::with_capacity(programs.len());
        for (insns, kind) in programs {
            let prog = load_kind(&insns, "wl_guard", kind).map_err(|e| e.to_string())?;
            links.push(
                link(dir.as_fd(), prog.as_fd(), kind.1)
                    .map_err(|e| format!("attach the guard to {}: {e}", cgroup.display()))?,
            );
        }
        Ok(Self {
            own,
            plain,
            binds,
            links,
        })
    }

    /// Pins its links at `pins`, each in the place of one that is there: at
    /// no moment is there none. All or, with an error, none.
    pub fn pin(&self, pins: &Pins) -> Result<(), String> {
        let parent = pins.dir.parent().unwrap_or(Path::new("/"));
        if !tcx::is_bpffs(parent) {
            return Err(format!("{} is no BPF file system", parent.display()));
        }
        tcx::make_dir(&pins.dir)?;
        let pinned = self.links.iter().zip(HOOKS).try_for_each(|(link, hook)| {
            let (new, path) = (pins.path(&format!("{hook}-new")), pins.path(hook));
            // (One a run left that ended right here.)
            let _ = std::fs::remove_file(&new);
            tcx::pin(link.as_fd(), &new)
                .and_then(|()| std::fs::rename(&new, &path))
                .map_err(|e| format!("pin {}: {e}", path.display()))
        });
        if pinned.is_err() {
            pins.remove();
        }
        pinned
    }

    /// Makes the maps hold exactly `wanted`.
    pub fn set(&self, wanted: &Wanted) -> Result<(), String> {
        sync(
            &self.own,
            wanted.own_inner.iter().map(|a| a.octets().to_vec()),
        )?;
        sync(&self.plain, wanted.plain.iter().map(plain_key))?;
        sync(
            &self.binds,
            wanted.binds.iter().map(|p| p.to_ne_bytes().to_vec()),
        )
    }
}

/// Makes `map` hold exactly the keys `keys`.
fn sync(map: &Map, keys: impl Iterator<Item = Vec<u8>>) -> Result<(), String> {
    let wanted: BTreeSet<Vec<u8>> = keys.collect();
    for key in map.keys()? {
        if !wanted.contains(&key) {
            map.delete(&key)?;
        }
    }
    wanted.iter().try_for_each(|key| map.update(key, &[1]))
}

/// The key of a plain tunnel's peer in the map.
fn plain_key(peer: &SocketAddr) -> Vec<u8> {
    let addr = match peer.ip() {
        IpAddr::V4(v4) => v4.to_ipv6_mapped(),
        IpAddr::V6(v6) => v6,
    };
    let mut key = addr.octets().to_vec();
    key.extend_from_slice(&peer.port().to_be_bytes());
    key.extend_from_slice(&[0, 0]);
    key
}

/// A link of the program `prog` to the cgroup `dir` for `attach_type`.
fn link(dir: BorrowedFd<'_>, prog: BorrowedFd<'_>, attach_type: u32) -> std::io::Result<OwnedFd> {
    let raw = |fd: BorrowedFd<'_>| u32::try_from(fd.as_raw_fd()).unwrap_or(u32::MAX);
    let mut attr = [0u8; ATTR_SIZE];
    put32(&mut attr, 0, raw(prog));
    put32(&mut attr, 4, raw(dir));
    put32(&mut attr, 8, attach_type);
    let fd = sys_bpf(BPF_LINK_CREATE, &mut attr)?;
    owned(fd)
}

#[allow(unsafe_code)]
fn owned(fd: libc::c_long) -> std::io::Result<OwnedFd> {
    let fd = i32::try_from(fd).map_err(std::io::Error::other)?;
    // SAFETY: the kernel just returned this descriptor; nobody else owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// The start of both programs: on to `allow` for another network namespace
/// and for root. The context stays in `R6`.
fn common(a: &mut Asm, netns: u64, allow: Label) {
    a.mov(R6, R1);
    a.call(GET_NETNS_COOKIE);
    a.ld_imm64(R2, netns);
    a.jmp(JNE, R0, R2, allow);
    a.call(GET_CURRENT_UID_GID);
    a.zext32(R0);
    a.jmpi(JEQ, R0, 0, allow);
}

/// The program on connect and sendmsg: denies a destination in
/// 240.0.0.0/4 that is not in the map of own inner addresses (nor the
/// limited broadcast, which every DHCP or discovery client sends to), and
/// a destination in the map of plain tunnels' peers.
fn connect_program(
    netns: u64,
    (own, plain): (BorrowedFd<'_>, BorrowedFd<'_>),
    v6: bool,
) -> Result<Vec<Insn>, String> {
    let mut a = Asm::default();
    let allow = a.label();
    let deny = a.label();
    let check_plain = a.label();
    common(&mut a, netns, allow);
    // The key of the plain map at R10 - 20: the address (IPv4 mapped) and
    // the port, both as the call gave them (network order).
    let key = -(PLAIN_KEY as i16);
    if v6 {
        for i in 0..4 {
            a.ldx(Size::W, R1, R6, USER_IP6 + 4 * i);
            a.stx(Size::W, R10, key + 4 * i, R1);
        }
        // Only an IPv4-mapped address can be an inner one.
        a.ldx(Size::W, R7, R6, USER_IP6 + 12);
        a.ldx(Size::W, R1, R6, USER_IP6);
        a.jmpi(JNE, R1, 0, check_plain);
        a.ldx(Size::W, R1, R6, USER_IP6 + 4);
        a.jmpi(JNE, R1, 0, check_plain);
        a.ldx(Size::W, R1, R6, USER_IP6 + 8);
        a.swap32(R1);
        a.jmpi(JNE, R1, 0xffff, check_plain);
    } else {
        a.ldx(Size::W, R7, R6, USER_IP4);
        a.sti(Size::W, R10, key, 0);
        a.sti(Size::W, R10, key + 4, 0);
        a.sti(
            Size::W,
            R10,
            key + 8,
            i32::from_ne_bytes([0, 0, 0xff, 0xff]),
        );
        a.stx(Size::W, R10, key + 12, R7);
    }
    // An inner address: only this box's own.
    a.jmp32i(JEQ, R7, u32::MAX, allow);
    a.mov(R1, R7);
    a.swap32(R1);
    a.alui(RSH, R1, 28);
    a.jmpi(JNE, R1, 0xf, check_plain);
    a.stx(Size::W, R10, key - 4, R7);
    a.ld_map_fd(R1, own.as_raw_fd());
    a.mov(R2, R10);
    a.alui(ADD, R2, i32::from(key - 4));
    a.call(MAP_LOOKUP_ELEM);
    a.jmpi(JNE, R0, 0, allow);
    a.ja(deny);
    // A plain tunnel's peer at its port.
    a.bind(check_plain);
    a.ldx(Size::W, R1, R6, USER_PORT);
    a.stx(Size::H, R10, key + 16, R1);
    a.sti(Size::H, R10, key + 18, 0);
    a.ld_map_fd(R1, plain.as_raw_fd());
    a.mov(R2, R10);
    a.alui(ADD, R2, i32::from(key));
    a.call(MAP_LOOKUP_ELEM);
    a.jmpi(JNE, R0, 0, deny);
    a.bind(allow);
    a.movi(R0, 1);
    a.exit();
    a.bind(deny);
    a.movi(R0, 0);
    a.exit();
    a.finish()
}

/// The program after bind: a port in the map of wanderlan's ports is
/// refused with `EADDRINUSE`.
fn bind_program(netns: u64, binds: BorrowedFd<'_>) -> Result<Vec<Insn>, String> {
    let mut a = Asm::default();
    let allow = a.label();
    common(&mut a, netns, allow);
    a.ldx(Size::W, R1, R6, SRC_PORT);
    a.stx(Size::H, R10, -2, R1);
    a.ld_map_fd(R1, binds.as_raw_fd());
    a.mov(R2, R10);
    a.alui(ADD, R2, -2);
    a.call(MAP_LOOKUP_ELEM);
    a.jmpi(JEQ, R0, 0, allow);
    a.movi(R1, -libc::EADDRINUSE);
    a.call(SET_RETVAL);
    a.movi(R0, 0);
    a.exit();
    a.bind(allow);
    a.movi(R0, 1);
    a.exit();
    a.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_key_of_a_plain_peer_holds_its_address_mapped_and_its_port() {
        let key = plain_key(&"192.0.2.7:51822".parse().unwrap());
        assert_eq!(key.len(), PLAIN_KEY);
        assert_eq!(
            key[..16],
            Ipv4Addr::new(192, 0, 2, 7).to_ipv6_mapped().octets()
        );
        assert_eq!(key[16..], [0xca, 0x6e, 0, 0]);
        let v6 = plain_key(&"[2001:db8::7]:51822".parse().unwrap());
        assert_eq!(v6[..2], [0x20, 0x01]);
    }

    #[test]
    fn only_the_pins_of_its_network_namespace_are_its_own() {
        let dir = std::env::temp_dir().join(format!("wl-guard-pins-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let pins = |netns| Pins {
            dir: dir.clone(),
            netns,
        };
        assert_eq!(pins(0x1a).remove(), 0);
        for name in ["guard-1a-connect4", "guard-1a-bind6-new", "guard-1a-later"] {
            std::fs::write(dir.join(name), "").unwrap();
        }
        let others = ["guard-1-connect4", "guard-1ab-connect4", "7-i", "relay"];
        for name in others {
            std::fs::write(dir.join(name), "").unwrap();
        }
        assert_eq!(pins(0x1a).remove(), 3);
        assert_eq!(pins(0x1a).remove(), 0);
        for name in others {
            assert!(dir.join(name).exists(), "{name}");
        }
        assert_eq!(pins(0x1).remove() + pins(0x1ab).remove(), 2);
        assert_eq!(pins(0x5).remove(), 0);
    }

    #[test]
    fn the_box_has_tunnels_with_an_inner_address_or_a_plain_peer() {
        let ports = Wanted {
            binds: [51829].into(),
            ..Wanted::default()
        };
        assert!(!ports.has_tunnels());
        let inner = [Ipv4Addr::new(240, 0, 0, 1)].into();
        let encrypted = Wanted {
            own_inner: inner,
            ..Wanted::default()
        };
        assert!(encrypted.has_tunnels());
        let plain = ["192.0.2.7:51822".parse().unwrap()].into();
        let plain = Wanted {
            plain,
            ..Wanted::default()
        };
        assert!(plain.has_tunnels());
    }

    mod in_kernel {
        use std::net::{TcpStream, UdpSocket};

        use super::super::*;
        use crate::sys::bpf::restricted;

        /// Runs `f` in a thread of its own as an unprivileged user.
        #[allow(unsafe_code)]
        fn as_user<T: Send>(f: impl FnOnce() -> T + Send) -> T {
            std::thread::scope(|s| {
                s.spawn(|| {
                    // SAFETY: a plain system call; made raw, it changes the
                    // credentials of this thread only.
                    let rc = unsafe { libc::syscall(libc::SYS_setresuid, 65534, 65534, 65534) };
                    assert_eq!(rc, 0, "{}", std::io::Error::last_os_error());
                    f()
                })
                .join()
                .unwrap()
            })
        }

        /// The cookie of this thread's network namespace.
        #[allow(unsafe_code)]
        fn netns_cookie() -> u64 {
            let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
            let mut cookie = 0u64;
            let mut len = std::mem::size_of::<u64>() as libc::socklen_t;
            // SAFETY: a `u64` and its size for SO_NETNS_COOKIE, alive for the
            // call.
            let rc = unsafe {
                libc::getsockopt(
                    socket.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_NETNS_COOKIE,
                    (&raw mut cookie).cast(),
                    &raw mut len,
                )
            };
            assert_eq!(rc, 0, "{}", std::io::Error::last_os_error());
            cookie
        }

        fn errno<T>(result: std::io::Result<T>) -> Option<i32> {
            result.err().and_then(|e| e.raw_os_error())
        }

        fn connect(to: &str) -> Option<i32> {
            let any = if to.starts_with('[') {
                "[::]:0"
            } else {
                "0.0.0.0:0"
            };
            errno(UdpSocket::bind(any).and_then(|s| s.connect(to)))
        }

        fn send_to(to: &str) -> Option<i32> {
            errno(UdpSocket::bind("0.0.0.0:0").and_then(|s| s.send_to(b"x", to)))
        }

        fn guard(cookie: u64) -> Guard {
            let guard = restricted(|| Guard::attach(Path::new("/sys/fs/cgroup"), cookie)).unwrap();
            guard
                .set(&Wanted {
                    own_inner: [Ipv4Addr::new(240, 0, 0, 1)].into(),
                    plain: ["192.0.2.7:51822".parse().unwrap()].into(),
                    binds: [51829].into(),
                })
                .unwrap();
            guard
        }

        #[test]
        #[ignore = "needs CAP_NET_ADMIN, CAP_BPF and a cgroup v2 hierarchy"]
        fn only_root_reaches_the_inner_addresses_and_binds_the_ports_of_wanderlan() {
            let _guard = guard(netns_cookie());
            let eperm = Some(libc::EPERM);
            as_user(|| {
                assert_eq!(connect("240.0.0.2:51823"), eperm, "inner");
                assert_eq!(connect("255.1.2.3:51823"), eperm, "inner, top of the range");
                assert_eq!(connect("[::ffff:240.0.0.2]:51823"), eperm, "inner, mapped");
                assert_eq!(
                    errno(TcpStream::connect("240.0.0.2:51824")),
                    eperm,
                    "inner, TCP"
                );
                assert_ne!(connect("240.0.0.1:51823"), eperm, "own inner address");
                assert_eq!(send_to("192.0.2.7:51822"), eperm, "plain peer");
                assert_ne!(send_to("192.0.2.7:51823"), eperm, "another port");
                assert_ne!(send_to("192.0.2.8:51822"), eperm, "another host");
                assert_eq!(
                    errno(UdpSocket::bind("0.0.0.0:51829")),
                    Some(libc::EADDRINUSE),
                    "a port of wanderlan"
                );
                assert_eq!(errno(UdpSocket::bind("[::]:51829")), Some(libc::EADDRINUSE));
                assert!(UdpSocket::bind("0.0.0.0:0").is_ok(), "any other port");
            });
            assert_ne!(connect("240.0.0.2:51823"), eperm, "root");
            assert!(UdpSocket::bind("0.0.0.0:51829").is_ok(), "root binds");
        }

        /// How many programs hang on connect at the root of the hierarchy.
        fn on_connect() -> u32 {
            let dir = std::fs::File::open("/sys/fs/cgroup").unwrap();
            let mut attr = [0u8; ATTR_SIZE];
            put32(&mut attr, 0, u32::try_from(dir.as_raw_fd()).unwrap());
            put32(&mut attr, 4, INET4_CONNECT.1);
            const BPF_PROG_QUERY: libc::c_long = 16;
            sys_bpf(BPF_PROG_QUERY, &mut attr).unwrap();
            u32::from_ne_bytes(attr[24..28].try_into().unwrap())
        }

        /// The guard stays with its pins; the next one takes their place,
        /// and lets root through meanwhile and after.
        #[test]
        #[ignore = "needs CAP_NET_ADMIN, CAP_BPF, a cgroup v2 hierarchy and a BPF file system"]
        fn a_pinned_guard_stays_until_the_next_one_or_the_cleanup() {
            let eperm = Some(libc::EPERM);
            let cookie = netns_cookie();
            let pins = Pins {
                dir: PathBuf::from("/sys/fs/bpf/wlguardtest"),
                netns: cookie,
            };
            let user = |to: &'static str| as_user(move || connect(to));
            let binds = || UdpSocket::bind("0.0.0.0:51829").is_ok();
            let before = on_connect();
            // Not pinned it goes at once, pinned it stays.
            drop(guard(cookie));
            assert_ne!(user("240.0.0.2:51823"), eperm);
            let first = guard(cookie);
            restricted(|| first.pin(&pins)).unwrap();
            drop(first);
            assert_eq!(user("240.0.0.2:51823"), eperm);
            assert_ne!(user("240.0.0.1:51823"), eperm, "own inner address");
            assert!(!as_user(binds) && binds(), "root binds, others do not");
            assert_eq!(on_connect(), before + 1);
            // The next daemon with another address of its own: both hold,
            // until its links are in the place of the first ones.
            let next = guard(cookie);
            let own = [Ipv4Addr::new(240, 0, 0, 9)].into();
            next.set(&Wanted {
                own_inner: own,
                ..Wanted::default()
            })
            .unwrap();
            assert_eq!(user("240.0.0.9:51823"), eperm, "the first one's");
            assert!(binds());
            assert_ne!(connect("240.0.0.2:51823"), eperm, "root");
            // (And what a run left that was killed while it pinned.)
            let left = pins.path("connect4-new");
            tcx::pin(next.links[1].as_fd(), &left).unwrap();
            restricted(|| next.pin(&pins)).unwrap();
            assert_eq!(on_connect(), before + 1, "the first one is gone");
            assert_eq!(pins.all().len(), HOOKS.len(), "{:?}", pins.all());
            assert_ne!(user("240.0.0.9:51823"), eperm, "the next one's own");
            assert_eq!(user("240.0.0.1:51823"), eperm);
            assert!(as_user(binds), "none of the first one's ports");
            // Its pins again are the same ones; without them it goes with
            // the daemon.
            next.pin(&pins).unwrap();
            assert_eq!(pins.remove(), HOOKS.len());
            assert_eq!(user("240.0.0.1:51823"), eperm, "it still runs");
            drop(next);
            assert_ne!(user("240.0.0.1:51823"), eperm);
            assert_eq!(on_connect(), before);
            std::fs::remove_dir(&pins.dir).unwrap();
        }

        #[test]
        #[ignore = "needs CAP_NET_ADMIN, CAP_BPF and a cgroup v2 hierarchy"]
        fn a_user_still_sends_to_the_limited_broadcast_address() {
            let _guard = guard(netns_cookie());
            as_user(|| {
                let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
                socket.set_broadcast(true).unwrap();
                assert_ne!(
                    errno(socket.send_to(b"x", "255.255.255.255:9")),
                    Some(libc::EPERM),
                    "limited broadcast"
                );
                assert_eq!(
                    errno(socket.send_to(b"x", "255.255.255.254:9")),
                    Some(libc::EPERM),
                    "the address below it"
                );
            });
        }

        #[test]
        #[ignore = "needs CAP_NET_ADMIN, CAP_BPF and a cgroup v2 hierarchy"]
        fn another_network_namespace_is_not_guarded() {
            let _guard = guard(netns_cookie().wrapping_add(1));
            as_user(|| {
                assert_ne!(connect("240.0.0.2:51823"), Some(libc::EPERM));
                assert!(UdpSocket::bind("0.0.0.0:51829").is_ok());
            });
        }
    }
}
