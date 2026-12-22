//! Ethernet frames through an interface (AF_PACKET): sending the keepalives
//! of the client tunnels and the marker of the switch check, receiving the
//! test frame of the server; the frames of a speed test (sent, and counted
//! where no BPF program can count them); the marker and the DHCP of the
//! switch check where no BPF program can look for them
//! (`wanderlan_core::sys::switch_check`: a kernel without BPF), the DHCP
//! while a trunk is in one switch network with a peer.
//!
//! The sending socket has protocol 0: the kernel never copies a received
//! frame to it. The receiving one ([`Tap`]) is open only for a test (a few
//! seconds), without BPF while the DHCP of a shared trunk is watched, or
//! while the gateway of a breakout answers NAT-PMP (the MAC addresses that
//! send its requests, see `upnp`), with a filter in the kernel and none of
//! the sent frames. Both need `CAP_NET_RAW`.

use std::collections::BTreeMap;
use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

fn invalid<E: std::error::Error + Send + Sync + 'static>(e: E) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, e)
}

/// The index of the interface `ifname`.
#[allow(unsafe_code)]
fn index_of(ifname: &str) -> io::Result<libc::c_int> {
    let name = CString::new(ifname).map_err(invalid)?;
    // SAFETY: `name` is a valid NUL-terminated string for the duration of
    // the call.
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    if index == 0 {
        return Err(io::Error::last_os_error());
    }
    libc::c_int::try_from(index).map_err(invalid)
}

/// A packet socket of protocol 0 (it receives nothing yet).
#[allow(unsafe_code)]
fn packet_socket() -> io::Result<OwnedFd> {
    // SAFETY: a plain socket(2) call; the result is checked before use.
    let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a socket just opened and owned by nothing else; the
    // OwnedFd closes it when dropped.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// The link-layer address of interface `index` for protocol `protocol`.
#[allow(unsafe_code)]
fn link_addr(index: libc::c_int, protocol: u16) -> libc::sockaddr_ll {
    // SAFETY: sockaddr_ll is plain old data; all-zero is a valid value.
    let mut addr: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    addr.sll_family = libc::AF_PACKET as libc::c_ushort;
    addr.sll_protocol = protocol.to_be();
    addr.sll_ifindex = index;
    addr
}

fn addr_len() -> io::Result<libc::socklen_t> {
    libc::socklen_t::try_from(std::mem::size_of::<libc::sockaddr_ll>()).map_err(invalid)
}

/// The sockets of [`send`] and [`send_marked`], one per mark (0: none),
/// opened at the first frame and kept for the frames after it (which
/// opened one each, and looked up their interface with a socket of their
/// own: 7 system calls a frame, now 2). Sockets of the network namespace
/// of the thread that sent first: the daemon sends from its own (the lane
/// relay's namespace has a thread of its own, which sends none).
static SENDERS: Mutex<BTreeMap<u32, Arc<OwnedFd>>> = Mutex::new(BTreeMap::new());

/// A packet socket of protocol 0 with the packet mark `mark` (`SO_MARK`,
/// needs `CAP_NET_ADMIN`; 0: none).
#[allow(unsafe_code)]
fn marked_socket(mark: u32) -> io::Result<OwnedFd> {
    let socket = packet_socket()?;
    if mark == 0 {
        return Ok(socket);
    }
    // SAFETY: a u32 for SO_MARK, alive for the call, with its size.
    let rc = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_MARK,
            (&raw const mark).cast::<libc::c_void>(),
            libc::socklen_t::try_from(std::mem::size_of::<u32>()).map_err(invalid)?,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(socket)
}

/// The kept socket of `mark` ([`SENDERS`]).
fn sender(mark: u32) -> io::Result<Arc<OwnedFd>> {
    let mut senders = SENDERS.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(socket) = senders.get(&mark) {
        return Ok(Arc::clone(socket));
    }
    let socket = Arc::new(marked_socket(mark)?);
    senders.insert(mark, Arc::clone(&socket));
    Ok(socket)
}

/// `ioctl(2)` request: the index of an interface by its name
/// (`linux/sockios.h`; of the type the target's `ioctl` takes, which the
/// constant of `libc` is not on musl).
const SIOCGIFINDEX: libc::Ioctl = 0x8933;

/// `struct ifreq` (`linux/if.h`) as [`SIOCGIFINDEX`] takes it: the name, the
/// index the kernel writes, the rest of its union.
#[repr(C)]
struct IfIndexReq {
    name: [libc::c_char; libc::IFNAMSIZ],
    index: libc::c_int,
    rest: [u8; 20],
}

/// The index of the interface `ifname`, asked over `socket`
/// ([`SIOCGIFINDEX`]: what `if_nametoindex` asks over a socket it opens and
/// closes; an error as there, `ENODEV` for a name too long).
#[allow(unsafe_code)]
fn index_over(socket: &OwnedFd, ifname: &str) -> io::Result<libc::c_int> {
    if ifname.as_bytes().contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a NUL in the name of an interface",
        ));
    }
    if ifname.len() >= libc::IFNAMSIZ {
        return Err(io::Error::from_raw_os_error(libc::ENODEV));
    }
    let mut req = IfIndexReq {
        name: [0; libc::IFNAMSIZ],
        index: 0,
        rest: [0; 20],
    };
    for (to, from) in req.name.iter_mut().zip(ifname.bytes()) {
        *to = libc::c_char::from_ne_bytes([from]);
    }
    // SAFETY: `req` is a `struct ifreq` of its full size, alive for the
    // call, which writes only its index.
    let rc = unsafe { libc::ioctl(socket.as_raw_fd(), SIOCGIFINDEX, &raw mut req) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(req.index)
}

/// `sendto(2)` of `frame` out of the interface `index` over `socket`, to
/// the MAC at its start.
#[allow(unsafe_code)]
fn send_to(
    socket: &OwnedFd,
    index: libc::c_int,
    frame: &[u8],
    flags: libc::c_int,
) -> io::Result<()> {
    let mut addr = link_addr(index, 0);
    addr.sll_halen = 6;
    addr.sll_addr[..6].copy_from_slice(frame.get(..6).unwrap_or(&[0; 6]));
    let len = addr_len()?;
    // SAFETY: the buffer and the address live for the duration of the call;
    // the lengths are their exact sizes.
    let sent = unsafe {
        libc::sendto(
            socket.as_raw_fd(),
            frame.as_ptr().cast::<libc::c_void>(),
            frame.len(),
            flags,
            (&raw const addr).cast::<libc::sockaddr>(),
            len,
        )
    };
    if sent < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// [`send_marked`] with the kept socket of `mark`. It never waits: where
/// its send buffer is full (frames of it still wait at a device), the
/// frame goes over a socket of its own, as every frame did before.
fn send_with(ifname: &str, frame: &[u8], mark: u32) -> io::Result<()> {
    let socket = sender(mark)?;
    let index = index_over(&socket, ifname)?;
    match send_to(&socket, index, frame, libc::MSG_DONTWAIT) {
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
            send_to(&marked_socket(mark)?, index, frame, 0)
        }
        sent => sent,
    }
}

/// Sends `frame` (a complete Ethernet frame) out of the interface `ifname`.
pub fn send(ifname: &str, frame: &[u8]) -> io::Result<()> {
    send_with(ifname, frame, 0)
}

/// Sends `frame` (a complete Ethernet frame) out of the interface `ifname`
/// with the packet mark `mark` (`SO_MARK`, needs `CAP_NET_ADMIN`): the
/// programs on the interface see it in `skb->mark` (a test of the breakout
/// check, which the divert of the lane relay leaves alone).
pub fn send_marked(ifname: &str, frame: &[u8], mark: u32) -> io::Result<()> {
    send_with(ifname, frame, mark)
}

/// `setsockopt(2)` option of a packet socket: no copies of the frames this
/// box sends (`linux/if_packet.h`).
const PACKET_IGNORE_OUTGOING: libc::c_int = 23;
/// `getsockopt(2)` option of a packet socket: the frames its filter took
/// since the last call, including those it had no room for.
const PACKET_STATISTICS: libc::c_int = 6;

/// `struct tpacket_stats` (`linux/if_packet.h`).
#[repr(C)]
#[derive(Default)]
struct TpacketStats {
    packets: u32,
    drops: u32,
}

/// Sends many frames out of one interface (a speed test): one socket for
/// all of them.
pub struct Sender {
    socket: OwnedFd,
    addr: libc::sockaddr_ll,
}

impl Sender {
    /// A sender for interface `ifname`; the frames go to `dst`.
    pub fn open(ifname: &str, dst: [u8; 6]) -> io::Result<Self> {
        let index = index_of(ifname)?;
        let socket = packet_socket()?;
        let mut addr = link_addr(index, 0);
        addr.sll_halen = 6;
        addr.sll_addr[..6].copy_from_slice(&dst);
        Ok(Self { socket, addr })
    }

    /// Sends `frame` up to `count` times with one call: how many went.
    #[allow(unsafe_code)]
    pub fn send_many(&self, frame: &[u8], count: usize) -> io::Result<usize> {
        let len = addr_len()?;
        let mut iov = libc::iovec {
            iov_base: frame.as_ptr().cast_mut().cast::<libc::c_void>(),
            iov_len: frame.len(),
        };
        // SAFETY: mmsghdr is plain old data; all-zero is a valid value.
        let mut header: libc::mmsghdr = unsafe { std::mem::zeroed() };
        header.msg_hdr.msg_name = (&raw const self.addr).cast_mut().cast::<libc::c_void>();
        header.msg_hdr.msg_namelen = len;
        header.msg_hdr.msg_iov = &raw mut iov;
        header.msg_hdr.msg_iovlen = 1;
        let mut headers = vec![header; count];
        let n = libc::c_uint::try_from(count).map_err(invalid)?;
        // SAFETY: every header points to `iov` (the frame) and to the
        // address, which live for the duration of the call; the kernel only
        // reads them (and writes `msg_len`).
        let sent = unsafe { libc::sendmmsg(self.socket.as_raw_fd(), headers.as_mut_ptr(), n, 0) };
        usize::try_from(sent).map_err(|_| io::Error::last_os_error())
    }
}

/// Classic BPF: the VLAN tag of the frame (`SKF_AD_OFF + SKF_AD_VLAN_TAG`).
/// The kernel moves the tag out of a received frame before a tap sees it,
/// so the ethertype is at offset 12 also in a tagged frame.
const ANCILLARY_VLAN_TAG: u32 = 0xFFFF_F000 + 44;
/// Classic BPF: 1 if the frame has a VLAN tag (`SKF_AD_VLAN_TAG_PRESENT`).
const ANCILLARY_VLAN_PRESENT: u32 = 0xFFFF_F000 + 48;
/// Classic BPF: the type of the frame (`SKF_AD_PKTTYPE`; `PACKET_HOST` 0:
/// to this host, neither sent by it nor a broadcast).
const ANCILLARY_PKTTYPE: u32 = 0xFFFF_F000 + 4;

/// Classic BPF opcodes used here.
mod bpf {
    pub const LD_W_ABS: u16 = 0x20;
    pub const LD_H_ABS: u16 = 0x28;
    pub const LD_B_ABS: u16 = 0x30;
    pub const LD_H_IND: u16 = 0x48;
    pub const LDX_B_MSH: u16 = 0xb1;
    pub const AND_K: u16 = 0x54;
    pub const JEQ_K: u16 = 0x15;
    pub const JSET_K: u16 = 0x45;
    pub const RET_K: u16 = 0x06;
}

/// One BPF instruction without jumps.
fn op(code: u16, k: u32) -> libc::sock_filter {
    libc::sock_filter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

/// Ends `program` with `ret 0` and points every test that fails there: a
/// `jeq` without jumps of its own when false, a `jset` when true.
fn with_reject(mut program: Vec<libc::sock_filter>) -> Vec<libc::sock_filter> {
    // The `ret 0` comes at index `reject`, after every instruction here.
    let reject = program.len();
    for (i, ins) in program.iter_mut().enumerate() {
        // The programs here are short; a jump that would not fit stays out
        // of range, and the kernel refuses the program (EINVAL).
        let to_reject = u8::try_from(reject - i - 1).unwrap_or(u8::MAX);
        match ins.code {
            // A plain test (no jump of its own): it must hold.
            bpf::JEQ_K if ins.jt == 0 && ins.jf == 0 => ins.jf = to_reject,
            bpf::JSET_K => ins.jt = to_reject,
            _ => {}
        }
    }
    program.push(op(bpf::RET_K, 0));
    program
}

/// `vid`: tagged with that VLAN; `None`: untagged.
fn vlan_check(vid: Option<u16>) -> Vec<libc::sock_filter> {
    match vid {
        Some(vid) => vec![
            op(bpf::LD_W_ABS, ANCILLARY_VLAN_PRESENT),
            op(bpf::JEQ_K, 1),
            op(bpf::LD_W_ABS, ANCILLARY_VLAN_TAG),
            op(bpf::AND_K, 0x0fff),
            op(bpf::JEQ_K, u32::from(vid)),
        ],
        None => vec![op(bpf::LD_W_ABS, ANCILLARY_VLAN_PRESENT), op(bpf::JEQ_K, 0)],
    }
}

/// DHCP (IPv4, UDP to port 67 or 68, no later fragment) in VLAN `vid`
/// (`None`: untagged), the first 350 bytes (enough for the part of the
/// message the watch reads; where no BPF program can watch).
fn dhcp_program(vid: Option<u16>) -> Vec<libc::sock_filter> {
    let mut program = vlan_check(vid);
    program.extend([
        op(bpf::LD_H_ABS, 12),
        op(bpf::JEQ_K, 0x0800),
        op(bpf::LD_B_ABS, 23),
        op(bpf::JEQ_K, 17),
        op(bpf::LD_H_ABS, 20),
        op(bpf::JSET_K, 0x1fff),
        // X = length of the IP header.
        op(bpf::LDX_B_MSH, 14),
        op(bpf::LD_H_IND, 14 + 2),
    ]);
    // dport 67 or 68: accept (the first jumps over the second test).
    let mut first = op(bpf::JEQ_K, 67);
    first.jt = 1;
    first.jf = 0;
    program.push(first);
    // `jf` is set by `with_reject`; true falls through to the accept.
    program.push(op(bpf::JEQ_K, 68));
    program.push(op(bpf::RET_K, 350));
    with_reject(program)
}

/// The bytes of a NAT-PMP frame the tap takes: the headers (IPv4 with
/// options, UDP) and the 12 bytes of a mapping request, with room to spare.
pub const NATPMP_SNAP: usize = 192;

/// NAT-PMP requests to this host (IPv4, UDP to port 5351, no later
/// fragment), their first [`NATPMP_SNAP`] bytes.
fn natpmp_program() -> Vec<libc::sock_filter> {
    with_reject(vec![
        op(bpf::LD_W_ABS, ANCILLARY_PKTTYPE),
        op(bpf::JEQ_K, 0),
        op(bpf::LD_H_ABS, 12),
        op(bpf::JEQ_K, 0x0800),
        op(bpf::LD_B_ABS, 23),
        op(bpf::JEQ_K, 17),
        op(bpf::LD_H_ABS, 20),
        op(bpf::JSET_K, 0x1fff),
        // X = length of the IP header.
        op(bpf::LDX_B_MSH, 14),
        op(bpf::LD_H_IND, 14 + 2),
        op(bpf::JEQ_K, u32::from(wanderlan_core::upnp::NATPMP_PORT)),
        op(bpf::RET_K, NATPMP_SNAP as u32),
    ])
}

/// Neighbour advertisements (IPv6 without extension headers) tagged with
/// VLAN `vid`, their first 128 bytes.
fn advert_program(vid: u16) -> Vec<libc::sock_filter> {
    use wanderlan_core::fwcheck::{PROTO_ICMPV6, ask::ADVERT};
    let mut program = vlan_check(Some(vid));
    program.extend([
        op(bpf::LD_H_ABS, 12),
        op(bpf::JEQ_K, 0x86dd),
        op(bpf::LD_B_ABS, 20),
        op(bpf::JEQ_K, u32::from(PROTO_ICMPV6)),
        op(bpf::LD_B_ABS, 54),
        op(bpf::JEQ_K, u32::from(ADVERT)),
        op(bpf::RET_K, 128),
    ]);
    with_reject(program)
}

/// The UDP port of the test frames of a speed test (discard).
pub const TEST_PORT: u16 = wanderlan_core::sys::speed::TEST_PORT;

/// The test frames of a speed test: IPv4 (header of 20 bytes, as built),
/// UDP to [`TEST_PORT`], `magic` at the start of the payload; the first 64
/// bytes.
fn test_program(magic: [u8; 4]) -> Vec<libc::sock_filter> {
    with_reject(vec![
        op(bpf::LD_H_ABS, 12),
        op(bpf::JEQ_K, 0x0800),
        op(bpf::LD_B_ABS, 23),
        op(bpf::JEQ_K, 17),
        op(bpf::LD_H_ABS, 36),
        op(bpf::JEQ_K, u32::from(TEST_PORT)),
        op(bpf::LD_W_ABS, 42),
        op(bpf::JEQ_K, u32::from_be_bytes(magic)),
        op(bpf::RET_K, 64),
    ])
}

/// `ldh [12]; jeq ethertype; ld [14]; jeq magic;` with `vid` also
/// `ld vlan_tag; and 0xfff; jeq vid;` then `ret 256; ret 0`.
fn filter_program(ethertype: u16, magic: [u8; 4], vid: Option<u16>) -> Vec<libc::sock_filter> {
    let mut program = vec![
        op(bpf::LD_H_ABS, 12),
        op(bpf::JEQ_K, u32::from(ethertype)),
        op(bpf::LD_W_ABS, 14),
        op(bpf::JEQ_K, u32::from_be_bytes(magic)),
    ];
    if let Some(vid) = vid {
        program.push(op(bpf::LD_W_ABS, ANCILLARY_VLAN_TAG));
        program.push(op(bpf::AND_K, 0x0fff));
        program.push(op(bpf::JEQ_K, u32::from(vid)));
    }
    program.push(op(bpf::RET_K, 256));
    with_reject(program)
}

/// The bytes of a frame [`box_program`] takes: a whole one.
pub const BOX_SNAP: usize = 1600;

/// What the daemon looks at on a box interface with `mac`: ARP, the answers
/// of DHCP servers (IPv4, UDP to port 68, no later fragment), router
/// advertisements (ICMPv6 type 134), and any frame from that MAC address
/// itself (another device has it too, or the frame went round in a loop:
/// what the box sends is not copied).
fn box_program(mac: [u8; 6]) -> Vec<libc::sock_filter> {
    const ACCEPT: usize = 19;
    const REJECT: usize = 20;
    let high = u32::from_be_bytes([mac[0], mac[1], mac[2], mac[3]]);
    let low = u32::from(u16::from_be_bytes([mac[4], mac[5]]));
    // Each test with where it goes, held and not held.
    let program = [
        (bpf::LD_W_ABS, 6, 0, 0),
        (bpf::JEQ_K, high, 2, 4),
        (bpf::LD_H_ABS, 10, 0, 0),
        (bpf::JEQ_K, low, ACCEPT, 4),
        (bpf::LD_H_ABS, 12, 0, 0),
        (bpf::JEQ_K, 0x0806, ACCEPT, 6),
        (bpf::JEQ_K, 0x0800, 7, 14),
        (bpf::LD_B_ABS, 23, 0, 0),
        (bpf::JEQ_K, 17, 9, REJECT),
        (bpf::LD_H_ABS, 20, 0, 0),
        (bpf::JSET_K, 0x1fff, REJECT, 11),
        // X = length of the IP header.
        (bpf::LDX_B_MSH, 14, 0, 0),
        (bpf::LD_H_IND, 14 + 2, 0, 0),
        (bpf::JEQ_K, 68, ACCEPT, REJECT),
        (bpf::JEQ_K, 0x86dd, 15, REJECT),
        (bpf::LD_B_ABS, 20, 0, 0),
        (bpf::JEQ_K, 58, 17, REJECT),
        (bpf::LD_B_ABS, 54, 0, 0),
        (bpf::JEQ_K, 134, ACCEPT, REJECT),
        (bpf::RET_K, BOX_SNAP as u32, 0, 0),
        (bpf::RET_K, 0, 0, 0),
    ];
    program
        .into_iter()
        .enumerate()
        .map(|(i, (code, k, held, not))| {
            // (Only tests jump; the program is short.)
            let to = |target: usize| match code {
                bpf::JEQ_K | bpf::JSET_K => u8::try_from(target - i - 1).unwrap_or(u8::MAX),
                _ => 0,
            };
            libc::sock_filter {
                code,
                jt: to(held),
                jf: to(not),
                k,
            }
        })
        .collect()
}

/// Receives the frames a filter lets through that come in at one
/// interface, while it is open.
pub struct Tap {
    socket: OwnedFd,
    /// The interface and its index when the tap was opened.
    ifname: String,
    index: libc::c_int,
}

impl Tap {
    /// Opens the tap on `ifname` for frames of `ethertype` that start with
    /// `magic` after it and, with `vid`, arrive tagged with that VLAN (the
    /// marker of the switch check, where its program cannot look for it).
    /// The filter runs in the kernel before the socket sees anything;
    /// frames sent by this box are not copied. The tap sees the frames
    /// before tc and the bridge: also those a tc rule drops.
    pub fn open(
        ifname: &str,
        ethertype: u16,
        magic: [u8; 4],
        vid: Option<u16>,
    ) -> io::Result<Self> {
        Self::open_with(ifname, filter_program(ethertype, magic, vid))
    }

    /// Opens the tap on `ifname` for the test frames of a speed test with
    /// `magic` (where the BPF program of `wanderlan_core::sys::speed`
    /// cannot count them).
    pub fn open_test(ifname: &str, magic: [u8; 4]) -> io::Result<Self> {
        Self::open_with(ifname, test_program(magic))
    }

    /// Opens the tap on `ifname` for the DHCP frames (IPv4) that arrive in
    /// VLAN `vid` (`None`: untagged), where the programs of the switch
    /// check cannot watch them.
    pub fn open_dhcp(ifname: &str, vid: Option<u16>) -> io::Result<Self> {
        Self::open_with(ifname, dhcp_program(vid))
    }

    /// Opens the tap on `ifname` for the neighbour advertisements that
    /// arrive in VLAN `vid`.
    pub fn open_adverts(ifname: &str, vid: u16) -> io::Result<Self> {
        Self::open_with(ifname, advert_program(vid))
    }

    /// Opens the tap on `ifname` for the NAT-PMP requests that come in
    /// there (to this host): who sent them, by MAC address.
    pub fn open_natpmp(ifname: &str) -> io::Result<Self> {
        Self::open_with(ifname, natpmp_program())
    }

    #[allow(unsafe_code)]
    fn open_with(ifname: &str, mut program: Vec<libc::sock_filter>) -> io::Result<Self> {
        let index = index_of(ifname)?;
        let socket = packet_socket()?;
        let filter = libc::sock_fprog {
            len: libc::c_ushort::try_from(program.len()).map_err(invalid)?,
            filter: program.as_mut_ptr(),
        };
        let fprog_len =
            libc::socklen_t::try_from(std::mem::size_of::<libc::sock_fprog>()).map_err(invalid)?;
        // SAFETY: `filter` points to `program`, both live for the call; the
        // kernel copies the program.
        if unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_ATTACH_FILTER,
                (&raw const filter).cast::<libc::c_void>(),
                fprog_len,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        let one: libc::c_int = 1;
        let int_len =
            libc::socklen_t::try_from(std::mem::size_of::<libc::c_int>()).map_err(invalid)?;
        // SAFETY: `one` lives for the call, its size is given. An older
        // kernel without the option copies the sent frames too (the filter
        // drops them): not an error.
        let _ = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_PACKET,
                PACKET_IGNORE_OUTGOING,
                (&raw const one).cast::<libc::c_void>(),
                int_len,
            )
        };
        // Only now the socket receives: from this interface, filtered.
        let all = u16::try_from(libc::ETH_P_ALL).map_err(invalid)?;
        let addr = link_addr(index, all);
        // SAFETY: the address lives for the call; its length is exact.
        if unsafe {
            libc::bind(
                socket.as_raw_fd(),
                (&raw const addr).cast::<libc::sockaddr>(),
                addr_len()?,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            socket,
            ifname: ifname.to_string(),
            index,
        })
    }

    /// True if the interface is gone or was made anew since the tap was
    /// opened: the tap sees nothing of it any more.
    pub fn stale(&self) -> bool {
        index_of(&self.ifname).ok() != Some(self.index)
    }

    /// The frames the filter took since the last call (also those the
    /// socket had no room for: they arrived all the same).
    #[allow(unsafe_code)]
    pub fn taken(&self) -> io::Result<u64> {
        let mut stats = TpacketStats::default();
        let mut len =
            libc::socklen_t::try_from(std::mem::size_of::<TpacketStats>()).map_err(invalid)?;
        // SAFETY: `stats` and `len` live for the call; `len` is its size.
        if unsafe {
            libc::getsockopt(
                self.socket.as_raw_fd(),
                libc::SOL_PACKET,
                PACKET_STATISTICS,
                (&raw mut stats).cast::<libc::c_void>(),
                &raw mut len,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(u64::from(stats.packets))
    }

    /// A frame that is waiting, without blocking: its length in `buf`.
    #[allow(unsafe_code)]
    pub fn try_recv(&self, buf: &mut [u8]) -> Option<usize> {
        // SAFETY: the buffer lives for the call; its length is exact.
        let n = unsafe {
            libc::recv(
                self.socket.as_raw_fd(),
                buf.as_mut_ptr().cast::<libc::c_void>(),
                buf.len(),
                libc::MSG_DONTWAIT,
            )
        };
        usize::try_from(n).ok()
    }

    /// Waits up to `timeout` until one of `taps` has a frame; true if one
    /// has (or on an error, so that the caller reads and finds nothing).
    #[allow(unsafe_code)]
    pub fn poll(taps: &[&Self], timeout: Duration) -> bool {
        let mut fds: Vec<libc::pollfd> = taps
            .iter()
            .map(|t| libc::pollfd {
                fd: t.socket.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            })
            .collect();
        let ms = libc::c_int::try_from(timeout.as_millis()).unwrap_or(libc::c_int::MAX);
        let Ok(n) = libc::nfds_t::try_from(fds.len()) else {
            return false;
        };
        // SAFETY: `fds` is a valid array of `n` pollfds for the call.
        let ready = unsafe { libc::poll(fds.as_mut_ptr(), n, ms) };
        ready != 0
    }

    /// Waits up to `timeout` for a frame for which `accept` is true.
    #[allow(unsafe_code)]
    pub fn wait(&self, timeout: Duration, mut accept: impl FnMut(&[u8]) -> bool) -> bool {
        let deadline = Instant::now() + timeout;
        let mut buf = [0u8; 256];
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return false;
            }
            let mut poll = libc::pollfd {
                fd: self.socket.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let ms = libc::c_int::try_from(left.as_millis().max(1)).unwrap_or(libc::c_int::MAX);
            // SAFETY: one valid pollfd for the duration of the call.
            let ready = unsafe { libc::poll(&raw mut poll, 1, ms) };
            if ready < 0 {
                if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return false;
            }
            if ready == 0 {
                return false;
            }
            // SAFETY: the buffer lives for the call; its length is exact.
            let n = unsafe {
                libc::recv(
                    self.socket.as_raw_fd(),
                    buf.as_mut_ptr().cast::<libc::c_void>(),
                    buf.len(),
                    libc::MSG_DONTWAIT,
                )
            };
            if let Ok(n) = usize::try_from(n)
                && accept(buf.get(..n).unwrap_or_default())
            {
                return true;
            }
        }
    }
}

impl std::os::fd::AsRawFd for Tap {
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        self.socket.as_raw_fd()
    }
}

/// A [`Tap`] on a box interface for a task: it waits without a thread.
pub struct BoxTap {
    tap: tokio::io::unix::AsyncFd<Tap>,
}

impl BoxTap {
    /// Opens it on `ifname`, which has `mac` ([`box_program`]).
    #[allow(unsafe_code)]
    pub fn open(ifname: &str, mac: [u8; 6]) -> io::Result<Self> {
        let tap = Tap::open_with(ifname, box_program(mac))?;
        // SAFETY: the tap keeps its socket, the same, until it is dropped,
        // and the `AsyncFd` owns the tap.
        let tap = unsafe {
            tokio::io::unix::AsyncFd::register_with_interest(tap, tokio::io::Interest::READABLE)
        }
        .map_err(io::Error::from)?;
        Ok(Self { tap })
    }

    /// The interface is gone or was made anew ([`Tap::stale`]).
    pub fn stale(&self) -> bool {
        self.tap.get_ref().stale()
    }

    /// Waits for the next frame: its length in `buf`.
    pub async fn next(&self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let mut ready = self.tap.readable().await?;
            if let Some(n) = self.tap.get_ref().try_recv(buf) {
                return Ok(n);
            }
            // (Also an error: the interface went down. It comes up again,
            // or is gone, and the daemon opens another tap.)
            ready.clear_ready();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs `program` as the kernel does, for the instructions used here.
    fn run(program: &[libc::sock_filter], frame: &[u8]) -> u32 {
        let load = |at: usize, len: usize| {
            frame
                .get(at..at + len)
                .map(|b| b.iter().fold(0u32, |sum, b| (sum << 8) | u32::from(*b)))
        };
        let (mut a, mut x, mut pc) = (0u32, 0usize, 0);
        loop {
            let ins = program[pc];
            pc += 1;
            let k = usize::try_from(ins.k).unwrap();
            let loaded = match ins.code {
                bpf::LD_W_ABS => load(k, 4),
                bpf::LD_H_ABS => load(k, 2),
                bpf::LD_B_ABS => load(k, 1),
                bpf::LD_H_IND => load(x + k, 2),
                bpf::LDX_B_MSH => load(k, 1).inspect(|b| {
                    x = usize::try_from(*b & 0x0f).unwrap() * 4;
                }),
                bpf::JEQ_K | bpf::JSET_K => {
                    let held = if ins.code == bpf::JEQ_K {
                        a == ins.k
                    } else {
                        a & ins.k != 0
                    };
                    pc += usize::from(if held { ins.jt } else { ins.jf });
                    continue;
                }
                bpf::RET_K => return ins.k,
                other => panic!("{other:#x}"),
            };
            // (Past the end of the frame: the kernel takes none of it.)
            let Some(loaded) = loaded else { return 0 };
            if ins.code != bpf::LDX_B_MSH {
                a = loaded;
            }
        }
    }

    #[test]
    fn the_tap_of_a_box_interface_takes_what_the_daemon_reads() {
        let own = [0x0a, 0x5e, 0x21, 0x9c, 0x44, 0xb7];
        let program = box_program(own);
        let frame = |src: [u8; 6], ethertype: u16, rest: &[(usize, u8)]| {
            let mut out = vec![0u8; 100];
            out[6..12].copy_from_slice(&src);
            out[12..14].copy_from_slice(&ethertype.to_be_bytes());
            for (at, byte) in rest {
                out[*at] = *byte;
            }
            out
        };
        let other = [0x0a, 0x5e, 0x21, 0x9c, 0x44, 0xb8];
        let udp = [(14, 0x45), (23, 17), (37, 68)];
        let taken = |f: Vec<u8>| run(&program, &f) > 0;
        assert!(taken(frame(other, 0x0806, &[])), "ARP");
        assert!(taken(frame(other, 0x0800, &udp)), "DHCP");
        // With options in the IP header the port is further back.
        assert!(taken(frame(
            other,
            0x0800,
            &[(14, 0x46), (23, 17), (41, 68)]
        )));
        assert!(taken(frame(other, 0x86dd, &[(20, 58), (54, 134)])), "RA");
        assert!(taken(frame(own, 0x0800, &[(23, 6)])), "its own MAC");
        for (what, rest) in [
            ("to another port", vec![(14, 0x45), (23, 17), (37, 67)]),
            ("TCP", vec![(14, 0x45), (23, 6), (37, 68)]),
            (
                "a later fragment",
                vec![(14, 0x45), (21, 1), (23, 17), (37, 68)],
            ),
        ] {
            assert!(!taken(frame(other, 0x0800, &rest)), "{what}");
        }
        assert!(!taken(frame(other, 0x86dd, &[(20, 58), (54, 135)])));
        assert!(!taken(frame(other, 0x88cc, &[])));
        assert!(!taken(vec![0; 13]), "too short");
    }

    /// The index over a kept socket is what `if_nametoindex` gives, its
    /// errors too (any socket answers `SIOCGIFINDEX`: here one of
    /// `AF_UNIX`, which needs no capability).
    #[test]
    #[allow(unsafe_code)]
    fn the_index_over_a_socket_is_that_of_if_nametoindex() {
        // SAFETY: a plain socket(2) call, checked, then owned.
        let socket = unsafe {
            let fd = libc::socket(libc::AF_UNIX, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
            assert!(fd >= 0, "{}", io::Error::last_os_error());
            OwnedFd::from_raw_fd(fd)
        };
        assert_eq!(index_over(&socket, "lo").unwrap(), index_of("lo").unwrap());
        for name in ["wl-none-such", "a-name-too-long-for-linux", ""] {
            let over = index_over(&socket, name).unwrap_err();
            let of = index_of(name).unwrap_err();
            assert_eq!(
                over.raw_os_error(),
                of.raw_os_error(),
                "{name:?}: {over} {of}"
            );
        }
        assert_eq!(
            index_over(&socket, "l\0o").unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    /// Every jump lands inside the program, every failed test on the final
    /// `ret 0`.
    #[test]
    fn jumps_stay_inside() {
        let programs = [
            filter_program(0x88b5, *b"wlan", None),
            filter_program(0x88b5, *b"wlan", Some(4094)),
            dhcp_program(None),
            dhcp_program(Some(30)),
            test_program(*b"wlst"),
            natpmp_program(),
            box_program([2, 0, 0, 0, 0, 1]),
            advert_program(30),
        ];
        for program in programs {
            let last = program.len() - 1;
            assert_eq!((program[last].code, program[last].k), (bpf::RET_K, 0));
            for (i, ins) in program.iter().enumerate() {
                if matches!(ins.code, bpf::JEQ_K | bpf::JSET_K) {
                    for jump in [ins.jt, ins.jf] {
                        assert!(i + 1 + usize::from(jump) <= last, "{i}: {jump}");
                    }
                }
            }
        }
    }
}
