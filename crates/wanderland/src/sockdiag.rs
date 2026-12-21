//! The kernel's sock_diag (`NETLINK_SOCK_DIAG`, as `ss` uses it): dumps of
//! the TCP and UDP sockets of this network namespace and `SOCK_DESTROY`.

use std::io;
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};

/// `NETLINK_SOCK_DIAG`, `SOCK_DIAG_BY_FAMILY`, `SOCK_DESTROY`.
const NETLINK_SOCK_DIAG: libc::c_int = 4;
pub(crate) const SOCK_DIAG_BY_FAMILY: u16 = 20;
pub(crate) const SOCK_DESTROY: u16 = 21;
/// `NLMSG_ERROR`, `NLMSG_DONE`.
pub(crate) const NLMSG_ERROR: u16 = 2;
pub(crate) const NLMSG_DONE: u16 = 3;
/// `NLM_F_REQUEST | NLM_F_DUMP`, `NLM_F_REQUEST | NLM_F_ACK`.
pub(crate) const DUMP: u16 = 0x0001 | 0x0300;
pub(crate) const ACKED: u16 = 0x0001 | 0x0004;
/// `INET_DIAG_REQ_BYTECODE`.
pub(crate) const REQ_BYTECODE: u16 = 1;

/// TCP and UDP of IPv4 and IPv6, as `(family, protocol)`.
pub(crate) const TCP4: (u8, u8) = (2, 6);
pub(crate) const TCP6: (u8, u8) = (10, 6);
pub(crate) const UDP4: (u8, u8) = (2, 17);
pub(crate) const UDP6: (u8, u8) = (10, 17);

/// A request (sequence number `seq`) of the kind and flags given for the
/// sockets of `(family, protocol)`: `struct inet_diag_req_v2` with the
/// extensions `ext`, the states, the socket id and a filter (bytecode).
pub(crate) fn request(
    seq: u32,
    (kind, flags): (u16, u16),
    (family, protocol): (u8, u8),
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
    b.push(family);
    b.push(protocol);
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

/// What a part of the answer said.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Part {
    /// More parts follow.
    More,
    /// The dump ended.
    Done,
    /// The kernel refused it (an errno).
    Error(i32),
}

pub(crate) fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

pub(crate) fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

pub(crate) fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_ne_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

/// A part of an answer (`buf`, as received): each `struct inet_diag_msg`
/// (with its attributes) to `each`.
pub(crate) fn walk(buf: &[u8], mut each: impl FnMut(&[u8])) -> Part {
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

/// A socket of `NETLINK_SOCK_DIAG`, with a buffer for the answers.
pub(crate) struct Diag {
    fd: OwnedFd,
    buf: Vec<u8>,
}

impl Diag {
    #[allow(unsafe_code)]
    pub(crate) fn open() -> io::Result<Self> {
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
    pub(crate) fn send(&self, req: &[u8]) -> io::Result<()> {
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
    pub(crate) fn receive(&mut self, each: impl FnMut(&[u8])) -> io::Result<Part> {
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
    pub(crate) fn dump(&mut self, req: &[u8], mut each: impl FnMut(&[u8])) -> io::Result<()> {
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
