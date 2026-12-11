//! The kernel side of the breakout check (see [`crate::fwcheck`]): the
//! NFLOG group that reports the new connections, the table of the check,
//! and cutting a refused connection out of connection tracking.

use std::io;
use std::net::IpAddr;
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::time::Duration;

use super::{SysError, SysResult};

/// `NETLINK_NETFILTER`.
const NETLINK_NETFILTER: i32 = 12;
/// The subsystem of NFLOG in nfnetlink, and its messages.
const NFNL_SUBSYS_ULOG: u16 = 4;
const NFULNL_MSG_PACKET: u16 = NFNL_SUBSYS_ULOG << 8;
const NFULNL_MSG_CONFIG: u16 = NFNL_SUBSYS_ULOG << 8 | 1;
const NLMSG_ERROR: u16 = 2;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_ACK: u16 = 4;
// Attributes of a configuration,
const NFULA_CFG_CMD: u16 = 1;
const NFULA_CFG_MODE: u16 = 2;
const NFULA_CFG_NLBUFSIZ: u16 = 3;
const NFULA_CFG_TIMEOUT: u16 = 4;
const NFULA_CFG_QTHRESH: u16 = 5;
const NFULNL_CFG_CMD_BIND: u8 = 1;
const NFULNL_COPY_PACKET: u8 = 2;
// of a packet.
const NFULA_IFINDEX_INDEV: u16 = 4;
const NFULA_HWADDR: u16 = 8;
const NFULA_PAYLOAD: u16 = 9;
const NFULA_PREFIX: u16 = 10;
/// The receive buffer of the socket: room for a burst of new connections.
const RCVBUF: libc::c_int = 1 << 20;

/// A packet NFLOG reported: the interface it came in on, its source MAC
/// address (where the kernel had one) and the packet from its IP header on
/// (at most [`crate::fwcheck::NFLOG_SNAPLEN`] bytes); `again`: to a
/// destination that is blocked ([`crate::fwcheck::AGAIN`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Logged {
    pub indev: u32,
    pub hwaddr: Option<[u8; 6]>,
    pub packet: Vec<u8>,
    pub again: bool,
}

/// The socket bound to the NFLOG group of the check. Closing it frees the
/// group.
#[derive(Debug)]
pub struct Nflog {
    fd: OwnedFd,
    buf: Vec<u8>,
}

impl Nflog {
    /// Binds the group `group`: copies of up to `snaplen` bytes, each
    /// packet sent at once. `wait`: how long [`Nflog::receive`] waits.
    #[allow(unsafe_code)]
    pub fn bind(group: u16, snaplen: u32, wait: Duration) -> io::Result<Self> {
        // SAFETY: socket(2) with constant arguments.
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                NETLINK_NETFILTER,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the kernel just returned this descriptor; nobody else owns
        // it.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let timeout = libc::timeval {
            tv_sec: libc::time_t::try_from(wait.as_secs()).unwrap_or(1),
            tv_usec: libc::suseconds_t::from(wait.subsec_micros()),
        };
        setsockopt(&fd, libc::SO_RCVTIMEO, &timeout)?;
        // Past the limit of the box where the daemon may (CAP_NET_ADMIN);
        // the ordinary size otherwise.
        if setsockopt(&fd, libc::SO_RCVBUFFORCE, &RCVBUF).is_err() {
            setsockopt(&fd, libc::SO_RCVBUF, &RCVBUF)?;
        }
        let mut nflog = Self {
            fd,
            buf: vec![0u8; 1 << 16],
        };
        nflog.config(group, &attr(NFULA_CFG_CMD, &[NFULNL_CFG_CMD_BIND]))?;
        let mut mode = snaplen.to_be_bytes().to_vec();
        mode.extend_from_slice(&[NFULNL_COPY_PACKET, 0]);
        let attrs = [
            attr(NFULA_CFG_MODE, &mode),
            attr(NFULA_CFG_QTHRESH, &1u32.to_be_bytes()),
            // In hundredths of a second: a packet waits at most that long.
            attr(NFULA_CFG_TIMEOUT, &1u32.to_be_bytes()),
            attr(NFULA_CFG_NLBUFSIZ, &(16u32 << 10).to_be_bytes()),
        ]
        .concat();
        nflog.config(group, &attrs)?;
        Ok(nflog)
    }

    /// Sends a configuration of `group` and waits for its acknowledgement.
    fn config(&mut self, group: u16, attrs: &[u8]) -> io::Result<()> {
        send(&self.fd, &config_message(group, attrs))?;
        loop {
            let n = self.recv()?;
            let mut got = &self.buf[..n];
            while got.len() >= 16 {
                let len = usize::try_from(u32::from_ne_bytes([got[0], got[1], got[2], got[3]]))
                    .unwrap_or(usize::MAX);
                if len < 16 || len > got.len() {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                if u16::from_ne_bytes([got[4], got[5]]) == NLMSG_ERROR {
                    let code = got
                        .get(16..20)
                        .and_then(|b| <[u8; 4]>::try_from(b).ok())
                        .map_or(0, i32::from_ne_bytes);
                    return if code == 0 {
                        Ok(())
                    } else {
                        Err(io::Error::from_raw_os_error(-code))
                    };
                }
                got = &got[len.next_multiple_of(4).min(got.len())..];
            }
        }
    }

    #[allow(unsafe_code)]
    fn recv(&mut self) -> io::Result<usize> {
        // SAFETY: `buf` is alive for the call, with its length.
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
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        Ok(n)
    }

    /// The packets that came, waiting at most as long as [`Nflog::bind`]
    /// said: empty after that. `ENOBUFS`: the kernel dropped reports (the
    /// buffer was full); the caller counts them and goes on.
    pub fn receive(&mut self) -> io::Result<Vec<Logged>> {
        let n = match self.recv() {
            Ok(n) => n,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return Ok(Vec::new());
            }
            Err(e) => return Err(e),
        };
        Ok(parse_packets(&self.buf[..n]))
    }
}

/// The packets in what one receive got.
pub fn parse_packets(mut got: &[u8]) -> Vec<Logged> {
    let mut out = Vec::new();
    while got.len() >= 16 {
        let len = usize::try_from(u32::from_ne_bytes([got[0], got[1], got[2], got[3]]))
            .unwrap_or(usize::MAX);
        if len < 16 || len > got.len() {
            break;
        }
        let kind = u16::from_ne_bytes([got[4], got[5]]);
        if kind == NFULNL_MSG_PACKET
            && let Some(a) = got.get(20..len)
        {
            let a = attrs(a);
            let find = |k: u16| a.iter().find(|(t, _)| *t == k).map(|(_, v)| *v);
            if let Some(packet) = find(NFULA_PAYLOAD) {
                out.push(Logged {
                    indev: find(NFULA_IFINDEX_INDEV)
                        .and_then(|v| <[u8; 4]>::try_from(v).ok())
                        .map_or(0, u32::from_be_bytes),
                    hwaddr: find(NFULA_HWADDR).and_then(|v| {
                        let len = u16::from_be_bytes(v.get(0..2)?.try_into().ok()?);
                        (len == 6).then(|| v.get(4..10)?.try_into().ok()).flatten()
                    }),
                    packet: packet.to_vec(),
                    // (The kernel sends it with the NUL at its end.)
                    again: find(NFULA_PREFIX).is_some_and(|p| {
                        p.strip_suffix(&[0]).unwrap_or(p) == crate::fwcheck::AGAIN.as_bytes()
                    }),
                });
            }
        }
        got = &got[len.next_multiple_of(4).min(got.len())..];
    }
    out
}

/// A configuration of `group`: the group is the resource of its nfgenmsg.
fn config_message(group: u16, attrs: &[u8]) -> Vec<u8> {
    let mut m = header(NFULNL_MSG_CONFIG, NLM_F_REQUEST | NLM_F_ACK, attrs.len());
    m.extend_from_slice(&group.to_be_bytes());
    m.extend_from_slice(attrs);
    m
}

fn header(kind: u16, flags: u16, body: usize) -> Vec<u8> {
    let len = u32::try_from(16 + 4 + body).unwrap_or(u32::MAX);
    let mut m = Vec::with_capacity(20 + body);
    m.extend_from_slice(&len.to_ne_bytes());
    m.extend_from_slice(&kind.to_ne_bytes());
    m.extend_from_slice(&flags.to_ne_bytes());
    m.extend_from_slice(&1u32.to_ne_bytes());
    m.extend_from_slice(&0u32.to_ne_bytes());
    // nfgenmsg: AF_UNSPEC, version 0 (the group follows).
    m.extend_from_slice(&[0, 0]);
    m
}

/// An attribute, padded to 4 bytes.
fn attr(kind: u16, payload: &[u8]) -> Vec<u8> {
    let len = u16::try_from(4 + payload.len()).unwrap_or(u16::MAX);
    let mut a = Vec::new();
    a.extend_from_slice(&len.to_ne_bytes());
    a.extend_from_slice(&kind.to_ne_bytes());
    a.extend_from_slice(payload);
    a.resize(a.len().next_multiple_of(4), 0);
    a
}

/// The attributes in `buf`: type (without its flags) and payload.
fn attrs(mut buf: &[u8]) -> Vec<(u16, &[u8])> {
    let mut out = Vec::new();
    while buf.len() >= 4 {
        let len = usize::from(u16::from_ne_bytes([buf[0], buf[1]]));
        let kind = u16::from_ne_bytes([buf[2], buf[3]]) & 0x3fff;
        if len < 4 || len > buf.len() {
            break;
        }
        out.push((kind, &buf[4..len]));
        buf = &buf[len.next_multiple_of(4).min(buf.len())..];
    }
    out
}

#[allow(unsafe_code)]
fn setsockopt<T>(fd: &OwnedFd, option: libc::c_int, value: &T) -> io::Result<()> {
    let size = libc::socklen_t::try_from(std::mem::size_of::<T>()).unwrap_or(0);
    // SAFETY: `value` is alive for the call, with its size.
    let rc = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            option,
            std::ptr::from_ref(value).cast(),
            size,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[allow(unsafe_code)]
fn send(fd: &OwnedFd, msg: &[u8]) -> io::Result<()> {
    // SAFETY: `msg` is alive for the call, with its length.
    let n = unsafe { libc::send(fd.as_raw_fd(), msg.as_ptr().cast(), msg.len(), 0) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// A connection to cut: its original tuple (the device, the destination,
/// their ports; for ICMP the echo identifier as `sport`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Conn {
    pub proto: u8,
    pub src: IpAddr,
    pub dst: IpAddr,
    pub sport: u16,
    pub dport: u16,
}

/// Deletes `conns` from connection tracking (and so from the flow table of
/// the fast path): their next packets go through the table of the check,
/// which refuses them. Blocking (each answer may take seconds): off the
/// runtime's threads. How many went, and the first error of the others.
pub fn cut(conns: &[Conn]) -> (usize, Option<io::Error>) {
    super::netlink_breakout::delete_check_conns(conns)
}

/// Writes the table of the check anew (see [`crate::fwcheck::nft_script`]).
pub async fn apply_table(script: &str) -> SysResult<()> {
    super::nft_ip::apply_script("apply the nftables table of the breakout check", script).await
}

/// Puts verdicts into the sets of the table (see
/// [`crate::fwcheck::verdict_script`]).
pub async fn apply_verdicts(script: &str) -> SysResult<()> {
    if script.is_empty() {
        return Ok(());
    }
    super::nft_ip::apply_script("put verdicts of the breakout check", script).await
}

/// True while the table of the check is there (a `nft flush ruleset` of
/// someone else takes it away).
pub async fn table_there() -> SysResult<bool> {
    parse_table(&super::nft_ip::list_tables().await?)
}

/// [`table_there`], from the output of `nft -j list tables`.
fn parse_table(json: &str) -> SysResult<bool> {
    let value = super::nft::read_json("list nftables tables", json)?;
    let tables = value.get("nftables").and_then(|n| n.as_array());
    Ok(tables
        .into_iter()
        .flatten()
        .filter_map(|object| object.get("table"))
        .any(|t| {
            let is = |what: &str, value: &str| t.get(what).and_then(|v| v.as_str()) == Some(value);
            is("family", "inet") && is("name", crate::fwcheck::TABLE)
        }))
}

/// Removes the table of the check (also when there is none).
pub async fn delete_table() -> SysResult<()> {
    super::nft_ip::apply_script(
        "delete the nftables table of the breakout check",
        &crate::fwcheck::delete_script(),
    )
    .await
}

/// An error of the check's kernel side as the status says it.
pub fn error(what: &str, e: &io::Error) -> SysError {
    SysError::new(what, e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_configuration_names_its_group_once() {
        let m = config_message(0x5748, &attr(NFULA_CFG_CMD, &[NFULNL_CFG_CMD_BIND]));
        // The length the header gives is the message's.
        assert_eq!(
            u32::from_ne_bytes([m[0], m[1], m[2], m[3]]) as usize,
            m.len()
        );
        // nfgenmsg: AF_UNSPEC, version 0, the group (big endian), then the
        // command.
        assert_eq!(&m[16..20], &[0, 0, 0x57, 0x48]);
        assert_eq!(&m[20..25], &[5, 0, 1, 0, 1]);
    }

    #[test]
    fn a_reported_packet_has_its_router_mac_and_packet() {
        let packet = [0x45u8, 0, 0, 20];
        let mut hw = 6u16.to_be_bytes().to_vec();
        hw.extend_from_slice(&[0, 0, 2, 0, 0, 0, 0, 3, 0, 0]);
        let body = [
            attr(NFULA_IFINDEX_INDEV, &7u32.to_be_bytes()),
            attr(NFULA_HWADDR, &hw),
            attr(NFULA_PAYLOAD, &packet),
        ]
        .concat();
        let message = |body: &[u8]| {
            let mut m = header(NFULNL_MSG_PACKET, 0, body.len());
            m.extend_from_slice(&[0, 0]);
            m.extend_from_slice(body);
            m
        };
        let logged = Logged {
            indev: 7,
            hwaddr: Some([2, 0, 0, 0, 0, 3]),
            packet: packet.to_vec(),
            again: false,
        };
        assert_eq!(parse_packets(&message(&body)), vec![logged.clone()]);
        // One to a blocked destination has the prefix.
        let body = [body, attr(NFULA_PREFIX, b"again\0")].concat();
        assert_eq!(
            parse_packets(&message(&body)),
            vec![Logged {
                again: true,
                ..logged
            }]
        );
    }

    #[test]
    fn the_table_is_found_among_the_others() {
        let list = |name: &str| {
            format!(
                r#"{{"nftables": [{{"metainfo": {{"json_schema_version": 1}}}},
                {{"table": {{"family": "inet", "name": "{name}", "handle": 4}}}}]}}"#
            )
        };
        assert!(parse_table(&list("wanderlan-fwcheck")).unwrap());
        assert!(!parse_table(&list("wanderlan-breakout")).unwrap());
        assert!(parse_table("").is_err());
    }
}
