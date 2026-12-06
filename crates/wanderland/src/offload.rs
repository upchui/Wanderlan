//! What the network cards take over of the tunnel packets (`wanderlan
//! perf`), per interface they leave by: whether the cards below it segment
//! them (tunnel TSO) and know the tunnel port (their UDP tunnel port table:
//! inner checksums and RSS by the inner flows), or why nothing applies (a
//! VPN, a small board, a VM whose host does not offer it).
//!
//! The features come from the ethtool ioctls (`ETHTOOL_GSSET_INFO`,
//! `ETHTOOL_GSTRINGS`, `ETHTOOL_GFEATURES`; no capability needed), the port
//! tables from ethtool's generic netlink (`ETHTOOL_MSG_TUNNEL_INFO_GET`),
//! both by hand. Every VXLAN socket announces its port to the cards that
//! keep such a table (ice, i40e, mlx5, some ixgbe): wanderlan has nothing to
//! set, only to look. The daemon looks too, for the outer UDP checksum of
//! the tunnels ([`outer_csum`]).

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::path::Path;

use wanderlan_core::api::{Finding, FindingLevel, Offloads};
use wanderlan_core::sys::ARPHRD_ETHER;

use crate::tuning;

const NET: &str = "/sys/class/net";

/// The type of a PPP interface (`ARPHRD_PPP`).
const ARPHRD_PPP: u16 = 512;
/// The driver of a VM's virtio network device.
const VIRTIO: &str = "virtio_net";

// The features (`ethtool -k`, `net/ethtool/common.c`).
/// Segments tunnel packets.
const TUNNEL_TSO: &str = "tx-udp_tnl-segmentation";
/// Segments tunnel packets with an outer UDP checksum.
const TUNNEL_CSUM_TSO: &str = "tx-udp_tnl-csum-segmentation";
/// Keeps a table of the UDP tunnel ports.
const PORT_OFFLOAD: &str = "rx-udp_tunnel-port-offload";
/// Checks the checksums of what comes in.
const RX_CSUM: &str = "rx-checksum";

// The ethtool ioctl (`linux/sockios.h`, `linux/ethtool.h`).
const SIOCETHTOOL: u32 = 0x8946;
const ETHTOOL_GSTRINGS: u32 = 0x1b;
const ETHTOOL_GSSET_INFO: u32 = 0x37;
const ETHTOOL_GFEATURES: u32 = 0x3a;
const ETH_SS_FEATURES: u32 = 4;
const ETH_GSTRING_LEN: usize = 32;
const IFNAMSIZ: usize = 16;

// Generic netlink (`linux/netlink.h`, `linux/genetlink.h`) and the family
// of ethtool (`linux/ethtool_netlink_generated.h`).
const NLMSG_HDRLEN: usize = 16;
const GENL_HDRLEN: usize = 4;
const NLM_F_REQUEST: u16 = 0x01;
const NLMSG_ERROR: u16 = 0x2;
const NLMSG_MIN_TYPE: u16 = 0x10;
const NLA_F_NESTED: u16 = 1 << 15;
/// Without `NLA_F_NESTED` and `NLA_F_NET_BYTEORDER`.
const NLA_TYPE_MASK: u16 = 0x3fff;
const GENL_ID_CTRL: u16 = NLMSG_MIN_TYPE;
const CTRL_CMD_GETFAMILY: u8 = 3;
const CTRL_ATTR_FAMILY_ID: u16 = 1;
const CTRL_ATTR_FAMILY_NAME: u16 = 2;
const ETHTOOL_MSG_TUNNEL_INFO_GET: u8 = 28;
const ETHTOOL_A_HEADER_DEV_NAME: u16 = 2;
const ETHTOOL_A_TUNNEL_INFO_HEADER: u16 = 1;
const ETHTOOL_A_TUNNEL_INFO_UDP_PORTS: u16 = 2;
const ETHTOOL_A_TUNNEL_UDP_TABLE: u16 = 1;
const ETHTOOL_A_TUNNEL_UDP_TABLE_ENTRY: u16 = 3;
const ETHTOOL_A_TUNNEL_UDP_ENTRY_PORT: u16 = 1;
const ETHTOOL_A_TUNNEL_UDP_ENTRY_TYPE: u16 = 2;
/// `ETHTOOL_UDP_TUNNEL_TYPE_VXLAN`.
const UDP_TUNNEL_VXLAN: u32 = 0;

/// One feature of an interface.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Feature {
    /// The driver offers it (`ethtool -k` without `[fixed]`).
    pub available: bool,
    /// It is asked for (on unless switched off by hand). On a VLAN
    /// interface, bond or bridge, a feature asked for but not on is one the
    /// cards below lack (`off [requested on]`).
    pub requested: bool,
    /// It is on.
    pub active: bool,
}

/// The features of an interface, by name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Features(BTreeMap<String, Feature>);

impl Features {
    /// From the names of the features (`ETH_SS_FEATURES`) and the blocks of
    /// `ETHTOOL_GFEATURES` (available, requested, active, never_changed;
    /// feature `i` is bit `i % 32` of block `i / 32`).
    fn parse(names: Vec<String>, blocks: &[u8]) -> Self {
        Self(
            names
                .into_iter()
                .enumerate()
                .filter_map(|(i, name)| {
                    let at = i / 32 * 16;
                    let (available, requested, active) = (
                        u32_at(blocks, at)?,
                        u32_at(blocks, at + 4)?,
                        u32_at(blocks, at + 8)?,
                    );
                    let bit = 1u32 << (i % 32);
                    let feature = Feature {
                        available: available & bit != 0,
                        requested: requested & bit != 0,
                        active: active & bit != 0,
                    };
                    Some((name, feature))
                })
                .collect(),
        )
    }

    /// Feature `name` (neither offered nor on where the kernel does not
    /// know it).
    pub fn get(&self, name: &str) -> Feature {
        self.0.get(name).copied().unwrap_or_default()
    }
}

/// What one network card takes over.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Nic {
    /// Its interface.
    pub name: String,
    /// Its driver (`ice`, `virtio_net`).
    pub driver: Option<String>,
    /// It segments tunnel packets (`tx-udp_tnl-segmentation`).
    pub tunnel_tso: Feature,
    /// Also with an outer UDP checksum (`tx-udp_tnl-csum-segmentation`).
    pub tunnel_csum_tso: Feature,
    /// It keeps a table of the tunnel ports (`rx-udp_tunnel-port-offload`).
    pub port_offload: Feature,
    /// It checks the checksums of what comes in (`rx-checksum`).
    pub rx_csum: bool,
    /// The ports in its tables, with their type (`ethtool --show-tunnels`),
    /// or why they cannot be told; `None`: it has no table, or does not
    /// use it.
    pub ports: Option<Result<Vec<(u16, u32)>, String>>,
    /// Its receive queues.
    pub rx_queues: Option<u32>,
    /// Why its features cannot be read.
    pub error: Option<String>,
}

/// What an interface the tunnel packets leave by is, as far as offloads go.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    /// A VPN or another interface without a network card: its driver
    /// (`wireguard`, `tun`, `ppp`; empty where not known) and whether it
    /// carries IP packets (all but a tap device).
    Vpn { driver: String, l3: bool },
    /// Ethernet without a network card of this box below it (a veth or
    /// macvlan of a container).
    Virtual,
    /// The network cards below it: itself, or those below a VLAN
    /// interface, bond or bridge.
    Nics(Vec<Nic>),
}

/// An interface the tunnel packets leave by, with what decides its
/// offloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Underlay {
    /// The interface.
    pub interface: String,
    /// The peers whose tunnels leave by it.
    pub peers: Vec<String>,
    /// What it is.
    pub kind: Kind,
    /// Above the cards (a VLAN interface, bond or bridge): its own tunnel
    /// segmentation, which a VLAN interface passes on only where the card
    /// offers it for VLANs. `None`: the interface is the card.
    pub upper_tso: Option<Feature>,
}

/// The driver of interface `name` (`virtio_net` in a VM); none for an
/// interface without a device (veth, bridge, VPN).
pub fn driver(name: &str) -> Option<String> {
    std::fs::read_link(format!("{NET}/{name}/device/driver"))
        .ok()?
        .file_name()?
        .to_str()
        .map(String::from)
}

/// The version of the running kernel (major, minor).
pub fn kernel() -> Option<(u32, u32)> {
    version(&std::fs::read_to_string("/proc/sys/kernel/osrelease").ok()?)
}

/// (6, 12) of `6.12.57+deb13-amd64`.
fn version(release: &str) -> Option<(u32, u32)> {
    let mut parts = release.trim().split('.');
    let mut number = || -> Option<u32> {
        let part = parts.next()?;
        let end = part
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(part.len());
        part[..end].parse().ok()
    };
    Some((number()?, number()?))
}

/// What decides the offloads of the interfaces in `underlay` (interface →
/// the peers whose tunnels leave by it), as read now. Blocks briefly (up to
/// a second per card that does not answer).
pub fn gather(underlay: &BTreeMap<String, Vec<String>>) -> Vec<Underlay> {
    underlay
        .iter()
        .filter_map(|(interface, peers)| {
            let kind = kind(interface)?;
            let upper_tso = match &kind {
                Kind::Nics(nics) if !(nics.len() == 1 && nics[0].name == *interface) => {
                    features(interface).ok().map(|f| f.get(TUNNEL_TSO))
                }
                _ => None,
            };
            Some(Underlay {
                interface: interface.clone(),
                peers: peers.clone(),
                kind,
                upper_tso,
            })
        })
        .collect()
}

/// What interface `dev` is (none: it is gone).
fn kind(dev: &str) -> Option<Kind> {
    let read = |file: &str| std::fs::read_to_string(format!("{NET}/{dev}/{file}"));
    let link_type: u16 = read("type").ok()?.trim().parse().ok()?;
    let uevent = read("uevent").unwrap_or_default();
    let devtype = uevent
        .lines()
        .find_map(|l| l.strip_prefix("DEVTYPE="))
        .unwrap_or_default();
    let tun = Path::new(&format!("{NET}/{dev}/tun_flags")).exists();
    let ethernet = link_type == ARPHRD_ETHER;
    if devtype == "wireguard" || tun || !ethernet {
        let driver = if devtype == "wireguard" {
            "wireguard"
        } else if tun {
            "tun"
        } else if link_type == ARPHRD_PPP {
            "ppp"
        } else {
            devtype
        };
        return Some(Kind::Vpn {
            driver: driver.to_string(),
            l3: !ethernet,
        });
    }
    let nics = nics_below(dev);
    Some(if nics.is_empty() {
        Kind::Virtual
    } else {
        Kind::Nics(nics.iter().map(|n| nic(n)).collect())
    })
}

/// The network cards below `dev` (those with a device in `/sys`): itself,
/// those below a VLAN interface or bond (`tuning::real_nics`), and the ports
/// of a bridge that are cards (or bonds and VLAN interfaces of cards).
pub fn nics_below(dev: &str) -> Vec<String> {
    let mut out: Vec<String> = tuning::real_nics(dev)
        .into_iter()
        .flat_map(|n| match std::fs::read_dir(format!("{NET}/{n}/brif")) {
            Ok(ports) => ports
                .filter_map(Result::ok)
                .flat_map(|p| tuning::real_nics(&p.file_name().to_string_lossy()))
                .collect(),
            Err(_) => vec![n],
        })
        .filter(|n| Path::new(&format!("{NET}/{n}/device")).exists())
        .collect();
    out.sort();
    out.dedup();
    out
}

/// What card `name` takes over, as read now.
fn nic(name: &str) -> Nic {
    let mut nic = Nic {
        name: name.to_string(),
        driver: driver(name),
        rx_queues: tuning::rx_queues(name)
            .ok()
            .map(|q| u32::try_from(q.len()).unwrap_or(u32::MAX)),
        ..Nic::default()
    };
    match features(name) {
        Ok(f) => {
            nic.tunnel_tso = f.get(TUNNEL_TSO);
            nic.tunnel_csum_tso = f.get(TUNNEL_CSUM_TSO);
            nic.port_offload = f.get(PORT_OFFLOAD);
            nic.rx_csum = f.get(RX_CSUM).active;
            if nic.port_offload.active {
                nic.ports = tunnel_ports(name).transpose();
            }
        }
        Err(e) => nic.error = Some(e),
    }
    nic
}

/// The features of interface `dev` (`ethtool -k`).
pub fn features(dev: &str) -> Result<Features, String> {
    let socket = socket(libc::AF_INET, libc::SOCK_DGRAM, 0).map_err(|e| format!("socket: {e}"))?;
    let call = |buf: &mut [u8], what: &str| {
        ethtool(&socket, dev, buf).map_err(|e| format!("{what} of {dev}: {e}"))
    };
    // struct ethtool_sset_info: cmd, reserved, sset_mask (u64), then a u32
    // per set asked for.
    let mut info = [0u8; 24];
    put_u32(&mut info, 0, ETHTOOL_GSSET_INFO);
    info[8..16].copy_from_slice(&(1u64 << ETH_SS_FEATURES).to_ne_bytes());
    call(&mut info, "ETHTOOL_GSSET_INFO")?;
    let count = match (u64_at(&info, 8), u32_at(&info, 16)) {
        (Some(mask), Some(count)) if mask & (1 << ETH_SS_FEATURES) != 0 => count,
        _ => return Err(format!("{dev} names no features")),
    };
    // A fixed number per kernel (`NETDEV_FEATURE_COUNT`), well below this.
    let count = count.min(4096);
    let n = usize::try_from(count).unwrap_or(0);
    // struct ethtool_gstrings: cmd, string_set, len, then ETH_GSTRING_LEN
    // bytes per string.
    let mut names = vec![0u8; 12 + n * ETH_GSTRING_LEN];
    put_u32(&mut names, 0, ETHTOOL_GSTRINGS);
    put_u32(&mut names, 4, ETH_SS_FEATURES);
    put_u32(&mut names, 8, count);
    call(&mut names, "ETHTOOL_GSTRINGS")?;
    // struct ethtool_gfeatures: cmd, size (in blocks of 32 features), then
    // per block available, requested, active, never_changed.
    let blocks = count.div_ceil(32);
    let mut state = vec![0u8; 8 + usize::try_from(blocks).unwrap_or(0) * 16];
    put_u32(&mut state, 0, ETHTOOL_GFEATURES);
    put_u32(&mut state, 4, blocks);
    call(&mut state, "ETHTOOL_GFEATURES")?;
    Ok(Features::parse(strings(&names[12..]), &state[8..]))
}

/// Whether cards segment tunnel packets, without and with an outer UDP
/// checksum (`cards`: per card `tx-udp_tnl-segmentation` and
/// `tx-udp_tnl-csum-segmentation`): all of them do, and the interface above
/// them passes it on (`upper`: its `tx-udp_tnl-segmentation`; `None`: the
/// interface is the card).
fn segmentation(cards: &[(Feature, Feature)], upper: Option<Feature>) -> (bool, bool) {
    let passed = upper.is_none_or(|f| f.active);
    let all =
        |f: fn(&(Feature, Feature)) -> bool| passed && !cards.is_empty() && cards.iter().all(f);
    (all(|c| c.0.active), all(|c| c.1.active))
}

/// True where cards segment tunnel packets only without an outer UDP
/// checksum ([`segmentation`]): wanderlan leaves the checksum off on the
/// tunnels through them, which keeps the segmenting in the cards (with
/// the checksum the CPU would segment).
pub fn plain_tso_only(cards: &[(Feature, Feature)], upper: Option<Feature>) -> bool {
    let (tso, csum_tso) = segmentation(cards, upper);
    tso && !csum_tso
}

/// Whether the tunnels that leave by Ethernet interface `dev` carry an outer
/// UDP checksum: yes, unless the cards below it segment tunnel packets only
/// without one ([`plain_tso_only`]), as read now; yes where that cannot be
/// read.
pub fn outer_csum(dev: &str) -> bool {
    let nics = nics_below(dev);
    if nics.is_empty() {
        return true;
    }
    let read = |name: &str| features(name).map(|f| (f.get(TUNNEL_TSO), f.get(TUNNEL_CSUM_TSO)));
    let Ok(cards) = nics.iter().map(|n| read(n)).collect::<Result<Vec<_>, _>>() else {
        return true;
    };
    let upper = if nics.len() == 1 && nics[0] == dev {
        None
    } else {
        match read(dev) {
            Ok((tso, _)) => Some(tso),
            Err(_) => return true,
        }
    };
    !plain_tso_only(&cards, upper)
}

/// The strings of `ETHTOOL_GSTRINGS`: [`ETH_GSTRING_LEN`] bytes each, up to
/// the first NUL.
fn strings(data: &[u8]) -> Vec<String> {
    data.as_chunks::<ETH_GSTRING_LEN>()
        .0
        .iter()
        .map(|s| {
            let end = s.iter().position(|b| *b == 0).unwrap_or(s.len());
            String::from_utf8_lossy(&s[..end]).into_owned()
        })
        .collect()
}

/// `SIOCETHTOOL` on interface `dev` with the command in `buf` (its first
/// word); the kernel writes its answer into `buf`, no more than the command
/// in it asks for.
#[allow(unsafe_code)]
fn ethtool(socket: &OwnedFd, dev: &str, buf: &mut [u8]) -> io::Result<()> {
    /// `struct ifreq`: the name, then `ifr_data`; the rest of its union,
    /// generously.
    #[repr(C)]
    struct IfReq {
        name: [u8; IFNAMSIZ],
        data: *mut libc::c_void,
        rest: [u8; 32],
    }
    if dev.len() >= IFNAMSIZ {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut req = IfReq {
        name: [0; IFNAMSIZ],
        data: buf.as_mut_ptr().cast(),
        rest: [0; 32],
    };
    req.name[..dev.len()].copy_from_slice(dev.as_bytes());
    // SAFETY: `req` is a `struct ifreq` (larger than the kernel's) pointing
    // to `buf`; both live for the call, and the kernel writes no more into
    // `buf` than the command in it asks for, which its callers size it for.
    let rc = unsafe { libc::ioctl(socket.as_raw_fd(), SIOCETHTOOL as _, &raw mut req) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// The UDP ports in the tunnel port tables of card `dev`, with their type
/// (`ethtool --show-tunnels`); `None`: it has no table (the kernel answers
/// EOPNOTSUPP).
pub fn tunnel_ports(dev: &str) -> Result<Option<Vec<(u16, u32)>>, String> {
    let socket = netlink().map_err(|e| format!("generic netlink: {e}"))?;
    let family = family(&socket, "ethtool")?;
    let mut header = Vec::new();
    put_attr(&mut header, ETHTOOL_A_HEADER_DEV_NAME, &nul_terminated(dev));
    let mut attrs = Vec::new();
    put_attr(
        &mut attrs,
        ETHTOOL_A_TUNNEL_INFO_HEADER | NLA_F_NESTED,
        &header,
    );
    let request = request(family, ETHTOOL_MSG_TUNNEL_INFO_GET, 2, &attrs);
    match exchange(&socket, &request, 2) {
        Ok(reply) => Ok(Some(udp_ports(&reply))),
        Err(e) if e.raw_os_error() == Some(libc::EOPNOTSUPP) => Ok(None),
        Err(e) => Err(format!("ETHTOOL_MSG_TUNNEL_INFO_GET: {e}")),
    }
}

/// The id of generic netlink family `name`.
fn family(socket: &OwnedFd, name: &str) -> Result<u16, String> {
    let mut attrs = Vec::new();
    put_attr(&mut attrs, CTRL_ATTR_FAMILY_NAME, &nul_terminated(name));
    let request = request(GENL_ID_CTRL, CTRL_CMD_GETFAMILY, 1, &attrs);
    let reply =
        exchange(socket, &request, 1).map_err(|e| format!("generic netlink family {name}: {e}"))?;
    attributes(&reply)
        .into_iter()
        .find(|(kind, _)| *kind == CTRL_ATTR_FAMILY_ID)
        .and_then(|(_, id)| Some(u16::from_ne_bytes(id.get(..2)?.try_into().ok()?)))
        .ok_or_else(|| format!("generic netlink family {name}: no id"))
}

/// The ports in the attributes of a reply to `ETHTOOL_MSG_TUNNEL_INFO_GET`
/// (the ports, the tables in them, the entries in those), with their type.
fn udp_ports(reply: &[u8]) -> Vec<(u16, u32)> {
    let nested = |buf: &[u8], kind: u16| -> Vec<Vec<u8>> {
        attributes(buf)
            .into_iter()
            .filter(|(k, _)| *k == kind)
            .map(|(_, payload)| payload.to_vec())
            .collect()
    };
    let mut out = Vec::new();
    for ports in nested(reply, ETHTOOL_A_TUNNEL_INFO_UDP_PORTS) {
        for table in nested(&ports, ETHTOOL_A_TUNNEL_UDP_TABLE) {
            for entry in nested(&table, ETHTOOL_A_TUNNEL_UDP_TABLE_ENTRY) {
                let (mut port, mut kind) = (None, None);
                for (k, payload) in attributes(&entry) {
                    match k {
                        ETHTOOL_A_TUNNEL_UDP_ENTRY_PORT => {
                            port = payload.get(..2).map(|b| u16::from_be_bytes([b[0], b[1]]));
                        }
                        ETHTOOL_A_TUNNEL_UDP_ENTRY_TYPE => kind = u32_at(payload, 0),
                        _ => {}
                    }
                }
                if let (Some(port), Some(kind)) = (port, kind) {
                    out.push((port, kind));
                }
            }
        }
    }
    out
}

/// A socket of `domain`, closed on exec.
#[allow(unsafe_code)]
fn socket(domain: libc::c_int, kind: libc::c_int, protocol: libc::c_int) -> io::Result<OwnedFd> {
    // SAFETY: a plain call; the result is checked.
    let fd = unsafe { libc::socket(domain, kind | libc::SOCK_CLOEXEC, protocol) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` was just opened and nothing else owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// A generic netlink socket that waits at most a second for an answer.
#[allow(unsafe_code)]
fn netlink() -> io::Result<OwnedFd> {
    let socket = socket(libc::AF_NETLINK, libc::SOCK_RAW, libc::NETLINK_GENERIC)?;
    let timeout = libc::timeval {
        tv_sec: 1,
        tv_usec: 0,
    };
    let len = libc::socklen_t::try_from(std::mem::size_of::<libc::timeval>())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    // SAFETY: `timeout` lives for the call and `len` is its size.
    let rc = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&raw const timeout).cast(),
            len,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(socket)
}

/// Sends `request` (sequence number `seq`) and returns the attributes of the
/// answer, or the error the kernel answered with.
#[allow(unsafe_code)]
fn exchange(socket: &OwnedFd, request: &[u8], seq: u32) -> io::Result<Vec<u8>> {
    // SAFETY: `request` lives for the call, with its length.
    let sent = unsafe {
        libc::send(
            socket.as_raw_fd(),
            request.as_ptr().cast(),
            request.len(),
            0,
        )
    };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut buf = vec![0u8; 32 * 1024];
    // On a socket of its own nothing else comes; a stray message is
    // skipped a few times.
    for _ in 0..4 {
        // SAFETY: `buf` lives for the call, with its length.
        let n = unsafe { libc::recv(socket.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
        let n = usize::try_from(n).map_err(|_| io::Error::last_os_error())?;
        match answer(&buf[..n], seq) {
            Some(Ok(attrs)) => return Ok(attrs.to_vec()),
            Some(Err(errno)) => return Err(io::Error::from_raw_os_error(errno)),
            None => {}
        }
    }
    Err(io::Error::new(io::ErrorKind::InvalidData, "no answer"))
}

/// A generic netlink request: command `cmd` of family `family` with the
/// attributes `attrs`.
fn request(family: u16, cmd: u8, seq: u32, attrs: &[u8]) -> Vec<u8> {
    let len = NLMSG_HDRLEN + GENL_HDRLEN + attrs.len();
    let mut out = Vec::with_capacity(len);
    out.extend_from_slice(&u32::try_from(len).unwrap_or(u32::MAX).to_ne_bytes());
    out.extend_from_slice(&family.to_ne_bytes());
    out.extend_from_slice(&NLM_F_REQUEST.to_ne_bytes());
    out.extend_from_slice(&seq.to_ne_bytes());
    out.extend_from_slice(&0u32.to_ne_bytes());
    // struct genlmsghdr: cmd, version, reserved.
    out.extend_from_slice(&[cmd, 1, 0, 0]);
    out.extend_from_slice(attrs);
    out
}

/// Appends attribute `kind` with `payload`, padded to 4 bytes.
fn put_attr(out: &mut Vec<u8>, kind: u16, payload: &[u8]) {
    let len = u16::try_from(4 + payload.len()).unwrap_or(u16::MAX);
    out.extend_from_slice(&len.to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(payload);
    out.resize(out.len().next_multiple_of(4), 0);
}

/// `name` with a NUL at the end.
fn nul_terminated(name: &str) -> Vec<u8> {
    let mut out = name.as_bytes().to_vec();
    out.push(0);
    out
}

/// The answer to request `seq` among the messages in `buf`: the attributes
/// of the reply, or the error (an errno) the kernel answered with; `None`:
/// not among them.
fn answer(buf: &[u8], seq: u32) -> Option<Result<&[u8], i32>> {
    let mut rest = buf;
    while rest.len() >= NLMSG_HDRLEN {
        let len = usize::try_from(u32_at(rest, 0)?).ok()?;
        if len < NLMSG_HDRLEN || len > rest.len() {
            return None;
        }
        let kind = u16::from_ne_bytes([rest[4], rest[5]]);
        let payload = &rest[NLMSG_HDRLEN..len];
        if u32_at(rest, 8) == Some(seq) {
            match kind {
                // Zero: an acknowledgement.
                NLMSG_ERROR => match i32::from_ne_bytes(payload.get(..4)?.try_into().ok()?) {
                    0 => {}
                    code => return Some(Err(-code)),
                },
                kind if kind >= NLMSG_MIN_TYPE => return Some(Ok(payload.get(GENL_HDRLEN..)?)),
                _ => {}
            }
        }
        rest = &rest[len.next_multiple_of(4).min(rest.len())..];
    }
    None
}

/// The attributes in `buf`: type (without the flags) and payload.
fn attributes(buf: &[u8]) -> Vec<(u16, &[u8])> {
    let mut out = Vec::new();
    let mut rest = buf;
    while rest.len() >= 4 {
        let len = usize::from(u16::from_ne_bytes([rest[0], rest[1]]));
        if len < 4 || len > rest.len() {
            break;
        }
        let kind = u16::from_ne_bytes([rest[2], rest[3]]) & NLA_TYPE_MASK;
        out.push((kind, &rest[4..len]));
        rest = &rest[len.next_multiple_of(4).min(rest.len())..];
    }
    out
}

fn u32_at(buf: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(buf.get(at..at + 4)?.try_into().ok()?))
}

fn u64_at(buf: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_ne_bytes(buf.get(at..at + 8)?.try_into().ok()?))
}

fn put_u32(buf: &mut [u8], at: usize, value: u32) {
    buf[at..at + 4].copy_from_slice(&value.to_ne_bytes());
}

/// What the cards below an interface take over together.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Merged {
    tunnel_tso: bool,
    tunnel_csum_tso: bool,
    /// The tunnel port is in their tables (see [`Offloads::port_known`]).
    port_known: Option<bool>,
    rx_csum: bool,
    /// The fewest.
    rx_queues: Option<u32>,
}

impl Merged {
    fn of(nics: &[Nic], upper_tso: Option<Feature>, port: u16) -> Self {
        let all = |f: fn(&Nic) -> bool| !nics.is_empty() && nics.iter().all(f);
        let (tunnel_tso, tunnel_csum_tso) = segmentation(&segmenting(nics), upper_tso);
        let known: Vec<Option<bool>> = nics
            .iter()
            .filter_map(|n| match &n.ports {
                Some(Ok(ports)) => Some(Some(ports.contains(&(port, UDP_TUNNEL_VXLAN)))),
                Some(Err(_)) => Some(None),
                None => None,
            })
            .collect();
        let port_known = if known.contains(&Some(false)) {
            Some(false)
        } else if !known.is_empty() && known.iter().all(|k| *k == Some(true)) {
            Some(true)
        } else {
            None
        };
        Self {
            tunnel_tso,
            tunnel_csum_tso,
            port_known,
            rx_csum: all(|n| n.rx_csum),
            rx_queues: nics.iter().filter_map(|n| n.rx_queues).min(),
        }
    }
}

/// What [`segmentation`] looks at of `nics`.
fn segmenting(nics: &[Nic]) -> Vec<(Feature, Feature)> {
    nics.iter()
        .map(|n| (n.tunnel_tso, n.tunnel_csum_tso))
        .collect()
}

/// The drivers of `nics`, each once.
fn drivers(nics: &[Nic]) -> Option<String> {
    let set: BTreeSet<&str> = nics.iter().filter_map(|n| n.driver.as_deref()).collect();
    (!set.is_empty()).then(|| set.into_iter().collect::<Vec<_>>().join(", "))
}

/// For `perf --json`: what the cards take over, per interface.
pub fn summary(underlays: &[Underlay], port: u16) -> Vec<Offloads> {
    underlays
        .iter()
        .map(|u| {
            let mut out = Offloads {
                interface: u.interface.clone(),
                peers: u.peers.clone(),
                ..Offloads::default()
            };
            match &u.kind {
                Kind::Vpn { driver, l3 } => {
                    out.driver = (!driver.is_empty()).then(|| driver.clone());
                    out.l3 = *l3;
                }
                Kind::Virtual => {}
                Kind::Nics(nics) => {
                    let m = Merged::of(nics, u.upper_tso, port);
                    out.driver = drivers(nics);
                    out.tunnel_tso = m.tunnel_tso;
                    out.tunnel_csum_tso = m.tunnel_csum_tso;
                    out.port_known = m.port_known;
                    out.rx_queues = m.rx_queues;
                }
            }
            out
        })
        .collect()
}

/// `"a", "b", "c" and 2 more`.
fn peer_names(peers: &[String]) -> String {
    let quoted: Vec<String> = peers.iter().take(3).map(|p| format!("\"{p}\"")).collect();
    match peers.len() {
        n if n > 3 => format!("{} and {} more", quoted.join(", "), n - 3),
        _ => quoted.join(", "),
    }
}

/// What the network cards take over of the tunnel packets, one finding per
/// interface they leave by (`port`: the tunnel port of this box, `kernel`:
/// its version), with advice only where it helps: where a plain tunnel
/// leaves by a card (`encrypted`: the peers whose tunnels run inside
/// WireGuard, which hands the card UDP datagrams, no VXLAN), as a hint
/// only where the tunnels it concerns carried traffic while watching
/// (`loaded`, of their peers: the plain ones where encrypted ones leave by
/// the card too).
pub fn findings(
    underlays: &[Underlay],
    kernel: Option<(u32, u32)>,
    port: u16,
    encrypted: &BTreeSet<String>,
    loaded: impl Fn(&[String]) -> bool,
) -> Vec<Finding> {
    let several = underlays.len() > 1;
    underlays
        .iter()
        .map(|u| {
            let label = |what: &str| {
                if several && !u.peers.is_empty() {
                    format!("{} ({what}; tunnels to {})", u.interface, peer_names(&u.peers))
                } else {
                    format!("{} ({what})", u.interface)
                }
            };
            let ok = |text: String| Finding {
                level: FindingLevel::Ok,
                text,
                fix: None,
            };
            match &u.kind {
                Kind::Vpn { driver, .. } if driver == "wireguard" => ok(format!(
                    "{}: no offload of a network card applies inside a VPN; WireGuard segments and checksums the tunnel packets in software and spreads its crypto over the cores",
                    label("WireGuard")
                )),
                Kind::Vpn { driver, l3 } => {
                    let what = match (driver.as_str(), l3) {
                        ("tun", true) => "a tun device",
                        ("tun", false) => "a tap device",
                        ("ppp", _) => "PPP",
                        ("", _) => "no Ethernet",
                        (other, _) => other,
                    };
                    ok(format!(
                        "{}: no offload of a network card applies inside a VPN; the VPN does the work in software",
                        label(what)
                    ))
                }
                Kind::Virtual => ok(format!(
                    "{}: offloads apply at the network card of the host, if at all",
                    label("no network card of this box below it")
                )),
                Kind::Nics(nics) => {
                    let drivers = drivers(nics).unwrap_or_else(|| "driver not known".into());
                    let what = if nics.len() == 1 && nics[0].name == u.interface {
                        drivers
                    } else {
                        let names: Vec<&str> = nics.iter().map(|n| n.name.as_str()).collect();
                        format!("{}: {drivers}", names.join(", "))
                    };
                    // Plain tunnels that are down count too: the advice
                    // holds whenever they run.
                    let plain: Vec<String> = u
                        .peers
                        .iter()
                        .filter(|p| !encrypted.contains(*p))
                        .cloned()
                        .collect();
                    if !u.peers.is_empty() && plain.is_empty() {
                        ok(format!(
                            "{}: carries only encrypted tunnels: WireGuard segments and checksums the tunnel packets before it encrypts them and hands the card single UDP datagrams (port {}) of at most its MTU; no tunnel offload of the card applies",
                            label(&what),
                            port.saturating_add(1)
                        ))
                    } else if plain.len() < u.peers.len() {
                        // The advice concerns the packets of the plain ones.
                        let label = format!(
                            "{} ({what}; plain tunnels to {})",
                            u.interface,
                            peer_names(&plain)
                        );
                        nics_finding(u, nics, &label, kernel, port, loaded(&plain))
                    } else {
                        nics_finding(u, nics, &label(&what), kernel, port, loaded(&u.peers))
                    }
                }
            }
        })
        .collect()
}

/// The finding of interface `u` with the cards `nics` below it; advice is
/// a hint only while the tunnels carry traffic (`loaded`), otherwise an ok
/// line with the same words.
fn nics_finding(
    u: &Underlay,
    nics: &[Nic],
    label: &str,
    kernel: Option<(u32, u32)>,
    port: u16,
    loaded: bool,
) -> Finding {
    if let Some((nic, error)) = nics.iter().find_map(|n| Some((n, n.error.as_ref()?))) {
        return Finding {
            level: FindingLevel::Hint,
            text: format!(
                "{label}: what {} takes over cannot be read: {error}",
                nic.name
            ),
            fix: None,
        };
    }
    let m = Merged::of(nics, u.upper_tso, port);
    let virtio = nics.iter().all(|n| n.driver.as_deref() == Some(VIRTIO));
    // What the cards do, and what keeps them from more (text, fix).
    let mut done: Vec<String> = Vec::new();
    let mut hints: Vec<(String, String)> = Vec::new();
    // Offered, but off: `ethtool -K` per card. Above them (a VLAN
    // interface, bond or bridge) only where it was switched off by hand and
    // the cards have it: one asked for but not on there is one the cards
    // lack, which no `ethtool -K` of it changes.
    let mut off: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for n in nics {
        for (feature, name) in [(n.tunnel_tso, TUNNEL_TSO), (n.port_offload, PORT_OFFLOAD)] {
            if feature.available && !feature.active {
                off.entry(&n.name).or_default().push(name);
            }
        }
    }
    if let Some(f) = u.upper_tso
        && f.available
        && !f.requested
        && !f.active
        && nics.iter().all(|n| n.tunnel_tso.active)
    {
        off.entry(&u.interface).or_default().push(TUNNEL_TSO);
    }
    // Over Ethernet the tunnels carry an outer UDP checksum, so the cards
    // segment their packets where they do so with one; where they segment
    // only without one, wanderlan leaves it off (`outer_csum`).
    let plain_only = plain_tso_only(&segmenting(nics), u.upper_tso);
    let segments = m.tunnel_csum_tso || plain_only;
    let version = kernel.map_or_else(
        || "this kernel".to_string(),
        |(a, b)| format!("Linux {a}.{b}"),
    );
    // 6.17 and 7.0 have UDP tunnel GSO for virtio, but not 86c51f0f2313
    // (no tunnel checksum offload for packets that are not segmented).
    let lacks_fix = matches!(kernel, Some((6, 17) | (7, 0)));
    let newer_kernel = "a kernel 6.18.y or 7.1+ (6.17 and 7.0 lack the fix for the checksums of virtio tunnel packets)";
    if segments {
        let mut text = if virtio {
            "the host segments the tunnel packets (`host-tunnel`)".to_string()
        } else {
            "the card segments tunnel packets".to_string()
        };
        if plain_only {
            text.push_str(
                " only without an outer UDP checksum, so wanderlan leaves the checksum off on its tunnels",
            );
        }
        done.push(text);
        if virtio && lacks_fix {
            hints.push((
                format!("{version} lacks the fix for the checksums of virtio tunnel packets"),
                newer_kernel.to_string(),
            ));
        }
    } else if virtio && nics.iter().all(|n| !n.tunnel_tso.available) {
        if kernel.is_some_and(|k| k >= (6, 17)) {
            hints.push((
                "the host does not offer to segment the tunnel packets of this VM (`host-tunnel`)"
                    .to_string(),
                format!(
                    "in Proxmox `host-tunnel=1` on the network device, QEMU machine type 10.2 or newer{}",
                    if lacks_fix {
                        format!("; {newer_kernel}")
                    } else {
                        String::new()
                    }
                ),
            ));
        } else {
            hints.push((
                format!(
                    "the host does not segment the tunnel packets of this VM: {version} cannot ask it to (virtio can from 6.17)"
                ),
                "a guest kernel 6.18.y or 7.1+ (Debian 13's 6.12 has none of it) and a host that offers `host-tunnel` (QEMU 10.2; in Proxmox `host-tunnel=1` on the network device)".to_string(),
            ));
        }
    } else if off.is_empty() {
        done.push(
            "no tunnel offloads: the CPU segments and checksums the tunnel packets, as on most small boards"
                .to_string(),
        );
    }
    if !off.is_empty() {
        let commands: Vec<String> = off
            .iter()
            .map(|(dev, features)| {
                let on: Vec<String> = features.iter().map(|f| format!("{f} on")).collect();
                format!("`ethtool -K {dev} {}`", on.join(" "))
            })
            .collect();
        hints.push((
            "tunnel offloads are offered but off".to_string(),
            commands.join("; "),
        ));
    }
    let tables: Vec<&str> = nics
        .iter()
        .filter(|n| matches!(n.ports, Some(Ok(_))))
        .map(|n| n.name.as_str())
        .collect();
    match m.port_known {
        Some(true) => {
            let text = format!(
                "{}spreads them over its queues by their inner flows (UDP {port} in its port table)",
                if m.rx_csum {
                    "checks their inner checksums and "
                } else {
                    ""
                }
            );
            // One sentence with the segmenting (unless that says more).
            match done.first_mut() {
                Some(first) if segments && !plain_only => *first = format!("{first}, {text}"),
                _ => done.push(format!("the card {text}")),
            }
        }
        Some(false) => hints.push((
            format!(
                "UDP {port} is not in the card's port table, so it neither checks the inner checksums nor spreads by the inner flows"
            ),
            tables
                .iter()
                .map(|t| format!("`ethtool --show-tunnels {t}`"))
                .collect::<Vec<_>>()
                .join(", ")
                + ": the table may be full (ports of other VXLAN or Geneve sockets)",
        )),
        None => {
            if let Some(e) = nics.iter().find_map(|n| n.ports.as_ref()?.as_ref().err()) {
                done.push(format!(
                    "whether UDP {port} is in the card's port table cannot be told ({e})"
                ));
            }
        }
    }
    let texts: Vec<&str> = done
        .iter()
        .map(String::as_str)
        .chain(hints.iter().map(|(t, _)| t.as_str()))
        .collect();
    let fixes: Vec<&str> = hints.iter().map(|(_, f)| f.as_str()).collect();
    Finding {
        level: if hints.is_empty() || !loaded {
            FindingLevel::Ok
        } else {
            FindingLevel::Hint
        },
        text: format!("{label}: {}", texts.join("; ")),
        fix: (!fixes.is_empty()).then(|| fixes.join("; ")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What `perf` says of the interfaces the tunnels leave by.
    #[test]
    fn the_offloads_are_explained_per_interface() {
        let on = Feature {
            available: true,
            requested: true,
            active: true,
        };
        let card = |driver: &str, tso: bool, ports: Option<Vec<(u16, u32)>>| Nic {
            name: "eth0".into(),
            driver: Some(driver.into()),
            tunnel_tso: if tso { on } else { Feature::default() },
            tunnel_csum_tso: if tso { on } else { Feature::default() },
            port_offload: if ports.is_some() {
                on
            } else {
                Feature::default()
            },
            rx_csum: true,
            ports: ports.map(Ok),
            rx_queues: Some(8),
            error: None,
        };
        let underlay = |interface: &str, kind: Kind| Underlay {
            interface: interface.into(),
            peers: vec!["a".into()],
            kind,
            upper_tso: None,
        };
        let wg = Kind::Vpn {
            driver: "wireguard".into(),
            l3: true,
        };
        let cases = [
            (
                "WireGuard",
                underlay("wg0", wg),
                (6, 12),
                FindingLevel::Ok,
                "wg0 (WireGuard): no offload of a network card applies inside a VPN; WireGuard segments and checksums the tunnel packets in software and spreads its crypto over the cores",
                None,
            ),
            (
                "a small board",
                underlay("eth0", Kind::Nics(vec![card("rk_gmac-dwmac", false, None)])),
                (6, 12),
                FindingLevel::Ok,
                "eth0 (rk_gmac-dwmac): no tunnel offloads: the CPU segments and checksums the tunnel packets, as on most small boards",
                None,
            ),
            (
                // A VLAN interface asks for them, the card below lacks them:
                // no `ethtool -K eth0.10`, which would change nothing.
                "a VLAN interface of a small board",
                Underlay {
                    upper_tso: Some(Feature {
                        available: true,
                        requested: true,
                        active: false,
                    }),
                    ..underlay("eth0.10", Kind::Nics(vec![card("bcmgenet", false, None)]))
                },
                (6, 12),
                FindingLevel::Ok,
                "eth0.10 (eth0: bcmgenet): no tunnel offloads: the CPU segments and checksums the tunnel packets, as on most small boards",
                None,
            ),
            (
                "a card that segments only without the outer checksum",
                underlay(
                    "eth0",
                    Kind::Nics(vec![Nic {
                        tunnel_csum_tso: Feature::default(),
                        ..card("ixgbe", true, None)
                    }]),
                ),
                (6, 12),
                FindingLevel::Ok,
                "eth0 (ixgbe): the card segments tunnel packets only without an outer UDP checksum, so wanderlan leaves the checksum off on its tunnels",
                None,
            ),
            (
                "ice that knows the port",
                underlay(
                    "eth0",
                    Kind::Nics(vec![card("ice", true, Some(vec![(4789, 0), (51822, 0)]))]),
                ),
                (6, 12),
                FindingLevel::Ok,
                "eth0 (ice): the card segments tunnel packets, checks their inner checksums and spreads them over its queues by their inner flows (UDP 51822 in its port table)",
                None,
            ),
            (
                "ice with a full table",
                underlay(
                    "eth0",
                    Kind::Nics(vec![card("ice", true, Some(vec![(4789, 0), (6081, 1)]))]),
                ),
                (6, 12),
                FindingLevel::Hint,
                "eth0 (ice): the card segments tunnel packets; UDP 51822 is not in the card's port table, so it neither checks the inner checksums nor spreads by the inner flows",
                Some(
                    "`ethtool --show-tunnels eth0`: the table may be full (ports of other VXLAN or Geneve sockets)",
                ),
            ),
            (
                "virtio on Debian 13",
                underlay("eth0", Kind::Nics(vec![card(VIRTIO, false, None)])),
                (6, 12),
                FindingLevel::Hint,
                "eth0 (virtio_net): the host does not segment the tunnel packets of this VM: Linux 6.12 cannot ask it to (virtio can from 6.17)",
                Some(
                    "a guest kernel 6.18.y or 7.1+ (Debian 13's 6.12 has none of it) and a host that offers `host-tunnel` (QEMU 10.2; in Proxmox `host-tunnel=1` on the network device)",
                ),
            ),
            (
                "virtio on 7.2 without host-tunnel",
                underlay("eth0", Kind::Nics(vec![card(VIRTIO, false, None)])),
                (7, 2),
                FindingLevel::Hint,
                "eth0 (virtio_net): the host does not offer to segment the tunnel packets of this VM (`host-tunnel`)",
                Some(
                    "in Proxmox `host-tunnel=1` on the network device, QEMU machine type 10.2 or newer",
                ),
            ),
        ];
        let none = BTreeSet::new();
        for (case, u, kernel, level, text, fix) in cases {
            let found = findings(std::slice::from_ref(&u), Some(kernel), 51822, &none, |_| {
                true
            });
            assert_eq!(found.len(), 1, "{case}");
            let f = &found[0];
            assert_eq!(
                (f.level, f.text.as_str(), f.fix.as_deref()),
                (level, text, fix),
                "{case}"
            );
        }
        // With several interfaces each names its peers; the summary for
        // `--json`.
        let both = [
            underlay(
                "wg0",
                Kind::Vpn {
                    driver: "wireguard".into(),
                    l3: true,
                },
            ),
            underlay(
                "eth0",
                Kind::Nics(vec![card("ice", true, Some(vec![(51822, 0)]))]),
            ),
        ];
        assert!(
            findings(&both, None, 51822, &none, |_| true)[1]
                .text
                .starts_with("eth0 (ice; tunnels to \"a\"): ")
        );
        // Only encrypted tunnels leave by a card: it gets WireGuard's UDP
        // datagrams, no VXLAN, and no advice.
        let encrypted: BTreeSet<String> = ["b".to_string()].into();
        let virtio = |peers: &[&str]| Underlay {
            peers: peers.iter().map(|p| (*p).to_string()).collect(),
            ..underlay("eth0", Kind::Nics(vec![card(VIRTIO, false, None)]))
        };
        let only = findings(&[virtio(&["b"])], Some((6, 12)), 51822, &encrypted, |_| {
            true
        });
        assert_eq!(
            (only[0].level, only[0].text.as_str(), only[0].fix.as_deref()),
            (
                FindingLevel::Ok,
                "eth0 (virtio_net): carries only encrypted tunnels: WireGuard segments and checksums the tunnel packets before it encrypts them and hands the card single UDP datagrams (port 51823) of at most its MTU; no tunnel offload of the card applies",
                None
            )
        );
        // A plain one beside it keeps the advice, which names it, as a hint
        // where the plain one carried traffic (not the encrypted one).
        let mixed = findings(
            &[virtio(&["a", "b"])],
            Some((6, 12)),
            51822,
            &encrypted,
            |peers| peers == ["a"],
        );
        assert_eq!(mixed[0].level, FindingLevel::Hint);
        assert!(
            mixed[0].text.starts_with(
                "eth0 (virtio_net; plain tunnels to \"a\"): the host does not segment"
            ),
            "{:?}",
            mixed[0]
        );
        assert!(
            mixed[0]
                .fix
                .as_deref()
                .is_some_and(|f| f.contains("`host-tunnel=1`")),
            "{:?}",
            mixed[0]
        );
        // Without traffic of the plain one the same words in an ok line,
        // however much the encrypted one carried.
        let idle = findings(
            &[virtio(&["a", "b"])],
            Some((6, 12)),
            51822,
            &encrypted,
            |peers| peers.iter().any(|p| p == "b"),
        );
        assert_eq!(idle[0].level, FindingLevel::Ok);
        assert_eq!(
            (&idle[0].text, &idle[0].fix),
            (&mixed[0].text, &mixed[0].fix)
        );
        let summary = summary(&both, 51822);
        assert!(summary[0].l3 && !summary[0].tunnel_tso);
        assert_eq!(
            (
                summary[1].driver.as_deref(),
                summary[1].tunnel_tso,
                summary[1].port_known,
                summary[1].rx_queues
            ),
            (Some("ice"), true, Some(true), Some(8))
        );
    }

    /// The rule of the daemon for the outer UDP checksum, which `perf`
    /// explains.
    #[test]
    fn the_outer_checksum_stays_off_only_where_it_would_cost_the_segmenting() {
        let on = Feature {
            available: true,
            requested: true,
            active: true,
        };
        let off = Feature::default();
        // The cards (tunnel TSO, also with the checksum) and the interface
        // above them: no card (a veth), both, neither, only without it, a
        // bond with one card that segments only without it.
        assert!(!plain_tso_only(&[], None));
        assert!(!plain_tso_only(&[(on, on)], None));
        assert!(!plain_tso_only(&[(off, off)], None));
        assert!(plain_tso_only(&[(on, off)], None));
        assert!(plain_tso_only(&[(on, on), (on, off)], None));
        // A VLAN interface that does not pass it on: the CPU segments
        // either way.
        assert!(!plain_tso_only(&[(on, off)], Some(off)));
    }

    /// The answers of the kernel, from fixed bytes.
    #[test]
    fn the_answers_of_the_kernel_are_read() {
        // ETHTOOL_GSTRINGS: 32 bytes per name; ETHTOOL_GFEATURES: per 32
        // features available, requested, active, never_changed.
        let mut names = vec![0u8; 3 * ETH_GSTRING_LEN];
        for (i, name) in [TUNNEL_TSO, "tx-gso-partial", PORT_OFFLOAD]
            .iter()
            .enumerate()
        {
            names[i * ETH_GSTRING_LEN..][..name.len()].copy_from_slice(name.as_bytes());
        }
        let mut blocks = Vec::new();
        for word in [0b101u32, 0b100, 0b001, 0] {
            blocks.extend_from_slice(&word.to_ne_bytes());
        }
        let features = Features::parse(strings(&names), &blocks);
        assert_eq!(
            features.get(TUNNEL_TSO),
            Feature {
                available: true,
                requested: false,
                active: true
            }
        );
        // `off [requested on]`.
        assert_eq!(
            features.get(PORT_OFFLOAD),
            Feature {
                available: true,
                requested: true,
                active: false
            }
        );
        assert_eq!(features.get("tx-gso-partial"), Feature::default());
        // A reply to ETHTOOL_MSG_TUNNEL_INFO_GET: the header, then the
        // ports (a table of four with 51822 and 6081; the port is big endian).
        let entry = |port: [u8; 2], kind: u32| {
            let mut out = Vec::new();
            put_attr(&mut out, ETHTOOL_A_TUNNEL_UDP_ENTRY_PORT, &port);
            put_attr(
                &mut out,
                ETHTOOL_A_TUNNEL_UDP_ENTRY_TYPE,
                &kind.to_ne_bytes(),
            );
            out
        };
        let mut table = Vec::new();
        put_attr(&mut table, 1, &4u32.to_ne_bytes());
        put_attr(
            &mut table,
            ETHTOOL_A_TUNNEL_UDP_TABLE_ENTRY | NLA_F_NESTED,
            &entry([0xca, 0x6e], 0),
        );
        put_attr(
            &mut table,
            ETHTOOL_A_TUNNEL_UDP_TABLE_ENTRY | NLA_F_NESTED,
            &entry([0x17, 0xc1], 1),
        );
        let mut ports = Vec::new();
        put_attr(
            &mut ports,
            ETHTOOL_A_TUNNEL_UDP_TABLE | NLA_F_NESTED,
            &table,
        );
        let mut header = Vec::new();
        put_attr(&mut header, ETHTOOL_A_HEADER_DEV_NAME, b"eth0\0");
        let mut attrs = Vec::new();
        put_attr(
            &mut attrs,
            ETHTOOL_A_TUNNEL_INFO_HEADER | NLA_F_NESTED,
            &header,
        );
        put_attr(
            &mut attrs,
            ETHTOOL_A_TUNNEL_INFO_UDP_PORTS | NLA_F_NESTED,
            &ports,
        );
        let reply = request(0x15, 29, 2, &attrs);
        let found = answer(&reply, 2).and_then(Result::ok).map(udp_ports);
        assert_eq!(found, Some(vec![(51822, 0), (6081, 1)]));
        assert_eq!(answer(&reply, 3), None);
        // An error: struct nlmsgerr (the negative errno, then the request).
        let mut error = request(0, 0, 2, &[]);
        error[4..6].copy_from_slice(&NLMSG_ERROR.to_ne_bytes());
        error.truncate(NLMSG_HDRLEN);
        error.extend_from_slice(&(-libc::EOPNOTSUPP).to_ne_bytes());
        error.extend_from_slice(&request(0x15, 28, 2, &[])[..NLMSG_HDRLEN]);
        let len = u32::try_from(error.len()).unwrap();
        error[..4].copy_from_slice(&len.to_ne_bytes());
        assert_eq!(answer(&error, 2), Some(Err(libc::EOPNOTSUPP)));
        assert_eq!(version("6.12.57+deb13-amd64\n"), Some((6, 12)));
        assert_eq!(version("7.0-rc3"), Some((7, 0)));
    }
}
