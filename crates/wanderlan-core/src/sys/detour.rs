//! The detour of the frames the split cannot cut as they are
//! ([`super::frag`]): a frame whose checksum is still to be computed
//! (`CHECKSUM_PARTIAL`, as a VM or container on the box sends nearly every
//! packet: the field holds the sum of the pseudo header, the rest is
//! computed as it leaves) and a GSO packet of UDP whose segments are too
//! large for the path.
//!
//! No BPF helper clears that state of a frame, and a part of such a frame
//! would keep it: its checksum computed over that part only, or at a place
//! that is no longer in the frame (WireGuard warns and drops it). The
//! kernel computes it itself where a frame leaves through a device that
//! cannot (`validate_xmit_skb`), and cuts a GSO packet into its segments
//! there as well. So the daemon keeps a veth pair: [`SEND_DEVICE`] without
//! checksum offload (`ethtool -K wlsum tx off`), [`BACK_DEVICE`] without GRO
//! (which would put the segments together again and overwrite what the
//! frames carry, below). The program of a tunnel sends such a frame out of
//! [`SEND_DEVICE`] ([`emit_send`], `bpf_redirect`), its checksum computed
//! or cut into segments as it leaves; each comes in on [`BACK_DEVICE`],
//! whose program ([`back_program`]) sends it back into the egress of its
//! tunnel, where the program of the tunnel runs again from its start and
//! splits it as any other frame. A frame that came in on [`BACK_DEVICE`]
//! never goes again.
//!
//! What a frame needs on its way back rides in `skb->cb` (the 20 bytes the
//! qdisc layer leaves to the programs of tc, `__sk_buff.cb[0..4]`, which
//! nothing between the two programs writes: the veth has no qdisc, GSO
//! keeps its own state further on, and without GRO nothing else uses it):
//! two marks of the detour, the tunnel it came from, its priority (the veth
//! clears it). The program of [`BACK_DEVICE`] takes only frames with the
//! marks (anything the box itself sends out of [`SEND_DEVICE`] is dropped
//! there), clears them, puts the priority back and redirects the frame to
//! its tunnel. The mark of the frame, its VLAN tag in the metadata and the
//! hash of its flow stay as they were (one namespace). Its departure time
//! the program of the tunnel sets anew.
//!
//! The daemon puts the devices in place at its start and looks at them
//! every few seconds ([`ensure`]); the programs of the tunnels send
//! through them only while they are in place ([`set`], [`current`]). The
//! devices have no address (no IPv6 either, where `/proc/sys` can be
//! written) and the alias [`ALIAS`], none of the aliases of what the
//! reconcile owns (it leaves them alone); the lists of interfaces count
//! them as wanderlan's, never a trunk.
//! `wanderland --cleanup` removes them ([`remove`]).

use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::sync::{PoisonError, RwLock};

use super::bpf::*;
use super::hook::{Count, Detour};
use super::netlink::Netlink;
use super::netlink_tc::errno;
use super::tc::{Direction, TcOps};
use super::{LinkKind, LinkState, LinkUpdate, NetOps as _};

/// The end of the pair the frames leave through, without checksum offload.
pub const SEND_DEVICE: &str = "wlsum";
/// The end they come back on, without GRO.
pub const BACK_DEVICE: &str = "wlsumb";
/// The alias of both ends: not one the reconcile owns
/// ([`crate::desired::is_owner_alias`]), but wanderlan's for the lists of
/// interfaces (never a trunk).
pub const ALIAS: &str = "wanderlan-detour";
/// The MTU of both ends: every frame passes (a veth drops a frame longer
/// than the MTU of its other end, but a GSO packet).
const MTU: u32 = 65535;
/// The marks of a frame of the detour in `cb[0]` and `cb[1]` (below 2^31:
/// the immediates of BPF are sign-extended).
const MARK0: i32 = 0x574c_5355;
const MARK1: i32 = 0x4d44_4554;
/// The place of the filter of [`back_program`] on the ingress of
/// [`BACK_DEVICE`], and the start of its name (the hash of the program
/// follows).
const BACK_PRIO: u16 = 0xC300;
const BACK_HANDLE: u32 = 1;
const BACK_NAME: &str = "wl-detour-";

// ethtool (`linux/ethtool.h`, `linux/sockios.h`).
const SIOCETHTOOL: u32 = 0x8946;
const ETHTOOL_GTXCSUM: u32 = 0x16;
const ETHTOOL_STXCSUM: u32 = 0x17;
const ETHTOOL_GGRO: u32 = 0x2b;
const ETHTOOL_SGRO: u32 = 0x2c;
const IFNAMSIZ: usize = 16;

/// The detour the daemon put in place ([`set`]).
static DETOUR: RwLock<Option<Detour>> = RwLock::new(None);

/// Turns the detour on (or off: `None`) for the programs of the tunnels the
/// reconciles make from now on ([`crate::reconcile::Actual`] reads it).
pub fn set(detour: Option<Detour>) {
    *DETOUR.write().unwrap_or_else(PoisonError::into_inner) = detour;
}

/// The detour, where the daemon put it in place.
pub fn current() -> Option<Detour> {
    *DETOUR.read().unwrap_or_else(PoisonError::into_inner)
}

/// An index as an immediate (an interface index is below 2^31); one that
/// is not never matches a value read from the skb.
fn imm(index: u32) -> i32 {
    i32::try_from(index).unwrap_or(-1)
}

/// The end of the block of [`super::frag`] for a frame that goes through
/// detour `d`, r6 the skb: one that came back already on to `ok` (as it
/// is); any other gets the marks, its tunnel and its priority in its `cb`
/// and leaves the program with the result of `bpf_redirect` to
/// [`SEND_DEVICE`] (counted where `count`).
pub(super) fn emit_send(a: &mut Asm, d: Detour, count: bool, ok: Label) {
    a.ldx(Size::W, R2, R6, SKB_INGRESS_IFINDEX);
    a.jmpi(JEQ, R2, imm(d.back), ok);
    if count {
        super::hookgen::count(a, Count::Detoured);
    }
    a.movi(R2, MARK0);
    a.stx(Size::W, R6, SKB_CB0, R2);
    a.movi(R2, MARK1);
    a.stx(Size::W, R6, SKB_CB1, R2);
    a.ldx(Size::W, R2, R6, SKB_IFINDEX);
    a.stx(Size::W, R6, SKB_CB2, R2);
    a.ldx(Size::W, R2, R6, SKB_PRIORITY);
    a.stx(Size::W, R6, SKB_CB3, R2);
    a.movi(R1, imm(d.to));
    a.movi(R2, 0);
    a.call(REDIRECT);
    a.exit();
}

/// The program on the ingress of [`BACK_DEVICE`]: a frame with the marks
/// of the detour back to the egress of its tunnel (marks cleared, its
/// priority back); any other dropped.
pub fn back_program() -> Result<Vec<Insn>, String> {
    let mut a = Asm::default();
    let drop = a.label();
    a.mov(R6, R1);
    a.ldx(Size::W, R2, R6, SKB_CB0);
    a.jmpi(JNE, R2, MARK0, drop);
    a.ldx(Size::W, R2, R6, SKB_CB1);
    a.jmpi(JNE, R2, MARK1, drop);
    a.ldx(Size::W, R7, R6, SKB_CB2);
    a.jmpi(JEQ, R7, 0, drop);
    a.movi(R2, 0);
    a.stx(Size::W, R6, SKB_CB0, R2);
    a.stx(Size::W, R6, SKB_CB1, R2);
    a.ldx(Size::W, R2, R6, SKB_CB3);
    a.stx(Size::W, R6, SKB_PRIORITY, R2);
    a.mov(R1, R7);
    a.movi(R2, 0);
    a.call(REDIRECT);
    a.exit();
    a.bind(drop);
    a.movi(R0, TC_ACT_SHOT);
    a.exit();
    a.finish()
}

/// The name of the filter of [`back_program`]: the hash of its code
/// follows (FNV-1a), so a daemon with another program puts its own.
fn back_name() -> String {
    let mut hash: u32 = 0x811c_9dc5;
    for insn in back_program().into_iter().flatten() {
        for byte in insn.bytes() {
            hash = (hash ^ u32::from(byte)).wrapping_mul(0x0100_0193);
        }
    }
    format!("{BACK_NAME}{hash:08x}")
}

/// The devices of the detour as [`ensure`] left them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DetourDevices {
    /// The indexes, for the programs of the tunnels.
    pub detour: Detour,
    /// [`ensure`] made them (they were not there).
    pub made: bool,
}

/// What a device of the name is, for a message.
fn kind_of(link: &LinkState) -> &str {
    match &link.kind {
        LinkKind::Bridge(_) => "a bridge",
        LinkKind::Vxlan(_) => "a VXLAN interface",
        LinkKind::Other(k) if k.is_empty() => "an interface of no kind (a NIC)",
        LinkKind::Other(k) => k.as_str(),
    }
}

/// Puts the devices of the detour in place: the veth pair there (made
/// where neither end is), up, with the MTU [`MTU`] and the alias
/// [`ALIAS`], [`SEND_DEVICE`]
/// without checksum offload and [`BACK_DEVICE`] without GRO (both read
/// back), no IPv6 on either (where `/proc/sys` can be written), the
/// program on the ingress of [`BACK_DEVICE`]. Why not where it cannot be:
/// a device of either name that is no veth, or only one end, is left as it
/// is.
pub async fn ensure(net: &Netlink) -> Result<DetourDevices, String> {
    let pair = ensure_pair(net, (SEND_DEVICE, BACK_DEVICE), ALIAS, local_mac()).await?;
    let (send, back) = (&pair.send, &pair.back);
    // The offloads, before they are up: nothing goes through with them.
    let socket = ethtool_socket().map_err(|e| format!("ethtool: {e}"))?;
    set_feature(&socket, SEND_DEVICE, ETHTOOL_GTXCSUM, ETHTOOL_STXCSUM)?;
    set_feature(&socket, BACK_DEVICE, ETHTOOL_GGRO, ETHTOOL_SGRO)?;
    up(net, [back, send]).await?;
    put_program(net, back, back_name(), || {
        load(&back_program()?, "wl_detour")
    })
    .await?;
    Ok(DetourDevices {
        detour: Detour {
            to: send.index,
            back: back.index,
        },
        made: pair.made,
    })
}

/// A veth pair of the daemon for its programs, as [`ensure_pair`] left it.
#[derive(Debug, Clone)]
pub(super) struct Pair {
    /// The end the programs send out of, and the other.
    pub(super) send: LinkState,
    pub(super) back: LinkState,
    /// It was not there.
    pub(super) made: bool,
}

/// The veth pair of the names `send` and `back` there (made where neither
/// end is), with the MTU [`MTU`] and `alias`, no IPv6 on either (where
/// `/proc/sys` can be written); not up yet where it was not ([`up`]). Why
/// not where it cannot be: a device of either name that is no veth, or only
/// one end, is left as it is.
pub(super) async fn ensure_pair(
    net: &Netlink,
    (send_name, back_name): (&str, &str),
    alias: &str,
    mac: [u8; 6],
) -> Result<Pair, String> {
    let find = async || -> Result<(Option<LinkState>, Option<LinkState>), String> {
        let links = net.links().await.map_err(|e| e.to_string())?;
        let of = |name: &str| links.iter().find(|l| l.name == name).cloned();
        Ok((of(send_name), of(back_name)))
    };
    let mut made = false;
    let (send, back) = match find().await? {
        (None, None) => {
            net.create_veth(send_name, back_name, mac)
                .await
                .map_err(|e| e.to_string())?;
            made = true;
            match find().await? {
                (Some(send), Some(back)) => (send, back),
                _ => return Err(format!("{send_name} is gone right after it was made")),
            }
        }
        (Some(send), Some(back)) => (send, back),
        (Some(_), None) => {
            return Err(format!(
                "{send_name} is there without {back_name}: it is left as it is"
            ));
        }
        (None, Some(_)) => {
            return Err(format!(
                "{back_name} is there without {send_name}: it is left as it is"
            ));
        }
    };
    let veth = LinkKind::Other("veth".into());
    for link in [&send, &back] {
        if link.kind != veth {
            return Err(format!(
                "{} is {}, not a veth: it is left as it is",
                link.name,
                kind_of(link)
            ));
        }
    }
    // (The ends of one pair: each the master-less peer of the other.)
    if send.master.is_some() || back.master.is_some() {
        return Err(format!(
            "{send_name} or {back_name} is the port of a bridge: it is left as it is"
        ));
    }
    for link in [&send, &back] {
        quiet(&link.name);
        let update = LinkUpdate {
            mtu: (link.mtu != MTU).then_some(MTU),
            alias: (link.alias.as_deref() != Some(alias)).then(|| alias.to_string()),
            ..LinkUpdate::default()
        };
        if update != LinkUpdate::default() {
            net.update_link(link.index, &update)
                .await
                .map_err(|e| format!("{}: {e}", link.name))?;
        }
    }
    Ok(Pair { send, back, made })
}

/// The devices up that were not.
pub(super) async fn up(net: &Netlink, links: [&LinkState; 2]) -> Result<(), String> {
    for link in links {
        if !link.admin_up {
            let up = LinkUpdate {
                up: Some(true),
                ..LinkUpdate::default()
            };
            net.update_link(link.index, &up)
                .await
                .map_err(|e| format!("{}: {e}", link.name))?;
        }
    }
    Ok(())
}

/// The program `program` loads, named `name`, on the ingress of `link` (an
/// end of a pair of the daemon), on its
/// clsact qdisc (made where there is none); left as it is where a filter
/// with its name is there. (It looks at this device alone: the watches of
/// the pairs run beside the reconciliation, and [`TcOps::tc_state`], which
/// is for that one only, closes the programs no filter uses yet, so also
/// one that is just being put in place.)
pub(super) async fn put_program(
    net: &Netlink,
    link: &LinkState,
    name: String,
    program: impl FnOnce() -> Result<OwnedFd, String>,
) -> Result<(), String> {
    let (index, dev) = (link.index, &link.name);
    // (Without a clsact qdisc: no filters.)
    let filters = net
        .filters(index, Direction::Ingress)
        .await
        .map_err(|e| format!("{dev}: {e}"))?;
    if filters
        .iter()
        .any(|(place, n)| *place == (BACK_PRIO, BACK_HANDLE) && n.as_deref() == Some(&name))
    {
        return Ok(());
    }
    match net.add_clsact(index).await {
        // (Not in the record of the qdiscs wanderlan added on interfaces of
        // the box, [`super::clsact`]: this one goes with the device, and the
        // record would stay in the state directory, also after a reset.)
        Ok(()) => super::clsact::note_removed(index),
        Err(e) if errno(&e) == Some(libc::EEXIST) => {}
        Err(e) => return Err(format!("{dev}: {e}")),
    }
    let fd = program().map_err(|e| format!("{dev}: {e}"))?;
    net.set_bpf(
        "put a program of the daemon's veth pairs",
        index,
        Direction::Ingress,
        (BACK_PRIO, BACK_HANDLE),
        u32::try_from(fd.as_raw_fd()).map_err(|e| e.to_string())?,
        name,
    )
    .await
    .map_err(|e| format!("{dev}: {e}"))
}

/// Removes the pair whose end `name` is a veth (its peer goes with it):
/// true where it went. A device of the name of another kind is left as it
/// is.
pub(super) async fn remove_pair(net: &Netlink, name: &str) -> Result<bool, String> {
    let veth = LinkKind::Other("veth".into());
    let links = net.links().await.map_err(|e| e.to_string())?;
    let Some(link) = links.iter().find(|l| l.name == name && l.kind == veth) else {
        return Ok(false);
    };
    net.delete_link(link.index)
        .await
        .map_err(|e| format!("{name}: {e}"))?;
    Ok(true)
}

/// Removes the devices of the detour where [`SEND_DEVICE`] is a veth (its
/// peer goes with it; `wanderland --cleanup`, and the stop of a run that
/// made them): true where they went. A device of the name of another kind
/// is left as it is.
pub async fn remove(net: &Netlink) -> Result<bool, String> {
    remove_pair(net, SEND_DEVICE).await
}

/// A locally administered MAC for [`SEND_DEVICE`] (its peer gets a random
/// one); nothing is sent to it.
fn local_mac() -> [u8; 6] {
    [0x02, 0x77, 0x6c, 0x73, 0x75, 0x6d]
}

/// No IPv6 on device `dev` (no address of its own, no router
/// solicitations); where `/proc/sys` cannot be written (a container), it
/// stays as it is: what the box sends out of it is dropped on the other
/// end.
fn quiet(dev: &str) {
    let path = format!("/proc/sys/net/ipv6/conf/{dev}/disable_ipv6");
    if std::fs::read_to_string(&path).is_ok_and(|v| v.trim() != "1") {
        let _ = std::fs::write(&path, "1");
    }
}

/// A socket for the ioctls of ethtool.
#[allow(unsafe_code)]
pub(super) fn ethtool_socket() -> std::io::Result<OwnedFd> {
    // SAFETY: a plain socket call; its result checked.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fd` is a socket just opened, owned by nobody else.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// `SIOCETHTOOL` with a `struct ethtool_value` (`cmd`, `data`) on device
/// `dev`: the `data` the kernel answers.
#[allow(unsafe_code)]
pub(super) fn ethtool_value(
    socket: &OwnedFd,
    dev: &str,
    cmd: u32,
    data: u32,
) -> std::io::Result<u32> {
    /// `struct ifreq`: the name, then `ifr_data`; the rest of its union,
    /// generously.
    #[repr(C)]
    struct IfReq {
        name: [u8; IFNAMSIZ],
        data: *mut libc::c_void,
        rest: [u8; 32],
    }
    if dev.len() >= IFNAMSIZ {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    let mut value: [u32; 2] = [cmd, data];
    let mut req = IfReq {
        name: [0; IFNAMSIZ],
        data: value.as_mut_ptr().cast(),
        rest: [0; 32],
    };
    req.name[..dev.len()].copy_from_slice(dev.as_bytes());
    // SAFETY: `req` is a `struct ifreq` (larger than the kernel's) pointing
    // to `value`, a `struct ethtool_value`; both live for the call, and the
    // kernel writes no more than that struct for these commands.
    let rc = unsafe { libc::ioctl(socket.as_raw_fd(), SIOCETHTOOL as _, &raw mut req) };
    if rc < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(value[1])
    }
}

/// The feature of `get`/`set` off on device `dev`, and read back off.
fn set_feature(socket: &OwnedFd, dev: &str, get: u32, set: u32) -> Result<(), String> {
    let what = if get == ETHTOOL_GTXCSUM {
        "checksum offload"
    } else {
        "GRO"
    };
    if ethtool_value(socket, dev, get, 0).map_err(|e| format!("{dev}: read {what}: {e}"))? == 0 {
        return Ok(());
    }
    ethtool_value(socket, dev, set, 0).map_err(|e| format!("{dev}: turn {what} off: {e}"))?;
    match ethtool_value(socket, dev, get, 0) {
        Ok(0) => Ok(()),
        Ok(_) => Err(format!("{dev}: {what} stays on")),
        Err(e) => Err(format!("{dev}: read {what}: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_programs_are_whole() {
        let back = back_program().unwrap();
        assert!(back.len() < 40, "{} instructions", back.len());
        assert_eq!(back.last().map(|i| i.code), Some(JMP | EXIT));
        // The name fits that of a filter and follows the program.
        let name = back_name();
        assert!(name.starts_with(BACK_NAME) && name.len() == BACK_NAME.len() + 8);
        assert_eq!(name, back_name());
        // The marks are positive immediates.
        const { assert!(MARK0 > 0 && MARK1 > 0 && MARK0 != MARK1) };
        const { assert!(SEND_DEVICE.len() < IFNAMSIZ && BACK_DEVICE.len() < IFNAMSIZ) };
        assert_eq!(imm(7), 7);
        assert_eq!(imm(u32::MAX), -1);
    }

    /// The tests that need a real kernel (see those of [`super::super::frag`]).
    #[allow(unsafe_code)]
    mod in_kernel {
        use std::collections::BTreeMap;
        use std::net::UdpSocket;

        use super::super::*;
        use crate::sys::bpf::restricted_async;
        use crate::sys::hook::{Count, HookSpec};
        use crate::sys::hookgen;

        /// `struct __sk_buff` for a test run: `cb` and the priority, the
        /// size of a GSO segment, the interface it came in on.
        fn skb(cb: [u32; 4], priority: u32, gso_size: u32, came_in_on: u32) -> [u8; SKB_SIZE] {
            let mut out = [0u8; SKB_SIZE];
            let mut put = |at: i16, v: u32| {
                let at = usize::try_from(at).unwrap();
                out[at..at + 4].copy_from_slice(&v.to_ne_bytes());
            };
            for (k, v) in cb.into_iter().enumerate() {
                put(SKB_CB0 + 4 * i16::try_from(k).unwrap(), v);
            }
            put(SKB_PRIORITY, priority);
            put(SKB_GSO_SIZE, gso_size);
            put(SKB_INGRESS_IFINDEX, came_in_on);
            out
        }

        fn word(ctx: &[u8; SKB_SIZE], at: i16) -> u32 {
            let at = usize::try_from(at).unwrap();
            u32::from_ne_bytes(ctx[at..at + 4].try_into().unwrap())
        }

        /// An Ethernet frame with an IPv4 packet of `len` bytes of `proto`.
        fn frame(len: usize, proto: u8) -> Vec<u8> {
            let mut f = vec![0x5a; 14 + len];
            f[0..12].copy_from_slice(&[2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1]);
            f[12..14].copy_from_slice(&[8, 0]);
            f[14] = 0x45;
            f[16..18].copy_from_slice(&u16::try_from(len).unwrap().to_be_bytes());
            f[22] = 64;
            f[23] = proto;
            f[26..34].copy_from_slice(&[10, 99, 0, 1, 10, 99, 0, 2]);
            f
        }

        const REDIRECTED: u32 = 7;
        const SHOT: u32 = 2;
        const PASSED: u32 = u32::MAX;

        /// The program of the other end takes only frames with the marks,
        /// clears them, puts the priority back and redirects; the program
        /// of a tunnel sends a GSO packet of UDP whose segments are too
        /// large through the detour with the marks, its tunnel and its
        /// priority, and any other GSO packet on (`BPF_PROG_TEST_RUN`: it
        /// takes the size of the segments, not the state of the checksum).
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn the_programs_carry_the_marks() {
            let back = load(&back_program().unwrap(), "wl_detour").unwrap();
            let marked = [MARK0 as u32, MARK1 as u32, 41, 6];
            let (run, out) =
                test_run_skb(&back, &frame(200, 17), &skb(marked, 0, 0, 0), 1).unwrap();
            assert_eq!(run.ret, REDIRECTED);
            assert_eq!(
                (word(&out, SKB_CB0), word(&out, SKB_CB1)),
                (0, 0),
                "marks cleared"
            );
            assert_eq!(word(&out, SKB_PRIORITY), 6, "the priority back");
            for cb in [
                [0, 0, 41, 6],
                [MARK0 as u32, 0, 41, 6],
                [MARK0 as u32, MARK1 as u32, 0, 6],
            ] {
                let (run, _) = test_run_skb(&back, &frame(200, 17), &skb(cb, 0, 0, 0), 1).unwrap();
                assert_eq!(run.ret, SHOT, "{cb:?}");
            }

            let d = Detour { to: 90, back: 91 };
            for limit in [500u16, 1386] {
                let spec = HookSpec {
                    frag: Some(limit),
                    detour: Some(d),
                    ..HookSpec::new(Direction::Egress)
                };
                let tunnel = &hookgen::load(&spec, hookgen::Maps::default()).unwrap();
                let seg = u32::from(limit) - 28 + 1;
                // UDP, segments one byte too large: through the detour.
                let big = frame(1500, 17);
                let (run, out) = test_run_skb(tunnel, &big, &skb([0; 4], 5, seg, 0), 1).unwrap();
                assert_eq!(run.ret, REDIRECTED, "limit {limit}");
                assert_eq!(
                    [SKB_CB0, SKB_CB1, SKB_CB3].map(|at| word(&out, at)),
                    [MARK0 as u32, MARK1 as u32, 5],
                    "limit {limit}"
                );
                assert_eq!(word(&out, SKB_CB2), word(&out, SKB_IFINDEX), "its tunnel");
                assert_eq!(run.out, big, "the frame as it was");
                // Segments that fit, TCP: on as they are.
                for (frame, size) in [(frame(1500, 17), seg - 1), (frame(1500, 6), seg)] {
                    let (run, out) =
                        test_run_skb(tunnel, &frame, &skb([0; 4], 5, size, 0), 1).unwrap();
                    assert_eq!((run.ret, word(&out, SKB_CB0)), (PASSED, 0), "limit {limit}");
                    assert_eq!(run.out, frame);
                }
                // One that came back.
                let back = skb([0; 4], 5, seg, d.back);
                let (run, _) = test_run_skb(tunnel, &big, &back, 1).unwrap();
                assert_eq!(run.ret, PASSED, "never twice");
            }
        }

        /// A packet socket on interface `index`.
        fn packets(index: u32) -> OwnedFd {
            // SAFETY: plain socket calls; results checked.
            unsafe {
                let fd = libc::socket(
                    libc::AF_PACKET,
                    libc::SOCK_RAW,
                    i32::from((libc::ETH_P_ALL as u16).to_be()),
                );
                assert!(fd >= 0, "socket");
                let mut addr: libc::sockaddr_ll = std::mem::zeroed();
                addr.sll_family = libc::AF_PACKET as u16;
                addr.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
                addr.sll_ifindex = i32::try_from(index).unwrap();
                let len = std::mem::size_of::<libc::sockaddr_ll>() as u32;
                assert_eq!(libc::bind(fd, (&raw const addr).cast(), len), 0, "bind");
                let tv = libc::timeval {
                    tv_sec: 0,
                    tv_usec: 300_000,
                };
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_RCVTIMEO,
                    (&raw const tv).cast(),
                    std::mem::size_of::<libc::timeval>() as u32,
                );
                OwnedFd::from_raw_fd(fd)
            }
        }

        /// The IPv4 UDP frames to the limited broadcast that arrive on
        /// `fd` within its timeout (its own other frames, such as IPv6,
        /// left out).
        fn broadcasts(fd: &OwnedFd) -> Vec<Vec<u8>> {
            let mut out = Vec::new();
            loop {
                let mut buf = vec![0u8; 70_000];
                // SAFETY: `buf` lives for the call, with its length.
                let n =
                    unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
                let Ok(n) = usize::try_from(n) else { break };
                buf.truncate(n);
                if buf.len() > 34
                    && buf[12..14] == [8, 0]
                    && buf[23] == 17
                    && buf[30..34] == [255; 4]
                {
                    out.push(buf);
                }
            }
            out
        }

        fn sum(data: &[u8]) -> u16 {
            let mut sum: u32 = data
                .chunks(2)
                .map(|c| u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)])))
                .sum();
            while sum > 0xffff {
                sum = (sum & 0xffff) + (sum >> 16);
            }
            !(sum as u16)
        }

        /// The datagrams the parts in `frames` make (by their IP ID), each
        /// part within `limit`: their UDP header and payload.
        fn datagrams(frames: &[Vec<u8>], limit: usize) -> Vec<Vec<u8>> {
            let mut by_id: BTreeMap<[u8; 2], Vec<&Vec<u8>>> = BTreeMap::new();
            for f in frames {
                assert!(f.len() <= 14 + limit, "a part of {} bytes", f.len());
                assert_eq!(sum(&f[14..34]), 0, "header checksum");
                by_id.entry([f[18], f[19]]).or_default().push(f);
            }
            by_id
                .into_values()
                .map(|parts| {
                    let mut payload = Vec::new();
                    for p in parts {
                        let tot = usize::from(u16::from_be_bytes([p[16], p[17]]));
                        let off = usize::from(u16::from_be_bytes([p[20], p[21]]) & 0x1fff) * 8;
                        if payload.len() < off + tot - 20 {
                            payload.resize(off + tot - 20, 0);
                        }
                        payload[off..off + tot - 20].copy_from_slice(&p[34..14 + tot]);
                    }
                    payload
                })
                .collect()
        }

        /// The UDP checksum of `udp` (header and payload) from `src` (the
        /// address the kernel picked, of another interface) to the limited
        /// broadcast is right.
        fn checksum_right(src: &[u8], udp: &[u8]) -> bool {
            let mut pseudo = src.to_vec();
            pseudo.extend_from_slice(&[255, 255, 255, 255, 0, 17]);
            pseudo.extend_from_slice(&u16::try_from(udp.len()).unwrap().to_be_bytes());
            pseudo.extend_from_slice(udp);
            udp[6..8] != [0, 0] && sum(&pseudo) == 0
        }

        /// UDP from a socket of the box out of a veth (`wldta`, the program
        /// of a tunnel that splits at 1000 bytes on its egress): the kernel
        /// leaves the checksum to the device (`CHECKSUM_PARTIAL`, as a VM
        /// or container sends), also of a GSO packet (`UDP_SEGMENT`). Each
        /// goes through the detour (made here, as the daemon makes it, with
        /// the capabilities of the service) and is split as it comes back;
        /// the datagrams put together from the parts on the other end have
        /// their checksums right. Without the detour such a datagram leaves
        /// whole, as before.
        #[test]
        #[ignore = "needs CAP_NET_ADMIN, CAP_NET_RAW and CAP_BPF"]
        fn udp_of_a_socket_is_split_after_the_detour() {
            restricted_async(|| async {
                let net = Netlink::connect().unwrap();
                let _ = remove(&net).await;
                net.create_veth("wldta", "wldtb", [2, 0, 0, 0, 0, 1])
                    .await
                    .unwrap();
                let links = net.links().await.unwrap();
                let index = |n: &str| links.iter().find(|l| l.name == n).unwrap().index;
                let (a, b) = (index("wldta"), index("wldtb"));
                for i in [a, b] {
                    let up = LinkUpdate {
                        up: Some(true),
                        ..LinkUpdate::default()
                    };
                    net.update_link(i, &up).await.unwrap();
                }
                net.add_clsact(a).await.unwrap();
                let devices = ensure(&net).await.unwrap();
                assert!(devices.made);
                let again = ensure(&net).await.unwrap();
                assert_eq!(
                    (again.made, again.detour),
                    (false, devices.detour),
                    "in place"
                );
                let links = net.links().await.unwrap();
                for name in [SEND_DEVICE, BACK_DEVICE] {
                    let link = links.iter().find(|l| l.name == name).unwrap();
                    assert_eq!(link.alias.as_deref(), Some(ALIAS), "{name}");
                    assert!(!crate::desired::is_owner_alias(link.alias.as_deref()));
                }
                assert!(
                    !crate::sys::clsact::added(devices.detour.back),
                    "its qdisc goes with the device: not in the record"
                );
                let spec = HookSpec {
                    frag: Some(1000),
                    detour: Some(devices.detour),
                    count: true,
                    ..HookSpec::new(Direction::Egress)
                };
                net.set_hook(a, &spec).await.unwrap();
                let rx = packets(b);
                broadcasts(&rx);
                let tx = UdpSocket::bind("0.0.0.0:0").unwrap();
                tx.set_broadcast(true).unwrap();
                let dev = b"wldta\0";
                // SAFETY: `dev` lives for the call, with its length.
                let rc = unsafe {
                    libc::setsockopt(
                        tx.as_raw_fd(),
                        libc::SOL_SOCKET,
                        libc::SO_BINDTODEVICE,
                        dev.as_ptr().cast(),
                        u32::try_from(dev.len()).unwrap(),
                    )
                };
                assert_eq!(rc, 0, "SO_BINDTODEVICE");
                let payload: Vec<u8> = (0..1400u32).map(|i| (i % 253) as u8).collect();
                tx.send_to(&payload, "255.255.255.255:5555").unwrap();
                let parts = broadcasts(&rx);
                assert_eq!(
                    parts.len(),
                    2,
                    "{:?}",
                    parts.iter().map(Vec::len).collect::<Vec<_>>()
                );
                let got = datagrams(&parts, 1000);
                assert_eq!(got.len(), 1);
                assert_eq!(got[0][8..], payload[..]);
                assert!(checksum_right(&parts[0][26..30], &got[0]), "UDP checksum");
                let counts = net.hook_counts().await.unwrap();
                assert_eq!(
                    (
                        counts.get(&(a, Count::Detoured)),
                        counts.get(&(a, Count::Split))
                    ),
                    (Some(&1), Some(&1))
                );

                // Three segments of 1400 bytes in one GSO packet: each
                // split in two.
                const UDP_SEGMENT: i32 = 103;
                let size: i32 = 1400;
                // SAFETY: `size` lives for the call, with its length.
                let rc = unsafe {
                    libc::setsockopt(
                        tx.as_raw_fd(),
                        libc::SOL_UDP,
                        UDP_SEGMENT,
                        (&raw const size).cast(),
                        4,
                    )
                };
                assert_eq!(rc, 0, "UDP_SEGMENT");
                let three: Vec<u8> = (0..4200u32).map(|i| (i % 251) as u8).collect();
                tx.send_to(&three, "255.255.255.255:5555").unwrap();
                let parts = broadcasts(&rx);
                assert_eq!(
                    parts.len(),
                    6,
                    "{:?}",
                    parts.iter().map(Vec::len).collect::<Vec<_>>()
                );
                let mut got = datagrams(&parts, 1000);
                got.sort_by_key(|d| d[8]);
                assert_eq!(got.len(), 3);
                let mut whole = Vec::new();
                for d in &got {
                    assert!(
                        checksum_right(&parts[0][26..30], d),
                        "UDP checksum of a segment"
                    );
                    assert_eq!(d.len(), 8 + 1400);
                    whole.extend_from_slice(&d[8..]);
                }
                let mut want: Vec<&[u8]> = three.chunks(1400).collect();
                want.sort_by_key(|c| c[0]);
                assert_eq!(whole, want.concat());
                let counts = net.hook_counts().await.unwrap();
                assert_eq!(
                    (
                        counts.get(&(a, Count::Detoured)),
                        counts.get(&(a, Count::Split))
                    ),
                    (Some(&2), Some(&4))
                );

                // A datagram of 4000 bytes as one GSO packet of its
                // fragments (the legacy UFO of a tap or virtio, here from a
                // packet socket with a virtio header): cut into its three
                // fragments in the detour, each split in two.
                let ufo = packets(a);
                const PACKET_VNET_HDR: i32 = 15;
                let on: i32 = 1;
                // SAFETY: `on` lives for the call, with its length.
                let rc = unsafe {
                    libc::setsockopt(
                        ufo.as_raw_fd(),
                        libc::SOL_PACKET,
                        PACKET_VNET_HDR,
                        (&raw const on).cast(),
                        4,
                    )
                };
                assert_eq!(rc, 0, "PACKET_VNET_HDR");
                let data: Vec<u8> = (0..4000u32).map(|i| (i % 249) as u8).collect();
                let src = [10, 98, 0, 1];
                let udp_len = u16::try_from(8 + data.len()).unwrap();
                let mut frame = vec![0xff; 6];
                frame.extend_from_slice(&[2, 0, 0, 0, 0, 1, 8, 0]);
                let mut ip = vec![0x45, 0];
                ip.extend_from_slice(&(udp_len + 20).to_be_bytes());
                ip.extend_from_slice(&[0x77, 0x77, 0, 0, 64, 17, 0, 0]);
                ip.extend_from_slice(&src);
                ip.extend_from_slice(&[255; 4]);
                let c = sum(&ip);
                ip[10..12].copy_from_slice(&c.to_be_bytes());
                frame.extend_from_slice(&ip);
                // The checksum still to be computed: the sum of the pseudo
                // header in its field.
                let mut pseudo = src.to_vec();
                pseudo.extend_from_slice(&[255, 255, 255, 255, 0, 17]);
                pseudo.extend_from_slice(&udp_len.to_be_bytes());
                let partial = !sum(&pseudo);
                frame.extend_from_slice(&[0x30, 0x39, 0x15, 0xb3]);
                frame.extend_from_slice(&udp_len.to_be_bytes());
                frame.extend_from_slice(&partial.to_be_bytes());
                frame.extend_from_slice(&data);
                // struct virtio_net_hdr: NEEDS_CSUM, GSO_UDP, the headers,
                // 1480 bytes per fragment, the checksum at 34 + 6.
                let mut vnet = vec![1u8, 3];
                for v in [42u16, 1480, 34, 6] {
                    vnet.extend_from_slice(&v.to_ne_bytes());
                }
                let packet = [vnet, frame].concat();
                // SAFETY: `packet` lives for the call.
                let n =
                    unsafe { libc::send(ufo.as_raw_fd(), packet.as_ptr().cast(), packet.len(), 0) };
                assert_eq!(usize::try_from(n).ok(), Some(packet.len()), "send UFO");
                let parts = broadcasts(&rx);
                assert_eq!(
                    parts.len(),
                    6,
                    "{:?}",
                    parts.iter().map(Vec::len).collect::<Vec<_>>()
                );
                let got = datagrams(&parts, 1000);
                assert_eq!(got.len(), 1, "one datagram");
                assert_eq!(got[0][8..], data[..]);
                assert!(checksum_right(&src, &got[0]), "UDP checksum");
                let counts = net.hook_counts().await.unwrap();
                assert_eq!(
                    (
                        counts.get(&(a, Count::Detoured)),
                        counts.get(&(a, Count::Split))
                    ),
                    (Some(&3), Some(&7))
                );

                // Without the detour: whole, as before.
                net.set_hook(
                    a,
                    &HookSpec {
                        detour: None,
                        ..spec.clone()
                    },
                )
                .await
                .unwrap();
                let one = UdpSocket::bind("0.0.0.0:0").unwrap();
                one.set_broadcast(true).unwrap();
                // SAFETY: as above.
                let rc = unsafe {
                    libc::setsockopt(
                        one.as_raw_fd(),
                        libc::SOL_SOCKET,
                        libc::SO_BINDTODEVICE,
                        dev.as_ptr().cast(),
                        u32::try_from(dev.len()).unwrap(),
                    )
                };
                assert_eq!(rc, 0);
                one.send_to(&payload, "255.255.255.255:5555").unwrap();
                let whole = broadcasts(&rx);
                assert_eq!(whole.len(), 1);
                assert_eq!(whole[0].len(), 14 + 20 + 8 + 1400);

                net.delete_link(a).await.unwrap();
                assert!(remove(&net).await.unwrap(), "the pair goes");
                assert!(!remove(&net).await.unwrap());
            });
        }

        /// Where the tunnel packets are cut on the WireGuard device
        /// (`cut_later`): the large datagrams of a socket go whole, but
        /// through the detour first, so that their checksum is computed
        /// before anything is cut; the small ones of their flow follow them
        /// there, and none passes another.
        #[test]
        #[ignore = "needs CAP_NET_ADMIN, CAP_NET_RAW and CAP_BPF"]
        fn a_flow_cut_later_keeps_its_order_through_the_detour() {
            restricted_async(|| async {
                let net = Netlink::connect().unwrap();
                let _ = remove(&net).await;
                net.create_veth("wldta", "wldtb", [2, 0, 0, 0, 0, 1])
                    .await
                    .unwrap();
                let links = net.links().await.unwrap();
                let index = |n: &str| links.iter().find(|l| l.name == n).unwrap().index;
                let (a, b) = (index("wldta"), index("wldtb"));
                for i in [a, b] {
                    let up = LinkUpdate {
                        up: Some(true),
                        ..LinkUpdate::default()
                    };
                    net.update_link(i, &up).await.unwrap();
                }
                net.add_clsact(a).await.unwrap();
                let devices = ensure(&net).await.unwrap();
                let spec = HookSpec {
                    frag: Some(1386),
                    whole: true,
                    cut_later: true,
                    detour: Some(devices.detour),
                    count: true,
                    ..HookSpec::new(Direction::Egress)
                };
                net.set_hook(a, &spec).await.unwrap();
                let rx = packets(b);
                broadcasts(&rx);
                let tx = UdpSocket::bind("0.0.0.0:0").unwrap();
                tx.set_broadcast(true).unwrap();
                let dev = b"wldta\0";
                // SAFETY: `dev` lives for the call, with its length.
                let rc = unsafe {
                    libc::setsockopt(
                        tx.as_raw_fd(),
                        libc::SOL_SOCKET,
                        libc::SO_BINDTODEVICE,
                        dev.as_ptr().cast(),
                        u32::try_from(dev.len()).unwrap(),
                    )
                };
                assert_eq!(rc, 0, "SO_BINDTODEVICE");
                let sent: Vec<Vec<u8>> = (0..120u32)
                    .map(|n| {
                        let size = [1472, 60, 700][n as usize % 3];
                        let mut d = n.to_be_bytes().to_vec();
                        d.extend((4..size).map(|i| (i * 7 + n) as u8));
                        d
                    })
                    .collect();
                // (As many at a time as the buffer of the reader takes.)
                let mut got = Vec::new();
                for some in sent.chunks(30) {
                    for d in some {
                        tx.send_to(d, "255.255.255.255:5555").unwrap();
                    }
                    got.extend(broadcasts(&rx));
                }
                assert_eq!(
                    got.iter()
                        .map(|f| u32::from_be_bytes(f[42..46].try_into().unwrap()))
                        .collect::<Vec<_>>(),
                    (0..120).collect::<Vec<_>>(),
                    "in their order"
                );
                for (f, d) in got.iter().zip(&sent) {
                    let udp = &f[34..42 + d.len()];
                    assert_eq!(udp[8..], d[..]);
                    // (The small ones that went round have theirs computed
                    // as well.)
                    assert!(checksum_right(&f[26..30], udp), "UDP checksum");
                }
                let counts = net.hook_counts().await.unwrap();
                assert_eq!(
                    (
                        counts.get(&(a, Count::Detoured)),
                        counts.get(&(a, Count::Split))
                    ),
                    (Some(&40), None),
                    "the large ones only"
                );
                net.delete_link(a).await.unwrap();
                assert!(remove(&net).await.unwrap());
            });
        }
    }
}
