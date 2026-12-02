//! The counter of a speed test (`wanderlan speedtest`): while frames of a
//! test come through a tunnel, the receiving box counts them in a small BPF
//! program on the ingress of its tunnel interface, at [`SPEED_PRIO`] before
//! the program of wanderlan ([`super::hook`]). A test frame is untagged
//! IPv4/UDP to [`TEST_PORT`] (a header of 20 bytes, as the frames are
//! built) with the magic of the test at the start of the payload: one
//! `bpf_skb_load_bytes` reads the headers and the magic. Each one adds one
//! to the value of its CPU in a map of the test (an array with a value per
//! CPU: no atomic operations), summed up at the end. Every frame goes on
//! (`TC_ACT_UNSPEC`): the program of wanderlan and the bridge see it as
//! before, and the bridge drops it (no VLAN at the tunnel port). Nothing is
//! queued anywhere, as with a tap (AF_PACKET).
//!
//! The filter (`tc filter show dev <tunnel> ingress`: `wl speed <magic>`,
//! program `wl_speed`) is there only while a test runs; a test on an
//! interface without a clsact qdisc adds one and removes it again (where
//! nothing else is on it by then). A filter of someone else in its place is
//! never replaced (the frames are counted another way). One counter per
//! interface: a second one is refused ([`StartError::Busy`]; a box runs one
//! test at a time anyway), as it would take the place of the first and
//! count only its own magic.
//!
//! A counter this process does not hold (a daemon stopped during a test
//! left it) is found by [`super::tc::TcOps::tc_state`]
//! ([`super::tc::IfTc::old_speed`]) and removed by the reconcile and
//! `wanderland --cleanup`; that of a test running here is left alone and
//! keeps its qdisc. The same rules as for the programs of wanderlan hold
//! (see [`super::hookgen`]).
//!
//! Where the programs of wanderlan hang on TCX links ([`super::tcx::on`]),
//! the counter does too, before the link of the program of the tunnel
//! (still first): a TCX link of the test, not pinned, no qdisc. It goes
//! with the test, or with the daemon (nothing is left to remove).

use std::collections::BTreeMap;
use std::os::fd::{AsFd as _, AsRawFd as _, OwnedFd};
use std::sync::{Mutex, MutexGuard, PoisonError};

use super::bpf::*;
use super::hook::HOOK_PRIO;
use super::netlink::Netlink;
use super::tc::{Direction, TcOps as _};

/// tc priority of the counter: right before the program of wanderlan.
pub const SPEED_PRIO: u16 = HOOK_PRIO - 1;
/// tc handle of the counter.
pub const SPEED_HANDLE: u32 = 1;
/// The UDP port of the test frames (discard).
pub const TEST_PORT: u16 = 9;
/// Start of the name of its filter.
const NAME_PREFIX: &str = "wl speed";
/// Name of its program and of its map.
const PROGRAM: &str = "wl_speed";
/// `EEXIST`: the qdisc is there already.
const EEXIST: i32 = 17;
/// `ENODEV`: the interface is gone (with all its filters).
const ENODEV: i32 = 19;

const ETH: i32 = 14;
/// What the program reads: the IPv4 header, UDP, the magic.
const READ: i32 = 32;
/// Where it puts that on the stack, then the key of the map.
const S_HDR: i16 = -32;
const S_KEY: i16 = -40;
/// Offsets in what it read.
const PROTOCOL: i16 = 9;
const DPORT: i16 = 22;
const MAGIC: i16 = 28;

/// A 16-bit value as `__sk_buff` and the frame hold it.
fn be16(v: u16) -> i32 {
    i32::from(v.to_be())
}

/// The program that counts the test frames with `magic` (the map a
/// placeholder, [`MAP_COUNT`]).
pub(super) fn program(magic: [u8; 4]) -> Vec<Insn> {
    let mut a = Asm::default();
    let pass = a.label();
    a.mov(R6, R1);
    // Untagged (the receive path moved a tag into the metadata), IPv4.
    a.ldx(Size::W, R2, R6, SKB_VLAN_PRESENT);
    a.jmpi(JNE, R2, 0, pass);
    a.ldx(Size::W, R2, R6, SKB_PROTOCOL);
    a.jmpi(JNE, R2, be16(0x0800), pass);
    // The headers and the magic onto the stack (a shorter frame is none).
    a.mov(R1, R6);
    a.movi(R2, ETH);
    a.mov(R3, R10);
    a.alui(ADD, R3, i32::from(S_HDR));
    a.movi(R4, READ);
    a.call(SKB_LOAD_BYTES);
    a.jmpi(JNE, R0, 0, pass);
    // No options, UDP to the port, the magic.
    a.ldx(Size::B, R2, R10, S_HDR);
    a.jmpi(JNE, R2, 0x45, pass);
    a.ldx(Size::B, R2, R10, S_HDR + PROTOCOL);
    a.jmpi(JNE, R2, 17, pass);
    a.ldx(Size::H, R2, R10, S_HDR + DPORT);
    a.jmpi(JNE, R2, be16(TEST_PORT), pass);
    a.ldx(Size::W, R2, R10, S_HDR + MAGIC);
    a.jmp32i(JNE, R2, u32::from_ne_bytes(magic), pass);
    // One more in the value of this CPU (key 0), written where the lookup
    // found it (a value of a map: besides the stack the only memory a
    // program writes).
    a.sti(Size::DW, R10, S_KEY, 0);
    a.ld_map_fd(R1, MAP_COUNT);
    a.mov(R2, R10);
    a.alui(ADD, R2, i32::from(S_KEY));
    a.call(MAP_LOOKUP_ELEM);
    a.jmpi(JEQ, R0, 0, pass);
    a.ldx(Size::DW, R3, R0, 0);
    a.alui(ADD, R3, 1);
    a.stx(Size::DW, R0, 0, R3);
    // Every frame on to the program of wanderlan.
    a.bind(pass);
    a.movi(R0, TC_ACT_UNSPEC);
    a.exit();
    a.finish()
}

/// The name of the filter of the counter for `magic`.
fn name(magic: [u8; 4]) -> String {
    let hex: String = magic.iter().map(|b| format!("{b:02x}")).collect();
    format!("{NAME_PREFIX} {hex}")
}

/// True if `name` is that of the filter of a counter.
pub(super) fn is_name(name: &str) -> bool {
    name.trim_end_matches('\0')
        .strip_prefix(NAME_PREFIX)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(' '))
}

/// The counters of this process: the interface, the id of the program (0
/// while it is loaded).
static LIVE: Mutex<BTreeMap<u32, u32>> = Mutex::new(BTreeMap::new());

fn live() -> MutexGuard<'static, BTreeMap<u32, u32>> {
    LIVE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// True if the program `id` counts for a test of this process.
pub(super) fn is_live(id: u32) -> bool {
    live().values().any(|v| *v == id)
}

/// A counter of this process on an interface (its index); it is no longer
/// one when dropped.
#[derive(Debug)]
struct Live(u32);

impl Live {
    fn take(index: u32) -> Option<Self> {
        let mut live = live();
        if live.contains_key(&index) {
            return None;
        }
        live.insert(index, 0);
        Some(Self(index))
    }

    fn set(&self, id: u32) {
        live().insert(self.0, id);
    }
}

impl Drop for Live {
    fn drop(&mut self) {
        live().remove(&self.0);
    }
}

/// Why a counter did not start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartError {
    /// A test of this process counts on the interface already.
    Busy,
    /// No counter in BPF there (why): the frames are to be counted another
    /// way.
    Unavailable(String),
}

impl std::fmt::Display for StartError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Busy => write!(f, "a speed test counts there already"),
            Self::Unavailable(why) => write!(f, "{why}"),
        }
    }
}

/// The counter of a speed test on one interface, from [`Counter::start`] to
/// [`Counter::stop`]. Dropped before (a test that failed), it is removed in
/// the background (within a tokio runtime; else by the next reconcile).
#[derive(Debug)]
pub struct Counter {
    inner: Option<Inner>,
}

#[derive(Debug)]
struct Inner {
    net: Netlink,
    index: u32,
    map: Map,
    /// The program (its filter holds a reference of its own).
    _prog: OwnedFd,
    /// The test added the clsact qdisc.
    added_clsact: bool,
    /// Its TCX link, instead of a filter ([`super::tcx`]).
    link: Option<OwnedFd>,
    /// While it counts.
    _live: Live,
}

impl Counter {
    /// Starts counting the test frames with `magic` that come in at
    /// `ifname`.
    pub async fn start(ifname: &str, magic: [u8; 4]) -> Result<Self, StartError> {
        let unavailable = |e: &dyn std::fmt::Display| {
            StartError::Unavailable(format!("count the test frames on {ifname} in BPF: {e}"))
        };
        let index = index_of(ifname).map_err(|e| unavailable(&e))?;
        let live = Live::take(index).ok_or(StartError::Busy)?;
        let map = Map::percpu_array(PROGRAM, 8, 1).map_err(|e| unavailable(&e))?;
        let mut insns = program(magic);
        set_maps(&mut insns, &[(MAP_COUNT, map.fd().as_raw_fd())]);
        let prog = load(&insns, PROGRAM).map_err(|e| unavailable(&e))?;
        live.set(prog_id(prog.as_fd()).map_err(|e| unavailable(&e))?);
        let fd = u32::try_from(prog.as_raw_fd()).map_err(|e| unavailable(&e))?;
        let net = Netlink::connect().map_err(|e| unavailable(&e))?;
        if super::tcx::on() {
            let link = super::tcx::attach_before_main(index, Direction::Ingress, prog.as_fd())
                .map_err(|e| unavailable(&format!("attach a TCX link: {e}")))?;
            return Ok(Self {
                inner: Some(Inner {
                    net,
                    index,
                    map,
                    _prog: prog,
                    added_clsact: false,
                    link: Some(link),
                    _live: live,
                }),
            });
        }
        let added_clsact = match net.add_clsact(index).await {
            Ok(()) => true,
            Err(e) if super::netlink_tc::errno(&e) == Some(EEXIST) => false,
            Err(e) => return Err(unavailable(&e)),
        };
        let inner = Inner {
            net,
            index,
            map,
            _prog: prog,
            added_clsact,
            link: None,
            _live: live,
        };
        match inner.attach(fd, magic).await {
            Ok(()) => Ok(Self { inner: Some(inner) }),
            Err(e) => {
                inner.remove_qdisc().await;
                Err(unavailable(&e))
            }
        }
    }

    /// The test frames counted so far.
    pub fn count(&self) -> Result<u64, String> {
        self.inner.as_ref().map_or(Ok(0), Inner::count)
    }

    /// Stops counting: the test frames counted. The filter goes, and the
    /// qdisc where the test added it and nothing else is on it by now (a
    /// failure is logged; the reconcile removes them then).
    pub async fn stop(mut self) -> Result<u64, String> {
        let Some(inner) = self.inner.take() else {
            return Ok(0);
        };
        inner.remove().await;
        inner.count()
    }
}

impl Drop for Counter {
    fn drop(&mut self) {
        if let Some(inner) = self.inner.take()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            runtime.spawn(async move { inner.remove().await });
        }
    }
}

impl Inner {
    /// Puts the filter of the program `prog` in place: not over a filter
    /// of someone else, over the counter of a test a daemon before left.
    async fn attach(&self, prog: u32, magic: [u8; 4]) -> Result<(), String> {
        let there = self
            .net
            .filters(self.index, Direction::Ingress)
            .await
            .map_err(|e| e.to_string())?;
        if there.iter().any(|(place, name)| {
            *place == (SPEED_PRIO, SPEED_HANDLE) && !name.as_deref().is_some_and(is_name)
        }) {
            return Err(format!(
                "another filter is in its place (tc priority {SPEED_PRIO:#x}, handle {SPEED_HANDLE})"
            ));
        }
        self.net
            .set_bpf(
                "put the counter of the speed test in place",
                self.index,
                Direction::Ingress,
                (SPEED_PRIO, SPEED_HANDLE),
                prog,
                name(magic),
            )
            .await
            .map_err(|e| e.to_string())
    }

    fn count(&self) -> Result<u64, String> {
        let values = self
            .map
            .per_cpu(&0u32.to_ne_bytes())
            .map_err(|e| format!("read the counter of the speed test: {e}"))?;
        Ok(values
            .iter()
            .filter_map(|v| <[u8; 8]>::try_from(v.as_slice()).ok())
            .map(u64::from_ne_bytes)
            .fold(0, u64::saturating_add))
    }

    /// The filter goes, then the qdisc where the test added it (its TCX
    /// link: detached).
    async fn remove(&self) {
        if let Some(link) = &self.link {
            if let Err(e) = super::tcx::link_detach(link.as_fd()) {
                tracing::warn!("remove the counter of the speed test: {e}");
            }
            return;
        }
        if let Err(e) = self.net.del_speed(self.index).await {
            tracing::warn!("{e}");
        }
        self.remove_qdisc().await;
    }

    /// The qdisc goes where the test added it and nothing else is on it.
    async fn remove_qdisc(&self) {
        if !self.added_clsact {
            return;
        }
        let mut empty = true;
        for direction in [Direction::Ingress, Direction::Egress] {
            match self.net.filters(self.index, direction).await {
                Ok(filters) => empty &= filters.is_empty(),
                Err(e) if super::netlink_tc::errno(&e) == Some(ENODEV) => return,
                Err(e) => {
                    tracing::warn!("{e}");
                    return;
                }
            }
        }
        if empty && let Err(e) = self.net.del_clsact(self.index).await {
            tracing::warn!("{e}");
        }
    }
}

/// The index of the interface `ifname`.
#[allow(unsafe_code)]
pub(super) fn index_of(ifname: &str) -> std::io::Result<u32> {
    let name = std::ffi::CString::new(ifname)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    // SAFETY: `name` is a valid NUL-terminated string for the duration of
    // the call.
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    if index == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(index)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Its filter is never taken for a program of wanderlan.
    #[test]
    fn the_filter_is_named_for_its_magic() {
        let filter = name([0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(filter, "wl speed deadbeef");
        assert!(is_name(&format!("{filter}\0")));
        assert!(!is_name("wl speedy") && !is_name("wl i1234abcd"));
        assert_eq!(super::super::hook::parse_name(&filter), None);
    }

    /// The tests that need a real kernel (see the tests of
    /// [`crate::sys::frag`]).
    #[allow(unsafe_code)]
    mod in_kernel {
        use std::os::fd::FromRawFd as _;
        use std::time::Duration;

        use super::*;
        use crate::sys::bpf::restricted;
        use crate::sys::{LinkUpdate, NetOps as _};

        const MAGIC: [u8; 4] = [0xde, 0xad, 0xbe, 0xef];

        /// A test frame of `len` bytes (at least 46): IPv4/UDP to `port`,
        /// `magic` at the start of the payload.
        fn frame(len: usize, port: u16, magic: [u8; 4]) -> Vec<u8> {
            let mut f = vec![0u8; len.max(46)];
            f[..6].copy_from_slice(&[2, 0x77, 0x6c, 0x73, 0x74, 0]);
            f[6..12].copy_from_slice(&[6, 0x77, 0x6c, 0x73, 0x74, 1]);
            f[12..14].copy_from_slice(&[8, 0]);
            f[14] = 0x45;
            let ip_len = u16::try_from(len.max(46) - 14).unwrap();
            f[16..18].copy_from_slice(&ip_len.to_be_bytes());
            f[22] = 64;
            f[23] = 17;
            f[34..36].copy_from_slice(&40_000u16.to_be_bytes());
            f[36..38].copy_from_slice(&port.to_be_bytes());
            f[42..46].copy_from_slice(&magic);
            f
        }

        fn socket(index: u32) -> OwnedFd {
            // SAFETY: plain socket calls; results checked.
            unsafe {
                let fd = libc::socket(libc::AF_PACKET, libc::SOCK_RAW, 0);
                assert!(fd >= 0, "socket");
                let mut addr: libc::sockaddr_ll = std::mem::zeroed();
                addr.sll_family = libc::AF_PACKET as u16;
                addr.sll_ifindex = i32::try_from(index).unwrap();
                let len = std::mem::size_of::<libc::sockaddr_ll>() as u32;
                assert_eq!(libc::bind(fd, (&raw const addr).cast(), len), 0, "bind");
                OwnedFd::from_raw_fd(fd)
            }
        }

        fn send(fd: &OwnedFd, frame: &[u8]) {
            // SAFETY: `frame` lives for the call.
            let n = unsafe { libc::write(fd.as_raw_fd(), frame.as_ptr().cast(), frame.len()) };
            assert_eq!(usize::try_from(n).ok(), Some(frame.len()), "send");
        }

        async fn index(net: &Netlink, name: &str) -> u32 {
            net.links()
                .await
                .unwrap()
                .into_iter()
                .find(|l| l.name == name)
                .unwrap()
                .index
        }

        /// Puts a filter named `name` in the place of the counter, as a
        /// daemon stopped during a test (or someone else) left it.
        async fn left(net: &Netlink, index: u32, name: &str) -> OwnedFd {
            let mut a = Asm::default();
            a.movi(R0, TC_ACT_UNSPEC);
            a.exit();
            let prog = load(&a.finish(), "test_left").unwrap();
            let fd = u32::try_from(prog.as_raw_fd()).unwrap();
            let place = (SPEED_PRIO, SPEED_HANDLE);
            net.set_bpf(
                "put a filter there",
                index,
                Direction::Ingress,
                place,
                fd,
                name.into(),
            )
            .await
            .unwrap();
            prog
        }

        /// Test frames through a veth pair, with others among them: those
        /// with the magic are counted, every one once; with the
        /// capabilities of the service. The counter goes with its qdisc,
        /// one left behind is found and removed, one of someone else in its
        /// place stays.
        #[test]
        #[ignore = "needs CAP_NET_ADMIN, CAP_NET_RAW and CAP_BPF"]
        fn the_test_frames_are_counted() {
            restricted(|| {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                runtime.block_on(async {
                    let net = Netlink::connect().unwrap();
                    net.create_veth("wlsa", "wlsb", [2, 0, 0, 0, 0x5e, 1])
                        .await
                        .unwrap();
                    let (a, b) = (index(&net, "wlsa").await, index(&net, "wlsb").await);
                    for i in [a, b] {
                        let update = LinkUpdate {
                            up: Some(true),
                            ..LinkUpdate::default()
                        };
                        net.update_link(i, &update).await.unwrap();
                    }
                    let tc = async || net.tc_state().await.unwrap().get(&b).cloned();
                    assert_eq!(tc().await, None, "no qdisc");

                    let counter = Counter::start("wlsb", MAGIC).await.unwrap();
                    // Held here: no leftover, and it keeps the qdisc.
                    let state = tc().await.unwrap();
                    assert!(state.clsact && state.foreign == 1 && !state.old_speed);
                    assert_eq!(
                        Counter::start("wlsb", MAGIC).await.err(),
                        Some(StartError::Busy)
                    );
                    let out = socket(a);
                    let mut options = frame(1464, TEST_PORT, MAGIC);
                    options[14] = 0x46;
                    let mut short = frame(46, TEST_PORT, MAGIC);
                    short.pop();
                    let mut tagged = frame(1468, TEST_PORT, MAGIC);
                    tagged.splice(12..12, [0x81, 0x00, 0x00, 30]);
                    tagged.truncate(1468);
                    let others = [
                        frame(1464, TEST_PORT, [1, 2, 3, 4]),
                        frame(1464, TEST_PORT + 1, MAGIC),
                        options,
                        short,
                        tagged,
                    ];
                    for other in &others {
                        send(&out, other);
                    }
                    const N: u64 = 300;
                    for k in 0..N {
                        let len = if k % 2 == 0 { 1464 } else { 64 };
                        send(&out, &frame(len, TEST_PORT, MAGIC));
                    }
                    for _ in 0..40 {
                        if counter.count().unwrap() >= N {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                    for other in &others {
                        send(&out, other);
                    }
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    assert_eq!(counter.stop().await.unwrap(), N);
                    assert_eq!(tc().await, None, "the counter went with its qdisc");

                    // What a daemon stopped during a test left: found and
                    // removed (twice: no error).
                    net.add_clsact(b).await.unwrap();
                    let _prog = left(&net, b, "wl speed 01020304").await;
                    let state = tc().await.unwrap();
                    assert!(state.old_speed && state.foreign == 0 && !state.nothing_ours());
                    net.del_old_speed(b).await.unwrap();
                    net.del_old_speed(b).await.unwrap();
                    assert!(!tc().await.unwrap().old_speed);
                    // A test takes its place; a test that failed (dropped)
                    // removes it; the qdisc it found stays.
                    let _prog = left(&net, b, "wl speed 01020304").await;
                    let counter = Counter::start("wlsb", MAGIC).await.unwrap();
                    let state = tc().await.unwrap();
                    assert!(state.foreign == 1 && !state.old_speed);
                    drop(counter);
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    let state = tc().await.unwrap();
                    assert!(state.clsact && state.foreign == 0 && !state.old_speed);
                    // A filter of someone else in its place stays.
                    let _prog = left(&net, b, "someone").await;
                    let refused = Counter::start("wlsb", MAGIC).await.err();
                    assert!(
                        matches!(refused, Some(StartError::Unavailable(ref why)) if why.contains("another filter")),
                        "{refused:?}"
                    );
                    assert_eq!(tc().await.unwrap().foreign, 1);

                    net.delete_link(a).await.unwrap();
                });
            });
        }
    }
}
