//! Speed test between two sites (`wanderlan speedtest <site>`): TCP between
//! the boxes over the transport network, and frames through the tunnel.
//!
//! Every measurement is a channel of its own to the control port of the
//! peer (encrypted, see [`crate::sync_net`]), inside it authenticated like
//! `SYNC` with the sync key of the tunnel:
//!
//! ```text
//! C: SPEED <client id> <client nonce> <what> <seconds> <frame size> <magic>
//! S: OK <server id> <server nonce>              (or: NO <reason>)
//! C: <tag> 0                                     (over both nonces and the request)
//! S: GO                                          (or: NO <reason>; tcp-up, tcp-down: GO <token>)
//! ```
//!
//! then, by `<what>` (S answers tagged, like `SYNC`):
//!
//! * `tcp-up`: C opens a connection of its own to the control port for the
//!   bytes of the measurement (they would only load the cores with the
//!   encryption, and are nothing but zeros), `WLB1 <token> up` in its first
//!   line, sends on it for `<seconds>`, then closes it; S answers in the
//!   channel `<bytes> <micros> <core> <share>`. The token of the `GO` opens
//!   that connection once, for a short time ([`TOKEN_TIME`]), in its
//!   direction ([`bulk`]); from any address: a NAT may give the two
//!   connections of a client different public addresses.
//! * `tcp-down`: the same with `WLB1 <token> down`: S sends on it for
//!   `<seconds>`, then closes it, and answers in the channel the congestion
//!   control it sent with (`bbr`; `-` where it cannot tell). An older S
//!   closes the channel without, an older C does not read it. In `tcp-up`
//!   C knows its own.
//! * `tunnel-up`: S starts counting on its tunnel interface to C and
//!   answers `READY`; C sends frames through its tunnel interface for
//!   `<seconds>`, then `DONE`; S answers `<arrived> <bit/s> <core> <share>`
//!   (`<bit/s>`: what arrived per second while they came steadily, see
//!   [`Arrivals`]; 0 where that could not be told).
//! * `tunnel-down` (with `<bit/s>` after the magic: at most so fast): C
//!   counts; S sends frames for `<seconds>` and answers `<sent> <micros>`
//!   (`ERR <why>` where the shaper of its tunnel could not be lifted: C
//!   would measure the shaper).
//! * `rps-on`, `rps-off`, `rps-noirq`: S sets RPS of the interface the
//!   tunnel to C comes in by, for a measurement ([`LEASE`]; `rps-noirq`:
//!   RPS on without the cores that take the interrupts of the card,
//!   [`crate::tuning::Rps::NoIrq`]); answers `OK <interface> <0|1>` (1:
//!   it has that third setting) or `ERR <why>`.
//! * `keep-rps` (with `<off bit/s>/<on bit/s>` after the magic, and `/<bit/s
//!   without the IRQ cores>` where S was measured with it): S keeps what all
//!   the tunnels of its interface speak for, this one among them, if C
//!   measured with it just now (its lease); answers `OK <interface>
//!   <off|on|noirq> <tunnels> <off bit/s> <on bit/s> <bit/s without the IRQ
//!   cores|->`.
//! * `inconclusive-rps` (with the same after the magic): what C measured
//!   cannot tell the settings apart ([`inconclusive`]): S ends the setting
//!   for C's measurement and keeps what its tunnels measured before (C's
//!   too), if C measured with it just now; answers as to `keep-rps`. An
//!   older S refuses it (an unknown measurement): its setting for the
//!   measurement ends after [`LEASE`].
//! * `rps-tunnel-on`, `rps-tunnel-off`, `rps-tunnel-noirq`,
//!   `keep-rps-tunnel`, `inconclusive-rps-tunnel`: the same for RPS of S's
//!   tunnel interface to C (`rps_tunnel`).
//! * `measured` (with `<down bit/s>/<up bit/s>` after the magic): what the
//!   client's test or calibration measured through the tunnel, in bit/s of
//!   the tunnel packets on the transport ([`crate::shaping::on_the_wire`]);
//!   S keeps the down part as what its tunnel to C carries towards C (its
//!   shaper with `shape = "auto"`, see [`crate::shaping`]); answers `OK`.
//!   Neither box is busy for it.
//!
//! A box sends for a peer (`tcp-down`, `tunnel-down`) at most [`BUDGET`]
//! within [`BUDGET_SPAN`]: more than a calibration and a few tests, not a
//! flood without end.
//!
//! While frames go through the tunnel to a peer (`tunnel-up` asked here,
//! `tunnel-down` served), the shaper of that tunnel is lifted (see
//! [`crate::shaping`]): the test measures the tunnel, not the shaper. What
//! was measured with it in place is not taken for `shape = "auto"`.
//!
//! The frames are untagged IPv4/UDP to port 9 with the magic of the test at
//! the start of the payload, in [`FLOWS`] flows (source ports): the tunnel
//! packets of a flow get a source port of their own, as those of real
//! traffic do. The receiver counts them in a BPF program on the ingress of
//! its tunnel interface, before the bridge ([`speed::Counter`]: no frame is
//! queued anywhere), and the bridge drops them at the tunnel port (no
//! VLAN). Where that program cannot be put in place (no BPF), a tap counts
//! them (AF_PACKET with a filter in the kernel: every frame is queued into a
//! socket, or counted as dropped, which loads the receiver more). The
//! receiver looks at the count every few milliseconds: the rate is what
//! arrived per second while the frames came steadily (from a fifth to nine
//! tenths of the sending time after the first one), not what a full buffer
//! on the way still let through after the sender stopped; `<core>
//! <share>`, the busiest core of the receiver and its share of network work
//! (softirq) in percent, are of the same time.
//!
//! The frames are paced ([`Pace`]): at first twice what TCP carried that
//! way, and twice as fast again while nearly all of them arrive (the way
//! takes more), at last as fast as the sender can. Sent at the full speed
//! of the sender's card straight away, a router or policer in front of a
//! slower uplink may give way under them and let through far less than it
//! carries otherwise. A test that lost frames on the way ([`frames_lost`])
//! and carried less than half of TCP's rate has collapsed under them:
//! `shape = "auto"` does not take it. Where nearly all of them arrived,
//! nothing gave way: the sender sent no more (single frames cost a box more
//! than TCP with its offloads), and what arrived counts.
//!
//! A calibration ([`calibrate`]) measures TCP each way first (for the
//! pace), then both ways with RPS off and on, on both boxes, a few times
//! each, with frames that fit the path, and where
//! either box has the third setting (on without the IRQ cores) a third
//! round with it (the other box has RPS on meanwhile); each box keeps the
//! setting it received more with (each only if clearly more). Where the
//! sender limited the setting a box received the most with and none
//! received clearly more than another ([`inconclusive`]: the sending box,
//! not this one, set what arrived), the box keeps what was measured before.
//! First
//! RPS of the transport interfaces (`rps_transport`), with that of the
//! tunnel interfaces off; then, where `rps_tunnel` is `auto` at either end,
//! RPS of the tunnel interfaces on top of what the transport kept (about
//! 30 s more). Not every combination: that would take twice as long again,
//! and the tunnel interface takes over only the work after the transport's
//! core unpacked a packet, so its best setting hardly depends on that of the
//! transport. The test frames are counted on the ingress of the tunnel
//! interface, after its RPS handed them on.

use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow, bail};
use tokio::io::{
    AsyncBufRead, AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, BufReader,
    DuplexStream, ReadHalf, WriteHalf,
};
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio::time::Instant;
use tracing::{debug, info, warn};
use wanderlan_core::api::{SpeedRun, Speedtest};
use wanderlan_core::channel::same_bytes;
use wanderlan_core::identity::{Identity, PairKeys, SiteId};
use wanderlan_core::mtu;
use wanderlan_core::sys::speed;

use crate::perf::CpuTimes;
use crate::rawframe::{Sender, TEST_PORT, Tap};
use crate::sync_net::{
    LINE_TIMEOUT, NONCE_LEN, Offer, TIMEOUT, hex_decode, hex_encode, read_line, read_tagged,
};
use crate::tuning::{Rates, Rps};

const LABEL_REQUEST: &[u8] = b"wanderlan speed request";
const LABEL_REPLY: &[u8] = b"wanderlan speed reply";
/// The start of the first line of a connection for the bytes of a TCP
/// measurement (`WLB1 <token> up|down`, see the module doc).
pub const BULK: &str = "WLB1 ";
/// Bytes of a token for such a connection.
const TOKEN_LEN: usize = 16;
/// How long a token opens its connection.
const TOKEN_TIME: Duration = Duration::from_secs(10);
/// Tokens open at the same time at most (one measurement runs at a time).
const MAX_TOKENS: usize = 4;
/// The flows of the test frames.
const FLOWS: u16 = 64;
/// How long a setting for a measurement holds on the peer at most.
const LEASE: Duration = Duration::from_secs(60);
/// Measurements per setting and direction in a calibration.
const RUNS: usize = 3;
/// Seconds per measurement of a calibration.
const RUN_SECONDS: u32 = 2;
/// Destination of the test frames: locally administered unicast nobody
/// sends from.
const FRAME_DST: [u8; 6] = [0x02, 0x77, 0x6c, 0x73, 0x74, 0x00];
/// Source of the test frames.
const FRAME_SRC: [u8; 6] = [0x06, 0x77, 0x6c, 0x73, 0x74, 0x01];
/// The largest test frame: a full Ethernet frame without VLAN tag.
pub const FRAME_MAX: u16 = 1514;
/// The smallest test frame.
const FRAME_MIN: u16 = 64;
/// How long frames may still be on the way after the sender stopped.
const SETTLE: Duration = Duration::from_millis(300);
/// How often a receiver looks at the count of the test frames.
const POLL: Duration = Duration::from_millis(10);
/// The frames are sent twice as fast again ([`RAISES`] times at most, the
/// last time as fast as the sender can) while at least this share (percent)
/// of them arrives: the pace held them back, not the way.
const ARRIVED_ALL: u64 = 90;
/// How often the pace is raised at most.
const RAISES: u32 = 3;
/// What a box sends for one peer (`tcp-down`, `tunnel-down`) at most
/// within [`BUDGET_SPAN`], in seconds.
const BUDGET: u32 = 300;
/// See [`BUDGET`].
const BUDGET_SPAN: Duration = Duration::from_secs(600);
/// A rate (bit/s) beyond any card: what a peer says it measured above it is
/// made up.
const RATE_MAX: u64 = 1_000_000_000_000;
/// What TCP writes at a time.
const CHUNK: usize = 64 * 1024;

/// What a box answers while it runs another test.
const BUSY_TEXT: &str = "another speed test is running";
/// What a box answers that cannot send through its tunnel without its
/// shaper.
const SHAPER_STAYS: &str = "the shaper of its tunnel could not be lifted";
/// What a box answers that sent its [`BUDGET`] for a peer.
const SENT_ENOUGH: &str = "sent enough test traffic to this site for now";
/// How often a client asks again while the peer is busy, and the pause.
const BUSY_TRIES: u32 = 20;
const BUSY_PAUSE: Duration = Duration::from_millis(250);

/// What a calibration says where neither box may change RPS by its
/// setting (nothing is measured, nothing kept for the status).
pub const BOTH_FIXED: &str = "RPS is fixed by the settings here and at";

/// True if `why` a measurement did not happen is that a box was busy (with
/// another test or calibration): worth asking again, not a failure.
pub fn is_busy(why: &str) -> bool {
    why.contains(BUSY_TEXT) || why.contains(crate::tuning::LEASED)
}

/// One test at a time on a box (it would measure the other one too).
static BUSY: AtomicBool = AtomicBool::new(false);
/// Tests begun on this box so far.
static BEGUN: AtomicU64 = AtomicU64::new(0);

/// This box runs a test; given back when dropped.
struct Busy;

impl Busy {
    fn take() -> Option<Self> {
        BUSY.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| {
                BEGUN.fetch_add(1, Ordering::AcqRel);
                Self
            })
    }
}

impl Drop for Busy {
    fn drop(&mut self) {
        BUSY.store(false, Ordering::Release);
    }
}

/// Whether a speed test or calibration runs on this box (as either side),
/// and how many have begun so far: one ran in between when that changed.
pub fn tests() -> (bool, u64) {
    (BUSY.load(Ordering::Acquire), BEGUN.load(Ordering::Acquire))
}

/// What is measured (or set).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum What {
    TcpUp,
    TcpDown,
    TunnelUp,
    TunnelDown,
    Rps(Rps),
    KeepRps,
    Measured,
    RpsTunnel(Rps),
    KeepRpsTunnel,
    Inconclusive,
    InconclusiveTunnel,
}

impl What {
    const ALL: [Self; 15] = [
        Self::TcpUp,
        Self::TcpDown,
        Self::TunnelUp,
        Self::TunnelDown,
        Self::Rps(Rps::On),
        Self::Rps(Rps::Off),
        Self::Rps(Rps::NoIrq),
        Self::KeepRps,
        Self::Measured,
        Self::RpsTunnel(Rps::On),
        Self::RpsTunnel(Rps::Off),
        Self::RpsTunnel(Rps::NoIrq),
        Self::KeepRpsTunnel,
        Self::Inconclusive,
        Self::InconclusiveTunnel,
    ];

    fn name(self) -> &'static str {
        match self {
            Self::TcpUp => "tcp-up",
            Self::TcpDown => "tcp-down",
            Self::TunnelUp => "tunnel-up",
            Self::TunnelDown => "tunnel-down",
            Self::Rps(Rps::On) => "rps-on",
            Self::Rps(Rps::Off) => "rps-off",
            Self::Rps(Rps::NoIrq) => "rps-noirq",
            Self::KeepRps => "keep-rps",
            Self::Measured => "measured",
            Self::RpsTunnel(Rps::On) => "rps-tunnel-on",
            Self::RpsTunnel(Rps::Off) => "rps-tunnel-off",
            Self::RpsTunnel(Rps::NoIrq) => "rps-tunnel-noirq",
            Self::KeepRpsTunnel => "keep-rps-tunnel",
            Self::Inconclusive => "inconclusive-rps",
            Self::InconclusiveTunnel => "inconclusive-rps-tunnel",
        }
    }

    /// The values after the magic it takes (the note): how many at least
    /// and at most.
    fn note(self) -> (usize, usize) {
        match self {
            Self::TunnelDown => (0, 1),
            Self::KeepRps | Self::KeepRpsTunnel | Self::Inconclusive | Self::InconclusiveTunnel => {
                (2, 3)
            }
            Self::Measured => (2, 2),
            _ => (0, 0),
        }
    }

    /// The box sends for it (counted in its [`BUDGET`]).
    fn sends(self) -> bool {
        matches!(self, Self::TcpDown | Self::TunnelDown)
    }

    fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|w| w.name() == text)
    }
}

/// One measurement as the client asks for it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Ask {
    what: What,
    seconds: u32,
    size: u16,
    magic: [u8; 4],
    /// What was measured (`<off bit/s>/<on bit/s>[/<bit/s without the IRQ
    /// cores>]` with `keep-rps*` and `inconclusive-rps*`, `<down
    /// bit/s>/<up bit/s>` of the client
    /// with `measured`) or the pace (`tunnel-down`); empty for none.
    note: Vec<u64>,
}

impl Ask {
    /// A setting of RPS (no measurement), or (`what` a keep) what was
    /// measured with each.
    fn rps(what: What, keep: Option<Rates>) -> Self {
        Self {
            what,
            seconds: 1,
            size: FRAME_MAX,
            magic: [0; 4],
            note: keep.map_or_else(Vec::new, |r| {
                std::iter::once(r.off)
                    .chain(Some(r.on))
                    .chain(r.noirq)
                    .collect()
            }),
        }
    }

    /// The note of `keep-rps*` and `inconclusive-rps*`: none where a value
    /// is made up (nothing
    /// arrived, or more than any card carries).
    fn rates(&self) -> Option<Rates> {
        let plausible = |bps: &u64| (1..=RATE_MAX).contains(bps);
        self.note.iter().all(plausible).then(|| Rates {
            off: self.note.first().copied().unwrap_or(0),
            on: self.note.get(1).copied().unwrap_or(0),
            noirq: self.note.get(2).copied(),
        })
    }

    /// The pace of `tunnel-down` (bit/s), if any.
    fn pace(&self) -> Option<u64> {
        self.note
            .first()
            .copied()
            .filter(|_| self.what == What::TunnelDown)
    }

    fn line(&self) -> String {
        let mut line = format!(
            "{} {} {} {}",
            self.what.name(),
            self.seconds,
            self.size,
            hex_encode(&self.magic)
        );
        if !self.note.is_empty() {
            let values: Vec<String> = self.note.iter().map(ToString::to_string).collect();
            line.push(' ');
            line.push_str(&values.join("/"));
        }
        line
    }

    fn parse<'a>(mut parts: impl Iterator<Item = &'a str>) -> Option<Self> {
        let what = What::parse(parts.next()?)?;
        let seconds: u32 = parts.next()?.parse().ok()?;
        let size: u16 = parts.next()?.parse().ok()?;
        let magic = hex_decode::<4>(parts.next()?)?;
        let note = match parts.next() {
            Some(note) => note
                .split('/')
                .map(|v| v.parse().ok())
                .collect::<Option<Vec<u64>>>()?,
            None => Vec::new(),
        };
        let (least, most) = what.note();
        ((1..=wanderlan_core::api::SPEEDTEST_MAX_SECONDS).contains(&seconds)
            && (FRAME_MIN..=FRAME_MAX).contains(&size)
            && (least..=most).contains(&note.len())
            && parts.next().is_none())
        .then_some(Self {
            what,
            seconds,
            size,
            magic,
            note,
        })
    }

    fn duration(&self) -> Duration {
        Duration::from_secs(u64::from(self.seconds))
    }
}

/// The test frames of `size` bytes with `magic`: one per flow (source
/// port), IPv4/UDP to [`TEST_PORT`] (addresses of the benchmark range,
/// RFC 2544).
fn frames(size: u16, magic: [u8; 4]) -> Vec<Vec<u8>> {
    (0..FLOWS)
        .map(|flow| frame(size, magic, 40_000 + flow))
        .collect()
}

fn frame(size: u16, magic: [u8; 4], source_port: u16) -> Vec<u8> {
    let mut frame = vec![0u8; usize::from(size)];
    frame[..6].copy_from_slice(&FRAME_DST);
    frame[6..12].copy_from_slice(&FRAME_SRC);
    frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    // IPv4: no options, no fragment, TTL 64, UDP.
    let ip_len = size - 14;
    frame[14] = 0x45;
    frame[16..18].copy_from_slice(&ip_len.to_be_bytes());
    frame[22] = 64;
    frame[23] = 17;
    frame[26..30].copy_from_slice(&[198, 18, 0, 1]);
    frame[30..34].copy_from_slice(&[198, 18, 0, 2]);
    let sum = frame[14..34]
        .chunks(2)
        .map(|w| u32::from(u16::from_be_bytes([w[0], w[1]])))
        .sum::<u32>();
    let sum = (sum & 0xffff) + (sum >> 16);
    let sum = (sum & 0xffff) + (sum >> 16);
    frame[24..26].copy_from_slice(&(!u16::try_from(sum).unwrap_or(0)).to_be_bytes());
    // UDP without checksum, the magic first.
    frame[34..36].copy_from_slice(&source_port.to_be_bytes());
    frame[36..38].copy_from_slice(&TEST_PORT.to_be_bytes());
    frame[38..40].copy_from_slice(&(ip_len - 20).to_be_bytes());
    frame[42..46].copy_from_slice(&magic);
    frame
}

/// Frames per call of the sender.
const BATCH: usize = 32;
/// Threads that send at most.
const SENDERS: usize = 4;

/// How far a paced sender may fall behind before it stops catching up (it
/// would send a burst).
const BEHIND: Duration = Duration::from_millis(5);

/// Sends `frames` through `ifname` for `seconds`, at most at `pace` (bit/s
/// of the frames; none: as fast as it can), from up to [`SENDERS`] threads,
/// each going through the flows (blocks): how many, and how long it took.
fn blast(
    ifname: &str,
    frames: &[Vec<u8>],
    seconds: u32,
    pace: Option<u64>,
) -> std::io::Result<(u64, Duration)> {
    let threads = crate::tuning::online_cpus().clamp(1, SENDERS);
    let senders = (0..threads)
        .map(|_| Sender::open(ifname, FRAME_DST))
        .collect::<std::io::Result<Vec<Sender>>>()?;
    // Frames per second of each thread.
    let size = frames.first().map_or(1, Vec::len).max(1);
    #[allow(clippy::cast_precision_loss)]
    let per_thread = pace.map(|bps| bps as f64 / 8.0 / size as f64 / threads as f64);
    let start = std::time::Instant::now();
    let until = start + Duration::from_secs(u64::from(seconds));
    let results: Vec<std::io::Result<u64>> = std::thread::scope(|scope| {
        let handles: Vec<_> = senders
            .iter()
            .enumerate()
            .map(|(i, sender)| {
                scope.spawn(move || send_until(sender, frames, i, until, per_thread))
            })
            .collect();
        handles
            .into_iter()
            .map(|h| {
                h.join()
                    .unwrap_or_else(|_| Err(std::io::Error::other("a sender died")))
            })
            .collect()
    });
    let took = start.elapsed();
    let mut sent = 0;
    for result in results {
        sent += result?;
    }
    Ok((sent, took))
}

/// One sender of [`blast`], starting with flow `first`, at most `pace`
/// frames per second (in batches of a millisecond at most).
fn send_until(
    sender: &Sender,
    frames: &[Vec<u8>],
    first: usize,
    until: std::time::Instant,
    pace: Option<f64>,
) -> std::io::Result<u64> {
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let batch = pace.map_or(BATCH, |fps| ((fps / 1000.0) as usize).clamp(1, BATCH));
    let mut sent = 0u64;
    let mut flow = first;
    // Since when the pace counts, and what was sent before.
    let mut since = (std::time::Instant::now(), 0u64);
    while std::time::Instant::now() < until {
        if let Some(fps) = pace.filter(|fps| *fps > 0.0) {
            #[allow(clippy::cast_precision_loss)]
            let due = since.0 + Duration::from_secs_f64((sent - since.1) as f64 / fps);
            let now = std::time::Instant::now();
            if due >= until {
                break;
            }
            if due > now {
                std::thread::sleep(due - now);
            } else if now - due > BEHIND {
                since = (now, sent);
            }
        }
        flow = (flow + 1) % frames.len().max(1);
        let Some(frame) = frames.get(flow) else {
            break;
        };
        match sender.send_many(frame, batch) {
            Ok(n) => sent += n as u64,
            // The queue is full: a moment.
            Err(e) if matches!(e.raw_os_error(), Some(libc::ENOBUFS | libc::EAGAIN)) => {
                std::thread::yield_now();
            }
            Err(e) => return Err(e),
        }
    }
    Ok(sent)
}

/// Counts the test frames with a magic that arrive at a tunnel interface:
/// in a BPF program, or where none can be put in place, with a tap (and
/// what it counted so far: it tells only what came since it was asked).
enum Counter {
    Bpf(speed::Counter),
    Tap(Tap, u64),
}

impl Counter {
    /// Starts counting the frames with `magic` on `tunnel`. Another test
    /// counting there is refused (busy).
    async fn start(tunnel: &str, magic: [u8; 4]) -> Result<Self> {
        match speed::Counter::start(tunnel, magic).await {
            Ok(counter) => Ok(Self::Bpf(counter)),
            Err(speed::StartError::Busy) => bail!("{BUSY_TEXT} on {tunnel}"),
            Err(speed::StartError::Unavailable(why)) => {
                debug!("Counting with a tap instead: {why}");
                let tunnel = tunnel.to_string();
                let tap =
                    tokio::task::spawn_blocking(move || Tap::open_test(&tunnel, magic)).await??;
                tap.taken()?;
                Ok(Self::Tap(tap, 0))
            }
        }
    }

    /// The frames counted so far (0 where that cannot be read now).
    fn count(&mut self) -> u64 {
        match self {
            Self::Bpf(counter) => counter.count().unwrap_or(0),
            Self::Tap(tap, total) => {
                *total += tap.taken().unwrap_or(0);
                *total
            }
        }
    }

    /// The frames counted since the start; the counter is gone.
    async fn stop(self) -> Result<u64> {
        match self {
            Self::Bpf(counter) => counter.stop().await.map_err(anyhow::Error::msg),
            Self::Tap(tap, total) => Ok(total + tap.taken()?),
        }
    }
}

/// What a receiver saw of the test frames, looked at every [`POLL`]: the
/// first that arrived, and the count (with the times of the cores) a fifth
/// and nine tenths of the sending time after it. In between they came
/// steadily: before, a queue on the way may still fill up; after, a full
/// buffer on the way still lets through what it holds once the sender
/// stopped, which no longer says what the way carries per second.
#[derive(Debug, Default)]
struct Arrivals {
    /// How long the sender sends.
    sending: Duration,
    first: Option<Instant>,
    from: Option<(Instant, u64, CpuTimes)>,
    to: Option<(Instant, u64, CpuTimes)>,
}

impl Arrivals {
    fn new(seconds: u32) -> Self {
        Self {
            sending: Duration::from_secs(u64::from(seconds)),
            ..Self::default()
        }
    }

    /// The count at `now`; `cpu` reads the times of the cores.
    fn note(&mut self, now: Instant, count: u64, cpu: impl FnOnce() -> CpuTimes) {
        if count == 0 || self.to.is_some() {
            return;
        }
        let first = *self.first.get_or_insert(now);
        let since = now.duration_since(first);
        if self.from.is_none() {
            if since >= self.sending / 5 {
                self.from = Some((now, count, cpu()));
            }
        } else if since >= self.sending * 9 / 10 {
            self.to = Some((now, count, cpu()));
        }
    }

    /// What arrived per second in between (bit/s of frames of `size`).
    fn rate(&self, size: u16) -> Option<u64> {
        let ((t0, c0, _), (t1, c1, _)) = (self.from.as_ref()?, self.to.as_ref()?);
        let frames = c1.checked_sub(*c0)?;
        Some(rate(
            frames.saturating_mul(u64::from(size)),
            t1.duration_since(*t0),
        ))
    }

    /// The busiest core of the receiver in between, as
    /// [`CpuTimes::busiest_since`].
    fn core(&self) -> Option<(u32, u32, u32)> {
        let ((_, _, before), (_, _, after)) = (self.from.as_ref()?, self.to.as_ref()?);
        after.busiest_since(before)
    }
}

/// Waits for `until` while `counter` counts (into `seen`, every [`POLL`]),
/// and [`SETTLE`] after it: frames still on the way.
async fn counting<T>(
    counter: &mut Counter,
    seen: &mut Arrivals,
    until: impl std::future::Future<Output = T>,
) -> T {
    let mut until = std::pin::pin!(until);
    let mut ticks = tokio::time::interval(POLL);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let out = loop {
        tokio::select! {
            out = &mut until => break out,
            _ = ticks.tick() => seen.note(Instant::now(), counter.count(), CpuTimes::now),
        }
    };
    let settled = Instant::now() + SETTLE;
    while Instant::now() < settled {
        ticks.tick().await;
        seen.note(Instant::now(), counter.count(), CpuTimes::now);
    }
    out
}

/// Reads until the other side closes (within `limit`): the bytes and the
/// time from the first one.
async fn receive<R: AsyncRead + Unpin>(reader: &mut R, limit: Duration) -> Result<(u64, Duration)> {
    let mut buf = vec![0u8; CHUNK];
    let (mut bytes, mut first) = (0u64, None);
    let deadline = Instant::now() + limit;
    loop {
        let n = tokio::time::timeout_at(deadline, reader.read(&mut buf))
            .await
            .context("the measurement took too long")??;
        if n == 0 {
            break;
        }
        first.get_or_insert_with(Instant::now);
        bytes += n as u64;
    }
    Ok((bytes, first.map_or(Duration::ZERO, |f| f.elapsed())))
}

/// Writes for `duration`, then closes the sending side (within `limit`: a
/// write waits for a peer that is gone until the kernel gives up, about
/// 15 min).
async fn send_for<W: AsyncWrite + Unpin>(
    write: &mut W,
    duration: Duration,
    limit: Duration,
) -> Result<()> {
    let buf = vec![0u8; CHUNK];
    let until = Instant::now() + duration;
    let send = async {
        while Instant::now() < until {
            write.write_all(&buf).await?;
        }
        write.shutdown().await?;
        Ok(())
    };
    tokio::time::timeout(limit, send)
        .await
        .context("the measurement took too long")?
}

/// `<core> <share>` of the busiest core, `- -` without.
fn core_text(core: Option<(u32, u32, u32)>) -> String {
    core.map_or_else(|| "- -".into(), |(cpu, share, _)| format!("{cpu} {share}"))
}

fn parse_core<'a>(mut parts: impl Iterator<Item = &'a str>) -> Option<(u32, u32)> {
    Some((parts.next()?.parse().ok()?, parts.next()?.parse().ok()?))
}

/// The congestion control a peer names (`bbr`): a name as the kernel has
/// them, else none (`-`: it could not tell).
fn congestion_name(text: &str) -> Option<String> {
    text.split_whitespace()
        .next()
        .filter(|w| {
            (1..16).contains(&w.len())
                && w.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        })
        .map(str::to_string)
}

/// Bits per second of `bytes` in `took`.
fn rate(bytes: u64, took: Duration) -> u64 {
    let micros = took.as_micros().max(1);
    u64::try_from(u128::from(bytes) * 8 * 1_000_000 / micros).unwrap_or(u64::MAX)
}

/// Who asks and who is asked: in every tag of a measurement, so that a tag
/// is worth nothing for another pair or the other direction.
fn ids(client: SiteId, server: SiteId) -> String {
    format!("{client} {server}\n")
}

// ---- the side that is asked -------------------------------------------------

/// What a peer that calibrates the tunnel to this box did here (for the
/// status).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TunedBy {
    /// It set RPS here for a measurement.
    Measuring,
    /// It kept the result here (what this box keeps, in words).
    Kept(String),
    /// It kept the result for the tunnel interface here (after `Kept` of
    /// the same calibration, in words).
    KeptTunnel(String),
    /// RPS cannot be changed here.
    Refused(String),
}

/// Which RPS a stage of a calibration measures: of the interface the tunnel
/// packets come in by, or of the tunnel interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    /// `rps_transport`.
    Transport,
    /// `rps_tunnel`.
    Tunnel,
}

/// What this box sent for each peer lately (`tcp-down`, `tunnel-down`):
/// when, and how many seconds.
#[derive(Debug, Default)]
struct Budget(BTreeMap<SiteId, VecDeque<(std::time::Instant, u32)>>);

impl Budget {
    /// `seconds` more for `peer` at `now`, if they fit into its [`BUDGET`].
    fn take(&mut self, peer: SiteId, seconds: u32, now: std::time::Instant) -> bool {
        self.0.retain(|_, sent| {
            while sent
                .front()
                .is_some_and(|(at, _)| now.duration_since(*at) >= BUDGET_SPAN)
            {
                sent.pop_front();
            }
            !sent.is_empty()
        });
        let sent = self.0.entry(peer).or_default();
        let used: u32 = sent.iter().map(|(_, s)| *s).sum();
        if used.saturating_add(seconds) > BUDGET {
            return false;
        }
        sent.push_back((now, seconds));
        true
    }
}

static SENT: Mutex<Budget> = Mutex::new(Budget(BTreeMap::new()));

/// A token for the connection of a TCP measurement: for whom, from where
/// its channel came (for the log), which way, until when, and where the
/// connection goes.
struct Token {
    token: [u8; TOKEN_LEN],
    peer: SiteId,
    ip: IpAddr,
    up: bool,
    until: std::time::Instant,
    stream: oneshot::Sender<BufReader<TcpStream>>,
}

static TOKENS: Mutex<Vec<Token>> = Mutex::new(Vec::new());

/// A measurement that waits for its connection ([`bulk`]); its token is
/// gone when it is dropped.
struct Waiting {
    token: [u8; TOKEN_LEN],
    stream: oneshot::Receiver<BufReader<TcpStream>>,
}

impl Waiting {
    /// A new token for `peer` at `ip`, for bytes `up` to this box or down.
    fn open(peer: SiteId, ip: IpAddr, up: bool) -> Result<Self> {
        let token = crate::random::bytes::<TOKEN_LEN>()?;
        let (tx, stream) = oneshot::channel();
        let mut tokens = TOKENS
            .lock()
            .map_err(|_| anyhow!("the tokens of the measurements are unusable"))?;
        let now = std::time::Instant::now();
        tokens.retain(|t| t.until > now && !t.stream.is_closed());
        if tokens.len() >= MAX_TOKENS {
            bail!("too many measurements wait for their connection");
        }
        tokens.push(Token {
            token,
            peer,
            ip,
            up,
            until: now + TOKEN_TIME,
            stream: tx,
        });
        Ok(Self { token, stream })
    }

    /// The connection, once the peer opened it with the token.
    async fn arrived(&mut self) -> Result<BufReader<TcpStream>> {
        tokio::time::timeout(TOKEN_TIME, &mut self.stream)
            .await
            .context("the connection for the measurement did not come")?
            .context("the connection for the measurement did not come")
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        if let Ok(mut tokens) = TOKENS.lock() {
            tokens.retain(|t| !same_bytes(&t.token, &self.token));
        }
    }
}

/// Hands a connection for the bytes of a TCP measurement (its first line
/// [`BULK`] `args`) to the measurement whose token it names: once, while
/// the token holds, in its direction. From any address: a NAT with a pool
/// of public addresses may give it another one than the channel that got
/// the token. The token (random, only ever sent inside the channel) is
/// what counts; the bytes on the connection are zeros, so whoever could
/// see it on the path and use it first would spoil no more than that one
/// measurement (which it could anyway).
pub fn bulk(args: &str, from: SocketAddr, stream: BufReader<TcpStream>) -> Result<()> {
    let mut parts = args.split_whitespace();
    let token = parts.next().and_then(hex_decode::<TOKEN_LEN>);
    let up = match parts.next() {
        Some("up") => Some(true),
        Some("down") => Some(false),
        _ => None,
    };
    let (Some(token), Some(up), None) = (token, up, parts.next()) else {
        bail!("{from} opened a connection for a measurement without a token");
    };
    let found = {
        let mut tokens = TOKENS
            .lock()
            .map_err(|_| anyhow!("the tokens of the measurements are unusable"))?;
        // Every one compared in constant time; the one it names is used up.
        let at = tokens
            .iter()
            .map(|t| same_bytes(&t.token, &token))
            .fold((0, None), |(i, at), same| {
                (i + 1, if same { Some(i) } else { at })
            })
            .1;
        at.map(|at| tokens.swap_remove(at))
    };
    let Some(found) = found else {
        bail!("{from} opened a connection for a measurement with an unknown token");
    };
    if found.up != up || found.until <= std::time::Instant::now() {
        bail!(
            "{from} opened a connection for a measurement with the token of {} in another direction or too late",
            found.peer.fingerprint(),
        );
    }
    if found.ip != from.ip() {
        debug!(
            "the connection for the measurement of {} comes from {from}, its channel from {}",
            found.peer.fingerprint(),
            found.ip
        );
    }
    if found.stream.send(stream).is_err() {
        bail!("{from} opened a connection for a measurement that is over");
    }
    Ok(())
}

/// The interface of `stage` the tunnel to a peer comes in by.
fn stage_nic(keyed: &crate::sync_net::Keyed, stage: Stage) -> Result<String, String> {
    match stage {
        Stage::Transport => keyed
            .underlay
            .clone()
            .ok_or_else(|| "no transport interface to that site known".into()),
        Stage::Tunnel => keyed
            .tunnel
            .clone()
            .ok_or_else(|| "no tunnel to that site".into()),
    }
}

/// A refusal of RPS that is not news: as this box is set, or busy.
fn quiet(why: &str) -> bool {
    why.contains(crate::tuning::FIXED) || is_busy(why)
}

/// Serves `SPEED <client id> <client nonce> <measurement>`.
pub async fn serve<R, W>(
    args: &str,
    from: SocketAddr,
    offer: &Offer,
    inputs: &tokio::sync::mpsc::Sender<crate::daemon::Input>,
    reader: &mut R,
    write: &mut W,
) -> Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut parts = args.split_whitespace();
    let client = parts.next().and_then(|t| t.parse::<SiteId>().ok());
    let client_nonce = parts.next().and_then(hex_decode::<NONCE_LEN>);
    let ask = Ask::parse(&mut parts);
    let keyed = client.and_then(|id| offer.keyed.get(&id));
    let me = offer.me.as_ref().map(|m| m.0.id());
    let (Some(me), Some(client), Some(client_nonce), Some(ask), Some(keyed)) =
        (me, client, client_nonce, ask, keyed)
    else {
        write
            .write_all(b"NO unknown identity or measurement\n")
            .await?;
        bail!("{from} asked for a speed test with an unknown identity or measurement");
    };
    if !keyed.may_ask_from(from.ip()) {
        write
            .write_all(b"NO not from the address of that site\n")
            .await?;
        bail!("{from} asked for a speed test as {}", keyed.name);
    }
    let server_nonce = crate::random::bytes::<NONCE_LEN>()?;
    write
        .write_all(format!("OK {me} {}\n", hex_encode(&server_nonce)).as_bytes())
        .await?;
    let (tag, _) = read_tagged(reader, LINE_TIMEOUT).await?;
    let keys = &keyed.keys;
    let ids = ids(client, me);
    if !keys.sync_verify(
        &[
            LABEL_REQUEST,
            ids.as_bytes(),
            &client_nonce,
            &server_nonce,
            ask.line().as_bytes(),
        ],
        &tag,
    ) {
        bail!("{from} sent a wrong tag for a speed test");
    }
    let reply = |text: String| {
        let tag = keys.sync_tag(&[
            LABEL_REPLY,
            ids.as_bytes(),
            &client_nonce,
            &server_nonce,
            text.as_bytes(),
        ]);
        format!("{} {}\n{text}", hex_encode(&tag), text.len())
    };
    // What the client measured: kept, nothing to measure here.
    if ask.what == What::Measured {
        if let Some(down) = ask
            .note
            .first()
            .copied()
            .filter(|down| (1..=RATE_MAX).contains(down))
        {
            let _ = inputs
                .send(crate::daemon::Input::MeasuredUp {
                    peer: client,
                    bps: down,
                })
                .await;
        }
        write.write_all(reply("GO".into()).as_bytes()).await?;
        write.write_all(reply("OK".into()).as_bytes()).await?;
        write.shutdown().await?;
        return Ok(());
    }
    // Only a request with the right tag makes this box busy.
    let Some(busy) = Busy::take() else {
        write
            .write_all(reply(format!("NO {BUSY_TEXT}")).as_bytes())
            .await?;
        write.shutdown().await?;
        return Ok(());
    };
    if ask.what.sends()
        && !SENT
            .lock()
            .is_ok_and(|mut b| b.take(client, ask.seconds, std::time::Instant::now()))
    {
        drop(busy);
        write
            .write_all(reply(format!("NO {SENT_ENOUGH}")).as_bytes())
            .await?;
        write.shutdown().await?;
        return Ok(());
    }
    // The bytes of a TCP measurement on a connection of their own.
    let mut waiting = match ask.what {
        What::TcpUp | What::TcpDown => {
            Some(Waiting::open(client, from.ip(), ask.what == What::TcpUp)?)
        }
        _ => None,
    };
    let go = waiting
        .as_ref()
        .map_or_else(|| "GO".into(), |w| format!("GO {}", hex_encode(&w.token)));
    write.write_all(reply(go).as_bytes()).await?;
    // The last answer, given after this box is free again: the client asks
    // for the next measurement as soon as it has it.
    let last = match (ask.what, waiting.as_mut()) {
        (What::TcpUp, Some(waiting)) => {
            let mut bulk = waiting.arrived().await?;
            let before = CpuTimes::now();
            let (bytes, took) = receive(&mut bulk, ask.duration() + TIMEOUT).await?;
            let core = CpuTimes::now().busiest_since(&before);
            Some(format!("{bytes} {} {}", took.as_micros(), core_text(core)))
        }
        (What::TcpDown, Some(waiting)) => {
            let mut bulk = waiting.arrived().await?;
            // What it sends with (the default of this box when the
            // connection came in), told after the bytes: a client of an
            // older version does not read it.
            let congestion =
                crate::sockopt::tcp_congestion(bulk.get_ref()).unwrap_or_else(|_| "-".into());
            send_for(&mut bulk, ask.duration(), ask.duration() + TIMEOUT).await?;
            Some(congestion)
        }
        (What::TcpUp | What::TcpDown, None) => None,
        (What::TunnelUp, _) => {
            let tunnel = keyed.tunnel.clone().context("no tunnel to that site")?;
            let mut counter = Counter::start(&tunnel, ask.magic).await?;
            let mut seen = Arrivals::new(ask.seconds);
            let before = CpuTimes::now();
            write.write_all(reply("READY".into()).as_bytes()).await?;
            let line = counting(
                &mut counter,
                &mut seen,
                read_line(reader, ask.duration() + TIMEOUT),
            )
            .await?;
            if line.trim() != "DONE" {
                bail!("{from} did not finish the speed test");
            }
            let arrived = counter.stop().await?;
            let core = seen
                .core()
                .or_else(|| CpuTimes::now().busiest_since(&before));
            Some(format!(
                "{arrived} {} {}",
                seen.rate(ask.size).unwrap_or(0),
                core_text(core)
            ))
        }
        (What::TunnelDown, _) => {
            let tunnel = keyed.tunnel.clone().context("no tunnel to that site")?;
            let (frames, seconds, pace) = (frames(ask.size, ask.magic), ask.seconds, ask.pace());
            let lifted = crate::shaping::Lifted::take(inputs, client).await;
            if lifted.gone() {
                let (sent, took) =
                    tokio::task::spawn_blocking(move || blast(&tunnel, &frames, seconds, pace))
                        .await??;
                drop(lifted);
                Some(format!("{sent} {}", took.as_micros()))
            } else {
                // The peer would measure the shaper (and keep its rate).
                Some(format!("ERR {SHAPER_STAYS}"))
            }
        }
        // (Answered above.)
        (What::Measured, _) => None,
        (What::Rps(rps) | What::RpsTunnel(rps), _) => {
            let stage = match ask.what {
                What::Rps(_) => Stage::Transport,
                _ => Stage::Tunnel,
            };
            // With whether this box has the third setting.
            let result = stage_nic(keyed, stage).and_then(|nic| {
                crate::tuning::try_setting(&nic, &client.to_string(), rps, LEASE)?;
                let noirq = crate::tuning::without_irq(&nic).is_ok();
                Ok(format!("{nic} {}", u8::from(noirq)))
            });
            let event = match (&result, stage) {
                (Err(why), _) if quiet(why) => None,
                // The third setting does not exist here (the answer to the
                // first setting said so).
                (Err(_), _) if rps == Rps::NoIrq => None,
                (Err(why), Stage::Transport) => Some(TunedBy::Refused(why.clone())),
                (Ok(_), Stage::Transport) => Some(TunedBy::Measuring),
                // (The transport's result stays what the status shows.)
                (_, Stage::Tunnel) => None,
            };
            tuned_by(inputs, client, event).await;
            Some(match result {
                Ok(text) => format!("OK {text}"),
                Err(why) => format!("ERR {why}"),
            })
        }
        // What this tunnel received here, with the others of the NIC: the
        // NIC keeps what all of them speak for (where it could not tell the
        // settings apart, what they measured before). Only right after the
        // peer measured with it (its lease), and only rates that can be.
        (
            What::KeepRps | What::KeepRpsTunnel | What::Inconclusive | What::InconclusiveTunnel,
            _,
        ) => {
            let stage = match ask.what {
                What::KeepRps | What::Inconclusive => Stage::Transport,
                _ => Stage::Tunnel,
            };
            let keep = matches!(ask.what, What::KeepRps | What::KeepRpsTunnel);
            let peer = client.to_string();
            let result = stage_nic(keyed, stage).and_then(|nic| {
                let rates = ask
                    .rates()
                    .ok_or_else(|| "the rates are not plausible".to_string())?;
                if !crate::tuning::leased(&nic, &peer) {
                    return Err(format!(
                        "RPS of {nic} was not set for a measurement with this site just now"
                    ));
                }
                let (d, text) = if keep {
                    let d = crate::tuning::record(&nic, &peer, rates)?;
                    (d, side_text(&nic, d.rps, rates, d))
                } else {
                    let d = crate::tuning::forgo(&nic, &peer)?;
                    (d, as_before(&nic, d.rps, INCONCLUSIVE, rates))
                };
                info!(
                    "Calibrated the receive work with \"{}\": here {text}",
                    keyed.name
                );
                Ok((kept_text(&nic, d), text))
            });
            let event = match (&result, stage) {
                (Err(why), _) if quiet(why) => None,
                (Err(why), Stage::Transport) => Some(TunedBy::Refused(why.clone())),
                (Err(_), Stage::Tunnel) => None,
                (Ok((_, text)), Stage::Transport) => Some(TunedBy::Kept(text.clone())),
                (Ok((_, text)), Stage::Tunnel) => Some(TunedBy::KeptTunnel(text.clone())),
            };
            tuned_by(inputs, client, event).await;
            Some(match result {
                Ok((kept, _)) => format!("OK {kept}"),
                Err(why) => format!("ERR {why}"),
            })
        }
    };
    drop((busy, waiting));
    if let Some(text) = last {
        write.write_all(reply(text).as_bytes()).await?;
    }
    write.shutdown().await?;
    Ok(())
}

/// Tells the controller what a peer that calibrates did here, if anything.
async fn tuned_by(
    inputs: &tokio::sync::mpsc::Sender<crate::daemon::Input>,
    peer: SiteId,
    event: Option<TunedBy>,
) {
    if let Some(event) = event {
        let _ = inputs
            .send(crate::daemon::Input::TunedBy { peer, event })
            .await;
    }
}

// ---- the side that asks -----------------------------------------------------

/// The peer of a speed test.
#[derive(Clone)]
pub struct Peer {
    /// Its name.
    pub name: String,
    /// Its control port.
    pub control: SocketAddr,
    /// Where the connections leave from over IPv6 (this site's address,
    /// see [`crate::net::connect`]).
    pub local: Option<std::net::IpAddr>,
    /// This box.
    pub me: Arc<Identity>,
    /// Its identity.
    pub id: SiteId,
    /// The keys of the tunnel to it.
    pub keys: Arc<PairKeys>,
    /// The tunnel interface to it.
    pub tunnel: String,
    /// The measured path MTU to it.
    pub pmtu: Option<u16>,
    /// How the tunnel to it is wrapped on the path (inside WireGuard or
    /// not): what its frames grow by.
    pub encap: mtu::Encap,
    /// How this box sends into the tunnel where it is plain (direct or
    /// through NAT; `None`: encrypted), for what the test means.
    pub mode: Option<wanderlan_core::config::TunnelMode>,
    /// It is a server as this site is: each end sets how it sends.
    pub between_servers: bool,
    /// The UDP port of the peer for the tunnel (its WireGuard port where
    /// the tunnel is encrypted), the same.
    pub port: u16,
}

/// An authenticated channel for one measurement, with the token for the
/// connection of its bytes (TCP).
struct Conn {
    reader: BufReader<ReadHalf<DuplexStream>>,
    write: WriteHalf<DuplexStream>,
    client_nonce: [u8; NONCE_LEN],
    server_nonce: [u8; NONCE_LEN],
    token: Option<[u8; TOKEN_LEN]>,
}

impl Peer {
    /// [`Peer::connect_once`], again for a moment while the peer still
    /// finishes the measurement before.
    async fn connect(&self, ask: &Ask) -> Result<Conn> {
        let mut tries = 0;
        loop {
            match self.connect_once(ask).await {
                Err(e) if tries < BUSY_TRIES && format!("{e}").contains(BUSY_TEXT) => {
                    tries += 1;
                    tokio::time::sleep(BUSY_PAUSE).await;
                }
                result => return result,
            }
        }
    }

    async fn connect_once(&self, ask: &Ask) -> Result<Conn> {
        let stream = tokio::time::timeout(TIMEOUT, crate::net::connect(self.control, self.local))
            .await
            .context("timeout while connecting")?
            .with_context(|| format!("cannot connect to {}", self.control))?;
        let (plain, _) = crate::sync_net::connect_channel(
            self.control,
            self.local,
            &self.me,
            Some(self.id),
            stream,
        )
        .await?;
        let (read, mut write) = tokio::io::split(plain);
        let mut reader = BufReader::new(read);
        let client_nonce = crate::random::bytes::<NONCE_LEN>()?;
        write
            .write_all(
                format!(
                    "SPEED {} {} {}\n",
                    self.me.id(),
                    hex_encode(&client_nonce),
                    ask.line()
                )
                .as_bytes(),
            )
            .await?;
        let line = read_line(&mut reader, TIMEOUT).await?;
        let line = line.trim();
        if line.is_empty() {
            bail!("\"{}\" closed the connection", self.name);
        }
        if let Some(reason) = line.strip_prefix("NO ") {
            bail!("\"{}\" refused: {reason}", self.name);
        }
        let mut parts = line
            .strip_prefix("OK ")
            .unwrap_or_default()
            .split_whitespace();
        let server = parts.next().and_then(|t| t.parse::<SiteId>().ok());
        let server_nonce = parts.next().and_then(hex_decode::<NONCE_LEN>);
        let (Some(server), Some(server_nonce)) = (server, server_nonce) else {
            bail!("\"{}\" answered something else: {line}", self.name);
        };
        if server != self.id {
            bail!(
                "{} answers with another identity: another box at that address?",
                self.control
            );
        }
        let tag = self.keys.sync_tag(&[
            LABEL_REQUEST,
            ids(self.me.id(), self.id).as_bytes(),
            &client_nonce,
            &server_nonce,
            ask.line().as_bytes(),
        ]);
        write
            .write_all(format!("{} 0\n", hex_encode(&tag)).as_bytes())
            .await?;
        let mut conn = Conn {
            reader,
            write,
            client_nonce,
            server_nonce,
            token: None,
        };
        // The peer says whether it is free only after it checked the tag.
        let text = self.reply(&mut conn, TIMEOUT).await.with_context(|| {
            format!(
                "\"{}\" did not confirm the measurement (the same version of wanderlan at both ends?)",
                self.name
            )
        })?;
        let token = text.strip_prefix("GO ").map(hex_decode::<TOKEN_LEN>);
        match (text.as_str(), text.strip_prefix("NO "), token) {
            ("GO", _, _) => Ok(conn),
            (_, _, Some(Some(token))) => {
                conn.token = Some(token);
                Ok(conn)
            }
            (_, Some(reason), _) => bail!("\"{}\" refused: {reason}", self.name),
            _ => bail!("\"{}\" answered something else: {text}", self.name),
        }
    }

    /// Opens the connection for the bytes of a TCP measurement with the
    /// `token` its channel gave.
    async fn bulk(&self, token: &[u8; TOKEN_LEN], up: bool) -> Result<TcpStream> {
        let mut stream =
            tokio::time::timeout(TIMEOUT, crate::net::connect(self.control, self.local))
                .await
                .context("timeout while connecting")?
                .with_context(|| format!("cannot connect to {}", self.control))?;
        let way = if up { "up" } else { "down" };
        stream
            .write_all(format!("{BULK}{} {way}\n", hex_encode(token)).as_bytes())
            .await?;
        Ok(stream)
    }

    async fn reply(&self, conn: &mut Conn, wait: Duration) -> Result<String> {
        let (tag, text) = read_tagged(&mut conn.reader, wait).await?;
        if !self.keys.sync_verify(
            &[
                LABEL_REPLY,
                ids(self.me.id(), self.id).as_bytes(),
                &conn.client_nonce,
                &conn.server_nonce,
                &text,
            ],
            &tag,
        ) {
            bail!("\"{}\" answered with a wrong tag", self.name);
        }
        // (Why it refuses goes into the log of the daemon.)
        let text = String::from_utf8(text).context("the answer is not text")?;
        Ok(wanderlan_core::text::line(&text))
    }

    /// Sets RPS on the peer (of `stage`) for a measurement: the interface
    /// there and whether it has the third setting, or why not.
    async fn set_rps(&self, stage: Stage, rps: Rps) -> Result<Result<(String, bool), String>> {
        let what = match stage {
            Stage::Transport => What::Rps(rps),
            Stage::Tunnel => What::RpsTunnel(rps),
        };
        let mut conn = self.connect(&Ask::rps(what, None)).await?;
        let text = self.reply(&mut conn, TIMEOUT).await?;
        Ok(
            answer(&text).and_then(|ok| match ok.split_whitespace().collect::<Vec<_>>()[..] {
                [nic, noirq @ ("0" | "1")] => Ok((nic.to_string(), noirq == "1")),
                _ => Err(format!("answered something else: {ok}")),
            }),
        )
    }

    /// Keeps on the peer (of `stage`) what was measured there with each
    /// setting: what its NIC keeps (the interface, what all its tunnels
    /// speak for), or why not.
    async fn keep_rps(
        &self,
        stage: Stage,
        rates: Rates,
    ) -> Result<Result<(String, crate::tuning::Decision), String>> {
        let what = match stage {
            Stage::Transport => What::KeepRps,
            Stage::Tunnel => What::KeepRpsTunnel,
        };
        let mut conn = self.connect(&Ask::rps(what, Some(rates))).await?;
        let text = self.reply(&mut conn, TIMEOUT).await?;
        Ok(answer(&text)
            .and_then(|ok| parse_kept(ok).ok_or_else(|| format!("answered something else: {ok}"))))
    }

    /// Tells the peer (of `stage`) that what was measured there with each
    /// setting cannot tell them apart ([`inconclusive`]): its NIC keeps
    /// what was measured before (the interface, what all its tunnels speak
    /// for), or why not.
    async fn inconclusive(
        &self,
        stage: Stage,
        rates: Rates,
    ) -> Result<Result<(String, crate::tuning::Decision), String>> {
        let what = match stage {
            Stage::Transport => What::Inconclusive,
            Stage::Tunnel => What::InconclusiveTunnel,
        };
        let mut conn = self.connect(&Ask::rps(what, Some(rates))).await?;
        let text = self.reply(&mut conn, TIMEOUT).await?;
        Ok(answer(&text)
            .and_then(|ok| parse_kept(ok).ok_or_else(|| format!("answered something else: {ok}"))))
    }

    /// Tells the peer what was measured through the tunnel (bit/s of the
    /// tunnel packets on the transport, `down` from it, `up` to it): its
    /// shaper follows with `shape = "auto"`.
    async fn report(&self, down: u64, up: u64) {
        let ask = Ask {
            what: What::Measured,
            seconds: 1,
            size: FRAME_MAX,
            magic: [0; 4],
            note: vec![down, up],
        };
        let told = async {
            let mut conn = self.connect(&ask).await?;
            self.reply(&mut conn, TIMEOUT).await
        };
        if let Err(e) = told.await {
            debug!("\"{}\" was not told what was measured: {e:#}", self.name);
        }
    }

    async fn tcp(&self, up: bool, seconds: u32) -> Result<SpeedRun> {
        let ask = Ask {
            what: if up { What::TcpUp } else { What::TcpDown },
            seconds,
            size: FRAME_MAX,
            magic: [0; 4],
            note: Vec::new(),
        };
        let mut conn = self.connect(&ask).await?;
        let token = conn
            .token
            .with_context(|| format!("\"{}\" gave no token for the measurement", self.name))?;
        let mut bulk = self.bulk(&token, up).await?;
        let (bytes, took, core, congestion) = if up {
            // The sender's: this box's.
            let congestion = crate::sockopt::tcp_congestion(&bulk).ok();
            send_for(&mut bulk, ask.duration(), ask.duration() + TIMEOUT).await?;
            let text = self.reply(&mut conn, TIMEOUT).await?;
            let mut parts = text.split_whitespace();
            let bytes: u64 = parts
                .next()
                .and_then(|b| b.parse().ok())
                .context("no bytes")?;
            let micros: u64 = parts
                .next()
                .and_then(|m| m.parse().ok())
                .context("no time")?;
            let core = parse_core(parts);
            (bytes, Duration::from_micros(micros), core, congestion)
        } else {
            let before = CpuTimes::now();
            let (bytes, took) = receive(&mut bulk, ask.duration() + TIMEOUT).await?;
            let core = CpuTimes::now()
                .busiest_since(&before)
                .map(|(c, s, _)| (c, s));
            // The sender's, as the peer tells it after the bytes (an older
            // version closes the channel without).
            let congestion = self
                .reply(&mut conn, TIMEOUT)
                .await
                .ok()
                .and_then(|text| congestion_name(&text));
            (bytes, took, core, congestion)
        };
        if bytes == 0 {
            bail!("nothing arrived");
        }
        Ok(SpeedRun {
            frame: None,
            up,
            bits_per_second: rate(bytes, took),
            sent: None,
            arrived: None,
            sender_limited: false,
            busiest_core: core,
            congestion,
            error: None,
        })
    }

    /// Frames of `size` through the tunnel for `seconds` (`up`: to the
    /// peer), at most at `pace` (bit/s): the measurement, and how fast they
    /// were sent (bit/s).
    async fn tunnel(
        &self,
        up: bool,
        seconds: u32,
        size: u16,
        pace: Option<u64>,
    ) -> Result<(SpeedRun, u64)> {
        let magic = crate::random::bytes::<4>()?;
        let ask = Ask {
            what: if up { What::TunnelUp } else { What::TunnelDown },
            seconds,
            size,
            magic,
            note: if up {
                Vec::new()
            } else {
                pace.into_iter().collect()
            },
        };
        let number = |part: Option<&str>, what: &str| -> Result<u64> {
            part.and_then(|p| p.parse().ok())
                .with_context(|| format!("no {what}"))
        };
        let (sent, arrived, took, steady, core) = if up {
            let mut conn = self.connect(&ask).await?;
            if self.reply(&mut conn, TIMEOUT).await? != "READY" {
                bail!("\"{}\" is not ready", self.name);
            }
            let (tunnel, frames) = (self.tunnel.clone(), frames(size, magic));
            let (sent, took) =
                tokio::task::spawn_blocking(move || blast(&tunnel, &frames, seconds, pace))
                    .await??;
            conn.write.write_all(b"DONE\n").await?;
            let text = self.reply(&mut conn, TIMEOUT + SETTLE).await?;
            let mut parts = text.split_whitespace();
            let arrived = number(parts.next(), "count")?;
            let steady = number(parts.next(), "rate")?;
            (sent, arrived, took, Some(steady), parse_core(parts))
        } else {
            let mut counter = Counter::start(&self.tunnel, magic).await?;
            let mut seen = Arrivals::new(seconds);
            let before = CpuTimes::now();
            let mut conn = self.connect(&ask).await?;
            let text = counting(
                &mut counter,
                &mut seen,
                self.reply(&mut conn, ask.duration() + TIMEOUT),
            )
            .await?;
            if let Some(why) = text.strip_prefix("ERR ") {
                bail!("\"{}\": {why}", self.name);
            }
            let arrived = counter.stop().await?;
            let core = seen
                .core()
                .or_else(|| CpuTimes::now().busiest_since(&before))
                .map(|(c, s, _)| (c, s));
            let mut parts = text.split_whitespace();
            let sent = number(parts.next(), "count")?;
            let micros = number(parts.next(), "time")?;
            (
                sent,
                arrived,
                Duration::from_micros(micros),
                seen.rate(size),
                core,
            )
        };
        // Nothing at all: the tunnel does not carry them (yet), not a speed.
        if arrived == 0 {
            bail!("none of the {sent} test frames arrived");
        }
        let bytes = |frames: u64| frames.saturating_mul(u64::from(size));
        let run = SpeedRun {
            frame: Some(size),
            up,
            // What arrived per second while they came steadily; where that
            // could not be told, all that arrived over the sending time.
            bits_per_second: steady
                .filter(|bps| *bps > 0)
                .unwrap_or_else(|| rate(bytes(arrived), took)),
            sent: Some(sent),
            arrived: Some(arrived),
            sender_limited: false,
            busiest_core: core,
            congestion: None,
            error: None,
        };
        Ok((run, rate(bytes(sent), took)))
    }

    /// [`Peer::tunnel`] at the pace of that way: again twice as fast while
    /// the pace held the frames back ([`Pace::held_back`]; it stays raised
    /// for what follows). The measurement that carried the most, limited by
    /// the sender ([`SpeedRun::sender_limited`]) where the last one lost
    /// nothing and was not held back: it was sent slower than its pace (or
    /// as fast as the sender could), and the way took all of it.
    async fn flood(&self, up: bool, seconds: u32, size: u16, pace: &mut Pace) -> Result<SpeedRun> {
        let mut best: Option<SpeedRun> = None;
        loop {
            let (run, sent) = match self.tunnel(up, seconds, size, pace.of(up)).await {
                Ok(measured) => measured,
                // One raised that failed: what was measured before counts.
                Err(e) => return best.ok_or(e),
            };
            let held_back = pace.held_back(up, &run, sent);
            let sender_limited = !held_back && !frames_lost(&run);
            let more = best
                .as_ref()
                .is_none_or(|b| run.bits_per_second > b.bits_per_second);
            if more {
                best = Some(run);
            }
            if !held_back {
                let mut best = best.context("nothing measured")?;
                best.sender_limited = sender_limited;
                return Ok(best);
            }
            pace.raise(up);
        }
    }
}

/// `OK <rest>` (the rest) or `ERR <why>` (why).
fn answer(text: &str) -> Result<&str, String> {
    match (text.strip_prefix("OK "), text.strip_prefix("ERR ")) {
        (Some(ok), _) => Ok(ok),
        (None, Some(why)) => Err(why.to_string()),
        (None, None) => Err(text.to_string()),
    }
}

/// How fast the test frames are sent each way (bit/s of the frames; none:
/// as fast as the sender can): twice what TCP carried that way at first
/// (none where TCP failed), twice as fast again while nearly all of them
/// arrive, [`RAISES`] times at most (the last time without a pace).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Pace {
    up: Option<u64>,
    down: Option<u64>,
    raised_up: u32,
    raised_down: u32,
}

impl Pace {
    /// From what TCP carried up and down (bit/s).
    fn from_tcp(up: Option<u64>, down: Option<u64>) -> Self {
        let twice = |bps: Option<u64>| bps.filter(|b| *b > 0).map(|b| b.saturating_mul(2));
        Self {
            up: twice(up),
            down: twice(down),
            ..Self::default()
        }
    }

    /// That of one way.
    fn of(&self, up: bool) -> Option<u64> {
        if up { self.up } else { self.down }
    }

    /// The pace of that way held `run` back: nearly all of its frames
    /// arrived, and they were sent nearly as fast as it allows (`sent`,
    /// bit/s; else the sender could not do more).
    fn held_back(&self, up: bool, run: &SpeedRun, sent: u64) -> bool {
        let Some(pace) = self.of(up) else {
            return false;
        };
        !frames_lost(run) && nearly_all(sent, pace)
    }

    /// Twice as fast that way; after [`RAISES`] as fast as the sender can.
    fn raise(&mut self, up: bool) {
        let (pace, raised) = if up {
            (&mut self.up, &mut self.raised_up)
        } else {
            (&mut self.down, &mut self.raised_down)
        };
        *raised += 1;
        *pace = pace
            .filter(|_| *raised < RAISES)
            .map(|p| p.saturating_mul(2));
    }
}

/// `part` is at least [`ARRIVED_ALL`] % of `all`.
fn nearly_all(part: u64, all: u64) -> bool {
    u128::from(part) * 100 >= u128::from(all) * u128::from(ARRIVED_ALL)
}

/// Test frames of `run` were lost on the way: fewer than [`ARRIVED_ALL`] %
/// of them arrived (or that is not known). Where nearly all arrived,
/// nothing gave way under them: the sender sent no more.
pub fn frames_lost(run: &SpeedRun) -> bool {
    !run.sent
        .zip(run.arrived)
        .is_some_and(|(sent, arrived)| nearly_all(arrived, sent))
}

/// A measurement that failed.
fn failed(frame: Option<u16>, up: bool, error: &anyhow::Error) -> SpeedRun {
    SpeedRun {
        frame,
        up,
        bits_per_second: 0,
        sent: None,
        arrived: None,
        sender_limited: false,
        busiest_core: None,
        congestion: None,
        error: Some(format!("{error:#}")),
    }
}

/// The speed test with `peer`: TCP and full frames through the tunnel both
/// ways, and frames that fit the path where full ones are split (paced, see
/// [`Pace`]). With `inputs` (the daemon) the shaper of the tunnel is lifted
/// meanwhile, and what the tunnel carried towards the peer is what `shape =
/// "auto"` shapes below.
pub async fn run(
    peer: Peer,
    seconds: u32,
    inputs: Option<tokio::sync::mpsc::Sender<crate::daemon::Input>>,
) -> Result<Speedtest, String> {
    let Some(_busy) = Busy::take() else {
        return Err("another speed test is running on this box".into());
    };
    // Only now: a test refused as busy must not end the lift of another.
    let lifted = match &inputs {
        Some(inputs) => Some(crate::shaping::Lifted::take(inputs, peer.id).await),
        None => None,
    };
    let mut runs = Vec::new();
    for up in [true, false] {
        runs.push(
            peer.tcp(up, seconds)
                .await
                .unwrap_or_else(|e| failed(None, up, &e)),
        );
    }
    let mut pace = Pace::from_tcp(
        crate::shaping::tcp_of(&runs, true),
        crate::shaping::tcp_of(&runs, false),
    );
    let mut sizes = vec![FRAME_MAX];
    let fits = fitting_frame(peer.encap, peer.pmtu);
    if fits != FRAME_MAX {
        sizes.push(fits);
    }
    for size in sizes {
        for up in [true, false] {
            runs.push(
                peer.flood(up, seconds, size, &mut pace)
                    .await
                    .unwrap_or_else(|e| failed(Some(size), up, &e)),
            );
        }
    }
    let gone = lifted.as_ref().is_some_and(crate::shaping::Lifted::gone);
    drop(lifted);
    let test = Speedtest {
        peer: peer.name.clone(),
        address: peer.control.ip().to_string(),
        seconds,
        pmtu: peer.pmtu,
        encrypted: peer.encap.wireguard,
        mode: peer.mode,
        between_servers: peer.between_servers,
        port: Some(peer.port),
        runs,
    };
    let collapsed = |way: &str, why: &str| {
        warn!(
            "The tunnel {way} \"{}\" collapsed under the speed test ({why}): what it carried is not taken for shape = auto",
            peer.name
        );
    };
    let up = match crate::shaping::measured(&test, true, peer.encap) {
        Ok(up) => up,
        Err(why) => {
            collapsed("to", &why);
            None
        }
    };
    if let (Some(inputs), Some(bps)) = (&inputs, up) {
        if gone {
            let _ = inputs
                .send(crate::daemon::Input::MeasuredUp { peer: peer.id, bps })
                .await;
        } else {
            warn!(
                "The shaper of the tunnel to \"{}\" could not be lifted for the speed test: what it carried is not taken for shape = auto",
                peer.name
            );
        }
    }
    // (The peer lifted its own shaper for what it sent, or refused.)
    match crate::shaping::measured(&test, false, peer.encap) {
        Ok(Some(down)) => peer.report(down, up.unwrap_or(0)).await,
        Ok(None) => {}
        Err(why) => collapsed("from", &why),
    }
    Ok(test)
}

/// The largest test frame that crosses the path to a peer whole: a full
/// one, or where the path MTU is below the largest probe of the tunnel
/// ([`mtu::Encap::probe_max`]) the frame of the largest inner packet that
/// fits ([`mtu::Encap::inner_limit`]: what the tunnel wraps around a frame,
/// outer IP, UDP and VXLAN headers, and WireGuard's with its padding where
/// it runs inside; full frames are split there).
fn fitting_frame(encap: mtu::Encap, pmtu: Option<u16>) -> u16 {
    pmtu.and_then(|pmtu| encap.inner_limit(pmtu))
        .map(|limit| limit + mtu::ETHERNET_VLAN)
        .filter(|fits| (FRAME_MIN..FRAME_MAX).contains(fits))
        .unwrap_or(FRAME_MAX)
}

/// One measurement of a calibration: what arrived (bit/s), with frames that
/// fit the path (split ones would all land on one core of the receiver: RPS
/// spreads IP fragments by their addresses only), at the pace of that way,
/// whether frames were lost on the way ([`frames_lost`]), and whether the
/// sender limited it ([`SpeedRun::sender_limited`]). Tried twice; a
/// measurement that fails does not count as nothing arriving.
async fn measure(peer: &Peer, up: bool, pace: &mut Pace) -> Result<(u64, bool, bool), String> {
    let size = fitting_frame(peer.encap, peer.pmtu);
    let run = match peer.flood(up, RUN_SECONDS, size, pace).await {
        Ok(run) => run,
        Err(_) => peer
            .flood(up, RUN_SECONDS, size, pace)
            .await
            .map_err(|e| format!("a measurement failed: {e:#}"))?,
    };
    Ok((run.bits_per_second, frames_lost(&run), run.sender_limited))
}

/// What was measured for one box in a calibration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Side {
    /// The interface its tunnel packets come in by.
    pub nic: Option<String>,
    /// Its setting of RPS (none: it could not be changed there).
    pub rps: Option<Rps>,
    /// What it received with each setting (medians, bit/s; on without the
    /// IRQ cores where it has that).
    pub rates: Rates,
    /// Why RPS could not be changed there.
    pub why_not: Option<String>,
    /// What its NIC keeps from all of its tunnels.
    pub card: Option<crate::tuning::Decision>,
    /// Test frames to it were lost on the way in a run ([`frames_lost`]);
    /// else the sender set the rate, and nothing gave way.
    pub lost: bool,
    /// The sender limited most runs of the setting it received the most
    /// with ([`sender_limited`]).
    pub sender_limited: bool,
}

impl Side {
    /// What it received with the setting its NIC keeps (bit/s), else
    /// (nothing could be changed) the most of all.
    pub fn kept(&self) -> u64 {
        self.rps
            .and_then(|rps| self.rates.of(rps))
            .unwrap_or_else(|| self.rates.best())
    }
}

/// What a box keeps, in words: the NIC's setting, what this tunnel
/// measured, and with several tunnels on the NIC what all of them did.
pub fn side_text(nic: &str, rps: Rps, rates: Rates, card: crate::tuning::Decision) -> String {
    let rps = rps.words();
    if card.tunnels > 1 {
        format!(
            "{nic} RPS {rps} (this tunnel: {}; {nic} over {} tunnels: {})",
            summary(&rates),
            card.tunnels,
            summary(&card.rates)
        )
    } else {
        format!("{nic} RPS {rps} ({})", summary(&rates))
    }
}

/// The answer to `keep-rps*`: `<nic> <off|on|noirq> <tunnels> <off bit/s>
/// <on bit/s> <bit/s without the IRQ cores>` (`-` where not all the tunnels
/// of the NIC measured it).
fn kept_text(nic: &str, d: crate::tuning::Decision) -> String {
    format!(
        "{nic} {} {} {} {} {}",
        d.rps.token(),
        d.tunnels,
        d.rates.off,
        d.rates.on,
        d.rates
            .noirq
            .map_or_else(|| "-".to_string(), |v| v.to_string())
    )
}

/// What the peer's NIC keeps, from [`kept_text`].
fn parse_kept(text: &str) -> Option<(String, crate::tuning::Decision)> {
    let [nic, rps, tunnels, off, on, noirq] = text.split_whitespace().collect::<Vec<_>>()[..]
    else {
        return None;
    };
    Some((
        nic.to_string(),
        crate::tuning::Decision {
            rps: Rps::parse(rps)?,
            tunnels: tunnels.parse().ok()?,
            rates: Rates {
                off: off.parse().ok()?,
                on: on.parse().ok()?,
                noirq: match noirq {
                    "-" => None,
                    v => Some(v.parse().ok()?),
                },
            },
        },
    ))
}

/// The result of a calibration: this box and the peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Calibration {
    /// This box (its transport interface).
    pub here: Side,
    /// The peer.
    pub there: Side,
    /// The tunnel interface here, where `rps_tunnel` was measured.
    pub here_tunnel: Option<Side>,
    /// That of the peer.
    pub there_tunnel: Option<Side>,
    /// What the tunnel carried towards the peer with the settings kept
    /// (bit/s of the tunnel packets on the transport), for `shape = "auto"`
    /// here: none where nothing was measured, or where it collapsed under
    /// the frames.
    pub measured_up: Option<u64>,
    /// The stage of the tunnel interfaces failed (why): an automatic
    /// calibration is tried again, as one that failed as a whole.
    pub tunnel_failed: Option<String>,
}

/// The middle of the measurements.
fn median(values: &mut [u64]) -> u64 {
    values.sort_unstable();
    values.get(values.len() / 2).copied().unwrap_or(0)
}

/// What was measured, in words.
pub fn summary(rates: &Rates) -> String {
    let words = |bps: u64| {
        #[allow(clippy::cast_precision_loss)]
        let v = bps as f64;
        if v >= 1e9 {
            format!("{:.2} Gbit/s", v / 1e9)
        } else {
            format!("{:.0} Mbit/s", v / 1e6)
        }
    };
    let mut text = format!("off {}, on {}", words(rates.off), words(rates.on));
    if let Some(noirq) = rates.noirq {
        text.push_str(&format!(", without IRQ cores {}", words(noirq)));
    }
    text
}

/// What can be changed for a stage of a calibration: the interface here and
/// why not, the one of the peer and why not, and whether each has the third
/// setting (on without the IRQ cores). Asking the peer sets RPS there off
/// for a moment ([`LEASE`]); that of its tunnel interface stays so for the
/// transport's stage ([`hold_off`]).
struct Can {
    here: Option<String>,
    here_why: Option<String>,
    here_noirq: bool,
    there: Option<String>,
    there_why: Option<String>,
    there_noirq: bool,
}

impl Can {
    /// Neither box can change it.
    fn neither(&self) -> bool {
        self.here_why.is_some() && self.there_why.is_some()
    }
}

/// [`Can`] for `stage`, `nic` the interface here; an error where the peer's
/// is measured with another peer right now (busy: later).
async fn can(peer: &Peer, stage: Stage, nic: Option<String>) -> Result<Can, String> {
    let here_why = match (&nic, stage) {
        (Some(nic), _) => crate::tuning::cannot(nic),
        (None, Stage::Transport) => Some("no transport interface to that site known".into()),
        (None, Stage::Tunnel) => Some("no tunnel interface to that site".into()),
    };
    let there = peer
        .set_rps(stage, Rps::Off)
        .await
        .map_err(|e| format!("{e:#}"))?;
    let (there, there_why, there_noirq) = match there {
        Ok((nic, noirq)) => (Some(nic), None, noirq),
        Err(why) if is_busy(&why) => return Err(format!("\"{}\": {why}", peer.name)),
        Err(why) => (None, Some(why), false),
    };
    // Off here too while the other stage measures (with `auto`).
    if let (Some(nic), None) = (&nic, &here_why) {
        crate::tuning::try_setting(nic, &peer.id.to_string(), Rps::Off, LEASE)?;
    }
    // The third setting, where this box has it.
    let here_noirq = match (&nic, &here_why) {
        (Some(nic), None) => match crate::tuning::without_irq(nic) {
            Ok(cores) => {
                debug!("RPS of {nic} is also measured without the IRQ cores {cores:?}");
                true
            }
            Err(why) => {
                debug!("RPS of {nic} is not measured without the IRQ cores: {why}");
                false
            }
        },
        _ => false,
    };
    Ok(Can {
        here: nic,
        here_why,
        here_noirq,
        there,
        there_why,
        there_noirq,
    })
}

/// Keeps RPS of `off` off for another [`LEASE`], here and there where it
/// was set off ([`can`]): the stage before it takes longer than one lease.
async fn hold_off(peer: &Peer, off: &Can) {
    if let (Some(nic), None) = (&off.here, &off.here_why)
        && let Err(why) = crate::tuning::try_setting(nic, &peer.id.to_string(), Rps::Off, LEASE)
    {
        debug!("RPS of {nic} not kept off: {why}");
    }
    if off.there_why.is_none() {
        match peer.set_rps(Stage::Tunnel, Rps::Off).await {
            Ok(Ok(_)) => {}
            Ok(Err(why)) => debug!("RPS at \"{}\" not kept off: {why}", peer.name),
            Err(e) => debug!("RPS at \"{}\" not kept off: {e:#}", peer.name),
        }
    }
}

/// Measures RPS of `stage` off and on, and on without the IRQ cores where
/// either box has that (the other has it on meanwhile), here and there
/// where `can` says so, both ways, [`RUNS`] times each (alternating, so
/// that a change of the load hits all alike), at `pace`: what each box
/// received with each (medians, bit/s), and what each keeps. RPS of `off`
/// (the tunnel interfaces while the transport is measured) stays off
/// meanwhile.
async fn measure_stage(
    peer: &Peer,
    stage: Stage,
    can: Can,
    off: Option<&Can>,
    pace: &mut Pace,
) -> Result<(Side, Side), String> {
    let mut settings = vec![Rps::Off, Rps::On];
    if can.here_noirq || can.there_noirq {
        settings.push(Rps::NoIrq);
    }
    // A box without the third setting: on instead.
    let setting = |rps: Rps, noirq: bool| {
        if rps == Rps::NoIrq && !noirq {
            Rps::On
        } else {
            rps
        }
    };
    // Setting × runs: what this box received (down) and the peer (up),
    // whether the sender limited each run, and whether test frames were
    // lost on the way each way in any run.
    let mut down = vec![[0u64; RUNS]; settings.len()];
    let mut up = vec![[0u64; RUNS]; settings.len()];
    let mut limited_down = vec![[false; RUNS]; settings.len()];
    let mut limited_up = vec![[false; RUNS]; settings.len()];
    let (mut lost_down, mut lost_up) = (false, false);
    for run in 0..RUNS {
        for (i, rps) in settings.iter().copied().enumerate() {
            if let Some(off) = off {
                hold_off(peer, off).await;
            }
            if let (Some(nic), None) = (&can.here, &can.here_why) {
                let here = setting(rps, can.here_noirq);
                crate::tuning::try_setting(nic, &peer.id.to_string(), here, LEASE)?;
            }
            if can.there_why.is_none() {
                match peer.set_rps(stage, setting(rps, can.there_noirq)).await {
                    Ok(Ok(_)) => {}
                    Ok(Err(why)) => return Err(format!("\"{}\": {why}", peer.name)),
                    Err(e) => return Err(format!("{e:#}")),
                }
            }
            let (bps, lost, limited) = measure(peer, true, pace).await?;
            up[i][run] = bps;
            limited_up[i][run] = limited;
            lost_up |= lost;
            let (bps, lost, limited) = measure(peer, false, pace).await?;
            down[i][run] = bps;
            limited_down[i][run] = limited;
            lost_down |= lost;
        }
    }
    let rates = |runs: &mut [[u64; RUNS]], noirq: bool| Rates {
        off: median(&mut runs[0]),
        on: median(&mut runs[1]),
        noirq: runs
            .get_mut(2)
            .filter(|_| noirq)
            .map(|r| median(&mut r[..])),
    };
    let (here_rates, there_rates) = (
        rates(&mut down, can.here_noirq),
        rates(&mut up, can.there_noirq),
    );
    if here_rates.best().max(there_rates.best()) == 0 {
        return Err(format!(
            "no test frames arrived: the tunnel to \"{}\" is not up at both ends yet",
            peer.name
        ));
    }
    // Each box keeps what all the tunnels of its NIC speak for, this one
    // among them; where its measurement cannot tell the settings apart
    // ([`inconclusive`]), what they measured before.
    let mut here = Side {
        nic: can.here.clone(),
        rps: None,
        rates: here_rates,
        why_not: can.here_why.clone(),
        card: None,
        lost: lost_down,
        sender_limited: sender_limited(&here_rates, &limited_down),
    };
    if let (Some(nic), None) = (&can.here, &can.here_why) {
        let peer = peer.id.to_string();
        if inconclusive(&here_rates, &limited_down) {
            let kept = crate::tuning::forgo(nic, &peer)?;
            here.rps = Some(kept.rps);
            here.why_not = Some(INCONCLUSIVE.to_string());
        } else {
            let decided = crate::tuning::record(nic, &peer, here_rates)?;
            here.rps = Some(decided.rps);
            here.card = Some(decided);
        }
    }
    let mut there = Side {
        nic: can.there,
        rps: None,
        rates: there_rates,
        why_not: can.there_why.clone(),
        card: None,
        lost: lost_up,
        sender_limited: sender_limited(&there_rates, &limited_up),
    };
    if can.there_why.is_none() && inconclusive(&there_rates, &limited_up) {
        match peer.inconclusive(stage, there_rates).await {
            Ok(Ok((nic, kept))) => {
                there.nic = Some(nic);
                there.rps = Some(kept.rps);
                there.why_not = Some(INCONCLUSIVE.to_string());
            }
            // An older peer does not know it: its setting for the
            // measurement ends by itself (LEASE), and it keeps what it
            // measured before.
            Ok(Err(why)) => {
                debug!("\"{}\" was not told that RPS stays: {why}", peer.name);
                there.why_not = Some(INCONCLUSIVE.to_string());
            }
            Err(e) => {
                debug!("\"{}\" was not told that RPS stays: {e:#}", peer.name);
                there.why_not = Some(INCONCLUSIVE.to_string());
            }
        }
    } else if can.there_why.is_none() {
        match peer.keep_rps(stage, there_rates).await {
            Ok(Ok((nic, decided))) => {
                there.nic = Some(nic);
                there.rps = Some(decided.rps);
                there.card = Some(decided);
            }
            Ok(Err(why)) => there.why_not = Some(why),
            Err(e) => there.why_not = Some(format!("{e:#}")),
        }
    }
    Ok((here, there))
}

/// Why a box keeps its setting of RPS after a calibration
/// ([`inconclusive`]).
pub const INCONCLUSIVE: &str = "inconclusive: the sending box limited the test frames, and the settings received within 10 % of each other";

/// What a box keeps where its calibration did not decide (`why`, as
/// [`INCONCLUSIVE`]): the setting of its NIC from before, in words as
/// [`side_text`] (`<nic> RPS <setting> …`).
pub fn as_before(nic: &str, rps: Rps, why: &str, rates: Rates) -> String {
    format!(
        "{nic} RPS {} as before ({why}; {})",
        rps.words(),
        summary(&rates)
    )
}

/// The settings a side measured, by their place in a stage (off, on, and
/// on without the IRQ cores where it has that): what it received with each
/// (medians, bit/s).
fn measured_settings(rates: &Rates) -> Vec<(usize, u64)> {
    [Some(rates.off), Some(rates.on), rates.noirq]
        .into_iter()
        .enumerate()
        .filter_map(|(i, bps)| Some((i, bps?)))
        .collect()
}

/// The sender limited ([`SpeedRun::sender_limited`]) most runs of the
/// setting a side received the most with (`rates`, the medians; `limited`
/// by setting and run): what it received says what the sending box got
/// out, not what this one takes in.
fn sender_limited(rates: &Rates, limited: &[[bool; RUNS]]) -> bool {
    let Some(best) = measured_settings(rates)
        .into_iter()
        .max_by_key(|(_, bps)| *bps)
        .filter(|(_, bps)| *bps > 0)
    else {
        return false;
    };
    let runs = limited
        .get(best.0)
        .map_or(0, |runs| runs.iter().filter(|l| **l).count());
    runs * 2 > RUNS
}

/// The measurement of a side cannot tell its settings apart: the sender
/// limited the setting it received the most with ([`sender_limited`]), and
/// none received clearly more than another
/// ([`crate::tuning::CLEARLY_MORE`]; the decision would keep RPS off
/// whatever the box takes in). Its NIC keeps what was measured before.
fn inconclusive(rates: &Rates, limited: &[[bool; RUNS]]) -> bool {
    let bps: Vec<u64> = measured_settings(rates)
        .into_iter()
        .map(|(_, b)| b)
        .collect();
    let (Some(most), Some(least)) = (bps.iter().max(), bps.iter().min()) else {
        return false;
    };
    sender_limited(rates, limited)
        && u128::from(*most) * 100 < u128::from(*least) * u128::from(crate::tuning::CLEARLY_MORE)
}

/// A side of a stage that was not measured: as it is, and why.
fn unmeasured(nic: Option<String>, why: Option<String>) -> Side {
    Side {
        nic,
        rps: None,
        rates: Rates::default(),
        why_not: why,
        card: None,
        lost: false,
        sender_limited: false,
    }
}

/// Measures TCP each way (for the [`Pace`] of the frames), then RPS off and
/// on on the interface the tunnel packets of `peer` come in by, here
/// (`nic`) and there, both ways, [`RUNS`] times each (alternating, so that a
/// change of the load hits both alike), and on without the IRQ cores where
/// either box has that (half as long again); each box keeps what it
/// received more with. About 30 s of load. Then the same for the tunnel
/// interfaces, where `rps_tunnel` is `auto` at either end (about 30 s
/// more), on top of what the transport kept; while the transport is
/// measured, RPS of the tunnel interfaces is off. Where the tunnel
/// interfaces fail, what the transport kept stands (their sides unmeasured,
/// with why). `started` hears when the measurements begin (not if nothing
/// can be changed); where the shaper of the tunnel cannot be lifted, nothing
/// is measured (it would be measured instead of the tunnel, and the peer
/// would keep that).
pub async fn calibrate(
    peer: Peer,
    nic: Option<String>,
    started: Option<tokio::sync::mpsc::Sender<crate::daemon::Input>>,
) -> Result<Calibration, String> {
    let Some(_busy) = Busy::take() else {
        return Err("another speed test is running on this box".into());
    };
    let tunnel = can(&peer, Stage::Tunnel, Some(peer.tunnel.clone())).await?;
    let transport = can(&peer, Stage::Transport, nic).await?;
    if transport.neither() && tunnel.neither() {
        let (here, there) = (
            transport.here_why.unwrap_or_default(),
            transport.there_why.unwrap_or_default(),
        );
        let fixed = crate::tuning::FIXED;
        if here.contains(fixed) && there.contains(fixed) {
            return Err(format!(
                "{BOTH_FIXED} \"{}\" (`wanderlan settings rps-transport auto` measures it)",
                peer.name
            ));
        }
        return Err(format!(
            "RPS cannot be changed here ({here}) nor at \"{}\" ({there})",
            peer.name
        ));
    }
    if let Some(inputs) = &started {
        let _ = inputs
            .send(crate::daemon::Input::TuningStarted { peer: peer.id })
            .await;
    }
    // The shaper of the tunnel is lifted while it is measured.
    let lifted = match &started {
        Some(inputs) => Some(crate::shaping::Lifted::take(inputs, peer.id).await),
        None => None,
    };
    if lifted.as_ref().is_some_and(|l| !l.gone()) {
        return Err(format!(
            "the shaper of the tunnel to \"{}\" could not be lifted: it would be measured instead of the tunnel",
            peer.name
        ));
    }
    let tcp = |run: Result<SpeedRun>| run.ok().map(|r| r.bits_per_second);
    let tcp_up = tcp(peer.tcp(true, RUN_SECONDS).await);
    let tcp_down = tcp(peer.tcp(false, RUN_SECONDS).await);
    let mut pace = Pace::from_tcp(tcp_up, tcp_down);
    let measured_transport = !transport.neither();
    let (here, there) = if transport.neither() {
        (
            unmeasured(transport.here, transport.here_why),
            unmeasured(transport.there, transport.there_why),
        )
    } else {
        measure_stage(&peer, Stage::Transport, transport, Some(&tunnel), &mut pace).await?
    };
    let mut measured_tunnel = false;
    let mut tunnel_failed = None;
    let (here_tunnel, there_tunnel) = if tunnel.neither() {
        (None, None)
    } else {
        let (here_nic, there_nic) = (tunnel.here.clone(), tunnel.there.clone());
        match measure_stage(&peer, Stage::Tunnel, tunnel, None, &mut pace).await {
            Ok((h, t)) => {
                measured_tunnel = true;
                (Some(h), Some(t))
            }
            // What the transport's stage kept stays, on both boxes.
            Err(why) => {
                warn!(
                    "The tunnel interfaces with \"{}\" were not calibrated: {why}",
                    peer.name
                );
                tunnel_failed = Some(why.clone());
                (
                    Some(unmeasured(here_nic, Some(why.clone()))),
                    Some(unmeasured(there_nic, Some(why))),
                )
            }
        }
    };
    drop(lifted);
    // What the tunnel carries with the settings kept (the tunnel's stage
    // came last, on top of the transport's), for the shapers of both ends:
    // as they count it, and not where it collapsed under the frames.
    let kept = |side: &Side| (side.kept(), side.lost, side.sender_limited);
    let kept = match (&here_tunnel, &there_tunnel) {
        (Some(h), Some(t)) if measured_tunnel => Some((kept(h), kept(t))),
        _ if measured_transport => Some((kept(&here), kept(&there))),
        _ => None,
    };
    let size = fitting_frame(peer.encap, peer.pmtu);
    let auto = |(bps, lost, limited): (u64, bool, bool), tcp: Option<u64>, way: &str| {
        crate::shaping::for_auto(bps, lost, limited, size, peer.encap, tcp)
            .inspect_err(|why| {
                warn!(
                    "The tunnel {way} \"{}\" collapsed under the calibration ({why}): what it carried is not taken for shape = auto",
                    peer.name
                );
            })
            .ok()
            .flatten()
    };
    let mut measured_up = None;
    if let Some((down, up)) = kept {
        let (down, up) = (auto(down, tcp_down, "from"), auto(up, tcp_up, "to"));
        // (What the peer sent: it lifted its own shaper for it, or refused.)
        if let Some(down) = down {
            peer.report(down, up.unwrap_or(0)).await;
        }
        measured_up = up.filter(|_| started.is_some());
    }
    Ok(Calibration {
        here,
        there,
        here_tunnel,
        there_tunnel,
        measured_up,
        tunnel_failed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_measurement_reads_back_and_frames_carry_the_magic() {
        let ask = Ask {
            what: What::TunnelUp,
            seconds: 5,
            size: 1464,
            magic: [1, 2, 3, 4],
            note: Vec::new(),
        };
        assert_eq!(ask.line(), "tunnel-up 5 1464 01020304");
        assert_eq!(Ask::parse(ask.line().split_whitespace()), Some(ask));
        // Down at a pace.
        let down = Ask {
            what: What::TunnelDown,
            seconds: 2,
            size: 1514,
            magic: [1, 2, 3, 4],
            note: vec![200_000_000],
        };
        assert_eq!(down.line(), "tunnel-down 2 1514 01020304 200000000");
        assert_eq!(down.pace(), Some(200_000_000));
        assert_eq!(Ask::parse(down.line().split_whitespace()), Some(down));
        let two = |off, on| Rates {
            off,
            on,
            noirq: None,
        };
        let keep = Ask::rps(What::KeepRps, Some(two(1_400_000_000, 900_000_000)));
        assert_eq!(keep.line(), "keep-rps 1 1514 00000000 1400000000/900000000");
        assert_eq!(Ask::parse(keep.line().split_whitespace()), Some(keep));
        // The tunnel interface's RPS, and every measurement by its name.
        let tunnel = Ask::rps(What::KeepRpsTunnel, Some(two(1_000, 1_200)));
        assert_eq!(tunnel.line(), "keep-rps-tunnel 1 1514 00000000 1000/1200");
        assert_eq!(Ask::parse(tunnel.line().split_whitespace()), Some(tunnel));
        // Three values where the peer has the third setting.
        let rates = Rates {
            noirq: Some(1_400),
            ..two(1_000, 1_200)
        };
        let noirq = Ask::rps(What::KeepRps, Some(rates));
        assert_eq!(noirq.line(), "keep-rps 1 1514 00000000 1000/1200/1400");
        assert_eq!(
            Ask::parse(noirq.line().split_whitespace()).and_then(|a| a.rates()),
            Some(rates)
        );
        for what in What::ALL {
            assert_eq!(What::parse(what.name()), Some(what));
        }
        // What a NIC keeps: six values, `-` without the third setting.
        let kept = crate::tuning::Decision {
            rps: Rps::NoIrq,
            tunnels: 2,
            rates,
        };
        assert_eq!(kept_text("eth0", kept), "eth0 noirq 2 1000 1200 1400");
        assert_eq!(
            parse_kept(&kept_text("eth0", kept)),
            Some(("eth0".into(), kept))
        );
        assert_eq!(
            parse_kept("eth0 on 1 1000 1200 -").map(|(_, d)| (d.rps, d.rates)),
            Some((Rps::On, two(1_000, 1_200)))
        );
        assert_eq!(parse_kept("eth0 on 1 1000 1200"), None, "five values");
        assert_eq!(answer("OK eth0 1"), Ok("eth0 1"));
        assert_eq!(answer("ERR no"), Err("no".into()));
        assert_eq!(
            Ask::parse("tunnel-up 60 1464 01020304".split_whitespace()),
            None
        );
        assert_eq!(
            Ask::parse("tcp-up 5 9000 01020304".split_whitespace()),
            None
        );
        // Only the values a measurement takes.
        for line in [
            "tcp-up 5 1514 01020304 100",
            "measured 1 1514 00000000 100",
            "keep-rps 1 1514 00000000 100",
            "keep-rps-off 1 1514 00000000 100/200",
            "tunnel-down 2 1514 01020304 1/2",
        ] {
            assert_eq!(Ask::parse(line.split_whitespace()), None, "{line}");
        }
        // Rates that cannot be: nothing arrived, more than any card.
        let made_up = |note: &str| {
            Ask::parse(format!("keep-rps 1 1514 00000000 {note}").split_whitespace())
                .and_then(|a| a.rates())
        };
        assert_eq!(made_up("0/1000"), None);
        assert_eq!(made_up("1000/18446744073709551615"), None);
        assert_eq!(made_up("1000/2000"), Some(two(1_000, 2_000)));
        // One frame per flow, where the counter looks.
        let all = frames(1464, [1, 2, 3, 4]);
        assert_eq!(all.len(), usize::from(FLOWS));
        let f = &all[5];
        assert_eq!(f.len(), 1464);
        assert_eq!(&f[12..14], &[0x08, 0x00]);
        assert_eq!(f[23], 17);
        assert_eq!(u16::from_be_bytes([f[34], f[35]]), 40_005);
        assert_eq!(u16::from_be_bytes([f[36], f[37]]), TEST_PORT);
        assert_eq!(&f[42..46], &[1, 2, 3, 4]);
        // A valid IPv4 header checksum: the sum over the header is 0xffff.
        let sum: u32 = f[14..34]
            .chunks(2)
            .map(|w| u32::from(u16::from_be_bytes([w[0], w[1]])))
            .sum();
        let folded = (sum & 0xffff) + (sum >> 16);
        assert_eq!((folded & 0xffff) + (folded >> 16), 0xffff);
        assert_ne!(all[0][34..36], all[1][34..36]);
        assert_eq!(rate(1_000_000, Duration::from_secs(1)), 8_000_000);
        // Frames that fit the path: 1400 - 20 IP - 8 UDP - 8 VXLAN.
        use mtu::Family::{V4, V6};
        let (v4, v6) = (mtu::Encap::plain(V4), mtu::Encap::plain(V6));
        assert_eq!(fitting_frame(v4, Some(1400)), 1364);
        assert_eq!(fitting_frame(v4, Some(v4.probe_max())), FRAME_MAX);
        assert_eq!(fitting_frame(v4, None), FRAME_MAX);
        assert_eq!(fitting_frame(v6, Some(1400)), 1344);
        assert_eq!(fitting_frame(v6, Some(v4.probe_max())), 1498);
        assert_eq!(fitting_frame(v6, Some(v6.probe_max())), FRAME_MAX);
        // Through WireGuard over IPv4 what it encrypts, the frame in VXLAN
        // over IPv4 (36 more), takes the path less 28 and 32, rounded down
        // to a multiple of 16: 1328 of 1340 on a path of 1400.
        let wg = mtu::Encap {
            family: V4,
            wireguard: true,
        };
        assert_eq!(fitting_frame(wg, Some(1400)), 1292);
        assert_eq!(fitting_frame(wg, Some(1500)), 1404);
        assert_eq!(fitting_frame(wg, Some(1612)), FRAME_MAX);
    }

    #[test]
    fn rps_stays_on_only_if_clearly_better() {
        let two = |off, on| Rates {
            off,
            on,
            noirq: None,
        };
        assert_eq!(median(&mut [5, 1, 3]), 3);
        assert_eq!(
            summary(&two(1_400_000_000, 900_000_000)),
            "off 1.40 Gbit/s, on 900 Mbit/s"
        );
        assert_eq!(
            summary(&Rates {
                noirq: Some(1_600_000_000),
                ..two(1_400_000_000, 900_000_000)
            }),
            "off 1.40 Gbit/s, on 900 Mbit/s, without IRQ cores 1.60 Gbit/s"
        );
    }

    #[test]
    fn a_calibration_the_sender_limited_keeps_the_setting_before() {
        let rates = |off, on, noirq| Rates { off, on, noirq };
        // By setting (off, on, on without the IRQ cores) and run.
        let all = [[true; RUNS]; 3];
        let none = [[false; RUNS]; 3];
        let on_only = [[false; RUNS], [true; RUNS], [false; RUNS]];
        let once = [[false; RUNS], [true, false, false], [false; RUNS]];
        // The sender limited the best, and off and on came within 10 %:
        // nothing to tell.
        assert!(inconclusive(&rates(1_000, 1_050, None), &all));
        assert!(inconclusive(&rates(1_000, 1_050, None), &on_only));
        // The sender limited only another setting, or one run of it.
        assert!(!inconclusive(
            &rates(1_000, 1_050, None),
            &[[true; RUNS], [false; RUNS]]
        ));
        assert!(!inconclusive(&rates(1_000, 1_050, None), &once));
        // The way took no more: what was measured counts.
        assert!(!inconclusive(&rates(1_000, 1_050, None), &none));
        // Clearly more with one of them: it counts, limited or not.
        assert!(!inconclusive(&rates(1_000, 1_100, None), &all));
        assert!(!inconclusive(&rates(1_200, 1_000, None), &all));
        // The third setting where measured: clearly more with it counts.
        assert!(inconclusive(&rates(1_000, 1_050, Some(1_080)), &all));
        assert!(!inconclusive(&rates(1_000, 1_050, Some(1_200)), &all));
        // ... where not, its runs (on instead) do not.
        assert!(inconclusive(
            &rates(1_000, 1_050, None),
            &[[false; RUNS], [true; RUNS], [false; RUNS]]
        ));
        // Nothing arrived: nothing limited.
        assert!(!inconclusive(&rates(0, 0, None), &all));
        assert!(!sender_limited(&rates(0, 0, None), &all));
        assert!(sender_limited(&rates(1_000, 2_000, None), &on_only));
        assert!(!sender_limited(&rates(2_000, 1_000, None), &on_only));
        assert!(
            as_before("eth0", Rps::On, INCONCLUSIVE, rates(1_000, 1_050, None))
                .starts_with("eth0 RPS on as before (inconclusive: ")
        );
        // The peer is told by its own word, with what it received.
        let ask = Ask::rps(What::InconclusiveTunnel, Some(rates(1_000, 1_050, None)));
        assert_eq!(
            ask.line(),
            "inconclusive-rps-tunnel 1 1514 00000000 1000/1050"
        );
        assert_eq!(Ask::parse(ask.line().split_whitespace()), Some(ask));
        let ask = Ask::rps(What::Inconclusive, Some(rates(1_000, 1_050, Some(990))));
        assert_eq!(ask.line(), "inconclusive-rps 1 1514 00000000 1000/1050/990");
        assert_eq!(Ask::parse(ask.line().split_whitespace()), Some(ask));
    }

    /// 40 Mbit/s through a buffer of half a second, 2 s of frames: what
    /// still drains after the sender stopped does not count.
    #[test]
    fn the_rate_is_what_arrives_while_the_frames_come_steadily() {
        let start = Instant::now();
        let mut seen = Arrivals::new(2);
        let size = 1250; // 10 kbit a frame: 4000 a second.
        let mut cpu_read = 0;
        let mut tick = |seen: &mut Arrivals, ms: u64, count: u64| {
            seen.note(start + Duration::from_millis(ms), count, || {
                cpu_read += 1;
                CpuTimes::default()
            });
        };
        tick(&mut seen, 0, 0);
        // The first frame after 30 ms, then 4 frames per millisecond for
        // 2.5 s (the sender stopped after 2 s; the buffer drains).
        for ms in (30..=2530).step_by(10) {
            tick(&mut seen, ms, (ms - 30) * 4 + 1);
        }
        assert_eq!(seen.rate(size), Some(40_000_000));
        assert_eq!(cpu_read, 2, "the cores at the start and the end only");
        // The old way: all that arrived over the sending time.
        assert_eq!(
            rate(10_001 * u64::from(size), Duration::from_secs(2)),
            50_005_000
        );
        // Nothing steady to tell: none.
        let mut short = Arrivals::new(2);
        short.note(start, 5, CpuTimes::default);
        short.note(start + Duration::from_millis(500), 9, CpuTimes::default);
        assert_eq!(short.rate(size), None);
    }

    #[test]
    fn the_pace_starts_at_twice_tcp_and_rises_while_all_arrives() {
        let run = |sent, arrived| SpeedRun {
            frame: Some(1514),
            up: true,
            bits_per_second: 0,
            sent: Some(sent),
            arrived: Some(arrived),
            sender_limited: false,
            busiest_core: None,
            congestion: None,
            error: None,
        };
        let mut pace = Pace::from_tcp(Some(100), None);
        assert_eq!((pace.of(true), pace.of(false)), (Some(200), None));
        // Losses: the way took no more.
        assert!(!pace.held_back(true, &run(1000, 500), 200));
        // All arrived, sent at the pace: faster.
        assert!(pace.held_back(true, &run(1000, 995), 199));
        // All arrived, but the sender could not do more.
        assert!(!pace.held_back(true, &run(1000, 1000), 120));
        // Unpaced: nothing to raise.
        assert!(!pace.held_back(false, &run(1000, 1000), 999));
        pace.raise(true);
        assert_eq!(pace.of(true), Some(400));
        pace.raise(true);
        assert_eq!(pace.of(true), Some(800));
        pace.raise(true);
        assert_eq!(pace.of(true), None, "at last as fast as it can");
        assert_eq!(Pace::from_tcp(Some(0), None).of(true), None);
    }

    #[test]
    fn a_peer_gets_a_budget_of_sending() {
        let (a, b) = (SiteId::provisional("a"), SiteId::provisional("b"));
        let now = std::time::Instant::now();
        let mut budget = Budget::default();
        for _ in 0..BUDGET / 10 {
            assert!(budget.take(a, 10, now));
        }
        assert!(!budget.take(a, 1, now), "a sent its budget");
        assert!(budget.take(b, 10, now), "b has its own");
        assert!(budget.take(a, 10, now + BUDGET_SPAN), "again later");
    }

    /// The upload ends after its time, also where the other side takes
    /// nothing any more: a box that went away during it held the speed
    /// tests and calibrations with every other up for about 15 min.
    #[tokio::test]
    async fn an_upload_ends_where_the_other_side_takes_nothing() {
        let (time, limit) = (Duration::from_millis(10), Duration::from_millis(100));
        let (mut write, mut read) = tokio::io::duplex(1024);
        let begun = Instant::now();
        let sent = tokio::time::timeout(Duration::from_secs(10), send_for(&mut write, time, limit))
            .await
            .expect("it ends");
        assert!(sent.is_err() && begun.elapsed() >= limit);
        let reads = tokio::spawn(async move { receive(&mut read, Duration::from_secs(10)).await });
        send_for(&mut write, time, Duration::from_secs(10))
            .await
            .unwrap();
        let (bytes, _) = reads.await.unwrap().unwrap();
        assert!(bytes >= CHUNK as u64, "{bytes}");
    }

    #[test]
    fn the_sender_names_its_congestion_control_as_the_kernel_does() {
        assert_eq!(congestion_name("bbr").as_deref(), Some("bbr"));
        assert_eq!(congestion_name("bbr3 later").as_deref(), Some("bbr3"));
        // It could not tell, or the answer is something else.
        for text in ["-", "", "ERR busy", "OK 1 2", "a_name_too_long_x"] {
            assert_eq!(congestion_name(text), None, "{text:?}");
        }
    }
}
