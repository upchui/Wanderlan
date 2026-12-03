//! Speed test between two sites (`wanderlan speedtest <site>`): TCP between
//! the boxes over the transport network, and frames through the tunnel.
//!
//! Every measurement is a connection of its own to the control port of the
//! peer, authenticated like `SYNC` (see [`crate::sync_net`]) with the sync
//! key of the tunnel:
//!
//! ```text
//! C: SPEED <client id> <client nonce> <what> <seconds> <frame size> <magic>
//! S: OK <server id> <server nonce>              (or: NO <reason>)
//! C: <tag> 0                                     (over both nonces and the request)
//! ```
//!
//! then, by `<what>` (S answers tagged, like `SYNC`):
//!
//! * `tcp-up`: C sends for `<seconds>`, then closes its side; S answers
//!   `<bytes> <micros> <core> <share>`.
//! * `tcp-down`: S sends for `<seconds>`, then closes.
//! * `tunnel-up`: S starts counting on its tunnel interface to C and
//!   answers `READY`; C sends frames through its tunnel interface for
//!   `<seconds>`, then `DONE`; S answers `<arrived> <core> <share>`.
//! * `tunnel-down`: C counts; S sends frames for `<seconds>` and answers
//!   `<sent> <micros>` (`ERR <why>` where the shaper of its tunnel could
//!   not be lifted: C would measure the shaper).
//! * `rps-on`, `rps-off`: S sets RPS of the interface the tunnel to C comes
//!   in by, for a measurement ([`LEASE`]); answers `OK <interface>` or
//!   `ERR <why>`.
//! * `rps-noirq`: the same with RPS on without the cores that take the
//!   interrupts of the card ([`crate::tuning::Rps::NoIrq`]); `ERR <why>`
//!   where it has none of its own. An older S does not know it (it answers
//!   `NO`): it is measured with off and on only.
//! * `keep-rps-on`, `keep-rps-off`, `keep-rps-noirq` (with `<off bit/s>/<on
//!   bit/s>` after the magic, and `/<bit/s without the IRQ cores>` where S
//!   was measured with it): S keeps what all the tunnels of its interface
//!   speak for, this one among them; answers `OK <interface> <off|on|noirq>
//!   <tunnels> <off bit/s> <on bit/s>`, and `<bit/s without the IRQ cores>`
//!   after it where all of them measured it (an older S: `on` or `off`).
//! * `rps-tunnel-on`, `rps-tunnel-off`, `rps-tunnel-noirq`,
//!   `keep-rps-tunnel-…`: the same for RPS of S's tunnel interface to C
//!   (`rps_tunnel`). An older S does not know them (it answers `NO`): its
//!   tunnel interface is not measured.
//! * `measured` (with `<down bit/s>/<up bit/s>` after the magic): what the
//!   client's test or calibration measured through the tunnel; S keeps the
//!   down part as what its tunnel to C carries towards C (its shaper with
//!   `shape = "auto"`, see [`crate::shaping`]); answers `OK`. Neither box is
//!   busy for it. An older S refuses it, which changes nothing.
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
//! queued anywhere, the count is summed up at the end), and the bridge
//! drops them at the tunnel port (no VLAN). Where that program cannot be
//! put in place (no BPF), a tap counts them (AF_PACKET with a filter in the
//! kernel: every frame is queued into a socket, or counted as dropped, which
//! loads the receiver more). They are sent as fast as the sender can: what
//! arrives per second is what the way takes. `<core> <share>`: the busiest
//! core of the receiver and its share of network work (softirq) in
//! percent.
//!
//! A calibration ([`calibrate`]) measures both ways with RPS off and on, on
//! both boxes, a few times each, with frames that fit the path, and where
//! either box has the third setting (on without the IRQ cores) a third
//! round with it (the other box has RPS on meanwhile); each box keeps the
//! setting it received more with (each only if clearly more). First
//! RPS of the transport interfaces (`rps_transport`), with that of the
//! tunnel interfaces off; then, where `rps_tunnel` is `auto` at either end,
//! RPS of the tunnel interfaces on top of what the transport kept (about
//! 30 s more). Not every combination: that would take twice as long again,
//! and the tunnel interface takes over only the work after the transport's
//! core unpacked a packet, so its best setting hardly depends on that of the
//! transport. The test frames are counted on the ingress of the tunnel
//! interface, after its RPS handed them on.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use tokio::io::{
    AsyncBufRead, AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, BufReader,
};

use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::time::Instant;
use tracing::{debug, info, warn};
use wanderlan_core::api::{SpeedRun, Speedtest};
use wanderlan_core::identity::{PairKeys, SiteId};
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
/// What TCP writes at a time.
const CHUNK: usize = 64 * 1024;

/// What a box answers while it runs another test.
const BUSY_TEXT: &str = "another speed test is running";
/// What a box answers that cannot send through its tunnel without its
/// shaper.
const SHAPER_STAYS: &str = "the shaper of its tunnel could not be lifted";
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
    KeepRps(Rps),
    Measured,
    RpsTunnel(Rps),
    KeepRpsTunnel(Rps),
}

impl What {
    const ALL: [Self; 17] = [
        Self::TcpUp,
        Self::TcpDown,
        Self::TunnelUp,
        Self::TunnelDown,
        Self::Rps(Rps::On),
        Self::Rps(Rps::Off),
        Self::Rps(Rps::NoIrq),
        Self::KeepRps(Rps::On),
        Self::KeepRps(Rps::Off),
        Self::KeepRps(Rps::NoIrq),
        Self::Measured,
        Self::RpsTunnel(Rps::On),
        Self::RpsTunnel(Rps::Off),
        Self::RpsTunnel(Rps::NoIrq),
        Self::KeepRpsTunnel(Rps::On),
        Self::KeepRpsTunnel(Rps::Off),
        Self::KeepRpsTunnel(Rps::NoIrq),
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
            Self::KeepRps(Rps::On) => "keep-rps-on",
            Self::KeepRps(Rps::Off) => "keep-rps-off",
            Self::KeepRps(Rps::NoIrq) => "keep-rps-noirq",
            Self::Measured => "measured",
            Self::RpsTunnel(Rps::On) => "rps-tunnel-on",
            Self::RpsTunnel(Rps::Off) => "rps-tunnel-off",
            Self::RpsTunnel(Rps::NoIrq) => "rps-tunnel-noirq",
            Self::KeepRpsTunnel(Rps::On) => "keep-rps-tunnel-on",
            Self::KeepRpsTunnel(Rps::Off) => "keep-rps-tunnel-off",
            Self::KeepRpsTunnel(Rps::NoIrq) => "keep-rps-tunnel-noirq",
        }
    }

    /// RPS set for a measurement (`Some(false)`), kept (`Some(true)`), or
    /// something else; and of which interface.
    fn rps(self) -> Option<(bool, Stage)> {
        match self {
            Self::Rps(_) => Some((false, Stage::Transport)),
            Self::KeepRps(_) => Some((true, Stage::Transport)),
            Self::RpsTunnel(_) => Some((false, Stage::Tunnel)),
            Self::KeepRpsTunnel(_) => Some((true, Stage::Tunnel)),
            _ => None,
        }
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
    /// cores>]` with `keep-rps-*`, `<down bit/s>/<up bit/s>` of the client
    /// with `measured`); empty for none. An older peer takes two values.
    note: Vec<u64>,
}

impl Ask {
    /// A setting of RPS (no measurement).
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

    /// The note of `keep-rps-*`.
    fn rates(&self) -> Rates {
        Rates {
            off: self.note.first().copied().unwrap_or(0),
            on: self.note.get(1).copied().unwrap_or(0),
            noirq: self.note.get(2).copied(),
        }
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
                .collect::<Option<Vec<u64>>>()
                .filter(|values| (2..=3).contains(&values.len()))?,
            None => Vec::new(),
        };
        ((1..=wanderlan_core::api::SPEEDTEST_MAX_SECONDS).contains(&seconds)
            && (FRAME_MIN..=FRAME_MAX).contains(&size))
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

/// Sends `frames` through `ifname` for `seconds`, as fast as it can, from up
/// to [`SENDERS`] threads, each going through the flows (blocks): how many,
/// and how long it took.
fn blast(ifname: &str, frames: &[Vec<u8>], seconds: u32) -> std::io::Result<(u64, Duration)> {
    let threads = crate::tuning::online_cpus().clamp(1, SENDERS);
    let senders = (0..threads)
        .map(|_| Sender::open(ifname, FRAME_DST))
        .collect::<std::io::Result<Vec<Sender>>>()?;
    let start = std::time::Instant::now();
    let until = start + Duration::from_secs(u64::from(seconds));
    let results: Vec<std::io::Result<u64>> = std::thread::scope(|scope| {
        let handles: Vec<_> = senders
            .iter()
            .enumerate()
            .map(|(i, sender)| scope.spawn(move || send_until(sender, frames, i, until)))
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

/// One sender of [`blast`], starting with flow `first`.
fn send_until(
    sender: &Sender,
    frames: &[Vec<u8>],
    first: usize,
    until: std::time::Instant,
) -> std::io::Result<u64> {
    let mut sent = 0u64;
    let mut flow = first;
    while std::time::Instant::now() < until {
        flow = (flow + 1) % frames.len().max(1);
        let Some(frame) = frames.get(flow) else {
            break;
        };
        match sender.send_many(frame, BATCH) {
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
/// in a BPF program, or where none can be put in place, with a tap.
enum Counter {
    Bpf(speed::Counter),
    Tap(Tap),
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
                Ok(Self::Tap(tap))
            }
        }
    }

    /// The frames counted since the start; the counter is gone.
    async fn stop(self) -> Result<u64> {
        match self {
            Self::Bpf(counter) => counter.stop().await.map_err(anyhow::Error::msg),
            Self::Tap(tap) => Ok(tap.taken()?),
        }
    }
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

/// Writes for `duration`, then closes the sending side.
async fn send_for<W: AsyncWrite + Unpin>(write: &mut W, duration: Duration) -> Result<()> {
    let buf = vec![0u8; CHUNK];
    let until = Instant::now() + duration;
    while Instant::now() < until {
        write.write_all(&buf).await?;
    }
    write.shutdown().await?;
    Ok(())
}

/// `<core> <share>` of the busiest core, `- -` without.
fn core_text(core: Option<(u32, u32, u32)>) -> String {
    core.map_or_else(|| "- -".into(), |(cpu, share, _)| format!("{cpu} {share}"))
}

fn parse_core<'a>(mut parts: impl Iterator<Item = &'a str>) -> Option<(u32, u32)> {
    Some((parts.next()?.parse().ok()?, parts.next()?.parse().ok()?))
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
    let (Some(me), Some(client), Some(client_nonce), Some(ask), Some(keyed)) =
        (offer.me, client, client_nonce, ask, keyed)
    else {
        write
            .write_all(b"NO unknown identity or measurement\n")
            .await?;
        bail!("{from} asked for a speed test with an unknown identity or measurement");
    };
    if !keyed.client && keyed.address != from.ip() {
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
        if let Some(down) = ask.note.first().copied().filter(|down| *down > 0) {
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
    write.write_all(reply("GO".into()).as_bytes()).await?;
    // The last answer, given after this box is free again: the client asks
    // for the next measurement as soon as it has it.
    let last = match ask.what {
        What::TcpUp => {
            let before = CpuTimes::now();
            let (bytes, took) = receive(reader, ask.duration() + TIMEOUT).await?;
            let core = CpuTimes::now().busiest_since(&before);
            Some(format!("{bytes} {} {}", took.as_micros(), core_text(core)))
        }
        What::TcpDown => {
            send_for(write, ask.duration()).await?;
            None
        }
        What::TunnelUp => {
            let tunnel = keyed.tunnel.clone().context("no tunnel to that site")?;
            let counter = Counter::start(&tunnel, ask.magic).await?;
            let before = CpuTimes::now();
            write.write_all(reply("READY".into()).as_bytes()).await?;
            let line = read_line(reader, ask.duration() + TIMEOUT).await?;
            if line.trim() != "DONE" {
                bail!("{from} did not finish the speed test");
            }
            tokio::time::sleep(SETTLE).await;
            let arrived = counter.stop().await?;
            let core = CpuTimes::now().busiest_since(&before);
            Some(format!("{arrived} {}", core_text(core)))
        }
        What::TunnelDown => {
            let tunnel = keyed.tunnel.clone().context("no tunnel to that site")?;
            let (frames, seconds) = (frames(ask.size, ask.magic), ask.seconds);
            let lifted = crate::shaping::Lifted::take(inputs, client).await;
            if lifted.gone() {
                let (sent, took) =
                    tokio::task::spawn_blocking(move || blast(&tunnel, &frames, seconds)).await??;
                drop(lifted);
                Some(format!("{sent} {}", took.as_micros()))
            } else {
                // The peer would measure the shaper (and keep its rate).
                Some(format!("ERR {SHAPER_STAYS}"))
            }
        }
        // (Answered above.)
        What::Measured => None,
        What::Rps(rps) | What::KeepRps(rps) | What::RpsTunnel(rps) | What::KeepRpsTunnel(rps) => {
            let (keep, stage) = ask.what.rps().unwrap_or((false, Stage::Transport));
            let nic = match stage {
                Stage::Transport => keyed
                    .underlay
                    .clone()
                    .ok_or("no transport interface to that site known"),
                Stage::Tunnel => keyed.tunnel.clone().ok_or("no tunnel to that site"),
            };
            let result = match &nic {
                Err(why) => Err((*why).to_string()),
                Ok(nic) if !keep => {
                    crate::tuning::try_setting(nic, &client.to_string(), rps, LEASE)
                        .map(|()| nic.clone())
                }
                // What this tunnel received here, with the others of the
                // NIC: the NIC keeps what all of them speak for (the peer's
                // `rps` is only its view of this one tunnel).
                Ok(nic) => {
                    let rates = ask.rates();
                    crate::tuning::record(nic, &client.to_string(), rates).map(|d| {
                        let text = side_text(nic, d.rps, rates, d);
                        info!(
                            "Calibrated the receive work with \"{}\": here {text}",
                            keyed.name
                        );
                        kept_text(nic, d)
                    })
                }
            };
            let event = match (&result, keep, stage) {
                // As this box is set: nothing to show of it.
                (Err(why), _, _) if why.contains(crate::tuning::FIXED) => None,
                (Err(why), _, _) if is_busy(why) => None,
                // The third setting does not exist here: the client asks
                // for the others next.
                (Err(_), false, _) if rps == Rps::NoIrq => None,
                (Err(why), _, Stage::Transport) => Some(TunedBy::Refused(why.clone())),
                // (The transport's result stays what the status shows.)
                (Err(_), _, Stage::Tunnel) => None,
                (Ok(_), false, Stage::Transport) => Some(TunedBy::Measuring),
                (Ok(_), false, Stage::Tunnel) => None,
                (Ok(kept), true, _) => {
                    let text = parse_kept(kept).map_or_else(String::new, |(nic, d)| {
                        side_text(&nic, d.rps, ask.rates(), d)
                    });
                    Some(match stage {
                        Stage::Transport => TunedBy::Kept(text),
                        Stage::Tunnel => TunedBy::KeptTunnel(text),
                    })
                }
            };
            if let Some(event) = event {
                let _ = inputs
                    .send(crate::daemon::Input::TunedBy {
                        peer: client,
                        event,
                    })
                    .await;
            }
            Some(match result {
                Ok(nic) => format!("OK {nic}"),
                Err(why) => format!("ERR {why}"),
            })
        }
    };
    drop(busy);
    if let Some(text) = last {
        write.write_all(reply(text).as_bytes()).await?;
    }
    write.shutdown().await?;
    Ok(())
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
    pub me: SiteId,
    /// Its identity.
    pub id: SiteId,
    /// The keys of the tunnel to it.
    pub keys: Arc<PairKeys>,
    /// The tunnel interface to it.
    pub tunnel: String,
    /// The measured path MTU to it.
    pub pmtu: Option<u16>,
}

/// An authenticated connection for one measurement.
struct Conn {
    reader: BufReader<OwnedReadHalf>,
    write: OwnedWriteHalf,
    client_nonce: [u8; NONCE_LEN],
    server_nonce: [u8; NONCE_LEN],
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
        let (read, mut write) = stream.into_split();
        let mut reader = BufReader::new(read);
        let client_nonce = crate::random::bytes::<NONCE_LEN>()?;
        write
            .write_all(
                format!(
                    "SPEED {} {} {}\n",
                    self.me,
                    hex_encode(&client_nonce),
                    ask.line()
                )
                .as_bytes(),
            )
            .await?;
        let line = read_line(&mut reader, TIMEOUT).await?;
        let line = line.trim();
        if line.is_empty() {
            bail!(
                "\"{}\" does not know the speed test (an older version of wanderlan?)",
                self.name
            );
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
            ids(self.me, self.id).as_bytes(),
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
        };
        // The peer says whether it is free only after it checked the tag.
        let text = self.reply(&mut conn, TIMEOUT).await.with_context(|| {
            format!(
                "\"{}\" did not confirm the measurement (the same version of wanderlan at both ends?)",
                self.name
            )
        })?;
        match (text.as_str(), text.strip_prefix("NO ")) {
            ("GO", _) => Ok(conn),
            (_, Some(reason)) => bail!("\"{}\" refused: {reason}", self.name),
            _ => bail!("\"{}\" answered something else: {text}", self.name),
        }
    }

    async fn reply(&self, conn: &mut Conn, wait: Duration) -> Result<String> {
        let (tag, text) = read_tagged(&mut conn.reader, wait).await?;
        if !self.keys.sync_verify(
            &[
                LABEL_REPLY,
                ids(self.me, self.id).as_bytes(),
                &conn.client_nonce,
                &conn.server_nonce,
                &text,
            ],
            &tag,
        ) {
            bail!("\"{}\" answered with a wrong tag", self.name);
        }
        String::from_utf8(text).context("the answer is not text")
    }

    /// Sets RPS on the peer (of `stage`): for a measurement (`keep` none),
    /// or keeps it with what was measured. The interface there, or why not.
    async fn rps(
        &self,
        stage: Stage,
        rps: Rps,
        keep: Option<Rates>,
    ) -> Result<Result<String, String>> {
        let what = match (stage, keep.is_some()) {
            (Stage::Transport, true) => What::KeepRps(rps),
            (Stage::Transport, false) => What::Rps(rps),
            (Stage::Tunnel, true) => What::KeepRpsTunnel(rps),
            (Stage::Tunnel, false) => What::RpsTunnel(rps),
        };
        let mut conn = self.connect(&Ask::rps(what, keep)).await?;
        let text = self.reply(&mut conn, TIMEOUT).await?;
        Ok(
            match (text.strip_prefix("OK "), text.strip_prefix("ERR ")) {
                (Some(nic), _) => Ok(nic.to_string()),
                (None, Some(why)) => Err(why.to_string()),
                (None, None) => Err(text),
            },
        )
    }

    /// Tells the peer what was measured through the tunnel (bit/s, `down`
    /// from it, `up` to it): its shaper follows with `shape = "auto"`. An
    /// older peer does not know it, which changes nothing.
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
        let (bytes, took, core) = if up {
            send_for(&mut conn.write, ask.duration()).await?;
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
            (bytes, Duration::from_micros(micros), parse_core(parts))
        } else {
            let before = CpuTimes::now();
            let (bytes, took) = receive(&mut conn.reader, ask.duration() + TIMEOUT).await?;
            let core = CpuTimes::now()
                .busiest_since(&before)
                .map(|(c, s, _)| (c, s));
            (bytes, took, core)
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
            busiest_core: core,
            error: None,
        })
    }

    async fn tunnel(&self, up: bool, seconds: u32, size: u16) -> Result<SpeedRun> {
        let magic = crate::random::bytes::<4>()?;
        let ask = Ask {
            what: if up { What::TunnelUp } else { What::TunnelDown },
            seconds,
            size,
            magic,
            note: Vec::new(),
        };
        let (sent, arrived, took, core) = if up {
            let mut conn = self.connect(&ask).await?;
            if self.reply(&mut conn, TIMEOUT).await? != "READY" {
                bail!("\"{}\" is not ready", self.name);
            }
            let (tunnel, frames) = (self.tunnel.clone(), frames(size, magic));
            let (sent, took) =
                tokio::task::spawn_blocking(move || blast(&tunnel, &frames, seconds)).await??;
            conn.write.write_all(b"DONE\n").await?;
            let text = self.reply(&mut conn, TIMEOUT).await?;
            let mut parts = text.split_whitespace();
            let arrived: u64 = parts
                .next()
                .and_then(|a| a.parse().ok())
                .context("no count")?;
            (sent, arrived, took, parse_core(parts))
        } else {
            let counter = Counter::start(&self.tunnel, magic).await?;
            let before = CpuTimes::now();
            let mut conn = self.connect(&ask).await?;
            let text = self.reply(&mut conn, ask.duration() + TIMEOUT).await?;
            if let Some(why) = text.strip_prefix("ERR ") {
                bail!("\"{}\": {why}", self.name);
            }
            tokio::time::sleep(SETTLE).await;
            let arrived = counter.stop().await?;
            let core = CpuTimes::now()
                .busiest_since(&before)
                .map(|(c, s, _)| (c, s));
            let mut parts = text.split_whitespace();
            let sent: u64 = parts
                .next()
                .and_then(|s| s.parse().ok())
                .context("no count")?;
            let micros: u64 = parts
                .next()
                .and_then(|m| m.parse().ok())
                .context("no time")?;
            (sent, arrived, Duration::from_micros(micros), core)
        };
        // Nothing at all: the tunnel does not carry them (yet), not a speed.
        if arrived == 0 {
            bail!("none of the {sent} test frames arrived");
        }
        Ok(SpeedRun {
            frame: Some(size),
            up,
            bits_per_second: rate(arrived.saturating_mul(u64::from(size)), took),
            sent: Some(sent),
            arrived: Some(arrived),
            busiest_core: core,
            error: None,
        })
    }
}

/// A measurement that failed.
fn failed(frame: Option<u16>, up: bool, error: &anyhow::Error) -> SpeedRun {
    SpeedRun {
        frame,
        up,
        bits_per_second: 0,
        sent: None,
        arrived: None,
        busiest_core: None,
        error: Some(format!("{error:#}")),
    }
}

/// The speed test with `peer`: TCP and full frames through the tunnel both
/// ways, and frames that fit the path where full ones are split. With
/// `inputs` (the daemon) the shaper of the tunnel is lifted meanwhile, and
/// what the tunnel carried towards the peer is what `shape = "auto"` shapes
/// below.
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
    let mut sizes = vec![FRAME_MAX];
    let fits = fitting_frame(mtu::Family::of(peer.control.ip()), peer.pmtu);
    if fits != FRAME_MAX {
        sizes.push(fits);
    }
    for size in sizes {
        for up in [true, false] {
            runs.push(
                peer.tunnel(up, seconds, size)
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
        runs,
    };
    if let (Some(inputs), Some(bps)) = (&inputs, crate::shaping::measured(&test, true)) {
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
    if let Some(down) = crate::shaping::measured(&test, false) {
        let up = crate::shaping::measured(&test, true).unwrap_or(0);
        peer.report(down, up).await;
    }
    Ok(test)
}

/// The largest test frame that crosses the path to a peer whole: a full
/// one, or where the path MTU is below the largest probe of the family
/// ([`mtu::Family::probe_max`]) the path minus the outer IP, UDP and VXLAN
/// headers (full frames are split there).
fn fitting_frame(family: mtu::Family, pmtu: Option<u16>) -> u16 {
    pmtu.filter(|pmtu| *pmtu < family.probe_max())
        .map(|pmtu| pmtu.saturating_sub(family.outer_ip() + mtu::UDP + mtu::VXLAN))
        .filter(|fits| (FRAME_MIN..FRAME_MAX).contains(fits))
        .unwrap_or(FRAME_MAX)
}

/// One measurement of a calibration: what arrived (bit/s), with frames that
/// fit the path (split ones would all land on one core of the receiver: RPS
/// spreads IP fragments by their addresses only). Tried twice; a
/// measurement that fails does not count as nothing arriving.
async fn measure(peer: &Peer, up: bool) -> Result<u64, String> {
    let size = fitting_frame(mtu::Family::of(peer.control.ip()), peer.pmtu);
    match peer.tunnel(up, RUN_SECONDS, size).await {
        Ok(run) => Ok(run.bits_per_second),
        Err(_) => peer
            .tunnel(up, RUN_SECONDS, size)
            .await
            .map(|run| run.bits_per_second)
            .map_err(|e| format!("a measurement failed: {e:#}")),
    }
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

/// The answer to `keep-rps-*`: `<nic> <off|on|noirq> <tunnels> <off bit/s>
/// <on bit/s>`, and `<bit/s without the IRQ cores>` where all the tunnels
/// of the NIC measured it (an older peer reads the first five).
fn kept_text(nic: &str, d: crate::tuning::Decision) -> String {
    let mut text = format!(
        "{nic} {} {} {} {}",
        d.rps.token(),
        d.tunnels,
        d.rates.off,
        d.rates.on
    );
    if let Some(noirq) = d.rates.noirq {
        text.push_str(&format!(" {noirq}"));
    }
    text
}

/// What the peer's NIC keeps, from [`kept_text`].
fn parse_kept(text: &str) -> Option<(String, crate::tuning::Decision)> {
    let mut parts = text.split_whitespace();
    let nic = parts.next()?.to_string();
    let rps = Rps::parse(parts.next()?)?;
    Some((
        nic,
        crate::tuning::Decision {
            rps,
            tunnels: parts.next()?.parse().ok()?,
            rates: Rates {
                off: parts.next()?.parse().ok()?,
                on: parts.next()?.parse().ok()?,
                noirq: parts.next().and_then(|v| v.parse().ok()),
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
    /// (bit/s), for `shape = "auto"` here: none where nothing was measured,
    /// or where the shaper here could not be lifted meanwhile.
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

/// What this one tunnel speaks for (what an older peer keeps).
fn keep_alone(rates: Rates) -> Rps {
    crate::tuning::choose(&[rates])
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
    let there = match peer.rps(stage, Rps::Off, None).await {
        Ok(there) => there,
        // An older peer does not know RPS of its tunnel interface.
        Err(e) if stage == Stage::Tunnel => Err(format!("{e:#}")),
        Err(e) => return Err(format!("{e:#}")),
    };
    let (there, there_why) = match there {
        Ok(nic) => (Some(nic), None),
        Err(why) if is_busy(&why) => return Err(format!("\"{}\": {why}", peer.name)),
        Err(why) => (None, Some(why)),
    };
    // Off here too while the other stage measures (with `auto`).
    if let (Some(nic), None) = (&nic, &here_why) {
        crate::tuning::try_setting(nic, &peer.id.to_string(), Rps::Off, LEASE)?;
    }
    // The third setting, where a box has it. The peer is set so until its
    // first measurement (each sets both boxes); an older one does not know
    // it (it answers NO).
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
    let there_noirq = there_why.is_none()
        && match peer.rps(stage, Rps::NoIrq, None).await {
            Ok(Ok(_)) => true,
            Ok(Err(why)) => {
                debug!("\"{}\" has no RPS without the IRQ cores: {why}", peer.name);
                false
            }
            Err(e) => {
                debug!("\"{}\" has no RPS without the IRQ cores: {e:#}", peer.name);
                false
            }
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
        match peer.rps(Stage::Tunnel, Rps::Off, None).await {
            Ok(Ok(_)) => {}
            Ok(Err(why)) => debug!("RPS at \"{}\" not kept off: {why}", peer.name),
            Err(e) => debug!("RPS at \"{}\" not kept off: {e:#}", peer.name),
        }
    }
}

/// Measures RPS of `stage` off and on, and on without the IRQ cores where
/// either box has that (the other has it on meanwhile), here and there
/// where `can` says so, both ways, [`RUNS`] times each (alternating, so
/// that a change of the load hits all alike): what each box received with
/// each (medians, bit/s), and what each keeps. RPS of `off` (the tunnel
/// interfaces while the transport is measured) stays off meanwhile.
async fn measure_stage(
    peer: &Peer,
    stage: Stage,
    can: Can,
    off: Option<&Can>,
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
    // Setting × runs: what this box received (down) and the peer (up).
    let mut down = vec![[0u64; RUNS]; settings.len()];
    let mut up = vec![[0u64; RUNS]; settings.len()];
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
                match peer.rps(stage, setting(rps, can.there_noirq), None).await {
                    Ok(Ok(_)) => {}
                    Ok(Err(why)) => return Err(format!("\"{}\": {why}", peer.name)),
                    Err(e) => return Err(format!("{e:#}")),
                }
            }
            up[i][run] = measure(peer, true).await?;
            down[i][run] = measure(peer, false).await?;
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
    // among them.
    let mut here = Side {
        nic: can.here.clone(),
        rps: None,
        rates: here_rates,
        why_not: can.here_why.clone(),
        card: None,
    };
    if let (Some(nic), None) = (&can.here, &can.here_why) {
        let decided = crate::tuning::record(nic, &peer.id.to_string(), here_rates)?;
        here.rps = Some(decided.rps);
        here.card = Some(decided);
    }
    let mut there = Side {
        nic: can.there,
        rps: None,
        rates: there_rates,
        why_not: can.there_why.clone(),
        card: None,
    };
    if can.there_why.is_none() {
        let alone = keep_alone(there_rates);
        match peer.rps(stage, alone, Some(there_rates)).await {
            Ok(Ok(kept)) => match parse_kept(&kept) {
                Some((nic, decided)) => {
                    there.nic = Some(nic);
                    there.rps = Some(decided.rps);
                    there.card = Some(decided);
                }
                // An older peer keeps what this tunnel speaks for.
                None => there.rps = Some(alone),
            },
            Ok(Err(why)) => there.why_not = Some(why),
            Err(e) => there.why_not = Some(format!("{e:#}")),
        }
    }
    Ok((here, there))
}

/// A side of a stage that was not measured: as it is, and why.
fn unmeasured(nic: Option<String>, why: Option<String>) -> Side {
    Side {
        nic,
        rps: None,
        rates: Rates::default(),
        why_not: why,
        card: None,
    }
}

/// Measures RPS off and on on the interface the tunnel packets of `peer`
/// come in by, here (`nic`) and there, both ways, [`RUNS`] times each
/// (alternating, so that a change of the load hits both alike), and on
/// without the IRQ cores where either box has that (half as long again); each
/// box keeps what it received more with. About 30 s of full load. Then the
/// same for the tunnel interfaces, where `rps_tunnel` is `auto` at either
/// end (about 30 s more), on top of what the transport kept; while the
/// transport is measured, RPS of the tunnel interfaces is off. Where the
/// tunnel interfaces fail, what the transport kept stands (their sides
/// unmeasured, with why). `started` hears when the measurements begin (not
/// if nothing can be changed).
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
    let measured_transport = !transport.neither();
    let (here, there) = if transport.neither() {
        (
            unmeasured(transport.here, transport.here_why),
            unmeasured(transport.there, transport.there_why),
        )
    } else {
        measure_stage(&peer, Stage::Transport, transport, Some(&tunnel)).await?
    };
    let mut measured_tunnel = false;
    let mut tunnel_failed = None;
    let (here_tunnel, there_tunnel) = if tunnel.neither() {
        (None, None)
    } else {
        let (here_nic, there_nic) = (tunnel.here.clone(), tunnel.there.clone());
        match measure_stage(&peer, Stage::Tunnel, tunnel, None).await {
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
    let gone = lifted.as_ref().is_some_and(crate::shaping::Lifted::gone);
    drop(lifted);
    // What the tunnel carries with the settings kept (the tunnel's stage
    // came last, on top of the transport's), for the shapers of both ends.
    let kept = match (&here_tunnel, &there_tunnel) {
        (Some(h), Some(t)) if measured_tunnel => Some((h.kept(), t.kept())),
        _ if measured_transport => Some((here.kept(), there.kept())),
        _ => None,
    };
    // (What the peer sent: it lifted its own shaper for it, or refused.)
    if let Some((down, up)) = kept {
        peer.report(down, up).await;
    }
    let mut measured_up = kept.map(|(_, up)| up).filter(|bps| *bps > 0);
    if measured_up.is_some() && !gone {
        warn!(
            "The shaper of the tunnel to \"{}\" could not be lifted for the calibration: what it carried is not taken for shape = auto",
            peer.name
        );
        measured_up = None;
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
        let two = |off, on| Rates {
            off,
            on,
            noirq: None,
        };
        let keep = Ask::rps(
            What::KeepRps(Rps::Off),
            Some(two(1_400_000_000, 900_000_000)),
        );
        assert_eq!(
            keep.line(),
            "keep-rps-off 1 1514 00000000 1400000000/900000000"
        );
        assert_eq!(Ask::parse(keep.line().split_whitespace()), Some(keep));
        // The tunnel interface's RPS, and every measurement by its name.
        let tunnel = Ask::rps(What::KeepRpsTunnel(Rps::On), Some(two(1_000, 1_200)));
        assert_eq!(
            tunnel.line(),
            "keep-rps-tunnel-on 1 1514 00000000 1000/1200"
        );
        assert_eq!(Ask::parse(tunnel.line().split_whitespace()), Some(tunnel));
        // Three values where the peer has the third setting.
        let rates = Rates {
            noirq: Some(1_400),
            ..two(1_000, 1_200)
        };
        let noirq = Ask::rps(What::KeepRps(Rps::NoIrq), Some(rates));
        assert_eq!(
            noirq.line(),
            "keep-rps-noirq 1 1514 00000000 1000/1200/1400"
        );
        assert_eq!(
            Ask::parse(noirq.line().split_whitespace()).map(|a| a.rates()),
            Some(rates)
        );
        for what in What::ALL {
            assert_eq!(What::parse(what.name()), Some(what));
        }
        assert_eq!(
            What::RpsTunnel(Rps::Off).rps(),
            Some((false, Stage::Tunnel))
        );
        assert_eq!(
            What::KeepRps(Rps::NoIrq).rps(),
            Some((true, Stage::Transport))
        );
        // What a NIC keeps, from a newer peer and from an older one.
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
            parse_kept("eth0 on 1 1000 1200").map(|(_, d)| (d.rps, d.rates)),
            Some((Rps::On, two(1_000, 1_200)))
        );
        assert_eq!(What::TunnelUp.rps(), None);
        assert_eq!(
            Ask::parse("tunnel-up 60 1464 01020304".split_whitespace()),
            None
        );
        assert_eq!(
            Ask::parse("tcp-up 5 9000 01020304".split_whitespace()),
            None
        );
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
        assert_eq!(fitting_frame(V4, Some(1400)), 1364);
        assert_eq!(fitting_frame(V4, Some(mtu::PROBE_MAX)), FRAME_MAX);
        assert_eq!(fitting_frame(V4, None), FRAME_MAX);
        assert_eq!(fitting_frame(V6, Some(1400)), 1344);
        assert_eq!(fitting_frame(V6, Some(mtu::PROBE_MAX)), 1498);
        assert_eq!(fitting_frame(V6, Some(V6.probe_max())), FRAME_MAX);
    }

    #[test]
    fn rps_stays_on_only_if_clearly_better() {
        let two = |off, on| Rates {
            off,
            on,
            noirq: None,
        };
        assert_eq!(median(&mut [5, 1, 3]), 3);
        assert_eq!(keep_alone(two(1_000, 1_050)), Rps::Off, "within the noise");
        assert_eq!(keep_alone(two(1_000, 1_100)), Rps::On);
        assert_eq!(keep_alone(two(1_000, 0)), Rps::Off);
        assert_eq!(keep_alone(two(1_400, 900)), Rps::Off);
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
}
