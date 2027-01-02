//! The splice workers of the relay: a split's payload moves from socket to
//! pipe to socket with `splice(2)` and never enters the daemon's memory
//! (the relay's hard rule: no `read` or `write` of payload anywhere, not
//! even as a fallback). A worker sees descriptors, byte counts and errors.
//!
//! - A few threads ([`Engine::start`]), each with its epoll; a split stays
//!   on one. Its two sockets (non-blocking) are registered edge-triggered
//!   for reading, writing, urgent data and the end. A split keeps what the
//!   events said of each socket ([`Ready`]) and runs only the ways that
//!   can move, once per batch of events however many of them are its own,
//!   until neither moves: a source is read while it is readable, a
//!   destination written while it is writable. A source is no longer
//!   readable once a splice from it found nothing with its pipe empty
//!   (with bytes in the pipe it may only be full), a destination no longer
//!   writable once it took less than the pipe held (its buffer is full;
//!   the kernel then says when it has room). Once a second every split
//!   runs as if both its sockets had fired (a lost wakeup stalls nothing
//!   for long).
//! - A pipe per way while bytes move (its size [`super::Settings::pipe`];
//!   what it holds is counted, not asked): `splice(src → pipe)` while the
//!   pipe has room (from a leg, where the kernel's MPTCP has no splice of
//!   its own, before 7.0, as much as the leg holds: [`leg_bounded`]),
//!   `splice(pipe → dst)` while it holds bytes. A way takes
//!   its pipe from its worker's spare ones ([`Pipes`]) when its source is
//!   readable and gives it back once it is empty: an idle split holds no
//!   pipe (only its two sockets), and the spares a second did not need are
//!   closed.
//! - The end of a way: its source at EOF and its pipe drained, then
//!   `shutdown(dst, SHUT_WR)` (a FIN, or the leg's `DATA_FIN`): half
//!   closes pass. Both ways ended: an orderly close (`SO_LINGER` cleared).
//!   An error on either socket: both closed as they are (`SO_LINGER` {1,
//!   0} from the start: resets), the leg disconnected first (the MPTCP
//!   fast close on every kernel, [`super::sock::abort`]).
//! - Urgent data (a device's TCP urgent pointer) cannot pass a splice: its
//!   mark stops the way for good; the split is reset (`EOPNOTSUPP`). Where
//!   the mark is is asked (`SIOCATMARK`) only after the socket signalled
//!   urgent data (`EPOLLPRI`).
//! - The pipes of all workers hold [`PIPE_BUDGET`] at most (the pipe pages
//!   count for the user root as a whole): beyond, a way gets a pipe of the
//!   kernel's default size, closed once it is empty.
//! - At the device's side the leg's first 8 bytes are the other box's
//!   reply to the split header ([`Job::reply_of`]): they are read (exactly
//!   them) before the leg's way to the device starts; a reply but OK, the
//!   leg's end before it or none within [`REPLY_WAIT`] ends the split (the
//!   device's connection reset). The device's way starts at once.
//! - The send cap of the leg ([`Counts::cap`], set by the splits'
//!   [`super::cap`]) goes onto the leg (`SO_SNDBUF`) at the split's next
//!   event or tick of its worker. The way into the leg counts its backlog
//!   ([`Counts::backlog_bytes`], [`Counts::backlog_ns`]): while the leg
//!   took less than the pipe held (its send buffer was full: the path or
//!   the cap was the limit, not the LAN), how long, and what it took
//!   meanwhile, which is what the other box acknowledged: the rate of the
//!   leg where it is the limit.
//! - What a leg holds is the box's TCP memory ([`super::memory`]): the
//!   workers size the legs that move something by what they need and their
//!   share of the box's budget ([`Split::share`]), from their first data on
//!   ([`Split::limit_leg`]), and cut one whose device takes nothing; where
//!   it is short all the same, each resets one split a second that moved
//!   nothing for [`STILL`], the one whose leg holds the most first (the log
//!   says so once).

use std::collections::BTreeSet;
use std::io;
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use tracing::{debug, trace, warn};
use wanderlan_core::relay::{self, REPLY_LEN, Reply};

use super::memory::{self, TcpMemory};

/// How long the device's side waits for the reply to a split header (the
/// other box tries to connect for 10 s, [`super::split::CONNECT_WAIT`]).
pub const REPLY_WAIT: Duration = Duration::from_secs(15);
/// The events one `epoll_wait` takes at most.
const EVENTS: usize = 64;
/// The token of a worker's wake-up.
const WAKE: u64 = u64::MAX;
/// The memory of the last segment a full buffer takes, half of it (as a
/// buffer is set).
const LAST_SEGMENT: u32 = 128 << 10;
/// How often a leg that has more to send than it may looks whether the
/// window of the other box says something again ([`Split::offered`]).
const ASK_EVERY: Duration = Duration::from_millis(5);
/// How long a worker waits at most (for the deadlines of the replies).
const TICK_MS: i32 = 1000;
/// How long it waits at most while a leg is cut or the way back of one
/// moves something ([`Split::share`]).
const CUT_MS: i32 = 100;
/// How often a worker looks at the box's TCP memory while bytes move (on a
/// line of 1 Gbit/s the legs get 12 MB meanwhile).
const SHARE_EVERY: Duration = Duration::from_millis(100);
/// How long a split moved nothing before it is reset where the box's TCP
/// memory is short.
pub const STILL: Duration = Duration::from_secs(10);
/// The bytes of all pipes of the splits with the size asked for at most.
pub const PIPE_BUDGET: usize = 32 << 20;
/// The bytes of the pipes now.
static PIPE_BYTES: AtomicUsize = AtomicUsize::new(0);

/// The names of the sockets of a split in [`How::Reset`].
pub const LAN: &str = "the connection in the LAN";
pub const LEG: &str = "the leg";

/// A split to splice.
#[derive(Debug)]
pub struct Job {
    /// Its id ([`End::id`]).
    pub id: u64,
    /// The connection in the LAN: the device's (its box) or the server's
    /// (the other box).
    pub lan: OwnedFd,
    /// The leg (the MPTCP connection between the boxes).
    pub leg: OwnedFd,
    /// Since when its congestion control goes by the round trip it has
    /// ([`super::leg::Leg::measured`]).
    pub measured: Instant,
    /// At the device's side: the split id whose reply comes first on the
    /// leg ([`REPLY_LEN`] bytes, read before the leg's way starts).
    pub reply_of: Option<u64>,
    /// What it moved so far (the worker counts, the status reads).
    pub counts: Arc<Counts>,
    /// Its part of the box's budget until it ends ([`memory::Share`]), the
    /// receive buffer its leg has (as set), and the one it takes once its
    /// first data came ([`Split::limit_leg`]; the same: none), that of the
    /// connection in the LAN (0: as the kernel sizes it).
    pub receive: memory::Share,
    pub leg_receive: u32,
    pub leg_limit: u32,
    pub lan_receive: u32,
    /// The send buffer its leg has (as set): a quarter of what the other
    /// box's leg receives with at most ([`relay::send_buffer_to`]); at the
    /// device's side what its reply says sets it anew
    /// ([`Reply::receive`]), and then (where the share is not fixed) a
    /// quarter of the window the other box offers.
    pub send: u32,
}

/// The bytes a split moved so far: from the LAN to the leg (`out`) and
/// back. Written by its worker after each of its events (not per packet).
#[derive(Debug, Default)]
pub struct Counts {
    pub out: AtomicU64,
    pub back: AtomicU64,
    /// The way into the leg was backlogged (the leg took less than the
    /// pipe held) this long in all (ns), and the leg took this many bytes
    /// meanwhile.
    pub backlog_ns: AtomicU64,
    pub backlog_bytes: AtomicU64,
    /// The send buffer the leg should have (`SO_SNDBUF` as set; 0: that of
    /// the legs, [`wanderlan_core::relay::leg_buffers`]). Its worker puts
    /// it on the leg.
    pub cap: AtomicU32,
    /// How much of that the leg has to have room for (0: all of it), else
    /// it is marked: the local grant or the remote window, rather than the
    /// cap, restricted it since the last relay tick.
    pub needs: AtomicU32,
    pub memory_bound: AtomicBool,
    /// Where this changes, the congestion control of the leg begins anew
    /// ([`super::sock::begin_cc`]).
    pub anew: AtomicU32,
    /// It does not where BBR holds a lane (`relay_fresh_start = "off"`).
    pub left: AtomicBool,
    /// The round trip floor of the lanes to the peer (µs; 0: none known
    /// yet), and the mean round trip of its probes lately, the less and the
    /// more of the last two ([`super::trips::Mean`]; the same), for what the
    /// leg needs ([`memory::need_rtt`]).
    pub floor_us: AtomicU32,
    pub least_us: AtomicU32,
    pub most_us: AtomicU32,
}

impl Counts {
    /// What a tick knows of the path to the peer.
    pub fn path(&self, floor: Option<u32>, mean: Option<super::trips::Mean>) {
        if let Some(us) = floor {
            self.floor_us.store(us, Ordering::Relaxed);
        }
        if let Some(mean) = mean {
            self.least_us.store(mean.least, Ordering::Relaxed);
            self.most_us.store(mean.most, Ordering::Relaxed);
        }
    }
}

/// Whether a leg that may send with `send` (its grant, the peer's window) has
/// less room than it is to have: its cap `want`, or what it `needs` of that
/// (0: all of it), or without a cap `unbound`, what its rate takes.
fn memory_bound(send: u32, (want, needs): (u32, u32), unbound: u32, maximum: u32) -> bool {
    let room = match (want, needs) {
        (0, _) => unbound,
        (want, 0) => want,
        (want, needs) => needs.min(want),
    };
    send < room.min(maximum)
}

/// The time in `us` (µs; 0: none).
fn known(us: &AtomicU32) -> Option<Duration> {
    match us.load(Ordering::Relaxed) {
        0 => None,
        us => Some(Duration::from_micros(u64::from(us))),
    }
}

/// How a split ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum How {
    /// Both ways ended in order.
    Closed,
    /// The other box answered the split header with this reply (not OK).
    Refused(Reply),
    /// No reply: why.
    NoReply(&'static str),
    /// A socket failed ([`LAN`] or [`LEG`]), with its error (an errno).
    Reset(&'static str, i32),
    /// The relay stopped.
    Stopped,
    /// Its peer is no longer relayed with.
    Dropped,
}

/// The end of a split: its id, the bytes from the LAN to the leg (`out`)
/// and back, how.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct End {
    pub id: u64,
    pub out: u64,
    pub back: u64,
    pub how: How,
}

/// Where the ends go (called in a worker's thread).
pub type Ended = Arc<dyn Fn(End) + Send + Sync>;

/// Asks for the box's TCP memory ([`TcpMemory::now`]).
type Memory = Arc<dyn Fn() -> Option<TcpMemory> + Send + Sync>;

/// The workers.
pub struct Engine {
    workers: Vec<Worker>,
    next: AtomicUsize,
}

impl std::fmt::Debug for Engine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Engine")
            .field("workers", &self.workers.len())
            .finish_non_exhaustive()
    }
}

/// A worker's thread: it ends, its splits reset, when this goes (also
/// without [`Engine::stop`], or where the start of the others failed).
struct Worker {
    tx: mpsc::Sender<Msg>,
    /// Its eventfd.
    wake: OwnedFd,
}

impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.tx.send(Msg::Stop);
        wake(&self.wake);
    }
}

enum Msg {
    Add(Job),
    /// The splits of these ids reset; the sender is dropped after.
    Reset(Arc<BTreeSet<u64>>, tokio::sync::oneshot::Sender<()>),
    Stop,
}

impl Engine {
    /// Starts `workers` threads (one at least) with pipes of `pipe` bytes;
    /// the ends of the splits go to `ended`.
    pub fn start(workers: usize, pipe: usize, ended: Ended) -> io::Result<Self> {
        Self::start_with(
            workers,
            pipe,
            leg_bounded(),
            Arc::new(TcpMemory::now),
            ended,
        )
    }

    /// [`Self::start`], a splice from a leg asking for what it holds where
    /// `bound_leg` ([`leg_bounded`]), the box's TCP memory as `memory` says.
    fn start_with(
        workers: usize,
        pipe: usize,
        bound_leg: bool,
        memory: Memory,
        ended: Ended,
    ) -> io::Result<Self> {
        let mut out = Vec::new();
        let looked = super::held::Looked::default();
        for i in 0..workers.max(1) {
            let wake = eventfd()?;
            let theirs = wake.try_clone()?;
            let (tx, rx) = mpsc::channel();
            let (memory, looked, ended) = (memory.clone(), looked.clone(), ended.clone());
            std::thread::Builder::new()
                .name(format!("relay-splice-{i}"))
                .spawn(move || {
                    if let Err(e) = Loop::new(pipe, bound_leg, memory, looked, ended)
                        .and_then(|mut l| l.run(&rx, &theirs))
                    {
                        warn!("Lane relay: a splice worker failed: {e}");
                    }
                })?;
            out.push(Worker { tx, wake });
        }
        Ok(Self {
            workers: out,
            next: AtomicUsize::new(0),
        })
    }

    /// Hands a split to a worker; the job back where none takes it.
    pub fn add(&self, job: Job) -> Result<(), Box<Job>> {
        let i = self.next.fetch_add(1, Ordering::Relaxed) % self.workers.len();
        let w = &self.workers[i];
        if let Err(mpsc::SendError(msg)) = w.tx.send(Msg::Add(job)) {
            return match msg {
                Msg::Add(job) => Err(Box::new(job)),
                Msg::Reset(..) | Msg::Stop => Ok(()),
            };
        }
        wake(&w.wake);
        Ok(())
    }

    /// The splits of `ids` reset ([`How::Dropped`]): what to wait for
    /// (each worker's done).
    pub fn reset(&self, ids: &BTreeSet<u64>) -> Vec<tokio::sync::oneshot::Receiver<()>> {
        let ids = Arc::new(ids.clone());
        let mut out = Vec::new();
        for w in &self.workers {
            let (tx, rx) = tokio::sync::oneshot::channel();
            if w.tx.send(Msg::Reset(ids.clone(), tx)).is_ok() {
                wake(&w.wake);
                out.push(rx);
            }
        }
        out
    }

    /// Every split reset, the workers end.
    pub fn stop(&self) {
        for w in &self.workers {
            let _ = w.tx.send(Msg::Stop);
            wake(&w.wake);
        }
    }
}

/// A pipe: its ends, its size (counted in [`PIPE_BYTES`] while it is
/// there).
struct Pipe {
    r: OwnedFd,
    w: OwnedFd,
    cap: usize,
    /// Made with the size asked for (not beyond the budget): kept among the
    /// spares once empty.
    spare: bool,
}

impl Drop for Pipe {
    fn drop(&mut self) {
        PIPE_BYTES.fetch_sub(self.cap, Ordering::Relaxed);
    }
}

/// The pipes of a worker that no way holds, and the size asked for.
struct Pipes {
    spares: Vec<Pipe>,
    size: usize,
    /// The fewest spares since the last [`Self::trim`].
    low: usize,
}

/// The spares a worker keeps at most.
const SPARES_MAX: usize = 16;

impl Pipes {
    fn new(size: usize) -> Self {
        Self {
            spares: Vec::new(),
            size,
            low: 0,
        }
    }

    /// A spare, or a new pipe of the size asked for (beyond the budget of
    /// the kernel's default size).
    fn take(&mut self) -> io::Result<Pipe> {
        if let Some(p) = self.spares.pop() {
            self.low = self.low.min(self.spares.len());
            return Ok(p);
        }
        self.low = 0;
        let size = if PIPE_BYTES.load(Ordering::Relaxed) + self.size <= PIPE_BUDGET {
            self.size
        } else {
            if !OVER_BUDGET.swap(true, Ordering::Relaxed) {
                tracing::info!(
                    "Lane relay: the pipes of its splits hold {} MiB: the next ones get the kernel's default size",
                    PIPE_BUDGET >> 20
                );
            }
            0
        };
        let (r, w, cap) = pipe(size)?;
        PIPE_BYTES.fetch_add(cap, Ordering::Relaxed);
        if size > 0 && cap < size && !SMALL_PIPES.swap(true, Ordering::Relaxed) {
            warn!(
                "Lane relay: its pipes hold {cap} bytes, not the {size} asked for (fs.pipe-max-size, or the pipe pages of the user)"
            );
        }
        Ok(Pipe {
            r,
            w,
            cap,
            spare: size > 0,
        })
    }

    /// An empty pipe back: a spare, or closed (one beyond the budget, or
    /// beyond [`SPARES_MAX`]).
    fn give(&mut self, p: Pipe) {
        if p.spare && self.spares.len() < SPARES_MAX {
            self.spares.push(p);
        }
    }

    /// Closes the spares the last second did not need (a worker's tick).
    fn trim(&mut self) {
        let n = self.low.min(self.spares.len());
        self.spares.drain(..n);
        self.low = self.spares.len();
    }
}

/// A way of a split: its pipe while bytes move, what it holds.
struct Way {
    pipe: Option<Pipe>,
    /// Its source is the connection in the LAN (where urgent data comes).
    lan: bool,
    /// The bytes in it.
    fill: usize,
    /// The source ended.
    eof: bool,
    /// The destination's write side is shut.
    shut: bool,
    /// The bytes it moved.
    bytes: u64,
    /// Since when its destination is the limit (it took less than the pipe
    /// held), where it is now; how long it was before, and what it took
    /// meanwhile (counted for the way into the leg only).
    backlog: Option<Instant>,
    backlog_ns: u64,
    backlog_bytes: u64,
    /// A splice from its source asks for what the source holds, not for
    /// the pipe's room ([`asked`]).
    bound: bool,
}

/// Whether a splice from a leg asks for what the leg holds instead of all
/// the room of its pipe: where the kernel's MPTCP has no `splice_read` of
/// its own (`mptcp_splice_read` came with Linux 7.0; 6.12.y and 6.18.y
/// lack it). There a splice from an MPTCP socket takes the kernel's
/// fallback (`copy_splice_read`), which allocates a page for every slot of
/// the pipe the length may fill, reads into them and frees the rest, each
/// zeroed first where `init_on_alloc` is on (Debian's kernels): up to
/// 1 MiB for a splice that moves a few KiB, and for the last one of every
/// event, which finds nothing. An unknown kernel asks so too.
fn leg_bounded() -> bool {
    static BOUNDED: std::sync::LazyLock<bool> =
        std::sync::LazyLock::new(|| crate::offload::kernel().is_none_or(|v| v < (7, 0)));
    *BOUNDED
}

/// The bytes a splice from `src` into a pipe with `room` free asks for:
/// the room, or where the way is `bound` what `src` holds (`FIONREAD`) in
/// whole pages, one at least (its end, an error or nothing to read show as
/// with the room), not beyond the room. (An ioctl that fails: the room.)
fn asked(src: RawFd, room: usize, bound: bool) -> usize {
    const PAGE: usize = 4096;
    if !bound {
        return room;
    }
    readable_bytes(src).map_or(room, |n| {
        n.max(1).div_ceil(PAGE).saturating_mul(PAGE).min(room)
    })
}

/// Why a way stopped: its source failed, its destination, or no pipe.
enum Fault {
    Src(io::Error),
    Dst(io::Error),
    Pipe(io::Error),
}

impl Way {
    /// A way from the LAN (`lan`) or from the leg, without a pipe yet; one
    /// from the leg asks for what it holds where `bound_leg`.
    fn new(lan: bool, bound_leg: bool) -> Self {
        Self {
            pipe: None,
            lan,
            fill: 0,
            eof: false,
            shut: false,
            bytes: 0,
            backlog: None,
            backlog_ns: 0,
            backlog_bytes: 0,
            bound: !lan && bound_leg,
        }
    }

    /// The time it was backlogged in all (ns), up to `now` where it is.
    fn backlog_ns(&self, now: Instant) -> u64 {
        let open = self
            .backlog
            .map_or(0, |since| now.saturating_duration_since(since).as_nanos());
        self.backlog_ns
            .saturating_add(u64::try_from(open).unwrap_or(u64::MAX))
    }

    /// Moves what it can from `src` (readable: `readable`; it signalled
    /// urgent data: `urgent`) to `dst` (writable: `writable`), and clears
    /// what it finds no longer so; its pipe taken from `pipes` while bytes
    /// move, given back once empty.
    fn pump(
        &mut self,
        (src, readable): (RawFd, &mut bool),
        (dst, writable): (RawFd, &mut bool),
        urgent: bool,
        pipes: &mut Pipes,
    ) -> Result<(), Fault> {
        let r = self.pump_with((src, readable), (dst, writable), urgent, pipes);
        // (Empty: back to the spares, also after an error.)
        if self.fill == 0
            && let Some(p) = self.pipe.take()
        {
            pipes.give(p);
        }
        r
    }

    /// See [`Self::pump`].
    fn pump_with(
        &mut self,
        (src, readable): (RawFd, &mut bool),
        (dst, writable): (RawFd, &mut bool),
        urgent: bool,
        pipes: &mut Pipes,
    ) -> Result<(), Fault> {
        let backlogged = self.backlog.is_some();
        loop {
            let mut moved = false;
            if *readable && !self.eof && self.pipe.is_none() {
                self.pipe = Some(pipes.take().map_err(Fault::Pipe)?);
            }
            // (A leg only with its pipe empty: on Linux 6.12 every call that
            // looks into a full one, also the one that asks what it holds,
            // takes one more packet in past its receive buffer and wakes the
            // worker again: a core busy, and a leg that fills without end.)
            if let Some(pipe) = self.pipe.as_ref().filter(|p| self.fill < p.cap)
                && (self.lan || self.fill == 0)
                && *readable
                && !self.eof
            {
                let len = asked(src, pipe.cap - self.fill, self.bound);
                match splice(src, pipe.w.as_raw_fd(), len) {
                    Ok(0) => self.eof = true,
                    Ok(n) => {
                        self.fill += n;
                        moved = true;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        // (Stopped at an urgent mark, the source never
                        // moves again: the split cannot pass it.)
                        if self.lan && urgent && at_mark(src) {
                            return Err(Fault::Src(io::Error::from_raw_os_error(libc::EOPNOTSUPP)));
                        }
                        // (With bytes in the pipe, it may be the pipe that
                        // is full: its slots, not its bytes.)
                        if self.fill == 0 {
                            *readable = false;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(Fault::Src(e)),
                }
            }
            if let Some(pipe) = self.pipe.as_ref().filter(|_| self.fill > 0)
                && *writable
            {
                match splice(pipe.r.as_raw_fd(), dst, self.fill) {
                    Ok(n) => {
                        self.fill = self.fill.saturating_sub(n);
                        self.bytes += n as u64;
                        if backlogged {
                            self.backlog_bytes += n as u64;
                        }
                        moved |= n > 0;
                        // (It took less than the pipe held: its buffer is
                        // full, the kernel says when it has room.)
                        if self.fill > 0 {
                            *writable = false;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => *writable = false,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(Fault::Dst(e)),
                }
            }
            if !moved {
                break;
            }
        }
        if self.lan {
            // (Bytes left in the pipe: the destination refused more.)
            match (self.fill > 0, self.backlog) {
                (true, None) => self.backlog = Some(Instant::now()),
                (false, Some(since)) => {
                    let ns = u64::try_from(since.elapsed().as_nanos()).unwrap_or(u64::MAX);
                    self.backlog_ns = self.backlog_ns.saturating_add(ns);
                    self.backlog = None;
                }
                _ => {}
            }
        }
        if self.eof && self.fill == 0 && !self.shut {
            // (An error shows at the next splice.)
            shutdown_write(dst);
            self.shut = true;
        }
        Ok(())
    }
}

/// `bytes`, by half for each second since `at`.
fn halved(bytes: u32, at: Instant, now: Instant) -> u32 {
    let seconds = now.saturating_duration_since(at).as_secs();
    bytes
        .checked_shr(u32::try_from(seconds).unwrap_or(u32::MAX))
        .unwrap_or(0)
}

/// The reply a split waits for.
struct Wait {
    id: u64,
    buf: [u8; REPLY_LEN],
    got: usize,
    until: Instant,
}

/// What the events said of a socket of a split (edge-triggered: an event
/// sets, a call that finds nothing to do clears; see [`Way::pump`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Ready {
    /// It may have bytes (or its end, or an error) to read.
    read: bool,
    /// It may take bytes (or have an error).
    write: bool,
    /// An event of it had an error (`SO_ERROR` is asked at the next step).
    error: bool,
}

impl Ready {
    /// As if it had fired for everything.
    const ALL: Self = Self {
        read: true,
        write: true,
        error: false,
    };

    /// What the event `mask` adds.
    fn mark(&mut self, mask: u32) {
        let has = |bits: libc::c_int| mask & (bits as u32) != 0;
        self.read |= has(libc::EPOLLIN
            | libc::EPOLLPRI
            | libc::EPOLLRDHUP
            | libc::EPOLLHUP
            | libc::EPOLLERR);
        self.write |= has(libc::EPOLLOUT | libc::EPOLLHUP | libc::EPOLLERR);
        self.error |= has(libc::EPOLLERR);
    }
}

/// How long nothing moved before the other box surely limited its leg
/// ([`Stale::rested`]).
const STALE_REST: Duration = Duration::from_secs(1);
/// What may have moved the end of a window beside the bytes of the split:
/// the greeting of the leg ([`Stale::rested`]).
const STALE_SLACK: u64 = 4096;

/// A window that was offered before the other box gave the leg the buffer
/// it has now ([`Split::stale`]).
#[derive(Debug, Clone, Copy)]
struct Stale {
    /// Where it ends ([`super::sock::Window::end`]), and how much later the
    /// window has to end to be that of the buffer.
    end: u64,
    by: u64,
    /// What the split had sent when it was offered ([`Way::bytes`]).
    sent: u64,
    /// The send buffer of the leg at least, by half for each second since
    /// the leg sent much ([`Split::sleep`]; `None`: not yet).
    least: u32,
    woke: Option<Instant>,
}

impl Stale {
    /// The window offered to `leg` now, which took `sent` bytes so far and
    /// sends with `send` (as set) next, at least with `least`. What moved
    /// before the other box limits its leg ([`memory::JOIN_BYTES`], and what
    /// was on the way) still moves the end. `None`: the kernel says no end
    /// (a leg that fell back to TCP).
    fn now(leg: &OwnedFd, sent: u64, send: u32, least: u32) -> Option<Self> {
        let end = super::sock::peer_window(leg)?.end?;
        let by = 2 * memory::JOIN_BYTES + 4 * u64::from(send);
        Some(Self {
            end,
            by,
            sent,
            least,
            woke: None,
        })
    }

    /// The leg took `sent` bytes so far, the other box got all of them, and
    /// nothing moved for `rest`. That box limits its leg soon after the
    /// first [`memory::JOIN_BYTES`] since that window was offered, so by now
    /// it did, and no more than what the leg sent since moved the end
    /// before: any later end is that of the buffer. (Else the first
    /// connection after a start, which may send much at once, would crawl
    /// after a rest until four times its first buffer went through.)
    fn rested(&mut self, sent: u64, rest: Duration) {
        let sent = sent.saturating_sub(self.sent);
        if rest >= STALE_REST && sent >= 2 * memory::JOIN_BYTES {
            self.by = self.by.min(sent + STALE_SLACK);
        }
    }

    /// What the leg sends with at least at `now`.
    fn least(&self, now: Instant) -> u32 {
        self.woke
            .map_or(self.least, |at| halved(self.least, at, now))
    }
}

/// A split on a worker.
struct Split {
    id: u64,
    epoch: u32,
    lan: OwnedFd,
    leg: OwnedFd,
    /// What the events said of each.
    lan_ready: Ready,
    leg_ready: Ready,
    /// The connection in the LAN signalled urgent data (`EPOLLPRI`): from
    /// now on a splice that finds nothing asks whether it stands at the
    /// mark.
    urgent: bool,
    /// It waits for its step in this batch of events.
    queued: bool,
    /// LAN → leg.
    out: Way,
    /// Leg → LAN.
    back: Way,
    wait: Option<Wait>,
    counts: Arc<Counts>,
    /// The send buffer of the leg ([`Job::send`]), and what is on it now:
    /// that, or the cap ([`Counts::cap`]) where it is less.
    send: u32,
    applied: u32,
    /// The [`Counts::anew`] its congestion control began with.
    anew: u32,
    /// The receive buffer of the leg ([`Self::share`]), its part of the
    /// budget ([`Job::receive`]), when it shrank last (or began).
    receive: u32,
    share: memory::Share,
    shrunk: Instant,
    /// It is cut while it waits for its device ([`Self::share`]).
    cut: bool,
    /// The receive buffer the leg takes with its first data, and whether it
    /// did ([`Self::limit_leg`]); when the split began.
    limit: u32,
    limited: bool,
    born: Instant,
    /// When the worker last saw a way move more than any split may
    /// ([`memory::light`]) or stand (the way back, the way out): it counts
    /// for [`memory::ACTIVE_FOR`] after it. Whether the way back does
    /// ([`Self::join`]).
    came: Instant,
    went: Instant,
    comes: bool,
    /// The window the other box offers says nothing of the buffer it has
    /// now: until it ends that much later than here, and what the leg sends
    /// with at least meanwhile ([`Self::offered`], [`Self::sleep`]).
    stale: Option<Stale>,
    /// When it looked at the window last ([`ASK_EVERY`]).
    asked: Instant,
    /// What the way back delivers into the LAN and the way out takes from
    /// it (bytes a second; up at once, down slowly), from their bytes when
    /// the worker last looked, and when.
    rate: f64,
    rate_out: f64,
    rated: (u64, u64, Instant),
    /// What the other box got of the way out.
    got: Got,
    /// The round trip of what it needs to send ([`memory::need_rtt`]).
    rtt: Duration,
    /// The send buffer the budget leaves the leg (the legs' own where it
    /// has room), and the receive buffer of the connection in the LAN (0:
    /// as the kernel sizes it), when that shrank last.
    send_budget: u32,
    lan_receive: u32,
    lan_shrunk: Instant,
    /// The send buffer that lasted, where the leg has a cap.
    lasting: memory::Lasting,
    /// What the connection in the LAN holds at most beyond what its device
    /// has room for ([`Self::unsent`]; 0: as the kernel bounds it).
    lan_unsent: u32,
    /// The bytes it had moved when the worker last saw it move, and when.
    moved: (u64, Instant),
    /// The bytes the way back had moved into the LAN when the worker last
    /// saw it move, and when ([`Self::share`]).
    took: (u64, Instant),
    /// The largest window the other box offered since a time, and in the
    /// half second before that ([`Self::offered`]); the send buffer its
    /// header or its reply allowed (a quarter of what its leg received
    /// with then), and when.
    window: (u32, Instant),
    window_before: u32,
    told: (u32, Instant),
    /// What it sends with when it wakes ([`Self::sleep`]).
    wake: u32,
    /// Its subflows that BBR holds at a fixed rate ([`Self::unhold`]).
    held: super::held::Held,
    /// The bytes of the way out at the last look at that.
    looked: u64,
}

/// A rate as a worker follows it: up at once, down by a quarter of the way.
fn follow(was: f64, now: f64) -> f64 {
    if now >= was {
        now
    } else {
        was * 0.75 + now * 0.25
    }
}

/// What the other box got of the way out: what the leg took and no longer
/// holds ([`super::sock::unacknowledged`]). By what it took a send buffer
/// that grew would grow on: filling it looks like a higher rate.
#[derive(Debug, Default)]
struct Got {
    bytes: u64,
    /// Bytes a second at the last look ([`follow`]), and at the one before.
    rate: f64,
    before: f64,
}

impl Got {
    /// The leg `took` so many bytes so far, `holds` so many of them yet,
    /// `since` seconds after the last look.
    fn look(&mut self, took: u64, holds: u64, since: f64) {
        let got = took.saturating_sub(holds).max(self.bytes);
        #[allow(clippy::cast_precision_loss)]
        let now = (got - self.bytes) as f64 / since;
        self.before = self.rate;
        self.rate = follow(self.rate, now);
        self.bytes = got;
    }
}

impl Split {
    /// What the event `mask` of the leg (`on_leg`) or of the connection in
    /// the LAN says.
    fn mark(&mut self, mask: u32, on_leg: bool) {
        if on_leg {
            self.leg_ready.mark(mask);
        } else {
            self.lan_ready.mark(mask);
            self.urgent |= mask & (libc::EPOLLPRI as u32) != 0;
        }
    }

    /// Both sockets as if they had fired for everything (its start, and
    /// the worker's pass once a second).
    fn arm(&mut self) {
        self.lan_ready.read = true;
        self.lan_ready.write = true;
        self.leg_ready.read = true;
        self.leg_ready.write = true;
    }

    /// Moves what it can (its pipes from `pipes`): how it ended, if it
    /// did. What it moved is counted ([`Counts`]).
    fn step(&mut self, pipes: &mut Pipes) -> Option<How> {
        self.cap();
        if self.stale.is_some() && self.out.fill > 0 && self.asked.elapsed() >= ASK_EVERY {
            // (What it may send at once is on the way: more as soon as the
            // other box says so.)
            self.offered(Instant::now());
        }
        let how = self.moves(pipes);
        self.limit_leg();
        if !self.comes
            && (self.back.fill > 0
                || self.back.bytes.saturating_sub(self.rated.0) >= memory::JOIN_BYTES)
        {
            self.join();
        }
        self.count();
        how
    }

    /// The leg's receive buffer down to what the budget gives it
    /// ([`Job::leg_limit`]), once [`memory::JOIN_BYTES`] came: up to Linux
    /// 6.18 the kernel measures how much window the buffer gives when the
    /// size of the segments changes (the first data, and full ones after
    /// small ones), and a buffer that grows later gives no more than that.
    /// So the first full segments measure the full buffer, and the leg may
    /// grow later. (Until then the other box has no more on the way than
    /// what it was told allows.)
    fn limit_leg(&mut self) {
        if self.limited || self.back.bytes < memory::JOIN_BYTES {
            return;
        }
        self.limited = true;
        // (What it told halves with each second, as the other box has it:
        // see [`Self::offered`].)
        let now = Instant::now();
        let limit =
            halved(self.limit, self.born, now).max(memory::start_now(relay::leg_buffers().1));
        if limit < self.receive && super::sock::set_receive_buffer(&self.leg, limit).is_ok() {
            self.receive = limit;
            self.shrunk = now;
        }
        self.unsent();
    }

    /// What the connection in the LAN holds at most beyond what its device
    /// has room for, by what the leg receives with now
    /// ([`memory::lan_unsent`]). A leg that keeps its buffers has it as the
    /// kernel does.
    fn unsent(&mut self) {
        let bytes = memory::lan_unsent(self.receive);
        if self.share.kept().is_none()
            && bytes != self.lan_unsent
            && super::sock::set_lan_unsent(&self.lan, bytes).is_ok()
        {
            self.lan_unsent = bytes;
        }
    }

    /// The way back of a split that counted nothing moves more than any may
    /// ([`memory::light`]) or its device takes nothing: it takes its share
    /// of the budget like a new split. It may have a larger buffer from
    /// before (it held nothing). What the other box sends meanwhile fits in
    /// the least of it: it was as still there, and longer
    /// ([`Self::sleep`]). A leg that keeps its buffer does.
    fn join(&mut self) {
        let now = Instant::now();
        self.comes = true;
        self.came = now;
        self.took = (self.back.bytes, now);
        let share = memory::wake_now(self.receive, relay::leg_buffers().1);
        self.share.active(true);
        if self.share.kept().is_none() && self.limited {
            // (Twice what it holds at least, as the kernel counts.)
            let held = super::sock::receive_memory(&self.leg).unwrap_or(u32::MAX);
            let bytes = share.max(held);
            if bytes < self.receive
                && now.saturating_duration_since(self.shrunk) >= memory::HELD
                && super::sock::set_receive_buffer(&self.leg, bytes).is_ok()
            {
                self.receive = bytes;
                self.shrunk = now;
            }
            self.unsent();
        }
        self.share.has_now(self.counted(), memory::SEND_MIN);
    }

    /// The receive buffer it counts with: until [`Self::limit_leg`] what it
    /// was given (the full one it still has takes no more than the other
    /// box may send by what it was told).
    fn counted(&self) -> u32 {
        if self.limited {
            self.receive
        } else {
            self.receive.min(self.limit)
        }
    }

    /// A leg that sent little for [`memory::SLEEP_AFTER`] sends with
    /// little at most from now on ([`memory::wake_send_of`]), and with less
    /// for each second once it sends much again. The other box gives the
    /// way back a new share when it wakes ([`Self::join`]), maybe a smaller
    /// one than it had, but the window it offered stays offered, however
    /// large: what is beyond its share would be dropped there, and the lanes
    /// would wait longer and longer before they send it again. So that
    /// window says nothing ([`Stale`]).
    fn sleep(&mut self, now: Instant) {
        if self.share.kept().is_some()
            || self.wait.is_some()
            || self.out.fill > 0
            || self
                .stale
                .is_some_and(|s| s.woke.is_none() && s.least == self.wake && self.send <= s.least)
            || now.saturating_duration_since(self.went.max(self.born)) < memory::SLEEP_AFTER
        {
            return;
        }
        let least = self.wake;
        // (One that fell back to TCP has no such end.)
        if let Some(stale) = Stale::now(&self.leg, self.out.bytes, least, least) {
            self.stale = Some(stale);
            self.send = self.send.min(least);
            self.told = (0, now);
            self.got.before = 0.0;
            self.cap();
        }
    }

    /// Its counts as they are now.
    fn count(&self) {
        let c = &self.counts;
        c.out.store(self.out.bytes, Ordering::Relaxed);
        c.back.store(self.back.bytes, Ordering::Relaxed);
        c.backlog_bytes
            .store(self.out.backlog_bytes, Ordering::Relaxed);
        if self.out.backlog.is_some() || self.out.backlog_ns > 0 {
            c.backlog_ns
                .store(self.out.backlog_ns(Instant::now()), Ordering::Relaxed);
        }
    }

    /// The send cap asked for onto the leg, where it changed (one that the
    /// kernel refuses stays asked: tried again at the next event).
    fn cap(&mut self) {
        let anew = self.counts.anew.load(Ordering::Relaxed);
        if anew != self.anew {
            // (Once, also where the kernel refuses it.)
            self.anew = anew;
            let _ = super::sock::begin_cc(&self.leg);
        }
        let want = self.counts.cap.load(Ordering::Relaxed);
        // Sticky until the relay samples this interval. Avoid a write for
        // every splice event on a continuously limited leg. (Without a cap
        // the largest buffer there is was asked for, which no leg of a line
        // of 100 Mbit/s gets: it sends with twice what it has on the way
        // and room to grow, three quarters of that hold it back in nothing.)
        let needs = self.counts.needs.load(Ordering::Relaxed);
        let most = relay::leg_buffers().0;
        let unbound = || memory::send_need_of(self.got.rate, self.rtt, most) / 4 * 3;
        if !self.counts.memory_bound.load(Ordering::Relaxed)
            && memory_bound(
                self.send,
                (want, needs),
                if want == 0 { unbound() } else { 0 },
                most,
            )
        {
            self.counts.memory_bound.store(true, Ordering::Relaxed);
            trace!(
                "Lane relay: split {} may send with {} bytes, its cap is {want}",
                self.id, self.send
            );
        }
        let bytes = if want == 0 {
            self.send
        } else {
            want.min(self.send)
        };
        if bytes != self.applied && super::sock::set_send_buffer(&self.leg, bytes).is_ok() {
            self.applied = bytes;
        }
    }

    /// Where BBR holds a subflow of the leg at a fixed rate in its first
    /// seconds, its congestion control begins anew ([`super::held`]).
    fn unhold(&mut self, now: Instant) {
        let looks = !self.counts.left.load(Ordering::Relaxed) && relay::leg_cc() == "bbr";
        let sent = looks && self.out.bytes != self.looked;
        if self.wait.is_some() || !self.held.due(now, sent) || !looks {
            return;
        }
        self.looked = self.out.bytes;
        let Some(paces) = super::sock::paces(&self.leg) else {
            return;
        };
        if let Some(rate) = self.held.see(now, &paces) {
            let done = super::sock::begin_cc(&self.leg);
            debug!(
                "Lane relay: BBR held a subflow of split {} at {} kbit/s: its leg begins anew{}",
                self.id,
                rate / 125,
                done.map_or_else(|e| format!(" (refused: {e})"), |()| String::new())
            );
        }
    }

    /// The buffers of the leg by what it needs: to receive
    /// ([`memory::need_of`]: what the way back delivered lately, the round
    /// trip of its path) and to send ([`memory::send_need_of`]), together as
    /// far as the box's budget gives them ([`memory::Share::needs`]; the
    /// send buffer is bounded so only where the budget is short). Its
    /// receive buffer is its share of the box's TCP memory
    /// ([`TcpMemory::waiting_leg`]) while it waits for its device: the
    /// connection in the LAN took nothing for [`memory::HELD`] while the leg
    /// had bytes for it. It grows at once (one that waits only where it may
    /// `grow`), and shrinks by half at most a [`memory::HELD`], and only
    /// while it holds less than a quarter of it: what the other box may
    /// still have on the way then fits (a quarter of the window it was
    /// offered, see [`Self::offered`]). Where little of the budget is left
    /// ([`memory::tight`]) one whose device is slower than the path (bytes
    /// for it stand in the pipe) shrinks so too, full as it is, once what
    /// it holds fits its buffer: what it holds is in order but for what the
    /// other box had on the way, less than the half it keeps, so it goes on
    /// as the device takes. A leg that waits for its device is
    /// cut at once, but never beneath what it holds: MPTCP takes nothing
    /// from its subflows while it holds more than its buffer, not even the
    /// one segment everything it holds waits for (up to Linux 6.18 no event
    /// tells of it), and its subflows drop what comes: the connection stood
    /// for seconds once its device took again. (A cut beneath it would give
    /// no memory back anyway.) A fixed share keeps the buffers, as before
    /// 1.5.0, but where its device lags ([`Self::lags`]).
    ///
    /// Whatever is left, a leg that is full with nothing in order gets room
    /// for as much again ([`Self::room`]).
    ///
    /// Whether the leg got more than it was cut to, or such room: it is to
    /// be read then (what its subflows hold goes on only when it is).
    fn share(&mut self, memory: Option<TcpMemory>, now: Instant, grow: bool) -> bool {
        let (most_send, most) = relay::leg_buffers();
        let since = now.saturating_duration_since(self.rated.2).as_secs_f64();
        if since >= 0.05 {
            #[allow(clippy::cast_precision_loss)]
            let (back, out) = (
                self.back.bytes.saturating_sub(self.rated.0) as f64 / since,
                self.out.bytes.saturating_sub(self.rated.1) as f64 / since,
            );
            self.rate = follow(self.rate, back);
            self.rate_out = follow(self.rate_out, out);
            // (Where the kernel does not say: what the leg took.)
            let holds = super::sock::unacknowledged(&self.leg);
            self.got.look(self.out.bytes, holds.unwrap_or(0), since);
            if let Some(stale) = &mut self.stale
                && holds == Some(0)
                && self.out.fill == 0
                && self.moved.0 == self.out.bytes + self.back.bytes
            {
                stale.rested(self.out.bytes, now.saturating_duration_since(self.moved.1));
            }
            self.rated = (self.back.bytes, self.out.bytes, now);
        }
        // (Both boxes size by it: where the tunnel's is not known yet, what
        // the leg itself saw, which both have. Else they would go by
        // different ones.)
        let floor = known(&self.counts.floor_us)
            .or_else(|| super::sock::peer_window(&self.leg).and_then(|w| w.floor));
        // (The box that receives by the longer mean, the one that sends by
        // the shorter: they ask at different moments, and the first has to
        // have the room for what the second sends.)
        let rtt = memory::need_rtt(floor, known(&self.counts.most_us));
        self.rtt = memory::need_rtt(floor, known(&self.counts.least_us));
        let room = self.room(relay::leg_buffers().1, grow);
        if room.is_some() {
            self.came = now;
        }
        if self.back.fill > 0 || !memory::light(self.rate, memory::light_rtt(floor, rtt)) {
            self.came = now;
        }
        if self.out.fill > 0 || !memory::light(self.rate_out, memory::light_rtt(floor, self.rtt)) {
            self.went = now;
            if let Some(stale) = &mut self.stale {
                stale.woke.get_or_insert(now);
            }
        }
        if self.back.bytes != self.took.0 || self.back.fill == 0 {
            self.took = (self.back.bytes, now);
        }
        let waits = match self.share.kept() {
            Some(most) => self.lags(memory, most),
            None => now.saturating_duration_since(self.took.1) >= memory::HELD,
        };
        // (A way that moves little holds little: its buffer stays as it is,
        // and counts only the least. Both of them: nothing.)
        let lately = |at: Instant| now.saturating_duration_since(at) < memory::ACTIVE_FOR;
        self.comes = waits || self.back.fill > 0 || lately(self.came);
        let goes = self.out.fill > 0 || lately(self.went);
        self.sleep(now);
        self.share.active(self.comes || goes);
        if !self.comes && !goes {
            return false;
        }
        let least = memory::floor_now(most);
        let receive = if self.comes {
            memory::need_of(self.rate, rtt, most).max(least)
        } else {
            memory::RECEIVE_MIN
        };
        let send = if goes {
            memory::send_need_of(self.got.rate, self.rtt, most_send).max((least / 4).min(most_send))
        } else {
            memory::SEND_MIN
        };
        // (Whatever is left: what the other box may have on the way by the
        // same measure while it knows nothing of this buffer.)
        let always = memory::always_of(self.rate, rtt, most);
        let part = self.share.needs(receive, send);
        let grant = match self.share.kept() {
            Some(kept) => kept,
            None if !self.limited || !self.comes => self.receive,
            None => memory::scaled(receive, part, memory::RECEIVE_MIN, most).max(always),
        };
        self.send_budget = if goes {
            memory::scaled(send, part, memory::SEND_MIN, most_send)
        } else {
            most_send
        };
        let has = self.receive;
        let want = match memory {
            Some(m) if waits => match m.waiting_leg(grant) {
                least if least < has => {
                    let held = super::sock::receive_memory(&self.leg).unwrap_or(u32::MAX);
                    least.max(held.div_ceil(2)).min(has)
                }
                more => more,
            },
            _ => grant,
        };
        let to = if want > has {
            // (By what is left of the budget: the others give up what they
            // do not need within seconds.)
            let bytes = match self.share.kept() {
                Some(_) => want,
                None => memory::grown(has, want).max(always.min(want)),
            };
            ((grow || !waits) && bytes > has).then_some(bytes)
        } else if want < has && waits {
            Some(want)
        } else if want < has
            && now.saturating_duration_since(self.shrunk) >= memory::HELD
            && super::sock::receive_memory(&self.leg).is_some_and(|held| {
                // (Its device the slower end: see above. The kernel doubles
                // the buffer, and takes one more segment when it is full.)
                if self.back.fill > 0 && memory::tight() {
                    held / 2 <= has.saturating_add(LAST_SEGMENT)
                } else {
                    held <= has / 4
                }
            })
        {
            Some(want.max(has / 2))
        } else {
            None
        };
        // (Whatever is left of the budget: it stands until it has it.)
        let to = to.max(room);
        if let Some(bytes) = to
            && super::sock::set_receive_buffer(&self.leg, bytes).is_ok()
        {
            // (One that got room keeps it for as long too.)
            if bytes < has || room.is_some() {
                self.shrunk = now;
            }
            self.receive = bytes;
            self.unsent();
        }
        let was = std::mem::replace(&mut self.cut, waits && self.receive < grant);
        self.offered(now);
        self.share.has_now(
            if self.comes {
                self.counted()
            } else {
                memory::RECEIVE_MIN
            },
            if goes { self.applied } else { memory::SEND_MIN },
        );
        let more = (was || room.is_some()) && self.receive > has;
        self.leg_ready.read |= more;
        more
    }

    /// The receive buffer a leg needs that is full while nothing of it is in
    /// order ([`memory::room_for`]): what it waits for came, or comes, on one
    /// of the lanes, but MPTCP takes nothing from them while the leg holds
    /// more than its buffer. `None`: it has room, or its device is what it
    /// waits for. (One that was idle too where it is asked for `all`, once a
    /// second: what woke it may be out of order altogether.)
    fn room(&self, most: u32, all: bool) -> Option<u32> {
        if self.share.kept().is_some()
            || !self.limited
            || !(self.comes || all)
            || self.back.fill > 0
            || self.leg_ready.read
        {
            return None;
        }
        memory::room_for(super::sock::receive_memory(&self.leg)?, self.receive, most)
    }

    /// Whether the device of a leg that keeps its buffer of `most` lags (the
    /// other box is of 1.4.0 or older and may send as much as ever): bytes
    /// for the LAN stand in the pipe, and the leg holds [`memory::WAITING`]
    /// or more in order where the box's TCP memory leaves it less than its
    /// buffer (or it was cut already). Such legs are not bounded by the
    /// budget, so they are cut before a second went by, as 1.4.0 did.
    fn lags(&self, memory: Option<TcpMemory>, most: u32) -> bool {
        self.back.fill > 0
            && (self.receive < most
                || memory.is_some_and(|m| m.waiting_leg(most) < most)
                    && readable_bytes(self.leg.as_raw_fd()).is_some_and(|n| n >= memory::WAITING))
    }

    /// The send buffer of a leg whose share is not fixed: a quarter of the
    /// largest window the other box offered in the last half second to
    /// second ([`super::sock::peer_window`]; where the kernel does not say,
    /// what the other box told), what the budget leaves it, the cap where
    /// it is less ([`Self::cap`]); [`memory::SEND_MIN`] at least. What the
    /// other box told at the start counts too, by half for each second since
    /// (a buffer halves at most once a [`memory::HELD`], and a leg that
    /// waits for its device takes nothing anyway).
    ///
    /// A window stays offered: a warm leg offers all of its full buffer
    /// before any split has it, and one that carried much before it was
    /// idle offers what it had then. The other box may give it far less now
    /// (64 KiB of 32 MiB). So as long as the window ends no later
    /// ([`Stale`]) it says nothing, and the leg sends with what the other
    /// box told, or by the rate of the look before with a quarter of what the
    /// other box, which looks as often, has given it by then whatever is
    /// left ([`memory::stale_send_of`]).
    ///
    /// And the receive buffer of the connection in the LAN by it
    /// ([`memory::lan_receive`]), where the leg has a cap by that as far as
    /// it lasts ([`memory::Lasting`]): it grows at once, and shrinks by half
    /// at most a [`memory::HELD`], while that holds less than a quarter of it.
    fn offered(&mut self, now: Instant) {
        if self.share.kept().is_some() || self.wait.is_some() {
            return;
        }
        self.asked = now;
        let window = super::sock::peer_window(&self.leg);
        let told = halved(self.told.0, self.told.1, now);
        let most = relay::leg_buffers().0;
        match (self.stale, window) {
            (Some(stale), Some(w)) if !w.moved(stale.end, stale.by) => {
                self.send = memory::stale_send_of(self.got.before, self.rtt, most)
                    .min(w.bytes)
                    .max(told)
                    .max(stale.least(now))
                    .clamp(memory::SEND_MIN, most);
            }
            (_, Some(w)) => {
                if self.stale.take().is_some() {
                    self.window = (0, now);
                    self.window_before = 0;
                }
                if now.saturating_duration_since(self.window.1) >= memory::HELD / 2 {
                    self.window_before = self.window.0;
                    self.window = (w.bytes, now);
                } else {
                    self.window.0 = self.window.0.max(w.bytes);
                }
                let offered = self.window.0.max(self.window_before);
                if offered > 0 {
                    self.send = (offered / 4).max(told).clamp(memory::SEND_MIN, most);
                }
            }
            (_, None) => {}
        }
        self.send = self.send.min(self.send_budget).max(memory::SEND_MIN);
        self.cap();
        let lan = if self.counts.cap.load(Ordering::Relaxed) == 0 {
            self.lasting = memory::Lasting::new(now);
            memory::lan_receive(self.send)
        } else {
            self.lasting.lan_receive(self.applied, now)
        };
        let has = self.lan_receive;
        let to = if lan > has {
            Some(lan)
        } else if lan < has
            && now.saturating_duration_since(self.lan_shrunk) >= memory::HELD
            && super::sock::receive_memory(&self.lan).is_some_and(|held| held <= has / 4)
        {
            Some(lan.max(has / 2))
        } else {
            None
        };
        if let Some(bytes) = to
            && super::sock::set_lan_receive(&self.lan, bytes).is_ok()
        {
            if bytes < has {
                self.lan_shrunk = now;
            }
            self.lan_receive = bytes;
        }
    }

    /// Whether it moved nothing for [`STILL`] (asked once a second).
    fn still(&mut self, now: Instant) -> bool {
        let bytes = self.out.bytes + self.back.bytes;
        if bytes != self.moved.0 {
            self.moved = (bytes, now);
        }
        now.saturating_duration_since(self.moved.1) >= STILL
    }

    /// See [`Self::step`].
    fn moves(&mut self, pipes: &mut Pipes) -> Option<How> {
        let (lan, leg) = (self.lan.as_raw_fd(), self.leg.as_raw_fd());
        // (A socket whose way in already ended would show its reset only
        // at the next write.)
        for (ready, fd, name) in [
            (&mut self.lan_ready, lan, LAN),
            (&mut self.leg_ready, leg, LEG),
        ] {
            if std::mem::take(&mut ready.error)
                && let Some(e) = so_error(fd)
            {
                return Some(How::Reset(name, e));
            }
        }
        let errno = |e: &io::Error| e.raw_os_error().unwrap_or(libc::EIO);
        let fault = |f: Fault, (src, dst): (&'static str, &'static str)| match f {
            Fault::Src(e) => How::Reset(src, errno(&e)),
            Fault::Dst(e) => How::Reset(dst, errno(&e)),
            Fault::Pipe(e) => How::Reset("a pipe", errno(&e)),
        };
        let out = self.out.pump(
            (lan, &mut self.lan_ready.read),
            (leg, &mut self.leg_ready.write),
            self.urgent,
            pipes,
        );
        if let Err(f) = out {
            return Some(fault(f, (LAN, LEG)));
        }
        if let Some(w) = &mut self.wait {
            while self.leg_ready.read && w.got < REPLY_LEN {
                // Exactly the reply's bytes: what follows is payload.
                match recv(leg, &mut w.buf[w.got..]) {
                    Ok(0) => return Some(How::NoReply("the leg ended before the reply")),
                    Ok(n) => w.got += n,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => self.leg_ready.read = false,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => return Some(How::Reset(LEG, errno(&e))),
                }
            }
            if w.got < REPLY_LEN {
                return None;
            }
            let reply = Reply::decode(&w.buf);
            if !reply.ok_for(w.id) {
                return Some(How::Refused(reply));
            }
            self.wait = None;
            // What the other box's leg receives with (one of 1.4.0 or
            // older: its default), and so the send buffer into it.
            self.send = relay::send_buffer_to(relay::leg_buffers().0, reply.receive());
            self.told = (self.send, Instant::now());
            self.wake = memory::wake_send_of(self.send);
            if self.share.kept().is_none() {
                self.stale = Stale::now(&self.leg, self.out.bytes, self.send, memory::SEND_MIN);
            }
            self.cap();
        }
        let back = self.back.pump(
            (leg, &mut self.leg_ready.read),
            (lan, &mut self.lan_ready.write),
            false,
            pipes,
        );
        if let Err(f) = back {
            return Some(fault(f, (LEG, LAN)));
        }
        (self.out.shut && self.back.shut).then_some(How::Closed)
    }
}

/// A worker's loop.
struct Loop {
    ep: OwnedFd,
    slots: Vec<Option<Split>>,
    free: Vec<usize>,
    epoch: u32,
    pipes: Pipes,
    /// A splice from a leg asks for what the leg holds ([`leg_bounded`]).
    bound_leg: bool,
    memory: Memory,
    /// The legs all workers look at ([`Split::unhold`]).
    looked: super::held::Looked,
    /// When it last looked ([`Self::share`]), and whether the memory was
    /// short ([`TcpMemory::short`]).
    shared: Instant,
    short: bool,
    /// Whether a leg is cut or gets something ([`Split::share`]): it looks
    /// more often then.
    cut: bool,
    ended: Ended,
}

/// The pipes were smaller than asked (said once).
static SMALL_PIPES: AtomicBool = AtomicBool::new(false);
/// The budget of the pipes was reached (said once).
static OVER_BUDGET: AtomicBool = AtomicBool::new(false);
/// The box's TCP memory is short (said once each time).
static SHORT: AtomicBool = AtomicBool::new(false);

impl Loop {
    fn new(
        pipe: usize,
        bound_leg: bool,
        memory: Memory,
        looked: super::held::Looked,
        ended: Ended,
    ) -> io::Result<Self> {
        Ok(Self {
            ep: epoll()?,
            slots: Vec::new(),
            free: Vec::new(),
            epoch: 0,
            pipes: Pipes::new(pipe),
            bound_leg,
            memory,
            looked,
            shared: Instant::now(),
            short: false,
            cut: false,
            ended,
        })
    }

    fn run(&mut self, rx: &mpsc::Receiver<Msg>, wake: &OwnedFd) -> io::Result<()> {
        epoll_add(&self.ep, wake.as_raw_fd(), libc::EPOLLIN as u32, WAKE)?;
        let mut events = [libc::epoll_event { events: 0, u64: 0 }; EVENTS];
        // The splits with events in a batch (slot, epoch), each once.
        let mut queue: Vec<(usize, u32)> = Vec::with_capacity(EVENTS);
        let mut checked = Instant::now();
        loop {
            // (A leg that is cut gets its buffer back soon after its device
            // took again, and one that is full with nothing in order the room
            // it needs, also where no event tells.)
            let wait = if self.cut { CUT_MS } else { TICK_MS };
            let n = epoll_wait(&self.ep, &mut events, wait)?;
            for ev in &events[..n] {
                let (token, mask) = (ev.u64, ev.events);
                if token == WAKE {
                    drain(wake);
                    while let Ok(msg) = rx.try_recv() {
                        match msg {
                            Msg::Add(job) => self.add(job),
                            Msg::Reset(ids, done) => {
                                self.reset(&ids);
                                drop(done);
                            }
                            Msg::Stop => {
                                self.stop();
                                return Ok(());
                            }
                        }
                    }
                    continue;
                }
                let slot = ((token & 0xffff_ffff) >> 1) as usize;
                let epoch = (token >> 32) as u32;
                if let Some(Some(s)) = self.slots.get_mut(slot)
                    && s.epoch == epoch
                {
                    s.mark(mask, token & 1 == 1);
                    if !s.queued {
                        s.queued = true;
                        queue.push((slot, epoch));
                    }
                }
            }
            for (slot, epoch) in queue.drain(..) {
                let how = match self.slots.get_mut(slot) {
                    Some(Some(s)) if s.epoch == epoch => {
                        s.queued = false;
                        let how = s.step(&mut self.pipes);
                        // (It may have begun to get much just now, and no
                        // event comes once its leg is full: not a second
                        // until the next look, see [`Split::room`].)
                        self.cut |= s.comes;
                        how
                    }
                    _ => continue,
                };
                if let Some(how) = how {
                    self.finish(slot, how);
                }
            }
            if checked.elapsed() >= Duration::from_millis(TICK_MS.unsigned_abs().into()) {
                checked = Instant::now();
                let memory = self.share(true);
                self.deadlines(memory);
            } else if self.shared.elapsed() >= SHARE_EVERY {
                self.share(false);
            }
        }
    }

    fn add(&mut self, job: Job) {
        self.epoch = self.epoch.wrapping_add(1);
        let slot = self.free.pop().unwrap_or_else(|| {
            self.slots.push(None);
            self.slots.len() - 1
        });
        // The token: the epoch, the slot, the socket (1: the leg).
        let token = u64::from(self.epoch) << 32 | (slot as u64) << 1;
        let mask =
            (libc::EPOLLIN | libc::EPOLLOUT | libc::EPOLLPRI | libc::EPOLLRDHUP | libc::EPOLLET)
                as u32;
        let registered = epoll_add(&self.ep, job.lan.as_raw_fd(), mask, token)
            .and_then(|()| epoll_add(&self.ep, job.leg.as_raw_fd(), mask, token | 1));
        let now = Instant::now();
        let started = now
            .checked_sub(memory::ACTIVE_FOR.saturating_sub(memory::START_FOR))
            .unwrap_or(now);
        // (A leg waits warm with its full buffer, whatever the split gets.)
        let stale = match job.receive.kept() {
            None => Stale::now(&job.leg, 0, job.send, memory::SEND_MIN),
            Some(_) => None,
        };
        let split = Split {
            id: job.id,
            epoch: self.epoch,
            lan: job.lan,
            leg: job.leg,
            // (What came before the registration: tried at once.)
            lan_ready: Ready::ALL,
            leg_ready: Ready::ALL,
            urgent: false,
            queued: false,
            out: Way::new(true, self.bound_leg),
            back: Way::new(false, self.bound_leg),
            wait: job.reply_of.map(|id| Wait {
                id,
                buf: [0; REPLY_LEN],
                got: 0,
                until: Instant::now() + REPLY_WAIT,
            }),
            anew: job.counts.anew.load(Ordering::Relaxed),
            counts: job.counts,
            send: job.send,
            applied: job.send,
            receive: job.leg_receive,
            limit: job.leg_limit,
            limited: job.receive.kept().is_some() || job.leg_limit >= job.leg_receive,
            share: job.receive,
            shrunk: Instant::now(),
            cut: false,
            born: now,
            // (For a moment it counts with what it was given, so that those
            // that begin together get no more together than there is.)
            came: started,
            went: started,
            comes: true,
            stale,
            asked: now,
            rate: 0.0,
            rate_out: 0.0,
            rated: (0, 0, Instant::now()),
            got: Got::default(),
            rtt: memory::need_rtt(None, None),
            send_budget: relay::leg_buffers().0,
            lan_receive: job.lan_receive,
            lan_shrunk: Instant::now(),
            lasting: memory::Lasting::new(now),
            lan_unsent: 0,
            moved: (0, Instant::now()),
            took: (0, Instant::now()),
            window: (0, Instant::now()),
            window_before: 0,
            told: (job.send, Instant::now()),
            wake: memory::wake_send_of(job.send),
            held: super::held::Held::new(Instant::now(), job.measured, &self.looked),
            looked: 0,
        };
        self.slots[slot] = Some(split);
        if let Err(e) = registered {
            self.finish(
                slot,
                How::Reset("epoll", e.raw_os_error().unwrap_or(libc::EIO)),
            );
            return;
        }
        // (What came before the registration.)
        let how = self.slots[slot]
            .as_mut()
            .and_then(|s| s.step(&mut self.pipes));
        if let Some(how) = how {
            self.finish(slot, how);
        }
    }

    /// Ends the split in `slot`: an orderly close where it ended so, else
    /// resets (the sockets' `SO_LINGER` {1, 0}).
    fn finish(&mut self, slot: usize, how: How) {
        let Some(split) = self.slots.get_mut(slot).and_then(Option::take) else {
            return;
        };
        self.free.push(slot);
        if how == How::Closed {
            for fd in [&split.lan, &split.leg] {
                no_linger(fd.as_raw_fd());
            }
        } else {
            // (The leg's fast close: no clean end at the other box.)
            disconnect(split.leg.as_raw_fd());
        }
        let end = End {
            id: split.id,
            out: split.out.bytes,
            back: split.back.bytes,
            how,
        };
        // (Closed with it, which takes them off the epoll.)
        drop(split);
        (self.ended)(end);
    }

    /// The legs' buffers by what they need and the box's TCP memory
    /// ([`Split::share`]). (Not where it has no split.)
    fn share(&mut self, grow: bool) -> Option<TcpMemory> {
        self.shared = Instant::now();
        if self.free.len() == self.slots.len() {
            return None;
        }
        let memory = (self.memory)();
        let now = Instant::now();
        self.cut = false;
        let mut ended = Vec::new();
        for (slot, s) in self.slots.iter_mut().enumerate() {
            let Some(s) = s else { continue };
            if s.share(memory, now, grow)
                && let Some(how) = s.step(&mut self.pipes)
            {
                ended.push((slot, how));
            }
            s.unhold(now);
            self.cut |= s.cut || s.comes || s.held.sends();
        }
        for (slot, how) in ended {
            self.finish(slot, how);
        }
        memory
    }

    /// The spares the last second did not need closed; the splits whose
    /// reply did not come in time; every other runs as if both its sockets
    /// had fired (a wakeup the kernel lost, or a readiness cleared wrongly,
    /// stalls a way for a second at most), with its cap and counts (also of
    /// those without events). Where `memory` is short, the split that
    /// stands still with the most in its leg is reset.
    fn deadlines(&mut self, memory: Option<TcpMemory>) {
        self.pipes.trim();
        let now = Instant::now();
        self.short = memory.is_some_and(|m| m.short(self.short));
        let mut fullest = None;
        let mut ended = Vec::new();
        for (slot, s) in self.slots.iter_mut().enumerate() {
            let Some(s) = s else { continue };
            if s.wait.as_ref().is_some_and(|w| w.until <= now) {
                ended.push((slot, How::NoReply("no reply in time")));
                continue;
            }
            s.arm();
            if let Some(how) = s.step(&mut self.pipes) {
                ended.push((slot, how));
            } else if s.still(now) && self.short {
                let held = super::sock::receive_memory(&s.leg).unwrap_or(0);
                fullest = fullest.max((held > 0).then_some((held, slot)));
            }
        }
        if !self.short {
            SHORT.store(false, Ordering::Relaxed);
        } else if let (Some(m), Some((_, slot))) = (memory, fullest) {
            if !SHORT.swap(true, Ordering::Relaxed) {
                warn!(
                    "Lane relay: the TCP memory of this box is short ({} MiB held, net.ipv4.tcp_mem {} and {} MiB): connections whose devices took nothing for {} s are reset, the fullest first",
                    m.used >> 20,
                    m.low >> 20,
                    m.pressure >> 20,
                    STILL.as_secs()
                );
            }
            ended.push((slot, How::Reset(LAN, libc::ENOBUFS)));
        }
        for (slot, how) in ended {
            self.finish(slot, how);
        }
    }

    /// The splits of `ids` reset.
    fn reset(&mut self, ids: &BTreeSet<u64>) {
        for slot in 0..self.slots.len() {
            if self.slots[slot]
                .as_ref()
                .is_some_and(|s| ids.contains(&s.id))
            {
                self.finish(slot, How::Dropped);
            }
        }
    }

    /// Every split reset.
    fn stop(&mut self) {
        for slot in 0..self.slots.len() {
            if self.slots[slot].is_some() {
                self.finish(slot, How::Stopped);
            }
        }
    }
}

// --- System calls ---------------------------------------------------------------

fn check(rc: libc::c_int) -> io::Result<libc::c_int> {
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc)
    }
}

/// `splice(2)` of up to `len` bytes, non-blocking, no offsets.
#[allow(unsafe_code)]
fn splice(from: RawFd, to: RawFd, len: usize) -> io::Result<usize> {
    // SAFETY: two open descriptors of the caller; no offsets.
    let n = unsafe {
        libc::splice(
            from,
            std::ptr::null_mut(),
            to,
            std::ptr::null_mut(),
            len,
            libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK,
        )
    };
    usize::try_from(n).map_err(|_| io::Error::last_os_error())
}

/// `recv(2)` into `buf`, without waiting.
#[allow(unsafe_code)]
fn recv(fd: RawFd, buf: &mut [u8]) -> io::Result<usize> {
    // SAFETY: an open socket; `buf` lives for the call, with its length.
    let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), libc::MSG_DONTWAIT) };
    usize::try_from(n).map_err(|_| io::Error::last_os_error())
}

/// A pipe (non-blocking, close on exec) of `size` bytes where the box
/// lets it: its ends and its size.
#[allow(unsafe_code)]
fn pipe(size: usize) -> io::Result<(OwnedFd, OwnedFd, usize)> {
    let mut fds = [0 as libc::c_int; 2];
    // SAFETY: an array of two ints that lives for the call.
    check(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) })?;
    // SAFETY: both were just opened and are owned by nobody else.
    let (r, w) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    let want = libc::c_int::try_from(size).unwrap_or(libc::c_int::MAX);
    let got = if size == 0 {
        0
    } else {
        // SAFETY: an open pipe; plain arguments.
        unsafe { libc::fcntl(w.as_raw_fd(), libc::F_SETPIPE_SZ, want) }
    };
    let cap = if got > 0 {
        got
    } else {
        // SAFETY: as above.
        check(unsafe { libc::fcntl(w.as_raw_fd(), libc::F_GETPIPE_SZ) })?
    };
    Ok((r, w, usize::try_from(cap).unwrap_or(4096)))
}

/// An eventfd (non-blocking, close on exec).
#[allow(unsafe_code)]
fn eventfd() -> io::Result<OwnedFd> {
    // SAFETY: plain arguments.
    let fd = check(unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) })?;
    // SAFETY: just opened, owned by nobody else.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Wakes the worker of the eventfd `fd`.
#[allow(unsafe_code)]
fn wake(fd: &OwnedFd) {
    let one: u64 = 1;
    // SAFETY: an open eventfd; 8 bytes that live for the call.
    let _ = unsafe { libc::write(fd.as_raw_fd(), (&raw const one).cast(), 8) };
}

/// Empties the eventfd `fd`.
#[allow(unsafe_code)]
fn drain(fd: &OwnedFd) {
    let mut n: u64 = 0;
    // SAFETY: an open eventfd; 8 bytes that live for the call.
    let _ = unsafe { libc::read(fd.as_raw_fd(), (&raw mut n).cast(), 8) };
}

#[allow(unsafe_code)]
fn epoll() -> io::Result<OwnedFd> {
    // SAFETY: a plain argument.
    let fd = check(unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) })?;
    // SAFETY: just opened, owned by nobody else.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

#[allow(unsafe_code)]
fn epoll_add(ep: &OwnedFd, fd: RawFd, events: u32, token: u64) -> io::Result<()> {
    let mut ev = libc::epoll_event { events, u64: token };
    // SAFETY: open descriptors; the event lives for the call.
    check(unsafe { libc::epoll_ctl(ep.as_raw_fd(), libc::EPOLL_CTL_ADD, fd, &raw mut ev) })
        .map(|_| ())
}

#[allow(unsafe_code)]
fn epoll_wait(ep: &OwnedFd, events: &mut [libc::epoll_event], ms: i32) -> io::Result<usize> {
    let max = libc::c_int::try_from(events.len()).unwrap_or(libc::c_int::MAX);
    #[cfg(test)]
    let from = Instant::now();
    // SAFETY: an open epoll; the events live for the call, `max` of them.
    let n = unsafe { libc::epoll_wait(ep.as_raw_fd(), events.as_mut_ptr(), max, ms) };
    let came = match usize::try_from(n) {
        Ok(n) => Ok(n),
        Err(_) => {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                Ok(0)
            } else {
                Err(e)
            }
        }
    };
    #[cfg(test)]
    tests::waited(from, ms, came.as_ref().ok());
    came
}

/// The socket's next byte is the urgent mark (`SIOCATMARK`, 0x8905).
#[allow(unsafe_code)]
fn at_mark(fd: RawFd) -> bool {
    const SIOCATMARK: libc::Ioctl = 0x8905;
    let mut at: libc::c_int = 0;
    // SAFETY: an open socket; an int that lives for the call.
    let rc = unsafe { libc::ioctl(fd, SIOCATMARK, &raw mut at) };
    rc == 0 && at != 0
}

/// The bytes a socket holds to be read (`FIONREAD`; an MPTCP socket at
/// its end says 1).
#[allow(unsafe_code)]
fn readable_bytes(fd: RawFd) -> Option<usize> {
    let mut n: libc::c_int = 0;
    // SAFETY: an open socket; an int that lives for the call.
    let rc = unsafe { libc::ioctl(fd, libc::FIONREAD, &raw mut n) };
    if rc == 0 {
        usize::try_from(n).ok()
    } else {
        None
    }
}

/// Disconnects a socket (`connect(AF_UNSPEC)`): a reset; of an MPTCP
/// connection the fast close (see [`super::sock::abort`]).
#[allow(unsafe_code)]
fn disconnect(fd: RawFd) {
    // SAFETY: a zeroed sockaddr of the size given, which lives for the
    // call.
    unsafe {
        let mut sa: libc::sockaddr = std::mem::zeroed();
        sa.sa_family = libc::AF_UNSPEC as libc::sa_family_t;
        libc::connect(
            fd,
            &raw const sa,
            std::mem::size_of::<libc::sockaddr>() as libc::socklen_t,
        );
    }
}

#[allow(unsafe_code)]
fn shutdown_write(fd: RawFd) {
    // SAFETY: an open socket.
    let _ = unsafe { libc::shutdown(fd, libc::SHUT_WR) };
}

/// The pending error of a socket (`SO_ERROR`), if any.
#[allow(unsafe_code)]
fn so_error(fd: RawFd) -> Option<i32> {
    let mut e: libc::c_int = 0;
    let mut len = libc::socklen_t::try_from(std::mem::size_of::<libc::c_int>()).ok()?;
    // SAFETY: an open socket; `e` and `len` live for the call.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_ERROR,
            (&raw mut e).cast(),
            &raw mut len,
        )
    };
    (rc == 0 && e != 0).then_some(e)
}

/// `SO_LINGER` off: the close of an ended connection waits for nothing and
/// resets nothing.
fn no_linger(fd: RawFd) {
    let off = libc::linger {
        l_onoff: 0,
        l_linger: 0,
    };
    let _ = crate::sockopt::set(fd, libc::SOL_SOCKET, libc::SO_LINGER, &off);
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::net::{Shutdown, TcpListener, TcpStream};

    use wanderlan_core::relay::Status;

    use super::*;

    /// A connected pair of TCP sockets on the loopback.
    fn pair() -> (TcpStream, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (b, _) = l.accept().unwrap();
        (a, b)
    }

    /// The bytes of a test: a pattern of `n` bytes from `seed`.
    fn bytes(n: usize, seed: u8) -> Vec<u8> {
        (0..n)
            .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed) ^ (i >> 9) as u8)
            .collect()
    }

    fn linger0(s: &TcpStream) {
        let l = libc::linger {
            l_onoff: 1,
            l_linger: 0,
        };
        crate::sockopt::set(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_LINGER, &l).unwrap();
    }

    /// An engine of one worker with small pipes, its ends in a channel; a
    /// splice from a leg asks for what it holds (as before Linux 7.0,
    /// whatever the kernel of the test).
    fn engine() -> (Engine, mpsc::Receiver<End>) {
        engine_with(true)
    }

    /// [`engine`], a splice from a leg asking for what it holds where
    /// `bound_leg`, else for all of its pipe's room.
    fn engine_with(bound_leg: bool) -> (Engine, mpsc::Receiver<End>) {
        // (Not the box's own memory: plenty.)
        engine_on(bound_leg, Arc::new(|| None))
    }

    /// [`engine_with`] on a box whose TCP memory is as `memory` says.
    fn engine_on(bound_leg: bool, memory: Memory) -> (Engine, mpsc::Receiver<End>) {
        let (tx, rx) = mpsc::channel();
        let tx = std::sync::Mutex::new(tx);
        let e = Engine::start_with(
            1,
            64 << 10,
            bound_leg,
            memory,
            Arc::new(move |end| {
                let _ = tx.lock().unwrap().send(end);
            }),
        )
        .unwrap();
        (e, rx)
    }

    /// A split of a "device" and a "server" (`reply_of`: the server's side
    /// writes the reply first): the device's end, the server's end.
    fn split(e: &Engine, id: u64, reply_of: Option<u64>) -> (TcpStream, TcpStream) {
        let (device, lan) = pair();
        let (leg, server) = pair();
        for s in [&lan, &leg] {
            s.set_nonblocking(true).unwrap();
            linger0(s);
        }
        e.add(Job {
            id,
            lan: lan.into(),
            leg: leg.into(),
            measured: Instant::now(),
            reply_of,
            counts: Arc::default(),
            receive: memory::Share::fixed(relay::LEG_RCVBUF, relay::LEG_SNDBUF),
            leg_receive: relay::LEG_RCVBUF,
            leg_limit: relay::LEG_RCVBUF,
            lan_receive: 0,
            send: relay::LEG_SNDBUF,
        })
        .unwrap();
        (device, server)
    }

    /// The box's TCP memory for a test: 192 MiB to the first mark, 256 to
    /// the second, as 4 GB of RAM give; what is used is set.
    fn memory() -> (Arc<AtomicU64>, Memory) {
        let used = Arc::new(AtomicU64::new(0));
        let of = used.clone();
        let memory = move || {
            Some(TcpMemory {
                used: of.load(Ordering::Relaxed),
                low: 192 << 20,
                pressure: 256 << 20,
            })
        };
        (used, Arc::new(memory))
    }

    /// Writes to `s` until it takes nothing for half a second.
    fn fill(s: &TcpStream) {
        s.set_write_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        let mut s = s;
        while s.write(&[7; 64 << 10]).is_ok() {}
    }

    /// A buffer of a socket as the kernel has it (`SO_SNDBUF`, `SO_RCVBUF`).
    #[allow(unsafe_code)]
    fn buffer(s: &TcpStream, which: libc::c_int) -> libc::c_int {
        let mut size: libc::c_int = 0;
        let mut len = libc::socklen_t::try_from(std::mem::size_of::<libc::c_int>()).unwrap();
        // SAFETY: an open socket; an int and its length that live for the
        // call.
        let rc = unsafe {
            libc::getsockopt(
                s.as_raw_fd(),
                libc::SOL_SOCKET,
                which,
                (&raw mut size).cast(),
                &raw mut len,
            )
        };
        assert_eq!(rc, 0);
        size
    }

    #[test]
    fn only_a_binding_grant_or_window_invalidates_lane_measurements() {
        assert!(memory_bound(64, (128, 0), 0, 256));
        assert!(!memory_bound(64, (32, 0), 0, 256));
        assert!(!memory_bound(64, (64, 0), 0, 256));
        // A test of more lanes asks for twice as much, and half more does.
        assert!(memory_bound(64, (128, 96), 0, 256));
        assert!(!memory_bound(96, (128, 96), 0, 256));
        // Without a cap: what its rate takes, the largest buffer at most.
        assert!(memory_bound(64, (0, 0), 96, 256));
        assert!(!memory_bound(64, (0, 0), 48, 256));
        assert!(!memory_bound(256, (0, 0), 512, 256));
    }

    #[test]
    fn what_was_told_halves_with_each_second() {
        let at = Instant::now();
        let after = |ms| halved(1 << 20, at, at + Duration::from_millis(ms));
        assert_eq!(
            [0, 999, 1000, 3500].map(after),
            [1 << 20, 1 << 20, 1 << 19, 1 << 17]
        );
        assert_eq!(after(100_000), 0);
        assert_eq!(halved(5, at + Duration::from_secs(9), at), 5);
    }

    #[test]
    fn the_legs_receive_buffers_follow_the_memory_of_the_box() {
        // (Enough for a leg to wait: it holds 1 MiB in order.)
        const MADE: u32 = 4 << 20;
        // (What the kernel makes of a size here: a test may not go past
        // the box's limits.)
        let made = |size: u32| {
            let (s, _other) = pair();
            crate::relay::sock::set_receive_buffer(&s, size).unwrap();
            buffer(&s, libc::SO_RCVBUF)
        };
        let is = |leg: &TcpStream, want: libc::c_int, what: &str| {
            let end = Instant::now() + Duration::from_secs(5);
            while buffer(leg, libc::SO_RCVBUF) != want {
                let now = buffer(leg, libc::SO_RCVBUF);
                assert!(Instant::now() < end, "{what}: {now}, not {want}");
                std::thread::sleep(Duration::from_millis(10));
            }
        };
        // (Where the box lets a test have no such buffer: nothing to test.)
        if made(MADE) < 2 << 20 {
            eprintln!("net.core.rmem_max is too small: skipped");
            return;
        }
        let (used, memory) = memory();
        let (e, _ended) = engine_on(true, memory);
        let add = |id| {
            let (device, lan) = pair();
            let (leg, server) = pair();
            crate::relay::sock::set_receive_buffer(&leg, MADE).unwrap();
            for s in [&lan, &leg] {
                s.set_nonblocking(true).unwrap();
            }
            let probe = leg.try_clone().unwrap();
            e.add(Job {
                id,
                lan: lan.into(),
                leg: leg.into(),
                measured: Instant::now(),
                reply_of: None,
                counts: Arc::default(),
                receive: memory::Share::fixed(MADE, relay::LEG_SNDBUF),
                leg_receive: MADE,
                leg_limit: MADE,
                lan_receive: 0,
                send: relay::LEG_SNDBUF,
            })
            .unwrap();
            (probe, device, server)
        };
        // One device takes nothing, the other what comes (nothing).
        let (waits, moves) = (add(1), add(2));
        // (Half of what its leg takes, what the LAN takes besides.)
        crate::relay::sock::set_receive_buffer(&waits.1, 64 << 10).unwrap();
        waits
            .2
            .set_write_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        let sent = (&waits.2).write_all(&vec![7; 6 << 20]);
        eprintln!("sent all: {}", sent.is_ok());
        // Room enough: as they were made.
        std::thread::sleep(Duration::from_millis(1200));
        is(&waits.0, made(MADE), "with room");
        // Little left: less for the one that waits, only for it, but not
        // beneath what it holds.
        used.store(500 << 20, Ordering::Relaxed);
        let held = || {
            let held = crate::relay::sock::receive_memory(&waits.0).unwrap();
            libc::c_int::try_from(held).unwrap()
        };
        let end = Instant::now() + Duration::from_secs(5);
        while buffer(&waits.0, libc::SO_RCVBUF) == made(MADE) {
            assert!(Instant::now() < end, "never cut: it holds {}", held());
            std::thread::sleep(Duration::from_millis(10));
        }
        std::thread::sleep(Duration::from_millis(1500));
        let (now, held) = (buffer(&waits.0, libc::SO_RCVBUF), held());
        // (What it held when it was cut. A buffer that is just full takes
        // one more segment.)
        let last = libc::c_int::try_from(2 * LAST_SEGMENT).unwrap();
        assert!(held <= now + last, "{now}, it holds {held}");
        assert!(now < made(MADE), "{now}, it holds {held}");
        assert!(now > made(128 << 10), "{now}, it holds {held}");
        assert_eq!(buffer(&moves.0, libc::SO_RCVBUF), made(MADE));
        // Its device takes it all: its full buffer again, however little
        // is left.
        let mut device = waits.1.try_clone().unwrap();
        std::thread::spawn(move || std::io::copy(&mut device, &mut std::io::sink()));
        is(&waits.0, made(MADE), "after");
    }

    #[test]
    fn a_leg_keeps_its_full_buffer_until_more_than_a_little_came() {
        const MADE: u32 = 4 << 20;
        const LIMIT: u32 = 1 << 20;
        let made = |size: u32| {
            let (s, _other) = pair();
            crate::relay::sock::set_receive_buffer(&s, size).unwrap();
            buffer(&s, libc::SO_RCVBUF)
        };
        // (The worker may give it more than the limit at once, up to the
        // legs' own: distinct sizes, where the box lets a test have them.)
        if made(MADE) == made(LIMIT) || made(relay::LEG_RCVBUF) == made(MADE) {
            eprintln!("net.core.rmem_max is too small: skipped");
            return;
        }
        let (_used, memory) = memory();
        let (e, _ended) = engine_on(true, memory);
        let (device, lan) = pair();
        let (leg, mut server) = pair();
        crate::relay::sock::set_receive_buffer(&leg, MADE).unwrap();
        for s in [&lan, &leg] {
            s.set_nonblocking(true).unwrap();
        }
        let probe = leg.try_clone().unwrap();
        e.add(Job {
            id: 1,
            lan: lan.into(),
            leg: leg.into(),
            measured: Instant::now(),
            reply_of: None,
            counts: Arc::default(),
            receive: memory::Share::start(LIMIT, relay::LEG_SNDBUF),
            leg_receive: MADE,
            leg_limit: LIMIT,
            lan_receive: 0,
            send: relay::LEG_SNDBUF,
        })
        .unwrap();
        // Nothing came: the full buffer it was made with, whatever the
        // worker finds each second (the kernel measures how much window it
        // gives with the first data).
        std::thread::sleep(Duration::from_millis(1200));
        assert_eq!(buffer(&probe, libc::SO_RCVBUF), made(MADE));
        // Little came: the same. More: what it is given (its limit, then
        // its share of the budget, which other tests share too).
        const LITTLE: usize = 5000;
        let mut buf = vec![7; 2 * memory::JOIN_BYTES as usize];
        server.write_all(&buf[..LITTLE]).unwrap();
        (&device).read_exact(&mut buf[..LITTLE]).unwrap();
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(buffer(&probe, libc::SO_RCVBUF), made(MADE));
        server.write_all(&buf).unwrap();
        (&device).read_exact(&mut buf).unwrap();
        let end = Instant::now() + Duration::from_secs(5);
        while buffer(&probe, libc::SO_RCVBUF) == made(MADE) {
            assert!(Instant::now() < end, "never given its share");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn a_split_that_stands_still_is_reset_only_where_the_memory_is_short() {
        let (used, memory) = memory();
        let (e, ended) = engine_on(true, memory);
        // Two devices take nothing, the legs of both fill; one moves on.
        let (paused, from_paused) = split(&e, 1, None);
        let (gone, from_gone) = split(&e, 2, None);
        let (mut device, mut server) = split(&e, 3, None);
        fill(&from_paused);
        fill(&from_gone);
        let mut echo = |what: &str| {
            let mut buf = [0; 4];
            server.write_all(b"data").unwrap();
            device.read_exact(&mut buf).unwrap();
            assert_eq!(&buf, b"data", "{what}");
        };
        // With memory left they stay, however long.
        let until = Instant::now() + STILL + Duration::from_secs(2);
        while Instant::now() < until {
            echo("with memory left");
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(ended.try_recv().is_err(), "a paused device stays");
        // Short: both go, one after the other, the third stays.
        used.store(257 << 20, Ordering::Relaxed);
        let mut ids = Vec::new();
        for _ in 0..2 {
            let end = ended.recv_timeout(Duration::from_secs(5)).unwrap();
            assert_eq!(end.how, How::Reset(LAN, libc::ENOBUFS));
            ids.push(end.id);
            echo("while the others go");
        }
        ids.sort_unstable();
        assert_eq!(ids, [1, 2]);
        std::thread::sleep(Duration::from_millis(2500));
        echo("after the others went");
        assert!(ended.try_recv().is_err(), "the split that moves stays");
        drop((paused, gone));
    }

    #[test]
    fn both_ways_move_every_byte_and_a_half_close_passes() {
        both_ways_move_every_byte(true);
    }

    #[test]
    fn both_ways_move_every_byte_where_the_leg_is_asked_for_the_room() {
        both_ways_move_every_byte(false);
    }

    #[test]
    fn a_splice_from_a_bound_leg_asks_for_what_it_holds_in_pages() {
        let (mut a, b) = pair();
        let fd = b.as_raw_fd();
        assert_eq!(asked(fd, 1 << 20, false), 1 << 20);
        // (Nothing there: one page, which shows its end, an error or
        // nothing to read.)
        assert_eq!(asked(fd, 1 << 20, true), 4096);
        a.write_all(&bytes(5000, 3)).unwrap();
        let held = |n| {
            let until = Instant::now() + Duration::from_secs(5);
            while readable_bytes(fd) != Some(n) {
                assert!(Instant::now() < until, "{n} bytes arrive");
                std::thread::sleep(Duration::from_millis(1));
            }
        };
        held(5000);
        assert_eq!(asked(fd, 1 << 20, true), 8192);
        assert_eq!(asked(fd, 6000, true), 6000);
        a.write_all(&bytes(20_000, 4)).unwrap();
        held(25_000);
        assert_eq!(asked(fd, 1 << 20, true), 7 * 4096);
        assert_eq!(asked(fd, 16 << 10, true), 16 << 10);
    }

    /// Both ways of a split move every byte, a half close passes (a splice
    /// from the leg asks for what it holds where `bound_leg`).
    fn both_ways_move_every_byte(bound_leg: bool) {
        let (e, ended) = engine_with(bound_leg);
        let (mut device, mut server) = split(&e, 1, None);
        let up = bytes(3 << 20, 1);
        let down = bytes(5 << 20, 2);
        let (up2, down2) = (up.clone(), down.clone());
        let mut d2 = device.try_clone().unwrap();
        let writer = std::thread::spawn(move || {
            d2.write_all(&up2).unwrap();
            // The device is done sending; it still reads.
            d2.shutdown(Shutdown::Write).unwrap();
        });
        let mut s2 = server.try_clone().unwrap();
        let reader = std::thread::spawn(move || {
            let mut got = Vec::new();
            s2.read_to_end(&mut got).unwrap();
            got
        });
        // The server answers after the device's end (a half close).
        let got_up = reader.join().unwrap();
        writer.join().unwrap();
        assert!(got_up == up, "the bytes to the server");
        // (The device reads while the server writes: the queues of the
        // sockets on the way may hold less than all of it.)
        let reader = std::thread::spawn(move || {
            let mut got = Vec::new();
            device.read_to_end(&mut got).unwrap();
            got
        });
        server.write_all(&down2).unwrap();
        server.shutdown(Shutdown::Write).unwrap();
        let got_down = reader.join().unwrap();
        assert!(got_down == down, "the bytes to the device");
        let end = ended.recv_timeout(Duration::from_secs(10)).unwrap();
        assert_eq!(
            end,
            End {
                id: 1,
                out: up.len() as u64,
                back: down.len() as u64,
                how: How::Closed,
            }
        );
        e.stop();
    }

    #[test]
    fn the_reply_comes_first_and_only_its_bytes_are_read() {
        let (e, ended) = engine();
        let (mut device, mut server) = split(&e, 2, Some(77));
        // The device's bytes go at once, before the reply.
        device.write_all(b"early").unwrap();
        let mut b = [0u8; 5];
        server.read_exact(&mut b).unwrap();
        assert_eq!(&b, b"early");
        // The reply and a banner in one write: the device sees the banner.
        let mut first = Reply::new(Status::Ok, 77).encode().to_vec();
        first.extend_from_slice(b"banner");
        server.write_all(&first).unwrap();
        let mut b = [0u8; 6];
        device.read_exact(&mut b).unwrap();
        assert_eq!(&b, b"banner");
        drop(server);
        device.shutdown(Shutdown::Write).unwrap();
        let mut rest = Vec::new();
        device.read_to_end(&mut rest).unwrap();
        assert!(rest.is_empty());
        let end = ended.recv_timeout(Duration::from_secs(10)).unwrap();
        assert_eq!((end.id, end.out, end.back), (2, 5, 6));
        e.stop();
    }

    #[test]
    fn a_refusal_resets_the_device() {
        let (e, ended) = engine();
        let (mut device, mut server) = split(&e, 3, Some(78));
        let refused = Reply::new(Status::Refused, 78);
        server.write_all(&refused.encode()).unwrap();
        let mut b = [0u8; 16];
        let r = device.read(&mut b);
        assert_eq!(
            r.map_err(|e| e.kind()),
            Err(io::ErrorKind::ConnectionReset),
            "the device's connection is reset"
        );
        let end = ended.recv_timeout(Duration::from_secs(10)).unwrap();
        assert_eq!(end.how, How::Refused(refused));
        e.stop();
    }

    #[test]
    fn a_reset_passes_and_a_stop_resets() {
        let (e, ended) = engine();
        let (device, _server) = split(&e, 4, None);
        linger0(&device);
        drop(device);
        let end = ended.recv_timeout(Duration::from_secs(10)).unwrap();
        assert_eq!(end.how, How::Reset(LAN, libc::ECONNRESET));
        let (mut device, _server) = split(&e, 5, None);
        e.stop();
        let end = ended.recv_timeout(Duration::from_secs(10)).unwrap();
        assert_eq!(end.how, How::Stopped);
        let mut b = [0u8; 1];
        assert_eq!(
            device.read(&mut b).map_err(|e| e.kind()),
            Err(io::ErrorKind::ConnectionReset)
        );
    }

    /// An engine dropped without a stop resets its splits all the same:
    /// its workers end.
    #[test]
    fn a_dropped_engine_resets_its_splits() {
        let (e, ended) = engine();
        let (mut device, _server) = split(&e, 5, None);
        drop(e);
        let end = ended.recv_timeout(Duration::from_secs(3)).unwrap();
        assert_eq!(end.how, How::Stopped);
        let mut b = [0u8; 1];
        assert_eq!(
            device.read(&mut b).map_err(|e| e.kind()),
            Err(io::ErrorKind::ConnectionReset)
        );
    }

    /// The splits of a peer that goes are reset (both ends), the others
    /// run on.
    #[test]
    fn a_reset_by_id_resets_those_splits_only() {
        let (e, ended) = engine();
        let (mut d6, mut s6) = split(&e, 6, None);
        let (mut d7, mut s7) = split(&e, 7, None);
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        rt.block_on(async {
            for w in e.reset(&[6].into()) {
                let _ = w.await;
            }
        });
        let end = ended.recv_timeout(Duration::from_secs(10)).unwrap();
        assert_eq!((end.id, end.how), (6, How::Dropped));
        let mut b = [0u8; 1];
        for s in [&mut d6, &mut s6] {
            assert_eq!(
                s.read(&mut b).map_err(|e| e.kind()),
                Err(io::ErrorKind::ConnectionReset)
            );
        }
        d7.write_all(b"x").unwrap();
        s7.read_exact(&mut b).unwrap();
        assert_eq!(&b, b"x");
        e.stop();
    }

    /// A leg that takes less than the pipe holds counts its backlog (the
    /// time, then what it takes while backlogged), and takes the cap its
    /// counts ask for.
    #[test]
    fn a_full_leg_counts_its_backlog_and_takes_its_cap() {
        let (e, _ended) = engine();
        let (mut device, lan) = pair();
        let (leg, mut server) = pair();
        for s in [&lan, &leg] {
            s.set_nonblocking(true).unwrap();
            linger0(s);
        }
        let probe = leg.try_clone().unwrap();
        let counts = Arc::new(Counts::default());
        counts.cap.store(64 << 10, Ordering::Relaxed);
        e.add(Job {
            id: 9,
            lan: lan.into(),
            leg: leg.into(),
            measured: Instant::now(),
            reply_of: None,
            counts: counts.clone(),
            receive: memory::Share::fixed(relay::LEG_RCVBUF, relay::LEG_SNDBUF),
            leg_receive: relay::LEG_RCVBUF,
            leg_limit: relay::LEG_RCVBUF,
            lan_receive: 0,
            send: relay::LEG_SNDBUF,
        })
        .unwrap();
        let up = bytes(16 << 20, 4);
        for s in [&device, &server] {
            s.set_nonblocking(true).unwrap();
        }
        // (One thread is both ends, so no scheduler decides which of them is
        // ahead: the device has written all that fits whenever the server
        // reads a little, and the leg stays backlogged.)
        let mut sent = 0;
        let mut fill = || {
            while sent < up.len()
                && let Ok(n) = device.write(&up[sent..])
            {
                sent += n;
            }
        };
        let end = Instant::now() + Duration::from_secs(60);
        // (The server reads nothing yet: everything on the way fills, what
        // its socket acknowledged counts; the worker's tick counts the
        // time.)
        let ns = || counts.backlog_ns.load(Ordering::Relaxed);
        let size = || buffer(&probe, libc::SO_SNDBUF);
        // (The cap, doubled by the kernel.)
        while ns() < 300_000_000 || size() != 128 << 10 {
            let (ns, size) = (ns(), size());
            assert!(Instant::now() < end, "backlogged {ns} ns, capped {size}");
            fill();
            std::thread::sleep(Duration::from_millis(20));
        }
        let counted = || counts.backlog_bytes.load(Ordering::Relaxed);
        let before = counted();
        let (mut got, mut read) = (vec![0u8; 64 << 10], 0);
        // (What the server read went into the leg while it was backlogged,
        // all but what the leg and the server's socket held before. The
        // worker counts a little after it moved the bytes.)
        while read < up.len() || counted() <= before + (10 << 20) {
            let after = counted();
            assert!(Instant::now() < end, "{read} read, {before} → {after}");
            fill();
            match server.read(&mut got) {
                Ok(n) => read += n,
                Err(_) => std::thread::sleep(Duration::from_millis(1)),
            }
        }
        e.stop();
    }

    /// The other box offers much, the cap leaves little of it: the
    /// connection in the LAN receives by the cap, and no push of a second
    /// makes its buffer larger for good.
    #[test]
    fn the_connection_in_the_lan_receives_by_the_cap_not_by_the_offer() {
        use crate::relay::sock as relay_sock;
        const CAP: u32 = 400 << 10;
        let lan_of = |bytes: u32| {
            let (s, _other) = pair();
            relay_sock::set_lan_receive(&s, bytes).unwrap();
            buffer(&s, libc::SO_RCVBUF)
        };
        if lan_of(2 * CAP) == lan_of(memory::LAN_MAX) {
            eprintln!("net.core.rmem_max is too small: skipped");
            return;
        }
        let (_used, memory) = memory();
        let (e, _ended) = engine_on(true, memory);
        let (_device, lan) = pair();
        let (leg, _server) = pair();
        for s in [&lan, &leg] {
            s.set_nonblocking(true).unwrap();
        }
        relay_sock::set_lan_receive(&lan, 2 * CAP).unwrap();
        let probe = lan.try_clone().unwrap();
        let counts = Arc::new(Counts::default());
        counts.cap.store(CAP, Ordering::Relaxed);
        e.add(Job {
            id: 1,
            lan: lan.into(),
            leg: leg.into(),
            measured: Instant::now(),
            reply_of: None,
            counts: counts.clone(),
            receive: memory::Share::start(1 << 20, relay::LEG_SNDBUF),
            leg_receive: 1 << 20,
            leg_limit: 1 << 20,
            lan_receive: 2 * CAP,
            send: relay::LEG_SNDBUF,
        })
        .unwrap();
        let until = |millis: u64, what: &str| {
            let end = Instant::now() + Duration::from_millis(millis);
            while Instant::now() < end {
                assert_eq!(buffer(&probe, libc::SO_RCVBUF), lan_of(2 * CAP), "{what}");
                std::thread::sleep(Duration::from_millis(50));
            }
        };
        until(1200, "from the start");
        counts.cap.store(3 * CAP, Ordering::Relaxed);
        until(1000, "in a push");
        counts.cap.store(CAP, Ordering::Relaxed);
        until(1200, "after it");
        e.stop();
    }

    /// A split that idles between small messages (its sockets' readiness
    /// cleared) wakes for each, both ways and both at once, well within
    /// the worker's pass once a second (which would hide a lost wakeup).
    #[test]
    fn an_idle_split_wakes_for_every_message() {
        let (e, _ended) = engine();
        let (mut device, mut server) = split(&e, 10, None);
        let limit = Some(Duration::from_millis(500));
        device.set_read_timeout(limit).unwrap();
        server.set_read_timeout(limit).unwrap();
        let mut b = [0u8; 3];
        for i in 0..12u8 {
            std::thread::sleep(Duration::from_millis(20));
            match i % 3 {
                0 => {
                    device.write_all(&[i, 1, 2]).unwrap();
                    server.read_exact(&mut b).unwrap();
                    assert_eq!(b, [i, 1, 2]);
                }
                1 => {
                    server.write_all(&[i, 3, 4]).unwrap();
                    device.read_exact(&mut b).unwrap();
                    assert_eq!(b, [i, 3, 4]);
                }
                _ => {
                    device.write_all(&[i, 5, 6]).unwrap();
                    server.write_all(&[i, 7, 8]).unwrap();
                    server.read_exact(&mut b).unwrap();
                    assert_eq!(b, [i, 5, 6]);
                    device.read_exact(&mut b).unwrap();
                    assert_eq!(b, [i, 7, 8]);
                }
            }
        }
        e.stop();
    }

    /// A leg that fills a send buffer that grew takes far more than it
    /// delivers: its rate stays what the other box got.
    #[test]
    fn a_buffer_that_fills_is_no_rate() {
        // 300 KB/s delivered, looked at every 100 ms, while the buffer goes
        // from 60 KB to 1 MB within five looks, and drains again.
        let mut got = Got::default();
        let mut took = 60_000;
        let mut holds = 60_000;
        got.look(took, holds, 0.1);
        assert_eq!((got.rate, got.before), (0.0, 0.0));
        for grows in [0, 200_000, 200_000, 200_000, 200_000, 140_000, 0, 0] {
            holds += grows;
            took += 30_000 + grows;
            got.look(took, holds, 0.1);
            assert!((got.rate - 3e5).abs() < 1.0, "{got:?}");
        }
        assert!((got.before - 3e5).abs() < 1.0, "{got:?}");
        // The device sends nothing more: what the leg held comes over yet.
        for _ in 0..10 {
            holds -= 30_000;
            got.look(took, holds, 0.1);
        }
        assert!((got.rate - 3e5).abs() < 1.0, "{got:?}");
        // Down by a quarter of the way.
        got.look(took, holds, 0.1);
        assert!((got.rate - 2.25e5).abs() < 1.0, "{got:?}");
        assert!((got.before - 3e5).abs() < 1.0, "{got:?}");
        // The kernel counts more than the leg took (the header of the
        // split is among it): nothing, not less than nothing.
        got.look(took, took + 88, 0.1);
        assert!(got.rate > 0.0 && got.bytes == took - holds, "{got:?}");
    }

    /// What a worker did: it looked ([`Loop::share`]), or it waited for
    /// events from then on, `ms` at most (`over`: they ran out).
    #[derive(Debug, Clone, Copy)]
    enum Did {
        Looked(Instant),
        Waited { from: Instant, ms: i32, over: bool },
    }
    type Diary = Arc<std::sync::Mutex<Vec<Did>>>;
    thread_local! {
        /// That of the worker on this thread, where a test reads it.
        static DIARY: std::cell::RefCell<Option<Diary>> = const { std::cell::RefCell::new(None) };
    }

    /// A worker's wait ended with `came` events ([`epoll_wait`]). (None came
    /// also where a signal ended it early, as that of a child of another
    /// test: its time did not run out then.)
    pub(super) fn waited(from: Instant, ms: i32, came: Option<&usize>) {
        let all = Duration::from_millis(ms.unsigned_abs().into());
        let over = came == Some(&0) && from.elapsed() >= all;
        DIARY.with_borrow(|d| {
            if let Some(d) = d {
                d.lock().unwrap().push(Did::Waited { from, ms, over });
            }
        });
    }

    /// A leg that gets much after a pause is looked at as often as a busy
    /// one from then on, also where no event follows (one that is full with
    /// nothing in order sets off none: it stood for a second); one at rest
    /// once a second. (By how long the worker means to wait, not by how many
    /// looks a stretch of time holds: a busy computer changes that.)
    #[test]
    fn a_leg_that_gets_much_after_a_pause_is_looked_at_soon() {
        let diary = Diary::default();
        let own = diary.clone();
        let (e, _ended) = engine_on(
            true,
            Arc::new(move || {
                // (On the worker's thread, at each look.)
                DIARY.with_borrow_mut(|d| {
                    let d = d.get_or_insert_with(|| own.clone());
                    d.lock().unwrap().push(Did::Looked(Instant::now()));
                });
                None
            }),
        );
        let (mut device, mut server) = split(&e, 30, None);
        let until = |what: &str, seen: &dyn Fn(&[Did]) -> bool| {
            let began = Instant::now();
            while !seen(&diary.lock().unwrap()) {
                assert!(began.elapsed() < Duration::from_secs(60), "never {what}");
                std::thread::sleep(Duration::from_millis(1));
            }
        };
        let looked = |did: &Did, since: Instant| matches!(did, Did::Looked(at) if *at >= since);
        let over = |did: &[Did]| {
            let over = |d: &&Did| matches!(d, Did::Waited { over: true, .. });
            did.iter().filter(over).count()
        };
        // From its first look after `since` on it waits a second each time.
        let rests = |since: Instant| {
            let from = |d: &[Did]| d.iter().position(|d| looked(d, since));
            until("two waits at rest", &|d| {
                from(d).is_some_and(|n| over(&d[n..]) >= 2)
            });
            // (A copy: the worker goes on with its own.)
            let d = diary.lock().unwrap().clone();
            let did = &d[from(&d).unwrap()..];
            let short = |d: &Did| matches!(d, Did::Waited { ms, .. } if *ms != TICK_MS);
            assert!(!did.iter().any(short), "at rest: {did:?}");
        };
        // It moved nothing since it began.
        rests(Instant::now() + Duration::from_millis(1500));
        // Little first (the look it sets off finds nothing to hurry for),
        // and much before the next one.
        let mut buf = vec![7; 4 * memory::JOIN_BYTES as usize];
        let little = Instant::now();
        server.write_all(&buf[..10]).unwrap();
        device.read_exact(&mut buf[..10]).unwrap();
        until("a look after little came", &|d| {
            d.iter().any(|d| looked(d, little))
        });
        let much = Instant::now();
        server.write_all(&buf).unwrap();
        device.read_exact(&mut buf).unwrap();
        // The worker passed it on: what it does from here on it does after.
        let after = diary.lock().unwrap().len();
        until("four waits after much came", &|d| {
            let n = over(&d[after..]);
            n >= 4 || n >= 1 && much.elapsed() > memory::ACTIVE_FOR
        });
        let did = diary.lock().unwrap()[after..].to_vec();
        // (The first one in any case, the others as long as it lasts.)
        let waits = did.iter().filter_map(|d| match d {
            Did::Waited { from, ms, .. } => Some((*from, *ms)),
            Did::Looked(_) => None,
        });
        let mut soon = waits
            .enumerate()
            .filter(|(n, (from, _))| *n == 0 || *from < much + memory::ACTIVE_FOR);
        assert!(soon.all(|(_, (_, ms))| ms == CUT_MS), "{did:?}");
        // Each that ran out ended in a look (that after the last one may
        // still come).
        let looks = did.iter().filter(|d| looked(d, much)).count();
        assert!(looks + 1 >= over(&did), "{did:?}");
        // At rest again.
        rests(Instant::now() + memory::ACTIVE_FOR + Duration::from_secs(2));
        e.stop();
    }

    /// A window of a leg's start is the one of its buffer as soon as it ends
    /// later than what the leg sent before a rest could move it; no sooner
    /// where the other box may not have limited its leg yet.
    #[test]
    fn after_a_rest_the_next_later_window_is_that_of_the_buffer() {
        const SENT: u64 = 5 << 20;
        let window = |end| super::super::sock::Window {
            bytes: 1 << 20,
            end: Some(end),
            floor: None,
        };
        // (As `Stale::now` for a leg told 4 MiB, after a way that had sent
        // some already.)
        let began = Stale {
            end: 1000,
            by: 2 * memory::JOIN_BYTES + 4 * (4 << 20),
            sent: 300,
            least: memory::SEND_MIN,
            woke: None,
        };
        let later = |s: Stale, by| window(s.end + by).moved(s.end, s.by);
        assert!(!later(began, 2 * SENT));
        let mut rested = began;
        rested.rested(300 + SENT, STALE_REST);
        assert!(!later(rested, SENT + STALE_SLACK));
        assert!(later(rested, SENT + STALE_SLACK + 1));
        // Not after a short pause, nor after too little to be limited.
        for (sent, rest) in [
            (300 + SENT, STALE_REST / 2),
            (300 + 2 * memory::JOIN_BYTES - 1, 10 * STALE_REST),
            (0, 10 * STALE_REST),
        ] {
            let mut s = began;
            s.rested(sent, rest);
            assert_eq!(s.by, began.by, "{sent} bytes, {rest:?}");
        }
        // Never later than before.
        let mut much = began;
        much.rested(1 << 30, STALE_REST);
        assert_eq!(much.by, began.by);
    }

    /// The server ends first (its half close reaches the device), the
    /// device after; every byte both ways, an orderly end.
    #[test]
    fn the_server_ends_first() {
        let (e, ended) = engine();
        let (mut device, mut server) = split(&e, 11, None);
        let down = bytes(2 << 20, 5);
        let up = bytes(3 << 20, 6);
        let down2 = down.clone();
        let mut s2 = server.try_clone().unwrap();
        let writer = std::thread::spawn(move || {
            s2.write_all(&down2).unwrap();
            s2.shutdown(Shutdown::Write).unwrap();
        });
        let mut got = Vec::new();
        device.read_to_end(&mut got).unwrap();
        writer.join().unwrap();
        assert!(got == down, "the bytes to the device");
        let up2 = up.clone();
        let reader = std::thread::spawn(move || {
            let mut got = Vec::new();
            server.read_to_end(&mut got).unwrap();
            got
        });
        device.write_all(&up2).unwrap();
        device.shutdown(Shutdown::Write).unwrap();
        assert!(reader.join().unwrap() == up, "the bytes to the server");
        let end = ended.recv_timeout(Duration::from_secs(10)).unwrap();
        assert_eq!(
            (end.id, end.out, end.back, end.how),
            (11, up.len() as u64, down.len() as u64, How::Closed)
        );
        e.stop();
    }

    /// A device that reads nothing for a while: the way to it fills and
    /// waits for room, then moves every byte.
    #[test]
    fn a_device_that_reads_late_gets_every_byte() {
        let (e, _ended) = engine();
        let (mut device, server) = split(&e, 12, None);
        let down = bytes(16 << 20, 7);
        let n = down.len();
        let mut s2 = server.try_clone().unwrap();
        let writer = std::thread::spawn(move || s2.write_all(&down).map(|()| down));
        std::thread::sleep(Duration::from_millis(500));
        let mut got = vec![0u8; n];
        device.read_exact(&mut got).unwrap();
        let down = writer.join().unwrap().unwrap();
        assert!(got == down, "the bytes to the device");
        drop(server);
        e.stop();
    }

    /// A reset of the server's side passes to the device.
    #[test]
    fn a_reset_of_the_server_passes() {
        let (e, ended) = engine();
        let (mut device, server) = split(&e, 13, None);
        linger0(&server);
        drop(server);
        let end = ended.recv_timeout(Duration::from_secs(10)).unwrap();
        assert_eq!(end.how, How::Reset(LEG, libc::ECONNRESET));
        let mut b = [0u8; 1];
        assert_eq!(
            device.read(&mut b).map_err(|e| e.kind()),
            Err(io::ErrorKind::ConnectionReset)
        );
        e.stop();
    }

    /// A way's empty pipe goes back among the spares and is taken again;
    /// the spares a second did not need are closed, and one made beyond
    /// the budget is not kept.
    #[test]
    fn the_spare_pipes_are_taken_again_and_trimmed() {
        let mut pipes = Pipes::new(64 << 10);
        let a = pipes.take().unwrap();
        let b = pipes.take().unwrap();
        assert!(a.cap >= 64 << 10 && a.spare);
        let rb = b.r.as_raw_fd();
        pipes.give(a);
        pipes.give(b);
        let c = pipes.take().unwrap();
        assert_eq!(c.r.as_raw_fd(), rb, "the last one given back, no new pipe");
        pipes.give(c);
        // (Two were needed at once in this second: both stay.)
        pipes.trim();
        assert_eq!(pipes.spares.len(), 2);
        let d = pipes.take().unwrap();
        pipes.give(d);
        pipes.trim();
        assert_eq!(pipes.spares.len(), 1, "a second that needed one");
        pipes.trim();
        assert!(pipes.spares.is_empty(), "a second that needed none");
        let mut e = pipes.take().unwrap();
        e.spare = false;
        pipes.give(e);
        assert!(pipes.spares.is_empty(), "beyond the budget: closed");
    }

    /// Urgent data stops a splice for good: the split is reset, it does
    /// not hang.
    #[test]
    #[allow(unsafe_code)]
    fn urgent_data_resets_the_split() {
        let (e, ended) = engine();
        let (mut device, mut server) = split(&e, 8, None);
        device.write_all(b"ab").unwrap();
        let mut b = [0u8; 2];
        server.read_exact(&mut b).unwrap();
        // SAFETY: an open socket; one byte that lives for the call.
        let n = unsafe { libc::send(device.as_raw_fd(), b"!".as_ptr().cast(), 1, libc::MSG_OOB) };
        assert_eq!(n, 1);
        // (More after the mark; the reset may come first, the write fail.)
        let _ = device.write_all(b"cd");
        let end = ended.recv_timeout(Duration::from_secs(10)).unwrap();
        assert_eq!((end.id, end.how), (8, How::Reset(LAN, libc::EOPNOTSUPP)));
        e.stop();
    }

    /// Tests that take the TCP memory of the whole box: for a virtual
    /// machine with 2 GB of RAM at most, never on a box in use
    /// (`--ignored relay::splice::tests::in_vm`, as root).
    mod in_vm {
        use super::super::super::sock as relay_sock;
        use super::*;

        /// A leg between two ends on the loopback, with the options of the
        /// legs: an error where its hello (or the answer) does not arrive
        /// within 5 s.
        fn leg(l: &tokio::net::TcpListener) -> io::Result<(TcpStream, TcpStream)> {
            let std::net::SocketAddr::V4(at) = l.local_addr()? else {
                return Err(io::Error::other("not IPv4"));
            };
            let wait = Duration::from_secs(5);
            let (mut a, mut b) = tokio::runtime::Handle::current().block_on(async {
                let both = async {
                    let a = relay_sock::connect(at, false).await?;
                    let (b, _) = l.accept().await?;
                    Ok::<_, io::Error>((a.into_std()?, b.into_std()?))
                };
                tokio::time::timeout(wait, both)
                    .await
                    .map_err(|_| io::Error::other("no connection"))?
            })?;
            let mut hello = [0; 96];
            for s in [&a, &b] {
                s.set_nonblocking(false)?;
                s.set_read_timeout(Some(wait))?;
                s.set_write_timeout(Some(wait))?;
            }
            a.write_all(&hello)?;
            b.read_exact(&mut hello)?;
            b.write_all(&[1; REPLY_LEN])?;
            a.read_exact(&mut hello[..REPLY_LEN])?;
            b.set_write_timeout(None)?;
            Ok((a, b))
        }

        /// Six devices take nothing while their servers send: what the TCP
        /// of the box holds then, and whether a new leg gets its answer.
        fn devices_take_nothing(memory: Memory) -> (TcpMemory, io::Result<()>) {
            let rt = tokio::runtime::Runtime::new().unwrap();
            let _in = rt.enter();
            let l = relay_sock::listen("127.0.0.1:0".parse().unwrap(), false).unwrap();
            let (e, _ended) = engine_on(true, memory);
            let mut devices = Vec::new();
            for id in 0..6 {
                let (device, lan) = pair();
                let (here, mut there) = leg(&l).unwrap();
                // (What the test itself holds: little.)
                relay_sock::set_receive_buffer(&device, 64 << 10).unwrap();
                relay_sock::set_send_buffer(&lan, 64 << 10).unwrap();
                relay_sock::set_send_buffer(&there, 512 << 10).unwrap();
                for s in [&lan, &here] {
                    s.set_nonblocking(true).unwrap();
                    linger0(s);
                }
                e.add(Job {
                    id,
                    lan: lan.into(),
                    leg: here.into(),
                    measured: Instant::now(),
                    reply_of: None,
                    counts: Arc::default(),
                    receive: memory::Share::fixed(relay::LEG_RCVBUF, relay::LEG_SNDBUF),
                    leg_receive: relay::LEG_RCVBUF,
                    leg_limit: relay::LEG_RCVBUF,
                    lan_receive: 0,
                    send: relay::LEG_SNDBUF,
                })
                .unwrap();
                // (All of them together 1 Gbit/s.)
                std::thread::spawn(move || {
                    while there.write_all(&[7; 64 << 10]).is_ok() {
                        std::thread::sleep(Duration::from_millis(3));
                    }
                });
                devices.push(device);
            }
            // Until no more comes in for 3 s.
            let mut most = 0;
            let mut since = Instant::now();
            while since.elapsed() < Duration::from_secs(3) {
                std::thread::sleep(Duration::from_millis(100));
                let used = TcpMemory::now().unwrap().used;
                if used > most + (1 << 20) {
                    (most, since) = (used, Instant::now());
                }
            }
            let held = TcpMemory::now().unwrap();
            let new = leg(&l).map(|_| ());
            e.stop();
            (held, new)
        }

        /// A split over two boxes as the splitter makes one, both here: the
        /// device's end and the server's.
        fn through(l: &tokio::net::TcpListener, at: [&Engine; 2], id: u64) -> [TcpStream; 2] {
            let own = relay::LEG_RCVBUF;
            let (here, there) = leg(l).unwrap();
            let mut told = None;
            [(at[0], here), (at[1], there)].map(|(e, leg)| {
                let (end, lan) = pair();
                relay_sock::set_receive_buffer(&end, 64 << 10).unwrap();
                for s in [&lan, &leg] {
                    s.set_nonblocking(true).unwrap();
                    linger0(s);
                }
                let limit = memory::start_now(own);
                let send = told.replace(limit).map_or(memory::SEND_MIN, |told| {
                    relay::send_buffer_to(relay::LEG_SNDBUF, Some(told))
                });
                relay_sock::set_receive_buffer(&leg, own).unwrap();
                relay_sock::set_send_buffer(&leg, send).unwrap();
                let lan_receive = memory::lan_receive(send);
                relay_sock::set_lan_receive(&lan, lan_receive).unwrap();
                e.add(Job {
                    id,
                    lan: lan.into(),
                    leg: leg.into(),
                    measured: Instant::now(),
                    reply_of: None,
                    counts: Arc::default(),
                    receive: memory::Share::start(limit, memory::SEND_MIN),
                    leg_receive: own,
                    leg_limit: limit,
                    lan_receive,
                    send,
                })
                .unwrap();
                end
            })
        }

        /// Every server sends `bytes`, every device takes `rate` bytes a
        /// second (0: all it can) at the same time: the most the TCP of the
        /// box held, and the longest any device waited for a byte.
        fn carry(splits: &[[TcpStream; 2]], bytes: usize, rate: usize) -> (u64, Duration) {
            let done = AtomicU64::new(0);
            std::thread::scope(|scope| {
                let mut gaps = Vec::new();
                for [device, server] in splits {
                    scope.spawn(move || {
                        let mut server = server;
                        server.write_all(&vec![7; bytes]).unwrap();
                    });
                    let done = &done;
                    gaps.push(scope.spawn(move || {
                        let mut device = device;
                        device
                            .set_read_timeout(Some(Duration::from_secs(60)))
                            .unwrap();
                        let (mut buf, mut got) = (vec![0; 32 << 10], 0);
                        let (began, mut last) = (Instant::now(), Instant::now());
                        let mut gap = Duration::ZERO;
                        while got < bytes {
                            let n = device.read(&mut buf).unwrap();
                            assert!(n > 0, "it ended after {got} bytes");
                            got += n;
                            gap = gap.max(last.elapsed());
                            if rate > 0 {
                                let due = got as f64 / rate as f64;
                                let ahead = due - began.elapsed().as_secs_f64();
                                std::thread::sleep(Duration::from_secs_f64(ahead.max(0.0)));
                            }
                            last = Instant::now();
                        }
                        done.fetch_add(1, Ordering::Relaxed);
                        gap
                    }));
                }
                let mut most = 0;
                while done.load(Ordering::Relaxed) < splits.len() as u64
                    && !gaps.iter().all(std::thread::ScopedJoinHandle::is_finished)
                {
                    let now = TcpMemory::now().unwrap();
                    most = most.max(now.used);
                    memory::observe(Some(now));
                    std::thread::sleep(Duration::from_millis(50));
                }
                let gap = gaps.into_iter().map(|g| g.join().unwrap()).max();
                (most, gap.unwrap_or_default())
            })
        }

        /// As many connections as the budget has room for (both boxes are
        /// this one: half as many), each with a device slower than the path:
        /// the box's TCP stays below the second mark and none of them
        /// stands. Idle they count nothing, and all of them awake again at
        /// once are carried as well.
        #[test]
        #[ignore = "takes the TCP memory of the whole box"]
        fn many_slow_devices_stay_below_the_marks_and_none_stands() {
            // (150 splits, both ends here, are more than 1024 files.)
            crate::relay::split::raise_nofile();
            wanderlan_core::relay::set_leg_cc("cubic".into());
            let rt = tokio::runtime::Runtime::new().unwrap();
            let _in = rt.enter();
            let l = relay_sock::listen("127.0.0.1:0".parse().unwrap(), false).unwrap();
            let (a, _ended_a) = engine_on(true, Arc::new(TcpMemory::now));
            let (b, _ended_b) = engine_on(true, Arc::new(TcpMemory::now));
            let box_ = TcpMemory::now().unwrap();
            assert!(!memory::observe(Some(box_)));
            let mut splits = Vec::new();
            for id in 0..150 {
                if !memory::room() {
                    break;
                }
                splits.push(through(&l, [&a, &b], id));
            }
            let n = splits.len();
            println!("{n} splits on a box with {box_:?}: {:?}", memory::shared());
            for (what, rate) in [("slow", 100_000), ("woken", 100_000), ("fast", 0)] {
                let (most, gap) = carry(&splits, 500_000, rate);
                println!(
                    "{what}: {} MiB at most, {} ms without a byte, {:?}",
                    most >> 20,
                    gap.as_millis(),
                    memory::shared()
                );
                assert!(most < box_.pressure, "{what}: {most} of {box_:?}");
                assert!(gap < Duration::from_secs(1), "{what}: {gap:?}");
                // (Idle for a while: they count nothing.)
                std::thread::sleep(3 * memory::ACTIVE_FOR);
                assert_eq!(memory::shared().0, 0, "{what}: idle splits count");
            }
            for e in [&a, &b] {
                e.stop();
            }
        }

        #[test]
        #[ignore = "takes the TCP memory of the whole box"]
        fn devices_that_take_nothing_leave_memory_for_a_new_leg() {
            wanderlan_core::relay::set_leg_cc("cubic".into());
            // As it was (no leg looks at the memory of the box): they take
            // it all, and the new leg's hello gets no answer.
            let (held, new) = devices_take_nothing(Arc::new(|| None));
            println!("legs with their full buffer: {held:?}, a new leg: {new:?}");
            assert!(held.used > held.pressure && new.is_err());
            // (The memory of the splits reset is given back.)
            std::thread::sleep(Duration::from_secs(2));
            let (held, new) = devices_take_nothing(Arc::new(TcpMemory::now));
            println!("legs with their share: {held:?}, a new leg: {new:?}");
            assert!(held.used < held.low, "{held:?}");
            new.unwrap();
        }
    }
}
