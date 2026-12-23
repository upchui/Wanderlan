//! The limits of the box's IPv4 reassembly, for the tunnel packets its
//! encrypted peers split between the boxes.
//!
//! A frame larger than the path goes whole into the tunnel where the peer
//! says it reassembles ([`wanderlan_core::mtu::wire::MORE_REASSEMBLES`]):
//! the sending box's kernel splits the VXLAN packet between the inner
//! addresses into IP fragments that each fit the path, and this box's
//! kernel puts them together again before VXLAN, so that the device behind
//! it gets whole frames. A fragment lost on the way leaves the others of
//! its packet in the reassembly until it times out: the kernel's own limits
//! (`ipfrag_time` 30 s, `ipfrag_high_thresh` 4 MB) fill up within seconds
//! where a line loses much of what is offered above its rate, and then
//! every split packet is lost until the parts time out. Here the parts of a
//! lost packet go after a second ([`KEEP_S`]), and the reassembly may take
//! up to 1/32 of the memory (at most [`HIGH_MAX`]): enough for a second of
//! what a line of a gigabit brings.
//!
//! A third limit, `ipfrag_max_dist` (64): where more fragments of the same
//! sender came in between, the kernel takes the parts of a packet it has for
//! those of an older one with the same ID and drops them. Over one lane the
//! parts of a packet come one after the other; over several the cores take
//! the lanes at the same time, and a burst on the others puts more than 64
//! between two parts (up to 0.8 % of the full frames of 120 flows that send
//! at once were lost so, 0.02 % of 800 Mbit/s). Here [`DIST_PARTS`], more
//! than the other lanes can hold back. It is a help, no condition: where it
//! cannot be set, this box reassembles all the same.
//!
//! The limits are those of the daemon's network namespace: every IPv4
//! reassembly there (the box's own packets, and conntrack's defragmenting
//! of what it forwards) has them. A fragment of the same packet comes
//! within milliseconds on any path; one that takes more than a second is
//! lost either way on a line that loses its predecessor.
//!
//! Set only while a network of the box has an encrypted tunnel, and only
//! where it makes the limits wider: a shorter `ipfrag_time`, a larger
//! `ipfrag_high_thresh` or `ipfrag_max_dist` (0: none) someone chose stays.
//! The values before are written down first ([`RECORD`] in the state directory, with the boot and the
//! network namespace; where that cannot be, nothing is set) and come back
//! when no network has an encrypted tunnel any more, when the daemon stops,
//! and after a crash or a kill by the cleanup and the next start; each one
//! only if it is still what wanderlan set. Where the limits cannot be set,
//! this box does not say it reassembles: its peers split the frames' IP
//! packets as before (`frag`), and the devices reassemble.
//!
//! [`ENV`]`=0` turns the split between the boxes off on this box: it
//! neither says it reassembles nor sends anything so.

use std::io::Write as _;
use std::path::Path;
use std::sync::{Mutex, OnceLock};

use tracing::{debug, warn};

use crate::logging::log_change;

/// How long the parts of a packet wait for the rest (seconds).
const TIME: &str = "/proc/sys/net/ipv4/ipfrag_time";
/// The memory of the reassembly (bytes): beyond it, every new fragment is
/// dropped.
const HIGH: &str = "/proc/sys/net/ipv4/ipfrag_high_thresh";
/// How many fragments of the same sender may come in between those of a
/// packet (0: any number).
const DIST: &str = "/proc/sys/net/ipv4/ipfrag_max_dist";
/// The memory of the box.
const MEMINFO: &str = "/proc/meminfo";
/// What wanderlan sets for [`TIME`]: the shortest the kernel takes.
const KEEP_S: u64 = 1;
/// The most wanderlan sets for [`HIGH`].
const HIGH_MAX: u64 = 64 << 20;
/// What wanderlan sets for [`DIST`]: above what the WireGuard devices of the
/// three other lanes keep waiting (1024 packets each), far below the 65536
/// packets after which an ID comes again.
const DIST_PARTS: u64 = 4096;
/// The values before and wanderlan's own, in the state directory (see
/// [`crate::tuning::state_file`]).
const RECORD: &str = "ipfrag-before";
/// The switch: `0` turns the split between the boxes off on this box.
pub const ENV: &str = "WANDERLAN_TUNNEL_SPLIT";

/// Whether the split between the boxes is off on this box ([`ENV`]`=0`),
/// read once.
pub fn off() -> bool {
    static OFF: OnceLock<bool> = OnceLock::new();
    *OFF.get_or_init(|| std::env::var(ENV).is_ok_and(|v| v.trim() == "0"))
}

/// The limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct Limits {
    /// [`TIME`], seconds.
    time: u64,
    /// [`HIGH`], bytes.
    high: u64,
    /// [`DIST`], fragments (`None`: not read, or a record of 1.3.30).
    #[serde(default)]
    dist: Option<u64>,
}

impl Limits {
    /// True if the limits are within what a box plausibly has. The record
    /// is not trusted beyond that: older versions wrote it writable by the
    /// group.
    fn plausible(&self) -> bool {
        (1..=3600).contains(&self.time)
            && (1..=1 << 30).contains(&self.high)
            && self.dist.is_none_or(|d| d <= 1 << 16)
    }
}

/// The limits of the box: the sysctls, or a test's.
trait Knob {
    fn read(&self) -> std::io::Result<Limits>;
    /// Writes one of them ([`TIME`], [`HIGH`] or [`DIST`]).
    fn write(&self, which: &str, value: u64) -> std::io::Result<()>;
    /// The memory of the box (bytes), where it can be read.
    fn memory(&self) -> Option<u64>;
}

#[derive(Debug)]
struct Sysctl;

fn read_number(path: &str) -> std::io::Result<u64> {
    std::fs::read_to_string(path)?
        .trim()
        .parse()
        .map_err(std::io::Error::other)
}

impl Knob for Sysctl {
    fn read(&self) -> std::io::Result<Limits> {
        Ok(Limits {
            time: read_number(TIME)?,
            high: read_number(HIGH)?,
            dist: read_number(DIST).ok(),
        })
    }

    fn write(&self, which: &str, value: u64) -> std::io::Result<()> {
        std::fs::OpenOptions::new()
            .write(true)
            .open(which)?
            .write_all(value.to_string().as_bytes())
    }

    fn memory(&self) -> Option<u64> {
        let text = std::fs::read_to_string(MEMINFO).ok()?;
        let line = text.lines().find(|l| l.starts_with("MemTotal:"))?;
        let kib: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
        kib.checked_mul(1024)
    }
}

/// The limits wanderlan wants where the box has `now` and `memory`: never
/// narrower than `now`.
fn target(now: Limits, memory: Option<u64>) -> Limits {
    let high = memory.map_or(HIGH_MAX, |m| (m / 32).min(HIGH_MAX));
    Limits {
        time: now.time.min(KEEP_S),
        high: now.high.max(high),
        dist: now.dist.map(|d| if d == 0 { 0 } else { d.max(DIST_PARTS) }),
    }
}

/// What wanderlan set, as written down.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct Record {
    boot_id: String,
    /// The network namespace: another one (a container started anew) has
    /// limits of its own.
    #[serde(default)]
    netns: Option<u64>,
    before: Limits,
    set: Limits,
}

fn netns() -> Option<u64> {
    crate::sockopt::netns_cookie().ok()
}

/// How the limits stand.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
enum Outcome {
    /// Not wanted (no encrypted tunnel): the box's own.
    #[default]
    Idle,
    /// wanderlan set them: its record.
    Set(Record),
    /// They are as wide already.
    Already,
    /// They cannot be set: why.
    Cannot(String),
}

/// Why a value cannot be written, in a few words.
fn why(e: &std::io::Error) -> String {
    match e.raw_os_error() {
        Some(libc::EROFS) => "/proc/sys is read-only here".into(),
        Some(libc::EACCES | libc::EPERM) => "no right to write /proc/sys here".into(),
        _ => e.to_string(),
    }
}

#[derive(Debug, Default)]
struct State {
    /// The networks that want the limits (they have an encrypted tunnel).
    wanted: std::collections::BTreeSet<String>,
    outcome: Outcome,
}

impl State {
    /// Whether the limits are in place.
    fn in_place(&self) -> bool {
        matches!(self.outcome, Outcome::Set(_) | Outcome::Already)
    }

    /// Whether network `network` wants the limits; set or put back where
    /// that changes what the box wants. What happened, for the log.
    fn want(
        &mut self,
        network: &str,
        wanted: bool,
        knob: &impl Knob,
        record: &Path,
    ) -> Option<String> {
        let changed = if wanted {
            self.wanted.insert(network.to_string())
        } else {
            self.wanted.remove(network)
        };
        if !changed {
            return None;
        }
        match (self.wanted.is_empty(), &self.outcome) {
            // The first network that wants them.
            (false, Outcome::Idle) => self.set(knob, record),
            // The last one that wanted them.
            (true, _) => self.restore(knob, record),
            _ => None,
        }
    }

    /// Sets the limits: what happened, for the log.
    fn set(&mut self, knob: &impl Knob, record: &Path) -> Option<String> {
        let now = match knob.read() {
            Ok(now) => now,
            Err(e) => {
                self.outcome = Outcome::Cannot(why(&e));
                return Some(cannot(&why(&e)));
            }
        };
        let want = target(now, knob.memory());
        if want == now {
            self.outcome = Outcome::Already;
            return None;
        }
        let mut new = Record {
            boot_id: crate::tuning::boot_id(),
            netns: netns(),
            before: now,
            set: want,
        };
        // Written down first: a crash right after still puts them back.
        if let Err(e) = save(record, Some(&new)) {
            let why = format!("{} cannot be written: {e}", record.display());
            self.outcome = Outcome::Cannot(why.clone());
            return Some(cannot(&why));
        }
        let mut result = Ok(());
        if want.time != now.time {
            result = knob.write(TIME, want.time);
        }
        if result.is_ok() && want.high != now.high {
            result = knob.write(HIGH, want.high);
        }
        if let Err(e) = result {
            // (What was written goes back at once.)
            let (_, done) = put_back(knob, &new, false);
            if done {
                let _ = save(record, None);
            }
            self.outcome = Outcome::Cannot(why(&e));
            return Some(cannot(&why(&e)));
        }
        let mut dist = String::new();
        if let (Some(from), Some(to)) = (now.dist, want.dist)
            && from != to
        {
            match knob.write(DIST, to) {
                Ok(()) => {
                    dist = format!(
                        ", with up to {to} others of the same sender in between instead of {from}"
                    );
                }
                Err(e) => {
                    new.set.dist = now.dist;
                    dist = format!(
                        ", with up to {from} others of the same sender in between, where a burst over several lanes may have more (ipfrag_max_dist cannot be set: {})",
                        why(&e)
                    );
                }
            }
        }
        // Nothing set after all: the two others are as wide already.
        if new.set == new.before {
            let _ = save(record, None);
            self.outcome = Outcome::Already;
        } else {
            let _ = save(record, Some(&new));
            self.outcome = Outcome::Set(new);
        }
        Some(format!(
            "IPv4 reassembly of this box: the parts of a packet wait {} s instead of {} s, up to {} MiB instead of {} MiB{dist}, for the tunnel packets the encrypted peers split between the boxes (back when no tunnel is encrypted or wanderland stops)",
            want.time,
            now.time,
            want.high >> 20,
            now.high >> 20
        ))
    }

    /// Puts back what wanderlan set (no network wants it, or it stops):
    /// what happened, for the log.
    fn restore(&mut self, knob: &impl Knob, record: &Path) -> Option<String> {
        let Outcome::Set(r) = std::mem::take(&mut self.outcome) else {
            return None;
        };
        let (said, done) = put_back(knob, &r, false);
        // Not written: the record stays for the cleanup.
        if done {
            let _ = save(record, None);
        }
        Some(said)
    }
}

/// The log of limits that cannot be set.
fn cannot(why: &str) -> String {
    format!(
        "IPv4 reassembly of this box: its limits cannot be widened ({why}); the encrypted peers split the frames' IP packets instead of the tunnel packets"
    )
}

/// Puts back each value before that is still what wanderlan (an `earlier`
/// run) set: what happened, for the log, and whether the record is done
/// with (not where a value could not be written or read: the stop or the
/// cleanup tries again).
fn put_back(knob: &impl Knob, r: &Record, earlier: bool) -> (String, bool) {
    let from = if earlier {
        " (left by an earlier run)"
    } else {
        ""
    };
    let now = match knob.read() {
        Ok(now) => now,
        Err(e) => {
            return (
                format!(
                    "Cannot read the limits of the IPv4 reassembly of this box: {}",
                    why(&e)
                ),
                false,
            );
        }
    };
    let mut back = Vec::new();
    let mut failed = None;
    let mut values = vec![
        (TIME, r.set.time, r.before.time, now.time),
        (HIGH, r.set.high, r.before.high, now.high),
    ];
    if let (Some(set), Some(before), Some(current)) = (r.set.dist, r.before.dist, now.dist) {
        values.push((DIST, set, before, current));
    }
    for (which, set, before, current) in values {
        // Changed since: someone's, it stays.
        if set == before || current != set {
            continue;
        }
        match knob.write(which, before) {
            Ok(()) => back.push(match which {
                TIME => format!("ipfrag_time back to {before} s"),
                HIGH => format!("ipfrag_high_thresh back to {} MiB", before >> 20),
                _ => format!("ipfrag_max_dist back to {before}"),
            }),
            Err(e) => failed = Some(why(&e)),
        }
    }
    let said = match (&failed, back.is_empty()) {
        (Some(why), _) => {
            format!("Cannot put back the limits of the IPv4 reassembly of this box: {why}")
        }
        (None, true) => format!(
            "IPv4 reassembly of this box: its limits were changed since wanderlan set them; they stay{from}"
        ),
        (None, false) => format!("IPv4 reassembly of this box: {}{from}", back.join(", ")),
    };
    (said, failed.is_none())
}

/// Writes the record (removes it with none).
fn save(path: &Path, record: Option<&Record>) -> std::io::Result<()> {
    let Some(record) = record else {
        return match std::fs::remove_file(path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                debug!("Cannot remove {}: {e}", path.display());
                Err(e)
            }
            _ => Ok(()),
        };
    };
    serde_json::to_string_pretty(record)
        .map_err(std::io::Error::other)
        .and_then(|text| wanderlan_core::sys::record::write(path, text.as_bytes()))
}

/// What an earlier run wrote down and could not put back itself, put back
/// where the boot and the network namespace are the same: what happened,
/// for the log, and the record where a value could not be put back.
fn restore_from(knob: &impl Knob, path: &Path) -> (Option<String>, Option<Record>) {
    let Ok(text) = std::fs::read_to_string(path) else {
        return (None, None);
    };
    match serde_json::from_str::<Record>(&text) {
        Ok(r) if !r.before.plausible() || !r.set.plausible() => {
            warn!("{}: not a record of wanderlan, ignored", path.display());
            let _ = save(path, None);
            (None, None)
        }
        Ok(r) if r.boot_id == crate::tuning::boot_id() && r.netns == netns() => {
            let (said, done) = put_back(knob, &r, true);
            if !done {
                return (Some(said), Some(r));
            }
            let _ = save(path, None);
            (Some(said), None)
        }
        Ok(_) => {
            let _ = save(path, None);
            (None, None)
        }
        Err(e) => {
            debug!("{}: {e}", path.display());
            let _ = save(path, None);
            (None, None)
        }
    }
}

static STATE: Mutex<Option<State>> = Mutex::new(None);

fn with<T>(f: impl FnOnce(&mut State) -> T) -> Option<T> {
    let mut guard = STATE.lock().ok()?;
    Some(f(guard.get_or_insert_with(State::default)))
}

/// Whether network `network` wants the limits (it has an encrypted
/// tunnel): set where the first one wants them, put back where none does
/// any more. Whether they are in place (none where the split between the
/// boxes is off here).
pub fn want(network: &str, wanted: bool) -> bool {
    if off() {
        return false;
    }
    with(|state| {
        if let Some(said) = state.want(network, wanted, &Sysctl, &crate::tuning::state_file(RECORD))
        {
            log_change!("{said}");
        }
        wanted && state.in_place()
    })
    .unwrap_or(false)
}

/// Puts back what wanderlan changed (when it stops).
pub fn restore_all() {
    if let Some(said) = with(|state| {
        state.wanted.clear();
        state.restore(&Sysctl, &crate::tuning::state_file(RECORD))
    })
    .flatten()
    {
        log_change!("{said}");
    }
}

/// Puts back what an earlier run of the daemon changed and could not put
/// back itself (a crash, a kill): `wanderland --cleanup` and the start.
pub fn restore_recorded() {
    let (said, kept) = restore_from(&Sysctl, &crate::tuning::state_file(RECORD));
    if let Some(said) = said {
        log_change!("{said}");
    }
    // Not put back: this run looks after it as after its own.
    if let Some(r) = kept {
        with(|state| state.outcome = Outcome::Set(r));
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::path::PathBuf;

    use super::*;

    struct Fake {
        now: RefCell<Limits>,
        memory: Option<u64>,
        errno: Option<i32>,
        /// [`DIST`] alone cannot be written.
        dist_errno: Option<i32>,
        record: Option<PathBuf>,
    }

    impl Fake {
        fn new(time: u64, high: u64) -> Self {
            Self {
                now: RefCell::new(limits(time, high, 64)),
                memory: Some(4 << 30),
                errno: None,
                dist_errno: None,
                record: None,
            }
        }

        fn now(&self) -> Limits {
            *self.now.borrow()
        }
    }

    impl Knob for Fake {
        fn read(&self) -> std::io::Result<Limits> {
            Ok(self.now())
        }

        fn write(&self, which: &str, value: u64) -> std::io::Result<()> {
            if let Some(errno) = self.errno {
                return Err(std::io::Error::from_raw_os_error(errno));
            }
            if let Some(errno) = self.dist_errno.filter(|_| which == DIST) {
                return Err(std::io::Error::from_raw_os_error(errno));
            }
            if let Some(record) = &self.record {
                assert!(record.exists(), "the values before are written down first");
            }
            let mut now = self.now.borrow_mut();
            match which {
                TIME => now.time = value,
                HIGH => now.high = value,
                DIST => now.dist = Some(value),
                _ => panic!("{which}"),
            }
            Ok(())
        }

        fn memory(&self) -> Option<u64> {
            self.memory
        }
    }

    fn record_path(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("wanderland-reasm-{}-{name}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join(RECORD);
        let _ = std::fs::remove_file(&path);
        path
    }

    const MIB4: u64 = 4 << 20;

    const fn limits(time: u64, high: u64, dist: u64) -> Limits {
        Limits {
            time,
            high,
            dist: Some(dist),
        }
    }

    /// The kernel's defaults widen to a second and 1/32 of the memory (at
    /// most 64 MiB); a value someone chose that is wider stays.
    #[test]
    fn the_limits_only_widen() {
        let own = limits(30, MIB4, 64);
        assert_eq!(target(own, Some(4 << 30)), limits(1, HIGH_MAX, DIST_PARTS));
        // A box of 512 MiB: 16 MiB.
        assert_eq!(target(own, Some(512 << 20)).high, 16 << 20);
        // A small box keeps the kernel's own memory, never less.
        assert_eq!(target(own, Some(64 << 20)).high, MIB4);
        // (0: no limit of the distance.)
        for dist in [0, 10_000] {
            let chosen = limits(1, 256 << 20, dist);
            assert_eq!(target(chosen, Some(4 << 30)), chosen);
        }
    }

    /// Set when the first network wants them, written down first, and put
    /// back when the last one no longer does.
    #[test]
    fn set_and_put_back() {
        let record = record_path("set");
        let mut knob = Fake::new(30, MIB4);
        knob.record = Some(record.clone());
        let mut state = State::default();
        let said = state.want("a", true, &knob, &record).unwrap();
        assert!(said.contains("1 s instead of 30 s"), "{said}");
        assert!(
            said.contains("4096 others of the same sender in between instead of 64"),
            "{said}"
        );
        assert!(state.in_place());
        assert_eq!(knob.now(), limits(1, HIGH_MAX, DIST_PARTS));
        assert!(record.exists());
        // A second network changes nothing; the first leaving neither.
        assert_eq!(state.want("b", true, &knob, &record), None);
        assert_eq!(state.want("a", false, &knob, &record), None);
        assert!(state.in_place());
        let said = state.want("b", false, &knob, &record).unwrap();
        assert!(
            said.ends_with("ipfrag_time back to 30 s, ipfrag_high_thresh back to 4 MiB, ipfrag_max_dist back to 64"),
            "{said}"
        );
        assert_eq!(knob.now(), limits(30, MIB4, 64));
        assert!(!record.exists());
        assert!(!state.in_place());
    }

    /// A value someone changed after wanderlan set it stays; the other
    /// goes back.
    #[test]
    fn a_value_changed_since_stays() {
        let record = record_path("changed");
        let knob = Fake::new(30, MIB4);
        let mut state = State::default();
        state.want("a", true, &knob, &record);
        knob.now.borrow_mut().time = 5;
        state.want("a", false, &knob, &record);
        assert_eq!(knob.now(), limits(5, MIB4, 64));
    }

    /// Limits that are wide already: in place, nothing written down.
    #[test]
    fn wide_already() {
        let record = record_path("already");
        let knob = Fake::new(1, 128 << 20);
        knob.now.borrow_mut().dist = Some(0);
        let mut state = State::default();
        assert_eq!(state.want("a", true, &knob, &record), None);
        assert!(state.in_place());
        assert!(!record.exists());
        assert_eq!(state.want("a", false, &knob, &record), None);
    }

    /// Where they cannot be written: not in place (the peers split as
    /// before), nothing left over.
    #[test]
    fn cannot_be_set() {
        let record = record_path("cannot");
        let mut knob = Fake::new(30, MIB4);
        knob.errno = Some(libc::EROFS);
        let mut state = State::default();
        let said = state.want("a", true, &knob, &record).unwrap();
        assert!(said.contains("read-only"), "{said}");
        assert!(!state.in_place());
        assert_eq!(knob.now(), limits(30, MIB4, 64));
    }

    /// The distance is a help: where it alone cannot be set, the box
    /// reassembles all the same, and only what was set goes back; where the
    /// two others are wide already (a container whose /proc/sys is
    /// read-only), nothing is written down.
    #[test]
    fn without_the_distance() {
        let record = record_path("distance");
        let mut knob = Fake::new(30, MIB4);
        knob.dist_errno = Some(libc::EROFS);
        let mut state = State::default();
        let said = state.want("a", true, &knob, &record).unwrap();
        assert!(said.contains("ipfrag_max_dist cannot be set"), "{said}");
        assert!(state.in_place() && record.exists());
        assert_eq!(knob.now(), limits(1, HIGH_MAX, 64));
        let said = state.want("a", false, &knob, &record).unwrap();
        assert!(!said.contains("ipfrag_max_dist"), "{said}");
        assert_eq!(knob.now(), limits(30, MIB4, 64));
        let mut knob = Fake::new(1, HIGH_MAX);
        knob.errno = Some(libc::EROFS);
        assert!(state.want("a", true, &knob, &record).is_some());
        assert!(state.in_place() && !record.exists());
        assert_eq!(state.want("a", false, &knob, &record), None);
    }

    /// A record of 1.3.30, which knew no distance, is read and put back.
    #[test]
    fn a_record_without_the_distance() {
        let r: Limits = serde_json::from_str(r#"{"time":30,"high":4194304}"#).unwrap();
        assert_eq!(
            r,
            Limits {
                dist: None,
                ..limits(30, MIB4, 64)
            }
        );
        let knob = Fake::new(1, HIGH_MAX);
        let record = Record {
            boot_id: String::new(),
            netns: None,
            before: r,
            set: Limits {
                time: 1,
                high: HIGH_MAX,
                dist: None,
            },
        };
        assert!(put_back(&knob, &record, true).1);
        assert_eq!(knob.now(), limits(30, MIB4, 64));
    }

    #[test]
    fn a_record_of_the_reassembly_with_implausible_limits_is_not_put_back() {
        let record = record_path("implausible");
        let knob = Fake::new(1, HIGH_MAX);
        let r = Record {
            boot_id: crate::tuning::boot_id(),
            netns: netns(),
            before: limits(30, u64::MAX, 64),
            set: knob.now(),
        };
        save(&record, Some(&r)).unwrap();
        assert_eq!(restore_from(&knob, &record), (None, None));
        assert_eq!(knob.now().high, HIGH_MAX);
        assert!(!record.exists());
    }

    /// What an earlier run left goes back at the next start where the
    /// boot is the same; one of another boot is dropped.
    #[test]
    fn an_earlier_run_is_put_back() {
        let record = record_path("earlier");
        let knob = Fake::new(1, HIGH_MAX);
        knob.now.borrow_mut().dist = Some(DIST_PARTS);
        let r = Record {
            boot_id: crate::tuning::boot_id(),
            netns: netns(),
            before: limits(30, MIB4, 64),
            set: limits(1, HIGH_MAX, DIST_PARTS),
        };
        save(&record, Some(&r)).unwrap();
        let (said, kept) = restore_from(&knob, &record);
        assert!(said.unwrap().contains("earlier run"));
        assert_eq!(kept, None);
        assert_eq!(knob.now(), limits(30, MIB4, 64));
        assert!(!record.exists());
        let other = Record {
            boot_id: "another boot".into(),
            ..r
        };
        let knob = Fake::new(1, HIGH_MAX);
        knob.now.borrow_mut().dist = Some(DIST_PARTS);
        save(&record, Some(&other)).unwrap();
        assert_eq!(restore_from(&knob, &record), (None, None));
        assert_eq!(knob.now(), limits(1, HIGH_MAX, DIST_PARTS));
    }
}
