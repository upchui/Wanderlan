//! The TCP congestion control of the box (`tcp_congestion`): BBR by
//! default, for what the box itself sends over TCP.
//!
//! CUBIC, the kernel's own default, cuts its window to 70 % at each loss
//! (once per round trip with losses) and grows it back slowly: where a
//! provider drops early (a policer, a small buffer), one connection rarely
//! reaches the line. BBR measures the rate of the bottleneck and the round
//! trip and sends at that rate; a loss alone does not slow it down.
//!
//! What changes is the default of the daemon's network namespace
//! (`net.ipv4.tcp_congestion_control`): every connection the box opens
//! afterwards and every one it accepts afterwards (a listener without a
//! congestion control of its own gives each connection the default of the
//! moment it comes in), but no connection that is open, nor one of a
//! program that sets its own (`TCP_CONGESTION`). It paces what the box
//! sends; what comes to the box, its sender paces. The devices behind the
//! trunk keep theirs: the box only carries their frames. A network
//! namespace made meanwhile (a container) takes the default of that moment
//! as its own and keeps it.
//!
//! Only the kernel's own default is replaced ([`Facts::own`]), and not
//! where a sysctl file of the box sets it ([`Facts::file`]): a value
//! someone chose stays, and the status says so. The value before is
//! written down first ([`RECORD`] in the state directory, with the boot and
//! the network namespace; where it cannot be, nothing is set) and comes
//! back when a network has `system` or none is configured any more (a
//! reset), when the daemon stops, and after a crash or a kill by the
//! cleanup and the next start; each time only if the default is still
//! what wanderlan set. Writing `bbr` loads the module `tcp_bbr` (the kernel
//! does, for a writer with CAP_NET_ADMIN). Where it cannot be set, the box
//! keeps its default, which the log says once and the status always,
//! without a retry until the setting changes or the daemon starts again.
//!
//! Several networks of the box: BBR only while none of them has `system`,
//! which is never the default and so always someone's choice (as a setting
//! of RPS someone chose wins over the default `auto`). It is decided again
//! only when that changes: a value someone sets meanwhile stays until then.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use tracing::{debug, warn};
use wanderlan_core::api::CongestionStatus;
use wanderlan_core::config::TcpCongestion;

use crate::logging::log_change;

/// The default of the network namespace of the daemon.
const SYSCTL: &str = "/proc/sys/net/ipv4/tcp_congestion_control";
/// The congestion controls the kernel has (built in or loaded).
const AVAILABLE: &str = "/proc/sys/net/ipv4/tcp_available_congestion_control";
/// The default in the sysctl files.
const KEY: &str = "net.ipv4.tcp_congestion_control";
/// The directories of the sysctl files (under `/`), by precedence: a file
/// hides those of the same name in the directories after it
/// (systemd-sysctl, `sysctl --system`).
const SYSCTL_DIRS: [&str; 5] = [
    "etc/sysctl.d",
    "run/sysctl.d",
    "usr/local/lib/sysctl.d",
    "usr/lib/sysctl.d",
    "lib/sysctl.d",
];
/// What wanderlan sets.
const BBR: &str = "bbr";
/// The value before and wanderlan's own, in the state directory (see
/// [`crate::tuning::state_file`]): put back by `wanderland --cleanup` and
/// at the start, if the daemon could not do it itself (a crash, a kill).
const RECORD: &str = "tcp-congestion-before";

/// The default of the box: the sysctl, or a test's.
trait Knob {
    fn read(&self) -> std::io::Result<String>;
    fn write(&self, value: &str) -> std::io::Result<()>;
    /// What tells the kernel's own default from a value someone chose.
    fn facts(&self) -> Facts;
}

/// What tells the kernel's own default from a value someone chose (a
/// `cubic` set by hand looks the same, unless it is in a sysctl file).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Facts {
    /// The kernel's own default: `CONFIG_DEFAULT_TCP_CONG` of its
    /// configuration; where that cannot be read, `cubic` where the kernel
    /// has CUBIC (the default of nearly every kernel), else `reno`, which
    /// every kernel has.
    own: String,
    /// The value the sysctl files of the box set, from the entry that takes
    /// effect at the boot, and its file ([`in_files`]).
    file: Option<(String, PathBuf)>,
}

/// The sysctl of the network namespace of the daemon.
#[derive(Debug)]
struct Sysctl;

impl Knob for Sysctl {
    fn read(&self) -> std::io::Result<String> {
        Ok(std::fs::read_to_string(SYSCTL)?.trim().to_string())
    }

    fn write(&self, value: &str) -> std::io::Result<()> {
        std::fs::OpenOptions::new()
            .write(true)
            .open(SYSCTL)?
            .write_all(value.as_bytes())
    }

    fn facts(&self) -> Facts {
        let own = wanderlan_core::kernel::default_congestion(Path::new("/")).unwrap_or_else(|| {
            let available = std::fs::read_to_string(AVAILABLE).unwrap_or_default();
            let cubic = available.split_whitespace().any(|c| c == "cubic");
            if cubic { "cubic" } else { "reno" }.to_string()
        });
        Facts {
            own,
            file: in_files(Path::new("/")),
        }
    }
}

/// The value the sysctl files under `root` set for the default, and the
/// file of the entry that takes effect: the files of all
/// [`SYSCTL_DIRS`] in the order of their names, `/etc/sysctl.conf` last
/// (`sysctl --system`; Debian links it as `99-sysctl.conf` too); the last
/// entry wins.
fn in_files(root: &Path) -> Option<(String, PathBuf)> {
    let mut files: BTreeMap<OsString, PathBuf> = BTreeMap::new();
    for dir in SYSCTL_DIRS {
        let Ok(entries) = std::fs::read_dir(root.join(dir)) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            if Path::new(&name).extension().is_some_and(|e| e == "conf") {
                files.entry(name).or_insert_with(|| entry.path());
            }
        }
    }
    let mut found = None;
    for file in files.into_values().chain([root.join("etc/sysctl.conf")]) {
        let Ok(text) = std::fs::read_to_string(&file) else {
            continue;
        };
        for line in text.lines() {
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            // `-`: a failure is ignored; `/` may stand for `.`. A comment
            // (`#`, `;`) is no key.
            let key = key.trim().trim_start_matches('-').replace('/', ".");
            if key == KEY {
                found = Some((value.trim().to_string(), file.clone()));
            }
        }
    }
    found
}

/// What wanderlan set, as written down.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct Record {
    boot_id: String,
    /// The network namespace ([`netns`]): another one (a container started
    /// anew) has a default of its own.
    #[serde(default)]
    netns: Option<u64>,
    /// The value before.
    before: String,
    /// wanderlan's own.
    set: String,
}

/// The network namespace of the daemon (none where the kernel does not
/// tell).
fn netns() -> Option<u64> {
    crate::sockopt::netns_cookie().ok()
}

/// How the default of the box stands since it was last decided.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
enum Outcome {
    /// BBR is not wanted (a network has `system`, or none is configured):
    /// the box's own.
    #[default]
    System,
    /// wanderlan set it: its record.
    Set(Record),
    /// BBR is the box's own already.
    Already,
    /// Someone chose another one (in this sysctl file): it stays.
    Chosen(Option<PathBuf>),
    /// Someone changed it after wanderlan set this one: theirs stays.
    Changed(String),
    /// BBR is not loaded, and the kernel did not load it.
    NoBbr,
    /// It cannot be set: why.
    Cannot(String),
}

/// What to do with the default.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Step {
    /// Write down the value now, then set BBR.
    Set,
    /// Put back the value before (what wanderlan set is still there).
    PutBack,
    /// Keep what wanderlan set.
    Keep,
    /// Leave it as it is.
    Leave(Outcome),
}

/// What to do with the default `now` where BBR is `wanted` or not,
/// wanderlan set `set` (its record), and the box tells `facts`.
fn decide(wanted: bool, now: &str, set: Option<&Record>, facts: &Facts) -> Step {
    match set {
        // What wanderlan set is still there: kept, or given back.
        Some(r) if now == r.set && wanted => Step::Keep,
        Some(r) if now == r.set => Step::PutBack,
        // Someone changed it since: nothing to give back.
        Some(r) => Step::Leave(Outcome::Changed(r.set.clone())),
        None if !wanted => Step::Leave(Outcome::System),
        None if now == BBR => Step::Leave(Outcome::Already),
        None => match &facts.file {
            Some((value, file)) if value == now => Step::Leave(Outcome::Chosen(Some(file.clone()))),
            _ if now == facts.own => Step::Set,
            _ => Step::Leave(Outcome::Chosen(None)),
        },
    }
}

/// Why a value cannot be written, in a few words.
fn why(e: &std::io::Error) -> String {
    match e.raw_os_error() {
        Some(libc::EROFS) => "/proc/sys is read-only here".into(),
        // (A network namespace of its own may set a default only of those
        // the host allows.)
        Some(libc::EPERM) => {
            "a network namespace of its own may only take what the host allows in net.ipv4.tcp_allowed_congestion_control".into()
        }
        _ => e.to_string(),
    }
}

#[derive(Debug, Default)]
struct State {
    /// By network: what it wants (none: not configured).
    wanted: BTreeMap<String, TcpCongestion>,
    /// Whether BBR was wanted when it was last decided (none: not yet).
    decided: Option<bool>,
    /// How it stands since.
    outcome: Outcome,
    /// What the box told when it was last decided.
    facts: Facts,
}

impl State {
    /// Whether the box runs BBR: every network that is configured wants
    /// it, none has `system`.
    fn wants_bbr(&self) -> bool {
        !self.wanted.is_empty() && self.wanted.values().all(|w| *w == TcpCongestion::Bbr)
    }

    /// What wanderlan set (its record), if it did.
    fn set(&self) -> Option<&Record> {
        match &self.outcome {
            Outcome::Set(r) => Some(r),
            _ => None,
        }
    }

    /// What network `network` wants (none: it is not configured, or
    /// reset); decided again where that changes what the box runs. What
    /// happened, for the event log of the network (none: nothing to tell).
    fn want(
        &mut self,
        network: &str,
        wanted: Option<TcpCongestion>,
        knob: &impl Knob,
        record: &Path,
    ) -> Option<String> {
        let before = match wanted {
            Some(w) => self.wanted.insert(network.to_string(), w),
            None => self.wanted.remove(network),
        };
        let said = self.follow(knob, record);
        // BBR asked for here, while another network keeps the box's own.
        if said.is_none()
            && before != wanted
            && wanted == Some(TcpCongestion::Bbr)
            && !self.wants_bbr()
        {
            let now = knob.read().unwrap_or_else(|_| "unknown".into());
            return Some(stays(&now, &self.note_for(&now, network)));
        }
        said
    }

    /// Decides again where what all networks want together changed: what
    /// happened, for the log (none: nothing to tell).
    fn follow(&mut self, knob: &impl Knob, record: &Path) -> Option<String> {
        let wanted = self.wants_bbr();
        if self.decided == Some(wanted) {
            return None;
        }
        self.decided = Some(wanted);
        self.facts = knob.facts();
        let now = match knob.read() {
            Ok(now) => now,
            Err(e) => {
                // (What wanderlan set stays its to put back.)
                if self.set().is_none() {
                    self.outcome = Outcome::Cannot(why(&e));
                }
                return Some(cannot_read(&e));
            }
        };
        match decide(wanted, &now, self.set(), &self.facts) {
            Step::Keep => None,
            Step::Set => {
                let new = Record {
                    boot_id: crate::tuning::boot_id(),
                    netns: netns(),
                    before: now.clone(),
                    set: BBR.into(),
                };
                // Written down first: a crash right after still puts it
                // back. Without the record nothing is set: after a crash
                // the next start would take BBR for the box's own.
                if let Err(e) = save(record, Some(&new)) {
                    self.outcome =
                        Outcome::Cannot(format!("{} cannot be written: {e}", record.display()));
                    return Some(stays(&now, &self.note(&now)));
                }
                match knob.write(BBR) {
                    Ok(()) => {
                        self.outcome = Outcome::Set(new);
                        Some(format!(
                            "TCP congestion control of this box: bbr instead of {now} (tcp_congestion: what the box itself sends; the devices behind it keep their own)"
                        ))
                    }
                    Err(e) => {
                        let _ = save(record, None);
                        // (The kernel found no `tcp_bbr`, or did not load
                        // it for this writer.)
                        self.outcome = if e.raw_os_error() == Some(libc::ENOENT) {
                            Outcome::NoBbr
                        } else {
                            Outcome::Cannot(why(&e))
                        };
                        Some(stays(&now, &self.note(&now)))
                    }
                }
            }
            Step::PutBack => {
                let r = self.set()?.clone();
                let (said, done) = put_back(knob, &r, &now, false);
                // Not written: kept, the stop or the cleanup tries again.
                if done {
                    let _ = save(record, None);
                    self.outcome = Outcome::System;
                }
                Some(said)
            }
            Step::Leave(outcome) => {
                // Changed since: nothing of wanderlan's to give back.
                if matches!(outcome, Outcome::Changed(_)) {
                    let _ = save(record, None);
                }
                self.outcome = outcome;
                match &self.outcome {
                    Outcome::System => None,
                    _ => Some(stays(&now, &self.note(&now))),
                }
            }
        }
    }

    /// Puts back what wanderlan set (when it stops): what happened, for
    /// the log.
    fn restore(&mut self, knob: &impl Knob, record: &Path) -> Option<String> {
        self.wanted.clear();
        self.decided = None;
        let Outcome::Set(r) = std::mem::take(&mut self.outcome) else {
            return None;
        };
        let (said, done) = match knob.read() {
            Ok(now) => put_back(knob, &r, &now, false),
            Err(e) => (cannot_read(&e), false),
        };
        // Not written: the record stays for the cleanup.
        if done {
            let _ = save(record, None);
        }
        Some(said)
    }

    /// What the status of network `network` says of the default `now`.
    fn note_for(&self, now: &str, network: &str) -> String {
        let system: Vec<String> = self
            .wanted
            .iter()
            .filter(|(n, w)| **w == TcpCongestion::System && *n != network)
            .map(|(n, _)| format!("\"{n}\""))
            .collect();
        match &self.outcome {
            Outcome::System
                if !system.is_empty()
                    && self.wanted.get(network) != Some(&TcpCongestion::System) =>
            {
                format!(
                    "the box's own; tcp_congestion is system in network {}",
                    system.join(", ")
                )
            }
            _ => self.note(now),
        }
    }

    /// What the status says of the default `now`.
    fn note(&self, now: &str) -> String {
        match &self.outcome {
            Outcome::Set(r) if now == r.set => {
                format!("set by wanderlan; was {}, back when it stops", r.before)
            }
            Outcome::Set(r) => self.changed(&r.set, now),
            Outcome::Changed(set) => self.changed(set, now),
            Outcome::System => "the box's own; tcp_congestion is system".into(),
            Outcome::Already => "the box's own".into(),
            Outcome::Chosen(None) => "chosen on this box; wanderlan leaves it".into(),
            Outcome::Chosen(Some(file)) => {
                format!("set in {}; wanderlan leaves it", file.display())
            }
            Outcome::NoBbr => "BBR is not loaded and the kernel did not load it: no module tcp_bbr, or no right to load it; modprobe tcp_bbr and a restart of wanderland set it".into(),
            Outcome::Cannot(why) => format!("cannot set bbr: {why}"),
        }
    }

    /// Of a default someone changed to `now` after wanderlan set `set`.
    fn changed(&self, set: &str, now: &str) -> String {
        let mut text = changed(set, false);
        // The next start cannot tell it from the kernel's own.
        if self.decided == Some(true)
            && now == self.facts.own
            && self.facts.file.as_ref().is_none_or(|(v, _)| v != now)
        {
            text.push_str(
                "; wanderlan sets bbr again when it starts, unless tcp_congestion is system",
            );
        }
        text
    }
}

/// The log of a default that stays `now`, with the `note` of the status.
fn stays(now: &str, note: &str) -> String {
    format!("TCP congestion control of this box stays {now} ({note})")
}

/// Of a default someone changed after wanderlan (an `earlier` run) set
/// `set`.
fn changed(set: &str, earlier: bool) -> String {
    let who = if earlier {
        "an earlier run of wanderlan"
    } else {
        "wanderlan"
    };
    format!("changed on this box since {who} set {set}")
}

/// The log of a default that cannot be read.
fn cannot_read(e: &std::io::Error) -> String {
    format!(
        "The TCP congestion control of this box cannot be read: {}",
        why(e)
    )
}

/// Puts back the value before where the default `now` is still what
/// wanderlan (an `earlier` run) set: what happened, for the log, and
/// whether the record is done with (not where the value before could not
/// be written: the stop or the cleanup tries again).
fn put_back(knob: &impl Knob, r: &Record, now: &str, earlier: bool) -> (String, bool) {
    if now != r.set {
        return (stays(now, &changed(&r.set, earlier)), true);
    }
    let from = if earlier {
        " (left by an earlier run)"
    } else {
        ""
    };
    match knob.write(&r.before) {
        Ok(()) => (
            format!(
                "TCP congestion control of this box back to {}{from}",
                r.before
            ),
            true,
        ),
        Err(e) => (
            format!(
                "Cannot put back the TCP congestion control of this box ({}): {}",
                r.before,
                why(&e)
            ),
            false,
        ),
    }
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

/// True if `name` can be the name of a congestion control (the kernel's
/// `TCP_CA_NAME_MAX` is 16 with the terminating zero). The record is not
/// trusted beyond that: older versions wrote it writable by the group.
fn is_algorithm(name: &str) -> bool {
    (1..16).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// What an earlier run wrote down and could not put back itself, put back
/// where the boot and the network namespace are the same (else that
/// default started anew): what happened, for the log, and the record where
/// its value could not be put back (kept for another try).
fn restore_from(knob: &impl Knob, path: &Path) -> (Option<String>, Option<Record>) {
    let Ok(text) = std::fs::read_to_string(path) else {
        return (None, None);
    };
    match serde_json::from_str::<Record>(&text) {
        Ok(r) if !is_algorithm(&r.before) || !is_algorithm(&r.set) => {
            warn!("{}: not a record of wanderlan, ignored", path.display());
            let _ = save(path, None);
            (None, None)
        }
        Ok(r) if r.boot_id == crate::tuning::boot_id() && r.netns == netns() => {
            let (said, done) = match knob.read() {
                Ok(now) => put_back(knob, &r, &now, true),
                Err(e) => (cannot_read(&e), false),
            };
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

/// What network `network` wants (none: it is not configured, or reset):
/// the box sets BBR where its networks want it, and puts back the value
/// before where one has `system` or none is configured. What happened,
/// for the event log of the network (none: nothing to tell), and whether
/// that changed the box.
pub fn want(network: &str, wanted: Option<TcpCongestion>) -> Option<(String, bool)> {
    with(|state| {
        let before = state.set().is_some();
        let said = state.want(network, wanted, &Sysctl, &crate::tuning::state_file(RECORD))?;
        Some((said, state.set().is_some() != before))
    })
    .flatten()
}

/// Puts back what wanderlan changed (when it stops).
pub fn restore_all() {
    if let Some(said) =
        with(|state| state.restore(&Sysctl, &crate::tuning::state_file(RECORD))).flatten()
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

/// The default of the box now, for the class of the tunnels' pacer (the
/// box's own connections with BBR); empty where it cannot be read.
pub fn current() -> String {
    Sysctl.read().unwrap_or_default()
}

/// The default of the box for the status of network `network`: none
/// while no network of the box wants anything (none is configured).
pub fn status(network: &str) -> Option<CongestionStatus> {
    with(|state| {
        if state.wanted.is_empty() && state.set().is_none() {
            return None;
        }
        let value = Sysctl.read().unwrap_or_else(|_| "unknown".into());
        Some(CongestionStatus {
            note: state.note_for(&value, network),
            value,
        })
    })
    .flatten()
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;
    use wanderlan_core::config::TcpCongestion::{Bbr, System};

    /// A default in memory: `bbr` only where the kernel has it, and every
    /// value only where no error (`errno`) keeps it from being written.
    struct Fake {
        value: RefCell<String>,
        has_bbr: bool,
        errno: Option<i32>,
        facts: Facts,
        /// The record, which must be there before `bbr` is written.
        record: Option<PathBuf>,
    }

    impl Fake {
        fn new(value: &str) -> Self {
            Self {
                value: RefCell::new(value.into()),
                has_bbr: true,
                errno: None,
                facts: Facts {
                    own: "cubic".into(),
                    file: None,
                },
                record: None,
            }
        }

        fn now(&self) -> String {
            self.value.borrow().clone()
        }

        fn set(&self, value: &str) {
            *self.value.borrow_mut() = value.into();
        }
    }

    impl Knob for Fake {
        fn read(&self) -> std::io::Result<String> {
            Ok(self.now())
        }

        fn write(&self, value: &str) -> std::io::Result<()> {
            if let Some(errno) = self.errno {
                return Err(std::io::Error::from_raw_os_error(errno));
            }
            if value == BBR {
                if !self.has_bbr {
                    return Err(std::io::Error::from_raw_os_error(libc::ENOENT));
                }
                if let Some(record) = &self.record {
                    assert!(record.exists(), "the value before is written down first");
                }
            }
            self.set(value);
            Ok(())
        }

        fn facts(&self) -> Facts {
            self.facts.clone()
        }
    }

    /// A record file of its own per test.
    fn record_path(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "wanderlan-congestion-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir.join(RECORD)
    }

    fn recorded(path: &Path) -> Option<Record> {
        serde_json::from_str(&std::fs::read_to_string(path).ok()?).ok()
    }

    #[test]
    fn only_the_kernel_s_own_default_is_replaced() {
        let cubic = Facts {
            own: "cubic".into(),
            file: None,
        };
        assert_eq!(decide(true, "cubic", None, &cubic), Step::Set);
        assert_eq!(
            decide(true, "bbr", None, &cubic),
            Step::Leave(Outcome::Already)
        );
        // Someone chose another one: reno where the kernel's own is CUBIC,
        // or a value of a sysctl file.
        assert_eq!(
            decide(true, "reno", None, &cubic),
            Step::Leave(Outcome::Chosen(None))
        );
        assert_eq!(
            decide(true, "htcp", None, &cubic),
            Step::Leave(Outcome::Chosen(None))
        );
        let reno = Facts {
            own: "reno".into(),
            file: None,
        };
        assert_eq!(decide(true, "reno", None, &reno), Step::Set);
        let file = PathBuf::from("/etc/sysctl.d/90-tcp.conf");
        let in_file = Facts {
            own: "cubic".into(),
            file: Some(("cubic".into(), file.clone())),
        };
        assert_eq!(
            decide(true, "cubic", None, &in_file),
            Step::Leave(Outcome::Chosen(Some(file)))
        );
        assert_eq!(
            decide(false, "cubic", None, &cubic),
            Step::Leave(Outcome::System)
        );
        // wanderlan's own: kept, or given back; changed since: left.
        let ours = Record {
            boot_id: String::new(),
            netns: None,
            before: "cubic".into(),
            set: "bbr".into(),
        };
        assert_eq!(decide(true, "bbr", Some(&ours), &cubic), Step::Keep);
        assert_eq!(decide(false, "bbr", Some(&ours), &cubic), Step::PutBack);
        assert_eq!(
            decide(false, "htcp", Some(&ours), &cubic),
            Step::Leave(Outcome::Changed("bbr".into()))
        );
    }

    #[test]
    fn the_sysctl_file_that_takes_effect_names_it() {
        let record = record_path("files");
        let root = record.parent().unwrap();
        let write = |path: &str, text: &str| {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        };
        write(
            "usr/lib/sysctl.d/50-default.conf",
            "net.core.default_qdisc = fq\n",
        );
        assert_eq!(in_files(root), None);
        write(
            "usr/lib/sysctl.d/60-tcp.conf",
            "net.ipv4.tcp_congestion_control = htcp\n",
        );
        // The same name in /etc hides it; a later name wins.
        write(
            "etc/sysctl.d/60-tcp.conf",
            "# net.ipv4.tcp_congestion_control = bbr\n",
        );
        write(
            "etc/sysctl.d/70-mine.conf",
            "-net/ipv4/tcp_congestion_control=cubic\n",
        );
        assert_eq!(
            in_files(root),
            Some(("cubic".into(), root.join("etc/sysctl.d/70-mine.conf")))
        );
        // /etc/sysctl.conf last.
        write(
            "etc/sysctl.conf",
            "net.ipv4.tcp_congestion_control = reno\n",
        );
        assert_eq!(in_files(root).map(|(v, _)| v).as_deref(), Some("reno"));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn the_value_before_is_written_down_and_comes_back() {
        let path = record_path("back");
        let knob = Fake {
            record: Some(path.clone()),
            ..Fake::new("cubic")
        };
        let mut state = State::default();
        assert_eq!(
            state.want("default", Some(Bbr), &knob, &path).as_deref(),
            Some(
                "TCP congestion control of this box: bbr instead of cubic (tcp_congestion: what the box itself sends; the devices behind it keep their own)"
            )
        );
        assert_eq!(knob.now(), "bbr");
        let r = recorded(&path).expect("a record");
        assert_eq!((r.before.as_str(), r.set.as_str()), ("cubic", "bbr"));
        assert_eq!((r.boot_id, r.netns), (crate::tuning::boot_id(), netns()));
        assert_eq!(
            state.note("bbr"),
            "set by wanderlan; was cubic, back when it stops"
        );
        // Stopped: back, the record gone.
        assert_eq!(
            state.restore(&knob, &path).as_deref(),
            Some("TCP congestion control of this box back to cubic")
        );
        assert_eq!((knob.now().as_str(), path.exists()), ("cubic", false));
        assert_eq!(state.restore(&knob, &path), None, "nothing set");
        // After a crash: the record puts it back, once.
        state.want("default", Some(Bbr), &knob, &path);
        assert_eq!(
            restore_from(&knob, &path),
            (
                Some(
                    "TCP congestion control of this box back to cubic (left by an earlier run)"
                        .into()
                ),
                None
            )
        );
        assert_eq!((knob.now().as_str(), path.exists()), ("cubic", false));
        assert_eq!(restore_from(&knob, &path), (None, None));
        // One of another boot or network namespace: dropped, nothing
        // written (its default started anew).
        for (boot_id, netns) in [
            ("other".to_string(), netns()),
            (crate::tuning::boot_id(), Some(u64::MAX)),
        ] {
            let other = Record {
                boot_id,
                netns,
                before: "reno".into(),
                set: "cubic".into(),
            };
            save(&path, Some(&other)).unwrap();
            assert_eq!(restore_from(&knob, &path), (None, None));
            assert_eq!((knob.now().as_str(), path.exists()), ("cubic", false));
        }
    }

    #[test]
    fn a_record_of_the_congestion_control_with_a_foreign_value_is_not_put_back() {
        let path = record_path("foreign");
        let knob = Fake::new("bbr");
        let record = Record {
            boot_id: crate::tuning::boot_id(),
            netns: netns(),
            before: "cubic modprobe".into(),
            set: "bbr".into(),
        };
        save(&path, Some(&record)).unwrap();
        assert_eq!(restore_from(&knob, &path), (None, None));
        assert_eq!((knob.now().as_str(), path.exists()), ("bbr", false));
    }

    #[test]
    fn a_value_of_someone_else_stays() {
        let path = record_path("else");
        // Chosen before: left alone, nothing written down.
        let knob = Fake::new("htcp");
        let mut state = State::default();
        assert_eq!(
            state.want("default", Some(Bbr), &knob, &path).as_deref(),
            Some(
                "TCP congestion control of this box stays htcp (chosen on this box; wanderlan leaves it)"
            )
        );
        assert_eq!((knob.now().as_str(), path.exists()), ("htcp", false));
        // Changed after wanderlan set it: not put back over it. The
        // kernel's own again looks like it to the next start.
        let knob = Fake::new("cubic");
        let mut state = State::default();
        state.want("default", Some(Bbr), &knob, &path);
        knob.set("cubic");
        assert_eq!(
            state.note("cubic"),
            "changed on this box since wanderlan set bbr; wanderlan sets bbr again when it starts, unless tcp_congestion is system"
        );
        knob.set("htcp");
        assert_eq!(
            state.note("htcp"),
            "changed on this box since wanderlan set bbr"
        );
        assert_eq!(
            state.restore(&knob, &path).as_deref(),
            Some(
                "TCP congestion control of this box stays htcp (changed on this box since wanderlan set bbr)"
            )
        );
        assert_eq!((knob.now().as_str(), path.exists()), ("htcp", false));
    }

    #[test]
    fn where_it_cannot_be_set_the_box_keeps_its_own_without_a_retry() {
        let path = record_path("cannot");
        let knob = Fake {
            has_bbr: false,
            ..Fake::new("cubic")
        };
        let mut state = State::default();
        assert_eq!(
            state.want("default", Some(Bbr), &knob, &path).as_deref(),
            Some(
                "TCP congestion control of this box stays cubic (BBR is not loaded and the kernel did not load it: no module tcp_bbr, or no right to load it; modprobe tcp_bbr and a restart of wanderland set it)"
            )
        );
        assert!(!path.exists(), "nothing to put back");
        // Every reconcile asks again: said once, not tried again.
        assert_eq!(state.want("default", Some(Bbr), &knob, &path), None);
        for (errno, note) in [
            (libc::EROFS, "cannot set bbr: /proc/sys is read-only here"),
            (
                libc::EPERM,
                "cannot set bbr: a network namespace of its own may only take what the host allows in net.ipv4.tcp_allowed_congestion_control",
            ),
        ] {
            let knob = Fake {
                errno: Some(errno),
                ..Fake::new("cubic")
            };
            let mut state = State::default();
            state.want("default", Some(Bbr), &knob, &path);
            assert_eq!(state.note("cubic"), note);
            assert!(!path.exists());
        }
        // Without its record nothing is set (its directory is a file).
        let blocked = record_path("blocked");
        std::fs::create_dir_all(blocked.parent().unwrap()).unwrap();
        std::fs::write(&blocked, "").unwrap();
        let knob = Fake::new("cubic");
        let mut state = State::default();
        state.want("default", Some(Bbr), &knob, &blocked.join(RECORD));
        assert_eq!(knob.now(), "cubic");
        assert!(state.note("cubic").starts_with("cannot set bbr: "));
        // Not put back (the stop): the record stays for the cleanup.
        let knob = Fake::new("cubic");
        let mut state = State::default();
        state.want("default", Some(Bbr), &knob, &path);
        let knob = Fake {
            errno: Some(libc::EROFS),
            ..Fake::new("bbr")
        };
        assert_eq!(
            state.restore(&knob, &path).as_deref(),
            Some(
                "Cannot put back the TCP congestion control of this box (cubic): /proc/sys is read-only here"
            )
        );
        assert!(path.exists());
        assert_eq!(
            restore_from(&knob, &path).1.map(|r| r.before).as_deref(),
            Some("cubic")
        );
        let _ = std::fs::remove_dir_all(blocked.parent().unwrap());
    }

    #[test]
    fn a_network_with_system_keeps_the_box_s_own() {
        let path = record_path("networks");
        let knob = Fake::new("cubic");
        let mut state = State::default();
        state.want("default", Some(Bbr), &knob, &path);
        assert_eq!(state.want("lab", Some(Bbr), &knob, &path), None);
        assert_eq!(knob.now(), "bbr");
        // system in one of them: back, for the box.
        assert_eq!(
            state.want("lab", Some(System), &knob, &path).as_deref(),
            Some("TCP congestion control of this box back to cubic")
        );
        assert_eq!(
            state.note_for("cubic", "lab"),
            "the box's own; tcp_congestion is system"
        );
        assert_eq!(
            state.note_for("cubic", "default"),
            "the box's own; tcp_congestion is system in network \"lab\""
        );
        // BBR asked for again where the other keeps system: says why not.
        state.want("default", Some(System), &knob, &path);
        assert_eq!(
            state.want("default", Some(Bbr), &knob, &path).as_deref(),
            Some(
                "TCP congestion control of this box stays cubic (the box's own; tcp_congestion is system in network \"lab\")"
            )
        );
        // That network reset: BBR again; all reset: back.
        state.want("lab", None, &knob, &path);
        assert_eq!(knob.now(), "bbr");
        state.want("default", None, &knob, &path);
        assert_eq!((knob.now().as_str(), path.exists()), ("cubic", false));
    }
}
