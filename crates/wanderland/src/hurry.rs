//! The kernel hurries while wanderlan makes its interfaces and programs at a
//! start, and while it takes them down at a stop. Whenever an interface or a
//! program goes, or a program comes, the kernel waits until no CPU can be
//! using what was there any more (an RCU grace period), and a start and a stop
//! have hundreds of them, one after the other: with 250 ticks a second each
//! takes about 20 ms, 2.5 s for the veth pairs of the lane relay alone. Until
//! those are there every new connection passes the relay. With
//! `rcu_expedited` the kernel asks the CPUs instead of waiting for their next
//! tick, which takes well below a millisecond.
//!
//! The setting is one of the whole box, so it is on only while there is
//! something to make or to take down (a second or two; at a start
//! [`START_MOST`] at most), and never where it does not
//! belong to wanderlan: one that is on already stays on. The value before
//! comes back at the end, and after a crash or a kill from its record
//! (`wanderland --cleanup`, the start). `fast_stop = "off"` leaves it alone
//! altogether, but for that. A kernel that has the grace periods
//! as they are for good (`rcu_normal`, as real-time kernels do) goes by that
//! and the start and the stop take as long as without it.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tracing::debug;
use wanderlan_core::config::FastStop;

use crate::logging::log_change;

const KNOB: &str = "/sys/kernel/rcu_expedited";
/// Says that the setting is wanderlan's, in the state directory.
const RECORD: &str = "rcu-expedited-before";

#[derive(Debug, serde::Serialize, serde::Deserialize)]
struct Record {
    boot_id: String,
    before: String,
}

/// How long the kernel hurries at a start at most, where what the daemon
/// waits for does not come (no tunnel is up).
pub const START_MOST: Duration = Duration::from_secs(10);

/// That of the start, which ends by itself, or with the stop's.
pub type Starting = Arc<Mutex<Option<Hurry>>>;

/// From now until `done` ends, [`START_MOST`] at most.
pub fn begin_start(fast: FastStop, done: impl Future<Output = ()> + Send + 'static) -> Starting {
    let hurry = begin(fast, "until its interfaces are made");
    let starting = Arc::new(Mutex::new(Some(hurry)));
    let held = starting.clone();
    tokio::spawn(async move {
        let _ = tokio::time::timeout(START_MOST, done).await;
        drop(take(&held));
    });
    starting
}

/// Takes it over, where the start is not done yet.
pub fn take(starting: &Starting) -> Option<Hurry> {
    starting
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take()
}

/// The kernel hurries as long as this is there.
#[derive(Debug)]
#[must_use = "the kernel hurries only as long as this is there"]
pub struct Hurry {
    /// The setting and its record, where it is wanderlan's.
    ours: Option<(PathBuf, PathBuf)>,
}

/// From now on, until the value is dropped (the log says `until` when).
/// (Nothing changes where it cannot be set: an older unit, a container; nor
/// where the box does not want it.)
pub fn begin(fast: FastStop, until: &str) -> Hurry {
    let hurry = begin_at(Path::new(KNOB), &crate::tuning::state_file(RECORD), fast);
    if hurry.ours.is_some() {
        log_change!("The kernel does not wait for its ticks {until} ({KNOB} 1, 0 before)");
    }
    hurry
}

fn begin_at(knob: &Path, record: &Path, fast: FastStop) -> Hurry {
    if fast == FastStop::Off {
        return Hurry { ours: None };
    }
    let ours = match set(knob, record) {
        Ok(true) => Some((knob.to_path_buf(), record.to_path_buf())),
        Ok(false) => None,
        Err(e) => {
            debug!("{}: {e}; the kernel takes its time", knob.display());
            None
        }
    };
    Hurry { ours }
}

/// Sets it where it is off, once the record says so: true if it did.
fn set(knob: &Path, record: &Path) -> std::io::Result<bool> {
    if read(knob)? != "0" {
        return Ok(false);
    }
    let text = serde_json::to_string_pretty(&Record {
        boot_id: crate::tuning::boot_id(),
        before: "0".into(),
    })?;
    wanderlan_core::sys::record::write(record, text.as_bytes())?;
    if let Err(e) = std::fs::write(knob, "1\n") {
        let _ = wanderlan_core::sys::record::remove(record);
        return Err(e);
    }
    Ok(true)
}

impl Drop for Hurry {
    fn drop(&mut self) {
        if let Some((knob, record)) = self.ours.take() {
            put_back(&knob);
            debug!("The kernel waits for its ticks again");
            let _ = wanderlan_core::sys::record::remove(&record);
        }
    }
}

/// Puts back what an earlier run could not (a crash, a kill): the cleanup
/// and the start.
pub fn restore_recorded() {
    restore_from(Path::new(KNOB), &crate::tuning::state_file(RECORD));
}

fn restore_from(knob: &Path, record: &Path) {
    let Ok(text) = std::fs::read_to_string(record) else {
        return;
    };
    match serde_json::from_str::<Record>(&text) {
        Ok(r) if r.before == "0" && r.boot_id == crate::tuning::boot_id() => {
            put_back(knob);
            log_change!("{} back to 0 (left by an earlier run)", knob.display());
        }
        Ok(_) => {}
        Err(e) => debug!("{}: {e}", record.display()),
    }
    let _ = wanderlan_core::sys::record::remove(record);
}

/// Off again, where it still is as wanderlan set it.
fn put_back(knob: &Path) {
    if read(knob).is_ok_and(|now| now == "1")
        && let Err(e) = std::fs::write(knob, "0\n")
    {
        debug!("Cannot put back {}: {e}", knob.display());
    }
}

fn read(knob: &Path) -> std::io::Result<String> {
    Ok(std::fs::read_to_string(knob)?.trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A setting with the value `value` and the place of its record.
    fn box_with(name: &str, value: &str) -> (PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!("wl-hurry-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (knob, record) = (dir.join("knob"), dir.join("record"));
        std::fs::write(&knob, format!("{value}\n")).unwrap();
        let _ = std::fs::remove_file(&record);
        (knob, record)
    }

    #[test]
    fn the_kernel_hurries_only_for_the_time_of_the_stop() {
        let (knob, record) = box_with("stop", "0");
        let hurry = begin_at(&knob, &record, FastStop::Auto);
        assert_eq!(read(&knob).unwrap(), "1");
        assert!(record.exists(), "a kill now is put right by the cleanup");
        drop(hurry);
        assert_eq!(read(&knob).unwrap(), "0");
        assert!(!record.exists());
    }

    #[test]
    fn a_setting_of_someone_else_stays() {
        let (knob, record) = box_with("own", "1");
        let hurry = begin_at(&knob, &record, FastStop::Auto);
        assert!(!record.exists(), "not wanderlan's");
        drop(hurry);
        assert_eq!(read(&knob).unwrap(), "1");
        // Changed by someone meanwhile: theirs.
        let (knob, record) = box_with("meanwhile", "0");
        let hurry = begin_at(&knob, &record, FastStop::Auto);
        std::fs::write(&knob, "2\n").unwrap();
        drop(hurry);
        assert_eq!(read(&knob).unwrap(), "2");
        assert!(!record.exists());
    }

    #[test]
    fn a_killed_stop_is_put_right_from_its_record() {
        let (knob, record) = box_with("killed", "0");
        std::mem::forget(begin_at(&knob, &record, FastStop::Auto));
        assert_eq!(read(&knob).unwrap(), "1");
        restore_from(&knob, &record);
        assert_eq!(read(&knob).unwrap(), "0");
        assert!(!record.exists());
        // Without a record it is not wanderlan's.
        std::fs::write(&knob, "1\n").unwrap();
        restore_from(&knob, &record);
        assert_eq!(read(&knob).unwrap(), "1");
        // One of another boot, or none at all: the box has its own since.
        for text in [r#"{"boot_id": "other", "before": "0"}"#, "{}", ""] {
            std::fs::write(&record, text).unwrap();
            restore_from(&knob, &record);
            assert_eq!(read(&knob).unwrap(), "1", "{text:?}");
            assert!(!record.exists());
        }
    }

    #[test]
    fn switched_off_it_is_left_alone_but_for_what_a_killed_run_left() {
        for value in ["0", "1"] {
            let (knob, record) = box_with("off", value);
            let hurry = begin_at(&knob, &record, FastStop::Off);
            assert_eq!(read(&knob).unwrap(), value);
            assert!(!record.exists());
            drop(hurry);
            assert_eq!(read(&knob).unwrap(), value);
        }
        // Set by a run that was killed, switched off since: the cleanup.
        let (knob, record) = box_with("off-killed", "0");
        std::mem::forget(begin_at(&knob, &record, FastStop::Auto));
        restore_from(&knob, &record);
        drop(begin_at(&knob, &record, FastStop::Off));
        assert_eq!(read(&knob).unwrap(), "0");
        assert!(!record.exists());
    }

    #[test]
    fn a_box_that_does_not_let_it_is_left_alone() {
        let (knob, record) = box_with("none", "0");
        std::fs::remove_file(&knob).unwrap();
        drop(begin_at(&knob, &record, FastStop::Auto));
        assert!(!knob.exists() && !record.exists());
        // Nor without a place for the record: nobody would put it back.
        let (knob, _) = box_with("no-record", "0");
        let nowhere = knob.join("record");
        drop(begin_at(&knob, &nowhere, FastStop::Auto));
        assert_eq!(read(&knob).unwrap(), "0");
    }
}
