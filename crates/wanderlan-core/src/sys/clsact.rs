//! The clsact qdiscs wanderlan added, in [`RECORD`]: only those go with the
//! last filter of wanderlan on them (the reconcile, the teardown,
//! `wanderland --cleanup`). An empty clsact qdisc of someone else stays.
//!
//! [`super::netlink::Netlink`] adds a qdisc only where there is none
//! (`NLM_F_EXCL`), so one it added is its own: the record names it by
//! interface and index, with the boot it belongs to (an index stands for
//! another interface after a reboot). A record of another boot is
//! discarded; an entry whose qdisc is gone goes with the next look at all
//! of them. A daemon that starts after one that crashed (the same boot)
//! knows the qdiscs that one added.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

/// Where the record is kept (a reset keeps it: it belongs to the box).
pub const RECORD: &str = "/var/lib/wanderlan/clsact";
/// The boot the record belongs to.
const BOOT_ID: &str = "/proc/sys/kernel/random/boot_id";

/// The clsact qdiscs wanderlan added in this boot.
#[derive(Debug, Default, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct Record {
    boot_id: String,
    /// By the name of the interface: its index.
    added: BTreeMap<String, u32>,
}

/// The record of this process, read once ([`with`]).
static STATE: Mutex<Option<Record>> = Mutex::new(None);

/// The file of the record: [`RECORD`] (the tests: one of their own).
fn path() -> PathBuf {
    if cfg!(test) {
        std::env::temp_dir().join(format!("wanderlan-test-clsact-{}", std::process::id()))
    } else {
        PathBuf::from(RECORD)
    }
}

fn boot_id() -> String {
    std::fs::read_to_string(BOOT_ID)
        .unwrap_or_default()
        .trim()
        .to_string()
}

/// The record in `path`, where it is one of the boot `boot` (one of
/// another boot, or none, is empty).
fn read(path: &Path, boot: &str) -> Record {
    let fresh = Record {
        boot_id: boot.to_string(),
        added: BTreeMap::new(),
    };
    let Ok(text) = std::fs::read_to_string(path) else {
        return fresh;
    };
    match serde_json::from_str::<Record>(&text) {
        // Only names of interfaces: older versions wrote the record
        // writable by the group.
        Ok(mut record) if record.boot_id == boot => {
            record
                .added
                .retain(|name, _| crate::config::ifname_error(name).is_none());
            record
        }
        Ok(_) => fresh,
        Err(e) => {
            tracing::debug!("{}: {e}", path.display());
            fresh
        }
    }
}

/// Writes `record` to `path` (through a file next to it, renamed), or
/// removes the file where it names no qdisc; a failure costs only the
/// qdiscs left behind.
fn write(path: &Path, record: &Record) {
    if record.added.is_empty() {
        if let Err(e) = std::fs::remove_file(path)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            tracing::debug!("Cannot remove {}: {e}", path.display());
        }
        return;
    }
    let written = serde_json::to_string_pretty(record)
        .map_err(std::io::Error::other)
        .and_then(|text| super::record::write(path, text.as_bytes()));
    if let Err(e) = written {
        tracing::debug!("Cannot write {}: {e}", path.display());
    }
}

/// `f` on the record (read the first time), written back where it changed.
fn with<T>(f: impl FnOnce(&mut Record) -> T) -> T {
    let mut state = STATE.lock().unwrap_or_else(PoisonError::into_inner);
    let path = path();
    let record = state.get_or_insert_with(|| {
        let record = read(&path, &boot_id());
        // (One of another boot goes.)
        write(&path, &record);
        record
    });
    let before = record.clone();
    let out = f(record);
    if *record != before {
        write(&path, record);
    }
    out
}

/// The name of interface `index`, where there is one.
#[allow(unsafe_code)]
pub fn name_of(index: u32) -> Option<String> {
    let mut buf = [0u8; libc::IF_NAMESIZE];
    // SAFETY: a buffer of IF_NAMESIZE bytes, as the call needs; it writes a
    // NUL-terminated name into it or returns NULL.
    let name = unsafe { libc::if_indextoname(index, buf.as_mut_ptr().cast()) };
    if name.is_null() {
        return None;
    }
    let end = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
    Some(String::from_utf8_lossy(&buf[..end]).into_owned())
}

/// Wanderlan added the clsact qdisc of interface `index` in this boot.
pub fn added(index: u32) -> bool {
    let Some(name) = name_of(index) else {
        return false;
    };
    with(|record| record.added.get(&name) == Some(&index))
}

/// Wanderlan added the clsact qdisc of interface `index`.
pub fn note_added(index: u32) {
    if let Some(name) = name_of(index) {
        with(|record| record.added.insert(name, index));
    }
}

/// The clsact qdisc of interface `index` is gone.
pub fn note_removed(index: u32) {
    with(|record| record.added.retain(|_, i| *i != index));
}

/// The interfaces with a clsact qdisc now are `present` (all of them): the
/// entries of the others go.
pub fn keep_only(present: &BTreeSet<u32>) {
    with(|record| record.added.retain(|_, i| present.contains(i)));
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The record of this boot is read back; one of another boot is
    /// empty, as a broken one.
    #[test]
    fn a_record_of_another_boot_is_discarded() {
        let path = std::env::temp_dir().join(format!(
            "wanderlan-test-clsact-record-{}",
            std::process::id()
        ));
        let record = Record {
            boot_id: "b1".into(),
            added: [("eth1".to_string(), 7)].into(),
        };
        write(&path, &record);
        assert_eq!(read(&path, "b1"), record);
        assert!(read(&path, "b2").added.is_empty());
        std::fs::write(&path, "{").unwrap();
        assert!(read(&path, "b1").added.is_empty());
        write(&path, &Record::default());
        assert!(!path.exists(), "an empty record is no file");
    }
}
