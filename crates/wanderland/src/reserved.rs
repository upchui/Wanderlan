//! The ports of wanderlan in `ip_local_reserved_ports`: the kernel picks
//! none of them as the port of another socket, so the guard
//! ([`crate::guard`]) sees every bind of one, and the daemon finds its ports
//! free after a restart. What the box reserved before stays; that value
//! comes back when the daemon stops, and after a crash or a kill from its
//! record (`wanderland --cleanup`, the start).

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::{Mutex, PoisonError};

use tracing::debug;

const SYSCTL: &str = "/proc/sys/net/ipv4/ip_local_reserved_ports";
/// The value before and wanderlan's own, in the state directory.
const RECORD: &str = "reserved-ports-before";
/// The longest value taken from a record.
const MAX_LEN: usize = 1 << 16;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct Record {
    boot_id: String,
    #[serde(default)]
    netns: Option<u64>,
    before: String,
    set: String,
}

/// What this run set, if anything.
static SET: Mutex<Option<Record>> = Mutex::new(None);

fn netns() -> Option<u64> {
    crate::sockopt::netns_cookie().ok()
}

fn read() -> std::io::Result<String> {
    Ok(std::fs::read_to_string(SYSCTL)?.trim().to_string())
}

fn write(value: &str) -> std::io::Result<()> {
    // (An empty value clears the list; the kernel needs a byte to see it.)
    std::fs::write(SYSCTL, format!("{value}\n"))
}

/// Reserves `ports` besides what the box reserved before; why not, where
/// it cannot (the kernel may then give one of them to another socket that
/// binds no port of its own).
pub fn set(ports: &BTreeSet<u16>) -> Result<(), String> {
    let mut set = SET.lock().unwrap_or_else(PoisonError::into_inner);
    let now = read().map_err(|e| format!("{SYSCTL}: {e}"))?;
    // Changed by someone else since: that is the value before now.
    let before = match set.as_ref() {
        Some(r) if r.set == now => r.before.clone(),
        _ => now.clone(),
    };
    let Some(mut wanted) = parse(&before) else {
        return Err(format!(
            "{SYSCTL} holds what wanderlan does not read ({}); its ports stay as they are",
            wanderlan_core::text::line(&before)
                .chars()
                .take(64)
                .collect::<String>()
        ));
    };
    wanted.extend(ports);
    let value = render(&wanted);
    let record = Record {
        boot_id: crate::tuning::boot_id(),
        netns: netns(),
        before,
        set: value.clone(),
    };
    if in_place(set.as_ref(), &record, &now) {
        return Ok(());
    }
    let path = crate::tuning::state_file(RECORD);
    let saved = serde_json::to_string_pretty(&record)
        .map_err(std::io::Error::other)
        .and_then(|text| wanderlan_core::sys::record::write(&path, text.as_bytes()));
    if let Err(e) = saved {
        return Err(format!("cannot write {}: {e}", path.display()));
    }
    if value != now
        && let Err(e) = write(&value)
    {
        return Err(format!("{SYSCTL}: {e}"));
    }
    *set = Some(record);
    Ok(())
}

/// True if this run wrote `record` already and the kernel still has its
/// value (`now`): nothing to write (each reconcile asks again).
fn in_place(written: Option<&Record>, record: &Record, now: &str) -> bool {
    written == Some(record) && record.set == now
}

/// Puts back the value before (when the daemon stops).
pub fn restore_all() {
    let record = SET.lock().unwrap_or_else(PoisonError::into_inner).take();
    if let Some(record) = record {
        put_back(&record);
    }
    let _ = wanderlan_core::sys::record::remove(&crate::tuning::state_file(RECORD));
}

/// Puts back what an earlier run could not (a crash, a kill): the cleanup
/// and the start.
pub fn restore_recorded() {
    restore_from(&crate::tuning::state_file(RECORD));
}

fn restore_from(path: &Path) {
    let Ok(text) = std::fs::read_to_string(path) else {
        return;
    };
    match serde_json::from_str::<Record>(&text) {
        Ok(r) if parse(&r.before).is_none() || parse(&r.set).is_none() => {
            tracing::warn!("{}: not a record of wanderlan, ignored", path.display());
        }
        Ok(r) if r.boot_id == crate::tuning::boot_id() && r.netns == netns() => put_back(&r),
        Ok(_) => {}
        Err(e) => debug!("{}: {e}", path.display()),
    }
    let _ = wanderlan_core::sys::record::remove(path);
}

/// The value before, where the value is still wanderlan's.
fn put_back(record: &Record) {
    if read().is_ok_and(|now| now == record.set)
        && let Err(e) = write(&record.before)
    {
        debug!("Cannot put back {SYSCTL}: {e}");
    }
}

/// The ports of a list as the kernel writes it (`8080,9000-9010`). The
/// record is not trusted beyond that: older versions wrote such files
/// writable by the group.
fn parse(list: &str) -> Option<BTreeSet<u16>> {
    if list.len() > MAX_LEN {
        return None;
    }
    let mut ports = BTreeSet::new();
    for item in list.split(',').filter(|i| !i.is_empty()) {
        let (from, to) = item.split_once('-').unwrap_or((item, item));
        let (from, to) = (from.parse::<u16>().ok()?, to.parse::<u16>().ok()?);
        if from > to {
            return None;
        }
        ports.extend(from..=to);
    }
    Some(ports)
}

/// `ports` as a list with ranges, as the kernel writes it.
fn render(ports: &BTreeSet<u16>) -> String {
    let mut ranges: Vec<(u16, u16)> = Vec::new();
    for &port in ports {
        match ranges.last_mut() {
            Some((_, to)) if u32::from(*to) + 1 == u32::from(port) => *to = port,
            _ => ranges.push((port, port)),
        }
    }
    ranges
        .iter()
        .map(|&(from, to)| {
            if from == to {
                from.to_string()
            } else {
                format!("{from}-{to}")
            }
        })
        .collect::<Vec<_>>()
        .join(",")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_list_of_ports_reads_and_writes_as_the_kernel_has_it() {
        let ports = parse("8080,51821-51823,51827").unwrap();
        assert_eq!(ports.len(), 5);
        assert_eq!(render(&ports), "8080,51821-51823,51827");
        assert_eq!(parse("").unwrap(), BTreeSet::new());
        assert_eq!(render(&BTreeSet::new()), "");
        assert_eq!(render(&[65534, 65535].into()), "65534-65535");
    }

    #[test]
    fn a_reservation_that_fails_says_why() {
        use std::os::unix::fs::MetadataExt as _;
        // (Only a user who cannot write the sysctl: root would reserve.)
        if !std::fs::metadata("/proc/self").is_ok_and(|m| m.uid() != 0) {
            eprintln!("run as root: skipped");
            return;
        }
        let e = set(&[51821].into()).unwrap_err();
        assert!(!e.is_empty());
        assert!(SET.lock().unwrap().is_none());
    }

    #[test]
    fn the_record_is_written_only_when_it_changes() {
        let record = Record {
            boot_id: "b".into(),
            netns: Some(1),
            before: "8080".into(),
            set: "8080,51821".into(),
        };
        assert!(in_place(Some(&record), &record, "8080,51821"));
        assert!(!in_place(None, &record, "8080,51821"), "not written yet");
        assert!(
            !in_place(Some(&record), &record, "8080"),
            "the kernel lost the value"
        );
        let other = Record {
            set: "8080,51821,51822".into(),
            ..record.clone()
        };
        assert!(!in_place(Some(&record), &other, "8080,51821"), "new ports");
    }

    #[test]
    fn a_record_of_reserved_ports_holds_only_ports() {
        for bad in ["/etc/passwd", "1-", "9-1", "70000", "1,,2-x"] {
            assert!(parse(bad).is_none(), "{bad:?}");
        }
        assert!(parse(&"1,".repeat(MAX_LEN)).is_none());
    }
}
