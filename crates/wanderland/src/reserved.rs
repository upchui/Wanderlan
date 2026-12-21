//! The ports of wanderlan in `ip_local_reserved_ports`: the kernel picks
//! none of them as the port of another socket, so the guard
//! ([`crate::guard`]) sees every bind of one, and the daemon finds its ports
//! free after a restart. What the box reserved before stays; that value
//! comes back when the daemon stops, and after a crash or a kill from its
//! record (`wanderland --cleanup`, the start).

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::{Mutex, PoisonError};

use tracing::{debug, warn};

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

/// Reserves `ports` besides what the box reserved before.
pub fn set(ports: &BTreeSet<u16>) {
    let mut set = SET.lock().unwrap_or_else(PoisonError::into_inner);
    let Ok(now) = read() else {
        return;
    };
    // Changed by someone else since: that is the value before now.
    let before = match set.as_ref() {
        Some(r) if r.set == now => r.before.clone(),
        _ => now.clone(),
    };
    let Some(mut wanted) = parse(&before) else {
        warn!("{SYSCTL} holds what wanderlan does not read ({before}); its ports stay as they are");
        return;
    };
    wanted.extend(ports);
    let value = render(&wanted);
    let record = Record {
        boot_id: crate::tuning::boot_id(),
        netns: netns(),
        before,
        set: value.clone(),
    };
    let path = crate::tuning::state_file(RECORD);
    let saved = serde_json::to_string_pretty(&record)
        .map_err(std::io::Error::other)
        .and_then(|text| wanderlan_core::sys::record::write(&path, text.as_bytes()));
    if let Err(e) = saved {
        debug!("Cannot write {}: {e}", path.display());
        return;
    }
    if value != now
        && let Err(e) = write(&value)
    {
        debug!("Cannot reserve the ports of wanderlan: {e}");
        return;
    }
    *set = Some(record);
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
            warn!("{}: not a record of wanderlan, ignored", path.display());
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
    fn a_record_of_reserved_ports_holds_only_ports() {
        for bad in ["/etc/passwd", "1-", "9-1", "70000", "1,,2-x"] {
            assert!(parse(bad).is_none(), "{bad:?}");
        }
        assert!(parse(&"1,".repeat(MAX_LEN)).is_none());
    }
}
