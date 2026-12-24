//! Files the daemon keeps about what it changed on the box. `wanderland
//! --cleanup` acts on them with full privileges, so they are written whole
//! and only root may write them; the group `wanderlan` reads them.

use std::io::{self, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::Path;

/// Mode of a record: the group reads it, only root writes it.
pub const MODE: u32 = 0o640;

/// Writes a record ([`MODE`]).
pub fn write(path: &Path, content: &[u8]) -> io::Result<()> {
    write_file(path, content, Some(MODE))
}

/// Removes a record; one that is not there is fine.
pub fn remove(path: &Path) -> io::Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Writes `content` to `path` through a temporary file next to it, synced
/// before and after the rename, so a power loss leaves the old or the new
/// file. `mode` is set whatever the umask; `None` keeps what the umask
/// gives. Missing directories are created with mode 0750.
pub fn write_file(path: &Path, content: &[u8], mode: Option<u32>) -> io::Result<()> {
    let dir = path.parent().unwrap_or(Path::new("."));
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o750)
        .create(dir)?;
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let tmp = dir.join(format!(".{name}.tmp"));
    remove(&tmp)?;
    {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        if let Some(mode) = mode {
            options.mode(mode);
        }
        let mut file = options.open(&tmp)?;
        if let Some(mode) = mode {
            file.set_permissions(std::fs::Permissions::from_mode(mode))?;
        }
        file.write_all(content)?;
        file.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    if let Ok(d) = std::fs::File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

/// True if `value` is a small decimal number, as the sysctls wanderlan
/// records hold.
pub fn is_small_number(value: &str) -> bool {
    (1..=10).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("wl-record-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn a_record_is_not_writable_by_the_group_even_where_it_was_before() {
        let dir = temp_dir("mode");
        let path = dir.join("rps-before");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(&path, "old").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o660)).unwrap();
        write(&path, b"new").unwrap();
        let meta = std::fs::metadata(&path).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, MODE);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "new");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_temporary_file_left_by_a_crash_does_not_stop_the_next_write() {
        let dir = temp_dir("stale");
        let path = dir.join("clsact");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(".clsact.tmp"), "half").unwrap();
        write(&path, b"whole").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "whole");
        assert!(!dir.join(".clsact.tmp").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn only_small_decimal_numbers_count_as_sysctl_values() {
        for good in ["0", "1", "2", "8", "4194304"] {
            assert!(is_small_number(good), "{good}");
        }
        for bad in ["", "-1", "1 ", "0x1", "12345678901", "1\n2", "/etc/passwd"] {
            assert!(!is_small_number(bad), "{bad:?}");
        }
    }
}
