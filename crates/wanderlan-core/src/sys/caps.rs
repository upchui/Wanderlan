//! `CAP_PERFMON` only while a BPF program is loaded, and the way the
//! programs get at the frames ([`Access`]).
//!
//! The service has `CAP_NET_ADMIN`, `CAP_NET_RAW`, `CAP_BPF` and
//! `CAP_PERFMON`. Without `CAP_PERFMON` the verifier of 5.15 and of 6.1
//! before its later stable releases refuses a program that reads the frame
//! directly (a packet pointer compared with `data_end`); with it, it also
//! leaves out its hardening against Spectre (variants 1 and 4) in the
//! programs it takes. So the daemon keeps `CAP_PERFMON` out of its effective
//! set: [`start`] lowers it at the very start of `main` (before any other
//! thread: capabilities belong to a thread, and a new one inherits those of
//! the one that made it) and decides once, with a small program
//! ([`super::bpf::probe_direct`]):
//!
//! * the kernel takes direct access without `CAP_PERFMON`: dropped for good
//!   (from the permitted set too), [`BpfWay::Direct`];
//! * only with it: kept permitted, raised into the effective set of the
//!   thread that loads a program whose code reads the frame directly,
//!   around the call that loads it ([`raise_perfmon`]; a program without
//!   such a block keeps the hardening), [`BpfWay::DirectPerfmon`];
//! * not even then, or the service lacks it (an override of the unit),
//!   or `WANDERLAN_BPF_ACCESS=helper`: dropped, [`BpfWay::Helper`].
//!
//! A program the verifier refuses in its direct variant is loaded in its
//! helper variant instead (see [`super::netlink_tc`]). Processes the daemon
//! starts (`nft`) are root: under `NoNewPrivileges` they get no capability
//! the starting thread does not have permitted, so none gets `CAP_PERFMON`
//! where it was dropped; with [`BpfWay::DirectPerfmon`] they have it, as
//! root, in their effective set.

use std::sync::OnceLock;

use crate::api::{BpfAccess, BpfWay};

use super::bpf::Access;

/// The numbers of the capabilities wanderlan uses.
pub const CAP_NET_ADMIN: u32 = 12;
pub const CAP_NET_RAW: u32 = 13;
pub const CAP_PERFMON: u32 = 38;
pub const CAP_BPF: u32 = 39;
/// The capabilities of the service without `CAP_PERFMON`.
pub const SERVICE: u64 = 1 << CAP_NET_ADMIN | 1 << CAP_NET_RAW | 1 << CAP_BPF;
const PERFMON: u64 = 1 << CAP_PERFMON;
/// `_LINUX_CAPABILITY_VERSION_3`: 64 bits in two structs.
const VERSION_3: u32 = 0x2008_0522;
/// The environment variable that makes the daemon use the helper variants
/// (`helper`), e.g. to compare both (`scripts/bench.sh --access-a helper`).
pub const ACCESS_ENV: &str = "WANDERLAN_BPF_ACCESS";

/// The capability sets of a thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Sets {
    effective: u64,
    permitted: u64,
    inheritable: u64,
}

/// The capability sets of this thread.
#[allow(unsafe_code)]
fn get() -> Result<Sets, String> {
    let header = [VERSION_3, 0];
    let mut data = [0u32; 6];
    // SAFETY: a version 3 header and room for its two data structs, alive
    // for the call; pid 0 is this thread.
    let rc = unsafe { libc::syscall(libc::SYS_capget, header.as_ptr(), data.as_mut_ptr()) };
    if rc != 0 {
        return Err(format!(
            "read the capabilities: {}",
            std::io::Error::last_os_error()
        ));
    }
    let wide = |low: u32, high: u32| u64::from(low) | u64::from(high) << 32;
    Ok(Sets {
        effective: wide(data[0], data[3]),
        permitted: wide(data[1], data[4]),
        inheritable: wide(data[2], data[5]),
    })
}

/// Sets the capability sets of this thread (only lowering, or raising what
/// is permitted).
#[allow(unsafe_code)]
fn set(s: Sets) -> Result<(), String> {
    let header = [VERSION_3, 0];
    let (e, p, i) = (
        low_high(s.effective),
        low_high(s.permitted),
        low_high(s.inheritable),
    );
    let data = [e.0, p.0, i.0, e.1, p.1, i.1];
    // SAFETY: a version 3 header and its two data structs, alive for the
    // call; pid 0 changes this thread only.
    let rc = unsafe { libc::syscall(libc::SYS_capset, header.as_ptr(), data.as_ptr()) };
    if rc != 0 {
        return Err(format!(
            "set the capabilities: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

/// The low and the high 32 bits.
fn low_high(v: u64) -> (u32, u32) {
    ((v & 0xffff_ffff) as u32, (v >> 32) as u32)
}

/// True if `CAP_PERFMON` is in the permitted set of this thread.
pub fn perfmon_permitted() -> bool {
    get().is_ok_and(|s| s.permitted & PERFMON != 0)
}

/// True if `CAP_PERFMON` is in the effective set of this thread.
pub fn perfmon_effective() -> bool {
    get().is_ok_and(|s| s.effective & PERFMON != 0)
}

/// Lowers `CAP_PERFMON` from the effective and the ambient set of this
/// thread; it stays permitted.
#[allow(unsafe_code)]
pub fn lower_perfmon() -> Result<(), String> {
    let arg = libc::c_ulong::from;
    let lower = libc::c_ulong::try_from(libc::PR_CAP_AMBIENT_LOWER).unwrap_or_default();
    // SAFETY: plain prctl with integer arguments (unsigned long, as the
    // kernel reads them).
    let rc = unsafe {
        libc::prctl(
            libc::PR_CAP_AMBIENT,
            lower,
            arg(CAP_PERFMON),
            arg(0),
            arg(0),
        )
    };
    let ambient = (rc != 0).then(std::io::Error::last_os_error);
    let mut s = get()?;
    if s.effective & PERFMON != 0 {
        s.effective &= !PERFMON;
        set(s)?;
    }
    // (A kernel without ambient capabilities, before 4.3, has none to lower.)
    match ambient {
        Some(e) if e.raw_os_error() != Some(libc::EINVAL) => {
            Err(format!("lower CAP_PERFMON from the ambient set: {e}"))
        }
        _ => Ok(()),
    }
}

/// Drops `CAP_PERFMON` for good: from the effective, the permitted and the
/// inheritable set of this thread (and so from the ambient one).
pub fn drop_perfmon() -> Result<(), String> {
    let mut s = get()?;
    if (s.effective | s.permitted | s.inheritable) & PERFMON != 0 {
        s.effective &= !PERFMON;
        s.permitted &= !PERFMON;
        s.inheritable &= !PERFMON;
        set(s)?;
    }
    Ok(())
}

/// `CAP_PERFMON` in the effective set of this thread while this lives
/// ([`raise_perfmon`]); lowered again when it goes, also on an error or a
/// panic.
#[derive(Debug)]
pub struct Raised(());

/// Raises `CAP_PERFMON` into the effective set of this thread (it must be
/// permitted) until the guard goes.
pub fn raise_perfmon() -> Result<Raised, String> {
    let mut s = get()?;
    if s.permitted & PERFMON == 0 {
        return Err("CAP_PERFMON is not permitted".into());
    }
    s.effective |= PERFMON;
    set(s)?;
    Ok(Raised(()))
}

impl Drop for Raised {
    fn drop(&mut self) {
        if let Ok(mut s) = get() {
            s.effective &= !PERFMON;
            // (Lowering cannot fail; if it did, the next load raises anew.)
            let _ = set(s);
        }
    }
}

/// Runs `f` in a thread of its own whose effective and permitted sets are
/// `caps` (none inheritable): what it returned, or why the thread could not
/// have them (more than this process may have).
pub fn with_caps<T: Send>(caps: u64, f: impl FnOnce() -> T + Send) -> Result<T, String> {
    std::thread::scope(|scope| {
        let thread = scope.spawn(|| {
            set(Sets {
                effective: caps,
                permitted: caps,
                inheritable: 0,
            })?;
            Ok(f())
        });
        match thread.join() {
            Ok(out) => out,
            Err(panic) => std::panic::resume_unwind(panic),
        }
    })
}

/// The way of this process, once decided ([`start`]).
static DECIDED: OnceLock<BpfAccess> = OnceLock::new();

/// The way the programs of this process get at the frames, where [`start`]
/// decided it (the daemon); else `None` (tests, other processes: helpers,
/// with the capabilities they have).
pub fn decided() -> Option<&'static BpfAccess> {
    DECIDED.get()
}

/// The variant of the programs for the way decided: [`Access::Direct`]
/// where they get at the frames directly.
pub fn access() -> Access {
    match decided().map(|d| d.way) {
        Some(BpfWay::Direct | BpfWay::DirectPerfmon) => Access::Direct,
        _ => Access::Helper,
    }
}

/// True if `CAP_PERFMON` is to be raised while a program of `access` is
/// loaded ([`BpfWay::DirectPerfmon`]), where its code reads the frame
/// directly ([`super::hookgen::load`]).
pub fn raise_for(access: Access) -> bool {
    access == Access::Direct && decided().is_some_and(|d| d.way == BpfWay::DirectPerfmon)
}

/// At the very start of the daemon, before any other thread: lowers
/// `CAP_PERFMON` (see the module doc) and decides the way of the programs
/// with `probe` (whether the kernel takes direct access, without and with
/// `CAP_PERFMON` raised), where `bpf` (whether it runs BPF programs at all)
/// does not fail; `force` is [`ACCESS_ENV`]. Once per process.
pub fn start(
    force: Option<&str>,
    bpf: impl Fn() -> Result<(), String>,
    probe: impl Fn(bool) -> Result<(), String>,
) -> &'static BpfAccess {
    DECIDED.get_or_init(|| {
        let lowered = lower_perfmon();
        let (way, why) = match bpf() {
            Ok(()) => decide(force, &probe, lowered),
            Err(e) => {
                let _ = drop_perfmon();
                (BpfWay::Helper, format!("no BPF programs ({e})"))
            }
        };
        BpfAccess {
            way,
            why,
            fallbacks: Vec::new(),
        }
    })
}

/// The way and why (see [`start`]); `lowered` whether `CAP_PERFMON` could
/// be lowered.
fn decide(
    force: Option<&str>,
    probe: &dyn Fn(bool) -> Result<(), String>,
    lowered: Result<(), String>,
) -> (BpfWay, String) {
    let helper = |why: String| {
        // (Where it cannot be dropped, it was never there.)
        let _ = drop_perfmon();
        (BpfWay::Helper, why)
    };
    if let Err(e) = lowered {
        return helper(format!("CAP_PERFMON could not be lowered ({e})"));
    }
    if force.is_some_and(|f| f.trim().eq_ignore_ascii_case("helper")) {
        return helper(format!("{ACCESS_ENV}=helper"));
    }
    let without = match probe(false) {
        Ok(()) => {
            return match drop_perfmon() {
                Ok(()) => (
                    BpfWay::Direct,
                    "the kernel takes it without CAP_PERFMON".into(),
                ),
                Err(e) => helper(format!("CAP_PERFMON could not be dropped ({e})")),
            };
        }
        Err(e) => e,
    };
    if !perfmon_permitted() {
        return helper(format!(
            "CAP_PERFMON missing, without it the kernel refuses direct access ({without})"
        ));
    }
    match probe(true) {
        Ok(()) => (
            BpfWay::DirectPerfmon,
            format!("the kernel takes it only with CAP_PERFMON ({without})"),
        ),
        Err(with) => helper(format!(
            "the kernel refuses direct access, also with CAP_PERFMON ({with})"
        )),
    }
}

impl BpfWay {
    /// In words.
    pub fn label(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::DirectPerfmon => "direct, CAP_PERFMON while loading",
            Self::Helper => "helpers",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The way follows from what the kernel takes; the helpers where it is
    /// forced. (This test's thread keeps its capabilities: the probes are
    /// stand-ins.)
    #[test]
    fn the_way_follows_the_kernel() {
        let refused = |_: bool| Err("R3 pointer comparison prohibited".to_string());
        let with_only = |perfmon: bool| {
            if perfmon {
                Ok(())
            } else {
                Err("R3 pointer comparison prohibited".to_string())
            }
        };
        // (In a thread of its own: the helper way drops CAP_PERFMON.)
        std::thread::scope(|s| {
            s.spawn(|| {
                // With CAP_PERFMON permitted (root with it) only with it;
                // else missing.
                let permitted = perfmon_permitted();
                let (way, why) = decide(None, &with_only, Ok(()));
                if permitted {
                    assert_eq!(way, BpfWay::DirectPerfmon, "{why}");
                } else {
                    assert_eq!(way, BpfWay::Helper, "{why}");
                    assert!(why.starts_with("CAP_PERFMON missing"), "{why}");
                }
                let (way, why) = decide(Some("helper"), &|_| Ok(()), Ok(()));
                assert_eq!(
                    (way, why.as_str()),
                    (BpfWay::Helper, "WANDERLAN_BPF_ACCESS=helper")
                );
                let (way, _) = decide(Some("auto"), &|_| Ok(()), Ok(()));
                assert_eq!(way, BpfWay::Direct);
                let (way, why) = decide(None, &refused, Ok(()));
                assert_eq!(way, BpfWay::Helper, "{why}");
                assert!(why.contains("pointer comparison prohibited"), "{why}");
                let (way, why) = decide(None, &|_| Ok(()), Err("no".into()));
                assert_eq!(way, BpfWay::Helper, "{why}");
                assert!(!perfmon_permitted(), "dropped");
            });
        });
    }
}
