//! `CAP_PERFMON` never, and the way the programs get at the frames
//! ([`Access`]).
//!
//! The service has `CAP_NET_ADMIN`, `CAP_NET_RAW` and `CAP_BPF`. With
//! `CAP_PERFMON` the verifier would leave out its hardening against Spectre
//! (variants 1 and 4) in the programs it takes. So the daemon never loads a program with `CAP_PERFMON`: [`start`] drops
//! it for good at the very start of `main` (before any other thread:
//! capabilities belong to a thread, and a new one inherits those of the one
//! that made it; an override of the unit may have granted it) and decides
//! once, with a small program ([`super::bpf::probe_direct`]):
//!
//! * the kernel takes direct access without `CAP_PERFMON`:
//!   [`BpfWay::Direct`] (the programs read the headers directly and write
//!   the frame through helpers);
//! * not without it (none of 6.6 and later known; a kernel of a vendor
//!   may), `CAP_PERFMON` could not be dropped, or
//!   `WANDERLAN_BPF_ACCESS=helper`: [`BpfWay::Helper`].
//!
//! A program the verifier refuses in its direct variant is loaded in its
//! helper variant instead (see [`super::netlink_tc`]). Processes the daemon
//! starts (`nft`) are root: under `NoNewPrivileges` they get no capability
//! the starting thread does not have permitted, so none gets
//! `CAP_PERFMON` (nor `CAP_SYS_ADMIN` once dropped). The daemon sets it
//! itself first of all ([`no_new_privs`]): also where no unit does.

use std::sync::OnceLock;

use crate::api::{BpfAccess, BpfWay};

/// The numbers of the capabilities wanderlan uses.
pub const CAP_NET_ADMIN: u32 = 12;
pub const CAP_NET_RAW: u32 = 13;
pub const CAP_SYS_ADMIN: u32 = 21;
pub const CAP_PERFMON: u32 = 38;
pub const CAP_BPF: u32 = 39;
/// The capabilities of the service.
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

/// Sets `no_new_privs` for this thread and those it makes from now on
/// (for good): a program it starts gets no privilege it does not have,
/// neither by its file (set-user-ID, capabilities) nor as root.
#[allow(unsafe_code)]
pub fn no_new_privs() -> Result<(), String> {
    // SAFETY: prctl with plain integer arguments.
    let rc = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if rc != 0 {
        return Err(format!("no_new_privs: {}", std::io::Error::last_os_error()));
    }
    Ok(())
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

/// Drops the capabilities `caps` from the sets of this thread for good
/// (`CAP_SYS_ADMIN` after the lane relay made its network namespace).
pub fn drop_caps(caps: u64) -> Result<(), String> {
    let mut s = get()?;
    if (s.effective | s.permitted | s.inheritable) & caps != 0 {
        s.effective &= !caps;
        s.permitted &= !caps;
        s.inheritable &= !caps;
        set(s)?;
    }
    Ok(())
}

/// Whether the capability `cap` is in this thread's ambient set (a unit's
/// `AmbientCapabilities=` puts it there).
#[allow(unsafe_code)]
pub fn ambient(cap: u32) -> bool {
    // SAFETY: prctl with plain integer arguments.
    let r = unsafe {
        libc::prctl(
            libc::PR_CAP_AMBIENT,
            libc::PR_CAP_AMBIENT_IS_SET,
            libc::c_ulong::from(cap),
            0,
            0,
        )
    };
    r == 1
}

/// Whether this thread has the capability `cap` in its effective set.
pub fn has(cap: u32) -> bool {
    get().is_ok_and(|s| s.effective & 1 << cap != 0)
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

/// At the very start of the daemon, before any other thread: drops
/// `CAP_PERFMON` for good (see the module doc) and decides the way of the
/// programs with `probe` (whether the kernel takes direct access without
/// it), where `bpf` (whether it runs BPF programs at all) does not fail;
/// `force` is [`ACCESS_ENV`]. Once per process.
pub fn start<E: std::fmt::Display>(
    force: Option<&str>,
    bpf: impl Fn() -> Result<(), E>,
    probe: impl Fn() -> Result<(), String>,
) -> &'static BpfAccess {
    DECIDED.get_or_init(|| {
        let dropped = drop_perfmon();
        let (way, why) = match bpf() {
            Ok(()) => decide(force, &probe, dropped),
            Err(e) => (BpfWay::Helper, format!("no BPF programs ({e})")),
        };
        BpfAccess {
            way,
            why,
            fallbacks: Vec::new(),
        }
    })
}

/// The way and why (see [`start`]); `dropped` whether `CAP_PERFMON` could
/// be dropped.
fn decide(
    force: Option<&str>,
    probe: &dyn Fn() -> Result<(), String>,
    dropped: Result<(), String>,
) -> (BpfWay, String) {
    if let Err(e) = dropped {
        return (
            BpfWay::Helper,
            format!("CAP_PERFMON could not be dropped ({e})"),
        );
    }
    if force.is_some_and(|f| f.trim().eq_ignore_ascii_case("helper")) {
        return (BpfWay::Helper, format!("{ACCESS_ENV}=helper"));
    }
    match probe() {
        Ok(()) => (
            BpfWay::Direct,
            "the kernel takes it without CAP_PERFMON".into(),
        ),
        Err(e) => (
            BpfWay::Helper,
            format!(
                "without CAP_PERFMON the kernel refuses direct access, and with it the verifier would leave out its hardening against Spectre ({e})"
            ),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The way follows from what the kernel takes without `CAP_PERFMON`;
    /// the helpers where it is forced. (The probes are stand-ins.)
    #[test]
    fn the_way_follows_the_kernel() {
        let refused = || Err("R3 pointer comparison prohibited".to_string());
        let (way, why) = decide(None, &refused, Ok(()));
        assert_eq!(way, BpfWay::Helper, "{why}");
        assert!(
            why.contains("pointer comparison prohibited") && why.contains("Spectre"),
            "{why}"
        );
        let (way, why) = decide(Some("helper"), &|| Ok(()), Ok(()));
        assert_eq!(
            (way, why.as_str()),
            (BpfWay::Helper, "WANDERLAN_BPF_ACCESS=helper")
        );
        let (way, _) = decide(Some("auto"), &|| Ok(()), Ok(()));
        assert_eq!(way, BpfWay::Direct);
        let (way, why) = decide(None, &|| Ok(()), Err("no".into()));
        assert_eq!(way, BpfWay::Helper, "{why}");
        // (In a thread of its own: it takes the capabilities of no other
        // test.)
        std::thread::scope(|s| {
            s.spawn(|| {
                assert_eq!(drop_perfmon(), Ok(()));
                assert!(get().is_ok_and(|s| s.permitted & PERFMON == 0), "dropped");
            });
        });
    }

    /// `no_new_privs` holds for the thread that set it and those it makes
    /// after (in threads of their own: no other test has it).
    #[test]
    #[allow(unsafe_code)]
    fn no_new_privs_holds_for_the_threads_made_after() {
        // SAFETY: prctl with plain integer arguments.
        let set = || unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) };
        std::thread::scope(|s| {
            s.spawn(|| {
                assert_eq!(no_new_privs(), Ok(()));
                assert_eq!(set(), 1);
                let after = std::thread::spawn(set).join().unwrap();
                assert_eq!(after, 1, "a thread made after");
            });
        });
    }
}
