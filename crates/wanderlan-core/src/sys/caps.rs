//! `CAP_PERFMON` never, and the way the programs get at the frames
//! ([`Access`]).
//!
//! The service has `CAP_NET_ADMIN`, `CAP_NET_RAW` and `CAP_BPF`. Without
//! `CAP_PERFMON` the verifier of 5.15 and of 6.1 before its later stable
//! releases refuses a program that reads the frame directly (a packet
//! pointer compared with `data_end`); with it, it would also leave out its
//! hardening against Spectre (variants 1 and 4) in the programs it takes.
//! So the daemon never loads a program with `CAP_PERFMON`: [`start`] drops
//! it for good at the very start of `main` (before any other thread:
//! capabilities belong to a thread, and a new one inherits those of the one
//! that made it; an override of the unit may have granted it) and decides
//! once, with a small program ([`super::bpf::probe_direct`]):
//!
//! * the kernel takes direct access without `CAP_PERFMON`:
//!   [`BpfWay::Direct`] (the programs read the headers directly and write
//!   the frame through helpers);
//! * not without it (5.15, early 6.1), or `WANDERLAN_BPF_ACCESS=helper`:
//!   [`BpfWay::Helper`].
//!
//! A program the verifier refuses in its direct variant is loaded in its
//! helper variant instead (see [`super::netlink_tc`]). Processes the daemon
//! starts (`nft`) are root: under `NoNewPrivileges` they get no capability
//! the starting thread does not have permitted, so none gets
//! `CAP_PERFMON`.
//!
//! The daemon also decides at its start how its programs will give a frame
//! its departure time ([`tstamp`]): with `bpf_skb_set_tstamp` where the
//! kernel has it, else by a store to the frame's metadata.

use std::sync::OnceLock;

use super::bpf::LoadError;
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

/// How the programs of the daemon give a frame its departure time
/// (`skb->tstamp`, which fq on a tunnel interface keeps), for the
/// controller per tunnel; decided once ([`tstamp`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tstamp {
    /// `bpf_skb_set_tstamp` with `CLOCK_MONOTONIC` (5.18 on): the time and
    /// its clock, as the kernel's TCP sets them.
    Helper,
    /// A store to `__sk_buff.tstamp`: the time without its clock, which fq
    /// takes all the same. Why the helper was refused (5.15 to 5.17 lack
    /// it).
    Store(String),
}

impl Tstamp {
    /// The way that a probe ([`super::bpf::probe_tstamp`]) tells: the store
    /// where the verifier refused the helper itself (`EINVAL`, and its
    /// reason names it: `invalid func unknown#192` on 5.15), which it does
    /// for good. Any other failure tells none: why (no BPF programs at all,
    /// no right to load them, a security module that refuses them, a
    /// failure of the moment; the kernel may well have the helper).
    pub fn of(probe: Result<(), LoadError>) -> Result<Self, String> {
        let helper = format!("#{}", super::bpf::SKB_SET_TSTAMP);
        match probe {
            Ok(()) => Ok(Self::Helper),
            Err(e) if e.errno == Some(libc::EINVAL) && e.message.contains(&helper) => {
                Ok(Self::Store(e.message))
            }
            Err(e) => Err(e.message),
        }
    }
}

/// The way of this process, once a probe told it ([`tstamp`]).
static TSTAMP: OnceLock<Tstamp> = OnceLock::new();

/// How the programs of this process give a frame its departure time:
/// decided with `probe` ([`super::bpf::probe_tstamp`], with the
/// capabilities of the calling thread: in the daemon those of the service)
/// the first time it tells ([`Tstamp::of`]); until then `None`, and the
/// next call probes again.
pub fn tstamp(probe: impl FnOnce() -> Result<(), LoadError>) -> Option<&'static Tstamp> {
    if let Some(decided) = TSTAMP.get() {
        return Some(decided);
    }
    let way = Tstamp::of(probe()).ok()?;
    Some(TSTAMP.get_or_init(|| way))
}

/// The way [`tstamp`] decided for this process, without a probe; `None`
/// until it did (the programs then store the time,
/// [`super::bpf::Stamp::decided`]).
pub fn tstamp_decided() -> Option<&'static Tstamp> {
    TSTAMP.get()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A kernel whose verifier refuses the helper itself gets the store;
    /// any other failure decides nothing.
    #[test]
    fn the_departure_time_follows_the_kernel() {
        let failed = |errno, why: &str| {
            Err(LoadError {
                errno: Some(errno),
                message: format!("load the BPF program: errno {errno} ({why})"),
            })
        };
        assert_eq!(Tstamp::of(Ok(())), Ok(Tstamp::Helper));
        // 5.15.
        let missing = "invalid func unknown#192";
        assert_eq!(
            Tstamp::of(failed(libc::EINVAL, missing)),
            Ok(Tstamp::Store(format!(
                "load the BPF program: errno {} ({missing})",
                libc::EINVAL
            )))
        );
        // Refused for another reason, no BPF programs at all (ENOSYS), a
        // security module (EACCES), no right to load them, no memory.
        assert!(Tstamp::of(failed(libc::EINVAL, "R1 type=scalar expected=ctx")).is_err());
        for errno in [libc::ENOSYS, libc::EACCES, libc::EPERM, libc::ENOMEM] {
            assert!(Tstamp::of(failed(errno, "")).is_err(), "{errno}");
        }
    }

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
}
