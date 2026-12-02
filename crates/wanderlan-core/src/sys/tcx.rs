//! TCX: the BPF programs of wanderlan on an interface through links of the
//! kernel (`BPF_LINK_CREATE` with `BPF_TCX_INGRESS` or `BPF_TCX_EGRESS`,
//! from Linux 6.6 on) instead of filters of `cls_bpf` on a clsact qdisc
//! ([`super::netlink_tc`]). The kernel calls a TCX program straight from
//! its hook, without the classifier layer of tc (no qdisc, no walk over the
//! priorities of the filters); `scripts/bpf-cost.sh` measures both.
//!
//! * **Pins.** A link detaches when its last reference goes. The daemon
//!   pins each one in [`PIN_DIR`] as `<ifindex>-<i|e>`, and the program it
//!   holds as `<ifindex>-<i|e>-prog`: the program tells its name (and so
//!   the hash of its spec, [`super::hook::HookSpec::program_name`]), which
//!   the link does not (it names only the id of its program, and opening a
//!   program by its id needs `CAP_SYS_ADMIN`), and it is the old program
//!   for the check of `BPF_LINK_UPDATE`. So the programs stay in place while
//!   the daemon restarts or is killed, as the filters do, and a daemon that
//!   starts finds them. Nothing else is pinned (the maps belong to the
//!   daemon: a program that uses one is replaced by a new daemon, as on
//!   cls_bpf).
//! * **Checked before use.** A pin is used only where its link is a TCX
//!   link of that interface and direction that the kernel lists there (its
//!   id among the links `BPF_PROG_QUERY` names on that interface, in the
//!   network namespace of the daemon); nothing is ever attached through
//!   another. The pin of a link that is gone or detached (its interface
//!   went, the link with it) is stale: removed. Any other is left alone,
//!   its link too: one alive that is not listed there may be that of a
//!   daemon in another network namespace that pins into the same BPF file
//!   system (the same name, the index of its own interface), and one that
//!   cannot be checked (the query failed) may be ours. Where such a pin is
//!   in the way of a new one, TCX fails ([`failed`]).
//! * **Replaced in place.** A new program goes into the link with
//!   `BPF_LINK_UPDATE` (atomic; `BPF_F_REPLACE` with the pinned program
//!   where it is the one in place), its pin follows (one that fails costs
//!   only a warning: the program is in place).
//! * **Order.** A new link goes last among the TCX programs of its hook
//!   (after those of other software that are there). TCX programs run
//!   before the filters of tc on the same hook, and `TC_ACT_UNSPEC` (what
//!   a program of wanderlan says for a frame it lets pass) is `TCX_NEXT`:
//!   the programs after it, then the filters of tc, see the frame. The
//!   small programs a daemon puts in place for a while (the counter of a
//!   speed test, the marker and the DHCP watch of the switch check) go on
//!   TCX too where the programs of wanderlan do ([`on`]), `BPF_F_BEFORE`
//!   the link of the program of wanderlan on that hook (first where there
//!   is none), so they still run before it; they are not pinned (they go
//!   with the daemon, so a crash leaves none).
//! * **The way** is decided once at the start of the daemon ([`start`]):
//!   TCX where the kernel has it, a BPF file system is mounted at
//!   `/sys/fs/bpf`, [`PIN_DIR`] can be made there and a probe (a link of
//!   the smallest program on the loopback interface, pinned, opened again
//!   and checked, removed) passes; else cls_bpf, with the reason. A TCX
//!   link that fails later puts every program on cls_bpf for the rest of
//!   the run ([`failed`]); not where its interface went away meanwhile
//!   ([`gone`]).

use std::ffi::CString;
use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd, FromRawFd as _, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock, PoisonError};

use crate::api::BpfAttach;

use super::bpf::{ATTR_SIZE, put32, put64, sys_bpf};
use super::tc::Direction;

/// Where the daemon pins its TCX links and their programs.
pub const PIN_DIR: &str = "/sys/fs/bpf/wanderlan";
/// The environment variable that picks the way: `tcx` (TCX where the
/// kernel has it) or `cls_bpf` (the filters of tc everywhere).
pub const TCX_ENV: &str = "WANDERLAN_BPF_ATTACH";
/// TCX is the way where the kernel has it, unless [`TCX_ENV`] says
/// otherwise.
pub const DEFAULT_TCX: bool = true;

const BPF_OBJ_PIN: libc::c_long = 6;
const BPF_OBJ_GET: libc::c_long = 7;
const BPF_OBJ_GET_INFO_BY_FD: libc::c_long = 15;
const BPF_PROG_QUERY: libc::c_long = 16;
const BPF_LINK_CREATE: libc::c_long = 28;
const BPF_LINK_UPDATE: libc::c_long = 29;
const BPF_LINK_DETACH: libc::c_long = 34;
/// The attach types of TCX.
const BPF_TCX_INGRESS: u32 = 46;
const BPF_TCX_EGRESS: u32 = 47;
/// The type of a TCX link (`enum bpf_link_type`).
const BPF_LINK_TYPE_TCX: u32 = 11;
/// `BPF_LINK_UPDATE` only where the link holds the old program.
const BPF_F_REPLACE: u32 = 1 << 2;
/// A new link before another one (`relative_fd`) or first.
const BPF_F_BEFORE: u32 = 1 << 3;
/// `relative_fd` is a link.
const BPF_F_LINK: u32 = 1 << 13;
/// `statfs` of a BPF file system.
const BPF_FS_MAGIC: u64 = 0xcafe_4a11;
/// How many links of a hook `BPF_PROG_QUERY` lists at most here (the
/// kernel takes 64 programs per hook).
const QUERY_MAX: usize = 64;

/// The attach type of a direction.
fn attach_type(direction: Direction) -> u32 {
    match direction {
        Direction::Ingress => BPF_TCX_INGRESS,
        Direction::Egress => BPF_TCX_EGRESS,
    }
}

fn dir_char(direction: Direction) -> char {
    match direction {
        Direction::Ingress => 'i',
        Direction::Egress => 'e',
    }
}

/// A descriptor the kernel returned.
#[allow(unsafe_code)]
fn owned(fd: libc::c_long) -> std::io::Result<OwnedFd> {
    let fd = i32::try_from(fd).map_err(std::io::Error::other)?;
    // SAFETY: the kernel just returned this descriptor; nobody else owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn raw(fd: BorrowedFd<'_>) -> u32 {
    u32::try_from(fd.as_raw_fd()).unwrap_or(u32::MAX)
}

fn get32(attr: &[u8], at: usize) -> u32 {
    u32::from_ne_bytes([attr[at], attr[at + 1], attr[at + 2], attr[at + 3]])
}

/// A new TCX link of the program `prog` on interface `index`: last among
/// the TCX programs there, or before the link `before` (first where it is
/// `Some(None)`).
pub fn link_create(
    index: u32,
    direction: Direction,
    prog: BorrowedFd<'_>,
    before: Option<Option<BorrowedFd<'_>>>,
) -> std::io::Result<OwnedFd> {
    let mut attr = [0u8; ATTR_SIZE];
    put32(&mut attr, 0, raw(prog));
    put32(&mut attr, 4, index);
    put32(&mut attr, 8, attach_type(direction));
    match before {
        None => {}
        Some(None) => put32(&mut attr, 12, BPF_F_BEFORE),
        Some(Some(link)) => {
            put32(&mut attr, 12, BPF_F_BEFORE | BPF_F_LINK);
            // `link_create.tcx.relative_fd` (the union after the flags is
            // aligned to 8 bytes).
            put32(&mut attr, 16, raw(link));
        }
    }
    owned(sys_bpf(BPF_LINK_CREATE, &mut attr)?)
}

/// Puts the program `prog` into the link `link` (atomic), where `old` is
/// `Some` only if the link holds that one (else `EPERM`).
pub fn link_update(
    link: BorrowedFd<'_>,
    prog: BorrowedFd<'_>,
    old: Option<BorrowedFd<'_>>,
) -> std::io::Result<()> {
    let mut attr = [0u8; ATTR_SIZE];
    put32(&mut attr, 0, raw(link));
    put32(&mut attr, 4, raw(prog));
    if let Some(old) = old {
        put32(&mut attr, 8, BPF_F_REPLACE);
        put32(&mut attr, 12, raw(old));
    }
    sys_bpf(BPF_LINK_UPDATE, &mut attr).map(drop)
}

/// Detaches the link `link` from its interface (also while other
/// references to it remain; one detached already is no error).
pub fn link_detach(link: BorrowedFd<'_>) -> std::io::Result<()> {
    let mut attr = [0u8; ATTR_SIZE];
    put32(&mut attr, 0, raw(link));
    match sys_bpf(BPF_LINK_DETACH, &mut attr) {
        Err(e) if e.raw_os_error() == Some(libc::ENOLINK) => Ok(()),
        other => other.map(drop),
    }
}

/// What the kernel says of a link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkInfo {
    /// Its type (`enum bpf_link_type`; [`BPF_LINK_TYPE_TCX`]).
    pub kind: u32,
    /// Its id.
    pub id: u32,
    /// The id of its program.
    pub prog_id: u32,
    /// Its interface (0: detached, its interface gone).
    pub ifindex: u32,
    /// Its attach type.
    pub attach_type: u32,
}

impl LinkInfo {
    /// A TCX link of interface `index` in `direction` (as it says itself).
    fn is_of(&self, index: u32, direction: Direction) -> bool {
        self.kind == BPF_LINK_TYPE_TCX
            && self.ifindex == index
            && index != 0
            && self.attach_type == attach_type(direction)
    }
}

/// The `bpf_*_info` of an object into `info`.
fn obj_info(fd: BorrowedFd<'_>, info: &mut [u8]) -> std::io::Result<()> {
    let mut attr = [0u8; ATTR_SIZE];
    put32(&mut attr, 0, raw(fd));
    put32(
        &mut attr,
        4,
        u32::try_from(info.len()).map_err(std::io::Error::other)?,
    );
    put64(&mut attr, 8, info.as_mut_ptr() as u64);
    sys_bpf(BPF_OBJ_GET_INFO_BY_FD, &mut attr).map(drop)
}

/// What the kernel says of the link `link`.
pub fn link_info(link: BorrowedFd<'_>) -> std::io::Result<LinkInfo> {
    // `struct bpf_link_info`: type, id, prog_id, then (aligned to 8) the
    // union, for TCX its interface and attach type.
    let mut info = [0u8; 24];
    obj_info(link, &mut info)?;
    Ok(LinkInfo {
        kind: get32(&info, 0),
        id: get32(&info, 4),
        prog_id: get32(&info, 8),
        ifindex: get32(&info, 16),
        attach_type: get32(&info, 20),
    })
}

/// The id and the name of the program `prog` (`struct bpf_prog_info`: its
/// id at 4, its name at 64).
pub fn prog_info(prog: BorrowedFd<'_>) -> std::io::Result<(u32, String)> {
    let mut info = [0u8; 80];
    obj_info(prog, &mut info)?;
    let name = &info[64..80];
    let end = name.iter().position(|b| *b == 0).unwrap_or(name.len());
    Ok((
        get32(&info, 4),
        String::from_utf8_lossy(&name[..end]).into_owned(),
    ))
}

/// The ids of the programs and of the links on the TCX hook of interface
/// `index` in `direction`, in the order they run (`EINVAL`: a kernel
/// without TCX).
pub fn query(index: u32, direction: Direction) -> std::io::Result<(Vec<u32>, Vec<u32>)> {
    let mut progs = [0u32; QUERY_MAX];
    let mut links = [0u32; QUERY_MAX];
    let mut attr = [0u8; ATTR_SIZE];
    put32(&mut attr, 0, index);
    put32(&mut attr, 4, attach_type(direction));
    put64(&mut attr, 16, progs.as_mut_ptr() as u64);
    put32(&mut attr, 24, QUERY_MAX as u32);
    put64(&mut attr, 40, links.as_mut_ptr() as u64);
    sys_bpf(BPF_PROG_QUERY, &mut attr)?;
    let count = (get32(&attr, 24) as usize).min(QUERY_MAX);
    Ok((progs[..count].to_vec(), links[..count].to_vec()))
}

fn c_path(path: &Path) -> std::io::Result<CString> {
    CString::new(path.as_os_str().as_bytes()).map_err(std::io::Error::other)
}

/// Pins the object `fd` at `path` (in a BPF file system).
pub fn pin(fd: BorrowedFd<'_>, path: &Path) -> std::io::Result<()> {
    let path = c_path(path)?;
    let mut attr = [0u8; ATTR_SIZE];
    put64(&mut attr, 0, path.as_ptr() as u64);
    put32(&mut attr, 8, raw(fd));
    sys_bpf(BPF_OBJ_PIN, &mut attr).map(drop)
}

/// Opens the object pinned at `path`.
pub fn get(path: &Path) -> std::io::Result<OwnedFd> {
    let path = c_path(path)?;
    let mut attr = [0u8; ATTR_SIZE];
    put64(&mut attr, 0, path.as_ptr() as u64);
    owned(sys_bpf(BPF_OBJ_GET, &mut attr)?)
}

/// True if `path` is in a BPF file system.
#[allow(unsafe_code)]
pub fn is_bpffs(path: &Path) -> bool {
    let Ok(path) = c_path(path) else {
        return false;
    };
    // SAFETY: a zeroed statfs for the call to fill; the path lives for it.
    let mut fs: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: as above.
    let rc = unsafe { libc::statfs(path.as_ptr(), &raw mut fs) };
    // (`f_type` is signed on some C libraries, unsigned on others.)
    #[allow(clippy::unnecessary_cast, clippy::cast_sign_loss)]
    let magic = fs.f_type as u64 & 0xffff_ffff;
    rc == 0 && magic == BPF_FS_MAGIC
}

/// Removes a pin (one that is not there is no error).
fn unpin(path: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

// --- The way, decided at the start ------------------------------------------

/// The way of this process, once decided ([`start`]).
static DECIDED: OnceLock<BpfAttach> = OnceLock::new();
/// Why TCX failed since (the programs then go on cls_bpf).
static FAILED: Mutex<Option<String>> = Mutex::new(None);
/// The directory of the pins of the tests.
static DIR: Mutex<Option<PathBuf>> = Mutex::new(None);

/// The way the programs of this process hang on the interfaces, where
/// [`start`] decided it (the daemon), with a failure since; else `None`
/// (tests, other processes: cls_bpf).
pub fn decided() -> Option<BpfAttach> {
    let decided = DECIDED.get()?;
    match FAILED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .as_ref()
    {
        Some(why) if decided.tcx => Some(BpfAttach {
            tcx: false,
            why: format!("TCX failed: {why}"),
        }),
        _ => Some(decided.clone()),
    }
}

/// True if the programs go on TCX links ([`decided`]).
pub fn on() -> bool {
    decided().is_some_and(|d| d.tcx)
}

/// A TCX link failed (`why`): every program goes on cls_bpf for the rest
/// of the run (the first reason stays).
pub fn failed(why: &str) {
    let mut failed = FAILED.lock().unwrap_or_else(PoisonError::into_inner);
    if failed.is_none() && DECIDED.get().is_some_and(|d| d.tcx) {
        tracing::warn!("TCX failed ({why}); the BPF programs go on cls_bpf filters");
        *failed = Some(why.to_string());
    }
}

/// The directory of the pins ([`PIN_DIR`]; the tests have their own).
pub fn dir() -> PathBuf {
    DIR.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
        .unwrap_or_else(|| PathBuf::from(PIN_DIR))
}

/// The tests pin into a directory of their own.
#[cfg(test)]
#[allow(dead_code)]
pub(super) fn set_dir(path: Option<PathBuf>) {
    *DIR.lock().unwrap_or_else(PoisonError::into_inner) = path;
}

/// Where the daemon keeps the names of its programs on TCX links
/// ([`super::hook::HookSpec::name`] by hash, one per line: `<hash> <name>`;
/// a link names only its program, `wl_i_<hash>`), so that a daemon that
/// starts while they are in place knows what they do (the MSS of a tunnel
/// it takes over, the VLANs a breakout diverts, the status). A name is a
/// function of the spec as its hash is, so an entry never goes wrong; one
/// missing only says less. In the runtime directory of the service: gone
/// with a stop, as the links (the tests: next to their pins).
pub fn names_file() -> PathBuf {
    match DIR.lock().unwrap_or_else(PoisonError::into_inner).as_ref() {
        Some(dir) => std::env::temp_dir().join(format!(
            "{}.names",
            dir.file_name().unwrap_or_default().to_string_lossy()
        )),
        None => PathBuf::from(NAMES_FILE),
    }
}

/// [`names_file`] of the daemon.
pub const NAMES_FILE: &str = "/run/wanderlan/tcx-names";

/// The names in the file `path` (none where there is none).
pub fn read_names(path: &Path) -> std::collections::BTreeMap<u32, String> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter_map(|line| {
            let (hash, name) = line.split_once(' ')?;
            let hash = u32::from_str_radix(hash, 16).ok()?;
            // (Only a name of that hash.)
            super::hook::parse_name(name)
                .is_some_and(|n| n.hash == hash)
                .then(|| (hash, name.to_string()))
        })
        .collect()
}

/// Writes `names` to the file `path` (through a file next to it, renamed);
/// a failure only costs the names after a restart.
pub fn write_names(path: &Path, names: &std::collections::BTreeMap<u32, String>) {
    let text: String = names
        .iter()
        .map(|(hash, name)| format!("{hash:08x} {name}\n"))
        .collect();
    let tmp = path.with_extension("new");
    if let Err(e) = std::fs::write(&tmp, text).and_then(|()| std::fs::rename(&tmp, path)) {
        tracing::debug!("cannot write {}: {e}", path.display());
    }
}

/// At the start of the daemon (with the capabilities it loads programs
/// with): decides the way of the programs, `force` is [`TCX_ENV`]. Once per
/// process.
pub fn start(force: Option<&str>) -> &'static BpfAttach {
    DECIDED.get_or_init(|| decide(force, &dir(), probe))
}

/// The way and why (see [`start`]), with `probe` on the directory `dir`.
fn decide(
    force: Option<&str>,
    dir: &Path,
    probe: impl Fn(&Path) -> Result<(), String>,
) -> BpfAttach {
    let cls = |why: String| BpfAttach { tcx: false, why };
    let wanted = match force.map(|f| f.trim().to_ascii_lowercase()).as_deref() {
        None | Some("") => DEFAULT_TCX,
        Some("tcx") => true,
        Some("cls_bpf" | "cls-bpf" | "tc") => false,
        Some(other) => {
            tracing::warn!("{TCX_ENV}={other} is neither tcx nor cls_bpf; taken as unset");
            DEFAULT_TCX
        }
    };
    if !wanted {
        return cls(match force {
            Some(f) if !f.trim().is_empty() => format!("{TCX_ENV}={}", f.trim()),
            _ => format!("the default (TCX with {TCX_ENV}=tcx)"),
        });
    }
    match probe(dir) {
        Ok(()) => BpfAttach {
            tcx: true,
            why: format!(
                "the kernel has TCX; the links are pinned in {}",
                dir.display()
            ),
        },
        Err(why) => cls(why),
    }
}

/// Whether this kernel has TCX at all (a query of the loopback interface):
/// `Err` says why not.
pub fn kernel_has_tcx() -> Result<(), String> {
    match query(lo(), Direction::Ingress) {
        Ok(_) => Ok(()),
        Err(e) if e.raw_os_error() == Some(libc::EINVAL) => {
            Err("the kernel has no TCX (Linux 6.6 and later have it)".into())
        }
        Err(e) => Err(format!("cannot ask the kernel for TCX: {e}")),
    }
}

/// The index of the loopback interface (1 in every network namespace).
fn lo() -> u32 {
    let name = c"lo";
    // SAFETY: a C string that lives for the call.
    #[allow(unsafe_code)]
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    if index == 0 { 1 } else { index }
}

/// Whether the programs can hang on TCX links pinned in `dir`: the kernel
/// has TCX, `dir` is in a BPF file system (made where it is not there), and
/// a link of the smallest program on the loopback interface can be made,
/// pinned there, opened again and is what it should be. Nothing of it stays.
/// `Err` says why not.
pub fn probe(dir: &Path) -> Result<(), String> {
    kernel_has_tcx()?;
    let parent = dir.parent().unwrap_or(Path::new("/"));
    if !is_bpffs(parent) && !is_bpffs(dir) {
        return Err(format!(
            "no BPF file system is mounted at {} (where the links are pinned)",
            parent.display()
        ));
    }
    make_dir(dir)?;
    let prog = super::bpf::probe_program().map_err(|e| format!("TCX probe: {e}"))?;
    let lo = lo();
    let link = link_create(lo, Direction::Ingress, prog.as_fd(), None)
        .map_err(|e| format!("cannot attach a TCX link: {e}"))?;
    let at = dir.join("probe");
    let _ = unpin(&at);
    let checked = (|| {
        pin(link.as_fd(), &at).map_err(|e| format!("cannot pin in {}: {e}", dir.display()))?;
        let again = get(&at).map_err(|e| format!("cannot open a pin in {}: {e}", dir.display()))?;
        let info = link_info(again.as_fd()).map_err(|e| format!("TCX link info: {e}"))?;
        if !info.is_of(lo, Direction::Ingress) {
            return Err(format!(
                "the kernel says odd things of a TCX link: {info:?}"
            ));
        }
        Ok(())
    })();
    let _ = unpin(&at);
    let _ = link_detach(link.as_fd());
    checked
}

/// Makes the directory of the pins (only for the owner), where it is not
/// there.
pub fn make_dir(dir: &Path) -> Result<(), String> {
    use std::os::unix::fs::DirBuilderExt as _;
    match std::fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(format!("cannot make {}: {e}", dir.display())),
    }
}

// --- The pins of the programs of wanderlan ----------------------------------

/// The pin of the link of the program of interface `index` in `direction`.
pub fn link_path(dir: &Path, index: u32, direction: Direction) -> PathBuf {
    dir.join(format!("{index}-{}", dir_char(direction)))
}

/// The pin of its program.
pub fn prog_path(dir: &Path, index: u32, direction: Direction) -> PathBuf {
    dir.join(format!("{index}-{}-prog", dir_char(direction)))
}

/// The interface and direction of the pin of a link, by its name.
fn parse_pin(name: &str) -> Option<(u32, Direction)> {
    let (index, d) = name.split_once('-')?;
    let direction = match d {
        "i" => Direction::Ingress,
        "e" => Direction::Egress,
        _ => return None,
    };
    Some((index.parse().ok()?, direction))
}

/// A program of wanderlan on a TCX link, as its pins tell it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pinned {
    /// The interface.
    pub index: u32,
    /// The direction.
    pub direction: Direction,
    /// The link.
    pub link: LinkInfo,
    /// The id and name of the program in it, where its pin says it (`None`:
    /// the pin of the program is missing or holds another one, so it is not
    /// known).
    pub prog: Option<(u32, String)>,
}

/// The interface or the link is gone (an error of the kernel for it:
/// `ENODEV`, `ENXIO`, `ENOLINK`).
pub fn gone(e: &std::io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::ENODEV | libc::ENXIO | libc::ENOLINK)
    )
}

/// What the pin of a link is ([`verdict`]).
#[derive(Debug)]
enum Verdict {
    /// The link of the program of wanderlan there.
    Ours(LinkInfo),
    /// Stale: its link is gone or detached (its interface went).
    Stale,
    /// Not known as ours: left alone, why.
    Left(std::io::Error),
}

/// What the pin of a link of interface `index` in `direction` is, by what
/// the kernel says of the link (`info`) and the links this network
/// namespace lists on that hook (`listed`, asked only where it matters). A
/// pin is stale only where its link is gone or detached. One alive is ours
/// only where it is listed here; any other may be that of a daemon in
/// another network namespace that pins into the same BPF file system (the
/// same name, the index of its own interface), or cannot be checked now
/// (the query failed): left alone.
fn verdict(
    index: u32,
    direction: Direction,
    info: std::io::Result<LinkInfo>,
    listed: impl FnOnce() -> std::io::Result<Vec<u32>>,
) -> Verdict {
    let info = match info {
        Ok(info) => info,
        Err(e) if gone(&e) || e.raw_os_error() == Some(libc::ENOENT) => return Verdict::Stale,
        Err(e) => return Verdict::Left(e),
    };
    if info.kind == BPF_LINK_TYPE_TCX && info.ifindex == 0 {
        return Verdict::Stale;
    }
    if !info.is_of(index, direction) {
        return Verdict::Left(std::io::Error::other(format!(
            "not a TCX link of interface {index} for {} frames ({info:?})",
            direction.frames()
        )));
    }
    match listed() {
        Ok(links) if links.contains(&info.id) => Verdict::Ours(info),
        Ok(_) => Verdict::Left(std::io::Error::other(format!(
            "this network namespace does not list its link {} on interface {index}",
            info.id
        ))),
        Err(e) => Verdict::Left(e),
    }
}

/// The link pinned for an interface and direction ([`open_link`]).
#[derive(Debug)]
enum Found {
    /// None there (a stale pin is removed where `clean`).
    None,
    /// The link of the program of wanderlan there.
    Ours(OwnedFd, LinkInfo),
    /// A pin left alone, why (see [`verdict`]).
    Left(std::io::Error),
}

/// The link pinned for interface `index` in `direction` ([`verdict`]).
/// Stale pins are removed where `clean`, which releases their link.
fn open_link(dir: &Path, index: u32, direction: Direction, clean: bool) -> std::io::Result<Found> {
    let at = link_path(dir, index, direction);
    let link = match get(&at) {
        Ok(link) => link,
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {
            // (Its program alone: nothing to keep.)
            if clean {
                unpin(&prog_path(dir, index, direction))?;
            }
            return Ok(Found::None);
        }
        Err(e) => return Err(e),
    };
    let listed = || query(index, direction).map(|(_, links)| links);
    match verdict(index, direction, link_info(link.as_fd()), listed) {
        Verdict::Ours(info) => Ok(Found::Ours(link, info)),
        Verdict::Stale => {
            if clean {
                tracing::debug!("TCX: the pin {} is stale, removed", at.display());
                unpin(&at)?;
                unpin(&prog_path(dir, index, direction))?;
            }
            Ok(Found::None)
        }
        Verdict::Left(why) => {
            tracing::debug!("TCX: the pin {} is left alone: {why}", at.display());
            Ok(Found::Left(why))
        }
    }
}

/// The program of the link `link` of interface `index` in `direction`, as
/// its pin tells it, where it is the one in the link.
fn pinned_prog(
    dir: &Path,
    index: u32,
    direction: Direction,
    link: &LinkInfo,
) -> Option<(u32, String)> {
    get(&prog_path(dir, index, direction))
        .and_then(|p| prog_info(p.as_fd()))
        .ok()
        .filter(|(id, _)| *id == link.prog_id)
}

/// The programs of wanderlan on TCX links, as the pins in `dir` tell them
/// (none where there is no such directory). Where `clean`, stale pins are
/// removed on the way (see [`open_link`]); the reconcile and the cleanup
/// do, the status only reads.
pub fn pinned(dir: &Path, clean: bool) -> Result<Vec<Pinned>, String> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("read {}: {e}", dir.display())),
    };
    let mut places = std::collections::BTreeSet::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let link = name.strip_suffix("-prog").unwrap_or(&name);
        match parse_pin(link) {
            Some(place) => {
                places.insert(place);
            }
            // What a probe that did not finish left.
            None if clean && name == "probe" => {
                let _ = unpin(&entry.path());
            }
            None => {}
        }
    }
    let mut out = Vec::new();
    for (index, direction) in places {
        let fail = |e: std::io::Error| format!("read the TCX pins of interface {index}: {e}");
        let Found::Ours(_, link) = open_link(dir, index, direction, clean).map_err(fail)? else {
            continue;
        };
        let prog = pinned_prog(dir, index, direction, &link);
        out.push(Pinned {
            index,
            direction,
            link,
            prog,
        });
    }
    Ok(out)
}

/// The pinned link of interface `index` in `direction`, where there is one
/// (see [`open_link`]; only read).
pub fn pinned_one(dir: &Path, index: u32, direction: Direction) -> Option<Pinned> {
    let Ok(Found::Ours(_, link)) = open_link(dir, index, direction, false) else {
        return None;
    };
    let prog = pinned_prog(dir, index, direction, &link);
    Some(Pinned {
        index,
        direction,
        link,
        prog,
    })
}

/// Puts the program `prog` on interface `index` in `direction` through a
/// TCX link pinned in `dir`: into the link there (`BPF_LINK_UPDATE`, with
/// the pinned program as the old one where it is the one in place), or a
/// new link (last on the hook), pinned. Then the pin of the program (where
/// that fails, the program is in place all the same: a warning). A pin
/// there that is not ours ([`verdict`]) is in the way: an error.
pub fn set(
    dir: &Path,
    index: u32,
    direction: Direction,
    prog: BorrowedFd<'_>,
) -> std::io::Result<()> {
    make_dir(dir).map_err(std::io::Error::other)?;
    let at = prog_path(dir, index, direction);
    match open_link(dir, index, direction, true)? {
        Found::Ours(link, info) => {
            let old = get(&at)
                .ok()
                .filter(|p| prog_info(p.as_fd()).is_ok_and(|(id, _)| id == info.prog_id));
            link_update(link.as_fd(), prog, old.as_ref().map(|p| p.as_fd()))?;
        }
        Found::None => {
            let link = link_create(index, direction, prog, None)?;
            // (Not pinned, it goes with its descriptor.)
            pin(link.as_fd(), &link_path(dir, index, direction))?;
        }
        // (The interface is not there in this network namespace.)
        Found::Left(why) if gone(&why) => return Err(why),
        Found::Left(why) => {
            return Err(std::io::Error::other(format!(
                "the pin {} is not one of wanderlan in this network namespace ({why}): \
                 of a daemon in another network namespace on the same BPF file system, \
                 or of something else; left alone",
                link_path(dir, index, direction).display()
            )));
        }
    }
    // (Without it the program is not known: the next look puts it there
    // again.)
    if let Err(e) = unpin(&at).and_then(|()| pin(prog, &at)) {
        tracing::warn!(
            "TCX: the program on interface {index} for {} frames is in place, but its pin {} failed: {e}",
            direction.frames(),
            at.display()
        );
    }
    Ok(())
}

/// Removes the program of wanderlan on interface `index` in `direction`
/// from TCX: its link is detached (also while something else still holds
/// it), its pins go. One that is not there is no error, nor a pin that is
/// not ours ([`verdict`]): left alone.
pub fn remove(dir: &Path, index: u32, direction: Direction) -> std::io::Result<()> {
    // (A stale pin goes on the way.)
    if let Found::Ours(link, _) = open_link(dir, index, direction, true)? {
        link_detach(link.as_fd())?;
        unpin(&link_path(dir, index, direction))?;
        unpin(&prog_path(dir, index, direction))?;
    }
    Ok(())
}

/// Removes the pins in `dir` that are ours or stale (detaching the links of
/// wanderlan; those of a daemon in another network namespace stay, see
/// [`verdict`]), then the directory where it is empty and `rmdir`: what
/// `wanderland --cleanup` leaves of TCX is nothing. The number of programs
/// removed.
pub fn clear(dir: &Path, rmdir: bool) -> Result<usize, String> {
    let mut removed = 0;
    for pinned in pinned(dir, true)? {
        remove(dir, pinned.index, pinned.direction)
            .map_err(|e| format!("remove the TCX link of interface {}: {e}", pinned.index))?;
        removed += 1;
    }
    let _ = std::fs::remove_file(names_file());
    if rmdir {
        let mut result = std::fs::remove_dir(dir);
        // Busy: a mount point in this mount namespace, the directory bound
        // onto itself (`ReadWritePaths=` of the unit, which systemd also
        // sets up in the namespace it runs the cleanup in, `ExecStopPost=+`).
        // Detached here (it is ours, and the namespace too), it goes.
        if result
            .as_ref()
            .is_err_and(|e| e.raw_os_error() == Some(libc::EBUSY))
            && detach_mount(dir)
        {
            result = std::fs::remove_dir(dir);
        }
        match result {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            // (Not empty: pins of something else; in the namespace of the
            // service, read-only around it or busy: the cleanup after it
            // removes it.)
            Err(e) => tracing::debug!("{} stays: {e}", dir.display()),
        }
    }
    Ok(removed)
}

/// Detaches a mount at `dir` in this mount namespace (lazily); true if
/// there was one (it needs `CAP_SYS_ADMIN`: the cleanup has it, the daemon
/// not).
#[allow(unsafe_code)]
fn detach_mount(dir: &Path) -> bool {
    let Ok(path) = c_path(dir) else {
        return false;
    };
    // SAFETY: a C string that lives for the call.
    unsafe { libc::umount2(path.as_ptr(), libc::MNT_DETACH) == 0 }
}

/// A program a daemon puts in place for a while (the counter of a speed
/// test, the marker and the DHCP watch of the switch check) on a TCX link
/// of interface `index` in `direction`: before the link of the program of
/// wanderlan there (pinned in [`dir`]), first where there is none. Not
/// pinned: it goes when the descriptor is closed, or [`link_detach`].
pub fn attach_before_main(
    index: u32,
    direction: Direction,
    prog: BorrowedFd<'_>,
) -> std::io::Result<OwnedFd> {
    let main = match open_link(&dir(), index, direction, false) {
        Ok(Found::Ours(link, _)) => Some(link),
        _ => None,
    };
    link_create(
        index,
        direction,
        prog,
        Some(main.as_ref().map(|link| link.as_fd())),
    )
}

/// True if the link `link` is still attached to an interface.
pub fn attached(link: BorrowedFd<'_>) -> bool {
    link_info(link).is_ok_and(|i| i.ifindex != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_pins_are_named_by_interface_and_direction() {
        let dir = Path::new("/sys/fs/bpf/wanderlan");
        assert_eq!(
            link_path(dir, 7, Direction::Ingress),
            Path::new("/sys/fs/bpf/wanderlan/7-i")
        );
        assert_eq!(
            prog_path(dir, 12, Direction::Egress),
            Path::new("/sys/fs/bpf/wanderlan/12-e-prog")
        );
        assert_eq!(parse_pin("7-i"), Some((7, Direction::Ingress)));
        assert_eq!(parse_pin("12-e"), Some((12, Direction::Egress)));
        assert_eq!(parse_pin("12-e-prog"), None);
        assert_eq!(parse_pin("probe"), None);
        assert_eq!(parse_pin("x-i"), None);
        // (No dots: the BPF file system refuses them.)
        assert!(!link_path(dir, 1, Direction::Egress).to_string_lossy()[22..].contains('.'));
    }

    /// A pin is stale only where its link is gone or detached; an alive one
    /// not listed here (a daemon in another network namespace on the same
    /// BPF file system) or not checked is left alone.
    #[test]
    fn only_the_pin_of_a_link_gone_is_stale() {
        let link = LinkInfo {
            kind: BPF_LINK_TYPE_TCX,
            id: 9,
            prog_id: 4,
            ifindex: 7,
            attach_type: BPF_TCX_INGRESS,
        };
        let ingress = Direction::Ingress;
        let here = |links: Vec<u32>| move || Ok(links);
        let not_asked = || -> std::io::Result<Vec<u32>> { panic!("asked") };
        fn errno<T>(e: i32) -> std::io::Result<T> {
            Err(std::io::Error::from_raw_os_error(e))
        }
        assert!(matches!(
            verdict(7, ingress, Ok(link), here(vec![3, 9])),
            Verdict::Ours(l) if l == link
        ));
        let detached = LinkInfo { ifindex: 0, ..link };
        assert!(matches!(
            verdict(7, ingress, Ok(detached), not_asked),
            Verdict::Stale
        ));
        assert!(matches!(
            verdict(7, ingress, errno(libc::ENOENT), not_asked),
            Verdict::Stale
        ));
        for left in [
            verdict(7, ingress, Ok(link), here(vec![3])),
            verdict(7, ingress, Ok(link), || errno(libc::ENOSPC)),
            verdict(8, ingress, Ok(link), not_asked),
            verdict(7, Direction::Egress, Ok(link), not_asked),
            verdict(7, ingress, errno(libc::EPERM), not_asked),
        ] {
            assert!(matches!(left, Verdict::Left(_)), "{left:?}");
        }
    }

    #[test]
    fn the_way_follows_the_setting_and_the_probe() {
        let dir = Path::new("/nonexistent/wanderlan");
        let ok = |_: &Path| Ok(());
        let no = |_: &Path| Err("the kernel has no TCX (Linux 6.6 and later have it)".to_string());
        assert!(decide(None, dir, ok).tcx == DEFAULT_TCX);
        assert!(decide(Some("tcx"), dir, ok).tcx);
        let off = decide(Some("cls_bpf"), dir, ok);
        assert!(!off.tcx);
        assert_eq!(off.why, "WANDERLAN_BPF_ATTACH=cls_bpf");
        let refused = decide(Some("tcx"), dir, no);
        assert!(!refused.tcx);
        assert!(refused.why.contains("no TCX"), "{}", refused.why);
        assert!(decide(Some("TCX "), dir, ok).tcx);
        assert_eq!(decide(Some("bogus"), dir, ok).tcx, DEFAULT_TCX);
    }
}
