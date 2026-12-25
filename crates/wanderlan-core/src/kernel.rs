//! What wanderlan needs from the kernel, and what a kernel has
//! (`wanderlan kernel`): the modules, loaded, built in, loadable or
//! missing, and what follows from them for each function of wanderlan.
//!
//! It reads only files: `/proc/modules`, `/sys/module`, the lists of
//! `/lib/modules/<release>` and, if there is one, the kernel configuration
//! (`/boot/config-<release>` or `/proc/config.gz`). It needs no root and no
//! daemon, so a box can be checked before it is set up. As root,
//! `wanderlan kernel` also loads the small BPF program with which the
//! daemon decides how its programs get at the frames ([`access`]). Its
//! hints name what else on the box gets in wanderlan's way (a dhcpcd that
//! would ask for addresses on wanderlan's interfaces).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// The first kernel wanderlan runs on (major, minor): the kernel counts,
/// not the distribution. The package refuses an update on a box that runs
/// an older one (`packaging/debian/preinst`, which has these three too).
pub const KERNEL_MIN: (u32, u32) = (6, 12);

/// The last version of wanderlan for Linux 6.6 to 6.11, and the one for
/// kernels before; both stay in the APT repository (`scripts/apt-repo.sh`).
pub const LAST_FOR_6_6: &str = "1.5.3";
pub const LAST_FOR_OLDER: &str = "1.3.31";

/// The name of the function [`version`] tells about.
pub const VERSION: &str = "Kernel version";

/// Whether the kernel under `root` (normally `/`) is [`KERNEL_MIN`] or
/// later, and what to do where it is not. Unknown for a release without
/// numbers.
fn version(root: &Path) -> Function {
    let release = release(root);
    let (major, minor) = KERNEL_MIN;
    let (verdict, text) = match version_of(&release) {
        Some(v) if v >= KERNEL_MIN => {
            (Verdict::Ok, format!("{release} ({major}.{minor} or later)"))
        }
        Some(v) => {
            let last = if v >= (6, 6) {
                LAST_FOR_6_6
            } else {
                LAST_FOR_OLDER
            };
            let newer = newer_installed(root).map_or_else(
                || "install a newer kernel and reboot".to_string(),
                |k| format!("reboot into {k}, which is installed"),
            );
            (
                Verdict::Missing,
                format!(
                    "wanderlan needs Linux {major}.{minor} or later, this box runs {release}: {newer}, or go back to wanderlan {last}, the last version for this kernel (`sudo apt install wanderlan={last}`, then `sudo apt-mark hold wanderlan`)"
                ),
            )
        }
        None => (
            Verdict::Unknown,
            format!("\"{release}\" says no version ({major}.{minor} or later is needed)"),
        ),
    };
    Function {
        name: VERSION.into(),
        required: true,
        verdict,
        text,
    }
}

/// The newest kernel under `root` that is installed and
/// [`KERNEL_MIN`] or later (`modules.builtin` is of the kernel's own
/// package: it goes with it).
fn newer_installed(root: &Path) -> Option<String> {
    let numbers = |release: &str| -> Vec<u32> {
        release
            .split(|c: char| !c.is_ascii_digit())
            .map_while(|n| n.parse().ok())
            .collect()
    };
    std::fs::read_dir(root.join("lib/modules"))
        .ok()?
        .flatten()
        .filter(|d| d.path().join("modules.builtin").exists())
        .map(|d| d.file_name().to_string_lossy().into_owned())
        .filter(|k| version_of(k).is_some_and(|v| v >= KERNEL_MIN))
        .max_by_key(|k| numbers(k))
}

/// Why wanderlan does not run on the running kernel where that is older
/// than [`KERNEL_MIN`], and what to do about it. (As the unit found it with
/// full rights, [`REPORT_PATH`]: the daemon sees no `/lib/modules`.)
pub fn too_old() -> Option<String> {
    let function = std::fs::read_to_string(REPORT_PATH)
        .ok()
        .and_then(|text| serde_json::from_str::<Report>(&text).ok())
        .and_then(|r| r.functions.into_iter().find(|f| f.name == VERSION))
        .unwrap_or_else(|| version(Path::new("/")));
    (function.verdict == Verdict::Missing).then_some(function.text)
}

/// The release of the kernel under `root` (`uname -r`).
pub(crate) fn release(root: &Path) -> String {
    std::fs::read_to_string(root.join("proc/sys/kernel/osrelease"))
        .unwrap_or_default()
        .trim()
        .to_string()
}

/// The version of the running kernel (major, minor).
pub fn running() -> Option<(u32, u32)> {
    version_of(&release(Path::new("/")))
}

/// The name of the function [`access`] tells about.
pub const ACCESS: &str = "Direct packet access";

/// How the BPF programs of the daemon will get at the frames on this
/// kernel (see [`crate::sys::caps`]): the daemon's probe, in a thread with
/// its capabilities. Unknown where this process may not load BPF programs
/// (no root).
pub fn access() -> Function {
    use crate::sys::{bpf, caps};
    let probe = |c: u64| {
        caps::with_caps(c, || {
            (bpf::probe().map_err(|e| e.message), bpf::probe_direct())
        })
    };
    let unknown = |why: String| {
        (
            Verdict::Unknown,
            format!(
                "not checked: {why} (the service decides at its start, see `wanderlan status`)"
            ),
        )
    };
    let (verdict, text) = match probe(caps::SERVICE) {
        Err(e) | Ok((Err(e), _)) => unknown(e),
        Ok((Ok(()), Ok(()))) => (
            Verdict::Ok,
            "the BPF programs read the frames directly and write them through helpers".into(),
        ),
        Ok((Ok(()), Err(without))) => (
            Verdict::Fallback,
            format!(
                "through helpers: without CAP_PERFMON the kernel refuses direct access, and with it the verifier would leave out its hardening against Spectre ({without})"
            ),
        ),
    };
    Function {
        name: ACCESS.into(),
        required: false,
        verdict,
        text,
    }
}

/// The name of the function [`tcx`] tells about.
pub const TCX: &str = "TCX links";

/// Where the BPF programs of the daemon will hang on this kernel (see
/// [`crate::sys::tcx`]): the daemon's probe, in a thread with its
/// capabilities (a link of the smallest program on the loopback interface,
/// pinned in [`crate::sys::tcx::PIN_DIR`], opened again, removed; the
/// directory too where the probe made it). Unknown where this process may
/// not load BPF programs (no root).
pub fn tcx() -> Function {
    use crate::sys::{caps, tcx};
    let dir = Path::new(tcx::PIN_DIR);
    let existed = dir.exists();
    let probe = caps::with_caps(caps::SERVICE, || tcx::probe(dir));
    if !existed {
        let _ = std::fs::remove_dir(dir);
    }
    let setting = if tcx::DEFAULT_TCX {
        String::new()
    } else {
        format!(" with {}=tcx (the default is cls_bpf)", tcx::TCX_ENV)
    };
    let unknown = |e: String| {
        (
            Verdict::Unknown,
            format!("not checked: {e} (the service decides at its start, see `wanderlan status`)"),
        )
    };
    let (verdict, text) = match probe {
        Err(e) => unknown(e),
        Ok(Ok(())) => (
            Verdict::Ok,
            format!(
                "the BPF programs hang on TCX links{setting}, pinned in {}",
                tcx::PIN_DIR
            ),
        ),
        Ok(Err(e)) if !is_root() => unknown(e),
        Ok(Err(why)) => (
            Verdict::Fallback,
            format!("the BPF programs hang on filters of cls_bpf: {why}"),
        ),
    };
    Function {
        name: TCX.into(),
        required: false,
        verdict,
        text,
    }
}

/// The name of the function [`pacer`] tells about.
pub const MEASURING: &str = "Measuring of the tunnels";

/// Whether the BPF programs of the tunnels can measure their TCP for the
/// pacer on this kernel ([`crate::sys::pace`], [`crate::sys::win`]): the
/// blocks of each direction alone, through helpers, with maps of their own,
/// loaded in a thread with the daemon's capabilities. Where the kernel
/// refuses them, the programs of the tunnels run without them
/// (`wanderlan status` says it). Unknown where this process may not load
/// BPF programs (no root).
pub fn pacer() -> Function {
    use crate::sys::hook::HookSpec;
    use crate::sys::tc::Direction;
    use crate::sys::{bpf, caps, hookgen, pacer};
    // Not checked (Err), or why the programs of the tunnels would run
    // without the blocks (Ok(Err)).
    let load = || -> Result<Result<(), String>, String> {
        bpf::probe().map_err(|e| e.message)?;
        let maps = match pacer::KernelMaps::create() {
            Ok(maps) => maps,
            Err(e) => return Ok(Err(format!("{}: {e}", pacer::NO_MAPS))),
        };
        for direction in [Direction::Egress, Direction::Ingress] {
            let maps = hookgen::Maps {
                pacer: Some(maps.fds()),
                ..hookgen::Maps::default()
            };
            if let Err(e) = hookgen::load(&HookSpec::measuring(direction), maps) {
                let why = e.message.strip_prefix("load the BPF program: ");
                let why = why.unwrap_or(&e.message);
                return Ok(Err(format!("the kernel refuses it ({why})")));
            }
        }
        Ok(Ok(()))
    };
    let (verdict, text) = match caps::with_caps(caps::SERVICE, load) {
        Err(e) | Ok(Err(e)) => (
            Verdict::Unknown,
            format!("not checked: {e} (see `wanderlan status`)"),
        ),
        Ok(Ok(Ok(()))) => (
            Verdict::Ok,
            "the BPF programs of the tunnels measure and steer their TCP for the pacer".into(),
        ),
        Ok(Ok(Err(why))) => (
            Verdict::Missing,
            format!("{why}; the BPF programs of the tunnels run without it"),
        ),
    };
    Function {
        name: MEASURING.into(),
        required: false,
        verdict,
        text,
    }
}

/// True if this process runs as root.
#[allow(unsafe_code)]
fn is_root() -> bool {
    // SAFETY: no arguments, cannot fail.
    unsafe { libc::geteuid() == 0 }
}

use serde::{Deserialize, Serialize};

/// Whether the kernel has a module.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Have {
    /// Loaded now.
    Loaded,
    /// Part of the kernel.
    BuiltIn,
    /// There to be loaded (the service loads it, or the kernel by itself).
    Loadable,
    /// Not there.
    Missing,
    /// Not loaded, and this kernel has no list of its modules to tell.
    Unknown,
}

impl Have {
    /// True if the kernel has it (or can load it).
    pub fn ok(self) -> bool {
        matches!(self, Self::Loaded | Self::BuiltIn | Self::Loadable)
    }

    /// As shown.
    pub fn label(self) -> &'static str {
        match self {
            Self::Loaded => "loaded",
            Self::BuiltIn => "built in",
            Self::Loadable => "loadable",
            Self::Missing => "missing",
            Self::Unknown => "unknown",
        }
    }
}

/// The modules wanderlan uses, with their kernel options.
pub const MODULES: &[(&str, &str)] = &[
    ("bridge", "BRIDGE"),
    ("vxlan", "VXLAN"),
    ("veth", "VETH"),
    ("sch_ingress", "NET_SCH_INGRESS"),
    ("cls_bpf", "NET_CLS_BPF"),
    ("nf_tables", "NF_TABLES"),
    ("nft_ct", "NFT_CT"),
    ("nf_conntrack", "NF_CONNTRACK"),
    ("nf_nat", "NF_NAT"),
    ("nft_chain_nat", "NFT_NAT"),
    ("nft_nat", "NFT_NAT"),
    ("nft_masq", "NFT_MASQ"),
    ("nft_fib_inet", "NFT_FIB_INET"),
    ("nft_fib_ipv4", "NFT_FIB_IPV4"),
    ("nft_fib_ipv6", "NFT_FIB_IPV6"),
    ("nf_flow_table", "NF_FLOW_TABLE"),
    ("nf_flow_table_inet", "NF_FLOW_TABLE_INET"),
    ("nft_flow_offload", "NFT_FLOW_OFFLOAD"),
    ("sch_cake", "NET_SCH_CAKE"),
    ("sch_fq", "NET_SCH_FQ"),
    ("wireguard", "WIREGUARD"),
    ("tcp_bbr", "TCP_CONG_BBR"),
    ("nft_reject_ipv4", "NFT_REJECT_IPV4"),
    ("nft_reject_inet", "NFT_REJECT_INET"),
    ("nft_log", "NFT_LOG"),
    ("nfnetlink_log", "NETFILTER_NETLINK_LOG"),
    ("nft_queue", "NFT_QUEUE"),
    ("nfnetlink_queue", "NETFILTER_NETLINK_QUEUE"),
    ("nft_limit", "NFT_LIMIT"),
    ("nf_conntrack_netlink", "NF_CT_NETLINK"),
    ("inet_diag", "INET_DIAG"),
    ("tcp_diag", "INET_TCP_DIAG"),
    ("udp_diag", "INET_UDP_DIAG"),
    ("mptcp_diag", "INET_MPTCP_DIAG"),
];

/// The function of the shapers (`shape`): only of use where the setting is
/// on, so the daemon names it missing only then.
pub const SHAPER: &str = "Shaper of the tunnels";

/// The function of the breakout check (`check` of a breakout): only of use
/// where a breakout has it.
pub const CHECK: &str = "Breakout check";

/// The function of strict mode of the breakout check (`check_mode =
/// "strict"`): without it a strict breakout stays in the tunnel, which its
/// status says, so the daemon does not warn of it.
pub const STRICT_CHECK: &str = "Strict breakout check";

/// The function of the pacing of the tunnels (fq as their root qdisc,
/// which the pacer of a tunnel asks for while its law acts, in a LAN
/// after a loss over its budget):
/// without it the pacer sets the windows only, so the daemon does not warn
/// of it (the status says it).
pub const PACER: &str = "Pacing of the tunnels";

/// The function of the fast path of the local breakout
/// (`breakout_fastpath`): the breakout works without it, so the daemon does
/// not warn of it (its status says it).
pub const FASTPATH: &str = "Fast path of the local breakout";

/// The function of the encrypted tunnels (`encrypted` in the network):
/// only of use where this site has encrypted tunnels, so the daemon names
/// it missing only then.
pub const WIREGUARD: &str = "Encrypted tunnels (WireGuard)";

/// The function of BBR for the TCP of the box (`tcp_congestion`): without
/// it the box keeps its own, so the daemon does not warn of it (its status
/// says it).
pub const BBR: &str = "BBR for the TCP of the box";

/// The function of the lane relay ([`crate::relay`], [`lane_relay`]):
/// without it the TCP through the encrypted tunnels goes unsplit, and a
/// tunnel set at neither end has one lane; the daemon says why once in its
/// log and at every encrypted tunnel, so it does not warn of it.
pub const LANE_RELAY: &str = "Lane relay";

/// The kernel from which on the daemon runs the lane relay (major, minor).
pub const LANE_RELAY_KERNEL: (u32, u32) = (6, 12);

/// Kernel options without a module of their own that wanderlan needs (the
/// last three for the lane relay).
const OPTIONS: &[&str] = &[
    "BRIDGE_VLAN_FILTERING",
    "BPF_SYSCALL",
    "MPTCP",
    "NET_NS",
    "INET_DIAG_DESTROY",
];

/// How well a kernel serves one function of wanderlan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// As wanderlan does it normally.
    Ok,
    /// Another way (said in the text).
    Fallback,
    /// Not possible here.
    Missing,
    /// Cannot be told.
    Unknown,
}

/// One function of wanderlan on this kernel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Function {
    /// What it is.
    pub name: String,
    /// Without it wanderlan does not run (else only that function is gone).
    pub required: bool,
    /// How well.
    pub verdict: Verdict,
    /// How, and what is missing.
    pub text: String,
}

/// What a kernel has for wanderlan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    /// `uname -r`.
    pub release: String,
    /// The modules of [`MODULES`].
    pub modules: Vec<(String, Have)>,
    /// The options of the kernel configuration that were checked (`y`,
    /// `m`, `n`), if it was found.
    pub options: BTreeMap<String, String>,
    /// Where the configuration came from, if it was found.
    pub config: Option<String>,
    /// The functions of wanderlan.
    pub functions: Vec<Function>,
    /// The BPF programs of wanderlan on the interfaces now (on TCX links
    /// and on filters; `wanderlan kernel` as root).
    #[serde(default)]
    pub programs: Vec<crate::api::BpfProgram>,
    /// What else on the box gets in wanderlan's way, and what to do about
    /// it (see [`dhcpcd_hint`]).
    #[serde(default)]
    pub hints: Vec<String>,
}

impl Report {
    /// True if every required function is there.
    pub fn runs(&self) -> bool {
        self.functions
            .iter()
            .all(|f| !f.required || f.verdict != Verdict::Missing)
    }

    /// The required functions that are missing.
    pub fn missing(&self) -> Vec<&Function> {
        self.functions
            .iter()
            .filter(|f| f.required && f.verdict == Verdict::Missing)
            .collect()
    }

    fn have(&self, module: &str) -> Have {
        self.modules
            .iter()
            .find(|(m, _)| m == module)
            .map_or(Have::Unknown, |(_, h)| *h)
    }
}

/// A module name as the kernel lists it (`-` and `_` are the same).
fn norm(name: &str) -> String {
    name.replace('-', "_")
}

/// The module of a path in `modules.builtin` / `modules.dep`
/// (`kernel/net/sched/act_vlan.ko.zst`).
fn module_of(path: &str) -> Option<String> {
    let file = path.trim().rsplit('/').next()?;
    let (name, _) = file.split_once(".ko")?;
    Some(norm(name))
}

/// The kernel configuration: from `/boot/config-<release>`, else from
/// `/proc/config.gz` (through `zcat`).
fn read_config(root: &Path, release: &str) -> Option<(String, String)> {
    let boot = root.join(format!("boot/config-{release}"));
    if let Ok(text) = std::fs::read_to_string(&boot) {
        return Some((format!("/boot/config-{release}"), text));
    }
    let gz = root.join("proc/config.gz");
    if !gz.exists() {
        return None;
    }
    let out = std::process::Command::new("zcat").arg(&gz).output().ok()?;
    out.status.success().then(|| {
        (
            "/proc/config.gz".to_string(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
        )
    })
}

/// The value of `CONFIG_<option>`: `y`, `m` or `n` (not set).
fn option(config: &str, name: &str) -> Option<String> {
    let set = format!("CONFIG_{name}=");
    let unset = format!("# CONFIG_{name} is not set");
    config.lines().find_map(|line| {
        if let Some(value) = line.strip_prefix(&set) {
            Some(value.trim().to_string())
        } else {
            (line.trim() == unset).then(|| "n".to_string())
        }
    })
}

/// The default TCP congestion control the kernel under `root` (normally
/// `/`) was built with (`CONFIG_DEFAULT_TCP_CONG`, e.g. `cubic`), where its
/// configuration can be read.
pub fn default_congestion(root: &Path) -> Option<String> {
    let (_, config) = read_config(root, &release(root))?;
    option(&config, "DEFAULT_TCP_CONG")
        .map(|value| value.trim_matches('"').to_string())
        .filter(|value| !value.is_empty())
}

/// Where the service unit leaves the report of `wanderlan kernel --json`,
/// made with full rights before the daemon starts (the daemon sees no
/// `/lib/modules`, `ProtectKernelModules`).
pub const REPORT_PATH: &str = "/run/wanderlan/kernel.json";

/// The report the unit left ([`REPORT_PATH`]), else what the daemon sees
/// itself.
pub fn report() -> Report {
    std::fs::read_to_string(REPORT_PATH)
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_else(|| check(Path::new("/")))
}

/// What the kernel under `root` (normally `/`) has.
pub fn check(root: &Path) -> Report {
    let release = release(root);
    let lines = |path: PathBuf| -> Option<Vec<String>> {
        std::fs::read_to_string(path)
            .ok()
            .map(|t| t.lines().map(str::to_string).collect())
    };
    let mut loaded: BTreeSet<String> = lines(root.join("proc/modules"))
        .unwrap_or_default()
        .iter()
        .filter_map(|l| l.split_whitespace().next().map(norm))
        .collect();
    if let Ok(dir) = std::fs::read_dir(root.join("sys/module")) {
        loaded.extend(
            dir.flatten()
                .map(|e| norm(&e.file_name().to_string_lossy())),
        );
    }
    let modules_dir = root.join("lib/modules").join(&release);
    let builtin: Option<BTreeSet<String>> = lines(modules_dir.join("modules.builtin"))
        .map(|l| l.iter().filter_map(|p| module_of(p)).collect());
    let loadable: Option<BTreeSet<String>> = lines(modules_dir.join("modules.dep")).map(|l| {
        l.iter()
            .filter_map(|line| line.split(':').next().and_then(module_of))
            .collect()
    });
    let config = read_config(root, &release);
    let options: BTreeMap<String, String> =
        config.as_ref().map_or_else(BTreeMap::new, |(_, text)| {
            MODULES
                .iter()
                .map(|(_, o)| *o)
                .chain(OPTIONS.iter().copied())
                .filter_map(|o| option(text, o).map(|v| (o.to_string(), v)))
                .collect()
        });
    let modules = MODULES
        .iter()
        .map(|(name, opt)| {
            let have = if loaded.contains(*name) {
                Have::Loaded
            } else if builtin.as_ref().is_some_and(|b| b.contains(*name)) {
                Have::BuiltIn
            } else if loadable.as_ref().is_some_and(|l| l.contains(*name)) {
                Have::Loadable
            } else {
                // The configuration may still tell.
                match options.get(*opt).map(String::as_str) {
                    Some("y") => Have::BuiltIn,
                    Some("n") => Have::Missing,
                    // Not in either list (with only one, it may be in the
                    // other).
                    _ if loadable.is_some() && builtin.is_some() => Have::Missing,
                    _ => Have::Unknown,
                }
            };
            ((*name).to_string(), have)
        })
        .collect();
    let mut report = Report {
        release,
        modules,
        options,
        config: config.map(|(from, _)| from),
        functions: Vec::new(),
        programs: Vec::new(),
        hints: dhcpcd_hint(root).into_iter().collect(),
    };
    report.functions = functions(&report);
    report.functions.insert(0, version(root));
    report
        .functions
        .push(lane_relay(&report, root, std::env::consts::ARCH));
    report
}

/// (6, 12) of `6.12.57+deb13-amd64`.
pub(crate) fn version_of(release: &str) -> Option<(u32, u32)> {
    let mut parts = release.trim().split('.');
    let mut number = || -> Option<u32> {
        let part = parts.next()?;
        let end = part
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(part.len());
        part[..end].parse().ok()
    };
    Some((number()?, number()?))
}

/// The architectures the lane relay runs on.
const RELAY_ARCHES: [&str; 2] = ["x86_64", "aarch64"];

/// The lane relay on the kernel under `root` for a daemon built for `arch`
/// ([`LANE_RELAY`]). Its gates: x86_64 or aarch64 (the architectures
/// wanderlan is built for and its programs were checked on),
/// [`LANE_RELAY_KERNEL`] or later,
/// MPTCP on (`net.mptcp.enabled`) with the kernel's path manager (not the
/// userspace one of `mptcpd`), network namespaces, veth and nftables (and,
/// at the start of the daemon, `CAP_SYS_ADMIN` for its namespace, which
/// the unit grants and no file shows). Where it runs, it does without:
/// `inet_diag` and `tcp_diag` (the subflows per lane in the status, the
/// closed sockets at the lane ports cleared after a restart, which
/// needs `CONFIG_INET_DIAG_DESTROY` too), `mptcp_diag` (`ss -M`),
/// `nft_reject_ipv4` (the join guard resets a join it refuses, else it
/// drops it).
fn lane_relay(report: &Report, root: &Path, arch: &str) -> Function {
    let read = |path: &str| {
        std::fs::read_to_string(root.join(path))
            .ok()
            .map(|t| t.trim().to_string())
    };
    let mut lacks: Vec<String> = Vec::new();
    let mut unknown: Vec<String> = Vec::new();
    let mut without: Vec<String> = Vec::new();
    if !RELAY_ARCHES.contains(&arch) {
        lacks.push(format!("{arch}: it runs on x86_64 and aarch64 only"));
    }
    let (major, minor) = LANE_RELAY_KERNEL;
    match version_of(&report.release) {
        Some(v) if v >= LANE_RELAY_KERNEL => {}
        Some((a, b)) => lacks.push(format!(
            "the kernel is {a}.{b}, it needs {major}.{minor} or later"
        )),
        None => unknown.push(format!("a kernel of {major}.{minor} or later")),
    }
    if option_off(report, "MPTCP") {
        lacks.push("MPTCP (CONFIG_MPTCP)".into());
    } else {
        match read("proc/sys/net/mptcp/enabled").as_deref() {
            Some("1") => {}
            Some(_) => lacks.push("MPTCP is off (net.mptcp.enabled = 0)".into()),
            None => lacks.push("MPTCP (CONFIG_MPTCP; no net.mptcp.enabled)".into()),
        }
    }
    let manager = read("proc/sys/net/mptcp/path_manager");
    match (manager.as_deref(), read("proc/sys/net/mptcp/pm_type").as_deref()) {
        (Some("kernel"), _) | (None, None | Some("0")) => {}
        (Some(other), _) => lacks.push(format!(
            "the MPTCP path manager is \"{other}\" (net.mptcp.path_manager), it needs the kernel's"
        )),
        (None, Some(_)) => lacks.push(
            "the MPTCP path manager is the userspace one (net.mptcp.pm_type), it needs the kernel's"
                .into(),
        ),
    }
    if option_off(report, "NET_NS") {
        lacks.push("network namespaces (CONFIG_NET_NS)".into());
    }
    match all(report, &["veth", "nf_tables"]) {
        (Verdict::Missing, gone) => lacks.extend(gone),
        (Verdict::Unknown, _) => unknown.push("veth and nf_tables".into()),
        _ => {}
    }
    if let (Verdict::Missing, gone) = all(report, &["inet_diag", "tcp_diag"]) {
        without.push(format!(
            "without {}: no subflows per lane in the status, and after a restart a lane takes up to a minute for its subflows",
            gone.join(" and ")
        ));
    } else if option_off(report, "INET_DIAG_DESTROY") {
        without.push(
            "without CONFIG_INET_DIAG_DESTROY: after a restart a lane takes up to a minute for its subflows"
                .into(),
        );
    }
    if all(report, &["mptcp_diag"]).0 == Verdict::Missing {
        without.push("without mptcp_diag: `ss -M` lists no MPTCP connections".into());
    }
    if all(report, &["nft_reject_ipv4"]).0 == Verdict::Missing {
        without.push(
            "without nft_reject_ipv4: the join guard drops a join it refuses instead of resetting it"
                .into(),
        );
    }
    let does = "a device's TCP connection through an encrypted tunnel rides one MPTCP connection over all its lanes";
    let (verdict, text) = if !lacks.is_empty() {
        (
            Verdict::Missing,
            format!(
                "{}: the TCP through the encrypted tunnels goes unsplit, and a tunnel set at neither end has one lane",
                lacks.join("; ")
            ),
        )
    } else if !unknown.is_empty() {
        (
            Verdict::Unknown,
            format!("{does}, given {}", unknown.join(" and ")),
        )
    } else if !without.is_empty() {
        (Verdict::Fallback, format!("{does}; {}", without.join("; ")))
    } else {
        (Verdict::Ok, does.to_string())
    };
    Function {
        name: LANE_RELAY.into(),
        required: false,
        verdict,
        text,
    }
}

/// Where a dhcpcd for every interface (not one started for a single
/// interface, as ifupdown does) keeps its PID: version 9 on, and before
/// (8 on Raspberry Pi OS 11).
const DHCPCD_PIDS: &[&str] = &["run/dhcpcd/pid", "run/dhcpcd.pid"];

/// The names of wanderlan's interfaces as globs of fnmatch(3), as dhcpcd
/// takes them (`denyinterfaces`; the same as `packaging/networkd`): the
/// bridges of further trunks (`wl-<trunk>`), the tunnels (`v`, the tag of
/// the network and the start of the peer's identity; `vx-<name>` towards a
/// peer of an older version), both ends of the breakouts and of the box
/// interfaces, the WireGuard devices of the encrypted tunnels (`wlg` and the
/// tag, and their lanes: a digit behind it) and the lane relay's veths
/// (`wlr<k>`). Not the bridge
/// of the default trunk (`br0`, or the name `bridge` in `local.toml` gives
/// it): the box's own address may live there (its trunk port's, moved to
/// the bridge), and dhcpcd leaves a bridge alone unless it is named in its
/// configuration, as it is then on purpose.
fn interface_globs() -> Vec<String> {
    vec![
        format!("{}*", crate::desired::SEGMENT_PREFIX),
        format!(
            "v[a-z0-9]{}",
            "[a-z2-7]".repeat(crate::identity::IFNAME_PART_LEN)
        ),
        format!("{}*", crate::topology::TUNNEL_PREFIX),
        format!("{}[0-9]*", crate::breakout::ROUTER_PREFIX),
        format!("{}[0-9]*", crate::breakout::PORT_PREFIX),
        format!("{}[0-9]*", crate::boxif::HOST_PREFIX),
        format!("{}[0-9]*", crate::boxif::PORT_PREFIX),
        format!("{}[a-z0-9]", crate::topology::WIREGUARD_PREFIX),
        format!("{}[a-z0-9][1-3]", crate::topology::WIREGUARD_PREFIX),
        "wlr[0-9]*".to_string(),
    ]
}

/// A name of each kind of [`interface_globs`].
fn interface_samples() -> Vec<String> {
    let (router, port) = crate::breakout::names(1, 10);
    vec![
        crate::desired::bridge_for("eth1", "", crate::BRIDGE_NAME),
        format!(
            "v{}{}",
            crate::topology::DEFAULT_TAG,
            "a".repeat(crate::identity::IFNAME_PART_LEN)
        ),
        format!("{}lab", crate::topology::TUNNEL_PREFIX),
        router,
        port,
        crate::topology::wireguard_name(crate::topology::DEFAULT_TAG),
        crate::topology::lane_name(crate::topology::DEFAULT_TAG, 1),
        crate::relay::wlr_name(crate::relay::VETHS_MAX - 1),
    ]
}

/// A hint if a dhcpcd for every interface runs and `/etc/dhcpcd.conf` does
/// not keep it off wanderlan's interfaces (`denyinterfaces`, or an
/// `allowinterfaces` that leaves them out): it would ask for addresses on
/// them, and through the router end of a breakout get one of the network
/// with its default route. (It leaves bridges alone unless they are named
/// in its configuration; tunnels and veth ends not.) The box interfaces
/// count where the box has one: who added the line before there were any
/// is not told again.
fn dhcpcd_hint(root: &Path) -> Option<String> {
    if !DHCPCD_PIDS.iter().any(|p| root.join(p).exists()) {
        return None;
    }
    let conf = std::fs::read_to_string(root.join("etc/dhcpcd.conf")).unwrap_or_default();
    // Each a list of patterns, separated by spaces or commas; several lines
    // add up.
    let (mut allow, mut deny) = (Vec::new(), Vec::new());
    for line in conf.lines() {
        let mut words = line
            .split(|c: char| c.is_whitespace() || c == ',')
            .filter(|w| !w.is_empty());
        match words.next() {
            Some("allowinterfaces") => allow.extend(words),
            Some("denyinterfaces") => deny.extend(words),
            _ => {}
        }
    }
    let kept_off = |name: &String| {
        deny.iter().any(|p| glob_match(p, name))
            || (!allow.is_empty() && !allow.iter().any(|p| glob_match(p, name)))
    };
    let boxes = std::fs::read_dir(root.join("sys/class/net"))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|name| crate::boxif::is_box_name(name));
    if interface_samples()
        .into_iter()
        .chain(boxes)
        .all(|n| kept_off(&n))
    {
        return None;
    }
    Some(format!(
        "dhcpcd runs and would ask for addresses on wanderlan's tunnels, breakouts and box interfaces: add `denyinterfaces {}` to /etc/dhcpcd.conf and restart dhcpcd",
        interface_globs().join(" ")
    ))
}

/// True if `name` matches the glob `pattern` as fnmatch(3) without flags
/// matches it: `*`, `?` and classes (`[a-z2-7]`, `[!0-9]`).
fn glob_match(pattern: &str, name: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let n: Vec<char> = name.chars().collect();
    let (mut pi, mut ni) = (0, 0);
    // After the last `*`: where the pattern goes on, and from which
    // character of the name it was tried.
    let mut star: Option<(usize, usize)> = None;
    while ni < n.len() {
        let step = match p.get(pi) {
            Some('*') => {
                star = Some((pi + 1, ni));
                pi += 1;
                continue;
            }
            Some('?') => Some(1),
            Some('[') => class(&p[pi..], n[ni]),
            Some(c) => (*c == n[ni]).then_some(1),
            None => None,
        };
        match (step, star) {
            (Some(len), _) => {
                pi += len;
                ni += 1;
            }
            // The `*` takes one character more.
            (None, Some((after, from))) => {
                star = Some((after, from + 1));
                pi = after;
                ni = from + 1;
            }
            (None, None) => return false,
        }
    }
    p[pi..].iter().all(|c| *c == '*')
}

/// The length of the class at the start of `p` (`[…]`) if it takes `c`.
fn class(p: &[char], c: char) -> Option<usize> {
    let mut i = 1;
    let negated = matches!(p.get(i), Some('!' | '^'));
    if negated {
        i += 1;
    }
    let (mut hit, mut first) = (false, true);
    loop {
        // Not closed: no class (fnmatch takes the `[` as it is; no name of
        // an interface has one).
        let from = *p.get(i)?;
        if from == ']' && !first {
            break;
        }
        first = false;
        match (p.get(i + 1), p.get(i + 2)) {
            (Some('-'), Some(to)) if *to != ']' => {
                hit |= (from..=*to).contains(&c);
                i += 3;
            }
            _ => {
                hit |= from == c;
                i += 1;
            }
        }
    }
    (hit != negated).then_some(i + 1)
}

/// The verdict of modules that are all needed.
fn all(report: &Report, modules: &[&str]) -> (Verdict, Vec<String>) {
    let missing: Vec<String> = modules
        .iter()
        .filter(|m| report.have(m) == Have::Missing)
        .map(|m| (*m).to_string())
        .collect();
    let unknown = modules.iter().any(|m| report.have(m) == Have::Unknown);
    let verdict = match (missing.is_empty(), unknown) {
        (false, _) => Verdict::Missing,
        (true, true) => Verdict::Unknown,
        (true, false) => Verdict::Ok,
    };
    (verdict, missing)
}

/// An option that must not be off (`n`); unknown without a configuration.
fn option_off(report: &Report, name: &str) -> bool {
    report.options.get(name).is_some_and(|v| v == "n")
}

fn functions(report: &Report) -> Vec<Function> {
    let function = |name: &str, required, (verdict, text): (Verdict, String)| Function {
        name: name.to_string(),
        required,
        verdict,
        text,
    };
    let missing = |m: &[String]| format!("missing: {}", m.join(", "));
    let mut out = Vec::new();

    // The bridge with VLAN filtering and the tunnels.
    let (mut verdict, mut gone) = all(report, &["bridge", "vxlan", "veth"]);
    if option_off(report, "BRIDGE_VLAN_FILTERING") {
        verdict = Verdict::Missing;
        gone.push("VLAN filtering of the bridge (CONFIG_BRIDGE_VLAN_FILTERING)".into());
    }
    out.push(function(
        "Bridge and tunnels",
        true,
        match verdict {
            Verdict::Missing => (verdict, missing(&gone)),
            _ => (verdict, "bridge with VLAN filtering, VXLAN, veth".into()),
        },
    ));

    // nftables: the tunnel packets past connection tracking (table `ip
    // wanderlan`), the local breakout. A network of servers runs without it.
    let (verdict, gone) = all(report, &["nf_tables"]);
    out.push(function(
        "nftables",
        false,
        match verdict {
            Verdict::Missing => (
                verdict,
                format!(
                    "{}: no connection tracking exceptions, no local breakout",
                    missing(&gone)
                ),
            ),
            _ => (
                verdict,
                "connection tracking exceptions, local breakout".into(),
            ),
        },
    ));

    // The BPF programs on the interfaces (see `crate::sys::hook`): the MSS
    // clamping, the VLAN mappings, the split horizon of a site that passes
    // VLANs on between servers, splitting packets too large for a path that
    // loses fragments, the broadcast DHCP replies, the clients behind NAT
    // (learning where they are, the source port of their tunnels), which
    // frames go to the router of a local breakout.
    let (mut verdict, mut gone) = all(report, &["sch_ingress", "cls_bpf"]);
    if option_off(report, "BPF_SYSCALL") {
        verdict = Verdict::Missing;
        gone.push("BPF (CONFIG_BPF_SYSCALL)".into());
    }
    out.push(function(
        "BPF programs on the interfaces",
        true,
        match verdict {
            Verdict::Missing => (
                verdict,
                format!(
                    "{}: no MSS clamping, no VLAN mappings, no split horizon, no splitting of packets, no broadcast DHCP replies, no clients behind NAT, no local breakout",
                    missing(&gone)
                ),
            ),
            _ => (
                verdict,
                "MSS clamping, VLAN mappings, split horizon, splitting packets, broadcast DHCP replies, clients behind NAT, local breakout"
                    .into(),
            ),
        },
    ));

    // Tunnel packets past connection tracking (`skip_conntrack`): `notrack`
    // for those to an address of the box (`fib daddr type local`).
    let (verdict, gone) = all(report, &["nft_ct", "nft_fib_ipv4"]);
    out.push(function(
        "Skipping connection tracking",
        false,
        match verdict {
            Verdict::Missing => (
                verdict,
                format!("{}: set skip_conntrack = \"off\"", missing(&gone)),
            ),
            _ => (verdict, "notrack for the tunnel packets".into()),
        },
    ));

    // The local breakout of a client: its table `inet wanderlan-breakout`
    // (connection marks, masquerade, NAT-PMP to the box) and that of its
    // port mappings (`fib`, `dnat`); which frames go to its router is up to
    // the BPF programs (above), no nftables for bridges.
    let (verdict, gone) = all(
        report,
        &[
            "nf_conntrack",
            "nf_nat",
            "nft_chain_nat",
            "nft_nat",
            "nft_masq",
            "nft_fib_inet",
            "nft_fib_ipv4",
            "nft_fib_ipv6",
            "nft_ct",
        ],
    );
    out.push(function(
        "Local breakout",
        false,
        match verdict {
            Verdict::Missing => (verdict, missing(&gone)),
            _ => (
                verdict,
                "NAT, masquerading, policy routing (the port forwards too)".into(),
            ),
        },
    ));

    // Its fast path (`breakout_fastpath`): a flowtable of its table, which
    // its established connections take past connection tracking, routing
    // and the firewall of the box.
    let (verdict, gone) = all(
        report,
        &["nf_flow_table", "nf_flow_table_inet", "nft_flow_offload"],
    );
    out.push(function(
        FASTPATH,
        false,
        match verdict {
            Verdict::Missing => (
                verdict,
                format!(
                    "{}: every packet of the breakout takes the full way (connection tracking, routing, firewall)",
                    missing(&gone)
                ),
            ),
            _ => (
                verdict,
                "a flowtable for the established connections of the breakout".into(),
            ),
        },
    ));

    // The breakout check (`check` of a breakout, see `crate::fwcheck`): its
    // table reports new connections to NFLOG (`log group`), refuses with a
    // TCP reset or ICMP (`reject`), and a refused connection goes from
    // connection tracking (ctnetlink).
    let (verdict, gone) = all(
        report,
        &[
            "nft_log",
            "nfnetlink_log",
            "nft_reject_inet",
            "nf_conntrack_netlink",
        ],
    );
    out.push(function(
        CHECK,
        false,
        match verdict {
            Verdict::Missing => (
                verdict,
                format!(
                    "{}: the connections of a breakout with check pass untested",
                    missing(&gone)
                ),
            ),
            _ => (
                verdict,
                "new connections of a breakout tested against the firewall of the server site"
                    .into(),
            ),
        },
    ));

    // Its strict mode (`check_mode = "strict"`, see
    // `crate::fwcheck::strict`): new connections wait in a queue of
    // netfilter.
    let (verdict, gone) = all(
        report,
        &[
            "nft_queue",
            "nfnetlink_queue",
            "nft_fib_inet",
            "nft_limit",
            "nft_reject_inet",
        ],
    );
    out.push(function(
        STRICT_CHECK,
        false,
        match verdict {
            Verdict::Missing => (
                verdict,
                format!(
                    "{}: a breakout with check_mode = \"strict\" stays in the tunnel",
                    missing(&gone)
                ),
            ),
            _ => (
                verdict,
                "new connections of a strict breakout wait for the firewall of the server site"
                    .into(),
            ),
        },
    ));

    // The shapers of the tunnels (`shape`): cake as their root qdisc.
    let (verdict, gone) = all(report, &["sch_cake"]);
    out.push(function(
        SHAPER,
        false,
        match verdict {
            Verdict::Missing => (
                verdict,
                format!("{}: the setting shape has no effect", missing(&gone)),
            ),
            _ => (verdict, "cake on the tunnels (shape)".into()),
        },
    ));

    // The pacing of the tunnels: fq as their root qdisc, which sends every
    // frame at the departure time its program gave it (the pacer of a
    // tunnel asks for it; without it the pacer sets the windows only).
    let (verdict, gone) = all(report, &["sch_fq"]);
    out.push(function(
        PACER,
        false,
        match verdict {
            Verdict::Missing => (
                verdict,
                format!(
                    "{}: the pacer of a tunnel sets its windows only",
                    missing(&gone)
                ),
            ),
            _ => (verdict, "fq on the tunnels, for the pacer of each".into()),
        },
    ));

    // The encrypted tunnels: VXLAN inside WireGuard, over IPv4 between the
    // inner addresses, with a guard in nftables (table `ip wanderlan`)
    // that takes their VXLAN packets only from the WireGuard device.
    let (verdict, gone) = all(report, &["wireguard", "nf_tables"]);
    out.push(function(
        WIREGUARD,
        false,
        match verdict {
            Verdict::Missing => (
                verdict,
                format!("{}: encrypted tunnels stay down", missing(&gone)),
            ),
            _ => (
                verdict,
                "VXLAN inside WireGuard, guarded by nftables".into(),
            ),
        },
    ));

    // BBR as the default congestion control of the box (`tcp_congestion`):
    // the kernel loads it when the daemon sets it.
    let (verdict, gone) = all(report, &["tcp_bbr"]);
    out.push(function(
        BBR,
        false,
        match verdict {
            Verdict::Missing => (
                verdict,
                format!(
                    "{}: the TCP of the box keeps its congestion control (tcp_congestion has no effect)",
                    missing(&gone)
                ),
            ),
            _ => (
                verdict,
                "the congestion control of the connections of the box itself (tcp_congestion)"
                    .into(),
            ),
        },
    ));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A tree like `/` of a box under a temporary directory.
    struct Tree(PathBuf);

    impl Tree {
        fn new(name: &str, release: &str) -> Self {
            let root = std::env::temp_dir()
                .join(format!("wanderlan-kernel-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            let tree = Self(root);
            tree.write("proc/sys/kernel/osrelease", &format!("{release}\n"));
            tree
        }

        fn write(&self, path: &str, text: &str) {
            let path = self.0.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
    }

    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn function<'a>(report: &'a Report, name: &str) -> &'a Function {
        report.functions.iter().find(|f| f.name == name).unwrap()
    }

    /// The function that needs BPF.
    const BPF: &str = "BPF programs on the interfaces";

    #[test]
    fn the_version_of_a_release() {
        assert_eq!(version_of("6.12.57+deb13-amd64\n"), Some((6, 12)));
        assert_eq!(version_of("7.0-rc3"), Some((7, 0)));
        assert_eq!(version_of("custom"), None);
    }

    #[test]
    fn a_vendor_kernel_runs_the_bpf_programs() {
        let t = Tree::new("vendor", "6.12.99-rockchip");
        t.write(
            "proc/modules",
            "bridge 311296 0 - Live 0x0\nnf_tables 270336 0 - Live 0x0\n",
        );
        t.write(
            "lib/modules/6.12.99-rockchip/modules.builtin",
            "kernel/net/sched/sch_ingress.ko\nkernel/net/sched/cls_bpf.ko\nkernel/drivers/net/veth.ko\n",
        );
        t.write(
            "lib/modules/6.12.99-rockchip/modules.dep",
            "kernel/drivers/net/vxlan/vxlan.ko.xz: kernel/net/ipv6/ip6_udp_tunnel.ko.xz\nkernel/net/netfilter/nft_ct.ko.xz:\n",
        );
        let r = check(&t.0);
        assert_eq!(r.release, "6.12.99-rockchip");
        assert_eq!(r.have("bridge"), Have::Loaded);
        assert_eq!(r.have("veth"), Have::BuiltIn);
        assert_eq!(r.have("vxlan"), Have::Loadable);
        assert!(r.runs(), "{:?}", r.missing());
        let bpf = function(&r, BPF);
        assert_eq!(bpf.verdict, Verdict::Ok, "{}", bpf.text);
        assert_eq!(
            bpf.text,
            "MSS clamping, VLAN mappings, split horizon, splitting packets, broadcast DHCP replies, clients behind NAT, local breakout"
        );
        // No NAT modules: no breakout, but wanderlan runs; no cake: no
        // shapers.
        assert_eq!(function(&r, "Local breakout").verdict, Verdict::Missing);
        assert_eq!(
            function(&r, SHAPER).text,
            "missing: sch_cake: the setting shape has no effect"
        );
        assert!(r.config.is_none());
    }

    /// The kernel counts, whatever else the box has; what to do is said:
    /// a newer kernel that is installed already, else the last version for
    /// the old one.
    #[test]
    fn a_kernel_before_6_12_is_too_old() {
        for release in [
            "6.12.0",
            "6.12.19+rpt-rpi-v8",
            "6.17.2-1-pve",
            "7.0.0-44-generic",
        ] {
            let t = Tree::new("new-enough", release);
            let f = version(&t.0);
            assert_eq!(f.verdict, Verdict::Ok, "{release}: {}", f.text);
        }
        for (release, last) in [
            ("6.11.11-2-pve", "1.5.3"),
            ("6.8.0-163-generic", "1.5.3"),
            ("6.6.74+rpt-rpi-v8", "1.5.3"),
            ("6.6.0", "1.5.3"),
            ("6.5.13-5-pve", "1.3.31"),
            ("6.1.0-28-amd64", "1.3.31"),
            ("5.15.84-v8+", "1.3.31"),
        ] {
            let t = Tree::new("too-old", release);
            let r = check(&t.0);
            assert!(!r.runs(), "{release}");
            assert_eq!(r.missing()[0].name, VERSION);
            let text = &r.missing()[0].text;
            assert!(
                text.starts_with(&format!(
                    "wanderlan needs Linux 6.12 or later, this box runs {release}: install a newer kernel and reboot, or go back to wanderlan {last}, the last version for this kernel (`sudo apt install wanderlan={last}`"
                )),
                "{text}"
            );
            // Kernels that are installed: the newest that would do. (Not a
            // directory that a removed kernel left.)
            t.write("lib/modules/6.8.0-163-generic/modules.builtin", "");
            t.write("lib/modules/6.18.1-left/modules.dep", "");
            assert_eq!(newer_installed(&t.0), None);
            t.write("lib/modules/6.12.9+bpo-amd64/modules.builtin", "");
            t.write("lib/modules/6.12.47+rpt-rpi-v8/modules.builtin", "");
            let text = version(&t.0).text;
            assert!(
                text.contains(": reboot into 6.12.47+rpt-rpi-v8, which is installed, or"),
                "{text}"
            );
        }
        // Nothing to go by: not refused.
        let t = Tree::new("no-version", "custom");
        assert_eq!(version(&t.0).verdict, Verdict::Unknown);
        assert!(check(&t.0).runs());
    }

    /// The package refuses the same kernels and names the same last versions
    /// (that they stay in the APT repository: scripts/test-apt-repo.sh).
    #[test]
    fn the_package_has_the_same_limit() {
        let (major, minor) = KERNEL_MIN;
        let preinst = include_str!("../../../packaging/debian/preinst");
        for line in [
            format!("KERNEL_MIN={major}.{minor}"),
            format!("LAST_FOR_6_6={LAST_FOR_6_6}"),
            format!("LAST_FOR_OLDER={LAST_FOR_OLDER}"),
        ] {
            assert!(preinst.lines().any(|l| l == line), "preinst: {line}");
        }
    }

    #[test]
    fn the_configuration_tells_what_no_list_does() {
        let t = Tree::new("config", "6.12.0-custom");
        t.write(
            "boot/config-6.12.0-custom",
            "CONFIG_BRIDGE=y\nCONFIG_VXLAN=m\nCONFIG_VETH=y\n# CONFIG_BRIDGE_VLAN_FILTERING is not set\n# CONFIG_BPF_SYSCALL is not set\nCONFIG_NET_CLS_BPF=y\n# CONFIG_NF_TABLES is not set\nCONFIG_DEFAULT_TCP_CONG=\"cubic\"\n",
        );
        let r = check(&t.0);
        assert_eq!(r.config.as_deref(), Some("/boot/config-6.12.0-custom"));
        assert_eq!(default_congestion(&t.0).as_deref(), Some("cubic"));
        assert_eq!(r.have("bridge"), Have::BuiltIn);
        assert_eq!(r.have("vxlan"), Have::Unknown, "m, but no list of modules");
        // Without VLAN filtering the bridge cannot do it, without BPF no
        // MSS clamping: wanderlan does not run. Without nftables it would
        // (a network of servers).
        let missing: Vec<&str> = r.missing().iter().map(|f| f.name.as_str()).collect();
        assert_eq!(missing, ["Bridge and tunnels", BPF]);
        assert!(
            function(&r, "Bridge and tunnels")
                .text
                .contains("BRIDGE_VLAN_FILTERING")
        );
        assert_eq!(
            function(&r, BPF).text,
            "missing: BPF (CONFIG_BPF_SYSCALL): no MSS clamping, no VLAN mappings, no split horizon, no splitting of packets, no broadcast DHCP replies, no clients behind NAT, no local breakout"
        );
        assert_eq!(function(&r, "nftables").verdict, Verdict::Missing);
    }

    #[test]
    fn one_list_of_modules_tells_nothing_of_what_it_lacks() {
        // Only modules.dep: what is not in it may be built in.
        let t = Tree::new("halflist", "6.12.0-custom");
        t.write(
            "lib/modules/6.12.0-custom/modules.dep",
            "kernel/drivers/net/vxlan/vxlan.ko:\n",
        );
        let r = check(&t.0);
        assert_eq!(r.have("vxlan"), Have::Loadable);
        assert_eq!(r.have("bridge"), Have::Unknown);
        assert_eq!(r.have("cls_bpf"), Have::Unknown);
        // cls_bpf unknown: unknown, not impossible.
        let bpf = function(&r, BPF);
        assert_eq!(bpf.verdict, Verdict::Unknown, "{}", bpf.text);
    }

    #[test]
    fn the_lane_relay_needs_x86_64_or_aarch64_a_kernel_of_6_12_and_mptcp_with_the_kernels_path_manager()
     {
        let release = "6.12.57+deb13-amd64";
        let t = Tree::new("relay", release);
        t.write("proc/sys/net/mptcp/enabled", "1\n");
        t.write(
            &format!("lib/modules/{release}/modules.builtin"),
            "kernel/drivers/net/veth.ko\n",
        );
        let dep = "kernel/net/netfilter/nf_tables.ko.xz:\nkernel/net/ipv4/inet_diag.ko.xz:\nkernel/net/ipv4/tcp_diag.ko.xz:\nkernel/net/mptcp/mptcp_diag.ko.xz:\n";
        t.write(
            &format!("lib/modules/{release}/modules.dep"),
            &format!("{dep}kernel/net/ipv4/netfilter/nft_reject_ipv4.ko.xz:\n"),
        );
        let relay = |t: &Tree, arch: &str| lane_relay(&check(&t.0), &t.0, arch);
        let f = relay(&t, "x86_64");
        assert_eq!(f.verdict, Verdict::Ok, "{}", f.text);
        assert!(!f.required);
        // As `wanderlan kernel` has it.
        assert!(check(&t.0).functions.iter().any(|f| f.name == LANE_RELAY));
        // A Raspberry Pi with a 64-bit kernel, as well.
        assert_eq!(relay(&t, "aarch64").verdict, Verdict::Ok);
        let f = relay(&t, "riscv64");
        assert_eq!(f.verdict, Verdict::Missing);
        assert!(
            f.text
                .starts_with("riscv64: it runs on x86_64 and aarch64 only"),
            "{}",
            f.text
        );
        t.write("proc/sys/net/mptcp/enabled", "0\n");
        let f = relay(&t, "x86_64");
        assert_eq!(f.verdict, Verdict::Missing);
        assert!(f.text.contains("net.mptcp.enabled = 0"), "{}", f.text);
        t.write("proc/sys/net/mptcp/enabled", "1\n");
        t.write("proc/sys/net/mptcp/pm_type", "1\n");
        let f = relay(&t, "x86_64");
        assert!(f.text.contains("the userspace one"), "{}", f.text);
        t.write("proc/sys/net/mptcp/path_manager", "kernel\n");
        assert_eq!(relay(&t, "x86_64").verdict, Verdict::Ok);
        // Without nft_reject_ipv4 the join guard drops what it refuses.
        t.write(&format!("lib/modules/{release}/modules.dep"), dep);
        let f = relay(&t, "x86_64");
        assert_eq!(f.verdict, Verdict::Fallback, "{}", f.text);
        assert!(f.text.contains("drops a join"), "{}", f.text);
        // A kernel before 6.12, and one whose configuration has no MPTCP.
        let old = Tree::new("relay-old", "6.6.51");
        old.write("proc/sys/net/mptcp/enabled", "1\n");
        old.write("boot/config-6.6.51", "CONFIG_MPTCP=y\n");
        let f = relay(&old, "x86_64");
        assert_eq!(f.verdict, Verdict::Missing);
        assert!(
            f.text
                .starts_with("the kernel is 6.6, it needs 6.12 or later"),
            "{}",
            f.text
        );
        old.write("boot/config-6.6.51", "# CONFIG_MPTCP is not set\n");
        assert!(relay(&old, "x86_64").text.contains("MPTCP (CONFIG_MPTCP)"));
    }

    #[test]
    fn a_dhcpcd_for_every_interface_is_told_to_keep_off() {
        let t = Tree::new("dhcpcd", "6.12.0");
        t.write("run/dhcpcd/pid", "812\n");
        t.write(
            "etc/dhcpcd.conf",
            "hostname\nclientid\ninterface eth0\nstatic ip_address=192.168.1.5/24\n",
        );
        let hints = check(&t.0).hints;
        assert_eq!(hints.len(), 1, "{hints:?}");
        // What the hint says to add is enough.
        let (_, rest) = hints[0].split_once('`').unwrap();
        let (line, _) = rest.split_once('`').unwrap();
        assert!(
            line.starts_with("denyinterfaces wl-* v[a-z0-9][a-z2-7]"),
            "{line}"
        );
        t.write("etc/dhcpcd.conf", &format!("hostname\n{line}\n"));
        assert_eq!(check(&t.0).hints, Vec::<String>::new());
        // Without the box interfaces (a line of an older version): only a box
        // that has one is told.
        let older = line.replace(" wlh[0-9]* wlhp[0-9]*", "");
        assert_ne!(older, line);
        t.write("etc/dhcpcd.conf", &format!("{older}\n"));
        assert_eq!(check(&t.0).hints, Vec::<String>::new());
        t.write("sys/class/net/wlh10/address", "0a:5e:21:9c:44:b7\n");
        assert_eq!(check(&t.0).hints.len(), 1);
        t.write("etc/dhcpcd.conf", &format!("{line}\n"));
        assert_eq!(check(&t.0).hints, Vec::<String>::new());
        // The bridge left to dhcpcd (the box's address there): no hint.
        t.write(
            "etc/dhcpcd.conf",
            &format!("hostname\ninterface br0\n{line}\n"),
        );
        assert_eq!(check(&t.0).hints, Vec::<String>::new());
    }
}
