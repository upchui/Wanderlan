//! What wanderlan needs from the kernel, and what a kernel has
//! (`wanderlan kernel`): the modules, loaded, built in, loadable or
//! missing, and what follows from them, with the ways wanderlan takes where
//! one is missing (VLAN mappings in nftables or with 8021q subinterfaces,
//! the breakout without the bridge meta of nftables).
//!
//! It reads only files: `/proc/modules`, `/sys/module`, the lists of
//! `/lib/modules/<release>` and, if there is one, the kernel configuration
//! (`/boot/config-<release>` or `/proc/config.gz`). It needs no root and no
//! daemon, so a box can be checked before it is set up.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::sys::tc::nft_rewrites_vlan;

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
    ("8021q", "VLAN_8021Q"),
    ("sch_ingress", "NET_SCH_INGRESS"),
    ("cls_flower", "NET_CLS_FLOWER"),
    ("act_vlan", "NET_ACT_VLAN"),
    ("act_gact", "NET_ACT_GACT"),
    ("cls_bpf", "NET_CLS_BPF"),
    ("nf_tables", "NF_TABLES"),
    ("nft_ct", "NFT_CT"),
    ("nft_meta_bridge", "NFT_BRIDGE_META"),
    ("nf_conntrack", "NF_CONNTRACK"),
    ("nf_nat", "NF_NAT"),
    ("nft_chain_nat", "NFT_NAT"),
    ("nft_masq", "NFT_MASQ"),
    ("nft_fib_inet", "NFT_FIB_INET"),
    ("nft_fib_ipv4", "NFT_FIB_IPV4"),
    ("nft_fib_ipv6", "NFT_FIB_IPV6"),
];

/// Kernel options without a module of their own that wanderlan needs.
const OPTIONS: &[&str] = &["BRIDGE_VLAN_FILTERING", "NF_TABLES_BRIDGE", "BPF_SYSCALL"];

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
    let release = std::fs::read_to_string(root.join("proc/sys/kernel/osrelease"))
        .unwrap_or_default()
        .trim()
        .to_string();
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
    };
    report.functions = functions(&report);
    report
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

    // The split horizon, the MSS clamping and the DHCP replies.
    let (mut verdict, mut gone) = all(report, &["nf_tables"]);
    if option_off(report, "NF_TABLES_BRIDGE") {
        verdict = Verdict::Missing;
        gone.push("nftables for bridges (CONFIG_NF_TABLES_BRIDGE)".into());
    }
    out.push(function(
        "nftables",
        true,
        match verdict {
            Verdict::Missing => (verdict, missing(&gone)),
            _ => (
                verdict,
                "split horizon, MSS clamping, DHCP replies (table bridge wanderlan)".into(),
            ),
        },
    ));

    // Packets too large for a path that loses fragments, split by the box
    // (`fragments`, see `crate::sys::frag`).
    let (mut verdict, mut gone) = all(report, &["sch_ingress", "cls_bpf"]);
    if option_off(report, "BPF_SYSCALL") {
        verdict = Verdict::Missing;
        gone.push("BPF (CONFIG_BPF_SYSCALL)".into());
    }
    out.push(function(
        "Splitting large packets",
        false,
        match verdict {
            Verdict::Missing => (
                verdict,
                format!(
                    "{}: packets larger than the path are fragmented outside only",
                    missing(&gone)
                ),
            ),
            _ => (
                verdict,
                "BPF on the tunnel interfaces, where fragments are lost on the way".into(),
            ),
        },
    ));

    // Tunnel packets past connection tracking (`skip_conntrack`).
    let (verdict, gone) = all(report, &["nft_ct"]);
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

    // The VLAN mappings: tc, else nftables, else 8021q subinterfaces.
    let (tc, tc_gone) = all(
        report,
        &["sch_ingress", "cls_flower", "act_vlan", "act_gact"],
    );
    let nft = all(report, &["nf_tables"]).0 == Verdict::Ok && nft_rewrites_vlan(&report.release);
    let subif = all(report, &["8021q"]).0;
    out.push(function(
        "VLAN mappings",
        false,
        match tc {
            Verdict::Ok => (Verdict::Ok, "in tc".into()),
            Verdict::Unknown if !nft => (Verdict::Unknown, "in tc, if its modules are there".into()),
            _ if nft => (
                Verdict::Fallback,
                format!(
                    "in nftables ({}; Linux {} rewrites VLAN IDs there)",
                    if tc_gone.is_empty() {
                        "tc unknown".to_string()
                    } else {
                        format!("no {}", tc_gone.join(", "))
                    },
                    report.release
                ),
            ),
            _ if subif == Verdict::Ok => (
                Verdict::Fallback,
                format!(
                    "with 8021q subinterfaces (no {} in tc, and Linux {} cannot rewrite VLAN IDs in nftables: 6.1.93, 6.6.33, 6.10 or later)",
                    tc_gone.join(", "),
                    report.release
                ),
            ),
            _ if subif == Verdict::Unknown => (
                Verdict::Unknown,
                format!(
                    "with 8021q subinterfaces, if 8021q is there (no {} in tc, and Linux {} cannot rewrite VLAN IDs in nftables)",
                    tc_gone.join(", "),
                    report.release
                ),
            ),
            _ => (
                Verdict::Missing,
                format!(
                    "not possible: no {} in tc, nftables of Linux {} cannot rewrite VLAN IDs, and no 8021q",
                    tc_gone.join(", "),
                    report.release
                ),
            ),
        },
    ));

    // The local breakout of a client.
    let (verdict, gone) = all(
        report,
        &[
            "nf_conntrack",
            "nf_nat",
            "nft_chain_nat",
            "nft_masq",
            "nft_fib_inet",
            "nft_fib_ipv4",
            "nft_fib_ipv6",
            "nft_ct",
        ],
    );
    let meta = report.have("nft_meta_bridge");
    out.push(function(
        "Local breakout",
        false,
        match verdict {
            Verdict::Missing => (verdict, missing(&gone)),
            _ if meta == Have::Missing => (
                Verdict::Fallback,
                "without the bridge meta of nftables (no nft_meta_bridge): its rules name the trunk ports".into(),
            ),
            _ => (verdict, "NAT, masquerading, policy routing".into()),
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

    #[test]
    fn a_vendor_kernel_without_act_vlan_translates_in_nftables() {
        let t = Tree::new("vendor", "6.1.99-rockchip");
        t.write(
            "proc/modules",
            "bridge 311296 0 - Live 0x0\nnf_tables 270336 0 - Live 0x0\n",
        );
        t.write(
            "lib/modules/6.1.99-rockchip/modules.builtin",
            "kernel/net/sched/sch_ingress.ko\nkernel/net/sched/cls_flower.ko\nkernel/net/sched/act_gact.ko\nkernel/drivers/net/veth.ko\n",
        );
        t.write(
            "lib/modules/6.1.99-rockchip/modules.dep",
            "kernel/drivers/net/vxlan/vxlan.ko.xz: kernel/net/ipv6/ip6_udp_tunnel.ko.xz\nkernel/net/netfilter/nft_ct.ko.xz:\n",
        );
        let r = check(&t.0);
        assert_eq!(r.release, "6.1.99-rockchip");
        assert_eq!(r.have("bridge"), Have::Loaded);
        assert_eq!(r.have("veth"), Have::BuiltIn);
        assert_eq!(r.have("vxlan"), Have::Loadable);
        assert_eq!(r.have("act_vlan"), Have::Missing);
        assert!(r.runs(), "{:?}", r.missing());
        let mappings = function(&r, "VLAN mappings");
        assert_eq!(mappings.verdict, Verdict::Fallback);
        assert!(
            mappings.text.starts_with("in nftables (no act_vlan;"),
            "{}",
            mappings.text
        );
        // No NAT modules: no breakout, but wanderlan runs.
        assert_eq!(function(&r, "Local breakout").verdict, Verdict::Missing);
        assert!(r.config.is_none());
    }

    #[test]
    fn the_configuration_tells_what_no_list_does() {
        let t = Tree::new("config", "5.15.0-custom");
        t.write(
            "boot/config-5.15.0-custom",
            "CONFIG_BRIDGE=y\nCONFIG_VXLAN=m\nCONFIG_VETH=y\n# CONFIG_BRIDGE_VLAN_FILTERING is not set\n# CONFIG_NET_ACT_VLAN is not set\nCONFIG_VLAN_8021Q=y\n",
        );
        let r = check(&t.0);
        assert_eq!(r.config.as_deref(), Some("/boot/config-5.15.0-custom"));
        assert_eq!(r.have("bridge"), Have::BuiltIn);
        assert_eq!(r.have("vxlan"), Have::Unknown, "m, but no list of modules");
        assert_eq!(r.have("act_vlan"), Have::Missing);
        // Without VLAN filtering the bridge cannot do it.
        assert!(!r.runs());
        assert!(
            function(&r, "Bridge and tunnels")
                .text
                .contains("BRIDGE_VLAN_FILTERING")
        );
        // Too old for nftables: the subinterfaces.
        let mappings = function(&r, "VLAN mappings");
        assert_eq!(mappings.verdict, Verdict::Fallback, "{}", mappings.text);
        assert!(mappings.text.starts_with("with 8021q subinterfaces"));
    }

    #[test]
    fn one_list_of_modules_tells_nothing_of_what_it_lacks() {
        // Only modules.dep: what is not in it may be built in.
        let t = Tree::new("halflist", "5.15.0-custom");
        t.write(
            "boot/config-5.15.0-custom",
            "# CONFIG_NET_ACT_VLAN is not set\n",
        );
        t.write(
            "lib/modules/5.15.0-custom/modules.dep",
            "kernel/drivers/net/vxlan/vxlan.ko:\n",
        );
        let r = check(&t.0);
        assert_eq!(r.have("vxlan"), Have::Loadable);
        assert_eq!(r.have("bridge"), Have::Unknown);
        assert_eq!(r.have("8021q"), Have::Unknown);
        // No act_vlan, too old for nftables, 8021q unknown: unknown, not
        // impossible.
        let mappings = function(&r, "VLAN mappings");
        assert_eq!(mappings.verdict, Verdict::Unknown, "{}", mappings.text);
    }
}
