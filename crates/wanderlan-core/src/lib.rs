//! Core library of wanderlan.
//!
//! This crate contains everything that does not need a running kernel:
//! loading and validating the configuration, computing the tunnel topology
//! and deriving the desired system state. System access is abstracted behind
//! traits so that all logic can be tested without root privileges.

pub mod api;
pub mod boxif;
pub mod breakout;
pub mod channel;
pub mod config;
pub mod datapath;
pub mod desired;
pub mod forward;
pub mod forwarding;
pub mod fwcheck;
pub mod hostinfo;
pub mod identity;
pub mod join;
pub mod kernel;
pub mod lanes;
pub mod loopguard;
pub mod merge;
pub mod merge3;
pub mod mtu;
pub mod nat;
pub mod policy;
pub mod reconcile;
pub mod relay;
pub mod rename;
pub mod signed;
pub mod stun;
pub mod sync;
pub mod sys;
pub mod text;
pub mod times;
pub mod topology;
pub mod upnp;
pub mod view;
pub mod xeddsa;

/// The default name of the bridge of the default trunk; `bridge` in
/// `local.toml` gives it another ([`config::Local::bridge`]).
pub const BRIDGE_NAME: &str = "br0";

/// Version of the wanderlan workspace, shared by all binaries.
///
/// Builds set `WANDERLAN_VERSION` to the version of the build, e.g.
/// `1.3.2` (`scripts/version.sh`: the commits of a push to main share it);
/// otherwise it is the version from `Cargo.toml`.
pub const VERSION: &str = match option_env!("WANDERLAN_VERSION") {
    Some(v) if !v.is_empty() => v,
    _ => env!("CARGO_PKG_VERSION"),
};

/// The commit the binaries were built from (7 characters, `-modified` for a
/// changed working tree), if the build knew it (`WANDERLAN_COMMIT`).
pub const COMMIT: Option<&str> = match option_env!("WANDERLAN_COMMIT") {
    Some(c) if !c.is_empty() => Some(c),
    _ => None,
};

/// `1.0.2 (c463aa1)`, or `1.0.2` without a known commit.
pub fn format_version(version: &str, commit: Option<&str>) -> String {
    match commit {
        Some(c) => format!("{version} ({c})"),
        None => version.to_string(),
    }
}

/// The version with its commit, as `--version`, the log and the status show
/// it.
pub fn version_line() -> &'static str {
    static LINE: std::sync::LazyLock<String> =
        std::sync::LazyLock::new(|| format_version(VERSION, COMMIT));
    &LINE
}

/// The release of a version as [`version_line`] gives it, without its
/// commit: `1.0.2` of `1.0.2 (c463aa1)`. Sites are on the same version
/// where their releases are the same, whatever commit they were built from
/// (none known, `-modified`).
pub fn release(version: &str) -> &str {
    version
        .split_once(" (")
        .map_or(version, |(release, _)| release)
}

/// Whether `version` (as [`version_line`] gives it) is the release `least`
/// or a later one. Empty (a peer whose probes say none) is an older one; one
/// that is no release number counts as new enough.
pub fn at_least(version: &str, least: (u32, u32, u32)) -> bool {
    if version.is_empty() {
        return false;
    }
    let mut parts = release(version).splitn(3, '.').map(|part| {
        // (`1.4.1~rc1`, `1.2.4+test3`: the number in front.)
        let digits = part.len() - part.trim_start_matches(|c: char| c.is_ascii_digit()).len();
        part.get(..digits)?.parse::<u32>().ok()
    });
    let mut next = || parts.next().flatten();
    match (next(), next(), next()) {
        (Some(major), Some(minor), Some(patch)) => (major, minor, patch) >= least,
        _ => true,
    }
}

#[cfg(test)]
mod second_address_tests;

#[cfg(test)]
mod version_tests {
    use super::{at_least, format_version, release};

    #[test]
    fn versions_are_compared_by_their_release() {
        let least = (1, 4, 1);
        for new in [
            "1.4.1",
            "1.4.1 (c463aa1)",
            "1.4.1~rc1",
            "1.10.2",
            "2.0.0",
            "dev",
        ] {
            assert!(at_least(new, least), "{new}");
        }
        for old in [
            "",
            "1.4.0 (c463aa1)",
            "1.3.31+test2 (c463aa1-modified)",
            "0.9.9",
        ] {
            assert!(!at_least(old, least), "{old}");
        }
    }

    #[test]
    fn the_version_names_its_commit() {
        assert_eq!(format_version("1.0.2", Some("c463aa1")), "1.0.2 (c463aa1)");
        assert_eq!(format_version("1.0.2", None), "1.0.2");
        assert_eq!(release("1.0.2 (c463aa1-modified)"), "1.0.2");
        assert_eq!(release("1.0.2"), "1.0.2");
    }
}
