//! `wanderlan support`: an archive with what helps to find a problem: the
//! status, the check, the log and the configuration of every network of
//! this box, the kernel and the network state of the box, the service and
//! its journal. Never a key: no identity, no invitation codes, no backups
//! (the daemon hands out none of them for it); nor the Unix users who made
//! the changes. What looks like a secret all the same (an error text, a
//! line in the journal) is taken out ([`redact`]). Every part is collected
//! on its own; what fails goes to `errors.txt`, so most of it comes also
//! without the daemon, and more as root (the journal, the nftables rules).

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context as _, Result, bail};
use wanderlan_core::api::{self, ConfigTexts, Event, NetworkInfo, Request, Status};
use wanderlan_core::config::{self, site_name_error};
use wanderlan_core::text;

use super::redact::redact;
use crate::cli::cmd::backup::{create_private, date, refuse_existing};
use crate::cli::cmd::inspect::check_json;
use crate::cli::cmd::system::kernel_report;
use crate::client::Client;

/// The longest a command of the system may take.
const RUN_LIMIT: Duration = Duration::from_secs(30);

/// The TCP sockets of the lane relay's legs: their subflows from or to its
/// ports ([`wanderlan_core::relay::PORTS`], fixed), as `ss` filters them.
const RELAY_SOCKETS: &str = "( sport >= :51824 and sport <= :51827 ) or ( dport >= :51824 and dport <= :51827 ) \
     or ( sport >= :51804 and sport <= :51815 ) or ( dport >= :51804 and dport <= :51815 )";

/// The commands of the system whose output goes into the bundle: the file,
/// the program and its arguments.
const COMMANDS: &[(&str, &str, &[&str])] = &[
    ("uname.txt", "uname", &["-a"]),
    ("ip-link.json", "ip", &["-d", "-j", "link", "show"]),
    ("ip-addr.json", "ip", &["-d", "-j", "addr", "show"]),
    (
        "ip-route.json",
        "ip",
        &["-d", "-j", "route", "show", "table", "all"],
    ),
    (
        "ip-route6.json",
        "ip",
        &["-d", "-j", "-6", "route", "show", "table", "all"],
    ),
    // The rules: the breakout's, the lane relay's (by port, into its lane
    // tables) and those of the box interfaces (into a table of each);
    // ip-route.json has the routes of all the tables.
    ("ip-rule.json", "ip", &["-d", "-j", "rule", "show"]),
    ("ip-rule6.json", "ip", &["-d", "-j", "-6", "rule", "show"]),
    // The MPTCP path manager: the relay's signal endpoints and the limits
    // it raised; the MPTCP connections (its legs, and any other's) with
    // their subflows, and the kernel's MPTCP counters.
    (
        "ip-mptcp-endpoint.txt",
        "ip",
        &["mptcp", "endpoint", "show"],
    ),
    ("ip-mptcp-limits.txt", "ip", &["mptcp", "limits", "show"]),
    (
        "ss-mptcp.txt",
        "ss",
        &["-Mtni", "state", "all", RELAY_SOCKETS],
    ),
    ("nstat-mptcp.txt", "nstat", &["-asz", "MPTcp*"]),
    ("bridge-vlan.json", "bridge", &["-d", "-j", "vlan", "show"]),
    ("bridge-fdb.json", "bridge", &["-j", "fdb", "show"]),
    ("tc-qdisc.txt", "tc", &["-s", "qdisc", "show"]),
    (
        "systemctl-status.txt",
        "systemctl",
        &["status", "--no-pager", "--full", "wanderland"],
    ),
    (
        "journal.txt",
        "journalctl",
        &["-u", "wanderland", "--since", "2 days ago", "--no-pager"],
    ),
    ("nft-ruleset.txt", "nft", &["list", "ruleset"]),
];

/// The files of the system copied into it.
const FILES: &[(&str, &str)] = &[("os-release", "/etc/os-release")];

/// What the daemon is asked for each network: its status (with the check
/// made from it), its log, its configuration as `wanderlan export` has it
/// (without the signatures) and the changes it kept (`wanderlan history`).
const NETWORK_REQUESTS: [Request; 4] = [
    Request::Status,
    Request::Subscribe,
    Request::GetConfig,
    Request::Changes,
];

/// The files of each network (in `networks/<name>/` for one besides the
/// default network).
const STATUS: &str = "status.json";
const CHECK: &str = "check.json";
const LOG: &str = "log.json";
const NETWORK: &str = "network.toml";
const LOCAL: &str = "local.toml";
const HISTORY: &str = "history.json";
/// The other files of the bundle.
const VERSION: &str = "version.txt";
const KERNEL: &str = "kernel.json";
const FILTERS: &str = "tc-filter.txt";
const ERRORS: &str = "errors.txt";
/// The files of the bundle besides those of [`COMMANDS`] and [`FILES`].
#[cfg(test)]
const PARTS: &[&str] = &[
    STATUS, CHECK, LOG, NETWORK, LOCAL, HISTORY, VERSION, KERNEL, FILTERS, ERRORS,
];

/// The parts collected so far, and what failed.
#[derive(Debug, Default)]
struct Bundle {
    parts: Vec<(String, Vec<u8>)>,
    errors: Vec<String>,
    /// The identities of the sites of its networks: public keys, which look
    /// like private ones.
    sites: BTreeSet<String>,
}

/// The parts as they go into the archive ([`Bundle::finish`]: nothing else
/// does).
#[derive(Debug)]
struct Parts(Vec<(String, Vec<u8>)>);

impl Bundle {
    /// Adds a part, if `name` is a path within the bundle: names in it come
    /// from the daemon (the networks).
    fn add(&mut self, name: &str, content: impl Into<Vec<u8>>) {
        if within(name) {
            self.parts.push((name.to_string(), content.into()));
        } else {
            self.error(
                "the bundle",
                format!("left out {:?}, not a name of a part", text::line(name)),
            );
        }
    }

    fn json(&mut self, name: &str, value: &impl serde::Serialize) {
        match serde_json::to_string_pretty(value) {
            Ok(text) => self.add(name, format!("{text}\n")),
            Err(e) => self.error(name, e),
        }
    }

    fn error(&mut self, name: &str, why: impl std::fmt::Display) {
        self.errors.push(format!("{name}: {why}"));
    }

    /// The output of a command of the system (as root more of it).
    fn run(&mut self, name: &str, program: &str, args: &[&str], root: bool) {
        let ran = run(program, args);
        if !ran.out.is_empty() {
            self.add(name, ran.out);
        }
        if let Some(why) = ran.problem {
            let more = if root { "" } else { " (as root for more)" };
            self.error(name, format!("{program}: {why}{more}"));
        }
    }

    /// The parts without what looks like a secret, and the names of those
    /// that had something like it.
    fn finish(self) -> (Parts, Vec<String>) {
        let mut had = Vec::new();
        let parts = self
            .parts
            .into_iter()
            .map(|(name, content)| {
                let text = String::from_utf8_lossy(&content);
                match redact(&text, &self.sites) {
                    Some(clean) => {
                        had.push(name.clone());
                        (name, clean.into_bytes())
                    }
                    None => (name, content),
                }
            })
            .collect();
        (Parts(parts), had)
    }
}

/// `wanderlan support`.
pub(crate) async fn support(socket: &Path, output: Option<&Path>) -> Result<ExitCode> {
    // A file that exists is not overwritten: said before anything is
    // collected (the commands of the system take up to 30 s each).
    if let Some(path) = output {
        refuse_existing(path)?;
    }
    let root = is_root();
    let mut bundle = Bundle::default();
    bundle.add(
        VERSION,
        format!("wanderlan {}\n", wanderlan_core::version_line()),
    );
    let (site, ports) = from_daemon(socket, &mut bundle).await;
    // The default name is that of the site the daemon named, else that of
    // the host.
    if let Some(site) = site.as_deref().filter(|s| site_name_error(s).is_some()) {
        bundle.error(
            "the name of the bundle",
            format!(
                "{:?} is no site name; the bundle is named after the host instead",
                text::line(site)
            ),
        );
    }
    let label = label(site.as_deref(), &wanderlan_core::hostinfo::hostname());
    let stem = format!("wanderlan-support-{label}-{}", date(SystemTime::now()));
    let path = output.map_or_else(
        || PathBuf::from(format!("{stem}.tar.gz")),
        Path::to_path_buf,
    );
    refuse_existing(&path)?;
    bundle.json(KERNEL, &kernel_report().await);
    for (name, program, args) in COMMANDS {
        bundle.run(name, program, args, root);
    }
    for (name, path) in FILES {
        match std::fs::read(path) {
            Ok(content) => bundle.add(name, content),
            Err(e) => bundle.error(name, format!("cannot read {path}: {e}")),
        }
    }
    // The filters of tc on the trunks and tunnels of wanderlan.
    let mut filters = String::new();
    for port in &ports {
        for direction in ["ingress", "egress"] {
            let ran = run("tc", &["-s", "filter", "show", "dev", port, direction]);
            filters.push_str(&format!("== {port} {direction}\n"));
            filters.push_str(&String::from_utf8_lossy(&ran.out));
            if let Some(why) = ran.problem {
                bundle.error(FILTERS, format!("{port} {direction}: {why}"));
            }
        }
    }
    if !filters.is_empty() {
        bundle.add(FILTERS, filters);
    }
    let errors = bundle.errors.len();
    if errors > 0 {
        let text = bundle.errors.join("\n") + "\n";
        bundle.add(ERRORS, text);
    }
    let (parts, had_secrets) = bundle.finish();
    write_archive(&path, &stem, &parts)?;
    println!("Wrote {} ({} files).", path.display(), parts.0.len());
    println!(
        "It holds the status, the log and the configuration of this box: the addresses and names of the network and its sites, but no keys (no identity, no invitation codes, no backups) and not the users who made the changes."
    );
    if !had_secrets.is_empty() {
        println!(
            "What looked like a key, an invitation code or a passphrase was taken out of {}.",
            had_secrets.join(", ")
        );
    }
    if errors > 0 {
        let more = if root { "" } else { "; as root it holds more" };
        println!("{errors} parts could not be collected (see errors.txt in it){more}.");
    }
    Ok(ExitCode::SUCCESS)
}

/// The parts of every network from the daemon; the name of this box's site
/// (in the default network, else the first that has one) and the trunk
/// ports and tunnels of all networks.
async fn from_daemon(socket: &Path, bundle: &mut Bundle) -> (Option<String>, BTreeSet<String>) {
    let mut site = None;
    let mut ports = BTreeSet::new();
    let client = match Client::connect(socket).await {
        Ok((client, _)) => client,
        Err(e) => {
            bundle.error("the daemon", e);
            return (site, ports);
        }
    };
    let networks = match client.call::<Vec<NetworkInfo>>(Request::Networks).await {
        Ok(list) => list.into_iter().map(|n| n.name).collect(),
        Err(e) => {
            bundle.error("the networks", e);
            vec![api::DEFAULT_NETWORK.to_string()]
        }
    };
    for name in networks {
        if name != api::DEFAULT_NETWORK && api::network_name_error(&name).is_some() {
            bundle.error(
                "the networks",
                format!("left out {:?}, not a name of a network", text::line(&name)),
            );
            continue;
        }
        let (dir, net) = if name == api::DEFAULT_NETWORK {
            (String::new(), None)
        } else {
            (format!("networks/{name}/"), Some(name.clone()))
        };
        let client = client.clone().for_network(net);
        let part = |file: &str| format!("{dir}{file}");
        for request in NETWORK_REQUESTS {
            match request {
                Request::Status => match client.call::<Status>(request).await {
                    Ok(st) => {
                        if site.is_none() {
                            site.clone_from(&st.site);
                        }
                        bundle.sites.extend(st.site_id.clone());
                        ports.extend(st.trunks.iter().map(|t| t.name.clone()));
                        ports.extend(st.peers.iter().map(|p| p.port.clone()));
                        bundle.json(&part(STATUS), &st);
                        bundle.json(&part(CHECK), &check_json(&st));
                    }
                    Err(e) => bundle.error(&part(STATUS), e),
                },
                Request::Subscribe => match client.call::<Vec<Event>>(request).await {
                    Ok(log) => bundle.json(&part(LOG), &log),
                    Err(e) => bundle.error(&part(LOG), e),
                },
                Request::GetConfig => match client.call::<ConfigTexts>(request).await {
                    Ok(cfg) => {
                        if let Ok(parsed) = config::parse_network(&cfg.network)
                            && let Some(network) = parsed.network
                        {
                            let ids = network.sites.iter().map(|s| s.id.to_string());
                            bundle.sites.extend(ids);
                        }
                        if cfg.configured {
                            bundle.add(&part(NETWORK), cfg.network);
                        }
                        bundle.add(&part(LOCAL), cfg.local);
                    }
                    Err(e) => bundle.error(&part(NETWORK), e),
                },
                Request::Changes => match client.call::<Vec<api::ChangeEntry>>(request).await {
                    // Without the Unix users who made them: they stay on
                    // this box.
                    Ok(changes) => bundle.json(&part(HISTORY), &without_users(changes)),
                    Err(e) => bundle.error(&part(HISTORY), e),
                },
                _ => {}
            }
        }
    }
    (site, ports)
}

/// Whether `name` is a path within the bundle: of plain names only, no
/// `..`, no root.
fn within(name: &str) -> bool {
    !name.is_empty()
        && Path::new(name)
            .components()
            .all(|c| matches!(c, Component::Normal(_)))
}

/// What the bundle is named after: the site, where it is a site name, else
/// the host where its name is a plain one, else `box`.
fn label(site: Option<&str>, host: &str) -> String {
    let plain = |name: &str| {
        !name.is_empty()
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            && within(name)
    };
    match site {
        Some(site) if site_name_error(site).is_none() => site.to_string(),
        _ if plain(host) => host.to_string(),
        _ => "box".into(),
    }
}

/// The changes kept without the Unix users who made them.
fn without_users(changes: Vec<api::ChangeEntry>) -> Vec<api::ChangeEntry> {
    changes
        .into_iter()
        .map(|e| api::ChangeEntry { user: None, ..e })
        .collect()
}

/// Writes the parts into a directory `stem` and that into the archive
/// `path` (tar of the system; readable by its owner only), by way of a
/// temporary directory.
fn write_archive(path: &Path, stem: &str, parts: &Parts) -> Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
    let random: u64 = std::time::UNIX_EPOCH
        .elapsed()
        .map_or(0, |d| d.as_nanos() as u64);
    let tmp = std::env::temp_dir().join(format!(
        ".wanderlan-support-{}-{random:x}",
        std::process::id()
    ));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&tmp)
        .with_context(|| format!("cannot create {}", tmp.display()))?;
    let _gone = RemoveDir(tmp.clone());
    let top = tmp.join(stem);
    for (name, content) in &parts.0 {
        let file = top.join(name);
        if let Some(dir) = file.parent() {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .with_context(|| format!("cannot create {}", dir.display()))?;
        }
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&file)
            .and_then(|mut f| f.write_all(content))
            .with_context(|| format!("cannot write {}", file.display()))?;
    }
    let out = create_private(path)?;
    let status = Command::new("tar")
        .arg("-czf")
        .arg("-")
        .arg("-C")
        .arg(&tmp)
        .arg(stem)
        .stdin(Stdio::null())
        .stdout(out)
        .status();
    match status {
        Ok(s) if s.success() => Ok(()),
        failed => {
            let _ = std::fs::remove_file(path);
            match failed {
                Ok(s) => bail!("tar failed ({s})"),
                Err(e) => bail!("cannot run tar: {e}"),
            }
        }
    }
}

/// Removes a directory with what is in it when dropped.
#[derive(Debug)]
struct RemoveDir(PathBuf);

impl Drop for RemoveDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// What a command of the system gave.
#[derive(Debug, Default)]
struct Ran {
    out: Vec<u8>,
    /// Why there is not all of it: it could not run, did not end in time,
    /// failed, or said something on stderr.
    problem: Option<String>,
}

/// Runs a command of the system, at most [`RUN_LIMIT`].
fn run(program: &str, args: &[&str]) -> Ran {
    let spawned = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    let mut child = match spawned {
        Ok(child) => child,
        Err(e) => {
            return Ran {
                out: Vec::new(),
                problem: Some(format!("cannot run it: {e}")),
            };
        }
    };
    let out = drain(child.stdout.take());
    let err = drain(child.stderr.take());
    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if started.elapsed() < RUN_LIMIT => {
                std::thread::sleep(Duration::from_millis(20));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    let out = out.join().unwrap_or_default();
    let err = String::from_utf8_lossy(&err.join().unwrap_or_default())
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let problem = match status {
        None => Some(format!("it did not end within {} s", RUN_LIMIT.as_secs())),
        // (systemctl status of a service that does not run: 3, and
        // nothing on stderr.)
        Some(_) if !err.is_empty() => Some(err),
        Some(s) if !s.success() && out.is_empty() => Some(format!("it failed ({s})")),
        Some(_) => None,
    };
    Ran { out, problem }
}

/// Reads a pipe to its end, beside the wait for its command.
fn drain<R: std::io::Read + Send + 'static>(pipe: Option<R>) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        if let Some(mut pipe) = pipe {
            let _ = pipe.read_to_end(&mut bytes);
        }
        bytes
    })
}

/// True if this process runs as root.
pub(super) fn is_root() -> bool {
    use std::os::unix::fs::MetadataExt as _;
    std::fs::metadata("/proc/self").is_ok_and(|m| m.uid() == 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// No part is a secret, nor comes from where the secrets are: the state
    /// directory, the invitations, a backup.
    #[test]
    fn the_bundle_holds_nothing_secret() {
        let names = COMMANDS
            .iter()
            .map(|(name, _, _)| *name)
            .chain(FILES.iter().map(|(name, _)| *name))
            .chain(PARTS.iter().copied());
        for name in names {
            for secret in ["identity", "invit", "backup", "secret", "key", "passphrase"] {
                assert!(!name.contains(secret), "{name}");
            }
        }
        for (name, program, args) in COMMANDS {
            for word in std::iter::once(program).chain(args.iter()) {
                assert!(
                    !word.contains("/var/lib/wanderlan") && !word.contains("/etc/wanderlan"),
                    "{name}: {word}"
                );
            }
        }
        for (name, path) in FILES {
            assert!(!path.contains("wanderlan"), "{name}: {path}");
        }
        for request in NETWORK_REQUESTS {
            assert!(
                matches!(
                    request,
                    Request::Status | Request::Subscribe | Request::GetConfig | Request::Changes
                ),
                "{request:?}"
            );
        }
        // The changes without the users who made them.
        let change = api::ChangeEntry {
            revision: 7,
            time_ms: 0,
            source: api::ChangeKind::Local,
            via: None,
            signers: vec!["hq".into()],
            user: Some("operator".into()),
            added: 1,
            removed: 1,
            fingerprint: "ab".into(),
        };
        let kept = serde_json::to_string(&without_users(vec![change])).unwrap();
        assert!(!kept.contains("operator") && kept.contains("hq"), "{kept}");
    }

    /// No part of the archive keeps a secret that got into it, whatever
    /// wrote it there, and what a fault is found with stays.
    #[test]
    fn a_secret_in_any_part_does_not_get_into_the_archive() {
        use wanderlan_core::identity::Identity;
        use wanderlan_core::join::code_from_bytes;
        use wanderlan_core::signed::names::{Name, Names};
        use wanderlan_core::signed::{Record, Unit};
        let (me, peer) = (
            Identity::from_secret([7; 32]),
            Identity::from_secret([8; 32]),
        );
        let private = me.secret_text().trim().to_string();
        let wireguard = Identity::from_secret(*me.wireguard_secret().as_bytes()).secret_text();
        let wireguard = wireguard.trim();
        let code = code_from_bytes(&[20, 7, 15, 3, 23, 9, 23, 29, 2, 20]);
        // As they would get there: what is kept in the state directory, a
        // message that names one, a part that is JSON.
        let texts = [
            format!("{private}\n"),
            format!("Dec 11 12:00:00 hq wanderland[77]: WARN cannot use key={private}: oops\n"),
            format!("private-key {wireguard} listen-port 51821\n"),
            format!("  \"wireguard\": {{ \"own\": \"{wireguard}\" }},\n"),
            format!("[site.\"{private}\"]\n"),
            format!("[{{\"code\":\"{code}\",\"created_secs\":1}}]\n"),
            format!("wanderlan join 10.8.0.1 {code}\n"),
            format!("Invitation {code} is used up\n"),
            "passphrase = correct horse battery\n".to_string(),
            "WANDERLAN_PASSPHRASE=correct horse battery\n".to_string(),
            "{\"text\":\"the passphrase: correct horse battery\"}\n".to_string(),
            "  \"psk\": \"correct horse battery\",\n".to_string(),
        ];
        let secrets = [private.as_str(), wireguard, &code, "horse"];
        let names = COMMANDS
            .iter()
            .map(|(name, _, _)| *name)
            .chain(FILES.iter().map(|(name, _)| *name))
            .chain(PARTS.iter().copied());
        // What is no secret, though it looks a bit like one: among others a
        // name of the network and a signature with it, as the text to other
        // sites has them.
        let name = Name {
            server: me.id(),
            random: [9; 16],
        };
        let record = Record {
            unit: Unit::Site(peer.id()),
            seq: 7,
            signer: peer.id(),
            signature: [8; 64],
            proof: Some([7; 64]),
        };
        let keep = format!(
            "site \"{}\" [site.\"{}\"]\n{} K7F3Q-… 10000-20000 aa:bb:cc:dd:ee:ff\n\
             tcp dport 49152-65535 accept\nthe site's key changed: another box?\n\
             {}# wanderlan: {}\n",
            me.id(),
            peer.id(),
            "0f".repeat(32),
            Names::default().header(Some(&name)),
            record.line(),
        );
        let with_sites = || Bundle {
            sites: [&me, &peer].map(|i| i.id().to_string()).into(),
            ..Bundle::default()
        };
        let mut bundle = with_sites();
        for name in names {
            for text in &texts {
                bundle.add(name, format!("{keep}{text}{keep}"));
            }
            // (Not text.)
            bundle.add(name, [b"\xff\xfe ", private.as_bytes()].concat());
        }
        let (parts, had) = bundle.finish();
        assert_eq!(had.len(), parts.0.len());
        for (name, content) in &parts.0 {
            let text = String::from_utf8_lossy(content);
            for secret in secrets {
                assert!(!text.contains(secret), "{name}: {text}");
            }
            assert!(
                text.starts_with(&keep) && text.ends_with(&keep) || text.starts_with('\u{fffd}'),
                "{name}: {text}"
            );
        }
        // JSON stays JSON.
        let mut bundle = Bundle::default();
        bundle.json(
            STATUS,
            &serde_json::json!({ "a": texts, "psk": "x", "b": 1 }),
        );
        let (parts, _) = bundle.finish();
        serde_json::from_slice::<serde_json::Value>(&parts.0[0].1).unwrap();
        // Nothing to take out: every byte stays.
        let mut bundle = with_sites();
        bundle.add(NETWORK, keep.clone());
        let (parts, had) = bundle.finish();
        assert_eq!(parts.0[0].1, keep.as_bytes());
        assert!(had.is_empty());
    }

    /// A part goes into the bundle only by a path within it: one of
    /// another name is left out, and errors.txt says so.
    #[test]
    fn a_part_goes_into_the_bundle_only_within_it() {
        let mut bundle = Bundle::default();
        for name in [
            "networks/../../escape/status.json",
            "/etc/escape",
            "networks/lab/status.json",
            "",
        ] {
            bundle.add(name, "x");
        }
        let names: Vec<&str> = bundle.parts.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, ["networks/lab/status.json"]);
        assert_eq!(bundle.errors.len(), 3, "{:?}", bundle.errors);
    }

    /// A network whose name from the daemon is not a valid network name is
    /// left out of the bundle, and errors.txt says so.
    #[tokio::test]
    async fn a_network_without_a_valid_name_is_left_out() {
        use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _};
        let dir = std::env::temp_dir().join(format!("wanderlan-support-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let socket = dir.join("api.sock");
        let _ = std::fs::remove_file(&socket);
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (read, mut write) = stream.into_split();
            let mut lines = tokio::io::BufReader::new(read).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let request: serde_json::Value = serde_json::from_str(&line).unwrap();
                let id = &request["id"];
                let answer = if request["method"] == "networks" {
                    let list = [serde_json::json!({"name": "../../escape", "tag": "x"})];
                    serde_json::json!({"id": id, "result": list})
                } else {
                    serde_json::json!({"id": id, "error": {"message": "no"}})
                };
                let _ = write.write_all(format!("{answer}\n").as_bytes()).await;
            }
        });
        let mut bundle = Bundle::default();
        from_daemon(&socket, &mut bundle).await;
        let _ = std::fs::remove_dir_all(&dir);
        assert!(bundle.parts.is_empty());
        assert_eq!(
            bundle.errors,
            ["the networks: left out \"../../escape\", not a name of a network"]
        );
    }

    /// The archive is named after the site where it has a site name, else
    /// after the host where that has a plain name.
    #[test]
    fn the_archive_is_named_after_a_valid_name() {
        assert_eq!(label(Some("hq"), "gateway"), "hq");
        assert_eq!(label(Some("../hq"), "gateway"), "gateway");
        assert_eq!(label(None, "gw.example.org"), "gw.example.org");
        assert_eq!(label(None, "../gateway"), "box");
        assert_eq!(label(Some("a/b"), ".."), "box");
        assert_eq!(label(None, ""), "box");
    }

    /// `ss` lists the sockets of the lane relay's ports, all ranges of them.
    #[test]
    fn the_relay_sockets_are_those_of_its_ports() {
        for (first, last) in wanderlan_core::relay::PORT_RANGES {
            for end in ["sport", "dport"] {
                let range = format!("( {end} >= :{first} and {end} <= :{last} )");
                assert_eq!(RELAY_SOCKETS.matches(&range).count(), 1, "{range}");
            }
        }
        assert_eq!(RELAY_SOCKETS.matches(" or ").count(), 3, "{RELAY_SOCKETS}");
    }
}
