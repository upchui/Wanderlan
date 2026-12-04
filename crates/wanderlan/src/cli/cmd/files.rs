//! The configuration files: checking, writing examples, applying.

use std::collections::BTreeMap;
use std::path::Path;
use std::process::ExitCode;

use anyhow::{Context as _, Result, bail};
use wanderlan_core::api::{
    Applied, ApplyFilesParams, ApplyParams, ConfigInput, ConfigTexts, Confirmed, Interface, Request,
};
use wanderlan_core::config::{self, ConfigFile, Diagnostic, Severity};

use crate::cli::args::ChangeArgs;
use crate::cli::edit::{finish, running_config, settle};
use crate::cli::{connect, wl};

const EXAMPLE_NETWORK: &str = include_str!("../../../../../packaging/examples/network.toml");
const EXAMPLE_LOCAL: &str = include_str!("../../../../../packaging/examples/local.toml");

pub(crate) fn validate(file: &Path, local: Option<&Path>) -> Result<ExitCode> {
    let network_text =
        std::fs::read_to_string(file).with_context(|| format!("cannot read {}", file.display()))?;
    let local_text = local
        .map(|p| std::fs::read_to_string(p).with_context(|| format!("cannot read {}", p.display())))
        .transpose()?;
    let diags = config::check(&network_text, local_text.as_deref());
    for d in &diags {
        let label = match (d.file, local) {
            (ConfigFile::Local, Some(p)) => p.display().to_string(),
            _ => file.display().to_string(),
        };
        eprintln!("{}", d.display_with(&label));
    }
    let errors = diags
        .iter()
        .filter(|d| d.severity == Severity::Error)
        .count();
    if errors == 0 {
        println!("{}: configuration is valid", file.display());
        Ok(ExitCode::SUCCESS)
    } else {
        eprintln!("{errors} error(s) found");
        Ok(ExitCode::FAILURE)
    }
}

pub(crate) fn init(dir: Option<&Path>, force: bool) -> Result<ExitCode> {
    let Some(dir) = dir else {
        println!(
            "# ---- network.toml ----\n{EXAMPLE_NETWORK}\n# ---- local.toml ----\n{EXAMPLE_LOCAL}"
        );
        return Ok(ExitCode::SUCCESS);
    };
    std::fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    let files = [
        ("network.toml", EXAMPLE_NETWORK),
        ("local.toml", EXAMPLE_LOCAL),
    ];
    // Both or neither: checked before the first is written.
    if let Some(path) = files
        .iter()
        .map(|(name, _)| dir.join(name))
        .find(|p| p.exists() && !force)
    {
        bail!(
            "{} already exists (use --force to overwrite)",
            path.display()
        );
    }
    for (name, content) in files {
        let path = dir.join(name);
        std::fs::write(&path, content)
            .with_context(|| format!("cannot write {}", path.display()))?;
        println!("wrote {}", path.display());
    }
    Ok(ExitCode::SUCCESS)
}

pub(crate) async fn apply(
    socket: &Path,
    network: Option<&Path>,
    local: Option<&Path>,
    change: ChangeArgs,
) -> Result<ExitCode> {
    let client = connect(socket).await?;
    let files = network.is_none() && local.is_none();
    if change.dry_run && files {
        bail!(
            "--dry-run needs the files to check (--network, --local); `wanderlan validate` checks files without the daemon"
        );
    }
    if !change.dry_run {
        settle(&client).await?;
    }
    // The ports the tunnels run over now: one of them in the trunk of the
    // change holds `--confirm` (as in `wanderlan trunk`).
    let carrying: Vec<Interface> = if change.confirm {
        let interfaces: Vec<Interface> = client.call(Request::Interfaces).await?;
        interfaces
            .into_iter()
            .filter(|i| !i.carries.is_empty())
            .collect()
    } else {
        Vec::new()
    };
    let timeout_secs = change.timeout.map(|t| t.as_secs().max(1));
    let request = if files {
        Request::ApplyFiles(ApplyFilesParams { timeout_secs })
    } else {
        let running: ConfigTexts = client.call(Request::GetConfig).await?;
        let read = |p: &Path| {
            std::fs::read_to_string(p).with_context(|| format!("cannot read {}", p.display()))
        };
        let network_text = match network {
            Some(p) => read(p)?,
            None => running.network.clone(),
        };
        let local_text = match local {
            Some(p) => read(p)?,
            None => running.local.clone(),
        };
        let config = ConfigInput {
            network: network_text,
            local: local_text,
        };
        if change.dry_run {
            return finish(
                &client,
                config,
                running.revision,
                change,
                "apply them",
                None,
            )
            .await;
        }
        Request::Apply(ApplyParams {
            config,
            base_revision: Some(running.revision),
            timeout_secs,
        })
    };
    match client.call::<Applied>(request).await {
        Ok(applied) => {
            for w in &applied.warnings {
                eprintln!("{w}");
            }
            if applied.diff.is_empty() {
                println!("The configuration is unchanged.");
            } else {
                print!("{}", applied.diff);
            }
            for line in &applied.changes {
                println!("  {line}");
            }
            let hold = if change.confirm {
                // What the daemon warned of: the box's addresses, its
                // default route or tunnel packets (also of the other
                // networks of the box) over a trunk port.
                let mut risky = carrying_box(&applied.warnings);
                let unchecked = if carrying.is_empty() {
                    None
                } else {
                    // What is applied now (also the files of /etc/wanderlan).
                    let now = client.call::<ConfigTexts>(Request::GetConfig).await;
                    match now
                        .map_err(anyhow::Error::from)
                        .and_then(|t| running_config(&t))
                    {
                        // (A port with the tunnels it carries named so.)
                        Ok((_, local)) => {
                            risky.extend(carrying_trunks(&local, &carrying));
                            None
                        }
                        Err(e) => Some(format!("its trunk could not be checked ({e:#})")),
                    }
                };
                unchecked.or_else(|| {
                    (!risky.is_empty()).then(|| {
                        let texts: Vec<&str> = risky.values().map(String::as_str).collect();
                        format!(
                            "{} (a port of the bridge no longer carries this host's own traffic)",
                            texts.join("; ")
                        )
                    })
                })
            } else {
                None
            };
            if let Some(why) = hold {
                // Confirming now could keep a change that cuts this site off.
                println!(
                    "Applied now, not confirmed: {why}. Check that everything still works, then run {} within {} seconds, otherwise it is rolled back.",
                    wl("confirm"),
                    applied.confirm_within_secs
                );
            } else if change.confirm {
                let c: Confirmed = client.call(Request::Confirm).await?;
                println!("Applied and confirmed (network revision {}).", c.revision);
            } else {
                println!(
                    "Applied. Run {} within {} seconds, otherwise the previous configuration is restored.",
                    wl("confirm"),
                    applied.confirm_within_secs
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Err(crate::client::ClientError::Api(e)) if !e.diagnostics.is_empty() => {
            let (errors, rest): (Vec<_>, Vec<_>) = e.diagnostics.iter().partition(|d| d.is_error());
            for d in errors.iter().chain(rest.iter()) {
                eprintln!("{d}");
            }
            eprintln!("{}", e.message);
            Ok(ExitCode::FAILURE)
        }
        Err(e) => Err(e.into()),
    }
}

/// The ports of the trunks of `local` that carry tunnels (`carrying`, as
/// the interfaces were before the change), each with it in words.
fn carrying_trunks(local: &config::Local, carrying: &[Interface]) -> BTreeMap<String, String> {
    let ports: std::collections::BTreeSet<&String> = local
        .trunk
        .iter()
        .chain(local.tunnel_trunks.values().flatten())
        .collect();
    carrying
        .iter()
        .filter(|i| ports.contains(&i.name))
        .map(|i| {
            let text = format!(
                "trunk port {} carries the tunnels to {}",
                i.name,
                i.carries.join(", ")
            );
            (i.name.clone(), text)
        })
        .collect()
}

/// The trunk ports the daemon warned of in `warnings` (its trunk check):
/// they carry the addresses of the box, its default route or its tunnel
/// packets (those of the other networks of the box too, over the same
/// port), each with it in words.
fn carrying_box(warnings: &[Diagnostic]) -> BTreeMap<String, String> {
    warnings
        .iter()
        .filter(|w| !w.is_error() && w.file == ConfigFile::Local)
        .filter_map(|w| {
            let (port, _) = w.message.strip_prefix("trunk port ")?.split_once(' ')?;
            let (what, _) = w.message.split_once(": ")?;
            what.contains(" carries ")
                .then(|| (port.to_string(), what.to_string()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use wanderlan_core::identity::SiteId;

    #[test]
    fn a_trunk_port_that_carries_the_tunnels_holds_the_confirmation() {
        let interface = |name: &str, carries: &[&str]| Interface {
            name: name.into(),
            kind: String::new(),
            up: true,
            master: None,
            mtu: 1500,
            managed: false,
            carries: carries.iter().map(ToString::to_string).collect(),
        };
        let carrying = [interface("eth0", &["office"]), interface("eth2", &["lab"])];
        let mut local = config::Local {
            trunk: vec!["eth1".into()],
            ..config::Local::default()
        };
        assert!(carrying_trunks(&local, &carrying).is_empty());
        // The default trunk, or one of a tunnel of its own.
        local.trunk.push("eth0".into());
        local
            .tunnel_trunks
            .insert(SiteId::provisional("lab"), vec!["eth2".into()]);
        assert_eq!(
            carrying_trunks(&local, &carrying)
                .into_values()
                .collect::<Vec<_>>(),
            [
                "trunk port eth0 carries the tunnels to office",
                "trunk port eth2 carries the tunnels to lab"
            ]
        );
    }

    /// The trunk check of the daemon also holds `--confirm`: a port with
    /// the box's address or default route (the tunnels of another network
    /// of the box may run over it).
    #[test]
    fn a_trunk_port_the_daemon_warns_of_holds_the_confirmation() {
        let warning = |path: &str, message: &str| {
            Diagnostic::warning(ConfigFile::Local, config::FieldPath::local(path), message)
        };
        let warnings = [
            warning(
                "trunk",
                "trunk port eth0 carries the addresses of this box (192.168.1.5, 2001:db8::5) and the default route: a port of the bridge does not (the bridge takes its frames), and the box may be cut off (a change not confirmed rolls back after commit_timeout)",
            ),
            warning(
                "tunnels.lab.trunk",
                "trunk port wg0 carries the tunnel packets: a port of the bridge does not (the bridge takes its frames), and the box may be cut off (a change not confirmed rolls back after commit_timeout)",
            ),
            // Others are not about what the port carries.
            warning(
                "tunnels.lab.trunk",
                "the trunk of the tunnel to \"lab\" is the default trunk anyway",
            ),
            warning(
                "bridge",
                "the bridge br0 is replaced by br1: the trunk and the tunnels are off a bridge for a moment",
            ),
        ];
        let held = carrying_box(&warnings);
        assert_eq!(held.keys().collect::<Vec<_>>(), ["eth0", "wg0"]);
        assert!(held["eth0"].ends_with("2001:db8::5) and the default route"));
        assert_eq!(held["wg0"], "trunk port wg0 carries the tunnel packets");
        assert!(carrying_box(&warnings[2..]).is_empty());
    }
}
