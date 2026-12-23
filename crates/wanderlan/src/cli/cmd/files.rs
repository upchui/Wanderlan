//! The configuration files: checking, writing examples, applying.

use std::collections::BTreeMap;
use std::path::Path;
use std::process::ExitCode;

use anyhow::{Context as _, Result, bail};
use wanderlan_core::api::{
    Applied, ApplyFilesParams, ApplyParams, ConfigInput, ConfigTexts, Confirmed, Interface,
    Request, Validation,
};
use wanderlan_core::config::{self, ConfigFile, Severity};

use crate::cli::args::ChangeArgs;
use crate::cli::edit::{carrying_box, carrying_trunks, finish, running_config, settle};
use crate::cli::{connect, wl};

const EXAMPLE_NETWORK: &str = include_str!("../../../../../packaging/examples/network.toml");
const EXAMPLE_LOCAL: &str = include_str!("../../../../../packaging/examples/local.toml");

/// `json`: the result as [`Validation`] (without a diff: there is nothing
/// it is compared with); the exit code is the same.
pub(crate) fn validate(file: &Path, local: Option<&Path>, json: bool) -> Result<ExitCode> {
    let network_text =
        std::fs::read_to_string(file).with_context(|| format!("cannot read {}", file.display()))?;
    let local_text = local
        .map(|p| std::fs::read_to_string(p).with_context(|| format!("cannot read {}", p.display())))
        .transpose()?;
    let diags = config::check(&network_text, local_text.as_deref());
    if json {
        let valid = !diags.iter().any(|d| d.severity == Severity::Error);
        let validation = Validation {
            valid,
            diagnostics: diags,
            diff: String::new(),
        };
        println!("{}", serde_json::to_string_pretty(&validation)?);
        return Ok(if valid {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        });
    }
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
    // The ports the tunnels run over now: one of them that the change makes
    // a trunk port holds `--confirm` (as in `wanderlan trunk`). Which are
    // attached already: those of `local.toml` before it (none if
    // unreadable) that are ports of a bridge now.
    let (carrying, before) = if change.confirm {
        let interfaces: Vec<Interface> = client.call(Request::Interfaces).await?;
        let carrying: Vec<Interface> = interfaces
            .into_iter()
            .filter(|i| !i.carries.is_empty())
            .collect();
        let before = if carrying.is_empty() {
            None
        } else {
            let texts: ConfigTexts = client.call(Request::GetConfig).await?;
            running_config(&texts).ok().map(|(_, local)| local)
        };
        (carrying, before)
    } else {
        (Vec::new(), None)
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
                BTreeMap::new(),
            )
            .await;
        }
        Request::Apply(ApplyParams {
            config,
            base_revision: Some(running.revision),
            timeout_secs,
            identity: None,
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
                            risky.extend(carrying_trunks(&local, before.as_ref(), &carrying));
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
                    "Applied. Run {} within {} seconds, otherwise it is rolled back.",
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
