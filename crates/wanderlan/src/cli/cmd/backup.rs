//! `wanderlan backup` and `wanderlan restore`: the identity, the confirmed
//! configuration, the signatures and the invitations of every network of
//! this box, in a file encrypted with a passphrase (see [`crate::backup`]).
//! The daemon hands out and takes the files in clear; the passphrase stays
//! here.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result, anyhow, bail};
use wanderlan_core::api::{self, NetworkBackup, NetworkInfo, Request, RestoreParams, Restored};

use crate::backup::{self, Contents, Header, Kdf, Saved, Summary};
use crate::cli::cmd::support::is_root;
use crate::client::Client;

/// The shortest passphrase a backup takes.
const MIN_PASSPHRASE: usize = 8;

/// `wanderlan backup`.
pub(crate) async fn backup(
    socket: &Path,
    output: Option<&Path>,
    passphrase_file: Option<&Path>,
) -> Result<ExitCode> {
    // The daemon hands the private key out to root only (it is a file only
    // root reads): said before anything is asked.
    if !is_root() {
        bail!("a backup holds the private key of this box: run it as root (sudo wanderlan backup)");
    }
    let client = Client::connect(socket).await?.0;
    let list: Vec<NetworkInfo> = client.call(Request::Networks).await?;
    let mut taken: Vec<(String, NetworkBackup)> = Vec::new();
    for n in list.iter().filter(|n| n.site.is_some()) {
        let backup: NetworkBackup = for_network(&client, &n.name)
            .call(Request::Backup)
            .await
            .with_context(|| format!("network {}", n.name))?;
        taken.push((n.name.clone(), backup));
    }
    if taken.is_empty() {
        bail!("no network of this box is configured: there is nothing to back up");
    }
    let passphrase = passphrase(passphrase_file, true)?;
    let now = SystemTime::now();
    let site = taken[0].1.site.clone();
    let path = output.map_or_else(
        || PathBuf::from(format!("wanderlan-{site}-{}.backup", date(now))),
        Path::to_path_buf,
    );
    let summaries = taken
        .iter()
        .map(|(name, b)| Summary {
            name: name.clone(),
            site: b.site.clone(),
            revision: b.revision,
        })
        .collect();
    let created = now.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let header = Header::new(summaries, Kdf::standard(), created)?;
    let contents = Contents {
        networks: taken
            .iter()
            .map(|(name, b)| Saved {
                name: name.clone(),
                files: b.files.clone(),
            })
            .collect(),
    };
    let file = backup::seal(&header, &contents, &passphrase)?;
    {
        use std::io::Write as _;
        let mut out = create_private(&path)?;
        out.write_all(&file)
            .and_then(|()| out.sync_all())
            .with_context(|| format!("cannot write {}", path.display()))?;
    }
    let what: Vec<String> = taken
        .iter()
        .map(|(name, b)| format!("network {name} (site {}, revision {})", b.site, b.revision))
        .collect();
    println!("Backed up {} to {}.", what.join(" and "), path.display());
    println!(
        "It holds the keys of this box: keep it safe, and the passphrase apart from it. `wanderlan restore {}` puts it back (on this box after a reset, or on another one).",
        path.display()
    );
    Ok(ExitCode::SUCCESS)
}

/// `wanderlan restore`.
pub(crate) async fn restore(
    socket: &Path,
    file: &Path,
    trunk: Option<String>,
    passphrase_file: Option<&Path>,
) -> Result<ExitCode> {
    if !is_root() {
        bail!(
            "a backup puts the private key of a box onto this one: restore it as root (sudo wanderlan restore {})",
            file.display()
        );
    }
    let bytes = std::fs::read(file).with_context(|| format!("cannot read {}", file.display()))?;
    let (header, _) = backup::header(&bytes)?;
    let client = Client::connect(socket).await?.0;
    let list: Vec<NetworkInfo> = client.call(Request::Networks).await?;
    // Only where these networks are not configured (as for a join):
    // checked before anything changes.
    for n in &header.networks {
        if let Some(site) = list
            .iter()
            .find(|have| have.name == n.name)
            .and_then(|have| have.site.as_ref())
        {
            let net = if n.name == api::DEFAULT_NETWORK {
                String::new()
            } else {
                format!("--net {} ", n.name)
            };
            bail!(
                "network {} is configured on this box (site {site}); a backup goes only into an unconfigured one: `wanderlan {net}reset` first",
                n.name
            );
        }
    }
    let passphrase = passphrase(passphrase_file, false)?;
    let (header, contents) = backup::open(&bytes, &passphrase)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let age = api::duration_words(now.saturating_sub(header.created_secs));
    let made = date(UNIX_EPOCH + std::time::Duration::from_secs(header.created_secs));
    let mut sites = Vec::new();
    for saved in contents.networks {
        let name = saved.name;
        let added = !list.iter().any(|have| have.name == name);
        if added {
            let _: NetworkInfo = client
                .call(Request::AddNetwork(api::NetworkParams {
                    name: name.clone(),
                }))
                .await
                .with_context(|| format!("cannot add network {name}"))?;
        }
        let asked = for_network(&client, &name)
            .call::<Restored>(Request::Restore(RestoreParams {
                files: saved.files,
                trunk: trunk.clone(),
            }))
            .await;
        let restored = match asked {
            Ok(r) => r,
            Err(e) => {
                // A network added for it goes again.
                if added {
                    let _: Result<api::ResetReport, _> = client
                        .call(Request::RemoveNetwork(api::NetworkParams {
                            name: name.clone(),
                        }))
                        .await;
                }
                return Err(anyhow!(e).context(format!("network {name}")));
            }
        };
        println!(
            "Restored network {name}: site {}, revision {}, {} sites (the backup is from {made}, {age} ago).",
            restored.site, restored.revision, restored.sites
        );
        for note in &restored.notes {
            println!("  {note}.");
        }
        sites.push(restored.site);
    }
    let site = sites.first().map_or("<site>", String::as_str);
    println!(
        "- The box this backup comes from must not run any more: this box has its identity now."
    );
    println!(
        "- If this box has another address than that box: `wanderlan site address {site} <address>` on its server (a server: here or on another server)."
    );
    println!(
        "- What changed in the network after the backup comes back from another server. Was this the only server, the backup counts: its clients take it over."
    );
    Ok(ExitCode::SUCCESS)
}

/// The client for network `name` of the box.
fn for_network(client: &Client, name: &str) -> Client {
    client
        .clone()
        .for_network(Some(name.to_string()).filter(|n| n != api::DEFAULT_NETWORK))
}

/// The day of `at` (UTC), e.g. `2026-12-05`.
pub(super) fn date(at: SystemTime) -> String {
    let mut text = humantime::format_rfc3339_seconds(at).to_string();
    text.truncate(10);
    text
}

/// Creates `path` for writing, readable by its owner only (0600); one that
/// exists is not overwritten.
pub(super) fn create_private(path: &Path) -> Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::AlreadyExists => {
                anyhow!(
                    "{} exists already; give another file with -o",
                    path.display()
                )
            }
            _ => anyhow!(e).context(format!("cannot write {}", path.display())),
        })
}

/// The passphrase: the first line of `file`, else asked on the terminal
/// (`twice` for a new backup: typed again, and at least
/// [`MIN_PASSPHRASE`] characters).
fn passphrase(file: Option<&Path>, twice: bool) -> Result<String> {
    use std::io::IsTerminal as _;
    let phrase = if let Some(file) = file {
        let text = std::fs::read_to_string(file)
            .with_context(|| format!("cannot read {}", file.display()))?;
        text.lines().next().unwrap_or_default().to_string()
    } else {
        if !std::io::stdin().is_terminal() {
            bail!("no terminal to ask for the passphrase; give it with --passphrase-file");
        }
        let first = ask_hidden("Passphrase: ")?;
        if twice && ask_hidden("The passphrase again: ")? != first {
            bail!("the two passphrases differ");
        }
        first
    };
    if phrase.is_empty() {
        bail!("the passphrase is empty");
    }
    if twice && phrase.chars().count() < MIN_PASSPHRASE {
        bail!("the passphrase is shorter than {MIN_PASSPHRASE} characters");
    }
    Ok(phrase)
}

/// Asks for a secret on the terminal without showing it.
fn ask_hidden(prompt: &str) -> Result<String> {
    use crossterm::event::{Event, KeyCode, KeyEventKind, KeyModifiers, read};
    use std::io::Write as _;
    eprint!("{prompt}");
    std::io::stderr().flush()?;
    crossterm::terminal::enable_raw_mode().context("cannot switch off the echo")?;
    let typed = (|| -> Result<Option<String>> {
        let mut text = String::new();
        loop {
            match read()? {
                Event::Key(key) if key.kind != KeyEventKind::Release => match key.code {
                    KeyCode::Enter => return Ok(Some(text)),
                    KeyCode::Char('c' | 'd') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                        return Ok(None);
                    }
                    KeyCode::Esc => return Ok(None),
                    KeyCode::Char(c) => text.push(c),
                    KeyCode::Backspace => {
                        text.pop();
                    }
                    _ => {}
                },
                Event::Paste(pasted) => text.push_str(&pasted),
                _ => {}
            }
        }
    })();
    let _ = crossterm::terminal::disable_raw_mode();
    eprintln!();
    typed?.ok_or_else(|| anyhow!("no passphrase given"))
}
