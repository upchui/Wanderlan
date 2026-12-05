//! `wanderlan history` and `wanderlan revert`: the changes of the network
//! this site kept, and taking one back.

use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow, bail};
use wanderlan_core::api::{
    ChangeEntry, ChangeKind, KeptRevision, Request, RevisionDiff, RevisionParams,
};
use wanderlan_core::config::{self, Network};
use wanderlan_core::merge3;

use crate::cli::args::ChangeArgs;
use crate::cli::edit::{Edit, edit_network};
use crate::cli::{connect, wl};
use crate::client::Client;

/// `wanderlan history`: the kept revisions, the newest `count`, or what
/// one changed.
pub(crate) async fn history(
    socket: &Path,
    revision: Option<u64>,
    count: usize,
    json: bool,
) -> Result<ExitCode> {
    let client = connect(socket).await?;
    if let Some(revision) = revision {
        let diff: RevisionDiff = client
            .call(Request::ChangeDiff(RevisionParams { revision }))
            .await?;
        if json {
            println!("{}", serde_json::to_string_pretty(&diff)?);
        } else if diff.diff.is_empty() {
            println!("Revision {revision} changed nothing in network.toml but its number.");
        } else {
            if diff.previous.is_none() {
                eprintln!("Revision {revision} is the oldest this site keeps: all of it is shown.");
            }
            print!("{}", diff.diff);
        }
        return Ok(ExitCode::SUCCESS);
    }
    let mut list: Vec<ChangeEntry> = client.call(Request::Changes).await?;
    list.truncate(count);
    if json {
        println!("{}", serde_json::to_string_pretty(&list)?);
        return Ok(ExitCode::SUCCESS);
    }
    if list.is_empty() {
        println!(
            "No changes kept yet: every confirmed revision of the network is kept from now on."
        );
        return Ok(ExitCode::SUCCESS);
    }
    let how: Vec<String> = list.iter().map(ChangeEntry::how).collect();
    let signed: Vec<String> = list.iter().map(signed_by).collect();
    let hw = how.iter().map(String::len).max().unwrap_or(0).max(3);
    let sw = signed.iter().map(String::len).max().unwrap_or(0).max(9);
    println!(
        "{:>8}  {:<20}  {:<hw$}  {:<sw$}  LINES",
        "REVISION", "CONFIRMED", "HOW", "SIGNED BY"
    );
    for ((e, how), signed) in list.iter().zip(&how).zip(&signed) {
        let time = humantime::format_rfc3339_seconds(
            std::time::UNIX_EPOCH + Duration::from_millis(e.time_ms),
        );
        println!(
            "{:>8}  {:<20}  {how:<hw$}  {signed:<sw$}  +{} -{}",
            e.revision,
            time.to_string(),
            e.added,
            e.removed
        );
    }
    println!(
        "\n{} shows what a revision changed, {} takes it back.",
        wl("history <revision>"),
        wl("revert <revision>")
    );
    Ok(ExitCode::SUCCESS)
}

/// The sites that signed a revision, or `-`.
fn signed_by(e: &ChangeEntry) -> String {
    if e.signers.is_empty() {
        "-".into()
    } else {
        e.signers.join(", ")
    }
}

/// `wanderlan revert`: the change of `revision` taken back (the later ones
/// stay), or with `to` the whole network as at that revision; applied like
/// every change (`change`).
pub(crate) async fn revert(
    socket: &Path,
    revision: Option<u64>,
    to: Option<u64>,
    change: ChangeArgs,
) -> Result<ExitCode> {
    let client = connect(socket).await?;
    if let Some(to) = to {
        let at = kept_network(&client, to).await?;
        return edit_network(socket, change, move |network, _| {
            let reverted = merge3::revert_to(&at, network);
            if config::fingerprint(&reverted.network) == config::fingerprint(network) {
                return Ok(Edit::Nothing(format!(
                    "The network is as at revision {to} already."
                )));
            }
            if !reverted.gone.is_empty() {
                eprintln!(
                    "Sites that came after revision {to} go: {}.",
                    reverted.gone.join(", ")
                );
            }
            if !reverted.back.is_empty() {
                eprintln!(
                    "Sites removed after revision {to} come back, with their old keys: {}.",
                    reverted.back.join(", ")
                );
            }
            *network = reverted.network;
            Ok(Edit::Done(format!(
                "The network is put back as at revision {to}"
            )))
        })
        .await;
    }
    let Some(revision) = revision else {
        bail!("name the revision to take back, or --to <revision>");
    };
    let list: Vec<ChangeEntry> = client.call(Request::Changes).await?;
    let Some(at) = list.iter().position(|e| e.revision == revision) else {
        let kept: Vec<String> = list.iter().map(|e| e.revision.to_string()).collect();
        bail!(
            "revision {revision} is not kept on this site (it keeps {}); see {}",
            if kept.is_empty() {
                "none yet".to_string()
            } else {
                kept.join(", ")
            },
            wl("history")
        );
    };
    // (The newest first.)
    let before = list.get(at + 1).map(|e| e.revision).ok_or_else(|| {
        anyhow!(
            "revision {revision} is the oldest this site keeps: the one before it is not kept, so what it changed is not known; {} puts the whole network back as at a revision",
            wl("revert --to <revision>")
        )
    })?;
    // Revisions this site missed (it was away, or fetched a later one at
    // once): what came before it here is more than its change. (One made
    // here is made from the one before it here, also with a revision far
    // ahead: files edited by hand.)
    if list[at].source == ChangeKind::Sync && before.saturating_add(1) < revision {
        let missed = if before + 2 == revision {
            format!("revision {} was", before + 1)
        } else {
            format!("revisions {} to {} were", before + 1, revision - 1)
        };
        bail!(
            "{missed} not kept on this site (the one kept before revision {revision} is {before}), so what revision {revision} changed alone is not known; {} puts the whole network back as at a revision",
            wl("revert --to <revision>")
        );
    }
    let made = kept_network(&client, revision).await?;
    let earlier = kept_network(&client, before).await?;
    edit_network(socket, change, move |network, _| {
        let target = merge3::revert(&made, &earlier, network).map_err(|conflicts| {
            anyhow!(
                "the change of revision {revision} cannot be taken back alone: later changes changed again {}; {} puts the whole network back as at revision {before} (later changes go too)",
                conflicts.join("; "),
                wl(&format!("revert --to {before}"))
            )
        })?;
        if config::fingerprint(&target) == config::fingerprint(network) {
            return Ok(Edit::Nothing(format!(
                "Nothing to take back: what revision {revision} changed is not in effect any more."
            )));
        }
        *network = target;
        Ok(Edit::Done(format!(
            "The change of revision {revision} is taken back"
        )))
    })
    .await
}

/// The network of a kept revision.
async fn kept_network(client: &Client, revision: u64) -> Result<Network> {
    let kept: KeptRevision = client
        .call(Request::RevisionText(RevisionParams { revision }))
        .await?;
    config::parse_network(&kept.network)
        .ok()
        .and_then(|p| p.network)
        .with_context(|| format!("revision {revision} as kept cannot be read"))
}
