//! The networks of this box: `wanderlan networks`, and a network added
//! for `wanderlan --net <name> join` or `new`.

use std::io::{BufRead as _, Write as _};
use std::path::Path;
use std::process::ExitCode;

use anyhow::{Result, anyhow};
use wanderlan_core::api::{self, Request, ResetReport};

use crate::cli::args::NetworksAction;
use crate::cli::chosen_network;
use crate::client::Client;

/// `wanderlan networks`.
pub(crate) async fn networks(socket: &Path, action: Option<NetworksAction>) -> Result<ExitCode> {
    let client = Client::connect(socket).await?.0;
    match action.unwrap_or(NetworksAction::List { json: false }) {
        NetworksAction::List { json } => {
            let list: Vec<api::NetworkInfo> = client.call(Request::Networks).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&list)?);
                return Ok(ExitCode::SUCCESS);
            }
            for n in &list {
                println!(
                    "{:<12}  tag {}  {}",
                    n.name,
                    n.tag,
                    n.site
                        .as_deref()
                        .map_or_else(|| "not configured".to_string(), |s| format!("site {s}"))
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        NetworksAction::Add { name } => {
            let n: api::NetworkInfo = client
                .call(Request::AddNetwork(api::NetworkParams { name }))
                .await?;
            println!(
                "Network {} added (tag {}). Start it with `wanderlan --net {0}` or join with `wanderlan --net {0} join <address> <code>`.",
                n.name, n.tag
            );
            Ok(ExitCode::SUCCESS)
        }
        NetworksAction::Remove { name, yes } => {
            // Its site there, for the hint to the other sites.
            let site = client
                .call::<Vec<api::NetworkInfo>>(Request::Networks)
                .await
                .ok()
                .and_then(|list| list.into_iter().find(|n| n.name == name))
                .and_then(|n| n.site);
            if !yes {
                println!(
                    "This resets network {name} on this box (its tunnels, rules, configuration,\n\
                     identity and invitations here) and removes it."
                );
                print!("Type \"remove\" to continue: ");
                std::io::stdout().flush()?;
                let mut answer = String::new();
                std::io::stdin().lock().read_line(&mut answer)?;
                if answer.trim() != "remove" {
                    println!("Nothing was changed.");
                    return Ok(ExitCode::FAILURE);
                }
            }
            let report: ResetReport = client
                .call(Request::RemoveNetwork(api::NetworkParams {
                    name: name.clone(),
                }))
                .await?;
            if report.problems.is_empty() {
                println!("Network {name} was removed ({} changes).", report.removed);
                if let Some(site) = site {
                    println!(
                        "The other sites of the network still list this box as \"{site}\": remove it there with `wanderlan site remove {site}` (with `--net` if it is not their default network)."
                    );
                }
                Ok(ExitCode::SUCCESS)
            } else {
                eprintln!(
                    "Network {name} was removed, but: {}",
                    report.problems.join("; ")
                );
                Ok(ExitCode::FAILURE)
            }
        }
    }
}

/// Removes a network added for a join or a new network that did not work.
pub(crate) async fn remove_added_network(socket: &Path, name: &str) -> Result<()> {
    let client = Client::connect(socket).await?.0;
    let _: ResetReport = client
        .call(Request::RemoveNetwork(api::NetworkParams {
            name: name.to_string(),
        }))
        .await?;
    eprintln!("Network {name} was removed from this box again.");
    Ok(())
}

/// Adds the chosen network to the box if it does not have it yet (a join
/// into a new network).
pub(crate) async fn add_chosen_network(socket: &Path) -> Result<Option<String>> {
    let Some(name) = chosen_network() else {
        return Ok(None);
    };
    let client = Client::connect(socket).await?.0;
    let list: Vec<api::NetworkInfo> = client
        .call(Request::Networks)
        .await
        .map_err(|e| anyhow!("the daemon cannot choose a network: {e}"))?;
    if list.iter().any(|n| n.name == name) {
        return Ok(None);
    }
    let n: api::NetworkInfo = client
        .call(Request::AddNetwork(api::NetworkParams { name }))
        .await?;
    println!("Network {} added to this box (tag {}).", n.name, n.tag);
    Ok(Some(n.name))
}
