//! Non-interactive subcommands for scripts.

mod args;
mod cmd;
mod edit;
#[cfg(test)]
mod manual;

use std::io::IsTerminal as _;
use std::path::Path;
use std::process::ExitCode;

use anyhow::{Context as _, Result, bail};
use wanderlan_core::api::{self, ConfigTexts, Confirmed, Done, Request, UnblockParams};

use crate::client::Client;
use crate::tui::{self, TuiOptions};
use args::Command;
use cmd::backup::{backup, restore};
use cmd::breakout::{breakout, upnp};
use cmd::changes::{history, revert};
use cmd::files::{apply, init, validate};
use cmd::forward::forward;
use cmd::inspect::{check, check_unknown, macs, status, vlan};
use cmd::interface::interface;
use cmd::invite::invite;
use cmd::join::{join_network, new_network};
use cmd::log::log;
use cmd::measure::{perf, speedtest, tune};
use cmd::networks::{add_chosen_network, networks, remove_added_network};
use cmd::settings::{set_trunk, settings};
use cmd::sites::{
    confirm_identity, encrypt, manage, map_command, rename, set_network_vlans, set_online,
    set_own_vlans, set_role, set_tunnel_vlans, site_command,
};
use cmd::support::support;
use cmd::system::{kernel, reset};

pub use args::Args;

// The terminal UI's forms parse the validity of invitations as the
// arguments do.
pub use args::parse_validity;

/// The network chosen on the command line (`None`: the default network).
static NETWORK: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();

/// The network the requests are for.
fn chosen_network() -> Option<String> {
    NETWORK
        .get()
        .cloned()
        .flatten()
        .filter(|n| n != api::DEFAULT_NETWORK)
}

/// A command for the user to run next, in quotes: with `--net` when another
/// network than the default one was chosen.
fn wl(rest: &str) -> String {
    let net = chosen_network().map_or_else(String::new, |n| format!(" --net {n}"));
    let sep = if rest.is_empty() { "" } else { " " };
    format!("`wanderlan{net}{sep}{rest}`")
}

/// What a rollback did: the previous configuration is back where there was
/// one (`configured` after it), else the first one is gone.
pub(crate) fn rolled_back(configured: bool) -> &'static str {
    if configured {
        "Rolled back to the previous configuration."
    } else {
        "Rolled back: this site is not configured any more."
    }
}

/// `wanderlan check` that failed before it asked the daemon: its answer
/// UNKNOWN (exit code 3), as a monitoring check gives it. `None` for every
/// other command.
pub fn check_failed(args: &Args, why: &str) -> Option<ExitCode> {
    match &args.command {
        Some(Command::Check { json, .. }) => Some(check_unknown(why, *json)),
        _ => None,
    }
}

/// A command line that clap refuses: for `wanderlan check` UNKNOWN (exit
/// code 3, the error on stderr too), else as clap has it (help and version
/// included).
pub fn parse_failed(e: &clap::Error, args: &[String]) -> ExitCode {
    if let Some(json) = args::check_line(args)
        && e.use_stderr()
    {
        let _ = e.print();
        let text = e.to_string();
        let first = text.lines().next().unwrap_or_default();
        return check_unknown(first.strip_prefix("error: ").unwrap_or(first), json);
    }
    e.exit()
}

/// Runs the selected subcommand.
pub async fn run(args: Args) -> Result<ExitCode> {
    let socket = args.socket.clone();
    if let Some(name) = &args.net
        && name != api::DEFAULT_NETWORK
        && let Some(e) = api::network_name_error(name)
    {
        let why = format!("--net: {e}");
        if let Some(code) = check_failed(&args, &why) {
            return Ok(code);
        }
        bail!("{why}");
    }
    let _ = NETWORK.set(args.net.clone());
    match args.command {
        None => {
            // Whether the box has the network, before the screen changes.
            let network = chosen_network();
            if network.is_some() {
                connect(&socket).await?;
            }
            tui::run(
                &socket,
                TuiOptions {
                    mouse: args.mouse,
                    network,
                },
            )
            .await?;
            Ok(ExitCode::SUCCESS)
        }
        Some(Command::Validate { file, local, json }) => validate(&file, local.as_deref(), json),
        Some(Command::Kernel { json }) => kernel(json).await,
        Some(Command::Init { dir, force }) => init(dir.as_deref(), force),
        Some(Command::Status { json }) => status(&socket, json).await,
        Some(Command::Check { json, timeout }) => Ok(check(&socket, json, timeout).await),
        Some(Command::Apply {
            network,
            local,
            change,
        }) => apply(&socket, network.as_deref(), local.as_deref(), change).await,
        Some(Command::Confirm) => {
            let client = connect(&socket).await?;
            let c: Confirmed = client.call(Request::Confirm).await?;
            println!("Confirmed; network revision {} is in effect.", c.revision);
            Ok(ExitCode::SUCCESS)
        }
        Some(Command::Rollback) => {
            let client = connect(&socket).await?;
            let _: Done = client.call(Request::Rollback).await?;
            let now: ConfigTexts = client.call(Request::GetConfig).await?;
            println!("{}", rolled_back(now.configured));
            Ok(ExitCode::SUCCESS)
        }
        Some(Command::Export) => {
            let client = connect(&socket).await?;
            let cfg: ConfigTexts = client.call(Request::GetConfig).await?;
            if !cfg.configured {
                bail!("this site is not configured yet");
            }
            // Into a file or a pipe as it is, to be applied again.
            if std::io::stdout().is_terminal() {
                print!("{}", cfg.network);
            } else {
                crate::terminal::out(&cfg.network);
            }
            Ok(ExitCode::SUCCESS)
        }
        Some(Command::Unblock { port }) => {
            let client = connect(&socket).await?;
            let _: Done = client
                .call(Request::Unblock(UnblockParams { port: port.clone() }))
                .await?;
            println!(
                "{port} is enabled again; the loop guard shuts it down again if the loop is still there."
            );
            Ok(ExitCode::SUCCESS)
        }
        Some(Command::Log { follow, json }) => log(&socket, follow, json).await,
        Some(Command::Vlan { vid, json }) => vlan(&socket, &vid, json).await,
        Some(Command::Macs { filter, json }) => macs(&socket, &filter, json).await,
        Some(Command::Probe) => {
            let client = connect(&socket).await?;
            let _: Done = client.call(Request::ProbeNow).await?;
            println!("Measuring the path MTU to all peers; see {}.", wl("status"));
            Ok(ExitCode::SUCCESS)
        }
        Some(Command::Perf { seconds, json }) => perf(&socket, seconds, json).await,
        Some(Command::Tune { site, json }) => tune(&socket, &site, json).await,
        Some(Command::Speedtest {
            site,
            seconds,
            json,
        }) => speedtest(&socket, &site, seconds, json).await,
        Some(Command::Invite { action, rules }) => invite(&socket, action, rules).await,
        Some(Command::Online {
            site,
            identity,
            change,
        }) => match identity {
            Some(key) => confirm_identity(&socket, &site, key, change).await,
            None => set_online(&socket, &site, true, change).await,
        },
        Some(Command::Offline { site, change }) => set_online(&socket, &site, false, change).await,
        Some(Command::Role {
            site,
            role,
            uplink,
            plain,
            change,
        }) => set_role(&socket, site, role, uplink, plain, change).await,
        Some(Command::Encrypt { words, all, change }) => encrypt(&socket, words, all, change).await,
        Some(Command::Trunk {
            site,
            interface,
            change,
        }) => set_trunk(&socket, &site, &interface, change).await,
        Some(Command::Settings {
            setting,
            value,
            mode,
            json,
            change,
        }) => {
            settings(
                &socket,
                setting,
                value.as_deref(),
                mode.as_deref(),
                json,
                change,
            )
            .await
        }
        Some(Command::OwnVlans {
            site,
            vlans,
            change,
        }) => set_own_vlans(&socket, site, vlans, change).await,
        Some(Command::Site { action }) => site_command(&socket, action).await,
        Some(Command::Map { action }) => map_command(&socket, action).await,
        Some(Command::Vlans { vlans, change }) => set_network_vlans(&socket, vlans, change).await,
        Some(Command::TunnelVlans {
            site,
            other,
            vlans,
            change,
        }) => set_tunnel_vlans(&socket, &site, &other, &vlans, change).await,
        Some(Command::Breakout {
            site,
            vlans,
            state,
            uplink,
            except,
            upnp,
            natpmp,
            check,
            forget,
            json,
            change,
        }) => {
            breakout(
                &socket, site, vlans, state, uplink, except, upnp, natpmp, *check, *forget, json,
                change,
            )
            .await
        }
        Some(Command::Rename {
            site,
            new_name,
            change,
        }) => rename(&socket, &site, &new_name, change).await,
        Some(Command::Manage {
            site,
            changes,
            change,
        }) => manage(&socket, site, changes, change).await,
        Some(Command::New {
            name,
            address,
            trunk,
            vlans,
            change,
        }) => {
            // A dry run adds no network: it needs one the box has.
            let added = if change.dry_run {
                None
            } else {
                add_chosen_network(&socket).await?
            };
            let made = new_network(&socket, name, address, trunk, vlans, change).await;
            // A network added for it goes again if it did not work.
            if made.is_err()
                && let Some(name) = added
            {
                let _ = remove_added_network(&socket, &name).await;
            }
            made
        }
        Some(Command::Join {
            target,
            code,
            name,
            trunk,
        }) => {
            let added = add_chosen_network(&socket).await?;
            let joined = join_network(&socket, &target, &code, name, trunk).await;
            // A network added for a join that did not work goes again (an
            // error after the join went through is an exit code instead).
            if joined.is_err()
                && let Some(name) = added
            {
                let _ = remove_added_network(&socket, &name).await;
            }
            joined
        }
        Some(Command::Reset { yes }) => reset(&socket, yes).await,
        Some(Command::Networks { action }) => networks(&socket, action).await,
        Some(Command::Upnp { action }) => upnp(&socket, action).await,
        Some(Command::Forward { action }) => forward(&socket, action).await,
        Some(Command::Interface { action }) => interface(&socket, action).await,
        Some(Command::History {
            revision,
            count,
            json,
        }) => history(&socket, revision, count, json).await,
        Some(Command::Revert {
            revision,
            to,
            change,
        }) => revert(&socket, revision, to, change).await,
        Some(Command::Backup {
            output,
            passphrase_file,
        }) => backup(&socket, output.as_deref(), passphrase_file.as_deref()).await,
        Some(Command::Restore {
            file,
            trunk,
            passphrase_file,
        }) => restore(&socket, &file, &trunk, passphrase_file.as_deref()).await,
        Some(Command::Support { output }) => support(&socket, output.as_deref()).await,
    }
}

/// Connects to the daemon, for the chosen network; one the box does not
/// have is an error (with the ones it has).
async fn connect(socket: &Path) -> Result<Client> {
    connect_to(socket, chosen_network()).await
}

async fn connect_to(socket: &Path, network: Option<String>) -> Result<Client> {
    let client = Client::connect(socket).await?.0;
    let Some(name) = network else {
        return Ok(client);
    };
    // (The cause stays: `wanderlan check` tells a daemon gone from one
    // that answers.)
    let list: Vec<api::NetworkInfo> = client
        .call(Request::Networks)
        .await
        .context("the daemon cannot choose a network")?;
    if !list.iter().any(|n| n.name == name) {
        let names: Vec<&str> = list.iter().map(|n| n.name.as_str()).collect();
        bail!(
            "this box has no network {name} (it has: {}); `wanderlan networks add {name}` adds it",
            names.join(", ")
        );
    }
    Ok(client.for_network(Some(name)))
}

/// `server`, `client of <uplink>`, or `client of <uplink> + server` for a
/// client with clients of its own.
fn role_text(uplink: Option<&str>, has_clients: bool) -> String {
    wanderlan_core::topology::role(uplink, has_clients)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::ClientError;
    use tokio::io::AsyncBufReadExt as _;

    /// A daemon that drops the connection while the network is chosen:
    /// the error keeps it as the cause (`wanderlan check` makes it
    /// CRITICAL, not UNKNOWN).
    #[tokio::test]
    async fn a_daemon_gone_while_the_network_is_chosen_stays_the_cause() {
        let dir = std::env::temp_dir().join(format!("wanderlan-cli-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let socket = dir.join("api.sock");
        let _ = std::fs::remove_file(&socket);
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            // The request is read, then the connection goes.
            let mut lines = tokio::io::BufReader::new(stream).lines();
            let _ = lines.next_line().await;
        });
        let e = connect_to(&socket, Some("lab".into())).await.unwrap_err();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            matches!(e.downcast_ref::<ClientError>(), Some(ClientError::Closed)),
            "{e:#}"
        );
        assert_eq!(
            format!("{e:#}"),
            "the daemon cannot choose a network: the connection to the daemon was closed"
        );
    }

    /// A daemon that takes no more connections makes `wanderlan check`
    /// CRITICAL: the site cannot be told from one that does not answer.
    #[tokio::test]
    async fn a_refused_check_is_critical() {
        let dir = std::env::temp_dir().join(format!("wanderlan-check-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let socket = dir.join("api.sock");
        crate::client::tests::refusing(&socket);
        let level = cmd::inspect::check(&socket, true, std::time::Duration::from_secs(5)).await;
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(level, ExitCode::from(2));
    }
}
