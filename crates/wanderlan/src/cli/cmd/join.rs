//! How this box gets into a network: `wanderlan join` with an invitation,
//! or `wanderlan new` for a network of its own.

use std::net::IpAddr;
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use wanderlan_core::api::{
    self, ConfigTexts, Interface, JoinParams, Joined, Request, SiteState, Status,
};
use wanderlan_core::config;
use wanderlan_core::{join, policy};

use crate::cli::args::ChangeArgs;
use crate::cli::edit::{running_config, send_edit};
use crate::cli::{connect, wl};
use crate::client::Client;
use crate::hostinfo;

pub(crate) async fn join_network(
    socket: &Path,
    target: &str,
    code: &str,
    name: Option<String>,
    trunk: Option<String>,
) -> Result<ExitCode> {
    let client = connect(socket).await?;
    let target_at =
        join::parse_target(target, config::DEFAULT_CONTROL_PORT).map_err(|e| anyhow!(e))?;
    let address = target_at.ip();
    let (name, name_is_default) = match name {
        Some(n) => (n, false),
        None => (join::site_name_from_hostname(&hostinfo::hostname()), true),
    };
    let trunk = match trunk {
        Some(t) => t,
        None => {
            let interfaces: Vec<Interface> = client.call(Request::Interfaces).await?;
            let transport = hostinfo::transport_interfaces(hostinfo::route_interface(address));
            hostinfo::choose_trunk(&interfaces, &transport).map_err(|candidates| {
                let via = if transport.is_empty() {
                    String::new()
                } else {
                    format!(" (not {}: the way to {address})", transport.join(" or "))
                };
                if candidates.is_empty() {
                    anyhow!("no interface is left for the trunk{via}; give it with --trunk <interface>")
                } else {
                    anyhow!(
                        "more than one interface could be the trunk: {}{via}; choose one with --trunk <interface>",
                        candidates.join(", ")
                    )
                }
            })?
        }
    };
    println!("Joining via {target} as \"{name}\", trunk {trunk} ...");
    let joined: Joined = client
        .call(Request::Join(JoinParams {
            target: target.to_string(),
            code: code.to_string(),
            name,
            name_is_default,
            trunk,
        }))
        .await
        .map_err(|e| {
            let text = e.to_string();
            if text.contains("choose another name") {
                anyhow!(
                    "{text} ({})",
                    wl(&format!("join {target} {code} --name <name>"))
                )
            } else {
                anyhow!(e)
            }
        })?;
    println!(
        "Received the network configuration from \"{}\": this site is \"{}\", {} sites.",
        joined.via, joined.site, joined.sites
    );
    for note in &joined.notes {
        println!("{note}");
    }
    if let Some(other) = api::join_version_warning(&joined.via, joined.version.as_deref()) {
        println!("WARNING: {other}");
    }
    println!("Waiting until \"{}\" answers ...", joined.via);
    // As long as the daemon waits for the confirmation (the commit timeout
    // of the network), and a little more.
    // From here on the join went through: only a rollback undoes it (an
    // error is an exit code, not an `Err`, so a network added for the join
    // stays).
    let lost = |e: &dyn std::fmt::Display| {
        eprintln!(
            "Error: the join went through, but the daemon does not answer any more ({e}); see {} whether \"{}\" confirmed it.",
            wl("status"),
            joined.via
        );
        Ok(ExitCode::FAILURE)
    };
    let mut deadline = std::time::Instant::now() + Duration::from_secs(120);
    // What the daemon says once the inviting site did not answer for a
    // while (said once, and again with the rollback).
    let mut note: Option<String> = None;
    while std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let st: Status = match client.call(Request::Status).await {
            Ok(st) => st,
            Err(e) => return lost(&e),
        };
        if st.state == SiteState::Unconfigured {
            bail!(
                "{}",
                crate::report::join_rolled_back(&joined.via, target_at, note.as_deref())
            );
        }
        if let Some(p) = &st.pending {
            deadline = std::time::Instant::now() + Duration::from_secs(p.remaining_secs + 10);
            if let Some(said) = p.note.as_ref().filter(|n| note.as_ref() != Some(*n)) {
                println!(
                    "WARNING: {said} Rolled back in {} s unless it answers.",
                    p.remaining_secs
                );
                note = Some(said.clone());
            }
        }
        if st.pending.is_none() {
            // The inviting site confirms on its own once this site answers;
            // only then can it take this site online.
            let mut in_sync = false;
            for _ in 0..30 {
                let Ok(st) = client.call::<Status>(Request::Status).await else {
                    break;
                };
                in_sync = st.peers.iter().any(|p| {
                    // Its name, with the start of its identity where
                    // another site has the same name.
                    let named =
                        p.name == joined.via || p.name.starts_with(&format!("{}#", joined.via));
                    named && p.in_sync == Some(true)
                });
                if in_sync {
                    break;
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            println!(
                "Done: \"{}\" is part of the network (network revision {}). See {}.",
                joined.site,
                st.revision,
                wl("status")
            );
            if !in_sync {
                println!(
                    "\"{}\" has not confirmed the new site yet; check `wanderlan status` there.",
                    joined.via
                );
            }
            // A new site starts offline: its tunnels come up once a site
            // that may takes it online.
            if !st.online {
                let online = wl(&format!("online {} --confirm", joined.site));
                match online_sides(&client).await {
                    Some((true, false)) => {
                        println!("It starts offline: run {online} here to bring its tunnels up.");
                    }
                    Some((true, true)) => println!(
                        "It starts offline: run {online} here or on \"{}\" to bring its tunnels up.",
                        joined.via
                    ),
                    _ => println!(
                        "It starts offline: on \"{}\" run {online} to bring its tunnels up.",
                        joined.via
                    ),
                }
            }
            return Ok(ExitCode::SUCCESS);
        }
    }
    eprintln!(
        "Error: no confirmation in time; see {} and {}",
        wl("status"),
        wl("log")
    );
    Ok(ExitCode::FAILURE)
}

/// Who may take this site online after it joined, by its running
/// configuration: (this site, its server); `None` if that is not known.
async fn online_sides(client: &Client) -> Option<(bool, bool)> {
    let running: ConfigTexts = client.call(Request::GetConfig).await.ok()?;
    let (network, local) = running_config(&running).ok()?;
    let me = local.self_id?;
    let site = network.site(me)?;
    let server = policy::server_of(&network, site)?;
    Some((
        policy::may_change(&network, site, me),
        policy::may_change(&network, site, server),
    ))
}

/// `wanderlan new`: a new network with this site as its only one.
pub(crate) async fn new_network(
    socket: &Path,
    name: Option<String>,
    address: Option<IpAddr>,
    trunk: Option<String>,
    vlans: Option<String>,
    change: ChangeArgs,
) -> Result<ExitCode> {
    let client = connect(socket).await?;
    let st: Status = client.call(Request::Status).await?;
    if st.state != SiteState::Unconfigured {
        bail!(
            "this box is already part of a network (site \"{}\"); a second one gets a name of its own on this box: `wanderlan --net <name> new ...`",
            st.site.as_deref().unwrap_or("?")
        );
    }
    let name = name.unwrap_or_else(|| join::site_name_from_hostname(&hostinfo::hostname()));
    let addresses = hostinfo::host_addresses();
    let address = match address {
        Some(a) => a,
        None => addresses
            .first()
            .map(|h| h.address)
            .ok_or_else(|| anyhow!("no address of this host found; give it with --address <ip>"))?,
    };
    if let Some(warning) = hostinfo::address_warning(address, &addresses) {
        eprintln!("Warning: {warning}.");
    }
    let trunk = match trunk {
        Some(t) => t,
        None => {
            let interfaces: Vec<Interface> = client.call(Request::Interfaces).await?;
            // The interface of the address carries the transport network,
            // and a VPN runs over the one of the default route.
            let transport = hostinfo::transport_interfaces(
                addresses
                    .iter()
                    .find(|h| h.address == address)
                    .map(|h| h.interface.clone()),
            );
            hostinfo::choose_trunk(&interfaces, &transport).map_err(|candidates| {
                if candidates.is_empty() {
                    anyhow!("no interface is left for the trunk; give it with --trunk <interface>")
                } else {
                    anyhow!(
                        "more than one interface could be the trunk: {}; choose one with --trunk <interface>",
                        candidates.join(", ")
                    )
                }
            })?
        }
    };
    let vlans = match vlans.as_deref().map(str::trim) {
        None | Some("") => config::VlanSet::all(),
        Some(text) => text
            .parse()
            .map_err(|e| anyhow!("--vlans {text}: {e} (e.g. native,10-50)"))?,
    };
    let cfg = config::new_network(&name, address, vlans, &trunk).map_err(|e| anyhow!(e))?;
    let local = config::render_local(&cfg.local, Some(&cfg.network));
    let done = format!(
        "Network started: site \"{name}\" at {address}, trunk {trunk}, VLANs {}",
        cfg.network.vlans
    );
    let dry_run = change.dry_run;
    let code = send_edit(&client, None, &cfg.network, local, change, &done).await?;
    if !dry_run {
        println!("The other sites join with an invitation: {}.", wl("invite"));
    }
    Ok(code)
}
