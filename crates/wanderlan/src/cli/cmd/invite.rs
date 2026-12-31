//! `wanderlan invite`: invitations for new sites.

use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use anyhow::Result;
use wanderlan_core::api::{self, Done, Invitation, InviteParams, Request};
use wanderlan_core::config;
use wanderlan_core::times;

use crate::cli::args::{InviteAction, RuleArgs};
use crate::cli::{connect, wl};
use crate::client::Client;

pub(crate) async fn invite(
    socket: &Path,
    action: Option<InviteAction>,
    rules: RuleArgs,
) -> Result<ExitCode> {
    let client = connect(socket).await?;
    match action {
        None => {
            let inv: Invitation = client.call(Request::Invite(rules.into_rules())).await?;
            let first = at_once(&inv);
            println!(
                "Invitation {} created. On the new site run{}:\n",
                inv.code,
                if first.len() > 1 { " one of" } else { "" }
            );
            for command in &first {
                println!("    {command}");
            }
            println!();
            let all = with_public(&client, vec![inv.clone()]).await;
            // (Used or deleted meanwhile: as it was.)
            let inv = all
                .iter()
                .find(|i| i.code == inv.code)
                .cloned()
                .unwrap_or(inv);
            print_public(std::slice::from_ref(&inv), &first);
            if both_families(&inv) {
                println!(
                    "Its tunnel runs over IPv4 or IPv6, as the address in the command it joins with."
                );
            }
            // A private address: where a box outside the LAN or VPN joins.
            if let Some(note) = &inv.note {
                println!("{note}");
            }
            println!("Rules for the new site: {}.", inv.rules.summary());
            let name = inv.rules.name.as_deref().unwrap_or("<site>");
            // Who may is what the invitation gives the new site.
            let online = wl(&format!("online {name} --confirm"));
            match inv.rules.changes() {
                config::Changes::Server => {
                    println!("It starts offline; take it online here with {online}.");
                }
                config::Changes::Client => println!(
                    "It starts offline; only the new site may take itself online: there, after joining, with {online}."
                ),
                config::Changes::Both => println!(
                    "It starts offline; take it online here, or on the new site after joining, with {online}."
                ),
            }
            println!(
                "The code works once and is {} ({}).",
                validity(&inv),
                wl(&format!("invite delete {}", inv.code))
            );
        }
        Some(InviteAction::List { json }) => {
            let list: Vec<Invitation> = client.call(Request::Invites).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&list)?);
                return Ok(ExitCode::SUCCESS);
            }
            if list.is_empty() {
                println!("No open invitations.");
                return Ok(ExitCode::SUCCESS);
            }
            let mut shown = Vec::new();
            for inv in &list {
                let created = times::format_rfc3339_seconds(
                    std::time::UNIX_EPOCH + Duration::from_secs(inv.created_secs),
                );
                let state = if inv.in_use {
                    "  (a site is joining with it)"
                } else {
                    ""
                };
                let commands = at_once(inv);
                let mut commands = commands.iter();
                let first = commands.next().map_or("", String::as_str);
                println!("{}  created {created}  {first}{state}", inv.code);
                for command in commands {
                    println!("             or: {command}");
                }
                println!("             {}", validity(inv));
                println!("             rules: {}", inv.rules.summary());
                shown.extend(at_once(inv));
            }
            let all = with_public(&client, list).await;
            if all.iter().any(|i| !i.commands(true).is_empty()) {
                println!();
            }
            print_public(&all, &shown);
        }
        Some(InviteAction::Delete { code }) => {
            let _: Done = client
                .call(Request::DeleteInvite(InviteParams { code: code.clone() }))
                .await?;
            println!("Invitation {code} deleted.");
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// The commands that need no question: those for the LAN or VPN of this site,
/// or for its own public addresses where it has no other.
fn at_once(inv: &Invitation) -> Vec<String> {
    let internal = inv.commands(false);
    let commands = if internal.is_empty() {
        inv.commands(true)
    } else {
        internal
    };
    commands.into_iter().map(String::from).collect()
}

/// The invitations with the public addresses of this site, which the daemon
/// asks for (up to two seconds). Whatever goes wrong: `list` as it is.
async fn with_public(client: &Client, list: Vec<Invitation>) -> Vec<Invitation> {
    crate::terminal::rest_may_go();
    client.call(Request::InvitesPublic).await.unwrap_or(list)
}

/// Prints the commands for a new site on the internet but for those `shown`
/// before, if there are any, and what a router has to do.
fn print_public(list: &[Invitation], shown: &[String]) {
    let router = list.iter().find_map(|i| i.router.as_deref());
    let commands: Vec<&str> = list
        .iter()
        .flat_map(|i| i.commands(true))
        .filter(|c| !shown.iter().any(|s| s == c))
        .collect();
    match (commands.is_empty(), router) {
        (true, None) => {}
        (true, Some(router)) => println!("From the internet, {router}."),
        (false, router) => {
            let router = router.map_or_else(String::new, |r| format!(" ({r})"));
            println!("From the internet{router}:\n");
            for command in commands {
                println!("    {command}");
            }
            println!();
        }
    }
}

/// Whether a new site can join over IPv4 and over IPv6.
fn both_families(inv: &Invitation) -> bool {
    let over = |v6: bool| inv.ways.iter().any(|w| w.address.is_ipv6() == v6);
    over(false) && over(true)
}

/// How long an invitation is still valid, in words.
fn validity(inv: &Invitation) -> String {
    match inv.expires_secs {
        None => "valid until it is used or deleted".into(),
        Some(at) => {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            if at <= now {
                "expired".into()
            } else {
                format!("valid for {}", api::duration_words(at - now))
            }
        }
    }
}
