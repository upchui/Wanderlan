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

pub(crate) async fn invite(
    socket: &Path,
    action: Option<InviteAction>,
    rules: RuleArgs,
) -> Result<ExitCode> {
    let client = connect(socket).await?;
    match action {
        None => {
            let inv: Invitation = client.call(Request::Invite(rules.into_rules())).await?;
            println!("Invitation {} created. On the new site run:\n", inv.code);
            println!("    {}\n", inv.command);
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
            }
            for inv in &list {
                let created = times::format_rfc3339_seconds(
                    std::time::UNIX_EPOCH + Duration::from_secs(inv.created_secs),
                );
                let state = if inv.in_use {
                    "  (a site is joining with it)"
                } else {
                    ""
                };
                println!("{}  created {created}  {}{state}", inv.code, inv.command);
                println!("             {}", validity(inv));
                println!("             rules: {}", inv.rules.summary());
            }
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
