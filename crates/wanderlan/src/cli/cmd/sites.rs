//! The sites of the network and their VLANs: online and offline, role,
//! own VLANs, who manages a client, renaming, adding and removing sites,
//! the VLANs of the network, VLAN mappings and the VLANs of a tunnel.

use std::path::Path;
use std::process::ExitCode;

use anyhow::{Result, anyhow, bail};
use wanderlan_core::api::{ApplyParams, ConfigInput, ConfigTexts, Confirmed, Request};
use wanderlan_core::config;
use wanderlan_core::identity::SiteId;

use crate::cli::args::{MapAction, SiteAction};
use crate::cli::edit::{
    Edit, Known, edit_network, edit_site, running_config, send_apply, send_edit, settle, show_site,
};
use crate::cli::{connect, role_text, wl};

pub(crate) async fn set_online(
    socket: &Path,
    site: &str,
    online: bool,
    confirm: bool,
) -> Result<ExitCode> {
    let word = if online { "online" } else { "offline" };
    edit_site(socket, site, confirm, |entry, _| {
        if entry.online == online {
            return Ok(Edit::Nothing(format!("{site} is already {word}.")));
        }
        entry.online = online;
        Ok(Edit::Done(format!("{site} is {word}")))
    })
    .await
}

/// `wanderlan role`: makes a site a server or a client of another site.
pub(crate) async fn set_role(
    socket: &Path,
    site: String,
    role: String,
    uplink: Option<String>,
    confirm: bool,
) -> Result<ExitCode> {
    let uplink = match (role.as_str(), uplink) {
        ("server", None) => None,
        ("server", Some(_)) => {
            bail!("a server is a client of no site: wanderlan role {site} server")
        }
        (_, Some(up)) => Some(up),
        (_, None) => {
            bail!("name its server: wanderlan role {site} client <server>")
        }
    };
    edit_site(socket, &site, confirm, |entry, known| {
        let uplink = uplink.as_deref().map(|up| known.find(up)).transpose()?;
        let role = role_text(uplink.map(|up| known.label(up)).as_deref(), false);
        if entry.uplink == uplink {
            return Ok(Edit::Nothing(format!(
                "{} is already a {role}.",
                entry.name
            )));
        }
        entry.uplink = uplink;
        // A server has no option of who changes its tunnel.
        if uplink.is_none() {
            entry.changes = config::Changes::default();
        }
        // A server breaks out nothing and forwards no ports: the gateways
        // are there.
        let gone = match (
            uplink.is_none() && !entry.breakout.is_empty(),
            uplink.is_none() && !entry.forward.is_empty(),
        ) {
            (true, true) => "; its local breakout and its port forwards go (a server has none)",
            (true, false) => "; its local breakout goes (a server has none)",
            (false, true) => "; its port forwards go (a server has none)",
            (false, false) => "",
        };
        if uplink.is_none() {
            entry.breakout.clear();
            entry.forward.clear();
        }
        Ok(Edit::Done(format!("{} is a {role}{gone}", entry.name)))
    })
    .await
}

/// `wanderlan own-vlans`: the own VLANs of a site.
pub(crate) async fn set_own_vlans(
    socket: &Path,
    site: String,
    vlans: String,
    confirm: bool,
) -> Result<ExitCode> {
    let own = match vlans.trim() {
        "" | "none" => None,
        text => Some(
            text.parse::<config::VlanSet>()
                .map_err(|e| anyhow!("{text}: {e}"))?,
        ),
    };
    edit_site(socket, &site, confirm, |entry, _| {
        if entry.own_vlans == own {
            return Ok(Edit::Nothing(format!(
                "{} already has these own VLANs.",
                entry.name
            )));
        }
        entry.own_vlans.clone_from(&own);
        Ok(Edit::Done(match &own {
            Some(v) => format!("{} has the own VLANs {v}", entry.name),
            None => format!("{} has no own VLANs", entry.name),
        }))
    })
    .await
}

/// `wanderlan manage`: who changes the tunnel of a client to its server.
pub(crate) async fn manage(
    socket: &Path,
    site: String,
    changes: Option<String>,
    confirm: bool,
) -> Result<ExitCode> {
    let wanted: Option<config::Changes> = changes
        .map(|c| c.parse().map_err(|e: String| anyhow!(e)))
        .transpose()?;
    let edit = move |entry: &mut config::Site, known: &Known| {
        let changes = wanted.unwrap_or(entry.changes);
        let Some(server) = entry.uplink else {
            bail!(
                "\"{}\" is a server: it has no such option, every server may change it",
                entry.name
            );
        };
        let who = match changes {
            config::Changes::Server => {
                format!("only its server \"{}\" changes", known.label(server))
            }
            config::Changes::Client => format!("only \"{}\" itself changes", entry.name),
            config::Changes::Both => format!(
                "its server \"{}\" and \"{}\" itself change",
                known.label(server),
                entry.name
            ),
        };
        let who = format!("{who} its tunnel (VLANs, mappings, breakouts, online state)");
        if wanted.is_none() {
            return Ok(Edit::Nothing(format!(
                "{}: {who}. Change it with {}.",
                entry.name,
                wl(&format!("manage {} server|client|both", entry.name))
            )));
        }
        if entry.changes == changes {
            return Ok(Edit::Nothing(format!("Nothing to change: {who}.")));
        }
        entry.changes = changes;
        Ok(Edit::Done(format!("{}: {who}", entry.name)))
    };
    // Without a value it only shows: no need to wait for a pending change.
    if wanted.is_some() {
        edit_site(socket, &site, confirm, edit).await
    } else {
        show_site(socket, &site, edit).await
    }
}

/// `wanderlan rename`: the site and everything that names it, also
/// `self` and the trunk of the tunnel to it in `local.toml`. Who may is
/// checked by the daemon.
pub(crate) async fn rename(
    socket: &Path,
    site: &str,
    new: &str,
    confirm: bool,
) -> Result<ExitCode> {
    if let Some(msg) = config::site_name_error(new) {
        bail!("\"{new}\": {msg}");
    }
    let client = connect(socket).await?;
    settle(&client).await?;
    let running: ConfigTexts = client.call(Request::GetConfig).await?;
    if !running.configured {
        bail!("this site is not part of a network");
    }
    let (mut network, local) = running_config(&running)?;
    let entry = network.find(site).map_err(|e| anyhow!(e))?;
    let (id, old, provisional) = (entry.id, entry.name.clone(), !entry.has_identity());
    if old == new {
        println!("Nothing to change: the site is called \"{new}\" already.");
        return Ok(ExitCode::SUCCESS);
    }
    // A site known by its name (no box with an identity yet) needs a name
    // of its own; two boxes with identities may share one.
    if provisional && let Some(other) = network.named(new).next() {
        bail!(
            "\"{new}\" is already the name of a site ({}); \"{old}\" is known by its name until its box has an identity, so it needs a name of its own",
            other.address
        );
    }
    let shared = network.named(new).count();
    network.rename_site(id, new);
    let mut local = local;
    // A site known by its name got another provisional identity.
    if provisional {
        local.rekey(id, SiteId::provisional(new));
    }
    let done = if shared > 0 {
        format!(
            "Site \"{old}\" is called \"{new}\" (as {shared} other site{}: they are told apart by their identities)",
            if shared == 1 { "" } else { "s" }
        )
    } else {
        format!("Site \"{old}\" is called \"{new}\"")
    };
    let local = config::render_local(&local, Some(&network));
    send_edit(&client, &network, local, running.revision, confirm, &done).await
}

/// `wanderlan site add|remove|vlans`.
pub(crate) async fn site_command(socket: &Path, action: SiteAction) -> Result<ExitCode> {
    match action {
        SiteAction::Add {
            name,
            address,
            server,
            vlans,
            confirm,
        } => {
            if let Some(msg) = config::site_name_error(&name) {
                bail!("\"{name}\": {msg}");
            }
            let vlans = vlans
                .map(|text| {
                    text.parse::<config::VlanSet>()
                        .map_err(|e| anyhow!("{text}: {e}"))
                })
                .transpose()?;
            edit_network(socket, confirm, |network, known| {
                // Known by its name until its box joins: one site per name.
                if network.named(&name).next().is_some() {
                    bail!(
                        "\"{name}\" is already a site of the network (a site added by hand is known by its name; a box that joins with an invitation may share it)"
                    );
                }
                // Like a new site in the TUI: a client of this site.
                let uplink = match server.as_deref() {
                    Some("none") => None,
                    Some(s) => Some(known.find(s).map_err(|e| anyhow!("server: {e}"))?),
                    None => Some(known.me),
                };
                let role = role_text(uplink.map(|up| known.label(up)).as_deref(), false);
                network.sites.push(config::Site {
                    vlans: vlans.clone(),
                    // Like an invitation: its server changes its tunnel.
                    changes: config::Changes::Server,
                    uplink,
                    ..config::Site::new(&name, address)
                });
                Ok(Edit::Done(format!(
                    "Site \"{name}\" ({address}, {role}) is added"
                )))
            })
            .await
        }
        SiteAction::Remove {
            name,
            with_clients,
            confirm,
        } => {
            edit_network(socket, confirm, |network, known| {
                let id = known.find(&name)?;
                if id == known.me {
                    bail!(
                        "\"{name}\" is this site: {} removes wanderlan from this host",
                        wl("reset")
                    );
                }
                let below = wanderlan_core::topology::below(network, id);
                if below.contains(&known.me) {
                    bail!("this site hangs off \"{name}\": it cannot remove it");
                }
                let clients: Vec<String> = below.iter().map(|c| known.label(*c)).collect();
                if !clients.is_empty() && !with_clients {
                    bail!(
                        "\"{name}\" still has clients ({}): remove them first, or remove it with them (--with-clients: a server that is gone for good; they join again as new sites)",
                        clients.join(", ")
                    );
                }
                let gone: Vec<SiteId> = std::iter::once(id).chain(below).collect();
                network.sites.retain(|s| !gone.contains(&s.id));
                let maps = network.maps.len();
                network.maps.retain(|m| !gone.contains(&m.site));
                let maps = maps - network.maps.len();
                network
                    .tunnels
                    .retain(|t| !gone.iter().any(|g| t.touches(*g)));
                let mut extra = if maps > 0 {
                    format!(" with its {maps} VLAN mapping(s)")
                } else {
                    String::new()
                };
                if !clients.is_empty() {
                    extra.push_str(&format!(" and its clients ({})", clients.join(", ")));
                }
                Ok(Edit::Done(format!("Site \"{name}\" is removed{extra}")))
            })
            .await
        }
        SiteAction::Vlans {
            name,
            vlans,
            confirm,
        } => {
            let vlans = match vlans.trim() {
                "" | "default" => None,
                text => Some(
                    text.parse::<config::VlanSet>()
                        .map_err(|e| anyhow!("{text}: {e}"))?,
                ),
            };
            edit_site(socket, &name, confirm, |entry, _| {
                if entry.vlans == vlans {
                    return Ok(Edit::Nothing(format!(
                        "{} has these VLANs already.",
                        entry.name
                    )));
                }
                entry.vlans.clone_from(&vlans);
                Ok(Edit::Done(match &vlans {
                    Some(v) => format!("{} has the VLANs {v}", entry.name),
                    None => format!("{} has the VLANs of the network", entry.name),
                }))
            })
            .await
        }
        SiteAction::Address {
            name,
            address,
            confirm,
        } => {
            edit_site(socket, &name, confirm, |entry, _| {
                if entry.address == address {
                    return Ok(Edit::Nothing(format!(
                        "{} is at {address} already.",
                        entry.name
                    )));
                }
                entry.address = address;
                Ok(Edit::Done(format!("{} is at {address}", entry.name)))
            })
            .await
        }
    }
}

/// `wanderlan vlans`: the VLANs of the network.
pub(crate) async fn set_network_vlans(
    socket: &Path,
    vlans: String,
    confirm: bool,
) -> Result<ExitCode> {
    let vlans = match vlans.trim() {
        "" | "all" => config::VlanSet::all(),
        text => text.parse().map_err(|e| anyhow!("{text}: {e}"))?,
    };
    edit_network(socket, confirm, |network, _| {
        if network.vlans == vlans {
            return Ok(Edit::Nothing(format!(
                "The network has the VLANs {vlans} already."
            )));
        }
        network.vlans = vlans.clone();
        Ok(Edit::Done(format!("The network has the VLANs {vlans}")))
    })
    .await
}

/// `wanderlan map add|del`.
pub(crate) async fn map_command(socket: &Path, action: MapAction) -> Result<ExitCode> {
    match action {
        MapAction::Add {
            site,
            source,
            mapped,
            confirm,
        } => {
            let local = if mapped.trim().eq_ignore_ascii_case("native") {
                config::LocalVid::Native
            } else {
                match mapped.trim().parse::<u16>() {
                    Ok(v) if (1..=4094).contains(&v) => config::LocalVid::Vid(v),
                    _ => bail!("\"{mapped}\": the mapped VLAN is \"native\" or a VLAN ID (1-4094)"),
                }
            };
            edit_network(socket, confirm, |network, known| {
                let id = known.find(&site)?;
                let there = match local {
                    config::LocalVid::Native => format!("untagged at {site}"),
                    config::LocalVid::Vid(v) => format!("VLAN {v} at {site}"),
                };
                let text = format!("source VLAN {source} = {there}");
                match network
                    .maps
                    .iter_mut()
                    .find(|m| m.site == id && m.shared == source)
                {
                    Some(m) if m.local == local => {
                        return Ok(Edit::Nothing(format!(
                            "The mapping {text} is there already."
                        )));
                    }
                    Some(m) => m.local = local,
                    None => network.maps.push(config::VlanMap {
                        site: id,
                        local,
                        shared: source,
                    }),
                }
                Ok(Edit::Done(format!("Mapping {text}")))
            })
            .await
        }
        MapAction::Del {
            site,
            source,
            confirm,
        } => {
            edit_network(socket, confirm, |network, known| {
                let id = known.find(&site)?;
                let Some(i) = network
                    .maps
                    .iter()
                    .position(|m| m.site == id && m.shared == source)
                else {
                    bail!("site \"{site}\" has no mapping of source VLAN {source}");
                };
                network.maps.remove(i);
                Ok(Edit::Done(format!(
                    "The mapping of source VLAN {source} at {site} is deleted"
                )))
            })
            .await
        }
    }
}

/// `wanderlan tunnel-vlans`: sets or lifts the VLAN limit of one tunnel.
pub(crate) async fn set_tunnel_vlans(
    socket: &Path,
    a: &str,
    b: &str,
    vlans: &str,
    confirm: bool,
) -> Result<ExitCode> {
    let limit = match vlans.trim() {
        "" | "all" => None,
        "none" => Some(config::VlanSet::new()),
        text => Some(
            text.parse::<config::VlanSet>()
                .map_err(|e| anyhow!("{text}: {e}"))?,
        )
        .filter(|v| !v.is_all()),
    };
    let client = connect(socket).await?;
    settle(&client).await?;
    let running: ConfigTexts = client.call(Request::GetConfig).await?;
    if !running.configured {
        bail!("this site is not part of a network");
    }
    let (mut network, _) = running_config(&running)?;
    let find = |text: &str| network.find(text).map(|s| s.id).map_err(|e| anyhow!(e));
    let (a_id, b_id) = (find(a)?, find(b)?);
    let (a, b) = (&network.label(a_id), &network.label(b_id));
    // Without a tunnel only a limit left from before (a role changed) can
    // go: validation warns about it.
    let tunnel = wanderlan_core::topology::tunnel_vlans(&network, a_id, b_id).is_some();
    if !tunnel && (limit.is_some() || network.tunnel_limit(a_id, b_id).is_none()) {
        bail!("\"{a}\" and \"{b}\" have no tunnel with each other");
    }
    let show = |v: &config::VlanSet| {
        if v.is_empty() {
            "none".to_string()
        } else {
            v.to_string()
        }
    };
    if network.tunnel_limit(a_id, b_id) == limit.as_ref() {
        println!("The tunnel between {a} and {b} already has this limit.");
        return Ok(ExitCode::SUCCESS);
    }
    let (a, b) = (a.clone(), b.clone());
    network.set_tunnel_limit(a_id, b_id, limit.clone());
    let carries = wanderlan_core::topology::tunnel_vlans(&network, a_id, b_id).unwrap_or_default();
    let applied = send_apply(
        &client,
        ApplyParams {
            config: ConfigInput {
                network: config::render_network(&network),
                local: running.local,
            },
            base_revision: Some(running.revision),
            timeout_secs: None,
        },
    )
    .await?;
    let done = match &limit {
        None if !tunnel => {
            format!("The limit of {a} and {b} is removed (they have no tunnel with each other)")
        }
        Some(l) => format!(
            "The tunnel between {a} and {b} carries VLANs {} (limited to {})",
            show(&carries),
            show(l)
        ),
        None => format!(
            "The tunnel between {a} and {b} carries VLANs {} (no limit of its own)",
            show(&carries)
        ),
    };
    if confirm {
        let c: Confirmed = client.call(Request::Confirm).await?;
        println!("{done} (network revision {}).", c.revision);
    } else {
        println!(
            "{done} now. Run {} within {} seconds to keep it, otherwise it is rolled back.",
            wl("confirm"),
            applied.confirm_within_secs
        );
    }
    Ok(ExitCode::SUCCESS)
}
