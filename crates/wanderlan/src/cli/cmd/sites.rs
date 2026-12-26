//! The sites of the network and their VLANs: online and offline, role,
//! own VLANs, who manages a client, renaming, adding and removing sites,
//! the VLANs of the network, VLAN mappings, the VLANs of a tunnel and its
//! encryption.

use std::net::IpAddr;
use std::path::Path;
use std::process::ExitCode;

use anyhow::{Result, anyhow, bail};
use wanderlan_core::api::{ConfigTexts, Request, SiteIdentity, Status};
use wanderlan_core::config;
use wanderlan_core::identity::SiteId;
use wanderlan_core::policy;

use crate::cli::args::{ChangeArgs, MapAction, SiteAction};
use crate::cli::edit::{
    Edit, Known, edit_network, edit_site, running_config, send_edit, settle, show_site,
};
use crate::cli::{connect, role_text, wl};

pub(crate) async fn set_online(
    socket: &Path,
    site: &str,
    online: bool,
    change: ChangeArgs,
) -> Result<ExitCode> {
    let word = if online { "online" } else { "offline" };
    edit_site(socket, site, change, |entry, _| {
        if entry.online == online {
            return Ok(Edit::Nothing(format!("{site} is already {word}.")));
        }
        // No box has joined as it: the key of its box first.
        if online && !entry.has_identity() {
            bail!(
                "site \"{site}\" has no confirmed identity: compare the key it offers (`wanderlan status` here) with the identity `wanderlan status` shows on its box, then take it online with it: {}",
                wl(&format!("online {site} --identity <key>"))
            );
        }
        entry.online = online;
        Ok(Edit::Done(format!("{site} is {word}")))
    })
    .await
}

/// `wanderlan online <site> --identity <key>`: a site added by hand goes
/// online with the key of its box, which a user confirms here (told
/// whether it is the one the site offers). The daemon takes the network
/// and the tunnels of that site only from the box that holds the key.
pub(crate) async fn confirm_identity(
    socket: &Path,
    site: &str,
    key: SiteId,
    mut change: ChangeArgs,
) -> Result<ExitCode> {
    let client = connect(socket).await?;
    let status: Status = client.call(Request::Status).await?;
    let offered = status
        .peers
        .iter()
        .find(|p| p.name == site)
        .and_then(|p| p.offered_identity.as_deref())
        .and_then(|k| k.parse::<SiteId>().ok());
    match offered {
        Some(o) if o == key => println!("Site {site} offers this identity."),
        Some(o) => eprintln!(
            "Site {site} offers another identity:\n    {o}\nIts tunnels come up only with the box that holds the identity confirmed here."
        ),
        None => println!("Site {site} has offered no identity yet."),
    }
    change.identity = Some(SiteIdentity {
        site: site.to_string(),
        identity: key.to_string(),
    });
    edit_site(socket, site, change, |entry, _| {
        if entry.has_identity() && entry.id != key {
            bail!(
                "site \"{site}\" has identity {} already: it changes only when another box joins as it with an invitation for it",
                entry.id
            );
        }
        if entry.id == key && entry.online {
            return Ok(Edit::Nothing(format!(
                "{site} is online with this identity already."
            )));
        }
        entry.online = true;
        Ok(Edit::Done(format!("{site} is online with identity {key}")))
    })
    .await
}

/// `wanderlan role`: makes a site a server or a client of another site.
/// Its new tunnels run through WireGuard unless `plain`; a client that
/// moves keeps how its tunnel runs (unless `plain`).
pub(crate) async fn set_role(
    socket: &Path,
    site: String,
    role: String,
    uplink: Option<String>,
    plain: bool,
    change: ChangeArgs,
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
    edit_network(socket, change, |network, known| {
        let id = known.find(&site)?;
        let uplink = uplink.as_deref().map(|up| known.find(up)).transpose()?;
        let role = role_text(uplink.map(|up| known.label(up)).as_deref(), false);
        let Some(entry) = network.site(id) else {
            bail!("there is no site \"{site}\"");
        };
        if entry.uplink == uplink {
            return Ok(Edit::Nothing(format!(
                "{} is already a {role}.",
                entry.name
            )));
        }
        let encrypt = match uplink {
            Some(_) if entry.uplink.is_some() => entry.encrypted && !plain,
            _ => !plain,
        };
        let how = if encrypt {
            "encrypted (WireGuard)"
        } else {
            "in the clear"
        };
        let tunnels = match uplink {
            Some(up) => {
                network.make_client(id, up, encrypt);
                format!("; its tunnel to {} runs {how}", known.label(up))
            }
            None => {
                network.make_server(id, encrypt);
                format!("; its tunnels to the other servers run {how}")
            }
        };
        let Some(entry) = network.site_mut(id) else {
            bail!("there is no site \"{site}\"");
        };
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
        Ok(Edit::Done(format!(
            "{} is a {role}{gone}{tunnels}",
            entry.name
        )))
    })
    .await
}

/// `wanderlan own-vlans`: the own VLANs of a site.
pub(crate) async fn set_own_vlans(
    socket: &Path,
    site: String,
    vlans: String,
    change: ChangeArgs,
) -> Result<ExitCode> {
    let own = match vlans.trim() {
        "" | "none" => None,
        text => Some(
            text.parse::<config::VlanSet>()
                .map_err(|e| anyhow!("{text}: {e}"))?,
        ),
    };
    edit_site(socket, &site, change, |entry, _| {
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
    change: ChangeArgs,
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
        let who =
            format!("{who} its tunnel (VLANs, mappings, breakouts, port forwards, online state)");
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
        edit_site(socket, &site, change, edit).await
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
    change: ChangeArgs,
) -> Result<ExitCode> {
    if let Some(msg) = config::site_name_error(new) {
        bail!("\"{new}\": {msg}");
    }
    let client = connect(socket).await?;
    if !change.dry_run {
        settle(&client).await?;
    }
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
    send_edit(&client, Some(&running), &network, local, change, &done).await
}

/// `wanderlan site add|remove|vlans`.
pub(crate) async fn site_command(socket: &Path, action: SiteAction) -> Result<ExitCode> {
    match action {
        SiteAction::Add {
            name,
            address,
            server,
            vlans,
            plain,
            identity,
            change,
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
            edit_network(socket, change, |network, known| {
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
                let placeholder = config::Site::new(&name, address);
                // Online with the key of its box only: no key is taken for
                // it without one confirmed.
                let site = config::Site {
                    id: identity.unwrap_or(placeholder.id),
                    vlans: vlans.clone(),
                    online: identity.is_some(),
                    // Like an invitation: its server changes its tunnel.
                    changes: config::Changes::Server,
                    uplink,
                    encrypted: uplink.is_some() && !plain,
                    ..placeholder
                };
                let id = site.id;
                network.sites.push(site);
                if uplink.is_none() {
                    network.make_server(id, !plain);
                }
                let how = if plain { "plain" } else { "encrypted" };
                Ok(Edit::Done(match identity {
                    Some(key) => {
                        format!("Site \"{name}\" ({address}, {role}, {how}) is added with identity {key}")
                    }
                    None => format!(
                        "Site \"{name}\" ({address}, {role}, {how}) is added, offline until the identity of its box is confirmed ({}, with the key `wanderlan status` shows there)",
                        wl(&format!("online {name} --identity <key>"))
                    ),
                }))
            })
            .await
        }
        SiteAction::Remove {
            name,
            with_clients,
            change,
        } => {
            edit_network(socket, change, |network, known| {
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
                let maps = network.remove_sites(&gone);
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
            change,
        } => {
            let vlans = match vlans.trim() {
                "" | "default" => None,
                text => Some(
                    text.parse::<config::VlanSet>()
                        .map_err(|e| anyhow!("{text}: {e}"))?,
                ),
            };
            edit_site(socket, &name, change, |entry, _| {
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
            change,
        } => {
            edit_network(socket, change, |network, known| {
                let id = known.find(&name)?;
                let label = network.label(id);
                if network.site(id).is_some_and(|s| s.address == address) {
                    return Ok(Edit::Nothing(format!("{label} is at {address} already.")));
                }
                network.set_address(id, address);
                let second = network.site(id).and_then(|s| s.second_address);
                let second = second.map_or_else(String::new, |at| {
                    format!(" (its clients over {} at {at})", config::family_name(at))
                });
                Ok(Edit::Done(format!("{label} is at {address}{second}")))
            })
            .await
        }
        SiteAction::SecondAddress {
            name,
            address,
            change,
        } => {
            let address = match address.trim() {
                "none" => None,
                text => Some(text.parse::<IpAddr>().map_err(|_| {
                    anyhow!("\"{text}\" is no IP address (e.g. 10.8.0.1 or fd00:8::1), nor \"none\"")
                })?),
            };
            edit_site(socket, &name, change, |entry, _| {
                let name = &entry.name;
                let text = match address {
                    Some(at) => format!("{name} has the second address {at}"),
                    None => format!("{name} has one address"),
                };
                if entry.second_address == address {
                    return Ok(Edit::Nothing(format!("{text} already.")));
                }
                entry.second_address = address;
                Ok(Edit::Done(text))
            })
            .await
        }
    }
}

/// `wanderlan vlans`: the VLANs of the network.
pub(crate) async fn set_network_vlans(
    socket: &Path,
    vlans: String,
    change: ChangeArgs,
) -> Result<ExitCode> {
    let vlans = match vlans.trim() {
        "" | "all" => config::VlanSet::all(),
        text => text.parse().map_err(|e| anyhow!("{text}: {e}"))?,
    };
    edit_network(socket, change, |network, _| {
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
            change,
        } => {
            let local = if mapped.trim().eq_ignore_ascii_case("native") {
                config::LocalVid::Native
            } else {
                match mapped.trim().parse::<u16>() {
                    Ok(v) if (1..=4094).contains(&v) => config::LocalVid::Vid(v),
                    _ => bail!("\"{mapped}\": the mapped VLAN is \"native\" or a VLAN ID (1-4094)"),
                }
            };
            edit_network(socket, change, |network, known| {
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
            change,
        } => {
            edit_network(socket, change, |network, known| {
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
    change: ChangeArgs,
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
    if !change.dry_run {
        settle(&client).await?;
    }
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
    let local = running.local.clone();
    send_edit(&client, Some(&running), &network, local, change, &done).await
}

/// `wanderlan encrypt`: lets one tunnel, or every tunnel this site may
/// change (`all`), run through WireGuard or in the clear. `words`: the
/// site or both ends of the tunnel, then `on` or `off`.
pub(crate) async fn encrypt(
    socket: &Path,
    mut words: Vec<String>,
    all: bool,
    change: ChangeArgs,
) -> Result<ExitCode> {
    let usage = || {
        format!(
            "{} or {}",
            wl("encrypt <site> [<other>] on|off"),
            wl("encrypt --all on|off")
        )
    };
    let on = match words.pop().as_deref() {
        Some("on") => true,
        Some("off") => false,
        _ => bail!("say \"on\" or \"off\" last: {}", usage()),
    };
    let named: Option<(String, Option<String>)> = match (all, words.as_slice()) {
        (true, []) => None,
        (false, [site]) => Some((site.clone(), None)),
        (false, [a, b]) => Some((a.clone(), Some(b.clone()))),
        (true, _) => bail!("--all names no site: {}", usage()),
        (false, _) => bail!("name the tunnel: {}", usage()),
    };
    let state = if on {
        "is encrypted"
    } else {
        "runs in the clear"
    };
    let dry_run = change.dry_run;
    // Where WireGuard needs its port open, for the tunnels switched on.
    let mut open: Vec<(String, u16)> = Vec::new();
    let done = edit_network(socket, change, |network, known| {
        let tunnels: Vec<[SiteId; 2]> = match &named {
            None => wanderlan_core::topology::edges(network)
                .into_iter()
                .map(|(a, b, _)| [a, b])
                .collect(),
            Some((site, None)) => {
                let id = known.find(site)?;
                let Some(up) = network.site(id).and_then(|s| s.uplink) else {
                    bail!(
                        "\"{}\" is a server: name the other end of the tunnel ({})",
                        known.label(id),
                        wl(&format!(
                            "encrypt {site} <other> {}",
                            if on { "on" } else { "off" }
                        ))
                    );
                };
                vec![config::site_pair(id, up)]
            }
            Some((a, Some(b))) => {
                let (a, b) = (known.find(a)?, known.find(b)?);
                if wanderlan_core::topology::tunnel_vlans(network, a, b).is_none() {
                    bail!(
                        "\"{}\" and \"{}\" have no tunnel with each other",
                        known.label(a),
                        known.label(b)
                    );
                }
                vec![config::site_pair(a, b)]
            }
        };
        let between = |[a, b]: [SiteId; 2]| {
            let (a, b) = (known.label(a), known.label(b));
            if a <= b { (a, b) } else { (b, a) }
        };
        let first = tunnels.first().copied().map(between);
        let (mut switched, mut others) = (Vec::new(), Vec::new());
        for pair @ [a, b] in tunnels {
            if network.tunnel_encrypted(a, b) == on {
                continue;
            }
            // Of all of them only those this site may change; one named
            // tunnel the daemon refuses with its reason.
            if named.is_none() && !policy::may_change_tunnel(network, a, b, known.me) {
                others.push(between(pair));
                continue;
            }
            network.set_tunnel_encrypted(a, b, on);
            switched.push(between(pair));
            if on {
                for id in network.wireguard_listeners(a, b) {
                    let port = config::wireguard_port_for(network.tunnel_port_of(id));
                    let at = (known.label(id), port);
                    if !open.contains(&at) {
                        open.push(at);
                    }
                }
            }
        }
        switched.sort();
        others.sort();
        let list = |pairs: &[(String, String)]| {
            pairs
                .iter()
                .map(|(a, b)| format!("{a} – {b}"))
                .collect::<Vec<_>>()
                .join(", ")
        };
        if !others.is_empty() {
            println!(
                "Left as they are (this site may not change them): {}.",
                list(&others)
            );
        }
        Ok(
            match (switched.as_slice(), first.filter(|_| named.is_some())) {
                ([], Some((a, b))) => Edit::Nothing(format!(
                    "Nothing to change: the tunnel between {a} and {b} {state} already."
                )),
                ([], None) => Edit::Nothing(format!(
                    "Nothing to change: every tunnel this site may change {state} already."
                )),
                ([(a, b)], _) => Edit::Done(format!("The tunnel between {a} and {b} {state}")),
                (pairs, _) => Edit::Done(format!(
                    "{} tunnels {} ({})",
                    pairs.len(),
                    if on {
                        "are encrypted"
                    } else {
                        "run in the clear"
                    },
                    list(pairs)
                )),
            },
        )
    })
    .await?;
    if !dry_run && !open.is_empty() {
        let at: Vec<String> = open
            .iter()
            .map(|(site, port)| format!("{site} (port {port})"))
            .collect();
        println!("WireGuard needs UDP open at {}.", at.join(", "));
    }
    Ok(done)
}
