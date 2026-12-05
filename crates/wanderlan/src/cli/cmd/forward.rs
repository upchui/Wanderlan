//! `wanderlan forward`: the port forwards of clients, a port of the uplink
//! of a client to a device of one of its VLANs.

use std::path::Path;
use std::process::ExitCode;

use anyhow::{Result, anyhow, bail};
use wanderlan_core::api::{self, ConfigTexts, Request, Status};
use wanderlan_core::config::{self, Forward, ForwardProto, PortRange};
use wanderlan_core::forward::{from_text, parse_from, parse_target};

use crate::cli::args::{ChangeArgs, ForwardAction};
use crate::cli::connect;
use crate::cli::edit::{Edit, edit_network, running_config};

/// `wanderlan forward`.
pub(crate) async fn forward(socket: &Path, action: Option<ForwardAction>) -> Result<ExitCode> {
    match action.unwrap_or(ForwardAction::List { json: false }) {
        ForwardAction::List { json } => show(socket, json).await,
        ForwardAction::Add {
            site,
            vlan,
            proto,
            port,
            device,
            name,
            from,
            uplink,
            reflection,
            off,
            change,
        } => {
            let vlan = if vlan.trim() == "native" {
                config::NATIVE_VID
            } else {
                vlan.trim()
                    .parse::<u16>()
                    .ok()
                    .filter(|v| (config::VID_MIN..=config::VID_MAX).contains(v))
                    .ok_or_else(|| anyhow!("{vlan}: no VLAN ID (1-4094) or native"))?
            };
            let proto =
                ForwardProto::parse(&proto).ok_or_else(|| anyhow!("{proto}: tcp, udp or both"))?;
            let ports = PortRange::parse(&port).map_err(|e| anyhow!(e))?;
            let (to, to_port) = parse_target(&device).map_err(|e| anyhow!(e))?;
            let mut f = Forward::new(vlan, proto, ports, to);
            f.to_port = to_port.filter(|p| ports.is_range() || *p != ports.first);
            f.name = name.map(|n| n.trim().to_string()).filter(|n| !n.is_empty());
            if let Some(from) = from {
                f.from = parse_from(&from).map_err(|e| anyhow!(e))?;
            }
            f.uplink = uplink
                .map(|u| u.trim().to_string())
                .filter(|u| !u.is_empty() && u != "auto");
            f.reflection = reflection.is_none_or(|r| r == "on");
            f.enabled = !off;
            edit_network(socket, change, |network, known| {
                let id = known.find(&site)?;
                let Some(entry) = network.site_mut(id) else {
                    bail!("there is no site \"{site}\"");
                };
                // A server has the gateways: they forward its ports.
                if entry.uplink.is_none() {
                    bail!(
                        "{0} is a server: the gateways of its VLANs forward its ports; only clients forward ports (wanderlan role {0} client <site> makes it one)",
                        entry.name
                    );
                }
                if entry.forward.contains(&f) {
                    return Ok(Edit::Nothing(format!(
                        "{} has that forward already.",
                        entry.name
                    )));
                }
                let done = format!("{} forwards {}", entry.name, f.title());
                entry.forward.push(f);
                Ok(Edit::Done(done))
            })
            .await
        }
        ForwardAction::Remove {
            site,
            which,
            change,
        } => {
            change_forward(socket, &site, &which, change, |entry, i| {
                let gone = entry.forward.remove(i);
                Some(format!("{} forwards {} no more", entry.name, gone.title()))
            })
            .await
        }
        ForwardAction::On {
            site,
            which,
            change,
        } => {
            change_forward(socket, &site, &which, change, |entry, i| {
                let f = &mut entry.forward[i];
                (!f.enabled).then(|| {
                    f.enabled = true;
                    format!("{} forwards {} again", entry.name, f.title())
                })
            })
            .await
        }
        ForwardAction::Off {
            site,
            which,
            change,
        } => {
            change_forward(socket, &site, &which, change, |entry, i| {
                let f = &mut entry.forward[i];
                f.enabled.then(|| {
                    f.enabled = false;
                    format!("{} keeps {} but switched it off", entry.name, f.title())
                })
            })
            .await
        }
    }
}

/// Changes the forward `which` (its number as listed, or its name) of
/// `site`; `apply` says what it did, `None`: nothing to do.
async fn change_forward(
    socket: &Path,
    site: &str,
    which: &str,
    change: ChangeArgs,
    apply: impl FnOnce(&mut config::Site, usize) -> Option<String>,
) -> Result<ExitCode> {
    edit_network(socket, change, |network, known| {
        let id = known.find(site)?;
        let Some(entry) = network.site_mut(id) else {
            bail!("there is no site \"{site}\"");
        };
        let i = find(&entry.forward, which).ok_or_else(|| {
            anyhow!(
                "{} has no forward \"{which}\" (its number in `wanderlan forward`, or its name)",
                entry.name
            )
        })?;
        Ok(match apply(entry, i) {
            Some(done) => Edit::Done(done),
            None => Edit::Nothing("Nothing to change.".into()),
        })
    })
    .await
}

/// The forward `which` means: its number (from 1) or its name.
fn find(forwards: &[Forward], which: &str) -> Option<usize> {
    let which = which.trim();
    if let Ok(n) = which.parse::<usize>() {
        return n.checked_sub(1).filter(|i| *i < forwards.len());
    }
    forwards
        .iter()
        .position(|f| f.name.as_deref() == Some(which))
}

/// A forward as `wanderlan forward list --json` prints it.
#[derive(serde::Serialize)]
struct ForwardJson<'a> {
    /// The client.
    site: String,
    /// Its number in the list of the client (from 1).
    number: usize,
    name: Option<&'a str>,
    vlan: u16,
    /// `tcp`, `udp` or `both`.
    proto: &'static str,
    /// `443` or `8000-8010`.
    ports: String,
    /// The device, with its port where it is another one.
    to: String,
    /// Only from these senders (none: from anyone).
    from: Vec<String>,
    uplink: Option<&'a str>,
    reflection: bool,
    enabled: bool,
    /// How it is on this box (only for the forwards of this site).
    state: Option<&'a api::ForwardStatus>,
}

/// `wanderlan forward` without arguments: the forwards of every client of
/// the network this site knows, with how those of this site are.
async fn show(socket: &Path, json: bool) -> Result<ExitCode> {
    // Only shown: no need to wait for a pending change (what runs is
    // shown, also a change still to be confirmed).
    let client = connect(socket).await?;
    let running: ConfigTexts = client.call(Request::GetConfig).await?;
    if !running.configured {
        bail!("this site is not part of a network");
    }
    let (network, local) = running_config(&running)?;
    let st: Status = client.call(Request::Status).await?;
    let with: Vec<&config::Site> = network
        .sites
        .iter()
        .filter(|s| !s.forward.is_empty())
        .collect();
    if json {
        let mut list = Vec::new();
        for site in &with {
            let own = Some(site.id) == local.self_id;
            for (i, f) in site.forward.iter().enumerate() {
                list.push(ForwardJson {
                    site: network.label(site.id),
                    number: i + 1,
                    name: f.name.as_deref(),
                    vlan: f.vlan,
                    proto: f.proto.as_str(),
                    ports: f.ports.to_string(),
                    to: f.target(),
                    from: f.from.iter().map(ToString::to_string).collect(),
                    uplink: f.uplink.as_deref(),
                    reflection: f.reflection,
                    enabled: f.enabled,
                    state: st.forwards.iter().find(|s| own && s.index == i),
                });
            }
        }
        println!("{}", serde_json::to_string_pretty(&list)?);
        return Ok(ExitCode::SUCCESS);
    }
    if with.is_empty() {
        println!(
            "No site forwards a port. Example: wanderlan forward add {} 20 tcp 443 10.20.0.5",
            st.site.as_deref().unwrap_or("<site>")
        );
        return Ok(ExitCode::SUCCESS);
    }
    for site in with {
        println!("{}:", network.label(site.id));
        let own = Some(site.id) == local.self_id;
        for (i, f) in site.forward.iter().enumerate() {
            for line in forward_lines(i, f, own.then_some(&st)) {
                println!("  {line}");
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// The forwards of this site in `wanderlan status`.
pub(crate) fn print_forwards(st: &Status) {
    for f in &st.forwards {
        let state = if f.active {
            format!(
                "open at {}{}",
                f.uplink.as_deref().unwrap_or("?"),
                if f.addresses.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", f.addresses.join(", "))
                }
            )
        } else {
            format!("not open: {}", f.reason.as_deref().unwrap_or("unknown"))
        };
        println!("  {}. {}: {state}", f.index + 1, f.summary);
        for note in &f.notes {
            println!("     note: {note}");
        }
    }
}

/// One forward as `wanderlan forward` shows it, with
/// its state on this box where `st` is the status of its site.
pub(crate) fn forward_lines(i: usize, f: &Forward, st: Option<&Status>) -> Vec<String> {
    let name = f
        .name
        .as_deref()
        .map(|n| format!(" \"{n}\""))
        .unwrap_or_default();
    let mut lines = vec![format!(
        "{}.{name} VLAN {}: {}{}{}{}",
        i + 1,
        f.vlan,
        f.summary(),
        if f.from.is_empty() {
            String::new()
        } else {
            format!(", from {}", from_text(&f.from))
        },
        f.uplink
            .as_deref()
            .map(|u| format!(", at {u}"))
            .unwrap_or_default(),
        if f.reflection {
            ""
        } else {
            ", without NAT reflection"
        }
    )];
    let Some(st) = st else {
        if !f.enabled {
            lines.push("   switched off".into());
        }
        return lines;
    };
    match st.forwards.iter().find(|s| s.index == i) {
        Some(s) if s.active => lines.push(format!(
            "   open at {}{}",
            s.uplink.as_deref().unwrap_or("?"),
            if s.addresses.is_empty() {
                String::new()
            } else {
                format!(" ({})", s.addresses.join(", "))
            }
        )),
        Some(s) => lines.push(format!(
            "   not open: {}",
            s.reason.as_deref().unwrap_or("unknown")
        )),
        None if !f.enabled => lines.push("   switched off".into()),
        None => {}
    }
    if let Some(s) = st.forwards.iter().find(|s| s.index == i) {
        lines.extend(s.notes.iter().map(|n| format!("   note: {n}")));
    }
    lines
}
