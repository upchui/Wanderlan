//! The settings of this site and its trunk ports: `wanderlan settings`
//! and `wanderlan trunk`.

use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow, bail};
use wanderlan_core::api::{ApplyParams, ConfigInput, ConfigTexts, Confirmed, Interface, Request};
use wanderlan_core::config;

use crate::cli::args::SettingName;
use crate::cli::edit::{running_config, send_apply, send_edit, settle};
use crate::cli::{connect, wl};

/// `wanderlan settings`: shows the settings of this site or changes one,
/// always of this site (local.toml, or its own ports in the network).
pub(crate) async fn settings(
    socket: &Path,
    setting: Option<SettingName>,
    value: Option<&str>,
    confirm: bool,
) -> Result<ExitCode> {
    let client = connect(socket).await?;
    settle(&client).await?;
    let running: ConfigTexts = client.call(Request::GetConfig).await?;
    if !running.configured {
        bail!("this site is not part of a network");
    }
    let (mut network, mut local) = running_config(&running)?;
    let me = local
        .self_id
        .context("this site has no identity in its network")?;
    let Some(setting) = setting else {
        let own = |own: bool| if own { "" } else { "  (network default)" };
        let ports = network.site(me).map(|s| s.ports).unwrap_or_default();
        println!(
            "commit-timeout  {}{}",
            humantime::format_duration(local.commit_timeout.unwrap_or(network.commit_timeout)),
            own(local.commit_timeout.is_some())
        );
        println!(
            "mtu-check       every {}{}",
            humantime::format_duration(
                local
                    .mtu_probe_interval
                    .unwrap_or(network.mtu_probe_interval)
            ),
            own(local.mtu_probe_interval.is_some())
        );
        match local.mss.or(network.mss) {
            Some(mss) => println!("mss             fixed {mss}{}", own(local.mss.is_some())),
            None => println!("mss             from the path MTU"),
        }
        println!(
            "control-port    {} (UDP, TCP){}",
            network.control_port_of(me),
            own(ports.control.is_some())
        );
        println!(
            "tunnel-port     {} (UDP){}",
            network.tunnel_port_of(me),
            if ports.tunnel.is_some() {
                ""
            } else {
                "  (control port + 1)"
            }
        );
        let default_mark = |is: bool| if is { "  (default)" } else { "" };
        println!(
            "rps-transport   {}{}",
            local.rps_transport.label(),
            default_mark(local.rps_transport == config::RpsMode::default())
        );
        println!(
            "rps-trunk       {}{}",
            local.rps_trunk.label(),
            default_mark(local.rps_trunk == config::RpsMode::default())
        );
        println!(
            "rps-tunnel      {}{}",
            local.rps_tunnel.label(),
            default_mark(local.rps_tunnel == config::RpsMode::default())
        );
        println!(
            "skip-conntrack  {}{}",
            local.skip_conntrack.label(),
            default_mark(local.skip_conntrack == config::ConntrackSkip::default())
        );
        println!(
            "fragments       {}{}",
            local.fragments.label(),
            default_mark(local.fragments == config::Fragments::default())
        );
        println!(
            "shape           {}{}",
            local.shape.label(),
            default_mark(local.shape == config::Shape::default())
        );
        return Ok(ExitCode::SUCCESS);
    };
    let value = value.context("give a value, or \"default\" for the network's")?;
    let default = value.trim() == "default";
    let duration = || -> Result<Option<Duration>> {
        if default {
            return Ok(None);
        }
        humantime::parse_duration(value.trim())
            .map(Some)
            .map_err(|_| anyhow!("\"{value}\" is not a duration like 60s or 5m"))
    };
    let number = |max: u16| -> Result<Option<u16>> {
        if default {
            return Ok(None);
        }
        match value.trim().parse::<u16>() {
            Ok(v) if (1..=max).contains(&v) => Ok(Some(v)),
            _ => bail!("\"{value}\" is no number between 1 and {max}"),
        }
    };
    let shown = if default {
        "the network's default".to_string()
    } else {
        value.trim().to_string()
    };
    let done = match setting {
        SettingName::CommitTimeout => {
            local.commit_timeout = duration()?;
            format!("The commit timeout of this site is {shown}")
        }
        SettingName::MtuCheck => {
            local.mtu_probe_interval = duration()?;
            format!("This site checks the path MTU every {shown}")
        }
        SettingName::Mss => {
            local.mss = number(u16::MAX)?;
            format!("The TCP MSS of this site is {shown}")
        }
        SettingName::RpsTransport | SettingName::RpsTrunk | SettingName::RpsTunnel => {
            let mode: config::RpsMode = if default {
                config::RpsMode::default()
            } else {
                value.parse().map_err(|e: String| anyhow!(e))?
            };
            if setting == SettingName::RpsTrunk {
                if mode == config::RpsMode::Auto {
                    bail!(
                        "rps-trunk cannot be auto (a measurement between the boxes does not show the trunk's part): off or on"
                    );
                }
                local.rps_trunk = mode;
                format!("RPS on the trunk ports of this site: {}", mode.label())
            } else if setting == SettingName::RpsTunnel {
                local.rps_tunnel = mode;
                format!(
                    "RPS on the tunnel interfaces (after unpacking): {}",
                    mode.label()
                )
            } else {
                local.rps_transport = mode;
                format!(
                    "RPS on the interfaces the tunnel packets come in by: {}",
                    mode.label()
                )
            }
        }
        SettingName::SkipConntrack => {
            let skip: config::ConntrackSkip = if default {
                config::ConntrackSkip::default()
            } else {
                value.parse().map_err(|e: String| anyhow!(e))?
            };
            local.skip_conntrack = skip;
            format!(
                "Tunnel packets that skip connection tracking: {}",
                skip.label()
            )
        }
        SettingName::Fragments => {
            let where_: config::Fragments = if default {
                config::Fragments::default()
            } else {
                value.parse().map_err(|e: String| anyhow!(e))?
            };
            local.fragments = where_;
            format!(
                "Packets too large for the path are split: {}",
                where_.label()
            )
        }
        SettingName::Shape => {
            let shape: config::Shape = if default {
                config::Shape::default()
            } else {
                value.parse().map_err(|e: String| anyhow!(e))?
            };
            local.shape = shape;
            match shape {
                config::Shape::Auto => format!(
                    "The tunnels of this site are shaped: {} (a tunnel not measured yet is not: `wanderlan speedtest <site>`)",
                    shape.label()
                ),
                _ => format!("The tunnels of this site are shaped: {}", shape.label()),
            }
        }
        SettingName::ControlPort | SettingName::TunnelPort => {
            let port = number(if setting == SettingName::TunnelPort {
                u16::MAX - 1
            } else {
                u16::MAX
            })?;
            let site = network
                .site_mut(me)
                .context("this site is not in its network")?;
            if setting == SettingName::ControlPort {
                site.ports.control = port;
                format!("The control port of this site is {shown}")
            } else {
                site.ports.tunnel = port;
                format!("The tunnel port of this site is {shown}")
            }
        }
    };
    let local = config::render_local(&local, Some(&network));
    send_edit(&client, &network, local, running.revision, confirm, &done).await
}

/// Sets the trunk of the tunnel to `site` (local.toml) and applies it.
pub(crate) async fn set_trunk(
    socket: &Path,
    site: &str,
    interface: &str,
    confirm: bool,
) -> Result<ExitCode> {
    let client = connect(socket).await?;
    settle(&client).await?;
    let running: ConfigTexts = client.call(Request::GetConfig).await?;
    if !running.configured {
        bail!("this site is not part of a network");
    }
    let (network, mut local) = running_config(&running)?;
    let site_id = network.find(site).map_err(|e| anyhow!(e))?.id;
    let site = &network.label(site_id);
    let own = local.self_id == Some(site_id);
    let mut ports: Vec<String> = Vec::new();
    for port in interface.split([',', ' ']).map(str::trim) {
        // Once each, in the order given.
        if !port.is_empty() && !ports.iter().any(|p| p == port) {
            ports.push(port.to_string());
        }
    }
    let back = interface == "default";
    if own && back {
        bail!("\"default\" is for the tunnel to another site; give the ports of the default trunk");
    }
    // A trunk of its own is only for a tunnel ("default" still removes a
    // stale entry).
    if !own && !back {
        let me = local.self_id.context("this site has no identity")?;
        if !wanderlan_core::topology::tunnels_for(&network, me)
            .iter()
            .any(|t| t.peer.id == site_id)
        {
            bail!(
                "this site has no tunnel to \"{site}\"; a trunk of its own is only for the tunnel to a peer"
            );
        }
    }
    if !back {
        if ports.is_empty() {
            bail!("no interface given");
        }
        for port in &ports {
            if let Some(msg) = config::ifname_error(port) {
                bail!("{port}: {msg}");
            }
        }
    }
    // Ports the tunnels run over (as the kernel routes them): allowed, but
    // bridged they no longer carry this host's own traffic.
    let interfaces: Vec<Interface> = client.call(Request::Interfaces).await?;
    let risky: Vec<String> = ports
        .iter()
        .filter_map(|p| interfaces.iter().find(|i| i.name == *p))
        .filter(|i| !i.carries.is_empty())
        .map(|i| format!("{} carries the tunnels to {}", i.name, i.carries.join(", ")))
        .collect();
    if !back && !risky.is_empty() {
        eprintln!(
            "WARNING: {}. As a bridge port it no longer carries this host's own traffic; if the tunnels drop, do not confirm: the change is rolled back by itself.",
            risky.join("; ")
        );
    }
    let before = local.clone();
    // Ports of another segment move here; that segment keeps the rest.
    let moved = local
        .assign_trunk(
            (!own).then_some(site_id),
            if back { Vec::new() } else { ports },
            |id| network.label(id),
        )
        .map_err(|e| anyhow!(e))?;
    let now = local.trunk_ports_for(site_id).join(", ");
    if local == before {
        if own {
            println!("The default trunk already is {}.", local.trunk.join(", "));
        } else {
            println!("The tunnel to {site} already uses {now}.");
        }
        return Ok(ExitCode::SUCCESS);
    }
    let applied = send_apply(
        &client,
        ApplyParams {
            config: ConfigInput {
                network: running.network,
                local: config::render_local(&local, Some(&network)),
            },
            base_revision: Some(running.revision),
            timeout_secs: None,
        },
    )
    .await?;
    let done = if own {
        format!("The default trunk is {}", local.trunk.join(", "))
    } else if !local.tunnel_trunks.contains_key(&site_id) {
        format!(
            "The tunnel to {site} uses the default trunk {}",
            local.trunk.join(", ")
        )
    } else {
        format!("The tunnel to {site} uses its own trunk {now} (a segment of its own)")
    };
    for note in &moved {
        println!("{note}.");
    }
    if confirm && risky.is_empty() {
        let _: Confirmed = client.call(Request::Confirm).await?;
        println!("{done}.");
    } else if confirm {
        // Confirming now would keep a change that cuts this site off.
        println!(
            "{done} now, not confirmed: the tunnels run over it. Check that they stay up, then run {} within {} seconds, otherwise it is rolled back.",
            wl("confirm"),
            applied.confirm_within_secs
        );
    } else {
        println!(
            "{done} now. Run {} within {} seconds to keep it, otherwise it is rolled back.",
            wl("confirm"),
            applied.confirm_within_secs
        );
    }
    Ok(ExitCode::SUCCESS)
}
