//! The settings of this site and its trunk ports: `wanderlan settings`
//! and `wanderlan trunk`.

use std::path::Path;
use std::process::ExitCode;

use anyhow::{Context as _, Result, anyhow, bail};
use clap::ValueEnum as _;
use wanderlan_core::api::{ApplyParams, ConfigInput, ConfigTexts, Confirmed, Interface, Request};
use wanderlan_core::config;
use wanderlan_core::config::settings::{self, Setting};

use crate::cli::args::SettingName;
use crate::cli::edit::{running_config, send_apply, send_edit, settle};
use crate::cli::{connect, wl};

/// `wanderlan settings`: shows the settings of this site or changes one,
/// always of this site (local.toml, or its own ports in the network).
pub(crate) async fn settings(
    socket: &Path,
    setting: Option<SettingName>,
    value: Option<&str>,
    mode: Option<&str>,
    confirm: bool,
) -> Result<ExitCode> {
    let client = connect(socket).await?;
    // Only a change waits for a pending one; showing does not.
    let changing = setting.is_some_and(|name| match setting_of(name) {
        Some(_) => value.is_some(),
        None => mode.is_some(),
    });
    if changing {
        settle(&client).await?;
    }
    let running: ConfigTexts = client.call(Request::GetConfig).await?;
    if !running.configured {
        bail!("this site is not part of a network");
    }
    let (mut network, mut local) = running_config(&running)?;
    let me = local
        .self_id
        .context("this site has no identity in its network")?;
    let Some(name) = setting else {
        for name in SettingName::value_variants() {
            let label = name
                .to_possible_value()
                .map(|v| v.get_name().to_string())
                .unwrap_or_default();
            let shown = match setting_of(*name) {
                Some(setting) => settings::show(&network, &local, me, setting),
                None => settings::show_tunnel_modes(&network, &local),
            };
            println!("{label:<19}{shown}");
        }
        return Ok(ExitCode::SUCCESS);
    };
    let Some(setting) = setting_of(name) else {
        // tunnel-mode <site> <nat|auto>: the mode of one tunnel.
        let site = value.context("give the site at the other end of the tunnel")?;
        let Some(mode) = mode else {
            let id = network.find(site).map_err(|e| anyhow!(e))?.id;
            println!("{}", local.tunnel_pin(id));
            return Ok(ExitCode::SUCCESS);
        };
        let before = local.clone();
        let done = settings::apply_tunnel_mode(&network, &mut local, me, site, mode)
            .map_err(|e| anyhow!(e))?;
        if local == before {
            println!("Unchanged: {done}.");
            return Ok(ExitCode::SUCCESS);
        }
        let local = config::render_local(&local, Some(&network));
        return send_edit(&client, &network, local, running.revision, confirm, &done).await;
    };
    if mode.is_some() {
        bail!("give one value");
    }
    let value = value.context("give a value, or \"default\" for the network's")?;
    let value = settings::parse(setting, value).map_err(|e| anyhow!(e))?;
    let before = (network.clone(), local.clone());
    let done = settings::apply(&mut network, &mut local, me, value).map_err(|e| anyhow!(e))?;
    if (&network, &local) == (&before.0, &before.1) {
        println!("Unchanged: {done}.");
        return Ok(ExitCode::SUCCESS);
    }
    let local = config::render_local(&local, Some(&network));
    send_edit(&client, &network, local, running.revision, confirm, &done).await
}

/// The setting a name of the command line stands for (`None`: the mode
/// of a tunnel, which names the tunnel too).
fn setting_of(name: SettingName) -> Option<Setting> {
    Some(match name {
        SettingName::CommitTimeout => Setting::CommitTimeout,
        SettingName::MtuCheck => Setting::MtuCheck,
        SettingName::Mss => Setting::Mss,
        SettingName::ControlPort => Setting::ControlPort,
        SettingName::TunnelPort => Setting::TunnelPort,
        SettingName::RpsTransport => Setting::RpsTransport,
        SettingName::RpsTrunk => Setting::RpsTrunk,
        SettingName::RpsTunnel => Setting::RpsTunnel,
        SettingName::SkipConntrack => Setting::SkipConntrack,
        SettingName::Fragments => Setting::Fragments,
        SettingName::Shape => Setting::Shape,
        SettingName::BreakoutFastpath => Setting::BreakoutFastpath,
        SettingName::Bridge => Setting::Bridge,
        SettingName::TunnelMode => return None,
    })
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
