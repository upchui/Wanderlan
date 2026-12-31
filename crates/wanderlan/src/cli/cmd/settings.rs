//! The settings of this site and its trunk ports: `wanderlan settings`
//! and `wanderlan trunk`.

use std::path::Path;
use std::process::ExitCode;

use anyhow::{Context as _, Result, anyhow, bail};
use clap::ValueEnum as _;
use wanderlan_core::api::{ConfigInput, ConfigTexts, Interface, Request};
use wanderlan_core::config;
use wanderlan_core::config::LaneKey;
use wanderlan_core::config::settings::{self, Setting};

use crate::cli::args::{ChangeArgs, SettingName};
use crate::cli::connect;
use crate::cli::edit::{carrying_trunks, finish, running_config, send_edit, settle};

/// A setting as `wanderlan settings --json` prints it: `60s  (network
/// default)` as the value `60s` and the note `network default`.
#[derive(Debug, PartialEq, Eq, serde::Serialize)]
struct SettingJson {
    setting: String,
    value: String,
    note: Option<String>,
}

impl SettingJson {
    fn new(setting: String, shown: &str) -> Self {
        let (value, note) = shown
            .strip_suffix(')')
            .and_then(|s| s.rsplit_once("  ("))
            .map_or((shown, None), |(value, note)| {
                (value, Some(note.to_string()))
            });
        Self {
            setting,
            value: value.to_string(),
            note,
        }
    }
}

/// `wanderlan settings`: shows the settings of this site or changes one,
/// always of this site (local.toml, or its own ports in the network). The
/// list ends with the box interfaces, which `wanderlan interface` changes.
pub(crate) async fn settings(
    socket: &Path,
    setting: Option<SettingName>,
    value: Option<&str>,
    mode: Option<&str>,
    json: bool,
    change: ChangeArgs,
) -> Result<ExitCode> {
    let client = connect(socket).await?;
    // Only a change waits for a pending one; showing does not.
    let changing = setting.is_some_and(|name| match setting_of(name) {
        Some(_) if matches!(name, SettingName::StormVlan | SettingName::Priority) => mode.is_some(),
        Some(_) => value.is_some(),
        None => mode.is_some(),
    });
    if changing && !change.dry_run {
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
        let mut all = Vec::new();
        for name in SettingName::value_variants() {
            let label = name
                .to_possible_value()
                .map(|v| v.get_name().to_string())
                .unwrap_or_default();
            let shown = match setting_of(*name) {
                Some(Setting::LaneCount) => settings::show_lanes(&network, &local),
                Some(setting) => settings::show(&network, &local, me, setting),
                None if *name == SettingName::TunnelAddress => {
                    settings::show_tunnel_addresses(&network, &local, me)
                }
                None if *name == SettingName::LossBudget => {
                    settings::show_loss_budgets(&network, &local)
                }
                None if *name == SettingName::RelayQueue => {
                    settings::show_relay_queues(&network, &local)
                }
                None if *name == SettingName::SplitSize => {
                    settings::show_split_sizes(&network, &local)
                }
                None => settings::show_tunnel_modes(&network, &local),
            };
            if json {
                all.push(SettingJson::new(label, &shown));
            } else {
                println!("{label:<19}{shown}");
            }
        }
        for (label, shown) in super::interface::as_settings(&network, &local) {
            if json {
                all.push(SettingJson::new(label, &shown));
            } else {
                println!("{label:<19}{shown}");
            }
        }
        if json {
            println!("{}", serde_json::to_string_pretty(&all)?);
        }
        return Ok(ExitCode::SUCCESS);
    };
    let Some(setting) = setting_of(name) else {
        // tunnel-mode <site> <nat|auto>, tunnel-address <site>
        // <address|default>, loss-budget <site> <percent|auto|off>,
        // relay-queue <site> <ms|off|auto>, split-size <site>
        // <bytes|auto|off>: a setting of one tunnel.
        let site = value.context("give the site at the other end of the tunnel")?;
        let Some(mode) = mode else {
            // The mode, the budget, or the address in use and where it
            // comes from.
            let shown = match name {
                SettingName::TunnelAddress => {
                    settings::show_tunnel_address(&network, &local, me, site)
                }
                SettingName::LossBudget => network
                    .find(site)
                    .map(|peer| local.loss_budget(peer.id).label()),
                SettingName::RelayQueue => network
                    .find(site)
                    .map(|peer| local.relay_queue(peer.id).label()),
                SettingName::SplitSize => network
                    .find(site)
                    .map(|peer| local.split_size(peer.id).label()),
                _ => network
                    .find(site)
                    .map(|peer| local.tunnel_pin(peer.id).to_string()),
            };
            println!("{}", shown.map_err(|e| anyhow!(e))?);
            return Ok(ExitCode::SUCCESS);
        };
        let before = local.clone();
        let done = match name {
            SettingName::TunnelAddress => {
                settings::apply_tunnel_address(&network, &mut local, me, site, mode)
            }
            SettingName::LossBudget => {
                settings::apply_loss_budget(&network, &mut local, me, site, mode)
            }
            SettingName::RelayQueue => {
                settings::apply_relay_queue(&network, &mut local, me, site, mode)
            }
            SettingName::SplitSize => {
                settings::apply_split_size(&network, &mut local, me, site, mode)
            }
            _ => settings::apply_tunnel_mode(&network, &mut local, me, site, mode),
        }
        .map_err(|e| anyhow!(e))?;
        if local == before {
            println!("Unchanged: {done}.");
            return Ok(ExitCode::SUCCESS);
        }
        let local = config::render_local(&local, Some(&network));
        return send_edit(&client, Some(&running), &network, local, change, &done).await;
    };
    if matches!(
        setting,
        Setting::Shape | Setting::LaneCount | Setting::Lanes(_)
    ) && let Some(site) = value
        && (mode.is_some()
            || (settings::parse(setting, site).is_err() && network.find(site).is_ok()))
    {
        // shape <site> <off|auto|rate|default>, lanes-min <site> <n|default>
        // and so on: that of one tunnel.
        let Some(own) = mode else {
            let peer = network.find(site).map_err(|e| anyhow!(e))?.id;
            let shown = match setting {
                Setting::LaneCount => settings::show_tunnel_lanes(&local, peer),
                Setting::Lanes(key) => settings::show_lane_setting(&local, peer, key),
                _ => settings::show_shape(&local, peer),
            };
            println!("{shown}");
            return Ok(ExitCode::SUCCESS);
        };
        let before = local.clone();
        let done = match setting {
            Setting::LaneCount => settings::apply_lanes(&network, &mut local, me, site, own),
            Setting::Lanes(key) => {
                settings::apply_lane_setting(&network, &mut local, me, key, site, own)
            }
            _ => settings::apply_shape(&network, &mut local, me, site, own),
        }
        .map_err(|e| anyhow!(e))?;
        if local == before {
            println!("Unchanged: {done}.");
            return Ok(ExitCode::SUCCESS);
        }
        let local = config::render_local(&local, Some(&network));
        return send_edit(&client, Some(&running), &network, local, change, &done).await;
    }
    if name == SettingName::StormVlan {
        // storm-vlan <vlan> <limit>: the limit of one VLAN.
        let vlan = value.context("give the VLAN")?;
        let Some(limit) = mode else {
            let vid: u16 = vlan
                .parse()
                .map_err(|_| anyhow!("\"{vlan}\" is not a VLAN ID (1-4094)"))?;
            match local.storm_vlans.get(&vid) {
                Some(limit) => println!("{limit}"),
                None => println!("{}  (that of every VLAN)", local.storm),
            }
            return Ok(ExitCode::SUCCESS);
        };
        let before = local.clone();
        let done = settings::apply_storm_vlan(&mut local, vlan, limit).map_err(|e| anyhow!(e))?;
        if local == before {
            println!("Unchanged: {done}.");
            return Ok(ExitCode::SUCCESS);
        }
        let local = config::render_local(&local, Some(&network));
        return send_edit(&client, Some(&running), &network, local, change, &done).await;
    }
    if name == SettingName::Priority {
        // priority <vlan> <class>: the class of one VLAN.
        let vlan = value.context("give the VLAN")?;
        let Some(class) = mode else {
            let vid: u16 = vlan
                .parse()
                .map_err(|_| anyhow!("\"{vlan}\" is not a VLAN ID (1-4094)"))?;
            match local.priority.get(&vid) {
                Some(class) => println!("{class}"),
                None => println!("best effort  (default)"),
            }
            return Ok(ExitCode::SUCCESS);
        };
        let before = local.clone();
        let done = settings::apply_priority(&mut local, vlan, class).map_err(|e| anyhow!(e))?;
        if local == before {
            println!("Unchanged: {done}.");
            return Ok(ExitCode::SUCCESS);
        }
        let local = config::render_local(&local, Some(&network));
        return send_edit(&client, Some(&running), &network, local, change, &done).await;
    }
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
    send_edit(&client, Some(&running), &network, local, change, &done).await
}

/// The setting a name of the command line stands for (`None`: the mode,
/// the address, the loss budget, or the relay queue of a tunnel,
/// which name the tunnel too).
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
        SettingName::BreakoutCheckMode => Setting::BreakoutCheckMode,
        SettingName::BreakoutCheckOutage => Setting::BreakoutCheckOutage,
        SettingName::BreakoutKeep => Setting::BreakoutKeep,
        SettingName::FastStop => Setting::FastStop,
        SettingName::SpanningTree => Setting::SpanningTree,
        SettingName::TcpCongestion => Setting::TcpCongestion,
        SettingName::Bridge => Setting::Bridge,
        SettingName::Storm => Setting::Storm,
        SettingName::StormVlan => Setting::StormVlans,
        SettingName::LoopGuard => Setting::LoopGuard,
        SettingName::LoopGuardReturn => Setting::LoopGuardReturn,
        SettingName::UserGuard => Setting::UserGuard,
        SettingName::PmtuGuard => Setting::PmtuGuard,
        SettingName::RelayShare => Setting::RelayShare,
        SettingName::RelayMacCheck => Setting::RelayMacCheck,
        SettingName::RelayFreshStart => Setting::RelayFreshStart,
        SettingName::Priority => Setting::Priority,
        SettingName::Lanes => Setting::LaneCount,
        SettingName::LanesMin => Setting::Lanes(LaneKey::Min),
        SettingName::LanesMax => Setting::Lanes(LaneKey::Max),
        SettingName::LanesStart => Setting::Lanes(LaneKey::Start),
        SettingName::LanesCpu => Setting::Lanes(LaneKey::Cpu),
        SettingName::LanesRetest => Setting::Lanes(LaneKey::Retest),
        SettingName::LanesGain => Setting::Lanes(LaneKey::Gain),
        SettingName::TunnelMode
        | SettingName::TunnelAddress
        | SettingName::LossBudget
        | SettingName::RelayQueue
        | SettingName::SplitSize => {
            return None;
        }
    })
}

/// Sets the trunk of the tunnel to `site` (local.toml) and applies it.
pub(crate) async fn set_trunk(
    socket: &Path,
    site: &str,
    interface: &str,
    change: ChangeArgs,
) -> Result<ExitCode> {
    let client = connect(socket).await?;
    if !change.dry_run {
        settle(&client).await?;
    }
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
    // Ports the tunnels run over (as the kernel routes them) that become
    // trunk ports: allowed, but bridged they no longer carry this host's
    // own traffic.
    let interfaces: Vec<Interface> = client.call(Request::Interfaces).await?;
    let risky = carrying_trunks(&local, Some(&before), &interfaces);
    if !risky.is_empty() {
        let texts: Vec<&str> = risky.values().map(String::as_str).collect();
        eprintln!(
            "WARNING: {}. As a bridge port it no longer carries this host's own traffic; if the tunnels drop, do not confirm: the change is rolled back by itself.",
            texts.join("; ")
        );
    }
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
    let config = ConfigInput {
        network: running.network,
        local: config::render_local(&local, Some(&network)),
    };
    finish(&client, config, running.revision, change, &done, risky).await
}

#[cfg(test)]
mod tests {
    use super::SettingJson;

    #[test]
    fn a_setting_in_json_has_its_note_apart() {
        let json = |shown: &str| {
            let s = SettingJson::new("x".into(), shown);
            (s.value, s.note)
        };
        assert_eq!(
            json("60s  (network default)"),
            ("60s".into(), Some("network default".into()))
        );
        assert_eq!(
            json("52821 (UDP)  (follows the control port)"),
            (
                "52821 (UDP)".into(),
                Some("follows the control port".into())
            )
        );
        assert_eq!(json("off (fixed MSS)"), ("off (fixed MSS)".into(), None));
    }
}
