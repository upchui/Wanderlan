//! `wanderlan interface`: the addresses of this box itself in VLANs of its
//! network (the box interfaces).

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::process::ExitCode;

use anyhow::{Context as _, Result, anyhow, bail};
use wanderlan_core::api::{BoxInterfaceParams, ConfigInput, ConfigTexts, Done, Request, Status};
use wanderlan_core::boxif::status::{BoxHealth, BoxInterfaceStatus};
use wanderlan_core::config::{self, BoxInterface};
use wanderlan_core::identity::SiteId;

use crate::cli::args::{ChangeArgs, InterfaceAction, InterfaceArgs};
use crate::cli::edit::{finish, running_config, settle};
use crate::cli::{connect, wl};
use crate::client::Client;

/// `wanderlan interface`.
pub(crate) async fn interface(socket: &Path, action: Option<InterfaceAction>) -> Result<ExitCode> {
    match action.unwrap_or(InterfaceAction::List { json: false }) {
        InterfaceAction::List { json } => show(socket, json).await,
        InterfaceAction::Add {
            vlan,
            tunnel,
            settings,
            change,
        } => {
            change_interface(socket, &vlan, tunnel.as_deref(), change, |old, what| {
                if old.is_some() {
                    bail!(
                        "{what} is there already; {} changes it",
                        wl(&format!("interface set {vlan} ..."))
                    );
                }
                let new = with(BoxInterface::default(), &settings)?;
                let how = how(&new);
                Ok((
                    Some(new),
                    format!("This box has an address in {what} ({how})"),
                ))
            })
            .await
        }
        InterfaceAction::Set {
            vlan,
            tunnel,
            settings,
            change,
        } => {
            change_interface(socket, &vlan, tunnel.as_deref(), change, |old, what| {
                let old = old.with_context(|| {
                    format!(
                        "this box has no interface in {what}; {} adds one",
                        wl(&format!("interface add {vlan}"))
                    )
                })?;
                let given = settings.given();
                if given.is_empty() {
                    bail!("nothing to change: give a setting, e.g. --allow ssh,ping,https");
                }
                let new = with(old.clone(), &settings)?;
                let said: Vec<String> = given
                    .iter()
                    .map(|(key, _)| format!("{} {}", key.replace('_', "-"), new.show(key)))
                    .collect();
                let done = format!("The interface of this box in {what}: {}", said.join("; "));
                Ok((Some(new), done))
            })
            .await
        }
        InterfaceAction::Remove {
            vlan,
            tunnel,
            change,
        } => {
            change_interface(socket, &vlan, tunnel.as_deref(), change, |old, what| {
                old.with_context(|| format!("this box has no interface in {what}"))?;
                Ok((None, format!("This box has no address in {what} any more")))
            })
            .await
        }
        InterfaceAction::Renew { vlan, tunnel } => {
            let vid = vlan_id(&vlan)?;
            let client = connect(socket).await?;
            let st: Status = client.call(Request::Status).await?;
            let found = find(&st, vid, tunnel.as_deref())
                .with_context(|| format!("this box has no interface in VLAN {vlan}"))?;
            let name = found.name.clone();
            let _: Done = client
                .call(Request::RenewBoxInterface(BoxInterfaceParams {
                    name: name.clone(),
                }))
                .await?;
            println!("{name} asks for its address; {} shows it.", wl("interface"));
            Ok(ExitCode::SUCCESS)
        }
    }
}

/// A VLAN as a command takes it: its ID, or `native`.
fn vlan_id(text: &str) -> Result<u16> {
    if text.trim() == "native" {
        return Ok(config::NATIVE_VID);
    }
    text.trim()
        .parse::<u16>()
        .ok()
        .filter(|v| (config::VID_MIN..=config::VID_MAX).contains(v))
        .ok_or_else(|| anyhow!("{text}: no VLAN ID (1-4094) or native"))
}

/// `i` with what was given on the command line.
fn with(mut i: BoxInterface, settings: &InterfaceArgs) -> Result<BoxInterface> {
    for (key, text) in settings.given() {
        i.set(key, text)
            .map_err(|e| anyhow!("--{}: {e}", key.replace('_', "-")))?;
    }
    Ok(i)
}

/// How it gets its addresses.
fn how(i: &BoxInterface) -> String {
    match (i.ipv4, i.ipv6) {
        (v4, config::BoxIpv6::Off) => v4.to_string(),
        (config::BoxIpv4::Off, v6) => format!("{v6} (IPv6)"),
        (v4, v6) => format!("{v4}, {v6} (IPv6)"),
    }
}

/// The box interfaces as `wanderlan settings` lists them: `interface 10`
/// with how it gets its addresses and what is reachable there.
pub(super) fn as_settings(
    network: &config::Network,
    local: &config::Local,
) -> Vec<(String, String)> {
    local
        .box_interfaces()
        .map(|(tunnel, vid, i)| {
            let allow = if i.allow.is_empty() {
                "nothing reachable".into()
            } else {
                format!("reachable: {}", i.show("allow"))
            };
            let at = tunnel.map_or_else(String::new, |peer| {
                format!("  (trunk of the tunnel to {})", network.label(peer))
            });
            (
                format!("interface {vid}"),
                format!("{}, {allow}{at}", how(i)),
            )
        })
        .collect()
}

/// The box interface in VLAN `vid` of the default trunk, or of that of the
/// tunnel to `tunnel`.
fn find<'a>(st: &'a Status, vid: u16, tunnel: Option<&str>) -> Option<&'a BoxInterfaceStatus> {
    st.box_interfaces
        .iter()
        .find(|i| i.vid == vid && i.tunnel.as_deref() == tunnel)
}

/// Changes the interface in VLAN `vlan` (of the trunk of its own of the
/// tunnel to `tunnel`). `edit` gets it as it was (and the place in words)
/// and returns it as it is to be, with what that does.
async fn change_interface(
    socket: &Path,
    vlan: &str,
    tunnel: Option<&str>,
    change: ChangeArgs,
    edit: impl FnOnce(Option<&BoxInterface>, &str) -> Result<(Option<BoxInterface>, String)>,
) -> Result<ExitCode> {
    let vid = vlan_id(vlan)?;
    let client = connect(socket).await?;
    if !change.dry_run {
        settle(&client).await?;
    }
    let running: ConfigTexts = client.call(Request::GetConfig).await?;
    if !running.configured {
        bail!("this site is not part of a network");
    }
    let (network, mut local) = running_config(&running)?;
    let peer: Option<SiteId> = tunnel
        .map(|site| network.find(site).map(|s| s.id).map_err(|e| anyhow!(e)))
        .transpose()?;
    if let Some(peer) = peer
        && !local.tunnel_trunks.contains_key(&peer)
        && local.box_interface(Some(peer), vid).is_none()
    {
        bail!(
            "the tunnel to \"{}\" has no trunk of its own: its VLANs are those of the network, leave --tunnel away",
            network.label(peer)
        );
    }
    let what = match peer {
        None => format!("VLAN {vid}"),
        Some(peer) => format!(
            "VLAN {vid} of the trunk of the tunnel to \"{}\"",
            network.label(peer)
        ),
    };
    let old = local.box_interface(peer, vid).cloned();
    let (new, done) = edit(old.as_ref(), &what)?;
    if new == old {
        println!("Unchanged: {done}.");
        return Ok(ExitCode::SUCCESS);
    }
    let held = connected(&client, vid, peer.map(|p| network.label(p)).as_deref()).await;
    local.set_box_interface(peer, vid, new);
    let config = ConfigInput {
        network: running.network,
        local: config::render_local(&local, Some(&network)),
    };
    finish(&client, config, running.revision, change, &done, held).await
}

/// Somebody is connected to the box through the interface: a change of it
/// is not confirmed at once, it may cut them off.
async fn connected(client: &Client, vid: u16, tunnel: Option<&str>) -> BTreeMap<String, String> {
    let Ok(st) = client.call::<Status>(Request::Status).await else {
        return BTreeMap::new();
    };
    let tables: String = ["/proc/net/tcp", "/proc/net/tcp6"]
        .iter()
        .filter_map(|path| std::fs::read_to_string(path).ok())
        .collect();
    let used = used_addresses(&tables);
    find(&st, vid, tunnel)
        .into_iter()
        .filter_map(|i| {
            let address = i
                .addresses
                .iter()
                .find(|a| used.contains(&a.address.addr()))?;
            Some((
                i.name.clone(),
                format!(
                    "somebody is connected to this box at {} ({})",
                    address.address.addr(),
                    i.name
                ),
            ))
        })
        .collect()
}

/// The addresses of the box with an established connection, from the text
/// of `/proc/net/tcp` and `/proc/net/tcp6`.
fn used_addresses(tables: &str) -> Vec<IpAddr> {
    const ESTABLISHED: &str = "01";
    tables
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let local = fields.nth(1)?;
            let state = fields.nth(1)?;
            if state != ESTABLISHED {
                return None;
            }
            proc_address(local.split_once(':')?.0)
        })
        .collect()
}

/// An address as the kernel prints it there: words of 32 bit in hex, each in
/// the byte order of the machine.
fn proc_address(hex: &str) -> Option<IpAddr> {
    let word = |at: usize| {
        let text = hex.get(at * 8..at * 8 + 8)?;
        Some(u32::from_str_radix(text, 16).ok()?.to_ne_bytes())
    };
    match hex.len() {
        8 => Some(IpAddr::V4(Ipv4Addr::from(word(0)?))),
        32 => {
            let mut bytes = [0u8; 16];
            for (at, part) in bytes.as_chunks_mut::<4>().0.iter_mut().enumerate() {
                *part = word(at)?;
            }
            // (An IPv4 connection of a socket for both.)
            Some(IpAddr::V6(Ipv6Addr::from(bytes)).to_canonical())
        }
        _ => None,
    }
}

/// `wanderlan interface` without arguments: the list.
async fn show(socket: &Path, json: bool) -> Result<ExitCode> {
    let client = connect(socket).await?;
    let st: Status = client.call(Request::Status).await?;
    if json {
        println!("{}", serde_json::to_string_pretty(&st.box_interfaces)?);
        return Ok(ExitCode::SUCCESS);
    }
    if st.box_interfaces.is_empty() {
        println!(
            "This box has no address of its own in a VLAN. Example: {}",
            wl("interface add 10")
        );
        return Ok(ExitCode::SUCCESS);
    }
    for line in table(&st.box_interfaces) {
        println!("{line}");
    }
    for i in &st.box_interfaces {
        println!();
        for line in details(i) {
            println!("{line}");
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// The VLAN of an interface, with the tunnel whose trunk it is of.
fn place(i: &BoxInterfaceStatus) -> String {
    match &i.tunnel {
        None => i.vid.to_string(),
        Some(site) => format!("{} ({site})", i.vid),
    }
}

/// The interfaces as a table, its head first.
fn table(list: &[BoxInterfaceStatus]) -> Vec<String> {
    let head = ["VLAN", "INTERFACE", "MAC", "MODE", "ADDRESS", "STATE"].map(str::to_string);
    let rows = list.iter().map(|i| {
        [
            place(i),
            i.name.clone(),
            format!("{} ({})", i.mac.as_deref().unwrap_or("-"), i.mac_kind),
            i.mode(),
            i.address_text(),
            i.state_text(),
        ]
    });
    let rows: Vec<[String; 6]> = std::iter::once(head).chain(rows).collect();
    let mut widths = [0; 6];
    for row in &rows {
        for (w, text) in widths.iter_mut().zip(row) {
            *w = (*w).max(text.chars().count());
        }
    }
    rows.iter()
        .map(|row| {
            let cells: Vec<String> = row
                .iter()
                .zip(widths)
                .map(|(text, w)| format!("{text:<w$}"))
                .collect();
            cells.join("  ").trim_end().to_string()
        })
        .collect()
}

/// What the table leaves out of one interface.
fn details(i: &BoxInterfaceStatus) -> Vec<String> {
    i.details()
        .iter()
        .enumerate()
        .map(|(n, line)| match n {
            0 => format!("{}: {line}", i.name),
            _ => format!("  {line}"),
        })
        .collect()
}

/// The box interfaces in `wanderlan status`: one line for each.
pub(crate) fn print_interfaces(st: &Status) {
    for i in &st.box_interfaces {
        println!(
            "  VLAN {}: {} {}, {}",
            place(i),
            i.name,
            i.address_text(),
            i.state_text()
        );
        if i.state != BoxHealth::Idle {
            for note in &i.notes {
                println!("     note: {note}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_kernel_tells_who_is_connected() {
        let hex = |a: Ipv4Addr| format!("{:08X}", u32::from_ne_bytes(a.octets()));
        let here = Ipv4Addr::new(192, 0, 2, 57);
        let other = Ipv4Addr::new(198, 51, 100, 9);
        let tables = format!(
            "  sl  local_address rem_address   st tx_queue rx_queue\n\
             0: 00000000:0016 00000000:0000 0A 00000000:00000000\n\
             1: {}:0016 {}:D431 01 00000000:00000000\n\
             2: {}:0016 {}:D432 06 00000000:00000000\n\
             0: 0000000000000000{:08X}{}:0016 0:0 01 0:0\n",
            hex(here),
            hex(other),
            hex(Ipv4Addr::new(192, 0, 2, 58)),
            hex(other),
            u32::from_ne_bytes([0, 0, 0xff, 0xff]),
            hex(Ipv4Addr::new(203, 0, 113, 7)),
        );
        assert_eq!(
            used_addresses(&tables),
            [IpAddr::V4(here), "203.0.113.7".parse().unwrap()]
        );
    }

    #[test]
    fn the_settings_list_the_interfaces() {
        let network = config::parse_network(include_str!(
            "../../../../wanderlan-core/src/config/testdata/network-v1.toml"
        ))
        .unwrap()
        .network
        .unwrap();
        let site = &network.sites[0];
        let mut local = config::Local::default();
        local.set_box_interface(None, 10, Some(BoxInterface::default()));
        local.set_box_interface(
            Some(site.id),
            20,
            Some(BoxInterface {
                ipv4: "192.0.2.57/24".parse().unwrap(),
                allow: std::collections::BTreeSet::new(),
                ..BoxInterface::default()
            }),
        );
        assert_eq!(
            as_settings(&network, &local),
            [
                (
                    "interface 10".to_string(),
                    "dhcp, reachable: ssh,ping".to_string()
                ),
                (
                    "interface 20".to_string(),
                    format!(
                        "192.0.2.57/24, nothing reachable  (trunk of the tunnel to {})",
                        site.name
                    )
                ),
            ]
        );
    }

    #[test]
    fn the_table_is_as_wide_as_it_needs() {
        let one = BoxInterfaceStatus {
            vid: 10,
            name: "wlh10".into(),
            mac: Some("0a:00:5e:00:53:01".into()),
            mac_kind: "derived".into(),
            ipv4: "dhcp".into(),
            ipv6: "off".into(),
            state: BoxHealth::Waiting,
            reason: Some("no answer of a DHCP server for 4m".into()),
            ..BoxInterfaceStatus::default()
        };
        let lines = table(std::slice::from_ref(&one));
        assert_eq!(
            lines[1],
            "10    wlh10      0a:00:5e:00:53:01 (derived)  dhcp  -        waiting: no answer of a DHCP server for 4m"
        );
        assert_eq!(lines[0].find("STATE"), lines[1].find("waiting"));
        let gateway = BoxInterfaceStatus {
            gateways: vec!["192.0.2.1".parse().unwrap()],
            allow: vec!["ssh".into()],
            ..one
        };
        assert_eq!(
            details(&gateway),
            [
                "wlh10: ssh reachable from its own subnet only.",
                "  gateway 192.0.2.1: not used (the settings routes and default_route use it)",
            ]
        );
    }
}
