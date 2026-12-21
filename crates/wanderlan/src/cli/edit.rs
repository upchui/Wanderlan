//! Editing the running configuration of this site and applying it.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow, bail};
use wanderlan_core::api::{
    Applied, ApplyParams, ChangeSource, ConfigInput, ConfigTexts, Confirmed, Interface, Request,
    Status, TRUNK_CARRIES, TRUNK_PORT, ValidateParams, Validation,
};
use wanderlan_core::config::{self, ConfigFile, Diagnostic};
use wanderlan_core::identity::SiteId;

use crate::cli::args::ChangeArgs;
use crate::cli::{connect, wl};
use crate::client::Client;

/// Waits until no automatic change (a site joining, a synchronised change)
/// is pending, so that a change made now is not refused. A change made by a
/// user must be confirmed or rolled back first.
pub(super) async fn settle(client: &Client) -> Result<()> {
    let mut announced = false;
    for _ in 0..120 {
        let st: Status = client.call(Request::Status).await?;
        let Some(pending) = st.pending else {
            return Ok(());
        };
        match pending.source {
            ChangeSource::Local => bail!(
                "a change is waiting for confirmation ({} s left): run {} or {} first",
                pending.remaining_secs,
                wl("confirm"),
                wl("rollback")
            ),
            ChangeSource::Join { site } if !announced => {
                println!("Waiting until the joining site \"{site}\" is confirmed ...");
                announced = true;
            }
            ChangeSource::Sync { peer } if !announced => {
                println!("Waiting until the change from \"{peer}\" is confirmed ...");
                announced = true;
            }
            _ => {}
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    bail!(
        "the pending change was not confirmed within two minutes; see {}",
        wl("status")
    )
}

/// Changes one site of the running configuration and applies the change.
/// `edit` gets the site and the network as it was; it returns what changed,
/// or why nothing needs to change.
pub(super) async fn edit_site(
    socket: &Path,
    site: &str,
    change: ChangeArgs,
    edit: impl FnOnce(&mut config::Site, &Known) -> Result<Edit>,
) -> Result<ExitCode> {
    edit_network(socket, change, site_edit(site, edit)).await
}

/// Like [`edit_site`] for an edit that only shows (it returns
/// [`Edit::Nothing`]): it does not wait for a pending change.
pub(super) async fn show_site(
    socket: &Path,
    site: &str,
    edit: impl FnOnce(&mut config::Site, &Known) -> Result<Edit>,
) -> Result<ExitCode> {
    run_edit(socket, false, ChangeArgs::default(), site_edit(site, edit)).await
}

/// The edit of one site as an edit of the network.
fn site_edit(
    site: &str,
    edit: impl FnOnce(&mut config::Site, &Known) -> Result<Edit>,
) -> impl FnOnce(&mut config::Network, &Known) -> Result<Edit> {
    move |network, known| {
        let id = known.find(site)?;
        let Some(entry) = network.site_mut(id) else {
            bail!("there is no site \"{site}\"");
        };
        edit(entry, known)
    }
}

/// The running network before an edit, to find the sites a user names and
/// to tell their names.
pub(super) struct Known {
    network: config::Network,
    /// This site.
    pub(super) me: SiteId,
}

impl Known {
    /// The site the user means (see [`config::Network::find`]).
    pub(super) fn find(&self, text: &str) -> Result<SiteId> {
        self.network
            .find(text)
            .map(|s| s.id)
            .map_err(|e| anyhow!(e))
    }

    /// How a site is called.
    pub(super) fn label(&self, id: SiteId) -> String {
        self.network.label(id)
    }
}

/// The running configuration: the network and `local.toml` (whose sites
/// are those of the network).
pub(super) fn running_config(running: &ConfigTexts) -> Result<(config::Network, config::Local)> {
    let network = config::parse_network(&running.network)
        .ok()
        .and_then(|p| p.network)
        .context("cannot read the running configuration")?;
    let local = config::parse_local(&running.local, Some(&network))
        .map_err(|_| anyhow!("cannot read the running local.toml"))?
        .local;
    Ok((network, local))
}

/// What an edit of the running network came to.
pub(super) enum Edit {
    /// Changed: what to print once applied.
    Done(String),
    /// Nothing to change: printed, nothing is applied.
    Nothing(String),
}

/// Edits the running network (`edit` gets it and the name of this site)
/// and applies it like the TUI would. Who may is checked by the daemon.
pub(super) async fn edit_network(
    socket: &Path,
    change: ChangeArgs,
    edit: impl FnOnce(&mut config::Network, &Known) -> Result<Edit>,
) -> Result<ExitCode> {
    run_edit(socket, true, change, edit).await
}

/// [`edit_network`]; `wait`: first wait for a pending change (see
/// [`settle`]), not needed by an edit that only shows.
async fn run_edit(
    socket: &Path,
    wait: bool,
    change: ChangeArgs,
    edit: impl FnOnce(&mut config::Network, &Known) -> Result<Edit>,
) -> Result<ExitCode> {
    let client = connect(socket).await?;
    // A dry run compares with what runs, also a change still pending.
    if wait && !change.dry_run {
        settle(&client).await?;
    }
    let running: ConfigTexts = client.call(Request::GetConfig).await?;
    if !running.configured {
        bail!("this site is not part of a network");
    }
    let (mut network, local) = running_config(&running)?;
    let me = local
        .self_id
        .context("this site has no identity in its network")?;
    let known = Known {
        network: network.clone(),
        me,
    };
    match edit(&mut network, &known)? {
        Edit::Nothing(text) => {
            println!("{text}");
            Ok(ExitCode::SUCCESS)
        }
        Edit::Done(done) => {
            let local = running.local.clone();
            send_edit(&client, Some(&running), &network, local, change, &done).await
        }
    }
}

/// Sends an edited configuration: the warnings of a success are printed;
/// a refusal prints its diagnostics (errors first) and fails with its
/// reason.
pub(super) async fn send_apply(client: &Client, params: ApplyParams) -> Result<Applied> {
    match client.call::<Applied>(Request::Apply(params)).await {
        Ok(applied) => {
            for w in &applied.warnings {
                eprintln!("{w}");
            }
            Ok(applied)
        }
        Err(crate::client::ClientError::Api(e)) if !e.diagnostics.is_empty() => {
            let (errors, rest): (Vec<_>, Vec<_>) = e.diagnostics.iter().partition(|d| d.is_error());
            for d in errors.iter().chain(rest.iter()) {
                eprintln!("{d}");
            }
            bail!("{}", e.message)
        }
        Err(e) => Err(e.into()),
    }
}

/// Applies an edited network (and `local.toml`) in place of `running`
/// (`None`: the first configuration), confirmed right away or with the
/// usual countdown (see [`finish`]). A dry run first says what the daemon
/// would refuse of who may change what.
pub(super) async fn send_edit(
    client: &Client,
    running: Option<&ConfigTexts>,
    network: &config::Network,
    local: String,
    change: ChangeArgs,
    done: &str,
) -> Result<ExitCode> {
    if change.dry_run
        && let Some(running) = running
    {
        let (old, old_local) = running_config(running)?;
        if let Some(me) = old_local.self_id
            && let Err(e) = wanderlan_core::policy::check_edit(&old, network, me)
        {
            bail!("{e}");
        }
    }
    let config = ConfigInput {
        network: config::render_network(network),
        local,
    };
    let base_revision = running.map_or(0, |r| r.revision);
    finish(client, config, base_revision, change, done, BTreeMap::new()).await
}

/// Applies a configuration as `change` says: with `--dry-run` only checked
/// (its diff and diagnostics printed, exit code 1 if it has errors), else
/// applied, with `--timeout` to confirm, or confirmed right away with
/// `--confirm` unless a trunk port holds it (then the countdown): one of
/// `held` (the caller's, each with it in words) or one the daemon warns of
/// (see [`carrying_box`]). Prints what changed on the system.
pub(super) async fn finish(
    client: &Client,
    config: ConfigInput,
    base_revision: u64,
    change: ChangeArgs,
    done: &str,
    held: BTreeMap<String, String>,
) -> Result<ExitCode> {
    if change.dry_run {
        let checked: Validation = client
            .call(Request::Validate(ValidateParams {
                config,
                base_revision: Some(base_revision),
                identity: change.identity.clone(),
            }))
            .await?;
        let (errors, rest): (Vec<_>, Vec<_>) =
            checked.diagnostics.iter().partition(|d| d.is_error());
        for d in errors.iter().chain(rest.iter()) {
            eprintln!("{d}");
        }
        print!("{}", checked.diff);
        if !checked.valid {
            eprintln!("Would be refused: {done}. Nothing applied (dry run).");
            return Ok(ExitCode::FAILURE);
        }
        println!("Would: {done}. Nothing applied (dry run).");
        return Ok(ExitCode::SUCCESS);
    }
    let applied = send_apply(
        client,
        ApplyParams {
            config,
            base_revision: Some(base_revision),
            timeout_secs: change.timeout.map(|t| t.as_secs().max(1)),
            identity: change.identity.clone(),
        },
    )
    .await?;
    // A trunk port that carries the box itself holds it too, each named
    // once (in the caller's words where it holds it).
    let mut held_ports = carrying_box(&applied.warnings);
    held_ports.extend(held);
    let why: Vec<String> = held_ports.into_values().collect();
    let hold = (!why.is_empty()).then(|| why.join("; "));
    match hold {
        None if change.confirm => {
            let c: Confirmed = client.call(Request::Confirm).await?;
            println!("{done} (network revision {}).", c.revision);
        }
        // Confirming now could keep a change that cuts this site off.
        Some(why) if change.confirm => println!(
            "{done} now, not confirmed: {why}. Check that everything still works, then run {} within {} seconds, otherwise it is rolled back.",
            wl("confirm"),
            applied.confirm_within_secs
        ),
        _ => println!(
            "{done} now. Run {} within {} seconds to keep it, otherwise it is rolled back.",
            wl("confirm"),
            applied.confirm_within_secs
        ),
    }
    for c in &applied.changes {
        println!("  {c}");
    }
    Ok(ExitCode::SUCCESS)
}

/// The trunk ports the daemon warned of in `warnings` (its trunk check, by
/// [`TRUNK_PORT`]): they carry the addresses of the box, its default route
/// or its tunnel packets (those of the other networks of the box too, over
/// the same port), each with it in words.
pub(super) fn carrying_box(warnings: &[Diagnostic]) -> BTreeMap<String, String> {
    warnings
        .iter()
        .filter(|w| !w.is_error() && w.file == ConfigFile::Local)
        .filter_map(|w| {
            let (port, _) = w
                .message
                .strip_prefix(TRUNK_PORT)?
                .split_once(TRUNK_CARRIES)?;
            let (what, _) = w.message.split_once(": ")?;
            (!port.contains(' ')).then(|| (port.to_string(), what.to_string()))
        })
        .collect()
}

/// The ports that a change from `before` (the confirmed configuration: the
/// running one once no change waits) attaches as trunk ports of `local`
/// and that carry tunnels (`carrying`, as the interfaces were before the
/// change: one a port of a bridge then is attached already where `before`
/// has it, see [`config::Local::new_trunk_ports`]), each with it in words.
pub(super) fn carrying_trunks(
    local: &config::Local,
    before: Option<&config::Local>,
    carrying: &[Interface],
) -> BTreeMap<String, String> {
    let bridged: BTreeSet<String> = carrying
        .iter()
        .filter(|i| i.master.is_some())
        .map(|i| i.name.clone())
        .collect();
    let ports: BTreeSet<String> = local
        .new_trunk_ports(before, &bridged)
        .into_iter()
        .flat_map(|(_, ports)| ports)
        .collect();
    carrying
        .iter()
        .filter(|i| !i.carries.is_empty() && ports.contains(&i.name))
        .map(|i| {
            let text = format!(
                "trunk port {} carries the tunnels to {}",
                i.name,
                i.carries.join(", ")
            );
            (i.name.clone(), text)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_trunk_port_that_carries_the_tunnels_holds_the_confirmation() {
        let interface = |name: &str, carries: &[&str], master: Option<&str>| Interface {
            name: name.into(),
            kind: String::new(),
            up: true,
            master: master.map(Into::into),
            mtu: 1500,
            managed: false,
            carries: carries.iter().map(ToString::to_string).collect(),
        };
        let carrying = [
            interface("eth0", &["office"], Some("br0")),
            interface("eth2", &["lab"], None),
            interface("eth3", &[], None),
        ];
        let mut local = config::Local {
            trunk: vec!["eth1".into(), "eth3".into()],
            ..config::Local::default()
        };
        assert!(carrying_trunks(&local, None, &carrying).is_empty());
        let before = local.clone();
        // The default trunk, or one of a tunnel of its own.
        local.trunk.push("eth0".into());
        let lab = SiteId::provisional("lab");
        local.tunnel_trunks.insert(lab, vec!["eth2".into()]);
        let held = |local: &config::Local, before| {
            carrying_trunks(local, before, &carrying)
                .into_values()
                .collect::<Vec<_>>()
        };
        assert_eq!(
            held(&local, Some(&before)),
            [
                "trunk port eth0 carries the tunnels to office",
                "trunk port eth2 carries the tunnels to lab"
            ]
        );
        // A port of a trunk before that is a port of a bridge is attached
        // already, though the tunnels run over it (by an address it keeps
        // for a while); one on no bridge is not.
        let mut before = local.clone();
        before.tunnel_trunks.clear();
        before.trunk.push("eth2".into());
        assert_eq!(
            held(&local, Some(&before)),
            ["trunk port eth2 carries the tunnels to lab"]
        );
    }

    /// The trunk check of the daemon also holds `--confirm`: a port with
    /// the box's address or default route (the tunnels of another network
    /// of the box may run over it).
    #[test]
    fn a_trunk_port_the_daemon_warns_of_holds_the_confirmation() {
        let warning = |path: &str, message: &str| {
            Diagnostic::warning(ConfigFile::Local, config::FieldPath::local(path), message)
        };
        let warnings = [
            warning(
                "trunk",
                "trunk port eth0 carries the addresses of this box (192.168.1.5, 2001:db8::5) and the default route: a port of the bridge does not (the bridge takes its frames), and the box may be cut off (a change not confirmed rolls back after commit_timeout)",
            ),
            warning(
                "tunnels.lab.trunk",
                "trunk port wg0 carries the tunnel packets: a port of the bridge does not (the bridge takes its frames), and the box may be cut off (a change not confirmed rolls back after commit_timeout)",
            ),
            // Others are not about what the port carries.
            warning(
                "tunnels.lab.trunk",
                "the trunk of the tunnel to \"lab\" is the default trunk anyway",
            ),
            warning(
                "bridge",
                "the bridge br0 is replaced by br1: the trunk and the tunnels are off a bridge for a moment",
            ),
        ];
        let held = carrying_box(&warnings);
        assert_eq!(held.keys().collect::<Vec<_>>(), ["eth0", "wg0"]);
        assert!(held["eth0"].ends_with("2001:db8::5) and the default route"));
        assert_eq!(held["wg0"], "trunk port wg0 carries the tunnel packets");
        assert!(carrying_box(&warnings[2..]).is_empty());
    }
}
