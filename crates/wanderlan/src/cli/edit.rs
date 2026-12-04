//! Editing the running configuration of this site and applying it.

use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow, bail};
use wanderlan_core::api::{
    Applied, ApplyParams, ChangeSource, ConfigInput, ConfigTexts, Confirmed, Request, Status,
};
use wanderlan_core::config;
use wanderlan_core::identity::SiteId;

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
    confirm: bool,
    edit: impl FnOnce(&mut config::Site, &Known) -> Result<Edit>,
) -> Result<ExitCode> {
    edit_network(socket, confirm, site_edit(site, edit)).await
}

/// Like [`edit_site`] for an edit that only shows (it returns
/// [`Edit::Nothing`]): it does not wait for a pending change.
pub(super) async fn show_site(
    socket: &Path,
    site: &str,
    edit: impl FnOnce(&mut config::Site, &Known) -> Result<Edit>,
) -> Result<ExitCode> {
    run_edit(socket, false, false, site_edit(site, edit)).await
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
    confirm: bool,
    edit: impl FnOnce(&mut config::Network, &Known) -> Result<Edit>,
) -> Result<ExitCode> {
    run_edit(socket, true, confirm, edit).await
}

/// [`edit_network`]; `wait`: first wait for a pending change (see
/// [`settle`]), not needed by an edit that only shows.
async fn run_edit(
    socket: &Path,
    wait: bool,
    confirm: bool,
    edit: impl FnOnce(&mut config::Network, &Known) -> Result<Edit>,
) -> Result<ExitCode> {
    let client = connect(socket).await?;
    if wait {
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
            send_edit(&client, &network, local, running.revision, confirm, &done).await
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

/// Applies an edited network (and `local.toml`), confirmed right away or
/// with the usual countdown.
pub(super) async fn send_edit(
    client: &Client,
    network: &config::Network,
    local: String,
    base_revision: u64,
    confirm: bool,
    done: &str,
) -> Result<ExitCode> {
    let applied = send_apply(
        client,
        ApplyParams {
            config: ConfigInput {
                network: config::render_network(network),
                local,
            },
            base_revision: Some(base_revision),
            timeout_secs: None,
        },
    )
    .await?;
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
