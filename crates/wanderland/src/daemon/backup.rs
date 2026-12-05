//! Backup and restore of a network: its files over the API, in clear (the
//! command line encrypts them; the daemon never sees the passphrase).

use wanderlan_core::api::{NetworkBackup, RestoreParams, Restored};

use super::*;

impl Controller {
    /// The files of this network for a backup (a configured network only).
    pub(super) fn backup(&self) -> Result<NetworkBackup, ApiError> {
        let Some(confirmed) = &self.confirmed else {
            return Err(ApiError::new(
                "this network is not configured: there is nothing to back up",
            ));
        };
        let files = self
            .paths
            .backup()
            .map_err(|e| ApiError::new(format!("{e:#}")))?;
        if files.identity.trim().is_empty() || files.network.trim().is_empty() {
            return Err(ApiError::new(
                "the identity or the confirmed configuration of this network is missing (see the log)",
            ));
        }
        Ok(NetworkBackup {
            site: confirmed.self_name().to_string(),
            revision: confirmed.network.revision,
            files,
        })
    }

    /// Writes the files of a backup into this network (an unconfigured one
    /// only, like a join) and loads them as at a start: the same identity,
    /// the same configuration and signatures. With `trunk` it takes that
    /// interface as its default trunk.
    pub(super) async fn restore(&mut self, params: RestoreParams) -> Result<Restored, ApiError> {
        if self.joining {
            return Err(ApiError::new(
                "a join is in progress; wait until it has finished",
            ));
        }
        if self.config.is_some() || self.pending.is_some() || self.confirmed.is_some() {
            let net = if self.network == api::DEFAULT_NETWORK {
                "this box is part of a network".to_string()
            } else {
                format!("this box is part of network \"{}\"", self.network)
            };
            return Err(ApiError::new(format!(
                "{net}; a backup goes only into an unconfigured network (`wanderlan reset` first)"
            )));
        }
        let mut files = params.files;
        let identity = Identity::from_secret_text(&files.identity)
            .map_err(|e| ApiError::new(format!("the backup holds no valid identity: {e}")))?;
        let mut cfg = match self.load_input(&files.network, &files.local, None) {
            Ok((Loaded::Configured(cfg), _)) => cfg,
            Ok((Loaded::Unconfigured { .. }, _)) => {
                return Err(ApiError::new("the backup holds no configuration"));
            }
            Err(diagnostics) => {
                return Err(ApiError {
                    message: "the configuration in the backup does not load".into(),
                    diagnostics,
                });
            }
        };
        if let Some(theirs) = cfg.self_site().and_then(config::Site::own_id)
            && theirs != identity.id()
        {
            return Err(ApiError::new(format!(
                "the backup lists another identity for site \"{}\" than the one it holds",
                cfg.self_name()
            )));
        }
        let links = self.links(Duration::ZERO).await.map_err(api_err)?;
        let here = |port: &String| links.iter().any(|l| &l.name == port);
        let mut notes = Vec::new();
        if let Some(trunk) = params.trunk {
            if let Some(e) = config::ifname_error(&trunk) {
                return Err(ApiError::new(format!("trunk: {e}")));
            }
            if !here(&trunk) {
                return Err(ApiError::new(format!("this box has no interface {trunk}")));
            }
            if cfg.local.trunk != [trunk.clone()] {
                notes.push(format!(
                    "The default trunk is {trunk} (it was {})",
                    cfg.local.trunk.join(", ")
                ));
                cfg.local.trunk = vec![trunk];
            }
            let network = &cfg.network;
            cfg.local.tunnel_trunks.retain(|peer, ports| {
                let gone: Vec<&str> = ports
                    .iter()
                    .filter(|p| !here(p))
                    .map(String::as_str)
                    .collect();
                if !gone.is_empty() {
                    notes.push(format!(
                        "The tunnel to {} uses the default trunk: this box has no {}",
                        network.label(*peer),
                        gone.join(", ")
                    ));
                }
                gone.is_empty()
            });
            files.local = render_local(&cfg.local, Some(&cfg.network));
        }
        let missing: BTreeSet<&String> = cfg
            .local
            .trunk
            .iter()
            .chain(cfg.local.tunnel_trunks.values().flatten())
            .filter(|p| !here(p))
            .collect();
        if !missing.is_empty() {
            let list: Vec<&str> = missing.iter().map(|p| p.as_str()).collect();
            notes.push(format!(
                "This box has no {} (a trunk port): `wanderlan trunk` sets another, or restore with --trunk",
                list.join(", ")
            ));
        }
        if let Some(why) = self.clash_with_others(&cfg).await {
            return Err(ApiError::new(why));
        }
        self.paths
            .restore(&files)
            .map_err(|e| ApiError::new(format!("{e:#}")))?;
        // Loaded as the start of the daemon loads them.
        self.invites = Invites::load(self.paths.invites());
        self.runtime.measured_up = crate::shaping::load(&self.paths.measured());
        self.identity = None;
        self.startup();
        let Some(cfg) = self.confirmed.clone() else {
            return Err(ApiError::new(
                "the files of the backup were written but do not load (see the log)",
            ));
        };
        self.events.warn(format!(
            "Restored from a backup: site \"{}\" ({}), network revision {}; the box that had this identity must not run any more",
            cfg.self_name(),
            identity.id().fingerprint(),
            cfg.network.revision
        ));
        self.reconcile().await;
        Ok(Restored {
            site: cfg.self_name().to_string(),
            revision: cfg.network.revision,
            sites: cfg.network.sites.len(),
            notes,
        })
    }

    /// What another network of the box has that the network of a backup
    /// (`cfg`) would take, in words; checked before anything is written.
    /// A join takes other ports where its own are taken, a restore does
    /// not: the peers know the ports of the site. A trunk port, a VLAN of
    /// a shared bridge or the breakout of another network would leave the
    /// later of the two without them (see [`crate::host::Host::check`]).
    async fn clash_with_others(&self, cfg: &Config) -> Option<String> {
        if let Some((port, owner)) = self.port_of_other(cfg) {
            let net = if owner == api::DEFAULT_NETWORK {
                String::new()
            } else {
                format!("--net {owner} ")
            };
            return Some(format!(
                "site \"{}\" of the backup has port {port}, which network \"{owner}\" of this box takes; its peers know its ports, so a restore keeps them: give this box other ports in network \"{owner}\" first (`wanderlan {net}settings control-port <port>`)",
                cfg.self_name()
            ));
        }
        let wanted = desired::derive_in(&self.scope(), cfg, &self.runtime);
        let lost = self.host.check(&self.network, &wanted).await;
        (!lost.is_empty()).then(|| {
            format!(
                "the backup clashes with another network of this box: {}",
                lost.join("; ")
            )
        })
    }
}
