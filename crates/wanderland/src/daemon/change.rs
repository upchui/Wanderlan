//! Changes of the configuration: checked, applied, confirmed or rolled back;
//! and the reset of a network.

use wanderlan_core::api::{Applied, ApplyParams, ChangeKind, ConfigTexts, Confirmed, Validation};
use wanderlan_core::config::{Diagnostic, unified_diff};
use wanderlan_core::merge3;
use wanderlan_core::policy;
use wanderlan_core::sync;

use super::publish::too_long;
use super::signing::some_of;
use super::sync::Refusal;
use super::*;

/// Shortest accepted confirmation timeout.
const MIN_TIMEOUT: Duration = Duration::from_secs(5);

/// A new site that answered a probe this long ago still answers: it is asked
/// on every 0.5 s while its join waits.
const STILL_ANSWERS: Duration = Duration::from_secs(5);

/// Why a change is refused while another one waits.
const WAITING: &str = "another change is waiting for confirmation; confirm or roll it back first";

/// How long a change made here waits for the newer network of a peer (its
/// fetch, its confirmation here) before it is refused: a fetch that hangs
/// ends after [`sync_net::TIMEOUT`], a probe that confirms the network
/// comes every [`probe::RTT_INTERVAL`].
const NEWER_WAIT: Duration = Duration::from_secs(15);

/// How often it is said at most, for each peer, that a change made here does
/// not wait for the newer network it announces (see
/// [`Controller::outdated`]): a peer may announce one again and again.
const NOT_WAITED_TOLD: Duration = Duration::from_secs(3600);

/// A change made here (the API's `apply`) that waits for the newer network
/// of a peer (see [`Controller::start_apply`]).
pub(super) struct WaitingApply {
    /// The change, made from `base`.
    cfg: Config,
    /// The network it was made from.
    base: Network,
    /// How long it may wait for confirmation once applied.
    timeout: Option<Duration>,
    /// Who made it (for the history of the changes).
    user: Option<String>,
    /// Where the answer goes.
    reply: ApiReply,
    /// Until when it waits.
    until: Instant,
    /// The peer and the revision it waits for, once it was said.
    newer: Option<(SiteId, u64)>,
    /// The identity a user confirms with it (see [`Controller::confirm_key`]).
    confirming: Option<(SiteId, SiteId)>,
}

/// Why a local change is outdated (see [`Controller::outdated`]).
enum Outdated {
    /// This site has a newer revision than the one it was made from.
    Changed { now: u64, base: u64 },
    /// A peer has a newer network; `failed`: why it cannot be applied here.
    Newer {
        peer: SiteId,
        revision: u64,
        failed: Option<String>,
    },
}

impl Outdated {
    /// In words, for a refusal (`network` names the peers).
    fn why(&self, network: &Network) -> String {
        match self {
            Self::Changed { now, base } => format!(
                "the configuration changed meanwhile (now revision {now}, your change is based on {base}); reload it and try again"
            ),
            Self::Newer {
                peer,
                revision,
                failed: Some(why),
            } => format!(
                "peer \"{}\" has revision {revision}, which cannot be applied here: {why}; changes here wait until it can be (it is tried again by itself)",
                network.label(*peer)
            ),
            Self::Newer {
                peer,
                revision,
                failed: None,
            } => format!(
                "peer \"{}\" has a newer network configuration (revision {revision}); wait for the sync, reload and try again",
                network.label(*peer)
            ),
        }
    }
}

/// A change made here from `base` (`change`), onto `now`: the network this
/// site took over from a peer since. What only one of them changed is taken
/// over, part by part (see [`merge3`]); where both changed the same part
/// the change is refused (it was made without knowing the other), as is a
/// result that is not valid.
fn rebase(base: &Network, change: &Config, now: &Network) -> Result<Config, String> {
    let m = merge3::merge3(base, &change.network, now);
    if !m.conflicts.is_empty() {
        return Err(format!(
            "both changed the same: {}",
            some_of(&m.conflicts, ", ")
        ));
    }
    // The sites that got another identity meanwhile: the trunks of the
    // tunnels to them follow (this site keeps its own, see `apply`).
    let me = change.self_id();
    let mut local = change.local.clone();
    for (old, new) in wanderlan_core::rename::rekeys(base, &m.network) {
        if old != me && new != me {
            local.rekey(old, new);
        }
    }
    if let Some(e) = config::validate(&m.network, Some(&local))
        .into_iter()
        .find(Diagnostic::is_error)
    {
        return Err(format!("together they are not valid: {}", e.message));
    }
    Ok(Config {
        network: m.network,
        local,
    })
}

/// Loads both texts; returns the configuration or the diagnostics.
fn load_texts(network: &str, local: &str) -> Result<(Loaded, Vec<Diagnostic>), Vec<Diagnostic>> {
    config::load(network, local).map(|o| (o.loaded, o.warnings))
}

/// The ports a site with these takes that no other network of the box may
/// have: all of them ([`config::ports_for`]) but those of its WireGuard
/// lanes, which yield. The networks of a box are 10 ports apart.
fn own_ports(control: u16, tunnel: u16) -> impl Iterator<Item = u16> {
    config::ports_for(control, tunnel)
        .filter(|(what, _)| !matches!(what, config::PortUse::Lane(_)))
        .map(|(_, port)| port)
}

/// A control port that the encrypted tunnels of its site use
/// ([`config::control_port_clash`]), made by a change here from `confirmed`:
/// one that is there already is none of the change. A first configuration
/// only answers for this site (the rest is the network it joined).
fn new_port_clash(confirmed: Option<&Config>, cfg: &Config) -> Option<String> {
    cfg.network
        .sites
        .iter()
        .filter(|s| match confirmed {
            Some(c) => config::control_port_clash(&c.network, s.id).is_none(),
            None => s.id == cfg.self_id(),
        })
        .find_map(|s| config::control_port_clash(&cfg.network, s.id))
}

fn invalid(diagnostics: Vec<Diagnostic>) -> ApiError {
    let errors = diagnostics.iter().filter(|d| d.is_error()).count();
    ApiError {
        diagnostics,
        ..ApiError::new(format!("the configuration is invalid ({errors} errors)"))
    }
}

impl Controller {
    /// Gives this site ports no other network of the box takes if its own
    /// are taken (a new network, a join); true if it changed them.
    pub(super) fn choose_free_ports(&self, cfg: &mut Config) -> bool {
        let Some(note) = self.free_ports(cfg) else {
            return false;
        };
        self.events.info(note);
        true
    }

    /// [`Self::choose_free_ports`] without the note in the log: what it
    /// says of the change, `None` where the ports stay.
    fn free_ports(&self, cfg: &mut Config) -> Option<String> {
        let taken = self.host.ports_of_others(&self.network);
        let uses =
            |control: u16, tunnel: u16| own_ports(control, tunnel).any(|p| taken.contains(&p));
        let me = cfg.self_id();
        let control = cfg.network.control_port_of(me);
        if !uses(control, cfg.network.tunnel_port_of(me)) {
            return None;
        }
        // In steps of 10: easy to read in a firewall.
        let port = (1..=500u16)
            .filter_map(|k| control.checked_add(k * 10))
            .filter(|p| *p < 65000)
            .find(|p| !uses(*p, config::tunnel_port_for(*p)))?;
        let site = cfg.network.site_mut(me)?;
        site.ports.control = Some(port);
        site.ports.tunnel = None;
        Some(format!(
            "Another network of this box has UDP/TCP {control}: this site takes port {port} (and {} for its tunnels) in network \"{}\"",
            config::tunnel_port_for(port),
            self.network
        ))
    }

    /// A port of this site in `cfg` that another network of the box takes
    /// (see [`own_ports`]), with that network.
    pub(super) fn port_of_other(&self, cfg: &Config) -> Option<(u16, String)> {
        let taken = self.host.port_owners(&self.network);
        let me = cfg.self_id();
        own_ports(
            cfg.network.control_port_of(me),
            cfg.network.tunnel_port_of(me),
        )
        .find_map(|p| Some((p, taken.get(&p)?.clone())))
    }

    /// The identity a user confirms for a site added by hand (`wanderlan
    /// online <site> --identity <key>`), checked: the site, known by its
    /// name only, with the identity to take from its box (none: the site
    /// has it already).
    pub(super) fn confirmed_key(
        &self,
        confirming: &api::SiteIdentity,
    ) -> Result<Option<(SiteId, SiteId)>, String> {
        let Some(c) = &self.confirmed else {
            return Err("this site is not part of a network".into());
        };
        let key = confirming
            .identity
            .parse::<SiteId>()
            .ok()
            .filter(|k| !k.is_provisional() && wanderlan_core::xeddsa::is_key(k.as_bytes()))
            .ok_or_else(|| {
                format!(
                    "\"{}\" is not the identity of a box (44 characters of base64, as `wanderlan status` shows it there)",
                    confirming.identity
                )
            })?;
        let site = c.network.find(&confirming.site)?;
        let name = c.network.label(site.id);
        if site.id == key {
            return Ok(None);
        }
        if site.has_identity() {
            return Err(format!(
                "site \"{name}\" has identity {} already: it changes only when another box joins as it with an invitation for it",
                site.id
            ));
        }
        if let Some(other) = c.network.site(key) {
            return Err(format!(
                "identity {key} is that of site \"{}\"",
                c.network.label(other.id)
            ));
        }
        let mut keyed = c.network.clone();
        keyed.rekey(site.id, key);
        if let Some(why) = self.collision(&keyed, key) {
            return Err(why);
        }
        Ok(Some((site.id, key)))
    }

    /// What refuses `cfg` as a change made here (its identities kept, see
    /// [`Self::apply`]), the same for a dry run: who may change what, what
    /// this site could not sign, what another network of the box has. A
    /// first configuration takes ports no other network has before
    /// (`announce`: with a note in the log).
    async fn refuse_local(&self, cfg: &mut Config, announce: bool) -> Result<(), String> {
        if let Some(confirmed) = &self.confirmed {
            policy::check_edit(&confirmed.network, &cfg.network, confirmed.self_id())?;
            // A site added with an identity that collides with another.
            let me = confirmed.self_id();
            let mut new = cfg.network.sites.iter().filter(|s| {
                s.has_identity() && s.id != me && confirmed.network.site(s.id).is_none()
            });
            if let Some(why) = new.find_map(|s| self.collision(&cfg.network, s.id)) {
                return Err(why);
            }
            // A larger network the others would not take.
            config::Limits::for_site_with(Some(&confirmed.network)).check(&cfg.network)?;
            // What it could not sign the others would refuse.
            if let Some(why) = self.unsignable(&confirmed.network, &cfg.network, &[]) {
                return Err(why);
            }
            // Nor what a site with an older version could not read.
            if let Some(why) = self.second_unread(&confirmed.network, &cfg.network) {
                return Err(why);
            }
        }
        // The first configuration takes ports no other network of the box
        // has (a later change of them is checked below).
        if self.confirmed.is_none()
            && let Some(note) = self.free_ports(cfg)
        {
            if announce {
                self.events.info(note);
            }
            cfg.network.revision = config::next_revision(cfg.network.revision);
        }
        if let Some(why) = new_port_clash(self.confirmed.as_ref(), cfg) {
            return Err(why);
        }
        // What another network of the box has stays its own: a change here
        // does not take it (a synced one is applied, and the status tells
        // what it lost).
        let wanted = desired::derive_in(&self.scope(), cfg, &self.runtime);
        let lost = self.host.check(&self.network, &wanted).await;
        if lost.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "another network of this box has it: {}",
                lost.join("; ")
            ))
        }
    }

    /// Back to the state after installation: everything wanderlan created is
    /// removed, the configuration files become the templates again and the
    /// state (confirmed copies, invitations) is deleted. Every step runs even
    /// if an earlier one fails; the end state is checked afterwards.
    pub(super) async fn reset(&mut self) -> Result<ResetReport, ApiError> {
        if self.joining {
            return Err(ApiError::new(
                "a join is in progress; wait until it has finished",
            ));
        }
        self.pending = None;
        self.confirmed = None;
        self.set_config(None);
        // Nothing of the box is this network's any more.
        self.bridges.clear();
        self.segments.clear();
        self.conflicts.clear();
        self.runtime = super::runtime();
        self.last_trunk_warning = None;
        self.save_measured();
        self.forget_names();
        self.roots.clear();
        self.save_roots();
        self.keep_direct();
        self.clear_upnp(true);
        self.applied_key = None;
        self.last_error = None;
        // Nothing the sync knew, also not what went to the uplink.
        // (`set_config(None)` put every peer in grace: none after a reset.)
        self.sync = SyncState::new(Instant::now());
        self.signing = Signing::default();
        // (Their files go with the state directory.)
        self.revisions.clear();
        self.flushes.clear();
        self.invites.clear();
        self.join_attempts = join::attempts();
        self.join_exchanges = join::exchanges();
        self.reload_wanted = false;
        self.last_repeated = None;
        self.forward_drops.clear();
        // Where the clients are. (A fetch, a push or a join still running
        // answers into the flags; they stay.)
        self.control_endpoints.clear();
        self.channel_from.clear();
        self.endpoint_seen.clear();
        // Nothing that ran before the start applies any more.
        self.direct_before = None;
        self.former_before = None;
        if let Ok(mut fdb) = self.fdb_cache.lock() {
            *fdb = None;
        }
        if let Ok(mut d) = self.derived.lock() {
            *d = None;
        }
        self.seed_links(None, None);
        if let Ok(mut k) = self.kernel_cache.lock() {
            *k = None;
        }
        self.view_cache = ViewCache::default();
        self.generation += 1;
        if let Ok(mut t) = self.probes.write() {
            t.clear();
        }
        // (The rates belong to every network of the box; the statistics
        // replace them every few seconds.)
        self.publish();
        self.end_checks();
        let mut problems = Vec::new();
        let removed = match self.host.reset(&self.network, |c| log_change!("{c}")).await {
            Ok(changes) => changes.len(),
            Err(e) => {
                problems.push(format!("removing the interfaces and rules failed: {e}"));
                0
            }
        };
        // The box becomes a new box: a join afterwards gets a new identity.
        self.identity = None;
        if let Err(e) = self.paths.reset() {
            problems.push(format!("{e:#}"));
        }
        // What other networks of the box have stays.
        let alone = !self.host.others_configured(&self.network).await;
        self.forget_tunnels();
        // The TCP congestion control of the box back (where no other
        // network of it wants BBR).
        self.want_congestion(None);
        match reconcile::Actual::observe(&self.sys).await {
            Ok(_) if !alone => {}
            Ok(mut actual) => {
                // A switch check under way during the teardown keeps its
                // marker on the trunk until it ends: once it has, the
                // teardown again.
                if !reconcile::plan_teardown(&actual).is_empty() {
                    tokio::time::sleep(shared_switch::WAIT + Duration::from_millis(500)).await;
                    if let Err(e) = self.host.reset(&self.network, |c| log_change!("{c}")).await {
                        debug!("{e}");
                    }
                    if let Ok(again) = reconcile::Actual::observe(&self.sys).await {
                        actual = again;
                    }
                }
                let left: Vec<String> = reconcile::plan_teardown(&actual)
                    .iter()
                    .map(ToString::to_string)
                    .collect();
                if !left.is_empty() {
                    problems.push(format!("still present: {}", left.join("; ")));
                }
            }
            Err(e) => problems.push(format!("cannot check the interfaces: {e}")),
        }
        problems.extend(self.paths.leftovers());
        if problems.is_empty() {
            self.events.warn(format!(
                "Reset: the bridge, the tunnels and all rules were removed ({removed} changes), the configuration and the invitations deleted; this site is unconfigured again. Other sites still list it until it is removed there (Sites, d)."
            ));
        } else {
            self.events
                .error(format!("Reset incomplete: {}", problems.join("; ")));
        }
        Ok(ResetReport { removed, problems })
    }

    /// The network goes from the box now (a reset, a first configuration
    /// taken back): no switch check from here on (one under way still
    /// ends), and no breakout check, which would miss its table and write
    /// it again.
    fn end_checks(&self) {
        self.switch_check
            .send_replace(shared_switch::Targets::default());
        self.fwcheck
            .send_replace(crate::fwcheck::Targets::default());
    }

    /// The network has no tunnels any more (a reset, a first configuration
    /// taken back): RPS of its NICs back (where no other network of the box
    /// wants it), their measurements and optimizations gone, no switch check
    /// of its trunks.
    fn forget_tunnels(&mut self) {
        crate::tuning::want(&self.network, BTreeMap::new(), BTreeMap::new());
        let removed: BTreeSet<String> = self.tunnel_peers.iter().map(ToString::to_string).collect();
        crate::tuning::tunnels(
            &BTreeSet::new(),
            &BTreeSet::new(),
            &removed,
            &BTreeMap::new(),
        );
        self.tunnel_peers.clear();
        self.tuning.clear();
        self.deferred_direct.clear();
        self.kept_here = KeptHere::default();
        for (_, (_, reply)) in std::mem::take(&mut self.tuning_waiters) {
            let _ = reply.send(Err(ApiError::new("this site is not configured any more")));
        }
        self.underlay_nics.clear();
        self.underlay_by_peer.clear();
        self.shared.clear();
        self.runtime.dhcp_broadcast.clear();
        self.switch_check
            .send_replace(shared_switch::Targets::default());
    }

    pub(super) fn config_texts(&self) -> ConfigTexts {
        match &self.config {
            Some(cfg) => ConfigTexts {
                configured: true,
                network: render_network(&cfg.network),
                local: render_local(&cfg.local, Some(&cfg.network)),
                revision: cfg.network.revision,
                fingerprint: config::fingerprint(&cfg.network),
            },
            None => ConfigTexts {
                configured: false,
                network: String::new(),
                local: self.paths.read().map(|(_, l)| l).unwrap_or_default(),
                revision: 0,
                fingerprint: String::new(),
            },
        }
    }

    fn diff_against_running(&self, cfg: &Config) -> String {
        let (old_network, old_local) = self.config.as_ref().map_or_else(
            || (String::new(), String::new()),
            |c| {
                (
                    render_network(&c.network),
                    render_local(&c.local, Some(&c.network)),
                )
            },
        );
        let mut diff = unified_diff(
            "running/network.toml",
            &old_network,
            "new/network.toml",
            &render_network(&cfg.network),
        );
        diff.push_str(&unified_diff(
            "running/local.toml",
            &old_local,
            "new/local.toml",
            &render_local(&cfg.local, Some(&cfg.network)),
        ));
        diff
    }

    /// Loads texts given by a user. A `network.toml` written without the
    /// `id` lines (an older form, by hand) has the identities of `known`
    /// (the confirmed network); a `local.toml` naming this site by its
    /// identity then finds it. Errors keep the lines of the texts as given.
    pub(super) fn load_input(
        &self,
        network: &str,
        local: &str,
        known: Option<&Network>,
    ) -> Result<(Loaded, Vec<Diagnostic>), Vec<Diagnostic>> {
        let first = load_texts(network, local);
        let Err(diags) = first else {
            return first;
        };
        let fixed = known.and_then(|known| {
            let mut parsed = config::parse_network(network).ok()?.network?;
            let before = parsed.clone();
            keep_ids(known, &mut parsed, &mut config::Local::default());
            (parsed != before).then(|| render_network(&parsed))
        });
        match fixed.map(|text| load_texts(&text, local)) {
            Some(Ok(loaded)) => Ok(loaded),
            _ => Err(diags),
        }
    }

    /// The bridge `local.toml` names as the file is now (`None`: the
    /// default one), also while this site is not configured: set there
    /// before the setup on a box whose `br0` is someone else's.
    pub(super) fn bridge_on_disk(&self) -> Option<String> {
        let (_, local) = self.paths.read().ok()?;
        config::parse_local(&local, None).ok()?.local.bridge
    }

    /// The ports of a bridge, as the links at most `max_age` old show them
    /// (none where they cannot be read): a trunk port of the confirmed
    /// configuration among them is attached (see
    /// [`config::Local::new_trunk_ports`]).
    pub(super) async fn bridged_ports(&self, max_age: Duration) -> BTreeSet<String> {
        self.links(max_age).await.map_or_else(
            |_| BTreeSet::new(),
            |links| {
                // A bridge, not a VRF or a bond: a port of a VRF keeps
                // carrying the box.
                let bridges: BTreeSet<u32> = links
                    .iter()
                    .filter(|l| matches!(l.kind, LinkKind::Bridge(_)))
                    .map(|l| l.index)
                    .collect();
                links
                    .iter()
                    .filter(|l| l.master.is_some_and(|m| bridges.contains(&m)))
                    .map(|l| l.name.clone())
                    .collect()
            },
        )
    }

    /// Trunk ports that carry the box itself (as the last round saw the
    /// interfaces), before they are attached: a warning each, for a port
    /// that is not attached already (see [`config::Local::new_trunk_ports`]:
    /// one is, also while it keeps an address for a while; a change that
    /// waits does not attach its ports for good). And a bridge of the
    /// default trunk with a new name: its ports are off a bridge for a
    /// moment.
    async fn trunk_warnings(&self, cfg: &Config) -> Vec<Diagnostic> {
        let confirmed = self.confirmed.as_ref().map(|c| &c.local);
        let bridged = self.bridged_ports(KERNEL_TTL).await;
        let mut warnings = Vec::new();
        for (site, ports) in cfg.local.new_trunk_ports(confirmed, &bridged) {
            let path = site.map_or_else(|| "trunk".to_string(), |s| format!("tunnels.{s}.trunk"));
            let problems = crate::trunk_check::trunk_problems(
                &ports,
                &self.runtime.uplinks,
                &self.underlay_nics,
            );
            warnings.extend(problems.into_iter().map(|p| {
                Diagnostic::warning(ConfigFile::Local, config::FieldPath::local(&path), p)
            }));
        }
        if let Some(running) = &self.config
            && self.tag == topology::DEFAULT_TAG
            && running.local.bridge() != cfg.local.bridge()
        {
            warnings.push(Diagnostic::warning(
                ConfigFile::Local,
                config::FieldPath::local("bridge"),
                format!(
                    "the bridge {} is replaced by {}: the trunk and the tunnels are off a bridge for a moment",
                    running.local.bridge(),
                    cfg.local.bridge()
                ),
            ));
        }
        warnings
    }

    /// A dry run of a change made here, based on `base_revision`: what
    /// [`Self::apply`] would refuse of it too, as an error. A change of a
    /// peer or a join that waits ends by itself (the commands wait for
    /// it): only one made here refuses it.
    pub(super) async fn validate(
        &self,
        input: &ConfigInput,
        base_revision: Option<u64>,
        identity: Option<&api::SiteIdentity>,
    ) -> Validation {
        let known = self.confirmed.as_ref().map(|c| &c.network);
        match self.load_input(&input.network, &input.local, known) {
            Ok((Loaded::Configured(mut cfg), mut warnings)) => {
                // (An error of the bridge on disk is one of local.toml.)
                let bridge = self.keep_bridge(&mut cfg);
                // The identities as `apply` keeps them (this box's own only
                // where it has one: a dry run does not make it).
                if let Some(confirmed) = &self.confirmed {
                    keep_ids(&confirmed.network, &mut cfg.network, &mut cfg.local);
                }
                if let Some(me) = self.own_id() {
                    sync::claim_own_id(&mut cfg.network, &mut cfg.local, me);
                }
                warnings.extend(self.trunk_warnings(&cfg).await);
                let signed = &self.signing.records;
                warnings.extend(too_long(&cfg.network, cfg.self_id(), signed));
                if let Some(base) = base_revision
                    && let Some(Outdated::Newer {
                        peer,
                        revision,
                        failed: None,
                    }) = self.outdated(base, &cfg)
                {
                    warnings.push(Diagnostic::warning(
                        ConfigFile::Network,
                        config::FieldPath::root(),
                        format!(
                            "peer \"{}\" has a newer network configuration (revision {revision}): it is fetched first, and the change goes onto it",
                            cfg.network.label(peer)
                        ),
                    ));
                }
                let confirmed = identity.map(|c| self.confirmed_key(c)).transpose();
                let refused = match (bridge, confirmed) {
                    (Err(e), _) => Some(e),
                    (Ok(()), Err(why)) => Some(Diagnostic::error(
                        ConfigFile::Network,
                        config::FieldPath::root(),
                        why,
                    )),
                    (Ok(()), Ok(_)) => self
                        .refuse_dry_run(&mut cfg, base_revision)
                        .await
                        .err()
                        .map(|why| {
                            Diagnostic::error(ConfigFile::Network, config::FieldPath::root(), why)
                        }),
                };
                let valid = refused.is_none();
                warnings.extend(refused);
                Validation {
                    valid,
                    diagnostics: warnings,
                    diff: self.diff_against_running(&cfg),
                }
            }
            Ok((Loaded::Unconfigured { .. }, warnings)) => Validation {
                valid: false,
                diagnostics: warnings,
                diff: String::new(),
            },
            Err(diagnostics) => Validation {
                valid: false,
                diagnostics,
                diff: String::new(),
            },
        }
    }

    /// What refuses a dry run of a change made here besides its texts and
    /// its bridge (see [`Self::validate`]): one made here waits already,
    /// the configuration changed since `base_revision`, and what
    /// [`Self::refuse_local`] finds.
    async fn refuse_dry_run(
        &self,
        cfg: &mut Config,
        base_revision: Option<u64>,
    ) -> Result<(), String> {
        if self
            .pending
            .as_ref()
            .is_some_and(|p| p.source == ChangeSource::Local)
        {
            return Err(WAITING.into());
        }
        if let Some(base) = base_revision {
            match self.outdated(base, cfg) {
                // Fetched first, the change goes onto it (see
                // `start_apply`): a warning of `validate`.
                None | Some(Outdated::Newer { failed: None, .. }) => {}
                Some(o) => return Err(o.why(&cfg.network)),
            }
        }
        self.refuse_local(cfg, false).await
    }

    /// The first configuration (a setup, a join) keeps the bridge that
    /// local.toml names already; the error of local.toml if it cannot.
    fn keep_bridge(&self, cfg: &mut Config) -> Result<(), Diagnostic> {
        if self.confirmed.is_none()
            && cfg.local.bridge.is_none()
            && let Some(bridge) = self.bridge_on_disk()
        {
            cfg.local.bridge = Some(bridge);
            if let Some(e) = config::validate(&cfg.network, Some(&cfg.local))
                .into_iter()
                .find(Diagnostic::is_error)
            {
                return Err(e);
            }
        }
        Ok(())
    }

    pub(super) fn candidate(&self, input: &ConfigInput) -> Result<Config, ApiError> {
        let known = self.confirmed.as_ref().map(|c| &c.network);
        match self.load_input(&input.network, &input.local, known) {
            Ok((Loaded::Configured(cfg), _)) => Ok(cfg),
            Ok((Loaded::Unconfigured { .. }, _)) => Err(ApiError::new(
                "local.toml does not set `self`; the configuration is incomplete",
            )),
            Err(diags) => Err(invalid(diags)),
        }
    }

    /// Applies a configuration (that of the configuration files, which held
    /// `files`) and starts the confirmation timer.
    pub(super) async fn apply(
        &mut self,
        mut cfg: Config,
        source: ChangeSource,
        peer: Option<SiteId>,
        timeout: Option<Duration>,
        base_revision: Option<u64>,
        files: Option<(String, String)>,
    ) -> Result<Applied, ApiError> {
        let lineage = self.sync.next_lineage.take();
        let records = self.signing.incoming.take();
        if self.pending.is_some() {
            return Err(ApiError::new(WAITING));
        }
        self.keep_bridge(&mut cfg)
            .map_err(|e| ApiError::new(format!("local.toml: {}", e.message)))?;
        // Identities are not edited by hand: a local change (also the first
        // configuration) keeps those of the confirmed network and carries the
        // identity of this box in its own entry, whatever the editor wrote.
        if source == ChangeSource::Local {
            if let Some(confirmed) = &self.confirmed {
                keep_ids(&confirmed.network, &mut cfg.network, &mut cfg.local);
            }
            if let Some(identity) = self.ensure_identity() {
                sync::claim_own_id(&mut cfg.network, &mut cfg.local, identity.id());
            }
        }
        if let Some(base) = base_revision {
            self.check_base(base, &cfg)?;
        }
        if source == ChangeSource::Local {
            self.refuse_local(&mut cfg, true)
                .await
                .map_err(ApiError::new)?;
        }
        box_interfaces::draw_macs(&mut cfg);
        let mut warnings: Vec<Diagnostic> = config::validate(&cfg.network, Some(&cfg.local))
            .into_iter()
            .filter(|d| !d.is_error())
            .collect();
        // The review shows them with the change it applies, as the box
        // is now (a first configuration too: no round read it before).
        match self.sys.uplinks().await {
            Ok(uplinks) => self.runtime.uplinks = uplinks,
            Err(e) => debug!("{e}"),
        }
        warnings.extend(self.trunk_warnings(&cfg).await);
        let signed = &self.signing.records;
        warnings.extend(too_long(&cfg.network, cfg.self_id(), signed));
        let diff = self.diff_against_running(&cfg);
        // Within the range of commit_timeout: a huge value from the API
        // would never roll back (or overflow the deadline).
        let timeout = timeout
            .unwrap_or(cfg.commit_timeout())
            .clamp(MIN_TIMEOUT, config::COMMIT_TIMEOUT_RANGE.1);
        let fingerprint = config::fingerprint(&cfg.network);
        // Who signed a change that came from a peer (the log names them).
        let revision = cfg.network.revision;
        let signers = match (&source, &records) {
            (ChangeSource::Sync { .. }, Some(incoming)) => {
                crate::revisions::signers(&cfg.network, &incoming.records)
            }
            _ => Vec::new(),
        };
        let previous = self.config.clone();
        // Before it is applied: a restart while it is (even one it causes)
        // starts from the confirmed copy, not from the edit. Without the
        // marker, a restart would take the edit for one by hand and keep it.
        if files.is_some()
            && let Err(e) = self.paths.set_marker()
        {
            return Err(ApiError::new(format!(
                "nothing was applied: the change could not be marked as pending ({e:#})"
            )));
        }
        self.set_config(Some(cfg));
        let changes = match self.reconcile_once().await {
            Ok(c) => c,
            Err(e) => {
                let first = previous.is_none();
                let now = match (first, self.take_back(previous, files.is_some()).await) {
                    (false, Ok(())) => "the previous state was restored".to_string(),
                    (false, Err(why)) => format!("restoring the previous state failed too: {why}"),
                    (true, Ok(())) => "what it had built was removed again".to_string(),
                    (true, Err(why)) => format!("removing what it had built failed too: {why}"),
                };
                return Err(ApiError::new(format!(
                    "cannot apply the configuration: {e}; {now}"
                )));
            }
        };
        let (who, label) = match &source {
            ChangeSource::Local => ("A local change".to_string(), None),
            ChangeSource::Sync { peer } => {
                let who = match signers.as_slice() {
                    [] => format!("The configuration from \"{peer}\" (revision {revision})"),
                    [one] if one == peer => format!("Revision {revision} from \"{peer}\""),
                    _ => {
                        let names: Vec<String> =
                            signers.iter().map(|s| format!("\"{s}\"")).collect();
                        format!(
                            "Revision {revision} from {} (via \"{peer}\")",
                            names.join(", ")
                        )
                    }
                };
                (who, Some(peer.clone()))
            }
            ChangeSource::Join { site } => (format!("The new site \"{site}\""), Some(site.clone())),
        };
        // Who made it, for the history of the changes.
        let user = (source == ChangeSource::Local)
            .then(|| self.api_user.clone())
            .flatten();
        self.pending = Some(Pending {
            previous,
            deadline: Instant::now() + timeout,
            applied_at: std::time::Instant::now(),
            source,
            peer,
            files,
            fingerprint,
            lineage,
            announced: None,
            sent: None,
            graced: std::mem::take(&mut self.sync.grace_added),
            records,
            user,
            join: None,
        });
        self.events.emit(
            Level::Info,
            label.as_deref(),
            format!(
                "{who} was applied ({} system changes); it is rolled back unless confirmed within {} s",
                changes.len(),
                timeout.as_secs()
            ),
        );
        Ok(Applied {
            confirm_within_secs: timeout.as_secs(),
            diff,
            changes: changes.iter().map(ToString::to_string).collect(),
            warnings,
        })
    }

    /// Keeps the confirmed network in the history of the revisions (see
    /// [`crate::revisions`]): a new revision with `origin`; without one
    /// only the signatures of the newest.
    pub(super) fn note_revision(&mut self, origin: Option<Origin>) {
        let Some(cfg) = &self.confirmed else {
            return;
        };
        let noted = self.revisions.note(
            &cfg.network,
            &self.signing.records,
            origin,
            history::now_ms(),
        );
        if let Err(e) = noted {
            warn!(
                "cannot keep revision {} in the history of the changes: {e:#}",
                cfg.network.revision
            );
        }
        // (Every way to a confirmed network comes here.)
        self.keep_ancestry();
    }

    /// Why the new site of a join (`pending`, not rolled back yet) did not
    /// come up in time: no probe of it arrived here (its probes do not get
    /// to this site, so what to forward and open), this site's probes got no
    /// answer, or none any more.
    fn not_up(&self, pending: &Pending) -> String {
        let Some((cfg, joined)) = self.config.as_ref().zip(pending.peer) else {
            return "The new site did not come up in time; it was removed again and its invitation can be used again".into();
        };
        let label = cfg.network.label(joined);
        let at = cfg
            .network
            .site(joined)
            .map_or_else(String::new, |s| format!(" ({})", s.address));
        let since = pending.applied_at;
        let (probed, answered) = self.probes.read().ok().map_or((false, None), |t| {
            let after = |at: Option<std::time::Instant>| at.filter(|at| *at > since);
            t.get(&joined).map_or((false, None), |p| {
                (after(p.requested_at).is_some(), after(p.last_reply_at))
            })
        });
        let why = if answered.is_some_and(|at| at.elapsed() < STILL_ANSWERS) {
            "it answers this site's probes, but did not say that it is set up: its log says why"
                .to_string()
        } else if answered.is_some() {
            "it answered this site's probes at first, then no more: it could not be set up there, or the line between them went down"
                .to_string()
        } else if probed {
            "its probes reached this site, but it never answered this site's probes back"
                .to_string()
        } else {
            let control = cfg.control_port();
            let tunnel = if cfg.network.tunnel_encrypted(cfg.self_id(), joined) {
                format!(
                    "{} (WireGuard)",
                    config::wireguard_port_for(cfg.tunnel_port())
                )
            } else {
                format!("{} (the tunnel)", cfg.tunnel_port())
            };
            // A joining box of a version before the address it joined at
            // was kept probes only at this site's address in the network,
            // which a box outside its LAN or VPN cannot reach where it is a
            // private one.
            let older = cfg
                .self_site()
                .zip(cfg.network.site(joined))
                .map(|(own, joined)| own.address_toward(joined))
                .filter(|own| wanderlan_core::join::is_private(*own))
                .map_or_else(String::new, |own| {
                    format!(
                        ". A joining box of an older version than this site's may probe only at {own}, this site's address in the network, which a box outside its LAN or VPN does not reach: update it"
                    )
                });
            format!(
                "no probe of it reached this site at UDP {control} within {} s. UDP {control} and {tunnel} must get here as well as TCP {control}: through the firewalls on the way and, where a router in front of this site forwards its ports, through that forward too{older}",
                cfg.join_timeout().as_secs()
            )
        };
        format!(
            "The new site \"{label}\"{at} did not come up in time: {why}. It was removed again and its invitation can be used again"
        )
    }

    /// Refuses a local change that is based on an outdated revision. A
    /// newer network of a peer that it does not wait for is told.
    fn check_base(&mut self, base: u64, cfg: &Config) -> Result<(), ApiError> {
        for (peer, kind, theirs) in self.announced_newer(base, cfg) {
            if !self.waits_for(peer, kind, &theirs) {
                self.not_waited(peer, theirs.revision);
            }
        }
        match self.outdated(base, cfg) {
            None => Ok(()),
            Some(o) => Err(ApiError::new(o.why(&cfg.network))),
        }
    }

    /// Why a local change made from revision `base` is outdated, if it is:
    /// this site has a newer revision, or a peer that answers has a newer
    /// network (one this site fetches and waits for, see
    /// [`Self::waits_for`], or one that cannot be applied here).
    fn outdated(&self, base: u64, cfg: &Config) -> Option<Outdated> {
        if let Some(c) = &self.confirmed
            && c.network.revision > base
        {
            return Some(Outdated::Changed {
                now: c.network.revision,
                base,
            });
        }
        let (peer, a) = self
            .announced_newer(base, cfg)
            .into_iter()
            .find(|(peer, kind, theirs)| self.waits_for(*peer, *kind, theirs))
            .map(|(peer, _, theirs)| (peer, theirs))?;
        // It came, but cannot be applied here: waiting would not help.
        let failed = self
            .sync
            .sync_failed
            .get(&peer)
            .filter(|f| f.revision == a.revision)
            .map(|f| f.why.clone());
        Some(Outdated::Newer {
            peer,
            revision: a.revision,
            failed,
        })
    }

    /// The peers that answer and announce a newer network than the one a
    /// local change was made from (at revision `base`), each of its kind
    /// here: another content, not refused here.
    fn announced_newer(&self, base: u64, cfg: &Config) -> Vec<(SiteId, TunnelKind, Version)> {
        // What a peer would have if it were up to date: a client of this
        // site its view, any other peer the whole of what this site knows.
        let me = cfg.self_id();
        let expected = |network: &Network, peer: SiteId| {
            let client = network.site(peer).is_some_and(|s| s.uplink == Some(me));
            if client {
                config::fingerprint(&view::view_for(network, peer))
            } else {
                config::fingerprint(network)
            }
        };
        // Only peers that stay peers (same identity, reached at the same
        // address) and answer now count; a site of another or an old network
        // must not block a change.
        let current = self.direct_peers();
        let relevant: BTreeMap<SiteId, TunnelKind> = topology::tunnels_for(&cfg.network, me)
            .into_iter()
            .filter(|t| current.get(&t.peer.id) == Some(&cfg.reach(t.peer)))
            .map(|t| (t.peer.id, t.kind))
            .collect();
        let base_network = self.confirmed.as_ref().map(|c| &c.network);
        self.probes.read().map_or_else(
            |_| Vec::new(),
            |t| {
                t.iter()
                    .filter(|(_, p)| p.reachable)
                    .filter_map(|(name, p)| {
                        let a = p.announce?;
                        let theirs = Version {
                            revision: a.revision,
                            fingerprint: fingerprint_hex(&a.fingerprint),
                        };
                        Some((*name, *relevant.get(name)?, theirs))
                    })
                    // A peer with the content this change is based on (only
                    // a higher revision number) does not make it outdated.
                    // Refused here (its signatures, a client's change):
                    // nothing to wait for.
                    .filter(|(name, _, theirs)| {
                        theirs.revision > base
                            && theirs.fingerprint != expected(&cfg.network, *name)
                            && base_network.is_none_or(|m| theirs.fingerprint != expected(m, *name))
                            && !self.not_waited_for(*name, &theirs.fingerprint)
                    })
                    .collect()
            },
        )
    }

    /// A change made here does not wait for the newer network (at
    /// `revision`) that `peer` announces: said at most once an hour for
    /// each peer.
    fn not_waited(&mut self, peer: SiteId, revision: u64) {
        let now = Instant::now();
        self.sync
            .not_waited
            .retain(|_, at| now.duration_since(*at) < NOT_WAITED_TOLD);
        if self.sync.not_waited.contains_key(&peer) {
            return;
        }
        self.sync.not_waited.insert(peer, now);
        let label = self.peer_label(peer);
        self.events.emit(
            Level::Info,
            Some(&label),
            format!(
                "Peer \"{label}\" announces network revision {revision}, which this site does not fetch; changes made here do not wait for it"
            ),
        );
    }

    /// A change made here (the API's `apply`): applied at once, or, while a
    /// peer has a newer network that is on its way here (see
    /// [`Self::outdated`]), once this site has it, onto it (see
    /// [`Self::retry_apply`]).
    pub(super) async fn start_apply(
        &mut self,
        params: ApplyParams,
        reply: ApiReply,
        user: Option<String>,
    ) {
        if self.waiting_apply.is_some() {
            let _ = reply.send(Err(ApiError::new(
                "another change made here waits for the newer network of a peer; try again in a moment",
            )));
            return;
        }
        // The identity a user confirms with it, checked now and taken once
        // the change is.
        let confirming = match params.identity.as_ref().map(|c| self.confirmed_key(c)) {
            Some(Err(why)) => {
                let _ = reply.send(Err(ApiError::new(why)));
                return;
            }
            Some(Ok(confirming)) => confirming,
            None => None,
        };
        let cfg = match self.candidate(&params.config) {
            Ok(cfg) => cfg,
            Err(e) => {
                let _ = reply.send(Err(e));
                return;
            }
        };
        let timeout = params.timeout_secs.map(Duration::from_secs);
        // What it was made from: the network that runs, at the revision
        // the change names. Without (no revision given, an older one):
        // applied or refused at once, as `apply` decides.
        let base = params
            .base_revision
            .and_then(|b| self.config.as_ref().filter(|c| c.network.revision == b))
            .map(|c| c.network.clone());
        let Some(base) = base else {
            self.api_user = user;
            let applied = self
                .apply(
                    cfg,
                    ChangeSource::Local,
                    None,
                    timeout,
                    params.base_revision,
                    None,
                )
                .await;
            self.api_user = None;
            if applied.is_ok() {
                self.confirm_key(confirming);
            }
            let _ = reply.send(applied.and_then(|a| to_value(&a)));
            return;
        };
        self.waiting_apply = Some(WaitingApply {
            cfg,
            base,
            timeout,
            user,
            reply,
            until: Instant::now() + NEWER_WAIT,
            newer: None,
            confirming,
        });
        self.retry_apply(None).await;
    }

    /// The change made here that waits (see [`Self::start_apply`]):
    /// applied once no synchronised change waits for confirmation and no
    /// peer has a newer network any more, onto the network this site has
    /// then; refused where it cannot go onto it, once the fetch from the
    /// peer it waits for failed (`fetch_failed`: from which peer, why) and
    /// after [`NEWER_WAIT`].
    pub(super) async fn retry_apply(&mut self, fetch_failed: Option<(SiteId, &str)>) {
        let Some(mut w) = self.waiting_apply.take() else {
            return;
        };
        let late = Instant::now() >= w.until;
        let label = |w: &WaitingApply, peer: SiteId| w.cfg.network.label(peer);
        let too_late = |what: String| {
            ApiError::new(format!(
                "{what} did not come within {} s; nothing was applied: try again in a moment",
                NEWER_WAIT.as_secs()
            ))
        };
        // A synchronised change waits for confirmation: it is confirmed by
        // itself in a moment (one made here or a join wait longer).
        match self.pending.as_ref().map(|p| &p.source) {
            None => {}
            Some(ChangeSource::Sync { peer }) => {
                if late {
                    let what = format!("the confirmation of the network from \"{peer}\"");
                    let _ = w.reply.send(Err(too_late(what)));
                } else {
                    self.waiting_apply = Some(w);
                }
                return;
            }
            Some(_) => {
                let _ = w.reply.send(Err(ApiError::new(WAITING)));
                return;
            }
        }
        let Some(confirmed) = self.confirmed.clone() else {
            let _ = w.reply.send(Err(ApiError::new(
                "this site is not part of a network any more; nothing was applied",
            )));
            return;
        };
        // The network changed since the change was made (a newer one of a
        // peer came): the change goes onto it, like two changes made at
        // the same time.
        if config::fingerprint(&confirmed.network) != config::fingerprint(&w.base) {
            match rebase(&w.base, &w.cfg, &confirmed.network) {
                Ok(cfg) => {
                    self.events.info(format!(
                        "A local change made from revision {} goes onto revision {}, which came meanwhile",
                        w.base.revision, confirmed.network.revision
                    ));
                    w.cfg = cfg;
                    w.base = confirmed.network.clone();
                }
                Err(why) => {
                    let _ = w.reply.send(Err(ApiError::new(format!(
                        "the network changed meanwhile (now revision {}, your change is based on {}) and your change does not go onto it: {why}; nothing was applied: reload and try again",
                        confirmed.network.revision, w.base.revision
                    ))));
                    return;
                }
            }
        }
        let base = confirmed.network.revision;
        match self.outdated(base, &w.cfg) {
            // A peer has a newer network that comes here: fetched now (the
            // sync goes on by itself), the change waits for it.
            Some(Outdated::Newer {
                peer,
                revision,
                failed: None,
            }) => {
                let name = label(&w, peer);
                if let Some((_, why)) = fetch_failed.filter(|(p, _)| *p == peer) {
                    let _ = w.reply.send(Err(ApiError::new(format!(
                        "peer \"{name}\" has a newer network configuration (revision {revision}), which could not be fetched: {why}; nothing was applied: try again in a moment"
                    ))));
                    return;
                }
                if late {
                    let what = format!(
                        "peer \"{name}\" has a newer network configuration (revision {revision}), which"
                    );
                    let _ = w.reply.send(Err(too_late(what)));
                    return;
                }
                // Said once (another peer with the same network may be
                // waited for next, once a fetch from the first failed).
                if w.newer.is_none() {
                    self.events.info(format!(
                        "A local change waits for the newer network configuration of \"{name}\" (revision {revision}); it goes onto it once it is here"
                    ));
                }
                let news = w.newer.replace((peer, revision)) != Some((peer, revision));
                self.waiting_apply = Some(w);
                // Fetched now, not with the next round.
                if news {
                    self.maybe_sync();
                }
            }
            Some(o) => {
                let _ = w.reply.send(Err(ApiError::new(o.why(&w.cfg.network))));
            }
            None => {
                self.api_user = w.user.take();
                let applied = self
                    .apply(
                        w.cfg,
                        ChangeSource::Local,
                        None,
                        w.timeout,
                        Some(base),
                        None,
                    )
                    .await;
                self.api_user = None;
                if applied.is_ok() {
                    self.confirm_key(w.confirming);
                }
                let _ = w.reply.send(applied.and_then(|a| to_value(&a)));
            }
        }
    }

    /// Takes the identity a user confirmed for a site known by its name
    /// only (`placeholder`, `key`), with a change that was applied: from now
    /// on the network of that site is taken from the box that proves it.
    /// A refused change confirms nothing.
    fn confirm_key(&mut self, confirming: Option<(SiteId, SiteId)>) {
        let Some((placeholder, key)) = confirming else {
            return;
        };
        let label = self.peer_label(placeholder);
        self.sync.confirmed_keys.insert(placeholder, key);
        // Asked at once, not after the pause of an earlier offer.
        self.sync.ask_again(placeholder);
        self.events.info(format!(
            "Identity {key} confirmed for site \"{label}\": its network and its tunnels are taken from the box that holds it"
        ));
    }

    /// Makes the pending change permanent.
    pub(super) fn confirm(&mut self, user: bool) -> Result<Confirmed, ApiError> {
        let Some(pending) = self.pending.take() else {
            return Err(ApiError::new("there is no change to confirm"));
        };
        let Some(mut cfg) = self.config.clone() else {
            return Err(ApiError::new("there is no configuration"));
        };
        if pending.source == ChangeSource::Local {
            let previous_version = self.confirmed.as_ref().map(|c| Version::of(&c.network));
            let changed = previous_version
                .as_ref()
                .is_none_or(|v| v.fingerprint != config::fingerprint(&cfg.network));
            if changed {
                let base = previous_version.map_or(0, |v| v.revision);
                // A revision written by hand counts, within a step: one near
                // the end of the range would leave the sync only the
                // fingerprint (the files hold at most an i64). Above what a
                // server or the uplink announces: a change made there
                // meanwhile does not get the same revision.
                let wanted = cfg
                    .network
                    .revision
                    .max(self.upstream_revision())
                    .min(base.saturating_add(config::MAX_REVISION_STEP));
                cfg.network.revision = config::next_revision(base.max(wanted));
            }
            // What did not fit before may fit now; what was rolled back or
            // refused stays so.
            self.sync.rejected.retry();
            // A change of its own: the last refusal is history.
            self.sync.sync_problem = None;
            self.sync.own_change_up = true;
        }
        // A site that joined here: the uplink took it before it was answered,
        // but may lose it until it is confirmed there.
        if matches!(pending.source, ChangeSource::Join { .. }) {
            self.sync.own_change_up = true;
        }
        // The invitation goes before the new site is written down: a crash
        // in between loses the code rather than letting it in twice. It is
        // used up once that is done (a rollback gives it back until then).
        let joined = matches!(pending.source, ChangeSource::Join { .. });
        if joined && let Err(e) = self.invites.take_reserved() {
            self.events.error(format!("{e:#}"));
        }
        // Edited by hand meanwhile (a SIGHUP waits): the edit goes onto this
        // change, read with that SIGHUP; else it is kept aside. (After a
        // change from the files an edit is what differs from them.)
        let (edited, made_from) = match &pending.files {
            Some(then) => (
                self.paths.read().is_ok_and(|now| now != *then),
                self.config.as_ref(),
            ),
            None => (true, pending.previous.as_ref()),
        };
        let carried = if self.reload_wanted && edited {
            self.edit_onto(made_from, &cfg)
        } else {
            None
        };
        if edited && carried.is_none() {
            self.keep_edits();
        }
        let files = self.paths.read();
        // A crash while it is written: what came from a peer does not count
        // as a change of this site then.
        let written = self
            .note_taken(&cfg, &pending)
            .and_then(|()| self.paths.write_files(&cfg));
        if let Err(e) = written {
            // (The next try finds an edit by hand, or the rollback, which
            // keeps it aside.)
            if let Err(again) = self.files_as_before(files) {
                self.events.error(format!("{again:#}"));
            }
            self.paths.clear_taken();
            self.pending = Some(pending);
            return Err(ApiError::new(format!(
                "cannot write the configuration files: {e:#}"
            )));
        }
        self.paths.clear_marker();
        if joined {
            match self.invites.consume_reserved() {
                Ok(Some(code)) => self
                    .events
                    .info(format!("Invitation {} is used up", api::code_start(&code))),
                Ok(None) => {}
                Err(e) => self.events.error(format!("{e:#}")),
            }
        }
        if let Some(edit) = carried.filter(|e| *e != cfg)
            && let Err(e) = self.paths.write_files(&edit)
        {
            self.events.error(format!("{e:#}"));
        }
        self.follow_lineage(&cfg.network, pending.lineage.clone());
        if let (Some(from), Some(sent)) = (pending.peer, pending.sent.clone()) {
            self.sync.took_view(from, sent, &cfg.network);
        }
        // Peers it removed get the new network only from now on (until now
        // the confirmed one was offered): their grace starts here.
        let until = Instant::now() + GRACE;
        for name in &pending.graced {
            if let Some((_, t)) = self.sync.grace.get_mut(name) {
                *t = until;
            }
        }
        self.confirmed = Some(cfg.clone());
        // In the history before its signatures settle (they follow it).
        let origin = match &pending.source {
            ChangeSource::Local => Origin {
                user: pending.user.clone(),
                ..Origin::new(ChangeKind::Local)
            },
            ChangeSource::Sync { peer } => Origin {
                via: Some(peer.clone()),
                ..Origin::new(ChangeKind::Sync)
            },
            ChangeSource::Join { site } => Origin {
                via: Some(site.clone()),
                ..Origin::new(ChangeKind::Join)
            },
        };
        self.note_revision(Some(origin));
        // Signed: what this site changed itself (or let join), and what
        // came with it.
        let own = matches!(
            pending.source,
            ChangeSource::Local | ChangeSource::Join { .. }
        );
        // Taken over with a change of this site on the way in (a claim):
        // the peers fetch it anyway.
        let fresh = own
            || pending
                .lineage
                .as_ref()
                .is_some_and(|l| l.source != config::fingerprint(&cfg.network));
        let mut copied = Ok(());
        self.switch_signed(Some(cfg.clone()), |c| {
            c.settle_signing(
                pending.previous.as_ref().map(|p| &p.network),
                own,
                fresh,
                pending.records.clone(),
            );
            // (The last of all, see `keep_copy`; the files may hold an edit
            // of it already.)
            copied = c.paths.copy_confirmed(&cfg);
            c.keep_views(&cfg.network);
        });
        match copied {
            Ok(()) => self.paths.clear_taken(),
            // (Noted until the next start finishes it.)
            Err(e) => self.events.error(format!("{e:#}")),
        }
        let Some(cfg) = self.confirmed.clone() else {
            return Err(ApiError::new("there is no configuration"));
        };
        // A change the user confirmed lifts the blocks of the loop guard
        // (it may have fixed the loop); an automatic confirmation does not.
        if user {
            self.runtime.blocked.clear();
        }
        if user {
            self.events.info(format!(
                "Change confirmed; network revision {} is in effect",
                cfg.network.revision
            ));
        }
        Ok(Confirmed {
            revision: cfg.network.revision,
        })
    }

    /// Where the files could not be written, or only in part: /etc does not
    /// run ahead of what is in effect. An edit by hand stays in them: they
    /// held `files`.
    pub(super) fn files_as_before(&self, files: Result<(String, String)>) -> Result<()> {
        let confirmed = match &self.confirmed {
            Some(cfg) => self.paths.write_confirmed(cfg),
            None => Ok(()),
        };
        let edit = files.and_then(|files| self.paths.write_back(&files));
        confirmed.and(edit)
    }

    /// Writes `cfg`, the network in effect with another revision, as the
    /// confirmed configuration. Where it cannot be written, the files are
    /// what they were: what was written of it would pass for an edit by
    /// hand with the next try, and be kept aside in the place of one.
    pub(super) fn write_revision(&mut self, cfg: &Config) -> Result<()> {
        self.keep_edits();
        let files = self.paths.read();
        let written = self.paths.write_confirmed(cfg);
        if written.is_err()
            && let Err(again) = self.files_as_before(files)
        {
            debug!("{again:#}");
        }
        if written.is_ok() {
            self.keep_views(&cfg.network);
        }
        written
    }

    /// Edits of the files not applied yet are kept aside before the daemon
    /// writes them again.
    pub(super) fn keep_edits(&mut self) {
        // The files hold what is in effect, where its copy lags behind (it
        // could not be written when it was confirmed): no edit.
        if self.confirmed.as_ref().is_some_and(|c| self.files_hold(c)) {
            return;
        }
        // The same edit again: the files could not be written (a full
        // disk), and were put back. It is told of once, and once more where
        // it could not be kept aside before and is now.
        let seen = self.paths.read().ok().map(|files| {
            let version = self.confirmed.as_ref().map(|c| Version::of(&c.network));
            (files, version)
        });
        let told = match &self.edit_told {
            Some((then, kept)) if seen.as_ref() == Some(then) => Some(*kept),
            _ => None,
        };
        match self.paths.keep_edits() {
            Ok(kept) if kept.is_empty() => {}
            Ok(_) if told == Some(true) => {}
            Ok(kept) => {
                let kept: Vec<String> = kept.iter().map(|p| p.display().to_string()).collect();
                self.events.warn(format!(
                    "The configuration files were edited, but the edit was not applied; a confirmed change replaces them, the edit is kept in {} (to apply it, merge it into the files and run `wanderlan apply`)",
                    kept.join(", ")
                ));
                self.edit_told = seen.map(|s| (s, true));
            }
            Err(e) if told.is_some() => debug!("{e:#}"),
            Err(e) => {
                self.events.error(format!("{e:#}"));
                self.edit_told = seen.map(|s| (s, false));
            }
        }
    }

    /// The files as edited by hand while a change waited (made from
    /// `previous`, the SIGHUP waits): that edit put onto the change `now`,
    /// what the files are to hold for that SIGHUP. `now` itself if they
    /// hold `previous` (in another form); `None` if the edit does not go
    /// together with the change (it is kept aside then).
    fn edit_onto(&self, previous: Option<&Config>, now: &Config) -> Option<Config> {
        let previous = previous?;
        let (network, local) = self.paths.read().ok()?;
        let Ok((Loaded::Configured(mut edit), _)) =
            self.load_input(&network, &local, Some(&previous.network))
        else {
            return None;
        };
        keep_ids(&previous.network, &mut edit.network, &mut edit.local);
        let mut out = now.clone();
        if config::fingerprint(&edit.network) != config::fingerprint(&previous.network) {
            let m = merge3::merge3(&previous.network, &edit.network, &now.network);
            if !m.conflicts.is_empty() {
                return None;
            }
            out.network = m.network;
            out.network.revision = now.network.revision;
        }
        if edit.local != previous.local {
            wanderlan_core::rename::follow_rekeys(&previous.network, &now.network, &mut edit.local);
            out.local = edit.local;
        }
        let valid = !config::validate(&out.network, Some(&out.local))
            .iter()
            .any(Diagnostic::is_error);
        valid.then_some(out)
    }

    /// Reverts the pending change.
    pub(super) async fn rollback(&mut self, reason: &str) -> Result<(), ApiError> {
        let Some(pending) = self.pending.take() else {
            return Err(ApiError::new("there is no change to roll back"));
        };
        let peer = match &pending.source {
            ChangeSource::Sync { peer } => {
                self.reject(pending.fingerprint.clone());
                if let Some(announced) = &pending.announced {
                    self.reject(announced.clone());
                }
                // A change of a client of this site: the client learns that
                // it was rolled back (else it sends it again at once).
                let me = pending.previous.as_ref().map(Config::self_id);
                let name = pending.previous.as_ref().map(|c| c.self_name().to_string());
                if let Some(id) = pending.peer
                    && pending.previous.as_ref().is_some_and(|c| {
                        c.network
                            .site(id)
                            .is_some_and(|s| s.uplink.is_some() && s.uplink == me)
                    })
                {
                    self.sync.relayed.remove(&id);
                    self.sync.refused.insert(
                        id,
                        Refusal {
                            reason: format!(
                                "it was rolled back at \"{}\": {reason}",
                                name.unwrap_or_default()
                            ),
                            fingerprint: pending.announced.clone(),
                            at: std::time::Instant::now(),
                        },
                    );
                }
                Some(peer.clone())
            }
            ChangeSource::Join { site } => {
                if let Err(e) = self.invites.release() {
                    self.events.error(format!("{e:#}"));
                }
                // The uplink took the new site already (it was asked before
                // the site was answered): it learns that the site goes again,
                // else it gives it back with its next network.
                if self.has_uplink()
                    && self.sync.pushed.as_deref() == Some(pending.fingerprint.as_str())
                {
                    let revision = self.confirmed.as_ref().map_or(0, |c| c.network.revision);
                    self.sync.ancestry = self.sync.ancestry.child(&pending.fingerprint, revision);
                    self.sync.own_change_up = true;
                    self.sync.pushed = None;
                    self.keep_ancestry();
                }
                // A site that was there before only wanted to hang off this
                // site after joining again here.
                let before = pending
                    .previous
                    .as_ref()
                    .and_then(|c| Some((c, c.network.site(pending.peer?)?)))
                    .map(|(c, s)| s.uplink.map(|up| c.network.label(up)));
                let text = match before {
                    Some(Some(up)) => format!(
                        "Site \"{site}\" did not come up through this site in time; it stays a client of \"{up}\" and the invitation can be used again"
                    ),
                    Some(None) => format!(
                        "Site \"{site}\" did not come up through this site in time; it stays a server and the invitation can be used again"
                    ),
                    None => self.not_up(&pending),
                };
                self.events.emit(Level::Warn, Some(site), text);
                Some(site.clone())
            }
            ChangeSource::Local => None,
        };
        let text = if pending.previous.is_some() {
            format!("Rolled back to the previous configuration: {reason}")
        } else {
            format!(
                "The first configuration was rolled back, this site is unconfigured again: {reason}"
            )
        };
        // (What fails of it is in the log.)
        let _ = self
            .take_back(pending.previous, pending.files.is_some())
            .await;
        self.events.emit(Level::Warn, peer.as_deref(), text);
        Ok(())
    }

    /// Takes back a change that was applied, or that could not be: the
    /// configuration `previous` is in effect again (`None`, the change was
    /// the first one: what it built is removed), and with `files` (the
    /// change came from the configuration files) so are the confirmed
    /// files. The error (in the log too): why the box is not as it was.
    async fn take_back(&mut self, previous: Option<Config>, files: bool) -> Result<(), String> {
        let had_previous = previous.is_some();
        self.set_config(previous);
        let mut back = Ok(());
        if had_previous {
            self.last_error = None;
            self.reconcile().await;
            if let Some(e) = &self.last_error {
                back = Err(e.clone());
            }
        } else {
            // Nothing before: what this network built goes, not what the
            // other networks of the box have.
            self.bridges.clear();
            self.segments.clear();
            self.conflicts.clear();
            self.forget_network_names();
            self.end_checks();
            if let Err(e) = self.host.reset(&self.network, |c| log_change!("{c}")).await {
                self.events.error(format!("cleanup failed: {e}"));
                back = Err(e.to_string());
            }
            self.forget_tunnels();
            // What else a site that is not configured does without (the TCP
            // congestion control of the box, its UPnP gateways).
            self.reconcile().await;
        }
        if files {
            self.files_back();
        }
        back
    }

    /// The configuration files hold the confirmed configuration again (the
    /// templates where there is none); those rejected are set aside (none,
    /// where they hold it already: edited back by hand).
    fn files_back(&self) {
        // Its copy may be missing in part: it could not be written when it
        // was confirmed.
        if let Some(cfg) = &self.confirmed
            && let Err(e) = self.paths.copy_confirmed(cfg)
        {
            self.events.error(format!("{e:#}"));
        }
        match self.paths.restore_confirmed() {
            Ok(back) if !back.rejected => {}
            Ok(back) if back.confirmed => self.events.info(
                "The confirmed configuration files were restored; the rejected ones are kept as *.rejected",
            ),
            Ok(_) => self
                .events
                .info("The files of the first configuration are kept as *.rejected"),
            Err(e) => self.events.error(format!("{e:#}")),
        }
        // A first configuration has no confirmed files: its files went
        // aside, the templates come back.
        if let Err(e) = self.paths.ensure_files() {
            self.events.error(format!("{e:#}"));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use wanderlan_core::config::Site;
    use wanderlan_core::signed::{Records, Takeback};

    use super::*;

    /// The network of the servers a and b (and c) at `revision`, with
    /// `b` in the table of b; as site a has it.
    fn load(revision: u64, c: bool, b: &str) -> Config {
        let mut network = format!(
            "[network]\nvlans = \"10\"\nrevision = {revision}\n\n[site.a]\naddress = \"10.0.0.1\"\n\n[site.b]\naddress = \"10.0.0.2\"\n{b}"
        );
        if c {
            network.push_str("\n[site.c]\naddress = \"10.0.0.3\"\n");
        }
        match load_texts(&network, "self = \"a\"\ntrunk = \"eth1\"\n") {
            Ok((Loaded::Configured(cfg), _)) => cfg,
            other => panic!("not a configuration: {other:?}"),
        }
    }

    /// A box with a network confirmed and a change of it applied.
    struct TestBox {
        dir: std::path::PathBuf,
        ctl: Controller,
    }

    impl Drop for TestBox {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    impl TestBox {
        /// The network at revision 5 is confirmed; the change `new` waits
        /// for its confirmation.
        fn new(name: &str, new: &Config, source: ChangeSource) -> Self {
            let dir = std::env::temp_dir().join(format!("wl-change-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            let paths = Paths::new(dir.join("etc"), dir.join("state"));
            let old = load(5, false, "");
            paths.write_confirmed(&old).unwrap();
            let sys = LinuxSystem::connect().unwrap();
            let shared = Shared {
                host: Host::new(
                    sys.clone(),
                    vec![api::DEFAULT_NETWORK.into()],
                    &dir.join("state"),
                ),
                sys: sys.clone(),
                rates: Rates::default(),
                vlan_rates: VlanRates::default(),
                history: SharedHistory::default(),
                reconcile_interval: 30,
                pacer: crate::pacer::spawn(Err("a test".into()), None),
                limits: crate::sendlimit::spawn(sys.net.clone(), None),
                relay: None,
                upnp_claims: crate::upnp::Claims::default(),
            };
            let name = api::DEFAULT_NETWORK.to_string();
            let (mut ctl, ..) = Controller::new(name, topology::DEFAULT_TAG, paths, &shared);
            ctl.confirmed = Some(old.clone());
            ctl.config = Some(new.clone());
            ctl.pending = Some(Pending {
                previous: Some(old),
                deadline: Instant::now(),
                applied_at: std::time::Instant::now(),
                fingerprint: config::fingerprint(&new.network),
                source,
                peer: None,
                files: None,
                lineage: None,
                announced: None,
                sent: None,
                graced: Vec::new(),
                records: None,
                user: None,
                join: None,
            });
            Self { dir, ctl }
        }

        /// No configuration yet; the first one, `new`, waits for its
        /// confirmation.
        fn first(name: &str, new: &Config) -> Self {
            let mut site = Self::new(name, new, ChangeSource::Local);
            site.ctl.paths.reset().unwrap();
            site.ctl.confirmed = None;
            site.ctl.pending.as_mut().unwrap().previous = None;
            site
        }

        /// The lines of the log so far.
        fn said(&self) -> String {
            let (events, _) = self.ctl.events.subscribe();
            let lines: Vec<String> = events.into_iter().map(|e| e.message).collect();
            lines.join("\n")
        }

        /// The change is confirmed while `local.toml` and the invitations
        /// cannot be written (`network.toml` can, before them).
        fn confirm_in_part(&mut self) {
            // (Where the new one is written first.)
            let in_the_way = ["etc/.local.toml.tmp", "state/.invites.json.tmp"];
            for path in in_the_way {
                std::fs::create_dir(self.dir.join(path)).unwrap();
            }
            assert!(self.ctl.confirm(true).is_err());
            for path in in_the_way {
                std::fs::remove_dir(self.dir.join(path)).unwrap();
            }
            assert!(self.ctl.pending.is_some(), "it still waits");
        }
    }

    /// A change confirmed while its copy could not be written: the files
    /// hold what is in effect, which is no edit by hand. The next write of
    /// the files keeps nothing aside and warns of nothing.
    #[tokio::test]
    async fn a_confirmed_change_without_its_copy_is_no_edit() {
        let mut site = TestBox::new("no-copy", &load(5, true, ""), ChangeSource::Local);
        // (Where the copy of network.toml is written first.)
        let in_the_way = site.dir.join("state/confirmed/.network.toml.tmp");
        std::fs::create_dir(&in_the_way).unwrap();
        site.ctl.confirm(true).unwrap();
        std::fs::remove_dir(in_the_way).unwrap();
        site.ctl.adopt_revision(SiteId::provisional("b"), 9);
        assert_eq!(site.ctl.confirmed.as_ref().unwrap().network.revision, 9);
        for name in ["network.toml.edited", "local.toml.edited"] {
            assert!(!site.dir.join("etc").join(name).exists(), "{name}");
        }
        let said = site.said();
        assert!(!said.contains("edit"), "{said}");
    }

    /// An edit of the files whose confirmation cannot be written stays in
    /// them: the rollback keeps it aside, and a confirmation after that
    /// finds it.
    #[tokio::test]
    async fn an_edit_outlasts_a_confirmation_that_cannot_be_written() {
        let new = load(5, true, "");
        let mut site = TestBox::new("edit", &new, ChangeSource::Local);
        let paths = site.ctl.paths.clone();
        let before = paths.read().unwrap();
        let network = format!("# by hand\n{}", render_network(&new.network));
        std::fs::write(paths.network(), &network).unwrap();
        let edit = (network, before.1.clone());
        site.ctl.pending.as_mut().unwrap().files = Some(edit.clone());
        site.confirm_in_part();
        assert_eq!(paths.read().unwrap(), edit);
        // (As a rollback does.)
        assert!(paths.restore_confirmed().unwrap().rejected);
        assert_eq!(paths.read().unwrap(), before);
        let rejected = std::fs::read_to_string(site.dir.join("etc/network.toml.rejected"));
        assert_eq!(rejected.ok(), Some(edit.0.clone()), "kept aside");
        std::fs::write(paths.network(), &edit.0).unwrap();
        site.confirm_in_part();
        site.ctl.confirm(true).unwrap();
        let now = site.ctl.confirmed.clone().unwrap().network;
        assert!(now.by_name("c").is_some());
        assert_eq!(paths.read().unwrap().0, render_network(&now));
        assert_eq!(paths.confirmed_network(), Some(now));
    }

    /// A join whose confirmation cannot be written does not use up the
    /// invitation: it can be used again after the rollback, and is gone
    /// after a confirmation that can be written.
    #[tokio::test]
    async fn an_invitation_outlasts_a_confirmation_that_cannot_be_written() {
        let source = ChangeSource::Join { site: "c".into() };
        let mut site = TestBox::new("invitation", &load(6, true, ""), source);
        let invites = &mut site.ctl.invites;
        let code = invites.create(1, api::SiteRules::default(), 0);
        let code = code.unwrap().code;
        let open = |ctl: &Controller| {
            let stored = Invites::load(ctl.paths.invites());
            assert_eq!(stored.list(), ctl.invites.list(), "on the disk as well");
            ctl.invites.find_free(&code, 2).is_some()
        };
        invites.reserve(&code);
        site.confirm_in_part();
        // (As a rollback does.)
        site.ctl.invites.release().unwrap();
        assert!(open(&site.ctl), "it can be used again");
        site.ctl.invites.reserve(&code);
        site.confirm_in_part();
        site.ctl.confirm(true).unwrap();
        assert!(!site.ctl.invites.is_reserved(&code));
        assert!(!open(&site.ctl), "it is used up");
    }

    /// The status tells a first configuration that waits for its
    /// confirmation from a later change: its rollback leaves the site
    /// unconfigured.
    #[tokio::test]
    async fn the_status_tells_a_first_configuration() {
        let new = load(1, true, "");
        let site = TestBox::first("status-first", &new);
        let pending = site.ctl.status().await.pending;
        assert!(pending.is_some_and(|p| p.first));
        let site = TestBox::new("status-later", &new, ChangeSource::Local);
        let pending = site.ctl.status().await.pending;
        assert!(pending.is_some_and(|p| !p.first));
    }

    /// A first configuration taken back: the log speaks of no previous or
    /// confirmed one, after a rollback as after a start.
    #[tokio::test]
    async fn the_log_says_that_a_first_configuration_was_rolled_back() {
        let new = load(1, true, "");
        for start in [false, true] {
            let mut site = TestBox::first("first", &new);
            let paths = site.ctl.paths.clone();
            paths.write_files(&new).unwrap();
            paths.set_marker().unwrap();
            if start {
                site.ctl.startup();
            } else {
                site.ctl.pending.as_mut().unwrap().files = Some(paths.read().unwrap());
                site.ctl.rollback("a test").await.unwrap();
            }
            let said = site.said();
            assert!(!said.contains("previous configuration"), "{said}");
            assert!(!said.contains("confirmed files"), "{said}");
            assert!(!said.contains("confirmed configuration"), "{said}");
            assert!(said.contains("first configuration"), "{said}");
            assert!(said.contains("*.rejected"), "{said}");
            let aside = site.dir.join("etc/network.toml.rejected");
            let aside = std::fs::read_to_string(aside).unwrap();
            assert_eq!(aside, render_network(&new.network));
        }
    }

    /// The log speaks of rejected files only where there are some: those
    /// that hold the confirmed configuration again (edited back meanwhile)
    /// are none.
    #[tokio::test]
    async fn the_log_names_rejected_files_only_where_there_are_some() {
        let site = TestBox::new("rejected", &load(5, true, ""), ChangeSource::Local);
        let paths = site.ctl.paths.clone();
        site.ctl.files_back();
        assert_eq!(site.said(), "");
        assert!(!site.dir.join("etc/network.toml.rejected").exists());
        std::fs::write(paths.network(), "# by hand\n").unwrap();
        site.ctl.files_back();
        assert!(site.said().contains("*.rejected"), "{}", site.said());
        assert!(site.dir.join("etc/network.toml.rejected").exists());
    }

    /// A first configuration of which only `network.toml` could be copied
    /// when it was confirmed: an edit that is taken back later leaves the
    /// site what it needs, `local.toml` too, also at a start.
    #[tokio::test]
    async fn a_configuration_copied_in_part_is_not_restored_in_part() {
        let mut site = TestBox::first("in-part", &load(1, true, ""));
        let paths = site.ctl.paths.clone();
        let copy = site.dir.join("state/confirmed");
        // (Where the copy of local.toml is written first.)
        let in_the_way = copy.join(".local.toml.tmp");
        std::fs::create_dir_all(&in_the_way).unwrap();
        site.ctl.confirm(true).unwrap();
        std::fs::remove_dir(in_the_way).unwrap();
        assert!(copy.join("network.toml").exists());
        assert!(!copy.join("local.toml").exists());
        let confirmed = paths.read().unwrap();
        let edit = confirmed.1.replace("eth1", "eth2");
        assert_ne!(edit, confirmed.1);
        std::fs::write(paths.local(), &edit).unwrap();
        site.ctl.files_back();
        assert_eq!(paths.read().unwrap(), confirmed);
        // The daemon died while the edit waited: what was confirmed is
        // nowhere, and the site does not start without a configuration.
        std::fs::remove_file(copy.join("local.toml")).unwrap();
        std::fs::write(paths.local(), &edit).unwrap();
        paths.set_marker().unwrap();
        site.ctl.startup();
        assert!(site.ctl.confirmed.is_some(), "{}", site.said());
    }

    /// The network in effect gets another revision or the identity of this
    /// box, which cannot be written: the files stay what they were, an
    /// edit by hand too, however often it is tried.
    #[tokio::test]
    async fn the_files_do_not_run_ahead_of_what_is_in_effect() {
        type Write = fn(&mut Controller);
        let adopt: Write = |c| c.adopt_revision(SiteId::provisional("b"), 9);
        let count_on: Write = |c| c.count_on_for_records();
        let claim: Write = |c| c.claim_identity();
        // (Where the files that cannot be written are written first; the
        // claim does not wait for the copy.)
        let (etc, copy) = ("etc/.local.toml.tmp", "state/confirmed/.local.toml.tmp");
        let cases = [
            ("adopt", adopt, etc),
            ("adopt", adopt, copy),
            ("count-on", count_on, etc),
            ("count-on", count_on, copy),
            ("claim", claim, etc),
        ];
        for (name, write, in_the_way) in cases {
            for edited in [false, true] {
                let what = format!("{name} {in_the_way} {edited}");
                let mut site = TestBox::new(name, &load(5, false, ""), ChangeSource::Local);
                site.ctl.pending = None;
                let paths = site.ctl.paths.clone();
                if edited {
                    let text = format!("# by hand\n{}", paths.read().unwrap().0);
                    std::fs::write(paths.network(), text).unwrap();
                }
                let before = paths.read().unwrap();
                std::fs::create_dir(site.dir.join(in_the_way)).unwrap();
                for _ in 0..2 {
                    write(&mut site.ctl);
                }
                let revision = site.ctl.confirmed.as_ref().unwrap().network.revision;
                assert_eq!(revision, 5, "{what}");
                assert_eq!(paths.read().unwrap(), before, "{what}");
                let copied = paths.confirmed_network().unwrap().revision;
                assert_eq!(copied, 5, "{what}");
                let aside = std::fs::read_to_string(site.dir.join("etc/network.toml.edited"));
                if edited && name != "claim" {
                    assert_eq!(aside.unwrap(), before.0, "{what}");
                } else {
                    assert!(aside.is_err(), "{what}");
                }
            }
        }
    }

    /// An edit by hand while the files cannot be written (a full disk): it
    /// is kept aside and told of once, not again with each try.
    #[tokio::test]
    async fn an_edit_is_told_of_once_while_the_files_cannot_be_written() {
        let mut site = TestBox::new("told-once", &load(5, false, ""), ChangeSource::Local);
        site.ctl.pending = None;
        let paths = site.ctl.paths.clone();
        let text = format!("# by hand\n{}", paths.read().unwrap().0);
        std::fs::write(paths.network(), &text).unwrap();
        let in_the_way = site.dir.join("etc/.local.toml.tmp");
        std::fs::create_dir(&in_the_way).unwrap();
        for _ in 0..3 {
            site.ctl.adopt_revision(SiteId::provisional("b"), 9);
        }
        let said = site.said();
        assert_eq!(said.matches("were edited").count(), 1, "{said}");
        // Once they can be written, an edit made again is told of again.
        std::fs::remove_dir(in_the_way).unwrap();
        site.ctl.adopt_revision(SiteId::provisional("b"), 9);
        assert_eq!(site.ctl.confirmed.as_ref().unwrap().network.revision, 9);
        std::fs::write(paths.network(), &text).unwrap();
        site.ctl.adopt_revision(SiteId::provisional("b"), 10);
        let said = site.said();
        assert_eq!(said.matches("were edited").count(), 2, "{said}");
    }

    /// An edit by hand while neither the files nor the copy aside of it
    /// can be written (a full disk): the error is told of once. Once the
    /// disk has room, the edit is kept aside, and told of, before the files
    /// are written: it is not lost.
    #[tokio::test]
    async fn an_edit_that_cannot_be_kept_aside_is_kept_once_it_can() {
        let mut site = TestBox::new("kept-later", &load(5, false, ""), ChangeSource::Local);
        site.ctl.pending = None;
        let paths = site.ctl.paths.clone();
        let text = format!("# by hand\n{}", paths.read().unwrap().0);
        std::fs::write(paths.network(), &text).unwrap();
        let in_the_way = ["etc/.local.toml.tmp", "etc/.network.toml.edited.tmp"];
        for path in in_the_way {
            std::fs::create_dir(site.dir.join(path)).unwrap();
        }
        for _ in 0..3 {
            site.ctl.adopt_revision(SiteId::provisional("b"), 9);
        }
        let said = site.said();
        assert_eq!(said.matches("network.toml.edited").count(), 1, "{said}");
        assert!(!said.contains("were edited"), "{said}");
        for path in in_the_way {
            std::fs::remove_dir(site.dir.join(path)).unwrap();
        }
        site.ctl.adopt_revision(SiteId::provisional("b"), 9);
        assert_eq!(site.ctl.confirmed.as_ref().unwrap().network.revision, 9);
        let aside = std::fs::read_to_string(site.dir.join("etc/network.toml.edited"));
        assert_eq!(aside.unwrap(), text);
        let said = site.said();
        assert_eq!(said.matches("were edited").count(), 1, "{said}");
    }

    /// The breakout check learns that a site is not configured any more,
    /// after a reset and after a first configuration taken back: it would
    /// write its table, which went with the rest, again.
    #[tokio::test]
    async fn the_breakout_check_ends_with_the_configuration() {
        let check = || crate::fwcheck::Targets {
            list: vec![crate::fwcheck::Target {
                id: 1,
                vid: 10,
                router: "wlbo10".into(),
                way: None,
                source: [2, 0, 0, 0, 0, 9],
                check: config::BreakoutCheck::default(),
            }],
        };
        let mut site = TestBox::first("check-rollback", &load(1, true, ""));
        site.ctl.fwcheck.send_replace(check());
        site.ctl.rollback("a test").await.unwrap();
        assert_eq!(site.ctl.fwcheck.borrow().list, [], "taken back");
        let mut site = TestBox::first("check-reset", &load(1, true, ""));
        site.ctl.confirm(true).unwrap();
        site.ctl.fwcheck.send_replace(check());
        site.ctl.reset().await.unwrap();
        assert_eq!(site.ctl.fwcheck.borrow().list, [], "reset");
    }

    /// A first configuration taken back leaves no settings of RPS and no
    /// switch check of its trunks behind, as a reset does.
    #[tokio::test]
    async fn what_the_tunnels_need_ends_with_the_first_configuration() {
        let new = load(1, true, "");
        let mut site = TestBox::first("tunnels-rollback", &new);
        // (Other tests have the default network. An interface no box has:
        // nothing is written.)
        site.ctl.network = "lab".into();
        let nics = BTreeMap::from([("wl-no-nic".to_string(), config::RpsMode::On)]);
        crate::tuning::want(&site.ctl.network, nics, BTreeMap::new());
        assert!(!crate::tuning::wanted(&site.ctl.network).is_empty());
        let b = new.network.by_name("b").unwrap().id;
        site.ctl.tunnel_peers.insert(b);
        site.ctl.switch_check.send_replace(shared_switch::Targets {
            list: vec![shared_switch::Target {
                trunk: "eth1".into(),
                vid: 10,
                local: Some(20),
                tunnels: Vec::new(),
                broadcast: false,
            }],
            source: [2; 6],
        });
        site.ctl.rollback("a test").await.unwrap();
        assert!(crate::tuning::wanted(&site.ctl.network).is_empty());
        assert!(site.ctl.tunnel_peers.is_empty());
        assert!(site.ctl.switch_check.borrow().list.is_empty());
    }

    /// The sites a change of this site added, however many: its uplink may
    /// set them all back (without tombstones) where it refuses the change.
    /// Those that a later change removed again are no longer kept.
    #[tokio::test]
    async fn a_site_keeps_all_that_its_change_added() {
        use wanderlan_core::signed::Unit;
        let mut site = TestBox::new("added", &load(5, false, ""), ChangeSource::Local);
        let old = site.ctl.confirmed.clone().unwrap();
        let mut new = old.clone();
        new.network.revision = 6;
        for n in 1..=300u32 {
            let address = Ipv4Addr::from_bits(0x0a01_0000 + n);
            new.network.sites.push(Site::new(&format!("s{n}"), address));
        }
        let added = |site: &TestBox| {
            let units = site.ctl.signing.added.iter();
            units.filter(|u| matches!(u, Unit::Site(_))).count()
        };
        site.ctl.confirmed = Some(new.clone());
        site.ctl
            .settle_signing(Some(&old.network), true, true, None);
        assert_eq!(added(&site), 300);
        // A tunnel limit more, and 100 of the sites removed again.
        let mut later = new.clone();
        later.network.revision = 7;
        later.network.sites.truncate(202);
        let (a, b) = (later.network.sites[0].id, later.network.sites[1].id);
        later
            .network
            .set_tunnel_limit(a, b, Some("10".parse().unwrap()));
        site.ctl.confirmed = Some(later.clone());
        site.ctl
            .settle_signing(Some(&new.network), true, true, None);
        assert_eq!(added(&site), 200);
        assert_eq!(site.ctl.signing.added.len(), 201);
    }

    /// The parts a change of this site changed, however many: a newer
    /// network that replaces the change may set them all back. Those of
    /// which neither the network nor the records have anything any more go.
    #[tokio::test]
    async fn a_site_keeps_all_that_its_change_changed() {
        use wanderlan_core::signed::{Record, Unit};
        let mut site = TestBox::new("changed", &load(5, false, ""), ChangeSource::Local);
        let old = site.ctl.confirmed.clone().unwrap();
        let mut new = old.clone();
        new.network.revision = 6;
        for n in 1..=900u32 {
            let address = Ipv4Addr::from_bits(0x0a01_0000 + n);
            new.network.sites.push(Site::new(&format!("s{n}"), address));
        }
        site.ctl.confirmed = Some(new.clone());
        site.ctl
            .settle_signing(Some(&old.network), true, true, None);
        // (Five of each site.)
        assert_eq!(site.ctl.signing.changed.len(), 4500);
        // 400 of the sites removed again, one of them with a tombstone.
        let mut later = new.clone();
        later.network.revision = 7;
        later.network.sites.truncate(502);
        let gone = Unit::Site(new.network.sites[502].id);
        let key = wanderlan_core::identity::Identity::from_secret([1; 32]);
        let tombstone = Record::sign(&key, gone, 7, &later.network, &[3; 64]);
        site.ctl.signing.records.insert(tombstone);
        site.ctl.confirmed = Some(later.clone());
        site.ctl
            .settle_signing(Some(&new.network), true, true, None);
        assert_eq!(site.ctl.signing.changed.len(), 2501);
        assert!(site.ctl.signing.changed.contains_key(&gone));
    }

    /// A server that announced another fingerprint for the network this site
    /// has is taken for the same while this site has that network and the
    /// server is a peer, no longer.
    #[tokio::test]
    async fn the_same_content_of_a_server_is_forgotten_with_another_network() {
        let mut site = TestBox::new("same-content", &load(5, true, ""), ChangeSource::Local);
        let ours =
            |site: &TestBox| config::fingerprint(&site.ctl.confirmed.as_ref().unwrap().network);
        let theirs = "ab".repeat(32);
        let (b, x) = (SiteId::provisional("b"), SiteId::provisional("x"));
        let before = ours(&site);
        for id in [b, x] {
            let entry = (before.clone(), theirs.clone());
            site.ctl.sync.same_content.insert(id, entry);
        }
        site.ctl.confirm(true).unwrap();
        site.ctl.maybe_sync();
        assert!(site.ctl.sync.same_content.is_empty());
        // For this network: kept for b, a server of it, not for x.
        for id in [b, x] {
            let entry = (ours(&site), theirs.clone());
            site.ctl.sync.same_content.insert(id, entry);
        }
        site.ctl.maybe_sync();
        let kept: Vec<SiteId> = site.ctl.sync.same_content.keys().copied().collect();
        assert_eq!(kept, [b]);
    }

    /// Why a network is refused for its signatures, or a change here for
    /// those this site may not make, fits into a line of the log, however
    /// many parts it is about.
    #[tokio::test]
    async fn a_refusal_for_signatures_names_only_some_of_the_parts() {
        let mut site = TestBox::new("parts", &load(5, true, ""), ChangeSource::Local);
        let old = site.ctl.confirmed.clone().unwrap().network;
        let mut new = old.clone();
        new.revision = 6;
        for n in 1..=200u32 {
            let address = Ipv4Addr::from_bits(0x0a01_0000 + n);
            new.sites.push(Site::new(&format!("s{n}"), address));
        }
        let key = wanderlan_core::identity::Identity::from_secret([1; 32]);
        site.ctl.identity = Some(Arc::new(key));
        site.ctl.signing.enforced = true;
        let refused = site
            .ctl
            .check_signed(
                old.sites[1].id,
                &new,
                &Records::default(),
                Takeback::None,
                false,
            )
            .unwrap_err();
        // (Five of each site.)
        assert!(
            refused.ends_with(
                " without a signature; and 995 more (this network takes only signed changes)"
            ),
            "{refused}"
        );
        assert!(refused.len() < 1000, "{refused}");
        let refused = site.ctl.unsignable(&old, &new, &[]).unwrap();
        assert!(refused.ends_with(", and 995 more"), "{refused}");
        assert!(refused.len() < 1000, "{refused}");
    }

    /// A network that is longer than the others take is said to be, where
    /// it is made and in the log.
    #[tokio::test]
    async fn a_network_that_no_other_site_takes_over_is_told_of() {
        let one = load(
            5,
            false,
            "forward = [{ vlan = 10, proto = \"tcp\", port = 80, to = \"10.0.0.9\" }]\n",
        );
        let with = |forwards: usize| {
            let mut cfg = one.clone();
            let b = &mut cfg.network.sites[1];
            b.forward = vec![b.forward[0].clone(); forwards];
            cfg
        };
        let length = |forwards: usize| render_network(&with(forwards).network).len();
        let each = length(1001) - length(1000);
        let of_size = |bytes: usize| with((bytes - length(1000)) / each + 1001);
        let me = one.self_id();
        let (fits, long) = (of_size((1 << 20) - 1000), of_size(1 << 20));
        assert!(too_long(&fits.network, me, &Records::default()).is_none());
        let told = too_long(&long.network, me, &Records::default()).unwrap();
        assert!(!told.is_error(), "{told:?}");
        // With the signatures of all its parts.
        let mut signed = Records::default();
        let key = wanderlan_core::identity::Identity::from_secret([1; 32]);
        let unit = wanderlan_core::signed::Unit::Network;
        let network = &fits.network;
        signed.insert(wanderlan_core::signed::Record::sign(
            &key, unit, 5, network, &[3; 64],
        ));
        assert!(too_long(network, me, &signed).is_some());
        // A client gets its view, not all of it.
        let mut client = long.network.clone();
        client.sites[1].uplink = Some(me);
        assert!(too_long(&client, me, &signed).is_none());
        // In the log once, and again after it was smaller.
        let mut site = TestBox::new("long", &fits, ChangeSource::Local);
        let mut told = Vec::new();
        for cfg in [&fits, &long, &long, &fits, &long] {
            site.ctl.confirmed = Some(cfg.clone());
            site.ctl.publish();
            let (events, _) = site.ctl.events.subscribe();
            let text = "more than the 1024 KiB that sites take from each other: \"b\" cannot";
            told.push(events.iter().filter(|e| e.message.contains(text)).count());
        }
        assert_eq!(told, [0, 1, 1, 1, 2]);
    }

    /// A change made here while the newer network of a peer was on its way
    /// goes onto that network where both changed other parts, and is
    /// refused where both changed the same part.
    #[test]
    fn a_change_made_from_an_older_network_goes_onto_the_newer_one() {
        let base = load(5, true, "").network;
        // Here: b becomes a client of a. There, meanwhile: c was removed.
        let change = load(5, true, "server = \"a\"\n");
        let now = load(6, false, "").network;
        let rebased = rebase(&base, &change, &now).unwrap();
        let a = rebased.network.by_name("a").map(|s| s.id);
        assert_eq!(rebased.network.by_name("b").and_then(|s| s.uplink), a);
        assert!(
            rebased.network.by_name("c").is_none(),
            "the removal made there stays"
        );
        // There b became a client of c: both changed the tunnel of b.
        let other = load(6, true, "server = \"c\"\n").network;
        let err = rebase(&base, &change, &other).unwrap_err();
        assert!(err.contains("both changed the same"), "{err}");
    }

    /// Where both changed the same parts, the refusal names some of them,
    /// in a line of the log, however many there are.
    #[test]
    fn a_refusal_for_parts_both_changed_names_only_some_of_them() {
        let mut base = load(5, false, "");
        for n in 1..=200u32 {
            let address = Ipv4Addr::from_bits(0x0a01_0000 + n);
            base.network
                .sites
                .push(Site::new(&format!("s{n}"), address));
        }
        let (mut change, mut now) = (base.clone(), base.network.clone());
        now.revision = 6;
        // Here and there each of the 200 sites got another address.
        for n in 2..202u32 {
            let i = n as usize;
            change.network.sites[i].address = Ipv4Addr::from_bits(0x0a02_0000 + n).into();
            now.sites[i].address = Ipv4Addr::from_bits(0x0a03_0000 + n).into();
        }
        let err = rebase(&base.network, &change, &now).unwrap_err();
        assert!(err.starts_with("both changed the same: "), "{err}");
        assert!(err.ends_with(" more"), "{err}");
        assert!(err.len() < 1000, "{err}");
    }

    /// A change here does not give a site with encrypted tunnels a control
    /// port these use, nor such a site encrypted tunnels; what the network
    /// has already stays.
    #[test]
    fn a_change_does_not_put_the_control_port_where_the_encrypted_tunnels_are() {
        // The WireGuard port of b is 51823, the one inside it 51824.
        let plain = load(5, true, "control_port = 51823\ntunnel_port = 51822\n");
        let fine = load(5, true, "encrypted_tunnels = [\"a\"]\n");
        let clash = load(
            6,
            true,
            "control_port = 51824\ntunnel_port = 51822\nencrypted_tunnels = [\"a\"]\n",
        );
        assert_eq!(new_port_clash(Some(&fine), &plain), None);
        for before in [&plain, &fine] {
            let why = new_port_clash(Some(before), &clash).unwrap();
            assert!(why.contains("\"b\": its control port 51824"), "{why}");
        }
        assert_eq!(new_port_clash(Some(&clash), &clash), None);
        // The first configuration of site a, which joined it.
        assert_eq!(new_port_clash(None, &clash), None);
    }

    /// A change that is refused (here: another one waits for its
    /// confirmation) confirms no identity either: the user sees the
    /// refusal, and nothing of the site may be taken from that box.
    #[tokio::test]
    async fn a_refused_change_confirms_no_identity() {
        let mut site = TestBox::new("refused-identity", &load(5, false, ""), ChangeSource::Local);
        let key = Identity::from_secret([42; 32]).id();
        let b = SiteId::provisional("b");
        assert!(
            site.ctl
                .confirmed
                .as_ref()
                .unwrap()
                .network
                .site(b)
                .is_some()
        );
        let (reply, answer) = oneshot::channel();
        let params = ApplyParams {
            config: api::ConfigInput {
                network: "[network]\nvlans = \"10\"\nrevision = 5\n\n[site.a]\naddress = \"10.0.0.1\"\n\n[site.b]\naddress = \"10.0.0.2\"\nonline = true\n".into(),
                local: "self = \"a\"\ntrunk = \"eth1\"\n".into(),
            },
            base_revision: None,
            timeout_secs: None,
            identity: Some(api::SiteIdentity {
                site: "b".into(),
                identity: key.to_string(),
            }),
        };
        site.ctl.start_apply(params, reply, None).await;
        let refused = answer.await.unwrap();
        assert!(refused.is_err(), "{refused:?}");
        assert_eq!(
            site.ctl.sync.confirmed_keys.get(&b),
            None,
            "a refused change left identity {key} confirmed for b"
        );
    }

    /// A WireGuard key that another peer holds is not taken; once that
    /// peer announces another one, or leaves the network, the peer that
    /// was refused gets its key.
    #[tokio::test]
    async fn a_refused_wireguard_key_is_taken_once_its_holder_lets_it_go() {
        let mut site = TestBox::new("wg-keys", &load(5, true, ""), ChangeSource::Local);
        let (b, c) = (SiteId::provisional("b"), SiteId::provisional("c"));
        let wg = |peer, n| Input::Probe(ProbeEvent::WireguardKey { peer, key: [n; 32] });
        site.ctl.handle(wg(c, 7)).await;
        site.ctl.handle(wg(b, 7)).await;
        assert_eq!(site.ctl.runtime.wg_keys.get(&b), None, "c holds it");
        // c moves to another key.
        site.ctl.handle(wg(c, 8)).await;
        assert_eq!(site.ctl.runtime.wg_keys.get(&b), Some(&[7; 32]));
        assert!(!site.ctl.wg_key_refused.contains_key(&b));
        // c announces b's again: refused; c leaves the network.
        site.ctl.handle(wg(c, 9)).await;
        site.ctl.handle(wg(b, 9)).await;
        assert_eq!(site.ctl.runtime.wg_keys.get(&b), None, "c holds 9");
        site.ctl.config = Some(load(5, false, ""));
        site.ctl.update_keys();
        assert_eq!(site.ctl.runtime.wg_keys.get(&c), None, "gone");
        assert_eq!(site.ctl.runtime.wg_keys.get(&b), Some(&[9; 32]));
    }
}
