//! Joining: this site admits a new one with an invitation of its own, and
//! this box joins a network with an invitation of another site.
//!
//! The connection runs encrypted from the code on (see
//! [`crate::sync_net`]): the inviting site knows the identity of the
//! joining box from the handshake (a box that joins with the identity of a
//! site proves its key so), and the joining box that of the inviting site,
//! which must be the site it names itself in the network it sends.

use wanderlan_core::api::Joined;
use wanderlan_core::config::render_network;
use wanderlan_core::join;
use wanderlan_core::signed::{self, Records, Unit};
use wanderlan_core::sync;

use super::*;
use crate::net::Prefix;
use crate::rate::{Buckets, Rate, SourceLimits};

/// How long a client that admits a new site waits for its server to take it
/// (the joining site waits 30 s for the answer).
const JOIN_UPLINK_TIMEOUT: Duration = Duration::from_secs(20);

/// How long a joining site asks again while the site it takes over still
/// answered a moment ago (it was just reset): longer than [`ALIVE_WINDOW`].
const JOIN_TAKEOVER_RETRY: Duration = Duration::from_secs(30);
/// How long a joining site retries while the inviting site is busy.
const JOIN_BUSY_RETRY: Duration = Duration::from_secs(60);
/// Join attempts that did not prove their code per minute at most from one
/// source ([`Prefix::HOST`]: an IPv4 address, an IPv6 /64).
const JOIN_ATTEMPTS: Rate = Rate::per_minute(5);
/// The same from one IPv6 /48.
const JOIN_ATTEMPTS_PER_SITE: Rate = Rate::per_minute(20);
/// Sources whose join attempts are counted at most.
const JOIN_SOURCES: usize = 4096;
/// Why a join gets nothing beyond them.
const TOO_MANY_ATTEMPTS: &str = "too many join attempts from this network; try again in a minute";
/// Exchanges over a code that did not prove it per minute at most from
/// everywhere together: each costs curve math. (A box with the code gets
/// its exchange back, as its attempt.)
const JOIN_EXCHANGES: Rate = Rate::per_minute(120);
/// Why a join gets nothing beyond them.
const TOO_MANY_EXCHANGES: &str = "too many join attempts right now; try again in a minute";

/// The limits of the join attempts that did not prove their code. Each
/// counts from its start, before any curve math, and a box with the code
/// gets it back once the exchange proved it: attempts at once from one
/// network get no more than one after the other.
pub(super) fn attempts() -> SourceLimits {
    SourceLimits::new(
        &[
            (Prefix::HOST, JOIN_ATTEMPTS),
            (Prefix::SITE, JOIN_ATTEMPTS_PER_SITE),
        ],
        None,
        JOIN_SOURCES,
    )
}

/// The limit of the exchanges over a code from everywhere together
/// ([`JOIN_EXCHANGES`]). Characters no open invitation begins with cost no
/// curve math and do not count here (else they would keep every box out).
pub(super) fn exchanges() -> Buckets<()> {
    Buckets::new(JOIN_EXCHANGES, 1)
}

impl Controller {
    /// A wrong invitation code from `from`: counted, and told.
    pub(super) fn join_wrong(&mut self, from: IpAddr) {
        let from = from.to_canonical();
        self.join_attempts.take(from, std::time::Instant::now());
        self.wrong_invitation(from);
    }

    /// The exchange over the code of an attempt from `from` failed after
    /// this site answered: a wrong code (or a box that gave up), counted
    /// from its start ([`Self::join_code`]), and told.
    pub(super) fn join_failed(&mut self, from: IpAddr) {
        self.wrong_invitation(from.to_canonical());
    }

    /// A box at `from` begins to join with a code that begins with
    /// `chars`: the code of the invitation they choose, to run the exchange
    /// over, or why there is none (said in the clear). Checked before any
    /// curve math: a network with too many attempts that did not prove
    /// their code gets nothing ([`attempts`]), the attempt counts from
    /// here, and characters no open invitation begins with count as a
    /// wrong code.
    pub(super) fn join_code(
        &mut self,
        from: IpAddr,
        chars: [u8; wanderlan_core::channel::SELECTOR_LEN],
    ) -> Result<String, String> {
        let from = from.to_canonical();
        let now = std::time::Instant::now();
        if !self.join_attempts.allows(from, now) {
            return Err(TOO_MANY_ATTEMPTS.into());
        }
        if self.confirmed.is_none() {
            return Err("this site is not part of a network".into());
        }
        match self.invites.chosen(chars, now_secs()) {
            // (Given back once the exchange proves the code, see `admit`.)
            crate::invites::Chosen::One(invite) => {
                if !self.join_exchanges.take((), now) {
                    return Err(TOO_MANY_EXCHANGES.into());
                }
                self.join_attempts.take(from, now);
                Ok(invite.code.clone())
            }
            crate::invites::Chosen::None => {
                self.join_wrong(from);
                Err("unknown, expired or already used invitation code".into())
            }
            crate::invites::Chosen::Several => {
                Err("several invitations of this site begin like this one (made by an older version): create a new invitation".into())
            }
        }
    }

    /// A site asks to join with an invitation of this site: check the code,
    /// add the site (its address is the source of the connection) and answer
    /// with the new network. The change is confirmed once the new site says
    /// that it is set up ([`Self::confirm_join`]), or rolled back in time
    /// ([`Config::join_timeout`]).
    ///
    /// The connection proved that the joining box holds the code and the
    /// key of `request.id` (see [`crate::sync_net`]): its attempt does not
    /// count (also where the answer is busy, or to try again).
    ///
    /// The connection came in at `at`, an address of this box. A box that
    /// joins over the family this site has no address of gives it that one
    /// as its second address ([`Self::reached`]).
    pub(super) async fn admit(
        &mut self,
        from: IpAddr,
        at: IpAddr,
        request: JoinRequest,
    ) -> JoinReply {
        let from = from.to_canonical();
        let error = |message: String| JoinReply::Error { message };
        let now = std::time::Instant::now();
        self.join_attempts.give_back(from, now);
        self.join_exchanges.give_back((), now);
        if let Some(why) = join::protocol_error(request.protocol) {
            return error(format!(
                "this site (wanderland {}): {why}",
                wanderlan_core::release(wanderlan_core::version_line())
            ));
        }
        let Some(confirmed) = self.confirmed.clone() else {
            return error("this site is not part of a network".into());
        };
        // A code in use by a join that is still running is no wrong code:
        // not counted, and asked again (that join may fail).
        if self.invites.is_reserved(&request.code) {
            debug!("The site at {from} joins with the invitation another site is joining with");
            return JoinReply::Retry {
                message: "a site is joining with this invitation right now; it works again if that join fails".into(),
            };
        }
        let Some(invite) = self.invites.find_free(&request.code, now_secs()).cloned() else {
            self.join_wrong(from);
            return error("unknown, expired or already used invitation code".into());
        };
        if self.pending.is_some() {
            return JoinReply::Busy;
        }
        // A key a box holds: not the placeholder of a site named by hand,
        // nor a point anyone could sign for (no keys, no proof).
        let id = request
            .id
            .parse::<SiteId>()
            .ok()
            .filter(|id| !id.is_provisional() && wanderlan_core::xeddsa::is_key(id.as_bytes()));
        let Some(id) = id else {
            return error(format!(
                "the joining site sent no valid identity (wanderland {})",
                request.version
            ));
        };
        // (An identity that is already a site: the box proved that it holds
        // its key in the handshake, else anyone with an invitation could
        // pose as a site that is down and get its traffic.)
        let reached = match self.reached(&confirmed, at) {
            Ok(reached) => reached,
            Err(why) => {
                self.events
                    .warn(format!("The site at {from} cannot join: {why}"));
                return error(why);
            }
        };
        let joiner = join::Joiner {
            name: &request.name,
            name_is_default: request.name_is_default,
            address: from,
            reached,
            id,
        };
        let alive = self.running_peers();
        let admission = match join::add_site(
            &confirmed.network,
            confirmed.self_id(),
            joiner,
            &alive,
            &invite.rules,
        ) {
            Ok(a) => a,
            // Perhaps just reset: the joiner asks again shortly.
            Err(
                e @ (join::JoinError::StillRunning { .. } | join::JoinError::IdentityInUse { .. }),
            ) => {
                debug!("The site at {from} cannot join yet: {e}");
                return JoinReply::Retry {
                    message: e.to_string(),
                };
            }
            Err(e) => {
                self.events
                    .warn(format!("The site at {from} cannot join: {e}"));
                return error(e.to_string());
            }
        };
        // An identity that would take the traffic of another tunnel.
        if confirmed.network.site(admission.site).is_none()
            && let Some(why) = self.collision(&admission.network, admission.site)
        {
            self.events
                .warn(format!("The site at {from} cannot join: {why}"));
            return error(format!(
                "{why}: run `wanderlan reset` on this box first, then join again"
            ));
        }
        // The entry it takes over, if it joins again with another identity.
        let rekeyed: Vec<(SiteId, SiteId)> = if admission.added {
            Vec::new()
        } else {
            confirmed
                .network
                .sites
                .iter()
                .filter(|s| s.id != admission.site && admission.network.site(s.id).is_none())
                .map(|s| (s.id, admission.site))
                .take(1)
                .collect()
        };
        // A box that takes over the entry of another identity consents to it
        // with its key: asked once.
        let mut consent = None;
        if let Some((old, new)) = rekeyed.first().copied()
            && !old.is_provisional()
            && !new.is_provisional()
        {
            match request
                .takeover
                .as_deref()
                .and_then(signed::decode_signature)
            {
                Some(sig) if new.verify(&[&signed::takeover_message(old, new)], &sig) => {
                    consent = Some(sig);
                }
                Some(_) => {
                    return error(
                        "the consent of the joining box to take over its entry is not valid".into(),
                    );
                }
                None if request.proof.is_none()
                    && let Some(me) = self.own_id() =>
                {
                    let nonce = match crate::random::bytes::<16>() {
                        Ok(n) => n,
                        Err(e) => return error(format!("{e:#}")),
                    };
                    return JoinReply::Prove {
                        id: me.to_string(),
                        nonce: join::to_hex(&nonce),
                        takeover: Some(old.to_string()),
                    };
                }
                None => {
                    return error(format!(
                        "the joining box does not consent with its key to take over site \"{}\"",
                        admission.name
                    ));
                }
            }
        }
        // Only what this site may sign, where only signed changes count:
        // another server's client joins again through its server.
        if let Some(why) = self.unsignable(&confirmed.network, &admission.network, &rekeyed) {
            let server = rekeyed
                .first()
                .and_then(|(old, _)| confirmed.network.site(*old))
                .and_then(|s| s.uplink)
                .filter(|up| *up != confirmed.self_id())
                .map(|up| {
                    format!(
                        "; site \"{}\" joins again through its server \"{}\"",
                        admission.name,
                        confirmed.network.label(up)
                    )
                })
                .unwrap_or_default();
            self.events.warn(format!(
                "The site at {from} cannot join through this site: {why}{server}"
            ));
            return error(format!("{why}{server}"));
        }
        if let Some(old) = admission.took_over {
            let role = confirmed
                .network
                .site(old)
                .filter(|s| topology::is_server(s))
                .map_or("", |_| ", with its role as a server,");
            self.events.emit(
                Level::Warn,
                Some(&admission.name),
                format!(
                    "A new box ({}) at {from} takes over site \"{}\"{role} from the box that does not answer any more ({})",
                    id.fingerprint(),
                    admission.name,
                    old.fingerprint()
                ),
            );
        }
        let via = confirmed.self_name().to_string();
        // Nothing changes here (the same box at the same place): the code
        // is not used up, the box may still fail to come up.
        if !admission.changed {
            self.events.emit(
                Level::Info,
                Some(&admission.name),
                format!(
                    "Site \"{}\" at {from} joined again with invitation {}; nothing changed, the invitation stays open",
                    admission.name,
                    api::code_start(&invite.code)
                ),
            );
            let view = view::view_for(&confirmed.network, admission.site);
            let network = with_names(
                with_records(
                    render_network(&view),
                    &self.records_for(&view, Some(admission.site)),
                ),
                &self.names_header(),
            );
            return JoinReply::Ok {
                site: admission.name,
                via,
                network,
                version: Some(wanderlan_core::release(wanderlan_core::version_line()).into()),
            };
        }
        // The new site gets its view of the network only, in the form every
        // version reads.
        // With the signatures of its part, those of this change too.
        let mut signed = self.sign_change(&confirmed.network, &admission.network, &rekeyed);
        // With the consent of the new key.
        if let (Some(proof), Some((old, new))) = (consent, rekeyed.first())
            && let Some(mut record) = signed.get(&Unit::Identity(*old, *new)).cloned()
        {
            record.proof = Some(proof);
            signed.insert(record);
        }
        let view = view::view_for(&admission.network, admission.site);
        let mut records = self.signing.records.clone();
        for record in signed.iter() {
            records.insert(record.clone());
        }
        let network = with_names(
            with_records(
                render_network(&view),
                &records.for_view(&view, admission.site),
            ),
            &self.names_header(),
        );
        let joined = admission.site;
        let site = admission.network.label(joined);
        if !admission.added {
            self.events.emit(
                Level::Info,
                Some(&site),
                format!("Site \"{site}\" joins again through this site and becomes a client of it"),
            );
        }
        let cfg = Config {
            network: admission.network,
            local: confirmed.local.clone(),
        };
        let within = cfg.join_timeout();
        let source = ChangeSource::Join { site: site.clone() };
        self.signing.incoming = Some(Incoming::own(signed));
        match self
            .apply(cfg, source, Some(joined), Some(within), None, None)
            .await
        {
            Ok(_) => {
                self.invites.reserve(&invite.code);
                if let Err(answer) = self.uplink_takes_join().await {
                    let why = match &answer {
                        JoinReply::Error { message } => message.clone(),
                        _ => "the server of this site is busy".into(),
                    };
                    self.events.warn(format!(
                        "Site \"{site}\" at {from} cannot join through this site now: {why}"
                    ));
                    if let Err(e) = self.rollback(&why).await {
                        self.events.error(e.message);
                    }
                    return answer;
                }
                self.join_begins();
                // (Its probes come to the control port of this site.)
                let control = self.config.as_ref().map_or(0, Config::control_port);
                self.events.emit(
                    Level::Info,
                    Some(&site),
                    format!(
                        "Site \"{site}\" at {from} is joining with invitation {}; waiting until it is set up (its probes to UDP {control} here say so, within {} s)",
                        api::code_start(&invite.code),
                        within.as_secs()
                    ),
                );
                JoinReply::Ok {
                    site,
                    via,
                    network,
                    version: Some(wanderlan_core::release(wanderlan_core::version_line()).into()),
                }
            }
            Err(e) => error(format!("cannot add the site here: {}", e.message)),
        }
    }

    /// The new site gets its answer now, and sets itself up: the time it has
    /// for that counts from here, and what it says of itself from here on.
    /// The server of this site may have taken seconds to take it
    /// ([`Self::uplink_takes_join`]). From here on it is probed often, until
    /// it is confirmed.
    pub(super) fn join_begins(&mut self) {
        let within = self.config.as_ref().map(Config::join_timeout);
        if let (Some(p), Some(within)) = (&mut self.pending, within) {
            p.applied_at = std::time::Instant::now();
            p.deadline = Instant::now() + within;
        }
        self.publish();
    }

    /// Confirms the join that waits here once the new site says that it is
    /// set up: its probes and its answers carry the revision of its confirmed
    /// network, and 0 until it has one, in every version. It confirms the
    /// join itself once this site answered it and its files are written; from
    /// then on it comes back after a crash too. That it answers says nothing:
    /// it does so while it still sets itself up, and is gone again where that
    /// fails, however late; its entry here would stay, and its code be used
    /// up. (Without its word the join is rolled back in time.)
    pub(super) fn confirm_join(&mut self) {
        let Some((site, joined, since)) = self.pending.as_ref().and_then(|p| match &p.source {
            ChangeSource::Join { site } => Some((site.clone(), p.peer?, p.applied_at)),
            _ => None,
        }) else {
            return;
        };
        // (A box that joins again may have said something before, of the
        // network it was in then.)
        let set_up = self.probes.read().is_ok_and(|t| {
            t.get(&joined).is_some_and(|p| {
                p.announce.is_some_and(|a| a.revision > 0)
                    && p.announced_at.is_some_and(|at| at >= since)
            })
        });
        if !set_up {
            return;
        }
        match self.confirm(false) {
            Ok(c) => self.events.emit(
                Level::Info,
                Some(&site),
                format!(
                    "Site \"{site}\" joined the network; network revision {}",
                    c.revision
                ),
            ),
            Err(e) => self.error_once(e.message),
        }
    }

    /// A client that admits a site: its own server takes the change over
    /// at once (it knows the whole network: names, addresses and identities
    /// outside this site's part). The answer for the joining box if not.
    async fn uplink_takes_join(&mut self) -> Result<(), JoinReply> {
        let Some(cfg) = self.config.clone() else {
            return Ok(());
        };
        let Some(up_id) = cfg.self_site().and_then(|s| s.uplink) else {
            return Ok(());
        };
        let up = cfg.network.label(up_id);
        let unreachable = |why: String| JoinReply::Error {
            message: format!("the server of this site (\"{up}\") cannot be asked: {why}"),
        };
        let Some(target) = self.control_target(up_id) else {
            return Err(unreachable("its address is unknown".into()));
        };
        let (Some(me), Some(k)) = (self.identity.clone(), self.peer_keys.get(&up_id).cloned())
        else {
            return Err(unreachable("its identity is not known yet".into()));
        };
        let ancestry = self.confirmed.as_ref().map_or_else(Ancestry::default, |c| {
            self.sync
                .ancestry
                .child(&config::fingerprint(&c.network), cfg.network.revision)
        });
        // With the signatures of the join (it waits for its confirmation).
        let mut records = self.signing.records.clone();
        if let Some(incoming) = self.pending.as_ref().and_then(|p| p.records.as_ref()) {
            for record in incoming.records.iter() {
                records.insert(record.clone());
            }
        }
        let text = with_records(with_base(render_network(&cfg.network), &ancestry), &records);
        // Answered well within the time the joining site waits (and this
        // network waits meanwhile).
        let push = sync_net::push_sync(target, self.own_address(), &me, k.id, &k.keys, &text);
        let answer = tokio::time::timeout(JOIN_UPLINK_TIMEOUT, push)
            .await
            .unwrap_or_else(|_| Err(anyhow::anyhow!("it did not answer in time")));
        match answer {
            Ok(sync_net::PushAnswer::Ok) => {
                self.sync.pushed = Some(config::fingerprint(&cfg.network));
                // The server has the new site: its code is used up from now
                // on, also if this site restarts before it confirms.
                if let Err(e) = self.invites.take_reserved() {
                    self.events.error(format!("{e:#}"));
                }
                Ok(())
            }
            Ok(sync_net::PushAnswer::Busy) => Err(JoinReply::Busy),
            Ok(sync_net::PushAnswer::Refused(reason)) => Err(JoinReply::Error {
                message: format!("the server of this site (\"{up}\") refused it: {reason}"),
            }),
            Err(e) => Err(unreachable(self.with_version(up_id, format!("{e:#}")))),
        }
    }

    /// The peers that answered within the last half minute (for a peer with
    /// a key: with its key), for joins: a join does not take over the entry
    /// of a site that still runs. A site this one does not probe (a client of
    /// another server) counts as gone: a reset box may join again anywhere.
    fn running_peers(&self) -> BTreeSet<SiteId> {
        let now = std::time::Instant::now();
        self.probes.read().map_or_else(
            |_| BTreeSet::new(),
            |table| {
                table
                    .iter()
                    .filter(|(_, p)| {
                        p.last_reply_at
                            .is_some_and(|t| now.duration_since(t) < ALIVE_WINDOW)
                    })
                    .map(|(name, _)| *name)
                    .collect()
            },
        )
    }

    /// Starts joining a network. The connection to the inviting site runs in
    /// the background; its answer comes back as [`Input::JoinAnswer`].
    pub(super) fn start_join(
        &mut self,
        params: JoinParams,
        reply: oneshot::Sender<Result<serde_json::Value, ApiError>>,
    ) {
        let checked = if self.config.is_some() || self.pending.is_some() {
            let net = if self.network == api::DEFAULT_NETWORK {
                "this box is already part of a network".to_string()
            } else {
                format!("this box is already part of network \"{}\"", self.network)
            };
            Err(format!(
                "{net}; to join another one as well, give it a name of its own on this box: `wanderlan --net <name> join {} <code>`; to leave this one first: `wanderlan reset`",
                params.target
            ))
        } else if self.joining {
            Err("a join is already in progress".to_string())
        } else if let Some(msg) = config::site_name_error(&params.name) {
            Err(msg)
        } else if let Some(msg) = config::ifname_error(&params.trunk) {
            Err(format!("trunk: {msg}"))
        } else {
            join::parse_target(&params.target, config::DEFAULT_CONTROL_PORT)
        };
        let target = match checked {
            Ok(t) => t,
            Err(message) => {
                let _ = reply.send(Err(ApiError::new(message)));
                return;
            }
        };
        let Some(identity) = self.ensure_identity() else {
            let _ = reply.send(Err(ApiError::new(
                "this box has no identity (see the log); cannot join",
            )));
            return;
        };
        self.joining = true;
        self.events.info(format!(
            "Asking {target} to let this site join as \"{}\"",
            params.name
        ));
        let request = JoinRequest {
            protocol: join::PROTOCOL,
            code: params.code.clone(),
            name: params.name.clone(),
            name_is_default: params.name_is_default,
            version: wanderlan_core::version_line().into(),
            id: identity.id().to_string(),
            proof: None,
            takeover: None,
        };
        // What the probes of this box say the site there runs (a box that
        // joins again knows it).
        let version = self
            .config
            .as_ref()
            .and_then(|cfg| {
                let mut sites = cfg.network.sites.iter();
                sites.find(|s| s.addresses().any(|a| a == target.ip()))
            })
            .and_then(|s| self.runtime.peer_versions.get(&s.id).cloned());
        let inputs = self.inputs.clone();
        let mut request = request;
        tokio::spawn(async move {
            let start = Instant::now();
            let mut proved = false;
            let result = loop {
                match sync_net::join(target, &identity, &request, version.as_deref()).await {
                    // The box would take over the entry of another identity:
                    // its consent, with its key (once).
                    Ok((
                        JoinReply::Prove {
                            takeover: Some(old),
                            ..
                        },
                        _,
                    )) if !proved => {
                        proved = true;
                        let Ok(old) = old.parse::<SiteId>() else {
                            break Err(
                                "the inviting site sent an invalid request for consent".into()
                            );
                        };
                        let message = signed::takeover_message(old, identity.id());
                        match crate::random::bytes::<{ wanderlan_core::xeddsa::RANDOM_LEN }>() {
                            Ok(random) => {
                                request.takeover = Some(signed::encode_signature(
                                    &identity.sign(&[&message], &random),
                                ));
                            }
                            Err(e) => break Err(format!("{e:#}")),
                        }
                    }
                    Ok((JoinReply::Busy, _)) if start.elapsed() < JOIN_BUSY_RETRY => {
                        tokio::time::sleep(Duration::from_secs(3)).await;
                    }
                    Ok((JoinReply::Retry { .. }, _)) if start.elapsed() < JOIN_TAKEOVER_RETRY => {
                        tokio::time::sleep(Duration::from_secs(3)).await;
                    }
                    Ok((answer, inviter)) => {
                        break inviter_named(&answer, inviter, identity.id())
                            .map(|()| (answer, inviter));
                    }
                    Err(e) => break Err(format!("{e:#}")),
                }
            };
            let _ = inputs
                .send(Input::JoinAnswer {
                    params,
                    result,
                    reply,
                })
                .await;
        });
    }

    /// Applies the configuration received from the inviting site. It is
    /// confirmed automatically as soon as that site answers probes.
    pub(super) async fn finish_join(
        &mut self,
        params: JoinParams,
        result: Result<(JoinReply, SiteId), String>,
    ) -> Result<serde_json::Value, ApiError> {
        self.joining = false;
        let (answer, inviter) = result.map_err(|e| {
            self.events.warn(format!("Joining failed: {e}"));
            ApiError::new(format!("cannot join: {e}"))
        })?;
        let (site, via, text, version) = match answer {
            JoinReply::Ok {
                site,
                via,
                network,
                version,
            } => {
                // Shown in the log and by `wanderlan join`: as short as a
                // probe carries it, nothing that moves or hides text.
                let version = version.map(|v| {
                    v.chars()
                        .take(wanderlan_core::mtu::wire::VERSION_MAX)
                        .map(wanderlan_core::text::shown)
                        .collect::<String>()
                });
                (site, via, network, version)
            }
            JoinReply::Busy => {
                return Err(ApiError::new(
                    "the inviting site is busy with another change; try again in a minute",
                ));
            }
            JoinReply::Prove { .. } => {
                return Err(ApiError::new(
                    "the inviting site did not accept the proof of this box's identity",
                ));
            }
            JoinReply::Error { message } | JoinReply::Retry { message } => {
                let message = wanderlan_core::text::said(&message);
                self.events.warn(format!("Joining was refused: {message}"));
                return Err(ApiError::new(format!(
                    "the inviting site refused: {message}"
                )));
            }
        };
        if self.config.is_some() || self.pending.is_some() {
            return Err(ApiError::new("this site was configured meanwhile"));
        }
        let network =
            match config::parse_received(&text, None, config::Limits::for_site_with(None)) {
                Ok(parsed) => parsed.network,
                Err(e) => {
                    return Err(ApiError::new(format!(
                        "the configuration from \"{via}\" cannot be taken: {e}"
                    )));
                }
            }
            .ok_or_else(|| ApiError::new(format!("\"{via}\" sent an empty configuration")))?;
        // This site in it: by its identity (an inviting site of an older
        // version names it only).
        let me = self
            .own_id()
            .filter(|id| network.site(*id).is_some())
            .or_else(|| network.by_name(&site).map(|s| s.id));
        // Where this box joined: where it reaches the inviting site from
        // now on, if that is not the site's address in the network (a
        // router in front of it that forwards its ports). The pending
        // configuration probes there at once; local.toml keeps it once the
        // join is confirmed. Another family cannot work: refused before
        // anything is applied (the inviting site rolls back by itself).
        let target = join::parse_target(&params.target, config::DEFAULT_CONTROL_PORT)
            .map_err(ApiError::new)?;
        let sent_to = me.and_then(|me| {
            topology::tunnels_for(&network, me)
                .into_iter()
                .find(|t| t.peer.id == inviter && t.kind != TunnelKind::Client)
                .map(|t| (me, t.peer))
        });
        let joined = match sent_to {
            Some((me, at)) => {
                let tunnel = network.tunnel_port_of(inviter);
                let encrypted = network.tunnel_encrypted(me, inviter);
                let udp = if encrypted {
                    config::wireguard_port_for(tunnel)
                } else {
                    tunnel
                };
                let control = network.control_port_of(inviter);
                // (The commands it names act on this network.)
                let command = if self.network == api::DEFAULT_NETWORK {
                    "wanderlan".to_string()
                } else {
                    format!("wanderlan --net {}", self.network)
                };
                let label = network.label(inviter);
                join::joined_at(target, &label, at, control, udp, encrypted, &command).map_err(
                    |e| {
                        self.events.warn(format!("Joining failed: {e}"));
                        ApiError::new(format!("cannot join: {e}"))
                    },
                )?
            }
            None => join::JoinedAt::default(),
        };
        let local = config::Local {
            self_id: me,
            trunk: vec![params.trunk.clone()],
            tunnel_addresses: joined.keep.map(|at| (inviter, at)).into_iter().collect(),
            ..Default::default()
        };
        let (received, ancestry) = (config::fingerprint(&network), ancestry_of(&text));
        // The inviting site's signatures: taken as they come (a box joins
        // the network the inviting site has).
        let records = Records::parse(&text);
        let mut cfg = sync::accept(network, &local, None, false, self.own_id()).map_err(|e| {
            ApiError::new(format!(
                "the configuration from \"{via}\" cannot be used: {e}"
            ))
        })?;
        // Its names too, and no others: this box may have had another
        // network before (its files emptied by hand) with the same key.
        self.joined_names(&cfg.network, inviter, &text);
        // Ports another network of the box has: this site takes others (its
        // own change, passed on like every other, signed by this site with
        // the revision it makes; the inviting site's signature of the state
        // of the join is kept, its server may set it back to that).
        let mut records = records;
        let as_joined = cfg.network.clone();
        if self.choose_free_ports(&mut cfg) {
            cfg.network.revision = config::next_revision(cfg.network.revision);
            let own = self.sign_change(&as_joined, &cfg.network, &[]);
            for record in own.iter() {
                if let Some(had) = records.get(&record.unit).filter(|r| r.verifies(&as_joined)) {
                    self.signing.before.insert(had.clone());
                }
                records.insert(record.clone());
            }
        }
        let revision = cfg.network.revision;
        let sites = cfg.network.sites.len();
        let uplink = cfg.self_site().and_then(|s| s.uplink);
        let source = ChangeSource::Sync { peer: via.clone() };
        self.sync.next_lineage = Some(Lineage {
            source: received,
            ancestry,
            own: false,
        });
        self.signing.incoming = Some(Incoming::own(records));
        // Asked often from its first probe on, its path not measured first:
        // the inviting site waits for the end of this join too.
        self.joins_via = Some(inviter);
        let within = cfg.join_timeout();
        self.apply(cfg, source, uplink, Some(within), None, None)
            .await?;
        // Whom it waits for, to say so if it does not answer.
        if let Some(p) = &mut self.pending {
            p.join = Some(JoinWait {
                inviter,
                target,
                note: None,
            });
        }
        self.events.info(format!(
            "Joining the network via \"{via}\" as \"{site}\" ({sites} sites); confirmed automatically as soon as \"{via}\" answers"
        ));
        for note in &joined.notes {
            self.events.info(note.clone());
        }
        if let Some(other) = api::join_version_warning(&via, version.as_deref()) {
            self.events.warn(other);
        }
        to_value(&Joined {
            site,
            via,
            sites,
            revision,
            version,
            notes: joined.notes,
        })
    }
}

/// Checks that the network an inviting site sent (`answer`) names the
/// identity that site proved in the exchange over the code (`inviter`) as
/// the site it says it is (`via`), and that the signatures it carries of
/// that site's parts which this box (`me`) checks match them. Nothing to
/// check in another answer.
fn inviter_named(answer: &JoinReply, inviter: SiteId, me: SiteId) -> Result<(), String> {
    let JoinReply::Ok { via, network, .. } = answer else {
        return Ok(());
    };
    let text = network;
    let network = match config::parse_received(text, None, config::Limits::for_site_with(None)) {
        Ok(parsed) => parsed.network,
        Err(e) => {
            return Err(format!(
                "the configuration from \"{via}\" cannot be taken: {e}"
            ));
        }
    }
    .ok_or_else(|| format!("\"{via}\" sent an empty configuration"))?;
    if !network.site(inviter).is_some_and(|s| s.name == *via) {
        return Err(format!(
            "the inviting site proved identity {}, but the network it sent has no site \"{via}\" with it",
            inviter.fingerprint()
        ));
    }
    let records = Records::parse(text);
    let wrong = Unit::of_site(inviter)
        .iter()
        .filter(|unit| signed::checked(&network, me, unit))
        .any(|unit| records.get(unit).is_some_and(|r| !r.verifies(&network)));
    if wrong {
        return Err(format!(
            "the network from \"{via}\" carries signatures of \"{via}\" that do not match it"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use wanderlan_core::api::SiteRules;
    use wanderlan_core::config::Loaded;

    use super::*;

    /// The daemon of a site alone in its network, with one invitation: its
    /// code and its first characters.
    fn inviting(
        test: &str,
    ) -> (
        Controller,
        String,
        [u8; wanderlan_core::channel::SELECTOR_LEN],
    ) {
        let dir = std::env::temp_dir().join(format!("wl-join-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let paths = Paths::new(dir.join("etc"), dir.join("state"));
        let id = paths.create_identity().unwrap().id();
        let text = format!(
            "[network]\nvlans = \"10\"\nrevision = 5\n\n[site.s]\nid = \"{id}\"\naddress = \"192.0.2.1\"\n"
        );
        let cfg = match config::load(&text, "self = \"s\"\ntrunk = \"eth1\"\n").map(|o| o.loaded) {
            Ok(Loaded::Configured(cfg)) => cfg,
            other => panic!("not a configuration: {other:?}"),
        };
        paths.write_files(&cfg).unwrap();
        let shared = Shared::for_tests();
        let (mut ctl, ..) = Controller::new(
            api::DEFAULT_NETWORK.into(),
            topology::DEFAULT_TAG,
            paths,
            &shared,
        );
        ctl.startup();
        let _ = std::fs::remove_dir_all(&dir);
        let invite = ctl
            .invites
            .create(now_secs(), SiteRules::default(), 3600)
            .unwrap();
        let chars = wanderlan_core::channel::selector(&invite.code).unwrap();
        (ctl, invite.code, chars)
    }

    /// An exchange over the code counts from its start: exchanges that run
    /// at once from one address get no more than wrong codes would.
    #[tokio::test]
    async fn join_attempts_count_from_the_start_of_the_exchange() {
        let (mut ctl, _, chars) = inviting("start");
        let from = IpAddr::from([198, 51, 100, 7]);
        for _ in 0..5 {
            assert!(ctl.join_code(from, chars).is_ok());
        }
        assert_eq!(
            ctl.join_code(from, chars),
            Err("too many join attempts from this network; try again in a minute".into())
        );
    }

    /// Join attempts from many networks together count against a limit for
    /// all of them: each costs curve math.
    #[tokio::test]
    async fn join_attempts_from_many_networks_have_a_limit_together() {
        let (mut ctl, _, chars) = inviting("all");
        let from = |i: u16| IpAddr::from([0x2001, 0xdb8, i, 0, 0, 0, 0, 1]);
        let taken = (0..200)
            .filter(|i| ctl.join_code(from(*i), chars).is_ok())
            .count();
        assert_eq!(taken, 120);
        assert_eq!(
            ctl.join_code(from(300), chars),
            Err("too many join attempts right now; try again in a minute".into())
        );
    }

    /// A box whose exchange proved the code gets its attempt back, also
    /// where the answer is no.
    #[tokio::test]
    async fn an_attempt_that_proved_the_code_does_not_count() {
        let (mut ctl, code, chars) = inviting("proved");
        let from = IpAddr::from([198, 51, 100, 7]);
        for _ in 0..5 {
            assert!(ctl.join_code(from, chars).is_ok());
        }
        assert!(ctl.join_code(from, chars).is_err());
        let request = JoinRequest {
            protocol: wanderlan_core::join::PROTOCOL,
            code,
            name: "x".into(),
            name_is_default: false,
            version: "1.4.1".into(),
            id: String::new(),
            proof: None,
            takeover: None,
        };
        assert!(matches!(
            ctl.admit(from, IpAddr::from([192, 0, 2, 1]), request).await,
            JoinReply::Error { .. }
        ));
        assert!(ctl.join_code(from, chars).is_ok());
        assert!(ctl.join_code(from, chars).is_err());
    }
}
