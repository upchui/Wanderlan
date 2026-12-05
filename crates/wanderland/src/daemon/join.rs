//! Joining: this site admits a new one with an invitation of its own, and
//! this box joins a network with an invitation of another site.

use wanderlan_core::api::Joined;
use wanderlan_core::config::render_network;
use wanderlan_core::join;
use wanderlan_core::signed::{self, Records, Unit};
use wanderlan_core::sync;

use super::*;

/// How long a client that admits a new site waits for its server to take it
/// (the joining site waits 30 s for the answer).
const JOIN_UPLINK_TIMEOUT: Duration = Duration::from_secs(20);

/// How long a joining site asks again while the site it takes over still
/// answered a moment ago (it was just reset): longer than [`ALIVE_WINDOW`].
const JOIN_TAKEOVER_RETRY: Duration = Duration::from_secs(30);
/// How long a joining site retries while the inviting site is busy.
const JOIN_BUSY_RETRY: Duration = Duration::from_secs(60);
/// Wrong invitation codes allowed per address within [`JOIN_FAILURE_WINDOW`].
const JOIN_MAX_FAILURES: usize = 5;
/// Window for counting wrong invitation codes.
const JOIN_FAILURE_WINDOW: Duration = Duration::from_secs(60);
/// How long a joining box has to answer with its proof.
const JOIN_PROOF_TIMEOUT: Duration = Duration::from_secs(60);

impl Controller {
    /// A site asks to join with an invitation of this site: check the code,
    /// add the site (its address is the source of the connection) and answer
    /// with the new network. The change is confirmed as soon as the new site
    /// answers probes, or rolled back after `commit_timeout`.
    pub(super) async fn admit(&mut self, from: IpAddr, request: JoinRequest) -> JoinReply {
        let from = from.to_canonical();
        let error = |message: String| JoinReply::Error { message };
        let now = Instant::now();
        // Addresses without recent failures are forgotten.
        self.join_failures.retain(|_, f| {
            f.back()
                .is_some_and(|t| now.duration_since(*t) <= JOIN_FAILURE_WINDOW)
        });
        let failures = self.join_failures.entry(join_source(from)).or_default();
        while failures
            .front()
            .is_some_and(|t| now.duration_since(*t) > JOIN_FAILURE_WINDOW)
        {
            failures.pop_front();
        }
        if failures.len() >= JOIN_MAX_FAILURES {
            return error(
                "too many wrong invitation codes from this address; wait a minute".into(),
            );
        }
        if let Some(why) = join::protocol_error(request.protocol) {
            return error(format!(
                "this site (wanderland {}): {why}",
                wanderlan_core::version_line()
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
            failures.push_back(now);
            self.wrong_invitation(from);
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
        // An identity that is already a site: the box proves it holds its
        // key (else anyone with an invitation could pose as a site that is
        // down and get its traffic).
        if confirmed.network.site(id).is_some()
            && let Err(reply) = self.check_join_proof(from, id, &request)
        {
            return reply;
        }
        let joiner = join::Joiner {
            name: &request.name,
            name_is_default: request.name_is_default,
            address: from,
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
                    self.join_nonces
                        .insert((from, id), (nonce.to_vec(), Instant::now()));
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
            self.events.emit(
                Level::Warn,
                Some(&admission.name),
                format!(
                    "A new box ({}) at {from} takes over site \"{}\" from the box that does not answer any more ({})",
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
            let network = with_records(
                render_network(&view),
                &self.records_for(&view, Some(admission.site)),
            );
            return JoinReply::Ok {
                site: admission.name,
                via,
                network,
                version: Some(wanderlan_core::version_line().into()),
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
        let network = with_records(
            render_network(&view),
            &records.for_view(&view, admission.site),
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
        let source = ChangeSource::Join { site: site.clone() };
        self.signing.incoming = Some(Incoming::own(signed));
        match self
            .apply(cfg, source, Some(joined), None, None, false)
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
                self.events.emit(
                    Level::Info,
                    Some(&site),
                    format!(
                        "Site \"{site}\" at {from} is joining with invitation {}; waiting for it to come up",
                        api::code_start(&invite.code)
                    ),
                );
                JoinReply::Ok {
                    site,
                    via,
                    network,
                    version: Some(wanderlan_core::version_line().into()),
                }
            }
            Err(e) => error(format!("cannot add the site here: {}", e.message)),
        }
    }

    /// Asks a box that joins with an identity of the network for its proof,
    /// or checks the proof it sent.
    fn check_join_proof(
        &mut self,
        from: IpAddr,
        id: SiteId,
        request: &JoinRequest,
    ) -> Result<(), JoinReply> {
        let now = Instant::now();
        self.join_nonces
            .retain(|_, (_, at)| now.duration_since(*at) < JOIN_PROOF_TIMEOUT);
        // Without an identity (it could not be loaded) no proof can be
        // checked: refused, else anyone with an invitation could pose as a
        // site. (Not counted as a wrong code: the fault is here.)
        let Some(me) = self.identity.clone() else {
            self.events.warn(format!(
                "The box at {from} joins with the identity {} of a site, but this site has no identity to check its proof with",
                id.fingerprint()
            ));
            return Err(JoinReply::Error {
                message: "this site has no identity yet (see its log); it cannot check the identity of the joining box".into(),
            });
        };
        let Some(proof) = &request.proof else {
            let nonce = crate::random::bytes::<16>().map_err(|e| JoinReply::Error {
                message: format!("{e:#}"),
            })?;
            self.join_nonces.insert((from, id), (nonce.to_vec(), now));
            return Err(JoinReply::Prove {
                id: me.id().to_string(),
                nonce: join::to_hex(&nonce),
                takeover: None,
            });
        };
        // The nonce stays until it expires: the box asks again with the same
        // proof after "busy" or "not yet".
        let valid = self.join_nonces.get(&(from, id)).is_some_and(|(nonce, _)| {
            join::from_hex(&proof.nonce).as_deref() == Some(nonce.as_slice())
                && me.pair(&id).is_some_and(|keys| {
                    join::from_hex(&proof.tag).is_some_and(|tag| {
                        keys.sync_verify(&join::proof_parts(nonce, &request.code), &tag)
                    })
                })
        });
        if valid {
            Ok(())
        } else {
            self.events.warn(format!(
                "The box at {from} claims the identity {} of a site but cannot prove it holds its key",
                id.fingerprint()
            ));
            Err(JoinReply::Error {
                message: "this box could not prove that it holds the key of its identity".into(),
            })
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
        let (Some(me), Some(k)) = (self.own_id(), self.peer_keys.get(&up_id).cloned()) else {
            return Err(unreachable("its identity is not known yet".into()));
        };
        let ancestry = self.confirmed.as_ref().map_or_else(Ancestry::default, |c| {
            self.sync.ancestry.child(&config::fingerprint(&c.network))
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
        let push = sync_net::push_sync(target, self.own_address(), me, k.id, &k.keys, &text);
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
            Err(e) => Err(unreachable(format!("{e:#}"))),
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
        let inputs = self.inputs.clone();
        let mut request = request;
        tokio::spawn(async move {
            let start = Instant::now();
            let mut proved = false;
            let result = loop {
                match sync_net::join(target, &request).await {
                    // The identity is already a site: prove it (once).
                    Ok(JoinReply::Prove {
                        id,
                        nonce,
                        takeover,
                    }) if !proved => {
                        proved = true;
                        // The entry it takes over: its consent, with its key.
                        if let Some(old) = takeover.and_then(|t| t.parse::<SiteId>().ok()) {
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
                        let keys = id.parse::<SiteId>().ok().and_then(|id| identity.pair(&id));
                        match (keys, join::from_hex(&nonce)) {
                            (Some(keys), Some(bytes)) => {
                                let tag = keys.sync_tag(&join::proof_parts(&bytes, &request.code));
                                request.proof = Some(join::JoinProof {
                                    nonce,
                                    tag: join::to_hex(&tag),
                                });
                            }
                            _ => {
                                break Err("the inviting site sent an invalid proof request".into());
                            }
                        }
                    }
                    Ok(JoinReply::Busy) if start.elapsed() < JOIN_BUSY_RETRY => {
                        tokio::time::sleep(Duration::from_secs(3)).await;
                    }
                    Ok(JoinReply::Retry { .. }) if start.elapsed() < JOIN_TAKEOVER_RETRY => {
                        tokio::time::sleep(Duration::from_secs(3)).await;
                    }
                    Ok(answer) => break Ok(answer),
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
        result: Result<JoinReply, String>,
    ) -> Result<serde_json::Value, ApiError> {
        self.joining = false;
        let answer = result.map_err(|e| {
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
                self.events.warn(format!("Joining was refused: {message}"));
                return Err(ApiError::new(format!(
                    "the inviting site refused: {message}"
                )));
            }
        };
        if self.config.is_some() || self.pending.is_some() {
            return Err(ApiError::new("this site was configured meanwhile"));
        }
        let network = match config::parse_network(&text) {
            Ok(parsed) => parsed.network,
            Err(diags) => {
                let msg = diags.first().map_or_else(String::new, ToString::to_string);
                return Err(ApiError::new(format!(
                    "the configuration from \"{via}\" cannot be read: {msg}"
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
        let local = config::Local {
            self_id: me,
            trunk: vec![params.trunk.clone()],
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
        let inviter = cfg.self_site().and_then(|s| s.uplink);
        let source = ChangeSource::Sync { peer: via.clone() };
        self.sync.next_lineage = Some(Lineage {
            source: received,
            ancestry,
            own: false,
        });
        self.signing.incoming = Some(Incoming::own(records));
        self.apply(cfg, source, inviter, None, None, false).await?;
        self.events.info(format!(
            "Joining the network via \"{via}\" as \"{site}\" ({sites} sites); confirmed automatically as soon as \"{via}\" answers"
        ));
        if let Some(other) = api::join_version_warning(&via, version.as_deref()) {
            self.events.warn(other);
        }
        to_value(&Joined {
            site,
            via,
            sites,
            revision,
            version,
        })
    }
}
