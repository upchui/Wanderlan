//! The second address of this site, one of the family its first one is not
//! of: for its clients of that family (see [`config::Site::address_toward`]).
//! It gets it by hand, or from the first box that joins over that family.

use wanderlan_core::hostinfo;

use super::*;

/// The first release that reads the second address of a site in the
/// network: a box with one before takes over no network that has one.
const SINCE: (u32, u32, u32) = (1, 5, 4);

impl Controller {
    /// Where the probes and the sync listen at the second address of this
    /// site, with its control port. Not while another network of the box has
    /// the ports of this one.
    pub(super) fn second_bind(&self) -> Option<SocketAddr> {
        let cfg = self.config.as_ref().filter(|_| self.has_ports)?;
        let second = cfg.self_site()?.second_address?;
        Some(SocketAddr::new(second, cfg.control_port()))
    }

    /// Where a box can join over the family this site has no address of:
    /// every address of it, while an invitation is open. (Also where the join
    /// is refused then, see [`Self::no_second`]: the box learns why.)
    pub(super) fn door(&self) -> Option<SocketAddr> {
        let cfg = self.config.as_ref().filter(|_| self.has_ports)?;
        let me = cfg.self_site()?;
        if self.confirmed.is_none() || self.invites.list().is_empty() || me.second_address.is_some()
        {
            return None;
        }
        let other: IpAddr = if me.address.is_ipv6() {
            std::net::Ipv4Addr::UNSPECIFIED.into()
        } else {
            std::net::Ipv6Addr::UNSPECIFIED.into()
        };
        Some(SocketAddr::new(other, cfg.control_port()))
    }

    /// Opens or closes the way in of [`Self::door`] where it changed (an
    /// invitation was made, used or ran out).
    pub(super) fn follow_door(&mut self) {
        if self.offer.borrow().door != self.door() {
            self.publish();
        }
    }

    /// The address of this box a joining one came in at (`at`), if it
    /// becomes the second address of this site: it has none of that family
    /// yet. An error where the join cannot go on there.
    pub(super) fn reached(&self, cfg: &Config, at: IpAddr) -> Result<Option<IpAddr>, String> {
        self.reached_at(cfg, at, hostinfo::keeps_address)
    }

    /// [`Self::reached`] (`keeps`: whether the box keeps an address).
    fn reached_at(
        &self,
        cfg: &Config,
        at: IpAddr,
        keeps: impl Fn(IpAddr) -> bool,
    ) -> Result<Option<IpAddr>, String> {
        let at = at.to_canonical();
        let family = config::family_name(at);
        if cfg
            .self_site()
            .is_none_or(|me| me.address_of(at.is_ipv6()).is_some())
            || config::address_error(at).is_some()
        {
            return Ok(None);
        }
        if let Some(why) = self.no_second(&cfg.network) {
            return Err(format!(
                "this site has no {family} address in the network yet, and {why}: update it first, or join over the other family"
            ));
        }
        if !keeps(at) {
            return Err(format!(
                "{at} is a temporary address of this site, it changes: join at its stable {family} address"
            ));
        }
        Ok(Some(at))
    }

    /// Why this site can get no second address in `network`: a box that would
    /// see it there could not read it (the end of a sentence).
    pub(super) fn no_second(&self, network: &Network) -> Option<String> {
        let me = self.config.as_ref()?.self_id();
        let mut network = network.clone();
        // (Whatever it is.)
        network.site_mut(me)?.second_address = Some(std::net::Ipv6Addr::UNSPECIFIED.into());
        self.cannot_read(&network).into_values().next()
    }

    /// Why `new` cannot follow on `old`: a site that could read that one could
    /// not read this one, for the second address of a site. That address is
    /// new, or the site sees it only now (a client that becomes a server).
    pub(super) fn second_unread(&self, old: &Network, new: &Network) -> Option<String> {
        let before = self.cannot_read(old);
        let (_, why) = self
            .cannot_read(new)
            .into_iter()
            .find(|(id, _)| !before.contains_key(id))?;
        let has_one = || new.sites.iter().filter(|s| s.second_address.is_some());
        let had = |s: &config::Site| old.site(s.id).and_then(|o| o.second_address);
        let site = has_one()
            .find(|s| had(s) != s.second_address)
            .or_else(|| has_one().next())?;
        Some(format!(
            "site \"{}\" has a second address then, and {why}: update it first",
            new.label(site.id)
        ))
    }

    /// [`Self::second_unread`] for what a client sent: `theirs` is its part of
    /// the network `ours`, which shows neither the other servers nor the
    /// second address of this site.
    pub(super) fn second_unread_from(&self, ours: &Network, theirs: &Network) -> Option<String> {
        let me = self.config.as_ref()?.self_id();
        let mut new = ours.clone();
        for site in theirs.sites.iter().filter(|s| s.id != me) {
            match new.site_mut(site.id) {
                Some(known) => known.second_address = site.second_address,
                None => new.sites.push(site.clone()),
            }
        }
        self.second_unread(ours, &new)
    }

    /// The neighbours of this site that find a second address in their part of
    /// `network` and run a release before [`SINCE`], as their probes said
    /// last, with what to say of each: the end of a sentence. A server sees
    /// all of the network; a client itself and what is below it, but one
    /// address of its server (see [`view::view_for`]).
    fn cannot_read(&self, network: &Network) -> BTreeMap<SiteId, String> {
        let me = self.config.as_ref().map(Config::self_id);
        // (Up from each site that has one.)
        let mut see = BTreeSet::new();
        for site in network.sites.iter().filter(|s| s.second_address.is_some()) {
            let mut at = Some(site.id);
            while let Some(id) = at
                && see.insert(id)
            {
                at = network.site(id).and_then(|s| s.uplink);
            }
        }
        if see.is_empty() {
            return BTreeMap::new();
        }
        let own = wanderlan_core::release(wanderlan_core::version_line());
        network
            .sites
            .iter()
            .filter(|s| Some(s.id) != me)
            .filter(|s| topology::is_server(s) || see.contains(&s.id))
            .filter_map(|s| {
                let version = self.runtime.peer_versions.get(&s.id)?;
                let release = wanderlan_core::release(version);
                if release == own || wanderlan_core::at_least(version, SINCE) {
                    return None;
                }
                let runs = if release.is_empty() {
                    "an older version".to_string()
                } else {
                    format!("wanderlan {release}")
                };
                let why = format!(
                    "\"{}\" runs {runs}, which cannot read a network with one",
                    network.label(s.id)
                );
                Some((s.id, why))
            })
            .collect()
    }
}

/// What to say where the box does not have the second address of its site
/// (`has`: whether it has an address).
pub(super) fn missing(site: &config::Site, has: impl Fn(IpAddr) -> bool) -> Option<String> {
    let second = site.second_address.filter(|at| !has(*at))?;
    Some(format!(
        "The second address of this site, {second}, is not on this box: its clients over {} cannot reach it",
        config::family_name(second)
    ))
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    /// hq at 192.0.2.1, a server beside dc, with `more` in its section; the
    /// controller of hq and the identity of dc.
    pub(in crate::daemon) fn hq(test: &str, more: &str) -> (Controller, SiteId) {
        let dir = std::env::temp_dir().join(format!("wl-second-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let paths = Paths::new(dir.join("etc"), dir.join("state"));
        let id = paths.create_identity().unwrap().id();
        let dc = Identity::from_secret([7; 32]).id();
        let text = format!(
            "[network]\nvlans = \"10\"\nrevision = 5\n\n[site.hq]\nid = \"{id}\"\naddress = \"192.0.2.1\"\n{more}\n[site.dc]\nid = \"{dc}\"\naddress = \"192.0.2.2\"\n"
        );
        let cfg = match config::load(&text, "self = \"hq\"\ntrunk = \"eth1\"\n").map(|o| o.loaded) {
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
        (ctl, dc)
    }

    fn invites(ctl: &mut Controller) -> String {
        let rules = api::SiteRules::default();
        ctl.invites.create(now_secs(), rules, 3600).unwrap().code
    }

    /// Boxes can come in over the other family while an invitation is open.
    /// Where a server of the network is too old to read a second address, they
    /// learn that there, and the invitation names no address of that family.
    #[tokio::test]
    async fn the_other_family_is_open_while_an_invitation_is() {
        let (mut ctl, dc) = hq("door", "");
        ctl.publish();
        assert_eq!(ctl.offer.borrow().door, None);
        let code = invites(&mut ctl);
        ctl.follow_door();
        let every = SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 51821));
        assert_eq!(ctl.offer.borrow().door, Some(every));
        assert_eq!(ctl.offer.borrow().second, None);
        let network = ctl.config.clone().unwrap().network;
        assert_eq!(ctl.no_second(&network), None);
        ctl.runtime
            .peer_versions
            .insert(dc, "1.5.2 (abc1234)".into());
        ctl.follow_door();
        assert_eq!(ctl.offer.borrow().door, Some(every));
        assert!(ctl.no_second(&network).is_some());
        assert!(ctl.over_v6().is_empty());
        ctl.runtime
            .peer_versions
            .insert(dc, "1.5.4 (abc1234)".into());
        assert_eq!(ctl.no_second(&network), None);
        ctl.invites.remove(&code).unwrap();
        ctl.follow_door();
        assert_eq!(ctl.offer.borrow().door, None);
    }

    /// With a second address it is served, with or without an invitation.
    #[tokio::test]
    async fn a_second_address_is_served_all_the_time() {
        let (mut ctl, _) = hq("served", "second_address = \"2001:db8::1\"\n");
        invites(&mut ctl);
        ctl.publish();
        let second: SocketAddr = "[2001:db8::1]:51821".parse().unwrap();
        assert_eq!(ctl.offer.borrow().second, Some(second));
        assert_eq!(ctl.offer.borrow().door, None);
        assert_eq!(ctl.probe_config.borrow().second, Some(second));
        // The clients there look for it at a former port too.
        let former = SocketAddr::from(([192, 0, 2, 1], 41821));
        ctl.former_binds.push((former, Instant::now()));
        ctl.publish();
        let there = "[2001:db8::1]:41821".parse().unwrap();
        assert_eq!(ctl.offer.borrow().former, [former, there]);
        // Not on the box: the status says so.
        let cfg = ctl.config.clone().unwrap();
        let me = cfg.self_site().unwrap();
        let said = missing(me, |at| at.is_ipv4()).unwrap();
        assert!(said.contains("2001:db8::1, is not on this box"), "{said}");
        assert_eq!(missing(me, |_| true), None);
    }

    #[tokio::test]
    async fn a_join_gives_the_second_address_only_where_it_stays() {
        let (mut ctl, dc) = hq("reached", "");
        let cfg = ctl.config.clone().unwrap();
        let at: IpAddr = "2001:db8::1".parse().unwrap();
        assert_eq!(ctl.reached_at(&cfg, at, |_| true), Ok(Some(at)));
        // Over the family it has: nothing new.
        let v4 = IpAddr::from([192, 0, 2, 1]);
        assert_eq!(ctl.reached_at(&cfg, v4, |_| true), Ok(None));
        // Through a forward on this box: no address of a site.
        let lo = IpAddr::from(std::net::Ipv6Addr::LOCALHOST);
        assert_eq!(ctl.reached_at(&cfg, lo, |_| true), Ok(None));
        let why = ctl.reached_at(&cfg, at, |_| false).unwrap_err();
        assert!(why.contains("is a temporary address of this site"), "{why}");
        ctl.runtime.peer_versions.insert(dc, "1.5.1".into());
        let why = ctl.reached_at(&cfg, at, |_| true).unwrap_err();
        assert!(why.contains("\"dc\" runs wanderlan 1.5.1"), "{why}");
    }

    /// A network with a new second address goes to no server that cannot
    /// read it; one that has it already changes otherwise all the same.
    #[tokio::test]
    async fn no_second_address_is_set_where_a_server_could_not_read_it() {
        let (mut ctl, dc) = hq("unread", "");
        let old = ctl.config.clone().unwrap().network;
        let mut new = old.clone();
        new.sites[0].second_address = Some("2001:db8::1".parse().unwrap());
        // Not heard of yet, or as new as this site: nothing against it.
        assert_eq!(ctl.second_unread(&old, &new), None);
        let own = wanderlan_core::version_line();
        ctl.runtime.peer_versions.insert(dc, own.to_string());
        assert_eq!(ctl.second_unread(&old, &new), None);
        ctl.runtime
            .peer_versions
            .insert(dc, "1.5.2 (abc1234)".into());
        let why = ctl.second_unread(&old, &new).unwrap();
        assert!(
            why.contains("\"hq\" has a second address then, and \"dc\" runs wanderlan 1.5.2"),
            "{why}"
        );
        assert_eq!(ctl.second_unread(&new, &new), None);
        assert_eq!(ctl.second_unread(&new, &old), None, "it may go");
        // A client sees the ones of itself and below it, not its server's.
        ctl.runtime.peer_versions.clear();
        let office = Identity::from_secret([8; 32]).id();
        let mut old = old;
        let own = ctl.config.as_ref().unwrap().self_id();
        old.sites.push(config::Site {
            id: office,
            uplink: Some(own),
            ..config::Site::new("office", IpAddr::from([192, 0, 2, 8]))
        });
        let version = "1.5.2 (abc1234)".to_string();
        ctl.runtime.peer_versions.insert(office, version);
        let mut new = old.clone();
        new.site_mut(own).unwrap().second_address = Some("2001:db8::1".parse().unwrap());
        assert_eq!(ctl.second_unread(&old, &new), None);
        let mut new = old.clone();
        new.site_mut(office).unwrap().second_address = Some("2001:db8::8".parse().unwrap());
        let why = ctl.second_unread(&old, &new).unwrap();
        assert!(why.contains("\"office\" runs wanderlan 1.5.2"), "{why}");
        // A server sees all: it cannot become one where a site has one.
        let mut now = old.clone();
        now.site_mut(own).unwrap().second_address = Some("2001:db8::1".parse().unwrap());
        assert_eq!(ctl.second_unread(&now, &now), None);
        let mut new = now.clone();
        new.site_mut(office).unwrap().uplink = None;
        let why = ctl.second_unread(&now, &new).unwrap();
        assert!(
            why.contains("\"hq\" has a second address then, and \"office\" runs"),
            "{why}"
        );
    }

    /// What a client sends shows neither the other servers nor the second
    /// address of this site: both count all the same.
    #[tokio::test]
    async fn a_client_cannot_bring_a_second_address_a_server_could_not_read() {
        let (mut ctl, dc) = hq("client", "second_address = \"2001:db8::1\"\n");
        let own = ctl.config.as_ref().unwrap().self_id();
        let office = Identity::from_secret([8; 32]).id();
        let mut ours = ctl.config.clone().unwrap().network;
        ours.sites.push(config::Site {
            id: office,
            uplink: Some(own),
            ..config::Site::new("office", IpAddr::from([192, 0, 2, 8]))
        });
        let mut theirs = wanderlan_core::view::view_for(&ours, office);
        theirs.site_mut(office).unwrap().second_address = Some("2001:db8::8".parse().unwrap());
        assert!(theirs.site(dc).is_none());
        assert_eq!(ctl.second_unread_from(&ours, &theirs), None);
        // dc reads nothing of the network already, for the address of hq:
        // this one makes it no worse.
        ctl.runtime
            .peer_versions
            .insert(dc, "1.5.2 (abc1234)".into());
        assert_eq!(ctl.second_unread_from(&ours, &theirs), None);
        ours.site_mut(own).unwrap().second_address = None;
        let why = ctl.second_unread_from(&ours, &theirs).unwrap();
        assert!(
            why.contains("\"office\" has a second address then, and \"dc\" runs wanderlan 1.5.2"),
            "{why}"
        );
    }
}
