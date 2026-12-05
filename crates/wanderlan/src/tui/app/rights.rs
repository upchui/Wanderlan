//! Who may change what (see [`policy`]), and the sites as they run.

use wanderlan_core::identity::SiteId;
use wanderlan_core::policy;

use super::*;

impl App {
    /// The site that manages this one, if this site is restricted: then it
    /// may not change VLAN rules (see [`policy`]).
    pub fn restricted_by(&self) -> Option<String> {
        let running = self.running.as_ref()?;
        let me = running.local.self_id?;
        let network = running.network.as_ref()?;
        policy::restricted_by(network, me).map(|m| network.label(m))
    }

    /// This site, as it runs.
    pub(super) fn me(&self) -> Option<SiteId> {
        self.running.as_ref()?.local.self_id
    }

    /// True if this site may change `site` (as it runs).
    pub fn may_change_quietly(&self, site: SiteId) -> bool {
        let Some(running) = self.running.as_ref().and_then(|r| r.network.as_ref()) else {
            return true;
        };
        let Some(me) = self.me() else {
            return true;
        };
        match self.running_entry(site) {
            Some(entry) => policy::may_change(running, entry, me),
            // New in the draft.
            None => true,
        }
    }

    /// The entry of `site` as it runs.
    /// The tag of the network in interface names.
    pub(super) fn tag(&self) -> char {
        self.status
            .as_ref()
            .map_or(wanderlan_core::topology::DEFAULT_TAG, |s| s.tag)
    }

    pub(super) fn running_entry(&self, site: SiteId) -> Option<&wanderlan_core::config::Site> {
        self.running.as_ref()?.network.as_ref()?.site(site)
    }

    /// How a site of the draft is called where it runs: its peer row and
    /// the status have that name (another one while the draft renames it).
    pub fn running_name(&self, site: SiteId) -> String {
        match (
            self.running.as_ref().and_then(|r| r.network.as_ref()),
            self.draft.as_ref(),
        ) {
            (Some(running), _) if running.site(site).is_some() => running.label(site),
            (_, Some(d)) => d.network.label(site),
            _ => site.fingerprint(),
        }
    }

    /// The site of the draft that runs as `running` (a name of the status).
    pub(super) fn draft_site(&self, running: &str) -> Option<SiteId> {
        self.running
            .as_ref()
            .and_then(|r| r.network.as_ref())
            .and_then(|n| n.find(running).ok())
            .map(|s| s.id)
            .or_else(|| {
                self.draft
                    .as_ref()
                    .and_then(|d| d.network.find(running).ok())
                    .map(|s| s.id)
            })
    }

    pub(super) fn may_change(&mut self, site: SiteId) -> bool {
        self.allowed(site, false)
    }

    /// True if this box has a tunnel to `site` (in the draft).
    pub fn has_tunnel_to(&self, site: SiteId) -> bool {
        self.draft.as_ref().is_some_and(|d| {
            d.local.self_id.is_some_and(|me| {
                wanderlan_core::topology::tunnels_for(&d.network, me)
                    .iter()
                    .any(|t| t.peer.id == site)
            })
        })
    }

    /// True if this site may change anything of `site` the site form
    /// offers: its tunnel, where it is, or how the tunnel from here to it
    /// runs (a setting of this box, always); otherwise says why not.
    pub(super) fn may_edit(&mut self, site: SiteId) -> bool {
        if self.has_tunnel_to(site) {
            return true;
        }
        let manages = self
            .running
            .as_ref()
            .and_then(|r| r.network.as_ref())
            .zip(self.running_entry(site))
            .zip(self.me())
            .is_some_and(|((n, entry), me)| policy::may_manage(n, entry, me));
        manages || self.may_change(site)
    }

    /// True if this site may remove `site` (or change where it is): its
    /// server; otherwise says why not.
    pub(super) fn may_manage(&mut self, site: SiteId) -> bool {
        self.allowed(site, true)
    }

    /// True if this site may change the tunnel of `site` (`manage`: where
    /// it is, or remove it) in the running network; otherwise says why not.
    fn allowed(&mut self, site: SiteId, manage: bool) -> bool {
        let Some(running) = self.running.as_ref().and_then(|r| r.network.as_ref()) else {
            return true;
        };
        let Some(entry) = self.running_entry(site) else {
            return true;
        };
        let Some(me) = self.me() else {
            return true;
        };
        let text = if manage {
            if policy::may_manage(running, entry, me) {
                return true;
            }
            policy::why_not_manage(running, entry, me, "remove")
        } else {
            if policy::may_change(running, entry, me) {
                return true;
            }
            policy::why_not(running, entry, me, "change")
        };
        self.say(MessageKind::Error, text);
        false
    }

    /// True if this site may change the VLANs of the tunnel between `a` and
    /// `b`; otherwise says why not.
    pub(super) fn may_change_tunnel(&mut self, a: SiteId, b: SiteId) -> bool {
        let Some(running) = self.running.as_ref() else {
            return true;
        };
        let (Some(network), Some(me)) = (running.network.as_ref(), running.local.self_id) else {
            return true;
        };
        if policy::may_change_tunnel(network, a, b, me) {
            return true;
        }
        let text = policy::why_not_tunnel(network, a, b, me);
        self.say(MessageKind::Error, text);
        false
    }

    /// True if this site may switch the encryption of the tunnel between
    /// `a` and `b` (whoever may change the tunnel); otherwise says why not
    /// unless `quiet`.
    pub(super) fn may_encrypt(&mut self, a: SiteId, b: SiteId, quiet: bool) -> bool {
        let Some(running) = self.running.as_ref() else {
            return true;
        };
        let (Some(network), Some(me)) = (running.network.as_ref(), running.local.self_id) else {
            return true;
        };
        if policy::may_change_tunnel(network, a, b, me) {
            return true;
        }
        if !quiet {
            let text = policy::why_not_encrypt(network, a, b, me);
            self.say(MessageKind::Error, text);
        }
        false
    }

    /// True if this site may change the VLANs of the network; otherwise
    /// says why not.
    pub(super) fn may_change_network_vlans(&mut self) -> bool {
        let Some(running) = self.running.as_ref() else {
            return true;
        };
        let (Some(network), Some(me)) = (running.network.as_ref(), running.local.self_id) else {
            return true;
        };
        if policy::may_change_network_vlans(network, me) {
            return true;
        }
        let text = policy::why_not_network(network, me);
        self.say(MessageKind::Error, text);
        false
    }

    /// True if this site may rename `site`; otherwise says why not.
    pub(super) fn may_rename(&mut self, site: SiteId) -> bool {
        let Some(running) = self.running.as_ref().and_then(|r| r.network.as_ref()) else {
            return true;
        };
        if running.site(site).is_none() {
            return true;
        }
        let Some(me) = self.me() else {
            return true;
        };
        if policy::may_rename(running, site, me) {
            return true;
        }
        let text = policy::why_not_rename(running, site, me);
        self.say(MessageKind::Error, text);
        false
    }
}
