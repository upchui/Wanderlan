//! What a network does for its box interfaces ([`crate::boxif`]): which of
//! its tunnels pass packets now, the addresses a breakout keeps off, the
//! random MAC addresses, and what the API asks.

use wanderlan_core::boxif::random_mac;
use wanderlan_core::boxif::status::BoxInterfaceStatus;

use super::*;

/// How long after a handshake the peer of an encrypted tunnel counts as
/// there: a WireGuard session lives no longer, and one in use is renewed
/// before.
const SESSION: Duration = Duration::from_secs(180);

/// Draws the MAC addresses of the box interfaces that ask for a random one
/// and have none. They go into `local.toml` with the rest of `cfg`, so each
/// is drawn once.
pub(super) fn draw_macs(cfg: &mut Config) {
    let mut local = cfg.local.clone();
    let mut failed = None;
    let drawn = local.draw_macs(|| {
        random_mac(|| {
            crate::random::bytes().unwrap_or_else(|e| {
                failed = Some(e);
                [0; 6]
            })
        })
    });
    match failed {
        Some(e) => warn!("No random MAC address for the box interfaces: {e:#}"),
        None if drawn => cfg.local = local,
        None => {}
    }
}

impl Controller {
    /// The name of this network as the box interfaces have it.
    fn box_network(&self) -> Option<&str> {
        (self.network != api::DEFAULT_NETWORK).then_some(self.network.as_str())
    }

    /// The box interfaces of this network, for the status.
    pub(super) fn box_status(&self) -> Vec<BoxInterfaceStatus> {
        self.host.boxes.status(self.box_network())
    }

    /// The public addresses the box has in VLANs of its networks: no
    /// breakout takes what goes there.
    pub(super) fn refresh_box_addresses(&mut self) {
        self.runtime.box_addresses = self
            .host
            .boxes
            .addresses()
            .into_iter()
            .filter(|a| wanderlan_core::breakout::is_public(*a))
            .collect();
    }

    /// Which tunnels pass packets now ([`Runtime::carrying`]), looked at
    /// every [`WG_WATCH_EVERY`] while this site has box interfaces. A change
    /// makes a reconcile: the box interfaces hear it with that.
    pub(super) async fn refresh_carrying(&mut self) {
        let now = Instant::now();
        if now < self.carrying_next {
            return;
        }
        self.carrying_next = now + WG_WATCH_EVERY;
        let Some(cfg) = self
            .config
            .as_ref()
            .filter(|c| c.local.box_interfaces().next().is_some())
        else {
            self.runtime.carrying.clear();
            return;
        };
        let Some(desired) = self.derived().desired else {
            return;
        };
        let spec = desired.wireguard.first();
        let device = match spec {
            None => None,
            Some(spec) => {
                // (Not read: as it was, the next look is soon.)
                let Ok((links, _)) = self.links_watched(KERNEL_TTL).await else {
                    return;
                };
                match links.iter().find(|l| l.name == spec.name) {
                    None => None,
                    Some(link) => match self.sys.wireguard(link.index).await {
                        Ok(device) => device,
                        Err(e) => {
                            debug!("{e}");
                            return;
                        }
                    },
                }
            }
        };
        let shook_hands = |peer: SiteId| {
            let key = &spec?.peer(peer)?.set.public_key;
            let at = device.as_ref()?.peer(key)?.handshake?;
            // (A wall clock stepped back: just now.)
            Some(at.elapsed().unwrap_or_default() < SESSION)
        };
        let probes = self.probes.read().map(|t| t.clone()).unwrap_or_default();
        let carrying: BTreeSet<SiteId> = desired
            .tunnels
            .iter()
            .filter(|t| t.enabled)
            .map(|t| t.peer)
            .filter(|peer| probes.get(peer).is_some_and(|p| p.reachable))
            .filter(|peer| {
                !cfg.network.tunnel_encrypted(cfg.self_id(), *peer)
                    || shook_hands(*peer).unwrap_or(false)
            })
            .collect();
        if carrying != self.runtime.carrying {
            self.runtime.carrying = carrying;
            self.reconcile().await;
        }
    }

    /// A box interface asks for its address now.
    pub(super) fn renew_box_interface(
        &self,
        params: &api::BoxInterfaceParams,
    ) -> Result<Done, ApiError> {
        let own = self.box_status();
        let Some(found) = own.iter().find(|i| i.name == params.name) else {
            return Err(ApiError::new(format!(
                "there is no box interface {}",
                params.name
            )));
        };
        if self.host.boxes.renew(&found.name) {
            return Ok(Done {});
        }
        Err(ApiError::new(match &found.reason {
            Some(why) if found.state == wanderlan_core::boxif::status::BoxHealth::Idle => {
                format!("{} is not there: {why}", found.name)
            }
            _ => format!(
                "{} asks nobody for its address: it was entered",
                found.name
            ),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wanderlan_core::config::BoxMac;

    #[test]
    fn a_random_mac_is_drawn_once() {
        let network = r#"
[network]
vlans = "10"
[site.hq]
address = "203.0.113.1"
[site.home]
address = "203.0.113.2"
"#;
        let local = "self = \"home\"\ntrunk = \"eth1\"\n[interfaces.10]\nmac = \"random\"\n";
        let Loaded::Configured(mut cfg) = config::load(network, local).unwrap().loaded else {
            panic!()
        };
        draw_macs(&mut cfg);
        let BoxMac::Random(Some(mac)) = cfg.local.interfaces[&10].mac else {
            panic!("none drawn")
        };
        assert_eq!(mac[0] & 0x03, 0x02, "locally administered, unicast");
        draw_macs(&mut cfg);
        assert_eq!(cfg.local.interfaces[&10].mac, BoxMac::Random(Some(mac)));
    }
}
