//! How large a network may be that another site sends.
//!
//! No check of [`super::validate`]: a site whose own files do not pass that
//! has no bridge and no tunnels, so what it has already, however large, must
//! stay usable. Only what newly comes in is refused.

use super::model::Network;

/// The most sites a network that comes from another site may have. What a
/// site does with a network (the checks, the merge of the view of a client,
/// the signatures) is done in seconds for that many on a small box, and no
/// real network comes near: the networks that sites exchange have at most
/// 1 MiB, with the signatures some 600 sites, and the bridge of a server
/// takes 1024 ports.
pub const MAX_SITES: usize = 1000;

/// The most VLAN mappings, tunnel limits, encrypted tunnels and port
/// forwards together that a network from another site may have: ten for
/// each of the most sites.
pub const MAX_ENTRIES: usize = 10 * MAX_SITES;

/// The size up to which this site takes a network from another site.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    sites: usize,
    entries: usize,
}

impl Limits {
    /// For a site that has the network `own`: [`MAX_SITES`] and
    /// [`MAX_ENTRIES`], or as much as `own` has (made before there were
    /// limits, it goes on as it is).
    pub fn for_site_with(own: Option<&Network>) -> Self {
        Self {
            sites: MAX_SITES.max(own.map_or(0, |n| n.sites.len())),
            entries: MAX_ENTRIES.max(own.map_or(0, entries)),
        }
    }

    /// Why `network` is too large, if it is.
    pub fn check(self, network: &Network) -> Result<(), String> {
        self.check_counts(network.sites.len(), entries(network))
    }

    /// [`Self::check`] for a network with that many sites and entries.
    pub(super) fn check_counts(self, sites: usize, entries: usize) -> Result<(), String> {
        if sites > self.sites {
            return Err(format!(
                "the network has {sites} sites, more than the {} that sites take from each other",
                self.sites
            ));
        }
        if entries > self.entries {
            return Err(format!(
                "the network has {entries} VLAN mappings, tunnel limits, encrypted tunnels and port forwards, more than the {} that sites take from each other",
                self.entries
            ));
        }
        Ok(())
    }
}

/// What [`MAX_ENTRIES`] counts.
fn entries(network: &Network) -> usize {
    network.maps.len() + network.tunnels.len() + network.encrypted.len() + forwards(network)
}

/// The port forwards of all sites.
pub(super) fn forwards(network: &Network) -> usize {
    network.sites.iter().map(|s| s.forward.len()).sum()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{
        Loaded, Site, Unreadable, VlanSet, load, parse_network, parse_received, render_network,
    };
    use crate::identity::SiteId;

    /// A server with `clients` clients.
    fn network(clients: u32) -> Network {
        let mut network = Network::new(VlanSet::from_range(10, 20));
        let first = std::net::Ipv4Addr::new(172, 16, 0, 1);
        network.sites.push(Site::new("hq", first));
        for i in 1..=clients {
            network.sites.push(Site {
                uplink: Some(SiteId::provisional("hq")),
                ..Site::new(
                    &format!("s{i}"),
                    std::net::Ipv4Addr::from_bits(first.to_bits() + i),
                )
            });
        }
        network
    }

    fn received(text: &str, own: Option<&Network>) -> Result<usize, Unreadable> {
        parse_received(text, None, Limits::for_site_with(own))
            .map(|p| p.network.map_or(0, |n| n.sites.len()))
    }

    #[test]
    fn a_network_from_another_site_has_a_largest_size() {
        let largest = render_network(&network(999));
        assert_eq!(received(&largest, None).unwrap(), 1000);
        let larger = render_network(&network(1000));
        let error = received(&larger, None).unwrap_err();
        assert!(matches!(error, Unreadable::TooLarge(_)), "{error:?}");
        assert_eq!(
            error.to_string(),
            "the network has 1001 sites, more than the 1000 that sites take from each other"
        );
        // A site whose own network is larger takes one as large.
        assert_eq!(received(&larger, Some(&network(1000))).unwrap(), 1001);
        assert_eq!(received(&larger, Some(&network(1500))).unwrap(), 1001);
        assert!(received(&larger, Some(&network(999))).is_err());
        assert!(received(&render_network(&network(1501)), Some(&network(1500))).is_err());
    }

    #[test]
    fn the_rest_of_a_network_has_a_largest_size_too() {
        let limits: String = (0..10_001)
            .map(|i| format!("\"s{i}\" = \"10\", "))
            .collect();
        let others: String = (0..10_001).map(|i| format!("\"s{i}\", ")).collect();
        let old: String = (0..10_001)
            .map(|i| format!("[[tunnel]]\nbetween = [\"hq\", \"s{i}\"]\nvlans = \"10\"\n"))
            .collect();
        let forward = "{ vlan = 10, proto = \"tcp\", port = 80, to = \"10.0.0.9\" }, ";
        let site = "[network]\nvlans = \"10\"\n[site.hq]\naddress = \"10.0.0.1\"\n";
        for text in [
            format!("{site}tunnel_vlans = {{ {limits} }}\n"),
            format!("{site}encrypted_tunnels = [{others}]\n"),
            format!("{site}forward = [{}]\n", forward.repeat(10_001)),
            format!(
                "[network]\nvlans = \"10\"\n[[site]]\nname = \"hq\"\naddress = \"10.0.0.1\"\n{old}"
            ),
        ] {
            let error = received(&text, None).unwrap_err();
            assert!(
                error.to_string().contains("more than the 10000"),
                "{error}: {}",
                &text[..120]
            );
        }
    }

    #[test]
    fn an_error_of_the_text_is_told_as_one() {
        let error = received("[network]\nvlans = 5.5\n", None).unwrap_err();
        assert!(matches!(error, Unreadable::Invalid(_)), "{error:?}");
        assert!(
            error.to_string().starts_with("it cannot be read: "),
            "{error}"
        );
    }

    #[test]
    fn the_files_of_a_site_may_hold_more() {
        let text = render_network(&network(1500));
        assert!(parse_network(&text).is_ok());
        let loaded = load(&text, "self = \"hq\"\ntrunk = \"eth0\"\n")
            .unwrap()
            .loaded;
        let Loaded::Configured(cfg) = loaded else {
            panic!("{loaded:?}")
        };
        assert_eq!(cfg.network.sites.len(), 1501);
        // What its clients send goes on as before.
        let client = SiteId::provisional("s7");
        let mut view = crate::view::view_for(&cfg.network, client);
        view.revision += 1;
        if let Some(site) = view.site_mut(client) {
            site.online = false;
        }
        let merged = crate::view::merge(&cfg.network, &view, client).map(|m| m.network);
        assert_eq!(merged.map(|n| n.sites.len()), Ok(1501));
    }
}
