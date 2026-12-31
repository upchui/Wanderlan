//! Configuration: `network.toml` (shared by all sites) and `local.toml`.
//!
//! Loading happens in two steps: [`parse_network`]/[`parse_local`] turn the TOML
//! text into the typed model (reporting syntax and type errors with line
//! numbers), then [`validate`] checks the semantic rules. [`load`] combines
//! both and attaches line numbers to all diagnostics.

mod box_interface;
mod check_gateway;
mod diag;
mod guards;
mod lanes;
mod limits;
mod model;
mod raw;
mod render;
pub mod settings;
mod spantree;
mod stop;
mod strict;
mod validate;
mod vlan;

pub use box_interface::*;
pub use check_gateway::{CheckGateway, Gateway};
pub use diag::{ConfigFile, Diagnostic, FieldPath, LineIndex, Severity, SpanMap, has_errors};
pub use guards::{
    AskPublicAddress, LoopLimit, LoopReturn, PathGuard, RelayFreshStart, RelayMacCheck, RelayShare,
    UserGuard,
};
pub use lanes::{
    LANE_GAIN, LANE_GAIN_MAX, LANE_GAIN_MIN, LaneAuto, LaneFrom, LaneKey, LaneRetest, LaneSettings,
    LaneStart,
};
pub use limits::{Limits, MAX_ENTRIES, MAX_SITES};
pub use model::*;
pub use raw::{
    ParsedLocal, ParsedNetwork, Unreadable, local_uses_names, parse_local, parse_network,
    parse_network_in, parse_received,
};
pub use render::{fingerprint, local_fingerprint, render_local, render_network, unified_diff};
pub use spantree::SpanningTree;
pub use stop::FastStop;
pub use strict::{BreakoutKeep, CheckPace, OwnOutage, OwnPace};
pub use validate::{
    COMMIT_TIMEOUT_RANGE, IFNAME_MAX, MSS_MAX, MSS_MIN, PROBE_INTERVAL_MIN, address_error,
    bridge_name_error, control_port_clash, family_name, ifname_error, site_name_error, validate,
};
pub use vlan::{NATIVE_VID, VID_MAX, VID_MIN, VlanSet, VlanSetError};

/// A complete, valid configuration of a configured site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// The shared network configuration.
    pub network: Network,
    /// The local configuration; `self_id` and `trunk` are guaranteed set.
    pub local: Local,
}

impl Config {
    /// Identity of the local site.
    pub fn self_id(&self) -> crate::identity::SiteId {
        self.local
            .self_id
            .unwrap_or_else(|| crate::identity::SiteId::provisional(""))
    }

    /// Name of the local site.
    pub fn self_name(&self) -> &str {
        self.self_site().map_or("", |s| s.name.as_str())
    }

    /// The local site entry.
    pub fn self_site(&self) -> Option<&Site> {
        self.network.site(self.self_id())
    }

    /// Time to confirm a change here: this site's, or the network's.
    pub fn commit_timeout(&self) -> std::time::Duration {
        self.local
            .commit_timeout
            .unwrap_or(self.network.commit_timeout)
    }

    /// Time a join has at the inviting and at the joining site, until the
    /// other one confirms it: like a change, but never less than
    /// [`JOIN_TIMEOUT_MIN`].
    pub fn join_timeout(&self) -> std::time::Duration {
        self.commit_timeout().max(JOIN_TIMEOUT_MIN)
    }

    /// How often this site measures the path MTU.
    pub fn mtu_probe_interval(&self) -> std::time::Duration {
        self.local
            .mtu_probe_interval
            .unwrap_or(self.network.mtu_probe_interval)
    }

    /// The fixed TCP MSS of this site, if any.
    pub fn mss(&self) -> Option<u16> {
        self.local.mss.or(self.network.mss)
    }

    /// The control port of this site.
    pub fn control_port(&self) -> u16 {
        self.network.control_port_of(self.self_id())
    }

    /// The tunnel port of this site.
    pub fn tunnel_port(&self) -> u16 {
        self.network.tunnel_port_of(self.self_id())
    }

    /// The ports this site needs on its box now: nothing else of it stays
    /// there. Its control port, its tunnel port and the one above (a tunnel
    /// through NAT has it in the range of its source ports), and for its
    /// encrypted tunnels those of WireGuard, of the VXLAN inside it and of
    /// the lanes one of them may have here.
    pub fn ports_needed(&self) -> Vec<u16> {
        let me = self.self_id();
        let lanes = crate::topology::tunnels_for(&self.network, me)
            .iter()
            .map(|t| t.peer.id)
            .filter(|peer| self.network.tunnel_encrypted(me, *peer))
            .map(|peer| self.local.lanes(peer).unwrap_or(crate::lanes::LANES_REST))
            .max();
        ports_for(self.control_port(), self.tunnel_port())
            .filter(|(what, _)| match what {
                PortUse::Control | PortUse::Tunnel | PortUse::Wireguard => true,
                PortUse::Inner => lanes.is_some(),
                PortUse::Lane(lane) => lanes.is_some_and(|n| *lane < n),
            })
            .map(|(_, port)| port)
            .collect()
    }

    /// Name of the main trunk port.
    pub fn trunk(&self) -> &str {
        self.local.main_trunk().unwrap_or_default()
    }

    /// The trunk ports of the tunnel to `peer`.
    pub fn trunk_ports_for(&self, peer: crate::identity::SiteId) -> &[String] {
        self.local.trunk_ports_for(peer)
    }

    /// The trunk of the tunnel to `peer` (its own, or the default trunk).
    pub fn trunk_for(&self, peer: crate::identity::SiteId) -> &str {
        self.local.trunk_for(peer).unwrap_or_default()
    }

    /// Where this box sends to `peer`: the address set here
    /// (`[tunnels."<id>"] address`, e.g. the public address of a router in
    /// front of it that forwards its ports), else its address in the
    /// network. One set for a client of this site or of another family is
    /// not used ([`Local::reach_set`]; the validation warns).
    pub fn reach(&self, peer: &Site) -> std::net::IpAddr {
        let home = self.home_of(peer);
        self.local.reach_set(peer, home).unwrap_or(home)
    }

    /// The address of `peer` in the network for this box: the one its tunnel
    /// with this site ends at ([`Site::address_toward`]).
    pub fn home_of(&self, peer: &Site) -> std::net::IpAddr {
        self.self_site()
            .map_or(peer.address, |me| peer.address_toward(me))
    }

    /// The address of this site for `peer`: the one its tunnel with it ends
    /// at here.
    pub fn own_toward(&self, peer: &Site) -> Option<std::net::IpAddr> {
        Some(self.self_site()?.address_toward(peer))
    }
}

/// What was found on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Loaded {
    /// `local.toml` has no `self` yet: the site waits for the setup wizard.
    Unconfigured {
        /// Local settings found so far.
        local: Local,
        /// A network, if `network.toml` already contains one.
        network: Option<Network>,
    },
    /// A complete, valid configuration.
    Configured(Config),
}

/// Successful load result with non-fatal warnings.
#[derive(Debug, Clone)]
pub struct LoadOutcome {
    /// The loaded configuration.
    pub loaded: Loaded,
    /// Warnings with line numbers.
    pub warnings: Vec<Diagnostic>,
}

/// Parses and validates both files. On failure, returns all diagnostics
/// (errors and warnings) with line numbers.
pub fn load(network_text: &str, local_text: &str) -> Result<LoadOutcome, Vec<Diagnostic>> {
    let parsed_network = parse_network(network_text);
    let parsed_local = parse_local(
        local_text,
        parsed_network
            .as_ref()
            .ok()
            .and_then(|p| p.network.as_ref()),
    );
    let (parsed_network, parsed_local) = match (parsed_network, parsed_local) {
        (Ok(m), Ok(l)) => (m, l),
        (m, l) => {
            let mut diags = Vec::new();
            if let Err(e) = m {
                diags.extend(e);
            }
            if let Err(e) = l {
                diags.extend(e);
            }
            return Err(diags);
        }
    };

    let mut local = parsed_local.local;
    // A site without a box renamed by hand: what this site says about it
    // follows its placeholder (all at once, like in the network).
    for (i, (old, _)) in parsed_network.rekeyed.iter().enumerate() {
        local.rekey(
            *old,
            crate::identity::SiteId::provisional(&format!("\0{i}")),
        );
    }
    for (i, (_, new)) in parsed_network.rekeyed.iter().enumerate() {
        local.rekey(
            crate::identity::SiteId::provisional(&format!("\0{i}")),
            *new,
        );
    }
    let mut diags = match (&parsed_network.network, local.is_configured()) {
        (None, false) => Vec::new(),
        (None, true) => vec![Diagnostic::error(
            ConfigFile::Network,
            FieldPath::root(),
            "network.toml contains no network configuration, but local.toml sets `self`",
        )],
        (Some(network), _) => validate(network, Some(&local)),
    };
    diags.extend(parsed_network.warnings.iter().cloned());
    parsed_network.spans.locate(ConfigFile::Network, &mut diags);
    parsed_local.spans.locate(ConfigFile::Local, &mut diags);

    if has_errors(&diags) {
        return Err(diags);
    }
    let loaded = match (parsed_network.network, local.is_configured()) {
        (Some(network), true) => Loaded::Configured(Config { network, local }),
        (network, _) => Loaded::Unconfigured { local, network },
    };
    Ok(LoadOutcome {
        loaded,
        warnings: diags,
    })
}

/// A new network with this site as its only one (a server): `name` at
/// `address` in the transport network, the VLANs `vlans`, the trunk port
/// `trunk`. The site is known by its name until the daemon gives it the
/// identity of the box. The first error if it is not valid.
pub fn new_network(
    name: &str,
    address: std::net::IpAddr,
    vlans: VlanSet,
    trunk: &str,
) -> Result<Config, String> {
    let mut network = Network::new(vlans);
    let site = Site::new(name.trim(), address);
    let id = site.id;
    network.sites.push(site);
    let local = Local {
        self_id: Some(id),
        trunk: vec![trunk.to_string()],
        ..Default::default()
    };
    if let Some(e) = validate(&network, Some(&local))
        .into_iter()
        .find(Diagnostic::is_error)
    {
        return Err(e.message);
    }
    Ok(Config { network, local })
}

/// Validates a `network.toml` text on its own, optionally together with a
/// `local.toml` text. Returns all diagnostics with line numbers; the
/// configuration is valid if none of them is an error.
pub fn check(network_text: &str, local_text: Option<&str>) -> Vec<Diagnostic> {
    match local_text {
        Some(local_text) => match load(network_text, local_text) {
            Ok(outcome) => outcome.warnings,
            Err(diags) => diags,
        },
        None => match parse_network(network_text) {
            Err(diags) => diags,
            Ok(parsed) => match &parsed.network {
                None => vec![Diagnostic::error(
                    ConfigFile::Network,
                    FieldPath::root(),
                    "the file contains no network configuration",
                )],
                Some(network) => {
                    let mut diags = validate(network, None);
                    parsed.spans.locate(ConfigFile::Network, &mut diags);
                    diags.extend(parsed.warnings.iter().cloned());
                    diags
                }
            },
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a site needs its ports for: with encrypted tunnels also the
    /// VXLAN inside WireGuard and the lanes these may have, else not (a
    /// former control port goes on answering there).
    #[test]
    fn a_site_needs_the_ports_of_its_tunnels() {
        let load = |network: &str, local: &str| {
            let network = format!(
                "[network]\nvlans = \"10\"\n\n[site.a]\naddress = \"10.0.0.1\"\ncontrol_port = 51818\n\n[site.b]\naddress = \"10.0.0.2\"\n{network}"
            );
            let local = format!("self = \"a\"\ntrunk = \"eth1\"\n{local}");
            match load(&network, &local).map(|o| o.loaded) {
                Ok(Loaded::Configured(cfg)) => cfg,
                other => panic!("not a configuration: {other:?}"),
            }
        };
        let encrypted = "encrypted_tunnels = [\"a\"]\n";
        let client = "server = \"a\"\nencrypted = true\n";
        let elsewhere = "\n[site.c]\naddress = \"10.0.0.3\"\nencrypted_tunnels = [\"b\"]\n";
        let two_lanes = "\n[tunnels.b]\nlanes = 2\n";
        let six_lanes = "\n[tunnels.b]\nlanes = 6\n";
        // Its tunnel port is 51819, WireGuard's 51820, the one inside it
        // 51821, those of its lanes 51822 to 51824.
        for (network, local, last) in [
            ("", "", 51820),
            (encrypted, "", 51824),
            (client, "", 51824),
            (encrypted, two_lanes, 51822),
            (elsewhere, "", 51820),
        ] {
            let needed: Vec<u16> = (51818..=last).collect();
            assert_eq!(
                load(network, local).ports_needed(),
                needed,
                "{network}{local}"
            );
        }
        // Lanes 5 and 6 have ports in a block further up.
        let needed = load(encrypted, six_lanes).ports_needed();
        let block = crate::config::lane_port_for(51819, 4).unwrap();
        assert!(needed.starts_with(&[51818, 51819, 51820, 51821, 51822, 51823, 51824]));
        assert_eq!(needed[7..], [block, block + 1]);
    }
}
