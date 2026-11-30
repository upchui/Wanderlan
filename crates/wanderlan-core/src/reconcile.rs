//! Reconciliation: compare the desired with the actual state and change only
//! what differs.
//!
//! [`plan`] is a pure function from a snapshot of the system to a list of
//! [`Change`]s. [`reconcile`] repeats observe → plan → apply until nothing is
//! left to do, so changes that depend on each other (create a port, then add
//! its VLANs) converge in a few rounds. Applying the same configuration again
//! plans no changes at all.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::SocketAddrV4;

use crate::breakout::{PORT_PREFIX, ROUTER_PREFIX, is_breakout_name, is_port_name};
use crate::config::VlanSet;
use crate::desired::{Desired, OWNER_ALIAS, TUNNEL_MTU};
use crate::sys::breakout::{BreakoutSpec, BreakoutState};
use crate::sys::nft::{DhcpRule, MssRule, NftState, SplitRule, VlanRule};
use crate::sys::nft_ip::{LearnState, LearnTable};
use crate::sys::tc::{IfTc, TcRule};
use crate::sys::{
    BridgeOptions, LinkKind, LinkState, LinkUpdate, PortVlans, SysError, System, VlanFlags,
    VxlanParams,
};
use crate::topology::{LEGACY_TUNNEL_PREFIX, is_tunnel_name};

/// Maximum number of observe/plan/apply rounds before giving up.
pub const MAX_ROUNDS: usize = 6;

/// A snapshot of the parts of the system wanderlan looks at.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Actual {
    /// All links by name.
    pub links: BTreeMap<String, LinkState>,
    /// VLAN entries by link index.
    pub vlans: BTreeMap<u32, PortVlans>,
    /// tc state of the links with a clsact qdisc, by index.
    pub tc: BTreeMap<u32, IfTc>,
    /// The nftables rules, `None` if the table does not exist.
    pub nft: Option<NftState>,
    /// The kernel can count traffic per VLAN and port.
    pub vlan_stats_supported: bool,
    /// The kernel has no tc action `vlan`: the VLAN translation of the
    /// trunks goes into nftables (see [`crate::sys::nft::VlanRule`]).
    pub vlan_in_nft: bool,
    /// Neither tc nor nftables translate VLANs: the mappings are VLAN
    /// interfaces, the drops of the trunks are in nftables.
    pub vlan_by_subif: bool,
    /// nftables has no bridge meta (`meta ibrname`): the tables of the
    /// breakout name the trunk ports.
    pub no_bridge_meta: bool,
    /// Why the nftables rules could not be read (e.g. no `nft`).
    pub nft_error: Option<String>,
    /// Where the tunnel interfaces send to, by name.
    pub remotes: BTreeMap<String, SocketAddrV4>,
    /// The table `ip wanderlan`, `None` if it does not exist.
    pub learn: Option<LearnState>,
    /// Why the table `ip wanderlan` could not be read.
    pub nat_error: Option<String>,
    /// The kernel parts of the breakouts (without their veth pairs).
    pub breakout: BreakoutState,
    /// Why they could not be read.
    pub breakout_error: Option<String>,
    /// Why this kernel cannot split packets itself (see
    /// [`crate::sys::frag`]): the tunnel packets are fragmented outside.
    pub frag_unavailable: Option<String>,
}

impl Actual {
    /// Reads the current state from the system.
    pub async fn observe<N: System>(net: &N) -> Result<Self, SysError> {
        Self::observe_with(net, None).await
    }

    /// Reads the current state. The kernel parts of the breakouts are read
    /// with `breakout` (the sysctls they set, see
    /// [`Desired::breakout_sysctls`]) or while interfaces of a breakout are
    /// left; a site without one never pays for them.
    pub async fn observe_with<N: System>(
        net: &N,
        breakout: Option<&[String]>,
    ) -> Result<Self, SysError> {
        let links: BTreeMap<String, LinkState> = net
            .links()
            .await?
            .into_iter()
            .map(|l| (l.name.clone(), l))
            .collect();
        // The kernel names the port only where it is not the interface's.
        // A change that did not finish leaves the old address first: it is
        // set anew (which removes the others).
        let mut remotes = BTreeMap::new();
        for l in links.values() {
            if let LinkKind::Vxlan(params) = l.kind
                && let Some((address, port)) = net.tunnel_remote(l.index).await?
            {
                remotes.insert(
                    l.name.clone(),
                    SocketAddrV4::new(address, port.unwrap_or(params.port)),
                );
            }
        }
        let vlans = net.port_vlans().await?;
        let tc = net.tc_state().await?;
        // Without nftables only the MSS clamping is missing (unless the
        // split horizon needs it, see `plan`): the rest still goes on.
        let (nft, nft_error) = match net.nft_state().await {
            Ok(nft) => (nft, None),
            Err(e) => (None, Some(e.to_string())),
        };
        // The table of an earlier run (a restart without teardown) holds the
        // VLAN translation, or it left VLAN interfaces of mappings: tc could
        // not do it then, it cannot now. Not taken out for a round first.
        if !net.vlan_in_nft()
            && !net.vlan_by_subif()
            && (nft.as_ref().is_some_and(|n| !n.vlan.is_empty())
                || links
                    .values()
                    .any(|l| is_owned(l) && crate::desired::is_subif_name(&l.name)))
        {
            net.found_no_tc_vlan();
        }
        let (learn, nat_error) = match net.learn_state().await {
            Ok(learn) => (learn, None),
            Err(e) => (None, Some(e.to_string())),
        };
        let left = links
            .values()
            .any(|l| is_owned(l) && is_breakout_name(&l.name));
        let (breakout, breakout_error) = match breakout {
            Some(sysctls) => net.breakout_state(sysctls).await,
            None if left => net.breakout_state(&[]).await,
            None => Ok(BreakoutState::default()),
        }
        .map_or_else(
            |e| (BreakoutState::default(), Some(e.to_string())),
            |state| (state, None),
        );
        Ok(Self {
            links,
            vlans,
            tc,
            nft,
            vlan_stats_supported: net.vlan_stats_supported(),
            vlan_in_nft: net.vlan_in_nft(),
            vlan_by_subif: net.vlan_by_subif(),
            no_bridge_meta: !net.bridge_meta(),
            nft_error,
            remotes,
            learn,
            nat_error,
            breakout,
            breakout_error,
            frag_unavailable: net.frag_unavailable(),
        })
    }

    fn by_index(&self, index: u32) -> Option<&LinkState> {
        self.links.values().find(|l| l.index == index)
    }

    fn vlans_of(&self, link: &LinkState) -> PortVlans {
        self.vlans.get(&link.index).cloned().unwrap_or_default()
    }
}

/// Returns true if wanderlan created this link.
pub fn is_owned(link: &LinkState) -> bool {
    crate::desired::is_owner_alias(link.alias.as_deref())
}

/// One change to the system.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    /// Create the bridge.
    CreateBridge {
        name: String,
        options: BridgeOptions,
    },
    /// Change bridge options.
    SetBridgeOptions {
        name: String,
        options: BridgeOptions,
    },
    /// Create a tunnel (VXLAN); where it sends to follows (see
    /// [`Change::SetRemote`]).
    CreateTunnel {
        name: String,
        peer: String,
        params: VxlanParams,
        /// Its alias ([`crate::desired::tunnel_alias`]).
        alias: String,
    },
    /// Set the alias of a tunnel: its peer has another name.
    SetAlias { name: String, alias: String },
    /// Set where a tunnel sends to, in place (the port, its VLANs and
    /// counters stay); `None`: nowhere.
    SetRemote {
        name: String,
        remote: Option<SocketAddrV4>,
    },
    /// Write the rules that learn where the clients are.
    SetLearn { table: LearnTable },
    /// Delete the table `ip wanderlan`.
    DeleteLearn,
    /// Create the VLAN interface of a mapped VLAN on a trunk port (without
    /// translation in tc or nftables).
    CreateVlanPort {
        name: String,
        parent: String,
        vid: u16,
    },
    /// Create the veth pair of a breakout.
    CreateVeth {
        router: String,
        port: String,
        mac: [u8; 6],
    },
    /// Put the breakouts whose veth pairs are in place in the kernel (and
    /// remove the rest).
    SetBreakout { specs: Vec<BreakoutSpec> },
    /// Remove everything of the breakouts but their veth pairs.
    DeleteBreakout,
    /// Delete a link created by wanderlan.
    DeleteLink { name: String, reason: String },
    /// Set the MTU of a link.
    SetMtu { name: String, mtu: u32 },
    /// Attach a link to the bridge.
    Attach { name: String, bridge: String },
    /// Take an interface that is no longer a trunk port off our bridge.
    Detach { name: String },
    /// Set split-horizon isolation of a bridge port.
    SetIsolated { name: String, isolated: bool },
    /// Bring a link up or down.
    SetUp {
        name: String,
        up: bool,
        reason: Option<String>,
    },
    /// Add or update VLAN entries of a port.
    AddVlans {
        port: String,
        vlans: Vec<(u16, VlanFlags)>,
    },
    /// Remove VLAN entries from a port.
    DelVlans { port: String, vids: Vec<u16> },
    /// Add a clsact qdisc (VLAN translation, splitting packets).
    AddClsact { dev: String },
    /// Remove the clsact qdisc.
    DelClsact { dev: String },
    /// Add a VLAN translation rule.
    AddTcRule { dev: String, rule: TcRule },
    /// Remove a VLAN translation rule.
    DelTcRule { dev: String, rule: TcRule },
    /// Split IPv4 packets larger than `limit` bytes leaving by tunnel
    /// interface `dev` (see [`crate::sys::frag`]).
    SetFrag { dev: String, limit: u16 },
    /// No longer split them.
    DelFrag { dev: String },
    /// Replace the rules of the nftables table `bridge wanderlan`: MSS
    /// clamping, split horizon, broadcast DHCP replies and (without the tc
    /// action `vlan`) the VLAN translation.
    SetNft {
        mss: BTreeSet<MssRule>,
        split: BTreeSet<SplitRule>,
        dhcp: BTreeSet<DhcpRule>,
        vlan: BTreeSet<VlanRule>,
    },
    /// Delete the nftables table.
    DeleteNftTable,
}

fn vid_list(vids: impl IntoIterator<Item = u16>) -> String {
    let mut set = VlanSet::new();
    for v in vids {
        // VLAN IDs in the system are always valid, insertion cannot fail.
        let _ = set.insert_checked(i64::from(v));
    }
    set.to_string()
}

impl fmt::Display for Change {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CreateBridge { name, options } => write!(
                f,
                "Creating bridge {name} with VLAN filtering, STP off and no default VLAN{}",
                if options.vlan_stats {
                    ", counting the traffic per VLAN"
                } else {
                    ""
                }
            ),
            Self::SetBridgeOptions { name, options } => write!(
                f,
                "Setting bridge {name} options (VLAN filtering {}, STP {}, default VLAN {})",
                on_off(options.vlan_filtering),
                on_off(options.stp),
                options.default_pvid
            ),
            Self::SetAlias { name, alias } => write!(f, "Labelling {name} \"{alias}\""),
            Self::CreateTunnel {
                name, peer, params, ..
            } => write!(
                f,
                "Creating VXLAN tunnel {name} to site \"{peer}\" (VNI {}, UDP {}, {})",
                params.vni,
                params.port,
                match params.source_port {
                    Some(_) => "through NAT",
                    None => "direct",
                }
            ),
            Self::SetRemote {
                name,
                remote: Some(remote),
            } => write!(f, "Tunnel {name} sends to {remote}"),
            Self::SetRemote { name, remote: None } => {
                write!(f, "Tunnel {name} sends nowhere until its client is seen")
            }
            Self::DeleteLink { name, reason } => write!(f, "Deleting interface {name} ({reason})"),
            Self::SetMtu { name, mtu } => write!(f, "Setting MTU of {name} to {mtu}"),
            Self::Attach { name, bridge } => write!(f, "Attaching {name} to bridge {bridge}"),
            Self::Detach { name } => {
                write!(f, "Taking {name} off its bridge (no longer a trunk port)")
            }
            Self::SetIsolated {
                name,
                isolated: true,
            } => write!(
                f,
                "Isolating port {name} (split horizon: frames from one tunnel never enter another)"
            ),
            Self::SetIsolated {
                name,
                isolated: false,
            } => {
                write!(f, "Removing isolation from port {name}")
            }
            Self::SetUp { name, up, reason } => {
                write!(f, "Bringing {name} {}", if *up { "up" } else { "down" })?;
                if let Some(reason) = reason {
                    write!(f, " ({reason})")?;
                }
                Ok(())
            }
            Self::AddVlans { port, vlans } => {
                let mut by_flags: BTreeMap<VlanFlags, Vec<u16>> = BTreeMap::new();
                for (vid, flags) in vlans {
                    by_flags.entry(*flags).or_default().push(*vid);
                }
                let parts: Vec<String> = by_flags
                    .into_iter()
                    .map(|(flags, vids)| format!("{} ({flags})", vid_list(vids)))
                    .collect();
                write!(f, "Adding VLANs {} to port {port}", parts.join(", "))
            }
            Self::DelVlans { port, vids } => write!(
                f,
                "Removing VLANs {} from port {port}",
                vid_list(vids.iter().copied())
            ),
            Self::AddClsact { dev } => write!(f, "Adding a clsact qdisc to {dev}"),
            Self::DelClsact { dev } => write!(f, "Removing the clsact qdisc from {dev}"),
            Self::AddTcRule { dev, rule } => write!(f, "On {dev}: {rule}"),
            Self::DelTcRule { dev, rule } => write!(f, "On {dev}: no longer {rule}"),
            Self::SetFrag { dev, limit } => write!(
                f,
                "On {dev}: IPv4 packets larger than {limit} bytes are split by this box"
            ),
            Self::DelFrag { dev } => write!(
                f,
                "On {dev}: packets larger than the path are fragmented outside again"
            ),
            Self::SetNft {
                mss,
                split,
                dhcp,
                vlan,
            } => {
                let mut per_port: BTreeMap<&str, u16> = BTreeMap::new();
                for r in mss.iter().filter(|r| !r.ipv6) {
                    per_port.insert(r.port.as_str(), r.mss);
                }
                let mut parts = Vec::new();
                if !per_port.is_empty() {
                    let ports: Vec<String> =
                        per_port.iter().map(|(p, m)| format!("{p} {m}")).collect();
                    parts.push(format!("TCP MSS clamping ({})", ports.join(", ")));
                }
                if !split.is_empty() {
                    let split: Vec<String> = split.iter().map(ToString::to_string).collect();
                    parts.push(format!("the split horizon ({})", split.join("; ")));
                }
                for rule in dhcp {
                    parts.push(format!(
                        "broadcast DHCP replies for VLAN {} from {} (both sites in one switch network)",
                        rule.vid, rule.port
                    ));
                }
                if !vlan.is_empty() {
                    let rules: Vec<String> = vlan.iter().map(ToString::to_string).collect();
                    parts.push(format!(
                        "the VLAN translation, without the tc action vlan ({})",
                        rules.join("; ")
                    ));
                }
                write!(
                    f,
                    "Setting {} in nftables table bridge wanderlan",
                    parts.join(" and ")
                )
            }
            Self::DeleteNftTable => write!(f, "Deleting nftables table bridge wanderlan"),
            Self::SetLearn { table } => {
                let clients: Vec<&str> = table.rules.iter().map(|r| r.client.as_str()).collect();
                let ports: BTreeSet<u16> = table
                    .rules
                    .iter()
                    .map(|r| r.port)
                    .chain(table.notrack.iter().copied())
                    .chain(table.fixed.iter().map(|f| f.port))
                    .collect();
                let port = ports
                    .iter()
                    .map(u16::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                let fixed = &table.fixed;
                if clients.is_empty() && fixed.is_empty() {
                    write!(
                        f,
                        "Letting the client tunnels on UDP {port} skip connection tracking (table ip wanderlan)"
                    )
                } else if clients.is_empty() {
                    write!(
                        f,
                        "Sending the tunnel packets through NAT from UDP {port} ({} tunnel(s), table ip wanderlan)",
                        fixed.len()
                    )
                } else {
                    write!(
                        f,
                        "Learning where the clients are on UDP {port}: {}",
                        clients.join(", ")
                    )
                }
            }
            Self::DeleteLearn => write!(f, "Deleting nftables table ip wanderlan"),
            Self::CreateVeth { router, port, .. } => write!(
                f,
                "Creating the breakout interfaces {router} (to the uplink) and {port} (bridge port)"
            ),
            Self::CreateVlanPort { name, parent, vid } => write!(
                f,
                "Creating {name} for mapped VLAN {vid} of {parent} (8021q: the kernel translates VLANs neither in tc nor in nftables)"
            ),
            Self::SetBreakout { specs } if specs.is_empty() => {
                write!(f, "Removing the local breakout")
            }
            Self::SetBreakout { specs } => {
                let parts: Vec<String> = specs.iter().map(describe_breakout).collect();
                write!(f, "Local breakout: {}", parts.join("; "))
            }
            Self::DeleteBreakout => write!(
                f,
                "Removing the local breakout (nftables tables {}, routing rules, sysctls)",
                crate::sys::breakout::TABLE
            ),
        }
    }
}

/// One breakout for the log: VLAN, where each family leaves.
fn describe_breakout(spec: &BreakoutSpec) -> String {
    let family = |r: &Result<crate::sys::breakout::Egress, String>| match r {
        Ok(e) => format!("out of {}", e.dev()),
        Err(why) => format!("through the tunnel ({why})"),
    };
    format!(
        "VLAN {} on {}: IPv4 {}, IPv6 {}",
        spec.vid,
        spec.bridge,
        family(&spec.v4),
        family(&spec.v6)
    )
}

fn on_off(v: bool) -> &'static str {
    if v { "on" } else { "off" }
}

/// Reasons why the desired state cannot be reached safely.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PlanError {
    /// An interface with a name wanderlan needs exists and is not ours.
    #[error(
        "interface {0} already exists and was not created by wanderlan; remove or rename it, wanderlan will not touch it"
    )]
    Foreign(String),
    /// The configured trunk interface does not exist.
    #[error("trunk interface {0} does not exist")]
    TrunkMissing(String),
    /// The trunk is attached to another bridge or bond.
    #[error("trunk interface {trunk} is already attached to {master}; detach it first")]
    TrunkEnslaved { trunk: String, master: String },
    /// The split horizon needs nftables, which does not work.
    #[error("the split horizon between the server tunnels needs nftables: {0}")]
    Nft(String),
}

/// Computes the changes needed to get from `actual` to `desired`.
pub fn plan(desired: &Desired, actual: &Actual) -> Result<Vec<Change>, PlanError> {
    let mut deletes = Vec::new();
    let mut tunnel_changes = Vec::new();
    let mut bridge_changes = Vec::new();
    let mut creates = Vec::new();
    let mut settings = Vec::new();
    let mut vlan_dels = Vec::new();
    let mut vlan_adds = Vec::new();
    let mut ups = Vec::new();

    // Bridges: one per trunk (segment). Per-VLAN counters only where the
    // kernel has them.
    let options = BridgeOptions {
        vlan_stats: desired.bridge_options.vlan_stats && actual.vlan_stats_supported,
        ..desired.bridge_options
    };
    let wanted_bridges: BTreeSet<&str> = desired.bridges().collect();
    let mut bridge_index: BTreeMap<&str, u32> = BTreeMap::new();
    let mut rebuild = Vec::new();
    for name in desired.bridges() {
        let create = Change::CreateBridge {
            name: name.to_string(),
            options,
        };
        match actual.links.get(name) {
            Some(link) if !is_owned(link) => return Err(PlanError::Foreign(link.name.clone())),
            Some(link) => match &link.kind {
                LinkKind::Bridge(has) => {
                    bridge_index.insert(name, link.index);
                    if options.vlan_stats && !has.vlan_stats {
                        // The kernel takes the per-port counters only while
                        // no port has VLANs: build the bridge anew, once.
                        // Its ports are attached again in the next round.
                        rebuild.push(Change::DeleteLink {
                            name: link.name.clone(),
                            reason: "a new bridge counts the traffic per VLAN; once".into(),
                        });
                        rebuild.push(create);
                    } else {
                        // The counters stay as the bridge was built: a change
                        // cannot alter them, so they do not count here.
                        let wanted = BridgeOptions {
                            vlan_stats: has.vlan_stats,
                            ..options
                        };
                        if *has != wanted {
                            bridge_changes.push(Change::SetBridgeOptions {
                                name: link.name.clone(),
                                options: wanted,
                            });
                        }
                    }
                }
                _ => {
                    deletes.push(Change::DeleteLink {
                        name: link.name.clone(),
                        reason: "it is not a bridge".into(),
                    });
                    bridge_changes.push(create);
                }
            },
            None => bridge_changes.push(create),
        }
    }
    // Rebuilt bridges lose their ports: nothing else this round, the next
    // one plans against the new bridges.
    if !rebuild.is_empty() {
        return Ok(rebuild);
    }
    // Our bridges: ports may move between them. Bridges whose trunk is no
    // longer used are removed.
    let mut owned_bridges: BTreeSet<u32> = BTreeSet::new();
    for link in actual.links.values() {
        if !is_owned(link) || !matches!(link.kind, LinkKind::Bridge(_)) {
            continue;
        }
        owned_bridges.insert(link.index);
        if !wanted_bridges.contains(link.name.as_str()) {
            deletes.push(Change::DeleteLink {
                name: link.name.clone(),
                reason: "no tunnel uses its trunk any more".into(),
            });
        }
    }

    // Stale or changed tunnels.
    let wanted: BTreeMap<&str, _> = desired
        .tunnels
        .iter()
        .map(|t| (t.name.as_str(), t))
        .collect();
    for link in actual.links.values() {
        if !is_owned(link) || !is_tunnel_name(&link.name) {
            continue;
        }
        if link.name.starts_with(LEGACY_TUNNEL_PREFIX) {
            deletes.push(Change::DeleteLink {
                name: link.name.clone(),
                reason: "the tunnels run in VXLAN now".into(),
            });
            continue;
        }
        match (wanted.get(link.name.as_str()), &link.kind) {
            (None, _) => deletes.push(Change::DeleteLink {
                name: link.name.clone(),
                reason: "the site is no longer a peer".into(),
            }),
            // VNI, port and source port are fixed in the kernel: built anew.
            (Some(spec), LinkKind::Vxlan(params)) if *params != spec.params => {
                let reason = if params.vni != spec.params.vni {
                    "its VNI changes (from the identities of the two sites)"
                } else if params.port != spec.params.port {
                    "the tunnel port changes"
                } else {
                    "its tunnel mode changes"
                };
                deletes.push(Change::DeleteLink {
                    name: link.name.clone(),
                    reason: reason.into(),
                });
            }
            // Where it sends to changes in place.
            (Some(spec), LinkKind::Vxlan(_)) => {
                if actual.remotes.get(&link.name) != spec.remote.as_ref() {
                    tunnel_changes.push(Change::SetRemote {
                        name: link.name.clone(),
                        remote: spec.remote,
                    });
                }
            }
            (Some(_), _) => deletes.push(Change::DeleteLink {
                name: link.name.clone(),
                reason: "it is not a VXLAN interface".into(),
            }),
        }
    }
    // The veth pairs of the breakouts: a router end per breakout, and its
    // bridge port. Others of ours go (one end takes the other with it).
    let wanted_breakouts: BTreeSet<&str> = desired
        .breakout
        .iter()
        .flat_map(|b| [b.router.as_str(), b.port.as_str()])
        .collect();
    for link in actual.links.values() {
        if !is_owned(link) || !is_breakout_name(&link.name) {
            continue;
        }
        let peer = peer_name(&link.name);
        let peer_there = actual.links.contains_key(&peer);
        if !wanted_breakouts.contains(link.name.as_str()) {
            // The router end takes its port along; a port alone goes too.
            if !is_port_name(&link.name) || !peer_there {
                deletes.push(Change::DeleteLink {
                    name: link.name.clone(),
                    reason: "its VLAN no longer breaks out here".into(),
                });
            }
        } else if (link.kind != LinkKind::Other("veth".into()) || !peer_there)
            && (!is_port_name(&link.name) || !peer_there)
        {
            deletes.push(Change::DeleteLink {
                name: link.name.clone(),
                reason: "it is not the veth pair of a breakout".into(),
            });
        }
    }
    // The VLAN interfaces of the mappings (without translation in tc or
    // nftables): those no trunk spec wants go.
    let wanted_subifs: BTreeSet<&str> = desired
        .trunks
        .iter()
        .filter(|t| t.is_subinterface())
        .map(|t| t.name.as_str())
        .collect();
    for link in actual.links.values() {
        if is_owned(link)
            && crate::desired::is_subif_name(&link.name)
            && !wanted_subifs.contains(link.name.as_str())
        {
            deletes.push(Change::DeleteLink {
                name: link.name.clone(),
                reason: "its VLAN mapping is gone, or translated otherwise".into(),
            });
        }
    }
    let deleted: BTreeSet<String> = deletes
        .iter()
        .filter_map(|c| match c {
            Change::DeleteLink { name, .. } => Some(name.clone()),
            _ => None,
        })
        .collect();

    // Interfaces on our bridges that are no longer trunk ports go first
    // (ours, the tunnels, are handled above and below).
    let ports: BTreeSet<&str> = desired.trunks.iter().map(|t| t.name.as_str()).collect();
    for link in actual.links.values() {
        if !is_owned(link)
            && link.master.is_some_and(|m| owned_bridges.contains(&m))
            && !ports.contains(link.name.as_str())
        {
            deletes.push(Change::Detach {
                name: link.name.clone(),
            });
        }
    }

    // Trunks.
    for spec in &desired.trunks {
        let Some(trunk) = actual.links.get(&spec.name) else {
            if spec.required {
                return Err(PlanError::TrunkMissing(spec.name.clone()));
            }
            // The VLAN interface of a mapping: created on its trunk port
            // (where that is there), a port of the bridge the next round.
            if let Some((parent, vid)) = &spec.vlan_of
                && actual.links.contains_key(parent)
            {
                creates.push(Change::CreateVlanPort {
                    name: spec.name.clone(),
                    parent: parent.clone(),
                    vid: *vid,
                });
            }
            // A further port that is not there (unplugged): the rest runs.
            continue;
        };
        if spec.is_subinterface() && !is_owned(trunk) {
            return Err(PlanError::Foreign(trunk.name.clone()));
        }
        if let Some(master) = trunk.master
            && !owned_bridges.contains(&master)
        {
            let master = actual
                .by_index(master)
                .map_or_else(|| format!("interface #{master}"), |l| l.name.clone());
            return Err(PlanError::TrunkEnslaved {
                trunk: trunk.name.clone(),
                master,
            });
        }
        port_changes(
            PortWanted {
                name: &spec.name,
                mtu: None,
                isolated: false,
                up: spec.down_reason.is_none(),
                up_reason: spec.down_reason.clone(),
                vlans: &spec.vlans,
            },
            trunk,
            bridge_index.get(spec.bridge.as_str()).copied(),
            &spec.bridge,
            actual,
            &mut settings,
            &mut vlan_dels,
            &mut vlan_adds,
            &mut ups,
        );
    }

    // Tunnels.
    for spec in &desired.tunnels {
        match actual.links.get(&spec.name) {
            Some(link) if !is_owned(link) => return Err(PlanError::Foreign(link.name.clone())),
            Some(link) if !deleted.contains(&link.name) => {
                // Its peer was renamed: the tunnel stays, its label follows.
                if link.alias.as_deref() != Some(spec.alias.as_str()) {
                    settings.push(Change::SetAlias {
                        name: spec.name.clone(),
                        alias: spec.alias.clone(),
                    });
                }
                port_changes(
                    PortWanted {
                        name: &spec.name,
                        mtu: Some(TUNNEL_MTU),
                        isolated: spec.isolated,
                        up: spec.enabled,
                        up_reason: spec.down_reason.clone(),
                        vlans: &spec.vlans,
                    },
                    link,
                    bridge_index.get(spec.bridge.as_str()).copied(),
                    &spec.bridge,
                    actual,
                    &mut settings,
                    &mut vlan_dels,
                    &mut vlan_adds,
                    &mut ups,
                );
            }
            _ => creates.push(Change::CreateTunnel {
                name: spec.name.clone(),
                peer: spec.peer_name.clone(),
                params: spec.params,
                alias: spec.alias.clone(),
            }),
        }
    }

    // Breakouts: the veth pair, the port in its VLAN, both ends up. The
    // rest follows for the pairs that are in place.
    let mut ready: Vec<BreakoutSpec> = Vec::new();
    for spec in &desired.breakout {
        let router = actual.links.get(&spec.router);
        let port = actual.links.get(&spec.port);
        for link in [router, port].into_iter().flatten() {
            if !is_owned(link) {
                return Err(PlanError::Foreign(link.name.clone()));
            }
        }
        let (Some(router), Some(port)) = (router, port) else {
            if router.is_none() && port.is_none() {
                creates.push(Change::CreateVeth {
                    router: spec.router.clone(),
                    port: spec.port.clone(),
                    mac: spec.mac,
                });
            }
            continue;
        };
        if deleted.contains(&router.name) || deleted.contains(&port.name) {
            continue;
        }
        let vlans: PortVlans = [(spec.vid, VlanFlags::NATIVE)].into();
        port_changes(
            PortWanted {
                name: &spec.port,
                mtu: None,
                isolated: false,
                up: true,
                up_reason: None,
                vlans: &vlans,
            },
            port,
            bridge_index.get(spec.bridge.as_str()).copied(),
            &spec.bridge,
            actual,
            &mut settings,
            &mut vlan_dels,
            &mut vlan_adds,
            &mut ups,
        );
        if !router.admin_up {
            ups.push(Change::SetUp {
                name: router.name.clone(),
                up: true,
                reason: None,
            });
        }
        let attached = bridge_index
            .get(spec.bridge.as_str())
            .is_some_and(|b| port.master == Some(*b));
        if attached
            && router.admin_up
            && port.admin_up
            && actual.vlans_of(port).get(&spec.vid) == Some(&VlanFlags::NATIVE)
        {
            ready.push(spec.clone());
        }
    }
    let breakout_changes = if actual.breakout_error.is_some() {
        Vec::new()
    } else {
        let want = crate::sys::breakout::wanted(&ready, !actual.no_bridge_meta);
        if actual.breakout.satisfies(&want) {
            Vec::new()
        } else {
            vec![Change::SetBreakout { specs: ready }]
        }
    };

    // The bridge devices themselves carry no VLANs (they have no address).
    for link in bridge_index.values().filter_map(|i| actual.by_index(*i)) {
        let current = actual.vlans_of(link);
        if !current.is_empty() {
            vlan_dels.push(Change::DelVlans {
                port: link.name.clone(),
                vids: current.keys().copied().collect(),
            });
        }
        if !link.admin_up {
            ups.push(Change::SetUp {
                name: link.name.clone(),
                up: true,
                reason: None,
            });
        }
    }

    // The rules of a mapping are in place before its VLAN reaches the
    // trunk (else the trunk takes the VLAN as it is for a moment: where both
    // sites are in one network, a loop through the tunnel), and go only
    // after it left (the VLANs that leave go first of all, see below).
    let (mut tc_dels, mut tc_adds): (Vec<Change>, Vec<Change>) = tc_changes(desired, actual)
        .into_iter()
        .partition(|c| matches!(c, Change::DelTcRule { .. } | Change::DelClsact { .. }));
    let (frag_dels, frag_adds) = frag_changes(desired, actual);
    tc_dels.extend(frag_dels);
    tc_adds.extend(frag_adds);
    let vlan = nft_vlan(desired, actual);
    let want = NftState::of(&desired.mss, &desired.split, &desired.dhcp, &vlan);
    // Without the split horizon or the VLAN translation a loop could form.
    if let Some(error) = &actual.nft_error
        && (!desired.split.is_empty() || !vlan.is_empty())
    {
        return Err(PlanError::Nft(error.clone()));
    }
    let nft_changes = match (&actual.nft, want.is_empty()) {
        _ if actual.nft_error.is_some() => Vec::new(),
        (None, true) => Vec::new(),
        (Some(_), true) => vec![Change::DeleteNftTable],
        (Some(have), false) if *have == want => Vec::new(),
        _ => vec![Change::SetNft {
            mss: desired.mss.clone(),
            split: desired.split.clone(),
            dhcp: desired.dhcp.clone(),
            vlan,
        }],
    };
    // A port loses `isolated` only once the split horizon in nftables is in
    // place (and gains it before the rules go): never a moment without.
    let (unisolate, settings): (Vec<Change>, Vec<Change>) = settings.into_iter().partition(|c| {
        matches!(
            c,
            Change::SetIsolated {
                isolated: false,
                ..
            }
        )
    });

    // The table `ip wanderlan` follows the client tunnels.
    let unwanted = desired.learn.is_empty();
    let learn_changes = match &actual.learn {
        Some(_) if unwanted => vec![Change::DeleteLearn],
        _ if unwanted => Vec::new(),
        Some(have) if have.holds(&desired.learn) => Vec::new(),
        _ => vec![Change::SetLearn {
            table: desired.learn.clone(),
        }],
    };

    // The breakouts first: a frame goes to a router only while it is there.
    let mut out = breakout_changes;
    out.extend(deletes);
    out.extend(tunnel_changes);
    out.extend(bridge_changes);
    out.extend(creates);
    out.extend(learn_changes);
    out.extend(settings);
    out.extend(vlan_dels);
    // The split horizon covers a new VLAN before the VLAN reaches the ports.
    out.extend(nft_changes);
    // After the VLANs that leave, before those that come (a rule replaced
    // by another one goes first).
    out.extend(tc_dels);
    out.extend(tc_adds);
    out.extend(vlan_adds);
    out.extend(unisolate);
    out.extend(ups);
    Ok(out)
}

/// The VLAN translation of the trunks in nftables, where the kernel has no
/// tc action `vlan` (else none: tc does it).
fn nft_vlan(desired: &Desired, actual: &Actual) -> BTreeSet<VlanRule> {
    // With VLAN interfaces, the drops of the trunks (a drop rewrites no
    // VLAN, nftables of every kernel can).
    if !actual.vlan_in_nft && !actual.vlan_by_subif {
        return BTreeSet::new();
    }
    desired
        .trunks
        .iter()
        .flat_map(|t| {
            t.tc.iter().map(|rule| VlanRule {
                port: t.name.clone(),
                rule: *rule,
            })
        })
        .collect()
}

/// The split filters of the tunnel interfaces (see [`crate::sys::frag`]):
/// the desired ones in place, the others off (of tunnels that stay; a
/// tunnel that goes takes its filter with it). Where this kernel cannot
/// split, none is put in place. Returns (removals, additions).
fn frag_changes(desired: &Desired, actual: &Actual) -> (Vec<Change>, Vec<Change>) {
    let mut dels = Vec::new();
    let mut adds = Vec::new();
    for t in &desired.tunnels {
        let Some(link) = actual.links.get(&t.name) else {
            continue;
        };
        let current = actual.tc.get(&link.index).cloned().unwrap_or_default();
        let wanted = desired
            .frag
            .get(&t.name)
            .copied()
            .filter(|_| actual.frag_unavailable.is_none());
        match (current.frag, wanted) {
            (have, Some(limit)) if have != Some(limit) => {
                if !current.clsact {
                    adds.push(Change::AddClsact {
                        dev: t.name.clone(),
                    });
                }
                adds.push(Change::SetFrag {
                    dev: t.name.clone(),
                    limit,
                });
            }
            (Some(_), None) => {
                dels.push(Change::DelFrag {
                    dev: t.name.clone(),
                });
                if current.ours.is_empty() && current.foreign == 0 {
                    dels.push(Change::DelClsact {
                        dev: t.name.clone(),
                    });
                }
            }
            _ => {}
        }
    }
    (dels, adds)
}

/// VLAN translation rules: every trunk gets exactly the desired rules;
/// rules of ours on other interfaces (e.g. a former trunk) are removed.
/// Where they are in nftables instead, the trunks have none in tc.
fn tc_changes(desired: &Desired, actual: &Actual) -> Vec<Change> {
    let mut dels = Vec::new();
    let mut adds = Vec::new();
    let mut qdisc_adds = Vec::new();
    let mut qdisc_dels = Vec::new();
    let mut trunks: BTreeSet<u32> = BTreeSet::new();

    for spec in &desired.trunks {
        let Some(trunk) = actual.links.get(&spec.name) else {
            continue;
        };
        trunks.insert(trunk.index);
        let wanted: BTreeSet<TcRule> = if actual.vlan_in_nft || actual.vlan_by_subif {
            BTreeSet::new()
        } else {
            spec.tc.iter().copied().collect()
        };
        let current = actual.tc.get(&trunk.index).cloned().unwrap_or_default();
        let mut have: BTreeSet<TcRule> = current.ours.iter().copied().collect();
        // Rules of an older version (one priority each) are put in place
        // anew, all in one priority.
        let gone: Vec<TcRule> = if current.legacy {
            std::mem::take(&mut have).into_iter().collect()
        } else {
            have.difference(&wanted).copied().collect()
        };
        for rule in gone {
            dels.push(Change::DelTcRule {
                dev: trunk.name.clone(),
                rule,
            });
        }
        let missing: Vec<&TcRule> = wanted.difference(&have).collect();
        if !missing.is_empty() && !current.clsact {
            qdisc_adds.push(Change::AddClsact {
                dev: trunk.name.clone(),
            });
        }
        for rule in missing {
            adds.push(Change::AddTcRule {
                dev: trunk.name.clone(),
                rule: *rule,
            });
        }
        if wanted.is_empty() && !current.ours.is_empty() && current.foreign == 0 {
            qdisc_dels.push(Change::DelClsact {
                dev: trunk.name.clone(),
            });
        }
    }

    for (index, state) in &actual.tc {
        if trunks.contains(index) || state.ours.is_empty() {
            continue;
        }
        let Some(link) = actual.by_index(*index) else {
            continue;
        };
        for rule in &state.ours {
            dels.push(Change::DelTcRule {
                dev: link.name.clone(),
                rule: *rule,
            });
        }
        if state.foreign == 0 {
            qdisc_dels.push(Change::DelClsact {
                dev: link.name.clone(),
            });
        }
    }

    let mut out = dels;
    out.extend(qdisc_dels);
    out.extend(qdisc_adds);
    out.extend(adds);
    out
}

struct PortWanted<'a> {
    name: &'a str,
    mtu: Option<u32>,
    isolated: bool,
    up: bool,
    up_reason: Option<String>,
    vlans: &'a PortVlans,
}

#[allow(clippy::too_many_arguments)]
fn port_changes(
    want: PortWanted<'_>,
    link: &LinkState,
    bridge_index: Option<u32>,
    bridge: &str,
    actual: &Actual,
    settings: &mut Vec<Change>,
    vlan_dels: &mut Vec<Change>,
    vlan_adds: &mut Vec<Change>,
    ups: &mut Vec<Change>,
) {
    let name = want.name.to_string();
    if let Some(mtu) = want.mtu
        && link.mtu != mtu
    {
        settings.push(Change::SetMtu {
            name: name.clone(),
            mtu,
        });
    }
    let attached = bridge_index.is_some() && link.master == bridge_index;
    if !attached {
        settings.push(Change::Attach {
            name: name.clone(),
            bridge: bridge.to_string(),
        });
    }
    if attached {
        // Port settings and VLANs only exist once the link is a bridge port.
        if link.isolated.unwrap_or(false) != want.isolated {
            settings.push(Change::SetIsolated {
                name: name.clone(),
                isolated: want.isolated,
            });
        }
        let current = actual.vlans_of(link);
        let dels: Vec<u16> = current
            .keys()
            .filter(|vid| !want.vlans.contains_key(vid))
            .copied()
            .collect();
        let adds: Vec<(u16, VlanFlags)> = want
            .vlans
            .iter()
            .filter(|(vid, flags)| current.get(vid) != Some(flags))
            .map(|(vid, flags)| (*vid, *flags))
            .collect();
        if !dels.is_empty() {
            vlan_dels.push(Change::DelVlans {
                port: name.clone(),
                vids: dels,
            });
        }
        if !adds.is_empty() {
            vlan_adds.push(Change::AddVlans {
                port: name.clone(),
                vlans: adds,
            });
        }
    }
    if link.admin_up != want.up {
        ups.push(Change::SetUp {
            name,
            up: want.up,
            reason: want.up_reason,
        });
    }
}

/// Changes that remove everything wanderlan created: all links marked as
/// ours. Deleting the bridge also detaches the trunk.
pub fn plan_teardown(actual: &Actual) -> Vec<Change> {
    let mut tc = Vec::new();
    for (index, state) in &actual.tc {
        let Some(link) = actual.by_index(*index) else {
            continue;
        };
        if state.ours.is_empty() || is_owned(link) {
            continue;
        }
        for rule in &state.ours {
            tc.push(Change::DelTcRule {
                dev: link.name.clone(),
                rule: *rule,
            });
        }
        if state.foreign == 0 {
            tc.push(Change::DelClsact {
                dev: link.name.clone(),
            });
        }
    }
    let links: Vec<Change> = actual
        .links
        .values()
        .filter(|l| is_owned(l))
        .map(|l| Change::DeleteLink {
            name: l.name.clone(),
            reason: "wanderlan is stopping".into(),
        })
        .collect();
    // The tunnels first (while the split horizon still holds), then the
    // nftables table and the tc rules, the bridges last (that detaches the
    // trunk).
    // A veth goes with its peer: the port end only without its router.
    let links: Vec<Change> = links
        .into_iter()
        .filter(|c| match c {
            Change::DeleteLink { name, .. } if is_port_name(name) => {
                !actual.links.contains_key(&peer_name(name))
            }
            _ => true,
        })
        .collect();
    let (tunnels, bridges): (Vec<Change>, Vec<Change>) = links
        .into_iter()
        .partition(|c| matches!(c, Change::DeleteLink { name, .. } if is_tunnel_name(name)));
    // A trunk port the loop guard shut comes up again, as when it leaves
    // the bridge in a reconcile: after wanderlan nothing would.
    let detach = actual
        .links
        .values()
        .filter(|l| {
            !is_owned(l)
                && !l.admin_up
                && l.master
                    .and_then(|m| actual.by_index(m))
                    .is_some_and(is_owned)
        })
        .map(|l| Change::Detach {
            name: l.name.clone(),
        });
    // No frame goes to a router any more before anything else.
    let mut out = Vec::new();
    // Not read: removed all the same (what can be removed without it is,
    // the sysctls of the uplinks above all).
    if !actual.breakout.is_empty() || actual.breakout_error.is_some() {
        out.push(Change::DeleteBreakout);
    }
    out.extend(tunnels);
    if actual.nft.is_some() {
        out.push(Change::DeleteNftTable);
    }
    if actual.learn.is_some() {
        out.push(Change::DeleteLearn);
    }
    out.extend(tc);
    out.extend(detach);
    out.extend(bridges);
    out
}

/// Error from [`reconcile`] or [`teardown`].
#[derive(Debug, thiserror::Error)]
pub enum ReconcileError {
    /// The desired state is not reachable.
    #[error(transparent)]
    Plan(#[from] PlanError),
    /// A system operation failed.
    #[error(transparent)]
    Sys(#[from] SysError),
    /// Changes kept coming back.
    #[error("the system state did not converge after {MAX_ROUNDS} rounds; still pending: {0}")]
    NoConvergence(String),
    /// The teardown removed what it could; these steps failed.
    #[error("not everything could be removed: {0}")]
    Incomplete(String),
}

/// Applies one change.
pub async fn apply<N: System>(net: &N, actual: &Actual, change: &Change) -> Result<(), SysError> {
    let index_of =
        |name: &str| -> Result<u32, SysError> {
            actual.links.get(name).map(|l| l.index).ok_or_else(|| {
                SysError::new(format!("{change}"), format!("interface {name} vanished"))
            })
        };
    match change {
        Change::CreateBridge { name, options } => {
            net.create_bridge(name, options).await?;
        }
        Change::SetBridgeOptions { name, options } => {
            net.set_bridge_options(index_of(name)?, name, options)
                .await?;
        }
        Change::CreateTunnel { name, params, .. } => {
            net.create_vxlan(name, params, TUNNEL_MTU).await?;
        }
        Change::SetRemote { name, remote } => {
            let link = actual
                .links
                .get(name)
                .ok_or_else(|| SysError::new(format!("{change}"), "tunnel vanished"))?;
            let LinkKind::Vxlan(params) = link.kind else {
                return Err(SysError::new(format!("{change}"), "not a VXLAN interface"));
            };
            net.set_tunnel_remote(link.index, name, params.port, *remote)
                .await?;
        }
        Change::DeleteLink { name, .. } => net.delete_link(index_of(name)?).await?,
        Change::SetMtu { name, mtu } => {
            let update = LinkUpdate {
                mtu: Some(*mtu),
                ..LinkUpdate::default()
            };
            net.update_link(index_of(name)?, &update).await?;
        }
        Change::SetAlias { name, alias } => {
            let update = LinkUpdate {
                alias: Some(alias.clone()),
                ..LinkUpdate::default()
            };
            net.update_link(index_of(name)?, &update).await?;
        }
        Change::Attach { name, bridge } => {
            let update = LinkUpdate {
                master: Some(Some(index_of(bridge)?)),
                ..LinkUpdate::default()
            };
            net.update_link(index_of(name)?, &update).await?;
        }
        Change::Detach { name } => {
            // Up again: a trunk port is up while it is one, unless the loop
            // guard shut it (which no longer applies off the bridge).
            let update = LinkUpdate {
                master: Some(None),
                up: Some(true),
                ..LinkUpdate::default()
            };
            net.update_link(index_of(name)?, &update).await?;
        }
        Change::SetIsolated { name, isolated } => {
            net.set_port_isolated(index_of(name)?, *isolated).await?;
        }
        Change::SetUp { name, up, .. } => {
            let update = LinkUpdate {
                up: Some(*up),
                ..LinkUpdate::default()
            };
            net.update_link(index_of(name)?, &update).await?;
        }
        Change::AddVlans { port, vlans } => {
            let link = actual
                .links
                .get(port)
                .ok_or_else(|| SysError::new(format!("{change}"), "port vanished"))?;
            let is_bridge = matches!(link.kind, LinkKind::Bridge(_));
            net.add_vlans(link.index, is_bridge, vlans).await?;
        }
        Change::DelVlans { port, vids } => {
            let link = actual
                .links
                .get(port)
                .ok_or_else(|| SysError::new(format!("{change}"), "port vanished"))?;
            let is_bridge = matches!(link.kind, LinkKind::Bridge(_));
            net.del_vlans(link.index, is_bridge, vids).await?;
        }
        Change::AddClsact { dev } => net.add_clsact(index_of(dev)?).await?,
        Change::DelClsact { dev } => net.del_clsact(index_of(dev)?).await?,
        Change::AddTcRule { dev, rule } => net.add_tc_rule(index_of(dev)?, rule).await?,
        Change::DelTcRule { dev, rule } => net.del_tc_rule(index_of(dev)?, rule).await?,
        Change::SetFrag { dev, limit } => net.set_frag(index_of(dev)?, *limit).await?,
        Change::DelFrag { dev } => net.del_frag(index_of(dev)?).await?,
        Change::SetNft {
            mss,
            split,
            dhcp,
            vlan,
        } => net.set_nft_rules(mss, split, dhcp, vlan).await?,
        Change::DeleteNftTable => net.delete_table().await?,
        Change::SetLearn { table } => net.set_learn(table).await?,
        Change::DeleteLearn => net.delete_learn().await?,
        Change::CreateVeth { router, port, mac } => net.create_veth(router, port, *mac).await?,
        Change::SetBreakout { specs } => net.set_breakout(specs).await?,
        Change::DeleteBreakout => net.delete_breakout().await?,
        Change::CreateVlanPort { name, parent, vid } => {
            net.create_vlan(name, index_of(parent)?, *vid).await?;
        }
    }
    Ok(())
}

/// The other end of a breakout interface (router ↔ port).
fn peer_name(name: &str) -> String {
    if let Some(rest) = name.strip_prefix(ROUTER_PREFIX) {
        format!("{PORT_PREFIX}{rest}")
    } else if let Some(rest) = name.strip_prefix(PORT_PREFIX) {
        format!("{ROUTER_PREFIX}{rest}")
    } else {
        String::new()
    }
}

/// Returns true if the change creates or deletes a link, which invalidates
/// interface indices of the current snapshot.
fn changes_links(change: &Change) -> bool {
    matches!(
        change,
        Change::CreateBridge { .. }
            | Change::CreateTunnel { .. }
            | Change::CreateVeth { .. }
            | Change::CreateVlanPort { .. }
            | Change::DeleteLink { .. }
    )
}

/// Brings the system into the desired state. Calls `log` for every change
/// before it is applied and returns all applied changes.
pub async fn reconcile<N: System>(
    net: &N,
    desired: &Desired,
    mut log: impl FnMut(&Change),
) -> Result<Vec<Change>, ReconcileError> {
    let mut applied = Vec::new();
    // nftables failing only costs the MSS clamping (without split horizon):
    // everything else is applied, the error is returned at the end.
    let mut nft_failed: Option<SysError> = None;
    let is_nft = |c: &Change| matches!(c, Change::SetNft { .. } | Change::DeleteNftTable);
    // The table `ip wanderlan` only concerns the clients behind NAT: the
    // rest goes on without it.
    let is_nat = |c: &Change| matches!(c, Change::SetLearn { .. } | Change::DeleteLearn);
    let mut nat_failed: Option<SysError> = None;
    // The breakout only concerns the internet of its VLANs: the rest goes
    // on without it (and its VLANs go through the tunnel).
    let is_breakout = |c: &Change| matches!(c, Change::SetBreakout { .. } | Change::DeleteBreakout);
    let mut breakout_failed: Option<SysError> = None;
    // A VLAN interface of a mapping the kernel refuses (one of the user's
    // own has the VLAN of that port, or there is no 8021q) only concerns
    // that mapping.
    let mut vlan_port_failed: Option<SysError> = None;
    let sysctls = desired.breakout_sysctls();
    let breakout = (!desired.breakout.is_empty()).then_some(sysctls.as_slice());
    let wanted_pairs: BTreeSet<&str> = desired
        .breakout
        .iter()
        .flat_map(|b| [b.router.as_str(), b.port.as_str()])
        .collect();
    'rounds: for _ in 0..MAX_ROUNDS {
        let mut actual = Actual::observe_with(net, breakout).await?;
        let mut changes = plan(desired, &actual)?;
        // Without the MSS clamping, but never without the VLAN translation
        // (its error is fatal).
        if nft_failed.is_some() {
            changes.retain(|c| {
                !is_nft(c) || matches!(c, Change::SetNft { vlan, .. } if !vlan.is_empty())
            });
        }
        if nat_failed.is_some() {
            changes.retain(|c| !is_nat(c));
        }
        if breakout_failed.is_some() {
            changes.retain(|c| !is_breakout(c));
        }
        if vlan_port_failed.is_some() {
            changes.retain(|c| !matches!(c, Change::CreateVlanPort { .. }));
        }
        // The pair of a breakout that goes is deleted after the rules that
        // send frames to it, and only once they are gone: else frames for
        // its router would flood the tunnels.
        let going = |c: &Change| {
            matches!(c, Change::DeleteLink { name, .. }
                if is_breakout_name(name) && !wanted_pairs.contains(name.as_str()))
        };
        if breakout_failed.is_some() || actual.breakout_error.is_some() {
            changes.retain(|c| !going(c));
        }
        changes.sort_by_key(going);
        if changes.is_empty() {
            // Not read: a problem while there is a breakout, wanted or one
            // that waits to be removed (its pairs stay until it is read).
            let has_breakout = !desired.breakout.is_empty()
                || actual
                    .links
                    .values()
                    .any(|l| is_owned(l) && is_breakout_name(&l.name));
            let breakout_error = breakout_failed.or_else(|| {
                has_breakout
                    .then_some(())
                    .and(actual.breakout_error.clone())
                    .map(|e| SysError::new("read the local breakout", e))
            });
            if nft_failed.is_none()
                && let Some(e) = vlan_port_failed
            {
                return Err(e.into());
            }
            return match (nft_failed, actual.nft_error, nat_failed, breakout_error) {
                (Some(e), _, _, _) | (None, None, Some(e), _) | (None, None, None, Some(e)) => {
                    Err(e.into())
                }
                (None, Some(e), _, _) => {
                    Err(SysError::new("read nftables table bridge wanderlan", e).into())
                }
                (None, None, None, None) => Ok(applied),
            };
        }
        for change in changes {
            if going(&change) && breakout_failed.is_some() {
                continue;
            }
            log(&change);
            match apply(net, &actual, &change).await {
                // The whole table went in: the MSS clamping too.
                Ok(()) if matches!(change, Change::SetNft { .. }) => nft_failed = None,
                Ok(()) => {}
                // The kernel has no tc action `vlan`: the next round puts the
                // translation into nftables (and the tc rules of this one go).
                Err(_) if !actual.vlan_in_nft && net.vlan_in_nft() => continue 'rounds,
                // nftables has no bridge meta: the next round writes the
                // tables of the breakout without it.
                Err(_) if !actual.no_bridge_meta && !net.bridge_meta() => continue 'rounds,
                // Only the MSS clamping is missing (the split horizon and the
                // VLAN translation must not be).
                Err(e)
                    if is_nft(&change)
                        && desired.split.is_empty()
                        && !matches!(&change, Change::SetNft { vlan, .. } if !vlan.is_empty()) =>
                {
                    nft_failed = Some(e);
                    continue;
                }
                Err(e) if is_nat(&change) => {
                    nat_failed = Some(e);
                    continue;
                }
                Err(e) if is_breakout(&change) => {
                    breakout_failed = Some(e);
                    continue;
                }
                Err(e) if matches!(change, Change::CreateVlanPort { .. }) => {
                    vlan_port_failed = Some(e);
                    continue;
                }
                Err(e) => return Err(e.into()),
            }
            if changes_links(&change) {
                match &change {
                    Change::CreateBridge { name, .. } => {
                        mark_owned(net, name, OWNER_ALIAS).await?;
                    }
                    Change::CreateTunnel { name, alias, .. } => {
                        mark_owned(net, name, alias).await?;
                    }
                    Change::CreateVeth { router, port, .. } => {
                        mark_owned(net, router, OWNER_ALIAS).await?;
                        mark_owned(net, port, OWNER_ALIAS).await?;
                    }
                    Change::CreateVlanPort { name, .. } => {
                        mark_owned(net, name, OWNER_ALIAS).await?;
                    }
                    _ => {}
                }
                actual = Actual::observe_with(net, breakout).await?;
            }
            applied.push(change);
        }
    }
    let pending = plan(desired, &Actual::observe_with(net, breakout).await?)?;
    if pending.is_empty() {
        Ok(applied)
    } else {
        let list: Vec<String> = pending.iter().map(ToString::to_string).collect();
        Err(ReconcileError::NoConvergence(list.join("; ")))
    }
}

/// Sets the owner alias on a freshly created link. If that fails the link is
/// removed again so that no unmarked interface is left behind.
async fn mark_owned<N: System>(net: &N, name: &str, alias: &str) -> Result<(), SysError> {
    let link = net
        .links()
        .await?
        .into_iter()
        .find(|l| l.name == name)
        .ok_or_else(|| {
            SysError::new(
                format!("mark {name} as managed"),
                "interface not found after creation",
            )
        })?;
    let update = LinkUpdate {
        alias: Some(alias.to_string()),
        ..LinkUpdate::default()
    };
    if let Err(e) = net.update_link(link.index, &update).await {
        let _ = net.delete_link(link.index).await;
        return Err(e);
    }
    Ok(())
}

/// Returns true if the changes alter which tunnel ports exist or how they
/// forward (creation, deletion, isolation, attaching).
pub fn ports_changed(changes: &[Change]) -> bool {
    changes.iter().any(|c| match c {
        Change::CreateTunnel { .. }
        | Change::SetIsolated { .. }
        | Change::Attach { .. }
        | Change::Detach { .. } => true,
        Change::DeleteLink { name, .. } | Change::SetUp { name, .. } => is_tunnel_name(name),
        _ => false,
    })
}

/// Flushes the learned MAC addresses of the bridge. After a topology change
/// entries can point to a port through which the address is no longer
/// reachable (split horizon would drop the frames there); flushing makes the
/// bridge flood once and learn the new paths.
pub async fn flush_learned<N: System>(net: &N, bridge: &str) -> Result<(), SysError> {
    let links = net.links().await?;
    if let Some(link) = links.iter().find(|l| l.name == bridge && is_owned(l)) {
        net.flush_fdb(link.index, bridge).await?;
    }
    Ok(())
}

/// Removes everything wanderlan created. A step that fails does not stop
/// the others: the remaining tunnels, rules and bridges are still removed,
/// the failed step is tried once more, and the error then lists what failed.
pub async fn teardown<N: System>(
    net: &N,
    mut log: impl FnMut(&Change),
) -> Result<Vec<Change>, ReconcileError> {
    let mut applied = Vec::new();
    let mut failed = Vec::new();
    let mut last = observe_for_teardown(net).await?;
    for _ in 0..2 {
        let changes = plan_teardown(&last.0);
        if changes.is_empty() {
            break;
        }
        failed.clear();
        // Deleting links does not change the indices of the remaining ones.
        for change in changes {
            log(&change);
            match apply(net, &last.0, &change).await {
                Ok(()) => applied.push(change),
                Err(e) => failed.push(e.to_string()),
            }
        }
        last = observe_for_teardown(net).await?;
    }
    let (actual, problems) = last;
    let pending = plan_teardown(&actual);
    if pending.is_empty() {
        // What failed before went in the second round.
        failed.clear();
    }
    failed.extend(problems);
    if !failed.is_empty() {
        return Err(ReconcileError::Incomplete(failed.join("; ")));
    }
    if pending.is_empty() {
        Ok(applied)
    } else {
        let list: Vec<String> = pending.iter().map(ToString::to_string).collect();
        Err(ReconcileError::NoConvergence(list.join("; ")))
    }
}

/// What the teardown needs to know, and what could not be read. The links
/// say what is wanderlan's; the VLAN entries are not needed for removing,
/// and without the tc state the rest is still removed (only rules on the
/// trunk may then stay, which is reported).
async fn observe_for_teardown<N: System>(net: &N) -> Result<(Actual, Vec<String>), SysError> {
    let links = net
        .links()
        .await?
        .into_iter()
        .map(|l| (l.name.clone(), l))
        .collect();
    let mut problems = Vec::new();
    let tc = net.tc_state().await.unwrap_or_else(|e| {
        problems.push(e.to_string());
        BTreeMap::new()
    });
    let (nft, nft_error) = match net.nft_state().await {
        Ok(nft) => (nft, None),
        Err(e) => (None, Some(e.to_string())),
    };
    // Not read: table bridge wanderlan may stay (its split horizon, its
    // MSS rules), so the teardown is not done.
    if let Some(e) = &nft_error {
        problems.push(e.clone());
    }
    let (learn, nat_error) = match net.learn_state().await {
        Ok(learn) => (learn, None),
        Err(e) => (None, Some(e.to_string())),
    };
    if let Some(e) = &nat_error {
        problems.push(e.clone());
    }
    let (breakout, breakout_error) = match net.breakout_state(&[]).await {
        Ok(state) => (state, None),
        Err(e) => (BreakoutState::default(), Some(e.to_string())),
    };
    if let Some(e) = &breakout_error {
        problems.push(e.clone());
    }
    let actual = Actual {
        links,
        vlans: BTreeMap::new(),
        tc,
        nft,
        vlan_stats_supported: net.vlan_stats_supported(),
        vlan_in_nft: net.vlan_in_nft(),
        vlan_by_subif: net.vlan_by_subif(),
        no_bridge_meta: !net.bridge_meta(),
        nft_error,
        remotes: BTreeMap::new(),
        learn,
        nat_error,
        breakout,
        breakout_error,
        frag_unavailable: None,
    };
    Ok((actual, problems))
}

#[cfg(test)]
mod tests;
