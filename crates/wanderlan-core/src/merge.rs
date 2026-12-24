//! One desired state for the box from those of its networks.
//!
//! Every network derives its own [`Desired`]; the box has one kernel, so
//! they are put together before the reconcile. The networks come in their
//! order (the default network first, the others as they were added); what
//! two of them want differently goes to the earlier one, and the later one
//! is told what it lost:
//!
//! - **A trunk port in two networks** puts both segments into one bridge
//!   (the one of the earlier network). Their VLANs on it must differ: the
//!   later network loses the VLANs the earlier one uses there. A port with
//!   VLAN mappings (tc) is not shared: the later network loses it.
//! - **The ports** are the network's own: a network with the tunnel or
//!   control port of an earlier one gets nothing (the kernel takes one VNI
//!   per tunnel port, a socket takes a control port once). So with the
//!   WireGuard port and the inner port of a network with encrypted tunnels.
//! - **The inner addresses** (of a network's WireGuard device and of its
//!   encrypted peers) are one network's: a later network whose own address
//!   an earlier one has loses its device and its encrypted tunnels; one
//!   with a peer at such an address loses the tunnel to that peer.
//! - **A local breakout** is made by one network on the box at most. Its
//!   port forwards leave the ports of the other networks alone: a later
//!   network with a port one of them takes gets nothing, a forward of a
//!   later network that takes a port of an earlier one is left out.
//! - **The trunk ports of a later network** are not required: one that is
//!   missing (an unplugged adapter) leaves its segment out, it does not stop
//!   the box.
//! - **A box interface** in a VLAN or at a trunk port its network lost
//!   stays, idle, with the reason.
//!
//! The rest (tunnels, MSS clamping, split horizon, broadcast DHCP replies,
//! the learn table, the tunnels whose packets the box splits, the WireGuard
//! devices) only adds up: the names of the tunnels and devices differ
//! between the networks.

use std::collections::{BTreeMap, BTreeSet};

use crate::config::VlanSet;
use crate::desired::{Desired, TrunkSpec};
use crate::sys::nft::DhcpRule;

/// Something a network lost to an earlier network of the box.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Lost {
    /// Everything: `port` is a port of network `owner`.
    Ports {
        /// The port.
        port: u16,
        /// The network that has it.
        owner: String,
    },
    /// A trunk port network `owner` has too, with VLAN mappings (`mapped`)
    /// or in another bridge.
    Trunk {
        /// The port.
        port: String,
        /// The network that has it.
        owner: String,
        /// One of them maps VLANs there.
        mapped: bool,
    },
    /// A segment whose bridge name an earlier network has.
    Segment {
        /// The bridge.
        bridge: String,
    },
    /// A tunnel: its segment has no trunk port left, or its name is taken.
    Tunnel {
        /// Its interface.
        name: String,
    },
    /// A VLAN of a bridge network `owner` has too.
    Vlan {
        /// The bridge.
        bridge: String,
        /// The VLAN.
        vid: u16,
        /// The network that has it there.
        owner: String,
    },
    /// The local breakout: network `owner` breaks out on this box.
    Breakout {
        /// The network that does.
        owner: String,
    },
    /// An inner address (this network's own, or a peer's) network `owner`
    /// has on the box.
    Inner {
        /// The address.
        address: std::net::Ipv4Addr,
        /// The network that has it.
        owner: String,
    },
    /// A port forward (`forward`, its title): `port` is a port of network
    /// `owner`.
    Forward {
        /// What it is.
        forward: String,
        /// The port.
        port: u16,
        /// The network that has it.
        owner: String,
    },
}

impl Lost {
    /// What was lost, whoever took it (a change is checked by this).
    pub fn what(&self) -> (u8, String, u16) {
        match self {
            Self::Ports { port, .. } => (0, String::new(), *port),
            Self::Trunk { port, .. } => (1, port.clone(), 0),
            Self::Segment { bridge } => (2, bridge.clone(), 0),
            Self::Tunnel { name } => (3, name.clone(), 0),
            Self::Vlan { bridge, vid, .. } => (4, bridge.clone(), *vid),
            Self::Breakout { .. } => (5, String::new(), 0),
            Self::Forward { forward, port, .. } => (6, forward.clone(), *port),
            Self::Inner { address, .. } => (7, address.to_string(), 0),
        }
    }
}

/// `lost` in sentences: the VLANs of a bridge together, the tunnels in one.
pub fn describe(lost: &[Lost]) -> Vec<String> {
    let mut out = Vec::new();
    let mut vlans: BTreeMap<(&str, &str), Vec<u16>> = BTreeMap::new();
    let mut tunnels: Vec<&str> = Vec::new();
    for item in lost {
        match item {
            Lost::Ports { port, owner } => out.push(format!(
                "everything: port {port} is a port of network \"{owner}\" (`wanderlan settings` gives this site other ports)"
            )),
            Lost::Trunk {
                port,
                owner,
                mapped: true,
            } => out.push(format!(
                "trunk port {port}: it is a port of network \"{owner}\" too, and one of them maps VLANs there"
            )),
            Lost::Trunk { port, owner, .. } => out.push(format!(
                "trunk port {port}: it is in another bridge of network \"{owner}\""
            )),
            Lost::Segment { bridge } => out.push(format!(
                "segment {bridge}: an unrelated bridge of the same name belongs to another network"
            )),
            Lost::Tunnel { name } => tunnels.push(name),
            Lost::Vlan { bridge, vid, owner } => {
                vlans.entry((bridge, owner)).or_default().push(*vid);
            }
            Lost::Breakout { owner } => {
                out.push(format!("the local breakout: {}", breakout_taken(owner)));
            }
            Lost::Forward {
                forward,
                port,
                owner,
            } => out.push(format!(
                "port forward {forward}: port {port} is a port of network \"{owner}\""
            )),
            Lost::Inner { .. } => out.push(inner_taken(item)),
        }
    }
    for ((bridge, owner), vids) in vlans {
        let set: VlanSet = vids.into_iter().collect();
        out.push(format!(
            "VLANs {set} in bridge {bridge}: network \"{owner}\" has them there"
        ));
    }
    if !tunnels.is_empty() {
        out.push(format!(
            "tunnels {}: their segment has no trunk port left, or the name is taken",
            tunnels.join(", ")
        ));
    }
    out
}

/// [`Lost::Inner`] in a sentence (also a collision the status names).
pub fn inner_taken(lost: &Lost) -> String {
    match lost {
        Lost::Inner { address, owner } => format!(
            "inner address {address}: network \"{owner}\" has it on this box, so the tunnels with it are not built (a `wanderlan reset` and a new join of the site it belongs to gives it another)"
        ),
        other => format!("{other:?}"),
    }
}

/// Why the local breakouts of a network do not run on the box: network
/// `owner` has them there ([`Lost::Breakout`]).
pub fn breakout_taken(owner: &str) -> String {
    format!("network \"{owner}\" breaks out on this box (one network does at most)")
}

/// The box's desired state and what the networks lost.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Merged {
    /// What the box should look like.
    pub desired: Desired,
    /// What a network lost to an earlier one, by network.
    pub lost: BTreeMap<String, Vec<Lost>>,
    /// The same in sentences ([`describe`]).
    pub conflicts: BTreeMap<String, Vec<String>>,
    /// The bridges each network's segments are in on the box.
    pub bridges: BTreeMap<String, Vec<String>>,
    /// The same by the bridge of each segment in the network's own desired
    /// state: a segment with a trunk port of an earlier network is in the
    /// bridge of that one.
    pub segments: BTreeMap<String, BTreeMap<String, String>>,
    /// The network whose local breakouts the box runs.
    pub breaking_out: Option<String>,
    /// The control, tunnel, WireGuard and inner ports ([`ports`]) of every
    /// network that got its ports ([`Self::has_ports`]): `desired` has
    /// those of the first one only.
    pub ports: BTreeSet<u16>,
}

impl Merged {
    /// True if `network` got its ports (else it got nothing at all).
    pub fn has_ports(&self, network: &str) -> bool {
        !self
            .lost
            .get(network)
            .is_some_and(|l| l.iter().any(|x| matches!(x, Lost::Ports { .. })))
    }

    /// The ids of the local breakouts of `network` that run on the box
    /// (those of one network do; one whose segment or VLAN went to an
    /// earlier network does not).
    pub fn breakouts(&self, network: &str) -> BTreeSet<u16> {
        if self.breaking_out.as_deref() != Some(network) {
            return BTreeSet::new();
        }
        self.desired.breakout.iter().map(|b| b.id).collect()
    }
}

/// Puts the desired states of the networks together, the first one wins
/// (see the module doc). `None` without any network.
pub fn merge(parts: &[(&str, &Desired)]) -> Option<Merged> {
    let ((first, rest), mut out) = match parts.split_first() {
        Some((first, rest)) => ((first, rest), first.1.clone()),
        None => return None,
    };
    let mut all_lost: BTreeMap<String, Vec<Lost>> = BTreeMap::new();
    let mut bridges: BTreeMap<String, Vec<String>> = BTreeMap::new();
    bridges.insert(
        first.0.to_string(),
        first.1.bridges().map(str::to_string).collect(),
    );
    let mut by_own: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    by_own.insert(
        first.0.to_string(),
        first
            .1
            .bridges()
            .map(|b| (b.to_string(), b.to_string()))
            .collect(),
    );
    // Who has what, for the messages (and whether it is a control port).
    let mut port_of: BTreeMap<u16, (&str, bool)> = ports(first.1)
        .map(|p| (p, (first.0, p == first.1.control_port)))
        .collect();
    let mut trunk_of: BTreeMap<String, &str> = first
        .1
        .trunks
        .iter()
        .map(|t| (t.name.clone(), first.0))
        .collect();
    let mut breakout_of: Option<&str> = (!first.1.breakout.is_empty()).then_some(first.0);
    let mut inner_of: BTreeMap<std::net::Ipv4Addr, &str> =
        inner_addresses(first.1).map(|a| (a, first.0)).collect();
    for (network, part) in rest {
        let mut lost = Vec::new();
        // A port of an earlier network, or one a forward of the breakout of
        // an earlier network takes (from the uplink it would go to the
        // device).
        let taken = ports(part).find_map(|p| {
            let forwarded = || {
                breakout_of.filter(|_| {
                    out.breakout
                        .iter()
                        .flat_map(|b| &b.forwards)
                        .any(|f| takes(f, p, p == part.control_port))
                })
            };
            Some((p, port_of.get(&p).map(|(n, _)| *n).or_else(forwarded)?))
        });
        if let Some((port, other)) = taken {
            lost.push(Lost::Ports {
                port,
                owner: other.to_string(),
            });
            all_lost.insert(network.to_string(), lost);
            let mut boxes = part.boxes.clone();
            for i in &mut boxes.interfaces {
                i.idle = Some(format!("port {port} is a port of network \"{other}\""));
            }
            out.boxes.extend(boxes);
            continue;
        }
        port_of.extend(ports(part).map(|p| (p, (*network, p == part.control_port))));
        let mut part = (*part).clone();
        // The inner addresses of the earlier networks stay theirs.
        let device_lost = part
            .wireguard
            .iter()
            .find_map(|d| inner_of.get(&d.address).map(|o| (d.address, *o)));
        if let Some((address, owner)) = device_lost {
            lost.push(Lost::Inner {
                address,
                owner: owner.to_string(),
            });
        }
        let mut inner_lost = BTreeSet::new();
        for t in part.tunnels.iter().filter(|t| t.encap.wireguard) {
            if device_lost.is_some() {
                inner_lost.insert(t.name.clone());
                continue;
            }
            let Some(std::net::SocketAddr::V4(remote)) = t.remote else {
                continue;
            };
            if let Some(owner) = inner_of.get(remote.ip()) {
                lost.push(Lost::Inner {
                    address: *remote.ip(),
                    owner: (*owner).to_string(),
                });
                inner_lost.insert(t.name.clone());
            }
        }
        if device_lost.is_some() {
            part.wireguard.clear();
        }
        drop_tunnels(&mut part, &inner_lost);
        inner_of.extend(inner_addresses(&part).map(|a| (a, *network)));
        // Only the main port of the first network must be there: a missing
        // port of a later one leaves its segment out (not the box).
        for trunk in &mut part.trunks {
            trunk.required = false;
        }
        // Where the bridges of this network go: into the bridge of an
        // earlier network that has one of its ports, else its own.
        let mut bridge_map: BTreeMap<String, String> = BTreeMap::new();
        let mut dropped: BTreeSet<String> = BTreeSet::new();
        // Mapped: with VLAN rules.
        let mapped = |trunk: &TrunkSpec| !trunk.tc.is_empty();
        for trunk in &part.trunks {
            let Some(theirs) = out.trunks.iter().find(|t| t.name == trunk.name) else {
                continue;
            };
            let owner = trunk_of.get(&trunk.name).copied().unwrap_or("?");
            if mapped(trunk) || mapped(theirs) {
                lost.push(Lost::Trunk {
                    port: trunk.name.clone(),
                    owner: owner.to_string(),
                    mapped: true,
                });
                dropped.insert(trunk.name.clone());
                continue;
            }
            match bridge_map.get(&trunk.bridge) {
                Some(target) if *target != theirs.bridge => {
                    lost.push(Lost::Trunk {
                        port: trunk.name.clone(),
                        owner: owner.to_string(),
                        mapped: false,
                    });
                    dropped.insert(trunk.name.clone());
                }
                Some(_) => {}
                None => {
                    bridge_map.insert(trunk.bridge.clone(), theirs.bridge.clone());
                }
            }
        }
        part.trunks.retain(|t| !dropped.contains(&t.name));
        // Nor do its breakouts take frames from them (without the bridge
        // meta of nftables their rules name the ports).
        for b in &mut part.breakout {
            b.trunks.retain(|p| !dropped.contains(p));
            b.untagged.retain(|p| !dropped.contains(p));
        }
        // A bridge of its own must not have the name of an earlier one.
        let used: BTreeSet<String> = out.bridges().map(str::to_string).collect();
        let own: BTreeSet<String> = part
            .trunks
            .iter()
            .map(|t| t.bridge.clone())
            .chain(part.tunnels.iter().map(|t| t.bridge.clone()))
            .filter(|b| !bridge_map.contains_key(b))
            .collect();
        let clashing: BTreeSet<String> = own.intersection(&used).cloned().collect();
        for bridge in &clashing {
            lost.push(Lost::Segment {
                bridge: bridge.clone(),
            });
        }
        part.trunks.retain(|t| !clashing.contains(&t.bridge));
        // A segment without a trunk port has no bridge: its tunnels and its
        // breakout go.
        let segments: BTreeSet<String> = part.trunks.iter().map(|t| t.bridge.clone()).collect();
        part.breakout.retain(|b| segments.contains(&b.bridge));
        for i in &mut part.boxes.interfaces {
            if i.idle.is_none() && !segments.contains(&i.bridge) {
                i.idle = Some("its trunk port belongs to another network on this box".into());
            }
        }
        let orphans: BTreeSet<String> = part
            .tunnels
            .iter()
            .filter(|t| !segments.contains(&t.bridge))
            .map(|t| t.name.clone())
            .collect();
        lost.extend(
            orphans
                .iter()
                .map(|name| Lost::Tunnel { name: name.clone() }),
        );
        drop_tunnels(&mut part, &orphans);
        by_own.insert(
            network.to_string(),
            part.trunks
                .iter()
                .map(|t| {
                    let target = bridge_map.get(&t.bridge).unwrap_or(&t.bridge);
                    (t.bridge.clone(), target.clone())
                })
                .collect(),
        );
        let rename = |bridge: &mut String| {
            if let Some(target) = bridge_map.get(bridge.as_str()) {
                bridge.clone_from(target);
            }
        };
        for t in &mut part.trunks {
            rename(&mut t.bridge);
        }
        for t in &mut part.tunnels {
            rename(&mut t.bridge);
        }
        for b in &mut part.breakout {
            rename(&mut b.bridge);
        }
        for i in &mut part.boxes.interfaces {
            rename(&mut i.bridge);
        }
        // The VLANs of a shared bridge: those of the earlier networks stay.
        for bridge in bridge_map.values().collect::<BTreeSet<_>>() {
            let taken = vlans_on(&out, bridge);
            let wanted = vlans_on(&part, bridge);
            let overlap: VlanSet = taken.intersection(&wanted).copied().collect();
            if overlap.is_empty() {
                continue;
            }
            let owner = out
                .trunks
                .iter()
                .filter(|t| t.bridge == *bridge)
                .find_map(|t| trunk_of.get(&t.name).copied())
                .unwrap_or("?");
            lost.extend(overlap.iter().map(|vid| Lost::Vlan {
                bridge: bridge.clone(),
                vid,
                owner: owner.to_string(),
            }));
            for t in part.trunks.iter_mut().filter(|t| t.bridge == *bridge) {
                t.vlans.retain(|v, _| !overlap.contains(*v));
            }
            for t in part.tunnels.iter_mut().filter(|t| t.bridge == *bridge) {
                t.vlans.retain(|v, _| !overlap.contains(*v));
            }
            part.breakout
                .retain(|b| b.bridge != *bridge || !overlap.contains(b.vid));
            for i in &mut part.boxes.interfaces {
                if i.bridge == *bridge && overlap.contains(i.vid) {
                    i.idle = Some(format!(
                        "VLAN {} of this trunk belongs to network \"{owner}\"",
                        i.vid
                    ));
                }
            }
        }
        if !part.breakout.is_empty() {
            if let Some(other) = breakout_of {
                lost.push(Lost::Breakout {
                    owner: other.to_string(),
                });
                part.breakout.clear();
            } else {
                breakout_of = Some(network);
                // Its forwards leave the ports of the earlier networks alone.
                for spec in &mut part.breakout {
                    spec.forwards.retain(|f| {
                        let Some((port, (owner, _))) = port_of
                            .iter()
                            .filter(|(_, (n, _))| n != network)
                            .find(|(p, (_, control))| takes(f, **p, *control))
                        else {
                            return true;
                        };
                        lost.push(Lost::Forward {
                            forward: f.title(),
                            port: *port,
                            owner: (*owner).to_string(),
                        });
                        false
                    });
                }
            }
        }
        // Tunnel names differ between the networks; if not, the first wins.
        let taken: BTreeSet<String> = part
            .tunnels
            .iter()
            .filter(|t| out.tunnels.iter().any(|o| o.name == t.name))
            .map(|t| t.name.clone())
            .collect();
        lost.extend(taken.iter().map(|name| Lost::Tunnel { name: name.clone() }));
        drop_tunnels(&mut part, &taken);
        bridges.insert(
            network.to_string(),
            part.trunks
                .iter()
                .map(|t| t.bridge.clone())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect(),
        );
        // Broadcast DHCP replies only for the trunks (and VLANs) it kept.
        let kept = |r: &DhcpRule| {
            part.trunks
                .iter()
                .any(|t| t.name == r.port && t.vlans.contains_key(&r.vid))
        };
        part.dhcp = part.dhcp.iter().filter(|r| kept(r)).cloned().collect();
        for trunk in part.trunks {
            match out.trunks.iter_mut().find(|t| t.name == trunk.name) {
                Some(theirs) => add_vlans(theirs, &trunk),
                None => {
                    trunk_of.insert(trunk.name.clone(), network);
                    out.trunks.push(trunk);
                }
            }
        }
        out.tunnels.extend(part.tunnels);
        out.tunnels.sort_by(|a, b| a.name.cmp(&b.name));
        out.mss.extend(part.mss);
        out.frag.extend(part.frag);
        out.whole.extend(part.whole);
        out.bundled.extend(part.bundled);
        out.split.extend(part.split);
        out.dhcp.extend(part.dhcp);
        out.learn.extend(&part.learn);
        out.breakout.extend(part.breakout);
        out.boxes.extend(part.boxes);
        out.wireguard.extend(part.wireguard);
        if !lost.is_empty() {
            all_lost.insert(network.to_string(), lost);
        }
    }
    let conflicts = all_lost
        .iter()
        .map(|(n, l)| (n.clone(), describe(l)))
        .collect();
    Some(Merged {
        desired: out,
        lost: all_lost,
        conflicts,
        bridges,
        segments: by_own,
        breaking_out: breakout_of.map(str::to_string),
        ports: port_of.into_keys().collect(),
    })
}

/// The inner addresses a network has on the box: its own (on its WireGuard
/// device) and those of its encrypted peers.
fn inner_addresses(desired: &Desired) -> impl Iterator<Item = std::net::Ipv4Addr> + use<> {
    let own: Vec<std::net::Ipv4Addr> = desired.wireguard.iter().map(|w| w.address).collect();
    let peers: Vec<std::net::Ipv4Addr> = desired
        .tunnels
        .iter()
        .filter(|t| t.encap.wireguard)
        .filter_map(|t| match t.remote {
            Some(std::net::SocketAddr::V4(r)) => Some(*r.ip()),
            _ => None,
        })
        .collect();
    own.into_iter().chain(peers)
}

/// The ports a network takes on the box: its control port and its tunnel
/// port (a tunnel through NAT sends from the tunnel port too), and with
/// encrypted tunnels the port of its WireGuard device and the inner port.
pub fn ports(desired: &Desired) -> impl Iterator<Item = u16> + use<> {
    let wireguard: Vec<u16> = desired
        .wireguard
        .iter()
        .flat_map(|w| [w.listen_port, w.inner_port])
        .collect();
    [desired.control_port, desired.tunnel_port]
        .into_iter()
        .chain(wireguard)
}

/// True if the port forward `f` takes `port` of a network: a control port
/// (TCP and UDP) with either protocol, a tunnel port (UDP) only with UDP.
fn takes(f: &crate::forward::Forward, port: u16, control: bool) -> bool {
    f.enabled && f.ports.contains(port) && (control || f.proto != crate::forward::Proto::Tcp)
}

/// Leaves out the tunnels `names` and what belongs to them.
fn drop_tunnels(part: &mut Desired, names: &BTreeSet<String>) {
    if names.is_empty() {
        return;
    }
    let vnis: BTreeSet<u32> = part
        .tunnels
        .iter()
        .filter(|t| names.contains(&t.name))
        .map(|t| t.params.vni)
        .collect();
    part.tunnels.retain(|t| !names.contains(&t.name));
    part.learn.rules.retain(|r| !names.contains(&r.client));
    part.learn.fixed.retain(|f| !vnis.contains(&f.vni));
    part.mss.retain(|m| !names.contains(&m.port));
    part.frag.retain(|name, _| !names.contains(name));
    part.whole.retain(|name| !names.contains(name));
    part.bundled.retain(|name| !names.contains(name));
    for device in &mut part.wireguard {
        device.peers.retain(|p| !names.contains(&p.tunnel));
        for lane in &mut device.lanes {
            lane.peers.retain(|p| !names.contains(&p.tunnel));
        }
        device.lanes.retain(|l| !l.peers.is_empty());
        device.lane_tunnels.retain(|t| !names.contains(&t.tunnel));
    }
    part.split = std::mem::take(&mut part.split)
        .into_iter()
        .filter_map(|mut rule| {
            rule.ports.retain(|p| !names.contains(p));
            (rule.ports.len() >= 2).then_some(rule)
        })
        .collect();
}

/// The VLANs in `bridge`: on its trunk ports and its tunnels.
fn vlans_on(desired: &Desired, bridge: &str) -> BTreeSet<u16> {
    let trunks = desired
        .trunks
        .iter()
        .filter(|t| t.bridge == bridge)
        .flat_map(|t| t.vlans.keys());
    let tunnels = desired
        .tunnels
        .iter()
        .filter(|t| t.bridge == bridge)
        .flat_map(|t| t.vlans.keys());
    trunks.chain(tunnels).copied().collect()
}

/// A trunk port of two networks: the VLANs of both (they differ).
fn add_vlans(theirs: &mut TrunkSpec, ours: &TrunkSpec) {
    for (vid, flags) in &ours.vlans {
        theirs.vlans.entry(*vid).or_insert(*flags);
    }
    theirs.required |= ours.required;
    if theirs.down_reason.is_none() {
        theirs.down_reason.clone_from(&ours.down_reason);
    }
}

#[cfg(test)]
mod tests;
