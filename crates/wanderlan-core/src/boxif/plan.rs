//! From what there is of the box interfaces to what is to be: the steps in
//! their order ([`plan`]) and doing them ([`put_in_place`]).
//!
//! The order is what keeps the box safe at every moment, also where a step
//! fails and the rest does not follow:
//!
//! 1. Addresses nobody wants any more go, then links, rules and routes. A
//!    link goes down, then its filter goes, then the link itself: Linux
//!    6.12.0 to 6.12.5 panic where a link is deleted that still has a filter
//!    of its own (`nft_release_basechain_rcu`). One that cannot go down keeps
//!    its filter, and one that keeps its filter is not deleted.
//! 2. A new pair is down until the filter knows its name.
//! 3. The rules and the `unreachable` at the end of the table are there
//!    before the address, so nothing with it ever takes the main table.
//! 4. The address comes last, then the routes, which need it.
//!
//! What other programs put on a box interface (an address, a route in the
//! main table) is not wanted either, so it goes: such a route could take
//! the tunnel's packets.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::net::Ipv4Addr;

use ipnet::IpNet;

use super::filter::{Filter, filter};
use super::route::{BoxRoute, BoxRule, Live, routes, rules};
use super::{BoxSpec, Common, MTU, is_port_name, is_table, peer_name};
use crate::sys::{PortVlans, SysResult, VlanFlags};

/// One end of a box interface as it is.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BoxLink {
    /// Its index.
    pub index: u32,
    /// The other end, where this is a veth.
    pub peer: Option<u32>,
    /// It has the mark of wanderlan.
    pub owned: bool,
    /// Set up.
    pub up: bool,
    /// Its MAC address.
    pub mac: [u8; 6],
    /// Its MTU.
    pub mtu: u32,
    /// The bridge it is a port of.
    pub master: Option<u32>,
    /// Its VLANs there.
    pub vlans: PortVlans,
}

/// What there is of the box interfaces.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BoxState {
    /// Every link with the name of a box interface, either end.
    pub links: BTreeMap<String, BoxLink>,
    /// The bridges, by name.
    pub bridges: BTreeMap<String, u32>,
    /// The addresses on the ends in the IP stack (without the link-local
    /// ones of the kernel); `true`: the kernel found another device with
    /// it (IPv6).
    pub addresses: BTreeMap<(String, IpNet), bool>,
    /// The rules of the box interfaces (by their protocol).
    pub rules: BTreeSet<BoxRule>,
    /// The routes in their tables, and those in any other table that lead
    /// out of one (not what the kernel needs for IPv6 on the link).
    pub routes: BTreeSet<BoxRoute>,
    /// The sysctls of the links, by path below `/proc/sys/net`.
    pub sysctls: BTreeMap<String, String>,
    /// The hash of the filter, where it is there.
    pub filter: Option<String>,
    /// The interfaces whose chain is there.
    pub filtered: BTreeSet<String>,
    /// The hash of the ARP table, where it is there.
    pub arp: Option<String>,
    /// The networks the main table knows (not its default route).
    pub main: BTreeSet<IpNet>,
    /// The IPv4 addresses of every other interface of the box, with its
    /// name.
    pub others: BTreeMap<Ipv4Addr, String>,
    /// Those of the other end, where an interface has one (PPP).
    pub far_ends: BTreeMap<Ipv4Addr, String>,
    /// The IPv4 gateways of every table but those of the box interfaces.
    pub gateways: BTreeSet<Ipv4Addr>,
    /// The chains of other programs that drop what they do not accept of
    /// what comes to the box (ufw, the Proxmox firewall).
    pub drops: BTreeSet<String>,
}

/// One step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Take an address off an interface.
    DelAddress(String, IpNet),
    /// Delete a link (and with it its other end).
    DelLink(String),
    /// Delete a rule.
    DelRule(BoxRule),
    /// Delete a route.
    DelRoute(BoxRoute),
    /// Create a pair, down, with the mark of wanderlan.
    Create {
        /// The end in the IP stack.
        name: String,
        /// The bridge port.
        port: String,
        /// The MAC address of the end in the IP stack.
        mac: [u8; 6],
    },
    /// Give a link the mark of wanderlan (a crash came before it).
    Mark(String),
    /// Set the MTU of a link.
    Mtu(String),
    /// Put the filter in place (a script of `nft -f`).
    Filter(String),
    /// The same without the links that go, which are down by then.
    Unfilter(String, Vec<String>),
    /// The same for the ARP table.
    Arp(String),
    /// Write a sysctl, by its path below `/proc/sys/net`.
    Sysctl(String, &'static str),
    /// Make a link a port of a bridge.
    Attach(String, String),
    /// Let a port be in one VLAN only, untagged; without those named.
    Vlan(String, u16, Vec<u16>),
    /// Set a link up or down.
    Up(String, bool),
    /// Add a rule.
    AddRule(BoxRule),
    /// Add a route.
    AddRoute(BoxRoute),
    /// Give an interface an address (without a route in the main table).
    AddAddress(String, IpNet),
}

impl Step {
    /// The box interface it is for (its end in the IP stack); `None`: all
    /// of them.
    fn of(&self) -> Option<String> {
        let name = match self {
            Self::DelAddress(name, _)
            | Self::DelLink(name)
            | Self::Create { name, .. }
            | Self::Mark(name)
            | Self::Mtu(name)
            | Self::Attach(name, _)
            | Self::Vlan(name, ..)
            | Self::Up(name, _)
            | Self::AddAddress(name, _) => name.as_str(),
            Self::Sysctl(path, _) => path.split('/').nth(2)?,
            Self::AddRoute(route) => route.dev.as_deref()?,
            _ => return None,
        };
        Some(if is_port_name(name) {
            peer_name(name)
        } else {
            name.to_string()
        })
    }

    /// What to call it in a message.
    pub fn what(&self) -> String {
        match self {
            Self::DelAddress(name, net) => format!("take {net} off {name}"),
            Self::DelLink(name) => format!("remove {name}"),
            Self::DelRule(_) => "remove a routing rule".into(),
            Self::DelRoute(route) => format!("remove the route to {}", route.to),
            Self::Create { name, .. } => format!("create {name}"),
            Self::Mark(name) => format!("mark {name}"),
            Self::Mtu(name) => format!("set the MTU of {name}"),
            Self::Filter(_) => "put the filter in place".into(),
            Self::Unfilter(_, names) => format!("take the filter off {}", names.join(", ")),
            Self::Arp(_) => "put the ARP table in place".into(),
            Self::Sysctl(path, value) => format!("set {path} to {value}"),
            Self::Attach(name, bridge) => format!("attach {name} to {bridge}"),
            Self::Vlan(name, vid, _) => format!("put {name} into VLAN {vid}"),
            Self::Up(name, up) => format!("set {name} {}", if *up { "up" } else { "down" }),
            Self::AddRule(_) => "add a routing rule".into(),
            Self::AddRoute(route) => format!("add the route to {}", route.to),
            Self::AddAddress(name, net) => format!("give {name} the address {net}"),
        }
    }
}

/// The sysctls of an interface: it answers ARP only for its own address and
/// asks with it, takes answers that come by another way, forwards nothing,
/// and takes no routes from the network (the daemon reads the router
/// advertisements itself). `v6`: it has IPv6.
fn sysctls(spec: &BoxSpec) -> Vec<(String, &'static str)> {
    let v6 = spec.settings.ipv6 != crate::config::BoxIpv6::Off;
    let name = &spec.name;
    let mut out: Vec<(String, &'static str)> = [
        ("arp_ignore", "1"),
        ("arp_announce", "2"),
        ("rp_filter", "2"),
        ("accept_redirects", "0"),
        ("forwarding", "0"),
    ]
    .map(|(key, value)| (format!("ipv4/conf/{name}/{key}"), value))
    .into();
    out.push((format!("ipv6/conf/{}/disable_ipv6", spec.port), "1"));
    if v6 {
        out.extend(
            [
                ("accept_ra", "0"),
                ("autoconf", "0"),
                ("accept_redirects", "0"),
                ("forwarding", "0"),
                // Its link-local address from its MAC address: the filter
                // and the questions for a router name it.
                ("addr_gen_mode", "0"),
            ]
            .map(|(key, value)| (format!("ipv6/conf/{name}/{key}"), value)),
        );
    }
    // (Last: with it the kernel gives itself a link-local address.)
    out.push((
        format!("ipv6/conf/{name}/disable_ipv6"),
        if v6 { "0" } else { "1" },
    ));
    out
}

/// The paths of the sysctls of the interface `name` and its port, as far as
/// [`plan`] looks at them.
pub fn sysctl_paths(name: &str) -> Vec<String> {
    let spec = BoxSpec {
        network: None,
        tunnel: None,
        tunnel_name: None,
        vid: 0,
        name: name.to_string(),
        port: peer_name(name),
        bridge: String::new(),
        table: 0,
        mac: None,
        mac_parts: Vec::new(),
        settings: crate::config::BoxInterface {
            ipv6: crate::config::BoxIpv6::Slaac,
            ..Default::default()
        },
        idle: None,
        carried: false,
    };
    sysctls(&spec).into_iter().map(|(path, _)| path).collect()
}

/// The steps from `state` to `boxes` (those that are to be there, each with
/// the addresses it is to have), and why one of them cannot be.
pub fn plan(
    boxes: &[(&BoxSpec, &Live)],
    common: &Common,
    state: &BoxState,
) -> (Vec<Step>, BTreeMap<String, String>) {
    let mut refused = BTreeMap::new();
    let ours = |name: &str| {
        state.links.get(name).is_some_and(|link| {
            link.owned
                // A crash between the pair and its mark.
                || link.peer.is_some_and(|peer| {
                    state
                        .links
                        .get(&peer_name(name))
                        .is_some_and(|other| other.index == peer)
                })
        })
    };
    let boxes: Vec<(&BoxSpec, &Live)> = boxes
        .iter()
        .filter(|(spec, _)| {
            let why = if [&spec.name, &spec.port]
                .iter()
                .any(|n| state.links.contains_key(*n) && !ours(n))
            {
                format!(
                    "there is another interface {} or {} on this box, not of wanderlan",
                    spec.name, spec.port
                )
            } else if !state.bridges.contains_key(&spec.bridge) {
                format!("the bridge {} is not there", spec.bridge)
            } else {
                return true;
            };
            refused.insert(spec.name.clone(), why);
            false
        })
        .copied()
        .collect();

    let mut steps = Vec::new();
    // 1. What is to go. A pair with another MAC address or a missing end is
    // made anew.
    let fits = |spec: &BoxSpec| {
        let (Some(name), Some(port)) = (state.links.get(&spec.name), state.links.get(&spec.port))
        else {
            return false;
        };
        Some(name.mac) == spec.mac && name.peer == Some(port.index)
    };
    let stay: BTreeSet<&str> = boxes
        .iter()
        .filter(|(spec, _)| fits(spec))
        .map(|(spec, _)| spec.name.as_str())
        .collect();
    let addresses: BTreeSet<(String, IpNet)> = boxes
        .iter()
        .flat_map(|(spec, live)| {
            [false, true]
                .into_iter()
                .filter_map(move |v6| Some((spec.name.clone(), live.address(v6)?)))
        })
        .collect();
    // (A link takes its addresses and routes with it.)
    for at in state.addresses.keys() {
        if stay.contains(at.0.as_str()) && !addresses.contains(at) {
            steps.push(Step::DelAddress(at.0.clone(), at.1));
        }
    }
    let going: Vec<&String> = state
        .links
        .keys()
        .filter(|name| {
            // (One end takes the other with it.)
            let twin = peer_name(name);
            let second = is_port_name(name) && state.links.contains_key(&twin) && ours(&twin);
            let stays = stay.contains(name.as_str()) || stay.contains(twin.as_str());
            ours(name) && !stays && !second
        })
        .collect();
    // The filter as it is after each step.
    let (mut hash, mut filtered) = (state.filter.clone(), state.filtered.clone());
    let bound: Vec<String> = going
        .iter()
        .filter(|name| filtered.contains(name.as_str()))
        .map(|name| (*name).clone())
        .collect();
    if !bound.is_empty() {
        steps.extend(
            bound
                .iter()
                .filter(|name| state.links[*name].up)
                .map(|name| Step::Up(name.clone(), false)),
        );
        // (Only of those that are there: nftables takes no chain at a link
        // that is still to come.)
        let rest: Vec<(&BoxSpec, &Live)> = boxes
            .iter()
            .filter(|(spec, _)| stay.contains(spec.name.as_str()))
            .copied()
            .collect();
        let without = filter(&rest, common);
        steps.push(Step::Unfilter(without.script, bound));
        hash = (!rest.is_empty()).then_some(without.hash);
        filtered = rest.iter().map(|(spec, _)| spec.name.clone()).collect();
    }
    steps.extend(going.into_iter().cloned().map(Step::DelLink));
    let (rules, _) = rules(&boxes, common);
    let routes: BTreeSet<BoxRoute> = boxes
        .iter()
        .flat_map(|(spec, live)| routes(spec, live))
        .collect();
    steps.extend(
        state
            .rules
            .difference(&rules)
            .cloned()
            .map(Step::DelRule)
            .chain(
                state
                    .routes
                    .difference(&routes)
                    .filter(|r| match r.dev.as_deref() {
                        Some(dev) if ours(dev) => stay.contains(dev),
                        _ => is_table(r.table),
                    })
                    .cloned()
                    .map(Step::DelRoute),
            ),
    );

    // 2. New pairs, then the filter, which must know them before they are
    // up.
    let mut created = false;
    for (spec, _) in &boxes {
        let Some(mac) = spec.mac.filter(|_| !stay.contains(spec.name.as_str())) else {
            continue;
        };
        created = true;
        steps.push(Step::Create {
            name: spec.name.clone(),
            port: spec.port.clone(),
            mac,
        });
    }
    let want: Filter = filter(&boxes, common);
    let there = boxes.iter().all(|(spec, _)| filtered.contains(&spec.name));
    if boxes.is_empty() {
        // (Removed at the end.)
    } else if created || !there || hash.as_ref() != Some(&want.hash) {
        steps.push(Step::Filter(want.script.clone()));
    }
    if !boxes.is_empty() && state.arp.as_ref() != Some(&want.arp_hash) {
        steps.push(Step::Arp(want.arp_script.clone()));
    }

    // 3. The links, with the rules before them.
    let fresh = BoxLink::default();
    let link = |name: &str, spec: &BoxSpec| {
        state
            .links
            .get(name)
            .filter(|_| stay.contains(spec.name.as_str()))
            .unwrap_or(&fresh)
    };
    for (spec, _) in &boxes {
        let new = !stay.contains(spec.name.as_str());
        for name in [&spec.name, &spec.port] {
            let has = link(name, spec);
            if !new && !has.owned {
                steps.push(Step::Mark(name.clone()));
            }
            if new || has.mtu != MTU {
                steps.push(Step::Mtu(name.clone()));
            }
        }
        steps.extend(
            sysctls(spec)
                .into_iter()
                // (One that is not there: a kernel without IPv6.)
                .filter(|(path, value)| {
                    new || state.sysctls.get(path).is_some_and(|has| has != value)
                })
                .map(|(path, value)| Step::Sysctl(path, value)),
        );
        let port = link(&spec.port, spec);
        let bridge = state.bridges.get(&spec.bridge).copied();
        let moved = port.master.is_none() || port.master != bridge;
        if moved {
            steps.push(Step::Attach(spec.port.clone(), spec.bridge.clone()));
        }
        // (A port that comes to a bridge has the VLANs of none.)
        let has = if moved { &fresh.vlans } else { &port.vlans };
        if *has != PortVlans::from([(spec.vid, VlanFlags::NATIVE)]) {
            let others = has.keys().copied().filter(|v| *v != spec.vid).collect();
            steps.push(Step::Vlan(spec.port.clone(), spec.vid, others));
        }
        if !port.up {
            steps.push(Step::Up(spec.port.clone(), true));
        }
    }
    steps.extend(rules.difference(&state.rules).cloned().map(Step::AddRule));
    let (mut ways, ends): (Vec<&BoxRoute>, Vec<&BoxRoute>) =
        routes.iter().partition(|r| r.dev.is_some());
    // The subnet first: the kernel takes a gateway only with a way to it.
    ways.sort_by_key(|r| r.gateway.is_some());
    steps.extend(
        ends.into_iter()
            .filter(|r| !state.routes.contains(*r))
            .cloned()
            .map(Step::AddRoute),
    );
    for (spec, _) in &boxes {
        if !link(&spec.name, spec).up {
            steps.push(Step::Up(spec.name.clone(), true));
        }
    }

    // 4. The addresses, then the routes out of the interfaces.
    let mut anew = BTreeSet::new();
    for at in addresses {
        if !stay.contains(at.0.as_str()) || !state.addresses.contains_key(&at) {
            anew.insert(at.0.clone());
            steps.push(Step::AddAddress(at.0, at.1));
        }
    }
    // (With an old address or link the kernel took its routes away.)
    steps.extend(
        ways.into_iter()
            .filter(|r| {
                !state.routes.contains(*r) || r.dev.as_ref().is_some_and(|dev| anew.contains(dev))
            })
            .cloned()
            .map(Step::AddRoute),
    );
    if boxes.is_empty() {
        if hash.is_some() {
            steps.push(Step::Filter(want.script));
        }
        if state.arp.is_some() {
            steps.push(Step::Arp(want.arp_script));
        }
    }
    (steps, refused)
}

/// What [`plan`] and [`put_in_place`] need of the system.
pub trait BoxOps: Send + Sync {
    /// What there is of the box interfaces.
    fn box_state(&self) -> impl Future<Output = SysResult<BoxState>> + Send;

    /// Does one step; `state`: what there was before the first one.
    fn box_step(&self, step: &Step) -> impl Future<Output = SysResult<()>> + Send;
}

/// What came of it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Outcome {
    /// What there was before.
    pub state: BoxState,
    /// The steps done.
    pub done: Vec<Step>,
    /// The interfaces that could not be set up, with the reason.
    pub failed: BTreeMap<String, String>,
    /// What went wrong without harm (the ARP table, a leftover).
    pub notes: Vec<String>,
}

/// Puts `boxes` in place (none: removes every box interface with all that
/// belongs to it). A failure at one interface leaves the others alone; one
/// at the filter or the rules, which are for all, keeps every interface
/// that is not up yet down and without an address. An interface that goes
/// keeps its filter until it is down, and is there until its filter is gone:
/// where one of the two fails it is tried again the next time. `anew`:
/// another program changed the filter, so it is written again whatever its
/// hash says.
pub async fn put_in_place<S: BoxOps>(
    sys: &S,
    boxes: &[(&BoxSpec, &Live)],
    common: &Common,
    anew: bool,
) -> SysResult<Outcome> {
    let state = sys.box_state().await?;
    Ok(put_in_place_from(sys, state, boxes, common, anew).await)
}

/// [`put_in_place`] on a box that is as `state` says, just read: which
/// addresses `boxes` may have was decided on it.
pub async fn put_in_place_from<S: BoxOps>(
    sys: &S,
    mut state: BoxState,
    boxes: &[(&BoxSpec, &Live)],
    common: &Common,
    anew: bool,
) -> Outcome {
    if anew {
        for hash in [&mut state.filter, &mut state.arp].into_iter().flatten() {
            *hash = "?".into();
        }
    }
    let (steps, failed) = plan(boxes, common, &state);
    let mut out = Outcome {
        failed,
        ..Outcome::default()
    };
    // Why nothing may come up any more.
    let mut shut: Option<String> = None;
    // An interface that goes did not go down, and why: the filter stays as
    // it is.
    let mut open: Option<String> = None;
    // Those that go and still have their filter: not deleted with it.
    let mut bound: Vec<String> = Vec::new();
    for step in steps {
        let of = step.of();
        let adds = matches!(step, Step::Up(_, true) | Step::AddAddress(..))
            || matches!(&step, Step::AddRoute(r) if r.dev.is_some());
        if let Some(name) = &of {
            let goes = matches!(step, Step::DelLink(_) | Step::Up(_, false));
            if out.failed.contains_key(name) && !goes || bound.contains(name) {
                continue;
            }
            if let Some(why) = shut.as_ref().filter(|_| adds) {
                out.failed.insert(name.clone(), why.clone());
                continue;
            }
        }
        let filters = matches!(step, Step::Filter(_) | Step::Unfilter(..));
        let failed = match open.as_ref().filter(|_| filters) {
            Some(why) => why.clone(),
            None => match sys.box_step(&step).await {
                Ok(()) => {
                    out.done.push(step);
                    continue;
                }
                Err(e) => e.to_string(),
            },
        };
        let why = format!("cannot {}: {failed}", step.what());
        match (&step, of) {
            // (Deleting is tried again the next time.)
            (Step::Arp(_) | Step::DelRoute(_) | Step::DelRule(_), _) => out.notes.push(why),
            (Step::Up(_, false), Some(name)) => {
                open = Some(why.clone());
                out.failed.insert(name, why);
            }
            (Step::Filter(_) | Step::Unfilter(..), _) => {
                if let Step::Unfilter(_, names) = &step {
                    for name in names {
                        out.failed.entry(name.clone()).or_insert(why.clone());
                    }
                    bound.clone_from(names);
                }
                for (spec, _) in boxes {
                    let bare = state.links.get(&spec.name).is_some_and(|l| l.up)
                        && !state.filtered.contains(&spec.name);
                    if bare {
                        // Better no interface than one open to the VLAN.
                        let down = Step::Up(spec.name.clone(), false);
                        if let Err(e) = sys.box_step(&down).await {
                            out.notes.push(format!("cannot {}: {e}", down.what()));
                        }
                        out.failed.insert(spec.name.clone(), why.clone());
                    }
                }
                shut = Some(why);
            }
            (_, Some(name)) => {
                out.failed.insert(name, why);
            }
            (_, None) => shut = Some(why),
        }
    }
    // Without a step of its own that was refused an interface may still
    // lack what is for all of them.
    if let Some(why) = shut {
        out.notes.push(why);
    }
    out.state = state;
    out
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::super::route::tests::{self as samples, common, live};
    use super::*;
    use crate::config::{BoxInterface, BoxIpv6};
    use crate::sys::SysError;

    /// `wlh10` with a table that is wanderlan's: it removes no others.
    fn spec(settings: BoxInterface) -> BoxSpec {
        BoxSpec {
            table: super::super::TABLE_BASE + 10,
            ..samples::spec(settings)
        }
    }

    /// A kernel as far as the steps go.
    #[derive(Debug, Default)]
    struct Fake {
        state: Mutex<BoxState>,
        /// The step that fails, by the start of [`Step::what`].
        fails: Option<&'static str>,
        /// What was done, as [`Step::what`] says it.
        log: Mutex<Vec<String>>,
    }

    impl Fake {
        fn new(fails: Option<&'static str>) -> Self {
            let state = BoxState {
                bridges: [("br0".to_string(), 5)].into(),
                ..BoxState::default()
            };
            Self {
                state: Mutex::new(state),
                fails,
                log: Mutex::default(),
            }
        }

        fn log(&self) -> Vec<String> {
            std::mem::take(&mut self.log.lock().unwrap())
        }

        fn state(&self) -> BoxState {
            self.state.lock().unwrap().clone()
        }
    }

    impl BoxOps for Fake {
        async fn box_state(&self) -> SysResult<BoxState> {
            Ok(self.state())
        }

        async fn box_step(&self, step: &Step) -> SysResult<()> {
            let what = step.what();
            if self.fails.is_some_and(|f| what.starts_with(f)) {
                return Err(SysError::new(what, "no"));
            }
            self.log.lock().unwrap().push(what);
            let mut state = self.state.lock().unwrap();
            let state = &mut *state;
            match step.clone() {
                Step::DelAddress(name, net) => {
                    assert!(state.addresses.remove(&(name, net)).is_some());
                }
                Step::DelLink(name) => {
                    assert!(
                        !state.filtered.contains(&name),
                        "{name} deleted with its filter: Linux 6.12.0 to 6.12.5 panic"
                    );
                    assert!(state.links.remove(&name).is_some());
                    state.links.remove(&peer_name(&name));
                    state.addresses.retain(|(n, _), _| *n != name);
                    state
                        .routes
                        .retain(|r| r.dev.as_deref() != Some(name.as_str()));
                    state.sysctls.retain(|path, _| !path.contains(&name));
                }
                Step::DelRule(rule) => assert!(state.rules.remove(&rule)),
                Step::DelRoute(route) => assert!(state.routes.remove(&route)),
                Step::Create { name, port, mac } => {
                    let index = 10 + u32::try_from(state.links.len()).unwrap();
                    let end = |index, peer, mac| BoxLink {
                        index,
                        peer: Some(peer),
                        owned: true,
                        mac,
                        mtu: 1500,
                        ..BoxLink::default()
                    };
                    state.links.insert(name, end(index, index + 1, mac));
                    state.links.insert(port, end(index + 1, index, [0xfe; 6]));
                }
                Step::Mark(name) => state.links.get_mut(&name).unwrap().owned = true,
                Step::Mtu(name) => state.links.get_mut(&name).unwrap().mtu = MTU,
                Step::Filter(script) | Step::Unfilter(script, _) => {
                    let before = std::mem::take(&mut state.filtered);
                    state.filter = script
                        .split_once("comment \"wanderlan box ")
                        .map(|(_, rest)| rest.split('"').next().unwrap().to_string());
                    state.filtered = state
                        .links
                        .keys()
                        .filter(|n| script.contains(&format!("ingress device \"{n}\"")))
                        .cloned()
                        .collect();
                    for name in before.difference(&state.filtered) {
                        assert!(!state.links[name].up, "{name} up without its filter");
                    }
                }
                Step::Arp(script) => {
                    state.arp = script
                        .split_once("comment \"wanderlan box ")
                        .map(|(_, rest)| rest.split('"').next().unwrap().to_string());
                }
                Step::Sysctl(path, value) => {
                    state.sysctls.insert(path, value.into());
                }
                Step::Attach(name, bridge) => {
                    let link = state.links.get_mut(&name).unwrap();
                    link.master = state.bridges.get(&bridge).copied();
                    link.vlans.clear();
                }
                Step::Vlan(name, vid, others) => {
                    let link = state.links.get_mut(&name).unwrap();
                    link.vlans.retain(|v, _| !others.contains(v));
                    link.vlans.insert(vid, VlanFlags::NATIVE);
                }
                Step::Up(name, up) => {
                    if up && !is_port_name(&name) {
                        assert!(state.filtered.contains(&name), "{name} up without a filter");
                    }
                    state.links.get_mut(&name).unwrap().up = up;
                }
                Step::AddRule(rule) => assert!(state.rules.insert(rule)),
                Step::AddRoute(route) => {
                    let on_link = |r: &BoxRoute| {
                        r.table == route.table
                            && r.dev == route.dev
                            && route.gateway.is_some_and(|g| r.to.contains(&g))
                    };
                    assert!(
                        route.gateway.is_none() || state.routes.iter().any(on_link),
                        "no way to the gateway of {route:?}"
                    );
                    state.routes.insert(route);
                }
                Step::AddAddress(name, net) => {
                    assert!(state.links[&name].up);
                    assert!(
                        state
                            .rules
                            .iter()
                            .any(|r| r.from == Some(IpNet::from(net.addr()))),
                        "{net} without its rule"
                    );
                    state.addresses.insert((name, net), false);
                }
            }
            Ok(())
        }
    }

    #[tokio::test]
    async fn an_interface_comes_changes_and_goes() {
        let sys = Fake::new(None);
        let spec = spec(BoxInterface {
            ipv6: BoxIpv6::Slaac,
            routes: ["198.51.100.0/24".parse().unwrap()].into(),
            ..BoxInterface::default()
        });
        // Before DHCP answers: there, up, closed, without an address.
        let none = Live::default();
        let out = put_in_place(&sys, &[(&spec, &none)], &common(), false)
            .await
            .unwrap();
        assert!(out.failed.is_empty() && out.notes.is_empty(), "{out:?}");
        let state = sys.state();
        assert!(state.links.values().all(|l| l.up && l.owned));
        assert_eq!(state.links["wlhp10"].master, Some(5));
        assert!(state.addresses.is_empty() && state.rules.is_empty());

        // Then with two, and the second time nothing is to do.
        let live = Live {
            v6: Some("2001:db8:10::57/64".parse().unwrap()),
            ..live()
        };
        sys.log();
        let boxes = [(&spec, &live)];
        put_in_place(&sys, &boxes, &common(), false).await.unwrap();
        let log = sys.log();
        assert!(log[0].starts_with("put the filter"), "{log:?}");
        assert_eq!(sys.state().addresses.len(), 2);
        let out = put_in_place(&sys, &boxes, &common(), false).await.unwrap();
        assert_eq!(out.done, []);
        // Unless somebody was at the filter.
        let out = put_in_place(&sys, &boxes, &common(), true).await.unwrap();
        assert!(
            matches!(out.done[..], [Step::Filter(_), Step::Arp(_)]),
            "{:?}",
            out.done
        );

        // Another address: the old one goes first.
        let moved = Live {
            v4: Some("192.0.2.77/24".parse().unwrap()),
            ..live.clone()
        };
        sys.log();
        put_in_place(&sys, &[(&spec, &moved)], &common(), false)
            .await
            .unwrap();
        let log = sys.log();
        assert!(log[0].starts_with("take 192.0.2."), "{log:?}");
        assert!(
            sys.state()
                .addresses
                .contains_key(&("wlh10".into(), "192.0.2.77/24".parse().unwrap()))
        );

        // Another MAC address: a new pair.
        let other = BoxSpec {
            mac: Some([2, 0, 0, 0, 0, 9]),
            ..spec.clone()
        };
        put_in_place(&sys, &[(&other, &moved)], &common(), false)
            .await
            .unwrap();
        assert_eq!(sys.state().links["wlh10"].mac, [2, 0, 0, 0, 0, 9]);
        assert_eq!(sys.state().addresses.len(), 2);

        // Nothing is left.
        let out = put_in_place(&sys, &[], &Common::default(), false)
            .await
            .unwrap();
        assert!(out.failed.is_empty() && out.notes.is_empty(), "{out:?}");
        let mut left = sys.state();
        left.sysctls.clear();
        assert_eq!(left, Fake::new(None).state());
    }

    /// A second one, `wlh20`.
    fn second() -> BoxSpec {
        BoxSpec {
            vid: 20,
            name: "wlh20".into(),
            port: "wlhp20".into(),
            table: super::super::TABLE_BASE + 20,
            mac: Some([2, 0, 0, 0, 0, 20]),
            ..spec(BoxInterface::default())
        }
    }

    #[tokio::test]
    async fn gateways_change_independently_of_the_addresses_and_other_vlans() {
        let sys = Fake::new(None);
        let one = spec(BoxInterface {
            ipv6: BoxIpv6::Slaac,
            ..BoxInterface::default()
        });
        let two = second();
        let mut first = Live {
            v6: Some("2001:db8:10::57/64".parse().unwrap()),
            gateway6: Some("2001:db8:10::1".parse().unwrap()),
            ..live()
        };
        let other = Live {
            v4: Some("192.0.20.57/24".parse().unwrap()),
            gateway: Some("192.0.20.1".parse().unwrap()),
            ..Live::default()
        };
        let apply = async |first: &Live| {
            let boxes = [(&one, first), (&two, &other)];
            let out = put_in_place(&sys, &boxes, &common(), false).await.unwrap();
            assert!(out.failed.is_empty() && out.notes.is_empty(), "{out:?}");
            let state = sys.state();
            assert_eq!(state.rules, rules(&boxes, &common()).0);
            assert_eq!(state.routes, &routes(&one, first) | &routes(&two, &other));
            assert_eq!(state.filter, Some(filter(&boxes, &common()).hash));
            out.done
        };
        apply(&first).await;
        assert_eq!(sys.state().sysctls["ipv4/conf/wlh10/rp_filter"], "2");
        first.gateway = Some("192.0.2.2".parse().unwrap());
        let steps = apply(&first).await;
        assert!(matches!(&steps[..], [Step::DelRoute(_), Step::AddRoute(_)]));
        // Router lifetime ends before the address. The source rule and
        // unreachable route stay in place, also when DHCP loses its router.
        for v6 in [true, false] {
            if v6 {
                first.gateway6 = None;
            } else {
                first.gateway = None;
            }
            let steps = apply(&first).await;
            assert!(matches!(
                &steps[..],
                [Step::DelRoute(r), Step::Filter(_)] if r.to.addr().is_ipv6() == v6
            ));
        }
        assert!(apply(&first).await.is_empty());
    }

    #[tokio::test]
    async fn an_interface_that_goes_is_down_before_its_filter_and_there_until_it() {
        let sys = Fake::new(None);
        let (one, two) = (spec(BoxInterface::default()), second());
        let live = live();
        let none = Live::default();
        let both = [(&one, &live), (&two, &none)];
        let out = put_in_place(&sys, &both, &common(), false).await.unwrap();
        assert!(out.failed.is_empty() && out.notes.is_empty(), "{out:?}");
        assert_eq!(sys.state().filtered.len(), 2);

        // One goes: the other has its filter all the time, written once.
        sys.log();
        let out = put_in_place(&sys, &both[..1], &common(), false)
            .await
            .unwrap();
        assert!(out.failed.is_empty() && out.notes.is_empty(), "{out:?}");
        let log = sys.log();
        let gone = [
            "set wlh20 down",
            "take the filter off wlh20",
            "remove wlh20",
        ];
        assert_eq!(log[..3], gone, "{log:?}");
        assert!(
            !log.iter().any(|l| l.starts_with("put the filter")),
            "{log:?}"
        );
        assert_eq!(sys.state().filtered, ["wlh10".to_string()].into());

        // Then all of them (the service stops).
        let out = put_in_place(&sys, &[], &Common::default(), false)
            .await
            .unwrap();
        assert!(out.failed.is_empty() && out.notes.is_empty(), "{out:?}");
        let log = sys.log();
        let gone = [
            "set wlh10 down",
            "take the filter off wlh10",
            "remove wlh10",
        ];
        assert_eq!(log[..3], gone, "{log:?}");
        assert!(sys.state().links.is_empty() && sys.state().filter.is_none());
    }

    #[tokio::test]
    async fn an_interface_that_cannot_go_down_or_lose_its_filter_stays_closed() {
        let (one, two) = (spec(BoxInterface::default()), second());
        let live = live();
        let none = Live::default();
        let both = [(&one, &live), (&two, &none)];
        let anew = BoxSpec {
            mac: Some([2, 0, 0, 0, 0, 9]),
            ..two.clone()
        };
        // The second one goes, comes anew with another MAC address, or both
        // go; one of the two steps fails.
        let wants: [&[(&BoxSpec, &Live)]; 3] = [&both[..1], &[both[0], (&anew, &none)], &[]];
        for fails in ["set wlh20 down", "take the filter off"] {
            for want in wants {
                let sys = Fake::new(None);
                put_in_place(&sys, &both, &common(), false).await.unwrap();
                let before = sys.state();
                let mut sys = Fake {
                    fails: Some(fails),
                    ..sys
                };
                let out = put_in_place(&sys, want, &common(), false).await.unwrap();
                assert!(out.failed["wlh20"].contains(fails), "{out:?}");
                assert!(!out.notes.is_empty(), "tried again: {out:?}");
                let state = sys.state();
                assert_eq!(state.links["wlh20"].mac, before.links["wlh20"].mac);
                assert_eq!(state.links["wlh20"].up, fails.starts_with("set"));
                assert_eq!(state.filtered, before.filtered, "{fails}");
                assert_eq!(state.filter, before.filter);

                // The next time it goes.
                sys.fails = None;
                let out = put_in_place(&sys, want, &common(), false).await.unwrap();
                assert!(out.failed.is_empty() && out.notes.is_empty(), "{out:?}");
                let state = sys.state();
                assert_eq!(state.links.len(), 2 * want.len());
                assert_eq!(state.filtered.len(), want.len());
                assert!(
                    want.len() < 2 || state.links["wlh20"].mac == [2, 0, 0, 0, 0, 9],
                    "{state:?}"
                );
            }
        }
    }

    #[tokio::test]
    async fn without_its_filter_no_interface_comes_up() {
        let spec = spec(BoxInterface::default());
        let live = live();
        let boxes = [(&spec, &live)];
        let sys = Fake::new(Some("put the filter"));
        let out = put_in_place(&sys, &boxes, &common(), false).await.unwrap();
        assert!(out.failed["wlh10"].starts_with("cannot put the filter in place"));
        assert!(!sys.state().links["wlh10"].up);
        assert!(sys.state().addresses.is_empty());

        // Somebody flushed the ruleset and it cannot be put back: down.
        let sys = Fake::new(None);
        put_in_place(&sys, &boxes, &common(), false).await.unwrap();
        {
            let mut state = sys.state.lock().unwrap();
            state.filter = None;
            state.filtered.clear();
        }
        let sys = Fake {
            fails: Some("put the filter"),
            ..sys
        };
        let out = put_in_place(&sys, &boxes, &common(), false).await.unwrap();
        assert!(out.failed.contains_key("wlh10"));
        assert!(!sys.state().links["wlh10"].up);
    }

    #[tokio::test]
    async fn without_its_rules_no_interface_gets_an_address() {
        let spec = spec(BoxInterface::default());
        let live = live();
        for fails in ["add a routing rule", "add the route to 0.0.0.0/0"] {
            let sys = Fake::new(Some(fails));
            let out = put_in_place(&sys, &[(&spec, &live)], &common(), false)
                .await
                .unwrap();
            assert!(out.failed["wlh10"].contains(fails), "{out:?}");
            assert!(sys.state().addresses.is_empty());
        }
    }

    #[tokio::test]
    async fn what_others_left_on_an_interface_goes() {
        let sys = Fake::new(None);
        let spec = spec(BoxInterface::default());
        let live = live();
        let boxes = [(&spec, &live)];
        put_in_place(&sys, &boxes, &common(), false).await.unwrap();
        let stray = BoxRoute {
            table: super::super::route::MAIN,
            to: "0.0.0.0/0".parse().unwrap(),
            dev: Some("wlh10".into()),
            gateway: Some("192.0.2.1".parse().unwrap()),
            src: None,
        };
        {
            let mut state = sys.state.lock().unwrap();
            state.routes.insert(stray.clone());
            state.addresses.insert(
                ("wlh10".to_string(), "198.51.100.8/24".parse().unwrap()),
                false,
            );
        }
        let out = put_in_place(&sys, &boxes, &common(), false).await.unwrap();
        assert_eq!(out.done.len(), 2, "{:?}", out.done);
        assert!(!sys.state().routes.contains(&stray));
        assert_eq!(sys.state().addresses.len(), 1);
    }

    #[test]
    fn another_program_keeps_its_interface() {
        let spec = spec(BoxInterface::default());
        let live = live();
        let state = BoxState {
            bridges: [("br0".to_string(), 5)].into(),
            links: [("wlh10".to_string(), BoxLink::default())].into(),
            ..BoxState::default()
        };
        let (steps, refused) = plan(&[(&spec, &live)], &common(), &state);
        assert!(
            !steps
                .iter()
                .any(|s| matches!(s, Step::DelLink(_) | Step::Create { .. })),
            "{steps:?}"
        );
        assert!(refused["wlh10"].contains("not of wanderlan"));
        // A pair without the mark (a crash) is ours, and goes or stays.
        let end = |index, peer| BoxLink {
            index,
            peer: Some(peer),
            mac: spec.mac.unwrap(),
            mtu: 1500,
            ..BoxLink::default()
        };
        let state = BoxState {
            links: [
                ("wlh10".to_string(), end(7, 8)),
                ("wlhp10".to_string(), end(8, 7)),
            ]
            .into(),
            ..state
        };
        let (steps, _) = plan(&[], &common(), &state);
        assert_eq!(steps, [Step::DelLink("wlh10".into())]);
        let (steps, refused) = plan(&[(&spec, &live)], &common(), &state);
        assert!(refused.is_empty() && steps.contains(&Step::Mark("wlh10".into())));
    }
}
