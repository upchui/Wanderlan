//! The local internet breakout in the kernel (see [`crate::breakout`]).
//!
//! Its veth pairs are links like the others (created, attached, given their
//! VLAN by the reconciliation), and which frames go to a router (and that
//! nothing of a router reaches a tunnel) is up to the BPF programs of the
//! trunk ports, tunnels and breakout ports ([`super::hook::BreakoutHook`],
//! see [`crate::datapath`]). Everything else is one piece, written and
//! compared as a whole ([`BreakoutState`]):
//! * the nftables table `inet wanderlan-breakout` (marks, MSS, masquerade,
//!   the fast path), written in the syntax of `nft -f`, recognised by the
//!   hash in its comment;
//! * the routing rules and routes back to the routers (and out of a fixed
//!   uplink), recognised by their protocol ([`crate::breakout::RT_PROTOCOL`]);
//! * the address of each router ([`crate::breakout::ROUTER_ADDRESS`]) and the
//!   static forwarding entry of its MAC address on its bridge port;
//! * the sysctls: forwarding on the routers and the uplinks, IPv6
//!   forwarding. What wanderlan changes on interfaces that are not its own
//!   (and globally) is written down first (with the boot, in
//!   [`RESTORE_FILE`]) and put back when it is no longer needed.
//!
//! The table `bridge wanderlan-breakout` of 1.1.x (which frames go to a
//! router, by the bridge meta of nftables or the names of the trunk ports)
//! goes in the same `nft -f` as the new inet table is written: the
//! reconciliation writes it after the programs that do it now are in place.
//!
//! The fast path ([`BreakoutSpec::fastpath`]) is a flowtable of the table:
//! a connection of the devices, once established and accepted by the
//! forward chains of the box, goes from the ingress hook of the router or
//! the uplink straight out of the other one, past connection tracking,
//! routing and every firewall (in software: with a veth in the path there
//! is no offload to hardware). The BPF programs of the uplinks still see
//! every packet (tc runs before the ingress hook of nftables). What stays
//! on the full way: fragments, packets with IP options or larger than the
//! MTU of the way out, and the end of a connection (FIN, RST); a flow that
//! idles for 30 s goes back to it too, and one out of a point-to-point
//! uplink whose route changes. Out of an Ethernet uplink and to the router
//! a flow sends to the MAC address of the next hop, past the routes and the
//! neighbour table, so the kernel never notices a new gateway: the table
//! names the next hops ([`BreakoutSpec::next_hops`]), and a new gateway or
//! a new MAC address of it writes the table anew like any other change of
//! it (the next round notices it, within one interval of the
//! reconciliation). A change of the table (an exception, an uplink or its
//! gateway, a breakout, UPnP, the setting) writes it anew in one
//! transaction, and its flowtable with it: every flow takes the full way
//! again, so the new rules see its next packet (no flush of connection
//! tracking is needed). Connections that took the fast path pass the rules
//! of other firewalls of the box no more, though, until they end or idle:
//! the one real difference.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

use ipnet::IpNet;
use sha2::{Digest, Sha256};

use super::{SysError, SysResult};
use crate::breakout::{
    BACK_TABLE_BASE, FWD_MARK_BASE, MARK_BASE, MARK_MASK, OUT_TABLE_BASE, REFLECT_MARK_BASE,
    ROUTER_ADDRESS, ROUTER_PREFIX, RULE_PRIORITY, not_public_v4, not_public_v6,
};
use crate::fwcheck::strict;

/// Priority of the routing rule of the way back of NAT reflection: before
/// the rule that sends what comes from a router out of a fixed uplink.
pub const REFLECT_PRIORITY: u32 = RULE_PRIORITY - 1;

/// Name of the nftables table (family inet; 1.1.x had one of family bridge
/// too).
pub const TABLE: &str = "wanderlan-breakout";
/// Start of the comment of the table; the hash of its rules follows.
pub(super) const COMMENT_PREFIX: &str = "wanderlan breakout ";
/// Name of the flowtable of the fast path in the table.
const FLOWTABLE: &str = "ft";
/// Name of the table [`probe_fastpath`] makes and removes again.
const PROBE_TABLE: &str = "wanderlan-probe";
/// Where the sysctls are.
pub const SYSCTL_ROOT: &str = "/proc/sys/net";
/// What wanderlan changed on interfaces that are not its own, to put back.
pub const RESTORE_FILE: &str = "/var/lib/wanderlan/breakout-sysctl";
/// The boot the restore file belongs to (after a reboot the kernel has its
/// own values again).
const BOOT_ID: &str = "/proc/sys/kernel/random/boot_id";

/// How the traffic of one family of a breakout leaves the box.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Egress {
    /// Like the box's own traffic: by the main routing table, which sends
    /// it out `dev` now (the default route).
    Main {
        /// The interface the default route leaves by.
        dev: String,
    },
    /// Out of `dev`, whatever the main table says: via `gateway` (the
    /// gateway of the default route of `dev`), or straight out of a
    /// point-to-point interface.
    Fixed {
        /// The interface.
        dev: String,
        /// The next hop; `None`: point to point.
        gateway: Option<IpAddr>,
    },
}

impl Egress {
    /// The interface it leaves by.
    pub fn dev(&self) -> &str {
        match self {
            Self::Main { dev } | Self::Fixed { dev, .. } => dev,
        }
    }
}

/// One VLAN of a segment with a local breakout.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct BreakoutSpec {
    /// The bridge of the segment.
    pub bridge: String,
    /// The VLAN (in the network).
    pub vid: u16,
    /// Its number in marks and tables ([`crate::breakout::id`]).
    pub id: u16,
    /// The router end (in the IP stack).
    pub router: String,
    /// The bridge port end.
    pub port: String,
    /// The MAC address of the router end.
    pub mac: [u8; 6],
    /// The trunk ports of the segment: only frames from them break out.
    pub trunks: Vec<String>,
    /// Those of them where the VLAN is the native one (untagged frames
    /// belong to it there).
    pub untagged: Vec<String>,
    /// Destinations that still go through the tunnel.
    pub except: BTreeSet<IpNet>,
    /// How IPv4 leaves, or why it does not break out.
    pub v4: Result<Egress, String>,
    /// How IPv6 leaves, or why it does not break out.
    pub v6: Result<Egress, String>,
    /// The sysctls it needs (path below [`SYSCTL_ROOT`] → value).
    pub sysctls: BTreeMap<String, String>,
    /// Its devices may open ports on the uplink: the box answers UPnP and
    /// NAT-PMP (see [`crate::upnp`]).
    pub upnp: bool,
    /// NAT-PMP too (with `upnp`): it trusts the source address of its
    /// requests, so it can be switched off on its own.
    pub natpmp: bool,
    /// The ports they opened (IPv4).
    pub mappings: Vec<crate::upnp::PortMapping>,
    /// Its established connections take the fast path (see the top of this
    /// module): the kernel has flowtables and the setting allows it. The
    /// box's, so every breakout has the same (the table has it for all of
    /// them if one has it).
    pub fastpath: bool,
    /// Its public destinations break out: a breakout of the VLAN. False:
    /// the router is there only for the port forwards (nothing of the
    /// devices leaves by it but the answers of their forwards).
    pub public: bool,
    /// The port forwards to devices of the VLAN that are on (see
    /// [`crate::forward`]); those of a family that does not leave by `v4` /
    /// `v6` (an IPv6 one without a breakout) are not in place.
    pub forwards: Vec<crate::forward::Forward>,
    /// The next hops of the families that break out, as "uplink gateway
    /// MAC address" (`eth1 192.0.2.1 52:54:00:12:34:56`; without the MAC
    /// address while the box knows none; none out of a point-to-point
    /// uplink). The fast path sends to the MAC address, past routing: the
    /// table names them, so that a new one writes it anew.
    pub next_hops: Vec<String>,
    /// Its breakout check (see [`crate::fwcheck`]); off where `public` is
    /// not.
    pub check: crate::config::BreakoutCheck,
}

impl BreakoutSpec {
    /// The connection mark of its connections (and the number of its way
    /// back).
    pub fn mark(&self) -> u32 {
        MARK_BASE | u32::from(self.id)
    }

    /// The connection mark of the connections of its port mappings.
    pub fn upnp_mark(&self) -> u32 {
        crate::upnp::UPNP_MARK_BASE | u32::from(self.id)
    }

    /// The uplink a family leaves by where it is a fixed one (the setting,
    /// not the interface of the default route) and in place.
    pub fn fixed_uplink(&self, v6: bool) -> Option<&str> {
        match if v6 { &self.v6 } else { &self.v4 } {
            Ok(Egress::Fixed { dev, .. }) => Some(dev),
            _ => None,
        }
    }

    /// The uplink of its UPnP: the one IPv4 leaves by, where it has UPnP.
    pub fn upnp_uplink(&self) -> Option<&str> {
        self.v4.as_ref().ok().filter(|_| self.upnp).map(Egress::dev)
    }

    /// True if it answers NAT-PMP (with UPnP, unless switched off).
    pub fn natpmp_on(&self) -> bool {
        self.upnp_uplink().is_some() && self.natpmp
    }

    /// Its new connections wait for the verdict of the breakout check
    /// (see [`crate::fwcheck::strict`]).
    pub fn strict(&self) -> bool {
        self.public && self.check.strict()
    }

    /// True if at least one family breaks out.
    pub fn active(&self) -> bool {
        self.v4.is_ok() || self.v6.is_ok()
    }

    /// The connection mark of the connections of its port forwards from
    /// outside.
    pub fn fwd_mark(&self) -> u32 {
        crate::breakout::FWD_MARK_BASE | u32::from(self.id)
    }

    /// The connection mark of those of its devices by the public address
    /// of the box (NAT reflection).
    pub fn reflect_mark(&self) -> u32 {
        crate::breakout::REFLECT_MARK_BASE | u32::from(self.id)
    }

    /// How the family of `forward` leaves, or why it does not: IPv6 only
    /// with a breakout.
    pub fn forward_egress(&self, forward: &crate::forward::Forward) -> Result<&Egress, String> {
        if forward.is_v6() && !self.public {
            return Err(format!(
                "an IPv6 device needs a breakout of VLAN {}",
                self.vid
            ));
        }
        let egress = if forward.is_v6() { &self.v6 } else { &self.v4 };
        egress.as_ref().map_err(Clone::clone)
    }

    /// The port forwards in place, with the uplink they come in at.
    pub fn forwards_on(&self) -> impl Iterator<Item = (&crate::forward::Forward, &str)> {
        self.forwards
            .iter()
            .filter_map(|f| self.forward_egress(f).ok().map(|e| (f, e.dev())))
    }

    /// True if the devices of the VLAN reach `forward` by the public
    /// address of the box through its router (NAT reflection): only with a
    /// breakout, which brings their packets to the public address there.
    /// Without one they go to the gateway of the network, out to the
    /// internet and come back in at the uplink.
    pub fn reflects(&self, forward: &crate::forward::Forward) -> bool {
        forward.reflection && self.public && self.forward_egress(forward).is_ok()
    }

    /// True if a device does not send its answers to `from` to the router,
    /// so that the box stands in for this sender of a port forward (the
    /// rules of [`forward_snat`]).
    fn stands_in_for(&self, from: IpAddr) -> bool {
        let keep = keep_ranges(self);
        !self.public
            || match from {
                IpAddr::V4(a) => in_ranges(&keep.v4, u32::from(a)),
                IpAddr::V6(a) => in_ranges(&keep.v6, u128::from(a)),
            }
    }

    /// True if the frames to its address ([`crate::breakout::ROUTER_ADDRESS`])
    /// go to it: the answers of the devices to a sender it stands in for.
    pub fn takes_router_address(&self) -> bool {
        self.forwards_on().any(|(f, _)| !f.is_v6())
    }
}

/// A routing rule of the breakout.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RuleSpec {
    /// Its priority: [`crate::breakout::RULE_PRIORITY`], the way back of
    /// NAT reflection one before it (before the rule of a fixed uplink).
    pub priority: u32,
    /// IPv6 instead of IPv4.
    pub v6: bool,
    /// Packets with this mark (the answers of a breakout); 0, with the
    /// table 0: those without [`strict::GUARD_BIT`] (nobody let their
    /// connection through), which go nowhere
    /// ([`RuleSpec::unguarded`]).
    pub fwmark: Option<u32>,
    /// Packets from this interface (a router with a fixed uplink).
    pub iif: Option<String>,
    /// Packets to this interface (the way back of the fast path to a
    /// router).
    pub oif: Option<String>,
    /// The table they are looked up in.
    pub table: u32,
}

impl RuleSpec {
    /// What comes from a router in strict mode without the mark of our
    /// rules has no route: the kernel drops it where the table is gone.
    fn unguarded(router: &str, v6: bool) -> Self {
        Self {
            priority: REFLECT_PRIORITY,
            v6,
            fwmark: Some(0),
            iif: Some(router.to_string()),
            oif: None,
            table: 0,
        }
    }

    /// True for [`RuleSpec::unguarded`].
    pub fn drops(&self) -> bool {
        self.fwmark == Some(0) && self.table == 0
    }
}

/// A default route of the breakout.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RouteSpec {
    /// IPv6 instead of IPv4.
    pub v6: bool,
    /// The table.
    pub table: u32,
    /// The interface.
    pub dev: String,
    /// The next hop; `None`: straight out of `dev`.
    pub gateway: Option<IpAddr>,
}

/// The static forwarding entry of a router's MAC address on its port.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct StaticFdb {
    /// The bridge port.
    pub port: String,
    /// The MAC address of the router.
    pub mac: [u8; 6],
    /// The VLAN.
    pub vid: u16,
}

/// A sysctl wanderlan changed: what it was and what wanderlan set.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Changed {
    /// The value before.
    pub original: String,
    /// The value wanderlan wrote.
    pub set: String,
    /// For IPv4 forwarding of an interface: whether forwarding was on for
    /// the whole box then (`ip_forward`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub global: Option<String>,
}

/// Everything of the breakouts besides their veth pairs (and the programs
/// on the interfaces).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BreakoutState {
    /// The hash of the nftables table; `None` without it.
    pub nft: Option<String>,
    /// The table `bridge wanderlan-breakout` of 1.1.x is there.
    pub old_bridge: bool,
    /// The hash of the table of the port mappings ([`UPNP_TABLE`]); `None`
    /// without it.
    pub upnp: Option<String>,
    /// The devices of the flowtable of the fast path; empty without it. Up
    /// to kernel 6.15 the flowtable loses an interface that goes away, and
    /// does not take it back when it comes again: the table is written
    /// anew then.
    pub fastpath: BTreeSet<String>,
    /// The routing rules.
    pub rules: BTreeSet<RuleSpec>,
    /// The routes.
    pub routes: BTreeSet<RouteSpec>,
    /// The routers with their address.
    pub addresses: BTreeSet<String>,
    /// The static forwarding entries.
    pub fdb: BTreeSet<StaticFdb>,
    /// The values of the sysctls asked for.
    pub sysctls: BTreeMap<String, String>,
    /// What wanderlan changed outside its own interfaces, to put back.
    pub changed: BTreeMap<String, Changed>,
}

impl BreakoutState {
    /// True if nothing of the breakout is left outside its own interfaces.
    pub fn is_empty(&self) -> bool {
        self.nft.is_none()
            && !self.old_bridge
            && self.upnp.is_none()
            && self.rules.is_empty()
            && self.routes.is_empty()
            && self.changed.is_empty()
    }

    /// True if `self` (observed) is what `want` asks for: the same rules,
    /// and nothing changed that `want` no longer needs.
    pub fn satisfies(&self, want: &Self) -> bool {
        self.nft == want.nft
            && self.old_bridge == want.old_bridge
            && self.upnp == want.upnp
            && self.fastpath == want.fastpath
            && self.rules == want.rules
            && self.routes == want.routes
            && self.addresses == want.addresses
            && self.fdb == want.fdb
            && want
                .sysctls
                .iter()
                .all(|(path, value)| self.sysctls.get(path) == Some(value))
            && self
                .changed
                .keys()
                .all(|path| want.sysctls.contains_key(path))
    }

    /// True if `self` (observed) holds all that the router of `spec` needs
    /// for a family (`v6`), but its veth pair: the sysctls, its address, its
    /// forwarding entry, the routes and routing rules of the family, and
    /// the table of wanderlan. The rules are written after the table
    /// ([`BreakoutOps::set_breakout`]), so with them the table has the
    /// breakout too, unless someone else removed it since (`nft flush
    /// ruleset`, a firewall that starts anew): its router can route what
    /// goes to it.
    ///
    /// Only what it needs: a breakout that stands keeps its frames while
    /// something else of it is still to be put in place. Its connections
    /// would go through the tunnel meanwhile, and be cut when they come
    /// back. So these do not count:
    /// * the other family (IPv6 that comes later than IPv4);
    /// * `accept_ra` of other interfaces than the router: it keeps the
    ///   default routes of the box, and is wanted for every interface that
    ///   comes (that of a container, say);
    /// * the way back of NAT reflection (a port forward that is added).
    pub fn holds(&self, spec: &BreakoutSpec, v6: bool) -> bool {
        let (family, other) = if v6 {
            (&spec.v6, "ipv4/")
        } else {
            (&spec.v4, "ipv6/")
        };
        if family.is_err() {
            return false;
        }
        let mut bare = spec.clone();
        bare.forwards.clear();
        *(if v6 { &mut bare.v4 } else { &mut bare.v6 }) = Err(String::new());
        let want = wanted(std::slice::from_ref(&bare));
        let own_ra = conf(true, &spec.router, "accept_ra");
        self.nft.as_deref().is_some_and(|hash| hash != "?")
            && self.addresses.contains(&spec.router)
            && want.fdb.is_subset(&self.fdb)
            && want.routes.is_subset(&self.routes)
            && want.rules.is_subset(&self.rules)
            && spec
                .sysctls
                .iter()
                .filter(|(path, _)| !path.starts_with(other))
                .filter(|(path, _)| !path.ends_with("/accept_ra") || **path == own_ra)
                .all(|(path, value)| self.sysctls.get(path) == Some(value))
    }
}

/// What the system should hold for `specs` (the breakouts whose veth pairs
/// are in place).
pub fn wanted(specs: &[BreakoutSpec]) -> BreakoutState {
    let upnp = upnp_body(specs);
    let mut state = BreakoutState {
        nft: (!specs.is_empty()).then(|| nft_hash(&nft_body(specs))),
        upnp: (!upnp.is_empty()).then(|| nft_hash(&upnp)),
        fastpath: fastpath_devices(specs),
        ..BreakoutState::default()
    };
    for spec in specs {
        state.addresses.insert(spec.router.clone());
        state.fdb.insert(StaticFdb {
            port: spec.port.clone(),
            mac: spec.mac,
            vid: spec.vid,
        });
        state.sysctls.extend(spec.sysctls.clone());
        if spec.strict() {
            for v6 in [false, true] {
                state.rules.insert(RuleSpec::unguarded(&spec.router, v6));
            }
        }
        for (v6, egress) in [(false, &spec.v4), (true, &spec.v6)] {
            let Ok(egress) = egress else { continue };
            let back = BACK_TABLE_BASE | u32::from(spec.id);
            // The answers come in from the uplink; the box's own messages
            // about them (ICMP errors) from itself. Packets with the mark
            // from elsewhere (a tool that copies conntrack marks to all
            // packets) keep their way.
            for iif in [egress.dev(), "lo"] {
                state.rules.insert(RuleSpec {
                    priority: RULE_PRIORITY,
                    v6,
                    fwmark: Some(spec.mark()),
                    iif: Some(iif.to_string()),
                    oif: None,
                    table: back,
                });
            }
            // The fast path looks the way back up by the destination and
            // the router as the interface out (no mark, the interface in
            // is the loopback): IPv4 finds it by the interface alone, IPv6
            // would take the default route of the main table.
            if has_fastpath(specs) {
                state.rules.insert(RuleSpec {
                    priority: RULE_PRIORITY,
                    v6,
                    fwmark: None,
                    iif: None,
                    oif: Some(spec.router.clone()),
                    table: back,
                });
            }
            state.routes.insert(RouteSpec {
                v6,
                table: back,
                dev: spec.router.clone(),
                gateway: None,
            });
            // NAT reflection: what a device sends to the public address of
            // the box goes back into the VLAN to the device of the forward,
            // and so do the answers (the mark set for both directions).
            if spec
                .forwards
                .iter()
                .any(|f| f.is_v6() == v6 && spec.reflects(f))
            {
                // (Not by the mark of the breakout: the source checks of
                // an uplink ask for the way back from the router, by the
                // mark of the answer.)
                state.rules.insert(RuleSpec {
                    priority: REFLECT_PRIORITY,
                    v6,
                    fwmark: Some(spec.reflect_mark()),
                    iif: Some(spec.router.clone()),
                    oif: None,
                    table: back,
                });
            }
            if let Egress::Fixed { dev, gateway } = egress {
                let out = OUT_TABLE_BASE | u32::from(spec.id);
                state.rules.insert(RuleSpec {
                    priority: RULE_PRIORITY,
                    v6,
                    fwmark: None,
                    iif: Some(spec.router.clone()),
                    oif: None,
                    table: out,
                });
                state.routes.insert(RouteSpec {
                    v6,
                    table: out,
                    dev: dev.clone(),
                    gateway: *gateway,
                });
            }
        }
    }
    state
}

/// True if the table has the fast path ([`BreakoutSpec::fastpath`]).
fn has_fastpath(specs: &[BreakoutSpec]) -> bool {
    specs.iter().any(|s| s.fastpath)
}

/// The devices of the flowtable of the fast path: every router and the
/// uplink of every family that breaks out (a connection is offloaded only
/// where both its ways are in it); empty without the fast path.
pub fn fastpath_devices(specs: &[BreakoutSpec]) -> BTreeSet<String> {
    if !has_fastpath(specs) {
        return BTreeSet::new();
    }
    specs
        .iter()
        .flat_map(|s| {
            let uplinks = [&s.v4, &s.v6]
                .into_iter()
                .filter_map(|e| e.as_ref().ok().map(Egress::dev));
            std::iter::once(s.router.as_str()).chain(uplinks)
        })
        .map(str::to_string)
        .collect()
}

/// Whether the rules can name the interface `dev` (`iifname "…"`). The
/// kernel takes a name that they cannot: nftables has no way to write a
/// `"` in one (it ends there, and what follows is read as rules), and one
/// that ends with a `*` stands for every interface that starts so. Every
/// other name is taken as it is between the quotation marks.
pub fn nameable(dev: &str) -> bool {
    !dev.contains('"') && !dev.ends_with('*')
}

/// A set of interface names in nft syntax ([`nameable`] ones).
fn names<'a>(names: impl IntoIterator<Item = &'a str>) -> String {
    let unique: BTreeSet<&str> = names.into_iter().collect();
    let quoted: Vec<String> = unique.iter().map(|n| format!("\"{n}\"")).collect();
    quoted.join(", ")
}

/// The destinations of a breakout that go through the tunnel, per family.
fn keep(spec: &BreakoutSpec) -> (Vec<String>, Vec<String>) {
    let mut v4: Vec<String> = not_public_v4().iter().map(ToString::to_string).collect();
    let mut v6: Vec<String> = not_public_v6().iter().map(ToString::to_string).collect();
    for net in &spec.except {
        match net {
            IpNet::V4(n) => v4.push(n.to_string()),
            IpNet::V6(n) => v6.push(n.to_string()),
        }
    }
    (v4, v6)
}

/// The destinations of a breakout that go through the tunnel ([`keep`]) as
/// ranges of addresses, first and last, per family: sorted, neither
/// overlapping nor touching (what the BPF programs compare, see
/// [`super::hook::Divert`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeepRanges {
    /// IPv4.
    pub v4: Vec<(u32, u32)>,
    /// IPv6.
    pub v6: Vec<(u128, u128)>,
}

/// The [`KeepRanges`] of `spec`.
pub fn keep_ranges(spec: &BreakoutSpec) -> KeepRanges {
    let mut v4: Vec<(u32, u32)> = not_public_v4()
        .iter()
        .map(|n| (u32::from(n.network()), u32::from(n.broadcast())))
        .collect();
    let mut v6: Vec<(u128, u128)> = not_public_v6()
        .iter()
        .map(|n| (u128::from(n.network()), u128::from(n.broadcast())))
        .collect();
    for net in &spec.except {
        match net {
            IpNet::V4(n) => v4.push((u32::from(n.network()), u32::from(n.broadcast()))),
            IpNet::V6(n) => v6.push((u128::from(n.network()), u128::from(n.broadcast()))),
        }
    }
    KeepRanges {
        v4: merged(v4, |a| a.saturating_add(1)),
        v6: merged(v6, |a| a.saturating_add(1)),
    }
}

/// Ranges sorted, those that overlap or touch (`next`: the address after
/// one) made one, as `auto-merge` of an interval set of nftables.
fn merged<T: Copy + Ord>(mut ranges: Vec<(T, T)>, next: impl Fn(T) -> T) -> Vec<(T, T)> {
    ranges.sort_unstable();
    let mut out: Vec<(T, T)> = Vec::new();
    for (first, last) in ranges {
        match out.last_mut() {
            Some((_, end)) if first <= next(*end) => *end = (*end).max(last),
            _ => out.push((first, last)),
        }
    }
    out
}

/// True if one of the ranges `of` ([`KeepRanges`]) has `address`.
fn in_ranges<T: Copy + Ord>(of: &[(T, T)], address: T) -> bool {
    of.iter()
        .any(|(first, last)| (*first..=*last).contains(&address))
}

/// The rules of the table, without its comment.
fn nft_body(specs: &[BreakoutSpec]) -> String {
    let mut out = String::new();
    let routers = names(specs.iter().map(|s| s.router.as_str()));

    // The IP stack: marks for the way back, MSS, masquerade.
    let _ = writeln!(out, "table inet {TABLE} {{");
    let _ = writeln!(out, "  comment \"@COMMENT@\"");
    let _ = writeln!(
        out,
        "  set routers {{ type ifname; elements = {{ {routers} }} }}"
    );
    for spec in specs {
        let (v4, v6) = keep(spec);
        let _ = writeln!(
            out,
            "  set keep4_{} {{ type ipv4_addr; flags interval; auto-merge; elements = {{ {} }} }}",
            spec.id,
            v4.join(", ")
        );
        let _ = writeln!(
            out,
            "  set keep6_{} {{ type ipv6_addr; flags interval; auto-merge; elements = {{ {} }} }}",
            spec.id,
            v6.join(", ")
        );
    }
    // The fast path (see the top of this module). Writing the table anew
    // empties it: every connection takes the full way again, past the
    // rules as they are now.
    let fastpath = fastpath_devices(specs);
    if !fastpath.is_empty() {
        // Its flows send to the MAC address of the next hop, which no route
        // or neighbour change reaches: with them in the hash, a new one
        // writes the table anew.
        let hops: BTreeSet<&str> = specs
            .iter()
            .flat_map(|s| s.next_hops.iter().map(String::as_str))
            .collect();
        if !hops.is_empty() {
            let hops: Vec<&str> = hops.into_iter().collect();
            let _ = writeln!(out, "  # the fast path sends via: {}", hops.join(", "));
        }
        let _ = writeln!(out, "  flowtable {FLOWTABLE} {{");
        out.push_str("    hook ingress priority 0\n");
        let _ = writeln!(
            out,
            "    devices = {{ {} }}",
            names(fastpath.iter().map(String::as_str))
        );
        out.push_str("  }\n");
    }
    out.push_str("  chain prerouting {\n");
    out.push_str("    type filter hook prerouting priority mangle; policy accept;\n");
    for spec in specs {
        if spec.strict() {
            out.push_str(&strict::gate_prerouting(&spec.router, spec.id));
            continue;
        }
        let _ = writeln!(
            out,
            "    iifname \"{}\" ct state new ct mark set 0x{:08x}",
            spec.router,
            spec.mark()
        );
    }
    let _ = writeln!(
        out,
        "    ct direction reply ct mark and 0x{MARK_MASK:08x} == 0x{MARK_BASE:08x} meta mark set ct mark"
    );
    // The port forwards take the way to their router (both ways with NAT
    // reflection, by a mark of its own, see [`wanted`]); the first packet
    // got its mark with its DNAT.
    for spec in specs.iter().filter(|s| s.forwards_on().next().is_some()) {
        let _ = writeln!(
            out,
            "    ct direction original ct mark 0x{:08x} meta mark set 0x{:08x}",
            spec.fwd_mark(),
            spec.mark()
        );
        if spec.forwards.iter().any(|f| spec.reflects(f)) {
            let _ = writeln!(
                out,
                "    ct mark 0x{0:08x} meta mark set 0x{0:08x}",
                spec.reflect_mark()
            );
        }
    }
    out.push_str("  }\n");
    let strict: Vec<(&str, u16)> = specs
        .iter()
        .filter(|s| s.strict())
        .map(|s| (s.router.as_str(), s.id))
        .collect();
    if !strict.is_empty() {
        out.push_str(&strict::gate_route(&strict));
    }
    let forwards = specs.iter().any(|s| s.forwards_on().next().is_some());
    let mss = "    iifname @routers tcp flags syn tcp option maxseg size set rt mtu\n    oifname @routers tcp flags syn tcp option maxseg size set rt mtu\n";
    out.push_str("  chain forward {\n");
    out.push_str("    type filter hook forward priority filter; policy accept;\n");
    for spec in specs.iter().filter(|s| s.strict()) {
        out.push_str(&strict::gate_unmark(&spec.router, spec.id));
    }
    // The connections of the port forwards pass the rules below (to private
    // senders, from a router to itself), after their MSS.
    if forwards {
        out.push_str(mss);
        let _ = writeln!(
            out,
            "    ct mark and 0x{MARK_MASK:08x} == 0x{FWD_MARK_BASE:08x} accept"
        );
        let _ = writeln!(
            out,
            "    ct mark and 0x{MARK_MASK:08x} == 0x{REFLECT_MARK_BASE:08x} accept"
        );
    }
    // What connection tracking took away from its connection, or never had
    // one, has no address translation either: it would leave with the
    // address of the device. Only such packets: a packet of a running
    // connection that comes late or twice keeps its connection (the kernel
    // passes it as it is: `NFCT_TCP_IGNORE`, 6.12 to 6.18), and one of a
    // connection that was on the fast path too (its window is not looked
    // at). Left without one are a wrong checksum, impossible flags, and
    // what lies beyond the window the other end opened.
    out.push_str("    ct state invalid,untracked iifname @routers drop\n");
    for spec in specs.iter().filter(|s| s.strict()) {
        out.push_str(&strict::gate_forward(&spec.router, spec.id));
    }
    out.push_str("    iifname @routers oifname @routers drop\n");
    // Only to the public destinations: a device of the VLAN never reaches
    // the networks of the box this way.
    for spec in specs {
        let _ = writeln!(
            out,
            "    iifname \"{}\" ip daddr @keep4_{} drop",
            spec.router, spec.id
        );
        let _ = writeln!(
            out,
            "    iifname \"{}\" ip6 daddr @keep6_{} drop",
            spec.router, spec.id
        );
    }
    // Only out of its uplink (not into other networks of the box); a family
    // that does not break out not at all (a device that sends it to the
    // router anyway would reach the main table of the box).
    for spec in specs {
        for (family, egress) in [("ipv4", &spec.v4), ("ipv6", &spec.v6)] {
            match egress {
                Ok(egress) => {
                    let _ = writeln!(
                        out,
                        "    iifname \"{}\" meta nfproto {family} oifname != \"{}\" drop",
                        spec.router,
                        egress.dev()
                    );
                }
                // (One only for port forwards drops everything below.)
                Err(_) if spec.public => {
                    let _ = writeln!(
                        out,
                        "    iifname \"{}\" meta nfproto {family} drop",
                        spec.router
                    );
                }
                Err(_) => {}
            }
        }
    }
    // A router only for port forwards forwards nothing else.
    for spec in specs.iter().filter(|s| !s.public) {
        let _ = writeln!(out, "    iifname \"{}\" drop", spec.router);
    }
    if !forwards {
        out.push_str(mss);
    }
    out.push_str("  }\n");
    // Into the fast path: the connections the devices opened (not those of
    // the port mappings, whose mark is another: a port that closes must
    // not stay open in it), once established (a SYN sent again never
    // skips the MSS above), only after the forward chains of the box: this
    // one, iptables, Docker and ufw (0), firewalld (10), security (50).
    if !fastpath.is_empty() {
        out.push_str("  chain fastpath {\n");
        out.push_str("    type filter hook forward priority 100; policy accept;\n");
        let _ = writeln!(
            out,
            "    iifname @routers ct mark and 0x{MARK_MASK:08x} == 0x{MARK_BASE:08x} ct state established meta l4proto {{ tcp, udp }} flow add @{FLOWTABLE}"
        );
        // And those of the port forwards from outside: a forward that goes
        // writes the table anew, so none stays open in it.
        if forwards {
            let _ = writeln!(
                out,
                "    ct mark and 0x{MARK_MASK:08x} == 0x{FWD_MARK_BASE:08x} ct state established meta l4proto {{ tcp, udp }} flow add @{FLOWTABLE}"
            );
        }
        out.push_str("  }\n");
    }
    // What the box itself says about a breakout packet (an ICMP error,
    // e.g. "packet too big") takes the way back to the device too.
    out.push_str("  chain output {\n");
    out.push_str("    type route hook output priority mangle; policy accept;\n");
    let _ = writeln!(
        out,
        "    ct state related ct mark and 0x{MARK_MASK:08x} == 0x{MARK_BASE:08x} meta mark set ct mark"
    );
    for spec in specs.iter().filter(|s| s.strict()) {
        out.push_str(&strict::gate_output(spec.id));
    }
    out.push_str("  }\n");
    // The box itself is not reachable from the VLAN (only its neighbour
    // discovery answers).
    out.push_str("  chain input {\n");
    out.push_str("    type filter hook input priority filter; policy accept;\n");
    out.push_str("    iifname != @routers accept\n");
    out.push_str(
        "    iifname @routers icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept\n",
    );
    // Its own gateway, where the VLAN has UPnP.
    for spec in specs.iter().filter(|s| s.upnp_uplink().is_some()) {
        let _ = writeln!(
            out,
            "    iifname \"{}\" tcp dport {} accept",
            spec.router,
            crate::upnp::IGD_PORT
        );
        if spec.natpmp {
            let _ = writeln!(
                out,
                "    iifname \"{}\" udp dport {{ {}, {} }} accept",
                spec.router,
                crate::upnp::SSDP_PORT,
                crate::upnp::NATPMP_PORT
            );
        } else {
            let _ = writeln!(
                out,
                "    iifname \"{}\" udp dport {} accept",
                spec.router,
                crate::upnp::SSDP_PORT
            );
        }
    }
    out.push_str("    iifname @routers drop\n");
    out.push_str("  }\n");
    // NAT-PMP to the gateway address of a device to the box itself (the
    // port mappings are in a table of their own, see [`upnp_body`]).
    if specs.iter().any(BreakoutSpec::natpmp_on) {
        out.push_str("  chain prerouting_nat {\n");
        out.push_str("    type nat hook prerouting priority dstnat; policy accept;\n");
        for spec in specs.iter().filter(|s| s.natpmp_on()) {
            let _ = writeln!(
                out,
                "    iifname \"{}\" udp dport {} dnat ip to {}",
                spec.router,
                crate::upnp::NATPMP_PORT,
                crate::breakout::ROUTER_ADDRESS
            );
        }
        out.push_str("  }\n");
    }
    if forwards {
        forward_nat(&mut out, specs);
    }
    out.push_str("  chain postrouting {\n");
    out.push_str("    type nat hook postrouting priority srcnat; policy accept;\n");
    if forwards {
        forward_snat(&mut out, specs);
    }
    if !strict.is_empty() {
        out.push_str(&strict::gate_postrouting());
    }
    let _ = writeln!(
        out,
        "    ct mark and 0x{MARK_MASK:08x} == 0x{MARK_BASE:08x} oifname != @routers masquerade"
    );
    out.push_str("  }\n");
    if !strict.is_empty() {
        let ids: Vec<u16> = strict.iter().map(|(_, id)| *id).collect();
        out.push_str(&strict::gate_masked(&ids));
    }
    out.push_str("}\n");
    out
}

/// The DNAT of the port forwards (after that of the port mappings of UPnP,
/// which never take the same ports): what comes in at the uplink to an
/// address of it, and with NAT reflection what the devices send to a
/// public address of the box.
fn forward_nat(out: &mut String, specs: &[BreakoutSpec]) {
    out.push_str("  chain forward_nat {\n");
    // (dstnat + 10, as a number: an nft may not know the sum.)
    out.push_str("    type nat hook prerouting priority -90; policy accept;\n");
    for spec in specs {
        for (f, dev) in spec.forwards_on() {
            let (family, nfproto) = if f.is_v6() {
                ("ip6", "ipv6")
            } else {
                ("ip", "ipv4")
            };
            let from = if f.from.is_empty() {
                String::new()
            } else {
                let nets: Vec<String> = f.from.iter().map(ToString::to_string).collect();
                format!(" {family} saddr {{ {} }}", nets.join(", "))
            };
            for proto in protos(f) {
                let _ = writeln!(
                    out,
                    "    iifname \"{dev}\" meta nfproto {nfproto} fib daddr . iif type local{from} {proto} dport {} ct mark set 0x{:08x} meta mark set 0x{:08x} dnat {family} to {}",
                    f.ports,
                    spec.fwd_mark(),
                    spec.mark(),
                    f.target()
                );
                if spec.reflects(f) {
                    // Not to the router's own address (UPnP of the box).
                    let own = if f.is_v6() {
                        String::new()
                    } else {
                        format!(" ip daddr != {ROUTER_ADDRESS}")
                    };
                    let _ = writeln!(
                        out,
                        "    iifname \"{}\" meta nfproto {nfproto} fib daddr type local{own} {proto} dport {} ct mark set 0x{:08x} meta mark set 0x{:08x} dnat {family} to {}",
                        spec.router,
                        f.ports,
                        spec.reflect_mark(),
                        spec.reflect_mark(),
                        f.target()
                    );
                }
            }
        }
    }
    out.push_str("  }\n");
}

/// The SNAT of the port forwards: a device answers the box (the address
/// of its router; in IPv6 the address it was reached at) where it would
/// not send its answers to the router itself: to a sender its breakout
/// does not reach (a private one, an exception), without a breakout
/// always, and a device of its own VLAN (NAT reflection).
fn forward_snat(out: &mut String, specs: &[BreakoutSpec]) {
    for spec in specs {
        let on: Vec<&crate::forward::Forward> = spec.forwards_on().map(|(f, _)| f).collect();
        if on.is_empty() {
            continue;
        }
        let router = &spec.router;
        let (fwd, reflect) = (spec.fwd_mark(), spec.reflect_mark());
        let v4 = on.iter().any(|f| !f.is_v6());
        let v6 = on.iter().any(|f| f.is_v6());
        if on.iter().any(|f| !f.is_v6() && spec.reflects(f)) {
            let _ = writeln!(
                out,
                "    oifname \"{router}\" ct mark 0x{reflect:08x} meta nfproto ipv4 snat ip to {ROUTER_ADDRESS}"
            );
        }
        if on.iter().any(|f| f.is_v6() && spec.reflects(f)) {
            let _ = writeln!(
                out,
                "    oifname \"{router}\" ct mark 0x{reflect:08x} meta nfproto ipv6 snat ip6 to ct original ip6 daddr"
            );
        }
        if v4 && spec.public {
            let _ = writeln!(
                out,
                "    oifname \"{router}\" ct mark 0x{fwd:08x} ip saddr @keep4_{} snat ip to {ROUTER_ADDRESS}",
                spec.id
            );
        } else if v4 {
            let _ = writeln!(
                out,
                "    oifname \"{router}\" ct mark 0x{fwd:08x} meta nfproto ipv4 snat ip to {ROUTER_ADDRESS}"
            );
        }
        if v6 {
            let _ = writeln!(
                out,
                "    oifname \"{router}\" ct mark 0x{fwd:08x} ip6 saddr @keep6_{} snat ip6 to ct original ip6 daddr",
                spec.id
            );
        }
    }
}

/// The protocols of a forward as nftables writes them (one rule each: a
/// DNAT to a port wants to know its protocol).
fn protos(f: &crate::forward::Forward) -> &'static [&'static str] {
    match f.proto {
        crate::forward::Proto::Tcp => &["tcp"],
        crate::forward::Proto::Udp => &["udp"],
        crate::forward::Proto::Both => &["tcp", "udp"],
    }
}

/// Name of the table of the port mappings (family inet): a table of its
/// own, so that a mapping that comes or goes does not rewrite the tables
/// of the breakout (their learned IPv6 routers would go with them).
pub const UPNP_TABLE: &str = "wanderlan-upnp";
/// Start of the comment of that table; the hash of its rules follows.
const UPNP_COMMENT_PREFIX: &str = "wanderlan upnp ";

/// The rules of the port mappings (empty without any): connections to the
/// box itself on a mapped port of the uplink get a mark of their own and
/// the way to the router of their breakout, and go to their device.
fn upnp_body(specs: &[BreakoutSpec]) -> String {
    // A port of an uplink is one device's: where two breakouts that came to
    // share an uplink gave out the same one, the first has it until one of
    // their gateways gives it up (in two rules it would be nobody's: the
    // mark of one breakout, the device of the other).
    let mut taken = BTreeSet::new();
    let with: Vec<(&BreakoutSpec, &str, Vec<&crate::upnp::PortMapping>)> = specs
        .iter()
        .filter_map(|s| s.upnp_uplink().map(|dev| (s, dev)))
        .map(|(s, dev)| {
            let own = s.mappings.iter();
            let own = own.filter(|m| taken.insert((dev, m.proto, m.external)));
            (s, dev, own.collect())
        })
        .filter(|(_, _, own): &(_, _, Vec<_>)| !own.is_empty())
        .collect();
    if with.is_empty() {
        return String::new();
    }
    let mut out = String::new();
    let _ = writeln!(out, "table inet {UPNP_TABLE} {{");
    let _ = writeln!(out, "  comment \"@COMMENT@\"");
    out.push_str("  chain mapped_mark {\n");
    out.push_str("    type filter hook prerouting priority mangle; policy accept;\n");
    // Every packet of the uplink passes here: the lookup of its address
    // (`fib`) only after the cheap tests, one rule per protocol.
    for (spec, dev, own) in &with {
        for proto in [crate::upnp::Proto::Tcp, crate::upnp::Proto::Udp] {
            let ports: BTreeSet<u16> = own
                .iter()
                .filter(|m| m.proto == proto)
                .map(|m| m.external)
                .collect();
            let ports: Vec<String> = ports.iter().map(ToString::to_string).collect();
            let ports = match ports.as_slice() {
                [] => continue,
                [one] => one.clone(),
                more => format!("{{ {} }}", more.join(", ")),
            };
            let _ = writeln!(
                out,
                "    iifname \"{dev}\" {} dport {ports} ct state new fib daddr type local ct mark set 0x{:08x}",
                proto.lower(),
                spec.upnp_mark()
            );
        }
        let _ = writeln!(
            out,
            "    ct direction original ct mark 0x{:08x} meta mark set 0x{:08x}",
            spec.upnp_mark(),
            spec.mark()
        );
    }
    out.push_str("  }\n");
    out.push_str("  chain mapped_nat {\n");
    out.push_str("    type nat hook prerouting priority dstnat; policy accept;\n");
    for (_, dev, own) in &with {
        for m in own {
            let _ = writeln!(
                out,
                "    iifname \"{dev}\" fib daddr type local {} dport {} dnat ip to {}:{}",
                m.proto.lower(),
                m.external,
                m.client,
                m.port
            );
        }
    }
    out.push_str("  }\n");
    out.push_str("}\n");
    out
}

/// The connection marks of the port forwards, of NAT reflection and of the
/// port mappings ([`FWD_MARK_BASE`], [`REFLECT_MARK_BASE`],
/// [`crate::upnp::UPNP_MARK_BASE`]) as one value and mask: connection
/// tracking finds their connections by it ([`still_open`]).
pub const OPENED_MARKS: (u32, u32) = (0x5744_0000, 0xfffc_0000);
const _: () = {
    let (value, mask) = OPENED_MARKS;
    assert!(crate::upnp::UPNP_MARK_BASE & mask == value);
    assert!(FWD_MARK_BASE & mask == value && REFLECT_MARK_BASE & mask == value);
    assert!(MARK_BASE & mask != value);
};

/// A connection a port forward or a port mapping let in, as connection
/// tracking has it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opened {
    /// Its connection mark (see [`OPENED_MARKS`]).
    pub mark: u32,
    /// Its protocol (6: TCP, 17: UDP).
    pub proto: u8,
    /// Its sender, as it came in.
    pub from: IpAddr,
    /// The port it came to.
    pub port: u16,
    /// The device and port it went to (the sender of the answers).
    pub to: std::net::SocketAddr,
    /// The device answers the box, which stands in for the sender.
    pub masked: bool,
    /// The interface that has the address it came to: the uplink it came
    /// in at. `None` where that is not known (the address gone).
    pub uplink: Option<String>,
}

/// True if a port forward or a mapping of `specs` still lets `conn` in,
/// from its sender to its device and port, at its uplink. A table written
/// anew ends no connection that is open (connection tracking keeps an
/// established TCP connection for days): one that none lets in any more
/// (a forward removed, switched off, narrowed, to another device or
/// another uplink; a mapping that closed) is cut
/// ([`BreakoutOps::set_breakout`]). So is one whose device answers the
/// sender itself where these answers do not come to the box any more (the
/// breakout switched off, a new exception): connection tracking keeps the
/// addresses it began with, and it would hang. The other way round it goes
/// on: the box takes what goes to its address with a breakout too. By the
/// settings only: an uplink that is missing for the moment (a DHCP lease
/// renewed, a router advertisement run out) cuts nothing, nor does the
/// interface of the default route that changes (only a fixed uplink counts).
pub fn still_open(specs: &[BreakoutSpec], conn: &Opened) -> bool {
    let base = conn.mark & MARK_MASK;
    if ![
        FWD_MARK_BASE,
        REFLECT_MARK_BASE,
        crate::upnp::UPNP_MARK_BASE,
    ]
    .contains(&base)
    {
        return true;
    }
    let Some(spec) = specs
        .iter()
        .find(|s| u32::from(s.id) == conn.mark & !MARK_MASK)
    else {
        return false;
    };
    let proto = |tcp: bool, udp: bool| (conn.proto == 6 && tcp) || (conn.proto == 17 && udp);
    let to = |ip: IpAddr, port: u16| conn.to == std::net::SocketAddr::new(ip, port);
    // Came in at the fixed uplink, where there is one and both are known.
    let at = |fixed: Option<&str>| match (fixed, conn.uplink.as_deref()) {
        (Some(fixed), Some(came)) => fixed == came,
        _ => true,
    };
    match base {
        // (An IPv6 forward only with a breakout, see
        // [`BreakoutSpec::forward_egress`].)
        FWD_MARK_BASE | REFLECT_MARK_BASE => spec.forwards.iter().any(|f| {
            (spec.public || !f.is_v6())
                && proto(f.proto.tcp(), f.proto.udp())
                && f.ports.contains(conn.port)
                && to(f.to, f.to_port.unwrap_or(conn.port))
                && if base == REFLECT_MARK_BASE {
                    // (From the VLAN, to any address of the box.)
                    f.reflection && spec.public
                } else {
                    (f.from.is_empty() || f.from.iter().any(|n| n.contains(&conn.from)))
                        && (conn.masked || !spec.stands_in_for(conn.from))
                        && at(f.uplink.as_deref().or(spec.fixed_uplink(f.is_v6())))
                }
        }),
        // Without its uplink its gateway does not run: its mappings are
        // not known for the moment.
        crate::upnp::UPNP_MARK_BASE => {
            spec.upnp
                && (spec.upnp_uplink().is_none()
                    || (at(spec.fixed_uplink(false))
                        && spec.mappings.iter().any(|m| {
                            proto(
                                m.proto == crate::upnp::Proto::Tcp,
                                m.proto == crate::upnp::Proto::Udp,
                            ) && m.external == conn.port
                                && to(IpAddr::V4(m.client), m.port)
                        })))
        }
        _ => true,
    }
}

/// The `nft -f` script that replaces the table of the port mappings by
/// that of `specs` (or removes it, without mappings).
pub fn upnp_script(specs: &[BreakoutSpec]) -> String {
    let body = upnp_body(specs);
    let mut out = delete_upnp_script();
    if !body.is_empty() {
        let comment = format!("{UPNP_COMMENT_PREFIX}{}", nft_hash(&body));
        out.push_str(&body.replace("@COMMENT@", &comment));
    }
    out
}

/// Removes the table of the port mappings (also when there is none).
pub fn delete_upnp_script() -> String {
    format!("table inet {UPNP_TABLE}\ndelete table inet {UPNP_TABLE}\n")
}

/// The hash of the table of the port mappings in the output of `nft -j
/// list tables`, if it is there. Output that cannot be read is an error,
/// not a table gone.
pub fn parse_upnp_table(json: &str) -> SysResult<Option<String>> {
    let value = super::nft::read_json("list nftables tables", json)?;
    Ok(listed(&value)
        .filter_map(|object| object.get("table"))
        .find(|table| table.get("name").and_then(|n| n.as_str()) == Some(UPNP_TABLE))
        .map(|table| {
            table
                .get("comment")
                .and_then(|c| c.as_str())
                .and_then(|c| c.strip_prefix(UPNP_COMMENT_PREFIX))
                .unwrap_or("?")
                .to_string()
        }))
}

/// The objects in the list "nftables" of what [`super::nft::read_json`]
/// read.
fn listed(value: &serde_json::Value) -> impl Iterator<Item = &serde_json::Value> {
    value
        .get("nftables")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
}

/// The forward chains of the other firewalls of the box, as far as the
/// breakouts care.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ForwardChains {
    /// The base chains of other tables on the forward hook that drop what
    /// they do not accept (Docker, ufw): a packet must pass all of them, so
    /// the breakout's forwarding does not work through them.
    pub drops: Vec<String>,
    /// The families whose table `filter` has Docker's chain
    /// [`DOCKER_USER`] (iptables on nftables, as Docker uses it), whether
    /// its `FORWARD` drops or not.
    pub docker: Vec<Xtables>,
}

impl ForwardChains {
    /// The families of [`Self::docker`] whose chain `FORWARD` drops: only
    /// there the breakouts need rules in [`DOCKER_USER`].
    pub fn docker_dropping(&self) -> Vec<Xtables> {
        self.docker
            .iter()
            .copied()
            .filter(|x| {
                self.drops
                    .contains(&chain_text(x.family(), "filter", "FORWARD"))
            })
            .collect()
    }

    /// [`Self::drops`] but the chain `FORWARD` of the families in
    /// `accepted`, whose chain [`DOCKER_USER`] (where Docker's `FORWARD`
    /// goes first) accepts the packets of the breakouts; that of a family
    /// in `failed` with why its rules are not there.
    pub fn drops_but(&self, accepted: &[Xtables], failed: &[(Xtables, String)]) -> Vec<String> {
        let forward = |x: &Xtables| chain_text(x.family(), "filter", "FORWARD");
        self.drops
            .iter()
            .filter(|d| !accepted.iter().any(|x| **d == forward(x)))
            .map(|d| match failed.iter().find(|(x, _)| *d == forward(x)) {
                Some((_, why)) => format!("{d} (wanderlan's rules in {DOCKER_USER} failed: {why})"),
                None => d.clone(),
            })
            .collect()
    }
}

fn chain_text(family: &str, table: &str, name: &str) -> String {
    format!("table {family} {table} chain {name}")
}

/// The [`ForwardChains`] from `nft -j list chains`; output that cannot be
/// read is an error.
pub fn forward_chains(json: &str) -> SysResult<ForwardChains> {
    let value = super::nft::read_json("list nftables chains", json)?;
    let text = |c: &serde_json::Value, k: &str| {
        c.get(k)
            .and_then(serde_json::Value::as_str)
            .unwrap_or("?")
            .to_string()
    };
    let mut chains = ForwardChains::default();
    for c in listed(&value).filter_map(|item| item.get("chain")) {
        let (family, table, name) = (text(c, "family"), text(c, "table"), text(c, "name"));
        if text(c, "hook") == "forward" && text(c, "policy") == "drop" && table != TABLE {
            chains.drops.push(chain_text(&family, &table, &name));
        }
        if table == "filter" && name == DOCKER_USER {
            chains.docker.extend(
                [Xtables::V4, Xtables::V6]
                    .into_iter()
                    .filter(|x| x.family() == family),
            );
        }
    }
    Ok(chains)
}

/// Reads [`forward_chains`] from the system (none where that fails: only
/// the status hints at them).
pub async fn read_forward_chains() -> ForwardChains {
    super::nft_ip::nft_json("list nftables chains", &["list", "chains"])
        .await
        .and_then(|json| forward_chains(&json))
        .unwrap_or_else(|e| {
            tracing::debug!("{e}");
            ForwardChains::default()
        })
}

/// The chain Docker leaves to the admin for forwarded packets: its chain
/// `FORWARD`, whose policy drops what nothing accepts, jumps there first.
pub const DOCKER_USER: &str = "DOCKER-USER";
/// The comment of the rules of the breakouts in [`DOCKER_USER`].
const DOCKER_COMMENT: &str = "wanderlan breakout";
/// How long the rules of one family in [`DOCKER_USER`] may take all told
/// (and the listing of the chains before they go).
const IPTABLES_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// A family of iptables.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Xtables {
    /// `iptables`, the table `ip filter` in nftables.
    V4,
    /// `ip6tables`, the table `ip6 filter` in nftables.
    V6,
}

impl Xtables {
    /// The command (whichever tables it writes: the old ones, legacy, too).
    pub fn tool(self) -> &'static str {
        match self {
            Self::V4 => "iptables",
            Self::V6 => "ip6tables",
        }
    }

    /// The command that writes the tables in nftables.
    fn nft_tool(self) -> &'static str {
        match self {
            Self::V4 => "iptables-nft",
            Self::V6 => "ip6tables-nft",
        }
    }

    /// The family of its tables in nftables.
    pub fn family(self) -> &'static str {
        match self {
            Self::V4 => "ip",
            Self::V6 => "ip6",
        }
    }
}

/// The rules of the breakouts in [`DOCKER_USER`], in their order: out of
/// the routers everything (the table of the breakouts lets only what goes
/// to public destinations out of the uplink), into them what answers them
/// and what a port forward or mapping sends there (DNAT); no new connection
/// from elsewhere.
fn docker_rules() -> [Vec<String>; 2] {
    let routers = format!("{ROUTER_PREFIX}+");
    let rule = |head: &[&str]| -> Vec<String> {
        head.iter()
            .chain(&["-m", "comment", "--comment", DOCKER_COMMENT, "-j", "ACCEPT"])
            .map(ToString::to_string)
            .collect()
    };
    [
        rule(&["-i", &routers]),
        rule(&[
            "-o",
            &routers,
            "-m",
            "conntrack",
            "--ctstate",
            "RELATED,ESTABLISHED,DNAT",
        ]),
    ]
}

/// The rules of [`DOCKER_USER`] in the output of `iptables -S
/// DOCKER-USER`, in their order, each as the words after `-A DOCKER-USER`
/// (as `-D DOCKER-USER` takes them).
fn listed_rules(listing: &str) -> Vec<Vec<String>> {
    listing
        .lines()
        .map(words)
        .filter(|w| w.len() > 2 && w[0] == "-A" && w[1] == DOCKER_USER)
        .map(|w| w[2..].to_vec())
        .collect()
}

/// The words of a line of `iptables -S`: in double quotes one with spaces
/// (a comment), a backslash before a quote or itself.
fn words(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut word = String::new();
    let (mut quoted, mut started) = (false, false);
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => (quoted, started) = (!quoted, true),
            '\\' if quoted => word.extend(chars.next()),
            c if c.is_whitespace() && !quoted => {
                if started || !word.is_empty() {
                    out.push(std::mem::take(&mut word));
                }
                started = false;
            }
            c => word.push(c),
        }
    }
    if started || !word.is_empty() {
        out.push(word);
    }
    out
}

/// Whether a rule (its words) is one of the breakouts (by its comment).
fn is_docker_rule(rule: &[String]) -> bool {
    rule.windows(2)
        .any(|w| w[0] == "--comment" && w[1] == DOCKER_COMMENT)
}

/// Whether the rules of the breakouts are the first two of the chain, in
/// their order, and nowhere else. Known by their comment and how they start
/// (`-i wlbo+`, `-o wlbo+`), not word by word: what iptables prints is not
/// always what it was given.
fn docker_rules_first(rules: &[Vec<String>]) -> bool {
    let starts =
        |rule: &[String], like: &[String]| is_docker_rule(rule) && rule.get(..2) == like.get(..2);
    let [into, back] = docker_rules();
    rules.len() >= 2
        && starts(&rules[0], &into)
        && starts(&rules[1], &back)
        && !rules[2..].iter().any(|r| is_docker_rule(r))
}

/// `<tool> <op> <rule>`: what it printed, or an error with what it said.
async fn xtables(tool: &str, op: &[&str], rule: &[String]) -> SysResult<String> {
    let what = format!("{tool} {}", op.join(" "));
    let out = tokio::process::Command::new(tool)
        .args(op)
        .args(rule)
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true)
        .output()
        .await
        .map_err(|e| SysError::new(&what, e))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        let said = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Err(SysError::new(
            &what,
            if said.is_empty() {
                out.status.to_string()
            } else {
                said
            },
        ))
    }
}

/// The command that writes the tables of `family` in nftables, where
/// [`forward_chains`] found Docker's chain: `iptables-nft`, else `iptables`
/// where it says it is that one (`-V`). None where there is only the one of
/// the old tables (legacy): its rules would not be in that chain.
async fn xtables_on_nft(family: Xtables) -> SysResult<&'static str> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    if std::env::split_paths(&path).any(|dir| dir.join(family.nft_tool()).is_file()) {
        return Ok(family.nft_tool());
    }
    let version = xtables(family.tool(), &["-V"], &[]).await?;
    if version.contains("nf_tables") {
        Ok(family.tool())
    } else {
        Err(SysError::new(
            family.nft_tool(),
            format!(
                "not found, and {} is not on nftables ({})",
                family.tool(),
                version.trim()
            ),
        ))
    }
}

/// `work` on [`DOCKER_USER`] of `family`, at most [`IPTABLES_TIMEOUT`] all
/// told.
async fn within<T>(family: Xtables, work: impl Future<Output = SysResult<T>>) -> SysResult<T> {
    tokio::time::timeout(IPTABLES_TIMEOUT, work)
        .await
        .unwrap_or_else(|_| {
            Err(SysError::new(
                format!("{} {DOCKER_USER}", family.tool()),
                format!("no answer within {} s", IPTABLES_TIMEOUT.as_secs()),
            ))
        })
}

/// The rules of [`DOCKER_USER`], by `tool`.
async fn list_docker_user(tool: &str) -> SysResult<Vec<Vec<String>>> {
    Ok(listed_rules(
        &xtables(tool, &["-w", "5", "-S", DOCKER_USER], &[]).await?,
    ))
}

/// Deletes the rules of the breakouts among `rules` (those listed of the
/// chain), each by its own words: also a copy iptables prints otherwise.
async fn delete_docker_rules(tool: &str, rules: &[Vec<String>]) -> SysResult<()> {
    for rule in rules.iter().filter(|r| is_docker_rule(r)) {
        xtables(tool, &["-w", "5", "-D", DOCKER_USER], rule).await?;
    }
    Ok(())
}

/// The handles of the copies of the rules of the breakouts that `rules`
/// (the listing of iptables) has, from what `nft -j -a list chain <family>
/// filter DOCKER-USER` printed (`json`): those on a router (`iifname` or
/// `oifname "wlbo*"`) with the comment, as iptables-nft 1.8.11 writes it
/// (a match `comment` whose text nft does not show) or as the comment of
/// the rule (older ones may). None where nft does not name as many as
/// iptables lists (another rule on the routers with a comment, say): no
/// handle of another rule.
fn docker_copies(rules: &[Vec<String>], json: &str) -> Option<Vec<u64>> {
    let value = super::nft::read_json("list Docker's chain", json).ok()?;
    fn text(v: Option<&serde_json::Value>) -> Option<&str> {
        v.and_then(serde_json::Value::as_str)
    }
    let routers = format!("{ROUTER_PREFIX}*");
    let handles: Vec<u64> = listed(&value)
        .filter_map(|item| item.get("rule"))
        .filter(|rule| {
            let exprs = rule
                .get("expr")
                .and_then(serde_json::Value::as_array)
                .map(Vec::as_slice)
                .unwrap_or_default();
            let on_router = exprs.iter().any(|e| {
                matches!(
                    text(e.pointer("/match/left/meta/key")),
                    Some("iifname" | "oifname")
                ) && text(e.pointer("/match/right")) == Some(routers.as_str())
            });
            let commented = text(rule.get("comment")) == Some(DOCKER_COMMENT)
                || exprs
                    .iter()
                    .any(|e| text(e.pointer("/xt/name")) == Some("comment"));
            on_router && commented
        })
        .filter_map(|rule| rule.get("handle").and_then(serde_json::Value::as_u64))
        .collect();
    (handles.len() == rules.iter().filter(|r| is_docker_rule(r)).count()).then_some(handles)
}

/// One network of the box at a time changes the rules in [`DOCKER_USER`]:
/// each keeps them from its own round, and two at once took each other's
/// copies (or one failed half-way, before it put them in).
static DOCKER_TURN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Puts the rules of the breakouts into Docker's chain [`DOCKER_USER`] of
/// `family`, first and in their order: else its chain `FORWARD` drops
/// them. Where they are not the first two (also where a rule of the admin
/// came before them since, inserted as Docker's documentation shows), they
/// go in again on top, and then the copies that were there go, by their
/// handle (their words would take the new ones on top first): there is no
/// moment without them. Where nft does not name the copies (see
/// [`docker_copies`]), they go first. One listing where they are in place.
/// True if it put them there.
pub async fn ensure_docker_accept(family: Xtables) -> SysResult<bool> {
    let _turn = DOCKER_TURN.lock().await;
    within(family, async {
        let tool = xtables_on_nft(family).await?;
        let rules = list_docker_user(tool).await?;
        if docker_rules_first(&rules) {
            return Ok(false);
        }
        let chain = [
            "-a",
            "list",
            "chain",
            family.family(),
            "filter",
            DOCKER_USER,
        ];
        let copies = if rules.iter().any(|r| is_docker_rule(r)) {
            super::nft_ip::nft_json("list Docker's chain", &chain)
                .await
                .ok()
                .and_then(|json| docker_copies(&rules, &json))
        } else {
            Some(Vec::new())
        };
        if copies.is_none() {
            delete_docker_rules(tool, &rules).await?;
        }
        for (at, rule) in (1..).zip(&docker_rules()) {
            let at = at.to_string();
            xtables(tool, &["-w", "5", "-I", DOCKER_USER, &at], rule).await?;
        }
        let script: String = copies
            .unwrap_or_default()
            .iter()
            .map(|h| {
                format!(
                    "delete rule {} filter {DOCKER_USER} handle {h}\n",
                    family.family()
                )
            })
            .collect();
        // The new pair is in place on top: where the old one stays, the
        // next round finds it below and does this again (no warning: the
        // rules work).
        if !script.is_empty()
            && let Err(e) = super::nft_ip::apply_script(
                &format!("delete the old rules of the breakouts in {DOCKER_USER}"),
                &script,
            )
            .await
        {
            tracing::debug!("{e}");
        }
        Ok(true)
    })
    .await
}

/// Takes the rules of [`ensure_docker_accept`] out of Docker's chain again,
/// every copy, where it has one (nothing else of it is touched).
pub async fn remove_docker_accept() {
    remove_docker_accept_unless(|| false).await;
}

/// [`remove_docker_accept`], unless `kept` (asked in the turn of the rules:
/// a network that keeps them says so before it puts them in).
pub async fn remove_docker_accept_unless(kept: impl FnOnce() -> bool) {
    let _turn = DOCKER_TURN.lock().await;
    if kept() {
        return;
    }
    // At most as long as the rules of one family: the teardown at a stop
    // does this first, and nft may take up to 30 s.
    let Ok(chains) = tokio::time::timeout(IPTABLES_TIMEOUT, read_forward_chains()).await else {
        tracing::warn!(
            "list nftables chains: no answer within {} s, the rules of the breakouts may stay in {DOCKER_USER}",
            IPTABLES_TIMEOUT.as_secs()
        );
        return;
    };
    for family in chains.docker {
        let removed = within(family, async {
            // Without iptables on nftables none were put there.
            let Ok(tool) = xtables_on_nft(family).await else {
                return Ok(());
            };
            delete_docker_rules(tool, &list_docker_user(tool).await?).await
        })
        .await;
        if let Err(e) = removed {
            tracing::warn!("{e}");
        }
    }
}

/// Whether this kernel (and nft) can have the fast path, or why not (what
/// nft says): one `nft -f` makes a table with a flowtable and a rule that
/// adds to it, and removes it again. The kernel loads the modules for it
/// (`nf_flow_table_inet`, `nft_flow_offload`).
pub async fn probe_fastpath() -> Result<(), String> {
    let mut script = format!("table inet {PROBE_TABLE}\ndelete table inet {PROBE_TABLE}\n");
    let _ = writeln!(script, "table inet {PROBE_TABLE} {{");
    script.push_str("  flowtable f {\n");
    script.push_str("    hook ingress priority 0\n");
    script.push_str("    devices = { \"lo\" }\n");
    script.push_str("  }\n");
    script.push_str("  chain c {\n");
    script.push_str("    type filter hook forward priority 0; policy accept;\n");
    script.push_str("    flow add @f\n");
    script.push_str("  }\n");
    script.push_str("}\n");
    let _ = writeln!(script, "delete table inet {PROBE_TABLE}");
    super::nft_ip::apply_script("probe the flowtables of nftables", &script)
        .await
        .map_err(|e| {
            // Its error, not the lines of the script nft shows with it.
            let text = e.source.to_string();
            let line = text
                .lines()
                .find(|l| l.contains("Error: "))
                .or_else(|| text.lines().next())
                .unwrap_or_default();
            line.split_once("Error: ")
                .map_or(line, |(_, why)| why)
                .trim()
                .to_string()
        })
}

/// The devices of the flowtable of the fast path in the output of `nft -j
/// list flowtables` (one device is a string there, several a list); output
/// that cannot be read is an error.
pub fn parse_flowtable(json: &str) -> SysResult<BTreeSet<String>> {
    let value = super::nft::read_json("list nftables flowtables", json)?;
    Ok(listed(&value)
        .filter_map(|item| item.get("flowtable"))
        .filter(|f| {
            let is = |k: &str, v: &str| f.get(k).and_then(serde_json::Value::as_str) == Some(v);
            is("family", "inet") && is("table", TABLE) && is("name", FLOWTABLE)
        })
        .flat_map(|f| match f.get("dev") {
            Some(serde_json::Value::String(dev)) => vec![dev.clone()],
            Some(serde_json::Value::Array(devs)) => devs
                .iter()
                .filter_map(|d| d.as_str().map(str::to_string))
                .collect(),
            _ => Vec::new(),
        })
        .collect())
}

/// The hash of the rules (16 hex digits).
fn nft_hash(body: &str) -> String {
    let digest = Sha256::digest(body.as_bytes());
    digest.iter().take(8).map(|b| format!("{b:02x}")).collect()
}

/// The `nft -f` script that replaces the table by that of `specs` (and
/// removes the table `bridge wanderlan-breakout` of 1.1.x where it is
/// there: `old_bridge`).
pub fn nft_script(specs: &[BreakoutSpec], old_bridge: bool) -> String {
    let body = nft_body(specs);
    let comment = format!("{COMMENT_PREFIX}{}", nft_hash(&body));
    let mut out = delete_script(old_bridge);
    out.push_str(&body.replace("@COMMENT@", &comment));
    out
}

/// The script that removes the table (whether it exists or not), and the
/// table `bridge wanderlan-breakout` of 1.1.x where it is there (only then:
/// a kernel without nftables for bridges refuses anything of that family).
pub fn delete_script(old_bridge: bool) -> String {
    let mut out = String::new();
    if old_bridge {
        let _ = writeln!(out, "table bridge {TABLE}\ndelete table bridge {TABLE}");
    }
    let _ = writeln!(out, "table inet {TABLE}\ndelete table inet {TABLE}");
    out
}

/// The hash of the table from `nft -j list tables`: `None` without it,
/// `"?"` without the comment of wanderlan.
pub fn parse_tables(json: &str) -> SysResult<Option<String>> {
    Ok(tables(json)?
        .into_iter()
        .find(|(family, _)| family == "inet")
        .map(|(_, hash)| hash))
}

/// True if the table `bridge wanderlan-breakout` of 1.1.x is in the output
/// of `nft -j list tables`.
pub fn parse_old_bridge(json: &str) -> SysResult<bool> {
    Ok(tables(json)?.iter().any(|(family, _)| family == "bridge"))
}

/// The tables named [`TABLE`] in the output of `nft -j list tables`: their
/// family and the hash in their comment (`"?"` without). Output that
/// cannot be read is an error, not the tables gone.
fn tables(json: &str) -> SysResult<Vec<(String, String)>> {
    let value = super::nft::read_json("list nftables tables", json)?;
    Ok(listed(&value)
        .filter_map(|object| object.get("table"))
        .filter(|table| table.get("name").and_then(|n| n.as_str()) == Some(TABLE))
        .map(|table| {
            let family = table
                .get("family")
                .and_then(|f| f.as_str())
                .unwrap_or_default()
                .to_string();
            let hash = table
                .get("comment")
                .and_then(|c| c.as_str())
                .and_then(|c| c.strip_prefix(COMMENT_PREFIX))
                .unwrap_or("?")
                .to_string();
            (family, hash)
        })
        .collect())
}

/// The interfaces the uplinks can be: what the box knows about each.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Uplinks {
    /// Every interface by name.
    pub by_name: BTreeMap<String, Uplink>,
    /// The interface of the default route for IPv4 (as the kernel routes a
    /// public address), if there is one.
    pub auto4: Option<String>,
    /// The same for IPv6.
    pub auto6: Option<String>,
}

/// One interface as an uplink.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Uplink {
    /// Operationally up.
    pub up: bool,
    /// Set up (`IFF_UP`), with a carrier or still without.
    pub admin_up: bool,
    /// A point-to-point interface (WireGuard, PPP, ...): routes need no
    /// gateway.
    pub pointopoint: bool,
    /// Its IPv4 addresses.
    pub v4: Vec<Ipv4Addr>,
    /// Its global IPv6 addresses.
    pub v6: Vec<Ipv6Addr>,
    /// Its default route in the main table (the one with the smallest
    /// metric): `Some(None)` without a gateway.
    pub default4: Option<Option<Ipv4Addr>>,
    /// The same for IPv6.
    pub default6: Option<Option<Ipv6Addr>>,
    /// The MAC address of the gateway of `default4`, from a usable entry of
    /// the neighbour table (reachable, stale, delay, probe, permanent).
    pub gateway_mac4: Option<[u8; 6]>,
    /// The same for `default6`.
    pub gateway_mac6: Option<[u8; 6]>,
}

/// The kernel parts of the breakout.
pub trait BreakoutOps: Send + Sync {
    /// The interfaces with their addresses and default routes.
    fn uplinks(&self) -> impl Future<Output = SysResult<Uplinks>> + Send;

    /// True if the bridge hands the untagged IP frames it gets to netfilter
    /// (`br_netfilter` with `bridge-nf-call-iptables` or `-ip6tables`, as
    /// Docker sets it): the frames of a router and those of a box interface
    /// get their tag before ([`super::hook::BreakoutHook::tag`]), and so do
    /// the untagged fragments that come in on a trunk port
    /// ([`super::hook::HookSpec::tag_fragments`]).
    fn bridge_netfilter(&self) -> bool {
        false
    }

    /// What is in place, with the values of the sysctls `sysctls`.
    fn breakout_state(
        &self,
        sysctls: &[String],
    ) -> impl Future<Output = SysResult<BreakoutState>> + Send;

    /// Puts everything of `specs` in place (their veth pairs exist and are
    /// attached) and removes the rest: sysctls first, then the addresses,
    /// forwarding entries and routes, the table (in its place the table of
    /// 1.1.x goes), the connections of port forwards and mappings that are
    /// no longer open ([`still_open`]), the routing rules last
    /// ([`BreakoutState::holds`]). Which
    /// frames go to a router is up to the programs on the interfaces: the
    /// reconciliation puts that of a breakout in place only after this, and
    /// takes it away before.
    fn set_breakout(&self, specs: &[BreakoutSpec]) -> impl Future<Output = SysResult<()>> + Send;

    /// Removes everything of the breakouts (but their veth pairs, and their
    /// rules in Docker's chain: [`Self::delete_docker_accept`]; with the
    /// connections of their port forwards and mappings) and puts the
    /// sysctls back.
    /// With `pause` its connections outlive that for so many seconds
    /// ([`super::pause`]).
    fn delete_breakout(&self, pause: Option<u32>) -> impl Future<Output = SysResult<()>> + Send;

    /// Takes the rules of the breakouts out of Docker's chain
    /// ([`remove_docker_accept`]). The teardown does it whether a breakout
    /// is in place or not: the rules go in while the site has one
    /// configured, also before it is in place (its VLAN not on the trunk
    /// yet, a stop in between).
    fn delete_docker_accept(&self) -> impl Future<Output = ()> + Send;

    /// The IPv6 routers the programs learned in the VLANs of the breakouts
    /// ([`super::hook::ROUTERS6_MAP`]) that still count (seen first within
    /// [`super::hook::ROUTERS6_TIMEOUT_SECS`]).
    fn routers6(&self) -> impl Future<Output = SysResult<Vec<Router6>>> + Send;

    /// The gateway the device of `key` sends its frames to the router of a
    /// breakout through (their destination MAC before the rewrite), as the
    /// programs of the trunk ports learned it in a VLAN with the check
    /// ([`crate::fwcheck::GW_MAP`], [`crate::fwcheck::gw_of`]). `None`:
    /// none seen (also before a program with the check made the map; an old
    /// entry may have gone for a new one).
    fn check_gateway(&self, key: &crate::fwcheck::GwKey) -> SysResult<Option<[u8; 6]>>;

    /// A test of the breakout check waits for its answer: its entry in
    /// [`crate::fwcheck::PROBE_MAP`] (all zero; one there starts anew),
    /// before the test goes out. An error where the map is full or not
    /// there yet (no program with the check loaded).
    fn check_probe_add(&self, key: &crate::fwcheck::ProbeKey) -> SysResult<()>;

    /// The first answer the programs caught to the test of `key`; `None`:
    /// none yet (or no such test, or no map). The entry stays
    /// ([`Self::check_probe_remove`]).
    fn check_probe_answer(
        &self,
        key: &crate::fwcheck::ProbeKey,
    ) -> SysResult<Option<crate::fwcheck::ProbeAnswer>>;

    /// The test of `key` waits no more: its entry goes (none there: no
    /// error). Its answers coming later reach the device.
    fn check_probe_remove(&self, key: &crate::fwcheck::ProbeKey) -> SysResult<()>;

    /// How many tests wait ([`crate::fwcheck::PENDING_MAP`]): while 0, the
    /// programs look up no frame in [`crate::fwcheck::PROBE_MAP`]. Without
    /// the map 0 is no error, any other count is.
    fn check_pending(&self, count: u32) -> SysResult<()>;
}

/// An IPv6 router learned in the VLAN of a breakout: IPv6 to it breaks out.
/// With the MAC [`super::hook::ROUTERS6_FULL`], the VLAN learned its share
/// of new routers and takes no new one for now (`age`: since its time
/// began).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Router6 {
    /// The number of the breakout ([`BreakoutSpec::id`]).
    pub id: u16,
    /// Its MAC address.
    pub mac: [u8; 6],
    /// How long ago it was seen (renewed at most every hour while it
    /// advertises; it counts for [`super::hook::ROUTERS6_TIMEOUT_SECS`]
    /// from then).
    pub age: std::time::Duration,
}

/// The sysctls under a root (normally [`SYSCTL_ROOT`]) and the record of
/// what was changed.
#[derive(Debug, Clone)]
pub struct Sysctls {
    root: PathBuf,
    record: PathBuf,
    boot_id: PathBuf,
}

impl Default for Sysctls {
    fn default() -> Self {
        Self::new(SYSCTL_ROOT, RESTORE_FILE, BOOT_ID)
    }
}

/// The record of changed sysctls.
#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
struct Record {
    boot_id: String,
    changed: BTreeMap<String, Changed>,
}

impl Sysctls {
    /// Sysctls below `root`, recorded in `record`.
    pub fn new(
        root: impl Into<PathBuf>,
        record: impl Into<PathBuf>,
        boot_id: impl Into<PathBuf>,
    ) -> Self {
        Self {
            root: root.into(),
            record: record.into(),
            boot_id: boot_id.into(),
        }
    }

    fn path(&self, path: &str) -> PathBuf {
        self.root.join(path)
    }

    /// The value of a sysctl (`ipv4/conf/ens18/forwarding`), if it exists.
    pub fn read(&self, path: &str) -> Option<String> {
        std::fs::read_to_string(self.path(path))
            .ok()
            .map(|v| v.trim().to_string())
    }

    /// True if `path` is one of an interface that is not there (any more):
    /// a container stopped meanwhile. Its sysctls went with it.
    fn interface_gone(&self, path: &str) -> bool {
        of_interface(path)
            && matches!(
                std::fs::metadata(self.path(path)),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound
            )
    }

    /// True if the sysctls can be written (not in a container or a unit
    /// that makes them read-only).
    pub fn writable(&self) -> bool {
        std::fs::OpenOptions::new()
            .write(true)
            .open(self.path("ipv4/conf/all/forwarding"))
            .is_ok()
    }

    fn write(&self, path: &str, value: &str) -> SysResult<()> {
        std::fs::write(self.path(path), value).map_err(|e| {
            SysError::new(
                format!("set sysctl net.{} = {value}", path.replace('/', ".")),
                e,
            )
        })
    }

    fn boot(&self) -> String {
        std::fs::read_to_string(&self.boot_id)
            .map(|b| b.trim().to_string())
            .unwrap_or_default()
    }

    fn load(&self) -> Record {
        let boot = self.boot();
        let mut record = std::fs::read_to_string(&self.record)
            .ok()
            .and_then(|text| serde_json::from_str::<Record>(&text).ok())
            // From another boot: the kernel has its own values again.
            .filter(|r| r.boot_id == boot)
            .unwrap_or(Record {
                boot_id: boot,
                changed: BTreeMap::new(),
            });
        record.changed.retain(|path, changed| {
            let known = is_breakout_entry(path, changed);
            if !known {
                tracing::warn!("{}: entry {path:?} ignored", self.record.display());
            }
            known
        });
        record
    }

    fn save(&self, record: &Record) -> SysResult<()> {
        if record.changed.is_empty() {
            return match std::fs::remove_file(&self.record) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(SysError::new(
                    format!("remove {}", self.record.display()),
                    e,
                )),
                _ => Ok(()),
            };
        }
        let text = serde_json::to_string_pretty(record)
            .map_err(|e| SysError::new("write the changed sysctls", e))?;
        super::record::write(&self.record, text.as_bytes())
            .map_err(|e| SysError::new(format!("write {}", self.record.display()), e))
    }

    /// What wanderlan changed (and has not put back yet).
    pub fn changed(&self) -> BTreeMap<String, Changed> {
        self.load().changed
    }

    /// Sets `wanted` and puts back what was changed and is no longer
    /// wanted. Sysctls of wanderlan's own interfaces are not recorded (they
    /// go with the interface).
    pub fn apply(&self, wanted: &BTreeMap<String, String>) -> SysResult<()> {
        let mut record = self.load();
        let gone: Vec<String> = record
            .changed
            .keys()
            .filter(|p| !wanted.contains_key(*p))
            .cloned()
            .collect();
        for path in gone {
            if let Some(changed) = record.changed.remove(&path) {
                self.put_back(&path, &changed);
            }
        }
        self.save(&record)?;
        // `accept_ra` first: IPv6 forwarding on drops the default routes
        // learned from router advertisements where they do not count with
        // forwarding (accept_ra 2).
        let ra_first = wanted
            .iter()
            .filter(|(p, _)| p.ends_with("/accept_ra"))
            .chain(wanted.iter().filter(|(p, _)| !p.ends_with("/accept_ra")));
        for (path, value) in ra_first {
            let current = self.read(path);
            if current.as_deref() == Some(value.as_str()) {
                continue;
            }
            // An interface gone since it was read: nothing to set, nothing
            // to put back.
            if current.is_none() && self.interface_gone(path) {
                if record.changed.remove(path).is_some() {
                    self.save(&record)?;
                }
                continue;
            }
            if !own_interface(path) && !record.changed.contains_key(path) {
                record.changed.insert(
                    path.clone(),
                    Changed {
                        original: current.unwrap_or_default(),
                        set: value.clone(),
                        global: is_v4_forwarding(path)
                            .then(|| self.read(IP_FORWARD))
                            .flatten(),
                    },
                );
                // Written down before it is changed.
                self.save(&record)?;
            }
            if let Err(e) = self.write(path, value) {
                // (Gone in between.)
                if !self.interface_gone(path) {
                    return Err(e);
                }
                if record.changed.remove(path).is_some() {
                    self.save(&record)?;
                }
            }
        }
        Ok(())
    }

    /// Puts back everything that was changed.
    pub fn restore(&self) -> SysResult<()> {
        let record = self.load();
        for (path, changed) in &record.changed {
            self.put_back(path, changed);
        }
        self.save(&Record::default())
    }

    /// A value goes back only if it is still the one wanderlan set (and the
    /// interface is still there).
    fn put_back(&self, path: &str, changed: &Changed) {
        // IPv4 forwarding switched on for the whole box since (by another
        // tool, e.g. Docker; wanderlan never does): its forwarding per
        // interface stays.
        let switched_on = is_v4_forwarding(path)
            && changed.global.as_deref() == Some("0")
            && self.read(IP_FORWARD).as_deref() == Some("1");
        if switched_on {
            return;
        }
        if self.read(path).as_deref() == Some(changed.set.as_str())
            && let Err(e) = self.write(path, &changed.original)
        {
            tracing::warn!("{e}");
        }
    }
}

/// IPv4 forwarding of the whole box.
const IP_FORWARD: &str = "ipv4/ip_forward";

/// True if a recorded entry is one of the sysctls a breakout sets (see
/// `desired::breakout_sysctls`), with small numbers as its values. The
/// record is not trusted beyond that: older versions wrote it writable by
/// the group.
fn is_breakout_entry(path: &str, changed: &Changed) -> bool {
    let mut parts = path.split('/');
    let (Some(family), Some("conf"), Some(dev), Some(key), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return false;
    };
    let keys: &[&str] = match family {
        "ipv4" => &["forwarding", "rp_filter", "arp_ignore", "arp_announce"],
        "ipv6" => &["forwarding", "disable_ipv6", "accept_ra", "autoconf"],
        _ => return false,
    };
    let number = super::record::is_small_number;
    keys.contains(&key)
        && crate::config::ifname_error(dev).is_none()
        && (changed.original.is_empty() || number(&changed.original))
        && number(&changed.set)
        && changed.global.as_deref().is_none_or(number)
}

/// True for IPv4 forwarding of one interface.
fn is_v4_forwarding(path: &str) -> bool {
    path.starts_with("ipv4/conf/") && path.ends_with("/forwarding")
}

/// True for the sysctls of one interface (not `all`, not `default`).
fn of_interface(path: &str) -> bool {
    let mut parts = path.split('/');
    matches!(parts.next(), Some("ipv4" | "ipv6"))
        && parts.next() == Some("conf")
        && parts.next().is_some_and(|d| d != "all" && d != "default")
}

/// True for the sysctls of the breakout's own interfaces.
fn own_interface(path: &str) -> bool {
    path.split('/')
        .nth(2)
        .is_some_and(crate::breakout::is_breakout_name)
}

/// The sysctl path of a key of interface `dev`.
pub fn conf(v6: bool, dev: &str, key: &str) -> String {
    format!("{}/conf/{dev}/{key}", if v6 { "ipv6" } else { "ipv4" })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(id: u16) -> BreakoutSpec {
        BreakoutSpec {
            bridge: "br0".into(),
            vid: id,
            id,
            router: format!("wlbo{id}"),
            port: format!("wlbp{id}"),
            mac: crate::breakout::mac(0, id),
            trunks: vec!["ens19".into()],
            untagged: Vec::new(),
            except: ["203.0.113.0/24".parse().unwrap()].into(),
            v4: Ok(Egress::Main {
                dev: "ens18".into(),
            }),
            v6: Err("no IPv6 default route".into()),
            sysctls: [(conf(false, "ens18", "forwarding"), "1".to_string())].into(),
            upnp: false,
            natpmp: true,
            mappings: Vec::new(),
            fastpath: false,
            public: true,
            forwards: Vec::new(),
            next_hops: vec!["ens18 192.0.2.1 52:54:00:00:00:01".into()],
            check: crate::config::BreakoutCheck::default(),
        }
    }

    #[test]
    fn the_script_carries_its_hash_and_takes_the_table_of_1_1_x_along() {
        let script = nft_script(&[spec(10)], false);
        assert!(
            script.starts_with(
                "table inet wanderlan-breakout\ndelete table inet wanderlan-breakout\n"
            )
        );
        assert!(!script.contains("bridge"), "{script}");
        assert!(script.contains("203.0.113.0/24"));
        assert!(script.contains("ct mark set 0x5742000a"));
        let hash = nft_hash(&nft_body(&[spec(10)]));
        assert!(script.contains(&format!("comment \"wanderlan breakout {hash}\"")));
        // Another exception: other rules.
        let mut other = spec(10);
        other.except.clear();
        assert_ne!(nft_hash(&nft_body(&[other])), hash);
        // The table of 1.1.x goes in the same transaction, where it is.
        let script = nft_script(&[spec(10)], true);
        assert!(script.starts_with(
            "table bridge wanderlan-breakout\ndelete table bridge wanderlan-breakout\ntable inet"
        ));
        assert_eq!(
            delete_script(false),
            "table inet wanderlan-breakout\ndelete table inet wanderlan-breakout\n"
        );
    }

    /// What has no connection gets no address translation: it does not
    /// leave. Only what comes from a router is looked at, after the port
    /// forwards (by their connection mark) and before every rule that goes
    /// by the connection.
    #[test]
    fn a_packet_without_a_connection_does_not_leave() {
        let body = nft_body(&[spec(10)]);
        let rule = "    ct state invalid,untracked iifname @routers drop\n";
        assert_eq!(body.matches(rule).count(), 1, "{body}");
        let forward = body.find("chain forward {").unwrap();
        let at = body.find(rule).unwrap();
        assert!(forward < at);
        assert!(at < body.find("iifname @routers oifname @routers drop").unwrap());
    }

    /// A strict breakout lets out only connections with the mark of the
    /// breakout, which its prerouting chain no longer gives; without our
    /// rules nothing of it has a route.
    #[test]
    fn a_strict_breakout_is_closed_by_its_own_table() {
        use crate::config::{BreakoutCheck, CheckGateway, CheckMode, CheckPace};
        let mut strict = spec(10);
        strict.fastpath = true;
        strict.check = BreakoutCheck {
            mode: CheckMode::Firewall,
            pace: CheckPace::Strict,
            gateway: CheckGateway::parse("10.10.0.1").unwrap(),
            ..BreakoutCheck::default()
        };
        assert!(strict.strict());
        let fast = spec(20);
        let body = nft_body(&[strict.clone(), fast.clone()]);
        assert!(!body.contains("ct mark set 0x5742000a"), "{body}");
        assert!(body.contains("iifname \"wlbo20\" ct state new ct mark set 0x57420014"));
        let at = |needle: &str| {
            body.find(needle)
                .unwrap_or_else(|| panic!("{needle}\n{body}"))
        };
        // Held before it is routed; only what is let through has the mark
        // for a route.
        let marks = [
            "iifname \"wlbo10\" meta mark set 0x174b000a",
            "ct mark set 0x574a000a",
            "chain route {",
            "ct mark { 0x5742000a, 0x5745000a } meta mark set 0x574b000a",
            "chain forward {",
            "iifname \"wlbo10\" meta mark 0x574b000a meta mark set 0x00000000",
            "chain masked {",
        ];
        assert!(marks.is_sorted_by_key(|m| at(m)), "{body}");
        // The gate in the forward chain, before every rule that lets pass.
        let gate = at("iifname \"wlbo10\" ct mark != 0x5742000a drop");
        assert!(at("ct state invalid,untracked iifname @routers drop") < gate);
        assert!(gate < at("iifname @routers oifname @routers drop"));
        assert!(gate < at("flow add"));
        assert!(at("ct state related ct mark 0x574a000a meta mark set 0x5742000a") > gate);
        assert!(!body.contains("wlbo20\" ct mark !="), "fast has no gate");
        // Datagrams that waited keep the port of their connection.
        assert!(at("masquerade to :udp sport") < at("oifname != @routers masquerade"));
        let only_fast = nft_body(std::slice::from_ref(&fast));
        for needle in ["masquerade to", "chain route", "chain masked"] {
            assert!(!only_fast.contains(needle), "{needle}\n{only_fast}");
        }
        if std::env::var_os("WANDERLAN_PRINT_NFT").is_some() {
            println!("{}", nft_script(&[strict.clone(), fast.clone()], false));
        }
        // No route without the mark, for both families, only for strict.
        let state = wanted(&[strict.clone(), fast]);
        let drops: Vec<&RuleSpec> = state.rules.iter().filter(|r| r.drops()).collect();
        assert_eq!(drops.len(), 2, "{drops:?}");
        assert!(drops.iter().all(|r| r.iif.as_deref() == Some("wlbo10")));
        // They are part of what must be there before frames go to it.
        let mut without = state.clone();
        without.rules.retain(|r| !r.drops());
        assert!(state.holds(&strict, false) && !without.holds(&strict, false));
        // A router only for port forwards has none of it.
        let mut only = strict;
        only.public = false;
        assert!(!only.strict());
    }

    #[test]
    fn port_forwards_come_in_at_the_uplink_and_answer_through_the_router() {
        use crate::forward::{Forward, PortRange, Proto};
        let web = Forward {
            to_port: Some(8443),
            from: ["198.51.100.0/24".parse().unwrap()].into(),
            ..Forward::new(
                10,
                Proto::Tcp,
                PortRange::single(443),
                "10.30.0.13".parse().unwrap(),
            )
        };
        let games = Forward {
            reflection: false,
            ..Forward::new(
                10,
                Proto::Both,
                PortRange::parse("27015-27030").unwrap(),
                "10.30.0.14".parse().unwrap(),
            )
        };
        let v6 = Forward::new(
            10,
            Proto::Tcp,
            PortRange::single(80),
            "2001:db8:30::13".parse().unwrap(),
        );
        // A breakout: public senders stay, the others become the box.
        let mut s = spec(10);
        s.fastpath = true;
        s.forwards = vec![web.clone(), games.clone(), v6.clone()];
        let body = nft_body(std::slice::from_ref(&s));
        for needle in [
            "iifname \"ens18\" meta nfproto ipv4 fib daddr . iif type local ip saddr { 198.51.100.0/24 } tcp dport 443 ct mark set 0x5745000a meta mark set 0x5742000a dnat ip to 10.30.0.13:8443",
            "iifname \"wlbo10\" meta nfproto ipv4 fib daddr type local ip daddr != 192.0.0.8 tcp dport 443 ct mark set 0x5746000a meta mark set 0x5746000a dnat ip to 10.30.0.13:8443",
            "iifname \"ens18\" meta nfproto ipv4 fib daddr . iif type local udp dport 27015-27030 ct mark set 0x5745000a meta mark set 0x5742000a dnat ip to 10.30.0.14",
            "ct direction original ct mark 0x5745000a meta mark set 0x5742000a",
            "ct mark 0x5746000a meta mark set 0x5746000a",
            "ct mark and 0xffff0000 == 0x57450000 accept",
            "oifname \"wlbo10\" ct mark 0x5746000a meta nfproto ipv4 snat ip to 192.0.0.8",
            "oifname \"wlbo10\" ct mark 0x5745000a ip saddr @keep4_10 snat ip to 192.0.0.8",
            "ct mark and 0xffff0000 == 0x57450000 ct state established meta l4proto { tcp, udp } flow add @ft",
        ] {
            assert!(body.contains(needle), "{needle}\n{body}");
        }
        // Without NAT reflection no rule from the router; IPv6 needs IPv6.
        assert!(
            !body.contains("dport 27015-27030 ct mark set 0x5746000a"),
            "{body}"
        );
        assert!(!body.contains("2001:db8:30::13"), "{body}");
        // NAT reflection finds its way back before a fixed uplink, by a
        // mark of its own: by that of the breakout the source check of an
        // uplink would find the router as the way to a sender outside.
        let state = wanted(std::slice::from_ref(&s));
        assert!(state.rules.contains(&RuleSpec {
            priority: REFLECT_PRIORITY,
            v6: false,
            fwmark: Some(REFLECT_MARK_BASE | 10),
            iif: Some("wlbo10".into()),
            oif: None,
            table: BACK_TABLE_BASE | 10,
        }));
        assert!(
            !state
                .rules
                .iter()
                .any(|r| r.fwmark == Some(MARK_BASE | 10) && r.iif.as_deref() == Some("wlbo10"))
        );
        // IPv6 with a breakout of IPv6: answers to the address reached.
        s.v6 = Ok(Egress::Main {
            dev: "ens18".into(),
        });
        let body = nft_body(std::slice::from_ref(&s));
        for needle in [
            "iifname \"ens18\" meta nfproto ipv6 fib daddr . iif type local tcp dport 80 ct mark set 0x5745000a meta mark set 0x5742000a dnat ip6 to 2001:db8:30::13",
            "oifname \"wlbo10\" ct mark 0x5746000a meta nfproto ipv6 snat ip6 to ct original ip6 daddr",
            "oifname \"wlbo10\" ct mark 0x5745000a ip6 saddr @keep6_10 snat ip6 to ct original ip6 daddr",
        ] {
            assert!(body.contains(needle), "{needle}\n{body}");
        }
        if std::env::var_os("WANDERLAN_PRINT_NFT").is_some() {
            println!("{}", nft_script(std::slice::from_ref(&s), false));
        }
        // Only forwards: every answer comes from the box, the router lets
        // nothing else through, and IPv6 has no way.
        let mut only = spec(20);
        only.public = false;
        only.v6 = Err("only port forwards".into());
        only.forwards = vec![Forward { vlan: 20, ..web }, Forward { vlan: 20, ..v6 }];
        let body = nft_body(std::slice::from_ref(&only));
        for needle in [
            "oifname \"wlbo20\" ct mark 0x57450014 meta nfproto ipv4 snat ip to 192.0.0.8",
            "iifname \"wlbo20\" drop",
            "ct direction original ct mark 0x57450014 meta mark set 0x57420014",
        ] {
            assert!(body.contains(needle), "{needle}\n{body}");
        }
        assert!(
            !body.contains("0x57460014"),
            "no NAT reflection by the router\n{body}"
        );
        assert!(only.takes_router_address() && !spec(20).takes_router_address());
        if std::env::var_os("WANDERLAN_PRINT_NFT").is_some() {
            println!("{}", nft_script(&[only, s], false));
        }
    }

    #[test]
    fn with_upnp_the_box_is_the_gateway_of_the_vlan() {
        use crate::upnp::{PortMapping, Proto, Via};
        let mut s = spec(10);
        let plain = nft_body(std::slice::from_ref(&s));
        s.upnp = true;
        s.mappings = vec![PortMapping {
            proto: Proto::Tcp,
            external: 18080,
            client: "10.30.0.13".parse().unwrap(),
            port: 8080,
            description: "game".into(),
            expires: None,
            via: Via::Upnp,
        }];
        let body = nft_body(std::slice::from_ref(&s));
        // The box answers it (the programs send it there), NAT-PMP at the
        // gateway address of the device.
        for needle in [
            "iifname \"wlbo10\" tcp dport 2869 accept",
            "iifname \"wlbo10\" udp dport { 1900, 5351 } accept",
            "iifname \"wlbo10\" udp dport 5351 dnat ip to 192.0.0.8",
        ] {
            assert!(body.contains(needle), "{needle}\n{body}");
        }
        assert_ne!(nft_hash(&plain), nft_hash(&body));
        assert!(!plain.contains("1900") && !plain.contains("prerouting_nat"));
        // The mapping is in a table of its own (the breakout's stay as they
        // are): only to the box itself, to the device, by the way back to the
        // router.
        assert!(!body.contains("18080"), "{body}");
        let upnp = upnp_script(std::slice::from_ref(&s));
        assert!(upnp.starts_with(&delete_upnp_script()));
        for needle in [
            "iifname \"ens18\" tcp dport 18080 ct state new fib daddr type local ct mark set 0x5744000a",
            "ct direction original ct mark 0x5744000a meta mark set 0x5742000a",
            "iifname \"ens18\" fib daddr type local tcp dport 18080 dnat ip to 10.30.0.13:8080",
        ] {
            assert!(upnp.contains(needle), "{needle}\n{upnp}");
        }
        let with = wanted(std::slice::from_ref(&s));
        let hash = with.upnp.clone().expect("a table of the mappings");
        assert!(upnp.contains(&format!("comment \"wanderlan upnp {hash}\"")));
        // Another mapping: only that table changes.
        let mut more = s.clone();
        more.mappings[0].external = 18081;
        let after = wanted(std::slice::from_ref(&more));
        assert_eq!(after.nft, with.nft);
        assert_ne!(after.upnp, with.upnp);
        // NAT-PMP off: UPnP stays, NAT-PMP goes.
        s.natpmp = false;
        let body = nft_body(std::slice::from_ref(&s));
        assert!(
            body.contains("tcp dport 2869 accept") && !body.contains("5351"),
            "{body}"
        );
    }

    /// Two breakouts that gave out the same port and came to share an
    /// uplink: one of them has it, as a whole.
    #[test]
    fn a_port_of_an_uplink_is_one_device_s() {
        use crate::upnp::{PortMapping, Proto, Via};
        let with = |id: u16, dev: &str, ports: &[(Proto, u16)]| {
            let mut s = spec(id);
            s.v4 = Ok(Egress::Main { dev: dev.into() });
            s.upnp = true;
            s.mappings = ports
                .iter()
                .map(|(proto, external)| PortMapping {
                    proto: *proto,
                    external: *external,
                    client: std::net::Ipv4Addr::new(10, u8::try_from(id).unwrap(), 0, 5),
                    port: *external,
                    description: "console".into(),
                    expires: None,
                    via: Via::Upnp,
                })
                .collect();
            s
        };
        let rules = |a: &BreakoutSpec, b: &BreakoutSpec| {
            let script = upnp_script(&[a.clone(), b.clone()]);
            let of = |start: &str| -> Vec<String> {
                let lines = script.lines().map(str::trim);
                lines
                    .filter(|l| l.starts_with("iifname") && l.contains(start))
                    .map(str::to_string)
                    .collect()
            };
            (of("ct mark set"), of("dnat"))
        };
        let a = with(10, "eth0", &[(Proto::Udp, 3074), (Proto::Udp, 3075)]);
        let b = with(20, "eth1", &[(Proto::Udp, 3074), (Proto::Tcp, 3075)]);
        let (marks, to) = rules(&a, &b);
        assert_eq!((marks.len(), to.len()), (3, 4), "{marks:?} {to:?}");
        let b = with(20, "eth0", &[(Proto::Udp, 3074), (Proto::Tcp, 3075)]);
        let of_local = "fib daddr type local";
        let expected = (
            vec![
                format!(
                    "iifname \"eth0\" udp dport {{ 3074, 3075 }} ct state new {of_local} ct mark set 0x5744000a"
                ),
                format!(
                    "iifname \"eth0\" tcp dport 3075 ct state new {of_local} ct mark set 0x57440014"
                ),
            ],
            vec![
                format!("iifname \"eth0\" {of_local} udp dport 3074 dnat ip to 10.10.0.5:3074"),
                format!("iifname \"eth0\" {of_local} udp dport 3075 dnat ip to 10.10.0.5:3075"),
                format!("iifname \"eth0\" {of_local} tcp dport 3075 dnat ip to 10.20.0.5:3075"),
            ],
        );
        assert_eq!(rules(&a, &b), expected);
        // Nothing left of one: no rules of it.
        let b = with(20, "eth0", &[(Proto::Udp, 3074)]);
        let script = upnp_script(&[a, b]);
        assert!(!script.contains("0x57440014"), "{script}");
    }

    /// A connection of a forward stays while the forward lets it in as it
    /// is, also while its uplink is missing; one removed, narrowed or sent
    /// elsewhere is cut, and so is one of a mapping that closed.
    #[test]
    fn only_the_connections_of_what_is_open_stay() {
        use crate::forward::{Forward, PortRange, Proto};
        let mut s = spec(10);
        let mut camera = Forward::new(
            10,
            Proto::Tcp,
            PortRange::single(443),
            "10.30.0.5".parse().unwrap(),
        );
        camera.to_port = Some(8443);
        let games = Forward::new(
            10,
            Proto::Both,
            PortRange {
                first: 27015,
                last: 27030,
            },
            "10.30.0.6".parse().unwrap(),
        );
        s.forwards = vec![camera.clone(), games.clone()];
        let conn = |mark: u32, proto: u8, port: u16, to: &str| Opened {
            mark,
            proto,
            from: "198.51.100.7".parse().unwrap(),
            port,
            to: to.parse().unwrap(),
            masked: false,
            uplink: None,
        };
        let fwd = s.fwd_mark();
        let open = |specs: &[BreakoutSpec], c: &Opened| still_open(specs, c);
        let cam = conn(fwd, 6, 443, "10.30.0.5:8443");
        let game = conn(fwd, 17, 27020, "10.30.0.6:27020");
        assert!(open(std::slice::from_ref(&s), &cam));
        assert!(open(std::slice::from_ref(&s), &game));
        assert!(!open(
            std::slice::from_ref(&s),
            &conn(fwd, 17, 443, "10.30.0.5:8443")
        ));
        assert!(open(
            std::slice::from_ref(&s),
            &Opened {
                mark: s.reflect_mark(),
                ..cam.clone()
            }
        ));
        // The camera goes: its connection is cut, that of the games stays.
        let mut without = s.clone();
        without.forwards = vec![games.clone()];
        assert!(!open(std::slice::from_ref(&without), &cam));
        assert!(open(std::slice::from_ref(&without), &game));
        // Only from 203.0.113.0/24 now; to another device.
        let mut narrowed = s.clone();
        narrowed.forwards[0].from = ["203.0.113.0/24".parse().unwrap()].into();
        assert!(!open(std::slice::from_ref(&narrowed), &cam));
        let mut moved = s.clone();
        moved.forwards[0].to = "10.30.0.9".parse().unwrap();
        assert!(!open(std::slice::from_ref(&moved), &cam));
        // Where it came in: only a fixed uplink counts (the interface of
        // the default route may change for a moment).
        let came_in = |c: &Opened, dev: &str| Opened {
            uplink: Some(dev.into()),
            ..c.clone()
        };
        let fixed = |dev: &str| -> Result<Egress, String> {
            Ok(Egress::Fixed {
                dev: dev.into(),
                gateway: None,
            })
        };
        assert!(open(std::slice::from_ref(&s), &came_in(&cam, "ens20")));
        let mut there = s.clone();
        there.v4 = fixed("ens18");
        assert!(open(std::slice::from_ref(&there), &came_in(&cam, "ens18")));
        assert!(open(std::slice::from_ref(&there), &cam), "not known");
        // The forwards moved to another uplink: what came in at the old
        // one is cut; reflection comes from the VLAN, to any address.
        let mut elsewhere = s.clone();
        elsewhere.v4 = fixed("ens20");
        assert!(!open(
            std::slice::from_ref(&elsewhere),
            &came_in(&cam, "ens18")
        ));
        assert!(open(
            std::slice::from_ref(&elsewhere),
            &came_in(&cam, "ens20")
        ));
        assert!(open(
            std::slice::from_ref(&elsewhere),
            &Opened {
                mark: s.reflect_mark(),
                ..came_in(&cam, "ens18")
            }
        ));
        // By the forward's own uplink, also while it is missing.
        let mut own = s.clone();
        own.forwards[0].uplink = Some("ens20".into());
        own.v4 = Err("the uplink ens20 does not exist".into());
        assert!(!open(std::slice::from_ref(&own), &came_in(&cam, "ens18")));
        assert!(open(std::slice::from_ref(&own), &came_in(&cam, "ens20")));
        // The breakout is gone.
        assert!(!open(&[], &cam));
        // A mapping, while it is there.
        s.upnp = true;
        s.mappings = vec![crate::upnp::PortMapping {
            proto: crate::upnp::Proto::Udp,
            external: 18080,
            client: "10.30.0.13".parse().unwrap(),
            port: 8080,
            description: "game".into(),
            expires: None,
            via: crate::upnp::Via::Upnp,
        }];
        let mapped = conn(s.upnp_mark(), 17, 18080, "10.30.0.13:8080");
        assert!(open(std::slice::from_ref(&s), &mapped));
        // Its uplink fixed to another one now.
        let mut elsewhere = s.clone();
        elsewhere.v4 = fixed("ens20");
        assert!(!open(
            std::slice::from_ref(&elsewhere),
            &came_in(&mapped, "ens18")
        ));
        assert!(open(
            std::slice::from_ref(&elsewhere),
            &came_in(&mapped, "ens20")
        ));
        // Its uplink is missing for a moment (a DHCP lease renewed): its
        // gateway is down, the connections stay, as those of the forwards.
        let mut gone = s.clone();
        gone.v4 = Err("no IPv4 default route".into());
        gone.mappings.clear();
        assert!(open(std::slice::from_ref(&gone), &mapped));
        assert!(open(std::slice::from_ref(&gone), &cam));
        assert!(open(std::slice::from_ref(&gone), &game));
        assert!(open(
            std::slice::from_ref(&gone),
            &Opened {
                mark: s.reflect_mark(),
                ..cam.clone()
            }
        ));
        s.mappings.clear();
        assert!(!open(std::slice::from_ref(&s), &mapped));
        // UPnP switched off.
        gone.upnp = false;
        assert!(!open(std::slice::from_ref(&gone), &mapped));
        // The breakout's own connections are not looked at.
        assert!(open(&[], &conn(s.mark(), 6, 443, "1.1.1.1:443")));
    }

    /// A forward stays, its breakout comes, goes or gets an exception: the
    /// connection whose device answers past the box from then on is cut.
    #[test]
    fn a_connection_whose_answers_would_miss_the_box_does_not_stay() {
        use crate::forward::{Forward, PortRange, Proto};
        let mut on = spec(10);
        let forward = |to: &str| {
            let to = to.parse().unwrap();
            Forward::new(10, Proto::Tcp, PortRange::single(443), to)
        };
        on.forwards = vec![forward("10.30.0.5"), forward("2001:db8:30::5")];
        let off = BreakoutSpec {
            public: false,
            ..on.clone()
        };
        let mut excepted = on.clone();
        for net in ["198.51.100.0/25", "2001:db8:99::/48"] {
            excepted.except.insert(net.parse().unwrap());
        }
        let stays = |spec: &BreakoutSpec, from: &str, masked: bool| {
            let from: IpAddr = from.parse().unwrap();
            let to = if from.is_ipv4() {
                "10.30.0.5:443"
            } else {
                "[2001:db8:30::5]:443"
            };
            let conn = Opened {
                mark: spec.fwd_mark(),
                proto: 6,
                from,
                port: 443,
                to: to.parse().unwrap(),
                masked,
                uplink: None,
            };
            still_open(std::slice::from_ref(spec), &conn)
        };
        // As each began with the breakout: a public sender as itself, a
        // private one as the box.
        assert!(stays(&on, "198.51.100.7", false));
        assert!(stays(&on, "2001:db8:99::7", false));
        assert!(stays(&on, "10.99.0.7", true));
        // Switched off: the device answers its own gateway.
        assert!(!stays(&off, "198.51.100.7", false));
        assert!(stays(&off, "10.99.0.7", true));
        // A new exception: it answers through the tunnel.
        assert!(!stays(&excepted, "198.51.100.7", false));
        assert!(stays(&excepted, "198.51.100.200", false));
        assert!(!stays(&excepted, "2001:db8:99::7", false));
        // Switched on, an exception gone: what goes to the box still does.
        assert!(stays(&on, "198.51.100.7", true));
        assert!(stays(&on, "2001:db8:99::7", true));
    }

    #[test]
    fn the_destinations_through_the_tunnel_are_merged_ranges() {
        let mut s = spec(10);
        s.except.insert("203.0.114.0/24".parse().unwrap());
        s.except.insert("10.1.0.0/16".parse().unwrap());
        s.except.insert("2001:db8::/32".parse().unwrap());
        let KeepRanges { v4, v6 } = keep_ranges(&s);
        let v4_of = |a: &str| u32::from(a.parse::<std::net::Ipv4Addr>().unwrap());
        // Touching: one range; inside another: none of its own.
        assert!(v4.contains(&(v4_of("203.0.113.0"), v4_of("203.0.114.255"))));
        assert!(v4.contains(&(v4_of("10.0.0.0"), v4_of("10.255.255.255"))));
        assert_eq!(v4.last(), Some(&(v4_of("224.0.0.0"), u32::MAX)));
        assert!(
            v4.windows(2).all(|w| w[0].1.saturating_add(1) < w[1].0),
            "{v4:?}"
        );
        // ::/128 and ::1/128 touch.
        assert_eq!(v6.first(), Some(&(0, 1)));
        let v6_of = |a: &str| u128::from(a.parse::<std::net::Ipv6Addr>().unwrap());
        assert!(v6.contains(&(
            v6_of("2001:db8::"),
            v6_of("2001:db8:ffff:ffff:ffff:ffff:ffff:ffff")
        )));
        assert!(
            v6.windows(2).all(|w| w[0].1.saturating_add(1) < w[1].0),
            "{v6:?}"
        );
    }

    #[test]
    fn other_firewalls_that_drop_forwarded_packets_are_found() {
        let json = r#"{"nftables": [{"metainfo": {}},
            {"chain": {"family": "ip", "table": "filter", "name": "FORWARD", "hook": "forward", "policy": "drop"}},
            {"chain": {"family": "ip", "table": "filter", "name": "DOCKER-USER"}},
            {"chain": {"family": "ip6", "table": "filter", "name": "FORWARD", "hook": "forward", "policy": "accept"}},
            {"chain": {"family": "ip6", "table": "filter", "name": "DOCKER-USER"}},
            {"chain": {"family": "inet", "table": "wanderlan-breakout", "name": "forward", "hook": "forward", "policy": "drop"}},
            {"chain": {"family": "inet", "table": "x", "name": "fw", "hook": "forward", "policy": "accept"}}]}"#;
        let chains = forward_chains(json).unwrap();
        assert_eq!(chains.drops, ["table ip filter chain FORWARD"]);
        // Docker's chain of IPv4 accepts the packets of the breakouts: its
        // FORWARD drops them no more. That of IPv6 drops nothing: no rules
        // there (but those that are there go at the end).
        assert_eq!(chains.docker, [Xtables::V4, Xtables::V6]);
        assert_eq!(chains.docker_dropping(), [Xtables::V4]);
        assert!(chains.drops_but(&chains.docker_dropping(), &[]).is_empty());
        // Where its rules could not go there, the warning says why.
        assert_eq!(
            chains.drops_but(&[], &[(Xtables::V4, "no answer".into())]),
            ["table ip filter chain FORWARD (wanderlan's rules in DOCKER-USER failed: no answer)"]
        );
        // Output that cannot be read is no "none".
        assert!(forward_chains("").is_err());
    }

    #[test]
    fn the_rules_in_docker_user_go_back_on_top_where_another_came_first() {
        // As iptables-nft 1.8.11 lists them, with an admin's rule inserted
        // later (as Docker's documentation shows) and Docker's RETURN.
        let ours = "-A DOCKER-USER -i wlbo+ -m comment --comment \"wanderlan breakout\" -j ACCEPT\n\
            -A DOCKER-USER -o wlbo+ -m conntrack --ctstate RELATED,ESTABLISHED,DNAT -m comment --comment \"wanderlan breakout\" -j ACCEPT\n";
        let listing = format!(
            "-N DOCKER-USER\n-A DOCKER-USER -i eth0 ! -s 192.0.2.0/24 -j DROP\n{ours}-A DOCKER-USER -j RETURN\n"
        );
        let rules = listed_rules(&listing);
        assert_eq!(rules.len(), 4);
        assert_eq!(rules[1], docker_rules()[0], "as -D takes them");
        assert_eq!(rules[2], docker_rules()[1]);
        assert!(!docker_rules_first(&rules));
        // First and once each: in place. A copy further down is not.
        let first = listed_rules(&format!("-N DOCKER-USER\n{ours}-A DOCKER-USER -j RETURN\n"));
        assert!(docker_rules_first(&first));
        assert!(!docker_rules_first(&listed_rules(&format!("{ours}{ours}"))));
        assert_eq!(
            words(r#"-m comment --comment "a \"b\" c" -j ACCEPT"#),
            ["-m", "comment", "--comment", "a \"b\" c", "-j", "ACCEPT"]
        );
        // The same chain as nft 1.1.3 lists it (`nft -j -a list chain ip
        // filter DOCKER-USER`), with a rule of another on the routers last:
        // iptables-nft 1.8.11 keeps a comment as a match whose text nft
        // does not show.
        let json = r#"{"nftables": [{"metainfo": {"version": "1.1.3", "release_name": "Commodore Bullmoose #4", "json_schema_version": 1}}, {"chain": {"family": "ip", "table": "filter", "name": "DOCKER-USER", "handle": 1}}, {"rule": {"family": "ip", "table": "filter", "chain": "DOCKER-USER", "handle": 5, "expr": [{"match": {"op": "!=", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": {"prefix": {"addr": "192.0.2.0", "len": 24}}}}, {"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "eth0"}}, {"counter": {"packets": 0, "bytes": 0}}, {"drop": null}]}}, {"rule": {"family": "ip", "table": "filter", "chain": "DOCKER-USER", "handle": 2, "expr": [{"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "wlbo*"}}, {"xt": {"type": "match", "name": "comment"}}, {"counter": {"packets": 0, "bytes": 0}}, {"accept": null}]}}, {"rule": {"family": "ip", "table": "filter", "chain": "DOCKER-USER", "handle": 3, "expr": [{"match": {"op": "==", "left": {"meta": {"key": "oifname"}}, "right": "wlbo*"}}, {"xt": {"type": "match", "name": "conntrack"}}, {"xt": {"type": "match", "name": "comment"}}, {"counter": {"packets": 0, "bytes": 0}}, {"accept": null}]}}, {"rule": {"family": "ip", "table": "filter", "chain": "DOCKER-USER", "handle": 4, "expr": [{"counter": {"packets": 0, "bytes": 0}}, {"return": null}]}}, {"rule": {"family": "ip", "table": "filter", "chain": "DOCKER-USER", "handle": 6, "expr": [{"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "wlbo*"}}, {"xt": {"type": "match", "name": "comment"}}, {"counter": {"packets": 0, "bytes": 0}}, {"accept": null}]}}]}"#;
        // nft names three, iptables lists two of wanderlan's: none goes by
        // its handle.
        let with_other = listed_rules(&format!(
            "{listing}-A DOCKER-USER -i wlbo+ -m comment --comment other -j ACCEPT\n"
        ));
        assert_eq!(docker_copies(&with_other, json), None);
        // Without it, the two.
        let mut chain: serde_json::Value = serde_json::from_str(json).unwrap();
        chain["nftables"].as_array_mut().unwrap().pop();
        assert_eq!(docker_copies(&rules, &chain.to_string()), Some(vec![2, 3]));
        // The comment as that of the rule (as nft lists it).
        let json = r#"{"nftables": [{"rule": {"family": "ip", "table": "filter", "chain": "DOCKER-USER", "handle": 2, "comment": "wanderlan breakout", "expr": [{"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "wlbo*"}}, {"counter": {"packets": 0, "bytes": 0}}, {"accept": null}]}}]}"#;
        assert_eq!(docker_copies(&rules[1..2], json), Some(vec![2]));
        assert_eq!(docker_copies(&rules, json), None);
        assert_eq!(docker_copies(&rules, ""), None);
    }

    #[test]
    fn routers_route_only_to_public_destinations_out_of_the_uplink() {
        let mut s = spec(10);
        s.v6 = Ok(Egress::Main {
            dev: "ens18".into(),
        });
        let script = nft_script(&[s], false);
        // Only to public destinations, only out of the uplink, ICMP errors
        // back to the device.
        assert!(script.contains("iifname \"wlbo10\" ip6 daddr @keep6_10 drop"));
        assert!(script.contains("iifname \"wlbo10\" meta nfproto ipv4 oifname != \"ens18\" drop"));
        assert!(script.contains("type route hook output priority mangle"));
        assert!(!script.contains("meta nfproto ipv6 drop"), "{script}");
        // IPv6 that does not break out leaves by no router.
        let script = nft_script(&[spec(10)], false);
        assert!(script.contains("iifname \"wlbo10\" meta nfproto ipv6 drop"));
    }

    #[test]
    fn the_wanted_state_has_a_way_back_per_family() {
        let mut s = spec(10);
        s.v6 = Ok(Egress::Fixed {
            dev: "wg0".into(),
            gateway: None,
        });
        let state = wanted(std::slice::from_ref(&s));
        // Per family the way back from the uplink and from the box itself,
        // and the way out of wg0.
        assert_eq!(state.rules.len(), 5, "{:?}", state.rules);
        assert!(state.rules.contains(&RuleSpec {
            priority: RULE_PRIORITY,
            v6: true,
            fwmark: Some(MARK_BASE | 10),
            iif: Some("wg0".into()),
            oif: None,
            table: BACK_TABLE_BASE | 10,
        }));
        assert!(state.rules.contains(&RuleSpec {
            priority: RULE_PRIORITY,
            v6: true,
            fwmark: None,
            iif: Some("wlbo10".into()),
            oif: None,
            table: OUT_TABLE_BASE | 10,
        }));
        assert!(state.routes.contains(&RouteSpec {
            v6: true,
            table: OUT_TABLE_BASE | 10,
            dev: "wg0".into(),
            gateway: None,
        }));
        assert!(wanted(&[]).is_empty());
        // In place: all of it, with its rules (written last).
        let families =
            |state: &BreakoutState, s: &BreakoutSpec| (state.holds(s, false), state.holds(s, true));
        assert_eq!(families(&state, &s), (true, true));
        // A rule of one family missing: the other one goes on.
        let mut without = state.clone();
        without.rules.remove(&RuleSpec {
            priority: RULE_PRIORITY,
            v6: false,
            fwmark: Some(MARK_BASE | 10),
            iif: Some("lo".into()),
            oif: None,
            table: BACK_TABLE_BASE | 10,
        });
        assert_eq!(families(&without, &s), (false, true));
        let mut other = s.clone();
        other.except.clear();
        assert_eq!(
            families(&state, &other),
            (true, true),
            "what is in the table is not part of it"
        );
        assert_eq!(families(&state, &spec(20)), (false, false));
        // A family that does not break out has nothing in place.
        assert_eq!(families(&state, &spec(10)), (true, false));
        // The table flushed by someone else: the router routes nothing.
        let mut flushed = state.clone();
        flushed.nft = None;
        assert_eq!(families(&flushed, &s), (false, false));
    }

    /// What is wanted besides what the router needs is no reason to stop
    /// sending it frames: their connections would go through the tunnel for
    /// a moment and be cut when they come back.
    #[test]
    fn a_breakout_stands_without_what_its_router_does_not_need() {
        let mut s = spec(10);
        s.v6 = Ok(Egress::Main {
            dev: "ens18".into(),
        });
        let there = wanted(std::slice::from_ref(&s));
        let with = |path: String, value: &str| {
            let mut s = s.clone();
            s.sysctls.insert(path, value.into());
            (there.holds(&s, false), there.holds(&s, true))
        };
        // An interface that comes (a container's, the default bridge), and
        // the uplink itself: their router advertisements.
        for dev in ["veth1", "br0", "ens18"] {
            assert_eq!(with(conf(true, dev, "accept_ra"), "2"), (true, true));
        }
        // What the router needs, for each family.
        assert_eq!(
            with(conf(false, "wlbo10", "forwarding"), "1"),
            (false, true)
        );
        assert_eq!(with(conf(true, "all", "forwarding"), "1"), (true, false));
        assert_eq!(with(conf(true, "wlbo10", "accept_ra"), "0"), (true, false));
        // A port forward that is added: its way back comes on its own.
        let mut forward = s.clone();
        forward.forwards = vec![crate::forward::Forward::new(
            10,
            crate::forward::Proto::Tcp,
            crate::forward::PortRange::single(443),
            "10.10.0.5".parse().unwrap(),
        )];
        let all = wanted(std::slice::from_ref(&forward));
        assert!(!there.satisfies(&all), "there is something to put in place");
        assert!(there.holds(&forward, false) && there.holds(&forward, true));
    }

    #[test]
    fn the_fast_path_is_a_flowtable_of_the_routers_and_uplinks() {
        let mut a = spec(10);
        a.v6 = Ok(Egress::Fixed {
            dev: "wg0".into(),
            gateway: None,
        });
        let b = spec(44);
        let slow = nft_body(&[a.clone(), b.clone()]);
        // Without the fast path the next hops are not in the table (nor in
        // its hash).
        let mut nowhere = [a.clone(), b.clone()];
        nowhere.iter_mut().for_each(|s| s.next_hops.clear());
        assert_eq!(nft_body(&nowhere), slow);
        a.fastpath = true;
        let specs = [
            a,
            BreakoutSpec {
                fastpath: true,
                ..b.clone()
            },
        ];
        let body = nft_body(&specs);
        // Each interface once, sorted; after the other forward chains, the
        // connections of the devices only, once established; the next hops
        // (each once) in a comment.
        for needle in [
            "  # the fast path sends via: ens18 192.0.2.1 52:54:00:00:00:01\n  flowtable ft {\n    hook ingress priority 0\n    devices = { \"ens18\", \"wg0\", \"wlbo10\", \"wlbo44\" }\n  }\n",
            "    type filter hook forward priority 100; policy accept;\n",
            "    iifname @routers ct mark and 0xffff0000 == 0x57420000 ct state established meta l4proto { tcp, udp } flow add @ft\n",
        ] {
            assert!(body.contains(needle), "{needle}\n{body}");
        }
        for needle in ["flowtable", "flow add", "priority 100", "sends via"] {
            assert!(!slow.contains(needle), "{needle}\n{slow}");
        }
        assert_ne!(nft_hash(&slow), nft_hash(&body));
        // A new MAC address of the gateway: the table is written anew (and
        // its flows take the full way again).
        let mut moved = specs.clone();
        moved[1].next_hops = vec!["ens18 192.0.2.1 52:54:00:00:00:02".into()];
        assert_ne!(wanted(&moved).nft, wanted(&specs).nft);
        assert!(nft_script(&moved, false).contains(
            "sends via: ens18 192.0.2.1 52:54:00:00:00:01, ens18 192.0.2.1 52:54:00:00:00:02\n"
        ));
        // The way back of the fast path by the router as the interface out,
        // per family that breaks out.
        let state = wanted(&specs);
        assert_eq!(
            state.fastpath,
            ["ens18", "wg0", "wlbo10", "wlbo44"]
                .map(String::from)
                .into()
        );
        for (v6, id) in [(false, 10), (true, 10), (false, 44)] {
            assert!(state.rules.contains(&RuleSpec {
                priority: RULE_PRIORITY,
                v6,
                fwmark: None,
                iif: None,
                oif: Some(format!("wlbo{id}")),
                table: BACK_TABLE_BASE | id,
            }));
        }
        assert!(
            !state
                .rules
                .iter()
                .any(|r| r.v6 && r.table == BACK_TABLE_BASE | 44)
        );
        assert!(!wanted(&[b]).rules.iter().any(|r| r.oif.is_some()));
    }

    #[test]
    fn the_devices_of_the_flowtable_are_read_in_both_forms() {
        let json = r#"{"nftables": [{"metainfo": {}},
            {"flowtable": {"family": "inet", "name": "ft", "table": "wanderlan-breakout", "hook": "ingress", "prio": 0, "dev": ["ens18", "wlbo44"]}},
            {"flowtable": {"family": "inet", "name": "ft", "table": "other", "hook": "ingress", "prio": 0, "dev": "eth9"}}]}"#;
        assert_eq!(
            parse_flowtable(json).unwrap(),
            ["ens18", "wlbo44"].map(String::from).into()
        );
        // One device alone is no list.
        let one = r#"{"nftables": [{"flowtable": {"family": "inet", "name": "ft", "table": "wanderlan-breakout", "dev": "wlbo44"}}]}"#;
        assert_eq!(parse_flowtable(one).unwrap(), ["wlbo44".to_string()].into());
        assert!(parse_flowtable(r#"{"nftables": []}"#).unwrap().is_empty());
        assert!(parse_flowtable("{\"nftables\": [").is_err());
    }

    #[test]
    fn the_tables_are_found_by_their_comment() {
        let json = r#"{"nftables": [{"metainfo": {}},
            {"table": {"family": "bridge", "name": "wanderlan-breakout", "comment": "wanderlan breakout abc"}},
            {"table": {"family": "inet", "name": "wanderlan-breakout", "comment": "wanderlan breakout abc"}}]}"#;
        // (1.1.x wrote both.)
        assert_eq!(parse_tables(json).unwrap().as_deref(), Some("abc"));
        assert!(parse_old_bridge(json).unwrap());
        let other =
            r#"{"nftables": [{"table": {"family": "inet", "name": "wanderlan-breakout"}}]}"#;
        assert_eq!(parse_tables(other).unwrap().as_deref(), Some("?"));
        assert!(!parse_old_bridge(other).unwrap());
        assert_eq!(parse_tables(r#"{"nftables": []}"#).unwrap(), None);
        // The table of the port mappings, by its comment too.
        let upnp = r#"{"nftables": [{"table": {"family": "inet", "name": "wanderlan-upnp", "comment": "wanderlan upnp def"}}]}"#;
        assert_eq!(parse_upnp_table(upnp).unwrap().as_deref(), Some("def"));
        assert_eq!(parse_upnp_table(other).unwrap(), None);
        // Output that cannot be read (cut off, an error of nft, without
        // its list) is an error, not the tables gone: the tables are then
        // removed all the same at the end ([`BreakoutOps::delete_breakout`]).
        for unreadable in ["", "{\"nftables\": [", "{\"error\": 1}"] {
            assert!(parse_tables(unreadable).is_err(), "{unreadable}");
            assert!(parse_old_bridge(unreadable).is_err(), "{unreadable}");
            assert!(parse_upnp_table(unreadable).is_err(), "{unreadable}");
        }
    }

    #[test]
    fn changed_sysctls_are_recorded_and_put_back() {
        let dir = std::env::temp_dir().join(format!("wl-sysctl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let root = dir.join("net");
        for p in ["ipv4/conf/ens18", "ipv4/conf/wlbo10", "ipv6/conf/all"] {
            std::fs::create_dir_all(root.join(p)).unwrap();
        }
        std::fs::write(root.join("ipv4/conf/ens18/forwarding"), "0\n").unwrap();
        std::fs::write(root.join("ipv4/conf/wlbo10/forwarding"), "0\n").unwrap();
        std::fs::write(root.join("ipv6/conf/all/forwarding"), "1\n").unwrap();
        std::fs::write(dir.join("boot"), "b1\n").unwrap();
        let sysctls = Sysctls::new(&root, dir.join("record"), dir.join("boot"));
        let wanted: BTreeMap<String, String> = [
            (conf(false, "ens18", "forwarding"), "1".to_string()),
            (conf(false, "wlbo10", "forwarding"), "1".to_string()),
            (conf(true, "all", "forwarding"), "1".to_string()),
        ]
        .into();
        sysctls.apply(&wanted).unwrap();
        assert_eq!(
            sysctls.read("ipv4/conf/ens18/forwarding").as_deref(),
            Some("1")
        );
        // Only what was changed outside its own interfaces is recorded.
        let changed = sysctls.changed();
        assert_eq!(
            changed.keys().collect::<Vec<_>>(),
            ["ipv4/conf/ens18/forwarding"]
        );
        // No longer wanted: put back.
        sysctls.apply(&BTreeMap::new()).unwrap();
        assert_eq!(
            sysctls.read("ipv4/conf/ens18/forwarding").as_deref(),
            Some("0")
        );
        assert!(!dir.join("record").exists());
        // Changed by someone else in between: left as it is.
        std::fs::write(root.join("ipv4/conf/ens18/rp_filter"), "1\n").unwrap();
        let strict: BTreeMap<String, String> =
            [(conf(false, "ens18", "rp_filter"), "2".to_string())].into();
        sysctls.apply(&strict).unwrap();
        std::fs::write(root.join("ipv4/conf/ens18/rp_filter"), "0\n").unwrap();
        sysctls.restore().unwrap();
        assert_eq!(
            sysctls.read("ipv4/conf/ens18/rp_filter").as_deref(),
            Some("0")
        );
        // An interface gone since it was read (a container stopped): no
        // failure, and its entry leaves the record.
        std::fs::create_dir_all(root.join("ipv6/conf/veth1")).unwrap();
        std::fs::write(root.join("ipv6/conf/veth1/accept_ra"), "1\n").unwrap();
        let ra: BTreeMap<String, String> =
            [(conf(true, "veth1", "accept_ra"), "2".to_string())].into();
        sysctls.apply(&ra).unwrap();
        assert!(sysctls.changed().contains_key("ipv6/conf/veth1/accept_ra"));
        std::fs::remove_dir_all(root.join("ipv6/conf/veth1")).unwrap();
        let more: BTreeMap<String, String> = ra
            .into_iter()
            .chain([(conf(true, "veth2", "accept_ra"), "2".to_string())])
            .collect();
        sysctls.apply(&more).unwrap();
        assert!(sysctls.changed().is_empty(), "{:?}", sysctls.changed());
        // Not so for the whole box.
        std::fs::remove_dir_all(root.join("ipv6/conf/all")).unwrap();
        let all: BTreeMap<String, String> =
            [(conf(true, "all", "forwarding"), "1".to_string())].into();
        assert!(sysctls.apply(&all).is_err());
        std::fs::create_dir_all(root.join("ipv6/conf/all")).unwrap();
        // After a reboot the record is void.
        sysctls.apply(&wanted).unwrap();
        assert!(!sysctls.changed().is_empty());
        std::fs::write(dir.join("boot"), "b2\n").unwrap();
        assert!(sysctls.changed().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The record names the sysctls it puts back: only the keys and values
    /// a breakout sets are taken from it, never a path outside the sysctls.
    #[test]
    fn a_recorded_sysctl_outside_the_breakout_keys_is_not_put_back() {
        let dir = std::env::temp_dir().join(format!("wl-sysctl-record-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let root = dir.join("net");
        std::fs::create_dir_all(root.join("ipv4/conf/ens18")).unwrap();
        std::fs::write(root.join("ipv4/conf/ens18/forwarding"), "1\n").unwrap();
        let target = dir.join("target");
        std::fs::write(&target, "1\n").unwrap();
        std::fs::write(dir.join("boot"), "b1\n").unwrap();
        let changed = |original: &str| Changed {
            original: original.into(),
            set: "1".into(),
            global: None,
        };
        let record = Record {
            boot_id: "b1".into(),
            changed: [
                (target.display().to_string(), changed("0")),
                ("../target".to_string(), changed("0")),
                (
                    "ipv4/conf/ens18/forwarding".to_string(),
                    changed("/etc/passwd"),
                ),
            ]
            .into(),
        };
        std::fs::write(dir.join("record"), serde_json::to_string(&record).unwrap()).unwrap();
        let sysctls = Sysctls::new(&root, dir.join("record"), dir.join("boot"));
        assert!(sysctls.changed().is_empty(), "{:?}", sysctls.changed());
        sysctls.apply(&BTreeMap::new()).unwrap();
        sysctls.restore().unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "1\n");
        assert_eq!(
            sysctls.read("ipv4/conf/ens18/forwarding").as_deref(),
            Some("1")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
