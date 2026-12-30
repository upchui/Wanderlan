//! Signed changes.
//!
//! The network is cut into **units**, along the rules of [`crate::policy`]
//! (each unit is changed by the same sites):
//!
//! * `network`: the VLANs of the network and the other settings of
//!   `[network]`;
//! * `site <id>`: that a site is there, its address and its server; its
//!   removal is a record of the unit without the site (a tombstone);
//! * `name <id>`, `ports <id>`, `own-vlans <id>`;
//! * `tunnel <id>`: what goes through the tunnel of a site to its server
//!   (its VLANs, mappings, breakouts, port forwards, online state and, for
//!   a client, the option `changes`);
//! * `limit <a> <b>`: the VLANs of a single tunnel;
//! * `encrypted <a> <b>`: the tunnel between two servers runs through
//!   WireGuard (that of a client is part of its `tunnel`);
//! * `identity <old> <new>`: a site gets another identity (a claim, a box
//!   that joined again).
//!
//! Every field of a site belongs to one unit: [`site_parts`] places them
//! (a pattern that names them all, so a new field must be placed), those of
//! `[network]` [`network_part`].
//!
//! The site that changes a unit signs it with its identity (XEdDSA, see
//! [`crate::xeddsa`]): a [`Record`] holds the unit, a sequence number, the
//! signer and the signature over the three and the content of the unit.
//! The sequence number is the revision of the network the change made
//! (never above the revision a record comes with); a site does not take a
//! record older than the one it has (a replay of an old state), except a
//! signed older state of what it and the sites below it signed, set back by
//! its uplink, or by the newer network that replaces its change (only the
//! parts of that change, to no older state than before it, see
//! [`Takeback`]). An identity change carries the consent of the new key
//! ([`Record::consented`]).
//!
//! A site that takes over a network checks every unit that changed: it
//! must carry the signature of a site that may change it, judged by the
//! rights in the network it has ([`check`], [`crate::policy::authorized`]).
//! The hop the network came through does not count. Identities change
//! first: the units of a site that got another one compare under the new
//! one, and its old key signs nothing any more.
//!
//! The records travel as header lines of the network texts
//! (`# wanderlan: sig <seq> <signer> <signature> <unit>`), which older
//! versions ignore; they are no part of the fingerprint.
//!
//! A signature counts only in the network it was made for: where one key
//! has rights in two networks, a record of one could be replayed in the
//! other. So a site signs a unit twice: as above (the only signature of the
//! versions before, which check no other), and once more together with a
//! name of the network ([`Name`], see [`names`]). The second one is at the
//! end of the record, where the consent of a new key is too (` proof
//! <signature>`): the versions before keep and pass on what is there, of
//! every unit, and look at it only for a consent. Until [`NAMED_FROM`] a
//! record without it counts too (sites of older versions sign without);
//! from then on a change counts only with it ([`Change::names`]), as far as
//! the server of the site that signed it gives the network a name at all.
//! What is signed already stays so: only what changes is checked.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::config::{Breakouts, CheckPace, Forward, Network, Site, VlanMap};
use crate::identity::{Identity, SiteId, base64_decode, base64_encode};
use crate::xeddsa::{RANDOM_LEN, SIGNATURE_LEN, Signature};
use crate::{policy, topology};

pub mod names;
pub mod together;

pub use names::{Name, Names};

/// Start of the header line of a record in a network text.
pub const HEADER: &str = "# wanderlan: sig ";
/// The word of a record line (in the file of a site).
const WORD: &str = "sig ";
/// Before the signature with the name of the network, or the consent of a
/// new key, at the end of a record line.
const PROOF: &str = "proof ";
/// What a signature covers first: another version changes every message.
const LABEL: &[u8] = b"wanderlan signed unit v1";
/// What a signature with the name of the network covers first.
const NAMED_LABEL: &[u8] = b"wanderlan signed unit v2";
/// From this time on (2027-07-01 00:00 UTC, in seconds since 1970) a change
/// counts only with a signature that names the network (see the module doc).
/// A day, not "once every site has the new version": a site of an older
/// version looks like one that is made to look so, and a site that was off
/// meanwhile could not tell. Late enough for boxes that update by
/// themselves and for those that are off for months.
pub const NAMED_FROM: u64 = 1_814_400_000;
/// Tombstones and identity changes kept at most (the newest). A site that
/// comes back after more removals or identity changes than that finds no
/// signature for those it missed: in stage 2 it refuses the network then
/// (until it is reset and joins again).
pub const HISTORY: usize = 256;
/// What one change removed stays together, also where that is more than
/// [`HISTORY`] (the sites of a network that others take are some 1000): up
/// to this many.
const HISTORY_MAX: usize = 1024;

/// A part of the network that the same sites change (see the module doc).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Unit {
    /// The VLANs and the settings of `[network]`.
    Network,
    /// That the site is there, its address and its server.
    Site(SiteId),
    /// Its name.
    Name(SiteId),
    /// Its ports.
    Ports(SiteId),
    /// Its tunnel to its server: VLANs, mappings, breakouts, port forwards,
    /// online state, `changes`.
    Tunnel(SiteId),
    /// Its own VLANs.
    OwnVlans(SiteId),
    /// Its second address, where it has one.
    SecondAddress(SiteId),
    /// The VLANs of the tunnel between the two (the smaller identity first).
    Limit([SiteId; 2]),
    /// The tunnel between the two servers runs through WireGuard (the
    /// smaller identity first); a record without it: in the clear.
    Encrypted([SiteId; 2]),
    /// The site with the first identity gets the second.
    Identity(SiteId, SiteId),
}

impl Unit {
    /// The units every site has.
    pub const fn of_site(id: SiteId) -> [Self; 5] {
        [
            Self::Site(id),
            Self::Name(id),
            Self::Ports(id),
            Self::Tunnel(id),
            Self::OwnVlans(id),
        ]
    }

    /// The units a site can have: also that of its second address.
    pub const fn all_of_site(id: SiteId) -> [Self; 6] {
        let [site, name, ports, tunnel, own] = Self::of_site(id);
        [site, name, ports, tunnel, own, Self::SecondAddress(id)]
    }

    /// True for a unit that is there only where it is set: its removal has a
    /// signature too (a tombstone).
    pub const fn comes_and_goes(&self) -> bool {
        matches!(
            self,
            Self::Site(_) | Self::SecondAddress(_) | Self::Limit(_) | Self::Encrypted(_)
        )
    }

    /// The site the unit belongs to (none for the network, a tunnel and an
    /// identity change).
    pub const fn site(&self) -> Option<SiteId> {
        match *self {
            Self::Site(id)
            | Self::Name(id)
            | Self::Ports(id)
            | Self::Tunnel(id)
            | Self::OwnVlans(id)
            | Self::SecondAddress(id) => Some(id),
            Self::Network | Self::Limit(_) | Self::Encrypted(_) | Self::Identity(..) => None,
        }
    }

    /// True if the unit names the site `id`.
    pub fn touches(&self, id: SiteId) -> bool {
        match *self {
            Self::Limit([a, b]) | Self::Encrypted([a, b]) | Self::Identity(a, b) => {
                a == id || b == id
            }
            _ => self.site() == Some(id),
        }
    }

    /// The unit with the identity `from` replaced by `to`.
    #[must_use]
    pub fn rekeyed(&self, from: SiteId, to: SiteId) -> Self {
        let f = |id: SiteId| if id == from { to } else { id };
        match *self {
            Self::Network => Self::Network,
            Self::Site(id) => Self::Site(f(id)),
            Self::Name(id) => Self::Name(f(id)),
            Self::Ports(id) => Self::Ports(f(id)),
            Self::Tunnel(id) => Self::Tunnel(f(id)),
            Self::OwnVlans(id) => Self::OwnVlans(f(id)),
            Self::SecondAddress(id) => Self::SecondAddress(f(id)),
            Self::Limit([a, b]) => Self::Limit(crate::config::site_pair(f(a), f(b))),
            Self::Encrypted([a, b]) => Self::Encrypted(crate::config::site_pair(f(a), f(b))),
            Self::Identity(a, b) => Self::Identity(a, b),
        }
    }

    /// Reads the text form ([`fmt::Display`]).
    pub fn parse(text: &str) -> Option<Self> {
        let mut words = text.split_whitespace();
        let kind = words.next()?;
        let mut id = || words.next()?.parse::<SiteId>().ok();
        let unit = match kind {
            "network" => Self::Network,
            "site" => Self::Site(id()?),
            "name" => Self::Name(id()?),
            "ports" => Self::Ports(id()?),
            "tunnel" => Self::Tunnel(id()?),
            "own-vlans" => Self::OwnVlans(id()?),
            "second-address" => Self::SecondAddress(id()?),
            "limit" | "encrypted" => {
                let (a, b) = (id()?, id()?);
                if a >= b {
                    return None;
                }
                if kind == "limit" {
                    Self::Limit([a, b])
                } else {
                    Self::Encrypted([a, b])
                }
            }
            "identity" => Self::Identity(id()?, id()?),
            _ => return None,
        };
        words.next().is_none().then_some(unit)
    }

    /// The unit in words, for messages: `the name of site "x"`.
    pub fn describe(&self, network: &Network) -> String {
        let of = |id: SiteId| format!("site \"{}\"", network.label(id));
        match *self {
            Self::Network => "the VLANs and settings of the network".into(),
            Self::Site(id) => format!("the address and server of {}", of(id)),
            Self::Name(id) => format!("the name of {}", of(id)),
            Self::Ports(id) => format!("the ports of {}", of(id)),
            Self::Tunnel(id) => format!(
                "the VLANs, mappings, breakouts, port forwards and online state of {}",
                of(id)
            ),
            Self::OwnVlans(id) => format!("the own VLANs of {}", of(id)),
            Self::SecondAddress(id) => format!("the second address of {}", of(id)),
            Self::Limit([a, b]) => format!(
                "the VLANs of the tunnel between \"{}\" and \"{}\"",
                network.label(a),
                network.label(b)
            ),
            Self::Encrypted([a, b]) => format!(
                "the encryption of the tunnel between \"{}\" and \"{}\"",
                network.label(a),
                network.label(b)
            ),
            Self::Identity(from, _) => format!("the identity of {}", of(from)),
        }
    }
}

impl fmt::Display for Unit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Network => f.write_str("network"),
            Self::Site(id) => write!(f, "site {id}"),
            Self::Name(id) => write!(f, "name {id}"),
            Self::Ports(id) => write!(f, "ports {id}"),
            Self::Tunnel(id) => write!(f, "tunnel {id}"),
            Self::OwnVlans(id) => write!(f, "own-vlans {id}"),
            Self::SecondAddress(id) => write!(f, "second-address {id}"),
            Self::Limit([a, b]) => write!(f, "limit {a} {b}"),
            Self::Encrypted([a, b]) => write!(f, "encrypted {a} {b}"),
            Self::Identity(from, to) => write!(f, "identity {from} {to}"),
        }
    }
}

/// The units of a network (without identity changes).
pub fn units(network: &Network) -> Vec<Unit> {
    let mut out = vec![Unit::Network];
    for site in &network.sites {
        out.extend(Unit::of_site(site.id));
        out.extend(site.second_address.map(|_| Unit::SecondAddress(site.id)));
    }
    out.extend(network.tunnels.iter().map(|t| Unit::Limit(t.sites)));
    out.extend(network.encrypted.iter().map(|p| Unit::Encrypted(*p)));
    out
}

/// `-` for nothing, else the value as text.
fn opt<T: fmt::Display>(value: Option<&T>) -> String {
    value.map_or_else(|| "-".to_string(), ToString::to_string)
}

/// A text in quotes, `"` and `\` escaped: never mistaken for another.
fn quoted(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        if c == '"' || c == '\\' {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    out
}

/// The breakouts, each with every field. The breakout check follows only
/// where it is not the default one, so what versions without it signed
/// stays the same.
fn breakouts(breakout: &Breakouts) -> String {
    let parts: Vec<String> = breakout
        .iter()
        .map(|(vid, b)| {
            let except: Vec<String> = b.except.iter().map(ToString::to_string).collect();
            let mut part = format!(
                "{vid}:{}:{}:{}:{}",
                b.uplink.as_deref().map_or_else(|| "-".to_string(), quoted),
                except.join(","),
                u8::from(b.upnp),
                u8::from(b.natpmp)
            );
            if !b.check.is_default() {
                part.push_str(&format!(
                    ":check={},{},{},{}",
                    b.check.mode.as_str(),
                    b.check.silent.as_str(),
                    b.check.remember_secs,
                    b.check.wait_ms
                ));
                // (Only where set: a breakout without it is signed as
                // before.)
                if b.check.gateway.is_set() {
                    part.push_str(&format!(",{}", quoted(&b.check.gateway.to_string())));
                }
                if b.check.pace != CheckPace::Fast {
                    part.push_str(&format!(",mode={}", b.check.pace.as_str()));
                }
                if let Some(secs) = b.check.outage_secs {
                    part.push_str(&format!(",outage={secs}"));
                }
            }
            part
        })
        .collect();
    parts.join(";")
}

/// The port forwards in their order, each with every field (a name and an
/// uplink quoted, the senders separated by commas).
fn forwards(forward: &[Forward]) -> String {
    let parts: Vec<String> = forward
        .iter()
        .map(|f| {
            let from: Vec<String> = f.from.iter().map(ToString::to_string).collect();
            format!(
                "{}|{}|{}|{}|{}|{}|{}|{}|{}",
                f.name.as_deref().map_or_else(|| "-".to_string(), quoted),
                f.vlan,
                f.proto,
                f.ports,
                f.target(),
                from.join(","),
                f.uplink.as_deref().map_or_else(|| "-".to_string(), quoted),
                u8::from(f.reflection),
                u8::from(f.enabled)
            )
        })
        .collect();
    parts.join(";")
}

/// The content of each unit of a site, as signed.
struct SiteParts {
    site: String,
    name: String,
    ports: String,
    tunnel: String,
    own_vlans: String,
    second_address: Option<String>,
}

/// The units of `site` in `network`. Every field of [`Site`] belongs to one
/// unit here (the pattern names them all: a new field must be placed, in
/// [`copy_site_unit`] too).
fn site_parts(network: &Network, site: &Site) -> SiteParts {
    let Site {
        name,
        address,
        second_address,
        id,
        vlans,
        own_vlans,
        online,
        encrypted,
        changes,
        uplink,
        breakout,
        forward,
        ports,
    } = site;
    let mut maps: Vec<&VlanMap> = network.maps_of(*id).collect();
    maps.sort_by_key(|m| (m.local, m.shared));
    let maps: Vec<String> = maps
        .iter()
        .map(|m| format!("{}>{}", m.local, m.shared))
        .collect();
    SiteParts {
        // The canonical text of the address: either family.
        site: format!("address={address} server={}", opt(uplink.as_ref())),
        name: quoted(name),
        ports: format!(
            "control={} tunnel={}",
            opt(ports.control.as_ref()),
            opt(ports.tunnel.as_ref())
        ),
        tunnel: format!(
            "vlans={} online={online} changes={} breakout={} forward={} maps={}{}",
            opt(vlans.as_ref()),
            // Only a client has the option.
            uplink.map_or("-", |_| changes.as_str()),
            breakouts(breakout),
            forwards(forward),
            maps.join(","),
            // Only where it is set: the signatures of a plain tunnel stay
            // those of the versions before.
            if *encrypted { " encrypted=1" } else { "" }
        ),
        own_vlans: opt(own_vlans.as_ref()),
        second_address: second_address.map(|a| a.to_string()),
    }
}

/// Sets the unit `unit` of the site `to` as it is in `from` (the fields of
/// [`site_parts`]; the mappings of the tunnel unit the caller copies).
fn copy_site_unit(from: &Site, to: &mut Site, unit: &Unit) {
    let Site {
        name,
        address,
        second_address,
        id: _,
        vlans,
        own_vlans,
        online,
        encrypted,
        changes,
        uplink,
        breakout,
        forward,
        ports,
    } = from.clone();
    match unit {
        Unit::Site(_) => {
            to.address = address;
            to.uplink = uplink;
        }
        Unit::Name(_) => to.name = name,
        Unit::Ports(_) => to.ports = ports,
        Unit::Tunnel(_) => {
            to.vlans = vlans;
            to.online = online;
            to.encrypted = encrypted;
            to.changes = changes;
            to.breakout = breakout;
            to.forward = forward;
        }
        Unit::OwnVlans(_) => to.own_vlans = own_vlans,
        Unit::SecondAddress(_) => to.second_address = second_address,
        Unit::Network | Unit::Limit(_) | Unit::Encrypted(_) | Unit::Identity(..) => {}
    }
}

/// The content of the tunnel unit of `site` in `network`.
pub fn tunnel_content(network: &Network, site: &Site) -> String {
    site_parts(network, site).tunnel
}

/// What the tunnel unit of the site `id` says besides what goes with its role:
/// the option `changes` and the encryption, which only a client has.
pub(crate) fn tunnel_besides_role(network: &Network, id: SiteId) -> Option<String> {
    let mut site = network.site(id)?.clone();
    (site.uplink, site.encrypted) = (None, false);
    Some(tunnel_content(network, &site))
}

/// The content of the network unit. Every field of [`Network`] is placed
/// here (the pattern names them all), as those of a site in [`site_parts`].
fn network_part(network: &Network) -> String {
    let Network {
        // The version, not the content.
        revision: _,
        control_port,
        tunnel_port,
        vlans,
        mtu_probe_interval,
        mss,
        commit_timeout,
        // Units of their own.
        sites: _,
        maps: _,
        tunnels: _,
        encrypted: _,
    } = network;
    format!(
        "vlans={vlans} control-port={control_port} tunnel-port={} mtu-probe-interval={} mss={} commit-timeout={}",
        opt(tunnel_port.as_ref()),
        mtu_probe_interval.as_millis(),
        opt(mss.as_ref()),
        commit_timeout.as_millis()
    )
}

/// What a unit is in `network`, as signed; `None` if it is not there (a
/// site removed, a tunnel without a limit).
pub fn content(network: &Network, unit: &Unit) -> Option<String> {
    let site = |id: SiteId| network.site(id).map(|s| site_parts(network, s));
    match *unit {
        Unit::Network => Some(network_part(network)),
        Unit::Site(id) => site(id).map(|p| p.site),
        Unit::Name(id) => site(id).map(|p| p.name),
        Unit::Ports(id) => site(id).map(|p| p.ports),
        Unit::Tunnel(id) => site(id).map(|p| p.tunnel),
        Unit::OwnVlans(id) => site(id).map(|p| p.own_vlans),
        Unit::SecondAddress(id) => site(id)?.second_address,
        Unit::Limit([a, b]) => network.tunnel_limit(a, b).map(ToString::to_string),
        Unit::Encrypted(pair) => network.encrypted.contains(&pair).then(|| "on".to_string()),
        // Complete in itself.
        Unit::Identity(..) => Some(String::new()),
    }
}

/// Sets `unit` in `to` as it is in `from` (where both have its site).
pub fn copy_unit(from: &Network, to: &mut Network, unit: &Unit) {
    match *unit {
        Unit::Network => {
            to.vlans.clone_from(&from.vlans);
            to.control_port = from.control_port;
            to.tunnel_port = from.tunnel_port;
            to.mtu_probe_interval = from.mtu_probe_interval;
            to.mss = from.mss;
            to.commit_timeout = from.commit_timeout;
        }
        Unit::Limit([a, b]) => to.set_tunnel_limit(a, b, from.tunnel_limit(a, b).cloned()),
        // The entry as it is (also one that has no effect there).
        Unit::Encrypted(pair) => {
            match (from.encrypted.contains(&pair), to.encrypted.contains(&pair)) {
                (true, false) => to.encrypted.push(pair),
                (false, true) => to.encrypted.retain(|p| *p != pair),
                _ => {}
            }
        }
        Unit::Identity(..) => {}
        Unit::Site(id)
        | Unit::Name(id)
        | Unit::Ports(id)
        | Unit::Tunnel(id)
        | Unit::OwnVlans(id)
        | Unit::SecondAddress(id) => {
            let (Some(source), Some(site)) = (from.site(id), to.site_mut(id)) else {
                return;
            };
            copy_site_unit(source, site, unit);
            if matches!(unit, Unit::Tunnel(_)) {
                to.maps.retain(|m| m.site != id);
                to.maps.extend(from.maps_of(id).cloned());
            }
        }
    }
}

/// The message a record signs, with the `name` of the network or without.
fn message(name: Option<&Name>, unit: &Unit, seq: u64, content: Option<&str>) -> Vec<u8> {
    let text = unit.to_string();
    let mut m = Vec::with_capacity(LABEL.len() + text.len() + 128);
    match name {
        None => {
            m.extend_from_slice(LABEL);
            m.push(0);
        }
        Some(name) => {
            m.extend_from_slice(NAMED_LABEL);
            m.push(0);
            m.extend_from_slice(name.server.as_bytes());
            m.extend_from_slice(&name.random);
        }
    }
    m.extend_from_slice(text.as_bytes());
    m.push(0);
    m.extend_from_slice(&seq.to_be_bytes());
    match content {
        Some(c) => {
            m.push(1);
            m.extend_from_slice(c.as_bytes());
        }
        None => m.push(0),
    }
    m
}

/// The signature of one unit as it is in some network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// The unit.
    pub unit: Unit,
    /// Its sequence number: the revision of the network the change made.
    pub seq: u64,
    /// The site that signed it.
    pub signer: SiteId,
    /// The signature over the unit, the number and the content.
    pub signature: Signature,
    /// The signature over the three and the name of the network (see the
    /// module doc). Of an identity change not signed by the old or the new
    /// key: the signature of the new key over both ([`takeover_message`]),
    /// its consent.
    pub proof: Option<Signature>,
}

/// What the new key of a site signs when its box takes over the entry of
/// the identity `from` (a box that joins again through another site).
pub fn takeover_message(from: SiteId, to: SiteId) -> Vec<u8> {
    let mut m = b"wanderlan takeover v1\0".to_vec();
    m.extend_from_slice(from.as_bytes());
    m.extend_from_slice(to.as_bytes());
    m
}

/// A signature as text (base64), as in a record line.
pub fn encode_signature(signature: &Signature) -> String {
    base64_encode(signature)
}

/// A signature from its text ([`encode_signature`]).
pub fn decode_signature(text: &str) -> Option<Signature> {
    base64_decode::<SIGNATURE_LEN>(text.trim())
}

impl Record {
    /// `identity` signs `unit` as it is in `network`.
    pub fn sign(
        identity: &Identity,
        unit: Unit,
        seq: u64,
        network: &Network,
        random: &[u8; RANDOM_LEN],
    ) -> Self {
        let m = message(None, &unit, seq, content(network, &unit).as_deref());
        Self {
            unit,
            seq,
            signer: identity.id(),
            signature: identity.sign(&[&m], random),
            proof: None,
        }
    }

    /// `identity`, its signer, signs it with the `name` of the network too
    /// (as its unit is in `network`).
    pub fn name(
        &mut self,
        identity: &Identity,
        name: &Name,
        network: &Network,
        random: &[u8; RANDOM_LEN],
    ) {
        let now = content(network, &self.unit);
        let m = message(Some(name), &self.unit, self.seq, now.as_deref());
        self.proof = Some(identity.sign(&[&m], random));
    }

    /// True if it carries a signature of its unit as it is in `network` with
    /// one of `names`, the names of the network.
    pub fn named(&self, network: &Network, names: &Names) -> bool {
        let Some(proof) = &self.proof else {
            return false;
        };
        let now = content(network, &self.unit);
        names.iter().any(|name| {
            let m = message(Some(name), &self.unit, self.seq, now.as_deref());
            self.signer.verify(&[&m], proof)
        })
    }

    /// True for an identity change that needs the consent of the new key:
    /// that is in the place of the signature with the name of the network.
    pub fn needs_consent(&self) -> bool {
        matches!(self.unit, Unit::Identity(from, to)
            if !to.is_provisional() && self.signer != to && self.signer != from)
    }

    /// True if `other` is the same signature (with the name of the network
    /// or without).
    pub fn same(&self, other: &Self) -> bool {
        (self.unit, self.seq, self.signer, self.signature)
            == (other.unit, other.seq, other.signer, other.signature)
    }

    /// For an identity change: true if the new key agreed to it (it or the
    /// old key signed it, or it carries the consent of the new key), or the
    /// new identity is no key (a site of an older version renamed).
    pub fn consented(&self) -> bool {
        let Unit::Identity(from, to) = self.unit else {
            return true;
        };
        !self.needs_consent()
            || self
                .proof
                .is_some_and(|p| to.verify(&[&takeover_message(from, to)], &p))
    }

    /// True if it is a valid signature of its unit as it is in `network`.
    pub fn verifies(&self, network: &Network) -> bool {
        let now = content(network, &self.unit);
        let m = message(None, &self.unit, self.seq, now.as_deref());
        self.signer.verify(&[&m], &self.signature)
    }

    /// True for the record of a site, a second address, a tunnel limit or the
    /// encryption of a tunnel that is gone.
    pub fn is_tombstone(&self, network: &Network) -> bool {
        self.unit.comes_and_goes() && content(network, &self.unit).is_none()
    }

    /// True if it is history of `network` that a site keeps: a tombstone of
    /// a site, of the second address of one of its sites, of the limit or the
    /// encryption of a tunnel between two of
    /// its sites (only there does its removal count, see [`check`]), or an
    /// identity change that led to one of its sites. Without checking the
    /// signature.
    fn is_history(&self, network: &Network) -> bool {
        match self.unit {
            Unit::Site(_) => self.is_tombstone(network),
            Unit::SecondAddress(id) => network.site(id).is_some() && self.is_tombstone(network),
            Unit::Limit([a, b]) | Unit::Encrypted([a, b]) => {
                network.site(a).is_some() && network.site(b).is_some() && self.is_tombstone(network)
            }
            Unit::Identity(_, to) => network.site(to).is_some(),
            _ => false,
        }
    }

    /// The line of the record (after the header or in a file).
    pub fn line(&self) -> String {
        let proof = self
            .proof
            .map(|p| format!(" {PROOF}{}", base64_encode(&p)))
            .unwrap_or_default();
        format!(
            "{WORD}{} {} {} {}{proof}",
            self.seq,
            self.signer,
            base64_encode(&self.signature),
            self.unit
        )
    }

    /// Reads a line of [`Record::line`], also as a header line.
    pub fn parse_line(line: &str) -> Option<Self> {
        let rest = line
            .strip_prefix(HEADER)
            .or_else(|| line.strip_prefix(WORD))?;
        let mut words = rest.splitn(4, ' ');
        let seq = words.next()?.parse::<u64>().ok()?;
        let signer = words.next()?.parse::<SiteId>().ok()?;
        let signature = base64_decode::<SIGNATURE_LEN>(words.next()?)?;
        let rest = words.next()?;
        let (unit, proof) = match rest.split_once(&format!(" {PROOF}")) {
            Some((unit, proof)) => (unit, Some(base64_decode::<SIGNATURE_LEN>(proof)?)),
            None => (rest, None),
        };
        let unit = Unit::parse(unit)?;
        Some(Self {
            unit,
            seq,
            signer,
            signature,
            proof,
        })
    }

    /// True if it wins over `other` for the same unit (both valid or both
    /// not): the higher number, else (two sites signed at once) the larger
    /// signature, so that every site keeps the same.
    fn beats(&self, other: &Self) -> bool {
        (self.seq, self.signature) > (other.seq, other.signature)
    }

    /// True if it says more of its network than `other`, the same signature:
    /// with a name of it where `other` has none (also one this site does not
    /// know yet), or one of `names` where that of `other` is none of them.
    fn says_more(&self, other: &Self, network: &Network, names: &Names) -> bool {
        match (&self.proof, &other.proof) {
            (None, _) => false,
            (Some(_), None) => true,
            (Some(a), Some(b)) => {
                a != b && self.named(network, names) && !other.named(network, names)
            }
        }
    }
}

/// The records a site has: at most one per unit.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Records(BTreeMap<Unit, Record>);

impl Records {
    /// The record of `unit`.
    pub fn get(&self, unit: &Unit) -> Option<&Record> {
        self.0.get(unit)
    }

    /// Puts `record` in place of the one of its unit.
    pub fn insert(&mut self, record: Record) {
        self.0.insert(record.unit, record);
    }

    /// The records.
    pub fn iter(&self) -> impl Iterator<Item = &Record> {
        self.0.values()
    }

    /// How many there are.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// True if there are none.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Reads the records in `text` (header lines of a network text, or the
    /// lines of a file); anything else is left out.
    pub fn parse(text: &str) -> Self {
        let mut out = Self::default();
        for record in text.lines().filter_map(Record::parse_line) {
            match out.0.get(&record.unit) {
                Some(have) if !record.beats(have) => {}
                _ => out.insert(record),
            }
        }
        out
    }

    /// The records as lines, each after `prefix` (`# wanderlan: ` in a
    /// network text, nothing in a file).
    pub fn render(&self, prefix: &str) -> String {
        let mut out = String::new();
        for record in self.0.values() {
            out.push_str(prefix);
            out.push_str(&record.line());
            out.push('\n');
        }
        out
    }

    /// The sequence number of the record of `unit` (0 without one).
    pub fn seq(&self, unit: &Unit) -> u64 {
        self.0.get(unit).map_or(0, |r| r.seq)
    }

    /// The record of `unit` if it is valid for the unit as it is in
    /// `network`.
    pub fn valid(&self, network: &Network, unit: &Unit) -> Option<&Record> {
        self.0.get(unit).filter(|r| r.verifies(network))
    }

    /// The units of `network` this site checks (see [`checked`]) that have
    /// no valid record.
    pub fn missing(&self, network: &Network, me: SiteId) -> Vec<Unit> {
        units(network)
            .into_iter()
            .filter(|u| checked(network, me, u))
            .filter(|u| self.valid(network, u).is_none())
            .collect()
    }

    /// Takes over the records of `received` that are valid for `network`
    /// and win over the ones here (an invalid one always loses), where
    /// `may_sign` says their signer may sign them, none numbered after
    /// `revision` (the revision of the network they came with). The history
    /// (see `Record::is_history`) is taken where `may_sign` says so, a
    /// tombstone also where a server of the network signed it (a client
    /// signs only the removals below it, which come with the change). The
    /// signatures are checked last, of as many records at most as the
    /// network has units and history: a text full of made-up records costs
    /// nothing. The same signature with the name of the network (one of
    /// `names`) wins over the one without, whoever signed it: this site
    /// has that one. A valid record gives way only to one of the same
    /// signer or of a site of the network: the rights take a key that no
    /// site has for a server, its record fills a part without a valid one
    /// at most (one of a server removed since). Returns true if anything
    /// changed.
    pub fn take(
        &mut self,
        received: &Records,
        network: &Network,
        names: &Names,
        revision: u64,
        may_sign: impl Fn(&Record) -> bool,
    ) -> bool {
        let present: BTreeSet<Unit> = units(network).into_iter().collect();
        let mut budget = present.len() + HISTORY_MAX;
        let server = |id: SiteId| network.site(id).is_some_and(|s| s.uplink.is_none());
        let mut changed = false;
        for record in received.iter() {
            if record.seq > revision || record.seq > network.revision {
                continue;
            }
            let history = record.is_history(network);
            if !history && !present.contains(&record.unit) {
                continue;
            }
            let identity = matches!(record.unit, Unit::Identity(..));
            let have = self.0.get(&record.unit).is_some_and(|r| r.same(record));
            // An identity change only as its check found it (`may_sign`),
            // a tombstone also from a server of the network. One it has
            // (its signer could sign it then, not now maybe): for the name.
            let taken = if have {
                record.consented()
            } else if history {
                (may_sign(record) || (!identity && server(record.signer))) && record.consented()
            } else {
                !identity && may_sign(record)
            };
            if !taken {
                continue;
            }
            if budget == 0 {
                break;
            }
            budget -= 1;
            if !record.verifies(network) {
                continue;
            }
            let wins = match self.0.get(&record.unit) {
                None => true,
                Some(have) if have.same(record) => record.says_more(have, network, names),
                Some(have) => {
                    !have.verifies(network)
                        || (record.beats(have)
                            && (record.signer == have.signer
                                || network.site(record.signer).is_some()))
                }
            };
            if wins {
                self.insert(record.clone());
                changed = true;
            }
        }
        changed
    }

    /// `identity` signs with the `name` of the network what it signed
    /// without a name, or with another one (made before it knew this one, or
    /// by an older version): the record stays the same else, so it changes
    /// nothing at a site that looks for no name. `random` are fresh bytes for
    /// each signature. Returns true if it signed any.
    pub fn name(
        &mut self,
        identity: &Identity,
        name: &Name,
        network: &Network,
        mut random: impl FnMut() -> Option<[u8; RANDOM_LEN]>,
    ) -> bool {
        let names = Names::from(*name);
        let mut signed = false;
        for record in self.0.values_mut() {
            if record.signer != identity.id()
                || (record.needs_consent() && record.proof.is_some())
                || record.named(network, &names)
                || !record.verifies(network)
            {
                continue;
            }
            let Some(random) = random() else {
                break;
            };
            record.name(identity, name, network, &random);
            signed = true;
        }
        signed
    }

    /// True if `other` lacks a signature with the name of the network that
    /// these records have (for the same signature without).
    pub fn name_more_than(&self, other: &Records) -> bool {
        self.iter().any(|r| {
            r.proof.is_some()
                && other
                    .get(&r.unit)
                    .is_some_and(|o| o.proof.is_none() && o.same(r))
        })
    }

    /// Keeps the records of the units of `network` and the history (the
    /// tombstones and identity changes that hold for it, the newest
    /// [`HISTORY`] with all of the same change).
    /// None is numbered after the revision of `network`. Returns the
    /// highest number of the history it let go (0 for none): a part it
    /// tells of comes back only signed anew (see [`Change::pruned`]).
    pub fn settle(&mut self, network: &Network) -> u64 {
        let present: BTreeSet<Unit> = units(network).into_iter().collect();
        let mut history: Vec<(u64, Unit)> = Vec::new();
        self.0.retain(|unit, record| {
            if record.seq > network.revision {
                return false;
            }
            if present.contains(unit) {
                return true;
            }
            let keep = match unit {
                Unit::Identity(..) => true,
                _ => {
                    unit.comes_and_goes() && record.is_history(network) && record.verifies(network)
                }
            };
            if keep {
                history.push((record.seq, *unit));
            }
            keep
        });
        if history.len() <= HISTORY {
            return 0;
        }
        history.sort();
        // All with the number of the oldest that stays: others take the
        // change that removed them only with every one.
        let (oldest, _) = history[history.len() - HISTORY];
        let gone = history
            .partition_point(|(seq, _)| *seq < oldest)
            .max(history.len().saturating_sub(HISTORY_MAX));
        for (_, unit) in &history[..gone] {
            self.0.remove(unit);
        }
        history[..gone].last().map_or(0, |(seq, _)| *seq)
    }

    /// What the client `client` gets with its view `view`: the records of
    /// the units of its view, the identity changes of its sites, the
    /// tombstones of sites its sites signed (never one of its server's: the
    /// removals of sites outside its view) and those of the limits and the
    /// encryption of the tunnels of its view, the one to its server too.
    pub fn for_view(&self, view: &Network, client: SiteId) -> Self {
        let present: BTreeSet<Unit> = units(view).into_iter().collect();
        let uplink = view.site(client).and_then(|s| s.uplink);
        let inside = |id: SiteId| view.site(id).is_some() && Some(id) != uplink;
        Self(
            self.0
                .iter()
                .filter(|(unit, record)| match unit {
                    _ if present.contains(unit) => true,
                    Unit::Identity(_, to) => view.site(*to).is_some(),
                    Unit::Site(_) => inside(record.signer),
                    Unit::SecondAddress(id) => inside(*id),
                    Unit::Limit([a, b]) | Unit::Encrypted([a, b]) => {
                        view.site(*a).is_some() && view.site(*b).is_some()
                    }
                    _ => false,
                })
                .map(|(u, r)| (*u, r.clone()))
                .collect(),
        )
    }
}

/// True if this site (`me`) checks `unit` of its network `network`: all
/// but, on a client, the addresses, server and tunnel of its uplink (its view
/// of the network shows them otherwise).
pub fn checked(network: &Network, me: SiteId, unit: &Unit) -> bool {
    let uplink = network.site(me).and_then(|s| s.uplink);
    !uplink.is_some_and(|up| shown_otherwise(unit, up))
}

/// True if the view of a client of `uplink` shows `unit` otherwise than the
/// network of `uplink` ([`crate::view::view_for`]).
fn shown_otherwise(unit: &Unit, uplink: SiteId) -> bool {
    matches!(*unit, Unit::Site(id) | Unit::Tunnel(id) | Unit::SecondAddress(id) if id == uplink)
}

/// True if a client (`me`, of the network or view `network`) takes the
/// signature of `signer` for `unit` on trust: a site it does not see (a
/// server elsewhere) signed a part that is not its own nor of a site below
/// it. A client knows only its part; its uplink has the last word on the
/// rest.
pub fn on_trust(network: &Network, me: SiteId, unit: &Unit, signer: SiteId) -> bool {
    uplinks_word(network, me, unit) && network.site(signer).is_none() && !signer.is_provisional()
}

/// True if `unit` is none of the parts of the client `me` of `network` (its
/// own and those of the sites below it): its uplink has the last word on it.
fn uplinks_word(network: &Network, me: SiteId, unit: &Unit) -> bool {
    let client = network.site(me).is_some_and(|s| s.uplink.is_some());
    let mine = |id: SiteId| id == me || topology::is_below(network, id, me);
    let own_part = match *unit {
        Unit::Network => false,
        Unit::Limit([a, b]) | Unit::Encrypted([a, b]) | Unit::Identity(a, b) => mine(a) || mine(b),
        _ => unit.site().is_some_and(mine),
    };
    client && !own_part
}

/// True if this site (`me`) takes `record` for a unit of `network` that did
/// not change: a site that may sign it signed it, or one a client takes on
/// trust from its uplink (`uplink`: the record came from there, see
/// [`on_trust`]).
pub fn may_sign(network: &Network, me: SiteId, record: &Record, uplink: bool) -> bool {
    policy::authorized(network, network, &record.unit, record.signer)
        || (uplink && on_trust(network, me, &record.unit, record.signer))
}

/// True unless `unit` is the network and its settings besides the VLANs
/// differ from `old` to `new`: nobody changes those
/// ([`policy::same_settings`]).
fn keeps_settings(old: &Network, new: &Network, unit: &Unit) -> bool {
    *unit != Unit::Network || policy::same_settings(old, new)
}

/// True if `network` is another one than that of `records` (what a site,
/// `me`, kept of the network it had before its files were replaced by hand):
/// there were other sites, and none of them is here, under its identity or
/// another it got.
pub fn another_network(records: &[&Records], network: &Network, me: SiteId) -> bool {
    let all = || records.iter().flat_map(|r| r.iter());
    let others: BTreeSet<SiteId> = all()
        .filter_map(|r| match r.unit {
            Unit::Name(id) if id != me => Some(id),
            _ => None,
        })
        .collect();
    let here = |id: SiteId| {
        network.site(id).is_some()
            || all().any(|r| {
                matches!(r.unit, Unit::Identity(from, to)
                    if from == id && network.site(to).is_some())
            })
    };
    !others.is_empty() && !others.into_iter().any(here)
}

/// The units a change from `old` to `new` changed, after the identity
/// changes `rekeys`: the units of `new` that differ, the tombstones of the
/// sites it removed and the identity changes. The parts of a removed site go
/// with its tombstone.
pub fn changes(old: &Network, new: &Network, rekeys: &[(SiteId, SiteId)]) -> Vec<Unit> {
    let base = rekeyed(old, rekeys);
    let mut out: Vec<Unit> = rekeys.iter().map(|(a, b)| Unit::Identity(*a, *b)).collect();
    let mut all: BTreeSet<Unit> = units(&base).into_iter().collect();
    all.extend(units(new));
    let removed = |id: SiteId| base.site(id).is_some() && new.site(id).is_none();
    for unit in all {
        let gone = match unit {
            Unit::Site(_) => false,
            Unit::Limit([a, b]) | Unit::Encrypted([a, b]) => removed(a) || removed(b),
            _ => unit.site().is_some_and(removed),
        };
        if !gone && content(&base, &unit) != content(new, &unit) {
            out.push(unit);
        }
    }
    out
}

/// The units of `network` that name the site `id`: its own, where its
/// clients are, the limits and the encryption of its tunnels. When the site
/// gets another
/// identity, the site that signs that change signs them anew as they were
/// (they read otherwise with the new identity), so that every site has
/// valid signatures for them at once.
pub fn carried(network: &Network, id: SiteId) -> Vec<Unit> {
    let mut out: Vec<Unit> = Unit::of_site(id).into();
    let second = network.site(id).and_then(|s| s.second_address);
    out.extend(second.map(|_| Unit::SecondAddress(id)));
    out.extend(
        network
            .sites
            .iter()
            .filter(|s| s.uplink == Some(id))
            .map(|s| Unit::Site(s.id)),
    );
    out.extend(
        network
            .tunnels
            .iter()
            .filter(|t| t.touches(id))
            .map(|t| Unit::Limit(t.sites)),
    );
    out.extend(
        network
            .encrypted
            .iter()
            .filter(|p| p.contains(&id))
            .map(|p| Unit::Encrypted(*p)),
    );
    out
}

/// `old` with the identity changes `rekeys` (as [`crate::rename::rekeyed`]
/// makes it: a site of an older version renamed takes its name along).
pub fn rekeyed(old: &Network, rekeys: &[(SiteId, SiteId)]) -> Network {
    let mut base = old.clone();
    for (from, to) in rekeys {
        let provisional = old.site(*from).is_some_and(|s| !s.has_identity()) && to.is_provisional();
        base.rekey(*from, *to);
        if provisional
            && let Some(name) = to.provisional_name()
            && let Some(site) = base.site_mut(*to)
        {
            site.name = name.to_string();
        }
    }
    base
}

/// The identity changes from `old` to `new`: those `records` sign (also
/// with another address), then those [`crate::rename::rekeys`] finds.
pub fn rekeys(old: &Network, new: &Network, records: &[&Records]) -> Vec<(SiteId, SiteId)> {
    let mut out: Vec<(SiteId, SiteId)> = Vec::new();
    let fits = |from: SiteId, to: SiteId, out: &[(SiteId, SiteId)]| {
        old.site(from).is_some()
            && new.site(from).is_none()
            && new.site(to).is_some()
            && old.site(to).is_none()
            && !out.iter().any(|(a, b)| *a == from || *b == to)
    };
    for records in records {
        for record in records.iter() {
            if let Unit::Identity(from, to) = record.unit
                && fits(from, to, &out)
                && record.verifies(new)
            {
                out.push((from, to));
            }
        }
    }
    for (from, to) in crate::rename::rekeys(old, new) {
        if fits(from, to, &out) {
            out.push((from, to));
        }
    }
    out
}

/// What a site that takes over a network lets go back to an older signed
/// state of what it and the sites below it signed ([`check`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Takeback {
    /// Nothing: no record older than the one it has.
    #[default]
    None,
    /// Everything they signed, to any signed state, and what their own
    /// change added to nothing: a client takes its uplink's network (the
    /// uplink has the last word on what it knows).
    All,
    /// Only the parts their changes changed since a server or the uplink
    /// last gave this site a network ([`Change::changed`]), each to no
    /// older state than it had before: the newer network of another server
    /// replaces a change of this site.
    Changed,
}

/// A network a site takes over, to be checked ([`check`]).
#[derive(Debug, Clone, Copy)]
pub struct Change<'a> {
    /// The network this site has.
    pub old: &'a Network,
    /// The network it takes over.
    pub new: &'a Network,
    /// The records that came with it.
    pub received: &'a Records,
    /// The records of this site (for `old`).
    pub stored: &'a Records,
    /// This site.
    pub me: SiteId,
    /// What this site and the sites below it signed may go back to an
    /// older signed state, and what their own change added (`added`) to
    /// nothing.
    pub takeback: Takeback,
    /// The sites, tunnel limits and encrypted tunnels a change of this site
    /// or of the sites below it added that may not have been taken over
    /// yet.
    pub added: &'a BTreeSet<Unit>,
    /// The parts a change of this site or of the sites below it changed
    /// since a server or its uplink last gave it a network, each with the
    /// number of the record it had before ([`Takeback::Changed`]).
    pub changed: &'a BTreeMap<Unit, u64>,
    /// The records a change of this site replaced (another site signed
    /// them: the state of a join, say): a takeback may go back to exactly
    /// them.
    pub before: &'a Records,
    /// A change a client passes on: also the rules of the topology (a site
    /// below a client stays there, a server takes no VLAN mapping).
    pub relayed: bool,
    /// The names of the network, where a change counts only with a signature
    /// that has one of them (from [`NAMED_FROM`] on); `None`: one without
    /// counts too.
    pub names: Option<&'a Names>,
    /// The highest number of the history this site let go
    /// ([`Records::settle`], 0 for none): a part it adds anew counts only
    /// numbered after it, not with the records it had before its removal.
    pub pruned: u64,
}

impl Change<'_> {
    /// True if `unit` is the word of the uplink of this site (`me` in
    /// `base`, see [`uplinks_word`]) in this change: in a network its uplink
    /// gives it, not in the change of a client below it that it passes on,
    /// and never where the settings of `[network]` besides its VLANs change
    /// (nobody changes those).
    fn uplinks_word(&self, base: &Network, me: SiteId, unit: &Unit) -> bool {
        !self.relayed && keeps_settings(base, self.new, unit) && uplinks_word(base, me, unit)
    }

    /// The servers whose names of the network `record`, the signature of a
    /// change, lacks; empty if it counts without or has one of them. `base`
    /// is the network this site has, `me` this site in it.
    ///
    /// It counts without where this site has it already, where its unit is
    /// its uplink's word anyway ([`Self::uplinks_word`]), and where the
    /// server of its signer gave the network no name: it runs an older
    /// version, or this site never reached it (nothing it could tell a
    /// signature of another network by). Of a signer that another server
    /// had before, both must have given one.
    fn lacks_name(&self, record: &Record, base: &Network, me: SiteId) -> BTreeSet<SiteId> {
        let none = BTreeSet::new();
        let Some(names) = self.names else {
            return none;
        };
        let here = [self.stored, self.before];
        if here
            .iter()
            .any(|records| records.get(&record.unit).is_some_and(|r| r.same(record)))
            || self.uplinks_word(base, me, &record.unit)
        {
            return none;
        }
        let uplink = base.site(me).and_then(|s| s.uplink);
        let (servers, told): (BTreeSet<SiteId>, bool) = match uplink {
            // A client does not see which server a site hangs off: its
            // uplink gives it the names.
            Some(up) => (BTreeSet::from([up]), names.of_uplink(up)),
            None => {
                let servers: BTreeSet<SiteId> = [base, self.new]
                    .into_iter()
                    .filter_map(|network| topology::server_of(network, record.signer))
                    .collect();
                let told = servers.iter().all(|s| names.of_server(*s));
                (servers, told)
            }
        };
        if !told || record.named(self.new, names) {
            return none;
        }
        // An identity change with the consent of the new key has no place
        // for the name: the ports of the site, which the same site signed
        // anew with it (or the site itself since), tell the network.
        if let Unit::Identity(_, to) = record.unit
            && record.needs_consent()
            && [self.received, self.stored].iter().any(|records| {
                records.get(&Unit::Ports(to)).is_some_and(|r| {
                    (r.signer == record.signer || r.signer == to) && r.named(self.new, names)
                })
            })
        {
            return none;
        }
        servers
    }
}

/// What [`check`] found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Checked {
    /// What is not signed as it must be, in words; empty if every change is.
    pub problems: Vec<String>,
    /// The units that changed and carry a valid signature of a site that
    /// may change them.
    pub signed: BTreeSet<Unit>,
    /// The sites that got another identity without a valid signature: what
    /// is theirs this site never signs on its own.
    pub doubtful: BTreeSet<SiteId>,
    /// The servers (a client's: its uplink) whose names of the network were
    /// missing in a signature: this site may not know their newest.
    pub unnamed: BTreeSet<SiteId>,
}

/// What is wrong with a signature that lacks the name of the network, after
/// who made it.
const UNNAMED: &str = "without the name of this network (by an older version of wanderlan, which has to be updated there, or for another network)";

/// Checks that every unit that changed from `old` to `new` carries the
/// signature of a site that may change it (see the module doc).
pub fn check(c: &Change<'_>) -> Checked {
    let mut out = Checked::default();
    let (old, new) = (c.old, c.new);
    let rekeys = rekeys(old, new, &[c.received, c.stored]);
    let record_of = |unit: &Unit| {
        c.received
            .get(unit)
            .filter(|r| r.verifies(new))
            .or_else(|| c.stored.get(unit).filter(|r| r.verifies(new)))
    };
    let label = |id: SiteId| {
        if new.site(id).is_some() {
            new.label(id)
        } else {
            old.label(id)
        }
    };
    let mut carriers: Vec<(SiteId, SiteId)> = Vec::new();
    for (from, to) in &rekeys {
        let unit = Unit::Identity(*from, *to);
        let record = record_of(&unit);
        let lacks = record.map_or_else(BTreeSet::new, |r| c.lacks_name(r, old, c.me));
        match record {
            Some(r) if !lacks.is_empty() => {
                out.doubtful.insert(*to);
                out.unnamed.extend(lacks);
                out.problems.push(format!(
                    "the other identity of site \"{}\" is signed by \"{}\" {UNNAMED}",
                    old.label(*from),
                    label(r.signer)
                ));
            }
            Some(r) if policy::authorized(old, new, &unit, r.signer) && r.consented() => {
                out.signed.insert(unit);
                carriers.push((*to, r.signer));
            }
            Some(r) if policy::authorized(old, new, &unit, r.signer) => {
                out.doubtful.insert(*to);
                out.problems.push(format!(
                    "\"{}\" gives site \"{}\" another identity without the consent of the new key",
                    label(r.signer),
                    old.label(*from)
                ));
            }
            Some(r) => {
                out.doubtful.insert(*to);
                out.problems.push(format!(
                    "\"{}\" may not give site \"{}\" another identity",
                    label(r.signer),
                    old.label(*from)
                ));
            }
            None => {
                out.doubtful.insert(*to);
                out.problems.push(format!(
                    "site \"{}\" has another identity without a signature",
                    old.label(*from)
                ));
            }
        }
    }
    let base = rekeyed(old, &rekeys);
    // What changes only with an identity, signed anew by the site that
    // signed that change.
    for (to, signer) in carriers {
        for unit in carried(new, to) {
            if content(&base, &unit) == content(new, &unit)
                && c.received
                    .get(&unit)
                    .is_some_and(|r| r.signer == signer && r.verifies(new))
            {
                out.signed.insert(unit);
            }
        }
    }
    // A unit and a site of `base` as they were in `old`.
    let back = |id: SiteId| {
        rekeys
            .iter()
            .find(|(_, to)| *to == id)
            .map_or(id, |(from, _)| *from)
    };
    let original = |unit: &Unit| {
        rekeys
            .iter()
            .fold(*unit, |u, (from, to)| u.rekeyed(*to, *from))
    };
    let now = |id: SiteId| {
        let rekey = rekeys.iter().find(|(from, _)| *from == id);
        rekey.map_or(id, |(_, to)| *to)
    };
    let mine = |signer: SiteId| {
        let signer = now(signer);
        signer == c.me || topology::is_below(&base, signer, c.me)
    };
    let me_now = rekeys
        .iter()
        .find(|(from, _)| *from == c.me)
        .map_or(c.me, |(_, to)| *to);
    // Where this site is: as the network it has says; a client's network is
    // its view. Moved by a site that may move it (a server made a client),
    // the new network is its view.
    let my_site = Unit::Site(me_now);
    let moved = content(&base, &my_site) != content(new, &my_site)
        && record_of(&my_site).is_some_and(|r| policy::authorized(&base, new, &my_site, r.signer));
    let up_base = base.site(me_now).and_then(|s| s.uplink);
    let up_new = if moved {
        new.site(me_now).and_then(|s| s.uplink)
    } else {
        up_base
    };
    // Its uplink's place and tunnel its view shows otherwise.
    let uplinks_own = |unit: &Unit| {
        let mut up = up_base.into_iter().chain(up_new);
        up.any(|up| shown_otherwise(unit, up))
    };
    // A client sees only its part: a site that left its view is not gone.
    let out_of_view = |id: SiteId| {
        up_new.is_some()
            && new.site(id).is_none()
            && id != me_now
            && !topology::is_below(&base, id, me_now)
    };
    let removed = |id: SiteId| base.site(id).is_some() && new.site(id).is_none();
    let mut all: BTreeSet<Unit> = units(&base).into_iter().collect();
    all.extend(units(new));
    for unit in all {
        if uplinks_own(&unit) {
            continue;
        }
        let skipped = match unit {
            Unit::Limit([a, b]) | Unit::Encrypted([a, b]) => {
                out_of_view(a) || out_of_view(b) || removed(a) || removed(b)
            }
            Unit::Site(id) => out_of_view(id),
            _ => unit.site().is_some_and(|id| out_of_view(id) || removed(id)),
        };
        let (before, after) = (content(&base, &unit), content(new, &unit));
        if skipped || before == after {
            continue;
        }
        let stored = c.stored.get(&original(&unit));
        // What this site or a site below it signed may go back, as far as
        // the takeback lets it: the lowest number taken then.
        let floor = match c.takeback {
            Takeback::None => None,
            Takeback::All => Some(0),
            Takeback::Changed => c.changed.get(&original(&unit)).copied(),
        }
        .filter(|_| stored.is_some_and(|r| mine(r.signer)));
        let back_ok = floor.is_some();
        if back_ok && after.is_none() && c.added.contains(&original(&unit)) {
            // Added by a change of its own that was not taken: gone again.
            continue;
        }
        let what = || {
            if after.is_none() && matches!(unit, Unit::Site(_)) {
                format!(
                    "the removal of site \"{}\"",
                    unit.site()
                        .map(|id| old.label(back(id)))
                        .unwrap_or_default()
                )
            } else {
                unit.describe(if after.is_some() { new } else { &base })
            }
        };
        // The state this site had before its own change of the part.
        let earlier = c
            .before
            .get(&original(&unit))
            .filter(|r| back_ok && r.verifies(new));
        let Some(record) = record_of(&unit).or(earlier) else {
            out.problems
                .push(format!("{} changed without a signature", what()));
            continue;
        };
        if record.seq > new.revision {
            out.problems.push(format!(
                "{} is signed for revision {}, after this one ({})",
                what(),
                record.seq,
                new.revision
            ));
            continue;
        }
        let have = floor.unwrap_or_else(|| stored.map_or(0, |r| r.seq));
        if record.seq < have {
            out.problems.push(format!(
                "{} goes back to an older signed state (number {}, here {have})",
                what(),
                record.seq
            ));
            continue;
        }
        // Numbered as what this site (or a site below it) signed, for
        // another state (one taken back since), or, at a server (which sees
        // every site), no later than the history it let go for a part added
        // anew (its records before it was removed): not newer. Two changes
        // of other sites with the same number are no such state: a merge
        // keeps one of them. Nor is what this site signed when it put two
        // networks together, where it may not change that part (any more),
        // here or in the new network.
        let same_number = floor.is_none()
            && have > 0
            && record.seq == have
            && stored.is_some_and(|r| {
                !r.same(record)
                    && mine(r.signer)
                    && policy::authorized(&base, &base, &unit, now(r.signer))
                    && (after.is_none() || policy::authorized(new, new, &unit, now(r.signer)))
            });
        let let_go =
            up_base.is_none() && stored.is_none() && before.is_none() && record.seq <= c.pruned;
        if same_number || let_go {
            out.problems.push(format!(
                "{} is signed with a number that is not newer than here (number {}, here {})",
                what(),
                record.seq,
                if let_go { c.pruned } else { have }
            ));
            continue;
        }
        // Judged by the rights in the network this site has where its own
        // state of the unit is signed; else (a file put back by hand, a
        // change of an older version taken over) also by those in the new:
        // its server or uplink gives it the network as it is, the settings
        // of `[network]` too, but no client below changes those (nobody
        // does). On trust only what its uplink gives a client
        // (see `Change::uplinks_word`). A key that no site has (the rights
        // take it for a server) changes nothing else.
        let signed_here = stored.is_some_and(|r| r.verifies(old));
        let known = base.site(record.signer).is_some() || new.site(record.signer).is_some();
        let trusted = c.uplinks_word(&base, me_now, &unit)
            && new.site(record.signer).is_none()
            && on_trust(&base, me_now, &unit, record.signer);
        let allowed = earlier == Some(record)
            || (known && policy::authorized(&base, new, &unit, record.signer))
            || (!signed_here
                && new.site(record.signer).is_some()
                && (!c.relayed || keeps_settings(&base, new, &unit))
                && policy::authorized(new, new, &unit, record.signer))
            || trusted;
        // Taken back by the uplink (or by what replaces this site's change):
        // what this site itself had before, with or without the name.
        let taken_back = back_ok
            && stored.is_some_and(|r| record.seq < r.seq)
            && c.changed.contains_key(&original(&unit));
        let lacks = if allowed && !taken_back {
            c.lacks_name(record, &base, me_now)
        } else {
            BTreeSet::new()
        };
        if !lacks.is_empty() {
            out.unnamed.extend(lacks);
            out.problems.push(format!(
                "{} is signed by \"{}\" {UNNAMED}",
                what(),
                label(record.signer)
            ));
        } else if allowed {
            out.signed.insert(unit);
        } else {
            out.problems.push(format!(
                "\"{}\" may not change {}",
                label(record.signer),
                what()
            ));
        }
    }
    if c.relayed {
        if let Some(map) = new
            .maps
            .iter()
            .find(|m| new.site(m.site).is_some_and(topology::is_server) && !base.maps.contains(m))
        {
            out.problems.push(format!(
                "site \"{}\" is a server: VLAN mappings are only on the trunk of a client",
                new.label(map.site)
            ));
        }
        if let Some((site, up)) = topology::stranded(&base, new) {
            out.problems.push(format!(
                "site \"{}\" hangs off \"{}\", a client, and would be lost there",
                base.label(site),
                base.label(up)
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests;
