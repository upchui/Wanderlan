//! Joining a network with an invitation.
//!
//! Any site of a network can create an invitation code. A new site sends the
//! code and its name to that site (TCP, control port); the inviting site adds
//! it to the network, with the source address of the connection as its address,
//! and answers with the complete `network.toml`. Everything here is pure logic;
//! the daemon does the networking.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use serde::{Deserialize, Serialize};

use crate::api::SiteRules;
use crate::config::{
    Limits, LocalVid, MAX_SITE_NAME_LEN, Network, Site, VlanMap, VlanSet, has_errors,
    next_revision, site_name_error, validate,
};
use crate::identity::SiteId;

/// Version of the join protocol: 5, encrypted (see [`crate::channel`]; 2, 3
/// and 4 were those of older versions, which talk in the clear).
pub const PROTOCOL: u32 = 5;

/// Why an inviting site refuses a join with `protocol`, if it does: a
/// version it does not speak.
pub fn protocol_error(protocol: u32) -> Option<String> {
    (protocol != PROTOCOL).then(|| {
        format!(
            "this site speaks join protocol {PROTOCOL}, not {protocol}; update both sites to the same version"
        )
    })
}
/// Characters of an invitation code (Crockford base32: no I, L, O, U).
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// Characters of a code (50 bits), shown as two groups of five.
pub const CODE_LEN: usize = 10;

/// The request a joining site sends (one JSON line after `JOIN `).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinRequest {
    /// Protocol version, [`PROTOCOL`].
    pub protocol: u32,
    /// The invitation code.
    pub code: String,
    /// Proposed site name.
    pub name: String,
    /// True if the name is the host name, not chosen by the user.
    #[serde(default)]
    pub name_is_default: bool,
    /// wanderlan version of the joining site (for messages).
    #[serde(default)]
    pub version: String,
    /// Identity of the joining box ([`SiteId`] as text).
    pub id: String,
    /// The proof that the box holds the key of its identity, asked for
    /// ([`JoinReply::Prove`]) when that identity is already a site.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof: Option<JoinProof>,
    /// The consent of the box to take over the entry the inviting site
    /// names ([`JoinReply::Prove`] with `takeover`): the signature of its
    /// key over both identities ([`crate::signed::takeover_message`]),
    /// base64. Only sent when asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub takeover: Option<String>,
}

/// Without the code and what proves to know it.
impl std::fmt::Debug for JoinRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JoinRequest")
            .field("protocol", &self.protocol)
            .field("code", &"(secret)")
            .field("name", &self.name)
            .field("name_is_default", &self.name_is_default)
            .field("version", &self.version)
            .field("id", &self.id)
            .field("proof", &self.proof.as_ref().map(|_| "(secret)"))
            .field("takeover", &self.takeover)
            .finish()
    }
}

/// The proof of a joining box: the tag over [`proof_parts`] with the keys of
/// the inviting site and the box (they derive the same ones).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinProof {
    /// The nonce the inviting site sent (hex).
    pub nonce: String,
    /// The tag (hex).
    pub tag: String,
}

/// What a proof is the tag of: the nonce and the invitation code.
pub fn proof_parts<'a>(nonce: &'a [u8], code: &'a str) -> [&'a [u8]; 3] {
    [b"wanderlan join", nonce, code.as_bytes()]
}

/// Bytes as lowercase hex.
pub fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Hex back to bytes; `None` for anything else.
pub fn from_hex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok())
        .collect()
}

/// The answer of the inviting site (one JSON line).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JoinReply {
    /// Accepted: the complete network configuration.
    Ok {
        /// Name the new site got.
        site: String,
        /// Name of the inviting site.
        via: String,
        /// `network.toml` including the new site.
        network: String,
        /// wanderlan version of the inviting site (none: a version before
        /// it sent one).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        version: Option<String>,
    },
    /// Another change is waiting for confirmation; try again shortly.
    Busy,
    /// Not now: the site whose entry the joiner would take over answered
    /// a moment ago (it may just have been reset); asked again shortly, the
    /// message is the answer if it stays so.
    Retry {
        /// Why, in plain language.
        message: String,
    },
    /// Refused.
    Error {
        /// Why, in plain language.
        message: String,
    },
    /// The identity is already a site: ask again with a [`JoinProof`] over
    /// this nonce (the identity of the inviting site gives the keys). Also
    /// asked when the box would take over the entry of another identity
    /// (`takeover`): it asks again with its consent too
    /// ([`JoinRequest::takeover`]).
    Prove {
        /// The identity of the inviting site.
        id: String,
        /// The nonce (hex).
        nonce: String,
        /// The identity of the entry the box would take over.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        takeover: Option<String>,
    },
}

/// Why a site cannot be added.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum JoinError {
    /// The name is not a valid site name.
    #[error("{0}")]
    InvalidName(String),
    /// Another site has this address.
    #[error(
        "the address {address} already belongs to site \"{site}\"; join as \"{site}\" or remove that site first"
    )]
    AddressTaken {
        /// The address.
        address: IpAddr,
        /// The site that has it.
        site: String,
    },
    /// Another box at the address of a site that still answers.
    #[error(
        "site \"{site}\" at {address} is still running; a second box there (behind the same NAT?) needs a name of its own: choose another name"
    )]
    StillRunning {
        /// The address.
        address: IpAddr,
        /// The site that has it.
        site: String,
    },
    /// The joiner has the identity of a site that runs elsewhere.
    #[error(
        "this box has the identity of site \"{site}\", which is still running at {address}: a copy of that machine? Run `wanderlan reset` on this one first, which gives it its own identity"
    )]
    IdentityInUse {
        /// The site with this identity.
        site: String,
        /// Where it runs.
        address: IpAddr,
    },
    /// The joiner is a member under another name.
    #[error(
        "this box is already site \"{site}\" in the network; join without a name, or rename the site"
    )]
    AlreadyMember {
        /// Its name.
        site: String,
    },
    /// The joiner would take over the entry of another box with an
    /// invitation that does not name that site.
    #[error(
        "site \"{site}\" at {address} belongs to another box; a box takes it over only with an invitation for it: `wanderlan invite --name {site}`"
    )]
    NotNamed {
        /// The site.
        site: String,
        /// Its address.
        address: IpAddr,
    },
    /// The resulting configuration would be invalid.
    #[error("the network configuration would become invalid: {0}")]
    Invalid(String),
    /// The rules of the invitation cannot be read.
    #[error("{0}")]
    InvalidRules(String),
    /// The joiner sent an identity that is no key of a box (a placeholder
    /// of a site named by hand, or a point anyone could sign for).
    #[error("the joining box sent no wanderlan identity")]
    InvalidIdentity,
    /// The identity of the joiner gives it the inner address of a site.
    #[error(
        "the identity of this box gives it the inner address {address}, which site \"{site}\" has: run `wanderlan reset` on this box first, which gives it another identity"
    )]
    Collides {
        /// The site with that address.
        site: String,
        /// The address.
        address: Ipv4Addr,
    },
}

/// What [`add_site`] decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Admission {
    /// The network to send (and, if `added`, to apply on the inviting site).
    pub network: Network,
    /// The identity of the joining site in it.
    pub site: SiteId,
    /// Final name of the joining site.
    pub name: String,
    /// False if the site was already a member (same name and address): it
    /// joins again, e.g. after a reset.
    pub added: bool,
    /// The network changed (revision + 1) and must be applied: a new site, or
    /// a member that joined again through another site and now hangs off it,
    /// moved or was taken over.
    pub changed: bool,
    /// The identity of the box whose entry the joiner took over.
    pub took_over: Option<SiteId>,
}

/// A client that joins again through another site now hangs off that site
/// (it reached it, maybe not its old uplink). Servers stay servers, and a
/// site never hangs off one of its own clients.
fn rejoin(network: &Network, inviter: SiteId, site: SiteId) -> Option<Network> {
    let current = network.site(site)?.uplink?;
    if current == inviter || site == inviter {
        return None;
    }
    // The inviter must not hang (indirectly) off the joining site.
    if crate::topology::is_below(network, inviter, site) {
        return None;
    }
    let mut new = network.clone();
    new.revision = next_revision(network.revision);
    new.site_mut(site)?.uplink = Some(inviter);
    // A client passes the move on to its server, which refuses taking a
    // site away from under another client: it stays where it is then.
    if network.site(inviter)?.uplink.is_some() && crate::topology::stranded(network, &new).is_some()
    {
        return None;
    }
    Some(new)
}

/// The existing site `site` joins again, with the joiner's identity and
/// address: the same box (maybe moved), or a new box taking over the entry
/// of one that was reset. A client joining through another site now hangs
/// off that site.
fn join_again(network: &Network, inviter: SiteId, site: SiteId, joiner: &Joiner<'_>) -> Admission {
    let Joiner { id, address, .. } = *joiner;
    let mut new = rejoin(network, inviter, site).unwrap_or_else(|| network.clone());
    let mut took_over = None;
    if site != id {
        took_over = new.site(site).and_then(crate::config::Site::own_id);
        new.rekey(site, id);
    }
    let mut name = String::new();
    new.set_address(id, address);
    if let Some(entry) = new.site(id) {
        name.clone_from(&entry.name);
    }
    if new.site(id).is_some_and(|s| s.uplink == Some(inviter)) {
        reached_at(&mut new, inviter, joiner);
    }
    let changed = new != *network;
    new.revision = if changed {
        next_revision(network.revision)
    } else {
        network.revision
    };
    Admission {
        network: new,
        site: id,
        name,
        added: false,
        changed,
        took_over,
    }
}

/// Gives the inviting site the address the joiner reached it at as its
/// second one, where it has none of that family: the tunnel to the joiner
/// ends there from now on.
fn reached_at(network: &mut Network, inviter: SiteId, joiner: &Joiner<'_>) {
    let v6 = joiner.address.is_ipv6();
    if let Some(at) = joiner.reached
        && at.is_ipv6() == v6
        && crate::config::address_error(at).is_none()
        && let Some(site) = network.site_mut(inviter)
        && site.address_of(v6).is_none()
    {
        site.second_address = Some(at);
    }
}

/// The admission if its network is valid.
fn checked(admission: Admission) -> Result<Admission, JoinError> {
    let diags = validate(&admission.network, None);
    match diags.iter().find(|d| d.is_error()) {
        Some(err) => Err(JoinError::Invalid(err.message.clone())),
        None => Ok(admission),
    }
}

/// The box that asks to join.
#[derive(Debug, Clone, Copy)]
pub struct Joiner<'a> {
    /// Requested name.
    pub name: &'a str,
    /// True if the name is the host name, not chosen by the user.
    pub name_is_default: bool,
    /// Source address of its connection (an IPv4-mapped one as IPv4).
    pub address: IpAddr,
    /// The address of the inviting site its connection came in at, one that
    /// stays: its second address from now on, where it has none of that
    /// family yet. `None` where it may not get one.
    pub reached: Option<IpAddr>,
    /// Its identity.
    pub id: SiteId,
}

/// Adds the joining box to `network` (revision + 1), with the rules of the
/// invitation. The new site starts **offline**: its tunnels stay down until
/// a user takes it online. `alive` are the sites that proved their identity
/// to the inviting site within the last seconds.
///
/// * The name in the rules wins over the requested name.
/// * A site with the joiner's identity is that box: it joins again (rules
///   are not applied again), at its new address if it moved. If that site is
///   still running at another address, the joiner is a copy of it (a cloned
///   machine) and is refused.
/// * A site at the joiner's address with the same name (or the joiner uses
///   its default name) is taken over if it does not answer any more and the
///   invitation names it: the box was reset (new identity) and joins again.
///   If it still answers, another box at the same address is refused (every
///   box needs its own address). A client behind a NAT, which shares the
///   address with other boxes, is taken over only by a box of its name. A
///   site without identity (of an older version, or added by hand) is taken
///   over the same way.
/// * A client of the inviting site that the invitation names is taken over
///   from any address of the other family too, if it does not answer any
///   more: it moves to that family.
/// * A client joining through another site now hangs off that site.
/// * Its tunnel runs over the family it joined over. An inviting site
///   without an address of that family gets the one the joiner reached it at
///   ([`Joiner::reached`]).
/// * The new site is a client of the inviting site (`uplink`); its tunnel
///   there runs through WireGuard unless the rules say `plain`. A site that
///   joins again keeps how its tunnel runs.
/// * A default name (the host name) that is taken gets a suffix `-2`, `-3`,
///   ...; a chosen name may be one another site has (they are told apart by
///   their identities).
pub fn add_site(
    network: &Network,
    inviter: SiteId,
    joiner: Joiner<'_>,
    alive: &BTreeSet<SiteId>,
    rules: &SiteRules,
) -> Result<Admission, JoinError> {
    let Joiner { address, id, .. } = joiner;
    // A placeholder has no key: the site would have none, and the next
    // reading of the network would give it another placeholder.
    if id.is_provisional() {
        return Err(JoinError::InvalidIdentity);
    }
    let (name, name_is_default) = match rules.name.as_deref() {
        Some(n) => (n, false),
        None => (joiner.name, joiner.name_is_default),
    };
    if let Some(msg) = site_name_error(name) {
        return Err(JoinError::InvalidName(msg));
    }
    // The same box (its identity). The inviting site itself never joins
    // (it never counts as alive here): a copy of it is refused.
    if let Some(existing) = network.site(id) {
        if existing.id == inviter {
            return Err(JoinError::IdentityInUse {
                site: existing.name.clone(),
                address: existing.address,
            });
        }
        if !name_is_default && existing.name != name {
            return Err(JoinError::AlreadyMember {
                site: existing.name.clone(),
            });
        }
        // A box that joins does not run yet: one with this identity that
        // answers is another box with the same key (a cloned machine), also
        // behind the same address.
        if alive.contains(&existing.id) {
            return Err(JoinError::IdentityInUse {
                site: existing.name.clone(),
                address: existing.address,
            });
        }
        return checked(join_again(network, inviter, existing.id, &joiner));
    }
    // The second address of a site is only its own.
    if let Some(existing) = network
        .sites
        .iter()
        .find(|s| s.second_address == Some(address))
        && (existing.id == inviter || existing.uplink.is_none())
    {
        return Err(JoinError::AddressTaken {
            address,
            site: existing.name.clone(),
        });
    }
    // Another box at the address of a site: the site of that name first
    // (several clients may sit behind one NAT).
    let at_address = network
        .sites
        .iter()
        .find(|s| s.address == address && s.name == name)
        .or_else(|| network.sites.iter().find(|s| s.address == address))
        .or_else(|| over_the_other_family(network, inviter, address, alive, rules));
    if let Some(existing) = at_address {
        if existing.id == inviter {
            return Err(JoinError::AddressTaken {
                address,
                site: existing.name.clone(),
            });
        }
        // A client with an identity shares its address with other boxes
        // behind the same NAT: only its name claims its entry.
        let shared = existing.has_identity() && existing.uplink.is_some();
        let wants_it = existing.name == name || (name_is_default && !shared);
        if wants_it {
            if existing.has_identity() && alive.contains(&existing.id) {
                return Err(JoinError::StillRunning {
                    address,
                    site: existing.name.clone(),
                });
            }
            // Its entry with its role and rules: only for the box the user
            // invited as that site.
            if rules.name.as_deref() != Some(existing.name.as_str()) {
                return Err(JoinError::NotNamed {
                    site: existing.name.clone(),
                    address,
                });
            }
            let admission = join_again(network, inviter, existing.id, &joiner);
            no_twin(&admission.network, id)?;
            return checked(admission);
        }
        if !shared {
            return Err(JoinError::AddressTaken {
                address,
                site: existing.name.clone(),
            });
        }
    }
    let name = if name_is_default && network.named(name).next().is_some() {
        free_name(network, name)
    } else {
        name.to_string()
    };
    let vlans = match rules.vlans.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(text) => Some(
            text.parse::<VlanSet>()
                .map_err(|e| JoinError::InvalidRules(format!("VLANs \"{text}\": {e}")))?,
        ),
    };
    let mut new = network.clone();
    new.revision = next_revision(network.revision);
    new.sites.push(Site {
        id,
        vlans,
        online: false,
        // Its tunnel to the inviting site: through WireGuard unless the
        // invitation says otherwise.
        encrypted: !rules.plain,
        // Who changes its tunnel to the inviting site.
        changes: rules.changes(),
        // Plugged into the inviting site: its only tunnel leads there.
        uplink: Some(inviter),
        ..Site::new(&name, address)
    });
    reached_at(&mut new, inviter, &joiner);
    if let Some(shared) = rules.native {
        new.maps.push(VlanMap {
            site: id,
            local: LocalVid::Native,
            shared,
        });
    }
    for t in &rules.translations {
        new.maps.push(VlanMap {
            site: id,
            local: LocalVid::Vid(t.local),
            shared: t.shared,
        });
    }
    no_twin(&new, id)?;
    // The other sites would not take it.
    Limits::for_site_with(Some(network))
        .check(&new)
        .map_err(JoinError::Invalid)?;
    let diags = validate(&new, None);
    if has_errors(&diags) {
        let first = diags
            .iter()
            .find(|d| d.is_error())
            .map(|d| d.message.clone())
            .unwrap_or_default();
        return Err(JoinError::Invalid(first));
    }
    Ok(Admission {
        network: new,
        site: id,
        name,
        added: true,
        changed: true,
        took_over: None,
    })
}

/// The client of the inviting site that the invitation names, where the box
/// that joins comes over the other family than that client has its address
/// in: its address says nothing against it then. The client moves to that
/// family, as one that does not run any more (else it is another box of its
/// name).
fn over_the_other_family<'a>(
    network: &'a Network,
    inviter: SiteId,
    address: IpAddr,
    alive: &BTreeSet<SiteId>,
    rules: &SiteRules,
) -> Option<&'a Site> {
    let name = rules.name.as_deref()?;
    let mut named = network
        .sites
        .iter()
        .filter(|s| s.name == name && s.uplink == Some(inviter));
    let site = named.next().filter(|_| named.next().is_none())?;
    let moves = site.address.is_ipv6() != address.is_ipv6() && !alive.contains(&site.id);
    moves.then_some(site)
}

/// Refuses the new identity `id` of `network` if another site of it has
/// its inner address (WireGuard gives an address to one peer only). The
/// entry it takes over is not in that network any more.
fn no_twin(network: &Network, id: SiteId) -> Result<(), JoinError> {
    match crate::topology::inner_twin(network, id) {
        Some(twin) => Err(JoinError::Collides {
            site: twin.name.clone(),
            address: crate::topology::inner_address(&id),
        }),
        None => Ok(()),
    }
}

/// Checks the rules of a new invitation against the network as it is now,
/// with an address no site has (of the family of the inviting site). One
/// that names an existing site lets a box take over that entry with the
/// rules it has: it carries no others.
pub fn check_rules(network: &Network, inviter: SiteId, rules: &SiteRules) -> Result<(), JoinError> {
    if let Some(name) = rules.name.as_deref()
        && network.named(name).next().is_some()
    {
        let only_named = SiteRules {
            name: rules.name.clone(),
            valid_secs: rules.valid_secs,
            ..SiteRules::default()
        };
        if *rules != only_named {
            return Err(JoinError::InvalidRules(format!(
                "site \"{name}\" exists: the box that joins with an invitation for it takes over its entry with the rules it has; create it with nothing but the name"
            )));
        }
    }
    let v6 = network.site(inviter).is_some_and(|s| s.address.is_ipv6());
    let candidate = |last: u8| -> IpAddr {
        if v6 {
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, u16::from(last)).into()
        } else {
            Ipv4Addr::new(192, 0, 2, last).into()
        }
    };
    let address = (1..=254u8)
        .map(candidate)
        .find(|a| network.sites.iter().all(|s| s.addresses().all(|b| b != *a)))
        .unwrap_or_else(|| candidate(255));
    // An identity no site has.
    let id = (0..=u8::MAX)
        .map(|n| SiteId::from_bytes([n; 32]))
        .find(|id| network.site(*id).is_none())
        .unwrap_or(SiteId::from_bytes([0xa5; 32]));
    let joiner = Joiner {
        name: "new-site",
        name_is_default: true,
        address,
        reached: None,
        id,
    };
    add_site(network, inviter, joiner, &BTreeSet::new(), rules).map(|_| ())
}

/// What an invitation that names an existing site does, told with it: the
/// box that joins with it at the address of that site takes over its entry,
/// with the role of a server where the site is one.
pub fn takeover_note(network: &Network, rules: &SiteRules) -> Option<String> {
    let name = rules.name.as_deref()?;
    let named: Vec<&Site> = network.named(name).collect();
    if named.is_empty() {
        return None;
    }
    let role = if named.iter().any(|s| crate::topology::is_server(s)) {
        "its role as a server with its clients and its tunnels to the other servers"
    } else if named
        .iter()
        .any(|s| crate::topology::has_clients(network, s.id))
    {
        "its role as the server of its clients"
    } else {
        "its rules and its tunnel"
    };
    Some(format!(
        "Site \"{name}\" exists: a box that joins with this invitation from its address takes over its entry once the box there no longer answers, and with it {role}."
    ))
}

/// `base-2`, `base-3`, ... (shortened to fit) that is not used yet.
fn free_name(network: &Network, base: &str) -> String {
    (2u32..)
        .map(|n| {
            let suffix = format!("-{n}");
            let keep = MAX_SITE_NAME_LEN.saturating_sub(suffix.len());
            let stem: String = base.chars().take(keep).collect();
            format!("{}{suffix}", stem.trim_end_matches('-'))
        })
        .find(|candidate| network.named(candidate).next().is_none())
        .unwrap_or_else(|| base.to_string())
}

/// Turns a host name into a valid site name: lowercase, `a-z0-9-` only, at
/// most [`MAX_SITE_NAME_LEN`] characters; `site` if nothing usable is left.
pub fn site_name_from_hostname(hostname: &str) -> String {
    let short = hostname.split('.').next().unwrap_or_default();
    let mut out = String::new();
    for c in short.chars() {
        let c = c.to_ascii_lowercase();
        if c.is_ascii_lowercase() || c.is_ascii_digit() {
            out.push(c);
        } else if !out.is_empty() && !out.ends_with('-') {
            out.push('-');
        }
    }
    let out: String = out.chars().take(MAX_SITE_NAME_LEN).collect();
    let out = out.trim_matches('-').to_string();
    if out.is_empty() { "site".into() } else { out }
}

/// Formats random bytes as an invitation code `XXXXX-XXXXX`.
pub fn code_from_bytes(bytes: &[u8; CODE_LEN]) -> String {
    let chars: String = bytes
        .iter()
        .map(|b| char::from(ALPHABET[usize::from(*b) % ALPHABET.len()]))
        .collect();
    format!("{}-{}", &chars[..5], &chars[5..])
}

/// Normalises a code as typed: case, dashes and spaces do not matter, and
/// the easily confused letters O, I and L count as 0, 1 and 1.
pub fn normalize_code(code: &str) -> String {
    code.chars()
        .filter(|c| !matches!(c, '-' | ' '))
        .map(|c| match c.to_ascii_uppercase() {
            'O' => '0',
            'I' | 'L' => '1',
            other => other,
        })
        .collect()
}

/// Parses a target: `<address>`, `<IPv4 address>:<port>` or
/// `[<IPv6 address>]:<port>` (an IPv6 address without a port also without
/// brackets).
pub fn parse_target(text: &str, default_port: u16) -> Result<SocketAddr, String> {
    let text = text.trim();
    let port_of = |p: &str| {
        p.parse::<u16>()
            .ok()
            .filter(|p| *p > 0)
            .ok_or_else(|| format!("\"{p}\" is not a port number (1-65535)"))
    };
    let (host, port) = if let Some(rest) = text.strip_prefix('[') {
        let Some((host, after)) = rest.split_once(']') else {
            return Err(format!(
                "\"{text}\" lacks the closing bracket of its address"
            ));
        };
        let port = match after {
            "" => default_port,
            _ => match after.strip_prefix(':') {
                Some(p) => port_of(p)?,
                None => return Err(format!("\"{after}\" after the address is not :<port>")),
            },
        };
        (host, port)
    } else if text.matches(':').count() > 1 {
        // An IPv6 address without a port.
        (text, default_port)
    } else {
        match text.split_once(':') {
            Some((h, p)) => (h, port_of(p)?),
            None => (text, default_port),
        }
    };
    let address = host.parse::<IpAddr>().map_err(|_| {
        format!(
            "\"{host}\" is not an IP address (e.g. 10.8.0.1, or 2001:db8::1 written [2001:db8::1]:51821 with a port)"
        )
    })?;
    Ok(SocketAddr::new(address.to_canonical(), port))
}

/// What a box that joined a site keeps of the address it joined at, and
/// tells (see [`joined_at`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JoinedAt {
    /// Where this box reaches the inviting site from now on
    /// (`[tunnels."<identity>"] address` in `local.toml`): the address it
    /// joined at, where that is not the site's address in the network.
    pub keep: Option<IpAddr>,
    /// What to tell the user at once: the address kept, a join at another
    /// port than the site's control port.
    pub notes: Vec<String>,
}

/// What a box that joined the inviting site `inviter` (called `label`) at
/// `joined` keeps and tells. The exchange over TCP proved the identity of
/// the site there, so that address is where this box reaches it, also
/// where the site has another one in the network (a private one, behind a
/// router that forwards its ports). The ports stay the site's own:
/// `control` (TCP and UDP) and `tunnel_udp`, the UDP port of its tunnel
/// (its WireGuard port for an `encrypted` tunnel). The network of a client
/// shows the inviting site at its address of the family the client joined
/// over; another family cannot work (one at both ends of a tunnel): the error.
/// An address of this box itself (127.0.0.1, a forward such as `ssh -L`)
/// is kept nowhere: the site is reached at its address in the network.
/// `command` starts the commands the notes name (`wanderlan`, with `--net
/// <name>` for another network than the default one).
pub fn joined_at(
    joined: SocketAddr,
    label: &str,
    inviter: &Site,
    control: u16,
    tunnel_udp: u16,
    encrypted: bool,
    command: &str,
) -> Result<JoinedAt, String> {
    let (at, home) = (joined.ip().to_canonical(), inviter.address);
    let mut out = JoinedAt::default();
    if crate::config::address_error(at).is_some() {
        // (Its port says nothing of the site's ports either.)
        out.notes.push(format!(
            "This box joined \"{label}\" through {at}, an address of this box itself (a forward, say): it reaches \"{label}\" at its address in the network ({home})."
        ));
        return Ok(out);
    }
    if at.is_ipv6() != home.is_ipv6() {
        return Err(format!(
            "this box joined \"{label}\" over {} ({at}), but its tunnel runs over {} (\"{label}\" is at {home} in the network): it needs one family at both ends",
            crate::config::family_name(at),
            crate::config::family_name(home)
        ));
    }
    if at != home {
        out.keep = Some(at);
        out.notes.push(format!(
            "This box reaches \"{label}\" at {at}, where it joined, not at its address in the network ({home}); `{command} settings tunnel-address {label}` changes that."
        ));
    }
    if joined.port() != control {
        let tunnel = if encrypted {
            format!("UDP {tunnel_udp} (WireGuard)")
        } else {
            format!("UDP {tunnel_udp} (the tunnel)")
        };
        out.notes.push(format!(
            "Joined at port {}, but \"{label}\" uses its own ports: this box reaches it at {at} on TCP and UDP {control} and {tunnel}, so those must lead to it with the same numbers.",
            joined.port()
        ));
    }
    Ok(out)
}

/// What a box that joined at `joined` says once the inviting site
/// (`label`), which it reaches at `at`, did not answer its probes for a
/// while: where it joined there, TCP took the join, so the address is
/// right, but the site's control port (`control`, UDP) gets no answer, and
/// its tunnel needs `tunnel_udp` (the WireGuard port of an `encrypted`
/// tunnel, else its tunnel port) as well.
pub fn silent_note(
    label: &str,
    at: IpAddr,
    joined: SocketAddr,
    control: u16,
    tunnel_udp: u16,
    encrypted: bool,
) -> String {
    let tunnel = if encrypted {
        format!("{tunnel_udp} (WireGuard)")
    } else {
        format!("{tunnel_udp} (the tunnel)")
    };
    let joined_port = joined.port();
    if joined.ip() != at {
        // Joined elsewhere (through a forward on this box): nothing tells
        // that the site is reached here.
        return format!(
            "\"{label}\" does not answer at {at}: this box's probes to UDP {control} get no answer there (it joined through {joined}). TCP and UDP {control} and UDP {tunnel} must lead to it, and the firewalls on the way must let them through."
        );
    }
    let forward = if joined_port == control {
        format!("UDP {control} and {tunnel}")
    } else {
        format!("TCP and UDP {control} and UDP {tunnel}")
    };
    format!(
        "\"{label}\" does not answer at {at}: TCP {joined_port} took the join there, but this box's probes to UDP {control} get no answer. A router in front of \"{label}\" must forward {forward} to it as well, and the firewalls on the way must let them through."
    )
}

/// True for an address that is not reached from the internet: a private
/// IPv4 one (RFC 1918), one of carrier-grade NAT (100.64.0.0/10), or a
/// unique local IPv6 one (fc00::/7).
pub fn is_private(address: IpAddr) -> bool {
    match address.to_canonical() {
        IpAddr::V4(a) => {
            let [first, second, ..] = a.octets();
            a.is_private() || (first == 100 && (64..128).contains(&second))
        }
        IpAddr::V6(a) => a.is_unique_local(),
    }
}

/// What an invitation of a site at `address` with the ports `control` and
/// `tunnel` adds where that address is a private one: a new site outside
/// its LAN or VPN joins at the public address of the router in front of
/// it, which forwards its ports with the same numbers.
pub fn invitation_note(address: IpAddr, control: u16, tunnel: u16) -> Option<String> {
    if !is_private(address) {
        return None;
    }
    let ports = ports_text(control, tunnel);
    Some(format!(
        "{address} is a private address: a new site outside the LAN or VPN of this site joins at the public address of the router in front of it instead, which forwards {ports} to this site with the same numbers."
    ))
}

/// The ports of a site with the ports `control` and `tunnel` that a new site
/// needs, for a sentence.
fn ports_text(control: u16, tunnel: u16) -> String {
    let wireguard = crate::config::wireguard_port_for(tunnel);
    if tunnel == control.saturating_add(1) {
        format!("TCP {control} and UDP {control} to {wireguard}")
    } else {
        format!("TCP and UDP {control}, UDP {tunnel} and {wireguard}")
    }
}

/// What stands beside the public addresses of an invitation: whether a new
/// site gets through there is up to the router.
pub fn router_note(control: u16, tunnel: u16) -> String {
    format!(
        "a router in front must forward {} to this site",
        ports_text(control, tunnel)
    )
}

/// How a target is written for `wanderlan join`: `<address>` with the
/// default port, else `<address>:<port>` (an IPv6 address in brackets).
pub fn target_text(address: IpAddr, port: u16, default_port: u16) -> String {
    match (address, port == default_port) {
        (_, true) => address.to_string(),
        (IpAddr::V4(a), false) => format!("{a}:{port}"),
        (IpAddr::V6(a), false) => format!("[{a}]:{port}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::VlanSet;

    /// The Debug of a join request shows no code, nor what proves it.
    #[test]
    fn a_join_request_shows_no_code() {
        let request = JoinRequest {
            protocol: PROTOCOL,
            code: "K7F3Q-9QX2M".into(),
            name: "lab".into(),
            name_is_default: false,
            version: "1.4.0".into(),
            id: "x".into(),
            proof: Some(JoinProof {
                nonce: "ab".into(),
                tag: "cd".into(),
            }),
            takeover: None,
        };
        let shown = format!("{request:?}");
        assert!(
            !shown.contains("K7F3Q") && !shown.contains("cd\""),
            "{shown}"
        );
        assert!(shown.contains("lab"), "{shown}");
        let params = crate::api::JoinParams {
            target: "192.0.2.1".into(),
            code: "K7F3Q-9QX2M".into(),
            name: "lab".into(),
            name_is_default: false,
            trunk: "ens19".into(),
        };
        let invitation = crate::api::Invitation {
            ways: vec![crate::api::JoinWay {
                address: "203.0.113.20".parse().unwrap(),
                public: true,
                command: "wanderlan join 203.0.113.20 K7F3Q-9QX2M".into(),
            }],
            router: None,
            code: "K7F3Q-9QX2M".into(),
            command: "wanderlan join 192.0.2.1 K7F3Q-9QX2M".into(),
            note: None,
            created_secs: 1,
            in_use: false,
            rules: Default::default(),
            expires_secs: None,
        };
        let delete = crate::api::InviteParams {
            code: "K7F3Q-9QX2M".into(),
        };
        for shown in [
            format!("{:?}", crate::api::Request::Join(params)),
            format!("{invitation:?}"),
            format!("{:?}", crate::api::Request::DeleteInvite(delete)),
        ] {
            assert!(!shown.contains("K7F3Q"), "{shown}");
        }
    }

    /// The identity of the test box at `address`: one box per address.
    fn id_of(address: Ipv4Addr) -> SiteId {
        SiteId::from_bytes([address.octets()[3]; 32])
    }

    const SITE1: Ipv4Addr = Ipv4Addr::new(10, 13, 0, 103);
    const NEW: Ipv4Addr = Ipv4Addr::new(10, 13, 0, 104);

    fn site1() -> SiteId {
        id_of(SITE1)
    }

    fn join(
        network: &Network,
        inviter: SiteId,
        name: &str,
        name_is_default: bool,
        address: Ipv4Addr,
        rules: &SiteRules,
    ) -> Result<Admission, JoinError> {
        let joiner = Joiner {
            reached: None,
            name,
            name_is_default,
            address: address.into(),
            id: id_of(address),
        };
        add_site(network, inviter, joiner, &BTreeSet::new(), rules)
    }

    fn server(name: &str, address: Ipv4Addr) -> Site {
        Site {
            id: id_of(address),
            ..Site::new(name, address)
        }
    }

    fn network() -> Network {
        let mut network = Network::new(VlanSet::from_range(10, 50));
        network.revision = 4;
        network.sites.push(server("site1", SITE1));
        network
    }

    fn none() -> SiteRules {
        SiteRules::default()
    }

    #[test]
    fn a_new_site_is_added_with_the_next_revision() {
        let a = join(&network(), site1(), "site2", false, NEW, &none()).unwrap();
        assert!(a.added);
        assert_eq!(a.name, "site2");
        assert_eq!(a.site, id_of(NEW));
        assert_eq!(a.network.revision, 5);
        assert_eq!(a.network.sites.len(), 2);
        let site2 = a.network.site(a.site).unwrap();
        assert_eq!(site2.address, NEW);
        assert!(!site2.online, "new sites start offline");
        assert_eq!(site2.uplink, Some(site1()), "a client of the inviting site");
        assert!(a.changed);
    }

    #[test]
    fn a_network_does_not_grow_past_what_the_sites_take() {
        let mut full = network();
        for i in 0..crate::config::MAX_SITES as u32 - 2 {
            let address = Ipv4Addr::from_bits(Ipv4Addr::new(172, 16, 0, 1).to_bits() + i);
            full.sites.push(Site {
                uplink: Some(site1()),
                ..Site::new(&format!("s{i}"), address)
            });
        }
        let last = join(&full, site1(), "site2", false, NEW, &none()).unwrap();
        assert_eq!(last.network.sites.len(), crate::config::MAX_SITES);
        let more = Ipv4Addr::new(10, 0, 9, 9);
        let refused = join(&last.network, site1(), "site3", false, more, &none());
        assert!(
            matches!(&refused, Err(JoinError::Invalid(e)) if e.contains("1001 sites")),
            "{refused:?}"
        );
        // A box that is in it already joins again.
        assert!(join(&last.network, site1(), "site2", false, NEW, &none()).is_ok());
    }

    #[test]
    fn the_rules_of_the_invitation_shape_the_new_site() {
        let rules = SiteRules {
            name: Some("branch".into()),
            vlans: Some("native,10-20".into()),
            native: None,
            translations: vec![crate::api::Translation {
                local: 130,
                shared: 15,
            }],
            changes: Some(crate::config::Changes::Both),
            ..SiteRules::default()
        };
        let a = join(&network(), site1(), "wanderlan", true, NEW, &rules).unwrap();
        assert_eq!(a.name, "branch", "the name of the invitation wins");
        let site = a.network.site(a.site).unwrap();
        assert_eq!(site.vlans.as_ref().unwrap().to_string(), "native,10-20");
        assert_eq!(a.network.maps_of(a.site).count(), 1);
        assert_eq!(site.uplink, Some(site1()));
        assert_eq!(site.changes, crate::config::Changes::Both);

        let native = SiteRules {
            native: Some(14),
            ..SiteRules::default()
        };
        let b = join(&network(), site1(), "client", false, NEW, &native).unwrap();
        assert!(
            b.network
                .maps_of(b.site)
                .any(|m| m.local == LocalVid::Native && m.shared == 14)
        );

        // Rules are checked when the invitation is created.
        assert!(check_rules(&network(), site1(), &rules).is_ok());
        let bad = SiteRules {
            native: Some(99),
            ..SiteRules::default()
        };
        assert!(matches!(
            check_rules(&network(), site1(), &bad),
            Err(JoinError::Invalid(_))
        ));
        // A name another site has: they are told apart by their identities.
        let taken = SiteRules {
            name: Some("site1".into()),
            ..SiteRules::default()
        };
        assert!(check_rules(&network(), site1(), &taken).is_ok());
        let unreadable = SiteRules {
            vlans: Some("ten".into()),
            ..SiteRules::default()
        };
        assert!(matches!(
            check_rules(&network(), site1(), &unreadable),
            Err(JoinError::InvalidRules(_))
        ));
    }

    #[test]
    fn a_member_joining_again_gets_the_network_unchanged() {
        let first = join(&network(), site1(), "site2", false, NEW, &none()).unwrap();
        let again = join(&first.network, site1(), "site2", false, NEW, &none()).unwrap();
        assert!(!again.added);
        assert_eq!(again.network, first.network);
        // With its host name it joins as the site that has its address.
        let by_host = join(&first.network, site1(), "wanderlan", true, NEW, &none()).unwrap();
        assert!(!by_host.added);
        assert!(!by_host.changed);
        assert_eq!(by_host.name, "site2");
    }

    #[test]
    fn a_client_joining_again_through_another_site_hangs_off_that_site() {
        // site1 and site3 are servers, site2 a client of site1.
        let mut base = join(&network(), site1(), "site2", false, NEW, &none())
            .unwrap()
            .network;
        let site3 = Ipv4Addr::new(10, 13, 0, 105);
        base.sites.push(server("site3", site3));
        let moved = join(&base, id_of(site3), "site2", false, NEW, &none()).unwrap();
        assert!(!moved.added && moved.changed);
        assert_eq!(moved.network.revision, base.revision + 1);
        let site2 = moved.network.site(id_of(NEW)).unwrap();
        assert_eq!(site2.uplink, Some(id_of(site3)));
        assert_eq!(
            site2.changes,
            crate::config::Changes::Server,
            "the option stays"
        );

        // A server joining again stays a server.
        let server_again = join(&base, id_of(site3), "site1", false, SITE1, &none()).unwrap();
        assert!(!server_again.changed);
        assert_eq!(server_again.network.site(site1()).unwrap().uplink, None);

        // Never off one of its own clients.
        let mut chain = base.clone();
        let site4 = Ipv4Addr::new(10, 13, 0, 106);
        chain.sites.push(Site {
            uplink: Some(id_of(NEW)),
            ..server("site4", site4)
        });
        let no_loop = join(&chain, id_of(site4), "site2", false, NEW, &none()).unwrap();
        assert!(!no_loop.changed);
        assert_eq!(
            no_loop.network.site(id_of(NEW)).unwrap().uplink,
            Some(site1())
        );
    }

    #[test]
    fn a_taken_default_name_gets_a_suffix() {
        let a = join(&network(), site1(), "site1", true, NEW, &none()).unwrap();
        assert_eq!(a.name, "site1-2");
        let b = join(
            &a.network,
            site1(),
            "site1",
            true,
            Ipv4Addr::new(10, 13, 0, 105),
            &none(),
        )
        .unwrap();
        assert_eq!(b.name, "site1-3");
        let long = join(&network(), site1(), "abcdefghijkl", true, NEW, &none()).unwrap();
        assert_eq!(long.name, "abcdefghijkl");
        let longer = join(
            &long.network,
            site1(),
            "abcdefghijkl",
            true,
            Ipv4Addr::new(10, 1, 1, 1),
            &none(),
        )
        .unwrap();
        assert_eq!(longer.name, "abcdefghij-2");
    }

    #[test]
    fn a_chosen_name_may_repeat_a_foreign_address_is_refused() {
        let twin = join(&network(), site1(), "site1", false, NEW, &none()).unwrap();
        assert!(twin.added);
        assert_eq!(twin.network.named("site1").count(), 2);
        // Another box at the address of site1, with another name.
        let other = Joiner {
            reached: None,
            name: "other",
            name_is_default: false,
            address: SITE1.into(),
            id: SiteId::from_bytes([77; 32]),
        };
        assert!(matches!(
            add_site(&network(), site1(), other, &BTreeSet::new(), &none()),
            Err(JoinError::AddressTaken { .. })
        ));
        assert!(matches!(
            join(&network(), site1(), "Bad_Name", false, NEW, &none()),
            Err(JoinError::InvalidName(_))
        ));
    }

    #[test]
    fn the_identity_tells_the_same_box_from_another_one() {
        let base = join(&network(), site1(), "site2", false, NEW, &none())
            .unwrap()
            .network;
        let site2 = id_of(NEW);
        let nobody = BTreeSet::new();
        let alive: BTreeSet<SiteId> = [site2].into();
        let elsewhere = Ipv4Addr::new(10, 99, 0, 1);
        let at = |address: Ipv4Addr, id, name| Joiner {
            reached: None,
            name,
            name_is_default: true,
            address: address.into(),
            id,
        };

        // The same box at another address: it moved, unless it still runs
        // at the old one (a copy of the machine).
        let moved = add_site(&base, site1(), at(elsewhere, site2, "x"), &nobody, &none()).unwrap();
        assert!(moved.changed && !moved.added);
        assert_eq!(moved.name, "site2");
        assert_eq!(moved.network.site(site2).unwrap().address, elsewhere);
        assert_eq!(moved.network.revision, base.revision + 1);
        assert!(matches!(
            add_site(&base, site1(), at(elsewhere, site2, "x"), &alive, &none()),
            Err(JoinError::IdentityInUse { .. })
        ));
        // Also at the same address (a copy behind the same NAT).
        assert!(matches!(
            add_site(&base, site1(), at(NEW, site2, "x"), &alive, &none()),
            Err(JoinError::IdentityInUse { .. })
        ));
        // A chosen other name for a member.
        let renamed = Joiner {
            name_is_default: false,
            ..at(NEW, site2, "branch")
        };
        assert!(matches!(
            add_site(&base, site1(), renamed, &nobody, &none()),
            Err(JoinError::AlreadyMember { .. })
        ));

        // Another box at the address of site2 (it was reset, or sits behind
        // the same NAT): taken over only if site2 does not answer, with an
        // invitation for it.
        let reset = SiteId::from_bytes([200; 32]);
        let for_site2 = SiteRules {
            name: Some("site2".into()),
            ..SiteRules::default()
        };
        let took = add_site(&base, site1(), at(NEW, reset, "x"), &nobody, &for_site2).unwrap();
        assert!(took.changed && !took.added);
        assert_eq!(took.took_over, Some(site2));
        assert_eq!(took.site, reset);
        let entry = took.network.site(reset).unwrap();
        assert_eq!(entry.name, "site2");
        assert_eq!(
            entry.changes,
            crate::config::Changes::Server,
            "the rules stay"
        );
        assert!(took.network.site(site2).is_none());
        assert!(matches!(
            add_site(&base, site1(), at(NEW, reset, "site2"), &alive, &none()),
            Err(JoinError::StillRunning { .. })
        ));

        // The inviting site is never taken over: a copy of it, or another
        // box at its address.
        assert!(matches!(
            add_site(
                &base,
                site1(),
                at(elsewhere, site1(), "x"),
                &nobody,
                &none()
            ),
            Err(JoinError::IdentityInUse { .. })
        ));
        let at_inviter = at(SITE1, reset, "site1");
        assert!(matches!(
            add_site(&base, site1(), at_inviter, &nobody, &none()),
            Err(JoinError::AddressTaken { .. })
        ));

        // A site without identity (of an older version, or added by hand)
        // is taken over the same way, and gets the identity.
        let mut legacy = base.clone();
        legacy.rekey(site2, SiteId::provisional("site2"));
        assert!(matches!(
            add_site(&legacy, site1(), at(NEW, reset, "x"), &alive, &none()),
            Err(JoinError::NotNamed { .. })
        ));
        let claimed = add_site(&legacy, site1(), at(NEW, reset, "x"), &alive, &for_site2).unwrap();
        assert_eq!(claimed.network.site(reset).unwrap().name, "site2");
        assert_eq!(claimed.took_over, None);
        assert!(claimed.changed);
    }

    #[test]
    fn only_an_invitation_that_names_a_site_lets_another_box_take_it_over() {
        // site3 is a server that does not answer any more.
        let site3 = Ipv4Addr::new(10, 13, 0, 105);
        let mut base = network();
        base.sites.push(server("site3", site3));
        let nobody = BTreeSet::new();
        let reset = SiteId::from_bytes([200; 32]);
        let at = |name, name_is_default| Joiner {
            reached: None,
            name,
            name_is_default,
            address: site3.into(),
            id: reset,
        };
        // An invitation without its name: neither the name the box asks for
        // nor its host name takes the entry, and the answer tells the way.
        for joiner in [at("site3", false), at("box", true)] {
            let refused = add_site(&base, site1(), joiner, &nobody, &none());
            assert!(
                refused
                    .as_ref()
                    .is_err_and(|e| e.to_string().contains("`wanderlan invite --name site3`")),
                "{refused:?}"
            );
        }
        // One that names it.
        let named = SiteRules {
            name: Some("site3".into()),
            ..SiteRules::default()
        };
        let took = add_site(&base, site1(), at("box", true), &nobody, &named).unwrap();
        assert_eq!(took.took_over, Some(id_of(site3)));
        assert_eq!(took.name, "site3");
        assert_eq!(took.network.site(reset).unwrap().uplink, None, "a server");

        // Such an invitation carries no other rules: the box takes the
        // entry with the rules it has.
        assert!(check_rules(&base, site1(), &named).is_ok());
        for rules in [
            SiteRules {
                vlans: Some("10-20".into()),
                ..named.clone()
            },
            SiteRules {
                plain: true,
                ..named.clone()
            },
            SiteRules {
                changes: Some(crate::config::Changes::Both),
                ..named.clone()
            },
        ] {
            assert!(
                matches!(
                    check_rules(&base, site1(), &rules),
                    Err(JoinError::InvalidRules(_))
                ),
                "{rules:?}"
            );
        }
    }

    #[test]
    fn an_invitation_for_an_existing_site_tells_what_the_box_takes_over() {
        let mut base = network();
        let client = Ipv4Addr::new(10, 13, 0, 105);
        base.sites.push(Site {
            uplink: Some(site1()),
            ..server("branch", client)
        });
        let named = |name: &str| SiteRules {
            name: Some(name.into()),
            ..SiteRules::default()
        };
        let server = takeover_note(&base, &named("site1")).unwrap();
        assert!(server.contains("its role as a server"), "{server}");
        let branch = takeover_note(&base, &named("branch")).unwrap();
        assert!(branch.contains("Site \"branch\" exists"), "{branch}");
        assert!(!branch.contains("server"), "{branch}");
        assert_eq!(takeover_note(&base, &named("new")), None);
        assert_eq!(takeover_note(&base, &none()), None);
    }

    #[test]
    fn a_box_takes_over_the_site_whose_inner_address_its_identity_has() {
        // The identity of the reset box gives the inner address of the
        // entry it takes over (found by a search): no other site has it.
        let mut seen = std::collections::HashMap::new();
        let (old, reset) = (0u32..)
            .find_map(|n| {
                let mut bytes = [9u8; 32];
                bytes[28..].copy_from_slice(&n.to_be_bytes());
                let id = SiteId::from_bytes(bytes);
                seen.insert(crate::topology::inner_address(&id), id)
                    .map(|other| (other, id))
            })
            .unwrap();
        let mut base = network();
        base.sites.push(Site {
            id: old,
            uplink: Some(site1()),
            ..Site::new("site2", NEW)
        });
        let joiner = Joiner {
            reached: None,
            name: "box",
            name_is_default: true,
            address: NEW.into(),
            id: reset,
        };
        let for_site2 = SiteRules {
            name: Some("site2".into()),
            ..SiteRules::default()
        };
        let took = add_site(&base, site1(), joiner, &BTreeSet::new(), &for_site2).unwrap();
        assert_eq!(took.took_over, Some(old));
        assert_eq!(took.site, reset);
    }

    #[test]
    fn an_identity_with_the_inner_address_of_a_site_does_not_join() {
        // Two identities with one inner address (found by a search).
        let mut seen = std::collections::HashMap::new();
        let (taken, joining) = (0u32..)
            .find_map(|n| {
                let mut bytes = [7u8; 32];
                bytes[28..].copy_from_slice(&n.to_be_bytes());
                let id = SiteId::from_bytes(bytes);
                seen.insert(crate::topology::inner_address(&id), id)
                    .map(|other| (other, id))
            })
            .unwrap();
        let mut base = network();
        base.sites.push(Site {
            id: taken,
            uplink: Some(site1()),
            ..Site::new("site2", NEW)
        });
        let joiner = Joiner {
            reached: None,
            name: "site3",
            name_is_default: false,
            address: Ipv4Addr::new(10, 13, 0, 105).into(),
            id: joining,
        };
        let err = add_site(&base, site1(), joiner, &BTreeSet::new(), &none()).unwrap_err();
        assert!(matches!(err, JoinError::Collides { .. }), "{err}");
        assert!(err.to_string().contains("site \"site2\""), "{err}");
    }

    #[test]
    fn boxes_behind_one_nat_become_clients_of_their_own() {
        let nat: IpAddr = Ipv4Addr::new(203, 0, 113, 7).into();
        let first = Joiner {
            reached: None,
            name: "box",
            name_is_default: true,
            address: nat,
            id: SiteId::from_bytes([31; 32]),
        };
        let nobody = BTreeSet::new();
        let one = add_site(&network(), site1(), first, &nobody, &none()).unwrap();
        // A second box behind the same NAT with another host name.
        let second = Joiner {
            name: "other",
            id: SiteId::from_bytes([32; 32]),
            ..first
        };
        let two = add_site(&one.network, site1(), second, &nobody, &none()).unwrap();
        assert!(two.added);
        assert_eq!(two.name, "other");
        assert_eq!(two.network.site(second.id).unwrap().address, nat);
        assert!(two.network.site(first.id).is_some(), "untouched");
        // With the same host name: the name says it.
        let alive: BTreeSet<SiteId> = [first.id].into();
        let twin = Joiner {
            id: SiteId::from_bytes([33; 32]),
            ..first
        };
        let err = add_site(&two.network, site1(), twin, &alive, &none()).unwrap_err();
        assert!(matches!(err, JoinError::StillRunning { .. }), "{err}");
        assert!(err.to_string().contains("choose another name"), "{err}");
        let named = Joiner {
            name: "box2",
            name_is_default: false,
            ..twin
        };
        let three = add_site(&two.network, site1(), named, &alive, &none()).unwrap();
        assert!(three.added);
        // The second box joins again after a reset, with an invitation for
        // it: its own entry.
        let reset = Joiner {
            id: SiteId::from_bytes([34; 32]),
            ..second
        };
        let for_other = SiteRules {
            name: Some("other".into()),
            ..SiteRules::default()
        };
        let again = add_site(&three.network, site1(), reset, &nobody, &for_other).unwrap();
        assert_eq!(again.name, "other");
        assert_eq!(again.took_over, Some(second.id));
        assert_eq!(again.network.sites.len(), three.network.sites.len());
        // Through another server too: it hangs off that one now.
        let mut servers = three.network.clone();
        let site3 = Ipv4Addr::new(10, 13, 0, 105);
        servers.sites.push(server("site3", site3));
        let elsewhere = add_site(&servers, id_of(site3), reset, &nobody, &for_other).unwrap();
        assert!(!elsewhere.added);
        assert_eq!(elsewhere.name, "other");
        assert_eq!(
            elsewhere.network.site(reset.id).unwrap().uplink,
            Some(id_of(site3))
        );
    }

    #[test]
    fn host_names_become_site_names() {
        assert_eq!(site_name_from_hostname("wanderlan"), "wanderlan");
        assert_eq!(site_name_from_hostname("PVE-Node_01.lan"), "pve-node-01");
        assert_eq!(
            site_name_from_hostname("averyverylonghostname"),
            "averyverylon"
        );
        assert_eq!(site_name_from_hostname("---"), "site");
        assert!(site_name_error(&site_name_from_hostname("x--y-")).is_none());
    }

    #[test]
    fn codes_are_formatted_and_normalised() {
        let code = code_from_bytes(&[0, 1, 2, 3, 31, 32, 33, 200, 255, 10]);
        assert_eq!(code, "0123Z-018ZA");
        assert_eq!(normalize_code("k7f3q-9qx2m"), "K7F3Q9QX2M");
        assert_eq!(normalize_code("O1L I"), "0111");
    }

    /// A box that joined at another address than the inviting site's in
    /// the network keeps it; at another port it is told that the site's
    /// own ports apply; over another family it cannot join; through a
    /// forward on this box it keeps nothing.
    #[test]
    fn the_address_a_box_joined_at_is_kept() {
        let site1 = Site::new("site1", SITE1);
        let at = |text: &str| parse_target(text, 51821).unwrap();
        let joined = |text: &str, encrypted| {
            let udp = if encrypted { 51823 } else { 51822 };
            joined_at(
                at(text),
                "site1",
                &site1,
                51821,
                udp,
                encrypted,
                "wanderlan",
            )
        };
        assert_eq!(joined("10.13.0.103", true), Ok(JoinedAt::default()));
        let kept = joined("203.0.113.20", true).unwrap();
        assert_eq!(kept.keep, Some(IpAddr::from([203, 0, 113, 20])));
        assert_eq!(
            kept.notes,
            [
                "This box reaches \"site1\" at 203.0.113.20, where it joined, not at its address in the network (10.13.0.103); `wanderlan settings tunnel-address site1` changes that."
            ]
        );
        let port = joined("203.0.113.20:40001", true).unwrap();
        assert_eq!(port.notes.len(), 2);
        assert_eq!(
            port.notes[1],
            "Joined at port 40001, but \"site1\" uses its own ports: this box reaches it at 203.0.113.20 on TCP and UDP 51821 and UDP 51823 (WireGuard), so those must lead to it with the same numbers."
        );
        let plain = joined("10.13.0.103:40001", false).unwrap();
        assert_eq!(plain.keep, None);
        assert!(
            plain.notes[0].contains("UDP 51822 (the tunnel)"),
            "{plain:?}"
        );
        let e = joined("[2001:db8::7]", true).unwrap_err();
        assert_eq!(
            e,
            "this box joined \"site1\" over IPv6 (2001:db8::7), but its tunnel runs over IPv4 (\"site1\" is at 10.13.0.103 in the network): it needs one family at both ends"
        );
        // Through a forward on this box (`ssh -L`, the published port of a
        // container), also of the other family: nothing kept, the address
        // in the network applies.
        for local in ["127.0.0.1:40001", "0.0.0.0", "[::1]:51821"] {
            let through = joined(local, true).unwrap();
            assert_eq!(through.keep, None, "{local}");
            assert_eq!(through.notes.len(), 1, "{local}: {through:?}");
            assert!(
                through.notes[0].ends_with(
                    "an address of this box itself (a forward, say): it reaches \"site1\" at its address in the network (10.13.0.103)."
                ),
                "{through:?}"
            );
        }
        // The command for another network than the default one.
        let other = joined_at(
            at("203.0.113.20"),
            "site1",
            &site1,
            51821,
            51823,
            true,
            "wanderlan --net lab",
        );
        assert!(
            other.unwrap().notes[0]
                .ends_with("`wanderlan --net lab settings tunnel-address site1` changes that."),
        );
    }

    /// A box whose inviting site does not answer says where it joined
    /// and which ports must lead to the site as well.
    #[test]
    fn a_silent_inviting_site_is_told_with_its_ports() {
        let at = IpAddr::from([203, 0, 113, 20]);
        let joined = |port| SocketAddr::new(at, port);
        assert_eq!(
            silent_note("site1", at, joined(51821), 51821, 51823, true),
            "\"site1\" does not answer at 203.0.113.20: TCP 51821 took the join there, but this box's probes to UDP 51821 get no answer. A router in front of \"site1\" must forward UDP 51821 and 51823 (WireGuard) to it as well, and the firewalls on the way must let them through."
        );
        let other = silent_note("site1", at, joined(40001), 51821, 51822, false);
        assert!(
            other.contains("TCP 40001 took the join there")
                && other.contains("forward TCP and UDP 51821 and UDP 51822 (the tunnel)"),
            "{other}"
        );
        // Joined through a forward on this box: not "there".
        let home = IpAddr::from([10, 13, 0, 103]);
        let forward = parse_target("127.0.0.1:40001", 51821).unwrap();
        assert_eq!(
            silent_note("site1", home, forward, 51821, 51823, true),
            "\"site1\" does not answer at 10.13.0.103: this box's probes to UDP 51821 get no answer there (it joined through 127.0.0.1:40001). TCP and UDP 51821 and UDP 51823 (WireGuard) must lead to it, and the firewalls on the way must let them through."
        );
        for (address, private) in [
            ("10.13.0.103", true),
            ("172.16.0.1", true),
            ("192.168.1.5", true),
            ("100.64.0.7", true),
            ("fd00:8::1", true),
            ("203.0.113.20", false),
            ("100.128.0.1", false),
            ("2001:db8::7", false),
        ] {
            assert_eq!(is_private(address.parse().unwrap()), private, "{address}");
        }
        // The invitation of a site at a private address says where a box
        // outside joins, with the site's ports.
        assert_eq!(invitation_note(at, 51821, 51822), None);
        let note = invitation_note(home, 52821, 52833).unwrap();
        assert!(
            note.starts_with("10.13.0.103 is a private address: ")
                && note.contains("forwards TCP and UDP 52821, UDP 52833 and 52834 to this site"),
            "{note}"
        );
        assert_eq!(
            router_note(51821, 51822),
            "a router in front must forward TCP 51821 and UDP 51821 to 51823 to this site"
        );
    }

    #[test]
    fn targets_with_and_without_port() {
        let v4 = |a, b, c, d, port| SocketAddr::new(Ipv4Addr::new(a, b, c, d).into(), port);
        assert_eq!(
            parse_target("10.13.0.103", 51821),
            Ok(v4(10, 13, 0, 103, 51821))
        );
        assert_eq!(
            parse_target(" 10.13.0.103:4000 ", 51821),
            Ok(v4(10, 13, 0, 103, 4000))
        );
        assert!(parse_target("host", 1).is_err());
        assert!(parse_target("10.0.0.1:x", 1).is_err());
        assert!(parse_target("10.0.0.1:0", 1).is_err());
        // IPv6: in brackets with a port, without them only without one.
        let v6 = |port| SocketAddr::new("2001:db8::1".parse().unwrap(), port);
        assert_eq!(parse_target("2001:db8::1", 51821), Ok(v6(51821)));
        assert_eq!(parse_target("[2001:db8::1]", 51821), Ok(v6(51821)));
        assert_eq!(parse_target(" [2001:DB8:0::1]:4000", 51821), Ok(v6(4000)));
        assert!(parse_target("[2001:db8::1", 1).is_err());
        assert!(parse_target("[2001:db8::1]4000", 1).is_err());
        assert!(parse_target("[2001:db8::1]:x", 1).is_err());
        assert!(parse_target("2001:db8::1:4000x", 1).is_err());
        // An IPv4-mapped address is the IPv4 address.
        assert_eq!(
            parse_target("[::ffff:10.0.0.1]:4000", 1),
            Ok(v4(10, 0, 0, 1, 4000))
        );
        // And back as the invitation shows it.
        let a: IpAddr = "2001:db8::1".parse().unwrap();
        assert_eq!(target_text(a, 51821, 51821), "2001:db8::1");
        assert_eq!(target_text(a, 4000, 51821), "[2001:db8::1]:4000");
        let b: IpAddr = Ipv4Addr::new(10, 0, 0, 1).into();
        assert_eq!(target_text(b, 4000, 51821), "10.0.0.1:4000");
    }

    #[test]
    fn one_join_protocol_and_a_key_as_identity() {
        assert_eq!(protocol_error(PROTOCOL), None);
        // Older versions (2 over IPv4, 3 over IPv6): refused, by version.
        for old in [1, 2, 3] {
            assert!(protocol_error(old).is_some_and(|e| e.contains("update both sites")));
        }
        // A request without an identity does not read.
        let request = r#"{"protocol":4,"code":"ABCDE-12345","name":"x"}"#;
        assert!(serde_json::from_str::<JoinRequest>(request).is_err());
        // The placeholder of a site named by hand is no identity.
        let joiner = Joiner {
            reached: None,
            name: "evil",
            name_is_default: false,
            address: NEW.into(),
            id: SiteId::provisional("evil"),
        };
        assert_eq!(
            add_site(&network(), site1(), joiner, &BTreeSet::new(), &none()),
            Err(JoinError::InvalidIdentity)
        );
    }

    #[test]
    fn a_site_joins_an_ipv6_network_with_its_ipv6_address() {
        let a: IpAddr = "2001:db8::a".parse().unwrap();
        let b: IpAddr = "2001:db8::b".parse().unwrap();
        let mut network = Network::new(VlanSet::from_range(10, 50));
        network.sites.push(Site {
            id: SiteId::from_bytes([0xa; 32]),
            ..Site::new("a", a)
        });
        let joiner = Joiner {
            reached: None,
            name: "b",
            name_is_default: false,
            address: b,
            id: SiteId::from_bytes([0xb; 32]),
        };
        let inviter = SiteId::from_bytes([0xa; 32]);
        let added = add_site(&network, inviter, joiner, &BTreeSet::new(), &none()).unwrap();
        assert_eq!(added.network.site(joiner.id).unwrap().address, b);
        // The rules are checked with an IPv6 address too.
        assert!(check_rules(&network, inviter, &none()).is_ok());
        // An IPv4 box cannot join it: its tunnel would mix the families.
        let v4 = Joiner {
            address: Ipv4Addr::new(10, 0, 0, 2).into(),
            ..joiner
        };
        assert!(matches!(
            add_site(&network, inviter, v4, &BTreeSet::new(), &none()),
            Err(JoinError::Invalid(e)) if e.contains("has the family of its address")
        ));
    }

    #[test]
    fn protocol_lines() {
        let reply = JoinReply::Error {
            message: "no".into(),
        };
        assert_eq!(
            serde_json::to_string(&reply).unwrap(),
            r#"{"error":{"message":"no"}}"#
        );
        assert_eq!(
            serde_json::to_string(&JoinReply::Busy).unwrap(),
            r#""busy""#
        );
        let retry = JoinReply::Retry {
            message: "later".into(),
        };
        assert_eq!(
            serde_json::to_string(&retry).unwrap(),
            r#"{"retry":{"message":"later"}}"#
        );
        // The version of the inviting site: none from one before it.
        let ok = r#"{"ok":{"site":"lab","via":"hq","network":"","version":"1.1.3"}}"#;
        let reply: JoinReply = serde_json::from_str(ok).unwrap();
        assert!(matches!(&reply, JoinReply::Ok { version: Some(v), .. } if v == "1.1.3"));
        assert_eq!(serde_json::to_string(&reply).unwrap(), ok);
        let older = r#"{"ok":{"site":"lab","via":"hq","network":""}}"#;
        let reply: JoinReply = serde_json::from_str(older).unwrap();
        assert!(matches!(reply, JoinReply::Ok { version: None, .. }));
    }

    #[test]
    fn a_proof_is_the_tag_both_sides_derive() {
        let inviter = crate::identity::Identity::from_secret([1; 32]);
        let joiner = crate::identity::Identity::from_secret([2; 32]);
        let nonce = [7u8; 16];
        let text = to_hex(&nonce);
        assert_eq!(from_hex(&text).as_deref(), Some(nonce.as_slice()));
        assert_eq!(from_hex("abc"), None);
        assert_eq!(from_hex("zz"), None);
        let tag = joiner
            .pair(&inviter.id())
            .unwrap()
            .sync_tag(&proof_parts(&nonce, "ABCDE-12345"));
        let keys = inviter.pair(&joiner.id()).unwrap();
        assert!(keys.sync_verify(&proof_parts(&nonce, "ABCDE-12345"), &tag));
        assert!(!keys.sync_verify(&proof_parts(&nonce, "OTHER-CODE1"), &tag));
        // Another box with the same claimed identity has no matching key.
        let other = crate::identity::Identity::from_secret([3; 32]);
        let forged = other
            .pair(&inviter.id())
            .unwrap()
            .sync_tag(&proof_parts(&nonce, "ABCDE-12345"));
        assert!(!keys.sync_verify(&proof_parts(&nonce, "ABCDE-12345"), &forged));
    }
}
