//! Who may change what.
//!
//! The tunnel between a client and its server belongs to the two of them:
//! the option `changes` of the client says who changes it, **only its
//! server**, **only the client** or **both**. That is what goes through the
//! tunnel: the client's VLANs and VLAN mappings, the VLANs of that tunnel,
//! its breakouts, its port forwards, whether it is online and whether it
//! runs through WireGuard; and the
//! option itself, for whoever may change the tunnel now (with "only the
//! client" its server has no say until the client gives it back). The
//! address of the client, its server (moving it, making it a server) and
//! whether it stays in the network are always for its server.
//!
//! "Its server" is always the other end of that tunnel: a client + server
//! is the server of its own clients, the sites above it have no say there.
//! A client changes nothing above it.
//!
//! A server has no such option: every server changes it, and the tunnels
//! between servers (their VLANs, their encryption).
//!
//! A client that may not change its own tunnel ("only the server") is
//! **restricted**: it does not change the VLANs of the network either.
//!
//! A site may always rename itself; its server may rename it too, a client
//! never renames its server. Its ports only the site itself changes.
//!
//! Every wanderland checks this when a change is made on it (TUI, CLI,
//! edited files), and a server again when it takes over the changes of a
//! client: those of the client and of the sites below it, which come
//! through it. The site that makes a change also signs each part it
//! changed ([`crate::signed`]); [`authorized`] tells whose signature counts
//! for a part, and every site checks it when it takes over a network, also
//! from a server.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::time::Duration;

use crate::config::{Breakouts, Changes, Network, Site, VlanMap, VlanSet};
use crate::identity::SiteId;
use crate::signed::{Unit, tunnel_content};
use crate::topology;

/// What goes through the tunnel of a client to its server: changed by whom
/// its option `changes` names (a server: by every server).
#[derive(Debug, PartialEq, Eq)]
struct Rules<'a> {
    vlans: Option<String>,
    online: bool,
    /// The tunnel runs through WireGuard.
    encrypted: bool,
    /// Only a client has the option.
    changes: Option<Changes>,
    maps: Vec<&'a VlanMap>,
    /// The local breakout bypasses the central firewall.
    breakout: &'a Breakouts,
    /// So do the port forwards.
    forward: &'a [crate::config::Forward],
}

fn rules<'a>(network: &'a Network, site: &'a Site) -> Rules<'a> {
    let mut maps: Vec<&VlanMap> = network.maps_of(site.id).collect();
    maps.sort_by_key(|m| (m.local, m.shared));
    Rules {
        vlans: site.vlans.as_ref().map(ToString::to_string),
        online: site.online,
        encrypted: site.encrypted,
        changes: site.uplink.map(|_| site.changes),
        maps,
        breakout: &site.breakout,
        forward: &site.forward,
    }
}

/// The server of `site` if it is a client: the other end of its tunnel.
pub fn server_of(network: &Network, site: &Site) -> Option<SiteId> {
    site.uplink.filter(|up| network.site(*up).is_some())
}

/// The server of `editor` if `editor` is restricted: a client that may not
/// change its own tunnel ("only the server").
pub fn restricted_by(network: &Network, editor: SiteId) -> Option<SiteId> {
    let site = network.site(editor)?;
    server_of(network, site).filter(|_| !site.changes.client())
}

/// True if `editor` may change the tunnel of `site` to its server (its
/// VLANs, mappings, breakouts, online state, the option `changes`); a
/// server: every server.
pub fn may_change(network: &Network, site: &Site, editor: SiteId) -> bool {
    match server_of(network, site) {
        Some(server) => {
            (editor == server && site.changes.server())
                || (editor == site.id && site.changes.client())
        }
        None => client_of(network, editor).is_none(),
    }
}

/// True if `editor` may change the address or the server of `site`, or
/// remove it: its server; a server every server.
pub fn may_manage(network: &Network, site: &Site, editor: SiteId) -> bool {
    match server_of(network, site) {
        Some(server) => editor == server,
        None => client_of(network, editor).is_none(),
    }
}

/// True if `editor` may remove `site` of `old` in `new`: whoever may manage
/// it ([`may_manage`]), and with a site that `new` removes too whoever may
/// remove that one: a server that removes another server (gone for good)
/// removes its clients with it, and theirs.
pub fn may_remove(old: &Network, new: &Network, site: &Site, editor: SiteId) -> bool {
    let server = client_of(old, editor).is_none();
    may_remove_by(old, new, site, |by| by.map_or(server, |by| by == editor))
}

/// [`may_remove`], where `manages` tells who may manage a site: by its
/// server, `None` for a server ([`may_manage`]).
fn may_remove_by(
    old: &Network,
    new: &Network,
    site: &Site,
    manages: impl Fn(Option<SiteId>) -> bool,
) -> bool {
    let mut at = site;
    for _ in 0..=old.sites.len() {
        let server = server_of(old, at);
        if manages(server) {
            return true;
        }
        match server
            .filter(|s| new.site(*s).is_none())
            .and_then(|s| old.site(s))
        {
            Some(server) => at = server,
            None => return false,
        }
    }
    false
}

/// The client of the tunnel between `a` and `b`, if one is the server of
/// the other.
fn client_in(network: &Network, a: SiteId, b: SiteId) -> Option<&Site> {
    [(a, b), (b, a)]
        .into_iter()
        .filter_map(|(c, s)| network.site(c).filter(|c| c.uplink == Some(s)))
        .next()
}

/// True if `editor` may change the VLANs of the tunnel between `a` and `b`:
/// between a client and its server as the client's option says, between
/// servers every server. A site that is not there yet is judged when it is
/// added.
pub fn may_change_tunnel(network: &Network, a: SiteId, b: SiteId, editor: SiteId) -> bool {
    if let Some(client) = client_in(network, a, b) {
        return may_change(network, client, editor);
    }
    [a, b].iter().any(|id| {
        network
            .site(*id)
            .is_none_or(|site| may_change(network, site, editor))
    })
}

/// True if `editor` may let the tunnel between `a` and `b` of `new` run
/// through WireGuard or in the clear: whoever may change it in `old`
/// ([`may_change_tunnel`]), and the server that makes one of them, its
/// client, a server: its tunnels to the servers are new.
pub fn may_encrypt(old: &Network, new: &Network, a: SiteId, b: SiteId, editor: SiteId) -> bool {
    may_change_tunnel(old, a, b, editor)
        || [a, b].into_iter().any(|id| {
            old.site(id)
                .is_some_and(|s| s.uplink.is_some() && may_manage(old, s, editor))
                && new.site(id).is_some_and(|s| s.uplink.is_none())
        })
}

/// Why `editor` may not change the VLANs of the tunnel between `a` and `b`;
/// only meaningful if it may not.
pub fn why_not_tunnel(network: &Network, a: SiteId, b: SiteId, editor: SiteId) -> String {
    why_not_pair(network, a, b, editor, "the VLANs")
}

/// Why `editor` may not change the encryption of the tunnel between `a`
/// and `b`; only meaningful if it may not ([`may_encrypt`]).
pub fn why_not_encrypt(network: &Network, a: SiteId, b: SiteId, editor: SiteId) -> String {
    why_not_pair(network, a, b, editor, "the encryption")
}

/// Why `editor` may not change `part` (`the VLANs`) of the tunnel between
/// `a` and `b`.
fn why_not_pair(network: &Network, a: SiteId, b: SiteId, editor: SiteId, part: &str) -> String {
    let me = network.label(editor);
    let what = format!(
        "{part} of the tunnel between \"{}\" and \"{}\"",
        network.label(a),
        network.label(b)
    );
    match client_in(network, a, b) {
        Some(client) => format!(
            "this site (\"{me}\") may not change {what}: it is changed by {}",
            managers(network, client)
        ),
        None => match client_of(network, editor) {
            Some(up) => format!(
                "this site (\"{me}\") is a client of \"{}\": it may only change its own tunnels, not {what}",
                network.label(up)
            ),
            None => format!("this site (\"{me}\") may not change {what}"),
        },
    }
}

/// True if `site` is `editor` or hangs (indirectly) off it.
fn itself_or_below(network: &Network, site: SiteId, editor: SiteId) -> bool {
    site == editor || topology::is_below(network, site, editor)
}

/// The site `editor` is a client of, if it is a client.
pub fn client_of(network: &Network, editor: SiteId) -> Option<SiteId> {
    network.site(editor)?.uplink
}

/// True if `editor` may change the VLANs of the network (`network.vlans`).
pub fn may_change_network_vlans(network: &Network, editor: SiteId) -> bool {
    restricted_by(network, editor).is_none()
}

/// Who changes the tunnel of `site`, for displays: `only its server "hq"`,
/// `only "office" itself`, `its server "hq" and "office" itself`; for a
/// server `every server`.
pub fn managers(network: &Network, site: &Site) -> String {
    let name = network.label(site.id);
    match server_of(network, site) {
        None => "every server".into(),
        Some(server) => {
            let server = network.label(server);
            match site.changes {
                Changes::Server => format!("only its server \"{server}\""),
                Changes::Client => format!("only \"{name}\" itself"),
                Changes::Both => format!("its server \"{server}\" and \"{name}\" itself"),
            }
        }
    }
}

/// Short form for tables: `server`, `client` or `both`; `-` for a server.
pub fn managed_label(network: &Network, site: &Site) -> String {
    match server_of(network, site) {
        None => "-".into(),
        Some(_) => site.changes.as_str().into(),
    }
}

/// Why `editor` may not `what` (e.g. `change`) the tunnel of `site`; only
/// meaningful if it may not.
pub fn why_not(network: &Network, site: &Site, editor: SiteId, what: &str) -> String {
    let name = network.label(site.id);
    let me = network.label(editor);
    if let Some(up) = client_of(network, editor)
        && !itself_or_below(network, site.id, editor)
    {
        return format!(
            "this site (\"{me}\") is a client of \"{}\": it may only change itself and the sites below it, not {what} site \"{name}\"",
            network.label(up)
        );
    }
    let Some(server) = server_of(network, site) else {
        return format!("this site (\"{me}\") may not {what} site \"{name}\": every server may");
    };
    let on = if site.changes.server() {
        server
    } else {
        site.id
    };
    format!(
        "this site (\"{me}\") may not {what} site \"{name}\": its VLANs, mappings, breakouts, port forwards and online state are changed by {} (Changes: {}); make the change on \"{}\"",
        managers(network, site),
        site.changes.label(),
        network.label(on)
    )
}

/// Why `editor` may not `what` (remove, move, readdress) `site`; only
/// meaningful if it may not ([`may_manage`]).
pub fn why_not_manage(network: &Network, site: &Site, editor: SiteId, what: &str) -> String {
    let name = network.label(site.id);
    let me = network.label(editor);
    match (server_of(network, site), client_of(network, editor)) {
        (Some(server), _) => format!(
            "this site (\"{me}\") may not {what} site \"{name}\": that is for its server \"{}\"",
            network.label(server)
        ),
        (None, Some(up)) => format!(
            "this site (\"{me}\") is a client of \"{}\": it may not {what} site \"{name}\"",
            network.label(up)
        ),
        (None, None) => format!("this site (\"{me}\") may not {what} site \"{name}\""),
    }
}

/// Why `editor` may not change the network's VLANs; empty if it may.
pub fn why_not_network(network: &Network, editor: SiteId) -> String {
    restricted_by(network, editor).map_or_else(String::new, |m| {
        format!(
            "this site (\"{}\") may not change the VLANs of the network: {}",
            network.label(editor),
            restricted_reason(&network.label(m))
        )
    })
}

fn restricted_reason(server: &str) -> String {
    format!(
        "only its server \"{server}\" changes its tunnel (Changes: only the server), and it does not change the VLANs of the network either; make the change on \"{server}\""
    )
}

/// True if `editor` may rename `site`: the site itself always, its server
/// too; so a client never renames its server.
pub fn may_rename(network: &Network, site: SiteId, editor: SiteId) -> bool {
    site == editor
        || network
            .site(site)
            .is_some_and(|s| server_of(network, s) == Some(editor))
}

/// Who may rename `site`, for displays: `"x" itself and its server "s"` or
/// `only "x" itself`.
pub fn renamers(network: &Network, site: &Site) -> String {
    let name = network.label(site.id);
    match server_of(network, site) {
        Some(s) => format!("\"{name}\" itself and its server \"{}\"", network.label(s)),
        None => format!("only \"{name}\" itself"),
    }
}

/// Why `editor` may not rename `site`; only meaningful if it may not.
pub fn why_not_rename(network: &Network, site: SiteId, editor: SiteId) -> String {
    let name = network.label(site);
    let me = network.label(editor);
    let who = network.site(site).map_or_else(
        || format!("only \"{name}\" itself"),
        |s| renamers(network, s),
    );
    if let Some(up) = client_of(network, editor)
        && network.site(site).is_some()
        && !itself_or_below(network, site, editor)
    {
        return format!(
            "this site (\"{me}\") is a client of \"{}\": it may only rename itself and the sites below it, not site \"{name}\" ({who} may)",
            network.label(up)
        );
    }
    format!("this site (\"{me}\") may not rename site \"{name}\": {who} may")
}

/// Checks that `editor` only changes what it may: the identities of sites
/// (a claim, a box that joined again), renames, the network's VLANs, and
/// every site of `old` whose rules differ in `new` (or that is gone).
/// `editor` may be given by its identity in `old` or in `new` (it claims its
/// own).
pub fn check_edit(old: &Network, new: &Network, editor: SiteId) -> Result<(), String> {
    check_by(old, new, &[editor], None)
}

/// [`check_edit`] for the changes a client passes on to its uplink: they
/// were made by the client `from` itself or by a site below it, so a change
/// passes if one of them may make it. A client only changes itself and the
/// sites below it, so this never reaches beyond them; each site on the way
/// already checked the changes of the sites below it. The VLANs of the
/// network (the default of every site) only `from` decides with its own
/// rights; sites new below it bring their own ports.
pub fn check_relayed(old: &Network, new: &Network, from: SiteId) -> Result<(), String> {
    let mut editors = vec![from];
    editors.extend(topology::below(old, from));
    check_by(old, new, &editors, Some(from))
}

/// The sites one of which made a change: the client that passed it on and
/// every site below it, as many as the client likes. So what one of them may
/// do is looked up here, not asked of each of them.
struct Editors {
    /// The site that made the change or passed it on.
    first: SiteId,
    all: HashSet<SiteId>,
    /// One that is no client of the network, if there is one: every server
    /// may do the same.
    server: Option<SiteId>,
}

impl Editors {
    /// `sites` as the editors of `network`, the first made the change or
    /// passed it on.
    fn new(network: &Network, sites: &[SiteId]) -> Option<Self> {
        Some(Self {
            first: *sites.first()?,
            all: sites.iter().copied().collect(),
            server: sites
                .iter()
                .copied()
                .find(|e| client_of(network, *e).is_none()),
        })
    }

    /// True if `site` is one of them.
    fn has(&self, site: SiteId) -> bool {
        self.all.contains(&site)
    }

    /// The editor an error about `site` is told for: the site itself if it
    /// is one of them, otherwise the first (the site that made or passed on
    /// the change).
    fn speaker(&self, site: SiteId) -> SiteId {
        if self.has(site) { site } else { self.first }
    }

    /// Those of them that decide whether one may change something of `sites`
    /// in `network`: the sites themselves, their servers and a server may do
    /// what others may not, and none of the others more than the first.
    fn deciding(&self, network: &Network, sites: &[SiteId]) -> Vec<SiteId> {
        let mut out = vec![self.first];
        out.extend(self.server);
        for site in sites {
            let up = network.site(*site).and_then(|s| s.uplink);
            out.extend(
                [Some(*site), up]
                    .into_iter()
                    .flatten()
                    .filter(|e| self.has(*e)),
            );
        }
        out
    }

    /// True if one of them may rename `site` ([`may_rename`]).
    fn may_rename(&self, network: &Network, site: SiteId) -> bool {
        self.deciding(network, &[site])
            .into_iter()
            .any(|e| may_rename(network, site, e))
    }

    /// True if one of them may remove `site` of `old` in `new`
    /// ([`may_remove`]).
    fn may_remove(&self, old: &Network, new: &Network, site: &Site) -> bool {
        may_remove_by(old, new, site, |server| match server {
            Some(server) => self.has(server),
            None => self.server.is_some(),
        })
    }
}

/// [`check_edit`] for changes made by one of `editors` (the first made or
/// passed them on); `relayed` names the client that passed them on.
fn check_by(
    old: &Network,
    new: &Network,
    editors: &[SiteId],
    relayed: Option<SiteId>,
) -> Result<(), String> {
    // The identities first: the rest compares the network with the new
    // identities, the changed references to such a site are no changes.
    let (base, rekeys) = crate::rename::rekeyed(old, new);
    let Some(before) = Editors::new(old, editors) else {
        return Ok(());
    };
    check_rekeys(old, new, &rekeys, &before)?;
    let now = |e: SiteId| {
        rekeys
            .iter()
            .find(|(from, _)| *from == e)
            .map_or(e, |(_, to)| *to)
    };
    let editors: Vec<SiteId> = editors.iter().map(|e| now(*e)).collect();
    let Some(editors) = Editors::new(&base, &editors) else {
        return Ok(());
    };
    let relayed = relayed.map(now);
    let renamed = crate::rename::renames(&base, new);
    for (id, _, _) in &renamed {
        if !editors.may_rename(&base, *id) {
            return Err(why_not_rename(&base, *id, editors.speaker(*id)));
        }
    }
    // A rename is no change of the rules.
    let mut base = base;
    for (id, _, to) in &renamed {
        if let Some(site) = base.site_mut(*id) {
            site.name.clone_from(to);
        }
    }
    check_changes(&base, new, &editors, relayed)
}

/// What a site may not do to another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Denied {
    Remove,
    Move,
    Change,
    ChangeOwnVlans,
}

/// What `editor` may not do to `site` (as it is in `old`) in `new`, if
/// anything.
fn denied(old: &Network, new: &Network, site: &Site, editor: SiteId) -> Option<Denied> {
    let Some(now) = new.site(site.id) else {
        return (!may_remove(old, new, site, editor)).then_some(Denied::Remove);
    };
    // Where it is: for its server.
    if (now.address, now.uplink) != (site.address, site.uplink) && !may_manage(old, site, editor) {
        return Some(Denied::Move);
    }
    // Its second address, for its own clients: itself too.
    if now.second_address != site.second_address
        && editor != site.id
        && !may_manage(old, site, editor)
    {
        return Some(Denied::Move);
    }
    let (before, mut after) = (rules(old, site), rules(new, now));
    // Made a server by its server: the option `changes`, the encryption,
    // the breakout and the port forwards of a client go with that.
    if site.uplink.is_some() && now.uplink.is_none() && may_manage(old, site, editor) {
        after.changes = before.changes;
        after.encrypted = before.encrypted;
        if now.breakout.is_empty() {
            after.breakout = before.breakout;
        }
        if now.forward.is_empty() {
            after.forward = before.forward;
        }
    }
    if after != before && !may_change(old, site, editor) {
        return Some(Denied::Change);
    }
    // Its own VLANs: the site itself, or whoever may change its tunnel.
    if now.own_vlans != site.own_vlans && editor != site.id && !may_change(old, site, editor) {
        return Some(Denied::ChangeOwnVlans);
    }
    None
}

/// Checks that one of `editors` may do to `site` (as it is in `old`) what
/// `new` does to it.
fn check_site(old: &Network, new: &Network, site: &Site, editors: &Editors) -> Result<(), String> {
    let allowed = if new.site(site.id).is_none() {
        editors.may_remove(old, new, site)
    } else {
        editors
            .deciding(old, &[site.id])
            .into_iter()
            .any(|e| denied(old, new, site, e).is_none())
    };
    if allowed {
        return Ok(());
    }
    let editor = editors.speaker(site.id);
    Err(match denied(old, new, site, editor) {
        None => return Ok(()),
        Some(Denied::Remove) => why_not_manage(old, site, editor, "remove"),
        Some(Denied::Move) => {
            why_not_manage(old, site, editor, "change the address or the server of")
        }
        Some(Denied::Change) => why_not(old, site, editor, "change"),
        Some(Denied::ChangeOwnVlans) => why_not(old, site, editor, "change the own VLANs of"),
    })
}

/// [`check_edit`] for two networks with the same sites and names.
fn check_changes(
    old: &Network,
    new: &Network,
    editors: &Editors,
    relayed: Option<SiteId>,
) -> Result<(), String> {
    let first = editors.first;
    // The default of every site: by the rights of the site that made or
    // passed on the change (a released site below a restricted one does
    // not open them).
    if old.vlans != new.vlans && !may_change_network_vlans(old, first) {
        return Err(why_not_network(old, first));
    }
    // The settings of `[network]` would change those of every other site
    // (where it has none of its own): each site sets its own.
    if !same_settings(old, new) {
        return Err(
            "the ports, the commit timeout, the path MTU check and the MSS are set per site, each on itself (`wanderlan settings`, or Settings in the terminal UI); the values of [network] are only the defaults"
                .to_string(),
        );
    }
    // The ports of a site: only the site itself; a site new below the
    // client that passes the change on brings its own.
    let relayed_below = relayed.map_or_else(HashSet::new, |r| topology::below_any(new, &[r]));
    for site in &new.sites {
        let before = old.site(site.id).map(|s| s.ports).unwrap_or_default();
        let brought = old.site(site.id).is_none()
            && relayed != Some(site.id)
            && relayed_below.contains(&site.id);
        if site.ports != before && !editors.has(site.id) && !brought {
            return Err(format!(
                "only \"{}\" itself may change its ports (`wanderlan settings` there)",
                new.label(site.id)
            ));
        }
    }
    check_server_maps(old, new)?;
    for site in &old.sites {
        check_site(old, new, site, editors)?;
    }
    // The VLANs of a tunnel: whoever may change one of its two sites.
    let pairs: BTreeSet<[SiteId; 2]> = old
        .tunnels
        .iter()
        .chain(new.tunnels.iter())
        .map(|t| t.sites)
        .collect();
    // A site removed (they may: that is checked above) takes its tunnels
    // with it.
    let removed = |[a, b]: [SiteId; 2]| {
        [a, b]
            .into_iter()
            .any(|id| new.site(id).is_none() && old.site(id).is_some())
    };
    let (limits_old, limits_new) = (limits(old), limits(new));
    for pair @ [a, b] in pairs {
        if limits_old.get(&pair) != limits_new.get(&pair)
            && !removed(pair)
            && !editors
                .deciding(old, &pair)
                .into_iter()
                .any(|e| may_change_tunnel(old, a, b, e))
        {
            return Err(why_not_tunnel(old, a, b, first));
        }
    }
    // The encryption of a tunnel between servers: the same, and a server
    // that makes its client a server sets it for the new tunnels.
    let pairs: BTreeSet<[SiteId; 2]> = old
        .encrypted
        .iter()
        .chain(new.encrypted.iter())
        .copied()
        .collect();
    let encrypted = |n: &Network| n.encrypted.iter().copied().collect::<HashSet<_>>();
    let (encrypted_old, encrypted_new) = (encrypted(old), encrypted(new));
    for pair @ [a, b] in pairs {
        if encrypted_old.contains(&pair) != encrypted_new.contains(&pair)
            && !removed(pair)
            && !editors
                .deciding(old, &pair)
                .into_iter()
                .any(|e| may_encrypt(old, new, a, b, e))
        {
            return Err(why_not_encrypt(old, a, b, first));
        }
    }
    // A site below a client stays below it: only that client tells it where
    // it went, and it would no longer know it.
    if let Some((site, up)) = topology::stranded(old, new) {
        let (site, up) = (old.label(site), old.label(up));
        return Err(format!(
            "site \"{site}\" hangs off \"{up}\", a client: elsewhere \"{up}\" would no longer know it and could not tell it where it went. Move it below \"{up}\", make \"{up}\" a server first, or let \"{site}\" join again through its new server (`wanderlan reset` there, then `wanderlan join` with an invitation of that site)"
        ));
    }
    // A client only adds sites below it (its clients, theirs, ...).
    let editors_below = if editors.server.is_none() {
        let all: Vec<SiteId> = editors.all.iter().copied().collect();
        topology::below_any(new, &all)
    } else {
        HashSet::new()
    };
    for added in new.sites.iter().filter(|s| old.site(s.id).is_none()) {
        let fits = editors.server.is_some() || editors_below.contains(&added.id);
        if !fits && let Some(up) = client_of(old, first) {
            return Err(format!(
                "this site (\"{}\") is a client of \"{}\": it may only add clients below it (its own and theirs), not \"{}\"",
                old.label(first),
                old.label(up),
                new.label(added.id)
            ));
        }
    }
    Ok(())
}

/// The VLAN limits of the tunnels, by the two sites.
fn limits(network: &Network) -> HashMap<[SiteId; 2], &VlanSet> {
    let mut out = HashMap::new();
    for tunnel in &network.tunnels {
        out.entry(tunnel.sites).or_insert(&tunnel.vlans);
    }
    out
}

/// The settings of `[network]` besides its VLANs: nobody changes them (each
/// site sets its own).
fn settings(n: &Network) -> (u16, Option<u16>, Duration, Duration, Option<u16>) {
    (
        n.control_port,
        n.tunnel_port,
        n.commit_timeout,
        n.mtu_probe_interval,
        n.mss,
    )
}

/// True if `old` and `new` have the same settings of `[network]` besides
/// its VLANs (which nobody changes).
pub fn same_settings(old: &Network, new: &Network) -> bool {
    settings(old) == settings(new)
}

/// True if `signer` may sign `unit` as it is in `new` ([`crate::signed`]):
/// the rules above, judged by the sites and rights in `old`, cut along the
/// units.
///
/// * The VLANs of the network: a site that is not restricted, nor any client
///   on its way up (the change travels through them); the other settings of
///   `[network]` nobody.
/// * A site's address and server, and its removal: its server; a server
///   every server. Its second address: itself too.
/// * A site that is added, with all its parts: a server, or a site it hangs
///   off (indirectly).
/// * Its name: itself and its server. Its ports: itself. Its own VLANs:
///   itself and whoever changes its tunnel.
/// * Its tunnel (VLANs, mappings, breakouts, port forwards, online,
///   encryption, `changes`): as the option `changes` says; a server: every
///   server. Its server makes it a server with the option, the encryption,
///   the breakout and the port forwards of before.
/// * The VLANs of a single tunnel: as [`may_change_tunnel`] says; the
///   encryption of a tunnel between servers as [`may_encrypt`] says.
/// * Its identity: see [`may_rekey`].
pub fn authorized(old: &Network, new: &Network, unit: &Unit, signer: SiteId) -> bool {
    if signer.is_provisional() {
        return false;
    }
    let known = old.site(signer).is_some() || new.site(signer).is_some();
    match *unit {
        Unit::Network => {
            old.site(signer).is_some()
                && may_change_network_vlans_from(old, signer)
                && same_settings(old, new)
        }
        Unit::Site(id) => match (old.site(id), new.site(id)) {
            (Some(site), Some(_)) => may_manage(old, site, signer),
            (Some(site), None) => may_remove(old, new, site, signer),
            (None, Some(_)) => adds(old, new, id, signer),
            (None, None) => false,
        },
        Unit::Name(id) => match old.site(id) {
            Some(_) => may_rename(old, id, signer),
            None => adds(old, new, id, signer),
        },
        Unit::Ports(id) => signer == id || (old.site(id).is_none() && adds(old, new, id, signer)),
        Unit::SecondAddress(id) => match old.site(id) {
            Some(site) => signer == id || may_manage(old, site, signer),
            None => adds(old, new, id, signer),
        },
        Unit::Tunnel(id) => match (old.site(id), new.site(id)) {
            (Some(site), Some(now)) => {
                may_change(old, site, signer) || promoted(old, new, site, now, signer)
            }
            (Some(site), None) => may_remove(old, new, site, signer),
            (None, _) => adds(old, new, id, signer),
        },
        Unit::OwnVlans(id) => {
            signer == id
                || match old.site(id) {
                    Some(site) => may_change(old, site, signer),
                    None => adds(old, new, id, signer),
                }
        }
        Unit::Limit([a, b]) => known && may_change_tunnel(old, a, b, signer),
        Unit::Encrypted([a, b]) => known && may_encrypt(old, new, a, b, signer),
        Unit::Identity(from, to) => may_rekey(old, from, to, signer),
    }
}

/// True if `signer` may add the site `id` of `new`: a server (here or
/// there), or a site it hangs off.
fn adds(old: &Network, new: &Network, id: SiteId, signer: SiteId) -> bool {
    let server = |n: &Network| n.site(signer).is_some_and(|s| s.uplink.is_none());
    server(old) || server(new) || topology::is_below(new, id, signer)
}

/// The client `site` of `old`, made a server in `new` by its server: the
/// option `changes`, the encryption, the breakout and the port forwards of a
/// client go with that (as in [`check_edit`]).
fn promoted(old: &Network, new: &Network, site: &Site, now: &Site, signer: SiteId) -> bool {
    if site.uplink.is_none() || now.uplink.is_some() || !may_manage(old, site, signer) {
        return false;
    }
    let mut kept = now.clone();
    kept.uplink = site.uplink;
    kept.changes = site.changes;
    kept.encrypted = site.encrypted;
    if kept.breakout.is_empty() {
        kept.breakout.clone_from(&site.breakout);
    }
    if kept.forward.is_empty() {
        kept.forward.clone_from(&site.forward);
    }
    tunnel_content(new, &kept) == tunnel_content(old, site)
}

/// [`may_change_network_vlans`] for a change that travels up from `signer`:
/// no client on its way may be restricted either.
fn may_change_network_vlans_from(network: &Network, signer: SiteId) -> bool {
    let mut at = signer;
    for _ in 0..=network.sites.len() {
        if !may_change_network_vlans(network, at) {
            return false;
        }
        match client_of(network, at) {
            Some(up) => at = up,
            None => return true,
        }
    }
    false
}

/// True if `signer` may give the site `from` of `old` the identity `to`
/// (see [`check_rekeys`]): a site of an older version claims its own (or
/// its server passes the claim on), and is renamed by whoever may rename
/// it. Another identity for a site with one: from its old key, or with a
/// join, for a client from its server, for a server from another server
/// (it joins again through that one); the new key consents to it
/// ([`crate::signed::Record::consented`]). Nobody removes an identity.
pub fn may_rekey(old: &Network, from: SiteId, to: SiteId, signer: SiteId) -> bool {
    let Some(site) = old.site(from) else {
        return false;
    };
    if signer.is_provisional() {
        return false;
    }
    let its_server = site.uplink == Some(signer);
    match (site.has_identity(), !to.is_provisional()) {
        (false, false) => may_rename(old, from, signer),
        (false, true) => signer == to || its_server,
        (true, true) => {
            signer == from
                || match site.uplink {
                    Some(_) => its_server,
                    None => old.site(signer).is_some_and(|s| s.uplink.is_none()),
                }
        }
        (true, false) => false,
    }
}

/// A VLAN mapping is for the trunk of a client, the end of its tunnel to its
/// server; a server has the VLANs of the network. A new or changed one at a
/// server is refused. One there already stays until it is removed (see the
/// warning of the validation): of an earlier version, or of a client made a
/// server (the switch there still uses that VLAN ID).
fn check_server_maps(old: &Network, new: &Network) -> Result<(), String> {
    let server = |id: SiteId| new.site(id).is_some_and(topology::is_server);
    match new
        .maps
        .iter()
        .find(|m| server(m.site) && !old.maps.contains(m))
    {
        Some(map) => Err(format!(
            "site \"{}\" is a server: VLAN mappings are only on the trunk of a client (the end of its tunnel to its server)",
            new.label(map.site)
        )),
        None => Ok(()),
    }
}

/// The sites that get another identity ([`crate::rename::rekeys`]): a site
/// claims its own once (a site of an older version that had none, a site
/// added by hand), and its server takes the claim with its view
/// ([`check_relayed`]); no edit gives another site a key (the daemon takes
/// the claim of a site added by hand once a user confirmed its key).
/// Another identity for a site with one comes only with a join, decided by
/// the site that invited it; when that is a client, its server gets the
/// change from it. Nobody removes an identity. A site of an older version
/// renamed is a rename.
fn check_rekeys(
    old: &Network,
    new: &Network,
    rekeys: &[(SiteId, SiteId)],
    editors: &Editors,
) -> Result<(), String> {
    for (from, to) in rekeys {
        let (Some(site), Some(now)) = (old.site(*from), new.site(*to)) else {
            continue;
        };
        let its_server = site.uplink.is_some_and(|up| editors.has(up));
        let itself = editors.has(*from) || editors.has(*to);
        let allowed = match (site.has_identity(), now.has_identity()) {
            (false, false) => editors.may_rename(old, *from) || editors.has(*to),
            (false, true) => itself,
            (true, true) => its_server,
            (true, false) => false,
        };
        if allowed {
            continue;
        }
        let speaker = editors.speaker(*from);
        return Err(if !site.has_identity() && !now.has_identity() {
            why_not_rename(old, *from, speaker)
        } else if !site.has_identity() {
            let name = old.label(*from);
            format!(
                "site \"{name}\" has no confirmed identity: no edit gives it a key; a user confirms the one of its box (`wanderlan status` there shows it): `wanderlan online {name} --identity <key>`"
            )
        } else {
            let speaker = old.label(speaker);
            format!(
                "this site (\"{speaker}\") may not change the identity of site \"{}\": it changes only when that box joins again with an invitation (`wanderlan reset` there, then `wanderlan join`)",
                old.label(*from)
            )
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;
    use crate::config::{LocalVid, VlanSet};

    fn id(name: &str) -> SiteId {
        SiteId::provisional(name)
    }

    /// A site; with `server` a client of it whose tunnel `changes` decides.
    fn site(name: &str, last: u8, server: Option<&str>, changes: Changes) -> Site {
        Site {
            uplink: server.map(id),
            changes,
            ..Site::new(name, Ipv4Addr::new(10, 0, 0, last))
        }
    }

    /// Servers a and b; c and d clients of a: c changed only by a, d by
    /// both.
    fn network() -> Network {
        let mut network = Network::new(VlanSet::all());
        network.sites = vec![
            site("a", 1, None, Changes::Both),
            site("b", 2, None, Changes::Both),
            site("c", 3, Some("a"), Changes::Server),
            site("d", 4, Some("a"), Changes::Both),
        ];
        network
    }

    #[test]
    fn a_server_passes_on_what_its_client_changed_itself() {
        // c moved its own control port; a took it over. Put together with
        // a change of another server, a's side holds it.
        let old = network();
        let mut new = old.clone();
        new.sites[2].ports.control = Some(52841);
        let err = check_edit(&old, &new, id("a")).unwrap_err();
        assert!(err.contains("only \"c\" itself"), "{err}");
        assert!(check_relayed(&old, &new, id("a")).is_ok());
        // Not a change of another server's client.
        assert!(check_relayed(&old, &new, id("b")).is_err());
    }

    #[test]
    fn a_server_takes_no_new_vlan_mapping() {
        let map = |site: &str| VlanMap {
            site: id(site),
            local: LocalVid::Vid(130),
            shared: 30,
        };
        let old = network();
        let mut new = old.clone();
        new.maps.push(map("a"));
        let err = check_edit(&old, &new, id("a")).unwrap_err();
        assert!(err.contains("site \"a\" is a server"), "{err}");
        // A client: fine. Made a server, it keeps them (they warn), but
        // takes no new one.
        let mut client = old.clone();
        client.maps.push(map("c"));
        assert!(check_edit(&old, &client, id("a")).is_ok());
        let mut server = client.clone();
        server.sites[2].uplink = None;
        assert!(check_edit(&client, &server, id("a")).is_ok());
        let mut more = server.clone();
        more.maps[0].local = LocalVid::Native;
        assert!(check_edit(&server, &more, id("a")).is_err());
        // One of an earlier version stays until it is removed.
        let mut other = new.clone();
        other.sites[1].online = false;
        assert!(check_edit(&new, &other, id("a")).is_ok());
        assert!(check_edit(&new, &old, id("a")).is_ok());
    }

    #[test]
    fn the_option_says_who_changes_the_tunnel_of_a_client() {
        let old = network();
        // Only the server.
        let mut new = old.clone();
        new.sites[2].vlans = Some(VlanSet::from_range(10, 20));
        assert!(check_edit(&old, &new, id("a")).is_ok());
        let err = check_edit(&old, &new, id("c")).unwrap_err();
        assert!(err.contains("only its server \"a\""), "{err}");
        let err = check_edit(&old, &new, id("b")).unwrap_err();
        assert!(err.contains("may not change site \"c\""), "{err}");
        // Its port forwards go with its tunnel.
        let mut new = old.clone();
        new.sites[2].forward.push(crate::forward::Forward::new(
            10,
            crate::forward::Proto::Tcp,
            crate::forward::PortRange::single(443),
            "10.10.0.5".parse().unwrap(),
        ));
        assert!(check_edit(&old, &new, id("a")).is_ok());
        let err = check_edit(&old, &new, id("c")).unwrap_err();
        assert!(err.contains("only its server \"a\""), "{err}");
        // Both.
        let mut new = old.clone();
        new.sites[3].online = false;
        new.maps.push(VlanMap {
            site: id("d"),
            local: LocalVid::Native,
            shared: 20,
        });
        assert!(check_edit(&old, &new, id("a")).is_ok());
        assert!(check_edit(&old, &new, id("d")).is_ok());
        assert!(check_edit(&old, &new, id("b")).is_err(), "not its server");
        // Only the client: its server has no say, not even about the
        // option, until the client gives it back.
        let mut own = old.clone();
        own.sites[2].changes = Changes::Client;
        assert_eq!(restricted_by(&own, id("c")), None);
        let mut new = own.clone();
        new.sites[2].online = false;
        assert!(check_edit(&own, &new, id("c")).is_ok());
        assert!(check_edit(&own, &new, id("a")).is_err());
        let mut back = own.clone();
        back.sites[2].changes = Changes::Server;
        assert!(check_edit(&own, &back, id("a")).is_err());
        assert!(check_edit(&own, &back, id("c")).is_ok());
        // Its address, its server and whether it stays: its server.
        for change in [
            |s: &mut Site| s.address = Ipv4Addr::new(10, 0, 0, 9).into(),
            |s: &mut Site| s.uplink = Some(id("b")),
        ] {
            let mut new = own.clone();
            change(&mut new.sites[2]);
            let err = check_edit(&own, &new, id("c")).unwrap_err();
            assert!(err.contains("that is for its server \"a\""), "{err}");
            assert!(check_edit(&own, &new, id("a")).is_ok());
        }
        let mut gone = own.clone();
        gone.sites.retain(|s| s.name != "c");
        assert!(check_edit(&own, &gone, id("a")).is_ok());
        let err = check_edit(&own, &gone, id("b")).unwrap_err();
        assert!(err.contains("may not remove"), "{err}");
        // Also with a limit on its tunnel (it goes with it).
        let mut limited = own.clone();
        limited.set_tunnel_limit(id("a"), id("c"), Some(VlanSet::from_range(10, 20)));
        let mut gone = limited.clone();
        gone.sites.retain(|s| s.name != "c");
        gone.set_tunnel_limit(id("a"), id("c"), None);
        assert!(check_edit(&limited, &gone, id("a")).is_ok());
        // Made a server by its server: the option goes with it.
        let mut promoted = own.clone();
        promoted.sites[2].uplink = None;
        promoted.sites[2].changes = Changes::default();
        assert!(check_edit(&own, &promoted, id("a")).is_ok());
        assert!(check_edit(&own, &promoted, id("c")).is_err());
        // A server: every server, no client.
        let mut new = old.clone();
        new.sites[1].vlans = Some(VlanSet::from_range(30, 30));
        assert!(check_edit(&old, &new, id("a")).is_ok());
        assert!(check_edit(&old, &new, id("b")).is_ok());
        let err = check_edit(&old, &new, id("d")).unwrap_err();
        assert!(err.contains("is a client of \"a\""), "{err}");
    }

    #[test]
    fn a_site_sets_its_own_ports_and_no_one_the_network_settings() {
        let old = network();
        let mut new = old.clone();
        new.sites[1].ports.control = Some(52821);
        assert!(check_edit(&old, &new, id("b")).is_ok());
        let err = check_edit(&old, &new, id("a")).unwrap_err();
        assert!(err.contains("only \"b\" itself"), "{err}");
        let mut new = old.clone();
        new.control_port = 52821;
        assert!(check_edit(&old, &new, id("a")).is_err());
        let mut new = old.clone();
        new.mss = Some(1300);
        assert!(check_edit(&old, &new, id("a")).is_err());
    }

    #[test]
    fn a_restricted_site_changes_no_vlan_rules() {
        let old = network();
        assert_eq!(restricted_by(&old, id("c")), Some(id("a")));
        assert_eq!(restricted_by(&old, id("d")), None, "both");
        assert_eq!(restricted_by(&old, id("a")), None);
        // The network's VLANs.
        let mut new = old.clone();
        new.vlans = VlanSet::from_range(10, 50);
        let err = check_edit(&old, &new, id("c")).unwrap_err();
        assert!(err.contains("only its server \"a\""), "{err}");
        assert!(check_edit(&old, &new, id("d")).is_ok());
        // Its server.
        let mut new = old.clone();
        new.sites[0].vlans = Some(VlanSet::from_range(10, 20));
        assert!(check_edit(&old, &new, id("c")).is_err());
        // Its own ports and its own VLANs (towards its own clients) are its
        // own business.
        let mut new = old.clone();
        new.sites[2].ports.tunnel = Some(52833);
        new.sites[2].own_vlans = Some(VlanSet::from_range(60, 60));
        assert!(check_edit(&old, &new, id("c")).is_ok());
        let mut own = old.clone();
        own.sites[2].own_vlans = Some(VlanSet::from_range(60, 60));
        assert!(check_edit(&old, &own, id("a")).is_ok(), "its server");
        let err = check_edit(&old, &own, id("b")).unwrap_err();
        assert!(
            err.contains("may not change the own VLANs of site \"c\""),
            "{err}"
        );
    }

    #[test]
    fn labels_and_messages() {
        let m = network();
        assert_eq!(managed_label(&m, &m.sites[0]), "-");
        assert_eq!(managed_label(&m, &m.sites[2]), "server");
        assert_eq!(managed_label(&m, &m.sites[3]), "both");
        assert_eq!(
            managers(&m, &m.sites[3]),
            "its server \"a\" and \"d\" itself"
        );
        assert!(why_not(&m, &m.sites[2], id("b"), "change").contains("make the change on \"a\""));
        assert!(may_change_network_vlans(&m, id("b")));
        assert!(!may_change_network_vlans(&m, id("c")));
    }

    #[test]
    fn a_client_changes_only_itself_and_its_own_clients() {
        let mut old = network();
        // e is a client of d (only d changes it).
        old.sites.push(site("e", 5, Some("d"), Changes::Server));
        let mut new = old.clone();
        new.sites[3].online = false;
        new.sites[4].online = false;
        assert!(
            check_edit(&old, &new, id("d")).is_ok(),
            "itself and its client"
        );
        let mut e = old.clone();
        e.sites[4].online = false;
        assert!(check_edit(&old, &e, id("a")).is_err(), "not e's server");
        // g hangs off e: e is its server, not d.
        let mut deep = old.clone();
        deep.sites.push(site("g", 7, Some("e"), Changes::Server));
        let mut changed = deep.clone();
        changed.sites[5].online = false;
        assert!(check_edit(&deep, &changed, id("e")).is_ok());
        assert!(check_edit(&deep, &changed, id("d")).is_err());
        // Up from e to d: e would no longer know it.
        let mut moved = deep.clone();
        moved.sites[5].uplink = Some(id("d"));
        let err = check_edit(&deep, &moved, id("e")).unwrap_err();
        assert!(err.contains("hangs off \"e\", a client"), "{err}");
        // With e a server, e knows where g went, but d would lose e; with
        // d a server too, nobody is lost.
        moved.sites[4].uplink = None;
        assert_eq!(topology::stranded(&deep, &moved), Some((id("e"), id("d"))));
        moved.sites[3].uplink = None;
        assert_eq!(topology::stranded(&deep, &moved), None);
        let mut server = old.clone();
        server.sites[1].online = false;
        let err = check_edit(&old, &server, id("d")).unwrap_err();
        assert!(err.contains("is a client of \"a\""), "{err}");
        let mut added = old.clone();
        added.sites.push(site("f", 6, None, Changes::Both));
        assert!(
            check_edit(&old, &added, id("d"))
                .unwrap_err()
                .contains("only add clients")
        );
        added.sites[5].uplink = Some(id("d"));
        assert!(check_edit(&old, &added, id("d")).is_ok());
        added.sites[5].uplink = Some(id("e"));
        assert!(
            check_edit(&old, &added, id("d")).is_ok(),
            "below its client"
        );
    }

    #[test]
    fn a_tunnel_is_changed_as_the_option_of_its_client_says() {
        let old = network();
        let mut new = old.clone();
        new.set_tunnel_limit(id("a"), id("c"), Some(VlanSet::from_range(10, 20)));
        assert!(check_edit(&old, &new, id("a")).is_ok(), "its server");
        let err = check_edit(&old, &new, id("c")).unwrap_err();
        assert!(
            err.contains("may not change the VLANs of the tunnel between \"a\" and \"c\""),
            "{err}"
        );
        assert!(err.contains("only its server \"a\""), "{err}");
        assert!(check_edit(&old, &new, id("b")).is_err());
        let mut own = old.clone();
        own.set_tunnel_limit(id("a"), id("d"), Some(VlanSet::new()));
        assert!(check_edit(&old, &own, id("d")).is_ok(), "both");
        // Between servers: every server.
        let mut servers = old.clone();
        servers.set_tunnel_limit(id("a"), id("b"), Some(VlanSet::from_range(10, 20)));
        assert!(check_edit(&old, &servers, id("a")).is_ok());
        assert!(check_edit(&old, &servers, id("b")).is_ok());
        assert!(check_edit(&old, &servers, id("d")).is_err());
        // Its encryption likewise: at the client as its option says,
        // between servers by every server.
        let mut client = old.clone();
        client.set_tunnel_encrypted(id("c"), id("a"), true);
        assert!(check_edit(&old, &client, id("a")).is_ok());
        let err = check_edit(&old, &client, id("c")).unwrap_err();
        assert!(err.contains("only its server \"a\""), "{err}");
        let mut servers = old.clone();
        servers.set_tunnel_encrypted(id("b"), id("a"), true);
        assert!(check_edit(&old, &servers, id("b")).is_ok());
        let err = check_edit(&old, &servers, id("d")).unwrap_err();
        assert!(
            err.contains(
                "is a client of \"a\": it may only change its own tunnels, not the encryption"
            ),
            "{err}"
        );
        // Made a server by its server, encrypted with the other servers
        // (c changes its tunnel only by a: the tunnel to a is new all the
        // same).
        let mut own = old.clone();
        own.sites[2].changes = Changes::Client;
        own.sites[2].encrypted = true;
        let mut promoted = own.clone();
        promoted.make_server(id("c"), true);
        promoted.sites[2].changes = Changes::default();
        assert_eq!(promoted.encrypted.len(), 2);
        assert!(check_edit(&own, &promoted, id("a")).is_ok());
        assert!(check_edit(&own, &promoted, id("b")).is_err());
    }

    #[test]
    fn a_site_renames_itself_its_server_renames_it_a_client_never_its_server() {
        let mut old = network();
        // c (restricted) has a client e of its own.
        old.sites.push(site("e", 5, Some("c"), Changes::Server));
        let mut renamed = old.clone();
        renamed.rename_site(id("c"), "c2");
        assert!(
            check_edit(&old, &renamed, id("c")).is_ok(),
            "its name is its own, also when restricted"
        );
        assert!(check_edit(&old, &renamed, id("a")).is_ok(), "its server");
        let err = check_edit(&old, &renamed, id("b")).unwrap_err();
        assert!(
            err.contains("\"c\" itself and its server \"a\" may"),
            "{err}"
        );
        let mut client = old.clone();
        client.rename_site(id("e"), "e2");
        assert!(check_edit(&old, &client, id("c")).is_ok());
        // A server: only itself.
        let mut server = old.clone();
        server.rename_site(id("b"), "b2");
        assert!(check_edit(&old, &server, id("b")).is_ok());
        let err = check_edit(&old, &server, id("a")).unwrap_err();
        assert!(err.contains("only \"b\" itself may"), "{err}");
        // A client never renames its server.
        let mut up = old.clone();
        up.rename_site(id("a"), "a2");
        let err = check_edit(&old, &up, id("c")).unwrap_err();
        assert!(err.contains("is a client of \"a\""), "{err}");
        // A rename and another change of the site at once: the change is
        // judged as always.
        let mut both = old.clone();
        both.rename_site(id("c"), "c2");
        both.sites[2].vlans = Some(VlanSet::from_range(10, 20));
        assert!(check_edit(&old, &both, id("c")).is_err(), "c is restricted");
    }

    #[test]
    fn a_site_added_by_hand_gets_no_key_with_an_edit() {
        let real = |n: u8| SiteId::from_bytes([n; 32]);
        // c is a client of a, added by hand: no box has joined as it.
        let old = network();
        let mut keyed = old.clone();
        keyed.rekey(id("c"), real(3));
        // Not even by its server: a key is taken once a user confirms it.
        let err = check_edit(&old, &keyed, id("a")).unwrap_err();
        assert!(
            err.contains("`wanderlan online c --identity <key>`"),
            "{err}"
        );
        assert!(check_edit(&old, &keyed, id("b")).is_err());
        // Its box claims its own, and its server takes that claim with its
        // view.
        assert!(check_edit(&old, &keyed, real(3)).is_ok());
        assert!(check_relayed(&old, &keyed, id("c")).is_ok());
    }

    #[test]
    fn a_site_claims_its_identity_its_server_passes_it_on() {
        let real = |n: u8| SiteId::from_bytes([n; 32]);
        let mut old = network();
        // e is a client of c, c a client of a.
        old.sites.push(site("e", 5, Some("c"), Changes::Server));
        let mut claimed = old.clone();
        claimed.rekey(id("c"), real(3));
        assert!(
            check_edit(&old, &claimed, id("c")).is_ok(),
            "its own, also restricted"
        );
        assert!(
            check_edit(&old, &claimed, real(3)).is_ok(),
            "by its new identity"
        );
        assert!(
            check_relayed(&old, &claimed, id("c")).is_ok(),
            "its server takes it with its view"
        );
        let err = check_edit(&old, &claimed, id("b")).unwrap_err();
        assert!(
            err.contains("site \"c\" has no confirmed identity"),
            "{err}"
        );
        // Another identity for a known site: only by its server, through a
        // join.
        let mut other = claimed.clone();
        other.rekey(real(3), real(9));
        assert!(check_edit(&claimed, &other, real(3)).is_err());
        assert!(check_edit(&claimed, &other, id("b")).is_err());
        assert!(check_edit(&claimed, &other, id("a")).is_ok());
        let mut client = claimed.clone();
        client.rekey(id("e"), real(5));
        let mut took_over = client.clone();
        took_over.rekey(real(5), real(6));
        assert!(
            check_edit(&client, &took_over, real(3)).is_ok(),
            "c invited e"
        );
        assert!(check_edit(&client, &took_over, real(5)).is_err());
        // Nobody removes an identity.
        let mut gone = claimed.clone();
        gone.rekey(real(3), id("c"));
        assert!(check_edit(&claimed, &gone, real(3)).is_err());
        assert!(check_edit(&claimed, &gone, id("a")).is_err());
        // A rename keeps the identity and is no identity change.
        let mut renamed = claimed.clone();
        renamed.rename_site(real(3), "c2");
        assert!(check_edit(&claimed, &renamed, real(3)).is_ok());
    }

    #[test]
    fn two_sites_with_the_same_name_have_their_own_rights() {
        let real = |n: u8| SiteId::from_bytes([n; 32]);
        let mut old = network();
        old.rekey(id("a"), real(1));
        old.rekey(id("b"), real(2));
        // Two clients called "x": one of a, one of b.
        for (n, by, last) in [(7, real(1), 7), (8, real(2), 8)] {
            old.sites.push(Site {
                id: real(n),
                uplink: Some(by),
                changes: Changes::Server,
                ..Site::new("x", Ipv4Addr::new(10, 0, 0, last))
            });
        }
        let mut new = old.clone();
        new.site_mut(real(8)).unwrap().online = false;
        assert!(check_edit(&old, &new, real(2)).is_ok());
        let err = check_edit(&old, &new, real(1)).unwrap_err();
        assert!(
            err.contains(&format!("site \"x#{}\"", real(8).fingerprint())),
            "{err}"
        );
    }
}
