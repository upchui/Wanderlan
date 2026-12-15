//! The names of a network: what a signature says which network it is for.
//!
//! Nothing a network has is the same at every site and for its whole life:
//! its settings and its sites change, a client knows only its part. So each
//! **server** gives the network a name of its own, random and made once: a
//! site signs with the name of its server (a server with its own), and a
//! site knows a signature of its network by the name of any of its servers.
//! No two servers have to agree on anything, and nothing has to be set.
//!
//! The names travel as header lines of the network texts
//! (`# wanderlan: name <server> <name>`), which older versions ignore. A
//! name counts only from the server that gives it (else a site could pass
//! off the name of another network as that of a server of this one) and, at
//! a client, from its uplink: that one gives all it knows, the one to sign
//! with first.

use std::collections::{BTreeMap, BTreeSet};

use crate::config::MAX_SITES;
use crate::identity::{SiteId, base64_decode, base64_encode};

/// Bytes of the random part of a name.
pub const NAME_LEN: usize = 16;
/// Start of the header line of a name in a network text.
pub const NAME_HEADER: &str = "# wanderlan: name ";
/// The word of a name line (in the file of a site).
const WORD: &str = "name ";
/// Before the uplink that gave the first name (in the file of a site).
const UPLINK: &str = "uplink ";
/// Names kept of one server (the newest): a server that lost its name (set
/// up anew with its key) makes another one, and what it signed before is
/// still known.
const MAX_OF_SERVER: usize = 4;
/// Servers whose names are kept at most, besides this site itself (those
/// that gave their newest name last): as many as a network has sites, so
/// none of a network is pushed out.
const MAX_SERVERS: usize = MAX_SITES;
/// Names read at most from a text or a file.
const MAX: usize = (MAX_SERVERS + 1) * MAX_OF_SERVER;

/// The name a server gives the network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Name {
    /// The server.
    pub server: SiteId,
    /// The random part.
    pub random: [u8; NAME_LEN],
}

impl Name {
    /// The line of the name (after the header or in a file).
    fn line(&self) -> String {
        format!("{} {}", self.server, base64_encode(&self.random))
    }

    /// Reads what [`Name::line`] writes. A server is a box with a key.
    fn parse(text: &str) -> Option<Self> {
        let (server, random) = text.trim_end().split_once(' ')?;
        let server = server.parse::<SiteId>().ok()?;
        (!server.is_provisional()).then_some(())?;
        Some(Self {
            server,
            random: base64_decode::<NAME_LEN>(random)?,
        })
    }
}

/// The names of the network a site knows (see the module doc).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Names {
    /// The newest first; at a client the one its uplink signs with.
    names: Vec<Name>,
    /// The uplink that gave the first one (a client's).
    uplink: Option<SiteId>,
}

impl Names {
    /// The names `lines` hold (each the text of a name).
    fn read<'a>(lines: impl Iterator<Item = &'a str>) -> Vec<Name> {
        let mut seen = BTreeSet::new();
        lines
            .filter_map(Name::parse)
            .filter(|name| seen.insert(*name))
            .take(MAX)
            .collect()
    }

    /// The names in the header lines of the network text `text`.
    fn read_header(text: &str) -> Vec<Name> {
        Self::read(text.lines().filter_map(|l| l.strip_prefix(NAME_HEADER)))
    }

    /// Reads the file of a site ([`Names::render`]); anything else in it is
    /// left out.
    pub fn parse(text: &str) -> Self {
        Self {
            names: Self::read(text.lines().filter_map(|l| l.strip_prefix(WORD))),
            uplink: text
                .lines()
                .find_map(|l| l.strip_prefix(UPLINK))
                .and_then(|id| id.trim_end().parse().ok()),
        }
    }

    /// The lines of the file of a site.
    pub fn render(&self) -> String {
        let mut out = String::new();
        if let Some(uplink) = self.uplink {
            out.push_str(&format!("{UPLINK}{uplink}\n"));
        }
        for name in &self.names {
            out.push_str(&format!("{WORD}{}\n", name.line()));
        }
        out
    }

    /// The header lines of a network text of a site that signs with
    /// [`Names::own`] (`me`, its server): that name first.
    pub fn header(&self, own: Option<&Name>) -> String {
        own.into_iter()
            .chain(self.names.iter().filter(|n| Some(*n) != own))
            .map(|n| format!("{NAME_HEADER}{}\n", n.line()))
            .collect()
    }

    /// The names.
    pub fn iter(&self) -> impl Iterator<Item = &Name> {
        self.names.iter()
    }

    /// The name a site signs with: a server (`uplink` none) with its own, a
    /// client with the one its uplink gave it.
    pub fn own(&self, me: SiteId, uplink: Option<SiteId>) -> Option<Name> {
        match uplink {
            None => self.names.iter().find(|n| n.server == me).copied(),
            Some(_) => self.names.first().copied(),
        }
    }

    /// True if the server `site` gave the network a name.
    pub fn of_server(&self, site: SiteId) -> bool {
        self.names.iter().any(|n| n.server == site)
    }

    /// True if the uplink `site` of this site gave it the name to sign with.
    pub fn of_uplink(&self, site: SiteId) -> bool {
        self.uplink == Some(site) && !self.names.is_empty()
    }

    /// This site is a server now: no uplink gives it the name to sign with
    /// (a later one, also the same again, is asked for it).
    pub fn no_uplink(&mut self) {
        self.uplink = None;
    }

    /// Adds `name` (the newest; the own one of a server).
    pub fn add(&mut self, name: Name) {
        self.put_first(&[name], Some(name.server));
    }

    /// Puts `given` (the newest first) before the names known, and keeps
    /// the newest [`MAX_OF_SERVER`] of each server, of the [`MAX_SERVERS`]
    /// servers that gave one last and always of `me` (this site): a
    /// server's own name is the oldest it has, and it signs with it however
    /// many servers the network has.
    fn put_first(&mut self, given: &[Name], me: Option<SiteId>) {
        let new: BTreeSet<&Name> = given.iter().collect();
        let mut names = given.to_vec();
        names.extend(self.names.iter().filter(|n| !new.contains(n)));
        let mut of: BTreeMap<SiteId, usize> = BTreeMap::new();
        let mut servers = 0;
        names.retain(|n| match of.get_mut(&n.server) {
            Some(count) => {
                *count += 1;
                *count <= MAX_OF_SERVER
            }
            None if Some(n.server) == me || servers < MAX_SERVERS => {
                servers += usize::from(Some(n.server) != me);
                of.insert(n.server, 1);
                true
            }
            None => false,
        });
        self.names = names;
    }

    /// Learns the names in a network text of the server `peer`: those that
    /// are its own. One that gives none runs an older version (again): its
    /// names are forgotten, what it and its clients sign counts without.
    /// `me` is this site, a server. Returns true if anything changed.
    pub fn learn_from_server(&mut self, me: SiteId, peer: SiteId, text: &str) -> bool {
        let mut given = Self::read_header(text);
        given.retain(|n| n.server == peer);
        given.truncate(MAX_OF_SERVER);
        if given.is_empty() {
            let known = self.names.len();
            self.names.retain(|n| n.server != peer);
            return self.names.len() != known;
        }
        // Where its newest is known already, nothing is new (the order of
        // the servers says nothing).
        if self.names.iter().find(|n| n.server == peer) == given.first()
            && given.iter().all(|n| self.names.contains(n))
        {
            return false;
        }
        let before = self.names.clone();
        self.put_first(&given, Some(me));
        self.names != before
    }

    /// Learns the names in a network text of the uplink `peer` of this
    /// site: all of them, the first is the one to sign with. Returns true
    /// if anything changed.
    pub fn learn_from_uplink(&mut self, peer: SiteId, text: &str) -> bool {
        let before = self.clone();
        let given = Self::read_header(text);
        self.uplink = given.first().map(|_| peer);
        self.put_first(&given, None);
        *self != before
    }
}

impl From<Name> for Names {
    fn from(name: Name) -> Self {
        Self {
            names: vec![name],
            uplink: None,
        }
    }
}
