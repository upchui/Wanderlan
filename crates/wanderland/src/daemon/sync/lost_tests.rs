//! A change of a client that its server took and lost: it waits there for
//! its confirmation, in memory only, and a server that stops or crashes
//! meanwhile starts without it. The daemons of both, each with its files;
//! what they send each other is what the sync server would hand out. (And a
//! change of a server that another server puts together with its own.)

use wanderlan_core::config::Site;
use wanderlan_core::signed::Unit;

use super::announce_tests::announces;
use super::*;
use crate::daemon::signing::Incoming;

/// A box with its files.
pub(super) struct TestBox {
    pub(super) name: &'static str,
    dir: std::path::PathBuf,
    paths: Paths,
    shared: Shared,
    pub(super) id: SiteId,
}

impl Drop for TestBox {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl TestBox {
    pub(super) fn new(test: &str, name: &'static str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("wl-lost-{test}-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let paths = Paths::new(dir.join("etc"), dir.join("state"));
        Self {
            name,
            id: paths.create_identity().unwrap().id(),
            shared: Shared::for_tests(),
            dir,
            paths,
        }
    }

    /// The daemon starts.
    pub(super) fn start(&self) -> Daemon {
        let (mut ctl, ..) = Controller::new(
            api::DEFAULT_NETWORK.into(),
            topology::DEFAULT_TAG,
            self.paths.clone(),
            &self.shared,
        );
        ctl.startup();
        let ctl = Box::new(ctl);
        Daemon { ctl }
    }

    /// The daemon starts for the first time, with the network `text`.
    pub(super) fn first(&self, text: &str) -> Daemon {
        let local = format!("self = \"{}\"\ntrunk = \"eth1\"\n", self.name);
        let cfg = match config::load(text, &local).map(|o| o.loaded) {
            Ok(Loaded::Configured(cfg)) => cfg,
            other => panic!("not a configuration: {other:?}"),
        };
        self.paths.write_files(&cfg).unwrap();
        let mut daemon = self.start();
        daemon.ctl.sync.ancestry = ancestry_of(text);
        daemon.ctl.keep_ancestry();
        daemon
    }

    /// The networks kept aside.
    pub(super) fn aside(&self) -> Vec<Network> {
        let files = std::fs::read_dir(self.dir.join("etc")).unwrap();
        files
            .map(|f| f.unwrap().path())
            .filter(|p| p.to_string_lossy().contains("toml.lost-"))
            .map(|p| std::fs::read_to_string(p).unwrap())
            .map(|t| config::parse_network(&t).unwrap().network.unwrap())
            .collect()
    }
}

/// The daemon of a box; gone with it (a stop, a crash) is what it has in
/// memory only.
pub(super) struct Daemon {
    // (Boxed: several in one test are too much for its stack.)
    pub(super) ctl: Box<Controller>,
}

impl Daemon {
    pub(super) fn network(&self) -> Network {
        self.ctl.confirmed.clone().unwrap().network
    }

    pub(super) fn pending(
        &mut self,
        network: Network,
        source: ChangeSource,
        came: Option<(Incoming, Option<Lineage>)>,
    ) {
        let mut cfg = self.ctl.confirmed.clone().unwrap();
        cfg.network = network;
        let (records, lineage) = came.map_or((None, None), |(r, l)| (Some(r), l));
        self.ctl.pending = Some(Pending {
            previous: self.ctl.config.clone(),
            deadline: Instant::now(),
            applied_at: std::time::Instant::now(),
            source,
            peer: None,
            files: None,
            lineage,
            fingerprint: config::fingerprint(&cfg.network),
            announced: None,
            sent: None,
            graced: Vec::new(),
            records,
            user: None,
            join: None,
        });
        self.ctl.set_config(Some(cfg));
    }

    /// A change made here, confirmed.
    pub(super) fn changes(&mut self, change: impl FnOnce(&mut Network)) {
        let mut network = self.network();
        change(&mut network);
        self.pending(network, ChangeSource::Local, None);
        self.ctl.confirm(true).unwrap();
    }

    /// What it sends its server, which takes it.
    pub(super) fn sends(&mut self, server: SiteId) -> String {
        let text = self.starts_to_send();
        self.hears_that_it_took_it(server);
        text
    }

    /// What it sends its server, which has not answered yet.
    fn starts_to_send(&mut self) -> String {
        let network = self.network();
        self.ctl.pushing = true;
        self.ctl.sync.pushed = Some(config::fingerprint(&network));
        let text = with_base(render_network(&network), &self.ctl.sync.ancestry);
        with_records(text, &self.ctl.signing.records)
    }

    /// The answer to what it sent: `server` took it.
    fn hears_that_it_took_it(&mut self, server: SiteId) {
        let ok = Ok(sync_net::PushAnswer::Ok);
        self.ctl.push_answered(server, ok);
    }

    /// The push its server took is a few seconds ago: what the server
    /// announces from now on, it announces since.
    pub(super) fn pushed_long_ago(&mut self) {
        let at = &mut self.ctl.sync.push_ok_at;
        *at = at.and_then(|at| at.checked_sub(Duration::from_secs(3)));
    }

    /// What the site `site` (a client, another server) fetches.
    pub(super) fn view_of(&self, site: SiteId) -> String {
        self.ctl.offer.borrow().keyed[&site].view.to_string()
    }

    /// The change its client sent waits for its confirmation here.
    pub(super) fn takes(&mut self, client: &TestBox, text: &str) {
        let own = self.network();
        let pushed = config::parse_network(text).unwrap().network.unwrap();
        let sent = pushed.clone();
        let (known, view) = (&self.ctl.sync.known, &self.ctl.sync.client_views);
        let (view, ancestry) = (view.get(&client.id), ancestry_of(text));
        let pushed = merge3::rebase_view(known, view, &own, client.id, &pushed, &ancestry)
            .map_or(pushed, |m| m.network);
        let mut merged = view::merge(&own, &pushed, client.id).unwrap();
        merged.count_past(client.id, &config::fingerprint(&sent), sent.revision);
        let network = merged.network;
        let fingerprint = config::fingerprint(&pushed);
        let received = Records::parse(text);
        let incoming = self
            .ctl
            .check_signed(client.id, &network, &received, Takeback::None, true);
        let source = ChangeSource::Sync {
            peer: client.name.into(),
        };
        self.pending(network, source, Some((incoming.unwrap(), None)));
        let pending = self.ctl.pending.as_mut().unwrap();
        (pending.peer, pending.sent) = (Some(client.id), Some(sent));
        if self.ctl.has_uplink() {
            self.ctl.sync.relayed.insert(client.id, fingerprint);
        }
    }

    /// It fetched `text` from its server (nothing is applied in a test: no
    /// rights).
    async fn fetches(&mut self, server: &TestBox, text: String) {
        self.ctl
            .fetched(server.id, FetchMode::Replace, Ok(text))
            .await;
    }

    /// It fetched the newer network `text` from `from`, put a change of its
    /// own together with it, if it has one, and confirmed that.
    pub(super) async fn takes_over(&mut self, from: &TestBox, text: String) {
        let theirs = config::parse_network(&text).unwrap().network.unwrap();
        let (mut received, ancestry) = (Records::parse(&text), ancestry_of(&text));
        self.fetches(from, text).await;
        let ours = self.ctl.confirmed.clone().unwrap();
        let merged = self
            .ctl
            .concurrent(from.id, &theirs, &ancestry, &ours.local, &received)
            .unwrap_or_else(|e| panic!("{e}: {}", self.said()));
        let mut signed_here = BTreeSet::new();
        for record in merged.iter().flat_map(|t| t.made.iter()) {
            signed_here.insert(record.unit);
            received.insert(record.clone());
        }
        let merged = merged.map(|t| t.merge);
        let lost = merged.as_ref().is_some_and(|m| !m.conflicts.is_empty());
        let fp = |n| config::fingerprint(n);
        let lineage = Lineage {
            source: fp(merged.as_ref().map_or(&theirs, |m| &m.network)),
            ancestry: merged.as_ref().map_or(ancestry.clone(), |m| {
                Ancestry::joined(
                    (&fp(&theirs), &ancestry),
                    (&fp(&ours.network), &self.ctl.sync.ancestry),
                    m.network.revision,
                )
            }),
            own: merged.is_some(),
        };
        let network = merged.map_or(theirs, |m| m.network);
        // (As in `take_over`: the uplink has the last word, a server only
        // where this site's change goes.)
        let takeback = match (self.ctl.has_uplink(), lost) {
            (true, _) => Takeback::All,
            (_, true) => Takeback::Changed,
            _ => Takeback::None,
        };
        let incoming = self
            .ctl
            .check_signed(from.id, &network, &received, takeback, false);
        let mut incoming = incoming.unwrap_or_else(|e| panic!("{e}: {}", self.said()));
        if let Some(checked) = &mut incoming.checked {
            checked.extend(signed_here);
        }
        let source = ChangeSource::Sync {
            peer: from.name.into(),
        };
        self.pending(network, source, Some((incoming, Some(lineage))));
        self.ctl.confirm(false).unwrap();
    }

    /// Its change goes to the server (again) before it takes a newer
    /// network.
    fn sends_again(&self) -> bool {
        let unsent = self.ctl.sync.own_change_up || !self.ctl.sync.relayed.is_empty();
        unsent && self.ctl.sync.pushed.is_none()
    }

    pub(super) fn said(&self) -> String {
        let (events, _) = self.ctl.events.subscribe();
        let lines: Vec<String> = events.into_iter().map(|e| e.message).collect();
        lines.join("\n")
    }
}

/// The server s of the client c, and t, another server.
pub(super) fn boxes(test: &str) -> (TestBox, TestBox, String) {
    let (s, c) = (TestBox::new(test, "s"), TestBox::new(test, "c"));
    let t = Identity::from_secret([7; 32]).id();
    let network = format!(
        "[network]\nvlans = \"10\"\nrevision = 5\n\n[site.s]\nid = \"{}\"\naddress = \"192.0.2.1\"\n\n[site.c]\nid = \"{}\"\naddress = \"192.0.2.2\"\nserver = \"{}\"\n\n[site.t]\nid = \"{t}\"\naddress = \"192.0.2.3\"\n",
        s.id, c.id, s.id
    );
    (s, c, network)
}

/// c takes itself offline (a part its server may change too).
fn offline(c: SiteId) -> impl Fn(&mut Network) {
    move |n| n.site_mut(c).unwrap().online = false
}

fn mss(mss: u16) -> impl Fn(&mut Network) {
    move |n| n.mss = Some(mss)
}

/// The VLANs of the network, up to `last` (a part a server signs).
fn network_vlans(last: u16) -> impl Fn(&mut Network) {
    move |n| n.vlans = format!("10-{last}").parse().unwrap()
}

/// The server starts again before it confirmed the change, and changes the
/// network itself, once and again: the change reaches it all the same.
#[tokio::test]
async fn a_change_lost_by_the_server_is_sent_again() {
    for (enforced, changes) in [(false, 2), (true, 3)] {
        let (s, c, network) = boxes("again");
        let mut server = s.first(&network);
        let mut client = c.first(&server.view_of(c.id));
        server.ctl.signing.enforced = enforced;
        client.ctl.signing.enforced = enforced;
        server.ctl.keep_ancestry();
        client.changes(offline(c.id));
        server.takes(&c, &client.sends(s.id));
        drop(server);
        let mut server = s.start();
        assert!(server.network().site(c.id).unwrap().online, "it waited");
        for i in 0..changes {
            server.changes(mss(1300 + i));
        }
        client.fetches(&s, server.view_of(c.id)).await;
        assert!(client.sends_again(), "{}", client.said());
        assert!(c.aside().is_empty());
        assert!(!client.network().site(c.id).unwrap().online);
        server.takes(&c, &client.sends(s.id));
        server.ctl.confirm(false).unwrap();
        let both = server.network();
        assert!(!both.site(c.id).unwrap().online);
        assert_eq!(both.mss, Some(1299 + changes));
        assert!(both.revision > client.network().revision);
        // Which the client takes without a word.
        client.fetches(&s, server.view_of(c.id)).await;
        assert!(!client.ctl.sync.own_change_up);
        assert!(c.aside().is_empty(), "{}", client.said());
    }
}

/// A server that loses it again: kept aside, not sent forever.
#[tokio::test]
async fn a_change_the_server_loses_twice_is_kept_aside() {
    let (s, c, network) = boxes("twice");
    let mut server = s.first(&network);
    let mut client = c.first(&server.view_of(c.id));
    client.changes(offline(c.id));
    for round in 0..2u16 {
        assert!(c.aside().is_empty());
        server.takes(&c, &client.sends(s.id));
        drop(server);
        server = s.start();
        server.changes(mss(1300 + 2 * round));
        server.changes(mss(1301 + 2 * round));
        client.fetches(&s, server.view_of(c.id)).await;
    }
    assert!(!client.ctl.sync.own_change_up);
    let aside = c.aside();
    assert_eq!(aside.len(), 1);
    assert!(!aside[0].site(c.id).unwrap().online);
    assert!(
        client.said().contains("replaces a change made here"),
        "{}",
        client.said()
    );
}

/// The server has the last word: what it took and then took back itself,
/// or changed the same part of, does not come back from the client. The
/// client never saw that the server had it: it keeps its change aside.
#[tokio::test]
async fn a_change_the_server_took_back_does_not_come_back() {
    for had in [true, false] {
        let (s, c, network) = boxes("back");
        let mut server = s.first(&network);
        let mut client = c.first(&server.view_of(c.id));
        client.changes(offline(c.id));
        server.takes(&c, &client.sends(s.id));
        if had {
            server.ctl.confirm(false).unwrap();
            server.changes(|n| n.site_mut(c.id).unwrap().online = true);
        } else {
            // Lost there, and the same part changed since.
            drop(server);
            server = s.start();
            server.changes(|n| n.site_mut(c.id).unwrap().vlans = Some("10".parse().unwrap()));
            server.changes(|n| {
                n.site_mut(c.id).unwrap().forward = Vec::new();
                n.mss = Some(1300);
            });
        }
        client.fetches(&s, server.view_of(c.id)).await;
        assert!(!client.sends_again(), "{had}: {}", client.said());
        assert!(!client.ctl.sync.own_change_up);
        assert_eq!(c.aside().len(), 1, "{had}: {}", client.said());
    }
}

/// The same for a client that starts again before it heard that the server
/// had its change for good and took it back: it had its answer. (One the
/// server lost meanwhile is sent again, as without the start.)
#[tokio::test]
async fn a_change_the_server_took_back_does_not_come_back_with_a_start() {
    for had in [true, false] {
        let (s, c, network) = boxes("start");
        let mut server = s.first(&network);
        let mut client = c.first(&server.view_of(c.id));
        client.changes(offline(c.id));
        server.takes(&c, &client.sends(s.id));
        drop(client);
        if had {
            server.ctl.confirm(false).unwrap();
            server.changes(|n| n.site_mut(c.id).unwrap().online = true);
        } else {
            drop(server);
            server = s.start();
            server.changes(mss(1300));
            server.changes(mss(1301));
        }
        let mut client = c.start();
        assert!(!client.sends_again(), "{had}: not before it looks");
        client.fetches(&s, server.view_of(c.id)).await;
        assert_eq!(client.sends_again(), !had, "{had}: {}", client.said());
        assert_eq!(c.aside().len(), usize::from(had), "{}", client.said());
    }
    // One the server did not answer: sent.
    let (s, c, network) = boxes("start");
    let server = s.first(&network);
    let mut client = c.first(&server.view_of(c.id));
    client.changes(offline(c.id));
    drop(client);
    assert!(c.start().sends_again());
}

/// The same where the client knows that the server had its change: another
/// part of it is still there. Nothing to keep or to tell.
#[tokio::test]
async fn a_change_the_server_had_is_its_own_to_change() {
    let (s, c, network) = boxes("had");
    let mut server = s.first(&network);
    let mut client = c.first(&server.view_of(c.id));
    client.changes(|n| {
        let site = n.site_mut(c.id).unwrap();
        site.online = false;
        site.ports.control = Some(51900);
    });
    server.takes(&c, &client.sends(s.id));
    server.ctl.confirm(false).unwrap();
    server.changes(|n| n.site_mut(c.id).unwrap().online = true);
    client.fetches(&s, server.view_of(c.id)).await;
    assert!(!client.sends_again());
    assert!(c.aside().is_empty(), "{}", client.said());
}

/// One the server refused: its answer stands.
#[tokio::test]
async fn a_change_the_server_refused_does_not_come_back() {
    let (s, c, network) = boxes("refused");
    let mut server = s.first(&network);
    let mut client = c.first(&server.view_of(c.id));
    client.changes(offline(c.id));
    server.takes(&c, &client.sends(s.id));
    server.ctl.pending.as_mut().unwrap().peer = Some(c.id);
    server.ctl.pending.as_mut().unwrap().announced = Some(config::fingerprint(&client.network()));
    server.ctl.rollback("a test").await.unwrap();
    server.changes(mss(1300));
    server.changes(mss(1301));
    client.fetches(&s, server.view_of(c.id)).await;
    assert!(!client.sends_again());
    assert!(!client.ctl.sync.own_change_up);
    assert!(
        client.said().contains("was not taken over by \"s\""),
        "{}",
        client.said()
    );
    assert!(c.aside().is_empty());
}

/// A site the client added: a server tells its client nothing of one it
/// removed itself, so whether it lost or removed it is not known. Kept
/// aside, and not sent again.
#[tokio::test]
async fn a_site_the_server_lost_or_removed() {
    let x = Identity::from_secret([9; 32]).id();
    for (had, changes) in [(false, 2), (true, 0)] {
        let (s, c, network) = boxes("site");
        let mut server = s.first(&network);
        let mut client = c.first(&server.view_of(c.id));
        client.changes(|n| {
            n.sites.push(Site {
                id: x,
                uplink: Some(c.id),
                ..Site::new("x", std::net::Ipv4Addr::new(192, 0, 2, 9))
            });
        });
        server.takes(&c, &client.sends(s.id));
        if had {
            server.ctl.confirm(false).unwrap();
            server.changes(|n| n.sites.retain(|s| s.id != x));
        } else {
            drop(server);
            server = s.start();
        }
        for i in 0..changes {
            server.changes(mss(1300 + i));
        }
        assert!(server.network().site(x).is_none());
        client.fetches(&s, server.view_of(c.id)).await;
        let at = format!("{had} {changes}: {}", client.said());
        assert!(!client.sends_again(), "{at}");
        assert_eq!(c.aside().len(), 1, "{at}");
    }
}

/// A network whose signatures did not come with it (none can tell): kept
/// aside, never sent again.
#[tokio::test]
async fn a_change_no_signature_tells_of_is_kept_aside() {
    let (s, c, network) = boxes("unsigned");
    let server = s.first(&network);
    let mut client = c.first(&server.view_of(c.id));
    client.changes(offline(c.id));
    client.sends(s.id);
    drop(server);
    let mut server = s.start();
    server.changes(mss(1300));
    server.changes(mss(1301));
    let text = server.view_of(c.id);
    let bare: String = text
        .lines()
        .filter(|l| !l.starts_with("# wanderlan: "))
        .map(|l| format!("{l}\n"))
        .collect();
    assert_ne!(bare, text);
    client.fetches(&s, bare).await;
    assert!(!client.sends_again());
    assert_eq!(c.aside().len(), 1, "{}", client.said());
}

/// A chain: c passes on a change of its own client x, and s loses it.
#[tokio::test]
async fn a_change_passed_on_is_sent_again() {
    let (s, c, network) = boxes("chain");
    let x = TestBox::new("chain", "x");
    let network = format!(
        "{network}\n[site.x]\nid = \"{}\"\naddress = \"192.0.2.9\"\nserver = \"{}\"\n",
        x.id, c.id
    );
    let mut server = s.first(&network);
    let mut middle = c.first(&server.view_of(c.id));
    let mut below = x.first(&middle.view_of(x.id));
    below.changes(offline(x.id));
    middle.takes(&x, &below.sends(c.id));
    middle.ctl.confirm(false).unwrap();
    assert!(middle.ctl.signing.changed.contains_key(&Unit::Tunnel(x.id)));
    server.takes(&c, &middle.sends(s.id));
    drop(server);
    let mut server = s.start();
    server.changes(mss(1300));
    server.changes(mss(1301));
    middle.fetches(&s, server.view_of(c.id)).await;
    assert!(middle.sends_again(), "{}", middle.said());
    assert!(c.aside().is_empty());
    server.takes(&c, &middle.sends(s.id));
    server.ctl.confirm(false).unwrap();
    assert!(!server.network().site(x.id).unwrap().online);
    assert_eq!(server.network().mss, Some(1301));
}

/// A site that joined through a client: the server had taken it before the
/// client confirmed it, and lost it the same way.
#[tokio::test]
async fn a_site_that_joined_through_the_client_is_not_lost() {
    let (s, c, network) = boxes("join");
    let mut server = s.first(&network);
    let mut client = c.first(&server.view_of(c.id));
    let mut with = client.network();
    with.revision += 1;
    with.sites.push(Site {
        id: Identity::from_secret([9; 32]).id(),
        uplink: Some(c.id),
        ..Site::new("x", std::net::Ipv4Addr::new(192, 0, 2, 9))
    });
    let source = ChangeSource::Join { site: "x".into() };
    client.pending(with, source, None);
    client.ctl.confirm(false).unwrap();
    client.sends(s.id);
    drop(server);
    server = s.start();
    server.changes(mss(1300));
    server.changes(mss(1301));
    client.fetches(&s, server.view_of(c.id)).await;
    // (Whether the server removed it is not known.)
    let aside = c.aside();
    assert_eq!(aside.len(), 1, "{}", client.said());
    assert!(aside[0].by_name("x").is_some());
}

/// Two servers: t put a change of s together with its own, then s takes a
/// part of its change back. t never had the network of s itself in effect,
/// yet it is what both started from: the step back stays.
#[tokio::test]
async fn a_step_back_of_a_server_outlasts_a_merge() {
    for enforced in [false, true] {
        let (s, t) = (TestBox::new("merge", "s"), TestBox::new("merge", "t"));
        let network = format!(
            "[network]\nvlans = \"10\"\nrevision = 5\n\n[site.s]\nid = \"{}\"\naddress = \"192.0.2.1\"\n\n[site.t]\nid = \"{}\"\naddress = \"192.0.2.2\"\n",
            s.id, t.id
        );
        let (mut a, mut b) = (s.first(&network), t.first(&network));
        let vlans = |vlans: &'static str| move |n: &mut Network| n.vlans = vlans.parse().unwrap();
        a.ctl.signing.enforced = enforced;
        b.ctl.signing.enforced = enforced;
        a.changes(vlans("10,20"));
        a.changes(offline(s.id));
        b.changes(offline(t.id));
        b.takes_over(&s, a.view_of(t.id)).await;
        let online = |d: &Daemon, id| d.network().site(id).unwrap().online;
        assert!(!online(&b, s.id) && !online(&b, t.id));
        a.changes(|n| n.site_mut(s.id).unwrap().online = true);
        a.changes(vlans("10,30"));
        b.takes_over(&s, a.view_of(t.id)).await;
        assert!(online(&b, s.id), "{enforced}: the step back is undone");
        assert!(!online(&b, t.id), "{enforced}");
        assert_eq!(b.network().vlans, a.network().vlans);
        assert!(s.aside().is_empty() && t.aside().is_empty());
    }
}

/// A client that was a server in between gave the network a name of its
/// own. A client again, it asks its server for the one to sign with: what
/// it got before, and as a server, does not count any more.
#[tokio::test]
async fn a_server_made_a_client_again_signs_with_the_name_of_its_server() {
    let (s, c, network) = boxes("names");
    let mut server = s.first(&network);
    let mut client = c.first(&server.view_of(c.id));
    client.fetches(&s, server.view_of(c.id)).await;
    let signs_with = |d: &Daemon| d.ctl.signing.names.own(c.id, Some(s.id)).unwrap().server;
    assert_eq!(signs_with(&client), s.id);
    for uplink in [None, Some(s.id)] {
        server.changes(|n| n.site_mut(c.id).unwrap().uplink = uplink);
        client.takes_over(&s, server.view_of(c.id)).await;
    }
    // (Nothing can be applied in a test, which pauses the next fetch.)
    client.ctl.sync.fetch_backoff.clear();
    let mut probes = BTreeMap::<SiteId, probe::PeerProbe>::new();
    let probe = probes.entry(s.id).or_default();
    (probe.reachable, probe.signs) = (true, true);
    let asks = |d: &Daemon| {
        let uplink = [(s.id, TunnelKind::Uplink)];
        d.ctl.names_from(&uplink, &probes, Instant::now())
    };
    assert_eq!(asks(&client), Some(s.id));
    let text = Ok(server.view_of(c.id));
    client.ctl.fetched(s.id, FetchMode::Names, text).await;
    assert_eq!(signs_with(&client), s.id);
    assert_eq!(asks(&client), None);
}

/// A change of a client that came while it fetched a newer network: its
/// files were edited and read again. Its server never saw it, so it goes
/// there first, as one made before the fetch does.
#[tokio::test]
async fn a_change_made_during_a_fetch_is_sent_first() {
    let (s, c, network) = boxes("during");
    let mut server = s.first(&network);
    let mut client = c.first(&server.view_of(c.id));
    server.changes(mss(1300));
    server.changes(mss(1301));
    let text = server.view_of(c.id);
    let theirs = config::parse_network(&text).unwrap().network.unwrap();
    {
        let mut probes = client.ctl.probes.write().unwrap();
        let probe = probes.entry(s.id).or_default();
        (probe.reachable, probe.signs) = (true, true);
        probe.announce = Some(wanderlan_core::mtu::wire::Announce {
            revision: theirs.revision,
            fingerprint: publish::fingerprint_bytes(&config::fingerprint(&theirs)),
        });
    }
    client.ctl.maybe_sync();
    assert!(client.ctl.fetching, "{}", client.said());
    let mut edit = client.network();
    offline(c.id)(&mut edit);
    let mut files = client.ctl.confirmed.clone().unwrap();
    files.network = edit;
    c.paths.write_files(&files).unwrap();
    client.ctl.reload_files().await;
    assert!(!client.network().site(c.id).unwrap().online);
    client.fetches(&s, text).await;
    assert!(c.aside().is_empty(), "{}", client.said());
    assert!(client.sends_again());
    server.takes(&c, &client.sends(s.id));
    server.ctl.confirm(false).unwrap();
    assert!(!server.network().site(c.id).unwrap().online);
    assert_eq!(server.network().mss, Some(1301));
}

/// The server s and its client c in a network that takes only signed
/// changes, some time after they started: the signatures went up, the names
/// are known. The server announced the network they have.
pub(super) fn settled(s: &TestBox, c: &TestBox, network: &str) -> (Daemon, Daemon) {
    let mut server = s.first(network);
    let mut client = c.first(&server.view_of(c.id));
    for daemon in [&mut server, &mut client] {
        daemon.ctl.signing.enforced = true;
        daemon.ctl.signing.bump_wanted = false;
        daemon.ctl.signing.unsent = false;
    }
    hears(&client, s.id, &server.view_of(c.id));
    (server, client)
}

/// `client` hears from its server that it has the network `view`.
fn hears(client: &Daemon, server: SiteId, view: &str) {
    let network = config::parse_network(view).unwrap().network.unwrap();
    let fingerprint = config::fingerprint(&network);
    announces(client, server, network.revision, &fingerprint, true);
}

/// `client` looks at what its server announced (and waits for no answer to
/// something it asked before).
fn looks(client: &mut Daemon) {
    client.ctl.fetching = false;
    client.ctl.maybe_sync();
}

/// `client` fetches the newer network its server announced (not only the
/// name of the network).
fn fetches_network(client: &Daemon) -> bool {
    client.ctl.fetching && client.ctl.sync.fetch_announced.is_some()
}

/// c takes itself offline and online again, and its server takes both,
/// before it announces anything anew.
fn there_and_back(server: &mut Daemon, c: &TestBox, client: &mut Daemon, s: SiteId) {
    for online in [false, true] {
        client.changes(|n| n.site_mut(c.id).unwrap().online = online);
        let text = client.sends(s);
        server.takes(c, &text);
        server.ctl.confirm(false).unwrap();
        looks(client);
    }
}

/// What the server says to the change `client` has now.
async fn answer(server: &mut Daemon, c: &TestBox, client: &mut Daemon, s: SiteId) -> String {
    let text = client.sends(s);
    let answer = server.ctl.pushed_to_us(c.id, text).await;
    match answer {
        // (Nothing is applied in a test.)
        sync_net::PushAnswer::Busy | sync_net::PushAnswer::Ok => String::new(),
        sync_net::PushAnswer::Refused(why) => why,
    }
}

/// A client takes a change back and makes another one before its server's
/// next probe. What the server announced last is from before all of them:
/// the content the client has again, at a lower revision. The client does
/// not go back to that: its next change would get a number below those it
/// signed with, and the server would refuse it as an older state.
#[tokio::test]
async fn a_change_after_one_taken_back_is_not_refused() {
    let (s, c, network) = boxes("undone");
    let (mut server, mut client) = settled(&s, &c, &network);
    there_and_back(&mut server, &c, &mut client, s.id);
    assert_eq!(client.network().revision, server.network().revision);
    client.changes(offline(c.id));
    let refused = answer(&mut server, &c, &mut client, s.id).await;
    assert_eq!(refused, "", "{}", server.said());
}

/// A client changes something while it still sends the change before, which
/// that takes back: the server takes the first, and until it confirms it, it
/// announces what it had, the content the client has again. The client does
/// not take that for the answer to its last change: it sends that too.
#[tokio::test]
async fn a_change_made_while_the_last_one_is_sent_is_sent_too() {
    // The last change is the second, or the third.
    for first in [None, Some(false)] {
        let (s, c, network) = boxes("under-way");
        let (mut server, mut client) = settled(&s, &c, &network);
        let turns = |online: bool| move |n: &mut Network| n.site_mut(c.id).unwrap().online = online;
        if let Some(online) = first {
            client.changes(turns(online));
            server.takes(&c, &client.sends(s.id));
            server.ctl.confirm(false).unwrap();
        }
        let last = first.is_none();
        client.changes(turns(!last));
        let text = client.starts_to_send();
        server.takes(&c, &text);
        client.changes(turns(last));
        let revision = client.network().revision;
        client.hears_that_it_took_it(s.id);
        client.pushed_long_ago();
        // (It announces what it has confirmed.)
        hears(&client, s.id, &server.view_of(c.id));
        looks(&mut client);
        assert_eq!(client.network().revision, revision, "{}", client.said());
        // It sends it at once: busy, until the server confirmed the first.
        assert!(client.ctl.pushing, "{}", client.said());
        let busy = sync_net::PushAnswer::Busy;
        client.ctl.push_answered(s.id, Ok(busy));
        client.ctl.sync.push_retry_at = Instant::now();
        server.ctl.confirm(false).unwrap();
        hears(&client, s.id, &server.view_of(c.id));
        looks(&mut client);
        assert!(client.ctl.pushing, "{}", client.said());
        server.takes(&c, &client.sends(s.id));
        server.ctl.confirm(false).unwrap();
        assert_eq!(server.network().site(c.id).unwrap().online, last);
    }
}

/// The same, and the client starts again before it sent the last change: it
/// remembers that the server does not have that yet.
#[tokio::test]
async fn a_change_not_sent_yet_outlasts_a_start() {
    let (s, c, network) = boxes("starts");
    let (mut server, mut client) = settled(&s, &c, &network);
    client.changes(offline(c.id));
    let text = client.starts_to_send();
    server.takes(&c, &text);
    client.changes(|n| n.site_mut(c.id).unwrap().online = true);
    let revision = client.network().revision;
    drop(client);
    let mut client = c.start();
    client.ctl.signing.enforced = true;
    client.ctl.signing.bump_wanted = false;
    hears(&client, s.id, &server.view_of(c.id));
    looks(&mut client);
    assert_eq!(client.network().revision, revision, "{}", client.said());
    assert!(client.ctl.pushing, "{}", client.said());
    server.ctl.confirm(false).unwrap();
    server.takes(&c, &client.sends(s.id));
    server.ctl.confirm(false).unwrap();
    assert!(server.network().site(c.id).unwrap().online);
}

/// The same, and the server makes two changes of its own before it gets the
/// last one of its client: its network is the newer one then. The client
/// sends its change first all the same, and both are kept.
#[tokio::test]
async fn a_change_not_sent_yet_outlasts_two_of_the_server() {
    let (s, c, network) = boxes("outlasts");
    let (mut server, mut client) = settled(&s, &c, &network);
    client.changes(offline(c.id));
    let text = client.starts_to_send();
    server.takes(&c, &text);
    client.changes(|n| n.site_mut(c.id).unwrap().online = true);
    client.hears_that_it_took_it(s.id);
    client.pushed_long_ago();
    hears(&client, s.id, &server.view_of(c.id));
    looks(&mut client);
    let busy = sync_net::PushAnswer::Busy;
    client.ctl.push_answered(s.id, Ok(busy));
    client.ctl.sync.push_retry_at = Instant::now();
    server.ctl.confirm(false).unwrap();
    server.changes(|n| n.vlans = "10,20".parse().unwrap());
    server.changes(|n| n.vlans = "10,20,30".parse().unwrap());
    hears(&client, s.id, &server.view_of(c.id));
    looks(&mut client);
    assert!(client.ctl.pushing, "{}", client.said());
    server.takes(&c, &client.sends(s.id));
    server.ctl.confirm(false).unwrap();
    let both = server.network();
    assert!(both.site(c.id).unwrap().online);
    assert_eq!(both.vlans, "10,20,30".parse().unwrap());
}

/// The client sends its change before it takes a newer network of its server,
/// for a while. In a series of changes at both ends each one has that time,
/// not only the first.
#[tokio::test]
async fn each_change_of_a_series_has_its_time_to_go_first() {
    let (s, c, network) = boxes("series");
    let (mut server, mut client) = settled(&s, &c, &network);
    client.changes(offline(c.id));
    server.changes(network_vlans(20));
    server.changes(network_vlans(30));
    hears(&client, s.id, &server.view_of(c.id));
    looks(&mut client);
    assert!(client.ctl.pushing, "{}", client.said());
    let since = client.ctl.sync.push_first_since.as_mut().unwrap();
    *since = since.checked_sub(RESYNC_AFTER).unwrap();
    let text = client.starts_to_send();
    server.takes(&c, &text);
    client.changes(|n| n.site_mut(c.id).unwrap().online = true);
    client.hears_that_it_took_it(s.id);
    client.pushed_long_ago();
    server.ctl.confirm(false).unwrap();
    assert!(!server.network().site(c.id).unwrap().online);
    server.changes(network_vlans(40));
    server.changes(network_vlans(50));
    hears(&client, s.id, &server.view_of(c.id));
    looks(&mut client);
    assert!(client.ctl.pushing, "{}", client.said());
    server.takes(&c, &client.sends(s.id));
    server.ctl.confirm(false).unwrap();
    let both = server.network();
    assert!(both.site(c.id).unwrap().online);
    assert_eq!(both.vlans, "10-50".parse().unwrap());
}

/// A client counts its revision on for signatures it made while its server
/// changes the network: both have the same revision then (or the client the
/// higher one), each with another content. The client sends what it has,
/// which changes nothing there; the server counts its revision on past that
/// of the client, which so gets the change at once and not only with the next
/// one.
#[tokio::test]
async fn a_change_made_while_the_client_counts_on_arrives() {
    // Also where the server has all signatures of the client already.
    for (counts, signed) in [(1, false), (1, true), (2, true), (3, true)] {
        let (s, c, network) = boxes("beside");
        let (mut server, mut client) = settled(&s, &c, &network);
        if signed {
            let revision = server.network().revision;
            let records = client.ctl.signing.records.clone();
            server.ctl.take_records(c.id, revision, &records, true);
            server.ctl.signing.bump_wanted = false;
        }
        server.changes(network_vlans(20));
        for _ in 0..counts {
            client.ctl.count_on_for_records();
        }
        let ahead = client.network().revision - server.network().revision;
        assert_eq!(ahead, counts - 1);
        hears(&client, s.id, &server.view_of(c.id));
        looks(&mut client);
        assert!(!fetches_network(&client), "{}", client.said());
        let text = client.sends(s.id);
        let answer = server.ctl.pushed_to_us(c.id, text).await;
        assert_eq!(answer, sync_net::PushAnswer::Ok, "{}", server.said());
        let view = server.view_of(c.id);
        hears(&client, s.id, &view);
        looks(&mut client);
        assert!(fetches_network(&client), "{}", client.said());
        client.takes_over(&s, view).await;
        assert_eq!(client.network().vlans, server.network().vlans);
        assert_eq!(client.network().revision, server.network().revision);
    }
}

/// A client changes something, and takes it back or changes it again before it
/// hears that its server put the first change together with one of its own:
/// the server takes the second for what it is, a change of the first, also
/// where that makes what it had before.
#[tokio::test]
async fn a_change_after_one_put_together_with_the_servers_is_taken() {
    for changes in 1..=2 {
        for back in [true, false] {
            let (s, c, network) = boxes("again-off");
            let (mut server, mut client) = settled(&s, &c, &network);
            for i in 0..changes {
                server.changes(network_vlans(20 + i));
            }
            client.changes(offline(c.id));
            server.takes(&c, &client.sends(s.id));
            server.ctl.confirm(false).unwrap();
            assert!(!server.network().site(c.id).unwrap().online);
            client.changes(|n| {
                let site = n.site_mut(c.id).unwrap();
                site.online = back;
                site.own_vlans = Some("30".parse().unwrap());
            });
            server.takes(&c, &client.sends(s.id));
            server.ctl.confirm(false).unwrap();
            let both = server.network();
            assert_eq!(both.site(c.id).unwrap().online, back);
            assert!(both.site(c.id).unwrap().own_vlans.is_some());
            assert!(both.vlans.contains(20));
            assert!(both.revision > client.network().revision);
            let view = server.view_of(c.id);
            hears(&client, s.id, &view);
            looks(&mut client);
            assert!(fetches_network(&client), "{}", client.said());
            client.takes_over(&s, view).await;
            assert_eq!(client.network().site(c.id).unwrap().online, back);
            assert_eq!(client.network().vlans, both.vlans);
        }
    }
}

/// The same where the server starts again (or crashes) between the two
/// changes: it still has what the client sent last.
#[tokio::test]
async fn a_change_after_one_put_together_is_taken_after_a_start_too() {
    for starts in 1..=2 {
        for back in [true, false] {
            let (s, c, network) = boxes("again-start");
            let (mut server, mut client) = settled(&s, &c, &network);
            server.changes(network_vlans(20));
            client.changes(offline(c.id));
            server.takes(&c, &client.sends(s.id));
            server.ctl.confirm(false).unwrap();
            for _ in 0..starts {
                drop(server);
                server = s.start();
                (server.ctl.signing.enforced, server.ctl.signing.bump_wanted) = (true, false);
            }
            client.changes(|n| {
                let site = n.site_mut(c.id).unwrap();
                site.online = back;
                site.own_vlans = Some("30".parse().unwrap());
            });
            server.takes(&c, &client.sends(s.id));
            server.ctl.confirm(false).unwrap();
            let both = server.network();
            assert_eq!(both.site(c.id).unwrap().online, back);
            assert!(both.site(c.id).unwrap().own_vlans.is_some());
            assert!(both.vlans.contains(20));
        }
    }
}

/// What clients sent last is kept for the sites of the network only. A file of
/// it that is cut off, that cannot be read, that belongs to an earlier network
/// (an earlier version ran since) or no such file at all tells nothing, and the
/// next change of a client writes it anew.
#[tokio::test]
async fn the_kept_views_of_clients_can_be_read_or_tell_nothing() {
    let (s, c, network) = boxes("kept-views");
    let (mut server, mut client) = settled(&s, &c, &network);
    let mut sends = |server: &mut Daemon, vlan: u16| {
        client.changes(|n| {
            let own = vlan.to_string().parse().unwrap();
            n.site_mut(c.id).unwrap().own_vlans = Some(own);
        });
        server.takes(&c, &client.sends(s.id));
        server.ctl.confirm(false).unwrap();
        client.network()
    };
    let again = |server: Daemon| {
        drop(server);
        let mut server = s.start();
        (server.ctl.signing.enforced, server.ctl.signing.bump_wanted) = (true, false);
        server
    };
    let sent = sends(&mut server, 30);
    let mut server = again(server);
    assert_eq!(server.ctl.sync.client_views.get(&c.id), Some(&sent));
    let path = s.paths.client_views();
    let first = std::fs::read_to_string(&path).unwrap();
    for i in 0..6 {
        let now = std::fs::read_to_string(&path).unwrap();
        let text = match i {
            0 => now[..now.len() / 2].to_string(),
            1 => String::new(),
            2 => "[]".into(),
            // No network.
            3 => {
                let mut views: serde_json::Value = serde_json::from_str(&now).unwrap();
                views["views"][c.id.to_string()] = "[site".into();
                views.to_string()
            }
            // Of a site that is not there (any more).
            4 => now.replace(&c.id.to_string(), &SiteId::provisional("gone").to_string()),
            // Of an earlier network.
            _ => first.clone(),
        };
        assert_ne!(text, now);
        std::fs::write(&path, &text).unwrap();
        server = again(server);
        assert!(server.ctl.sync.client_views.is_empty(), "{text}");
        let sent = sends(&mut server, 31 + i);
        // (With each network in effect, not only with one of a client.)
        server.changes(|n| {
            let own = (3000 + i).to_string().parse().unwrap();
            n.site_mut(s.id).unwrap().own_vlans = Some(own);
        });
        server = again(server);
        let views = &server.ctl.sync.client_views;
        assert_eq!(views.get(&c.id), Some(&sent), "{text}");
        assert_eq!(views.len(), 1);
    }
    std::fs::write(&path, [0xff, 0xfe, 0]).unwrap();
    server = again(server);
    assert!(server.ctl.sync.client_views.is_empty());
    std::fs::remove_file(&path).unwrap();
    server = again(server);
    assert!(server.ctl.sync.client_views.is_empty());
    // Nor does it stop anything that it cannot be written.
    std::fs::create_dir(&path).unwrap();
    server = again(server);
    let sent = sends(&mut server, 50);
    assert_eq!(server.ctl.sync.client_views.get(&c.id), Some(&sent));
    server = again(server);
    assert!(server.ctl.sync.client_views.is_empty());
}

/// A server put back from a backup has the content of its client at a lower
/// revision, where the client changed something and took it back since. With
/// the server's next probe the client goes back to it, and both go on from
/// there: the next change of the server reaches the client, and the server
/// takes the next one of the client.
#[tokio::test]
async fn a_client_goes_back_with_a_server_put_back_from_a_backup() {
    // The client makes the next change; the server, of its own part, or of the
    // one its client changed.
    for (own, clients) in [(true, false), (false, false), (false, true)] {
        let (s, c, network) = boxes("put-back");
        let (mut server, mut client) = settled(&s, &c, &network);
        let backup = s.paths.backup().unwrap();
        there_and_back(&mut server, &c, &mut client, s.id);
        drop(server);
        s.paths.reset().unwrap();
        s.paths.restore(&backup).unwrap();
        let mut server = s.start();
        server.ctl.signing.enforced = true;
        let before = server.network().revision;
        assert!(before < client.network().revision, "{before}");
        client.pushed_long_ago();
        hears(&client, s.id, &server.view_of(c.id));
        looks(&mut client);
        assert_eq!(client.network().revision, before, "{}", client.said());
        if own {
            client.changes(offline(c.id));
            let refused = answer(&mut server, &c, &mut client, s.id).await;
            assert_eq!(refused, "", "{}", server.said());
        } else {
            match clients {
                false => server.changes(|n| n.vlans = "10,20".parse().unwrap()),
                true => server.changes(offline(c.id)),
            }
            let view = server.view_of(c.id);
            hears(&client, s.id, &view);
            looks(&mut client);
            assert!(client.ctl.fetching, "{}", client.said());
            client.takes_over(&s, view).await;
            assert_eq!(client.network(), {
                let view = server.view_of(c.id);
                config::parse_network(&view).unwrap().network.unwrap()
            });
        }
    }
}

/// A client signed its change for a higher revision than its server has with
/// the same content, and went back to that one. The server is put back from a
/// backup without the change: it gets it again, and takes it.
#[tokio::test]
async fn a_change_signed_for_a_higher_revision_is_taken_again() {
    let (s, c, network) = boxes("numbered");
    let (mut server, mut client) = settled(&s, &c, &network);
    let backup = s.paths.backup().unwrap();
    client.changes(offline(c.id));
    server.takes(&c, &client.sends(s.id));
    server.ctl.confirm(false).unwrap();
    // On and off again, faster than it sends it.
    client.changes(|n| n.site_mut(c.id).unwrap().online = true);
    client.changes(offline(c.id));
    let text = client.sends(s.id);
    let took = server.ctl.pushed_to_us(c.id, text).await;
    assert_eq!(took, sync_net::PushAnswer::Ok, "{}", server.said());
    client.pushed_long_ago();
    let there = server.network().revision;
    assert!(there < client.network().revision);
    hears(&client, s.id, &server.view_of(c.id));
    looks(&mut client);
    assert_eq!(client.network().revision, there, "{}", client.said());
    drop(server);
    s.paths.reset().unwrap();
    s.paths.restore(&backup).unwrap();
    let mut server = s.start();
    server.ctl.signing.enforced = true;
    hears(&client, s.id, &server.view_of(c.id));
    client.ctl.sync.pushed = None;
    looks(&mut client);
    assert!(client.ctl.pushing, "{}", client.said());
    let refused = answer(&mut server, &c, &mut client, s.id).await;
    assert_eq!(refused, "", "{}", server.said());
}

/// A server put back from a backup lacks a change its client made since: it
/// gets it again, onto the network it has, and keeps its own parts of that.
#[tokio::test]
async fn a_server_put_back_from_a_backup_gets_the_change_of_its_client_again() {
    let (s, c, network) = boxes("lacks");
    let (mut server, mut client) = settled(&s, &c, &network);
    let backup = s.paths.backup().unwrap();
    client.changes(offline(c.id));
    let text = client.sends(s.id);
    server.takes(&c, &text);
    server.ctl.confirm(false).unwrap();
    server.changes(mss(1300));
    drop(server);
    s.paths.reset().unwrap();
    s.paths.restore(&backup).unwrap();
    let mut server = s.start();
    server.ctl.signing.enforced = true;
    let view = server.view_of(c.id);
    client.pushed_long_ago();
    hears(&client, s.id, &view);
    looks(&mut client);
    // It asks after a while whether the server refused the change.
    client.ctl.sync.diverged_since = Instant::now().checked_sub(RESYNC_AFTER);
    looks(&mut client);
    assert!(client.ctl.fetching, "{}", client.said());
    client.ctl.fetched(s.id, FetchMode::Resync, Ok(view)).await;
    assert!(!client.network().site(c.id).unwrap().online);
    looks(&mut client);
    assert!(client.ctl.pushing, "{}", client.said());
    let text = client.sends(s.id);
    server.takes(&c, &text);
    server.ctl.confirm(false).unwrap();
    assert!(!server.network().site(c.id).unwrap().online);
    assert_eq!(server.network().mss, None);
}
