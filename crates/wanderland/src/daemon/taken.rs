//! A network taken over by the sync, while it is written as the confirmed
//! one.
//!
//! That takes several files, one after the other: `network.toml` and
//! `local.toml`, their copy in the state directory, what the network was
//! made from, the history, the signatures. A start after a crash in between
//! would find files newer than the copy, as after an edit by hand
//! ([`Controller::edited_by_hand`]): it would take the change of another
//! site for one of this site, and sign it. So the network is noted in the
//! state directory before, with all that came with it, and the start writes
//! what is missing ([`Controller::finish_taken`]).

use serde::{Deserialize, Serialize};
use wanderlan_core::signed::{Records, Unit};

use super::*;

/// The network being written, as noted.
#[derive(Debug, Serialize, Deserialize)]
pub(super) struct Taken {
    /// The fingerprint of the network confirmed before it.
    before: Option<String>,
    /// `network.toml` and `local.toml` with it.
    network: String,
    local: String,
    /// What it was made from, and whether it holds a change of this site
    /// (the line of a [`Kept`]).
    kept: String,
    /// The peer it came through.
    via: String,
    /// The signatures that came with it.
    signatures: Option<Signatures>,
    /// The client that sent it, and the view it sent.
    #[serde(default)]
    sent: Option<(SiteId, String)>,
}

/// An [`Incoming`], as noted.
#[derive(Debug, Serialize, Deserialize)]
struct Signatures {
    records: String,
    checked: Option<Vec<String>>,
    upstream: bool,
    added: Vec<String>,
}

impl Taken {
    /// The network.
    pub(super) fn network(&self) -> Option<Network> {
        config::parse_network(&self.network).ok()?.network
    }

    /// The signatures that came with it.
    pub(super) fn incoming(&self) -> Option<Incoming> {
        let units = |of: &[String]| of.iter().filter_map(|u| Unit::parse(u)).collect();
        self.signatures.as_ref().map(|s| Incoming {
            records: Records::parse(&s.records),
            checked: s.checked.as_deref().map(units),
            upstream: s.upstream,
            added: units(&s.added),
        })
    }
}

impl Controller {
    /// Notes the network of `cfg`, of the change `pending`, before it is
    /// written. Only one that came by sync: any other change is one of this
    /// site, as an edit by hand is.
    pub(super) fn note_taken(&self, cfg: &Config, pending: &Pending) -> Result<()> {
        let ChangeSource::Sync { peer } = &pending.source else {
            return Ok(());
        };
        let before = self
            .confirmed
            .as_ref()
            .map(|c| config::fingerprint(&c.network));
        let (ancestry, own) =
            self.lineage_of(before.clone(), &cfg.network, pending.lineage.clone());
        let fp = config::fingerprint(&cfg.network);
        let kept = Kept {
            ancestry,
            own,
            unsent: self.sync.own_change_up || !self.sync.relayed.is_empty(),
            taken_up: false,
        };
        let texts = |of: &BTreeSet<Unit>| of.iter().map(ToString::to_string).collect();
        let taken = Taken {
            before,
            network: render_network(&cfg.network),
            local: render_local(&cfg.local, Some(&cfg.network)),
            kept: kept.render(&fp),
            via: peer.clone(),
            signatures: pending.records.as_ref().map(|i| Signatures {
                records: i.records.render(""),
                checked: i.checked.as_ref().map(texts),
                upstream: i.upstream,
                added: texts(&i.added),
            }),
            sent: pending
                .peer
                .zip(pending.sent.as_ref())
                .map(|(client, sent)| (client, render_network(sent))),
        };
        crate::files::write_atomic(&self.paths.taken(), &serde_json::to_string(&taken)?)
    }

    /// At a start: the network of the sync that was being written when the
    /// daemon stopped, where the files hold it already, and it is written to
    /// the end. Where they do not, nothing of it is in effect: the sync
    /// brings it again.
    ///
    /// An edit by hand since then stays in the files. It was made from that
    /// network if it has its revision (or a higher one): only what differs
    /// from it is a change of this site. One with a lower revision was made
    /// from the network before.
    pub(super) fn finish_taken(&self) -> Option<Taken> {
        let text = crate::files::read_optional(&self.paths.taken()).ok()?;
        let taken: Taken = serde_json::from_str(&text).ok()?;
        let network = taken.network()?;
        let fp = config::fingerprint(&network);
        let copy = self.paths.confirmed_network();
        let copy_fp = copy.as_ref().map(config::fingerprint);
        let copied = copy_fp.as_deref() == Some(fp.as_str());
        if !copied {
            // Noted long ago: another network was confirmed since.
            if copy_fp != taken.before {
                return None;
            }
            let (files, _) = self.paths.read().ok()?;
            let files = config::parse_network(&files).ok()?.network?;
            let edit_of_it = files.revision >= network.revision
                && copy.is_none_or(|c| c.revision < network.revision);
            if config::fingerprint(&files) != fp && !edit_of_it {
                return None;
            }
        }
        if let Err(e) = self.write_taken(&taken, &fp, copied) {
            self.events.error(format!("{e:#}"));
        }
        self.events.info(format!(
            "wanderland stopped while it wrote revision {} from \"{}\"; it is written now",
            network.revision, taken.via
        ));
        Some(taken)
    }

    /// Writes what is missing of `taken` (a network with the fingerprint
    /// `fp`; `copied`: the copy in the state directory holds it).
    fn write_taken(&self, taken: &Taken, fp: &str, copied: bool) -> Result<()> {
        let kept = crate::files::read_optional(&self.paths.ancestry())?;
        if kept.split_whitespace().next() != Some(fp) {
            crate::files::write_atomic(&self.paths.ancestry(), &taken.kept)?;
        }
        if let Some(sent) = &taken.sent
            && let Some(now) = taken.network()
        {
            let views = self.kept_views();
            let before = taken.before.as_deref();
            self.write_views(&views.followed_by(before, &now, sent.clone()));
        }
        if copied {
            return Ok(());
        }
        self.paths.finish_confirmed(&taken.network, &taken.local)
    }

    /// Keeps the network `taken` in the history of the revisions, as it
    /// came.
    pub(super) fn note_taken_revision(&mut self, taken: &Taken) {
        let Some(network) = taken.network() else {
            return;
        };
        let origin = Origin {
            via: Some(taken.via.clone()),
            ..Origin::new(api::ChangeKind::Sync)
        };
        let records = taken.incoming().map(|i| i.records).unwrap_or_default();
        if let Err(e) = self
            .revisions
            .note(&network, &records, Some(origin), history::now_ms())
        {
            warn!(
                "cannot keep revision {} in the history of the changes: {e:#}",
                network.revision
            );
        }
    }

    /// The network confirmed before `taken`, from the history.
    pub(super) fn taken_from(&self, taken: &Taken) -> Option<Network> {
        let before = taken.before.as_deref()?;
        self.revisions
            .networks(Known::KEEP)
            .into_iter()
            .rfind(|n| config::fingerprint(n) == before)
    }
}

#[cfg(test)]
mod tests {
    use std::panic::{AssertUnwindSafe, catch_unwind};

    use wanderlan_core::signed::names::{NAME_HEADER, NAME_LEN};
    use wanderlan_core::signed::{self, Name, Names, Record};
    use wanderlan_core::xeddsa::RANDOM_LEN;

    use super::*;
    use crate::files::cut;

    /// The box of site a, with the network of the servers a and b at
    /// revision 5 confirmed.
    struct TestBox {
        dir: std::path::PathBuf,
        paths: Paths,
        shared: Shared,
        a: SiteId,
        b: Identity,
    }

    impl Drop for TestBox {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    impl TestBox {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("wl-taken-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            let paths = Paths::new(dir.join("etc"), dir.join("state"));
            let shared = Shared::for_tests();
            let a = paths.create_identity().unwrap().id();
            let b = Identity::from_secret([2; 32]);
            let this = Self {
                dir,
                paths,
                shared,
                a,
                b,
            };
            this.paths.write_files(&this.config(5, false)).unwrap();
            this.start();
            this
        }

        /// The network at `revision`, with the site c of b (and another
        /// trunk of site a) or without.
        fn config(&self, revision: u64, c: bool) -> Config {
            let (a, b) = (self.a, self.b.id());
            let mut network = format!(
                "[network]\nvlans = \"10\"\nrevision = {revision}\n\n[site.a]\nid = \"{a}\"\naddress = \"192.0.2.1\"\n\n[site.b]\nid = \"{b}\"\naddress = \"192.0.2.2\"\n"
            );
            if c {
                let c = Identity::from_secret([3; 32]).id();
                network.push_str(&format!(
                    "\n[site.c]\nid = \"{c}\"\naddress = \"192.0.2.3\"\n"
                ));
            }
            let local = format!("self = \"a\"\ntrunk = \"eth{}\"\n", if c { 2 } else { 1 });
            match config::load(&network, &local).map(|o| o.loaded) {
                Ok(Loaded::Configured(cfg)) => cfg,
                other => panic!("not a configuration: {other:?}"),
            }
        }

        /// The daemon starts.
        fn start(&self) -> Controller {
            let (mut ctl, ..) = Controller::new(
                api::DEFAULT_NETWORK.into(),
                topology::DEFAULT_TAG,
                self.paths.clone(),
                &self.shared,
            );
            ctl.startup();
            ctl
        }

        /// The name b gives the network, and the header line b tells it
        /// with.
        fn name_of_b(&self) -> (Name, String) {
            let name = Name {
                server: self.b.id(),
                random: [9; NAME_LEN],
            };
            (name, Names::from(name).header(None))
        }

        /// The state directory as a version leaves it that knows no names
        /// of a network.
        fn as_of_an_older_version(&self) {
            std::fs::remove_file(self.paths.network_names()).unwrap();
            let text = std::fs::read_to_string(self.paths.signatures()).unwrap();
            let lines = text.lines().map(|l| l.split(" proof ").next().unwrap());
            let plain: String = lines.map(|l| format!("{l}\n")).collect();
            assert_ne!(plain, text);
            std::fs::write(self.paths.signatures(), plain).unwrap();
        }

        /// The daemon runs, confirms the network with c, signed by b, that
        /// the sync brought (`own`: put together with a change of a the
        /// others do not have), and dies once it wrote `files` of its
        /// files. True if it did not get to the end.
        fn dies(&self, files: usize, own: bool) -> bool {
            let mut ctl = self.start();
            if own {
                ctl.sync.own_change_up = true;
                ctl.keep_ancestry();
            }
            // (b told its name with the network.)
            let (name, told) = self.name_of_b();
            ctl.learn_names(self.b.id(), &told);
            let (old, new) = (self.config(5, false), self.config(6, true));
            let mut records = Records::default();
            for unit in signed::changes(&old.network, &new.network, &[]) {
                let random = [7; RANDOM_LEN];
                let mut record = Record::sign(&self.b, unit, 6, &new.network, &random);
                record.name(&self.b, &name, &new.network, &random);
                records.insert(record);
            }
            let checked = records.iter().map(|r| r.unit).collect();
            let pending = Pending {
                source: ChangeSource::Sync { peer: "b".into() },
                peer: Some(self.b.id()),
                lineage: Some(Lineage {
                    source: config::fingerprint(&new.network),
                    ancestry: Ancestry::new(5).child(&config::fingerprint(&old.network), 6),
                    own,
                }),
                records: Some(Incoming {
                    records,
                    checked: Some(checked),
                    upstream: true,
                    added: BTreeSet::new(),
                }),
                ..pending_here(&ctl, &new)
            };
            confirm_dies(&mut ctl, new, pending, files)
        }

        /// The daemon runs, confirms `now`, changed at this site, and dies
        /// once it wrote `files` of its files. True if it did not get to
        /// the end.
        fn dies_here(&self, now: Config, files: usize) -> bool {
            let mut ctl = self.start();
            let pending = pending_here(&ctl, &now);
            confirm_dies(&mut ctl, now, pending, files)
        }

        /// The daemon starts, finds that a peer has the network in effect,
        /// and stops.
        fn peer_has_it(&self) {
            let mut ctl = self.start();
            let fp = config::fingerprint(&ctl.confirmed.as_ref().unwrap().network);
            ctl.peer_has(&fp);
        }

        /// `network.toml`.
        fn text(&self) -> String {
            std::fs::read_to_string(self.paths.network()).unwrap()
        }

        /// The units of c are signed by b, none by a, with the name b gives
        /// the network.
        fn assert_signed_by_b(&self, ctl: &Controller, step: usize) {
            let (old, new) = (self.config(5, false), self.config(6, true));
            let now = &ctl.confirmed.as_ref().unwrap().network;
            for unit in signed::changes(&old.network, &new.network, &[]) {
                let record = ctl.signing.records.valid(now, &unit);
                assert_eq!(
                    record.map(|r| r.signer),
                    Some(self.b.id()),
                    "{unit} in step {step}"
                );
                let name = Names::from(self.name_of_b().0);
                assert!(
                    record.is_some_and(|r| r.named(now, &name)),
                    "{unit} in step {step}"
                );
            }
            assert!(ctl.signing.names.of_server(self.b.id()), "step {step}");
        }

        /// All that a signed is signed with the name it signs with, which
        /// the state directory holds as well.
        fn assert_named(&self, ctl: &Controller, at: &str) {
            let read = |path| std::fs::read_to_string(path).unwrap();
            let names = Names::parse(&read(self.paths.network_names()));
            assert_eq!(names, ctl.signing.names, "{at}");
            let records = Records::parse(&read(self.paths.signatures()));
            assert_eq!(records, ctl.signing.records, "{at}");
            let cfg = ctl.confirmed.as_ref().unwrap();
            let uplink = cfg.self_site().unwrap().uplink;
            let name = Names::from(names.own(self.a, uplink).unwrap());
            let own: Vec<_> = records.iter().filter(|r| r.signer == self.a).collect();
            assert!(!own.is_empty(), "{at}");
            for record in own {
                assert!(record.named(&cfg.network, &name), "{record:?}, {at}");
            }
        }
    }

    /// A change to `now` at this site, not confirmed yet.
    fn pending_here(ctl: &Controller, now: &Config) -> Pending {
        Pending {
            previous: ctl.config.clone(),
            deadline: Instant::now(),
            applied_at: std::time::Instant::now(),
            source: ChangeSource::Local,
            peer: None,
            files: None,
            lineage: None,
            fingerprint: config::fingerprint(&now.network),
            announced: None,
            sent: None,
            graced: Vec::new(),
            records: None,
            user: None,
            join: None,
        }
    }

    /// `ctl` confirms `now`, the change `pending`, and dies once it wrote
    /// `files` of its files. True if it did not get to the end.
    fn confirm_dies(ctl: &mut Controller, now: Config, pending: Pending, files: usize) -> bool {
        ctl.pending = Some(pending);
        ctl.set_config(Some(now));
        cut::after(Some(files));
        let end = catch_unwind(AssertUnwindSafe(|| ctl.confirm(false).unwrap()));
        cut::after(None);
        end.is_err()
    }

    /// Whether the network in effect holds a change of this site, and
    /// whether others have it.
    fn own(ctl: &Controller) -> Own {
        let now = &ctl.confirmed.as_ref().unwrap().network;
        ctl.sync.own(&config::fingerprint(now))
    }

    /// Runs `check` with the box after a crash at each step of the writing
    /// of a network of the sync, and whether `network.toml` held it
    /// already; last after no crash.
    fn at_each_step(name: &str, own: bool, check: impl Fn(&TestBox, usize, bool)) {
        for step in 0.. {
            let site = TestBox::new(name);
            let died = site.dies(step, own);
            let new = site.text().contains("revision = 6");
            check(&site, step, new);
            if !died {
                assert!(new);
                // (The note, the files, the copies, the ancestry and the
                // history, the signatures.)
                assert!(step >= 9, "cut off at {step} steps only");
                return;
            }
        }
    }

    /// The network with c is in effect with all that belongs to it.
    fn assert_taken(site: &TestBox, ctl: &Controller, step: usize) {
        let new = site.config(6, true);
        assert_eq!(ctl.confirmed.as_ref(), Some(&new), "step {step}");
        assert_eq!(site.paths.confirmed_network(), Some(new.network));
        site.assert_signed_by_b(ctl, step);
        let last = ctl.revisions.list().into_iter().max_by_key(|e| e.revision);
        let last = last.unwrap();
        assert_eq!(
            (last.revision, last.source, last.via, last.signers),
            (
                6,
                api::ChangeKind::Sync,
                Some("b".into()),
                vec!["b".to_string()]
            ),
            "step {step}"
        );
        assert!(!site.paths.taken().exists());
    }

    #[tokio::test]
    async fn a_network_of_the_sync_is_no_change_of_this_site_after_a_crash() {
        at_each_step("sync", false, |site, step, new| {
            // (And after another start.)
            for start in 0..2 {
                let ctl = site.start();
                assert!(!ctl.sync.own_change_up, "step {step}, start {start}");
                assert_eq!(own(&ctl), Own::Nothing, "step {step}, start {start}");
                if new {
                    assert_taken(site, &ctl, step);
                    let before = config::fingerprint(&site.config(5, false).network);
                    assert!(ctl.sync.ancestry.contains(&before), "step {step}");
                } else {
                    // The sync brings it again.
                    assert_eq!(ctl.confirmed, Some(site.config(5, false)), "step {step}");
                }
            }
        });
    }

    /// The view of the client that sent the change is there where the change
    /// is, wherever the daemon died; until then, the one before.
    #[tokio::test]
    async fn the_view_of_a_client_comes_with_its_change_after_a_crash() {
        for step in 0.. {
            let site = TestBox::new("view");
            let views = |ctl: &Controller| ctl.sync.client_views.get(&site.b.id()).cloned();
            let mut ctl = site.start();
            assert_eq!(views(&ctl), None);
            let old = site.config(5, false).network;
            ctl.sync.took_view(site.b.id(), old.clone(), &old);
            ctl.keep_views(&old);
            let new = site.config(6, true);
            let mut sent = new.network.clone();
            sent.revision = 7;
            let pending = Pending {
                source: ChangeSource::Sync { peer: "b".into() },
                peer: Some(site.b.id()),
                sent: Some(sent.clone()),
                ..pending_here(&ctl, &new)
            };
            let died = confirm_dies(&mut ctl, new, pending, step);
            drop(ctl);
            let holds = site.text().contains("revision = 6");
            for start in 0..2 {
                let ctl = site.start();
                let expected = if holds { &sent } else { &old };
                assert_eq!(
                    views(&ctl).as_ref(),
                    Some(expected),
                    "step {step}, start {start}"
                );
            }
            if !died {
                assert!(holds && step >= 9, "cut off at {step} steps only");
                return;
            }
        }
    }

    #[tokio::test]
    async fn a_start_that_is_cut_off_goes_on_with_the_next() {
        for start in 0.. {
            let site = TestBox::new("start");
            // Only `network.toml` is written.
            assert!(site.dies(2, false));
            cut::after(Some(start));
            let end = catch_unwind(AssertUnwindSafe(|| drop(site.start())));
            cut::after(None);
            let ctl = site.start();
            assert!(!ctl.sync.own_change_up, "start {start}");
            assert_taken(&site, &ctl, start);
            if end.is_ok() {
                assert!(start >= 7, "cut off at {start} steps only");
                return;
            }
        }
    }

    /// What was put together with a change of this site goes on counting
    /// as one that others do not have.
    #[tokio::test]
    async fn a_change_of_this_site_in_it_is_not_lost_in_a_crash() {
        at_each_step("own", true, |site, step, new| {
            // (And after another start.)
            for start in 0..2 {
                let ctl = site.start();
                assert!(ctl.sync.own_change_up, "step {step}, start {start}");
                if new {
                    assert_taken(site, &ctl, step);
                    assert_eq!(own(&ctl), Own::Unshared, "step {step}, start {start}");
                }
            }
            if new {
                site.peer_has_it();
                assert_eq!(own(&site.start()), Own::Shared, "step {step}");
            }
        });
    }

    #[tokio::test]
    async fn an_edit_by_hand_after_the_crash_is_a_change_of_this_site() {
        at_each_step("edit", false, |site, step, new| {
            let edit = site.text().replace("vlans = \"10\"", "vlans = \"10-11\"");
            std::fs::write(site.paths.network(), edit).unwrap();
            let ctl = site.start();
            let now = ctl.confirmed.as_ref().unwrap().network.clone();
            assert_eq!(now.vlans.to_string(), "10-11", "step {step}");
            assert_eq!(now.sites.len(), if new { 3 } else { 2 }, "step {step}");
            // Newer than what it was made from, which others have.
            assert_eq!(now.revision, if new { 7 } else { 6 }, "step {step}");
            assert!(ctl.sync.own_change_up, "step {step}");
            assert_eq!(own(&ctl), Own::Unshared, "step {step}");
            // Only the edit: c is still of b.
            let signed = ctl.signing.records.valid(&now, &Unit::Network);
            assert_eq!(signed.map(|r| r.signer), Some(site.a), "step {step}");
            if new {
                site.assert_signed_by_b(&ctl, step);
            }
            let last = ctl.revisions.list();
            let last = last.iter().max_by_key(|e| e.revision).unwrap();
            assert_eq!(last.source, api::ChangeKind::Files, "step {step}");
        });
    }

    /// An old `network.toml` put back (a backup) stays what it is at any
    /// start: the sync replaces it.
    #[tokio::test]
    async fn an_old_file_put_back_after_the_crash_is_no_edit() {
        at_each_step("backup", false, |site, step, _| {
            site.paths.write_files(&site.config(5, false)).unwrap();
            let ctl = site.start();
            assert_eq!(ctl.confirmed, Some(site.config(5, false)), "step {step}");
            assert!(!ctl.sync.own_change_up, "step {step}");
            assert_eq!(own(&ctl), Own::Nothing, "step {step}");
        });
    }

    /// What others have of this site (or not yet) stays so in a crash while
    /// another change is written: one of its own settings (the same network
    /// goes on), or one that the sync brings.
    #[tokio::test]
    async fn what_others_have_of_this_site_stays_so_in_a_crash() {
        for (shared, is) in [(false, Own::Unshared), (true, Own::Shared)] {
            for sync in [false, true] {
                for step in 0.. {
                    let site = TestBox::new("shared");
                    let (mut settings, new) = (site.config(5, false), site.config(6, true));
                    settings.network.vlans = "10-12".parse().unwrap();
                    assert!(!site.dies_here(settings.clone(), 99));
                    if shared {
                        site.peer_has_it();
                    }
                    assert_eq!(own(&site.start()), is);
                    let died = if sync {
                        site.dies(step, false)
                    } else {
                        settings.network.revision = 6;
                        settings.local = new.local;
                        site.dies_here(settings, step)
                    };
                    let taken = sync && site.text().contains("\"10\"");
                    for start in 0..2 {
                        assert_eq!(
                            own(&site.start()),
                            if taken { Own::Nothing } else { is },
                            "sync {sync}, step {step}, start {start}"
                        );
                    }
                    if !died {
                        assert_eq!(taken, sync);
                        break;
                    }
                }
            }
        }
    }

    /// A change made here stays one of this site, that no other has yet,
    /// at whichever step of its writing the daemon died.
    #[tokio::test]
    async fn a_change_made_here_is_one_of_this_site_after_a_crash() {
        for step in 0.. {
            let site = TestBox::new("here");
            let died = site.dies_here(site.config(5, true), step);
            let new = site.text().contains("revision = 6");
            for start in 0..2 {
                let at = format!("step {step}, start {start}");
                let ctl = site.start();
                assert_eq!(ctl.sync.own_change_up, new, "{at}");
                if new {
                    assert_made_here(&site, &ctl, &at);
                } else {
                    assert_eq!(ctl.confirmed, Some(site.config(5, false)), "{at}");
                    assert_eq!(own(&ctl), Own::Nothing, "{at}");
                }
            }
            if new {
                site.peer_has_it();
                assert_eq!(own(&site.start()), Own::Shared, "step {step}");
            }
            if !died {
                assert!(new);
                assert!(step >= 8, "cut off at {step} steps only");
                return;
            }
        }
    }

    /// The same for an edit by hand that a start takes, where that start is
    /// cut off; also after one of a network of the sync.
    #[tokio::test]
    async fn an_edit_by_hand_is_one_of_this_site_after_a_crash_at_the_start() {
        for taken in [false, true] {
            for step in 0.. {
                let site = TestBox::new("hand");
                if taken {
                    assert!(site.dies(2, false));
                    let edit = site.text().replace("vlans = \"10\"", "vlans = \"10-11\"");
                    std::fs::write(site.paths.network(), edit).unwrap();
                } else {
                    site.paths.write_files(&site.config(6, true)).unwrap();
                }
                cut::after(Some(step));
                let end = catch_unwind(AssertUnwindSafe(|| drop(site.start())));
                cut::after(None);
                for start in 0..2 {
                    let at = format!("taken {taken}, step {step}, start {start}");
                    let ctl = site.start();
                    assert!(ctl.sync.own_change_up, "{at}");
                    if taken {
                        assert_eq!(own(&ctl), Own::Unshared, "{at}");
                        let now = &ctl.confirmed.as_ref().unwrap().network;
                        let signed = ctl.signing.records.valid(now, &Unit::Network);
                        assert_eq!(signed.map(|r| r.signer), Some(site.a), "{at}");
                        site.assert_signed_by_b(&ctl, step);
                    } else {
                        assert_made_here(&site, &ctl, &at);
                    }
                }
                if end.is_ok() {
                    assert!(step >= 5, "cut off at {step} steps only");
                    break;
                }
            }
        }
    }

    /// The network with c is in effect, made and signed here; no other site
    /// has it.
    fn assert_made_here(site: &TestBox, ctl: &Controller, at: &str) {
        let (old, new) = (site.config(5, false), site.config(6, true));
        let now = &ctl.confirmed.as_ref().unwrap().network;
        assert_eq!(*now, new.network, "{at}");
        assert_eq!(own(ctl), Own::Unshared, "{at}");
        let before = config::fingerprint(&old.network);
        assert!(ctl.sync.ancestry.contains(&before), "{at}");
        for unit in signed::changes(&old.network, &new.network, &[]) {
            let record = ctl.signing.records.valid(now, &unit);
            assert_eq!(record.map(|r| r.signer), Some(site.a), "{unit}, {at}");
        }
        site.assert_named(ctl, at);
    }

    /// After the update from a version that knows no names of a network, all
    /// that this site signed gets the name, at whichever step the daemon
    /// died. That is no change of this site, and what others have of one
    /// stays so. After the start it looks whether its peers have these
    /// signatures: what it knew of that is gone with the crash.
    #[tokio::test]
    async fn the_name_in_old_signatures_is_no_change_of_this_site() {
        for is in [Own::Nothing, Own::Unshared, Own::Shared] {
            for step in 0.. {
                let site = TestBox::new("naming");
                let b = site.b.id();
                if is != Own::Nothing {
                    assert!(!site.dies_here(site.config(5, true), 99));
                }
                if is == Own::Shared {
                    site.peer_has_it();
                }
                let before = site.start();
                assert_eq!(own(&before), is);
                site.as_of_an_older_version();
                let plain = std::fs::read_to_string(site.paths.signatures()).unwrap();
                cut::after(Some(step));
                let end = catch_unwind(AssertUnwindSafe(|| {
                    let mut ctl = site.start();
                    let wanted = ctl.signing.bump_wanted;
                    // (Once b announces the same content.)
                    ctl.count_on_for_records();
                    wanted
                }));
                cut::after(None);
                for start in 0..2 {
                    let at = format!("{is:?}, step {step}, start {start}");
                    let mut ctl = site.start();
                    site.assert_named(&ctl, &at);
                    let network = |c: &Controller| {
                        config::fingerprint(&c.confirmed.as_ref().unwrap().network)
                    };
                    assert_eq!(network(&ctl), network(&before), "{at}");
                    assert_eq!(own(&ctl), is, "{at}");
                    assert_eq!(ctl.sync.own_change_up, before.sync.own_change_up, "{at}");
                    let mut probes = BTreeMap::<SiteId, probe::PeerProbe>::new();
                    let probe = probes.entry(b).or_default();
                    (probe.reachable, probe.signs) = (true, true);
                    let asks = |c: &Controller| {
                        c.names_from(&[(b, TunnelKind::Server)], &probes, Instant::now())
                    };
                    assert_eq!(asks(&ctl), Some(b), "{at}");
                    let network = render_network(&ctl.confirmed.as_ref().unwrap().network);
                    let text = with_records(network, &Records::parse(&plain));
                    ctl.learn_names(b, &with_names(text, &site.name_of_b().1));
                    assert!(ctl.signing.bump_wanted && ctl.signing.unsent, "{at}");
                    assert_eq!(asks(&ctl), None, "{at}");
                }
                if let Ok(wanted) = end {
                    assert!(wanted, "the others get them with the next revision");
                    assert!(step >= 8, "cut off at {step} steps only");
                    break;
                }
            }
        }
    }

    /// The same at a client, whose server tells it the name.
    #[tokio::test]
    async fn the_name_of_the_server_of_a_client_is_there_after_a_crash() {
        for step in 0.. {
            let site = TestBox::new("client");
            let b = site.b.id();
            let mut client = site.config(6, false);
            client.network.site_mut(site.a).unwrap().uplink = Some(b);
            site.paths.write_files(&client).unwrap();
            let before = site.start();
            assert!(!before.signing.names.of_uplink(b));
            let (_, told) = site.name_of_b();
            cut::after(Some(step));
            let end = catch_unwind(AssertUnwindSafe(|| {
                site.start().learn_names(b, &told);
            }));
            cut::after(None);
            let mut ctl = site.start();
            let at = format!("step {step}");
            if ctl.signing.names.of_uplink(b) {
                site.assert_named(&ctl, &at);
            }
            // (It asks after the start.)
            ctl.learn_names(b, &told);
            assert!(ctl.signing.names.of_uplink(b), "{at}");
            site.assert_named(&ctl, &at);
            assert_eq!(own(&ctl), own(&before), "{at}");
            if end.is_ok() {
                assert!(step >= 3, "cut off at {step} steps only");
                return;
            }
        }
    }

    /// A peer that fetches the network has the change in it: the names and
    /// signatures before it hide nothing.
    #[tokio::test]
    async fn a_peer_that_fetches_the_network_with_its_names_has_the_change() {
        let site = TestBox::new("fetched");
        assert!(!site.dies_here(site.config(5, true), 99));
        let mut ctl = site.start();
        assert_eq!(own(&ctl), Own::Unshared);
        let text = |c: &Controller, network: &Network| {
            let text = with_base(render_network(network), &c.sync.ancestry);
            let text = with_names(with_records(text, &c.signing.records), &c.names_header());
            assert!(text.starts_with(NAME_HEADER), "{text}");
            text
        };
        // (Another network: the one before.)
        ctl.fetched_from_here(&text(&ctl, &site.config(5, false).network));
        assert_eq!(own(&ctl), Own::Unshared);
        let now = ctl.confirmed.as_ref().unwrap().network.clone();
        ctl.fetched_from_here(&text(&ctl, &now));
        assert_eq!(own(&ctl), Own::Shared);
    }

    /// Names of a network that never was in effect here (a join that was
    /// taken back) are none of the one that is.
    #[tokio::test]
    async fn the_names_of_a_join_that_was_taken_back_are_gone() {
        let site = TestBox::new("stale");
        let stale = [site.a, site.b.id()].map(|server| Name {
            server,
            random: [1; NAME_LEN],
        });
        let mut names = Names::default();
        stale.into_iter().for_each(|n| names.add(n));
        std::fs::remove_file(site.paths.signatures()).unwrap();
        std::fs::write(site.paths.network_names(), names.render()).unwrap();
        let mut ctl = site.start();
        let names: Vec<&Name> = ctl.signing.names.iter().collect();
        assert_eq!(names.len(), 1);
        assert!(names[0].server == site.a && !stale.contains(names[0]));
        site.assert_named(&ctl, "a new name");
        ctl.forget_network_names();
        assert_eq!(ctl.signing.names, Names::default());
        assert!(!site.paths.network_names().exists());
    }

    /// A note that was left behind says nothing about another network that
    /// was confirmed since.
    #[tokio::test]
    async fn an_old_note_changes_nothing() {
        let site = TestBox::new("old");
        assert!(site.dies(1, false));
        let note = std::fs::read_to_string(site.paths.taken()).unwrap();
        assert!(!site.dies(99, false));
        // Site c is gone again.
        site.paths.write_files(&site.config(7, false)).unwrap();
        site.start();
        std::fs::write(site.paths.taken(), note).unwrap();
        let ctl = site.start();
        assert_eq!(ctl.confirmed, Some(site.config(7, false)));
        assert!(!site.paths.taken().exists());
    }
}
