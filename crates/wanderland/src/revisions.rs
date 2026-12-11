//! The confirmed revisions of a network, kept in its state directory for
//! `wanderlan history` and `wanderlan revert`: `history/<revision>.toml`,
//! the network as a peer gets it (its signatures as header lines), and
//! `history/history.json`, when, how and by whom each came and how many
//! lines it changed. At most the last [`KEEP`] revisions and [`MAX_BYTES`]
//! of texts (the newest is always kept); a reset removes them with the rest
//! of the state.
//!
//! Every way to a confirmed network notes it here (a change made here, a
//! sync, a join, files edited by hand, the daemon's own steps); its
//! signatures follow when they settle (they come after the network).

use std::path::{Path, PathBuf};

use anyhow::Result;
use wanderlan_core::api::{ChangeEntry, ChangeKind, KeptRevision, RevisionDiff};
use wanderlan_core::config::{Network, fingerprint, parse_network, render_network, unified_diff};
use wanderlan_core::identity::SiteId;
use wanderlan_core::signed::{HEADER, Records};

use crate::files::{read_optional, write_atomic};

/// Revisions kept at most.
pub const KEEP: usize = 100;
/// Bytes of the kept texts at most.
pub const MAX_BYTES: u64 = 10 * 1024 * 1024;
/// The directory in the state directory of the network.
const DIR: &str = "history";
/// The file with the entries, in [`DIR`].
const INDEX: &str = "history.json";
/// Before a signature in a network text (the start of [`HEADER`]).
const RECORD_PREFIX: &str = "# wanderlan: ";

/// How a revision came to this site (the network does not tell).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    /// How.
    pub source: ChangeKind,
    /// The peer it came through, or the site that joined.
    pub via: Option<String>,
    /// The Unix user who made it here.
    pub user: Option<String>,
}

impl Origin {
    /// From `source`, through nobody, by nobody known.
    pub fn new(source: ChangeKind) -> Self {
        Self {
            source,
            via: None,
            user: None,
        }
    }
}

/// The kept revisions of one network.
#[derive(Debug)]
pub struct Revisions {
    dir: PathBuf,
    /// The oldest first.
    entries: Vec<ChangeEntry>,
    keep: usize,
    max_bytes: u64,
}

impl Revisions {
    /// The revisions kept in `state_dir` (none where its file is missing
    /// or does not read).
    pub fn load(state_dir: &Path) -> Self {
        let dir = state_dir.join(DIR);
        let entries = read_optional(&dir.join(INDEX))
            .ok()
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default();
        Self {
            dir,
            entries,
            keep: KEEP,
            max_bytes: MAX_BYTES,
        }
    }

    /// Forgets them (their files went with a reset).
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// The entries, the newest first.
    pub fn list(&self) -> Vec<ChangeEntry> {
        self.entries.iter().rev().cloned().collect()
    }

    /// Notes the confirmed `network` with the signatures this site has
    /// (`records`). A newer revision is kept with `origin` (`None`: only
    /// the signatures of the newest revision are brought up to date,
    /// nothing new is kept); the newest again with its signatures where
    /// they changed, with another content in its place. An older revision
    /// than the newest kept is not kept and the later ones stay: an old
    /// `network.toml` read at a start (the sync replaces it), a change the
    /// uplink refused taken back.
    pub fn note(
        &mut self,
        network: &Network,
        records: &Records,
        origin: Option<Origin>,
        now_ms: u64,
    ) -> Result<()> {
        let fp = fingerprint(network);
        let text = format!(
            "{}{}",
            records.render(RECORD_PREFIX),
            render_network(network)
        );
        let signers = signers(network, records);
        if let Some(last) = self.entries.last_mut()
            && last.revision == network.revision
            && last.fingerprint == fp
        {
            let path = self.dir.join(file_name(network.revision));
            if last.signers != signers || read_optional(&path)? != text {
                last.signers = signers;
                write_atomic(&path, &text)?;
                self.save()?;
            }
            return Ok(());
        }
        let Some(origin) = origin else {
            return Ok(());
        };
        match self.entries.last() {
            // Older than the newest: the history that came after it is
            // what `wanderlan revert --to` needs now.
            Some(last) if last.revision > network.revision => return Ok(()),
            // The newest revision number again (another content): it
            // takes the place of that one only.
            Some(last) if last.revision == network.revision => {
                self.entries.pop();
            }
            _ => {}
        }
        let before = match self.entries.last() {
            Some(e) => self.network_text(e.revision)?,
            None => String::new(),
        };
        let (added, removed) = count(&unified_diff("a", &before, "b", &strip(&text)));
        write_atomic(&self.dir.join(file_name(network.revision)), &text)?;
        self.entries.push(ChangeEntry {
            revision: network.revision,
            time_ms: now_ms,
            source: origin.source,
            via: origin.via,
            signers,
            user: origin.user,
            added,
            removed,
            fingerprint: fp,
        });
        self.prune();
        self.save()
    }

    /// The newest `count` networks kept, the oldest of them first (one
    /// whose text does not read is left out).
    pub fn networks(&self, count: usize) -> Vec<Network> {
        let from = self.entries.len().saturating_sub(count);
        self.entries
            .iter()
            .skip(from)
            .filter_map(|e| {
                let text = self.network_text(e.revision).ok()?;
                parse_network(&text).ok()?.network
            })
            .collect()
    }

    /// The text of a kept revision, with its signatures.
    pub fn text(&self, revision: u64) -> Result<KeptRevision, String> {
        self.find(revision)?;
        let network =
            read_optional(&self.dir.join(file_name(revision))).map_err(|e| format!("{e:#}"))?;
        Ok(KeptRevision { revision, network })
    }

    /// What a kept revision changed against the one kept before it.
    pub fn diff(&self, revision: u64) -> Result<RevisionDiff, String> {
        let at = self.find(revision)?;
        let previous = at.checked_sub(1).map(|i| self.entries[i].revision);
        let read = |r: u64| self.network_text(r).map_err(|e| format!("{e:#}"));
        let old = previous.map(read).transpose()?.unwrap_or_default();
        let new = read(revision)?;
        let old_label = previous.map_or_else(
            || "nothing kept before".to_string(),
            |p| format!("revision {p}/network.toml"),
        );
        Ok(RevisionDiff {
            revision,
            previous,
            diff: unified_diff(
                &old_label,
                &old,
                &format!("revision {revision}/network.toml"),
                &new,
            ),
        })
    }

    /// Where `revision` is in the entries.
    fn find(&self, revision: u64) -> Result<usize, String> {
        self.entries
            .iter()
            .position(|e| e.revision == revision)
            .ok_or_else(|| match (self.entries.first(), self.entries.last()) {
                (Some(first), Some(last)) => format!(
                    "revision {revision} is not kept on this site (it keeps revisions {} to {})",
                    first.revision, last.revision
                ),
                _ => format!("revision {revision} is not kept on this site (it keeps none yet)"),
            })
    }

    /// `network.toml` of a kept revision, without its signatures.
    fn network_text(&self, revision: u64) -> Result<String> {
        Ok(strip(&read_optional(&self.dir.join(file_name(revision)))?))
    }

    /// The oldest go while more than `keep` are kept or their texts take
    /// more than `max_bytes`; the newest stays.
    fn prune(&mut self) {
        let size = |e: &ChangeEntry| {
            std::fs::metadata(self.dir.join(file_name(e.revision))).map_or(0, |m| m.len())
        };
        let mut total: u64 = self.entries.iter().map(size).sum();
        let mut drop = 0;
        while self.entries.len() - drop > 1
            && (self.entries.len() - drop > self.keep || total > self.max_bytes)
        {
            total = total.saturating_sub(size(&self.entries[drop]));
            drop += 1;
        }
        for gone in self.entries.drain(..drop) {
            let _ = std::fs::remove_file(self.dir.join(file_name(gone.revision)));
        }
    }

    fn save(&self) -> Result<()> {
        let text = serde_json::to_string_pretty(&self.entries)?;
        write_atomic(&self.dir.join(INDEX), &format!("{text}\n"))
    }
}

/// The file of a revision.
fn file_name(revision: u64) -> String {
    format!("{revision}.toml")
}

/// A network text without the header lines of its signatures.
fn strip(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for line in text.lines().filter(|l| !l.starts_with(HEADER)) {
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// Lines added and removed in a unified diff.
fn count(diff: &str) -> (usize, usize) {
    let lines = || {
        diff.lines()
            .filter(|l| !l.starts_with("+++") && !l.starts_with("---"))
    };
    (
        lines().filter(|l| l.starts_with('+')).count(),
        lines().filter(|l| l.starts_with('-')).count(),
    )
}

/// The sites that signed the changes of `network`: the valid signatures
/// numbered with its revision, by name.
pub fn signers(network: &Network, records: &Records) -> Vec<String> {
    let mut ids: Vec<SiteId> = records
        .iter()
        .filter(|r| r.seq == network.revision && r.verifies(network))
        .map(|r| r.signer)
        .collect();
    ids.sort();
    ids.dedup();
    let mut names: Vec<String> = ids.into_iter().map(|id| network.label(id)).collect();
    names.sort();
    names
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;
    use wanderlan_core::config::Site;
    use wanderlan_core::identity::Identity;
    use wanderlan_core::signed::{Record, Unit};

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("wanderland-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn network(revision: u64, mss: u16) -> Network {
        let mut n = Network::new("10".parse().unwrap());
        n.revision = revision;
        n.mss = Some(mss);
        n.sites = vec![Site::new("hq", Ipv4Addr::new(10, 0, 0, 1))];
        n
    }

    /// Each revision once, with how it came and what it changed; the
    /// signatures of the newest follow; the oldest go past the limits.
    #[test]
    fn revisions_are_kept_signed_and_bounded() {
        let dir = temp_dir("revisions");
        let mut kept = Revisions::load(&dir);
        let none = Records::default();
        let local = || Some(Origin::new(ChangeKind::Local));
        kept.note(&network(1, 1300), &none, local(), 10).unwrap();
        let sync = Origin {
            via: Some("hq".into()),
            ..Origin::new(ChangeKind::Sync)
        };
        let second = network(2, 1200);
        kept.note(&second, &none, Some(sync), 20).unwrap();
        // The same again (a restart): nothing new.
        kept.note(&second, &none, local(), 30).unwrap();
        let list = kept.list();
        assert_eq!(list.len(), 2);
        assert_eq!((list[0].revision, list[0].source), (2, ChangeKind::Sync));
        assert_eq!(list[0].via.as_deref(), Some("hq"));
        assert_eq!((list[0].added, list[0].removed), (2, 2), "revision and mss");
        let diff = kept.diff(2).unwrap();
        assert_eq!(diff.previous, Some(1));
        assert!(diff.diff.contains("+mss = 1200"), "{}", diff.diff);
        assert_eq!(kept.diff(1).unwrap().previous, None);
        assert!(kept.diff(7).unwrap_err().contains("revisions 1 to 2"));
        // Its signature comes after it: kept with the text, its signer named.
        let me = Identity::from_secret([7; 32]);
        let mut signed = Records::default();
        signed.insert(Record::sign(&me, Unit::Network, 2, &second, &[1; 64]));
        kept.note(&second, &signed, None, 40).unwrap();
        assert_eq!(kept.list()[0].signers, [me.id().fingerprint()]);
        let text = kept.text(2).unwrap().network;
        assert_eq!(Records::parse(&text), signed);
        assert!(!kept.diff(2).unwrap().diff.contains("sig"));
        // The networks themselves, the newest last.
        let versions = |n: &[Network]| {
            n.iter()
                .map(|n| (n.revision, fingerprint(n)))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            versions(&kept.networks(9)),
            versions(&[network(1, 1300), second.clone()])
        );
        assert_eq!(versions(&kept.networks(1)), versions(&[second]));
        // Read back as written.
        assert_eq!(Revisions::load(&dir).list(), kept.list());
        // The last 100.
        for revision in 3..=105 {
            kept.note(&network(revision, 1300), &none, local(), revision)
                .unwrap();
        }
        let list = kept.list();
        assert_eq!(list.len(), KEEP);
        assert_eq!(list.last().map(|e| e.revision), Some(6));
        assert!(!dir.join(DIR).join("5.toml").exists());
        assert!(dir.join(DIR).join("6.toml").exists());
        // At most so many bytes, the newest always.
        kept.max_bytes = 1;
        kept.note(&network(106, 1300), &none, local(), 106).unwrap();
        assert_eq!(kept.list().len(), 1);
        assert_eq!(std::fs::read_dir(dir.join(DIR)).unwrap().count(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An old `network.toml` read at a start is not kept and takes nothing
    /// away; the newest revision number with another content replaces only
    /// that one.
    #[test]
    fn an_older_revision_leaves_the_later_ones() {
        let dir = temp_dir("older-revision");
        let mut kept = Revisions::load(&dir);
        let none = Records::default();
        let files = || Some(Origin::new(ChangeKind::Files));
        for (revision, mss) in [(1, 1301), (2, 1302), (3, 1303)] {
            kept.note(&network(revision, mss), &none, files(), revision)
                .unwrap();
        }
        kept.note(&network(0, 1200), &none, files(), 4).unwrap();
        let revisions =
            |kept: &Revisions| -> Vec<u64> { kept.list().iter().map(|e| e.revision).collect() };
        assert_eq!(revisions(&kept), [3, 2, 1]);
        assert!(dir.join(DIR).join("3.toml").exists());
        assert!(!dir.join(DIR).join("0.toml").exists());
        let again = network(3, 1250);
        kept.note(&again, &none, files(), 5).unwrap();
        assert_eq!(revisions(&kept), [3, 2, 1]);
        assert_eq!(kept.list()[0].fingerprint, fingerprint(&again));
        let diff = kept.diff(3).unwrap();
        assert_eq!(diff.previous, Some(2));
        assert!(
            diff.diff.contains("-mss = 1302\n+mss = 1250"),
            "{}",
            diff.diff
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
