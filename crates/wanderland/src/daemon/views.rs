//! The view each client of this site sent last, kept over a start.
//!
//! The next change of a client is made from what it sent last, not from what
//! became of that here (put together with a change of this site, say), until it
//! fetches it. No network of the history is that view. A server that forgot it
//! with a start would compare the next change with an older one: a change
//! taken back since would look like none, and be lost.
//!
//! One file in the state directory, written whole and put in place at once (a
//! crash leaves the one before): the views by client, as `network.toml`, and
//! the network they belong to. It is written with each network in effect, after
//! its copy; one that was being written when the daemon stopped comes with that
//! network (see [`super::taken`]). A file that belongs to another network (an
//! earlier version ran in between, which does not write it), that cannot be
//! read, or is missing, tells nothing: as before the first change of a client.
//!
//! A view from there is only what a change is compared with. Nothing of it gets
//! into the network: that takes what the client sends, with its signatures.

use serde::{Deserialize, Serialize};

use super::*;

/// The views as they are kept.
#[derive(Debug, Default, Serialize, Deserialize)]
pub(super) struct Views {
    /// The network in effect ([`Views::stamp`]).
    network: String,
    /// The views by client.
    views: BTreeMap<SiteId, String>,
}

impl Views {
    /// The content of `network` and its revision.
    fn stamp(network: &Network) -> String {
        format!("{} {}", config::fingerprint(network), network.revision)
    }

    /// The view `sent` of `client` came with `now`, made here from the network
    /// with the fingerprint `before`. (The others stay, where the file was
    /// written with that network, or with `now` already.)
    pub(super) fn followed_by(
        mut self,
        before: Option<&str>,
        now: &Network,
        (client, sent): (SiteId, String),
    ) -> Self {
        let of = self.network.split(' ').next();
        if of != before && of != Some(config::fingerprint(now).as_str()) {
            self.views.clear();
        }
        self.views.insert(client, sent);
        self.network = Self::stamp(now);
        self
    }
}

impl Controller {
    /// Keeps the views, as of the network `now` in effect.
    pub(super) fn keep_views(&self, now: &Network) {
        let views = &self.sync.client_views;
        if views.is_empty() {
            return;
        }
        let views = Views {
            network: Views::stamp(now),
            views: views
                .iter()
                .map(|(id, view)| (*id, render_network(view)))
                .collect(),
        };
        self.write_views(&views);
    }

    /// At a start: the views kept with the network `last`, in effect until
    /// then, of the sites that are in the network `now`.
    pub(super) fn load_views(&mut self, last: &Network, now: &Network) {
        let kept = self.kept_views();
        if kept.network != Views::stamp(last) {
            return;
        }
        for (id, text) in kept.views {
            let view = config::parse_network(&text).ok().and_then(|p| p.network);
            if let Some(view) = view.filter(|_| now.site(id).is_some()) {
                self.sync.client_views.insert(id, view);
            }
        }
    }

    /// The views as they are kept (none where that cannot be read).
    pub(super) fn kept_views(&self) -> Views {
        let text = crate::files::read_optional(&self.paths.client_views()).unwrap_or_default();
        if text.is_empty() {
            return Views::default();
        }
        serde_json::from_str(&text).unwrap_or_else(|e| {
            let path = self.paths.client_views();
            warn!("{} is not used: {e}", path.display());
            Views::default()
        })
    }

    /// Writes `views`. Where that fails, the next start goes without.
    pub(super) fn write_views(&self, views: &Views) {
        let written = serde_json::to_string(views)
            .map_err(anyhow::Error::from)
            .and_then(|text| crate::files::write_atomic(&self.paths.client_views(), &text));
        if let Err(e) = written {
            warn!("{e:#}");
        }
    }
}
