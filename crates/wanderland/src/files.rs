//! Configuration files on disk.
//!
//! `/etc/wanderlan/{network,local}.toml` always hold the confirmed
//! configuration, except while a change made by editing the files is
//! pending. A copy of the last confirmed files is kept in the state
//! directory, together with a marker for such pending file changes, so that
//! a restart during a pending change falls back to the confirmed state; so
//! does a restart with files that do not load (a crash between writing the
//! two).
//!
//! The daemon runs as root with the group `wanderlan`, whose members use it
//! without root: the directories it makes are not writable by the group
//! (0750, also those an older version made, see [`Layout::scan_report`]),
//! nor are the files of its state (0640, see [`write_atomic`]; also those
//! an older version wrote, see [`Layout::secure`]), and it
//! follows no symbolic link when it reads a file ([`read_optional`]), so
//! nobody gets it to copy a file of root's.

use std::path::{Path, PathBuf};

/// The `network.toml` of a site that is not configured. The package does
/// not ship the files: the daemon writes the templates where they are
/// missing, and back on reset.
const TEMPLATE_NETWORK: &str = include_str!("../../../packaging/etc/network.toml");
/// The `local.toml` of a site that is not configured.
const TEMPLATE_LOCAL: &str = include_str!("../../../packaging/etc/local.toml");
/// Name of `network.toml` (and of its `[network]` table) in older versions.
const OLD_NAME: &str = "mesh";

use anyhow::{Context as _, Result};
use wanderlan_core::api::NetworkFiles;
use wanderlan_core::config::{Config, FastStop, Local, render_local, render_network};
use wanderlan_core::identity::Identity;

/// The directory of the other networks of the box, in the configuration and
/// in the state directory (`networks/<name>`).
pub const NETWORKS_DIR: &str = "networks";
/// The file with the tag of a network (in its state directory).
const TAG_FILE: &str = "tag";
/// What a reset of the default network keeps in its state directory: it
/// belongs to the box (the other networks, the sysctls a breakout changed,
/// the RPS values and the TCP congestion control before wanderlan, the
/// clsact qdiscs wanderlan added, the lane relay's record of what it
/// changed, which the relay removes itself once no network has tunnels with
/// lanes; the addresses DHCP gave the box interfaces, where those of the
/// network go with them).
const BOX_STATE: &[&str] = &[
    NETWORKS_DIR,
    "breakout-sysctl",
    "rps-before",
    "tcp-congestion-before",
    "clsact",
    crate::relay::RECORD,
    crate::boxif::STATE_FILE,
];
/// What a reset of another network keeps: its tag.
const NETWORK_STATE: &[&str] = &[TAG_FILE];
/// The form of `network.toml` the daemon writes: the sites by identity.
const CURRENT_FORMAT: u8 = 3;
/// The tags the other networks can get (`x` is the default network's).
const TAGS: &str = "abcdefghijklmnopqrstuvwyz0123456789";

/// File locations of one network.
#[derive(Debug, Clone)]
pub struct Paths {
    /// `/etc/wanderlan` (`/etc/wanderlan/networks/<name>`).
    pub config_dir: PathBuf,
    /// `/var/lib/wanderlan` (`/var/lib/wanderlan/networks/<name>`).
    pub state_dir: PathBuf,
    /// What a reset keeps in the state directory.
    keep: &'static [&'static str],
}

/// What [`Paths::restore_confirmed`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PutBack {
    /// A confirmed configuration, which the files hold again. Without one
    /// they were those of a first configuration.
    pub confirmed: bool,
    /// Files that were rejected: they are kept as `*.rejected`.
    pub rejected: bool,
}

/// A network found in the state directory.
struct Found {
    name: String,
    tag: char,
    /// Its number: the order the networks were added in.
    seq: Option<u64>,
    added: std::time::SystemTime,
    file: PathBuf,
}

/// Where the networks of the box are.
#[derive(Debug, Clone)]
pub struct Layout {
    /// `/etc/wanderlan`.
    pub config_dir: PathBuf,
    /// `/var/lib/wanderlan`.
    pub state_dir: PathBuf,
}

impl Layout {
    /// The files of network `name`.
    pub fn paths(&self, name: &str) -> Paths {
        if name == wanderlan_core::api::DEFAULT_NETWORK {
            return Paths::new(self.config_dir.clone(), self.state_dir.clone());
        }
        Paths {
            config_dir: self.config_dir.join(NETWORKS_DIR).join(name),
            state_dir: self.state_dir.join(NETWORKS_DIR).join(name),
            keep: NETWORK_STATE,
        }
    }

    /// The networks of the box with their tags: the default network first,
    /// then the others in the order they were added.
    pub fn scan(&self) -> Vec<(String, char)> {
        self.scan_report().0
    }

    /// [`Layout::scan`], and what is wrong with the files of the networks
    /// (a second network with the tag of another one is left out, as is one
    /// with a symbolic link where one of its directories belongs, its
    /// confirmed copy included; the default network does not follow one
    /// there, see [`Paths::confirmed_copy`]). A tag
    /// file of an older version (without the number of the network) gets
    /// one, in the order of the times of the files. The directories of the
    /// networks are made writable by root only ([`Layout::secure`]).
    pub fn scan_report(&self) -> (Vec<(String, char)>, Vec<String>) {
        let mut warnings = self.secure();
        let mut found: Vec<Found> = Vec::new();
        let dir = self.state_dir.join(NETWORKS_DIR);
        // A link is not followed (see `secure`): the networks in it are not
        // this daemon's.
        let others = [&dir, &self.config_dir.join(NETWORKS_DIR)];
        let linked = others.into_iter().find(|d| !no_link(d));
        if let Some(linked) = linked {
            warnings.push(format!(
                "the networks besides the default one are left out: {} is no directory of its own",
                linked.display()
            ));
        }
        let entries = std::fs::read_dir(&dir).into_iter().flatten().flatten();
        for entry in entries.filter(|_| linked.is_none()) {
            let name = entry.file_name().to_string_lossy().into_owned();
            if wanderlan_core::api::network_name_error(&name).is_some() {
                continue;
            }
            let paths = self.paths(&name);
            let confirmed = paths.confirmed_dir();
            let own = [&paths.state_dir, &paths.config_dir, &confirmed];
            if let Some(bad) = own.into_iter().find(|d| !no_link(d)) {
                warnings.push(format!(
                    "network \"{name}\" is left out: {} is no directory of its own",
                    bad.display()
                ));
                continue;
            }
            let file = entry.path().join(TAG_FILE);
            let Ok(text) = read_optional(&file) else {
                continue;
            };
            let mut words = text.split_whitespace();
            let Some(tag) = words
                .next()
                .and_then(|w| w.chars().next())
                .filter(|c| TAGS.contains(*c))
            else {
                continue;
            };
            let seq = words.next().and_then(|w| w.parse::<u64>().ok());
            let added = std::fs::metadata(&file)
                .and_then(|m| m.modified())
                .unwrap_or(std::time::UNIX_EPOCH);
            found.push(Found {
                name,
                tag,
                seq,
                added,
                file,
            });
        }
        // Numbered ones in their order, the others after them by time.
        found.sort_by(|a, b| {
            (a.seq.unwrap_or(u64::MAX), a.added, &a.name).cmp(&(
                b.seq.unwrap_or(u64::MAX),
                b.added,
                &b.name,
            ))
        });
        let mut kept: Vec<Found> = Vec::new();
        for f in found {
            if let Some(first) = kept.iter().find(|k| k.tag == f.tag) {
                warnings.push(format!(
                    "network \"{}\" has the tag {} of network \"{}\" ({}); it is left out until it has a tag of its own",
                    f.name,
                    f.tag,
                    first.name,
                    f.file.display()
                ));
                continue;
            }
            kept.push(f);
        }
        let mut next = kept.iter().filter_map(|f| f.seq).max().unwrap_or(0);
        for f in &mut kept {
            if f.seq.is_none() {
                next += 1;
                f.seq = Some(next);
                if let Err(e) = write_atomic(&f.file, &format!("{} {next}\n", f.tag)) {
                    warnings.push(format!("{e:#}"));
                }
            }
        }
        let mut out = vec![(
            wanderlan_core::api::DEFAULT_NETWORK.to_string(),
            wanderlan_core::topology::DEFAULT_TAG,
        )];
        out.extend(kept.into_iter().map(|f| (f.name, f.tag)));
        (out, warnings)
    }

    /// How long the connections of the breakouts outlive a stop (seconds;
    /// `None`: not at all): the shortest `breakout_keep` of the networks of
    /// the box, the default where none can be read.
    pub fn breakout_keep(&self) -> Option<u32> {
        self.locals()
            .map(|local| local.breakout_keep)
            .min_by_key(|keep| keep.0)
            .unwrap_or_default()
            .secs()
    }

    /// Whether the kernel hurries while wanderlan stops: not where one of
    /// the networks of the box has `fast_stop = "off"`.
    pub fn fast_stop(&self) -> FastStop {
        if self.locals().any(|local| local.fast_stop == FastStop::Off) {
            FastStop::Off
        } else {
            FastStop::Auto
        }
    }

    /// The `local.toml` of every network of the box that can be read.
    fn locals(&self) -> impl Iterator<Item = Local> {
        let networks = std::fs::read_dir(self.config_dir.join(NETWORKS_DIR));
        let others = networks.into_iter().flatten().flatten().map(|e| e.path());
        std::iter::once(self.config_dir.clone())
            .chain(others)
            .filter_map(|dir| read_optional(&dir.join("local.toml")).ok())
            .filter_map(|text| wanderlan_core::config::parse_local(&text, None).ok())
            .map(|parsed| parsed.local)
    }

    /// The highest number of a network of the box.
    fn last_seq(&self) -> u64 {
        let dir = self.state_dir.join(NETWORKS_DIR);
        std::fs::read_dir(&dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| read_optional(&e.path().join(TAG_FILE)).ok())
            .filter_map(|t| t.split_whitespace().nth(1)?.parse::<u64>().ok())
            .max()
            .unwrap_or(0)
    }

    /// Takes the write permission of the group and of others from the
    /// directories of the networks that an older version made (0770 under
    /// the unit's umask): a member of the group could put a link to a file
    /// of root's there for the daemon to copy. A link where a directory
    /// belongs is left alone (named in the warnings), as are its target and
    /// what is in it. Parents first, and what is in a directory is looked at
    /// only once it is safe: a directory made safe has no link put in its
    /// place. The files of the state an older version wrote (0660) lose it
    /// too ([`secure_files`]); those in the configuration directories keep
    /// their mode (the group edits them).
    fn secure(&self) -> Vec<String> {
        let mut warnings = Vec::new();
        secure_files(&self.state_dir, &mut warnings);
        let confirmed = self.state_dir.join("confirmed");
        if secure_dir(&confirmed, &mut warnings) {
            secure_files(&confirmed, &mut warnings);
        }
        for base in [&self.state_dir, &self.config_dir] {
            let networks = base.join(NETWORKS_DIR);
            if !secure_dir(&networks, &mut warnings) {
                continue;
            }
            let mut each: Vec<PathBuf> = std::fs::read_dir(&networks)
                .into_iter()
                .flatten()
                .flatten()
                .map(|e| e.path())
                .collect();
            each.sort();
            for dir in each {
                if secure_dir(&dir, &mut warnings) && *base == self.state_dir {
                    secure_files(&dir, &mut warnings);
                    let confirmed = dir.join("confirmed");
                    if secure_dir(&confirmed, &mut warnings) {
                        secure_files(&confirmed, &mut warnings);
                    }
                }
            }
        }
        warnings
    }

    /// Adds network `name` (unconfigured) and gives it a tag.
    pub fn add(&self, name: &str) -> Result<char> {
        if let Some(e) = wanderlan_core::api::network_name_error(name) {
            anyhow::bail!("{e}");
        }
        let networks = self.scan();
        if networks.iter().any(|(n, _)| n == name) {
            anyhow::bail!("this box already has a network \"{name}\"");
        }
        let Some(tag) = TAGS.chars().find(|c| networks.iter().all(|(_, t)| t != c)) else {
            anyhow::bail!("this box has as many networks as it can have");
        };
        let paths = self.paths(name);
        // Not through a symbolic link (see `scan_report`): neither where the
        // networks are nor where this one goes (its confirmed copy too, in
        // a state directory left behind).
        let networks = [
            self.state_dir.join(NETWORKS_DIR),
            self.config_dir.join(NETWORKS_DIR),
        ];
        let confirmed = paths.confirmed_dir();
        let own = [&paths.state_dir, &paths.config_dir, &confirmed];
        if let Some(bad) = networks.iter().chain(own).find(|d| !no_link(d)) {
            anyhow::bail!(
                "{} is no directory of its own (a symbolic link?); wanderland does not follow it",
                bad.display()
            );
        }
        // Files of a network of that name (left behind, or copied): kept.
        if paths.config_dir.exists() {
            anyhow::bail!(
                "{} exists already; remove it first, or name the network otherwise",
                paths.config_dir.display()
            );
        }
        let seq = self.last_seq() + 1;
        for dir in [&paths.config_dir, &paths.state_dir] {
            create_dir(dir)?;
        }
        write_config(&paths.network(), TEMPLATE_NETWORK)?;
        write_config(&paths.local(), TEMPLATE_LOCAL)?;
        write_atomic(&paths.state_dir.join(TAG_FILE), &format!("{tag} {seq}\n"))?;
        Ok(tag)
    }

    /// Removes network `name` and its files.
    pub fn remove(&self, name: &str) -> Result<()> {
        if name == wanderlan_core::api::DEFAULT_NETWORK {
            anyhow::bail!("the default network cannot be removed (`wanderlan reset` empties it)");
        }
        let paths = self.paths(name);
        for dir in [&paths.config_dir, &paths.state_dir] {
            match std::fs::remove_dir_all(dir) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(e).with_context(|| format!("cannot remove {}", dir.display()));
                }
            }
        }
        Ok(())
    }
}

impl Paths {
    /// The files of the default network.
    pub fn new(config_dir: PathBuf, state_dir: PathBuf) -> Self {
        Self {
            config_dir,
            state_dir,
            keep: BOX_STATE,
        }
    }

    /// `network.toml` in the configuration directory.
    pub fn network(&self) -> PathBuf {
        self.config_dir.join("network.toml")
    }

    /// `local.toml` in the configuration directory.
    pub fn local(&self) -> PathBuf {
        self.config_dir.join("local.toml")
    }

    /// The ports the devices opened at the breakouts (UPnP, NAT-PMP), for
    /// the next start.
    pub fn upnp(&self) -> PathBuf {
        self.state_dir.join("upnp.json")
    }

    /// What was measured through the tunnels towards each peer (the rate
    /// of `shape = "auto"`), for the next start.
    pub fn measured(&self) -> PathBuf {
        self.state_dir.join("measured.json")
    }

    /// The ports the WireGuard lanes take on the wire (see
    /// `crate::lanes::PortsFile`), for the next start.
    pub fn lanes(&self) -> PathBuf {
        self.state_dir.join("lanes.json")
    }

    /// The numbers of lanes `lanes = auto` found (see
    /// `crate::lanes::auto::Found`), for the next start.
    pub fn lanes_found(&self) -> PathBuf {
        self.state_dir.join("lanes-auto.json")
    }

    /// Which client tunnels ran direct (see `crate::direct`), for the next
    /// start.
    pub fn direct(&self) -> PathBuf {
        self.state_dir.join("direct.json")
    }

    /// The former control ports that still answer (see `crate::former`),
    /// for the next start.
    pub fn former(&self) -> PathBuf {
        self.state_dir.join("former-ports.json")
    }

    /// The control ports at which a client knew its server (see
    /// `Runtime::note_server_ports`), for the next start.
    pub fn server_ports(&self) -> PathBuf {
        self.state_dir.join("server-ports.json")
    }

    /// The largest packets that arrive in order at each peer, where not all
    /// do (see `crate::probe::load_sizes`), for the next start.
    pub fn packet_order(&self) -> PathBuf {
        self.state_dir.join("packet-order.json")
    }

    /// The names the devices gave in their DHCP requests (see
    /// `crate::devices`), for the next start.
    pub fn names(&self) -> PathBuf {
        self.state_dir.join("names.json")
    }

    /// The roots the switches agreed on (see `crate::roots`), for the next
    /// start.
    pub fn roots(&self) -> PathBuf {
        self.state_dir.join("spanning-tree.json")
    }

    fn confirmed_dir(&self) -> PathBuf {
        self.state_dir.join("confirmed")
    }

    /// [`Paths::confirmed_dir`] if it is a directory or not there yet: a
    /// symbolic link there is not followed (see [`Layout::secure`]), nothing
    /// is read from or written to the confirmed copy.
    fn confirmed_copy(&self) -> Result<PathBuf> {
        let dir = self.confirmed_dir();
        if !no_link(&dir) {
            anyhow::bail!(
                "{} is no directory of its own (a symbolic link?); wanderland does not follow it",
                dir.display()
            );
        }
        Ok(dir)
    }

    fn marker(&self) -> PathBuf {
        self.state_dir.join("pending-files")
    }

    /// Moves the files of older versions (`mesh.toml` with a `[mesh]`
    /// table) to `network.toml`, in the configuration directory and in the
    /// confirmed copy. A `network.toml` with a configuration of its own
    /// (not just the package template or comments) is kept. Then a
    /// `network.toml` in format 1 (`[[site]]`, `[[map]]`) is written in
    /// format 2; the old file stays as `network.toml.v1` for an older
    /// version. Returns a line per moved or converted file.
    pub fn migrate(&self) -> Result<Vec<String>> {
        let mut moved = Vec::new();
        // The configuration directory, and the confirmed copy (state; not
        // one in a link, which the warnings of the scan name).
        let mut dirs = vec![(self.config_dir.clone(), true)];
        dirs.extend(self.confirmed_copy().ok().map(|d| (d, false)));
        for (dir, config) in &dirs {
            let write = if *config { write_config } else { write_atomic };
            for suffix in ["", ".rejected"] {
                let old = dir.join(format!("{OLD_NAME}.toml{suffix}"));
                if !old.exists() {
                    continue;
                }
                let new = dir.join(format!("network.toml{suffix}"));
                let text = read_optional(&old)?;
                let current = read_optional(&new)?;
                if !carries_configuration(&current) && carries_configuration(&text) {
                    write(&new, &rename_table(&text))?;
                    moved.push(format!("Moved {} to {}", old.display(), new.display()));
                }
                remove_optional(&old)?;
            }
        }
        for (dir, config) in &dirs {
            let write = if *config { write_config } else { write_atomic };
            let path = dir.join("network.toml");
            let text = read_optional(&path)?;
            let Ok(parsed) = wanderlan_core::config::parse_network(&text) else {
                continue;
            };
            let Some(network) = parsed.network else {
                continue;
            };
            // Written with names (by hand, or by an older version): from now
            // on with the identities (an empty network has no sites to name).
            if parsed.format != CURRENT_FORMAT && !network.sites.is_empty() {
                if *config {
                    let copy = self.old_format_copy(parsed.format);
                    write_config(&copy, &text)?;
                    moved.push(format!(
                        "{} was converted to format {CURRENT_FORMAT}; the old file is kept as {}",
                        path.display(),
                        copy.display()
                    ));
                }
                write(&path, &render_network(&network))?;
            }
            // `local.toml` names the sites by their identity.
            let local_path = dir.join("local.toml");
            let local_text = read_optional(&local_path)?;
            if wanderlan_core::config::local_uses_names(&local_text)
                && let Ok(local) = wanderlan_core::config::parse_local(&local_text, Some(&network))
            {
                write(&local_path, &render_local(&local.local, Some(&network)))?;
            }
        }
        Ok(moved)
    }

    /// `network.toml` in an older format as it was before the conversion.
    fn old_format_copy(&self, format: u8) -> PathBuf {
        self.config_dir.join(format!("network.toml.v{format}"))
    }

    /// Writes the templates where `network.toml` or `local.toml` is missing
    /// (a first start: the package does not ship them); files that exist
    /// stay as they are.
    pub fn ensure_files(&self) -> Result<()> {
        for (path, template) in [
            (self.network(), TEMPLATE_NETWORK),
            (self.local(), TEMPLATE_LOCAL),
        ] {
            if !path.exists() {
                write_config(&path, template)?;
            }
        }
        Ok(())
    }

    /// The network of the confirmed copy in the state directory, if it has
    /// one: what was in effect last (the files may have been edited since).
    pub fn confirmed_network(&self) -> Option<wanderlan_core::config::Network> {
        let text = read_optional(&self.confirmed_copy().ok()?.join("network.toml")).ok()?;
        wanderlan_core::config::parse_network(&text).ok()?.network
    }

    /// Reads both files; missing files are empty.
    pub fn read(&self) -> Result<(String, String)> {
        Ok((
            read_optional(&self.network())?,
            read_optional(&self.local())?,
        ))
    }

    /// Writes a confirmed configuration to the configuration directory and
    /// keeps a copy in the state directory.
    pub fn write_confirmed(&self, cfg: &Config) -> Result<()> {
        self.write_files(cfg)?;
        self.copy_confirmed(cfg)
    }

    /// Keeps `cfg` in the state directory as the confirmed configuration.
    pub fn copy_confirmed(&self, cfg: &Config) -> Result<()> {
        self.write_copy(
            &render_network(&cfg.network),
            &render_local(&cfg.local, Some(&cfg.network)),
        )
    }

    /// Writes `cfg` to the files only (not confirmed: no copy).
    pub fn write_files(&self, cfg: &Config) -> Result<()> {
        let network = render_network(&cfg.network);
        let local = render_local(&cfg.local, Some(&cfg.network));
        write_config(&self.network(), &network)?;
        write_config(&self.local(), &local)
    }

    /// Puts the files back as they were [read](Self::read).
    pub fn write_back(&self, (network, local): &(String, String)) -> Result<()> {
        for (path, text) in [(self.network(), network), (self.local(), local)] {
            if read_optional(&path)? != *text {
                write_config(&path, text)?;
            }
        }
        Ok(())
    }

    /// Copies the current files into the state directory as the confirmed
    /// version (used at startup and after confirming).
    pub fn save_copy(&self) -> Result<()> {
        let (network, local) = self.read()?;
        self.write_copy(&network, &local)
    }

    fn write_copy(&self, network: &str, local: &str) -> Result<()> {
        let dir = self.confirmed_copy()?;
        create_dir(&dir)?;
        write_atomic(&dir.join("network.toml"), network)?;
        write_atomic(&dir.join("local.toml"), local)
    }

    /// Finishes a [`Self::write_confirmed`] that was cut off after
    /// `network.toml`: `local.toml` where it still is the one before (not
    /// edited since), and the copy. `network.toml` stays as it is: the one
    /// written, or an edit of it.
    pub fn finish_confirmed(&self, network: &str, local: &str) -> Result<()> {
        let before = read_optional(&self.confirmed_copy()?.join("local.toml"))?;
        if before != local && read_optional(&self.local())? == before {
            write_config(&self.local(), local)?;
        }
        self.write_copy(network, local)
    }

    /// Restores the confirmed files after a rejected file change. The
    /// rejected files are kept as `*.rejected`.
    pub fn restore_confirmed(&self) -> Result<PutBack> {
        let dir = self.confirmed_copy()?;
        let mut rejected = false;
        if !dir.join("network.toml").exists() {
            // Nothing confirmed yet (a first configuration from files): the
            // rejected files are set aside, the site is unconfigured again.
            for name in ["network.toml", "local.toml"] {
                let current = self.config_dir.join(name);
                if current.exists() {
                    let aside = self.config_dir.join(format!("{name}.rejected"));
                    std::fs::rename(&current, &aside).with_context(|| {
                        format!("cannot move {} to {}", current.display(), aside.display())
                    })?;
                    rejected = true;
                }
            }
            self.clear_marker();
            return Ok(PutBack {
                confirmed: false,
                rejected,
            });
        }
        for name in ["network.toml", "local.toml"] {
            let current = self.config_dir.join(name);
            let copy = dir.join(name);
            // One that could not be copied when it was confirmed: the file
            // stays. Without it the site would be unconfigured.
            if !copy.exists() {
                continue;
            }
            let saved = read_optional(&copy)?;
            let now = read_optional(&current)?;
            if now != saved {
                write_config(&self.config_dir.join(format!("{name}.rejected")), &now)?;
                write_config(&current, &saved)?;
                rejected = true;
            }
        }
        self.clear_marker();
        Ok(PutBack {
            confirmed: true,
            rejected,
        })
    }

    /// Puts the confirmed copy back if the files are not `valid` (network,
    /// local) but the copy is: a crash between writing the two files, or an
    /// edit that does not load. The files are kept as `*.rejected`. True if
    /// the copy was put back; else the files stay as they are.
    pub fn fall_back_to_confirmed(&self, valid: impl Fn(&str, &str) -> bool) -> Result<bool> {
        let (network, local) = self.read()?;
        if valid(&network, &local) {
            return Ok(false);
        }
        let dir = self.confirmed_copy()?;
        if !dir.join("network.toml").exists() {
            return Ok(false);
        }
        let saved = (
            read_optional(&dir.join("network.toml"))?,
            read_optional(&dir.join("local.toml"))?,
        );
        if !valid(&saved.0, &saved.1) {
            return Ok(false);
        }
        self.restore_confirmed()?;
        Ok(true)
    }

    /// Keeps edits of the files that were not applied (they differ from the
    /// confirmed copy) as `<file>.edited`, before the daemon writes the
    /// files again; returns the files kept.
    pub fn keep_edits(&self) -> Result<Vec<PathBuf>> {
        let dir = self.confirmed_copy()?;
        let mut kept = Vec::new();
        if !dir.join("network.toml").exists() {
            return Ok(kept);
        }
        for name in ["network.toml", "local.toml"] {
            let now = read_optional(&self.config_dir.join(name))?;
            if now != read_optional(&dir.join(name))? {
                let aside = self.config_dir.join(format!("{name}.edited"));
                write_config(&aside, &now)?;
                kept.push(aside);
            }
        }
        Ok(kept)
    }

    /// Marks that the files contain an unconfirmed change (on the disk
    /// before the change is applied).
    pub fn set_marker(&self) -> Result<()> {
        write_atomic(&self.marker(), "pending\n")
    }

    /// Removes the marker.
    pub fn clear_marker(&self) {
        let _ = std::fs::remove_file(self.marker());
    }

    /// True if the files contain an unconfirmed change.
    pub fn marker_exists(&self) -> bool {
        self.marker().exists()
    }

    /// The network taken over by the sync that is being written (see
    /// `crate::daemon`, `taken`).
    pub fn taken(&self) -> PathBuf {
        self.state_dir.join("taken.json")
    }

    /// Removes it: all of it is written.
    pub fn clear_taken(&self) {
        #[cfg(test)]
        cut::write();
        let _ = std::fs::remove_file(self.taken());
    }

    /// Open invitations of this site.
    pub fn invites(&self) -> PathBuf {
        self.state_dir.join("invites.json")
    }

    /// The signatures of the parts of the network in effect, and its stage
    /// (see `wanderlan_core::signed`).
    pub fn signatures(&self) -> PathBuf {
        self.state_dir.join("signatures")
    }

    /// The names of the network this site knows (see
    /// `wanderlan_core::signed::names`): a file of its own, which an older
    /// version leaves as it is.
    pub fn network_names(&self) -> PathBuf {
        self.state_dir.join("network-names")
    }

    /// Removes it: the box knows no names.
    pub fn clear_network_names(&self) {
        #[cfg(test)]
        cut::write();
        let _ = std::fs::remove_file(self.network_names());
    }

    /// What the confirmed network was made from (its ancestry for the
    /// sync), kept for the next start.
    pub fn ancestry(&self) -> PathBuf {
        self.state_dir.join("ancestry")
    }

    /// The view each client of this site sent last, kept for the next start.
    pub fn client_views(&self) -> PathBuf {
        self.state_dir.join("client-views.json")
    }

    /// The private key of this box (its identity).
    pub fn identity(&self) -> PathBuf {
        self.state_dir.join("identity")
    }

    /// Reads the identity of this box, if it has one.
    pub fn load_identity(&self) -> Result<Option<Identity>> {
        let path = self.identity();
        // (The private key: wiped once it is read.)
        let text = zeroize::Zeroizing::new(read_optional(&path)?);
        if text.trim().is_empty() {
            return Ok(None);
        }
        Identity::from_secret_text(&text)
            .map(Some)
            .with_context(|| format!("{} does not hold a wanderlan identity", path.display()))
    }

    /// Creates a new identity for this box and stores it (readable by root
    /// only).
    pub fn create_identity(&self) -> Result<Identity> {
        let secret = crate::random::bytes::<{ wanderlan_core::identity::KEY_LEN }>()
            .context("cannot create the identity of this box")?;
        let identity = Identity::from_secret(secret);
        write_private(&self.identity(), &identity.secret_text())?;
        Ok(identity)
    }

    /// The files of a backup of this network: the identity, the confirmed
    /// copy of the configuration, the signatures, the names of the network,
    /// the invitations and what was measured (missing ones are empty).
    pub fn backup(&self) -> Result<NetworkFiles> {
        let confirmed = self.confirmed_copy()?;
        Ok(NetworkFiles {
            identity: read_optional(&self.identity())?,
            network: read_optional(&confirmed.join("network.toml"))?,
            local: read_optional(&confirmed.join("local.toml"))?,
            signatures: read_optional(&self.signatures())?,
            network_names: read_optional(&self.network_names())?,
            invites: read_optional(&self.invites())?,
            measured: read_optional(&self.measured())?,
        })
    }

    /// Writes the files of a backup (see [`Paths::backup`]): the identity
    /// and the invitations readable by root only, the configuration as the
    /// confirmed one. The state files first: a crash before the
    /// configuration leaves the network unconfigured.
    pub fn restore(&self, files: &NetworkFiles) -> Result<()> {
        write_private(&self.identity(), &files.identity)?;
        let state = [
            (self.signatures(), &files.signatures, false),
            (self.network_names(), &files.network_names, false),
            (self.invites(), &files.invites, true),
            (self.measured(), &files.measured, false),
        ];
        for (path, text, secret) in state {
            match (text.is_empty(), secret) {
                (true, _) => remove_optional(&path)?,
                (false, true) => write_private(&path, text)?,
                (false, false) => write_atomic(&path, text)?,
            }
        }
        // (What clients sent since the backup is not in it.)
        remove_optional(&self.client_views())?;
        write_config(&self.network(), &files.network)?;
        write_config(&self.local(), &files.local)?;
        self.save_copy()
    }

    /// Back to the state after installation: the configuration files become
    /// the templates again; the contents of the state directory (confirmed
    /// copies, marker, invitations) and the files kept aside next to the
    /// configuration files are removed. The state directory itself stays:
    /// under systemd it is the unit's `StateDirectory` and its parent
    /// (`/var/lib`) is read-only.
    pub fn reset(&self) -> Result<()> {
        let mut errors: Vec<String> = Vec::new();
        let mut attempt = |result: Result<()>| {
            if let Err(e) = result {
                errors.push(format!("{e:#}"));
            }
        };
        // The confirmed copy first: after a crash in the middle the start
        // must not bring it back (the templates do not load, it would fall
        // back to the copy).
        let confirmed = self.confirmed_dir();
        match std::fs::remove_dir_all(&confirmed) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                attempt(Err(e).with_context(|| format!("cannot remove {}", confirmed.display())))
            }
        }
        attempt(write_config(&self.network(), TEMPLATE_NETWORK));
        attempt(write_config(&self.local(), TEMPLATE_LOCAL));
        for path in self.kept_aside_files() {
            attempt(remove_optional(&path));
        }
        match std::fs::read_dir(&self.state_dir) {
            Ok(entries) => {
                for entry in entries.flatten() {
                    if self.keep.iter().any(|k| entry.file_name() == *k) {
                        continue;
                    }
                    let path = entry.path();
                    let removed = if path.is_dir() && !path.is_symlink() {
                        std::fs::remove_dir_all(&path)
                    } else {
                        std::fs::remove_file(&path)
                    };
                    attempt(removed.with_context(|| format!("cannot remove {}", path.display())));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                attempt(Err(e).with_context(|| format!("cannot read {}", self.state_dir.display())))
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            anyhow::bail!("{}", errors.join("; "))
        }
    }

    /// The files kept aside next to the configuration files (see
    /// [`kept_aside`]). Files only: the configuration directory of the
    /// default network holds those of the other networks too.
    fn kept_aside_files(&self) -> Vec<PathBuf> {
        let mut files: Vec<PathBuf> = std::fs::read_dir(&self.config_dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| e.file_type().is_ok_and(|t| !t.is_dir()))
            .filter(|e| kept_aside(&e.file_name().to_string_lossy()))
            .map(|e| e.path())
            .collect();
        files.sort();
        files
    }

    /// What a reset should have removed but is still there.
    pub fn leftovers(&self) -> Vec<String> {
        let mut left = Vec::new();
        for (path, template) in [
            (self.network(), TEMPLATE_NETWORK),
            (self.local(), TEMPLATE_LOCAL),
        ] {
            if std::fs::read_to_string(&path).ok().as_deref() != Some(template) {
                left.push(format!("{} is not the template", path.display()));
            }
        }
        let aside: Vec<String> = self
            .kept_aside_files()
            .iter()
            .filter_map(|p| Some(p.file_name()?.to_string_lossy().into_owned()))
            .collect();
        if !aside.is_empty() {
            left.push(format!(
                "{} still contains {}",
                self.config_dir.display(),
                aside.join(", ")
            ));
        }
        if let Ok(entries) = std::fs::read_dir(&self.state_dir) {
            let names: Vec<String> = entries
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| !self.keep.contains(&n.as_str()))
                .collect();
            if !names.is_empty() {
                left.push(format!(
                    "{} still contains {}",
                    self.state_dir.display(),
                    names.join(", ")
                ));
            }
        }
        left
    }
}

/// A file the daemon puts next to the configuration files, removed on reset:
/// `*.rejected`, `*.edited`, `network.toml.lost-<revision>`,
/// `network.toml.v<format>` and the temporary files of [`write_atomic`].
fn kept_aside(name: &str) -> bool {
    if let Some(file) = name.strip_prefix('.').and_then(|n| n.strip_suffix(".tmp")) {
        return file.starts_with("network.toml") || file.starts_with("local.toml");
    }
    if matches!(name, "local.toml.rejected" | "local.toml.edited") {
        return true;
    }
    let Some(suffix) = name.strip_prefix("network.toml.") else {
        return false;
    };
    matches!(suffix, "rejected" | "edited")
        || suffix.starts_with("lost-")
        || suffix
            .strip_prefix('v')
            .is_some_and(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
}

/// False for the unconfigured package template of older versions (it is
/// replaced by the current one).
fn carries_configuration(text: &str) -> bool {
    match wanderlan_core::config::parse_network(text) {
        Ok(parsed) => parsed.network.is_some(),
        // Not valid, but written by someone: keep it for them to fix.
        Err(_) => !text.trim().is_empty(),
    }
}

/// `[mesh]` becomes `[network]`; everything else stays as it is.
fn rename_table(text: &str) -> String {
    let old = format!("[{OLD_NAME}]");
    let mut out: String = text
        .lines()
        .map(|line| {
            if line.trim_start().starts_with(&old) {
                line.replacen(&old, "[network]", 1)
            } else {
                line.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    if text.ends_with('\n') {
        out.push('\n');
    }
    out
}

fn remove_optional(path: &Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("cannot remove {}", path.display())),
    }
}

/// Reads a file, treating a missing file as empty. A symbolic link is not
/// followed but refused: the daemon reads as root, and copies what it read
/// to places the group `wanderlan` reads.
pub fn read_optional(path: &Path) -> Result<String> {
    use std::io::Read as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let opened = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path);
    let mut file = match opened {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(String::new()),
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            anyhow::bail!(
                "cannot read {}: it is a symbolic link, which wanderland does not follow",
                path.display()
            )
        }
        Err(e) => return Err(e).with_context(|| format!("cannot read {}", path.display())),
    };
    let mut text = String::new();
    file.read_to_string(&mut text)
        .with_context(|| format!("cannot read {}", path.display()))?;
    Ok(text)
}

/// Takes the write permission of the group and of others from `dir` (see
/// [`Layout::secure`]). True if it is a directory: not one that is missing,
/// a file, or a symbolic link (named in `warnings`, not followed).
fn secure_dir(dir: &Path, warnings: &mut Vec<String>) -> bool {
    use std::os::unix::fs::PermissionsExt as _;
    let Ok(meta) = std::fs::symlink_metadata(dir) else {
        return false;
    };
    if meta.file_type().is_symlink() {
        warnings.push(format!(
            "{} is a symbolic link where a directory of wanderland belongs; not followed",
            dir.display()
        ));
        return false;
    }
    if !meta.is_dir() {
        return false;
    }
    let mode = meta.permissions().mode() & 0o7777;
    if mode & 0o022 != 0 {
        let safe = std::fs::Permissions::from_mode(mode & !0o022);
        if let Err(e) = std::fs::set_permissions(dir, safe) {
            warnings.push(format!("cannot protect {}: {e}", dir.display()));
        }
    }
    true
}

/// Takes the write permission of the group and of others from the regular
/// files in `dir` (see [`Layout::secure`]); a secret stays readable by its
/// owner only. A symbolic link is not followed (`O_NOFOLLOW`), and the
/// mode is changed on the file opened (`fchmod`): nothing else gets it, also
/// if the file is replaced meanwhile.
fn secure_files(dir: &Path, warnings: &mut Vec<String>) {
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if !entry.file_type().is_ok_and(|t| t.is_file()) {
            continue;
        }
        let path = entry.path();
        // Non-blocking: a FIFO put in its place does not hold it up.
        let opened = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&path);
        let Ok(file) = opened else { continue };
        let Ok(meta) = file.metadata() else { continue };
        let mode = meta.permissions().mode() & 0o7777;
        if meta.is_file()
            && mode & 0o022 != 0
            && let Err(e) = file.set_permissions(std::fs::Permissions::from_mode(mode & !0o022))
        {
            warnings.push(format!("cannot protect {}: {e}", path.display()));
        }
    }
}

/// True if `dir` is a directory or not there (yet): no symbolic link and
/// no file where a directory of wanderland belongs.
fn no_link(dir: &Path) -> bool {
    match std::fs::symlink_metadata(dir) {
        Ok(meta) => meta.is_dir(),
        Err(e) => e.kind() == std::io::ErrorKind::NotFound,
    }
}

/// Creates `dir` and the directories above it that are missing, writable by
/// root only (0750; the group `wanderlan` reads them).
fn create_dir(dir: &Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt as _;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o750)
        .create(dir)
        .with_context(|| format!("cannot create {}", dir.display()))
}

/// Writes a file of the daemon's state via a temporary file and rename:
/// the group `wanderlan` reads it but does not write it (mode 0640, whatever
/// the umask; the unit's would let the group write it).
pub fn write_atomic(path: &Path, content: &str) -> Result<()> {
    write_file(path, content, Some(0o640))
}

/// [`write_atomic`] for a configuration file (`network.toml`, `local.toml`
/// and the copies kept next to them): its mode as the umask makes it, as
/// always.
fn write_config(path: &Path, content: &str) -> Result<()> {
    write_file(path, content, None)
}

/// [`write_atomic`] for a secret: only its owner may read it (mode 0600,
/// whatever the umask).
pub fn write_private(path: &Path, content: &str) -> Result<()> {
    write_file(path, content, Some(0o600))
}

fn write_file(path: &Path, content: &str, mode: Option<u32>) -> Result<()> {
    #[cfg(test)]
    cut::write();
    create_dir(path.parent().unwrap_or(Path::new(".")))?;
    wanderlan_core::sys::record::write_file(path, content.as_bytes(), mode)
        .with_context(|| format!("cannot write {}", path.display()))
}

/// Where a test lets the daemon die while it writes its files.
#[cfg(test)]
pub(crate) mod cut {
    use std::cell::Cell;

    thread_local! {
        static LEFT: Cell<Option<usize>> = const { Cell::new(None) };
    }

    /// The daemon dies (this thread panics) once it wrote `n` files more;
    /// `None`: it does not.
    pub(crate) fn after(n: Option<usize>) {
        LEFT.set(n);
    }

    /// A file is written (or removed) now.
    pub(super) fn write() {
        match LEFT.get() {
            Some(0) => {
                LEFT.set(None);
                panic!("cut off here");
            }
            left => LEFT.set(left.map(|n| n - 1)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_paths(name: &str) -> (PathBuf, Paths) {
        let base = std::env::temp_dir().join(format!("wl-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let paths = Paths::new(base.join("etc"), base.join("state"));
        std::fs::create_dir_all(&paths.config_dir).unwrap();
        (base, paths)
    }

    const OLD: &str = "# comment\n[mesh]\nrevision = 3\nvlans = \"10-50\"\n\n[[site]]\nname = \"a\"\naddress = \"10.0.0.1\"\n";

    /// The same network as the daemon writes it.
    fn as_written(text: &str) -> String {
        let network = wanderlan_core::config::parse_network(text)
            .unwrap()
            .network
            .unwrap();
        render_network(&network)
    }

    #[test]
    fn the_connections_of_the_breakouts_outlive_a_stop_as_long_as_every_network_says() {
        let (base, paths) = temp_paths("breakout-keep");
        let layout = Layout {
            config_dir: paths.config_dir.clone(),
            state_dir: paths.state_dir.clone(),
        };
        let local = |extra: &str| format!("self = \"lab\"\ntrunk = \"ens19\"\n{extra}");
        assert_eq!(layout.breakout_keep(), Some(60), "no configuration");
        std::fs::write(paths.local(), local("breakout_keep = 20\n")).unwrap();
        assert_eq!(layout.breakout_keep(), Some(20));
        std::fs::write(paths.local(), "not a configuration").unwrap();
        assert_eq!(layout.breakout_keep(), Some(60));
        std::fs::write(paths.local(), local("")).unwrap();
        let other = layout.paths("guests");
        std::fs::create_dir_all(&other.config_dir).unwrap();
        std::fs::write(other.local(), local("breakout_keep = \"off\"\n")).unwrap();
        assert_eq!(layout.breakout_keep(), None);
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn one_network_with_fast_stop_off_is_enough() {
        let (base, paths) = temp_paths("fast-stop");
        let layout = Layout {
            config_dir: paths.config_dir.clone(),
            state_dir: paths.state_dir.clone(),
        };
        let local = |extra: &str| format!("self = \"lab\"\ntrunk = \"ens19\"\n{extra}");
        assert_eq!(layout.fast_stop(), FastStop::Auto, "no configuration");
        std::fs::write(paths.local(), local("")).unwrap();
        assert_eq!(layout.fast_stop(), FastStop::Auto);
        let other = layout.paths("guests");
        std::fs::create_dir_all(&other.config_dir).unwrap();
        std::fs::write(other.local(), local("fast_stop = \"off\"\n")).unwrap();
        assert_eq!(layout.fast_stop(), FastStop::Off);
        std::fs::write(other.local(), local("fast_stop = \"auto\"\n")).unwrap();
        assert_eq!(layout.fast_stop(), FastStop::Auto);
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn a_network_toml_in_format_1_is_converted() {
        let (base, paths) = temp_paths("migrate-format");
        let old = "[network]\nrevision = 7\nvlans = \"10-50\"\n\n[[site]]\nname = \"hq\"\naddress = \"10.0.0.1\"\n\n[[site]]\nname = \"lab\"\naddress = \"10.0.0.2\"\nuplink = \"hq\"\n\n[[map]]\nsite = \"lab\"\nlocal = 130\nshared = 30\n";
        std::fs::write(paths.network(), old).unwrap();
        std::fs::write(paths.local(), "self = \"lab\"\ntrunk = \"ens19\"\n").unwrap();
        paths.save_copy().unwrap();
        let moved = paths.migrate().unwrap();
        assert_eq!(moved.len(), 1, "{moved:?}");
        assert!(moved[0].contains("network.toml.v1"), "{moved:?}");
        let new = std::fs::read_to_string(paths.network()).unwrap();
        // With the identities (placeholders: no box has joined yet).
        let hq = wanderlan_core::identity::SiteId::provisional("hq");
        assert!(
            new.contains(&format!(
                "name = \"lab\"\naddress = \"10.0.0.2\"\nserver = \"{hq}\"  # hq\nchanges = \"both\"\nmap = {{ 30 = 130 }}\n"
            )),
            "{new}"
        );
        assert!(!new.contains("[site.lab]"), "{new}");
        assert!(new.contains("revision = 7"), "{new}");
        assert_eq!(
            std::fs::read_to_string(paths.old_format_copy(1)).unwrap(),
            old
        );
        // The same network, the confirmed copy too.
        let parse = |t: &str| wanderlan_core::config::parse_network(t).unwrap().network;
        assert_eq!(parse(&new), parse(old));
        assert_eq!(
            std::fs::read_to_string(paths.confirmed_dir().join("network.toml")).unwrap(),
            new
        );
        // A second start changes nothing.
        assert!(paths.migrate().unwrap().is_empty());
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn the_files_of_older_versions_are_moved() {
        let (base, paths) = temp_paths("migrate");
        // The package installed the new template next to the old file.
        std::fs::write(paths.network(), TEMPLATE_NETWORK).unwrap();
        std::fs::write(paths.config_dir.join("mesh.toml"), OLD).unwrap();
        std::fs::write(paths.config_dir.join("mesh.toml.rejected"), OLD).unwrap();
        std::fs::create_dir_all(paths.confirmed_dir()).unwrap();
        std::fs::write(paths.confirmed_dir().join("mesh.toml"), OLD).unwrap();
        let moved = paths.migrate().unwrap();
        // Three files moved, then network.toml written with the identities.
        assert_eq!(moved.len(), 4, "{moved:?}");
        let new = std::fs::read_to_string(paths.network()).unwrap();
        assert_eq!(new, as_written(&OLD.replace("[mesh]", "[network]")));
        assert_eq!(
            std::fs::read_to_string(paths.old_format_copy(1)).unwrap(),
            OLD.replace("[mesh]", "[network]")
        );
        for dir in [&paths.config_dir, &paths.confirmed_dir()] {
            assert!(!dir.join("mesh.toml").exists());
        }
        assert!(paths.confirmed_dir().join("network.toml").exists());
        assert!(paths.config_dir.join("network.toml.rejected").exists());
        // A second start changes nothing.
        assert!(paths.migrate().unwrap().is_empty());
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn a_network_toml_with_comments_only_is_replaced() {
        let (base, paths) = temp_paths("migrate-comments");
        std::fs::write(paths.network(), "# not configured\n").unwrap();
        std::fs::write(paths.config_dir.join("mesh.toml"), OLD).unwrap();
        assert_eq!(paths.migrate().unwrap().len(), 2);
        assert_eq!(
            std::fs::read_to_string(paths.network()).unwrap(),
            as_written(&OLD.replace("[mesh]", "[network]"))
        );
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn a_network_toml_with_a_configuration_is_kept() {
        let (base, paths) = temp_paths("migrate-keep");
        std::fs::write(paths.network(), "[network]\nvlans = \"20\"\n").unwrap();
        std::fs::write(paths.config_dir.join("mesh.toml"), OLD).unwrap();
        assert!(paths.migrate().unwrap().is_empty());
        assert_eq!(
            std::fs::read_to_string(paths.network()).unwrap(),
            "[network]\nvlans = \"20\"\n"
        );
        assert!(!paths.config_dir.join("mesh.toml").exists());
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn an_unconfigured_old_template_is_not_taken_over() {
        let (base, paths) = temp_paths("migrate-template");
        std::fs::write(paths.network(), TEMPLATE_NETWORK).unwrap();
        std::fs::write(
            paths.config_dir.join("mesh.toml"),
            "# This site is not configured yet.\n",
        )
        .unwrap();
        assert!(paths.migrate().unwrap().is_empty());
        assert_eq!(
            std::fs::read_to_string(paths.network()).unwrap(),
            TEMPLATE_NETWORK
        );
        assert!(!paths.config_dir.join("mesh.toml").exists());
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn restore_keeps_rejected_files() {
        let base = std::env::temp_dir().join(format!("wl-files-{}", std::process::id()));
        let paths = Paths::new(base.join("etc"), base.join("state"));
        std::fs::create_dir_all(&paths.config_dir).unwrap();
        std::fs::write(paths.network(), "good").unwrap();
        std::fs::write(paths.local(), "local").unwrap();
        paths.save_copy().unwrap();
        std::fs::write(paths.network(), "bad").unwrap();
        paths.set_marker().unwrap();
        assert!(paths.marker_exists());
        assert!(paths.restore_confirmed().unwrap().rejected);
        assert_eq!(std::fs::read_to_string(paths.network()).unwrap(), "good");
        assert_eq!(
            std::fs::read_to_string(paths.config_dir.join("network.toml.rejected")).unwrap(),
            "bad"
        );
        assert!(!paths.marker_exists());
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn the_identity_is_kept_private_and_read_back() {
        use std::os::unix::fs::PermissionsExt as _;
        let (base, paths) = temp_paths("identity");
        assert!(paths.load_identity().unwrap().is_none(), "none yet");
        let created = paths.create_identity().unwrap();
        let mode = std::fs::metadata(paths.identity())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        let loaded = paths.load_identity().unwrap().unwrap();
        assert_eq!(loaded.id(), created.id());
        std::fs::write(paths.identity(), "garbage").unwrap();
        assert!(paths.load_identity().is_err());
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn reset_restores_the_templates_and_clears_the_state() {
        let base = std::env::temp_dir().join(format!("wl-reset-{}", std::process::id()));
        let paths = Paths::new(base.join("etc"), base.join("state"));
        std::fs::create_dir_all(&paths.config_dir).unwrap();
        std::fs::write(paths.network(), "configured").unwrap();
        std::fs::write(paths.local(), "self = \"a\"").unwrap();
        std::fs::write(paths.config_dir.join("network.toml.rejected"), "x").unwrap();
        std::fs::write(paths.old_format_copy(1), "[[site]]").unwrap();
        // What else the daemon puts there, and a write cut short.
        let aside = [
            "local.toml.edited",
            "network.toml.lost-7",
            ".network.toml.tmp",
            "network.toml.v0",
        ];
        for name in aside {
            std::fs::write(paths.config_dir.join(name), "x").unwrap();
        }
        // The other networks of the box stay.
        let other = paths.config_dir.join(NETWORKS_DIR).join("lab");
        std::fs::create_dir_all(&other).unwrap();
        std::fs::write(other.join("network.toml.rejected"), "x").unwrap();
        paths.save_copy().unwrap();
        paths.set_marker().unwrap();
        std::fs::write(paths.invites(), "[]").unwrap();
        paths.create_identity().unwrap();
        paths.reset().unwrap();
        for name in aside {
            assert!(!paths.config_dir.join(name).exists(), "{name}");
        }
        assert!(other.join("network.toml.rejected").exists());
        assert_eq!(
            std::fs::read_to_string(paths.network()).unwrap(),
            TEMPLATE_NETWORK
        );
        assert_eq!(
            std::fs::read_to_string(paths.local()).unwrap(),
            TEMPLATE_LOCAL
        );
        assert!(!paths.config_dir.join("network.toml.rejected").exists());
        assert!(!paths.old_format_copy(1).exists());
        assert!(paths.state_dir.exists(), "the state directory itself stays");
        assert_eq!(std::fs::read_dir(&paths.state_dir).unwrap().count(), 0);
        assert_eq!(paths.leftovers(), Vec::<String>::new());
        // One that is still there is named.
        std::fs::write(paths.config_dir.join("local.toml.rejected"), "x").unwrap();
        let left = paths.leftovers();
        assert!(
            left.len() == 1 && left[0].ends_with("still contains local.toml.rejected"),
            "{left:?}"
        );
        paths.reset().unwrap();
        assert_eq!(paths.leftovers(), Vec::<String>::new());
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn missing_files_get_the_templates_and_broken_ones_the_confirmed_copy() {
        let (base, paths) = temp_paths("fall-back");
        let read = |p: PathBuf| std::fs::read_to_string(p).unwrap();
        let valid = |network: &str, local: &str| network.starts_with("good") && local == "good";
        // A first start: the templates, and nothing to fall back to.
        paths.ensure_files().unwrap();
        assert_eq!(read(paths.network()), TEMPLATE_NETWORK);
        assert_eq!(read(paths.local()), TEMPLATE_LOCAL);
        assert!(!paths.fall_back_to_confirmed(valid).unwrap());
        // Confirmed; then a crash between writing the two files.
        std::fs::write(paths.network(), "good 1").unwrap();
        std::fs::write(paths.local(), "good").unwrap();
        paths.save_copy().unwrap();
        assert!(
            !paths.fall_back_to_confirmed(valid).unwrap(),
            "valid files stay"
        );
        std::fs::write(paths.network(), "half 2").unwrap();
        assert!(paths.fall_back_to_confirmed(valid).unwrap());
        assert_eq!(read(paths.network()), "good 1");
        assert_eq!(
            read(paths.config_dir.join("network.toml.rejected")),
            "half 2"
        );
        assert!(!paths.config_dir.join("local.toml.rejected").exists());
        // Files that exist are not touched; a missing one gets its template.
        std::fs::remove_file(paths.local()).unwrap();
        paths.ensure_files().unwrap();
        assert_eq!(read(paths.network()), "good 1");
        assert_eq!(read(paths.local()), TEMPLATE_LOCAL);
        // A confirmed copy that is not valid either: nothing changes.
        std::fs::write(paths.confirmed_dir().join("local.toml"), "bad").unwrap();
        assert!(!paths.fall_back_to_confirmed(valid).unwrap());
        assert_eq!(read(paths.local()), TEMPLATE_LOCAL);
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn reset_works_when_the_parent_of_the_state_directory_is_read_only() {
        use std::os::unix::fs::PermissionsExt as _;
        // Like systemd's StateDirectory under ProtectSystem=strict: the state
        // directory is writable, /var/lib above it is not.
        let base = std::env::temp_dir().join(format!("wl-reset-ro-{}", std::process::id()));
        let paths = Paths::new(base.join("etc"), base.join("lib").join("wanderlan"));
        std::fs::create_dir_all(&paths.config_dir).unwrap();
        std::fs::write(paths.network(), "configured").unwrap();
        paths.save_copy().unwrap();
        std::fs::write(paths.invites(), "[]").unwrap();
        let parent = base.join("lib");
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o555)).unwrap();
        let result = paths.reset();
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o755)).unwrap();
        result.unwrap();
        assert!(paths.state_dir.exists());
        assert_eq!(std::fs::read_dir(&paths.state_dir).unwrap().count(), 0);
        std::fs::remove_dir_all(base).unwrap();
    }

    /// A member of the group `wanderlan` may not get the daemon to copy a
    /// file of root's (its identity, say) to where the group reads it.
    #[test]
    fn the_group_writes_no_directory_and_no_link_is_followed() {
        use std::os::unix::fs::PermissionsExt as _;
        let base = std::env::temp_dir().join(format!("wl-secure-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let layout = Layout {
            config_dir: base.join("etc"),
            state_dir: base.join("lib"),
        };
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let set = |p: &Path, m: u32| {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
        };
        layout.add("lab").unwrap();
        let paths = layout.paths("lab");
        paths.save_copy().unwrap();
        for dir in [&paths.config_dir, &paths.state_dir, &paths.confirmed_dir()] {
            assert_eq!(mode(dir), 0o750, "{}", dir.display());
        }
        // Made by an older version: no longer writable by the group after
        // the start.
        set(&paths.state_dir, 0o770);
        set(&paths.confirmed_dir(), 0o770);
        let (_, warnings) = layout.scan_report();
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(mode(&paths.state_dir), 0o750);
        assert_eq!(mode(&paths.confirmed_dir()), 0o750);
        // A link to a secret in the confirmed copy: a rollback refuses it.
        let secret = base.join("secret");
        std::fs::write(&secret, "key").unwrap();
        let copy = paths.confirmed_dir().join("local.toml");
        std::fs::remove_file(&copy).unwrap();
        std::os::unix::fs::symlink(&secret, &copy).unwrap();
        std::fs::write(paths.local(), "edited").unwrap();
        paths.set_marker().unwrap();
        let err = paths.restore_confirmed().unwrap_err();
        assert!(format!("{err:#}").contains("symbolic link"), "{err:#}");
        assert_eq!(std::fs::read_to_string(paths.local()).unwrap(), "edited");
        assert!(paths.keep_edits().is_err());
        // In the configuration directory: not read either.
        std::fs::remove_file(paths.local()).unwrap();
        std::os::unix::fs::symlink(&secret, paths.local()).unwrap();
        assert!(paths.read().is_err());
        std::fs::remove_dir_all(base).unwrap();
    }

    /// A backup holds the names of the network (what the box signs with them
    /// counts at the others); one of an older version has none.
    #[test]
    fn a_backup_holds_the_names_of_the_network() {
        let (base, paths) = temp_paths("backup-names");
        std::fs::write(paths.network(), "network").unwrap();
        std::fs::write(paths.local(), "local").unwrap();
        paths.save_copy().unwrap();
        write_atomic(&paths.network_names(), "name a b\n").unwrap();
        let files = paths.backup().unwrap();
        assert_eq!(files.network_names, "name a b\n");
        let json = serde_json::to_string(&files).unwrap();
        paths.reset().unwrap();
        assert!(!paths.network_names().exists(), "a reset removes them");
        paths
            .restore(&serde_json::from_str(&json).unwrap())
            .unwrap();
        let names = || read_optional(&paths.network_names()).unwrap();
        assert_eq!(names(), "name a b\n");
        let older = json.replace("network_names", "left_out");
        paths
            .restore(&serde_json::from_str(&older).unwrap())
            .unwrap();
        assert_eq!(names(), "");
        std::fs::remove_dir_all(base).unwrap();
    }

    /// The group reads the files of the daemon's state but does not write
    /// them, whatever the umask.
    #[test]
    fn the_group_does_not_write_the_state_files() {
        use std::os::unix::fs::PermissionsExt as _;
        let (base, paths) = temp_paths("state-modes");
        std::fs::write(paths.network(), "network").unwrap();
        std::fs::write(paths.local(), "local").unwrap();
        paths.save_copy().unwrap();
        paths.set_marker().unwrap();
        write_atomic(&paths.signatures(), "signed").unwrap();
        let confirmed = paths.confirmed_dir();
        for file in [
            confirmed.join("network.toml"),
            confirmed.join("local.toml"),
            paths.marker(),
            paths.signatures(),
        ] {
            let mode = std::fs::metadata(&file).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o640, "{}", file.display());
        }
        std::fs::remove_dir_all(base).unwrap();
    }

    /// The files of the state an older version wrote (0660) are not
    /// writable by the group after the start; a secret stays private, the
    /// configuration files keep their mode, and no link is followed.
    #[test]
    fn the_state_files_of_an_older_version_lose_the_group_write() {
        use std::os::unix::fs::PermissionsExt as _;
        let base = std::env::temp_dir().join(format!("wl-old-modes-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let layout = Layout {
            config_dir: base.join("etc"),
            state_dir: base.join("lib"),
        };
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let set = |p: &Path, m: u32| {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
        };
        layout.add("lab").unwrap();
        let lab = layout.paths("lab");
        let default = layout.paths(wanderlan_core::api::DEFAULT_NETWORK);
        lab.save_copy().unwrap();
        default.save_copy().unwrap();
        write_private(&default.identity(), "key").unwrap();
        write_atomic(&default.signatures(), "signed").unwrap();
        let old = [
            lab.state_dir.join(TAG_FILE),
            lab.confirmed_dir().join("network.toml"),
            default.signatures(),
            default.confirmed_dir().join("local.toml"),
        ];
        for file in &old {
            set(file, 0o660);
        }
        set(&default.identity(), 0o620);
        set(&lab.network(), 0o660);
        // A link in the state directory to a file elsewhere.
        let elsewhere = base.join("elsewhere");
        std::fs::write(&elsewhere, "x").unwrap();
        set(&elsewhere, 0o666);
        std::os::unix::fs::symlink(&elsewhere, layout.state_dir.join("linked")).unwrap();
        let (_, warnings) = layout.scan_report();
        assert!(warnings.is_empty(), "{warnings:?}");
        for file in &old {
            assert_eq!(mode(file), 0o640, "{}", file.display());
        }
        assert_eq!(mode(&default.identity()), 0o600);
        assert_eq!(mode(&lab.network()), 0o660);
        assert_eq!(mode(&elsewhere), 0o666);
        std::fs::remove_dir_all(base).unwrap();
    }

    /// A symbolic link where a directory of a network belongs: the network
    /// is left out, and nothing in the link's target is touched.
    #[test]
    fn a_network_in_a_link_is_left_out() {
        use std::os::unix::fs::PermissionsExt as _;
        let base = std::env::temp_dir().join(format!("wl-linked-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let layout = Layout {
            config_dir: base.join("etc"),
            state_dir: base.join("lib"),
        };
        layout.add("lab").unwrap();
        layout.add("dev").unwrap();
        // Elsewhere, writable by the group: a tag and a confirmed copy.
        let target = base.join("elsewhere");
        std::fs::create_dir_all(target.join("confirmed")).unwrap();
        std::fs::write(target.join(TAG_FILE), "c 9\n").unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        std::fs::set_permissions(
            target.join("confirmed"),
            std::fs::Permissions::from_mode(0o770),
        )
        .unwrap();
        let names = |l: &Layout| -> (Vec<String>, Vec<String>) {
            let (networks, warnings) = l.scan_report();
            (networks.into_iter().map(|(n, _)| n).collect(), warnings)
        };
        // The state directory of "dev" is a link there.
        let dev = layout.paths("dev");
        std::fs::remove_dir_all(&dev.state_dir).unwrap();
        std::os::unix::fs::symlink(&target, &dev.state_dir).unwrap();
        let (networks, warnings) = names(&layout);
        assert_eq!(networks, ["default", "lab"]);
        assert!(
            warnings
                .iter()
                .any(|w| w.starts_with("network \"dev\" is left out")),
            "{warnings:?}"
        );
        assert_eq!(mode(&target.join("confirmed")), 0o770);
        // Its configuration directory as a link: left out too.
        let lab = layout.paths("lab");
        std::fs::remove_dir_all(&lab.config_dir).unwrap();
        std::os::unix::fs::symlink(&target, &lab.config_dir).unwrap();
        assert_eq!(names(&layout).0, ["default"]);
        // The directory of the networks itself as a link: none of them.
        std::fs::remove_file(&dev.state_dir).unwrap();
        std::fs::remove_file(&lab.config_dir).unwrap();
        std::fs::create_dir_all(&lab.config_dir).unwrap();
        assert_eq!(names(&layout).0, ["default", "lab"]);
        // Its confirmed copy as a link: left out too, and no copy is saved
        // there.
        let elsewhere = target.join("confirmed");
        std::os::unix::fs::symlink(&elsewhere, lab.confirmed_dir()).unwrap();
        assert_eq!(names(&layout).0, ["default"]);
        assert!(lab.save_copy().is_err());
        assert!(!elsewhere.join("network.toml").exists());
        std::fs::remove_file(lab.confirmed_dir()).unwrap();
        // The confirmed copy of the default network as a link: named, and
        // neither written nor read.
        let default = layout.paths(wanderlan_core::api::DEFAULT_NETWORK);
        std::os::unix::fs::symlink(&elsewhere, default.confirmed_dir()).unwrap();
        let (networks, warnings) = names(&layout);
        assert_eq!(networks, ["default", "lab"]);
        assert!(
            warnings.iter().any(|w| w.contains("symbolic link")),
            "{warnings:?}"
        );
        assert!(default.save_copy().is_err());
        assert!(!elsewhere.join("network.toml").exists());
        let planted =
            "[network]\nvlans = \"10\"\nrevision = 3\n\n[site.a]\naddress = \"10.0.0.1\"\n";
        std::fs::write(elsewhere.join("network.toml"), planted).unwrap();
        assert!(default.restore_confirmed().is_err());
        assert!(default.keep_edits().is_err());
        assert!(default.confirmed_network().is_none());
        std::fs::remove_file(default.confirmed_dir()).unwrap();
        assert_eq!(mode(&elsewhere), 0o770);
        let all = layout.state_dir.join(NETWORKS_DIR);
        let moved = base.join("moved");
        std::fs::rename(&all, &moved).unwrap();
        std::os::unix::fs::symlink(&moved, &all).unwrap();
        let (networks, warnings) = names(&layout);
        assert_eq!(networks, ["default"]);
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("besides the default one are left out")),
            "{warnings:?}"
        );
        std::fs::remove_dir_all(base).unwrap();
    }

    /// A network is not added through a symbolic link: neither one where
    /// the networks are nor one left where its directory goes.
    #[test]
    fn a_network_is_not_added_through_a_link() {
        let base = std::env::temp_dir().join(format!("wl-add-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let layout = Layout {
            config_dir: base.join("etc"),
            state_dir: base.join("lib"),
        };
        let target = base.join("elsewhere");
        std::fs::create_dir_all(&target).unwrap();
        let empty = |d: &Path| std::fs::read_dir(d).unwrap().next().is_none();
        let lab = layout.paths("lab");
        std::fs::create_dir_all(layout.state_dir.join(NETWORKS_DIR)).unwrap();
        std::os::unix::fs::symlink(&target, &lab.state_dir).unwrap();
        let err = layout.add("lab").unwrap_err();
        assert!(
            format!("{err:#}").contains("no directory of its own"),
            "{err:#}"
        );
        assert!(empty(&target));
        assert!(!lab.config_dir.exists());
        std::fs::remove_file(&lab.state_dir).unwrap();
        // Its confirmed copy as a link, in a state directory left behind.
        std::fs::create_dir(&lab.state_dir).unwrap();
        std::os::unix::fs::symlink(&target, lab.confirmed_dir()).unwrap();
        let err = layout.add("lab").unwrap_err();
        assert!(
            format!("{err:#}").contains("confirmed is no directory of its own"),
            "{err:#}"
        );
        assert!(!lab.config_dir.exists());
        std::fs::remove_file(lab.confirmed_dir()).unwrap();
        std::fs::remove_dir(&lab.state_dir).unwrap();
        // The directory of the networks as a link.
        let all = layout.state_dir.join(NETWORKS_DIR);
        std::fs::remove_dir(&all).unwrap();
        std::os::unix::fs::symlink(&target, &all).unwrap();
        assert!(layout.add("lab").is_err());
        assert!(empty(&target));
        // Without the links it is added.
        std::fs::remove_file(&all).unwrap();
        assert_eq!(layout.add("lab").unwrap(), 'a');
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn networks_keep_their_order_and_tags() {
        let base = std::env::temp_dir().join(format!("wl-layout-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let layout = Layout {
            config_dir: base.join("etc"),
            state_dir: base.join("lib"),
        };
        assert_eq!(layout.add("zeta").unwrap(), 'a');
        assert_eq!(layout.add("alpha").unwrap(), 'b');
        // In the order they were added, whatever the times of the files.
        let names = |l: &Layout| -> Vec<String> { l.scan().into_iter().map(|(n, _)| n).collect() };
        assert_eq!(names(&layout), ["default", "zeta", "alpha"]);
        // A tag file of an older version: numbered after the others.
        std::fs::create_dir_all(layout.paths("old").state_dir).unwrap();
        std::fs::write(layout.paths("old").state_dir.join(TAG_FILE), "c\n").unwrap();
        assert_eq!(names(&layout), ["default", "zeta", "alpha", "old"]);
        assert_eq!(
            std::fs::read_to_string(layout.paths("old").state_dir.join(TAG_FILE)).unwrap(),
            "c 3\n"
        );
        // A copied network with the tag of another: left out, and said so.
        std::fs::create_dir_all(layout.paths("copy").state_dir).unwrap();
        std::fs::write(layout.paths("copy").state_dir.join(TAG_FILE), "a 9\n").unwrap();
        let (networks, problems) = layout.scan_report();
        assert_eq!(networks.len(), 4, "{networks:?}");
        assert!(
            problems[0].contains("has the tag a of network \"zeta\""),
            "{problems:?}"
        );
        // Files of a network of that name left behind are not overwritten.
        std::fs::create_dir_all(layout.paths("left").config_dir).unwrap();
        assert!(layout.add("left").is_err());
        std::fs::remove_dir_all(base).unwrap();
    }
}
