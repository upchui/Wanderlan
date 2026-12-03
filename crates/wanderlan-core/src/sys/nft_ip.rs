//! Where the clients of this site are, and the nftables table
//! `ip wanderlan`.
//!
//! A client behind NAT sends its tunnel packets (VXLAN) from a port the NAT
//! chooses; to answer, its server needs that port. Every few seconds the
//! client sends a keepalive frame through its tunnel (untagged, ethertype
//! `0x88b5`, see [`crate::nat`]). The BPF program on the way in of each
//! uplink of the server ([`super::learn`], [`crate::datapath`]) puts the
//! source address and port of such a packet, with its tunnel port and VNI,
//! into the map [`LEARN_MAP`], with the time it came. The daemon reads the
//! map ([`LearnOps::learned`]) and finds the endpoints of each client by
//! the tunnel port and VNI of its tunnel ([`endpoints`]).
//!
//! The table holds what no program of tc can do: where connection tracking
//! is loaded, the tunnel packets of a server (and of a site with clients)
//! skip it (`notrack`): tracking them would cost every packet and gain
//! nothing (its firewall accepts the tunnel port by port). A client keeps
//! it for its uplink: its firewall may let the answers in by it.
//!
//! Older versions learned the endpoints here too (a rule per client that put
//! the keepalives into a set `ep-<tunnel>`, behind a gate per tunnel port),
//! and put the tunnel port back into the packets of the tunnels through NAT
//! (`wl fixed …`, now the program of the tunnel, [`super::nat`]): those
//! rules, the chain and the sets go with the next reconcile, after the
//! programs are in place.
//!
//! The table is written in the syntax of `nft -f`; it is read back as JSON.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::future::Future;
use std::net::{SocketAddr, SocketAddrV4};
use std::time::{Duration, Instant};

use nftables::helper;
use tokio::io::AsyncWriteExt as _;

pub use super::hook::{LEARN_MAP, LearnKey};
use super::{SysError, SysResult};

/// Name of the table (family ip).
pub const TABLE: &str = "wanderlan";
/// The base chain (prerouting).
const CHAIN: &str = "pre";
/// The chain of older versions with one rule per client, reached by
/// keepalives only.
const LEARN_CHAIN: &str = "wl-learn";
/// The base chain of the packets this site sends (output), for `notrack`.
const OUT_CHAIN: &str = "out";
/// Comment of the rules that exempt the tunnel packets from tracking, and
/// the tunnel port. Tunnel packets to the box itself skip connection
/// tracking (forwarded ones, of a local breakout, keep it: they are
/// masqueraded).
const NOTRACK: &str = "wl notrack local";
/// Comment of the rules that exempt the tunnel packets a server sends to
/// the tunnel port of a peer (from a port per flow), and the port.
const NOTRACK_OUT: &str = "wl notrack out ";
/// Comment prefix of the rules of older versions that set the source port:
/// port and VNI.
const FIXED_PREFIX: &str = "wl fixed ";
/// Prefix of the sets of older versions, one per client.
const SET_PREFIX: &str = "ep-";
/// How long a learned endpoint stays without a new keepalive.
pub const ENDPOINT_TIMEOUT_SECS: u32 = 90;
/// Endpoints kept per client (a NAT that rebinds leaves the old one), as
/// many as the sets of older versions held.
pub const KEPT: usize = 8;
/// Ethertype of the keepalive frames (IEEE local experimental).
pub const KEEPALIVE_ETHERTYPE: u16 = 0x88b5;

/// One client whose endpoint is learned: by the VNI of its tunnel, on the
/// tunnel port of its network.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LearnRule {
    /// The client's tunnel interface (names it among the endpoints).
    pub client: String,
    /// The VNI of its tunnel.
    pub vni: u32,
    /// The tunnel port its packets arrive at (0: a rule of a version
    /// without the port).
    pub port: u16,
}

impl LearnRule {
    /// The rule of an older version, by its comment (`wl learn <client>
    /// <vni> [<port>]`).
    fn from_comment(comment: &str) -> Option<Self> {
        let mut parts = comment.split_whitespace();
        if parts.next() != Some("wl") || parts.next() != Some("learn") {
            return None;
        }
        let client = parts.next()?.to_string();
        let vni = parts.next()?.parse().ok()?;
        let port = match parts.next() {
            Some(p) => p.parse().ok()?,
            None => 0,
        };
        parts.next().is_none().then_some(Self { client, vni, port })
    }
}

/// A tunnel through NAT whose packets leave from the tunnel port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FixedRule {
    /// The tunnel port.
    pub port: u16,
    /// The VNI of the tunnel.
    pub vni: u32,
}

/// What the box does for the clients behind NAT and for connection
/// tracking, per tunnel port (one per network on the box). The table holds
/// only the exceptions of connection tracking ([`LearnTable::exceptions`]);
/// the clients and the tunnels through NAT are the BPF programs'
/// ([`crate::datapath`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LearnTable {
    /// The clients whose endpoints are learned (on the uplinks).
    pub rules: BTreeSet<LearnRule>,
    /// The tunnel ports whose packets skip connection tracking (0: a rule
    /// of a version without the port, rewritten).
    pub notrack: BTreeSet<u16>,
    /// The tunnel ports of peers whose packets from here (from a port per
    /// flow) skip connection tracking.
    pub notrack_out: BTreeSet<u16>,
    /// The tunnels through NAT (they send from the tunnel port).
    pub fixed: BTreeSet<FixedRule>,
}

impl LearnTable {
    /// Nothing to do.
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
            && self.notrack.is_empty()
            && self.notrack_out.is_empty()
            && self.fixed.is_empty()
    }

    /// The VNIs of the learned clients by tunnel port: what the uplinks
    /// watch for.
    pub fn ports(&self) -> BTreeMap<u16, BTreeSet<u32>> {
        let mut out: BTreeMap<u16, BTreeSet<u32>> = BTreeMap::new();
        for rule in &self.rules {
            out.entry(rule.port).or_default().insert(rule.vni);
        }
        out
    }

    /// What goes into the table: the exceptions of connection tracking.
    pub fn exceptions(&self) -> LearnTable {
        LearnTable {
            notrack: self.notrack.clone(),
            notrack_out: self.notrack_out.clone(),
            ..LearnTable::default()
        }
    }

    /// Takes over the rules of `other` (another network).
    pub fn extend(&mut self, other: &LearnTable) {
        self.rules.extend(other.rules.iter().cloned());
        self.notrack.extend(other.notrack.iter().copied());
        self.notrack_out.extend(other.notrack_out.iter().copied());
        self.fixed.extend(other.fixed.iter().copied());
    }
}

/// What the table holds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LearnState {
    /// The rules (those that learn and those that fix the source port: of
    /// older versions).
    pub table: LearnTable,
    /// The UDP ports the gates of older versions watch.
    pub gates: BTreeSet<u16>,
    /// The sets of older versions, by client.
    pub sets: BTreeSet<String>,
    /// The chain of older versions that learned where the clients are.
    pub learn_chain: bool,
}

impl LearnState {
    /// The table holds the exceptions of connection tracking of `want`, and
    /// nothing older versions had there.
    pub fn holds(&self, want: &LearnTable) -> bool {
        self.table == want.exceptions()
            && self.gates.is_empty()
            && self.sets.is_empty()
            && !self.learn_chain
    }
}

/// One learned endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Learned {
    /// Source address and port of the client's tunnel packets.
    pub addr: SocketAddrV4,
    /// How long ago its last keepalive came (the smallest is the newest).
    pub age: Duration,
}

/// A keepalive in the map [`LEARN_MAP`]: the packet it came in, and how
/// long ago the last one came.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Seen {
    /// Source address and port, tunnel port and VNI.
    pub key: LearnKey,
    /// How long ago.
    pub age: Duration,
}

/// The endpoints of the clients of `rules` (by the name of their tunnel),
/// found by the tunnel port and VNI of their keepalives: the newest first,
/// at most [`KEPT`] each, none older than [`ENDPOINT_TIMEOUT_SECS`].
pub fn endpoints(seen: &[Seen], rules: &BTreeSet<LearnRule>) -> BTreeMap<String, Vec<Learned>> {
    let timeout = Duration::from_secs(ENDPOINT_TIMEOUT_SECS.into());
    let clients: BTreeMap<(u16, u32), &str> = rules
        .iter()
        .map(|r| ((r.port, r.vni), r.client.as_str()))
        .collect();
    let mut out: BTreeMap<String, Vec<Learned>> = BTreeMap::new();
    for s in seen.iter().filter(|s| s.age < timeout) {
        // IPv6 transport: an endpoint over IPv6 waits for tunnels that
        // take one (the remote of a tunnel is IPv4 so far).
        let SocketAddr::V4(addr) = s.key.source() else {
            continue;
        };
        if let Some(client) = clients.get(&(s.key.port(), s.key.vni)) {
            out.entry((*client).to_string())
                .or_default()
                .push(Learned { addr, age: s.age });
        }
    }
    for learned in out.values_mut() {
        learned.sort_by_key(|l| l.age);
        learned.truncate(KEPT);
    }
    out
}

/// The table `ip wanderlan`, and the map of the learned endpoints.
pub trait LearnOps: Send + Sync {
    /// What the table holds, or `None` without it.
    fn learn_state(&self) -> impl Future<Output = SysResult<Option<LearnState>>> + Send;

    /// Writes the exceptions of connection tracking of `table` (the tunnel
    /// packets to and from the ports in `notrack` skip it), and removes what
    /// older versions had there (their rules, gates and sets).
    fn set_learn(&self, table: &LearnTable) -> impl Future<Output = SysResult<()>> + Send;

    /// Deletes the table.
    fn delete_learn(&self) -> impl Future<Output = SysResult<()>> + Send;

    /// The keepalives the programs of the uplinks saw within
    /// [`ENDPOINT_TIMEOUT_SECS`] (map [`LEARN_MAP`]); older ones are
    /// deleted. None while no program learns.
    fn learned(&self) -> impl Future<Output = SysResult<Vec<Seen>>> + Send;
}

/// The script that writes the exceptions of connection tracking of
/// `table`. The table and the chains are created if missing (`add` keeps
/// what exists) and flushed (with them the gates and the rules that fixed
/// the source port of older versions); what else older versions had there
/// (`left`: the chain that learned, the sets of the clients) is deleted.
pub fn learn_script(table: &LearnTable, left: &LearnState) -> String {
    let t = format!("ip {TABLE}");
    let mut out = String::new();
    let _ = writeln!(out, "add table {t}");
    // The raw priority: before connection tracking.
    let _ = writeln!(
        out,
        "add chain {t} {CHAIN} {{ type filter hook prerouting priority -300; policy accept; }}"
    );
    let _ = writeln!(
        out,
        "add chain {t} {OUT_CHAIN} {{ type filter hook output priority -300; policy accept; }}"
    );
    for chain in [CHAIN, OUT_CHAIN] {
        let _ = writeln!(out, "flush chain {t} {chain}");
    }
    // Its rules use the sets: emptied first (the gates that jumped there
    // are gone with the flush above).
    if left.learn_chain {
        let _ = writeln!(out, "flush chain {t} {LEARN_CHAIN}");
        let _ = writeln!(out, "delete chain {t} {LEARN_CHAIN}");
    }
    for set in &left.sets {
        let _ = writeln!(out, "delete set {t} {set}");
    }
    for port in table.notrack.iter().filter(|p| **p != 0) {
        let _ = writeln!(
            out,
            "add rule {t} {CHAIN} udp dport {port} fib daddr type local notrack comment \"{NOTRACK} {port}\""
        );
        let _ = writeln!(
            out,
            "add rule {t} {OUT_CHAIN} udp sport {port} notrack comment \"{NOTRACK} {port}\""
        );
    }
    for port in &table.notrack_out {
        let _ = writeln!(
            out,
            "add rule {t} {OUT_CHAIN} udp dport {port} notrack comment \"{NOTRACK_OUT}{port}\""
        );
    }
    out
}

/// How long one `nft` call may take.
const NFT_TIMEOUT: Duration = Duration::from_secs(30);

/// Runs `nft -f -` with `script`.
pub(crate) async fn apply_script(what: &str, script: &str) -> SysResult<()> {
    let run = async {
        let mut child = tokio::process::Command::new(helper::DEFAULT_NFT.unwrap_or("nft"))
            .args(["-f", "-"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(script.as_bytes()).await?;
        }
        child.wait_with_output().await
    };
    let output = tokio::time::timeout(NFT_TIMEOUT, run)
        .await
        .map_err(|_| {
            SysError::new(
                what,
                format!("nft did not answer within {} s", NFT_TIMEOUT.as_secs()),
            )
        })?
        .map_err(|e| SysError::new(what, e))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(SysError::new(
            what,
            String::from_utf8_lossy(&output.stderr).trim().to_string(),
        ))
    }
}

/// Reads the state from `nft -j list table ip wanderlan`.
pub fn parse_state(json: &str) -> Option<LearnState> {
    let value: serde_json::Value = serde_json::from_str(json).ok()?;
    let mut state = LearnState::default();
    for object in value.get("nftables")?.as_array()? {
        if let Some(rule) = object.get("rule") {
            let comment = rule.get("comment").and_then(|c| c.as_str()).unwrap_or("");
            if let Some(port) = comment.strip_prefix("wl learn gate ") {
                state.gates.extend(port.trim().parse::<u16>().ok());
            } else if let Some(port) = comment.strip_prefix(NOTRACK_OUT) {
                state
                    .table
                    .notrack_out
                    .extend(port.trim().parse::<u16>().ok());
            } else if let Some(rest) = comment.strip_prefix(NOTRACK) {
                // Without a port: written by a version before networks.
                state.table.notrack.insert(rest.trim().parse().unwrap_or(0));
            } else if let Some(rest) = comment.strip_prefix(FIXED_PREFIX) {
                let mut parts = rest.split_whitespace();
                if let (Some(port), Some(vni)) = (
                    parts.next().and_then(|p| p.parse().ok()),
                    parts.next().and_then(|v| v.parse().ok()),
                ) {
                    state.table.fixed.insert(FixedRule { port, vni });
                }
            } else if let Some(rule) = LearnRule::from_comment(comment) {
                state.table.rules.insert(rule);
            }
        } else if let Some(set) = object.get("set")
            && let Some(name) = set.get("name").and_then(|n| n.as_str())
            && name.starts_with(SET_PREFIX)
        {
            state.sets.insert(name.to_string());
        } else if let Some(chain) = object.get("chain")
            && chain.get("name").and_then(|n| n.as_str()) == Some(LEARN_CHAIN)
        {
            state.learn_chain = true;
        }
    }
    Some(state)
}

/// How long the state read from (or written to) the table is trusted while
/// the table is there (or not) as it was.
const STATE_TTL: Duration = Duration::from_secs(120);
/// How long it is trusted without a look whether the table is there: `nft
/// flush ruleset` (a reload of nftables.service) removes it.
const CHECK_TTL: Duration = Duration::from_secs(5);

/// The state as last read or written (`None`: no table), when, and when it
/// was last seen that the table is there (or not) as it says.
type CachedState = (Instant, Instant, Option<LearnState>);

/// The table with the `nft` binary ([`LearnOps`] but the map). The state is
/// remembered for a while (every reconcile asks for it, and a read runs
/// `nft` twice), with a look at the list of the tables (one run of `nft`)
/// every few seconds.
#[derive(Debug, Clone, Default)]
pub struct LearnCli {
    cache: std::sync::Arc<std::sync::Mutex<Option<CachedState>>>,
}

impl LearnCli {
    fn lock(&self) -> std::sync::MutexGuard<'_, Option<CachedState>> {
        self.cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn store(&self, state: Option<Option<LearnState>>) {
        let now = Instant::now();
        *self.lock() = state.map(|s| (now, now, s));
    }

    /// What the table holds, or `None` without it.
    pub async fn learn_state(&self) -> SysResult<Option<LearnState>> {
        let now = Instant::now();
        let cached = self.lock().clone();
        let there = match cached {
            Some((_, checked_at, state)) if now.duration_since(checked_at) < CHECK_TTL => {
                return Ok(state);
            }
            Some((full_at, _, state)) => {
                let there = present().await?;
                if there == state.is_some() && now.duration_since(full_at) < STATE_TTL {
                    // (Unless it was read or written meanwhile.)
                    if let Some((at, checked_at, _)) = self.lock().as_mut()
                        && *at == full_at
                    {
                        *checked_at = now;
                    }
                    return Ok(state);
                }
                there
            }
            None => present().await?,
        };
        let state = if there {
            parse_state(&read_table().await?)
        } else {
            None
        };
        self.store(Some(state.clone()));
        Ok(state)
    }

    /// See [`LearnOps::set_learn`].
    pub async fn set_learn(&self, table: &LearnTable) -> SysResult<()> {
        let left = list()
            .await?
            .as_deref()
            .and_then(parse_state)
            .unwrap_or_default();
        let script = learn_script(table, &left);
        let result = apply_script("apply nftables table ip wanderlan", &script).await;
        self.store(result.is_ok().then(|| {
            Some(LearnState {
                table: table.exceptions(),
                ..LearnState::default()
            })
        }));
        result
    }

    /// Deletes the table.
    pub async fn delete_learn(&self) -> SysResult<()> {
        let result = apply_script(
            "delete nftables table ip wanderlan",
            &format!("delete table ip {TABLE}\n"),
        )
        .await;
        self.store(result.is_ok().then_some(None));
        result
    }
}

/// The table as JSON, `None` without it.
async fn list() -> SysResult<Option<String>> {
    if !present().await? {
        return Ok(None);
    }
    read_table().await.map(Some)
}

/// Whether the table is there.
async fn present() -> SysResult<bool> {
    let tables =
        helper::get_current_ruleset_raw_async(helper::DEFAULT_NFT, ["list", "tables", "ip"])
            .await
            .map_err(|e| SysError::new("list nftables tables", e))?;
    Ok(tables.contains(&format!("\"name\": \"{TABLE}\""))
        || tables.contains(&format!("\"name\":\"{TABLE}\"")))
}

/// The table as JSON (it is there).
async fn read_table() -> SysResult<String> {
    helper::get_current_ruleset_raw_async(helper::DEFAULT_NFT, ["list", "table", "ip", TABLE])
        .await
        .map_err(|e| SysError::new("list nftables table ip wanderlan", e))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table() -> LearnTable {
        LearnTable {
            rules: [LearnRule {
                client: "lab".into(),
                vni: 0x12_3456,
                port: 51822,
            }]
            .into(),
            notrack: [51822].into(),
            notrack_out: [51822, 51900].into(),
            fixed: [FixedRule {
                port: 51822,
                vni: 0x12_3456,
            }]
            .into(),
        }
    }

    #[test]
    fn the_script_writes_the_exceptions_and_removes_what_older_versions_had() {
        let left = LearnState {
            sets: ["ep-lab".to_string()].into(),
            learn_chain: true,
            ..LearnState::default()
        };
        let script = learn_script(&table(), &left);
        // Prerouting and output at the raw priority, notrack both ways.
        for needle in [
            "add chain ip wanderlan pre { type filter hook prerouting priority -300; policy accept; }",
            "add chain ip wanderlan out { type filter hook output priority -300; policy accept; }",
            "flush chain ip wanderlan pre",
            "flush chain ip wanderlan out",
            "add rule ip wanderlan pre udp dport 51822 fib daddr type local notrack comment \"wl notrack local 51822\"",
            "add rule ip wanderlan out udp sport 51822 notrack comment \"wl notrack local 51822\"",
            // To the tunnel ports of the peers (a server's own flows).
            "add rule ip wanderlan out udp dport 51900 notrack comment \"wl notrack out 51900\"",
            // What 1.1.x learned with: emptied, then gone.
            "flush chain ip wanderlan wl-learn\ndelete chain ip wanderlan wl-learn\ndelete set ip wanderlan ep-lab",
        ] {
            assert!(script.contains(needle), "{needle} not in\n{script}");
        }
        // The clients and the tunnels through NAT are the programs'.
        for not in ["add set", "jump", "update @", "sport set"] {
            assert!(!script.contains(not), "{not} in\n{script}");
        }
        // Nothing left: nothing deleted.
        let fresh = learn_script(&table(), &LearnState::default());
        assert!(!fresh.contains("delete"), "{fresh}");
        let tracked = LearnTable {
            notrack: BTreeSet::new(),
            notrack_out: BTreeSet::new(),
            ..table()
        };
        assert!(!learn_script(&tracked, &left).contains("notrack"));
    }

    #[test]
    fn what_older_versions_had_is_read_back() {
        // As nft 1.0/1.1 print a table of 1.1.x.
        let json = r#"{"nftables": [
            {"metainfo": {"version": "1.1.3", "json_schema_version": 1}},
            {"table": {"family": "ip", "name": "wanderlan", "handle": 1}},
            {"chain": {"family": "ip", "table": "wanderlan", "name": "pre", "handle": 1}},
            {"chain": {"family": "ip", "table": "wanderlan", "name": "wl-learn", "handle": 2}},
            {"set": {"family": "ip", "name": "ep-lab", "table": "wanderlan", "type": ["ipv4_addr", "inet_service"], "handle": 3, "size": 8, "flags": ["timeout", "dynamic"], "timeout": 90,
              "elem": [{"elem": {"val": {"concat": ["203.0.113.7", 40001]}, "timeout": 90, "expires": 61}}]}},
            {"rule": {"family": "ip", "table": "wanderlan", "chain": "pre", "handle": 5, "comment": "wl learn gate 51822", "expr": []}},
            {"rule": {"family": "ip", "table": "wanderlan", "chain": "wl-learn", "handle": 6, "comment": "wl learn lab 1193046 51822", "expr": []}},
            {"rule": {"family": "ip", "table": "wanderlan", "chain": "pre", "handle": 7, "comment": "wl notrack local 51822", "expr": []}},
            {"rule": {"family": "ip", "table": "wanderlan", "chain": "out", "handle": 8, "comment": "wl fixed 51822 1193046", "expr": []}},
            {"rule": {"family": "ip", "table": "wanderlan", "chain": "out", "handle": 9, "comment": "wl notrack out 51822", "expr": []}},
            {"rule": {"family": "ip", "table": "wanderlan", "chain": "out", "handle": 10, "comment": "wl notrack out 51900", "expr": []}}
        ]}"#;
        let old = parse_state(json).unwrap();
        assert_eq!(old.table.rules, table().rules);
        assert_eq!(old.table.fixed, table().fixed);
        assert_eq!(
            (old.gates.clone(), old.sets.clone(), old.learn_chain),
            ([51822].into(), ["ep-lab".to_string()].into(), true)
        );
        assert!(!old.holds(&table()), "rewritten without them");
        // Only the exceptions: held.
        let now = LearnState {
            table: table().exceptions(),
            ..LearnState::default()
        };
        assert!(now.holds(&table()));
        // Rules of a version before networks (no ports) are rewritten.
        let before =
            parse_state(&json.replace("wl notrack local 51822", "wl notrack local")).unwrap();
        assert!(before.table.notrack.contains(&0));
    }

    #[test]
    fn the_keepalives_give_each_client_its_endpoints() {
        let seen = |ip: [u8; 4], sport: u16, dport: u16, vni: u32, age: u64| Seen {
            key: LearnKey::new(SocketAddr::from((ip, sport)), dport, vni),
            age: Duration::from_secs(age),
        };
        let rules: BTreeSet<LearnRule> = [
            LearnRule {
                client: "vx-lab".into(),
                vni: 7,
                port: 51822,
            },
            // The same VNI in another network (its own tunnel port).
            LearnRule {
                client: "vx-other".into(),
                vni: 7,
                port: 51900,
            },
        ]
        .into();
        let mut all = vec![
            seen([203, 0, 113, 7], 40001, 51822, 7, 30),
            seen([203, 0, 113, 7], 40500, 51822, 7, 2),
            seen([198, 51, 100, 9], 5000, 51900, 7, 1),
            // Expired, of no client.
            seen([203, 0, 113, 7], 40002, 51822, 7, 90),
            seen([203, 0, 113, 8], 40003, 51822, 8, 1),
        ];
        // More than a set of 1.1.x held: the newest.
        all.extend((0..10).map(|i| seen([192, 0, 2, 1], 1000 + i, 51822, 7, 40 + u64::from(i))));
        // Over IPv6: not yet an endpoint (the tunnels run over IPv4).
        all.push(Seen {
            key: LearnKey::new("[2001:db8::9]:5000".parse().unwrap(), 51822, 7),
            age: Duration::from_secs(1),
        });
        let out = endpoints(&all, &rules);
        assert_eq!(out.len(), 2);
        let lab = &out["vx-lab"];
        assert_eq!(lab.len(), KEPT);
        assert_eq!(lab[0].addr, "203.0.113.7:40500".parse().unwrap());
        assert_eq!(lab[0].age, Duration::from_secs(2));
        assert_eq!(lab[1].addr, "203.0.113.7:40001".parse().unwrap());
        assert_eq!(lab[KEPT - 1].addr, "192.0.2.1:1005".parse().unwrap());
        assert_eq!(
            out["vx-other"][0].addr,
            "198.51.100.9:5000".parse().unwrap()
        );
    }
}
