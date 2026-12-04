//! The nftables table `bridge wanderlan` of older versions.
//!
//! This version writes nothing there: the BPF programs of the interfaces do
//! all it did ([`super::hook`]). The table is only read for what 1.1.x left
//! in it, and deleted: the split horizon of a site that passes VLANs on
//! between server tunnels ([`SplitRule`], `wl split <hash>`), the MSS
//! clamping of the tunnels ([`MssRule`], a gate in the base chain that sent
//! TCP SYNs to the chain [`MSS_CHAIN`]), the broadcast DHCP replies
//! ([`DhcpRule`], in the base chain), and on kernels without the tc action
//! `vlan` the VLAN translation of the trunks ([`VlanRule`], two more base
//! chains). Every rule carries a comment that encodes it, so it is read back
//! through the JSON interface of nftables (`nft -j`) without parsing
//! expressions. A table that is not there stays away (this version never
//! writes it): once it is found gone or deleted, it is not looked for
//! again while the daemon runs ([`CachedNft`]).

use std::collections::BTreeSet;
use std::fmt;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use super::nft_ip::{apply_script, list_tables, nft_json};
use super::tc::{COOKIE_PREFIX, Direction, TcRule};
use super::{SysError, SysResult};

/// Name of the nftables table (family bridge).
pub const TABLE: &str = "wanderlan";
/// Name of the base chain in that table (hook forward).
pub const CHAIN: &str = "forward";
/// Name of the chain with the MSS rules of older versions, reached only by
/// TCP SYNs.
pub const MSS_CHAIN: &str = "wl-mss";
/// The base chain of the VLAN translation of incoming frames (hook
/// prerouting: before the VLAN filter of the bridge).
pub const PRE_CHAIN: &str = "pre";
/// The base chain of the VLAN translation of outgoing frames (hook
/// postrouting: after the bridge tagged them for their port).
pub const POST_CHAIN: &str = "post";

/// Whether a rule matches frames leaving or entering through a port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum PortDir {
    /// `iifname`.
    In,
    /// `oifname`.
    Out,
}

/// One MSS clamping rule: TCP SYNs with a larger MSS that enter or leave
/// through `port` get their MSS lowered to `mss`. The BPF programs of the
/// tunnels do it ([`crate::datapath`]); older versions had the rules in this
/// table, where they are still read (so that they go).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct MssRule {
    /// Tunnel interface.
    pub port: String,
    /// Direction.
    pub dir: PortDir,
    /// IPv6 instead of IPv4 TCP.
    pub ipv6: bool,
    /// MSS to clamp to.
    pub mss: u16,
}

impl MssRule {
    /// The comment that identifies the rule.
    pub fn comment(&self) -> String {
        format!(
            "wl mss {} {} {} {}",
            match self.dir {
                PortDir::In => "iif",
                PortDir::Out => "oif",
            },
            self.port,
            if self.ipv6 { "ip6" } else { "ip" },
            self.mss
        )
    }

    /// Parses a comment produced by [`MssRule::comment`].
    pub fn from_comment(comment: &str) -> Option<Self> {
        let mut parts = comment.split_whitespace();
        if parts.next() != Some("wl") || parts.next() != Some("mss") {
            return None;
        }
        let dir = match parts.next()? {
            "iif" => PortDir::In,
            "oif" => PortDir::Out,
            _ => return None,
        };
        let port = parts.next()?.to_string();
        let ipv6 = match parts.next()? {
            "ip" => false,
            "ip6" => true,
            _ => return None,
        };
        let mss = parts.next()?.parse().ok()?;
        if parts.next().is_some() {
            return None;
        }
        Some(Self {
            port,
            dir,
            ipv6,
            mss,
        })
    }
}

impl fmt::Display for MssRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "clamp the TCP MSS of {} SYNs {} {} to {}",
            if self.ipv6 { "IPv6" } else { "IPv4" },
            match self.dir {
                PortDir::In => "arriving from",
                PortDir::Out => "leaving through",
            },
            self.port,
            self.mss
        )
    }
}

/// The split horizon of a site that passes VLANs on between server
/// tunnels: frames of `vlans` that enter through one of `ports` are not
/// passed on through another of them. The BPF programs of the tunnels keep
/// it, on their way out ([`crate::datapath`], [`super::split`]); 1.1.x had a
/// rule in this table (`iifname {ports} oifname {ports} vlan id {vlans}
/// drop`), which is still read (so that it goes).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SplitRule {
    /// Tunnel interfaces (at least two).
    pub ports: BTreeSet<String>,
    /// VLAN ranges.
    pub vlans: Vec<(u16, u16)>,
}

impl SplitRule {
    /// The comment of its rule in 1.1.x (its content is too long for a
    /// comment, so a hash of it).
    pub fn comment(&self) -> String {
        let text = format!("{:?} {:?}", self.ports, self.vlans);
        let hash = Sha256::digest(text.as_bytes());
        let hex: String = hash.iter().take(8).map(|b| format!("{b:02x}")).collect();
        format!("wl split {hex}")
    }
}

/// Broadcast DHCP replies: DHCP requests (IPv4) that enter through `port`
/// in VLAN `vid` ask for a broadcast reply (the broadcast flag of BOOTP).
///
/// Where both sites of a VLAN mapping are in one switch network, the switch
/// sees a device twice: in the mapped VLAN at the port it is at, in the
/// source VLAN at the port of the site the tunnel leads to. A switch that
/// binds a device to one port (DHCP snooping) may then send a reply meant
/// for it to the wrong port; a broadcast reaches every port.
///
/// The requests get the flag and no UDP checksum (the old one no longer
/// fits, and zero means none in IPv4). Only requests to the broadcast
/// address: those a client sends without an address (from a raw socket, the
/// checksum complete). A renewal goes to its server by unicast, from an
/// ordinary socket whose checksum the NIC may still have to finish (it
/// would come out wrong), and its reply comes by unicast anyway.
///
/// The BPF programs of the other ports of the bridge of `port` do it, as the
/// requests leave there ([`crate::datapath`], [`super::dhcp`]); older
/// versions had a rule in this table (`wl dhcp-bcast iif <port> vlan
/// <vid>`), which is still read (so that it goes).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DhcpRule {
    /// Trunk interface the requests enter through.
    pub port: String,
    /// The VLAN in the bridge (the source VLAN of the mapping).
    pub vid: u16,
}

impl DhcpRule {
    /// The comment that identifies the rule.
    pub fn comment(&self) -> String {
        format!("wl dhcp-bcast iif {} vlan {}", self.port, self.vid)
    }

    /// Parses a comment produced by [`DhcpRule::comment`].
    pub fn from_comment(comment: &str) -> Option<Self> {
        let mut parts = comment.split_whitespace();
        if parts.next() != Some("wl") || parts.next() != Some("dhcp-bcast") {
            return None;
        }
        if parts.next() != Some("iif") {
            return None;
        }
        let port = parts.next()?.to_string();
        if parts.next() != Some("vlan") {
            return None;
        }
        let vid = parts.next()?.parse().ok()?;
        if parts.next().is_some() {
            return None;
        }
        Some(Self { port, vid })
    }
}

impl fmt::Display for DhcpRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "DHCP broadcasts from {} in VLAN {} ask for broadcast replies",
            self.port, self.vid
        )
    }
}

/// A VLAN rule of a trunk port (see [`TcRule`]) in nftables, as older
/// versions wrote them on kernels without the tc action `vlan`: read, so
/// that they go. Incoming frames in [`PRE_CHAIN`], outgoing ones in
/// [`POST_CHAIN`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct VlanRule {
    /// The trunk port.
    pub port: String,
    /// What happens there.
    pub rule: TcRule,
}

impl VlanRule {
    /// The comment that identifies the rule, e.g. `wl vlan eth1 i111>11`.
    pub fn comment(&self) -> String {
        let cookie = self.rule.cookie();
        let rule = cookie.strip_prefix(COOKIE_PREFIX).unwrap_or(&cookie);
        format!("wl vlan {} {rule}", self.port)
    }

    /// Parses a comment produced by [`VlanRule::comment`].
    pub fn from_comment(comment: &str) -> Option<Self> {
        let (port, rule) = comment.strip_prefix("wl vlan ")?.split_once(' ')?;
        if port.is_empty() || rule.contains(' ') {
            return None;
        }
        Some(Self {
            port: port.to_string(),
            rule: TcRule::from_cookie(format!("{COOKIE_PREFIX}{rule}").as_bytes())?,
        })
    }

    /// The chain of the rule.
    fn chain(&self) -> &'static str {
        match self.rule.direction {
            Direction::Ingress => PRE_CHAIN,
            Direction::Egress => POST_CHAIN,
        }
    }
}

impl fmt::Display for VlanRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.port, self.rule)
    }
}

/// The table as 1.1.x left it, read back: the comments of its split
/// horizon rules, and its MSS, DHCP and VLAN rules.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NftState {
    /// MSS clamping (the daemon takes the MSS from them after an update).
    pub mss: BTreeSet<MssRule>,
    /// [`SplitRule::comment`] of every split horizon rule.
    pub split: BTreeSet<String>,
    /// Broadcast DHCP replies.
    pub dhcp: BTreeSet<DhcpRule>,
    /// VLAN translation (only without the tc action `vlan`).
    pub vlan: BTreeSet<VlanRule>,
}

/// nftables operations on the table of older versions.
pub trait NftOps: Send + Sync {
    /// What is in the table, or `None` if there is none.
    fn nft_state(&self) -> impl Future<Output = SysResult<Option<NftState>>> + Send;

    /// Deletes the table.
    fn delete_table(&self) -> impl Future<Output = SysResult<()>> + Send;
}

/// [`NftOps`] using the `nft` binary through its JSON interface.
#[derive(Debug, Clone, Default)]
pub struct NftCli;

/// The objects of the output of `nft -j`, of the kind `kind` (`table`,
/// `rule`).
fn objects<'a>(
    value: &'a serde_json::Value,
    kind: &'a str,
) -> impl Iterator<Item = &'a serde_json::Value> {
    value
        .get("nftables")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(move |o| o.get(kind))
}

/// The text of the field `key` of an object of `nft -j` (empty without).
fn text<'a>(object: &'a serde_json::Value, key: &str) -> &'a str {
    object
        .get(key)
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
}

/// The output of `nft -j` read: what is no output of it (cut off, not JSON,
/// without its list) is an error, not an empty ruleset.
pub(super) fn read_json(what: &str, json: &str) -> SysResult<serde_json::Value> {
    let value: serde_json::Value = serde_json::from_str(json)
        .map_err(|e| SysError::new(what, format!("unreadable output of nft -j: {e}")))?;
    if value
        .get("nftables")
        .and_then(serde_json::Value::as_array)
        .is_none()
    {
        return Err(SysError::new(
            what,
            "unreadable output of nft -j: no list \"nftables\"",
        ));
    }
    Ok(value)
}

/// True if the table is in the output of `nft -j list tables`.
fn table_there(json: &str) -> SysResult<bool> {
    let json = read_json("list nftables tables", json)?;
    let bridge = |t: &serde_json::Value| text(t, "family") == "bridge" && text(t, "name") == TABLE;
    Ok(objects(&json, "table").any(bridge))
}

/// The rules of the output of `nft -j list table bridge wanderlan`: their
/// chain and comment.
fn rules_of(json: &str) -> SysResult<Vec<(String, String)>> {
    let json = read_json("list nftables table bridge wanderlan", json)?;
    Ok(objects(&json, "rule")
        .map(|r| (text(r, "chain").to_string(), text(r, "comment").to_string()))
        .collect())
}

impl NftOps for NftCli {
    async fn nft_state(&self) -> SysResult<Option<NftState>> {
        if !table_there(&list_tables().await?)? {
            return Ok(None);
        }
        let ruleset = nft_json(
            "list nftables table bridge wanderlan",
            &["list", "table", "bridge", TABLE],
        )
        .await?;
        let rules = rules_of(&ruleset)?;
        let rules: Vec<(&str, &str)> = rules
            .iter()
            .map(|(chain, comment)| (chain.as_str(), comment.as_str()))
            .collect();
        Ok(Some(parse_rules(&rules)))
    }

    async fn delete_table(&self) -> SysResult<()> {
        apply_script(
            "delete nftables table bridge wanderlan",
            &format!("delete table bridge {TABLE}\n"),
        )
        .await
    }
}

/// The state from the rules of the table, as (chain, comment): each rule
/// of 1.1.x from the place it put it. The rest (the gate before the MSS
/// rules, anything else) is passed over: the table goes as a whole.
fn parse_rules(rules: &[(&str, &str)]) -> NftState {
    let mut state = NftState::default();
    for &(chain, comment) in rules {
        if let Some(rule) = VlanRule::from_comment(comment)
            && rule.chain() == chain
        {
            state.vlan.insert(rule);
            continue;
        }
        match (chain, MssRule::from_comment(comment)) {
            (CHAIN, _) if comment.starts_with("wl split ") => {
                state.split.insert(comment.to_string());
            }
            (CHAIN, _) if DhcpRule::from_comment(comment).is_some() => {
                state.dhcp.extend(DhcpRule::from_comment(comment));
            }
            (MSS_CHAIN, Some(rule)) => {
                state.mss.insert(rule);
            }
            _ => {}
        }
    }
    state
}

/// The table as last read (`None`: none), and when.
type CachedRules = (Instant, Option<NftState>);

/// [`NftOps`] that remembers the table. Reading it runs `nft` twice, so a
/// read within `ttl` of the last read or delete answers from memory; once
/// there is none, always (this version never writes it).
#[derive(Debug, Clone)]
pub struct CachedNft<N> {
    inner: N,
    ttl: Duration,
    cache: Arc<Mutex<Option<CachedRules>>>,
}

impl<N> CachedNft<N> {
    /// Wraps `inner`.
    pub fn new(inner: N, ttl: Duration) -> Self {
        Self {
            inner,
            ttl,
            cache: Arc::new(Mutex::new(None)),
        }
    }

    fn cached(&self) -> Option<Option<NftState>> {
        let guard = self
            .cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .as_ref()
            .filter(|(at, rules)| rules.is_none() || at.elapsed() < self.ttl)
            .map(|(_, rules)| rules.clone())
    }

    fn store(&self, rules: Option<Option<NftState>>) {
        let mut guard = self
            .cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = rules.map(|r| (Instant::now(), r));
    }
}

impl<N: NftOps + Sync> NftOps for CachedNft<N> {
    async fn nft_state(&self) -> SysResult<Option<NftState>> {
        if let Some(rules) = self.cached() {
            return Ok(rules);
        }
        let rules = self.inner.nft_state().await?;
        self.store(Some(rules.clone()));
        Ok(rules)
    }

    async fn delete_table(&self) -> SysResult<()> {
        let result = self.inner.delete_table().await;
        self.store(result.is_ok().then_some(None));
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::tc::TcAction;

    #[test]
    fn comments_roundtrip() {
        let rule = MssRule {
            port: "vx-hub2".into(),
            dir: PortDir::Out,
            ipv6: true,
            mss: 1298,
        };
        assert_eq!(rule.comment(), "wl mss oif vx-hub2 ip6 1298");
        assert_eq!(MssRule::from_comment(&rule.comment()), Some(rule));
        assert_eq!(MssRule::from_comment("something else"), None);
        assert_eq!(MssRule::from_comment("wl mss oif vx-x ip 1 extra"), None);
        let rule = DhcpRule {
            port: "ens19".into(),
            vid: 14,
        };
        assert_eq!(rule.comment(), "wl dhcp-bcast iif ens19 vlan 14");
        assert_eq!(DhcpRule::from_comment(&rule.comment()), Some(rule));
        assert_eq!(
            DhcpRule::from_comment("wl dhcp-bcast iif ens19 vlan x"),
            None
        );
        let rule = |direction, vid, action| VlanRule {
            port: "eth1".into(),
            rule: TcRule {
                direction,
                vid,
                action,
            },
        };
        let vlan = [
            rule(Direction::Ingress, 11, TcAction::Drop),
            rule(Direction::Ingress, 111, TcAction::Translate(11)),
            rule(Direction::Egress, 11, TcAction::Translate(111)),
        ];
        let comments: Vec<String> = vlan.iter().map(VlanRule::comment).collect();
        assert_eq!(
            comments,
            [
                "wl vlan eth1 i11x",
                "wl vlan eth1 i111>11",
                "wl vlan eth1 e11>111"
            ]
        );
        for r in &vlan {
            assert_eq!(VlanRule::from_comment(&r.comment()).as_ref(), Some(r));
        }
        assert_eq!(VlanRule::from_comment("wl vlan eth1"), None);
        assert_eq!(VlanRule::from_comment("wl vlan eth1 i11x more"), None);
        let split = SplitRule {
            ports: BTreeSet::from(["vx-a".to_string(), "vx-b".to_string()]),
            vlans: vec![(10, 19), (21, 21)],
        };
        let comment = split.comment();
        assert!(
            comment.starts_with("wl split ") && comment.len() == 25,
            "{comment}"
        );
    }

    #[test]
    fn what_1_1_left_is_read_from_its_places() {
        let mss = MssRule {
            port: "vx-a".into(),
            dir: PortDir::Out,
            ipv6: false,
            mss: 1318,
        };
        let dhcp = DhcpRule {
            port: "ens19".into(),
            vid: 14,
        };
        let vlan = VlanRule {
            port: "eth1".into(),
            rule: TcRule {
                direction: Direction::Egress,
                vid: 11,
                action: TcAction::Translate(111),
            },
        };
        let split = "wl split 0123456789abcdef";
        let (m, d, v) = (mss.comment(), dhcp.comment(), vlan.comment());
        // 1.1.x: the gate in the base chain and the MSS rules behind it
        // (a restarted daemon takes the path MTU from them), the split
        // horizon and the DHCP rules in the base chain, the VLAN rules in
        // their chains.
        let state = parse_rules(&[
            (CHAIN, "wl mss gate"),
            (MSS_CHAIN, &m),
            (CHAIN, split),
            (CHAIN, &d),
            (POST_CHAIN, &v),
        ]);
        assert_eq!(
            state,
            NftState {
                mss: BTreeSet::from([mss]),
                split: BTreeSet::from([split.to_string()]),
                dhcp: BTreeSet::from([dhcp]),
                vlan: BTreeSet::from([vlan]),
            }
        );
        // Anywhere else they are not what 1.1.x had there.
        assert_eq!(
            parse_rules(&[(CHAIN, &m), (PRE_CHAIN, &v), (MSS_CHAIN, split)]),
            NftState::default()
        );
    }

    /// Counts the reads of the table (failing while `fail` is set).
    #[derive(Default)]
    struct Counting {
        reads: std::sync::atomic::AtomicUsize,
        fail: std::sync::atomic::AtomicBool,
    }

    impl NftOps for Counting {
        async fn nft_state(&self) -> SysResult<Option<NftState>> {
            self.reads
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if self.fail.load(std::sync::atomic::Ordering::Relaxed) {
                return Err(SysError::new("list", "unreadable output of nft -j"));
            }
            Ok(Some(NftState::default()))
        }
        async fn delete_table(&self) -> SysResult<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn the_table_is_read_from_nft_at_most_once_per_ttl() {
        let reads =
            |c: &CachedNft<Counting>| c.inner.reads.load(std::sync::atomic::Ordering::Relaxed);
        let cached = CachedNft::new(Counting::default(), Duration::from_secs(60));
        assert_eq!(cached.nft_state().await.unwrap(), Some(NftState::default()));
        assert_eq!(cached.nft_state().await.unwrap(), Some(NftState::default()));
        assert_eq!(reads(&cached), 1);
        // A delete is remembered.
        cached.delete_table().await.unwrap();
        assert_eq!(cached.nft_state().await.unwrap(), None);
        assert_eq!(reads(&cached), 1);
        // After the ttl it reads again, until the table is gone.
        let short = CachedNft::new(Counting::default(), Duration::ZERO);
        short.nft_state().await.unwrap();
        short.nft_state().await.unwrap();
        assert_eq!(reads(&short), 2);
        short.delete_table().await.unwrap();
        assert_eq!(short.nft_state().await.unwrap(), None);
        assert_eq!(reads(&short), 2, "gone for good");
        // A read that failed is not remembered: the next one reads again.
        let flaky = CachedNft::new(Counting::default(), Duration::from_secs(60));
        flaky
            .inner
            .fail
            .store(true, std::sync::atomic::Ordering::Relaxed);
        assert!(flaky.nft_state().await.is_err());
        flaky
            .inner
            .fail
            .store(false, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(flaky.nft_state().await.unwrap(), Some(NftState::default()));
        assert_eq!(reads(&flaky), 2);
    }

    /// The table and its rules from the output of `nft -j`.
    #[test]
    fn the_table_is_read_from_json() {
        let tables = r#"{"nftables": [{"metainfo": {"version": "1.1.3"}},
            {"table": {"family": "inet", "name": "wanderlan", "handle": 1}},
            {"table": {"family": "bridge", "name": "wanderlan", "handle": 2}}]}"#;
        assert!(table_there(tables).unwrap());
        assert!(!table_there(&tables.replace("bridge", "ip")).unwrap());
        // What nft did not write (cut off, something else) says nothing
        // about the table: an error, not "gone" (which is never looked at
        // again).
        assert!(table_there("no json").is_err());
        assert!(table_there(&tables[..40]).is_err());
        assert!(table_there("{}").is_err());
        assert!(rules_of("").is_err());
        let table = r#"{"nftables": [{"metainfo": {"version": "1.1.3"}},
            {"table": {"family": "bridge", "name": "wanderlan", "handle": 2}},
            {"chain": {"family": "bridge", "table": "wanderlan", "name": "wl-mss", "handle": 1}},
            {"rule": {"family": "bridge", "table": "wanderlan", "chain": "wl-mss", "handle": 3,
              "comment": "wl mss oif vx-a ip 1318", "expr": []}},
            {"rule": {"family": "bridge", "table": "wanderlan", "chain": "forward", "handle": 4,
              "expr": []}}]}"#;
        assert_eq!(
            rules_of(table).unwrap(),
            [
                ("wl-mss".to_string(), "wl mss oif vx-a ip 1318".to_string()),
                ("forward".to_string(), String::new()),
            ]
        );
    }
}
