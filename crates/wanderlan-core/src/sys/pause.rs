//! The pause of a restart: what a stop of wanderlan leaves on the box for a
//! moment, so that the connections of the local breakouts and of the port
//! forwards outlive a restart or an update.
//!
//! Without the tables of the breakout nothing translates the addresses of
//! these connections any more. What the far end sends meanwhile is for the
//! box itself then, which knows no such connection and resets it (TCP) or
//! says that nobody listens (UDP). The connections themselves are still in
//! connection tracking, with their marks: the table here ([`script`]) drops
//! what comes for them, without a word, and the far end sends it again. It
//! comes in the same transaction the tables of the breakout go in, and goes
//! in the one that brings them back.
//!
//! It lets nothing through, and ends by itself: its rules match only while
//! the elements of [`SET`] last, which the kernel ends a while after the
//! stop at the latest. A stop for good: `wanderland --end-pause` (its own
//! unit) waits for that and removes the table and the connections
//! ([`end`]).

use std::fmt::Write as _;
use std::time::Duration;

use super::nft_ip::{apply_script, list_tables, nft_json};
use super::{SysError, SysResult};
use crate::breakout::{MARK_BASE, MARK_MASK};

/// The table (family `inet`).
pub const TABLE: &str = "wanderlan-pause";
/// Its set of the families it holds: elements with a timeout.
const SET: &str = "open";
/// How often [`end`] looks whether the pause is over.
const LOOK: Duration = Duration::from_secs(5);

/// What [`end`] may take of the pause to remove it: nothing is left when its
/// time is over.
const REMOVAL: u32 = 2;

/// The table, for `secs` seconds from now, its removal included.
pub fn script(secs: u32) -> String {
    let secs = secs.saturating_sub(REMOVAL).max(1);
    let (opened, opened_mask) = super::breakout::OPENED_MARKS;
    let mut s = delete_script();
    let _ = write!(
        s,
        "table inet {TABLE} {{\n  set {SET} {{ type nf_proto; flags timeout; elements = {{ ipv4 timeout {secs}s, ipv6 timeout {secs}s }} }}\n  chain prerouting {{\n    type filter hook prerouting priority mangle; policy accept;\n    ct mark and 0x{MARK_MASK:08x} == 0x{MARK_BASE:08x} meta nfproto @{SET} counter drop\n    ct mark and 0x{opened_mask:08x} == 0x{opened:08x} meta nfproto @{SET} counter drop\n  }}\n}}\n"
    );
    s
}

/// Removes the table (also when there is none).
pub fn delete_script() -> String {
    format!("table inet {TABLE}\ndelete table inet {TABLE}\n")
}

/// Whether the table is there.
async fn there(table: &str) -> SysResult<bool> {
    let out = list_tables().await?;
    let json: serde_json::Value = serde_json::from_str(&out)
        .map_err(|e| SysError::new("list the nftables tables", e.to_string()))?;
    Ok(json["nftables"].as_array().is_some_and(|all| {
        all.iter()
            .any(|t| t["table"]["family"] == "inet" && t["table"]["name"] == table)
    }))
}

/// How long the pause still lasts, from the listing of [`SET`]; zero: its
/// elements are gone.
fn left(listing: &str) -> Duration {
    fn expires(v: &serde_json::Value) -> u64 {
        match v {
            serde_json::Value::Object(o) => o
                .iter()
                .map(|(k, v)| {
                    if k == "expires" {
                        v.as_u64().unwrap_or(0).max(1)
                    } else {
                        expires(v)
                    }
                })
                .max()
                .unwrap_or(0),
            serde_json::Value::Array(a) => a.iter().map(expires).max().unwrap_or(0),
            _ => 0,
        }
    }
    let json = serde_json::from_str(listing).unwrap_or(serde_json::Value::Null);
    Duration::from_secs(expires(&json))
}

/// Removes the table where it is there, and with it (where no breakout
/// stands) the connections it held: whether it was there.
pub async fn remove() -> SysResult<bool> {
    if !there(TABLE).await? {
        return Ok(false);
    }
    apply_script("delete the nftables table of the pause", &delete_script()).await?;
    if !there(super::breakout::TABLE).await? {
        let cut = tokio::task::spawn_blocking(super::netlink_breakout::delete_held).await;
        match cut {
            Ok(Ok(n)) if n > 0 => tracing::info!("Forgot {n} connections of the breakouts"),
            Ok(Err(e)) => tracing::warn!("Forget the connections of the breakouts: {e}"),
            _ => {}
        }
    }
    Ok(true)
}

/// Waits until the pause is over, then removes what is left of it
/// ([`remove`]). Returns at once where there is none (any more): the next
/// start of the daemon ended it.
pub async fn end() -> SysResult<()> {
    while there(TABLE).await? {
        let listing = nft_json("read the pause", &["list", "set", "inet", TABLE, SET])
            .await
            .unwrap_or_default();
        let left = left(&listing);
        if left.is_zero() {
            remove().await?;
            return Ok(());
        }
        tokio::time::sleep(left.min(LOOK)).await;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_table_holds_only_marked_connections_for_a_while() {
        let s = script(60);
        assert!(s.starts_with(&delete_script()));
        assert!(s.contains("elements = { ipv4 timeout 58s, ipv6 timeout 58s }"));
        assert!(script(1).contains("ipv4 timeout 1s"));
        assert!(s.contains("ct mark and 0xffff0000 == 0x57420000 meta nfproto @open"));
        assert!(s.contains("ct mark and 0xfffc0000 == 0x57440000 meta nfproto @open"));
        assert!(!s.contains("accept\n"));
    }

    #[test]
    fn the_rest_of_the_pause_is_that_of_its_last_element() {
        let listing = r#"{"nftables":[{"metainfo":{}},{"set":{"family":"inet","name":"open","table":"wanderlan-pause","type":"nf_proto","handle":1,"flags":["timeout"],"elem":[{"elem":{"val":"ipv4","timeout":60,"expires":41}},{"elem":{"val":"ipv6","timeout":60,"expires":42}}]}}]}"#;
        assert_eq!(left(listing), Duration::from_secs(42));
        // (The last second of an element is one.)
        assert_eq!(
            left(&listing.replace("41", "0").replace("42", "0")),
            Duration::from_secs(1)
        );
        assert_eq!(
            left(r#"{"nftables":[{"set":{"name":"open"}}]}"#),
            Duration::ZERO
        );
        assert_eq!(left(""), Duration::ZERO);
    }
}
