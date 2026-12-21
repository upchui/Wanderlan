//! Hears when another program takes something out of the filter of the box
//! interfaces (`nft flush ruleset`, a restart of `nftables.service`): until
//! it is back, their VLANs reach everything on the box, so the daemon does
//! not wait for its next look.
//!
//! The kernel tells every change of nftables to the group
//! `NFNLGRP_NFTABLES`, one transaction after the other, each ended by
//! `NFT_MSG_NEWGEN`. Wanderlan's own script deletes a table and makes it
//! anew in one transaction: that is none.

use std::collections::BTreeSet;

use rtnetlink::sys::protocols::NETLINK_NETFILTER;
use rtnetlink::sys::{AsyncSocket as _, AsyncSocketExt as _, TokioSocket};

use super::{SysError, SysResult};
use crate::boxif::filter::TABLE;

/// The group of the changes of nftables.
const NFNLGRP_NFTABLES: u32 = 7;
/// The subsystem of nftables, the upper byte of a message's type.
const NFNL_SUBSYS_NFTABLES: u16 = 10;
/// The messages looked at, the lower byte.
const NEWTABLE: u16 = 0;
const NEWGEN: u16 = 15;
/// Those that take something away, with the name of the table in attribute
/// 1: a table, a chain, a rule.
const DELETES: [u16; 3] = [2, 5, 8];
const TABLE_NAME: u16 = 1;
/// `ENOBUFS`: messages were lost.
const ENOBUFS: i32 = 105;
/// Receive buffer (a large ruleset loaded anew: thousands of messages).
const RX_BUFFER: usize = 1024 * 1024;

/// What was heard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Heard {
    /// Another program took something out of the tables.
    Taken,
    /// Messages were lost, nobody knows what of: more changed at once than
    /// the buffer holds. That need not be the tables: a set of some thousand
    /// elements written anew does it, also the one of the strict breakout
    /// check ([`crate::fwcheck::strict`]).
    Lost,
}

/// What a transaction did so far to the tables named [`TABLE`], by family.
#[derive(Debug, Default)]
struct Transaction {
    taken: BTreeSet<u8>,
    made: BTreeSet<u8>,
}

impl Transaction {
    /// Takes one message (its type, and what follows the header). True at
    /// the end of a transaction that took something out of a table and did
    /// not make the table anew.
    fn message(&mut self, kind: u16, body: &[u8]) -> bool {
        if kind >> 8 != NFNL_SUBSYS_NFTABLES {
            return false;
        }
        let kind = kind & 0xff;
        if kind == NEWGEN {
            let done = std::mem::take(self);
            return !done.taken.is_subset(&done.made);
        }
        // `struct nfgenmsg`: the family first, 4 bytes in all.
        let (Some(family), Some(attrs)) = (body.first(), body.get(4..)) else {
            return false;
        };
        if (kind == NEWTABLE || DELETES.contains(&kind)) && names_table(attrs) {
            if kind == NEWTABLE {
                self.made.insert(*family);
            } else {
                self.taken.insert(*family);
            }
        }
        false
    }

    /// The messages in one datagram; true as [`Self::message`].
    fn datagram(&mut self, mut got: &[u8]) -> bool {
        let mut out = false;
        while let Some(header) = got.get(..16) {
            let len = u32::from_ne_bytes([header[0], header[1], header[2], header[3]]);
            let len = usize::try_from(len).unwrap_or(usize::MAX);
            let Some(body) = got.get(16..len) else {
                break;
            };
            out |= self.message(u16::from_ne_bytes([header[4], header[5]]), body);
            got = got.get(len.next_multiple_of(4)..).unwrap_or_default();
        }
        out
    }
}

/// True if the attributes name the table [`TABLE`].
fn names_table(mut attrs: &[u8]) -> bool {
    while let Some(head) = attrs.get(..4) {
        let len = usize::from(u16::from_ne_bytes([head[0], head[1]]));
        let kind = u16::from_ne_bytes([head[2], head[3]]) & 0x3fff;
        let Some(value) = attrs.get(4..len) else {
            return false;
        };
        if kind == TABLE_NAME {
            return value.strip_suffix(&[0]).unwrap_or(value) == TABLE.as_bytes();
        }
        attrs = attrs.get(len.next_multiple_of(4)..).unwrap_or_default();
    }
    false
}

/// Calls `heard` whenever another program took something out of the tables,
/// and where messages were lost. Ends only with an error.
pub async fn watch(heard: impl Fn(Heard)) -> SysResult<()> {
    let what = "watch the changes of nftables";
    let err = |e: std::io::Error| SysError::new(what, e);
    let mut socket = TokioSocket::new(NETLINK_NETFILTER).map_err(err)?;
    socket.socket_mut().bind_auto().map_err(err)?;
    if let Err(e) = socket.socket_mut().set_rx_buf_sz(RX_BUFFER) {
        tracing::debug!("cannot enlarge the buffer of the nftables watch: {e}");
    }
    socket
        .socket_mut()
        .add_membership(NFNLGRP_NFTABLES)
        .map_err(err)?;
    // (What went before the group was joined.)
    heard(Heard::Lost);
    let mut transaction = Transaction::default();
    loop {
        match socket.recv_from_full().await {
            Ok((got, _)) => {
                if transaction.datagram(&got) {
                    heard(Heard::Taken);
                }
            }
            Err(e) if e.raw_os_error() == Some(ENOBUFS) => {
                transaction = Transaction::default();
                heard(Heard::Lost);
            }
            Err(e) => return Err(err(e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NETDEV: u8 = 5;

    /// A message as the kernel sends it.
    fn message(kind: u16, family: u8, table: &str) -> Vec<u8> {
        let mut name = table.as_bytes().to_vec();
        name.push(0);
        let mut body = vec![family, 0, 0, 0];
        // Another attribute before it.
        body.extend([8u8, 0, 9, 0, 1, 2, 3, 4]);
        body.extend(u16::try_from(4 + name.len()).unwrap().to_ne_bytes());
        body.extend(TABLE_NAME.to_ne_bytes());
        body.extend(&name);
        body.resize(body.len().next_multiple_of(4), 0);
        let mut out = u32::try_from(16 + body.len())
            .unwrap()
            .to_ne_bytes()
            .to_vec();
        out.extend(((NFNL_SUBSYS_NFTABLES << 8) | kind).to_ne_bytes());
        out.extend([0; 10]);
        out.extend(body);
        out
    }

    fn heard(messages: &[(u16, u8, &str)]) -> bool {
        let mut transaction = Transaction::default();
        let all: Vec<u8> = messages
            .iter()
            .flat_map(|(kind, family, table)| message(*kind, *family, table))
            .collect();
        transaction.datagram(&all)
    }

    #[test]
    fn a_flush_is_heard_and_wanderlans_own_script_is_not() {
        let end = (NEWGEN, 0, "");
        // `nft flush ruleset`.
        assert!(heard(&[(2, 2, "nat"), (2, NETDEV, TABLE), end]));
        // A chain or a rule taken out by hand.
        assert!(heard(&[(5, NETDEV, TABLE), end]));
        assert!(heard(&[(8, 1, TABLE), end]));
        // Its own: deleted and made anew in one go.
        assert!(!heard(&[
            (2, NETDEV, TABLE),
            (2, 1, TABLE),
            (NEWTABLE, NETDEV, TABLE),
            (NEWTABLE, 1, TABLE),
            end
        ]));
        // Only one of the two is back.
        assert!(heard(&[
            (2, NETDEV, TABLE),
            (2, 1, TABLE),
            (NEWTABLE, 1, TABLE),
            end
        ]));
        // Other tables, and a transaction that has not ended.
        assert!(!heard(&[(2, 1, "firewalld"), end]));
        assert!(!heard(&[(2, 1, TABLE)]));
    }

    #[test]
    fn a_broken_datagram_is_no_panic() {
        let whole = message(2, NETDEV, TABLE);
        for len in 0..whole.len() {
            let mut transaction = Transaction::default();
            assert!(!transaction.datagram(&whole[..len]));
        }
        let mut transaction = Transaction::default();
        assert!(!transaction.datagram(&[0; 64]));
    }
}
