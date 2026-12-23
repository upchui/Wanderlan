//! Hears when another program takes something out of wanderlan's tables of
//! nftables (`nft flush ruleset`, a restart of `nftables.service`): until
//! they are back, packets from outside reach the inner VXLAN ports without
//! encryption, the VLANs of the box interfaces reach everything on the box
//! and a breakout masquerades nothing, so the daemon does not wait for its
//! next look.
//!
//! The kernel tells every change of nftables to the group
//! `NFNLGRP_NFTABLES`, one transaction after the other, each ended by
//! `NFT_MSG_NEWGEN`, which names the program. What this process changes
//! itself is none of it: a transaction of one of its runs of `nft`
//! ([`nft_ip::is_own_run`]), or one that deletes a table and makes it anew.

use std::collections::BTreeSet;

use rtnetlink::sys::protocols::NETLINK_NETFILTER;
use rtnetlink::sys::{AsyncSocket as _, AsyncSocketExt as _, TokioSocket};

use super::{SysError, SysResult, breakout, nft_ip};

/// The tables of wanderlan, whatever their family. (Not the ones it only
/// tries something with, which it deletes itself.)
pub const TABLES: [&str; 6] = [
    nft_ip::TABLE,
    breakout::TABLE,
    breakout::UPNP_TABLE,
    crate::fwcheck::TABLE,
    crate::fwcheck::strict::TABLE,
    crate::boxif::filter::TABLE,
];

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
/// Attributes of `NFT_MSG_NEWGEN`: the process (in the first PID
/// namespace) and its name.
const GEN_PROC_PID: u16 = 2;
const GEN_PROC_NAME: u16 = 3;
/// `ENOBUFS`: messages were lost.
const ENOBUFS: i32 = 105;
/// Receive buffer (a large ruleset loaded anew: thousands of messages).
const RX_BUFFER: usize = 1024 * 1024;

/// What was heard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Heard {
    /// Another program took something out of the tables.
    Taken(Taken),
    /// Messages were lost, nobody knows what of: more changed at once than
    /// the buffer holds. That need not be the tables: a set of some thousand
    /// elements written anew does it, also the one of the strict breakout
    /// check ([`crate::fwcheck::strict`]).
    Lost,
}

/// What another program took something out of, and its name (`None` from a
/// kernel that does not say).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Taken {
    pub tables: BTreeSet<&'static str>,
    pub by: Option<String>,
}

/// What a transaction did so far to the tables of [`TABLES`], by family.
#[derive(Debug, Default)]
struct Transaction {
    taken: BTreeSet<(u8, &'static str)>,
    made: BTreeSet<(u8, &'static str)>,
}

impl Transaction {
    /// Takes one message (its type, the port of who changed something, and
    /// what follows the header). What was taken, at the end of a transaction
    /// that took something out of a table, did not make the table anew, and
    /// is not `own` (asked with the port of its socket and with its process,
    /// which are the same where both are in one PID namespace).
    fn message(
        &mut self,
        kind: u16,
        port: u32,
        body: &[u8],
        own: &impl Fn(u32) -> bool,
    ) -> Option<Taken> {
        if kind >> 8 != NFNL_SUBSYS_NFTABLES {
            return None;
        }
        // `struct nfgenmsg`: the family first, 4 bytes in all.
        let (family, attrs) = (body.first(), body.get(4..).unwrap_or_default());
        let kind = kind & 0xff;
        if kind == NEWGEN {
            let done = std::mem::take(self);
            let tables: BTreeSet<&str> = done.taken.difference(&done.made).map(|t| t.1).collect();
            let pid = attribute(attrs, GEN_PROC_PID)
                .and_then(|v| Some(u32::from_be_bytes(v.try_into().ok()?)));
            if tables.is_empty() || own(port) || pid.is_some_and(own) {
                return None;
            }
            let by = attribute(attrs, GEN_PROC_NAME).map(text);
            return Some(Taken { tables, by });
        }
        let table = attribute(attrs, TABLE_NAME)
            .and_then(|name| TABLES.into_iter().find(|t| t.as_bytes() == unended(name)));
        if let (Some(family), Some(table)) = (family, table) {
            if kind == NEWTABLE {
                self.made.insert((*family, table));
            } else if DELETES.contains(&kind) {
                self.taken.insert((*family, table));
            }
        }
        None
    }

    /// The messages in one datagram; each [`Taken`] as [`Self::message`].
    fn datagram(&mut self, mut got: &[u8], own: &impl Fn(u32) -> bool) -> Vec<Taken> {
        let mut out = Vec::new();
        while let Some(header) = got.get(..16) {
            let word = |at: usize| {
                let bytes = header.get(at..at + 4).and_then(|b| b.try_into().ok());
                u32::from_ne_bytes(bytes.unwrap_or_default())
            };
            let len = usize::try_from(word(0)).unwrap_or(usize::MAX);
            let Some(body) = got.get(16..len) else {
                break;
            };
            let kind = u16::from_ne_bytes([header[4], header[5]]);
            out.extend(self.message(kind, word(12), body, own));
            got = got.get(len.next_multiple_of(4)..).unwrap_or_default();
        }
        out
    }
}

/// The value of the first attribute `kind`.
fn attribute(mut attrs: &[u8], kind: u16) -> Option<&[u8]> {
    while let Some(head) = attrs.get(..4) {
        let len = usize::from(u16::from_ne_bytes([head[0], head[1]]));
        let value = attrs.get(4..len)?;
        if u16::from_ne_bytes([head[2], head[3]]) & 0x3fff == kind {
            return Some(value);
        }
        attrs = attrs.get(len.next_multiple_of(4)..).unwrap_or_default();
    }
    None
}

/// A string of an attribute without the zero at its end.
fn unended(value: &[u8]) -> &[u8] {
    value.strip_suffix(&[0]).unwrap_or(value)
}

/// The name of a program for the log: any process gives itself one.
fn text(value: &[u8]) -> String {
    String::from_utf8_lossy(unended(value))
        .chars()
        .map(|c| if c.is_ascii_graphic() { c } else { '?' })
        .collect()
}

/// Calls `heard` whenever another program took something out of the tables,
/// and where messages were lost (what was read of the tables before is old
/// then: [`nft_ip::forget`]). The first call says that the watch runs, as
/// [`Heard::Lost`]: nobody heard what went before. Ends only with an error.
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
    let tell = |what: Heard| {
        nft_ip::forget(match &what {
            Heard::Taken(taken) => Some(&taken.tables),
            Heard::Lost => None,
        });
        heard(what);
    };
    tell(Heard::Lost);
    let mut transaction = Transaction::default();
    loop {
        match socket.recv_from_full().await {
            Ok((got, _)) => {
                for taken in transaction.datagram(&got, &nft_ip::is_own_run) {
                    tell(Heard::Taken(taken));
                }
            }
            Err(e) if e.raw_os_error() == Some(ENOBUFS) => {
                transaction = Transaction::default();
                tell(Heard::Lost);
            }
            Err(e) => return Err(err(e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const INET: u8 = 1;
    const IP: u8 = 2;
    const NETDEV: u8 = 5;
    const BOX: &str = crate::boxif::filter::TABLE;
    /// Another program, and a run of `nft` of this process.
    const THEIRS: u32 = 4000;
    const OURS: u32 = 5000;

    fn attr(kind: u16, value: &[u8]) -> Vec<u8> {
        let mut out = u16::try_from(4 + value.len())
            .unwrap()
            .to_ne_bytes()
            .to_vec();
        out.extend(kind.to_ne_bytes());
        out.extend(value);
        out.resize(out.len().next_multiple_of(4), 0);
        out
    }

    /// A message as the kernel sends it.
    fn message(kind: u16, port: u32, family: u8, attrs: &[Vec<u8>]) -> Vec<u8> {
        let mut body = vec![family, 0, 0, 0];
        body.extend(attrs.concat());
        let mut out = u32::try_from(16 + body.len())
            .unwrap()
            .to_ne_bytes()
            .to_vec();
        out.extend(((NFNL_SUBSYS_NFTABLES << 8) | kind).to_ne_bytes());
        out.extend([0; 6]);
        out.extend(port.to_ne_bytes());
        out.extend(body);
        out
    }

    fn of_table(kind: u16, port: u32, family: u8, table: &str) -> Vec<u8> {
        let name = [table.as_bytes(), &[0]].concat();
        // (Another attribute before it.)
        message(
            kind,
            port,
            family,
            &[attr(9, &[1, 2, 3, 4]), attr(TABLE_NAME, &name)],
        )
    }

    /// The end of a transaction of the process `pid`.
    fn end(port: u32, pid: u32) -> Vec<u8> {
        message(
            NEWGEN,
            port,
            0,
            &[
                attr(1, &7u32.to_be_bytes()),
                attr(GEN_PROC_PID, &pid.to_be_bytes()),
                attr(GEN_PROC_NAME, b"nft\0"),
            ],
        )
    }

    fn heard(port: u32, pid: u32, messages: &[(u16, u8, &str)]) -> Vec<Taken> {
        let mut all: Vec<u8> = messages
            .iter()
            .flat_map(|(kind, family, table)| of_table(*kind, port, *family, table))
            .collect();
        all.extend(end(port, pid));
        Transaction::default().datagram(&all, &|p| p == OURS)
    }

    fn tables(messages: &[(u16, u8, &str)]) -> Vec<&'static str> {
        heard(THEIRS, THEIRS, messages)
            .into_iter()
            .flat_map(|t| t.tables)
            .collect()
    }

    #[test]
    fn a_flush_is_heard_with_the_tables_and_the_program() {
        // `nft flush ruleset`: every table of wanderlan counts.
        let all: Vec<(u16, u8, &str)> = [(2, IP, "nat")]
            .into_iter()
            .chain(TABLES.map(|t| (2, INET, t)))
            .collect();
        assert_eq!(
            heard(THEIRS, THEIRS, &all),
            [Taken {
                tables: TABLES.into(),
                by: Some("nft".into())
            }]
        );
        // A chain or a rule taken out by hand.
        assert_eq!(tables(&[(5, NETDEV, BOX)]), [BOX]);
        assert_eq!(tables(&[(8, IP, nft_ip::TABLE)]), [nft_ip::TABLE]);
        // Other tables, also one whose name only begins like wanderlan's.
        assert!(tables(&[(2, INET, "firewalld"), (2, IP, "wanderlan2")]).is_empty());
    }

    #[test]
    fn a_table_made_anew_at_once_is_not_taken() {
        assert!(
            tables(&[
                (2, NETDEV, BOX),
                (2, INET, BOX),
                (NEWTABLE, NETDEV, BOX),
                (NEWTABLE, INET, BOX),
            ])
            .is_empty()
        );
        // Only one of the two is back.
        assert_eq!(
            tables(&[(2, NETDEV, BOX), (2, INET, BOX), (NEWTABLE, INET, BOX)]),
            [BOX]
        );
    }

    #[test]
    fn what_this_process_takes_away_is_its_own() {
        // Known by the port of the socket, or (a port another socket had) by
        // the process.
        let flushed = [(8, IP, nft_ip::TABLE)];
        assert!(heard(OURS, 1, &flushed).is_empty());
        assert!(heard(1, OURS, &flushed).is_empty());
        // The transaction after it counts of its own.
        let both = [
            of_table(8, OURS, IP, nft_ip::TABLE),
            end(OURS, OURS),
            of_table(2, THEIRS, IP, nft_ip::TABLE),
            end(THEIRS, THEIRS),
        ];
        let mut transaction = Transaction::default();
        let mut taken = Vec::new();
        // (Each in a datagram of its own.)
        for datagram in &both {
            taken.extend(transaction.datagram(datagram, &|p| p == OURS));
        }
        assert_eq!(taken.len(), 1);
    }

    #[test]
    fn the_name_of_a_program_shows_no_control_characters() {
        assert_eq!(text(b"evil\x1b[2J \n\0"), "evil?[2J??");
        assert_eq!(text(&[0xff, b'a', 0]), "?a");
    }

    #[test]
    fn a_broken_datagram_is_no_panic() {
        for whole in [of_table(2, 1, NETDEV, BOX), end(1, 1)] {
            for len in 0..whole.len() {
                let mut transaction = Transaction::default();
                assert!(transaction.datagram(&whole[..len], &|_| false).is_empty());
            }
        }
        let mut transaction = Transaction::default();
        assert!(transaction.datagram(&[0; 64], &|_| false).is_empty());
        assert!(attribute(&[3, 0, 1, 0], 1).is_none());
    }
}
