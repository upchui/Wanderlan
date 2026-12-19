//! The queue of the kernel (NFQUEUE) in which the new connections of a
//! strict breakout wait (see [`crate::fwcheck::strict`]).
//!
//! The kernel keeps each packet, whole, and tells the owner of the queue
//! its number and its first bytes; the owner gives a verdict per number.
//! Whatever goes wrong drops a packet, never lets it through: nobody owns
//! the queue, it is full, the message about a packet finds no room, or the
//! socket closes (also when the daemon is killed). The flag that would let
//! packets pass then (`NFQA_CFG_F_FAIL_OPEN`) is never set.
//!
//! A verdict lets no packet through by itself either: it sends the packet
//! through the chain that queued it once more (`NF_REPEAT`), with a mark
//! ([`Verdict`]) the rules there go by.

use std::io;
use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::time::Duration;

use super::fwcheck::{
    NLM_F_ACK, NLM_F_REQUEST, acknowledged, attr, attrs, header, hwaddr, messages, open, recv, send,
};
use crate::fwcheck::strict::{FOLLOWS, REFUSED, RELEASED};

/// The subsystem of NFQUEUE in nfnetlink, and its messages.
const NFNL_SUBSYS_QUEUE: u16 = 3;
const NFQNL_MSG_PACKET: u16 = NFNL_SUBSYS_QUEUE << 8;
const NFQNL_MSG_VERDICT: u16 = NFNL_SUBSYS_QUEUE << 8 | 1;
const NFQNL_MSG_CONFIG: u16 = NFNL_SUBSYS_QUEUE << 8 | 2;
// Attributes of a configuration,
const NFQA_CFG_CMD: u16 = 1;
const NFQA_CFG_PARAMS: u16 = 2;
const NFQA_CFG_QUEUE_MAXLEN: u16 = 3;
const NFQA_CFG_MASK: u16 = 4;
const NFQA_CFG_FLAGS: u16 = 5;
const NFQNL_CFG_CMD_BIND: u8 = 1;
const NFQNL_COPY_PACKET: u8 = 2;
/// Large packets (segmentation offload) come whole: without it the kernel
/// splits them and queues the parts.
const NFQA_CFG_F_GSO: u32 = 1 << 2;
// of a packet and of a verdict.
const NFQA_PACKET_HDR: u16 = 1;
const NFQA_VERDICT_HDR: u16 = 2;
const NFQA_MARK: u16 = 3;
const NFQA_IFINDEX_INDEV: u16 = 5;
const NFQA_HWADDR: u16 = 9;
const NFQA_PAYLOAD: u16 = 10;
const NFQA_CAP_LEN: u16 = 13;
const NF_DROP: u32 = 0;
const NF_REPEAT: u32 = 4;

/// A packet that waits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    /// Its number in the queue.
    pub id: u32,
    /// The interface it came in on.
    pub indev: u32,
    /// Its source MAC address.
    pub hwaddr: Option<[u8; 6]>,
    /// Its first bytes, from the IP header on.
    pub packet: Vec<u8>,
    /// Its whole length.
    pub len: usize,
}

/// What becomes of a packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Its connection passes.
    Release,
    /// So does this further datagram of a connection whose first one was
    /// released before it.
    Follow,
    /// It is refused: its sender gets a reset or an ICMP message.
    Refuse,
    /// It goes without an answer.
    Drop,
}

/// The queue, for the one who reads it. With it and the last [`Judge`] the
/// socket closes, and what still waits is dropped.
#[derive(Debug)]
pub struct Queue {
    fd: Arc<OwnedFd>,
    buf: Vec<u8>,
    /// Packets that came in between the acknowledgements of the setup.
    early: Vec<Held>,
}

/// The same socket, for the one who gives the verdicts.
#[derive(Debug, Clone)]
pub struct Judge {
    fd: Arc<OwnedFd>,
    queue: u16,
}

impl Queue {
    /// Takes the queue `queue` with room for `max` packets, of each the
    /// first `snaplen` bytes. `wait`: how long [`Queue::receive`] waits.
    /// [`taken`] tells the error where another owns it.
    pub fn bind(queue: u16, snaplen: u32, max: u32, wait: Duration) -> io::Result<Self> {
        let mut this = Self {
            fd: Arc::new(open(wait)?),
            buf: vec![0u8; 1 << 16],
            early: Vec::new(),
        };
        // First the queue as it is to be; until the second message says
        // what to copy the kernel drops what comes.
        let flags = NFQA_CFG_F_GSO.to_be_bytes();
        this.config(
            queue,
            &[
                attr(NFQA_CFG_CMD, &[NFQNL_CFG_CMD_BIND, 0, 0, 0]),
                attr(NFQA_CFG_QUEUE_MAXLEN, &max.to_be_bytes()),
                attr(NFQA_CFG_MASK, &flags),
                attr(NFQA_CFG_FLAGS, &flags),
            ]
            .concat(),
        )?;
        let mut params = snaplen.to_be_bytes().to_vec();
        params.push(NFQNL_COPY_PACKET);
        this.config(queue, &attr(NFQA_CFG_PARAMS, &params))?;
        Ok(this)
    }

    /// Who gives the verdicts on the packets of this queue.
    pub fn judge(&self, queue: u16) -> Judge {
        Judge {
            fd: self.fd.clone(),
            queue,
        }
    }

    /// Sends a configuration and waits for its acknowledgement.
    fn config(&mut self, queue: u16, attrs: &[u8]) -> io::Result<()> {
        let flags = NLM_F_REQUEST | NLM_F_ACK;
        send(&self.fd, &message(NFQNL_MSG_CONFIG, flags, queue, attrs))?;
        loop {
            let n = recv(&self.fd, &mut self.buf)?;
            let got = &self.buf[..n];
            self.early.extend(parse_packets(got));
            if let Some(done) = acknowledged(got) {
                return done;
            }
        }
    }

    /// The packets that came, waiting at most as long as [`Queue::bind`]
    /// said: empty after that. `ENOBUFS`: the kernel had no room for the
    /// message about a packet and dropped it; the queue goes on.
    pub fn receive(&mut self) -> io::Result<Vec<Held>> {
        if !self.early.is_empty() {
            return Ok(std::mem::take(&mut self.early));
        }
        match recv(&self.fd, &mut self.buf) {
            // (Also the error of a verdict on a packet that was gone.)
            Ok(n) => Ok(parse_packets(&self.buf[..n])),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) =>
            {
                Ok(Vec::new())
            }
            Err(e) => Err(e),
        }
    }
}

impl Judge {
    /// The verdict on packet `id`. One that is gone meanwhile (its
    /// interface went, the rules were written anew) is no error here.
    pub fn give(&self, id: u32, verdict: Verdict) -> io::Result<()> {
        send(&self.fd, &verdict_message(self.queue, id, verdict))
    }
}

/// True for the error of [`Queue::bind`] where another process owns the
/// queue.
pub fn taken(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(libc::EBUSY | libc::EPERM))
}

fn verdict_message(queue: u16, id: u32, verdict: Verdict) -> Vec<u8> {
    let (what, mark) = match verdict {
        Verdict::Release => (NF_REPEAT, Some(RELEASED)),
        Verdict::Follow => (NF_REPEAT, Some(FOLLOWS)),
        Verdict::Refuse => (NF_REPEAT, Some(REFUSED)),
        Verdict::Drop => (NF_DROP, None),
    };
    let mut head = what.to_be_bytes().to_vec();
    head.extend_from_slice(&id.to_be_bytes());
    let mut attrs = attr(NFQA_VERDICT_HDR, &head);
    if let Some(mark) = mark {
        attrs.extend(attr(NFQA_MARK, &mark.to_be_bytes()));
    }
    message(NFQNL_MSG_VERDICT, NLM_F_REQUEST, queue, &attrs)
}

/// A message about `queue` (the resource of its nfgenmsg).
fn message(kind: u16, flags: u16, queue: u16, attrs: &[u8]) -> Vec<u8> {
    let mut m = header(kind, flags, attrs.len());
    m.extend_from_slice(&queue.to_be_bytes());
    m.extend_from_slice(attrs);
    m
}

/// The packets in what one receive got.
fn parse_packets(got: &[u8]) -> Vec<Held> {
    let number = |v: &[u8]| <[u8; 4]>::try_from(v).ok().map(u32::from_be_bytes);
    messages(got)
        .into_iter()
        .filter(|(kind, _)| *kind == NFQNL_MSG_PACKET)
        .filter_map(|(_, message)| {
            let a = attrs(message.get(20..)?);
            let find = |k: u16| a.iter().find(|(t, _)| *t == k).map(|(_, v)| *v);
            let packet = find(NFQA_PAYLOAD).unwrap_or_default().to_vec();
            Some(Held {
                id: number(find(NFQA_PACKET_HDR)?.get(..4)?)?,
                indev: find(NFQA_IFINDEX_INDEV).and_then(number).unwrap_or(0),
                hwaddr: find(NFQA_HWADDR).and_then(hwaddr),
                // (The whole length comes only where it is not all here.)
                len: find(NFQA_CAP_LEN)
                    .and_then(number)
                    .and_then(|n| usize::try_from(n).ok())
                    .unwrap_or(packet.len()),
                packet,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_packet_is_read_with_its_number_and_its_whole_length() {
        let mut hw = 6u16.to_be_bytes().to_vec();
        hw.extend_from_slice(&[0, 0, 2, 0, 0, 0, 0, 5, 0, 0]);
        let mut attributes = [
            // Number, protocol, hook.
            attr(NFQA_PACKET_HDR, &[0, 0, 1, 2, 8, 0, 2]),
            attr(NFQA_IFINDEX_INDEV, &7u32.to_be_bytes()),
            attr(NFQA_HWADDR, &hw),
            attr(NFQA_PAYLOAD, &[0x45, 0, 0, 1]),
        ]
        .concat();
        let one = message(NFQNL_MSG_PACKET, 0, 0x5748, &attributes);
        attributes.extend(attr(NFQA_CAP_LEN, &1400u32.to_be_bytes()));
        let two = message(NFQNL_MSG_PACKET, 0, 0x5748, &attributes);
        // An error about an earlier verdict in between is none of them.
        let gone = [
            &36u32.to_ne_bytes()[..],
            &2u16.to_ne_bytes(),
            &[0; 10],
            &(-libc::ENOENT).to_ne_bytes(),
            &[0; 16],
        ]
        .concat();
        let held = parse_packets(&[one, gone, two].concat());
        let expected = Held {
            id: 0x102,
            indev: 7,
            hwaddr: Some([2, 0, 0, 0, 0, 5]),
            packet: vec![0x45, 0, 0, 1],
            len: 4,
        };
        assert_eq!(held.len(), 2);
        assert_eq!(held[0], expected);
        assert_eq!(held[1].len, 1400);
    }

    /// A verdict never accepts by itself: the packet goes through the
    /// rules again, which know it by its mark.
    #[test]
    fn a_verdict_sends_the_packet_through_the_rules_again() {
        let parts = |verdict| {
            let m = verdict_message(0x5748, 0x102, verdict);
            assert_eq!(&m[4..6], &(0x0301u16).to_ne_bytes());
            assert_eq!(&m[18..20], &0x5748u16.to_be_bytes());
            let a = attrs(&m[20..]);
            let head = a.iter().find(|(k, _)| *k == NFQA_VERDICT_HDR).unwrap().1;
            assert_eq!(&head[4..], &0x102u32.to_be_bytes());
            let mark = a
                .iter()
                .find(|(k, _)| *k == NFQA_MARK)
                .map(|(_, v)| v.to_vec());
            (head[..4].to_vec(), mark)
        };
        let repeat = 4u32.to_be_bytes().to_vec();
        assert_eq!(
            parts(Verdict::Release),
            (repeat.clone(), Some(RELEASED.to_be_bytes().to_vec()))
        );
        assert_eq!(
            parts(Verdict::Follow),
            (repeat.clone(), Some(FOLLOWS.to_be_bytes().to_vec()))
        );
        assert_eq!(
            parts(Verdict::Refuse),
            (repeat, Some(REFUSED.to_be_bytes().to_vec()))
        );
        assert_eq!(parts(Verdict::Drop), (vec![0; 4], None));
    }
}
