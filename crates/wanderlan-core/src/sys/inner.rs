//! The headers of the packets inside WireGuard: which bits belong to whom.
//!
//! Several blocks of the programs on the WireGuard devices
//! ([`super::hookgen`]) use fields there that the kernel does not need between
//! two boxes. Each was made for itself, so the table here is the one place that
//! says who has what. **Who wants a bit for something new looks it up here and
//! enters it here**, in the table and in [`FIELDS`], whose test refuses a bit
//! with two owners. (The numbers of the rounds once were in the DSCP, where the
//! packets of the legs without their option have data: subflows were reset.)
//!
//! # The kinds of packets
//!
//! | Kind | What | Told by |
//! |---|---|---|
//! | plain | everything else: VXLAN (UDP), one compressed without the table ([`super::compress`], protocol 253) or by it ([`super::ctable`], 254), the packets of the legs with their option, the daemons' messages | |
//! | bundle | pieces of frames ([`super::bundle`]) | protocol 254, version 1 in byte 20 |
//! | short data | of a leg, without its option ([`super::headers`]) | source from 248.0.0.0/5, TCP |
//! | short ACK | of a leg ([`super::headers`]) | source from 248.0.0.0/5, protocol 252 |
//!
//! # Who has which bits
//!
//! Bytes from the start of the IP header (20 bytes without options), bits from
//! the highest. "IP" is what the sender's kernel wrote, for the receiver's.
//!
//! | Field | plain | bundle | short data | short ACK |
//! |---|---|---|---|---|
//! | DSCP (byte 1, 6 bits) | the packet's own | that of the frame | `x` (4), PSH, DATA_FIN | token (3), 0 |
//! | ECN (byte 1, 2 bits) | the packet's own: WireGuard copies it out, and CE back in | as plain | as plain | as plain |
//! | length (2, 3) | IP | IP | IP | IP |
//! | ID (4, 5) | **round (5)**, 0, the kernel's (10) | the bundle's number | token (3), layout, `y` (6), GSO's count (6) | sequence number |
//! | flags, fragment (6, 7) | IP | IP | IP (DF) | sequence number |
//! | TTL (8) | IP | IP | `x` | version, direction, lane |
//! | protocol (9) | IP, 253, 254 | 254 | IP | 252 |
//! | checksum (10, 11) | IP | IP | IP | the window |
//! | source (12 to 15) | the box | the box | index (12), `delta` (20) | index (12), data ACK (20) |
//! | destination (16 to 19) | the box | the box | index (12), `x` (20) | index (12), 0, data ACK (12) |
//! | bytes 20, 21 | of the protocol | version and what it was (4), 0 (4); epoch | direction, lane, `delta` (8), **round (5)** | 0 (11), **round (5)** |
//! | bytes 22, 23 | of the protocol | **round (5)**, length of the rest (11) | port | port |
//! | byte 32 | of the protocol | a piece | length of the header (4), `delta` (4) | data ACK or SACK |
//! | urgent pointer (38, 39) | of a leg with its option: the stamp | a piece | the check | SACK |
//!
//! Besides them: a packet by the table has its kind byte at 20 (one bit of it
//! is free), a VXLAN packet the numbers of the lanes' order in the reserved
//! bytes of its VXLAN header ([`super::lanes::reseq`]), and the header of
//! WireGuard outside the lane in a reserved byte ([`super::lanes`]).
//!
//! # The round
//!
//! The send limit numbers what it sends and the other box counts it by that
//! ([`super::limit`]). The number has a place in every kind of packet where
//! nothing else is, so nothing is put back when it comes in: the DSCP and the
//! ECN of every packet arrive as they left.
//!
//! * The ID of a plain packet says nothing once the packet is no fragment (RFC
//!   6864) but to GRO, which merges packets whose IDs go on by one. GSO gives
//!   the segments of a block IDs that go on from the one here: the bit below
//!   the number is cleared for what that carries over. A fragment keeps its ID
//!   and has no number.
//! * The rest in a bundle is shorter than 2048 bytes.
//! * The packets of the legs have five bits that their format leaves.
//!
//! # Through the programs twice
//!
//! Outgoing a number is written last, when the packet leaves for good.
//! Incoming a packet is counted first of all; one that a program then hands to
//! a device of the network again (from a lane to the network's device, the
//! second frame a bundle completes) says that it was counted in `tc_index`
//! ([`super::limit::COUNTED`]), which nothing of the kernel reads there and
//! WireGuard clears.

/// Where a kind of packet has the number of its round: the byte, from the start
/// of the IP header, and how far up in it the lowest bit of the number is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Place {
    pub byte: i16,
    pub up: i32,
}

/// The bits of the number.
pub(super) const ROUND_BITS: i32 = 5;

impl Place {
    /// The bits of its byte that are not the number's, and stay.
    pub const fn rest(self) -> i32 {
        0xff & !(((1 << ROUND_BITS) - 1) << self.up)
    }
}

/// In the ID of a plain packet.
pub(super) const PLAIN: Place = Place { byte: 4, up: 3 };
/// The bit of that byte that takes what GSO counts over.
pub(super) const PLAIN_CARRY: i32 = 4;
/// Over the length of the rest of a bundle.
pub(super) const BUNDLE: Place = Place { byte: 22, up: 3 };
/// The bits of that length.
pub(super) const BUNDLE_REST: i32 = 0x7ff;
/// In the source port of a packet of a leg without its option, and where a
/// short ACK has nothing.
pub(super) const SHORT: Place = Place { byte: 21, up: 0 };
/// The bytes one has to read to find it in any packet.
pub(super) const READ: i32 = 24;

#[cfg(test)]
mod tests;
