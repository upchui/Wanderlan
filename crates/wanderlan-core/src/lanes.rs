//! WireGuard lanes: more WireGuard flows for one encrypted tunnel.
//!
//! A router on the way may spread UDP flows by their addresses and ports
//! (their 5-tuple) over paths with different room and delay. An encrypted
//! tunnel is one WireGuard flow, so it gets the room of one path. A *lane*
//! is one more WireGuard device of the network (`wlg<tag>1` to
//! `wlg<tag>15`, [`crate::topology::lane_name`]) with a peer for each tunnel
//! that has that many lanes: the same keys but a preshared key of its own
//! ([`lane_psk`]), its own socket on the box
//! ([`crate::config::lane_port_for`]) and, on the wire, a source port
//! of its own at the lane client ([`Role`]): another 5-tuple, maybe another
//! path. Lane 0 is the network's device `wlg<tag>` as it is.
//!
//! How many lanes a tunnel has is set per tunnel, at either end
//! (`[tunnels."<id>"] lanes` in `local.toml`); the ends agree over their
//! encrypted control probes, which carry an offer per tunnel
//! ([`LaneOffer`], [`crate::mtu::wire::lane_flags`]): an end that set
//! nothing for the tunnel follows the other, both set: the smaller, set
//! at neither end: as many as both can where both run the lane relay on
//! the tunnel ([`LaneOffer::relay`]; [`LANES_REST`] where nothing keeps them
//! from it), else one; a peer that says nothing (a version before lanes,
//! or before the relay bit, which ignores it): one lane ([`agreed`]).
//! Nothing of it is synced.
//!
//! An offer has room for [`LANES_OLD`] lanes. Two boxes that both read
//! *lane notes* ([`LaneNote`], a message between the daemons, sealed as the
//! probes are) tell each other there what they can beyond that, and
//! [`there`] takes the place of [`agreed`]. Which of the lanes that are
//! there carry what a box sends, each box decides for itself: the numbers of
//! the two directions may differ.
//!
//! This module holds what both ends compute alike: the offer, the note, the
//! agreement, the role of each end and the preshared key of each lane.

use hkdf::Hkdf;
use sha2::Sha256;

use crate::identity::{KEY_LEN, SiteId, WgSecret};
use crate::topology::TunnelKind;

/// The most lanes of a tunnel (lane 0 included): the mark of a lane's
/// packets has 4 bits for it ([`crate::sys::lanes::MARK`]).
pub const LANES_MAX: u8 = 16;

/// The most lanes an offer in the flags of a probe says
/// ([`crate::mtu::wire::lane_flags`]), and so the most with a peer that
/// says no more than that (every version that had 4 at most).
pub const LANES_OLD: u8 = 4;

/// The most lanes each of `tunnels` encrypted tunnels of a network may have on
/// a box: the program that steers the flows ([`crate::sys::lanes`]) has code
/// for every lane of every tunnel, and the kernel's verifier follows a million
/// instructions at most. A program with more is not loaded at all, and no
/// tunnel has lanes then.
///
/// The same program carries what else the tunnels do on their way out (the
/// compression, the short headers, the bundling, the send limits). With all
/// of it Linux 6.12 takes 67 tunnels with 16 lanes, 102 with 8, 118
/// with 4 and 126 with 2, and on arm64 Linux 6.18 and 7.0 take no more. On
/// x86_64 Linux 6.18, 7.0 and 7.3 take more than the numbers here. With
/// more than four lanes there is room for all of it; with four and less the
/// daemon leaves out the rest, one after the other, until the kernel takes the
/// program, before it goes without lanes ([`crate::datapath::hooks`]). (Fewer
/// lanes are no way around that: with none at all Linux 6.12 takes the rest of
/// 130 tunnels.)
///
/// (A jump reaches over 32,767 instructions, those the kernel adds while it
/// loads the program included. That is no limit here: a jump that has further
/// to go takes steps on the way, [`crate::sys::hookgen`].)
pub const fn most_for(tunnels: usize) -> u8 {
    match tunnels {
        0..=50 => LANES_MAX,
        51..=85 => 8,
        86..=140 => 4,
        141..=190 => 2,
        _ => 1,
    }
}

/// The largest numbers of tunnels of [`most_for`] for each number of lanes.
#[cfg(test)]
pub(crate) const MOST_TUNNELS: [usize; 4] = [50, 85, 140, 190];

/// The lanes of a tunnel where nothing is set at either end and both boxes
/// run the lane relay on it.
pub const LANES_REST: u8 = 4;

/// The least number of lanes `lanes = auto` goes down to where nothing else
/// is set ([`crate::config::LaneKey::Min`]): with the second one a lane
/// whose path goes bad has another to ride on.
pub const LANES_LOW: u8 = 2;

/// Lane `lane` as people count it, in the texts of the status, the log
/// and the terminal UI: from 1, lane 1 the network's own device
/// (`wlg<tag>`), lanes 2 on the devices `wlg<tag>1` on. The code and the
/// JSON of the status count from 0.
pub const fn number(lane: u8) -> u16 {
    lane as u16 + 1
}

/// What one end of a tunnel offers in its probes: how many lanes it can
/// and, where it set a number for the tunnel, wants; or that it set nothing
/// and follows the other end; and whether it runs the lane relay on the
/// tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LaneOffer {
    /// Lanes, 1 to [`LANES_OLD`]: where `follow`, what this end can; else
    /// the smaller of what it can and what is set.
    pub n: u8,
    /// Nothing is set here for the tunnel: this end takes the number of
    /// the other end (up to `n`).
    pub follow: bool,
    /// This end runs the lane relay on the tunnel ([`crate::relay`]: its
    /// devices' TCP connections ride one MPTCP connection over all
    /// lanes). Where neither end sets a number, the tunnel has more than
    /// one lane only where both do.
    pub relay: bool,
}

impl LaneOffer {
    /// One lane, following, without the relay: what every box offers
    /// where nothing is set and no lane can be built.
    pub const ONE: Self = Self {
        n: 1,
        follow: true,
        relay: false,
    };

    /// The offer of an end whose setting for the tunnel is `set` (`None`:
    /// nothing set) and that can build `cap` lanes, without the relay
    /// ([`Self::with_relay`]). Both are clamped to 1 to [`LANES_OLD`].
    pub fn new(set: Option<u8>, cap: u8) -> Self {
        let cap = cap.clamp(1, LANES_OLD);
        match set {
            Some(set) => Self {
                n: set.clamp(1, cap),
                follow: false,
                relay: false,
            },
            None => Self {
                n: cap,
                follow: true,
                relay: false,
            },
        }
    }

    /// The same offer, with the lane relay on the tunnel or without.
    #[must_use]
    pub const fn with_relay(self, relay: bool) -> Self {
        Self { relay, ..self }
    }
}

/// The lanes of a tunnel whose ends offer `own` and `peer` (`None`: the
/// peer says nothing, a version before lanes, or nothing arrived yet): one
/// unless both state an offer; where one end set a number and the other
/// follows, the smaller of that and what the other can; both set: the
/// smaller; both follow: the smaller of what each can where both run the
/// lane relay on the tunnel, else one. The same at both ends (each from
/// its own offer and the last one it heard).
pub fn agreed(own: LaneOffer, peer: Option<LaneOffer>) -> u8 {
    let Some(peer) = peer else { return 1 };
    if own.follow && peer.follow && !(own.relay && peer.relay) {
        return 1;
    }
    own.n.min(peer.n).clamp(1, LANES_OLD)
}

/// What one end of a tunnel tells a peer that reads it about its lanes
/// ([`crate::mtu::wire::MORE_LANES`]): all it can, beyond the offer in its
/// probes, and what it uses for what it sends itself.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct LaneNote {
    /// The lanes it can have on the tunnel, 1 to [`LANES_MAX`]: its ports
    /// and programs, and the most that is set there for a tunnel without a
    /// fixed number ([`crate::config::LaneKey::Max`]).
    pub can: u8,
    /// The lanes one connection of its lane relay can go over; 0: it does
    /// not run the relay on the tunnel.
    pub legs: u8,
    /// The number set there; 0: none, it finds its own (`auto`).
    pub set: u8,
    /// Its cores that are online (255: that many or more).
    pub cores: u8,
    /// The lanes it wants to be there for what it sends.
    pub wants: u8,
    /// The lanes it gives new flows of what it sends.
    pub active: u8,
    /// [`LaneNote::CORE_FULL`] ...; those of later versions stay 0.
    pub flags: u8,
}

impl LaneNote {
    /// The first byte of the message: what no other message between the
    /// daemons begins with.
    pub const KIND: u8 = b'N';
    /// The version of the note. A later one only adds to its end.
    pub const VERSION: u8 = 1;
    /// The bytes of this version.
    pub const LEN: usize = 9;

    /// Flag: a core of the box is full, more lanes than cores bring it
    /// nothing.
    pub const CORE_FULL: u8 = 1;
    /// Flag: the box tries another number of lanes right now; its peer
    /// begins no trial of its own meanwhile.
    pub const TRIAL: u8 = 2;
    /// Flag: strict reverse path filtering holds for its lane devices
    /// ([`crate::sys::lanes::rp_strict`]): it drops a subflow that comes in
    /// by another lane than its own, so none may move to another lane.
    pub const STRICT: u8 = 4;
    /// Flag: a core of the box is nearly full: its peer does not try more
    /// lanes than cores now.
    pub const NO_ROOM: u8 = 8;

    /// The message.
    pub fn to_bytes(self) -> [u8; Self::LEN] {
        [
            Self::KIND,
            Self::VERSION,
            self.can,
            self.legs,
            self.set,
            self.cores,
            self.wants,
            self.active,
            self.flags,
        ]
    }

    /// The note of a message, its numbers within what a tunnel can have;
    /// `None`: it is none. What a later version added is left out.
    pub fn from_bytes(message: &[u8]) -> Option<Self> {
        let [kind, version, can, legs, set, cores, wants, active, flags] =
            *message.first_chunk::<{ Self::LEN }>()?;
        (kind == Self::KIND && version >= Self::VERSION).then(|| Self {
            can: can.clamp(1, LANES_MAX),
            legs: legs.min(LANES_MAX),
            set: set.min(LANES_MAX),
            cores: cores.max(1),
            wants: wants.clamp(1, LANES_MAX),
            active: active.clamp(1, LANES_MAX),
            flags,
        })
    }

    /// Whether `flag` is set.
    pub const fn has(&self, flag: u8) -> bool {
        self.flags & flag != 0
    }
}

/// The lanes of a tunnel (their devices) whose ends say `own` and `peer` to
/// each other: never more than either can; a number set at one end, or the
/// smaller of two; set at neither end: where both run the lane relay, the
/// larger number one of them wants, as far as one connection of the relay
/// can use it, else one. The same at both ends (each from its own note and
/// the last one it heard; while one is on its way the ends may differ, and
/// a lane only one of them has shakes no hands and takes no flows).
pub fn there(own: &LaneNote, peer: &LaneNote) -> u8 {
    let n = match (own.set, peer.set) {
        (0, 0) if own.legs > 0 && peer.legs > 0 => {
            own.wants.max(peer.wants).min(own.legs.min(peer.legs))
        }
        (0, 0) => 1,
        (0, n) | (n, 0) => n,
        (a, b) => a.min(b),
    };
    n.min(own.can.min(peer.can)).clamp(1, LANES_MAX)
}

/// The part one end of a tunnel with lanes plays on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    /// The client of a client tunnel, or of two servers the one with the
    /// smaller identity: its lane peers know where the other end is, it
    /// chooses the source port of each lane on the wire and marks the
    /// lane in its WireGuard packets.
    Client,
    /// The other end: all lanes reach it on its one WireGuard port; its
    /// lane peers learn where the client's lanes are from their
    /// handshakes.
    Server,
}

impl Role {
    /// As the status says it.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Client => "client",
            Self::Server => "server",
        }
    }
}

/// The role of this site (`me`) on its tunnel of `kind` to `peer`. Exactly
/// one end of a tunnel is the client: were both to translate their ports,
/// each lane peer would learn the other's port on the wire and stop
/// sending where the other translates.
pub fn role(kind: TunnelKind, me: SiteId, peer: SiteId) -> Role {
    match kind {
        TunnelKind::Uplink => Role::Client,
        TunnelKind::Client => Role::Server,
        TunnelKind::Server if me.as_bytes() < peer.as_bytes() => Role::Client,
        TunnelKind::Server => Role::Server,
    }
}

/// The preshared key of lane `lane` (1 or more) of a tunnel whose WireGuard
/// peer has the preshared key `psk` (lane 0's): derived alike at both
/// ends, another one per lane. A handshake of one lane that reaches the
/// device of another (its mark lost on the way) never completes a session
/// there: Noise mixes the preshared key into the response.
pub fn lane_psk(psk: &WgSecret, lane: u8) -> WgSecret {
    let hkdf = Hkdf::<Sha256>::new(Some(b"wanderlan lane psk"), psk.as_bytes());
    let mut out = [0u8; KEY_LEN];
    // (32 bytes of SHA-256 HKDF: never too long.)
    let _ = hkdf.expand(&[b'L', lane], &mut out);
    WgSecret::from_bytes(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(n: u8) -> LaneOffer {
        LaneOffer {
            n,
            follow: false,
            relay: false,
        }
    }

    fn follow(n: u8) -> LaneOffer {
        LaneOffer {
            n,
            follow: true,
            relay: false,
        }
    }

    /// The offer, with the lane relay on the tunnel.
    fn relay(offer: LaneOffer) -> LaneOffer {
        offer.with_relay(true)
    }

    #[test]
    fn the_offer_follows_where_nothing_is_set_and_never_passes_what_the_box_can() {
        assert_eq!(LaneOffer::new(None, 4), follow(4));
        assert_eq!(LaneOffer::new(None, 0), follow(1));
        assert_eq!(LaneOffer::new(Some(3), 4), set(3));
        assert_eq!(LaneOffer::new(Some(3), 2), set(2));
        assert_eq!(LaneOffer::new(Some(9), 9), set(4));
        assert_eq!(LaneOffer::new(None, LANES_MAX), follow(LANES_OLD));
        assert_eq!(LaneOffer::new(Some(1), 4), set(1));
        assert_eq!(LaneOffer::ONE, LaneOffer::new(None, 1));
        let with = LaneOffer::new(None, 4).with_relay(true);
        assert!(with.relay && with.follow && with.n == 4);
        assert_eq!(with.with_relay(false), follow(4));
    }

    #[test]
    fn the_agreement_is_the_table_of_the_design() {
        // Both set: the smaller.
        assert_eq!(agreed(set(3), Some(set(2))), 2);
        assert_eq!(agreed(set(4), Some(set(4))), 4);
        // One set, the other follows with what it can.
        assert_eq!(agreed(set(3), Some(follow(4))), 3);
        assert_eq!(agreed(set(3), Some(follow(2))), 2);
        assert_eq!(agreed(follow(4), Some(set(2))), 2);
        assert_eq!(agreed(follow(1), Some(set(4))), 1);
        // Both follow: one, unless both run the lane relay: what both can.
        assert_eq!(agreed(follow(4), Some(follow(4))), 1);
        assert_eq!(agreed(relay(follow(4)), Some(follow(4))), 1);
        assert_eq!(agreed(follow(4), Some(relay(follow(4)))), 1);
        assert_eq!(agreed(relay(follow(4)), Some(relay(follow(4)))), 4);
        assert_eq!(agreed(relay(follow(4)), Some(relay(follow(2)))), 2);
        assert_eq!(agreed(relay(follow(1)), Some(relay(follow(4)))), 1);
        // A number set at one end counts as without the relay.
        assert_eq!(agreed(relay(set(3)), Some(follow(4))), 3);
        assert_eq!(agreed(set(3), Some(relay(follow(4)))), 3);
        assert_eq!(agreed(relay(set(2)), Some(relay(follow(4)))), 2);
        assert_eq!(agreed(relay(set(1)), Some(relay(set(4)))), 1);
        // A peer that says nothing: one.
        assert_eq!(agreed(set(4), None), 1);
        assert_eq!(agreed(follow(4), None), 1);
        assert_eq!(agreed(relay(follow(4)), None), 1);
        // "1 here" holds against any number there.
        assert_eq!(agreed(set(1), Some(set(4))), 1);
    }

    #[test]
    fn both_ends_agree_alike_for_every_pair_of_offers() {
        let offers: Vec<LaneOffer> = (0..=8)
            .flat_map(|n| [set(n), follow(n)])
            .flat_map(|o| [o, relay(o)])
            .collect();
        for a in &offers {
            for b in &offers {
                let ab = agreed(*a, Some(*b));
                assert_eq!(ab, agreed(*b, Some(*a)), "{a:?} {b:?}");
                assert!((1..=LANES_OLD).contains(&ab), "{a:?} {b:?}: {ab}");
            }
        }
    }

    /// A box that can all lanes, with the relay over `legs` of them, set to
    /// `set` (0: auto, which wants `wants`).
    fn note(set: u8, wants: u8, legs: u8) -> LaneNote {
        LaneNote {
            can: LANES_MAX,
            legs,
            set,
            cores: 4,
            wants,
            active: wants,
            flags: 0,
        }
    }

    #[test]
    fn a_note_is_read_as_it_was_written_and_a_longer_one_as_far_as_known() {
        let n = LaneNote {
            can: 8,
            legs: 4,
            set: 0,
            cores: 12,
            wants: 4,
            active: 2,
            flags: LaneNote::CORE_FULL | LaneNote::STRICT,
        };
        let b = n.to_bytes();
        assert_eq!(b, [b'N', 1, 8, 4, 0, 12, 4, 2, 5]);
        assert_eq!(LaneNote::from_bytes(&b), Some(n));
        assert!(n.has(LaneNote::CORE_FULL) && !n.has(LaneNote::TRIAL));
        let mut later = b.to_vec();
        later[1] = 2;
        later.extend([7, 7]);
        assert_eq!(LaneNote::from_bytes(&later), Some(n));
        // Cut short, another kind, no version: none.
        assert_eq!(LaneNote::from_bytes(&b[..8]), None);
        assert_eq!(LaneNote::from_bytes(&[1; 9]), None);
        assert_eq!(LaneNote::from_bytes(&[b'N', 0, 8, 4, 0, 12, 4, 2, 5]), None);
        // Numbers no tunnel can have stay within what it can.
        let wild = LaneNote::from_bytes(&[b'N', 1, 255, 255, 255, 0, 0, 0, 0]).unwrap();
        assert_eq!((wild.can, wild.legs, wild.set), (16, 16, 16));
        assert_eq!((wild.cores, wild.wants, wild.active), (1, 1, 1));
    }

    #[test]
    fn two_boxes_with_notes_have_the_lanes_both_can() {
        let there = |a: LaneNote, b: LaneNote| {
            let n = there(&a, &b);
            assert_eq!(n, super::there(&b, &a), "{a:?} {b:?}");
            n
        };
        // At neither end a number: the larger wish, as far as a connection
        // of the relay gets.
        assert_eq!(there(note(0, 4, 8), note(0, 4, 8)), 4);
        assert_eq!(there(note(0, 8, 8), note(0, 4, 8)), 8);
        assert_eq!(there(note(0, 8, 8), note(0, 4, 4)), 4);
        assert_eq!(there(note(0, 16, 16), note(0, 2, 8)), 8);
        // Without the relay at one of them: one lane.
        assert_eq!(there(note(0, 4, 0), note(0, 4, 8)), 1);
        // A number at one end, with or without the relay; the smaller of
        // two; one lane means one.
        assert_eq!(there(note(16, 4, 0), note(0, 4, 4)), 16);
        assert_eq!(there(note(6, 4, 0), note(3, 4, 4)), 3);
        assert_eq!(there(note(1, 4, 8), note(12, 4, 8)), 1);
        // Never more than either can.
        let few = LaneNote {
            can: 5,
            ..note(0, 8, 8)
        };
        assert_eq!(there(few, note(16, 4, 8)), 5);
        assert_eq!(there(few, note(0, 8, 8)), 5);
    }

    #[test]
    fn exactly_one_end_of_a_tunnel_is_the_lane_client() {
        let a = SiteId::from_bytes([1; 32]);
        let b = SiteId::from_bytes([2; 32]);
        assert_eq!(role(TunnelKind::Uplink, a, b), Role::Client);
        assert_eq!(role(TunnelKind::Client, b, a), Role::Server);
        assert_eq!(role(TunnelKind::Server, a, b), Role::Client);
        assert_eq!(role(TunnelKind::Server, b, a), Role::Server);
    }

    #[test]
    fn each_lane_has_a_preshared_key_of_its_own_the_same_at_both_ends() {
        let psk = WgSecret::from_bytes([7; 32]);
        let keys: Vec<WgSecret> = (1..LANES_MAX).map(|l| lane_psk(&psk, l)).collect();
        for (i, k) in keys.iter().enumerate() {
            assert_ne!(k, &psk);
            assert_eq!(k, &lane_psk(&WgSecret::from_bytes([7; 32]), (i + 1) as u8));
            for other in &keys[i + 1..] {
                assert_ne!(k, other);
            }
        }
        assert_ne!(lane_psk(&WgSecret::from_bytes([8; 32]), 1), keys[0]);
    }
}
