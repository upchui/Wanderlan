//! WireGuard lanes: more WireGuard flows for one encrypted tunnel.
//!
//! A router on the way may spread UDP flows by their addresses and ports
//! (their 5-tuple) over paths with different room and delay. An encrypted
//! tunnel is one WireGuard flow, so it gets the room of one path. A *lane*
//! is one more WireGuard device of the network (`wlg<tag>1` to `wlg<tag>3`,
//! [`crate::topology::lane_name`]) with a peer for each tunnel that has
//! that many lanes: the same keys but a preshared key of its own
//! ([`lane_psk`]), its own socket on the box (the tunnel port + 2 + the
//! lane, [`crate::config::lane_port_for`]) and, on the wire, a source port
//! of its own at the lane client ([`Role`]): another 5-tuple, maybe another
//! path. Lane 0 is the network's device `wlg<tag>` as it is.
//!
//! How many lanes a tunnel has is set per tunnel, at either end
//! (`[tunnels."<id>"] lanes` in `local.toml`); the ends agree over their
//! encrypted control probes, which carry an offer per tunnel
//! ([`LaneOffer`], [`crate::mtu::wire::lane_flags`]): an end that set
//! nothing for the tunnel follows the other, both set: the smaller, set
//! at neither end: as many as both can where both run the lane relay on
//! the tunnel ([`LaneOffer::relay`]; [`LANES_MAX`] where nothing keeps them
//! from it), else one; a peer that says nothing (a version before lanes,
//! or before the relay bit, which ignores it): one lane ([`agreed`]).
//! Nothing of it is synced.
//!
//! This module holds what both ends compute alike: the offer, the
//! agreement, the role of each end and the preshared key of each lane.

use hkdf::Hkdf;
use sha2::Sha256;

use crate::identity::{KEY_LEN, SiteId, WgSecret};
use crate::topology::TunnelKind;

/// The most lanes of a tunnel (lane 0 included).
pub const LANES_MAX: u8 = 4;

/// Lane `lane` as people count it, in the texts of the status, the log
/// and the terminal UI: from 1, lane 1 the network's own device
/// (`wlg<tag>`), lanes 2 to 4 the devices `wlg<tag>1` to `wlg<tag>3`. The
/// code and the JSON of the status count from 0.
pub const fn number(lane: u8) -> u16 {
    lane as u16 + 1
}

/// What one end of a tunnel offers: how many lanes it can and, where it
/// set a number for the tunnel, wants; or that it set nothing and follows
/// the other end; and whether it runs the lane relay on the tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LaneOffer {
    /// Lanes, 1 to [`LANES_MAX`]: where `follow`, what this end can; else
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
    /// ([`Self::with_relay`]). Both are clamped to 1 to [`LANES_MAX`].
    pub fn new(set: Option<u8>, cap: u8) -> Self {
        let cap = cap.clamp(1, LANES_MAX);
        match set {
            Some(set) => Self {
                n: set.clamp(1, LANES_MAX).min(cap),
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
    own.n.min(peer.n).clamp(1, LANES_MAX)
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
                assert!((1..=LANES_MAX).contains(&ab), "{a:?} {b:?}: {ab}");
            }
        }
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
