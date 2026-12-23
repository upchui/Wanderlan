//! The encrypted channels of the control traffic between sites over TCP:
//! the handshakes and the transport, without any IO (the daemon frames and
//! moves the messages).
//!
//! * Between the sites of a network (`SYNC`, `STATE`, `SPEED`):
//!   `Noise_XX_25519_ChaChaPoly_SHA256` with the prologue
//!   [`CONTROL_PROLOGUE`]. The static keys are the identities of the sites
//!   (their X25519 key pairs, see [`crate::identity`]): each side learns
//!   the other's identity in the handshake and the handshake proves it, so
//!   no key is configured anywhere. The caller checks the identity it
//!   learns ([`Handshake::remote`]) against the one it expects, the
//!   initiator before it sends its own.
//! * A box that joins with an invitation code ([`crate::join`]): SPAKE2 over
//!   the code first ([`JoinPake`]), then
//!   `Noise_XXpsk0_25519_ChaChaPoly_SHA256` with a preshared key from the
//!   SPAKE2 key, both SPAKE2 messages in the prologue. Only a box that knows
//!   the code completes the handshake: a box that does not has one guess
//!   per attempt, and whoever reads along has nothing to try codes on
//!   afterwards. Both sides learn the other's identity in it.
//!
//! Every handshake message carries an empty payload. The messages and the
//! transport messages are at most [`MAX_MESSAGE`] bytes long (a payload of
//! at most [`MAX_PAYLOAD`] bytes), framed by the caller. The keys of the
//! transport are in a [`Sealer`] and an [`Opener`] (one per direction,
//! each counting its own nonces); neither shows them in its debug output.

use std::fmt;
use std::sync::Arc;

use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::identity::{Identity, KEY_LEN, SiteId};

/// The prologue of the channel between two sites.
pub const CONTROL_PROLOGUE: &[u8] = b"wanderlan control v1";
/// The longest message of a handshake or the transport (the limit of
/// Noise).
pub const MAX_MESSAGE: usize = 65535;
/// Bytes of the tag of every encrypted message.
pub const TAG_LEN: usize = 16;
/// The longest payload of one transport message.
pub const MAX_PAYLOAD: usize = MAX_MESSAGE - TAG_LEN;
/// Bytes of a SPAKE2 message (Ed25519 group: the side and a point).
pub const PAKE_MESSAGE_LEN: usize = 33;
/// The characters of an invitation code that travel in the clear and
/// choose the invitation ([`selector`]).
pub const SELECTOR_LEN: usize = 2;

const CONTROL_PATTERN: &str = "Noise_XX_25519_ChaChaPoly_SHA256";
const JOIN_PATTERN: &str = "Noise_XXpsk0_25519_ChaChaPoly_SHA256";
/// Of the join: the prologue (before the two SPAKE2 messages), the salt of
/// the preshared key and the start of the password.
const JOIN_LABEL: &str = "wanderlan join 5";
const JOINER: &[u8] = b"wanderlan join 5 joiner";
const INVITER: &[u8] = b"wanderlan join 5 inviter";
/// The longest handshake message here (XX with empty payloads: 96 bytes).
const HANDSHAKE_MAX: usize = 256;

/// Why a handshake or a transport message failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ChannelError {
    /// A handshake message did not decrypt or was malformed: the peer
    /// does not hold the key or the code it needs.
    #[error("the encrypted handshake failed")]
    Handshake,
    /// The peer's static key is no key a box can hold.
    #[error("the peer's key is no wanderlan identity")]
    NoIdentity,
    /// A transport message did not decrypt (changed on the way, or out of
    /// order).
    #[error("a message of the encrypted channel is not authentic")]
    Decrypt,
    /// A payload larger than [`MAX_PAYLOAD`], or a message larger than
    /// [`MAX_MESSAGE`].
    #[error("a message larger than the encrypted channel carries")]
    TooLarge,
    /// A message out of turn, or too many of them.
    #[error("the encrypted channel is not in a state for this")]
    State,
}

/// A handshake in progress.
pub struct Handshake {
    state: snow::HandshakeState,
}

impl fmt::Debug for Handshake {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Handshake")
            .field("initiator", &self.state.is_initiator())
            .field("finished", &self.state.is_handshake_finished())
            .finish_non_exhaustive()
    }
}

impl Handshake {
    /// The side of a site that connects to another one.
    pub fn control_initiator(me: &Identity) -> Result<Self, ChannelError> {
        Self::control(me, true)
    }

    /// The side of a site that is connected to.
    pub fn control_responder(me: &Identity) -> Result<Self, ChannelError> {
        Self::control(me, false)
    }

    fn control(me: &Identity, initiator: bool) -> Result<Self, ChannelError> {
        let params = CONTROL_PATTERN
            .parse()
            .map_err(|_| ChannelError::Handshake)?;
        let builder = snow::Builder::new(params)
            .local_private_key(me.secret_bytes())
            .and_then(|b| b.prologue(CONTROL_PROLOGUE))
            .map_err(|_| ChannelError::Handshake)?;
        Self::build(builder, initiator)
    }

    /// The side of the joining box, with the key of the invitation code.
    pub fn join_initiator(me: &Identity, key: &JoinKey) -> Result<Self, ChannelError> {
        Self::join(me, key, true)
    }

    /// The side of the inviting site, with the key of the invitation code.
    pub fn join_responder(me: &Identity, key: &JoinKey) -> Result<Self, ChannelError> {
        Self::join(me, key, false)
    }

    fn join(me: &Identity, key: &JoinKey, initiator: bool) -> Result<Self, ChannelError> {
        let params = JOIN_PATTERN.parse().map_err(|_| ChannelError::Handshake)?;
        let builder = snow::Builder::new(params)
            .local_private_key(me.secret_bytes())
            .and_then(|b| b.prologue(&key.prologue))
            .and_then(|b| b.psk(0, &key.psk))
            .map_err(|_| ChannelError::Handshake)?;
        Self::build(builder, initiator)
    }

    fn build(builder: snow::Builder<'_>, initiator: bool) -> Result<Self, ChannelError> {
        let state = if initiator {
            builder.build_initiator()
        } else {
            builder.build_responder()
        }
        .map_err(|_| ChannelError::Handshake)?;
        Ok(Self { state })
    }

    /// True if the next message is this side's to write.
    pub fn is_my_turn(&self) -> bool {
        self.state.is_my_turn()
    }

    /// True once all messages went both ways.
    pub fn is_finished(&self) -> bool {
        self.state.is_handshake_finished()
    }

    /// The next message of this side (with an empty payload).
    pub fn write_message(&mut self) -> Result<Vec<u8>, ChannelError> {
        if !self.is_my_turn() || self.is_finished() {
            return Err(ChannelError::State);
        }
        let mut out = vec![0u8; HANDSHAKE_MAX];
        let n = self
            .state
            .write_message(&[], &mut out)
            .map_err(|_| ChannelError::Handshake)?;
        out.truncate(n);
        Ok(out)
    }

    /// Reads the peer's next message; it must carry an empty payload, and
    /// a static key in it must be an identity: the initiator stops before
    /// it sends its own.
    pub fn read_message(&mut self, message: &[u8]) -> Result<(), ChannelError> {
        if self.is_my_turn() || self.is_finished() {
            return Err(ChannelError::State);
        }
        if message.len() > HANDSHAKE_MAX {
            return Err(ChannelError::Handshake);
        }
        let mut payload = [0u8; HANDSHAKE_MAX];
        if !matches!(self.state.read_message(message, &mut payload), Ok(0)) {
            return Err(ChannelError::Handshake);
        }
        if self.state.get_remote_static().is_some() && self.remote().is_none() {
            return Err(ChannelError::NoIdentity);
        }
        Ok(())
    }

    /// The peer's identity, once its message with it was read (the
    /// responder's after the second message, the initiator's after the
    /// third). Only valid keys: a point of small order would let anyone
    /// pass for it.
    pub fn remote(&self) -> Option<SiteId> {
        let bytes: [u8; KEY_LEN] = self.state.get_remote_static()?.try_into().ok()?;
        crate::xeddsa::is_key(&bytes).then(|| SiteId::from_bytes(bytes))
    }

    /// The transport, once the handshake is finished, and the peer's
    /// identity it proved.
    pub fn finish(self) -> Result<(Sealer, Opener, SiteId), ChannelError> {
        if !self.is_finished() {
            return Err(ChannelError::State);
        }
        let remote = self.remote().ok_or(ChannelError::NoIdentity)?;
        let state = Arc::new(
            self.state
                .into_stateless_transport_mode()
                .map_err(|_| ChannelError::State)?,
        );
        Ok((
            Sealer {
                state: state.clone(),
                nonce: 0,
            },
            Opener { state, nonce: 0 },
            remote,
        ))
    }
}

/// The sending direction of a channel: encrypts the payloads in order.
pub struct Sealer {
    state: Arc<snow::StatelessTransportState>,
    nonce: u64,
}

impl fmt::Debug for Sealer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sealer")
            .field("sent", &self.nonce)
            .finish_non_exhaustive()
    }
}

impl Sealer {
    /// The message with `payload` (at most [`MAX_PAYLOAD`] bytes).
    pub fn seal(&mut self, payload: &[u8]) -> Result<Vec<u8>, ChannelError> {
        if payload.len() > MAX_PAYLOAD {
            return Err(ChannelError::TooLarge);
        }
        // Never a nonce twice (snow refuses the last one itself).
        let nonce = self.nonce;
        self.nonce = nonce.checked_add(1).ok_or(ChannelError::State)?;
        let mut out = vec![0u8; payload.len() + TAG_LEN];
        let n = self
            .state
            .write_message(nonce, payload, &mut out)
            .map_err(|_| ChannelError::State)?;
        out.truncate(n);
        Ok(out)
    }
}

/// The receiving direction of a channel: decrypts the messages in order.
pub struct Opener {
    state: Arc<snow::StatelessTransportState>,
    nonce: u64,
}

impl fmt::Debug for Opener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Opener")
            .field("received", &self.nonce)
            .finish_non_exhaustive()
    }
}

impl Opener {
    /// The payload of the next message; any message changed, dropped,
    /// repeated or out of order fails.
    pub fn open(&mut self, message: &[u8]) -> Result<Vec<u8>, ChannelError> {
        if message.len() > MAX_MESSAGE {
            return Err(ChannelError::TooLarge);
        }
        if message.len() < TAG_LEN {
            return Err(ChannelError::Decrypt);
        }
        let nonce = self.nonce;
        let mut out = vec![0u8; message.len() - TAG_LEN];
        let n = self
            .state
            .read_message(nonce, message, &mut out)
            .map_err(|_| ChannelError::Decrypt)?;
        self.nonce = nonce.checked_add(1).ok_or(ChannelError::State)?;
        out.truncate(n);
        Ok(out)
    }
}

/// True if `a` and `b` are the same bytes, in a time that does not depend
/// on where they differ (only on their lengths, which are no secret).
pub fn same_bytes(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len()
        && std::hint::black_box(a.iter().zip(b).fold(0u8, |diff, (x, y)| diff | (x ^ y))) == 0
}

/// The characters of an invitation code that choose the invitation at the
/// inviting site (it may have several open): the first [`SELECTOR_LEN`] of
/// the code as normalised ([`crate::join::normalize_code`]). They travel in
/// the clear; the exchange runs over the whole code.
pub fn selector(code: &str) -> Option<[u8; SELECTOR_LEN]> {
    let code = crate::join::normalize_code(code);
    code.as_bytes()
        .get(..SELECTOR_LEN)?
        .try_into()
        .ok()
        .filter(|s: &[u8; SELECTOR_LEN]| s.iter().all(u8::is_ascii_alphanumeric))
}

/// One side of the SPAKE2 exchange over an invitation code.
pub struct JoinPake {
    state: spake2::Spake2<spake2::Ed25519Group>,
    own: Vec<u8>,
    joiner: bool,
}

impl fmt::Debug for JoinPake {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JoinPake")
            .field("joiner", &self.joiner)
            .finish_non_exhaustive()
    }
}

/// The password of the exchange: the whole code, as normalised.
fn password(code: &str) -> spake2::Password {
    let text = Zeroizing::new(format!(
        "{JOIN_LABEL} {}",
        crate::join::normalize_code(code)
    ));
    spake2::Password::new(text.as_bytes())
}

impl JoinPake {
    /// The joining box starts: its state and its message (`msgA`).
    pub fn joiner(code: &str) -> (Self, Vec<u8>) {
        let (state, own) = spake2::Spake2::<spake2::Ed25519Group>::start_a(
            &password(code),
            &spake2::Identity::new(JOINER),
            &spake2::Identity::new(INVITER),
        );
        let message = own.clone();
        (
            Self {
                state,
                own,
                joiner: true,
            },
            message,
        )
    }

    /// The inviting site answers: its state and its message (`msgB`).
    pub fn inviter(code: &str) -> (Self, Vec<u8>) {
        let (state, own) = spake2::Spake2::<spake2::Ed25519Group>::start_b(
            &password(code),
            &spake2::Identity::new(JOINER),
            &spake2::Identity::new(INVITER),
        );
        let message = own.clone();
        (
            Self {
                state,
                own,
                joiner: false,
            },
            message,
        )
    }

    /// The key for the handshake from the peer's message. Both sides get
    /// the same one only with the same code; with another one the
    /// handshake fails at its first message.
    pub fn finish(self, peer: &[u8]) -> Result<JoinKey, ChannelError> {
        if peer.len() != PAKE_MESSAGE_LEN {
            return Err(ChannelError::Handshake);
        }
        let shared = Zeroizing::new(
            self.state
                .finish(peer)
                .map_err(|_| ChannelError::Handshake)?,
        );
        let (a, b) = if self.joiner {
            (self.own.as_slice(), peer)
        } else {
            (peer, self.own.as_slice())
        };
        let mut prologue = JOIN_LABEL.as_bytes().to_vec();
        prologue.extend_from_slice(a);
        prologue.extend_from_slice(b);
        let mut psk = Zeroizing::new([0u8; KEY_LEN]);
        Hkdf::<Sha256>::new(Some(JOIN_LABEL.as_bytes()), shared.as_slice())
            .expand(b"noise psk", psk.as_mut_slice())
            .map_err(|_| ChannelError::Handshake)?;
        Ok(JoinKey { psk, prologue })
    }
}

/// What the SPAKE2 exchange gives the handshake of a join: its preshared
/// key and its prologue (both SPAKE2 messages).
pub struct JoinKey {
    psk: Zeroizing<[u8; KEY_LEN]>,
    prologue: Vec<u8>,
}

impl fmt::Debug for JoinKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JoinKey { .. }")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The end of a handshake at one side.
    type Done = (Sealer, Opener, SiteId);

    /// Runs a handshake to its end (`check` sees the responder's identity
    /// at the initiator before it sends its own); the transports and the
    /// identities each side learnt, or the first error.
    fn run(
        mut initiator: Handshake,
        mut responder: Handshake,
        check: impl Fn(SiteId) -> bool,
    ) -> Result<(Done, Done), ChannelError> {
        responder.read_message(&initiator.write_message()?)?;
        initiator.read_message(&responder.write_message()?)?;
        if !initiator.remote().is_some_and(check) {
            return Err(ChannelError::NoIdentity);
        }
        responder.read_message(&initiator.write_message()?)?;
        Ok((initiator.finish()?, responder.finish()?))
    }

    #[test]
    fn the_control_channel_proves_both_identities() {
        let a = Identity::from_secret([1; 32]);
        let b = Identity::from_secret([2; 32]);
        let c = Identity::from_secret([3; 32]);
        let hs = |me: &Identity, initiator: bool| {
            if initiator {
                Handshake::control_initiator(me).unwrap()
            } else {
                Handshake::control_responder(me).unwrap()
            }
        };
        let ((mut seal_a, mut open_a, b_seen), (mut seal_b, mut open_b, a_seen)) =
            run(hs(&a, true), hs(&b, false), |id| id == b.id()).unwrap();
        assert_eq!((b_seen, a_seen), (b.id(), a.id()));
        let message = seal_a.seal(b"SYNC").unwrap();
        assert_eq!(open_b.open(&message).unwrap(), b"SYNC");
        // Changed, or again: refused.
        let mut changed = seal_a.seal(b"x").unwrap();
        changed[0] ^= 1;
        assert_eq!(open_b.open(&changed), Err(ChannelError::Decrypt));
        let back = seal_b.seal(b"OK").unwrap();
        assert_eq!(open_a.open(&back).unwrap(), b"OK");
        assert_eq!(open_a.open(&back), Err(ChannelError::Decrypt));
        assert!(seal_a.seal(&vec![0; MAX_PAYLOAD + 1]).is_err());
        // c answers where b is expected: the initiator stops before it
        // sends its identity.
        assert_eq!(
            run(hs(&a, true), hs(&c, false), |id| id == b.id()).err(),
            Some(ChannelError::NoIdentity)
        );
    }

    /// A Diffie-Hellman whose public key has the top bit set: X25519
    /// ignores that bit, so the key works, but it is no identity.
    struct TopBit {
        dh: Box<dyn snow::types::Dh>,
        public: [u8; KEY_LEN],
    }

    impl TopBit {
        fn update(&mut self) {
            self.public.copy_from_slice(self.dh.pubkey());
            self.public[KEY_LEN - 1] |= 0x80;
        }
    }

    impl snow::types::Dh for TopBit {
        fn name(&self) -> &'static str {
            self.dh.name()
        }
        fn pub_len(&self) -> usize {
            self.dh.pub_len()
        }
        fn priv_len(&self) -> usize {
            self.dh.priv_len()
        }
        fn set(&mut self, privkey: &[u8]) {
            self.dh.set(privkey);
            self.update();
        }
        fn generate(&mut self, rng: &mut dyn snow::types::Random) -> Result<(), snow::Error> {
            self.dh.generate(rng)?;
            self.update();
            Ok(())
        }
        fn pubkey(&self) -> &[u8] {
            &self.public
        }
        fn privkey(&self) -> &[u8] {
            self.dh.privkey()
        }
        fn dh(&self, pubkey: &[u8], out: &mut [u8]) -> Result<(), snow::Error> {
            self.dh.dh(pubkey, out)
        }
    }

    /// The default primitives, with [`TopBit`] keys.
    struct TopBitResolver(snow::resolvers::DefaultResolver);

    impl snow::resolvers::CryptoResolver for TopBitResolver {
        fn resolve_rng(&self) -> Option<Box<dyn snow::types::Random>> {
            self.0.resolve_rng()
        }
        fn resolve_dh(&self, choice: &snow::params::DHChoice) -> Option<Box<dyn snow::types::Dh>> {
            let dh = self.0.resolve_dh(choice)?;
            Some(Box::new(TopBit {
                dh,
                public: [0; KEY_LEN],
            }))
        }
        fn resolve_hash(
            &self,
            choice: &snow::params::HashChoice,
        ) -> Option<Box<dyn snow::types::Hash>> {
            self.0.resolve_hash(choice)
        }
        fn resolve_cipher(
            &self,
            choice: &snow::params::CipherChoice,
        ) -> Option<Box<dyn snow::types::Cipher>> {
            self.0.resolve_cipher(choice)
        }
    }

    /// A responder whose static key is no identity: the initiator refuses
    /// it on reading, before it sends its own identity.
    #[test]
    fn a_key_that_is_no_identity_ends_the_handshake_before_this_side_answers() {
        let a = Identity::from_secret([1; 32]);
        let b = Identity::from_secret([2; 32]);
        let builder = snow::Builder::with_resolver(
            CONTROL_PATTERN.parse().unwrap(),
            Box::new(TopBitResolver(snow::resolvers::DefaultResolver)),
        )
        .local_private_key(b.secret_bytes())
        .and_then(|b| b.prologue(CONTROL_PROLOGUE))
        .unwrap();
        let mut responder = Handshake::build(builder, false).unwrap();
        let mut initiator = Handshake::control_initiator(&a).unwrap();
        responder
            .read_message(&initiator.write_message().unwrap())
            .unwrap();
        assert_eq!(
            initiator.read_message(&responder.write_message().unwrap()),
            Err(ChannelError::NoIdentity)
        );
    }

    #[test]
    fn only_the_right_code_completes_a_join() {
        let joiner = Identity::from_secret([4; 32]);
        let inviter = Identity::from_secret([5; 32]);
        let exchange = |joiner_code: &str, inviter_code: &str| {
            let (a, msg_a) = JoinPake::joiner(joiner_code);
            let (b, msg_b) = JoinPake::inviter(inviter_code);
            let (key_a, key_b) = (a.finish(&msg_b).unwrap(), b.finish(&msg_a).unwrap());
            (
                Handshake::join_initiator(&joiner, &key_a).unwrap(),
                Handshake::join_responder(&inviter, &key_b).unwrap(),
            )
        };
        // The same code as typed (case and dashes do not matter): each
        // side learns the other's identity.
        let (i, r) = exchange("k7f3q-9qx2m", "K7F3Q9QX2M");
        let ((_, _, seen_inviter), (_, _, seen_joiner)) = run(i, r, |_| true).unwrap();
        assert_eq!((seen_inviter, seen_joiner), (inviter.id(), joiner.id()));
        // Another code: the inviting site cannot read the first message.
        let (mut i, mut r) = exchange("K7F3Q-9QX2M", "K7F3Q-9QX2N");
        assert_eq!(
            r.read_message(&i.write_message().unwrap()),
            Err(ChannelError::Handshake)
        );
        // A message of another length is no SPAKE2 message.
        let (b, _) = JoinPake::inviter("K7F3Q-9QX2M");
        assert!(b.finish(&[0x41; 32]).is_err());
        assert_eq!(selector("k7-f3q"), Some(*b"K7"));
        assert_eq!(selector("k"), None);
    }

    /// Whoever recorded a whole join cannot tell the right code from a
    /// wrong one with it: the key hangs on a secret of each side that never
    /// left it, not only on the code and the messages. With the right code
    /// and either side's part played again against the recorded messages
    /// the recorded handshake opens as little as with any other.
    #[test]
    fn a_recorded_join_is_nothing_to_try_codes_on() {
        const CODE: &str = "K7F3Q-9QX2M";
        let joiner = Identity::from_secret([4; 32]);
        let inviter = Identity::from_secret([5; 32]);
        let (a, msg_a) = JoinPake::joiner(CODE);
        let (b, msg_b) = JoinPake::inviter(CODE);
        let (key_a, key_b) = (a.finish(&msg_b).unwrap(), b.finish(&msg_a).unwrap());
        let mut i = Handshake::join_initiator(&joiner, &key_a).unwrap();
        let mut r = Handshake::join_responder(&inviter, &key_b).unwrap();
        let first = i.write_message().unwrap();
        r.read_message(&first).unwrap();

        let opens = |key: &JoinKey| {
            Handshake::join_responder(&inviter, key)
                .unwrap()
                .read_message(&first)
                .is_ok()
        };
        assert!(opens(&key_b), "the inviting site's own key does");
        for code in [CODE, "K7F3Q-9QX2N"] {
            let (joins, _) = JoinPake::joiner(code);
            let (invites, _) = JoinPake::inviter(code);
            for (played, recorded) in [(joins, &msg_b), (invites, &msg_a)] {
                let mut key = played.finish(recorded).unwrap();
                // (With the recorded messages in the prologue, as there.)
                key.prologue.clone_from(&key_b.prologue);
                assert!(!opens(&key), "{code}");
                assert_ne!(key.psk, key_b.psk, "{code}");
            }
        }
    }
}
