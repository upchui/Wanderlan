//! Site identities and the keys of a tunnel.
//!
//! Every site has an X25519 key pair; its public key is the identity of the
//! site (`id` in `network.toml`), like a WireGuard public key. The two sites
//! of a tunnel derive the keys of that tunnel from their key pairs
//! (Diffie-Hellman), so no key ever travels over the network or is written
//! to `network.toml`, and no third site knows them. Per tunnel there are
//!
//! * the VNI of its VXLAN tunnel (the kernel drops frames with another one),
//! * the probe key (an HMAC tag on every probe: the peer proves that it
//!   holds its private key),
//! * the sync key (an HMAC tag on the configuration exchange),
//! * the key of the encrypted probes (XChaCha20-Poly1305) and
//! * the preshared key of the tunnel's WireGuard peer.
//!
//! The VNI travels in every tunnel packet; it tells boxes apart (a second
//! box behind the same NAT, a cloned machine) but is no secret. The other
//! keys never travel. The WireGuard devices of a site have a key pair of
//! their own, derived from the identity ([`Identity::wireguard_secret`]):
//! the key that signs never goes into the kernel.
//!
//! A site also signs with its key pair ([`Identity::sign`], XEdDSA, see
//! [`crate::xeddsa`]): every site checks a signature with the identity
//! alone ([`SiteId::verify`]).

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;
use std::sync::Arc;

use hkdf::Hkdf;
use hmac::{Hmac, KeyInit as _, Mac as _};
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize as _, Zeroizing};

/// Bytes of a public or private key.
pub const KEY_LEN: usize = 32;
/// Characters of a key as text (base64 with padding, like WireGuard keys).
pub const KEY_TEXT_LEN: usize = 44;
/// Characters of the short form of an identity shown in the UI.
pub const FINGERPRINT_LEN: usize = 8;
/// Bytes of an HMAC tag (HMAC-SHA256, truncated).
pub const TAG_LEN: usize = 16;

/// An HMAC tag.
pub type Tag = [u8; TAG_LEN];

/// Salt of the key derivation; a new version changes every derived key.
const SALT: &[u8] = b"wanderlan identity v1";
/// Salt of the WireGuard key of a site ([`Identity::wireguard_secret`]).
const WIREGUARD_SALT: &[u8] = b"wanderlan wireguard v1";

/// The identity of a site: its X25519 public key.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SiteId([u8; KEY_LEN]);

impl SiteId {
    /// The identity with these key bytes.
    pub const fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    /// The key bytes.
    pub const fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    /// The first characters of the identity, to tell sites apart in the UI
    /// (also found with a text search in `network.toml`).
    pub fn fingerprint(&self) -> String {
        let mut text = self.to_string();
        text.truncate(FINGERPRINT_LEN);
        text
    }

    /// The identity a site of an older version has until it claims its own
    /// (it never had one), and that of a name in a file of an older format
    /// that no site of the file has (a manager a client does not see): made
    /// of its name, so that every site gives it the same and the name can
    /// be told again ([`Self::provisional_name`]). Nobody holds its key; its
    /// tunnels have no keys.
    pub fn provisional(name: &str) -> Self {
        let mut out = [0u8; KEY_LEN];
        out[..PROVISIONAL.len()].copy_from_slice(PROVISIONAL);
        let bytes = name.as_bytes();
        let start = PROVISIONAL.len() + 1;
        let room = KEY_LEN - start;
        if bytes.len() <= room {
            out[PROVISIONAL.len()] = bytes.len() as u8;
            out[start..start + bytes.len()].copy_from_slice(bytes);
        } else {
            // Longer than any valid name: only to tell it apart.
            out[PROVISIONAL.len()] = u8::MAX;
            let digest: [u8; 32] = <Sha256 as sha2::Digest>::digest(bytes).into();
            out[start..].copy_from_slice(&digest[..room]);
        }
        Self(out)
    }

    /// True for a provisional identity ([`Self::provisional`]).
    pub fn is_provisional(&self) -> bool {
        self.0.starts_with(PROVISIONAL)
    }

    /// The name a provisional identity was made of.
    pub fn provisional_name(&self) -> Option<&str> {
        if !self.is_provisional() {
            return None;
        }
        let len = usize::from(self.0[PROVISIONAL.len()]);
        let start = PROVISIONAL.len() + 1;
        let name = self.0.get(start..start + len)?;
        let padding = self.0.get(start + len..)?;
        padding
            .iter()
            .all(|b| *b == 0)
            .then(|| std::str::from_utf8(name).ok())
            .flatten()
    }

    /// True if `signature` is a signature of this identity over the
    /// concatenation of `message` ([`Identity::sign`]). A provisional
    /// identity signs nothing.
    pub fn verify(&self, message: &[&[u8]], signature: &crate::xeddsa::Signature) -> bool {
        !self.is_provisional() && crate::xeddsa::verify(&self.0, message, signature)
    }

    /// The part of interface names that stands for this identity:
    /// [`IFNAME_PART_LEN`] characters of lowercase base32 (65 bits), which
    /// never contain `-`. A provisional identity begins like every other
    /// one: its part is taken from a hash of it.
    pub fn ifname_part(&self) -> String {
        const BASE32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
        let bytes: [u8; KEY_LEN] = if self.is_provisional() {
            <Sha256 as sha2::Digest>::digest(self.0).into()
        } else {
            self.0
        };
        let mut out = String::with_capacity(IFNAME_PART_LEN);
        let (mut acc, mut bits) = (0u32, 0u32);
        for &byte in &bytes {
            acc = (acc << 8) | u32::from(byte);
            bits += 8;
            while bits >= 5 && out.len() < IFNAME_PART_LEN {
                bits -= 5;
                out.push(char::from(BASE32[((acc >> bits) & 31) as usize]));
            }
            acc &= (1 << bits) - 1;
            if out.len() == IFNAME_PART_LEN {
                break;
            }
        }
        out
    }
}

/// Start of the provisional identities ([`SiteId::provisional`]); a real key
/// begins so with a chance of 2^-64.
const PROVISIONAL: &[u8] = b"wanderl\0";
/// Characters of [`SiteId::ifname_part`].
pub const IFNAME_PART_LEN: usize = 13;

/// Tests name their sites: a name stands for its provisional identity.
#[cfg(test)]
impl From<&str> for SiteId {
    fn from(name: &str) -> Self {
        Self::provisional(name)
    }
}

impl serde::Serialize for SiteId {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> serde::Deserialize<'de> for SiteId {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

impl fmt::Display for SiteId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&base64_encode(&self.0))
    }
}

impl fmt::Debug for SiteId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SiteId({self})")
    }
}

/// Why a text is not an identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdError;

impl fmt::Display for IdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "not a wanderlan identity ({KEY_TEXT_LEN} characters of base64, ending in \"=\")"
        )
    }
}

impl std::error::Error for IdError {}

impl FromStr for SiteId {
    type Err = IdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        base64_decode_key(s.trim()).map(Self).ok_or(IdError)
    }
}

/// The key pair of this site.
pub struct Identity {
    secret: StaticSecret,
    id: SiteId,
}

impl Identity {
    /// The identity with this private key (32 random bytes), which is wiped
    /// here.
    pub fn from_secret(bytes: [u8; KEY_LEN]) -> Self {
        let bytes = Zeroizing::new(bytes);
        let secret = StaticSecret::from(*bytes);
        let id = SiteId(PublicKey::from(&secret).to_bytes());
        Self { secret, id }
    }

    /// Reads the private key as written by [`Identity::secret_text`].
    pub fn from_secret_text(text: &str) -> Result<Self, IdError> {
        base64_decode_key(text.trim())
            .map(Zeroizing::new)
            .map(|bytes| Self::from_secret(*bytes))
            .ok_or(IdError)
    }

    /// The private key as text (one line), for the identity file: wiped
    /// when it is dropped.
    pub fn secret_text(&self) -> Zeroizing<String> {
        let line = Zeroizing::new(base64_encode(self.secret.as_bytes()));
        // (Room for the end of the line: no copy is left behind.)
        let mut text = Zeroizing::new(String::with_capacity(line.len() + 1));
        text.push_str(&line);
        text.push('\n');
        text
    }

    /// The public identity.
    pub const fn id(&self) -> SiteId {
        self.id
    }

    /// The private key, for the static key of the encrypted control
    /// channel ([`crate::channel`]): never outside this crate.
    pub(crate) fn secret_bytes(&self) -> &[u8; KEY_LEN] {
        self.secret.as_bytes()
    }

    /// Signs the concatenation of `message` (XEdDSA); `random` are 64 fresh
    /// random bytes.
    pub fn sign(
        &self,
        message: &[&[u8]],
        random: &[u8; crate::xeddsa::RANDOM_LEN],
    ) -> crate::xeddsa::Signature {
        crate::xeddsa::sign(self.secret.as_bytes(), message, random)
    }

    /// The private key of this site's WireGuard devices: HKDF-SHA256 of the
    /// identity's private key, so that the key that signs never goes into
    /// the kernel. The raw bytes; WireGuard clamps them, as X25519 does
    /// ([`Self::wireguard_public`]).
    pub fn wireguard_secret(&self) -> WgSecret {
        let hkdf = Hkdf::<Sha256>::new(Some(WIREGUARD_SALT), self.secret.as_bytes());
        let mut out = WgSecret([0u8; KEY_LEN]);
        // 32 bytes are far below what HKDF-SHA256 gives (255 * 32): never
        // an error.
        let _ = hkdf.expand(b"private key", &mut out.0);
        out
    }

    /// The public key of [`Self::wireguard_secret`] (X25519 with the base
    /// point): what the peers put into their WireGuard devices for this
    /// site.
    pub fn wireguard_public(&self) -> [u8; KEY_LEN] {
        self.wireguard_secret().public_key()
    }

    /// The keys of the tunnel to `peer`. `None` for this site's own identity
    /// and for keys no real peer has (a low-order point gives a shared
    /// secret everybody knows).
    pub fn pair(&self, peer: &SiteId) -> Option<PairKeys> {
        if *peer == self.id {
            return None;
        }
        let shared = self.secret.diffie_hellman(&PublicKey::from(peer.0));
        if !shared.was_contributory() {
            return None;
        }
        // Both sites put the two identities in the same order.
        let (low, high) = if self.id < *peer {
            (&self.id, peer)
        } else {
            (peer, &self.id)
        };
        let hkdf = Hkdf::<Sha256>::new(Some(SALT), shared.as_bytes());
        let expand = |label: &[u8], out: &mut [u8]| {
            hkdf.expand_multi_info(&[b"wanderlan pair ", label, &low.0, &high.0], out)
                .is_ok()
        };
        let mut vni = [0u8; 3];
        // Wiped at every way out of here.
        let mut probe = Zeroizing::new([0u8; KEY_LEN]);
        let mut sync = Zeroizing::new([0u8; KEY_LEN]);
        let mut probe_aead = Zeroizing::new([0u8; KEY_LEN]);
        let mut wireguard_psk = Zeroizing::new([0u8; KEY_LEN]);
        if !(expand(b"vni", &mut vni)
            && expand(b"probe", &mut *probe)
            && expand(b"sync", &mut *sync)
            && expand(b"wlp4", &mut *probe_aead)
            && expand(b"wireguard psk", &mut *wireguard_psk))
        {
            return None;
        }
        Some(PairKeys {
            // 24 bits; 0 would read as "no VNI" in some tools.
            vni: u32::from_be_bytes([0, vni[0], vni[1], vni[2]]).max(1),
            probe: Hmac::<Sha256>::new_from_slice(&*probe).ok()?,
            sync: Hmac::<Sha256>::new_from_slice(&*sync).ok()?,
            probe_aead: *probe_aead,
            wireguard_psk: *wireguard_psk,
        })
    }
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// A private key of a WireGuard device ([`Identity::wireguard_secret`]), on
/// its way into the kernel: wiped when it is dropped, never in the debug
/// output.
#[derive(Clone, PartialEq, Eq)]
pub struct WgSecret([u8; KEY_LEN]);

impl WgSecret {
    /// The key with these bytes.
    pub const fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    /// The key bytes.
    pub const fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    /// The public key of this private key (X25519 with the base point, as
    /// WireGuard computes it).
    pub fn public_key(&self) -> [u8; KEY_LEN] {
        x25519_dalek::x25519(self.0, x25519_dalek::X25519_BASEPOINT_BYTES)
    }
}

impl Drop for WgSecret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for WgSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WgSecret(..)")
    }
}

/// What a site knows about the identity of a peer it has keys for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PeerIdentity {
    /// No authenticated answer yet: the tunnel waits.
    #[default]
    Waiting,
    /// It answered with a valid tag: the right box.
    Confirmed,
    /// Something at its address answers, but with another key (another
    /// box at that address, or a box that was reset).
    WrongKey,
}

/// The keys of the tunnel between two sites. The HMAC states are keyed once;
/// every tag clones them. All of it is wiped when it is dropped: the raw
/// keys below, the HMAC states (and their clones) by the `zeroize` feature
/// of their crates.
#[derive(Clone)]
pub struct PairKeys {
    vni: u32,
    probe: Hmac<Sha256>,
    sync: Hmac<Sha256>,
    probe_aead: [u8; KEY_LEN],
    wireguard_psk: [u8; KEY_LEN],
}

impl PairKeys {
    /// The VNI of the tunnel (the same at both ends; 24 bits, never 0).
    pub const fn vni(&self) -> u32 {
        self.vni
    }

    /// The tag of a probe over the concatenation of `parts`.
    pub fn probe_tag(&self, parts: &[&[u8]]) -> Tag {
        tag(&self.probe, parts)
    }

    /// True if `tag` is the probe tag over `parts` (constant time).
    pub fn probe_verify(&self, parts: &[&[u8]], tag: &[u8]) -> bool {
        verify(&self.probe, parts, tag)
    }

    /// The tag of a sync message over the concatenation of `parts`.
    pub fn sync_tag(&self, parts: &[&[u8]]) -> Tag {
        tag(&self.sync, parts)
    }

    /// True if `tag` is the sync tag over `parts` (constant time).
    pub fn sync_verify(&self, parts: &[&[u8]], tag: &[u8]) -> bool {
        verify(&self.sync, parts, tag)
    }

    /// The key of the encrypted probes (XChaCha20-Poly1305, `WLP4`); the
    /// same at both ends.
    pub const fn probe_aead_key(&self) -> &[u8; KEY_LEN] {
        &self.probe_aead
    }

    /// The preshared key of the WireGuard peer of the tunnel, on top of
    /// the key pairs of the devices; the same at both ends.
    pub const fn wireguard_psk(&self) -> &[u8; KEY_LEN] {
        &self.wireguard_psk
    }
}

impl Drop for PairKeys {
    fn drop(&mut self) {
        self.probe_aead.zeroize();
        self.wireguard_psk.zeroize();
    }
}

impl fmt::Debug for PairKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PairKeys { .. }")
    }
}

fn tag(mac: &Hmac<Sha256>, parts: &[&[u8]]) -> Tag {
    let mut mac = mac.clone();
    for part in parts {
        mac.update(part);
    }
    let full = mac.finalize().into_bytes();
    let mut out = [0u8; TAG_LEN];
    out.copy_from_slice(&full[..TAG_LEN]);
    out
}

fn verify(mac: &Hmac<Sha256>, parts: &[&[u8]], tag: &[u8]) -> bool {
    if tag.len() != TAG_LEN {
        return false;
    }
    let mut mac = mac.clone();
    for part in parts {
        mac.update(part);
    }
    mac.verify_truncated_left(tag).is_ok()
}

/// The derived keys of this site towards its peers, cached: one
/// Diffie-Hellman per peer and identity change.
#[derive(Debug, Clone)]
pub struct Keyring {
    me: Arc<Identity>,
    pairs: BTreeMap<SiteId, Option<Arc<PairKeys>>>,
}

impl Keyring {
    /// A keyring for this site's identity.
    pub fn new(me: Arc<Identity>) -> Self {
        Self {
            me,
            pairs: BTreeMap::new(),
        }
    }

    /// This site's identity.
    pub fn me(&self) -> &Arc<Identity> {
        &self.me
    }

    /// Keeps the keys of exactly these peers, deriving the missing ones.
    pub fn update<'a>(&mut self, peers: impl IntoIterator<Item = &'a SiteId>) {
        let wanted: Vec<SiteId> = peers.into_iter().copied().collect();
        self.pairs.retain(|id, _| wanted.contains(id));
        for id in wanted {
            let me = &self.me;
            self.pairs
                .entry(id)
                .or_insert_with(|| me.pair(&id).map(Arc::new));
        }
    }

    /// The keys towards `peer`, if it is one of the peers of
    /// [`Keyring::update`] and a valid identity.
    pub fn get(&self, peer: &SiteId) -> Option<Arc<PairKeys>> {
        self.pairs.get(peer).cloned().flatten()
    }
}

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard base64 with padding.
pub(crate) fn base64_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for (i, shift) in [18u32, 12, 6, 0].into_iter().enumerate() {
            if i <= chunk.len() {
                out.push(char::from(ALPHABET[((n >> shift) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Decodes exactly one key in the canonical form [`base64_encode`] writes.
fn base64_decode_key(text: &str) -> Option<[u8; KEY_LEN]> {
    base64_decode(text)
}

/// Decodes exactly `N` bytes in the canonical form [`base64_encode`]
/// writes (the padding there, the unused low bits zero).
pub(crate) fn base64_decode<const N: usize>(text: &str) -> Option<[u8; N]> {
    let bytes = text.as_bytes();
    let padding = (3 - N % 3) % 3;
    let len = N.div_ceil(3) * 4;
    if bytes.len() != len || bytes[len - padding..].iter().any(|c| *c != b'=') {
        return None;
    }
    let value = |c: u8| ALPHABET.iter().position(|&a| a == c).map(|v| v as u32);
    let mut out = [0u8; N];
    let mut acc: u32 = 0;
    let mut bits = 0;
    let mut n = 0;
    for &c in &bytes[..len - padding] {
        acc = (acc << 6) | value(c)?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            *out.get_mut(n)? = (acc >> bits) as u8;
            n += 1;
            acc &= (1 << bits) - 1;
        }
    }
    // The bits after the last byte must be zero (canonical).
    (n == N && acc == 0).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity(seed: u8) -> Identity {
        Identity::from_secret([seed; KEY_LEN])
    }

    #[test]
    fn an_identity_reads_back_from_its_text() {
        let me = identity(7);
        let text = me.id().to_string();
        assert_eq!(text.len(), KEY_TEXT_LEN);
        assert!(text.ends_with('='));
        assert_eq!(text.parse::<SiteId>().unwrap(), me.id());
        assert_eq!(format!(" {text}\n").parse::<SiteId>().unwrap(), me.id());
        let again = Identity::from_secret_text(&me.secret_text()).unwrap();
        assert_eq!(again.id(), me.id());
        assert_eq!(me.id().fingerprint(), text[..FINGERPRINT_LEN]);
    }

    #[test]
    fn base64_matches_the_standard_encoding() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
        // A WireGuard-style key of 32 zero bytes.
        assert_eq!(
            base64_encode(&[0u8; 32]),
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        );
    }

    #[test]
    fn only_canonical_keys_are_identities() {
        let good = identity(1).id().to_string();
        for bad in [
            "",
            "short=",
            &good[..KEY_TEXT_LEN - 1],
            &format!("{good}A"),
            &good.replace('=', "A"),
            // Not base64.
            &format!("{}!=", &good[..KEY_TEXT_LEN - 2]),
            // The unused low bits of the last character set.
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB=",
        ] {
            assert!(bad.parse::<SiteId>().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn longer_values_read_back_from_base64() {
        let bytes: [u8; 64] = std::array::from_fn(|i| (i * 7) as u8);
        let text = base64_encode(&bytes);
        assert_eq!(text.len(), 88);
        assert_eq!(base64_decode::<64>(&text), Some(bytes));
        assert_eq!(base64_decode::<64>(&text[..87]), None);
        assert_eq!(base64_decode::<3>("Zm9v"), Some(*b"foo"));
        assert_eq!(base64_decode::<2>("Zm8="), Some(*b"fo"));
        assert_eq!(base64_decode::<2>("Zm9="), None, "unused bits set");
    }

    #[test]
    fn a_site_signs_and_every_site_checks_with_its_identity() {
        let me = identity(4);
        let sig = me.sign(&[b"network"], &[7; crate::xeddsa::RANDOM_LEN]);
        assert!(me.id().verify(&[b"net", b"work"], &sig));
        assert!(!identity(5).id().verify(&[b"network"], &sig));
        assert!(!SiteId::provisional("x").verify(&[b"network"], &sig));
    }

    #[test]
    fn provisional_identities_and_interface_names() {
        assert_eq!(SiteId::provisional("hq"), SiteId::provisional("hq"));
        assert_ne!(SiteId::provisional("hq"), SiteId::provisional("hq2"));
        assert_eq!(SiteId::provisional("hq").provisional_name(), Some("hq"));
        assert!(SiteId::provisional("hq").is_provisional());
        assert!(!identity(1).id().is_provisional());
        assert_eq!(identity(1).id().provisional_name(), None);
        let long = "x".repeat(40);
        assert!(SiteId::provisional(&long).is_provisional());
        assert_eq!(SiteId::provisional(&long).provisional_name(), None);
        assert_eq!(SiteId::from_bytes([0; 32]).ifname_part(), "aaaaaaaaaaaaa");
        assert_ne!(
            SiteId::provisional("a").ifname_part(),
            SiteId::provisional("b").ifname_part()
        );
        let part = identity(1).id().ifname_part();
        assert_eq!(part.len(), IFNAME_PART_LEN);
        assert!(
            part.bytes()
                .all(|c| c.is_ascii_lowercase() || (b'2'..=b'7').contains(&c))
        );
        let id = identity(1).id();
        let json = serde_json::to_string(&id).unwrap();
        assert_eq!(serde_json::from_str::<SiteId>(&json).unwrap(), id);
    }

    #[test]
    fn both_sites_derive_the_same_keys() {
        let a = identity(1);
        let b = identity(2);
        let ab = a.pair(&b.id()).unwrap();
        let ba = b.pair(&a.id()).unwrap();
        assert_eq!(ab.vni(), ba.vni());
        assert!(ab.vni() > 0 && ab.vni() < 1 << 24);
        let parts: [&[u8]; 2] = [b"probe", b"payload"];
        let tag = ab.probe_tag(&parts);
        assert!(ba.probe_verify(&parts, &tag));
        assert!(!ba.sync_verify(&parts, &tag), "probe and sync keys differ");
        assert!(ba.sync_verify(&parts, &ab.sync_tag(&parts)));
    }

    #[test]
    fn the_wireguard_keys_and_the_new_pair_keys_derive_the_same_everywhere() {
        let (a, b) = (identity(1), identity(2));
        let secret = a.wireguard_secret();
        assert_eq!(secret, identity(1).wireguard_secret(), "deterministic");
        assert_ne!(
            secret.as_bytes(),
            a.secret.as_bytes(),
            "not the identity's key"
        );
        assert_ne!(secret, b.wireguard_secret());
        assert_eq!(
            a.wireguard_public(),
            x25519_dalek::x25519(*secret.as_bytes(), x25519_dalek::X25519_BASEPOINT_BYTES)
        );
        assert_ne!(&a.wireguard_public(), a.id().as_bytes());
        let (ab, ba) = (a.pair(&b.id()).unwrap(), b.pair(&a.id()).unwrap());
        assert_eq!(ab.probe_aead_key(), ba.probe_aead_key());
        assert_eq!(ab.wireguard_psk(), ba.wireguard_psk());
        assert_ne!(ab.probe_aead_key(), ab.wireguard_psk());
        let ac = a.pair(&identity(3).id()).unwrap();
        assert_ne!(ab.wireguard_psk(), ac.wireguard_psk());
        assert_eq!(format!("{secret:?}"), "WgSecret(..)");
    }

    #[test]
    fn another_pair_has_other_keys() {
        let a = identity(1);
        let b = identity(2);
        let c = identity(3);
        let ab = a.pair(&b.id()).unwrap();
        let ac = a.pair(&c.id()).unwrap();
        assert_ne!(ab.vni(), ac.vni());
        let parts: [&[u8]; 1] = [b"x"];
        assert!(!ac.probe_verify(&parts, &ab.probe_tag(&parts)));
    }

    #[test]
    fn a_changed_message_or_tag_fails() {
        let a = identity(1);
        let b = identity(2);
        let keys = a.pair(&b.id()).unwrap();
        let tag = keys.probe_tag(&[b"hello"]);
        assert!(
            keys.probe_verify(&[b"hel", b"lo"], &tag),
            "parts concatenate"
        );
        assert!(!keys.probe_verify(&[b"hellO"], &tag));
        let mut bad = tag;
        bad[3] ^= 1;
        assert!(!keys.probe_verify(&[b"hello"], &bad));
        assert!(!keys.probe_verify(&[b"hello"], &tag[..8]));
    }

    #[test]
    fn no_keys_towards_itself_or_a_weak_key() {
        let a = identity(1);
        assert!(a.pair(&a.id()).is_none());
        // The identity point and other low-order points.
        assert!(a.pair(&SiteId::from_bytes([0; KEY_LEN])).is_none());
        let mut one = [0u8; KEY_LEN];
        one[0] = 1;
        assert!(a.pair(&SiteId::from_bytes(one)).is_none());
    }

    #[test]
    fn the_keyring_keeps_only_the_current_peers() {
        let me = Arc::new(identity(1));
        let b = identity(2).id();
        let c = identity(3).id();
        let mut ring = Keyring::new(me);
        ring.update([&b, &c]);
        let kb = ring.get(&b).unwrap();
        ring.update([&b]);
        assert!(ring.get(&c).is_none());
        assert!(
            Arc::ptr_eq(&kb, &ring.get(&b).unwrap()),
            "cached, not derived again"
        );
        assert!(ring.get(&SiteId::from_bytes([9; KEY_LEN])).is_none());
    }

    /// How many bytes of `keys` that are not 0 are there, and how many of
    /// them still once it was dropped. Read through `/proc/self/mem`, as
    /// whoever gets at the memory of the daemon would.
    fn left_in_memory<T>(keys: Box<T>) -> (usize, usize) {
        use std::os::unix::fs::FileExt as _;
        let at = std::ptr::from_ref(&*keys).addr() as u64;
        let memory = std::fs::File::open("/proc/self/mem").unwrap();
        // (Both made before the drop: nothing here takes the freed memory.)
        let mut before = vec![0u8; size_of::<T>()];
        let mut after = before.clone();
        memory.read_exact_at(&mut before, at).unwrap();
        drop(keys);
        memory.read_exact_at(&mut after, at).unwrap();
        let secret = before.iter().filter(|b| **b != 0).count();
        let left = before
            .iter()
            .zip(&after)
            .filter(|(b, a)| **b != 0 && a == b)
            .count();
        (secret, left)
    }

    /// Keys that are dropped leave nothing of themselves in memory: neither
    /// the raw ones nor the states of the HMACs, which serve as their keys.
    #[test]
    fn dropped_pair_keys_leave_nothing_in_memory() {
        let keys = Box::new(identity(1).pair(&identity(2).id()).unwrap());
        // Two raw keys and two HMACs of two states each, 32 bytes every
        // one; the VNI (which is no secret) may stay.
        let (secret, left) = left_in_memory(keys);
        assert!(secret > 150, "{secret}");
        // (A byte may be the same by chance, where the allocator wrote.)
        assert!(left < 16, "{left} of {secret} bytes are still there");
    }

    /// Nor does the private key of the WireGuard devices.
    #[test]
    fn a_dropped_wireguard_key_leaves_nothing_in_memory() {
        let (secret, left) = left_in_memory(Box::new(identity(1).wireguard_secret()));
        assert!(secret > 24, "{secret}");
        // (The allocator takes 16 of its bytes.)
        assert!(left < 8, "{left} of {secret} bytes are still there");
    }

    /// Nor does the text of the private key, as the identity file holds it.
    #[test]
    fn a_dropped_key_text_leaves_nothing_in_memory() {
        use std::os::unix::fs::FileExt as _;
        let text = identity(1).secret_text();
        let at = text.as_ptr().addr() as u64;
        let memory = std::fs::File::open("/proc/self/mem").unwrap();
        let mut before = [0u8; KEY_TEXT_LEN + 1];
        let mut after = before;
        memory.read_exact_at(&mut before, at).unwrap();
        assert_eq!(&before[..], text.as_bytes());
        drop(text);
        memory.read_exact_at(&mut after, at).unwrap();
        let left = before.iter().zip(&after).filter(|(b, a)| a == b).count();
        // (The allocator takes 16 of its bytes.)
        assert!(left < 8, "{left} of {} bytes are still there", before.len());
    }

    #[test]
    fn the_private_key_is_not_in_the_debug_output() {
        let me = identity(5);
        let secret = me.secret_text();
        let debug = format!("{me:?}");
        assert!(!debug.contains(secret.trim()), "{debug}");
        assert!(debug.contains(&me.id().to_string()));
    }
}
