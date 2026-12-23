//! XEdDSA: Ed25519-style signatures made with an X25519 key pair, as
//! specified by Signal (<https://signal.org/docs/specifications/xeddsa/>).
//! A site signs with the key its identity is; no second key goes around.
//!
//! Signing follows the specification: where the Edwards form of the key
//! pair has a negative public key, the private scalar is negated, so that
//! the public key's sign bit is 0 and the top bit of every signature stays
//! 0. Checking also takes a signature whose top bit carries the sign of the
//! Edwards public key (the form of libsignal, whose test vectors check
//! here).

use curve25519_dalek::edwards::EdwardsPoint;
use curve25519_dalek::montgomery::MontgomeryPoint;
use curve25519_dalek::scalar::{Scalar, clamp_integer};
use sha2::{Digest as _, Sha512};

/// Bytes of a signature: the point R, then the scalar s.
pub const SIGNATURE_LEN: usize = 64;
/// Bytes of the random input of a signature.
pub const RANDOM_LEN: usize = 64;

/// A signature.
pub type Signature = [u8; SIGNATURE_LEN];

/// SHA-512 over the parts (with the prefix of `hash_1` of the
/// specification, 2^256 - 2 in little endian, where `first` is set),
/// reduced to a scalar.
fn hash(first: bool, parts: &[&[u8]]) -> Scalar {
    let mut h = Sha512::new();
    if first {
        let mut prefix = [0xffu8; 32];
        prefix[0] = 0xfe;
        h.update(prefix);
    }
    for part in parts {
        h.update(part);
    }
    let wide: [u8; 64] = h.finalize().into();
    Scalar::from_bytes_mod_order_wide(&wide)
}

/// Signs the concatenation of `message` with the X25519 private key
/// `secret` (as stored: it is clamped here); `random` are 64 fresh random
/// bytes.
pub fn sign(secret: &[u8; 32], message: &[&[u8]], random: &[u8; RANDOM_LEN]) -> Signature {
    // calculate_key_pair: the Edwards key pair with a sign bit of 0.
    let k = Scalar::from_bytes_mod_order(clamp_integer(*secret));
    let mut cap_a = EdwardsPoint::mul_base(&k).compress().to_bytes();
    let a = if cap_a[31] & 0x80 == 0 { k } else { -k };
    cap_a[31] &= 0x7f;
    // r = hash_1(a || M || Z), R = rB, h = hash(R || A || M), s = r + ha.
    let mut parts: Vec<&[u8]> = Vec::with_capacity(message.len() + 2);
    parts.push(a.as_bytes());
    parts.extend_from_slice(message);
    parts.push(random);
    let r = hash(true, &parts);
    let cap_r = EdwardsPoint::mul_base(&r).compress().to_bytes();
    let mut parts: Vec<&[u8]> = Vec::with_capacity(message.len() + 2);
    parts.push(&cap_r);
    parts.push(&cap_a);
    parts.extend_from_slice(message);
    let h = hash(false, &parts);
    let s = r + h * a;
    let mut out = [0u8; SIGNATURE_LEN];
    out[..32].copy_from_slice(&cap_r);
    out[32..].copy_from_slice(s.as_bytes());
    out
}

/// True if `u` (little endian) is below the field prime 2^255 - 19.
fn canonical(u: &[u8; 32]) -> bool {
    if u[31] & 0x80 != 0 {
        return false;
    }
    u[31] < 0x7f || u[1..31].iter().any(|b| *b != 0xff) || u[0] < 0xed
}

/// True if `signature` is a signature of the concatenation of `message` by
/// the X25519 public key `public`.
pub fn verify(public: &[u8; 32], message: &[&[u8]], signature: &Signature) -> bool {
    if !canonical(public) {
        return false;
    }
    let Some(a_point) = MontgomeryPoint(*public).to_edwards(signature[63] >> 7) else {
        return false;
    };
    // A key of small order: anyone could sign for it.
    if a_point.is_small_order() {
        return false;
    }
    let cap_a = a_point.compress().to_bytes();
    let mut cap_r = [0u8; 32];
    cap_r.copy_from_slice(&signature[..32]);
    let mut s = [0u8; 32];
    s.copy_from_slice(&signature[32..]);
    s[31] &= 0x7f;
    // s below the group order: s + order would check too, and the same
    // signature would go around in two forms.
    let Some(s) = Option::<Scalar>::from(Scalar::from_canonical_bytes(s)) else {
        return false;
    };
    let mut parts: Vec<&[u8]> = Vec::with_capacity(message.len() + 2);
    parts.push(&cap_r);
    parts.push(&cap_a);
    parts.extend_from_slice(message);
    let h = hash(false, &parts);
    let check = EdwardsPoint::vartime_double_scalar_mul_basepoint(&h, &-a_point, &s);
    check.compress().to_bytes() == cap_r
}

/// True if `public` is a key a box can hold: an X25519 public key below the
/// field prime whose Edwards point is in the subgroup of prime order. A
/// point of small order would let anyone sign and gives no tunnel keys; one
/// with a torsion part is an alias of another key.
pub fn is_key(public: &[u8; 32]) -> bool {
    canonical(public)
        && MontgomeryPoint(*public)
            .to_edwards(0)
            .is_some_and(|p| !p.is_small_order() && p.is_torsion_free())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Identity;

    // The known-answer test of libsignal (rust/core/src/curve/curve25519.rs,
    // `test_signature`): a signature of libsignal's form.
    const ALICE_PRIVATE: [u8; 32] = [
        0xc0, 0x97, 0x24, 0x84, 0x12, 0xe5, 0x8b, 0xf0, 0x5d, 0xf4, 0x87, 0x96, 0x82, 0x05, 0x13,
        0x27, 0x94, 0x17, 0x8e, 0x36, 0x76, 0x37, 0xf5, 0x81, 0x8f, 0x81, 0xe0, 0xe6, 0xce, 0x73,
        0xe8, 0x65,
    ];
    const ALICE_PUBLIC: [u8; 32] = [
        0xab, 0x7e, 0x71, 0x7d, 0x4a, 0x16, 0x3b, 0x7d, 0x9a, 0x1d, 0x80, 0x71, 0xdf, 0xe9, 0xdc,
        0xf8, 0xcd, 0xcd, 0x1c, 0xea, 0x33, 0x39, 0xb6, 0x35, 0x6b, 0xe8, 0x4d, 0x88, 0x7e, 0x32,
        0x2c, 0x64,
    ];
    const ALICE_EPHEMERAL_PUBLIC: [u8; 33] = [
        0x05, 0xed, 0xce, 0x9d, 0x9c, 0x41, 0x5c, 0xa7, 0x8c, 0xb7, 0x25, 0x2e, 0x72, 0xc2, 0xc4,
        0xa5, 0x54, 0xd3, 0xeb, 0x29, 0x48, 0x5a, 0x0e, 0x1d, 0x50, 0x31, 0x18, 0xd1, 0xa8, 0x2d,
        0x99, 0xfb, 0x4a,
    ];
    const ALICE_SIGNATURE: Signature = [
        0x5d, 0xe8, 0x8c, 0xa9, 0xa8, 0x9b, 0x4a, 0x11, 0x5d, 0xa7, 0x91, 0x09, 0xc6, 0x7c, 0x9c,
        0x74, 0x64, 0xa3, 0xe4, 0x18, 0x02, 0x74, 0xf1, 0xcb, 0x8c, 0x63, 0xc2, 0x98, 0x4e, 0x28,
        0x6d, 0xfb, 0xed, 0xe8, 0x2d, 0xeb, 0x9d, 0xcd, 0x9f, 0xae, 0x0b, 0xfb, 0xb8, 0x21, 0x56,
        0x9b, 0x3d, 0x90, 0x01, 0xbd, 0x81, 0x30, 0xcd, 0x11, 0xd4, 0x86, 0xce, 0xf0, 0x47, 0xbd,
        0x60, 0xb8, 0x6e, 0x88,
    ];

    #[test]
    fn the_test_vector_of_libsignal_checks() {
        let alice = Identity::from_secret(ALICE_PRIVATE);
        assert_eq!(alice.id().as_bytes(), &ALICE_PUBLIC, "the same X25519 key");
        let message: [&[u8]; 1] = [&ALICE_EPHEMERAL_PUBLIC];
        assert!(verify(&ALICE_PUBLIC, &message, &ALICE_SIGNATURE));
        // Every changed bit fails.
        for i in 0..SIGNATURE_LEN {
            let mut bad = ALICE_SIGNATURE;
            bad[i] ^= 0x01;
            assert!(!verify(&ALICE_PUBLIC, &message, &bad), "byte {i}");
        }
        let mut other = ALICE_EPHEMERAL_PUBLIC;
        other[5] ^= 1;
        assert!(!verify(&ALICE_PUBLIC, &[&other], &ALICE_SIGNATURE));
    }

    #[test]
    fn a_signature_checks_with_the_public_key_only() {
        for seed in 1..=20u8 {
            let me = Identity::from_secret([seed; 32]);
            let message: [&[u8]; 2] = [b"wanderlan ", &[seed; 7]];
            let sig = me.sign(&message, &[seed.wrapping_mul(3); RANDOM_LEN]);
            assert_eq!(sig[63] & 0x80, 0, "the sign bit is 0 (the specification)");
            assert!(verify(me.id().as_bytes(), &message, &sig), "seed {seed}");
            // The parts concatenate.
            assert!(verify(
                me.id().as_bytes(),
                &[b"wander", b"lan ", &[seed; 7]],
                &sig
            ));
            // Another random input: another signature, as good.
            let again = me.sign(&message, &[0x55; RANDOM_LEN]);
            assert_ne!(again, sig);
            assert!(verify(me.id().as_bytes(), &message, &again));
            // Another key or message fails.
            let other = Identity::from_secret([seed.wrapping_add(100); 32]);
            assert!(!verify(other.id().as_bytes(), &message, &sig));
            assert!(!verify(me.id().as_bytes(), &[b"wanderlan!"], &sig));
        }
    }

    #[test]
    fn malformed_keys_and_signatures_fail() {
        let me = Identity::from_secret([9; 32]);
        let sig = me.sign(&[b"x"], &[1; RANDOM_LEN]);
        // s of 2^253 or more.
        let mut big = sig;
        big[63] |= 0x20;
        assert!(!verify(me.id().as_bytes(), &[b"x"], &big));
        // s plus the group order (the same signature in another form).
        const ORDER: [u8; 32] = [
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
            0xde, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
        ];
        let mut other = sig;
        let mut carry = 0u16;
        for (i, byte) in ORDER.iter().enumerate() {
            let [low, high] = (u16::from(other[32 + i]) + u16::from(*byte) + carry).to_le_bytes();
            other[32 + i] = low;
            carry = u16::from(high);
        }
        assert_eq!(carry, 0);
        assert!(!verify(me.id().as_bytes(), &[b"x"], &other));
        // Keys: one a box holds; the points 0 and 1 (of small order).
        assert!(is_key(me.id().as_bytes()));
        assert!(!is_key(&[0; 32]));
        let mut one = [0u8; 32];
        one[0] = 1;
        assert!(!is_key(&one));
        // A u that is not below the prime (2^255 - 19 itself).
        let mut prime = [0xffu8; 32];
        prime[0] = 0xed;
        prime[31] = 0x7f;
        assert!(!verify(&prime, &[b"x"], &sig));
        assert!(canonical(&{
            let mut below = prime;
            below[0] = 0xec;
            below
        }));
        assert!(!verify(&[0xff; 32], &[b"x"], &sig));
        assert!(!verify(&[0; 32], &[b"x"], &sig));
    }

    /// A key with a torsion part is no identity: X25519 drops that part,
    /// so the holder of one key could pass for up to eight sites.
    #[test]
    fn a_key_with_a_torsion_part_is_no_identity() {
        use curve25519_dalek::constants::EIGHT_TORSION;
        let me = Identity::from_secret([7; 32]);
        let point = MontgomeryPoint(*me.id().as_bytes()).to_edwards(0).unwrap();
        assert!(is_key(&point.to_montgomery().to_bytes()));
        for torsion in &EIGHT_TORSION[1..] {
            let mixed = (point + torsion).to_montgomery().to_bytes();
            assert!(!is_key(&mixed), "{mixed:02x?}");
        }
    }
}
