//! Zero-knowledge equality proofs over Ristretto255 (SPEC §50.4).
//!
//! Statements (all Fiat-Shamir, SHA-512 transcripts, no setup ceremony):
//! - Schnorr opening: knowledge of `(value, blinding)` behind a published
//!   Pedersen commitment, revealing nothing.
//! - Chaum-Pedersen cross-commitment equality: two commitments hide the
//!   same value (e.g. linkage across a pruned graph).
//!
//! Explicitly out of scope: withheld-subgraph validity, range proofs,
//! anything needing circuits or ceremony. Nonces MUST be fresh CSPRNG
//! output in production; deterministic nonces exist only for test vectors.

use curve25519_dalek::{
    constants::RISTRETTO_BASEPOINT_POINT, ristretto::RistrettoPoint, scalar::Scalar,
};
use sha2::{Digest, Sha512};

use crate::errors::VerifyError;

pub const DS_H: &[u8] = b"dpp-disclosure:v1:H";
pub const DS_VALUE: &[u8] = b"dpp-disclosure:v1:value";
pub const DS_OPEN: &[u8] = b"dpp-disclosure:v1:open-proof";
pub const DS_EQUAL: &[u8] = b"dpp-disclosure:v1:equal-proof";

/// Nothing-up-my-sleeve second generator.
pub fn h_generator() -> RistrettoPoint {
    RistrettoPoint::hash_from_bytes::<Sha512>(DS_H)
}

/// Map UTF-8 field content to a scalar (domain-separated).
pub fn value_scalar(value: &str) -> Scalar {
    let mut input = Vec::with_capacity(DS_VALUE.len() + value.len());
    input.extend_from_slice(DS_VALUE);
    input.extend_from_slice(value.as_bytes());
    Scalar::hash_from_bytes::<Sha512>(&input)
}

/// Pedersen commitment `C = m*G + r*H`.
pub fn commit(m: &Scalar, r: &Scalar) -> RistrettoPoint {
    RISTRETTO_BASEPOINT_POINT * m + h_generator() * r
}

/// Fresh random scalar from the OS RNG (production nonces/blindings).
pub fn random_scalar() -> Scalar {
    let mut wide = [0u8; 64];
    getrandom::getrandom(&mut wide).expect("OS RNG failure");
    Scalar::from_bytes_mod_order_wide(&wide)
}

pub fn compress_point(p: &RistrettoPoint) -> [u8; 32] {
    p.compress().to_bytes()
}

pub fn decompress_point(bytes: &[u8; 32]) -> Option<RistrettoPoint> {
    curve25519_dalek::ristretto::CompressedRistretto(*bytes).decompress()
}

pub fn encode_commitment(p: &RistrettoPoint) -> String {
    hex_of(&compress_point(p))
}

/// Decode + decompress a 64-hex commitment. Rejects non-canonical
/// encodings and non-group points.
pub fn decode_commitment(hex: &str) -> Result<RistrettoPoint, VerifyError> {
    let bytes = hex32(hex).ok_or_else(|| VerifyError::ParseError("bad commitment hex".into()))?;
    decompress_point(&bytes).ok_or_else(|| VerifyError::ParseError("bad commitment point".into()))
}

fn hex_of(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn hex32(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

fn challenge(parts: &[&[u8]]) -> Scalar {
    let mut h = Sha512::new();
    for p in parts {
        h.update(p);
    }
    let out: [u8; 64] = h.finalize().into();
    Scalar::from_bytes_mod_order_wide(&out)
}

fn scalar_bytes(s: &Scalar) -> [u8; 32] {
    s.to_bytes()
}

fn scalar_from_bytes(b: &[u8; 32]) -> Option<Scalar> {
    let ct = Scalar::from_canonical_bytes(*b);
    if bool::from(ct.is_some()) {
        Some(ct.unwrap())
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Schnorr opening proof: C = m*G + r*H.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct OpeningProof {
    pub commitment: [u8; 32],
    pub announce: [u8; 32],
    pub s1: [u8; 32],
    pub s2: [u8; 32],
}

pub fn prove_opening(m: &Scalar, r: &Scalar, a1: &Scalar, a2: &Scalar) -> OpeningProof {
    let c = commit(m, r);
    let a = commit(a1, a2);
    let chal = challenge(&[DS_OPEN, &compress_point(&c), &compress_point(&a)]);
    OpeningProof {
        commitment: compress_point(&c),
        announce: compress_point(&a),
        s1: scalar_bytes(&(a1 + chal * m)),
        s2: scalar_bytes(&(a2 + chal * r)),
    }
}

pub fn verify_opening(p: &OpeningProof) -> bool {
    let (Some(c), Some(a), Some(s1), Some(s2)) = (
        decompress_point(&p.commitment),
        decompress_point(&p.announce),
        scalar_from_bytes(&p.s1),
        scalar_from_bytes(&p.s2),
    ) else {
        return false;
    };
    let g = RISTRETTO_BASEPOINT_POINT;
    let h = h_generator();
    let chal = challenge(&[DS_OPEN, &p.commitment, &p.announce]);
    s1 * g + s2 * h == a + chal * c
}

// ---------------------------------------------------------------------------
// DLEQ cross-commitment equality: C1 = m*G + r1*H, C2 = m*G + r2*H.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct EqualProof {
    pub c1: [u8; 32],
    pub c2: [u8; 32],
    pub a1: [u8; 32],
    pub a2: [u8; 32],
    pub s1: [u8; 32],
    pub s2: [u8; 32],
    pub s3: [u8; 32],
}

#[allow(clippy::too_many_arguments)]
pub fn prove_equal(
    m: &Scalar,
    r1: &Scalar,
    r2: &Scalar,
    a1: &Scalar,
    a2: &Scalar,
    a3: &Scalar,
) -> EqualProof {
    let c1 = commit(m, r1);
    let c2 = commit(m, r2);
    let an1 = commit(a1, a2);
    let an2 = commit(a1, a3);
    let chal = challenge(&[
        DS_EQUAL,
        &compress_point(&c1),
        &compress_point(&c2),
        &compress_point(&an1),
        &compress_point(&an2),
    ]);
    EqualProof {
        c1: compress_point(&c1),
        c2: compress_point(&c2),
        a1: compress_point(&an1),
        a2: compress_point(&an2),
        s1: scalar_bytes(&(a1 + chal * m)),
        s2: scalar_bytes(&(a2 + chal * r1)),
        s3: scalar_bytes(&(a3 + chal * r2)),
    }
}

pub fn verify_equal(p: &EqualProof) -> bool {
    let (Some(c1), Some(c2), Some(a1), Some(a2), Some(s1), Some(s2), Some(s3)) = (
        decompress_point(&p.c1),
        decompress_point(&p.c2),
        decompress_point(&p.a1),
        decompress_point(&p.a2),
        scalar_from_bytes(&p.s1),
        scalar_from_bytes(&p.s2),
        scalar_from_bytes(&p.s3),
    ) else {
        return false;
    };
    let g = RISTRETTO_BASEPOINT_POINT;
    let h = h_generator();
    let chal = challenge(&[DS_EQUAL, &p.c1, &p.c2, &p.a1, &p.a2]);
    s1 * g + s2 * h == a1 + chal * c1 && s1 * g + s3 * h == a2 + chal * c2
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scalar(n: u64) -> Scalar {
        Scalar::from(n)
    }

    #[test]
    fn h_generator_sane() {
        // Nothing-up-my-sleeve generator: deterministic, valid, non-identity.
        let h1 = h_generator();
        let h2 = RistrettoPoint::hash_from_bytes::<Sha512>(DS_H);
        assert_eq!(h1.compress(), h2.compress());
        assert_ne!(h1.compress().to_bytes(), [0u8; 32]);
        assert_ne!(h1, RISTRETTO_BASEPOINT_POINT);
    }

    #[test]
    fn opening_roundtrip_and_forgery_fails() {
        let (m, r) = (scalar(7), scalar(11));
        let (a1, a2) = (scalar(13), scalar(17));
        let p = prove_opening(&m, &r, &a1, &a2);
        assert!(verify_opening(&p));
        // Wrong value fails.
        let bad = prove_opening(&scalar(8), &r, &a1, &a2);
        let mut forged = p.clone();
        forged.s1 = bad.s1;
        assert!(!verify_opening(&forged));
        // Garbage bytes fail.
        let mut garbage = p.clone();
        garbage.announce = [0xFF; 32];
        assert!(!verify_opening(&garbage));
    }

    #[test]
    fn equal_roundtrip_and_mismatch_fails() {
        let (m, r1, r2) = (scalar(42), scalar(1), scalar(2));
        let (a1, a2, a3) = (scalar(3), scalar(4), scalar(5));
        let p = prove_equal(&m, &r1, &r2, &a1, &a2, &a3);
        assert!(verify_equal(&p));
        // Different values across commitments fail.
        let q = prove_equal(&scalar(43), &r1, &r2, &a1, &a2, &a3);
        let mut forged = p.clone();
        forged.s1 = q.s1;
        assert!(!verify_equal(&forged));
    }

    #[test]
    fn commitment_binds_value_and_blinding() {
        let m = value_scalar("reason text");
        let r = scalar(99);
        let c1 = commit(&m, &r);
        assert_eq!(commit(&m, &r), c1);
        assert_ne!(commit(&m, &scalar(100)), c1);
        assert_ne!(commit(&value_scalar("other"), &r), c1);
    }
}
