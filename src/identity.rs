//! Offline Ed25519 `did:key` codec (PLAN §2.7).
//!
//! Construction: `0xed 0x01 || 32-byte pubkey` → base58btc → prepend `z`,
//! full form `did:key:z…`. No network resolution.

use crate::errors::VerifyError;

pub const MULTICODEC_ED25519_PREFIX: [u8; 2] = [0xed, 0x01];

/// A 34-byte key needs at most 47 base58 digits. Decoding is quadratic and
/// runs before any signature check, so longer input is refused up front.
const MAX_BASE58_LEN: usize = 64;

/// Decode `did:key:z…` → 32-byte Ed25519 public key.
pub fn parse_did_key(did: &str) -> Result<[u8; 32], VerifyError> {
    let mb = did
        .strip_prefix("did:key:")
        .ok_or_else(|| VerifyError::IdentityBindingError(format!("bad did:key prefix: {did}")))?;
    let b58 = mb.strip_prefix('z').ok_or_else(|| {
        VerifyError::IdentityBindingError("did:key must use base58btc (z) multibase".into())
    })?;
    if b58.len() > MAX_BASE58_LEN {
        return Err(VerifyError::IdentityBindingError(
            "did:key is too long for an Ed25519 key".into(),
        ));
    }
    let raw = bs58::decode(b58).into_vec().map_err(|e| {
        VerifyError::IdentityBindingError(format!("did:key base58 decode failed: {e}"))
    })?;
    if raw.len() != 34 || raw[0] != 0xed || raw[1] != 0x01 {
        return Err(VerifyError::IdentityBindingError(
            "did:key must be multicodec 0xed01 + 32-byte Ed25519 key".into(),
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw[2..]);
    Ok(out)
}

/// Encode 32-byte Ed25519 public key → `did:key:z…`.
#[must_use]
pub fn format_did_key(pubkey: &[u8; 32]) -> String {
    let mut raw = Vec::with_capacity(34);
    raw.extend_from_slice(&MULTICODEC_ED25519_PREFIX);
    raw.extend_from_slice(pubkey);
    format!("did:key:z{}", bs58::encode(raw).into_string())
}

/// Check a did:key string parses under the strict profile.
pub fn check_did_key_wellformed(did: &str) -> Result<(), VerifyError> {
    parse_did_key(did).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let pk = [7u8; 32];
        let did = format_did_key(&pk);
        assert!(did.starts_with("did:key:z"));
        assert_eq!(parse_did_key(&did).unwrap(), pk);
    }

    #[test]
    fn rejects_wrong_prefix() {
        assert!(parse_did_key("did:web:example.com").is_err());
        assert!(parse_did_key("did:key:z").is_err());
        assert!(parse_did_key("did:key:z!!!").is_err());
    }
}
