//! Strict DSSE JSON envelope + PAE (PLAN §2.16).
//!
//! Envelope contains exactly `payloadType`, `payload`, `signatures`.
//! Each signature entry contains exactly `keyid` and `sig`.

use crate::errors::VerifyError;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde_json::Value;

pub const PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";

#[derive(Debug, Clone)]
pub struct SignatureEntry {
    pub keyid: String,
    pub sig: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct Envelope {
    /// Raw envelope bytes (for size-limit accounting).
    pub raw: Vec<u8>,
    pub payload: Vec<u8>,
    pub signatures: Vec<SignatureEntry>,
}

pub const MAX_ENVELOPE_BYTES: usize = 10 * 1024 * 1024;

pub fn parse_envelope(raw: &[u8]) -> Result<Envelope, VerifyError> {
    if raw.len() > MAX_ENVELOPE_BYTES {
        return Err(VerifyError::ResourceLimitError(format!(
            "envelope exceeds {MAX_ENVELOPE_BYTES} bytes"
        )));
    }
    let text = std::str::from_utf8(raw)
        .map_err(|_| VerifyError::ParseError("envelope is not valid UTF-8".into()))?;
    crate::canonical::check_no_duplicates(text)?;
    let v: Value = serde_json::from_str(text)
        .map_err(|e| VerifyError::ParseError(format!("envelope is not valid JSON: {e}")))?;
    let obj = v
        .as_object()
        .ok_or_else(|| VerifyError::ParseError("envelope is not an object".into()))?;

    // Exactly the three fields.
    for k in obj.keys() {
        if k != "payloadType" && k != "payload" && k != "signatures" {
            return Err(VerifyError::SchemaError(format!(
                "unknown envelope field: {k}"
            )));
        }
    }
    let pt = obj
        .get("payloadType")
        .and_then(Value::as_str)
        .ok_or_else(|| VerifyError::ParseError("envelope.payloadType must be a string".into()))?;
    if pt != PAYLOAD_TYPE {
        return Err(VerifyError::UnsupportedError(format!(
            "unsupported payloadType: {pt}"
        )));
    }
    let payload_b64 = obj
        .get("payload")
        .and_then(Value::as_str)
        .ok_or_else(|| VerifyError::ParseError("envelope.payload must be a string".into()))?;
    let payload = B64
        .decode(payload_b64)
        .map_err(|e| VerifyError::ParseError(format!("payload base64 invalid: {e}")))?;
    if payload.len() > MAX_ENVELOPE_BYTES {
        return Err(VerifyError::ResourceLimitError(
            "decoded payload too large".into(),
        ));
    }
    let sigs = obj
        .get("signatures")
        .and_then(Value::as_array)
        .ok_or_else(|| VerifyError::ParseError("envelope.signatures must be an array".into()))?;
    if sigs.is_empty() {
        return Err(VerifyError::SchemaError(
            "envelope.signatures must be non-empty".into(),
        ));
    }
    let mut signatures = Vec::with_capacity(sigs.len());
    for s in sigs {
        let so = s
            .as_object()
            .ok_or_else(|| VerifyError::ParseError("signature entry must be an object".into()))?;
        if so.len() != 2 || !so.contains_key("keyid") || !so.contains_key("sig") {
            return Err(VerifyError::SchemaError(
                "signature entry must contain exactly keyid and sig".into(),
            ));
        }
        let keyid = so
            .get("keyid")
            .and_then(Value::as_str)
            .ok_or_else(|| VerifyError::ParseError("sig.keyid must be a string".into()))?;
        let sig_b64 = so
            .get("sig")
            .and_then(Value::as_str)
            .ok_or_else(|| VerifyError::ParseError("sig.sig must be a string".into()))?;
        let sig = B64
            .decode(sig_b64)
            .map_err(|e| VerifyError::SignatureError(format!("signature base64 invalid: {e}")))?;
        if sig.len() != 64 {
            return Err(VerifyError::SignatureError(
                "Ed25519 signature must be 64 bytes".into(),
            ));
        }
        signatures.push(SignatureEntry {
            keyid: keyid.to_string(),
            sig,
        });
    }
    Ok(Envelope {
        raw: raw.to_vec(),
        payload,
        signatures,
    })
}

/// DSSE Pre-Authentication Encoding over decoded bytes.
#[must_use]
pub fn pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(6 + payload_type.len() + 20 + payload.len());
    out.extend_from_slice(b"DSSEv1 ");
    out.extend_from_slice(payload_type.len().to_string().as_bytes());
    out.push(b' ');
    out.extend_from_slice(payload_type.as_bytes());
    out.push(b' ');
    out.extend_from_slice(payload.len().to_string().as_bytes());
    out.push(b' ');
    out.extend_from_slice(payload);
    out
}

/// Verify every signature entry against `pubkey_bytes`; all keyids must equal
/// `actor_did` (PLAN §2.16 redundant-signature rule).
pub fn verify_envelope(
    env: &Envelope,
    actor_did: &str,
    pubkey_bytes: &[u8; 32],
) -> Result<(), VerifyError> {
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
    let vk = VerifyingKey::from_bytes(pubkey_bytes)
        .map_err(|e| VerifyError::SignatureError(format!("bad Ed25519 key: {e}")))?;
    let msg = pae(PAYLOAD_TYPE, &env.payload);
    for entry in &env.signatures {
        if entry.keyid != actor_did {
            return Err(VerifyError::IdentityBindingError(format!(
                "signature keyid {} != actor {actor_did}",
                entry.keyid
            )));
        }
        let sig = Signature::from_slice(&entry.sig)
            .map_err(|e| VerifyError::SignatureError(format!("malformed signature: {e}")))?;
        vk.verify(&msg, &sig).map_err(|e| {
            VerifyError::SignatureError(format!("signature verification failed: {e}"))
        })?;
    }
    Ok(())
}

/// Build an envelope (used by signer + tests).
#[must_use]
pub fn encode_envelope(payload: &[u8], sigs: Vec<(String, Vec<u8>)>) -> Vec<u8> {
    use serde_json::json;
    let arr: Vec<Value> = sigs
        .into_iter()
        .map(|(keyid, sig)| json!({"keyid": keyid, "sig": B64.encode(sig)}))
        .collect();
    let env = json!({
        "payloadType": PAYLOAD_TYPE,
        "payload": B64.encode(payload),
        "signatures": arr,
    });
    serde_json::to_vec(&env).expect("envelope serialization")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pae_vector() {
        let got = pae("application/vnd.in-toto+json", b"hello");
        assert_eq!(got, b"DSSEv1 28 application/vnd.in-toto+json 5 hello");
    }

    #[test]
    fn rejects_unknown_field() {
        let raw = br#"{"payloadType":"application/vnd.in-toto+json","payload":"e30=","signatures":[{"keyid":"x","sig":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="}],"extra":1}"#;
        assert!(parse_envelope(raw).is_err());
    }
}
