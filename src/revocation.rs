//! Revocation lists (SPEC §46.8): a listed authority signs the set of
//! revoked DIDs. Monotonic, no expiry, no self-revocation mechanism.
//! The verifier never consults these; only policy does.

use crate::errors::VerifyError;
use crate::model::ActorType;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const PREDICATE_TYPE: &str = "https://github.com/reallyunintended/dpp/predicate/revocation/v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevocationPredicate {
    pub revocation_authority: RevocationAuthority,
    pub revoked: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub timestamp: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevocationAuthority {
    pub id: String,
    #[serde(rename = "type")]
    pub actor_type: ActorType,
}

/// Content hash of the revoked set: SHA256 over JCS(sorted revoked array).
/// Deterministic subject digest for revocation attestations.
pub fn revoked_set_hash(revoked: &[String]) -> Result<String, VerifyError> {
    let mut sorted = revoked.to_vec();
    sorted.sort();
    let bytes = crate::canonical::jcs_canonicalize(&serde_json::json!(sorted))?;
    Ok(format!("sha256:{}", crate::crypto::sha256_bytes(&bytes)))
}

impl RevocationPredicate {
    pub fn parse(value: &Value) -> Result<Self, VerifyError> {
        let obj = value.as_object().ok_or_else(|| {
            VerifyError::SchemaError("revocation predicate must be an object".into())
        })?;
        for k in obj.keys() {
            if !matches!(
                k.as_str(),
                "revocation_authority" | "revoked" | "reason" | "timestamp"
            ) {
                return Err(VerifyError::SchemaError(format!(
                    "unknown revocation field: {k}"
                )));
            }
        }
        let p: Self = serde_json::from_value(value.clone())
            .map_err(|e| VerifyError::SchemaError(format!("revocation shape: {e}")))?;
        crate::identity::check_did_key_wellformed(&p.revocation_authority.id)?;
        if p.revoked.is_empty() {
            return Err(VerifyError::SchemaError("revoked must be non-empty".into()));
        }
        let mut seen = std::collections::HashSet::new();
        for d in &p.revoked {
            crate::identity::check_did_key_wellformed(d).map_err(|_| {
                VerifyError::SchemaError(format!("revoked entry is not a did:key: {d}"))
            })?;
            if !seen.insert(d) {
                return Err(VerifyError::SchemaError(format!(
                    "duplicate revoked DID: {d}"
                )));
            }
        }
        let sorted: Vec<&str> = p.revoked.iter().map(String::as_str).collect();
        let mut s2 = sorted.clone();
        s2.sort();
        if sorted != s2 {
            return Err(VerifyError::CanonicalityError(
                "revoked must be sorted".into(),
            ));
        }
        let _ = sorted;
        if let Some(r) = &p.reason {
            if r.is_empty() {
                return Err(VerifyError::SchemaError(
                    "revocation reason must be non-empty".into(),
                ));
            }
        }
        if p.timestamp < 0 {
            return Err(VerifyError::SchemaError(
                "timestamp must be non-negative".into(),
            ));
        }
        if let Some(Value::Object(ao)) = obj.get("revocation_authority").cloned() {
            for k in ao.keys() {
                if k != "id" && k != "type" {
                    return Err(VerifyError::SchemaError(format!(
                        "unknown revocation_authority field: {k}"
                    )));
                }
            }
        }
        Ok(p)
    }
}
