//! Frame predicate validation + frame_hash (PLAN §6.4/§6.5).

use crate::errors::VerifyError;
use crate::model::{is_digest_str, ActorType};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashSet;

pub const PREDICATE_TYPE: &str = "https://github.com/reallyunintended/dpp/predicate/frame/v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FramePredicate {
    pub policy_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_set: Option<Vec<String>>,
    pub candidate_set: Vec<String>,
    pub timestamp: i64,
    pub frame_authority: FrameAuthority,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FrameAuthority {
    pub id: String,
    #[serde(rename = "type")]
    pub actor_type: ActorType,
}

impl FramePredicate {
    /// Strict parse: deny unknown fields, reject null (handled by canonical
    /// pre-scan), then semantic validation.
    pub fn parse(value: &Value) -> Result<Self, VerifyError> {
        let obj = value
            .as_object()
            .ok_or_else(|| VerifyError::SchemaError("frame predicate must be an object".into()))?;
        for k in obj.keys() {
            if !matches!(
                k.as_str(),
                "policy_hash" | "input_set" | "candidate_set" | "timestamp" | "frame_authority"
            ) {
                return Err(VerifyError::SchemaError(format!(
                    "unknown frame field: {k}"
                )));
            }
        }
        let p: Self = serde_json::from_value(value.clone())
            .map_err(|e| VerifyError::SchemaError(format!("frame shape: {e}")))?;
        p.validate()?;
        Ok(p)
    }

    pub fn validate(&self) -> Result<(), VerifyError> {
        if !is_digest_str(&self.policy_hash) {
            return Err(VerifyError::SchemaError("bad policy_hash".into()));
        }
        if self.candidate_set.is_empty() {
            return Err(VerifyError::SchemaError(
                "candidate_set must be non-empty".into(),
            ));
        }
        check_unique_sorted("candidate_set", &self.candidate_set)?;
        for d in &self.candidate_set {
            if !is_digest_str(d) {
                return Err(VerifyError::SchemaError(format!(
                    "bad candidate digest: {d}"
                )));
            }
        }
        if let Some(inputs) = &self.input_set {
            check_unique_sorted("input_set", inputs)?;
            for d in inputs {
                if !is_digest_str(d) {
                    return Err(VerifyError::SchemaError(format!("bad input digest: {d}")));
                }
            }
        }
        if self.timestamp < 0 {
            return Err(VerifyError::SchemaError(
                "timestamp must be non-negative".into(),
            ));
        }
        crate::identity::check_did_key_wellformed(&self.frame_authority.id)?;
        Ok(())
    }

    #[must_use]
    pub fn inputs(&self) -> &[String] {
        self.input_set.as_deref().unwrap_or(&[])
    }
}

fn check_unique_sorted(name: &str, items: &[String]) -> Result<(), VerifyError> {
    let mut seen = HashSet::new();
    for d in items {
        if !seen.insert(d) {
            return Err(VerifyError::SchemaError(format!(
                "duplicate in {name}: {d}"
            )));
        }
    }
    // Signer sorts; verifier requires sorted order (canonicality also covers
    // payload bytes, but predicate-level check gives a better error).
    let mut sorted = items.to_vec();
    sorted.sort();
    if *sorted != *items {
        return Err(VerifyError::CanonicalityError(format!(
            "{name} must be lexicographically sorted"
        )));
    }
    Ok(())
}

/// `frame_hash = "sha256:" + hex(SHA256(JCS(frame_predicate)))`.
pub fn frame_hash(predicate_value: &Value) -> Result<String, VerifyError> {
    let bytes = crate::canonical::jcs_canonicalize(predicate_value)?;
    Ok(format!("sha256:{}", crate::crypto::sha256_bytes(&bytes)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn valid() -> Value {
        json!({
            "policy_hash": "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            "input_set": [],
            "candidate_set": ["sha256:ca7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"],
            "timestamp": 1760000000u64,
            "frame_authority": {"id": "did:key:z6MkhaXgBZDvotDkT6LaY9WcxwqvYhommEddoP8rmLzyH8o8", "type": "system"}
        })
    }

    #[test]
    fn accepts_valid() {
        assert!(FramePredicate::parse(&valid()).is_ok());
    }

    #[test]
    fn rejects_unknown_field() {
        let mut v = valid();
        v["zzz"] = serde_json::json!(1);
        assert!(FramePredicate::parse(&v).is_err());
    }

    #[test]
    fn rejects_empty_candidates() {
        let mut v = valid();
        v["candidate_set"] = serde_json::json!([]);
        assert!(FramePredicate::parse(&v).is_err());
    }
}
