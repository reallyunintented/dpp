//! Deterministic subject projections (PLAN §6.13).

use crate::errors::VerifyError;
use crate::model::is_bare_hex64;
use serde_json::{json, Value};

pub fn expected_frame_subject(frame_hash: &str) -> Result<Value, VerifyError> {
    let hex = frame_hash.strip_prefix("sha256:").ok_or_else(|| {
        VerifyError::HashBindingError("frame_hash must be sha256-prefixed".into())
    })?;
    if !is_bare_hex64(hex) {
        return Err(VerifyError::HashBindingError("bad frame hash hex".into()));
    }
    Ok(json!([{"name": "decision-frame", "digest": {"sha256": hex}}]))
}

pub fn expected_decision_subject(decision_hash: &str) -> Result<Value, VerifyError> {
    let hex = decision_hash.strip_prefix("sha256:").ok_or_else(|| {
        VerifyError::HashBindingError("decision_hash must be sha256-prefixed".into())
    })?;
    if !is_bare_hex64(hex) {
        return Err(VerifyError::HashBindingError(
            "bad decision hash hex".into(),
        ));
    }
    Ok(json!([{"name": "decision", "digest": {"sha256": hex}}]))
}

/// Transparency-root subject for witness attestations: the attestation is
/// *about* that log state.
pub fn expected_transparency_subject(root: &str) -> Result<Value, VerifyError> {
    let hex = root
        .strip_prefix("sha256:")
        .ok_or_else(|| VerifyError::HashBindingError("root must be sha256-prefixed".into()))?;
    if !is_bare_hex64(hex) {
        return Err(VerifyError::HashBindingError("bad root hex".into()));
    }
    Ok(json!([{"name": "transparency-root", "digest": {"sha256": hex}}]))
}

/// Revocation-list subject: content-addressed over the sorted revoked set.
pub fn expected_revocation_subject(set_hash: &str) -> Result<Value, VerifyError> {
    let hex = set_hash
        .strip_prefix("sha256:")
        .ok_or_else(|| VerifyError::HashBindingError("set hash must be sha256-prefixed".into()))?;
    if !is_bare_hex64(hex) {
        return Err(VerifyError::HashBindingError("bad set hash hex".into()));
    }
    Ok(json!([{"name": "revocation-list", "digest": {"sha256": hex}}]))
}

/// Subject must be exactly one entry with exactly name+digest{sha256}.
pub fn check_subject(actual: &Value, expected: &Value) -> Result<(), VerifyError> {
    // Structural gate first for a precise error category.
    let arr = actual
        .as_array()
        .ok_or_else(|| VerifyError::SubjectProjectionError("subject must be an array".into()))?;
    if arr.len() != 1 {
        return Err(VerifyError::SubjectProjectionError(
            "subject must contain exactly one entry".into(),
        ));
    }
    let entry = arr[0].as_object().ok_or_else(|| {
        VerifyError::SubjectProjectionError("subject entry must be an object".into())
    })?;
    if entry.len() != 2 || !entry.contains_key("name") || !entry.contains_key("digest") {
        return Err(VerifyError::SubjectProjectionError(
            "subject entry must contain exactly name and digest".into(),
        ));
    }
    let digest = entry
        .get("digest")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            VerifyError::SubjectProjectionError("subject digest must be an object".into())
        })?;
    if digest.len() != 1 || !digest.contains_key("sha256") {
        return Err(VerifyError::SubjectProjectionError(
            "subject digest must contain exactly sha256".into(),
        ));
    }
    if actual != expected {
        return Err(VerifyError::SubjectProjectionError(
            "subject does not match deterministic projection".into(),
        ));
    }
    Ok(())
}
