//! Policy layer above the cryptographic verifier (SPEC §46).
//!
//! The verifier decides authenticity; this module decides organizational
//! acceptability. It NEVER re-interprets verification: callers must only
//! evaluate policies over fully-verified decisions.

use crate::errors::VerifyError;
use serde_json::Value;

pub const POLICY_VERSION: &str = "dpp-policy/1.0";
pub const MAX_POLICY_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Default)]
pub struct Policy {
    pub max_unresolved: Option<u64>,
    pub require_evidence_for_rejections: bool,
    pub require_human_approval: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Violation {
    pub code: String,
    pub message: String,
}

impl Violation {
    fn new(code: &str, message: String) -> Self {
        Self {
            code: code.into(),
            message,
        }
    }
}

/// Strict policy-document parse: exactly `policy_version` plus known rules,
/// correct types, no nulls, no unknown fields.
pub fn parse_policy(value: &Value) -> Result<Policy, VerifyError> {
    let obj = value.as_object().ok_or_else(|| {
        VerifyError::ParseError("policy document must be an object".into())
    })?;
    for k in obj.keys() {
        if !matches!(
            k.as_str(),
            "policy_version"
                | "max_unresolved"
                | "require_evidence_for_rejections"
                | "require_human_approval"
        ) {
            return Err(VerifyError::ParseError(format!("unknown policy field: {k}")));
        }
    }
    let version = obj
        .get("policy_version")
        .and_then(Value::as_str)
        .ok_or_else(|| VerifyError::ParseError("policy_version must be a string".into()))?;
    if version != POLICY_VERSION {
        return Err(VerifyError::UnsupportedError(format!(
            "unsupported policy version: {version}"
        )));
    }
    let mut policy = Policy::default();
    if let Some(v) = obj.get("max_unresolved") {
        let n = v.as_u64().ok_or_else(|| {
            VerifyError::ParseError("max_unresolved must be a non-negative integer".into())
        })?;
        policy.max_unresolved = Some(n);
    }
    if let Some(v) = obj.get("require_evidence_for_rejections") {
        policy.require_evidence_for_rejections = v.as_bool().ok_or_else(|| {
            VerifyError::ParseError("require_evidence_for_rejections must be a boolean".into())
        })?;
    }
    if let Some(v) = obj.get("require_human_approval") {
        policy.require_human_approval = v.as_bool().ok_or_else(|| {
            VerifyError::ParseError("require_human_approval must be a boolean".into())
        })?;
    }
    Ok(policy)
}

pub fn load_policy_file(path: &std::path::Path) -> Result<Policy, VerifyError> {
    let raw = std::fs::read(path)
        .map_err(|e| VerifyError::ParseError(format!("cannot read policy file: {e}")))?;
    if raw.len() > MAX_POLICY_BYTES {
        return Err(VerifyError::ResourceLimitError("policy file too large".into()));
    }
    let text = std::str::from_utf8(&raw)
        .map_err(|_| VerifyError::ParseError("policy file is not valid UTF-8".into()))?;
    crate::canonical::check_no_duplicates(text)?;
    let value: Value = serde_json::from_str(text)
        .map_err(|e| VerifyError::ParseError(format!("policy file is not valid JSON: {e}")))?;
    crate::canonical::reject_non_ijson(&value).map_err(|_| {
        VerifyError::ParseError("policy document must not contain null".into())
    })?;
    parse_policy(&value)
}

/// Evaluate policy rules over an already-verified decision. `approval` is
/// the verified Approval predicate when `--approval` was supplied.
pub fn evaluate(
    policy: &Policy,
    decision: &crate::decision::DecisionPredicate,
    counts: &crate::decision::Counts,
    approval: Option<&crate::approval::ApprovalPredicate>,
) -> Vec<Violation> {
    let mut out = Vec::new();
    if let Some(max) = policy.max_unresolved {
        if counts.unresolved as u64 > max {
            out.push(Violation::new(
                "max-unresolved",
                format!(
                    "unresolved count {} exceeds maximum {max}",
                    counts.unresolved
                ),
            ));
        }
    }
    if policy.require_evidence_for_rejections {
        for r in decision.rejections.as_deref().unwrap_or(&[]) {
            if r.supporting_evidence.is_empty() {
                out.push(Violation::new(
                    "rejection-without-evidence",
                    format!("rejection of {} carries no supporting evidence", r.candidate),
                ));
            }
        }
    }
    if policy.require_human_approval {
        match approval {
            Some(ap)
                if ap.result == crate::approval::ApprovalResult::Approved
                    && ap.approval_actor.actor_type == crate::model::ActorType::Human =>
            {
                // satisfied
            }
            Some(_) => out.push(Violation::new(
                "human-approval-required",
                "supplied approval is not an approved result by a human actor".into(),
            )),
            None => out.push(Violation::new(
                "human-approval-required",
                "no approval attestation supplied".into(),
            )),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(v: Value) -> Policy {
        parse_policy(&v).unwrap()
    }

    #[test]
    fn rejects_unknown_field_and_bad_version() {
        assert!(parse_policy(&serde_json::json!({
            "policy_version": POLICY_VERSION, "zzz": 1
        }))
        .is_err());
        assert!(parse_policy(&serde_json::json!({"policy_version": "dpp-policy/9.9"}))
            .is_err());
        assert!(parse_policy(&serde_json::json!({
            "policy_version": POLICY_VERSION, "max_unresolved": -1
        }))
        .is_err());
        assert!(parse_policy(&serde_json::json!({
            "policy_version": POLICY_VERSION,
            "require_evidence_for_rejections": "yes",
        }))
        .is_err());
    }

    #[test]
    fn empty_policy_passes_everything() {
        let p = policy(serde_json::json!({"policy_version": POLICY_VERSION}));
        assert!(p.max_unresolved.is_none());
        assert!(!p.require_evidence_for_rejections);
        assert!(!p.require_human_approval);
    }
}
