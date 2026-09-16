//! Policy layer above the cryptographic verifier (SPEC §46).
//!
//! The verifier decides authenticity; this module decides organizational
//! acceptability. It NEVER re-interprets verification: callers must only
//! evaluate policies over fully-verified decisions.

use crate::errors::VerifyError;
use serde_json::Value;

pub const POLICY_VERSION: &str = "dpp-policy/1.0";
pub const POLICY_VERSION_11: &str = "dpp-policy/1.1";
pub const POLICY_VERSION_12: &str = "dpp-policy/1.2";
pub const POLICY_VERSION_13: &str = "dpp-policy/1.3";
pub const POLICY_VERSION_14: &str = "dpp-policy/1.4";
pub const POLICY_VERSION_15: &str = "dpp-policy/1.5";
pub const MAX_POLICY_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Default)]
pub struct QuorumRule {
    pub count: u64,
    pub actor_type: Option<crate::model::ActorType>,
}

#[derive(Debug, Clone, Default)]
pub struct EndorsementQuorumRule {
    pub count: u64,
    pub authorized_endorsers: Option<Vec<String>>,
}

#[derive(Debug, Clone, Default)]
pub struct WitnessQuorumRule {
    pub count: u64,
    pub authorized_witnesses: Option<Vec<String>>,
}

#[derive(Debug, Clone, Default)]
pub struct Policy {
    pub max_unresolved: Option<u64>,
    pub require_evidence_for_rejections: bool,
    pub require_human_approval: bool,
    pub is_v11: bool,
    pub authorized_frame_authorities: Option<Vec<String>>,
    pub authorized_decision_actors: Option<Vec<String>>,
    pub authorized_parent_actors: Option<Vec<String>>,
    pub roles: std::collections::HashMap<String, Vec<String>>,
    pub required_roles: Vec<String>,
    pub approval_quorum: Option<QuorumRule>,
    pub is_v12: bool,
    pub endorsement_quorum: Option<EndorsementQuorumRule>,
    pub is_v13: bool,
    pub require_transparency_inclusion: bool,
    pub is_v14: bool,
    pub revocation_authorities: Vec<String>,
    pub max_anchor_depth: Option<u64>,
    pub is_v15: bool,
    pub witness_quorum: Option<WitnessQuorumRule>,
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

/// Strict policy-document parse: `policy_version` 1.0–1.5, correct types,
/// no nulls, no unknown fields. Trust fields (§46.5) require ≥1.1, quorum
/// fields (§46.6) require 1.2, transparency inclusion (§46.7) requires 1.3,
/// revocation and depth (§46.8) require 1.4, witness quorum (§46.9)
/// requires 1.5.
pub fn parse_policy(value: &Value) -> Result<Policy, VerifyError> {
    let obj = value
        .as_object()
        .ok_or_else(|| VerifyError::ParseError("policy document must be an object".into()))?;
    for k in obj.keys() {
        if !matches!(
            k.as_str(),
            "policy_version"
                | "max_unresolved"
                | "require_evidence_for_rejections"
                | "require_human_approval"
                | "authorized_frame_authorities"
                | "authorized_decision_actors"
                | "authorized_parent_actors"
                | "roles"
                | "required_roles"
                | "approval_quorum"
                | "endorsement_quorum"
                | "require_transparency_inclusion"
                | "revocation_authorities"
                | "max_anchor_depth"
                | "witness_quorum"
        ) {
            return Err(VerifyError::ParseError(format!(
                "unknown policy field: {k}"
            )));
        }
    }
    let version = obj
        .get("policy_version")
        .and_then(Value::as_str)
        .ok_or_else(|| VerifyError::ParseError("policy_version must be a string".into()))?;
    if version != POLICY_VERSION
        && version != POLICY_VERSION_11
        && version != POLICY_VERSION_12
        && version != POLICY_VERSION_13
        && version != POLICY_VERSION_14
        && version != POLICY_VERSION_15
    {
        return Err(VerifyError::UnsupportedError(format!(
            "unsupported policy version: {version}"
        )));
    }
    let is_v11 = version == POLICY_VERSION_11
        || version == POLICY_VERSION_12
        || version == POLICY_VERSION_13
        || version == POLICY_VERSION_14
        || version == POLICY_VERSION_15;
    let is_v12 = version == POLICY_VERSION_12
        || version == POLICY_VERSION_13
        || version == POLICY_VERSION_14
        || version == POLICY_VERSION_15;
    let is_v13 = version == POLICY_VERSION_13
        || version == POLICY_VERSION_14
        || version == POLICY_VERSION_15;
    let is_v14 = version == POLICY_VERSION_14 || version == POLICY_VERSION_15;
    let is_v15 = version == POLICY_VERSION_15;
    let has_trust = [
        "authorized_frame_authorities",
        "authorized_decision_actors",
        "authorized_parent_actors",
        "roles",
        "required_roles",
        "approval_quorum",
    ]
    .iter()
    .any(|k| obj.contains_key(*k));
    if has_trust && !is_v11 {
        return Err(VerifyError::ParseError(
            "trust rules require policy_version dpp-policy/1.1 or later".into(),
        ));
    }
    if obj.contains_key("endorsement_quorum") && !is_v12 {
        return Err(VerifyError::ParseError(
            "endorsement quorum requires policy_version dpp-policy/1.2 or later".into(),
        ));
    }
    if obj.contains_key("require_transparency_inclusion") && !is_v13 {
        return Err(VerifyError::ParseError(
            "transparency inclusion requires policy_version dpp-policy/1.3".into(),
        ));
    }
    if (obj.contains_key("revocation_authorities") || obj.contains_key("max_anchor_depth"))
        && !is_v14
    {
        return Err(VerifyError::ParseError(
            "revocation and depth rules require policy_version dpp-policy/1.4 or later".into(),
        ));
    }
    if obj.contains_key("witness_quorum") && !is_v15 {
        return Err(VerifyError::ParseError(
            "witness quorum requires policy_version dpp-policy/1.5".into(),
        ));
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
    policy.is_v11 = is_v11;
    policy.is_v12 = is_v12;
    policy.is_v13 = is_v13;
    policy.is_v14 = is_v14;
    policy.is_v15 = is_v15;
    if let Some(v) = obj.get("require_transparency_inclusion") {
        policy.require_transparency_inclusion = v.as_bool().ok_or_else(|| {
            VerifyError::ParseError("require_transparency_inclusion must be a boolean".into())
        })?;
    }
    if let Some(v) = obj.get("endorsement_quorum") {
        let qo = v.as_object().ok_or_else(|| {
            VerifyError::ParseError("endorsement_quorum must be an object".into())
        })?;
        for k in qo.keys() {
            if k != "count" && k != "authorized_endorsers" {
                return Err(VerifyError::ParseError(format!(
                    "unknown endorsement_quorum field: {k}"
                )));
            }
        }
        let count = qo
            .get("count")
            .and_then(Value::as_u64)
            .filter(|c| *c >= 1)
            .ok_or_else(|| {
                VerifyError::ParseError("endorsement_quorum.count must be an integer >= 1".into())
            })?;
        let mut rule = EndorsementQuorumRule {
            count,
            authorized_endorsers: None,
        };
        if let Some(list) = qo.get("authorized_endorsers") {
            let arr = list.as_array().ok_or_else(|| {
                VerifyError::ParseError("authorized_endorsers must be an array".into())
            })?;
            if arr.is_empty() {
                return Err(VerifyError::ParseError(
                    "authorized_endorsers must be non-empty".into(),
                ));
            }
            let mut dids = Vec::with_capacity(arr.len());
            for d in arr {
                let s = d.as_str().ok_or_else(|| {
                    VerifyError::ParseError("authorized_endorsers entries must be strings".into())
                })?;
                crate::identity::check_did_key_wellformed(s)
                    .map_err(|_| VerifyError::ParseError(format!("not a did:key: {s}")))?;
                dids.push(s.to_string());
            }
            rule.authorized_endorsers = Some(dids);
        }
        policy.endorsement_quorum = Some(rule);
    }
    if let Some(v) = obj.get("witness_quorum") {
        let qo = v
            .as_object()
            .ok_or_else(|| VerifyError::ParseError("witness_quorum must be an object".into()))?;
        for k in qo.keys() {
            if k != "count" && k != "authorized_witnesses" {
                return Err(VerifyError::ParseError(format!(
                    "unknown witness_quorum field: {k}"
                )));
            }
        }
        let count = qo
            .get("count")
            .and_then(Value::as_u64)
            .filter(|c| *c >= 1)
            .ok_or_else(|| {
                VerifyError::ParseError("witness_quorum.count must be an integer >= 1".into())
            })?;
        let mut rule = WitnessQuorumRule {
            count,
            authorized_witnesses: None,
        };
        if let Some(list) = qo.get("authorized_witnesses") {
            let arr = list.as_array().ok_or_else(|| {
                VerifyError::ParseError("authorized_witnesses must be an array".into())
            })?;
            if arr.is_empty() {
                return Err(VerifyError::ParseError(
                    "authorized_witnesses must be non-empty".into(),
                ));
            }
            let mut dids = Vec::with_capacity(arr.len());
            for d in arr {
                let s = d.as_str().ok_or_else(|| {
                    VerifyError::ParseError("authorized_witnesses entries must be strings".into())
                })?;
                crate::identity::check_did_key_wellformed(s)
                    .map_err(|_| VerifyError::ParseError(format!("not a did:key: {s}")))?;
                dids.push(s.to_string());
            }
            rule.authorized_witnesses = Some(dids);
        }
        policy.witness_quorum = Some(rule);
    }
    for (key, field) in [
        (
            "authorized_frame_authorities",
            &mut policy.authorized_frame_authorities,
        ),
        (
            "authorized_decision_actors",
            &mut policy.authorized_decision_actors,
        ),
        (
            "authorized_parent_actors",
            &mut policy.authorized_parent_actors,
        ),
    ] {
        if let Some(v) = obj.get(key) {
            let arr = v.as_array().ok_or_else(|| {
                VerifyError::ParseError(format!("{key} must be an array of did:key strings"))
            })?;
            if arr.is_empty() {
                return Err(VerifyError::ParseError(format!("{key} must be non-empty")));
            }
            let mut dids = Vec::with_capacity(arr.len());
            for d in arr {
                let s = d.as_str().ok_or_else(|| {
                    VerifyError::ParseError(format!("{key} entries must be strings"))
                })?;
                crate::identity::check_did_key_wellformed(s).map_err(|_| {
                    VerifyError::ParseError(format!("{key} entry is not a did:key: {s}"))
                })?;
                dids.push(s.to_string());
            }
            *field = Some(dids);
        }
    }
    if let Some(v) = obj.get("roles") {
        let ro = v.as_object().ok_or_else(|| {
            VerifyError::ParseError("roles must be an object of role name to did:key array".into())
        })?;
        for (role, members) in ro {
            if role.is_empty() {
                return Err(VerifyError::ParseError(
                    "role names must be non-empty".into(),
                ));
            }
            let arr = members.as_array().ok_or_else(|| {
                VerifyError::ParseError(format!("role {role} members must be an array"))
            })?;
            if arr.is_empty() {
                return Err(VerifyError::ParseError(format!(
                    "role {role} must be non-empty"
                )));
            }
            let mut dids = Vec::with_capacity(arr.len());
            for d in arr {
                let s = d.as_str().ok_or_else(|| {
                    VerifyError::ParseError(format!("role {role} members must be strings"))
                })?;
                crate::identity::check_did_key_wellformed(s).map_err(|_| {
                    VerifyError::ParseError(format!("role {role} member is not a did:key: {s}"))
                })?;
                dids.push(s.to_string());
            }
            policy.roles.insert(role.clone(), dids);
        }
    }
    if let Some(v) = obj.get("required_roles") {
        let arr = v.as_array().ok_or_else(|| {
            VerifyError::ParseError("required_roles must be an array of strings".into())
        })?;
        for r in arr {
            let s = r.as_str().ok_or_else(|| {
                VerifyError::ParseError("required_roles entries must be strings".into())
            })?;
            if !policy.roles.contains_key(s) {
                return Err(VerifyError::ParseError(format!(
                    "required role is not defined in roles: {s}"
                )));
            }
            policy.required_roles.push(s.to_string());
        }
    }
    if let Some(v) = obj.get("approval_quorum") {
        let qo = v
            .as_object()
            .ok_or_else(|| VerifyError::ParseError("approval_quorum must be an object".into()))?;
        for k in qo.keys() {
            if k != "count" && k != "actor_type" {
                return Err(VerifyError::ParseError(format!(
                    "unknown approval_quorum field: {k}"
                )));
            }
        }
        let count = qo
            .get("count")
            .and_then(Value::as_u64)
            .filter(|c| *c >= 1)
            .ok_or_else(|| {
                VerifyError::ParseError("approval_quorum.count must be an integer >= 1".into())
            })?;
        let mut rule = QuorumRule {
            count,
            actor_type: None,
        };
        if let Some(t) = qo.get("actor_type") {
            let s = t.as_str().ok_or_else(|| {
                VerifyError::ParseError("approval_quorum.actor_type must be a string".into())
            })?;
            rule.actor_type = Some(crate::model::ActorType::parse(s)?);
        }
        policy.approval_quorum = Some(rule);
    }
    if let Some(v) = obj.get("revocation_authorities") {
        let arr = v.as_array().ok_or_else(|| {
            VerifyError::ParseError("revocation_authorities must be an array".into())
        })?;
        if arr.is_empty() {
            return Err(VerifyError::ParseError(
                "revocation_authorities must be non-empty".into(),
            ));
        }
        let mut dids = Vec::with_capacity(arr.len());
        for d in arr {
            let s = d.as_str().ok_or_else(|| {
                VerifyError::ParseError("revocation_authorities entries must be strings".into())
            })?;
            crate::identity::check_did_key_wellformed(s)
                .map_err(|_| VerifyError::ParseError(format!("not a did:key: {s}")))?;
            dids.push(s.to_string());
        }
        policy.revocation_authorities = dids;
    }
    if let Some(v) = obj.get("max_anchor_depth") {
        let n = v.as_u64().ok_or_else(|| {
            VerifyError::ParseError("max_anchor_depth must be a non-negative integer".into())
        })?;
        policy.max_anchor_depth = Some(n);
    }
    Ok(policy)
}

pub fn load_policy_file(path: &std::path::Path) -> Result<Policy, VerifyError> {
    let raw = std::fs::read(path)
        .map_err(|e| VerifyError::ParseError(format!("cannot read policy file: {e}")))?;
    if raw.len() > MAX_POLICY_BYTES {
        return Err(VerifyError::ResourceLimitError(
            "policy file too large".into(),
        ));
    }
    let text = std::str::from_utf8(&raw)
        .map_err(|_| VerifyError::ParseError("policy file is not valid UTF-8".into()))?;
    crate::canonical::check_no_duplicates(text)?;
    let value: Value = serde_json::from_str(text)
        .map_err(|e| VerifyError::ParseError(format!("policy file is not valid JSON: {e}")))?;
    crate::canonical::reject_non_ijson(&value)
        .map_err(|_| VerifyError::ParseError("policy document must not contain null".into()))?;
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
                    format!(
                        "rejection of {} carries no supporting evidence",
                        r.candidate
                    ),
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
        assert!(parse_policy(&serde_json::json!({"policy_version": "dpp-policy/9.9"})).is_err());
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

/// Inputs for trust evaluation, all drawn from already-verified
/// attestations: the bound frame's authority, the root decision actor,
/// transitively-referenced parent actors, and verified approvals as
/// (approver DID, actor type, result-approved?) triples.
#[derive(Debug, Clone, Default)]
pub struct TrustInputs {
    pub frame_authority: String,
    pub decision_actor: String,
    pub transitive_parent_actors: Vec<String>,
    pub approvals: Vec<(String, crate::model::ActorType, bool)>,
}

/// Evaluate §46.5 trust rules. Base (§46.2) rules are handled by
/// [`evaluate`]; callers concatenate both violation lists.
pub fn evaluate_trust(policy: &Policy, inputs: &TrustInputs) -> Vec<Violation> {
    let mut out = Vec::new();
    if let Some(allowed) = &policy.authorized_frame_authorities {
        if !allowed.iter().any(|d| d == &inputs.frame_authority) {
            out.push(Violation::new(
                "unauthorized-frame-authority",
                format!(
                    "frame authority {} is not authorized",
                    inputs.frame_authority
                ),
            ));
        }
    }
    if let Some(allowed) = &policy.authorized_decision_actors {
        if !allowed.iter().any(|d| d == &inputs.decision_actor) {
            out.push(Violation::new(
                "unauthorized-decision-actor",
                format!("decision actor {} is not authorized", inputs.decision_actor),
            ));
        }
    }
    if let Some(allowed) = &policy.authorized_parent_actors {
        for actor in &inputs.transitive_parent_actors {
            if !allowed.iter().any(|d| d == actor) {
                out.push(Violation::new(
                    "unauthorized-parent-actor",
                    format!("parent actor {actor} is not authorized"),
                ));
            }
        }
    }
    if !policy.required_roles.is_empty() {
        let mut represented: std::collections::HashSet<&str> = std::collections::HashSet::new();
        represented.extend(inputs.transitive_parent_actors.iter().map(String::as_str));
        represented.extend(inputs.approvals.iter().map(|(d, _, _)| d.as_str()));
        for role in &policy.required_roles {
            let members = policy.roles.get(role).cloned().unwrap_or_default();
            if !members.iter().any(|m| represented.contains(m.as_str())) {
                out.push(Violation::new(
                    "missing-specialist-role",
                    format!("required role has no signer in the graph: {role}"),
                ));
            }
        }
    }
    if let Some(quorum) = &policy.approval_quorum {
        let mut distinct: std::collections::HashSet<&str> = std::collections::HashSet::new();
        for (did, atype, approved) in &inputs.approvals {
            if !approved {
                continue;
            }
            if let Some(want) = quorum.actor_type {
                if *atype != want {
                    continue;
                }
            }
            distinct.insert(did.as_str());
        }
        if (distinct.len() as u64) < quorum.count {
            out.push(Violation::new(
                "approval-quorum-unmet",
                format!(
                    "qualifying approvals {} below quorum {}",
                    distinct.len(),
                    quorum.count
                ),
            ));
        }
    }
    out
}

#[cfg(test)]
mod trust_tests {
    use super::*;

    fn dids() -> (String, String, String) {
        (
            "did:key:z6MkhaXgBZDvotDkT6LaY9WcxwqvYhommEddoP8rmLzyH8o8".to_string(),
            "did:key:z6Mko9hTggMwjSTEaJaPUfE6tqcy2xvU6BnNq3e3o8qVBiyH".to_string(),
            "did:key:z6MkrQ8P7J9mN2vX4yH5tG7wE3rT6yU8iO9pA0sD1fG2hJ3".to_string(),
        )
    }

    #[test]
    fn trust_fields_require_v11() {
        let (a, _, _) = dids();
        assert!(parse_policy(&serde_json::json!({
            "policy_version": POLICY_VERSION,
            "authorized_decision_actors": [a],
        }))
        .is_err());
        let p = parse_policy(&serde_json::json!({
            "policy_version": POLICY_VERSION_11,
            "authorized_decision_actors": [a],
        }))
        .unwrap();
        assert!(p.is_v11);
    }

    #[test]
    fn rejects_malformed_trust() {
        for body in [
            serde_json::json!({"policy_version": POLICY_VERSION_11, "authorized_decision_actors": []}),
            serde_json::json!({"policy_version": POLICY_VERSION_11, "authorized_decision_actors": ["did:web:x"]}),
            serde_json::json!({"policy_version": POLICY_VERSION_11, "required_roles": ["ghost"]}),
            serde_json::json!({"policy_version": POLICY_VERSION_11, "approval_quorum": {"count": 0}}),
            serde_json::json!({"policy_version": POLICY_VERSION_11, "approval_quorum": {"count": 2, "zzz": 1}}),
        ] {
            assert!(parse_policy(&body).is_err(), "{body}");
        }
    }

    #[test]
    fn quorum_counts_distinct_approved_dids() {
        use crate::model::ActorType::{Ai, Human};
        let (a, b, _) = dids();
        let p = parse_policy(&serde_json::json!({
            "policy_version": POLICY_VERSION_11,
            "approval_quorum": {"count": 2, "actor_type": "human"},
        }))
        .unwrap();
        let base = TrustInputs {
            frame_authority: a.clone(),
            decision_actor: b.clone(),
            ..Default::default()
        };
        // Same actor twice counts once.
        let v = evaluate_trust(
            &p,
            &TrustInputs {
                approvals: vec![(a.clone(), Human, true), (a.clone(), Human, true)],
                ..base.clone()
            },
        );
        assert!(v.iter().any(|x| x.code == "approval-quorum-unmet"));
        // Non-human and non-approved do not qualify.
        let v = evaluate_trust(
            &p,
            &TrustInputs {
                approvals: vec![(a.clone(), Human, true), (b.clone(), Ai, true)],
                ..base.clone()
            },
        );
        assert!(v.iter().any(|x| x.code == "approval-quorum-unmet"));
        // Two distinct humans pass.
        let v = evaluate_trust(
            &p,
            &TrustInputs {
                approvals: vec![(a.clone(), Human, true), (b.clone(), Human, true)],
                ..base
            },
        );
        assert!(v.is_empty());
    }
}

/// Evaluate §46.6 endorsement quorum over verified endorser DIDs.
/// `frame_authority` is the bound frame's authority (self-endorsements are
/// excluded, never errors). Unauthorized endorsers each yield a violation;
/// a short count yields `endorsement-quorum-unmet`.
pub fn evaluate_endorsement_quorum(
    policy: &Policy,
    frame_authority: &str,
    endorsers: &[String],
) -> Vec<Violation> {
    let Some(quorum) = &policy.endorsement_quorum else {
        return vec![];
    };
    let mut out = Vec::new();
    let mut distinct: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for did in endorsers {
        if did == frame_authority {
            continue;
        }
        if let Some(allowed) = &quorum.authorized_endorsers {
            if !allowed.iter().any(|d| d == did) {
                out.push(Violation::new(
                    "unauthorized-endorser",
                    format!("endorser {did} is not authorized"),
                ));
                continue;
            }
        }
        distinct.insert(did.as_str());
    }
    if (distinct.len() as u64) < quorum.count {
        out.push(Violation::new(
            "endorsement-quorum-unmet",
            format!(
                "qualifying endorsements {} below quorum {}",
                distinct.len(),
                quorum.count
            ),
        ));
    }
    out
}

#[cfg(test)]
mod quorum_tests {
    use super::*;

    fn dids() -> (String, String, String) {
        (
            "did:key:z6MkhaXgBZDvotDkT6LaY9WcxwqvYhommEddoP8rmLzyH8o8".to_string(),
            "did:key:z6Mko9hTggMwjSTEaJaPUfE6tqcy2xvU6BnNq3e3o8qVBiyH".to_string(),
            "did:key:z6MkrQ8P7J9mN2vX4yH5tG7qcy2xvU6BnNq3e3o8qVBiyH0abc".to_string(),
        )
    }

    #[test]
    fn quorum_fields_require_v12() {
        let (a, _, _) = dids();
        let body = serde_json::json!({
            "policy_version": POLICY_VERSION_11,
            "endorsement_quorum": {"count": 2},
        });
        assert!(parse_policy(&body).is_err());
        let _ = a;
        let ok = parse_policy(&serde_json::json!({
            "policy_version": POLICY_VERSION_12,
            "endorsement_quorum": {"count": 2, "authorized_endorsers": [a]},
        }))
        .unwrap();
        assert!(ok.is_v12);
        assert!(parse_policy(&serde_json::json!({
            "policy_version": POLICY_VERSION_12,
            "endorsement_quorum": {"count": 0},
        }))
        .is_err());
    }

    #[test]
    fn self_endorsement_excluded_and_distinct_counted() {
        let (fa, e1, e2) = dids();
        let p = parse_policy(&serde_json::json!({
            "policy_version": POLICY_VERSION_12,
            "endorsement_quorum": {"count": 2},
        }))
        .unwrap();
        // Self + one other = only 1 qualifying.
        let v = evaluate_endorsement_quorum(&p, &fa, &[fa.clone(), e1.clone()]);
        assert!(v.iter().any(|x| x.code == "endorsement-quorum-unmet"));
        // Same endorser twice = 1.
        let v = evaluate_endorsement_quorum(&p, &fa, &[e1.clone(), e1.clone()]);
        assert!(v.iter().any(|x| x.code == "endorsement-quorum-unmet"));
        // Two distinct others pass.
        let v = evaluate_endorsement_quorum(&p, &fa, &[e1, e2]);
        assert!(v.is_empty());
    }

    #[test]
    fn unauthorized_endorser_violates() {
        let (fa, e1, e2) = dids();
        let p = parse_policy(&serde_json::json!({
            "policy_version": POLICY_VERSION_12,
            "endorsement_quorum": {"count": 1, "authorized_endorsers": [e1.clone()]},
        }))
        .unwrap();
        let v = evaluate_endorsement_quorum(&p, &fa, &[e2]);
        assert!(v.iter().any(|x| x.code == "unauthorized-endorser"));
        let v = evaluate_endorsement_quorum(&p, &fa, &[e1]);
        assert!(v.is_empty());
    }
}

/// Evaluate §46.7 whole-graph transparency inclusion: every required hash
/// (decision, frame, transitive parents and parent frames) must appear in
/// the anchored set. One violation per missing hash (capped with a summary
/// past 100 so reports stay bounded on huge graphs).
pub fn evaluate_transparency_inclusion(
    required: &[String],
    anchored: &std::collections::HashSet<String>,
) -> Vec<Violation> {
    const CAP: usize = 100;
    let mut out = Vec::new();
    let mut missing = 0usize;
    for h in required {
        if !anchored.contains(h) {
            missing += 1;
            if out.len() < CAP {
                out.push(Violation::new(
                    "transparency-inclusion-missing",
                    format!("graph hash not anchored: {h}"),
                ));
            }
        }
    }
    if missing > out.len() {
        out.push(Violation::new(
            "transparency-inclusion-missing",
            format!("and {} more unanchored graph hashes", missing - out.len()),
        ));
    }
    out
}

/// Evaluate revocation: every DID observed anywhere in the verified graph
/// must be absent from the union of listed-authority revocation sets.
/// One violation per hit.
pub fn evaluate_revocations(
    graph_dids: &[String],
    revoked: &std::collections::HashSet<String>,
) -> Vec<Violation> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for did in graph_dids {
        if revoked.contains(did) && seen.insert(did.clone()) {
            out.push(Violation::new(
                "revoked-actor",
                format!("actor is revoked: {did}"),
            ));
        }
    }
    out
}

/// Evaluate log-depth freshness for the root decision anchor:
/// `log_size - anchor_index <= max_depth`.
pub fn evaluate_anchor_depth(
    anchor_index: Option<u64>,
    log_size: u64,
    max_depth: u64,
) -> Vec<Violation> {
    match anchor_index {
        Some(idx) if log_size >= idx && log_size - idx <= max_depth => vec![],
        Some(idx) => vec![Violation::new(
            "stale-anchor",
            format!("anchor at index {idx} is deeper than {max_depth} in size-{log_size} log"),
        )],
        None => vec![Violation::new(
            "stale-anchor",
            "decision anchor missing from log".to_string(),
        )],
    }
}

#[cfg(test)]
mod revocation_tests {
    use super::*;

    #[test]
    fn v14_gates() {
        assert!(parse_policy(&serde_json::json!({
            "policy_version": POLICY_VERSION_13,
            "revocation_authorities": [],
        }))
        .is_err());
        let p = parse_policy(&serde_json::json!({
            "policy_version": POLICY_VERSION_14,
            "revocation_authorities": [
                "did:key:z6MkhaXgBZDvotDkT6LaY9WcxwqvYhommEddoP8rmLzyH8o8"
            ],
            "max_anchor_depth": 100,
        }))
        .unwrap();
        assert!(p.is_v14);
        assert_eq!(p.max_anchor_depth, Some(100));
    }

    #[test]
    fn revoked_hits_and_depth_math() {
        let revoked: std::collections::HashSet<String> =
            ["did:key:z6MkhaXgBZDvotDkT6LaY9WcxwqvYhommEddoP8rmLzyH8o8".to_string()]
                .into_iter()
                .collect();
        let v = evaluate_revocations(
            &["did:key:z6MkhaXgBZDvotDkT6LaY9WcxwqvYhommEddoP8rmLzyH8o8".to_string()],
            &revoked,
        );
        assert!(v.iter().any(|x| x.code == "revoked-actor"));
        assert!(evaluate_revocations(
            &["did:key:z6Mko9hTggMwjSTEaJaPUfE6tqcy2xvU6BnNq3e3o8qVBiyH".to_string()],
            &revoked
        )
        .is_empty());
        assert!(evaluate_anchor_depth(Some(90), 100, 10).is_empty());
        assert!(!evaluate_anchor_depth(Some(89), 100, 10).is_empty());
        assert!(!evaluate_anchor_depth(None, 100, 10).is_empty());
    }
}

/// A verified witness sighting: approver DID plus the attested state.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct WitnessSighting {
    pub did: String,
    pub log_id: String,
    pub root: String,
    pub size: u64,
}

/// Evaluate §46.9 witness quorum over verified sightings: group by
/// identical state, count distinct DIDs per state (allow-list enforced),
/// pass iff some single state reaches quorum.
pub fn evaluate_witness_quorum(policy: &Policy, sightings: &[WitnessSighting]) -> Vec<Violation> {
    let Some(quorum) = &policy.witness_quorum else {
        return vec![];
    };
    let mut out = Vec::new();
    // state -> distinct DIDs
    let mut states: std::collections::HashMap<
        (String, String, u64),
        std::collections::HashSet<&str>,
    > = std::collections::HashMap::new();
    for s in sightings {
        if let Some(allowed) = &quorum.authorized_witnesses {
            if !allowed.iter().any(|d| d == &s.did) {
                out.push(Violation::new(
                    "unauthorized-witness",
                    format!("witness {} is not authorized", s.did),
                ));
                continue;
            }
        }
        states
            .entry((s.log_id.clone(), s.root.clone(), s.size))
            .or_default()
            .insert(s.did.as_str());
    }
    let best = states
        .values()
        .map(|dids| dids.len() as u64)
        .max()
        .unwrap_or(0);
    if best < quorum.count {
        out.push(Violation::new(
            "witness-quorum-unmet",
            format!(
                "best witnessed state has {best} of {} required",
                quorum.count
            ),
        ));
    }
    out
}

#[cfg(test)]
mod witness_quorum_tests {
    use super::*;

    fn sighting(did: &str, root: &str, size: u64) -> WitnessSighting {
        WitnessSighting {
            did: did.to_string(),
            log_id: "sha256:00".to_string() + &"00".repeat(29),
            root: root.to_string(),
            size,
        }
    }

    const A: &str = "did:key:z6MkhaXgBZDvotDkT6LaY9WcxwqvYhommEddoP8rmLzyH8o8";
    const B: &str = "did:key:z6Mko9hTggMwjSTEaJaPUfE6tqcy2xvU6BnNq3e3o8qVBiyH";
    const R1: &str = "sha256:aa";
    const R2: &str = "sha256:bb";

    fn quorum_policy() -> Policy {
        parse_policy(&serde_json::json!({
            "policy_version": POLICY_VERSION_15,
            "witness_quorum": {"count": 2},
        }))
        .unwrap()
    }

    #[test]
    fn version_gate() {
        assert!(parse_policy(&serde_json::json!({
            "policy_version": POLICY_VERSION_14,
            "witness_quorum": {"count": 1},
        }))
        .is_err());
        assert!(parse_policy(&serde_json::json!({
            "policy_version": POLICY_VERSION_15,
            "witness_quorum": {"count": 0},
        }))
        .is_err());
    }

    #[test]
    fn same_state_counts_distinct_dids() {
        let p = quorum_policy();
        assert!(evaluate_witness_quorum(&p, &[sighting(A, R1, 3), sighting(B, R1, 3)]).is_empty());
        // Same DID twice counts once.
        let v = evaluate_witness_quorum(&p, &[sighting(A, R1, 3), sighting(A, R1, 3)]);
        assert!(v.iter().any(|x| x.code == "witness-quorum-unmet"));
    }

    #[test]
    fn mixed_states_fail() {
        let p = quorum_policy();
        let v = evaluate_witness_quorum(&p, &[sighting(A, R1, 3), sighting(B, R2, 4)]);
        assert!(v.iter().any(|x| x.code == "witness-quorum-unmet"));
    }

    #[test]
    fn allow_list_enforced() {
        let p = parse_policy(&serde_json::json!({
            "policy_version": POLICY_VERSION_15,
            "witness_quorum": {"count": 1, "authorized_witnesses": [A]},
        }))
        .unwrap();
        let v = evaluate_witness_quorum(&p, &[sighting(B, R1, 3)]);
        assert!(v.iter().any(|x| x.code == "unauthorized-witness"));
        assert!(evaluate_witness_quorum(&p, &[sighting(A, R1, 3)]).is_empty());
    }
}
