//! Decision predicate validation + decision_hash + accounting.

use crate::errors::VerifyError;
use crate::model::{is_digest_str, ActorType};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};

pub const PREDICATE_TYPE: &str = "https://github.com/reallyunintended/dpp/predicate/decision/v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecisionPredicate {
    pub frame_hash: String,
    pub decision_actor: DecisionActor,
    pub outcome: Outcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rejections: Option<Vec<Rejection>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unresolved: Option<Vec<Unresolved>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evaluations: Option<Vec<Evaluation>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_context: Option<ExecutionContext>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_decisions: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionActor {
    pub id: String,
    #[serde(rename = "type")]
    pub actor_type: ActorType,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Outcome {
    pub selected: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rejection {
    pub candidate: String,
    pub reason: String,
    pub supporting_evidence: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Unresolved {
    pub candidate: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evaluation {
    pub candidate: String,
    pub operation: String,
    pub result: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionContext {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_hash: Option<String>,
}

impl DecisionPredicate {
    pub fn parse(value: &Value) -> Result<Self, VerifyError> {
        let obj = value.as_object().ok_or_else(|| {
            VerifyError::SchemaError("decision predicate must be an object".into())
        })?;
        for k in obj.keys() {
            if !matches!(
                k.as_str(),
                "frame_hash"
                    | "decision_actor"
                    | "outcome"
                    | "rejections"
                    | "unresolved"
                    | "evaluations"
                    | "execution_context"
                    | "parent_decisions"
            ) {
                return Err(VerifyError::SchemaError(format!(
                    "unknown decision field: {k}"
                )));
            }
        }
        let p: Self = serde_json::from_value(value.clone())
            .map_err(|e| VerifyError::SchemaError(format!("decision shape: {e}")))?;
        p.validate_shape()?;
        Ok(p)
    }

    /// Shape-level checks (sortedness, uniqueness, types). Frame-relative
    /// closure/accounting is done by the verifier with the Frame in hand.
    pub fn validate_shape(&self) -> Result<(), VerifyError> {
        if !is_digest_str(&self.frame_hash) {
            return Err(VerifyError::SchemaError("bad frame_hash".into()));
        }
        crate::identity::check_did_key_wellformed(&self.decision_actor.id)?;
        if !is_digest_str(&self.outcome.selected) {
            return Err(VerifyError::SchemaError("bad outcome.selected".into()));
        }
        // outcome must have exactly `selected`
        // (serde would ignore extras without deny_unknown_fields; check raw in parse? keep struct-level)
        if let Some(rej) = &self.rejections {
            let mut seen = HashSet::new();
            let sorted_check: Vec<&str> = rej.iter().map(|r| r.candidate.as_str()).collect();
            let mut s2 = sorted_check.clone();
            s2.sort();
            if sorted_check != s2 {
                return Err(VerifyError::CanonicalityError(
                    "rejections must be sorted by candidate".into(),
                ));
            }
            for r in rej {
                if !is_digest_str(&r.candidate) {
                    return Err(VerifyError::SchemaError("bad rejection candidate".into()));
                }
                if r.reason.is_empty() {
                    return Err(VerifyError::SchemaError(
                        "rejection reason must be non-empty".into(),
                    ));
                }
                if !seen.insert(&r.candidate) {
                    return Err(VerifyError::CandidateAccountingError(format!(
                        "duplicate rejection candidate: {}",
                        r.candidate
                    )));
                }
                // supporting_evidence: sorted, unique, valid digests
                let ev = r.supporting_evidence.clone();
                let mut s = ev.clone();
                s.sort();
                if ev != s {
                    return Err(VerifyError::CanonicalityError(
                        "supporting_evidence must be sorted".into(),
                    ));
                }
                let mut eset = HashSet::new();
                for e in &ev {
                    if !is_digest_str(e) {
                        return Err(VerifyError::SchemaError(format!(
                            "bad evidence digest: {e}"
                        )));
                    }
                    if !eset.insert(e) {
                        return Err(VerifyError::SchemaError(format!(
                            "duplicate evidence digest: {e}"
                        )));
                    }
                }
                // `seen` already rejects intra-bucket duplicates above.
            }
        }
        if let Some(unr) = &self.unresolved {
            let mut seen = HashSet::new();
            let v: Vec<&str> = unr.iter().map(|u| u.candidate.as_str()).collect();
            let mut s = v.clone();
            s.sort();
            if v != s {
                return Err(VerifyError::CanonicalityError(
                    "unresolved must be sorted by candidate".into(),
                ));
            }
            for u in unr {
                if !is_digest_str(&u.candidate) {
                    return Err(VerifyError::SchemaError("bad unresolved candidate".into()));
                }
                if !seen.insert(&u.candidate) {
                    return Err(VerifyError::CandidateAccountingError(format!(
                        "duplicate unresolved candidate: {}",
                        u.candidate
                    )));
                }
            }
        }
        if let Some(evals) = &self.evaluations {
            let v: Vec<(&str, &str, &str)> = evals
                .iter()
                .map(|e| {
                    (
                        e.candidate.as_str(),
                        e.operation.as_str(),
                        e.result.as_str(),
                    )
                })
                .collect();
            let mut s = v.clone();
            s.sort();
            if v != s {
                return Err(VerifyError::CanonicalityError(
                    "evaluations must be sorted by (candidate, operation, result)".into(),
                ));
            }
            let mut seen = HashSet::new();
            for e in evals {
                if !is_digest_str(&e.candidate) {
                    return Err(VerifyError::SchemaError("bad evaluation candidate".into()));
                }
                if e.operation.is_empty() {
                    return Err(VerifyError::SchemaError(
                        "evaluation operation non-empty".into(),
                    ));
                }
                if !is_digest_str(&e.result) {
                    return Err(VerifyError::SchemaError("bad evaluation result".into()));
                }
                if !seen.insert((e.candidate.clone(), e.operation.clone(), e.result.clone())) {
                    return Err(VerifyError::SchemaError(
                        "duplicate evaluation tuple".into(),
                    ));
                }
            }
        }
        if let Some(ctx) = &self.execution_context {
            if let Some(rh) = &ctx.runtime_hash {
                if !is_digest_str(rh) {
                    return Err(VerifyError::SchemaError("bad runtime_hash".into()));
                }
            }
        }
        if let Some(parents) = &self.parent_decisions {
            let mut seen = HashSet::new();
            let mut s = parents.clone();
            s.sort();
            if *s != *parents {
                return Err(VerifyError::CanonicalityError(
                    "parent_decisions must be sorted".into(),
                ));
            }
            for p in parents {
                if !is_digest_str(p) {
                    return Err(VerifyError::SchemaError(format!("bad parent hash: {p}")));
                }
                if !seen.insert(p) {
                    return Err(VerifyError::ParentGraphError(format!(
                        "duplicate parent reference: {p}"
                    )));
                }
            }
        }
        // Cross-bucket overlap at shape level (selected vs rejections/unresolved)
        if let Some(rej) = &self.rejections {
            for r in rej {
                if r.candidate == self.outcome.selected {
                    return Err(VerifyError::CandidateAccountingError(
                        "selected also in rejections".into(),
                    ));
                }
            }
        }
        if let Some(unr) = &self.unresolved {
            for u in unr {
                if u.candidate == self.outcome.selected {
                    return Err(VerifyError::CandidateAccountingError(
                        "selected also in unresolved".into(),
                    ));
                }
            }
            if let Some(rej) = &self.rejections {
                let rset: HashSet<&str> = rej.iter().map(|r| r.candidate.as_str()).collect();
                for u in unr {
                    if rset.contains(u.candidate.as_str()) {
                        return Err(VerifyError::CandidateAccountingError(
                            "candidate in both rejected and unresolved".into(),
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    /// Full accounting against the bound Frame candidate set.
    pub fn check_accounting(
        &self,
        frame_candidates: &HashSet<String>,
    ) -> Result<Counts, VerifyError> {
        let mut rejected: HashMap<&str, usize> = HashMap::new();
        for r in self.rejections.as_deref().unwrap_or(&[]) {
            *rejected.entry(r.candidate.as_str()).or_default() += 1;
        }
        let unresolved: Vec<&str> = self
            .unresolved
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .map(|u| u.candidate.as_str())
            .collect();
        // closure: every mentioned candidate in frame
        let mut mentioned: Vec<&str> = vec![self.outcome.selected.as_str()];
        mentioned.extend(rejected.keys().copied());
        mentioned.extend(unresolved.iter().copied());
        if let Some(evals) = &self.evaluations {
            for e in evals {
                mentioned.push(e.candidate.as_str());
            }
        }
        for m in &mentioned {
            if !frame_candidates.contains(*m) {
                return Err(VerifyError::CandidateAccountingError(format!(
                    "candidate not in frame: {m}"
                )));
            }
        }
        // exhaustive: every frame candidate exactly once across S/R/U
        let mut buckets: HashSet<&str> = HashSet::new();
        buckets.insert(self.outcome.selected.as_str());
        for r in rejected.keys() {
            if !buckets.insert(*r) {
                return Err(VerifyError::CandidateAccountingError("overlap".into()));
            }
        }
        for u in &unresolved {
            if !buckets.insert(*u) {
                return Err(VerifyError::CandidateAccountingError("overlap".into()));
            }
        }
        let mut missing: Vec<&str> = frame_candidates
            .iter()
            .map(String::as_str)
            .filter(|c| !buckets.contains(*c))
            .collect();
        if !missing.is_empty() {
            missing.sort();
            return Err(VerifyError::CandidateAccountingError(format!(
                "candidates missing from status buckets: {}",
                missing.join(", ")
            )));
        }
        if buckets.len() != frame_candidates.len() {
            return Err(VerifyError::CandidateAccountingError(
                "accounting mismatch".into(),
            ));
        }
        Ok(Counts {
            candidates: frame_candidates.len(),
            selected: 1,
            rejected: rejected.len(),
            unresolved: unresolved.len(),
        })
    }

    #[must_use]
    pub fn parents(&self) -> &[String] {
        self.parent_decisions.as_deref().unwrap_or(&[])
    }

    /// All digests the artifact directory must contain (evidence + eval results + runtime).
    #[must_use]
    pub fn referenced_artifact_digests(&self) -> Vec<String> {
        let mut out = Vec::new();
        for r in self.rejections.as_deref().unwrap_or(&[]) {
            out.extend(r.supporting_evidence.iter().cloned());
        }
        for e in self.evaluations.as_deref().unwrap_or(&[]) {
            out.push(e.result.clone());
        }
        if let Some(ctx) = &self.execution_context {
            if let Some(rh) = &ctx.runtime_hash {
                out.push(rh.clone());
            }
        }
        out
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Counts {
    pub candidates: usize,
    pub selected: usize,
    pub rejected: usize,
    pub unresolved: usize,
}

/// `decision_hash = "sha256:" + hex(SHA256(JCS(decision_predicate)))`.
pub fn decision_hash(predicate_value: &Value) -> Result<String, VerifyError> {
    let bytes = crate::canonical::jcs_canonicalize(predicate_value)?;
    Ok(format!("sha256:{}", crate::crypto::sha256_bytes(&bytes)))
}
