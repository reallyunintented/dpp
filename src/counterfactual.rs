//! Counterfactual predicate (SPEC §49): a signed alternate-execution claim
//! bound to an exact Decision hash. Establishes the claim was signed —
//! never that the run happened, the result is truthful, or any causal
//! "would have" relationship holds.

use crate::errors::VerifyError;
use crate::model::{is_digest_str, ActorType};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const PREDICATE_TYPE: &str =
    "https://github.com/reallyunintended/dpp/predicate/counterfactual/v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CounterfactualPredicate {
    pub decision_hash: String,
    pub counterfactual_actor: CounterfactualActor,
    pub premise: Premise,
    pub result: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub timestamp: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CounterfactualActor {
    pub id: String,
    #[serde(rename = "type")]
    pub actor_type: ActorType,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Premise {
    pub candidate: String,
    pub operation: String,
}

impl CounterfactualPredicate {
    pub fn parse(value: &Value) -> Result<Self, VerifyError> {
        let obj = value.as_object().ok_or_else(|| {
            VerifyError::SchemaError("counterfactual predicate must be an object".into())
        })?;
        for k in obj.keys() {
            if !matches!(
                k.as_str(),
                "decision_hash"
                    | "counterfactual_actor"
                    | "premise"
                    | "result"
                    | "note"
                    | "timestamp"
            ) {
                return Err(VerifyError::SchemaError(format!(
                    "unknown counterfactual field: {k}"
                )));
            }
        }
        let p: Self = serde_json::from_value(value.clone())
            .map_err(|e| VerifyError::SchemaError(format!("counterfactual shape: {e}")))?;
        if !is_digest_str(&p.decision_hash) {
            return Err(VerifyError::SchemaError("bad decision_hash".into()));
        }
        crate::identity::check_did_key_wellformed(&p.counterfactual_actor.id)?;
        if !is_digest_str(&p.premise.candidate) {
            return Err(VerifyError::SchemaError("bad premise candidate".into()));
        }
        if p.premise.operation.is_empty() {
            return Err(VerifyError::SchemaError(
                "premise operation must be non-empty".into(),
            ));
        }
        if !is_digest_str(&p.result) {
            return Err(VerifyError::SchemaError("bad result digest".into()));
        }
        if let Some(n) = &p.note {
            if n.is_empty() {
                return Err(VerifyError::SchemaError(
                    "counterfactual note must be non-empty".into(),
                ));
            }
        }
        if p.timestamp < 0 {
            return Err(VerifyError::SchemaError(
                "timestamp must be non-negative".into(),
            ));
        }
        // Nested objects carry exactly their specified fields.
        if let Some(Value::Object(ao)) = obj.get("counterfactual_actor").cloned() {
            for k in ao.keys() {
                if k != "id" && k != "type" {
                    return Err(VerifyError::SchemaError(format!(
                        "unknown counterfactual_actor field: {k}"
                    )));
                }
            }
        }
        if let Some(Value::Object(po)) = obj.get("premise").cloned() {
            for k in po.keys() {
                if k != "candidate" && k != "operation" {
                    return Err(VerifyError::SchemaError(format!(
                        "unknown premise field: {k}"
                    )));
                }
            }
        }
        Ok(p)
    }
}
