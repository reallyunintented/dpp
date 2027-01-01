//! Approval predicate validation.

use crate::errors::VerifyError;
use crate::model::{is_digest_str, ActorType};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const PREDICATE_TYPE: &str = "https://github.com/reallyunintended/dpp/predicate/approval/v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalPredicate {
    pub decision_hash: String,
    pub approval_actor: ApprovalActor,
    pub result: ApprovalResult,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub timestamp: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalActor {
    pub id: String,
    #[serde(rename = "type")]
    pub actor_type: ActorType,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ApprovalResult {
    Approved,
    Rejected,
}

impl ApprovalPredicate {
    pub fn parse(value: &Value) -> Result<Self, VerifyError> {
        let obj = value.as_object().ok_or_else(|| {
            VerifyError::SchemaError("approval predicate must be an object".into())
        })?;
        for k in obj.keys() {
            if !matches!(
                k.as_str(),
                "decision_hash" | "approval_actor" | "result" | "reason" | "timestamp"
            ) {
                return Err(VerifyError::SchemaError(format!(
                    "unknown approval field: {k}"
                )));
            }
        }
        let p: Self = serde_json::from_value(value.clone())
            .map_err(|e| VerifyError::SchemaError(format!("approval shape: {e}")))?;
        if !is_digest_str(&p.decision_hash) {
            return Err(VerifyError::SchemaError("bad decision_hash".into()));
        }
        crate::identity::check_did_key_wellformed(&p.approval_actor.id)?;
        if p.timestamp < 0 {
            return Err(VerifyError::SchemaError(
                "timestamp must be non-negative".into(),
            ));
        }
        Ok(p)
    }
}
