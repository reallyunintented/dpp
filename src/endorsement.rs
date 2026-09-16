//! Frame-endorsement predicate (SPEC §48.3): an independent countersignature
//! of agreement with an exact Frame hash. Proves agreement, never
//! independent key custody.

use crate::errors::VerifyError;
use crate::model::{is_digest_str, ActorType};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const PREDICATE_TYPE: &str =
    "https://github.com/reallyunintended/dpp/predicate/frame-endorsement/v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EndorsementPredicate {
    pub frame_hash: String,
    pub endorser: Endorser,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub statement: Option<String>,
    pub timestamp: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Endorser {
    pub id: String,
    #[serde(rename = "type")]
    pub actor_type: ActorType,
}

impl EndorsementPredicate {
    pub fn parse(value: &Value) -> Result<Self, VerifyError> {
        let obj = value.as_object().ok_or_else(|| {
            VerifyError::SchemaError("endorsement predicate must be an object".into())
        })?;
        for k in obj.keys() {
            if !matches!(
                k.as_str(),
                "frame_hash" | "endorser" | "statement" | "timestamp"
            ) {
                return Err(VerifyError::SchemaError(format!(
                    "unknown endorsement field: {k}"
                )));
            }
        }
        let p: Self = serde_json::from_value(value.clone())
            .map_err(|e| VerifyError::SchemaError(format!("endorsement shape: {e}")))?;
        if !is_digest_str(&p.frame_hash) {
            return Err(VerifyError::SchemaError("bad frame_hash".into()));
        }
        crate::identity::check_did_key_wellformed(&p.endorser.id)?;
        if let Some(s) = &p.statement {
            if s.is_empty() {
                return Err(VerifyError::SchemaError(
                    "endorsement statement must be non-empty".into(),
                ));
            }
        }
        if p.timestamp < 0 {
            return Err(VerifyError::SchemaError(
                "timestamp must be non-negative".into(),
            ));
        }
        // endorser must carry exactly id + type (serde ignores extras without
        // deny_unknown_fields; check raw object here).
        if let Some(Value::Object(eo)) = obj.get("endorser").cloned() {
            for k in eo.keys() {
                if k != "id" && k != "type" {
                    return Err(VerifyError::SchemaError(format!(
                        "unknown endorser field: {k}"
                    )));
                }
            }
        }
        Ok(p)
    }
}
