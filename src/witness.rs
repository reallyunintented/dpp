//! Witness predicate (SPEC §47.6): a witness attests it saw a log state
//! (genesis-bound log-id, root, size). Says nothing about entry validity.

use crate::errors::VerifyError;
use crate::model::{is_digest_str, ActorType};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const PREDICATE_TYPE: &str = "https://github.com/reallyunintended/dpp/predicate/witness/v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WitnessPredicate {
    pub log_id: String,
    pub root: String,
    pub tree_size: u64,
    pub witness: Witness,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub statement: Option<String>,
    pub timestamp: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Witness {
    pub id: String,
    #[serde(rename = "type")]
    pub actor_type: ActorType,
}

impl WitnessPredicate {
    pub fn parse(value: &Value) -> Result<Self, VerifyError> {
        let obj = value.as_object().ok_or_else(|| {
            VerifyError::SchemaError("witness predicate must be an object".into())
        })?;
        for k in obj.keys() {
            if !matches!(
                k.as_str(),
                "log_id" | "root" | "tree_size" | "witness" | "statement" | "timestamp"
            ) {
                return Err(VerifyError::SchemaError(format!(
                    "unknown witness field: {k}"
                )));
            }
        }
        let p: Self = serde_json::from_value(value.clone())
            .map_err(|e| VerifyError::SchemaError(format!("witness shape: {e}")))?;
        if !is_digest_str(&p.log_id) {
            return Err(VerifyError::SchemaError("bad log_id".into()));
        }
        if !is_digest_str(&p.root) {
            return Err(VerifyError::SchemaError("bad root".into()));
        }
        if p.tree_size == 0 {
            return Err(VerifyError::SchemaError(
                "tree_size must be >= 1 (empty logs unwitnessable)".into(),
            ));
        }
        crate::identity::check_did_key_wellformed(&p.witness.id)?;
        if let Some(s) = &p.statement {
            if s.is_empty() {
                return Err(VerifyError::SchemaError(
                    "witness statement must be non-empty".into(),
                ));
            }
        }
        if p.timestamp < 0 {
            return Err(VerifyError::SchemaError(
                "timestamp must be non-negative".into(),
            ));
        }
        if let Some(Value::Object(wo)) = obj.get("witness").cloned() {
            for k in wo.keys() {
                if k != "id" && k != "type" {
                    return Err(VerifyError::SchemaError(format!(
                        "unknown witness actor field: {k}"
                    )));
                }
            }
        }
        Ok(p)
    }
}
