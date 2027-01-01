//! Salted redaction transport (SPEC §50.1–50.3): concealable decision
//! fields are committed as `SHA256(salt ‖ value)` in a signed
//! `redaction/v1` attestation. Salts are secret key material and NEVER
//! appear in any attestation.

use crate::errors::VerifyError;
use crate::model::{is_digest_str, ActorType};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const PREDICATE_TYPE: &str = "https://github.com/reallyunintended/dpp/predicate/redaction/v1";

/// Closed concealable-field address space: (collection, subfield).
/// `execution_context.model_id` is addressed as ("execution_context", "model_id").
fn allowed_subfield(collection: &str, sub: &str) -> bool {
    matches!(
        (collection, sub),
        ("rejections", "reason")
            | ("unresolved", "note")
            | ("evaluations", "operation")
            | ("execution_context", "model_id")
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldPath {
    pub collection: String,
    pub index: Option<usize>,
    pub subfield: String,
}

impl FieldPath {
    pub fn canonical(&self) -> String {
        match self.index {
            Some(i) => format!("{}[{}].{}", self.collection, i, self.subfield),
            None => format!("{}.{}", self.collection, self.subfield),
        }
    }
}

/// Parse `name[i].field` or `name.field` (execution_context only).
pub fn parse_field_path(s: &str) -> Result<FieldPath, VerifyError> {
    let err = || VerifyError::ParseError(format!("bad field path: {s}"));
    if let Some(dot) = s.find('.') {
        let (head, sub) = (&s[..dot], &s[dot + 1..]);
        if sub.is_empty() || sub.contains(['.', '[', ']']) {
            return Err(err());
        }
        if let Some(br) = head.find('[') {
            let name = &head[..br];
            let idx = head[br..]
                .strip_prefix('[')
                .and_then(|r| r.strip_suffix(']'))
                .ok_or_else(err)?;
            let index: usize = idx.parse().map_err(|_| err())?;
            if name == "execution_context" || !allowed_subfield(name, sub) {
                return Err(err());
            }
            let path = FieldPath {
                collection: name.to_string(),
                index: Some(index),
                subfield: sub.to_string(),
            };
            // `[00]` and `[+0]` parse as 0: accept only the canonical
            // spelling, or one field could be listed twice.
            if path.canonical() != s {
                return Err(err());
            }
            return Ok(path);
        }
        // Bare `execution_context.model_id`.
        if head == "execution_context" && allowed_subfield(head, sub) {
            return Ok(FieldPath {
                collection: head.to_string(),
                index: None,
                subfield: sub.to_string(),
            });
        }
    }
    Err(err())
}

/// Resolve a field path against a decision predicate JSON; returns the text.
pub fn resolve_field(predicate: &Value, path: &FieldPath) -> Result<String, VerifyError> {
    let err = || VerifyError::ParseError(format!("dangling field path: {}", path.canonical()));
    if path.collection == "execution_context" {
        let ctx = predicate.get("execution_context").ok_or_else(err)?;
        return ctx
            .get(&path.subfield)
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(err);
    }
    let arr = predicate
        .get(&path.collection)
        .and_then(Value::as_array)
        .ok_or_else(err)?;
    let i = path.index.ok_or_else(err)?;
    let entry = arr.get(i).ok_or_else(err)?;
    entry
        .get(&path.subfield)
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(err)
}

/// Concealment digest: SHA256(32-byte salt ‖ UTF-8 value), DPP digest form.
pub fn concealment_digest(salt: &[u8; 32], value: &str) -> String {
    let mut input = Vec::with_capacity(32 + value.len());
    input.extend_from_slice(salt);
    input.extend_from_slice(value.as_bytes());
    format!("sha256:{}", crate::crypto::sha256_bytes(&input))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConcealedEntry {
    pub field: String,
    pub digest: String,
    pub commitment: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedactionPredicate {
    pub decision_hash: String,
    pub redactor: Redactor,
    pub concealed: Vec<ConcealedEntry>,
    pub timestamp: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Redactor {
    pub id: String,
    #[serde(rename = "type")]
    pub actor_type: ActorType,
}

impl RedactionPredicate {
    pub fn parse(value: &Value) -> Result<Self, VerifyError> {
        let obj = value.as_object().ok_or_else(|| {
            VerifyError::SchemaError("redaction predicate must be an object".into())
        })?;
        for k in obj.keys() {
            if !matches!(
                k.as_str(),
                "decision_hash" | "redactor" | "concealed" | "timestamp"
            ) {
                return Err(VerifyError::SchemaError(format!(
                    "unknown redaction field: {k}"
                )));
            }
        }
        let p: Self = serde_json::from_value(value.clone())
            .map_err(|e| VerifyError::SchemaError(format!("redaction shape: {e}")))?;
        if !is_digest_str(&p.decision_hash) {
            return Err(VerifyError::SchemaError("bad decision_hash".into()));
        }
        crate::identity::check_did_key_wellformed(&p.redactor.id)?;
        if p.concealed.is_empty() {
            return Err(VerifyError::SchemaError(
                "concealed must be non-empty".into(),
            ));
        }
        let mut seen = std::collections::HashSet::new();
        for c in &p.concealed {
            // Field must be in the closed address space (parse validates).
            parse_field_path(&c.field).map_err(|_| {
                VerifyError::SchemaError(format!("bad concealed field: {}", c.field))
            })?;
            if !is_digest_str(&c.digest) {
                return Err(VerifyError::SchemaError(format!(
                    "bad concealed digest for {}",
                    c.field
                )));
            }
            // Commitment must be a valid compressed Ristretto point: only
            // then can proofs bind to it.
            crate::zk::decode_commitment(&c.commitment)
                .map_err(|_| VerifyError::SchemaError(format!("bad commitment for {}", c.field)))?;
            if !seen.insert(&c.field) {
                return Err(VerifyError::SchemaError(format!(
                    "duplicate concealed field: {}",
                    c.field
                )));
            }
        }
        // Entries sorted by field for canonical determinism.
        let sorted: Vec<&str> = p.concealed.iter().map(|c| c.field.as_str()).collect();
        let mut s2 = sorted.clone();
        s2.sort();
        if sorted != s2 {
            return Err(VerifyError::CanonicalityError(
                "concealed must be sorted by field".into(),
            ));
        }
        if p.timestamp < 0 {
            return Err(VerifyError::SchemaError(
                "timestamp must be non-negative".into(),
            ));
        }
        if let Some(Value::Object(ro)) = obj.get("redactor").cloned() {
            for k in ro.keys() {
                if k != "id" && k != "type" {
                    return Err(VerifyError::SchemaError(format!(
                        "unknown redactor field: {k}"
                    )));
                }
            }
        }
        Ok(p)
    }
}

/// One holder secret: the salt hiding a field plus the blinding factor
/// opening its attested Pedersen commitment.
#[derive(Debug, Clone)]
pub struct SaltEntry {
    pub field: String,
    pub salt: [u8; 32],
    pub blinding: [u8; 32],
}

fn hex32(hex: &str, what: &str) -> Result<[u8; 32], VerifyError> {
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(VerifyError::ParseError(format!(
            "{what} must be 64 hex chars"
        )));
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16)
            .map_err(|_| VerifyError::ParseError(format!("bad {what} hex")))?;
    }
    Ok(out)
}

/// salts.json document: `{"salts": [{"field", "salt_hex", "blind_hex"}]}`.
/// Blinding factors make the attested Pedersen commitments openable by the
/// holder; like salts, they are secret key material.
pub fn parse_salts_file(path: &std::path::Path) -> Result<Vec<SaltEntry>, VerifyError> {
    let raw = std::fs::read(path)
        .map_err(|e| VerifyError::ParseError(format!("cannot read salts file: {e}")))?;
    if raw.len() > 64 * 1024 {
        return Err(VerifyError::ParseError("salts file too large".into()));
    }
    let text = std::str::from_utf8(&raw)
        .map_err(|_| VerifyError::ParseError("salts file is not valid UTF-8".into()))?;
    crate::canonical::check_no_duplicates(text)?;
    let v: Value = serde_json::from_str(text)
        .map_err(|e| VerifyError::ParseError(format!("salts file is not valid JSON: {e}")))?;
    let obj = v
        .as_object()
        .ok_or_else(|| VerifyError::ParseError("salts document must be an object".into()))?;
    if obj.len() != 1 || !obj.contains_key("salts") {
        return Err(VerifyError::ParseError(
            "salts document must contain exactly salts".into(),
        ));
    }
    let arr = obj["salts"]
        .as_array()
        .ok_or_else(|| VerifyError::ParseError("salts must be an array".into()))?;
    let mut out = Vec::with_capacity(arr.len());
    let mut seen = std::collections::HashSet::new();
    for e in arr {
        let eo = e
            .as_object()
            .ok_or_else(|| VerifyError::ParseError("salt entry must be an object".into()))?;
        if eo.len() != 3
            || !eo.contains_key("field")
            || !eo.contains_key("salt_hex")
            || !eo.contains_key("blind_hex")
        {
            return Err(VerifyError::ParseError(
                "salt entry must contain exactly field, salt_hex, and blind_hex".into(),
            ));
        }
        let field = eo["field"]
            .as_str()
            .ok_or_else(|| VerifyError::ParseError("salt field must be a string".into()))?;
        let salt_hex = eo["salt_hex"]
            .as_str()
            .ok_or_else(|| VerifyError::ParseError("salt_hex must be a string".into()))?;
        let blind_hex = eo["blind_hex"]
            .as_str()
            .ok_or_else(|| VerifyError::ParseError("blind_hex must be a string".into()))?;
        if !seen.insert(field.to_string()) {
            return Err(VerifyError::ParseError(format!(
                "duplicate salt field: {field}"
            )));
        }
        out.push(SaltEntry {
            field: field.to_string(),
            salt: hex32(salt_hex, "salt_hex")?,
            blinding: hex32(blind_hex, "blind_hex")?,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn field_paths() {
        let p = parse_field_path("rejections[0].reason").unwrap();
        assert_eq!(p.canonical(), "rejections[0].reason");
        assert!(parse_field_path("rejections.reason").is_err());
        assert!(parse_field_path("outcome.selected").is_err());
        assert!(parse_field_path("rejections[0].candidate").is_err());
        assert!(parse_field_path("execution_context.model_id").is_ok());
        assert!(parse_field_path("execution_context[x].model_id").is_err());
    }

    #[test]
    fn digest_deterministic() {
        let s = [9u8; 32];
        assert_eq!(concealment_digest(&s, "x"), concealment_digest(&s, "x"));
        assert_ne!(concealment_digest(&s, "x"), concealment_digest(&s, "y"));
        assert_ne!(
            concealment_digest(&s, "x"),
            concealment_digest(&[8u8; 32], "x")
        );
    }
}
