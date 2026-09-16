//! in-toto Statement v1 strict parsing.

use crate::errors::VerifyError;
use serde_json::Value;

pub const STATEMENT_TYPE: &str = "https://in-toto.io/Statement/v1";

#[derive(Debug, Clone)]
pub struct ParsedStatement {
    pub subject: Value,
    pub predicate_type: String,
    pub predicate: Value,
    /// Full statement value (for canonicality recompute).
    pub value: Value,
}

pub fn parse_statement(value: &Value) -> Result<ParsedStatement, VerifyError> {
    let obj = value
        .as_object()
        .ok_or_else(|| VerifyError::ParseError("Statement is not an object".into()))?;
    for k in obj.keys() {
        if k != "_type" && k != "subject" && k != "predicateType" && k != "predicate" {
            return Err(VerifyError::SchemaError(format!(
                "unknown Statement field: {k}"
            )));
        }
    }
    let t = obj
        .get("_type")
        .and_then(Value::as_str)
        .ok_or_else(|| VerifyError::ParseError("Statement._type must be a string".into()))?;
    if t != STATEMENT_TYPE {
        return Err(VerifyError::UnsupportedError(format!(
            "unsupported Statement type: {t}"
        )));
    }
    let subject = obj
        .get("subject")
        .ok_or_else(|| VerifyError::ParseError("Statement.subject missing".into()))?
        .clone();
    let predicate_type = obj
        .get("predicateType")
        .and_then(Value::as_str)
        .ok_or_else(|| VerifyError::ParseError("Statement.predicateType must be a string".into()))?
        .to_string();
    let predicate = obj
        .get("predicate")
        .ok_or_else(|| VerifyError::ParseError("Statement.predicate missing".into()))?
        .clone();
    if !predicate.is_object() {
        return Err(VerifyError::ParseError(
            "Statement.predicate must be an object".into(),
        ));
    }
    Ok(ParsedStatement {
        subject,
        predicate_type,
        predicate,
        value: value.clone(),
    })
}
