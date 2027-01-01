//! Disclosure packages (SPEC §50.3): holder exhibits revealed fields and
//! zero-knowledge proofs against signed redaction attestations.
//!
//! Package (`dpp-disclosure/1.0`): the redaction envelope, optional linked
//! redaction envelopes (cross-attestation proofs), revealed triples, proofs.

use crate::errors::VerifyError;
use serde_json::{json, Value};

pub const PACKAGE_VERSION: &str = "dpp-disclosure/1.0";

#[derive(Debug, Clone)]
pub struct Revealed {
    pub field: String,
    pub salt: [u8; 32],
    pub value: String,
}

#[derive(Debug, Clone)]
pub struct ProofRef {
    pub decision_hash: String,
    pub field: String,
}

#[derive(Debug, Clone)]
pub enum ProofDoc {
    Opening {
        field: String,
        announce: String,
        s1: String,
        s2: String,
    },
    Equal {
        left: ProofRef,
        right: ProofRef,
        a1: String,
        a2: String,
        s1: String,
        s2: String,
        s3: String,
    },
}

#[derive(Debug, Clone)]
pub struct Package {
    pub redaction: Value,
    pub linked: Vec<Value>,
    pub revealed: Vec<Revealed>,
    pub proofs: Vec<ProofDoc>,
}

fn hex64(s: &str, what: &str) -> Result<[u8; 32], VerifyError> {
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(VerifyError::ParseError(format!(
            "{what} must be 64 hex chars"
        )));
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16)
            .map_err(|_| VerifyError::ParseError(format!("bad {what} hex")))?;
    }
    Ok(out)
}

/// Strict package parse.
pub fn parse_package(value: &Value) -> Result<Package, VerifyError> {
    let obj = value
        .as_object()
        .ok_or_else(|| VerifyError::ParseError("package must be an object".into()))?;
    for k in obj.keys() {
        if ![
            "package_version",
            "redaction",
            "linked",
            "revealed",
            "proofs",
        ]
        .contains(&k.as_str())
        {
            return Err(VerifyError::ParseError(format!(
                "unknown package field: {k}"
            )));
        }
    }
    let version = obj
        .get("package_version")
        .and_then(Value::as_str)
        .ok_or_else(|| VerifyError::ParseError("package_version must be a string".into()))?;
    if version != PACKAGE_VERSION {
        return Err(VerifyError::UnsupportedError(format!(
            "unsupported package version: {version}"
        )));
    }
    let redaction = obj
        .get("redaction")
        .ok_or_else(|| VerifyError::ParseError("package redaction missing".into()))?
        .clone();
    if !redaction.is_object() {
        return Err(VerifyError::ParseError(
            "package redaction must be an object".into(),
        ));
    }
    let mut linked = Vec::new();
    if let Some(lv) = obj.get("linked") {
        for e in lv
            .as_array()
            .ok_or_else(|| VerifyError::ParseError("linked must be an array".into()))?
        {
            if !e.is_object() {
                return Err(VerifyError::ParseError(
                    "linked entries must be objects".into(),
                ));
            }
            linked.push(e.clone());
        }
    }
    let mut revealed = Vec::new();
    if let Some(rv) = obj.get("revealed") {
        let mut seen = std::collections::HashSet::new();
        for e in rv
            .as_array()
            .ok_or_else(|| VerifyError::ParseError("revealed must be an array".into()))?
        {
            let eo = e.as_object().ok_or_else(|| {
                VerifyError::ParseError("revealed entry must be an object".into())
            })?;
            if eo.len() != 3
                || !eo.contains_key("field")
                || !eo.contains_key("salt_hex")
                || !eo.contains_key("value")
            {
                return Err(VerifyError::ParseError(
                    "revealed entry must contain exactly field, salt_hex, value".into(),
                ));
            }
            let field = eo["field"]
                .as_str()
                .ok_or_else(|| VerifyError::ParseError("revealed field must be a string".into()))?;
            crate::redaction::parse_field_path(field)
                .map_err(|_| VerifyError::ParseError(format!("bad revealed field: {field}")))?;
            if !seen.insert(field.to_string()) {
                return Err(VerifyError::ParseError(format!(
                    "duplicate revealed field: {field}"
                )));
            }
            let salt_hex = eo["salt_hex"]
                .as_str()
                .ok_or_else(|| VerifyError::ParseError("salt_hex must be a string".into()))?;
            let value = eo["value"]
                .as_str()
                .ok_or_else(|| VerifyError::ParseError("revealed value must be a string".into()))?;
            revealed.push(Revealed {
                field: field.to_string(),
                salt: hex64(salt_hex, "salt_hex")?,
                value: value.to_string(),
            });
        }
    }
    let mut proofs = Vec::new();
    if let Some(pv) = obj.get("proofs") {
        for e in pv
            .as_array()
            .ok_or_else(|| VerifyError::ParseError("proofs must be an array".into()))?
        {
            proofs.push(parse_proof_doc(e)?);
        }
    }
    Ok(Package {
        redaction,
        linked,
        revealed,
        proofs,
    })
}

fn parse_proof_ref(v: &Value) -> Result<ProofRef, VerifyError> {
    let o = v
        .as_object()
        .ok_or_else(|| VerifyError::ParseError("proof ref must be an object".into()))?;
    if o.len() != 2 || !o.contains_key("decision_hash") || !o.contains_key("field") {
        return Err(VerifyError::ParseError(
            "proof ref must contain exactly decision_hash and field".into(),
        ));
    }
    let dh = o["decision_hash"].as_str().ok_or_else(|| {
        VerifyError::ParseError("proof ref decision_hash must be a string".into())
    })?;
    if !crate::model::is_digest_str(dh) {
        return Err(VerifyError::ParseError(
            "bad proof ref decision_hash".into(),
        ));
    }
    let field = o["field"]
        .as_str()
        .ok_or_else(|| VerifyError::ParseError("proof ref field must be a string".into()))?;
    crate::redaction::parse_field_path(field)
        .map_err(|_| VerifyError::ParseError(format!("bad proof ref field: {field}")))?;
    Ok(ProofRef {
        decision_hash: dh.to_string(),
        field: field.to_string(),
    })
}

fn req_hex(o: &serde_json::Map<String, Value>, k: &str) -> Result<String, VerifyError> {
    let s = o
        .get(k)
        .and_then(Value::as_str)
        .ok_or_else(|| VerifyError::ParseError(format!("proof is missing {k}")))?;
    hex64(s, k)?;
    Ok(s.to_string())
}

fn parse_proof_doc(e: &Value) -> Result<ProofDoc, VerifyError> {
    let o = e
        .as_object()
        .ok_or_else(|| VerifyError::ParseError("proof must be an object".into()))?;
    let t = o
        .get("type")
        .and_then(Value::as_str)
        .ok_or_else(|| VerifyError::ParseError("proof must declare a type".into()))?;
    match t {
        "opening" => {
            for k in o.keys() {
                if !["type", "field", "announce", "s1", "s2"].contains(&k.as_str()) {
                    return Err(VerifyError::ParseError(format!(
                        "unknown opening field: {k}"
                    )));
                }
            }
            let field = o
                .get("field")
                .and_then(Value::as_str)
                .ok_or_else(|| VerifyError::ParseError("opening proof needs a field".into()))?;
            crate::redaction::parse_field_path(field)
                .map_err(|_| VerifyError::ParseError(format!("bad opening field: {field}")))?;
            Ok(ProofDoc::Opening {
                field: field.to_string(),
                announce: req_hex(o, "announce")?,
                s1: req_hex(o, "s1")?,
                s2: req_hex(o, "s2")?,
            })
        }
        "equal" => {
            for k in o.keys() {
                if !["type", "left", "right", "a1", "a2", "s1", "s2", "s3"].contains(&k.as_str()) {
                    return Err(VerifyError::ParseError(format!("unknown equal field: {k}")));
                }
            }
            let side = |k: &str| {
                parse_proof_ref(o.get(k).ok_or_else(|| {
                    VerifyError::ParseError(format!("equal proof is missing {k}"))
                })?)
            };
            Ok(ProofDoc::Equal {
                left: side("left")?,
                right: side("right")?,
                a1: req_hex(o, "a1")?,
                a2: req_hex(o, "a2")?,
                s1: req_hex(o, "s1")?,
                s2: req_hex(o, "s2")?,
                s3: req_hex(o, "s3")?,
            })
        }
        other => Err(VerifyError::ParseError(format!(
            "unknown proof type: {other}"
        ))),
    }
}

pub fn render_package(
    redaction: &Value,
    linked: &[Value],
    revealed: &[(String, [u8; 32], String)],
    proofs: &[Value],
) -> Value {
    let hex_of = |b: &[u8; 32]| {
        let mut s = String::with_capacity(64);
        for x in b {
            s.push_str(&format!("{x:02x}"));
        }
        s
    };
    json!({
        "package_version": PACKAGE_VERSION,
        "redaction": redaction,
        "linked": linked,
        "revealed": revealed.iter().map(|(f, s, v)| json!({"field": f, "salt_hex": hex_of(s), "value": v})).collect::<Vec<_>>(),
        "proofs": proofs,
    })
}

/// Standalone check of a linked redaction envelope (no decision graph:
/// that is the pruning point). Envelope-level duplicate keys are already
/// excluded by the package-text duplicate scan performed by the caller.
pub fn verify_linked_redaction(
    env: &Value,
) -> Result<crate::redaction::RedactionPredicate, VerifyError> {
    use base64::{engine::general_purpose::STANDARD as B64, Engine};
    let obj = env
        .as_object()
        .ok_or_else(|| VerifyError::ParseError("linked redaction must be an object".into()))?;
    for k in obj.keys() {
        if k != "payloadType" && k != "payload" && k != "signatures" {
            return Err(VerifyError::SchemaError(format!(
                "unknown envelope field: {k}"
            )));
        }
    }
    if obj.get("payloadType").and_then(Value::as_str) != Some(crate::dsse::PAYLOAD_TYPE) {
        return Err(VerifyError::UnsupportedError("bad payloadType".into()));
    }
    let payload_b64 = obj
        .get("payload")
        .and_then(Value::as_str)
        .ok_or_else(|| VerifyError::ParseError("envelope payload must be a string".into()))?;
    let payload = B64
        .decode(payload_b64)
        .map_err(|_| VerifyError::ParseError("payload base64 invalid".into()))?;
    let stmt = crate::canonical::parse_strict_statement(&payload)?;
    let parsed = crate::intoto::parse_statement(&stmt.value)?;
    if parsed.predicate_type != crate::redaction::PREDICATE_TYPE {
        return Err(VerifyError::SchemaError(
            "linked file is not a redaction".into(),
        ));
    }
    let rp = crate::redaction::RedactionPredicate::parse(&parsed.predicate)?;
    let pubkey = crate::identity::parse_did_key(&rp.redactor.id)?;
    // Rebuild a strict envelope view for signature verification.
    let sigs = obj
        .get("signatures")
        .and_then(Value::as_array)
        .ok_or_else(|| VerifyError::ParseError("signatures must be an array".into()))?;
    if sigs.is_empty() {
        return Err(VerifyError::SchemaError(
            "signatures must be non-empty".into(),
        ));
    }
    let mut entries = Vec::with_capacity(sigs.len());
    for s in sigs {
        let so = s
            .as_object()
            .ok_or_else(|| VerifyError::ParseError("signature entry must be an object".into()))?;
        if so.len() != 2 || !so.contains_key("keyid") || !so.contains_key("sig") {
            return Err(VerifyError::SchemaError(
                "signature entry must contain exactly keyid and sig".into(),
            ));
        }
        let keyid = so["keyid"]
            .as_str()
            .ok_or_else(|| VerifyError::ParseError("sig.keyid must be a string".into()))?;
        let sig = B64
            .decode(
                so["sig"]
                    .as_str()
                    .ok_or_else(|| VerifyError::ParseError("sig.sig must be a string".into()))?,
            )
            .map_err(|_| VerifyError::SignatureError("bad signature encoding".into()))?;
        entries.push(crate::dsse::SignatureEntry {
            keyid: keyid.to_string(),
            sig,
        });
    }
    let envelope = crate::dsse::Envelope {
        raw: vec![],
        payload: payload.clone(),
        signatures: entries,
    };
    crate::dsse::verify_envelope(&envelope, &rp.redactor.id, &pubkey)?;
    let canon = crate::canonical::jcs_canonicalize(&stmt.value)?;
    if canon != payload {
        return Err(VerifyError::CanonicalityError(
            "payload is not canonical".into(),
        ));
    }
    let expected = crate::projection::expected_decision_subject(&rp.decision_hash)?;
    crate::projection::check_subject(&parsed.subject, &expected)?;
    Ok(rp)
}
