//! Keyless frame handoff (SPEC §48.1–48.2): a proposer without keys emits
//! the exact predicate bytes an external authority is asked to sign
//! (`dpp-manifest/1.0`); the authority signs them with `dpp frame-sign`.
//!
//! The manifest carries lookup *hints* (original paths) alongside the
//! authoritative digests. Hints only locate files for re-hashing under
//! `--artifacts`; digests decide.

use crate::errors::VerifyError;
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use std::collections::HashSet;

pub const MANIFEST_VERSION: &str = "dpp-manifest/1.0";
pub const MAX_MANIFEST_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone)]
pub struct ManifestFiles {
    pub policy: String,
    pub inputs: Vec<String>,
    pub candidates: Vec<String>,
}

/// Build the manifest predicate: identical hashing/sorting/uniqueness rules
/// to `dpp frame`, with the requested authority DID pre-filled.
pub fn propose_manifest(
    policy_path: &std::path::Path,
    input_paths: &[std::path::PathBuf],
    candidate_paths: &[std::path::PathBuf],
    authority_did: &str,
    authority_type: &str,
    timestamp: i64,
) -> Result<(Value, ManifestFiles), VerifyError> {
    crate::identity::check_did_key_wellformed(authority_did)
        .map_err(|_| VerifyError::ParseError("--authority-did must be a did:key".into()))?;
    if candidate_paths.is_empty() {
        return Err(VerifyError::ParseError(
            "at least one --candidate required".into(),
        ));
    }
    let policy_hash = crate::sign::hash_artifact_path(policy_path)?;
    let mut input_digests = Vec::with_capacity(input_paths.len());
    for p in input_paths {
        input_digests.push(crate::sign::hash_artifact_path(p)?);
    }
    {
        let mut seen = HashSet::new();
        for p in candidate_paths {
            let s = p.to_string_lossy().to_string();
            if !seen.insert(s.clone()) {
                return Err(VerifyError::ParseError(format!(
                    "duplicate --candidate path: {s}"
                )));
            }
        }
    }
    let mut candidate_digests = Vec::with_capacity(candidate_paths.len());
    for p in candidate_paths {
        candidate_digests.push(crate::sign::hash_artifact_path(p)?);
    }
    {
        let mut seen = HashSet::new();
        for d in &input_digests {
            if !seen.insert(d.clone()) {
                return Err(VerifyError::SchemaError(format!(
                    "duplicate input digest: {d}"
                )));
            }
        }
    }
    {
        let mut seen = HashSet::new();
        for (p, d) in candidate_paths.iter().zip(candidate_digests.iter()) {
            if !seen.insert(d.clone()) {
                return Err(VerifyError::SchemaError(format!(
                    "distinct candidate paths hash to the same digest {d} (at {})",
                    p.display()
                )));
            }
        }
    }
    let atype = crate::model::ActorType::parse(authority_type)?;
    let mut predicate = json!({
        "policy_hash": policy_hash,
        "input_set": input_digests,
        "candidate_set": candidate_digests,
        "timestamp": timestamp,
        "frame_authority": {"id": authority_did, "type": atype},
    });
    crate::sign::sort_predicate_arrays(&mut predicate);
    crate::frame::FramePredicate::parse(&predicate)?;
    let files = ManifestFiles {
        policy: policy_path.to_string_lossy().to_string(),
        inputs: input_paths
            .iter()
            .map(|p| p.to_string_lossy().to_string())
            .collect(),
        candidates: candidate_paths
            .iter()
            .map(|p| p.to_string_lossy().to_string())
            .collect(),
    };
    Ok((predicate, files))
}

pub fn render_manifest(predicate: &Value, files: &ManifestFiles) -> Value {
    json!({
        "manifest_version": MANIFEST_VERSION,
        "predicate": predicate,
        "files": {
            "policy": files.policy,
            "inputs": files.inputs,
            "candidates": files.candidates,
        },
    })
}

/// Strict manifest parse: exactly `manifest_version`, `predicate`, `files`.
pub fn parse_manifest(value: &Value) -> Result<(Value, ManifestFiles), VerifyError> {
    let obj = value
        .as_object()
        .ok_or_else(|| VerifyError::ParseError("manifest must be an object".into()))?;
    for k in obj.keys() {
        if k != "manifest_version" && k != "predicate" && k != "files" {
            return Err(VerifyError::ParseError(format!(
                "unknown manifest field: {k}"
            )));
        }
    }
    let version = obj
        .get("manifest_version")
        .and_then(Value::as_str)
        .ok_or_else(|| VerifyError::ParseError("manifest_version must be a string".into()))?;
    if version != MANIFEST_VERSION {
        return Err(VerifyError::UnsupportedError(format!(
            "unsupported manifest version: {version}"
        )));
    }
    let predicate = obj
        .get("predicate")
        .ok_or_else(|| VerifyError::ParseError("manifest predicate missing".into()))?
        .clone();
    crate::frame::FramePredicate::parse(&predicate)?;
    let files = obj
        .get("files")
        .and_then(Value::as_object)
        .ok_or_else(|| VerifyError::ParseError("manifest files must be an object".into()))?;
    for k in files.keys() {
        if k != "policy" && k != "inputs" && k != "candidates" {
            return Err(VerifyError::ParseError(format!(
                "unknown manifest files field: {k}"
            )));
        }
    }
    let str_array = |key: &str| -> Result<Vec<String>, VerifyError> {
        files
            .get(key)
            .and_then(Value::as_array)
            .ok_or_else(|| {
                VerifyError::ParseError(format!("manifest files.{key} must be an array"))
            })?
            .iter()
            .map(|v| {
                v.as_str().map(str::to_string).ok_or_else(|| {
                    VerifyError::ParseError(format!("manifest files.{key} must be strings"))
                })
            })
            .collect()
    };
    Ok((
        predicate,
        ManifestFiles {
            policy: files
                .get("policy")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    VerifyError::ParseError("manifest files.policy must be a string".into())
                })?
                .to_string(),
            inputs: str_array("inputs")?,
            candidates: str_array("candidates")?,
        },
    ))
}

pub fn load_manifest_file(path: &std::path::Path) -> Result<(Value, ManifestFiles), VerifyError> {
    let raw = std::fs::read(path)
        .map_err(|e| VerifyError::ParseError(format!("cannot read manifest: {e}")))?;
    if raw.len() > MAX_MANIFEST_BYTES {
        return Err(VerifyError::ResourceLimitError("manifest too large".into()));
    }
    let text = std::str::from_utf8(&raw)
        .map_err(|_| VerifyError::ParseError("manifest is not valid UTF-8".into()))?;
    crate::canonical::check_no_duplicates(text)?;
    let value: Value = serde_json::from_str(text)
        .map_err(|e| VerifyError::ParseError(format!("manifest is not valid JSON: {e}")))?;
    crate::canonical::reject_non_ijson(&value)
        .map_err(|_| VerifyError::ParseError("manifest must not contain null".into()))?;
    parse_manifest(&value)
}

/// Sign a manifest predicate. The key MUST derive to the requested authority
/// DID (else usage error). With `artifacts_dir`, every manifest digest is
/// re-hashed from files resolved by hint basename and compared (exit 1 on
/// mismatch, nothing signed). Without it, sign with an explicit warning.
pub fn sign_manifest(
    key: &SigningKey,
    predicate: &Value,
    files: &ManifestFiles,
    artifacts_dir: Option<&std::path::Path>,
    warn: &mut dyn FnMut(String),
) -> Result<(Vec<u8>, String), VerifyError> {
    let fp = crate::frame::FramePredicate::parse(predicate)?;
    let did = crate::sign::did_for_signing_key(key);
    if did != fp.frame_authority.id {
        return Err(VerifyError::ParseError(format!(
            "signing key {did} does not match manifest authority {}",
            fp.frame_authority.id
        )));
    }
    if let Some(dir) = artifacts_dir {
        let resolve = |hint: &str| -> Result<std::path::PathBuf, VerifyError> {
            let name = std::path::Path::new(hint)
                .file_name()
                .ok_or_else(|| VerifyError::ParseError(format!("bad hint path: {hint}")))?;
            Ok(dir.join(name))
        };
        let policy_hash = crate::sign::hash_artifact_path(&resolve(&files.policy)?)?;
        if policy_hash != fp.policy_hash {
            return Err(VerifyError::SignatureError(format!(
                "manifest policy digest mismatch for {}",
                files.policy
            )));
        }
        let mut got_inputs = Vec::with_capacity(files.inputs.len());
        for h in &files.inputs {
            got_inputs.push(crate::sign::hash_artifact_path(&resolve(h)?)?);
        }
        let mut want_inputs = fp.inputs().to_vec();
        got_inputs.sort();
        want_inputs.sort();
        if got_inputs != want_inputs {
            return Err(VerifyError::SignatureError(
                "manifest input digest mismatch".into(),
            ));
        }
        let mut got_cands = Vec::with_capacity(files.candidates.len());
        for h in &files.candidates {
            got_cands.push(crate::sign::hash_artifact_path(&resolve(h)?)?);
        }
        let mut want_cands = fp.candidate_set.clone();
        got_cands.sort();
        want_cands.sort();
        if got_cands != want_cands {
            return Err(VerifyError::SignatureError(
                "manifest candidate digest mismatch".into(),
            ));
        }
    } else {
        warn("signed manifest without local artifact check; digests taken on trust".to_string());
    }
    let fh = crate::frame::frame_hash(predicate)?;
    let subject = crate::projection::expected_frame_subject(&fh)?;
    let stmt =
        crate::sign::build_statement(crate::frame::PREDICATE_TYPE, subject, predicate.clone());
    Ok((crate::sign::sign_statement_bytes(&stmt, key, &did)?, fh))
}
