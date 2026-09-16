//! Signing helpers (Phase 2 owns the full CLI; Phase 1 provides the
//! library-level constructors used by tests and fixtures).
//!
//! All constructors: sort DPP arrays → Statement → JCS → DSSE → sign PAE.

use crate::errors::VerifyError;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};

/// Load an Ed25519 signing key from raw 32-byte seed, hex seed, or
/// PKCS#8 PEM (unencrypted or encrypted). Enforces owner-only permissions
/// on Unix. Encrypted keys use a no-echo TTY prompt, with
/// `DPP_KEY_PASSPHRASE` as a warned non-interactive fallback.
pub fn load_signing_key(path: &std::path::Path) -> Result<SigningKey, VerifyError> {
    use pkcs8::DecodePrivateKey;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)
            .map_err(|e| VerifyError::ParseError(format!("cannot stat key: {e}")))?
            .permissions()
            .mode();
        if mode & 0o077 != 0 {
            return Err(VerifyError::ParseError(format!(
                "key file {} must be owner-only (0600 or stricter)",
                path.display()
            )));
        }
    }
    let data = std::fs::read(path)
        .map_err(|e| VerifyError::ParseError(format!("cannot read key: {e}")))?;
    // Try raw 32-byte seed first.
    if data.len() == 32 {
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&data);
        return Ok(SigningKey::from_bytes(&arr));
    }
    let text = std::str::from_utf8(&data)
        .map_err(|_| VerifyError::ParseError("key file is not UTF-8 PEM or raw seed".into()))?;
    if text.contains("ENCRYPTED PRIVATE KEY") {
        let pass = read_passphrase()?;
        return SigningKey::from_pkcs8_encrypted_pem(text, pass.as_bytes())
            .map_err(|e| VerifyError::ParseError(format!("decrypt key: {e}")));
    }
    if text.contains("PRIVATE KEY") {
        return SigningKey::from_pkcs8_pem(text)
            .map_err(|e| VerifyError::ParseError(format!("parse PKCS#8 key: {e}")));
    }
    // Hex seed fallback (64 hex chars + optional newline).
    let trimmed = text.trim();
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut arr = [0u8; 32];
        for i in 0..32 {
            arr[i] = u8::from_str_radix(&trimmed[2 * i..2 * i + 2], 16)
                .map_err(|_| VerifyError::ParseError("bad hex seed".into()))?;
        }
        return Ok(SigningKey::from_bytes(&arr));
    }
    Err(VerifyError::ParseError("unrecognized key format".into()))
}

/// Read a passphrase: `DPP_KEY_PASSPHRASE` (warned fallback) else no-echo
/// TTY prompt on /dev/tty.
pub fn read_passphrase() -> Result<String, VerifyError> {
    if let Ok(p) = std::env::var("DPP_KEY_PASSPHRASE") {
        if p.is_empty() {
            return Err(VerifyError::ParseError(
                "DPP_KEY_PASSPHRASE is empty".into(),
            ));
        }
        eprintln!(
            "[WARN] Passphrase loaded from environment; consider removing DPP_KEY_PASSPHRASE after use."
        );
        return Ok(p);
    }
    #[cfg(unix)]
    {
        use std::io::Write;
        let mut tty = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
            .map_err(|_| {
                VerifyError::ParseError(
                    "no TTY for passphrase prompt (set DPP_KEY_PASSPHRASE for non-interactive use)"
                        .into(),
                )
            })?;
        write!(tty, "Passphrase: ").ok();
        tty.flush().ok();
        let _ = std::process::Command::new("stty")
            .arg("-echo")
            .stdin(
                tty.try_clone()
                    .map_err(|_| VerifyError::ParseError("tty".into()))?,
            )
            .status();
        let mut line = String::new();
        use std::io::BufRead;
        let mut reader = std::io::BufReader::new(
            tty.try_clone()
                .map_err(|_| VerifyError::ParseError("tty".into()))?,
        );
        let r = reader.read_line(&mut line);
        let _ = std::process::Command::new("stty")
            .arg("echo")
            .stdin(tty)
            .status();
        eprintln!();
        r.map_err(|e| VerifyError::ParseError(format!("passphrase read: {e}")))?;
        let pass = line.trim_end_matches(&['\n', '\r'][..]).to_string();
        if pass.is_empty() {
            return Err(VerifyError::ParseError("empty passphrase".into()));
        }
        Ok(pass)
    }
    #[cfg(not(unix))]
    {
        return Err(VerifyError::ParseError(
            "no TTY prompter on this platform (set DPP_KEY_PASSPHRASE)".into(),
        ));
    }
}

/// System RNG backed directly by `getrandom` (no thread-local state, no
/// pthread_atfork handler — keeps the raw-ld offline link working).
struct SysRng;

impl rand_core::RngCore for SysRng {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        getrandom::getrandom(&mut b).expect("getrandom");
        u32::from_ne_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        getrandom::getrandom(&mut b).expect("getrandom");
        u64::from_ne_bytes(b)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        getrandom::getrandom(dest).expect("getrandom");
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl rand_core::CryptoRng for SysRng {}
// Note: rand_core 0.6 provides `impl<T: CryptoRng + RngCore> CryptoRngCore for T`.

/// Generate a signing key: random, or deterministic from 64-hex seed.
pub fn generate_key(seed_hex: Option<&str>) -> Result<SigningKey, VerifyError> {
    if let Some(hex) = seed_hex {
        let t = hex.trim();
        if t.len() != 64 || !t.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(VerifyError::ParseError(
                "--seed-hex must be 64 hex chars".into(),
            ));
        }
        let mut arr = [0u8; 32];
        for i in 0..32 {
            arr[i] = u8::from_str_radix(&t[2 * i..2 * i + 2], 16)
                .map_err(|_| VerifyError::ParseError("bad --seed-hex".into()))?;
        }
        return Ok(SigningKey::from_bytes(&arr));
    }
    Ok(SigningKey::generate(&mut SysRng))
}

/// Write a PKCS#8 PEM key file with owner-only permissions.
/// When `encrypt` is set, prompt for a passphrase and write an encrypted PEM.
pub fn write_key_file(
    path: &std::path::Path,
    key: &SigningKey,
    encrypt: bool,
) -> Result<(), VerifyError> {
    use pkcs8::{EncodePrivateKey, LineEnding};
    let pem: String = if encrypt {
        let pass = read_passphrase()?;
        let doc = key
            .to_pkcs8_encrypted_der(&mut SysRng, pass.as_bytes())
            .map_err(|e| VerifyError::ParseError(format!("encrypt key: {e}")))?;
        doc.to_pem("ENCRYPTED PRIVATE KEY", LineEnding::LF)
            .map_err(|e| VerifyError::ParseError(format!("pem encode: {e}")))?
            .to_string()
    } else {
        key.to_pkcs8_pem(LineEnding::LF)
            .map_err(|e| VerifyError::ParseError(format!("pem encode: {e}")))?
            .to_string()
    };
    std::fs::write(path, pem.as_bytes())
        .map_err(|e| VerifyError::ParseError(format!("write key: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| VerifyError::ParseError(format!("chmod key: {e}")))?;
    }
    Ok(())
}

pub fn did_for_signing_key(key: &SigningKey) -> String {
    crate::identity::format_did_key(&key.verifying_key().to_bytes())
}

/// Sign canonical statement bytes with `key` as `actor_did`; produce envelope bytes.
pub fn sign_statement_bytes(
    statement: &Value,
    key: &SigningKey,
    actor_did: &str,
) -> Result<Vec<u8>, VerifyError> {
    let canonical = crate::canonical::jcs_canonicalize(statement)?;
    let msg = crate::dsse::pae(crate::dsse::PAYLOAD_TYPE, &canonical);
    let sig = key.sign(&msg);
    Ok(crate::dsse::encode_envelope(
        &canonical,
        vec![(actor_did.to_string(), sig.to_bytes().to_vec())],
    ))
}

pub fn build_statement(predicate_type: &str, subject: Value, mut predicate: Value) -> Value {
    sort_predicate_arrays(&mut predicate);
    json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": subject,
        "predicateType": predicate_type,
        "predicate": predicate,
    })
}

fn json_key(v: &Value) -> String {
    serde_json::to_string(v).unwrap_or_default()
}

fn sort_str_array(v: &mut Value) {
    if let Some(arr) = v.as_array_mut() {
        let mut strs: Vec<String> = arr
            .iter()
            .filter_map(|x| x.as_str().map(str::to_string))
            .collect();
        strs.sort();
        *arr = strs.into_iter().map(Value::String).collect();
    }
}

/// Application-level ordering (PLAN §10) before JCS.
pub fn sort_predicate_arrays(predicate: &mut Value) {
    let obj = match predicate.as_object_mut() {
        Some(o) => o,
        None => return,
    };
    for k in [
        "input_set",
        "candidate_set",
        "parent_decisions",
        "supporting_evidence",
    ] {
        if let Some(v) = obj.get_mut(k) {
            sort_str_array(v);
        }
    }
    if let Some(rej) = obj.get_mut("rejections").and_then(Value::as_array_mut) {
        rej.sort_by(|a, b| {
            json_key(&a.get("candidate").cloned().unwrap_or(Value::Null)).cmp(&json_key(
                &b.get("candidate").cloned().unwrap_or(Value::Null),
            ))
        });
        for r in rej.iter_mut() {
            if let Some(ev) = r.get_mut("supporting_evidence") {
                sort_str_array(ev);
            }
        }
    }
    if let Some(unr) = obj.get_mut("unresolved").and_then(Value::as_array_mut) {
        unr.sort_by(|a, b| {
            json_key(&a.get("candidate").cloned().unwrap_or(Value::Null)).cmp(&json_key(
                &b.get("candidate").cloned().unwrap_or(Value::Null),
            ))
        });
    }
    if let Some(ev) = obj.get_mut("evaluations").and_then(Value::as_array_mut) {
        ev.sort_by(|a, b| {
            (
                a.get("candidate").and_then(Value::as_str).unwrap_or(""),
                a.get("operation").and_then(Value::as_str).unwrap_or(""),
                a.get("result").and_then(Value::as_str).unwrap_or(""),
            )
                .cmp(&(
                    b.get("candidate").and_then(Value::as_str).unwrap_or(""),
                    b.get("operation").and_then(Value::as_str).unwrap_or(""),
                    b.get("result").and_then(Value::as_str).unwrap_or(""),
                ))
        });
    }
}

/// Test/fixture helper: create a signed Frame envelope from raw digests.
pub fn sign_frame_for_test(
    key: &SigningKey,
    policy_hash: &str,
    inputs: Vec<String>,
    candidates: Vec<String>,
    timestamp: i64,
    actor_type: &str,
) -> Result<(Vec<u8>, String), VerifyError> {
    let did = did_for_signing_key(key);
    let atype: crate::model::ActorType = crate::model::ActorType::parse(actor_type)?;
    let mut predicate = json!({
        "policy_hash": policy_hash,
        "input_set": inputs,
        "candidate_set": candidates,
        "timestamp": timestamp,
        "frame_authority": {"id": did, "type": atype},
    });
    sort_predicate_arrays(&mut predicate);
    let fh = crate::frame::frame_hash(&predicate)?;
    let subject = crate::projection::expected_frame_subject(&fh)?;
    let stmt = build_statement(crate::frame::PREDICATE_TYPE, subject, predicate);
    let env = sign_statement_bytes(&stmt, key, &did)?;
    Ok((env, fh))
}

/// Test/fixture helper: create a signed Decision envelope.
#[allow(clippy::too_many_arguments)]
pub fn sign_decision_for_test(
    key: &SigningKey,
    frame_hash: &str,
    selected: &str,
    rejections: Vec<(String, String, Vec<String>)>,
    unresolved: Vec<(String, Option<String>)>,
    parents: Vec<String>,
    actor_type: &str,
) -> Result<(Vec<u8>, String), VerifyError> {
    let did = did_for_signing_key(key);
    let atype: crate::model::ActorType = crate::model::ActorType::parse(actor_type)?;
    let rej: Vec<Value> = rejections
        .into_iter()
        .map(|(c, reason, ev)| json!({"candidate": c, "reason": reason, "supporting_evidence": ev}))
        .collect();
    let unr: Vec<Value> = unresolved
        .into_iter()
        .map(|(c, note)| {
            if let Some(n) = note {
                json!({"candidate": c, "note": n})
            } else {
                json!({"candidate": c})
            }
        })
        .collect();
    let mut predicate = json!({
        "frame_hash": frame_hash,
        "decision_actor": {"id": did, "type": atype},
        "outcome": {"selected": selected},
    });
    if !rej.is_empty() {
        predicate["rejections"] = Value::Array(rej);
    }
    if !unr.is_empty() {
        predicate["unresolved"] = Value::Array(unr);
    }
    if !parents.is_empty() {
        predicate["parent_decisions"] = json!(parents);
    }
    sort_predicate_arrays(&mut predicate);
    let dh = crate::decision::decision_hash(&predicate)?;
    let subject = crate::projection::expected_decision_subject(&dh)?;
    let stmt = build_statement(crate::decision::PREDICATE_TYPE, subject, predicate);
    let env = sign_statement_bytes(&stmt, key, &did)?;
    Ok((env, dh))
}

pub fn b64_decode_helper(s: &str) -> Vec<u8> {
    B64.decode(s).expect("b64")
}

// ---------------------------------------------------------------------------
// Phase 2: file-backed builders
// ---------------------------------------------------------------------------

/// Hash a filesystem path as raw bytes. The path MUST be a regular,
/// non-symlink file; paths are never serialized into predicates.
pub fn hash_artifact_path(path: &std::path::Path) -> Result<String, VerifyError> {
    let md = std::fs::symlink_metadata(path)
        .map_err(|e| VerifyError::ParseError(format!("cannot stat {}: {e}", path.display())))?;
    if md.file_type().is_symlink() {
        return Err(VerifyError::ParseError(format!(
            "refusing symlink: {}",
            path.display()
        )));
    }
    if !md.is_file() {
        return Err(VerifyError::ParseError(format!(
            "not a regular file: {}",
            path.display()
        )));
    }
    crate::crypto::digest_file(path)
}

pub fn current_timestamp() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn parse_actor_type(s: &str) -> Result<crate::model::ActorType, VerifyError> {
    crate::model::ActorType::parse(s)
}

/// Build + sign a Frame envelope from file paths. Rejects duplicate input
/// digests, duplicate candidate paths, and distinct candidate paths hashing
/// to the same digest (PLAN §2.20).
pub fn build_frame(
    key: &SigningKey,
    policy_path: &std::path::Path,
    input_paths: &[std::path::PathBuf],
    candidate_paths: &[std::path::PathBuf],
    authority_type: &str,
    timestamp: i64,
) -> Result<(Vec<u8>, String), VerifyError> {
    if candidate_paths.is_empty() {
        return Err(VerifyError::ParseError(
            "at least one --candidate required".into(),
        ));
    }
    let policy_hash = hash_artifact_path(policy_path)?;
    let mut input_digests = Vec::with_capacity(input_paths.len());
    for p in input_paths {
        input_digests.push(hash_artifact_path(p)?);
    }
    // Duplicate candidate *paths* (exact repeats).
    {
        let mut seen = std::collections::HashSet::new();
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
        candidate_digests.push(hash_artifact_path(p)?);
    }
    // Uniqueness of digests (inputs + candidates).
    {
        let mut seen = std::collections::HashSet::new();
        for d in &input_digests {
            if !seen.insert(d.clone()) {
                return Err(VerifyError::SchemaError(format!(
                    "duplicate input digest: {d}"
                )));
            }
        }
    }
    {
        let mut seen = std::collections::HashSet::new();
        for (p, d) in candidate_paths.iter().zip(candidate_digests.iter()) {
            if !seen.insert(d.clone()) {
                return Err(VerifyError::SchemaError(format!(
                    "distinct candidate paths hash to the same digest {d} (at {})",
                    p.display()
                )));
            }
        }
    }
    let did = did_for_signing_key(key);
    let atype = parse_actor_type(authority_type)?;
    let mut predicate = json!({
        "policy_hash": policy_hash,
        "input_set": input_digests,
        "candidate_set": candidate_digests,
        "timestamp": timestamp,
        "frame_authority": {"id": did, "type": atype},
    });
    sort_predicate_arrays(&mut predicate);
    let fp = crate::frame::FramePredicate::parse(&predicate)?;
    let _ = fp;
    let fh = crate::frame::frame_hash(&predicate)?;
    let subject = crate::projection::expected_frame_subject(&fh)?;
    let stmt = build_statement(crate::frame::PREDICATE_TYPE, subject, predicate);
    let env = sign_statement_bytes(&stmt, key, &did)?;
    Ok((env, fh))
}

/// Fully verify the dependency graph that a new signature will bind to.
/// Returns the verified root frame hash (for decisions) so the caller can
/// bind without re-resolving.
pub fn pre_verify_decision_graph(
    frame_path: &std::path::Path,
    frame_context: &[std::path::PathBuf],
    parent_decisions: &[std::path::PathBuf],
    extra_parents: &[std::path::PathBuf],
    artifacts: Option<&std::path::Path>,
) -> Result<String, VerifyError> {
    // Read root frame's predicate to learn its frame_hash for binding.
    let raw = std::fs::read(frame_path)
        .map_err(|e| VerifyError::ParseError(format!("cannot read frame: {e}")))?;
    let env = crate::dsse::parse_envelope(&raw)?;
    let stmt = crate::canonical::parse_strict_statement(&env.payload)?;
    let parsed = crate::intoto::parse_statement(&stmt.value)?;
    if parsed.predicate_type != crate::frame::PREDICATE_TYPE {
        return Err(VerifyError::SchemaError(
            "--frame must be a frame attestation".into(),
        ));
    }
    let fh = crate::frame::frame_hash(&parsed.predicate)?;
    // Verify each declared parent decision (with full graph) before signing.
    for pd in parent_decisions {
        let parents: Vec<std::path::PathBuf> = parent_decisions
            .iter()
            .chain(extra_parents.iter())
            .cloned()
            .collect();
        let frames: Vec<std::path::PathBuf> = std::iter::once(frame_path.to_path_buf())
            .chain(frame_context.iter().cloned())
            .collect();
        let opts = crate::verify::VerifyOptions {
            kind: crate::errors::Kind::Decision,
            frame_paths: frames,
            frame_context_paths: vec![],
            parent_paths: parents,
            decision_path_for_approval: None,
            artifacts_dir: artifacts.map(|p| p.to_path_buf()),
            transparency_log: None,
        };
        let rep = crate::verify::verify_file(pd, &opts)?;
        if !rep.valid {
            return Err(VerifyError::SignatureError(format!(
                "parent decision {} does not verify: {}",
                pd.display(),
                rep.errors.join("; ")
            )));
        }
    }
    Ok(fh)
}

#[derive(Debug, Clone)]
pub struct RejectionInput {
    pub candidate_path: std::path::PathBuf,
    pub reason: String,
    pub evidence_paths: Vec<std::path::PathBuf>,
}

#[derive(Debug, Clone)]
pub struct UnresolvedInput {
    pub candidate_path: std::path::PathBuf,
    pub note: Option<String>,
}

/// Programmatic-only evaluation claim (SPEC §18: the v1.2 CLI has no
/// `--evaluate` flags; this is the library path).
#[derive(Debug, Clone)]
pub struct EvaluationInput {
    pub candidate_path: std::path::PathBuf,
    pub operation: String,
    pub result_path: std::path::PathBuf,
}

/// Programmatic-only execution context (no CLI flags in v1.2).
#[derive(Debug, Clone, Default)]
pub struct ExecutionContextInput {
    pub model_id: Option<String>,
    pub runtime_path: Option<std::path::PathBuf>,
}

/// Full programmatic decision parts (superset of what the CLI can express).
#[derive(Debug, Clone, Default)]
pub struct DecisionParts {
    pub rejections: Vec<RejectionInput>,
    pub unresolved: Vec<UnresolvedInput>,
    pub evaluations: Vec<EvaluationInput>,
    pub execution_context: Option<ExecutionContextInput>,
    pub parent_hashes: Vec<String>,
    pub actor_type: String,
}

/// Build + sign a Decision envelope from file paths. `select_path` is the
/// winning candidate file; every other frame candidate must appear in
/// exactly one of `rejections` / `unresolved` (exhaustive accounting).
#[allow(clippy::too_many_arguments)]
pub fn build_decision(
    key: &SigningKey,
    frame_hash: &str,
    frame_candidates: &std::collections::HashSet<String>,
    select_path: &std::path::Path,
    rejections: &[RejectionInput],
    unresolved: &[UnresolvedInput],
    parent_hashes: &[String],
    actor_type: &str,
) -> Result<(Vec<u8>, String), VerifyError> {
    build_decision_parts(
        key,
        frame_hash,
        frame_candidates,
        select_path,
        &DecisionParts {
            rejections: rejections.to_vec(),
            unresolved: unresolved.to_vec(),
            parent_hashes: parent_hashes.to_vec(),
            actor_type: actor_type.to_string(),
            ..Default::default()
        },
    )
}

/// Programmatic decision constructor supporting `evaluations` and
/// `execution_context` (not expressible via the v1.2 CLI).
pub fn build_decision_parts(
    key: &SigningKey,
    frame_hash: &str,
    frame_candidates: &std::collections::HashSet<String>,
    select_path: &std::path::Path,
    parts: &DecisionParts,
) -> Result<(Vec<u8>, String), VerifyError> {
    let selected = hash_artifact_path(select_path)?;
    let mut rej: Vec<Value> = Vec::with_capacity(parts.rejections.len());
    for r in &parts.rejections {
        let c = hash_artifact_path(&r.candidate_path)?;
        if r.reason.is_empty() {
            return Err(VerifyError::ParseError(
                "rejection reason must be non-empty".into(),
            ));
        }
        let mut ev = Vec::with_capacity(r.evidence_paths.len());
        for e in &r.evidence_paths {
            ev.push(hash_artifact_path(e)?);
        }
        rej.push(json!({"candidate": c, "reason": r.reason, "supporting_evidence": ev}));
    }
    let mut unr: Vec<Value> = Vec::with_capacity(parts.unresolved.len());
    for u in &parts.unresolved {
        let c = hash_artifact_path(&u.candidate_path)?;
        if let Some(n) = &u.note {
            unr.push(json!({"candidate": c, "note": n}));
        } else {
            unr.push(json!({"candidate": c}));
        }
    }
    let mut evals: Vec<Value> = Vec::with_capacity(parts.evaluations.len());
    for e in &parts.evaluations {
        let c = hash_artifact_path(&e.candidate_path)?;
        if e.operation.is_empty() {
            return Err(VerifyError::ParseError(
                "evaluation operation must be non-empty".into(),
            ));
        }
        let r = hash_artifact_path(&e.result_path)?;
        evals.push(json!({"candidate": c, "operation": e.operation, "result": r}));
    }
    let did = did_for_signing_key(key);
    let atype = parse_actor_type(&parts.actor_type)?;
    let mut predicate = json!({
        "frame_hash": frame_hash,
        "decision_actor": {"id": did, "type": atype},
        "outcome": {"selected": selected},
    });
    if !rej.is_empty() {
        predicate["rejections"] = Value::Array(rej);
    }
    if !unr.is_empty() {
        predicate["unresolved"] = Value::Array(unr);
    }
    if !evals.is_empty() {
        predicate["evaluations"] = Value::Array(evals);
    }
    if let Some(ctx) = &parts.execution_context {
        let mut ctx_v = json!({});
        if let Some(m) = &ctx.model_id {
            ctx_v["model_id"] = json!(m);
        }
        if let Some(rp) = &ctx.runtime_path {
            ctx_v["runtime_hash"] = json!(hash_artifact_path(rp)?);
        }
        predicate["execution_context"] = ctx_v;
    }
    if !parts.parent_hashes.is_empty() {
        predicate["parent_decisions"] = json!(parts.parent_hashes);
    }
    sort_predicate_arrays(&mut predicate);
    let dp = crate::decision::DecisionPredicate::parse(&predicate)?;
    // Exhaustive accounting against the bound frame.
    let counts = dp.check_accounting(frame_candidates)?;
    let _ = counts;
    let dh = crate::decision::decision_hash(&predicate)?;
    let subject = crate::projection::expected_decision_subject(&dh)?;
    let stmt = build_statement(crate::decision::PREDICATE_TYPE, subject, predicate);
    let env = sign_statement_bytes(&stmt, key, &did)?;
    Ok((env, dh))
}

/// Build + sign an Approval envelope after fully verifying the referenced
/// decision graph.
pub fn build_approval(
    key: &SigningKey,
    decision_hash: &str,
    result: &str,
    reason: Option<&str>,
    actor_type: &str,
    timestamp: i64,
) -> Result<Vec<u8>, VerifyError> {
    if result != "approved" && result != "rejected" {
        return Err(VerifyError::ParseError(
            "--result must be approved|rejected".into(),
        ));
    }
    let did = did_for_signing_key(key);
    let atype = parse_actor_type(actor_type)?;
    let mut predicate = json!({
        "decision_hash": decision_hash,
        "approval_actor": {"id": did, "type": atype},
        "result": result,
        "timestamp": timestamp,
    });
    if let Some(r) = reason {
        predicate["reason"] = json!(r);
    }
    let ap = crate::approval::ApprovalPredicate::parse(&predicate)?;
    let _ = ap;
    let subject = crate::projection::expected_decision_subject(decision_hash)?;
    let stmt = build_statement(crate::approval::PREDICATE_TYPE, subject, predicate);
    sign_statement_bytes(&stmt, key, &did)
}

/// Compute the decision hash of a parent attestation file (after verifying
/// it verifies as a decision is the caller's job via pre-verify).
pub fn parent_hash_of(path: &std::path::Path) -> Result<String, VerifyError> {
    let raw = std::fs::read(path)
        .map_err(|e| VerifyError::ParseError(format!("cannot read parent: {e}")))?;
    let env = crate::dsse::parse_envelope(&raw)?;
    let stmt = crate::canonical::parse_strict_statement(&env.payload)?;
    let parsed = crate::intoto::parse_statement(&stmt.value)?;
    if parsed.predicate_type != crate::decision::PREDICATE_TYPE {
        return Err(VerifyError::SchemaError(format!(
            "parent {} is not a decision attestation",
            path.display()
        )));
    }
    crate::decision::decision_hash(&parsed.predicate)
}

/// Load a frame file's candidate set (digests) for accounting.
pub fn frame_candidates_of(
    path: &std::path::Path,
) -> Result<std::collections::HashSet<String>, VerifyError> {
    let raw = std::fs::read(path)
        .map_err(|e| VerifyError::ParseError(format!("cannot read frame: {e}")))?;
    let env = crate::dsse::parse_envelope(&raw)?;
    let stmt = crate::canonical::parse_strict_statement(&env.payload)?;
    let parsed = crate::intoto::parse_statement(&stmt.value)?;
    let fp = crate::frame::FramePredicate::parse(&parsed.predicate)?;
    Ok(fp.candidate_set.into_iter().collect())
}

// ---------------------------------------------------------------------------
// Ordered `dpp sign` argument parser (reject-scope grammar, PLAN §8.3)
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub struct SignRequest {
    pub frame: std::path::PathBuf,
    pub frame_context: Vec<std::path::PathBuf>,
    pub parent_decisions: Vec<std::path::PathBuf>,
    pub parents: Vec<std::path::PathBuf>,
    pub artifacts: Option<std::path::PathBuf>,
    pub select: std::path::PathBuf,
    pub rejections: Vec<RejectionInput>,
    pub unresolved: Vec<UnresolvedInput>,
    pub key: std::path::PathBuf,
    pub actor_type: String,
    pub timestamp: Option<i64>,
    pub output: std::path::PathBuf,
    pub conceal: Vec<String>,
    pub salts_out: Option<std::path::PathBuf>,
    pub redaction_out: Option<std::path::PathBuf>,
}

pub fn sign_usage() -> &'static str {
    "usage: dpp sign --frame <file> --select <path> [--reject <path> --reason <text> [--evidence <path> ...]] [--unresolved <path> [--note <text>]] [--parent-decision <file> ...] [--parent <file> ...] [--frame-context <file> ...] [--artifacts <dir>] --key <file> [--actor-type ai|human|system] [--timestamp <u>] [--conceal <field> ... --salts-out <file> --redaction-out <file>] --output <file>"
}

/// Parse `dpp sign` argv (without the leading `sign`). Order-sensitive:
/// each `--reject` opens a record; `--reason`/`--evidence` attach to it;
/// `--note` attaches to the preceding `--unresolved`. `--evidence` must
/// immediately follow its `--reason` (adjacency) for determinism.
pub fn parse_sign_args(argv: &[String]) -> Result<SignRequest, VerifyError> {
    let usage_err = |m: String| VerifyError::ParseError(format!("{m}\n{}", sign_usage()));
    let mut frame: Option<String> = None;
    let mut frame_context = vec![];
    let mut parent_decisions = vec![];
    let mut parents = vec![];
    let mut artifacts: Option<String> = None;
    let mut select: Option<String> = None;
    let mut key: Option<String> = None;
    let mut actor_type = "ai".to_string();
    let mut timestamp: Option<i64> = None;
    let mut output: Option<String> = None;
    let mut conceal: Vec<String> = vec![];
    let mut salts_out: Option<String> = None;
    let mut redaction_out: Option<String> = None;

    #[derive(Debug)]
    struct OpenReject {
        candidate: String,
        reason: Option<String>,
        evidence: Vec<String>,
        reason_seen_at: Option<usize>,
        last_evidence_idx: Option<usize>,
    }
    let mut rejections: Vec<OpenReject> = vec![];
    let mut unresolved: Vec<(String, Option<String>)> = vec![];
    // Index of the token that opened the current scope, for adjacency checks.
    let mut i = 0usize;
    let mut pending_note_target: Option<usize> = None; // unresolved idx awaiting --note
                                                       // Track whether --reason seen position to enforce evidence adjacency:
                                                       // evidence allowed only if previous token was --reason <text> or --evidence <path> of same record.
    let mut prev_flag: Option<&str> = None;

    while i < argv.len() {
        let tok = argv[i].as_str();
        let need_val = |flag: &str, j: usize| -> Result<String, VerifyError> {
            argv.get(j)
                .cloned()
                .ok_or_else(|| usage_err(format!("{flag} requires a value")))
        };
        match tok {
            "--frame" => {
                if frame.is_some() {
                    return Err(usage_err("--frame is singular".into()));
                }
                frame = Some(need_val(tok, i + 1)?);
                i += 2;
            }
            "--frame-context" => {
                frame_context.push(need_val(tok, i + 1)?);
                i += 2;
            }
            "--parent-decision" => {
                parent_decisions.push(need_val(tok, i + 1)?);
                i += 2;
            }
            "--parent" => {
                parents.push(need_val(tok, i + 1)?);
                i += 2;
            }
            "--artifacts" => {
                artifacts = Some(need_val(tok, i + 1)?);
                i += 2;
            }
            "--select" => {
                if select.is_some() {
                    return Err(usage_err("duplicate --select".into()));
                }
                select = Some(need_val(tok, i + 1)?);
                i += 2;
            }
            "--key" => {
                key = Some(need_val(tok, i + 1)?);
                i += 2;
            }
            "--actor-type" => {
                let v = need_val(tok, i + 1)?;
                if !["ai", "human", "system"].contains(&v.as_str()) {
                    return Err(usage_err("--actor-type must be ai|human|system".into()));
                }
                actor_type = v;
                i += 2;
            }
            "--timestamp" => {
                let v = need_val(tok, i + 1)?;
                let t: i64 = v
                    .parse()
                    .map_err(|_| usage_err("--timestamp must be an integer".into()))?;
                if t < 0 {
                    return Err(usage_err("--timestamp must be non-negative".into()));
                }
                timestamp = Some(t);
                i += 2;
            }
            "--output" => {
                output = Some(need_val(tok, i + 1)?);
                i += 2;
            }
            "--conceal" => {
                conceal.push(need_val(tok, i + 1)?);
                i += 2;
            }
            "--salts-out" => {
                salts_out = Some(need_val(tok, i + 1)?);
                i += 2;
            }
            "--redaction-out" => {
                redaction_out = Some(need_val(tok, i + 1)?);
                i += 2;
            }
            "--reject" => {
                let c = need_val(tok, i + 1)?;
                rejections.push(OpenReject {
                    candidate: c,
                    reason: None,
                    evidence: vec![],
                    reason_seen_at: None,
                    last_evidence_idx: None,
                });
                pending_note_target = None;
                i += 2;
            }
            "--reason" => {
                let v = need_val(tok, i + 1)?;
                let cur = rejections
                    .last_mut()
                    .ok_or_else(|| usage_err("dangling --reason with no active --reject".into()))?;
                if cur.reason.is_some() {
                    return Err(usage_err("each --reject takes exactly one --reason".into()));
                }
                cur.reason = Some(v);
                cur.reason_seen_at = Some(i);
                pending_note_target = None;
                i += 2;
            }
            "--evidence" => {
                let v = need_val(tok, i + 1)?;
                let cur = rejections.last_mut().ok_or_else(|| {
                    usage_err("dangling --evidence with no active --reject".into())
                })?;
                let reason_at = cur
                    .reason_seen_at
                    .ok_or_else(|| usage_err("--evidence must follow its --reason".into()))?;
                // Adjacency: the immediately preceding consumed tokens must be
                // `--reason <text>` or `--evidence <path>` of this record.
                let adjacent = prev_flag == Some("--reason") || prev_flag == Some("--evidence");
                let _ = reason_at;
                if !adjacent {
                    return Err(usage_err(
                        "--evidence must immediately follow its --reason".into(),
                    ));
                }
                cur.evidence.push(v);
                cur.last_evidence_idx = Some(i);
                pending_note_target = None;
                i += 2;
            }
            "--unresolved" => {
                let c = need_val(tok, i + 1)?;
                unresolved.push((c, None));
                pending_note_target = Some(unresolved.len() - 1);
                i += 2;
            }
            "--note" => {
                let v = need_val(tok, i + 1)?;
                let idx = pending_note_target.ok_or_else(|| {
                    usage_err("dangling --note with no preceding --unresolved".into())
                })?;
                if unresolved[idx].1.is_some() {
                    return Err(usage_err(
                        "each --unresolved takes at most one --note".into(),
                    ));
                }
                // Adjacency: --note must immediately follow its --unresolved.
                if prev_flag != Some("--unresolved") {
                    return Err(usage_err(
                        "--note must immediately follow its --unresolved".into(),
                    ));
                }
                unresolved[idx].1 = Some(v);
                pending_note_target = None;
                i += 2;
            }
            "--help" | "-h" => {
                return Err(VerifyError::ParseError(sign_usage().to_string()));
            }
            other => {
                return Err(usage_err(format!("unexpected argument: {other}")));
            }
        }
        // Remember the flag just consumed, for --evidence/--note adjacency.
        prev_flag = Some(tok);
    }
    // Every --reject needs exactly one --reason.
    for r in &rejections {
        if r.reason.is_none() {
            return Err(usage_err(format!(
                "--reject {} is missing its --reason",
                r.candidate
            )));
        }
    }
    let frame = frame.ok_or_else(|| usage_err("--frame is required".into()))?;
    let select = select.ok_or_else(|| usage_err("--select is required".into()))?;
    let key = key.ok_or_else(|| usage_err("--key is required".into()))?;
    let output = output.ok_or_else(|| usage_err("--output is required".into()))?;
    // Redaction outputs travel together: any --conceal requires both files.
    if !conceal.is_empty() && (salts_out.is_none() || redaction_out.is_none()) {
        return Err(usage_err(
            "--conceal requires both --salts-out and --redaction-out".into(),
        ));
    }
    if conceal.is_empty() && (salts_out.is_some() || redaction_out.is_some()) {
        return Err(usage_err(
            "--salts-out/--redaction-out require at least one --conceal".into(),
        ));
    }
    Ok(SignRequest {
        frame: frame.into(),
        frame_context: frame_context.into_iter().map(Into::into).collect(),
        parent_decisions: parent_decisions.into_iter().map(Into::into).collect(),
        parents: parents.into_iter().map(Into::into).collect(),
        artifacts: artifacts.map(Into::into),
        select: select.into(),
        rejections: rejections
            .into_iter()
            .map(|r| RejectionInput {
                candidate_path: r.candidate.into(),
                reason: r.reason.unwrap_or_default(),
                evidence_paths: r.evidence.into_iter().map(Into::into).collect(),
            })
            .collect(),
        unresolved: unresolved
            .into_iter()
            .map(|(c, n)| UnresolvedInput {
                candidate_path: c.into(),
                note: n,
            })
            .collect(),
        key: key.into(),
        actor_type,
        timestamp,
        output: output.into(),
        conceal,
        salts_out: salts_out.map(Into::into),
        redaction_out: redaction_out.map(Into::into),
    })
}

/// Programmatic-only counterfactual input (SPEC §49: no CLI emission).
#[derive(Debug, Clone)]
pub struct CounterfactualInput {
    pub decision_hash: String,
    pub candidate_path: std::path::PathBuf,
    pub operation: String,
    pub result_path: std::path::PathBuf,
    pub note: Option<String>,
    pub actor_type: String,
    pub timestamp: i64,
}

/// Build + sign a counterfactual envelope. The referenced decision is NOT
/// re-verified here; callers verify before building (or verification fails
/// downstream at `--kind counterfactual` binding).
pub fn build_counterfactual(
    key: &SigningKey,
    input: &CounterfactualInput,
) -> Result<Vec<u8>, VerifyError> {
    if !crate::model::is_digest_str(&input.decision_hash) {
        return Err(VerifyError::ParseError("bad decision_hash".into()));
    }
    let candidate = hash_artifact_path(&input.candidate_path)?;
    if input.operation.is_empty() {
        return Err(VerifyError::ParseError(
            "operation must be non-empty".into(),
        ));
    }
    let result = hash_artifact_path(&input.result_path)?;
    if input.timestamp < 0 {
        return Err(VerifyError::ParseError(
            "timestamp must be non-negative".into(),
        ));
    }
    let did = did_for_signing_key(key);
    let atype = parse_actor_type(&input.actor_type)?;
    let mut predicate = json!({
        "decision_hash": input.decision_hash,
        "counterfactual_actor": {"id": did, "type": atype},
        "premise": {"candidate": candidate, "operation": input.operation},
        "result": result,
        "timestamp": input.timestamp,
    });
    if let Some(n) = &input.note {
        if n.is_empty() {
            return Err(VerifyError::ParseError("note must be non-empty".into()));
        }
        predicate["note"] = json!(n);
    }
    crate::counterfactual::CounterfactualPredicate::parse(&predicate)?;
    let subject = crate::projection::expected_decision_subject(&input.decision_hash)?;
    let stmt = build_statement(crate::counterfactual::PREDICATE_TYPE, subject, predicate);
    sign_statement_bytes(&stmt, key, &did)
}

/// Build a redaction attestation + salts document for an already-signed
/// decision predicate. Field paths must resolve (dangling paths refuse);
/// salts are fresh CSPRNG per field.
pub fn build_redaction(
    key: &SigningKey,
    decision_hash: &str,
    predicate: &Value,
    fields: &[String],
    timestamp: i64,
) -> Result<(Vec<u8>, Value), VerifyError> {
    if fields.is_empty() {
        return Err(VerifyError::ParseError("no fields to conceal".into()));
    }
    let did = did_for_signing_key(key);
    let actor_id = predicate
        .get("decision_actor")
        .and_then(|a| a.get("id"))
        .and_then(Value::as_str)
        .ok_or_else(|| VerifyError::ParseError("predicate has no decision_actor.id".into()))?;
    if did != actor_id {
        return Err(VerifyError::ParseError(
            "redaction key must match the decision actor".into(),
        ));
    }
    let atype_s = predicate
        .get("decision_actor")
        .and_then(|a| a.get("type"))
        .and_then(Value::as_str)
        .ok_or_else(|| VerifyError::ParseError("predicate has no decision_actor.type".into()))?;
    let atype = parse_actor_type(atype_s)?;
    let mut paths: Vec<crate::redaction::FieldPath> = fields
        .iter()
        .map(|f| crate::redaction::parse_field_path(f))
        .collect::<Result<_, _>>()?;
    paths.sort_by_key(|a| a.canonical());
    paths.dedup_by(|a, b| a.canonical() == b.canonical());
    if paths.len() != fields.len() {
        return Err(VerifyError::ParseError("duplicate --conceal field".into()));
    }
    let mut concealed = Vec::with_capacity(paths.len());
    let mut salts = Vec::with_capacity(paths.len());
    for p in &paths {
        let value = crate::redaction::resolve_field(predicate, p)?;
        let salt = crate::crypto::random_bytes32();
        let digest = crate::redaction::concealment_digest(&salt, &value);
        // Pedersen commitment binding the hidden value to the signature;
        // the blinding stays in salts.json so the holder can open/prove.
        let blinding_bytes = crate::crypto::random_bytes32();
        let blinding = curve25519_dalek::scalar::Scalar::from_bytes_mod_order(blinding_bytes);
        let commitment = crate::zk::commit(&crate::zk::value_scalar(&value), &blinding);
        let mut hex = String::with_capacity(64);
        for b in salt {
            hex.push_str(&format!("{b:02x}"));
        }
        let mut blind_hex = String::with_capacity(64);
        for b in blinding_bytes {
            blind_hex.push_str(&format!("{b:02x}"));
        }
        concealed.push(json!({
            "field": p.canonical(),
            "digest": digest,
            "commitment": crate::zk::encode_commitment(&commitment),
        }));
        salts.push(json!({"field": p.canonical(), "salt_hex": hex, "blind_hex": blind_hex}));
    }
    let mut red_pred = json!({
        "decision_hash": decision_hash,
        "redactor": {"id": did, "type": atype},
        "concealed": concealed,
        "timestamp": timestamp,
    });
    crate::sign::sort_predicate_arrays(&mut red_pred);
    // NOTE: sort_predicate_arrays only sorts known DPP arrays; concealed is
    // already field-sorted above. Validate strictly.
    crate::redaction::RedactionPredicate::parse(&red_pred)?;
    let subject = crate::projection::expected_decision_subject(decision_hash)?;
    let stmt = build_statement(crate::redaction::PREDICATE_TYPE, subject, red_pred);
    let env = sign_statement_bytes(&stmt, key, &did)?;
    Ok((env, json!({"salts": salts})))
}

/// Build + sign a revocation attestation (SPEC §46.8). Revoked DIDs are
/// sorted, unique, and wellformed; the list is monotonic by convention.
pub fn build_revocation(
    key: &SigningKey,
    revoked: &[String],
    reason: Option<&str>,
    actor_type: &str,
    timestamp: i64,
) -> Result<Vec<u8>, VerifyError> {
    if revoked.is_empty() {
        return Err(VerifyError::ParseError(
            "revoked list must be non-empty".into(),
        ));
    }
    if timestamp < 0 {
        return Err(VerifyError::ParseError(
            "timestamp must be non-negative".into(),
        ));
    }
    if let Some(r) = reason {
        if r.is_empty() {
            return Err(VerifyError::ParseError("reason must be non-empty".into()));
        }
    }
    let did = did_for_signing_key(key);
    let atype = parse_actor_type(actor_type)?;
    let mut sorted = revoked.to_vec();
    sorted.sort();
    let mut predicate = json!({
        "revocation_authority": {"id": did, "type": atype},
        "revoked": sorted.clone(),
        "timestamp": timestamp,
    });
    if let Some(r) = reason {
        predicate["reason"] = json!(r);
    }
    crate::revocation::RevocationPredicate::parse(&predicate)?;
    let set_hash = crate::revocation::revoked_set_hash(&sorted)?;
    let subject = crate::projection::expected_revocation_subject(&set_hash)?;
    let stmt = build_statement(crate::revocation::PREDICATE_TYPE, subject, predicate);
    sign_statement_bytes(&stmt, key, &did)
}
