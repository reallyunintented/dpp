//! 19-step verification orchestrator (PLAN §9) + text/JSON reports.

use crate::errors::{Kind, VerifyError};
use crate::graph::{Dfs, GraphInputs, IndexedDecision, IndexedFrame, IndexedNode, Warning};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

pub const MAX_ARTIFACT_ENTRIES: usize = 10_000;
pub const MAX_ARTIFACT_TOTAL_BYTES: u64 = 1024 * 1024 * 1024;
pub const MAX_ARTIFACT_BYTES: u64 = 100 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct VerifyOptions {
    pub kind: Kind,
    pub frame_paths: Vec<PathBuf>,
    pub frame_context_paths: Vec<PathBuf>,
    pub parent_paths: Vec<PathBuf>,
    pub decision_path_for_approval: Option<PathBuf>,
    pub artifacts_dir: Option<PathBuf>,
    /// Transparency log for `--kind witness` (recomputed root comparison).
    pub transparency_log: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct Report {
    pub valid: bool,
    pub kind: Kind,
    pub predicate_type: String,
    pub predicate_hash: String,
    pub actor_id: String,
    pub actor_type: String,
    pub frame_hash: Option<String>,
    pub decision_hash: Option<String>,
    pub counts: Option<crate::decision::Counts>,
    pub warnings: Vec<Warning>,
    pub errors: Vec<String>,
    pub artifacts_verified: bool,
}

impl Report {
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.valid
    }
}

/// Single-node verification (steps 1–11 + schema): parse envelope, payload
/// type, decode, strict statement parse, type/predicateType, signature,
/// canonicality, schema, hash, subject. Returns node + ok-lines.
struct SingleNode {
    node: IndexedNode,
    ok_lines: Vec<String>,
    predicate_type: String,
    actor_id: String,
    actor_type: String,
    content_hash: String,
}

fn verify_single_node(raw: &[u8], path: &Path, kind: Kind) -> Result<SingleNode, VerifyError> {
    // 1. Parse envelope (strict JSON + dup check inside).
    let env = crate::dsse::parse_envelope(raw)?;
    // 2. payload type checked inside parse (UnsupportedError on mismatch).
    // 3. payload bytes = env.payload; require valid UTF-8.
    let payload_text = std::str::from_utf8(&env.payload)
        .map_err(|_| VerifyError::ParseError("payload is not valid UTF-8".into()))?;
    // strict statement parse (4): dup keys + non-I-JSON rejects.
    let stmt = crate::canonical::parse_strict_statement(&env.payload)?;
    // 5/6. statement + predicate type.
    let parsed = crate::intoto::parse_statement(&stmt.value)?;
    if parsed.predicate_type != kind.expected_predicate_type() {
        return Err(VerifyError::KindMismatch(format!(
            "predicateType {} does not match --kind {}",
            parsed.predicate_type,
            kind.as_str()
        )));
    }
    // Resolve actor + validate schema/hash/subject per kind.
    let (actor_id, actor_type, content_hash, ok_extra) = match kind {
        Kind::Frame => {
            let fp = crate::frame::FramePredicate::parse(&parsed.predicate)?;
            let did = fp.frame_authority.id.clone();
            let atype = fp.frame_authority.actor_type.as_str().to_string();
            let pubkey = crate::identity::parse_did_key(&did)?;
            // 7. signature (all entries, keyid == actor).
            crate::dsse::verify_envelope(&env, &did, &pubkey)?;
            // 8. canonicality: recompute JCS over complete statement.
            let canon = crate::canonical::jcs_canonicalize(&stmt.value)?;
            if canon.as_slice() != env.payload.as_slice() {
                return Err(VerifyError::CanonicalityError(
                    "payload is not RFC 8785 canonical".into(),
                ));
            }
            let _ = payload_text;
            // 10. hash.
            let fh = crate::frame::frame_hash(&parsed.predicate)?;
            // 11. subject.
            let expected = crate::projection::expected_frame_subject(&fh)?;
            crate::projection::check_subject(&parsed.subject, &expected)?;
            (
                did,
                atype,
                fh,
                vec!["predicate hash valid", "subject projection valid"],
            )
        }
        Kind::Decision => {
            let dp = crate::decision::DecisionPredicate::parse(&parsed.predicate)?;
            let did = dp.decision_actor.id.clone();
            let atype = dp.decision_actor.actor_type.as_str().to_string();
            let pubkey = crate::identity::parse_did_key(&did)?;
            crate::dsse::verify_envelope(&env, &did, &pubkey)?;
            let canon = crate::canonical::jcs_canonicalize(&stmt.value)?;
            if canon.as_slice() != env.payload.as_slice() {
                return Err(VerifyError::CanonicalityError(
                    "payload is not RFC 8785 canonical".into(),
                ));
            }
            let dh = crate::decision::decision_hash(&parsed.predicate)?;
            let expected = crate::projection::expected_decision_subject(&dh)?;
            crate::projection::check_subject(&parsed.subject, &expected)?;
            (
                did,
                atype,
                dh,
                vec!["predicate hash valid", "subject projection valid"],
            )
        }
        Kind::Approval => {
            let ap = crate::approval::ApprovalPredicate::parse(&parsed.predicate)?;
            let did = ap.approval_actor.id.clone();
            let atype = ap.approval_actor.actor_type.as_str().to_string();
            let pubkey = crate::identity::parse_did_key(&did)?;
            crate::dsse::verify_envelope(&env, &did, &pubkey)?;
            let canon = crate::canonical::jcs_canonicalize(&stmt.value)?;
            if canon.as_slice() != env.payload.as_slice() {
                return Err(VerifyError::CanonicalityError(
                    "payload is not RFC 8785 canonical".into(),
                ));
            }
            // Approval has no content hash of its own; use decision_hash ref.
            let expected = crate::projection::expected_decision_subject(&ap.decision_hash)?;
            crate::projection::check_subject(&parsed.subject, &expected)?;
            (
                did,
                atype,
                ap.decision_hash.clone(),
                vec!["subject projection valid"],
            )
        }
        Kind::Endorsement => {
            let ep = crate::endorsement::EndorsementPredicate::parse(&parsed.predicate)?;
            let did = ep.endorser.id.clone();
            let atype = ep.endorser.actor_type.as_str().to_string();
            let pubkey = crate::identity::parse_did_key(&did)?;
            crate::dsse::verify_envelope(&env, &did, &pubkey)?;
            let canon = crate::canonical::jcs_canonicalize(&stmt.value)?;
            if canon.as_slice() != env.payload.as_slice() {
                return Err(VerifyError::CanonicalityError(
                    "payload is not RFC 8785 canonical".into(),
                ));
            }
            // Endorsement has no content hash of its own; the report hash
            // is the referenced frame hash, and the subject must equal the
            // frame projection for it.
            let expected = crate::projection::expected_frame_subject(&ep.frame_hash)?;
            crate::projection::check_subject(&parsed.subject, &expected)?;
            (
                did,
                atype,
                ep.frame_hash.clone(),
                vec!["subject projection valid"],
            )
        }
        Kind::Counterfactual => {
            let cp = crate::counterfactual::CounterfactualPredicate::parse(&parsed.predicate)?;
            let did = cp.counterfactual_actor.id.clone();
            let atype = cp.counterfactual_actor.actor_type.as_str().to_string();
            let pubkey = crate::identity::parse_did_key(&did)?;
            crate::dsse::verify_envelope(&env, &did, &pubkey)?;
            let canon = crate::canonical::jcs_canonicalize(&stmt.value)?;
            if canon.as_slice() != env.payload.as_slice() {
                return Err(VerifyError::CanonicalityError(
                    "payload is not RFC 8785 canonical".into(),
                ));
            }
            // No content hash of its own; the report hash is the referenced
            // decision hash, and the subject must equal its projection.
            let expected = crate::projection::expected_decision_subject(&cp.decision_hash)?;
            crate::projection::check_subject(&parsed.subject, &expected)?;
            (
                did,
                atype,
                cp.decision_hash.clone(),
                vec!["subject projection valid"],
            )
        }
        Kind::Redaction => {
            let rp = crate::redaction::RedactionPredicate::parse(&parsed.predicate)?;
            let did = rp.redactor.id.clone();
            let atype = rp.redactor.actor_type.as_str().to_string();
            let pubkey = crate::identity::parse_did_key(&did)?;
            crate::dsse::verify_envelope(&env, &did, &pubkey)?;
            let canon = crate::canonical::jcs_canonicalize(&stmt.value)?;
            if canon.as_slice() != env.payload.as_slice() {
                return Err(VerifyError::CanonicalityError(
                    "payload is not RFC 8785 canonical".into(),
                ));
            }
            let expected = crate::projection::expected_decision_subject(&rp.decision_hash)?;
            crate::projection::check_subject(&parsed.subject, &expected)?;
            (
                did,
                atype,
                rp.decision_hash.clone(),
                vec!["subject projection valid"],
            )
        }
        Kind::Witness => {
            let wp = crate::witness::WitnessPredicate::parse(&parsed.predicate)?;
            let did = wp.witness.id.clone();
            let atype = wp.witness.actor_type.as_str().to_string();
            let pubkey = crate::identity::parse_did_key(&did)?;
            crate::dsse::verify_envelope(&env, &did, &pubkey)?;
            let canon = crate::canonical::jcs_canonicalize(&stmt.value)?;
            if canon.as_slice() != env.payload.as_slice() {
                return Err(VerifyError::CanonicalityError(
                    "payload is not RFC 8785 canonical".into(),
                ));
            }
            // Report hash is the witnessed root; subject must equal the
            // transparency projection for it.
            let expected = crate::projection::expected_transparency_subject(&wp.root)?;
            crate::projection::check_subject(&parsed.subject, &expected)?;
            (
                did,
                atype,
                wp.root.clone(),
                vec!["subject projection valid"],
            )
        }
        Kind::Revocation => {
            let rp = crate::revocation::RevocationPredicate::parse(&parsed.predicate)?;
            let did = rp.revocation_authority.id.clone();
            let atype = rp.revocation_authority.actor_type.as_str().to_string();
            let pubkey = crate::identity::parse_did_key(&did)?;
            crate::dsse::verify_envelope(&env, &did, &pubkey)?;
            let canon = crate::canonical::jcs_canonicalize(&stmt.value)?;
            if canon.as_slice() != env.payload.as_slice() {
                return Err(VerifyError::CanonicalityError(
                    "payload is not RFC 8785 canonical".into(),
                ));
            }
            // Report hash is the revoked-set hash; subject must equal it.
            let set_hash = crate::revocation::revoked_set_hash(&rp.revoked)?;
            let expected = crate::projection::expected_revocation_subject(&set_hash)?;
            crate::projection::check_subject(&parsed.subject, &expected)?;
            (did, atype, set_hash, vec!["subject projection valid"])
        }
    };

    let mut ok_lines = vec![
        "DSSE envelope valid",
        "payload type valid",
        "in-toto Statement valid",
        "DPP predicate type valid",
        "DSSE signature valid",
        "actor identity matches signing key",
        "Statement is RFC 8785 canonical",
    ];
    ok_lines.extend(ok_extra);

    // Rebuild indexed node.
    let node = match kind {
        Kind::Frame => {
            let fp = crate::frame::FramePredicate::parse(&parsed.predicate)?;
            let mut digests = vec![fp.policy_hash.clone()];
            digests.extend(fp.inputs().iter().cloned());
            digests.extend(fp.candidate_set.iter().cloned());
            IndexedNode::Frame(IndexedFrame {
                path: path.to_path_buf(),
                frame_hash: content_hash.clone(),
                predicate: fp,
                predicate_value: parsed.predicate.clone(),
                digests,
            })
        }
        Kind::Decision => {
            let dp = crate::decision::DecisionPredicate::parse(&parsed.predicate)?;
            IndexedNode::Decision(IndexedDecision {
                path: path.to_path_buf(),
                decision_hash: content_hash.clone(),
                frame_hash: dp.frame_hash.clone(),
                parents: dp.parents().to_vec(),
                predicate: dp,
                predicate_value: parsed.predicate.clone(),
            })
        }
        Kind::Approval => IndexedNode::Decision(IndexedDecision {
            // Approval indexed as pseudo-node; graph.rs routes by kind.
            // We never index approvals into the graph; synthesize frame-less.
            path: path.to_path_buf(),
            decision_hash: content_hash.clone(),
            frame_hash: String::new(),
            parents: vec![],
            predicate: crate::decision::DecisionPredicate {
                frame_hash: String::new(),
                decision_actor: crate::decision::DecisionActor {
                    id: actor_id.clone(),
                    actor_type: crate::model::ActorType::Human,
                },
                outcome: crate::decision::Outcome {
                    selected: String::new(),
                },
                rejections: None,
                unresolved: None,
                evaluations: None,
                execution_context: None,
                parent_decisions: None,
            },
            predicate_value: Value::Null,
        }),
        // Endorsements, counterfactuals, redactions, witnesses, and
        // revocations are never indexed into the decision graph; their
        // verify_file arms resolve references directly.
        Kind::Endorsement
        | Kind::Counterfactual
        | Kind::Redaction
        | Kind::Witness
        | Kind::Revocation => IndexedNode::Decision(IndexedDecision {
            path: path.to_path_buf(),
            decision_hash: content_hash.clone(),
            frame_hash: content_hash.clone(),
            parents: vec![],
            predicate: crate::decision::DecisionPredicate {
                frame_hash: content_hash.clone(),
                decision_actor: crate::decision::DecisionActor {
                    id: actor_id.clone(),
                    actor_type: crate::model::ActorType::Human,
                },
                outcome: crate::decision::Outcome {
                    selected: String::new(),
                },
                rejections: None,
                unresolved: None,
                evaluations: None,
                execution_context: None,
                parent_decisions: None,
            },
            predicate_value: Value::Null,
        }),
    };
    Ok(SingleNode {
        node,
        ok_lines: ok_lines.into_iter().map(str::to_string).collect(),
        predicate_type: parsed.predicate_type.clone(),
        actor_id,
        actor_type,
        content_hash,
    })
}

fn read_limited(path: &Path) -> Result<Vec<u8>, VerifyError> {
    let md = std::fs::metadata(path)
        .map_err(|e| VerifyError::ParseError(format!("cannot read {}: {e}", path.display())))?;
    if md.len() > crate::dsse::MAX_ENVELOPE_BYTES as u64 {
        return Err(VerifyError::ResourceLimitError(
            "attestation too large".into(),
        ));
    }
    std::fs::read(path)
        .map_err(|e| VerifyError::ParseError(format!("cannot read {}: {e}", path.display())))
}

/// Scan `--artifacts` dir: direct children only; ignore symlinks,
/// non-regular files, hidden files. Index by SHA-256 of contents.
fn scan_artifacts(dir: &Path) -> Result<HashMap<String, PathBuf>, VerifyError> {
    let mut map = HashMap::new();
    let mut total: u64 = 0;
    let mut count = 0;
    let entries = std::fs::read_dir(dir)
        .map_err(|e| VerifyError::EvidenceError(format!("cannot read artifacts dir: {e}")))?;
    for e in entries {
        let e = e.map_err(|e| VerifyError::EvidenceError(format!("dir entry: {e}")))?;
        let name = e.file_name();
        let name = name.to_string_lossy();
        if name.starts_with('.') {
            continue;
        }
        let ty = e
            .file_type()
            .map_err(|e| VerifyError::EvidenceError(format!("ft: {e}")))?;
        if ty.is_symlink() || !ty.is_file() {
            continue;
        }
        let p = e.path();
        let md =
            std::fs::metadata(&p).map_err(|e| VerifyError::EvidenceError(format!("stat: {e}")))?;
        if md.len() > MAX_ARTIFACT_BYTES {
            return Err(VerifyError::ResourceLimitError(format!(
                "artifact too large: {}",
                p.display()
            )));
        }
        total += md.len();
        if total > MAX_ARTIFACT_TOTAL_BYTES {
            return Err(VerifyError::ResourceLimitError(
                "total artifact bytes exceeded".into(),
            ));
        }
        count += 1;
        if count > MAX_ARTIFACT_ENTRIES {
            return Err(VerifyError::ResourceLimitError(
                "too many artifact entries".into(),
            ));
        }
        let data = std::fs::read(&p)
            .map_err(|e| VerifyError::EvidenceError(format!("read artifact: {e}")))?;
        let hex = crate::crypto::sha256_bytes(&data);
        map.insert(format!("sha256:{hex}"), p);
    }
    Ok(map)
}

struct Ctx<'a> {
    graph: &'a GraphInputs,
    artifacts: Option<&'a HashMap<String, PathBuf>>,
    artifact_used: std::cell::RefCell<HashSet<String>>,
}

/// Recursively verify a decision node at full depth (steps 12–17).
fn verify_decision_recursive(
    node: &IndexedDecision,
    ctx: &Ctx,
    dfs: &mut Dfs,
    is_root: bool,
) -> Result<crate::decision::Counts, VerifyError> {
    dfs.enter(&node.decision_hash)?;
    // 12. Frame binding.
    let frame = ctx.graph.frames.get(&node.frame_hash).ok_or_else(|| {
        VerifyError::FrameBindingError(format!("missing frame {}", node.frame_hash))
    })?;
    // Mark frame visited (unified visiting set, PLAN §3.6).
    if !dfs.visiting.insert(frame.frame_hash.clone()) {
        dfs.exit(&node.decision_hash);
        return Err(VerifyError::ParentGraphError("cycle via frame".into()));
    }
    // Re-verify frame subject/hash binding cheaply (frame was independently
    // verified at index time; recompute hash to bind).
    let recomputed = crate::frame::frame_hash(&frame.predicate_value)?;
    if recomputed != frame.frame_hash || recomputed != node.frame_hash {
        dfs.visiting.remove(&frame.frame_hash);
        dfs.exit(&node.decision_hash);
        return Err(VerifyError::FrameBindingError("frame hash mismatch".into()));
    }
    dfs.visiting.remove(&frame.frame_hash);

    // 13/14/15. closure + accounting + conflicts.
    let cset: HashSet<String> = frame.predicate.candidate_set.iter().cloned().collect();
    let counts = node.predicate.check_accounting(&cset)?;

    // 16. parents recurse.
    for p in node.parents.iter() {
        // A shared ancestor is checked once, not once per path to it.
        if dfs.visited.contains(p) {
            continue;
        }
        let child = ctx
            .graph
            .decisions
            .get(p)
            .ok_or_else(|| VerifyError::ParentGraphError(format!("missing parent {p}")))?;
        verify_decision_recursive(child, ctx, dfs, false)?;
    }
    // 17. evidence (only when --artifacts supplied).
    if let Some(art) = ctx.artifacts {
        // frame digests
        let mut frame_digests = vec![frame.predicate.policy_hash.clone()];
        frame_digests.extend(frame.predicate.inputs().iter().cloned());
        frame_digests.extend(frame.predicate.candidate_set.iter().cloned());
        for d in frame_digests {
            if !art.contains_key(&d) {
                dfs.exit(&node.decision_hash);
                return Err(VerifyError::EvidenceError(format!("missing artifact {d}")));
            }
            ctx.artifact_used.borrow_mut().insert(d);
        }
        for d in node.predicate.referenced_artifact_digests() {
            if !art.contains_key(&d) {
                dfs.exit(&node.decision_hash);
                return Err(VerifyError::EvidenceError(format!("missing artifact {d}")));
            }
            ctx.artifact_used.borrow_mut().insert(d);
        }
    }
    let _ = is_root;
    dfs.exit(&node.decision_hash);
    Ok(counts)
}

/// Load a decision file and verify it with its full graph (steps 1–19).
/// Shared by the Approval and Counterfactual arms.
fn load_and_verify_decision(
    dec_path: &Path,
    graph: &GraphInputs,
    artifacts: &Option<HashMap<String, PathBuf>>,
) -> Result<IndexedDecision, VerifyError> {
    let dec_raw = read_limited(dec_path)?;
    let dec_single = verify_single_node(&dec_raw, dec_path, Kind::Decision)?;
    let IndexedNode::Decision(dec_node) = dec_single.node else {
        return Err(VerifyError::SchemaError("expected decision".into()));
    };
    let ctx = Ctx {
        graph,
        artifacts: artifacts.as_ref(),
        artifact_used: std::cell::RefCell::new(HashSet::new()),
    };
    let mut dfs = Dfs::new();
    if !graph.frames.contains_key(&dec_node.frame_hash) {
        return Err(VerifyError::FrameBindingError(format!(
            "missing frame {}",
            dec_node.frame_hash
        )));
    }
    verify_decision_recursive(&dec_node, &ctx, &mut dfs, true)?;
    Ok(dec_node)
}

/// Re-read a counterfactual target's predicate (already structurally
/// verified by the caller).
fn counterfactual_predicate_of(
    target: &Path,
) -> Result<crate::counterfactual::CounterfactualPredicate, VerifyError> {
    let raw = read_limited(target)?;
    let env = crate::dsse::parse_envelope(&raw)?;
    let stmt = crate::canonical::parse_strict_statement(&env.payload)?;
    let parsed = crate::intoto::parse_statement(&stmt.value)?;
    crate::counterfactual::CounterfactualPredicate::parse(&parsed.predicate)
}

/// Re-read a witness target's predicate (already structurally verified).
fn witness_predicate_of(target: &Path) -> Result<crate::witness::WitnessPredicate, VerifyError> {
    let raw = read_limited(target)?;
    let env = crate::dsse::parse_envelope(&raw)?;
    let stmt = crate::canonical::parse_strict_statement(&env.payload)?;
    let parsed = crate::intoto::parse_statement(&stmt.value)?;
    crate::witness::WitnessPredicate::parse(&parsed.predicate)
}

/// Entry point: verify the attestation at `target` under `opts`.
/// Returns a Report on success OR verification failure (valid=false with
/// errors); raises only on malformed input / resource limits (exit 2).
pub fn verify_file(target: &Path, opts: &VerifyOptions) -> Result<Report, VerifyError> {
    let raw = read_limited(target)?;
    verify_envelope_bytes(&raw, target, opts)
}

/// Verify already-loaded envelope bytes (e.g. embedded in a disclosure
/// package). `display` labels diagnostics.
pub fn verify_envelope_bytes(
    raw: &[u8],
    display: &Path,
    opts: &VerifyOptions,
) -> Result<Report, VerifyError> {
    // Structural single-node verification first (steps 1–11).
    let single = verify_single_node(raw, display, opts.kind).map_err(|e| match e {
        VerifyError::SchemaError(_)
        | VerifyError::CanonicalityError(_)
        | VerifyError::SignatureError(_)
        | VerifyError::IdentityBindingError(_)
        | VerifyError::SubjectProjectionError(_)
        | VerifyError::HashBindingError(_)
        | VerifyError::FrameBindingError(_)
        | VerifyError::CandidateAccountingError(_)
        | VerifyError::ParentGraphError(_)
        | VerifyError::EvidenceError(_) => e,
        other => other,
    })?;

    // Endorsements bind a frame only: --parent/--decision are meaningless.
    // Rejected up front so usage errors surface before dependency indexing.
    if opts.kind == Kind::Endorsement {
        if !opts.parent_paths.is_empty() {
            return Err(VerifyError::ParseError(
                "--parent does not apply to --kind endorsement".into(),
            ));
        }
        if opts.decision_path_for_approval.is_some() {
            return Err(VerifyError::ParseError(
                "--decision does not apply to --kind endorsement".into(),
            ));
        }
    }

    // Index supplied dependency material (each independently verified).
    let all_frames: Vec<PathBuf> = opts
        .frame_paths
        .iter()
        .chain(opts.frame_context_paths.iter())
        .cloned()
        .collect();
    let closure = move |p: &Path| -> Result<IndexedNode, VerifyError> {
        let bytes = read_limited(p)?;
        // Try frame first, then decision (kind inferred by predicateType).
        let env = crate::dsse::parse_envelope(&bytes)?;
        let stmt = crate::canonical::parse_strict_statement(&env.payload)?;
        let parsed = crate::intoto::parse_statement(&stmt.value)?;
        let kind = match parsed.predicate_type.as_str() {
            x if x == crate::frame::PREDICATE_TYPE => Kind::Frame,
            x if x == crate::decision::PREDICATE_TYPE => Kind::Decision,
            other => {
                return Err(VerifyError::SchemaError(format!(
                    "unexpected predicateType in dependency: {other}"
                )))
            }
        };
        Ok(verify_single_node(&bytes, p, kind)?.node)
    };
    let mut graph = crate::graph::index_supplied(&all_frames, &opts.parent_paths, &closure)?;

    // Scan artifacts if supplied.
    let artifacts = if let Some(dir) = &opts.artifacts_dir {
        Some(scan_artifacts(dir)?)
    } else {
        None
    };

    let mut ok_lines = single.ok_lines.clone();
    let mut warnings: Vec<Warning> = std::mem::take(&mut graph.warnings);

    type VerifyOutcome = (
        Option<String>,
        Option<String>,
        Option<crate::decision::Counts>,
        bool,
    );
    let result: Result<VerifyOutcome, VerifyError> = (|| {
        match opts.kind {
            Kind::Frame => {
                let IndexedNode::Frame(f) = &single.node else {
                    return Err(VerifyError::SchemaError("expected frame".into()));
                };
                if let Some(art) = &artifacts {
                    for d in f.digests.iter() {
                        if !art.contains_key(d) {
                            return Err(VerifyError::EvidenceError(format!(
                                "missing artifact {d}"
                            )));
                        }
                    }
                    let used: HashSet<String> = f.digests.iter().cloned().collect();
                    let unref = art
                        .len()
                        .saturating_sub(art.keys().filter(|k| used.contains(*k)).count());
                    if unref > 0 {
                        warnings.push(Warning::new(
                            "unreferenced-artifacts",
                            format!(
                                "Artifact directory contains {unref} unreferenced files; ignored."
                            ),
                            String::new(),
                        ));
                    }
                    return Ok((Some(f.frame_hash.clone()), None, None, true));
                }
                warnings.push(Warning::new(
                    "no-artifacts",
                    "No --artifacts supplied; artifact availability not asserted.".into(),
                    String::new(),
                ));
                Ok((Some(f.frame_hash.clone()), None, None, false))
            }
            Kind::Decision => {
                let IndexedNode::Decision(root) = &single.node else {
                    return Err(VerifyError::SchemaError("expected decision".into()));
                };
                let art_ref = artifacts.as_ref();
                let used_set = std::cell::RefCell::new(HashSet::new());
                let ctx = Ctx {
                    graph: &graph,
                    artifacts: art_ref,
                    artifact_used: used_set,
                };
                let mut dfs = Dfs::new();
                // Root frame must be in supplied set.
                if !graph.frames.contains_key(&root.frame_hash) {
                    return Err(VerifyError::FrameBindingError(format!(
                        "missing frame {}",
                        root.frame_hash
                    )));
                }
                let counts = verify_decision_recursive(root, &ctx, &mut dfs, true)?;
                // Warn on unreferenced supplied parents/frames.
                // (The root itself is the target file, not a supplied
                // parent, so seed the traversal with its references.)
                let mut referenced_frames = HashSet::new();
                let mut referenced_decisions = HashSet::new();
                {
                    let mut stack: Vec<String> = root.parents.clone();
                    referenced_decisions.insert(root.decision_hash.clone());
                    referenced_frames.insert(root.frame_hash.clone());
                    while let Some(h) = stack.pop() {
                        if !referenced_decisions.insert(h.clone()) {
                            continue;
                        }
                        if let Some(n) = graph.decisions.get(&h) {
                            referenced_frames.insert(n.frame_hash.clone());
                            for p in &n.parents {
                                if referenced_decisions.insert(p.clone()) {
                                    stack.push(p.clone());
                                }
                            }
                        }
                    }
                }
                for (h, f) in &graph.frames {
                    if !referenced_frames.contains(h) {
                        warnings.push(Warning::new(
                            "unreferenced-frame",
                            format!("Ignored unreferenced frame: {}", f.path.display()),
                            h.clone(),
                        ));
                    }
                }
                for (h, d) in &graph.decisions {
                    if !referenced_decisions.contains(h) {
                        warnings.push(Warning::new(
                            "unreferenced-parent",
                            format!("Ignored unreferenced parent: {}", d.path.display()),
                            h.clone(),
                        ));
                    }
                }
                ok_lines.extend(
                    vec![
                        "Frame binding valid",
                        "candidate closure valid",
                        "candidate accounting complete",
                        "status buckets disjoint",
                        "parent decision graph valid",
                        "evidence hashes valid",
                    ]
                    .into_iter()
                    .map(str::to_string),
                );
                if counts.unresolved > 0 {
                    warnings.push(Warning::new(
                            "unresolved",
                            format!(
                                "{} candidates are unresolved; no evaluation/rejection claim is made for them.",
                                counts.unresolved
                            ),
                            String::new(),
                        ));
                }
                if let Some(art) = &artifacts {
                    let used = ctx.artifact_used.borrow();
                    let unref = art
                        .len()
                        .saturating_sub(art.keys().filter(|k| used.contains(*k)).count());
                    if unref > 0 {
                        warnings.push(Warning::new(
                            "unreferenced-artifacts",
                            format!(
                                "Artifact directory contains {unref} unreferenced files; ignored."
                            ),
                            String::new(),
                        ));
                    }
                    Ok((
                        Some(root.frame_hash.clone()),
                        Some(root.decision_hash.clone()),
                        Some(counts),
                        true,
                    ))
                } else {
                    warnings.push(Warning::new(
                        "no-artifacts",
                        "No --artifacts supplied; artifact availability not asserted.".into(),
                        String::new(),
                    ));
                    Ok((
                        Some(root.frame_hash.clone()),
                        Some(root.decision_hash.clone()),
                        Some(counts),
                        false,
                    ))
                }
            }
            Kind::Approval => {
                // Approval: load + verify referenced decision, compare hash.
                let dec_path = opts.decision_path_for_approval.as_ref().ok_or_else(|| {
                    VerifyError::ParseError("--decision required for approval".into())
                })?;
                let dec_node = load_and_verify_decision(dec_path, &graph, &artifacts)?;
                // The approval's content hash IS the referenced decision hash.
                if dec_node.decision_hash != single.content_hash {
                    return Err(VerifyError::HashBindingError(format!(
                        "approval references {} but decision hashes to {}",
                        single.content_hash, dec_node.decision_hash
                    )));
                }
                ok_lines.push("approval binding valid".into());
                let avid = if artifacts.is_some() {
                    true
                } else {
                    warnings.push(Warning::new(
                        "no-artifacts",
                        "No --artifacts supplied; artifact availability not asserted.".into(),
                        String::new(),
                    ));
                    false
                };
                Ok((None, Some(dec_node.decision_hash.clone()), None, avid))
            }
            Kind::Endorsement => {
                // Endorsement: resolve the referenced frame hash against
                // the supplied frames (--parent/--decision already
                // rejected up front as inapplicable).
                let frame = graph.frames.get(&single.content_hash).ok_or_else(|| {
                    VerifyError::FrameBindingError(format!("missing frame {}", single.content_hash))
                })?;
                // Frame was independently fully verified at index time;
                // re-bind the hash explicitly.
                let recomputed = crate::frame::frame_hash(&frame.predicate_value)?;
                if recomputed != single.content_hash {
                    return Err(VerifyError::FrameBindingError("frame hash mismatch".into()));
                }
                ok_lines.push("Frame binding valid".into());
                if let Some(art) = &artifacts {
                    let mut used = HashSet::new();
                    for d in frame.digests.iter() {
                        if !art.contains_key(d) {
                            return Err(VerifyError::EvidenceError(format!(
                                "missing artifact {d}"
                            )));
                        }
                        used.insert(d.clone());
                    }
                    let unref = art
                        .len()
                        .saturating_sub(art.keys().filter(|k| used.contains(*k)).count());
                    if unref > 0 {
                        warnings.push(Warning::new(
                            "unreferenced-artifacts",
                            format!(
                                "Artifact directory contains {unref} unreferenced files; ignored."
                            ),
                            String::new(),
                        ));
                    }
                    Ok((Some(frame.frame_hash.clone()), None, None, true))
                } else {
                    warnings.push(Warning::new(
                        "no-artifacts",
                        "No --artifacts supplied; artifact availability not asserted.".into(),
                        String::new(),
                    ));
                    Ok((Some(frame.frame_hash.clone()), None, None, false))
                }
            }
            Kind::Counterfactual => {
                // Counterfactual: bind the referenced decision (fully
                // verified with its graph), then premise closure and
                // result resolution. Never touches accounting.
                let dec_path = opts.decision_path_for_approval.as_ref().ok_or_else(|| {
                    VerifyError::ParseError("--decision required for counterfactual".into())
                })?;
                let dec_node = load_and_verify_decision(dec_path, &graph, &artifacts)?;
                if dec_node.decision_hash != single.content_hash {
                    return Err(VerifyError::HashBindingError(format!(
                        "counterfactual references {} but decision hashes to {}",
                        single.content_hash, dec_node.decision_hash
                    )));
                }
                let cp = counterfactual_predicate_of(display)?;
                let frame = graph.frames.get(&dec_node.frame_hash).ok_or_else(|| {
                    VerifyError::FrameBindingError(format!("missing frame {}", dec_node.frame_hash))
                })?;
                if !frame
                    .predicate
                    .candidate_set
                    .contains(&cp.premise.candidate)
                {
                    return Err(VerifyError::CandidateAccountingError(format!(
                        "premise candidate not in frame: {}",
                        cp.premise.candidate
                    )));
                }
                ok_lines.push("counterfactual binding valid".into());
                if let Some(art) = &artifacts {
                    if !art.contains_key(&cp.result) {
                        return Err(VerifyError::EvidenceError(format!(
                            "missing artifact {}",
                            cp.result
                        )));
                    }
                    Ok((None, Some(dec_node.decision_hash.clone()), None, true))
                } else {
                    warnings.push(Warning::new(
                        "no-artifacts",
                        "No --artifacts supplied; artifact availability not asserted.".into(),
                        String::new(),
                    ));
                    Ok((None, Some(dec_node.decision_hash.clone()), None, false))
                }
            }
            Kind::Redaction => {
                // Redaction: bind the referenced decision (fully verified
                // with its graph). Concealed digests are opaque by design;
                // nothing further is checkable at this layer.
                let dec_path = opts.decision_path_for_approval.as_ref().ok_or_else(|| {
                    VerifyError::ParseError("--decision required for redaction".into())
                })?;
                let dec_node = load_and_verify_decision(dec_path, &graph, &artifacts)?;
                if dec_node.decision_hash != single.content_hash {
                    return Err(VerifyError::HashBindingError(format!(
                        "redaction references {} but decision hashes to {}",
                        single.content_hash, dec_node.decision_hash
                    )));
                }
                // Only the decision's own actor knows and may conceal its
                // fields; anyone else could commit to invented values.
                if dec_node.predicate.decision_actor.id != single.actor_id {
                    return Err(VerifyError::IdentityBindingError(format!(
                        "redactor {} is not the decision actor",
                        single.actor_id
                    )));
                }
                ok_lines.push("redaction binding valid".into());
                if artifacts.is_some() {
                    Ok((None, Some(dec_node.decision_hash.clone()), None, true))
                } else {
                    warnings.push(Warning::new(
                        "no-artifacts",
                        "No --artifacts supplied; artifact availability not asserted.".into(),
                        String::new(),
                    ));
                    Ok((None, Some(dec_node.decision_hash.clone()), None, false))
                }
            }
            Kind::Witness => {
                // Witness: recompute log-id, root, and size from the
                // supplied log and compare all three. No graph involved.
                let log_path = opts
                    .transparency_log
                    .as_ref()
                    .ok_or_else(|| VerifyError::ParseError("--log required for witness".into()))?;
                let entries = crate::transparency::read_log(log_path)?;
                if entries.is_empty() {
                    return Err(VerifyError::ParseError("log is empty".into()));
                }
                // Re-parse this attestation's predicate (already
                // structurally verified above).
                let wp = witness_predicate_of(display)?;
                let log_id = crate::transparency::log_id(&entries)?;
                if crate::transparency::decode_root(&wp.log_id).ok().as_ref() != Some(&log_id) {
                    return Err(VerifyError::HashBindingError(format!(
                        "witness log-id does not match log {}",
                        log_path.display()
                    )));
                }
                let mut leaves = Vec::with_capacity(entries.len());
                for e in &entries {
                    leaves.push(crate::transparency::leaf_hash(e)?);
                }
                let root = crate::transparency::tree_root(&leaves).expect("non-empty log");
                if crate::transparency::decode_root(&wp.root).ok().as_ref() != Some(&root) {
                    return Err(VerifyError::HashBindingError(
                        "witness root does not match recomputed log root".into(),
                    ));
                }
                if entries.len() as u64 != wp.tree_size {
                    return Err(VerifyError::HashBindingError(format!(
                        "witness size {} does not match log size {}",
                        wp.tree_size,
                        entries.len()
                    )));
                }
                ok_lines.push("witness binding valid".into());
                Ok((None, None, None, false))
            }
            Kind::Revocation => {
                // Revocation lists bind nothing further: signature,
                // canonicality, schema, and subject were established at
                // single-node time. Enforcement happens in policy.
                ok_lines.push("revocation binding valid".into());
                Ok((None, None, None, false))
            }
        }
    })();

    match result {
        Ok((frame_hash, decision_hash, counts, artifacts_verified)) => Ok(Report {
            valid: true,
            kind: opts.kind,
            predicate_type: single.predicate_type.clone(),
            predicate_hash: single.content_hash.clone(),
            actor_id: single.actor_id.clone(),
            actor_type: single.actor_type.clone(),
            frame_hash,
            decision_hash,
            counts,
            warnings,
            errors: vec![],
            artifacts_verified,
        }),
        Err(e) => {
            // Verification failure (exit 1) vs malformed/resource (exit 2).
            let rep = Report {
                valid: false,
                kind: opts.kind,
                predicate_type: single.predicate_type.clone(),
                predicate_hash: single.content_hash.clone(),
                actor_id: single.actor_id.clone(),
                actor_type: single.actor_type.clone(),
                frame_hash: None,
                decision_hash: None,
                counts: None,
                warnings,
                errors: vec![e.to_string()],
                artifacts_verified: false,
            };
            // Attach the error via Err-with-report? For CLI simplicity,
            // return Ok(invalid report) for exit-1 classes.
            match e {
                VerifyError::ParseError(_)
                | VerifyError::UnsupportedError(_)
                | VerifyError::ResourceLimitError(_) => Err(e),
                _ => Ok(rep),
            }
        }
    }
}

/// Render text diagnostics to stderr-style string; returns (stderr_text).
pub fn render_text_report(rep: &Report, ok_lines: &[&str]) -> String {
    let mut s = String::new();
    if rep.valid {
        for l in ok_lines {
            s.push_str(&format!("[OK] {l}\n"));
        }
        if let Some(c) = &rep.counts {
            s.push_str(&format!(
                "\n[INFO] Candidates: {}\n[INFO] Selected:   {}\n[INFO] Rejected:   {}\n[INFO] Unresolved: {}\n",
                c.candidates, c.selected, c.rejected, c.unresolved
            ));
        }
        for w in &rep.warnings {
            s.push_str(&format!("[WARN] {}\n", w.message));
        }
        let noun = match rep.kind {
            Kind::Frame => "Frame",
            Kind::Decision => "Decision",
            Kind::Approval => "Approval",
            Kind::Endorsement => "Endorsement",
            Kind::Counterfactual => "Counterfactual",
            Kind::Redaction => "Redaction",
            Kind::Witness => "Witness",
            Kind::Revocation => "Revocation",
        };
        s.push_str(&format!(
            "\n[PASS] DPP {noun} Attestation is authentic and internally consistent.\n"
        ));
        s.push_str("\n[NOTE] This verifies signed provenance claims.\n");
        s.push_str("[NOTE] It does not prove decision correctness, truthfulness, Frame completeness, or causality.\n");
    } else {
        for w in &rep.warnings {
            s.push_str(&format!("[WARN] {}\n", w.message));
        }
        for e in &rep.errors {
            s.push_str(&format!("[FAIL] {e}\n"));
        }
    }
    s
}

pub fn render_json_report(rep: &Report) -> Value {
    let mut m = json!({
        "report_version": "dpp-report/1.0",
        "valid": rep.valid,
        "kind": rep.kind.as_str(),
        "predicate_type": rep.predicate_type,
        "predicate_hash": rep.predicate_hash,
        "actor": {"id": rep.actor_id, "type": rep.actor_type},
        "warnings": rep.warnings.iter().map(|w| json!({"code": w.code, "message": w.message, "context": w.context})).collect::<Vec<_>>(),
        "errors": rep.errors.iter().map(|e| json!({"code": "verification-failure", "message": e, "context": ""})).collect::<Vec<_>>(),
        "artifacts_verified": rep.artifacts_verified,
    });
    if let Some(fh) = &rep.frame_hash {
        m["frame_hash"] = json!(fh);
    }
    if let Some(dh) = &rep.decision_hash {
        m["decision_hash"] = json!(dh);
    }
    if let Some(c) = &rep.counts {
        m["counts"] = json!({"candidates": c.candidates, "selected": c.selected, "rejected": c.rejected, "unresolved": c.unresolved});
    }
    m
}

/// Default OK lines for each kind (PLAN §8.6).
pub fn ok_lines_for(kind: Kind) -> Vec<&'static str> {
    match kind {
        Kind::Frame => vec![
            "DSSE envelope valid",
            "payload type valid",
            "in-toto Statement valid",
            "DPP predicate type valid",
            "DSSE signature valid",
            "actor identity matches signing key",
            "Statement is RFC 8785 canonical",
            "predicate hash valid",
            "subject projection valid",
        ],
        Kind::Decision => vec![
            "DSSE envelope valid",
            "payload type valid",
            "in-toto Statement valid",
            "DPP predicate type valid",
            "DSSE signature valid",
            "actor identity matches signing key",
            "Statement is RFC 8785 canonical",
            "predicate hash valid",
            "subject projection valid",
            "Frame binding valid",
            "candidate closure valid",
            "candidate accounting complete",
            "status buckets disjoint",
            "parent decision graph valid",
            "evidence hashes valid",
        ],
        Kind::Approval => vec![
            "DSSE envelope valid",
            "payload type valid",
            "in-toto Statement valid",
            "DPP predicate type valid",
            "DSSE signature valid",
            "actor identity matches signing key",
            "Statement is RFC 8785 canonical",
            "subject projection valid",
            "approval binding valid",
        ],
        Kind::Endorsement => vec![
            "DSSE envelope valid",
            "payload type valid",
            "in-toto Statement valid",
            "DPP predicate type valid",
            "DSSE signature valid",
            "actor identity matches signing key",
            "Statement is RFC 8785 canonical",
            "subject projection valid",
            "Frame binding valid",
        ],
        Kind::Counterfactual => vec![
            "DSSE envelope valid",
            "payload type valid",
            "in-toto Statement valid",
            "DPP predicate type valid",
            "DSSE signature valid",
            "actor identity matches signing key",
            "Statement is RFC 8785 canonical",
            "subject projection valid",
            "counterfactual binding valid",
        ],
        Kind::Redaction => vec![
            "DSSE envelope valid",
            "payload type valid",
            "in-toto Statement valid",
            "DPP predicate type valid",
            "DSSE signature valid",
            "actor identity matches signing key",
            "Statement is RFC 8785 canonical",
            "subject projection valid",
            "redaction binding valid",
        ],
        Kind::Witness => vec![
            "DSSE envelope valid",
            "payload type valid",
            "in-toto Statement valid",
            "DPP predicate type valid",
            "DSSE signature valid",
            "actor identity matches signing key",
            "Statement is RFC 8785 canonical",
            "subject projection valid",
            "witness binding valid",
        ],
        Kind::Revocation => vec![
            "DSSE envelope valid",
            "payload type valid",
            "in-toto Statement valid",
            "DPP predicate type valid",
            "DSSE signature valid",
            "actor identity matches signing key",
            "Statement is RFC 8785 canonical",
            "subject projection valid",
            "revocation binding valid",
        ],
    }
}
