//! Phase 2 acceptance: sign→verify roundtrips, determinism
//! (reordered inputs → identical hash), reject-scope grammar errors.
//! (PLAN §15 Phase 2.)

use dpp::errors::Kind;
use dpp::sign::{
    build_approval, build_decision, build_frame, did_for_signing_key, frame_candidates_of,
    generate_key, load_signing_key, parse_sign_args, pre_verify_decision_graph, write_key_file,
};
use dpp::verify::{verify_file, VerifyOptions};
use ed25519_dalek::SigningKey;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

fn test_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn write(dir: &Path, name: &str, content: &str) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, content).unwrap();
    p
}

struct Fx {
    dir: tempfile::TempDir,
    policy: PathBuf,
    p1: PathBuf,
    p2: PathBuf,
    p3: PathBuf,
    artifacts: PathBuf,
}

fn setup() -> Fx {
    let dir = tempfile::tempdir().unwrap();
    let artifacts = dir.path().join("artifacts");
    std::fs::create_dir(&artifacts).unwrap();
    let policy = write(dir.path(), "policy.md", "policy v1");
    let p1 = write(dir.path(), "P1.diff", "patch one");
    let p2 = write(dir.path(), "P2.diff", "patch two");
    let p3 = write(dir.path(), "P3.diff", "patch three");
    for f in [&policy, &p1, &p2, &p3] {
        std::fs::copy(f, artifacts.join(f.file_name().unwrap())).unwrap();
    }
    Fx {
        dir,
        policy,
        p1,
        p2,
        p3,
        artifacts,
    }
}

fn frame_opts(artifacts: Option<PathBuf>) -> VerifyOptions {
    VerifyOptions {
        kind: Kind::Frame,
        frame_paths: vec![],
        frame_context_paths: vec![],
        parent_paths: vec![],
        decision_path_for_approval: None,
        artifacts_dir: artifacts,
        transparency_log: None,
    }
}

#[test]
fn keygen_write_load_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let kp = dir.path().join("k.key");
    let key = generate_key(None).unwrap();
    write_key_file(&kp, &key, false).unwrap();
    let back = load_signing_key(&kp).unwrap();
    assert_eq!(did_for_signing_key(&key), did_for_signing_key(&back));
}

#[test]
fn keygen_seed_hex_deterministic() {
    let a = generate_key(Some(&"ab".repeat(32))).unwrap();
    let b = generate_key(Some(&"ab".repeat(32))).unwrap();
    assert_eq!(did_for_signing_key(&a), did_for_signing_key(&b));
    assert!(generate_key(Some("zz")).is_err());
}

#[test]
fn frame_sign_verify_roundtrip() {
    let fx = setup();
    let key = test_key(11);
    let (env, fh) = build_frame(
        &key,
        &fx.policy,
        &[],
        &[fx.p1.clone(), fx.p2.clone()],
        "system",
        1760000000,
    )
    .unwrap();
    let fp = fx.dir.path().join("frame.dpp.json");
    std::fs::write(&fp, &env).unwrap();
    let rep = verify_file(&fp, &frame_opts(Some(fx.artifacts.clone()))).unwrap();
    assert!(rep.valid, "{:?}", rep.errors);
    assert_eq!(rep.frame_hash.as_deref(), Some(fh.as_str()));
    assert_eq!(rep.predicate_hash, fh);
}

#[test]
fn frame_reordered_candidates_identical_hash() {
    let fx = setup();
    let key = test_key(11);
    let (env_a, fh_a) = build_frame(
        &key,
        &fx.policy,
        &[],
        &[fx.p1.clone(), fx.p2.clone(), fx.p3.clone()],
        "system",
        1760000000,
    )
    .unwrap();
    let (env_b, fh_b) = build_frame(
        &key,
        &fx.policy,
        &[],
        &[fx.p3.clone(), fx.p1.clone(), fx.p2.clone()],
        "system",
        1760000000,
    )
    .unwrap();
    assert_eq!(fh_a, fh_b);
    assert_eq!(env_a, env_b);
}

#[test]
fn frame_rejects_duplicate_candidate_paths() {
    let fx = setup();
    let key = test_key(11);
    assert!(build_frame(
        &key,
        &fx.policy,
        &[],
        &[fx.p1.clone(), fx.p1.clone()],
        "system",
        1760000000,
    )
    .is_err());
}

#[test]
fn decision_sign_verify_roundtrip_with_unresolved() {
    let fx = setup();
    let fkey = test_key(11);
    let dkey = test_key(12);
    let (fenv, fh) = build_frame(
        &fkey,
        &fx.policy,
        &[],
        &[fx.p1.clone(), fx.p2.clone(), fx.p3.clone()],
        "system",
        1760000000,
    )
    .unwrap();
    let fp = fx.dir.path().join("frame.dpp.json");
    std::fs::write(&fp, &fenv).unwrap();
    let cands = frame_candidates_of(&fp).unwrap();

    // Pre-verify graph (no parents) then build.
    let bound = pre_verify_decision_graph(&fp, &[], &[], &[], Some(&fx.artifacts)).unwrap();
    assert_eq!(bound, fh);
    let (denv, dh) = build_decision(
        &dkey,
        &fh,
        &cands,
        &fx.p1,
        &[dpp::sign::RejectionInput {
            candidate_path: fx.p2.clone(),
            reason: "fails tests".into(),
            evidence_paths: vec![],
        }],
        &[dpp::sign::UnresolvedInput {
            candidate_path: fx.p3.clone(),
            note: Some("not evaluated".into()),
        }],
        &[],
        "ai",
    )
    .unwrap();
    let dp = fx.dir.path().join("decision.dpp.json");
    std::fs::write(&dp, &denv).unwrap();
    let opts = VerifyOptions {
        kind: Kind::Decision,
        frame_paths: vec![fp],
        frame_context_paths: vec![],
        parent_paths: vec![],
        decision_path_for_approval: None,
        artifacts_dir: Some(fx.artifacts.clone()),
        transparency_log: None,
    };
    let rep = verify_file(&dp, &opts).unwrap();
    assert!(rep.valid, "{:?}", rep.errors);
    let counts = rep.counts.unwrap();
    assert_eq!(
        (
            counts.candidates,
            counts.selected,
            counts.rejected,
            counts.unresolved
        ),
        (3, 1, 1, 1)
    );
    assert!(rep.warnings.iter().any(|w| w.code == "unresolved"));
    assert_eq!(rep.decision_hash.unwrap(), dh);
}

#[test]
fn decision_incomplete_accounting_refused() {
    let fx = setup();
    let fkey = test_key(11);
    let dkey = test_key(12);
    let (fenv, fh) = build_frame(
        &fkey,
        &fx.policy,
        &[],
        &[fx.p1.clone(), fx.p2.clone()],
        "system",
        1760000000,
    )
    .unwrap();
    let fp = fx.dir.path().join("frame.dpp.json");
    std::fs::write(&fp, &fenv).unwrap();
    let cands = frame_candidates_of(&fp).unwrap();
    // p2 covered nowhere -> must fail.
    assert!(build_decision(&dkey, &fh, &cands, &fx.p1, &[], &[], &[], "ai").is_err());
}

#[test]
fn approval_roundtrip() {
    let fx = setup();
    let fkey = test_key(11);
    let dkey = test_key(12);
    let akey = test_key(13);
    let (fenv, fh) = build_frame(
        &fkey,
        &fx.policy,
        &[],
        &[fx.p1.clone(), fx.p2.clone()],
        "system",
        1760000000,
    )
    .unwrap();
    let fp = fx.dir.path().join("frame.dpp.json");
    std::fs::write(&fp, &fenv).unwrap();
    let cands = frame_candidates_of(&fp).unwrap();
    let (denv, dh) = build_decision(
        &dkey,
        &fh,
        &cands,
        &fx.p1,
        &[dpp::sign::RejectionInput {
            candidate_path: fx.p2.clone(),
            reason: "nope".into(),
            evidence_paths: vec![],
        }],
        &[],
        &[],
        "ai",
    )
    .unwrap();
    let dp = fx.dir.path().join("decision.dpp.json");
    std::fs::write(&dp, &denv).unwrap();
    let aenv = build_approval(&akey, &dh, "approved", Some("lgtm"), "human", 1760000001).unwrap();
    let ap = fx.dir.path().join("approval.dpp.json");
    std::fs::write(&ap, &aenv).unwrap();
    let opts = VerifyOptions {
        kind: Kind::Approval,
        frame_paths: vec![fp],
        frame_context_paths: vec![],
        parent_paths: vec![],
        decision_path_for_approval: Some(dp),
        artifacts_dir: Some(fx.artifacts.clone()),
        transparency_log: None,
    };
    let rep = verify_file(&ap, &opts).unwrap();
    assert!(rep.valid, "{:?}", rep.errors);
    assert!(build_approval(&akey, &dh, "maybe", None, "human", 0).is_err());
}

// --- reject-scope grammar ---

fn args(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

#[test]
fn grammar_valid_scope_parses() {
    let r = parse_sign_args(&args(&[
        "--frame",
        "f.json",
        "--select",
        "P1",
        "--reject",
        "P2",
        "--reason",
        "bad",
        "--evidence",
        "e.txt",
        "--unresolved",
        "P3",
        "--note",
        "later",
        "--key",
        "k",
        "--output",
        "o",
    ]))
    .unwrap();
    assert_eq!(r.rejections.len(), 1);
    assert_eq!(r.rejections[0].evidence_paths.len(), 1);
    assert_eq!(r.unresolved.len(), 1);
}

#[test]
fn grammar_dangling_reason_fails() {
    assert!(parse_sign_args(&args(&[
        "--frame", "f.json", "--select", "P1", "--reason", "x", "--key", "k", "--output", "o",
    ]))
    .is_err());
}

#[test]
fn grammar_dangling_evidence_fails() {
    assert!(parse_sign_args(&args(&[
        "--frame",
        "f.json",
        "--select",
        "P1",
        "--evidence",
        "e",
        "--key",
        "k",
        "--output",
        "o",
    ]))
    .is_err());
}

#[test]
fn grammar_missing_reason_fails() {
    assert!(parse_sign_args(&args(&[
        "--frame", "f.json", "--select", "P1", "--reject", "P2", "--key", "k", "--output", "o",
    ]))
    .is_err());
}

#[test]
fn grammar_evidence_before_reason_fails() {
    assert!(parse_sign_args(&args(&[
        "--frame",
        "f.json",
        "--select",
        "P1",
        "--reject",
        "P2",
        "--evidence",
        "e",
        "--reason",
        "r",
        "--key",
        "k",
        "--output",
        "o",
    ]))
    .is_err());
}

#[test]
fn grammar_double_reason_fails() {
    assert!(parse_sign_args(&args(&[
        "--frame", "f.json", "--select", "P1", "--reject", "P2", "--reason", "a", "--reason", "b",
        "--key", "k", "--output", "o",
    ]))
    .is_err());
}

#[test]
fn grammar_dangling_note_fails() {
    assert!(parse_sign_args(&args(&[
        "--frame", "f.json", "--select", "P1", "--note", "n", "--key", "k", "--output", "o",
    ]))
    .is_err());
}

#[test]
fn parent_hashes_sorted_dedup_deterministic() {
    // Same parents in different order must sort identically via build path.
    let fx = setup();
    let fkey = test_key(21);
    let dkey = test_key(22);
    let (fenv, fh) = build_frame(
        &fkey,
        &fx.policy,
        &[],
        std::slice::from_ref(&fx.p1),
        "system",
        1,
    )
    .unwrap();
    let fp = fx.dir.path().join("f.json");
    std::fs::write(&fp, &fenv).unwrap();
    let cands: HashSet<String> = frame_candidates_of(&fp).unwrap();
    let (e1, h1) = build_decision(
        &dkey,
        &fh,
        &cands,
        &fx.p1,
        &[],
        &[],
        &[
            "sha256:".to_string() + &"ab".repeat(32),
            "sha256:".to_string() + &"aa".repeat(32),
        ],
        "ai",
    )
    .unwrap();
    let (e2, h2) = build_decision(
        &dkey,
        &fh,
        &cands,
        &fx.p1,
        &[],
        &[],
        &[
            "sha256:".to_string() + &"aa".repeat(32),
            "sha256:".to_string() + &"ab".repeat(32),
        ],
        "ai",
    )
    .unwrap();
    assert_eq!(h1, h2);
    assert_eq!(e1, e2);
}
