//! Phase 3 acceptance: multi-agent D1..D4 graph (+ programmatic
//! evaluations on D2) verifies end to end, and rebuilt envelopes reproduce
//! the committed golden files byte-for-byte. (PLAN §15 Phase 3.)

use dpp::errors::Kind;
use dpp::sign::{
    build_approval, build_decision, build_decision_parts, build_frame, frame_candidates_of,
    DecisionParts, EvaluationInput, ExecutionContextInput, RejectionInput, UnresolvedInput,
};
use dpp::verify::{verify_file, VerifyOptions};
use ed25519_dalek::SigningKey;
use std::path::{Path, PathBuf};

const GOLDEN: &str = "fixtures/multi-agent";
const SRC: &str = "examples/patch-selection";

fn key(byte: u8) -> SigningKey {
    SigningKey::from_bytes(&[byte; 32])
}

fn rej(candidate: &Path, reason: &str, evidence: Vec<PathBuf>) -> RejectionInput {
    RejectionInput {
        candidate_path: candidate.to_path_buf(),
        reason: reason.to_string(),
        evidence_paths: evidence,
    }
}

fn unr(candidate: &Path, note: &str) -> UnresolvedInput {
    UnresolvedInput {
        candidate_path: candidate.to_path_buf(),
        note: Some(note.to_string()),
    }
}

struct Chain {
    _dir: tempfile::TempDir, // kept alive for the tempdir lifetime
    art: PathBuf,
    frame: PathBuf,
    d1: PathBuf,
    d2: PathBuf,
    d3: PathBuf,
    d4: PathBuf,
    approval: PathBuf,
}

/// Rebuild the exact demo chain from PLAN §18 with fixed keys/timestamps.
fn build_chain() -> Chain {
    let dir = tempfile::tempdir().unwrap();
    let art = dir.path().join("art");
    std::fs::create_dir(&art).unwrap();
    for f in [
        "policy.md",
        "P1.diff",
        "P2.diff",
        "P3.diff",
        "test_log.txt",
        "scan.json",
        "test_report.txt",
    ] {
        std::fs::copy(Path::new(SRC).join(f), art.join(f)).unwrap();
    }
    let a = |n: &str| art.join(n);

    let (fenv, fh) = build_frame(
        &key(0x11),
        &a("policy.md"),
        &[],
        &[a("P1.diff"), a("P2.diff"), a("P3.diff")],
        "system",
        1760000000,
    )
    .unwrap();
    let frame = dir.path().join("frame.dpp.json");
    std::fs::write(&frame, &fenv).unwrap();
    let cands = frame_candidates_of(&frame).unwrap();

    let (e1, h1) = build_decision(
        &key(0x22),
        &fh,
        &cands,
        &a("P1.diff"),
        &[rej(
            &a("P2.diff"),
            "Out of scope for INC-4417; queue rewrite not required.",
            vec![],
        )],
        &[unr(
            &a("P3.diff"),
            "Vendor bundle deferred to security review.",
        )],
        &[],
        "ai",
    )
    .unwrap();
    let d1 = dir.path().join("d1.dpp.json");
    std::fs::write(&d1, &e1).unwrap();

    let (e2, h2) = build_decision_parts(
        &key(0x33),
        &fh,
        &cands,
        &a("P1.diff"),
        &DecisionParts {
            rejections: vec![rej(
                &a("P2.diff"),
                "Regression T2 failed: ABA race on ring wrap.",
                vec![a("test_log.txt")],
            )],
            unresolved: vec![unr(&a("P3.diff"), "License posture out of test scope.")],
            evaluations: vec![EvaluationInput {
                candidate_path: a("P1.diff"),
                operation: "test_suite".to_string(),
                result_path: a("test_report.txt"),
            }],
            execution_context: None,
            parent_hashes: vec![],
            actor_type: "ai".to_string(),
        },
    )
    .unwrap();
    let d2 = dir.path().join("d2.dpp.json");
    std::fs::write(&d2, &e2).unwrap();

    let (e3, h3) = build_decision(
        &key(0x44),
        &fh,
        &cands,
        &a("P1.diff"),
        &[rej(
            &a("P3.diff"),
            "Vendor bundle contains unapproved copyleft payload.",
            vec![a("scan.json")],
        )],
        &[unr(
            &a("P2.diff"),
            "Queue rewrite risk accepted pending test outcome.",
        )],
        &[],
        "ai",
    )
    .unwrap();
    let d3 = dir.path().join("d3.dpp.json");
    std::fs::write(&d3, &e3).unwrap();

    let mut parents = vec![h1, h2, h3];
    parents.sort();
    let (e4, h4) = build_decision(
        &key(0x55),
        &fh,
        &cands,
        &a("P1.diff"),
        &[
            rej(
                &a("P2.diff"),
                "Rejected per test agent: regression T2 failed.",
                vec![a("test_log.txt")],
            ),
            rej(
                &a("P3.diff"),
                "Rejected per security agent: unapproved copyleft payload.",
                vec![a("scan.json")],
            ),
        ],
        &[],
        &parents,
        "ai",
    )
    .unwrap();
    let d4 = dir.path().join("d4.dpp.json");
    std::fs::write(&d4, &e4).unwrap();

    let aenv = build_approval(
        &key(0x66),
        &h4,
        "approved",
        Some("Reviewed orchestrated outcome."),
        "human",
        1760000100,
    )
    .unwrap();
    let approval = dir.path().join("approval.dpp.json");
    std::fs::write(&approval, &aenv).unwrap();

    Chain {
        _dir: dir,
        art,
        frame,
        d1,
        d2,
        d3,
        d4,
        approval,
    }
}

fn d4_opts(c: &Chain) -> VerifyOptions {
    VerifyOptions {
        kind: Kind::Decision,
        frame_paths: vec![c.frame.clone()],
        frame_context_paths: vec![],
        parent_paths: vec![c.d1.clone(), c.d2.clone(), c.d3.clone()],
        decision_path_for_approval: None,
        artifacts_dir: Some(c.art.clone()),
        transparency_log: None,
    }
}

#[test]
fn orchestrated_graph_verifies_with_evaluations() {
    let c = build_chain();
    // D2 carries a programmatic evaluation; result artifact must verify.
    let rep2 = verify_file(
        &c.d2,
        &VerifyOptions {
            kind: Kind::Decision,
            frame_paths: vec![c.frame.clone()],
            frame_context_paths: vec![],
            parent_paths: vec![],
            decision_path_for_approval: None,
            artifacts_dir: Some(c.art.clone()),
            transparency_log: None,
        },
    )
    .unwrap();
    assert!(rep2.valid, "{:?}", rep2.errors);
    assert!(rep2.artifacts_verified);

    let rep = verify_file(&c.d4, &d4_opts(&c)).unwrap();
    assert!(rep.valid, "{:?}", rep.errors);
    assert!(rep.warnings.is_empty(), "{:?}", rep.warnings);
    let counts = rep.counts.unwrap();
    assert_eq!(
        (
            counts.candidates,
            counts.selected,
            counts.rejected,
            counts.unresolved
        ),
        (3, 1, 2, 0)
    );

    let rep_a = verify_file(
        &c.approval,
        &VerifyOptions {
            kind: Kind::Approval,
            frame_paths: vec![c.frame.clone()],
            frame_context_paths: vec![],
            parent_paths: vec![c.d1.clone(), c.d2.clone(), c.d3.clone()],
            decision_path_for_approval: Some(c.d4.clone()),
            artifacts_dir: Some(c.art.clone()),
            transparency_log: None,
        },
    )
    .unwrap();
    assert!(rep_a.valid, "{:?}", rep_a.errors);
}

#[test]
fn rebuilt_envelopes_reproduce_goldens() {
    let c = build_chain();
    for (fresh, golden) in [
        (&c.frame, "frame.dpp.json"),
        (&c.d1, "d1.dpp.json"),
        (&c.d2, "d2.dpp.json"),
        (&c.d3, "d3.dpp.json"),
        (&c.d4, "d4.dpp.json"),
        (&c.approval, "approval.dpp.json"),
    ] {
        let a = std::fs::read(fresh).unwrap();
        let b = std::fs::read(Path::new(GOLDEN).join(golden)).unwrap();
        assert_eq!(a, b, "golden mismatch: {golden}");
    }
    let _ = ExecutionContextInput::default;
}

#[test]
fn golden_d4_verifies_against_golden_artifacts() {
    // Golden dir mixes envelopes + artifacts; copy just the artifacts aside.
    let dir = tempfile::tempdir().unwrap();
    for f in [
        "policy.md",
        "P1.diff",
        "P2.diff",
        "P3.diff",
        "test_log.txt",
        "scan.json",
        "test_report.txt",
    ] {
        std::fs::copy(Path::new(GOLDEN).join(f), dir.path().join(f)).unwrap();
    }
    let g = |n: &str| Path::new(GOLDEN).join(n);
    let rep = verify_file(
        &g("d4.dpp.json"),
        &VerifyOptions {
            kind: Kind::Decision,
            frame_paths: vec![g("frame.dpp.json")],
            frame_context_paths: vec![],
            parent_paths: vec![g("d1.dpp.json"), g("d2.dpp.json"), g("d3.dpp.json")],
            decision_path_for_approval: None,
            artifacts_dir: Some(dir.path().to_path_buf()),
            transparency_log: None,
        },
    )
    .unwrap();
    assert!(rep.valid, "{:?}", rep.errors);
    assert!(rep.warnings.is_empty(), "{:?}", rep.warnings);
}
