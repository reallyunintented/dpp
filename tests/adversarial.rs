//! Adversarial suite: every normative failure and invariance case in
//! SPEC §35 plus reference-profile clarification cases (PLAN §16).
//!
//! Helpers: `tamper` mutates the decoded payload WITHOUT re-signing (hits
//! signature/canonicality/binding); `resign_*` re-signs a mutated predicate
//! (hits the semantic layer).

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use dpp::errors::{Kind, VerifyError};
use dpp::sign::{
    build_approval, build_decision, build_decision_parts, build_frame, did_for_signing_key,
    frame_candidates_of, sign_statement_bytes, DecisionParts, EvaluationInput, RejectionInput,
    UnresolvedInput,
};
use dpp::verify::{verify_file, Report, VerifyOptions};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

fn key(b: u8) -> SigningKey {
    SigningKey::from_bytes(&[b; 32])
}

struct Kit {
    dir: tempfile::TempDir,
    art: PathBuf,
    digests: std::collections::HashMap<&'static str, String>,
    frame: PathBuf,
    fh: String,
    dec: PathBuf,
    appr: PathBuf,
}

fn digest_of(data: &[u8]) -> String {
    format!("sha256:{}", dpp::crypto::sha256_bytes(data))
}

/// Baseline: frame {P1,P2,P3}; decision selects P1, rejects P2 (reason +
/// test_log evidence), P3 unresolved; approval of the decision.
fn kit() -> Kit {
    let dir = tempfile::tempdir().unwrap();
    let art = dir.path().join("art");
    std::fs::create_dir(&art).unwrap();
    let files: &[(&str, &[u8])] = &[
        ("policy.md", b"policy v1"),
        ("P1.diff", b"patch one"),
        ("P2.diff", b"patch two"),
        ("P3.diff", b"patch three"),
        ("test_log.txt", b"T2 failed on P2"),
        ("scan.json", b"{\"verdict\":\"blocked\"}"),
        ("test_report.txt", b"2 pass 1 fail"),
    ];
    let mut digests = std::collections::HashMap::new();
    for (n, c) in files {
        std::fs::write(art.join(n), c).unwrap();
        digests.insert(*n, digest_of(c));
    }
    let a = |n: &str| art.join(n);
    let (fenv, fh) = build_frame(
        &key(0xA1),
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
    let (denv, dh) = build_decision(
        &key(0xA2),
        &fh,
        &cands,
        &a("P1.diff"),
        &[RejectionInput {
            candidate_path: a("P2.diff"),
            reason: "T2 failed".to_string(),
            evidence_paths: vec![a("test_log.txt")],
        }],
        &[UnresolvedInput {
            candidate_path: a("P3.diff"),
            note: Some("later".to_string()),
        }],
        &[],
        "ai",
    )
    .unwrap();
    let dec = dir.path().join("decision.dpp.json");
    std::fs::write(&dec, &denv).unwrap();
    let aenv =
        build_approval(&key(0xA3), &dh, "approved", Some("ok"), "human", 1760000001).unwrap();
    let appr = dir.path().join("approval.dpp.json");
    std::fs::write(&appr, &aenv).unwrap();
    Kit {
        dir,
        art,
        digests,
        frame,
        fh,
        dec,
        appr,
    }
}

fn stmt_of(path: &Path) -> Value {
    let raw = std::fs::read(path).unwrap();
    let env: Value = serde_json::from_slice(&raw).unwrap();
    let payload = env["payload"].as_str().unwrap();
    let bytes = B64.decode(payload).unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

/// Mutate the decoded payload WITHOUT re-signing; keep signatures.
fn tamper(path: &Path, out: &Path, f: impl Fn(&mut Value)) {
    let raw = std::fs::read(path).unwrap();
    let mut env: Value = serde_json::from_slice(&raw).unwrap();
    let payload = env["payload"].as_str().unwrap().to_string();
    let mut stmt: Value = serde_json::from_slice(&B64.decode(&payload).unwrap()).unwrap();
    f(&mut stmt);
    env["payload"] = json!(B64.encode(serde_json::to_vec(&stmt).unwrap()));
    std::fs::write(out, serde_json::to_vec(&env).unwrap()).unwrap();
}

/// Sign an arbitrary predicate (for crafting semantic-layer violations).
fn sign_pred(pred_type: &str, pred: &Value, k: &SigningKey) -> (Vec<u8>, String) {
    let (h, subject) = if pred_type == dpp::frame::PREDICATE_TYPE {
        let h = dpp::frame::frame_hash(pred).unwrap();
        (
            h.clone(),
            dpp::projection::expected_frame_subject(&h).unwrap(),
        )
    } else if pred_type == dpp::decision::PREDICATE_TYPE {
        let h = dpp::decision::decision_hash(pred).unwrap();
        (
            h.clone(),
            dpp::projection::expected_decision_subject(&h).unwrap(),
        )
    } else {
        let h = pred["decision_hash"].as_str().unwrap().to_string();
        (
            h.clone(),
            dpp::projection::expected_decision_subject(&h).unwrap(),
        )
    };
    let did = did_for_signing_key(k);
    let stmt = json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": subject,
        "predicateType": pred_type,
        "predicate": pred,
    });
    (sign_statement_bytes(&stmt, k, &did).unwrap(), h)
}

fn dec_opts(k: &Kit, parents: Vec<PathBuf>, art: Option<PathBuf>) -> VerifyOptions {
    VerifyOptions {
        kind: Kind::Decision,
        frame_paths: vec![k.frame.clone()],
        frame_context_paths: vec![],
        parent_paths: parents,
        decision_path_for_approval: None,
        artifacts_dir: art,
        transparency_log: None,
    }
}

fn appr_opts(k: &Kit, dec: PathBuf) -> VerifyOptions {
    VerifyOptions {
        kind: Kind::Approval,
        frame_paths: vec![k.frame.clone()],
        frame_context_paths: vec![],
        parent_paths: vec![],
        decision_path_for_approval: Some(dec),
        artifacts_dir: Some(k.art.clone()),
        transparency_log: None,
    }
}

fn invalid(r: Result<Report, VerifyError>) -> bool {
    match r {
        Ok(rep) => !rep.valid,
        Err(_) => true,
    }
}

fn valid(r: Result<Report, VerifyError>) -> Report {
    let rep = r.expect("expected Ok report");
    assert!(rep.valid, "expected valid, got errors: {:?}", rep.errors);
    rep
}

fn d(n: &Kit, name: &str) -> String {
    n.digests[name].clone()
}

// ---------------------------------------------------------------- integrity

#[test]
fn t01_modify_selected() {
    let k = kit();
    let out = k.dir.path().join("t.dpp.json");
    let p2 = d(&k, "P2.diff");
    tamper(&k.dec, &out, |s| {
        s["predicate"]["outcome"]["selected"] = json!(p2)
    });
    assert!(invalid(verify_file(
        &out,
        &dec_opts(&k, vec![], Some(k.art.clone()))
    )));
}

#[test]
fn t02_remove_rejection() {
    let k = kit();
    let out = k.dir.path().join("t.dpp.json");
    tamper(&k.dec, &out, |s| {
        s["predicate"].as_object_mut().unwrap().remove("rejections");
    });
    assert!(invalid(verify_file(
        &out,
        &dec_opts(&k, vec![], Some(k.art.clone()))
    )));
}

#[test]
fn t03_modify_reason() {
    let k = kit();
    let out = k.dir.path().join("t.dpp.json");
    tamper(&k.dec, &out, |s| {
        s["predicate"]["rejections"][0]["reason"] = json!("changed")
    });
    assert!(invalid(verify_file(
        &out,
        &dec_opts(&k, vec![], Some(k.art.clone()))
    )));
}

#[test]
fn t04_modify_timestamp() {
    let k = kit();
    let out = k.dir.path().join("t.dpp.json");
    tamper(&k.frame, &out, |s| s["predicate"]["timestamp"] = json!(1));
    let opts = VerifyOptions {
        kind: Kind::Frame,
        ..dec_opts(&k, vec![], None)
    };
    assert!(invalid(verify_file(&out, &opts)));
}

#[test]
fn t05_modify_actor() {
    let k = kit();
    let out = k.dir.path().join("t.dpp.json");
    let other = did_for_signing_key(&key(0xFF));
    tamper(&k.dec, &out, |s| {
        s["predicate"]["decision_actor"]["id"] = json!(other)
    });
    assert!(invalid(verify_file(
        &out,
        &dec_opts(&k, vec![], Some(k.art.clone()))
    )));
}

#[test]
fn t06_modify_exec_ctx() {
    let k = kit();
    let out = k.dir.path().join("t.dpp.json");
    tamper(&k.dec, &out, |s| {
        s["predicate"]["execution_context"] = json!({"model_id": "x"});
    });
    assert!(invalid(verify_file(
        &out,
        &dec_opts(&k, vec![], Some(k.art.clone()))
    )));
}

#[test]
fn t07_modify_frame_hash() {
    let k = kit();
    let out = k.dir.path().join("t.dpp.json");
    tamper(&k.dec, &out, |s| {
        s["predicate"]["frame_hash"] = json!("sha256:".to_string() + &"00".repeat(32));
    });
    assert!(invalid(verify_file(
        &out,
        &dec_opts(&k, vec![], Some(k.art.clone()))
    )));
}

#[test]
fn t08_modify_parent_hash() {
    let k = kit();
    // Parented decision: child on same frame, root references it.
    let cands = frame_candidates_of(&k.frame).unwrap();
    let a = |n: &str| k.art.join(n);
    let (cenv, ch) = build_decision(
        &key(0xB1),
        &k.fh,
        &cands,
        &a("P1.diff"),
        &[RejectionInput {
            candidate_path: a("P2.diff"),
            reason: "r".into(),
            evidence_paths: vec![],
        }],
        &[UnresolvedInput {
            candidate_path: a("P3.diff"),
            note: None,
        }],
        &[],
        "ai",
    )
    .unwrap();
    let child = k.dir.path().join("child.dpp.json");
    std::fs::write(&child, &cenv).unwrap();
    let (renv, _) = build_decision(
        &key(0xB2),
        &k.fh,
        &cands,
        &a("P1.diff"),
        &[RejectionInput {
            candidate_path: a("P2.diff"),
            reason: "r".into(),
            evidence_paths: vec![],
        }],
        &[UnresolvedInput {
            candidate_path: a("P3.diff"),
            note: None,
        }],
        &[ch],
        "ai",
    )
    .unwrap();
    let root = k.dir.path().join("root.dpp.json");
    std::fs::write(&root, &renv).unwrap();
    let out = k.dir.path().join("t.dpp.json");
    tamper(&root, &out, |s| {
        s["predicate"]["parent_decisions"][0] = json!("sha256:".to_string() + &"ff".repeat(32));
    });
    assert!(invalid(verify_file(
        &out,
        &dec_opts(&k, vec![child], Some(k.art.clone()))
    )));
}

// --------------------------------------------------------------------- frame

#[test]
fn t09_add_candidate_after_signing() {
    let k = kit();
    let a = |n: &str| k.art.join(n);
    let (fenv, _) = build_frame(
        &key(0xA1),
        &a("policy.md"),
        &[],
        &[a("P1.diff"), a("P2.diff"), a("P3.diff"), a("test_log.txt")],
        "system",
        1760000000,
    )
    .unwrap();
    let f2 = k.dir.path().join("f2.dpp.json");
    std::fs::write(&f2, &fenv).unwrap();
    let opts = VerifyOptions {
        kind: Kind::Decision,
        frame_paths: vec![f2],
        ..dec_opts(&k, vec![], Some(k.art.clone()))
    };
    assert!(invalid(verify_file(&k.dec, &opts)));
}

#[test]
fn t10_remove_candidate_after_signing() {
    let k = kit();
    let a = |n: &str| k.art.join(n);
    let (fenv, _) = build_frame(
        &key(0xA1),
        &a("policy.md"),
        &[],
        &[a("P1.diff"), a("P2.diff")],
        "system",
        1760000000,
    )
    .unwrap();
    let f2 = k.dir.path().join("f2.dpp.json");
    std::fs::write(&f2, &fenv).unwrap();
    let opts = VerifyOptions {
        kind: Kind::Decision,
        frame_paths: vec![f2],
        ..dec_opts(&k, vec![], Some(k.art.clone()))
    };
    assert!(invalid(verify_file(&k.dec, &opts)));
}

fn resign_decision(k: &Kit, pred: Value) -> PathBuf {
    let (env, _) = sign_pred(dpp::decision::PREDICATE_TYPE, &pred, &key(0xA2));
    let p = k.dir.path().join("r.dpp.json");
    std::fs::write(&p, &env).unwrap();
    p
}

#[test]
fn t11_select_out_of_frame() {
    let k = kit();
    let pred = json!({
        "frame_hash": k.fh,
        "decision_actor": {"id": did_for_signing_key(&key(0xA2)), "type": "ai"},
        "outcome": {"selected": "sha256:".to_string() + &"ab".repeat(32)},
        "rejections": [
            {"candidate": d(&k, "P1.diff"), "reason": "r", "supporting_evidence": []},
            {"candidate": d(&k, "P2.diff"), "reason": "r", "supporting_evidence": []},
            {"candidate": d(&k, "P3.diff"), "reason": "r", "supporting_evidence": []},
        ],
    });
    let p = resign_decision(&k, pred);
    assert!(invalid(verify_file(
        &p,
        &dec_opts(&k, vec![], Some(k.art.clone()))
    )));
}

#[test]
fn t12_reject_out_of_frame() {
    let k = kit();
    let pred = json!({
        "frame_hash": k.fh,
        "decision_actor": {"id": did_for_signing_key(&key(0xA2)), "type": "ai"},
        "outcome": {"selected": d(&k, "P1.diff")},
        "rejections": [
            {"candidate": "sha256:".to_string() + &"ab".repeat(32), "reason": "r", "supporting_evidence": []},
            {"candidate": d(&k, "P2.diff"), "reason": "r", "supporting_evidence": []},
            {"candidate": d(&k, "P3.diff"), "reason": "r", "supporting_evidence": []},
        ],
    });
    let p = resign_decision(&k, pred);
    assert!(invalid(verify_file(
        &p,
        &dec_opts(&k, vec![], Some(k.art.clone()))
    )));
}

#[test]
fn t13_evaluate_out_of_frame() {
    let k = kit();
    let pred = json!({
        "frame_hash": k.fh,
        "decision_actor": {"id": did_for_signing_key(&key(0xA2)), "type": "ai"},
        "outcome": {"selected": d(&k, "P1.diff")},
        "rejections": [
            {"candidate": d(&k, "P2.diff"), "reason": "r", "supporting_evidence": []},
        ],
        "unresolved": [{"candidate": d(&k, "P3.diff")}],
        "evaluations": [
            {"candidate": "sha256:".to_string() + &"ab".repeat(32), "operation": "op", "result": d(&k, "test_report.txt")},
        ],
    });
    let p = resign_decision(&k, pred);
    assert!(invalid(verify_file(
        &p,
        &dec_opts(&k, vec![], Some(k.art.clone()))
    )));
}

// ---------------------------------------------------------------- accounting

fn actor_a2() -> Value {
    json!({"id": did_for_signing_key(&key(0xA2)), "type": "ai"})
}

#[test]
fn t14_candidate_absent_from_all_buckets() {
    let k = kit();
    let pred = json!({
        "frame_hash": k.fh,
        "decision_actor": actor_a2(),
        "outcome": {"selected": d(&k, "P1.diff")},
        "rejections": [{"candidate": d(&k, "P2.diff"), "reason": "r", "supporting_evidence": []}],
    });
    let p = resign_decision(&k, pred);
    assert!(invalid(verify_file(
        &p,
        &dec_opts(&k, vec![], Some(k.art.clone()))
    )));
}

#[test]
fn t15_rejected_plus_unresolved() {
    let k = kit();
    let pred = json!({
        "frame_hash": k.fh,
        "decision_actor": actor_a2(),
        "outcome": {"selected": d(&k, "P1.diff")},
        "rejections": [{"candidate": d(&k, "P2.diff"), "reason": "r", "supporting_evidence": []}],
        "unresolved": [{"candidate": d(&k, "P2.diff")}, {"candidate": d(&k, "P3.diff")}],
    });
    let p = resign_decision(&k, pred);
    assert!(invalid(verify_file(
        &p,
        &dec_opts(&k, vec![], Some(k.art.clone()))
    )));
}

#[test]
fn t16_selected_plus_rejected() {
    let k = kit();
    let pred = json!({
        "frame_hash": k.fh,
        "decision_actor": actor_a2(),
        "outcome": {"selected": d(&k, "P1.diff")},
        "rejections": [{"candidate": d(&k, "P1.diff"), "reason": "r", "supporting_evidence": []}],
        "unresolved": [{"candidate": d(&k, "P2.diff")}, {"candidate": d(&k, "P3.diff")}],
    });
    let p = resign_decision(&k, pred);
    assert!(invalid(verify_file(
        &p,
        &dec_opts(&k, vec![], Some(k.art.clone()))
    )));
}

#[test]
fn t17_selected_plus_unresolved() {
    let k = kit();
    let pred = json!({
        "frame_hash": k.fh,
        "decision_actor": actor_a2(),
        "outcome": {"selected": d(&k, "P1.diff")},
        "unresolved": [
            {"candidate": d(&k, "P1.diff")},
            {"candidate": d(&k, "P2.diff")},
            {"candidate": d(&k, "P3.diff")},
        ],
    });
    let p = resign_decision(&k, pred);
    assert!(invalid(verify_file(
        &p,
        &dec_opts(&k, vec![], Some(k.art.clone()))
    )));
}

#[test]
fn t18_selected_plus_all_rest_unresolved_passes_with_warning() {
    let k = kit();
    let pred = json!({
        "frame_hash": k.fh,
        "decision_actor": actor_a2(),
        "outcome": {"selected": d(&k, "P1.diff")},
        "unresolved": [{"candidate": d(&k, "P2.diff")}, {"candidate": d(&k, "P3.diff")}],
    });
    let p = resign_decision(&k, pred);
    let rep = valid(verify_file(&p, &dec_opts(&k, vec![], Some(k.art.clone()))));
    assert!(rep.warnings.iter().any(|w| w.code == "unresolved"));
}

#[test]
fn t18a_duplicate_within_rejected() {
    let k = kit();
    let pred = json!({
        "frame_hash": k.fh,
        "decision_actor": actor_a2(),
        "outcome": {"selected": d(&k, "P1.diff")},
        "rejections": [
            {"candidate": d(&k, "P2.diff"), "reason": "a", "supporting_evidence": []},
            {"candidate": d(&k, "P2.diff"), "reason": "b", "supporting_evidence": []},
        ],
        "unresolved": [{"candidate": d(&k, "P3.diff")}],
    });
    let p = resign_decision(&k, pred);
    assert!(invalid(verify_file(
        &p,
        &dec_opts(&k, vec![], Some(k.art.clone()))
    )));
}

#[test]
fn t18b_duplicate_within_unresolved() {
    let k = kit();
    let pred = json!({
        "frame_hash": k.fh,
        "decision_actor": actor_a2(),
        "outcome": {"selected": d(&k, "P1.diff")},
        "rejections": [{"candidate": d(&k, "P2.diff"), "reason": "r", "supporting_evidence": []}],
        "unresolved": [{"candidate": d(&k, "P3.diff")}, {"candidate": d(&k, "P3.diff")}],
    });
    let p = resign_decision(&k, pred);
    assert!(invalid(verify_file(
        &p,
        &dec_opts(&k, vec![], Some(k.art.clone()))
    )));
}

#[test]
fn t18c_evaluations_do_not_satisfy_accounting() {
    let k = kit();
    let pred = json!({
        "frame_hash": k.fh,
        "decision_actor": actor_a2(),
        "outcome": {"selected": d(&k, "P1.diff")},
        "rejections": [{"candidate": d(&k, "P2.diff"), "reason": "r", "supporting_evidence": []}],
        "evaluations": [
            {"candidate": d(&k, "P3.diff"), "operation": "op", "result": d(&k, "test_report.txt")},
        ],
    });
    let p = resign_decision(&k, pred);
    assert!(invalid(verify_file(
        &p,
        &dec_opts(&k, vec![], Some(k.art.clone()))
    )));
}

// ------------------------------------------------------------------ evidence

#[test]
fn t19_replaced_evidence_bytes() {
    let k = kit();
    std::fs::write(k.art.join("test_log.txt"), b"TAMPERED").unwrap();
    assert!(invalid(verify_file(
        &k.dec,
        &dec_opts(&k, vec![], Some(k.art.clone()))
    )));
}

#[test]
fn t20_same_filename_different_bytes() {
    let k = kit();
    let art2 = k.dir.path().join("art2");
    std::fs::create_dir(&art2).unwrap();
    for n in [
        "policy.md",
        "P1.diff",
        "P2.diff",
        "P3.diff",
        "test_log.txt",
        "scan.json",
        "test_report.txt",
    ] {
        let src = std::fs::read(k.art.join(n)).unwrap();
        std::fs::write(art2.join(n), &src).unwrap();
    }
    std::fs::write(art2.join("test_log.txt"), b"same name, different bytes").unwrap();
    assert!(invalid(verify_file(
        &k.dec,
        &dec_opts(&k, vec![], Some(art2))
    )));
}

#[test]
fn t21_missing_evidence_artifact() {
    let k = kit();
    std::fs::remove_file(k.art.join("test_log.txt")).unwrap();
    assert!(invalid(verify_file(
        &k.dec,
        &dec_opts(&k, vec![], Some(k.art.clone()))
    )));
}

// ------------------------------------------------------- canonicalization

#[test]
fn t22_duplicate_property() {
    let k = kit();
    let raw = std::fs::read(&k.dec).unwrap();
    let mut env: Value = serde_json::from_slice(&raw).unwrap();
    let payload = env["payload"].as_str().unwrap().to_string();
    let mut text = String::from_utf8(B64.decode(&payload).unwrap()).unwrap();
    text.pop();
    text.push_str(r#","_type":"https://in-toto.io/Statement/v1"}"#);
    env["payload"] = json!(B64.encode(text.as_bytes()));
    let out = k.dir.path().join("t.dpp.json");
    std::fs::write(&out, serde_json::to_vec(&env).unwrap()).unwrap();
    assert!(invalid(verify_file(&out, &dec_opts(&k, vec![], None))));
}

#[test]
fn t23_noncanonical_statement_bytes() {
    let k = kit();
    let stmt = stmt_of(&k.dec);
    // Pretty-printed JSON is valid JSON but not JCS canonical.
    let pretty = serde_json::to_string_pretty(&stmt).unwrap();
    let raw = std::fs::read(&k.dec).unwrap();
    let mut env: Value = serde_json::from_slice(&raw).unwrap();
    env["payload"] = json!(B64.encode(pretty.as_bytes()));
    let out = k.dir.path().join("t.dpp.json");
    std::fs::write(&out, serde_json::to_vec(&env).unwrap()).unwrap();
    assert!(invalid(verify_file(&out, &dec_opts(&k, vec![], None))));
}

#[test]
fn t24_28_reorder_invariance_identical_hash() {
    let k = kit();
    let a = |n: &str| k.art.join(n);
    // Reordered rejections + evidence + candidates hash identically.
    let cands = frame_candidates_of(&k.frame).unwrap();
    let mk = |rej_order: bool, ev_order: bool| {
        let mut ev = vec![a("test_log.txt"), a("scan.json")];
        if !ev_order {
            ev.reverse();
        }
        let mut rejs = vec![
            RejectionInput {
                candidate_path: a("P2.diff"),
                reason: "r2".into(),
                evidence_paths: ev,
            },
            RejectionInput {
                candidate_path: a("P3.diff"),
                reason: "r3".into(),
                evidence_paths: vec![],
            },
        ];
        if !rej_order {
            rejs.reverse();
        }
        build_decision(
            &key(0xA2),
            &k.fh,
            &cands,
            &a("P1.diff"),
            &rejs,
            &[],
            &[],
            "ai",
        )
        .unwrap()
    };
    let (e1, h1) = mk(true, true);
    let (e2, h2) = mk(false, false);
    assert_eq!(h1, h2);
    assert_eq!(e1, e2);
    // Reordered parents hash identically.
    let (p1, ph1) = build_decision(
        &key(0xA2),
        &k.fh,
        &cands,
        &a("P1.diff"),
        &[RejectionInput {
            candidate_path: a("P2.diff"),
            reason: "r".into(),
            evidence_paths: vec![],
        }],
        &[UnresolvedInput {
            candidate_path: a("P3.diff"),
            note: None,
        }],
        &[
            "sha256:".to_string() + &"aa".repeat(32),
            "sha256:".to_string() + &"bb".repeat(32),
        ],
        "ai",
    )
    .unwrap();
    let (p2, ph2) = build_decision(
        &key(0xA2),
        &k.fh,
        &cands,
        &a("P1.diff"),
        &[RejectionInput {
            candidate_path: a("P2.diff"),
            reason: "r".into(),
            evidence_paths: vec![],
        }],
        &[UnresolvedInput {
            candidate_path: a("P3.diff"),
            note: None,
        }],
        &[
            "sha256:".to_string() + &"bb".repeat(32),
            "sha256:".to_string() + &"aa".repeat(32),
        ],
        "ai",
    )
    .unwrap();
    assert_eq!(ph1, ph2);
    assert_eq!(p1, p2);
}

// ------------------------------------------------------------------- subject

#[test]
fn t31_modify_frame_subject() {
    let k = kit();
    let out = k.dir.path().join("t.dpp.json");
    tamper(&k.frame, &out, |s| s["subject"][0]["name"] = json!("nope"));
    let opts = VerifyOptions {
        kind: Kind::Frame,
        ..dec_opts(&k, vec![], None)
    };
    assert!(invalid(verify_file(&out, &opts)));
}

#[test]
fn t32_modify_decision_subject() {
    let k = kit();
    let out = k.dir.path().join("t.dpp.json");
    tamper(&k.dec, &out, |s| {
        s["subject"][0]["digest"]["sha256"] = json!("00".repeat(32));
    });
    assert!(invalid(verify_file(&out, &dec_opts(&k, vec![], None))));
}

#[test]
fn t33_modify_approval_subject() {
    let k = kit();
    let out = k.dir.path().join("t.dpp.json");
    tamper(&k.appr, &out, |s| {
        s["subject"][0]["name"] = json!("decision-frame")
    });
    assert!(invalid(verify_file(&out, &appr_opts(&k, k.dec.clone()))));
}

// ---------------------------------------------------------------------- dsse

#[test]
fn t34_modify_payload() {
    let k = kit();
    let raw = std::fs::read(&k.dec).unwrap();
    let mut env: Value = serde_json::from_slice(&raw).unwrap();
    let mut payload = env["payload"].as_str().unwrap().to_string();
    let b = payload.as_bytes().to_vec();
    let mut bytes = B64.decode(&b).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0x01;
    payload = B64.encode(&bytes);
    env["payload"] = json!(payload);
    let out = k.dir.path().join("t.dpp.json");
    std::fs::write(&out, serde_json::to_vec(&env).unwrap()).unwrap();
    assert!(invalid(verify_file(&out, &dec_opts(&k, vec![], None))));
}

#[test]
fn t35_modify_payload_type() {
    let k = kit();
    let raw = std::fs::read(&k.dec).unwrap();
    let mut env: Value = serde_json::from_slice(&raw).unwrap();
    env["payloadType"] = json!("application/json");
    let out = k.dir.path().join("t.dpp.json");
    std::fs::write(&out, serde_json::to_vec(&env).unwrap()).unwrap();
    assert!(invalid(verify_file(&out, &dec_opts(&k, vec![], None))));
}

#[test]
fn t36_forge_signature() {
    let k = kit();
    let raw = std::fs::read(&k.dec).unwrap();
    let mut env: Value = serde_json::from_slice(&raw).unwrap();
    env["signatures"][0]["sig"] = json!(B64.encode([9u8; 64]));
    let out = k.dir.path().join("t.dpp.json");
    std::fs::write(&out, serde_json::to_vec(&env).unwrap()).unwrap();
    assert!(invalid(verify_file(&out, &dec_opts(&k, vec![], None))));
}

#[test]
fn t37_actor_key_mismatch() {
    let k = kit();
    // Predicate names key B's did, but signed by key A: binding must fail.
    let mut stmt = stmt_of(&k.dec);
    stmt["predicate"]["decision_actor"]["id"] = json!(did_for_signing_key(&key(0xB9)));
    let did_b = did_for_signing_key(&key(0xB9));
    let canon = dpp::canonical::jcs_canonicalize(&stmt).unwrap();
    let msg = dpp::dsse::pae(dpp::dsse::PAYLOAD_TYPE, &canon);
    use ed25519_dalek::Signer;
    let sig = key(0xA2).sign(&msg);
    let env = dpp::dsse::encode_envelope(&canon, vec![(did_b, sig.to_bytes().to_vec())]);
    let out = k.dir.path().join("t.dpp.json");
    std::fs::write(&out, &env).unwrap();
    assert!(invalid(verify_file(&out, &dec_opts(&k, vec![], None))));
}

// ----------------------------------------------------------------- parent dag

fn parented(k: &Kit) -> (PathBuf, PathBuf, String) {
    // child + root(parented) on the same frame.
    let cands = frame_candidates_of(&k.frame).unwrap();
    let a = |n: &str| k.art.join(n);
    let mk = |kk: SigningKey, parents: &[String]| {
        build_decision(
            &kk,
            &k.fh,
            &cands,
            &a("P1.diff"),
            &[RejectionInput {
                candidate_path: a("P2.diff"),
                reason: "r".into(),
                evidence_paths: vec![],
            }],
            &[UnresolvedInput {
                candidate_path: a("P3.diff"),
                note: None,
            }],
            parents,
            "ai",
        )
        .unwrap()
    };
    let (cenv, ch) = mk(key(0xC1), &[]);
    let child = k.dir.path().join("child.dpp.json");
    std::fs::write(&child, &cenv).unwrap();
    let (renv, _) = mk(key(0xC2), std::slice::from_ref(&ch));
    let root = k.dir.path().join("root.dpp.json");
    std::fs::write(&root, &renv).unwrap();
    (child, root, ch)
}

#[test]
fn t38_referenced_parent_missing() {
    let k = kit();
    let (_, root, _) = parented(&k);
    assert!(invalid(verify_file(
        &root,
        &dec_opts(&k, vec![], Some(k.art.clone()))
    )));
}

#[test]
fn t39_transitive_parent_missing() {
    let k = kit();
    let cands = frame_candidates_of(&k.frame).unwrap();
    let a = |n: &str| k.art.join(n);
    let mk = |kk: SigningKey, parents: &[String]| {
        build_decision(
            &kk,
            &k.fh,
            &cands,
            &a("P1.diff"),
            &[RejectionInput {
                candidate_path: a("P2.diff"),
                reason: "r".into(),
                evidence_paths: vec![],
            }],
            &[UnresolvedInput {
                candidate_path: a("P3.diff"),
                note: None,
            }],
            parents,
            "ai",
        )
        .unwrap()
    };
    let (e1, h1) = mk(key(0xD1), &[]);
    let d1 = k.dir.path().join("d1.dpp.json");
    std::fs::write(&d1, &e1).unwrap();
    let (e2, h2) = mk(key(0xD2), &[h1]);
    let d2 = k.dir.path().join("d2.dpp.json");
    std::fs::write(&d2, &e2).unwrap();
    let (e4, _) = mk(key(0xD4), &[h2]);
    let d4 = k.dir.path().join("d4.dpp.json");
    std::fs::write(&d4, &e4).unwrap();
    // Supply d2 but not transitive d1.
    assert!(invalid(verify_file(
        &d4,
        &dec_opts(&k, vec![d2], Some(k.art.clone()))
    )));
}

#[test]
fn t39a_parent_frame_missing() {
    let k = kit();
    let a = |n: &str| k.art.join(n);
    // Second frame {P1} + child bound to it.
    let (fenv, fh2) = build_frame(
        &key(0xA1),
        &a("policy.md"),
        &[],
        &[a("P1.diff")],
        "system",
        5,
    )
    .unwrap();
    let f2 = k.dir.path().join("f2.dpp.json");
    std::fs::write(&f2, &fenv).unwrap();
    let c2: std::collections::HashSet<String> = [d(&k, "P1.diff")].into_iter().collect();
    let (cenv, ch) =
        build_decision(&key(0xE1), &fh2, &c2, &a("P1.diff"), &[], &[], &[], "ai").unwrap();
    let child = k.dir.path().join("child.dpp.json");
    std::fs::write(&child, &cenv).unwrap();
    // Root on frame1 references the frame2-bound child; frame2 not supplied.
    let cands = frame_candidates_of(&k.frame).unwrap();
    let (renv, _) = build_decision(
        &key(0xE2),
        &k.fh,
        &cands,
        &a("P1.diff"),
        &[RejectionInput {
            candidate_path: a("P2.diff"),
            reason: "r".into(),
            evidence_paths: vec![],
        }],
        &[UnresolvedInput {
            candidate_path: a("P3.diff"),
            note: None,
        }],
        &[ch],
        "ai",
    )
    .unwrap();
    let root = k.dir.path().join("root.dpp.json");
    std::fs::write(&root, &renv).unwrap();
    assert!(invalid(verify_file(
        &root,
        &dec_opts(&k, vec![child], Some(k.art.clone()))
    )));
}

#[test]
fn t39b_transitive_parent_frame_missing() {
    let k = kit();
    let a = |n: &str| k.art.join(n);
    let (fenv, fh2) = build_frame(
        &key(0xA1),
        &a("policy.md"),
        &[],
        &[a("P1.diff")],
        "system",
        5,
    )
    .unwrap();
    let f2 = k.dir.path().join("f2.dpp.json");
    std::fs::write(&f2, &fenv).unwrap();
    let c2: std::collections::HashSet<String> = [d(&k, "P1.diff")].into_iter().collect();
    let cands = frame_candidates_of(&k.frame).unwrap();
    let (e1, h1) =
        build_decision(&key(0xF1), &fh2, &c2, &a("P1.diff"), &[], &[], &[], "ai").unwrap();
    let d1 = k.dir.path().join("d1.dpp.json");
    std::fs::write(&d1, &e1).unwrap();
    let (e2, h2) = build_decision(
        &key(0xF2),
        &k.fh,
        &cands,
        &a("P1.diff"),
        &[RejectionInput {
            candidate_path: a("P2.diff"),
            reason: "r".into(),
            evidence_paths: vec![],
        }],
        &[UnresolvedInput {
            candidate_path: a("P3.diff"),
            note: None,
        }],
        &[h1],
        "ai",
    )
    .unwrap();
    let d2 = k.dir.path().join("d2.dpp.json");
    std::fs::write(&d2, &e2).unwrap();
    let (e4, _) = build_decision(
        &key(0xF3),
        &k.fh,
        &cands,
        &a("P1.diff"),
        &[RejectionInput {
            candidate_path: a("P2.diff"),
            reason: "r".into(),
            evidence_paths: vec![],
        }],
        &[UnresolvedInput {
            candidate_path: a("P3.diff"),
            note: None,
        }],
        &[h2],
        "ai",
    )
    .unwrap();
    let d4 = k.dir.path().join("d4.dpp.json");
    std::fs::write(&d4, &e4).unwrap();
    // d1, d2 supplied but frame2 (d1's frame) missing.
    assert!(invalid(verify_file(
        &d4,
        &dec_opts(&k, vec![d1, d2], Some(k.art.clone()))
    )));
}

#[test]
fn t40_parent_content_changed() {
    let k = kit();
    let (child, root, _old) = parented(&k);
    // Resign the child with different (but self-valid) content: new hash.
    let cands = frame_candidates_of(&k.frame).unwrap();
    let a = |n: &str| k.art.join(n);
    let (cenv, _) = build_decision(
        &key(0xC1),
        &k.fh,
        &cands,
        &a("P2.diff"),
        &[RejectionInput {
            candidate_path: a("P1.diff"),
            reason: "changed".into(),
            evidence_paths: vec![],
        }],
        &[UnresolvedInput {
            candidate_path: a("P3.diff"),
            note: None,
        }],
        &[],
        "ai",
    )
    .unwrap();
    std::fs::write(&child, &cenv).unwrap();
    assert!(invalid(verify_file(
        &root,
        &dec_opts(&k, vec![child], Some(k.art.clone()))
    )));
}

#[test]
fn t41_duplicate_parent_reference() {
    let k = kit();
    let cands = frame_candidates_of(&k.frame).unwrap();
    let a = |n: &str| k.art.join(n);
    let (cenv, ch) = build_decision(
        &key(0xC1),
        &k.fh,
        &cands,
        &a("P1.diff"),
        &[RejectionInput {
            candidate_path: a("P2.diff"),
            reason: "r".into(),
            evidence_paths: vec![],
        }],
        &[UnresolvedInput {
            candidate_path: a("P3.diff"),
            note: None,
        }],
        &[],
        "ai",
    )
    .unwrap();
    let child = k.dir.path().join("child.dpp.json");
    std::fs::write(&child, &cenv).unwrap();
    let pred = json!({
        "frame_hash": k.fh,
        "decision_actor": actor_a2(),
        "outcome": {"selected": d(&k, "P1.diff")},
        "rejections": [{"candidate": d(&k, "P2.diff"), "reason": "r", "supporting_evidence": []}],
        "unresolved": [{"candidate": d(&k, "P3.diff")}],
        "parent_decisions": [ch.clone(), ch],
    });
    let p = resign_decision(&k, pred);
    assert!(invalid(verify_file(
        &p,
        &dec_opts(&k, vec![child], Some(k.art.clone()))
    )));
}

#[test]
fn t42_cycle_detection() {
    // Genuine attestation cycles are unconstructable by design: a parent
    // reference is the SHA-256 of the parent predicate, so D1->D2->D1 would
    // require a hash fixpoint. Cycle rejection therefore lives in the DFS,
    // which is tested directly here.
    let mut dfs = dpp::graph::Dfs::new();
    dfs.enter("sha256:aa").unwrap();
    dfs.enter("sha256:bb").unwrap();
    let err = dfs.enter("sha256:aa").unwrap_err();
    assert!(matches!(err, dpp::errors::VerifyError::ParentGraphError(_)));
}

#[test]
fn t43_extra_parent_warns_and_passes() {
    let k = kit();
    let (child, root, _) = parented(&k);
    // Extra well-formed but unreferenced decision (different content hash).
    let cands = frame_candidates_of(&k.frame).unwrap();
    let a = |n: &str| k.art.join(n);
    let (eenv, _) = build_decision(
        &key(0xE9),
        &k.fh,
        &cands,
        &a("P2.diff"),
        &[RejectionInput {
            candidate_path: a("P1.diff"),
            reason: "other view".into(),
            evidence_paths: vec![],
        }],
        &[UnresolvedInput {
            candidate_path: a("P3.diff"),
            note: None,
        }],
        &[],
        "ai",
    )
    .unwrap();
    let extra = k.dir.path().join("extra.dpp.json");
    std::fs::write(&extra, &eenv).unwrap();
    let rep = valid(verify_file(
        &root,
        &dec_opts(&k, vec![child, extra], Some(k.art.clone())),
    ));
    assert!(rep.warnings.iter().any(|w| w.code == "unreferenced-parent"));
}

#[test]
fn t43a_extra_frame_warns_and_passes() {
    let k = kit();
    let a = |n: &str| k.art.join(n);
    let (fenv, _) = build_frame(
        &key(0xA1),
        &a("policy.md"),
        &[],
        &[a("P1.diff")],
        "system",
        5,
    )
    .unwrap();
    let f2 = k.dir.path().join("f2.dpp.json");
    std::fs::write(&f2, &fenv).unwrap();
    let opts = VerifyOptions {
        kind: Kind::Decision,
        frame_paths: vec![k.frame.clone(), f2],
        ..dec_opts(&k, vec![], Some(k.art.clone()))
    };
    let rep = valid(verify_file(&k.dec, &opts));
    assert!(rep.warnings.iter().any(|w| w.code == "unreferenced-frame"));
}

// ------------------------------------------------------------------ approval

#[test]
fn t44_approval_of_modified_decision() {
    let k = kit();
    // Replace the decision file with different valid content (new hash).
    let cands = frame_candidates_of(&k.frame).unwrap();
    let a = |n: &str| k.art.join(n);
    let (denv, _) = build_decision(
        &key(0xA2),
        &k.fh,
        &cands,
        &a("P2.diff"),
        &[RejectionInput {
            candidate_path: a("P1.diff"),
            reason: "changed".into(),
            evidence_paths: vec![],
        }],
        &[UnresolvedInput {
            candidate_path: a("P3.diff"),
            note: None,
        }],
        &[],
        "ai",
    )
    .unwrap();
    std::fs::write(&k.dec, &denv).unwrap();
    assert!(invalid(verify_file(&k.appr, &appr_opts(&k, k.dec.clone()))));
}

#[test]
fn t45_approval_of_unrelated_decision() {
    let k = kit();
    let fake = "sha256:".to_string() + &"cc".repeat(32);
    let pred = json!({
        "decision_hash": fake,
        "approval_actor": {"id": did_for_signing_key(&key(0xA3)), "type": "human"},
        "result": "approved",
        "timestamp": 1,
    });
    let (env, _) = sign_pred(dpp::approval::PREDICATE_TYPE, &pred, &key(0xA3));
    let p = k.dir.path().join("a.dpp.json");
    std::fs::write(&p, &env).unwrap();
    assert!(invalid(verify_file(&p, &appr_opts(&k, k.dec.clone()))));
}

#[test]
fn t46_invalid_approval_signature() {
    let k = kit();
    let out = k.dir.path().join("t.dpp.json");
    tamper(&k.appr, &out, |s| s["predicate"]["timestamp"] = json!(999));
    assert!(invalid(verify_file(&out, &appr_opts(&k, k.dec.clone()))));
}

// ------------------------------------------------- full-depth + dedupe

#[test]
fn full_depth_parent_accounting_hole_fails_root() {
    let k = kit();
    // Child with an accounting hole (resigned manually), root references it.
    let pred = json!({
        "frame_hash": k.fh,
        "decision_actor": actor_a2(),
        "outcome": {"selected": d(&k, "P1.diff")},
        "rejections": [{"candidate": d(&k, "P2.diff"), "reason": "r", "supporting_evidence": []}],
    });
    let (cenv, ch) = sign_pred(dpp::decision::PREDICATE_TYPE, &pred, &key(0xC9));
    let child = k.dir.path().join("child.dpp.json");
    std::fs::write(&child, &cenv).unwrap();
    let cands = frame_candidates_of(&k.frame).unwrap();
    let a = |n: &str| k.art.join(n);
    let (renv, _) = build_decision(
        &key(0xCA),
        &k.fh,
        &cands,
        &a("P1.diff"),
        &[RejectionInput {
            candidate_path: a("P2.diff"),
            reason: "r".into(),
            evidence_paths: vec![],
        }],
        &[UnresolvedInput {
            candidate_path: a("P3.diff"),
            note: None,
        }],
        &[ch],
        "ai",
    )
    .unwrap();
    let root = k.dir.path().join("root.dpp.json");
    std::fs::write(&root, &renv).unwrap();
    assert!(invalid(verify_file(
        &root,
        &dec_opts(&k, vec![child], Some(k.art.clone()))
    )));
}

#[test]
fn semantic_envelope_dedupe_warns_and_passes() {
    let k = kit();
    let (child, root, _) = parented(&k);
    // Second envelope, same predicate bytes, extra redundant signature entry.
    let raw: Value = serde_json::from_slice(&std::fs::read(&child).unwrap()).unwrap();
    let mut dup = raw.clone();
    let first = dup["signatures"][0].clone();
    dup["signatures"].as_array_mut().unwrap().push(first);
    let dup_path = k.dir.path().join("dup.dpp.json");
    std::fs::write(&dup_path, serde_json::to_vec(&dup).unwrap()).unwrap();
    let rep = valid(verify_file(
        &root,
        &dec_opts(&k, vec![child, dup_path], Some(k.art.clone())),
    ));
    assert!(rep.warnings.iter().any(|w| w.code == "duplicate-decision"));
}

#[test]
fn evaluations_present_verify_against_artifacts() {
    let k = kit();
    let cands = frame_candidates_of(&k.frame).unwrap();
    let a = |n: &str| k.art.join(n);
    let (env, _) = build_decision_parts(
        &key(0xA2),
        &k.fh,
        &cands,
        &a("P1.diff"),
        &DecisionParts {
            rejections: vec![RejectionInput {
                candidate_path: a("P2.diff"),
                reason: "r".into(),
                evidence_paths: vec![],
            }],
            unresolved: vec![UnresolvedInput {
                candidate_path: a("P3.diff"),
                note: None,
            }],
            evaluations: vec![EvaluationInput {
                candidate_path: a("P1.diff"),
                operation: "test_suite".into(),
                result_path: a("test_report.txt"),
            }],
            execution_context: None,
            parent_hashes: vec![],
            actor_type: "ai".into(),
        },
    )
    .unwrap();
    let p = k.dir.path().join("e.dpp.json");
    std::fs::write(&p, &env).unwrap();
    valid(verify_file(&p, &dec_opts(&k, vec![], Some(k.art.clone()))));
    // Missing result artifact fails.
    std::fs::remove_file(k.art.join("test_report.txt")).unwrap();
    assert!(invalid(verify_file(
        &p,
        &dec_opts(&k, vec![], Some(k.art.clone()))
    )));
}
