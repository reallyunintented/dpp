//! Counterfactual tests (SPEC §49): programmatic roundtrip, premise
//! closure, result resolution, tamper resistance, kind routing,
//! non-accounting, and golden fixtures.

use dpp::errors::Kind;
use dpp::sign::{
    build_counterfactual, build_decision, build_frame, did_for_signing_key, frame_candidates_of,
    CounterfactualInput, RejectionInput, UnresolvedInput,
};
use dpp::verify::{verify_file, Report, VerifyOptions};
use ed25519_dalek::SigningKey;
use std::path::{Path, PathBuf};

fn key(b: u8) -> SigningKey {
    SigningKey::from_bytes(&[b; 32])
}

struct Kit {
    dir: tempfile::TempDir,
    art: PathBuf,
    frame: PathBuf,
    dec: PathBuf,
    dh: String,
}

fn kit() -> Kit {
    let dir = tempfile::tempdir().unwrap();
    let art = dir.path().join("art");
    std::fs::create_dir(&art).unwrap();
    for (n, c) in [
        ("policy.md", b"p".as_slice()),
        ("P1.diff", b"one".as_slice()),
        ("P2.diff", b"two".as_slice()),
        ("P3.diff", b"three".as_slice()),
        ("report.txt", b"would-have report".as_slice()),
    ] {
        std::fs::write(art.join(n), c).unwrap();
    }
    let a = |n: &str| art.join(n);
    let (fenv, fh) = build_frame(
        &key(0xD1),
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
        &key(0xD2),
        &fh,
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
    let dec = dir.path().join("decision.dpp.json");
    std::fs::write(&dec, &denv).unwrap();
    Kit {
        dir,
        art,
        frame,
        dec,
        dh,
    }
}

fn cf_opts(k: &Kit, cf_dec: PathBuf) -> VerifyOptions {
    VerifyOptions {
        kind: Kind::Counterfactual,
        frame_paths: vec![k.frame.clone()],
        frame_context_paths: vec![],
        parent_paths: vec![],
        decision_path_for_approval: Some(cf_dec),
        artifacts_dir: Some(k.art.clone()),
        transparency_log: None,
    }
}

fn build_cf(k: &Kit, candidate: &str, op: &str, result: &str, note: Option<&str>) -> PathBuf {
    let input = CounterfactualInput {
        decision_hash: k.dh.clone(),
        candidate_path: k.art.join(candidate),
        operation: op.to_string(),
        result_path: k.art.join(result),
        note: note.map(str::to_string),
        actor_type: "ai".to_string(),
        timestamp: 99,
    };
    let env = build_counterfactual(&key(0xD3), &input).unwrap();
    let p = k.dir.path().join("cf.dpp.json");
    std::fs::write(&p, &env).unwrap();
    p
}

fn invalid(r: Result<Report, dpp::errors::VerifyError>) -> bool {
    match r {
        Ok(rep) => !rep.valid,
        Err(_) => true,
    }
}

#[test]
fn roundtrip_valid() {
    let k = kit();
    let p = build_cf(
        &k,
        "P2.diff",
        "test_suite",
        "report.txt",
        Some("would have failed"),
    );
    let rep = verify_file(&p, &cf_opts(&k, k.dec.clone())).unwrap();
    assert!(rep.valid, "{:?}", rep.errors);
    assert_eq!(rep.decision_hash.as_deref(), Some(k.dh.as_str()));
    assert!(rep.warnings.is_empty(), "{:?}", rep.warnings);
}

#[test]
fn premise_out_of_frame_fails() {
    let k = kit();
    std::fs::write(k.art.join("PX.diff"), b"outsider").unwrap();
    let input = CounterfactualInput {
        decision_hash: k.dh.clone(),
        candidate_path: k.art.join("PX.diff"),
        operation: "op".to_string(),
        result_path: k.art.join("report.txt"),
        note: None,
        actor_type: "ai".to_string(),
        timestamp: 99,
    };
    let env = build_counterfactual(&key(0xD3), &input).unwrap();
    let p = k.dir.path().join("cf.dpp.json");
    std::fs::write(&p, &env).unwrap();
    assert!(invalid(verify_file(&p, &cf_opts(&k, k.dec.clone()))));
}

#[test]
fn missing_result_artifact_fails() {
    let k = kit();
    let p = build_cf(&k, "P2.diff", "test_suite", "report.txt", None);
    std::fs::remove_file(k.art.join("report.txt")).unwrap();
    assert!(invalid(verify_file(&p, &cf_opts(&k, k.dec.clone()))));
}

#[test]
fn tampered_payload_fails() {
    let k = kit();
    let p = build_cf(&k, "P2.diff", "test_suite", "report.txt", None);
    let raw = std::fs::read(&p).unwrap();
    let mut env: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    env["signatures"][0]["sig"] = serde_json::json!(base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        [3u8; 64]
    ));
    let bad = k.dir.path().join("bad.dpp.json");
    std::fs::write(&bad, serde_json::to_vec(&env).unwrap()).unwrap();
    assert!(invalid(verify_file(&bad, &cf_opts(&k, k.dec.clone()))));
}

#[test]
fn missing_decision_arg_is_usage_error() {
    let k = kit();
    let p = build_cf(&k, "P2.diff", "test_suite", "report.txt", None);
    let opts = VerifyOptions {
        kind: Kind::Counterfactual,
        frame_paths: vec![k.frame.clone()],
        frame_context_paths: vec![],
        parent_paths: vec![],
        decision_path_for_approval: None,
        artifacts_dir: None,
        transparency_log: None,
    };
    assert!(matches!(
        verify_file(&p, &opts),
        Err(dpp::errors::VerifyError::ParseError(_))
    ));
}

#[test]
fn counterfactual_of_modified_decision_fails() {
    let k = kit();
    let p = build_cf(&k, "P2.diff", "test_suite", "report.txt", None);
    // Rewrite the decision file with different valid content (new hash).
    let cands = frame_candidates_of(&k.frame).unwrap();
    let a = |n: &str| k.art.join(n);
    let raw = std::fs::read(&k.frame).unwrap();
    let env: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    use base64::{engine::general_purpose::STANDARD as B64, Engine};
    let stmt: serde_json::Value =
        serde_json::from_slice(&B64.decode(env["payload"].as_str().unwrap()).unwrap()).unwrap();
    let fh = dpp::frame::frame_hash(&stmt["predicate"]).unwrap();
    let (denv, _) = build_decision(
        &key(0xD2),
        &fh,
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
    assert!(invalid(verify_file(&p, &cf_opts(&k, k.dec.clone()))));
}

#[test]
fn counterfactual_never_satisfies_accounting() {
    // P3 appears ONLY as a counterfactual premise and in no status bucket:
    // the decision itself must still fail accounting.
    let k = kit();
    let a = |n: &str| k.art.join(n);
    let raw = std::fs::read(&k.frame).unwrap();
    let env: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    use base64::{engine::general_purpose::STANDARD as B64, Engine};
    let stmt: serde_json::Value =
        serde_json::from_slice(&B64.decode(env["payload"].as_str().unwrap()).unwrap()).unwrap();
    let fh = dpp::frame::frame_hash(&stmt["predicate"]).unwrap();
    let digest = |n: &str| {
        format!(
            "sha256:{}",
            dpp::crypto::sha256_bytes(&std::fs::read(a(n)).unwrap())
        )
    };
    let holey = serde_json::json!({
        "frame_hash": fh,
        "decision_actor": {"id": did_for_signing_key(&key(0xD2)), "type": "ai"},
        "outcome": {"selected": digest("P1.diff")},
        "rejections": [{"candidate": digest("P2.diff"), "reason": "r", "supporting_evidence": []}],
    });
    let henv = {
        let subject = dpp::projection::expected_decision_subject(
            &dpp::decision::decision_hash(&holey).unwrap(),
        )
        .unwrap();
        let s = dpp::sign::build_statement(dpp::decision::PREDICATE_TYPE, subject, holey);
        dpp::sign::sign_statement_bytes(&s, &key(0xD2), &did_for_signing_key(&key(0xD2))).unwrap()
    };
    let hp = k.dir.path().join("holey.dpp.json");
    std::fs::write(&hp, &henv).unwrap();
    let opts = VerifyOptions {
        kind: Kind::Decision,
        frame_paths: vec![k.frame.clone()],
        frame_context_paths: vec![],
        parent_paths: vec![],
        decision_path_for_approval: None,
        artifacts_dir: Some(k.art.clone()),
        transparency_log: None,
    };
    assert!(invalid(verify_file(&hp, &opts)));
}

#[test]
fn builder_rejects_bad_inputs() {
    let k = kit();
    let good = CounterfactualInput {
        decision_hash: k.dh.clone(),
        candidate_path: k.art.join("P2.diff"),
        operation: "op".to_string(),
        result_path: k.art.join("report.txt"),
        note: None,
        actor_type: "ai".to_string(),
        timestamp: 1,
    };
    assert!(build_counterfactual(&key(0xD3), &good).is_ok());
    let bad_op = CounterfactualInput {
        operation: String::new(),
        ..good.clone()
    };
    assert!(build_counterfactual(&key(0xD3), &bad_op).is_err());
    let bad_note = CounterfactualInput {
        note: Some(String::new()),
        ..good.clone()
    };
    assert!(build_counterfactual(&key(0xD3), &bad_note).is_err());
    let bad_dh = CounterfactualInput {
        decision_hash: "nope".to_string(),
        ..good.clone()
    };
    assert!(build_counterfactual(&key(0xD3), &bad_dh).is_err());
    let bad_ts = CounterfactualInput {
        timestamp: -1,
        ..good.clone()
    };
    assert!(build_counterfactual(&key(0xD3), &bad_ts).is_err());
}

#[test]
fn golden_counterfactual_fixture() {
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
        std::fs::copy(
            Path::new("fixtures/multi-agent").join(f),
            dir.path().join(f),
        )
        .unwrap();
    }
    let g = |n: &str| Path::new("fixtures/counterfactual").join(n);
    let mg = |n: &str| Path::new("fixtures/multi-agent").join(n);
    let rep = verify_file(
        &g("cf.dpp.json"),
        &VerifyOptions {
            kind: Kind::Counterfactual,
            frame_paths: vec![mg("frame.dpp.json")],
            frame_context_paths: vec![],
            parent_paths: vec![mg("d1.dpp.json"), mg("d2.dpp.json"), mg("d3.dpp.json")],
            decision_path_for_approval: Some(mg("d4.dpp.json")),
            artifacts_dir: Some(dir.path().to_path_buf()),
            transparency_log: None,
        },
    )
    .unwrap();
    assert!(rep.valid, "{:?}", rep.errors);
    // Golden verify output matches byte-for-byte.
    let mut cmd = std::process::Command::new(PathBuf::from(env!("CARGO_BIN_EXE_dpp")));
    cmd.args(["verify"])
        .arg(g("cf.dpp.json"))
        .args(["--kind", "counterfactual", "--decision"])
        .arg(mg("d4.dpp.json"))
        .args(["--frame"])
        .arg(mg("frame.dpp.json"))
        .args(["--parent"])
        .arg(mg("d1.dpp.json"))
        .args(["--parent"])
        .arg(mg("d2.dpp.json"))
        .args(["--parent"])
        .arg(mg("d3.dpp.json"))
        .args(["--artifacts"])
        .arg(dir.path());
    let out = cmd.output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&out.stderr).to_string(),
        std::fs::read_to_string(g("verify-cf.txt")).unwrap()
    );
    // And it fails under --kind decision (usage error).
    let mut cmd2 = std::process::Command::new(PathBuf::from(env!("CARGO_BIN_EXE_dpp")));
    cmd2.args(["verify"])
        .arg(g("cf.dpp.json"))
        .args(["--kind", "decision"]);
    assert_eq!(cmd2.output().unwrap().status.code(), Some(2));
}
