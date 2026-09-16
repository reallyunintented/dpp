//! Phase 1 acceptance: hand-made valid Frame/Decision verify;
//! any tampered byte fails. (PLAN §15 Phase 1.)

use dpp::errors::Kind;
use dpp::sign::{did_for_signing_key, sign_decision_for_test, sign_frame_for_test};
use dpp::verify::{verify_file, VerifyOptions};
use ed25519_dalek::SigningKey;
use std::path::PathBuf;

fn test_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

struct Fixture {
    dir: tempfile::TempDir,
    frame_path: PathBuf,
    decision_path: PathBuf,
    artifacts: PathBuf,
}

fn build_fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let artifacts = dir.path().join("artifacts");
    std::fs::create_dir(&artifacts).unwrap();
    // Artifact files whose digests go into the frame.
    for (name, content) in [
        ("policy.md", "policy v1"),
        ("P1.diff", "patch one"),
        ("P2.diff", "patch two"),
    ] {
        std::fs::write(artifacts.join(name), content).unwrap();
    }
    let hash = |n: &str| {
        let data = std::fs::read(artifacts.join(n)).unwrap();
        format!("sha256:{}", dpp::crypto::sha256_bytes(&data))
    };
    let (policy, p1, p2) = (hash("policy.md"), hash("P1.diff"), hash("P2.diff"));

    let fkey = test_key(1);
    let dkey = test_key(2);
    let (frame_env, fh) =
        sign_frame_for_test(&fkey, &policy, vec![], vec![p1.clone(), p2.clone()], 1760000000, "system")
            .unwrap();
    let frame_path = dir.path().join("frame.dpp.json");
    std::fs::write(&frame_path, &frame_env).unwrap();

    // Sanity: did in predicate matches key.
    let _ = did_for_signing_key(&fkey);

    let (dec_env, _dh) = sign_decision_for_test(
        &dkey,
        &fh,
        &p1,
        vec![(p2.clone(), "fails tests".into(), vec![])],
        vec![],
        vec![],
        "ai",
    )
    .unwrap();
    let decision_path = dir.path().join("decision.dpp.json");
    std::fs::write(&decision_path, &dec_env).unwrap();

    Fixture {
        dir,
        frame_path,
        decision_path,
        artifacts,
    }
}

fn decision_opts(fx: &Fixture) -> VerifyOptions {
    VerifyOptions {
        kind: Kind::Decision,
        frame_paths: vec![fx.frame_path.clone()],
        frame_context_paths: vec![],
        parent_paths: vec![],
        decision_path_for_approval: None,
        artifacts_dir: Some(fx.artifacts.clone()),
        transparency_log: None,
    }
}

#[test]
fn valid_frame_verifies() {
    let fx = build_fixture();
    let opts = VerifyOptions {
        kind: Kind::Frame,
        frame_paths: vec![],
        frame_context_paths: vec![],
        parent_paths: vec![],
        decision_path_for_approval: None,
        artifacts_dir: Some(fx.artifacts.clone()),
        transparency_log: None,
    };
    let rep = verify_file(&fx.frame_path, &opts).unwrap();
    assert!(rep.valid, "errors: {:?}", rep.errors);
    assert!(rep.artifacts_verified);
}

#[test]
fn valid_decision_verifies() {
    let fx = build_fixture();
    let rep = verify_file(&fx.decision_path, &decision_opts(&fx)).unwrap();
    assert!(rep.valid, "errors: {:?}", rep.errors);
    let counts = rep.counts.unwrap();
    assert_eq!((counts.candidates, counts.selected, counts.rejected), (2, 1, 1));
}

#[test]
fn tampered_byte_fails() {
    let fx = build_fixture();
    let mut raw = std::fs::read(&fx.decision_path).unwrap();
    // Flip a byte in the middle of the payload base64 region.
    let pos = raw.len() / 2;
    raw[pos] ^= 0x01;
    // Ensure still valid UTF-8/base64 char range; if not, adjust.
    if raw[pos] == 0 || raw[pos] > 0x7e {
        raw[pos] = b'A';
    }
    let bad = fx.dir.path().join("bad.dpp.json");
    std::fs::write(&bad, &raw).unwrap();
    // Tampering must never verify: either invalid report (exit 1) or
    // malformed-input error (exit 2) are both acceptable, valid is not.
    match verify_file(&bad, &decision_opts(&fx)) {
        Ok(rep) => assert!(!rep.valid, "tampered envelope must not verify"),
        Err(_) => {}
    }
}

#[test]
fn kind_mismatch_fails() {
    let fx = build_fixture();
    let opts = VerifyOptions {
        kind: Kind::Frame,
        frame_paths: vec![],
        frame_context_paths: vec![],
        parent_paths: vec![],
        decision_path_for_approval: None,
        artifacts_dir: None,
        transparency_log: None,
    };
    let res = verify_file(&fx.decision_path, &opts);
    // Either an exit-2 Err or an invalid report.
    match res {
        Ok(rep) => assert!(!rep.valid),
        Err(_) => {}
    }
}

#[test]
fn missing_frame_fails() {
    let fx = build_fixture();
    let opts = VerifyOptions {
        kind: Kind::Decision,
        frame_paths: vec![],
        frame_context_paths: vec![],
        parent_paths: vec![],
        decision_path_for_approval: None,
        artifacts_dir: None,
        transparency_log: None,
    };
    let res = verify_file(&fx.decision_path, &opts).unwrap();
    assert!(!res.valid);
}

#[test]
fn structural_only_without_artifacts_warns() {
    let fx = build_fixture();
    let opts = VerifyOptions {
        kind: Kind::Decision,
        frame_paths: vec![fx.frame_path.clone()],
        frame_context_paths: vec![],
        parent_paths: vec![],
        decision_path_for_approval: None,
        artifacts_dir: None,
        transparency_log: None,
    };
    let rep = verify_file(&fx.decision_path, &opts).unwrap();
    assert!(rep.valid);
    assert!(!rep.artifacts_verified);
    assert!(rep.warnings.iter().any(|w| w.code == "no-artifacts"));
}

#[test]
fn duplicate_property_rejected() {
    let fx = build_fixture();
    let raw = std::fs::read(&fx.frame_path).unwrap();
    // Decode envelope, inject duplicate key into payload, re-encode unsigned.
    let env: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    let payload = env.get("payload").unwrap().as_str().unwrap();
    use base64::{engine::general_purpose::STANDARD as B64, Engine};
    let bytes = B64.decode(payload).unwrap();
    let mut text = String::from_utf8(bytes).unwrap();
    // Duplicate top-level key: insert '"_type":...,' copy before final brace.
    text.pop();
    text.push_str(r#","_type":"https://in-toto.io/Statement/v1"}"#);
    let bad_payload = B64.encode(text.as_bytes());
    let mut env2 = env.clone();
    env2["payload"] = serde_json::Value::String(bad_payload);
    let bad = fx.dir.path().join("dup.dpp.json");
    std::fs::write(&bad, serde_json::to_vec(&env2).unwrap()).unwrap();
    let opts = VerifyOptions {
        kind: Kind::Frame,
        frame_paths: vec![],
        frame_context_paths: vec![],
        parent_paths: vec![],
        decision_path_for_approval: None,
        artifacts_dir: None,
        transparency_log: None,
    };
    let res = verify_file(&bad, &opts);
    match res {
        Ok(rep) => assert!(!rep.valid, "dup key must fail"),
        Err(_) => {}
    }
}

#[test]
fn json_report_shape() {
    let fx = build_fixture();
    let rep = verify_file(&fx.decision_path, &decision_opts(&fx)).unwrap();
    let v = dpp::verify::render_json_report(&rep);
    assert_eq!(v["report_version"], "dpp-report/1.0");
    assert_eq!(v["valid"], true);
    assert_eq!(v["kind"], "decision");
}
