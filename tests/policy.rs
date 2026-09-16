//! Policy layer tests (SPEC §46): rule evaluation, exit-code contract
//! (0 pass / 1 crypto failure / 2 usage / 3 violation), JSON shape.

use dpp::sign::{
    build_approval, build_decision, build_frame, frame_candidates_of, RejectionInput,
    UnresolvedInput,
};
use ed25519_dalek::SigningKey;
use std::path::{Path, PathBuf};
use std::process::Command;

fn key(b: u8) -> SigningKey {
    SigningKey::from_bytes(&[b; 32])
}

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_dpp"))
}

struct Kit {
    dir: tempfile::TempDir,
    art: PathBuf,
    frame: PathBuf,
    /// select P1, reject P2 (reason, NO evidence), unresolved P3.
    dec: PathBuf,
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
    ] {
        std::fs::write(art.join(n), c).unwrap();
    }
    let a = |n: &str| art.join(n);
    let (fenv, fh) = build_frame(
        &key(0xE1),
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
    let (denv, _) = build_decision(
        &key(0xE2),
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
    }
}

fn write_policy(dir: &Path, name: &str, body: &str) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, body).unwrap();
    p
}

fn policy_cmd(k: &Kit, policy: &Path, extra: &[&str]) -> Command {
    let mut c = Command::new(bin());
    c.args(["policy", "--decision"])
        .arg(&k.dec)
        .args(["--frame"])
        .arg(&k.frame)
        .args(["--artifacts"])
        .arg(&k.art)
        .args(["--policy"])
        .arg(policy);
    for e in extra {
        c.arg(e);
    }
    c
}

const LENIENT: &str = r#"{"policy_version":"dpp-policy/1.0"}"#;
const STRICT_NO_APPR: &str = r#"{"policy_version":"dpp-policy/1.0","max_unresolved":0,"require_evidence_for_rejections":true}"#;

#[test]
fn empty_policy_passes_exit_0() {
    let k = kit();
    let p = write_policy(k.dir.path(), "p.json", LENIENT);
    let out = policy_cmd(&k, &p, &[]).output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn max_unresolved_violation_exit_3() {
    let k = kit();
    let p = write_policy(
        k.dir.path(),
        "p.json",
        r#"{"policy_version":"dpp-policy/1.0","max_unresolved":0}"#,
    );
    let out = policy_cmd(&k, &p, &[]).output().unwrap();
    assert_eq!(out.status.code(), Some(3));
    let err = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(err.contains("max-unresolved"));
}

#[test]
fn max_unresolved_satisfied_exit_0() {
    let k = kit();
    let p = write_policy(
        k.dir.path(),
        "p.json",
        r#"{"policy_version":"dpp-policy/1.0","max_unresolved":1}"#,
    );
    assert_eq!(policy_cmd(&k, &p, &[]).status().unwrap().code(), Some(0));
}

#[test]
fn evidence_required_violation_exit_3() {
    let k = kit();
    let p = write_policy(
        k.dir.path(),
        "p.json",
        r#"{"policy_version":"dpp-policy/1.0","require_evidence_for_rejections":true}"#,
    );
    let out = policy_cmd(&k, &p, &[]).output().unwrap();
    assert_eq!(out.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&out.stderr).contains("rejection-without-evidence"));
}

#[test]
fn approval_required_missing_exit_3() {
    let k = kit();
    let p = write_policy(
        k.dir.path(),
        "p.json",
        r#"{"policy_version":"dpp-policy/1.0","require_human_approval":true}"#,
    );
    let out = policy_cmd(&k, &p, &[]).output().unwrap();
    assert_eq!(out.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&out.stderr).contains("human-approval-required"));
}

fn approval_file(k: &Kit, seed: u8, actor_type: &str, result: &str) -> PathBuf {
    // Decision hash of the kit decision.
    let raw = std::fs::read(&k.dec).unwrap();
    let env: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    use base64::{engine::general_purpose::STANDARD as B64, Engine};
    let stmt: serde_json::Value =
        serde_json::from_slice(&B64.decode(env["payload"].as_str().unwrap()).unwrap()).unwrap();
    let dh = dpp::decision::decision_hash(&stmt["predicate"]).unwrap();
    let akey = key(seed);
    let aenv = build_approval(&akey, &dh, result, None, actor_type, 1760000002).unwrap();
    let p = k
        .dir
        .path()
        .join(format!("appr-{seed}-{actor_type}-{result}.dpp.json"));
    std::fs::write(&p, &aenv).unwrap();
    p
}

#[test]
fn human_approval_satisfies_exit_0() {
    let k = kit();
    let p = write_policy(
        k.dir.path(),
        "p.json",
        r#"{"policy_version":"dpp-policy/1.0","require_human_approval":true}"#,
    );
    let a = approval_file(&k, 0xE3, "human", "approved");
    let mut c = policy_cmd(&k, &p, &[]);
    c.arg("--approval").arg(&a);
    let out = c.output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn non_human_approver_violates_exit_3() {
    let k = kit();
    let p = write_policy(
        k.dir.path(),
        "p.json",
        r#"{"policy_version":"dpp-policy/1.0","require_human_approval":true}"#,
    );
    let a = approval_file(&k, 0xE4, "ai", "approved");
    let mut c = policy_cmd(&k, &p, &[]);
    c.arg("--approval").arg(&a);
    assert_eq!(c.output().unwrap().status.code(), Some(3));
}

#[test]
fn rejected_approval_violates_exit_3() {
    let k = kit();
    let p = write_policy(
        k.dir.path(),
        "p.json",
        r#"{"policy_version":"dpp-policy/1.0","require_human_approval":true}"#,
    );
    let a = approval_file(&k, 0xE5, "human", "rejected");
    let mut c = policy_cmd(&k, &p, &[]);
    c.arg("--approval").arg(&a);
    assert_eq!(c.output().unwrap().status.code(), Some(3));
}

#[test]
fn crypto_failure_stays_exit_1() {
    let k = kit();
    // Well-formed envelope, broken signature: verification failure, not malformed.
    let raw = std::fs::read(&k.dec).unwrap();
    let mut env: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    env["signatures"][0]["sig"] = serde_json::json!(base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        [7u8; 64]
    ));
    let bad = k.dir.path().join("bad.dpp.json");
    std::fs::write(&bad, serde_json::to_vec(&env).unwrap()).unwrap();
    let p = write_policy(k.dir.path(), "p.json", LENIENT);
    let mut c = Command::new(bin());
    c.args(["policy", "--decision"])
        .arg(&bad)
        .args(["--frame"])
        .arg(&k.frame)
        .args(["--policy"])
        .arg(&p);
    assert_eq!(c.output().unwrap().status.code(), Some(1));
}

#[test]
fn malformed_policy_exit_2() {
    let k = kit();
    for body in [
        r#"{"policy_version":"dpp-policy/1.0","bogus":1}"#,
        r#"{"policy_version":"dpp-policy/9.9"}"#,
        r#"{"policy_version":"dpp-policy/1.0","max_unresolved":-1}"#,
        r#"not json"#,
    ] {
        let p = write_policy(k.dir.path(), "p.json", body);
        assert_eq!(
            policy_cmd(&k, &p, &[]).output().unwrap().status.code(),
            Some(2),
            "body: {body}"
        );
    }
}

#[test]
fn missing_args_exit_2() {
    let k = kit();
    let p = write_policy(k.dir.path(), "p.json", LENIENT);
    let mut c = Command::new(bin());
    c.args(["policy", "--frame"])
        .arg(&k.frame)
        .args(["--policy"])
        .arg(&p);
    assert_eq!(c.output().unwrap().status.code(), Some(2));
}

#[test]
fn json_report_shape() {
    let k = kit();
    let p = write_policy(k.dir.path(), "p.json", STRICT_NO_APPR);
    let mut c = policy_cmd(&k, &p, &["--format", "json"]);
    let out = c.output().unwrap();
    assert_eq!(out.status.code(), Some(3));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["report_version"], "dpp-policy-report/1.0");
    assert_eq!(v["valid"], true);
    assert_eq!(v["policy_passed"], false);
    assert!(!v["violations"].as_array().unwrap().is_empty());
    // Conformance to the published schema's required set.
    let schema: serde_json::Value =
        serde_json::from_slice(&std::fs::read("schema/policy-report.json").unwrap()).unwrap();
    for req in schema["required"].as_array().unwrap() {
        assert!(v.get(req.as_str().unwrap()).is_some(), "missing {req}");
    }
}

#[test]
fn library_combinatorics() {
    use dpp::policy::{evaluate, parse_policy, Policy};
    let strict = parse_policy(&serde_json::from_str(STRICT_NO_APPR).unwrap()).unwrap();
    assert_eq!(strict.max_unresolved, Some(0));
    assert!(strict.require_evidence_for_rejections);
    // Library-level: empty decision parts on crafted predicate.
    let _ = Policy::default();
    let dec = dpp::decision::DecisionPredicate::parse(&serde_json::json!({
        "frame_hash": "sha256:".to_string() + &"00".repeat(32),
        "decision_actor": {"id": "did:key:z6MkhaXgBZDvotDkT6LaY9WcxwqvYhommEddoP8rmLzyH8o8", "type": "ai"},
        "outcome": {"selected": "sha256:".to_string() + &"00".repeat(32)},
    }))
    .unwrap();
    let counts = dpp::decision::Counts {
        candidates: 1,
        selected: 1,
        rejected: 0,
        unresolved: 0,
    };
    assert!(evaluate(&strict, &dec, &counts, None).is_empty());
}
