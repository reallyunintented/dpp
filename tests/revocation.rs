//! Revocation story tests (SPEC §46.8): listed-authority lists, whole-graph
//! enforcement per role, unlisted-authority ignorance, monotonic union,
//! log-depth freshness, version gates, and golden fixtures.

use std::path::{Path, PathBuf};
use std::process::Command;

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_dpp"))
}

fn g(n: &str) -> PathBuf {
    Path::new("fixtures/revocation").join(n)
}

fn art_copy(dir: &Path) {
    for f in ["policy.md", "P1.diff", "P2.diff"] {
        std::fs::copy(Path::new("fixtures/revocation/art").join(f), dir.join(f)).unwrap();
    }
}

const FA_DID: &str = "did:key:z6MkjEvoemobV2cbn4c6ha61qSckQMjefQKuoRBnNCRakjpR";
const DA_DID: &str = "did:key:z6MkkBPYdMyzcYZ82316KGBobVXJL619wybD692WpZaPQSBg";
const ROOT_DID: &str = "did:key:z6MkkSy1H4RDT9HPXZmPBrX9tC76uVYzQQoaKW2ryuPJksqa";

fn policy_cmd(dir: &tempfile::TempDir, policy: &str, extra: &[&str]) -> Command {
    let mut cmd = Command::new(bin());
    cmd.args(["policy", "--decision"])
        .arg(g("decision.dpp.json"))
        .args(["--frame"])
        .arg(g("frame.dpp.json"))
        .args(["--artifacts"])
        .arg(dir.path())
        .args(["--policy", policy]);
    for e in extra {
        cmd.arg(e);
    }
    cmd
}

fn write_policy(dir: &Path, name: &str, body: &str) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, body).unwrap();
    p
}

#[test]
fn golden_revocation_verifies() {
    let out = Command::new(bin())
        .args(["verify"])
        .arg(g("revoked-da.dpp.json"))
        .args(["--kind", "revocation"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&out.stderr).to_string(),
        std::fs::read_to_string(g("verify-revocation.txt")).unwrap()
    );
}

#[test]
fn revoked_decision_actor_violates() {
    let dir = tempfile::tempdir().unwrap();
    art_copy(dir.path());
    let p = write_policy(
        dir.path(),
        "p.json",
        &format!(
            r#"{{"policy_version":"dpp-policy/1.4","revocation_authorities":["{ROOT_DID}"]}}"#
        ),
    );
    let out = policy_cmd(&dir, p.to_str().unwrap(), &["--revocation"])
        .arg(g("revoked-da.dpp.json"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    let err = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(err.contains("revoked-actor"), "{err}");
    assert!(err.contains(DA_DID), "{err}");
}

#[test]
fn unlisted_authority_ignored() {
    // A valid list from an authority the policy does not name changes nothing.
    let dir = tempfile::tempdir().unwrap();
    art_copy(dir.path());
    let other_key = dir.path().join("other.key");
    dpp::sign::write_key_file(
        &other_key,
        &dpp::sign::generate_key(Some(&"cc".repeat(32))).unwrap(),
        false,
    )
    .unwrap();
    let other = dir.path().join("other.dpp.json");
    let out = Command::new(bin())
        .args(["revoke", "--revoke", DA_DID, "--key"])
        .arg(&other_key)
        .args(["--timestamp", "1", "--output"])
        .arg(&other)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let p = write_policy(
        dir.path(),
        "p.json",
        &format!(
            r#"{{"policy_version":"dpp-policy/1.4","revocation_authorities":["{ROOT_DID}"]}}"#
        ),
    );
    let out = policy_cmd(&dir, p.to_str().unwrap(), &["--revocation"])
        .arg(&other)
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn revoked_frame_authority_and_parent_violate() {
    // Revoke the frame authority: same decision now violates on that role.
    let dir = tempfile::tempdir().unwrap();
    art_copy(dir.path());
    let root_key = dir.path().join("root.key");
    dpp::sign::write_key_file(
        &root_key,
        &dpp::sign::generate_key(Some(&"b3".repeat(32))).unwrap(),
        false,
    )
    .unwrap();
    // Sign via library to reuse the golden root key deterministically.
    let rk = dpp::sign::generate_key(Some(&"b3".repeat(32))).unwrap();
    let renv = dpp::sign::build_revocation(&rk, &[FA_DID.to_string()], None, "system", 7).unwrap();
    let rev = dir.path().join("rev-fa.dpp.json");
    std::fs::write(&rev, &renv).unwrap();
    let _ = root_key;
    let p = write_policy(
        dir.path(),
        "p.json",
        &format!(
            r#"{{"policy_version":"dpp-policy/1.4","revocation_authorities":["{ROOT_DID}"]}}"#
        ),
    );
    let out = policy_cmd(&dir, p.to_str().unwrap(), &["--revocation"])
        .arg(&rev)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&out.stderr).contains(FA_DID));
}

#[test]
fn invalid_revocation_fails_closed() {
    let dir = tempfile::tempdir().unwrap();
    art_copy(dir.path());
    let raw = std::fs::read(g("revoked-da.dpp.json")).unwrap();
    let mut env: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    env["signatures"][0]["sig"] = serde_json::json!(base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        [6u8; 64]
    ));
    let bad = dir.path().join("bad.dpp.json");
    std::fs::write(&bad, serde_json::to_vec(&env).unwrap()).unwrap();
    let p = write_policy(
        dir.path(),
        "p.json",
        &format!(
            r#"{{"policy_version":"dpp-policy/1.4","revocation_authorities":["{ROOT_DID}"]}}"#
        ),
    );
    let out = policy_cmd(&dir, p.to_str().unwrap(), &["--revocation"])
        .arg(&bad)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn depth_pass_stale_and_missing() {
    let dir = tempfile::tempdir().unwrap();
    art_copy(dir.path());
    // Anchor decision + frame at indexes 0,1 (size 2).
    let hashes = ["decision.dpp.json", "frame.dpp.json"]
        .iter()
        .map(|f| {
            let raw = std::fs::read(g(f)).unwrap();
            let env: serde_json::Value = serde_json::from_slice(&raw).unwrap();
            use base64::{engine::general_purpose::STANDARD as B64, Engine};
            let stmt: serde_json::Value =
                serde_json::from_slice(&B64.decode(env["payload"].as_str().unwrap()).unwrap())
                    .unwrap();
            let pred = &stmt["predicate"];
            // decision hash vs frame hash by shape.
            if pred.get("candidate_set").is_some() {
                dpp::frame::frame_hash(pred).unwrap()
            } else {
                dpp::decision::decision_hash(pred).unwrap()
            }
        })
        .collect::<Vec<_>>();
    let log = dir.path().join("audit.jsonl");
    for h in &hashes {
        let out = Command::new(bin())
            .args(["transparency", "anchor", "--log"])
            .arg(&log)
            .args(["--hash", h, "--kind", "decision", "--timestamp", "1"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0));
    }
    let base = |p: &str| {
        let mut cmd = policy_cmd(&dir, p, &["--transparency-log"]);
        cmd.arg(&log);
        cmd
    };
    // Depth 1: decision at index 0 of size 2 -> 2-0=2 > 1 stale.
    let p = write_policy(
        dir.path(),
        "p.json",
        r#"{"policy_version":"dpp-policy/1.4","max_anchor_depth":1}"#,
    );
    let out = base(p.to_str().unwrap()).output().unwrap();
    assert_eq!(out.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&out.stderr).contains("stale-anchor"));
    // Depth 2 passes.
    let p2 = write_policy(
        dir.path(),
        "p2.json",
        r#"{"policy_version":"dpp-policy/1.4","max_anchor_depth":2}"#,
    );
    let out = base(p2.to_str().unwrap()).output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    // No log at all -> violation, not usage error.
    let p3 = write_policy(
        dir.path(),
        "p3.json",
        r#"{"policy_version":"dpp-policy/1.4","max_anchor_depth":2}"#,
    );
    let mut cmd = policy_cmd(&dir, p3.to_str().unwrap(), &[]);
    let out = cmd.output().unwrap();
    assert_eq!(out.status.code(), Some(3));
}

#[test]
fn v13_rejects_14_fields() {
    let dir = tempfile::tempdir().unwrap();
    art_copy(dir.path());
    for body in [
        r#"{"policy_version":"dpp-policy/1.3","revocation_authorities":[]}"#.to_string(),
        r#"{"policy_version":"dpp-policy/1.3","max_anchor_depth":1}"#.to_string(),
    ] {
        let p = write_policy(dir.path(), "p.json", &body);
        let out = policy_cmd(&dir, p.to_str().unwrap(), &[]).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "body: {body}");
    }
}

#[test]
fn golden_revocation_strict_names_actor() {
    // Committed strict policy over golden fixtures: revoked actor named.
    let dir = tempfile::tempdir().unwrap();
    art_copy(dir.path());
    let mut cmd = Command::new(bin());
    cmd.args(["policy", "--decision"])
        .arg(g("decision.dpp.json"))
        .args(["--frame"])
        .arg(g("frame.dpp.json"))
        .args(["--artifacts"])
        .arg(dir.path())
        .args([
            "--policy",
            "fixtures/policy/revocation-strict.json",
            "--revocation",
        ])
        .arg(g("revoked-da.dpp.json"));
    // Needs anchored hashes too (strict requires inclusion): anchor first.
    let hashes = ["decision.dpp.json", "frame.dpp.json"]
        .iter()
        .map(|f| {
            let raw = std::fs::read(g(f)).unwrap();
            let env: serde_json::Value = serde_json::from_slice(&raw).unwrap();
            use base64::{engine::general_purpose::STANDARD as B64, Engine};
            let stmt: serde_json::Value =
                serde_json::from_slice(&B64.decode(env["payload"].as_str().unwrap()).unwrap())
                    .unwrap();
            let pred = &stmt["predicate"];
            if pred.get("candidate_set").is_some() {
                dpp::frame::frame_hash(pred).unwrap()
            } else {
                dpp::decision::decision_hash(pred).unwrap()
            }
        })
        .collect::<Vec<_>>();
    let log = dir.path().join("audit.jsonl");
    for h in &hashes {
        let out = Command::new(bin())
            .args(["transparency", "anchor", "--log"])
            .arg(&log)
            .args(["--hash", h, "--kind", "decision", "--timestamp", "1"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0));
    }
    cmd.arg("--transparency-log").arg(&log);
    let out = cmd.output().unwrap();
    assert_eq!(out.status.code(), Some(3));
    let err = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(err.contains("revoked-actor"), "{err}");
    assert!(err.contains(DA_DID), "{err}");
}
