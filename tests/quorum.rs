//! Endorsement-quorum tests (SPEC §46.6): threshold agreement over
//! fully-verified endorsements, DID-distinct counting, self-endorsement
//! exclusion, allow-lists, fail-closed invalid endorsements, version gate.

use std::path::{Path, PathBuf};
use std::process::Command;

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_dpp"))
}

fn g(n: &str) -> PathBuf {
    Path::new("fixtures/multi-agent").join(n)
}

fn art_copy(dir: &Path) {
    for f in [
        "policy.md",
        "P1.diff",
        "P2.diff",
        "P3.diff",
        "test_log.txt",
        "scan.json",
        "test_report.txt",
    ] {
        std::fs::copy(Path::new("fixtures/multi-agent").join(f), dir.join(f)).unwrap();
    }
}

fn policy_cmd(dir: &tempfile::TempDir, policy: &str, endorsements: &[&str]) -> Command {
    let mut cmd = Command::new(bin());
    cmd.args(["policy", "--decision"])
        .arg(g("d4.dpp.json"))
        .args(["--frame"])
        .arg(g("frame.dpp.json"))
        .args(["--parent"])
        .arg(g("d1.dpp.json"))
        .args(["--parent"])
        .arg(g("d2.dpp.json"))
        .args(["--parent"])
        .arg(g("d3.dpp.json"))
        .args(["--artifacts"])
        .arg(dir.path())
        .args(["--policy", policy]);
    for e in endorsements {
        cmd.arg("--endorsement").arg(e);
    }
    cmd
}

fn write_policy(dir: &Path, name: &str, body: &str) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, body).unwrap();
    p
}

const E1: &str = "fixtures/policy/endorse-1.dpp.json";
const E2: &str = "fixtures/policy/endorse-2.dpp.json";
const QP: &str = "fixtures/policy/quorum-strict.json";

#[test]
fn quorum_met_exit_0() {
    let dir = tempfile::tempdir().unwrap();
    art_copy(dir.path());
    let out = policy_cmd(&dir, QP, &[E1, E2]).output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn single_endorsement_exit_3() {
    let dir = tempfile::tempdir().unwrap();
    art_copy(dir.path());
    let out = policy_cmd(&dir, QP, &[E1]).output().unwrap();
    assert_eq!(out.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&out.stderr).contains("endorsement-quorum-unmet"));
}

#[test]
fn no_endorsements_exit_3() {
    let dir = tempfile::tempdir().unwrap();
    art_copy(dir.path());
    let out = policy_cmd(&dir, QP, &[]).output().unwrap();
    assert_eq!(out.status.code(), Some(3));
}

#[test]
fn self_endorsement_excluded_exit_3() {
    // Endorse with the frame-authority key (seed 0x11): verifies fine but
    // must not count toward quorum.
    let dir = tempfile::tempdir().unwrap();
    art_copy(dir.path());
    let fa_key = dir.path().join("fa.key");
    dpp::sign::write_key_file(
        &fa_key,
        &dpp::sign::generate_key(Some(&"11".repeat(32))).unwrap(),
        false,
    )
    .unwrap();
    let self_end = dir.path().join("self.dpp.json");
    let out = Command::new(bin())
        .args(["endorse", "--frame"])
        .arg(g("frame.dpp.json"))
        .args(["--artifacts"])
        .arg(dir.path())
        .args(["--key"])
        .arg(&fa_key)
        .args(["--timestamp", "5", "--output"])
        .arg(&self_end)
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stderr).contains("vacuous"));
    let out = policy_cmd(&dir, QP, &[E1])
        .arg("--endorsement")
        .arg(&self_end)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&out.stderr).contains("endorsement-quorum-unmet"));
}

#[test]
fn unauthorized_endorser_exit_3() {
    // Third endorser outside the allow-list.
    let dir = tempfile::tempdir().unwrap();
    art_copy(dir.path());
    let third_key = dir.path().join("third.key");
    dpp::sign::write_key_file(
        &third_key,
        &dpp::sign::generate_key(Some(&"f3".repeat(32))).unwrap(),
        false,
    )
    .unwrap();
    let third = dir.path().join("third.dpp.json");
    let out = Command::new(bin())
        .args(["endorse", "--frame"])
        .arg(g("frame.dpp.json"))
        .args(["--artifacts"])
        .arg(dir.path())
        .args(["--key"])
        .arg(&third_key)
        .args(["--timestamp", "6", "--output"])
        .arg(&third)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let out = policy_cmd(&dir, QP, &[E1])
        .arg("--endorsement")
        .arg(&third)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    let err = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(err.contains("unauthorized-endorser"), "{err}");
}

#[test]
fn invalid_endorsement_fails_closed_exit_1() {
    let dir = tempfile::tempdir().unwrap();
    art_copy(dir.path());
    let raw = std::fs::read(E1).unwrap();
    let mut env: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    env["signatures"][0]["sig"] = serde_json::json!(base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        [5u8; 64]
    ));
    let bad = dir.path().join("bad.dpp.json");
    std::fs::write(&bad, serde_json::to_vec(&env).unwrap()).unwrap();
    let out = policy_cmd(&dir, QP, &[E1])
        .arg("--endorsement")
        .arg(&bad)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn endorsement_of_other_frame_fails_closed() {
    // An explicitly supplied endorsement bound to a different frame is an
    // operator error: fail closed (exit 1), never silently uncounted.
    let dir = tempfile::tempdir().unwrap();
    art_copy(dir.path());
    let other_key = dir.path().join("other.key");
    dpp::sign::write_key_file(
        &other_key,
        &dpp::sign::generate_key(Some(&"0b".repeat(32))).unwrap(),
        false,
    )
    .unwrap();
    let fkey = dir.path().join("f.key");
    dpp::sign::write_key_file(
        &fkey,
        &dpp::sign::generate_key(Some(&"0c".repeat(32))).unwrap(),
        false,
    )
    .unwrap();
    let out = Command::new(bin())
        .args(["frame", "--policy"])
        .arg(dir.path().join("policy.md"))
        .args(["--candidate"])
        .arg(dir.path().join("P1.diff"))
        .args(["--key"])
        .arg(&fkey)
        .args(["--timestamp", "1", "--output"])
        .arg(dir.path().join("f2.dpp.json"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let out = Command::new(bin())
        .args(["endorse", "--frame"])
        .arg(dir.path().join("f2.dpp.json"))
        .args(["--artifacts"])
        .arg(dir.path())
        .args(["--key"])
        .arg(&other_key)
        .args(["--timestamp", "2", "--output"])
        .arg(dir.path().join("e2.dpp.json"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let out = policy_cmd(&dir, QP, &[E1])
        .arg("--endorsement")
        .arg(dir.path().join("e2.dpp.json"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("missing frame"));
}

#[test]
fn quorum_v11_rejected_exit_2() {
    let dir = tempfile::tempdir().unwrap();
    art_copy(dir.path());
    let p = write_policy(
        dir.path(),
        "p.json",
        r#"{"policy_version":"dpp-policy/1.1","endorsement_quorum":{"count":1}}"#,
    );
    let out = policy_cmd(&dir, p.to_str().unwrap(), &[E1, E2])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn quorum_count_1_exit_0() {
    let dir = tempfile::tempdir().unwrap();
    art_copy(dir.path());
    let p = write_policy(
        dir.path(),
        "p.json",
        r#"{"policy_version":"dpp-policy/1.2","endorsement_quorum":{"count":1}}"#,
    );
    let out = policy_cmd(&dir, p.to_str().unwrap(), &[E1])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}
