//! Witness-quorum tests (SPEC §46.9): threshold agreement over verified
//! witness sightings of one log state, DID-distinct counting, allow-lists,
//! fail-closed stale/cross-log witnesses, version gates, goldens.

use std::path::{Path, PathBuf};
use std::process::Command;

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_dpp"))
}

fn g(n: &str) -> PathBuf {
    Path::new("fixtures/transparency").join(n)
}

fn mg(n: &str) -> PathBuf {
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

const QP: &str = "fixtures/policy/witness-quorum-strict.json";
const W1: &str = "fixtures/policy/witness-1.dpp.json";
const W2: &str = "fixtures/policy/witness-2.dpp.json";

fn policy_cmd(dir: &tempfile::TempDir, policy: &str, witnesses: &[&str]) -> Command {
    let mut cmd = Command::new(bin());
    cmd.args(["policy", "--decision"])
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
        .arg(dir.path())
        .args(["--policy", policy, "--transparency-log"])
        .arg(g("demo.jsonl"));
    for w in witnesses {
        cmd.arg("--witness").arg(w);
    }
    cmd
}

fn write_policy(dir: &Path, name: &str, body: &str) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, body).unwrap();
    p
}

#[test]
fn quorum_met_exit_0() {
    let dir = tempfile::tempdir().unwrap();
    art_copy(dir.path());
    let out = policy_cmd(&dir, QP, &[W1, W2]).output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn single_witness_exit_3() {
    let dir = tempfile::tempdir().unwrap();
    art_copy(dir.path());
    let out = policy_cmd(&dir, QP, &[W1]).output().unwrap();
    assert_eq!(out.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&out.stderr).contains("witness-quorum-unmet"));
}

#[test]
fn no_witnesses_exit_3() {
    let dir = tempfile::tempdir().unwrap();
    art_copy(dir.path());
    let out = policy_cmd(&dir, QP, &[]).output().unwrap();
    assert_eq!(out.status.code(), Some(3));
}

#[test]
fn same_witness_twice_exit_3() {
    let dir = tempfile::tempdir().unwrap();
    art_copy(dir.path());
    let out = policy_cmd(&dir, QP, &[W1, W1]).output().unwrap();
    assert_eq!(out.status.code(), Some(3));
}

#[test]
fn unauthorized_witness_exit_3() {
    // Third witness outside the allow-list.
    let dir = tempfile::tempdir().unwrap();
    art_copy(dir.path());
    let wk = dir.path().join("w.key");
    dpp::sign::write_key_file(
        &wk,
        &dpp::sign::generate_key(Some(&"e9".repeat(32))).unwrap(),
        false,
    )
    .unwrap();
    let third = dir.path().join("third.dpp.json");
    let out = Command::new(bin())
        .args(["witness-cosign", "--log"])
        .arg(g("demo.jsonl"))
        .args(["--key"])
        .arg(&wk)
        .args(["--timestamp", "7", "--output"])
        .arg(&third)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let out = policy_cmd(&dir, QP, &[W1])
        .arg("--witness")
        .arg(&third)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    let err = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(err.contains("unauthorized-witness"), "{err}");
}

#[test]
fn mixed_states_fail() {
    // Two valid witnesses of DIFFERENT log states prove nothing jointly.
    let dir = tempfile::tempdir().unwrap();
    art_copy(dir.path());
    // Second log: same first entry, extra line -> different state.
    let log2 = dir.path().join("other.jsonl");
    let demo = std::fs::read_to_string(g("demo.jsonl")).unwrap();
    let mut lines: Vec<&str> = demo.lines().collect();
    lines.pop();
    std::fs::write(&log2, lines.join("\n") + "\n").unwrap();
    let wk = dir.path().join("w.key");
    dpp::sign::write_key_file(
        &wk,
        &dpp::sign::generate_key(Some(&"e9".repeat(32))).unwrap(),
        false,
    )
    .unwrap();
    // Witness of the truncated (size-2) log with a listed DID? Not listed;
    // use an open policy (no allow-list) to isolate the mixed-state rule.
    let p = write_policy(
        dir.path(),
        "p.json",
        r#"{"policy_version":"dpp-policy/1.5","witness_quorum":{"count":2}}"#,
    );
    let w_other = dir.path().join("w-other.dpp.json");
    let out = Command::new(bin())
        .args(["witness-cosign", "--log"])
        .arg(&log2)
        .args(["--key"])
        .arg(&wk)
        .args(["--timestamp", "8", "--output"])
        .arg(&w_other)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    // W1 attests demo.jsonl (size 3); w_other attests the truncated log.
    // Policy verify needs ONE --transparency-log; witnesses are verified
    // against it, so the other-log witness fails closed here. To isolate
    // the mixed-state rule at the library level is covered in unit tests;
    // at CLI level, verify each witness against its own log first.
    let out = Command::new(bin())
        .args(["verify"])
        .arg(&w_other)
        .args(["--kind", "witness", "--log"])
        .arg(&log2)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    // Now the mixed set under one log: the other-log witness fails closed
    // (its state is absent here), which is the safe behavior.
    let out = policy_cmd(&dir, p.to_str().unwrap(), &[W1])
        .arg("--witness")
        .arg(&w_other)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn stale_witness_fails_closed() {
    // Witness of a shorter prefix of the same log: valid attestation, but
    // its state (root,size) no longer matches... it still verifies standalone.
    // For policy, it counts toward its own (older) state, not the current one.
    let dir = tempfile::tempdir().unwrap();
    art_copy(dir.path());
    let log2 = dir.path().join("prefix.jsonl");
    let demo = std::fs::read_to_string(g("demo.jsonl")).unwrap();
    let lines: Vec<&str> = demo.lines().collect();
    std::fs::write(&log2, lines[..2].join("\n") + "\n").unwrap();
    let wk = dir.path().join("w.key");
    dpp::sign::write_key_file(
        &wk,
        &dpp::sign::generate_key(Some(&"ea".repeat(32))).unwrap(),
        false,
    )
    .unwrap();
    let w_old = dir.path().join("w-old.dpp.json");
    assert!(Command::new(bin())
        .args(["witness-cosign", "--log"])
        .arg(&log2)
        .args(["--key"])
        .arg(&wk)
        .args(["--timestamp", "8", "--output"])
        .arg(&w_old)
        .status()
        .unwrap()
        .success());
    // Standalone it verifies against its own log...
    let out = Command::new(bin())
        .args(["verify"])
        .arg(&w_old)
        .args(["--kind", "witness", "--log"])
        .arg(&log2)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    // ...but under the current log it fails closed (root/size mismatch).
    let p = write_policy(
        dir.path(),
        "p.json",
        r#"{"policy_version":"dpp-policy/1.5","witness_quorum":{"count":1}}"#,
    );
    let out = policy_cmd(&dir, p.to_str().unwrap(), &[w_old.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn missing_log_is_violation() {
    let dir = tempfile::tempdir().unwrap();
    art_copy(dir.path());
    let p = write_policy(
        dir.path(),
        "p.json",
        r#"{"policy_version":"dpp-policy/1.5","witness_quorum":{"count":1}}"#,
    );
    // No --transparency-log: violation, not usage error.
    let mut bare = Command::new(bin());
    bare.args(["policy", "--decision"])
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
        .arg(dir.path())
        .args(["--policy", p.to_str().unwrap(), "--witness", W1]);
    let out = bare.output().unwrap();
    assert_eq!(out.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&out.stderr).contains("witness-quorum-unmet"));
}

#[test]
fn version_gate() {
    let dir = tempfile::tempdir().unwrap();
    art_copy(dir.path());
    let p = write_policy(
        dir.path(),
        "p.json",
        r#"{"policy_version":"dpp-policy/1.4","witness_quorum":{"count":1}}"#,
    );
    let out = policy_cmd(&dir, p.to_str().unwrap(), &[W1, W2])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}
