//! CLI contract tests: SPEC §35 cases 47–50 (exit code 2).
//!
//! Case 48 (`--kind` vs authenticated `predicateType` mismatch) was an
//! ambiguity between SPEC §30 (verification failure) and the §35 table
//! (CLI usage error, exit 2). Resolved per SPEC §45 in favor of the
//! explicit table: the caller selected the wrong validation profile.
//! Documented in SPEC.md §44A.

use std::path::PathBuf;
use std::process::Command;

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_dpp"))
}

fn frame_fixture(dir: &tempfile::TempDir) -> PathBuf {
    let art = dir.path().join("art");
    std::fs::create_dir(&art).unwrap();
    std::fs::write(art.join("policy.md"), b"p").unwrap();
    std::fs::write(art.join("P1.diff"), b"one").unwrap();
    let key = ed25519_dalek::SigningKey::from_bytes(&[0x71; 32]);
    let (env, _) = dpp::sign::build_frame(
        &key,
        &art.join("policy.md"),
        &[],
        &[art.join("P1.diff")],
        "system",
        1760000000,
    )
    .unwrap();
    let f = dir.path().join("frame.dpp.json");
    std::fs::write(&f, &env).unwrap();
    f
}

#[test]
fn t47_missing_kind_exits_2() {
    let dir = tempfile::tempdir().unwrap();
    let f = frame_fixture(&dir);
    let out = Command::new(bin())
        .args(["verify"])
        .arg(&f)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn t48_kind_mismatch_exits_2() {
    let dir = tempfile::tempdir().unwrap();
    let f = frame_fixture(&dir);
    let out = Command::new(bin())
        .args(["verify"])
        .arg(&f)
        .args(["--kind", "decision", "--frame"])
        .arg(&f)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn t49_dangling_reason_exits_2() {
    let out = Command::new(bin())
        .args([
            "sign",
            "--frame",
            "f.json",
            "--select",
            "P1",
            "--reason",
            "no reject scope",
            "--key",
            "k",
            "--output",
            "o",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn t50_dangling_evidence_exits_2() {
    let out = Command::new(bin())
        .args([
            "sign",
            "--frame",
            "f.json",
            "--select",
            "P1",
            "--evidence",
            "e.txt",
            "--key",
            "k",
            "--output",
            "o",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn valid_frame_verifies_exit_0() {
    let dir = tempfile::tempdir().unwrap();
    let f = frame_fixture(&dir);
    let out = Command::new(bin())
        .args(["verify"])
        .arg(&f)
        .args(["--kind", "frame"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    // Text diagnostics on stderr; stdout empty.
    assert!(out.stdout.is_empty());
    assert!(!out.stderr.is_empty());
}
