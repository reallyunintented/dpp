//! Transparency++ tests (SPEC §47.5/47.6, §46.7): consistency proofs,
//! fork/truncation detection, witness cosigning incl. stale and cross-log
//! rejection, whole-graph inclusion policy, and golden fixtures.

use std::path::{Path, PathBuf};
use std::process::Command;

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_dpp"))
}

fn h(tag: u8) -> String {
    format!("sha256:{:02x}{}", tag, "00".repeat(31))
}

fn tlog(dir: &Path) -> PathBuf {
    dir.join("log.jsonl")
}

fn anchor(dir: &tempfile::TempDir, tag: u8, ts: u64) {
    let out = Command::new(bin())
        .args(["transparency", "anchor", "--log"])
        .arg(tlog(dir.path()))
        .args(["--hash", &h(tag), "--kind", "decision", "--timestamp"])
        .arg(ts.to_string())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
}

fn root_of(dir: &tempfile::TempDir) -> (String, u64) {
    let out = Command::new(bin())
        .args(["transparency", "root", "--log"])
        .arg(tlog(dir.path()))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let mut parts = text.split_whitespace();
    assert_eq!(parts.next(), Some("root"));
    let root = parts.next().unwrap().to_string();
    assert_eq!(parts.next(), Some("size"));
    let size: u64 = parts.next().unwrap().parse().unwrap();
    (root, size)
}

#[test]
fn consistency_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    for (i, tag) in [0xA1u8, 0xB2, 0xC3, 0xD4].iter().enumerate() {
        anchor(&dir, *tag, 100 + i as u64);
    }
    let (root2, _) = {
        // Prefix root at size 2 via a scratch log with identical entries.
        let d2 = tempfile::tempdir().unwrap();
        for (i, tag) in [0xA1u8, 0xB2].iter().enumerate() {
            let out = Command::new(bin())
                .args(["transparency", "anchor", "--log"])
                .arg(tlog(d2.path()))
                .args(["--hash", &h(*tag), "--kind", "decision", "--timestamp"])
                .arg((100 + i).to_string())
                .output()
                .unwrap();
            assert_eq!(out.status.code(), Some(0));
        }
        root_of(&d2)
    };
    let proof = dir.path().join("c.json");
    let out = Command::new(bin())
        .args(["transparency", "consistency", "--log"])
        .arg(tlog(dir.path()))
        .args(["--old-root", &root2, "--old-size", "2", "--output"])
        .arg(&proof)
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = Command::new(bin())
        .args(["transparency", "consistency", "--log"])
        .arg(tlog(dir.path()))
        .args(["--old-root", &root2, "--old-size", "2", "--proof"])
        .arg(&proof)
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
fn fork_and_truncation_detected() {
    let dir = tempfile::tempdir().unwrap();
    for (i, tag) in [0xA1u8, 0xB2, 0xC3].iter().enumerate() {
        anchor(&dir, *tag, 100 + i as u64);
    }
    let (root, size) = root_of(&dir);
    assert_eq!(size, 3);
    let proof = dir.path().join("c.json");
    assert!(Command::new(bin())
        .args(["transparency", "consistency", "--log"])
        .arg(tlog(dir.path()))
        .args(["--old-root", &root, "--old-size", "3", "--output"])
        .arg(&proof)
        .status()
        .unwrap()
        .success());
    // Rewrite history (value-level edit keeps the line canonical).
    let text = std::fs::read_to_string(tlog(dir.path())).unwrap();
    let tampered = text.replacen("\"timestamp\":101", "\"timestamp\":111", 1);
    assert_ne!(text, tampered);
    std::fs::write(tlog(dir.path()), &tampered).unwrap();
    let out = Command::new(bin())
        .args(["transparency", "consistency", "--log"])
        .arg(tlog(dir.path()))
        .args(["--old-root", &root, "--old-size", "3", "--proof"])
        .arg(&proof)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    // Truncation breaks the size binding.
    let lines: Vec<&str> = tampered.lines().collect();
    std::fs::write(tlog(dir.path()), lines[..2].join("\n") + "\n").unwrap();
    let out = Command::new(bin())
        .args(["transparency", "consistency", "--log"])
        .arg(tlog(dir.path()))
        .args(["--old-root", &root, "--old-size", "3", "--proof"])
        .arg(&proof)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn consistency_usage_errors() {
    let dir = tempfile::tempdir().unwrap();
    anchor(&dir, 0xA1, 100);
    // old-size 0 and oversized old-size.
    for extra in [vec!["--old-size", "0"], vec!["--old-size", "99"]] {
        let out = Command::new(bin())
            .args(["transparency", "consistency", "--log"])
            .arg(tlog(dir.path()))
            .args(["--old-root", &h(0xA1)])
            .args(&extra)
            .output()
            .unwrap();
        assert_ne!(out.status.code(), Some(0));
    }
    // Wrong old root refuses to prove.
    let out = Command::new(bin())
        .args(["transparency", "consistency", "--log"])
        .arg(tlog(dir.path()))
        .args(["--old-root", &h(0xB2), "--old-size", "1", "--output"])
        .arg(dir.path().join("c.json"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn witness_roundtrip_and_stale_rejected() {
    let dir = tempfile::tempdir().unwrap();
    anchor(&dir, 0xA1, 100);
    anchor(&dir, 0xB2, 101);
    let wkey = dir.path().join("w.key");
    dpp::sign::write_key_file(
        &wkey,
        &dpp::sign::generate_key(Some(&"aa".repeat(32))).unwrap(),
        false,
    )
    .unwrap();
    let w = dir.path().join("w.dpp.json");
    let out = Command::new(bin())
        .args(["witness-cosign", "--log"])
        .arg(tlog(dir.path()))
        .args(["--key"])
        .arg(&wkey)
        .args(["--statement", "w1", "--timestamp", "5", "--output"])
        .arg(&w)
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = Command::new(bin())
        .args(["verify"])
        .arg(&w)
        .args(["--kind", "witness", "--log"])
        .arg(tlog(dir.path()))
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    // Append: the witness is now stale.
    anchor(&dir, 0xC3, 102);
    let out = Command::new(bin())
        .args(["verify"])
        .arg(&w)
        .args(["--kind", "witness", "--log"])
        .arg(tlog(dir.path()))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn witness_cross_log_replay_rejected() {
    let d1 = tempfile::tempdir().unwrap();
    let d2 = tempfile::tempdir().unwrap();
    // Same entries, but d2 gets an extra line first: different genesis.
    anchor(&d1, 0xA1, 100);
    anchor(&d2, 0xFF, 1);
    anchor(&d2, 0xA1, 100);
    let wkey = d1.path().join("w.key");
    dpp::sign::write_key_file(
        &wkey,
        &dpp::sign::generate_key(Some(&"ab".repeat(32))).unwrap(),
        false,
    )
    .unwrap();
    let w = d1.path().join("w.dpp.json");
    assert!(Command::new(bin())
        .args(["witness-cosign", "--log"])
        .arg(tlog(d1.path()))
        .args(["--key"])
        .arg(&wkey)
        .args(["--timestamp", "5", "--output"])
        .arg(&w)
        .status()
        .unwrap()
        .success());
    // Replay against the other log: log-id mismatch.
    let out = Command::new(bin())
        .args(["verify"])
        .arg(&w)
        .args(["--kind", "witness", "--log"])
        .arg(tlog(d2.path()))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn witness_requires_log() {
    let dir = tempfile::tempdir().unwrap();
    anchor(&dir, 0xA1, 100);
    let wkey = dir.path().join("w.key");
    dpp::sign::write_key_file(
        &wkey,
        &dpp::sign::generate_key(Some(&"ac".repeat(32))).unwrap(),
        false,
    )
    .unwrap();
    let w = dir.path().join("w.dpp.json");
    assert!(Command::new(bin())
        .args(["witness-cosign", "--log"])
        .arg(tlog(dir.path()))
        .args(["--key"])
        .arg(&wkey)
        .args(["--timestamp", "5", "--output"])
        .arg(&w)
        .status()
        .unwrap()
        .success());
    let out = Command::new(bin())
        .args(["verify"])
        .arg(&w)
        .args(["--kind", "witness"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}

fn policy_kit(dir: &tempfile::TempDir) -> (PathBuf, PathBuf, PathBuf, String) {
    // Frame {P1,P2} + parent (select P2) + root (select P1, parent).
    let art = dir.path().join("art");
    std::fs::create_dir(&art).unwrap();
    for (n, c) in [
        ("policy.md", b"p".as_slice()),
        ("P1.diff", b"one".as_slice()),
        ("P2.diff", b"two".as_slice()),
    ] {
        std::fs::write(art.join(n), c).unwrap();
    }
    let a = |n: &str| art.join(n);
    let fkey = dpp::sign::generate_key(Some(&"f1".repeat(32))).unwrap();
    let (fenv, fh) = dpp::sign::build_frame(
        &fkey,
        &a("policy.md"),
        &[],
        &[a("P1.diff"), a("P2.diff")],
        "system",
        1,
    )
    .unwrap();
    let frame = dir.path().join("frame.dpp.json");
    std::fs::write(&frame, &fenv).unwrap();
    let cands = dpp::sign::frame_candidates_of(&frame).unwrap();
    let mk = |kk: &ed25519_dalek::SigningKey, sel: &str, rej: &str, parents: &[String]| {
        dpp::sign::build_decision(
            kk,
            &fh,
            &cands,
            &a(sel),
            &[dpp::sign::RejectionInput {
                candidate_path: a(rej),
                reason: "r".into(),
                evidence_paths: vec![],
            }],
            &[],
            parents,
            "ai",
        )
        .unwrap()
    };
    let pkey = dpp::sign::generate_key(Some(&"f2".repeat(32))).unwrap();
    let (pe, ph) = mk(&pkey, "P2.diff", "P1.diff", &[]);
    let parent = dir.path().join("parent.dpp.json");
    std::fs::write(&parent, &pe).unwrap();
    let rkey = dpp::sign::generate_key(Some(&"f3".repeat(32))).unwrap();
    let (re, rh) = mk(&rkey, "P1.diff", "P2.diff", std::slice::from_ref(&ph));
    let root = dir.path().join("root.dpp.json");
    std::fs::write(&root, &re).unwrap();
    (frame, parent, root, format!("{rh} {fh} {ph}"))
}

fn anchor_hash(log: &Path, hash: &str) {
    let out = Command::new(bin())
        .args(["transparency", "anchor", "--log"])
        .arg(log)
        .args(["--hash", hash, "--kind", "decision", "--timestamp", "9"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn inclusion_whole_graph_pass_and_fail() {
    let dir = tempfile::tempdir().unwrap();
    let (frame, parent, root, _) = policy_kit(&dir);
    let log = tlog(dir.path());
    // Hashes: root decision, frame, parent decision (frame shared).
    let hashes = {
        let raw = std::fs::read(&root).unwrap();
        let env: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        use base64::{engine::general_purpose::STANDARD as B64, Engine};
        let stmt: serde_json::Value =
            serde_json::from_slice(&B64.decode(env["payload"].as_str().unwrap()).unwrap()).unwrap();
        let dh = dpp::decision::decision_hash(&stmt["predicate"]).unwrap();
        let fh = stmt["predicate"]["frame_hash"]
            .as_str()
            .unwrap()
            .to_string();
        let ph = stmt["predicate"]["parent_decisions"][0]
            .as_str()
            .unwrap()
            .to_string();
        (dh, fh, ph)
    };
    anchor_hash(&log, &hashes.0);
    anchor_hash(&log, &hashes.1);
    let policy = dir.path().join("p.json");
    std::fs::write(
        &policy,
        r#"{"policy_version":"dpp-policy/1.3","require_transparency_inclusion":true}"#,
    )
    .unwrap();
    let mut cmd = Command::new(bin());
    cmd.args(["policy", "--decision"])
        .arg(&root)
        .args(["--frame"])
        .arg(&frame)
        .args(["--parent"])
        .arg(&parent)
        .args(["--artifacts"])
        .arg(dir.path().join("art"))
        .args(["--policy"])
        .arg(&policy)
        .args(["--transparency-log"])
        .arg(&log);
    // Parent hash missing -> violation naming it.
    let out = cmd.output().unwrap();
    assert_eq!(out.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&out.stderr).contains(&hashes.2));
    // Anchor parent -> pass.
    anchor_hash(&log, &hashes.2);
    let mut cmd2 = Command::new(bin());
    cmd2.args(["policy", "--decision"])
        .arg(&root)
        .args(["--frame"])
        .arg(&frame)
        .args(["--parent"])
        .arg(&parent)
        .args(["--artifacts"])
        .arg(dir.path().join("art"))
        .args(["--policy"])
        .arg(&policy)
        .args(["--transparency-log"])
        .arg(&log);
    let out = cmd2.output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn inclusion_missing_log_is_violation_not_usage() {
    let dir = tempfile::tempdir().unwrap();
    let (frame, parent, root, _) = policy_kit(&dir);
    let policy = dir.path().join("p.json");
    std::fs::write(
        &policy,
        r#"{"policy_version":"dpp-policy/1.3","require_transparency_inclusion":true}"#,
    )
    .unwrap();
    let mut cmd = Command::new(bin());
    cmd.args(["policy", "--decision"])
        .arg(&root)
        .args(["--frame"])
        .arg(&frame)
        .args(["--parent"])
        .arg(&parent)
        .args(["--artifacts"])
        .arg(dir.path().join("art"))
        .args(["--policy"])
        .arg(&policy);
    let out = cmd.output().unwrap();
    assert_eq!(out.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&out.stderr).contains("transparency-inclusion-missing"));
}

#[test]
fn inclusion_rule_gated_on_13() {
    let dir = tempfile::tempdir().unwrap();
    let (frame, parent, root, _) = policy_kit(&dir);
    let policy = dir.path().join("p.json");
    std::fs::write(
        &policy,
        r#"{"policy_version":"dpp-policy/1.2","require_transparency_inclusion":true}"#,
    )
    .unwrap();
    let mut cmd = Command::new(bin());
    cmd.args(["policy", "--decision"])
        .arg(&root)
        .args(["--frame"])
        .arg(&frame)
        .args(["--parent"])
        .arg(&parent)
        .args(["--artifacts"])
        .arg(dir.path().join("art"))
        .args(["--policy"])
        .arg(&policy);
    assert_eq!(cmd.output().unwrap().status.code(), Some(2));
}

#[test]
fn golden_consistency_and_witness() {
    let log = Path::new("fixtures/transparency/demo.jsonl");
    // Golden consistency proof verifies.
    let out = Command::new(bin())
        .args(["transparency", "consistency", "--log"])
        .arg(log)
        .args([
            "--old-root",
            "sha256:485e1ff3746c4966a70a0775e6cdbece6426a142481a9731a4836ebe8c3871f7",
            "--old-size",
            "2",
            "--proof",
        ])
        .arg("fixtures/transparency/consistency.json")
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    // Golden witness verifies with golden output.
    let out = Command::new(bin())
        .args(["verify"])
        .arg("fixtures/transparency/witness.dpp.json")
        .args(["--kind", "witness", "--log"])
        .arg(log)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&out.stderr).to_string(),
        std::fs::read_to_string("fixtures/transparency/verify-witness.txt").unwrap()
    );
    // Witness proof schema conformance for the golden witness predicate.
    let raw = std::fs::read("fixtures/transparency/witness.dpp.json").unwrap();
    let env: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    use base64::{engine::general_purpose::STANDARD as B64, Engine};
    let stmt: serde_json::Value =
        serde_json::from_slice(&B64.decode(env["payload"].as_str().unwrap()).unwrap()).unwrap();
    let schema: serde_json::Value =
        serde_json::from_slice(&std::fs::read("schema/witness.json").unwrap()).unwrap();
    for req in schema["required"].as_array().unwrap() {
        assert!(stmt["predicate"].get(req.as_str().unwrap()).is_some());
    }
}
