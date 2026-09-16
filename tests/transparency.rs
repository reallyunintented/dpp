//! Transparency log tests (SPEC §47): anchor/prove/verify/root roundtrips,
//! tamper detection, stale proofs, exit-code contract, golden fixtures.

use std::path::{Path, PathBuf};
use std::process::Command;

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_dpp"))
}

fn h(tag: u8) -> String {
    format!("sha256:{}{}", hex::encode([tag]), "00".repeat(31))
}

mod hex {
    pub fn encode(b: [u8; 1]) -> String {
        format!("{:02x}", b[0])
    }
}

fn tlog(dir: &Path) -> PathBuf {
    dir.join("log.jsonl")
}

#[test]
fn anchor_prove_verify_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let log = tlog(dir.path());
    for (i, tag) in [0xA1u8, 0xB2, 0xC3, 0xD4, 0xE5].iter().enumerate() {
        let out = Command::new(bin())
            .args(["transparency", "anchor", "--log"])
            .arg(&log)
            .args(["--hash", &h(*tag), "--kind", "decision", "--timestamp"])
            .arg(format!("{}", 1760000300 + i))
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    // Root reports size 5.
    let out = Command::new(bin())
        .args(["transparency", "root", "--log"])
        .arg(&log)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).contains("size 5"));
    // Prove + verify each with its proof.
    for tag in [0xA1u8, 0xB2, 0xC3, 0xD4, 0xE5] {
        let proof = dir.path().join(format!("p-{tag:02x}.json"));
        let out = Command::new(bin())
            .args(["transparency", "prove", "--log"])
            .arg(&log)
            .args(["--hash", &h(tag), "--output"])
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
            .args(["transparency", "verify", "--log"])
            .arg(&log)
            .args(["--hash", &h(tag), "--proof"])
            .arg(&proof)
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        // And without proof.
        let out = Command::new(bin())
            .args(["transparency", "verify", "--log"])
            .arg(&log)
            .args(["--hash", &h(tag)])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0));
    }
}

#[test]
fn not_anchored_exit_1() {
    let dir = tempfile::tempdir().unwrap();
    let log = tlog(dir.path());
    // Missing log entirely: nothing anchored.
    let out = Command::new(bin())
        .args(["transparency", "verify", "--log"])
        .arg(&log)
        .args(["--hash", &h(0xFF)])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn tampered_log_detected_via_proof() {
    // A value-level mutation keeps the line canonical, so a log checked
    // against itself stays self-consistent BY DESIGN (file integrity is the
    // operator's job). Detection comes from a proof pinned before tampering.
    let dir = tempfile::tempdir().unwrap();
    let log = tlog(dir.path());
    for tag in [0xA1u8, 0xB2] {
        assert!(Command::new(bin())
            .args(["transparency", "anchor", "--log"])
            .arg(&log)
            .args(["--hash", &h(tag), "--kind", "decision", "--timestamp", "7"])
            .status()
            .unwrap()
            .success());
    }
    let proof = dir.path().join("p.json");
    assert!(Command::new(bin())
        .args(["transparency", "prove", "--log"])
        .arg(&log)
        .args(["--hash", &h(0xA1), "--output"])
        .arg(&proof)
        .status()
        .unwrap()
        .success());
    // Mutate a value in the first line.
    let mut text = std::fs::read_to_string(&log).unwrap();
    text = text.replacen("\"timestamp\":7", "\"timestamp\":8", 1);
    std::fs::write(&log, &text).unwrap();
    // Pinned proof no longer matches the recomputed root.
    let out = Command::new(bin())
        .args(["transparency", "verify", "--log"])
        .arg(&log)
        .args(["--hash", &h(0xA1), "--proof"])
        .arg(&proof)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    // Structural damage (dropped line -> index gap) fails at parse.
    let lines: Vec<&str> = text.lines().collect();
    std::fs::write(&log, lines[1..].join("\n") + "\n").unwrap();
    let out = Command::new(bin())
        .args(["transparency", "verify", "--log"])
        .arg(&log)
        .args(["--hash", &h(0xB2)])
        .output()
        .unwrap();
    assert_ne!(out.status.code(), Some(0));
}

#[test]
fn stale_proof_rejected_after_append() {
    let dir = tempfile::tempdir().unwrap();
    let log = tlog(dir.path());
    for tag in [0xA1u8, 0xB2, 0xC3] {
        assert!(Command::new(bin())
            .args(["transparency", "anchor", "--log"])
            .arg(&log)
            .args(["--hash", &h(tag), "--kind", "decision", "--timestamp", "7"])
            .status()
            .unwrap()
            .success());
    }
    let proof = dir.path().join("p.json");
    assert!(Command::new(bin())
        .args(["transparency", "prove", "--log"])
        .arg(&log)
        .args(["--hash", &h(0xA1), "--output"])
        .arg(&proof)
        .status()
        .unwrap()
        .success());
    // Append one more entry: old proof is stale.
    assert!(Command::new(bin())
        .args(["transparency", "anchor", "--log"])
        .arg(&log)
        .args(["--hash", &h(0xD4), "--kind", "decision", "--timestamp", "8"])
        .status()
        .unwrap()
        .success());
    let out = Command::new(bin())
        .args(["transparency", "verify", "--log"])
        .arg(&log)
        .args(["--hash", &h(0xA1), "--proof"])
        .arg(&proof)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("stale proof"));
}

#[test]
fn proof_for_other_hash_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let log = tlog(dir.path());
    for tag in [0xA1u8, 0xB2] {
        assert!(Command::new(bin())
            .args(["transparency", "anchor", "--log"])
            .arg(&log)
            .args(["--hash", &h(tag), "--kind", "decision", "--timestamp", "7"])
            .status()
            .unwrap()
            .success());
    }
    let proof = dir.path().join("p.json");
    assert!(Command::new(bin())
        .args(["transparency", "prove", "--log"])
        .arg(&log)
        .args(["--hash", &h(0xA1), "--output"])
        .arg(&proof)
        .status()
        .unwrap()
        .success());
    let out = Command::new(bin())
        .args(["transparency", "verify", "--log"])
        .arg(&log)
        .args(["--hash", &h(0xB2), "--proof"])
        .arg(&proof)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn duplicate_anchor_gets_new_index() {
    let dir = tempfile::tempdir().unwrap();
    let log = tlog(dir.path());
    for _ in 0..2 {
        let out = Command::new(bin())
            .args(["transparency", "anchor", "--log"])
            .arg(&log)
            .args(["--hash", &h(0xA1), "--kind", "decision", "--timestamp", "7"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0));
    }
    // Proof covers the earliest index.
    let proof = dir.path().join("p.json");
    assert!(Command::new(bin())
        .args(["transparency", "prove", "--log"])
        .arg(&log)
        .args(["--hash", &h(0xA1), "--output"])
        .arg(&proof)
        .status()
        .unwrap()
        .success());
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(&proof).unwrap()).unwrap();
    assert_eq!(v["leaf_index"], 0);
    assert_eq!(v["tree_size"], 2);
}

#[test]
fn anchor_usage_errors_exit_2() {
    let dir = tempfile::tempdir().unwrap();
    let log = tlog(dir.path());
    // Neither --attestation nor --hash.
    let out = Command::new(bin())
        .args(["transparency", "anchor", "--log"])
        .arg(&log)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    // Both.
    let out = Command::new(bin())
        .args(["transparency", "anchor", "--log"])
        .arg(&log)
        .args(["--attestation", "x", "--hash", &h(0xA1)])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    // Bad hash form.
    let out = Command::new(bin())
        .args(["transparency", "anchor", "--log"])
        .arg(&log)
        .args(["--hash", "nope", "--kind", "decision"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    // --hash without --kind.
    let out = Command::new(bin())
        .args(["transparency", "anchor", "--log"])
        .arg(&log)
        .args(["--hash", &h(0xA1)])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    // Unparseable attestation.
    let bad = dir.path().join("bad.json");
    std::fs::write(&bad, b"garbage").unwrap();
    let out = Command::new(bin())
        .args(["transparency", "anchor", "--log"])
        .arg(&log)
        .args(["--attestation"])
        .arg(&bad)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn anchor_attestation_infers_kind() {
    // Real frame + decision envelopes anchor with inferred kinds.
    let dir = tempfile::tempdir().unwrap();
    let log = tlog(dir.path());
    for f in [
        "fixtures/multi-agent/frame.dpp.json",
        "fixtures/multi-agent/d4.dpp.json",
    ] {
        let out = Command::new(bin())
            .args(["transparency", "anchor", "--log"])
            .arg(&log)
            .args(["--attestation", f, "--timestamp", "9"])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let text = std::fs::read_to_string(&log).unwrap();
    assert!(text.contains("\"kind\":\"frame\""));
    assert!(text.contains("\"kind\":\"decision\""));
    // Approvals carry no content hash.
    let out = Command::new(bin())
        .args(["transparency", "anchor", "--log"])
        .arg(&log)
        .args(["--attestation", "fixtures/multi-agent/approval.dpp.json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn golden_log_and_proof() {
    let log = Path::new("fixtures/transparency/demo.jsonl");
    // Root matches the golden proof's root.
    let out = Command::new(bin())
        .args(["transparency", "root", "--log"])
        .arg(log)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let proof: serde_json::Value =
        serde_json::from_slice(&std::fs::read("fixtures/transparency/proof-d4.json").unwrap())
            .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(stdout.contains(proof["root"].as_str().unwrap()));
    // Golden proof verifies.
    let d4hash = proof_d4_hash();
    let out = Command::new(bin())
        .args(["transparency", "verify", "--log"])
        .arg(log)
        .args([
            "--hash",
            &d4hash,
            "--proof",
            "fixtures/transparency/proof-d4.json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    // Re-proving reproduces the golden proof bytes.
    let dir = tempfile::tempdir().unwrap();
    let regen = dir.path().join("regen.json");
    let out = Command::new(bin())
        .args(["transparency", "prove", "--log"])
        .arg(log)
        .args(["--hash", &d4hash, "--output"])
        .arg(&regen)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        std::fs::read(&regen).unwrap(),
        std::fs::read("fixtures/transparency/proof-d4.json").unwrap()
    );
    // Proof conforms to the published schema's required set.
    let schema: serde_json::Value =
        serde_json::from_slice(&std::fs::read("schema/transparency-proof.json").unwrap()).unwrap();
    for req in schema["required"].as_array().unwrap() {
        assert!(proof.get(req.as_str().unwrap()).is_some());
    }
}

fn proof_d4_hash() -> String {
    let text = std::fs::read_to_string("fixtures/transparency/demo.jsonl").unwrap();
    for line in text.lines() {
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        if v["index"] == 2 {
            return v["hash"].as_str().unwrap().to_string();
        }
    }
    panic!("golden log must have index 2");
}
