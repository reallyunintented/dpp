//! Regression tests for attacks found in review. Each one drives the real
//! verifier with material an attacker can produce without anyone else's key.

use dpp::sign::{build_decision, build_frame, build_redaction, did_for_signing_key};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, Instant};

const FIELD: &str = "rejections[0].reason";

fn key(b: u8) -> SigningKey {
    SigningKey::from_bytes(&[b; 32])
}

fn payload_of(env: &[u8]) -> Value {
    serde_json::from_slice(&dpp::dsse::parse_envelope(env).unwrap().payload).unwrap()
}

struct Kit {
    dir: tempfile::TempDir,
    frame: PathBuf,
    dec: PathBuf,
    fh: String,
    dh: String,
    predicate: Value,
}

impl Kit {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let at = |n: &str| dir.path().join(n);
        for n in ["policy.md", "P1.diff", "P2.diff"] {
            std::fs::write(at(n), n).unwrap();
        }
        let (fenv, fh) = build_frame(
            &key(0xE1),
            &at("policy.md"),
            &[],
            &[at("P1.diff"), at("P2.diff")],
            "system",
            1_760_000_000,
        )
        .unwrap();
        let frame = at("frame.dpp.json");
        std::fs::write(&frame, &fenv).unwrap();
        let (denv, dh) = build_decision(
            &key(0xE2),
            &fh,
            &dpp::sign::frame_candidates_of(&frame).unwrap(),
            &at("P1.diff"),
            &[dpp::sign::RejectionInput {
                candidate_path: at("P2.diff"),
                reason: "genuine reason".into(),
                evidence_paths: vec![],
            }],
            &[],
            &[],
            "ai",
        )
        .unwrap();
        let dec = at("decision.dpp.json");
        std::fs::write(&dec, &denv).unwrap();
        let predicate = payload_of(&denv)["predicate"].clone();
        Kit {
            dir,
            frame,
            dec,
            fh,
            dh,
            predicate,
        }
    }

    fn write(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let p = self.dir.path().join(name);
        std::fs::write(&p, bytes).unwrap();
        p
    }

    /// Redaction of this decision claiming `reason`, signed by `signer`.
    fn redaction(&self, signer: &SigningKey, reason: &str) -> (Value, Value) {
        let mut claimed = self.predicate.clone();
        claimed["rejections"][0]["reason"] = json!(reason);
        claimed["decision_actor"]["id"] = json!(did_for_signing_key(signer));
        let (env, salts) =
            build_redaction(signer, &self.dh, &claimed, &[FIELD.to_string()], 100).unwrap();
        (
            serde_json::from_slice(&env).unwrap(),
            salts["salts"][0]["salt_hex"].clone(),
        )
    }

    fn verify_package(&self, pkg: &Value) -> Output {
        let p = self.write("package.json", &serde_json::to_vec(pkg).unwrap());
        self.verify(&p, "disclosure")
    }

    fn verify(&self, file: &Path, kind: &str) -> Output {
        let mut c = Command::new(env!("CARGO_BIN_EXE_dpp"));
        c.arg("verify").arg(file).args(["--kind", kind]);
        if kind != "frame" {
            c.arg("--frame").arg(&self.frame);
        }
        if kind == "disclosure" || kind == "approval" || kind == "redaction" {
            c.arg("--decision").arg(&self.dec);
        }
        c.output().unwrap()
    }
}

fn package(redaction: &Value, linked: Vec<&Value>, salt: &Value, value: &str) -> Value {
    json!({
        "package_version": "dpp-disclosure/1.0",
        "redaction": redaction,
        "linked": linked,
        "revealed": [{"field": FIELD, "salt_hex": salt, "value": value}],
        "proofs": [],
    })
}

#[track_caller]
fn assert_exit(out: &Output, code: i32) {
    assert_eq!(
        out.status.code(),
        Some(code),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn honest_disclosure_still_passes() {
    let k = Kit::new();
    let (red, salt) = k.redaction(&key(0xE2), "genuine reason");
    assert_exit(
        &k.verify_package(&package(&red, vec![], &salt, "genuine reason")),
        0,
    );
}

/// A stranger's linked redaction must not replace the genuine digest.
#[test]
fn linked_redaction_cannot_override_the_genuine_one() {
    let k = Kit::new();
    let (genuine, _) = k.redaction(&key(0xE2), "genuine reason");
    let (forged, salt) = k.redaction(&key(0x66), "fabricated reason");
    let out = k.verify_package(&package(
        &genuine,
        vec![&forged],
        &salt,
        "fabricated reason",
    ));
    assert_exit(&out, 1);
}

/// Only the decision's own actor can redact it.
#[test]
fn redaction_by_a_stranger_is_rejected() {
    let k = Kit::new();
    let (forged, salt) = k.redaction(&key(0x66), "fabricated reason");
    let out = k.verify_package(&package(&forged, vec![], &salt, "fabricated reason"));
    assert_exit(&out, 1);
    let p = k.write("r.dpp.json", &serde_json::to_vec(&forged).unwrap());
    assert_exit(&k.verify(&p, "redaction"), 1);
}

/// The decision is supplied, so a revealed value must match it even when
/// the decision's own actor signed the false redaction.
#[test]
fn revealed_value_must_match_the_decision() {
    let k = Kit::new();
    let (red, salt) = k.redaction(&key(0xE2), "fabricated reason");
    let out = k.verify_package(&package(&red, vec![], &salt, "fabricated reason"));
    assert_exit(&out, 1);
}

#[test]
fn equal_proof_without_sides_is_an_error_not_a_crash() {
    let k = Kit::new();
    let (red, salt) = k.redaction(&key(0xE2), "genuine reason");
    let mut pkg = package(&red, vec![], &salt, "genuine reason");
    pkg["proofs"] = json!([{"type": "equal"}]);
    assert_exit(&k.verify_package(&pkg), 2);
}

/// One location must have one spelling, or duplicates slip through.
#[test]
fn field_paths_have_one_spelling() {
    for alias in [
        "rejections[00].reason",
        "rejections[+0].reason",
        "execution_context[0].model_id",
    ] {
        assert!(
            dpp::redaction::parse_field_path(alias).is_err(),
            "accepted {alias}"
        );
    }
}

/// SPEC: unknown fields are rejected in predicates, nested objects included.
#[test]
fn unknown_nested_fields_are_rejected() {
    let k = Kit::new();
    let mut wrong = vec![];
    for ptr in ["/outcome", "/decision_actor", "/rejections/0"] {
        let mut p = k.predicate.clone();
        p.pointer_mut(ptr).unwrap()["hidden"] = json!("x");
        let hash = dpp::decision::decision_hash(&p).unwrap();
        let subject = dpp::projection::expected_decision_subject(&hash).unwrap();
        let stmt = dpp::sign::build_statement(dpp::decision::PREDICATE_TYPE, subject, p);
        let did = did_for_signing_key(&key(0xE2));
        let env = dpp::sign::sign_statement_bytes(&stmt, &key(0xE2), &did).unwrap();
        let out = k.verify(&k.write("d.json", &env), "decision");
        if out.status.success() {
            wrong.push(format!("decision {ptr}"));
        }
    }
    let did = did_for_signing_key(&key(0xE3));
    let approval = json!({
        "decision_hash": k.dh, "result": "approved", "timestamp": 1,
        "approval_actor": {"id": did, "type": "human", "hidden": "x"},
    });
    let subject = dpp::projection::expected_decision_subject(&k.dh).unwrap();
    let stmt = dpp::sign::build_statement(dpp::approval::PREDICATE_TYPE, subject, approval);
    let env = dpp::sign::sign_statement_bytes(&stmt, &key(0xE3), &did).unwrap();
    if k.verify(&k.write("a.json", &env), "approval")
        .status
        .success()
    {
        wrong.push("approval_actor".into());
    }
    let mut frame = payload_of(&std::fs::read(&k.frame).unwrap())["predicate"].clone();
    frame["frame_authority"]["hidden"] = json!("x");
    let hash = dpp::frame::frame_hash(&frame).unwrap();
    let subject = dpp::projection::expected_frame_subject(&hash).unwrap();
    let stmt = dpp::sign::build_statement(dpp::frame::PREDICATE_TYPE, subject, frame);
    let did = did_for_signing_key(&key(0xE1));
    let env = dpp::sign::sign_statement_bytes(&stmt, &key(0xE1), &did).unwrap();
    if k.verify(&k.write("f.json", &env), "frame").status.success() {
        wrong.push("frame_authority".into());
    }
    assert!(wrong.is_empty(), "accepted: {wrong:?}");
}

/// Base58 decoding is quadratic and runs before the signature check.
#[test]
fn oversized_did_is_rejected_quickly() {
    let did = format!("did:key:z{}", "2".repeat(100_000));
    let start = Instant::now();
    assert!(dpp::identity::parse_did_key(&did).is_err());
    assert!(
        start.elapsed() < Duration::from_millis(500),
        "took {:?}",
        start.elapsed()
    );
}

/// Shared ancestors are checked once, not once per path: 15 layers of two
/// decisions are 31 files but 65,535 paths.
#[test]
fn shared_ancestors_do_not_blow_up() {
    let k = Kit::new();
    let did = did_for_signing_key(&key(0xE2));
    let mut parents: Vec<String> = vec![];
    let mut files: Vec<PathBuf> = vec![];
    let mut make = |name: String, reason: String, parents: &[String]| {
        let mut p = k.predicate.clone();
        p["rejections"][0]["reason"] = json!(reason);
        if !parents.is_empty() {
            p["parent_decisions"] = json!(parents);
        }
        let hash = dpp::decision::decision_hash(&p).unwrap();
        let subject = dpp::projection::expected_decision_subject(&hash).unwrap();
        let stmt = dpp::sign::build_statement(dpp::decision::PREDICATE_TYPE, subject, p);
        let env = dpp::sign::sign_statement_bytes(&stmt, &key(0xE2), &did).unwrap();
        files.push(k.write(&name, &env));
        hash
    };
    for layer in 0..15 {
        let mut next: Vec<String> = (0..2)
            .map(|i| {
                make(
                    format!("p{layer}-{i}.json"),
                    format!("{layer}-{i}"),
                    &parents,
                )
            })
            .collect();
        next.sort();
        parents = next;
    }
    make("root.json".into(), "root".into(), &parents);
    let root = files.pop().unwrap();
    let mut c = Command::new(env!("CARGO_BIN_EXE_dpp"));
    c.arg("verify").arg(&root).args(["--kind", "decision"]);
    c.arg("--frame").arg(&k.frame);
    for f in &files {
        c.arg("--parent").arg(f);
    }
    assert!(k.fh.starts_with("sha256:"));
    assert_exit(&c.output().unwrap(), 0);
}
