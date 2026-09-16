//! Selective disclosure tests (SPEC §50): salted transport, hiding,
//! digest binding, Schnorr/DLEQ proofs, cross-attestation linkage,
//! kind routing, and golden fixtures.

use dpp::errors::Kind;
use dpp::sign::{build_decision, build_frame, build_redaction, did_for_signing_key};
use dpp::verify::{verify_file, VerifyOptions};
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
    dec: PathBuf,
    dh: String,
    predicate: serde_json::Value,
}

fn kit() -> Kit {
    let dir = tempfile::tempdir().unwrap();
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
    let (fenv, fh) = build_frame(
        &key(0xE1),
        &a("policy.md"),
        &[],
        &[a("P1.diff"), a("P2.diff")],
        "system",
        1760000000,
    )
    .unwrap();
    let frame = dir.path().join("frame.dpp.json");
    std::fs::write(&frame, &fenv).unwrap();
    let cands = dpp::sign::frame_candidates_of(&frame).unwrap();
    let (denv, dh) = build_decision(
        &key(0xE2),
        &fh,
        &cands,
        &a("P1.diff"),
        &[dpp::sign::RejectionInput {
            candidate_path: a("P2.diff"),
            reason: "top secret reason".into(),
            evidence_paths: vec![],
        }],
        &[],
        &[],
        "ai",
    )
    .unwrap();
    let dec = dir.path().join("decision.dpp.json");
    std::fs::write(&dec, &denv).unwrap();
    let raw = std::fs::read(&dec).unwrap();
    let env: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    use base64::{engine::general_purpose::STANDARD as B64, Engine};
    let stmt: serde_json::Value =
        serde_json::from_slice(&B64.decode(env["payload"].as_str().unwrap()).unwrap()).unwrap();
    Kit {
        dir,
        art,
        frame,
        dec,
        dh,
        predicate: stmt["predicate"].clone(),
    }
}

fn redact(
    k: &Kit,
    fields: &[String],
) -> (
    Vec<u8>,
    serde_json::Value,
    dpp::redaction::RedactionPredicate,
) {
    let (env, salts) = build_redaction(&key(0xE2), &k.dh, &k.predicate, fields, 100).unwrap();
    let rp = dpp::redaction::RedactionPredicate::parse(&predicate_of(&env)).unwrap();
    let _ = salts;
    (env, salts, rp)
}

fn predicate_of(env_bytes: &[u8]) -> serde_json::Value {
    let env: serde_json::Value = serde_json::from_slice(env_bytes).unwrap();
    use base64::{engine::general_purpose::STANDARD as B64, Engine};
    let stmt: serde_json::Value =
        serde_json::from_slice(&B64.decode(env["payload"].as_str().unwrap()).unwrap()).unwrap();
    stmt["predicate"].clone()
}

fn red_opts(k: &Kit) -> VerifyOptions {
    VerifyOptions {
        kind: Kind::Redaction,
        frame_paths: vec![k.frame.clone()],
        frame_context_paths: vec![],
        parent_paths: vec![],
        decision_path_for_approval: Some(k.dec.clone()),
        artifacts_dir: Some(k.art.clone()),
        transparency_log: None,
    }
}

#[test]
fn conceal_reveal_roundtrip() {
    let k = kit();
    let (env, salts, rp) = redact(&k, &["rejections[0].reason".to_string()]);
    assert_eq!(rp.concealed.len(), 1);
    // Recompute the digest from the salts doc: must match the attestation.
    let entry = &salts["salts"].as_array().unwrap()[0];
    let salt = hex32(entry["salt_hex"].as_str().unwrap());
    let digest = dpp::redaction::concealment_digest(&salt, "top secret reason");
    assert_eq!(digest, rp.concealed[0].digest);
    // Commitment opens with the stored blinding.
    let blind = hex32(entry["blind_hex"].as_str().unwrap());
    let m = dpp::zk::value_scalar("top secret reason");
    let r = curve25519_dalek::scalar::Scalar::from_bytes_mod_order(blind);
    assert_eq!(
        dpp::zk::commit(&m, &r),
        dpp::zk::decode_commitment(&rp.concealed[0].commitment).unwrap()
    );
    // Redaction verifies under its kind.
    let rp_path = k.dir.path().join("r.dpp.json");
    std::fs::write(&rp_path, &env).unwrap();
    let rep = verify_file(&rp_path, &red_opts(&k)).unwrap();
    assert!(rep.valid, "{:?}", rep.errors);
}

fn hex32(s: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

#[test]
fn wrong_salt_breaks_binding() {
    let k = kit();
    let (_, salts, rp) = redact(&k, &["rejections[0].reason".to_string()]);
    let entry = &salts["salts"].as_array().unwrap()[0];
    let mut salt = hex32(entry["salt_hex"].as_str().unwrap());
    salt[0] ^= 0x01;
    let digest = dpp::redaction::concealment_digest(&salt, "top secret reason");
    assert_ne!(digest, rp.concealed[0].digest);
}

#[test]
fn dangling_and_duplicate_fields_refused() {
    let k = kit();
    let r = build_redaction(
        &key(0xE2),
        &k.dh,
        &k.predicate,
        &["rejections[5].reason".to_string()],
        1,
    );
    assert!(r.is_err());
    let r = build_redaction(
        &key(0xE2),
        &k.dh,
        &k.predicate,
        &[
            "rejections[0].reason".to_string(),
            "rejections[0].reason".to_string(),
        ],
        1,
    );
    assert!(r.is_err());
    // Non-concealable field refused.
    let r = build_redaction(
        &key(0xE2),
        &k.dh,
        &k.predicate,
        &["outcome.selected".to_string()],
        1,
    );
    assert!(r.is_err());
}

#[test]
fn redaction_predicate_strictness() {
    // Real commitment (made-up hex is not a curve point).
    let c = dpp::zk::commit(
        &dpp::zk::value_scalar("x"),
        &curve25519_dalek::scalar::Scalar::from(1u64),
    );
    let ch = dpp::zk::encode_commitment(&c);
    let entry = |f: &str| serde_json::json!({"field": f, "digest": "sha256:".to_string() + &"cd".repeat(32), "commitment": ch});
    let good = serde_json::json!({
        "decision_hash": "sha256:".to_string() + &"ab".repeat(32),
        "redactor": {"id": did_for_signing_key(&key(1)), "type": "ai"},
        "concealed": [entry("rejections[0].reason")],
        "timestamp": 1,
    });
    assert!(dpp::redaction::RedactionPredicate::parse(&good).is_ok());
    let mut dup = good.clone();
    dup["concealed"] =
        serde_json::json!([entry("rejections[0].reason"), entry("rejections[0].reason")]);
    assert!(dpp::redaction::RedactionPredicate::parse(&dup).is_err());
    let mut unsorted = good.clone();
    unsorted["concealed"] =
        serde_json::json!([entry("unresolved[0].note"), entry("rejections[0].reason")]);
    assert!(dpp::redaction::RedactionPredicate::parse(&unsorted).is_err());
}

#[test]
fn zk_opening_and_equal_vectors() {
    // Deterministic nonces: construction is a pure function of inputs.
    use curve25519_dalek::scalar::Scalar;
    let (m, r) = (Scalar::from(7u64), Scalar::from(11u64));
    let (a1, a2) = (Scalar::from(13u64), Scalar::from(17u64));
    let p1 = dpp::zk::prove_opening(&m, &r, &a1, &a2);
    let p2 = dpp::zk::prove_opening(&m, &r, &a1, &a2);
    assert_eq!(p1.announce, p2.announce);
    assert_eq!(p1.s1, p2.s1);
    assert!(dpp::zk::verify_opening(&p1));
    let q = dpp::zk::prove_equal(&m, &r, &Scalar::from(19u64), &a1, &a2, &Scalar::from(23u64));
    assert!(dpp::zk::verify_equal(&q));
    // Cross-check against independent recomputation is covered by verify.
}

#[test]
fn cli_conceal_requires_outputs() {
    let k = kit();
    // --conceal without --salts-out/--redaction-out.
    let out = Command::new(bin())
        .args(["sign", "--frame"])
        .arg(&k.frame)
        .args(["--select"])
        .arg(k.art.join("P1.diff"))
        .args(["--reject"])
        .arg(k.art.join("P2.diff"))
        .args([
            "--reason",
            "r",
            "--conceal",
            "rejections[0].reason",
            "--key",
        ])
        .arg(k.dir.path().join("nokey"))
        .args(["--output", "o"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn cli_full_disclosure_flow() {
    let k = kit();
    let dir = k.dir.path();
    // Sign with concealment via CLI (needs a real key file).
    let kf = dir.join("k.key");
    dpp::sign::write_key_file(&kf, &key(0xE2), false).unwrap();
    let out = Command::new(bin())
        .args(["sign", "--frame"])
        .arg(&k.frame)
        .args(["--select"])
        .arg(k.art.join("P1.diff"))
        .args(["--reject"])
        .arg(k.art.join("P2.diff"))
        .args(["--reason", "cli secret", "--key"])
        .arg(&kf)
        .args(["--conceal", "rejections[0].reason", "--salts-out"])
        .arg(dir.join("salts.json"))
        .args(["--redaction-out"])
        .arg(dir.join("redaction.dpp.json"))
        .args(["--output"])
        .arg(dir.join("d2.dpp.json"))
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    // Salts file is owner-only and contains no plaintext.
    let salts_raw = std::fs::read(dir.join("salts.json")).unwrap();
    assert!(!String::from_utf8_lossy(&salts_raw).contains("cli secret"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(dir.join("salts.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    // Disclose with reveal + opening proof, then verify.
    let out = Command::new(bin())
        .args(["disclose", "--redaction"])
        .arg(dir.join("redaction.dpp.json"))
        .args(["--salts"])
        .arg(dir.join("salts.json"))
        .args(["--decision"])
        .arg(dir.join("d2.dpp.json"))
        .args([
            "--reveal",
            "rejections[0].reason",
            "--prove-open",
            "rejections[0].reason",
            "--output",
        ])
        .arg(dir.join("package.json"))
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
        .arg(dir.join("package.json"))
        .args(["--kind", "disclosure", "--decision"])
        .arg(dir.join("d2.dpp.json"))
        .args(["--frame"])
        .arg(&k.frame)
        .args(["--artifacts"])
        .arg(&k.art)
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stderr).contains("[PASS] DPP Disclosure"));
}

#[test]
fn package_hides_unrevealed_plaintext() {
    let k = kit();
    let dir = k.dir.path();
    let kf = dir.join("k.key");
    dpp::sign::write_key_file(&kf, &key(0xE2), false).unwrap();
    assert!(Command::new(bin())
        .args(["sign", "--frame"])
        .arg(&k.frame)
        .args(["--select"])
        .arg(k.art.join("P1.diff"))
        .args(["--reject"])
        .arg(k.art.join("P2.diff"))
        .args(["--reason", "never shown", "--key"])
        .arg(&kf)
        .args(["--conceal", "rejections[0].reason", "--salts-out"])
        .arg(dir.join("salts.json"))
        .args(["--redaction-out"])
        .arg(dir.join("redaction.dpp.json"))
        .args(["--output"])
        .arg(dir.join("d2.dpp.json"))
        .status()
        .unwrap()
        .success());
    // Disclose WITHOUT revealing: package must not contain the plaintext.
    assert!(Command::new(bin())
        .args(["disclose", "--redaction"])
        .arg(dir.join("redaction.dpp.json"))
        .args(["--salts"])
        .arg(dir.join("salts.json"))
        .args(["--decision"])
        .arg(dir.join("d2.dpp.json"))
        .args(["--output"])
        .arg(dir.join("package.json"))
        .status()
        .unwrap()
        .success());
    let pkg = std::fs::read(dir.join("package.json")).unwrap();
    assert!(!String::from_utf8_lossy(&pkg).contains("never shown"));
    // And it still verifies (empty revelation is valid).
    let out = Command::new(bin())
        .args(["verify"])
        .arg(dir.join("package.json"))
        .args(["--kind", "disclosure", "--decision"])
        .arg(dir.join("d2.dpp.json"))
        .args(["--frame"])
        .arg(&k.frame)
        .args(["--artifacts"])
        .arg(&k.art)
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
fn forged_opening_proof_rejected() {
    let k = kit();
    let dir = k.dir.path();
    let kf = dir.join("k.key");
    dpp::sign::write_key_file(&kf, &key(0xE2), false).unwrap();
    assert!(Command::new(bin())
        .args(["sign", "--frame"])
        .arg(&k.frame)
        .args(["--select"])
        .arg(k.art.join("P1.diff"))
        .args(["--reject"])
        .arg(k.art.join("P2.diff"))
        .args(["--reason", "s3cr3t", "--key"])
        .arg(&kf)
        .args(["--conceal", "rejections[0].reason", "--salts-out"])
        .arg(dir.join("salts.json"))
        .args(["--redaction-out"])
        .arg(dir.join("redaction.dpp.json"))
        .args(["--output"])
        .arg(dir.join("d2.dpp.json"))
        .status()
        .unwrap()
        .success());
    assert!(Command::new(bin())
        .args(["disclose", "--redaction"])
        .arg(dir.join("redaction.dpp.json"))
        .args(["--salts"])
        .arg(dir.join("salts.json"))
        .args(["--decision"])
        .arg(dir.join("d2.dpp.json"))
        .args(["--prove-open", "rejections[0].reason", "--output"])
        .arg(dir.join("package.json"))
        .status()
        .unwrap()
        .success());
    // Forge s1.
    let mut pkg: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.join("package.json")).unwrap()).unwrap();
    pkg["proofs"][0]["s1"] = serde_json::json!("00".repeat(32));
    std::fs::write(dir.join("package.json"), serde_json::to_vec(&pkg).unwrap()).unwrap();
    let out = Command::new(bin())
        .args(["verify"])
        .arg(dir.join("package.json"))
        .args(["--kind", "disclosure", "--decision"])
        .arg(dir.join("d2.dpp.json"))
        .args(["--frame"])
        .arg(&k.frame)
        .args(["--artifacts"])
        .arg(&k.art)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn cross_attestation_equal_links_graph() {
    // Parent + child conceal the same reason text; DLEQ links them.
    // Frame is {P1,P2}: parent selects P2, child selects P1 (both full).
    let k = kit();
    let dir = k.dir.path();
    let cands = dpp::sign::frame_candidates_of(&k.frame).unwrap();
    let a = |n: &str| k.art.join(n);
    let raw = std::fs::read(&k.frame).unwrap();
    let env: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    use base64::{engine::general_purpose::STANDARD as B64, Engine};
    let stmt: serde_json::Value =
        serde_json::from_slice(&B64.decode(env["payload"].as_str().unwrap()).unwrap()).unwrap();
    let fh = dpp::frame::frame_hash(&stmt["predicate"]).unwrap();
    let mk = |kk: SigningKey, sel: &str, rej: &str, parents: &[String]| {
        dpp::sign::build_decision(
            &kk,
            &fh,
            &cands,
            &a(sel),
            &[dpp::sign::RejectionInput {
                candidate_path: a(rej),
                reason: "shared secret".into(),
                evidence_paths: vec![],
            }],
            &[],
            parents,
            "ai",
        )
        .unwrap()
    };
    // Parent selects P2 (P1 rejected); child selects P1 (P2 rejected).
    let (pe, ph) = {
        let (e, h) = dpp::sign::build_decision(
            &key(0xE2),
            &fh,
            &cands,
            &a("P2.diff"),
            &[dpp::sign::RejectionInput {
                candidate_path: a("P1.diff"),
                reason: "shared secret".into(),
                evidence_paths: vec![],
            }],
            &[],
            &[],
            "ai",
        )
        .unwrap();
        (e, h)
    };
    std::fs::write(dir.join("parent.dpp.json"), &pe).unwrap();
    let (ce, _ch) = mk(key(0xE3), "P1.diff", "P2.diff", &[ph]);
    std::fs::write(dir.join("child.dpp.json"), &ce).unwrap();
    // Redact both via library (same key family per file).
    let dec_pred = |p: &Path| {
        let raw = std::fs::read(p).unwrap();
        let env: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        let stmt: serde_json::Value =
            serde_json::from_slice(&B64.decode(env["payload"].as_str().unwrap()).unwrap()).unwrap();
        (
            stmt["predicate"].clone(),
            dpp::decision::decision_hash(&stmt["predicate"]).unwrap(),
        )
    };
    let (ppred, ph2) = dec_pred(&dir.join("parent.dpp.json"));
    let (cpred, ch2) = dec_pred(&dir.join("child.dpp.json"));
    let (prenv, psalts) = dpp::sign::build_redaction(
        &key(0xE2),
        &ph2,
        &ppred,
        &["rejections[0].reason".to_string()],
        5,
    )
    .unwrap();
    let (crenv, csalts) = dpp::sign::build_redaction(
        &key(0xE3),
        &ch2,
        &cpred,
        &["rejections[0].reason".to_string()],
        6,
    )
    .unwrap();
    std::fs::write(dir.join("pr.dpp.json"), &prenv).unwrap();
    std::fs::write(dir.join("cr.dpp.json"), &crenv).unwrap();
    let ps = dir.join("ps.json");
    let cs = dir.join("cs.json");
    std::fs::write(&ps, serde_json::to_vec(&psalts).unwrap()).unwrap();
    std::fs::write(&cs, serde_json::to_vec(&csalts).unwrap()).unwrap();
    // Disclose child with cross equal proof to parent.
    let left = "rejections[0].reason".to_string();
    let right = format!("{ph2}/rejections[0].reason");
    let out = Command::new(bin())
        .args(["disclose", "--redaction"])
        .arg(dir.join("cr.dpp.json"))
        .args(["--salts"])
        .arg(&cs)
        .args(["--decision"])
        .arg(dir.join("child.dpp.json"))
        .args(["--linked"])
        .arg(dir.join("pr.dpp.json"))
        .args(["--linked-salts"])
        .arg(&ps)
        .args(["--linked-decision"])
        .arg(dir.join("parent.dpp.json"))
        .args(["--dleq"])
        .arg(format!("{left}={right}"))
        .args(["--output"])
        .arg(dir.join("package.json"))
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
        .arg(dir.join("package.json"))
        .args(["--kind", "disclosure", "--decision"])
        .arg(dir.join("child.dpp.json"))
        .args(["--frame"])
        .arg(&k.frame)
        .args(["--parent"])
        .arg(dir.join("parent.dpp.json"))
        .args(["--artifacts"])
        .arg(&k.art)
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
fn golden_disclosure_fixtures() {
    let dir = tempfile::tempdir().unwrap();
    for f in ["policy.md", "P1.diff", "P2.diff"] {
        std::fs::copy(
            Path::new("fixtures/disclosure/art").join(f),
            dir.path().join(f),
        )
        .unwrap();
    }
    let g = |n: &str| Path::new("fixtures/disclosure").join(n);
    let mut cmd = Command::new(bin());
    cmd.args(["verify"])
        .arg(g("redaction.dpp.json"))
        .args(["--kind", "redaction", "--decision"])
        .arg(g("decision.dpp.json"))
        .args(["--frame"])
        .arg(g("frame.dpp.json"))
        .args(["--artifacts"])
        .arg(dir.path());
    let out = cmd.output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&out.stderr).to_string(),
        std::fs::read_to_string(g("verify-redaction.txt")).unwrap()
    );
    let mut cmd2 = Command::new(bin());
    cmd2.args(["verify"])
        .arg(g("package.json"))
        .args(["--kind", "disclosure", "--decision"])
        .arg(g("decision.dpp.json"))
        .args(["--frame"])
        .arg(g("frame.dpp.json"))
        .args(["--artifacts"])
        .arg(dir.path());
    let out2 = cmd2.output().unwrap();
    assert_eq!(out2.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&out2.stderr).to_string(),
        std::fs::read_to_string(g("verify-disclosure.txt")).unwrap()
    );
    // Kind mismatch: package is not a decision envelope.
    let mut cmd3 = Command::new(bin());
    cmd3.args(["verify"])
        .arg(g("package.json"))
        .args(["--kind", "decision"]);
    assert_eq!(cmd3.output().unwrap().status.code(), Some(1));
}
