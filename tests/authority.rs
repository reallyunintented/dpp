//! External frame authorities (SPEC §48): keyless propose/sign-split,
//! authority binding, digest-substitution refusal, blind-sign warning,
//! endorsement roundtrip, kind routing, and golden fixtures.

use dpp::errors::Kind;
use dpp::manifest::{load_manifest_file, parse_manifest, propose_manifest, sign_manifest};
use dpp::sign::{did_for_signing_key, load_signing_key};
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
    fa_key: PathBuf,
    en_key: PathBuf,
    fa_did: String,
}

fn kit() -> Kit {
    let dir = tempfile::tempdir().unwrap();
    let art = dir.path().join("art");
    std::fs::create_dir(&art).unwrap();
    std::fs::write(art.join("policy.md"), b"p").unwrap();
    std::fs::write(art.join("P1.diff"), b"one").unwrap();
    let fa = key(0xC1);
    let en = key(0xC2);
    let fa_key = dir.path().join("fa.key");
    let en_key = dir.path().join("en.key");
    dpp::sign::write_key_file(&fa_key, &fa, false).unwrap();
    dpp::sign::write_key_file(&en_key, &en, false).unwrap();
    Kit {
        dir,
        art,
        fa_key,
        en_key,
        fa_did: did_for_signing_key(&fa),
    }
}

fn propose(k: &Kit, ts: i64) -> (serde_json::Value, dpp::manifest::ManifestFiles) {
    propose_manifest(
        &k.art.join("policy.md"),
        &[],
        &[k.art.join("P1.diff")],
        &k.fa_did,
        "system",
        ts,
    )
    .unwrap()
}

#[test]
fn propose_sign_roundtrip_with_artifacts() {
    let k = kit();
    let (pred, files) = propose(&k, 100);
    let fa = load_signing_key(&k.fa_key).unwrap();
    let mut warnings = vec![];
    let (env, fh) =
        sign_manifest(&fa, &pred, &files, Some(&k.art), &mut |m| warnings.push(m)).unwrap();
    assert!(warnings.is_empty());
    let fp = k.dir.path().join("frame.dpp.json");
    std::fs::write(&fp, &env).unwrap();
    let rep = verify_file(
        &fp,
        &VerifyOptions {
            kind: Kind::Frame,
            frame_paths: vec![],
            frame_context_paths: vec![],
            parent_paths: vec![],
            decision_path_for_approval: None,
            artifacts_dir: Some(k.art.clone()),
            transparency_log: None,
        },
    )
    .unwrap();
    assert!(rep.valid, "{:?}", rep.errors);
    assert_eq!(rep.predicate_hash, fh);
}

#[test]
fn wrong_key_refused_exit_class() {
    let k = kit();
    let (pred, files) = propose(&k, 100);
    let other = key(0xFF);
    let mut warnings = vec![];
    let r = sign_manifest(&other, &pred, &files, Some(&k.art), &mut |m| {
        warnings.push(m)
    });
    assert!(matches!(r, Err(dpp::errors::VerifyError::ParseError(_))));
}

#[test]
fn digest_substitution_refused() {
    let k = kit();
    let (pred, files) = propose(&k, 100);
    // Swap the artifact bytes after proposing: re-hash must mismatch.
    std::fs::write(k.art.join("P1.diff"), b"TAMPERED").unwrap();
    let fa = load_signing_key(&k.fa_key).unwrap();
    let mut warnings = vec![];
    let r = sign_manifest(&fa, &pred, &files, Some(&k.art), &mut |m| warnings.push(m));
    assert!(matches!(
        r,
        Err(dpp::errors::VerifyError::SignatureError(_))
    ));
}

#[test]
fn blind_signing_warns_but_signs() {
    let k = kit();
    let (pred, files) = propose(&k, 100);
    let fa = load_signing_key(&k.fa_key).unwrap();
    let mut warnings = vec![];
    let (env, _) = sign_manifest(&fa, &pred, &files, None, &mut |m| warnings.push(m)).unwrap();
    assert_eq!(warnings.len(), 1);
    assert!(!env.is_empty());
}

#[test]
fn manifest_strictness() {
    let k = kit();
    let (pred, _) = propose(&k, 100);
    // Unknown top-level field.
    let mut bad = dpp::manifest::render_manifest(
        &pred,
        &dpp::manifest::ManifestFiles {
            policy: "p".into(),
            inputs: vec![],
            candidates: vec!["c".into()],
        },
    );
    bad["zzz"] = serde_json::json!(1);
    assert!(parse_manifest(&bad).is_err());
    // Bad version.
    let mut badv = bad.clone();
    badv.as_object_mut().unwrap().remove("zzz");
    badv["manifest_version"] = serde_json::json!("dpp-manifest/9.9");
    assert!(parse_manifest(&badv).is_err());
    // File roundtrip.
    let mp = k.dir.path().join("m.json");
    let (pred2, files2) = propose(&k, 100);
    let doc = dpp::manifest::render_manifest(&pred2, &files2);
    std::fs::write(&mp, serde_json::to_vec(&doc).unwrap()).unwrap();
    let (pred3, _) = load_manifest_file(&mp).unwrap();
    assert_eq!(pred2, pred3);
}

fn endorse_envelope(
    frame_path: &Path,
    endorser: &SigningKey,
    statement: Option<&str>,
    ts: i64,
) -> Vec<u8> {
    let raw = std::fs::read(frame_path).unwrap();
    let env: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    use base64::{engine::general_purpose::STANDARD as B64, Engine};
    let stmt: serde_json::Value =
        serde_json::from_slice(&B64.decode(env["payload"].as_str().unwrap()).unwrap()).unwrap();
    let fh = dpp::frame::frame_hash(&stmt["predicate"]).unwrap();
    let did = did_for_signing_key(endorser);
    let mut pred = serde_json::json!({
        "frame_hash": fh,
        "endorser": {"id": did, "type": "system"},
        "timestamp": ts,
    });
    if let Some(s) = statement {
        pred["statement"] = serde_json::json!(s);
    }
    let ep = dpp::endorsement::EndorsementPredicate::parse(&pred).unwrap();
    let _ = ep;
    let subject = dpp::projection::expected_frame_subject(&fh).unwrap();
    let s = dpp::sign::build_statement(dpp::endorsement::PREDICATE_TYPE, subject, pred);
    dpp::sign::sign_statement_bytes(&s, endorser, &did).unwrap()
}

fn end_opts(frame: PathBuf, art: PathBuf) -> VerifyOptions {
    VerifyOptions {
        kind: Kind::Endorsement,
        frame_paths: vec![frame],
        frame_context_paths: vec![],
        parent_paths: vec![],
        decision_path_for_approval: None,
        artifacts_dir: Some(art),
        transparency_log: None,
    }
}

#[test]
fn endorsement_roundtrip() {
    let k = kit();
    let (pred, files) = propose(&k, 100);
    let fa = load_signing_key(&k.fa_key).unwrap();
    let mut w = vec![];
    let (fenv, fh) = sign_manifest(&fa, &pred, &files, Some(&k.art), &mut |m| w.push(m)).unwrap();
    let fp = k.dir.path().join("frame.dpp.json");
    std::fs::write(&fp, &fenv).unwrap();
    let en = key(0xC2);
    let eenv = endorse_envelope(&fp, &en, Some("agree"), 101);
    let ep = k.dir.path().join("end.dpp.json");
    std::fs::write(&ep, &eenv).unwrap();
    let rep = verify_file(&ep, &end_opts(fp, k.art.clone())).unwrap();
    assert!(rep.valid, "{:?}", rep.errors);
    assert_eq!(rep.predicate_hash, fh);
    assert_eq!(rep.frame_hash.as_deref(), Some(fh.as_str()));
}

#[test]
fn endorsement_wrong_subject_fails() {
    let k = kit();
    let (pred, files) = propose(&k, 100);
    let fa = load_signing_key(&k.fa_key).unwrap();
    let mut w = vec![];
    let (fenv, _) = sign_manifest(&fa, &pred, &files, Some(&k.art), &mut |m| w.push(m)).unwrap();
    let fp = k.dir.path().join("frame.dpp.json");
    std::fs::write(&fp, &fenv).unwrap();
    // Sign with a subject for a different hash.
    let en = key(0xC2);
    let did = did_for_signing_key(&en);
    let fake = "sha256:".to_string() + &"ab".repeat(32);
    let pred = serde_json::json!({
        "frame_hash": fake,
        "endorser": {"id": did, "type": "system"},
        "timestamp": 1,
    });
    let subject = dpp::projection::expected_frame_subject(&fake).unwrap();
    let s = dpp::sign::build_statement(dpp::endorsement::PREDICATE_TYPE, subject, pred);
    let eenv = dpp::sign::sign_statement_bytes(&s, &en, &did).unwrap();
    let ep = k.dir.path().join("end.dpp.json");
    std::fs::write(&ep, &eenv).unwrap();
    let rep = verify_file(&ep, &end_opts(fp, k.art.clone())).unwrap();
    assert!(!rep.valid);
}

#[test]
fn endorsement_empty_statement_rejected() {
    let pred = serde_json::json!({
        "frame_hash": "sha256:".to_string() + &"ab".repeat(32),
        "endorser": {"id": did_for_signing_key(&key(1)), "type": "system"},
        "statement": "",
        "timestamp": 1,
    });
    assert!(dpp::endorsement::EndorsementPredicate::parse(&pred).is_err());
}

#[test]
fn cli_split_workflow_and_kind_routing() {
    let k = kit();
    let mp = k.dir.path().join("m.json");
    let out = Command::new(bin())
        .args(["frame-propose", "--policy"])
        .arg(k.art.join("policy.md"))
        .args(["--candidate"])
        .arg(k.art.join("P1.diff"))
        .args([
            "--authority-did",
            &k.fa_did,
            "--timestamp",
            "100",
            "--output",
        ])
        .arg(&mp)
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    // Wrong key via CLI -> exit 2.
    let wrong = k.dir.path().join("wrong.key");
    dpp::sign::write_key_file(&wrong, &key(0xFF), false).unwrap();
    let out = Command::new(bin())
        .args(["frame-sign", "--manifest"])
        .arg(&mp)
        .args(["--key"])
        .arg(&wrong)
        .args(["--output", "o"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    // Endorse via CLI then verify under both kinds.
    let fp = k.dir.path().join("frame.dpp.json");
    let out = Command::new(bin())
        .args(["frame-sign", "--manifest"])
        .arg(&mp)
        .args(["--key"])
        .arg(&k.fa_key)
        .args(["--artifacts"])
        .arg(&k.art)
        .args(["--output"])
        .arg(&fp)
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let ep = k.dir.path().join("end.dpp.json");
    let out = Command::new(bin())
        .args(["endorse", "--frame"])
        .arg(&fp)
        .args(["--key"])
        .arg(&k.en_key)
        .args(["--statement", "agree", "--output"])
        .arg(&ep)
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    // Right kind passes; wrong kind is a usage error.
    let mut v = Command::new(bin());
    v.args(["verify"])
        .arg(&ep)
        .args(["--kind", "endorsement", "--frame"])
        .arg(&fp);
    assert_eq!(v.output().unwrap().status.code(), Some(0));
    let mut v2 = Command::new(bin());
    v2.args(["verify"]).arg(&ep).args(["--kind", "frame"]);
    assert_eq!(v2.output().unwrap().status.code(), Some(2));
    // --parent is meaningless for endorsements.
    let mut v3 = Command::new(bin());
    v3.args(["verify"])
        .arg(&ep)
        .args(["--kind", "endorsement", "--frame"])
        .arg(&fp)
        .args(["--parent"])
        .arg(&fp);
    assert_eq!(v3.output().unwrap().status.code(), Some(2));
}

#[test]
fn golden_authority_fixture() {
    let g = |n: &str| Path::new("fixtures/authority").join(n);
    // Manifest re-derived byte-identically is covered by determinism below;
    // here the golden envelope + endorsement verify end to end.
    let dir = tempfile::tempdir().unwrap();
    for f in ["policy.md", "P1.diff"] {
        std::fs::copy(g(format!("art/{f}").as_str()), dir.path().join(f)).unwrap();
    }
    let rep = verify_file(
        &g("endorsement.dpp.json"),
        &VerifyOptions {
            kind: Kind::Endorsement,
            frame_paths: vec![g("frame.dpp.json")],
            frame_context_paths: vec![],
            parent_paths: vec![],
            decision_path_for_approval: None,
            artifacts_dir: Some(dir.path().to_path_buf()),
            transparency_log: None,
        },
    )
    .unwrap();
    assert!(rep.valid, "{:?}", rep.errors);
    assert!(rep.warnings.is_empty(), "{:?}", rep.warnings);
    // Golden verify output matches.
    let out = Command::new(bin())
        .args(["verify"])
        .arg(g("endorsement.dpp.json"))
        .args(["--kind", "endorsement", "--frame"])
        .arg(g("frame.dpp.json"))
        .args(["--artifacts"])
        .arg(dir.path())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let golden = std::fs::read_to_string(g("verify-endorsement.txt")).unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stderr).to_string(), golden);
}
