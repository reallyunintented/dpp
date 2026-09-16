//! Phase 5 hardening: public exit-code contract, verification-report
//! shape conformance against `schema/verification-report.json`, and
//! resource-limit refusal (all map to exit code 2).

use dpp::errors::VerifyError;
use std::path::PathBuf;

#[test]
fn exit_code_contract() {
    let exit2 = [
        VerifyError::ParseError("x".into()),
        VerifyError::UnsupportedError("x".into()),
        VerifyError::ResourceLimitError("x".into()),
        VerifyError::KindMismatch("x".into()),
    ];
    for e in exit2 {
        assert_eq!(e.exit_code(), 2, "{e:?}");
    }
    let exit1 = [
        VerifyError::SignatureError("x".into()),
        VerifyError::CanonicalityError("x".into()),
        VerifyError::SchemaError("x".into()),
        VerifyError::IdentityBindingError("x".into()),
        VerifyError::HashBindingError("x".into()),
        VerifyError::FrameBindingError("x".into()),
        VerifyError::CandidateAccountingError("x".into()),
        VerifyError::ParentGraphError("x".into()),
        VerifyError::EvidenceError("x".into()),
        VerifyError::SubjectProjectionError("x".into()),
    ];
    for e in exit1 {
        assert_eq!(e.exit_code(), 1, "{e:?}");
    }
}

#[test]
fn report_shape_matches_published_schema() {
    // Every field the published schema requires must always be rendered,
    // including for frame/approval reports (which omit counts/frame_hash).
    let schema: serde_json::Value =
        serde_json::from_slice(&std::fs::read("schema/verification-report.json").unwrap()).unwrap();
    let required: Vec<String> = schema["required"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert!(schema["properties"]["counts"].is_object());

    let dir = tempfile::tempdir().unwrap();
    let art = dir.path().join("art");
    std::fs::create_dir(&art).unwrap();
    std::fs::write(art.join("policy.md"), b"p").unwrap();
    std::fs::write(art.join("P1.diff"), b"one").unwrap();
    let key = ed25519_dalek::SigningKey::from_bytes(&[0x77; 32]);
    let (env, _) = dpp::sign::build_frame(
        &key,
        &art.join("policy.md"),
        &[],
        &[art.join("P1.diff")],
        "system",
        1760000000,
    )
    .unwrap();
    let fp = dir.path().join("frame.dpp.json");
    std::fs::write(&fp, &env).unwrap();
    let rep = dpp::verify::verify_file(
        &fp,
        &dpp::verify::VerifyOptions {
            kind: dpp::errors::Kind::Frame,
            frame_paths: vec![],
            frame_context_paths: vec![],
            parent_paths: vec![],
            decision_path_for_approval: None,
            artifacts_dir: Some(art),
            transparency_log: None,
        },
    )
    .unwrap();
    assert!(rep.valid);
    let v = dpp::verify::render_json_report(&rep);
    let obj = v.as_object().unwrap();
    for f in &required {
        assert!(obj.contains_key(f), "report missing required field: {f}");
    }
    // No prohibited nulls; N/A fields omitted, not null.
    assert!(v.get("counts").is_none());
    assert!(v.get("decision_hash").is_none());
    assert_eq!(v["report_version"], "dpp-report/1.0");
}

#[test]
fn too_many_supplied_attestations_refused() {
    let paths: Vec<PathBuf> = (0..101)
        .map(|i| PathBuf::from(format!("f{i}.json")))
        .collect();
    let r = dpp::graph::index_supplied(&paths, &[], &|_| {
        panic!("must refuse before verifying");
    });
    assert!(matches!(r, Err(VerifyError::ResourceLimitError(_))));
}

#[test]
fn oversized_envelope_refused() {
    let big = vec![b'x'; dpp::dsse::MAX_ENVELOPE_BYTES + 1];
    let r = dpp::dsse::parse_envelope(&big);
    assert!(matches!(r, Err(VerifyError::ResourceLimitError(_))));
}

#[test]
fn key_permission_refused() {
    let dir = tempfile::tempdir().unwrap();
    let kp = dir.path().join("k.key");
    let key = dpp::sign::generate_key(None).unwrap();
    dpp::sign::write_key_file(&kp, &key, false).unwrap();
    // write_key_file sets 0600; loosen and confirm refusal.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&kp, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(dpp::sign::load_signing_key(&kp).is_err());
    }
}

#[test]
fn symlink_artifact_refused_at_signing() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("real.txt");
    std::fs::write(&target, b"data").unwrap();
    let link = dir.path().join("link.txt");
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(dpp::sign::hash_artifact_path(&link).is_err());
    }
}

#[test]
fn fixtures_dpp_golden_pair_verifies() {
    // Minimal committed golden pair (single-candidate frame + decision).
    let dec = dpp::verify::verify_file(
        std::path::Path::new("fixtures/dpp/decision.dpp.json"),
        &dpp::verify::VerifyOptions {
            kind: dpp::errors::Kind::Decision,
            frame_paths: vec![std::path::PathBuf::from("fixtures/dpp/frame.dpp.json")],
            frame_context_paths: vec![],
            parent_paths: vec![],
            decision_path_for_approval: None,
            artifacts_dir: None,
            transparency_log: None,
        },
    )
    .unwrap();
    assert!(dec.valid, "{:?}", dec.errors);
    assert!(dec.warnings.iter().any(|w| w.code == "no-artifacts"));
}
