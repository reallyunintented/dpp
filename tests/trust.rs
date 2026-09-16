//! Trust policy tests (SPEC §46.5): authorized lists, transitive parent
//! authority, inline roles, DID-distinct quorum, 1.0/1.1 version contract,
//! and the multi-agent golden fixture end to end.

use dpp::sign::{
    build_approval, build_decision, build_frame, did_for_signing_key, frame_candidates_of,
    RejectionInput, UnresolvedInput,
};
use ed25519_dalek::SigningKey;
use std::path::PathBuf;
use std::process::Command;

fn key(b: u8) -> SigningKey {
    SigningKey::from_bytes(&[b; 32])
}

fn did(b: u8) -> String {
    did_for_signing_key(&key(b))
}

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_dpp"))
}

/// Chain: frame (fa) + leaf (L) + mid (M, parent leaf) + root (R, parent mid),
/// all fully accounting {P1,P2,P3}: select P1, reject P2 + evidence, P3 resolved.
struct Chain {
    dir: tempfile::TempDir,
    art: PathBuf,
    frame: PathBuf,
    leaf: PathBuf,
    mid: PathBuf,
    root: PathBuf,
}

fn decide(
    k: &SigningKey,
    fh: &str,
    cands: &std::collections::HashSet<String>,
    art: &Path,
    select: &str,
    parents: &[String],
) -> (Vec<u8>, String) {
    let others: Vec<&str> = ["P1.diff", "P2.diff", "P3.diff"]
        .into_iter()
        .filter(|n| *n != select)
        .collect();
    build_decision(
        k,
        fh,
        cands,
        &art.join(select),
        &[RejectionInput {
            candidate_path: art.join(others[0]),
            reason: "r".into(),
            evidence_paths: vec![art.join("test_log.txt")],
        }],
        &[UnresolvedInput {
            candidate_path: art.join(others[1]),
            note: None,
        }],
        parents,
        "ai",
    )
    .unwrap()
}

use std::path::Path;

fn chain() -> Chain {
    let dir = tempfile::tempdir().unwrap();
    let art = dir.path().join("art");
    std::fs::create_dir(&art).unwrap();
    for (n, c) in [
        ("policy.md", b"p".as_slice()),
        ("P1.diff", b"one".as_slice()),
        ("P2.diff", b"two".as_slice()),
        ("P3.diff", b"three".as_slice()),
        ("test_log.txt", b"log".as_slice()),
    ] {
        std::fs::write(art.join(n), c).unwrap();
    }
    let a = |n: &str| art.join(n);
    let (fenv, fh) = build_frame(
        &key(0xF1),
        &a("policy.md"),
        &[],
        &[a("P1.diff"), a("P2.diff"), a("P3.diff")],
        "system",
        1760000000,
    )
    .unwrap();
    let frame = dir.path().join("frame.dpp.json");
    std::fs::write(&frame, &fenv).unwrap();
    let cands = frame_candidates_of(&frame).unwrap();
    let (le, lh) = decide(&key(0xA1), &fh, &cands, &art, "P1.diff", &[]);
    let leaf = dir.path().join("leaf.dpp.json");
    std::fs::write(&leaf, &le).unwrap();
    let (me, mh) = decide(&key(0xA2), &fh, &cands, &art, "P1.diff", &[lh]);
    let mid = dir.path().join("mid.dpp.json");
    std::fs::write(&mid, &me).unwrap();
    let (re, _) = decide(&key(0xA3), &fh, &cands, &art, "P1.diff", &[mh]);
    let root = dir.path().join("root.dpp.json");
    std::fs::write(&root, &re).unwrap();
    Chain {
        dir,
        art,
        frame,
        leaf,
        mid,
        root,
    }
}

fn policy_doc(dir: &Path, name: &str, body: serde_json::Value) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, serde_json::to_vec(&body).unwrap()).unwrap();
    p
}

fn base_policy() -> serde_json::Value {
    serde_json::json!({
        "policy_version": "dpp-policy/1.1",
        "max_unresolved": 1,
        "authorized_frame_authorities": [did(0xF1)],
        "authorized_decision_actors": [did(0xA3)],
        "authorized_parent_actors": [did(0xA1), did(0xA2)],
        "roles": {"security": [did(0xA1)]},
        "required_roles": ["security"],
    })
}

fn policy_cmd(c: &Chain, policy: &Path, approvals: &[PathBuf]) -> Command {
    let mut cmd = Command::new(bin());
    cmd.args(["policy", "--decision"])
        .arg(&c.root)
        .args(["--frame"])
        .arg(&c.frame)
        .args(["--parent"])
        .arg(&c.leaf)
        .args(["--parent"])
        .arg(&c.mid)
        .args(["--artifacts"])
        .arg(&c.art)
        .args(["--policy"])
        .arg(policy);
    for a in approvals {
        cmd.arg("--approval").arg(a);
    }
    cmd
}

fn approval_for(
    dec_path: &Path,
    dir: &Path,
    name: &str,
    seed: u8,
    actor: &str,
    result: &str,
) -> PathBuf {
    let raw = std::fs::read(dec_path).unwrap();
    let env: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    use base64::{engine::general_purpose::STANDARD as B64, Engine};
    let stmt: serde_json::Value =
        serde_json::from_slice(&B64.decode(env["payload"].as_str().unwrap()).unwrap()).unwrap();
    let dh = dpp::decision::decision_hash(&stmt["predicate"]).unwrap();
    let aenv = build_approval(&key(seed), &dh, result, None, actor, 1760000005).unwrap();
    let p = dir.join(name);
    std::fs::write(&p, &aenv).unwrap();
    p
}

#[test]
fn trust_lists_pass_exit_0() {
    let c = chain();
    let p = policy_doc(c.dir.path(), "p.json", base_policy());
    let out = policy_cmd(&c, &p, &[]).output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn unauthorized_frame_authority_exit_3() {
    let c = chain();
    let mut b = base_policy();
    b["authorized_frame_authorities"] = serde_json::json!([did(0xFF)]);
    let p = policy_doc(c.dir.path(), "p.json", b);
    let out = policy_cmd(&c, &p, &[]).output().unwrap();
    assert_eq!(out.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&out.stderr).contains("unauthorized-frame-authority"));
}

#[test]
fn unauthorized_decision_actor_exit_3() {
    let c = chain();
    let mut b = base_policy();
    b["authorized_decision_actors"] = serde_json::json!([did(0xFF)]);
    let p = policy_doc(c.dir.path(), "p.json", b);
    let out = policy_cmd(&c, &p, &[]).output().unwrap();
    assert_eq!(out.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&out.stderr).contains("unauthorized-decision-actor"));
}

#[test]
fn unauthorized_transitive_parent_exit_3() {
    // Leaf (transitive, not direct) actor missing from the list.
    let c = chain();
    let mut b = base_policy();
    b["authorized_parent_actors"] = serde_json::json!([did(0xA2)]);
    let p = policy_doc(c.dir.path(), "p.json", b);
    let out = policy_cmd(&c, &p, &[]).output().unwrap();
    assert_eq!(out.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&out.stderr).contains("unauthorized-parent-actor"));
}

#[test]
fn unreferenced_parent_excluded_exit_0() {
    let c = chain();
    // Extra valid decision, never referenced: must not violate parent rule.
    let cands = frame_candidates_of(&c.frame).unwrap();
    let raw = std::fs::read(&c.frame).unwrap();
    let env: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    use base64::{engine::general_purpose::STANDARD as B64, Engine};
    let stmt: serde_json::Value =
        serde_json::from_slice(&B64.decode(env["payload"].as_str().unwrap()).unwrap()).unwrap();
    let fh = dpp::frame::frame_hash(&stmt["predicate"]).unwrap();
    let (ee2, _) = decide(&key(0xFF), &fh, &cands, &c.art, "P1.diff", &[]);
    let extra = c.dir.path().join("extra.dpp.json");
    std::fs::write(&extra, &ee2).unwrap();
    let p = policy_doc(c.dir.path(), "p.json", base_policy());
    let mut cmd = policy_cmd(&c, &p, &[]);
    cmd.arg("--parent").arg(&extra);
    let out = cmd.output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn missing_role_exit_3_and_unknown_role_exit_2() {
    let c = chain();
    let mut b = base_policy();
    b["required_roles"] = serde_json::json!(["forensics"]);
    // forensics undefined -> parse error exit 2; define it empty-membered? roles
    // require non-empty members, so use a defined-but-absent role instead.
    let p = policy_doc(c.dir.path(), "p.json", b);
    assert_eq!(
        policy_cmd(&c, &p, &[]).output().unwrap().status.code(),
        Some(2)
    );

    let mut b2 = base_policy();
    b2["roles"] = serde_json::json!({"security": [did(0xA1)], "forensics": [did(0xFF)]});
    b2["required_roles"] = serde_json::json!(["forensics"]);
    let p2 = policy_doc(c.dir.path(), "p2.json", b2);
    let out = policy_cmd(&c, &p2, &[]).output().unwrap();
    assert_eq!(out.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&out.stderr).contains("missing-specialist-role"));
}

#[test]
fn role_satisfied_via_approver_exit_0() {
    let c = chain();
    // Role member is an approver, not a parent actor.
    let mut b = base_policy();
    b["roles"] = serde_json::json!({"audit": [did(0xB1)]});
    b["required_roles"] = serde_json::json!(["audit"]);
    let p = policy_doc(c.dir.path(), "p.json", b);
    let a = approval_for(
        &c.root,
        c.dir.path(),
        "a.dpp.json",
        0xB1,
        "human",
        "approved",
    );
    let out = policy_cmd(&c, &p, &[a]).output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn quorum_two_distinct_humans_exit_0() {
    let c = chain();
    let mut b = base_policy();
    b["approval_quorum"] = serde_json::json!({"count": 2, "actor_type": "human"});
    let p = policy_doc(c.dir.path(), "p.json", b);
    let a1 = approval_for(
        &c.root,
        c.dir.path(),
        "a1.dpp.json",
        0xB1,
        "human",
        "approved",
    );
    let a2 = approval_for(
        &c.root,
        c.dir.path(),
        "a2.dpp.json",
        0xB2,
        "human",
        "approved",
    );
    let out = policy_cmd(&c, &p, &[a1, a2]).output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn quorum_single_approval_exit_3() {
    let c = chain();
    let mut b = base_policy();
    b["approval_quorum"] = serde_json::json!({"count": 2});
    let p = policy_doc(c.dir.path(), "p.json", b);
    let a1 = approval_for(
        &c.root,
        c.dir.path(),
        "a1.dpp.json",
        0xB1,
        "human",
        "approved",
    );
    let out = policy_cmd(&c, &p, &[a1]).output().unwrap();
    assert_eq!(out.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&out.stderr).contains("approval-quorum-unmet"));
}

#[test]
fn quorum_same_actor_twice_exit_3() {
    let c = chain();
    let mut b = base_policy();
    b["approval_quorum"] = serde_json::json!({"count": 2});
    let p = policy_doc(c.dir.path(), "p.json", b);
    // Same seed => same approver DID twice.
    let a1 = approval_for(
        &c.root,
        c.dir.path(),
        "a1.dpp.json",
        0xB1,
        "human",
        "approved",
    );
    let a2 = approval_for(
        &c.root,
        c.dir.path(),
        "a2.dpp.json",
        0xB1,
        "human",
        "approved",
    );
    let out = policy_cmd(&c, &p, &[a1, a2]).output().unwrap();
    assert_eq!(out.status.code(), Some(3));
}

#[test]
fn quorum_filters_nonhuman_and_rejected() {
    let c = chain();
    let mut b = base_policy();
    b["approval_quorum"] = serde_json::json!({"count": 2, "actor_type": "human"});
    let p = policy_doc(c.dir.path(), "p.json", b);
    let a1 = approval_for(
        &c.root,
        c.dir.path(),
        "a1.dpp.json",
        0xB1,
        "human",
        "approved",
    );
    let a2 = approval_for(&c.root, c.dir.path(), "a2.dpp.json", 0xB2, "ai", "approved");
    let a3 = approval_for(
        &c.root,
        c.dir.path(),
        "a3.dpp.json",
        0xB3,
        "human",
        "rejected",
    );
    let out = policy_cmd(&c, &p, &[a1, a2, a3]).output().unwrap();
    assert_eq!(out.status.code(), Some(3));
}

#[test]
fn v10_files_still_parse_and_trust_fields_rejected() {
    let c = chain();
    let p10 = policy_doc(
        c.dir.path(),
        "p10.json",
        serde_json::json!({"policy_version": "dpp-policy/1.0", "max_unresolved": 5}),
    );
    let out = policy_cmd(&c, &p10, &[]).output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let bad = policy_doc(
        c.dir.path(),
        "bad.json",
        serde_json::json!({"policy_version": "dpp-policy/1.0", "required_roles": ["x"]}),
    );
    assert_eq!(
        policy_cmd(&c, &bad, &[]).output().unwrap().status.code(),
        Some(2)
    );
}

#[test]
fn golden_trust_strict_passes_on_multi_agent_fixtures() {
    // Committed goldens end to end: D4 + human approval satisfy trust-strict.
    let dir = tempfile::tempdir().unwrap();
    for f in [
        "policy.md",
        "P1.diff",
        "P2.diff",
        "P3.diff",
        "test_log.txt",
        "scan.json",
        "test_report.txt",
    ] {
        std::fs::copy(
            Path::new("fixtures/multi-agent").join(f),
            dir.path().join(f),
        )
        .unwrap();
    }
    let g = |n: &str| Path::new("fixtures/multi-agent").join(n);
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
        .args(["--policy"])
        .arg("fixtures/policy/trust-strict.json")
        .args(["--approval"])
        .arg(g("approval.dpp.json"));
    let out = cmd.output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}
