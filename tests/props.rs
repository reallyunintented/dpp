//! Property tests (proptest): roundtrip invariants, scanner agreement,
//! Merkle/ZK properties over random inputs, and no-panic parser robustness.
//!
//! Tune case counts with PROPTEST_CASES (default 256).

use dpp::canonical::{check_no_duplicates, jcs_canonicalize};
use proptest::prelude::*;
use serde_json::Value;

fn arb_json() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        any::<i64>().prop_map(Value::from),
        any::<f64>()
            .prop_filter_map("finite", serde_json::Number::from_f64)
            .prop_map(Value::from),
        ".*".prop_map(Value::String),
    ];
    leaf.prop_recursive(4, 16, 6, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..4).prop_map(Value::Array),
            prop::collection::hash_map(".*", inner, 0..4)
                .prop_map(|m| Value::Object(m.into_iter().collect())),
        ]
    })
}

proptest! {
    /// JCS is a fixpoint: canonicalize(parse(canonicalize(v))) is stable,
    /// and object keys come out sorted.
    #[test]
    fn jcs_fixpoint_sorted(v in arb_json()) {
        let c1 = jcs_canonicalize(&v).unwrap();
        let back: Value = serde_json::from_slice(&c1).unwrap();
        let c2 = jcs_canonicalize(&back).unwrap();
        prop_assert_eq!(&c1, &c2);
        // Keys sorted at top level: recompute with reversed insertion order.
        if let Value::Object(map) = &back {
            let rev: serde_json::Map<String, Value> =
                map.iter().rev().map(|(k, v)| (k.clone(), v.clone())).collect();
            prop_assert_eq!(&jcs_canonicalize(&Value::Object(rev)).unwrap(), &c1);
        }
    }

    /// The duplicate scanner never rejects canonical output.
    #[test]
    fn scanner_accepts_canonical(v in arb_json()) {
        let c1 = jcs_canonicalize(&v).unwrap();
        let text = std::str::from_utf8(&c1).unwrap();
        prop_assert!(check_no_duplicates(text).is_ok());
    }

    /// Duplicating a top-level key textually is always rejected.
    #[test]
    fn scanner_rejects_injected_dup(
        kvs in prop::collection::hash_map("[a-z]{1,8}", any::<i64>(), 1..4)
    ) {
        let mut text = String::from("{");
        for (i, (k, v)) in kvs.iter().enumerate() {
            if i > 0 {
                text.push(',');
            }
            text.push_str(&format!("{k:?}:{v}"));
        }
        let first = kvs.keys().next().unwrap();
        text.push_str(&format!(",{first:?}:0"));
        text.push('}');
        prop_assert!(check_no_duplicates(&text).is_err());
    }

    /// Merkle inclusion holds at random sizes; any tampered leaf fails.
    #[test]
    fn merkle_random(n in 1usize..32) {
        let leaves: Vec<[u8; 32]> = (0..n as u64)
            .map(|i| {
                let mut b = [0u8; 32];
                b[..8].copy_from_slice(&i.to_ne_bytes());
                b[8..16].copy_from_slice(&n.to_ne_bytes());
                let mut h = sha2::Sha256::new();
                use sha2::Digest;
                h.update(b"leaf");
                h.update(b);
                h.finalize().into()
            })
            .collect();
        let root = dpp::transparency::tree_root(&leaves).unwrap();
        let idx = n / 2;
        let proof = dpp::transparency::inclusion_proof(&leaves, idx).unwrap();
        prop_assert!(dpp::transparency::verify_proof_path(&leaves[idx], idx as u64, n as u64, &proof, &root));
        let mut bad = leaves[idx];
        bad[0] ^= 0xFF;
        prop_assert!(!dpp::transparency::verify_proof_path(&bad, idx as u64, n as u64, &proof, &root));
        // Consistency for a random split point.
        let old = 1 + (n - 1) / 2;
        let cproof = dpp::transparency::consistency_proof(&leaves, old).unwrap();
        let old_root = dpp::transparency::tree_root(&leaves[..old]).unwrap();
        prop_assert!(dpp::transparency::verify_consistency(&leaves, &old_root, old, &cproof, &root));
    }

    /// ZK proofs verify for random scalars; single-scalar mutations fail.
    #[test]
    fn zk_random(m in any::<u64>(), r in any::<u64>(), a in any::<u64>()) {
        use curve25519_dalek::scalar::Scalar;
        let (m, r, a1, a2) = (Scalar::from(m), Scalar::from(r), Scalar::from(a), Scalar::from(a ^ 0x9e37));
        let p = dpp::zk::prove_opening(&m, &r, &a1, &a2);
        prop_assert!(dpp::zk::verify_opening(&p));
        // A forged scalar breaks the verification equation (forgery would
        // require solving the discrete log).
        let mut bad = p.clone();
        bad.s1[0] ^= 0x01;
        prop_assert!(!dpp::zk::verify_opening(&bad));
    }

    /// Parsers never panic on arbitrary JSON: they return Ok or Err.
    #[test]
    fn parsers_no_panic_json(v in arb_json()) {
        let _ = dpp::policy::parse_policy(&v);
        let _ = dpp::frame::FramePredicate::parse(&v);
        let _ = dpp::decision::DecisionPredicate::parse(&v);
        let _ = dpp::approval::ApprovalPredicate::parse(&v);
        let _ = dpp::endorsement::EndorsementPredicate::parse(&v);
        let _ = dpp::counterfactual::CounterfactualPredicate::parse(&v);
        let _ = dpp::redaction::RedactionPredicate::parse(&v);
        let _ = dpp::witness::WitnessPredicate::parse(&v);
        let _ = dpp::revocation::RevocationPredicate::parse(&v);
        let _ = dpp::transparency::parse_proof(&v);
        let _ = dpp::transparency::parse_consistency_proof(&v);
        let _ = dpp::disclosure::parse_package(&v);
        let _ = dpp::manifest::parse_manifest(&v);
        let _ = dpp::canonical::reject_non_ijson(&v);
    }

    /// Same for text built from JSON syntax and near-whitespace, which random
    /// bytes rarely produce. The scanner must also terminate.
    #[test]
    fn scanner_terminates_on_json_like_text(
        text in "[\\[\\]{}:,\"\\\\ \\t\\n\\r\\x0B\\x0C0-9a-u]{0,40}"
    ) {
        let _ = dpp::canonical::check_no_duplicates(&text);
        let _ = dpp::canonical::parse_strict_statement(text.as_bytes());
    }

    /// Byte-level entry points never panic on arbitrary bytes/strings.
    #[test]
    fn parsers_no_panic_bytes(data in prop::collection::vec(any::<u8>(), 0..512)) {
        let _ = dpp::dsse::parse_envelope(&data);
        if let Ok(text) = std::str::from_utf8(&data) {
            let _ = dpp::canonical::check_no_duplicates(text);
            let _ = dpp::canonical::parse_strict_statement(&data);
        }
    }
}
