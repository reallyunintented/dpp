//! RFC 8785 JCS conformance (SPEC §36).
//!
//! Inputs/expected outputs are the official RFC 8785 §3.2 vectors, copied
//! verbatim from the maintained implementation's resources into
//! `fixtures/jcs/`. No substitutes are invented.

use dpp::canonical::{check_no_duplicates, jcs_canonicalize, reject_non_ijson};
use serde_json::Value;

fn canon_file(stem: &str) -> Vec<u8> {
    let input = std::fs::read(format!("fixtures/jcs/{stem}.input.json")).unwrap();
    let expected = std::fs::read(format!("fixtures/jcs/{stem}.expected.json")).unwrap();
    let v: Value = serde_json::from_slice(&input).unwrap();
    let got = jcs_canonicalize(&v).unwrap();
    assert_eq!(got, expected, "JCS mismatch for {stem}");
    got
}

#[test]
fn rfc_example_section_322() {
    canon_file("rfc_example");
}

#[test]
fn rfc_sorting_section_323() {
    canon_file("rfc_sorting");
}

#[test]
fn duplicate_keys_rejected() {
    assert!(check_no_duplicates(r#"{"a":1,"a":2}"#).is_err());
    assert!(check_no_duplicates(r#"{"a":{"b":1,"b":2}}"#).is_err());
    // Same string as *values* is fine.
    assert!(check_no_duplicates(r#"{"a":"x","b":"x"}"#).is_ok());
    assert!(check_no_duplicates(r#"{"a":["x","x"]}"#).is_ok());
}

#[test]
fn unicode_sorting_and_escaping() {
    // Lone surrogates are rejected by the strict scanner.
    assert!(check_no_duplicates("{\"a\":\"\\ud800\"}").is_err());
    // Surrogate pair decodes and canonicalizes to the astral char.
    let v: Value = serde_json::from_str("\"\\ud83d\\ude00\"").unwrap();
    assert_eq!(jcs_canonicalize(&v).unwrap(), "\"😀\"".as_bytes());
}

#[test]
fn number_edges() {
    // -0 normalizes to "0" (ECMAScript Number::toString, RFC 8785 §3.2.2.3).
    let v: Value = serde_json::from_str("-0").unwrap();
    assert_eq!(jcs_canonicalize(&v).unwrap(), b"0");
    // Exponents normalized.
    let v: Value = serde_json::from_str("1E2").unwrap();
    assert_eq!(jcs_canonicalize(&v).unwrap(), b"100");
    let v: Value = serde_json::from_str("1e-27").unwrap();
    assert_eq!(jcs_canonicalize(&v).unwrap(), b"1e-27");
    // Integers stay integers.
    let v: Value = serde_json::from_str("4.50").unwrap();
    assert_eq!(jcs_canonicalize(&v).unwrap(), b"4.5");
}

#[test]
fn null_rejected_and_omitted_distinct_from_empty() {
    let nul: Value = serde_json::from_str(r#"{"a":null}"#).unwrap();
    assert!(reject_non_ijson(&nul).is_err());
    // Omitted vs empty input_set: both schema-valid, distinct hashes.
    let omitted = serde_json::json!({
        "policy_hash": "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        "candidate_set": ["sha256:ca7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"],
        "timestamp": 1,
        "frame_authority": {"id": "did:key:z6MkhaXgBZDvotDkT6LaY9WcxwqvYhommEddoP8rmLzyH8o8", "type": "system"}
    });
    let mut empty = omitted.clone();
    empty["input_set"] = serde_json::json!([]);
    assert!(dpp::frame::FramePredicate::parse(&omitted).is_ok());
    assert!(dpp::frame::FramePredicate::parse(&empty).is_ok());
    assert_ne!(
        dpp::frame::frame_hash(&omitted).unwrap(),
        dpp::frame::frame_hash(&empty).unwrap()
    );
}
