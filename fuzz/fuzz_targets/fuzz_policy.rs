#![no_main]

//! Fuzz policy-document and manifest parsing. No-panic/no-hang only.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(text) else {
        return;
    };
    let _ = dpp::policy::parse_policy(&v);
    let _ = dpp::manifest::parse_manifest(&v);
    let _ = dpp::redaction::parse_salts_file(std::path::Path::new("/nonexistent"));
    let _ = dpp::transparency::parse_proof(&v);
    let _ = dpp::transparency::parse_consistency_proof(&v);
    let _ = dpp::disclosure::parse_package(&v);
    let _ = dpp::identity::check_did_key_wellformed(text);
});
