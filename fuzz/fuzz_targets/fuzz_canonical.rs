#![no_main]

//! Fuzz the strict JSON canonicalization layer: duplicate detection,
//! strict statement parsing, and JCS. Asserts no-panic/no-hang only;
//! deeper paths get structured inputs from the seed corpus.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = dpp::canonical::check_no_duplicates(text);
    }
    let _ = dpp::canonical::parse_strict_statement(data);
    if let Ok(v) = serde_json::from_slice::<serde_json::Value>(data) {
        let _ = dpp::canonical::jcs_canonicalize(&v);
        let _ = dpp::canonical::reject_non_ijson(&v);
    }
});
