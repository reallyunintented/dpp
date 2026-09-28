#![no_main]

//! Fuzz DSSE envelope parsing plus the statement/predicate parsers stacked
//! beneath it. No-panic/no-hang only.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(env) = dpp::dsse::parse_envelope(data) else {
        return;
    };
    let Ok(stmt) = dpp::canonical::parse_strict_statement(&env.payload) else {
        return;
    };
    let Ok(parsed) = dpp::intoto::parse_statement(&stmt.value) else {
        return;
    };
    let _ = dpp::frame::FramePredicate::parse(&parsed.predicate);
    let _ = dpp::decision::DecisionPredicate::parse(&parsed.predicate);
    let _ = dpp::approval::ApprovalPredicate::parse(&parsed.predicate);
    let _ = dpp::endorsement::EndorsementPredicate::parse(&parsed.predicate);
    let _ = dpp::counterfactual::CounterfactualPredicate::parse(&parsed.predicate);
    let _ = dpp::redaction::RedactionPredicate::parse(&parsed.predicate);
    let _ = dpp::witness::WitnessPredicate::parse(&parsed.predicate);
    let _ = dpp::revocation::RevocationPredicate::parse(&parsed.predicate);
});
