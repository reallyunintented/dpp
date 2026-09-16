//! Programmatic counterfactual builder (SPEC §49).
//!
//! Counterfactual emission is programmatic-only: no CLI signing command or
//! flag produces counterfactuals. This example is the library path.
//! Verification happens later under `dpp verify --kind counterfactual`,
//! which fully verifies the referenced decision graph first.
//!
//! Usage:
//!   counterfactual --key K --decision D.dpp.json
//!     --candidate P2.diff --operation test_suite --result report.txt
//!     [--note "..."] [--actor-type ai] [--timestamp u]
//!     --output CF.dpp.json

use dpp::sign::{build_counterfactual, load_signing_key, CounterfactualInput};
use std::path::PathBuf;
use std::process::ExitCode;

fn fail(m: &str) -> ExitCode {
    eprintln!("[FAIL] {m}");
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let get = |flag: &str| -> Option<String> {
        argv.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
    };
    let key_p = get("--key").unwrap_or_default();
    let dec_p = get("--decision").unwrap_or_default();
    let cand_p = get("--candidate").unwrap_or_default();
    let op = get("--operation").unwrap_or_default();
    let res_p = get("--result").unwrap_or_default();
    let output_p = get("--output").unwrap_or_default();
    if key_p.is_empty()
        || dec_p.is_empty()
        || cand_p.is_empty()
        || op.is_empty()
        || res_p.is_empty()
        || output_p.is_empty()
    {
        return fail(
            "--key, --decision, --candidate, --operation, --result, --output are required",
        );
    }
    let actor_type = get("--actor-type").unwrap_or_else(|| "ai".to_string());
    let timestamp: i64 = match get("--timestamp") {
        Some(t) => t.parse().unwrap_or(-1),
        None => dpp::sign::current_timestamp(),
    };
    if timestamp < 0 {
        return fail("--timestamp must be non-negative");
    }
    let key = match load_signing_key(PathBuf::from(key_p).as_path()) {
        Ok(k) => k,
        Err(e) => return fail(&e.to_string()),
    };
    // Extract the referenced decision hash (no verification here; the
    // verifier binds it at --kind counterfactual time).
    let decision_hash = (|| -> Result<String, dpp::errors::VerifyError> {
        let raw = std::fs::read(&dec_p).map_err(|e| {
            dpp::errors::VerifyError::ParseError(format!("cannot read decision: {e}"))
        })?;
        let env = dpp::dsse::parse_envelope(&raw)?;
        let stmt = dpp::canonical::parse_strict_statement(&env.payload)?;
        let parsed = dpp::intoto::parse_statement(&stmt.value)?;
        dpp::decision::decision_hash(&parsed.predicate)
    })();
    let decision_hash = match decision_hash {
        Ok(h) => h,
        Err(e) => return fail(&e.to_string()),
    };
    let input = CounterfactualInput {
        decision_hash,
        candidate_path: PathBuf::from(cand_p),
        operation: op,
        result_path: PathBuf::from(res_p),
        note: get("--note"),
        actor_type,
        timestamp,
    };
    match build_counterfactual(&key, &input) {
        Ok(env) => {
            if let Err(e) = std::fs::write(&output_p, &env) {
                return fail(&format!("cannot write output: {e}"));
            }
            eprintln!("[OK] counterfactual signed.");
            ExitCode::from(0)
        }
        Err(e) => fail(&e.to_string()),
    }
}
