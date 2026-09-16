//! Programmatic decision builder with `evaluations` / `execution_context`.
//!
//! The v1.2 CLI has no `--evaluate` flags (SPEC §32.2); this example is the
//! library path used by the orchestrated-agent demo for the Test Agent (D2).
//!
//! Usage:
//!   eval-decision --key K --frame F.dpp.json --select P1.diff
//!     [--reject P2.diff --reason "..." [--evidence E ...]]
//!     [--unresolved P3.diff [--note "..."]]
//!     [--eval P1.diff:test_suite:test_report.txt] (repeatable)
//!     [--model-id NAME] [--runtime R]
//!     [--actor-type ai] --output D2.dpp.json

use dpp::sign::{
    build_decision_parts, frame_candidates_of, load_signing_key, DecisionParts, EvaluationInput,
    ExecutionContextInput, RejectionInput, UnresolvedInput,
};
use std::path::PathBuf;
use std::process::ExitCode;

fn fail(m: &str) -> ExitCode {
    eprintln!("[FAIL] {m}");
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let get = |flag: &str| -> Option<String> {
        argv.windows(2)
            .find(|w| w[0] == flag)
            .map(|w| w[1].clone())
    };    // Repeatable ordered scope parse (subset of the sign grammar).
    let mut rejections: Vec<RejectionInput> = vec![];
    let mut unresolved: Vec<UnresolvedInput> = vec![];
    let mut evals: Vec<EvaluationInput> = vec![];
    let mut i = 0usize;
    while i < argv.len() {
        match argv[i].as_str() {
            "--reject" => {
                if i + 1 >= argv.len() {
                    return fail("--reject requires a value");
                }
                rejections.push(RejectionInput {
                    candidate_path: PathBuf::from(&argv[i + 1]),
                    reason: String::new(),
                    evidence_paths: vec![],
                });
                i += 2;
            }
            "--reason" => {
                if i + 1 >= argv.len() {
                    return fail("--reason requires a value");
                }
                let cur = match rejections.last_mut() {
                    Some(r) => r,
                    None => return fail("dangling --reason"),
                };
                if !cur.reason.is_empty() {
                    return fail("each --reject takes exactly one --reason");
                }
                cur.reason = argv[i + 1].clone();
                i += 2;
            }
            "--evidence" => {
                if i + 1 >= argv.len() {
                    return fail("--evidence requires a value");
                }
                let cur = match rejections.last_mut() {
                    Some(r) => r,
                    None => return fail("dangling --evidence"),
                };
                if cur.reason.is_empty() {
                    return fail("--evidence must follow its --reason");
                }
                cur.evidence_paths.push(PathBuf::from(&argv[i + 1]));
                i += 2;
            }
            "--unresolved" => {
                if i + 1 >= argv.len() {
                    return fail("--unresolved requires a value");
                }
                unresolved.push(UnresolvedInput {
                    candidate_path: PathBuf::from(&argv[i + 1]),
                    note: None,
                });
                i += 2;
            }
            "--note" => {
                if i + 1 >= argv.len() {
                    return fail("--note requires a value");
                }
                match unresolved.last_mut() {
                    Some(u) if u.note.is_none() => u.note = Some(argv[i + 1].clone()),
                    _ => return fail("dangling --note"),
                }
                i += 2;
            }
            "--eval" => {
                if i + 1 >= argv.len() {
                    return fail("--eval requires CANDIDATE:OPERATION:RESULT");
                }
                let parts: Vec<&str> = argv[i + 1].splitn(3, ':').collect();
                if parts.len() != 3 || parts.iter().any(|s| s.is_empty()) {
                    return fail("--eval must be CANDIDATE:OPERATION:RESULT");
                }
                evals.push(EvaluationInput {
                    candidate_path: PathBuf::from(parts[0]),
                    operation: parts[1].to_string(),
                    result_path: PathBuf::from(parts[2]),
                });
                i += 2;
            }
            _ => i += 1,
        }
    }

    let key_p = get("--key").unwrap_or_default();
    let frame_p = get("--frame").unwrap_or_default();
    let select_p = get("--select").unwrap_or_default();
    let output_p = get("--output").unwrap_or_default();
    if key_p.is_empty() || frame_p.is_empty() || select_p.is_empty() || output_p.is_empty() {
        return fail("--key, --frame, --select, --output are required");
    }
    let actor_type = get("--actor-type").unwrap_or_else(|| "ai".to_string());
    let key = match load_signing_key(PathBuf::from(key_p).as_path()) {
        Ok(k) => k,
        Err(e) => return fail(&e.to_string()),
    };
    let frame_path = PathBuf::from(frame_p);
    // frame_hash of the bound frame.
    let raw = match std::fs::read(&frame_path) {
        Ok(b) => b,
        Err(e) => return fail(&format!("cannot read frame: {e}")),
    };
    let frame_hash = (|| -> Result<String, dpp::errors::VerifyError> {
        let env = dpp::dsse::parse_envelope(&raw)?;
        let stmt = dpp::canonical::parse_strict_statement(&env.payload)?;
        let parsed = dpp::intoto::parse_statement(&stmt.value)?;
        dpp::frame::frame_hash(&parsed.predicate)
    })();
    let frame_hash = match frame_hash {
        Ok(h) => h,
        Err(e) => return fail(&e.to_string()),
    };
    let cands = match frame_candidates_of(&frame_path) {
        Ok(c) => c,
        Err(e) => return fail(&e.to_string()),
    };
    let exec = match (get("--model-id"), get("--runtime")) {
        (None, None) => None,
        (m, r) => Some(ExecutionContextInput {
            model_id: m,
            runtime_path: r.map(PathBuf::from),
        }),
    };
    // Touch parents: none for this helper (single-frame demo decisions).
    let parts = DecisionParts {
        rejections,
        unresolved,
        evaluations: evals,
        execution_context: exec,
        parent_hashes: vec![],
        actor_type,
    };
    match build_decision_parts(
        &key,
        &frame_hash,
        &cands,
        PathBuf::from(select_p).as_path(),
        &parts,
    ) {
        Ok((env, dh)) => {
            if let Err(e) = std::fs::write(&output_p, &env) {
                return fail(&format!("cannot write output: {e}"));
            }
            eprintln!("[OK] decision signed: {dh}");
            ExitCode::from(0)
        }
        Err(e) => fail(&e.to_string()),
    }
}
