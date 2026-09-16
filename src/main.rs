use clap::Parser;
use dpp::cli::{Cli, Command};
use dpp::errors::{Kind, VerifyError};
use dpp::verify::{ok_lines_for, render_json_report, render_text_report, VerifyOptions};
use std::io::Write;
use std::process::ExitCode;

fn main() -> ExitCode {
    // `dpp sign` is order-sensitive (reject-scope grammar); parse manually.
    let raw: Vec<String> = std::env::args().collect();
    if raw.get(1).map(String::as_str) == Some("sign") {
        return run_sign(&raw[2..]);
    }
    let cli = Cli::parse();
    match cli.command {
        Command::Verify(args) => run_verify(args),
        Command::Frame(args) => run_frame(args),
        Command::Approve(args) => run_approve(args),
        Command::Keygen(args) => run_keygen(args),
    }
}

fn cli_fail(msg: &str) -> ExitCode {
    let _ = writeln!(std::io::stderr(), "[FAIL] {msg}");
    ExitCode::from(2)
}

// --- keygen ---

fn run_keygen(args: dpp::cli::KeygenArgs) -> ExitCode {
    if args.key_type != "ed25519" {
        return cli_fail("--type must be ed25519");
    }
    let output = match args.output {
        Some(p) => p,
        None => return cli_fail("--output is required"),
    };
    match dpp::sign::generate_key(args.seed_hex.as_deref()) {
        Ok(key) => {
            if let Err(e) = dpp::sign::write_key_file(&output, &key, args.encrypt) {
                return cli_fail(&e.to_string());
            }
            println!("{}", dpp::sign::did_for_signing_key(&key));
            ExitCode::from(0)
        }
        Err(e) => cli_fail(&e.to_string()),
    }
}

// --- frame ---

fn run_frame(args: dpp::cli::FrameArgs) -> ExitCode {
    let policy = match args.policy {
        Some(p) => p,
        None => return cli_fail("--policy is required"),
    };
    let key_path = match args.key {
        Some(p) => p,
        None => return cli_fail("--key is required"),
    };
    let output = match args.output {
        Some(p) => p,
        None => return cli_fail("--output is required"),
    };
    if !["system", "ai", "human"].contains(&args.authority_type.as_str()) {
        return cli_fail("--authority-type must be system|ai|human");
    }
    if args.candidate.is_empty() {
        return cli_fail("at least one --candidate is required");
    }
    let timestamp = match args.timestamp {
        Some(t) if t >= 0 => t,
        Some(_) => return cli_fail("--timestamp must be non-negative"),
        None => dpp::sign::current_timestamp(),
    };
    let key = match dpp::sign::load_signing_key(&key_path) {
        Ok(k) => k,
        Err(e) => return cli_fail(&e.to_string()),
    };
    match dpp::sign::build_frame(
        &key,
        &policy,
        &args.input,
        &args.candidate,
        &args.authority_type,
        timestamp,
    ) {
        Ok((env, fh)) => {
            if let Err(e) = std::fs::write(&output, &env) {
                return cli_fail(&format!("cannot write output: {e}"));
            }
            let _ = writeln!(std::io::stderr(), "[OK] frame signed: {fh}");
            ExitCode::from(0)
        }
        Err(e) => cli_fail(&e.to_string()),
    }
}

// --- sign (manual ordered parser) ---

fn run_sign(argv: &[String]) -> ExitCode {
    if argv.iter().any(|a| a == "--help" || a == "-h") {
        let _ = writeln!(std::io::stderr(), "{}", dpp::sign::sign_usage());
        return ExitCode::from(0);
    }
    let req = match dpp::sign::parse_sign_args(argv) {
        Ok(r) => r,
        Err(e) => return cli_fail(&e.to_string()),
    };
    if let Err(e) = run_sign_request(&req) {
        // Dependency verification failures are exit 1; usage/malformed exit 2.
        let code = match &e {
            VerifyError::SignatureError(_)
            | VerifyError::SchemaError(_)
            | VerifyError::CanonicalityError(_)
            | VerifyError::IdentityBindingError(_)
            | VerifyError::HashBindingError(_)
            | VerifyError::FrameBindingError(_)
            | VerifyError::CandidateAccountingError(_)
            | VerifyError::ParentGraphError(_)
            | VerifyError::EvidenceError(_)
            | VerifyError::SubjectProjectionError(_) => 1,
            _ => e.exit_code() as u8,
        };
        let _ = writeln!(std::io::stderr(), "[FAIL] {e}");
        return ExitCode::from(code);
    }
    ExitCode::from(0)
}

fn run_sign_request(req: &dpp::sign::SignRequest) -> Result<(), VerifyError> {
    let key = dpp::sign::load_signing_key(&req.key)?;
    // 1. Recursively verify the referenced graph BEFORE signing.
    let frame_hash = dpp::sign::pre_verify_decision_graph(
        &req.frame,
        &req.frame_context,
        &req.parent_decisions,
        &req.parents,
        req.artifacts.as_deref(),
    )
    .map_err(|e| match e {
        // Missing/invalid dependencies block signing (exit 1 path).
        VerifyError::ParseError(m) => VerifyError::SignatureError(m),
        other => other,
    })?;
    // 2. Record each --parent-decision as a hash reference.
    let mut parent_hashes = Vec::with_capacity(req.parent_decisions.len());
    for pd in &req.parent_decisions {
        parent_hashes.push(dpp::sign::parent_hash_of(pd)?);
    }
    parent_hashes.sort();
    parent_hashes.dedup();
    if parent_hashes.len() != req.parent_decisions.len() {
        return Err(VerifyError::ParseError(
            "duplicate --parent-decision references".into(),
        ));
    }
    // 3. Load the bound frame's candidate universe for accounting.
    let candidates = dpp::sign::frame_candidates_of(&req.frame)?;
    // 4. Build, sign, write. (`--timestamp` is diagnostic-only; never serialized.)
    let _ = req.timestamp;
    let (env, dh) = dpp::sign::build_decision(
        &key,
        &frame_hash,
        &candidates,
        &req.select,
        &req.rejections,
        &req.unresolved,
        &parent_hashes,
        &req.actor_type,
    )?;
    std::fs::write(&req.output, &env)
        .map_err(|e| VerifyError::ParseError(format!("cannot write output: {e}")))?;
    let _ = writeln!(std::io::stderr(), "[OK] decision signed: {dh}");
    Ok(())
}

// --- approve ---

fn run_approve(args: dpp::cli::ApproveArgs) -> ExitCode {
    let decision_path = match args.decision {
        Some(p) => p,
        None => return cli_fail("--decision is required"),
    };
    let result = match args.result {
        Some(r) if r == "approved" || r == "rejected" => r,
        _ => return cli_fail("--result must be approved|rejected"),
    };
    let key_path = match args.key {
        Some(p) => p,
        None => return cli_fail("--key is required"),
    };
    let output = match args.output {
        Some(p) => p,
        None => return cli_fail("--output is required"),
    };
    if !["human", "ai", "system"].contains(&args.actor_type.as_str()) {
        return cli_fail("--actor-type must be human|ai|system");
    }
    let timestamp = match args.timestamp {
        Some(t) if t >= 0 => t,
        Some(_) => return cli_fail("--timestamp must be non-negative"),
        None => dpp::sign::current_timestamp(),
    };
    let key = match dpp::sign::load_signing_key(&key_path) {
        Ok(k) => k,
        Err(e) => return cli_fail(&e.to_string()),
    };
    // Fully verify the referenced decision graph before signing.
    let opts = VerifyOptions {
        kind: Kind::Decision,
        frame_paths: args.frame,
        frame_context_paths: vec![],
        parent_paths: args.parent,
        decision_path_for_approval: None,
        artifacts_dir: args.artifacts,
    };
    let rep = match dpp::verify::verify_file(&decision_path, &opts) {
        Ok(r) => r,
        Err(e) => return cli_fail(&e.to_string()),
    };
    if !rep.valid {
        let _ = writeln!(
            std::io::stderr(),
            "[FAIL] referenced decision does not verify: {}",
            rep.errors.join("; ")
        );
        return ExitCode::from(1);
    }
    let decision_hash = match rep.decision_hash {
        Some(h) => h,
        None => return cli_fail("could not determine decision hash"),
    };
    match dpp::sign::build_approval(
        &key,
        &decision_hash,
        &result,
        args.reason.as_deref(),
        &args.actor_type,
        timestamp,
    ) {
        Ok(env) => {
            if let Err(e) = std::fs::write(&output, &env) {
                return cli_fail(&format!("cannot write output: {e}"));
            }
            let _ = writeln!(std::io::stderr(), "[OK] approval signed for {decision_hash}");
            ExitCode::from(0)
        }
        Err(e) => cli_fail(&e.to_string()),
    }
}

fn run_verify(args: dpp::cli::VerifyArgs) -> ExitCode {
    if args.format != "text" && args.format != "json" {
        let _ = writeln!(std::io::stderr(), "[FAIL] --format must be text|json");
        return ExitCode::from(2);
    }
    let kind_str = match &args.kind {
        Some(k) => k.clone(),
        None => {
            let _ = writeln!(std::io::stderr(), "[FAIL] --kind is required (frame|decision|approval)");
            return ExitCode::from(2);
        }
    };
    let kind: Kind = match kind_str.parse() {
        Ok(k) => k,
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "[FAIL] {e}");
            return ExitCode::from(2);
        }
    };
    let opts = VerifyOptions {
        kind,
        frame_paths: args.frame,
        frame_context_paths: args.frame_context,
        parent_paths: args.parent,
        decision_path_for_approval: args.decision,
        artifacts_dir: args.artifacts,
    };
    match dpp::verify::verify_file(&args.file, &opts) {
        Ok(rep) => {
            if args.format == "json" {
                let v = render_json_report(&rep);
                println!("{}", serde_json::to_string_pretty(&v).unwrap());
                let text = render_text_report(&rep, &ok_lines_for(kind));
                let _ = write!(std::io::stderr(), "{text}");
            } else {
                let text = render_text_report(&rep, &ok_lines_for(kind));
                let _ = write!(std::io::stderr(), "{text}");
            }
            if rep.valid {
                ExitCode::from(0)
            } else {
                ExitCode::from(1)
            }
        }
        Err(e) => {
            let _ = match &e {
                VerifyError::ResourceLimitError(_) => {
                    writeln!(std::io::stderr(), "[FAIL] resource limit: {e}")
                }
                _ => writeln!(std::io::stderr(), "[FAIL] {e}"),
            };
            ExitCode::from(e.exit_code() as u8)
        }
    }
}
