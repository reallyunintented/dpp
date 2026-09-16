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
        Command::Policy(args) => run_policy(args),
        Command::Transparency(args) => run_transparency(args),
        Command::FramePropose(args) => run_frame_propose(args),
        Command::FrameSign(args) => run_frame_sign(args),
        Command::Endorse(args) => run_endorse(args),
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

// --- policy (SPEC §46: layered above verification, exit 3 on violation) ---

fn load_verified_predicate(
    path: &std::path::Path,
) -> Result<serde_json::Value, VerifyError> {
    let raw = std::fs::read(path)
        .map_err(|e| VerifyError::ParseError(format!("cannot read {}: {e}", path.display())))?;
    let env = dpp::dsse::parse_envelope(&raw)?;
    let stmt = dpp::canonical::parse_strict_statement(&env.payload)?;
    let parsed = dpp::intoto::parse_statement(&stmt.value)?;
    Ok(parsed.predicate)
}

fn run_policy(args: dpp::cli::PolicyArgs) -> ExitCode {
    if args.format != "text" && args.format != "json" {
        return cli_fail("--format must be text|json");
    }
    let decision_path = match args.decision {
        Some(p) => p,
        None => return cli_fail("--decision is required"),
    };
    let policy_path = match args.policy {
        Some(p) => p,
        None => return cli_fail("--policy is required"),
    };
    // 1. Full cryptographic verification first; propagate 1/2 unchanged.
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
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "[FAIL] {e}");
            return ExitCode::from(e.exit_code() as u8);
        }
    };
    let text = render_text_report(&rep, &ok_lines_for(rep.kind));
    let _ = write!(std::io::stderr(), "{text}");
    if !rep.valid {
        return ExitCode::from(1);
    }
    // 2. Load the policy document (usage errors -> exit 2).
    let policy = match dpp::policy::load_policy_file(&policy_path) {
        Ok(p) => p,
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "[FAIL] {e}");
            return ExitCode::from(e.exit_code() as u8);
        }
    };
    // 3. Re-read the (already verified) decision predicate for rule inputs.
    let predicate = match load_verified_predicate(&decision_path) {
        Ok(p) => p,
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "[FAIL] {e}");
            return ExitCode::from(e.exit_code() as u8);
        }
    };
    let decision = match dpp::decision::DecisionPredicate::parse(&predicate) {
        Ok(d) => d,
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "[FAIL] {e}");
            return ExitCode::from(1);
        }
    };
    let counts = match &rep.counts {
        Some(c) => c.clone(),
        None => {
            let _ = writeln!(std::io::stderr(), "[FAIL] no candidate counts available");
            return ExitCode::from(1);
        }
    };
    // 4. Approvals: verify every supplied file; collect predicates.
    // Base rule uses the first approval (historical behavior); trust rules
    // use all of them (quorum counts distinct approver DIDs).
    let mut approvals: Vec<dpp::approval::ApprovalPredicate> = Vec::new();
    for appr_path in &args.approval {
        match verify_one_approval(appr_path, &decision_path, &opts) {
            Ok(ap) => approvals.push(ap),
            Err(code) => return code,
        }
    }
    let missing_approval = policy.require_human_approval && approvals.is_empty();
    // 5. Evaluate base rules, then trust rules over the verified graph.
    let mut violations =
        dpp::policy::evaluate(&policy, &decision, &counts, approvals.first());
    if needs_trust(&policy) {
        match trust_inputs(&decision, &opts, &approvals) {
            Ok(inputs) => violations.extend(dpp::policy::evaluate_trust(&policy, &inputs)),
            Err(e) => {
                let _ = writeln!(std::io::stderr(), "[FAIL] {e}");
                return ExitCode::from(1);
            }
        }
    }
    emit_policy_verdict(&rep, &violations, &args.format, missing_approval)
}

/// True when any §46.5 trust rule is configured.
fn needs_trust(policy: &dpp::policy::Policy) -> bool {
    policy.authorized_frame_authorities.is_some()
        || policy.authorized_decision_actors.is_some()
        || policy.authorized_parent_actors.is_some()
        || !policy.required_roles.is_empty()
        || policy.approval_quorum.is_some()
}

/// Verify one approval file against the decision; parse its predicate.
/// Verification failures exit 1; malformed/usage failures keep their code.
fn verify_one_approval(
    appr_path: &std::path::Path,
    decision_path: &std::path::Path,
    opts: &VerifyOptions,
) -> Result<dpp::approval::ApprovalPredicate, ExitCode> {
    let fail1 = |m: String| {
        let _ = writeln!(std::io::stderr(), "[FAIL] {m}");
        ExitCode::from(1)
    };
    let appr_opts = VerifyOptions {
        kind: Kind::Approval,
        frame_paths: opts.frame_paths.clone(),
        frame_context_paths: vec![],
        parent_paths: opts.parent_paths.clone(),
        decision_path_for_approval: Some(decision_path.to_path_buf()),
        artifacts_dir: opts.artifacts_dir.clone(),
    };
    match dpp::verify::verify_file(appr_path, &appr_opts) {
        Ok(r) if r.valid => {}
        Ok(r) => {
            return Err(fail1(format!(
                "approval {} does not verify: {}",
                appr_path.display(),
                r.errors.join("; ")
            )))
        }
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "[FAIL] {e}");
            return Err(ExitCode::from(e.exit_code() as u8));
        }
    }
    load_verified_predicate(appr_path)
        .ok()
        .and_then(|v| dpp::approval::ApprovalPredicate::parse(&v).ok())
        .ok_or_else(|| fail1(format!("cannot parse approval {}", appr_path.display())))
}

/// Build trust-evaluation inputs from verified files: frame authority of the
/// root's bound frame, root actor, transitively-referenced parent actors
/// (content-hash closure; unreferenced supplied files excluded), and all
/// verified approvals.
fn trust_inputs(
    decision: &dpp::decision::DecisionPredicate,
    opts: &VerifyOptions,
    approvals: &[dpp::approval::ApprovalPredicate],
) -> Result<dpp::policy::TrustInputs, VerifyError> {
    let frame_authority = {
        let mut found = None;
        for f in &opts.frame_paths {
            let pred = load_verified_predicate(f)?;
            if dpp::frame::frame_hash(&pred)? == decision.frame_hash {
                found = Some(dpp::frame::FramePredicate::parse(&pred)?.frame_authority.id);
                break;
            }
        }
        found.ok_or_else(|| {
            VerifyError::FrameBindingError("bound frame not among --frame inputs".into())
        })?
    };
    // hash -> (actor, parents) over supplied parent files.
    let mut map: std::collections::HashMap<String, (String, Vec<String>)> =
        std::collections::HashMap::new();
    for p in &opts.parent_paths {
        let pred = load_verified_predicate(p)?;
        let dp = dpp::decision::DecisionPredicate::parse(&pred)?;
        map.insert(
            dpp::decision::decision_hash(&pred)?,
            (dp.decision_actor.id.clone(), dp.parents().to_vec()),
        );
    }
    let mut seen = std::collections::HashSet::new();
    let mut stack = decision.parents().to_vec();
    let mut parent_actors = Vec::new();
    while let Some(h) = stack.pop() {
        if !seen.insert(h.clone()) {
            continue;
        }
        if let Some((actor, parents)) = map.get(&h) {
            parent_actors.push(actor.clone());
            stack.extend(parents.iter().cloned());
        }
    }
    Ok(dpp::policy::TrustInputs {
        frame_authority,
        decision_actor: decision.decision_actor.id.clone(),
        transitive_parent_actors: parent_actors,
        approvals: approvals
            .iter()
            .map(|a| {
                (
                    a.approval_actor.id.clone(),
                    a.approval_actor.actor_type,
                    a.result == dpp::approval::ApprovalResult::Approved,
                )
            })
            .collect(),
    })
}

/// Render the policy verdict. `missing_approval` short-circuits rule
/// evaluation with the human-approval violation when `--approval` is absent.
fn emit_policy_verdict(
    rep: &dpp::verify::Report,
    violations: &[dpp::policy::Violation],
    format: &str,
    missing_approval: bool,
) -> ExitCode {
    let mut violations: Vec<dpp::policy::Violation> = violations.to_vec();
    if missing_approval {
        violations.push(dpp::policy::Violation {
            code: "human-approval-required".to_string(),
            message: "no approval attestation supplied".to_string(),
        });
    }
    let passed = violations.is_empty();
    let decision_hash = rep.decision_hash.clone().unwrap_or_default();
    if format == "json" {
        let v = serde_json::json!({
            "report_version": "dpp-policy-report/1.0",
            "valid": rep.valid,
            "policy_passed": passed,
            "decision_hash": decision_hash,
            "violations": violations.iter().map(|x| serde_json::json!({"code": x.code, "message": x.message})).collect::<Vec<_>>(),
            "warnings": rep.warnings.iter().map(|w| serde_json::json!({"code": w.code, "message": w.message, "context": w.context})).collect::<Vec<_>>(),
            "errors": rep.errors.iter().map(|e| serde_json::json!({"code": "verification-failure", "message": e, "context": ""})).collect::<Vec<_>>(),
        });
        println!("{}", serde_json::to_string_pretty(&v).unwrap());
    }
    if passed {
        let _ = writeln!(std::io::stderr(), "[POLICY-OK] decision satisfies policy.");
        ExitCode::from(0)
    } else {
        for x in &violations {
            let _ = writeln!(std::io::stderr(), "[POLICY-FAIL] {}: {}", x.code, x.message);
        }
        ExitCode::from(3)
    }
}

// --- transparency (SPEC §47: local Merkle log; anchoring is not verification) ---

/// Content hash + kind for an attestation file. Kind is inferred from the
/// authenticated predicateType; approvals carry no content hash of their own.
fn anchor_hash_of(path: &std::path::Path) -> Result<(String, String), VerifyError> {
    let raw = std::fs::read(path)
        .map_err(|e| VerifyError::ParseError(format!("cannot read {}: {e}", path.display())))?;
    let env = dpp::dsse::parse_envelope(&raw)?;
    let stmt = dpp::canonical::parse_strict_statement(&env.payload)?;
    let parsed = dpp::intoto::parse_statement(&stmt.value)?;
    if parsed.predicate_type == dpp::frame::PREDICATE_TYPE {
        Ok((dpp::frame::frame_hash(&parsed.predicate)?, "frame".to_string()))
    } else if parsed.predicate_type == dpp::decision::PREDICATE_TYPE {
        Ok((
            dpp::decision::decision_hash(&parsed.predicate)?,
            "decision".to_string(),
        ))
    } else {
        Err(VerifyError::ParseError(
            "approvals carry no content hash; anchor the referenced decision".into(),
        ))
    }
}

fn run_transparency(args: dpp::cli::TransparencyArgs) -> ExitCode {
    use dpp::cli::TransparencyCmd;
    match args.command {
        TransparencyCmd::Anchor(a) => run_anchor(a),
        TransparencyCmd::Prove(a) => run_prove(a),
        TransparencyCmd::Verify(a) => run_verify_inclusion(a),
        TransparencyCmd::Root(a) => run_log_root(a),
    }
}

fn run_anchor(args: dpp::cli::TransparencyAnchorArgs) -> ExitCode {
    let log = match args.log {
        Some(p) => p,
        None => return cli_fail("--log is required"),
    };
    let (hash, kind) = match (args.attestation, args.hash) {
        (Some(_), Some(_)) => return cli_fail("exactly one of --attestation/--hash"),
        (None, None) => return cli_fail("exactly one of --attestation/--hash"),
        (Some(f), _) => match anchor_hash_of(&f) {
            Ok((h, k)) => {
                if let Some(want) = args.kind {
                    if want != k {
                        return cli_fail(&format!(
                            "--kind {want} does not match attestation kind {k}"
                        ));
                    }
                }
                (h, k)
            }
            Err(e) => {
                let _ = writeln!(std::io::stderr(), "[FAIL] {e}");
                return ExitCode::from(e.exit_code() as u8);
            }
        },
        (None, Some(h)) => {
            if !dpp::model::is_digest_str(&h) {
                return cli_fail("--hash must be sha256:<64-lowercase-hex>");
            }
            match args.kind.as_deref() {
                Some("frame") | Some("decision") => (h, args.kind.unwrap()),
                _ => return cli_fail("--kind frame|decision is required with --hash"),
            }
        }
    };
    let timestamp = match args.timestamp {
        Some(t) if t >= 0 => t,
        Some(_) => return cli_fail("--timestamp must be non-negative"),
        None => dpp::sign::current_timestamp(),
    };
    match dpp::transparency::append_entry(&log, &hash, &kind, timestamp) {
        Ok(entry) => {
            let _ = writeln!(
                std::io::stderr(),
                "[OK] anchored {hash} at index {}",
                entry.index
            );
            ExitCode::from(0)
        }
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "[FAIL] {e}");
            ExitCode::from(e.exit_code() as u8)
        }
    }
}

fn log_leaves(entries: &[dpp::transparency::Entry]) -> Result<Vec<[u8; 32]>, VerifyError> {
    entries.iter().map(dpp::transparency::leaf_hash).collect()
}

fn run_prove(args: dpp::cli::TransparencyProveArgs) -> ExitCode {
    let log = match args.log {
        Some(p) => p,
        None => return cli_fail("--log is required"),
    };
    let hash = match args.hash {
        Some(h) if dpp::model::is_digest_str(&h) => h,
        _ => return cli_fail("--hash must be sha256:<64-lowercase-hex>"),
    };
    let output = match args.output {
        Some(p) => p,
        None => return cli_fail("--output is required"),
    };
    let entries = match dpp::transparency::read_log(&log) {
        Ok(e) => e,
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "[FAIL] {e}");
            return ExitCode::from(e.exit_code() as u8);
        }
    };
    let Some(pos) = entries.iter().position(|e| e.hash == hash) else {
        let _ = writeln!(std::io::stderr(), "[FAIL] hash not anchored in log");
        return ExitCode::from(1);
    };
    let leaves = match log_leaves(&entries) {
        Ok(l) => l,
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "[FAIL] {e}");
            return ExitCode::from(1);
        }
    };
    let root = dpp::transparency::tree_root(&leaves).expect("non-empty log");
    let siblings = match dpp::transparency::inclusion_proof(&leaves, pos) {
        Ok(s) => s,
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "[FAIL] {e}");
            return ExitCode::from(1);
        }
    };
    let proof = dpp::transparency::Proof {
        leaf_index: pos as u64,
        tree_size: entries.len() as u64,
        root: dpp::transparency::prefixed_digest(&root),
        siblings: siblings
            .iter()
            .map(|s| {
                let mut hex = String::with_capacity(64);
                for b in s {
                    hex.push_str(&format!("{b:02x}"));
                }
                hex
            })
            .collect(),
    };
    let doc = dpp::transparency::render_proof(&proof);
    if std::fs::write(&output, serde_json::to_vec_pretty(&doc).unwrap()).is_err() {
        return cli_fail("cannot write proof");
    }
    let _ = writeln!(std::io::stderr(), "[OK] proof for index {pos} written.");
    ExitCode::from(0)
}

fn run_verify_inclusion(args: dpp::cli::TransparencyVerifyArgs) -> ExitCode {
    let log = match args.log {
        Some(p) => p,
        None => return cli_fail("--log is required"),
    };
    let hash = match args.hash {
        Some(h) if dpp::model::is_digest_str(&h) => h,
        _ => return cli_fail("--hash must be sha256:<64-lowercase-hex>"),
    };
    let entries = match dpp::transparency::read_log(&log) {
        Ok(e) => e,
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "[FAIL] {e}");
            return ExitCode::from(e.exit_code() as u8);
        }
    };
    let Some(entry) = entries.iter().find(|e| e.hash == hash) else {
        let _ = writeln!(std::io::stderr(), "[FAIL] hash not anchored in log");
        return ExitCode::from(1);
    };
    if let Some(proof_path) = args.proof {
        let raw = match std::fs::read(&proof_path) {
            Ok(b) => b,
            Err(e) => return cli_fail(&format!("cannot read proof: {e}")),
        };
        let text = match std::str::from_utf8(&raw) {
            Ok(t) => t,
            Err(_) => return cli_fail("proof is not valid UTF-8"),
        };
        if dpp::canonical::check_no_duplicates(text).is_err() {
            return cli_fail("proof has duplicate properties");
        }
        let value: serde_json::Value = match serde_json::from_str(text) {
            Ok(v) => v,
            Err(e) => return cli_fail(&format!("proof is not valid JSON: {e}")),
        };
        let proof = match dpp::transparency::parse_proof(&value) {
            Ok(p) => p,
            Err(e) => {
                let _ = writeln!(std::io::stderr(), "[FAIL] {e}");
                return ExitCode::from(e.exit_code() as u8);
            }
        };
        if proof.tree_size != entries.len() as u64 {
            let _ = writeln!(
                std::io::stderr(),
                "[FAIL] stale proof: log now holds {} entries; regenerate",
                entries.len()
            );
            return ExitCode::from(1);
        }
        let Some(indexed) = entries.get(proof.leaf_index as usize) else {
            let _ = writeln!(std::io::stderr(), "[FAIL] proof index out of range");
            return ExitCode::from(1);
        };
        if indexed.hash != hash {
            let _ = writeln!(std::io::stderr(), "[FAIL] proof is for a different hash");
            return ExitCode::from(1);
        }
        let leaf = match dpp::transparency::leaf_hash(indexed) {
            Ok(l) => l,
            Err(e) => {
                let _ = writeln!(std::io::stderr(), "[FAIL] {e}");
                return ExitCode::from(1);
            }
        };
        let mut sibs = Vec::with_capacity(proof.siblings.len());
        for s in &proof.siblings {
            match dpp::transparency::decode_sibling_hex(s) {
                Ok(b) => sibs.push(b),
                Err(_) => {
                    let _ = writeln!(std::io::stderr(), "[FAIL] bad proof hex");
                    return ExitCode::from(1);
                }
            }
        }
        let expected = match dpp::transparency::decode_root(&proof.root) {
            Ok(b) => b,
            Err(_) => {
                let _ = writeln!(std::io::stderr(), "[FAIL] bad proof root");
                return ExitCode::from(1);
            }
        };
        if !dpp::transparency::verify_proof_path(&leaf, proof.leaf_index, proof.tree_size, &sibs, &expected) {
            let _ = writeln!(std::io::stderr(), "[FAIL] inclusion proof invalid");
            return ExitCode::from(1);
        }
        // Proof root must equal the recomputed current root.
        let leaves = match log_leaves(&entries) {
            Ok(l) => l,
            Err(e) => {
                let _ = writeln!(std::io::stderr(), "[FAIL] {e}");
                return ExitCode::from(1);
            }
        };
        let current = dpp::transparency::tree_root(&leaves).expect("non-empty log");
        if current != expected {
            let _ = writeln!(std::io::stderr(), "[FAIL] proof root differs from log root");
            return ExitCode::from(1);
        }
    }
    let _ = writeln!(
        std::io::stderr(),
        "[OK] {hash} anchored at index {}",
        entry.index
    );
    ExitCode::from(0)
}

fn run_log_root(args: dpp::cli::TransparencyRootArgs) -> ExitCode {
    let log = match args.log {
        Some(p) => p,
        None => return cli_fail("--log is required"),
    };
    let entries = match dpp::transparency::read_log(&log) {
        Ok(e) => e,
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "[FAIL] {e}");
            return ExitCode::from(e.exit_code() as u8);
        }
    };
    if entries.is_empty() {
        println!("empty log (0 entries, no root)");
        return ExitCode::from(0);
    }
    let leaves = match log_leaves(&entries) {
        Ok(l) => l,
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "[FAIL] {e}");
            return ExitCode::from(1);
        }
    };
    let root = dpp::transparency::tree_root(&leaves).expect("non-empty log");
    println!(
        "root {} size {}",
        dpp::transparency::prefixed_digest(&root),
        entries.len()
    );
    ExitCode::from(0)
}

// --- external authorities (SPEC §48) ---

fn run_frame_propose(args: dpp::cli::FrameProposeArgs) -> ExitCode {
    let policy = match args.policy {
        Some(p) => p,
        None => return cli_fail("--policy is required"),
    };
    let authority_did = match args.authority_did {
        Some(d) => d,
        None => return cli_fail("--authority-did is required"),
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
    match dpp::manifest::propose_manifest(
        &policy,
        &args.input,
        &args.candidate,
        &authority_did,
        &args.authority_type,
        timestamp,
    ) {
        Ok((predicate, files)) => {
            let doc = dpp::manifest::render_manifest(&predicate, &files);
            let bytes = match dpp::canonical::jcs_canonicalize(&doc) {
                Ok(b) => b,
                Err(e) => return cli_fail(&e.to_string()),
            };
            if std::fs::write(&output, &bytes).is_err() {
                return cli_fail("cannot write manifest");
            }
            let _ = writeln!(
                std::io::stderr(),
                "[OK] manifest proposed for authority {authority_did}"
            );
            ExitCode::from(0)
        }
        Err(e) => cli_fail(&e.to_string()),
    }
}

fn run_frame_sign(args: dpp::cli::FrameSignArgs) -> ExitCode {
    let manifest_path = match args.manifest {
        Some(p) => p,
        None => return cli_fail("--manifest is required"),
    };
    let key_path = match args.key {
        Some(p) => p,
        None => return cli_fail("--key is required"),
    };
    let output = match args.output {
        Some(p) => p,
        None => return cli_fail("--output is required"),
    };
    let key = match dpp::sign::load_signing_key(&key_path) {
        Ok(k) => k,
        Err(e) => return cli_fail(&e.to_string()),
    };
    let (predicate, files) = match dpp::manifest::load_manifest_file(&manifest_path) {
        Ok(m) => m,
        Err(e) => return cli_fail(&e.to_string()),
    };
    let mut warned = false;
    let mut warn = |m: String| {
        warned = true;
        let _ = writeln!(std::io::stderr(), "[WARN] {m}");
    };
    match dpp::manifest::sign_manifest(&key, &predicate, &files, args.artifacts.as_deref(), &mut warn) {
        Ok((env, fh)) => {
            if std::fs::write(&output, &env).is_err() {
                return cli_fail("cannot write output");
            }
            let _ = writeln!(std::io::stderr(), "[OK] frame signed: {fh}");
            let _ = warned;
            ExitCode::from(0)
        }
        Err(e) => cli_fail(&e.to_string()),
    }
}

fn run_endorse(args: dpp::cli::EndorseArgs) -> ExitCode {
    let frame_path = match args.frame {
        Some(p) => p,
        None => return cli_fail("--frame is required"),
    };
    let key_path = match args.key {
        Some(p) => p,
        None => return cli_fail("--key is required"),
    };
    let output = match args.output {
        Some(p) => p,
        None => return cli_fail("--output is required"),
    };
    if !["human", "ai", "system"].contains(&args.endorser_type.as_str()) {
        return cli_fail("--endorser-type must be human|ai|system");
    }
    if let Some(s) = &args.statement {
        if s.is_empty() {
            return cli_fail("--statement must be non-empty");
        }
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
    // Fully verify the frame first; failure blocks signing.
    let fopts = VerifyOptions {
        kind: Kind::Frame,
        frame_paths: vec![],
        frame_context_paths: vec![],
        parent_paths: vec![],
        decision_path_for_approval: None,
        artifacts_dir: args.artifacts.clone(),
    };
    let frep = match dpp::verify::verify_file(&frame_path, &fopts) {
        Ok(r) => r,
        Err(e) => return cli_fail(&e.to_string()),
    };
    if !frep.valid {
        let _ = writeln!(
            std::io::stderr(),
            "[FAIL] frame does not verify: {}",
            frep.errors.join("; ")
        );
        return ExitCode::from(1);
    }
    let frame_hash = frep.predicate_hash.clone();
    let did = dpp::sign::did_for_signing_key(&key);
    if did == frep.actor_id {
        let _ = writeln!(
            std::io::stderr(),
            "[WARN] endorser is the frame authority; endorsement is vacuous."
        );
    }
    let atype = match dpp::model::ActorType::parse(&args.endorser_type) {
        Ok(t) => t,
        Err(e) => return cli_fail(&e.to_string()),
    };
    let mut predicate = serde_json::json!({
        "frame_hash": frame_hash,
        "endorser": {"id": did, "type": atype},
        "timestamp": timestamp,
    });
    if let Some(s) = &args.statement {
        predicate["statement"] = serde_json::json!(s);
    }
    if dpp::endorsement::EndorsementPredicate::parse(&predicate).is_err() {
        return cli_fail("cannot build endorsement predicate");
    }
    let subject = match dpp::projection::expected_frame_subject(&frame_hash) {
        Ok(s) => s,
        Err(e) => return cli_fail(&e.to_string()),
    };
    let stmt =
        dpp::sign::build_statement(dpp::endorsement::PREDICATE_TYPE, subject, predicate);
    match dpp::sign::sign_statement_bytes(&stmt, &key, &did) {
        Ok(env) => {
            if std::fs::write(&output, &env).is_err() {
                return cli_fail("cannot write output");
            }
            let _ = writeln!(std::io::stderr(), "[OK] endorsement signed for {frame_hash}");
            ExitCode::from(0)
        }
        Err(e) => cli_fail(&e.to_string()),
    }
}
