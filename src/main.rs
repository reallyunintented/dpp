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
        Command::WitnessCosign(args) => run_witness_cosign(args),
        Command::Disclose(args) => run_disclose(args),
        Command::Revoke(args) => run_revoke(args),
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
    // 5. Redaction attestation + salts (only with --conceal).
    if !req.conceal.is_empty() {
        let predicate = load_verified_predicate(&req.output)?;
        let (renv, salts) = dpp::sign::build_redaction(
            &key,
            &dh,
            &predicate,
            &req.conceal,
            dpp::sign::current_timestamp(),
        )?;
        let redaction_out = req.redaction_out.as_ref().ok_or_else(|| {
            VerifyError::ParseError("--redaction-out required with --conceal".into())
        })?;
        std::fs::write(redaction_out, &renv)
            .map_err(|e| VerifyError::ParseError(format!("cannot write redaction: {e}")))?;
        let salts_out = req
            .salts_out
            .as_ref()
            .ok_or_else(|| VerifyError::ParseError("--salts-out required with --conceal".into()))?;
        std::fs::write(salts_out, serde_json::to_vec_pretty(&salts).unwrap())
            .map_err(|e| VerifyError::ParseError(format!("cannot write salts: {e}")))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(salts_out, std::fs::Permissions::from_mode(0o600))
                .map_err(|e| VerifyError::ParseError(format!("chmod salts: {e}")))?;
        }
        let _ = writeln!(
            std::io::stderr(),
            "[OK] redaction signed for {dh}; salts are secret key material."
        );
    }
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
        transparency_log: None,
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
            let _ = writeln!(
                std::io::stderr(),
                "[OK] approval signed for {decision_hash}"
            );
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
            let _ = writeln!(std::io::stderr(), "[FAIL] --kind is required (frame|decision|approval|endorsement|counterfactual|redaction|witness|disclosure)");
            return ExitCode::from(2);
        }
    };
    // Disclosure packages are not DSSE envelopes; separate handler.
    if kind_str == "disclosure" {
        return run_disclosure_verify(args);
    }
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
        transparency_log: args.log,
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

fn load_verified_predicate(path: &std::path::Path) -> Result<serde_json::Value, VerifyError> {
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
        transparency_log: None,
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
        Some(c) => *c,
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
    let mut violations = dpp::policy::evaluate(&policy, &decision, &counts, approvals.first());
    if needs_trust(&policy) {
        match trust_inputs(&decision, &opts, &approvals) {
            Ok(inputs) => violations.extend(dpp::policy::evaluate_trust(&policy, &inputs)),
            Err(e) => {
                let _ = writeln!(std::io::stderr(), "[FAIL] {e}");
                return ExitCode::from(1);
            }
        }
    }
    // 6. Endorsement quorum (§46.6): each endorsement fully verified;
    // only endorsements of the bound frame count; failures close the run.
    let mut counted_endorsers: Vec<String> = Vec::new();
    if policy.endorsement_quorum.is_some() {
        let mut endorsers: Vec<String> = Vec::new();
        for end_path in &args.endorsement {
            let eopts = VerifyOptions {
                kind: Kind::Endorsement,
                frame_paths: opts.frame_paths.clone(),
                frame_context_paths: vec![],
                parent_paths: vec![],
                decision_path_for_approval: None,
                artifacts_dir: opts.artifacts_dir.clone(),
                transparency_log: None,
            };
            match dpp::verify::verify_file(end_path, &eopts) {
                Ok(r) if r.valid => {
                    if r.frame_hash.as_deref() == Some(decision.frame_hash.as_str()) {
                        endorsers.push(r.actor_id);
                    }
                }
                Ok(r) => {
                    let _ = writeln!(
                        std::io::stderr(),
                        "[FAIL] endorsement {} does not verify: {}",
                        end_path.display(),
                        r.errors.join("; ")
                    );
                    return ExitCode::from(1);
                }
                Err(e) => {
                    let _ = writeln!(std::io::stderr(), "[FAIL] {e}");
                    return ExitCode::from(e.exit_code() as u8);
                }
            }
        }
        match bound_frame_authority(&opts.frame_paths, &decision.frame_hash) {
            Ok(fa) => {
                counted_endorsers = endorsers.clone();
                violations.extend(dpp::policy::evaluate_endorsement_quorum(
                    &policy, &fa, &endorsers,
                ));
            }
            Err(e) => {
                let _ = writeln!(std::io::stderr(), "[FAIL] {e}");
                return ExitCode::from(1);
            }
        }
    }
    // 7. Transparency inclusion (§46.7): whole verified graph anchored.
    // The anchored index map is retained for the depth rule below.
    let mut anchor_index: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
    let mut log_size: u64 = 0;
    if policy.require_transparency_inclusion {
        let log_path = match &args.transparency_log {
            Some(p) => p.clone(),
            None => {
                violations.push(dpp::policy::Violation {
                    code: "transparency-inclusion-missing".to_string(),
                    message:
                        "policy requires transparency inclusion but no --transparency-log supplied"
                            .to_string(),
                });
                return emit_policy_verdict(&rep, &violations, &args.format, missing_approval);
            }
        };
        match transparency_graph_hashes(&decision, &opts) {
            Ok(required) => match read_anchored_hashes(&log_path) {
                Ok((anchored, index, size)) => {
                    anchor_index = index;
                    log_size = size;
                    violations.extend(dpp::policy::evaluate_transparency_inclusion(
                        &required, &anchored,
                    ));
                }
                Err(e) => {
                    let _ = writeln!(std::io::stderr(), "[FAIL] {e}");
                    return ExitCode::from(e.exit_code() as u8);
                }
            },
            Err(e) => {
                let _ = writeln!(std::io::stderr(), "[FAIL] {e}");
                return ExitCode::from(1);
            }
        }
    }
    // 8. Revocation (§46.8): listed-authority lists unioned; every graph
    // DID checked. Unlisted authorities' lists are ignored, not errors.
    if !policy.revocation_authorities.is_empty() {
        let mut revoked: std::collections::HashSet<String> = std::collections::HashSet::new();
        for rev_path in &args.revocation {
            let raw = match std::fs::read(rev_path) {
                Ok(b) => b,
                Err(e) => {
                    let _ = writeln!(
                        std::io::stderr(),
                        "[FAIL] cannot read {}: {e}",
                        rev_path.display()
                    );
                    return ExitCode::from(2);
                }
            };
            let ropts = VerifyOptions {
                kind: Kind::Revocation,
                frame_paths: vec![],
                frame_context_paths: vec![],
                parent_paths: vec![],
                decision_path_for_approval: None,
                artifacts_dir: None,
                transparency_log: None,
            };
            match dpp::verify::verify_envelope_bytes(&raw, rev_path, &ropts) {
                Ok(r) if r.valid => {
                    if policy.revocation_authorities.contains(&r.actor_id) {
                        match load_verified_predicate_from(&raw)
                            .ok()
                            .and_then(|v| dpp::revocation::RevocationPredicate::parse(&v).ok())
                        {
                            Some(rp) => {
                                revoked.extend(rp.revoked.iter().cloned());
                            }
                            None => {
                                let _ = writeln!(
                                    std::io::stderr(),
                                    "[FAIL] cannot parse revocation {}",
                                    rev_path.display()
                                );
                                return ExitCode::from(1);
                            }
                        }
                    }
                }
                Ok(r) => {
                    let _ = writeln!(
                        std::io::stderr(),
                        "[FAIL] revocation {} does not verify: {}",
                        rev_path.display(),
                        r.errors.join("; ")
                    );
                    return ExitCode::from(1);
                }
                Err(e) => {
                    let _ = writeln!(std::io::stderr(), "[FAIL] {e}");
                    return ExitCode::from(e.exit_code() as u8);
                }
            }
        }
        violations.extend(dpp::policy::evaluate_revocations(
            &policy_graph_dids(&decision, &opts, &approvals, &counted_endorsers),
            &revoked,
        ));
    }
    // 9. Anchor depth (§46.8): root decision anchor within max depth.
    if let Some(max_depth) = policy.max_anchor_depth {
        let decision_hash = match rep.decision_hash.clone() {
            Some(h) => h,
            None => {
                let _ = writeln!(std::io::stderr(), "[FAIL] no decision hash available");
                return ExitCode::from(1);
            }
        };
        // Ensure the log was read (inclusion rule may be off).
        if args.transparency_log.is_some() && log_size == 0 && anchor_index.is_empty() {
            if let Some(lp) = &args.transparency_log {
                match read_anchored_hashes(lp) {
                    Ok((_, index, size)) => {
                        anchor_index = index;
                        log_size = size;
                    }
                    Err(e) => {
                        let _ = writeln!(std::io::stderr(), "[FAIL] {e}");
                        return ExitCode::from(e.exit_code() as u8);
                    }
                }
            }
        }
        if args.transparency_log.is_none() {
            violations.push(dpp::policy::Violation {
                code: "stale-anchor".to_string(),
                message: "policy requires anchor depth but no --transparency-log supplied"
                    .to_string(),
            });
        } else {
            violations.extend(dpp::policy::evaluate_anchor_depth(
                anchor_index.get(&decision_hash).copied(),
                log_size,
                max_depth,
            ));
        }
    }
    // 10. Witness quorum (§46.9): every witness fully verified against the
    // supplied log; distinct DIDs per identical state; failures close.
    if policy.witness_quorum.is_some() {
        let Some(log_path) = &args.transparency_log else {
            violations.push(dpp::policy::Violation {
                code: "witness-quorum-unmet".to_string(),
                message: "policy requires witness quorum but no --transparency-log supplied"
                    .to_string(),
            });
            return emit_policy_verdict(&rep, &violations, &args.format, missing_approval);
        };
        let mut sightings = Vec::new();
        for wit_path in &args.witness {
            let wopts = VerifyOptions {
                kind: Kind::Witness,
                frame_paths: vec![],
                frame_context_paths: vec![],
                parent_paths: vec![],
                decision_path_for_approval: None,
                artifacts_dir: None,
                transparency_log: Some(log_path.clone()),
            };
            match dpp::verify::verify_file(wit_path, &wopts) {
                Ok(r) if r.valid => {
                    let pred = match load_verified_predicate(wit_path)
                        .ok()
                        .and_then(|v| dpp::witness::WitnessPredicate::parse(&v).ok())
                    {
                        Some(p) => p,
                        None => {
                            let _ = writeln!(
                                std::io::stderr(),
                                "[FAIL] cannot parse witness {}",
                                wit_path.display()
                            );
                            return ExitCode::from(1);
                        }
                    };
                    sightings.push(dpp::policy::WitnessSighting {
                        did: r.actor_id,
                        log_id: pred.log_id,
                        root: pred.root,
                        size: pred.tree_size,
                    });
                }
                Ok(r) => {
                    let _ = writeln!(
                        std::io::stderr(),
                        "[FAIL] witness {} does not verify: {}",
                        wit_path.display(),
                        r.errors.join("; ")
                    );
                    return ExitCode::from(1);
                }
                Err(e) => {
                    let _ = writeln!(std::io::stderr(), "[FAIL] {e}");
                    return ExitCode::from(e.exit_code() as u8);
                }
            }
        }
        violations.extend(dpp::policy::evaluate_witness_quorum(&policy, &sightings));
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
        transparency_log: None,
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

/// Authority DID of the frame (by content hash) among supplied frame files.
fn bound_frame_authority(
    frame_paths: &[std::path::PathBuf],
    frame_hash: &str,
) -> Result<String, VerifyError> {
    for f in frame_paths {
        let pred = load_verified_predicate(f)?;
        if dpp::frame::frame_hash(&pred)? == frame_hash {
            return Ok(dpp::frame::FramePredicate::parse(&pred)?.frame_authority.id);
        }
    }
    Err(VerifyError::FrameBindingError(
        "bound frame not among --frame inputs".into(),
    ))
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
    let frame_authority = bound_frame_authority(&opts.frame_paths, &decision.frame_hash)?;
    let parent_actors = transitive_parent_actors(opts, decision.parents());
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
        Ok((
            dpp::frame::frame_hash(&parsed.predicate)?,
            "frame".to_string(),
        ))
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
        TransparencyCmd::Consistency(a) => run_consistency(a),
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
        if !dpp::transparency::verify_proof_path(
            &leaf,
            proof.leaf_index,
            proof.tree_size,
            &sibs,
            &expected,
        ) {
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
    match dpp::manifest::sign_manifest(
        &key,
        &predicate,
        &files,
        args.artifacts.as_deref(),
        &mut warn,
    ) {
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
        transparency_log: None,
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
    let stmt = dpp::sign::build_statement(dpp::endorsement::PREDICATE_TYPE, subject, predicate);
    match dpp::sign::sign_statement_bytes(&stmt, &key, &did) {
        Ok(env) => {
            if std::fs::write(&output, &env).is_err() {
                return cli_fail("cannot write output");
            }
            let _ = writeln!(
                std::io::stderr(),
                "[OK] endorsement signed for {frame_hash}"
            );
            ExitCode::from(0)
        }
        Err(e) => cli_fail(&e.to_string()),
    }
}

// --- selective disclosure (SPEC §50) ---

fn hex_of_32(bytes: &[u8; 32]) -> String {
    let mut s = String::with_capacity(64);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Holder context: redaction predicate + decision predicate + secrets.
struct DiscloseSide {
    decision_hash: String,
    redaction: dpp::redaction::RedactionPredicate,
    decision_predicate: serde_json::Value,
    secrets: std::collections::HashMap<String, dpp::redaction::SaltEntry>,
}

fn load_disclose_side(
    redaction_path: &std::path::Path,
    salts_paths: &[std::path::PathBuf],
    decision_path: &std::path::Path,
    what: &str,
) -> Result<(serde_json::Value, DiscloseSide), VerifyError> {
    let redaction_raw = std::fs::read(redaction_path)
        .map_err(|e| VerifyError::ParseError(format!("cannot read {what} redaction: {e}")))?;
    let redaction_env: serde_json::Value = serde_json::from_slice(&redaction_raw)
        .map_err(|e| VerifyError::ParseError(format!("{what} redaction is not JSON: {e}")))?;
    // Holder-side full verification of the redaction attestation requires
    // its decision graph; the disclosure verifier re-checks everything, so
    // here structural validity suffices... except binding: verify the
    // envelope signature + subject cheaply via the linked-standalone check.
    let rp = dpp::disclosure::verify_linked_redaction(&redaction_env)
        .map_err(|e| VerifyError::ParseError(format!("{what} redaction invalid: {e}")))?;
    let mut secrets = std::collections::HashMap::new();
    for sp in salts_paths {
        for entry in dpp::redaction::parse_salts_file(sp)? {
            if secrets.contains_key(&entry.field) {
                return Err(VerifyError::ParseError(format!(
                    "duplicate salts for field: {}",
                    entry.field
                )));
            }
            secrets.insert(entry.field.clone(), entry);
        }
    }
    let decision_predicate = load_verified_predicate(decision_path)?;
    let dh = dpp::decision::decision_hash(&decision_predicate).map_err(|_| {
        VerifyError::ParseError(format!("{what} decision is not a decision attestation"))
    })?;
    // Confirm the file is a decision attestation carrying that hash.
    let _ = dpp::decision::DecisionPredicate::parse(&decision_predicate)?;
    if dh != rp.decision_hash {
        return Err(VerifyError::ParseError(format!(
            "{what} decision does not match redaction target"
        )));
    }
    Ok((
        redaction_env,
        DiscloseSide {
            decision_hash: dh,
            redaction: rp,
            decision_predicate,
            secrets,
        },
    ))
}

fn side_secret<'a>(
    side: &'a DiscloseSide,
    field: &str,
    what: &str,
) -> Result<(&'a dpp::redaction::SaltEntry, String), VerifyError> {
    let entry = side
        .secrets
        .get(field)
        .ok_or_else(|| VerifyError::ParseError(format!("{what}: no salts for field {field}")))?;
    let value = dpp::redaction::resolve_field(
        &side.decision_predicate,
        &dpp::redaction::parse_field_path(field)?,
    )
    .map_err(|_| VerifyError::ParseError(format!("{what}: cannot resolve {field}")))?;
    Ok((entry, value))
}

fn side_commitment(
    side: &DiscloseSide,
    field: &str,
) -> Result<curve25519_dalek::ristretto::RistrettoPoint, VerifyError> {
    let concealed = side
        .redaction
        .concealed
        .iter()
        .find(|c| c.field == field)
        .ok_or_else(|| VerifyError::ParseError(format!("field not concealed: {field}")))?;
    dpp::zk::decode_commitment(&concealed.commitment)
        .map_err(|_| VerifyError::ParseError(format!("bad commitment for {field}")))
}

fn run_disclose(args: dpp::cli::DiscloseArgs) -> ExitCode {
    let redaction_path = match args.redaction {
        Some(p) => p,
        None => return cli_fail("--redaction is required"),
    };
    let decision_path = match args.decision {
        Some(p) => p,
        None => return cli_fail("--decision is required"),
    };
    let output = match args.output {
        Some(p) => p,
        None => return cli_fail("--output is required"),
    };
    if args.salts.is_empty() {
        return cli_fail("at least one --salts is required");
    }
    if args.linked.len() != args.linked_salts.len()
        || args.linked.len() != args.linked_decision.len()
    {
        return cli_fail("--linked, --linked-salts, and --linked-decision must align positionally");
    }
    let (redaction_env, own) =
        match load_disclose_side(&redaction_path, &args.salts, &decision_path, "primary") {
            Ok(v) => v,
            Err(e) => return cli_fail(&e.to_string()),
        };
    // Linked sides keyed by decision hash.
    let mut linked_envs: Vec<serde_json::Value> = Vec::new();
    let mut linked_sides: std::collections::HashMap<String, DiscloseSide> =
        std::collections::HashMap::new();
    for ((lp, ls), ld) in args
        .linked
        .iter()
        .zip(args.linked_salts.iter())
        .zip(args.linked_decision.iter())
    {
        match load_disclose_side(lp, std::slice::from_ref(ls), ld, "linked") {
            Ok((env, side)) => {
                if linked_sides
                    .insert(side.decision_hash.clone(), side)
                    .is_some()
                {
                    return cli_fail("duplicate linked decision");
                }
                linked_envs.push(env);
            }
            Err(e) => return cli_fail(&e.to_string()),
        }
    }
    // Revealed triples (digest recomputed at build; verifier re-checks).
    let mut revealed = Vec::new();
    for field in &args.reveal {
        let fp = match dpp::redaction::parse_field_path(field) {
            Ok(p) => p,
            Err(e) => return cli_fail(&e.to_string()),
        };
        if own
            .redaction
            .concealed
            .iter()
            .all(|c| c.field != fp.canonical())
        {
            return cli_fail(&format!("field not concealed: {}", fp.canonical()));
        }
        let (entry, value) = match side_secret(&own, &fp.canonical(), "reveal") {
            Ok(v) => v,
            Err(e) => return cli_fail(&e.to_string()),
        };
        let digest = dpp::redaction::concealment_digest(&entry.salt, &value);
        let concealed = own
            .redaction
            .concealed
            .iter()
            .find(|c| c.field == fp.canonical())
            .expect("checked above");
        if digest != concealed.digest {
            return cli_fail(&format!(
                "salt does not match concealed digest for {}",
                fp.canonical()
            ));
        }
        revealed.push((fp.canonical(), entry.salt, value));
    }
    // Proofs.
    let mut proofs = Vec::new();
    let scalar_of = |entry: &dpp::redaction::SaltEntry, value: &str| {
        (
            dpp::zk::value_scalar(value),
            curve25519_dalek::scalar::Scalar::from_bytes_mod_order(entry.blinding),
        )
    };
    for field in &args.prove_open {
        let fp = match dpp::redaction::parse_field_path(field) {
            Ok(p) => p,
            Err(e) => return cli_fail(&e.to_string()),
        };
        let (entry, value) = match side_secret(&own, &fp.canonical(), "prove-open") {
            Ok(v) => v,
            Err(e) => return cli_fail(&e.to_string()),
        };
        let c = match side_commitment(&own, &fp.canonical()) {
            Ok(p) => p,
            Err(e) => return cli_fail(&e.to_string()),
        };
        let (m, r) = scalar_of(entry, &value);
        // Recompute binding first (holder-error detection).
        if dpp::zk::commit(&m, &r) != c {
            return cli_fail(&format!(
                "salts do not open commitment for {}",
                fp.canonical()
            ));
        }
        let p =
            dpp::zk::prove_opening(&m, &r, &dpp::zk::random_scalar(), &dpp::zk::random_scalar());
        proofs.push(serde_json::json!({
            "type": "opening",
            "field": fp.canonical(),
            "announce": hex_of_32(&p.announce),
            "s1": hex_of_32(&p.s1),
            "s2": hex_of_32(&p.s2),
        }));
    }
    for spec in &args.dleq {
        let (left_s, right_s) = match spec.split_once('=') {
            Some((a, b)) if !a.is_empty() && !b.is_empty() => (a, b),
            _ => return cli_fail("--dleq must be A=B"),
        };
        let resolve_side = |side_s: &str| -> Result<(String, String), VerifyError> {
            match side_s.split_once('/') {
                Some((d, f)) => {
                    let fp = dpp::redaction::parse_field_path(f)?;
                    Ok((d.to_string(), fp.canonical()))
                }
                None => {
                    let fp = dpp::redaction::parse_field_path(side_s)?;
                    Ok((own.decision_hash.clone(), fp.canonical()))
                }
            }
        };
        let (ldh, lf) = match resolve_side(left_s) {
            Ok(v) => v,
            Err(e) => return cli_fail(&e.to_string()),
        };
        let (rdh, rf) = match resolve_side(right_s) {
            Ok(v) => v,
            Err(e) => return cli_fail(&e.to_string()),
        };
        // Re-resolve cleanly for proving (values + blindings + commitments).
        let grab = |dh: &str,
                    field: &str|
         -> Result<
            (
                curve25519_dalek::scalar::Scalar,
                curve25519_dalek::scalar::Scalar,
                curve25519_dalek::ristretto::RistrettoPoint,
            ),
            VerifyError,
        > {
            let side = if dh == own.decision_hash {
                &own
            } else {
                linked_sides.get(dh).ok_or_else(|| {
                    VerifyError::ParseError(format!("unknown linked decision: {dh}"))
                })?
            };
            let (entry, value) = side_secret(side, field, "dleq")?;
            let (m, r) = scalar_of(entry, &value);
            let c = side_commitment(side, field)?;
            if dpp::zk::commit(&m, &r) != c {
                return Err(VerifyError::ParseError(format!(
                    "salts do not open commitment for {field}"
                )));
            }
            Ok((m, r, c))
        };
        let (m, r1, c1) = match grab(&ldh, &lf) {
            Ok(v) => v,
            Err(e) => return cli_fail(&e.to_string()),
        };
        let (_, r2, c2) = match grab(&rdh, &rf) {
            Ok(v) => v,
            Err(e) => return cli_fail(&e.to_string()),
        };
        // NOTE: both sides share m by construction of the proof; if the
        // holder's values differ, verification of C2 fails downstream.
        let p = dpp::zk::prove_equal(
            &m,
            &r1,
            &r2,
            &dpp::zk::random_scalar(),
            &dpp::zk::random_scalar(),
            &dpp::zk::random_scalar(),
        );
        let _ = (c1, c2);
        proofs.push(serde_json::json!({
            "type": "equal",
            "left": {"decision_hash": ldh, "field": lf},
            "right": {"decision_hash": rdh, "field": rf},
            "a1": hex_of_32(&p.a1),
            "a2": hex_of_32(&p.a2),
            "s1": hex_of_32(&p.s1),
            "s2": hex_of_32(&p.s2),
            "s3": hex_of_32(&p.s3),
        }));
    }
    let doc = dpp::disclosure::render_package(&redaction_env, &linked_envs, &revealed, &proofs);
    if std::fs::write(&output, serde_json::to_vec_pretty(&doc).unwrap()).is_err() {
        return cli_fail("cannot write package");
    }
    let _ = writeln!(std::io::stderr(), "[OK] disclosure package written.");
    ExitCode::from(0)
}

/// `dpp verify --kind disclosure`: holder package verification. Text-only
/// output by design (no versioned JSON report for packages).
fn run_disclosure_verify(args: dpp::cli::VerifyArgs) -> ExitCode {
    if args.format != "text" {
        return cli_fail("--format json is not supported for disclosure");
    }
    let raw = match std::fs::read(&args.file) {
        Ok(b) => b,
        Err(e) => return cli_fail(&format!("cannot read package: {e}")),
    };
    let text = match std::str::from_utf8(&raw) {
        Ok(t) => t,
        Err(_) => return cli_fail("package is not valid UTF-8"),
    };
    if dpp::canonical::check_no_duplicates(text).is_err() {
        return cli_fail("package has duplicate properties");
    }
    let value: serde_json::Value = match serde_json::from_str(text) {
        Ok(v) => v,
        Err(e) => return cli_fail(&format!("package is not valid JSON: {e}")),
    };
    let pkg = match dpp::disclosure::parse_package(&value) {
        Ok(p) => p,
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "[FAIL] {e}");
            return ExitCode::from(e.exit_code() as u8);
        }
    };
    let fail1 = |m: String| {
        let _ = writeln!(std::io::stderr(), "[FAIL] {m}");
        ExitCode::from(1)
    };
    // 1. Embedded redaction attestation, fully verified with its graph.
    let redaction_bytes = serde_json::to_vec(&pkg.redaction).unwrap();
    let opts = VerifyOptions {
        kind: Kind::Redaction,
        frame_paths: args.frame,
        frame_context_paths: args.frame_context,
        parent_paths: args.parent,
        decision_path_for_approval: args.decision.clone(),
        artifacts_dir: args.artifacts,
        transparency_log: None,
    };
    let red_rep = match dpp::verify::verify_envelope_bytes(&redaction_bytes, &args.file, &opts) {
        Ok(r) => r,
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "[FAIL] {e}");
            return ExitCode::from(e.exit_code() as u8);
        }
    };
    if !red_rep.valid {
        return fail1(format!("redaction invalid: {}", red_rep.errors.join("; ")));
    }
    let _ = writeln!(std::io::stderr(), "[OK] redaction attestation valid");
    // 2. Linked redactions, standalone (no graphs: the pruning point).
    let mut commitments: std::collections::HashMap<(String, String), ([u8; 32], String)> =
        std::collections::HashMap::new();
    // False when a field is already registered with different contents:
    // a later redaction must never replace an earlier one.
    let mut register = |rp: &dpp::redaction::RedactionPredicate| -> bool {
        rp.concealed.iter().all(|c| {
            let entry = (
                dpp::zk::decode_commitment(&c.commitment)
                    .map(|p| dpp::zk::compress_point(&p))
                    .unwrap_or([0u8; 32]),
                c.digest.clone(),
            );
            let key = (rp.decision_hash.clone(), c.field.clone());
            commitments.entry(key).or_insert_with(|| entry.clone()) == &entry
        })
    };
    let own_rp = match load_verified_predicate_from(&redaction_bytes)
        .ok()
        .and_then(|v| dpp::redaction::RedactionPredicate::parse(&v).ok())
    {
        Some(p) => p,
        None => return fail1("bad redaction predicate".to_string()),
    };
    register(&own_rp);
    for linked in &pkg.linked {
        match dpp::disclosure::verify_linked_redaction(linked) {
            Ok(rp) => {
                if rp.decision_hash == own_rp.decision_hash && rp.redactor.id != own_rp.redactor.id
                {
                    return fail1("linked redaction is not by the decision actor".to_string());
                }
                if !register(&rp) {
                    return fail1(format!(
                        "conflicting redactions for {}",
                        shorten(&rp.decision_hash)
                    ));
                }
                let _ = writeln!(
                    std::io::stderr(),
                    "[OK] linked redaction valid for {}, signed by {} (its decision was not checked)",
                    shorten(&rp.decision_hash),
                    rp.redactor.id
                );
            }
            Err(e) => return fail1(format!("linked redaction invalid: {e}")),
        }
    }
    // 3. Revealed digests recomputed, and compared with the decision itself:
    // a digest only proves what the redactor committed to.
    let decision = match args.decision.as_deref().map(load_verified_predicate) {
        Some(Ok(p))
            if dpp::decision::decision_hash(&p).ok().as_ref() == Some(&own_rp.decision_hash) =>
        {
            p
        }
        _ => return fail1("cannot re-read the referenced decision".to_string()),
    };
    for r in &pkg.revealed {
        let key = (own_rp.decision_hash.clone(), r.field.clone());
        let Some((_, digest)) = commitments.get(&key) else {
            return fail1(format!("revealed field not concealed: {}", r.field));
        };
        if &dpp::redaction::concealment_digest(&r.salt, &r.value) != digest {
            return fail1(format!("revealed digest mismatch for {}", r.field));
        }
        let actual = dpp::redaction::parse_field_path(&r.field)
            .and_then(|p| dpp::redaction::resolve_field(&decision, &p));
        if actual.ok().as_ref() != Some(&r.value) {
            return fail1(format!(
                "revealed value for {} differs from the decision",
                r.field
            ));
        }
        let _ = writeln!(std::io::stderr(), "[OK] revealed {} opens", r.field);
    }
    // 4. Zero-knowledge proofs.
    for proof in &pkg.proofs {
        match proof {
            dpp::disclosure::ProofDoc::Opening {
                field,
                announce,
                s1,
                s2,
            } => {
                let key = (own_rp.decision_hash.clone(), field.clone());
                let Some((commitment, _)) = commitments.get(&key) else {
                    return fail1(format!("opening proof for unconcealed field: {field}"));
                };
                let ok = (|| {
                    let a = dpp::zk::decode_commitment(announce).ok()?;
                    let s1p = scalar_from_hex(s1)?;
                    let s2p = scalar_from_hex(s2)?;
                    Some(dpp::zk::verify_opening(&dpp::zk::OpeningProof {
                        commitment: *commitment,
                        announce: dpp::zk::compress_point(&a),
                        s1: s1p.to_bytes(),
                        s2: s2p.to_bytes(),
                    }))
                })()
                .unwrap_or(false);
                if !ok {
                    return fail1(format!("opening proof invalid for {field}"));
                }
                let _ = writeln!(std::io::stderr(), "[OK] opening proof valid for {field}");
            }
            dpp::disclosure::ProofDoc::Equal {
                left,
                right,
                a1,
                a2,
                s1,
                s2,
                s3,
            } => {
                let cl = commitments.get(&(left.decision_hash.clone(), left.field.clone()));
                let cr = commitments.get(&(right.decision_hash.clone(), right.field.clone()));
                let (Some((c1, _)), Some((c2, _))) = (cl, cr) else {
                    return fail1("equal proof references unconcealed field".to_string());
                };
                let ok = (|| {
                    let a1p = dpp::zk::decode_commitment(a1).ok()?;
                    let a2p = dpp::zk::decode_commitment(a2).ok()?;
                    let s1p = scalar_from_hex(s1)?;
                    let s2p = scalar_from_hex(s2)?;
                    let s3p = scalar_from_hex(s3)?;
                    Some(dpp::zk::verify_equal(&dpp::zk::EqualProof {
                        c1: *c1,
                        c2: *c2,
                        a1: dpp::zk::compress_point(&a1p),
                        a2: dpp::zk::compress_point(&a2p),
                        s1: s1p.to_bytes(),
                        s2: s2p.to_bytes(),
                        s3: s3p.to_bytes(),
                    }))
                })()
                .unwrap_or(false);
                if !ok {
                    return fail1("equality proof invalid".to_string());
                }
                let _ = writeln!(std::io::stderr(), "[OK] equality proof valid");
            }
        }
    }
    let _ = writeln!(
        std::io::stderr(),
        "\n[PASS] DPP Disclosure package is authentic and internally consistent.\n\n[NOTE] Proofs show equality/knowledge only. Unrevealed fields stay hidden; withheld subgraphs stay unproven."
    );
    ExitCode::from(0)
}

fn load_verified_predicate_from(raw: &[u8]) -> Result<serde_json::Value, VerifyError> {
    let env = dpp::dsse::parse_envelope(raw)?;
    let stmt = dpp::canonical::parse_strict_statement(&env.payload)?;
    let parsed = dpp::intoto::parse_statement(&stmt.value)?;
    Ok(parsed.predicate)
}

fn scalar_from_hex(s: &str) -> Option<curve25519_dalek::scalar::Scalar> {
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    let ct = curve25519_dalek::scalar::Scalar::from_canonical_bytes(out);
    if bool::from(ct.is_some()) {
        Some(ct.unwrap())
    } else {
        None
    }
}

fn shorten(h: &str) -> &str {
    h.get(..16).unwrap_or(h)
}

// --- transparency++ (SPEC §47.5/47.6): consistency + witnesses ---

fn log_leaves_checked(
    log: &std::path::Path,
) -> Result<(Vec<dpp::transparency::Entry>, Vec<[u8; 32]>), ExitCode> {
    let entries = match dpp::transparency::read_log(log) {
        Ok(e) => e,
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "[FAIL] {e}");
            return Err(ExitCode::from(e.exit_code() as u8));
        }
    };
    if entries.is_empty() {
        let _ = writeln!(std::io::stderr(), "[FAIL] log is empty");
        return Err(ExitCode::from(1));
    }
    let mut leaves = Vec::with_capacity(entries.len());
    for e in &entries {
        match dpp::transparency::leaf_hash(e) {
            Ok(l) => leaves.push(l),
            Err(e) => {
                let _ = writeln!(std::io::stderr(), "[FAIL] {e}");
                return Err(ExitCode::from(1));
            }
        }
    }
    Ok((entries, leaves))
}

fn run_consistency(args: dpp::cli::TransparencyConsistencyArgs) -> ExitCode {
    let log = match args.log {
        Some(p) => p,
        None => return cli_fail("--log is required"),
    };
    let old_root = match args.old_root {
        Some(h) if dpp::model::is_digest_str(&h) => h,
        _ => return cli_fail("--old-root must be sha256:<64-lowercase-hex>"),
    };
    let old_size = match args.old_size {
        Some(n) if n >= 1 => n as usize,
        _ => return cli_fail("--old-size must be an integer >= 1"),
    };
    let (entries, leaves) = match log_leaves_checked(&log) {
        Ok(v) => v,
        Err(code) => return code,
    };
    if old_size > leaves.len() {
        let _ = writeln!(
            std::io::stderr(),
            "[FAIL] old size {old_size} exceeds log size {}",
            leaves.len()
        );
        return ExitCode::from(1);
    }
    let new_root = dpp::transparency::tree_root(&leaves).expect("non-empty log");
    let old_leaves = &leaves[..old_size];
    let prefix_root = dpp::transparency::tree_root(old_leaves).expect("non-empty prefix");
    let old_root_bytes = match dpp::transparency::decode_root(&old_root) {
        Ok(b) => b,
        Err(_) => return cli_fail("bad --old-root"),
    };
    if prefix_root != old_root_bytes {
        let _ = writeln!(
            std::io::stderr(),
            "[FAIL] old root does not match the log prefix; refusing to prove"
        );
        return ExitCode::from(1);
    }
    if args.proof.is_some() && args.output.is_some() {
        return cli_fail("exactly one of --proof/--output (or neither for a check)");
    }
    if let Some(proof_path) = args.proof {
        // Verify mode.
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
        let proof = match dpp::transparency::parse_consistency_proof(&value) {
            Ok(p) => p,
            Err(e) => {
                let _ = writeln!(std::io::stderr(), "[FAIL] {e}");
                return ExitCode::from(e.exit_code() as u8);
            }
        };
        if proof.old_root != old_root
            || proof.old_size != old_size as u64
            || proof.new_size != entries.len() as u64
            || proof.new_root != dpp::transparency::prefixed_digest(&new_root)
        {
            let _ = writeln!(
                std::io::stderr(),
                "[FAIL] proof bindings do not match this log state"
            );
            return ExitCode::from(1);
        }
        let mut nodes = Vec::with_capacity(proof.nodes.len());
        for s in &proof.nodes {
            match dpp::transparency::decode_sibling_hex(s) {
                Ok(b) => nodes.push(b),
                Err(_) => {
                    let _ = writeln!(std::io::stderr(), "[FAIL] bad proof node hex");
                    return ExitCode::from(1);
                }
            }
        }
        if !dpp::transparency::verify_consistency(
            &leaves,
            &old_root_bytes,
            old_size,
            &nodes,
            &new_root,
        ) {
            let _ = writeln!(std::io::stderr(), "[FAIL] consistency proof invalid");
            return ExitCode::from(1);
        }
        let _ = writeln!(
            std::io::stderr(),
            "[OK] log is consistent from size {old_size} to {}.",
            leaves.len()
        );
        return ExitCode::from(0);
    }
    // Emit mode (or bare check with neither flag).
    let nodes = match dpp::transparency::consistency_proof(&leaves, old_size) {
        Ok(n) => n,
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "[FAIL] {e}");
            return ExitCode::from(1);
        }
    };
    if let Some(output) = args.output {
        let doc =
            dpp::transparency::render_consistency_proof(&dpp::transparency::ConsistencyProof {
                old_root: old_root.clone(),
                old_size: old_size as u64,
                new_size: entries.len() as u64,
                new_root: dpp::transparency::prefixed_digest(&new_root),
                nodes: nodes
                    .iter()
                    .map(|n| {
                        let mut s = String::with_capacity(64);
                        for b in n {
                            s.push_str(&format!("{b:02x}"));
                        }
                        s
                    })
                    .collect(),
            });
        if std::fs::write(&output, serde_json::to_vec_pretty(&doc).unwrap()).is_err() {
            return cli_fail("cannot write proof");
        }
        let _ = writeln!(std::io::stderr(), "[OK] consistency proof written.");
        return ExitCode::from(0);
    }
    let _ = writeln!(
        std::io::stderr(),
        "[OK] log is consistent from size {old_size} to {}.",
        leaves.len()
    );
    ExitCode::from(0)
}

fn run_witness_cosign(args: dpp::cli::WitnessCosignArgs) -> ExitCode {
    let log = match args.log {
        Some(p) => p,
        None => return cli_fail("--log is required"),
    };
    let key_path = match args.key {
        Some(p) => p,
        None => return cli_fail("--key is required"),
    };
    let output = match args.output {
        Some(p) => p,
        None => return cli_fail("--output is required"),
    };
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
    let (entries, leaves) = match log_leaves_checked(&log) {
        Ok(v) => v,
        Err(code) => return code,
    };
    let log_id = match dpp::transparency::log_id(&entries) {
        Ok(id) => id,
        Err(e) => return cli_fail(&e.to_string()),
    };
    let root = dpp::transparency::tree_root(&leaves).expect("non-empty log");
    let did = dpp::sign::did_for_signing_key(&key);
    let mut predicate = serde_json::json!({
        "log_id": dpp::transparency::prefixed_digest(&log_id),
        "root": dpp::transparency::prefixed_digest(&root),
        "tree_size": entries.len() as u64,
        "witness": {"id": did, "type": "system"},
        "timestamp": timestamp,
    });
    if let Some(s) = &args.statement {
        predicate["statement"] = serde_json::json!(s);
    }
    if dpp::witness::WitnessPredicate::parse(&predicate).is_err() {
        return cli_fail("cannot build witness predicate");
    }
    let subject = match dpp::projection::expected_transparency_subject(
        &dpp::transparency::prefixed_digest(&root),
    ) {
        Ok(s) => s,
        Err(e) => return cli_fail(&e.to_string()),
    };
    let stmt = dpp::sign::build_statement(dpp::witness::PREDICATE_TYPE, subject, predicate);
    match dpp::sign::sign_statement_bytes(&stmt, &key, &did) {
        Ok(env) => {
            if std::fs::write(&output, &env).is_err() {
                return cli_fail("cannot write output");
            }
            let _ = writeln!(
                std::io::stderr(),
                "[OK] witnessed root {} at size {}",
                dpp::transparency::prefixed_digest(&root),
                entries.len()
            );
            ExitCode::from(0)
        }
        Err(e) => cli_fail(&e.to_string()),
    }
}

/// Whole-graph content hashes for the inclusion rule: root decision,
/// bound frame, and every transitively referenced parent + parent frame
/// (content-hash closure over supplied parent files).
fn transparency_graph_hashes(
    decision: &dpp::decision::DecisionPredicate,
    opts: &VerifyOptions,
) -> Result<Vec<String>, VerifyError> {
    let mut map: std::collections::HashMap<String, (String, Vec<String>, String)> =
        std::collections::HashMap::new();
    for p in &opts.parent_paths {
        let pred = load_verified_predicate(p)?;
        let dp = dpp::decision::DecisionPredicate::parse(&pred)?;
        map.insert(
            dpp::decision::decision_hash(&pred)?,
            (
                dp.frame_hash.clone(),
                dp.parents().to_vec(),
                dp.frame_hash.clone(),
            ),
        );
    }
    // frame hash -> unit marker (frames carry no further links).
    let mut hashes = vec![
        decision_hash_of_predicate(decision)?,
        decision.frame_hash.clone(),
    ];
    let mut seen = std::collections::HashSet::new();
    seen.insert(hashes[0].clone());
    let mut stack = decision.parents().to_vec();
    while let Some(h) = stack.pop() {
        if !seen.insert(h.clone()) {
            continue;
        }
        hashes.push(h.clone());
        if let Some((fh, parents, _)) = map.get(&h) {
            hashes.push(fh.clone());
            stack.extend(parents.iter().cloned());
        }
    }
    hashes.sort();
    hashes.dedup();
    Ok(hashes)
}

fn decision_hash_of_predicate(
    decision: &dpp::decision::DecisionPredicate,
) -> Result<String, VerifyError> {
    // Re-canonicalize via JSON roundtrip: predicate struct -> value -> hash.
    let v = serde_json::to_value(decision)
        .map_err(|e| VerifyError::ParseError(format!("cannot hash predicate: {e}")))?;
    dpp::decision::decision_hash(&v)
}

/// Transitive parent actors via content-hash closure over supplied parent
/// files. Unresolvable hashes are skipped here (decision verification
/// already guarantees resolvability of referenced parents).
fn transitive_parent_actors(opts: &VerifyOptions, root_parents: &[String]) -> Vec<String> {
    let mut map: std::collections::HashMap<String, (String, Vec<String>)> =
        std::collections::HashMap::new();
    for p in &opts.parent_paths {
        let (Some(pred), Some(dp)) = load_verified_predicate(p)
            .ok()
            .and_then(|v| {
                dpp::decision::DecisionPredicate::parse(&v)
                    .ok()
                    .map(|dp| (v, dp))
            })
            .unzip()
        else {
            continue;
        };
        let Ok(h) = dpp::decision::decision_hash(&pred) else {
            continue;
        };
        map.insert(h, (dp.decision_actor.id.clone(), dp.parents().to_vec()));
    }
    let mut seen = std::collections::HashSet::new();
    let mut stack = root_parents.to_vec();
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
    parent_actors
}

/// Anchored hashes plus hash→index map and log size from a log file.
type AnchoredLog = (
    std::collections::HashSet<String>,
    std::collections::HashMap<String, u64>,
    u64,
);

fn read_anchored_hashes(log_path: &std::path::Path) -> Result<AnchoredLog, VerifyError> {
    let entries = dpp::transparency::read_log(log_path)?;
    let size = entries.len() as u64;
    let mut set = std::collections::HashSet::new();
    let mut index = std::collections::HashMap::new();
    for e in entries {
        // Earliest index wins on duplicates (history is append-only).
        index.entry(e.hash.clone()).or_insert(e.index);
        set.insert(e.hash);
    }
    Ok((set, index, size))
}

/// Every DID observed in the verified graph: frame authority, decision
/// actor, transitive parent actors, approval actors, counted endorsers.
fn policy_graph_dids(
    decision: &dpp::decision::DecisionPredicate,
    opts: &VerifyOptions,
    approvals: &[dpp::approval::ApprovalPredicate],
    endorsers: &[String],
) -> Vec<String> {
    let mut dids = vec![decision.decision_actor.id.clone()];
    if let Ok(fa) = bound_frame_authority(&opts.frame_paths, &decision.frame_hash) {
        dids.push(fa);
    }
    dids.extend(transitive_parent_actors(opts, decision.parents()));
    dids.extend(approvals.iter().map(|a| a.approval_actor.id.clone()));
    dids.extend(endorsers.iter().cloned());
    dids.sort();
    dids.dedup();
    dids
}

fn run_revoke(args: dpp::cli::RevokeArgs) -> ExitCode {
    if args.revoke.is_empty() {
        return cli_fail("at least one --revoke is required");
    }
    let key_path = match args.key {
        Some(p) => p,
        None => return cli_fail("--key is required"),
    };
    let output = match args.output {
        Some(p) => p,
        None => return cli_fail("--output is required"),
    };
    if !["human", "ai", "system"].contains(&args.authority_type.as_str()) {
        return cli_fail("--authority-type must be human|ai|system");
    }
    if let Some(r) = &args.reason {
        if r.is_empty() {
            return cli_fail("--reason must be non-empty");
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
    match dpp::sign::build_revocation(
        &key,
        &args.revoke,
        args.reason.as_deref(),
        &args.authority_type,
        timestamp,
    ) {
        Ok(env) => {
            if std::fs::write(&output, &env).is_err() {
                return cli_fail("cannot write output");
            }
            let _ = writeln!(
                std::io::stderr(),
                "[OK] revocation signed for {} DID(s)",
                args.revoke.len()
            );
            ExitCode::from(0)
        }
        Err(e) => cli_fail(&e.to_string()),
    }
}
