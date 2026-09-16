use clap::{Args, Parser, Subcommand};
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(name = "dpp", version, about = "DPP/1.2 reference implementation")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Verify an attestation.
    Verify(VerifyArgs),
    /// Create a signed Frame attestation from local files.
    Frame(FrameArgs),
    /// Sign an Approval attestation for a verified Decision.
    Approve(ApproveArgs),
    /// Generate an Ed25519 signing key (PKCS#8 PEM).
    Keygen(KeygenArgs),
    /// Evaluate an organizational policy over a verified Decision.
    Policy(PolicyArgs),
    /// Anchor attestation hashes in a local transparency log.
    Transparency(TransparencyArgs),
    /// Propose a Frame for an external authority to sign (no keys needed).
    FramePropose(FrameProposeArgs),
    /// Sign a proposed Frame manifest as the named authority.
    FrameSign(FrameSignArgs),
    /// Countersign agreement with an exact Frame hash.
    Endorse(EndorseArgs),
    /// Witness a transparency log state (root + size).
    WitnessCosign(WitnessCosignArgs),
    /// Build a disclosure package from a redaction attestation + salts.
    Disclose(DiscloseArgs),
    /// Sign a revocation list as a revocation authority.
    Revoke(RevokeArgs),
    // NOTE: `dpp sign` uses an order-sensitive reject-scope grammar and is
    // parsed manually (see sign::parse_sign_args); main() intercepts it
    // before clap.
}

#[derive(Debug, Parser)]
pub struct VerifyArgs {
    /// Attestation file to verify.
    pub file: PathBuf,
    /// Semantic validation profile: frame | decision | approval |
    /// endorsement | counterfactual | redaction | witness | disclosure.
    /// Disclosure packages are verified by a dedicated handler (required).
    #[arg(long)]
    pub kind: Option<String>,
    /// Root frame (decision) / dependency frames; repeatable.
    #[arg(long)]
    pub frame: Vec<PathBuf>,
    /// Ancestor frame dependencies; repeatable.
    #[arg(long, name = "frame-context")]
    pub frame_context: Vec<PathBuf>,
    /// Parent decision referents; repeatable.
    #[arg(long)]
    pub parent: Vec<PathBuf>,
    /// Referenced decision (approval verification).
    #[arg(long)]
    pub decision: Option<PathBuf>,
    /// Artifact directory (closed set when supplied).
    #[arg(long)]
    pub artifacts: Option<PathBuf>,
    /// Transparency log file (for --kind witness).
    #[arg(long)]
    pub log: Option<PathBuf>,
    /// Output format: text | json.
    #[arg(long, default_value = "text")]
    pub format: String,
}

#[derive(Debug, Parser)]
pub struct FrameArgs {
    /// Policy/context file to hash.
    #[arg(long)]
    pub policy: Option<PathBuf>,
    /// Input file(s) to hash; repeatable.
    #[arg(long)]
    pub input: Vec<PathBuf>,
    /// Candidate file(s) to hash; repeatable, at least one required.
    #[arg(long)]
    pub candidate: Vec<PathBuf>,
    /// Signing key (raw seed, hex seed, or PKCS#8 PEM).
    #[arg(long)]
    pub key: Option<PathBuf>,
    /// Authority type: system | ai | human.
    #[arg(long, name = "authority-type", default_value = "system")]
    pub authority_type: String,
    /// Unix timestamp override (default: now).
    #[arg(long)]
    pub timestamp: Option<i64>,
    /// Output envelope path.
    #[arg(long)]
    pub output: Option<PathBuf>,
}

#[derive(Debug, Parser)]
pub struct ApproveArgs {
    /// Decision attestation being approved/rejected.
    #[arg(long)]
    pub decision: Option<PathBuf>,
    /// Frames needed to verify the decision graph; repeatable.
    #[arg(long)]
    pub frame: Vec<PathBuf>,
    /// Parent decisions needed to verify the graph; repeatable.
    #[arg(long)]
    pub parent: Vec<PathBuf>,
    /// Artifact directory (closed set when supplied).
    #[arg(long)]
    pub artifacts: Option<PathBuf>,
    /// Approval result: approved | rejected.
    #[arg(long)]
    pub result: Option<String>,
    /// Optional reason text.
    #[arg(long)]
    pub reason: Option<String>,
    /// Signing key.
    #[arg(long)]
    pub key: Option<PathBuf>,
    /// Actor type: human | ai | system.
    #[arg(long, name = "actor-type", default_value = "human")]
    pub actor_type: String,
    /// Unix timestamp override (default: now).
    #[arg(long)]
    pub timestamp: Option<i64>,
    /// Output envelope path.
    #[arg(long)]
    pub output: Option<PathBuf>,
}

#[derive(Debug, Parser)]
pub struct KeygenArgs {
    /// Output key path (PKCS#8 PEM, owner-only permissions).
    #[arg(long)]
    pub output: Option<PathBuf>,
    /// Deterministic 64-hex seed (for fixtures); default: random.
    #[arg(long, name = "seed-hex")]
    pub seed_hex: Option<String>,
    /// Key type; only ed25519 is supported.
    #[arg(long = "type", value_name = "TYPE", default_value = "ed25519")]
    pub key_type: String,
    /// Encrypt the PEM with a passphrase (prompted, no echo).
    #[arg(long, default_value_t = false)]
    pub encrypt: bool,
}

#[derive(Debug, Parser)]
pub struct PolicyArgs {
    /// Decision attestation to evaluate policy over.
    #[arg(long)]
    pub decision: Option<PathBuf>,
    /// Frames needed to verify the decision graph; repeatable.
    #[arg(long)]
    pub frame: Vec<PathBuf>,
    /// Parent decisions needed to verify the graph; repeatable.
    #[arg(long)]
    pub parent: Vec<PathBuf>,
    /// Artifact directory (closed set when supplied).
    #[arg(long)]
    pub artifacts: Option<PathBuf>,
    /// Policy document (dpp-policy/1.0 JSON).
    #[arg(long)]
    pub policy: Option<PathBuf>,
    /// Approval attestations; repeatable. Required iff the policy demands
    /// human approval or quorum.
    #[arg(long)]
    pub approval: Vec<PathBuf>,
    /// Endorsement attestations for endorsement quorum; repeatable.
    #[arg(long)]
    pub endorsement: Vec<PathBuf>,
    /// Transparency log for the transparency-inclusion rule.
    #[arg(long, name = "transparency-log")]
    pub transparency_log: Option<PathBuf>,
    /// Revocation lists; repeatable. Only listed authorities count.
    #[arg(long)]
    pub revocation: Vec<PathBuf>,
    /// Witness attestations for witness quorum; repeatable.
    #[arg(long)]
    pub witness: Vec<PathBuf>,
    /// Output format: text | json.
    #[arg(long, default_value = "text")]
    pub format: String,
}

#[derive(Debug, Args)]
pub struct TransparencyArgs {
    #[command(subcommand)]
    pub command: TransparencyCmd,
}

#[derive(Debug, Subcommand)]
pub enum TransparencyCmd {
    /// Append an attestation content hash to the log.
    Anchor(TransparencyAnchorArgs),
    /// Emit an inclusion proof for an anchored hash.
    Prove(TransparencyProveArgs),
    /// Check a hash is included (optionally against a proof document).
    Verify(TransparencyVerifyArgs),
    /// Print the current log root and size.
    Root(TransparencyRootArgs),
    /// Prove or verify that an old log state prefixes the current log.
    Consistency(TransparencyConsistencyArgs),
}

#[derive(Debug, Args)]
pub struct TransparencyAnchorArgs {
    /// Transparency log file (created if absent).
    #[arg(long)]
    pub log: Option<PathBuf>,
    /// Attestation file whose content hash is anchored (kind inferred).
    #[arg(long)]
    pub attestation: Option<PathBuf>,
    /// Raw content hash to anchor (exactly one of --attestation/--hash).
    #[arg(long)]
    pub hash: Option<String>,
    /// Entry kind; required with --hash, inferred from --attestation.
    #[arg(long)]
    pub kind: Option<String>,
    /// Unix timestamp override (default: now).
    #[arg(long)]
    pub timestamp: Option<i64>,
}

#[derive(Debug, Args)]
pub struct TransparencyProveArgs {
    /// Transparency log file.
    #[arg(long)]
    pub log: Option<PathBuf>,
    /// Anchored content hash.
    #[arg(long)]
    pub hash: Option<String>,
    /// Output proof path.
    #[arg(long)]
    pub output: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct TransparencyVerifyArgs {
    /// Transparency log file.
    #[arg(long)]
    pub log: Option<PathBuf>,
    /// Content hash to check.
    #[arg(long)]
    pub hash: Option<String>,
    /// Proof document (regenerate after further appends).
    #[arg(long)]
    pub proof: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct TransparencyRootArgs {
    /// Transparency log file.
    #[arg(long)]
    pub log: Option<PathBuf>,
}

#[derive(Debug, Parser)]
pub struct FrameProposeArgs {
    /// Policy/context file to hash.
    #[arg(long)]
    pub policy: Option<PathBuf>,
    /// Input file(s) to hash; repeatable.
    #[arg(long)]
    pub input: Vec<PathBuf>,
    /// Candidate file(s) to hash; repeatable, at least one required.
    #[arg(long)]
    pub candidate: Vec<PathBuf>,
    /// DID of the external authority asked to sign.
    #[arg(long, name = "authority-did")]
    pub authority_did: Option<String>,
    /// Authority type: system | ai | human.
    #[arg(long, name = "authority-type", default_value = "system")]
    pub authority_type: String,
    /// Unix timestamp override (default: now).
    #[arg(long)]
    pub timestamp: Option<i64>,
    /// Output manifest path.
    #[arg(long)]
    pub output: Option<PathBuf>,
}

#[derive(Debug, Parser)]
pub struct FrameSignArgs {
    /// Manifest file to sign.
    #[arg(long)]
    pub manifest: Option<PathBuf>,
    /// Signing key; must derive to the manifest's authority DID.
    #[arg(long)]
    pub key: Option<PathBuf>,
    /// Artifact directory for closed re-hash comparison (optional).
    #[arg(long)]
    pub artifacts: Option<PathBuf>,
    /// Output envelope path.
    #[arg(long)]
    pub output: Option<PathBuf>,
}

#[derive(Debug, Parser)]
pub struct EndorseArgs {
    /// Frame attestation being countersigned.
    #[arg(long)]
    pub frame: Option<PathBuf>,
    /// Artifact directory (closed set when supplied).
    #[arg(long)]
    pub artifacts: Option<PathBuf>,
    /// Optional non-empty agreement statement.
    #[arg(long)]
    pub statement: Option<String>,
    /// Signing (endorser) key.
    #[arg(long)]
    pub key: Option<PathBuf>,
    /// Endorser type: human | ai | system.
    #[arg(long, name = "endorser-type", default_value = "system")]
    pub endorser_type: String,
    /// Unix timestamp override (default: now).
    #[arg(long)]
    pub timestamp: Option<i64>,
    /// Output envelope path.
    #[arg(long)]
    pub output: Option<PathBuf>,
}

#[derive(Debug, Parser)]
pub struct DiscloseArgs {
    /// Redaction attestation envelope.
    #[arg(long)]
    pub redaction: Option<PathBuf>,
    /// Holder salts file(s); first is the redaction's own.
    #[arg(long)]
    pub salts: Vec<PathBuf>,
    /// Decision file carrying the concealed values (own side).
    #[arg(long)]
    pub decision: Option<PathBuf>,
    /// Linked redaction envelopes for cross-attestation proofs.
    #[arg(long)]
    pub linked: Vec<PathBuf>,
    /// Salts files for linked redactions (positional with --linked).
    #[arg(long, name = "linked-salts")]
    pub linked_salts: Vec<PathBuf>,
    /// Decision files for linked redactions (positional with --linked).
    #[arg(long, name = "linked-decision")]
    pub linked_decision: Vec<PathBuf>,
    /// Fields to reveal (repeatable).
    #[arg(long)]
    pub reveal: Vec<String>,
    /// Opening proofs for concealed fields (repeatable).
    #[arg(long, name = "prove-open")]
    pub prove_open: Vec<String>,
    /// Equality proofs `A=B`; each side `field` (own) or `dh/field` (linked).
    #[arg(long)]
    pub dleq: Vec<String>,
    /// Output package path.
    #[arg(long)]
    pub output: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct TransparencyConsistencyArgs {
    /// Transparency log file.
    #[arg(long)]
    pub log: Option<PathBuf>,
    /// Previously observed root (sha256:<hex>).
    #[arg(long, name = "old-root")]
    pub old_root: Option<String>,
    /// Previously observed size.
    #[arg(long, name = "old-size")]
    pub old_size: Option<u64>,
    /// Emit the proof here (without --proof).
    #[arg(long)]
    pub output: Option<PathBuf>,
    /// Verify this proof document (with --proof).
    #[arg(long)]
    pub proof: Option<PathBuf>,
}

#[derive(Debug, Parser)]
pub struct WitnessCosignArgs {
    /// Transparency log file.
    #[arg(long)]
    pub log: Option<PathBuf>,
    /// Witness signing key.
    #[arg(long)]
    pub key: Option<PathBuf>,
    /// Optional non-empty statement.
    #[arg(long)]
    pub statement: Option<String>,
    /// Unix timestamp override (default: now).
    #[arg(long)]
    pub timestamp: Option<i64>,
    /// Output envelope path.
    #[arg(long)]
    pub output: Option<PathBuf>,
}

#[derive(Debug, Parser)]
pub struct RevokeArgs {
    /// Revoked DID(s); repeatable, at least one required.
    #[arg(long)]
    pub revoke: Vec<String>,
    /// Optional non-empty reason.
    #[arg(long)]
    pub reason: Option<String>,
    /// Signing (revocation authority) key.
    #[arg(long)]
    pub key: Option<PathBuf>,
    /// Authority type: human | ai | system.
    #[arg(long, name = "authority-type", default_value = "system")]
    pub authority_type: String,
    /// Unix timestamp override (default: now).
    #[arg(long)]
    pub timestamp: Option<i64>,
    /// Output envelope path.
    #[arg(long)]
    pub output: Option<PathBuf>,
}
