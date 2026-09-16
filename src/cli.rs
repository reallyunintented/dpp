use clap::{Parser, Subcommand};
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
    // NOTE: `dpp sign` uses an order-sensitive reject-scope grammar and is
    // parsed manually (see sign::parse_sign_args); main() intercepts it
    // before clap.
}

#[derive(Debug, Parser)]
pub struct VerifyArgs {
    /// Attestation file to verify.
    pub file: PathBuf,
    /// Semantic validation profile: frame | decision | approval (required).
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
    /// Output format: text | json.
    #[arg(long, default_value = "text")]
    pub format: String,
}
