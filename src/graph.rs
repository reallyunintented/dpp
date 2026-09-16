//! Parent-DAG index + recursive traversal (PLAN §12).
//!
//! Frames indexed by computed `frame_hash`; Decisions by computed
//! `decision_hash`. Each supplied attestation is independently fully verified
//! before its content hash is trusted for resolution.

use crate::errors::VerifyError;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

pub const MAX_SUPPLIED: usize = 100;
pub const MAX_GRAPH_VISITS: usize = 10_000;
pub const MAX_PARENT_DEPTH: usize = 100;

/// A supplied attestation after independent full structural verification.
#[derive(Debug, Clone)]
pub struct IndexedFrame {
    pub path: PathBuf,
    pub frame_hash: String,
    pub predicate: crate::frame::FramePredicate,
    pub predicate_value: serde_json::Value,
    /// Digests referenced by this frame (policy/inputs/candidates).
    pub digests: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct IndexedDecision {
    pub path: PathBuf,
    pub decision_hash: String,
    pub predicate: crate::decision::DecisionPredicate,
    pub predicate_value: serde_json::Value,
    pub frame_hash: String,
    pub parents: Vec<String>,
}

#[derive(Default)]
pub struct GraphInputs {
    pub frames: HashMap<String, IndexedFrame>,
    pub decisions: HashMap<String, IndexedDecision>,
    pub warnings: Vec<Warning>,
}

#[derive(Debug, Clone)]
pub struct Warning {
    pub code: String,
    pub message: String,
    pub context: String,
}

impl Warning {
    pub fn new(code: &str, message: String, context: String) -> Self {
        Self {
            code: code.into(),
            message,
            context,
        }
    }
}

/// Load + independently verify each supplied file, then index by content hash.
/// `verify_one` performs full single-node verification (signature,
/// canonicality, schema, hash, subject) without graph recursion.
pub fn index_supplied(
    frame_paths: &[PathBuf],
    parent_paths: &[PathBuf],
    verify_one: &dyn Fn(&Path) -> Result<IndexedNode, VerifyError>,
) -> Result<GraphInputs, VerifyError> {
    let total = frame_paths.len() + parent_paths.len();
    if total > MAX_SUPPLIED {
        return Err(VerifyError::ResourceLimitError(format!(
            "too many supplied attestations ({total} > {MAX_SUPPLIED})"
        )));
    }
    // Repeated identical paths rejected.
    let mut seen_paths = HashSet::new();
    for p in frame_paths.iter().chain(parent_paths.iter()) {
        if !seen_paths.insert(p.clone()) {
            return Err(VerifyError::ParentGraphError(format!(
                "repeated input path: {}",
                p.display()
            )));
        }
    }
    let mut out = GraphInputs::default();
    // content-hash -> paths (for conflicting-duplicate detection)
    let mut frame_hash_sources: HashMap<String, Vec<PathBuf>> = HashMap::new();
    let mut decision_hash_sources: HashMap<String, Vec<PathBuf>> = HashMap::new();

    for p in frame_paths {
        let node = verify_one(p)?;
        match node {
            IndexedNode::Frame(f) => {
                frame_hash_sources
                    .entry(f.frame_hash.clone())
                    .or_default()
                    .push(p.clone());
                // Byte-identical repeated files dedupe: same hash from different
                // files is equivalent; warn. Genuinely different predicates
                // cannot share a content hash (SHA-256), so same-hash entries
                // are equivalent by construction.
                if out.frames.contains_key(&f.frame_hash) {
                    out.warnings.push(Warning::new(
                        "duplicate-frame",
                        format!("multiple frame files resolve to {}", f.frame_hash),
                        p.display().to_string(),
                    ));
                } else {
                    out.frames.insert(f.frame_hash.clone(), f);
                }
            }
            IndexedNode::Decision(_) => {
                return Err(VerifyError::ParentGraphError(format!(
                    "expected frame attestation but got decision: {}",
                    p.display()
                )));
            }
        }
    }
    for p in parent_paths {
        let node = verify_one(p)?;
        match node {
            IndexedNode::Decision(d) => {
                decision_hash_sources
                    .entry(d.decision_hash.clone())
                    .or_default()
                    .push(p.clone());
                if out.decisions.contains_key(&d.decision_hash) {
                    out.warnings.push(Warning::new(
                        "duplicate-decision",
                        format!("multiple decision files resolve to {}", d.decision_hash),
                        p.display().to_string(),
                    ));
                } else {
                    out.decisions.insert(d.decision_hash.clone(), d);
                }
            }
            IndexedNode::Frame(_) => {
                return Err(VerifyError::ParentGraphError(format!(
                    "expected decision attestation but got frame: {}",
                    p.display()
                )));
            }
        }
    }
    let _ = (frame_hash_sources, decision_hash_sources);
    Ok(out)
}

pub enum IndexedNode {
    Frame(IndexedFrame),
    Decision(IndexedDecision),
}

/// DFS cycle detection over the decision graph. `visiting` spans both node
/// types (PLAN §3.6); frames have no outgoing edges but are tracked anyway.
#[derive(Default)]
pub struct Dfs {
    pub visiting: HashSet<String>,
    pub visited: HashSet<String>,
    pub visits: usize,
    pub depth: usize,
}

impl Dfs {
    pub fn new() -> Self {
        Self {
            visiting: HashSet::new(),
            visited: HashSet::new(),
            visits: 0,
            depth: 0,
        }
    }

    pub fn enter(&mut self, hash: &str) -> Result<(), VerifyError> {
        self.visits += 1;
        if self.visits > MAX_GRAPH_VISITS {
            return Err(VerifyError::ResourceLimitError("graph too large".into()));
        }
        if self.depth > MAX_PARENT_DEPTH {
            return Err(VerifyError::ResourceLimitError(
                "parent depth exceeded".into(),
            ));
        }
        if !self.visiting.insert(hash.to_string()) {
            return Err(VerifyError::ParentGraphError(format!(
                "parent cycle at {hash}"
            )));
        }
        self.depth += 1;
        Ok(())
    }

    pub fn exit(&mut self, hash: &str) {
        self.visiting.remove(hash);
        self.visited.insert(hash.to_string());
        self.depth = self.depth.saturating_sub(1);
    }
}
