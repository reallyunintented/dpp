//! Local transparency log (SPEC §47): append-only JSONL of attestation
//! content hashes with RFC 6962-style Merkle inclusion proofs.
//!
//! Trust statement: this gives tamper-evidence and ordering for anchored
//! hashes. It does NOT give third-party trust — log-file integrity is the
//! operator's job — and anchoring never implies verification.

use crate::errors::VerifyError;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub const PROOF_VERSION: &str = "dpp-proof/1.0";
pub const MAX_LOG_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_ENTRIES: usize = 1_000_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub index: u64,
    pub hash: String,
    pub kind: String,
    pub timestamp: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proof {
    pub leaf_index: u64,
    pub tree_size: u64,
    pub root: String,
    pub siblings: Vec<String>,
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn hex_decode64(s: &str) -> Result<[u8; 32], VerifyError> {
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(VerifyError::ParseError("expected 64 hex chars".into()));
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16)
            .map_err(|_| VerifyError::ParseError("bad hex".into()))?;
    }
    Ok(out)
}

/// Decode a bare 64-hex sibling hash (also validates).
pub fn decode_sibling_hex(s: &str) -> Result<[u8; 32], VerifyError> {
    hex_decode64(s)
}

/// Decode a `sha256:<hex>` root digest.
pub fn decode_root(s: &str) -> Result<[u8; 32], VerifyError> {
    let hex = s
        .strip_prefix("sha256:")
        .ok_or_else(|| VerifyError::ParseError("root must be sha256:<hex>".into()))?;
    hex_decode64(hex)
}

pub fn prefixed_digest(bytes: &[u8; 32]) -> String {
    format!("sha256:{}", hex_encode(bytes))
}

/// Canonical entry bytes (JCS over the entry object).
pub fn entry_bytes(entry: &Entry) -> Result<Vec<u8>, VerifyError> {
    let v = json!({
        "hash": entry.hash,
        "index": entry.index,
        "kind": entry.kind,
        "timestamp": entry.timestamp,
    });
    crate::canonical::jcs_canonicalize(&v)
}

/// Strict log-line parse: UTF-8, no duplicate keys, exact fields, dense
/// index, canonical bytes, valid digest/kind/timestamp.
pub fn parse_entry_line(line: &[u8], expected_index: u64) -> Result<Entry, VerifyError> {
    if line.is_empty() {
        return Err(VerifyError::ParseError("empty log line".into()));
    }
    let text = std::str::from_utf8(line)
        .map_err(|_| VerifyError::ParseError("log line is not valid UTF-8".into()))?;
    crate::canonical::check_no_duplicates(text)?;
    let v: Value = serde_json::from_str(text)
        .map_err(|e| VerifyError::ParseError(format!("log line is not valid JSON: {e}")))?;
    let obj = v
        .as_object()
        .ok_or_else(|| VerifyError::ParseError("log line must be an object".into()))?;
    for k in obj.keys() {
        if k != "index" && k != "hash" && k != "kind" && k != "timestamp" {
            return Err(VerifyError::ParseError(format!("unknown log field: {k}")));
        }
    }
    let index = obj.get("index").and_then(Value::as_u64).ok_or_else(|| {
        VerifyError::ParseError("log index must be a non-negative integer".into())
    })?;
    if index != expected_index {
        return Err(VerifyError::ParseError(format!(
            "log index gap: got {index}, want {expected_index}"
        )));
    }
    let hash = obj
        .get("hash")
        .and_then(Value::as_str)
        .ok_or_else(|| VerifyError::ParseError("log hash must be a string".into()))?;
    if !crate::model::is_digest_str(hash) {
        return Err(VerifyError::ParseError(
            "log hash must be sha256:<hex>".into(),
        ));
    }
    let kind = obj
        .get("kind")
        .and_then(Value::as_str)
        .ok_or_else(|| VerifyError::ParseError("log kind must be a string".into()))?;
    if kind != "frame" && kind != "decision" {
        return Err(VerifyError::ParseError(
            "log kind must be frame|decision".into(),
        ));
    }
    let timestamp = obj
        .get("timestamp")
        .and_then(Value::as_i64)
        .filter(|t| *t >= 0)
        .ok_or_else(|| {
            VerifyError::ParseError("log timestamp must be a non-negative integer".into())
        })?;
    let entry = Entry {
        index,
        hash: hash.to_string(),
        kind: kind.to_string(),
        timestamp,
    };
    // Canonical storage: line bytes must equal JCS(entry).
    if entry_bytes(&entry)? != line {
        return Err(VerifyError::CanonicalityError(
            "log line is not canonical".into(),
        ));
    }
    crate::canonical::reject_non_ijson(&v)
        .map_err(|_| VerifyError::ParseError("log line must not contain null".into()))?;
    Ok(entry)
}

/// RFC 6962 leaf: SHA256(0x00 ‖ entry_bytes).
pub fn leaf_hash(entry: &Entry) -> Result<[u8; 32], VerifyError> {
    let bytes = entry_bytes(entry)?;
    let mut h = Sha256::new();
    h.update([0x00]);
    h.update(&bytes);
    Ok(h.finalize().into())
}

/// RFC 6962 node: SHA256(0x01 ‖ left ‖ right).
pub fn node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x01]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

fn next_layer(layer: &[[u8; 32]]) -> Vec<[u8; 32]> {
    let mut out = Vec::with_capacity(layer.len().div_ceil(2));
    let mut i = 0;
    while i < layer.len() {
        if i + 1 < layer.len() {
            out.push(node_hash(&layer[i], &layer[i + 1]));
        } else {
            out.push(layer[i]);
        }
        i += 2;
    }
    out
}

/// Tree root over leaves (None when empty).
pub fn tree_root(leaves: &[[u8; 32]]) -> Option<[u8; 32]> {
    if leaves.is_empty() {
        return None;
    }
    let mut layer = leaves.to_vec();
    while layer.len() > 1 {
        layer = next_layer(&layer);
    }
    Some(layer[0])
}

/// Inclusion proof siblings, leaf-to-root. Promoted levels contribute no
/// sibling (standard RFC 6962 proof shape).
pub fn inclusion_proof(leaves: &[[u8; 32]], index: usize) -> Result<Vec<[u8; 32]>, VerifyError> {
    if index >= leaves.len() {
        return Err(VerifyError::ParseError("proof index out of range".into()));
    }
    let mut proof = Vec::new();
    let mut layer = leaves.to_vec();
    let mut idx = index;
    while layer.len() > 1 {
        if !(idx == layer.len() - 1 && layer.len() % 2 == 1) {
            proof.push(layer[idx ^ 1]);
        }
        idx /= 2;
        layer = next_layer(&layer);
    }
    Ok(proof)
}

/// Verify a proof path against `expected_root` for a tree of `size` leaves.
/// Returns false (not an error) on any structural mismatch.
pub fn verify_proof_path(
    leaf: &[u8; 32],
    index: u64,
    size: u64,
    siblings: &[[u8; 32]],
    expected_root: &[u8; 32],
) -> bool {
    if size == 0 {
        return false;
    }
    let Ok(idx0): Result<usize, _> = index.try_into() else {
        return false;
    };
    if index >= size {
        return false;
    }
    let mut h = *leaf;
    let mut idx = idx0;
    let mut n = size as usize;
    let mut used = 0usize;
    while n > 1 {
        if idx == n - 1 && n % 2 == 1 {
            // Promoted level: no sibling consumed.
        } else {
            if used >= siblings.len() {
                return false;
            }
            let sib = siblings[used];
            used += 1;
            h = if idx % 2 == 0 {
                node_hash(&h, &sib)
            } else {
                node_hash(&sib, &h)
            };
        }
        idx /= 2;
        n = n.div_ceil(2);
    }
    used == siblings.len() && h == *expected_root
}

/// Strict proof-document parse.
pub fn parse_proof(value: &Value) -> Result<Proof, VerifyError> {
    let obj = value
        .as_object()
        .ok_or_else(|| VerifyError::ParseError("proof must be an object".into()))?;
    for k in obj.keys() {
        if ![
            "proof_version",
            "leaf_index",
            "tree_size",
            "root",
            "siblings",
        ]
        .contains(&k.as_str())
        {
            return Err(VerifyError::ParseError(format!("unknown proof field: {k}")));
        }
    }
    let version = obj
        .get("proof_version")
        .and_then(Value::as_str)
        .ok_or_else(|| VerifyError::ParseError("proof_version must be a string".into()))?;
    if version != PROOF_VERSION {
        return Err(VerifyError::UnsupportedError(format!(
            "unsupported proof version: {version}"
        )));
    }
    let leaf_index = obj
        .get("leaf_index")
        .and_then(Value::as_u64)
        .ok_or_else(|| {
            VerifyError::ParseError("leaf_index must be a non-negative integer".into())
        })?;
    let tree_size = obj
        .get("tree_size")
        .and_then(Value::as_u64)
        .ok_or_else(|| {
            VerifyError::ParseError("tree_size must be a non-negative integer".into())
        })?;
    if tree_size == 0 || leaf_index >= tree_size {
        return Err(VerifyError::ParseError("proof index out of range".into()));
    }
    let root = obj
        .get("root")
        .and_then(Value::as_str)
        .ok_or_else(|| VerifyError::ParseError("root must be a string".into()))?;
    if !crate::model::is_digest_str(root) {
        return Err(VerifyError::ParseError("root must be sha256:<hex>".into()));
    }
    let siblings = obj
        .get("siblings")
        .and_then(Value::as_array)
        .ok_or_else(|| VerifyError::ParseError("siblings must be an array".into()))?;
    let mut out = Vec::with_capacity(siblings.len());
    for s in siblings {
        let hex = s
            .as_str()
            .ok_or_else(|| VerifyError::ParseError("siblings must be hex strings".into()))?;
        hex_decode64(hex)?;
        out.push(hex.to_string());
    }
    Ok(Proof {
        leaf_index,
        tree_size,
        root: root.to_string(),
        siblings: out,
    })
}

pub fn render_proof(proof: &Proof) -> Value {
    json!({
        "proof_version": PROOF_VERSION,
        "leaf_index": proof.leaf_index,
        "tree_size": proof.tree_size,
        "root": proof.root,
        "siblings": proof.siblings,
    })
}

/// Read + strictly validate a log file. Missing file reads as empty (anchor
/// creates it); callers needing existence handle that themselves.
pub fn read_log(path: &std::path::Path) -> Result<Vec<Entry>, VerifyError> {
    let raw = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
        Err(e) => {
            return Err(VerifyError::ParseError(format!("cannot read log: {e}")));
        }
    };
    if raw.len() as u64 > MAX_LOG_BYTES {
        return Err(VerifyError::ResourceLimitError("log file too large".into()));
    }
    if raw.is_empty() {
        return Ok(vec![]);
    }
    let text = std::str::from_utf8(&raw)
        .map_err(|_| VerifyError::ParseError("log is not valid UTF-8".into()))?;
    let mut entries = Vec::new();
    for (i, line) in text.split('\n').enumerate() {
        if line.is_empty() {
            // Tolerate exactly one trailing newline.
            if i == text.split('\n').count() - 1 {
                break;
            }
            return Err(VerifyError::ParseError("blank line in log".into()));
        }
        entries.push(parse_entry_line(line.as_bytes(), i as u64)?);
        if entries.len() > MAX_ENTRIES {
            return Err(VerifyError::ResourceLimitError(
                "too many log entries".into(),
            ));
        }
    }
    Ok(entries)
}

/// Append an entry, assigning the next dense index. Returns the stored entry.
pub fn append_entry(
    path: &std::path::Path,
    hash: &str,
    kind: &str,
    timestamp: i64,
) -> Result<Entry, VerifyError> {
    let existing = read_log(path)?;
    if existing.len() >= MAX_ENTRIES {
        return Err(VerifyError::ResourceLimitError(
            "too many log entries".into(),
        ));
    }
    let entry = Entry {
        index: existing.len() as u64,
        hash: hash.to_string(),
        kind: kind.to_string(),
        timestamp,
    };
    let mut line = entry_bytes(&entry)?;
    line.push(b'\n');
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| VerifyError::ParseError(format!("cannot open log: {e}")))?;
    f.write_all(&line)
        .map_err(|e| VerifyError::ParseError(format!("cannot append to log: {e}")))?;
    f.sync_all()
        .map_err(|e| VerifyError::ParseError(format!("cannot sync log: {e}")))?;
    Ok(entry)
}

/// Current root over a log's entries (None when empty).
pub fn log_root(entries: &[Entry]) -> Result<Option<[u8; 32]>, VerifyError> {
    let mut leaves = Vec::with_capacity(entries.len());
    for e in entries {
        leaves.push(leaf_hash(e)?);
    }
    Ok(tree_root(&leaves))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(i: u64, tag: &str) -> Entry {
        Entry {
            index: i,
            hash: format!("sha256:{}{}", tag, "0".repeat(64 - tag.len().min(64))),
            kind: "decision".into(),
            timestamp: 1000 + i as i64,
        }
    }

    fn leaves(n: usize) -> Vec<[u8; 32]> {
        (0..n as u64)
            .map(|i| leaf_hash(&entry(i, &format!("tag{i:02}"))).unwrap())
            .collect()
    }

    /// Shared fixture leaves for the consistency test module.
    pub(crate) fn leaves_for_test(n: usize) -> Vec<[u8; 32]> {
        leaves(n)
    }

    #[test]
    fn proofs_verify_at_all_sizes() {
        for n in 1..=9usize {
            let ls = leaves(n);
            let root = tree_root(&ls).unwrap();
            for i in 0..n {
                let proof = inclusion_proof(&ls, i).unwrap();
                assert!(
                    verify_proof_path(&ls[i], i as u64, n as u64, &proof, &root),
                    "n={n} i={i}"
                );
                // Wrong leaf fails (n=1 is degenerate: only one leaf exists).
                if n > 1 {
                    assert!(!verify_proof_path(
                        &ls[(i + 1) % n],
                        i as u64,
                        n as u64,
                        &proof,
                        &root
                    ));
                }
            }
        }
    }

    #[test]
    fn stale_size_proof_fails() {
        let ls = leaves(4);
        let root4 = tree_root(&ls).unwrap();
        let proof = inclusion_proof(&ls, 0).unwrap();
        let ls3 = &ls[..3];
        let root3 = tree_root(ls3).unwrap();
        // Proof built for size 4 does not verify against the size-3 root.
        assert!(!verify_proof_path(&ls[0], 0, 3, &proof, &root3));
        // And size-3 proof does not verify against the size-4 root.
        let proof3 = inclusion_proof(ls3, 0).unwrap();
        assert!(!verify_proof_path(&ls[0], 0, 4, &proof3, &root4));
    }

    #[test]
    fn entry_line_roundtrip_and_gap_rejected() {
        let e = entry(0, "ab");
        let bytes = entry_bytes(&e).unwrap();
        assert_eq!(parse_entry_line(&bytes, 0).unwrap(), e);
        assert!(parse_entry_line(&bytes, 1).is_err());
        let mut bad = bytes.clone();
        bad[10] ^= 0x01;
        // Flipped byte either breaks JSON or canonicality.
        assert!(parse_entry_line(&bad, 0).is_err());
    }
}

// ---------------------------------------------------------------------------
// Consistency proofs (RFC 6962 §2.1.2): log[0..old_size) prefixes the log.
// ---------------------------------------------------------------------------

pub const CONSISTENCY_PROOF_VERSION: &str = "dpp-consistency-proof/1.0";

/// Genesis log-id: SHA256 of the first entry's canonical bytes. Empty logs
/// have no id and are unwitnessable.
pub fn log_id(entries: &[Entry]) -> Result<[u8; 32], VerifyError> {
    let first = entries
        .first()
        .ok_or_else(|| VerifyError::ParseError("empty log has no id".into()))?;
    let bytes = entry_bytes(first)?;
    let mut h = Sha256::new();
    h.update(&bytes);
    Ok(h.finalize().into())
}

fn largest_pow2_lt(n: usize) -> usize {
    debug_assert!(n >= 2);
    let mut k = 1;
    while k * 2 < n {
        k *= 2;
    }
    k
}

fn subproof(leaves: &[[u8; 32]], offset: usize, m: usize, n: usize, proof: &mut Vec<[u8; 32]>) {
    // Nodes proving leaves[offset..offset+m) prefixes leaves[offset..offset+n).
    if m == n {
        return;
    }
    let k = largest_pow2_lt(n);
    if m <= k {
        subproof(leaves, offset, m, k, proof);
        proof.push(tree_root(&leaves[offset + k..offset + n]).expect("non-empty slice"));
    } else {
        proof.push(tree_root(&leaves[offset..offset + k]).expect("non-empty slice"));
        subproof(leaves, offset + k, m - k, n - k, proof);
    }
}

/// RFC 6962 consistency node set for old_size within leaves.
pub fn consistency_proof(
    leaves: &[[u8; 32]],
    old_size: usize,
) -> Result<Vec<[u8; 32]>, VerifyError> {
    if old_size == 0 || old_size > leaves.len() || leaves.is_empty() {
        return Err(VerifyError::ParseError(
            "consistency needs 1 <= old_size <= log size".into(),
        ));
    }
    let mut proof = Vec::new();
    subproof(leaves, 0, old_size, leaves.len(), &mut proof);
    Ok(proof)
}

/// Verify: recompute both roots and the exact node set, compare everything.
/// With the full log available this is strictly stronger than trusting nodes.
pub fn verify_consistency(
    leaves: &[[u8; 32]],
    old_root: &[u8; 32],
    old_size: usize,
    proof: &[[u8; 32]],
    new_root: &[u8; 32],
) -> bool {
    let n = leaves.len();
    if old_size == 0 || old_size > n || n == 0 {
        return false;
    }
    let (Some(comp_new), Some(comp_old)) = (tree_root(leaves), tree_root(&leaves[..old_size]))
    else {
        return false;
    };
    if &comp_new != new_root || &comp_old != old_root {
        return false;
    }
    match consistency_proof(leaves, old_size) {
        Ok(expected) => expected.as_slice() == proof,
        Err(_) => false,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsistencyProof {
    pub old_root: String,
    pub old_size: u64,
    pub new_size: u64,
    pub new_root: String,
    pub nodes: Vec<String>,
}

pub fn parse_consistency_proof(value: &Value) -> Result<ConsistencyProof, VerifyError> {
    let obj = value
        .as_object()
        .ok_or_else(|| VerifyError::ParseError("consistency proof must be an object".into()))?;
    for k in obj.keys() {
        if ![
            "proof_version",
            "old_root",
            "old_size",
            "new_size",
            "new_root",
            "nodes",
        ]
        .contains(&k.as_str())
        {
            return Err(VerifyError::ParseError(format!(
                "unknown consistency proof field: {k}"
            )));
        }
    }
    let version = obj
        .get("proof_version")
        .and_then(Value::as_str)
        .ok_or_else(|| VerifyError::ParseError("proof_version must be a string".into()))?;
    if version != CONSISTENCY_PROOF_VERSION {
        return Err(VerifyError::UnsupportedError(format!(
            "unsupported consistency proof version: {version}"
        )));
    }
    let get_digest = |k: &str| {
        let s = obj
            .get(k)
            .and_then(Value::as_str)
            .ok_or_else(|| VerifyError::ParseError(format!("{k} must be a string")))?;
        if !crate::model::is_digest_str(s) {
            return Err(VerifyError::ParseError(format!("{k} must be sha256:<hex>")));
        }
        Ok(s.to_string())
    };
    let get_size = |k: &str| {
        obj.get(k)
            .and_then(Value::as_u64)
            .ok_or_else(|| VerifyError::ParseError(format!("{k} must be a non-negative integer")))
    };
    let old_size = get_size("old_size")?;
    let new_size = get_size("new_size")?;
    if old_size == 0 || old_size > new_size || new_size == 0 {
        return Err(VerifyError::ParseError(
            "need 1 <= old_size <= new_size".into(),
        ));
    }
    let nodes = obj
        .get("nodes")
        .and_then(Value::as_array)
        .ok_or_else(|| VerifyError::ParseError("nodes must be an array".into()))?;
    let mut out = Vec::with_capacity(nodes.len());
    for s in nodes {
        let hex = s
            .as_str()
            .ok_or_else(|| VerifyError::ParseError("nodes must be hex strings".into()))?;
        hex_decode64(hex)?;
        out.push(hex.to_string());
    }
    Ok(ConsistencyProof {
        old_root: get_digest("old_root")?,
        old_size,
        new_size,
        new_root: get_digest("new_root")?,
        nodes: out,
    })
}

pub fn render_consistency_proof(proof: &ConsistencyProof) -> Value {
    json!({
        "proof_version": CONSISTENCY_PROOF_VERSION,
        "old_root": proof.old_root,
        "old_size": proof.old_size,
        "new_size": proof.new_size,
        "new_root": proof.new_root,
        "nodes": proof.nodes,
    })
}

#[cfg(test)]
mod consistency_tests {
    use super::*;
    use crate::transparency::tests::leaves_for_test;

    #[test]
    fn consistency_matrix() {
        // Every (old, new) pair with 1 <= old <= new <= 9 verifies, and the
        // proof is non-trivial exactly when old < new... (empty iff equal).
        for n in 1..=9usize {
            let ls = leaves_for_test(n);
            for old in 1..=n {
                let proof = consistency_proof(&ls, old).unwrap();
                assert_eq!(proof.is_empty(), old == n);
                let old_root = tree_root(&ls[..old]).unwrap();
                let new_root = tree_root(&ls).unwrap();
                assert!(verify_consistency(&ls, &old_root, old, &proof, &new_root));
                // Truncated node set fails (unless already empty).
                if !proof.is_empty() {
                    assert!(!verify_consistency(
                        &ls,
                        &old_root,
                        old,
                        &proof[..proof.len() - 1],
                        &new_root
                    ));
                }
            }
        }
    }

    #[test]
    fn fork_detected() {
        let mut ls = leaves_for_test(4);
        let proof = consistency_proof(&ls, 2).unwrap();
        let old_root = tree_root(&ls[..2]).unwrap();
        let new_root = tree_root(&ls).unwrap();
        assert!(verify_consistency(&ls, &old_root, 2, &proof, &new_root));
        // Rewrite history: flip a leaf in the prefix.
        ls[0] = ls[1];
        assert!(!verify_consistency(&ls, &old_root, 2, &proof, &new_root));
    }
}
