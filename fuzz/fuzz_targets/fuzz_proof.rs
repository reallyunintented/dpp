#![no_main]

//! Fuzz Merkle proof-path verification over synthetic leaves derived from
//! input bytes. No-panic/no-hang only; soundness properties live in
//! tests/props.rs and the lib unit tests.

use libfuzzer_sys::fuzz_target;

fn leaf(seed: &[u8], i: u64) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"fuzz-leaf");
    h.update(seed);
    h.update(i.to_ne_bytes());
    h.finalize().into()
}

fuzz_target!(|data: &[u8]| {
    if data.len() > 256 {
        return;
    }
    let n = 1 + (data.len() % 8);
    let leaves: Vec<[u8; 32]> = (0..n as u64).map(|i| leaf(data, i)).collect();
    let Some(root) = dpp::transparency::tree_root(&leaves) else {
        return;
    };
    let idx = n / 2;
    if let Ok(proof) = dpp::transparency::inclusion_proof(&leaves, idx) {
        let _ =
            dpp::transparency::verify_proof_path(&leaves[idx], idx as u64, n as u64, &proof, &root);
    }
    if n >= 2 {
        if let Ok(cproof) = dpp::transparency::consistency_proof(&leaves, n - 1) {
            let old_root = dpp::transparency::tree_root(&leaves[..n - 1]).unwrap();
            let _ =
                dpp::transparency::verify_consistency(&leaves, &old_root, n - 1, &cproof, &root);
        }
    }
});
