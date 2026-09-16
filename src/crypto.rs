use crate::errors::VerifyError;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::path::Path;

const CHUNK: usize = 64 * 1024;

pub fn sha256_bytes(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex(h.finalize().as_slice())
}

pub fn sha256_file(path: &Path) -> Result<String, VerifyError> {
    let mut file = File::open(path)
        .map_err(|e| VerifyError::EvidenceError(format!("cannot open {path:?}: {e}")))?;
    let mut h = Sha256::new();
    let mut buf = [0u8; CHUNK];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| VerifyError::EvidenceError(format!("read error {path:?}: {e}")))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex(h.finalize().as_slice()))
}

pub fn digest_prefixed(data: &[u8]) -> String {
    format!("sha256:{}", sha256_bytes(data))
}

pub fn digest_file(path: &Path) -> Result<String, VerifyError> {
    Ok(format!("sha256:{}", sha256_file(path)?))
}

/// 32 CSPRNG bytes (salts, nonces). Panics only if the OS RNG fails;
/// randomness failure must never yield weak bytes.
pub fn random_bytes32() -> [u8; 32] {
    let mut out = [0u8; 32];
    getrandom::getrandom(&mut out).expect("OS RNG failure");
    out
}

pub fn is_regular_file(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .is_ok_and(|m| m.is_file())
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_sha256() {
        assert_eq!(
            sha256_bytes(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn digest_format() {
        assert_eq!(
            digest_prefixed(b"abc"),
            "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
