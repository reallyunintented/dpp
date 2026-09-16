use crate::errors::VerifyError;
use serde::{Deserialize, Serialize};

/// `sha256:<64-lowercase-hex>` as used in predicate fields.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Digest(String);

impl Digest {
    pub fn parse(s: &str) -> Result<Self, VerifyError> {
        if !is_digest_str(s) {
            return Err(VerifyError::SchemaError(format!("bad digest: {s}")));
        }
        Ok(Self(s.to_string()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn hex_bare(&self) -> &str {
        &self.0["sha256:".len()..]
    }
}

impl std::fmt::Display for Digest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

#[must_use]
pub fn is_digest_str(s: &str) -> bool {
    let hex = s.strip_prefix("sha256:").unwrap_or("\0");
    hex.len() == 64
        && hex
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

#[must_use]
pub fn is_bare_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

#[must_use]
pub fn is_did_key_str(s: &str) -> bool {
    s.starts_with("did:key:z") && s.len() > "did:key:z".len()
}

/// Descriptive actor category. Never proves anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ActorType {
    Human,
    Ai,
    System,
}

impl ActorType {
    pub fn parse(s: &str) -> Result<Self, VerifyError> {
        match s {
            "human" => Ok(Self::Human),
            "ai" => Ok(Self::Ai),
            "system" => Ok(Self::System),
            other => Err(VerifyError::SchemaError(format!("bad actor type: {other}"))),
        }
    }

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Human => "human",
            Self::Ai => "ai",
            Self::System => "system",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Actor {
    pub id: String,
    #[serde(rename = "type")]
    pub actor_type: ActorType,
}
