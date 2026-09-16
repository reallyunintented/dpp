use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum VerifyError {
    #[error("malformed JSON or structure ({0})")]
    ParseError(String),

    #[error("unsupported field or value ({0})")]
    UnsupportedError(String),

    #[error("signature verification failed ({0})")]
    SignatureError(String),

    #[error("payload is not RFC 8755 JCS canonical ({0})")]
    CanonicalityError(String),

    #[error("schema validation failed ({0})")]
    SchemaError(String),

    #[error("actor identity does not match signing key ({0})")]
    IdentityBindingError(String),

    #[error("predicate hash binding failed ({0})")]
    HashBindingError(String),

    #[error("frame hash binding failed ({0})")]
    FrameBindingError(String),

    #[error("candidate accounting failed ({0})")]
    CandidateAccountingError(String),

    #[error("parent graph error ({0})")]
    ParentGraphError(String),

    #[error("evidence verification failed ({0})")]
    EvidenceError(String),

    #[error("subject projection mismatched ({0})")]
    SubjectProjectionError(String),

    #[error("resource limit exceeded ({0})")]
    ResourceLimitError(String),

    #[error("--kind does not match authenticated predicateType ({0})")]
    KindMismatch(String),
}

impl VerifyError {
    #[must_use]
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::ResourceLimitError(_)
            | Self::ParseError(_)
            | Self::UnsupportedError(_)
            | Self::KindMismatch(_) => 2,
            _ => 1,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Frame,
    Decision,
    Approval,
    Endorsement,
    Counterfactual,
    Redaction,
    Witness,
    Revocation,
}

impl Kind {
    #[must_use]
    pub fn expected_predicate_type(self) -> &'static str {
        match self {
            Self::Frame => "https://github.com/reallyunintended/dpp/predicate/frame/v1",
            Self::Decision => "https://github.com/reallyunintended/dpp/predicate/decision/v1",
            Self::Approval => "https://github.com/reallyunintended/dpp/predicate/approval/v1",
            Self::Endorsement => {
                "https://github.com/reallyunintended/dpp/predicate/frame-endorsement/v1"
            }
            Self::Counterfactual => {
                "https://github.com/reallyunintended/dpp/predicate/counterfactual/v1"
            }
            Self::Redaction => "https://github.com/reallyunintended/dpp/predicate/redaction/v1",
            Self::Revocation => "https://github.com/reallyunintended/dpp/predicate/revocation/v1",
            Self::Witness => "https://github.com/reallyunintended/dpp/predicate/witness/v1",
        }
    }

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Frame => "frame",
            Self::Decision => "decision",
            Self::Approval => "approval",
            Self::Endorsement => "endorsement",
            Self::Counterfactual => "counterfactual",
            Self::Redaction => "redaction",
            Self::Witness => "witness",
            Self::Revocation => "revocation",
        }
    }
}

impl std::str::FromStr for Kind {
    type Err = VerifyError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "frame" => Ok(Self::Frame),
            "decision" => Ok(Self::Decision),
            "approval" => Ok(Self::Approval),
            "endorsement" => Ok(Self::Endorsement),
            "counterfactual" => Ok(Self::Counterfactual),
            "redaction" => Ok(Self::Redaction),
            "witness" => Ok(Self::Witness),
            "revocation" => Ok(Self::Revocation),
            other => Err(VerifyError::ParseError(format!(
                "unknown verification kind: {other}"
            ))),
        }
    }
}
