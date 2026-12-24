use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt;

pub type Result<T> = std::result::Result<T, OsiError>;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    UnknownArgument,
    MissingRequiredArgument,
    InvalidArgument,
    StopAndAsk,
    CalibrationRefused,
    DesignUnconfirmed,
    DesignCrossedConflict,
    PrivacyDenied,
    StrictOfflineBlocked,
    PathTraversal,
    ApprovalRequired,
    ReplayUnsupported,
    CountMismatch,
    NoActiveFallback,
    JobTimeout,
    JobCancelled,
    // Accept the registry-specific spelling on input. error.v1 has one verification code.
    #[serde(alias = "TUF_VERIFICATION_FAILED")]
    SignatureVerificationFailed,
    SubprocessError,
    NotBuilt,
    NotFound,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OsiError {
    pub schema_version: String,
    pub code: ErrorCode,
    pub executed: bool,
    pub message: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub did_you_mean: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub corrected_args: Option<Box<Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub strike_count: Option<u8>,
}

impl OsiError {
    /// Use static public messages only. Detailed parser/IO diagnostics may contain paths or PHI.
    pub fn new(code: ErrorCode, message: &'static str) -> Self {
        Self {
            schema_version: "error.v1".into(),
            code,
            executed: false,
            message: message.into(),
            did_you_mean: vec![],
            corrected_args: None,
            strike_count: None,
        }
    }
    pub fn invalid(message: &'static str) -> Self {
        Self::new(ErrorCode::InvalidArgument, message)
    }
    pub(crate) fn path() -> Self {
        Self::new(ErrorCode::PathTraversal, "Invalid or unconfined path")
    }
}
impl fmt::Display for OsiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for OsiError {}
impl From<std::io::Error> for OsiError {
    fn from(e: std::io::Error) -> Self {
        if e.kind() == std::io::ErrorKind::NotFound {
            Self::new(ErrorCode::NotFound, "Resource not found")
        } else {
            Self::invalid("File operation failed")
        }
    }
}
impl From<serde_json::Error> for OsiError {
    fn from(_: serde_json::Error) -> Self {
        Self::invalid("Invalid JSON or field type")
    }
}
