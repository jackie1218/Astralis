//! Error types for `astralis-security`.

use thiserror::Error;

/// Errors returned by `astralis-security` policy and rule operations.
#[derive(Debug, Error)]
pub enum SecurityError {
    /// Failed to parse a URL.
    #[error("invalid URL: {0}")]
    InvalidUrl(#[from] url::ParseError),

    /// Failed to normalize or validate a hostname.
    #[error("invalid host '{0}'")]
    InvalidHost(String),

    /// Failed to parse or normalize a web origin.
    #[error("invalid origin '{0}'")]
    InvalidOrigin(String),

    /// A filter or policy rule could not be parsed.
    #[error("invalid security rule: {0}")]
    InvalidRule(String),

    /// JSON serialization or deserialization failed.
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    /// Filesystem I/O error while reading or persisting security state.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Convenience result alias for `astralis-security`.
pub type SecurityResult<T> = Result<T, SecurityError>;
