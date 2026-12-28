//! Unified error types for `astralis-storage`.

use thiserror::Error;

/// Errors returned by encrypted storage operations.
#[derive(Debug, Error)]
pub enum StorageError {
    /// AEAD encryption/decryption or authentication failure.
    #[error("cryptographic error: {0}")]
    Crypto(String),

    /// Argon2id key derivation error or invalid KDF parameters.
    #[error("key derivation error: {0}")]
    KeyDerivation(String),

    /// Operating system CSPRNG failure.
    #[error("random number generation error: {0}")]
    Rng(String),

    /// Filesystem I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON serialization or deserialization error.
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    /// Malformed or tampered container/chunk framing.
    #[error("invalid storage format: {0}")]
    InvalidFormat(String),

    /// Invalid cookie or `Set-Cookie` header rejected by RFC 6265 validation.
    #[error("invalid cookie: {0}")]
    InvalidCookie(String),

    /// Invalid argument passed to a storage API.
    #[error("invalid input: {0}")]
    InvalidInput(String),
}

/// Convenience result alias for `astralis-storage`.
pub type Result<T> = std::result::Result<T, StorageError>;
