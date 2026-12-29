use thiserror::Error;

/// Unified result type for `astralis-vault` operations.
pub type Result<T> = std::result::Result<T, VaultError>;

/// Errors returned by `astralis-vault` operations.
#[derive(Debug, Error)]
pub enum VaultError {
    /// Filesystem or I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON serialization or deserialization error.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// CSV parsing error.
    #[error("CSV error: {0}")]
    Csv(#[from] csv::Error),

    /// SQLite database error (e.g., Chromium `Login Data` import).
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    /// URL parsing error.
    #[error("URL parse error: {0}")]
    Url(#[from] url::ParseError),

    /// Base64 or Base64url decoding error.
    #[error("base64 decode error: {0}")]
    Base64(String),

    /// Malformed or unrecognized vault or import file format.
    #[error("invalid format: {0}")]
    InvalidFormat(String),

    /// Unsupported vault envelope or payload schema version.
    #[error("unsupported version: {0}")]
    UnsupportedVersion(u32),

    /// Cryptographic operation failure (KDF, signing, key encoding, CBOR, etc.).
    #[error("cryptographic error: {0}")]
    Crypto(String),

    /// Vault decryption failed due to wrong passphrase or tampered envelope/ciphertext/AAD.
    #[error("decryption failed: invalid passphrase or corrupted/tampered vault")]
    DecryptionFailed,

    /// OS or fallback keyring backend failure.
    #[error("keyring error: {0}")]
    Keyring(String),

    /// Requested vault entry or credential was not found.
    #[error("not found: {0}")]
    NotFound(String),

    /// WebAuthn origin is not authorized for the requested Relying Party ID.
    #[error("origin '{origin}' is not valid for relying party '{expected_rp_id}'")]
    OriginMismatch {
        expected_rp_id: String,
        origin: String,
    },

    /// Invalid caller-supplied argument or configuration.
    #[error("invalid input: {0}")]
    InvalidInput(String),

    /// Unsupported cryptographic or passkey algorithm.
    #[error("unsupported algorithm: {0}")]
    UnsupportedAlgorithm(String),

    /// Chromium password is protected by Windows App-Bound Encryption (`v20`),
    /// which can only be decrypted by the originating browser's elevated service.
    #[error("password is protected by Chromium App-Bound Encryption (v20)")]
    AppBoundEncrypted,

    /// Required OS keyring or browser master key is locked or unavailable.
    #[error("keyring locked or unavailable: {0}")]
    KeyringLocked(String),
}
