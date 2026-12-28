//! Error types for `astralis-updater`.

use thiserror::Error;

/// Unified error type returned by all `astralis-updater` operations.
#[derive(Debug, Error)]
pub enum UpdaterError {
    /// Current OS/architecture combination does not match any supported release target.
    #[error("unsupported platform target: os={os}, arch={arch}")]
    UnsupportedPlatform { os: &'static str, arch: &'static str },

    /// GitHub release tag could not be parsed as a valid SemVer version.
    #[error("invalid version tag '{tag}': {source}")]
    InvalidVersionTag {
        tag: String,
        #[source]
        source: semver::Error,
    },

    /// Provided or redirected URL was malformed or used an unsupported scheme.
    #[error("invalid URL '{url}': {reason}")]
    InvalidUrl { url: String, reason: String },

    /// A non-HTTPS URL was encountered while HTTPS is strictly required.
    #[error("insecure URL rejected (HTTPS required): {url}")]
    InsecureUrl { url: String },

    /// Underlying HTTP transport or TLS error.
    #[error("HTTP request failed for {url}: {reason}")]
    HttpRequest { url: String, reason: String },

    /// Server responded with an unexpected non-2xx HTTP status code.
    #[error("HTTP error {status} for {url}")]
    HttpStatus { status: u16, url: String },

    /// Exceeded the maximum number of HTTP redirects.
    #[error("too many HTTP redirects (exceeded {limit}) while fetching {url}")]
    TooManyRedirects { limit: usize, url: String },

    /// Redirect response was missing a `Location` header.
    #[error("missing Location header on HTTP {status} redirect for {url}")]
    MissingRedirectLocation { status: u16, url: String },

    /// Response payload exceeded the configured safety limit.
    #[error("HTTP response from {url} exceeded maximum allowed size of {limit} bytes")]
    ResponseTooLarge { url: String, limit: u64 },

    /// Failed to parse JSON from the GitHub Releases API.
    #[error("failed to parse GitHub release JSON: {0}")]
    JsonParse(#[from] serde_json::Error),

    /// No eligible release was published for the configured repository/channel.
    #[error("no eligible GitHub release found")]
    NoReleaseFound,

    /// Release did not include the expected platform archive asset.
    #[error("release {tag} is missing required platform asset '{asset_name}'")]
    MissingPlatformAsset { tag: String, asset_name: String },

    /// Release did not include `SHA256SUMS.txt` (or it could not be retrieved).
    #[error("release {tag} is missing required checksum manifest '{manifest_name}'")]
    MissingChecksumsAsset { tag: String, manifest_name: String },

    /// `SHA256SUMS.txt` did not contain an entry for the expected archive filename.
    #[error("checksum entry for '{asset_name}' not found in SHA256SUMS.txt")]
    ChecksumEntryMissing { asset_name: String },

    /// Expected SHA-256 hex digest was malformed.
    #[error("invalid SHA-256 hex digest '{digest}': {reason}")]
    InvalidChecksumFormat { digest: String, reason: String },

    /// Computed SHA-256 digest did not match the expected digest from `SHA256SUMS.txt`.
    #[error("SHA-256 checksum mismatch for {path}: expected {expected}, got {actual}")]
    ChecksumMismatch {
        path: String,
        expected: String,
        actual: String,
    },

    /// Archive entry or symlink attempted path traversal (zip-slip) outside the destination directory.
    #[error("archive path traversal rejected: {path}")]
    PathTraversal { path: String },

    /// Archive was corrupted, unsupported, or could not be extracted.
    #[error("archive extraction failed: {0}")]
    ArchiveExtraction(String),

    /// Extracted archive did not contain the expected Astralis executable.
    #[error("updated binary '{expected}' not found in extracted archive")]
    BinaryNotFoundInArchive { expected: String },

    /// Atomic binary replacement failed (rollback attempted).
    #[error("failed to apply update to {target}: {reason}")]
    ApplyFailed { target: String, reason: String },

    /// Filesystem or OS I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Convenience `Result` alias for `astralis-updater`.
pub type Result<T> = std::result::Result<T, UpdaterError>;
