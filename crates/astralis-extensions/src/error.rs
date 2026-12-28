//! Error types for the Astralis WebExtension engine.

use thiserror::Error;

/// Unified error type returned by `astralis-extensions` operations.
#[derive(Debug, Error)]
pub enum ExtensionError {
    /// Underlying filesystem or stream I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON serialization or deserialization error.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// ZIP archive parsing or decompression error.
    #[error("ZIP archive error: {0}")]
    Zip(#[from] zip::result::ZipError),

    /// Regular expression compilation error.
    #[error("regex error: {0}")]
    Regex(#[from] regex::Error),

    /// URL parsing error.
    #[error("URL parse error: {0}")]
    Url(#[from] url::ParseError),

    /// Manifest failed structural or semantic validation.
    #[error("invalid manifest: {0}")]
    InvalidManifest(String),

    /// Manifest specifies an unsupported `manifest_version` (only 2 and 3 are supported).
    #[error("unsupported manifest_version {0}; Astralis supports Manifest v2 and v3")]
    UnsupportedManifestVersion(u32),

    /// A Chrome/WebExtension match pattern could not be parsed.
    #[error("invalid match pattern '{0}'")]
    InvalidMatchPattern(String),

    /// Extension package (.zip, .xpi, .crx, or directory) is malformed or invalid.
    #[error("invalid extension package: {0}")]
    InvalidPackage(String),

    /// Path escapes the extension root directory (e.g. `..` traversal or absolute path).
    #[error("path traversal rejected: '{0}'")]
    PathTraversal(String),

    /// Extension with the given ID is not installed.
    #[error("extension not found: '{0}'")]
    NotFound(String),

    /// Requested resource does not exist inside the extension package.
    #[error("resource not found in extension: '{0}'")]
    ResourceNotFound(String),

    /// Caller is not allowed to access the requested resource or action.
    #[error("access denied: {0}")]
    AccessDenied(String),

    /// Extension attempted to invoke a WebExtension API without the required permission.
    #[error("extension '{extension_id}' lacks required permission '{permission}'")]
    PermissionDenied {
        /// The calling extension ID.
        extension_id: String,
        /// The missing permission name.
        permission: String,
    },

    /// Extension is not permitted to operate in incognito / private browsing mode.
    #[error("extension '{0}' is not allowed in incognito mode")]
    IncognitoNotAllowed(String),

    /// Declarative Net Request or WebRequest rule failed validation.
    #[error("invalid network rule: {0}")]
    InvalidRule(String),

    /// Invalid parameters or unsupported WebExtension API call.
    #[error("WebExtension API error: {0}")]
    ApiError(String),

    /// Storage persistence backend failure.
    #[error("extension storage error: {0}")]
    StorageError(String),
}

/// Convenience `Result` alias for `astralis-extensions`.
pub type Result<T> = std::result::Result<T, ExtensionError>;
