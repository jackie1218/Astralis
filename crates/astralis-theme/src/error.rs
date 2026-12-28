//! Error types for `astralis-theme`.

use thiserror::Error;

/// Errors returned when parsing, resolving, loading, or saving Astralis themes.
#[derive(Debug, Error)]
pub enum ThemeError {
    /// A hex color string was malformed.
    #[error("invalid hex color '{input}': {reason}")]
    InvalidColor {
        /// Original color string.
        input: String,
        /// Explanation of why parsing failed.
        reason: String,
    },

    /// A theme identifier was invalid (empty or contained unsafe characters).
    #[error("invalid theme id '{0}': must be non-empty ASCII alphanumeric, '-' or '_'")]
    InvalidThemeId(String),

    /// Requested theme ID (or `extends` base theme) does not exist.
    #[error("theme not found: '{0}'")]
    ThemeNotFound(String),

    /// Two or more themes form an `extends` cycle.
    #[error("theme inheritance cycle detected involving '{0}'")]
    InheritanceCycle(String),

    /// A standalone theme (without `extends`) omitted a required palette field.
    #[error("missing required palette token '{field}' in standalone theme '{theme_id}'")]
    MissingField {
        /// Identifier of the incomplete theme.
        theme_id: String,
        /// Name of the missing field.
        field: &'static str,
    },

    /// Failed to deserialize TOML theme syntax.
    #[error("TOML parse error: {0}")]
    TomlParse(#[from] toml::de::Error),

    /// Failed to serialize a theme to TOML.
    #[error("TOML serialize error: {0}")]
    TomlSerialize(#[from] toml::ser::Error),

    /// Failed to parse or serialize JSON theme syntax.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// Filesystem I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Convenience result alias for `astralis-theme`.
pub type ThemeResult<T> = Result<T, ThemeError>;
