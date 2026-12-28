//! Chrome / WebExtension Match Pattern and Glob matching engine.
//!
//! Implements the Chrome / WebExtensions Match Pattern specification:
//! - `<all_urls>`
//! - `<scheme>://<host>/<path>` where `<scheme>` is `*`, `http`, `https`, `file`,
//!   `ftp`, `ws`, `wss`, `chrome-extension`, or `astralis-extension`
//! - Exact hosts, wildcard `*`, and subdomain wildcards `*.example.com`
//! - Path wildcards (`*`, matching path + optional query string)
//! - Chrome globs (`*` and `?` wildcards) for `include_globs`, `exclude_globs`,
//!   and `web_accessible_resources`

use std::borrow::Cow;
use std::fmt;

use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::{ExtensionError, Result};
use crate::manifest::ContentScriptSpec;

/// Supported URL schemes in match patterns.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SchemeMatcher {
    /// `*` — matches `http` and `https` only (per Chrome/WebExtensions spec).
    HttpOrHttps,
    /// `<all_urls>` — matches `http`, `https`, `file`, `ftp`, `ws`, `wss`.
    AllUrls,
    /// An exact lowercased scheme (`http`, `https`, `file`, `ftp`, `ws`, `wss`,
    /// `chrome-extension`, `astralis-extension`).
    Exact(String),
}

impl SchemeMatcher {
    fn matches(&self, scheme: &str) -> bool {
        match self {
            Self::HttpOrHttps => matches!(scheme, "http" | "https"),
            Self::AllUrls => matches!(scheme, "http" | "https" | "file" | "ftp" | "ws" | "wss"),
            Self::Exact(expected) => expected == scheme,
        }
    }

    fn subsumes(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::AllUrls, Self::AllUrls | Self::HttpOrHttps) => true,
            (Self::AllUrls, Self::Exact(s)) => {
                matches!(s.as_str(), "http" | "https" | "file" | "ftp" | "ws" | "wss")
            }
            (Self::HttpOrHttps, Self::HttpOrHttps) => true,
            (Self::HttpOrHttps, Self::Exact(s)) => matches!(s.as_str(), "http" | "https"),
            (Self::Exact(a), Self::Exact(b)) => a == b,
            _ => false,
        }
    }
}

/// Host matching strategy in a parsed match pattern.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum HostMatcher {
    /// `*` — matches any host (and empty host for `file://`).
    Any,
    /// Empty host (valid for `file:///*`).
    Empty,
    /// `*.example.com` — matches `example.com` and any subdomain (`a.example.com`, `a.b.example.com`).
    SubdomainOrExact(String),
    /// Exact host match (lowercased).
    Exact(String),
}

impl HostMatcher {
    fn matches(&self, host: Option<&str>) -> bool {
        match self {
            Self::Any => true,
            Self::Empty => host.is_none() || host == Some(""),
            Self::SubdomainOrExact(suffix) => {
                let Some(raw) = host else {
                    return false;
                };
                let normalized = raw.trim_end_matches('.').to_ascii_lowercase();
                if normalized == *suffix {
                    return true;
                }
                normalized
                    .strip_suffix(suffix.as_str())
                    .is_some_and(|prefix| prefix.ends_with('.'))
            }
            Self::Exact(expected) => {
                let Some(raw) = host else {
                    return false;
                };
                raw.trim_end_matches('.').eq_ignore_ascii_case(expected)
            }
        }
    }

    fn subsumes(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Any, _) => true,
            (Self::Empty, Self::Empty) => true,
            (Self::SubdomainOrExact(a), Self::SubdomainOrExact(b))
            | (Self::SubdomainOrExact(a), Self::Exact(b)) => {
                b == a
                    || b.strip_suffix(a.as_str())
                        .is_some_and(|prefix| prefix.ends_with('.'))
            }
            (Self::Exact(a), Self::Exact(b)) => a == b,
            _ => false,
        }
    }
}

/// A parsed Chrome / WebExtension URL Match Pattern.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct MatchPattern {
    raw: String,
    scheme: SchemeMatcher,
    host: HostMatcher,
    path: String,
}

impl MatchPattern {
    /// Parses and validates a Chrome / WebExtension match pattern.
    pub fn parse(input: &str) -> Result<Self> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(ExtensionError::InvalidMatchPattern(input.to_string()));
        }

        if trimmed == "<all_urls>" {
            return Ok(Self {
                raw: "<all_urls>".to_string(),
                scheme: SchemeMatcher::AllUrls,
                host: HostMatcher::Any,
                path: "/*".to_string(),
            });
        }

        let Some((scheme_raw, rest)) = trimmed.split_once("://") else {
            return Err(ExtensionError::InvalidMatchPattern(input.to_string()));
        };

        let scheme_lower = scheme_raw.to_ascii_lowercase();
        let scheme = match scheme_lower.as_str() {
            "*" => SchemeMatcher::HttpOrHttps,
            "http" | "https" | "file" | "ftp" | "ws" | "wss" | "chrome-extension"
            | "astralis-extension" => SchemeMatcher::Exact(scheme_lower.clone()),
            _ => return Err(ExtensionError::InvalidMatchPattern(input.to_string())),
        };

        let Some(slash_idx) = rest.find('/') else {
            return Err(ExtensionError::InvalidMatchPattern(input.to_string()));
        };

        let host_raw = &rest[..slash_idx];
        let path_raw = &rest[slash_idx..];

        if !path_raw.starts_with('/') {
            return Err(ExtensionError::InvalidMatchPattern(input.to_string()));
        }

        let is_file = matches!(&scheme, SchemeMatcher::Exact(s) if s == "file");
        let host = parse_host(host_raw, is_file)
            .ok_or_else(|| ExtensionError::InvalidMatchPattern(input.to_string()))?;

        Ok(Self {
            raw: trimmed.to_string(),
            scheme,
            host,
            path: path_raw.to_string(),
        })
    }

    /// Returns the original pattern string.
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Returns the scheme matcher.
    pub fn scheme(&self) -> &SchemeMatcher {
        &self.scheme
    }

    /// Returns the host matcher.
    pub fn host(&self) -> &HostMatcher {
        &self.host
    }

    /// Returns the path pattern (always begins with `/`).
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Returns `true` if this pattern matches `url`.
    pub fn matches(&self, url: &Url) -> bool {
        if !self.scheme.matches(url.scheme()) {
            return false;
        }

        if !self.host.matches(url.host_str()) {
            return false;
        }

        if self.path == "/*" {
            return true;
        }

        let path_and_query = url_path_and_query(url);
        wildcard_star_match(&self.path, &path_and_query)
    }

    /// Returns `true` if every URL matched by `other` is also matched by `self`.
    pub fn subsumes(&self, other: &Self) -> bool {
        if !self.scheme.subsumes(&other.scheme) {
            return false;
        }
        if !self.host.subsumes(&other.host) {
            return false;
        }
        if self.path == "/*" {
            return true;
        }
        wildcard_star_match(&self.path, &other.path)
    }
}

impl fmt::Display for MatchPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

fn parse_host(host_raw: &str, is_file: bool) -> Option<HostMatcher> {
    if host_raw.is_empty() {
        return is_file.then_some(HostMatcher::Empty);
    }

    if host_raw == "*" {
        return Some(HostMatcher::Any);
    }

    if host_raw.chars().any(char::is_whitespace) {
        return None;
    }

    // Disallow explicit ports (except IPv6 bracketed literals like `[::1]`).
    let is_ipv6_literal = host_raw.starts_with('[') && host_raw.ends_with(']');
    if !is_ipv6_literal && host_raw.contains(':') {
        return None;
    }

    if let Some(rest) = host_raw.strip_prefix("*.") {
        if rest.is_empty()
            || rest.contains('*')
            || rest.starts_with('.')
            || rest.ends_with('.')
            || rest.contains("..")
            || rest.contains(':')
        {
            return None;
        }
        return Some(HostMatcher::SubdomainOrExact(rest.to_ascii_lowercase()));
    }

    // Wildcards are only valid as `*` or leading `*.`.
    if host_raw.contains('*') {
        return None;
    }

    let normalized = host_raw.trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty() || normalized.starts_with('.') || normalized.contains("..") {
        return None;
    }

    Some(HostMatcher::Exact(normalized))
}

/// Returns a URL's path + optional `?query` (excluding `#fragment`), matching Chromium's `PathForRequest`.
fn url_path_and_query(url: &Url) -> Cow<'_, str> {
    match url.query() {
        Some(q) => Cow::Owned(format!("{}?{q}", url.path())),
        None => Cow::Borrowed(url.path()),
    }
}

/// Returns the full URL string excluding `#fragment`, used for Chrome content-script globs.
fn url_without_fragment(url: &Url) -> Cow<'_, str> {
    let full = url.as_str();
    match full.find('#') {
        Some(idx) => Cow::Borrowed(&full[..idx]),
        None => Cow::Borrowed(full),
    }
}

/// Matches `text` against `pattern` where ONLY `*` acts as a wildcard (0 or more characters).
///
/// `?` is matched literally because match-pattern paths can contain literal query separators.
pub fn wildcard_star_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;

    while ti < t.len() {
        if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(s) = star_idx {
            pi = s + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Chrome glob matcher where `*` matches 0+ arbitrary characters and `?` matches any 1 character.
///
/// Runs in linear/polynomial two-pointer time with zero backtracking blowup or regex overhead.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(s) = star_idx {
            pi = s + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// A compiled Chrome glob pattern (`*` and `?` wildcards).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct GlobPattern(String);

impl GlobPattern {
    /// Creates a new glob pattern.
    pub fn new(pattern: impl Into<String>) -> Self {
        Self(pattern.into())
    }

    /// Returns the raw pattern string.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns `true` if this glob matches `text`.
    pub fn matches(&self, text: &str) -> bool {
        glob_match(&self.0, text)
    }

    /// Returns `true` if this glob matches the given URL (excluding `#fragment`).
    pub fn matches_url(&self, url: &Url) -> bool {
        glob_match(&self.0, &url_without_fragment(url))
    }
}

/// Evaluates whether a `ContentScriptSpec` matches the given `Url`.
///
/// Follows the Chrome / WebExtensions specification:
/// 1. At least one pattern in `matches` must match `url`.
/// 2. No pattern in `exclude_matches` may match `url`.
/// 3. If `include_globs` is non-empty, at least one glob must match `url`.
/// 4. No glob in `exclude_globs` may match `url`.
pub fn matches_content_script(spec: &ContentScriptSpec, url: &Url) -> bool {
    let matched = spec
        .matches
        .iter()
        .filter_map(|p| MatchPattern::parse(p).ok())
        .any(|pat| pat.matches(url));
    if !matched {
        return false;
    }

    let excluded = spec
        .exclude_matches
        .iter()
        .filter_map(|p| MatchPattern::parse(p).ok())
        .any(|pat| pat.matches(url));
    if excluded {
        return false;
    }

    let url_str = url_without_fragment(url);

    if !spec.include_globs.is_empty()
        && !spec
            .include_globs
            .iter()
            .any(|g| glob_match(g, &url_str))
    {
        return false;
    }

    if spec
        .exclude_globs
        .iter()
        .any(|g| glob_match(g, &url_str))
    {
        return false;
    }

    true
}

/// Returns `true` if `entry` looks like a host match pattern rather than an API permission name.
///
/// Used by the Manifest v2 parser to split host permissions out of `permissions` and by the
/// Manifest v3 validator to reject host patterns placed in `permissions`.
pub fn is_match_pattern_syntax(entry: &str) -> bool {
    let trimmed = entry.trim();
    trimmed == "<all_urls>" || trimmed.contains("://")
}

/// Validates and normalizes a relative path inside an extension package.
///
/// Rejects empty paths, leading slashes, Windows drive prefixes, null bytes, backslashes
/// escaping root, and any `..` traversal segments.
pub fn normalize_extension_path(raw: &str) -> Result<String> {
    if raw.contains('\0') {
        return Err(ExtensionError::PathTraversal(raw.to_string()));
    }

    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ExtensionError::PathTraversal(raw.to_string()));
    }

    // Reject Windows-style drive prefixes like `C:\...` or `C:/...`
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(ExtensionError::PathTraversal(raw.to_string()));
    }

    let replaced = trimmed.replace('\\', "/");
    if replaced.starts_with('/') {
        return Err(ExtensionError::PathTraversal(raw.to_string()));
    }

    let mut parts = Vec::new();
    for segment in replaced.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            return Err(ExtensionError::PathTraversal(raw.to_string()));
        }
        parts.push(segment);
    }

    if parts.is_empty() {
        return Err(ExtensionError::PathTraversal(raw.to_string()));
    }

    Ok(parts.join("/"))
}

/// Like [`normalize_extension_path`], but permits a leading `/` (common in `runtime.getURL("/foo")`
/// and `chrome-extension://<id>/foo` URLs) while still strictly rejecting `..` traversal.
pub fn normalize_resource_request_path(raw: &str) -> Result<String> {
    if raw.contains('\0') {
        return Err(ExtensionError::PathTraversal(raw.to_string()));
    }
    let stripped = raw.trim().trim_start_matches('/');
    normalize_extension_path(stripped)
}
