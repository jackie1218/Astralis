//! `astralis-browser` — Main Servo-powered browser crate for Astralis.
//!
//! Wires together Servo with Astralis's encrypted storage (`astralis-storage`), password &
//! WebAuthn passkey vault (`astralis-vault`), security policies (`astralis-security`),
//! theme engine (`astralis-theme`), MV2/MV3 WebExtensions (`astralis-extensions`), and
//! GitHub Releases auto-updater (`astralis-updater`).

pub mod browser_import;
pub mod cli;
pub mod drm;
pub mod engine;
pub mod headless;
pub mod profile;
pub mod protocols;
pub mod ui;
pub mod webdriver;

use std::path::Path;
use std::sync::Once;

use url::Url;

/// Current Astralis browser version (release tag version when built by CI, otherwise `Cargo.toml`).
pub const VERSION: &str = match option_env!("ASTRALIS_RELEASE_VERSION") {
    Some(v) if !v.is_empty() => v,
    _ => env!("CARGO_PKG_VERSION"),
};

/// Default privacy-respecting search URL template used by the omnibox.
pub const DEFAULT_SEARCH_TEMPLATE: &str = "https://duckduckgo.com/?q=%s";

static CRYPTO_INIT: Once = Once::new();

/// Installs `aws-lc-rs` as the process-default `rustls` crypto provider (idempotent).
pub fn init_crypto() {
    CRYPTO_INIT.call_once(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}

/// Resolves raw address-bar / CLI input into a navigable [`Url`].
///
/// Handles:
/// - Full URLs (`https://...`, `http://...`, `astralis://...`, `about:...`, `data:...`,
///   `file://...`, `chrome-extension://...`, `moz-extension://...`, `astralis-extension://...`)
/// - `localhost[:port][/path]` -> `http://localhost...`
/// - Existing local filesystem paths -> `file://...`
/// - Bare hostnames/domains (e.g. `example.com`, `rust-lang.org/learn`) -> `https://...`
/// - Free-text queries -> formatted against `search_template` (`%s` placeholder, percent-encoded)
pub fn resolve_omnibox_input(raw: &str, search_template: &str) -> Option<Url> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Check existing local file paths first (absolute or relative).
    let candidate_path = Path::new(trimmed);
    if !trimmed.contains("://")
        && candidate_path.exists()
        && let Ok(abs) = std::fs::canonicalize(candidate_path)
        && let Ok(file_url) = Url::from_file_path(abs)
    {
        return Some(file_url);
    }

    // Attempt direct URL parse.
    if let Ok(parsed) = Url::parse(trimmed) {
        let scheme = parsed.scheme();
        // `Url::parse("localhost:8080")` parses `localhost` as scheme and `8080` as path!
        if parsed.host().is_none()
            && !matches!(
                scheme,
                "about" | "data" | "blob" | "mailto" | "javascript" | "vbscript" | "astralis" | "file"
            )
            && (scheme.eq_ignore_ascii_case("localhost") || looks_like_host(scheme))
        {
            let proto = if scheme.eq_ignore_ascii_case("localhost") {
                "http"
            } else {
                "https"
            };
            if let Ok(fixed) = Url::parse(&format!("{proto}://{trimmed}")) {
                return Some(fixed);
            }
        }
        return Some(parsed);
    }

    // Bare localhost without port or with path.
    if (trimmed.eq_ignore_ascii_case("localhost")
        || trimmed.starts_with("localhost/")
        || trimmed.starts_with("127.0.0.1")
        || trimmed.starts_with("[::1]"))
        && let Ok(u) = Url::parse(&format!("http://{trimmed}"))
    {
        return Some(u);
    }

    // Bare domain-like input (no spaces, contains a dot).
    if !trimmed.contains(char::is_whitespace)
        && looks_like_host(trimmed)
        && let Ok(u) = Url::parse(&format!("https://{trimmed}"))
    {
        return Some(u);
    }

    // Fallback: search engine query with proper URL query encoding.
    let encoded: String = url::form_urlencoded::byte_serialize(trimmed.as_bytes()).collect();
    let search_url = search_template.replace("%s", &encoded);
    Url::parse(&search_url).ok()
}

fn looks_like_host(input: &str) -> bool {
    let host_part = input
        .split('/')
        .next()
        .unwrap_or(input)
        .split(':')
        .next()
        .unwrap_or(input);
    if host_part.is_empty() || host_part.starts_with('.') || host_part.ends_with('.') {
        return false;
    }
    let parts: Vec<&str> = host_part.split('.').collect();
    parts.len() >= 2
        && parts.iter().all(|label| {
            !label.is_empty()
                && label
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_urls_domains_localhost_and_searches() {
        assert_eq!(
            resolve_omnibox_input("https://example.com/a", DEFAULT_SEARCH_TEMPLATE)
                .unwrap()
                .as_str(),
            "https://example.com/a"
        );
        assert_eq!(
            resolve_omnibox_input("astralis://settings", DEFAULT_SEARCH_TEMPLATE)
                .unwrap()
                .as_str(),
            "astralis://settings"
        );
        assert_eq!(
            resolve_omnibox_input("example.org/docs", DEFAULT_SEARCH_TEMPLATE)
                .unwrap()
                .as_str(),
            "https://example.org/docs"
        );
        assert_eq!(
            resolve_omnibox_input("localhost:8080/test", DEFAULT_SEARCH_TEMPLATE)
                .unwrap()
                .as_str(),
            "http://localhost:8080/test"
        );
        assert_eq!(
            resolve_omnibox_input("rust servo browser", DEFAULT_SEARCH_TEMPLATE)
                .unwrap()
                .as_str(),
            "https://duckduckgo.com/?q=rust+servo+browser"
        );
        assert!(resolve_omnibox_input("   ", DEFAULT_SEARCH_TEMPLATE).is_none());
    }
}
