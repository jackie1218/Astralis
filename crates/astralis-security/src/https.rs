//! HTTPS-First and HTTPS-Only navigation policy enforcement.
//!
//! Upgrades plaintext `http://` navigations to `https://` by default while
//! exempting loopback hosts and internal/non-HTTP schemes, and isolating
//! incognito per-host exceptions so they are never persisted to disk.

use std::collections::BTreeSet;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;

use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::{SecurityError, SecurityResult};

/// Internal and non-HTTP schemes that are always exempt from HTTPS upgrades/blocking.
pub const EXEMPT_SCHEMES: &[&str] = &[
    "astralis",
    "about",
    "data",
    "blob",
    "file",
    "chrome-extension",
    "moz-extension",
];

/// Enforcement mode for HTTP-to-HTTPS navigation upgrades.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum HttpsMode {
    /// Attempt to upgrade all non-exempt `http://` navigations to `https://`,
    /// falling back to an interstitial warning if the upgrade fails.
    #[default]
    HttpsFirst,
    /// Strictly block all non-exempt `http://` navigations unless explicitly
    /// permitted via a per-host exception.
    HttpsOnly,
    /// Allow `http://` navigations without upgrading or blocking.
    Permissive,
}

/// Result of evaluating a navigation URL against [`HttpsFirstPolicy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NavigationDecision {
    /// Proceed with the navigation as requested.
    Allow,
    /// Upgrade the navigation to the given `https://` URL.
    UpgradeTo(Url),
    /// Show an insecure-connection interstitial warning before proceeding.
    WarnInsecure {
        /// The original insecure URL.
        url: Url,
        /// Human-readable reason explaining why the warning is shown.
        reason: String,
    },
    /// Block the insecure navigation.
    Block {
        /// The blocked URL.
        url: Url,
        /// Human-readable reason explaining why the navigation was blocked.
        reason: String,
    },
}

/// Returns `true` if `scheme` is an internal or non-HTTP scheme exempt from HTTPS enforcement.
pub fn is_exempt_scheme(scheme: &str) -> bool {
    EXEMPT_SCHEMES
        .iter()
        .any(|exempt| exempt.eq_ignore_ascii_case(scheme))
}

/// Normalizes a hostname (lowercased, trimmed, trailing FQDN dot removed).
pub fn normalize_host(host: &str) -> SecurityResult<String> {
    let trimmed = host.trim();
    if trimmed.is_empty()
        || trimmed.chars().any(|c| {
            c.is_whitespace() || matches!(c, '/' | '?' | '#' | '@' | '\\')
        })
    {
        return Err(SecurityError::InvalidHost(host.to_string()));
    }

    // Strip optional IPv6 brackets when validating, then keep canonical lowercase form.
    let without_trailing_dot = trimmed.trim_end_matches('.');
    if without_trailing_dot.is_empty() {
        return Err(SecurityError::InvalidHost(host.to_string()));
    }

    // Canonicalize bracketed or bare IPv6 literals to bracketed lowercase form `[::1]`
    // so `::1` and `[::1]` match identically.
    let inner = without_trailing_dot
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(without_trailing_dot);
    if let Ok(ipv6) = inner.parse::<Ipv6Addr>() {
        return Ok(format!("[{ipv6}]"));
    }

    Ok(without_trailing_dot.to_ascii_lowercase())
}

/// Returns `true` if `host` refers to a loopback address (`localhost`, `*.localhost`,
/// `127.0.0.0/8` including `127.0.0.1`, or `::1` / `[::1]`).
pub fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return false;
    }

    let lower = trimmed.to_ascii_lowercase();
    if lower == "localhost" || lower.ends_with(".localhost") {
        return true;
    }

    let unwrapped = lower
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(&lower);

    if let Ok(ipv4) = unwrapped.parse::<Ipv4Addr>() {
        return ipv4.is_loopback();
    }
    if let Ok(ipv6) = unwrapped.parse::<Ipv6Addr>() {
        return ipv6.is_loopback();
    }

    false
}

/// Returns `true` if `url` targets a loopback host.
pub fn is_loopback_url(url: &Url) -> bool {
    url.host_str().is_some_and(is_loopback_host)
}

/// Upgrades an `http://` URL to `https://`, preserving host, path, query, fragment,
/// and non-default port. Returns `None` if `url` is not an `http://` URL.
pub fn upgrade_http_to_https(url: &Url) -> Option<Url> {
    if !url.scheme().eq_ignore_ascii_case("http") {
        return None;
    }
    let mut upgraded = url.clone();
    upgraded.set_scheme("https").ok()?;
    Some(upgraded)
}

#[derive(Debug, Clone, Default)]
struct PolicyState {
    mode: HttpsMode,
    incognito: bool,
    persistent_exceptions: BTreeSet<String>,
    ephemeral_exceptions: BTreeSet<String>,
    incognito_exceptions: BTreeSet<String>,
    failed_upgrades: BTreeSet<String>,
    incognito_failed_upgrades: BTreeSet<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct PersistedHttpsPolicy {
    mode: HttpsMode,
    persistent_exceptions: BTreeSet<String>,
}

/// Thread-safe HTTPS-First / HTTPS-Only navigation policy engine.
///
/// Supports per-host HTTP exceptions with strict incognito isolation: when
/// `is_incognito` is enabled (either on the policy instance via
/// [`HttpsFirstPolicy::new_incognito`] / [`HttpsFirstPolicy::with_incognito`],
/// or per call via [`HttpsFirstPolicy::allow_http_for_host_in_context`]),
/// exceptions are never written to the persistent exception list.
#[derive(Debug)]
pub struct HttpsFirstPolicy {
    state: RwLock<PolicyState>,
}

impl Default for HttpsFirstPolicy {
    fn default() -> Self {
        Self::new(HttpsMode::HttpsFirst)
    }
}

impl HttpsFirstPolicy {
    /// Creates a new normal-mode policy with the given [`HttpsMode`].
    pub fn new(mode: HttpsMode) -> Self {
        Self {
            state: RwLock::new(PolicyState {
                mode,
                incognito: false,
                ..PolicyState::default()
            }),
        }
    }

    /// Creates a new incognito-mode policy where per-host exceptions are
    /// always kept ephemeral and never persisted.
    pub fn new_incognito(mode: HttpsMode) -> Self {
        Self {
            state: RwLock::new(PolicyState {
                mode,
                incognito: true,
                ..PolicyState::default()
            }),
        }
    }

    /// Builder-style helper to set the default incognito flag on this policy instance.
    pub fn with_incognito(self, incognito: bool) -> Self {
        self.state.write().incognito = incognito;
        self
    }

    /// Returns the currently configured [`HttpsMode`].
    pub fn mode(&self) -> HttpsMode {
        self.state.read().mode
    }

    /// Updates the [`HttpsMode`].
    pub fn set_mode(&self, mode: HttpsMode) {
        self.state.write().mode = mode;
    }

    /// Returns `true` if this policy instance is flagged as incognito.
    pub fn is_incognito(&self) -> bool {
        self.state.read().incognito
    }

    /// Sets the incognito flag on this policy instance.
    pub fn set_incognito(&self, incognito: bool) {
        self.state.write().incognito = incognito;
    }

    /// Evaluates a top-level navigation against this policy using the instance's
    /// configured incognito context.
    pub fn evaluate_navigation(&self, url: &Url) -> NavigationDecision {
        let is_incognito = self.state.read().incognito;
        self.evaluate_navigation_in_context(url, is_incognito)
    }

    /// Evaluates a top-level navigation for an explicit normal or incognito context.
    pub fn evaluate_navigation_in_context(
        &self,
        url: &Url,
        is_incognito: bool,
    ) -> NavigationDecision {
        let scheme = url.scheme();

        // Already encrypted HTTPS or explicitly exempt internal/non-HTTP scheme.
        if scheme.eq_ignore_ascii_case("https") || is_exempt_scheme(scheme) {
            return NavigationDecision::Allow;
        }

        // Non-HTTP schemes (e.g., mailto:, tel:, ftp:) are outside HTTP upgrade policy.
        if !scheme.eq_ignore_ascii_case("http") {
            return NavigationDecision::Allow;
        }

        // Always exempt loopback hosts (localhost, *.localhost, 127.0.0.1, [::1]).
        if is_loopback_url(url) {
            return NavigationDecision::Allow;
        }

        let state = self.state.read();
        if state.mode == HttpsMode::Permissive {
            return NavigationDecision::Allow;
        }

        let normalized_host = match url.host_str().and_then(|h| normalize_host(h).ok()) {
            Some(host) => host,
            None => {
                return NavigationDecision::Block {
                    url: url.clone(),
                    reason: "HTTP URL is missing a valid host".to_string(),
                };
            }
        };

        // Check per-host allowlist (incognito exceptions never bleed into normal mode).
        let is_allowed = if is_incognito {
            state.incognito_exceptions.contains(&normalized_host)
                || state.persistent_exceptions.contains(&normalized_host)
        } else {
            state.persistent_exceptions.contains(&normalized_host)
                || state.ephemeral_exceptions.contains(&normalized_host)
        };
        if is_allowed {
            return NavigationDecision::Allow;
        }

        match state.mode {
            HttpsMode::Permissive => NavigationDecision::Allow,
            HttpsMode::HttpsOnly => NavigationDecision::Block {
                url: url.clone(),
                reason: format!(
                    "HTTPS-Only mode blocked insecure HTTP navigation to '{normalized_host}'"
                ),
            },
            HttpsMode::HttpsFirst => {
                let previously_failed = if is_incognito {
                    state.incognito_failed_upgrades.contains(&normalized_host)
                } else {
                    state.failed_upgrades.contains(&normalized_host)
                };

                if previously_failed {
                    NavigationDecision::WarnInsecure {
                        url: url.clone(),
                        reason: format!(
                            "HTTPS upgrade is unavailable for '{normalized_host}'; continuing will use unencrypted HTTP"
                        ),
                    }
                } else if let Some(upgraded) = upgrade_http_to_https(url) {
                    NavigationDecision::UpgradeTo(upgraded)
                } else {
                    NavigationDecision::WarnInsecure {
                        url: url.clone(),
                        reason: format!("Could not construct HTTPS upgrade URL for '{normalized_host}'"),
                    }
                }
            }
        }
    }

    /// Records that an attempted HTTPS upgrade failed for `original_http_url`'s host
    /// and returns the resulting fallback [`NavigationDecision`].
    pub fn evaluate_upgrade_failure(&self, original_http_url: &Url) -> NavigationDecision {
        let is_incognito = self.state.read().incognito;
        self.evaluate_upgrade_failure_in_context(original_http_url, is_incognito)
    }

    /// Context-explicit variant of [`Self::evaluate_upgrade_failure`].
    pub fn evaluate_upgrade_failure_in_context(
        &self,
        original_http_url: &Url,
        is_incognito: bool,
    ) -> NavigationDecision {
        if let Some(host) = original_http_url
            .host_str()
            .and_then(|h| normalize_host(h).ok())
        {
            let mut state = self.state.write();
            if is_incognito {
                state.incognito_failed_upgrades.insert(host);
            } else {
                state.failed_upgrades.insert(host);
            }
        }
        self.evaluate_navigation_in_context(original_http_url, is_incognito)
    }

    /// Adds a per-host exception allowing HTTP navigation to `host`.
    ///
    /// If `persist` is `true` and this policy is NOT in incognito mode, the
    /// exception is recorded in the persistent exception set (serialized by
    /// [`Self::to_json`] / [`Self::save_to_file`]). When this policy is in
    /// incognito mode, `persist` is ignored and the exception is strictly
    /// ephemeral so incognito browsing history can never leak to disk.
    pub fn allow_http_for_host(&self, host: &str, persist: bool) -> SecurityResult<()> {
        let is_incognito = self.state.read().incognito;
        self.allow_http_for_host_in_context(host, persist, is_incognito)
    }

    /// Context-explicit variant of [`Self::allow_http_for_host`].
    ///
    /// When `is_incognito` is `true`, `persist` is ignored and the exception is
    /// stored only in the ephemeral incognito overlay.
    pub fn allow_http_for_host_in_context(
        &self,
        host: &str,
        persist: bool,
        is_incognito: bool,
    ) -> SecurityResult<()> {
        let normalized = normalize_host(host)?;
        let mut state = self.state.write();

        if is_incognito || state.incognito {
            state.incognito_exceptions.insert(normalized);
        } else if persist {
            state.ephemeral_exceptions.remove(&normalized);
            state.persistent_exceptions.insert(normalized);
        } else {
            state.ephemeral_exceptions.insert(normalized);
        }

        Ok(())
    }

    /// Removes `host` from all exception lists (persistent, session, and incognito).
    /// Returns `true` if an entry was removed.
    pub fn remove_http_exception(&self, host: &str) -> SecurityResult<bool> {
        let normalized = normalize_host(host)?;
        let mut state = self.state.write();
        let removed_p = state.persistent_exceptions.remove(&normalized);
        let removed_e = state.ephemeral_exceptions.remove(&normalized);
        let removed_i = state.incognito_exceptions.remove(&normalized);
        Ok(removed_p || removed_e || removed_i)
    }

    /// Returns `true` if `host` currently has an HTTP exception in the policy's default context.
    pub fn is_http_allowed_for_host(&self, host: &str) -> bool {
        let is_incognito = self.state.read().incognito;
        self.is_http_allowed_for_host_in_context(host, is_incognito)
    }

    /// Returns `true` if `host` currently has an HTTP exception in the given context.
    pub fn is_http_allowed_for_host_in_context(&self, host: &str, is_incognito: bool) -> bool {
        let Ok(normalized) = normalize_host(host) else {
            return false;
        };
        let state = self.state.read();
        if is_incognito {
            state.incognito_exceptions.contains(&normalized)
                || state.persistent_exceptions.contains(&normalized)
        } else {
            state.persistent_exceptions.contains(&normalized)
                || state.ephemeral_exceptions.contains(&normalized)
        }
    }

    /// Returns a sorted snapshot of all persistent per-host HTTP exceptions.
    pub fn persistent_exceptions(&self) -> Vec<String> {
        self.state
            .read()
            .persistent_exceptions
            .iter()
            .cloned()
            .collect()
    }

    /// Returns a sorted snapshot of all non-persisted session HTTP exceptions.
    pub fn ephemeral_exceptions(&self) -> Vec<String> {
        self.state
            .read()
            .ephemeral_exceptions
            .iter()
            .cloned()
            .collect()
    }

    /// Returns a sorted snapshot of all incognito-only HTTP exceptions.
    pub fn incognito_exceptions(&self) -> Vec<String> {
        self.state
            .read()
            .incognito_exceptions
            .iter()
            .cloned()
            .collect()
    }

    /// Wipes all incognito exceptions and incognito upgrade-failure markers.
    pub fn clear_incognito(&self) {
        let mut state = self.state.write();
        state.incognito_exceptions.clear();
        state.incognito_failed_upgrades.clear();
    }

    /// Clears recorded HTTPS upgrade failures for both normal and incognito contexts.
    pub fn clear_failed_upgrades(&self) {
        let mut state = self.state.write();
        state.failed_upgrades.clear();
        state.incognito_failed_upgrades.clear();
    }

    /// Serializes the policy mode and **only persistent** host exceptions to JSON.
    /// Ephemeral and incognito exceptions are never included.
    pub fn to_json(&self) -> SecurityResult<String> {
        let state = self.state.read();
        let persisted = PersistedHttpsPolicy {
            mode: state.mode,
            persistent_exceptions: state.persistent_exceptions.clone(),
        };
        Ok(serde_json::to_string_pretty(&persisted)?)
    }

    /// Deserializes a normal-mode policy from JSON produced by [`Self::to_json`].
    pub fn from_json(json: &str) -> SecurityResult<Self> {
        let persisted: PersistedHttpsPolicy = serde_json::from_str(json)?;
        let mut normalized = BTreeSet::new();
        for host in persisted.persistent_exceptions {
            normalized.insert(normalize_host(&host)?);
        }
        Ok(Self {
            state: RwLock::new(PolicyState {
                mode: persisted.mode,
                incognito: false,
                persistent_exceptions: normalized,
                ..PolicyState::default()
            }),
        })
    }

    /// Saves the persistent policy state to a JSON file on disk.
    pub fn save_to_file(&self, path: &Path) -> SecurityResult<()> {
        let json = self.to_json()?;
        std::fs::write(path, json)?;
        Ok(())
    }

    /// Loads a policy from a JSON file on disk.
    pub fn load_from_file(path: &Path) -> SecurityResult<Self> {
        let json = std::fs::read_to_string(path)?;
        Self::from_json(&json)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_mode_is_https_first_and_upgrades_http() {
        let policy = HttpsFirstPolicy::default();
        assert_eq!(policy.mode(), HttpsMode::HttpsFirst);

        let url = Url::parse("http://example.com/docs/page?a=1#top").unwrap();
        let decision = policy.evaluate_navigation(&url);
        assert_eq!(
            decision,
            NavigationDecision::UpgradeTo(
                Url::parse("https://example.com/docs/page?a=1#top").unwrap()
            )
        );
    }

    #[test]
    fn https_url_is_always_allowed() {
        let policy = HttpsFirstPolicy::new(HttpsMode::HttpsOnly);
        let url = Url::parse("https://example.com/").unwrap();
        assert_eq!(policy.evaluate_navigation(&url), NavigationDecision::Allow);
    }

    #[test]
    fn exempts_loopback_hosts_even_in_https_only() {
        let policy = HttpsFirstPolicy::new(HttpsMode::HttpsOnly);
        let loopback_urls = [
            "http://localhost/",
            "http://localhost:8080/api",
            "http://app.localhost:3000/",
            "http://LOCALHOST./test",
            "http://127.0.0.1/",
            "http://127.0.0.1:9000/health",
            "http://127.42.0.1/",
            "http://[::1]/",
            "http://[::1]:5173/index.html",
        ];

        for raw in loopback_urls {
            let url = Url::parse(raw).unwrap();
            assert_eq!(
                policy.evaluate_navigation(&url),
                NavigationDecision::Allow,
                "expected loopback URL {raw} to be exempt"
            );
        }
    }

    #[test]
    fn exempts_internal_and_non_http_schemes() {
        let policy = HttpsFirstPolicy::new(HttpsMode::HttpsOnly);
        let exempt_urls = [
            "astralis://settings",
            "about:blank",
            "data:text/plain,hello",
            "blob:https://example.com/1234",
            "file:///tmp/index.html",
            "chrome-extension://abcdefghijklmnopabcdefghijklmnop/popup.html",
            "moz-extension://12345678-1234-1234-1234-1234567890ab/options.html",
        ];

        for raw in exempt_urls {
            let url = Url::parse(raw).unwrap();
            assert_eq!(
                policy.evaluate_navigation(&url),
                NavigationDecision::Allow,
                "expected scheme in {raw} to be exempt"
            );
        }
    }

    #[test]
    fn https_only_blocks_http_and_permissive_allows_http() {
        let url = Url::parse("http://insecure.example/").unwrap();

        let strict = HttpsFirstPolicy::new(HttpsMode::HttpsOnly);
        assert!(matches!(
            strict.evaluate_navigation(&url),
            NavigationDecision::Block { .. }
        ));

        let permissive = HttpsFirstPolicy::new(HttpsMode::Permissive);
        assert_eq!(
            permissive.evaluate_navigation(&url),
            NavigationDecision::Allow
        );
    }

    #[test]
    fn upgrade_failure_triggers_warn_insecure_in_https_first() {
        let policy = HttpsFirstPolicy::new(HttpsMode::HttpsFirst);
        let url = Url::parse("http://legacy.example/login").unwrap();

        assert!(matches!(
            policy.evaluate_navigation(&url),
            NavigationDecision::UpgradeTo(_)
        ));

        let fallback = policy.evaluate_upgrade_failure(&url);
        assert!(matches!(fallback, NavigationDecision::WarnInsecure { .. }));

        // Subsequent navigation also warns until user grants an exception.
        assert!(matches!(
            policy.evaluate_navigation(&url),
            NavigationDecision::WarnInsecure { .. }
        ));

        policy.allow_http_for_host("legacy.example", false).unwrap();
        assert_eq!(policy.evaluate_navigation(&url), NavigationDecision::Allow);
    }

    #[test]
    fn incognito_exceptions_are_never_persisted_or_leaked() {
        let incognito_policy = HttpsFirstPolicy::new_incognito(HttpsMode::HttpsFirst);
        incognito_policy
            .allow_http_for_host("secret.example", true)
            .unwrap();

        assert!(incognito_policy.persistent_exceptions().is_empty());
        assert_eq!(
            incognito_policy.incognito_exceptions(),
            vec!["secret.example".to_string()]
        );

        let url = Url::parse("http://secret.example/").unwrap();
        assert_eq!(
            incognito_policy.evaluate_navigation(&url),
            NavigationDecision::Allow
        );

        // JSON export MUST NOT contain incognito exceptions.
        let json = incognito_policy.to_json().unwrap();
        assert!(!json.contains("secret.example"));

        // Shared policy with explicit context isolation.
        let shared = HttpsFirstPolicy::new(HttpsMode::HttpsFirst);
        shared
            .allow_http_for_host_in_context("incognito-only.example", true, true)
            .unwrap();
        let inc_url = Url::parse("http://incognito-only.example/").unwrap();
        assert_eq!(
            shared.evaluate_navigation_in_context(&inc_url, true),
            NavigationDecision::Allow
        );
        assert!(matches!(
            shared.evaluate_navigation_in_context(&inc_url, false),
            NavigationDecision::UpgradeTo(_)
        ));
        assert!(shared.persistent_exceptions().is_empty());

        shared.clear_incognito();
        assert!(matches!(
            shared.evaluate_navigation_in_context(&inc_url, true),
            NavigationDecision::UpgradeTo(_)
        ));
    }

    #[test]
    fn persistent_exceptions_roundtrip_json_and_file() {
        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("https_policy.json");

        let policy = HttpsFirstPolicy::new(HttpsMode::HttpsOnly);
        policy
            .allow_http_for_host("intranet.example.", true)
            .unwrap();
        policy
            .allow_http_for_host("temporary.example", false)
            .unwrap();
        policy.save_to_file(&file_path).unwrap();

        let reloaded = HttpsFirstPolicy::load_from_file(&file_path).unwrap();
        assert_eq!(reloaded.mode(), HttpsMode::HttpsOnly);
        assert_eq!(
            reloaded.persistent_exceptions(),
            vec!["intranet.example".to_string()]
        );
        assert!(reloaded.ephemeral_exceptions().is_empty());

        let allowed = Url::parse("http://intranet.example/status").unwrap();
        let blocked = Url::parse("http://temporary.example/status").unwrap();
        assert_eq!(
            reloaded.evaluate_navigation(&allowed),
            NavigationDecision::Allow
        );
        assert!(matches!(
            reloaded.evaluate_navigation(&blocked),
            NavigationDecision::Block { .. }
        ));
    }

    #[test]
    fn validates_hosts_and_supports_exception_removal() {
        let policy = HttpsFirstPolicy::new(HttpsMode::HttpsOnly);
        assert!(policy.allow_http_for_host("", true).is_err());
        assert!(policy.allow_http_for_host("bad/host", true).is_err());
        assert!(policy.allow_http_for_host("has space.com", true).is_err());

        policy.allow_http_for_host("EXAMPLE.ORG.", true).unwrap();
        assert!(policy.is_http_allowed_for_host("example.org"));
        let url = Url::parse("http://example.org/").unwrap();
        assert_eq!(policy.evaluate_navigation(&url), NavigationDecision::Allow);

        assert!(policy.remove_http_exception("example.org").unwrap());
        assert!(!policy.remove_http_exception("example.org").unwrap());
        assert!(matches!(
            policy.evaluate_navigation(&url),
            NavigationDecision::Block { .. }
        ));
        assert!(matches!(
            policy.evaluate_upgrade_failure(&url),
            NavigationDecision::Block { .. }
        ));
    }
}
