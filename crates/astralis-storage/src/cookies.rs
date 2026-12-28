//! Persistent AEAD-encrypted RFC 6265 HTTP cookie jar.
//!
//! - Stores cookies encrypted on disk (e.g. `cookies.aenc`) with `0600` permissions on Unix and
//!   atomic temp-file + rename writes, ensuring zero plaintext cookie names or values touch disk.
//! - Supports ephemeral in-memory mode for incognito/private sessions.
//! - Enforces RFC 6265 domain matching, path matching, `Secure`, `HttpOnly`, expiration,
//!   `Max-Age` precedence, `__Secure-` / `__Host-` cookie prefixes, and canonical ordering.

use std::collections::BTreeMap;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use cookie::{Cookie, SameSite};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};
use url::Url;
use zeroize::Zeroizing;

use crate::crypto::{AeadCipher, SubKey, write_file_restricted};
use crate::error::{Result, StorageError};

const COOKIE_STORE_AAD: &[u8] = b"astralis.cookies.v1";

/// RFC 6265bis `SameSite` attribute policy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum SameSitePolicy {
    /// Cookie is only sent in first-party contexts.
    Strict,
    /// Cookie is sent on top-level cross-site safe navigations (default).
    #[default]
    Lax,
    /// Cookie may be sent in cross-site requests.
    None,
}

/// A single cookie persisted in [`EncryptedCookieStore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredCookie {
    /// Cookie name.
    pub name: String,
    /// Cookie value.
    pub value: String,
    /// Canonical lowercase domain (without leading `.`).
    pub domain: String,
    /// Cookie path (starts with `/`).
    pub path: String,
    /// Optional expiration Unix timestamp in seconds (`None` = session cookie).
    pub expires_unix: Option<i64>,
    /// Whether the cookie may only be transmitted over secure schemes (`https`, `wss`).
    pub secure: bool,
    /// Whether the cookie is hidden from script APIs (`document.cookie`).
    pub http_only: bool,
    /// `SameSite` policy.
    pub same_site: SameSitePolicy,
    /// When `true`, only exact host matches are permitted (no subdomain matching).
    pub host_only: bool,
    /// Creation timestamp (Unix seconds).
    pub created_unix: i64,
    /// Last-access timestamp (Unix seconds).
    pub last_access_unix: i64,
}

impl StoredCookie {
    /// Returns `true` if this cookie is a session cookie (`expires_unix.is_none()`).
    #[must_use]
    pub const fn is_session(&self) -> bool {
        self.expires_unix.is_none()
    }

    /// Returns `true` if this cookie has expired at `now_unix`.
    #[must_use]
    pub fn is_expired(&self, now_unix: i64) -> bool {
        self.expires_unix.is_some_and(|exp| exp <= now_unix)
    }

    fn key(&self) -> CookieKey {
        CookieKey {
            domain: self.domain.clone(),
            path: self.path.clone(),
            name: self.name.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct CookieKey {
    domain: String,
    path: String,
    name: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct PersistedCookies {
    version: u32,
    cookies: Vec<StoredCookie>,
}

struct DiskBacking {
    path: PathBuf,
    cipher: AeadCipher,
}

/// Thread-safe, AEAD-encrypted RFC 6265 cookie jar.
pub struct EncryptedCookieStore {
    backing: Option<DiskBacking>,
    cookies: RwLock<BTreeMap<CookieKey, StoredCookie>>,
}

impl EncryptedCookieStore {
    /// Load an encrypted cookie jar from `path`, or create a new empty jar if `path` does not exist.
    pub fn load_or_create(path: impl AsRef<Path>, subkey: SubKey) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let cipher = subkey.cipher();
        let mut map = BTreeMap::new();

        if path.exists() {
            let blob = fs::read(&path)?;
            let plaintext = cipher.decrypt(COOKIE_STORE_AAD, &blob)?;
            let persisted: PersistedCookies = serde_json::from_slice(&plaintext)?;
            if persisted.version != 1 {
                return Err(StorageError::InvalidFormat(format!(
                    "unsupported cookie store version: {}",
                    persisted.version
                )));
            }
            for mut cookie in persisted.cookies {
                cookie.domain = canonicalize_domain(&cookie.domain);
                if cookie.path.is_empty() || !cookie.path.starts_with('/') {
                    cookie.path = "/".to_string();
                }
                map.insert(cookie.key(), cookie);
            }
        }

        Ok(Self {
            backing: Some(DiskBacking { path, cipher }),
            cookies: RwLock::new(map),
        })
    }

    /// Create an ephemeral in-memory cookie jar for incognito/private sessions.
    ///
    /// Calling [`EncryptedCookieStore::save`] on an ephemeral store is a no-op.
    #[must_use]
    pub fn ephemeral() -> Self {
        Self {
            backing: None,
            cookies: RwLock::new(BTreeMap::new()),
        }
    }

    /// Returns `true` if this store is ephemeral (in-memory only).
    #[must_use]
    pub fn is_ephemeral(&self) -> bool {
        self.backing.is_none()
    }

    /// Return all cookies matching `url` per RFC 6265 §5.4 at the current UTC time.
    ///
    /// Pass `include_http_only = true` for HTTP request headers, or `false` for `document.cookie`.
    pub fn cookies_for_url(&self, url: &Url, include_http_only: bool) -> Vec<StoredCookie> {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        self.cookies_for_url_at(url, include_http_only, now)
    }

    /// Return all cookies matching `url` per RFC 6265 §5.4, evaluating expiry at `now_unix`.
    pub fn cookies_for_url_at(
        &self,
        url: &Url,
        include_http_only: bool,
        now_unix: i64,
    ) -> Vec<StoredCookie> {
        let Some(raw_host) = url.host_str() else {
            return Vec::new();
        };
        let req_host = canonicalize_host(raw_host);
        let req_path = if url.path().is_empty() {
            "/"
        } else {
            url.path()
        };
        let is_secure = is_secure_scheme(url.scheme());

        let mut guard = self.cookies.write();

        // Remove expired cookies lazily on access.
        guard.retain(|_, c| !c.is_expired(now_unix));

        let mut matched = Vec::new();
        for cookie in guard.values_mut() {
            let domain_ok = if cookie.host_only {
                req_host == cookie.domain
            } else {
                domain_matches(&req_host, &cookie.domain)
            };
            if !domain_ok {
                continue;
            }
            if !path_matches(req_path, &cookie.path) {
                continue;
            }
            if cookie.secure && !is_secure {
                continue;
            }
            if cookie.http_only && !include_http_only {
                continue;
            }
            cookie.last_access_unix = now_unix;
            matched.push(cookie.clone());
        }

        // RFC 6265 §5.4 step 2: longer paths first, then earlier creation times first.
        matched.sort_by(|a, b| {
            b.path
                .len()
                .cmp(&a.path.len())
                .then_with(|| a.created_unix.cmp(&b.created_unix))
                .then_with(|| a.name.cmp(&b.name))
        });

        matched
    }

    /// Format a `Cookie` HTTP request header string (`"name1=val1; name2=val2"`) for `url`.
    #[must_use]
    pub fn cookie_header_for_url(&self, url: &Url, include_http_only: bool) -> Option<String> {
        let cookies = self.cookies_for_url(url, include_http_only);
        if cookies.is_empty() {
            return None;
        }
        let header = cookies
            .iter()
            .map(|c| format!("{}={}", c.name, c.value))
            .collect::<Vec<_>>()
            .join("; ");
        Some(header)
    }

    /// Insert or replace a [`StoredCookie`] directly in the cookie jar.
    ///
    /// Canonicalizes the cookie's domain and preserves `created_unix` if updating an existing
    /// cookie with the same `(domain, path, name)` key (RFC 6265 §5.3 step 11.3).
    pub fn set_cookie(&self, mut cookie: StoredCookie) {
        cookie.domain = canonicalize_domain(&cookie.domain);
        if cookie.path.is_empty() || !cookie.path.starts_with('/') {
            cookie.path = "/".to_string();
        }
        let key = cookie.key();
        let mut guard = self.cookies.write();
        if let Some(existing) = guard.get(&key) {
            cookie.created_unix = existing.created_unix;
        }
        guard.insert(key, cookie);
    }

    /// Parse and store a `Set-Cookie` HTTP response header for `url` using the current UTC time.
    pub fn set_from_header(&self, url: &Url, set_cookie_header: &str) -> Result<()> {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        self.set_from_header_at(url, set_cookie_header, now)
    }

    /// Parse and store a `Set-Cookie` HTTP response header for `url`, evaluating time at `now_unix`.
    pub fn set_from_header_at(
        &self,
        url: &Url,
        set_cookie_header: &str,
        now_unix: i64,
    ) -> Result<()> {
        let raw_host = url
            .host_str()
            .ok_or_else(|| StorageError::InvalidCookie("request URL has no host".to_string()))?;
        let req_host = canonicalize_host(raw_host);
        let is_secure_origin = is_secure_scheme(url.scheme());

        let parsed = Cookie::parse(set_cookie_header)
            .map_err(|e| StorageError::InvalidCookie(format!("failed to parse Set-Cookie: {e}")))?;

        let name = parsed.name().trim().to_string();
        if name.is_empty() {
            return Err(StorageError::InvalidCookie(
                "cookie name must not be empty".to_string(),
            ));
        }
        let value = parsed.value().to_string();

        // Domain attribute (RFC 6265 §5.2.3 & §5.3 step 6)
        let (domain, host_only) = match parsed.domain() {
            Some(attr_domain_raw) if !attr_domain_raw.trim().is_empty() => {
                let trimmed = attr_domain_raw.trim();
                let stripped = trimmed.strip_prefix('.').unwrap_or(trimmed);
                let attr_domain = stripped.to_ascii_lowercase();
                if attr_domain.is_empty()
                    || attr_domain.starts_with('.')
                    || attr_domain.ends_with('.')
                {
                    return Err(StorageError::InvalidCookie(format!(
                        "invalid cookie Domain attribute: {attr_domain_raw:?}"
                    )));
                }
                // Reject cross-domain cookies and bare single-label TLD cookies (unless exact match).
                if !domain_matches(&req_host, &attr_domain) {
                    return Err(StorageError::InvalidCookie(format!(
                        "request host {req_host:?} does not domain-match cookie domain {attr_domain:?}"
                    )));
                }
                if !attr_domain.contains('.') && req_host != attr_domain {
                    return Err(StorageError::InvalidCookie(format!(
                        "rejecting single-label cookie domain {attr_domain:?} for host {req_host:?}"
                    )));
                }
                (attr_domain, false)
            }
            _ => (req_host.clone(), true),
        };

        // Path attribute (RFC 6265 §5.1.4 & §5.3 step 7)
        let path = match parsed.path() {
            Some(p) if p.starts_with('/') => p.to_string(),
            _ => default_path(url.path()),
        };

        let secure = parsed.secure().unwrap_or(false);
        let http_only = parsed.http_only().unwrap_or(false);
        let same_site = match parsed.same_site() {
            Some(SameSite::Strict) => SameSitePolicy::Strict,
            Some(SameSite::Lax) | None => SameSitePolicy::Lax,
            Some(SameSite::None) => SameSitePolicy::None,
        };

        // RFC 6265bis cookie prefix checks (`__Secure-` and `__Host-`)
        if name.starts_with("__Secure-") && (!secure || !is_secure_origin) {
            return Err(StorageError::InvalidCookie(
                "__Secure- cookie requires Secure attribute and secure origin".to_string(),
            ));
        }
        if name.starts_with("__Host-")
            && (!secure || !is_secure_origin || !host_only || path != "/")
        {
            return Err(StorageError::InvalidCookie(
                "__Host- cookie requires Secure attribute, secure origin, no Domain attribute, and Path=/"
                    .to_string(),
            ));
        }

        // Expiry (RFC 6265 §5.3 step 3: Max-Age takes precedence over Expires)
        let expires_unix = if let Some(max_age) = parsed.max_age() {
            if max_age <= Duration::ZERO {
                Some(i64::MIN)
            } else {
                Some(now_unix.saturating_add(max_age.whole_seconds()))
            }
        } else {
            parsed
                .expires()
                .and_then(|exp| exp.datetime())
                .map(OffsetDateTime::unix_timestamp)
        };

        let cookie = StoredCookie {
            name,
            value,
            domain,
            path,
            expires_unix,
            secure,
            http_only,
            same_site,
            host_only,
            created_unix: now_unix,
            last_access_unix: now_unix,
        };

        let key = cookie.key();
        let mut guard = self.cookies.write();

        // RFC 6265 §5.3 step 12: already-expired cookie deletes any matching cookie instead of storing.
        if cookie.is_expired(now_unix) {
            guard.remove(&key);
            return Ok(());
        }

        let mut to_store = cookie;
        if let Some(existing) = guard.get(&key) {
            to_store.created_unix = existing.created_unix;
        }
        guard.insert(key, to_store);
        Ok(())
    }

    /// Delete a specific cookie identified by `(domain, path, name)`.
    ///
    /// Returns `true` if a matching cookie was found and removed.
    pub fn delete_cookie(&self, domain: &str, path: &str, name: &str) -> bool {
        let key = CookieKey {
            domain: canonicalize_domain(domain),
            path: if path.is_empty() {
                "/".to_string()
            } else {
                path.to_string()
            },
            name: name.to_string(),
        };
        self.cookies.write().remove(&key).is_some()
    }

    /// Remove all cookies belonging to `domain` or any subdomain of `domain`.
    ///
    /// Returns the number of removed cookies.
    pub fn clear_for_domain(&self, domain: &str) -> usize {
        let target = canonicalize_domain(domain);
        let mut guard = self.cookies.write();
        let before = guard.len();
        guard.retain(|_, c| !domain_matches(&c.domain, &target));
        before - guard.len()
    }

    /// Remove all session cookies (`expires_unix.is_none()`). Returns the number removed.
    pub fn clear_session_cookies(&self) -> usize {
        let mut guard = self.cookies.write();
        let before = guard.len();
        guard.retain(|_, c| !c.is_session());
        before - guard.len()
    }

    /// Remove all expired cookies using the current UTC wall clock. Returns the number removed.
    pub fn clear_expired(&self) -> usize {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        self.clear_expired_at(now)
    }

    /// Remove all cookies expired at `now_unix`. Returns the number removed.
    pub fn clear_expired_at(&self, now_unix: i64) -> usize {
        let mut guard = self.cookies.write();
        let before = guard.len();
        guard.retain(|_, c| !c.is_expired(now_unix));
        before - guard.len()
    }

    /// Remove every cookie from the jar.
    pub fn clear_all(&self) {
        self.cookies.write().clear();
    }

    /// Return a cloned snapshot of all cookies currently in the jar.
    #[must_use]
    pub fn all_cookies(&self) -> Vec<StoredCookie> {
        self.cookies.read().values().cloned().collect()
    }

    /// Number of cookies currently in the jar.
    #[must_use]
    pub fn len(&self) -> usize {
        self.cookies.read().len()
    }

    /// Returns `true` if the jar contains no cookies.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.cookies.read().is_empty()
    }

    /// Encrypt and atomically save the cookie jar to disk (`0600` permissions on Unix).
    ///
    /// In ephemeral (incognito) mode, this is a no-op returning `Ok(())`.
    pub fn save(&self) -> Result<()> {
        let Some(backing) = &self.backing else {
            return Ok(());
        };
        let persisted = PersistedCookies {
            version: 1,
            cookies: self.cookies.read().values().cloned().collect(),
        };
        let plaintext = Zeroizing::new(serde_json::to_vec(&persisted)?);
        let blob = backing.cipher.encrypt(COOKIE_STORE_AAD, &plaintext)?;
        write_file_restricted(&backing.path, &blob)
    }
}

fn is_secure_scheme(scheme: &str) -> bool {
    matches!(scheme, "https" | "wss")
}

fn canonicalize_host(host: &str) -> String {
    host.trim().to_ascii_lowercase()
}

fn canonicalize_domain(domain: &str) -> String {
    let trimmed = domain.trim();
    let stripped = trimmed.strip_prefix('.').unwrap_or(trimmed);
    stripped.to_ascii_lowercase()
}

fn is_ip_address(host: &str) -> bool {
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    bare.parse::<IpAddr>().is_ok()
}

/// RFC 6265 §5.1.3 domain-matching algorithm.
pub(crate) fn domain_matches(host: &str, cookie_domain: &str) -> bool {
    if host == cookie_domain {
        return true;
    }
    if is_ip_address(host) || cookie_domain.is_empty() {
        return false;
    }
    if host.len() <= cookie_domain.len() || !host.ends_with(cookie_domain) {
        return false;
    }
    host.as_bytes()[host.len() - cookie_domain.len() - 1] == b'.'
}

/// RFC 6265 §5.1.4 path-matching algorithm.
pub(crate) fn path_matches(request_path: &str, cookie_path: &str) -> bool {
    if request_path == cookie_path {
        return true;
    }
    if !request_path.starts_with(cookie_path) {
        return false;
    }
    cookie_path.ends_with('/') || request_path.as_bytes().get(cookie_path.len()) == Some(&b'/')
}

/// RFC 6265 §5.1.4 default-path algorithm.
pub(crate) fn default_path(uri_path: &str) -> String {
    if uri_path.is_empty() || !uri_path.starts_with('/') {
        return "/".to_string();
    }
    match uri_path.rfind('/') {
        Some(0) | None => "/".to_string(),
        Some(idx) => uri_path[..idx].to_string(),
    }
}

impl std::fmt::Debug for EncryptedCookieStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptedCookieStore")
            .field("ephemeral", &self.is_ephemeral())
            .field("cookie_count", &self.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::MasterKey;
    use tempfile::tempdir;

    #[test]
    fn cookie_rfc6265_domain_and_host_only_matching() {
        let jar = EncryptedCookieStore::ephemeral();
        let now = 1_750_000_000i64;

        let sub_url = Url::parse("https://app.example.com/dashboard").unwrap();
        let root_url = Url::parse("https://example.com/dashboard").unwrap();
        let deep_url = Url::parse("https://v2.app.example.com/dashboard").unwrap();
        let sibling_url = Url::parse("https://api.example.com/dashboard").unwrap();
        let evil_url = Url::parse("https://notexample.com/dashboard").unwrap();

        // Host-only cookie (no Domain attribute)
        jar.set_from_header_at(&sub_url, "host_tok=abc; Path=/", now)
            .unwrap();
        // Domain cookie (leading dot stripped per RFC 6265)
        jar.set_from_header_at(&sub_url, "dom_tok=def; Domain=.example.com; Path=/", now)
            .unwrap();

        let names = |u: &Url| -> Vec<String> {
            jar.cookies_for_url_at(u, true, now)
                .into_iter()
                .map(|c| c.name)
                .collect()
        };

        assert_eq!(names(&sub_url), vec!["dom_tok", "host_tok"]);
        assert_eq!(names(&root_url), vec!["dom_tok"]);
        assert_eq!(names(&deep_url), vec!["dom_tok"]);
        assert_eq!(names(&sibling_url), vec!["dom_tok"]);
        assert!(names(&evil_url).is_empty());

        // Reject cross-domain Set-Cookie and bare TLD domain
        assert!(matches!(
            jar.set_from_header_at(&evil_url, "steal=1; Domain=example.com", now),
            Err(StorageError::InvalidCookie(_))
        ));
        assert!(matches!(
            jar.set_from_header_at(&sub_url, "tld=1; Domain=com", now),
            Err(StorageError::InvalidCookie(_))
        ));

        // IP address hosts only match exact IP, never suffix
        let ip_url = Url::parse("http://127.0.0.1:8080/test").unwrap();
        jar.set_from_header_at(&ip_url, "local=1", now).unwrap();
        assert_eq!(jar.cookies_for_url_at(&ip_url, true, now).len(), 1);
        assert!(matches!(
            jar.set_from_header_at(&ip_url, "bad=1; Domain=0.0.1", now),
            Err(StorageError::InvalidCookie(_))
        ));
    }

    #[test]
    fn cookie_rfc6265_path_matching_default_path_and_ordering() {
        let jar = EncryptedCookieStore::ephemeral();
        let t0 = 1_750_000_000i64;

        let url = Url::parse("https://example.com/docs/guides/intro").unwrap();
        // No Path attribute -> default path is "/docs/guides"
        jar.set_from_header_at(&url, "default_p=1", t0).unwrap();
        jar.set_from_header_at(&url, "short_p=2; Path=/docs", t0 + 1)
            .unwrap();
        jar.set_from_header_at(&url, "root_p=3; Path=/", t0 + 2)
            .unwrap();

        let matched = jar.cookies_for_url_at(&url, true, t0 + 5);
        let ordered_names: Vec<_> = matched.iter().map(|c| c.name.as_str()).collect();
        // Longest path first: "/docs/guides", "/docs", "/"
        assert_eq!(ordered_names, vec!["default_p", "short_p", "root_p"]);

        // "/docs" must NOT match "/docs2"
        let docs2 = Url::parse("https://example.com/docs2/page").unwrap();
        let docs2_names: Vec<_> = jar
            .cookies_for_url_at(&docs2, true, t0 + 5)
            .into_iter()
            .map(|c| c.name)
            .collect();
        assert_eq!(docs2_names, vec!["root_p"]);

        // Default-path edge cases
        assert_eq!(default_path(""), "/");
        assert_eq!(default_path("/"), "/");
        assert_eq!(default_path("/single"), "/");
        assert_eq!(default_path("/a/b/c"), "/a/b");
        assert_eq!(default_path("/a/b/"), "/a/b");
    }

    #[test]
    fn cookie_secure_http_only_samesite_and_prefixes() {
        let jar = EncryptedCookieStore::ephemeral();
        let now = 1_750_000_000i64;

        let https_url = Url::parse("https://bank.example/account").unwrap();
        let http_url = Url::parse("http://bank.example/account").unwrap();

        jar.set_from_header_at(
            &https_url,
            "sid=secret; Path=/; Secure; HttpOnly; SameSite=Strict",
            now,
        )
        .unwrap();
        jar.set_from_header_at(&https_url, "theme=dark; Path=/; SameSite=Lax", now)
            .unwrap();

        // HTTPS + include_http_only=true gets both
        let all_https = jar.cookies_for_url_at(&https_url, true, now);
        assert_eq!(all_https.len(), 2);
        let sid = all_https.iter().find(|c| c.name == "sid").unwrap();
        assert_eq!(sid.same_site, SameSitePolicy::Strict);
        assert!(sid.secure && sid.http_only);

        // HTTPS + include_http_only=false (document.cookie) hides HttpOnly cookie
        let js_https = jar.cookies_for_url_at(&https_url, false, now);
        assert_eq!(js_https.len(), 1);
        assert_eq!(js_https[0].name, "theme");

        // Plain HTTP omits Secure cookie
        let plain_http = jar.cookies_for_url_at(&http_url, true, now);
        assert_eq!(plain_http.len(), 1);
        assert_eq!(plain_http[0].name, "theme");

        // Cookie prefix enforcement (__Secure- and __Host-)
        assert!(jar
            .set_from_header_at(&http_url, "__Secure-a=1; Secure", now)
            .is_err());
        assert!(jar
            .set_from_header_at(&https_url, "__Secure-a=1", now)
            .is_err());
        assert!(jar
            .set_from_header_at(&https_url, "__Secure-a=1; Secure", now)
            .is_ok());

        assert!(jar
            .set_from_header_at(&https_url, "__Host-b=1; Secure; Path=/account", now)
            .is_err());
        assert!(jar
            .set_from_header_at(
                &https_url,
                "__Host-b=1; Secure; Path=/; Domain=bank.example",
                now
            )
            .is_err());
        assert!(jar
            .set_from_header_at(&https_url, "__Host-b=1; Secure; Path=/", now)
            .is_ok());
    }

    #[test]
    fn cookie_expiration_max_age_and_session_clearing() {
        let jar = EncryptedCookieStore::ephemeral();
        let t0 = 1_750_000_000i64;
        let url = Url::parse("https://example.com/").unwrap();

        // Persistent via Max-Age (takes precedence over past Expires)
        jar.set_from_header_at(
            &url,
            "persist=yes; Max-Age=120; Expires=Wed, 21 Oct 2015 07:28:00 GMT",
            t0,
        )
        .unwrap();
        // Session cookie (no Max-Age or Expires)
        jar.set_from_header_at(&url, "session_id=temp123", t0)
            .unwrap();

        assert_eq!(jar.cookies_for_url_at(&url, true, t0 + 60).len(), 2);

        // Clear session cookies -> only persistent remains
        let cleared = jar.clear_session_cookies();
        assert_eq!(cleared, 1);
        let remaining = jar.all_cookies();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].name, "persist");

        // Max-Age=0 deletes existing cookie immediately
        jar.set_from_header_at(&url, "persist=gone; Max-Age=0", t0 + 10)
            .unwrap();
        assert!(jar.is_empty());

        // Set cookie that expires at t0 + 30 and verify expiry pruning
        jar.set_from_header_at(&url, "short=val; Max-Age=30", t0)
            .unwrap();
        assert_eq!(jar.cookies_for_url_at(&url, true, t0 + 29).len(), 1);
        assert!(jar.cookies_for_url_at(&url, true, t0 + 30).is_empty());
        assert!(jar.is_empty());
    }

    #[test]
    fn cookie_management_delete_clear_for_domain_and_header_format() {
        let jar = EncryptedCookieStore::ephemeral();
        let now = OffsetDateTime::now_utc().unix_timestamp();

        let u1 = Url::parse("https://example.com/").unwrap();
        let u2 = Url::parse("https://sub.example.com/").unwrap();
        let u3 = Url::parse("https://other.org/").unwrap();

        jar.set_cookie(StoredCookie {
            name: "a".into(),
            value: "1".into(),
            domain: "example.com".into(),
            path: "/".into(),
            expires_unix: Some(now + 3600),
            secure: true,
            http_only: false,
            same_site: SameSitePolicy::Lax,
            host_only: false,
            created_unix: now,
            last_access_unix: now,
        });
        jar.set_from_header_at(&u2, "b=2; Path=/", now).unwrap();
        jar.set_from_header_at(&u3, "c=3; Path=/", now).unwrap();

        let header = jar.cookie_header_for_url(&u2, true).unwrap();
        assert!(header.contains("a=1"));
        assert!(header.contains("b=2"));

        assert!(jar.delete_cookie("sub.example.com", "/", "b"));
        assert!(!jar.delete_cookie("sub.example.com", "/", "b"));

        // Re-add sub cookie and clear entire domain tree
        jar.set_from_header_at(&u2, "b=2; Path=/", now).unwrap();
        let removed = jar.clear_for_domain("example.com");
        assert_eq!(removed, 2);
        assert!(jar.cookies_for_url_at(&u1, true, now).is_empty());
        assert_eq!(jar.cookies_for_url_at(&u3, true, now).len(), 1);

        jar.clear_all();
        assert!(jar.is_empty());
    }

    #[test]
    fn cookie_encrypted_disk_roundtrip_contains_no_plaintext() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("cookies.aenc");
        let master = MasterKey::generate();
        let subkey = master.derive_subkey("astralis.storage.cookies.v1");

        let url = Url::parse("https://vault.astralis.example/login").unwrap();
        let now = OffsetDateTime::now_utc().unix_timestamp();

        {
            let jar = EncryptedCookieStore::load_or_create(&path, subkey.clone()).unwrap();
            assert!(!jar.is_ephemeral());
            jar.set_from_header_at(
                &url,
                "auth_token=SUPER_SECRET_COOKIE_VALUE_9999; Path=/; Secure; HttpOnly; Max-Age=86400",
                now,
            )
            .unwrap();
            jar.set_from_header_at(&url, "prefs_cookie=theme_nebula; Path=/; Max-Age=86400", now)
                .unwrap();
            jar.save().unwrap();
        }

        // Verify raw encrypted file on disk contains ZERO plaintext cookie data
        let raw = fs::read(&path).unwrap();
        let raw_str = String::from_utf8_lossy(&raw);
        assert!(!raw_str.contains("SUPER_SECRET_COOKIE_VALUE_9999"));
        assert!(!raw_str.contains("auth_token"));
        assert!(!raw_str.contains("prefs_cookie"));
        assert!(!raw_str.contains("theme_nebula"));
        assert!(!raw_str.contains("vault.astralis.example"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Reload with same subkey
        let reloaded = EncryptedCookieStore::load_or_create(&path, subkey.clone()).unwrap();
        let cookies = reloaded.cookies_for_url_at(&url, true, now + 10);
        assert_eq!(cookies.len(), 2);
        let auth = cookies.iter().find(|c| c.name == "auth_token").unwrap();
        assert_eq!(auth.value, "SUPER_SECRET_COOKIE_VALUE_9999");
        assert!(auth.secure && auth.http_only);

        // Wrong key rejected
        let wrong_key = master.derive_subkey("astralis.storage.cookies.wrong");
        assert!(matches!(
            EncryptedCookieStore::load_or_create(&path, wrong_key),
            Err(StorageError::Crypto(_))
        ));

        // Tampered file rejected
        let mut tampered = raw;
        tampered[30] ^= 0xAA;
        fs::write(&path, &tampered).unwrap();
        assert!(matches!(
            EncryptedCookieStore::load_or_create(&path, subkey),
            Err(StorageError::Crypto(_))
        ));
    }
}
