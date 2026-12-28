//! Per-origin web permission management with secure-context enforcement,
//! JSON persistence, and an isolated ephemeral incognito overlay.

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::{SecurityError, SecurityResult};
use crate::https::is_loopback_url;

/// Supported browser permission categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PermissionKind {
    /// Video capture (`getUserMedia({ video: true })`).
    Camera,
    /// Audio capture (`getUserMedia({ audio: true })`).
    Microphone,
    /// Geolocation API (`navigator.geolocation`).
    Geolocation,
    /// Web Notifications API (`Notification.requestPermission`).
    Notifications,
    /// Async Clipboard read (`navigator.clipboard.readText`).
    ClipboardRead,
    /// Async Clipboard write (`navigator.clipboard.writeText`).
    ClipboardWrite,
    /// Web Bluetooth device discovery (`navigator.bluetooth`).
    Bluetooth,
    /// Custom protocol registration (`navigator.registerProtocolHandler`).
    ProtocolHandler,
    /// Unmuted media autoplay.
    Autoplay,
    /// WebAuthn / FIDO2 passkey creation and authentication.
    Passkeys,
}

impl PermissionKind {
    /// Returns a slice containing every [`PermissionKind`] variant.
    pub const fn all() -> &'static [PermissionKind] {
        &[
            Self::Camera,
            Self::Microphone,
            Self::Geolocation,
            Self::Notifications,
            Self::ClipboardRead,
            Self::ClipboardWrite,
            Self::Bluetooth,
            Self::ProtocolHandler,
            Self::Autoplay,
            Self::Passkeys,
        ]
    }

    /// Returns `true` if this permission requires a W3C Secure Context
    /// (`https://`, loopback `http://`, or trusted internal origin).
    pub const fn requires_secure_context(self) -> bool {
        !matches!(self, Self::Autoplay)
    }

    /// Returns a concise human-readable label suitable for permission prompts.
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Camera => "Camera",
            Self::Microphone => "Microphone",
            Self::Geolocation => "Location",
            Self::Notifications => "Notifications",
            Self::ClipboardRead => "Clipboard Read",
            Self::ClipboardWrite => "Clipboard Write",
            Self::Bluetooth => "Bluetooth",
            Self::ProtocolHandler => "Protocol Handlers",
            Self::Autoplay => "Autoplay Media",
            Self::Passkeys => "Passkeys",
        }
    }
}

impl fmt::Display for PermissionKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.display_name())
    }
}

/// Resolution state for a permission query.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum PermissionDecision {
    /// Permission is explicitly granted for this origin.
    Allow,
    /// Permission is explicitly denied (or blocked by secure-context rules).
    Deny,
    /// The browser should prompt the user interactively.
    #[default]
    Prompt,
}

/// Returns `true` if `url` represents a potentially trustworthy W3C Secure Context.
///
/// Trustworthy origins include `https://`, loopback `http://` (`localhost`,
/// `*.localhost`, `127.0.0.0/8`, `[::1]`), `astralis://`, `chrome-extension://`,
/// `moz-extension://`, and `file://`.
pub fn is_secure_context_url(url: &Url) -> bool {
    let scheme = url.scheme();
    if matches!(
        scheme,
        "https" | "astralis" | "chrome-extension" | "moz-extension" | "file"
    ) {
        return true;
    }
    if scheme == "http" {
        return is_loopback_url(url);
    }
    false
}

/// Parses and canonicalizes an origin string (accepts either a bare origin like
/// `"https://example.com"` or a full URL like `"https://example.com:443/path"`).
pub fn normalize_origin(origin_or_url: &str) -> SecurityResult<(String, Url)> {
    let url = Url::parse(origin_or_url.trim())
        .map_err(|_| SecurityError::InvalidOrigin(origin_or_url.to_string()))?;
    let key = origin_key_from_url(&url)?;
    Ok((key, url))
}

/// Extracts a canonical origin key from a parsed [`Url`].
pub fn origin_key_from_url(url: &Url) -> SecurityResult<String> {
    let scheme = url.scheme().to_ascii_lowercase();
    if matches!(
        scheme.as_str(),
        "http" | "https" | "astralis" | "chrome-extension" | "moz-extension"
    ) {
        let host = url
            .host_str()
            .ok_or_else(|| SecurityError::InvalidOrigin(url.to_string()))?
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let origin = match url.port() {
            Some(port) => format!("{scheme}://{host}:{port}"),
            None => format!("{scheme}://{host}"),
        };
        return Ok(origin);
    }

    if scheme == "file" {
        return Ok("file://".to_string());
    }

    Err(SecurityError::InvalidOrigin(url.to_string()))
}

type PermissionTable = BTreeMap<String, BTreeMap<PermissionKind, PermissionDecision>>;

#[derive(Debug, Default)]
struct PermissionState {
    persistent: PermissionTable,
    incognito: PermissionTable,
}

#[derive(Debug, Serialize, Deserialize)]
struct PersistedPermissions {
    schema_version: u32,
    origins: PermissionTable,
}

/// Thread-safe per-origin permission store with secure-context enforcement
/// and an ephemeral incognito overlay.
#[derive(Debug, Default)]
pub struct PermissionManager {
    state: RwLock<PermissionState>,
}

impl PermissionManager {
    /// Creates an empty [`PermissionManager`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Evaluates the effective [`PermissionDecision`] for `origin` and `kind`.
    ///
    /// - Sensitive permissions on non-local `http:` (or other insecure) origins
    ///   are **always** denied (`PermissionDecision::Deny`), regardless of any
    ///   stored entry.
    /// - When `is_incognito` is `true`, only the ephemeral incognito overlay is
    ///   consulted so prior normal-profile grants never leak into private tabs.
    pub fn check_permission(
        &self,
        origin: &str,
        kind: PermissionKind,
        is_incognito: bool,
    ) -> PermissionDecision {
        let Ok((key, url)) = normalize_origin(origin) else {
            return PermissionDecision::Deny;
        };
        self.check_normalized(&key, &url, kind, is_incognito)
    }

    /// Convenience variant of [`Self::check_permission`] accepting a parsed [`Url`].
    pub fn check_url_permission(
        &self,
        url: &Url,
        kind: PermissionKind,
        is_incognito: bool,
    ) -> PermissionDecision {
        let Ok(key) = origin_key_from_url(url) else {
            return PermissionDecision::Deny;
        };
        self.check_normalized(&key, url, kind, is_incognito)
    }

    fn check_normalized(
        &self,
        key: &str,
        url: &Url,
        kind: PermissionKind,
        is_incognito: bool,
    ) -> PermissionDecision {
        // Hard security invariant: sensitive permissions require a secure context.
        if kind.requires_secure_context() && !is_secure_context_url(url) {
            return PermissionDecision::Deny;
        }

        let state = self.state.read();
        let table = if is_incognito {
            &state.incognito
        } else {
            &state.persistent
        };

        table
            .get(key)
            .and_then(|perms| perms.get(&kind))
            .copied()
            .unwrap_or(PermissionDecision::Prompt)
    }

    /// Records a [`PermissionDecision`] for `origin` and `kind`.
    ///
    /// When `is_incognito` is `true`, the decision is stored **only** in the
    /// ephemeral incognito overlay and never modifies the persistent store.
    /// Setting [`PermissionDecision::Prompt`] removes the stored override.
    pub fn set_decision(
        &self,
        origin: &str,
        kind: PermissionKind,
        decision: PermissionDecision,
        is_incognito: bool,
    ) -> SecurityResult<()> {
        let (key, url) = normalize_origin(origin)?;
        self.set_normalized(key, &url, kind, decision, is_incognito)
    }

    /// Convenience variant of [`Self::set_decision`] accepting a parsed [`Url`].
    pub fn set_url_decision(
        &self,
        url: &Url,
        kind: PermissionKind,
        decision: PermissionDecision,
        is_incognito: bool,
    ) -> SecurityResult<()> {
        let key = origin_key_from_url(url)?;
        self.set_normalized(key, url, kind, decision, is_incognito)
    }

    fn set_normalized(
        &self,
        key: String,
        url: &Url,
        kind: PermissionKind,
        decision: PermissionDecision,
        is_incognito: bool,
    ) -> SecurityResult<()> {
        // Never persist an `Allow` grant for a sensitive permission on an insecure origin.
        let effective_decision = if kind.requires_secure_context()
            && !is_secure_context_url(url)
            && decision == PermissionDecision::Allow
        {
            PermissionDecision::Deny
        } else {
            decision
        };

        let mut state = self.state.write();
        let table = if is_incognito {
            &mut state.incognito
        } else {
            &mut state.persistent
        };

        if effective_decision == PermissionDecision::Prompt {
            if let Some(entries) = table.get_mut(&key) {
                entries.remove(&kind);
                if entries.is_empty() {
                    table.remove(&key);
                }
            }
        } else {
            table
                .entry(key)
                .or_default()
                .insert(kind, effective_decision);
        }

        Ok(())
    }

    /// Clears all permission overrides for a single `origin` in the selected context.
    pub fn reset_origin(&self, origin: &str, is_incognito: bool) -> SecurityResult<bool> {
        let (key, _) = normalize_origin(origin)?;
        let mut state = self.state.write();
        let table = if is_incognito {
            &mut state.incognito
        } else {
            &mut state.persistent
        };
        Ok(table.remove(&key).is_some())
    }

    /// Wipes all ephemeral incognito permission decisions.
    pub fn clear_incognito(&self) {
        self.state.write().incognito.clear();
    }

    /// Wipes all persistent permission decisions.
    pub fn clear_persistent(&self) {
        self.state.write().persistent.clear();
    }

    /// Returns a snapshot of all stored permissions for either normal (`false`)
    /// or incognito (`true`) context.
    pub fn list_permissions(&self, is_incognito: bool) -> PermissionTable {
        let state = self.state.read();
        if is_incognito {
            state.incognito.clone()
        } else {
            state.persistent.clone()
        }
    }

    /// Serializes **only persistent** permissions to JSON.
    /// Incognito decisions are never written out.
    pub fn to_json(&self) -> SecurityResult<String> {
        let state = self.state.read();
        let payload = PersistedPermissions {
            schema_version: 1,
            origins: state.persistent.clone(),
        };
        Ok(serde_json::to_string_pretty(&payload)?)
    }

    /// Deserializes persistent permissions from JSON produced by [`Self::to_json`].
    pub fn from_json(json: &str) -> SecurityResult<Self> {
        let payload: PersistedPermissions = serde_json::from_str(json)?;
        let mut normalized: PermissionTable = BTreeMap::new();
        for (origin, perms) in payload.origins {
            let (key, url) = normalize_origin(&origin)?;
            let mut filtered = BTreeMap::new();
            for (kind, decision) in perms {
                // Re-enforce secure-context invariant even if the JSON file was edited externally.
                if kind.requires_secure_context()
                    && !is_secure_context_url(&url)
                    && decision == PermissionDecision::Allow
                {
                    continue;
                }
                if decision != PermissionDecision::Prompt {
                    filtered.insert(kind, decision);
                }
            }
            if !filtered.is_empty() {
                normalized.insert(key, filtered);
            }
        }
        Ok(Self {
            state: RwLock::new(PermissionState {
                persistent: normalized,
                incognito: BTreeMap::new(),
            }),
        })
    }

    /// Saves persistent permissions to a JSON file on disk.
    pub fn save_to_file(&self, path: &Path) -> SecurityResult<()> {
        let json = self.to_json()?;
        std::fs::write(path, json)?;
        Ok(())
    }

    /// Loads persistent permissions from a JSON file on disk.
    pub fn load_from_file(path: &Path) -> SecurityResult<Self> {
        let json = std::fs::read_to_string(path)?;
        Self::from_json(&json)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_denies_sensitive_permissions_on_non_local_http() {
        let mgr = PermissionManager::new();
        let insecure = "http://insecure.example/video";

        for &kind in PermissionKind::all() {
            if kind.requires_secure_context() {
                assert_eq!(
                    mgr.check_permission(insecure, kind, false),
                    PermissionDecision::Deny,
                    "expected {kind} to be denied on non-local http"
                );
                // Even if caller attempts to set Allow, check still returns Deny.
                mgr.set_decision(insecure, kind, PermissionDecision::Allow, false)
                    .unwrap();
                assert_eq!(
                    mgr.check_permission(insecure, kind, false),
                    PermissionDecision::Deny
                );
            }
        }

        // Loopback HTTP IS a secure context.
        assert_eq!(
            mgr.check_permission("http://localhost:3000/app", PermissionKind::Camera, false),
            PermissionDecision::Prompt
        );
        mgr.set_decision(
            "http://localhost:3000/app",
            PermissionKind::Camera,
            PermissionDecision::Allow,
            false,
        )
        .unwrap();
        assert_eq!(
            mgr.check_permission("http://localhost:3000/other", PermissionKind::Camera, false),
            PermissionDecision::Allow
        );

        // Autoplay does not require secure context.
        assert_eq!(
            mgr.check_permission(insecure, PermissionKind::Autoplay, false),
            PermissionDecision::Prompt
        );
        mgr.set_decision(
            insecure,
            PermissionKind::Autoplay,
            PermissionDecision::Allow,
            false,
        )
        .unwrap();
        assert_eq!(
            mgr.check_permission(insecure, PermissionKind::Autoplay, false),
            PermissionDecision::Allow
        );
    }

    #[test]
    fn incognito_overlay_never_writes_to_persistent_store() {
        let mgr = PermissionManager::new();
        let origin = "https://meet.example.com";

        mgr.set_decision(origin, PermissionKind::Camera, PermissionDecision::Allow, true)
            .unwrap();
        mgr.set_decision(
            origin,
            PermissionKind::Passkeys,
            PermissionDecision::Allow,
            true,
        )
        .unwrap();

        // Visible in incognito.
        assert_eq!(
            mgr.check_permission(origin, PermissionKind::Camera, true),
            PermissionDecision::Allow
        );
        assert_eq!(
            mgr.check_permission(origin, PermissionKind::Passkeys, true),
            PermissionDecision::Allow
        );

        // NOT visible in normal mode and NOT serialized to JSON!
        assert_eq!(
            mgr.check_permission(origin, PermissionKind::Camera, false),
            PermissionDecision::Prompt
        );
        assert!(mgr.list_permissions(false).is_empty());
        let json = mgr.to_json().unwrap();
        assert!(!json.contains("meet.example.com"));

        // Clearing incognito resets everything cleanly.
        mgr.clear_incognito();
        assert_eq!(
            mgr.check_permission(origin, PermissionKind::Camera, true),
            PermissionDecision::Prompt
        );
    }

    #[test]
    fn normal_grants_do_not_leak_into_incognito_and_persist_to_json() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("permissions.json");

        let mgr = PermissionManager::new();
        mgr.set_decision(
            "https://maps.example.com:443/search",
            PermissionKind::Geolocation,
            PermissionDecision::Allow,
            false,
        )
        .unwrap();
        mgr.set_decision(
            "https://spam.example.com",
            PermissionKind::Notifications,
            PermissionDecision::Deny,
            false,
        )
        .unwrap();
        // Incognito grant should NOT be saved.
        mgr.set_decision(
            "https://private.example.com",
            PermissionKind::Microphone,
            PermissionDecision::Allow,
            true,
        )
        .unwrap();

        // Normal grant does not auto-grant in incognito.
        assert_eq!(
            mgr.check_permission("https://maps.example.com", PermissionKind::Geolocation, true),
            PermissionDecision::Prompt
        );

        mgr.save_to_file(&path).unwrap();
        let loaded = PermissionManager::load_from_file(&path).unwrap();

        assert_eq!(
            loaded.check_permission(
                "https://maps.example.com/other",
                PermissionKind::Geolocation,
                false
            ),
            PermissionDecision::Allow
        );
        assert_eq!(
            loaded.check_permission(
                "https://spam.example.com",
                PermissionKind::Notifications,
                false
            ),
            PermissionDecision::Deny
        );
        assert_eq!(
            loaded.check_permission(
                "https://private.example.com",
                PermissionKind::Microphone,
                true
            ),
            PermissionDecision::Prompt
        );
    }

    #[test]
    fn tampered_json_cannot_bypass_secure_context_and_reset_works() {
        assert_eq!(PermissionKind::all().len(), 10);

        let tampered = r#"{
            "schema_version": 1,
            "origins": {
                "http://insecure.example": {
                    "camera": "allow",
                    "autoplay": "allow"
                },
                "http://[::1]:8080": {
                    "passkeys": "allow"
                }
            }
        }"#;

        let mgr = PermissionManager::from_json(tampered).unwrap();
        // Insecure http:// camera allow was stripped and remains strictly Denied.
        assert_eq!(
            mgr.check_permission("http://insecure.example", PermissionKind::Camera, false),
            PermissionDecision::Deny
        );
        // Non-sensitive autoplay survived.
        assert_eq!(
            mgr.check_permission("http://insecure.example", PermissionKind::Autoplay, false),
            PermissionDecision::Allow
        );
        // IPv6 loopback is a valid secure context.
        let ipv6_url = Url::parse("http://[::1]:8080/auth").unwrap();
        assert_eq!(
            mgr.check_url_permission(&ipv6_url, PermissionKind::Passkeys, false),
            PermissionDecision::Allow
        );
        assert!(mgr.reset_origin("http://[::1]:8080", false).unwrap());
        assert_eq!(
            mgr.check_url_permission(&ipv6_url, PermissionKind::Passkeys, false),
            PermissionDecision::Prompt
        );
    }
}
