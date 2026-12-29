//! Security policies and protections for the Astralis web browser.
//!
//! This crate provides five core subsystems:
//! - [`https`]: HTTPS-First / HTTPS-Only navigation upgrades, loopback/internal exemptions,
//!   and incognito-isolated per-host HTTP exceptions.
//! - [`url_guard`]: IDN/punycode homograph detection, embedded-credential checks,
//!   top-level `javascript:` / `data:text/html` guards, mixed active content checks,
//!   and address-bar [`SecurityBadge`] classification.
//! - [`blocker`]: High-speed domain-suffix and URL-pattern tracker/malware blocking
//!   with hosts-file, Adblock, exception, and path rules.
//! - [`permissions`]: Per-origin permission decisions with W3C Secure Context enforcement,
//!   JSON persistence, and an isolated ephemeral incognito overlay.
//! - [`tls_cert`]: Pure-Rust RFC 5280 X.509 DER certificate parser and TLS connection metadata.

pub mod blocker;
pub mod error;
pub mod https;
pub mod permissions;
pub mod tls_cert;
pub mod url_guard;

pub use blocker::{BlockDecision, ContentBlocker, DEFAULT_BLOCKLIST_RULES, LoadRulesStats};
pub use error::{SecurityError, SecurityResult};
pub use https::{
    EXEMPT_SCHEMES, HttpsFirstPolicy, HttpsMode, NavigationDecision, is_exempt_scheme,
    is_loopback_host, is_loopback_url, normalize_host, upgrade_http_to_https,
};
pub use permissions::{
    PermissionDecision, PermissionKind, PermissionManager, is_secure_context_url,
    normalize_origin, origin_key_from_url,
};
pub use tls_cert::{
    CertDistinguishedName, ParsedCertificate, TlsConnectionInfo, parse_x509_chain, parse_x509_der,
};
pub use url_guard::{
    SecurityBadge, SubresourceDecision, UrlGuardConfig, UrlRiskAssessment, UrlSecurityGuard,
    UrlThreat, UrlThreatKind, decode_punycode,
};
