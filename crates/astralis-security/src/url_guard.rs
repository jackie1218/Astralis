//! URL security inspection, homograph/punycode detection, mixed-content checks,
//! and address-bar security badge classification.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use url::Url;

use crate::https::is_loopback_url;

/// Address-bar security indicator derived from a page URL and load state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SecurityBadge {
    /// Built-in browser or extension page (`astralis://`, `about:`, `chrome-extension://`, `moz-extension://`).
    Internal,
    /// Valid encrypted `https://` navigation with no mixed active content or URL threats.
    SecureHttps,
    /// Local/loopback development origin (`localhost`, `127.0.0.1`, `[::1]`, `*.localhost`, `file://`).
    LocalSecure,
    /// `https://` page that loaded or attempted insecure `http://` mixed content.
    MixedContent,
    /// Unencrypted `http://` navigation to a non-local host.
    InsecureHttp,
    /// Actively dangerous URL (homograph spoofing, embedded credentials, `javascript:`, or suspicious `data:text/html`).
    Dangerous(String),
}

/// Category of URL-level security threat detected by [`UrlSecurityGuard`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum UrlThreatKind {
    /// IDN / punycode label (`xn--`) or mixed-script / confusable homograph spoofing.
    IdnHomograph,
    /// Embedded `user:pass@` authority credentials (often used for phishing URLs).
    EmbeddedCredentials,
    /// Dangerous top-level scheme (`javascript:`, `vbscript:`, or executable `data:text/html` / `data:image/svg+xml`).
    DangerousScheme,
    /// Insecure `http://` or `ws://` subresource loaded on an `https://` page.
    MixedActiveContent,
}

/// A single URL threat finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UrlThreat {
    /// Category of threat.
    pub kind: UrlThreatKind,
    /// Human-readable diagnostic message.
    pub reason: String,
}

/// Aggregated risk assessment returned by [`UrlSecurityGuard`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UrlRiskAssessment {
    /// All threats found for the inspected URL or raw input.
    pub threats: Vec<UrlThreat>,
}

impl UrlRiskAssessment {
    /// Returns `true` when no threats were detected.
    pub fn is_safe(&self) -> bool {
        self.threats.is_empty()
    }

    /// Returns `true` if at least one threat of `kind` was detected.
    pub fn has_threat(&self, kind: UrlThreatKind) -> bool {
        self.threats.iter().any(|t| t.kind == kind)
    }

    /// Returns a combined human-readable reason string if any threats exist.
    pub fn summary(&self) -> Option<String> {
        if self.threats.is_empty() {
            None
        } else {
            Some(
                self.threats
                    .iter()
                    .map(|t| t.reason.as_str())
                    .collect::<Vec<_>>()
                    .join("; "),
            )
        }
    }
}

/// Decision for loading a subresource from a given page origin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SubresourceDecision {
    /// Subresource load is allowed.
    Allow,
    /// Passive mixed content can be auto-upgraded to `https://`.
    UpgradeToHttps(Url),
    /// Active mixed content on an `https://` page must be blocked.
    BlockMixedContent {
        /// Human-readable explanation.
        reason: String,
    },
}

/// Configuration knobs for [`UrlSecurityGuard`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct UrlGuardConfig {
    /// When `true` (default), any `xn--` punycode label is flagged in addition
    /// to decoded mixed-script and whole-script confusable homographs.
    /// When `false`, only mixed-script, invisible-character, and whole-script
    /// confusable IDNs are flagged while legitimate single-script IDNs pass.
    pub flag_all_punycode: bool,
}

impl Default for UrlGuardConfig {
    fn default() -> Self {
        Self {
            flag_all_punycode: true,
        }
    }
}

/// Inspects URLs, raw pasted omnibox input, and subresource requests for
/// phishing, homograph spoofing, script injection, and mixed active content.
#[derive(Debug, Clone, Default)]
pub struct UrlSecurityGuard {
    config: UrlGuardConfig,
}

impl UrlSecurityGuard {
    /// Creates a guard with strict default settings (`flag_all_punycode = true`).
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a guard with custom configuration.
    pub fn with_config(config: UrlGuardConfig) -> Self {
        Self { config }
    }

    /// Returns the active [`UrlGuardConfig`].
    pub fn config(&self) -> UrlGuardConfig {
        self.config
    }

    /// Classifies the address-bar [`SecurityBadge`] for a loaded page URL.
    pub fn classify_security_state(&self, url: &Url, had_mixed_content: bool) -> SecurityBadge {
        let assessment = self.inspect_navigation(url);
        if let Some(reason) = assessment.summary() {
            return SecurityBadge::Dangerous(reason);
        }

        let scheme = url.scheme();
        if matches!(
            scheme,
            "astralis" | "about" | "chrome-extension" | "moz-extension"
        ) {
            return SecurityBadge::Internal;
        }

        if scheme == "blob" {
            // Inspect inner origin of blob:https://example.com/... when available.
            if let Ok(inner) = Url::parse(url.path()) {
                return self.classify_security_state(&inner, had_mixed_content);
            }
            return SecurityBadge::Internal;
        }

        if scheme == "data" {
            // Dangerous data:text/html and SVG were already caught above.
            return SecurityBadge::Internal;
        }

        if scheme == "file" {
            return SecurityBadge::LocalSecure;
        }

        if is_loopback_url(url) {
            if scheme == "https" && had_mixed_content {
                return SecurityBadge::MixedContent;
            }
            return SecurityBadge::LocalSecure;
        }

        if scheme == "https" {
            if had_mixed_content {
                SecurityBadge::MixedContent
            } else {
                SecurityBadge::SecureHttps
            }
        } else {
            SecurityBadge::InsecureHttp
        }
    }

    /// Inspects a parsed top-level navigation URL for all known URL-level threats.
    pub fn inspect_navigation(&self, url: &Url) -> UrlRiskAssessment {
        let mut threats = Vec::new();

        if let Some(reason) = self.is_dangerous_top_level_scheme(url) {
            threats.push(UrlThreat {
                kind: UrlThreatKind::DangerousScheme,
                reason,
            });
        }

        if self.has_embedded_credentials(url) {
            threats.push(UrlThreat {
                kind: UrlThreatKind::EmbeddedCredentials,
                reason: "URL contains embedded username/password credentials (`user:pass@host`), a common phishing vector".to_string(),
            });
        }

        if let Some(host) = url.host_str()
            && let Some(reason) = self.detect_idn_homograph(host)
        {
            threats.push(UrlThreat {
                kind: UrlThreatKind::IdnHomograph,
                reason,
            });
        }

        UrlRiskAssessment { threats }
    }

    /// Inspects raw text pasted or typed into the address bar before URL parsing.
    ///
    /// Catches obfuscated `javascript:` pastes (with leading whitespace or tabs),
    /// raw Unicode mixed-script homographs before UTS-46 punycode normalization,
    /// suspicious `data:text/html` payloads, and embedded authority credentials.
    pub fn inspect_raw_input(&self, raw: &str) -> UrlRiskAssessment {
        let mut threats = Vec::new();
        let trimmed = raw.trim();

        // Strip ASCII control characters and whitespace when checking scheme prefix,
        // matching WHATWG URL parser preprocessing that could turn "java\tscript:" into "javascript:".
        let compact_prefix: String = trimmed
            .chars()
            .filter(|c| !matches!(c, '\t' | '\n' | '\r'))
            .take(64)
            .collect();
        let lower_prefix = compact_prefix.to_ascii_lowercase();

        if lower_prefix.starts_with("javascript:") || lower_prefix.starts_with("vbscript:") {
            let scheme = lower_prefix.split(':').next().unwrap_or("javascript");
            threats.push(UrlThreat {
                kind: UrlThreatKind::DangerousScheme,
                reason: format!(
                    "Top-level '{scheme}:' URL execution is blocked to prevent Self-XSS"
                ),
            });
            return UrlRiskAssessment { threats };
        }

        if lower_prefix.starts_with("data:")
            && let Some(reason) = inspect_data_payload(&compact_prefix)
        {
            threats.push(UrlThreat {
                kind: UrlThreatKind::DangerousScheme,
                reason,
            });
        }

        // Check raw Unicode host before URL parsing converts it to punycode.
        if let Some(raw_host) = extract_raw_host(trimmed)
            && let Some(reason) = self.detect_idn_homograph(raw_host)
        {
            threats.push(UrlThreat {
                kind: UrlThreatKind::IdnHomograph,
                reason,
            });
        }

        // Also parse via `url::Url` to catch embedded credentials and punycode labels.
        if let Ok(parsed) = Url::parse(trimmed) {
            let parsed_assessment = self.inspect_navigation(&parsed);
            for threat in parsed_assessment.threats {
                if !threats.iter().any(|existing| existing.kind == threat.kind) {
                    threats.push(threat);
                }
            }
        }

        UrlRiskAssessment { threats }
    }

    /// Strips leading `javascript:` scheme prefixes when pasting into the omnibox
    /// to mitigate social-engineered Self-XSS attacks.
    pub fn sanitize_pasted_url(&self, raw: &str) -> String {
        let cleaned: String = raw
            .trim()
            .chars()
            .filter(|c| !matches!(c, '\t' | '\n' | '\r'))
            .collect();
        let mut current = cleaned.as_str();
        loop {
            let lower = current.to_ascii_lowercase();
            if lower.starts_with("javascript:") {
                current = current["javascript:".len()..].trim_start();
            } else {
                break;
            }
        }
        current.to_string()
    }

    /// Returns `true` if `url` embeds a username or password in the authority
    /// component (e.g., `https://user:pass@evil.com` or `https://bank.com@evil.com`).
    pub fn has_embedded_credentials(&self, url: &Url) -> bool {
        !url.username().is_empty() || url.password().is_some()
    }

    /// Checks whether `url` uses a dangerous top-level navigation scheme
    /// (`javascript:`, `vbscript:`, or HTML/SVG/script `data:` URLs).
    pub fn is_dangerous_top_level_scheme(&self, url: &Url) -> Option<String> {
        let scheme = url.scheme();
        if scheme.eq_ignore_ascii_case("javascript") || scheme.eq_ignore_ascii_case("vbscript") {
            return Some(format!(
                "Top-level '{scheme}:' navigation is blocked as a script injection risk"
            ));
        }

        if scheme.eq_ignore_ascii_case("data") {
            return inspect_data_payload(url.as_str());
        }

        None
    }

    /// Checks a hostname (punycode or raw Unicode) for IDN homograph risks.
    ///
    /// Detects:
    /// - Mixed-script labels (e.g., Latin + Cyrillic `pаypal.com`)
    /// - Whole-script Cyrillic/Greek Latin-confusable spoofs (e.g., `xn--80ak6aa92e.com` -> `аррӏе`)
    /// - Invisible/bidi/zero-width spoof characters
    /// - Punycode (`xn--`) labels when [`UrlGuardConfig::flag_all_punycode`] is enabled
    pub fn detect_idn_homograph(&self, host: &str) -> Option<String> {
        let trimmed = host.trim().trim_end_matches('.');
        if trimmed.is_empty() {
            return None;
        }

        for label in trimmed.split('.') {
            if label.is_empty() {
                continue;
            }

            // Case 1: Punycode ACE label (`xn--...`).
            let lower = label.to_ascii_lowercase();
            if let Some(encoded) = lower.strip_prefix("xn--") {
                match decode_punycode(encoded) {
                    Some(decoded) => {
                        if let Some(detail) = check_unicode_label_confusable(&decoded) {
                            return Some(format!(
                                "IDN homograph risk in punycode label '{label}' (decoded '{decoded}'): {detail}"
                            ));
                        }
                        if self.config.flag_all_punycode {
                            return Some(format!(
                                "Punycode IDN label '{label}' (decoded '{decoded}') flagged for homograph verification"
                            ));
                        }
                    }
                    None => {
                        return Some(format!(
                            "Malformed punycode IDN label '{label}' in hostname"
                        ));
                    }
                }
            } else if !label.is_ascii() {
                // Case 2: Raw Unicode label (before UTS-46 conversion).
                if let Some(detail) = check_unicode_label_confusable(label) {
                    return Some(format!(
                        "IDN homograph risk in Unicode label '{label}': {detail}"
                    ));
                }
                if self.config.flag_all_punycode {
                    return Some(format!(
                        "Non-ASCII IDN label '{label}' flagged for homograph verification"
                    ));
                }
            }
        }

        None
    }

    /// Returns `true` if loading `subresource_url` from `page_url` constitutes
    /// mixed active content (`http://` or `ws://` subresource on an `https://` page,
    /// excluding loopback subresources).
    pub fn is_mixed_active_content(&self, page_url: &Url, subresource_url: &Url) -> bool {
        if !page_url.scheme().eq_ignore_ascii_case("https") {
            return false;
        }
        let sub_scheme = subresource_url.scheme();
        if !(sub_scheme.eq_ignore_ascii_case("http") || sub_scheme.eq_ignore_ascii_case("ws")) {
            return false;
        }
        !is_loopback_url(subresource_url)
    }

    /// Evaluates a subresource load from `page_url` for mixed content policy.
    ///
    /// - Active mixed content (scripts, stylesheets, XHR/fetch, iframes, WebSockets)
    ///   is blocked via [`SubresourceDecision::BlockMixedContent`].
    /// - Passive mixed content (images, audio, video) is upgraded via
    ///   [`SubresourceDecision::UpgradeToHttps`] when possible.
    pub fn check_subresource(
        &self,
        page_url: &Url,
        subresource_url: &Url,
        is_active: bool,
    ) -> SubresourceDecision {
        if !self.is_mixed_active_content(page_url, subresource_url) {
            return SubresourceDecision::Allow;
        }

        if is_active {
            return SubresourceDecision::BlockMixedContent {
                reason: format!(
                    "Blocked mixed active content '{}' on HTTPS page '{}'",
                    subresource_url, page_url
                ),
            };
        }

        // Passive mixed content: upgrade http -> https when possible.
        if let Some(upgraded) = crate::https::upgrade_http_to_https(subresource_url) {
            SubresourceDecision::UpgradeToHttps(upgraded)
        } else {
            SubresourceDecision::BlockMixedContent {
                reason: format!(
                    "Blocked non-upgradeable mixed content '{}' on HTTPS page '{}'",
                    subresource_url, page_url
                ),
            }
        }
    }
}

fn inspect_data_payload(raw_data_url: &str) -> Option<String> {
    let rest = raw_data_url
        .get(5..)
        .unwrap_or("")
        .trim_start();
    let (header, body) = rest.split_once(',').unwrap_or((rest, ""));
    let normalized_header: String = header
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect::<String>()
        .to_ascii_lowercase();
    let media_type = normalized_header.split(';').next().unwrap_or("");

    let is_dangerous_mime = matches!(
        media_type,
        "text/html"
            | "application/xhtml+xml"
            | "image/svg+xml"
            | "text/javascript"
            | "application/javascript"
            | "application/ecmascript"
            | "text/ecmascript"
    );
    if is_dangerous_mime {
        return Some(format!(
            "Suspicious top-level 'data:{media_type}' URL can execute active web content"
        ));
    }

    // Also catch untyped `data:,<script>...` HTML smuggling.
    let lower_body = body.to_ascii_lowercase();
    if media_type.is_empty()
        && (lower_body.contains("<script")
            || lower_body.contains("<html")
            || lower_body.contains("<svg")
            || lower_body.contains("<!doctype html"))
    {
        return Some(
            "Suspicious untyped 'data:' URL contains HTML or script markup".to_string(),
        );
    }

    None
}

fn extract_raw_host(raw: &str) -> Option<&str> {
    let after_scheme = if let Some((_, rest)) = raw.split_once("://") {
        rest
    } else if raw.contains(':') {
        return None;
    } else {
        raw
    };

    let authority = after_scheme.split(['/', '?', '#']).next()?;
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    if host_port.starts_with('[') {
        host_port.split(']').next().map(|s| &host_port[..=s.len()])
    } else {
        Some(host_port.split(':').next().unwrap_or(host_port))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum ScriptKind {
    Latin,
    Cyrillic,
    Greek,
    Hebrew,
    Arabic,
    Han,
    Hiragana,
    Katakana,
    Hangul,
    Devanagari,
    Armenian,
    Georgian,
    Other,
}

fn classify_char_script(ch: char) -> Option<ScriptKind> {
    if !ch.is_alphabetic() {
        return None;
    }
    let cp = ch as u32;
    let script = match cp {
        0x0041..=0x007A | 0x00C0..=0x024F | 0x1E00..=0x1EFF => ScriptKind::Latin,
        0x0370..=0x03FF | 0x1F00..=0x1FFF => ScriptKind::Greek,
        0x0400..=0x052F | 0x2DE0..=0x2DFF | 0xA640..=0xA69F => ScriptKind::Cyrillic,
        0x0530..=0x058F => ScriptKind::Armenian,
        0x0590..=0x05FF => ScriptKind::Hebrew,
        0x0600..=0x06FF | 0x0750..=0x077F => ScriptKind::Arabic,
        0x0900..=0x097F => ScriptKind::Devanagari,
        0x10A0..=0x10FF => ScriptKind::Georgian,
        0x3040..=0x309F => ScriptKind::Hiragana,
        0x30A0..=0x30FF => ScriptKind::Katakana,
        0x4E00..=0x9FFF | 0x3400..=0x4DBF => ScriptKind::Han,
        0xAC00..=0xD7AF | 0x1100..=0x11FF => ScriptKind::Hangul,
        _ => ScriptKind::Other,
    };
    Some(script)
}

fn is_invisible_or_bidi(ch: char) -> bool {
    matches!(
        ch as u32,
        0x00AD
            | 0x034F
            | 0x061C
            | 0x115F..=0x1160
            | 0x17B4..=0x17B5
            | 0x180E
            | 0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x206F
            | 0xFEFF
    )
}

/// Checks if a Cyrillic or Greek letter is a well-known visual homoglyph of an ASCII Latin character.
fn is_latin_confusable_letter(ch: char) -> bool {
    matches!(
        ch,
        // Cyrillic homoglyphs of Latin letters (lowercase & uppercase)
        'а' | 'А'
            | 'в' | 'В'
            | 'с' | 'С'
            | 'ԁ' | 'Ԁ'
            | 'е' | 'Е'
            | 'ё' | 'Ё'
            | 'һ' | 'Һ'
            | 'і' | 'І'
            | 'ї' | 'Ї'
            | 'ј' | 'Ј'
            | 'к' | 'К'
            | 'ӏ' | 'Ӏ'
            | 'м' | 'М'
            | 'н' | 'Н'
            | 'о' | 'О'
            | 'р' | 'Р'
            | 'ԛ' | 'Ԛ'
            | 'ѕ' | 'Ѕ'
            | 'т' | 'Т'
            | 'у' | 'У'
            | 'ѵ' | 'Ѵ'
            | 'ԝ' | 'Ԝ'
            | 'х' | 'Х'
            | 'ь'
            // Greek homoglyphs of Latin letters
            | 'α' | 'Α'
            | 'β' | 'Β'
            | 'ε' | 'Ε'
            | 'ζ' | 'Ζ'
            | 'η' | 'Η'
            | 'ι' | 'Ι'
            | 'κ' | 'Κ'
            | 'μ' | 'Μ'
            | 'ν' | 'Ν'
            | 'ο' | 'Ο'
            | 'ρ' | 'Ρ'
            | 'ς'
            | 'τ' | 'Τ'
            | 'υ' | 'Υ'
            | 'χ' | 'Χ'
    )
}

fn check_unicode_label_confusable(label: &str) -> Option<String> {
    if label.chars().any(is_invisible_or_bidi) {
        return Some("label contains invisible or bidirectional control characters".to_string());
    }

    let mut scripts = HashSet::new();
    let mut non_latin_letters = 0usize;
    let mut confusable_non_latin_letters = 0usize;

    for ch in label.chars() {
        if let Some(script) = classify_char_script(ch) {
            scripts.insert(script);
            if script != ScriptKind::Latin {
                non_latin_letters += 1;
                if is_latin_confusable_letter(ch) {
                    confusable_non_latin_letters += 1;
                }
            }
        }
    }

    // Mixed scripts within a single label (e.g., Latin + Cyrillic or Latin + Greek).
    if scripts.len() > 1 {
        let is_safe_japanese = scripts.iter().all(|s| {
            matches!(
                s,
                ScriptKind::Latin | ScriptKind::Han | ScriptKind::Hiragana | ScriptKind::Katakana
            )
        });
        let is_safe_korean = scripts
            .iter()
            .all(|s| matches!(s, ScriptKind::Latin | ScriptKind::Hangul));

        if !is_safe_japanese && !is_safe_korean {
            return Some(format!(
                "mixed-script confusable label combining {:?} scripts",
                scripts
            ));
        }
    }

    // Whole-script confusable spoof: every alphabetic character in a Cyrillic/Greek label
    // visually mimics an ASCII Latin letter (e.g., Cyrillic `аррӏе` -> `apple`).
    if non_latin_letters > 0
        && confusable_non_latin_letters == non_latin_letters
        && (scripts.contains(&ScriptKind::Cyrillic) || scripts.contains(&ScriptKind::Greek))
    {
        return Some(
            "whole-script Latin-confusable homograph (Cyrillic/Greek lookalike characters)"
                .to_string(),
        );
    }

    None
}

/// Decodes a Punycode string (without the `xn--` prefix) per RFC 3492 Section 6.2.
pub fn decode_punycode(input: &str) -> Option<String> {
    const BASE: u32 = 36;
    const TMIN: u32 = 1;
    const TMAX: u32 = 26;
    const SKEW: u32 = 38;
    const DAMP: u32 = 700;
    const INITIAL_BIAS: u32 = 72;
    const INITIAL_N: u32 = 128;

    fn adapt(mut delta: u32, num_points: u32, first_time: bool) -> u32 {
        delta = if first_time { delta / DAMP } else { delta / 2 };
        delta += delta / num_points;
        let mut k = 0;
        while delta > ((BASE - TMIN) * TMAX) / 2 {
            delta /= BASE - TMIN;
            k += BASE;
        }
        k + ((BASE - TMIN + 1) * delta) / (delta + SKEW)
    }

    fn decode_digit(b: u8) -> Option<u32> {
        match b {
            b'a'..=b'z' => Some((b - b'a') as u32),
            b'A'..=b'Z' => Some((b - b'A') as u32),
            b'0'..=b'9' => Some((b - b'0') as u32 + 26),
            _ => None,
        }
    }

    let bytes = input.as_bytes();
    let (basic, encoded) = match bytes.iter().rposition(|&b| b == b'-') {
        Some(pos) => (&bytes[..pos], &bytes[pos + 1..]),
        None => (&bytes[..0], bytes),
    };

    let mut output: Vec<char> = Vec::with_capacity(bytes.len());
    for &b in basic {
        if b >= 0x80 {
            return None;
        }
        output.push(b as char);
    }

    let mut n: u32 = INITIAL_N;
    let mut i: u32 = 0;
    let mut bias: u32 = INITIAL_BIAS;
    let mut idx = 0usize;

    while idx < encoded.len() {
        let old_i = i;
        let mut w: u32 = 1;
        let mut k: u32 = BASE;

        loop {
            if idx >= encoded.len() {
                return None;
            }
            let digit = decode_digit(encoded[idx])?;
            idx += 1;

            let delta = digit.checked_mul(w)?;
            i = i.checked_add(delta)?;

            let t = if k <= bias {
                TMIN
            } else if k >= bias + TMAX {
                TMAX
            } else {
                k - bias
            };

            if digit < t {
                break;
            }
            w = w.checked_mul(BASE - t)?;
            k = k.checked_add(BASE)?;
        }

        let out_len_plus_1 = (output.len() as u32).checked_add(1)?;
        bias = adapt(i - old_i, out_len_plus_1, old_i == 0);
        n = n.checked_add(i / out_len_plus_1)?;
        i %= out_len_plus_1;

        let ch = char::from_u32(n)?;
        output.insert(i as usize, ch);
        i = i.checked_add(1)?;
    }

    Some(output.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn punycode_decoder_matches_rfc3492_vectors() {
        assert_eq!(decode_punycode("80ak6aa92e").as_deref(), Some("аррӏе"));
        assert_eq!(decode_punycode("mnchen-3ya").as_deref(), Some("münchen"));
        assert_eq!(decode_punycode("pypal-4ve").as_deref(), Some("pаypal"));
    }

    #[test]
    fn detects_punycode_and_mixed_script_homographs() {
        let guard = UrlSecurityGuard::new();

        // Whole-script Cyrillic "аррӏе.com"
        let apple_spoof = Url::parse("https://xn--80ak6aa92e.com/").unwrap();
        let assessment = guard.inspect_navigation(&apple_spoof);
        assert!(assessment.has_threat(UrlThreatKind::IdnHomograph));
        assert!(matches!(
            guard.classify_security_state(&apple_spoof, false),
            SecurityBadge::Dangerous(_)
        ));

        // Mixed-script Latin + Cyrillic ("pаypal.com" with Cyrillic 'а')
        let paypal_spoof = Url::parse("https://p\u{0430}ypal.com/signin").unwrap();
        assert!(
            guard
                .inspect_navigation(&paypal_spoof)
                .has_threat(UrlThreatKind::IdnHomograph)
        );

        // Even with flag_all_punycode = false, whole-script and mixed-script spoofs are still caught!
        let relaxed = UrlSecurityGuard::with_config(UrlGuardConfig {
            flag_all_punycode: false,
        });
        assert!(
            relaxed
                .inspect_navigation(&apple_spoof)
                .has_threat(UrlThreatKind::IdnHomograph)
        );
        assert!(
            relaxed
                .inspect_navigation(&paypal_spoof)
                .has_threat(UrlThreatKind::IdnHomograph)
        );
        // Legitimate single-script German IDN passes in relaxed mode.
        let munich = Url::parse("https://xn--mnchen-3ya.de/").unwrap();
        assert!(relaxed.inspect_navigation(&munich).is_safe());
        // Strict default mode flags all xn-- punycode labels.
        assert!(
            guard
                .inspect_navigation(&munich)
                .has_threat(UrlThreatKind::IdnHomograph)
        );
    }

    #[test]
    fn detects_embedded_credentials() {
        let guard = UrlSecurityGuard::new();
        let url = Url::parse("https://user:pass@evil.com/login").unwrap();
        assert!(guard.has_embedded_credentials(&url));
        assert!(
            guard
                .inspect_navigation(&url)
                .has_threat(UrlThreatKind::EmbeddedCredentials)
        );
        assert!(matches!(
            guard.classify_security_state(&url, false),
            SecurityBadge::Dangerous(_)
        ));
    }

    #[test]
    fn detects_javascript_and_suspicious_data_html() {
        let guard = UrlSecurityGuard::new();

        let js_url = Url::parse("javascript:alert(document.cookie)").unwrap();
        assert!(
            guard
                .inspect_navigation(&js_url)
                .has_threat(UrlThreatKind::DangerousScheme)
        );
        assert!(matches!(
            guard.classify_security_state(&js_url, false),
            SecurityBadge::Dangerous(_)
        ));

        let data_html = Url::parse("data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==").unwrap();
        assert!(
            guard
                .inspect_navigation(&data_html)
                .has_threat(UrlThreatKind::DangerousScheme)
        );
        assert!(matches!(
            guard.classify_security_state(&data_html, false),
            SecurityBadge::Dangerous(_)
        ));

        // Obfuscated paste with tab character.
        let raw_assessment = guard.inspect_raw_input("  java\tscript:alert(1)");
        assert!(raw_assessment.has_threat(UrlThreatKind::DangerousScheme));
        assert_eq!(
            guard.sanitize_pasted_url("  javascript:javascript:alert(1)"),
            "alert(1)"
        );

        // Benign text/plain data URL is NOT dangerous.
        let benign_data = Url::parse("data:text/plain,hello%20world").unwrap();
        assert!(guard.inspect_navigation(&benign_data).is_safe());
    }

    #[test]
    fn detects_and_blocks_mixed_active_content() {
        let guard = UrlSecurityGuard::new();
        let https_page = Url::parse("https://app.example.com/dashboard").unwrap();
        let http_script = Url::parse("http://cdn.example.com/app.js").unwrap();
        let https_script = Url::parse("https://cdn.example.com/app.js").unwrap();
        let local_script = Url::parse("http://127.0.0.1:8080/dev.js").unwrap();

        assert!(guard.is_mixed_active_content(&https_page, &http_script));
        assert!(!guard.is_mixed_active_content(&https_page, &https_script));
        assert!(!guard.is_mixed_active_content(&https_page, &local_script));

        assert!(matches!(
            guard.check_subresource(&https_page, &http_script, true),
            SubresourceDecision::BlockMixedContent { .. }
        ));
        assert_eq!(
            guard.check_subresource(&https_page, &http_script, false),
            SubresourceDecision::UpgradeToHttps(https_script)
        );
    }

    #[test]
    fn classifies_all_security_badges() {
        let guard = UrlSecurityGuard::new();

        assert_eq!(
            guard.classify_security_state(&Url::parse("astralis://settings").unwrap(), false),
            SecurityBadge::Internal
        );
        assert_eq!(
            guard.classify_security_state(&Url::parse("https://example.com").unwrap(), false),
            SecurityBadge::SecureHttps
        );
        assert_eq!(
            guard.classify_security_state(&Url::parse("https://example.com").unwrap(), true),
            SecurityBadge::MixedContent
        );
        assert_eq!(
            guard.classify_security_state(&Url::parse("http://localhost:8080").unwrap(), false),
            SecurityBadge::LocalSecure
        );
        assert_eq!(
            guard.classify_security_state(&Url::parse("http://example.com").unwrap(), false),
            SecurityBadge::InsecureHttp
        );
        assert_eq!(
            guard.classify_security_state(&Url::parse("file:///home/user/index.html").unwrap(), false),
            SecurityBadge::LocalSecure
        );
        assert_eq!(
            guard.classify_security_state(
                &Url::parse("blob:https://example.com/1234-5678").unwrap(),
                false
            ),
            SecurityBadge::SecureHttps
        );
    }

    #[test]
    fn detects_svg_data_untyped_html_ws_mixed_and_username_spoofing() {
        let guard = UrlSecurityGuard::new();

        let svg_data = Url::parse("data:image/svg+xml,<svg onload=alert(1)>").unwrap();
        assert!(
            guard
                .inspect_navigation(&svg_data)
                .has_threat(UrlThreatKind::DangerousScheme)
        );

        let untyped_html = Url::parse("data:,<script>alert(1)</script>").unwrap();
        assert!(
            guard
                .inspect_navigation(&untyped_html)
                .has_threat(UrlThreatKind::DangerousScheme)
        );

        let user_only = Url::parse("https://secure-bank.com@evil.example/login").unwrap();
        assert!(guard.has_embedded_credentials(&user_only));
        assert!(matches!(
            guard.classify_security_state(&user_only, false),
            SecurityBadge::Dangerous(_)
        ));

        let https_page = Url::parse("https://app.example.com/").unwrap();
        let insecure_ws = Url::parse("ws://stream.example.com/live").unwrap();
        let secure_ws = Url::parse("wss://stream.example.com/live").unwrap();
        assert!(guard.is_mixed_active_content(&https_page, &insecure_ws));
        assert!(!guard.is_mixed_active_content(&https_page, &secure_ws));
        assert!(matches!(
            guard.check_subresource(&https_page, &insecure_ws, true),
            SubresourceDecision::BlockMixedContent { .. }
        ));

        // Raw Unicode with zero-width space is caught before punycode parsing.
        let zwsp_input = "https://pay\u{200B}pal.com/account";
        assert!(
            guard
                .inspect_raw_input(zwsp_input)
                .has_threat(UrlThreatKind::IdnHomograph)
        );
    }
}
