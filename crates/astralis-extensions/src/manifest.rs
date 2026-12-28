//! Manifest v2 and Manifest v3 parser and strict validator.
//!
//! Parses `manifest.json` for both Chrome/WebExtensions Manifest v2 (`manifest_version: 2`)
//! and Manifest v3 (`manifest_version: 3`), normalizing shared concepts (actions, host
//! permissions, CSP, web-accessible resources, background scripts/service workers) while
//! strictly rejecting invalid manifest versions, missing required fields, path traversals,
//! invalid match patterns, and MV2/MV3 version-mismatched fields.

use std::collections::{BTreeMap, HashSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use crate::error::{ExtensionError, Result};
use crate::match_pattern::{
    MatchPattern, glob_match, is_match_pattern_syntax, normalize_extension_path,
};

/// Default Content Security Policy for Manifest v2 extension pages.
pub const DEFAULT_MV2_CSP: &str = "script-src 'self'; object-src 'self'";
/// Default Content Security Policy for Manifest v3 extension pages.
pub const DEFAULT_MV3_CSP: &str = "script-src 'self'; object-src 'self'";

/// Supported WebExtension manifest versions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ManifestVersion {
    /// Manifest v2 (`"manifest_version": 2`).
    V2,
    /// Manifest v3 (`"manifest_version": 3`).
    V3,
}

impl ManifestVersion {
    /// Returns the integer version number (`2` or `3`).
    pub const fn as_u32(self) -> u32 {
        match self {
            Self::V2 => 2,
            Self::V3 => 3,
        }
    }
}

impl fmt::Display for ManifestVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_u32())
    }
}

impl Serialize for ManifestVersion {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_u32(self.as_u32())
    }
}

impl<'de> Deserialize<'de> for ManifestVersion {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let v = u32::deserialize(deserializer)?;
        match v {
            2 => Ok(Self::V2),
            3 => Ok(Self::V3),
            other => Err(serde::de::Error::custom(format!(
                "unsupported manifest_version {other} (expected 2 or 3)"
            ))),
        }
    }
}

/// Service worker script module type (Manifest v3).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ServiceWorkerType {
    /// Classic non-module script (default).
    #[default]
    Classic,
    /// ES module (`"type": "module"`).
    Module,
}

/// Normalized background execution specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BackgroundSpec {
    /// Manifest v2 background scripts or background HTML page.
    Mv2 {
        /// Ordered list of background script paths.
        scripts: Vec<String>,
        /// Optional custom background HTML page path (mutually exclusive with `scripts`).
        page: Option<String>,
        /// Whether the background page stays alive persistently (default: `true` in MV2).
        persistent: bool,
    },
    /// Manifest v3 service worker.
    ServiceWorker {
        /// Relative path to the service worker script.
        service_worker: String,
        /// Classic or ES module script type.
        module_type: ServiceWorkerType,
    },
}

/// Originating action manifest key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionKind {
    /// MV3 `action`.
    Action,
    /// MV2 `browser_action`.
    BrowserAction,
    /// MV2 `page_action`.
    PageAction,
}

/// Unified toolbar action specification (normalized from MV3 `action` and MV2 `browser_action` / `page_action`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionSpec {
    /// Which manifest key declared this action.
    pub kind: ActionKind,
    /// Icon map (size string -> relative path, or `"default"` if a single string was provided).
    pub default_icon: BTreeMap<String, String>,
    /// Default tooltip title.
    pub default_title: Option<String>,
    /// Default popup HTML relative path.
    pub default_popup: Option<String>,
}

/// Document lifecycle stage at which a content script is injected.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunAt {
    /// Inject before DOM construction completes (`document_start`).
    DocumentStart,
    /// Inject immediately after DOM is complete, before subresources finish (`document_end`).
    DocumentEnd,
    /// Inject when browser is idle after load (`document_idle`, default).
    #[default]
    DocumentIdle,
}

/// JavaScript execution world for content scripts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum ExecutionWorld {
    /// Isolated extension world with `chrome.*` / `browser.*` APIs (default).
    #[default]
    Isolated,
    /// Host page main JavaScript world (no privileged extension APIs).
    Main,
}

/// Content script injection rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentScriptSpec {
    /// Required match patterns controlling where the script runs.
    pub matches: Vec<String>,
    /// Optional match patterns that exclude matching URLs.
    pub exclude_matches: Vec<String>,
    /// Optional Chrome glob patterns that URLs must match.
    pub include_globs: Vec<String>,
    /// Optional Chrome glob patterns that exclude URLs.
    pub exclude_globs: Vec<String>,
    /// JavaScript files to inject (relative paths).
    pub js: Vec<String>,
    /// CSS stylesheets to inject (relative paths).
    pub css: Vec<String>,
    /// Lifecycle phase at which to inject.
    pub run_at: RunAt,
    /// Whether to inject into subframes as well as top-level frames.
    pub all_frames: bool,
    /// Whether to inject into `about:blank` / `about:srcdoc` frames.
    pub match_about_blank: bool,
    /// JavaScript execution world (`ISOLATED` or `MAIN`).
    pub world: ExecutionWorld,
}

/// Structured Manifest v3 `web_accessible_resources` entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebAccessibleResourceEntry {
    /// Relative resource paths or glob patterns (e.g. `"web_accessible.txt"`, `"assets/*"`).
    pub resources: Vec<String>,
    /// Web origin match patterns allowed to load these resources.
    pub matches: Vec<String>,
    /// Extension IDs (or `"*"`) allowed to load these resources.
    pub extension_ids: Vec<String>,
    /// Whether Chrome dynamic extension URLs are enabled for this entry.
    pub use_dynamic_url: bool,
}

/// Normalized `web_accessible_resources` supporting both MV2 and MV3 formats.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "format", content = "entries", rename_all = "snake_case")]
pub enum WebAccessibleResources {
    /// Manifest v2 flat list of resource path patterns accessible from any origin.
    Mv2(Vec<String>),
    /// Manifest v3 structured entries scoped by `matches` and/or `extension_ids`.
    Mv3(Vec<WebAccessibleResourceEntry>),
}

impl Default for WebAccessibleResources {
    fn default() -> Self {
        Self::Mv3(Vec::new())
    }
}

impl WebAccessibleResources {
    /// Returns `true` if `resource_path` (normalized relative path without leading `/`) is
    /// accessible to `requester_origin` for extension `self_extension_id`.
    ///
    /// - Same-extension requests (`requester_origin == None` or matching extension origin)
    ///   are always allowed.
    /// - Cross-origin web requests and cross-extension requests are enforced according to
    ///   MV2 or MV3 rules.
    pub fn is_accessible(
        &self,
        self_extension_id: &str,
        resource_path: &str,
        requester_origin: Option<&Url>,
    ) -> bool {
        let Some(origin) = requester_origin else {
            return true;
        };

        let normalized_path = resource_path.trim_start_matches('/');

        // Same-extension origin is always allowed.
        if is_extension_scheme(origin.scheme())
            && origin
                .host_str()
                .is_some_and(|h| h.eq_ignore_ascii_case(self_extension_id))
        {
            return true;
        }

        match self {
            Self::Mv2(patterns) => patterns
                .iter()
                .any(|pat| glob_match(pat.trim_start_matches('/'), normalized_path)),
            Self::Mv3(entries) => {
                let requester_ext_id = if is_extension_scheme(origin.scheme()) {
                    origin.host_str()
                } else {
                    None
                };

                entries.iter().any(|entry| {
                    let path_ok = entry
                        .resources
                        .iter()
                        .any(|pat| glob_match(pat.trim_start_matches('/'), normalized_path));
                    if !path_ok {
                        return false;
                    }

                    if let Some(other_ext) = requester_ext_id {
                        let ext_ok = entry
                            .extension_ids
                            .iter()
                            .any(|id| id == "*" || id.eq_ignore_ascii_case(other_ext));
                        if ext_ok {
                            return true;
                        }
                    }

                    entry
                        .matches
                        .iter()
                        .filter_map(|p| MatchPattern::parse(p).ok())
                        .any(|pat| pat.matches(origin))
                })
            }
        }
    }
}

fn is_extension_scheme(scheme: &str) -> bool {
    scheme.eq_ignore_ascii_case("chrome-extension")
        || scheme.eq_ignore_ascii_case("astralis-extension")
}

/// Static declarativeNetRequest ruleset reference declared in `manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleResourceSpec {
    /// Unique ruleset identifier within the extension.
    pub id: String,
    /// Whether this static ruleset is enabled by default.
    pub enabled: bool,
    /// Relative path to the JSON rules file inside the extension package.
    pub path: String,
}

/// Manifest `declarative_net_request` section.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeclarativeNetRequestManifest {
    /// Static ruleset declarations.
    pub rule_resources: Vec<RuleResourceSpec>,
}

/// Normalized Content Security Policy for extension pages and sandboxed pages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentSecurityPolicy {
    /// CSP header applied to standard extension pages (popups, options, background).
    pub extension_pages: String,
    /// Optional CSP header applied to sandboxed extension pages.
    pub sandbox: Option<String>,
}

/// Manifest `options_ui` section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OptionsUiSpec {
    /// Relative path to the options HTML page.
    pub page: String,
    /// Whether to open the options page in a full browser tab.
    pub open_in_tab: bool,
    /// Legacy MV2 `browser_style` / `chrome_style` hint.
    pub browser_style: Option<bool>,
}

/// Incognito behavior declared by the extension manifest.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncognitoMode {
    /// Single shared process/state when enabled in incognito (default).
    #[default]
    Spanning,
    /// Separate incognito state isolated from normal profile.
    Split,
    /// Extension explicitly forbids running in incognito windows.
    NotAllowed,
}

/// Suggested keyboard shortcuts for a manifest command.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandSuggestedKey {
    /// Default cross-platform shortcut.
    pub default: Option<String>,
    /// macOS shortcut override.
    pub mac: Option<String>,
    /// Windows shortcut override.
    pub windows: Option<String>,
    /// Linux shortcut override.
    pub linux: Option<String>,
    /// ChromeOS shortcut override.
    pub chromeos: Option<String>,
}

/// Manifest keyboard shortcut command specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandSpec {
    /// Optional suggested key bindings.
    pub suggested_key: Option<CommandSuggestedKey>,
    /// Human-readable command description.
    pub description: Option<String>,
    /// Whether the shortcut is global (works when browser is unfocused).
    pub global: bool,
}

/// Parsed and strictly validated WebExtension manifest (Manifest v2 or v3).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExtensionManifest {
    /// Manifest version (`V2` or `V3`).
    pub manifest_version: ManifestVersion,
    /// Extension display name.
    pub name: String,
    /// Extension version string (1–4 dot-separated unsigned integers).
    pub version: String,
    /// Optional human-readable version display string.
    pub version_name: Option<String>,
    /// Optional short description.
    pub description: Option<String>,
    /// Icon size-to-relative-path map.
    pub icons: BTreeMap<String, String>,
    /// API permissions (host patterns separated out automatically for MV2).
    pub permissions: Vec<String>,
    /// Optional API permissions (host patterns separated out automatically for MV2).
    pub optional_permissions: Vec<String>,
    /// Host match pattern permissions (from `host_permissions` in MV3, or extracted from `permissions` in MV2).
    pub host_permissions: Vec<String>,
    /// Optional host match pattern permissions.
    pub optional_host_permissions: Vec<String>,
    /// Background script/page (MV2) or service worker (MV3).
    pub background: Option<BackgroundSpec>,
    /// Unified toolbar action (`action`, `browser_action`, or `page_action`).
    pub action: Option<ActionSpec>,
    /// Content script injection declarations.
    pub content_scripts: Vec<ContentScriptSpec>,
    /// Web-accessible resources (MV2 flat list or MV3 structured entries).
    pub web_accessible_resources: WebAccessibleResources,
    /// Static `declarativeNetRequest` rulesets.
    pub declarative_net_request: Option<DeclarativeNetRequestManifest>,
    /// Normalized Content Security Policy.
    pub content_security_policy: ContentSecurityPolicy,
    /// Legacy/direct `options_page` relative path.
    pub options_page: Option<String>,
    /// Structured `options_ui` configuration.
    pub options_ui: Option<OptionsUiSpec>,
    /// Incognito compatibility mode (`spanning`, `split`, or `not_allowed`).
    pub incognito: IncognitoMode,
    /// Keyboard shortcut commands.
    pub commands: BTreeMap<String, CommandSpec>,
    /// Default i18n locale (e.g. `"en"`, `"en_US"`).
    pub default_locale: Option<String>,
    /// Optional base64-encoded public key used for deterministic ID pinning.
    pub key: Option<String>,
    /// Original raw JSON object returned by `chrome.runtime.getManifest()`.
    pub raw_json: Value,
}

impl ExtensionManifest {
    /// Parses and strictly validates a `manifest.json` string.
    pub fn parse_str(json_str: &str) -> Result<Self> {
        let raw: Value = serde_json::from_str(json_str)?;
        Self::from_json(raw)
    }

    /// Parses and strictly validates a `manifest.json` byte slice.
    pub fn parse_bytes(bytes: &[u8]) -> Result<Self> {
        let s = std::str::from_utf8(bytes)
            .map_err(|e| ExtensionError::InvalidManifest(format!("manifest is not valid UTF-8: {e}")))?;
        Self::parse_str(s)
    }

    /// Parses and strictly validates an already-decoded JSON [`Value`].
    pub fn from_json(raw: Value) -> Result<Self> {
        let obj = raw
            .as_object()
            .ok_or_else(|| ExtensionError::InvalidManifest("manifest root must be a JSON object".into()))?;

        // 1. manifest_version
        let mv_val = obj.get("manifest_version").ok_or_else(|| {
            ExtensionError::InvalidManifest("missing required field 'manifest_version'".into())
        })?;
        let mv_u64 = mv_val.as_u64().ok_or_else(|| {
            ExtensionError::InvalidManifest("'manifest_version' must be an integer (2 or 3)".into())
        })?;
        let mv_u32 = u32::try_from(mv_u64)
            .map_err(|_| ExtensionError::InvalidManifest("'manifest_version' out of range".into()))?;
        let manifest_version = match mv_u32 {
            2 => ManifestVersion::V2,
            3 => ManifestVersion::V3,
            other => return Err(ExtensionError::UnsupportedManifestVersion(other)),
        };

        // 2. name & version
        let name = require_non_empty_string(obj, "name")?;
        let version = require_non_empty_string(obj, "version")?;
        validate_extension_version(&version)?;

        let version_name = optional_string(obj, "version_name")?;
        let description = optional_string(obj, "description")?;
        let default_locale = optional_string(obj, "default_locale")?;
        if let Some(ref locale) = default_locale {
            validate_locale(locale)?;
        }
        let key = optional_string(obj, "key")?;

        // 3. icons
        let icons = parse_icon_map(obj.get("icons"), "icons")?;

        // 4. permissions / host_permissions / optional_*
        let (permissions, host_permissions, optional_permissions, optional_host_permissions) =
            parse_permissions(obj, manifest_version)?;

        // 5. background
        let background = parse_background(obj.get("background"), manifest_version)?;

        // 6. action / browser_action / page_action
        let action = parse_action(obj, manifest_version)?;

        // 7. content_scripts
        let content_scripts = parse_content_scripts(obj.get("content_scripts"))?;

        // 8. web_accessible_resources
        let web_accessible_resources =
            parse_web_accessible_resources(obj.get("web_accessible_resources"), manifest_version)?;

        // 9. declarative_net_request
        let declarative_net_request =
            parse_declarative_net_request(obj.get("declarative_net_request"))?;

        // 10. content_security_policy
        let content_security_policy =
            parse_csp(obj.get("content_security_policy"), manifest_version)?;

        // 11. options_page / options_ui
        let options_page = match optional_string(obj, "options_page")? {
            Some(p) => Some(normalize_extension_path(&p)?),
            None => None,
        };
        let options_ui = parse_options_ui(obj.get("options_ui"))?;

        // 12. incognito
        let incognito = parse_incognito(obj.get("incognito"))?;

        // 13. commands
        let commands = parse_commands(obj.get("commands"))?;

        Ok(Self {
            manifest_version,
            name,
            version,
            version_name,
            description,
            icons,
            permissions,
            optional_permissions,
            host_permissions,
            optional_host_permissions,
            background,
            action,
            content_scripts,
            web_accessible_resources,
            declarative_net_request,
            content_security_policy,
            options_page,
            options_ui,
            incognito,
            commands,
            default_locale,
            key,
            raw_json: raw,
        })
    }

    /// Returns `true` if the extension declared the given API permission.
    pub fn has_permission(&self, perm: &str) -> bool {
        self.permissions.iter().any(|p| p == perm)
    }

    /// Returns `true` if the extension holds a host permission matching `url`.
    pub fn has_host_permission(&self, url: &Url) -> bool {
        self.host_permissions
            .iter()
            .filter_map(|p| MatchPattern::parse(p).ok())
            .any(|pat| pat.matches(url))
    }

    /// Returns the configured options page path (`options_ui.page` takes precedence over `options_page`).
    pub fn options_page_path(&self) -> Option<&str> {
        self.options_ui
            .as_ref()
            .map(|u| u.page.as_str())
            .or(self.options_page.as_deref())
    }

    /// Checks whether a resource path inside this extension is accessible from `requester_origin`.
    pub fn is_resource_accessible(
        &self,
        extension_id: &str,
        resource_path: &str,
        requester_origin: Option<&Url>,
    ) -> bool {
        self.web_accessible_resources
            .is_accessible(extension_id, resource_path, requester_origin)
    }
}

fn require_non_empty_string(
    obj: &serde_json::Map<String, Value>,
    field: &str,
) -> Result<String> {
    let val = obj
        .get(field)
        .ok_or_else(|| ExtensionError::InvalidManifest(format!("missing required field '{field}'")))?;
    let s = val
        .as_str()
        .ok_or_else(|| ExtensionError::InvalidManifest(format!("field '{field}' must be a string")))?;
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err(ExtensionError::InvalidManifest(format!(
            "field '{field}' must not be empty"
        )));
    }
    Ok(trimmed.to_string())
}

fn optional_string(
    obj: &serde_json::Map<String, Value>,
    field: &str,
) -> Result<Option<String>> {
    match obj.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(ExtensionError::InvalidManifest(format!(
            "field '{field}' must be a string"
        ))),
    }
}

fn validate_extension_version(version: &str) -> Result<()> {
    let parts: Vec<&str> = version.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return Err(ExtensionError::InvalidManifest(format!(
            "invalid version '{version}': must contain 1 to 4 dot-separated integers"
        )));
    }
    for part in parts {
        if part.is_empty() || !part.chars().all(|c| c.is_ascii_digit()) {
            return Err(ExtensionError::InvalidManifest(format!(
                "invalid version '{version}': each component must be an integer (0..=65535)"
            )));
        }
        let num: u32 = part.parse().map_err(|_| {
            ExtensionError::InvalidManifest(format!("invalid version component '{part}' in '{version}'"))
        })?;
        if num > 65535 {
            return Err(ExtensionError::InvalidManifest(format!(
                "invalid version '{version}': component {num} exceeds 65535"
            )));
        }
    }
    Ok(())
}

fn validate_locale(locale: &str) -> Result<()> {
    if locale.is_empty()
        || !locale
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(ExtensionError::InvalidManifest(format!(
            "invalid default_locale '{locale}'"
        )));
    }
    Ok(())
}

fn parse_icon_map(val: Option<&Value>, field: &str) -> Result<BTreeMap<String, String>> {
    let mut icons = BTreeMap::new();
    let Some(v) = val else {
        return Ok(icons);
    };
    if v.is_null() {
        return Ok(icons);
    }
    let map = v.as_object().ok_or_else(|| {
        ExtensionError::InvalidManifest(format!("field '{field}' must be an object mapping sizes to paths"))
    })?;
    for (size, path_val) in map {
        if size.trim().is_empty() {
            return Err(ExtensionError::InvalidManifest(format!(
                "icon size key in '{field}' must not be empty"
            )));
        }
        let path_str = path_val.as_str().ok_or_else(|| {
            ExtensionError::InvalidManifest(format!("icon path for size '{size}' in '{field}' must be a string"))
        })?;
        let normalized = normalize_extension_path(path_str)?;
        icons.insert(size.clone(), normalized);
    }
    Ok(icons)
}

fn parse_string_array(val: Option<&Value>, field: &str) -> Result<Vec<String>> {
    let Some(v) = val else {
        return Ok(Vec::new());
    };
    if v.is_null() {
        return Ok(Vec::new());
    }
    let arr = v.as_array().ok_or_else(|| {
        ExtensionError::InvalidManifest(format!("field '{field}' must be an array of strings"))
    })?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item.as_str().ok_or_else(|| {
            ExtensionError::InvalidManifest(format!("all entries in '{field}' must be strings"))
        })?;
        out.push(s.to_string());
    }
    Ok(out)
}

fn dedup_preserve_order(items: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    items
        .into_iter()
        .filter(|item| seen.insert(item.clone()))
        .collect()
}

type ParsedPermissions = (Vec<String>, Vec<String>, Vec<String>, Vec<String>);

fn parse_permissions(
    obj: &serde_json::Map<String, Value>,
    mv: ManifestVersion,
) -> Result<ParsedPermissions> {
    let raw_perms = parse_string_array(obj.get("permissions"), "permissions")?;
    let raw_opt_perms = parse_string_array(obj.get("optional_permissions"), "optional_permissions")?;

    match mv {
        ManifestVersion::V2 => {
            if obj.contains_key("host_permissions") {
                return Err(ExtensionError::InvalidManifest(
                    "'host_permissions' is a Manifest v3 field and is not valid in Manifest v2; place host patterns inside 'permissions'".into(),
                ));
            }
            if obj.contains_key("optional_host_permissions") {
                return Err(ExtensionError::InvalidManifest(
                    "'optional_host_permissions' is a Manifest v3 field and is not valid in Manifest v2; place optional host patterns inside 'optional_permissions'".into(),
                ));
            }

            let mut api_perms = Vec::new();
            let mut host_perms = Vec::new();
            for entry in raw_perms {
                if is_match_pattern_syntax(&entry) {
                    MatchPattern::parse(&entry)?;
                    host_perms.push(entry);
                } else {
                    if entry.trim().is_empty() {
                        return Err(ExtensionError::InvalidManifest(
                            "empty entry in 'permissions'".into(),
                        ));
                    }
                    api_perms.push(entry);
                }
            }

            let mut opt_api_perms = Vec::new();
            let mut opt_host_perms = Vec::new();
            for entry in raw_opt_perms {
                if is_match_pattern_syntax(&entry) {
                    MatchPattern::parse(&entry)?;
                    opt_host_perms.push(entry);
                } else {
                    if entry.trim().is_empty() {
                        return Err(ExtensionError::InvalidManifest(
                            "empty entry in 'optional_permissions'".into(),
                        ));
                    }
                    opt_api_perms.push(entry);
                }
            }

            Ok((
                dedup_preserve_order(api_perms),
                dedup_preserve_order(host_perms),
                dedup_preserve_order(opt_api_perms),
                dedup_preserve_order(opt_host_perms),
            ))
        }
        ManifestVersion::V3 => {
            for entry in &raw_perms {
                if is_match_pattern_syntax(entry) {
                    return Err(ExtensionError::InvalidManifest(format!(
                        "host match pattern '{entry}' is not allowed in 'permissions' in Manifest v3; move it to 'host_permissions'"
                    )));
                }
                if entry == "webRequestBlocking" {
                    return Err(ExtensionError::InvalidManifest(
                        "'webRequestBlocking' is not supported in Manifest v3; use 'declarativeNetRequest' instead".into(),
                    ));
                }
                if entry.trim().is_empty() {
                    return Err(ExtensionError::InvalidManifest(
                        "empty entry in 'permissions'".into(),
                    ));
                }
            }

            for entry in &raw_opt_perms {
                if is_match_pattern_syntax(entry) {
                    return Err(ExtensionError::InvalidManifest(format!(
                        "host match pattern '{entry}' is not allowed in 'optional_permissions' in Manifest v3; move it to 'optional_host_permissions'"
                    )));
                }
                if entry.trim().is_empty() {
                    return Err(ExtensionError::InvalidManifest(
                        "empty entry in 'optional_permissions'".into(),
                    ));
                }
            }

            let host_perms = parse_string_array(obj.get("host_permissions"), "host_permissions")?;
            for entry in &host_perms {
                MatchPattern::parse(entry)?;
            }

            let opt_host_perms = parse_string_array(
                obj.get("optional_host_permissions"),
                "optional_host_permissions",
            )?;
            for entry in &opt_host_perms {
                MatchPattern::parse(entry)?;
            }

            Ok((
                dedup_preserve_order(raw_perms),
                dedup_preserve_order(host_perms),
                dedup_preserve_order(raw_opt_perms),
                dedup_preserve_order(opt_host_perms),
            ))
        }
    }
}

fn parse_background(val: Option<&Value>, mv: ManifestVersion) -> Result<Option<BackgroundSpec>> {
    let Some(v) = val else {
        return Ok(None);
    };
    if v.is_null() {
        return Ok(None);
    }
    let bg = v.as_object().ok_or_else(|| {
        ExtensionError::InvalidManifest("field 'background' must be an object".into())
    })?;

    match mv {
        ManifestVersion::V2 => {
            if bg.contains_key("service_worker") {
                return Err(ExtensionError::InvalidManifest(
                    "'background.service_worker' is only valid in Manifest v3; Manifest v2 uses 'background.scripts' or 'background.page'".into(),
                ));
            }
            let has_scripts = bg.contains_key("scripts");
            let has_page = bg.contains_key("page");
            if has_scripts && has_page {
                return Err(ExtensionError::InvalidManifest(
                    "MV2 'background' cannot specify both 'scripts' and 'page'".into(),
                ));
            }
            if !has_scripts && !has_page {
                return Err(ExtensionError::InvalidManifest(
                    "MV2 'background' must specify either 'scripts' or 'page'".into(),
                ));
            }

            let scripts = if has_scripts {
                let raw = parse_string_array(bg.get("scripts"), "background.scripts")?;
                if raw.is_empty() {
                    return Err(ExtensionError::InvalidManifest(
                        "MV2 'background.scripts' must not be empty".into(),
                    ));
                }
                raw.into_iter()
                    .map(|p| normalize_extension_path(&p))
                    .collect::<Result<Vec<_>>>()?
            } else {
                Vec::new()
            };

            let page = match optional_string(bg, "page")? {
                Some(p) => Some(normalize_extension_path(&p)?),
                None => None,
            };

            let persistent = match bg.get("persistent") {
                None | Some(Value::Null) => true,
                Some(Value::Bool(b)) => *b,
                Some(_) => {
                    return Err(ExtensionError::InvalidManifest(
                        "'background.persistent' must be a boolean".into(),
                    ));
                }
            };

            Ok(Some(BackgroundSpec::Mv2 {
                scripts,
                page,
                persistent,
            }))
        }
        ManifestVersion::V3 => {
            if bg.contains_key("scripts")
                || bg.contains_key("page")
                || bg.contains_key("persistent")
            {
                return Err(ExtensionError::InvalidManifest(
                    "MV3 'background' does not allow 'scripts', 'page', or 'persistent'; use 'service_worker'".into(),
                ));
            }

            let sw_raw = require_non_empty_string(bg, "service_worker")?;
            let service_worker = normalize_extension_path(&sw_raw)?;

            let module_type = match bg.get("type") {
                None | Some(Value::Null) => ServiceWorkerType::Classic,
                Some(Value::String(s)) => match s.as_str() {
                    "classic" => ServiceWorkerType::Classic,
                    "module" => ServiceWorkerType::Module,
                    other => {
                        return Err(ExtensionError::InvalidManifest(format!(
                            "invalid 'background.type' '{other}': expected 'classic' or 'module'"
                        )));
                    }
                },
                Some(_) => {
                    return Err(ExtensionError::InvalidManifest(
                        "'background.type' must be a string ('classic' or 'module')".into(),
                    ));
                }
            };

            Ok(Some(BackgroundSpec::ServiceWorker {
                service_worker,
                module_type,
            }))
        }
    }
}

fn parse_action(
    obj: &serde_json::Map<String, Value>,
    mv: ManifestVersion,
) -> Result<Option<ActionSpec>> {
    let has_action = obj.contains_key("action");
    let has_browser_action = obj.contains_key("browser_action");
    let has_page_action = obj.contains_key("page_action");

    match mv {
        ManifestVersion::V2 => {
            if has_action {
                return Err(ExtensionError::InvalidManifest(
                    "'action' is a Manifest v3 key; Manifest v2 uses 'browser_action' or 'page_action'".into(),
                ));
            }
            if has_browser_action && has_page_action {
                return Err(ExtensionError::InvalidManifest(
                    "Manifest v2 cannot declare both 'browser_action' and 'page_action'".into(),
                ));
            }
            if let Some(v) = obj.get("browser_action") {
                return Ok(Some(parse_action_object(
                    v,
                    "browser_action",
                    ActionKind::BrowserAction,
                )?));
            }
            if let Some(v) = obj.get("page_action") {
                return Ok(Some(parse_action_object(
                    v,
                    "page_action",
                    ActionKind::PageAction,
                )?));
            }
            Ok(None)
        }
        ManifestVersion::V3 => {
            if has_browser_action {
                return Err(ExtensionError::InvalidManifest(
                    "'browser_action' is a Manifest v2 key and is disallowed in Manifest v3; use 'action'".into(),
                ));
            }
            if has_page_action {
                return Err(ExtensionError::InvalidManifest(
                    "'page_action' is a Manifest v2 key and is disallowed in Manifest v3; use 'action'".into(),
                ));
            }
            if let Some(v) = obj.get("action") {
                return Ok(Some(parse_action_object(v, "action", ActionKind::Action)?));
            }
            Ok(None)
        }
    }
}

fn parse_action_object(val: &Value, field: &str, kind: ActionKind) -> Result<ActionSpec> {
    let map = val.as_object().ok_or_else(|| {
        ExtensionError::InvalidManifest(format!("field '{field}' must be an object"))
    })?;

    let default_icon = match map.get("default_icon") {
        None | Some(Value::Null) => BTreeMap::new(),
        Some(Value::String(path)) => {
            let mut m = BTreeMap::new();
            m.insert("default".to_string(), normalize_extension_path(path)?);
            m
        }
        Some(Value::Object(_)) => {
            parse_icon_map(map.get("default_icon"), &format!("{field}.default_icon"))?
        }
        Some(_) => {
            return Err(ExtensionError::InvalidManifest(format!(
                "'{field}.default_icon' must be a string path or an object mapping sizes to paths"
            )));
        }
    };

    let default_title = optional_string(map, "default_title")?;
    let default_popup = match optional_string(map, "default_popup")? {
        Some(p) if !p.trim().is_empty() => Some(normalize_extension_path(&p)?),
        _ => None,
    };

    Ok(ActionSpec {
        kind,
        default_icon,
        default_title,
        default_popup,
    })
}

fn parse_content_scripts(val: Option<&Value>) -> Result<Vec<ContentScriptSpec>> {
    let Some(v) = val else {
        return Ok(Vec::new());
    };
    if v.is_null() {
        return Ok(Vec::new());
    }
    let arr = v.as_array().ok_or_else(|| {
        ExtensionError::InvalidManifest("'content_scripts' must be an array".into())
    })?;

    let mut specs = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let obj = item.as_object().ok_or_else(|| {
            ExtensionError::InvalidManifest(format!("content_scripts[{idx}] must be an object"))
        })?;

        let matches = parse_string_array(obj.get("matches"), &format!("content_scripts[{idx}].matches"))?;
        if matches.is_empty() {
            return Err(ExtensionError::InvalidManifest(format!(
                "content_scripts[{idx}].matches must contain at least one match pattern"
            )));
        }
        for pat in &matches {
            MatchPattern::parse(pat)?;
        }

        let exclude_matches = parse_string_array(
            obj.get("exclude_matches"),
            &format!("content_scripts[{idx}].exclude_matches"),
        )?;
        for pat in &exclude_matches {
            MatchPattern::parse(pat)?;
        }

        let include_globs = parse_string_array(
            obj.get("include_globs"),
            &format!("content_scripts[{idx}].include_globs"),
        )?;
        let exclude_globs = parse_string_array(
            obj.get("exclude_globs"),
            &format!("content_scripts[{idx}].exclude_globs"),
        )?;

        let js = parse_string_array(obj.get("js"), &format!("content_scripts[{idx}].js"))?
            .into_iter()
            .map(|p| normalize_extension_path(&p))
            .collect::<Result<Vec<_>>>()?;

        let css = parse_string_array(obj.get("css"), &format!("content_scripts[{idx}].css"))?
            .into_iter()
            .map(|p| normalize_extension_path(&p))
            .collect::<Result<Vec<_>>>()?;

        if js.is_empty() && css.is_empty() {
            return Err(ExtensionError::InvalidManifest(format!(
                "content_scripts[{idx}] must specify at least one 'js' or 'css' file"
            )));
        }

        let run_at = match obj.get("run_at") {
            None | Some(Value::Null) => RunAt::DocumentIdle,
            Some(Value::String(s)) => match s.as_str() {
                "document_start" => RunAt::DocumentStart,
                "document_end" => RunAt::DocumentEnd,
                "document_idle" => RunAt::DocumentIdle,
                other => {
                    return Err(ExtensionError::InvalidManifest(format!(
                        "invalid content_scripts[{idx}].run_at '{other}': expected 'document_start', 'document_end', or 'document_idle'"
                    )));
                }
            },
            Some(_) => {
                return Err(ExtensionError::InvalidManifest(format!(
                    "content_scripts[{idx}].run_at must be a string"
                )));
            }
        };

        let all_frames = match obj.get("all_frames") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => {
                return Err(ExtensionError::InvalidManifest(format!(
                    "content_scripts[{idx}].all_frames must be a boolean"
                )));
            }
        };

        let match_about_blank = match obj.get("match_about_blank") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => {
                return Err(ExtensionError::InvalidManifest(format!(
                    "content_scripts[{idx}].match_about_blank must be a boolean"
                )));
            }
        };

        let world = match obj.get("world") {
            None | Some(Value::Null) => ExecutionWorld::Isolated,
            Some(Value::String(s)) => match s.as_str() {
                "ISOLATED" => ExecutionWorld::Isolated,
                "MAIN" => ExecutionWorld::Main,
                other => {
                    return Err(ExtensionError::InvalidManifest(format!(
                        "invalid content_scripts[{idx}].world '{other}': expected 'ISOLATED' or 'MAIN'"
                    )));
                }
            },
            Some(_) => {
                return Err(ExtensionError::InvalidManifest(format!(
                    "content_scripts[{idx}].world must be a string ('ISOLATED' or 'MAIN')"
                )));
            }
        };

        specs.push(ContentScriptSpec {
            matches,
            exclude_matches,
            include_globs,
            exclude_globs,
            js,
            css,
            run_at,
            all_frames,
            match_about_blank,
            world,
        });
    }

    Ok(specs)
}

fn parse_web_accessible_resources(
    val: Option<&Value>,
    mv: ManifestVersion,
) -> Result<WebAccessibleResources> {
    let Some(v) = val else {
        return Ok(match mv {
            ManifestVersion::V2 => WebAccessibleResources::Mv2(Vec::new()),
            ManifestVersion::V3 => WebAccessibleResources::Mv3(Vec::new()),
        });
    };
    if v.is_null() {
        return Ok(match mv {
            ManifestVersion::V2 => WebAccessibleResources::Mv2(Vec::new()),
            ManifestVersion::V3 => WebAccessibleResources::Mv3(Vec::new()),
        });
    }

    let arr = v.as_array().ok_or_else(|| {
        ExtensionError::InvalidManifest("'web_accessible_resources' must be an array".into())
    })?;

    match mv {
        ManifestVersion::V2 => {
            let mut resources = Vec::with_capacity(arr.len());
            for (idx, item) in arr.iter().enumerate() {
                let s = item.as_str().ok_or_else(|| {
                    ExtensionError::InvalidManifest(format!(
                        "MV2 'web_accessible_resources[{idx}]' must be a string path/pattern (object entries are MV3-only)"
                    ))
                })?;
                resources.push(normalize_war_pattern(s)?);
            }
            Ok(WebAccessibleResources::Mv2(resources))
        }
        ManifestVersion::V3 => {
            let mut entries = Vec::with_capacity(arr.len());
            for (idx, item) in arr.iter().enumerate() {
                let obj = item.as_object().ok_or_else(|| {
                    ExtensionError::InvalidManifest(format!(
                        "MV3 'web_accessible_resources[{idx}]' must be an object with 'resources' and 'matches'/'extension_ids' (flat strings are MV2-only)"
                    ))
                })?;

                let raw_resources = parse_string_array(
                    obj.get("resources"),
                    &format!("web_accessible_resources[{idx}].resources"),
                )?;
                if raw_resources.is_empty() {
                    return Err(ExtensionError::InvalidManifest(format!(
                        "web_accessible_resources[{idx}].resources must not be empty"
                    )));
                }
                let resources = raw_resources
                    .into_iter()
                    .map(|p| normalize_war_pattern(&p))
                    .collect::<Result<Vec<_>>>()?;

                let matches = parse_string_array(
                    obj.get("matches"),
                    &format!("web_accessible_resources[{idx}].matches"),
                )?;
                for pat in &matches {
                    MatchPattern::parse(pat)?;
                }

                let extension_ids = parse_string_array(
                    obj.get("extension_ids"),
                    &format!("web_accessible_resources[{idx}].extension_ids"),
                )?;

                if matches.is_empty() && extension_ids.is_empty() {
                    return Err(ExtensionError::InvalidManifest(format!(
                        "web_accessible_resources[{idx}] must specify 'matches' and/or 'extension_ids'"
                    )));
                }

                let use_dynamic_url = match obj.get("use_dynamic_url") {
                    None | Some(Value::Null) => false,
                    Some(Value::Bool(b)) => *b,
                    Some(_) => {
                        return Err(ExtensionError::InvalidManifest(format!(
                            "web_accessible_resources[{idx}].use_dynamic_url must be a boolean"
                        )));
                    }
                };

                entries.push(WebAccessibleResourceEntry {
                    resources,
                    matches,
                    extension_ids,
                    use_dynamic_url,
                });
            }
            Ok(WebAccessibleResources::Mv3(entries))
        }
    }
}

fn normalize_war_pattern(raw: &str) -> Result<String> {
    // Allow leading slash in WAR entries (stripped), still reject `..` traversal.
    let stripped = raw.trim().trim_start_matches('/');
    normalize_extension_path(stripped)
}

fn parse_declarative_net_request(
    val: Option<&Value>,
) -> Result<Option<DeclarativeNetRequestManifest>> {
    let Some(v) = val else {
        return Ok(None);
    };
    if v.is_null() {
        return Ok(None);
    }
    let obj = v.as_object().ok_or_else(|| {
        ExtensionError::InvalidManifest("'declarative_net_request' must be an object".into())
    })?;

    let arr = obj
        .get("rule_resources")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            ExtensionError::InvalidManifest(
                "'declarative_net_request.rule_resources' must be an array".into(),
            )
        })?;

    let mut seen_ids = HashSet::new();
    let mut rule_resources = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let entry = item.as_object().ok_or_else(|| {
            ExtensionError::InvalidManifest(format!(
                "declarative_net_request.rule_resources[{idx}] must be an object"
            ))
        })?;

        let id = require_non_empty_string(entry, "id")?;
        if !seen_ids.insert(id.clone()) {
            return Err(ExtensionError::InvalidManifest(format!(
                "duplicate declarative_net_request ruleset id '{id}'"
            )));
        }
        let enabled = entry
            .get("enabled")
            .and_then(Value::as_bool)
            .ok_or_else(|| {
                ExtensionError::InvalidManifest(format!(
                    "declarative_net_request.rule_resources[{idx}].enabled must be a boolean"
                ))
            })?;
        let path_raw = require_non_empty_string(entry, "path")?;
        let path = normalize_extension_path(&path_raw)?;

        rule_resources.push(RuleResourceSpec { id, enabled, path });
    }

    Ok(Some(DeclarativeNetRequestManifest { rule_resources }))
}

fn parse_csp(val: Option<&Value>, mv: ManifestVersion) -> Result<ContentSecurityPolicy> {
    let Some(v) = val else {
        let default_csp = match mv {
            ManifestVersion::V2 => DEFAULT_MV2_CSP,
            ManifestVersion::V3 => DEFAULT_MV3_CSP,
        };
        return Ok(ContentSecurityPolicy {
            extension_pages: default_csp.to_string(),
            sandbox: None,
        });
    };
    if v.is_null() {
        return parse_csp(None, mv);
    }

    match mv {
        ManifestVersion::V2 => {
            let s = v.as_str().ok_or_else(|| {
                ExtensionError::InvalidManifest(
                    "MV2 'content_security_policy' must be a string (object form is Manifest v3 only)".into(),
                )
            })?;
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return Err(ExtensionError::InvalidManifest(
                    "'content_security_policy' must not be empty".into(),
                ));
            }
            Ok(ContentSecurityPolicy {
                extension_pages: trimmed.to_string(),
                sandbox: None,
            })
        }
        ManifestVersion::V3 => {
            let obj = v.as_object().ok_or_else(|| {
                ExtensionError::InvalidManifest(
                    "MV3 'content_security_policy' must be an object with 'extension_pages' and/or 'sandbox' (string form is Manifest v2 only)".into(),
                )
            })?;

            let extension_pages = match optional_string(obj, "extension_pages")? {
                Some(s) => {
                    let trimmed = s.trim();
                    if trimmed.is_empty() {
                        return Err(ExtensionError::InvalidManifest(
                            "'content_security_policy.extension_pages' must not be empty".into(),
                        ));
                    }
                    validate_mv3_extension_pages_csp(trimmed)?;
                    trimmed.to_string()
                }
                None => DEFAULT_MV3_CSP.to_string(),
            };

            let sandbox = optional_string(obj, "sandbox")?;

            Ok(ContentSecurityPolicy {
                extension_pages,
                sandbox,
            })
        }
    }
}

/// Validates that MV3 `extension_pages` CSP disallows remotely hosted code and `'unsafe-eval'`.
fn validate_mv3_extension_pages_csp(csp: &str) -> Result<()> {
    for directive in csp.split(';') {
        let mut tokens = directive.split_whitespace();
        let Some(name) = tokens.next() else {
            continue;
        };
        if name.eq_ignore_ascii_case("script-src") || name.eq_ignore_ascii_case("default-src") {
            for token in tokens {
                let lower = token.to_ascii_lowercase();
                if lower == "'unsafe-eval'" || lower == "'unsafe-inline'" {
                    return Err(ExtensionError::InvalidManifest(format!(
                        "MV3 content_security_policy.extension_pages forbids {token} in '{name}'"
                    )));
                }
                if (lower.starts_with("http://") || lower.starts_with("https://"))
                    && !lower.starts_with("http://localhost")
                    && !lower.starts_with("http://127.0.0.1")
                {
                    return Err(ExtensionError::InvalidManifest(format!(
                        "MV3 content_security_policy.extension_pages forbids remote script origin '{token}'"
                    )));
                }
            }
        }
    }
    Ok(())
}

fn parse_options_ui(val: Option<&Value>) -> Result<Option<OptionsUiSpec>> {
    let Some(v) = val else {
        return Ok(None);
    };
    if v.is_null() {
        return Ok(None);
    }
    let obj = v.as_object().ok_or_else(|| {
        ExtensionError::InvalidManifest("'options_ui' must be an object".into())
    })?;

    let page_raw = require_non_empty_string(obj, "page")?;
    let page = normalize_extension_path(&page_raw)?;

    let open_in_tab = match obj.get("open_in_tab") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => {
            return Err(ExtensionError::InvalidManifest(
                "'options_ui.open_in_tab' must be a boolean".into(),
            ));
        }
    };

    let browser_style = match obj.get("browser_style").or_else(|| obj.get("chrome_style")) {
        None | Some(Value::Null) => None,
        Some(Value::Bool(b)) => Some(*b),
        Some(_) => {
            return Err(ExtensionError::InvalidManifest(
                "'options_ui.browser_style' must be a boolean".into(),
            ));
        }
    };

    Ok(Some(OptionsUiSpec {
        page,
        open_in_tab,
        browser_style,
    }))
}

fn parse_incognito(val: Option<&Value>) -> Result<IncognitoMode> {
    let Some(v) = val else {
        return Ok(IncognitoMode::Spanning);
    };
    if v.is_null() {
        return Ok(IncognitoMode::Spanning);
    }
    let s = v.as_str().ok_or_else(|| {
        ExtensionError::InvalidManifest(
            "'incognito' must be a string ('spanning', 'split', or 'not_allowed')".into(),
        )
    })?;
    match s {
        "spanning" => Ok(IncognitoMode::Spanning),
        "split" => Ok(IncognitoMode::Split),
        "not_allowed" => Ok(IncognitoMode::NotAllowed),
        other => Err(ExtensionError::InvalidManifest(format!(
            "invalid 'incognito' mode '{other}': expected 'spanning', 'split', or 'not_allowed'"
        ))),
    }
}

fn parse_commands(val: Option<&Value>) -> Result<BTreeMap<String, CommandSpec>> {
    let mut commands = BTreeMap::new();
    let Some(v) = val else {
        return Ok(commands);
    };
    if v.is_null() {
        return Ok(commands);
    }
    let map = v.as_object().ok_or_else(|| {
        ExtensionError::InvalidManifest("'commands' must be an object".into())
    })?;

    for (name, cmd_val) in map {
        let obj = cmd_val.as_object().ok_or_else(|| {
            ExtensionError::InvalidManifest(format!("commands['{name}'] must be an object"))
        })?;

        let suggested_key = match obj.get("suggested_key") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => Some(CommandSuggestedKey {
                default: Some(s.clone()),
                ..CommandSuggestedKey::default()
            }),
            Some(Value::Object(key_map)) => Some(CommandSuggestedKey {
                default: optional_string(key_map, "default")?,
                mac: optional_string(key_map, "mac")?,
                windows: optional_string(key_map, "windows")?,
                linux: optional_string(key_map, "linux")?,
                chromeos: optional_string(key_map, "chromeos")?,
            }),
            Some(_) => {
                return Err(ExtensionError::InvalidManifest(format!(
                    "commands['{name}'].suggested_key must be a string or object"
                )));
            }
        };

        let description = optional_string(obj, "description")?;
        let global = match obj.get("global") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => {
                return Err(ExtensionError::InvalidManifest(format!(
                    "commands['{name}'].global must be a boolean"
                )));
            }
        };

        commands.insert(
            name.clone(),
            CommandSpec {
                suggested_key,
                description,
                global,
            },
        );
    }

    Ok(commands)
}
