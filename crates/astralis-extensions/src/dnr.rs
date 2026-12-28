//! Manifest v3 `declarativeNetRequest` engine with Manifest v2 `webRequest` compatibility.
//!
//! Supports static rulesets (from `manifest.json`), dynamic rules, session rules (memory-only),
//! and MV2 `webRequest` blocking/redirect/header-modification rules. Evaluates requests in
//! priority order (`allow` > `allowAllRequests` > `block` > `upgradeScheme` > `redirect` >
//! `modifyHeaders` at equal priority).

use std::collections::{BTreeMap, HashSet};

use http::header::{HeaderMap, HeaderName, HeaderValue};
use regex::{Captures, Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::{ExtensionError, Result};
use crate::match_pattern::MatchPattern;

/// Default rule priority per the Chrome `declarativeNetRequest` specification.
pub const DEFAULT_RULE_PRIORITY: u32 = 1;

/// Network resource type matching Chrome's `declarativeNetRequest.ResourceType`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceType {
    /// Top-level document navigation.
    MainFrame,
    /// Embedded `<iframe>` or `<frame>` navigation.
    SubFrame,
    /// CSS stylesheet.
    Stylesheet,
    /// JavaScript resource.
    Script,
    /// Image resource.
    Image,
    /// Web font.
    Font,
    /// Plugin/object/embed resource.
    Object,
    /// `XMLHttpRequest` or `fetch()`.
    Xmlhttprequest,
    /// Navigator `sendBeacon` / `<a ping>`.
    Ping,
    /// Content Security Policy violation report.
    CspReport,
    /// Audio or video media.
    Media,
    /// WebSocket handshake.
    Websocket,
    /// WebTransport session.
    Webtransport,
    /// WebBundle resource.
    Webbundle,
    /// Any other resource type.
    Other,
}

/// First-party vs third-party request classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum DomainType {
    /// Request domain shares the same registrable/base domain as initiator.
    FirstParty,
    /// Request domain differs from initiator domain.
    ThirdParty,
}

/// Header mutation operation for `modifyHeaders` rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum HeaderOperation {
    /// Append a value to the header (creating it if absent).
    Append,
    /// Set or replace the header with a single value.
    Set,
    /// Remove all occurrences of the header.
    Remove,
}

/// A single request or response header modification directive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModifyHeaderInfo {
    /// Case-insensitive HTTP header name.
    pub header: String,
    /// Operation (`append`, `set`, or `remove`).
    pub operation: HeaderOperation,
    /// Value for `set` or `append` operations (omitted for `remove`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

/// Key/value pair for `QueryTransform::add_or_replace_params`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QueryKeyValue {
    /// Query parameter key.
    pub key: String,
    /// Query parameter value.
    pub value: String,
    /// If `true`, only replace existing occurrences; do not add if missing.
    #[serde(default)]
    pub replace_only: bool,
}

/// Query string transformation for `UrlTransform`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QueryTransform {
    /// Parameter keys to strip from the query string.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remove_params: Vec<String>,
    /// Parameters to add or replace.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub add_or_replace_params: Vec<QueryKeyValue>,
}

/// Structured URL transformation used by `redirect.transform`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UrlTransform {
    /// New URL scheme (e.g. `"https"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheme: Option<String>,
    /// New host name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// New port string (empty string removes explicit port).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<String>,
    /// New path component.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// New query string (empty string removes query).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query: Option<String>,
    /// Fine-grained query parameter mutations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query_transform: Option<QueryTransform>,
    /// New fragment (empty string removes fragment).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fragment: Option<String>,
    /// New username.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// New password.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
}

impl UrlTransform {
    /// Applies this transformation to `original`, returning the transformed [`Url`].
    pub fn apply(&self, original: &Url) -> Result<Url> {
        let mut url = original.clone();

        if let Some(ref scheme) = self.scheme {
            url.set_scheme(scheme).map_err(|()| {
                ExtensionError::InvalidRule(format!("cannot transform URL scheme to '{scheme}'"))
            })?;
        }
        if let Some(ref host) = self.host {
            url.set_host(if host.is_empty() { None } else { Some(host.as_str()) })?;
        }
        if let Some(ref port_str) = self.port {
            if port_str.is_empty() {
                let _ = url.set_port(None);
            } else {
                let port: u16 = port_str.parse().map_err(|_| {
                    ExtensionError::InvalidRule(format!("invalid redirect transform port '{port_str}'"))
                })?;
                url.set_port(Some(port)).map_err(|()| {
                    ExtensionError::InvalidRule(format!("cannot set port {port} on URL '{url}'"))
                })?;
            }
        }
        if let Some(ref username) = self.username {
            let _ = url.set_username(username);
        }
        if let Some(ref password) = self.password {
            let _ = url.set_password(if password.is_empty() {
                None
            } else {
                Some(password.as_str())
            });
        }
        if let Some(ref path) = self.path {
            url.set_path(path);
        }
        if let Some(ref query) = self.query {
            if query.is_empty() {
                url.set_query(None);
            } else {
                url.set_query(Some(query.trim_start_matches('?')));
            }
        }
        if let Some(ref qt) = self.query_transform {
            let remove_set: HashSet<&str> = qt.remove_params.iter().map(String::as_str).collect();
            let mut pairs: Vec<(String, String)> = url
                .query_pairs()
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .filter(|(k, _)| !remove_set.contains(k.as_str()))
                .collect();

            for kv in &qt.add_or_replace_params {
                let mut replaced = false;
                for (k, v) in &mut pairs {
                    if *k == kv.key {
                        *v = kv.value.clone();
                        replaced = true;
                    }
                }
                if !replaced && !kv.replace_only {
                    pairs.push((kv.key.clone(), kv.value.clone()));
                }
            }

            if pairs.is_empty() {
                url.set_query(None);
            } else {
                let mut serializer = url::form_urlencoded::Serializer::new(String::new());
                for (k, v) in pairs {
                    serializer.append_pair(&k, &v);
                }
                let encoded = serializer.finish();
                url.set_query(Some(&encoded));
            }
        }
        if let Some(ref fragment) = self.fragment {
            if fragment.is_empty() {
                url.set_fragment(None);
            } else {
                url.set_fragment(Some(fragment.trim_start_matches('#')));
            }
        }

        Ok(url)
    }
}

/// Redirect specification for a `redirect` rule action.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RedirectSpec {
    /// Absolute redirect target URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Extension-relative path (e.g. `"/redirect.html"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extension_path: Option<String>,
    /// Regex replacement template (requires `condition.regexFilter`, supports `\0`..`\9`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub regex_substitution: Option<String>,
    /// Structured URL component transformation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transform: Option<UrlTransform>,
}

/// Action kind in a `declarativeNetRequest` rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RuleActionType {
    /// Block the network request.
    Block,
    /// Redirect the network request.
    Redirect,
    /// Allow the network request, overriding lower/equal-priority rules in this extension.
    Allow,
    /// Upgrade `http` -> `https` or `ws` -> `wss`.
    UpgradeScheme,
    /// Modify request and/or response HTTP headers.
    ModifyHeaders,
    /// Allow this request and subresources within the frame hierarchy.
    AllowAllRequests,
}

impl RuleActionType {
    /// Precedence rank at identical priority (higher wins).
    ///
    /// Matches Chrome DNR precedence:
    /// `allow` > `allowAllRequests` > `block` > `upgradeScheme` > `redirect` > `modifyHeaders`.
    const fn tie_break_rank(self) -> u8 {
        match self {
            Self::Allow => 6,
            Self::AllowAllRequests => 5,
            Self::Block => 4,
            Self::UpgradeScheme => 3,
            Self::Redirect => 2,
            Self::ModifyHeaders => 1,
        }
    }
}

/// Action payload for a `declarativeNetRequest` rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleAction {
    /// The action type.
    #[serde(rename = "type")]
    pub action_type: RuleActionType,
    /// Redirect target specification (required for `redirect`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect: Option<RedirectSpec>,
    /// Request header mutations (used by `modifyHeaders`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub request_headers: Vec<ModifyHeaderInfo>,
    /// Response header mutations (used by `modifyHeaders`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub response_headers: Vec<ModifyHeaderInfo>,
}

/// Match condition for a `declarativeNetRequest` rule.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleCondition {
    /// Chrome DNR `urlFilter` pattern (`||`, `|`, `^`, `*`, or substring).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url_filter: Option<String>,
    /// Regular expression tested against the request URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub regex_filter: Option<String>,
    /// Whether `urlFilter`/`regexFilter` is case-sensitive (defaults to `false`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_url_filter_case_sensitive: Option<bool>,
    /// Request initiator domains that must match (matches domain and subdomains).
    #[serde(default, alias = "domains", skip_serializing_if = "Vec::is_empty")]
    pub initiator_domains: Vec<String>,
    /// Request initiator domains excluded from matching.
    #[serde(default, alias = "excludedDomains", skip_serializing_if = "Vec::is_empty")]
    pub excluded_initiator_domains: Vec<String>,
    /// Request target domains that must match (matches domain and subdomains).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub request_domains: Vec<String>,
    /// Request target domains excluded from matching.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub excluded_request_domains: Vec<String>,
    /// Resource types that must match.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resource_types: Vec<ResourceType>,
    /// Resource types excluded from matching.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub excluded_resource_types: Vec<ResourceType>,
    /// Optional first-party / third-party constraint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain_type: Option<DomainType>,
    /// HTTP methods that must match (case-insensitive, e.g. `"get"`, `"post"`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub request_methods: Vec<String>,
    /// HTTP methods excluded from matching.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub excluded_request_methods: Vec<String>,
}

fn default_priority() -> u32 {
    DEFAULT_RULE_PRIORITY
}

/// A standard Manifest v3 `declarativeNetRequest` rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnrRule {
    /// Positive rule ID unique within its ruleset/tier.
    pub id: u32,
    /// Rule priority (higher values take precedence; defaults to `1`).
    #[serde(default = "default_priority")]
    pub priority: u32,
    /// Action to perform when `condition` matches.
    pub action: RuleAction,
    /// Matching criteria.
    pub condition: RuleCondition,
}

impl DnrRule {
    /// Validates the rule syntax and semantics according to the Chrome DNR specification.
    pub fn validate(&self) -> Result<()> {
        if self.id == 0 {
            return Err(ExtensionError::InvalidRule(
                "rule id must be >= 1".into(),
            ));
        }
        if self.priority == 0 {
            return Err(ExtensionError::InvalidRule(format!(
                "rule {} priority must be >= 1",
                self.id
            )));
        }
        if self.condition.url_filter.is_some() && self.condition.regex_filter.is_some() {
            return Err(ExtensionError::InvalidRule(format!(
                "rule {} cannot specify both 'urlFilter' and 'regexFilter'",
                self.id
            )));
        }
        if !self.condition.resource_types.is_empty()
            && !self.condition.excluded_resource_types.is_empty()
        {
            return Err(ExtensionError::InvalidRule(format!(
                "rule {} cannot specify both 'resourceTypes' and 'excludedResourceTypes'",
                self.id
            )));
        }
        if !self.condition.request_methods.is_empty()
            && !self.condition.excluded_request_methods.is_empty()
        {
            return Err(ExtensionError::InvalidRule(format!(
                "rule {} cannot specify both 'requestMethods' and 'excludedRequestMethods'",
                self.id
            )));
        }

        // Validate filter regex compiles.
        let case_sensitive = self.condition.is_url_filter_case_sensitive.unwrap_or(false);
        if let Some(ref rf) = self.condition.regex_filter {
            compile_regex(rf, case_sensitive)?;
        }
        if let Some(ref uf) = self.condition.url_filter {
            compile_url_filter(uf, case_sensitive)?;
        }

        match self.action.action_type {
            RuleActionType::Redirect => {
                let Some(ref redirect) = self.action.redirect else {
                    return Err(ExtensionError::InvalidRule(format!(
                        "redirect rule {} must specify 'action.redirect'",
                        self.id
                    )));
                };
                let count = usize::from(redirect.url.is_some())
                    + usize::from(redirect.extension_path.is_some())
                    + usize::from(redirect.regex_substitution.is_some())
                    + usize::from(redirect.transform.is_some());
                if count != 1 {
                    return Err(ExtensionError::InvalidRule(format!(
                        "redirect rule {} must specify exactly one of 'url', 'extensionPath', 'regexSubstitution', or 'transform'",
                        self.id
                    )));
                }
                if let Some(ref url_str) = redirect.url {
                    Url::parse(url_str).map_err(|e| {
                        ExtensionError::InvalidRule(format!(
                            "redirect rule {} has invalid redirect.url '{url_str}': {e}",
                            self.id
                        ))
                    })?;
                }
                if redirect.regex_substitution.is_some() && self.condition.regex_filter.is_none() {
                    return Err(ExtensionError::InvalidRule(format!(
                        "redirect rule {} uses 'regexSubstitution' without 'condition.regexFilter'",
                        self.id
                    )));
                }
            }
            RuleActionType::ModifyHeaders => {
                if self.action.request_headers.is_empty() && self.action.response_headers.is_empty()
                {
                    return Err(ExtensionError::InvalidRule(format!(
                        "modifyHeaders rule {} must specify at least one 'requestHeaders' or 'responseHeaders' operation",
                        self.id
                    )));
                }
                for hdr in self
                    .action
                    .request_headers
                    .iter()
                    .chain(self.action.response_headers.iter())
                {
                    if hdr.header.trim().is_empty() {
                        return Err(ExtensionError::InvalidRule(format!(
                            "modifyHeaders rule {} has an empty header name",
                            self.id
                        )));
                    }
                    match hdr.operation {
                        HeaderOperation::Set | HeaderOperation::Append => {
                            if hdr.value.is_none() {
                                return Err(ExtensionError::InvalidRule(format!(
                                    "modifyHeaders rule {} header '{}' with set/append requires 'value'",
                                    self.id, hdr.header
                                )));
                            }
                        }
                        HeaderOperation::Remove => {}
                    }
                }
            }
            RuleActionType::Block
            | RuleActionType::Allow
            | RuleActionType::UpgradeScheme
            | RuleActionType::AllowAllRequests => {}
        }

        Ok(())
    }
}

/// Blocking response compatible with Manifest v2 `chrome.webRequest.onBeforeRequest` / `onBeforeSendHeaders`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum WebRequestBlockingResponse {
    /// Cancel/block the request (`{ cancel: true }`).
    Cancel,
    /// Redirect the request (`{ redirectUrl: "..." }`).
    Redirect {
        /// Target redirect URL.
        redirect_url: String,
    },
    /// Modify request or response headers.
    ModifyHeaders {
        /// Request header mutations.
        #[serde(default)]
        request_headers: Vec<ModifyHeaderInfo>,
        /// Response header mutations.
        #[serde(default)]
        response_headers: Vec<ModifyHeaderInfo>,
    },
}

/// Manifest v2 `webRequest` blocking/redirect rule registered in [`DnrEngine`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebRequestRule {
    /// Positive rule ID.
    pub id: u32,
    /// Rule priority (higher wins; defaults to `1`).
    #[serde(default = "default_priority")]
    pub priority: u32,
    /// Chrome Match Patterns (`urls` filter in `webRequest.RequestFilter`).
    pub urls: Vec<String>,
    /// Optional resource types (`types` filter in `webRequest.RequestFilter`).
    #[serde(default)]
    pub types: Vec<ResourceType>,
    /// Blocking response to execute when matched.
    pub action: WebRequestBlockingResponse,
}

impl WebRequestRule {
    /// Validates the MV2 `webRequest` rule.
    pub fn validate(&self) -> Result<()> {
        if self.id == 0 {
            return Err(ExtensionError::InvalidRule(
                "webRequest rule id must be >= 1".into(),
            ));
        }
        if self.urls.is_empty() {
            return Err(ExtensionError::InvalidRule(format!(
                "webRequest rule {} must specify at least one URL match pattern",
                self.id
            )));
        }
        for pat in &self.urls {
            MatchPattern::parse(pat)?;
        }
        if let WebRequestBlockingResponse::Redirect { ref redirect_url } = self.action {
            Url::parse(redirect_url).map_err(|e| {
                ExtensionError::InvalidRule(format!(
                    "webRequest rule {} has invalid redirect_url '{redirect_url}': {e}",
                    self.id
                ))
            })?;
        }
        Ok(())
    }
}

/// Context describing an outgoing/incoming network request evaluated by the engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestContext {
    /// Request target URL.
    pub url: Url,
    /// Optional initiator/document origin URL.
    pub initiator: Option<Url>,
    /// Resource type (script, image, main_frame, xmlhttprequest, etc.).
    pub resource_type: ResourceType,
    /// HTTP method (e.g. `"GET"`, `"POST"`).
    pub method: String,
    /// Optional tab ID associated with the request.
    pub tab_id: Option<u64>,
}

impl RequestContext {
    /// Creates a new `GET` request context for `url` and `resource_type`.
    pub fn new(url: Url, resource_type: ResourceType) -> Self {
        Self {
            url,
            initiator: None,
            resource_type,
            method: "GET".to_string(),
            tab_id: None,
        }
    }

    /// Sets the initiator URL.
    pub fn with_initiator(mut self, initiator: Url) -> Self {
        self.initiator = Some(initiator);
        self
    }

    /// Sets the HTTP method.
    pub fn with_method(mut self, method: impl Into<String>) -> Self {
        self.method = method.into();
        self
    }

    /// Sets the tab ID.
    pub fn with_tab_id(mut self, tab_id: u64) -> Self {
        self.tab_id = Some(tab_id);
        self
    }
}

/// Outcome of evaluating network rules against a [`RequestContext`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "camelCase")]
pub enum NetworkRuleOutcome {
    /// Allow the request unmodified (no rule matched, or an `allow` rule won).
    Allow,
    /// Block the request.
    Block,
    /// Redirect the request to the given URL.
    Redirect(Url),
    /// Upgrade the request scheme (`http` -> `https` or `ws` -> `wss`).
    UpgradeScheme(Url),
    /// Modify request and/or response HTTP headers.
    ModifyHeaders {
        /// Request header mutations in priority order.
        request_headers: Vec<ModifyHeaderInfo>,
        /// Response header mutations in priority order.
        response_headers: Vec<ModifyHeaderInfo>,
    },
}

/// Detailed match information used internally when combining outcomes across multiple extensions.
#[derive(Debug, Clone)]
pub(crate) struct DetailedRuleOutcome {
    pub priority: u32,
    pub tie_rank: u8,
    pub outcome: NetworkRuleOutcome,
}

#[derive(Debug, Clone)]
struct CompiledDnrRule {
    rule: DnrRule,
    compiled_filter: Option<Regex>,
}

impl CompiledDnrRule {
    fn compile(rule: DnrRule) -> Result<Self> {
        rule.validate()?;
        let case_sensitive = rule.condition.is_url_filter_case_sensitive.unwrap_or(false);
        let compiled_filter = if let Some(ref rf) = rule.condition.regex_filter {
            Some(compile_regex(rf, case_sensitive)?)
        } else if let Some(ref uf) = rule.condition.url_filter {
            Some(compile_url_filter(uf, case_sensitive)?)
        } else {
            None
        };
        Ok(Self {
            rule,
            compiled_filter,
        })
    }

    fn matches(&self, ctx: &RequestContext) -> bool {
        let cond = &self.rule.condition;

        // 1. Resource types
        if !cond.resource_types.is_empty() && !cond.resource_types.contains(&ctx.resource_type) {
            return false;
        }
        if !cond.excluded_resource_types.is_empty()
            && cond.excluded_resource_types.contains(&ctx.resource_type)
        {
            return false;
        }

        // 2. Request methods
        if !cond.request_methods.is_empty()
            && !cond
                .request_methods
                .iter()
                .any(|m| m.eq_ignore_ascii_case(&ctx.method))
        {
            return false;
        }
        if !cond.excluded_request_methods.is_empty()
            && cond
                .excluded_request_methods
                .iter()
                .any(|m| m.eq_ignore_ascii_case(&ctx.method))
        {
            return false;
        }

        // 3. Request domains
        if !matches_domain_filter(
            ctx.url.host_str(),
            &cond.request_domains,
            &cond.excluded_request_domains,
        ) {
            return false;
        }

        // 4. Initiator domains
        let initiator_host = ctx.initiator.as_ref().and_then(Url::host_str);
        if !matches_domain_filter(
            initiator_host,
            &cond.initiator_domains,
            &cond.excluded_initiator_domains,
        ) {
            return false;
        }

        // 5. Domain type (firstParty vs thirdParty)
        if let Some(expected_domain_type) = cond.domain_type {
            let actual = classify_domain_type(ctx.url.host_str(), initiator_host);
            if actual != expected_domain_type {
                return false;
            }
        }

        // 6. URL / Regex filter
        if let Some(ref regex) = self.compiled_filter
            && !regex.is_match(ctx.url.as_str())
        {
            return false;
        }

        true
    }
}

#[derive(Debug, Clone)]
struct CompiledWebRequestRule {
    rule: WebRequestRule,
    patterns: Vec<MatchPattern>,
}

impl CompiledWebRequestRule {
    fn compile(rule: WebRequestRule) -> Result<Self> {
        rule.validate()?;
        let patterns = rule
            .urls
            .iter()
            .map(|p| MatchPattern::parse(p))
            .collect::<Result<Vec<_>>>()?;
        Ok(Self { rule, patterns })
    }

    fn matches(&self, ctx: &RequestContext) -> bool {
        if !self.rule.types.is_empty() && !self.rule.types.contains(&ctx.resource_type) {
            return false;
        }
        self.patterns.iter().any(|p| p.matches(&ctx.url))
    }
}

#[derive(Debug, Clone)]
struct StaticRuleset {
    enabled: bool,
    rules: Vec<CompiledDnrRule>,
}

/// Per-extension (or standalone) Declarative Net Request & MV2 `webRequest` engine.
#[derive(Debug, Clone, Default)]
pub struct DnrEngine {
    static_rulesets: BTreeMap<String, StaticRuleset>,
    dynamic_rules: BTreeMap<u32, CompiledDnrRule>,
    session_rules: BTreeMap<u32, CompiledDnrRule>,
    web_request_rules: BTreeMap<u32, CompiledWebRequestRule>,
}

impl DnrEngine {
    /// Creates an empty [`DnrEngine`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Parses a JSON array of [`DnrRule`]s (such as a static `rules.json` file).
    pub fn parse_rules_json(json_str: &str) -> Result<Vec<DnrRule>> {
        let rules: Vec<DnrRule> = serde_json::from_str(json_str)?;
        for rule in &rules {
            rule.validate()?;
        }
        Ok(rules)
    }

    /// Registers a static ruleset from `manifest.json` (`declarative_net_request.rule_resources`).
    pub fn add_static_ruleset(
        &mut self,
        ruleset_id: impl Into<String>,
        enabled: bool,
        rules: Vec<DnrRule>,
    ) -> Result<()> {
        let mut seen = HashSet::new();
        let mut compiled = Vec::with_capacity(rules.len());
        for rule in rules {
            if !seen.insert(rule.id) {
                return Err(ExtensionError::InvalidRule(format!(
                    "duplicate static rule id {}",
                    rule.id
                )));
            }
            compiled.push(CompiledDnrRule::compile(rule)?);
        }
        self.static_rulesets.insert(
            ruleset_id.into(),
            StaticRuleset {
                enabled,
                rules: compiled,
            },
        );
        Ok(())
    }

    /// Enables or disables a registered static ruleset by ID.
    pub fn set_static_ruleset_enabled(&mut self, ruleset_id: &str, enabled: bool) -> Result<()> {
        let rs = self
            .static_rulesets
            .get_mut(ruleset_id)
            .ok_or_else(|| ExtensionError::InvalidRule(format!("unknown static ruleset '{ruleset_id}'")))?;
        rs.enabled = enabled;
        Ok(())
    }

    /// Returns the IDs of all currently enabled static rulesets.
    pub fn enabled_static_rulesets(&self) -> Vec<String> {
        self.static_rulesets
            .iter()
            .filter(|(_, rs)| rs.enabled)
            .map(|(id, _)| id.clone())
            .collect()
    }

    /// Atomically updates dynamic rules (removes `remove_rule_ids`, then validates & inserts `add_rules`).
    pub fn update_dynamic_rules(
        &mut self,
        remove_rule_ids: &[u32],
        add_rules: Vec<DnrRule>,
    ) -> Result<()> {
        update_rule_map(&mut self.dynamic_rules, remove_rule_ids, add_rules)
    }

    /// Returns dynamic rules, optionally filtered to `rule_ids`.
    pub fn get_dynamic_rules(&self, rule_ids: Option<&[u32]>) -> Vec<DnrRule> {
        filter_rule_map(&self.dynamic_rules, rule_ids)
    }

    /// Atomically updates memory-only session rules.
    pub fn update_session_rules(
        &mut self,
        remove_rule_ids: &[u32],
        add_rules: Vec<DnrRule>,
    ) -> Result<()> {
        update_rule_map(&mut self.session_rules, remove_rule_ids, add_rules)
    }

    /// Returns session rules, optionally filtered to `rule_ids`.
    pub fn get_session_rules(&self, rule_ids: Option<&[u32]>) -> Vec<DnrRule> {
        filter_rule_map(&self.session_rules, rule_ids)
    }

    /// Clears all session rules (e.g. on browser restart).
    pub fn clear_session_rules(&mut self) {
        self.session_rules.clear();
    }

    /// Registers or replaces Manifest v2 `webRequest` blocking/redirect rules.
    pub fn add_web_request_rules(&mut self, rules: Vec<WebRequestRule>) -> Result<()> {
        let mut compiled = Vec::with_capacity(rules.len());
        for rule in rules {
            compiled.push(CompiledWebRequestRule::compile(rule)?);
        }
        for c in compiled {
            self.web_request_rules.insert(c.rule.id, c);
        }
        Ok(())
    }

    /// Removes MV2 `webRequest` rules by ID.
    pub fn remove_web_request_rules(&mut self, rule_ids: &[u32]) {
        for id in rule_ids {
            self.web_request_rules.remove(id);
        }
    }

    /// Returns all registered MV2 `webRequest` rules.
    pub fn get_web_request_rules(&self) -> Vec<WebRequestRule> {
        self.web_request_rules
            .values()
            .map(|c| c.rule.clone())
            .collect()
    }

    /// Evaluates all enabled static, dynamic, session, and MV2 `webRequest` rules against `ctx`.
    pub fn evaluate_request(&self, ctx: &RequestContext) -> NetworkRuleOutcome {
        self.evaluate_request_for_extension(ctx, None, "chrome-extension")
            .outcome
    }

    /// Evaluates rules with optional extension context (needed for `redirect.extensionPath`).
    pub(crate) fn evaluate_request_for_extension(
        &self,
        ctx: &RequestContext,
        extension_id: Option<&str>,
        extension_scheme: &str,
    ) -> DetailedRuleOutcome {
        // Collect all matching candidate actions with (priority, tie_rank, action_result).
        enum Candidate {
            Allow,
            Block,
            Redirect(Url),
            UpgradeScheme(Url),
        }

        let mut best_decisive: Option<(u32, u8, Candidate)> = None;
        let mut header_mods: Vec<(u32, Vec<ModifyHeaderInfo>, Vec<ModifyHeaderInfo>)> = Vec::new();

        let all_dnr_rules = self
            .static_rulesets
            .values()
            .filter(|rs| rs.enabled)
            .flat_map(|rs| rs.rules.iter())
            .chain(self.dynamic_rules.values())
            .chain(self.session_rules.values());

        for compiled in all_dnr_rules {
            if !compiled.matches(ctx) {
                continue;
            }
            let rule = &compiled.rule;
            let prio = rule.priority;
            let rank = rule.action.action_type.tie_break_rank();

            let candidate = match rule.action.action_type {
                RuleActionType::Allow | RuleActionType::AllowAllRequests => Candidate::Allow,
                RuleActionType::Block => Candidate::Block,
                RuleActionType::UpgradeScheme => {
                    let Some(upgraded) = upgrade_url_scheme(&ctx.url) else {
                        // Skip upgradeScheme if already https/wss or non-upgradeable.
                        continue;
                    };
                    Candidate::UpgradeScheme(upgraded)
                }
                RuleActionType::Redirect => {
                    let Some(ref spec) = rule.action.redirect else {
                        continue;
                    };
                    let Ok(target) = resolve_redirect(
                        spec,
                        &ctx.url,
                        compiled.compiled_filter.as_ref(),
                        extension_id,
                        extension_scheme,
                    ) else {
                        continue;
                    };
                    if target == ctx.url {
                        continue;
                    }
                    Candidate::Redirect(target)
                }
                RuleActionType::ModifyHeaders => {
                    header_mods.push((
                        prio,
                        rule.action.request_headers.clone(),
                        rule.action.response_headers.clone(),
                    ));
                    continue;
                }
            };

            let should_replace = match &best_decisive {
                None => true,
                Some((best_p, best_r, _)) => (prio, rank) > (*best_p, *best_r),
            };
            if should_replace {
                best_decisive = Some((prio, rank, candidate));
            }
        }

        // Also evaluate MV2 webRequest rules.
        for compiled in self.web_request_rules.values() {
            if !compiled.matches(ctx) {
                continue;
            }
            let prio = compiled.rule.priority;
            match &compiled.rule.action {
                WebRequestBlockingResponse::Cancel => {
                    let rank = RuleActionType::Block.tie_break_rank();
                    let should_replace = match &best_decisive {
                        None => true,
                        Some((best_p, best_r, _)) => (prio, rank) > (*best_p, *best_r),
                    };
                    if should_replace {
                        best_decisive = Some((prio, rank, Candidate::Block));
                    }
                }
                WebRequestBlockingResponse::Redirect { redirect_url } => {
                    let Ok(target) = Url::parse(redirect_url) else {
                        continue;
                    };
                    if target == ctx.url {
                        continue;
                    }
                    let rank = RuleActionType::Redirect.tie_break_rank();
                    let should_replace = match &best_decisive {
                        None => true,
                        Some((best_p, best_r, _)) => (prio, rank) > (*best_p, *best_r),
                    };
                    if should_replace {
                        best_decisive = Some((prio, rank, Candidate::Redirect(target)));
                    }
                }
                WebRequestBlockingResponse::ModifyHeaders {
                    request_headers,
                    response_headers,
                } => {
                    header_mods.push((prio, request_headers.clone(), response_headers.clone()));
                }
            }
        }

        // Check if an Allow rule suppresses lower-or-equal-priority header mods.
        if let Some((prio, rank, candidate)) = best_decisive {
            match candidate {
                Candidate::Allow => {
                    // Only header_mods strictly higher priority than the Allow rule survive.
                    header_mods.retain(|(hp, _, _)| *hp > prio);
                    if header_mods.is_empty() {
                        return DetailedRuleOutcome {
                            priority: prio,
                            tie_rank: rank,
                            outcome: NetworkRuleOutcome::Allow,
                        };
                    }
                }
                Candidate::Block => {
                    return DetailedRuleOutcome {
                        priority: prio,
                        tie_rank: rank,
                        outcome: NetworkRuleOutcome::Block,
                    };
                }
                Candidate::UpgradeScheme(url) => {
                    return DetailedRuleOutcome {
                        priority: prio,
                        tie_rank: rank,
                        outcome: NetworkRuleOutcome::UpgradeScheme(url),
                    };
                }
                Candidate::Redirect(url) => {
                    return DetailedRuleOutcome {
                        priority: prio,
                        tie_rank: rank,
                        outcome: NetworkRuleOutcome::Redirect(url),
                    };
                }
            }
        }

        if !header_mods.is_empty() {
            // Sort highest priority first (stable for equal priorities).
            header_mods.sort_by_key(|a| std::cmp::Reverse(a.0));
            let top_prio = header_mods[0].0;
            let mut request_headers = Vec::new();
            let mut response_headers = Vec::new();
            for (_, req_h, resp_h) in header_mods {
                request_headers.extend(req_h);
                response_headers.extend(resp_h);
            }
            return DetailedRuleOutcome {
                priority: top_prio,
                tie_rank: RuleActionType::ModifyHeaders.tie_break_rank(),
                outcome: NetworkRuleOutcome::ModifyHeaders {
                    request_headers,
                    response_headers,
                },
            };
        }

        DetailedRuleOutcome {
            priority: 0,
            tie_rank: 0,
            outcome: NetworkRuleOutcome::Allow,
        }
    }
}

/// Applies DNR [`ModifyHeaderInfo`] operations to an [`http::HeaderMap`].
///
/// Operations are applied in order; invalid header names/values are safely skipped with an error.
pub fn apply_header_modifications(
    headers: &mut HeaderMap,
    modifications: &[ModifyHeaderInfo],
) -> Result<()> {
    for info in modifications {
        let name = HeaderName::from_bytes(info.header.trim().as_bytes()).map_err(|e| {
            ExtensionError::InvalidRule(format!("invalid HTTP header name '{}': {e}", info.header))
        })?;

        match info.operation {
            HeaderOperation::Remove => {
                headers.remove(&name);
            }
            HeaderOperation::Set => {
                let val_str = info.value.as_deref().unwrap_or_default();
                let value = HeaderValue::from_str(val_str).map_err(|e| {
                    ExtensionError::InvalidRule(format!(
                        "invalid HTTP header value for '{}': {e}",
                        info.header
                    ))
                })?;
                headers.insert(name, value);
            }
            HeaderOperation::Append => {
                let val_str = info.value.as_deref().unwrap_or_default();
                let value = HeaderValue::from_str(val_str).map_err(|e| {
                    ExtensionError::InvalidRule(format!(
                        "invalid HTTP header value for '{}': {e}",
                        info.header
                    ))
                })?;
                headers.append(name, value);
            }
        }
    }
    Ok(())
}

fn update_rule_map(
    map: &mut BTreeMap<u32, CompiledDnrRule>,
    remove_rule_ids: &[u32],
    add_rules: Vec<DnrRule>,
) -> Result<()> {
    // Validate & compile all new rules before mutating state (atomic update).
    let remove_set: HashSet<u32> = remove_rule_ids.iter().copied().collect();
    let mut new_ids = HashSet::new();
    let mut compiled = Vec::with_capacity(add_rules.len());
    for rule in add_rules {
        if !new_ids.insert(rule.id) {
            return Err(ExtensionError::InvalidRule(format!(
                "duplicate rule id {} in addRules",
                rule.id
            )));
        }
        if map.contains_key(&rule.id) && !remove_set.contains(&rule.id) {
            return Err(ExtensionError::InvalidRule(format!(
                "rule id {} already exists (include it in removeRuleIds to replace)",
                rule.id
            )));
        }
        compiled.push(CompiledDnrRule::compile(rule)?);
    }

    for id in remove_rule_ids {
        map.remove(id);
    }
    for c in compiled {
        map.insert(c.rule.id, c);
    }
    Ok(())
}

fn filter_rule_map(
    map: &BTreeMap<u32, CompiledDnrRule>,
    rule_ids: Option<&[u32]>,
) -> Vec<DnrRule> {
    match rule_ids {
        Some(ids) => {
            let set: HashSet<u32> = ids.iter().copied().collect();
            map.values()
                .filter(|c| set.contains(&c.rule.id))
                .map(|c| c.rule.clone())
                .collect()
        }
        None => map.values().map(|c| c.rule.clone()).collect(),
    }
}

fn compile_regex(pattern: &str, case_sensitive: bool) -> Result<Regex> {
    let regex = RegexBuilder::new(pattern)
        .case_insensitive(!case_sensitive)
        .build()?;
    Ok(regex)
}

/// Compiles a Chrome DNR `urlFilter` expression into a [`Regex`].
///
/// Supports:
/// - `||` domain-name anchor (matches `scheme://` followed by optional subdomains)
/// - Leading `|` (start of URL) and trailing `|` (end of URL)
/// - `^` separator (any char except `[a-zA-Z0-9_.\-%]` or end of string)
/// - `*` wildcard (zero or more arbitrary characters)
fn compile_url_filter(filter: &str, case_sensitive: bool) -> Result<Regex> {
    if filter.is_empty() || filter == "*" {
        return compile_regex(".*", case_sensitive);
    }

    let mut regex_str = String::with_capacity(filter.len() * 2);
    let mut rest = filter;

    if let Some(after_domain_anchor) = rest.strip_prefix("||") {
        // Matches scheme://[userinfo@][subdomains.]<domain>
        regex_str.push_str(r"^[a-zA-Z][a-zA-Z0-9+.-]*://(?:[^/@]*@)?(?:[^/?#]*\.)?");
        rest = after_domain_anchor;
    } else if let Some(after_start_anchor) = rest.strip_prefix('|') {
        regex_str.push('^');
        rest = after_start_anchor;
    }

    let end_anchored = if let Some(without_end) = rest.strip_suffix('|') {
        rest = without_end;
        true
    } else {
        false
    };

    for ch in rest.chars() {
        match ch {
            '*' => regex_str.push_str(".*"),
            '^' => regex_str.push_str(r"(?:[^a-zA-Z0-9_.\-%]|$)"),
            other => {
                let mut buf = [0u8; 4];
                let s = other.encode_utf8(&mut buf);
                regex_str.push_str(&regex::escape(s));
            }
        }
    }

    if end_anchored {
        regex_str.push('$');
    }

    compile_regex(&regex_str, case_sensitive)
}

/// Matches `host` against DNR include/exclude domain lists using longest-suffix precedence.
fn matches_domain_filter(
    host: Option<&str>,
    included: &[String],
    excluded: &[String],
) -> bool {
    if included.is_empty() && excluded.is_empty() {
        return true;
    }
    let Some(raw_host) = host else {
        // No host (e.g. missing initiator): matches only if no included domains were required.
        return included.is_empty();
    };
    let normalized = raw_host.trim_end_matches('.').to_ascii_lowercase();

    let longest_inc = longest_matching_domain_len(&normalized, included);
    let longest_exc = longest_matching_domain_len(&normalized, excluded);

    if !included.is_empty() && longest_inc.is_none() {
        return false;
    }

    match (longest_inc, longest_exc) {
        (Some(inc_len), Some(exc_len)) => inc_len > exc_len,
        (_, Some(_)) => false,
        (Some(_), None) => true,
        (None, None) => included.is_empty(),
    }
}

fn longest_matching_domain_len(host_lower: &str, domains: &[String]) -> Option<usize> {
    domains
        .iter()
        .filter_map(|d| {
            let pat = d.trim().trim_end_matches('.').to_ascii_lowercase();
            if pat.is_empty() {
                return None;
            }
            if domain_matches(host_lower, &pat) {
                Some(pat.len())
            } else {
                None
            }
        })
        .max()
}

fn domain_matches(host_lower: &str, domain_lower: &str) -> bool {
    if host_lower == domain_lower {
        return true;
    }
    host_lower
        .strip_suffix(domain_lower)
        .is_some_and(|prefix| prefix.ends_with('.'))
}

fn classify_domain_type(request_host: Option<&str>, initiator_host: Option<&str>) -> DomainType {
    let (Some(req), Some(init)) = (request_host, initiator_host) else {
        return DomainType::FirstParty;
    };
    let req_base = registrable_base(req);
    let init_base = registrable_base(init);
    if req_base.eq_ignore_ascii_case(init_base) {
        DomainType::FirstParty
    } else {
        DomainType::ThirdParty
    }
}

/// Simple eTLD+1 approximation (last two DNS labels, or exact host for localhost/IPs).
fn registrable_base(host: &str) -> &str {
    let trimmed = host.trim_end_matches('.');
    if trimmed.parse::<std::net::IpAddr>().is_ok() {
        return trimmed;
    }
    let mut dot_indices = trimmed.rmatch_indices('.');
    let _last = dot_indices.next();
    if let Some((second_last, _)) = dot_indices.next() {
        &trimmed[second_last + 1..]
    } else {
        trimmed
    }
}

fn upgrade_url_scheme(url: &Url) -> Option<Url> {
    let new_scheme = match url.scheme() {
        "http" => "https",
        "ws" => "wss",
        _ => return None,
    };
    let mut upgraded = url.clone();
    upgraded.set_scheme(new_scheme).ok()?;
    Some(upgraded)
}

fn resolve_redirect(
    spec: &RedirectSpec,
    original: &Url,
    regex: Option<&Regex>,
    extension_id: Option<&str>,
    extension_scheme: &str,
) -> Result<Url> {
    if let Some(ref url_str) = spec.url {
        return Ok(Url::parse(url_str)?);
    }

    if let Some(ref ext_path) = spec.extension_path {
        let ext_id = extension_id.ok_or_else(|| {
            ExtensionError::InvalidRule(
                "redirect.extensionPath requires an extension context".into(),
            )
        })?;
        let trimmed = ext_path.trim_start_matches('/');
        let built = format!("{extension_scheme}://{ext_id}/{trimmed}");
        return Ok(Url::parse(&built)?);
    }

    if let Some(ref subst) = spec.regex_substitution {
        let re = regex.ok_or_else(|| {
            ExtensionError::InvalidRule(
                "redirect.regexSubstitution requires condition.regexFilter".into(),
            )
        })?;
        let replaced = re.replace(original.as_str(), |caps: &Captures<'_>| {
            expand_chrome_substitution(subst, caps)
        });
        return Ok(Url::parse(&replaced)?);
    }

    if let Some(ref transform) = spec.transform {
        return transform.apply(original);
    }

    Err(ExtensionError::InvalidRule(
        "redirect specification is empty".into(),
    ))
}

/// Expands Chrome DNR `regexSubstitution` backreferences (`\0`..`\9` and `\\`).
fn expand_chrome_substitution(template: &str, caps: &Captures<'_>) -> String {
    let mut out = String::with_capacity(template.len());
    let mut chars = template.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.peek().copied() {
                Some('\\') => {
                    chars.next();
                    out.push('\\');
                }
                Some(d) if d.is_ascii_digit() => {
                    chars.next();
                    let idx = (d as u8 - b'0') as usize;
                    if let Some(m) = caps.get(idx) {
                        out.push_str(m.as_str());
                    }
                }
                _ => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}
