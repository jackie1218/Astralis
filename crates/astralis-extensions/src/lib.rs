//! Astralis WebExtension Engine supporting both **Manifest v2** and **Manifest v3**.
//!
//! # Architecture
//! - [`manifest`]: Strict Manifest v2 & v3 parser and validator with automatic normalization
//!   of permissions, actions, background workers/scripts, CSP, and web-accessible resources.
//! - [`match_pattern`]: Chrome / WebExtension Match Pattern (`<all_urls>`, `scheme://host/path`)
//!   and Chrome glob (`*`, `?`) matching engine.
//! - [`dnr`]: Manifest v3 `declarativeNetRequest` engine (static, dynamic, and session rules)
//!   plus Manifest v2 `webRequest` blocking/redirect rule compatibility.
//! - [`loader`]: Unpacked directory, `.zip`/`.xpi`, and `.crx` (CRX2 & CRX3) package loader
//!   with SHA-256 `a`–`p` Chrome-style extension ID derivation and path-traversal protection.
//! - [`shim`]: JavaScript `chrome.*` and `browser.*` API shim supporting MV2 callbacks and
//!   MV3/WebExtension Promises.
//! - [`runtime`]: [`ExtensionRegistry`] managing extension lifecycle, incognito isolation,
//!   `web_accessible_resources` origin checks, content-script injection, network request
//!   evaluation, and permission-checked API dispatch.

pub mod dnr;
pub mod error;
pub mod loader;
pub mod manifest;
pub mod match_pattern;
pub mod runtime;
pub mod shim;

pub use dnr::{
    DEFAULT_RULE_PRIORITY, DnrEngine, DnrRule, DomainType, HeaderOperation, ModifyHeaderInfo,
    NetworkRuleOutcome, QueryKeyValue, QueryTransform, RedirectSpec, RequestContext, ResourceType,
    RuleAction, RuleActionType, RuleCondition, UrlTransform, WebRequestBlockingResponse,
    WebRequestRule, apply_header_modifications,
};
pub use error::{ExtensionError, Result};
pub use loader::{
    CRX_MAGIC, CrxHeaderInfo, ExtensionSource, LoadedExtensionPackage, MAX_PACKAGE_FILES,
    MAX_PACKAGE_UNCOMPRESSED_BYTES, build_crx2, build_crx3, derive_extension_id,
    extension_id_from_16_bytes, is_valid_extension_id, load_crx_bytes, load_crx_file,
    load_from_path, load_unpacked_dir, load_zip_bytes, load_zip_file, parse_crx_header,
};
pub use manifest::{
    ActionKind, ActionSpec, BackgroundSpec, CommandSpec, CommandSuggestedKey,
    ContentScriptSpec, ContentSecurityPolicy, DEFAULT_MV2_CSP, DEFAULT_MV3_CSP,
    DeclarativeNetRequestManifest, ExecutionWorld, ExtensionManifest, IncognitoMode,
    ManifestVersion, OptionsUiSpec, RuleResourceSpec, RunAt, ServiceWorkerType,
    WebAccessibleResourceEntry, WebAccessibleResources,
};
pub use match_pattern::{
    GlobPattern, HostMatcher, MatchPattern, SchemeMatcher, glob_match, is_match_pattern_syntax,
    matches_content_script, normalize_extension_path, normalize_resource_request_path,
    wildcard_star_match,
};
pub use runtime::{
    ActionState, Alarm, CallbackStorageBackend, ContentInjection, DEFAULT_BADGE_COLOR,
    ExtensionHostDelegate, ExtensionRegistry, ExtensionResource, ExtensionStorageBackend,
    FileStorageBackend, InstalledExtensionSummary, MemoryStorageBackend, NoopHostDelegate,
    StorageArea, TabCreateProperties, TabInfo, TabQuery, TabUpdateProperties,
};
pub use shim::{
    ASTRALIS_EXTENSION_SCHEME, DEFAULT_EXTENSION_SCHEME, build_content_script_bundle,
    generate_api_factory, generate_extension_page_shim,
};
