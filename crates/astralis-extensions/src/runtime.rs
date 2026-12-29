//! Extension registry, lifecycle management, incognito isolation, resource resolution,
//! content-script injection, network rule aggregation, and WebExtension API dispatcher.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use time::OffsetDateTime;
use url::Url;
use uuid::Uuid;

use crate::dnr::{
    DnrEngine, DnrRule, ModifyHeaderInfo, NetworkRuleOutcome, RequestContext, WebRequestRule,
};
use crate::error::{ExtensionError, Result};
use crate::loader::{
    ExtensionSource, LoadedExtensionPackage, load_crx_bytes, load_crx_file, load_from_path,
    load_unpacked_dir, load_zip_bytes, load_zip_file,
};
use crate::manifest::{
    ExecutionWorld, ExtensionManifest, IncognitoMode, ManifestVersion, RunAt,
};
use crate::match_pattern::{
    MatchPattern, matches_content_script, normalize_resource_request_path,
};
use crate::shim::{
    ASTRALIS_EXTENSION_SCHEME, DEFAULT_EXTENSION_SCHEME, build_content_script_bundle,
    generate_extension_page_shim,
};

/// Default Chrome-style blue badge background color (`#4688F1FF`).
pub const DEFAULT_BADGE_COLOR: [u8; 4] = [0x46, 0x88, 0xF1, 0xFF];

/// Browser tab metadata exposed to extensions via `chrome.tabs.*`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TabInfo {
    /// Unique tab identifier.
    pub id: u64,
    /// Owning browser window identifier.
    pub window_id: u64,
    /// Zero-based index within the window's tab strip.
    pub index: usize,
    /// Current tab URL (if loaded).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Current document title.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Whether this tab is currently active in its window.
    pub active: bool,
    /// Whether this tab is pinned.
    pub pinned: bool,
    /// Whether this tab belongs to an incognito / private window.
    pub incognito: bool,
    /// Load status (`"loading"` or `"complete"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
}

/// Query filter passed to `chrome.tabs.query`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TabQuery {
    /// Filter by active state.
    #[serde(default)]
    pub active: Option<bool>,
    /// Filter to the currently focused window.
    #[serde(default)]
    pub current_window: Option<bool>,
    /// Match pattern(s) tested against each tab's URL.
    #[serde(default, deserialize_with = "deserialize_string_or_vec")]
    pub url: Option<Vec<String>>,
    /// Filter by exact or glob title.
    #[serde(default)]
    pub title: Option<String>,
    /// Filter by pinned state.
    #[serde(default)]
    pub pinned: Option<bool>,
    /// Filter by incognito state.
    #[serde(default)]
    pub incognito: Option<bool>,
    /// Filter by load status (`"loading"` or `"complete"`).
    #[serde(default)]
    pub status: Option<String>,
    /// Filter by window ID.
    #[serde(default)]
    pub window_id: Option<u64>,
}

fn deserialize_string_or_vec<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<Vec<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let opt = Option::<Value>::deserialize(deserializer)?;
    match opt {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(vec![s])),
        Some(Value::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for v in arr {
                let s = v.as_str().ok_or_else(|| {
                    serde::de::Error::custom("tab query url array must contain strings")
                })?;
                out.push(s.to_string());
            }
            Ok(Some(out))
        }
        Some(_) => Err(serde::de::Error::custom(
            "tab query url must be a string or array of strings",
        )),
    }
}

/// Properties passed to `chrome.tabs.create`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TabCreateProperties {
    /// Target URL to navigate to.
    #[serde(default)]
    pub url: Option<String>,
    /// Whether the new tab should become active.
    #[serde(default)]
    pub active: Option<bool>,
    /// Whether the new tab should be pinned.
    #[serde(default)]
    pub pinned: Option<bool>,
    /// Desired tab index.
    #[serde(default)]
    pub index: Option<usize>,
    /// Target window ID.
    #[serde(default)]
    pub window_id: Option<u64>,
    /// Whether to create the tab in an incognito window.
    #[serde(default)]
    pub incognito: Option<bool>,
}

/// Properties passed to `chrome.tabs.update`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TabUpdateProperties {
    /// New URL to load in the tab.
    #[serde(default)]
    pub url: Option<String>,
    /// Activate or deactivate the tab.
    #[serde(default)]
    pub active: Option<bool>,
    /// Pin or unpin the tab.
    #[serde(default)]
    pub pinned: Option<bool>,
}

/// Embedder delegate trait allowing `astralis-browser` to wire live Servo tabs and UI events
/// directly into [`ExtensionRegistry`].
pub trait ExtensionHostDelegate: Send + Sync {
    /// Returns tabs matching `query`.
    fn query_tabs(&self, _query: &TabQuery) -> Result<Vec<TabInfo>> {
        Ok(Vec::new())
    }

    /// Returns a single tab by ID, or `None` if it does not exist.
    fn get_tab(&self, _tab_id: u64) -> Result<Option<TabInfo>> {
        Ok(None)
    }

    /// Opens a new browser tab with the requested properties.
    fn create_tab(&self, _props: TabCreateProperties) -> Result<TabInfo> {
        Err(ExtensionError::ApiError(
            "tabs.create is not supported by the active host delegate".into(),
        ))
    }

    /// Updates an existing tab (or the active tab when `tab_id` is `None`).
    fn update_tab(&self, _tab_id: Option<u64>, _props: TabUpdateProperties) -> Result<TabInfo> {
        Err(ExtensionError::ApiError(
            "tabs.update is not supported by the active host delegate".into(),
        ))
    }

    /// Closes the specified tab IDs.
    fn remove_tabs(&self, _tab_ids: &[u64]) -> Result<()> {
        Err(ExtensionError::ApiError(
            "tabs.remove is not supported by the active host delegate".into(),
        ))
    }

    /// Handles `chrome.runtime.sendMessage` dispatched by an extension.
    fn on_runtime_message(
        &self,
        _from_extension_id: &str,
        _target_extension_id: Option<&str>,
        _message: Value,
    ) -> Result<Value> {
        Ok(Value::Null)
    }

    /// Called whenever an extension updates its toolbar action title or badge.
    fn on_action_updated(&self, _extension_id: &str, _tab_id: Option<u64>, _state: &ActionState) {}
}

/// Default no-op host delegate used when no live browser tab host is attached.
#[derive(Debug, Default)]
pub struct NoopHostDelegate;

impl ExtensionHostDelegate for NoopHostDelegate {}

/// Isolated storage areas exposed by `chrome.storage.*`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StorageArea {
    /// Persistent local storage (`chrome.storage.local`).
    Local,
    /// Persistent sync storage (`chrome.storage.sync`).
    Sync,
    /// Ephemeral in-memory session storage (`chrome.storage.session`).
    Session,
}

impl StorageArea {
    /// Returns the lowercase area name (`"local"`, `"sync"`, or `"session"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Sync => "sync",
            Self::Session => "session",
        }
    }
}

/// Persistence backend for per-extension storage (`storage.local` and `storage.sync`).
///
/// `astralis-browser` can plug in an encrypted backend (e.g. via [`CallbackStorageBackend`]
/// backed by `astralis-storage`'s `EncryptedKvStore`) without creating circular dependencies.
pub trait ExtensionStorageBackend: Send + Sync {
    /// Loads persisted key-value pairs for `(extension_id, area)`.
    fn load(&self, extension_id: &str, area: StorageArea) -> Result<BTreeMap<String, Value>>;

    /// Persists key-value pairs for `(extension_id, area)`.
    fn save(
        &self,
        extension_id: &str,
        area: StorageArea,
        data: &BTreeMap<String, Value>,
    ) -> Result<()>;

    /// Deletes all persisted storage for an uninstalled extension.
    fn delete_extension(&self, extension_id: &str) -> Result<()>;
}

/// Default pure in-memory storage backend (no disk writes).
#[derive(Debug, Default)]
pub struct MemoryStorageBackend;

impl ExtensionStorageBackend for MemoryStorageBackend {
    fn load(&self, _extension_id: &str, _area: StorageArea) -> Result<BTreeMap<String, Value>> {
        Ok(BTreeMap::new())
    }

    fn save(
        &self,
        _extension_id: &str,
        _area: StorageArea,
        _data: &BTreeMap<String, Value>,
    ) -> Result<()> {
        Ok(())
    }

    fn delete_extension(&self, _extension_id: &str) -> Result<()> {
        Ok(())
    }
}

/// Directory-backed JSON storage backend using atomic temp-file + rename writes.
///
/// Persists `local` and `sync` areas under `<root_dir>/<extension_id>/<area>.json`;
/// `session` storage is never written to disk.
#[derive(Debug, Clone)]
pub struct FileStorageBackend {
    root_dir: PathBuf,
}

impl FileStorageBackend {
    /// Creates a new file-backed storage backend rooted at `root_dir`.
    pub fn new(root_dir: impl Into<PathBuf>) -> Self {
        Self {
            root_dir: root_dir.into(),
        }
    }

    fn area_path(&self, extension_id: &str, area: StorageArea) -> PathBuf {
        self.root_dir
            .join(extension_id)
            .join(format!("{}.json", area.as_str()))
    }
}

impl ExtensionStorageBackend for FileStorageBackend {
    fn load(&self, extension_id: &str, area: StorageArea) -> Result<BTreeMap<String, Value>> {
        if area == StorageArea::Session {
            return Ok(BTreeMap::new());
        }
        let path = self.area_path(extension_id, area);
        if !path.exists() {
            return Ok(BTreeMap::new());
        }
        let bytes = fs::read(&path)?;
        let map: BTreeMap<String, Value> = serde_json::from_slice(&bytes)?;
        Ok(map)
    }

    fn save(
        &self,
        extension_id: &str,
        area: StorageArea,
        data: &BTreeMap<String, Value>,
    ) -> Result<()> {
        if area == StorageArea::Session {
            return Ok(());
        }
        let path = self.area_path(extension_id, area);
        let dir = path
            .parent()
            .ok_or_else(|| ExtensionError::StorageError("invalid storage path".into()))?;
        fs::create_dir_all(dir)?;

        let json_bytes = serde_json::to_vec_pretty(data)?;
        let tmp_path = dir.join(format!(".{}.{}.tmp", area.as_str(), Uuid::new_v4()));
        fs::write(&tmp_path, json_bytes)?;
        fs::rename(&tmp_path, &path)?;
        Ok(())
    }

    fn delete_extension(&self, extension_id: &str) -> Result<()> {
        let dir = self.root_dir.join(extension_id);
        if dir.exists() {
            fs::remove_dir_all(dir)?;
        }
        Ok(())
    }
}

type LoadStorageFn =
    dyn Fn(&str, StorageArea) -> Result<BTreeMap<String, Value>> + Send + Sync + 'static;
type SaveStorageFn =
    dyn Fn(&str, StorageArea, &BTreeMap<String, Value>) -> Result<()> + Send + Sync + 'static;
type DeleteStorageFn = dyn Fn(&str) -> Result<()> + Send + Sync + 'static;

/// Callback-based storage backend enabling custom encrypted persistence (e.g. `astralis-storage`).
pub struct CallbackStorageBackend {
    load_fn: Box<LoadStorageFn>,
    save_fn: Box<SaveStorageFn>,
    delete_fn: Box<DeleteStorageFn>,
}

impl CallbackStorageBackend {
    /// Creates a new [`CallbackStorageBackend`] from custom load/save/delete closures.
    pub fn new<L, S, D>(load_fn: L, save_fn: S, delete_fn: D) -> Self
    where
        L: Fn(&str, StorageArea) -> Result<BTreeMap<String, Value>> + Send + Sync + 'static,
        S: Fn(&str, StorageArea, &BTreeMap<String, Value>) -> Result<()> + Send + Sync + 'static,
        D: Fn(&str) -> Result<()> + Send + Sync + 'static,
    {
        Self {
            load_fn: Box::new(load_fn),
            save_fn: Box::new(save_fn),
            delete_fn: Box::new(delete_fn),
        }
    }
}

impl ExtensionStorageBackend for CallbackStorageBackend {
    fn load(&self, extension_id: &str, area: StorageArea) -> Result<BTreeMap<String, Value>> {
        (self.load_fn)(extension_id, area)
    }

    fn save(
        &self,
        extension_id: &str,
        area: StorageArea,
        data: &BTreeMap<String, Value>,
    ) -> Result<()> {
        (self.save_fn)(extension_id, area, data)
    }

    fn delete_extension(&self, extension_id: &str) -> Result<()> {
        (self.delete_fn)(extension_id)
    }
}

/// Current toolbar action state for an extension (or a specific tab override).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActionState {
    /// Action tooltip title.
    pub title: String,
    /// Action badge text (e.g. `"3"`, `"ON"`).
    pub badge_text: String,
    /// RGBA badge background color.
    pub badge_background_color: [u8; 4],
}

#[derive(Debug, Clone, Default)]
struct TabActionOverride {
    title: Option<String>,
    badge_text: Option<String>,
    badge_background_color: Option<[u8; 4]>,
}

/// Scheduled alarm registered via `chrome.alarms.create`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Alarm {
    /// Alarm name (empty string `""` by default).
    pub name: String,
    /// Scheduled firing timestamp in milliseconds since Unix epoch.
    pub scheduled_time: f64,
    /// Optional repeat interval in minutes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub period_in_minutes: Option<f64>,
}

/// Resolved extension resource returned by [`ExtensionRegistry::resolve_extension_resource`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionResource {
    /// Owning extension ID.
    pub extension_id: String,
    /// Normalized relative path inside the extension package.
    pub path: String,
    /// Raw file bytes.
    pub bytes: Vec<u8>,
    /// MIME type suitable for HTTP `Content-Type`.
    pub mime_type: String,
    /// Extension `Content-Security-Policy` header value.
    pub csp: String,
}

/// Ordered content script & stylesheet injection bundle for a specific page URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContentInjection {
    /// Owning extension ID.
    pub extension_id: String,
    /// Extension display name.
    pub extension_name: String,
    /// Manifest version (`V2` or `V3`).
    pub manifest_version: ManifestVersion,
    /// Document lifecycle stage (`document_start`, `document_end`, `document_idle`).
    pub run_at: RunAt,
    /// Execution world (`ISOLATED` or `MAIN`).
    pub world: ExecutionWorld,
    /// Whether this injection also applies to subframes.
    pub all_frames: bool,
    /// CSS stylesheet contents to inject.
    pub css: Vec<String>,
    /// Complete runnable JS bundle (including `chrome`/`browser` shim in `ISOLATED` world).
    pub js: String,
    /// Relative JS file paths included in `js`.
    pub script_files: Vec<String>,
    /// Relative CSS file paths included in `css`.
    pub css_files: Vec<String>,
}

/// Public summary metadata for an installed extension returned by [`ExtensionRegistry::list_extensions`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstalledExtensionSummary {
    /// 32-character Chrome-style extension ID.
    pub id: String,
    /// Display name.
    pub name: String,
    /// Version string.
    pub version: String,
    /// Optional description.
    pub description: Option<String>,
    /// Manifest version (`2` or `3`).
    pub manifest_version: ManifestVersion,
    /// Whether the extension is currently enabled.
    pub enabled: bool,
    /// Whether the user has opted this extension into incognito mode (defaults to `false`).
    pub allow_in_incognito: bool,
    /// Manifest-declared incognito compatibility mode.
    pub incognito_mode: IncognitoMode,
    /// Package origin metadata.
    pub source: ExtensionSource,
    /// Granted API permissions.
    pub permissions: Vec<String>,
    /// Granted host match pattern permissions.
    pub host_permissions: Vec<String>,
    /// Whether the extension declares a toolbar action (`action`, `browser_action`, or `page_action`).
    pub has_action: bool,
}

struct ExtensionEntry {
    package: LoadedExtensionPackage,
    enabled: bool,
    allow_in_incognito: bool,
    dnr: DnrEngine,
    storage_local: BTreeMap<String, Value>,
    storage_sync: BTreeMap<String, Value>,
    storage_session: BTreeMap<String, Value>,
    /// Ephemeral isolated storage used when `incognito == Split` and `is_incognito == true`.
    incognito_storage_local: BTreeMap<String, Value>,
    incognito_storage_sync: BTreeMap<String, Value>,
    incognito_storage_session: BTreeMap<String, Value>,
    action_global: ActionState,
    action_per_tab: BTreeMap<u64, TabActionOverride>,
    alarms: BTreeMap<String, Alarm>,
}

impl ExtensionEntry {
    fn is_active(&self, is_incognito: bool) -> bool {
        if !self.enabled {
            return false;
        }
        if is_incognito {
            self.allow_in_incognito && self.package.manifest.incognito != IncognitoMode::NotAllowed
        } else {
            true
        }
    }

    fn has_network_rules(&self) -> bool {
        if !self.enabled {
            return false;
        }
        let has_static = self.dnr.enabled_static_rulesets().iter().any(|id| {
            self.package
                .static_rulesets
                .get(id)
                .is_some_and(|rules| !rules.is_empty())
        });
        has_static
            || !self.dnr.get_dynamic_rules(None).is_empty()
            || !self.dnr.get_session_rules(None).is_empty()
            || !self.dnr.get_web_request_rules().is_empty()
    }

    fn effective_action_state(&self, tab_id: Option<u64>) -> ActionState {
        let mut state = self.action_global.clone();
        if let Some(tid) = tab_id
            && let Some(ov) = self.action_per_tab.get(&tid)
        {
            if let Some(ref t) = ov.title {
                state.title = t.clone();
            }
            if let Some(ref b) = ov.badge_text {
                state.badge_text = b.clone();
            }
            if let Some(c) = ov.badge_background_color {
                state.badge_background_color = c;
            }
        }
        state
    }

    fn storage_map(&self, area: StorageArea, is_incognito: bool) -> &BTreeMap<String, Value> {
        let use_split =
            is_incognito && self.package.manifest.incognito == IncognitoMode::Split;
        match (area, use_split) {
            (StorageArea::Local, false) => &self.storage_local,
            (StorageArea::Sync, false) => &self.storage_sync,
            (StorageArea::Session, false) => &self.storage_session,
            (StorageArea::Local, true) => &self.incognito_storage_local,
            (StorageArea::Sync, true) => &self.incognito_storage_sync,
            (StorageArea::Session, true) => &self.incognito_storage_session,
        }
    }

    fn storage_map_mut(
        &mut self,
        area: StorageArea,
        is_incognito: bool,
    ) -> &mut BTreeMap<String, Value> {
        let use_split =
            is_incognito && self.package.manifest.incognito == IncognitoMode::Split;
        match (area, use_split) {
            (StorageArea::Local, false) => &mut self.storage_local,
            (StorageArea::Sync, false) => &mut self.storage_sync,
            (StorageArea::Session, false) => &mut self.storage_session,
            (StorageArea::Local, true) => &mut self.incognito_storage_local,
            (StorageArea::Sync, true) => &mut self.incognito_storage_sync,
            (StorageArea::Session, true) => &mut self.incognito_storage_session,
        }
    }
}

/// Central WebExtension runtime and registry managing installed MV2 and MV3 extensions.
pub struct ExtensionRegistry {
    extensions: RwLock<BTreeMap<String, ExtensionEntry>>,
    host_delegate: RwLock<Arc<dyn ExtensionHostDelegate>>,
    storage_backend: RwLock<Arc<dyn ExtensionStorageBackend>>,
    default_scheme: RwLock<String>,
    /// Atomic fast-path indicator: `true` iff at least one enabled extension currently has
    /// active static, dynamic, session, or MV2 `webRequest` network rules.
    has_active_network_rules: AtomicBool,
}

impl Default for ExtensionRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl ExtensionRegistry {
    /// Creates a new empty [`ExtensionRegistry`] with in-memory storage and a no-op host delegate.
    pub fn new() -> Self {
        Self {
            extensions: RwLock::new(BTreeMap::new()),
            host_delegate: RwLock::new(Arc::new(NoopHostDelegate)),
            storage_backend: RwLock::new(Arc::new(MemoryStorageBackend)),
            default_scheme: RwLock::new(DEFAULT_EXTENSION_SCHEME.to_string()),
            has_active_network_rules: AtomicBool::new(false),
        }
    }

    /// Returns `true` if any currently enabled extension has active network interception rules.
    pub fn has_active_network_rules(&self) -> bool {
        self.has_active_network_rules.load(Ordering::Acquire)
    }

    fn refresh_active_network_rules_flag(&self, map: &BTreeMap<String, ExtensionEntry>) {
        let any_active = map.values().any(ExtensionEntry::has_network_rules);
        self.has_active_network_rules
            .store(any_active, Ordering::Release);
    }

    /// Configures a custom [`ExtensionHostDelegate`] (builder-style).
    pub fn with_host_delegate(self, delegate: Arc<dyn ExtensionHostDelegate>) -> Self {
        *self.host_delegate.write() = delegate;
        self
    }

    /// Configures a custom [`ExtensionStorageBackend`] (builder-style).
    pub fn with_storage_backend(self, backend: Arc<dyn ExtensionStorageBackend>) -> Self {
        *self.storage_backend.write() = backend;
        self
    }

    /// Configures the default URL scheme returned by `runtime.getURL` (builder-style).
    pub fn with_default_scheme(self, scheme: impl Into<String>) -> Self {
        *self.default_scheme.write() = scheme.into();
        self
    }

    /// Replaces the host delegate at runtime.
    pub fn set_host_delegate(&self, delegate: Arc<dyn ExtensionHostDelegate>) {
        *self.host_delegate.write() = delegate;
    }

    /// Replaces the storage backend at runtime.
    pub fn set_storage_backend(&self, backend: Arc<dyn ExtensionStorageBackend>) {
        *self.storage_backend.write() = backend;
    }

    /// Installs an extension from an unpacked directory, `.zip`/`.xpi`, or `.crx` file on disk.
    pub fn install_from_path(&self, path: &Path) -> Result<String> {
        let pkg = load_from_path(path)?;
        self.install_package(pkg)
    }

    /// Installs an extension from an unpacked directory on disk.
    pub fn install_unpacked(&self, dir: &Path) -> Result<String> {
        let pkg = load_unpacked_dir(dir)?;
        self.install_package(pkg)
    }

    /// Installs an extension from a `.zip` or `.xpi` archive on disk.
    pub fn install_zip(&self, path: &Path) -> Result<String> {
        let pkg = load_zip_file(path)?;
        self.install_package(pkg)
    }

    /// Installs an extension from raw `.zip` / `.xpi` archive bytes.
    pub fn install_zip_bytes(&self, bytes: &[u8]) -> Result<String> {
        let pkg = load_zip_bytes(bytes, ExtensionSource::InMemory)?;
        self.install_package(pkg)
    }

    /// Installs an extension from a `.crx` (CRX2 or CRX3) package on disk.
    pub fn install_crx(&self, path: &Path) -> Result<String> {
        let pkg = load_crx_file(path)?;
        self.install_package(pkg)
    }

    /// Installs an extension from raw `.crx` (CRX2 or CRX3) package bytes.
    pub fn install_crx_bytes(&self, bytes: &[u8]) -> Result<String> {
        let pkg = load_crx_bytes(bytes, ExtensionSource::InMemory)?;
        self.install_package(pkg)
    }

    /// Installs an already-loaded [`LoadedExtensionPackage`], returning its deterministic 32-char ID.
    pub fn install_package(&self, package: LoadedExtensionPackage) -> Result<String> {
        let id = package.id.clone();

        // Populate DNR engine with declared static rulesets.
        let mut dnr = DnrEngine::new();
        if let Some(ref dnr_manifest) = package.manifest.declarative_net_request {
            for res in &dnr_manifest.rule_resources {
                if let Some(rules) = package.static_rulesets.get(&res.id) {
                    dnr.add_static_ruleset(res.id.clone(), res.enabled, rules.clone())?;
                }
            }
        }

        // Load persisted storage areas if any exist in the storage backend.
        let backend = Arc::clone(&self.storage_backend.read());
        let storage_local = backend.load(&id, StorageArea::Local)?;
        let storage_sync = backend.load(&id, StorageArea::Sync)?;

        let default_title = package
            .manifest
            .action
            .as_ref()
            .and_then(|a| a.default_title.clone())
            .unwrap_or_else(|| package.manifest.name.clone());

        let entry = ExtensionEntry {
            package,
            enabled: true,
            allow_in_incognito: false,
            dnr,
            storage_local,
            storage_sync,
            storage_session: BTreeMap::new(),
            incognito_storage_local: BTreeMap::new(),
            incognito_storage_sync: BTreeMap::new(),
            incognito_storage_session: BTreeMap::new(),
            action_global: ActionState {
                title: default_title,
                badge_text: String::new(),
                badge_background_color: DEFAULT_BADGE_COLOR,
            },
            action_per_tab: BTreeMap::new(),
            alarms: BTreeMap::new(),
        };

        let mut map = self.extensions.write();
        map.insert(id.clone(), entry);
        self.refresh_active_network_rules_flag(&map);
        Ok(id)
    }

    /// Uninstalls an extension and deletes its persisted storage.
    pub fn uninstall(&self, ext_id: &str) -> Result<()> {
        {
            let mut map = self.extensions.write();
            let removed = map.remove(ext_id);
            if removed.is_none() {
                return Err(ExtensionError::NotFound(ext_id.to_string()));
            }
            self.refresh_active_network_rules_flag(&map);
        }
        let backend = Arc::clone(&self.storage_backend.read());
        backend.delete_extension(ext_id)?;
        Ok(())
    }

    /// Enables or disables an installed extension.
    pub fn set_enabled(&self, ext_id: &str, enabled: bool) -> Result<()> {
        let mut map = self.extensions.write();
        let entry = map
            .get_mut(ext_id)
            .ok_or_else(|| ExtensionError::NotFound(ext_id.to_string()))?;
        entry.enabled = enabled;
        self.refresh_active_network_rules_flag(&map);
        Ok(())
    }

    /// Returns whether an installed extension is currently enabled.
    pub fn is_enabled(&self, ext_id: &str) -> Result<bool> {
        let map = self.extensions.read();
        let entry = map
            .get(ext_id)
            .ok_or_else(|| ExtensionError::NotFound(ext_id.to_string()))?;
        Ok(entry.enabled)
    }

    /// Configures whether an installed extension is permitted to run in incognito mode.
    ///
    /// Defaults to `false` on install, and refuses `allow == true` if the manifest declares
    /// `"incognito": "not_allowed"`.
    pub fn set_allow_in_incognito(&self, ext_id: &str, allow: bool) -> Result<()> {
        let mut map = self.extensions.write();
        let entry = map
            .get_mut(ext_id)
            .ok_or_else(|| ExtensionError::NotFound(ext_id.to_string()))?;

        if allow && entry.package.manifest.incognito == IncognitoMode::NotAllowed {
            return Err(ExtensionError::IncognitoNotAllowed(ext_id.to_string()));
        }
        entry.allow_in_incognito = allow;
        Ok(())
    }

    /// Returns whether an installed extension is currently allowed in incognito mode.
    pub fn is_allowed_in_incognito(&self, ext_id: &str) -> Result<bool> {
        let map = self.extensions.read();
        let entry = map
            .get(ext_id)
            .ok_or_else(|| ExtensionError::NotFound(ext_id.to_string()))?;
        Ok(entry.allow_in_incognito)
    }

    /// Clears all ephemeral split-incognito storage across installed extensions (call when
    /// the last incognito window closes).
    pub fn clear_incognito_session_state(&self) {
        let mut map = self.extensions.write();
        for entry in map.values_mut() {
            entry.incognito_storage_local.clear();
            entry.incognito_storage_sync.clear();
            entry.incognito_storage_session.clear();
        }
    }

    /// Returns summaries of all installed extensions in deterministic ID order.
    pub fn list_extensions(&self) -> Vec<InstalledExtensionSummary> {
        let map = self.extensions.read();
        map.values()
            .map(|entry| {
                let m = &entry.package.manifest;
                InstalledExtensionSummary {
                    id: entry.package.id.clone(),
                    name: m.name.clone(),
                    version: m.version.clone(),
                    description: m.description.clone(),
                    manifest_version: m.manifest_version,
                    enabled: entry.enabled,
                    allow_in_incognito: entry.allow_in_incognito,
                    incognito_mode: m.incognito,
                    source: entry.package.source.clone(),
                    permissions: m.permissions.clone(),
                    host_permissions: m.host_permissions.clone(),
                    has_action: m.action.is_some(),
                }
            })
            .collect()
    }

    /// Returns a clone of the parsed manifest for an installed extension.
    pub fn get_manifest(&self, ext_id: &str) -> Result<ExtensionManifest> {
        let map = self.extensions.read();
        let entry = map
            .get(ext_id)
            .ok_or_else(|| ExtensionError::NotFound(ext_id.to_string()))?;
        Ok(entry.package.manifest.clone())
    }

    /// Returns the effective toolbar action state for an extension (optionally scoped to a tab).
    pub fn get_action_state(&self, ext_id: &str, tab_id: Option<u64>) -> Result<ActionState> {
        let map = self.extensions.read();
        let entry = map
            .get(ext_id)
            .ok_or_else(|| ExtensionError::NotFound(ext_id.to_string()))?;
        Ok(entry.effective_action_state(tab_id))
    }

    /// Registers Manifest v2 `webRequest` blocking/redirect rules for an installed MV2 extension.
    ///
    /// Enforces that the extension is Manifest v2 and holds both `webRequest` and
    /// `webRequestBlocking` permissions.
    pub fn register_web_request_rules(
        &self,
        ext_id: &str,
        rules: Vec<WebRequestRule>,
    ) -> Result<()> {
        let mut map = self.extensions.write();
        let entry = map
            .get_mut(ext_id)
            .ok_or_else(|| ExtensionError::NotFound(ext_id.to_string()))?;

        if entry.package.manifest.manifest_version != ManifestVersion::V2 {
            return Err(ExtensionError::InvalidRule(
                "blocking webRequest rules are only supported for Manifest v2 extensions; use declarativeNetRequest for Manifest v3".into(),
            ));
        }
        require_permission(&entry.package.manifest, ext_id, "webRequest")?;
        require_permission(&entry.package.manifest, ext_id, "webRequestBlocking")?;
        entry.dnr.add_web_request_rules(rules)?;
        self.refresh_active_network_rules_flag(&map);
        Ok(())
    }

    /// Generates a standalone `chrome` + `browser` JavaScript API shim for an extension page
    /// (such as a popup, options page, or background script).
    pub fn generate_page_shim(&self, ext_id: &str) -> Result<String> {
        let scheme = self.default_scheme.read().clone();
        let map = self.extensions.read();
        let entry = map
            .get(ext_id)
            .ok_or_else(|| ExtensionError::NotFound(ext_id.to_string()))?;
        Ok(generate_extension_page_shim(
            ext_id,
            &entry.package.manifest,
            &scheme,
        ))
    }

    /// Resolves an extension resource (`chrome-extension://<id>/<path>` or
    /// `astralis-extension://<id>/<path>`), enforcing `web_accessible_resources` when
    /// `requester_origin` is provided.
    pub fn resolve_extension_resource(
        &self,
        scheme: &str,
        ext_id: &str,
        path: &str,
        requester_origin: Option<&Url>,
    ) -> Result<ExtensionResource> {
        if !scheme.eq_ignore_ascii_case(DEFAULT_EXTENSION_SCHEME)
            && !scheme.eq_ignore_ascii_case(ASTRALIS_EXTENSION_SCHEME)
        {
            return Err(ExtensionError::AccessDenied(format!(
                "unsupported extension scheme '{scheme}'"
            )));
        }

        let normalized_path = normalize_resource_request_path(path)?;

        let map = self.extensions.read();
        let entry = map
            .get(ext_id)
            .ok_or_else(|| ExtensionError::NotFound(ext_id.to_string()))?;

        if !entry.enabled {
            return Err(ExtensionError::AccessDenied(format!(
                "extension '{ext_id}' is disabled"
            )));
        }

        if !entry
            .package
            .manifest
            .is_resource_accessible(ext_id, &normalized_path, requester_origin)
        {
            return Err(ExtensionError::AccessDenied(format!(
                "resource '{normalized_path}' in extension '{ext_id}' is not web-accessible to origin '{}'",
                requester_origin
                    .map(Url::as_str)
                    .unwrap_or("<unknown>")
            )));
        }

        let bytes = entry
            .package
            .files
            .get(&normalized_path)
            .ok_or_else(|| {
                ExtensionError::ResourceNotFound(format!("{ext_id}/{normalized_path}"))
            })?
            .clone();

        let mime_type = guess_mime_type(&normalized_path);
        let csp = entry
            .package
            .manifest
            .content_security_policy
            .extension_pages
            .clone();

        Ok(ExtensionResource {
            extension_id: ext_id.to_string(),
            path: normalized_path,
            bytes,
            mime_type,
            csp,
        })
    }

    /// Computes ordered JS and CSS content injections for a top-level page `url`.
    ///
    /// Respects extension enablement, `is_incognito`, `matches`, `exclude_matches`,
    /// `include_globs`, `exclude_globs`, `run_at`, and `world`.
    pub fn injections_for_url(&self, url: &Url, is_incognito: bool) -> Vec<ContentInjection> {
        self.injections_for_url_in_frame(url, is_incognito, true)
    }

    /// Computes ordered JS and CSS content injections for either a top-level frame or a subframe.
    pub fn injections_for_url_in_frame(
        &self,
        url: &Url,
        is_incognito: bool,
        is_top_frame: bool,
    ) -> Vec<ContentInjection> {
        let scheme = self.default_scheme.read().clone();
        let map = self.extensions.read();
        let mut injections = Vec::new();

        for entry in map.values() {
            if !entry.is_active(is_incognito) {
                continue;
            }
            let manifest = &entry.package.manifest;
            let ext_id = &entry.package.id;

            for cs in &manifest.content_scripts {
                if !is_top_frame && !cs.all_frames {
                    continue;
                }
                if !matches_content_script(cs, url) {
                    continue;
                }

                let mut css_contents = Vec::with_capacity(cs.css.len());
                for css_path in &cs.css {
                    if let Some(raw) = entry.package.files.get(css_path) {
                        css_contents.push(String::from_utf8_lossy(raw).into_owned());
                    }
                }

                let mut js_sources = Vec::with_capacity(cs.js.len());
                for js_path in &cs.js {
                    if let Some(raw) = entry.package.files.get(js_path) {
                        js_sources.push((
                            js_path.clone(),
                            String::from_utf8_lossy(raw).into_owned(),
                        ));
                    }
                }

                let js_bundle = build_content_script_bundle(
                    ext_id,
                    manifest,
                    &scheme,
                    cs.world,
                    &js_sources,
                );

                injections.push(ContentInjection {
                    extension_id: ext_id.clone(),
                    extension_name: manifest.name.clone(),
                    manifest_version: manifest.manifest_version,
                    run_at: cs.run_at,
                    world: cs.world,
                    all_frames: cs.all_frames,
                    css: css_contents,
                    js: js_bundle,
                    script_files: cs.js.clone(),
                    css_files: cs.css.clone(),
                });
            }
        }

        // Order injections by document lifecycle (`document_start` -> `document_end` -> `document_idle`).
        injections.sort_by_key(|inj| inj.run_at);
        injections
    }

    /// Evaluates DNR and MV2 `webRequest` network rules across all active extensions.
    ///
    /// Within each extension, `allow` rules override that extension's own lower/equal-priority
    /// rules; across multiple extensions, the highest-priority blocking/redirect/upgrade action
    /// wins, and non-blocking `modifyHeaders` actions merge in descending priority order.
    pub fn evaluate_network_request(
        &self,
        ctx: &RequestContext,
        is_incognito: bool,
    ) -> NetworkRuleOutcome {
        if !self.has_active_network_rules.load(Ordering::Acquire) {
            return NetworkRuleOutcome::Allow;
        }
        let scheme = self.default_scheme.read().clone();
        let map = self.extensions.read();

        let mut best_decisive: Option<(u32, u8, NetworkRuleOutcome)> = None;
        let mut combined_header_mods: Vec<(u32, Vec<ModifyHeaderInfo>, Vec<ModifyHeaderInfo>)> =
            Vec::new();

        for entry in map.values() {
            if !entry.is_active(is_incognito) {
                continue;
            }
            let detailed = entry.dnr.evaluate_request_for_extension(
                ctx,
                Some(&entry.package.id),
                &scheme,
            );
            match detailed.outcome {
                NetworkRuleOutcome::Allow => {}
                NetworkRuleOutcome::ModifyHeaders {
                    request_headers,
                    response_headers,
                } => {
                    combined_header_mods.push((
                        detailed.priority,
                        request_headers,
                        response_headers,
                    ));
                }
                decisive @ (NetworkRuleOutcome::Block
                | NetworkRuleOutcome::Redirect(_)
                | NetworkRuleOutcome::UpgradeScheme(_)) => {
                    let should_replace = match &best_decisive {
                        None => true,
                        Some((best_p, best_r, _)) => {
                            (detailed.priority, detailed.tie_rank) > (*best_p, *best_r)
                        }
                    };
                    if should_replace {
                        best_decisive = Some((detailed.priority, detailed.tie_rank, decisive));
                    }
                }
            }
        }

        if let Some((_, _, outcome)) = best_decisive {
            return outcome;
        }

        if !combined_header_mods.is_empty() {
            combined_header_mods.sort_by_key(|a| std::cmp::Reverse(a.0));
            let mut request_headers = Vec::new();
            let mut response_headers = Vec::new();
            for (_, req_h, resp_h) in combined_header_mods {
                request_headers.extend(req_h);
                response_headers.extend(resp_h);
            }
            return NetworkRuleOutcome::ModifyHeaders {
                request_headers,
                response_headers,
            };
        }

        NetworkRuleOutcome::Allow
    }

    /// Dispatches a permission-checked WebExtension API call from extension `ext_id`.
    ///
    /// Enforces extension enablement, incognito gating, and manifest permission checks
    /// before executing the requested API method.
    pub fn handle_api_call(
        &self,
        ext_id: &str,
        method: &str,
        params: Value,
        is_incognito: bool,
    ) -> Result<Value> {
        // Verify extension exists, is enabled, and is allowed in incognito if applicable.
        {
            let map = self.extensions.read();
            let entry = map
                .get(ext_id)
                .ok_or_else(|| ExtensionError::NotFound(ext_id.to_string()))?;
            if !entry.enabled {
                return Err(ExtensionError::AccessDenied(format!(
                    "extension '{ext_id}' is disabled"
                )));
            }
            if is_incognito
                && (!entry.allow_in_incognito
                    || entry.package.manifest.incognito == IncognitoMode::NotAllowed)
            {
                return Err(ExtensionError::IncognitoNotAllowed(ext_id.to_string()));
            }
        }

        match method {
            // --- runtime.* ---
            "runtime.getManifest" => {
                let map = self.extensions.read();
                let entry = map
                    .get(ext_id)
                    .ok_or_else(|| ExtensionError::NotFound(ext_id.to_string()))?;
                Ok(entry.package.manifest.raw_json.clone())
            }
            "runtime.getURL" => {
                let raw_path = match &params {
                    Value::String(s) => s.as_str(),
                    Value::Object(obj) => obj
                        .get("path")
                        .and_then(Value::as_str)
                        .unwrap_or(""),
                    Value::Null => "",
                    _ => {
                        return Err(ExtensionError::ApiError(
                            "runtime.getURL expects a path string or { path }".into(),
                        ));
                    }
                };
                let normalized = if raw_path.trim().trim_start_matches('/').is_empty() {
                    String::new()
                } else {
                    normalize_resource_request_path(raw_path)?
                };
                let scheme = self.default_scheme.read().clone();
                Ok(Value::String(format!("{scheme}://{ext_id}/{normalized}")))
            }
            "runtime.sendMessage" => {
                let (target_ext, message) = match params {
                    Value::Object(mut obj) if obj.contains_key("message") => {
                        let target = obj
                            .remove("extensionId")
                            .and_then(|v| v.as_str().map(String::from));
                        let msg = obj.remove("message").unwrap_or(Value::Null);
                        (target, msg)
                    }
                    other => (None, other),
                };
                let delegate = Arc::clone(&self.host_delegate.read());
                delegate.on_runtime_message(ext_id, target_ext.as_deref(), message)
            }

            // --- storage.{local,sync,session}.{get,set,remove,clear} ---
            "storage.local.get" => self.handle_storage_get(ext_id, StorageArea::Local, params, is_incognito),
            "storage.local.set" => self.handle_storage_set(ext_id, StorageArea::Local, params, is_incognito),
            "storage.local.remove" => self.handle_storage_remove(ext_id, StorageArea::Local, params, is_incognito),
            "storage.local.clear" => self.handle_storage_clear(ext_id, StorageArea::Local, is_incognito),

            "storage.sync.get" => self.handle_storage_get(ext_id, StorageArea::Sync, params, is_incognito),
            "storage.sync.set" => self.handle_storage_set(ext_id, StorageArea::Sync, params, is_incognito),
            "storage.sync.remove" => self.handle_storage_remove(ext_id, StorageArea::Sync, params, is_incognito),
            "storage.sync.clear" => self.handle_storage_clear(ext_id, StorageArea::Sync, is_incognito),

            "storage.session.get" => self.handle_storage_get(ext_id, StorageArea::Session, params, is_incognito),
            "storage.session.set" => self.handle_storage_set(ext_id, StorageArea::Session, params, is_incognito),
            "storage.session.remove" => self.handle_storage_remove(ext_id, StorageArea::Session, params, is_incognito),
            "storage.session.clear" => self.handle_storage_clear(ext_id, StorageArea::Session, is_incognito),

            // --- action.* and MV2 browserAction.* aliases ---
            "action.setTitle" | "browserAction.setTitle" => {
                self.handle_action_set_title(ext_id, params)
            }
            "action.getTitle" | "browserAction.getTitle" => {
                self.handle_action_get_title(ext_id, params)
            }
            "action.setBadgeText" | "browserAction.setBadgeText" => {
                self.handle_action_set_badge_text(ext_id, params)
            }
            "action.getBadgeText" | "browserAction.getBadgeText" => {
                self.handle_action_get_badge_text(ext_id, params)
            }
            "action.setBadgeBackgroundColor" | "browserAction.setBadgeBackgroundColor" => {
                self.handle_action_set_badge_color(ext_id, params)
            }
            "action.getBadgeBackgroundColor" | "browserAction.getBadgeBackgroundColor" => {
                self.handle_action_get_badge_color(ext_id, params)
            }

            // --- declarativeNetRequest.* ---
            "declarativeNetRequest.updateDynamicRules" => {
                self.handle_dnr_update_rules(ext_id, params, false)
            }
            "declarativeNetRequest.getDynamicRules" => {
                self.handle_dnr_get_rules(ext_id, params, false)
            }
            "declarativeNetRequest.updateSessionRules" => {
                self.handle_dnr_update_rules(ext_id, params, true)
            }
            "declarativeNetRequest.getSessionRules" => {
                self.handle_dnr_get_rules(ext_id, params, true)
            }
            "declarativeNetRequest.updateEnabledRulesets" => {
                self.handle_dnr_update_enabled_rulesets(ext_id, params)
            }
            "declarativeNetRequest.getEnabledRulesets" => {
                self.handle_dnr_get_enabled_rulesets(ext_id)
            }

            // --- permissions.* ---
            "permissions.getAll" => self.handle_permissions_get_all(ext_id),
            "permissions.contains" => self.handle_permissions_contains(ext_id, params),

            // --- alarms.* ---
            "alarms.create" => self.handle_alarms_create(ext_id, params),
            "alarms.get" => self.handle_alarms_get(ext_id, params),
            "alarms.getAll" => self.handle_alarms_get_all(ext_id),
            "alarms.clear" => self.handle_alarms_clear(ext_id, params),
            "alarms.clearAll" => self.handle_alarms_clear_all(ext_id),

            // --- tabs.* ---
            "tabs.query" => self.handle_tabs_query(ext_id, params, is_incognito),
            "tabs.get" => self.handle_tabs_get(ext_id, params, is_incognito),
            "tabs.create" => self.handle_tabs_create(ext_id, params, is_incognito),
            "tabs.update" => self.handle_tabs_update(ext_id, params),
            "tabs.remove" => self.handle_tabs_remove(ext_id, params),

            other => Err(ExtensionError::ApiError(format!(
                "unsupported WebExtension API method '{other}'"
            ))),
        }
    }

    /// Fires all alarms across enabled extensions whose `scheduled_time <= now_ms`.
    ///
    /// Periodic alarms are automatically rescheduled; one-shot alarms are removed.
    pub fn poll_due_alarms(&self, now_ms: f64) -> Vec<(String, Alarm)> {
        let mut map = self.extensions.write();
        let mut fired = Vec::new();

        for (ext_id, entry) in map.iter_mut() {
            if !entry.enabled {
                continue;
            }
            let due_names: Vec<String> = entry
                .alarms
                .iter()
                .filter(|(_, alarm)| alarm.scheduled_time <= now_ms)
                .map(|(name, _)| name.clone())
                .collect();

            for name in due_names {
                if let Some(alarm) = entry.alarms.remove(&name) {
                    fired.push((ext_id.clone(), alarm.clone()));
                    if let Some(period_mins) = alarm.period_in_minutes
                        && period_mins > 0.0
                    {
                        let next_time = now_ms + period_mins * 60_000.0;
                        entry.alarms.insert(
                            name,
                            Alarm {
                                name: alarm.name,
                                scheduled_time: next_time,
                                period_in_minutes: Some(period_mins),
                            },
                        );
                    }
                }
            }
        }

        fired
    }

    // -------------------------------------------------------------------------
    // Storage handlers
    // -------------------------------------------------------------------------

    fn handle_storage_get(
        &self,
        ext_id: &str,
        area: StorageArea,
        params: Value,
        is_incognito: bool,
    ) -> Result<Value> {
        let map = self.extensions.read();
        let entry = map
            .get(ext_id)
            .ok_or_else(|| ExtensionError::NotFound(ext_id.to_string()))?;
        require_permission(&entry.package.manifest, ext_id, "storage")?;

        let store = entry.storage_map(area, is_incognito);

        // Unwrap `{ keys: ... }` envelope if present.
        let keys_spec = match &params {
            Value::Object(obj) if obj.len() == 1 && obj.contains_key("keys") => {
                obj.get("keys").cloned().unwrap_or(Value::Null)
            }
            Value::Object(obj) if obj.is_empty() => Value::Null,
            other => other.clone(),
        };

        let mut result = Map::new();
        match keys_spec {
            Value::Null => {
                for (k, v) in store {
                    result.insert(k.clone(), v.clone());
                }
            }
            Value::String(k) => {
                if let Some(v) = store.get(&k) {
                    result.insert(k, v.clone());
                }
            }
            Value::Array(arr) => {
                for item in arr {
                    let k = item.as_str().ok_or_else(|| {
                        ExtensionError::ApiError("storage.get keys array must contain strings".into())
                    })?;
                    if let Some(v) = store.get(k) {
                        result.insert(k.to_string(), v.clone());
                    }
                }
            }
            Value::Object(defaults) => {
                for (k, default_val) in defaults {
                    match store.get(&k) {
                        Some(v) => {
                            result.insert(k, v.clone());
                        }
                        None => {
                            result.insert(k, default_val);
                        }
                    }
                }
            }
            _ => {
                return Err(ExtensionError::ApiError(
                    "storage.get expects null, a key string, an array of keys, or a defaults object".into(),
                ));
            }
        }

        Ok(Value::Object(result))
    }

    fn handle_storage_set(
        &self,
        ext_id: &str,
        area: StorageArea,
        params: Value,
        is_incognito: bool,
    ) -> Result<Value> {
        let items_obj = match params {
            Value::Object(mut obj)
                if obj.len() == 1 && obj.get("items").is_some_and(Value::is_object) =>
            {
                match obj.remove("items") {
                    Some(Value::Object(inner)) => inner,
                    _ => unreachable!(),
                }
            }
            Value::Object(obj) => obj,
            _ => {
                return Err(ExtensionError::ApiError(
                    "storage.set expects an object of key/value pairs".into(),
                ));
            }
        };

        let snapshot_to_persist = {
            let mut map = self.extensions.write();
            let entry = map
                .get_mut(ext_id)
                .ok_or_else(|| ExtensionError::NotFound(ext_id.to_string()))?;
            require_permission(&entry.package.manifest, ext_id, "storage")?;

            let persist = area != StorageArea::Session
                && !(is_incognito && entry.package.manifest.incognito == IncognitoMode::Split);

            let store = entry.storage_map_mut(area, is_incognito);
            for (k, v) in items_obj {
                store.insert(k, v);
            }

            persist.then(|| store.clone())
        };

        if let Some(snapshot) = snapshot_to_persist {
            let backend = Arc::clone(&self.storage_backend.read());
            backend.save(ext_id, area, &snapshot)?;
        }

        Ok(Value::Null)
    }

    fn handle_storage_remove(
        &self,
        ext_id: &str,
        area: StorageArea,
        params: Value,
        is_incognito: bool,
    ) -> Result<Value> {
        let keys_val = match params {
            Value::Object(mut obj) if obj.contains_key("keys") => {
                obj.remove("keys").unwrap_or(Value::Null)
            }
            other => other,
        };

        let keys: Vec<String> = match keys_val {
            Value::String(s) => vec![s],
            Value::Array(arr) => arr
                .into_iter()
                .map(|v| {
                    v.as_str()
                        .map(String::from)
                        .ok_or_else(|| {
                            ExtensionError::ApiError(
                                "storage.remove keys array must contain strings".into(),
                            )
                        })
                })
                .collect::<Result<Vec<_>>>()?,
            _ => {
                return Err(ExtensionError::ApiError(
                    "storage.remove expects a key string or array of key strings".into(),
                ));
            }
        };

        let snapshot_to_persist = {
            let mut map = self.extensions.write();
            let entry = map
                .get_mut(ext_id)
                .ok_or_else(|| ExtensionError::NotFound(ext_id.to_string()))?;
            require_permission(&entry.package.manifest, ext_id, "storage")?;

            let persist = area != StorageArea::Session
                && !(is_incognito && entry.package.manifest.incognito == IncognitoMode::Split);

            let store = entry.storage_map_mut(area, is_incognito);
            for k in &keys {
                store.remove(k);
            }

            persist.then(|| store.clone())
        };

        if let Some(snapshot) = snapshot_to_persist {
            let backend = Arc::clone(&self.storage_backend.read());
            backend.save(ext_id, area, &snapshot)?;
        }

        Ok(Value::Null)
    }

    fn handle_storage_clear(
        &self,
        ext_id: &str,
        area: StorageArea,
        is_incognito: bool,
    ) -> Result<Value> {
        let snapshot_to_persist = {
            let mut map = self.extensions.write();
            let entry = map
                .get_mut(ext_id)
                .ok_or_else(|| ExtensionError::NotFound(ext_id.to_string()))?;
            require_permission(&entry.package.manifest, ext_id, "storage")?;

            let persist = area != StorageArea::Session
                && !(is_incognito && entry.package.manifest.incognito == IncognitoMode::Split);

            let store = entry.storage_map_mut(area, is_incognito);
            store.clear();

            persist.then(|| store.clone())
        };

        if let Some(snapshot) = snapshot_to_persist {
            let backend = Arc::clone(&self.storage_backend.read());
            backend.save(ext_id, area, &snapshot)?;
        }

        Ok(Value::Null)
    }

    // -------------------------------------------------------------------------
    // Action / BrowserAction handlers
    // -------------------------------------------------------------------------

    fn handle_action_set_title(&self, ext_id: &str, params: Value) -> Result<Value> {
        let obj = params.as_object().ok_or_else(|| {
            ExtensionError::ApiError("action.setTitle expects an object { title, tabId? }".into())
        })?;
        let title = obj
            .get("title")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                ExtensionError::ApiError("action.setTitle requires string field 'title'".into())
            })?
            .to_string();
        let tab_id = obj.get("tabId").and_then(Value::as_u64);

        let updated_state = {
            let mut map = self.extensions.write();
            let entry = map
                .get_mut(ext_id)
                .ok_or_else(|| ExtensionError::NotFound(ext_id.to_string()))?;
            require_action_declared(&entry.package.manifest, ext_id)?;

            if let Some(tid) = tab_id {
                entry.action_per_tab.entry(tid).or_default().title = Some(title);
            } else {
                entry.action_global.title = title;
            }
            entry.effective_action_state(tab_id)
        };

        let delegate = Arc::clone(&self.host_delegate.read());
        delegate.on_action_updated(ext_id, tab_id, &updated_state);
        Ok(Value::Null)
    }

    fn handle_action_get_title(&self, ext_id: &str, params: Value) -> Result<Value> {
        let tab_id = params
            .as_object()
            .and_then(|o| o.get("tabId"))
            .and_then(Value::as_u64);

        let map = self.extensions.read();
        let entry = map
            .get(ext_id)
            .ok_or_else(|| ExtensionError::NotFound(ext_id.to_string()))?;
        require_action_declared(&entry.package.manifest, ext_id)?;
        Ok(Value::String(entry.effective_action_state(tab_id).title))
    }

    fn handle_action_set_badge_text(&self, ext_id: &str, params: Value) -> Result<Value> {
        let obj = params.as_object().ok_or_else(|| {
            ExtensionError::ApiError(
                "action.setBadgeText expects an object { text, tabId? }".into(),
            )
        })?;
        let text = obj
            .get("text")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                ExtensionError::ApiError("action.setBadgeText requires string field 'text'".into())
            })?
            .to_string();
        let tab_id = obj.get("tabId").and_then(Value::as_u64);

        let updated_state = {
            let mut map = self.extensions.write();
            let entry = map
                .get_mut(ext_id)
                .ok_or_else(|| ExtensionError::NotFound(ext_id.to_string()))?;
            require_action_declared(&entry.package.manifest, ext_id)?;

            if let Some(tid) = tab_id {
                entry.action_per_tab.entry(tid).or_default().badge_text = Some(text);
            } else {
                entry.action_global.badge_text = text;
            }
            entry.effective_action_state(tab_id)
        };

        let delegate = Arc::clone(&self.host_delegate.read());
        delegate.on_action_updated(ext_id, tab_id, &updated_state);
        Ok(Value::Null)
    }

    fn handle_action_get_badge_text(&self, ext_id: &str, params: Value) -> Result<Value> {
        let tab_id = params
            .as_object()
            .and_then(|o| o.get("tabId"))
            .and_then(Value::as_u64);

        let map = self.extensions.read();
        let entry = map
            .get(ext_id)
            .ok_or_else(|| ExtensionError::NotFound(ext_id.to_string()))?;
        require_action_declared(&entry.package.manifest, ext_id)?;
        Ok(Value::String(
            entry.effective_action_state(tab_id).badge_text,
        ))
    }

    fn handle_action_set_badge_color(&self, ext_id: &str, params: Value) -> Result<Value> {
        let obj = params.as_object().ok_or_else(|| {
            ExtensionError::ApiError(
                "action.setBadgeBackgroundColor expects { color, tabId? }".into(),
            )
        })?;
        let color_val = obj.get("color").ok_or_else(|| {
            ExtensionError::ApiError(
                "action.setBadgeBackgroundColor requires field 'color'".into(),
            )
        })?;
        let rgba = parse_badge_color(color_val)?;
        let tab_id = obj.get("tabId").and_then(Value::as_u64);

        let updated_state = {
            let mut map = self.extensions.write();
            let entry = map
                .get_mut(ext_id)
                .ok_or_else(|| ExtensionError::NotFound(ext_id.to_string()))?;
            require_action_declared(&entry.package.manifest, ext_id)?;

            if let Some(tid) = tab_id {
                entry
                    .action_per_tab
                    .entry(tid)
                    .or_default()
                    .badge_background_color = Some(rgba);
            } else {
                entry.action_global.badge_background_color = rgba;
            }
            entry.effective_action_state(tab_id)
        };

        let delegate = Arc::clone(&self.host_delegate.read());
        delegate.on_action_updated(ext_id, tab_id, &updated_state);
        Ok(Value::Null)
    }

    fn handle_action_get_badge_color(&self, ext_id: &str, params: Value) -> Result<Value> {
        let tab_id = params
            .as_object()
            .and_then(|o| o.get("tabId"))
            .and_then(Value::as_u64);

        let map = self.extensions.read();
        let entry = map
            .get(ext_id)
            .ok_or_else(|| ExtensionError::NotFound(ext_id.to_string()))?;
        require_action_declared(&entry.package.manifest, ext_id)?;
        let rgba = entry.effective_action_state(tab_id).badge_background_color;
        Ok(json!(rgba))
    }

    // -------------------------------------------------------------------------
    // declarativeNetRequest handlers
    // -------------------------------------------------------------------------

    fn handle_dnr_update_rules(
        &self,
        ext_id: &str,
        params: Value,
        is_session: bool,
    ) -> Result<Value> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct UpdateRulesParams {
            #[serde(default)]
            remove_rule_ids: Vec<u32>,
            #[serde(default)]
            add_rules: Vec<DnrRule>,
        }

        let parsed: UpdateRulesParams = serde_json::from_value(params).map_err(|e| {
            ExtensionError::ApiError(format!("invalid declarativeNetRequest update params: {e}"))
        })?;

        let mut map = self.extensions.write();
        let entry = map
            .get_mut(ext_id)
            .ok_or_else(|| ExtensionError::NotFound(ext_id.to_string()))?;
        require_dnr_permission(&entry.package.manifest, ext_id)?;

        if is_session {
            entry
                .dnr
                .update_session_rules(&parsed.remove_rule_ids, parsed.add_rules)?;
        } else {
            entry
                .dnr
                .update_dynamic_rules(&parsed.remove_rule_ids, parsed.add_rules)?;
        }
        self.refresh_active_network_rules_flag(&map);

        Ok(Value::Null)
    }

    fn handle_dnr_get_rules(
        &self,
        ext_id: &str,
        params: Value,
        is_session: bool,
    ) -> Result<Value> {
        let rule_ids: Option<Vec<u32>> = match params {
            Value::Null => None,
            Value::Object(ref obj) if obj.is_empty() => None,
            Value::Object(mut obj) => match obj.remove("ruleIds") {
                None | Some(Value::Null) => None,
                Some(v) => Some(serde_json::from_value(v).map_err(|e| {
                    ExtensionError::ApiError(format!("invalid ruleIds filter: {e}"))
                })?),
            },
            _ => {
                return Err(ExtensionError::ApiError(
                    "getDynamicRules/getSessionRules expects null or { ruleIds? }".into(),
                ));
            }
        };

        let map = self.extensions.read();
        let entry = map
            .get(ext_id)
            .ok_or_else(|| ExtensionError::NotFound(ext_id.to_string()))?;
        require_dnr_permission(&entry.package.manifest, ext_id)?;

        let rules = if is_session {
            entry.dnr.get_session_rules(rule_ids.as_deref())
        } else {
            entry.dnr.get_dynamic_rules(rule_ids.as_deref())
        };
        Ok(serde_json::to_value(rules)?)
    }

    fn handle_dnr_update_enabled_rulesets(&self, ext_id: &str, params: Value) -> Result<Value> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct UpdateEnabledRulesetsParams {
            #[serde(default)]
            enable_ruleset_ids: Vec<String>,
            #[serde(default)]
            disable_ruleset_ids: Vec<String>,
        }

        let parsed: UpdateEnabledRulesetsParams = serde_json::from_value(params).map_err(|e| {
            ExtensionError::ApiError(format!("invalid updateEnabledRulesets params: {e}"))
        })?;

        let mut map = self.extensions.write();
        let entry = map
            .get_mut(ext_id)
            .ok_or_else(|| ExtensionError::NotFound(ext_id.to_string()))?;
        require_dnr_permission(&entry.package.manifest, ext_id)?;

        let mut update_res = Ok(());
        for id in &parsed.disable_ruleset_ids {
            if let Err(err) = entry.dnr.set_static_ruleset_enabled(id, false) {
                update_res = Err(err);
                break;
            }
        }
        if update_res.is_ok() {
            for id in &parsed.enable_ruleset_ids {
                if let Err(err) = entry.dnr.set_static_ruleset_enabled(id, true) {
                    update_res = Err(err);
                    break;
                }
            }
        }
        self.refresh_active_network_rules_flag(&map);
        update_res?;
        Ok(Value::Null)
    }

    fn handle_dnr_get_enabled_rulesets(&self, ext_id: &str) -> Result<Value> {
        let map = self.extensions.read();
        let entry = map
            .get(ext_id)
            .ok_or_else(|| ExtensionError::NotFound(ext_id.to_string()))?;
        require_dnr_permission(&entry.package.manifest, ext_id)?;
        Ok(json!(entry.dnr.enabled_static_rulesets()))
    }

    // -------------------------------------------------------------------------
    // Permissions handlers
    // -------------------------------------------------------------------------

    fn handle_permissions_get_all(&self, ext_id: &str) -> Result<Value> {
        let map = self.extensions.read();
        let entry = map
            .get(ext_id)
            .ok_or_else(|| ExtensionError::NotFound(ext_id.to_string()))?;
        Ok(json!({
            "permissions": entry.package.manifest.permissions,
            "origins": entry.package.manifest.host_permissions,
        }))
    }

    fn handle_permissions_contains(&self, ext_id: &str, params: Value) -> Result<Value> {
        #[derive(Deserialize, Default)]
        struct ContainsParams {
            #[serde(default)]
            permissions: Vec<String>,
            #[serde(default)]
            origins: Vec<String>,
        }

        let parsed: ContainsParams = serde_json::from_value(params).map_err(|e| {
            ExtensionError::ApiError(format!("invalid permissions.contains params: {e}"))
        })?;

        let map = self.extensions.read();
        let entry = map
            .get(ext_id)
            .ok_or_else(|| ExtensionError::NotFound(ext_id.to_string()))?;
        let manifest = &entry.package.manifest;

        let perms_ok = parsed
            .permissions
            .iter()
            .all(|p| manifest.has_permission(p));
        if !perms_ok {
            return Ok(Value::Bool(false));
        }

        let granted_patterns: Vec<MatchPattern> = manifest
            .host_permissions
            .iter()
            .filter_map(|p| MatchPattern::parse(p).ok())
            .collect();

        let origins_ok = parsed.origins.iter().all(|requested| {
            if let Ok(req_pat) = MatchPattern::parse(requested) {
                granted_patterns.iter().any(|g| g.subsumes(&req_pat))
            } else if let Ok(url) = Url::parse(requested) {
                granted_patterns.iter().any(|g| g.matches(&url))
            } else {
                false
            }
        });

        Ok(Value::Bool(origins_ok))
    }

    // -------------------------------------------------------------------------
    // Alarms handlers
    // -------------------------------------------------------------------------

    fn handle_alarms_create(&self, ext_id: &str, params: Value) -> Result<Value> {
        let obj = params.as_object().ok_or_else(|| {
            ExtensionError::ApiError("alarms.create expects an object".into())
        })?;

        let name = obj
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();

        let info = obj
            .get("alarmInfo")
            .and_then(Value::as_object)
            .unwrap_or(obj);

        let when = info.get("when").and_then(Value::as_f64);
        let delay_in_minutes = info.get("delayInMinutes").and_then(Value::as_f64);
        let period_in_minutes = info.get("periodInMinutes").and_then(Value::as_f64);

        if when.is_some() && delay_in_minutes.is_some() {
            return Err(ExtensionError::ApiError(
                "alarms.create cannot specify both 'when' and 'delayInMinutes'".into(),
            ));
        }
        if let Some(delay) = delay_in_minutes
            && delay < 0.0
        {
            return Err(ExtensionError::ApiError(
                "alarms.create 'delayInMinutes' must be non-negative".into(),
            ));
        }
        if let Some(period) = period_in_minutes
            && period <= 0.0
        {
            return Err(ExtensionError::ApiError(
                "alarms.create 'periodInMinutes' must be > 0".into(),
            ));
        }

        let now_ms = current_time_ms();
        let scheduled_time = if let Some(w) = when {
            w
        } else if let Some(delay) = delay_in_minutes {
            now_ms + delay * 60_000.0
        } else if let Some(period) = period_in_minutes {
            now_ms + period * 60_000.0
        } else {
            return Err(ExtensionError::ApiError(
                "alarms.create requires at least one of 'when', 'delayInMinutes', or 'periodInMinutes'".into(),
            ));
        };

        let alarm = Alarm {
            name: name.clone(),
            scheduled_time,
            period_in_minutes,
        };

        let mut map = self.extensions.write();
        let entry = map
            .get_mut(ext_id)
            .ok_or_else(|| ExtensionError::NotFound(ext_id.to_string()))?;
        require_permission(&entry.package.manifest, ext_id, "alarms")?;

        entry.alarms.insert(name, alarm.clone());
        Ok(serde_json::to_value(alarm)?)
    }

    fn handle_alarms_get(&self, ext_id: &str, params: Value) -> Result<Value> {
        let name = match &params {
            Value::Null => "",
            Value::String(s) => s.as_str(),
            Value::Object(obj) => obj.get("name").and_then(Value::as_str).unwrap_or(""),
            _ => {
                return Err(ExtensionError::ApiError(
                    "alarms.get expects null, name string, or { name? }".into(),
                ));
            }
        };

        let map = self.extensions.read();
        let entry = map
            .get(ext_id)
            .ok_or_else(|| ExtensionError::NotFound(ext_id.to_string()))?;
        require_permission(&entry.package.manifest, ext_id, "alarms")?;

        match entry.alarms.get(name) {
            Some(alarm) => Ok(serde_json::to_value(alarm)?),
            None => Ok(Value::Null),
        }
    }

    fn handle_alarms_get_all(&self, ext_id: &str) -> Result<Value> {
        let map = self.extensions.read();
        let entry = map
            .get(ext_id)
            .ok_or_else(|| ExtensionError::NotFound(ext_id.to_string()))?;
        require_permission(&entry.package.manifest, ext_id, "alarms")?;

        let all: Vec<&Alarm> = entry.alarms.values().collect();
        Ok(serde_json::to_value(all)?)
    }

    fn handle_alarms_clear(&self, ext_id: &str, params: Value) -> Result<Value> {
        let name = match &params {
            Value::Null => "",
            Value::String(s) => s.as_str(),
            Value::Object(obj) => obj.get("name").and_then(Value::as_str).unwrap_or(""),
            _ => {
                return Err(ExtensionError::ApiError(
                    "alarms.clear expects null, name string, or { name? }".into(),
                ));
            }
        };

        let mut map = self.extensions.write();
        let entry = map
            .get_mut(ext_id)
            .ok_or_else(|| ExtensionError::NotFound(ext_id.to_string()))?;
        require_permission(&entry.package.manifest, ext_id, "alarms")?;

        Ok(Value::Bool(entry.alarms.remove(name).is_some()))
    }

    fn handle_alarms_clear_all(&self, ext_id: &str) -> Result<Value> {
        let mut map = self.extensions.write();
        let entry = map
            .get_mut(ext_id)
            .ok_or_else(|| ExtensionError::NotFound(ext_id.to_string()))?;
        require_permission(&entry.package.manifest, ext_id, "alarms")?;

        let had_any = !entry.alarms.is_empty();
        entry.alarms.clear();
        Ok(Value::Bool(had_any))
    }

    // -------------------------------------------------------------------------
    // Tabs handlers
    // -------------------------------------------------------------------------

    fn handle_tabs_query(
        &self,
        ext_id: &str,
        params: Value,
        is_incognito: bool,
    ) -> Result<Value> {
        let can_see_incognito = {
            let map = self.extensions.read();
            let entry = map
                .get(ext_id)
                .ok_or_else(|| ExtensionError::NotFound(ext_id.to_string()))?;
            require_permission(&entry.package.manifest, ext_id, "tabs")?;
            is_incognito || entry.allow_in_incognito
        };

        let query: TabQuery = if params.is_null() {
            TabQuery::default()
        } else {
            serde_json::from_value(params).map_err(|e| {
                ExtensionError::ApiError(format!("invalid tabs.query params: {e}"))
            })?
        };

        let delegate = Arc::clone(&self.host_delegate.read());
        let mut tabs = delegate.query_tabs(&query)?;
        // Never expose incognito tabs to extensions not allowed in incognito.
        if !can_see_incognito {
            tabs.retain(|t| !t.incognito);
        }
        Ok(serde_json::to_value(tabs)?)
    }

    fn handle_tabs_get(&self, ext_id: &str, params: Value, is_incognito: bool) -> Result<Value> {
        let can_see_incognito = {
            let map = self.extensions.read();
            let entry = map
                .get(ext_id)
                .ok_or_else(|| ExtensionError::NotFound(ext_id.to_string()))?;
            require_permission(&entry.package.manifest, ext_id, "tabs")?;
            is_incognito || entry.allow_in_incognito
        };

        let tab_id = match &params {
            Value::Number(n) => n.as_u64(),
            Value::Object(obj) => obj.get("tabId").and_then(Value::as_u64),
            _ => None,
        }
        .ok_or_else(|| ExtensionError::ApiError("tabs.get requires integer 'tabId'".into()))?;

        let delegate = Arc::clone(&self.host_delegate.read());
        let tab = delegate.get_tab(tab_id)?;
        match tab {
            Some(t) if t.incognito && !can_see_incognito => Err(ExtensionError::IncognitoNotAllowed(
                ext_id.to_string(),
            )),
            Some(t) => Ok(serde_json::to_value(t)?),
            None => Err(ExtensionError::ApiError(format!("tab {tab_id} not found"))),
        }
    }

    fn handle_tabs_create(
        &self,
        ext_id: &str,
        params: Value,
        is_incognito: bool,
    ) -> Result<Value> {
        let allow_incognito = {
            let map = self.extensions.read();
            let entry = map
                .get(ext_id)
                .ok_or_else(|| ExtensionError::NotFound(ext_id.to_string()))?;
            require_permission(&entry.package.manifest, ext_id, "tabs")?;
            entry.allow_in_incognito
        };

        let mut props: TabCreateProperties = if params.is_null() {
            TabCreateProperties::default()
        } else {
            serde_json::from_value(params).map_err(|e| {
                ExtensionError::ApiError(format!("invalid tabs.create params: {e}"))
            })?
        };
        if props.incognito == Some(true) && !allow_incognito {
            return Err(ExtensionError::IncognitoNotAllowed(ext_id.to_string()));
        }
        if is_incognito && props.incognito.is_none() {
            props.incognito = Some(true);
        }

        let delegate = Arc::clone(&self.host_delegate.read());
        let created = delegate.create_tab(props)?;
        Ok(serde_json::to_value(created)?)
    }

    fn handle_tabs_update(&self, ext_id: &str, params: Value) -> Result<Value> {
        {
            let map = self.extensions.read();
            let entry = map
                .get(ext_id)
                .ok_or_else(|| ExtensionError::NotFound(ext_id.to_string()))?;
            require_permission(&entry.package.manifest, ext_id, "tabs")?;
        }

        let obj = params.as_object().ok_or_else(|| {
            ExtensionError::ApiError("tabs.update expects an object".into())
        })?;
        let tab_id = obj.get("tabId").and_then(Value::as_u64);
        let props_val = obj
            .get("updateProperties")
            .cloned()
            .unwrap_or_else(|| params.clone());
        let props: TabUpdateProperties = serde_json::from_value(props_val).map_err(|e| {
            ExtensionError::ApiError(format!("invalid tabs.update properties: {e}"))
        })?;

        let delegate = Arc::clone(&self.host_delegate.read());
        let updated = delegate.update_tab(tab_id, props)?;
        Ok(serde_json::to_value(updated)?)
    }

    fn handle_tabs_remove(&self, ext_id: &str, params: Value) -> Result<Value> {
        {
            let map = self.extensions.read();
            let entry = map
                .get(ext_id)
                .ok_or_else(|| ExtensionError::NotFound(ext_id.to_string()))?;
            require_permission(&entry.package.manifest, ext_id, "tabs")?;
        }

        let tab_ids: Vec<u64> = match params {
            Value::Number(n) => vec![n.as_u64().ok_or_else(|| {
                ExtensionError::ApiError("tabs.remove tabId must be a non-negative integer".into())
            })?],
            Value::Array(arr) => parse_u64_array(arr)?,
            Value::Object(mut obj) => {
                if let Some(v) = obj.remove("tabIds") {
                    match v {
                        Value::Number(n) => vec![n.as_u64().ok_or_else(|| {
                            ExtensionError::ApiError("invalid tabId".into())
                        })?],
                        Value::Array(arr) => parse_u64_array(arr)?,
                        _ => {
                            return Err(ExtensionError::ApiError(
                                "tabs.remove 'tabIds' must be a tabId or array of tabIds".into(),
                            ));
                        }
                    }
                } else if let Some(n) = obj.get("tabId").and_then(Value::as_u64) {
                    vec![n]
                } else {
                    return Err(ExtensionError::ApiError(
                        "tabs.remove requires 'tabIds' or 'tabId'".into(),
                    ));
                }
            }
            _ => {
                return Err(ExtensionError::ApiError(
                    "tabs.remove expects a tabId, array of tabIds, or { tabIds }".into(),
                ));
            }
        };

        let delegate = Arc::clone(&self.host_delegate.read());
        delegate.remove_tabs(&tab_ids)?;
        Ok(Value::Null)
    }
}

fn parse_u64_array(arr: Vec<Value>) -> Result<Vec<u64>> {
    arr.into_iter()
        .map(|v| {
            v.as_u64()
                .ok_or_else(|| ExtensionError::ApiError("tabIds must be integers".into()))
        })
        .collect()
}

fn require_permission(manifest: &ExtensionManifest, ext_id: &str, perm: &str) -> Result<()> {
    if manifest.has_permission(perm) {
        Ok(())
    } else {
        Err(ExtensionError::PermissionDenied {
            extension_id: ext_id.to_string(),
            permission: perm.to_string(),
        })
    }
}

fn require_dnr_permission(manifest: &ExtensionManifest, ext_id: &str) -> Result<()> {
    if manifest.has_permission("declarativeNetRequest")
        || manifest.has_permission("declarativeNetRequestWithHostAccess")
    {
        Ok(())
    } else {
        Err(ExtensionError::PermissionDenied {
            extension_id: ext_id.to_string(),
            permission: "declarativeNetRequest".to_string(),
        })
    }
}

fn require_action_declared(manifest: &ExtensionManifest, ext_id: &str) -> Result<()> {
    if manifest.action.is_some() {
        Ok(())
    } else {
        Err(ExtensionError::PermissionDenied {
            extension_id: ext_id.to_string(),
            permission: "action".to_string(),
        })
    }
}

fn current_time_ms() -> f64 {
    let nanos = OffsetDateTime::now_utc().unix_timestamp_nanos();
    (nanos as f64) / 1_000_000.0
}

fn guess_mime_type(path: &str) -> String {
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".html") || lower.ends_with(".htm") {
        return "text/html; charset=utf-8".to_string();
    }
    if lower.ends_with(".js") || lower.ends_with(".mjs") {
        return "application/javascript; charset=utf-8".to_string();
    }
    if lower.ends_with(".css") {
        return "text/css; charset=utf-8".to_string();
    }
    if lower.ends_with(".json") {
        return "application/json; charset=utf-8".to_string();
    }
    if lower.ends_with(".txt") {
        return "text/plain; charset=utf-8".to_string();
    }
    mime_guess::from_path(path)
        .first_or_octet_stream()
        .essence_str()
        .to_string()
}

fn parse_badge_color(val: &Value) -> Result<[u8; 4]> {
    match val {
        Value::Array(arr) if arr.len() == 4 => {
            let mut rgba = [0u8; 4];
            for (i, item) in arr.iter().enumerate() {
                let n = item.as_u64().ok_or_else(|| {
                    ExtensionError::ApiError("RGBA badge color channels must be integers 0..=255".into())
                })?;
                rgba[i] = u8::try_from(n).map_err(|_| {
                    ExtensionError::ApiError("RGBA badge color channel out of 0..=255 range".into())
                })?;
            }
            Ok(rgba)
        }
        Value::String(s) => {
            let trimmed = s.trim();
            if let Some(hex) = trimmed.strip_prefix('#') {
                return parse_hex_color(hex);
            }
            match trimmed.to_ascii_lowercase().as_str() {
                "red" => Ok([255, 0, 0, 255]),
                "green" => Ok([0, 128, 0, 255]),
                "blue" => Ok([0, 0, 255, 255]),
                "black" => Ok([0, 0, 0, 255]),
                "white" => Ok([255, 255, 255, 255]),
                "gray" | "grey" => Ok([128, 128, 128, 255]),
                "yellow" => Ok([255, 255, 0, 255]),
                "orange" => Ok([255, 165, 0, 255]),
                "purple" => Ok([128, 0, 128, 255]),
                "transparent" => Ok([0, 0, 0, 0]),
                _ => Err(ExtensionError::ApiError(format!(
                    "unsupported badge color '{trimmed}': expected hex string (e.g. '#FF0000') or [r,g,b,a]"
                ))),
            }
        }
        _ => Err(ExtensionError::ApiError(
            "badge color must be a CSS color string or [r, g, b, a] array".into(),
        )),
    }
}

fn parse_hex_color(hex: &str) -> Result<[u8; 4]> {
    let bytes = hex.as_bytes();
    let parse_nibble = |b: u8| -> Result<u8> {
        match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            b'A'..=b'F' => Ok(b - b'A' + 10),
            _ => Err(ExtensionError::ApiError(format!("invalid hex color '#{hex}'"))),
        }
    };
    let parse_byte = |hi: u8, lo: u8| -> Result<u8> {
        Ok((parse_nibble(hi)? << 4) | parse_nibble(lo)?)
    };

    match bytes.len() {
        3 => Ok([
            parse_byte(bytes[0], bytes[0])?,
            parse_byte(bytes[1], bytes[1])?,
            parse_byte(bytes[2], bytes[2])?,
            255,
        ]),
        4 => Ok([
            parse_byte(bytes[0], bytes[0])?,
            parse_byte(bytes[1], bytes[1])?,
            parse_byte(bytes[2], bytes[2])?,
            parse_byte(bytes[3], bytes[3])?,
        ]),
        6 => Ok([
            parse_byte(bytes[0], bytes[1])?,
            parse_byte(bytes[2], bytes[3])?,
            parse_byte(bytes[4], bytes[5])?,
            255,
        ]),
        8 => Ok([
            parse_byte(bytes[0], bytes[1])?,
            parse_byte(bytes[2], bytes[3])?,
            parse_byte(bytes[4], bytes[5])?,
            parse_byte(bytes[6], bytes[7])?,
        ]),
        _ => Err(ExtensionError::ApiError(format!(
            "invalid hex color '#{hex}': expected 3, 4, 6, or 8 hex digits"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dnr::{ResourceType, WebRequestBlockingResponse};
    use crate::loader::derive_extension_id;

    fn make_mv3_package(
        name: &str,
        manifest_json: &str,
        static_rulesets: BTreeMap<String, Vec<DnrRule>>,
    ) -> LoadedExtensionPackage {
        let manifest = ExtensionManifest::parse_str(manifest_json).unwrap();
        LoadedExtensionPackage {
            id: derive_extension_id(name.as_bytes()),
            manifest,
            source: ExtensionSource::InMemory,
            files: BTreeMap::new(),
            static_rulesets,
        }
    }

    #[test]
    fn zero_rule_atomic_fast_path_tracks_static_dynamic_session_webrequest_and_toggle() {
        let reg = ExtensionRegistry::new();
        assert!(!reg.has_active_network_rules());

        let tracker_ctx = RequestContext::new(
            Url::parse("https://tracker.example/pixel.js").unwrap(),
            ResourceType::Script,
        );
        assert_eq!(
            reg.evaluate_network_request(&tracker_ctx, false),
            NetworkRuleOutcome::Allow
        );

        // 1. Extension with NO rules keeps fast path inactive.
        let plain_pkg = make_mv3_package(
            "plain-ext",
            r#"{"manifest_version": 3, "name": "Plain", "version": "1.0"}"#,
            BTreeMap::new(),
        );
        let plain_id = reg.install_package(plain_pkg).unwrap();
        assert!(!reg.has_active_network_rules());

        // 2. Extension with initially DISABLED static ruleset keeps fast path inactive until enabled.
        let static_rules = DnrEngine::parse_rules_json(
            r#"[{
                "id": 1,
                "priority": 1,
                "action": { "type": "block" },
                "condition": { "urlFilter": "tracker.example" }
            }]"#,
        )
        .unwrap();
        let mut rulesets = BTreeMap::new();
        rulesets.insert("ruleset_1".to_string(), static_rules);
        let dnr_pkg = make_mv3_package(
            "dnr-ext",
            r#"{
                "manifest_version": 3,
                "name": "DNR Blocker",
                "version": "1.0",
                "permissions": ["declarativeNetRequest"],
                "declarative_net_request": {
                    "rule_resources": [
                        { "id": "ruleset_1", "enabled": false, "path": "rules.json" }
                    ]
                }
            }"#,
            rulesets,
        );
        let dnr_id = reg.install_package(dnr_pkg).unwrap();
        assert!(!reg.has_active_network_rules());
        assert_eq!(
            reg.evaluate_network_request(&tracker_ctx, false),
            NetworkRuleOutcome::Allow
        );

        // Enabling static ruleset flips flag on and blocks request.
        reg.handle_api_call(
            &dnr_id,
            "declarativeNetRequest.updateEnabledRulesets",
            json!({ "enableRulesetIds": ["ruleset_1"] }),
            false,
        )
        .unwrap();
        assert!(reg.has_active_network_rules());
        assert_eq!(
            reg.evaluate_network_request(&tracker_ctx, false),
            NetworkRuleOutcome::Block
        );

        // Disabling the extension flips flag back off.
        reg.set_enabled(&dnr_id, false).unwrap();
        assert!(!reg.has_active_network_rules());
        assert_eq!(
            reg.evaluate_network_request(&tracker_ctx, false),
            NetworkRuleOutcome::Allow
        );

        // Re-enabling the extension restores active rules.
        reg.set_enabled(&dnr_id, true).unwrap();
        assert!(reg.has_active_network_rules());
        assert_eq!(
            reg.evaluate_network_request(&tracker_ctx, false),
            NetworkRuleOutcome::Block
        );

        // Disabling the static ruleset turns flag off again.
        reg.handle_api_call(
            &dnr_id,
            "declarativeNetRequest.updateEnabledRulesets",
            json!({ "disableRulesetIds": ["ruleset_1"] }),
            false,
        )
        .unwrap();
        assert!(!reg.has_active_network_rules());

        // 3. Adding and removing dynamic & session rules updates the flag cleanly.
        reg.handle_api_call(
            &dnr_id,
            "declarativeNetRequest.updateDynamicRules",
            json!({
                "addRules": [{
                    "id": 10,
                    "priority": 1,
                    "action": { "type": "block" },
                    "condition": { "urlFilter": "tracker.example" }
                }]
            }),
            false,
        )
        .unwrap();
        assert!(reg.has_active_network_rules());
        assert_eq!(
            reg.evaluate_network_request(&tracker_ctx, false),
            NetworkRuleOutcome::Block
        );

        reg.handle_api_call(
            &dnr_id,
            "declarativeNetRequest.updateDynamicRules",
            json!({ "removeRuleIds": [10] }),
            false,
        )
        .unwrap();
        assert!(!reg.has_active_network_rules());

        reg.handle_api_call(
            &dnr_id,
            "declarativeNetRequest.updateSessionRules",
            json!({
                "addRules": [{
                    "id": 20,
                    "priority": 1,
                    "action": { "type": "block" },
                    "condition": { "urlFilter": "tracker.example" }
                }]
            }),
            false,
        )
        .unwrap();
        assert!(reg.has_active_network_rules());

        // Uninstalling extension with active rules flips flag back off.
        reg.uninstall(&dnr_id).unwrap();
        assert!(!reg.has_active_network_rules());
        assert_eq!(
            reg.evaluate_network_request(&tracker_ctx, false),
            NetworkRuleOutcome::Allow
        );

        // 4. MV2 webRequest rules also activate the flag.
        let mv2_pkg = make_mv3_package(
            "mv2-ext",
            r#"{
                "manifest_version": 2,
                "name": "MV2 Blocker",
                "version": "1.0",
                "permissions": ["webRequest", "webRequestBlocking", "<all_urls>"]
            }"#,
            BTreeMap::new(),
        );
        let mv2_id = reg.install_package(mv2_pkg).unwrap();
        assert!(!reg.has_active_network_rules());

        reg.register_web_request_rules(
            &mv2_id,
            vec![WebRequestRule {
                id: 1,
                priority: 1,
                urls: vec!["*://tracker.example/*".to_string()],
                types: vec![ResourceType::Script],
                action: WebRequestBlockingResponse::Cancel,
            }],
        )
        .unwrap();
        assert!(reg.has_active_network_rules());
        assert_eq!(
            reg.evaluate_network_request(&tracker_ctx, false),
            NetworkRuleOutcome::Block
        );

        reg.uninstall(&mv2_id).unwrap();
        reg.uninstall(&plain_id).unwrap();
        assert!(!reg.has_active_network_rules());
    }
}

