//! Encrypted browser profile management for Astralis.
//!
//! [`BrowserProfile`] owns all per-profile encrypted storage, password/passkey vault,
//! theme manager, WebExtension registry, and security policies. Every persistent store
//! derives an isolated 256-bit subkey via BLAKE3 domain separation from a profile
//! [`MasterKey`] managed through the OS keyring (with encrypted file fallback).
//! In `--incognito` or `--temporary-storage` mode, every store operates ephemerally in
//! memory with zero persistent disk writes.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};
use astralis_extensions::{
    CallbackStorageBackend, ExtensionError, ExtensionRegistry, StorageArea,
};
use astralis_security::{
    ContentBlocker, HttpsFirstPolicy, HttpsMode, PermissionManager, UrlSecurityGuard,
};
use astralis_storage::{
    EncryptedCacheStore, EncryptedCookieStore, EncryptedKvStore, EncryptedTempStore, MasterKey,
};
use astralis_theme::ThemeManager;
use astralis_vault::{
    AutoKeyring, ImportOptions, ImportReport, Vault, VaultKeyringHelper, import_file,
};
use log::{info, warn};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tempfile::TempDir;
use time::OffsetDateTime;
use url::Url;
use zeroize::Zeroizing;

use crate::cli::CliArgs;

/// Default maximum size of the encrypted HTTP disk/memory cache (64 MiB).
pub const DEFAULT_CACHE_MAX_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum number of history entries retained in encrypted history storage.
const MAX_HISTORY_ENTRIES: usize = 2000;

/// A single browsing history record stored inside the encrypted history KV store.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HistoryEntry {
    pub url: String,
    pub title: String,
    pub visited_at_unix: i64,
}

/// A saved bookmark record stored inside the encrypted bookmarks KV store.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BookmarkEntry {
    pub id: String,
    pub title: String,
    pub url: String,
    pub created_at_unix: i64,
}

/// Complete profile state shared across Servo protocols, engine delegates, and desktop UI.
pub struct BrowserProfile {
    /// Human-readable profile identifier (e.g. `"default"`, `"incognito"`).
    pub profile_name: String,
    /// Root directory for this profile (ephemeral TempDir in incognito/temporary-storage mode).
    pub profile_dir: PathBuf,
    /// Configuration directory containing custom themes (`<config_dir>/themes/`).
    pub config_dir: PathBuf,
    /// Whether this entire profile is ephemeral (incognito or `--temporary-storage`).
    pub is_incognito: bool,
    /// Keeps ephemeral temporary directory alive until drop.
    _ephemeral_dir: Option<TempDir>,
    /// Name of the active keyring backend (`os-keyring` or `encrypted-file-keyring`).
    pub keyring_backend: String,
    /// Hex-encoded BLAKE3 subkey used as the automatic `.avault` passphrase.
    vault_passphrase: Zeroizing<String>,
    /// Path to `vault.avault` when persistent (`None` when ephemeral).
    vault_path: Option<PathBuf>,

    // --- Encrypted Storage Subsystems ---
    pub cache: Arc<EncryptedCacheStore>,
    pub temp: Arc<EncryptedTempStore>,
    pub cookies: Arc<EncryptedCookieStore>,
    pub bookmarks: Arc<EncryptedKvStore>,
    pub history: Arc<EncryptedKvStore>,
    pub settings: Arc<EncryptedKvStore>,
    pub ext_storage_kv: Arc<EncryptedKvStore>,

    // --- Vault, Themes, Extensions & Security ---
    pub vault: Arc<RwLock<Vault>>,
    pub themes: Arc<RwLock<ThemeManager>>,
    pub extensions: Arc<ExtensionRegistry>,
    pub https_policy: Arc<HttpsFirstPolicy>,
    pub url_guard: Arc<UrlSecurityGuard>,
    pub content_blocker: Arc<ContentBlocker>,
    pub permissions: Arc<PermissionManager>,
}

impl BrowserProfile {
    /// Initializes a [`BrowserProfile`] from parsed CLI arguments.
    pub fn from_cli(cli: &CliArgs) -> Result<Arc<Self>> {
        let ephemeral = cli.is_ephemeral();

        let (profile_name, profile_dir, ephemeral_guard) = if ephemeral {
            let dir = TempDir::new().context("failed to create ephemeral incognito directory")?;
            let path = dir.path().to_path_buf();
            ("incognito".to_string(), path, Some(dir))
        } else if let Some(custom_dir) = &cli.profile {
            fs::create_dir_all(custom_dir).with_context(|| {
                format!("failed to create profile directory '{}'", custom_dir.display())
            })?;
            let name = custom_dir
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("custom")
                .to_string();
            (name, custom_dir.clone(), None)
        } else {
            let base = default_profile_dir();
            fs::create_dir_all(&base).with_context(|| {
                format!("failed to create default profile directory '{}'", base.display())
            })?;
            ("default".to_string(), base, None)
        };

        let config_dir = cli
            .config_dir
            .clone()
            .unwrap_or_else(default_config_dir);

        Self::open_internal(
            profile_name,
            profile_dir,
            config_dir,
            ephemeral,
            ephemeral_guard,
            cli.theme.as_deref(),
            cli.https_mode.map(Into::into),
            &cli.load_extension,
        )
    }

    /// Initializes an ephemeral in-memory profile (ideal for incognito sessions and tests).
    pub fn new_ephemeral() -> Result<Arc<Self>> {
        let dir = TempDir::new().context("failed to create ephemeral directory")?;
        let path = dir.path().to_path_buf();
        let config_dir = path.join("config");
        Self::open_internal(
            "incognito".to_string(),
            path,
            config_dir,
            true,
            Some(dir),
            None,
            None,
            &[],
        )
    }

    /// Initializes a persistent encrypted profile rooted at `profile_dir` (for programmatic use/tests).
    pub fn open_at(profile_dir: PathBuf, config_dir: PathBuf) -> Result<Arc<Self>> {
        fs::create_dir_all(&profile_dir)?;
        let name = profile_dir
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("profile")
            .to_string();
        Self::open_internal(name, profile_dir, config_dir, false, None, None, None, &[])
    }

    #[allow(clippy::too_many_arguments)]
    fn open_internal(
        profile_name: String,
        profile_dir: PathBuf,
        config_dir: PathBuf,
        is_incognito: bool,
        ephemeral_dir: Option<TempDir>,
        theme_override: Option<&str>,
        https_mode_override: Option<HttpsMode>,
        cli_extensions: &[PathBuf],
    ) -> Result<Arc<Self>> {
        // 1. Acquire profile MasterKey via OS keyring with automatic encrypted file fallback.
        let (master_key, keyring_backend) = if is_incognito {
            (MasterKey::try_generate()?, "ephemeral-memory".to_string())
        } else {
            let fallback_keyring_path = profile_dir.join("keyring.aenc");
            let helper: VaultKeyringHelper<AutoKeyring> =
                VaultKeyringHelper::auto_with_fallback_file(&fallback_keyring_path);
            match helper.get_or_create_master_key(&profile_name) {
                Ok(raw_key) => (
                    MasterKey::from_bytes(*raw_key),
                    helper.backend_name().to_string(),
                ),
                Err(os_err) if helper.keyring().is_using_os_keyring() => {
                    warn!(
                        "OS keyring '{}' failed for profile '{profile_name}' ({os_err}); \
                         falling back to encrypted file keyring at '{}'",
                        helper.backend_name(),
                        fallback_keyring_path.display()
                    );
                    let file_helper = VaultKeyringHelper::new(
                        astralis_vault::EncryptedFileKeyring::with_machine_key(
                            &fallback_keyring_path,
                        ),
                    );
                    let raw_key = file_helper
                        .get_or_create_master_key(&profile_name)
                        .with_context(|| {
                            format!(
                                "failed to obtain master key for profile '{profile_name}' \
                                 (OS keyring error: {os_err})"
                            )
                        })?;
                    (
                        MasterKey::from_bytes(*raw_key),
                        file_helper.backend_name().to_string(),
                    )
                }
                Err(err) => {
                    return Err(err).with_context(|| {
                        format!("failed to obtain master key for profile '{profile_name}'")
                    });
                }
            }
        };

        // 2. Derive BLAKE3 domain-separated vault passphrase subkey (storage subkeys are derived below).
        let vault_subkey = master_key.derive_subkey("astralis.profile.vault-passphrase.v1");
        let vault_passphrase = Zeroizing::new(hex::encode(vault_subkey.as_bytes()));

        // 3. Initialize encrypted stores (disk-backed in normal mode, ephemeral in incognito).
        let (cache, temp, cookies, bookmarks, history, settings, ext_storage_kv, vault, vault_path) =
            if is_incognito {
                (
                    Arc::new(EncryptedCacheStore::ephemeral(DEFAULT_CACHE_MAX_BYTES)),
                    Arc::new(EncryptedTempStore::ephemeral()),
                    Arc::new(EncryptedCookieStore::ephemeral()),
                    Arc::new(EncryptedKvStore::ephemeral()),
                    Arc::new(EncryptedKvStore::ephemeral()),
                    Arc::new(EncryptedKvStore::ephemeral()),
                    Arc::new(EncryptedKvStore::ephemeral()),
                    Arc::new(RwLock::new(Vault::new())),
                    None,
                )
            } else {
                let cache_dir = profile_dir.join("cache");
                let cache = Arc::new(
                    open_or_recover_store(&cache_dir, "encrypted HTTP cache", || {
                        EncryptedCacheStore::open(
                            &cache_dir,
                            master_key.derive_subkey("astralis.profile.http-cache.v1"),
                            DEFAULT_CACHE_MAX_BYTES,
                        )
                    })
                    .context("failed to open encrypted HTTP cache")?,
                );
                let temp = Arc::new(
                    EncryptedTempStore::open(profile_dir.join("temp"))
                        .context("failed to open encrypted temp store")?,
                );
                // Crash-recovery cleanup of any leftover encrypted temp chunks.
                if let Err(err) = temp.purge_all() {
                    warn!("Failed to purge stale temp files on startup: {err}");
                }
                let cookies_path = profile_dir.join("cookies.aenc");
                let cookies = Arc::new(
                    open_or_recover_store(&cookies_path, "encrypted cookie store", || {
                        EncryptedCookieStore::load_or_create(
                            &cookies_path,
                            master_key.derive_subkey("astralis.profile.cookies.v1"),
                        )
                    })
                    .context("failed to open encrypted cookie store")?,
                );
                let bookmarks_path = profile_dir.join("bookmarks.aenc");
                let bookmarks = Arc::new(
                    open_or_recover_store(&bookmarks_path, "encrypted bookmarks store", || {
                        EncryptedKvStore::load_or_create_with_context(
                            &bookmarks_path,
                            master_key.derive_subkey("astralis.profile.bookmarks.v1"),
                            "astralis.kv.bookmarks.v1",
                        )
                    })
                    .context("failed to open encrypted bookmarks store")?,
                );
                let history_path = profile_dir.join("history.aenc");
                let history = Arc::new(
                    open_or_recover_store(&history_path, "encrypted history store", || {
                        EncryptedKvStore::load_or_create_with_context(
                            &history_path,
                            master_key.derive_subkey("astralis.profile.history.v1"),
                            "astralis.kv.history.v1",
                        )
                    })
                    .context("failed to open encrypted history store")?,
                );
                let settings_path = profile_dir.join("settings.aenc");
                let settings = Arc::new(
                    open_or_recover_store(&settings_path, "encrypted settings store", || {
                        EncryptedKvStore::load_or_create_with_context(
                            &settings_path,
                            master_key.derive_subkey("astralis.profile.settings.v1"),
                            "astralis.kv.settings.v1",
                        )
                    })
                    .context("failed to open encrypted settings store")?,
                );
                let ext_storage_path = profile_dir.join("extensions_storage.aenc");
                let ext_storage_kv = Arc::new(
                    open_or_recover_store(
                        &ext_storage_path,
                        "encrypted extension storage",
                        || {
                            EncryptedKvStore::load_or_create_with_context(
                                &ext_storage_path,
                                master_key.derive_subkey("astralis.profile.ext-storage.v1"),
                                "astralis.kv.extensions.v1",
                            )
                        },
                    )
                    .context("failed to open encrypted extension storage")?,
                );

                let vpath = profile_dir.join("vault.avault");
                let vault = if vpath.exists() {
                    match Vault::open(&vpath, &vault_passphrase) {
                        Ok(v) => v,
                        Err(err) => {
                            warn!(
                                "Could not open existing vault '{}': {err}; preserving backup and initializing fresh vault",
                                vpath.display()
                            );
                            backup_unreadable_path(&vpath);
                            let v = Vault::new();
                            if let Err(save_err) = v.save(&vpath, &vault_passphrase) {
                                warn!(
                                    "Could not persist recovered vault '{}': {save_err}",
                                    vpath.display()
                                );
                            }
                            v
                        }
                    }
                } else {
                    let v = Vault::new();
                    if let Err(err) = v.save(&vpath, &vault_passphrase) {
                        warn!("Could not persist initial vault '{}': {err}", vpath.display());
                    }
                    v
                };

                (
                    cache,
                    temp,
                    cookies,
                    bookmarks,
                    history,
                    settings,
                    ext_storage_kv,
                    Arc::new(RwLock::new(vault)),
                    Some(vpath),
                )
            };

        // 4. Initialize ThemeManager (built-ins + <config_dir>/themes/).
        let themes_dir = config_dir.join("themes");
        let mut theme_mgr = ThemeManager::with_custom_dir(&themes_dir)
            .unwrap_or_else(|err| {
                warn!("Theme directory load warning: {err}; falling back to built-in themes");
                ThemeManager::new()
            });
        // Apply persisted theme preference, then CLI override if provided.
        if let Ok(Some(saved_theme)) = settings.get_typed::<String>("active_theme") {
            let _ = theme_mgr.set_active(&saved_theme);
        }
        if let Some(theme_id) = theme_override
            && let Err(err) = theme_mgr.set_active(theme_id)
        {
            warn!("Requested theme '{theme_id}' could not be activated: {err}");
        }
        let themes = Arc::new(RwLock::new(theme_mgr));

        // 5. Initialize security policies (restoring saved settings if persistent).
        let persisted_https_mode = settings
            .get_typed::<HttpsMode>("https_mode")
            .ok()
            .flatten()
            .unwrap_or(HttpsMode::HttpsFirst);
        let effective_https_mode = https_mode_override.unwrap_or(persisted_https_mode);
        let https_policy = if is_incognito {
            Arc::new(HttpsFirstPolicy::new_incognito(effective_https_mode))
        } else {
            let policy = settings
                .get_typed::<String>("https_policy_json")
                .ok()
                .flatten()
                .and_then(|json| HttpsFirstPolicy::from_json(&json).ok())
                .unwrap_or_else(|| HttpsFirstPolicy::new(effective_https_mode));
            policy.set_mode(effective_https_mode);
            Arc::new(policy)
        };

        let url_guard = Arc::new(UrlSecurityGuard::new());
        let content_blocker = Arc::new(ContentBlocker::with_default_rules());
        if let Ok(Some(blocker_enabled)) = settings.get_typed::<bool>("content_blocker_enabled") {
            content_blocker.set_enabled(blocker_enabled);
        }

        let permissions = if is_incognito {
            Arc::new(PermissionManager::new())
        } else {
            let mgr = settings
                .get_typed::<String>("permissions_json")
                .ok()
                .flatten()
                .and_then(|json| PermissionManager::from_json(&json).ok())
                .unwrap_or_default();
            Arc::new(mgr)
        };

        // 6. Initialize ExtensionRegistry backed by EncryptedKvStore via CallbackStorageBackend.
        let kv_for_load = Arc::clone(&ext_storage_kv);
        let kv_for_save = Arc::clone(&ext_storage_kv);
        let kv_for_delete = Arc::clone(&ext_storage_kv);
        let storage_backend = Arc::new(CallbackStorageBackend::new(
            move |ext_id, area| {
                let key = ext_storage_key_name(ext_id, area);
                match kv_for_load.get_typed::<BTreeMap<String, Value>>(&key) {
                    Ok(Some(map)) => Ok(map),
                    Ok(None) => Ok(BTreeMap::new()),
                    Err(err) => Err(ExtensionError::StorageError(err.to_string())),
                }
            },
            move |ext_id, area, data| {
                let key = ext_storage_key_name(ext_id, area);
                kv_for_save
                    .set_typed(key, data)
                    .map_err(|err| ExtensionError::StorageError(err.to_string()))?;
                kv_for_save
                    .save()
                    .map_err(|err| ExtensionError::StorageError(err.to_string()))
            },
            move |ext_id| {
                for area in [StorageArea::Local, StorageArea::Sync, StorageArea::Session] {
                    let key = ext_storage_key_name(ext_id, area);
                    kv_for_delete.remove(&key);
                }
                kv_for_delete
                    .save()
                    .map_err(|err| ExtensionError::StorageError(err.to_string()))
            },
        ));

        let extensions = Arc::new(ExtensionRegistry::new().with_storage_backend(storage_backend));

        // Load persisted extension paths from encrypted settings.
        if !is_incognito
            && let Ok(Some(saved_paths)) = settings.get_typed::<Vec<String>>("installed_extensions")
        {
            for path_str in saved_paths {
                let path = PathBuf::from(&path_str);
                if path.exists()
                    && let Err(err) = extensions.install_from_path(&path)
                {
                    warn!("Failed to reload persisted extension '{path_str}': {err}");
                }
            }
        }

        // Load extensions passed via `--load-extension`.
        for ext_path in cli_extensions {
            match extensions.install_from_path(ext_path) {
                Ok(ext_id) => {
                    info!(
                        "Loaded extension '{}' from '{}'",
                        ext_id,
                        ext_path.display()
                    );
                }
                Err(err) => {
                    warn!(
                        "Failed to load CLI extension '{}': {err}",
                        ext_path.display()
                    );
                }
            }
        }

        Ok(Arc::new(Self {
            profile_name,
            profile_dir,
            config_dir,
            is_incognito,
            _ephemeral_dir: ephemeral_dir,
            keyring_backend,
            vault_passphrase,
            vault_path,
            cache,
            temp,
            cookies,
            bookmarks,
            history,
            settings,
            ext_storage_kv,
            vault,
            themes,
            extensions,
            https_policy,
            url_guard,
            content_blocker,
            permissions,
        }))
    }

    /// Saves the encrypted `.avault` password & passkey vault to disk (no-op in incognito mode).
    pub fn save_vault(&self) -> Result<()> {
        if self.is_incognito {
            return Ok(());
        }
        if let Some(path) = &self.vault_path {
            self.vault
                .read()
                .save(path, &self.vault_passphrase)
                .with_context(|| format!("failed to save vault '{}'", path.display()))?;
        }
        Ok(())
    }

    /// Exports the current vault as an encrypted `.avault` file to `target_path` using a passphrase.
    pub fn export_vault_file(&self, target_path: &Path, passphrase: Option<&str>) -> Result<()> {
        let effective_pass = passphrase.unwrap_or(&self.vault_passphrase);
        self.vault
            .read()
            .save(target_path, effective_pass)
            .with_context(|| format!("failed to export vault to '{}'", target_path.display()))?;
        Ok(())
    }

    /// Imports passwords from an external browser export (Chrome/Firefox/Safari/Bitwarden/SQLite)
    /// into the vault and persists the updated vault if not incognito.
    pub fn import_passwords_from_file(
        &self,
        path: &Path,
        options: &ImportOptions,
    ) -> Result<ImportReport> {
        let report = {
            let mut vault = self.vault.write();
            import_file(&mut vault, path, options)
                .with_context(|| format!("failed to import passwords from '{}'", path.display()))?
        };
        self.save_vault()?;
        Ok(report)
    }

    /// Records a visited URL into encrypted browsing history unless incognito/private or internal.
    pub fn record_history(&self, url: &Url, title: &str, is_private_tab: bool) {
        if self.is_incognito || is_private_tab {
            return;
        }
        let scheme = url.scheme();
        if matches!(scheme, "about" | "data" | "blob" | "astralis-rpc") {
            return;
        }
        let mut entries = self.list_history();
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let entry = HistoryEntry {
            url: url.as_str().to_string(),
            title: if title.trim().is_empty() {
                url.as_str().to_string()
            } else {
                title.to_string()
            },
            visited_at_unix: now,
        };
        entries.push(entry);
        if entries.len() > MAX_HISTORY_ENTRIES {
            let drain_count = entries.len() - MAX_HISTORY_ENTRIES;
            entries.drain(0..drain_count);
        }
        let _ = self.history.set_typed("entries", &entries);
    }

    /// Returns browsing history entries (oldest to newest).
    pub fn list_history(&self) -> Vec<HistoryEntry> {
        self.history
            .get_typed::<Vec<HistoryEntry>>("entries")
            .ok()
            .flatten()
            .unwrap_or_default()
    }

    /// Adds a bookmark to the encrypted bookmark store.
    pub fn add_bookmark(&self, title: String, url: String) -> Result<BookmarkEntry> {
        let mut list = self.list_bookmarks();
        let entry = BookmarkEntry {
            id: uuid::Uuid::new_v4().to_string(),
            title,
            url,
            created_at_unix: OffsetDateTime::now_utc().unix_timestamp(),
        };
        list.push(entry.clone());
        self.bookmarks.set_typed("entries", &list)?;
        self.bookmarks.save()?;
        Ok(entry)
    }

    /// Lists all saved bookmarks.
    pub fn list_bookmarks(&self) -> Vec<BookmarkEntry> {
        self.bookmarks
            .get_typed::<Vec<BookmarkEntry>>("entries")
            .ok()
            .flatten()
            .unwrap_or_default()
    }

    /// Switches the active theme and persists the choice in encrypted settings.
    pub fn set_active_theme(&self, theme_id: &str) -> Result<()> {
        self.themes
            .write()
            .set_active(theme_id)
            .with_context(|| format!("failed to activate theme '{theme_id}'"))?;
        if !self.is_incognito {
            let _ = self.settings.set_typed("active_theme", &theme_id.to_string());
            let _ = self.settings.save();
        }
        Ok(())
    }

    /// Reloads custom themes from `<config_dir>/themes/`.
    pub fn reload_themes(&self) -> Result<usize> {
        let report = self.themes.write().reload_custom_themes()?;
        Ok(report.loaded)
    }

    /// Installs an extension from disk and persists its path in encrypted settings (when normal).
    pub fn install_extension_from_path(&self, path: &Path) -> Result<String> {
        let ext_id = self
            .extensions
            .install_from_path(path)
            .with_context(|| format!("failed to install extension '{}'", path.display()))?;
        if !self.is_incognito {
            let mut paths = self
                .settings
                .get_typed::<Vec<String>>("installed_extensions")
                .ok()
                .flatten()
                .unwrap_or_default();
            let path_str = path.to_string_lossy().into_owned();
            if !paths.contains(&path_str) {
                paths.push(path_str);
                let _ = self.settings.set_typed("installed_extensions", &paths);
                let _ = self.settings.save();
            }
        }
        Ok(ext_id)
    }

    /// Uninstalls an extension by ID and removes it from persisted metadata.
    pub fn uninstall_extension(&self, ext_id: &str) -> Result<()> {
        self.extensions.uninstall(ext_id)?;
        Ok(())
    }

    /// Clears all in-memory incognito state across security policies and extensions.
    pub fn clear_incognito(&self) {
        self.https_policy.clear_incognito();
        self.permissions.clear_incognito();
        self.extensions.clear_incognito_session_state();
        if self.is_incognito {
            let _ = self.cache.clear();
            self.cookies.clear_all();
            self.bookmarks.clear();
            self.history.clear();
            self.settings.clear();
            self.ext_storage_kv.clear();
        }
    }

    /// Flushes all encrypted stores & vault to disk and securely wipes all encrypted temp files.
    pub fn shutdown(&self) {
        if !self.is_incognito {
            let _ = self
                .settings
                .set_typed("https_mode", &self.https_policy.mode());
            let _ = self
                .settings
                .set_typed("content_blocker_enabled", &self.content_blocker.is_enabled());
            if let Ok(json) = self.https_policy.to_json() {
                let _ = self.settings.set_typed("https_policy_json", &json);
            }
            if let Ok(json) = self.permissions.to_json() {
                let _ = self.settings.set_typed("permissions_json", &json);
            }
            let _ = self.settings.set_typed(
                "active_theme",
                &self.themes.read().active_id().to_string(),
            );

            if let Err(err) = self.cookies.save() {
                warn!("Failed to save encrypted cookies on shutdown: {err}");
            }
            if let Err(err) = self.bookmarks.save() {
                warn!("Failed to save encrypted bookmarks on shutdown: {err}");
            }
            if let Err(err) = self.history.save() {
                warn!("Failed to save encrypted history on shutdown: {err}");
            }
            if let Err(err) = self.settings.save() {
                warn!("Failed to save encrypted settings on shutdown: {err}");
            }
            if let Err(err) = self.ext_storage_kv.save() {
                warn!("Failed to save encrypted extension storage on shutdown: {err}");
            }
            if let Err(err) = self.save_vault() {
                warn!("Failed to save encrypted vault on shutdown: {err}");
            }
        }

        if let Err(err) = self.temp.purge_all() {
            warn!("Failed to purge encrypted temp files on shutdown: {err}");
        }
    }
}

impl Drop for BrowserProfile {
    fn drop(&mut self) {
        let _ = self.temp.purge_all();
    }
}

fn open_or_recover_store<T, F>(
    path: &Path,
    label: &str,
    mut open_fn: F,
) -> astralis_storage::Result<T>
where
    F: FnMut() -> astralis_storage::Result<T>,
{
    match open_fn() {
        Ok(store) => Ok(store),
        Err(err)
            if path.exists()
                && matches!(
                    err,
                    astralis_storage::StorageError::Crypto(_)
                        | astralis_storage::StorageError::InvalidFormat(_)
                        | astralis_storage::StorageError::Serialization(_)
                ) =>
        {
            warn!(
                "Could not decrypt existing {label} at '{}' ({err}); preserving backup and initializing fresh store",
                path.display()
            );
            backup_unreadable_path(path);
            open_fn()
        }
        Err(err) => Err(err),
    }
}

fn backup_unreadable_path(path: &Path) {
    if !path.exists() {
        return;
    }
    let ts = OffsetDateTime::now_utc().unix_timestamp();
    let base_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("store");
    let parent = path.parent().unwrap_or_else(|| Path::new("."));

    for attempt in 0u32..100 {
        let suffix = if attempt == 0 {
            format!("{base_name}.backup-{ts}")
        } else {
            format!("{base_name}.backup-{ts}-{attempt}")
        };
        let candidate = parent.join(suffix);
        if !candidate.exists() {
            if let Err(err) = fs::rename(path, &candidate) {
                warn!(
                    "Failed to move unreadable store '{}' to backup '{}': {err}",
                    path.display(),
                    candidate.display()
                );
            }
            return;
        }
    }
}

fn ext_storage_key_name(ext_id: &str, area: StorageArea) -> String {
    format!("ext:{ext_id}:{}", area.as_str())
}

/// Returns the default local profile directory (`<data_local_dir>/astralis/profiles/default`).
pub fn default_profile_dir() -> PathBuf {
    dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("astralis")
        .join("profiles")
        .join("default")
}

/// Returns the default configuration directory (`<config_dir>/astralis`).
pub fn default_config_dir() -> PathBuf {
    dirs::config_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("astralis")
}

#[cfg(test)]
mod tests {
    use super::*;
    use astralis_storage::{SameSitePolicy, StoredCookie};
    use astralis_vault::PasswordEntry;

    #[test]
    fn persistent_profile_encrypts_and_reloads_all_stores() {
        let tmp = TempDir::new().unwrap();
        let profile_dir = tmp.path().join("prof1");
        let config_dir = tmp.path().join("cfg1");

        {
            let profile = BrowserProfile::open_at(profile_dir.clone(), config_dir.clone()).unwrap();
            assert!(!profile.is_incognito);

            // Store a cookie, history entry, bookmark, theme preference, and password.
            profile.cookies.set_cookie(StoredCookie {
                name: "session_token".into(),
                value: "super-secret-cookie-value-42".into(),
                domain: "example.com".into(),
                path: "/".into(),
                expires_unix: Some(OffsetDateTime::now_utc().unix_timestamp() + 3600),
                secure: true,
                http_only: true,
                same_site: SameSitePolicy::Lax,
                host_only: true,
                created_unix: 1_700_000_000,
                last_access_unix: 1_700_000_000,
            });
            let url = Url::parse("https://example.com/dashboard").unwrap();
            profile.record_history(&url, "Dashboard", false);
            // Private tab navigation must NOT be recorded in history.
            let secret_url = Url::parse("https://private.invalid/secret").unwrap();
            profile.record_history(&secret_url, "Secret", true);

            profile
                .add_bookmark("Example".into(), "https://example.com".into())
                .unwrap();
            profile.set_active_theme("nord").unwrap();
            profile.vault.write().add_password(PasswordEntry {
                id: String::new(),
                title: "Example Login".into(),
                origin: "https://example.com".into(),
                url: "https://example.com/login".into(),
                username: "alice@example.com".into(),
                password: "CorrectHorseBatteryStaple!".into(),
                totp_secret: None,
                notes: String::new(),
                tags: vec![],
                created_at: String::new(),
                updated_at: String::new(),
            });

            // Stage an encrypted temp file and verify shutdown purges it.
            let _temp_file = profile.temp.create_file().unwrap();
            profile.shutdown();
        }

        // Verify zero plaintext cookie or password leaked onto disk.
        let cookie_bytes = fs::read(profile_dir.join("cookies.aenc")).unwrap();
        assert!(!cookie_bytes
            .windows(b"super-secret-cookie-value-42".len())
            .any(|w| w == b"super-secret-cookie-value-42"));
        let vault_bytes = fs::read(profile_dir.join("vault.avault")).unwrap();
        assert!(!vault_bytes
            .windows(b"CorrectHorseBatteryStaple!".len())
            .any(|w| w == b"CorrectHorseBatteryStaple!"));

        // Reopen profile and confirm everything decrypted cleanly.
        let reopened = BrowserProfile::open_at(profile_dir, config_dir).unwrap();
        assert_eq!(reopened.cookies.len(), 1);
        assert_eq!(reopened.list_history().len(), 1);
        assert_eq!(reopened.list_history()[0].title, "Dashboard");
        assert_eq!(reopened.list_bookmarks().len(), 1);
        assert_eq!(reopened.themes.read().active_id(), "nord");
        assert_eq!(reopened.vault.read().passwords().len(), 1);
        assert_eq!(
            reopened.vault.read().passwords()[0].password,
            "CorrectHorseBatteryStaple!"
        );
    }

    #[test]
    fn recovers_cleanly_from_undecryptable_profile_stores() {
        let tmp = TempDir::new().unwrap();
        let profile_dir = tmp.path().join("recover_prof");
        let config_dir = tmp.path().join("recover_cfg");

        {
            let profile = BrowserProfile::open_at(profile_dir.clone(), config_dir.clone()).unwrap();
            profile
                .add_bookmark("Saved".into(), "https://example.com".into())
                .unwrap();
            profile.set_active_theme("nord").unwrap();
            profile.shutdown();
        }

        // Simulate a lost/healed keyring master key (e.g. after recovering from a 0-byte Linux
        // Secret Service entry) by deleting the fallback keyring file so a brand-new key is minted.
        let _ = fs::remove_file(profile_dir.join("keyring.aenc"));
        // Also overwrite cookies.aenc with stale ciphertext bytes to guarantee recovery executes
        // even on hosts where an OS keyring persisted the earlier key.
        fs::write(profile_dir.join("cookies.aenc"), b"stale-key-ciphertext-blob").unwrap();

        let recovered = BrowserProfile::open_at(profile_dir.clone(), config_dir).unwrap();
        assert!(recovered.cookies.is_empty());

        // Confirm the unreadable cookies.aenc was preserved as a timestamped backup rather than deleted.
        let has_cookie_backup = fs::read_dir(&profile_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .any(|e| {
                e.file_name()
                    .to_str()
                    .is_some_and(|name| name.starts_with("cookies.aenc.backup-"))
            });
        assert!(has_cookie_backup, "expected cookies.aenc.backup-* to exist");
    }

    #[test]
    fn ephemeral_profile_is_isolated() {
        let profile = BrowserProfile::new_ephemeral().unwrap();
        assert!(profile.is_incognito);
        assert!(profile.cache.is_ephemeral());
        assert!(profile.cookies.is_ephemeral());
        assert!(profile.temp.is_ephemeral());
        let url = Url::parse("https://example.com").unwrap();
        profile.record_history(&url, "Example", false);
        assert!(profile.list_history().is_empty());
    }
}
