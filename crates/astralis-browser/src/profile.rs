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
use std::sync::atomic::{AtomicBool, Ordering};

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

/// Default bookmark folder shown on the horizontal Bookmarks Bar.
pub const DEFAULT_BOOKMARK_FOLDER: &str = "Bookmarks Bar";

/// Encrypted settings key tracking whether the first-run setup wizard has been completed or skipped.
pub const FIRST_RUN_COMPLETED_SETTING_KEY: &str = "first_run_completed";

/// Encrypted settings key storing normalized origins where password save prompts are suppressed.
pub const AUTOFILL_NEVER_SAVE_ORIGINS_SETTING_KEY: &str = "autofill_never_save_origins";

fn default_bookmark_folder() -> String {
    DEFAULT_BOOKMARK_FOLDER.to_string()
}

fn default_bookmark_pinned() -> bool {
    true
}

fn default_visit_count() -> u64 {
    1
}

/// A single browsing history record stored inside the encrypted history KV store.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HistoryEntry {
    pub url: String,
    pub title: String,
    pub visited_at_unix: i64,
    #[serde(default = "default_visit_count")]
    pub visit_count: u64,
}

/// Summary counts returned by [`BrowserProfile::import_bookmarks_batch`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BookmarkImportStats {
    pub imported: usize,
    pub skipped: usize,
}

/// Summary counts returned by [`BrowserProfile::import_history_batch`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HistoryImportStats {
    pub imported: usize,
    pub updated: usize,
    pub skipped: usize,
}

/// An aggregated most-frequently-visited webpage derived from encrypted browsing history.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TopSite {
    pub url: String,
    pub title: String,
    pub host: String,
    pub visit_count: u64,
    pub last_visited_unix: i64,
}

/// Selection of browsing data categories to delete via [`BrowserProfile::clear_browsing_data`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ClearBrowsingDataOptions {
    pub history: bool,
    pub cache: bool,
    pub cookies: bool,
}

/// Summary of which browsing data categories were cleared.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ClearBrowsingDataReport {
    pub history_cleared: bool,
    pub cache_cleared: bool,
    pub cookies_cleared: bool,
}

/// A saved bookmark record stored inside the encrypted bookmarks KV store.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BookmarkEntry {
    pub id: String,
    pub title: String,
    pub url: String,
    pub created_at_unix: i64,
    #[serde(default = "default_bookmark_folder")]
    pub folder: String,
    #[serde(default = "default_bookmark_pinned")]
    pub pinned: bool,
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
    /// In-memory cache of browsing history entries to avoid JSON round-tripping all entries on
    /// every SPA `pushState` navigation or document title update.
    history_cache: RwLock<Vec<HistoryEntry>>,
    /// Tracks whether `history_cache` has in-memory mutations not yet serialized into `self.history`.
    history_dirty: AtomicBool,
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
                            Vault::new()
                        }
                    }
                } else {
                    // Defer creating `vault.avault` until the first credential mutation so fresh
                    // launches avoid a synchronous 64 MiB Argon2id derivation for an empty vault.
                    Vault::new()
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

        let initial_history = if is_incognito {
            Vec::new()
        } else {
            history
                .get_typed::<Vec<HistoryEntry>>("entries")
                .ok()
                .flatten()
                .unwrap_or_default()
        };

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
            history_cache: RwLock::new(initial_history),
            history_dirty: AtomicBool::new(false),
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

    /// Exports all saved passwords as a Chrome/Edge/Brave-compatible RFC 4180 CSV file (`0600` on Unix).
    pub fn export_passwords_csv_file(&self, path: &Path) -> Result<()> {
        self.vault
            .read()
            .export_chrome_csv_file(path)
            .with_context(|| format!("failed to export passwords CSV to '{}'", path.display()))?;
        Ok(())
    }

    /// Exports the current vault payload as canonical Astralis JSON (`0600` on Unix).
    pub fn export_vault_json_file(&self, path: &Path) -> Result<()> {
        self.vault
            .read()
            .export_canonical_json_file(path)
            .with_context(|| format!("failed to export vault JSON to '{}'", path.display()))?;
        Ok(())
    }

    /// Imports passwords from an external browser export (Chrome/Firefox/Safari/Bitwarden/SQLite/AVAULT)
    /// into the vault and persists the updated vault if not incognito.
    pub fn import_passwords_from_file(
        &self,
        path: &Path,
        options: &ImportOptions,
    ) -> Result<ImportReport> {
        let mut effective_options = options.clone();
        if effective_options.avault_passphrase.is_none() {
            effective_options.avault_passphrase = Some(self.vault_passphrase.clone());
        }
        let report = {
            let mut vault = self.vault.write();
            import_file(&mut vault, path, &effective_options)
                .with_context(|| format!("failed to import passwords from '{}'", path.display()))?
        };
        if report.imported > 0 || report.updated > 0 {
            self.save_vault()?;
        }
        Ok(report)
    }

    /// Bulk-imports browsing history entries into the encrypted history store with idempotent
    /// deduplication and top-visited preservation.
    ///
    /// - Filters strictly to canonical `http`/`https` URLs.
    /// - Merges duplicates idempotently (`visit_count = existing.visit_count.max(cand.visit_count)`,
    ///   newest `visited_at_unix`, and newest non-empty title) so re-importing never inflates counts.
    /// - When capping to `MAX_HISTORY_ENTRIES` (2000), preserves the top 200 most-visited sites
    ///   plus the 1,800 most recent other sites, sorted ascending by `visited_at_unix`.
    pub fn import_history_batch(
        &self,
        candidates: Vec<HistoryEntry>,
    ) -> Result<HistoryImportStats> {
        if self.is_incognito {
            return Ok(HistoryImportStats {
                skipped: candidates.len(),
                ..Default::default()
            });
        }
        if candidates.is_empty() {
            return Ok(HistoryImportStats::default());
        }

        // Collapse existing history entries by canonical URL, preserving total visit counts
        // across previously separate non-consecutive visits.
        let mut merged: std::collections::HashMap<String, HistoryEntry> =
            std::collections::HashMap::new();
        for existing in self.list_history() {
            let Some((canonical_url, _host)) = canonicalize_history_url(&existing.url) else {
                continue;
            };
            let visits = existing.visit_count.max(1);
            let trimmed_title = existing.title.trim();
            let has_title = !trimmed_title.is_empty()
                && trimmed_title != existing.url
                && trimmed_title != canonical_url;

            merged
                .entry(canonical_url.clone())
                .and_modify(|acc| {
                    acc.visit_count = acc.visit_count.saturating_add(visits);
                    if existing.visited_at_unix >= acc.visited_at_unix {
                        acc.visited_at_unix = existing.visited_at_unix;
                        if has_title {
                            acc.title = trimmed_title.to_string();
                        }
                    } else if (acc.title.is_empty() || acc.title == acc.url) && has_title {
                        acc.title = trimmed_title.to_string();
                    }
                })
                .or_insert_with(|| HistoryEntry {
                    url: canonical_url.clone(),
                    title: if has_title {
                        trimmed_title.to_string()
                    } else {
                        canonical_url
                    },
                    visited_at_unix: existing.visited_at_unix,
                    visit_count: visits,
                });
        }

        // Pre-merge incoming candidates by canonical URL using idempotent max visit counts so
        // duplicate rows inside a single batch don't double-count stats.
        let mut incoming: std::collections::HashMap<String, HistoryEntry> =
            std::collections::HashMap::new();
        let mut stats = HistoryImportStats::default();
        for cand in candidates {
            let Some((canonical_url, _host)) = canonicalize_history_url(&cand.url) else {
                stats.skipped += 1;
                continue;
            };
            let visits = cand.visit_count.max(1);
            let trimmed_title = cand.title.trim();
            let meaningful_title = (!trimmed_title.is_empty()
                && trimmed_title != cand.url
                && trimmed_title != canonical_url)
                .then(|| trimmed_title.to_string());

            incoming
                .entry(canonical_url.clone())
                .and_modify(|acc| {
                    acc.visit_count = acc.visit_count.max(visits);
                    if cand.visited_at_unix >= acc.visited_at_unix {
                        acc.visited_at_unix = cand.visited_at_unix;
                        if let Some(ref t) = meaningful_title {
                            acc.title = t.clone();
                        }
                    } else if (acc.title.is_empty() || acc.title == acc.url)
                        && let Some(ref t) = meaningful_title
                    {
                        acc.title = t.clone();
                    }
                })
                .or_insert_with(|| HistoryEntry {
                    url: canonical_url.clone(),
                    title: meaningful_title.unwrap_or(canonical_url),
                    visited_at_unix: cand.visited_at_unix,
                    visit_count: visits,
                });
        }

        for (canonical_url, cand) in incoming {
            let cand_has_title = !cand.title.is_empty() && cand.title != canonical_url;
            if let Some(existing) = merged.get_mut(&canonical_url) {
                let mut changed = false;
                let new_visits = existing.visit_count.max(cand.visit_count);
                if new_visits != existing.visit_count {
                    existing.visit_count = new_visits;
                    changed = true;
                }
                let existing_has_title = !existing.title.is_empty() && existing.title != existing.url;
                if cand.visited_at_unix > existing.visited_at_unix {
                    existing.visited_at_unix = cand.visited_at_unix;
                    changed = true;
                    if cand_has_title && existing.title != cand.title {
                        existing.title = cand.title;
                    }
                } else if cand_has_title && !existing_has_title {
                    existing.title = cand.title;
                    changed = true;
                }
                if changed {
                    stats.updated += 1;
                } else {
                    stats.skipped += 1;
                }
            } else {
                merged.insert(canonical_url, cand);
                stats.imported += 1;
            }
        }

        if stats.imported > 0 || stats.updated > 0 {
            let mut entries: Vec<HistoryEntry> = merged.into_values().collect();
            if entries.len() > MAX_HISTORY_ENTRIES {
                const PRESERVED_TOP_VISITED: usize = 200;
                entries.sort_by(|a, b| {
                    b.visit_count
                        .cmp(&a.visit_count)
                        .then_with(|| b.visited_at_unix.cmp(&a.visited_at_unix))
                        .then_with(|| a.url.cmp(&b.url))
                });
                let top_n = PRESERVED_TOP_VISITED.min(entries.len());
                let mut rest = entries.split_off(top_n);
                rest.sort_by(|a, b| {
                    b.visited_at_unix
                        .cmp(&a.visited_at_unix)
                        .then_with(|| b.visit_count.cmp(&a.visit_count))
                        .then_with(|| a.url.cmp(&b.url))
                });
                rest.truncate(MAX_HISTORY_ENTRIES.saturating_sub(top_n));
                entries.extend(rest);
            }
            entries.sort_by(|a, b| {
                a.visited_at_unix
                    .cmp(&b.visited_at_unix)
                    .then_with(|| a.url.cmp(&b.url))
            });
            {
                let mut cache = self.history_cache.write();
                *cache = entries;
                self.history.set_typed("entries", &*cache)?;
                self.history_dirty.store(false, Ordering::Release);
            }
            self.history.save()?;
        }

        Ok(stats)
    }

    /// Records a visited URL into encrypted browsing history unless incognito/private or internal.
    ///
    /// Mutates the in-memory history cache directly without JSON round-tripping all stored entries;
    /// dirty updates are flushed into encrypted disk storage on [`Self::flush_history`] and [`Self::shutdown`].
    pub fn record_history(&self, url: &Url, title: &str, is_private_tab: bool) {
        if self.is_incognito || is_private_tab {
            return;
        }
        let scheme = url.scheme();
        if matches!(
            scheme,
            "about" | "data" | "blob" | "astralis" | "astralis-rpc"
        ) {
            return;
        }
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let trimmed_title = title.trim();
        let resolved_title = if trimmed_title.is_empty() {
            url.as_str().to_string()
        } else {
            trimmed_title.to_string()
        };

        let canonical_new = canonicalize_history_url(url.as_str());
        let mut entries = self.history_cache.write();
        if let Some(last) = entries.last_mut()
            && canonicalize_history_url(&last.url) == canonical_new
            && canonical_new.is_some()
        {
            last.visit_count = last.visit_count.saturating_add(1);
            last.visited_at_unix = now;
            if !trimmed_title.is_empty() && trimmed_title != url.as_str() {
                last.title = resolved_title;
            }
        } else {
            entries.push(HistoryEntry {
                url: url.as_str().to_string(),
                title: resolved_title,
                visited_at_unix: now,
                visit_count: 1,
            });
            if entries.len() > MAX_HISTORY_ENTRIES {
                let drain_count = entries.len() - MAX_HISTORY_ENTRIES;
                entries.drain(0..drain_count);
            }
        }
        self.history_dirty.store(true, Ordering::Release);
    }

    /// Updates the title of the most recent history entry if it matches `url`.
    pub fn update_latest_history_title(&self, url: &Url, title: &str, is_private_tab: bool) {
        if self.is_incognito || is_private_tab || title.trim().is_empty() {
            return;
        }
        let mut entries = self.history_cache.write();
        if let Some(last) = entries.last_mut()
            && last.url == url.as_str()
            && last.title != title
        {
            last.title = title.to_string();
            self.history_dirty.store(true, Ordering::Release);
        }
    }

    /// Serializes any pending in-memory history cache changes into the encrypted history store
    /// and saves it to disk (no-op in incognito mode or when clean).
    pub fn flush_history(&self) -> Result<()> {
        if self.is_incognito {
            return Ok(());
        }
        if self.history_dirty.swap(false, Ordering::AcqRel) {
            let snapshot = self.history_cache.read().clone();
            if let Err(err) = self.history.set_typed("entries", &snapshot) {
                self.history_dirty.store(true, Ordering::Release);
                return Err(err.into());
            }
            if let Err(err) = self.history.save() {
                self.history_dirty.store(true, Ordering::Release);
                return Err(err.into());
            }
        }
        Ok(())
    }

    /// Returns browsing history entries (oldest to newest).
    pub fn list_history(&self) -> Vec<HistoryEntry> {
        self.history_cache.read().clone()
    }

    /// Returns up to `limit` most frequently visited `http`/`https` webpages sorted by
    /// `(visit_count DESC, last_visited_unix DESC)`.
    ///
    /// Canonicalizes URLs by stripping `#fragment` and lowercasing the host, summing
    /// `visit_count` across all matching history entries while preserving the most recent
    /// meaningful title.
    pub fn top_visited_sites(&self, limit: usize) -> Vec<TopSite> {
        if limit == 0 || self.is_incognito {
            return Vec::new();
        }

        struct Agg {
            url: String,
            host: String,
            best_title: Option<String>,
            visit_count: u64,
            last_visited_unix: i64,
            last_order: usize,
        }

        let mut by_key: std::collections::HashMap<String, Agg> = std::collections::HashMap::new();

        {
            let cached = self.history_cache.read();
            for (idx, entry) in cached.iter().enumerate() {
                let Some((canonical_url, host)) = canonicalize_history_url(&entry.url) else {
                    continue;
                };
                let visits = entry.visit_count.max(1);
                let trimmed_title = entry.title.trim();
                let meaningful_title = if !trimmed_title.is_empty()
                    && trimmed_title != entry.url
                    && trimmed_title != canonical_url
                {
                    Some(trimmed_title.to_string())
                } else {
                    None
                };

                by_key
                    .entry(canonical_url.clone())
                    .and_modify(|agg| {
                        agg.visit_count = agg.visit_count.saturating_add(visits);
                        if entry.visited_at_unix > agg.last_visited_unix
                            || (entry.visited_at_unix == agg.last_visited_unix
                                && idx >= agg.last_order)
                        {
                            agg.last_visited_unix = entry.visited_at_unix;
                            agg.last_order = idx;
                            agg.url = canonical_url.clone();
                            if let Some(ref t) = meaningful_title {
                                agg.best_title = Some(t.clone());
                            }
                        } else if agg.best_title.is_none()
                            && let Some(ref t) = meaningful_title
                        {
                            agg.best_title = Some(t.clone());
                        }
                    })
                    .or_insert_with(|| Agg {
                        url: canonical_url,
                        host,
                        best_title: meaningful_title,
                        visit_count: visits,
                        last_visited_unix: entry.visited_at_unix,
                        last_order: idx,
                    });
            }
        }

        let mut ranked: Vec<Agg> = by_key.into_values().collect();
        ranked.sort_by(|a, b| {
            b.visit_count
                .cmp(&a.visit_count)
                .then_with(|| b.last_visited_unix.cmp(&a.last_visited_unix))
                .then_with(|| b.last_order.cmp(&a.last_order))
        });

        ranked
            .into_iter()
            .take(limit)
            .map(|agg| {
                let title = agg.best_title.unwrap_or_else(|| {
                    agg.host
                        .strip_prefix("www.")
                        .unwrap_or(&agg.host)
                        .to_string()
                });
                TopSite {
                    url: agg.url,
                    title,
                    host: agg.host,
                    visit_count: agg.visit_count,
                    last_visited_unix: agg.last_visited_unix,
                }
            })
            .collect()
    }

    /// Clears selected categories of browsing data (history, encrypted cache, encrypted cookies)
    /// and persists updated stores when not in incognito mode.
    pub fn clear_browsing_data(
        &self,
        options: ClearBrowsingDataOptions,
    ) -> Result<ClearBrowsingDataReport> {
        let mut report = ClearBrowsingDataReport::default();
        if options.history {
            self.clear_history()?;
            report.history_cleared = true;
        }
        if options.cache {
            self.cache.clear()?;
            report.cache_cleared = true;
        }
        if options.cookies {
            self.cookies.clear_all();
            if !self.is_incognito {
                self.cookies.save()?;
            }
            report.cookies_cleared = true;
        }
        Ok(report)
    }

    /// Clears all stored browsing history entries and persists the empty store.
    pub fn clear_history(&self) -> Result<()> {
        {
            let mut entries = self.history_cache.write();
            entries.clear();
            self.history.set_typed("entries", &*entries)?;
            self.history_dirty.store(false, Ordering::Release);
        }
        self.history.save()?;
        Ok(())
    }

    /// Removes a specific history entry matching `(url, visited_at_unix)`.
    pub fn remove_history_entry(&self, url: &str, visited_at_unix: i64) -> Result<bool> {
        {
            let mut entries = self.history_cache.write();
            let before = entries.len();
            entries.retain(|e| !(e.url == url && e.visited_at_unix == visited_at_unix));
            if entries.len() == before {
                return Ok(false);
            }
            self.history.set_typed("entries", &*entries)?;
            self.history_dirty.store(false, Ordering::Release);
        }
        self.history.save()?;
        Ok(true)
    }

    /// Adds a bookmark to the default `"Bookmarks Bar"` folder (pinned) in the encrypted store.
    pub fn add_bookmark(&self, title: String, url: String) -> Result<BookmarkEntry> {
        self.add_bookmark_in_folder(title, url, DEFAULT_BOOKMARK_FOLDER.to_string(), true)
    }

    /// Adds a bookmark with explicit folder and pinned state to the encrypted bookmark store.
    pub fn add_bookmark_in_folder(
        &self,
        title: String,
        url: String,
        folder: String,
        pinned: bool,
    ) -> Result<BookmarkEntry> {
        let mut list = self.list_bookmarks();
        let clean_url = url.trim().to_string();
        let clean_title = if title.trim().is_empty() {
            clean_url.clone()
        } else {
            title.trim().to_string()
        };
        let clean_folder = normalize_folder_name(&folder);
        let entry = BookmarkEntry {
            id: uuid::Uuid::new_v4().to_string(),
            title: clean_title,
            url: clean_url,
            created_at_unix: OffsetDateTime::now_utc().unix_timestamp(),
            folder: clean_folder,
            pinned,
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

    /// Returns `true` if `url` matches any saved bookmark (normalized URL comparison).
    pub fn is_bookmarked(&self, url: &str) -> bool {
        let target = normalize_bookmark_url(url);
        if target.is_empty() {
            return false;
        }
        self.list_bookmarks()
            .iter()
            .any(|b| normalize_bookmark_url(&b.url) == target)
    }

    /// Finds the first saved bookmark matching `url`.
    pub fn find_bookmark_by_url(&self, url: &str) -> Option<BookmarkEntry> {
        let target = normalize_bookmark_url(url);
        if target.is_empty() {
            return None;
        }
        self.list_bookmarks()
            .into_iter()
            .find(|b| normalize_bookmark_url(&b.url) == target)
    }

    /// Toggles bookmark state for `url`: removes it if already bookmarked (returning `Ok(None)`),
    /// or adds it pinned in `folder` (defaulting to `"Bookmarks Bar"`, returning `Ok(Some(entry))`).
    pub fn toggle_bookmark(
        &self,
        title: String,
        url: String,
        folder: Option<String>,
    ) -> Result<Option<BookmarkEntry>> {
        if self.is_bookmarked(&url) {
            self.remove_bookmark_by_url(&url)?;
            Ok(None)
        } else {
            let effective_folder = folder.unwrap_or_else(|| DEFAULT_BOOKMARK_FOLDER.to_string());
            let entry = self.add_bookmark_in_folder(title, url, effective_folder, true)?;
            Ok(Some(entry))
        }
    }

    /// Updates an existing bookmark's title, URL, folder, and pinned flag by ID.
    pub fn update_bookmark(
        &self,
        id: &str,
        title: String,
        url: String,
        folder: String,
        pinned: bool,
    ) -> Result<Option<BookmarkEntry>> {
        let mut list = self.list_bookmarks();
        let mut updated = None;
        for entry in &mut list {
            if entry.id == id {
                let clean_url = url.trim().to_string();
                entry.title = if title.trim().is_empty() {
                    clean_url.clone()
                } else {
                    title.trim().to_string()
                };
                entry.url = clean_url;
                entry.folder = normalize_folder_name(&folder);
                entry.pinned = pinned;
                updated = Some(entry.clone());
                break;
            }
        }
        if updated.is_some() {
            self.bookmarks.set_typed("entries", &list)?;
            self.bookmarks.save()?;
        }
        Ok(updated)
    }

    /// Updates only the `pinned` flag for the bookmark with `id`.
    pub fn set_bookmark_pinned(&self, id: &str, pinned: bool) -> Result<bool> {
        let mut list = self.list_bookmarks();
        let mut found = false;
        for entry in &mut list {
            if entry.id == id {
                entry.pinned = pinned;
                found = true;
                break;
            }
        }
        if found {
            self.bookmarks.set_typed("entries", &list)?;
            self.bookmarks.save()?;
        }
        Ok(found)
    }

    /// Removes a bookmark by its unique ID.
    pub fn remove_bookmark_by_id(&self, id: &str) -> Result<bool> {
        let mut list = self.list_bookmarks();
        let before = list.len();
        list.retain(|b| b.id != id);
        if list.len() == before {
            return Ok(false);
        }
        self.bookmarks.set_typed("entries", &list)?;
        self.bookmarks.save()?;
        Ok(true)
    }

    /// Removes all bookmarks matching `url` (normalized URL comparison).
    pub fn remove_bookmark_by_url(&self, url: &str) -> Result<bool> {
        let target = normalize_bookmark_url(url);
        let mut list = self.list_bookmarks();
        let before = list.len();
        list.retain(|b| normalize_bookmark_url(&b.url) != target);
        if list.len() == before {
            return Ok(false);
        }
        self.bookmarks.set_typed("entries", &list)?;
        self.bookmarks.save()?;
        Ok(true)
    }

    /// Returns a sorted, deduplicated list of bookmark folder names (with `"Bookmarks Bar"` first).
    pub fn list_bookmark_folders(&self) -> Vec<String> {
        let mut folders: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        folders.insert(DEFAULT_BOOKMARK_FOLDER.to_string());
        for entry in self.list_bookmarks() {
            let folder = normalize_folder_name(&entry.folder);
            if !folder.is_empty() {
                folders.insert(folder);
            }
        }
        let mut out = Vec::with_capacity(folders.len());
        if folders.remove(DEFAULT_BOOKMARK_FOLDER) {
            out.push(DEFAULT_BOOKMARK_FOLDER.to_string());
        }
        out.extend(folders);
        out
    }

    /// Exports all bookmarks in standard Netscape Bookmark File HTML format.
    pub fn export_bookmarks_html(&self) -> String {
        let bookmarks = self.list_bookmarks();
        let now = OffsetDateTime::now_utc().unix_timestamp();

        let mut grouped: BTreeMap<String, Vec<&BookmarkEntry>> = BTreeMap::new();
        for bm in &bookmarks {
            let folder = normalize_folder_name(&bm.folder);
            grouped.entry(folder).or_default().push(bm);
        }

        let mut out = String::from(
            "<!DOCTYPE NETSCAPE-Bookmark-file-1>\n\
             <!-- This is an automatically generated file.\n\
                  It will be read and overwritten.\n\
                  DO NOT EDIT! -->\n\
             <META HTTP-EQUIV=\"Content-Type\" CONTENT=\"text/html; charset=UTF-8\">\n\
             <TITLE>Bookmarks</TITLE>\n\
             <H1>Bookmarks</H1>\n\
             <DL><p>\n",
        );

        // Always emit Bookmarks Bar first when present.
        if let Some(bar_items) = grouped.remove(DEFAULT_BOOKMARK_FOLDER) {
            out.push_str(&format!(
                "    <DT><H3 ADD_DATE=\"{now}\" LAST_MODIFIED=\"{now}\" PERSONAL_TOOLBAR_FOLDER=\"true\">{}</H3>\n    <DL><p>\n",
                escape_html_text(DEFAULT_BOOKMARK_FOLDER),
            ));
            for bm in bar_items {
                out.push_str(&format!(
                    "        <DT><A HREF=\"{}\" ADD_DATE=\"{}\" DATA-PINNED=\"{}\">{}</A>\n",
                    escape_html_text(&bm.url),
                    bm.created_at_unix,
                    bm.pinned,
                    escape_html_text(&bm.title),
                ));
            }
            out.push_str("    </DL><p>\n");
        }

        for (folder, items) in grouped {
            if folder.is_empty() {
                for bm in items {
                    out.push_str(&format!(
                        "    <DT><A HREF=\"{}\" ADD_DATE=\"{}\" DATA-PINNED=\"{}\">{}</A>\n",
                        escape_html_text(&bm.url),
                        bm.created_at_unix,
                        bm.pinned,
                        escape_html_text(&bm.title),
                    ));
                }
            } else {
                out.push_str(&format!(
                    "    <DT><H3 ADD_DATE=\"{now}\" LAST_MODIFIED=\"{now}\">{}</H3>\n    <DL><p>\n",
                    escape_html_text(&folder),
                ));
                for bm in items {
                    out.push_str(&format!(
                        "        <DT><A HREF=\"{}\" ADD_DATE=\"{}\" DATA-PINNED=\"{}\">{}</A>\n",
                        escape_html_text(&bm.url),
                        bm.created_at_unix,
                        bm.pinned,
                        escape_html_text(&bm.title),
                    ));
                }
                out.push_str("    </DL><p>\n");
            }
        }

        out.push_str("</DL><p>\n");
        out
    }

    /// Bulk-imports bookmarks into the encrypted bookmarks store in a single atomic save.
    ///
    /// Deduplicates via [`normalize_bookmark_url`], rejects empty URLs and unsafe active schemes
    /// (`javascript:`, `vbscript:`, `data:`), and normalizes folder names.
    pub fn import_bookmarks_batch(
        &self,
        candidates: Vec<BookmarkEntry>,
    ) -> Result<BookmarkImportStats> {
        if candidates.is_empty() {
            return Ok(BookmarkImportStats::default());
        }

        let mut list = self.list_bookmarks();
        let mut seen: std::collections::HashSet<String> = list
            .iter()
            .map(|b| normalize_bookmark_url(&b.url))
            .filter(|u| !u.is_empty())
            .collect();
        let now = OffsetDateTime::now_utc().unix_timestamp();

        let mut stats = BookmarkImportStats::default();
        for mut candidate in candidates {
            candidate.url = candidate.url.trim().to_string();
            if !is_safe_bookmark_url(&candidate.url) {
                stats.skipped += 1;
                continue;
            }
            let norm = normalize_bookmark_url(&candidate.url);
            if norm.is_empty() || !seen.insert(norm) {
                stats.skipped += 1;
                continue;
            }
            if candidate.id.trim().is_empty() {
                candidate.id = uuid::Uuid::new_v4().to_string();
            }
            let trimmed_title = candidate.title.trim();
            candidate.title = if trimmed_title.is_empty() {
                candidate.url.clone()
            } else {
                trimmed_title.to_string()
            };
            candidate.folder = normalize_folder_name(&candidate.folder);
            if candidate.created_at_unix <= 0 {
                candidate.created_at_unix = now;
            }
            list.push(candidate);
            stats.imported += 1;
        }

        if stats.imported > 0 {
            self.bookmarks.set_typed("entries", &list)?;
            self.bookmarks.save()?;
        }
        Ok(stats)
    }

    /// Imports bookmarks from standard Netscape Bookmark File HTML format.
    ///
    /// Preserves folder hierarchy, skips unsafe `javascript:`/`vbscript:`/`data:` entries and
    /// duplicate URLs, persists to the encrypted bookmarks store, and returns the count
    /// of newly imported bookmarks.
    pub fn import_bookmarks_html(&self, html: &str) -> Result<usize> {
        let parsed = parse_netscape_bookmarks_html(html);
        self.import_bookmarks_batch(parsed).map(|s| s.imported)
    }

    /// Returns `true` when the first-run setup wizard should NOT be shown automatically.
    ///
    /// Always returns `true` for ephemeral/incognito profiles, when persisted as `true`, OR for
    /// existing upgraded profiles that already contain saved settings, bookmarks, history, or
    /// vault credentials.
    pub fn first_run_completed(&self) -> bool {
        if self.is_incognito {
            return true;
        }
        if let Ok(Some(flag)) = self
            .settings
            .get_typed::<bool>(FIRST_RUN_COMPLETED_SETTING_KEY)
        {
            return flag;
        }
        if !self.settings.is_empty()
            || !self.list_bookmarks().is_empty()
            || !self.history_cache.read().is_empty()
        {
            return true;
        }
        let vault = self.vault.read();
        !vault.passwords().is_empty() || !vault.passkeys().is_empty()
    }

    /// Persists whether the first-run onboarding wizard has been completed or dismissed.
    pub fn set_first_run_completed(&self, completed: bool) -> Result<()> {
        if self.is_incognito {
            return Ok(());
        }
        self.settings
            .set_typed(FIRST_RUN_COMPLETED_SETTING_KEY, &completed)?;
        self.settings.save()?;
        Ok(())
    }

    /// Returns normalized origins for which the user chose "Never save passwords for this site".
    pub fn autofill_never_save_origins(&self) -> Vec<String> {
        self.settings
            .get_typed::<Vec<String>>(AUTOFILL_NEVER_SAVE_ORIGINS_SETTING_KEY)
            .ok()
            .flatten()
            .unwrap_or_default()
    }

    /// Returns `true` if password save prompts are blocked for `origin` (after origin normalization).
    pub fn is_autofill_save_blocked(&self, origin: &str) -> bool {
        let target = normalize_autofill_origin_key(origin);
        if target.is_empty() {
            return false;
        }
        self.autofill_never_save_origins()
            .iter()
            .any(|stored| normalize_autofill_origin_key(stored) == target)
    }

    /// Adds `origin` (normalized) to the encrypted autofill never-save blocklist.
    ///
    /// No-op in incognito/ephemeral mode so private browsing origins are never persisted.
    pub fn add_autofill_never_save_origin(&self, origin: &str) -> Result<()> {
        if self.is_incognito {
            return Ok(());
        }
        let target = normalize_autofill_origin_key(origin);
        if target.is_empty() {
            return Ok(());
        }
        let mut origins = self.autofill_never_save_origins();
        if !origins
            .iter()
            .any(|stored| normalize_autofill_origin_key(stored) == target)
        {
            origins.push(target);
            origins.sort();
            origins.dedup();
            self.settings
                .set_typed(AUTOFILL_NEVER_SAVE_ORIGINS_SETTING_KEY, &origins)?;
            self.settings.save()?;
        }
        Ok(())
    }

    /// Removes `origin` (normalized) from the encrypted autofill never-save blocklist.
    ///
    /// Returns `Ok(true)` if an entry was removed, or `Ok(false)` if not present / incognito.
    pub fn remove_autofill_never_save_origin(&self, origin: &str) -> Result<bool> {
        if self.is_incognito {
            return Ok(false);
        }
        let target = normalize_autofill_origin_key(origin);
        if target.is_empty() {
            return Ok(false);
        }
        let mut origins = self.autofill_never_save_origins();
        let before = origins.len();
        origins.retain(|stored| normalize_autofill_origin_key(stored) != target);
        if origins.len() == before {
            return Ok(false);
        }
        self.settings
            .set_typed(AUTOFILL_NEVER_SAVE_ORIGINS_SETTING_KEY, &origins)?;
        self.settings.save()?;
        Ok(true)
    }

    /// Returns the persisted Bookmarks Bar visibility preference (`None` if never explicitly set).
    pub fn bookmarks_bar_visible(&self) -> Option<bool> {
        self.settings
            .get_typed::<bool>("bookmarks_bar_visible")
            .ok()
            .flatten()
    }

    /// Persists the Bookmarks Bar visibility preference in the encrypted settings store.
    pub fn set_bookmarks_bar_visible(&self, visible: bool) {
        let _ = self.settings.set_typed("bookmarks_bar_visible", &visible);
        if !self.is_incognito {
            let _ = self.settings.save();
        }
    }

    /// Returns an optional user-configured Widevine CDM library path from encrypted settings.
    pub fn widevine_cdm_path(&self) -> Option<String> {
        self.settings
            .get_typed::<String>(crate::drm::WIDEVINE_CDM_SETTING_KEY)
            .ok()
            .flatten()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    /// Saves or clears the optional user-configured Widevine CDM library path in encrypted settings.
    pub fn set_widevine_cdm_path(&self, path: Option<&str>) {
        match path.map(str::trim).filter(|s| !s.is_empty()) {
            Some(clean) => {
                let _ = self
                    .settings
                    .set_typed(crate::drm::WIDEVINE_CDM_SETTING_KEY, &clean.to_string());
            }
            None => {
                self.settings.remove(crate::drm::WIDEVINE_CDM_SETTING_KEY);
            }
        }
        if !self.is_incognito {
            let _ = self.settings.save();
        }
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
            self.history_cache.write().clear();
            self.history_dirty.store(false, Ordering::Release);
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
            if self.history_dirty.swap(false, Ordering::AcqRel) {
                let snapshot = self.history_cache.read().clone();
                if let Err(err) = self.history.set_typed("entries", &snapshot) {
                    warn!("Failed to serialize cached history on shutdown: {err}");
                }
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
            let should_save_vault = self.vault_path.as_ref().is_some_and(|p| p.exists()) || {
                let v = self.vault.read();
                !v.passwords().is_empty() || !v.passkeys().is_empty()
            };
            if should_save_vault
                && let Err(err) = self.save_vault()
            {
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

fn normalize_autofill_origin_key(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Ok(parsed) = Url::parse(trimmed) {
        let norm = astralis_vault::normalize_origin(&parsed);
        if !norm.is_empty() {
            return norm;
        }
    }
    trimmed.to_ascii_lowercase()
}

fn ext_storage_key_name(ext_id: &str, area: StorageArea) -> String {
    format!("ext:{ext_id}:{}", area.as_str())
}

fn canonicalize_history_url(raw: &str) -> Option<(String, String)> {
    let mut parsed = Url::parse(raw.trim()).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    let host = parsed.host_str()?.to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    parsed.set_fragment(None);
    Some((parsed.as_str().to_string(), host))
}

/// Normalizes a bookmark URL for reliable equality & deduplication comparisons.
pub fn normalize_bookmark_url(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    Url::parse(trimmed)
        .map(|u| u.as_str().to_string())
        .unwrap_or_else(|_| trimmed.to_string())
}

/// Returns `true` if `raw` is a non-empty bookmark URL that does not use an unsafe active scheme
/// (`javascript:`, `vbscript:`, or `data:`).
pub fn is_safe_bookmark_url(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    if let Ok(parsed) = Url::parse(trimmed) {
        return !matches!(
            parsed.scheme().to_ascii_lowercase().as_str(),
            "javascript" | "vbscript" | "data" | "place"
        );
    }
    let lower = trimmed.to_ascii_lowercase();
    !lower.starts_with("javascript:")
        && !lower.starts_with("vbscript:")
        && !lower.starts_with("data:")
        && !lower.starts_with("place:")
}

fn normalize_folder_name(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        DEFAULT_BOOKMARK_FOLDER.to_string()
    } else {
        trimmed.to_string()
    }
}

fn escape_html_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn unescape_html_entities(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(amp_idx) = rest.find('&') {
        out.push_str(&rest[..amp_idx]);
        let after_amp = &rest[amp_idx + 1..];
        if let Some(semi_idx) = after_amp.find(';') {
            let entity = &after_amp[..semi_idx];
            let decoded = match entity {
                "amp" => Some("&".to_string()),
                "lt" => Some("<".to_string()),
                "gt" => Some(">".to_string()),
                "quot" => Some("\"".to_string()),
                "apos" | "#39" | "#x27" | "#X27" => Some("'".to_string()),
                "nbsp" => Some(" ".to_string()),
                _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                    u32::from_str_radix(&entity[2..], 16)
                        .ok()
                        .and_then(char::from_u32)
                        .map(|c| c.to_string())
                }
                _ if entity.starts_with('#') => entity[1..]
                    .parse::<u32>()
                    .ok()
                    .and_then(char::from_u32)
                    .map(|c| c.to_string()),
                _ => None,
            };
            if let Some(ch) = decoded {
                out.push_str(&ch);
                rest = &after_amp[semi_idx + 1..];
                continue;
            }
        }
        out.push('&');
        rest = after_amp;
    }
    out.push_str(rest);
    out
}

/// Extracts an HTML attribute value (case-insensitive attribute name) from an opening tag's attributes slice.
fn extract_html_attr(attrs: &str, attr_name: &str) -> Option<String> {
    let bytes = attrs.as_bytes();
    let target = attr_name.to_ascii_lowercase();
    let mut i = 0usize;

    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let name_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'>'
        {
            i += 1;
        }
        let name = attrs[name_start..i].to_ascii_lowercase();

        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let val = if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let quote = bytes[i];
                i += 1;
                let v_start = i;
                while i < bytes.len() && bytes[i] != quote {
                    i += 1;
                }
                let v = &attrs[v_start..i];
                if i < bytes.len() && bytes[i] == quote {
                    i += 1;
                }
                Some(v)
            } else {
                let v_start = i;
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' {
                    i += 1;
                }
                Some(&attrs[v_start..i])
            }
        } else {
            None
        };

        if name == target {
            return val.map(unescape_html_entities);
        }
    }
    None
}

/// Parses standard Netscape Bookmark File HTML (Chrome/Firefox/Safari/Astralis format)
/// into [`BookmarkEntry`] records preserving folder hierarchy and timestamps.
pub fn parse_netscape_bookmarks_html(html: &str) -> Vec<BookmarkEntry> {
    let mut results = Vec::new();
    let mut folder_stack: Vec<(String, bool)> = Vec::new();
    let mut pending_folder: Option<(String, bool)> = None;
    let now = OffsetDateTime::now_utc().unix_timestamp();

    let mut pos = 0usize;
    while let Some(rel_lt) = html[pos..].find('<') {
        let lt = pos + rel_lt;
        let Some(rel_gt) = html[lt + 1..].find('>') else {
            break;
        };
        let gt = lt + 1 + rel_gt;
        let tag_content = html[lt + 1..gt].trim();
        pos = gt + 1;

        if tag_content.is_empty() || tag_content.starts_with('!') || tag_content.starts_with('?') {
            continue;
        }

        let is_closing = tag_content.starts_with('/');
        let tag_body = if is_closing {
            tag_content[1..].trim()
        } else {
            tag_content
        };
        let (raw_tag_name, attrs) = match tag_body.find(|c: char| c.is_ascii_whitespace()) {
            Some(idx) => (&tag_body[..idx], &tag_body[idx..]),
            None => (tag_body, ""),
        };
        let tag_name = raw_tag_name.to_ascii_lowercase();

        match (is_closing, tag_name.as_str()) {
            (false, "h3") => {
                // Capture folder title until matching `</h3>` (case-insensitive).
                let rest = &html[pos..];
                let end_idx = find_closing_tag_ci(rest, "h3").unwrap_or(rest.len());
                let raw_name = rest[..end_idx].trim();
                let folder_name = unescape_html_entities(raw_name);
                let is_toolbar = extract_html_attr(attrs, "personal_toolbar_folder")
                    .is_some_and(|v| v.eq_ignore_ascii_case("true"))
                    || folder_name.eq_ignore_ascii_case(DEFAULT_BOOKMARK_FOLDER);
                if !folder_name.is_empty() {
                    pending_folder = Some((folder_name, is_toolbar));
                }
            }
            (false, "dl") => {
                if let Some(folder) = pending_folder.take() {
                    folder_stack.push(folder);
                } else {
                    // Top-level `<DL>` container before any `<H3>`.
                    folder_stack.push((String::new(), false));
                }
            }
            (true, "dl") => {
                folder_stack.pop();
            }
            (false, "a") => {
                let Some(href) = extract_html_attr(attrs, "href") else {
                    continue;
                };
                let href = href.trim().to_string();
                let lower_href = href.to_ascii_lowercase();
                if href.is_empty()
                    || lower_href.starts_with("javascript:")
                    || lower_href.starts_with("vbscript:")
                {
                    continue;
                }

                let rest = &html[pos..];
                let end_idx = find_closing_tag_ci(rest, "a").unwrap_or(0);
                let title_raw = rest[..end_idx].trim();
                let title = {
                    let unescaped = unescape_html_entities(title_raw);
                    if unescaped.is_empty() {
                        href.clone()
                    } else {
                        unescaped
                    }
                };

                let created_at_unix = extract_html_attr(attrs, "add_date")
                    .and_then(|s| s.trim().parse::<i64>().ok())
                    .unwrap_or(now);

                let active_folder = folder_stack
                    .iter()
                    .rev()
                    .find(|(name, _)| !name.is_empty())
                    .cloned();
                let (folder, in_toolbar) = match active_folder {
                    Some((name, is_bar)) => (name, is_bar),
                    None => (DEFAULT_BOOKMARK_FOLDER.to_string(), true),
                };

                let pinned = match extract_html_attr(attrs, "data-pinned") {
                    Some(v) => v.eq_ignore_ascii_case("true"),
                    None => in_toolbar || folder.eq_ignore_ascii_case(DEFAULT_BOOKMARK_FOLDER),
                };

                results.push(BookmarkEntry {
                    id: uuid::Uuid::new_v4().to_string(),
                    title,
                    url: href,
                    created_at_unix,
                    folder,
                    pinned,
                });
            }
            _ => {}
        }
    }

    results
}

fn find_closing_tag_ci(haystack: &str, tag_name: &str) -> Option<usize> {
    let needle = format!("</{}", tag_name.to_ascii_lowercase());
    let lower = haystack.to_ascii_lowercase();
    let idx = lower.find(&needle)?;
    // Ensure tag ends cleanly with whitespace or `>`.
    let after = idx + needle.len();
    if after < lower.len()
        && (lower.as_bytes()[after] == b'>' || lower.as_bytes()[after].is_ascii_whitespace())
    {
        Some(idx)
    } else {
        None
    }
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

    #[test]
    fn bookmark_entry_deserializes_legacy_json_without_folder_or_pinned() {
        let legacy_json = r#"{
            "id": "bm-1",
            "title": "Servo",
            "url": "https://servo.org",
            "created_at_unix": 1700000000
        }"#;
        let parsed: BookmarkEntry = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(parsed.id, "bm-1");
        assert_eq!(parsed.title, "Servo");
        assert_eq!(parsed.folder, DEFAULT_BOOKMARK_FOLDER);
        assert!(parsed.pinned);
    }

    #[test]
    fn bookmarks_crud_folders_pin_toggle_and_remove_by_url() {
        let profile = BrowserProfile::new_ephemeral().unwrap();
        assert!(!profile.is_bookmarked("https://rust-lang.org"));

        // Toggle on -> creates pinned entry in Bookmarks Bar.
        let created = profile
            .toggle_bookmark("Rust".into(), "https://rust-lang.org".into(), None)
            .unwrap()
            .expect("should create bookmark");
        assert_eq!(created.folder, DEFAULT_BOOKMARK_FOLDER);
        assert!(created.pinned);
        assert!(profile.is_bookmarked("https://rust-lang.org/"));

        // Add bookmark in custom folder, unpinned.
        let dev = profile
            .add_bookmark_in_folder(
                "MDN Web Docs".into(),
                "https://developer.mozilla.org/en-US/".into(),
                "Reference".into(),
                false,
            )
            .unwrap();
        assert_eq!(dev.folder, "Reference");
        assert!(!dev.pinned);

        // Folder listing always has Bookmarks Bar first followed by sorted custom folders.
        assert_eq!(
            profile.list_bookmark_folders(),
            vec!["Bookmarks Bar".to_string(), "Reference".to_string()]
        );

        // Update bookmark title, folder, and pinned flag.
        let updated = profile
            .update_bookmark(
                &dev.id,
                "MDN".into(),
                "https://developer.mozilla.org/".into(),
                "Web Dev".into(),
                true,
            )
            .unwrap()
            .expect("should update");
        assert_eq!(updated.title, "MDN");
        assert_eq!(updated.folder, "Web Dev");
        assert!(updated.pinned);

        // Unpin via set_bookmark_pinned.
        assert!(profile.set_bookmark_pinned(&dev.id, false).unwrap());
        assert!(!profile.find_bookmark_by_url("https://developer.mozilla.org").unwrap().pinned);

        // Toggle off removes existing bookmark.
        let toggled_off = profile
            .toggle_bookmark("Rust".into(), "https://rust-lang.org/".into(), None)
            .unwrap();
        assert!(toggled_off.is_none());
        assert!(!profile.is_bookmarked("https://rust-lang.org"));

        // Remove by URL removes remaining bookmark.
        assert!(profile.remove_bookmark_by_url("https://developer.mozilla.org/").unwrap());
        assert!(profile.list_bookmarks().is_empty());
    }

    #[test]
    fn bookmarks_netscape_html_export_import_roundtrip() {
        let src = BrowserProfile::new_ephemeral().unwrap();
        src.add_bookmark_in_folder(
            "Rust & Cargo".into(),
            "https://www.rust-lang.org/?a=1&b=2".into(),
            "Bookmarks Bar".into(),
            true,
        )
        .unwrap();
        src.add_bookmark_in_folder(
            "Servo Engine".into(),
            "https://servo.org/".into(),
            "Browsers".into(),
            false,
        )
        .unwrap();
        src.add_bookmark_in_folder(
            "Wasm <Features>".into(),
            "https://webassembly.org/features/".into(),
            "Browsers".into(),
            true,
        )
        .unwrap();

        let html = src.export_bookmarks_html();
        assert!(html.contains("<!DOCTYPE NETSCAPE-Bookmark-file-1>"));
        assert!(html.contains("PERSONAL_TOOLBAR_FOLDER=\"true\""));
        assert!(html.contains("Rust &amp; Cargo"));
        assert!(html.contains("Wasm &lt;Features&gt;"));

        let dst = BrowserProfile::new_ephemeral().unwrap();
        let count = dst.import_bookmarks_html(&html).unwrap();
        assert_eq!(count, 3);

        // Re-importing the same file should skip duplicates.
        assert_eq!(dst.import_bookmarks_html(&html).unwrap(), 0);

        let imported = dst.list_bookmarks();
        assert_eq!(imported.len(), 3);
        let rust = dst
            .find_bookmark_by_url("https://www.rust-lang.org/?a=1&b=2")
            .unwrap();
        assert_eq!(rust.title, "Rust & Cargo");
        assert_eq!(rust.folder, "Bookmarks Bar");
        assert!(rust.pinned);

        let servo = dst.find_bookmark_by_url("https://servo.org/").unwrap();
        assert_eq!(servo.folder, "Browsers");
        assert!(!servo.pinned);

        let wasm = dst
            .find_bookmark_by_url("https://webassembly.org/features/")
            .unwrap();
        assert_eq!(wasm.title, "Wasm <Features>");
        assert_eq!(wasm.folder, "Browsers");
        assert!(wasm.pinned);

        // Unsafe javascript: links must be skipped on import.
        let unsafe_html = r#"<DL><DT><A HREF="javascript:alert(1)">Evil</A><DT><A HREF="https://safe.example/">Safe</A></DL>"#;
        assert_eq!(dst.import_bookmarks_html(unsafe_html).unwrap(), 1);
        assert!(dst.is_bookmarked("https://safe.example/"));
        assert!(!dst.is_bookmarked("javascript:alert(1)"));
    }

    #[test]
    fn history_clear_remove_and_title_update() {
        let tmp = TempDir::new().unwrap();
        let profile = BrowserProfile::open_at(
            tmp.path().join("hist_prof"),
            tmp.path().join("hist_cfg"),
        )
        .unwrap();

        let u1 = Url::parse("https://example.com/one").unwrap();
        let u2 = Url::parse("https://example.com/two").unwrap();
        profile.record_history(&u1, "", false);
        profile.update_latest_history_title(&u1, "Page One", false);
        profile.record_history(&u2, "Page Two", false);

        let entries = profile.list_history();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].title, "Page One");
        assert_eq!(entries[1].title, "Page Two");

        assert!(
            profile
                .remove_history_entry(&entries[0].url, entries[0].visited_at_unix)
                .unwrap()
        );
        assert_eq!(profile.list_history().len(), 1);

        profile.clear_history().unwrap();
        assert!(profile.list_history().is_empty());

        // Verify bookmarks bar preference persistence.
        assert_eq!(profile.bookmarks_bar_visible(), None);
        profile.set_bookmarks_bar_visible(true);
        assert_eq!(profile.bookmarks_bar_visible(), Some(true));
    }

    #[test]
    fn history_entry_deserializes_legacy_json_without_visit_count() {
        let legacy_json = r#"{
            "url": "https://servo.org/",
            "title": "Servo",
            "visited_at_unix": 1700000000
        }"#;
        let parsed: HistoryEntry = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(parsed.url, "https://servo.org/");
        assert_eq!(parsed.title, "Servo");
        assert_eq!(parsed.visited_at_unix, 1_700_000_000);
        assert_eq!(parsed.visit_count, 1);
    }

    #[test]
    fn top_visited_sites_ranks_top_five_and_canonicalizes_urls() {
        let tmp = TempDir::new().unwrap();
        let profile = BrowserProfile::open_at(
            tmp.path().join("top_sites_prof"),
            tmp.path().join("top_sites_cfg"),
        )
        .unwrap();

        // Internal astralis:// URLs must be ignored by history & top sites.
        profile.record_history(&Url::parse("astralis://newtab").unwrap(), "New Tab", false);
        profile.record_history(&Url::parse("astralis://settings").unwrap(), "Settings", false);
        assert!(profile.list_history().is_empty());

        // Seed 6 distinct sites with varying visit counts, fragments, and host casing.
        let s1 = Url::parse("https://Rust-Lang.org/").unwrap();
        let s1_frag = Url::parse("https://rust-lang.org/#install").unwrap();
        let s2 = Url::parse("https://servo.org/").unwrap();
        let s3 = Url::parse("https://developer.mozilla.org/en-US/").unwrap();
        let s4 = Url::parse("https://github.com/").unwrap();
        let s5 = Url::parse("https://thetest.com/tests/browser").unwrap();
        let s6 = Url::parse("https://testyourbrowser.com/").unwrap();

        // Visit s1 5 times (mixed consecutive + non-consecutive + fragment + casing).
        profile.record_history(&s1, "Rust Programming Language", false);
        profile.record_history(&s1_frag, "Rust Programming Language", false);
        profile.record_history(&s2, "Servo", false);
        profile.record_history(&s1, "Rust Programming Language", false);
        profile.record_history(&s1, "Rust Programming Language", false);
        profile.record_history(&s1_frag, "Rust Programming Language", false);

        // Visit s2 3 more times (total 4).
        for _ in 0..3 {
            profile.record_history(&s2, "Servo Engine", false);
        }
        // Visit s3 3 times.
        for _ in 0..3 {
            profile.record_history(&s3, "MDN Web Docs", false);
        }
        // Visit s4 2 times.
        for _ in 0..2 {
            profile.record_history(&s4, "GitHub", false);
        }
        // Visit s5 2 times (later than s4, so breaks tie ahead of s4 or right alongside).
        for _ in 0..2 {
            profile.record_history(&s5, "TheTest Browser", false);
        }
        // Visit s6 1 time (should be excluded from top 5).
        profile.record_history(&s6, "Test Your Browser", false);

        let top5 = profile.top_visited_sites(5);
        assert_eq!(top5.len(), 5);
        assert_eq!(top5[0].url, "https://rust-lang.org/");
        assert_eq!(top5[0].host, "rust-lang.org");
        assert_eq!(top5[0].visit_count, 5);
        assert_eq!(top5[0].title, "Rust Programming Language");

        assert_eq!(top5[1].url, "https://servo.org/");
        assert_eq!(top5[1].visit_count, 4);
        assert_eq!(top5[1].title, "Servo Engine");

        assert_eq!(top5[2].url, "https://developer.mozilla.org/en-US/");
        assert_eq!(top5[2].visit_count, 3);

        assert_eq!(top5[3].url, "https://thetest.com/tests/browser");
        assert_eq!(top5[3].visit_count, 2);

        assert_eq!(top5[4].url, "https://github.com/");
        assert_eq!(top5[4].visit_count, 2);
    }

    #[test]
    fn clear_browsing_data_and_widevine_cdm_setting_work() {
        let tmp = TempDir::new().unwrap();
        let profile = BrowserProfile::open_at(
            tmp.path().join("cbd_prof"),
            tmp.path().join("cbd_cfg"),
        )
        .unwrap();

        profile.record_history(&Url::parse("https://example.com/").unwrap(), "Example", false);
        profile.cookies.set_cookie(StoredCookie {
            name: "sid".into(),
            value: "abc".into(),
            domain: "example.com".into(),
            path: "/".into(),
            expires_unix: None,
            secure: true,
            http_only: true,
            same_site: SameSitePolicy::Lax,
            host_only: true,
            created_unix: 1_700_000_000,
            last_access_unix: 1_700_000_000,
        });
        assert_eq!(profile.list_history().len(), 1);
        assert_eq!(profile.cookies.len(), 1);

        let report = profile
            .clear_browsing_data(ClearBrowsingDataOptions {
                history: true,
                cache: true,
                cookies: true,
            })
            .unwrap();
        assert!(report.history_cleared);
        assert!(report.cache_cleared);
        assert!(report.cookies_cleared);
        assert!(profile.list_history().is_empty());
        assert_eq!(profile.cookies.len(), 0);

        assert_eq!(profile.widevine_cdm_path(), None);
        profile.set_widevine_cdm_path(Some("/opt/widevine/libwidevinecdm.so"));
        assert_eq!(
            profile.widevine_cdm_path().as_deref(),
            Some("/opt/widevine/libwidevinecdm.so")
        );
        profile.set_widevine_cdm_path(Some("   "));
        assert_eq!(profile.widevine_cdm_path(), None);
    }

    #[test]
    fn first_run_completed_persists_and_skips_upgraded_and_incognito_profiles() {
        // 1. Ephemeral/incognito profiles always skip the first-run wizard.
        let incog = BrowserProfile::new_ephemeral().unwrap();
        assert!(incog.first_run_completed());
        incog.set_first_run_completed(false).unwrap();
        assert!(incog.first_run_completed());

        // 2. Fresh persistent profile starts with first_run_completed == false and does NOT
        // eagerly write an empty `vault.avault` via Argon2id on open.
        let tmp = TempDir::new().unwrap();
        let fresh_dir = tmp.path().join("fresh_prof");
        let fresh_cfg = tmp.path().join("fresh_cfg");
        {
            let fresh = BrowserProfile::open_at(fresh_dir.clone(), fresh_cfg.clone()).unwrap();
            assert!(!fresh.first_run_completed());
            assert!(
                !fresh_dir.join("vault.avault").exists(),
                "fresh empty profile should defer Argon2id vault creation until first write"
            );
            fresh.set_first_run_completed(true).unwrap();
            assert!(fresh.first_run_completed());
        }

        // Re-opening preserves `first_run_completed == true`.
        let reopened = BrowserProfile::open_at(fresh_dir, fresh_cfg).unwrap();
        assert!(reopened.first_run_completed());

        // 3. Existing upgraded profile with pre-existing bookmarks/settings/history (without
        // `first_run_completed` key set) automatically reports `first_run_completed() == true`.
        let upgraded_dir = tmp.path().join("upgraded_prof");
        let upgraded_cfg = tmp.path().join("upgraded_cfg");
        {
            let p = BrowserProfile::open_at(upgraded_dir.clone(), upgraded_cfg.clone()).unwrap();
            p.add_bookmark("Existing".into(), "https://servo.org/".into())
                .unwrap();
        }
        let upgraded = BrowserProfile::open_at(upgraded_dir, upgraded_cfg).unwrap();
        assert!(upgraded.first_run_completed());
    }

    #[test]
    fn import_bookmarks_batch_and_history_batch_are_idempotent_and_preserve_top_visited() {
        let tmp = TempDir::new().unwrap();
        let profile = BrowserProfile::open_at(
            tmp.path().join("batch_prof"),
            tmp.path().join("batch_cfg"),
        )
        .unwrap();

        // Bookmarks batch: skips unsafe schemes & duplicate URLs.
        let bm_candidates = vec![
            BookmarkEntry {
                id: String::new(),
                title: "Rust".into(),
                url: "https://www.rust-lang.org/".into(),
                created_at_unix: 1_700_000_000,
                folder: "Bookmarks Bar".into(),
                pinned: true,
            },
            BookmarkEntry {
                id: String::new(),
                title: "Evil JS".into(),
                url: "javascript:alert(1)".into(),
                created_at_unix: 1_700_000_001,
                folder: "Bookmarks Bar".into(),
                pinned: false,
            },
            BookmarkEntry {
                id: String::new(),
                title: "Evil Data".into(),
                url: "data:text/html,<script>alert(1)</script>".into(),
                created_at_unix: 1_700_000_002,
                folder: "Bookmarks Bar".into(),
                pinned: false,
            },
            BookmarkEntry {
                id: String::new(),
                title: "Rust Dup".into(),
                url: "https://www.rust-lang.org".into(),
                created_at_unix: 1_700_000_003,
                folder: "Other".into(),
                pinned: false,
            },
        ];
        let bm_stats1 = profile.import_bookmarks_batch(bm_candidates.clone()).unwrap();
        assert_eq!(bm_stats1.imported, 1);
        assert_eq!(bm_stats1.skipped, 3);
        let bm_stats2 = profile.import_bookmarks_batch(bm_candidates).unwrap();
        assert_eq!(bm_stats2.imported, 0);
        assert_eq!(bm_stats2.skipped, 4);

        // History batch: over MAX_HISTORY_ENTRIES (2000), older high-visit top-5 sites MUST be preserved!
        let mut hist_candidates = Vec::new();
        for rank in 0..5u64 {
            hist_candidates.push(HistoryEntry {
                url: format!("https://top{rank}.example.org/"),
                title: format!("Top Site {rank}"),
                visited_at_unix: 1_600_000_000 + rank as i64,
                visit_count: 500 - rank * 20,
            });
        }
        // Add 2,100 newer single-visit sites that would evict older entries under naive FIFO trimming.
        for i in 0..2_100i64 {
            hist_candidates.push(HistoryEntry {
                url: format!("https://recent-{i}.example.com/page"),
                title: format!("Recent {i}"),
                visited_at_unix: 1_700_000_000 + i,
                visit_count: 1,
            });
        }
        let h1 = profile.import_history_batch(hist_candidates.clone()).unwrap();
        assert_eq!(h1.imported, 2_105);
        assert_eq!(profile.list_history().len(), MAX_HISTORY_ENTRIES);

        let top5 = profile.top_visited_sites(5);
        assert_eq!(top5.len(), 5);
        assert_eq!(top5[0].url, "https://top0.example.org/");
        assert_eq!(top5[0].visit_count, 500);
        assert_eq!(top5[4].url, "https://top4.example.org/");
        assert_eq!(top5[4].visit_count, 420);

        // Re-importing the exact top-5 entries is 100% idempotent (counts do not double).
        let h2 = profile
            .import_history_batch(hist_candidates[..5].to_vec())
            .unwrap();
        assert_eq!(h2.imported, 0);
        assert_eq!(h2.updated, 0);
        assert_eq!(h2.skipped, 5);
        assert_eq!(profile.top_visited_sites(5)[0].visit_count, 500);
    }

    #[test]
    fn autofill_never_save_origins_persists_normalizes_and_skips_incognito() {
        // Incognito must never store or persist blocked origins.
        let incog = BrowserProfile::new_ephemeral().unwrap();
        incog
            .add_autofill_never_save_origin("https://secret.example/login")
            .unwrap();
        assert!(incog.autofill_never_save_origins().is_empty());
        assert!(!incog.is_autofill_save_blocked("https://secret.example"));

        // Persistent profile normalizes URL/origin casing/ports, deduplicates, and reloads from disk.
        let tmp = TempDir::new().unwrap();
        let prof_dir = tmp.path().join("autofill_prof");
        let cfg_dir = tmp.path().join("autofill_cfg");
        {
            let p = BrowserProfile::open_at(prof_dir.clone(), cfg_dir.clone()).unwrap();
            assert!(!p.is_autofill_save_blocked("https://bank.example"));
            p.add_autofill_never_save_origin("https://Bank.Example:443/login")
                .unwrap();
            // Duplicate with different path/casing must not duplicate entries
            p.add_autofill_never_save_origin("https://bank.example/other")
                .unwrap();
            p.add_autofill_never_save_origin("http://localhost:3000/auth")
                .unwrap();

            assert_eq!(
                p.autofill_never_save_origins(),
                vec![
                    "http://localhost:3000".to_string(),
                    "https://bank.example".to_string()
                ]
            );
            assert!(p.is_autofill_save_blocked("https://bank.example"));
            assert!(p.is_autofill_save_blocked("https://BANK.EXAMPLE/account"));
            assert!(p.is_autofill_save_blocked("http://localhost:3000"));
            assert!(!p.is_autofill_save_blocked("http://localhost:8080"));
            assert!(!p.is_autofill_save_blocked(""));
        }

        // Reopen from encrypted settings on disk
        let reopened = BrowserProfile::open_at(prof_dir, cfg_dir).unwrap();
        assert!(reopened.is_autofill_save_blocked("https://bank.example"));
        assert!(reopened.is_autofill_save_blocked("http://localhost:3000"));
        assert!(
            reopened
                .remove_autofill_never_save_origin("https://bank.example/anything")
                .unwrap()
        );
        assert!(!reopened.is_autofill_save_blocked("https://bank.example"));
        assert!(reopened.is_autofill_save_blocked("http://localhost:3000"));
    }

    #[test]
    fn history_cache_flushes_cleanly_and_persists_across_reopen() {
        let tmp = TempDir::new().unwrap();
        let prof_dir = tmp.path().join("hcache_prof");
        let cfg_dir = tmp.path().join("hcache_cfg");
        {
            let p = BrowserProfile::open_at(prof_dir.clone(), cfg_dir.clone()).unwrap();
            let u = Url::parse("https://spa.example/step1").unwrap();
            p.record_history(&u, "", false);
            p.update_latest_history_title(&u, "SPA Step 1", false);
            assert_eq!(p.list_history().len(), 1);
            assert_eq!(p.list_history()[0].title, "SPA Step 1");
            p.flush_history().unwrap();
        }
        let reopened = BrowserProfile::open_at(prof_dir, cfg_dir).unwrap();
        let list = reopened.list_history();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].url, "https://spa.example/step1");
        assert_eq!(list[0].title, "SPA Step 1");
    }
}

