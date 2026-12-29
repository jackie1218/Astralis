//! Cross-platform browser auto-discovery and profile importer for Astralis.
//!
//! Discovers installed Chromium-family browsers (Google Chrome, Chromium, Brave, Microsoft Edge,
//! Vivaldi, Opera — including Linux Snap and Flatpak sandboxes), Gecko-family browsers (Firefox,
//! LibreWolf, Waterfox), and Safari (macOS), and imports bookmarks, browsing history, and saved
//! passwords safely without locking live browser databases or leaking temporary copies on disk.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use astralis_storage::crypto::secure_delete_file;
use astralis_vault::{
    ChromiumBrowserBrand, ImportConflictPolicy, ImportOptions, import_chromium_sqlite_path,
    import_file, local_state_has_app_bound_key, resolve_chromium_import_options,
};
use rusqlite::{Connection, OpenFlags};
use serde_json::Value;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::profile::{
    BookmarkEntry, BrowserProfile, DEFAULT_BOOKMARK_FOLDER, HistoryEntry, is_safe_bookmark_url,
};

/// Seconds between WebKit/Windows FILETIME epoch (1601-01-01) and Unix epoch (1970-01-01).
const WEBKIT_TO_UNIX_EPOCH_SECS: i64 = 11_644_473_600;
/// Seconds between Unix epoch (1970-01-01) and macOS Core Data / CFAbsoluteTime epoch (2001-01-01).
const MAC_ABSOLUTE_TO_UNIX_EPOCH_SECS: i64 = 978_307_200;
/// Chromium login SQLite database filenames ordered newest/primary first (Edge uses `Login Data New`).
const CHROMIUM_LOGIN_DB_CANDIDATES: &[&str] = &[
    "Login Data New",
    "Login Data For Account New",
    "Login Data",
    "Login Data For Account",
];

/// Supported Gecko-engine browser brands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GeckoBrand {
    Firefox,
    LibreWolf,
    Waterfox,
}

/// High-level browser engine family of a discovered profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BrowserFamily {
    Chromium(ChromiumBrowserBrand),
    Gecko(GeckoBrand),
    Safari,
}

/// Metadata and file paths for an external browser profile found on the local machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectedBrowserProfile {
    pub id: String,
    pub family: BrowserFamily,
    pub browser_name: String,
    pub profile_dir: PathBuf,
    pub user_data_dir: PathBuf,
    pub profile_name: String,
    pub account_email: Option<String>,
    pub is_default: bool,
    pub bookmarks_path: Option<PathBuf>,
    pub history_path: Option<PathBuf>,
    pub logins_paths: Vec<PathBuf>,
    pub bookmarks_count: Option<usize>,
    pub history_count: Option<usize>,
    pub passwords_count: Option<usize>,
    pub passwords_note: Option<String>,
}

impl DetectedBrowserProfile {
    /// Human-readable display heading combining browser and profile names.
    pub fn display_title(&self) -> String {
        if self.profile_name.eq_ignore_ascii_case(&self.browser_name)
            || self.profile_name.is_empty()
        {
            self.browser_name.clone()
        } else {
            format!("{} — {}", self.browser_name, self.profile_name)
        }
    }

    /// Rough total item count used to rank the best default profile to pre-select.
    pub fn estimated_total_items(&self) -> usize {
        self.bookmarks_count.unwrap_or(0)
            + self.history_count.unwrap_or(0)
            + self.passwords_count.unwrap_or(0)
    }
}

/// Result of passively scanning the local machine for installed browsers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiscoveryResult {
    pub profiles: Vec<DetectedBrowserProfile>,
    pub safari_fda_blocked: bool,
}

/// Per-profile category checkboxes selected by the user before starting an import.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProfileImportSelection {
    pub import_bookmarks: bool,
    pub import_history: bool,
    pub import_passwords: bool,
}

impl Default for ProfileImportSelection {
    fn default() -> Self {
        Self {
            import_bookmarks: true,
            import_history: true,
            import_passwords: true,
        }
    }
}

/// Aggregated import counts and actionable warnings returned after importing browser profiles.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BrowserImportSummary {
    pub bookmarks_imported: usize,
    pub bookmarks_skipped: usize,
    pub history_imported: usize,
    pub history_updated: usize,
    pub passwords_imported: usize,
    pub passwords_skipped: usize,
    pub passwords_locked_app_bound: usize,
    pub passwords_locked_keyring: usize,
    pub passwords_failed: usize,
    pub warnings: Vec<String>,
}

impl BrowserImportSummary {
    pub fn total_imported(&self) -> usize {
        self.bookmarks_imported
            + self.history_imported
            + self.history_updated
            + self.passwords_imported
    }
}

/// RAII WAL-safe snapshot of a live SQLite database (plus optional `-wal` and `-shm` sidecars)
/// isolated inside a `0700` temporary directory.
///
/// Copying all sidecars and making the isolated copy writable allows SQLite to replay committed
/// WAL frames cleanly even while Chrome, Edge, Brave, or Firefox holds an active write lock.
/// On [`Drop`], every file inside the snapshot directory is securely zero-overwritten and unlinked
/// via [`astralis_storage::crypto::secure_delete_file`].
pub struct SecureSqliteSnapshot {
    temp_dir: PathBuf,
    db_copy: PathBuf,
    copied_files: Vec<PathBuf>,
}

impl SecureSqliteSnapshot {
    /// Creates an isolated copy of `src_db` (and its optional `-wal` / `-shm` sidecars).
    pub fn new(src_db: &Path, scratch_parent: Option<&Path>) -> Result<Self> {
        if !src_db.is_file() {
            return Err(anyhow!(
                "SQLite database '{}' does not exist",
                src_db.display()
            ));
        }

        let base_parent = scratch_parent
            .filter(|p| p.is_dir())
            .map(Path::to_path_buf)
            .unwrap_or_else(std::env::temp_dir);
        let temp_dir =
            base_parent.join(format!("astralis-sqlite-snap-{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&temp_dir).with_context(|| {
            format!(
                "failed to create snapshot directory '{}'",
                temp_dir.display()
            )
        })?;
        restrict_dir_mode(&temp_dir);

        let file_name = src_db
            .file_name()
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| std::ffi::OsStr::new("db.sqlite"));
        let db_copy = temp_dir.join(file_name);

        if let Err(err) = copy_sqlite_file_shared(src_db, &db_copy) {
            let _ = fs::remove_dir_all(&temp_dir);
            return Err(err).with_context(|| {
                format!("failed to snapshot SQLite database '{}'", src_db.display())
            });
        }
        make_copy_writable_restricted(&db_copy);

        let mut copied_files = vec![db_copy.clone()];
        // Copy only `-wal` (never `-shm`): SQLite holds mandatory Win32 byte-range locks on
        // `-shm` during active WAL connections, and automatically rebuilds `-shm` from `-wal`
        // when opening the isolated copy read-write.
        let src_wal = append_os_suffix(src_db, "-wal");
        if src_wal.is_file() {
            let dst_wal = append_os_suffix(&db_copy, "-wal");
            if copy_sqlite_file_shared(&src_wal, &dst_wal).is_ok() {
                make_copy_writable_restricted(&dst_wal);
                copied_files.push(dst_wal);
            }
        }

        Ok(Self {
            temp_dir,
            db_copy,
            copied_files,
        })
    }

    /// Path to the isolated database copy inside the private snapshot directory.
    pub fn db_path(&self) -> &Path {
        &self.db_copy
    }

    /// Opens a `rusqlite::Connection` against the isolated snapshot, replaying WAL frames cleanly
    /// and falling back to immutable read-only mode if the database cannot be opened read-write.
    pub fn open_connection(&self) -> Result<Connection> {
        let rw_flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        if let Ok(conn) = Connection::open_with_flags(&self.db_copy, rw_flags) {
            let _ = conn.busy_timeout(Duration::from_secs(2));
            return Ok(conn);
        }

        let ro_flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        if let Ok(conn) = Connection::open_with_flags(&self.db_copy, ro_flags) {
            let _ = conn.busy_timeout(Duration::from_secs(2));
            return Ok(conn);
        }

        let uri = sqlite_immutable_uri(&self.db_copy);
        let uri_flags = OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(uri, uri_flags).with_context(|| {
            format!(
                "failed to open isolated SQLite snapshot '{}'",
                self.db_copy.display()
            )
        })?;
        let _ = conn.busy_timeout(Duration::from_secs(2));
        Ok(conn)
    }
}

impl Drop for SecureSqliteSnapshot {
    fn drop(&mut self) {
        if let Ok(entries) = fs::read_dir(&self.temp_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_file() && secure_delete_file(&path).is_err() {
                    let _ = fs::remove_file(&path);
                }
            }
        }
        for path in &self.copied_files {
            if path.exists() && secure_delete_file(path).is_err() {
                let _ = fs::remove_file(path);
            }
        }
        let _ = fs::remove_dir_all(&self.temp_dir);
    }
}

fn append_os_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os = OsString::from(path.as_os_str());
    os.push(suffix);
    PathBuf::from(os)
}

fn copy_sqlite_file_shared(src: &Path, dst: &Path) -> std::io::Result<()> {
    use std::io::Write;
    let mut src_opts = fs::OpenOptions::new();
    src_opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
        src_opts.share_mode(0x1 | 0x2 | 0x4);
    }
    let mut reader = src_opts.open(src)?;
    let mut writer = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(dst)?;
    std::io::copy(&mut reader, &mut writer)?;
    writer.flush()?;
    Ok(())
}

fn restrict_dir_mode(dir: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
}

fn make_copy_writable_restricted(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        #[allow(clippy::permissions_set_readonly_false)]
        if let Ok(meta) = fs::metadata(path) {
            let mut perms = meta.permissions();
            if perms.readonly() {
                perms.set_readonly(false);
                let _ = fs::set_permissions(path, perms);
            }
        }
    }
}

fn sqlite_immutable_uri(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('\\', "/");
    let mut encoded = String::with_capacity(raw.len() + 24);
    encoded.push_str("file:");
    if !raw.starts_with('/') {
        encoded.push_str("///");
    } else {
        encoded.push_str("//");
    }
    for ch in raw.chars() {
        match ch {
            '%' => encoded.push_str("%25"),
            '?' => encoded.push_str("%3F"),
            '#' => encoded.push_str("%23"),
            ' ' => encoded.push_str("%20"),
            _ => encoded.push(ch),
        }
    }
    encoded.push_str("?immutable=1");
    encoded
}

/// Passively discovers installed browser profiles across Linux, macOS, and Windows.
///
/// Never triggers OS keyring prompts or macOS Keychain authorization dialogs.
pub fn discover_installed_browsers(scratch_parent: Option<&Path>) -> DiscoveryResult {
    let mut result = DiscoveryResult::default();
    let mut seen_dirs: HashSet<PathBuf> = HashSet::new();

    let mut chromium_roots: Vec<(ChromiumBrowserBrand, &str, PathBuf, bool)> = Vec::new();
    let mut gecko_roots: Vec<(GeckoBrand, &str, PathBuf)> = Vec::new();

    #[cfg(target_os = "linux")]
    {
        if let Some(cfg) = dirs::config_dir() {
            chromium_roots.push((
                ChromiumBrowserBrand::Chrome,
                "Google Chrome",
                cfg.join("google-chrome"),
                false,
            ));
            chromium_roots.push((
                ChromiumBrowserBrand::ChromeBeta,
                "Google Chrome Beta",
                cfg.join("google-chrome-beta"),
                false,
            ));
            chromium_roots.push((
                ChromiumBrowserBrand::ChromeCanary,
                "Google Chrome Unstable",
                cfg.join("google-chrome-unstable"),
                false,
            ));
            chromium_roots.push((
                ChromiumBrowserBrand::Chromium,
                "Chromium",
                cfg.join("chromium"),
                false,
            ));
            chromium_roots.push((
                ChromiumBrowserBrand::Brave,
                "Brave",
                cfg.join("BraveSoftware/Brave-Browser"),
                false,
            ));
            chromium_roots.push((
                ChromiumBrowserBrand::Edge,
                "Microsoft Edge",
                cfg.join("microsoft-edge"),
                false,
            ));
            chromium_roots.push((
                ChromiumBrowserBrand::Vivaldi,
                "Vivaldi",
                cfg.join("vivaldi"),
                false,
            ));
            chromium_roots.push((
                ChromiumBrowserBrand::Opera,
                "Opera",
                cfg.join("opera"),
                true,
            ));
            // Firefox 147+ XDG config directory (`~/.config/mozilla/firefox`).
            gecko_roots.push((
                GeckoBrand::Firefox,
                "Mozilla Firefox",
                cfg.join("mozilla/firefox"),
            ));
        }
        if let Some(home) = dirs::home_dir() {
            // Snap & Flatpak Chromium-family roots
            chromium_roots.push((
                ChromiumBrowserBrand::Chrome,
                "Google Chrome (Flatpak)",
                home.join(".var/app/com.google.Chrome/config/google-chrome"),
                false,
            ));
            chromium_roots.push((
                ChromiumBrowserBrand::Chromium,
                "Chromium (Snap)",
                home.join("snap/chromium/common/chromium"),
                false,
            ));
            chromium_roots.push((
                ChromiumBrowserBrand::Chromium,
                "Chromium (Flatpak)",
                home.join(".var/app/org.chromium.Chromium/config/chromium"),
                false,
            ));
            chromium_roots.push((
                ChromiumBrowserBrand::Brave,
                "Brave (Snap)",
                home.join("snap/brave/current/.config/BraveSoftware/Brave-Browser"),
                false,
            ));
            chromium_roots.push((
                ChromiumBrowserBrand::Brave,
                "Brave (Flatpak)",
                home.join(".var/app/com.brave.Browser/config/BraveSoftware/Brave-Browser"),
                false,
            ));
            chromium_roots.push((
                ChromiumBrowserBrand::Edge,
                "Microsoft Edge (Flatpak)",
                home.join(".var/app/com.microsoft.Edge/config/microsoft-edge"),
                false,
            ));
            chromium_roots.push((
                ChromiumBrowserBrand::Vivaldi,
                "Vivaldi (Flatpak)",
                home.join(".var/app/com.vivaldi.Vivaldi/config/vivaldi"),
                false,
            ));
            chromium_roots.push((
                ChromiumBrowserBrand::Opera,
                "Opera (Snap)",
                home.join("snap/opera/current/.config/opera"),
                true,
            ));

            // Gecko roots (native, Snap, Flatpak — including Firefox 147+ XDG Flatpak layout)
            gecko_roots.push((
                GeckoBrand::Firefox,
                "Mozilla Firefox",
                home.join(".mozilla/firefox"),
            ));
            gecko_roots.push((
                GeckoBrand::Firefox,
                "Mozilla Firefox (Snap)",
                home.join("snap/firefox/common/.mozilla/firefox"),
            ));
            gecko_roots.push((
                GeckoBrand::Firefox,
                "Mozilla Firefox (Flatpak)",
                home.join(".var/app/org.mozilla.firefox/config/mozilla/firefox"),
            ));
            gecko_roots.push((
                GeckoBrand::Firefox,
                "Mozilla Firefox (Flatpak)",
                home.join(".var/app/org.mozilla.firefox/.mozilla/firefox"),
            ));
            gecko_roots.push((GeckoBrand::LibreWolf, "LibreWolf", home.join(".librewolf")));
            gecko_roots.push((
                GeckoBrand::LibreWolf,
                "LibreWolf (Flatpak)",
                home.join(".var/app/io.gitlab.librewolf-community/.librewolf"),
            ));
            gecko_roots.push((GeckoBrand::Waterfox, "Waterfox", home.join(".waterfox")));
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Some(home) = dirs::home_dir() {
            let app_support = home.join("Library/Application Support");
            chromium_roots.push((
                ChromiumBrowserBrand::Chrome,
                "Google Chrome",
                app_support.join("Google/Chrome"),
                false,
            ));
            chromium_roots.push((
                ChromiumBrowserBrand::ChromeBeta,
                "Google Chrome Beta",
                app_support.join("Google/Chrome Beta"),
                false,
            ));
            chromium_roots.push((
                ChromiumBrowserBrand::ChromeCanary,
                "Google Chrome Canary",
                app_support.join("Google/Chrome Canary"),
                false,
            ));
            chromium_roots.push((
                ChromiumBrowserBrand::Chromium,
                "Chromium",
                app_support.join("Chromium"),
                false,
            ));
            chromium_roots.push((
                ChromiumBrowserBrand::Brave,
                "Brave",
                app_support.join("BraveSoftware/Brave-Browser"),
                false,
            ));
            chromium_roots.push((
                ChromiumBrowserBrand::Edge,
                "Microsoft Edge",
                app_support.join("Microsoft Edge"),
                false,
            ));
            chromium_roots.push((
                ChromiumBrowserBrand::Vivaldi,
                "Vivaldi",
                app_support.join("Vivaldi"),
                false,
            ));
            chromium_roots.push((
                ChromiumBrowserBrand::Opera,
                "Opera",
                app_support.join("com.operasoftware.Opera"),
                true,
            ));
            chromium_roots.push((
                ChromiumBrowserBrand::Opera,
                "Opera GX",
                app_support.join("com.operasoftware.OperaGX"),
                true,
            ));

            gecko_roots.push((
                GeckoBrand::Firefox,
                "Mozilla Firefox",
                app_support.join("Firefox"),
            ));
            gecko_roots.push((
                GeckoBrand::LibreWolf,
                "LibreWolf",
                app_support.join("LibreWolf"),
            ));
            gecko_roots.push((
                GeckoBrand::Waterfox,
                "Waterfox",
                app_support.join("Waterfox"),
            ));

            let safari_dir = home.join("Library/Safari");
            let (safari_profile, fda_blocked) =
                discover_safari_profile_in_dir(&safari_dir, scratch_parent);
            result.safari_fda_blocked = fda_blocked;
            if let Some(prof) = safari_profile {
                let canon = fs::canonicalize(&prof.profile_dir)
                    .unwrap_or_else(|_| prof.profile_dir.clone());
                if seen_dirs.insert(canon) {
                    result.profiles.push(prof);
                }
            }
        }
    }

    #[cfg(target_os = "windows")]
    {
        if let Some(local_app) = dirs::data_local_dir() {
            chromium_roots.push((
                ChromiumBrowserBrand::Chrome,
                "Google Chrome",
                local_app.join("Google/Chrome/User Data"),
                false,
            ));
            chromium_roots.push((
                ChromiumBrowserBrand::ChromeBeta,
                "Google Chrome Beta",
                local_app.join("Google/Chrome Beta/User Data"),
                false,
            ));
            chromium_roots.push((
                ChromiumBrowserBrand::ChromeCanary,
                "Google Chrome SxS",
                local_app.join("Google/Chrome SxS/User Data"),
                false,
            ));
            chromium_roots.push((
                ChromiumBrowserBrand::Chromium,
                "Chromium",
                local_app.join("Chromium/User Data"),
                false,
            ));
            chromium_roots.push((
                ChromiumBrowserBrand::Brave,
                "Brave",
                local_app.join("BraveSoftware/Brave-Browser/User Data"),
                false,
            ));
            chromium_roots.push((
                ChromiumBrowserBrand::Edge,
                "Microsoft Edge",
                local_app.join("Microsoft/Edge/User Data"),
                false,
            ));
            chromium_roots.push((
                ChromiumBrowserBrand::Vivaldi,
                "Vivaldi",
                local_app.join("Vivaldi/User Data"),
                false,
            ));
            // Microsoft Store (MSIX) packaged Firefox profile root.
            gecko_roots.push((
                GeckoBrand::Firefox,
                "Mozilla Firefox (Microsoft Store)",
                local_app.join(
                    "Packages/Mozilla.Firefox_n80bbvh6b1yt2/LocalCache/Roaming/Mozilla/Firefox",
                ),
            ));
        }
        if let Some(roaming_app) = dirs::data_dir() {
            chromium_roots.push((
                ChromiumBrowserBrand::Opera,
                "Opera",
                roaming_app.join("Opera Software/Opera Stable"),
                true,
            ));
            chromium_roots.push((
                ChromiumBrowserBrand::Opera,
                "Opera GX",
                roaming_app.join("Opera Software/Opera GX Stable"),
                true,
            ));
            gecko_roots.push((
                GeckoBrand::Firefox,
                "Mozilla Firefox",
                roaming_app.join("Mozilla/Firefox"),
            ));
            gecko_roots.push((
                GeckoBrand::LibreWolf,
                "LibreWolf",
                roaming_app.join("LibreWolf"),
            ));
            gecko_roots.push((
                GeckoBrand::Waterfox,
                "Waterfox",
                roaming_app.join("Waterfox"),
            ));
        }
    }

    for (brand, name, root, allow_root_as_profile) in chromium_roots {
        for prof in discover_chromium_profiles_in_root(
            brand,
            name,
            &root,
            allow_root_as_profile,
            scratch_parent,
        ) {
            let canon =
                fs::canonicalize(&prof.profile_dir).unwrap_or_else(|_| prof.profile_dir.clone());
            if seen_dirs.insert(canon) {
                result.profiles.push(prof);
            }
        }
    }

    for (brand, name, root) in gecko_roots {
        for prof in discover_gecko_profiles_in_root(brand, name, &root, scratch_parent) {
            let canon =
                fs::canonicalize(&prof.profile_dir).unwrap_or_else(|_| prof.profile_dir.clone());
            if seen_dirs.insert(canon) {
                result.profiles.push(prof);
            }
        }
    }

    // Put default profiles with the most data first for clean UX ordering.
    result.profiles.sort_by(|a, b| {
        b.is_default
            .cmp(&a.is_default)
            .then_with(|| b.estimated_total_items().cmp(&a.estimated_total_items()))
            .then_with(|| a.browser_name.cmp(&b.browser_name))
            .then_with(|| a.profile_name.cmp(&b.profile_name))
    });

    result
}

/// Discovers Chromium-family profiles under `user_data_dir` without touching OS keyrings.
pub fn discover_chromium_profiles_in_root(
    brand: ChromiumBrowserBrand,
    browser_name: &str,
    user_data_dir: &Path,
    allow_root_as_profile: bool,
    scratch_parent: Option<&Path>,
) -> Vec<DetectedBrowserProfile> {
    if !user_data_dir.is_dir() {
        return Vec::new();
    }

    let local_state_bytes = fs::read(user_data_dir.join("Local State")).ok();
    let has_app_bound_key = local_state_bytes
        .as_deref()
        .is_some_and(local_state_has_app_bound_key);
    let local_state_json: Option<Value> = local_state_bytes
        .as_deref()
        .and_then(|b| serde_json::from_slice(b).ok());

    let last_used = local_state_json
        .as_ref()
        .and_then(|v| v.get("profile"))
        .and_then(|p| p.get("last_used"))
        .and_then(Value::as_str)
        .map(str::to_string);

    let info_cache = local_state_json
        .as_ref()
        .and_then(|v| v.get("profile"))
        .and_then(|p| p.get("info_cache"))
        .and_then(Value::as_object);

    let mut dir_names: BTreeSet<String> = BTreeSet::new();
    if let Some(cache) = info_cache {
        for key in cache.keys() {
            if !is_ignored_chromium_profile_dir(key) {
                dir_names.insert(key.clone());
            }
        }
    }
    if let Ok(entries) = fs::read_dir(user_data_dir) {
        for entry in entries.flatten() {
            if !entry.path().is_dir() {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            if !is_ignored_chromium_profile_dir(&name)
                && (name == "Default" || name.starts_with("Profile "))
            {
                dir_names.insert(name);
            }
        }
    }

    let mut ordered_dirs: Vec<String> = Vec::with_capacity(dir_names.len());
    if dir_names.remove("Default") {
        ordered_dirs.push("Default".to_string());
    }
    ordered_dirs.extend(dir_names);

    let mut out = Vec::new();
    for dir_name in ordered_dirs {
        let profile_dir = user_data_dir.join(&dir_name);
        if !profile_dir.is_dir() {
            continue;
        }
        let meta = info_cache
            .and_then(|c| c.get(&dir_name))
            .and_then(Value::as_object);
        let profile_name = meta
            .and_then(|m| {
                m.get("name")
                    .or_else(|| m.get("shortcut_name"))
                    .or_else(|| m.get("gaia_name"))
                    .and_then(Value::as_str)
            })
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&dir_name)
            .to_string();
        let account_email = meta
            .and_then(|m| m.get("user_name").and_then(Value::as_str))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let is_default = match last_used.as_deref() {
            Some(lu) => lu == dir_name,
            None => dir_name == "Default",
        };

        if let Some(detected) = inspect_chromium_profile_dir(
            brand,
            browser_name,
            user_data_dir,
            &profile_dir,
            profile_name,
            account_email,
            is_default,
            has_app_bound_key,
            scratch_parent,
        ) {
            out.push(detected);
        }
    }

    // Opera stores its default profile directly inside `user_data_dir` rather than a `Default/`
    // child. Also inspect root if discovered sub-profiles lack login databases while root has one.
    let root_has_logins = allow_root_as_profile
        && !out.iter().any(|p| !p.logins_paths.is_empty())
        && CHROMIUM_LOGIN_DB_CANDIDATES.iter().any(|candidate| {
            let p = user_data_dir.join(candidate);
            p.is_file() && fs::metadata(&p).is_ok_and(|m| m.len() > 0)
        });
    if allow_root_as_profile && (out.is_empty() || root_has_logins) {
        let root_profile_name = if out.is_empty() {
            "Default".to_string()
        } else {
            "Default (Profile Root)".to_string()
        };
        if let Some(detected) = inspect_chromium_profile_dir(
            brand,
            browser_name,
            user_data_dir,
            user_data_dir,
            root_profile_name,
            None,
            out.is_empty(),
            has_app_bound_key,
            scratch_parent,
        ) {
            out.push(detected);
        }
    }

    out
}

fn is_ignored_chromium_profile_dir(name: &str) -> bool {
    matches!(
        name,
        "System Profile" | "Guest Profile" | "Crashpad" | "GrShaderCache" | "ShaderCache"
    )
}

#[allow(clippy::too_many_arguments)]
fn inspect_chromium_profile_dir(
    brand: ChromiumBrowserBrand,
    browser_name: &str,
    user_data_dir: &Path,
    profile_dir: &Path,
    profile_name: String,
    account_email: Option<String>,
    is_default: bool,
    has_app_bound_key: bool,
    scratch_parent: Option<&Path>,
) -> Option<DetectedBrowserProfile> {
    let bookmarks_path = profile_dir.join("Bookmarks");
    let bookmarks_path = bookmarks_path.is_file().then_some(bookmarks_path);

    let history_path = profile_dir.join("History");
    let history_path = history_path.is_file().then_some(history_path);

    let mut logins_paths = Vec::new();
    for candidate in CHROMIUM_LOGIN_DB_CANDIDATES {
        let p = profile_dir.join(candidate);
        if p.is_file() && fs::metadata(&p).is_ok_and(|m| m.len() > 0) {
            logins_paths.push(p);
        }
    }

    if bookmarks_path.is_none() && history_path.is_none() && logins_paths.is_empty() {
        return None;
    }

    let bookmarks_count = bookmarks_path
        .as_deref()
        .and_then(|p| read_chromium_bookmarks(p).ok())
        .map(|v| v.len());
    let history_count = history_path
        .as_deref()
        .and_then(|p| count_chromium_history(p, scratch_parent).ok());
    let passwords_count = if logins_paths.is_empty() {
        None
    } else {
        let mut total = 0usize;
        let mut any_ok = false;
        for lp in &logins_paths {
            if let Ok(c) = count_chromium_logins(lp, scratch_parent) {
                total += c;
                any_ok = true;
            }
        }
        any_ok.then_some(total)
    };

    let passwords_note = if has_app_bound_key && !logins_paths.is_empty() {
        Some(
            "Windows App-Bound Encryption (v20) detected; any locked passwords can be imported via 'Import Chrome CSV / File…'."
                .to_string(),
        )
    } else {
        None
    };

    Some(DetectedBrowserProfile {
        id: format!("chromium:{browser_name}:{}", profile_dir.display()),
        family: BrowserFamily::Chromium(brand),
        browser_name: browser_name.to_string(),
        profile_dir: profile_dir.to_path_buf(),
        user_data_dir: user_data_dir.to_path_buf(),
        profile_name,
        account_email,
        is_default,
        bookmarks_path,
        history_path,
        logins_paths,
        bookmarks_count,
        history_count,
        passwords_count,
        passwords_note,
    })
}

/// Discovers Gecko-family (Firefox, LibreWolf, Waterfox) profiles from `profiles.ini` or
/// fallback directory scan under `root_dir`.
pub fn discover_gecko_profiles_in_root(
    brand: GeckoBrand,
    browser_name: &str,
    root_dir: &Path,
    scratch_parent: Option<&Path>,
) -> Vec<DetectedBrowserProfile> {
    if !root_dir.is_dir() {
        return Vec::new();
    }

    let mut candidates: Vec<(String, PathBuf, bool)> = Vec::new();
    let profiles_ini = root_dir.join("profiles.ini");
    if profiles_ini.is_file()
        && let Ok(text) = fs::read_to_string(&profiles_ini)
    {
        candidates = parse_gecko_profiles_ini(root_dir, &text);
    }

    // Fallback scan if `profiles.ini` was absent or yielded no existing directories.
    if candidates.is_empty() {
        for search_dir in [root_dir.to_path_buf(), root_dir.join("Profiles")] {
            if let Ok(entries) = fs::read_dir(&search_dir) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if !path.is_dir() {
                        continue;
                    }
                    if path.join("places.sqlite").is_file() || path.join("logins.json").is_file() {
                        let name = path
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("default")
                            .to_string();
                        let is_def = name.contains("default");
                        candidates.push((name, path, is_def));
                    }
                }
            }
        }
    }

    let mut seen_dirs: HashSet<PathBuf> = HashSet::new();
    let mut out = Vec::new();
    for (profile_name, profile_dir, is_default) in candidates {
        if !profile_dir.is_dir() {
            continue;
        }
        let canon = fs::canonicalize(&profile_dir).unwrap_or_else(|_| profile_dir.clone());
        if !seen_dirs.insert(canon) {
            continue;
        }

        let places = profile_dir.join("places.sqlite");
        let places_opt = places.is_file().then_some(places);
        let logins = profile_dir.join("logins.json");
        let logins_paths = if logins.is_file() {
            vec![logins]
        } else {
            Vec::new()
        };

        if places_opt.is_none() && logins_paths.is_empty() {
            continue;
        }

        let (bookmarks_count, history_count) = match places_opt.as_deref() {
            Some(p) => count_gecko_places(p, scratch_parent).unwrap_or((None, None)),
            None => (None, None),
        };
        let (passwords_count, has_nss_encrypted) = logins_paths
            .first()
            .and_then(|p| inspect_gecko_logins_json(p))
            .unwrap_or((None, false));

        let has_key4_db = profile_dir.join("key4.db").is_file();
        let passwords_note = if has_nss_encrypted {
            if has_key4_db {
                Some(
                    "Encrypted with Firefox key4.db — Astralis decrypts these automatically unless protected by a Primary Password."
                        .to_string(),
                )
            } else {
                Some(
                    "Firefox logins.json entries are NSS-encrypted and key4.db was not found; export passwords as CSV from Firefox and use 'Import Chrome CSV / File…'."
                        .to_string(),
                )
            }
        } else {
            None
        };

        out.push(DetectedBrowserProfile {
            id: format!("gecko:{browser_name}:{}", profile_dir.display()),
            family: BrowserFamily::Gecko(brand),
            browser_name: browser_name.to_string(),
            profile_dir: profile_dir.clone(),
            user_data_dir: root_dir.to_path_buf(),
            profile_name,
            account_email: None,
            is_default,
            bookmarks_path: places_opt.clone(),
            history_path: places_opt,
            logins_paths,
            bookmarks_count,
            history_count,
            passwords_count,
            passwords_note,
        });
    }

    out
}

fn parse_gecko_profiles_ini(root_dir: &Path, content: &str) -> Vec<(String, PathBuf, bool)> {
    #[derive(Default)]
    struct RawProfileSection {
        name: Option<String>,
        path: Option<String>,
        is_relative: bool,
        is_default: bool,
    }

    let mut install_defaults: HashSet<String> = HashSet::new();
    let mut sections: Vec<RawProfileSection> = Vec::new();
    let mut current_header = String::new();
    let mut current_profile: Option<RawProfileSection> = None;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            if let Some(prof) = current_profile.take() {
                sections.push(prof);
            }
            current_header = line[1..line.len() - 1].trim().to_string();
            if current_header.starts_with("Profile") {
                current_profile = Some(RawProfileSection {
                    is_relative: true,
                    ..Default::default()
                });
            }
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        if current_header.starts_with("Install") {
            if key.eq_ignore_ascii_case("Default") && !val.is_empty() {
                install_defaults.insert(val.replace('\\', "/"));
            }
        } else if let Some(ref mut prof) = current_profile {
            if key.eq_ignore_ascii_case("Name") {
                prof.name = Some(val.to_string());
            } else if key.eq_ignore_ascii_case("Path") {
                prof.path = Some(val.to_string());
            } else if key.eq_ignore_ascii_case("IsRelative") {
                prof.is_relative = val != "0";
            } else if key.eq_ignore_ascii_case("Default") {
                prof.is_default = val == "1";
            }
        }
    }
    if let Some(prof) = current_profile.take() {
        sections.push(prof);
    }

    let mut results = Vec::new();
    for sec in sections {
        let Some(raw_path) = sec.path.filter(|s| !s.is_empty()) else {
            continue;
        };
        let normalized_rel = raw_path.replace('\\', "/");
        let resolved_path = if sec.is_relative {
            root_dir.join(&raw_path)
        } else {
            PathBuf::from(&raw_path)
        };
        let name = sec
            .name
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| raw_path.clone());
        let is_default = sec.is_default || install_defaults.contains(&normalized_rel);
        results.push((name, resolved_path, is_default));
    }
    results
}

/// Discovers Safari bookmarks and history inside `safari_dir` (`~/Library/Safari` on macOS).
///
/// Returns `(Option<DetectedBrowserProfile>, safari_fda_blocked)` so macOS Full Disk Access
/// `PermissionDenied` errors are surfaced cleanly without failing discovery.
pub fn discover_safari_profile_in_dir(
    safari_dir: &Path,
    scratch_parent: Option<&Path>,
) -> (Option<DetectedBrowserProfile>, bool) {
    let mut fda_blocked = false;
    let bookmarks_candidate = safari_dir.join("Bookmarks.plist");
    let history_candidate = safari_dir.join("History.db");

    let bookmarks_path = match fs::File::open(&bookmarks_candidate) {
        Ok(_) => Some(bookmarks_candidate),
        Err(err) => {
            if err.kind() == std::io::ErrorKind::PermissionDenied {
                fda_blocked = true;
            }
            None
        }
    };

    let history_path = match fs::File::open(&history_candidate) {
        Ok(_) => Some(history_candidate),
        Err(err) => {
            if err.kind() == std::io::ErrorKind::PermissionDenied {
                fda_blocked = true;
            }
            None
        }
    };

    if bookmarks_path.is_none() && history_path.is_none() {
        return (None, fda_blocked);
    }

    let bookmarks_count = bookmarks_path
        .as_deref()
        .and_then(|p| read_safari_bookmarks(p).ok())
        .map(|v| v.len());
    let history_count = history_path
        .as_deref()
        .and_then(|p| count_safari_history(p, scratch_parent).ok());

    let profile = DetectedBrowserProfile {
        id: format!("safari:{}", safari_dir.display()),
        family: BrowserFamily::Safari,
        browser_name: "Safari".to_string(),
        profile_dir: safari_dir.to_path_buf(),
        user_data_dir: safari_dir.to_path_buf(),
        profile_name: "Default".to_string(),
        account_email: None,
        is_default: true,
        bookmarks_path,
        history_path,
        logins_paths: Vec::new(),
        bookmarks_count,
        history_count,
        passwords_count: None,
        passwords_note: Some(
            "Export Safari passwords as CSV (Passwords → Export All Passwords) and click 'Import Chrome CSV / File…'."
                .to_string(),
        ),
    };

    (Some(profile), fda_blocked)
}

/// Imports bookmarks, history, and passwords from all selected external profiles into `profile`.
///
/// Aggregates bookmarks and history across profiles into single encrypted saves and saves the
/// password vault once after importing credentials.
pub fn import_selected_profiles(
    profile: &BrowserProfile,
    requests: &[(&DetectedBrowserProfile, ProfileImportSelection)],
) -> BrowserImportSummary {
    let mut summary = BrowserImportSummary::default();
    let scratch_parent = profile.temp.dir();

    let mut all_bookmarks: Vec<BookmarkEntry> = Vec::new();
    let mut all_history: Vec<HistoryEntry> = Vec::new();
    let mut vault_modified = false;

    for (detected, selection) in requests {
        if selection.import_bookmarks
            && let Some(ref bm_path) = detected.bookmarks_path
        {
            let bm_res = match detected.family {
                BrowserFamily::Chromium(_) => read_chromium_bookmarks(bm_path),
                BrowserFamily::Gecko(_) => read_gecko_bookmarks(bm_path, scratch_parent),
                BrowserFamily::Safari => read_safari_bookmarks(bm_path),
            };
            match bm_res {
                Ok(items) => all_bookmarks.extend(items),
                Err(err) => push_unique_warning(
                    &mut summary.warnings,
                    format!(
                        "Could not read bookmarks from {}: {err}",
                        detected.display_title()
                    ),
                ),
            }
        }

        if selection.import_history
            && let Some(ref hist_path) = detected.history_path
        {
            let hist_res = match detected.family {
                BrowserFamily::Chromium(_) => read_chromium_history(hist_path, scratch_parent),
                BrowserFamily::Gecko(_) => read_gecko_history(hist_path, scratch_parent),
                BrowserFamily::Safari => import_safari_history_db(hist_path, scratch_parent),
            };
            match hist_res {
                Ok(items) => all_history.extend(items),
                Err(err) => push_unique_warning(
                    &mut summary.warnings,
                    format!(
                        "Could not read history from {}: {err}",
                        detected.display_title()
                    ),
                ),
            }
        }

        if selection.import_passwords && !detected.logins_paths.is_empty() {
            match detected.family {
                BrowserFamily::Chromium(brand) => {
                    let mut opts = resolve_chromium_import_options(brand, &detected.user_data_dir);
                    opts.conflict_policy = ImportConflictPolicy::SkipDuplicates;
                    let failed_before = summary.passwords_failed;
                    let locked_before = summary.passwords_locked_keyring;
                    for login_db in &detected.logins_paths {
                        let res = {
                            let mut vault = profile.vault.write();
                            import_chromium_sqlite_path(&mut vault, login_db, &opts)
                        };
                        match res {
                            Ok(rep) => {
                                if rep.imported > 0 || rep.updated > 0 {
                                    vault_modified = true;
                                }
                                summary.passwords_imported += rep.imported + rep.updated;
                                summary.passwords_skipped += rep.skipped;
                                summary.passwords_locked_app_bound += rep.locked_app_bound;
                                summary.passwords_locked_keyring += rep.locked_keyring;
                                summary.passwords_failed += rep.failed;
                                for w in rep.warnings {
                                    push_unique_warning(&mut summary.warnings, w);
                                }
                            }
                            Err(err) => {
                                summary.passwords_failed += 1;
                                push_unique_warning(
                                    &mut summary.warnings,
                                    format!(
                                        "Could not import passwords from {} ({}): {err}",
                                        detected.display_title(),
                                        login_db
                                            .file_name()
                                            .and_then(|n| n.to_str())
                                            .unwrap_or("Login Data")
                                    ),
                                );
                            }
                        }
                    }
                    if (summary.passwords_failed > failed_before
                        || summary.passwords_locked_keyring > locked_before)
                        && let Some(ref diag) = opts.key_lookup_diagnostic
                    {
                        push_unique_warning(
                            &mut summary.warnings,
                            format!("{}: {diag}", detected.display_title()),
                        );
                    }
                }
                BrowserFamily::Gecko(_) => {
                    let key4_path = detected.profile_dir.join("key4.db");
                    let opts = ImportOptions {
                        conflict_policy: ImportConflictPolicy::SkipDuplicates,
                        firefox_key4_db_path: key4_path.is_file().then_some(key4_path),
                        ..ImportOptions::default()
                    };
                    for logins_json in &detected.logins_paths {
                        let res = {
                            let mut vault = profile.vault.write();
                            import_file(&mut vault, logins_json, &opts)
                        };
                        match res {
                            Ok(rep) => {
                                if rep.imported > 0 || rep.updated > 0 {
                                    vault_modified = true;
                                }
                                summary.passwords_imported += rep.imported + rep.updated;
                                summary.passwords_skipped += rep.skipped;
                                summary.passwords_locked_app_bound += rep.locked_app_bound;
                                summary.passwords_locked_keyring += rep.locked_keyring;
                                summary.passwords_failed += rep.failed;
                                for w in rep.warnings {
                                    push_unique_warning(&mut summary.warnings, w);
                                }
                            }
                            Err(err) => {
                                summary.passwords_failed += 1;
                                push_unique_warning(
                                    &mut summary.warnings,
                                    format!(
                                        "Could not import Firefox logins from {}: {err}",
                                        detected.display_title()
                                    ),
                                );
                            }
                        }
                    }
                }
                BrowserFamily::Safari => {}
            }
        }
    }

    if !all_bookmarks.is_empty() {
        match profile.import_bookmarks_batch(all_bookmarks) {
            Ok(stats) => {
                summary.bookmarks_imported = stats.imported;
                summary.bookmarks_skipped = stats.skipped;
            }
            Err(err) => push_unique_warning(
                &mut summary.warnings,
                format!("Failed to save imported bookmarks: {err}"),
            ),
        }
    }

    if !all_history.is_empty() {
        match profile.import_history_batch(all_history) {
            Ok(stats) => {
                summary.history_imported = stats.imported;
                summary.history_updated = stats.updated;
            }
            Err(err) => push_unique_warning(
                &mut summary.warnings,
                format!("Failed to save imported history: {err}"),
            ),
        }
    }

    if vault_modified && let Err(err) = profile.save_vault() {
        push_unique_warning(
            &mut summary.warnings,
            format!("Failed to save imported passwords to vault: {err}"),
        );
    }

    summary
}

fn push_unique_warning(warnings: &mut Vec<String>, msg: String) {
    if !warnings.iter().any(|w| w == &msg) {
        warnings.push(msg);
    }
}

// ---------------------------------------------------------------------------
// Chromium Bookmarks / History / Count Readers
// ---------------------------------------------------------------------------

/// Reads a Chromium `Bookmarks` JSON file into Astralis [`BookmarkEntry`] records.
pub fn read_chromium_bookmarks(path: &Path) -> Result<Vec<BookmarkEntry>> {
    let raw = fs::read(path)
        .with_context(|| format!("failed to read Chromium bookmarks '{}'", path.display()))?;
    let json: Value = serde_json::from_slice(&raw)
        .with_context(|| format!("failed to parse Chromium bookmarks '{}'", path.display()))?;
    let now = OffsetDateTime::now_utc().unix_timestamp();

    let mut out = Vec::new();
    if let Some(roots) = json.get("roots").and_then(Value::as_object) {
        for (root_key, folder_label, is_bar) in [
            ("bookmark_bar", DEFAULT_BOOKMARK_FOLDER, true),
            ("other", "Other Bookmarks", false),
            ("synced", "Mobile Bookmarks", false),
        ] {
            if let Some(node) = roots.get(root_key) {
                collect_chromium_bookmark_node(node, folder_label, is_bar, now, &mut out);
            }
        }
    }
    Ok(out)
}

fn collect_chromium_bookmark_node(
    node: &Value,
    folder: &str,
    pinned_direct: bool,
    now: i64,
    out: &mut Vec<BookmarkEntry>,
) {
    let Some(obj) = node.as_object() else {
        return;
    };
    let node_type = obj.get("type").and_then(Value::as_str).unwrap_or("");
    if node_type == "url" {
        let Some(url) = obj.get("url").and_then(Value::as_str).map(str::trim) else {
            return;
        };
        if !is_safe_bookmark_url(url) {
            return;
        }
        let title = obj
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(url)
            .to_string();
        let created_at_unix = obj
            .get("date_added")
            .and_then(parse_i64_value)
            .map(|micros| webkit_micros_to_unix_secs(micros, now))
            .unwrap_or(now);

        out.push(BookmarkEntry {
            id: Uuid::new_v4().to_string(),
            title,
            url: url.to_string(),
            created_at_unix,
            folder: folder.to_string(),
            pinned: pinned_direct,
        });
        return;
    }

    if let Some(children) = obj.get("children").and_then(Value::as_array) {
        for child in children {
            let child_type = child.get("type").and_then(Value::as_str).unwrap_or("");
            if child_type == "folder" {
                let subfolder = child
                    .get("name")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(folder);
                collect_chromium_bookmark_node(child, subfolder, false, now, out);
            } else {
                collect_chromium_bookmark_node(child, folder, pinned_direct, now, out);
            }
        }
    }
}

/// Reads browsing history from a Chromium SQLite `History` database via an isolated WAL-safe copy.
pub fn read_chromium_history(
    db_path: &Path,
    scratch_parent: Option<&Path>,
) -> Result<Vec<HistoryEntry>> {
    let snapshot = SecureSqliteSnapshot::new(db_path, scratch_parent)?;
    let conn = snapshot.open_connection()?;
    let now = OffsetDateTime::now_utc().unix_timestamp();

    let mut out = Vec::new();
    let mut seen_urls = HashSet::new();
    // Fetch both top most-visited URLs and most recent URLs so large Chrome histories never
    // crowd out all-time top sites.
    for sql in [
        "SELECT url, COALESCE(title, ''), COALESCE(visit_count, 1), COALESCE(last_visit_time, 0) \
         FROM urls \
         WHERE (url LIKE 'http://%' OR url LIKE 'https://%') AND visit_count > 0 \
         ORDER BY visit_count DESC, last_visit_time DESC LIMIT 500",
        "SELECT url, COALESCE(title, ''), COALESCE(visit_count, 1), COALESCE(last_visit_time, 0) \
         FROM urls \
         WHERE (url LIKE 'http://%' OR url LIKE 'https://%') \
         ORDER BY last_visit_time DESC LIMIT 4000",
    ] {
        let mut stmt = conn.prepare(sql)?;
        let rows = stmt.query_map([], |row| {
            let url: String = row.get(0)?;
            let title: String = row.get(1)?;
            let visits: i64 = row.get(2)?;
            let last_visit_micros: i64 = row.get(3)?;
            Ok((url, title, visits, last_visit_micros))
        })?;
        for row in rows.flatten() {
            let (url, title, visits, last_visit_micros) = row;
            if !seen_urls.insert(url.clone()) {
                continue;
            }
            out.push(HistoryEntry {
                url,
                title,
                visited_at_unix: webkit_micros_to_unix_secs(last_visit_micros, now),
                visit_count: visits.max(1) as u64,
            });
        }
    }

    drop(conn);
    Ok(out)
}

fn count_chromium_history(db_path: &Path, scratch_parent: Option<&Path>) -> Result<usize> {
    let snapshot = SecureSqliteSnapshot::new(db_path, scratch_parent)?;
    let conn = snapshot.open_connection()?;
    let count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM urls WHERE url LIKE 'http://%' OR url LIKE 'https://%'",
        [],
        |r| r.get(0),
    )?;
    drop(conn);
    Ok(count.max(0) as usize)
}

fn count_chromium_logins(db_path: &Path, scratch_parent: Option<&Path>) -> Result<usize> {
    if fs::metadata(db_path).is_ok_and(|m| m.len() == 0) {
        return Ok(0);
    }
    let snapshot = SecureSqliteSnapshot::new(db_path, scratch_parent)?;
    let conn = snapshot.open_connection()?;
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM logins \
             WHERE COALESCE(blacklisted_by_user, 0) = 0 \
               AND (COALESCE(origin_url, '') != '' OR COALESCE(action_url, '') != '')",
            [],
            |r| r.get(0),
        )
        .or_else(|_| conn.query_row("SELECT COUNT(*) FROM logins", [], |r| r.get(0)))?;
    drop(conn);
    Ok(count.max(0) as usize)
}

// ---------------------------------------------------------------------------
// Gecko (`places.sqlite` & `logins.json`) Readers
// ---------------------------------------------------------------------------

/// Reads bookmarks from a Gecko `places.sqlite` database via an isolated WAL-safe copy.
pub fn read_gecko_bookmarks(
    places_path: &Path,
    scratch_parent: Option<&Path>,
) -> Result<Vec<BookmarkEntry>> {
    let snapshot = SecureSqliteSnapshot::new(places_path, scratch_parent)?;
    let conn = snapshot.open_connection()?;
    let now = OffsetDateTime::now_utc().unix_timestamp();

    // Load folder metadata (`type = 2`) to resolve folder titles and `toolbar_____` pinned state.
    let mut folders: HashMap<i64, (String, Option<String>)> = HashMap::new();
    {
        let mut stmt =
            conn.prepare("SELECT id, COALESCE(title, ''), guid FROM moz_bookmarks WHERE type = 2")?;
        let rows = stmt.query_map([], |row| {
            let id: i64 = row.get(0)?;
            let title: String = row.get(1)?;
            let guid: Option<String> = row.get(2).ok();
            Ok((id, title, guid))
        })?;
        for row in rows.flatten() {
            folders.insert(row.0, (row.1, row.2));
        }
    }

    let mut out = Vec::new();
    {
        let mut stmt = conn.prepare(
            "SELECT b.parent, COALESCE(b.title, ''), p.url, COALESCE(b.dateAdded, 0) \
             FROM moz_bookmarks b \
             JOIN moz_places p ON b.fk = p.id \
             WHERE b.type = 1",
        )?;
        let rows = stmt.query_map([], |row| {
            let parent_id: i64 = row.get(0)?;
            let title: String = row.get(1)?;
            let url: String = row.get(2)?;
            let date_added_micros: i64 = row.get(3)?;
            Ok((parent_id, title, url, date_added_micros))
        })?;
        for row in rows.flatten() {
            let (parent_id, title, url, date_added_micros) = row;
            if !is_safe_bookmark_url(&url) {
                continue;
            }
            let (folder, pinned) = match folders.get(&parent_id) {
                Some((_, Some(guid))) if guid == "toolbar_____" => {
                    (DEFAULT_BOOKMARK_FOLDER.to_string(), true)
                }
                Some((_, Some(guid))) if guid == "menu________" => {
                    ("Bookmarks Menu".to_string(), false)
                }
                Some((_, Some(guid))) if guid == "unfiled_____" => {
                    ("Other Bookmarks".to_string(), false)
                }
                Some((_, Some(guid))) if guid == "mobile______" => {
                    ("Mobile Bookmarks".to_string(), false)
                }
                Some((folder_title, _)) if !folder_title.trim().is_empty() => {
                    (folder_title.trim().to_string(), false)
                }
                _ => ("Other Bookmarks".to_string(), false),
            };

            let created_at_unix = unix_micros_to_secs(date_added_micros, now);
            let clean_title = if title.trim().is_empty() {
                url.clone()
            } else {
                title.trim().to_string()
            };

            out.push(BookmarkEntry {
                id: Uuid::new_v4().to_string(),
                title: clean_title,
                url,
                created_at_unix,
                folder,
                pinned,
            });
        }
    }

    drop(conn);
    Ok(out)
}

/// Reads browsing history from a Gecko `places.sqlite` database via an isolated WAL-safe copy.
pub fn read_gecko_history(
    places_path: &Path,
    scratch_parent: Option<&Path>,
) -> Result<Vec<HistoryEntry>> {
    let snapshot = SecureSqliteSnapshot::new(places_path, scratch_parent)?;
    let conn = snapshot.open_connection()?;
    let now = OffsetDateTime::now_utc().unix_timestamp();

    let mut out = Vec::new();
    let mut seen_urls = HashSet::new();
    for sql in [
        "SELECT url, COALESCE(title, ''), COALESCE(visit_count, 1), COALESCE(last_visit_date, 0) \
         FROM moz_places \
         WHERE (url LIKE 'http://%' OR url LIKE 'https://%') AND visit_count > 0 \
         ORDER BY visit_count DESC, last_visit_date DESC LIMIT 500",
        "SELECT url, COALESCE(title, ''), COALESCE(visit_count, 1), COALESCE(last_visit_date, 0) \
         FROM moz_places \
         WHERE (url LIKE 'http://%' OR url LIKE 'https://%') AND visit_count > 0 \
         ORDER BY last_visit_date DESC LIMIT 4000",
    ] {
        let mut stmt = conn.prepare(sql)?;
        let rows = stmt.query_map([], |row| {
            let url: String = row.get(0)?;
            let title: String = row.get(1)?;
            let visits: i64 = row.get(2)?;
            let last_visit_micros: i64 = row.get(3)?;
            Ok((url, title, visits, last_visit_micros))
        })?;
        for row in rows.flatten() {
            let (url, title, visits, last_visit_micros) = row;
            if !seen_urls.insert(url.clone()) {
                continue;
            }
            out.push(HistoryEntry {
                url,
                title,
                visited_at_unix: unix_micros_to_secs(last_visit_micros, now),
                visit_count: visits.max(1) as u64,
            });
        }
    }

    drop(conn);
    Ok(out)
}

fn count_gecko_places(
    places_path: &Path,
    scratch_parent: Option<&Path>,
) -> Result<(Option<usize>, Option<usize>)> {
    let snapshot = SecureSqliteSnapshot::new(places_path, scratch_parent)?;
    let conn = snapshot.open_connection()?;
    let bm_count = conn
        .query_row(
            "SELECT COUNT(*) FROM moz_bookmarks b \
             JOIN moz_places p ON b.fk = p.id \
             WHERE b.type = 1 AND p.url NOT LIKE 'place:%' AND p.url NOT LIKE 'javascript:%'",
            [],
            |r| r.get::<_, i64>(0),
        )
        .ok()
        .map(|c| c.max(0) as usize);
    let hist_count = conn
        .query_row(
            "SELECT COUNT(*) FROM moz_places \
             WHERE visit_count > 0 AND (url LIKE 'http://%' OR url LIKE 'https://%')",
            [],
            |r| r.get::<_, i64>(0),
        )
        .ok()
        .map(|c| c.max(0) as usize);
    drop(conn);
    Ok((bm_count, hist_count))
}

fn inspect_gecko_logins_json(path: &Path) -> Option<(Option<usize>, bool)> {
    let data = fs::read(path).ok()?;
    let json: Value = serde_json::from_slice(&data).ok()?;
    let logins = json.get("logins")?.as_array()?;
    let has_nss = logins.iter().any(|item| {
        item.get("encryptedPassword")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty())
    });
    Some((Some(logins.len()), has_nss))
}

// ---------------------------------------------------------------------------
// Safari Bookmarks.plist & History.db Readers
// ---------------------------------------------------------------------------

/// Parses JSON produced from Safari's `Bookmarks.plist` (via `plutil -convert json` on macOS)
/// into Astralis [`BookmarkEntry`] records.
pub fn parse_safari_bookmarks_json(json_bytes: &[u8]) -> Result<Vec<BookmarkEntry>> {
    let json: Value =
        serde_json::from_slice(json_bytes).context("failed to parse Safari bookmarks JSON")?;
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let mut out = Vec::new();
    collect_safari_bookmark_node(&json, DEFAULT_BOOKMARK_FOLDER, false, now, &mut out);
    Ok(out)
}

fn collect_safari_bookmark_node(
    node: &Value,
    folder: &str,
    pinned_direct: bool,
    now: i64,
    out: &mut Vec<BookmarkEntry>,
) {
    let Some(obj) = node.as_object() else {
        return;
    };
    let bm_type = obj
        .get("WebBookmarkType")
        .and_then(Value::as_str)
        .unwrap_or("");

    if bm_type == "WebBookmarkTypeLeaf" {
        let Some(url) = obj.get("URLString").and_then(Value::as_str).map(str::trim) else {
            return;
        };
        if !is_safe_bookmark_url(url) {
            return;
        }
        let title = obj
            .get("URIDictionary")
            .and_then(|d| d.get("title"))
            .and_then(Value::as_str)
            .or_else(|| obj.get("Title").and_then(Value::as_str))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(url)
            .to_string();

        out.push(BookmarkEntry {
            id: Uuid::new_v4().to_string(),
            title,
            url: url.to_string(),
            created_at_unix: now,
            folder: folder.to_string(),
            pinned: pinned_direct,
        });
        return;
    }

    if let Some(children) = obj.get("Children").and_then(Value::as_array) {
        let raw_title = obj.get("Title").and_then(Value::as_str).unwrap_or("");
        let (next_folder, next_pinned) = match raw_title {
            "BookmarksBar" => (DEFAULT_BOOKMARK_FOLDER, true),
            "BookmarksMenu" => ("Bookmarks Menu", false),
            "com.apple.ReadingList" => ("Reading List", false),
            "" => (folder, pinned_direct),
            other => (other, false),
        };
        for child in children {
            collect_safari_bookmark_node(child, next_folder, next_pinned, now, out);
        }
    }
}

fn read_safari_bookmarks(plist_path: &Path) -> Result<Vec<BookmarkEntry>> {
    #[cfg(target_os = "macos")]
    {
        let output = std::process::Command::new("/usr/bin/plutil")
            .args(["-convert", "json", "-o", "-", "--"])
            .arg(plist_path)
            .output()
            .with_context(|| {
                format!(
                    "failed to invoke /usr/bin/plutil on '{}'",
                    plist_path.display()
                )
            })?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(anyhow!(
                "plutil failed converting '{}': {}",
                plist_path.display(),
                stderr.trim()
            ));
        }
        parse_safari_bookmarks_json(&output.stdout)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let raw = fs::read(plist_path).with_context(|| {
            format!("failed to read Safari bookmarks '{}'", plist_path.display())
        })?;
        parse_safari_bookmarks_json(&raw)
    }
}

/// Reads browsing history from a Safari `History.db` SQLite file (converting Mac 2001 epoch
/// timestamps to Unix epoch via `+ 978_307_200`).
pub fn import_safari_history_db(
    db_path: &Path,
    scratch_parent: Option<&Path>,
) -> Result<Vec<HistoryEntry>> {
    let snapshot = SecureSqliteSnapshot::new(db_path, scratch_parent)?;
    let conn = snapshot.open_connection()?;
    let now = OffsetDateTime::now_utc().unix_timestamp();

    let mut stmt = conn.prepare(
        "SELECT hi.url, \
                COALESCE( \
                    (SELECT hv.title FROM history_visits hv \
                     WHERE hv.history_item = hi.id AND hv.title IS NOT NULL AND hv.title != '' \
                     ORDER BY hv.visit_time DESC LIMIT 1), \
                    '' \
                ) AS title, \
                COALESCE(hi.visit_count, 1) AS visit_count, \
                COALESCE( \
                    (SELECT MAX(hv.visit_time) FROM history_visits hv WHERE hv.history_item = hi.id), \
                    0.0 \
                ) AS last_visit_time \
         FROM history_items hi \
         WHERE hi.url LIKE 'http://%' OR hi.url LIKE 'https://%' \
         ORDER BY visit_count DESC, last_visit_time DESC \
         LIMIT 5000",
    )?;

    let mut out = Vec::new();
    let rows = stmt.query_map([], |row| {
        let url: String = row.get(0)?;
        let title: String = row.get(1)?;
        let visits: i64 = row.get(2)?;
        let mac_time: f64 = row.get(3)?;
        Ok((url, title, visits, mac_time))
    })?;
    for row in rows.flatten() {
        let (url, title, visits, mac_time) = row;
        let visited_at_unix = if mac_time > 0.0 {
            (mac_time.round() as i64).saturating_add(MAC_ABSOLUTE_TO_UNIX_EPOCH_SECS)
        } else {
            now
        };
        out.push(HistoryEntry {
            url,
            title,
            visited_at_unix,
            visit_count: visits.max(1) as u64,
        });
    }

    drop(stmt);
    drop(conn);
    Ok(out)
}

fn count_safari_history(db_path: &Path, scratch_parent: Option<&Path>) -> Result<usize> {
    let snapshot = SecureSqliteSnapshot::new(db_path, scratch_parent)?;
    let conn = snapshot.open_connection()?;
    let count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM history_items WHERE url LIKE 'http://%' OR url LIKE 'https://%'",
        [],
        |r| r.get(0),
    )?;
    drop(conn);
    Ok(count.max(0) as usize)
}

// ---------------------------------------------------------------------------
// Timestamp Helpers
// ---------------------------------------------------------------------------

fn parse_i64_value(val: &Value) -> Option<i64> {
    val.as_i64()
        .or_else(|| val.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
}

fn webkit_micros_to_unix_secs(micros: i64, fallback_now: i64) -> i64 {
    if micros <= 0 {
        return fallback_now;
    }
    let unix = (micros / 1_000_000) - WEBKIT_TO_UNIX_EPOCH_SECS;
    if unix <= 0 { fallback_now } else { unix }
}

fn unix_micros_to_secs(micros: i64, fallback_now: i64) -> i64 {
    if micros <= 0 {
        return fallback_now;
    }
    let secs = micros / 1_000_000;
    if secs <= 0 { fallback_now } else { secs }
}

// ---------------------------------------------------------------------------
// Synthetic Cross-Platform Unit Tests (Headless-Safe)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use astralis_vault::encrypt_chromium_v10_linux;
    use tempfile::TempDir;

    fn webkit_micros_from_unix(unix_secs: i64) -> i64 {
        (unix_secs + WEBKIT_TO_UNIX_EPOCH_SECS) * 1_000_000
    }

    fn seed_chromium_bookmarks(path: &Path) {
        let json = serde_json::json!({
            "version": 1,
            "roots": {
                "bookmark_bar": {
                    "type": "folder",
                    "name": "Bookmarks bar",
                    "children": [
                        {
                            "type": "url",
                            "name": "Rust Lang",
                            "url": "https://www.rust-lang.org/",
                            "date_added": webkit_micros_from_unix(1_710_000_000).to_string()
                        },
                        {
                            "type": "url",
                            "name": "Malicious Bookmarklet",
                            "url": "javascript:alert(1)",
                            "date_added": webkit_micros_from_unix(1_710_000_001).to_string()
                        },
                        {
                            "type": "folder",
                            "name": "Engines",
                            "children": [
                                {
                                    "type": "url",
                                    "name": "Servo",
                                    "url": "https://servo.org/",
                                    "date_added": webkit_micros_from_unix(1_710_000_002).to_string()
                                }
                            ]
                        }
                    ]
                },
                "other": {
                    "type": "folder",
                    "name": "Other bookmarks",
                    "children": [
                        {
                            "type": "url",
                            "name": "MDN Docs",
                            "url": "https://developer.mozilla.org/en-US/",
                            "date_added": webkit_micros_from_unix(1_710_000_003).to_string()
                        }
                    ]
                },
                "synced": {
                    "type": "folder",
                    "name": "Mobile bookmarks",
                    "children": []
                }
            }
        });
        fs::write(path, serde_json::to_vec_pretty(&json).unwrap()).unwrap();
    }

    fn seed_chromium_history(path: &Path) {
        let conn = Connection::open(path).unwrap();
        conn.execute_batch(
            "CREATE TABLE urls (
                id INTEGER PRIMARY KEY,
                url LONGVARCHAR,
                title LONGVARCHAR,
                visit_count INTEGER DEFAULT 0 NOT NULL,
                last_visit_time INTEGER NOT NULL
            );",
        )
        .unwrap();
        let rows = [
            ("https://github.com/", "GitHub", 42i64, 1_710_000_500i64),
            ("https://www.rust-lang.org/", "Rust", 35, 1_710_000_400),
            ("https://servo.org/", "Servo", 28, 1_710_000_300),
            ("https://developer.mozilla.org/", "MDN", 20, 1_710_000_200),
            ("https://crates.io/", "crates.io", 15, 1_710_000_100),
            ("https://news.ycombinator.com/", "HN", 5, 1_710_000_050),
            ("chrome://settings", "Settings", 99, 1_710_000_999),
        ];
        for (url, title, visits, ts) in rows {
            conn.execute(
                "INSERT INTO urls (url, title, visit_count, last_visit_time) VALUES (?1, ?2, ?3, ?4)",
                rusqlite::params![url, title, visits, webkit_micros_from_unix(ts)],
            )
            .unwrap();
        }
    }

    fn seed_chromium_login_data(path: &Path) {
        let conn = Connection::open(path).unwrap();
        conn.execute_batch(
            "CREATE TABLE logins (
                origin_url VARCHAR NOT NULL,
                action_url VARCHAR,
                username_value VARCHAR,
                password_value BLOB,
                date_created INTEGER NOT NULL,
                blacklisted_by_user INTEGER NOT NULL DEFAULT 0
            );",
        )
        .unwrap();
        let enc_v10 = encrypt_chromium_v10_linux("s3cr3t-v10-pass", None);
        let fake_v20 = b"v20app-bound-encrypted-bytes-1234567890".to_vec();
        conn.execute(
            "INSERT INTO logins (origin_url, action_url, username_value, password_value, date_created, blacklisted_by_user)
             VALUES (?1, ?2, ?3, ?4, ?5, 0)",
            rusqlite::params![
                "https://github.com/login",
                "https://github.com/session",
                "octocat",
                enc_v10,
                webkit_micros_from_unix(1_710_000_000)
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO logins (origin_url, action_url, username_value, password_value, date_created, blacklisted_by_user)
             VALUES (?1, ?2, ?3, ?4, ?5, 0)",
            rusqlite::params![
                "https://bank.example.com/",
                "https://bank.example.com/auth",
                "alice",
                fake_v20,
                webkit_micros_from_unix(1_710_000_005)
            ],
        )
        .unwrap();
    }

    fn seed_gecko_places(path: &Path) {
        let conn = Connection::open(path).unwrap();
        conn.execute_batch(
            "CREATE TABLE moz_places (
                id INTEGER PRIMARY KEY,
                url LONGVARCHAR,
                title LONGVARCHAR,
                visit_count INTEGER DEFAULT 0,
                last_visit_date INTEGER
            );
            CREATE TABLE moz_bookmarks (
                id INTEGER PRIMARY KEY,
                type INTEGER,
                fk INTEGER,
                parent INTEGER,
                title LONGVARCHAR,
                dateAdded INTEGER,
                guid TEXT
            );",
        )
        .unwrap();

        // Folders
        conn.execute(
            "INSERT INTO moz_bookmarks (id, type, fk, parent, title, dateAdded, guid)
             VALUES (1, 2, NULL, 0, 'root', 0, 'root________'),
                    (2, 2, NULL, 1, 'Bookmarks Toolbar', 0, 'toolbar_____'),
                    (3, 2, NULL, 1, 'Work Reading', 0, 'workfolder__')",
            [],
        )
        .unwrap();

        // Places + History
        let places = [
            (
                10i64,
                "https://www.mozilla.org/",
                "Mozilla",
                30i64,
                1_715_000_500_000_000i64,
            ),
            (
                11,
                "https://servo.org/",
                "Servo Engine",
                22,
                1_715_000_400_000_000,
            ),
            (12, "https://docs.rs/", "Docs.rs", 18, 1_715_000_300_000_000),
            (13, "https://lib.rs/", "Lib.rs", 12, 1_715_000_200_000_000),
            (
                14,
                "https://rust-lang.org/",
                "Rust",
                9,
                1_715_000_100_000_000,
            ),
            (15, "place:sort=8&maxResults=10", "Most Visited", 0, 0),
        ];
        for (id, url, title, visits, ts) in places {
            conn.execute(
                "INSERT INTO moz_places (id, url, title, visit_count, last_visit_date) VALUES (?1, ?2, ?3, ?4, ?5)",
                rusqlite::params![id, url, title, visits, ts],
            )
            .unwrap();
        }

        // Bookmarks: one pinned in toolbar, one in custom folder, one smart place: skipped.
        conn.execute(
            "INSERT INTO moz_bookmarks (id, type, fk, parent, title, dateAdded, guid)
             VALUES (100, 1, 10, 2, 'Mozilla Home', 1715000000000000, 'bm1_________'),
                    (101, 1, 12, 3, 'Docs.rs Crate Docs', 1715000005000000, 'bm2_________'),
                    (102, 1, 15, 2, 'Smart Query', 1715000009000000, 'bm3_________')",
            [],
        )
        .unwrap();
    }

    #[test]
    fn discover_chromium_profiles_from_local_state_and_dirs() {
        let tmp = TempDir::new().unwrap();
        let chrome_root = tmp.path().join("Chrome");
        let default_dir = chrome_root.join("Default");
        let work_dir = chrome_root.join("Profile 1");
        let system_dir = chrome_root.join("System Profile");
        let guest_dir = chrome_root.join("Guest Profile");
        for d in [&default_dir, &work_dir, &system_dir, &guest_dir] {
            fs::create_dir_all(d).unwrap();
        }

        let local_state = serde_json::json!({
            "profile": {
                "last_used": "Profile 1",
                "info_cache": {
                    "Default": { "name": "Personal", "user_name": "alice@example.com" },
                    "Profile 1": { "name": "Work", "user_name": "alice@work.example" },
                    "System Profile": { "name": "System" },
                    "Guest Profile": { "name": "Guest" }
                }
            }
        });
        fs::write(
            chrome_root.join("Local State"),
            serde_json::to_vec(&local_state).unwrap(),
        )
        .unwrap();

        seed_chromium_bookmarks(&default_dir.join("Bookmarks"));
        seed_chromium_history(&default_dir.join("History"));
        seed_chromium_login_data(&default_dir.join("Login Data"));
        seed_chromium_bookmarks(&work_dir.join("Bookmarks"));
        seed_chromium_bookmarks(&system_dir.join("Bookmarks"));
        seed_chromium_bookmarks(&guest_dir.join("Bookmarks"));

        let detected = discover_chromium_profiles_in_root(
            ChromiumBrowserBrand::Chrome,
            "Google Chrome",
            &chrome_root,
            false,
            Some(tmp.path()),
        );
        assert_eq!(detected.len(), 2);
        let personal = detected
            .iter()
            .find(|p| p.profile_name == "Personal")
            .unwrap();
        assert_eq!(personal.account_email.as_deref(), Some("alice@example.com"));
        assert!(!personal.is_default);
        assert_eq!(personal.bookmarks_count, Some(3)); // javascript: excluded
        assert_eq!(personal.history_count, Some(6)); // chrome:// excluded
        assert_eq!(personal.passwords_count, Some(2));

        let work = detected.iter().find(|p| p.profile_name == "Work").unwrap();
        assert!(work.is_default);
        assert_eq!(work.account_email.as_deref(), Some("alice@work.example"));

        // Opera root-only profile fallback (no Default/ subdirectory)
        let opera_root = tmp.path().join("Opera");
        fs::create_dir_all(&opera_root).unwrap();
        seed_chromium_bookmarks(&opera_root.join("Bookmarks"));
        let opera_detected = discover_chromium_profiles_in_root(
            ChromiumBrowserBrand::Opera,
            "Opera",
            &opera_root,
            true,
            Some(tmp.path()),
        );
        assert_eq!(opera_detected.len(), 1);
        assert_eq!(opera_detected[0].profile_dir, opera_root);
        assert_eq!(opera_detected[0].bookmarks_count, Some(3));
    }

    #[test]
    fn discover_gecko_profiles_from_profiles_ini_relative_and_absolute() {
        let tmp = TempDir::new().unwrap();
        let ff_root = tmp.path().join("firefox");
        let rel_dir = ff_root.join("Profiles/abc.default-release");
        let abs_dir = tmp.path().join("external-abs-profile");
        fs::create_dir_all(&rel_dir).unwrap();
        fs::create_dir_all(&abs_dir).unwrap();

        seed_gecko_places(&rel_dir.join("places.sqlite"));
        fs::write(
            rel_dir.join("logins.json"),
            r#"{"logins":[{"hostname":"https://example.com","encryptedUsername":"AAA","encryptedPassword":"BBB"}]}"#,
        )
        .unwrap();
        seed_gecko_places(&abs_dir.join("places.sqlite"));

        let ini = format!(
            "[Install4F96D1932A9F858E]\n\
             Default=Profiles/abc.default-release\n\n\
             [Profile0]\n\
             Name=default-release\n\
             IsRelative=1\n\
             Path=Profiles/abc.default-release\n\n\
             [Profile1]\n\
             Name=custom-abs\n\
             IsRelative=0\n\
             Path={}\n\
             Default=0\n",
            abs_dir.display()
        );
        fs::write(ff_root.join("profiles.ini"), ini).unwrap();

        let detected = discover_gecko_profiles_in_root(
            GeckoBrand::Firefox,
            "Mozilla Firefox",
            &ff_root,
            Some(tmp.path()),
        );
        assert_eq!(detected.len(), 2);

        let def = detected
            .iter()
            .find(|p| p.profile_name == "default-release")
            .unwrap();
        assert!(def.is_default);
        assert_eq!(def.bookmarks_count, Some(2));
        assert_eq!(def.history_count, Some(5));
        assert_eq!(def.passwords_count, Some(1));
        assert!(def.passwords_note.is_some());

        let abs = detected
            .iter()
            .find(|p| p.profile_name == "custom-abs")
            .unwrap();
        assert!(!abs.is_default);
        assert_eq!(abs.bookmarks_count, Some(2));
    }

    #[test]
    fn live_locked_wal_sqlite_temp_copy_succeeds_for_history_and_places() {
        let tmp = TempDir::new().unwrap();
        let scratch = tmp.path().join("scratch");
        fs::create_dir_all(&scratch).unwrap();

        let hist_db = tmp.path().join("History");
        let writer = Connection::open(&hist_db).unwrap();
        writer
            .execute_batch(
                "PRAGMA journal_mode = WAL;
                 PRAGMA wal_autocheckpoint = 0;
                 CREATE TABLE urls (
                    id INTEGER PRIMARY KEY,
                    url LONGVARCHAR,
                    title LONGVARCHAR,
                    visit_count INTEGER DEFAULT 0 NOT NULL,
                    last_visit_time INTEGER NOT NULL
                 );",
            )
            .unwrap();
        writer
            .execute(
                "INSERT INTO urls (url, title, visit_count, last_visit_time) VALUES (?1, ?2, ?3, ?4)",
                rusqlite::params![
                    "https://wal-committed.example.org/",
                    "Committed In WAL",
                    17i64,
                    webkit_micros_from_unix(1_720_000_000)
                ],
            )
            .unwrap();
        // Hold an active write transaction open while our snapshot & importer run!
        writer.execute_batch("BEGIN IMMEDIATE;").unwrap();
        writer
            .execute(
                "INSERT INTO urls (url, title, visit_count, last_visit_time) VALUES (?1, ?2, ?3, ?4)",
                rusqlite::params![
                    "https://uncommitted.example.org/",
                    "Uncommitted",
                    1i64,
                    webkit_micros_from_unix(1_720_000_005)
                ],
            )
            .unwrap();

        let entries = read_chromium_history(&hist_db, Some(&scratch)).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].url, "https://wal-committed.example.org/");
        assert_eq!(entries[0].visit_count, 17);

        // Verify zero leftover snapshot directories or files inside scratch.
        assert_eq!(fs::read_dir(&scratch).unwrap().count(), 0);

        writer.execute_batch("ROLLBACK;").unwrap();
        drop(writer);

        // Repeat with Gecko `places.sqlite` under an active WAL write lock.
        let places_db = tmp.path().join("places.sqlite");
        seed_gecko_places(&places_db);
        let gecko_writer = Connection::open(&places_db).unwrap();
        gecko_writer
            .execute_batch("PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0;")
            .unwrap();
        gecko_writer
            .execute(
                "INSERT INTO moz_places (id, url, title, visit_count, last_visit_date) VALUES (99, 'https://wal-gecko.example/', 'WAL Gecko', 55, 1720000500000000)",
                [],
            )
            .unwrap();
        gecko_writer.execute_batch("BEGIN IMMEDIATE;").unwrap();
        let gecko_hist = read_gecko_history(&places_db, Some(&scratch)).unwrap();
        assert!(
            gecko_hist
                .iter()
                .any(|h| h.url == "https://wal-gecko.example/" && h.visit_count == 55)
        );
        assert_eq!(fs::read_dir(&scratch).unwrap().count(), 0);
        gecko_writer.execute_batch("ROLLBACK;").unwrap();
    }

    #[test]
    fn import_chromium_bookmarks_history_and_passwords_end_to_end_and_dedup() {
        let tmp = TempDir::new().unwrap();
        let chrome_root = tmp.path().join("Chrome");
        let default_dir = chrome_root.join("Default");
        fs::create_dir_all(&default_dir).unwrap();
        seed_chromium_bookmarks(&default_dir.join("Bookmarks"));
        seed_chromium_history(&default_dir.join("History"));
        seed_chromium_login_data(&default_dir.join("Login Data"));

        let detected = discover_chromium_profiles_in_root(
            ChromiumBrowserBrand::Chrome,
            "Google Chrome",
            &chrome_root,
            false,
            Some(tmp.path()),
        );
        assert_eq!(detected.len(), 1);

        let profile = BrowserProfile::open_at(
            tmp.path().join("astralis_prof"),
            tmp.path().join("astralis_cfg"),
        )
        .unwrap();

        let sel = ProfileImportSelection::default();
        let first = import_selected_profiles(&profile, &[(&detected[0], sel)]);
        assert_eq!(first.bookmarks_imported, 3);
        assert_eq!(first.history_imported, 6);
        assert_eq!(first.passwords_imported, 1);
        assert_eq!(first.passwords_locked_app_bound, 1);

        // Verify bookmarks preserved folders, pinned status, and blocked javascript:.
        assert!(!profile.is_bookmarked("javascript:alert(1)"));
        let rust_bm = profile
            .find_bookmark_by_url("https://www.rust-lang.org/")
            .unwrap();
        assert_eq!(rust_bm.folder, DEFAULT_BOOKMARK_FOLDER);
        assert!(rust_bm.pinned);
        let servo_bm = profile.find_bookmark_by_url("https://servo.org/").unwrap();
        assert_eq!(servo_bm.folder, "Engines");
        assert!(!servo_bm.pinned);

        // Verify Top 5 visited sites are populated immediately for `astralis://newtab`.
        let top5 = profile.top_visited_sites(5);
        assert_eq!(top5.len(), 5);
        assert_eq!(top5[0].url, "https://github.com/");
        assert_eq!(top5[0].visit_count, 42);
        assert_eq!(top5[4].url, "https://crates.io/");
        assert_eq!(top5[4].visit_count, 15);

        // Verify v10 password decrypted cleanly into vault.
        let pws = profile.vault.read().passwords().to_vec();
        assert_eq!(pws.len(), 1);
        assert_eq!(pws[0].username, "octocat");
        assert_eq!(pws[0].password, "s3cr3t-v10-pass");

        // Second re-import must be 100% deduplicated & idempotent.
        let second = import_selected_profiles(&profile, &[(&detected[0], sel)]);
        assert_eq!(second.bookmarks_imported, 0);
        assert_eq!(second.bookmarks_skipped, 3);
        assert_eq!(second.history_imported, 0);
        assert_eq!(second.history_updated, 0);
        assert_eq!(second.passwords_imported, 0);
        assert_eq!(second.passwords_skipped, 1);
        assert_eq!(profile.top_visited_sites(5)[0].visit_count, 42);
    }

    #[test]
    fn import_firefox_places_bookmarks_and_history_end_to_end() {
        let tmp = TempDir::new().unwrap();
        let ff_root = tmp.path().join("firefox");
        let prof_dir = ff_root.join("default-release");
        fs::create_dir_all(&prof_dir).unwrap();
        seed_gecko_places(&prof_dir.join("places.sqlite"));

        let detected = discover_gecko_profiles_in_root(
            GeckoBrand::Firefox,
            "Mozilla Firefox",
            &ff_root,
            Some(tmp.path()),
        );
        assert_eq!(detected.len(), 1);

        let profile = BrowserProfile::open_at(
            tmp.path().join("astralis_ff_prof"),
            tmp.path().join("astralis_ff_cfg"),
        )
        .unwrap();

        let summary = import_selected_profiles(
            &profile,
            &[(
                &detected[0],
                ProfileImportSelection {
                    import_bookmarks: true,
                    import_history: true,
                    import_passwords: false,
                },
            )],
        );
        assert_eq!(summary.bookmarks_imported, 2);
        assert_eq!(summary.history_imported, 5);

        let moz = profile
            .find_bookmark_by_url("https://www.mozilla.org/")
            .unwrap();
        assert_eq!(moz.folder, DEFAULT_BOOKMARK_FOLDER);
        assert!(moz.pinned);

        let docs = profile.find_bookmark_by_url("https://docs.rs/").unwrap();
        assert_eq!(docs.folder, "Work Reading");
        assert!(!docs.pinned);

        let top5 = profile.top_visited_sites(5);
        assert_eq!(top5.len(), 5);
        assert_eq!(top5[0].url, "https://www.mozilla.org/");
        assert_eq!(top5[0].visit_count, 30);
    }

    #[test]
    fn parse_safari_bookmarks_json_and_history_db() {
        let safari_json = serde_json::json!({
            "WebBookmarkType": "WebBookmarkTypeList",
            "Title": "",
            "Children": [
                {
                    "WebBookmarkType": "WebBookmarkTypeList",
                    "Title": "BookmarksBar",
                    "Children": [
                        {
                            "WebBookmarkType": "WebBookmarkTypeLeaf",
                            "URLString": "https://webkit.org/",
                            "URIDictionary": { "title": "WebKit" }
                        },
                        {
                            "WebBookmarkType": "WebBookmarkTypeLeaf",
                            "URLString": "javascript:void(0)",
                            "URIDictionary": { "title": "Bad" }
                        }
                    ]
                },
                {
                    "WebBookmarkType": "WebBookmarkTypeList",
                    "Title": "BookmarksMenu",
                    "Children": [
                        {
                            "WebBookmarkType": "WebBookmarkTypeLeaf",
                            "URLString": "https://apple.com/",
                            "URIDictionary": { "title": "Apple" }
                        }
                    ]
                }
            ]
        });

        let bookmarks =
            parse_safari_bookmarks_json(&serde_json::to_vec(&safari_json).unwrap()).unwrap();
        assert_eq!(bookmarks.len(), 2);
        assert_eq!(bookmarks[0].url, "https://webkit.org/");
        assert_eq!(bookmarks[0].folder, DEFAULT_BOOKMARK_FOLDER);
        assert!(bookmarks[0].pinned);
        assert_eq!(bookmarks[1].url, "https://apple.com/");
        assert_eq!(bookmarks[1].folder, "Bookmarks Menu");
        assert!(!bookmarks[1].pinned);

        // Safari History.db with Mac Absolute Time (2001-01-01 epoch).
        let tmp = TempDir::new().unwrap();
        let hist_db = tmp.path().join("History.db");
        let conn = Connection::open(&hist_db).unwrap();
        conn.execute_batch(
            "CREATE TABLE history_items (
                id INTEGER PRIMARY KEY,
                url TEXT NOT NULL,
                visit_count INTEGER NOT NULL
            );
            CREATE TABLE history_visits (
                id INTEGER PRIMARY KEY,
                history_item INTEGER NOT NULL,
                visit_time REAL NOT NULL,
                title TEXT
            );",
        )
        .unwrap();
        let target_unix = 1_720_000_000i64;
        let mac_secs = (target_unix - MAC_ABSOLUTE_TO_UNIX_EPOCH_SECS) as f64;
        conn.execute(
            "INSERT INTO history_items (id, url, visit_count) VALUES (1, 'https://webkit.org/', 19)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO history_visits (id, history_item, visit_time, title) VALUES (1, 1, ?1, 'WebKit Blog')",
            [mac_secs],
        )
        .unwrap();
        drop(conn);

        let history = import_safari_history_db(&hist_db, Some(tmp.path())).unwrap();
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].url, "https://webkit.org/");
        assert_eq!(history[0].title, "WebKit Blog");
        assert_eq!(history[0].visit_count, 19);
        assert_eq!(history[0].visited_at_unix, target_unix);
    }

    fn seed_single_login_db(path: &Path, url: &str, username: &str, password: &str) {
        let conn = Connection::open(path).unwrap();
        conn.execute_batch(
            "CREATE TABLE logins (
                origin_url VARCHAR NOT NULL,
                action_url VARCHAR,
                username_value VARCHAR,
                password_value BLOB,
                date_created INTEGER NOT NULL,
                blacklisted_by_user INTEGER NOT NULL DEFAULT 0
            );",
        )
        .unwrap();
        let enc_v10 = encrypt_chromium_v10_linux(password, None);
        conn.execute(
            "INSERT INTO logins VALUES (?1, ?1, ?2, ?3, ?4, 0)",
            rusqlite::params![
                url,
                username,
                enc_v10,
                webkit_micros_from_unix(1_730_000_000)
            ],
        )
        .unwrap();
    }

    #[test]
    fn discover_and_import_edge_login_data_new_and_opera_root_fallback() {
        let tmp = TempDir::new().unwrap();

        // 1. Microsoft Edge with `Login Data New` (fresh), `Login Data For Account New`,
        //    stale `Login Data`, and 0-byte `Login Data For Account`.
        let edge_root = tmp.path().join("Edge");
        let edge_default = edge_root.join("Default");
        fs::create_dir_all(&edge_default).unwrap();
        seed_single_login_db(
            &edge_default.join("Login Data New"),
            "https://portal.edge.test/login",
            "alice",
            "fresh-edge-new-pass!",
        );
        seed_single_login_db(
            &edge_default.join("Login Data For Account New"),
            "https://cloud.edge.test/login",
            "bob",
            "account-new-pass!",
        );
        seed_single_login_db(
            &edge_default.join("Login Data"),
            "https://portal.edge.test/login",
            "alice",
            "stale-old-pass!",
        );
        // 0-byte stub must be ignored cleanly.
        fs::write(edge_default.join("Login Data For Account"), b"").unwrap();

        let edge_profiles = discover_chromium_profiles_in_root(
            ChromiumBrowserBrand::Edge,
            "Microsoft Edge",
            &edge_root,
            false,
            Some(tmp.path()),
        );
        assert_eq!(edge_profiles.len(), 1);
        assert_eq!(edge_profiles[0].logins_paths.len(), 3);
        assert_eq!(
            edge_profiles[0].logins_paths[0]
                .file_name()
                .and_then(|n| n.to_str()),
            Some("Login Data New")
        );
        assert_eq!(
            edge_profiles[0].logins_paths[1]
                .file_name()
                .and_then(|n| n.to_str()),
            Some("Login Data For Account New")
        );

        let profile = BrowserProfile::open_at(
            tmp.path().join("astralis_edge_prof"),
            tmp.path().join("astralis_edge_cfg"),
        )
        .unwrap();
        let summary = import_selected_profiles(
            &profile,
            &[(
                &edge_profiles[0],
                ProfileImportSelection {
                    import_bookmarks: false,
                    import_history: false,
                    import_passwords: true,
                },
            )],
        );
        assert_eq!(summary.passwords_imported, 2);
        assert_eq!(summary.passwords_skipped, 1); // stale duplicate skipped
        assert_eq!(summary.passwords_failed, 0);
        assert!(summary.warnings.is_empty());

        let by_user: HashMap<String, String> = profile
            .vault
            .read()
            .passwords()
            .iter()
            .map(|p| (p.username.clone(), p.password.clone()))
            .collect();
        // `Login Data New` was processed first so fresh password won!
        assert_eq!(by_user["alice"], "fresh-edge-new-pass!");
        assert_eq!(by_user["bob"], "account-new-pass!");

        // 2. Opera with partial `Default/` (bookmarks only) while `Login Data` lives in root.
        let opera_root = tmp.path().join("OperaFlat");
        let opera_default = opera_root.join("Default");
        fs::create_dir_all(&opera_default).unwrap();
        seed_chromium_bookmarks(&opera_default.join("Bookmarks"));
        seed_single_login_db(
            &opera_root.join("Login Data"),
            "https://opera.example.org/login",
            "opera_user",
            "opera-root-secret!",
        );

        let opera_profiles = discover_chromium_profiles_in_root(
            ChromiumBrowserBrand::Opera,
            "Opera",
            &opera_root,
            true,
            Some(tmp.path()),
        );
        assert_eq!(opera_profiles.len(), 2);
        let root_prof = opera_profiles
            .iter()
            .find(|p| p.profile_dir == opera_root)
            .expect("Opera root profile with Login Data must be discovered");
        assert_eq!(root_prof.passwords_count, Some(1));
    }

    #[test]
    fn discover_and_import_firefox_key4_db_and_logins_json_end_to_end() {
        use astralis_vault::firefox_nss::{
            DEFAULT_NSS_SDR_KEY_ID, encode_nss_pbes2_aes256_cbc, encrypt_firefox_sdr_3des,
            encrypt_firefox_sdr_aes256,
        };

        let tmp = TempDir::new().unwrap();
        let ff_root = tmp.path().join("firefox_e2e");
        let prof_dir = ff_root.join("abc123.default-release");
        fs::create_dir_all(&prof_dir).unwrap();
        seed_gecko_places(&prof_dir.join("places.sqlite"));

        let global_salt = b"ff-e2e-global-salt!!";
        let key_3des: [u8; 24] = *b"ff-e2e-3des-key-24-bytes";
        let key_aes256: [u8; 32] = *b"ff-e2e-aes256-key-32-bytes-long!";

        let item2 = encode_nss_pbes2_aes256_cbc(
            global_salt,
            "",
            b"ff-e2e-check-salt-32-bytes-long!",
            5,
            b"14byte-ff-iv!!",
            b"password-check",
        )
        .unwrap();
        let a11_3des = encode_nss_pbes2_aes256_cbc(
            global_salt,
            "",
            b"ff-e2e-3des--salt-32-bytes-long!",
            5,
            b"14byte-3d-iv!!",
            &key_3des,
        )
        .unwrap();
        let a11_aes = encode_nss_pbes2_aes256_cbc(
            global_salt,
            "",
            b"ff-e2e-aes---salt-32-bytes-long!",
            5,
            b"16byte-aes-iv!!!",
            &key_aes256,
        )
        .unwrap();

        let conn = Connection::open(prof_dir.join("key4.db")).unwrap();
        conn.execute_batch(
            "CREATE TABLE metaData (id TEXT, item1 BLOB, item2 BLOB);
             CREATE TABLE nssPrivate (id INTEGER PRIMARY KEY, a11 BLOB, a102 BLOB);",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO metaData (id, item1, item2) VALUES ('password', ?1, ?2)",
            rusqlite::params![global_salt.as_slice(), item2],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO nssPrivate (id, a11, a102) VALUES (1, ?1, ?2)",
            rusqlite::params![a11_3des, DEFAULT_NSS_SDR_KEY_ID.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO nssPrivate (id, a11, a102) VALUES (2, ?1, ?2)",
            rusqlite::params![a11_aes, DEFAULT_NSS_SDR_KEY_ID.as_slice()],
        )
        .unwrap();
        drop(conn);

        let logins_json = serde_json::json!({
            "logins": [
                {
                    "hostname": "https://old.mozilla.test",
                    "encryptedUsername": encrypt_firefox_sdr_3des(
                        &DEFAULT_NSS_SDR_KEY_ID,
                        &key_3des,
                        b"iv3des11",
                        b"fox_3des"
                    ),
                    "encryptedPassword": encrypt_firefox_sdr_3des(
                        &DEFAULT_NSS_SDR_KEY_ID,
                        &key_3des,
                        b"iv3des22",
                        b"pw-3des-e2e!"
                    ),
                    "timeCreated": 1700000000000i64
                },
                {
                    "hostname": "https://new144.mozilla.test",
                    "encryptedUsername": encrypt_firefox_sdr_aes256(
                        &DEFAULT_NSS_SDR_KEY_ID,
                        &key_aes256,
                        b"16byte-iv-user!!",
                        b"fox_aes256"
                    ).unwrap(),
                    "encryptedPassword": encrypt_firefox_sdr_aes256(
                        &DEFAULT_NSS_SDR_KEY_ID,
                        &key_aes256,
                        b"16byte-iv-pass!!",
                        b"pw-ff144-aes256-e2e!"
                    ).unwrap(),
                    "timeCreated": 1760000000000i64
                }
            ]
        });
        fs::write(
            prof_dir.join("logins.json"),
            serde_json::to_vec_pretty(&logins_json).unwrap(),
        )
        .unwrap();

        let detected = discover_gecko_profiles_in_root(
            GeckoBrand::Firefox,
            "Mozilla Firefox",
            &ff_root,
            Some(tmp.path()),
        );
        assert_eq!(detected.len(), 1);
        assert_eq!(detected[0].passwords_count, Some(2));
        let note = detected[0].passwords_note.as_deref().unwrap_or("");
        assert!(
            note.contains("automatically") && note.contains("Primary Password"),
            "expected updated automatic key4.db passwords_note, got: {note}"
        );

        let profile = BrowserProfile::open_at(
            tmp.path().join("astralis_ff_pw_prof"),
            tmp.path().join("astralis_ff_pw_cfg"),
        )
        .unwrap();
        let summary = import_selected_profiles(
            &profile,
            &[(&detected[0], ProfileImportSelection::default())],
        );
        assert_eq!(summary.bookmarks_imported, 2);
        assert_eq!(summary.history_imported, 5);
        assert_eq!(summary.passwords_imported, 2);
        assert_eq!(summary.passwords_failed, 0);
        assert_eq!(summary.passwords_locked_keyring, 0);
        assert!(summary.warnings.is_empty());

        let by_user: HashMap<String, String> = profile
            .vault
            .read()
            .passwords()
            .iter()
            .map(|p| (p.username.clone(), p.password.clone()))
            .collect();
        assert_eq!(by_user["fox_3des"], "pw-3des-e2e!");
        assert_eq!(by_user["fox_aes256"], "pw-ff144-aes256-e2e!");
    }
}

