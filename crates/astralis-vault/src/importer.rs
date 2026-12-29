use std::collections::HashMap;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use aes::Aes128;
use aes_gcm::{AeadInOut, Aes256Gcm, Key as AesGcmKey, KeyInit as AesGcmKeyInit};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use cbc::{Decryptor, Encryptor};
use pbkdf2::pbkdf2_hmac;
use rand::Rng;
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use url::Url;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Result, VaultError};
use crate::format::{
    AVAULT_MAGIC, PasskeyEntry, PasswordEntry, VAULT_SCHEMA_VERSION, VaultEnvelope, VaultPayload,
    now_rfc3339, open_envelope,
};
use crate::vault::{Vault, normalize_origin};

const SQLITE_HEADER_MAGIC: &[u8] = b"SQLite format 3\0";
const CHROMIUM_SALT: &[u8] = b"saltysalt";
const CHROMIUM_LINUX_V10_DEFAULT_SECRET: &str = "peanuts";
const CHROMIUM_LINUX_ITERATIONS: u32 = 1;
const CHROMIUM_MACOS_ITERATIONS: u32 = 1003;
const CHROMIUM_CBC_IV: [u8; 16] = [0x20u8; 16];
const CHROMIUM_GCM_NONCE_LEN: usize = 12;
const CHROMIUM_GCM_TAG_LEN: usize = 16;
/// Legacy pre-Chrome-80 Windows DPAPI blob magic (`dwVersion = 1`, `guidProvider = DF9D8CD0-...`).
const CHROMIUM_DPAPI_PREFIX: &[u8] = &[0x01, 0x00, 0x00, 0x00, 0xD0, 0x8C, 0x9D, 0xDF];
/// Seconds between Windows/WebKit epoch (1601-01-01) and Unix epoch (1970-01-01).
const WEBKIT_TO_UNIX_EPOCH_SECS: i64 = 11_644_473_600;

/// Supported Chromium-family desktop browsers for OS keyring / `Local State` key lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ChromiumBrowserBrand {
    Chrome,
    ChromeBeta,
    ChromeCanary,
    Chromium,
    Brave,
    Edge,
    Vivaldi,
    Opera,
}

/// Supported browser & password-manager import formats.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum ImportFormat {
    /// Automatically inspect file magic, JSON schema, or CSV headers.
    #[default]
    Auto,
    /// Chrome, Edge, Brave, Opera, or Vivaldi password CSV export (`name,url,username,password[,note]`).
    ChromeCsv,
    /// Mozilla Firefox CSV password export.
    FirefoxCsv,
    /// Mozilla Firefox `logins.json` export.
    FirefoxLoginsJson,
    /// Apple Safari Passwords CSV export (`Title,URL,Username,Password,Notes,OTPAuth`).
    SafariCsv,
    /// Bitwarden unencrypted JSON export.
    BitwardenJson,
    /// Bitwarden CSV export.
    BitwardenCsv,
    /// Chromium / Chrome / Edge / Brave / Opera / Vivaldi SQLite `Login Data` database.
    ChromiumSqlite,
    /// Astralis canonical vault JSON (`VaultPayload`).
    AstralisJson,
    /// Encrypted Astralis `.avault` v1 vault envelope (`AVAULT1`).
    AstralisAvault,
}

/// Strategy applied when an imported credential matches an existing entry (same origin & username).
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum ImportConflictPolicy {
    /// Keep the existing vault entry and skip the imported duplicate.
    #[default]
    SkipDuplicates,
    /// Update the existing vault entry with fields from the imported entry.
    Overwrite,
    /// Import the duplicate as an additional distinct entry with a fresh ID.
    KeepBoth,
}

/// Options controlling browser credential import behavior and Chromium/Firefox decryption keys.
#[derive(Clone, Default)]
pub struct ImportOptions {
    /// Expected input format (or [`ImportFormat::Auto`] to auto-detect).
    pub format: ImportFormat,
    /// Conflict resolution policy for duplicate credentials.
    pub conflict_policy: ImportConflictPolicy,
    /// Optional secret for Chromium Linux `v11` passwords (e.g., from OS Secret Service).
    pub chromium_v11_secret: Option<String>,
    /// Optional additional candidate secrets for Chromium Linux `v11` passwords
    /// (e.g., collected across Secret Service collections, `ksecretd`, and KDE KWallet).
    pub chromium_v11_secrets: Vec<Zeroizing<String>>,
    /// Optional custom secret for Chromium Linux `v10` passwords (defaults to `"peanuts"`).
    pub chromium_v10_secret: Option<String>,
    /// Optional secret for Chromium macOS `v10` passwords (PBKDF2 1003 iterations).
    pub chromium_macos_secret: Option<String>,
    /// Optional passphrase for decrypting an encrypted Astralis `.avault` v1 file.
    pub avault_passphrase: Option<Zeroizing<String>>,
    /// Optional 32-byte AES-256-GCM key unwrapped from Windows Chromium `Local State` via DPAPI.
    pub chromium_windows_aes_key: Option<Zeroizing<[u8; 32]>>,
    /// Optional path to Mozilla Firefox / Gecko `key4.db` for NSS decryption of `logins.json`.
    pub firefox_key4_db_path: Option<PathBuf>,
    /// Optional Firefox Primary Password used to unlock `key4.db` (defaults to empty string `""`).
    pub firefox_primary_password: Option<Zeroizing<String>>,
    /// Optional human-readable diagnostic recorded when OS keyring / Keychain / DPAPI lookup fails.
    pub key_lookup_diagnostic: Option<String>,
}

impl fmt::Debug for ImportOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let v11_secrets_dbg = if self.chromium_v11_secrets.is_empty() {
            "[]".to_string()
        } else {
            format!("[{} REDACTED]", self.chromium_v11_secrets.len())
        };
        f.debug_struct("ImportOptions")
            .field("format", &self.format)
            .field("conflict_policy", &self.conflict_policy)
            .field(
                "chromium_v11_secret",
                &self.chromium_v11_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("chromium_v11_secrets", &v11_secrets_dbg)
            .field(
                "chromium_v10_secret",
                &self.chromium_v10_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "chromium_macos_secret",
                &self.chromium_macos_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "avault_passphrase",
                &self.avault_passphrase.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "chromium_windows_aes_key",
                &self.chromium_windows_aes_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("firefox_key4_db_path", &self.firefox_key4_db_path)
            .field(
                "firefox_primary_password",
                &self.firefox_primary_password.as_ref().map(|_| "[REDACTED]"),
            )
            .field("key_lookup_diagnostic", &self.key_lookup_diagnostic)
            .finish()
    }
}

/// Summary report returned after importing credentials into a [`Vault`].
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ImportReport {
    pub format_detected: ImportFormat,
    pub imported: usize,
    pub updated: usize,
    pub skipped: usize,
    pub failed: usize,
    #[serde(default)]
    pub locked_app_bound: usize,
    #[serde(default)]
    pub locked_keyring: usize,
    pub warnings: Vec<String>,
}

impl ImportReport {
    fn new(format_detected: ImportFormat) -> Self {
        Self {
            format_detected,
            ..Self::default()
        }
    }
}

/// Detects the browser password export format from raw file bytes.
pub fn detect_format(data: &[u8]) -> Result<ImportFormat> {
    if data.starts_with(SQLITE_HEADER_MAGIC) {
        return Ok(ImportFormat::ChromiumSqlite);
    }

    let text = std::str::from_utf8(data).map_err(|_| {
        VaultError::InvalidFormat("unrecognized binary format (not SQLite or UTF-8)".into())
    })?;
    let trimmed = text.trim_start_matches('\u{feff}').trim_start();
    if trimmed.is_empty() {
        return Err(VaultError::InvalidFormat("empty import input".into()));
    }

    if trimmed.starts_with('{') {
        let value: serde_json::Value = serde_json::from_str(trimmed)?;
        if let Some(obj) = value.as_object() {
            if obj.get("magic").and_then(serde_json::Value::as_str) == Some(AVAULT_MAGIC)
                && obj.contains_key("ciphertext_b64")
                && obj.contains_key("kdf")
            {
                return Ok(ImportFormat::AstralisAvault);
            }
            if obj.contains_key("schema_version")
                && (obj.contains_key("passwords") || obj.contains_key("passkeys"))
            {
                return Ok(ImportFormat::AstralisJson);
            }
            if obj.get("logins").is_some_and(serde_json::Value::is_array) {
                return Ok(ImportFormat::FirefoxLoginsJson);
            }
            if obj.get("items").is_some_and(serde_json::Value::is_array) {
                return Ok(ImportFormat::BitwardenJson);
            }
        }
        return Err(VaultError::InvalidFormat(
            "unrecognized JSON password export schema".into(),
        ));
    }

    // Inspect CSV header row
    let mut rdr = csv::ReaderBuilder::new()
        .has_headers(true)
        .flexible(true)
        .from_reader(trimmed.as_bytes());
    let headers: Vec<String> = rdr.headers()?.iter().map(normalize_header).collect();

    let has = |col: &str| headers.iter().any(|h| h == col);

    if has("login_uri") && has("login_username") && has("login_password") {
        return Ok(ImportFormat::BitwardenCsv);
    }
    if has("httprealm") || has("formactionorigin") || has("timepasswordchanged") {
        return Ok(ImportFormat::FirefoxCsv);
    }
    if has("otpauth")
        || (!has("name") && has("title") && has("url") && has("username") && has("password"))
    {
        return Ok(ImportFormat::SafariCsv);
    }
    if has("url") && has("username") && has("password") {
        return Ok(ImportFormat::ChromeCsv);
    }

    Err(VaultError::InvalidFormat(format!(
        "unrecognized CSV headers: {:?}",
        headers
    )))
}

/// Imports credentials from a file on disk into `vault`.
///
/// - For Chromium SQLite databases (`Login Data`, `Login Data New`, `Login Data For Account`,
///   etc.), automatically uses [`import_chromium_sqlite_path`] so active WAL sidecar files are
///   replayed cleanly in an isolated, wiped temp copy, skips 0-byte stub databases cleanly, and
///   auto-resolves OS keyring / `Local State` keys when `options` carries no explicit Chromium
///   keys and the file lives inside a recognizable Chromium profile directory.
/// - For Firefox `logins.json` files, automatically discovers a sibling `key4.db` in the same
///   directory when `options.firefox_key4_db_path` is `None`.
pub fn import_file(
    vault: &mut Vault,
    path: impl AsRef<Path>,
    options: &ImportOptions,
) -> Result<ImportReport> {
    let path = path.as_ref();
    if matches!(
        options.format,
        ImportFormat::Auto | ImportFormat::ChromiumSqlite
    ) {
        let meta_len = fs::metadata(path)?.len();
        if meta_len == 0
            && (options.format == ImportFormat::ChromiumSqlite
                || is_chromium_login_db_filename(path))
        {
            return Ok(ImportReport::new(ImportFormat::ChromiumSqlite));
        }
        if meta_len >= SQLITE_HEADER_MAGIC.len() as u64 && file_starts_with_sqlite_magic(path)? {
            if !has_explicit_chromium_keys(options)
                && let Some((brand, user_data_dir)) = infer_chromium_context_from_path(path)
            {
                let resolved = resolve_chromium_import_options(brand, &user_data_dir);
                let mut merged = options.clone();
                merged.chromium_v11_secret = resolved.chromium_v11_secret;
                merged.chromium_v11_secrets = resolved.chromium_v11_secrets;
                merged.chromium_macos_secret = resolved.chromium_macos_secret;
                merged.chromium_windows_aes_key = resolved.chromium_windows_aes_key;
                if merged.key_lookup_diagnostic.is_none() {
                    merged.key_lookup_diagnostic = resolved.key_lookup_diagnostic;
                }
                return import_chromium_sqlite_path(vault, path, &merged);
            }
            return import_chromium_sqlite_path(vault, path, options);
        }
    }

    let data = fs::read(path)?;
    if options.firefox_key4_db_path.is_none() {
        let detected = match options.format {
            ImportFormat::Auto => detect_format(&data).ok(),
            explicit => Some(explicit),
        };
        if detected == Some(ImportFormat::FirefoxLoginsJson)
            && let Some(key4_path) = path
                .parent()
                .map(|p| p.join("key4.db"))
                .filter(|p| p.is_file())
        {
            let mut enriched = options.clone();
            enriched.firefox_key4_db_path = Some(key4_path);
            return import_bytes(vault, &data, &enriched);
        }
    }
    import_bytes(vault, &data, options)
}

fn is_chromium_login_db_filename(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| {
            matches!(
                name,
                "Login Data"
                    | "Login Data New"
                    | "Login Data For Account"
                    | "Login Data For Account New"
            )
        })
}

fn has_explicit_chromium_keys(options: &ImportOptions) -> bool {
    options.chromium_v11_secret.is_some()
        || !options.chromium_v11_secrets.is_empty()
        || options.chromium_v10_secret.is_some()
        || options.chromium_macos_secret.is_some()
        || options.chromium_windows_aes_key.is_some()
}

fn infer_chromium_context_from_path(db_path: &Path) -> Option<(ChromiumBrowserBrand, PathBuf)> {
    let profile_dir = db_path.parent()?;
    let local_state_dir = if profile_dir.join("Local State").is_file() {
        Some(profile_dir.to_path_buf())
    } else {
        profile_dir
            .parent()
            .filter(|parent| parent.join("Local State").is_file())
            .map(Path::to_path_buf)
    };

    let inferred_brand = infer_chromium_brand_from_path(db_path);
    match (inferred_brand, local_state_dir) {
        (Some(brand), Some(dir)) => Some((brand, dir)),
        (Some(brand), None) => {
            let fallback_dir = profile_dir
                .parent()
                .unwrap_or(profile_dir)
                .to_path_buf();
            Some((brand, fallback_dir))
        },
        (None, Some(dir)) => Some((ChromiumBrowserBrand::Chrome, dir)),
        (None, None) => None,
    }
}

fn infer_chromium_brand_from_path(path: &Path) -> Option<ChromiumBrowserBrand> {
    let components: Vec<String> = path
        .components()
        .filter_map(|c| c.as_os_str().to_str())
        .map(str::to_ascii_lowercase)
        .collect();
    let joined = components.join("/");

    if joined.contains("google-chrome-unstable")
        || joined.contains("chrome canary")
        || joined.contains("chrome sxs")
    {
        return Some(ChromiumBrowserBrand::ChromeCanary);
    }
    if joined.contains("google-chrome-beta") || joined.contains("chrome beta") {
        return Some(ChromiumBrowserBrand::ChromeBeta);
    }
    if joined.contains("brave-browser") || joined.contains("bravesoftware") || joined.contains("com.brave.browser") {
        return Some(ChromiumBrowserBrand::Brave);
    }
    if joined.contains("microsoft-edge")
        || joined.contains("microsoft edge")
        || joined.contains("microsoft/edge")
        || joined.contains("com.microsoft.edge")
    {
        return Some(ChromiumBrowserBrand::Edge);
    }
    if joined.contains("vivaldi") {
        return Some(ChromiumBrowserBrand::Vivaldi);
    }
    if joined.contains("opera") {
        return Some(ChromiumBrowserBrand::Opera);
    }
    if joined.contains("chromium") {
        return Some(ChromiumBrowserBrand::Chromium);
    }
    if joined.contains("google-chrome")
        || joined.contains("google/chrome")
        || joined.contains("com.google.chrome")
    {
        return Some(ChromiumBrowserBrand::Chrome);
    }
    None
}

fn file_starts_with_sqlite_magic(path: &Path) -> Result<bool> {
    let mut file = File::open(path)?;
    let mut header = [0u8; 16];
    let n = file.read(&mut header)?;
    Ok(n == SQLITE_HEADER_MAGIC.len() && header == SQLITE_HEADER_MAGIC)
}

/// Imports credentials from raw bytes into `vault` using the specified [`ImportOptions`].
pub fn import_bytes(
    vault: &mut Vault,
    data: &[u8],
    options: &ImportOptions,
) -> Result<ImportReport> {
    let format = match options.format {
        ImportFormat::Auto => detect_format(data)?,
        explicit => explicit,
    };

    match format {
        ImportFormat::Auto => unreachable!(),
        ImportFormat::ChromeCsv => import_chrome_csv(vault, data, options.conflict_policy),
        ImportFormat::FirefoxCsv => import_firefox_csv(vault, data, options.conflict_policy),
        ImportFormat::FirefoxLoginsJson => import_firefox_logins_json(vault, data, options),
        ImportFormat::SafariCsv => import_safari_csv(vault, data, options.conflict_policy),
        ImportFormat::BitwardenJson => import_bitwarden_json(vault, data, options.conflict_policy),
        ImportFormat::BitwardenCsv => import_bitwarden_csv(vault, data, options.conflict_policy),
        ImportFormat::ChromiumSqlite => import_chromium_sqlite(vault, data, options),
        ImportFormat::AstralisJson => import_astralis_json(vault, data, options.conflict_policy),
        ImportFormat::AstralisAvault => import_astralis_avault(vault, data, options),
    }
}

/// Encrypts a plaintext password using Linux Chromium `v10` (PBKDF2-HMAC-SHA1, 1 iteration,
/// salt `"saltysalt"`, AES-128-CBC with IV `0x20 * 16`, PKCS#7 padding).
///
/// Defaults to the Chromium hardcoded `"peanuts"` key when `secret` is `None`.
pub fn encrypt_chromium_v10_linux(plaintext: &str, secret: Option<&str>) -> Vec<u8> {
    let pass = secret.unwrap_or(CHROMIUM_LINUX_V10_DEFAULT_SECRET);
    encrypt_chromium_prefixed(b"v10", plaintext.as_bytes(), pass, CHROMIUM_LINUX_ITERATIONS)
}

/// Encrypts a plaintext password using Linux Chromium `v11` (PBKDF2-HMAC-SHA1, 1 iteration,
/// salt `"saltysalt"`, AES-128-CBC with IV `0x20 * 16`, PKCS#7 padding) with a custom keyring secret.
pub fn encrypt_chromium_v11_linux(plaintext: &str, secret: &str) -> Vec<u8> {
    encrypt_chromium_prefixed(b"v11", plaintext.as_bytes(), secret, CHROMIUM_LINUX_ITERATIONS)
}

/// Encrypts a plaintext password using Windows Chromium `v10` AES-256-GCM
/// (`b"v10" || 12-byte random nonce || ciphertext || 16-byte GCM tag`).
pub fn encrypt_chromium_v10_windows_aes_gcm(plaintext: &str, key: &[u8; 32]) -> Result<Vec<u8>> {
    encrypt_chromium_windows_aes_gcm_prefixed(b"v10", plaintext.as_bytes(), key)
}

/// Encrypts a plaintext password using Windows Chromium `v11` AES-256-GCM
/// (`b"v11" || 12-byte random nonce || ciphertext || 16-byte GCM tag`).
pub fn encrypt_chromium_v11_windows_aes_gcm(plaintext: &str, key: &[u8; 32]) -> Result<Vec<u8>> {
    encrypt_chromium_windows_aes_gcm_prefixed(b"v11", plaintext.as_bytes(), key)
}

fn encrypt_chromium_windows_aes_gcm_prefixed(
    prefix: &[u8; 3],
    plaintext: &[u8],
    key: &[u8; 32],
) -> Result<Vec<u8>> {
    let mut nonce_bytes = [0u8; CHROMIUM_GCM_NONCE_LEN];
    rand::rng().fill_bytes(&mut nonce_bytes);

    let key_arr: AesGcmKey<Aes256Gcm> = (*key).into();
    let cipher = Aes256Gcm::new(&key_arr);
    let nonce = nonce_bytes.into();

    let mut ct = plaintext.to_vec();
    cipher
        .encrypt_in_place(&nonce, b"", &mut ct)
        .map_err(|_| VaultError::Crypto("Chromium AES-256-GCM encryption failed".into()))?;

    let mut out = Vec::with_capacity(prefix.len() + CHROMIUM_GCM_NONCE_LEN + ct.len());
    out.extend_from_slice(prefix);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

fn encrypt_chromium_prefixed(
    prefix: &[u8; 3],
    plaintext: &[u8],
    secret: &str,
    iterations: u32,
) -> Vec<u8> {
    let mut key = Zeroizing::new([0u8; 16]);
    pbkdf2_hmac::<Sha1>(secret.as_bytes(), CHROMIUM_SALT, iterations, key.as_mut());
    let encryptor = Encryptor::<Aes128>::new(&(*key).into(), &CHROMIUM_CBC_IV.into());
    let ct = encryptor.encrypt_padded_vec::<Pkcs7>(plaintext);
    let mut out = Vec::with_capacity(3 + ct.len());
    out.extend_from_slice(prefix);
    out.extend_from_slice(&ct);
    out
}

/// Extracts the raw Windows DPAPI ciphertext blob from a Chromium `Local State` JSON file's
/// `os_crypt.encrypted_key` field (stripping the leading `"DPAPI"` prefix).
///
/// Returns `Ok(None)` if `os_crypt.encrypted_key` is absent, empty, or does not carry a `DPAPI` prefix.
pub fn extract_chromium_local_state_dpapi_blob(local_state_bytes: &[u8]) -> Result<Option<Vec<u8>>> {
    let text = strip_bom(local_state_bytes)?;
    let value: serde_json::Value = serde_json::from_str(text)?;
    let Some(encoded) = value
        .get("os_crypt")
        .and_then(|v| v.get("encrypted_key"))
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok(None);
    };
    let decoded = BASE64_STANDARD
        .decode(encoded)
        .map_err(|e| VaultError::Base64(format!("invalid os_crypt.encrypted_key base64: {e}")))?;
    let Some(dpapi_blob) = decoded.strip_prefix(b"DPAPI") else {
        return Ok(None);
    };
    if dpapi_blob.is_empty() {
        return Err(VaultError::InvalidFormat(
            "Chromium Local State DPAPI key blob is empty".into(),
        ));
    }
    Ok(Some(dpapi_blob.to_vec()))
}

/// Returns `true` if a Chromium `Local State` JSON file contains a Windows App-Bound Encryption key
/// (`os_crypt.app_bound_encrypted_key` starting with the `"APPB"` magic prefix after base64 decoding).
pub fn local_state_has_app_bound_key(local_state_bytes: &[u8]) -> bool {
    let Ok(text) = strip_bom(local_state_bytes) else {
        return false;
    };
    let Ok(value) = serde_json::from_str::<serde_json::Value>(text) else {
        return false;
    };
    let Some(encoded) = value
        .get("os_crypt")
        .and_then(|v| v.get("app_bound_encrypted_key"))
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return false;
    };
    BASE64_STANDARD
        .decode(encoded)
        .is_ok_and(|decoded| decoded.starts_with(b"APPB"))
}

/// Resolves OS-native Chromium decryption keys into [`ImportOptions`] for the given browser brand
/// and user-data directory.
///
/// - **Linux**: Unlocks & queries Freedesktop Secret Service (default collection first, then
///   service-wide, including `ksecretd` attributes) plus direct D-Bus KDE KWallet (`kwalletd6`
///   and `kwalletd5`), collecting all unique candidate `v11` secrets.
/// - **macOS**: Queries Apple Keychain across the full default search list (exact account first,
///   then wildcard account fallback) while aborting immediately on user cancel / auth failure.
/// - **Windows**: Reads `<user_data_dir>/Local State`, extracts the DPAPI blob, and unwraps the
///   32-byte AES-256-GCM key via Win32 `CryptUnprotectData` (`CRYPTPROTECT_UI_FORBIDDEN`).
///
/// Note: Only invoke this when the user explicitly initiates password import, as querying OS
/// keyrings on desktop platforms may prompt the user to unlock their keyring.
pub fn resolve_chromium_import_options(
    brand: ChromiumBrowserBrand,
    user_data_dir: &Path,
) -> ImportOptions {
    let mut options = ImportOptions::default();

    #[cfg(target_os = "linux")]
    {
        let _ = user_data_dir;
        let (secrets, diagnostic) = linux_chromium_secret_service_lookup(brand);
        if let Some(first) = secrets.first() {
            options.chromium_v11_secret = Some((**first).clone());
        }
        options.chromium_v11_secrets = secrets;
        options.key_lookup_diagnostic = diagnostic;
    }

    #[cfg(target_os = "macos")]
    {
        let (secret, diagnostic) = macos_chromium_keychain_lookup(brand, user_data_dir);
        options.chromium_macos_secret = secret;
        options.key_lookup_diagnostic = diagnostic;
    }

    #[cfg(target_os = "windows")]
    {
        let _ = brand;
        let (key, diagnostic) = windows_chromium_local_state_key_lookup(user_data_dir);
        options.chromium_windows_aes_key = key;
        options.key_lookup_diagnostic = diagnostic;
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = (brand, user_data_dir);
    }

    options
}

#[cfg(target_os = "linux")]
fn linux_chromium_secret_service_lookup(
    brand: ChromiumBrowserBrand,
) -> (Vec<Zeroizing<String>>, Option<String>) {
    use std::time::Duration;

    use dbus_secret_service::{EncryptionType, SecretService};

    let (app_ids, label_hint, kwallet_entries): (&[&str], &str, &[(&str, &str)]) = match brand {
        ChromiumBrowserBrand::Chrome => (
            &["chrome", "google-chrome"],
            "chrome safe storage",
            &[
                ("Chrome Keys", "Chrome Safe Storage"),
                ("Chromium Keys", "Chromium Safe Storage"),
            ],
        ),
        ChromiumBrowserBrand::ChromeBeta => (
            &["chrome", "google-chrome-beta", "chrome-beta"],
            "chrome safe storage",
            &[
                ("Chrome Keys", "Chrome Safe Storage"),
                ("Chrome Beta Keys", "Chrome Beta Safe Storage"),
                ("Chromium Keys", "Chromium Safe Storage"),
            ],
        ),
        ChromiumBrowserBrand::ChromeCanary => (
            &["chrome", "google-chrome-unstable", "chrome-canary"],
            "chrome safe storage",
            &[
                ("Chrome Keys", "Chrome Safe Storage"),
                ("Chrome Canary Keys", "Chrome Canary Safe Storage"),
                ("Chromium Keys", "Chromium Safe Storage"),
            ],
        ),
        ChromiumBrowserBrand::Chromium => (
            &["chromium", "chromium-browser"],
            "chromium safe storage",
            &[("Chromium Keys", "Chromium Safe Storage")],
        ),
        ChromiumBrowserBrand::Brave => (
            &["brave", "brave-browser"],
            "brave safe storage",
            &[
                ("Brave Keys", "Brave Safe Storage"),
                ("Chromium Keys", "Chromium Safe Storage"),
            ],
        ),
        ChromiumBrowserBrand::Edge => (
            &["microsoft-edge", "edge", "chromium"],
            "microsoft edge safe storage",
            &[
                ("Microsoft Edge Keys", "Microsoft Edge Safe Storage"),
                ("Chromium Keys", "Chromium Safe Storage"),
            ],
        ),
        ChromiumBrowserBrand::Vivaldi => (
            &["vivaldi", "vivaldi-stable", "chrome", "chromium"],
            "vivaldi safe storage",
            &[
                ("Vivaldi Keys", "Vivaldi Safe Storage"),
                ("Chrome Keys", "Chrome Safe Storage"),
                ("Chromium Keys", "Chromium Safe Storage"),
            ],
        ),
        ChromiumBrowserBrand::Opera => (
            &["opera", "chromium"],
            "opera safe storage",
            &[
                ("Opera Keys", "Opera Safe Storage"),
                ("Chromium Keys", "Chromium Safe Storage"),
            ],
        ),
    };

    let mut secrets: Vec<Zeroizing<String>> = Vec::new();
    let mut diag_notes: Vec<String> = Vec::new();

    let push_unique_secret = |out: &mut Vec<Zeroizing<String>>, candidate: Zeroizing<String>| {
        if !candidate.is_empty()
            && !out
                .iter()
                .any(|existing| existing.as_str() == candidate.as_str())
        {
            out.push(candidate);
        }
    };

    let timeout = Duration::from_secs(3);
    match SecretService::connect_with_connection_timeout(EncryptionType::Dh, timeout)
        .or_else(|_| SecretService::connect_with_connection_timeout(EncryptionType::Plain, timeout))
    {
        Ok(ss) => {
            // Unlock the default collection before searching so cold/locked GNOME Keyring,
            // KeePassXC, oo7, and ksecretd daemons do not return empty results.
            let default_collection = ss.get_default_collection().ok();
            if let Some(ref coll) = default_collection
                && let Err(err) = coll.ensure_unlocked()
            {
                diag_notes.push(format!(
                    "could not unlock default Secret Service collection ({err})"
                ));
            }

            let extract_item = |item: &dbus_secret_service::Item<'_>,
                                unlock_first: bool,
                                require_safe_storage_label: bool|
             -> Option<Zeroizing<String>> {
                // Always unlock locked items BEFORE reading labels or secrets.
                if unlock_first || item.is_locked().unwrap_or(false) {
                    let _ = item.unlock();
                }
                if require_safe_storage_label {
                    let label = item.get_label().ok()?.to_ascii_lowercase();
                    if !label.contains("safe storage") && !label.contains(label_hint) {
                        return None;
                    }
                }
                let secret_bytes = Zeroizing::new(item.get_secret().ok()?);
                if secret_bytes.is_empty() {
                    return None;
                }
                String::from_utf8(secret_bytes.to_vec())
                    .ok()
                    .map(Zeroizing::new)
            };

            let collect_query = |query: HashMap<&str, &str>,
                                 require_safe_storage_label: bool,
                                 out: &mut Vec<Zeroizing<String>>| {
                // 1. Prioritize the default collection.
                if let Some(ref coll) = default_collection
                    && let Ok(items) = coll.search_items(query.clone())
                {
                    for item in &items {
                        if let Some(secret) = extract_item(item, false, require_safe_storage_label)
                        {
                            push_unique_secret(out, secret);
                        }
                    }
                }
                // 2. Also search service-wide across any additional collections.
                if let Ok(results) = ss.search_items(query) {
                    for item in &results.unlocked {
                        if let Some(secret) = extract_item(item, false, require_safe_storage_label)
                        {
                            push_unique_secret(out, secret);
                        }
                    }
                    for item in &results.locked {
                        if let Some(secret) = extract_item(item, true, require_safe_storage_label) {
                            push_unique_secret(out, secret);
                        }
                    }
                }
            };

            // Pass 1: Standard Chromium libsecret schema lookup.
            for &app_id in app_ids {
                let query = HashMap::from([
                    ("xdg:schema", "chrome_libsecret_os_crypt_password_v2"),
                    ("application", app_id),
                ]);
                collect_query(query, false, &mut secrets);
            }

            // Pass 2: KDE `ksecretd` Secret Service attributes (`server` = folder, `user` = key).
            for &(folder, key) in kwallet_entries {
                let query = HashMap::from([("server", folder), ("user", key)]);
                collect_query(query, false, &mut secrets);
            }

            // Pass 3: Fallback lookup by `application` attribute with Safe Storage label check.
            for &app_id in app_ids {
                let query = HashMap::from([("application", app_id)]);
                collect_query(query, true, &mut secrets);
            }
        },
        Err(err) => {
            diag_notes.push(format!("Freedesktop Secret Service unavailable ({err})"));
        },
    }

    // Pass 4: Direct D-Bus KDE KWallet lookup (`kwalletd6`, then `kwalletd5`).
    linux_kwallet_dbus_lookup(kwallet_entries, &mut secrets, &mut diag_notes);

    let diagnostic = if secrets.is_empty() {
        if diag_notes.is_empty() {
            Some(format!(
                "no Linux keyring or KDE KWallet Safe Storage key found for {brand:?}"
            ))
        } else {
            Some(diag_notes.join("; "))
        }
    } else {
        None
    };

    (secrets, diagnostic)
}

#[cfg(target_os = "linux")]
fn linux_kwallet_dbus_lookup(
    kwallet_entries: &[(&str, &str)],
    secrets: &mut Vec<Zeroizing<String>>,
    diag_notes: &mut Vec<String>,
) {
    use std::time::Duration;

    use dbus::blocking::Connection as DbusConnection;

    let Ok(conn) = DbusConnection::new_session() else {
        return;
    };

    let is_kde_session = std::env::var("XDG_CURRENT_DESKTOP")
        .map(|v| v.to_ascii_lowercase().contains("kde"))
        .unwrap_or(false);

    let probe_timeout = Duration::from_secs(3);
    let call_timeout = Duration::from_secs(15);
    let dbus_proxy = conn.with_proxy(
        "org.freedesktop.DBus",
        "/org/freedesktop/DBus",
        probe_timeout,
    );

    for (service, object_path) in [
        ("org.kde.kwalletd6", "/modules/kwalletd6"),
        ("org.kde.kwalletd5", "/modules/kwalletd5"),
    ] {
        let has_owner = dbus_proxy
            .method_call::<(bool,), _, _, _>("org.freedesktop.DBus", "NameHasOwner", (service,))
            .map(|(v,)| v)
            .unwrap_or(false);

        // Avoid D-Bus-activating KWallet on non-KDE desktops if it is not already running.
        if !has_owner && (!secrets.is_empty() || !is_kde_session) {
            continue;
        }

        let proxy = conn.with_proxy(service, object_path, call_timeout);
        let mut wallet = proxy
            .method_call::<(String,), _, _, _>("org.kde.KWallet", "networkWallet", ())
            .map(|(w,)| w)
            .unwrap_or_default();
        if wallet.is_empty() {
            wallet = proxy
                .method_call::<(String,), _, _, _>("org.kde.KWallet", "localWallet", ())
                .map(|(w,)| w)
                .unwrap_or_default();
        }
        if wallet.is_empty() {
            continue;
        }

        let handle = match proxy.method_call::<(i32,), _, _, _>(
            "org.kde.KWallet",
            "open",
            (wallet.as_str(), 0i64, "Astralis"),
        ) {
            Ok((h,)) => h,
            Err(err) => {
                diag_notes.push(format!("KDE KWallet ({service}) open failed: {err}"));
                continue;
            },
        };

        if handle < 0 {
            diag_notes.push(format!(
                "KDE KWallet ({service}) access was denied or canceled"
            ));
            continue;
        }

        let count_before = secrets.len();
        for &(folder, key) in kwallet_entries {
            let has_folder = proxy
                .method_call::<(bool,), _, _, _>(
                    "org.kde.KWallet",
                    "hasFolder",
                    (handle, folder, "Astralis"),
                )
                .map(|(v,)| v)
                .unwrap_or(false);
            if !has_folder {
                continue;
            }
            if let Ok((password,)) = proxy.method_call::<(String,), _, _, _>(
                "org.kde.KWallet",
                "readPassword",
                (handle, folder, key, "Astralis"),
            ) {
                let candidate = Zeroizing::new(password);
                if !candidate.is_empty()
                    && !secrets
                        .iter()
                        .any(|existing| existing.as_str() == candidate.as_str())
                {
                    secrets.push(candidate);
                }
            }
        }

        let _: std::result::Result<(i32,), _> =
            proxy.method_call("org.kde.KWallet", "close", (handle, false, "Astralis"));

        if secrets.len() > count_before {
            break;
        }
    }
}

#[cfg(target_os = "macos")]
#[allow(deprecated)]
fn macos_find_generic_password(
    service: &str,
    account: Option<&str>,
) -> std::result::Result<Zeroizing<String>, i32> {
    use std::ffi::{c_char, c_void};
    use std::ptr;

    use security_framework_sys::keychain::SecKeychainFindGenericPassword;
    use security_framework_sys::keychain_item::SecKeychainItemFreeContent;

    const ERR_SEC_SUCCESS: i32 = 0;
    const ERR_SEC_PARAM: i32 = -50;

    let service_len = u32::try_from(service.len()).map_err(|_| ERR_SEC_PARAM)?;
    let (account_len, account_ptr): (u32, *const c_char) = match account {
        Some(acct) => (
            u32::try_from(acct.len()).map_err(|_| ERR_SEC_PARAM)?,
            acct.as_ptr().cast::<c_char>(),
        ),
        None => (0, ptr::null()),
    };

    let mut data_len: u32 = 0;
    let mut data: *mut c_void = ptr::null_mut();

    // SAFETY: Passing `ptr::null()` for `keychainOrArray` searches the user's full default
    // keychain search list. `service` and optional `account` point to valid UTF-8 byte slices
    // for the call duration, and `ptr::null_mut()` for `itemRef` avoids allocating a
    // `SecKeychainItemRef`.
    let status: i32 = unsafe {
        SecKeychainFindGenericPassword(
            ptr::null(),
            service_len,
            service.as_ptr().cast::<c_char>(),
            account_len,
            account_ptr,
            &mut data_len,
            &mut data,
            ptr::null_mut(),
        )
    };

    if status != ERR_SEC_SUCCESS {
        return Err(status);
    }

    if data.is_null() {
        return Ok(Zeroizing::new(String::new()));
    }

    // SAFETY: On `errSecSuccess`, Security.framework allocates `data_len` bytes at `data`,
    // which must be freed via `SecKeychainItemFreeContent(NULL, data)`. We copy into a
    // `Zeroizing` buffer before releasing the OS allocation.
    let raw = unsafe {
        let slice = std::slice::from_raw_parts(data.cast_const().cast::<u8>(), data_len as usize);
        let copied = Zeroizing::new(slice.to_vec());
        let _ = SecKeychainItemFreeContent(ptr::null_mut(), data);
        copied
    };

    String::from_utf8(raw.to_vec())
        .map(Zeroizing::new)
        .map_err(|_| ERR_SEC_PARAM)
}

#[cfg(target_os = "macos")]
fn macos_chromium_keychain_lookup(
    brand: ChromiumBrowserBrand,
    user_data_dir: &Path,
) -> (Option<String>, Option<String>) {
    const ERR_SEC_USER_CANCELED: i32 = -128;
    const ERR_SEC_AUTH_FAILED: i32 = -25293;
    const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;
    const ERR_SEC_INTERACTION_NOT_ALLOWED: i32 = -25308;

    let is_opera_gx = user_data_dir
        .to_string_lossy()
        .to_ascii_lowercase()
        .contains("operagx");

    let candidates: &[(&str, &str)] = match brand {
        ChromiumBrowserBrand::Chrome => &[("Chrome Safe Storage", "Chrome")],
        ChromiumBrowserBrand::ChromeBeta => &[
            ("Chrome Safe Storage", "Chrome"),
            ("Chrome Beta Safe Storage", "Chrome Beta"),
        ],
        ChromiumBrowserBrand::ChromeCanary => &[
            ("Chrome Canary Safe Storage", "Chrome Canary"),
            ("Chrome Canary Safe Storage", "Chrome"),
            ("Chrome Safe Storage", "Chrome"),
        ],
        ChromiumBrowserBrand::Chromium => &[("Chromium Safe Storage", "Chromium")],
        ChromiumBrowserBrand::Brave => &[("Brave Safe Storage", "Brave")],
        ChromiumBrowserBrand::Edge => &[("Microsoft Edge Safe Storage", "Microsoft Edge")],
        ChromiumBrowserBrand::Vivaldi => &[("Vivaldi Safe Storage", "Vivaldi")],
        ChromiumBrowserBrand::Opera if is_opera_gx => &[
            ("Opera GX Safe Storage", "Opera GX"),
            ("Opera Safe Storage", "Opera"),
        ],
        ChromiumBrowserBrand::Opera => &[
            ("Opera Safe Storage", "Opera"),
            ("Opera GX Safe Storage", "Opera GX"),
        ],
    };

    let mut last_error_status: Option<i32> = None;

    // Pass 1: Exact `(service, account)` lookup across the full keychain search list.
    for &(service, account) in candidates {
        match macos_find_generic_password(service, Some(account)) {
            Ok(secret) if !secret.is_empty() => return (Some((*secret).clone()), None),
            Ok(_) | Err(ERR_SEC_ITEM_NOT_FOUND) => {},
            Err(ERR_SEC_USER_CANCELED) => {
                return (
                    None,
                    Some(
                        "macOS Keychain access was denied or canceled (errSecUserCanceled). Allow Keychain access or export passwords as CSV."
                            .into(),
                    ),
                );
            },
            Err(ERR_SEC_AUTH_FAILED) => {
                return (
                    None,
                    Some(
                        "macOS Keychain authorization failed (errSecAuthFailed). Unlock your login Keychain or export passwords as CSV."
                            .into(),
                    ),
                );
            },
            Err(ERR_SEC_INTERACTION_NOT_ALLOWED) => {
                return (
                    None,
                    Some(
                        "macOS Keychain is locked and user interaction is not allowed (errSecInteractionNotAllowed)."
                            .into(),
                    ),
                );
            },
            Err(other) => {
                last_error_status = Some(other);
            },
        }
    }

    // Pass 2: Wildcard-account lookup (`account = NULL`) for each unique service name.
    let mut seen_services: Vec<&str> = Vec::new();
    for &(service, _) in candidates {
        if seen_services.contains(&service) {
            continue;
        }
        seen_services.push(service);
        match macos_find_generic_password(service, None) {
            Ok(secret) if !secret.is_empty() => return (Some((*secret).clone()), None),
            Ok(_) | Err(ERR_SEC_ITEM_NOT_FOUND) => {},
            Err(ERR_SEC_USER_CANCELED) => {
                return (
                    None,
                    Some(
                        "macOS Keychain access was denied or canceled (errSecUserCanceled). Allow Keychain access or export passwords as CSV."
                            .into(),
                    ),
                );
            },
            Err(ERR_SEC_AUTH_FAILED) => {
                return (
                    None,
                    Some(
                        "macOS Keychain authorization failed (errSecAuthFailed). Unlock your login Keychain or export passwords as CSV."
                            .into(),
                    ),
                );
            },
            Err(ERR_SEC_INTERACTION_NOT_ALLOWED) => {
                return (
                    None,
                    Some(
                        "macOS Keychain is locked and user interaction is not allowed (errSecInteractionNotAllowed)."
                            .into(),
                    ),
                );
            },
            Err(other) => {
                last_error_status = Some(other);
            },
        }
    }

    let diag = match last_error_status {
        Some(code) => format!(
            "no macOS Keychain Safe Storage entry found for {brand:?} (OSStatus {code})"
        ),
        None => format!("no macOS Keychain Safe Storage entry found for {brand:?}"),
    };
    (None, Some(diag))
}

#[cfg(target_os = "windows")]
fn windows_chromium_local_state_key_lookup(
    user_data_dir: &Path,
) -> (Option<Zeroizing<[u8; 32]>>, Option<String>) {
    let local_state_path = user_data_dir.join("Local State");
    let bytes = match fs::read(&local_state_path) {
        Ok(b) => b,
        Err(err) => {
            return (
                None,
                Some(format!(
                    "could not read Chromium Local State ({}): {err}",
                    local_state_path.display()
                )),
            );
        },
    };
    let dpapi_blob = match extract_chromium_local_state_dpapi_blob(&bytes) {
        Ok(Some(blob)) => blob,
        Ok(None) => {
            let msg = if local_state_has_app_bound_key(&bytes) {
                "Local State uses Windows App-Bound Encryption (APPB) without a DPAPI fallback key; export passwords as CSV from the browser"
            } else {
                "Chromium Local State does not contain a Windows DPAPI encrypted_key"
            };
            return (None, Some(msg.to_string()));
        },
        Err(err) => {
            return (
                None,
                Some(format!("could not parse Chromium Local State: {err}")),
            );
        },
    };
    let raw_key = match windows_dpapi_unprotect(&dpapi_blob) {
        Ok(k) => k,
        Err(err) => return (None, Some(err.to_string())),
    };
    if raw_key.len() != 32 {
        return (
            None,
            Some(format!(
                "unexpected DPAPI unwrapped key length: {} bytes (expected 32)",
                raw_key.len()
            )),
        );
    }
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&raw_key);
    (Some(key), None)
}

#[cfg(target_os = "windows")]
fn windows_dpapi_unprotect(blob: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    use std::ffi::c_void;
    use std::ptr;

    #[repr(C)]
    struct DataBlob {
        cb_data: u32,
        pb_data: *mut u8,
    }

    const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;

    #[link(name = "crypt32")]
    unsafe extern "system" {
        fn CryptUnprotectData(
            p_data_in: *const DataBlob,
            ppsz_data_descr: *mut *mut u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut c_void,
            p_prompt_struct: *mut c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    }

    let cb_data = u32::try_from(blob.len())
        .map_err(|_| VaultError::Crypto("DPAPI blob exceeds maximum Win32 buffer size".into()))?;
    if cb_data == 0 {
        return Ok(Zeroizing::new(Vec::new()));
    }

    let mut input_copy = Zeroizing::new(blob.to_vec());
    let data_in = DataBlob {
        cb_data,
        pb_data: input_copy.as_mut_ptr(),
    };
    let mut data_out = DataBlob {
        cb_data: 0,
        pb_data: ptr::null_mut(),
    };

    // SAFETY: `data_in` references a valid byte slice for the call duration, `data_out` is a
    // stack-allocated out-parameter, and `CRYPTPROTECT_UI_FORBIDDEN` suppresses UI prompts.
    let ok = unsafe {
        CryptUnprotectData(
            &data_in,
            ptr::null_mut(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null_mut(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut data_out,
        )
    };

    if ok == 0 {
        return Err(VaultError::KeyringLocked(
            "Windows DPAPI CryptUnprotectData failed (wrong user session or locked credentials)"
                .into(),
        ));
    }

    if data_out.pb_data.is_null() {
        return Ok(Zeroizing::new(Vec::new()));
    }

    let out_len = data_out.cb_data as usize;
    // SAFETY: On success, `CryptUnprotectData` allocates `out_len` bytes via `LocalAlloc` at
    // `data_out.pb_data` which must be freed via `LocalFree`. We copy into a `Zeroizing` buffer,
    // zeroize the Win32 allocation in place, and free it.
    let result = unsafe {
        let slice = std::slice::from_raw_parts_mut(data_out.pb_data, out_len);
        let copied = Zeroizing::new(slice.to_vec());
        slice.zeroize();
        LocalFree(data_out.pb_data.cast::<c_void>());
        copied
    };

    Ok(result)
}

/// Decrypts a Chromium `password_value` SQLite BLOB.
///
/// Supports:
/// - Plaintext UTF-8 passwords (no `v10`/`v11`/`v20`/DPAPI prefix)
/// - Windows `v10`/`v11` AES-256-GCM (`options.chromium_windows_aes_key`)
/// - Windows `v20` App-Bound Encryption detection (`Err(VaultError::AppBoundEncrypted)`)
/// - Windows legacy pre-Chrome-80 DPAPI blobs (`01 00 00 00 D0 8C 9D DF`, on Windows)
/// - macOS `v10` (`options.chromium_macos_secret`, 1003 PBKDF2-HMAC-SHA1 iterations)
/// - Linux `v10` (`options.chromium_v10_secret`, `"peanuts"`, and `""`, 1 PBKDF2-HMAC-SHA1 iteration)
/// - Linux `v11` (all candidates from `chromium_v11_secret` + `chromium_v11_secrets`, then `""`
///   and `"peanuts"`, 1 PBKDF2-HMAC-SHA1 iteration)
pub fn decrypt_chromium_password(blob: &[u8], options: &ImportOptions) -> Result<String> {
    if blob.is_empty() {
        return Ok(String::new());
    }

    if blob.starts_with(b"v20") {
        return Err(VaultError::AppBoundEncrypted);
    }

    if let Some(payload) = blob.strip_prefix(b"v10") {
        // 1. Windows AES-256-GCM (authenticated AEAD — zero false positives).
        if let Some(ref win_key) = options.chromium_windows_aes_key {
            if payload.len() >= CHROMIUM_GCM_NONCE_LEN + CHROMIUM_GCM_TAG_LEN
                && let Ok(plain) = decrypt_chromium_aes256_gcm(payload, win_key)
            {
                return Ok(plain);
            }
            if options.chromium_macos_secret.is_none() && options.chromium_v10_secret.is_none() {
                return Err(VaultError::Crypto(
                    "failed to decrypt Chromium v10 password with Windows AES-256-GCM key".into(),
                ));
            }
        }

        // 2. macOS v10 (1003 PBKDF2-HMAC-SHA1 iterations) before Linux fallbacks.
        if let Some(mac_secret) = options.chromium_macos_secret.as_deref()
            && let Ok(plain) =
                decrypt_chromium_aes128_cbc(payload, mac_secret, CHROMIUM_MACOS_ITERATIONS)
        {
            return Ok(plain);
        }

        // 3. Linux v10: explicit custom v10 secret (if set), then "peanuts", then "".
        let mut tried: Vec<&str> = Vec::with_capacity(3);
        if let Some(custom) = options.chromium_v10_secret.as_deref() {
            tried.push(custom);
        }
        for fallback in [CHROMIUM_LINUX_V10_DEFAULT_SECRET, ""] {
            if !tried.contains(&fallback) {
                tried.push(fallback);
            }
        }
        for candidate in tried {
            if let Ok(plain) =
                decrypt_chromium_aes128_cbc(payload, candidate, CHROMIUM_LINUX_ITERATIONS)
            {
                return Ok(plain);
            }
        }

        if options.chromium_windows_aes_key.is_none()
            && options.chromium_macos_secret.is_none()
            && options.chromium_v10_secret.is_none()
        {
            let msg = match options.key_lookup_diagnostic.as_deref() {
                Some(diag) => format!(
                    "Chromium v10 password requires OS keyring or Local State decryption key ({diag})"
                ),
                None => "Chromium v10 password requires OS keyring or Local State decryption key"
                    .to_string(),
            };
            return Err(VaultError::KeyringLocked(msg));
        }

        return Err(VaultError::Crypto(
            "failed to decrypt Chromium v10 password blob".into(),
        ));
    }

    if let Some(payload) = blob.strip_prefix(b"v11") {
        // 1. Windows AES-256-GCM if supplied (v11 prefix).
        if let Some(ref win_key) = options.chromium_windows_aes_key {
            if payload.len() >= CHROMIUM_GCM_NONCE_LEN + CHROMIUM_GCM_TAG_LEN
                && let Ok(plain) = decrypt_chromium_aes256_gcm(payload, win_key)
            {
                return Ok(plain);
            }
            if options.chromium_v11_secret.is_none() && options.chromium_v11_secrets.is_empty() {
                return Err(VaultError::Crypto(
                    "failed to decrypt Chromium v11 password with Windows AES-256-GCM key".into(),
                ));
            }
        }

        // 2. Linux v11: try every unique candidate secret from `chromium_v11_secret` +
        //    `chromium_v11_secrets`, then fall back to empty string `""` and `"peanuts"`.
        let mut explicit_candidates: Vec<&str> = Vec::new();
        if let Some(s) = options.chromium_v11_secret.as_deref() {
            explicit_candidates.push(s);
        }
        for s in &options.chromium_v11_secrets {
            let candidate = s.as_str();
            if !explicit_candidates.contains(&candidate) {
                explicit_candidates.push(candidate);
            }
        }
        let had_v11_secret = !explicit_candidates.is_empty();

        for candidate in &explicit_candidates {
            if let Ok(plain) =
                decrypt_chromium_aes128_cbc(payload, candidate, CHROMIUM_LINUX_ITERATIONS)
            {
                return Ok(plain);
            }
        }

        for fallback in ["", CHROMIUM_LINUX_V10_DEFAULT_SECRET] {
            if !explicit_candidates.contains(&fallback)
                && let Ok(plain) =
                    decrypt_chromium_aes128_cbc(payload, fallback, CHROMIUM_LINUX_ITERATIONS)
            {
                return Ok(plain);
            }
        }

        if had_v11_secret {
            return Err(VaultError::Crypto(
                "failed to decrypt Chromium v11 password with OS keyring secret(s)".into(),
            ));
        }

        let msg = match options.key_lookup_diagnostic.as_deref() {
            Some(diag) => format!(
                "Chromium v11 password requires OS keyring secret ({diag})"
            ),
            None => "Chromium v11 password requires chromium_v11_secret from OS Secret Service or KWallet"
                .to_string(),
        };
        return Err(VaultError::KeyringLocked(msg));
    }

    if blob.starts_with(CHROMIUM_DPAPI_PREFIX) {
        #[cfg(target_os = "windows")]
        {
            let plain_bytes = windows_dpapi_unprotect(blob)?;
            return String::from_utf8(plain_bytes.to_vec()).map_err(|_| {
                VaultError::Crypto("decrypted Windows DPAPI password is not valid UTF-8".into())
            });
        }
        #[cfg(not(target_os = "windows"))]
        {
            return Err(VaultError::KeyringLocked(
                "legacy Windows DPAPI-encrypted password requires the originating Windows account"
                    .into(),
            ));
        }
    }

    String::from_utf8(blob.to_vec()).map_err(|_| {
        VaultError::Crypto(
            "unrecognized encrypted Chromium password blob (not plaintext, v10, v11, v20, or DPAPI)"
                .into(),
        )
    })
}

fn decrypt_chromium_aes256_gcm(payload: &[u8], key: &[u8; 32]) -> Result<String> {
    if payload.len() < CHROMIUM_GCM_NONCE_LEN + CHROMIUM_GCM_TAG_LEN {
        return Err(VaultError::Crypto(
            "invalid AES-256-GCM ciphertext length".into(),
        ));
    }
    let nonce_bytes: [u8; CHROMIUM_GCM_NONCE_LEN] = payload[..CHROMIUM_GCM_NONCE_LEN]
        .try_into()
        .map_err(|_| VaultError::Crypto("invalid AES-256-GCM nonce length".into()))?;
    let key_arr: AesGcmKey<Aes256Gcm> = (*key).into();
    let cipher = Aes256Gcm::new(&key_arr);
    let nonce = nonce_bytes.into();

    let mut plain_bytes = Zeroizing::new(payload[CHROMIUM_GCM_NONCE_LEN..].to_vec());
    cipher
        .decrypt_in_place(&nonce, b"", &mut *plain_bytes)
        .map_err(|_| VaultError::Crypto("AES-256-GCM authentication/key error".into()))?;

    String::from_utf8(plain_bytes.to_vec())
        .map_err(|_| VaultError::Crypto("decrypted Chromium password is not valid UTF-8".into()))
}

fn decrypt_chromium_aes128_cbc(ciphertext: &[u8], secret: &str, iterations: u32) -> Result<String> {
    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(16) {
        return Err(VaultError::Crypto(
            "invalid AES-128-CBC ciphertext length".into(),
        ));
    }
    let mut key = Zeroizing::new([0u8; 16]);
    pbkdf2_hmac::<Sha1>(secret.as_bytes(), CHROMIUM_SALT, iterations, key.as_mut());
    let decryptor = Decryptor::<Aes128>::new(&(*key).into(), &CHROMIUM_CBC_IV.into());
    let plain_bytes = Zeroizing::new(
        decryptor
            .decrypt_padded_vec::<Pkcs7>(ciphertext)
            .map_err(|_| VaultError::Crypto("AES-128-CBC padding/key error".into()))?,
    );
    String::from_utf8(plain_bytes.to_vec())
        .map_err(|_| VaultError::Crypto("decrypted Chromium password is not valid UTF-8".into()))
}

// -----------------------------------------------------------------------------
// Format-Specific Importers
// -----------------------------------------------------------------------------

fn strip_bom(data: &[u8]) -> Result<&str> {
    let s = std::str::from_utf8(data)
        .map_err(|e| VaultError::InvalidFormat(format!("import data is not valid UTF-8: {e}")))?;
    Ok(s.trim_start_matches('\u{feff}').trim_start())
}

fn normalize_header(header: &str) -> String {
    header
        .trim()
        .trim_start_matches('\u{feff}')
        .trim()
        .to_ascii_lowercase()
}

fn header_index_map(headers: &csv::StringRecord) -> HashMap<String, usize> {
    headers
        .iter()
        .enumerate()
        .map(|(i, h)| (normalize_header(h), i))
        .collect()
}

fn get_col<'a>(
    record: &'a csv::StringRecord,
    map: &HashMap<String, usize>,
    names: &[&str],
) -> &'a str {
    for name in names {
        if let Some(&idx) = map.get(*name)
            && let Some(val) = record.get(idx)
        {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return trimmed;
            }
        }
    }
    ""
}

fn get_col_raw<'a>(
    record: &'a csv::StringRecord,
    map: &HashMap<String, usize>,
    names: &[&str],
) -> &'a str {
    for name in names {
        if let Some(&idx) = map.get(*name)
            && let Some(val) = record.get(idx)
            && !val.is_empty()
        {
            return val;
        }
    }
    ""
}

fn import_chrome_csv(
    vault: &mut Vault,
    data: &[u8],
    policy: ImportConflictPolicy,
) -> Result<ImportReport> {
    let text = strip_bom(data)?;
    let mut rdr = csv::ReaderBuilder::new()
        .has_headers(true)
        .flexible(true)
        .from_reader(text.as_bytes());
    let map = header_index_map(rdr.headers()?);
    let mut report = ImportReport::new(ImportFormat::ChromeCsv);

    for (idx, row) in rdr.records().enumerate() {
        let record = match row {
            Ok(r) => r,
            Err(e) => {
                report.failed += 1;
                report
                    .warnings
                    .push(format!("Chrome CSV row {} parse error: {e}", idx + 2));
                continue;
            },
        };

        let url = get_col(&record, &map, &["url"]);
        let username = get_col_raw(&record, &map, &["username"]);
        let password = get_col_raw(&record, &map, &["password"]);
        let title = get_col(&record, &map, &["name", "title"]);
        let notes = get_col_raw(&record, &map, &["note", "notes"]);

        if url.is_empty() && username.is_empty() && password.is_empty() {
            report.skipped += 1;
            continue;
        }

        let entry = build_password_entry(
            title,
            url,
            username,
            password,
            None,
            notes,
            Vec::new(),
            None,
            None,
        );
        apply_password_entry(vault, entry, policy, &mut report);
    }

    Ok(report)
}

fn import_firefox_csv(
    vault: &mut Vault,
    data: &[u8],
    policy: ImportConflictPolicy,
) -> Result<ImportReport> {
    let text = strip_bom(data)?;
    let mut rdr = csv::ReaderBuilder::new()
        .has_headers(true)
        .flexible(true)
        .from_reader(text.as_bytes());
    let map = header_index_map(rdr.headers()?);
    let mut report = ImportReport::new(ImportFormat::FirefoxCsv);

    for (idx, row) in rdr.records().enumerate() {
        let record = match row {
            Ok(r) => r,
            Err(e) => {
                report.failed += 1;
                report
                    .warnings
                    .push(format!("Firefox CSV row {} parse error: {e}", idx + 2));
                continue;
            },
        };

        let url = get_col(&record, &map, &["url", "formactionorigin"]);
        let username = get_col_raw(&record, &map, &["username"]);
        let password = get_col_raw(&record, &map, &["password"]);
        let created = parse_unix_millis_rfc3339(get_col(&record, &map, &["timecreated"]));
        let updated = parse_unix_millis_rfc3339(get_col(&record, &map, &["timepasswordchanged"]));

        if url.is_empty() && username.is_empty() && password.is_empty() {
            report.skipped += 1;
            continue;
        }

        let entry = build_password_entry(
            "",
            url,
            username,
            password,
            None,
            "",
            Vec::new(),
            created,
            updated,
        );
        apply_password_entry(vault, entry, policy, &mut report);
    }

    Ok(report)
}

#[derive(Deserialize)]
struct FirefoxLoginsFile {
    #[serde(default)]
    logins: Vec<FirefoxLoginRecord>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FirefoxLoginRecord {
    #[serde(default)]
    hostname: String,
    #[serde(default)]
    origin: String,
    #[serde(default)]
    form_submit_url: Option<String>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    encrypted_username: Option<String>,
    #[serde(default)]
    encrypted_password: Option<String>,
    #[serde(default)]
    time_created: Option<i64>,
    #[serde(default)]
    time_password_changed: Option<i64>,
}

fn import_firefox_logins_json(
    vault: &mut Vault,
    data: &[u8],
    options: &ImportOptions,
) -> Result<ImportReport> {
    enum Key4State {
        Unloaded,
        Loaded(crate::firefox_nss::FirefoxKeyStore),
        Locked(String),
        Failed(String),
    }

    let text = strip_bom(data)?;
    let parsed: FirefoxLoginsFile = serde_json::from_str(text)?;
    let mut report = ImportReport::new(ImportFormat::FirefoxLoginsJson);
    let mut key4_state = Key4State::Unloaded;

    for (idx, login) in parsed.logins.into_iter().enumerate() {
        let url = if !login.hostname.trim().is_empty() {
            login.hostname.trim().to_string()
        } else if !login.origin.trim().is_empty() {
            login.origin.trim().to_string()
        } else {
            login.form_submit_url.unwrap_or_default().trim().to_string()
        };

        let created = login.time_created.and_then(unix_millis_to_rfc3339);
        let updated = login.time_password_changed.and_then(unix_millis_to_rfc3339);

        if let Some(password) = login.password {
            let username = login.username.unwrap_or_default();
            let entry = build_password_entry(
                "",
                &url,
                &username,
                &password,
                None,
                "",
                Vec::new(),
                created,
                updated,
            );
            apply_password_entry(vault, entry, options.conflict_policy, &mut report);
            continue;
        }

        let has_enc_pw = login
            .encrypted_password
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        let has_enc_user = login
            .encrypted_username
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());

        if !has_enc_pw && !has_enc_user {
            report.skipped += 1;
            continue;
        }

        let Some(ref key4_path) = options.firefox_key4_db_path else {
            report.failed += 1;
            report.locked_keyring += 1;
            report.warnings.push(format!(
                "Firefox logins.json entry {} ({}) is NSS-encrypted; export plaintext CSV from Firefox Lockwise or decrypt with key4.db first",
                idx + 1,
                url
            ));
            continue;
        };

        if matches!(key4_state, Key4State::Unloaded) {
            let primary_pw = options
                .firefox_primary_password
                .as_deref()
                .map(String::as_str)
                .unwrap_or("");
            key4_state = match crate::firefox_nss::FirefoxKeyStore::open(key4_path, primary_pw) {
                Ok(store) => Key4State::Loaded(store),
                Err(VaultError::KeyringLocked(reason)) => Key4State::Locked(reason),
                Err(err) => Key4State::Failed(err.to_string()),
            };
        }

        let store = match &key4_state {
            Key4State::Loaded(s) => s,
            Key4State::Locked(reason) => {
                report.failed += 1;
                report.locked_keyring += 1;
                report.warnings.push(format!(
                    "Firefox logins.json entry {} ({}) could not be decrypted: {reason}",
                    idx + 1,
                    url
                ));
                continue;
            },
            Key4State::Failed(err) => {
                report.failed += 1;
                report.warnings.push(format!(
                    "Firefox logins.json entry {} ({}) could not open Firefox key4.db: {err}",
                    idx + 1,
                    url
                ));
                continue;
            },
            Key4State::Unloaded => unreachable!(),
        };

        let username = match login.encrypted_username.as_deref() {
            Some(enc_u) if !enc_u.trim().is_empty() => match store.decrypt_sdr_blob(enc_u) {
                Ok(u) => u,
                Err(err) => {
                    report.failed += 1;
                    report.warnings.push(format!(
                        "Firefox logins.json entry {} ({}) username decryption failed: {err}",
                        idx + 1,
                        url
                    ));
                    continue;
                },
            },
            _ => Zeroizing::new(login.username.unwrap_or_default()),
        };

        let password = match login.encrypted_password.as_deref() {
            Some(enc_p) if !enc_p.trim().is_empty() => match store.decrypt_sdr_blob(enc_p) {
                Ok(p) => p,
                Err(err) => {
                    report.failed += 1;
                    report.warnings.push(format!(
                        "Firefox logins.json entry {} ({}) password decryption failed: {err}",
                        idx + 1,
                        url
                    ));
                    continue;
                },
            },
            _ => Zeroizing::new(String::new()),
        };

        let entry = build_password_entry(
            "",
            &url,
            &username,
            &password,
            None,
            "",
            Vec::new(),
            created,
            updated,
        );
        apply_password_entry(vault, entry, options.conflict_policy, &mut report);
    }

    Ok(report)
}

fn import_safari_csv(
    vault: &mut Vault,
    data: &[u8],
    policy: ImportConflictPolicy,
) -> Result<ImportReport> {
    let text = strip_bom(data)?;
    let mut rdr = csv::ReaderBuilder::new()
        .has_headers(true)
        .flexible(true)
        .from_reader(text.as_bytes());
    let map = header_index_map(rdr.headers()?);
    let mut report = ImportReport::new(ImportFormat::SafariCsv);

    for (idx, row) in rdr.records().enumerate() {
        let record = match row {
            Ok(r) => r,
            Err(e) => {
                report.failed += 1;
                report
                    .warnings
                    .push(format!("Safari CSV row {} parse error: {e}", idx + 2));
                continue;
            },
        };

        let title = get_col(&record, &map, &["title", "name"]);
        let url = get_col(&record, &map, &["url"]);
        let username = get_col_raw(&record, &map, &["username"]);
        let password = get_col_raw(&record, &map, &["password"]);
        let notes = get_col_raw(&record, &map, &["notes", "note"]);
        let otp_raw = get_col(&record, &map, &["otpauth"]);
        let totp_secret = extract_totp_secret(otp_raw);

        if url.is_empty() && username.is_empty() && password.is_empty() {
            report.skipped += 1;
            continue;
        }

        let entry = build_password_entry(
            title,
            url,
            username,
            password,
            totp_secret,
            notes,
            Vec::new(),
            None,
            None,
        );
        apply_password_entry(vault, entry, policy, &mut report);
    }

    Ok(report)
}

#[derive(Deserialize)]
struct BitwardenJsonExport {
    #[serde(default)]
    encrypted: bool,
    #[serde(default)]
    folders: Vec<BitwardenFolder>,
    #[serde(default)]
    items: Vec<BitwardenItem>,
}

#[derive(Deserialize)]
struct BitwardenFolder {
    id: String,
    name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BitwardenItem {
    #[serde(rename = "type")]
    item_type: u32,
    #[serde(default)]
    name: String,
    #[serde(default)]
    notes: Option<String>,
    #[serde(default)]
    folder_id: Option<String>,
    #[serde(default)]
    login: Option<BitwardenLogin>,
}

#[derive(Deserialize)]
struct BitwardenLogin {
    #[serde(default)]
    uris: Vec<BitwardenUri>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    totp: Option<String>,
}

#[derive(Deserialize)]
struct BitwardenUri {
    #[serde(default)]
    uri: Option<String>,
}

fn import_bitwarden_json(
    vault: &mut Vault,
    data: &[u8],
    policy: ImportConflictPolicy,
) -> Result<ImportReport> {
    let text = strip_bom(data)?;
    let export: BitwardenJsonExport = serde_json::from_str(text)?;
    if export.encrypted {
        return Err(VaultError::InvalidFormat(
            "Bitwarden JSON export is encrypted; export unencrypted JSON to import".into(),
        ));
    }

    let folder_map: HashMap<String, String> = export
        .folders
        .into_iter()
        .map(|f| (f.id, f.name))
        .collect();

    let mut report = ImportReport::new(ImportFormat::BitwardenJson);

    for item in export.items {
        // Bitwarden type 1 == Login
        if item.item_type != 1 {
            report.skipped += 1;
            report.warnings.push(format!(
                "skipped non-login Bitwarden item '{}' (type {})",
                item.name, item.item_type
            ));
            continue;
        }
        let Some(login) = item.login else {
            report.skipped += 1;
            continue;
        };

        let url = login
            .uris
            .into_iter()
            .filter_map(|u| u.uri)
            .find(|u| !u.trim().is_empty())
            .unwrap_or_default();
        let username = login.username.unwrap_or_default();
        let password = login.password.unwrap_or_default();
        let totp_secret = login.totp.as_deref().and_then(extract_totp_secret);
        let notes = item.notes.unwrap_or_default();
        let mut tags = Vec::new();
        if let Some(fid) = item.folder_id
            && let Some(fname) = folder_map.get(&fid)
            && !fname.trim().is_empty()
        {
            tags.push(fname.clone());
        }

        let entry = build_password_entry(
            &item.name,
            &url,
            &username,
            &password,
            totp_secret,
            &notes,
            tags,
            None,
            None,
        );
        apply_password_entry(vault, entry, policy, &mut report);
    }

    Ok(report)
}

fn import_bitwarden_csv(
    vault: &mut Vault,
    data: &[u8],
    policy: ImportConflictPolicy,
) -> Result<ImportReport> {
    let text = strip_bom(data)?;
    let mut rdr = csv::ReaderBuilder::new()
        .has_headers(true)
        .flexible(true)
        .from_reader(text.as_bytes());
    let map = header_index_map(rdr.headers()?);
    let mut report = ImportReport::new(ImportFormat::BitwardenCsv);

    for (idx, row) in rdr.records().enumerate() {
        let record = match row {
            Ok(r) => r,
            Err(e) => {
                report.failed += 1;
                report
                    .warnings
                    .push(format!("Bitwarden CSV row {} parse error: {e}", idx + 2));
                continue;
            },
        };

        let item_type = get_col(&record, &map, &["type"]);
        if !item_type.is_empty() && !item_type.eq_ignore_ascii_case("login") {
            report.skipped += 1;
            report.warnings.push(format!(
                "skipped non-login Bitwarden CSV row {} (type '{}')",
                idx + 2,
                item_type
            ));
            continue;
        }

        let folder = get_col(&record, &map, &["folder"]);
        let name = get_col(&record, &map, &["name"]);
        let notes = get_col_raw(&record, &map, &["notes"]);
        let uri_raw = get_col(&record, &map, &["login_uri"]);
        // Bitwarden CSV separates multiple URIs by commas or newlines; use the first non-empty URI.
        let url = uri_raw
            .split(['\n', ','])
            .map(str::trim)
            .find(|s| !s.is_empty())
            .unwrap_or("");
        let username = get_col_raw(&record, &map, &["login_username"]);
        let password = get_col_raw(&record, &map, &["login_password"]);
        let totp_secret = extract_totp_secret(get_col(&record, &map, &["login_totp"]));
        let tags = if folder.is_empty() {
            Vec::new()
        } else {
            vec![folder.to_string()]
        };

        if url.is_empty() && username.is_empty() && password.is_empty() {
            report.skipped += 1;
            continue;
        }

        let entry = build_password_entry(
            name,
            url,
            username,
            password,
            totp_secret,
            notes,
            tags,
            None,
            None,
        );
        apply_password_entry(vault, entry, policy, &mut report);
    }

    Ok(report)
}

fn sqlite_sidecar_path(db_path: &Path, suffix: &str) -> PathBuf {
    let mut os = db_path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

fn copy_sqlite_file_shared(src: &Path, dst: &Path) -> std::io::Result<()> {
    let mut src_opts = OpenOptions::new();
    src_opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
        src_opts.share_mode(0x1 | 0x2 | 0x4);
    }
    let mut reader = src_opts.open(src)?;
    let mut writer = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(dst)?;
    std::io::copy(&mut reader, &mut writer)?;
    writer.flush()?;
    Ok(())
}

fn make_file_writable_restricted(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    {
        #[allow(clippy::permissions_set_readonly_false)]
        {
            let mut perms = fs::metadata(path)?.permissions();
            if perms.readonly() {
                perms.set_readonly(false);
                fs::set_permissions(path, perms)?;
            }
        }
    }
    Ok(())
}

fn secure_wipe_file(path: &Path) {
    if !path.is_file() {
        return;
    }
    let _ = make_file_writable_restricted(path);
    if let Ok(mut file) = OpenOptions::new().write(true).open(path)
        && let Ok(meta) = file.metadata()
    {
        let mut remaining = meta.len();
        let zeros = [0u8; 8192];
        while remaining > 0 {
            let chunk = remaining.min(zeros.len() as u64) as usize;
            if file.write_all(&zeros[..chunk]).is_err() {
                break;
            }
            remaining -= chunk as u64;
        }
        let _ = file.flush();
        let _ = file.sync_all();
    }
    let _ = fs::remove_file(path);
}

/// RAII temporary copy of a SQLite database (plus optional `-wal` sidecar)
/// inside a `0700` temp directory that zero-overwrites and unlinks every copied file on drop.
pub(crate) struct SecureSqliteTempCopy {
    dir: tempfile::TempDir,
    db_path: PathBuf,
}

impl SecureSqliteTempCopy {
    fn create_temp_dir(parent: Option<&Path>) -> Result<tempfile::TempDir> {
        let mut builder = tempfile::Builder::new();
        builder.prefix("astralis-vault-sqlite-");
        let dir = match parent {
            Some(p) => builder.tempdir_in(p)?,
            None => builder.tempdir()?,
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
        }
        Ok(dir)
    }

    pub(crate) fn from_path_in(db_path: &Path, parent: Option<&Path>) -> Result<Self> {
        let dir = Self::create_temp_dir(parent)?;
        let copied_db = dir.path().join("db.sqlite");

        copy_sqlite_file_shared(db_path, &copied_db)?;
        make_file_writable_restricted(&copied_db)?;

        let guard = Self {
            dir,
            db_path: copied_db,
        };

        if !file_starts_with_sqlite_magic(&guard.db_path)? {
            return Err(VaultError::InvalidFormat(
                "input is not a valid SQLite 3 database".into(),
            ));
        }

        // Copy only `-wal` (never `-shm`): SQLite holds mandatory Win32 byte-range locks on
        // `-shm` during active WAL connections (`ERROR_LOCK_VIOLATION` / OS error 33 on Windows),
        // and SQLite cleanly rebuilds a fresh `-shm` WAL index from `-wal` when opening the
        // isolated copy read-write. Ignore non-fatal `-wal` copy errors so a locked sidecar
        // never aborts importing the main database copy.
        let src_wal = sqlite_sidecar_path(db_path, "-wal");
        if src_wal.is_file() {
            let dst_wal = sqlite_sidecar_path(&guard.db_path, "-wal");
            if copy_sqlite_file_shared(&src_wal, &dst_wal).is_ok() {
                let _ = make_file_writable_restricted(&dst_wal);
            } else {
                let _ = fs::remove_file(&dst_wal);
            }
        }

        Ok(guard)
    }

    fn from_bytes(data: &[u8]) -> Result<Self> {
        if !data.starts_with(SQLITE_HEADER_MAGIC) {
            return Err(VaultError::InvalidFormat(
                "input is not a valid SQLite 3 database".into(),
            ));
        }
        let dir = Self::create_temp_dir(None)?;
        let copied_db = dir.path().join("db.sqlite");
        {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&copied_db)?;
            make_file_writable_restricted(&copied_db)?;
            file.write_all(data)?;
            file.flush()?;
        }
        Ok(Self {
            dir,
            db_path: copied_db,
        })
    }

    pub(crate) fn open_connection(&self) -> Result<Connection> {
        // Open read-write on the isolated copy so SQLite cleanly replays any copied `-wal` frames
        // even when the source database is actively locked by a running browser, falling back to
        // read-only and `?immutable=1` URI mode if needed.
        Connection::open_with_flags(
            &self.db_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .or_else(|_| {
            Connection::open_with_flags(
                &self.db_path,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )
        })
        .or_else(|_| {
            let uri = sqlite_immutable_uri(&self.db_path);
            Connection::open_with_flags(
                uri,
                OpenFlags::SQLITE_OPEN_READ_ONLY
                    | OpenFlags::SQLITE_OPEN_URI
                    | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )
        })
        .map_err(VaultError::Sqlite)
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

impl Drop for SecureSqliteTempCopy {
    fn drop(&mut self) {
        if let Ok(entries) = fs::read_dir(self.dir.path()) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_file() {
                    secure_wipe_file(&path);
                }
            }
        }
    }
}

/// Imports passwords from a Chromium SQLite `Login Data` database on disk in a WAL-safe manner.
///
/// Copies `db_path` along with any `<db_path>-wal` sidecar file into a restricted (`0700`)
/// temporary directory, clears read-only attributes so SQLite replays active WAL frames cleanly
/// even while Chrome/Edge/Brave is running, and securely zero-overwrites and unlinks all copied
/// temp files on drop. Empty 0-byte stub databases are skipped cleanly without errors or warnings.
pub fn import_chromium_sqlite_path(
    vault: &mut Vault,
    db_path: &Path,
    options: &ImportOptions,
) -> Result<ImportReport> {
    if fs::metadata(db_path)?.len() == 0 {
        return Ok(ImportReport::new(ImportFormat::ChromiumSqlite));
    }
    let temp_copy = SecureSqliteTempCopy::from_path_in(db_path, None)?;
    let conn = temp_copy.open_connection()?;
    let report = import_chromium_sqlite_conn(vault, &conn, options);
    // Explicitly close SQLite handles before `SecureSqliteTempCopy::drop` wipes & unlinks files.
    drop(conn);
    report
}

fn import_chromium_sqlite(
    vault: &mut Vault,
    data: &[u8],
    options: &ImportOptions,
) -> Result<ImportReport> {
    let temp_copy = SecureSqliteTempCopy::from_bytes(data)?;
    let conn = temp_copy.open_connection()?;
    let report = import_chromium_sqlite_conn(vault, &conn, options);
    drop(conn);
    report
}

fn import_chromium_sqlite_conn(
    vault: &mut Vault,
    conn: &Connection,
    options: &ImportOptions,
) -> Result<ImportReport> {
    // Inspect available columns on `logins` table
    let mut columns = Vec::new();
    {
        let mut pragma = conn.prepare("PRAGMA table_info(logins)")?;
        let col_rows = pragma.query_map([], |row| row.get::<_, String>(1))?;
        for col in col_rows {
            columns.push(col?.to_ascii_lowercase());
        }
    }
    if columns.is_empty() {
        return Err(VaultError::InvalidFormat(
            "SQLite database does not contain a 'logins' table".into(),
        ));
    }

    let has_col = |name: &str| columns.iter().any(|c| c == name);
    if !has_col("origin_url") || !has_col("username_value") || !has_col("password_value") {
        return Err(VaultError::InvalidFormat(
            "SQLite 'logins' table is missing required Chromium columns (origin_url, username_value, password_value)".into(),
        ));
    }

    let action_expr = if has_col("action_url") {
        "COALESCE(action_url, '')"
    } else {
        "''"
    };
    let signon_expr = if has_col("signon_realm") {
        "COALESCE(signon_realm, '')"
    } else {
        "''"
    };
    let display_expr = if has_col("display_name") {
        "COALESCE(display_name, '')"
    } else {
        "''"
    };
    let created_expr = if has_col("date_created") {
        "COALESCE(date_created, 0)"
    } else {
        "0"
    };
    let modified_expr = if has_col("date_password_modified") {
        "COALESCE(date_password_modified, 0)"
    } else if has_col("date_last_used") {
        "COALESCE(date_last_used, 0)"
    } else {
        "0"
    };
    let blacklisted_expr = if has_col("blacklisted_by_user") {
        "COALESCE(blacklisted_by_user, 0)"
    } else {
        "0"
    };

    let sql = format!(
        "SELECT COALESCE(origin_url, ''), {action_expr}, {signon_expr}, COALESCE(username_value, ''), password_value, {display_expr}, {created_expr}, {modified_expr}, {blacklisted_expr} FROM logins"
    );

    let mut report = ImportReport::new(ImportFormat::ChromiumSqlite);
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map([], |row| {
        let password_blob: Vec<u8> = match row.get_ref(4)? {
            rusqlite::types::ValueRef::Blob(b) => b.to_vec(),
            rusqlite::types::ValueRef::Text(t) => t.to_vec(),
            rusqlite::types::ValueRef::Null => Vec::new(),
            rusqlite::types::ValueRef::Integer(i) => i.to_string().into_bytes(),
            rusqlite::types::ValueRef::Real(f) => f.to_string().into_bytes(),
        };
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, String>(3)?,
            password_blob,
            row.get::<_, String>(5)?,
            row.get::<_, i64>(6)?,
            row.get::<_, i64>(7)?,
            row.get::<_, i64>(8)?,
        ))
    })?;

    for (idx, row_res) in rows.enumerate() {
        let (
            origin_url,
            action_url,
            signon_realm,
            username,
            password_blob,
            display_name,
            date_created,
            date_modified,
            blacklisted,
        ) = match row_res {
            Ok(r) => r,
            Err(e) => {
                report.failed += 1;
                report
                    .warnings
                    .push(format!("Chromium SQLite row {} read error: {e}", idx + 1));
                continue;
            },
        };

        if blacklisted != 0 {
            report.skipped += 1;
            continue;
        }
        if username.trim().is_empty() && password_blob.is_empty() {
            report.skipped += 1;
            continue;
        }

        let url = if !origin_url.trim().is_empty() {
            origin_url.trim().to_string()
        } else if !action_url.trim().is_empty() {
            action_url.trim().to_string()
        } else {
            signon_realm.trim().to_string()
        };

        let password = match decrypt_chromium_password(&password_blob, options) {
            Ok(p) => p,
            Err(VaultError::AppBoundEncrypted) => {
                report.locked_app_bound += 1;
                report.failed += 1;
                report.warnings.push(format!(
                    "Chromium SQLite row {} ({}) is protected by Windows App-Bound Encryption (v20) and cannot be decrypted externally; export passwords as CSV from the browser's Password Manager and import the CSV into Astralis",
                    idx + 1,
                    url
                ));
                continue;
            },
            Err(VaultError::KeyringLocked(reason)) => {
                report.locked_keyring += 1;
                report.failed += 1;
                report.warnings.push(format!(
                    "Chromium SQLite row {} ({}) decryption skipped (keyring locked/unavailable): {reason}",
                    idx + 1,
                    url
                ));
                continue;
            },
            Err(e) => {
                report.failed += 1;
                report.warnings.push(format!(
                    "Chromium SQLite row {} ({}) decryption failed: {e}",
                    idx + 1,
                    url
                ));
                continue;
            },
        };

        let created = webkit_micros_to_rfc3339(date_created);
        let updated = webkit_micros_to_rfc3339(date_modified);

        let entry = build_password_entry(
            &display_name,
            &url,
            &username,
            &password,
            None,
            "",
            Vec::new(),
            created,
            updated,
        );
        apply_password_entry(vault, entry, options.conflict_policy, &mut report);
    }

    Ok(report)
}

fn import_astralis_json(
    vault: &mut Vault,
    data: &[u8],
    policy: ImportConflictPolicy,
) -> Result<ImportReport> {
    let text = strip_bom(data)?;
    let mut payload: VaultPayload = serde_json::from_str(text)?;
    if payload.schema_version != VAULT_SCHEMA_VERSION {
        return Err(VaultError::UnsupportedVersion(payload.schema_version));
    }

    let mut report = ImportReport::new(ImportFormat::AstralisJson);
    for entry in std::mem::take(&mut payload.passwords) {
        apply_password_entry(vault, entry, policy, &mut report);
    }
    for passkey in std::mem::take(&mut payload.passkeys) {
        apply_passkey_entry(vault, passkey, policy, &mut report);
    }
    payload.zeroize();
    Ok(report)
}

fn import_astralis_avault(
    vault: &mut Vault,
    data: &[u8],
    options: &ImportOptions,
) -> Result<ImportReport> {
    let text = strip_bom(data)?;
    let passphrase = options.avault_passphrase.as_deref().ok_or_else(|| {
        VaultError::InvalidInput(
            "importing an encrypted .avault file requires a passphrase (options.avault_passphrase)"
                .into(),
        )
    })?;
    let envelope = VaultEnvelope::from_json_str(text)?;
    let mut payload = open_envelope(&envelope, passphrase.as_bytes())?;

    let mut report = ImportReport::new(ImportFormat::AstralisAvault);
    for entry in std::mem::take(&mut payload.passwords) {
        apply_password_entry(vault, entry, options.conflict_policy, &mut report);
    }
    for passkey in std::mem::take(&mut payload.passkeys) {
        apply_passkey_entry(vault, passkey, options.conflict_policy, &mut report);
    }
    payload.zeroize();
    Ok(report)
}

// -----------------------------------------------------------------------------
// Normalization & Conflict Resolution Helpers
// -----------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn build_password_entry(
    title: &str,
    url: &str,
    username: &str,
    password: &str,
    totp_secret: Option<String>,
    notes: &str,
    tags: Vec<String>,
    created_at: Option<String>,
    updated_at: Option<String>,
) -> PasswordEntry {
    let now = now_rfc3339();
    let trimmed_url = url.trim().to_string();
    let parsed_url = Url::parse(&trimmed_url).ok().or_else(|| {
        if !trimmed_url.is_empty()
            && !trimmed_url.contains("://")
            && !trimmed_url.chars().any(char::is_whitespace)
        {
            Url::parse(&format!("https://{trimmed_url}")).ok()
        } else {
            None
        }
    });
    let origin = parsed_url
        .as_ref()
        .map(normalize_origin)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| trimmed_url.clone());
    let resolved_title = if !title.trim().is_empty() {
        title.trim().to_string()
    } else {
        parsed_url
            .as_ref()
            .and_then(|u| u.host_str().map(str::to_string))
            .unwrap_or_else(|| origin.clone())
    };

    let created = created_at.unwrap_or_else(|| now.clone());
    let updated = updated_at.unwrap_or_else(|| created.clone());

    PasswordEntry {
        id: Uuid::new_v4().to_string(),
        title: resolved_title,
        origin,
        url: trimmed_url,
        username: username.to_string(),
        password: password.to_string(),
        totp_secret,
        notes: notes.to_string(),
        tags,
        created_at: created,
        updated_at: updated,
    }
}

fn normalized_entry_key(entry: &PasswordEntry) -> String {
    if !entry.origin.trim().is_empty() {
        if let Ok(u) = Url::parse(entry.origin.trim()) {
            let norm = normalize_origin(&u);
            if !norm.is_empty() {
                return norm;
            }
        }
        return entry.origin.trim().to_ascii_lowercase();
    }
    if !entry.url.trim().is_empty() {
        if let Ok(u) = Url::parse(entry.url.trim()) {
            let norm = normalize_origin(&u);
            if !norm.is_empty() {
                return norm;
            }
        }
        return entry.url.trim().to_ascii_lowercase();
    }
    let title = entry.title.trim().to_ascii_lowercase();
    if !title.is_empty() {
        format!("title:{title}")
    } else {
        String::new()
    }
}

fn apply_password_entry(
    vault: &mut Vault,
    mut entry: PasswordEntry,
    policy: ImportConflictPolicy,
    report: &mut ImportReport,
) {
    let target_origin = normalized_entry_key(&entry);
    let existing_id = vault
        .passwords()
        .iter()
        .find(|existing| {
            normalized_entry_key(existing) == target_origin && existing.username == entry.username
        })
        .map(|e| e.id.clone());

    match (existing_id, policy) {
        (Some(_), ImportConflictPolicy::SkipDuplicates) => {
            report.skipped += 1;
        },
        (Some(id), ImportConflictPolicy::Overwrite) => {
            entry.id = id;
            if vault.update_password(entry).is_ok() {
                report.updated += 1;
            } else {
                report.failed += 1;
            }
        },
        (Some(_), ImportConflictPolicy::KeepBoth) => {
            if vault.get_password(&entry.id).is_some() {
                entry.id = Uuid::new_v4().to_string();
            }
            vault.add_password(entry);
            report.imported += 1;
        },
        (None, _) => {
            if vault.get_password(&entry.id).is_some() {
                entry.id = Uuid::new_v4().to_string();
            }
            vault.add_password(entry);
            report.imported += 1;
        },
    }
}

fn apply_passkey_entry(
    vault: &mut Vault,
    mut entry: PasskeyEntry,
    policy: ImportConflictPolicy,
    report: &mut ImportReport,
) {
    let existing_id = vault
        .get_passkey_by_credential_id(&entry.credential_id_b64)
        .map(|p| p.id.clone());

    match (existing_id, policy) {
        (Some(_), ImportConflictPolicy::SkipDuplicates) => {
            report.skipped += 1;
        },
        (Some(id), ImportConflictPolicy::Overwrite) => {
            entry.id = id;
            if vault.update_passkey(entry).is_ok() {
                report.updated += 1;
            } else {
                report.failed += 1;
            }
        },
        (Some(_), ImportConflictPolicy::KeepBoth) => {
            entry.id = Uuid::new_v4().to_string();
            vault.add_passkey(entry);
            report.imported += 1;
        },
        (None, _) => {
            if vault.get_passkey(&entry.id).is_some() {
                entry.id = Uuid::new_v4().to_string();
            }
            vault.add_passkey(entry);
            report.imported += 1;
        },
    }
}

fn extract_totp_secret(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.to_ascii_lowercase().starts_with("otpauth://")
        && let Ok(parsed) = Url::parse(trimmed)
    {
        for (k, v) in parsed.query_pairs() {
            if k.eq_ignore_ascii_case("secret") && !v.trim().is_empty() {
                return Some(v.trim().to_string());
            }
        }
    }
    Some(trimmed.to_string())
}

fn parse_unix_millis_rfc3339(raw: &str) -> Option<String> {
    let ms: i64 = raw.trim().parse().ok()?;
    unix_millis_to_rfc3339(ms)
}

fn unix_millis_to_rfc3339(ms: i64) -> Option<String> {
    if ms <= 0 {
        return None;
    }
    let nanos = i128::from(ms).checked_mul(1_000_000)?;
    OffsetDateTime::from_unix_timestamp_nanos(nanos)
        .ok()?
        .format(&Rfc3339)
        .ok()
}

fn webkit_micros_to_rfc3339(micros: i64) -> Option<String> {
    if micros <= 0 {
        return None;
    }
    let unix_secs = (micros / 1_000_000).checked_sub(WEBKIT_TO_UNIX_EPOCH_SECS)?;
    if unix_secs < 0 {
        return None;
    }
    let rem_micros = micros % 1_000_000;
    let nanos = i128::from(unix_secs)
        .checked_mul(1_000_000_000)?
        .checked_add(i128::from(rem_micros) * 1_000)?;
    OffsetDateTime::from_unix_timestamp_nanos(nanos)
        .ok()?
        .format(&Rfc3339)
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secure_sqlite_temp_copy_uses_0700_dir_and_leaves_zero_files_on_drop() {
        let src_dir = tempfile::tempdir().unwrap();
        let tmp_parent = tempfile::tempdir().unwrap();
        let db_path = src_dir.path().join("Login Data");

        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA wal_autocheckpoint = 0;
             CREATE TABLE logins (
                 origin_url VARCHAR NOT NULL,
                 username_value VARCHAR,
                 password_value BLOB
             );
             INSERT INTO logins VALUES ('https://wal.example', 'u', X'7077');",
        )
        .unwrap();

        let copied_dir_path;
        {
            let copy = SecureSqliteTempCopy::from_path_in(&db_path, Some(tmp_parent.path()))
                .expect("WAL copy must succeed while writer connection is open");
            copied_dir_path = copy.dir.path().to_path_buf();

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = fs::metadata(&copied_dir_path).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o700);
            }

            let read_conn = copy.open_connection().unwrap();
            let count: i64 = read_conn
                .query_row("SELECT COUNT(*) FROM logins", [], |r| r.get(0))
                .unwrap();
            assert_eq!(count, 1);
            drop(read_conn);
        }

        // After drop, temp dir and every copied file (-wal/-shm/sqlite) must be completely gone.
        assert!(!copied_dir_path.exists());
        assert_eq!(fs::read_dir(tmp_parent.path()).unwrap().count(), 0);
        drop(conn);
    }
}
