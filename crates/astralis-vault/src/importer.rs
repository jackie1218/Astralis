use std::collections::HashMap;
use std::io::Write;
use std::path::Path;

use aes::Aes128;
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use cbc::{Decryptor, Encryptor};
use pbkdf2::pbkdf2_hmac;
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::{Result, VaultError};
use crate::format::{
    PasskeyEntry, PasswordEntry, VAULT_SCHEMA_VERSION, VaultPayload, now_rfc3339,
};
use crate::vault::{Vault, normalize_origin};

const SQLITE_HEADER_MAGIC: &[u8] = b"SQLite format 3\0";
const CHROMIUM_SALT: &[u8] = b"saltysalt";
const CHROMIUM_LINUX_V10_DEFAULT_SECRET: &str = "peanuts";
const CHROMIUM_LINUX_ITERATIONS: u32 = 1;
const CHROMIUM_MACOS_ITERATIONS: u32 = 1003;
const CHROMIUM_CBC_IV: [u8; 16] = [0x20u8; 16];
/// Seconds between Windows/WebKit epoch (1601-01-01) and Unix epoch (1970-01-01).
const WEBKIT_TO_UNIX_EPOCH_SECS: i64 = 11_644_473_600;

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

/// Options controlling browser credential import behavior and Chromium decryption keys.
#[derive(Debug, Clone, Default)]
pub struct ImportOptions {
    /// Expected input format (or [`ImportFormat::Auto`] to auto-detect).
    pub format: ImportFormat,
    /// Conflict resolution policy for duplicate credentials.
    pub conflict_policy: ImportConflictPolicy,
    /// Optional secret for Chromium Linux `v11` passwords (e.g., from OS Secret Service).
    pub chromium_v11_secret: Option<String>,
    /// Optional custom secret for Chromium Linux `v10` passwords (defaults to `"peanuts"`).
    pub chromium_v10_secret: Option<String>,
    /// Optional secret for Chromium macOS `v10` passwords (PBKDF2 1003 iterations).
    pub chromium_macos_secret: Option<String>,
}

/// Summary report returned after importing credentials into a [`Vault`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ImportReport {
    pub format_detected: ImportFormat,
    pub imported: usize,
    pub updated: usize,
    pub skipped: usize,
    pub failed: usize,
    pub warnings: Vec<String>,
}

impl ImportReport {
    fn new(format_detected: ImportFormat) -> Self {
        Self {
            format_detected,
            imported: 0,
            updated: 0,
            skipped: 0,
            failed: 0,
            warnings: Vec::new(),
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
    let headers: Vec<String> = rdr
        .headers()?
        .iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .collect();

    let has = |col: &str| headers.iter().any(|h| h == col);

    if has("login_uri") && has("login_username") && has("login_password") {
        return Ok(ImportFormat::BitwardenCsv);
    }
    if has("httprealm") || has("formactionorigin") || has("timepasswordchanged") {
        return Ok(ImportFormat::FirefoxCsv);
    }
    if has("otpauth") || (has("title") && has("url") && has("username") && has("password")) {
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
pub fn import_file(
    vault: &mut Vault,
    path: impl AsRef<Path>,
    options: &ImportOptions,
) -> Result<ImportReport> {
    let data = std::fs::read(path.as_ref())?;
    import_bytes(vault, &data, options)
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
        ImportFormat::FirefoxLoginsJson => {
            import_firefox_logins_json(vault, data, options.conflict_policy)
        },
        ImportFormat::SafariCsv => import_safari_csv(vault, data, options.conflict_policy),
        ImportFormat::BitwardenJson => import_bitwarden_json(vault, data, options.conflict_policy),
        ImportFormat::BitwardenCsv => import_bitwarden_csv(vault, data, options.conflict_policy),
        ImportFormat::ChromiumSqlite => import_chromium_sqlite(vault, data, options),
        ImportFormat::AstralisJson => import_astralis_json(vault, data, options.conflict_policy),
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

/// Decrypts a Chromium `password_value` SQLite BLOB.
///
/// Supports:
/// - Plaintext UTF-8 passwords (no `v10`/`v11` prefix)
/// - Linux `v10` (`peanuts` or `options.chromium_v10_secret`, 1 PBKDF2-HMAC-SHA1 iteration)
/// - Linux `v11` (`options.chromium_v11_secret`, 1 PBKDF2-HMAC-SHA1 iteration)
/// - macOS `v10` (`options.chromium_macos_secret`, 1003 PBKDF2-HMAC-SHA1 iterations)
pub fn decrypt_chromium_password(blob: &[u8], options: &ImportOptions) -> Result<String> {
    if blob.is_empty() {
        return Ok(String::new());
    }

    if let Some(ciphertext) = blob.strip_prefix(b"v10") {
        let v10_secret = options
            .chromium_v10_secret
            .as_deref()
            .unwrap_or(CHROMIUM_LINUX_V10_DEFAULT_SECRET);
        if let Ok(plain) =
            decrypt_chromium_aes128_cbc(ciphertext, v10_secret, CHROMIUM_LINUX_ITERATIONS)
        {
            return Ok(plain);
        }
        if let Some(mac_secret) = options.chromium_macos_secret.as_deref()
            && let Ok(plain) =
                decrypt_chromium_aes128_cbc(ciphertext, mac_secret, CHROMIUM_MACOS_ITERATIONS)
        {
            return Ok(plain);
        }
        return Err(VaultError::Crypto(
            "failed to decrypt Chromium v10 password blob".into(),
        ));
    }

    if let Some(ciphertext) = blob.strip_prefix(b"v11") {
        if let Some(v11_secret) = options.chromium_v11_secret.as_deref() {
            return decrypt_chromium_aes128_cbc(ciphertext, v11_secret, CHROMIUM_LINUX_ITERATIONS);
        }
        // Attempt fallback with default Linux key if no custom v11 secret was provided.
        if let Ok(plain) = decrypt_chromium_aes128_cbc(
            ciphertext,
            CHROMIUM_LINUX_V10_DEFAULT_SECRET,
            CHROMIUM_LINUX_ITERATIONS,
        ) {
            return Ok(plain);
        }
        return Err(VaultError::Crypto(
            "Chromium v11 password requires chromium_v11_secret from OS Secret Service".into(),
        ));
    }

    String::from_utf8(blob.to_vec()).map_err(|_| {
        VaultError::Crypto(
            "unrecognized encrypted Chromium password blob (not plaintext, v10, or v11)".into(),
        )
    })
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
    Ok(s.trim_start_matches('\u{feff}'))
}

fn header_index_map(headers: &csv::StringRecord) -> HashMap<String, usize> {
    headers
        .iter()
        .enumerate()
        .map(|(i, h)| (h.trim().to_ascii_lowercase(), i))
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
            return val.trim();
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
        let username = get_col(&record, &map, &["username"]);
        let password = get_col(&record, &map, &["password"]);
        let title = get_col(&record, &map, &["name", "title"]);
        let notes = get_col(&record, &map, &["note", "notes"]);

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
        let username = get_col(&record, &map, &["username"]);
        let password = get_col(&record, &map, &["password"]);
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
    policy: ImportConflictPolicy,
) -> Result<ImportReport> {
    let text = strip_bom(data)?;
    let parsed: FirefoxLoginsFile = serde_json::from_str(text)?;
    let mut report = ImportReport::new(ImportFormat::FirefoxLoginsJson);

    for (idx, login) in parsed.logins.into_iter().enumerate() {
        let url = if !login.hostname.trim().is_empty() {
            login.hostname.trim().to_string()
        } else if !login.origin.trim().is_empty() {
            login.origin.trim().to_string()
        } else {
            login.form_submit_url.unwrap_or_default().trim().to_string()
        };

        let Some(password) = login.password else {
            if login.encrypted_password.is_some() || login.encrypted_username.is_some() {
                report.failed += 1;
                report.warnings.push(format!(
                    "Firefox logins.json entry {} ({}) is NSS-encrypted; export plaintext CSV from Firefox Lockwise or decrypt with key4.db first",
                    idx + 1,
                    url
                ));
            } else {
                report.skipped += 1;
            }
            continue;
        };

        let username = login.username.unwrap_or_default();
        let created = login.time_created.and_then(unix_millis_to_rfc3339);
        let updated = login.time_password_changed.and_then(unix_millis_to_rfc3339);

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
        apply_password_entry(vault, entry, policy, &mut report);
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

        let title = get_col(&record, &map, &["title"]);
        let url = get_col(&record, &map, &["url"]);
        let username = get_col(&record, &map, &["username"]);
        let password = get_col(&record, &map, &["password"]);
        let notes = get_col(&record, &map, &["notes"]);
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
        let notes = get_col(&record, &map, &["notes"]);
        let uri_raw = get_col(&record, &map, &["login_uri"]);
        // Bitwarden CSV separates multiple URIs by commas or newlines; use the first non-empty URI.
        let url = uri_raw
            .split(['\n', ','])
            .map(str::trim)
            .find(|s| !s.is_empty())
            .unwrap_or("");
        let username = get_col(&record, &map, &["login_username"]);
        let password = get_col(&record, &map, &["login_password"]);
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

fn import_chromium_sqlite(
    vault: &mut Vault,
    data: &[u8],
    options: &ImportOptions,
) -> Result<ImportReport> {
    if !data.starts_with(SQLITE_HEADER_MAGIC) {
        return Err(VaultError::InvalidFormat(
            "input is not a valid SQLite 3 database".into(),
        ));
    }

    let mut tmp = tempfile::NamedTempFile::new()?;
    tmp.write_all(data)?;
    tmp.flush()?;

    let conn = Connection::open_with_flags(
        tmp.path(),
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;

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
        "SELECT COALESCE(origin_url, ''), {signon_expr}, COALESCE(username_value, ''), password_value, {display_expr}, {created_expr}, {modified_expr}, {blacklisted_expr} FROM logins"
    );

    let mut report = ImportReport::new(ImportFormat::ChromiumSqlite);
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, Vec<u8>>(3).unwrap_or_default(),
            row.get::<_, String>(4)?,
            row.get::<_, i64>(5)?,
            row.get::<_, i64>(6)?,
            row.get::<_, i64>(7)?,
        ))
    })?;

    for (idx, row_res) in rows.enumerate() {
        let (
            origin_url,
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
        } else {
            signon_realm.trim().to_string()
        };

        let password = match decrypt_chromium_password(&password_blob, options) {
            Ok(p) => p,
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
    let payload: VaultPayload = serde_json::from_str(text)?;
    if payload.schema_version != VAULT_SCHEMA_VERSION {
        return Err(VaultError::UnsupportedVersion(payload.schema_version));
    }

    let mut report = ImportReport::new(ImportFormat::AstralisJson);
    for entry in payload.passwords {
        apply_password_entry(vault, entry, policy, &mut report);
    }
    for passkey in payload.passkeys {
        apply_passkey_entry(vault, passkey, policy, &mut report);
    }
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
            return normalize_origin(&u);
        }
        return entry.origin.trim().to_ascii_lowercase();
    }
    if let Ok(u) = Url::parse(entry.url.trim()) {
        return normalize_origin(&u);
    }
    entry.url.trim().to_ascii_lowercase()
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
