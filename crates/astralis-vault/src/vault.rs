use std::net::IpAddr;
use std::path::Path;

use rand::RngExt;
use rand::seq::SliceRandom;
use serde::{Deserialize, Serialize};
use url::Url;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Result, VaultError};
use crate::format::{
    KdfParams, PasskeyEntry, PasswordEntry, VAULT_SCHEMA_VERSION, VaultEnvelope, VaultPayload,
    now_rfc3339, open_envelope, seal_payload, write_file_restricted,
};
use crate::passkey::{
    AssertPasskeyRequest, AssertPasskeyResponse, CreatePasskeyRequest, CreatePasskeyResponse,
    create_credential, get_assertion, is_multi_part_public_suffix, validate_origin_for_rp_id,
};

/// Configuration for cryptographically random password generation.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct PasswordGenOptions {
    /// Total password length in characters (default: 20).
    pub length: usize,
    /// Include uppercase ASCII letters (`A-Z`).
    pub uppercase: bool,
    /// Include lowercase ASCII letters (`a-z`).
    pub lowercase: bool,
    /// Include ASCII digits (`0-9`).
    pub digits: bool,
    /// Include URL/shell-friendly printable ASCII symbols.
    pub symbols: bool,
    /// Exclude visually ambiguous characters (`0`, `O`, `1`, `l`, `I`, `|`).
    pub exclude_ambiguous: bool,
}

impl Default for PasswordGenOptions {
    fn default() -> Self {
        Self {
            length: 20,
            uppercase: true,
            lowercase: true,
            digits: true,
            symbols: true,
            exclude_ambiguous: false,
        }
    }
}

/// Generates a cryptographically strong random password using OS CSPRNG entropy.
///
/// Guarantees at least one character from every enabled character class whenever
/// `options.length` is at least the number of enabled classes, then performs an unbiased
/// Fisher-Yates shuffle.
pub fn generate_password(options: PasswordGenOptions) -> Result<String> {
    if options.length == 0 {
        return Err(VaultError::InvalidInput(
            "password length must be at least 1".into(),
        ));
    }

    const UPPER: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    const UPPER_NO_AMBIG: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
    const LOWER: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
    const LOWER_NO_AMBIG: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
    const DIGITS: &[u8] = b"0123456789";
    const DIGITS_NO_AMBIG: &[u8] = b"23456789";
    const SYMBOLS: &[u8] = b"!@#$%^&*()-_=+[]{};:,.<>?";

    let mut classes: Vec<&[u8]> = Vec::new();
    if options.uppercase {
        classes.push(if options.exclude_ambiguous {
            UPPER_NO_AMBIG
        } else {
            UPPER
        });
    }
    if options.lowercase {
        classes.push(if options.exclude_ambiguous {
            LOWER_NO_AMBIG
        } else {
            LOWER
        });
    }
    if options.digits {
        classes.push(if options.exclude_ambiguous {
            DIGITS_NO_AMBIG
        } else {
            DIGITS
        });
    }
    if options.symbols {
        classes.push(SYMBOLS);
    }

    if classes.is_empty() {
        return Err(VaultError::InvalidInput(
            "at least one character class must be enabled for password generation".into(),
        ));
    }

    let mut combined: Vec<u8> = Vec::new();
    for class in &classes {
        combined.extend_from_slice(class);
    }

    let mut rng = rand::rng();
    let mut chars: Vec<u8> = Vec::with_capacity(options.length);

    // Ensure at least one character from each enabled class when length permits.
    if options.length >= classes.len() {
        for class in &classes {
            let idx = rng.random_range(0..class.len());
            chars.push(class[idx]);
        }
    }

    while chars.len() < options.length {
        let idx = rng.random_range(0..combined.len());
        chars.push(combined[idx]);
    }

    chars.shuffle(&mut rng);
    String::from_utf8(chars)
        .map_err(|e| VaultError::Crypto(format!("generated password UTF-8 error: {e}")))
}

/// Normalizes a URL into its canonical web origin string (`scheme://host[:non-default-port]`).
pub fn normalize_origin(url: &Url) -> String {
    let scheme = url.scheme().to_ascii_lowercase();
    let Some(host) = url.host_str() else {
        return String::new();
    };
    let host_lower = host.to_ascii_lowercase();
    match url.port() {
        Some(port) => format!("{scheme}://{host_lower}:{port}"),
        None => format!("{scheme}://{host_lower}"),
    }
}

/// Extracts the registrable domain (eTLD+1) from a hostname for safe subdomain credential matching.
///
/// Returns `None` for IP addresses, empty strings, or bare multi-part public suffixes.
pub fn registrable_domain(host: &str) -> Option<String> {
    let trimmed = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();

    if trimmed.is_empty() || trimmed.parse::<IpAddr>().is_ok() {
        return None;
    }

    if trimmed == "localhost" {
        return Some("localhost".to_string());
    }

    let labels: Vec<&str> = trimmed.split('.').collect();
    if labels.len() < 2 || labels.iter().any(|l| l.is_empty()) {
        return None;
    }

    if labels.len() >= 3 {
        let last_three = format!(
            "{}.{}.{}",
            labels[labels.len() - 3],
            labels[labels.len() - 2],
            labels[labels.len() - 1]
        );
        if is_multi_part_public_suffix(&last_three) {
            return if labels.len() >= 4 {
                Some(format!("{}.{}", labels[labels.len() - 4], last_three))
            } else {
                None
            };
        }
    }

    let last_two = format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]);
    if is_multi_part_public_suffix(&last_two) {
        if labels.len() >= 3 {
            Some(format!("{}.{}", labels[labels.len() - 3], last_two))
        } else {
            None
        }
    } else {
        Some(last_two)
    }
}

fn is_loopback_host(host: &str) -> bool {
    let h = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    h == "localhost" || h.ends_with(".localhost") || h == "127.0.0.1" || h == "::1"
}

fn is_ip_host(host: &str) -> bool {
    host.trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
        .is_ok()
}

/// Parses a stored URL or origin string, prepending `https://` when `Url::parse` fails,
/// `"://"` is absent, and the string contains no whitespace (e.g. `"github.com"` or `"github.com/login"`).
fn parse_normalized_url(raw: &str) -> Option<Url> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(parsed) = Url::parse(trimmed) {
        return Some(parsed);
    }
    if !trimmed.contains("://")
        && !trimmed.chars().any(char::is_whitespace)
        && let Ok(parsed) = Url::parse(&format!("https://{trimmed}"))
        && parsed.has_host()
    {
        return Some(parsed);
    }
    None
}

/// Normalizes schemeless `url` and `origin` fields on a [`PasswordEntry`] (prepending `https://`
/// when `Url::parse` fails, `"://"` is absent, and there is no whitespace) and derives missing
/// `origin` from `url`.
fn normalize_entry_urls(entry: &mut PasswordEntry) {
    let trimmed_url = entry.url.trim();
    if !trimmed_url.is_empty()
        && Url::parse(trimmed_url).is_err()
        && !trimmed_url.contains("://")
        && !trimmed_url.chars().any(char::is_whitespace)
    {
        let candidate = format!("https://{trimmed_url}");
        if Url::parse(&candidate).is_ok_and(|u| u.has_host()) {
            entry.url = candidate;
        }
    }

    let trimmed_origin = entry.origin.trim();
    if trimmed_origin.is_empty() {
        if let Some(parsed) = parse_normalized_url(&entry.url) {
            let norm = normalize_origin(&parsed);
            if !norm.is_empty() {
                entry.origin = norm;
            }
        }
    } else if Url::parse(trimmed_origin).is_err()
        && !trimmed_origin.contains("://")
        && !trimmed_origin.chars().any(char::is_whitespace)
        && let Some(parsed) = parse_normalized_url(trimmed_origin)
    {
        let norm = normalize_origin(&parsed);
        if !norm.is_empty() {
            entry.origin = norm;
        }
    }
}

fn extract_entry_url(entry: &PasswordEntry) -> Option<Url> {
    if let Some(u) = parse_normalized_url(&entry.url)
        && u.has_host()
    {
        return Some(u);
    }
    if let Some(u) = parse_normalized_url(&entry.origin)
        && u.has_host()
    {
        return Some(u);
    }
    parse_normalized_url(&entry.url).or_else(|| parse_normalized_url(&entry.origin))
}

/// High-level encrypted password and passkey vault manager.
///
/// Automatically zeroizes in-memory passwords and passkey private keys when dropped.
#[derive(Debug, Clone)]
pub struct Vault {
    payload: VaultPayload,
}

impl Default for Vault {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for Vault {
    fn drop(&mut self) {
        self.payload.zeroize();
    }
}

impl Vault {
    /// Creates a new empty vault.
    pub fn new() -> Self {
        Self {
            payload: VaultPayload::new(),
        }
    }

    /// Constructs a [`Vault`] from an already decrypted [`VaultPayload`], validating its schema version.
    pub fn from_payload(payload: VaultPayload) -> Result<Self> {
        if payload.schema_version != VAULT_SCHEMA_VERSION {
            return Err(VaultError::UnsupportedVersion(payload.schema_version));
        }
        Ok(Self { payload })
    }

    /// Returns a read-only view of the underlying [`VaultPayload`].
    pub fn payload(&self) -> &VaultPayload {
        &self.payload
    }

    /// Opens and decrypts an encrypted `.avault` v1 file from disk.
    pub fn open(path: impl AsRef<Path>, passphrase: &str) -> Result<Self> {
        let bytes = std::fs::read(path)?;
        Self::open_bytes(&bytes, passphrase)
    }

    /// Opens and decrypts a `.avault` v1 JSON envelope from raw bytes.
    pub fn open_bytes(bytes: &[u8], passphrase: &str) -> Result<Self> {
        let envelope = VaultEnvelope::from_json_bytes(bytes)?;
        let payload = open_envelope(&envelope, passphrase.as_bytes())?;
        Ok(Self { payload })
    }

    /// Encrypts and atomically saves the vault to `path` using secure production Argon2id defaults.
    pub fn save(&self, path: impl AsRef<Path>, passphrase: &str) -> Result<()> {
        self.save_with_params(path, passphrase, KdfParams::default())
    }

    /// Encrypts and atomically saves the vault to `path` using explicit Argon2id [`KdfParams`].
    pub fn save_with_params(
        &self,
        path: impl AsRef<Path>,
        passphrase: &str,
        kdf_params: KdfParams,
    ) -> Result<()> {
        let envelope = self.seal(passphrase, kdf_params)?;
        let json = envelope.to_json_pretty()?;
        write_file_restricted(path.as_ref(), json.as_bytes())
    }

    /// Encrypts the vault into an in-memory [`VaultEnvelope`].
    pub fn seal(&self, passphrase: &str, kdf_params: KdfParams) -> Result<VaultEnvelope> {
        seal_payload(&self.payload, passphrase.as_bytes(), kdf_params)
    }

    /// Exports the decrypted vault payload as canonical, deterministic pretty-printed JSON.
    pub fn export_canonical_json(&self) -> Result<String> {
        let mut canonical = self.payload.clone();
        canonical.passwords.sort_by(|a, b| {
            a.origin
                .cmp(&b.origin)
                .then_with(|| a.username.cmp(&b.username))
                .then_with(|| a.id.cmp(&b.id))
        });
        canonical.passkeys.sort_by(|a, b| {
            a.rp_id
                .cmp(&b.rp_id)
                .then_with(|| a.user_name.cmp(&b.user_name))
                .then_with(|| a.id.cmp(&b.id))
        });
        let json = serde_json::to_string_pretty(&canonical)?;
        canonical.zeroize();
        Ok(json)
    }

    /// Exports the decrypted vault payload as canonical JSON to `path` with owner-only (`0600`) permissions.
    pub fn export_canonical_json_file(&self, path: &Path) -> Result<()> {
        let json = Zeroizing::new(self.export_canonical_json()?);
        write_file_restricted(path, json.as_bytes())
    }

    /// Exports stored passwords as RFC 4180 Chrome-compatible CSV (`name,url,username,password,note`).
    ///
    /// Entries are sorted deterministically by `(title, origin, username, id)`, and intermediate
    /// serialization buffers are zeroized on drop.
    pub fn export_chrome_csv(&self) -> Result<String> {
        let mut sorted: Vec<&PasswordEntry> = self.payload.passwords.iter().collect();
        sorted.sort_by(|a, b| {
            a.title
                .cmp(&b.title)
                .then_with(|| a.origin.cmp(&b.origin))
                .then_with(|| a.username.cmp(&b.username))
                .then_with(|| a.id.cmp(&b.id))
        });

        let mut buf = Zeroizing::new(Vec::new());
        {
            let mut writer = csv::Writer::from_writer(&mut *buf);
            writer.write_record(["name", "url", "username", "password", "note"])?;
            for entry in sorted {
                let url = if !entry.url.is_empty() {
                    entry.url.as_str()
                } else {
                    entry.origin.as_str()
                };
                writer.write_record([
                    entry.title.as_str(),
                    url,
                    entry.username.as_str(),
                    entry.password.as_str(),
                    entry.notes.as_str(),
                ])?;
            }
            writer.flush()?;
        }

        std::str::from_utf8(&buf)
            .map(str::to_string)
            .map_err(|e| VaultError::InvalidFormat(format!("Chrome CSV export UTF-8 error: {e}")))
    }

    /// Exports stored passwords as RFC 4180 Chrome-compatible CSV to `path` with owner-only (`0600`) permissions.
    pub fn export_chrome_csv_file(&self, path: &Path) -> Result<()> {
        let csv = Zeroizing::new(self.export_chrome_csv()?);
        write_file_restricted(path, csv.as_bytes())
    }

    /// Imports a [`Vault`] from canonical Astralis JSON (`VaultPayload`).
    pub fn import_canonical_json(json: &str) -> Result<Self> {
        let payload: VaultPayload = serde_json::from_str(json)?;
        Self::from_payload(payload)
    }

    /// Generates a strong random password using [`generate_password`].
    pub fn generate_password(options: PasswordGenOptions) -> Result<String> {
        generate_password(options)
    }

    // -------------------------------------------------------------------------
    // Password CRUD & Lookup
    // -------------------------------------------------------------------------

    /// Adds a password entry to the vault, auto-populating missing `id`, `origin`, and timestamps.
    /// Normalizes schemeless URLs by prepending `https://` when `"://"` is absent and no whitespace is present.
    /// Returns the entry's `id`.
    pub fn add_password(&mut self, mut entry: PasswordEntry) -> String {
        let now = now_rfc3339();
        if entry.id.trim().is_empty() {
            entry.id = Uuid::new_v4().to_string();
        }
        normalize_entry_urls(&mut entry);
        if entry.title.trim().is_empty() {
            entry.title = parse_normalized_url(&entry.url)
                .or_else(|| parse_normalized_url(&entry.origin))
                .and_then(|u| u.host_str().map(str::to_string))
                .unwrap_or_else(|| entry.origin.clone());
        }
        if entry.created_at.trim().is_empty() {
            entry.created_at = now.clone();
        }
        if entry.updated_at.trim().is_empty() {
            entry.updated_at = now.clone();
        }

        let id = entry.id.clone();
        self.payload.passwords.push(entry);
        self.payload.updated_at = now;
        id
    }

    /// Returns an immutable reference to a password entry by `id`.
    pub fn get_password(&self, id: &str) -> Option<&PasswordEntry> {
        self.payload.passwords.iter().find(|e| e.id == id)
    }

    /// Returns a mutable reference to a password entry by `id`.
    pub fn get_password_mut(&mut self, id: &str) -> Option<&mut PasswordEntry> {
        self.payload.passwords.iter_mut().find(|e| e.id == id)
    }

    /// Replaces an existing password entry with matching `entry.id`.
    /// Normalizes schemeless URLs by prepending `https://` when `"://"` is absent and no whitespace is present.
    pub fn update_password(&mut self, mut entry: PasswordEntry) -> Result<()> {
        let Some(existing) = self.payload.passwords.iter_mut().find(|e| e.id == entry.id) else {
            return Err(VaultError::NotFound(format!(
                "password entry '{}'",
                entry.id
            )));
        };
        let now = now_rfc3339();
        normalize_entry_urls(&mut entry);
        if entry.created_at.trim().is_empty() {
            entry.created_at = existing.created_at.clone();
        }
        entry.updated_at = now.clone();
        existing.zeroize();
        *existing = entry;
        self.payload.updated_at = now;
        Ok(())
    }

    /// Deletes a password entry by `id`, zeroizing its sensitive fields. Returns `true` if removed.
    pub fn delete_password(&mut self, id: &str) -> bool {
        if let Some(pos) = self.payload.passwords.iter().position(|e| e.id == id) {
            let mut removed = self.payload.passwords.remove(pos);
            removed.zeroize();
            self.payload.updated_at = now_rfc3339();
            true
        } else {
            false
        }
    }

    /// Returns all password entries stored in the vault.
    pub fn passwords(&self) -> &[PasswordEntry] {
        &self.payload.passwords
    }

    /// Performs a case-insensitive substring search across title, origin, URL, username, notes, and tags.
    pub fn search_passwords(&self, query: &str) -> Vec<&PasswordEntry> {
        let q = query.trim().to_ascii_lowercase();
        if q.is_empty() {
            return self.payload.passwords.iter().collect();
        }
        self.payload
            .passwords
            .iter()
            .filter(|e| {
                e.title.to_ascii_lowercase().contains(&q)
                    || e.origin.to_ascii_lowercase().contains(&q)
                    || e.url.to_ascii_lowercase().contains(&q)
                    || e.username.to_ascii_lowercase().contains(&q)
                    || e.notes.to_ascii_lowercase().contains(&q)
                    || e.tags.iter().any(|t| t.to_ascii_lowercase().contains(&q))
            })
            .collect()
    }

    /// Finds an existing password entry matching the normalized origin of `url` and `username`.
    ///
    /// Used by browser autofill to classify a submitted credential as a new Save vs. an Update
    /// of an existing vault entry.
    pub fn find_by_origin_and_username(&self, url: &Url, username: &str) -> Option<&PasswordEntry> {
        let target_origin = normalize_origin(url);
        if target_origin.is_empty() {
            return None;
        }
        let target_user = username.trim();
        self.payload.passwords.iter().find(|entry| {
            let Some(entry_url) = extract_entry_url(entry) else {
                return false;
            };
            normalize_origin(&entry_url) == target_origin && entry.username.trim() == target_user
        })
    }

    /// Finds matching passwords for `url` using origin and registrable-domain (eTLD+1) matching.
    ///
    /// Ranking order:
    /// 1. Exact origin match (`scheme://host[:port]`)
    /// 2. Same host match (e.g., `http` stored entry upgraded to `https` or alternate port on non-loopback domains)
    /// 3. Same registrable domain (`eTLD+1`, e.g., `login.example.com` matches `app.example.com`)
    ///
    /// Security rules:
    /// - An `https://` stored credential is NEVER returned for a non-loopback `http://` target URL,
    ///   preventing credential downgrade over unencrypted HTTP.
    /// - Loopback hosts (`localhost`, `*.localhost`, `127.0.0.1`, `::1`) and raw IP address hosts
    ///   require an exact port match so services on different local/IP ports remain isolated.
    pub fn find_passwords_for_url(&self, url: &Url) -> Vec<&PasswordEntry> {
        let target_origin = normalize_origin(url);
        let Some(target_host_raw) = url.host_str() else {
            return Vec::new();
        };
        let target_host = target_host_raw.to_ascii_lowercase();
        let target_scheme = url.scheme().to_ascii_lowercase();
        let target_reg = registrable_domain(&target_host);
        let target_is_insecure_http = target_scheme == "http" && !is_loopback_host(&target_host);
        let require_exact_port = is_loopback_host(&target_host) || is_ip_host(&target_host);
        let target_port = url.port_or_known_default();

        let mut ranked: Vec<(u8, &PasswordEntry)> = Vec::new();

        for entry in &self.payload.passwords {
            let Some(entry_url) = extract_entry_url(entry) else {
                continue;
            };
            let entry_scheme = entry_url.scheme().to_ascii_lowercase();
            // Refuse to downgrade HTTPS credentials onto non-loopback HTTP pages.
            if entry_scheme == "https" && target_is_insecure_http {
                continue;
            }
            // Only match web schemes against web schemes (or identical custom scheme).
            let schemes_compatible = match (entry_scheme.as_str(), target_scheme.as_str()) {
                ("https" | "http", "https" | "http") => true,
                (a, b) => a == b,
            };
            if !schemes_compatible {
                continue;
            }

            // Enforce exact port match on loopback and IP hosts so distinct local/IP services never collide.
            if require_exact_port && entry_url.port_or_known_default() != target_port {
                continue;
            }

            let entry_origin = normalize_origin(&entry_url);
            if entry_origin == target_origin {
                ranked.push((0, entry));
                continue;
            }

            let Some(entry_host) = entry_url.host_str().map(str::to_ascii_lowercase) else {
                continue;
            };
            if entry_host == target_host {
                ranked.push((1, entry));
                continue;
            }

            if let (Some(t_reg), Some(e_reg)) = (&target_reg, registrable_domain(&entry_host))
                && t_reg == &e_reg
            {
                ranked.push((2, entry));
            }
        }

        ranked.sort_by_key(|(rank, entry)| (*rank, entry.username.as_str(), entry.id.as_str()));
        ranked.into_iter().map(|(_, entry)| entry).collect()
    }

    // -------------------------------------------------------------------------
    // Passkey CRUD & WebAuthn Helpers
    // -------------------------------------------------------------------------

    /// Adds a [`PasskeyEntry`] to the vault and returns its `id`.
    pub fn add_passkey(&mut self, mut entry: PasskeyEntry) -> String {
        let now = now_rfc3339();
        if entry.id.trim().is_empty() {
            entry.id = Uuid::new_v4().to_string();
        }
        entry.rp_id = entry.rp_id.trim().to_ascii_lowercase();
        if entry.created_at.trim().is_empty() {
            entry.created_at = now.clone();
        }
        let id = entry.id.clone();
        self.payload.passkeys.push(entry);
        self.payload.updated_at = now;
        id
    }

    /// Returns a passkey entry by its vault `id`.
    pub fn get_passkey(&self, id: &str) -> Option<&PasskeyEntry> {
        self.payload.passkeys.iter().find(|e| e.id == id)
    }

    /// Returns a mutable passkey entry by its vault `id`.
    pub fn get_passkey_mut(&mut self, id: &str) -> Option<&mut PasskeyEntry> {
        self.payload.passkeys.iter_mut().find(|e| e.id == id)
    }

    /// Returns a passkey entry by its base64url `credential_id_b64`.
    pub fn get_passkey_by_credential_id(&self, credential_id_b64: &str) -> Option<&PasskeyEntry> {
        self.payload
            .passkeys
            .iter()
            .find(|e| e.credential_id_b64 == credential_id_b64)
    }

    /// Returns a mutable passkey entry by its base64url `credential_id_b64`.
    pub fn get_passkey_by_credential_id_mut(
        &mut self,
        credential_id_b64: &str,
    ) -> Option<&mut PasskeyEntry> {
        self.payload
            .passkeys
            .iter_mut()
            .find(|e| e.credential_id_b64 == credential_id_b64)
    }

    /// Replaces an existing passkey entry matching `entry.id`.
    pub fn update_passkey(&mut self, mut entry: PasskeyEntry) -> Result<()> {
        let Some(existing) = self.payload.passkeys.iter_mut().find(|e| e.id == entry.id) else {
            return Err(VaultError::NotFound(format!("passkey entry '{}'", entry.id)));
        };
        entry.rp_id = entry.rp_id.trim().to_ascii_lowercase();
        existing.zeroize();
        *existing = entry;
        self.payload.updated_at = now_rfc3339();
        Ok(())
    }

    /// Deletes a passkey entry by `id`, zeroizing its private key. Returns `true` if removed.
    pub fn delete_passkey(&mut self, id: &str) -> bool {
        if let Some(pos) = self.payload.passkeys.iter().position(|e| e.id == id) {
            let mut removed = self.payload.passkeys.remove(pos);
            removed.zeroize();
            self.payload.updated_at = now_rfc3339();
            true
        } else {
            false
        }
    }

    /// Returns all passkey entries stored in the vault.
    pub fn passkeys(&self) -> &[PasskeyEntry] {
        &self.payload.passkeys
    }

    /// Finds all passkeys registered for an exact Relying Party ID (case-insensitive).
    pub fn find_passkeys_for_rp(&self, rp_id: &str) -> Vec<&PasskeyEntry> {
        let target = rp_id.trim().to_ascii_lowercase();
        self.payload
            .passkeys
            .iter()
            .filter(|e| e.rp_id.eq_ignore_ascii_case(&target))
            .collect()
    }

    /// Finds all passkeys whose `rp_id` is authorized for `origin` per WebAuthn RP ID scoping rules.
    pub fn find_passkeys_for_origin(&self, origin: &str) -> Vec<&PasskeyEntry> {
        self.payload
            .passkeys
            .iter()
            .filter(|e| validate_origin_for_rp_id(origin, &e.rp_id).is_ok())
            .collect()
    }

    /// Creates a new WebAuthn passkey, stores it in the vault, and returns both entry and response.
    pub fn create_passkey(
        &mut self,
        req: CreatePasskeyRequest,
    ) -> Result<(PasskeyEntry, CreatePasskeyResponse)> {
        let (entry, response) = create_credential(req)?;
        self.add_passkey(entry.clone());
        Ok((entry, response))
    }

    /// Generates a WebAuthn assertion for the stored passkey identified by `credential_id_b64`.
    pub fn assert_passkey(
        &mut self,
        credential_id_b64: &str,
        req: AssertPasskeyRequest,
    ) -> Result<AssertPasskeyResponse> {
        let Some(entry) = self.get_passkey_by_credential_id_mut(credential_id_b64) else {
            return Err(VaultError::NotFound(format!(
                "passkey credential '{credential_id_b64}'"
            )));
        };
        let response = get_assertion(entry, req)?;
        self.payload.updated_at = now_rfc3339();
        Ok(response)
    }
}
