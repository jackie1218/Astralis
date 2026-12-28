use std::fmt;
use std::io::Write;
use std::path::Path;

use argon2::{Algorithm, Argon2, ParamsBuilder, Version};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chacha20poly1305::{AeadInOut, Key, KeyInit, XChaCha20Poly1305};
use rand::Rng;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Result, VaultError};

/// File format magic identifier for `.avault` v1 envelopes.
pub const AVAULT_MAGIC: &str = "AVAULT1";

/// Supported outer envelope format version.
pub const AVAULT_VERSION: u32 = 1;

/// Supported decrypted payload schema version.
pub const VAULT_SCHEMA_VERSION: u32 = 1;

/// Canonical KDF identifier stored in `.avault` v1 envelopes.
pub const KDF_ALGORITHM_ARGON2ID: &str = "argon2id";

/// Canonical AEAD cipher identifier stored in `.avault` v1 envelopes.
pub const CIPHER_XCHACHA20POLY1305: &str = "xchacha20poly1305";

/// Random KDF salt length in bytes (128 bits).
pub const SALT_LEN: usize = 16;

/// XChaCha20-Poly1305 extended nonce length in bytes (192 bits).
pub const NONCE_LEN: usize = 24;

/// Symmetric encryption key length in bytes (256 bits).
pub const KEY_LEN: usize = 32;

/// Poly1305 authentication tag length in bytes (128 bits).
pub const TAG_LEN: usize = 16;

/// Argon2id key derivation parameters.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct KdfParams {
    /// Memory size in KiB (default: 65,536 KiB = 64 MiB).
    pub memory_kib: u32,
    /// Number of iterations / time cost (default: 3).
    pub iterations: u32,
    /// Degree of parallelism / lanes (default: 4).
    pub parallelism: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self {
            memory_kib: 65_536,
            iterations: 3,
            parallelism: 4,
        }
    }
}

impl KdfParams {
    /// Fast low-cost Argon2id parameters intended solely for automated tests.
    pub const fn for_tests() -> Self {
        Self {
            memory_kib: 1_024,
            iterations: 1,
            parallelism: 1,
        }
    }

    /// Validates Argon2id parameter bounds according to RFC 9106.
    pub fn validate(&self) -> Result<()> {
        if self.parallelism == 0 || self.parallelism > 16_777_215 {
            return Err(VaultError::InvalidInput(format!(
                "invalid Argon2id parallelism: {}",
                self.parallelism
            )));
        }
        if self.iterations == 0 {
            return Err(VaultError::InvalidInput(
                "Argon2id iterations must be >= 1".into(),
            ));
        }
        let min_memory = self.parallelism.saturating_mul(8);
        if self.memory_kib < min_memory {
            return Err(VaultError::InvalidInput(format!(
                "Argon2id memory_kib ({}) must be at least 8 * parallelism ({})",
                self.memory_kib, min_memory
            )));
        }
        Ok(())
    }
}

/// KDF section inside the `.avault` v1 JSON outer envelope.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultKdfHeader {
    pub algorithm: String,
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
    pub salt_b64: String,
}

/// Human-inspectable JSON outer envelope for `.avault` v1 vault files.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultEnvelope {
    pub magic: String,
    pub version: u32,
    pub kdf: VaultKdfHeader,
    pub cipher: String,
    pub nonce_b64: String,
    pub aad_b64: String,
    pub ciphertext_b64: String,
}

impl VaultEnvelope {
    /// Serializes the envelope as pretty-printed JSON.
    pub fn to_json_pretty(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    /// Parses a `.avault` JSON outer envelope from a UTF-8 string.
    pub fn from_json_str(json: &str) -> Result<Self> {
        Ok(serde_json::from_str(json)?)
    }

    /// Parses a `.avault` JSON outer envelope from raw bytes.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self> {
        Ok(serde_json::from_slice(bytes)?)
    }
}

/// Decrypted plaintext payload stored inside a `.avault` v1 envelope.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultPayload {
    pub schema_version: u32,
    pub created_at: String,
    pub updated_at: String,
    #[serde(default)]
    pub passwords: Vec<PasswordEntry>,
    #[serde(default)]
    pub passkeys: Vec<PasskeyEntry>,
}

impl VaultPayload {
    /// Creates an empty v1 vault payload stamped with the current UTC time.
    pub fn new() -> Self {
        let now = now_rfc3339();
        Self {
            schema_version: VAULT_SCHEMA_VERSION,
            created_at: now.clone(),
            updated_at: now,
            passwords: Vec::new(),
            passkeys: Vec::new(),
        }
    }
}

impl Default for VaultPayload {
    fn default() -> Self {
        Self::new()
    }
}

impl Zeroize for VaultPayload {
    fn zeroize(&mut self) {
        for entry in &mut self.passwords {
            entry.zeroize();
        }
        for entry in &mut self.passkeys {
            entry.zeroize();
        }
        self.passwords.clear();
        self.passkeys.clear();
    }
}

/// Stored website/application login credential.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PasswordEntry {
    pub id: String,
    pub title: String,
    pub origin: String,
    pub url: String,
    pub username: String,
    pub password: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp_secret: Option<String>,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub tags: Vec<String>,
    pub created_at: String,
    pub updated_at: String,
}

impl fmt::Debug for PasswordEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordEntry")
            .field("id", &self.id)
            .field("title", &self.title)
            .field("origin", &self.origin)
            .field("url", &self.url)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field(
                "totp_secret",
                &self.totp_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("notes", &self.notes)
            .field("tags", &self.tags)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

impl Zeroize for PasswordEntry {
    fn zeroize(&mut self) {
        self.password.zeroize();
        if let Some(ref mut totp) = self.totp_secret {
            totp.zeroize();
        }
        self.notes.zeroize();
    }
}

/// Supported WebAuthn / FIDO2 asymmetric signature algorithms.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum PasskeyAlgorithm {
    /// ECDSA over NIST P-256 with SHA-256 (COSE algorithm `-7`).
    #[serde(rename = "ES256", alias = "es256", alias = "Es256")]
    Es256,
    /// EdDSA over Curve25519 / Ed25519 (COSE algorithm `-8`).
    #[serde(rename = "Ed25519", alias = "ed25519", alias = "ED25519")]
    Ed25519,
}

impl PasskeyAlgorithm {
    /// Returns the IANA COSE algorithm identifier (`-7` for ES256, `-8` for Ed25519).
    pub const fn cose_alg_id(self) -> i64 {
        match self {
            Self::Es256 => -7,
            Self::Ed25519 => -8,
        }
    }

    /// Maps an IANA COSE algorithm identifier to a supported [`PasskeyAlgorithm`].
    pub const fn from_cose_alg_id(alg: i64) -> Option<Self> {
        match alg {
            -7 => Some(Self::Es256),
            -8 => Some(Self::Ed25519),
            _ => None,
        }
    }
}

impl fmt::Display for PasskeyAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Es256 => f.write_str("ES256"),
            Self::Ed25519 => f.write_str("Ed25519"),
        }
    }
}

/// Stored WebAuthn / FIDO2 passkey credential inside the vault.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PasskeyEntry {
    pub id: String,
    pub rp_id: String,
    pub rp_name: String,
    pub user_id_b64: String,
    pub user_name: String,
    pub user_display_name: String,
    pub credential_id_b64: String,
    pub algorithm: PasskeyAlgorithm,
    pub private_key_pkcs8_b64: String,
    pub public_key_spki_b64: String,
    pub sign_count: u32,
    #[serde(default)]
    pub transports: Vec<String>,
    pub discoverable: bool,
    pub backup_eligible: bool,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<String>,
}

impl fmt::Debug for PasskeyEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasskeyEntry")
            .field("id", &self.id)
            .field("rp_id", &self.rp_id)
            .field("rp_name", &self.rp_name)
            .field("user_id_b64", &self.user_id_b64)
            .field("user_name", &self.user_name)
            .field("user_display_name", &self.user_display_name)
            .field("credential_id_b64", &self.credential_id_b64)
            .field("algorithm", &self.algorithm)
            .field("private_key_pkcs8_b64", &"[REDACTED]")
            .field("public_key_spki_b64", &self.public_key_spki_b64)
            .field("sign_count", &self.sign_count)
            .field("transports", &self.transports)
            .field("discoverable", &self.discoverable)
            .field("backup_eligible", &self.backup_eligible)
            .field("created_at", &self.created_at)
            .field("last_used_at", &self.last_used_at)
            .finish()
    }
}

impl Zeroize for PasskeyEntry {
    fn zeroize(&mut self) {
        self.private_key_pkcs8_b64.zeroize();
    }
}

/// Canonical AAD structure binding `magic`, `version`, `kdf`, and `cipher`.
#[derive(Serialize)]
struct CanonicalAad<'a> {
    magic: &'a str,
    version: u32,
    kdf: &'a VaultKdfHeader,
    cipher: &'a str,
}

/// Returns the current UTC timestamp formatted as RFC 3339.
pub fn now_rfc3339() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

/// Computes the canonical UTF-8 JSON AAD bytes binding the envelope header metadata.
///
/// The exact canonical serialization is compact JSON with fixed field order:
/// `{"magic":"AVAULT1","version":1,"kdf":{"algorithm":"argon2id","memory_kib":...,"iterations":...,"parallelism":...,"salt_b64":"..."},"cipher":"xchacha20poly1305"}`
pub fn compute_canonical_aad(
    magic: &str,
    version: u32,
    kdf: &VaultKdfHeader,
    cipher: &str,
) -> Result<Vec<u8>> {
    let aad = CanonicalAad {
        magic,
        version,
        kdf,
        cipher,
    };
    Ok(serde_json::to_vec(&aad)?)
}

/// Derives a 32-byte encryption key from `passphrase` and `salt` using Argon2id v0x13.
pub fn derive_key_argon2id(
    passphrase: &[u8],
    salt: &[u8],
    params: KdfParams,
) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    params.validate()?;
    if salt.len() < 8 {
        return Err(VaultError::InvalidInput(format!(
            "Argon2id salt must be at least 8 bytes, got {}",
            salt.len()
        )));
    }

    let argon2_params = ParamsBuilder::new()
        .m_cost(params.memory_kib)
        .t_cost(params.iterations)
        .p_cost(params.parallelism)
        .output_len(KEY_LEN)
        .build()
        .map_err(|e| VaultError::Crypto(format!("invalid Argon2id params: {e}")))?;

    let ctx = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon2_params);
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    ctx.hash_password_into(passphrase, salt, out.as_mut())
        .map_err(|e| VaultError::Crypto(format!("Argon2id key derivation failed: {e}")))?;
    Ok(out)
}

/// Encrypts a [`VaultPayload`] into a `.avault` v1 [`VaultEnvelope`].
pub fn seal_payload(
    payload: &VaultPayload,
    passphrase: &[u8],
    kdf_params: KdfParams,
) -> Result<VaultEnvelope> {
    if payload.schema_version != VAULT_SCHEMA_VERSION {
        return Err(VaultError::UnsupportedVersion(payload.schema_version));
    }
    kdf_params.validate()?;

    let mut rng = rand::rng();
    let mut salt = [0u8; SALT_LEN];
    rng.fill_bytes(&mut salt);

    let mut nonce_bytes = [0u8; NONCE_LEN];
    rng.fill_bytes(&mut nonce_bytes);

    let key = derive_key_argon2id(passphrase, &salt, kdf_params)?;

    let kdf_header = VaultKdfHeader {
        algorithm: KDF_ALGORITHM_ARGON2ID.to_string(),
        memory_kib: kdf_params.memory_kib,
        iterations: kdf_params.iterations,
        parallelism: kdf_params.parallelism,
        salt_b64: BASE64_STANDARD.encode(salt),
    };

    let aad = compute_canonical_aad(
        AVAULT_MAGIC,
        AVAULT_VERSION,
        &kdf_header,
        CIPHER_XCHACHA20POLY1305,
    )?;

    let plaintext = Zeroizing::new(serde_json::to_vec(payload)?);
    let mut ciphertext = plaintext.to_vec();

    let key_arr: Key = (*key).into();
    let cipher = XChaCha20Poly1305::new(&key_arr);
    let nonce = nonce_bytes.into();
    cipher
        .encrypt_in_place(&nonce, &aad, &mut ciphertext)
        .map_err(|_| VaultError::Crypto("XChaCha20-Poly1305 encryption failed".into()))?;

    Ok(VaultEnvelope {
        magic: AVAULT_MAGIC.to_string(),
        version: AVAULT_VERSION,
        kdf: kdf_header,
        cipher: CIPHER_XCHACHA20POLY1305.to_string(),
        nonce_b64: BASE64_STANDARD.encode(nonce_bytes),
        aad_b64: BASE64_STANDARD.encode(&aad),
        ciphertext_b64: BASE64_STANDARD.encode(&ciphertext),
    })
}

/// Validates and decrypts a `.avault` v1 [`VaultEnvelope`] back into a [`VaultPayload`].
pub fn open_envelope(envelope: &VaultEnvelope, passphrase: &[u8]) -> Result<VaultPayload> {
    if envelope.magic != AVAULT_MAGIC {
        return Err(VaultError::InvalidFormat(format!(
            "unexpected vault magic '{}', expected '{}'",
            envelope.magic, AVAULT_MAGIC
        )));
    }
    if envelope.version != AVAULT_VERSION {
        return Err(VaultError::UnsupportedVersion(envelope.version));
    }
    if envelope.kdf.algorithm != KDF_ALGORITHM_ARGON2ID {
        return Err(VaultError::UnsupportedAlgorithm(format!(
            "unsupported KDF algorithm '{}'",
            envelope.kdf.algorithm
        )));
    }
    if envelope.cipher != CIPHER_XCHACHA20POLY1305 {
        return Err(VaultError::UnsupportedAlgorithm(format!(
            "unsupported cipher '{}'",
            envelope.cipher
        )));
    }

    let salt = BASE64_STANDARD
        .decode(&envelope.kdf.salt_b64)
        .map_err(|e| VaultError::Base64(format!("invalid kdf.salt_b64: {e}")))?;
    if salt.len() != SALT_LEN {
        return Err(VaultError::InvalidFormat(format!(
            "invalid salt length: expected {SALT_LEN} bytes, got {}",
            salt.len()
        )));
    }

    let nonce_vec = BASE64_STANDARD
        .decode(&envelope.nonce_b64)
        .map_err(|e| VaultError::Base64(format!("invalid nonce_b64: {e}")))?;
    let nonce_bytes: [u8; NONCE_LEN] = nonce_vec.try_into().map_err(|v: Vec<u8>| {
        VaultError::InvalidFormat(format!(
            "invalid nonce length: expected {NONCE_LEN} bytes, got {}",
            v.len()
        ))
    })?;

    let stored_aad = BASE64_STANDARD
        .decode(&envelope.aad_b64)
        .map_err(|e| VaultError::Base64(format!("invalid aad_b64: {e}")))?;
    let expected_aad = compute_canonical_aad(
        &envelope.magic,
        envelope.version,
        &envelope.kdf,
        &envelope.cipher,
    )?;
    if stored_aad != expected_aad {
        return Err(VaultError::DecryptionFailed);
    }

    let ciphertext = BASE64_STANDARD
        .decode(&envelope.ciphertext_b64)
        .map_err(|e| VaultError::Base64(format!("invalid ciphertext_b64: {e}")))?;
    if ciphertext.len() < TAG_LEN {
        return Err(VaultError::DecryptionFailed);
    }

    let kdf_params = KdfParams {
        memory_kib: envelope.kdf.memory_kib,
        iterations: envelope.kdf.iterations,
        parallelism: envelope.kdf.parallelism,
    };
    let key = derive_key_argon2id(passphrase, &salt, kdf_params)?;

    let key_arr: Key = (*key).into();
    let cipher = XChaCha20Poly1305::new(&key_arr);
    let nonce = nonce_bytes.into();
    let mut plaintext = Zeroizing::new(ciphertext);
    cipher
        .decrypt_in_place(&nonce, &expected_aad, &mut *plaintext)
        .map_err(|_| VaultError::DecryptionFailed)?;

    let payload: VaultPayload = serde_json::from_slice(&plaintext)?;
    if payload.schema_version != VAULT_SCHEMA_VERSION {
        return Err(VaultError::UnsupportedVersion(payload.schema_version));
    }
    Ok(payload)
}

/// Atomically writes `data` to `path` with owner-only (`0600`) permissions on Unix.
pub fn write_file_restricted(path: &Path, data: &[u8]) -> Result<()> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => {
            std::fs::create_dir_all(p)?;
            p
        },
        _ => Path::new("."),
    };

    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    tmp.write_all(data)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e| VaultError::Io(e.error))?;
    Ok(())
}
