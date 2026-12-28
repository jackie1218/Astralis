use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chacha20poly1305::{AeadInOut, Key, KeyInit, XChaCha20Poly1305};
use rand::Rng;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Result, VaultError};
use crate::format::{KEY_LEN, NONCE_LEN, TAG_LEN, write_file_restricted};

/// OS keyring service name used by Astralis.
pub const ASTRALIS_KEYRING_SERVICE: &str = "org.astralis.browser";

/// Account prefix used for per-profile vault master keys (`vault-master-key-<profile>`).
pub const VAULT_MASTER_KEY_ACCOUNT_PREFIX: &str = "vault-master-key-";

const ENCRYPTED_FILE_KEYRING_MAGIC: &str = "AKEYRING1";
const ENCRYPTED_FILE_KEYRING_VERSION: u32 = 1;
const ENCRYPTED_FILE_KEYRING_AAD: &[u8] = b"astralis-encrypted-file-keyring-v1";

/// Abstraction over OS-native and fallback secret storage backends.
pub trait SystemKeyring: Send + Sync {
    /// Stores or overwrites a binary secret under `(service, account)`.
    fn set_secret(&self, service: &str, account: &str, secret: &[u8]) -> Result<()>;

    /// Retrieves a secret under `(service, account)`, or `Ok(None)` if no entry exists.
    fn get_secret(&self, service: &str, account: &str) -> Result<Option<Zeroizing<Vec<u8>>>>;

    /// Deletes a secret under `(service, account)`. Returns `Ok(true)` if an entry was removed,
    /// or `Ok(false)` if no entry existed.
    fn delete_secret(&self, service: &str, account: &str) -> Result<bool>;

    /// Returns a stable identifier describing the active storage backend.
    fn backend_name(&self) -> &'static str;
}

impl<T: SystemKeyring + ?Sized> SystemKeyring for Box<T> {
    fn set_secret(&self, service: &str, account: &str, secret: &[u8]) -> Result<()> {
        (**self).set_secret(service, account, secret)
    }

    fn get_secret(&self, service: &str, account: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        (**self).get_secret(service, account)
    }

    fn delete_secret(&self, service: &str, account: &str) -> Result<bool> {
        (**self).delete_secret(service, account)
    }

    fn backend_name(&self) -> &'static str {
        (**self).backend_name()
    }
}

impl<T: SystemKeyring + ?Sized> SystemKeyring for Arc<T> {
    fn set_secret(&self, service: &str, account: &str, secret: &[u8]) -> Result<()> {
        (**self).set_secret(service, account, secret)
    }

    fn get_secret(&self, service: &str, account: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        (**self).get_secret(service, account)
    }

    fn delete_secret(&self, service: &str, account: &str) -> Result<bool> {
        (**self).delete_secret(service, account)
    }

    fn backend_name(&self) -> &'static str {
        (**self).backend_name()
    }
}

/// Direct OS system keyring integration:
/// - **Linux**: Secret Service over D-Bus (`gnome-keyring`, KWallet, KeePassXC, etc.)
/// - **Windows**: Windows Credential Manager (`CredWriteW` / `CredReadW`)
/// - **macOS**: Apple Keychain Services (`SecKeychain`)
#[derive(Debug, Default, Clone, Copy)]
pub struct OsKeyring;

impl OsKeyring {
    /// Creates a new [`OsKeyring`] handle.
    pub const fn new() -> Self {
        Self
    }

    /// Probes whether the native OS keyring daemon/service is currently reachable.
    ///
    /// Performs a read-only lookup for a non-existent probe account; `Ok(_)` or `NoEntry`
    /// indicates a live, accessible OS keyring backend.
    pub fn is_available(&self) -> bool {
        #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
        {
            match keyring::Entry::new(ASTRALIS_KEYRING_SERVICE, "__astralis_availability_probe__") {
                Ok(entry) => matches!(
                    entry.get_secret(),
                    Ok(_) | Err(keyring::Error::NoEntry)
                ),
                Err(_) => false,
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
        {
            false
        }
    }
}

impl SystemKeyring for OsKeyring {
    fn set_secret(&self, service: &str, account: &str, secret: &[u8]) -> Result<()> {
        #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
        {
            let entry = keyring::Entry::new(service, account)
                .map_err(|e| VaultError::Keyring(format!("OS keyring entry error: {e}")))?;
            entry
                .set_secret(secret)
                .map_err(|e| VaultError::Keyring(format!("OS keyring set_secret failed: {e}")))
        }
        #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
        {
            let _ = (service, account, secret);
            Err(VaultError::Keyring(
                "OS keyring backend is not supported on this platform".into(),
            ))
        }
    }

    fn get_secret(&self, service: &str, account: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
        {
            let entry = keyring::Entry::new(service, account)
                .map_err(|e| VaultError::Keyring(format!("OS keyring entry error: {e}")))?;
            match entry.get_secret() {
                Ok(bytes) => Ok(Some(Zeroizing::new(bytes))),
                Err(keyring::Error::NoEntry) => Ok(None),
                Err(e) => Err(VaultError::Keyring(format!(
                    "OS keyring get_secret failed: {e}"
                ))),
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
        {
            let _ = (service, account);
            Err(VaultError::Keyring(
                "OS keyring backend is not supported on this platform".into(),
            ))
        }
    }

    fn delete_secret(&self, service: &str, account: &str) -> Result<bool> {
        #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
        {
            let entry = keyring::Entry::new(service, account)
                .map_err(|e| VaultError::Keyring(format!("OS keyring entry error: {e}")))?;
            match entry.delete_credential() {
                Ok(()) => Ok(true),
                Err(keyring::Error::NoEntry) => Ok(false),
                Err(e) => Err(VaultError::Keyring(format!(
                    "OS keyring delete_secret failed: {e}"
                ))),
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
        {
            let _ = (service, account);
            Err(VaultError::Keyring(
                "OS keyring backend is not supported on this platform".into(),
            ))
        }
    }

    fn backend_name(&self) -> &'static str {
        #[cfg(target_os = "linux")]
        {
            "linux-secret-service"
        }
        #[cfg(target_os = "windows")]
        {
            "windows-credential-manager"
        }
        #[cfg(target_os = "macos")]
        {
            "macos-keychain"
        }
        #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
        {
            "unsupported-os-keyring"
        }
    }
}

type SecretMap = HashMap<(String, String), Zeroizing<Vec<u8>>>;

/// Ephemeral, thread-safe in-memory keyring backend for headless CI, tests, and incognito profiles.
#[derive(Debug, Default)]
pub struct MemoryKeyring {
    entries: Mutex<SecretMap>,
}

impl MemoryKeyring {
    /// Creates an empty [`MemoryKeyring`].
    pub fn new() -> Self {
        Self::default()
    }
}

impl Drop for MemoryKeyring {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.entries.lock() {
            for v in guard.values_mut() {
                v.zeroize();
            }
            guard.clear();
        }
    }
}

impl SystemKeyring for MemoryKeyring {
    fn set_secret(&self, service: &str, account: &str, secret: &[u8]) -> Result<()> {
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| VaultError::Keyring("memory keyring lock poisoned".into()))?;
        guard.insert(
            (service.to_string(), account.to_string()),
            Zeroizing::new(secret.to_vec()),
        );
        Ok(())
    }

    fn get_secret(&self, service: &str, account: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let guard = self
            .entries
            .lock()
            .map_err(|_| VaultError::Keyring("memory keyring lock poisoned".into()))?;
        Ok(guard
            .get(&(service.to_string(), account.to_string()))
            .cloned())
    }

    fn delete_secret(&self, service: &str, account: &str) -> Result<bool> {
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| VaultError::Keyring("memory keyring lock poisoned".into()))?;
        if let Some(mut old) = guard.remove(&(service.to_string(), account.to_string())) {
            old.zeroize();
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn backend_name(&self) -> &'static str {
        "memory"
    }
}

#[derive(Serialize, Deserialize)]
struct EncryptedKeyringFile {
    magic: String,
    version: u32,
    nonce_b64: String,
    ciphertext_b64: String,
}

#[derive(Default, Serialize, Deserialize)]
struct EncryptedKeyringStoreData {
    entries: HashMap<String, String>,
}

/// Encrypted on-disk fallback keyring for headless environments where no desktop OS keyring daemon
/// is available. Uses `XChaCha20-Poly1305` and atomic `0600` file writes.
pub struct EncryptedFileKeyring {
    path: PathBuf,
    key: Zeroizing<[u8; KEY_LEN]>,
    lock: Mutex<()>,
}

impl EncryptedFileKeyring {
    /// Creates an [`EncryptedFileKeyring`] backed by `path` using an explicit 32-byte key.
    pub fn new(path: impl AsRef<Path>, key: [u8; KEY_LEN]) -> Self {
        Self {
            path: path.as_ref().to_path_buf(),
            key: Zeroizing::new(key),
            lock: Mutex::new(()),
        }
    }

    /// Creates an [`EncryptedFileKeyring`] backed by `path` using a deterministic machine-scoped
    /// key derived via BLAKE3 (`derive_key`) from host/user identifiers and the keyring path.
    pub fn with_machine_key(path: impl AsRef<Path>) -> Self {
        let key = derive_machine_fallback_key(path.as_ref());
        Self::new(path, key)
    }

    /// Returns the filesystem path of the encrypted keyring file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn composite_key(service: &str, account: &str) -> String {
        format!("{}\0{}", service, account)
    }

    fn load_store_locked(&self) -> Result<EncryptedKeyringStoreData> {
        if !self.path.exists() {
            return Ok(EncryptedKeyringStoreData::default());
        }
        let raw = std::fs::read(&self.path)?;
        let envelope: EncryptedKeyringFile = serde_json::from_slice(&raw)?;
        if envelope.magic != ENCRYPTED_FILE_KEYRING_MAGIC {
            return Err(VaultError::Keyring(format!(
                "invalid encrypted keyring magic '{}'",
                envelope.magic
            )));
        }
        if envelope.version != ENCRYPTED_FILE_KEYRING_VERSION {
            return Err(VaultError::UnsupportedVersion(envelope.version));
        }

        let nonce_vec = BASE64_STANDARD
            .decode(&envelope.nonce_b64)
            .map_err(|e| VaultError::Keyring(format!("invalid keyring nonce: {e}")))?;
        let nonce_bytes: [u8; NONCE_LEN] = nonce_vec
            .try_into()
            .map_err(|_| VaultError::Keyring("invalid encrypted keyring nonce length".into()))?;

        let ciphertext = BASE64_STANDARD
            .decode(&envelope.ciphertext_b64)
            .map_err(|e| VaultError::Keyring(format!("invalid keyring ciphertext: {e}")))?;
        if ciphertext.len() < TAG_LEN {
            return Err(VaultError::Keyring(
                "encrypted keyring ciphertext truncated".into(),
            ));
        }

        let key_arr: Key = (*self.key).into();
        let cipher = XChaCha20Poly1305::new(&key_arr);
        let nonce = nonce_bytes.into();
        let mut plaintext = Zeroizing::new(ciphertext);
        cipher
            .decrypt_in_place(&nonce, ENCRYPTED_FILE_KEYRING_AAD, &mut *plaintext)
            .map_err(|_| VaultError::Keyring("failed to decrypt fallback keyring file".into()))?;

        let data: EncryptedKeyringStoreData = serde_json::from_slice(&plaintext)?;
        Ok(data)
    }

    fn save_store_locked(&self, data: &EncryptedKeyringStoreData) -> Result<()> {
        let mut nonce_bytes = [0u8; NONCE_LEN];
        rand::rng().fill_bytes(&mut nonce_bytes);

        let plaintext = Zeroizing::new(serde_json::to_vec(data)?);
        let mut ciphertext = plaintext.to_vec();

        let key_arr: Key = (*self.key).into();
        let cipher = XChaCha20Poly1305::new(&key_arr);
        let nonce = nonce_bytes.into();
        cipher
            .encrypt_in_place(&nonce, ENCRYPTED_FILE_KEYRING_AAD, &mut ciphertext)
            .map_err(|_| VaultError::Keyring("failed to encrypt fallback keyring file".into()))?;

        let envelope = EncryptedKeyringFile {
            magic: ENCRYPTED_FILE_KEYRING_MAGIC.to_string(),
            version: ENCRYPTED_FILE_KEYRING_VERSION,
            nonce_b64: BASE64_STANDARD.encode(nonce_bytes),
            ciphertext_b64: BASE64_STANDARD.encode(&ciphertext),
        };
        let bytes = serde_json::to_vec_pretty(&envelope)?;
        write_file_restricted(&self.path, &bytes)
    }
}

impl SystemKeyring for EncryptedFileKeyring {
    fn set_secret(&self, service: &str, account: &str, secret: &[u8]) -> Result<()> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| VaultError::Keyring("encrypted file keyring lock poisoned".into()))?;
        let mut store = self.load_store_locked()?;
        store.entries.insert(
            Self::composite_key(service, account),
            BASE64_STANDARD.encode(secret),
        );
        self.save_store_locked(&store)
    }

    fn get_secret(&self, service: &str, account: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| VaultError::Keyring("encrypted file keyring lock poisoned".into()))?;
        let store = self.load_store_locked()?;
        match store.entries.get(&Self::composite_key(service, account)) {
            Some(b64) => {
                let bytes = BASE64_STANDARD
                    .decode(b64)
                    .map_err(|e| VaultError::Keyring(format!("corrupt secret encoding: {e}")))?;
                Ok(Some(Zeroizing::new(bytes)))
            },
            None => Ok(None),
        }
    }

    fn delete_secret(&self, service: &str, account: &str) -> Result<bool> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| VaultError::Keyring("encrypted file keyring lock poisoned".into()))?;
        let mut store = self.load_store_locked()?;
        let removed = store
            .entries
            .remove(&Self::composite_key(service, account))
            .is_some();
        if removed {
            self.save_store_locked(&store)?;
        }
        Ok(removed)
    }

    fn backend_name(&self) -> &'static str {
        "encrypted-file"
    }
}

fn derive_machine_fallback_key(path: &Path) -> [u8; KEY_LEN] {
    let mut material = Vec::new();
    if let Ok(machine_id) = std::fs::read_to_string("/etc/machine-id") {
        material.extend_from_slice(machine_id.trim().as_bytes());
    }
    material.push(0);
    for var in ["USER", "USERNAME", "HOME", "USERPROFILE", "HOSTNAME"] {
        if let Ok(val) = std::env::var(var) {
            material.extend_from_slice(var.as_bytes());
            material.push(b'=');
            material.extend_from_slice(val.as_bytes());
            material.push(0);
        }
    }
    material.extend_from_slice(path.to_string_lossy().as_bytes());
    blake3::derive_key("astralis-vault encrypted-file-keyring v1", &material)
}

/// Automatic keyring selector that tries [`OsKeyring`] first and gracefully falls back to
/// [`EncryptedFileKeyring`] or [`MemoryKeyring`] in headless/CI environments.
pub struct AutoKeyring {
    backend: Box<dyn SystemKeyring>,
    using_os: bool,
}

impl AutoKeyring {
    /// Probes [`OsKeyring`] first, falling back to an ephemeral [`MemoryKeyring`] if unavailable.
    pub fn new() -> Self {
        let os = OsKeyring::new();
        if os.is_available() {
            Self {
                backend: Box::new(os),
                using_os: true,
            }
        } else {
            Self {
                backend: Box::new(MemoryKeyring::new()),
                using_os: false,
            }
        }
    }

    /// Probes [`OsKeyring`] first, falling back to an [`EncryptedFileKeyring`] at `fallback_path`
    /// protected by a machine-scoped BLAKE3 key.
    pub fn with_fallback_file(fallback_path: impl AsRef<Path>) -> Self {
        let os = OsKeyring::new();
        if os.is_available() {
            Self {
                backend: Box::new(os),
                using_os: true,
            }
        } else {
            Self {
                backend: Box::new(EncryptedFileKeyring::with_machine_key(fallback_path)),
                using_os: false,
            }
        }
    }

    /// Probes [`OsKeyring`] first, falling back to an [`EncryptedFileKeyring`] at `fallback_path`
    /// with an explicit 32-byte encryption key.
    pub fn with_fallback_encrypted_file(
        fallback_path: impl AsRef<Path>,
        key: [u8; KEY_LEN],
    ) -> Self {
        let os = OsKeyring::new();
        if os.is_available() {
            Self {
                backend: Box::new(os),
                using_os: true,
            }
        } else {
            Self {
                backend: Box::new(EncryptedFileKeyring::new(fallback_path, key)),
                using_os: false,
            }
        }
    }

    /// Creates an [`AutoKeyring`] from an explicit primary and fallback backend (probes `primary`
    /// with a read-only `get_secret`, switching to `fallback` if `primary` errors).
    pub fn with_custom(
        primary: Box<dyn SystemKeyring>,
        fallback: Box<dyn SystemKeyring>,
    ) -> Self {
        let primary_ok = primary
            .get_secret(ASTRALIS_KEYRING_SERVICE, "__astralis_availability_probe__")
            .is_ok();
        if primary_ok {
            let using_os = matches!(
                primary.backend_name(),
                "linux-secret-service" | "windows-credential-manager" | "macos-keychain"
            );
            Self {
                backend: primary,
                using_os,
            }
        } else {
            Self {
                backend: fallback,
                using_os: false,
            }
        }
    }

    /// Returns the name of the active keyring backend selected at initialization.
    pub fn active_backend(&self) -> &'static str {
        self.backend.backend_name()
    }

    /// Returns `true` if the native OS system keyring is currently active.
    pub fn is_using_os_keyring(&self) -> bool {
        self.using_os
    }
}

impl Default for AutoKeyring {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemKeyring for AutoKeyring {
    fn set_secret(&self, service: &str, account: &str, secret: &[u8]) -> Result<()> {
        self.backend.set_secret(service, account, secret)
    }

    fn get_secret(&self, service: &str, account: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        self.backend.get_secret(service, account)
    }

    fn delete_secret(&self, service: &str, account: &str) -> Result<bool> {
        self.backend.delete_secret(service, account)
    }

    fn backend_name(&self) -> &'static str {
        self.active_backend()
    }
}

/// High-level helper that manages Astralis's per-profile vault master key in the system keyring.
///
/// Uses `service = "org.astralis.browser"` and `account = "vault-master-key-<profile>"`.
pub struct VaultKeyringHelper<K: SystemKeyring = AutoKeyring> {
    keyring: K,
}

impl VaultKeyringHelper<AutoKeyring> {
    /// Creates a helper backed by [`AutoKeyring::new`].
    pub fn auto() -> Self {
        Self {
            keyring: AutoKeyring::new(),
        }
    }

    /// Creates a helper backed by [`AutoKeyring::with_fallback_file`].
    pub fn auto_with_fallback_file(path: impl AsRef<Path>) -> Self {
        Self {
            keyring: AutoKeyring::with_fallback_file(path),
        }
    }
}

impl<K: SystemKeyring> VaultKeyringHelper<K> {
    /// Creates a helper wrapping a specific [`SystemKeyring`] implementation.
    pub fn new(keyring: K) -> Self {
        Self { keyring }
    }

    /// Returns the canonical keyring account name for `profile`: `"vault-master-key-<profile>"`.
    pub fn account_for_profile(profile: &str) -> String {
        let trimmed = profile.trim();
        let name = if trimmed.is_empty() {
            "default"
        } else {
            trimmed
        };
        format!("{VAULT_MASTER_KEY_ACCOUNT_PREFIX}{name}")
    }

    /// Stores the vault master key (or passphrase bytes) for `profile` in the keyring.
    pub fn store_master_key(&self, profile: &str, key: &[u8]) -> Result<()> {
        if key.is_empty() {
            return Err(VaultError::InvalidInput(
                "vault master key must not be empty".into(),
            ));
        }
        let account = Self::account_for_profile(profile);
        self.keyring
            .set_secret(ASTRALIS_KEYRING_SERVICE, &account, key)
    }

    /// Retrieves the stored vault master key for `profile`, or `Ok(None)` if not set.
    pub fn get_master_key(&self, profile: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let account = Self::account_for_profile(profile);
        self.keyring.get_secret(ASTRALIS_KEYRING_SERVICE, &account)
    }

    /// Retrieves the 32-byte vault master key for `profile`, or generates and persists a new
    /// random 32-byte master key if none is currently stored.
    pub fn get_or_create_master_key(&self, profile: &str) -> Result<Zeroizing<[u8; KEY_LEN]>> {
        if let Some(existing) = self.get_master_key(profile)? {
            let arr: [u8; KEY_LEN] = existing.as_slice().try_into().map_err(|_| {
                VaultError::Keyring(format!(
                    "stored vault master key for profile '{profile}' has invalid length {} (expected {KEY_LEN})",
                    existing.len()
                ))
            })?;
            return Ok(Zeroizing::new(arr));
        }

        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        rand::rng().fill_bytes(key.as_mut());
        self.store_master_key(profile, key.as_ref())?;
        Ok(key)
    }

    /// Deletes the stored vault master key for `profile`. Returns `true` if a key was deleted.
    pub fn delete_master_key(&self, profile: &str) -> Result<bool> {
        let account = Self::account_for_profile(profile);
        self.keyring
            .delete_secret(ASTRALIS_KEYRING_SERVICE, &account)
    }

    /// Returns the name of the active keyring backend.
    pub fn backend_name(&self) -> &'static str {
        self.keyring.backend_name()
    }

    /// Returns a reference to the underlying keyring backend.
    pub fn keyring(&self) -> &K {
        &self.keyring
    }
}
