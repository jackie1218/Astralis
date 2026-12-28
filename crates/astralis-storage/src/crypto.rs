//! Core cryptographic primitives and restricted filesystem helpers for `astralis-storage`.
//!
//! - Key derivation: Argon2id (`Version::V0x13`) for passphrase-to-master-key derivation, and
//!   BLAKE3 `derive_key` for domain-separated subkeys.
//! - Authenticated encryption: `XChaCha20Poly1305` (192-bit random nonces, 128-bit Poly1305 tag).
//! - Memory safety: key material and decrypted plaintexts are wrapped in [`Zeroizing`].
//! - Disk safety: atomic temp-file + rename writes with `0600` permissions on Unix.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{AeadInOut, KeyInit, XChaCha20Poly1305, XNonce};
use rand::TryRng;
use rand::rngs::SysRng;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::{Result, StorageError};

/// Format version byte prefixed to every [`AeadCipher`] blob.
pub const AEAD_FORMAT_VERSION: u8 = 1;

/// Symmetric key length in bytes (256-bit).
pub const KEY_LEN: usize = 32;

/// Salt length in bytes for Argon2id derivation (128-bit).
pub const SALT_LEN: usize = 16;

/// Nonce length in bytes for XChaCha20-Poly1305 (192-bit).
pub const NONCE_LEN: usize = 24;

/// Authentication tag length in bytes for Poly1305 (128-bit).
pub const TAG_LEN: usize = 16;

/// Minimum valid [`AeadCipher`] blob length: `version (1) + nonce (24) + tag (16)`.
pub const AEAD_MIN_BLOB_LEN: usize = 1 + NONCE_LEN + TAG_LEN;

/// Fill a fixed-size array with cryptographically secure random bytes from the OS CSPRNG.
pub fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut buf = [0u8; N];
    SysRng
        .try_fill_bytes(&mut buf)
        .map_err(|e| StorageError::Rng(format!("OS CSPRNG failed: {e}")))?;
    Ok(buf)
}

/// Generate a fresh 16-byte random salt suitable for [`MasterKey::derive_from_passphrase`].
pub fn generate_salt() -> Result<[u8; SALT_LEN]> {
    random_bytes::<SALT_LEN>()
}

/// Constant-time equality comparison for 32-byte keys.
fn ct_eq_32(a: &[u8; KEY_LEN], b: &[u8; KEY_LEN]) -> bool {
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Argon2id key-derivation cost parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Argon2Params {
    /// Memory cost in KiB (e.g. `65_536` = 64 MiB).
    pub memory_kib: u32,
    /// Number of iterations (`t_cost`).
    pub iterations: u32,
    /// Degree of parallelism (`p_cost`).
    pub parallelism: u32,
}

impl Argon2Params {
    /// Construct custom Argon2id parameters.
    #[must_use]
    pub const fn new(memory_kib: u32, iterations: u32, parallelism: u32) -> Self {
        Self {
            memory_kib,
            iterations,
            parallelism,
        }
    }

    /// Fast, low-memory Argon2id parameters intended strictly for unit/integration tests.
    ///
    /// Never use these parameters for production user passphrases.
    #[must_use]
    pub const fn for_tests() -> Self {
        Self {
            memory_kib: 1024,
            iterations: 1,
            parallelism: 1,
        }
    }
}

impl Default for Argon2Params {
    /// Secure OWASP/RFC 9106 interactive defaults: 64 MiB memory, 3 iterations, 4 lanes.
    fn default() -> Self {
        Self {
            memory_kib: 65_536,
            iterations: 3,
            parallelism: 4,
        }
    }
}

/// 256-bit root master key for a browser profile, automatically zeroized on drop.
#[derive(Clone)]
pub struct MasterKey(Zeroizing<[u8; KEY_LEN]>);

impl MasterKey {
    /// Generate a new random 256-bit master key from the OS CSPRNG.
    ///
    /// # Panics
    /// Panics if the OS CSPRNG is unavailable. Use [`MasterKey::try_generate`] for a fallible API.
    #[must_use]
    pub fn generate() -> Self {
        Self::try_generate().expect("OS CSPRNG unavailable while generating MasterKey")
    }

    /// Fallible random 256-bit master key generation from the OS CSPRNG.
    pub fn try_generate() -> Result<Self> {
        let mut raw = Zeroizing::new([0u8; KEY_LEN]);
        SysRng
            .try_fill_bytes(raw.as_mut_slice())
            .map_err(|e| StorageError::Rng(format!("OS CSPRNG failed: {e}")))?;
        Ok(Self(raw))
    }

    /// Construct a [`MasterKey`] from raw 32-byte key material.
    #[must_use]
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Access the raw 32-byte key slice.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    /// Derive a 256-bit [`MasterKey`] from a user passphrase and 16-byte salt using Argon2id (v0x13).
    pub fn derive_from_passphrase(
        passphrase: &[u8],
        salt: &[u8; SALT_LEN],
        params: Argon2Params,
    ) -> Result<Self> {
        let argon2_params = Params::new(
            params.memory_kib,
            params.iterations,
            params.parallelism,
            Some(KEY_LEN),
        )
        .map_err(|e| StorageError::KeyDerivation(format!("invalid Argon2id params: {e}")))?;

        let ctx = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon2_params);
        let mut derived = Zeroizing::new([0u8; KEY_LEN]);
        ctx.hash_password_into(passphrase, salt, derived.as_mut_slice())
            .map_err(|e| StorageError::KeyDerivation(format!("Argon2id derivation failed: {e}")))?;
        Ok(Self(derived))
    }

    /// Derive a domain-separated 256-bit [`SubKey`] using `blake3::derive_key`.
    ///
    /// Context strings should be globally unique, hardcoded, and versioned
    /// (e.g. `"astralis.storage.cookies.v1"`).
    #[must_use]
    pub fn derive_subkey(&self, context: &str) -> SubKey {
        SubKey(Zeroizing::new(blake3::derive_key(
            context,
            self.0.as_slice(),
        )))
    }
}

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterKey([REDACTED])")
    }
}

impl PartialEq for MasterKey {
    fn eq(&self, other: &Self) -> bool {
        ct_eq_32(&self.0, &other.0)
    }
}

impl Eq for MasterKey {}

/// 256-bit domain-separated subkey, automatically zeroized on drop.
#[derive(Clone)]
pub struct SubKey(Zeroizing<[u8; KEY_LEN]>);

impl SubKey {
    /// Generate a fresh random ephemeral 256-bit subkey from the OS CSPRNG.
    ///
    /// # Panics
    /// Panics if the OS CSPRNG is unavailable. Use [`SubKey::try_generate`] for a fallible API.
    #[must_use]
    pub fn generate() -> Self {
        Self::try_generate().expect("OS CSPRNG unavailable while generating SubKey")
    }

    /// Fallible random 256-bit subkey generation from the OS CSPRNG.
    pub fn try_generate() -> Result<Self> {
        let mut raw = Zeroizing::new([0u8; KEY_LEN]);
        SysRng
            .try_fill_bytes(raw.as_mut_slice())
            .map_err(|e| StorageError::Rng(format!("OS CSPRNG failed: {e}")))?;
        Ok(Self(raw))
    }

    /// Construct a [`SubKey`] from raw 32-byte key material.
    #[must_use]
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Access the raw 32-byte key slice.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    /// Derive a child domain-separated [`SubKey`] using `blake3::derive_key`.
    #[must_use]
    pub fn derive_subkey(&self, context: &str) -> SubKey {
        SubKey(Zeroizing::new(blake3::derive_key(
            context,
            self.0.as_slice(),
        )))
    }

    /// Construct an [`AeadCipher`] keyed by this subkey.
    #[must_use]
    pub fn cipher(&self) -> AeadCipher {
        AeadCipher::new(self)
    }
}

impl fmt::Debug for SubKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SubKey([REDACTED])")
    }
}

impl PartialEq for SubKey {
    fn eq(&self, other: &Self) -> bool {
        ct_eq_32(&self.0, &other.0)
    }
}

impl Eq for SubKey {}

/// Authenticated encryption cipher using `XChaCha20Poly1305` (24-byte random nonces).
///
/// Ciphertext wire format:
/// `[version: u8 = 1][nonce: 24 bytes][ciphertext + 16-byte Poly1305 tag]`
#[derive(Clone)]
pub struct AeadCipher {
    key: SubKey,
}

impl AeadCipher {
    /// Create a new [`AeadCipher`] from a [`SubKey`].
    #[must_use]
    pub fn new(key: &SubKey) -> Self {
        Self { key: key.clone() }
    }

    /// Create a new [`AeadCipher`] taking ownership of a [`SubKey`].
    #[must_use]
    pub fn from_subkey(key: SubKey) -> Self {
        Self { key }
    }

    /// Encrypt `plaintext` with associated authenticated data `aad` and a fresh 24-byte random nonce.
    ///
    /// Output layout: `[version: u8 = 1][nonce: 24 bytes][ciphertext + 16-byte tag]`.
    pub fn encrypt(&self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        let nonce_bytes = random_bytes::<NONCE_LEN>()?;
        let nonce = XNonce::from(nonce_bytes);
        let cipher = XChaCha20Poly1305::new_from_slice(self.key.as_bytes())
            .map_err(|e| StorageError::Crypto(format!("invalid AEAD key length: {e}")))?;

        let mut ct_and_tag = Vec::with_capacity(plaintext.len() + TAG_LEN);
        ct_and_tag.extend_from_slice(plaintext);
        cipher
            .encrypt_in_place(&nonce, aad, &mut ct_and_tag)
            .map_err(|_| StorageError::Crypto("XChaCha20Poly1305 encryption failed".to_string()))?;

        let mut out = Vec::with_capacity(1 + NONCE_LEN + ct_and_tag.len());
        out.push(AEAD_FORMAT_VERSION);
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ct_and_tag);
        Ok(out)
    }

    /// Decrypt and authenticate `blob` produced by [`AeadCipher::encrypt`] using `aad`.
    ///
    /// Returns the plaintext wrapped in [`Zeroizing`] so sensitive data is wiped when dropped.
    pub fn decrypt(&self, aad: &[u8], blob: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if blob.len() < AEAD_MIN_BLOB_LEN {
            return Err(StorageError::Crypto(format!(
                "ciphertext blob too short: {} bytes (minimum {AEAD_MIN_BLOB_LEN})",
                blob.len()
            )));
        }

        let version = blob[0];
        if version != AEAD_FORMAT_VERSION {
            return Err(StorageError::Crypto(format!(
                "unsupported AEAD blob version: {version} (expected {AEAD_FORMAT_VERSION})"
            )));
        }

        let nonce_arr: [u8; NONCE_LEN] = blob[1..1 + NONCE_LEN]
            .try_into()
            .map_err(|_| StorageError::Crypto("invalid nonce slice".to_string()))?;
        let nonce = XNonce::from(nonce_arr);
        let cipher = XChaCha20Poly1305::new_from_slice(self.key.as_bytes())
            .map_err(|e| StorageError::Crypto(format!("invalid AEAD key length: {e}")))?;

        let mut buf = Zeroizing::new(blob[1 + NONCE_LEN..].to_vec());
        cipher
            .decrypt_in_place(&nonce, aad, &mut *buf)
            .map_err(|_| {
                StorageError::Crypto(
                    "XChaCha20Poly1305 authentication failed (wrong key, wrong AAD, or tampered data)"
                        .to_string(),
                )
            })?;

        Ok(buf)
    }
}

impl fmt::Debug for AeadCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AeadCipher([REDACTED])")
    }
}

/// Ensure a directory exists with owner-only permissions (`0700`) on Unix.
pub(crate) fn ensure_dir_restricted(dir: &Path) -> Result<()> {
    if dir.as_os_str().is_empty() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        if !dir.exists() {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)?;
        }
    }
    #[cfg(not(unix))]
    {
        if !dir.exists() {
            fs::create_dir_all(dir)?;
        }
    }
    Ok(())
}

/// Create a new file at `path` with `0600` permissions on Unix (`create_new` = fail if exists).
pub(crate) fn create_file_restricted(path: &Path) -> Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
}

/// Atomically write `bytes` to `path` with owner-only (`0600`) permissions on Unix.
///
/// Writes to a newly created `0600` sibling temporary file in the same directory, flushes and
/// calls `sync_all()`, and atomically renames it over `path`. Any partial temporary file is
/// removed on failure.
pub fn write_file_restricted(path: impl AsRef<Path>, bytes: &[u8]) -> Result<()> {
    let path = path.as_ref();
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    ensure_dir_restricted(parent)?;

    let tmp_name = format!(".astralis.tmp.{}", Uuid::new_v4().simple());
    let tmp_path: PathBuf = parent.join(tmp_name);

    let write_result = (|| -> Result<()> {
        let mut file = create_file_restricted(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, path)?;
        Ok(())
    })();

    if write_result.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }

    write_result
}

/// Securely overwrite a file on disk with zero bytes, `sync_all()`, and unlink it.
///
/// If the file does not exist, returns `Ok(())`.
pub fn secure_delete_file(path: impl AsRef<Path>) -> Result<()> {
    let path = path.as_ref();
    let mut file = match OpenOptions::new().write(true).open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(StorageError::Io(e)),
    };

    let len = file.metadata()?.len();
    if len > 0 {
        file.seek(SeekFrom::Start(0))?;
        const ZERO_BUF_SIZE: usize = 64 * 1024;
        let zeros = [0u8; ZERO_BUF_SIZE];
        let mut remaining = len;
        while remaining > 0 {
            let chunk = remaining.min(ZERO_BUF_SIZE as u64) as usize;
            file.write_all(&zeros[..chunk])?;
            remaining -= chunk as u64;
        }
        file.sync_all()?;
    }
    drop(file);

    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(StorageError::Io(e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn aead_roundtrip_empty_small_and_large() {
        let master = MasterKey::generate();
        let subkey = master.derive_subkey("astralis.test.aead.v1");
        let cipher = AeadCipher::new(&subkey);

        for plaintext in [
            Vec::new(),
            b"hello astralis encrypted storage".to_vec(),
            vec![0xA5u8; 256 * 1024 + 13],
        ] {
            let aad = b"context:unit-test";
            let blob = cipher.encrypt(aad, &plaintext).unwrap();
            assert_eq!(blob[0], AEAD_FORMAT_VERSION);
            assert_eq!(blob.len(), 1 + NONCE_LEN + plaintext.len() + TAG_LEN);

            let decrypted = cipher.decrypt(aad, &blob).unwrap();
            assert_eq!(&*decrypted, &plaintext);
        }
    }

    #[test]
    fn aead_uses_unique_random_nonces() {
        let subkey = SubKey::generate();
        let cipher = subkey.cipher();
        let blob1 = cipher.encrypt(b"aad", b"same plaintext").unwrap();
        let blob2 = cipher.encrypt(b"aad", b"same plaintext").unwrap();

        assert_ne!(&blob1[1..1 + NONCE_LEN], &blob2[1..1 + NONCE_LEN]);
        assert_ne!(blob1, blob2);
    }

    #[test]
    fn aead_detects_tampering_wrong_aad_and_wrong_key() {
        let master = MasterKey::generate();
        let cipher = master.derive_subkey("astralis.test.k1").cipher();
        let other_cipher = master.derive_subkey("astralis.test.k2").cipher();

        let aad = b"correct-aad";
        let plaintext = b"sensitive browser payload";
        let blob = cipher.encrypt(aad, plaintext).unwrap();

        // Wrong key
        assert!(matches!(
            other_cipher.decrypt(aad, &blob),
            Err(StorageError::Crypto(_))
        ));

        // Wrong AAD
        assert!(matches!(
            cipher.decrypt(b"wrong-aad", &blob),
            Err(StorageError::Crypto(_))
        ));

        // Unsupported version
        let mut bad_ver = blob.clone();
        bad_ver[0] = 2;
        assert!(matches!(
            cipher.decrypt(aad, &bad_ver),
            Err(StorageError::Crypto(_))
        ));

        // Tampered nonce
        let mut bad_nonce = blob.clone();
        bad_nonce[5] ^= 0x01;
        assert!(matches!(
            cipher.decrypt(aad, &bad_nonce),
            Err(StorageError::Crypto(_))
        ));

        // Tampered ciphertext body
        let mut bad_ct = blob.clone();
        bad_ct[1 + NONCE_LEN + 3] ^= 0x80;
        assert!(matches!(
            cipher.decrypt(aad, &bad_ct),
            Err(StorageError::Crypto(_))
        ));

        // Tampered Poly1305 tag
        let mut bad_tag = blob.clone();
        let last = bad_tag.len() - 1;
        bad_tag[last] ^= 0xFF;
        assert!(matches!(
            cipher.decrypt(aad, &bad_tag),
            Err(StorageError::Crypto(_))
        ));

        // Truncated blob below minimum length
        assert!(matches!(
            cipher.decrypt(aad, &blob[..AEAD_MIN_BLOB_LEN - 1]),
            Err(StorageError::Crypto(_))
        ));
    }

    #[test]
    fn argon2id_derivation_and_subkey_domain_separation() {
        let salt1 = [0x11u8; SALT_LEN];
        let salt2 = [0x22u8; SALT_LEN];
        let params = Argon2Params::for_tests();

        let k1a = MasterKey::derive_from_passphrase(b"correct horse battery staple", &salt1, params)
            .unwrap();
        let k1b = MasterKey::derive_from_passphrase(b"correct horse battery staple", &salt1, params)
            .unwrap();
        let k2 = MasterKey::derive_from_passphrase(b"different passphrase", &salt1, params).unwrap();
        let k3 = MasterKey::derive_from_passphrase(b"correct horse battery staple", &salt2, params)
            .unwrap();

        assert_eq!(k1a, k1b);
        assert_ne!(k1a, k2);
        assert_ne!(k1a, k3);

        // Domain-separated subkeys
        let sub_cache = k1a.derive_subkey("astralis.storage.cache.v1");
        let sub_cookies = k1a.derive_subkey("astralis.storage.cookies.v1");
        assert_eq!(sub_cache, k1b.derive_subkey("astralis.storage.cache.v1"));
        assert_ne!(sub_cache, sub_cookies);

        // Invalid Argon2id parameters rejected cleanly
        let bad_params = Argon2Params::new(4, 1, 1);
        assert!(matches!(
            MasterKey::derive_from_passphrase(b"pw", &salt1, bad_params),
            Err(StorageError::KeyDerivation(_))
        ));
        let zero_iters = Argon2Params::new(1024, 0, 1);
        assert!(matches!(
            MasterKey::derive_from_passphrase(b"pw", &salt1, zero_iters),
            Err(StorageError::KeyDerivation(_))
        ));

        // Secure default parameters are valid for Argon2::Params
        let defaults = Argon2Params::default();
        assert!(defaults.memory_kib >= 65_536);
        assert!(defaults.iterations >= 3);
        assert!(Params::new(defaults.memory_kib, defaults.iterations, defaults.parallelism, Some(KEY_LEN)).is_ok());
    }

    #[test]
    fn key_debug_output_is_redacted() {
        let master = MasterKey::from_bytes([0x42u8; KEY_LEN]);
        let subkey = master.derive_subkey("test");
        let cipher = subkey.cipher();

        assert_eq!(format!("{master:?}"), "MasterKey([REDACTED])");
        assert_eq!(format!("{subkey:?}"), "SubKey([REDACTED])");
        assert_eq!(format!("{cipher:?}"), "AeadCipher([REDACTED])");
    }

    #[test]
    fn write_file_restricted_is_atomic_and_sets_0600() {
        let dir = tempdir().unwrap();
        let target = dir.path().join("nested").join("secret.aenc");

        write_file_restricted(&target, b"first payload").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"first payload");

        // Atomic overwrite
        write_file_restricted(&target, b"updated payload").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"updated payload");

        // No leftover temp files in parent directory
        let entries: Vec<_> = fs::read_dir(target.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["secret.aenc".to_string()]);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let file_mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(file_mode, 0o600);
            let dir_mode = fs::metadata(target.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700);
        }
    }

    #[test]
    fn secure_delete_overwrites_inode_with_zeros_before_unlink() {
        let dir = tempdir().unwrap();
        let target = dir.path().join("wipe_me.bin");
        let data = vec![0xDEu8; 4096];
        write_file_restricted(&target, &data).unwrap();

        #[cfg(unix)]
        let witness = {
            let w = dir.path().join("inode_witness.bin");
            fs::hard_link(&target, &w).unwrap();
            w
        };

        secure_delete_file(&target).unwrap();
        assert!(!target.exists());

        #[cfg(unix)]
        {
            let wiped = fs::read(&witness).unwrap();
            assert_eq!(wiped.len(), data.len());
            assert!(wiped.iter().all(|&b| b == 0));
        }

        // Calling again on missing file is idempotent
        secure_delete_file(&target).unwrap();
    }
}
