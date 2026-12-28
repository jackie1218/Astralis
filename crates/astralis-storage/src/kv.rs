//! General-purpose AEAD-encrypted JSON key-value store.
//!
//! Used for persistent browser settings, history, bookmarks, and extension storage, with an
//! ephemeral in-memory mode for incognito/private sessions.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use parking_lot::RwLock;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use zeroize::Zeroizing;

use crate::crypto::{AeadCipher, SubKey, write_file_restricted};
use crate::error::Result;

const DEFAULT_KV_AAD: &str = "astralis.kv.v1";

struct DiskBacking {
    path: PathBuf,
    cipher: AeadCipher,
    aad: String,
}

/// Thread-safe, AEAD-encrypted JSON key-value store.
pub struct EncryptedKvStore {
    backing: Option<DiskBacking>,
    entries: RwLock<BTreeMap<String, Value>>,
}

impl EncryptedKvStore {
    /// Load an encrypted KV store from `path`, or create a new empty store if `path` does not exist.
    pub fn load_or_create(path: impl AsRef<Path>, subkey: SubKey) -> Result<Self> {
        Self::load_or_create_with_context(path, subkey, DEFAULT_KV_AAD)
    }

    /// Load or create an encrypted KV store bound to a custom domain-separation AAD string.
    pub fn load_or_create_with_context(
        path: impl AsRef<Path>,
        subkey: SubKey,
        aad_context: impl Into<String>,
    ) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let cipher = subkey.cipher();
        let aad = aad_context.into();

        let entries = if path.exists() {
            let blob = fs::read(&path)?;
            let plaintext = cipher.decrypt(aad.as_bytes(), &blob)?;
            serde_json::from_slice::<BTreeMap<String, Value>>(&plaintext)?
        } else {
            BTreeMap::new()
        };

        Ok(Self {
            backing: Some(DiskBacking { path, cipher, aad }),
            entries: RwLock::new(entries),
        })
    }

    /// Create an ephemeral in-memory KV store for incognito/private sessions.
    ///
    /// Calling [`EncryptedKvStore::save`] on an ephemeral store is a no-op.
    #[must_use]
    pub fn ephemeral() -> Self {
        Self {
            backing: None,
            entries: RwLock::new(BTreeMap::new()),
        }
    }

    /// Returns `true` if this store is ephemeral (in-memory only).
    #[must_use]
    pub fn is_ephemeral(&self) -> bool {
        self.backing.is_none()
    }

    /// Look up a JSON value by `key`.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<Value> {
        self.entries.read().get(key).cloned()
    }

    /// Look up and deserialize a strongly typed value by `key`.
    pub fn get_typed<T: DeserializeOwned>(&self, key: &str) -> Result<Option<T>> {
        let Some(val) = self.get(key) else {
            return Ok(None);
        };
        Ok(Some(serde_json::from_value(val)?))
    }

    /// Insert or overwrite `key` with JSON `value`, returning the previous value if present.
    pub fn set(&self, key: impl Into<String>, value: Value) -> Option<Value> {
        self.entries.write().insert(key.into(), value)
    }

    /// Serialize `value` as JSON and insert or overwrite `key`.
    pub fn set_typed<T: Serialize>(&self, key: impl Into<String>, value: &T) -> Result<()> {
        let json_val = serde_json::to_value(value)?;
        self.entries.write().insert(key.into(), json_val);
        Ok(())
    }

    /// Remove `key` from the store, returning its previous value if present.
    pub fn remove(&self, key: &str) -> Option<Value> {
        self.entries.write().remove(key)
    }

    /// Remove all entries from the store.
    pub fn clear(&self) {
        self.entries.write().clear();
    }

    /// Return all keys in sorted lexicographical order.
    #[must_use]
    pub fn keys(&self) -> Vec<String> {
        self.entries.read().keys().cloned().collect()
    }

    /// Return a cloned snapshot of all key-value pairs.
    #[must_use]
    pub fn all(&self) -> BTreeMap<String, Value> {
        self.entries.read().clone()
    }

    /// Returns `true` if `key` exists in the store.
    #[must_use]
    pub fn contains_key(&self, key: &str) -> bool {
        self.entries.read().contains_key(key)
    }

    /// Number of key-value pairs currently in the store.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.read().len()
    }

    /// Returns `true` if the store contains no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.read().is_empty()
    }

    /// Encrypt and atomically save the KV store to disk (`0600` permissions on Unix).
    ///
    /// In ephemeral (incognito) mode, this is a no-op returning `Ok(())`.
    pub fn save(&self) -> Result<()> {
        let Some(backing) = &self.backing else {
            return Ok(());
        };
        let plaintext = {
            let guard = self.entries.read();
            Zeroizing::new(serde_json::to_vec(&*guard)?)
        };
        let blob = backing.cipher.encrypt(backing.aad.as_bytes(), &plaintext)?;
        write_file_restricted(&backing.path, &blob)
    }
}

impl std::fmt::Debug for EncryptedKvStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptedKvStore")
            .field("ephemeral", &self.is_ephemeral())
            .field("entry_count", &self.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::MasterKey;
    use crate::error::StorageError;
    use serde::{Deserialize, Serialize};
    use serde_json::json;
    use tempfile::tempdir;

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct Bookmark {
        title: String,
        url: String,
        tags: Vec<String>,
    }

    #[test]
    fn kv_crud_and_typed_helpers() {
        let store = EncryptedKvStore::ephemeral();
        assert!(store.is_ephemeral());
        assert!(store.is_empty());

        assert_eq!(store.set("theme", json!("obsidian-dark")), None);
        assert_eq!(store.set("zoom", json!(1.25)), None);
        assert_eq!(
            store.set("theme", json!("midnight")),
            Some(json!("obsidian-dark"))
        );

        assert_eq!(store.len(), 2);
        assert!(store.contains_key("theme"));
        assert_eq!(store.get("theme"), Some(json!("midnight")));
        assert_eq!(store.keys(), vec!["theme".to_string(), "zoom".to_string()]);
        assert_eq!(store.all().len(), 2);

        let bm = Bookmark {
            title: "Servo".into(),
            url: "https://servo.org".into(),
            tags: vec!["browser".into(), "rust".into()],
        };
        store.set_typed("bm:1", &bm).unwrap();
        assert_eq!(store.get_typed::<Bookmark>("bm:1").unwrap(), Some(bm));
        assert_eq!(store.get_typed::<Bookmark>("missing").unwrap(), None);

        assert_eq!(store.remove("zoom"), Some(json!(1.25)));
        assert_eq!(store.remove("zoom"), None);
        assert_eq!(store.len(), 2);

        // Save is a safe no-op in ephemeral mode
        store.save().unwrap();

        store.clear();
        assert!(store.is_empty());
    }

    #[test]
    fn kv_encrypted_disk_persistence_and_security() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("settings.aenc");
        let master = MasterKey::generate();
        let subkey = master.derive_subkey("astralis.kv.settings.v1");

        let store = EncryptedKvStore::load_or_create(&path, subkey.clone()).unwrap();
        assert!(!store.is_ephemeral());
        store.set("secret_api_token", json!("tok_super_secret_987654"));
        store.set("homepage", json!("https://astralis.invalid/start"));
        store.set("history_enabled", json!(true));
        store.save().unwrap();

        // Raw file must NOT contain any plaintext keys or values
        let raw = fs::read(&path).unwrap();
        let raw_str = String::from_utf8_lossy(&raw);
        assert!(!raw_str.contains("secret_api_token"));
        assert!(!raw_str.contains("tok_super_secret_987654"));
        assert!(!raw_str.contains("astralis.invalid"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Reload with same key recovers all data
        let reloaded = EncryptedKvStore::load_or_create(&path, subkey.clone()).unwrap();
        assert_eq!(
            reloaded.get("secret_api_token"),
            Some(json!("tok_super_secret_987654"))
        );
        assert_eq!(
            reloaded.get("homepage"),
            Some(json!("https://astralis.invalid/start"))
        );
        assert_eq!(reloaded.get("history_enabled"), Some(json!(true)));
        assert_eq!(reloaded.len(), 3);

        // Wrong key fails
        let wrong_key = master.derive_subkey("astralis.kv.wrong.v1");
        assert!(matches!(
            EncryptedKvStore::load_or_create(&path, wrong_key),
            Err(StorageError::Crypto(_))
        ));

        // Wrong AAD context fails
        assert!(matches!(
            EncryptedKvStore::load_or_create_with_context(&path, subkey.clone(), "different.aad"),
            Err(StorageError::Crypto(_))
        ));

        // Tampered file fails
        let mut tampered = raw;
        let mid = tampered.len() / 2;
        tampered[mid] ^= 0x55;
        fs::write(&path, &tampered).unwrap();
        assert!(matches!(
            EncryptedKvStore::load_or_create(&path, subkey),
            Err(StorageError::Crypto(_))
        ));
    }
}
