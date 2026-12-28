//! AEAD-encrypted HTTP cache with LRU eviction, TTL enforcement, and opaque hashed filenames.
//!
//! - Disk-backed mode stores each entry in an opaque `<keyed-blake3-hex>.acache` file with
//!   `0600` permissions on Unix and atomic temp-file + rename writes, plus an encrypted
//!   `index.aenc` file tracking LRU order and sizes.
//! - Ephemeral mode (for private/incognito browsing) keeps all encrypted blobs strictly in memory
//!   under a fresh random key with zero disk writes.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use url::Url;
use zeroize::Zeroizing;

use crate::crypto::{AeadCipher, SubKey, ensure_dir_restricted, write_file_restricted};
use crate::error::{Result, StorageError};

const INDEX_FILENAME: &str = "index.aenc";
const ENTRY_EXTENSION: &str = "acache";
const INDEX_AAD: &[u8] = b"astralis.cache.index.v1";
const FILENAME_KEY_CONTEXT: &str = "astralis.cache.filename.v1";
const ENTRY_KEY_CONTEXT: &str = "astralis.cache.entry.v1";
const INDEX_KEY_CONTEXT: &str = "astralis.cache.index.v1";
const ENTRY_AAD_PREFIX: &[u8] = b"astralis.cache.entry.v1:";

/// Metadata associated with a cached HTTP response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheEntryMeta {
    /// Original request URL string.
    pub url: String,
    /// HTTP status code (e.g. `200`).
    pub status: u16,
    /// Optional `Content-Type` header value.
    pub content_type: Option<String>,
    /// Cached response headers.
    pub headers: Vec<(String, String)>,
    /// Optional `ETag` validator.
    pub etag: Option<String>,
    /// Optional `Last-Modified` validator.
    pub last_modified: Option<String>,
    /// Unix timestamp (seconds since epoch) when the entry was cached.
    pub cached_at_unix: i64,
    /// Optional TTL in seconds (e.g. from `Cache-Control: max-age=...`).
    pub max_age_secs: Option<u64>,
    /// Unencrypted response body length in bytes.
    pub body_len: usize,
}

impl CacheEntryMeta {
    /// Returns `true` if this entry has a `max_age_secs` TTL that has elapsed at `now_unix`.
    #[must_use]
    pub fn is_expired(&self, now_unix: i64) -> bool {
        is_ttl_expired(self.cached_at_unix, self.max_age_secs, now_unix)
    }
}

/// Snapshot of HTTP cache metrics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheStats {
    /// Number of entries currently stored in the cache.
    pub entry_count: usize,
    /// Total size of all encrypted cache entry blobs in bytes.
    pub total_encrypted_bytes: u64,
    /// Cumulative number of cache hits.
    pub hits: u64,
    /// Cumulative number of cache misses (including expired entries).
    pub misses: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct IndexEntry {
    encrypted_size: u64,
    last_access: u64,
    cached_at_unix: i64,
    max_age_secs: Option<u64>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct PersistedIndex {
    access_counter: u64,
    entries: HashMap<String, IndexEntry>,
}

enum CacheBackend {
    Disk { dir: PathBuf },
    Ephemeral { blobs: HashMap<String, Vec<u8>> },
}

struct CacheState {
    backend: CacheBackend,
    index: PersistedIndex,
    total_encrypted_bytes: u64,
    hits: u64,
    misses: u64,
}

/// Thread-safe, AEAD-encrypted HTTP cache with LRU eviction and TTL enforcement.
pub struct EncryptedCacheStore {
    max_bytes: u64,
    filename_key: SubKey,
    entry_cipher: AeadCipher,
    index_cipher: AeadCipher,
    state: Mutex<CacheState>,
}

impl EncryptedCacheStore {
    /// Open or create a disk-backed encrypted HTTP cache in `dir`.
    ///
    /// Existing entries are reloaded from the encrypted index, missing or orphaned files are
    /// reconciled, and `max_bytes` LRU eviction is enforced immediately.
    pub fn open(dir: impl AsRef<Path>, subkey: SubKey, max_bytes: u64) -> Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        ensure_dir_restricted(&dir)?;

        let filename_key = subkey.derive_subkey(FILENAME_KEY_CONTEXT);
        let entry_cipher = subkey.derive_subkey(ENTRY_KEY_CONTEXT).cipher();
        let index_cipher = subkey.derive_subkey(INDEX_KEY_CONTEXT).cipher();

        let index_path = dir.join(INDEX_FILENAME);
        let mut index = if index_path.exists() {
            let encrypted_index = fs::read(&index_path)?;
            let plaintext = index_cipher.decrypt(INDEX_AAD, &encrypted_index)?;
            serde_json::from_slice::<PersistedIndex>(&plaintext)?
        } else {
            PersistedIndex::default()
        };

        // Reconcile index against actual files on disk: drop missing entries and update sizes.
        let mut dirty = false;
        let mut total_encrypted_bytes = 0u64;
        let existing_keys: Vec<String> = index.entries.keys().cloned().collect();
        for key_hex in existing_keys {
            let entry_path = entry_path_for(&dir, &key_hex);
            match fs::metadata(&entry_path) {
                Ok(meta) if meta.is_file() => {
                    let disk_len = meta.len();
                    if let Some(entry) = index.entries.get_mut(&key_hex) {
                        if entry.encrypted_size != disk_len {
                            entry.encrypted_size = disk_len;
                            dirty = true;
                        }
                        total_encrypted_bytes = total_encrypted_bytes.saturating_add(disk_len);
                    }
                }
                _ => {
                    index.entries.remove(&key_hex);
                    dirty = true;
                }
            }
        }

        // Remove orphaned `.acache` files not tracked in the authenticated index.
        if let Ok(read_dir) = fs::read_dir(&dir) {
            for entry in read_dir.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) == Some(ENTRY_EXTENSION) {
                    let stem = path
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or_default();
                    if !index.entries.contains_key(stem) {
                        let _ = fs::remove_file(&path);
                    }
                }
            }
        }

        let mut state = CacheState {
            backend: CacheBackend::Disk { dir },
            index,
            total_encrypted_bytes,
            hits: 0,
            misses: 0,
        };

        if evict_to_budget(&mut state, max_bytes, None)? {
            dirty = true;
        }
        if dirty {
            persist_index(&state, &index_cipher)?;
        }

        Ok(Self {
            max_bytes,
            filename_key,
            entry_cipher,
            index_cipher,
            state: Mutex::new(state),
        })
    }

    /// Alias for [`EncryptedCacheStore::open`].
    pub fn load_or_create(dir: impl AsRef<Path>, subkey: SubKey, max_bytes: u64) -> Result<Self> {
        Self::open(dir, subkey, max_bytes)
    }

    /// Create an ephemeral, in-memory AEAD-encrypted HTTP cache for incognito/private sessions.
    #[must_use]
    pub fn ephemeral(max_bytes: u64) -> Self {
        let subkey = SubKey::generate();
        let filename_key = subkey.derive_subkey(FILENAME_KEY_CONTEXT);
        let entry_cipher = subkey.derive_subkey(ENTRY_KEY_CONTEXT).cipher();
        let index_cipher = subkey.derive_subkey(INDEX_KEY_CONTEXT).cipher();

        Self {
            max_bytes,
            filename_key,
            entry_cipher,
            index_cipher,
            state: Mutex::new(CacheState {
                backend: CacheBackend::Ephemeral {
                    blobs: HashMap::new(),
                },
                index: PersistedIndex::default(),
                total_encrypted_bytes: 0,
                hits: 0,
                misses: 0,
            }),
        }
    }

    /// Returns the configured maximum encrypted cache size in bytes.
    #[must_use]
    pub const fn max_bytes(&self) -> u64 {
        self.max_bytes
    }

    /// Returns `true` if this cache store is in-memory ephemeral (incognito) mode.
    #[must_use]
    pub fn is_ephemeral(&self) -> bool {
        matches!(self.state.lock().backend, CacheBackend::Ephemeral { .. })
    }

    /// Returns the opaque hashed filename used on disk for `url` (contains no plaintext URL).
    #[must_use]
    pub fn entry_filename(&self, url: &Url) -> String {
        format!("{}.{ENTRY_EXTENSION}", self.url_key_hex(url))
    }

    /// Encrypt and insert (or replace) a cache entry for `url`, evicting LRU entries if needed.
    pub fn put(&self, url: &Url, mut meta: CacheEntryMeta, body: &[u8]) -> Result<()> {
        meta.body_len = body.len();
        let key_hex = self.url_key_hex(url);
        let aad = entry_aad(&key_hex);
        let payload = encode_entry_payload(url.as_str(), &meta, body)?;
        let blob = self.entry_cipher.encrypt(&aad, &payload)?;
        let encrypted_size = blob.len() as u64;

        let mut state = self.state.lock();

        // If the single encrypted entry exceeds the entire cache budget, drop any stale entry for
        // this URL and skip caching so `total_encrypted_bytes <= max_bytes` always holds.
        if encrypted_size > self.max_bytes {
            if remove_entry_locked(&mut state, &key_hex)? {
                persist_index(&state, &self.index_cipher)?;
            }
            return Ok(());
        }

        // Write blob first (atomically on disk) before mutating the index.
        match &mut state.backend {
            CacheBackend::Disk { dir } => {
                let path = entry_path_for(dir, &key_hex);
                write_file_restricted(&path, &blob)?;
            }
            CacheBackend::Ephemeral { blobs } => {
                blobs.insert(key_hex.clone(), blob);
            }
        }

        if let Some(prev) = state.index.entries.remove(&key_hex) {
            state.total_encrypted_bytes = state
                .total_encrypted_bytes
                .saturating_sub(prev.encrypted_size);
        }

        state.index.access_counter = state.index.access_counter.saturating_add(1);
        let access_seq = state.index.access_counter;
        state.index.entries.insert(
            key_hex.clone(),
            IndexEntry {
                encrypted_size,
                last_access: access_seq,
                cached_at_unix: meta.cached_at_unix,
                max_age_secs: meta.max_age_secs,
            },
        );
        state.total_encrypted_bytes = state.total_encrypted_bytes.saturating_add(encrypted_size);

        evict_to_budget(&mut state, self.max_bytes, Some(&key_hex))?;
        persist_index(&state, &self.index_cipher)?;
        Ok(())
    }

    /// Retrieve and decrypt the cached entry for `url` using the current UTC wall clock for TTL.
    pub fn get(&self, url: &Url) -> Result<Option<(CacheEntryMeta, Vec<u8>)>> {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        self.get_at(url, now)
    }

    /// Retrieve and decrypt the cached entry for `url`, evaluating TTL expiration at `now_unix`.
    pub fn get_at(&self, url: &Url, now_unix: i64) -> Result<Option<(CacheEntryMeta, Vec<u8>)>> {
        let key_hex = self.url_key_hex(url);
        let aad = entry_aad(&key_hex);

        let mut state = self.state.lock();
        let Some(index_entry) = state.index.entries.get(&key_hex).cloned() else {
            state.misses = state.misses.saturating_add(1);
            return Ok(None);
        };

        if is_ttl_expired(
            index_entry.cached_at_unix,
            index_entry.max_age_secs,
            now_unix,
        ) {
            let _ = remove_entry_locked(&mut state, &key_hex)?;
            persist_index(&state, &self.index_cipher)?;
            state.misses = state.misses.saturating_add(1);
            return Ok(None);
        }

        let blob = match &state.backend {
            CacheBackend::Disk { dir } => {
                let path = entry_path_for(dir, &key_hex);
                match fs::read(&path) {
                    Ok(bytes) => bytes,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        let _ = remove_entry_locked(&mut state, &key_hex)?;
                        persist_index(&state, &self.index_cipher)?;
                        state.misses = state.misses.saturating_add(1);
                        return Ok(None);
                    }
                    Err(e) => return Err(StorageError::Io(e)),
                }
            }
            CacheBackend::Ephemeral { blobs } => match blobs.get(&key_hex) {
                Some(bytes) => bytes.clone(),
                None => {
                    let _ = remove_entry_locked(&mut state, &key_hex)?;
                    state.misses = state.misses.saturating_add(1);
                    return Ok(None);
                }
            },
        };

        let plaintext = self.entry_cipher.decrypt(&aad, &blob)?;
        let (canonical_url, meta, body) = decode_entry_payload(&plaintext)?;

        if canonical_url != url.as_str() {
            return Err(StorageError::InvalidFormat(
                "cache entry URL mismatch against request URL".to_string(),
            ));
        }

        if meta.is_expired(now_unix) {
            let _ = remove_entry_locked(&mut state, &key_hex)?;
            persist_index(&state, &self.index_cipher)?;
            state.misses = state.misses.saturating_add(1);
            return Ok(None);
        }

        state.index.access_counter = state.index.access_counter.saturating_add(1);
        let access_seq = state.index.access_counter;
        if let Some(entry) = state.index.entries.get_mut(&key_hex) {
            entry.last_access = access_seq;
        }
        state.hits = state.hits.saturating_add(1);
        persist_index(&state, &self.index_cipher)?;

        Ok(Some((meta, body)))
    }

    /// Remove the cached entry for `url`, if present. Returns `true` if an entry was removed.
    pub fn remove(&self, url: &Url) -> Result<bool> {
        let key_hex = self.url_key_hex(url);
        let mut state = self.state.lock();
        let removed = remove_entry_locked(&mut state, &key_hex)?;
        if removed {
            persist_index(&state, &self.index_cipher)?;
        }
        Ok(removed)
    }

    /// Remove all cached entries from disk (or memory) and reset the index.
    pub fn clear(&self) -> Result<()> {
        let mut state = self.state.lock();
        match &mut state.backend {
            CacheBackend::Disk { dir } => {
                if dir.exists() {
                    for entry in fs::read_dir(&*dir)? {
                        let path = entry?.path();
                        if path.extension().and_then(|e| e.to_str()) == Some(ENTRY_EXTENSION) {
                            match fs::remove_file(&path) {
                                Ok(()) => {}
                                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                                Err(e) => return Err(StorageError::Io(e)),
                            }
                        }
                    }
                }
            }
            CacheBackend::Ephemeral { blobs } => {
                blobs.clear();
            }
        }
        state.index.entries.clear();
        state.total_encrypted_bytes = 0;
        persist_index(&state, &self.index_cipher)?;
        Ok(())
    }

    /// Return a snapshot of current cache metrics.
    #[must_use]
    pub fn stats(&self) -> CacheStats {
        let state = self.state.lock();
        CacheStats {
            entry_count: state.index.entries.len(),
            total_encrypted_bytes: state.total_encrypted_bytes,
            hits: state.hits,
            misses: state.misses,
        }
    }

    fn url_key_hex(&self, url: &Url) -> String {
        let hash = blake3::keyed_hash(self.filename_key.as_bytes(), url.as_str().as_bytes());
        hex::encode(hash.as_bytes())
    }
}

fn is_ttl_expired(cached_at_unix: i64, max_age_secs: Option<u64>, now_unix: i64) -> bool {
    let Some(max_age) = max_age_secs else {
        return false;
    };
    let delta = i64::try_from(max_age).unwrap_or(i64::MAX);
    now_unix >= cached_at_unix.saturating_add(delta)
}

fn entry_path_for(dir: &Path, key_hex: &str) -> PathBuf {
    dir.join(format!("{key_hex}.{ENTRY_EXTENSION}"))
}

fn entry_aad(key_hex: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(ENTRY_AAD_PREFIX.len() + key_hex.len());
    aad.extend_from_slice(ENTRY_AAD_PREFIX);
    aad.extend_from_slice(key_hex.as_bytes());
    aad
}

fn encode_entry_payload(
    canonical_url: &str,
    meta: &CacheEntryMeta,
    body: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let url_bytes = canonical_url.as_bytes();
    let meta_json = serde_json::to_vec(meta)?;
    let url_len = u32::try_from(url_bytes.len())
        .map_err(|_| StorageError::InvalidInput("URL too long to cache".to_string()))?;
    let meta_len = u32::try_from(meta_json.len())
        .map_err(|_| StorageError::InvalidInput("cache metadata too large".to_string()))?;

    let mut payload =
        Zeroizing::new(Vec::with_capacity(8 + url_bytes.len() + meta_json.len() + body.len()));
    payload.extend_from_slice(&url_len.to_le_bytes());
    payload.extend_from_slice(url_bytes);
    payload.extend_from_slice(&meta_len.to_le_bytes());
    payload.extend_from_slice(&meta_json);
    payload.extend_from_slice(body);
    Ok(payload)
}

fn decode_entry_payload(payload: &[u8]) -> Result<(String, CacheEntryMeta, Vec<u8>)> {
    if payload.len() < 4 {
        return Err(StorageError::InvalidFormat(
            "cache payload truncated before URL length".to_string(),
        ));
    }
    let url_len = u32::from_le_bytes(payload[0..4].try_into().unwrap()) as usize;
    let url_end = 4usize
        .checked_add(url_len)
        .filter(|&end| end <= payload.len())
        .ok_or_else(|| StorageError::InvalidFormat("cache payload URL truncated".to_string()))?;
    let canonical_url = std::str::from_utf8(&payload[4..url_end])
        .map_err(|e| StorageError::InvalidFormat(format!("invalid UTF-8 URL in cache: {e}")))?
        .to_string();

    let meta_len_end = url_end
        .checked_add(4)
        .filter(|&end| end <= payload.len())
        .ok_or_else(|| {
            StorageError::InvalidFormat("cache payload truncated before metadata length".to_string())
        })?;
    let meta_len = u32::from_le_bytes(payload[url_end..meta_len_end].try_into().unwrap()) as usize;
    let meta_end = meta_len_end
        .checked_add(meta_len)
        .filter(|&end| end <= payload.len())
        .ok_or_else(|| {
            StorageError::InvalidFormat("cache payload metadata truncated".to_string())
        })?;

    let meta: CacheEntryMeta = serde_json::from_slice(&payload[meta_len_end..meta_end])?;
    let body = payload[meta_end..].to_vec();
    if meta.body_len != body.len() {
        return Err(StorageError::InvalidFormat(format!(
            "cache body length mismatch: metadata says {}, got {}",
            meta.body_len,
            body.len()
        )));
    }
    Ok((canonical_url, meta, body))
}

fn remove_entry_locked(state: &mut CacheState, key_hex: &str) -> Result<bool> {
    let Some(removed) = state.index.entries.remove(key_hex) else {
        return Ok(false);
    };
    state.total_encrypted_bytes = state
        .total_encrypted_bytes
        .saturating_sub(removed.encrypted_size);

    match &mut state.backend {
        CacheBackend::Disk { dir } => {
            let path = entry_path_for(dir, key_hex);
            match fs::remove_file(&path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(StorageError::Io(e)),
            }
        }
        CacheBackend::Ephemeral { blobs } => {
            blobs.remove(key_hex);
        }
    }
    Ok(true)
}

fn evict_to_budget(
    state: &mut CacheState,
    max_bytes: u64,
    protect_key: Option<&str>,
) -> Result<bool> {
    let mut evicted_any = false;
    while state.total_encrypted_bytes > max_bytes {
        let victim = state
            .index
            .entries
            .iter()
            .filter(|(k, _)| protect_key.is_none_or(|p| k.as_str() != p))
            .min_by_key(|(k, v)| (v.last_access, k.as_str()))
            .map(|(k, _)| k.clone());

        let Some(victim_key) = victim else {
            break;
        };
        remove_entry_locked(state, &victim_key)?;
        evicted_any = true;
    }
    Ok(evicted_any)
}

fn persist_index(state: &CacheState, index_cipher: &AeadCipher) -> Result<()> {
    let CacheBackend::Disk { dir } = &state.backend else {
        return Ok(());
    };
    let json = Zeroizing::new(serde_json::to_vec(&state.index)?);
    let encrypted = index_cipher.encrypt(INDEX_AAD, &json)?;
    write_file_restricted(dir.join(INDEX_FILENAME), &encrypted)
}

impl std::fmt::Debug for EncryptedCacheStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let stats = self.stats();
        f.debug_struct("EncryptedCacheStore")
            .field("max_bytes", &self.max_bytes)
            .field("ephemeral", &self.is_ephemeral())
            .field("stats", &stats)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::MasterKey;
    use tempfile::tempdir;

    fn sample_meta(url: &Url, cached_at_unix: i64, max_age_secs: Option<u64>, body_len: usize) -> CacheEntryMeta {
        CacheEntryMeta {
            url: url.to_string(),
            status: 200,
            content_type: Some("text/html; charset=utf-8".to_string()),
            headers: vec![
                ("cache-control".to_string(), "public, max-age=3600".to_string()),
                ("x-secret-header".to_string(), "classified-header-val".to_string()),
            ],
            etag: Some("\"v1-etag-xyz\"".to_string()),
            last_modified: Some("Mon, 28 Dec 2026 00:00:00 GMT".to_string()),
            cached_at_unix,
            max_age_secs,
            body_len,
        }
    }

    #[test]
    fn cache_disk_roundtrip_opaque_filenames_and_no_plaintext() {
        let dir = tempdir().unwrap();
        let master = MasterKey::generate();
        let subkey = master.derive_subkey("astralis.storage.cache.v1");
        let cache = EncryptedCacheStore::open(dir.path(), subkey, 1024 * 1024).unwrap();

        let url = Url::parse("https://private.example.org/users/alice/secret-report?token=xyz999").unwrap();
        let body = b"<html><body>TOP_SECRET_REPORT_BODY_12345</body></html>";
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let meta = sample_meta(&url, now, Some(3600), body.len());

        cache.put(&url, meta.clone(), body).unwrap();

        // Check filenames contain no URL fragments and files contain no plaintext
        let mut saw_acache = false;
        for entry in fs::read_dir(dir.path()).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy();
            assert!(!name.contains("example"));
            assert!(!name.contains("alice"));
            assert!(!name.contains("secret"));
            assert!(!name.contains("token"));

            let raw = fs::read(&path).unwrap();
            let raw_lossy = String::from_utf8_lossy(&raw);
            assert!(!raw_lossy.contains("TOP_SECRET_REPORT_BODY_12345"));
            assert!(!raw_lossy.contains("private.example.org"));
            assert!(!raw_lossy.contains("classified-header-val"));
            assert!(!raw_lossy.contains("xyz999"));

            if path.extension().and_then(|e| e.to_str()) == Some("acache") {
                saw_acache = true;
            }

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600);
            }
        }
        assert!(saw_acache);

        let (got_meta, got_body) = cache.get(&url).unwrap().expect("expected cache hit");
        assert_eq!(got_meta, meta);
        assert_eq!(got_body, body);

        let stats = cache.stats();
        assert_eq!(stats.entry_count, 1);
        assert!(stats.total_encrypted_bytes > body.len() as u64);
        assert_eq!(stats.hits, 1);
        assert_eq!(stats.misses, 0);

        // Missing URL increments misses
        let missing = Url::parse("https://private.example.org/missing").unwrap();
        assert!(cache.get(&missing).unwrap().is_none());
        assert_eq!(cache.stats().misses, 1);
    }

    #[test]
    fn cache_lru_eviction_and_oversized_entry_budget() {
        let dir = tempdir().unwrap();
        let subkey = MasterKey::generate().derive_subkey("astralis.cache.lru.v1");

        let u1 = Url::parse("https://cdn.example.com/asset1.bin").unwrap();
        let u2 = Url::parse("https://cdn.example.com/asset2.bin").unwrap();
        let u3 = Url::parse("https://cdn.example.com/asset3.bin").unwrap();
        let now = OffsetDateTime::now_utc().unix_timestamp();

        let body = vec![0x33u8; 512];
        // Measure one encrypted entry size cleanly by creating a probe store first
        let probe = EncryptedCacheStore::ephemeral(1024 * 1024);
        probe.put(&u1, sample_meta(&u1, now, None, body.len()), &body).unwrap();
        let one_size = probe.stats().total_encrypted_bytes;

        // Budget allows exactly 2 entries (plus small slack for metadata length variance)
        let budget = one_size * 2 + 128;
        let cache = EncryptedCacheStore::open(dir.path(), subkey, budget).unwrap();

        cache.put(&u1, sample_meta(&u1, now, None, body.len()), &body).unwrap();
        cache.put(&u2, sample_meta(&u2, now, None, body.len()), &body).unwrap();
        assert_eq!(cache.stats().entry_count, 2);

        // Touch u1 so u2 becomes the least-recently-used entry
        assert!(cache.get(&u1).unwrap().is_some());

        // Insert u3 -> must evict u2, keeping u1 and u3
        cache.put(&u3, sample_meta(&u3, now, None, body.len()), &body).unwrap();
        assert_eq!(cache.stats().entry_count, 2);
        assert!(cache.stats().total_encrypted_bytes <= budget);
        assert!(cache.get(&u2).unwrap().is_none(), "u2 should have been LRU-evicted");
        assert!(cache.get(&u1).unwrap().is_some(), "u1 should survive LRU eviction");
        assert!(cache.get(&u3).unwrap().is_some(), "u3 should be cached");

        // Oversized entry exceeding max_bytes is skipped without exceeding budget, and removes stale u1
        let huge = vec![0x99u8; (budget as usize) + 512];
        cache.put(&u1, sample_meta(&u1, now, None, huge.len()), &huge).unwrap();
        assert!(cache.get(&u1).unwrap().is_none());
        assert!(cache.stats().total_encrypted_bytes <= budget);
    }

    #[test]
    fn cache_ttl_expiration() {
        let dir = tempdir().unwrap();
        let subkey = MasterKey::generate().derive_subkey("astralis.cache.ttl.v1");
        let cache = EncryptedCacheStore::open(dir.path(), subkey, 1024 * 1024).unwrap();

        let url = Url::parse("https://api.example.com/data.json").unwrap();
        let body = br#"{"ok":true}"#;
        let t0 = 1_700_000_000i64;
        cache
            .put(&url, sample_meta(&url, t0, Some(60), body.len()), body)
            .unwrap();

        // Still fresh at t0 + 59
        assert!(cache.get_at(&url, t0 + 59).unwrap().is_some());
        assert_eq!(cache.stats().hits, 1);

        // Expired at t0 + 60 -> evicted and counted as miss
        assert!(cache.get_at(&url, t0 + 60).unwrap().is_none());
        assert_eq!(cache.stats().entry_count, 0);
        assert_eq!(cache.stats().total_encrypted_bytes, 0);
        assert_eq!(cache.stats().misses, 1);
    }

    #[test]
    fn cache_reload_persistence_and_tamper_detection() {
        let dir = tempdir().unwrap();
        let master = MasterKey::generate();
        let subkey = master.derive_subkey("astralis.cache.persist.v1");

        let u1 = Url::parse("https://site.example/page1").unwrap();
        let u2 = Url::parse("https://site.example/page2").unwrap();
        let now = OffsetDateTime::now_utc().unix_timestamp();

        let f1_name: String;
        let f2_name: String;
        {
            let cache = EncryptedCacheStore::open(dir.path(), subkey.clone(), 1024 * 1024).unwrap();
            cache.put(&u1, sample_meta(&u1, now, Some(600), 5), b"body1").unwrap();
            cache.put(&u2, sample_meta(&u2, now, Some(600), 5), b"body2").unwrap();
            f1_name = cache.entry_filename(&u1);
            f2_name = cache.entry_filename(&u2);
        }

        // Reload with same key
        let reloaded = EncryptedCacheStore::open(dir.path(), subkey.clone(), 1024 * 1024).unwrap();
        assert_eq!(reloaded.stats().entry_count, 2);
        assert_eq!(reloaded.get(&u1).unwrap().unwrap().1, b"body1");
        assert_eq!(reloaded.get(&u2).unwrap().unwrap().1, b"body2");

        // Wrong key cannot open encrypted index
        let wrong_key = master.derive_subkey("astralis.cache.wrong.v1");
        assert!(matches!(
            EncryptedCacheStore::open(dir.path(), wrong_key, 1024 * 1024),
            Err(StorageError::Crypto(_))
        ));

        // Swapping entry files on disk is caught by per-entry AAD
        let p1 = dir.path().join(&f1_name);
        let p2 = dir.path().join(&f2_name);
        let bytes2 = fs::read(&p2).unwrap();
        fs::write(&p1, &bytes2).unwrap();
        assert!(matches!(reloaded.get(&u1), Err(StorageError::Crypto(_))));

        // Remove and clear work cleanly
        assert!(reloaded.remove(&u1).unwrap());
        assert!(!reloaded.remove(&u1).unwrap());
        assert_eq!(reloaded.stats().entry_count, 1);

        reloaded.clear().unwrap();
        assert_eq!(reloaded.stats().entry_count, 0);
        assert_eq!(reloaded.stats().total_encrypted_bytes, 0);
    }

    #[test]
    fn cache_ephemeral_incognito_mode() {
        let cache = EncryptedCacheStore::ephemeral(64 * 1024);
        assert!(cache.is_ephemeral());

        let url = Url::parse("https://incognito.example/secret").unwrap();
        let now = OffsetDateTime::now_utc().unix_timestamp();
        cache
            .put(&url, sample_meta(&url, now, Some(300), 9), b"ephemeral")
            .unwrap();

        let (meta, body) = cache.get(&url).unwrap().unwrap();
        assert_eq!(meta.status, 200);
        assert_eq!(body, b"ephemeral");

        cache.clear().unwrap();
        assert!(cache.get(&url).unwrap().is_none());
    }
}
