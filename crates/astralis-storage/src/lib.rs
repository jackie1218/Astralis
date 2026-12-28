//! Encrypted local storage primitives for the Astralis browser.
//!
//! All persistent browser data — HTTP cache, temporary files, cookies, and key-value stores —
//! is authenticated and encrypted at rest using `XChaCha20Poly1305` with domain-separated
//! `BLAKE3` subkeys derived from a profile [`MasterKey`]. Every store also supports an ephemeral
//! in-memory mode for incognito/private browsing sessions.

pub mod cache;
pub mod cookies;
pub mod crypto;
pub mod error;
pub mod kv;
pub mod temp;

pub use cache::{CacheEntryMeta, CacheStats, EncryptedCacheStore};
pub use cookies::{EncryptedCookieStore, SameSitePolicy, StoredCookie};
pub use crypto::{
    AEAD_FORMAT_VERSION, AEAD_MIN_BLOB_LEN, AeadCipher, Argon2Params, KEY_LEN, MasterKey,
    NONCE_LEN, SALT_LEN, SubKey, TAG_LEN, generate_salt, random_bytes, secure_delete_file,
    write_file_restricted,
};
pub use error::{Result, StorageError};
pub use kv::EncryptedKvStore;
pub use temp::{EncryptedTempFile, EncryptedTempStore, TEMP_CHUNK_SIZE};
