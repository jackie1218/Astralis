//! `astralis-vault` — Encrypted password & WebAuthn/FIDO2 passkey vault,
//! OS system keyring integration, and browser password importer for Astralis.
//!
//! # Architecture
//! - [`mod@format`]: Open `.avault` v1 encrypted JSON envelope specification
//!   (`Argon2id` + `XChaCha20-Poly1305` with canonical header-binding AAD) and core data models.
//! - [`vault`]: High-level [`Vault`] manager with password/passkey CRUD,
//!   origin & registrable-domain matching, CSPRNG password generation, and canonical JSON I/O.
//! - [`passkey`]: Real WebAuthn / FIDO2 software authenticator supporting ES256 (P-256 ECDSA)
//!   and Ed25519 credentials, COSE/CBOR attestation objects, origin validation, assertion signing,
//!   and cryptographic signature verification.
//! - [`keyring_backend`]: Native OS keyring integration (Linux Secret Service, Windows Credential
//!   Manager, macOS Keychain), encrypted file & in-memory fallbacks, [`AutoKeyring`], and
//!   [`VaultKeyringHelper`].
//! - [`importer`]: Browser password importer supporting Chrome/Edge/Brave/Opera/Vivaldi CSV,
//!   Firefox CSV & `logins.json`, Safari CSV, Bitwarden JSON & CSV, Chromium SQLite (`Login Data`
//!   including Linux `v10`/`v11` AES-128-CBC decryption), and Astralis canonical JSON.

pub mod error;
pub mod firefox_nss;
pub mod format;
pub mod importer;
pub mod keyring_backend;
pub mod passkey;
pub mod vault;

pub use error::{Result, VaultError};
pub use firefox_nss::FirefoxKeyStore;
pub use format::{
    AVAULT_MAGIC, AVAULT_VERSION, CIPHER_XCHACHA20POLY1305, KDF_ALGORITHM_ARGON2ID, KdfParams,
    PasskeyAlgorithm, PasskeyEntry, PasswordEntry, VAULT_SCHEMA_VERSION, VaultEnvelope,
    VaultKdfHeader, VaultPayload, compute_canonical_aad, derive_key_argon2id, now_rfc3339,
    open_envelope, seal_payload, write_file_restricted,
};
pub use importer::{
    ChromiumBrowserBrand, ImportConflictPolicy, ImportFormat, ImportOptions, ImportReport,
    decrypt_chromium_password, detect_format, encrypt_chromium_v10_linux,
    encrypt_chromium_v10_windows_aes_gcm, encrypt_chromium_v11_linux,
    encrypt_chromium_v11_windows_aes_gcm, extract_chromium_local_state_dpapi_blob, import_bytes,
    import_chromium_sqlite_path, import_file, local_state_has_app_bound_key,
    resolve_chromium_import_options,
};
pub use keyring_backend::{
    ASTRALIS_KEYRING_SERVICE, AutoKeyring, EncryptedFileKeyring, MemoryKeyring, OsKeyring,
    SystemKeyring, VAULT_MASTER_KEY_ACCOUNT_PREFIX, VaultKeyringHelper,
};
pub use passkey::{
    ASTRALIS_AAGUID, AUTH_DATA_FLAG_AT, AUTH_DATA_FLAG_BE, AUTH_DATA_FLAG_BS, AUTH_DATA_FLAG_UP,
    AUTH_DATA_FLAG_UV, AssertPasskeyRequest, AssertPasskeyResponse, CreatePasskeyRequest,
    CreatePasskeyResponse, astralis_aaguid_string, create_credential, get_assertion,
    validate_origin_for_rp_id, verify_assertion,
};
pub use vault::{
    PasswordGenOptions, Vault, generate_password, normalize_origin, registrable_domain,
};
