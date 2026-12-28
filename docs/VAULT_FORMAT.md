# Astralis Vault Format Specification (`.avault` v1)

This document specifies the open, auditable file format and cryptographic design used by `astralis-vault` to store passwords and WebAuthn/FIDO2 passkeys, integrate with OS system keyrings, and import credentials from other browsers and password managers.

## 1. Design Goals

- **Open & Human-Inspectable Envelope**: Every `.avault` file is a UTF-8 JSON document whose outer cryptographic metadata (`magic`, `version`, `kdf`, `cipher`, `nonce_b64`, `aad_b64`) is plainly inspectable without custom binary tooling.
- **Authenticated Encryption with Header Binding**: Ciphertext and all outer envelope parameters are cryptographically authenticated together via `XChaCha20-Poly1305` and canonical Additional Authenticated Data (AAD), preventing silent KDF downgrade or metadata tampering.
- **Memory-Hard Key Derivation**: Passphrases are stretched with RFC 9106 `Argon2id` (v0x13) and a fresh 128-bit random salt on every save.
- **Interoperable Standards**: Passkeys are stored using standard PKCS#8 (RFC 5958) and SubjectPublicKeyInfo / SPKI (RFC 5280) DER encodings, producing standards-compliant W3C WebAuthn / CTAP2 COSE & CBOR payloads.
- **Safe Disk Persistence**: Vault files are written atomically (temporary file in the target directory + `fsync` + atomic rename) with POSIX mode `0600` (owner read/write only) on Unix systems.

---

## 2. Outer Envelope Schema (`.avault` v1)

A `.avault` v1 file MUST be valid UTF-8 JSON conforming to the following object structure:

```json
{
  "magic": "AVAULT1",
  "version": 1,
  "kdf": {
    "algorithm": "argon2id",
    "memory_kib": 65536,
    "iterations": 3,
    "parallelism": 4,
    "salt_b64": "9b8J7x3N2kLmPqRsTuVwXy=="
  },
  "cipher": "xchacha20poly1305",
  "nonce_b64": "aBcDeFgHiJkLmNoPqRsTuVwXyZ012345",
  "aad_b64": "eyJtYWdpYyI6IkFWQVVMVDEiLCJ2ZXJzaW9uIjoxLCJrZGYiOnsiYWxnb3JpdGhtIjoiYXJnb24yaWQiLCJtZW1vcnlfa2liIjo2NTUzNiwiaXRlcmF0aW9ucyI6MywicGFyYWxsZWxpc20iOjQsInNhbHRfYjY0IjoiOWI4Sjd4M04ya0xtUHFSc1R1VndYeT09In0sImNpcGhlciI6InhjaGFjaGEyMHBvbHkxMzA1In0=",
  "ciphertext_b64": "<standard-base64(ciphertext || poly1305_tag_16B)>"
}
```

### Outer Envelope Fields

| Field | Type | Normative Value / Encoding | Description |
| :--- | :--- | :--- | :--- |
| `magic` | string | `"AVAULT1"` | File format identifier for `.avault` v1. |
| `version` | uint32 | `1` | Outer envelope format version. Readers MUST reject unknown versions. |
| `kdf` | object | See Section 3 | Key derivation parameters and random salt. |
| `cipher` | string | `"xchacha20poly1305"` | Authenticated encryption cipher identifier. |
| `nonce_b64` | string | Standard Base64 (RFC 4648) of 24 bytes | Freshly generated 192-bit random XChaCha20-Poly1305 nonce. |
| `aad_b64` | string | Standard Base64 (RFC 4648) of canonical AAD bytes | Encoded canonical AAD binding `magic`, `version`, `kdf`, and `cipher`. |
| `ciphertext_b64` | string | Standard Base64 (RFC 4648) of `N + 16` bytes | Encrypted UTF-8 JSON of `VaultPayload` with trailing 16-byte Poly1305 tag. |

> **Encoding convention**: All outer envelope binary fields (`salt_b64`, `nonce_b64`, `aad_b64`, `ciphertext_b64`) use **standard Base64 with `=` padding** (RFC 4648 Section 4).

---

## 3. Key Derivation (`Argon2id`)

The 32-byte (256-bit) encryption key $K$ is derived from the user's passphrase bytes (UTF-8) using **Argon2id version `0x13`** (RFC 9106):

| `kdf` Field | Type | Default (Production) | Constraints |
| :--- | :--- | :--- | :--- |
| `algorithm` | string | `"argon2id"` | Must equal `"argon2id"`. |
| `memory_kib` | uint32 | `65536` (64 MiB) | Must satisfy `memory_kib >= 8 * parallelism`. |
| `iterations` | uint32 | `3` | Must be `>= 1`. |
| `parallelism` | uint32 | `4` | Must satisfy `1 <= parallelism <= 16777215`. |
| `salt_b64` | string | 16 random bytes (Base64) | Must decode to exactly 16 bytes; MUST be freshly generated on every save. |

`astralis-vault` also provides `KdfParams::for_tests()` (`memory_kib = 1024`, `iterations = 1`, `parallelism = 1`) strictly for fast unit tests; production vaults MUST use `KdfParams::default()` or stronger parameters.

---

## 4. Canonical AAD Construction

To prevent tampering with envelope metadata (e.g., substituting weaker KDF parameters or downgrading version/cipher identifiers), the AEAD Additional Authenticated Data (`AAD`) MUST be computed as the compact UTF-8 JSON serialization (no extra whitespace, exact key order) of:

```json
{"magic":"AVAULT1","version":1,"kdf":{"algorithm":"argon2id","memory_kib":65536,"iterations":3,"parallelism":4,"salt_b64":"<salt_b64>"},"cipher":"xchacha20poly1305"}
```

### Verification Requirements on Open

1. Validate `magic == "AVAULT1"`, `version == 1`, `kdf.algorithm == "argon2id"`, and `cipher == "xchacha20poly1305"`.
2. Recompute `expected_aad` from the parsed envelope fields (`magic`, `version`, `kdf`, `cipher`).
3. Decode `aad_b64` and verify `decoded_aad == expected_aad`. If they differ, fail immediately with a decryption/authentication error.
4. Pass `expected_aad` as the AAD input to `XChaCha20-Poly1305` decryption.

Even if an attacker modifies a KDF parameter and rewrites `aad_b64` to match, the Poly1305 authentication tag check fails.

---

## 5. Cipher & Nonce Rules (`XChaCha20-Poly1305`)

- **Algorithm**: `XChaCha20-Poly1305` (`draft-irtf-cfrg-xchacha`) with 256-bit key $K$ and 192-bit (24-byte) nonce $N$.
- **Nonce Generation**: A brand-new 24-byte nonce MUST be drawn from an OS CSPRNG on every `save` / `seal` call (along with a new 16-byte KDF salt).
- **Ciphertext Layout**: `ciphertext || tag`, where `tag` is the 16-byte Poly1305 MAC appended at the end. Any ciphertext shorter than 16 bytes MUST be rejected.
- **Plaintext**: UTF-8 JSON encoding of `VaultPayload` (Section 6).
- **Memory Hygiene**: Derived keys and decrypted plaintext buffers are wrapped in `Zeroizing` and wiped from memory immediately after use; `Vault` zeroizes all in-memory passwords, TOTP secrets, notes, and passkey private keys on `Drop`.

---

## 6. Decrypted Payload Schema (`VaultPayload` v1)

Decrypting `ciphertext_b64` yields a UTF-8 JSON object:

```json
{
  "schema_version": 1,
  "created_at": "2026-12-28T01:15:00Z",
  "updated_at": "2026-12-28T01:20:00Z",
  "passwords": [
    {
      "id": "8c8c5b1e-41d1-4a76-8f8a-2f08d6c1e8b3",
      "title": "GitHub",
      "origin": "https://github.com",
      "url": "https://github.com/login",
      "username": "octocat",
      "password": "correct-horse-battery-staple",
      "totp_secret": "JBSWY3DPEHPK3PXP",
      "notes": "Work account",
      "tags": ["work", "git"],
      "created_at": "2026-12-28T01:15:00Z",
      "updated_at": "2026-12-28T01:15:00Z"
    }
  ],
  "passkeys": [
    {
      "id": "e1b37c91-0b8d-4f61-a4a0-91cb0c82112a",
      "rp_id": "github.com",
      "rp_name": "GitHub",
      "user_id_b64": "dXNlci0xMjM0",
      "user_name": "octocat",
      "user_display_name": "The Octocat",
      "credential_id_b64": "9vY2...base64url...",
      "algorithm": "ES256",
      "private_key_pkcs8_b64": "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg...",
      "public_key_spki_b64": "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE...",
      "sign_count": 3,
      "transports": ["internal", "hybrid"],
      "discoverable": true,
      "backup_eligible": true,
      "created_at": "2026-12-28T01:16:00Z",
      "last_used_at": "2026-12-28T01:20:00Z"
    }
  ]
}
```

### `VaultPayload` Fields

| Field | Type | Description |
| :--- | :--- | :--- |
| `schema_version` | uint32 | Must be `1`. |
| `created_at` | string | UTC RFC 3339 timestamp of vault creation. |
| `updated_at` | string | UTC RFC 3339 timestamp of last modification. |
| `passwords` | array of `PasswordEntry` | Stored login credentials (defaults to `[]`). |
| `passkeys` | array of `PasskeyEntry` | Stored WebAuthn/FIDO2 passkeys (defaults to `[]`). |

### `PasswordEntry` Fields

| Field | Type | Description |
| :--- | :--- | :--- |
| `id` | string | Unique entry identifier (UUID v4). |
| `title` | string | Human-readable entry label. |
| `origin` | string | Normalized web origin (`scheme://host[:non-default-port]`). |
| `url` | string | Full login URL associated with the credential. |
| `username` | string | Account username or email. |
| `password` | string | Account password. |
| `totp_secret` | string \| omitted | Optional Base32 TOTP secret (or raw secret string). |
| `notes` | string | Free-form notes (defaults to `""`). |
| `tags` | array of string | Folder names or user tags (defaults to `[]`). |
| `created_at` | string | UTC RFC 3339 creation timestamp. |
| `updated_at` | string | UTC RFC 3339 last-update timestamp. |

#### URL Credential Matching Rules (`Vault::find_passwords_for_url`)

1. **Exact origin** (`scheme://host[:port]`) matches rank first.
2. **Same host** matches (e.g., `http` entry upgraded to `https`, or alternate port) rank second.
3. **Registrable domain (`eTLD+1`)** sibling subdomain matches rank third, respecting common multi-part public suffixes (e.g., `.co.uk`, `.com.au`, `.co.jp`, `.github.io`) and never matching across bare IP addresses.
4. **No HTTPS Downgrade**: Stored `https://` credentials are NEVER returned for non-loopback `http://` targets.

### `PasskeyEntry` Fields

| Field | Type | Description |
| :--- | :--- | :--- |
| `id` | string | Vault entry UUID v4. |
| `rp_id` | string | Lowercase WebAuthn Relying Party ID (e.g., `"example.com"`). |
| `rp_name` | string | Relying Party display name. |
| `user_id_b64` | string | Base64url (unpadded) encoding of `user.id` (1–64 bytes). |
| `user_name` | string | Relying Party user handle/username. |
| `user_display_name` | string | User display name. |
| `credential_id_b64` | string | Base64url (unpadded) encoding of the 32-byte random credential ID. |
| `algorithm` | string | `"ES256"` (COSE `-7`) or `"Ed25519"` (COSE `-8`). |
| `private_key_pkcs8_b64` | string | Standard Base64 of DER-encoded PKCS#8 `PrivateKeyInfo`. |
| `public_key_spki_b64` | string | Standard Base64 of DER-encoded X.509 `SubjectPublicKeyInfo`. |
| `sign_count` | uint32 | Monotonically increasing FIDO2 signature counter (starts at `0`, increments on every assertion). |
| `transports` | array of string | WebAuthn transports (default: `["internal", "hybrid"]`). |
| `discoverable` | boolean | Whether this credential is a client-side discoverable (resident) key. |
| `backup_eligible` | boolean | WebAuthn L3 Backup Eligibility flag (`BE`). |
| `created_at` | string | UTC RFC 3339 creation timestamp. |
| `last_used_at` | string \| omitted | UTC RFC 3339 timestamp of most recent assertion. |

### Canonical Plaintext JSON Export (`AstralisJson`)

`Vault::export_canonical_json()` serializes `VaultPayload` as pretty-printed UTF-8 JSON with `passwords` deterministically sorted by `(origin, username, id)` and `passkeys` sorted by `(rp_id, user_name, id)`. This format is directly re-importable via `Vault::import_canonical_json()` or `ImportFormat::AstralisJson`.

---

## 7. WebAuthn / FIDO2 Passkey Binary & CBOR Layout

`astralis-vault` implements a real software FIDO2 / WebAuthn Level 2/3 authenticator supporting **ES256** (ECDSA over NIST P-256 with SHA-256, COSE alg `-7`) and **Ed25519** (EdDSA over Curve25519, COSE alg `-8`).

### 7.1 Astralis Authenticator AAGUID

- **Raw bytes (16 bytes)**: `61 73 74 72 61 6c 49 73 86 61 75 6c 74 00 00 01`
- **UUID string**: `61737472-616c-4973-8661-756c74000001`

### 7.2 `authenticatorData` Binary Layout

#### Credential Creation (`create_credential`)

```text
+-------------------+-------+-----------+-----------+-----------+---------------+---------------+
| rpIdHash          | flags | signCount | AAGUID    | credIdLen | credentialId  | COSE_Key CBOR |
| 32 bytes          | 1 B   | 4 B (BE)  | 16 bytes  | 2 B (BE)  | 32 bytes      | variable      |
+-------------------+-------+-----------+-----------+-----------+---------------+---------------+
```

- `rpIdHash`: `SHA-256(lowercase(rp_id))` (32 bytes).
- `flags` (1 byte):
  - Bit 0 (`0x01`): `UP` (User Present) = `1`
  - Bit 2 (`0x04`): `UV` (User Verified) = `1`
  - Bit 3 (`0x08`): `BE` (Backup Eligibility) = `1` if `backup_eligible`, else `0`
  - Bit 4 (`0x10`): `BS` (Backup State) = `1` if `backup_eligible`, else `0`
  - Bit 6 (`0x40`): `AT` (Attested Credential Data included) = `1`
  - Resulting byte: **`0x5D`** (`UP|UV|BE|BS|AT`) when `backup_eligible == true`, or **`0x45`** (`UP|UV|AT`) when `backup_eligible == false`.
- `signCount`: `0x00000000` (4-byte big-endian `u32`).
- `AAGUID`: `ASTRALIS_AAGUID` (16 bytes).
- `credIdLen`: `0x0020` (32, big-endian `u16`).
- `credentialId`: 32 CSPRNG bytes.
- `COSE_Key CBOR`: CTAP2 canonical CBOR map (Section 7.3).

#### Assertion (`get_assertion`)

```text
+-------------------+-------+-----------+
| rpIdHash          | flags | signCount |
| 32 bytes          | 1 B   | 4 B (BE)  |
+-------------------+-------+-----------+
```

- Total length: 37 bytes (`AT` bit is `0`).
- `flags`: **`0x1D`** (`UP|UV|BE|BS`) when `backup_eligible == true`, or **`0x05`** (`UP|UV`) when `backup_eligible == false`.
- `signCount`: incremented `entry.sign_count` (big-endian `u32`).

### 7.3 CTAP2 Canonical CBOR `COSE_Key` Encoding

Keys are serialized in CTAP2 canonical CBOR order (positive integers ascending, then negative integers descending by signed value: `1`, `3`, `-1`, `-2`, `-3`):

#### ES256 (EC2 / P-256, COSE `-7`)

| CBOR Key | Meaning | CBOR Value |
| :--- | :--- | :--- |
| `1` | `kty` (Key Type) | `2` (EC2) |
| `3` | `alg` (Algorithm) | `-7` (ES256) |
| `-1` | `crv` (Curve) | `1` (P-256 / secp256r1) |
| `-2` | `x` (X coordinate) | 32-byte `bstr` |
| `-3` | `y` (Y coordinate) | 32-byte `bstr` |

#### Ed25519 (OKP / Ed25519, COSE `-8`)

| CBOR Key | Meaning | CBOR Value |
| :--- | :--- | :--- |
| `1` | `kty` (Key Type) | `1` (OKP) |
| `3` | `alg` (Algorithm) | `-8` (EdDSA) |
| `-1` | `crv` (Curve) | `6` (Ed25519) |
| `-2` | `x` (Public key) | 32-byte `bstr` |

### 7.4 `attestationObject` CBOR Map

Serialized in CTAP2 canonical key order (UTF-8 byte length ascending, then lexicographical):

```text
{
  "fmt": "none",
  "attStmt": {},
  "authData": <bstr(authenticatorData)>
}
```

### 7.5 `clientDataJSON`, Signing, and Origin Validation

- `clientDataJSON` (UTF-8 JSON, base64url-encoded in responses):
  ```json
  {"type":"webauthn.create","challenge":"<base64url>","origin":"https://example.com","crossOrigin":false}
  ```
  (with `"type": "webauthn.get"` for assertions).
- **Signed payload**: `signed_data = authData || SHA-256(clientDataJSON)`.
  - **ES256**: ECDSA over P-256 with SHA-256 (`SHA-256(signed_data)`), encoded as **ASN.1 DER** (`SEQUENCE { INTEGER r, INTEGER s }`).
  - **Ed25519**: Pure Ed25519 (RFC 8032) over `signed_data`, encoded as a **64-byte raw signature**.
- **Origin & RP ID Validation**:
  - `origin` MUST use `https://` (or `http://localhost` / `http://*.localhost` for local development) with no userinfo, non-root path, query, or fragment.
  - `rp_id` MUST be a valid domain (not an IP address, bare TLD, or multi-part public suffix like `co.uk`).
  - `origin`'s host MUST equal `rp_id` or end with `.<rp_id>`. Spoofed origins (e.g., `https://evil-example.com` or `https://example.com.attacker.net` for `example.com`) are rejected with `VaultError::OriginMismatch` before incrementing `sign_count`.

---

## 8. OS System Keyring Integration

`astralis-vault` stores the per-profile vault master key in the native OS credential store under:

- **Service**: `"org.astralis.browser"`
- **Account**: `"vault-master-key-<profile>"` (empty profiles normalize to `"vault-master-key-default"`)

### Supported Backends

| Backend | Platform | Mechanism | `backend_name()` |
| :--- | :--- | :--- | :--- |
| `OsKeyring` | Linux | FreeDesktop Secret Service over D-Bus (`crypto-rust`) | `"linux-secret-service"` |
| `OsKeyring` | Windows | Windows Credential Manager (`CredWriteW` / `CredReadW`) | `"windows-credential-manager"` |
| `OsKeyring` | macOS | Apple Keychain Services (`SecKeychain`) | `"macos-keychain"` |
| `EncryptedFileKeyring` | Cross-platform fallback | `AKEYRING1` JSON file encrypted with `XChaCha20-Poly1305`, `0600` atomic writes | `"encrypted-file"` |
| `MemoryKeyring` | Headless / CI / Incognito | Zeroizing in-memory `HashMap` | `"memory"` |

`AutoKeyring` probes `OsKeyring` at initialization (read-only lookup) and transparently falls back to `EncryptedFileKeyring` or `MemoryKeyring` when running in headless or CI environments without a desktop keyring daemon.

---

## 9. Browser Password Import Formats

`astralis-vault` supports automatic format detection (`ImportFormat::Auto`) and explicit selection across 8 formats:

| `ImportFormat` | Source Browsers / Managers | Detection Signature |
| :--- | :--- | :--- |
| `ChromeCsv` | Chrome, Edge, Brave, Opera, Vivaldi | CSV headers containing `url`, `username`, `password` (and optional `name`, `note`) |
| `FirefoxCsv` | Mozilla Firefox | CSV headers containing `httpRealm`, `formActionOrigin`, or `timePasswordChanged` |
| `FirefoxLoginsJson` | Mozilla Firefox `logins.json` | JSON object with `"logins"` array (imports plaintext entries; warns on NSS-encrypted entries) |
| `SafariCsv` | Apple Safari Passwords | CSV headers containing `OTPAuth` or `Title,URL,Username,Password` (extracts `secret` from `otpauth://` URIs) |
| `BitwardenJson` | Bitwarden (unencrypted JSON) | JSON object with `"items"` array (imports `type == 1` logins, folder tags, and TOTP) |
| `BitwardenCsv` | Bitwarden CSV | CSV headers containing `login_uri`, `login_username`, `login_password` |
| `ChromiumSqlite` | Chromium / Chrome / Edge / Brave / Opera / Vivaldi `Login Data` | SQLite magic bytes `"SQLite format 3\0"` + `logins` table |
| `AstralisJson` | Astralis canonical export | JSON object with `"schema_version"` and `"passwords"` / `"passkeys"` |

### Chromium SQLite `password_value` Decryption

When reading `logins.password_value` from a Chromium `Login Data` SQLite database:

1. **Plaintext**: Blobs without a `v10`/`v11` prefix are decoded as UTF-8 plaintext.
2. **Linux `v10`** (`b"v10" || ciphertext`):
   - Key: `PBKDF2-HMAC-SHA1(password = "peanuts" (or custom override), salt = "saltysalt", iterations = 1, dkLen = 16)`.
   - Cipher: `AES-128-CBC` with 16-byte IV `0x20 * 16` (ASCII spaces) and PKCS#7 padding.
3. **Linux `v11`** (`b"v11" || ciphertext`):
   - Same PBKDF2-HMAC-SHA1 (1 iteration) + `AES-128-CBC` (IV `0x20 * 16`), using the OS Secret Service `Chrome Safe Storage` secret passed via `ImportOptions::chromium_v11_secret`.
4. **macOS `v10`** (`b"v10" || ciphertext`):
   - Same `AES-128-CBC` scheme with `iterations = 1003` and the macOS Keychain secret passed via `ImportOptions::chromium_macos_secret`.
5. **Timestamps**: Chromium WebKit microsecond timestamps (epoch `1601-01-01T00:00:00Z`, offset `11,644,473,600` seconds before Unix epoch) are converted to UTC RFC 3339.

### Duplicate Conflict Policies

Duplicates are identified by `(normalized_origin, username)` (case-insensitive origin, case-sensitive username) for passwords, and by `credential_id_b64` for passkeys:

- `ImportConflictPolicy::SkipDuplicates` (default): preserve existing entry, increment `report.skipped`.
- `ImportConflictPolicy::Overwrite`: update existing entry in-place preserving its `id` and `created_at`, increment `report.updated`.
- `ImportConflictPolicy::KeepBoth`: insert imported record with a fresh UUID, increment `report.imported`.

---

## 10. Reference `.avault` v1 Decryption Pseudocode

```text
1. Parse file bytes as UTF-8 JSON -> envelope.
2. Assert envelope.magic == "AVAULT1"
   Assert envelope.version == 1
   Assert envelope.kdf.algorithm == "argon2id"
   Assert envelope.cipher == "xchacha20poly1305"
3. salt       = base64_std_decode(envelope.kdf.salt_b64)      # must be 16 bytes
   nonce      = base64_std_decode(envelope.nonce_b64)         # must be 24 bytes
   stored_aad = base64_std_decode(envelope.aad_b64)
   ciphertext = base64_std_decode(envelope.ciphertext_b64)    # must be >= 16 bytes
4. expected_aad = compact_json_utf8({
     "magic": envelope.magic,
     "version": envelope.version,
     "kdf": {
       "algorithm": envelope.kdf.algorithm,
       "memory_kib": envelope.kdf.memory_kib,
       "iterations": envelope.kdf.iterations,
       "parallelism": envelope.kdf.parallelism,
       "salt_b64": envelope.kdf.salt_b64
     },
     "cipher": envelope.cipher
   })
5. Assert stored_aad == expected_aad
6. key = Argon2id_v13(
     password    = utf8(passphrase),
     salt        = salt,
     memory_kib  = envelope.kdf.memory_kib,
     iterations  = envelope.kdf.iterations,
     parallelism = envelope.kdf.parallelism,
     output_len  = 32
   )
7. plaintext = XChaCha20Poly1305_Decrypt(key, nonce, expected_aad, ciphertext)
   # Fails if passphrase is wrong or any envelope/ciphertext byte was tampered.
8. payload = parse_utf8_json(plaintext)
   Assert payload.schema_version == 1
9. Zeroize key and plaintext bytes.
```
