# Astralis Security Architecture

Astralis is built on the Servo browser engine with a **secure-by-default, defense-in-depth** architecture. All browser chrome, policy enforcement, storage encryption, password/passkey cryptography, and extension isolation are implemented in memory-safe Rust crates.

---

## 1. Threat Model

Astralis defends users against the following primary threat classes:

| Threat Class | Attack Vectors | Astralis Mitigations |
| --- | --- | --- |
| **Passive & Active Network Attackers (MITM)** | Plaintext HTTP eavesdropping, SSL stripping, mixed active content injection | `HttpsFirstPolicy` (default `HttpsFirst`, optional strict `HttpsOnly`), automatic upgrade of passive mixed content, blocking of active mixed content |
| **Phishing, Spoofing & Self-XSS** | Punycode / mixed-script IDN homographs (`pаypal.com`, `xn--80ak6aa92e.com`), `user:pass@evil.com` authority spoofing, pasted `javascript:` / `data:text/html` payloads | `UrlSecurityGuard` RFC 3492 punycode decoder + confusable analysis, embedded credential detection, omnibox `javascript:` paste sanitization, address-bar `SecurityBadge` classification |
| **Cross-Site Tracking & Web Malware** | Third-party analytics beacons, ad networks, session replay scripts, in-browser cryptominers | `ContentBlocker` with built-in privacy/malware rules, fast O(label) domain-suffix matching, Adblock & hosts-file filter support |
| **Local Disk Forensics & Casual Local Access** | Plaintext cookies, cached pages, temporary files, browser history, or passwords scraped from disk | `astralis-storage` XChaCha20-Poly1305 AEAD encryption for cache, cookies, temp files, and KV stores; `astralis-vault` Argon2id + XChaCha20-Poly1305 `.avault` v1 encrypted vault + OS keyring |
| **Malicious or Over-Privileged Web Pages** | Unauthorized camera/mic/location/passkey access, privilege escalation on insecure HTTP origins | `PermissionManager` enforcing W3C Secure Contexts (hard auto-deny on non-local `http:`) and explicit per-origin user grants |
| **Compromised or Curious Extensions** | Over-broad host access, cross-extension storage snooping, unauthorized resource probing, tracking in Incognito | `astralis-extensions` strict MV2/MV3 manifest validation, least-privilege API permission checks, `web_accessible_resources` origin checks, per-extension isolated storage, Incognito disabled by default |
| **Private Browsing Leakage** | Incognito URLs, exceptions, permissions, cache, or cookies leaking to disk or normal profile | Strict ephemeral in-memory overlays across storage, HTTPS exceptions, permissions, and extensions; visually distinct incognito chrome tinting |

### Out-of-Scope / Residual Risks

- A fully compromised local operating system kernel or root/administrator malware with live memory read access (`ptrace`, debuggers, keyloggers) can observe plaintext data while the browser is unlocked and running.
- Compromise of a website's own origin server or third-party TLS Certificate Authority trusted by the OS/WebPKI root store.

---

## 2. HTTPS-First Navigation Policy (`astralis-security::https`)

`HttpsFirstPolicy` intercepts top-level navigations before network requests leave the browser:

- **Modes (`HttpsMode`)**:
  - **`HttpsFirst` (default)**: Automatically upgrades every non-exempt `http://` URL to `https://` (`NavigationDecision::UpgradeTo`). If TLS negotiation fails for a host, `evaluate_upgrade_failure` records the failure and transitions subsequent attempts to `NavigationDecision::WarnInsecure`, prompting the user with an interstitial before allowing plaintext HTTP.
  - **`HttpsOnly`**: Strictly blocks all non-exempt `http://` navigations (`NavigationDecision::Block`) unless the user explicitly adds a per-host exception.
  - **`Permissive`**: Permits `http://` navigations without auto-upgrading (the address bar still displays `SecurityBadge::InsecureHttp`).
- **Always-Exempt Targets**:
  - **Loopback addresses**: `localhost`, `*.localhost`, `127.0.0.0/8` (including `127.0.0.1`), and `[::1]`.
  - **Internal & non-HTTP schemes**: `astralis:`, `about:`, `data:`, `blob:`, `file:`, `chrome-extension:`, and `moz-extension:`.
- **Per-Host Exceptions & Incognito Isolation**:
  - `allow_http_for_host(host, persist)` allows a user to opt a legacy host out of upgrades/blocks either for the session (`persist = false`) or persistently (`persist = true`).
  - When the policy or call context has `is_incognito = true`, **`persist` is forcibly ignored**: exceptions are stored strictly in the ephemeral incognito overlay, never written to JSON/disk, and never leak back into normal browsing.

---

## 3. URL Threat Guard & Security Badges (`astralis-security::url_guard`)

`UrlSecurityGuard` inspects parsed URLs, raw omnibox paste input, and subresource requests:

1. **IDN / Punycode Homograph Detection**:
   - Decodes `xn--` ACE labels via a bounds-checked RFC 3492 punycode decoder.
   - Detects mixed-script labels (e.g., Latin + Cyrillic `pаypal.com`), whole-script Latin-confusable Cyrillic/Greek spoofs (e.g., `xn--80ak6aa92e.com` decoding to `аррӏе`), and invisible/bidirectional control characters (`U+200B..U+200F`, `U+202A..U+202E`, `U+FEFF`).
   - By default (`UrlGuardConfig { flag_all_punycode: true }`), flags all `xn--` labels for user verification; optional relaxed mode allows single-script legitimate IDNs (such as `münchen.de`) while still blocking every mixed-script and whole-script confusable spoof.
2. **Embedded Credential Spoofing**:
   - Flags URLs containing `username` or `password` in the authority component (e.g., `https://bank.com:login@evil.example/`).
3. **Top-Level Script & Executable `data:` Guards**:
   - Flags top-level `javascript:`, `vbscript:`, and active `data:` MIME types (`data:text/html`, `data:application/xhtml+xml`, `data:image/svg+xml`, `data:text/javascript`, and untyped HTML payloads).
   - `inspect_raw_input` strips ASCII tabs/newlines matching WHATWG URL preprocessing to catch obfuscated pastes (`java\tscript:alert(1)`), and `sanitize_pasted_url` strips leading `javascript:` prefixes on paste to prevent Self-XSS.
4. **Mixed Content Protection**:
   - `is_mixed_active_content` flags `http://` and `ws://` subresources requested from `https://` pages (excluding loopback dev hosts).
   - `check_subresource` blocks active mixed content (`SubresourceDecision::BlockMixedContent`) and auto-upgrades passive mixed content (`SubresourceDecision::UpgradeToHttps`).
5. **Address-Bar Security Badge Classification (`SecurityBadge`)**:
   - `Internal` — `astralis://`, `about:`, `chrome-extension://`, `moz-extension://`, benign `data:`
   - `SecureHttps` — Clean `https://` page with no mixed content or URL threats
   - `LocalSecure` — Loopback (`localhost`, `127.0.0.1`, `[::1]`, `*.localhost`) or `file://`
   - `MixedContent` — `https://` page with mixed content detected
   - `InsecureHttp` — Non-local plaintext `http://`
   - `Dangerous(String)` — Active phishing/spoofing/script threat detected

---

## 4. Built-In Content Blocker (`astralis-security::blocker`)

`ContentBlocker` provides fast, zero-telemetry tracker and malware protection:

- **Default Ruleset (`ContentBlocker::with_default_rules()`)**: Blocks major cross-site ad/tracking networks, session-replay telemetry, cryptominers, and known malware test domains out of the box.
- **Filter Formats (`load_rules_str`)**:
  - Hosts-file rules (`0.0.0.0 tracker.example`, `127.0.0.1 ads.example`)
  - Adblock domain rules (`||tracker.example^`) with `$third-party` / `$~third-party` party constraints
  - Exception rules (`@@||allowed.example^`, `@@/allowed/path`) taking precedence over block rules
  - Substring, domain+path, and wildcard/separator patterns (`/tracking/pixel.js`, `||cdn.example/ads/*.js^`)
- **Performance & Observability**: Uses O(label count) hash lookups for domain suffix checks, maintains an atomic `blocked_count()` counter, and supports per-site user allowlisting (`allow_page_host`).

---

## 5. Permissions & Secure Context Enforcement (`astralis-security::permissions`)

`PermissionManager` governs ten explicit `PermissionKind` capabilities:

`Camera`, `Microphone`, `Geolocation`, `Notifications`, `ClipboardRead`, `ClipboardWrite`, `Bluetooth`, `ProtocolHandler`, `Autoplay`, and `Passkeys`.

- **W3C Secure Context Enforcement**: Every sensitive permission (all kinds except `Autoplay`) is **unconditionally denied** (`PermissionDecision::Deny`) on non-local `http:` and other untrustworthy origins. This invariant is re-verified on lookup and JSON load so even an externally modified config file cannot grant camera, geolocation, clipboard, or passkeys to an insecure origin.
- **Persistence & Incognito Overlay**: Normal-mode decisions serialize to JSON (`to_json` / `save_to_file`). Incognito decisions (`is_incognito = true`) live strictly in an isolated in-memory overlay—they never write to the persistent store, and normal-profile `Allow` grants do not auto-grant inside Incognito tabs (preventing cross-profile history probing via `Permissions.query()`).

---

## 6. Encrypted Storage & Credential Vault (`astralis-storage` & `astralis-vault`)

### Profile Storage Encryption (`astralis-storage`)

All sensitive local browser state is encrypted at rest using **XChaCha20-Poly1305** authenticated encryption (24-byte random nonces, 16-byte Poly1305 authentication tags) under domain-separated subkeys derived via **BLAKE3 `derive_key`** from a 32-byte `MasterKey` (generated randomly or derived with **Argon2id**, held in `zeroize::Zeroizing` memory):

- **Encrypted HTTP Cache (`EncryptedCacheStore`)**: Stores response metadata and bodies encrypted under opaque hashed filenames (no plaintext URLs on disk), with bounded LRU eviction and atomic `0600` file writes.
- **Encrypted Temporary Files (`EncryptedTempStore`)**: Encrypts temporary buffers in 64 KiB AEAD chunks with AAD binding `(file_id, chunk_index, is_final)` to prevent chunk reordering or truncation, zero-overwriting and unlinking files on drop.
- **Encrypted Cookie Jar (`EncryptedCookieStore`)**: Persists RFC 6265 cookies in AEAD-encrypted `cookies.aenc` files with zero plaintext cookie values on disk.
- **Encrypted Key-Value Store (`EncryptedKvStore`)**: Encrypts settings, history, bookmarks, and per-extension `storage.local` state.

### Password & Passkey Vault (`astralis-vault`)

See [`docs/VAULT_FORMAT.md`](VAULT_FORMAT.md) for the complete open `.avault` v1 specification:

- **`.avault` v1 Open Format**: Human-inspectable JSON envelope binding `magic ("AVAULT1")`, `version`, `Argon2id` parameters, and `xchacha20poly1305` cipher metadata via AEAD Associated Data (AAD) so any header tampering fails authentication.
- **Real WebAuthn / FIDO2 Passkey Authenticator**: Generates and stores ES256 (P-256 ECDSA, COSE `-7`) and Ed25519 (COSE `-8`) keypairs, constructs compliant `authenticatorData` and CBOR `attestationObject`, enforces strict origin-to-`rp_id` matching against phishing spoofs, and increments `sign_count` on every assertion.
- **OS System Keyring Integration**: Stores the profile's master unlock secret directly in Linux Secret Service (D-Bus), macOS Keychain, or Windows Credential Manager (`service = "org.astralis.browser"`), with safe fallback when running headless/CI.

---

## 7. Process Isolation & Sandboxing

- **Memory-Safe Engine Foundation**: Astralis embeds **Servo**, whose layout, style, networking, DOM bindings, and browser chrome are written in Rust, eliminating entire classes of spatial and temporal memory safety bugs (use-after-free, buffer overflows, data races).
- **Multi-Process Content Isolation**: Servo supports running untrusted web content pipelines in separate content processes (`-M` / multiprocess mode), isolating renderer execution from the privileged browser process that holds the credential vault, OS keyring handle, and filesystem access.
- **Privilege Separation**: Only the privileged browser embedder process can access `astralis-vault`, `astralis-storage` master keys, the OS keyring, and `astralis://` privileged APIs. Untrusted web pages cannot invoke embedder controls, read extension resources not declared in `web_accessible_resources`, or navigate to privileged internal schemes.
- **Zeroization & Restricted File Permissions**: Cryptographic keys and decrypted secrets use `zeroize` wrappers so key material is scrubbed from RAM when dropped; persistent encrypted files on Unix are written atomically via temporary files created with `0600` (owner-only) permissions.

---

## 8. Extension Permission Boundaries (`astralis-extensions`)

Astralis supports both **Manifest v2** and **Manifest v3** WebExtensions with strict least-privilege boundaries:

- **Manifest Validation**: Rejects unsupported manifest versions, malformed host match patterns, invalid CSP directives, and path traversal (`..`) when loading unpacked directories, `.zip`/`.xpi`, or `.crx` packages.
- **Host & API Permission Enforcement**: Every `chrome.*` / `browser.*` API call (`tabs`, `storage`, `declarativeNetRequest`, `alarms`, `action`, `permissions`) is verified against the extension's declared `permissions` and `host_permissions` before execution.
- **Resource Origin Isolation**: Requests for `chrome-extension://<id>/<path>` or `moz-extension://<id>/<path>` from web page origins are blocked unless explicitly listed in `web_accessible_resources` matching the requester's origin, and served with strict extension Content-Security-Policy headers.
- **Isolated Extension Storage**: Each extension receives its own key-prefixed storage namespace (`storage.local`, `storage.sync`, `storage.session`), preventing cross-extension data access.
- **Incognito Gating**: Extensions are **disabled in Incognito by default**. Manifests declaring `"incognito": "not_allowed"` cannot be enabled in Incognito at all; other extensions require explicit user opt-in (`set_allow_in_incognito(id, true)`).

---

## 9. Incognito Mode Guarantees

When a user opens an Incognito window or tab (`is_incognito = true`), Astralis enforces the following invariants end-to-end:

1. **Zero Persistent Disk Writes**: Cookies, HTTP cache entries, temporary buffers, browsing history, `HttpsFirstPolicy` per-host exceptions, and `PermissionManager` decisions are kept strictly in ephemeral memory overlays and wiped completely when the Incognito session ends.
2. **No Cross-Profile State Leakage**: Incognito tabs do not inherit normal-profile cookies, cache, or `Allow` permission grants, preventing sites from correlating normal and private sessions via cache timing or `navigator.permissions.query()`.
3. **Extensions Disabled by Default**: No content scripts, background APIs, or DNR rules from installed extensions execute in Incognito unless the user explicitly opts the extension in (and the manifest permits it).
4. **Unmistakable Visual Differentiation**: `astralis-theme` switches browser chrome surfaces and `astralis://` CSS variables to the active theme's `incognito_bg` and `incognito_accent` tokens so private windows are immediately distinguishable at a glance.

---

## 10. Reporting Security Vulnerabilities

If you discover a security vulnerability in Astralis, please report it privately via GitHub Security Advisories on the repository rather than opening a public issue. Include reproduction steps, affected crate/version, and impact details so maintainers can coordinate a fix and release.
