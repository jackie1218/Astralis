# Astralis WebExtension Engine (`astralis-extensions`)

`astralis-extensions` is Astralis's native WebExtension engine supporting both **Manifest v2** (`manifest_version: 2`) and **Manifest v3** (`manifest_version: 3`). It is designed to integrate directly with Servo's embedding APIs (`UserContentManager`, `ProtocolRegistry`, and `WebViewDelegate::load_web_resource`) while maintaining strict security boundaries around permissions, origin access, path traversal, and incognito privacy.

---

## Architecture

```text
Unpacked Dir / .zip / .xpi / .crx (CRX2 & CRX3)
                     │
                     ▼
              loader.rs
   (path traversal + zip limits + SHA-256 a–p ID)
                     │
                     ▼
             manifest.rs ◄────────── match_pattern.rs
    (strict MV2 & MV3 validator,     (<all_urls>, scheme://host/path,
     host/API permission splitting)   Chrome * / ? globs)
                     │
                     ▼
             ExtensionRegistry (runtime.rs)
   ┌─────────────────┼──────────────────┬──────────────────────┐
   ▼                 ▼                  ▼                      ▼
shim.rs           dnr.rs         WAR Resolver            API Dispatcher
(chrome.*/      (MV3 DNR +       (chrome-extension://   (permission-checked
 browser.* JS    MV2 webRequest   astralis-extension://  runtime, storage,
 callbacks +     priority         origin + MIME + CSP)   action/browserAction,
 Promises)       evaluator)                              DNR, alarms, tabs)
```

### Module Breakdown

| Module | Responsibility |
| --- | --- |
| `manifest.rs` | Strict Manifest v2 & v3 parser and validator (`ExtensionManifest`), normalizing actions, host permissions, background specs, CSP, and `web_accessible_resources`. |
| `match_pattern.rs` | Full Chrome / WebExtension Match Pattern parser (`MatchPattern`), Chrome glob matcher (`GlobPattern`, `glob_match`), `matches_content_script`, and safe path normalization. |
| `dnr.rs` | Manifest v3 `declarativeNetRequest` engine (`DnrEngine`: static rulesets, dynamic rules, session rules) + Manifest v2 `webRequest` blocking/redirect compatibility (`WebRequestRule`) and `http::HeaderMap` mutation (`apply_header_modifications`). |
| `loader.rs` | Extension package loader for unpacked directories, `.zip`/`.xpi` archives, and Chrome `.crx` (CRX2 & CRX3) packages with deterministic 32-char `a`–`p` SHA-256 IDs. |
| `shim.rs` | Standards-friendly JS `chrome.*` + `browser.*` API shim supporting MV2 callbacks and MV3 Promises, plus `ISOLATED` / `MAIN` content-script bundling. |
| `runtime.rs` | Thread-safe `ExtensionRegistry`, `ExtensionHostDelegate` (for live Servo tab integration), `ExtensionStorageBackend` (in-memory, file, or encrypted callback), incognito gating, WAR enforcement, content injection, and API dispatch. |

---

## Supported Manifest v2 & v3 Features

| Feature | Manifest v2 | Manifest v3 | Normalized Rust Representation |
| --- | --- | --- | --- |
| `manifest_version` | `2` | `3` | `ManifestVersion::V2` / `V3` (all others rejected) |
| Identity | `name`, `version`, `version_name`, `description`, `default_locale`, `icons`, `key` | Same | `ExtensionManifest` |
| Permissions | `permissions` & `optional_permissions` (host patterns automatically separated into `host_permissions` / `optional_host_permissions`) | `permissions`, `optional_permissions`, `host_permissions`, `optional_host_permissions` (host patterns in `permissions` and `webRequestBlocking` strictly rejected) | `permissions`, `host_permissions`, `optional_permissions`, `optional_host_permissions` |
| Background | `background.scripts` or `background.page` + `persistent` (default `true`) | `background.service_worker` + `type` (`classic` \| `module`) | `BackgroundSpec::Mv2` / `BackgroundSpec::ServiceWorker` |
| Toolbar Action | `browser_action` or `page_action` (mutually exclusive) | `action` | Unified `ActionSpec` (`default_icon`, `default_title`, `default_popup`) |
| Content Scripts | `matches`, `exclude_matches`, `include_globs`, `exclude_globs`, `js`, `css`, `run_at`, `all_frames`, `match_about_blank` | Same + `world` (`ISOLATED` \| `MAIN`) | `Vec<ContentScriptSpec>` |
| Web-Accessible Resources | Flat `Vec<String>` | Structured `Vec<{ resources, matches, extension_ids, use_dynamic_url }>` | `WebAccessibleResources::Mv2` / `Mv3` |
| Network Rules | `webRequest` + `webRequestBlocking` rules (`WebRequestRule`) | `declarative_net_request.rule_resources` (static JSON rulesets) + dynamic/session rules | `DnrEngine` |
| Content Security Policy | Plain string (default: `script-src 'self'; object-src 'self'`) | `{ extension_pages, sandbox }` (`'unsafe-eval'`, `'unsafe-inline'`, and remote scripts forbidden in `extension_pages`) | `ContentSecurityPolicy` |
| Options | `options_page`, `options_ui` | `options_page`, `options_ui` | `options_page`, `Option<OptionsUiSpec>` |
| Incognito | `spanning` (default), `split`, `not_allowed` | Same | `IncognitoMode` |
| Shortcuts | `commands` (string or platform map `suggested_key`, `description`, `global`) | Same | `BTreeMap<String, CommandSpec>` |

Strict cross-version validation rejects misconfigurations immediately with descriptive `ExtensionError::InvalidManifest` messages (for example, using `browser_action` or a string CSP in MV3, or using `action`, `host_permissions`, or `background.service_worker` in MV2).

---

## Supported WebExtension JavaScript APIs

The JS shim generated by `shim.rs` exposes both `chrome.*` and `browser.*`. Every async method supports **both** MV2 callback style (setting `chrome.runtime.lastError` on failure) and MV3/Firefox Promise style (`await browser.*` / `await chrome.*`).

| Namespace | Supported Methods | Required Permission |
| --- | --- | --- |
| `runtime` | `id`, `getManifest()`, `getURL(path)`, `sendMessage(...)`, `onMessage`, `lastError` | None (always available to enabled extensions) |
| `storage.local` / `storage.sync` / `storage.session` | `get(keys?)`, `set(items)`, `remove(keys)`, `clear()`, `onChanged` | `"storage"` |
| `action` & MV2 `browserAction` | `setTitle`, `getTitle`, `setBadgeText`, `getBadgeText`, `setBadgeBackgroundColor`, `getBadgeBackgroundColor`, `onClicked` | Declared `action` / `browser_action` / `page_action` in manifest |
| `declarativeNetRequest` | `updateDynamicRules`, `getDynamicRules`, `updateSessionRules`, `getSessionRules`, `updateEnabledRulesets`, `getEnabledRulesets` | `"declarativeNetRequest"` or `"declarativeNetRequestWithHostAccess"` |
| `permissions` | `getAll()`, `contains({ permissions, origins })` | None |
| `alarms` | `create`, `get`, `getAll`, `clear`, `clearAll`, `onAlarm` | `"alarms"` |
| `tabs` | `query`, `get`, `create`, `update`, `remove` | `"tabs"` (delegated to `ExtensionHostDelegate`) |

### IPC Bridge

Calls from extension JavaScript route through:
1. `globalThis.__astralisExtSend(extensionId, method, params)` — the primary embedder host bridge injected by `astralis-browser`.
2. Fallback `POST <scheme>://<extensionId>/__astralis_api__` over the custom protocol handler.
3. Fallback `CustomEvent("astralis-extension-api", { detail: { extensionId, method, params } })` for test harnesses.

### Per-Extension Storage & Encrypted Persistence

Each extension's storage is strictly isolated by its 32-character extension ID:
- `storage.local` and `storage.sync` persist via the configured `ExtensionStorageBackend`:
  - `MemoryStorageBackend` (default in-memory)
  - `FileStorageBackend` (atomic temp-file + rename JSON persistence)
  - `CallbackStorageBackend` (closure-based adapter for plugging in `astralis-storage`'s AEAD-encrypted `EncryptedKvStore`)
- `storage.session` is always memory-only and is never written to disk.

---

## Loading Extensions (Unpacked, `.zip`/`.xpi`, `.crx`)

`ExtensionRegistry` and `loader` support three packaging formats via `install_from_path` (auto-detected) or explicit loaders:

1. **Unpacked Directories (`install_unpacked` / `load_unpacked_dir`)**:
   - Recursively loads files relative to the canonicalized root directory.
   - Rejects `..` path segments and symlinks whose canonical targets escape the extension root.
2. **ZIP & XPI Archives (`install_zip` / `install_zip_bytes`)**:
   - Extracts `.zip` and Firefox `.xpi` packages in-memory.
   - Rejects path traversal entries (`../`), absolute paths, Windows drive prefixes, >10,000 files, or >64 MiB total uncompressed payload (zip-bomb defense).
3. **Chrome CRX Packages (`install_crx` / `install_crx_bytes`)**:
   - Parses `"Cr24"` headers for both **CRX2** (`[magic][version=2][pubkey_len][sig_len][pubkey][sig][ZIP]`) and **CRX3** (`[magic][version=3][header_size][CrxFileHeader protobuf][ZIP]`).
   - Extracts `SignedData.crx_id` or publisher `public_key` from the CRX header to derive the canonical extension ID, then unpacks the embedded ZIP payload with full traversal validation.

### Deterministic Extension IDs

Extension IDs use Chromium's 32-character `a`–`p` alphabet derived from the first 16 bytes of SHA-256 (`0x0..=0xF` mapped to `'a'..='p'`):
- **CRX3**: uses `SignedData.crx_id` (if present) or `SHA-256(public_key)`.
- **CRX2**: uses `SHA-256(public_key)`.
- **Pinned `manifest.key`**: decodes the base64 key and computes `SHA-256(key_bytes)`.
- **Unpacked / ZIP without key**: computes `SHA-256(canonical_path)` for unpacked directories or `SHA-256(archive_bytes)` for `.zip`/`.xpi`.

---

## Incognito & Security Model

Astralis enforces defense-in-depth defaults for private browsing and cross-origin isolation:

1. **Incognito Default-Off**:
   - Every newly installed extension starts with `allow_in_incognito = false`.
   - When `is_incognito == true`, extensions without opt-in are skipped by `injections_for_url`, skipped by `evaluate_network_request`, and rejected by `handle_api_call` with `ExtensionError::IncognitoNotAllowed`.
2. **`incognito: "not_allowed"` Enforcement**:
   - `set_allow_in_incognito(id, true)` strictly refuses extensions whose manifest declares `"incognito": "not_allowed"`.
3. **`incognito: "split"` Ephemeral Isolation**:
   - Split-mode extensions receive completely separate in-memory storage maps when running in incognito windows. Incognito writes are never persisted to the `ExtensionStorageBackend` and are wiped via `clear_incognito_session_state()`.
4. **Incognito Tab Filtering**:
   - `tabs.query` automatically strips `incognito: true` tabs for extensions not enabled in incognito; `tabs.get` and `tabs.create({ incognito: true })` reject unauthorized incognito access.
5. **Web-Accessible Resources (`web_accessible_resources`)**:
   - `resolve_extension_resource` accepts `chrome-extension://` and `astralis-extension://` requests, returning file bytes, accurate `Content-Type` MIME type, and the extension's `Content-Security-Policy` header.
   - Same-extension origins (and `requester_origin == None`) may access any internal file.
   - External web origins and other extensions are strictly checked against MV2 flat patterns or MV3 `matches` / `extension_ids` rules.
6. **Execution World Isolation (`ISOLATED` vs `MAIN`)**:
   - `ISOLATED` content scripts receive a private IIFE-scoped `chrome` / `browser` API binding that does not pollute `window` or collide across extensions.
   - `MAIN` world content scripts execute without privileged extension API bindings.
7. **Cross-Extension DNR Isolation**:
   - Within a single extension, `allow` rules override equal- or lower-priority rules from that same extension. Across extensions, one extension's `allow` rule can never bypass another extension's `block` rule.

---

## Usage Examples

### Embedding in Rust (`astralis-browser`)

```rust
use std::path::Path;
use std::sync::Arc;
use astralis_extensions::{
    ExtensionRegistry, FileStorageBackend, NetworkRuleOutcome, RequestContext, ResourceType,
};
use serde_json::json;
use url::Url;

fn example() -> astralis_extensions::Result<()> {
    let registry = ExtensionRegistry::new()
        .with_storage_backend(Arc::new(FileStorageBackend::new("/tmp/astralis-ext-storage")));

    // Install MV2 and MV3 extensions (dir, .zip, .xpi, or .crx)
    let mv2_id = registry.install_from_path(Path::new("tests/fixtures/extensions/sample-mv2"))?;
    let mv3_id = registry.install_from_path(Path::new("tests/fixtures/extensions/sample-mv3"))?;

    // Compute ordered JS + CSS injections for a page navigation (for Servo UserContentManager)
    let page_url = Url::parse("https://example.com/article")?;
    let injections = registry.injections_for_url(&page_url, /* is_incognito */ false);
    for inj in injections {
        println!("[{:?}] {} ({} CSS, {} bytes JS)", inj.run_at, inj.extension_name, inj.css.len(), inj.js.len());
    }

    // Evaluate outgoing network requests (for Servo WebViewDelegate::load_web_resource)
    let req = RequestContext::new(
        Url::parse("https://example.com/blocked-by-mv3")?,
        ResourceType::Xmlhttprequest,
    );
    assert_eq!(registry.evaluate_network_request(&req, false), NetworkRuleOutcome::Block);

    // Resolve an extension resource (for Servo ProtocolRegistry)
    let res = registry.resolve_extension_resource(
        "chrome-extension",
        &mv3_id,
        "web_accessible.txt",
        Some(&page_url),
    )?;
    println!("Served {} ({}, CSP: {})", res.path, res.mime_type, res.csp);

    // Dispatch WebExtension API calls from the JS IPC bridge
    let _ = registry.handle_api_call(
        &mv2_id,
        "browserAction.setBadgeText",
        json!({ "text": "ON" }),
        false,
    )?;

    Ok(())
}
```

### Sample Fixtures

Two complete, runnable test extensions live under `tests/fixtures/extensions/`:

- **`tests/fixtures/extensions/sample-mv2/`** — Manifest v2 extension (`manifest.json`, `background.js`, `content.js`, `style.css`, `popup.html`) injecting `data-astralis-mv2="active"`, stylesheet rules, and exercising `chrome.runtime`, `chrome.storage.local`, and `chrome.browserAction`.
- **`tests/fixtures/extensions/sample-mv3/`** — Manifest v3 extension (`manifest.json`, `sw.js`, `content.js`, `style.css`, `rules.json`, `popup.html`, `web_accessible.txt`) injecting `data-astralis-mv3="active"`, blocking `/blocked-by-mv3`, upgrading HTTP on `upgrade.example.com`, modifying request/response headers on `/headers-test`, redirecting `/redirect-me`, and exposing `web_accessible.txt` to scoped web origins via `web_accessible_resources`.
