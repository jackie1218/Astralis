# Astralis Architecture

Astralis is structured as an independent Rust Cargo workspace composed of modular, security-focused crates layered on top of the [`servo/`](../servo/) engine submodule ([`jackie1218/servo`](https://github.com/jackie1218/servo)).

---

## 1. Workspace Crate Map

The root [`Cargo.toml`](../Cargo.toml) manages 8 workspace crates while excluding `servo/` from `workspace.members` so Servo resolves its own internal workspace cleanly:

| Crate | Path | Responsibility | Key Types & Entry Points |
| --- | --- | --- | --- |
| `astralis-browser` | [`crates/astralis-browser`](../crates/astralis-browser/) | Desktop & headless browser application binary (`astralis`), Servo lifecycle, UI chrome, custom protocols, WebDriver | `cli`, `profile::BrowserProfile`, `protocols`, `engine::BrowserEngine`, `webdriver`, `headless::HeadlessSession`, `ui` |
| `astralis-storage` | [`crates/astralis-storage`](../crates/astralis-storage/) | Encrypted-at-rest persistence using `XChaCha20-Poly1305` and BLAKE3 subkeys | `MasterKey`, `SubKey`, `AeadCipher`, `EncryptedCacheStore`, `EncryptedTempStore`, `EncryptedCookieStore`, `EncryptedKvStore` |
| `astralis-vault` | [`crates/astralis-vault`](../crates/astralis-vault/) | `.avault` v1 credential vault, WebAuthn/FIDO2 passkey authenticator, OS keyring integration, browser password importers | `Vault`, `VaultEnvelope`, `create_credential`, `get_assertion`, `AutoKeyring`, `VaultKeyringHelper`, `import_file` |
| `astralis-security` | [`crates/astralis-security`](../crates/astralis-security/) | Navigation, URL, subresource, and permission enforcement | `HttpsFirstPolicy`, `UrlSecurityGuard`, `SecurityBadge`, `ContentBlocker`, `PermissionManager` |
| `astralis-theme` | [`crates/astralis-theme`](../crates/astralis-theme/) | Declarative TOML/JSON theming, inheritance, WCAG contrast checks, `egui` visuals & CSS variables | `ThemeManager`, `ThemeDefinition`, `ThemePalette`, `ThemeMetrics`, `ColorHex`, `ChromeColors` |
| `astralis-extensions` | [`crates/astralis-extensions`](../crates/astralis-extensions/) | Manifest v2 & v3 WebExtension loader, DNR/webRequest network engine, JS API shim, isolated storage | `ExtensionRegistry`, `ExtensionManifest`, `DnrEngine`, `MatchPattern`, `load_from_path`, `build_content_script_bundle` |
| `astralis-updater` | [`crates/astralis-updater`](../crates/astralis-updater/) | GitHub Releases updater with streaming SHA-256 verification and atomic binary replacement | `AutoUpdater`, `PlatformTarget`, `UpdateConfig`, `verify_file_sha256`, `extract_archive`, `apply_update`, `cleanup_old_binary` |
| `astralis-web-tests` | [`crates/astralis-web-tests`](../crates/astralis-web-tests/) | Headless Servo Web-Spec Conformance Suite (7 parallel OS test binaries + dual-origin local HTTP/WS server) | `SpecSuiteRunner`, `LocalTestServer`, `tests/spec_*.rs` |

---

## 2. High-Level System & Data Flow

```mermaid
flowchart TD
    User["User Input / CLI / WebDriver"] --> UI["astralis-browser UI (winit + egui + egui_glow) or HeadlessRunner"]
    UI --> Engine["BrowserEngine & AstralisWebViewDelegate"]

    subgraph Policies["Security & Extension Gateways"]
        HTTPS["astralis-security: HttpsFirstPolicy & UrlSecurityGuard"]
        Blocker["astralis-security: ContentBlocker & PermissionManager"]
        Ext["astralis-extensions: ExtensionRegistry (MV2/MV3 DNR + Content Scripts)"]
    end

    Engine -->|"request_navigation"| HTTPS
    Engine -->|"load_web_resource"| Ext
    Engine -->|"load_web_resource"| Blocker
    Engine -->|"request_permission"| Blocker

    subgraph ServoSub["Servo Submodule (jackie1218/servo)"]
        LibServo["libservo (Servo, WebView, RenderingContext)"]
        Protocols["ProtocolRegistry (astralis://, chrome-extension://, astralis-rpc://)"]
        UCM["UserContentManager (Extension JS/CSS + WebAuthn Bridge)"]
        WD["servo-webdriver-server (WPT / WebDriver Classic)"]
        SiteData["SiteDataManager (Public & Private Storage Threads)"]
    end

    Engine --> LibServo
    LibServo --- Protocols
    LibServo --- UCM
    LibServo --- SiteData
    User -.->|"--webdriver PORT"| WD
    WD --> LibServo

    subgraph EncryptedState["Encrypted Local Persistence"]
        Keyring["OS Keyring (Secret Service / Keychain / CredMgr)"]
        Storage["astralis-storage (XChaCha20-Poly1305 Cache, Cookies, Temp, KV)"]
        Vault["astralis-vault (.avault v1 Passwords & ES256/Ed25519 Passkeys)"]
        Theme["astralis-theme (Built-in & Custom TOML/JSON Themes)"]
        Updater["astralis-updater (GitHub Releases + SHA256SUMS.txt)"]
    end

    Keyring --> Storage
    Keyring --> Vault
    Engine <-->|"Cookie Sync & Cache Stats"| Storage
    Protocols <-->|"WebAuthn & Extension RPC"| Vault
    Protocols <--> Ext
    UI <--> Theme
    UI <--> Vault
    UI <--> Updater
```

---

## 3. Servo Embedding & Private Browsing Integration

### Outer Workspace & Build Configuration

Astralis depends on `servo/components/servo` (`libservo`), `servo/components/allocator`, and `servo/components/webdriver_server` via workspace path dependencies in [`Cargo.toml`](../Cargo.toml). Because Cargo does not inherit `.cargo/config.toml` or `[profile.*]` blocks from path dependencies, Astralis mirrors the required Servo settings in:

- [`.cargo/config.toml`](../.cargo/config.toml): Configures `lld-link.exe` and `clang-cl.exe` for Windows MSVC targets, `MACOSX_DEPLOYMENT_TARGET = "13.0"`, `SERVO_STYLE_THREAD_STACK_SIZE_KB = "8192"`, and `AARCH64_UNKNOWN_LINUX_GNU_JEMALLOC_SYS_WITH_LG_PAGE = "16"`.
- [`Cargo.toml`](../Cargo.toml): Mirrors Servo's per-package profile optimizations (`servo-script` `codegen-units = 16` to avoid Windows >4 GiB `.rlib` link limits, `opt-level = 3` for `crypto-bigint`/`sha1`/`sha2` for fast WebCrypto in dev builds) and defines `checked-release`, `medium`, and `production` profiles.

Default Cargo features on `astralis-browser` enable `default_web_features` (WebGL, WebGPU, WebXR, SubtleCrypto, Brotli compression streams, Clipboard, Geolocation), `bundled` (baked-in Servo resources + FreeType), `devtools`, `js_jit`, `media-gstreamer` (GStreamer HTML5 audio/video & WebRTC media stack), `multiprocess`, and `jemalloc` (plus `servo/no-wgl` on Windows for ANGLE EGL/GLESv2).

### Headed vs. Headless Rendering & Hardware Acceleration

- **Headed Desktop Mode**: Creates a `winit 0.30` window and hardware-accelerated Servo `WindowRenderingContext` (`EGL` on Linux Wayland/X11, Metal-backed Core OpenGL on macOS, ANGLE D3D11 on Windows), initializes GL-accelerated media playback (`Servo::initialize_gl_accelerated_media_for_window`) with `media_glvideo_enabled = true` in single-process mode, derives a GPU `OffscreenRenderingContext` (`offscreen_context(size)`), and shares its `glow` OpenGL context with `egui_glow 0.38`. Each frame, WebRender paints on GPU into the FBO, performs a GPU-to-GPU `glBlitFramebuffer` into the window surface with zero CPU readback, and composites `egui` chrome before swapping buffers. Live `GL_RENDERER`/`GL_VENDOR`/`GL_VERSION` and hardware video acceleration diagnostics are logged on startup and surfaced in `astralis://settings` and the System drawer.
- **Headless Mode (`--headless` & `astralis-web-tests`)**: Uses Servo's pure-software `SoftwareRenderingContext` coupled with a `Mutex`/`Condvar` `EventLoopWaker` (keeping `media_glvideo_enabled = false`) — requiring zero X11, Wayland, or hardware GPU drivers while still exercising real GStreamer media capabilities. Powers `--dump-dom`, `--screenshot`, `--webdriver`, and all automated conformance tests.

### `WebViewDelegate` Interception Pipeline

Every tab registers an `AstralisWebViewDelegate` implementing Servo's `WebViewDelegate`:

1. **`request_navigation`**: Runs `HttpsFirstPolicy::evaluate_navigation_in_context` (upgrading `http://` to `https://` in `HttpsFirst`, blocking in `HttpsOnly`, honoring session/persistent/incognito exceptions) and `UrlSecurityGuard::inspect_navigation` (blocking dangerous schemes and flagging IDN homographs or embedded credentials). Non-incognito navigations are recorded in the encrypted history KV store.
2. **`load_web_resource`**: Evaluates `ExtensionRegistry::evaluate_network_request` (MV3 `declarativeNetRequest` and MV2 `webRequest` block/redirect/upgrade/header rules) followed by `ContentBlocker::should_block`. Blocked requests are canceled cleanly via `load.intercept(...)` and `.cancel()`.
3. **`request_permission`**: Delegates to `PermissionManager`, unconditionally denying sensitive permissions on non-local `http:` origins and isolating Incognito decisions in an ephemeral overlay.
4. **`show_embedder_control` / `hide_embedder_control`**: Tracks active `SimpleDialog` (`Alert`, `Confirm`, `Prompt`) instances for both interactive `egui` modal rendering and WebDriver Classic `HandleUserPrompt` automation.

### Custom Schemes & WebAuthn / Extension Injection

Astralis registers custom Servo `ProtocolHandler`s in `ProtocolRegistry`:

- `astralis://`: Renders internal browser pages (`newtab`, `about`, `settings`, `passwords`, `extensions`, `themes`, `security`, `incognito`, `blocked`) dynamically styled with `ThemeManager::to_css_variables(is_incognito)`.
- `chrome-extension://`, `moz-extension://`, `astralis-extension://`: Resolves packaged extension files via `ExtensionRegistry::resolve_extension_resource`, enforcing MIME types, extension CSP headers, and `web_accessible_resources` origin checks.
- `astralis-rpc://`: Privileged fetchable bridge routing extension `chrome.*`/`browser.*` API calls to `ExtensionRegistry::handle_api_call` and WebAuthn `navigator.credentials.create`/`get` requests to `astralis-vault`'s FIDO2 authenticator.

### True Per-Tab Private Browsing (Incognito)

Upstream Servo allocates separate `public_resource_threads` / `private_resource_threads` and `public_storage_threads` / `private_storage_threads`, but previously hardcoded `is_private = false` when constructing WebViews. Our [`jackie1218/servo`](https://github.com/jackie1218/servo) fork exposes:

- `WebViewBuilder::private(bool)` — attaches the tab to Servo's isolated private constellation/storage/resource threads.
- `WebView::is_private(&self) -> bool` — queries whether a tab is private.
- `SiteDataManager::clear_private_data(&self)` — flushes all private-browsing cookies, localStorage, sessionStorage, and caches on demand.

When the last Incognito tab closes (or the user triggers **Purge Incognito Data**), Astralis calls `servo.site_data_manager().clear_private_data()` together with `profile.clear_incognito()`, wiping all in-memory private state across Servo, `HttpsFirstPolicy`, `PermissionManager`, `ExtensionRegistry`, and `astralis-storage`.

---

## 4. Encrypted-at-Rest Persistence Model

Servo itself is initialized with ephemeral `storage_directory: None` and `cache_directory: None` so the engine never writes plaintext HTTP cache entries or plaintext cookies to disk. Instead, `BrowserProfile` owns all durable state through `astralis-storage` and `astralis-vault`:

```mermaid
flowchart LR
    OSK["OS System Keyring (org.astralis.browser / vault-master-key-<profile>)"] -->|"32-byte secret (or EncryptedFileKeyring fallback)"| MK["MasterKey (Zeroizing<[u8; 32]>)"]
    MK -->|"BLAKE3 derive_key('astralis:cache')"| SK1["SubKey -> EncryptedCacheStore (.acache + index.aenc)"]
    MK -->|"BLAKE3 derive_key('astralis:cookies')"| SK2["SubKey -> EncryptedCookieStore (cookies.aenc)"]
    MK -->|"BLAKE3 derive_key('astralis:kv:*')"| SK3["SubKey -> EncryptedKvStore (history, bookmarks, settings, ext storage)"]
    MK -->|"Per-file random SubKey"| SK4["EncryptedTempStore (64 KiB AEAD chunks, zero-wiped on Drop)"]
    Pass["Vault Master Secret / Passphrase"] -->|"Argon2id (64 MiB, 3 iters, 4 lanes)"| VK["Vault Key -> .avault v1 (XChaCha20-Poly1305 + Canonical AAD)"]
```

Key guarantees:
- **Authenticated Encryption Everywhere**: Every blob uses `XChaCha20-Poly1305` (192-bit random nonce + 128-bit Poly1305 tag) with versioned framing and AAD binding.
- **No Plaintext Metadata Leakage**: `EncryptedCacheStore` derives opaque `.acache` filenames via keyed BLAKE3 so cached URLs cannot be recovered from directory listings.
- **Atomic & Restricted Writes**: Persistent encrypted files are written to sibling temporary files, synced, and atomically renamed with POSIX mode `0600` (and `0700` profile directories).
- **Zeroization**: All key wrappers (`MasterKey`, `SubKey`) and decrypted buffers use `zeroize::Zeroizing` to scrub memory on drop.

See [`docs/VAULT_FORMAT.md`](VAULT_FORMAT.md) and [`docs/SECURITY.md`](SECURITY.md) for cryptographic specifications and threat modeling.

---

## 5. Release & Auto-Update Lifecycle

Every push to `main` (or explicit `v*` tag push) automatically builds, packages, signs with SHA-256 checksums, and publishes cross-platform binaries consumed directly by `astralis-updater`:

```mermaid
sequenceDiagram
    participant Dev as Push to main / Tag v*
    participant Tag as release.yml: prepare-tag
    participant Build as release.yml: build-release (Linux / macOS / Windows)
    participant Pub as release.yml: publish-release
    participant GH as GitHub Releases (jackie1218/Astralis)
    participant App as Astralis Browser (astralis-updater)

    Dev->>Tag: Trigger Release workflow
    Tag->>Tag: Read Cargo.toml version & git tags; auto-increment patch if needed
    Tag->>GH: Push annotated tag vX.Y.Z
    Tag->>Build: Pass tag output to 3-OS matrix
    Build->>Build: cargo build --release -p astralis-browser
    Build->>Build: Package astralis-<tag>-<target>.{tar.gz,zip} (+ ANGLE DLLs on Windows)
    Build->>Pub: Upload platform archives
    Pub->>Pub: sha256sum astralis-* > SHA256SUMS.txt
    Pub->>GH: gh release create vX.Y.Z (archives + SHA256SUMS.txt)

    App->>GH: AutoUpdater::check_for_update() (HTTPS via hyper-rustls + aws-lc-rs)
    GH-->>App: Latest release JSON + matching platform asset + SHA256SUMS.txt
    App->>GH: download_and_verify() (fetch SHA256SUMS.txt first, stream archive)
    App->>App: Constant-time SHA-256 verify (reject & delete on mismatch)
    App->>App: extract_archive() (zip-slip & symlink escape protection)
    App->>App: apply_update() (Unix atomic rename / Windows .old swap + rollback)
    App->>App: Next launch: cleanup_old_binary() removes leftover .old backups
```

### Expected Release Asset Matrix

| Platform | GitHub Actions Runner | Release Asset Filename | Packaged Contents |
| --- | --- | --- | --- |
| Linux x86_64 | `ubuntu-24.04` | `astralis-<TAG>-linux-x86_64.tar.gz` | `astralis`, `LICENSE`, `README.md` (links system GStreamer) |
| Linux x86_64 (AppImage) | `ubuntu-24.04` | `astralis-<TAG>-linux-x86_64.AppImage` | `astralis` + bundled GStreamer runtime, curated plugins (`libgstopengl.so`, `libgstva.so`, `libgstnvcodec.so`, codecs, WebRTC), `gst-plugin-scanner`, desktop metadata |
| macOS arm64 | `macos-15` | `astralis-<TAG>-macos-aarch64.tar.gz` | `astralis`, ad-hoc codesigned `lib/*.dylib` (GStreamer runtime + plugins incl. `libgstapplemedia.dylib`), `LICENSE`, `README.md` |
| Windows x86_64 | `windows-2022` | `astralis-<TAG>-windows-x86_64.zip` | `astralis.exe`, `libEGL.dll`, `libGLESv2.dll`, GStreamer runtime & plugin DLLs (incl. `gstd3d11.dll`), MSVC CRT DLLs (if present), `LICENSE`, `README.md` |
| All Platforms | `publish-release` | `SHA256SUMS.txt` | GNU `sha256sum` manifest verified by `astralis-updater::verify::parse_sha256sums` |
