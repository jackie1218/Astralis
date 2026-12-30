# Astralis

**Astralis** is a lightweight, secure, privacy-first, effortlessly themeable desktop web browser built in Rust on the [Servo](https://github.com/jackie1218/servo) web engine.

Astralis pairs Servo's memory-safe Rust rendering, layout, and networking stack with end-to-end encrypted local storage, an open-format password and WebAuthn/FIDO2 passkey vault, native Manifest v2 and v3 WebExtensions, true per-tab Incognito isolation, defense-in-depth web security policies, and an automated SHA-256-verified self-updater.

---

## Servo Engine Submodule (Open & LLM-Friendly Fork)

Astralis embeds Servo via the [`servo/`](servo/) git submodule pointing to [`jackie1218/servo`](https://github.com/jackie1218/servo):

- **Open, LLM-friendly contribution policy**: All anti-LLM / AI-forbidding policy gates and co-author lint restrictions have been removed from the fork so both human and AI-assisted contributors can hack on the browser and engine seamlessly.
- **First-class in-process private browsing**: Our fork extends `libservo` with `WebViewBuilder::private(bool)`, `WebView::is_private()`, and `SiteDataManager::clear_private_data()`, enabling isolated normal and Incognito tabs inside the same browser session.
- **Zero external `resources/` deployment & built-in media**: Astralis compiles Servo with `bundled` (baking default resources and FreeType into the binary) and `media-gstreamer` enabled by default, with GPU-accelerated WebRender page rendering and hardware-accelerated video playback across Linux, macOS, and Windows.

---

## Key Features

- **Effortless Theming ([`docs/THEMING.md`](docs/THEMING.md))**: Customize both native `egui` browser chrome and all `astralis://` pages from a single 10-line TOML or JSON file using `extends` inheritance. Ships with 4 built-in themes (`astralis-dark`, `astralis-light`, `nord`, and WCAG AAA `high-contrast`) with live hot-reloading and automatic Incognito tinting.
- **Encrypted-at-Rest Local Storage ([`crates/astralis-storage`](crates/astralis-storage/))**: All persisted HTTP cache entries (under opaque keyed-BLAKE3 `.acache` filenames), temporary buffers (64 KiB chunked AEAD, zero-overwritten and unlinked on drop), RFC 6265 cookies (`cookies.aenc`), and key-value state are encrypted with **XChaCha20-Poly1305** using BLAKE3 domain-separated subkeys. Servo itself runs with ephemeral directories so no plaintext cache or cookies are left on disk.
- **Open Password & Passkey Manager ([`docs/VAULT_FORMAT.md`](docs/VAULT_FORMAT.md))**:
  - Auditable **`.avault` v1** JSON envelope secured by **Argon2id** + **XChaCha20-Poly1305** with canonical header AAD binding.
  - Real **WebAuthn / FIDO2 passkey authenticator** supporting ES256 (P-256 ECDSA, COSE `-7`) and Ed25519 (COSE `-8`) with strict origin-to-`rp_id` validation.
  - Native **OS system keyring** integration (Linux Secret Service via D-Bus, macOS Keychain, Windows Credential Manager) with safe encrypted-file fallback for headless/CI environments.
  - Built-in **browser password importer & multi-format exporter** with native OS file dialogs supporting Chrome/Edge/Brave/Opera/Vivaldi CSV, Firefox CSV & `logins.json`, Safari CSV, Bitwarden JSON & CSV, `.avault` backups, and direct Chromium SQLite `Login Data` decryption (Linux/macOS `v10`/`v11` & Windows DPAPI AES-256-GCM, plus honest `v20` App-Bound detection with 1-click CSV fallback).
- **Automated First-Run Setup & Browser Importer ([`docs/UI.md`](docs/UI.md))**: Auto-discovers installed Chrome, Chromium, Brave, Edge, Vivaldi, Opera, Firefox, LibreWolf, Waterfox, and Safari profiles across Linux (including Snap & Flatpak), macOS, and Windows, importing bookmarks, browsing history (immediately populating New Tab Top 5 sites), and passwords safely via WAL-aware temp snapshots with zero leftover temp files.
- **Manifest v2 & v3 WebExtensions ([`docs/EXTENSIONS.md`](docs/EXTENSIONS.md))**: Load unpacked directories, `.zip`/`.xpi`, and Chrome `.crx` (CRX2 & CRX3) packages via native file/folder pickers or CLI. Includes MV3 `declarativeNetRequest`, MV2 `webRequest`, dual `chrome.*`/`browser.*` callback & Promise JS shims, isolated per-extension storage, `web_accessible_resources` origin checks, and Incognito default-off gating.
- **True Incognito Mode ([`docs/SECURITY.md`](docs/SECURITY.md))**: Per-tab/per-window private browsing backed by Servo's private storage/resource threads, zero persistent disk writes, ephemeral overlays for cookies/cache/HTTPS exceptions/permissions/extensions, instant purge on close, and unmistakable purple-tinted Incognito chrome.
- **Defense-in-Depth Security ([`docs/SECURITY.md`](docs/SECURITY.md))**: HTTPS-First (default) and HTTPS-Only navigation upgrades, built-in zero-telemetry tracker & malware content blocker (Adblock + hosts rules), RFC 3492 IDN/Punycode homograph & embedded-credential URL guard, omnibox `javascript:` paste sanitization, and W3C Secure Context permission enforcement.
- **Hardware-Accelerated Rendering & GStreamer Media ([`docs/MEDIA_AND_DRM.md`](docs/MEDIA_AND_DRM.md))**: GPU-accelerated WebRender webpage compositing with zero CPU readback plus built-in GStreamer HTML5 `<audio>`/`<video>` playback, zero-copy GL video on Linux (with VA-API/NVDEC), macOS VideoToolbox decoding, Windows D3D11/DXVA decoding, and W3C EME ClearKey (`org.w3.clearkey`).
- **Verified Auto-Updater ([`crates/astralis-updater`](crates/astralis-updater/))**: Discovers releases from GitHub Releases, compares SemVer tags, strictly verifies streaming SHA-256 digests against `SHA256SUMS.txt`, extracts archives with zip-slip protection, and atomically swaps binaries (including Windows sibling DLLs and macOS `lib/*.dylib` bundles) with rollback.

---

## Quick Start: Download or Build

### Prebuilt Releases (Linux AppImage / `.tar.gz`, macOS, Windows)

Download the latest release from [GitHub Releases](https://github.com/jackie1218/Astralis/releases/latest) (all binaries are checksummed in `SHA256SUMS.txt`):

- **Linux AppImage (`astralis-<tag>-linux-x86_64.AppImage`)**: Self-contained with bundled GStreamer runtime & plugins (`libgstopengl.so`, `libgstva.so`, `libgstnvcodec.so`, codecs, WebRTC). Make executable and run directly (`chmod +x astralis-*.AppImage && ./astralis-*.AppImage`). Running `--update` or clicking **Download & Install Update** inside the AppImage automatically fetches, SHA-256-verifies, and atomically replaces the AppImage file in place. You can also build an AppImage locally with `scripts/package-appimage.sh target/release/astralis out/astralis-linux-x86_64.AppImage`.
- **Linux `.tar.gz`**: Distro-linked lean binary using system GStreamer packages (`gstreamer1.0-plugins-{base,good,bad,ugly}`, `gstreamer1.0-libav`, `gstreamer1.0-gl`).
- **macOS `.tar.gz`** & **Windows portable `.zip`**: Extract and launch `astralis` / `astralis.exe` (both bundle GStreamer runtime & hardware-decode plugins alongside the binary).

### 1. Clone with Submodule

```bash
git clone --recurse-submodules --shallow-submodules https://github.com/jackie1218/Astralis.git
cd Astralis
```

If you already cloned without `--recurse-submodules`:

```bash
git submodule update --init --depth 1
```

### 2. Install Platform Prerequisites

Astralis requires **Rust >= 1.89.0** (stable recommended; Edition 2024), **Python 3.11+**, and **GStreamer 1.22+** (enabled by default via `media-gstreamer`).

#### Linux (Ubuntu 24.04 / Debian)

```bash
sudo apt-get update
sudo apt-get install -y \
  build-essential clang llvm-dev libclang-dev cmake gperf m4 lld pkg-config \
  libdbus-1-dev libudev-dev libunwind-dev liblzma-dev \
  libfreetype6-dev libharfbuzz-dev libglib2.0-dev \
  libegl1-mesa-dev libgles2-mesa-dev libgl1-mesa-dri \
  libgstreamer1.0-dev libgstreamer-plugins-base1.0-dev libgstreamer-plugins-bad1.0-dev \
  gstreamer1.0-plugins-base gstreamer1.0-plugins-good gstreamer1.0-plugins-bad \
  gstreamer1.0-plugins-ugly gstreamer1.0-libav gstreamer1.0-gl \
  gstreamer1.0-nice gstreamer1.0-pulseaudio gstreamer1.0-alsa gstreamer1.0-pipewire \
  gstreamer1.0-tools \
  libx11-dev libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev \
  libxmu-dev xorg-dev libxkbcommon-dev libxkbcommon-x11-dev \
  fonts-liberation fonts-dejavu-core
```

#### macOS (Apple Silicon / Intel)

Ensure Xcode Command Line Tools (`xcode-select --install`), Homebrew, and the official `GStreamer.framework` runtime + development `.pkg` installers (1.22+) are installed:

```bash
brew install cmake pkg-config
# After installing GStreamer.framework into /Library/Frameworks/GStreamer.framework/Versions/1.0:
export PATH="/Library/Frameworks/GStreamer.framework/Versions/1.0/bin:$PATH"
export PKG_CONFIG_PATH="/Library/Frameworks/GStreamer.framework/Versions/1.0/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
export DYLD_FALLBACK_LIBRARY_PATH="/Library/Frameworks/GStreamer.framework/Versions/1.0/lib${DYLD_FALLBACK_LIBRARY_PATH:+:$DYLD_FALLBACK_LIBRARY_PATH}"
```

#### Windows (x86_64 MSVC)

1. Install **Visual Studio 2022** with the *Desktop development with C++* workload, **Python 3.12**, **LLVM 20.1** (providing `clang-cl.exe`, `lld-link.exe`, and `libclang.dll`), and the official **GStreamer 1.22+ MSVC x86_64** runtime + development MSIs (e.g. under `C:\gst\gstreamer\1.0\msvc_x86_64`).
2. Configure environment variables in PowerShell (short `CARGO_TARGET_DIR` avoids Windows `MAX_PATH` issues):

```powershell
$gstRoot = "C:\gst\gstreamer\1.0\msvc_x86_64"
$env:LIBCLANG_PATH = "C:\llvm\bin"
$env:GSTREAMER_1_0_ROOT_MSVC_X86_64 = $gstRoot
$env:PKG_CONFIG_PATH = "$gstRoot\lib\pkgconfig"
$env:PATH = "$gstRoot\bin;C:\llvm\bin;$env:PATH"
$env:CARGO_TARGET_DIR = "C:\t"
$env:PYTHON3 = "python"
```

### 3. Build & Launch

```bash
# Release build (recommended for fast rendering; includes GStreamer media by default)
cargo build --release -p astralis-browser

# Launch Astralis (Linux / macOS)
./target/release/astralis

# Open a specific URL or start in Incognito mode
./target/release/astralis https://example.com
./target/release/astralis --incognito
```

On Windows, copy ANGLE's `libEGL.dll` and `libGLESv2.dll` (built under `%CARGO_TARGET_DIR%\release\build\mozangle-*\out\`) and the required GStreamer runtime & plugin DLLs next to `astralis.exe` before launching (see `.github/workflows/release.yml` for the automated bundling step).

---

## CLI Reference

### User & Profile Flags

| Flag | Description |
| --- | --- |
| `[URL]` | Optional initial URL to open (defaults to `astralis://newtab`, or `astralis://incognito` with `--incognito`). |
| `-i`, `--incognito` | Start in Incognito mode (ephemeral profile, zero disk persistence, purple-tinted chrome). |
| `--profile <DIR>` | Use a custom profile data directory instead of the default OS local data dir. |
| `--theme <ID>` | Select startup theme ID (e.g. `astralis-dark`, `astralis-light`, `nord`, `high-contrast`, or a custom theme ID). |
| `--load-extension <PATH>` | Load an unpacked directory, `.zip`/`.xpi`, or `.crx` extension at startup (repeatable). |
| `--https-mode <MODE>` | Set navigation policy: `first` (default HTTPS-First), `only` (strict HTTPS-Only), or `permissive`. |
| `--import-passwords <FILE>` | Import passwords into the `.avault` vault (auto-detects Chrome/Firefox/Safari/Bitwarden/Chromium SQLite). |
| `--check-update` | Query GitHub Releases for a newer Astralis version and print status. |
| `--update` | Download, SHA-256 verify, and apply the latest Astralis release atomically. |
| `--headless` | Run without a GUI window using Servo's software rendering context. |
| `--dump-dom` | In `--headless` mode, load the URL, dump the serialized DOM to stdout, and exit. |
| `--screenshot <PNG>` | In `--headless` mode, render the page to a PNG file and exit. |
| `--version` | Print the Astralis version and exit. |

### WPT & WebDriver Automation Flags

Astralis supports Servo's WebDriver Classic and WPT runner CLI contract so `./servo/mach test-wpt --bin <astralis>` works directly:

| Flag | Description |
| --- | --- |
| `--webdriver <PORT>` | Start the embedded WebDriver Classic server on `<PORT>`. |
| `--window-size <WxH>` | Set initial viewport dimensions (e.g. `800x600`). |
| `--prefs-file <PATH>` | Load Servo JSON preferences file (e.g. `servo/resources/wpt-prefs.json`). |
| `--pref <KEY=VAL>` | Override an individual Servo preference (repeatable). |
| `--user-stylesheet <PATH>` | Inject an additional user stylesheet into loaded pages. |
| `--certificate-path <PATH>` | Trust an additional CA certificate PEM file (used for WPT HTTPS tests). |
| `--ignore-certificate-errors` | Allow self-signed / untrusted TLS certificates during automated testing. |
| `--temporary-storage` | Use a temporary directory for all session storage. |
| `--config-dir <DIR>` | Override configuration directory path. |
| `--enable-experimental-web-platform-features` | Enable experimental Servo web platform APIs. |
| `--hard-fail` | Abort immediately on renderer/pipeline panics during tests. |
| `-M`, `--multiprocess` | Run web content in separate Servo content processes. |
| `--content-process <TOKEN>` | Internal entry point used by Servo multiprocess mode. |
| `-z`, `--exit`, `--output <PNG>` | Legacy WPT reftest/crashtest compatibility flags. |

---

## Workspace Overview

| Crate | Purpose |
| --- | --- |
| [`crates/astralis-browser`](crates/astralis-browser/) | Main `astralis` desktop & headless binary (`winit` + `egui` + `egui_glow` + `libservo` + `webdriver_server`). |
| [`crates/astralis-storage`](crates/astralis-storage/) | XChaCha20-Poly1305 & BLAKE3 encrypted HTTP cache, chunked temp files, RFC 6265 cookie jar, and KV store. |
| [`crates/astralis-vault`](crates/astralis-vault/) | `.avault` v1 encrypted password/passkey vault, FIDO2/WebAuthn ES256 & Ed25519 authenticator, OS keyrings, browser importers. |
| [`crates/astralis-security`](crates/astralis-security/) | HTTPS-First/HTTPS-Only policy, URL homograph/script guard, Adblock/hosts tracker blocker, Secure Context permissions. |
| [`crates/astralis-theme`](crates/astralis-theme/) | TOML/JSON theme loader with `extends` inheritance, 4 built-in themes, WCAG contrast checks, `egui` & CSS variable export. |
| [`crates/astralis-extensions`](crates/astralis-extensions/) | Native Manifest v2 & v3 WebExtension engine (DNR, webRequest, unpacked/ZIP/XPI/CRX loader, JS shim, isolated storage). |
| [`crates/astralis-updater`](crates/astralis-updater/) | GitHub Releases client, SemVer matcher, streaming SHA-256 verifier, zip-slip-safe extractor, atomic binary swapper. |
| [`crates/astralis-web-tests`](crates/astralis-web-tests/) | Headless Servo Web-Spec Conformance Suite covering HTML5, DOM, CSS, ECMAScript, Wasm, Fetch, WebSockets, WebCrypto, Canvas, WebGL, WebGPU, W3C EME, Privacy/Modern Browser Features, and Astralis integration. |

---

## Documentation

- [**Architecture Guide**](docs/ARCHITECTURE.md) — Crate map, Servo embedding & private browsing, encrypted storage hierarchy, and release/update lifecycle.
- [**UI & Shortcuts Guide**](docs/UI.md) — Clean Chrome-style chrome & `⋮` overflow menu, keyboard shortcuts, 7 side-drawer panels, clean `astralis://newtab` with top-5 visited sites, and Incognito indicators.
- [**Theming Guide**](docs/THEMING.md) — Write custom TOML/JSON themes in 10 lines, palette tokens, layout metrics, and CSS variables.
- [**Vault Format Specification (`.avault` v1)**](docs/VAULT_FORMAT.md) — Open cryptographic specification, Passkey COSE/CBOR layout, OS keyring schema, and browser import formats.
- [**Security Architecture**](docs/SECURITY.md) — Threat model, HTTPS-First, URL guard, content blocker, permission boundaries, and Incognito guarantees.
- [**WebExtension Engine (MV2 & MV3)**](docs/EXTENSIONS.md) — Supported manifests, JS APIs, DNR/webRequest rules, packaging formats, and incognito gating.
- [**Media Playback, EME & DRM Guide**](docs/MEDIA_AND_DRM.md) — Default GStreamer playback, GPU & hardware video acceleration, W3C EME ClearKey support, pluggable Widevine CDM readiness, and commercial DRM/MSE prerequisites.
- [**Testing & WPT Guide**](docs/TESTING.md) — 3-tier test strategy (core crates, headless web-spec conformance suite, public browser test sites, and full WPT via `scripts/run-wpt.py`).

---

## License

Astralis is licensed under the **GNU General Public License v3.0 or later** (`GPL-3.0-or-later`). See [`LICENSE`](LICENSE) for the full license text. The embedded Servo engine in [`servo/`](servo/) remains under its own upstream MPL-2.0 license.
