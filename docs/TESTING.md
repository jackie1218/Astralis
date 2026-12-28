# Astralis Testing & Web-Spec Conformance Guide

Astralis uses a **3-tier testing architecture** to ensure rock-solid cryptographic/security invariants, comprehensive web-standards conformance on every PR, and scalable execution against the upstream Web Platform Tests (WPT) suite.

---

## Testing Strategy Overview

| Tier | Scope | Tooling / Entry Point | Target Runtime | Where It Runs |
| --- | --- | --- | --- | --- |
| **Tier 1** | Core Rust crates (crypto, vault, security, theming, extensions, updater, browser unit tests) | `cargo test` + `cargo clippy -- -D warnings` | ~1–2 min | Every push & PR (`ci.yml` `check-core` + 3-OS matrix) |
| **Tier 2** | Headless Servo Web-Spec Conformance, Compliance & Regression Suite | `cargo test -p astralis-web-tests` (13 parallel OS test binaries) | ~2–4 min | Every push & PR on Linux (`ci.yml` `build-and-test`) |
| **Tier 3** | Upstream Web Platform Tests (WPT) against the real `astralis` binary via WebDriver Classic | `python3 scripts/run-wpt.py` -> `./servo/mach test-wpt --bin <astralis>` | ~5–15 min (curated) / 10-shard matrix (full) | Weekly schedule & on-demand (`wpt.yml`) |

---

## Tier 1: Core Workspace Crate Tests

Run fast Clippy and unit/integration tests across all 6 core crates without waiting for a full Servo compile:

```bash
cargo clippy \
  -p astralis-storage \
  -p astralis-vault \
  -p astralis-security \
  -p astralis-theme \
  -p astralis-updater \
  -p astralis-extensions \
  --all-targets -- -D warnings

cargo test \
  -p astralis-storage \
  -p astralis-vault \
  -p astralis-security \
  -p astralis-theme \
  -p astralis-updater \
  -p astralis-extensions
```

### What Tier 1 Verifies

- **`astralis-storage`**: `XChaCha20-Poly1305` roundtrips & tamper rejection, BLAKE3 subkey domain separation, encrypted HTTP cache opaque filenames & LRU eviction, 64 KiB chunked temp file reordering/truncation detection & zero-wipe on drop, RFC 6265 encrypted cookie matching, encrypted KV persistence & ephemeral Incognito stores.
- **`astralis-vault`**: `.avault` v1 save/open/wrong-passphrase/header-AAD-tamper rejection, real ES256 (P-256) & Ed25519 WebAuthn/FIDO2 passkey create -> assert -> cryptographic verify + origin spoof rejection + `sign_count` increment, OS/encrypted-file/auto keyring backends, and all 8 browser password importers (including synthetic SQLite `Login Data` with `v10`/`v11` encryption).
- **`astralis-security`**: HTTPS-First / HTTPS-Only upgrades, failure interstitials, Incognito non-persistence, RFC 3492 IDN/Punycode homograph detection, embedded credential & `javascript:` paste guards, mixed content decisions, Adblock/hosts tracker blocking with `$third-party` & `@@` exceptions, and W3C Secure Context permission denial on non-local HTTP.
- **`astralis-theme`**: `#RGB`/`#RGBA`/`#RRGGBB`/`#RRGGBBAA` parsing, multi-level `extends` inheritance & cycle detection, WCAG AAA (>= 7:1) contrast enforcement on `high-contrast`, live switching, `egui::Visuals` & CSS variable generation.
- **`astralis-extensions`**: Strict MV2 & MV3 manifest parsing & cross-version rejection, Chrome match patterns & globs, MV3 `declarativeNetRequest` + MV2 `webRequest` rule evaluation, unpacked / `.zip` / `.xpi` / CRX2 / CRX3 loading with zip-slip protection, JS shim generation, WAR origin enforcement, and Incognito default-off / split-mode isolation (validated against runnable fixtures in [`tests/fixtures/extensions/`](../tests/fixtures/extensions/)).
- **`astralis-updater`**: SemVer tag parsing, 6-platform asset resolution, `SHA256SUMS.txt` parsing & constant-time verification, zip-slip & symlink-escape rejection, and end-to-end live mock GitHub Releases server tests covering `.tar.gz` and `.zip` download, verification, atomic swap, and rollback.

To also run `astralis-browser` unit tests (CLI parsing, omnibox resolution, top-5 most visited site ranking, protocol HTML generation, Media & DRM status detection, profile persistence):

```bash
cargo test -p astralis-browser
```

---

## Tier 2: Headless Servo Web-Spec Conformance Suite (`astralis-web-tests`)

`astralis-web-tests` boots real headless Servo instances using `SoftwareRenderingContext` (requiring no X11, Wayland, or hardware GPU) against an in-process **dual-origin HTTP + WebSocket test server** (`127.0.0.1` on two independent ports for genuine cross-origin CORS, CSP, and cookie verification).

### Running Tier 2 Locally

```bash
# Release mode (recommended — much faster JS/WebCrypto/layout execution)
cargo test --release -p astralis-web-tests

# Run a single web-spec domain or compliance binary
cargo test --release -p astralis-web-tests --test browser_features_compliance
cargo test --release -p astralis-web-tests --test webgpu_compliance
cargo test --release -p astralis-web-tests --test css_compliance
cargo test --release -p astralis-web-tests --test html5_compliance
cargo test --release -p astralis-web-tests --test webgl_compliance
cargo test --release -p astralis-web-tests --test wasm_compliance
cargo test --release -p astralis-web-tests --test spec_crypto_security
```

### Process Isolation Design (SpiderMonkey Invariant)

Servo's `ServoBuilder::build()` initializes process-global SpiderMonkey state (`script::init()`), so only one `Servo` runtime may be created per OS process. `astralis-web-tests` solves this cleanly by structuring each web-spec domain as its own Cargo integration test binary (`tests/spec_*.rs` and `tests/*_compliance.rs`) with a single `#[test]` entry point (`SpecSuiteRunner`) that runs all specs in that domain sequentially on fresh `WebView`s.

Because Cargo executes separate `tests/*.rs` binaries in separate OS processes, `cargo test -p astralis-web-tests` runs all 13 domains **in parallel across CPU cores** with zero SpiderMonkey double-init conflicts and no `--test-threads=1` requirement.

### Covered Web-Spec Domains (13 Integration Binaries)

#### Deep Spec Compliance & Regression Suites (6 Binaries)

| Test Binary | Web Specifications & Regressions Verified |
| --- | --- |
| `browser_features_compliance` | **Browser Capability & Privacy Matrix** (modeled on `https://thetest.com/tests/browser` and `https://testyourbrowser.com/`): `navigator.deviceMemory` quantization (`{0.25, 0.5, 1, 2, 4, 8}` GiB), `navigator.hardwareConcurrency`, `navigator.globalPrivacyControl` + `Sec-GPC: 1` HTTP header propagation, `navigator.doNotTrack`, `navigator.maxTouchPoints`, `CompressionStream`/`DecompressionStream` round-trip, `BroadcastChannel`, `URLPattern`, `Sanitizer`, `Geolocation`, `Notification`, `WakeLock`, `navigator.mediaCapabilities.decodingInfo()`, `navigator.permissions.query({ name: 'clipboard-read' })`, HTML5 `HTMLElement.draggable` defaults & reflection, non-hanging `RTCPeerConnection.createOffer()` settlement, Async Clipboard `readText()` `NotAllowedError` security gate without transient user activation, unprompted `window.open()` popup blocking, and full **W3C EME** (`org.w3.clearkey` license request -> JWK `update()` -> `keyStatuses` -> `close()` lifecycle plus honest `NotSupportedError` for `com.widevine.alpha`). |
| `webgpu_compliance` | **WebGPU & SpiderMonkey Performance Regressions**: WGSL abstract-float math builtins (`mix`, `smoothstep`, `transpose`) compilation + pixel readback, multi-frame batched `GPUCanvasContext` swapchain ring reuse & 240 `queue.writeBuffer` staging-belt updates, batched `GPUComputePassEncoder` storage buffer readback, and SpiderMonkey x86-64 AVX2 `indexOf` + FP loop transition regression guard. |
| `css_compliance` | **WebAssembly Feature Status (`webassembly.org/features/`) layout regressions**: viewBox-only SVG `<img>` (`max-width: 100%; max-height: 26px; height: auto;`) aspect-ratio preservation inside block, flex, and CSS Grid (`display: contents`, `width: min-content; min-width: 100%`) without column blow-up; inline `<svg viewBox="0 0 24 24"><path .../></svg>` inside `.icon` with `width: auto; height: 100%` and inherited CSS `fill` (geometry + live screenshot RGBA verification); HTML `<table>` (`colspan`/`rowspan`, `table-layout: fixed`/`auto`, `border-collapse`) & Grid (`display: contents`, `grid-column: 1 / -1`, `minmax()`, `repeat(calc(...), 1fr)`, `subgrid` detection). **Broad CSS coverage**: Flexbox (direction, wrap, grow/shrink/basis, gap, alignment, `order`), CSS Grid (explicit/implicit tracks, `grid-template-areas`, `auto-fit`/`auto-fill`, alignment, gap), Positioning (`relative`/`absolute`/`fixed`/`sticky`, `z-index` stacking contexts), Box Model (`border-box`/`content-box`, `aspect-ratio`, `min`/`max` precedence, margin collapsing), Selectors Level 4 (`:is()`, `:where()`, `:not()`, `:has()`, `:nth-child(An+B of S)`, attribute selectors, combinators), Cascade & Values (`@layer`, `--var`/`var()` fallbacks, `calc()`/`min()`/`max()`/`clamp()`, `color-mix()`, `rgb(r g b / a)`, `@media`, `@supports`), and Visuals (`transform: translate/scale/rotate`, `opacity`, `border-radius`, `overflow: hidden/auto`, `filter`, `clip-path`). |
| `html5_compliance` | Semantic HTML5 landmarks (`<header>`, `<nav>`, `<main>`, `<article>`, `<section>`, `<aside>`, `<footer>`), `<details>`/`<summary>`, `<dialog>` (`show`/`showModal`/`close`/`returnValue`); Forms & Constraint Validation API (`required`, `minlength`/`maxlength`, `pattern`, `type="email"`, `type="number"`, `min`/`max`/`step`, `checkValidity()`, `validity`, `setCustomValidity()`, `FormData`); `<canvas>` 2D API (`fillRect`, paths/`arc`, gradients, transforms, `save`/`restore`, `globalAlpha`, `getImageData` pixel assertions, `toDataURL('image/png')` PNG header validation); `<template>` + `document.importNode`, Shadow DOM + `<slot>` + composed events, Custom Elements (`define`/`whenDefined`/upgrade), `DOMParser`/`XMLSerializer`; and core Web APIs (`History`, `URL`/`URLSearchParams`, `TextEncoder`/`TextDecoder`, `Blob`/`File`/`ArrayBuffer`/`DataView`, `structuredClone` with transfer, `AbortController`/`AbortSignal`, `MutationObserver`, `ResizeObserver`, `MessageChannel`, inline Blob Web Workers, `crypto.getRandomValues` + `SubtleCrypto` `SHA-256`, `Intl.NumberFormat`/`Intl.DateTimeFormat`, `localStorage`/`sessionStorage`, `performance.now()`). |
| `webgl_compliance` | **WebGL 1 (`webgl`)**: context creation, `getParameter` (`VERSION`, `SHADING_LANGUAGE_VERSION`, `RENDERER`, `VENDOR`, `MAX_TEXTURE_SIZE`, `MAX_VERTEX_ATTRIBS`, `MAX_VIEWPORT_DIMS`), `clearColor` + `clear` + scissor test + `readPixels`, GLSL ES 1.00 shader compilation & error reporting, `ARRAY_BUFFER` `drawArrays` + uniform color + alpha blending, indexed drawing (`ELEMENT_ARRAY_BUFFER` + `drawElements`), 2D texture upload (`texImage2D`) + fragment sampler, offscreen framebuffer (`createFramebuffer` + color attachment + render-to-texture sampling), and strict `gl.getError() === gl.NO_ERROR`. **WebGL 2 (`webgl2`)**: context creation with graceful fallback reporting on WebGL1-only drivers, VAO (`createVertexArray`), GLSL ES 3.00 (`#version 300 es`), Uniform Buffer Objects (`UNIFORM_BUFFER` + `std140`), `drawArraysInstanced`, and sized `gl.RGBA8` `texImage2D`. |
| `wasm_compliance` | Real in-page `.wasm` binary modules verifying **Core MVP** (`validate`/`compile`/`instantiate`, `i32`/`i64`/`f32`/`f64` arithmetic & loops, `WebAssembly.Memory` load/store/grow, `WebAssembly.Table` + `call_indirect`, `WebAssembly.Global`, JS imports/exports, `RuntimeError` traps) and a complete **Phase 5 Standardized Features Compliance Matrix** (`webassembly.org/features/`): JS BigInt <-> `i64`, Bulk Memory (`memory.fill`/`memory.copy`), Multi-value returns, Mutable Globals, Non-trapping float-to-int conversions, Sign-extension operators, Reference Types (`externref`/`table.grow`), Fixed-width 128-bit SIMD (`i32x4.add`), Extended Constant Expressions, Tail Calls (`return_call`), Multiple Memories, Exception Handling with `exnref` (`WebAssembly.Tag` + `try_table`/`catch_ref`), Typed Function References (`call_ref`) & GC (`struct.new`/`array.new`), Memory64 (`i64` memory index), Relaxed SIMD (`f32x4.relaxed_madd`), and JS String Builtins (`wasm:js-string`). |

#### Core Web-Spec & Astralis Integration Suites (7 Binaries)

| Test Binary | Web Specifications & Browser Features Verified |
| --- | --- |
| `spec_html_dom` | HTML5 standards vs. quirks mode, `<template>`, `<details>`, form validation & `FormData`, History API (`pushState`/`replaceState`), DOM Tree/`DocumentFragment`/`Range`/`TreeWalker`/`MutationObserver`, open & closed Shadow DOM + `<slot>`, Custom Elements lifecycle callbacks, XPath (`document.evaluate`). |
| `spec_css_layout` | CSS Selectors Level 4 (`:is()`, `:where()`, `:not()`, `:nth-child()`), cascade/specificity/`!important`, CSS Custom Properties (`--var`), Flexbox & 2D CSS Grid computed `getBoundingClientRect()` geometry, positioning & `box-sizing`, CSS Transforms, Media Queries (`matchMedia`), `getComputedStyle`, Constructable/Adopted Stylesheets. |
| `spec_ecmascript_platform` | ES2023+ built-ins (`Promise.allSettled`, `async`/`await`, `Proxy`/`Reflect`, `BigInt`, `Map`/`Set`/`WeakMap`, `Array.prototype.at`/`toSorted`, `structuredClone`), WHATWG `URL` & `URLSearchParams`, `TextEncoder`/`TextDecoder`, microtask vs. timer ordering & `requestAnimationFrame`, WebAssembly compilation & execution, Dedicated Web Workers (`Blob` URL + `postMessage`). |
| `spec_network_storage` | Fetch API (`GET`/`POST`, headers, `Response.clone`, `AbortController`), `XMLHttpRequest`, live WebSocket text & binary echo, WHATWG Streams (`ReadableStream`, `WritableStream`, `TransformStream`, `pipeThrough`), gzip `CompressionStream`/`DecompressionStream`, `localStorage`/`sessionStorage`, `document.cookie` & HTTP `Set-Cookie`, IndexedDB (object stores, indexes, transactions), File API (`Blob`, `File`, `FileReader`, `createObjectURL`). |
| `spec_crypto_security` | `crypto.getRandomValues`, `crypto.randomUUID`, WebCrypto `SubtleCrypto` (`SHA-256`/`SHA-512` NIST vectors, AES-GCM encrypt/decrypt/tamper rejection, HMAC-SHA256, ECDSA P-256 sign/verify, PBKDF2 `deriveBits`), cross-origin CORS allow & deny, Content-Security-Policy nonce enforcement, `Referrer-Policy`, and `window.isSecureContext`. |
| `spec_graphics_events_observers` | Canvas 2D pixel verification (`getImageData`), paths & transforms, inline SVG geometry (`getBBox`), WebGL context initialization, DOM Event capture/bubble/stopPropagation/preventDefault/`CustomEvent`, `ResizeObserver`, `IntersectionObserver`, and Performance & Navigation Timing (`performance.now`, `mark`, `measure`). |
| `spec_astralis_features` | End-to-end Astralis integration inside real Servo `WebView`s: normal vs. Incognito isolation (`WebViewBuilder::private(true)` + `clear_private_data()`), live MV2 & MV3 extension injection + DNR request blocking + `chrome-extension://` WAR access, HTTPS-First + `ContentBlocker` tracker blocking, and `astralis-vault` passkey + `astralis-storage` encrypted persistence verification. |

### Real-World Browser Capability & Benchmark Validation Targets

In addition to deterministic local Tier 2 integration tests, Astralis is regularly validated interactively and via `--webdriver` against public browser test sites and benchmarks:

- **`https://thetest.com/tests/browser`** — Hardware/environment matrix (`hardwareConcurrency`, `deviceMemory`), privacy posture (Global Privacy Control, Mixed Content blocking, Popup Blocker), modern web APIs (WebAssembly, WebGPU, WebAuthn, Compression Streams, Geolocation, WebRTC), and Media Capabilities.
- **`https://testyourbrowser.com/`** — HTML5 capability checks (`HTMLElement.draggable`, Geolocation, Notifications, LocalStorage, IndexedDB, Service Workers, Modern CSS), WebGL 1/2, and non-hanging WebRTC probing.
- **`https://webassembly.org/features/`** — Phase 5 WebAssembly feature compliance and SVG/CSS Grid layout fidelity.
- **Speedometer 3.1 & WebGPU 3D scenes** — DOM/CSS/JS responsiveness and zero-copy GPU frame presentation.

---

## Tier 3: Web Platform Tests (WPT)

Astralis implements Servo's full WPT / WebDriver Classic runner contract (`--webdriver <port>`, `--headless`, `--prefs-file`, `--pref`, `--window-size`, `--certificate-path`, `--ignore-certificate-errors`, `--temporary-storage`, `--hard-fail`, `-M`, and `HOST_FILE`), allowing Servo's vendored WPT suite (`servo/tests/wpt/`) to execute directly against the compiled `astralis` binary via [`scripts/run-wpt.py`](../scripts/run-wpt.py).

### Prerequisites for Running WPT Locally

1. Build `astralis` in release mode:
   ```bash
   cargo build --release -p astralis-browser
   ```
2. Install [`uv`](https://docs.astral.sh/uv/getting-started/installation/) (required by `./servo/mach` to provision its locked Python 3.11 virtual environment).
3. On Linux, install the WPT runtime font set so reftests match expected font metrics:
   ```bash
   sudo apt-get install -y fontconfig fonts-lato fonts-liberation \
     fonts-noto-color-emoji fonts-dejavu-core fonts-noto-cjk fonts-dejavu-extra
   ```

### Curated WPT Suites (`scripts/run-wpt.py`)

Running `python3 scripts/run-wpt.py` with no positional arguments executes Astralis's 15 curated core web-spec directories:

- `url/`
- `encoding/`
- `streams/`
- `dom/nodes/`
- `fetch/api/basic/`
- `webstorage/`
- `cookies/`
- `cors/`
- `WebCryptoAPI/`
- `css/css-flexbox/`
- `css/css-grid/`
- `xhr/`
- `websockets/`
- `wasm/`
- `webdriver/tests/classic/`

### Usage Examples

```bash
# List the curated WPT suites
python3 scripts/run-wpt.py --list-curated

# Preview the exact ./servo/mach test-wpt command without running tests
python3 scripts/run-wpt.py --dry-run

# Run the curated core web-spec suite against target/release/astralis
python3 scripts/run-wpt.py

# Run specific WPT directories or individual test files
python3 scripts/run-wpt.py url/ cookies/ fetch/api/basic/

# Run with an explicit binary, worker count, and JSON report output
python3 scripts/run-wpt.py \
  --bin target/release/astralis \
  --processes 4 \
  --timeout-multiplier 2 \
  --log-wptreport wpt-results/report.json \
  WebCryptoAPI/

# Run Servo's entire enabled WPT suite (shard 1 of 10)
python3 scripts/run-wpt.py --all --total-chunks 10 --this-chunk 1 --chunk-type id_hash
```

### Automated WPT in GitHub Actions (`.github/workflows/wpt.yml`)

[`wpt.yml`](../.github/workflows/wpt.yml) runs on Ubuntu 24.04:
- **Weekly Schedule** (Sundays at `04:00 UTC`): Builds `astralis`, runs the curated WPT suite, and archives `wpt-curated-results` (`curated-raw.log` and `curated-wptreport.json`).
- **Manual Dispatch (`workflow_dispatch`)**:
  - `suite: curated` — Runs either the 15 curated suites or custom `custom_paths`.
  - `suite: full` — Fans out across a **10-shard parallel matrix** running Servo's complete `include.ini` WPT suite and publishes an aggregated test/subtest pass-rate summary table in `$GITHUB_STEP_SUMMARY`.

---

## Continuous Integration & Release Checks

- **[`.github/workflows/ci.yml`](../.github/workflows/ci.yml)**:
  - `check-core` (`ubuntu-24.04`): Fast Clippy (`-D warnings`) + `cargo test` on all 6 core crates.
  - `build-and-test` (`ubuntu-24.04`, `macos-15`, `windows-2022`): Full release builds of `astralis-browser`, Windows ANGLE DLL bundling, core crate tests, `--version` and `--headless --dump-dom` smoketests, full `astralis-web-tests` execution on Linux, and binary artifact uploads.
- **[`.github/workflows/release.yml`](../.github/workflows/release.yml)**:
  - Automatically tags and publishes cross-platform release archives plus `SHA256SUMS.txt` on pushes to `main` and `v*` tags, verifying `--version` on every packaged platform binary and validating `sha256sum -c SHA256SUMS.txt` before creating the GitHub Release.
