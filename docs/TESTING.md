# Astralis Testing & Web-Spec Conformance Guide

Astralis uses a **3-tier testing architecture** to ensure rock-solid cryptographic/security invariants, comprehensive web-standards conformance on every PR, and scalable execution against the upstream Web Platform Tests (WPT) suite.

---

## Testing Strategy Overview

| Tier | Scope | Tooling / Entry Point | Target Runtime | Where It Runs |
| --- | --- | --- | --- | --- |
| **Tier 1** | Core Rust crates (crypto, vault, security, theming, extensions, updater, browser unit tests) | `cargo test` + `cargo clippy -- -D warnings` | ~1–2 min | Every push & PR (`ci.yml` `check-core` + 3-OS matrix) |
| **Tier 2** | Headless Servo Web-Spec Conformance & End-to-End Astralis Engine Suite | `cargo test -p astralis-web-tests` (7 parallel OS test binaries) | ~2–4 min | Every push & PR on Linux (`ci.yml` `build-and-test`) |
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

To also run `astralis-browser` unit tests (CLI parsing, omnibox resolution, protocol HTML generation, profile persistence):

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

# Run a single web-spec domain binary
cargo test --release -p astralis-web-tests --test spec_crypto_security
```

### Process Isolation Design (SpiderMonkey Invariant)

Servo's `ServoBuilder::build()` initializes process-global SpiderMonkey state (`script::init()`), so only one `Servo` runtime may be created per OS process. `astralis-web-tests` solves this cleanly by structuring each web-spec domain as its own Cargo integration test binary (`tests/spec_*.rs`) with a single `#[test]` entry point (`SpecSuiteRunner`) that runs all specs in that domain sequentially on fresh `WebView`s.

Because Cargo executes separate `tests/*.rs` binaries in separate OS processes, `cargo test -p astralis-web-tests` runs all 7 domains **in parallel across CPU cores** with zero SpiderMonkey double-init conflicts and no `--test-threads=1` requirement.

### Covered Web-Spec Domains (7 Integration Binaries)

| Test Binary | Web Specifications & Browser Features Verified |
| --- | --- |
| `spec_html_dom` | HTML5 standards vs. quirks mode, `<template>`, `<details>`, form validation & `FormData`, History API (`pushState`/`replaceState`), DOM Tree/`DocumentFragment`/`Range`/`TreeWalker`/`MutationObserver`, open & closed Shadow DOM + `<slot>`, Custom Elements lifecycle callbacks, XPath (`document.evaluate`). |
| `spec_css_layout` | CSS Selectors Level 4 (`:is()`, `:where()`, `:not()`, `:nth-child()`), cascade/specificity/`!important`, CSS Custom Properties (`--var`), Flexbox & 2D CSS Grid computed `getBoundingClientRect()` geometry, positioning & `box-sizing`, CSS Transforms, Media Queries (`matchMedia`), `getComputedStyle`, Constructable/Adopted Stylesheets. |
| `spec_ecmascript_platform` | ES2023+ built-ins (`Promise.allSettled`, `async`/`await`, `Proxy`/`Reflect`, `BigInt`, `Map`/`Set`/`WeakMap`, `Array.prototype.at`/`toSorted`, `structuredClone`), WHATWG `URL` & `URLSearchParams`, `TextEncoder`/`TextDecoder`, microtask vs. timer ordering & `requestAnimationFrame`, WebAssembly compilation & execution, Dedicated Web Workers (`Blob` URL + `postMessage`). |
| `spec_network_storage` | Fetch API (`GET`/`POST`, headers, `Response.clone`, `AbortController`), `XMLHttpRequest`, live WebSocket text & binary echo, WHATWG Streams (`ReadableStream`, `WritableStream`, `TransformStream`, `pipeThrough`), gzip `CompressionStream`/`DecompressionStream`, `localStorage`/`sessionStorage`, `document.cookie` & HTTP `Set-Cookie`, IndexedDB (object stores, indexes, transactions), File API (`Blob`, `File`, `FileReader`, `createObjectURL`). |
| `spec_crypto_security` | `crypto.getRandomValues`, `crypto.randomUUID`, WebCrypto `SubtleCrypto` (`SHA-256`/`SHA-512` NIST vectors, AES-GCM encrypt/decrypt/tamper rejection, HMAC-SHA256, ECDSA P-256 sign/verify, PBKDF2 `deriveBits`), cross-origin CORS allow & deny, Content-Security-Policy nonce enforcement, `Referrer-Policy`, and `window.isSecureContext`. |
| `spec_graphics_events_observers` | Canvas 2D pixel verification (`getImageData`), paths & transforms, inline SVG geometry (`getBBox`), WebGL context initialization, DOM Event capture/bubble/stopPropagation/preventDefault/`CustomEvent`, `ResizeObserver`, `IntersectionObserver`, and Performance & Navigation Timing (`performance.now`, `mark`, `measure`). |
| `spec_astralis_features` | End-to-end Astralis integration inside real Servo `WebView`s: normal vs. Incognito isolation (`WebViewBuilder::private(true)` + `clear_private_data()`), live MV2 & MV3 extension injection + DNR request blocking + `chrome-extension://` WAR access, HTTPS-First + `ContentBlocker` tracker blocking, and `astralis-vault` passkey + `astralis-storage` encrypted persistence verification. |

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
