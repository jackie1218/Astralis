# Astralis User Interface Guide

Astralis delivers a clean, responsive, keyboard-friendly desktop interface rendered natively with `winit`, `egui`, and `egui_glow`, compositing Servo's hardware-accelerated framebuffer directly beneath the browser chrome.

---

## 1. Browser Chrome Layout

```text
┌─────────────────────────────────────────────────────────────────────────────────────┐
│ [ Tab 1 ]   Tab 2   [+]                                                             │  <- Sleek Tab Strip (🛡 INCOGNITO pill only when private)
├─────────────────────────────────────────────────────────────────────────────────────┤
│ ← → ↻  ( 🔒  https://example.com                                   [110%] [🔑1] ☆ ) [🧩1] [⋮] │  <- Pill Omnibox & Chrome-Style ⋮ Menu
├─────────────────────────────────────────────────────────────────────────────────────┤
│ [◈ Rust +] [◈ Servo +] [◈ MDN +]                                  [+ Pin] [★ All]   │  <- Toggleable Bookmarks Bar (hidden by default)
├─────────────────────────────────────────────────────────────────────────────────────┤
│ Find: [ search term           ]  3 / 12  [Aa] [▲] [▼] [×]                           │  <- Inline Find-in-Page Bar
├──────────────────────────────────────────────────────────┬──────────────────────────┤
│                                                          │ [⭐][🕘][🔑][🧩][🎨][🛡][⚙] │
│                  Servo WebView Viewport                  ├──────────────────────────┤
│            (OffscreenRenderingContext FBO blit)          │  Collapsible Right       │
│                                                          │  Side-Drawer             │
├──────────────────────────────────────────────────────────┤  (Bookmarks, History,    │
│ [🔍] Elements | Console | Network | Application | Perf   │   Vault, Extensions,     │
│      (Dockable Bottom/Right Chrome-Style DevTools)       │   Themes, Sec, DRM/Sys)  │
└──────────────────────────────────────────────────────────┴──────────────────────────┘
```

### Top Tab Strip
- Displays open tabs with rounded chrome styling, subtle borders only on the active tab, loading indicator (`◌`), and close button (`×`).
- **Incognito indicator**: A compact purple `🛡 INCOGNITO` pill appears only when browsing in a private tab; private tabs also display a `🛡` prefix and purple accent border so normal and private tabs are never confused.
- **Middle-click** closes a tab; **right-click** opens the tab context menu (**Duplicate Tab**, **Reload Tab**, **View Page Source**, **Bookmark Tab**, **Reopen Closed Tab**, **Close Tab**).
- **`+` (New Tab)** opens a new tab at `astralis://newtab`. Launch Incognito tabs from the **`⋮` overflow menu** or **`Ctrl/Cmd+Shift+N`**.
- **Closed-Tab Stack**: Closing any non-private tab pushes its URL and title onto an in-memory LIFO stack (up to 32 tabs) so `Ctrl/Cmd+Shift+T` instantly reopens recently closed tabs.

### Navigation Toolbar, Pill Omnibox & `⋮` Overflow Menu
- **Left navigation controls**: Frameless circular hover buttons for Back (`←`), Forward (`→`), and Reload / Stop (`↻` / `✕`).
- **Unified Pill Omnibox**: Single rounded pill containing:
  - **Left inside pill**: Compact security badge (`🔒`, `✦`, `⚠`, `🔓`, `⛔`, plus a tiny `🛡N` tracker chip only when trackers have been blocked on the tab; clicks open Shields & Security).
  - **Center inside pill**: Frameless URL & search input. Typing a URL or `astralis://` address navigates directly; plain text queries search via DuckDuckGo; pasted `javascript:` payloads are sanitized automatically.
  - **Right inside pill**: Contextual **Zoom%** reset pill (only when zoom differs from `100%`), **`🔑N`** password match chip (only when saved vault logins match the current site), and **Star (`★` / `☆`)** bookmark toggle (`Ctrl/Cmd+D`).
- **Right of Omnibox**:
  - Conditional **`🧩N`** Extensions button (shown only when at least one extension is enabled or the Extensions drawer is open).
  - **`⋮` Overflow Menu**: Chrome-style anchored dropdown (`BOTTOM_END`, closes on outside click or `Esc`) organizing all secondary browser controls cleanly:
    - *(Optional top accent banner when a new Astralis release is available.)*
    - **Top Quick-Action Pills**: **New tab** (`Ctrl/Cmd+T`), **New window**, and **Incognito** (`Ctrl/Cmd+Shift+N`).
    - **Your Astralis**: Profile monogram row (`Encrypted` / `Incognito` badge -> `astralis://about`), **Passwords and autofill**, **History** (`Ctrl/Cmd+H`), **Bookmarks and lists** (`Ctrl/Cmd+Shift+O`) with inline **Show bookmarks bar** toggle (`Ctrl/Cmd+Shift+B`), **Extensions**, **Import from another browser…**, and **Delete browsing data** (`Ctrl/Cmd+Shift+Delete`, opening a confirmation modal for History, Cache, Cookies, and Incognito tabs).
    - **Tools and actions**: **Zoom** control card (`−`, clickable `%` reset, `+`, and window **Fullscreen** toggle `F11`) plus **Find in page** (`Ctrl/Cmd+F`), **View page source** (`Ctrl/Cmd+U`), **Developer tools** (`F12`), **Shields & security**, **Themes & appearance**, and **Media, DRM & updates**.
    - **Footer**: **Exit**, **Settings** (`astralis://settings`), and **About ›** (`astralis://about`).

### Automated First-Run Setup & Multi-Browser Importer
- On the first desktop launch of a fresh persistent profile (never in `--incognito`, `--headless`, `--webdriver`, or CLI one-shot modes), Astralis opens a 2-step **Welcome to Astralis** modal:
  1. **Import from Existing Browsers**: Passively discovers local profiles across Chrome, Chromium, Brave, Microsoft Edge, Vivaldi, Opera (including Linux Snap/Flatpak), Firefox, LibreWolf, Waterfox, and Safari (macOS) on a background thread without blocking startup or prompting OS keyrings prematurely. Select profiles and categories (**Bookmarks**, **History & Top Sites**, **Passwords**) for WAL-safe, idempotent import (immediately populating the Top 5 sites on `astralis://newtab`), or click **Import Chrome CSV / File…** to open a native OS file picker. Any Windows App-Bound (`v20`) or OS-keyring/NSS-locked passwords are reported honestly with a 1-click CSV import flow.
  2. **Appearance & Privacy**: Live-preview theme cards (`astralis-dark`, `astralis-light`, `nord`, `high-contrast`), HTTPS-First/HTTPS-Only and Tracker Blocker toggles, and encryption/GPC summary.
- Re-open the single-step **Import from another browser…** modal anytime from the **`⋮`** menu, the **Passwords** or **Bookmarks** drawers, or the **System** drawer.

### Toggleable Bookmarks Bar (`Ctrl/Cmd+Shift+B`)
- Hidden by default to keep top chrome minimal; toggle anytime with **`Ctrl/Cmd+Shift+B`** or from the **`⋮`** menu (state is persisted in Astralis's encrypted `settings` store).
- Displays pinned bookmarks with scheme/site glyphs and titles:
  - **Left-click**: Navigate the active tab.
  - **Middle-click** or **`+`** chip button: Open in a new tab.
  - **Right-click context menu**: **Open in New Tab**, **Edit…**, **Unpin from Bar**, **Delete**.
- Includes quick **`+ Pin`** (bookmark current page) and **`★ All`** (`astralis://bookmarks`) controls on the right.

### Inline Find-in-Page (`Ctrl/Cmd+F`)
- Compact inline bar positioned above the viewport with live highlighting and automatic match scrolling inside the active `WebView`:
  - Instant search-as-you-type with live match counter (`3 / 12`, highlighted in `danger` when no matches are found).
  - **`Aa`** case-sensitivity toggle.
  - **`Enter` / `▼`** jumps to the next match; **`Shift+Enter` / `▲`** jumps to the previous match.
  - **`Esc` / `×`** closes the bar and cleanly unwraps all highlight `<mark>` elements, restoring the original DOM text nodes.

---

## 2. Address-Bar Security Badges

`UrlSecurityGuard::classify_security_state` classifies every loaded URL into one of six address-bar states styled with your active theme's semantic tokens:

| Badge State | Theme Token | Trigger Condition |
| --- | --- | --- |
| **Internal** | `accent` | Built-in `astralis://`, `about:`, `chrome-extension://`, `moz-extension://`, and benign `data:` pages. |
| **Secure HTTPS** | `success` | Clean `https://` origin with no mixed content and no detected URL threats. |
| **Local Secure** | `success` | Loopback development hosts (`localhost`, `*.localhost`, `127.0.0.1`, `[::1]`) or `file://` URLs. |
| **Mixed Content** | `warning` | `https://` page where insecure subresources were detected (active mixed content is blocked; passive upgraded). |
| **Insecure HTTP** | `warning` | Non-local plaintext `http://` origin (e.g. explicitly allowed via per-host exception or Permissive mode). |
| **Dangerous** | `danger` | Detected IDN/Punycode homograph spoof, embedded `user:pass@host` authority spoofing, or dangerous active scheme. |

---

## 3. Keyboard Shortcuts

On macOS, `Cmd` (`⌘`) maps to `Ctrl` for all primary browser shortcuts:

| Action | Linux / Windows | macOS |
| --- | --- | --- |
| New Tab | `Ctrl + T` | `Cmd + T` |
| Close Active Tab | `Ctrl + W` | `Cmd + W` |
| Reopen Last Closed Tab | `Ctrl + Shift + T` | `Cmd + Shift + T` |
| New Incognito Tab | `Ctrl + Shift + N` | `Cmd + Shift + N` |
| Focus Omnibox (Address Bar) | `Ctrl + L` | `Cmd + L` |
| Reload Active Tab | `Ctrl + R` | `Cmd + R` |
| Navigate Back | `Alt + Left` | `Cmd + Left` |
| Navigate Forward | `Alt + Right` | `Cmd + Right` |
| Zoom In | `Ctrl + +` / `Ctrl + =` | `Cmd + +` / `Cmd + =` |
| Zoom Out | `Ctrl + -` | `Cmd + -` |
| Reset Zoom (100%) | `Ctrl + 0` | `Cmd + 0` |
| Toggle Window Fullscreen | `F11` | `F11` |
| Delete Browsing Data Modal | `Ctrl + Shift + Delete` | `Cmd + Shift + Backspace` |
| Bookmark / Edit Active Page | `Ctrl + D` | `Cmd + D` |
| Toggle Bookmarks Bar | `Ctrl + Shift + B` | `Cmd + Shift + B` |
| Toggle Bookmarks Drawer | `Ctrl + Shift + O` | `Cmd + Shift + O` |
| Toggle History Drawer | `Ctrl + H` | `Cmd + H` |
| Find in Page | `Ctrl + F` | `Cmd + F` |
| View Page Source | `Ctrl + U` | `Cmd + U` |
| Toggle Developer Tools | `F12` / `Ctrl + Shift + I` | `F12` / `Cmd + Shift + I` |
| Open DevTools Console (Focus REPL) | `Ctrl + Shift + J` | `Cmd + Shift + J` |
| Toggle Passwords & Passkeys Drawer | `Ctrl + Shift + P` | `Cmd + Shift + P` |
| Toggle Extensions Drawer | `Ctrl + Shift + E` | `Cmd + Shift + E` |
| Open Media, DRM & System Drawer | `Ctrl + ,` | `Cmd + ,` |
| Switch Tab 1–8 / Last Tab | `Ctrl + 1`..`8` / `Ctrl + 9` | `Cmd + 1`..`8` / `Cmd + 9` |
| Next / Previous Tab | `Ctrl + PageDown` / `PageUp` | `Cmd + PageDown` / `PageUp` |
| Quit Astralis | `Ctrl + Q` | `Cmd + Q` |

---

## 4. Collapsible Side-Drawer Panels

Opening a workspace from the **`⋮`** overflow menu (or pressing its keyboard shortcut) toggles Astralis's collapsible right-hand drawer with 7 dedicated workspaces:

### 1. Bookmarks (`⭐`)
- **Search & Folder Filter**: Filter bookmarks instantly by title, URL, or folder pill (`All`, `Bookmarks Bar`, and any custom folders).
- **Quick Actions**: Click to navigate, `+Tab` to open in a new tab, `★`/`☆` to pin/unpin on the Bookmarks Bar, `Edit` to customize metadata, or `×` to delete.
- **Add Bookmark**: Fill directly from the active page or enter custom title, URL, folder, and pin state.
- **Native File Picker & Browser Auto-Import**: Click **Auto-Import from Browser…**, **Import Bookmarks HTML…**, or **Export Bookmarks HTML…** to open native OS file dialogs (with a collapsible manual file path fallback on headless/minimal Linux WMs) preserving folder structure and skipping unsafe `javascript:`/`data:` links.

### 2. History (`🕘`)
- **Newest-First Feed**: Displays visited pages with formatted UTC timestamps, live title updates, and instant search filtering.
- **Tab & Cleanup Actions**: Navigate, open in a new tab (`+Tab`), remove individual entries (`×`), **Reopen Closed Tab**, or **Clear History** in one click. Private/Incognito tabs never write to history.

### 3. Passwords & Passkeys (`astralis-vault`)
- **Origin-matched credentials & one-click Autofill**: Highlights logins matching the active tab's origin/registrable domain (never downgrading HTTPS credentials onto HTTP) and injects credentials into the active `WebView` via `evaluate_javascript`.
- **Search & CRUD**: Filter entries by site, title, username, or tag; add new logins; delete entries.
- **Password Generator**: Generates cryptographically strong passwords with configurable length and character classes (`PasswordGenOptions`).
- **WebAuthn / FIDO2 Passkeys**: Inspect stored ES256 and Ed25519 passkeys (Relying Party ID, username, algorithm, sign count, last-used timestamp) and revoke credentials.
- **Native File Picker Import & Multi-Format Export**: Click **Auto-Import from Browser…** or **Import Passwords…** (with selectable **Skip duplicates** / **Overwrite** / **Keep both** conflict policy) to pick Chrome/Edge/Brave/Opera/Vivaldi CSV, Firefox CSV or `logins.json`, Safari CSV, Bitwarden JSON/CSV, `.avault` archives, or Chromium SQLite `Login Data`. Export via native save dialogs to **Chrome CSV** (`0600`), **Encrypted `.avault`** (with optional custom backup passphrase), or **Canonical Vault JSON** (`0600`), with a collapsible manual path fallback.

### 4. Extensions (MV2 & MV3) (`astralis-extensions`)
- Lists all installed extensions with name, version, deterministic 32-character ID, and **MV2** / **MV3** badge.
- **Enable / Disable toggle** for instant activation control.
- **Allow in Incognito toggle**: Off by default for every extension; disabled automatically when the manifest sets `"incognito": "not_allowed"`.
- **Load Extension**: Pick a `.zip`/`.xpi`/`.crx` archive (**Browse File…**), an unpacked directory (**Browse Folder…**), or enter a path manually.
- **Uninstall**: Removes the extension and cleans up its isolated storage namespace.

### 5. Themes (`astralis-theme`)
- **Live one-click switching** across built-in themes (`astralis-dark`, `astralis-light`, `nord`, `high-contrast`) and any custom `.toml`/`.json` files discovered in `<config_dir>/themes/`.
- **Reload Custom Themes**: Hot-reloads custom theme files from disk without restarting the browser, displaying any parse/inheritance warnings cleanly.
- Updates both native `egui` chrome (`to_egui_visuals`) and internal `astralis://` CSS variables (`to_css_variables`) immediately. See [`docs/THEMING.md`](THEMING.md) to author a custom theme in 10 lines.

### 6. Security & Privacy (`astralis-security` & `astralis-storage`)
- **HTTPS Policy Selector**: Switch live between **HTTPS-First** (default), **HTTPS-Only**, and **Permissive**.
- **Content Blocker**: Toggle the built-in tracker & malware blocker and view the session's blocked request counter.
- **Encrypted Cache Management**: Displays encrypted entry count, encrypted bytes on disk, hit/miss statistics, and a **Clear Cache** button.
- **Cookie & Incognito Controls**: **Clear Cookies** (clears both Servo's `SiteDataManager` and `EncryptedCookieStore`) and **Purge Incognito Data** (wipes all private-browsing tabs' storage, cookies, and temporary policy overlays).

### 7. Media, DRM & System (`astralis-updater` & `drm`)
- Shows the running Astralis version, profile name, active keyring backend, and a quick **Import from Another Browser…** launcher.
- **Media & DRM Status**: Displays the compiled media backend (`GStreamer` vs `Dummy`), W3C EME ClearKey (`org.w3.clearkey`) status, MSE status, and honest read-only Widevine CDM (`com.widevine.alpha`) detection with a native **Browse…** picker and profile-persisted CDM path setting (overridable via `ASTRALIS_WIDEVINE_CDM_PATH`; see [`docs/MEDIA_AND_DRM.md`](MEDIA_AND_DRM.md)).
- **Check for Updates**: Queries GitHub Releases (`jackie1218/Astralis`) asynchronously and displays available release tags and release notes.
- **Download & Install Update**: Streams the platform release archive and `SHA256SUMS.txt`, enforces constant-time SHA-256 verification, extracts safely, and atomically replaces the binary ready for restart.
- **Servo Memory Report**: Triggers `servo.create_memory_report(...)` to inspect live engine memory usage.

---

## 5. Built-In Developer Toolset (`F12`)

Astralis includes a native, theme-aware, Chrome DevTools-style **Developer Toolset** rendered directly inside the browser chrome with **Bottom** (default) and **Right** resizable dock modes. Toggle it via `F12`, `Ctrl/Cmd+Shift+I`, `Ctrl/Cmd+Shift+J` (opens Console with REPL focused), or **`⋮` -> Developer tools**.

### 1. Elements (DOM & Styles Inspector)
- **Live Collapsible DOM Tree**: Displays element tags, `#id`, `.classes`, key attributes, and text previews with real-time tree filtering and auto-refresh on navigation/open.
- **Interactive Element Picker (`🔍`) & Highlight Overlay**: Hover elements on the page to preview live bounding-box overlays and click any element to jump directly to it in the DOM tree.
- **Visual Box Model Diagram**: Native `egui` box-model visualization showing exact numeric `margin`, `border`, `padding`, and `content` (`width × height`) geometry plus `display`, `position`, and `box-sizing`.
- **Live Inline Style Editor**: Apply or remove CSS `property: value` rules directly onto the selected element and immediately inspect the updated layout.
- **Computed Styles & OuterHTML**: Filterable `getComputedStyle` inspector (Key Properties or All Computed), attribute table, selectable `outerHTML` preview, and one-click **View Source**.

### 2. Console & Interactive JavaScript REPL
- **Zero-Overhead Capture Shim (`window.__astralisDevTools`)**: Automatically installed in desktop mode to capture `console.log`, `console.info`, `console.warn`, `console.error`, `console.debug`, `window.onerror`, and `unhandledrejection` into a bounded ring buffer even before DevTools is opened.
- **Filtering & Formatting**: Level filter pills (`All`, `Errors`, `Warnings`, `Info/Log`, `Debug`), text filter, millisecond UTC timestamps, source locations, and Clear button.
- **JavaScript REPL (`>`)**: Evaluate expressions or statements live in the active tab with `Enter`, cycle previous commands with `Up`/`Down`, and view pretty-printed JSON, DOM nodes, types, and stack traces.

### 3. Network Inspector
- **Unified Capture**: Merges page-level `fetch()` / `XMLHttpRequest` calls, `performance.getEntriesByType('resource')` timings, and engine-observed navigations / HTTPS upgrades / blocked trackers from `BrowserEngine`.
- **Waterfall & Filtering**: Color-coded HTTP status badges (2xx green, 3xx accent, 4xx/5xx/Blocked red), Method, Name, Resource Type, Size, Duration, proportional **Waterfall bars**, type/URL filters, and a clickable **Request Details** pane showing DNS / Connect / TTFB / Download breakdowns.

### 4. Application / Storage
- **Web Storage CRUD**: Inspect, add/update, delete individual keys, or clear `localStorage` and `sessionStorage` for the active page.
- **Encrypted Profile Cookies**: Inspect cookies stored in Astralis's AEAD-encrypted cookie jar for the current origin (or across the profile) with `Secure`, `HttpOnly`, `Session`, and `SameSite` flags.
- **Document & Capabilities**: Inspect `document.title`, `URL`, `Origin`, `compatMode`, `characterSet`, `readyState`, and live availability of WebAssembly, WebGL 1/2, and Service Workers.

### 5. Performance & Memory
- **Navigation Timing Breakdown**: Visual timing bars and millisecond readouts for `DNS`, `TCP`, `TLS`, `TTFB`, `DOM Interactive`, `DOM Content Loaded`, `DOM Complete`, and `Load Event`.
- **DOM & Runtime Metrics**: Live element count, total DOM nodes, max DOM depth, scripts, stylesheets, images, JS heap stats (when exposed), and frame-time / FPS readout.
- **Servo Memory Report & Micro-Benchmark**: Trigger `servo.create_memory_report(...)` directly from the Performance tab, or run a non-destructive DOM/Style/Selector/JS micro-benchmark on the active page.

### Remote Servo DevTools Server (`--devtools <PORT>`)
For external Firefox DevTools protocol connections, launch Astralis with:
```bash
astralis --devtools 6080
```
This sets Servo's `devtools_server_enabled = true` and binds Servo's remote DevTools server to `127.0.0.1:6080`.

---

## 6. Built-In `astralis://` Internal Pages

All `astralis://` routes are served locally by Astralis's custom `ProtocolHandler` (`Cache-Control: no-store`) with zero external network traffic and automatically inherit the active theme's CSS variables (`--astralis-bg`, `--astralis-panel-bg`, `--astralis-text-primary`, `--astralis-accent`, etc.) and `<meta name="color-scheme">`:

| URL | Purpose |
| --- | --- |
| `astralis://newtab` | Minimal Chrome-style New Tab canvas with centered `Astralis` wordmark, accessible IME-safe pill search bar, and a single row of up to 5 most frequently visited webpages with deterministic monogram badges. |
| `astralis://bookmarks` | Live searchable Bookmarks manager grouped by folder with folder filter pills and Bookmarks Bar badges. |
| `astralis://history` | Live searchable browsing history grouped by UTC date with visit timestamps. |
| `astralis://source` | Line-numbered, HTML-escaped View Page Source viewer opened by `Ctrl/Cmd+U`. |
| `astralis://incognito` | Private browsing landing page explaining active Incognito guarantees (zero disk writes, isolated storage, extensions disabled by default). |
| `astralis://settings` | Unified overview of browser configuration, bookmarks/history counts, HTTPS mode, storage encryption status, and Media & DRM readiness. |
| `astralis://passwords` | Summary view of the `.avault` v1 password & passkey vault. |
| `astralis://extensions` | Overview of installed Manifest v2 and Manifest v3 extensions and permission boundaries. |
| `astralis://themes` | Theme gallery previewing active palette tokens and linking to custom theme creation. |
| `astralis://security` | Security posture summary (HTTPS policy, blocked trackers, URL guard status, Secure Context enforcement). |
| `astralis://blocked` | Interstitial page displayed when a navigation is blocked by HTTPS-Only mode or `UrlSecurityGuard`. |
| `astralis://about` | Version, Rust/Servo engine build details, active features, and license information. |

---

## 7. Incognito Visual Indicators

Whenever an Incognito window or tab is active (`is_incognito = true`), Astralis applies unmistakable visual differentiation across every layer of the UI:

1. **Tinted Chrome Surfaces**: `ThemeManager::to_egui_visuals(true)` and `chrome_colors(true)` automatically swap toolbar, tab bar, and panel surfaces to the active theme's `incognito_bg` token (deep cosmic purple in dark themes, soft lavender in light themes) and focus/active indicators to `incognito_accent`.
2. **Private Tab Shield Badge**: Incognito tabs display a dedicated purple shield indicator in the tab strip so normal and private tabs can safely coexist in the same window.
3. **Synced Internal Pages**: `ThemeManager::to_css_variables(true)` automatically remaps `--astralis-bg`, `--astralis-toolbar-bg`, `--astralis-panel-bg`, `--astralis-accent`, and `--astralis-input-focus-border` inside `astralis://incognito` and all other internal pages opened in a private tab.
