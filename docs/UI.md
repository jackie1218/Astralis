# Astralis User Interface Guide

Astralis delivers a clean, responsive, keyboard-friendly desktop interface rendered natively with `winit`, `egui`, and `egui_glow`, compositing Servo's hardware-accelerated framebuffer directly beneath the browser chrome.

---

## 1. Browser Chrome Layout

```text
┌─────────────────────────────────────────────────────────────────────────────────────┐
│ [ Tab 1 ] [ 🛡 Private Tab ] [ + ] [ + Private ]                                     │  <- Tab Strip
├─────────────────────────────────────────────────────────────────────────────────────┤
│ [ ← ] [ → ] [ ↻ ] [ 🔒 HTTPS · 3 blocked ] [ https://example.com     ] [100%]       │  <- Toolbar
│                                            [ 🔑 2 ] [ 🧩 ] [ 🎨 ] [ ⚙ ]              │
├──────────────────────────────────────────────────────────┬──────────────────────────┤
│                                                          │ [Passwords][Ext][Themes] │
│                                                          │ [Security][Updates]      │
│                                                          ├──────────────────────────┤
│                  Servo WebView Viewport                  │  Collapsible Right       │
│            (OffscreenRenderingContext FBO blit)          │  Side-Drawer             │
│                                                          │  (Vault, MV2/MV3 Ext,    │
│                                                          │   Themes, Privacy,       │
│                                                          │   Auto-Updater)          │
└──────────────────────────────────────────────────────────┴──────────────────────────┘
```

### Top Tab Strip
- Displays all open tabs with page title, loading indicator, and close button (`×`).
- **Incognito tabs** are marked with a distinct purple shield accent (`incognito_accent`) so private tabs are never confused with normal tabs.
- **`+` (New Tab)** opens a normal tab at `astralis://newtab`.
- **`+ Private` (Incognito Tab)** opens an isolated private tab at `astralis://incognito` backed by Servo's `WebViewBuilder::private(true)`.

### Navigation Toolbar & Omnibox
- **Navigation controls**: Back (`←`), Forward (`→`), and Reload / Stop (`↻` / `✕`), automatically reflecting the active `WebView`'s history and load state.
- **Security & Blocker badge**: Shows the active page's `SecurityBadge` classification alongside the live blocked-tracker count from `ContentBlocker`.
- **Omnibox**: Unified URL and search bar. Typing a URL or `astralis://` address navigates directly; plain text queries resolve cleanly; pasted `javascript:` payloads are sanitized automatically to prevent Self-XSS.
- **Zoom indicator**: Shows current page zoom percentage whenever zoom differs from `100%` (click or press `Ctrl/Cmd+0` to reset).
- **Quick-action buttons**:
  - **Vault (`🔑`)**: Displays matching saved credential count for the active origin and toggles the Passwords & Passkeys drawer.
  - **Extensions (`🧩`)**: Shows installed extension action badges and toggles the Extensions drawer.
  - **Themes (`🎨`)**: Opens the live Theme switcher drawer.
  - **Settings & System (`⚙`)**: Opens Security / Updates controls.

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
| New Incognito Tab | `Ctrl + Shift + N` | `Cmd + Shift + N` |
| Focus Omnibox (Address Bar) | `Ctrl + L` | `Cmd + L` |
| Reload Active Tab | `Ctrl + R` | `Cmd + R` |
| Navigate Back | `Alt + Left` | `Alt + Left` |
| Navigate Forward | `Alt + Right` | `Alt + Right` |
| Zoom In | `Ctrl + +` / `Ctrl + =` | `Cmd + +` / `Cmd + =` |
| Zoom Out | `Ctrl + -` | `Cmd + -` |
| Reset Zoom (100%) | `Ctrl + 0` | `Cmd + 0` |
| Toggle Passwords & Passkeys Drawer | `Ctrl + Shift + P` | `Cmd + Shift + P` |
| Toggle Extensions Drawer | `Ctrl + Shift + E` | `Cmd + Shift + E` |
| Open Settings / Security Drawer | `Ctrl + ,` | `Cmd + ,` |

---

## 4. Collapsible Side-Drawer Panels

Clicking a toolbar action button (or pressing its shortcut) toggles Astralis's collapsible right-hand drawer with 5 dedicated workspaces:

### 1. Passwords & Passkeys (`astralis-vault`)
- **Origin-matched credentials & one-click Autofill**: Highlights logins matching the active tab's origin/registrable domain (never downgrading HTTPS credentials onto HTTP) and injects credentials into the active `WebView` via `evaluate_javascript`.
- **Search & CRUD**: Filter entries by site, title, username, or tag; add new logins; delete entries.
- **Password Generator**: Generates cryptographically strong passwords with configurable length and character classes (`PasswordGenOptions`).
- **WebAuthn / FIDO2 Passkeys**: Inspect stored ES256 and Ed25519 passkeys (Relying Party ID, username, algorithm, sign count, last-used timestamp) and revoke credentials.
- **Browser Import & `.avault` Export**: Import passwords by file path from Chrome/Edge/Brave/Opera/Vivaldi CSV, Firefox CSV or `logins.json`, Safari CSV, Bitwarden JSON/CSV, or Chromium SQLite `Login Data`, and export encrypted `.avault` backups.

### 2. Extensions (MV2 & MV3) (`astralis-extensions`)
- Lists all installed extensions with name, version, deterministic 32-character ID, and **MV2** / **MV3** badge.
- **Enable / Disable toggle** for instant activation control.
- **Allow in Incognito toggle**: Off by default for every extension; disabled automatically when the manifest sets `"incognito": "not_allowed"`.
- **Load Extension**: Install directly from a local unpacked directory, `.zip`/`.xpi`, or `.crx` package path.
- **Uninstall**: Removes the extension and cleans up its isolated storage namespace.

### 3. Themes (`astralis-theme`)
- **Live one-click switching** across built-in themes (`astralis-dark`, `astralis-light`, `nord`, `high-contrast`) and any custom `.toml`/`.json` files discovered in `<config_dir>/themes/`.
- **Reload Custom Themes**: Hot-reloads custom theme files from disk without restarting the browser, displaying any parse/inheritance warnings cleanly.
- Updates both native `egui` chrome (`to_egui_visuals`) and internal `astralis://` CSS variables (`to_css_variables`) immediately. See [`docs/THEMING.md`](THEMING.md) to author a custom theme in 10 lines.

### 4. Security & Privacy (`astralis-security` & `astralis-storage`)
- **HTTPS Policy Selector**: Switch live between **HTTPS-First** (default), **HTTPS-Only**, and **Permissive**.
- **Content Blocker**: Toggle the built-in tracker & malware blocker and view the session's blocked request counter.
- **Encrypted Cache Management**: Displays encrypted entry count, encrypted bytes on disk, hit/miss statistics, and a **Clear Cache** button.
- **Cookie & Incognito Controls**: **Clear Cookies** (clears both Servo's `SiteDataManager` and `EncryptedCookieStore`) and **Purge Incognito Data** (wipes all private-browsing tabs' storage, cookies, and temporary policy overlays).

### 5. Updates & System (`astralis-updater`)
- Shows the running Astralis version and detected `PlatformTarget`.
- **Check for Updates**: Queries GitHub Releases (`jackie1218/Astralis`) asynchronously and displays available release tags and release notes.
- **Download & Install Update**: Streams the platform release archive and `SHA256SUMS.txt`, enforces constant-time SHA-256 verification, extracts safely, and atomically replaces the binary ready for restart.
- **Servo Memory Report**: Triggers `servo.create_memory_report(...)` to inspect live engine memory usage.

---

## 5. Built-In `astralis://` Internal Pages

All `astralis://` routes are served locally by Astralis's custom `ProtocolHandler` with zero external network traffic and automatically inherit the active theme's CSS variables (`--astralis-bg`, `--astralis-panel-bg`, `--astralis-text-primary`, `--astralis-accent`, etc.):

| URL | Purpose |
| --- | --- |
| `astralis://newtab` | Clean New Tab dashboard with quick search, security summary, and links to internal tools. |
| `astralis://incognito` | Private browsing landing page explaining active Incognito guarantees (zero disk writes, isolated storage, extensions disabled by default). |
| `astralis://settings` | Unified overview of browser configuration, HTTPS mode, storage encryption status, and profile paths. |
| `astralis://passwords` | Summary view of the `.avault` v1 password & passkey vault. |
| `astralis://extensions` | Overview of installed Manifest v2 and Manifest v3 extensions and permission boundaries. |
| `astralis://themes` | Theme gallery previewing active palette tokens and linking to custom theme creation. |
| `astralis://security` | Security posture summary (HTTPS policy, blocked trackers, URL guard status, Secure Context enforcement). |
| `astralis://blocked` | Interstitial page displayed when a navigation is blocked by HTTPS-Only mode or `UrlSecurityGuard`. |
| `astralis://about` | Version, Rust/Servo engine build details, active features, and license information. |

---

## 6. Incognito Visual Indicators

Whenever an Incognito window or tab is active (`is_incognito = true`), Astralis applies unmistakable visual differentiation across every layer of the UI:

1. **Tinted Chrome Surfaces**: `ThemeManager::to_egui_visuals(true)` and `chrome_colors(true)` automatically swap toolbar, tab bar, and panel surfaces to the active theme's `incognito_bg` token (deep cosmic purple in dark themes, soft lavender in light themes) and focus/active indicators to `incognito_accent`.
2. **Private Tab Shield Badge**: Incognito tabs display a dedicated purple shield indicator in the tab strip so normal and private tabs can safely coexist in the same window.
3. **Synced Internal Pages**: `ThemeManager::to_css_variables(true)` automatically remaps `--astralis-bg`, `--astralis-toolbar-bg`, `--astralis-panel-bg`, `--astralis-accent`, and `--astralis-input-focus-border` inside `astralis://incognito` and all other internal pages opened in a private tab.
