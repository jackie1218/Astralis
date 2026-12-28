# Astralis Theming Guide

Astralis makes customizing your browser effortless. Every theme is a plain, human-readable **TOML** (or **JSON**) file that styles both the native browser chrome (`egui`) and all built-in `astralis://` pages (`astralis://newtab`, `astralis://settings`, `astralis://vault`, `astralis://extensions`) from a single definition.

---

## Quick Start: Write a Custom Theme in 10 Lines

You do **not** need to define all 21 colors from scratch. Set `extends` to any built-in theme (or another custom theme) and override only the colors or metrics you want to change!

Create a file named `cosmic-sunset.toml` inside your Astralis profile's `themes/` directory:

```toml
id = "cosmic-sunset"
name = "Cosmic Sunset"
extends = "astralis-dark"

[palette]
accent = "#FF6B4A"
accent_hover = "#FF8566"
input_focus_border = "#FF6B4A"
tab_active_bg = "#2A1F2D"

[metrics]
corner_radius = 10.0
```

That's it! Open `astralis://settings` (or call `ThemeManager::reload_custom_themes()`) and select **Cosmic Sunset** to apply it live without restarting the browser.

### JSON Format Support

Astralis also loads `*.json` files from the same `themes/` directory:

```json
{
  "id": "mint-daylight",
  "name": "Mint Daylight",
  "extends": "astralis-light",
  "palette": {
    "accent": "#0D9488",
    "accent_hover": "#0F766E",
    "input_focus_border": "#0D9488"
  }
}
```

---

## Built-In Themes

Astralis ships with 4 polished built-in themes ready out of the box:

| Theme ID | Display Name | Variant | Description |
| --- | --- | --- | --- |
| `astralis-dark` | **Astralis Dark** | `dark` | Default cosmic indigo and deep slate palette with luminous `#7C83FD` accents. |
| `astralis-light` | **Astralis Light** | `light` | Clean, crisp daylight surfaces with high-contrast dark ink text and `#4F46E5` indigo accents. |
| `nord` | **Nord** | `dark` | Arctic Polar Night (`#2E3440`), Snow Storm (`#ECEFF4`), Frost (`#88C0D0`), and Aurora accents. |
| `high-contrast` | **High Contrast** | `dark` | Accessibility-first theme guaranteed to meet **WCAG AAA (>= 7:1 contrast ratio)** across every foreground/surface pair, with thicker borders (`2.0px`) and larger typography (`16.0px`). |

---

## Theme Metadata & Inheritance (`extends`)

Top-level fields supported in every theme file:

| Field | Required | Type | Description |
| --- | --- | --- | --- |
| `id` | Yes | `string` | Unique identifier (`[A-Za-z0-9_-]`, max 64 chars). Used for selection and `<id>.toml` saving. |
| `name` | Yes | `string` | Human-friendly display name shown in the theme picker. |
| `extends` | No | `string` | Base theme ID to inherit unspecified `variant`, `palette`, and `metrics` fields from. Multi-level chains (e.g., `my-compact` -> `my-theme` -> `astralis-dark`) are supported with automatic cycle detection. |
| `variant` | Standalone only | `"dark"` \| `"light"` | Overall polarity for `color-scheme` and base `egui::Visuals`. Inherited when using `extends`. |
| `author` | No | `string` | Optional author attribution. |
| `description` | No | `string` | Optional short summary. |
| `version` | No | `string` | Optional version label (e.g., `"1.0.0"`). |

---

## Color Syntax & Contrast Verification

All color tokens use [`ColorHex`](../crates/astralis-theme/src/schema.rs) and accept standard CSS hex notation (case-insensitive):

- `#RGB` (e.g. `#F0A` -> `#FF00AA`)
- `#RGBA` (e.g. `#F0A8` -> `#FF00AA88`)
- `#RRGGBB` (e.g. `#7C83FD`)
- `#RRGGBBAA` (e.g. `#7C83FD60`)

`astralis-theme` includes built-in WCAG 2.1 luminance and contrast calculation (`ColorHex::relative_luminance()` and `contrast_ratio(a, b) -> f32`):

- **>= 4.5:1** — WCAG AA for normal body text
- **>= 7.0:1** — WCAG AAA for enhanced legibility (enforced by automated tests on `high-contrast`)

---

## Complete Palette Token Reference (`[palette]`)

Every theme resolves to all 21 semantic palette tokens:

| Token | Role in Browser Chrome & `astralis://` Pages | `astralis-dark` Default | `astralis-light` Default |
| --- | --- | --- | --- |
| `window_bg` | Root browser window & page backdrop | `#0E111B` | `#F5F7FB` |
| `toolbar_bg` | Navigation bar (back/forward/reload/address bar container) | `#151927` | `#FFFFFF` |
| `tab_bar_bg` | Top tab strip backdrop | `#101420` | `#E8ECF4` |
| `tab_active_bg` | Currently selected tab surface | `#21273D` | `#FFFFFF` |
| `tab_inactive_bg` | Background tabs and inactive buttons | `#141826` | `#E1E6F0` |
| `tab_hover_bg` | Tab & interactive control hover surface | `#1C2236` | `#EEF1F7` |
| `input_bg` | Address bar (omnibox) and text input background | `#0B0E17` | `#F1F4FA` |
| `input_border` | Default text input & button border | `#2C3450` | `#CBD5E1` |
| `input_focus_border` | Focused omnibox & selection ring color | `#7C83FD` | `#4F46E5` |
| `panel_bg` | Cards, menus, popovers, and side panels | `#171C2C` | `#FFFFFF` |
| `text_primary` | Main readable foreground text | `#ECEFF8` | `#111827` |
| `text_secondary` | Secondary labels and descriptions | `#B4BDD8` | `#374151` |
| `text_muted` | Subtle metadata, URLs, and placeholder hints | `#8893B3` | `#5B6475` |
| `accent` | Primary links, active indicators, and primary actions | `#7C83FD` | `#4F46E5` |
| `accent_hover` | Hovered accent highlight | `#9BA1FF` | `#4338CA` |
| `danger` | Dangerous URL badge, destructive actions, and errors | `#F87171` | `#DC2626` |
| `warning` | Insecure HTTP / mixed content warnings | `#FBBF24` | `#B45309` |
| `success` | Verified HTTPS lock badge and confirmations | `#34D399` | `#047857` |
| `incognito_bg` | Distinct chrome background tint in Incognito windows | `#1E1333` | `#ECE4F9` |
| `incognito_accent` | Distinct accent & focus ring color in Incognito windows | `#C084FC` | `#6D28D9` |
| `border` | Structural dividers, chrome separators, and window outlines | `#262D45` | `#D5DCE8` |

> **Tip for Incognito Readability:** Make sure `text_primary` maintains at least a `4.5:1` contrast ratio against `incognito_bg` (use a deep tinted purple/plum for dark themes, or a pale lavender/amethyst tint for light themes).

---

## Layout & Geometry Metrics (`[metrics]`)

All metrics are specified in logical pixels (`f32`) and default to crisp, compact proportions:

| Metric | Default | `high-contrast` | Purpose |
| --- | --- | --- | --- |
| `corner_radius` | `8.0` | `4.0` | Border radius for tabs, buttons, omnibox, menus, and cards |
| `tab_height` | `32.0` | `36.0` | Vertical height of browser tabs |
| `toolbar_height` | `40.0` | `44.0` | Vertical height of the navigation toolbar |
| `font_size` | `14.0` | `16.0` | Base UI chrome and internal page font size |
| `compact_padding` | `6.0` | `8.0` | Compact inner padding for toolbar controls and badges |
| `border_width` | `1.0` | `2.0` | Stroke width for borders, input outlines, and dividers |

---

## Live Switching & Theme Management (Rust API)

`ThemeManager` handles loading built-ins, scanning a custom `themes/` folder, resolving `extends` chains, live switching, exporting themes to TOML, and generating both `egui::Visuals` and CSS variables:

```rust
use std::path::Path;
use astralis_theme::ThemeManager;

// Load built-in themes + scan ~/.config/astralis/themes/*.{toml,json}
let mut themes = ThemeManager::with_custom_dir(Path::new("themes"))?;

// List all available themes (built-in + custom)
for theme in themes.list_themes() {
    println!("{} ({})", theme.name, theme.id);
}

// Switch live at runtime
themes.set_active("nord")?;

// Hot-reload custom themes after editing files on disk
let report = themes.reload_custom_themes()?;
println!("Loaded {} custom themes ({} warnings)", report.loaded, report.warnings.len());

// Apply directly to egui (pass `is_incognito = true` for incognito windows)
let visuals = themes.to_egui_visuals(false);
let incognito_visuals = themes.to_egui_visuals(true);

// Export a theme back to `<dir>/<id>.toml`
let path = themes.save_theme_toml(Path::new("themes"), themes.active_theme())?;
```

Malformed or cyclic custom theme files are reported in `ReloadReport::warnings` and safely skipped without breaking built-in or valid custom themes.

---

## CSS Variables for `astralis://` Internal Pages

`ThemeManager::to_css_variables(is_incognito)` generates a ready-to-inject `:root` block so every built-in page (`astralis://newtab`, `astralis://settings`, `astralis://vault`, `astralis://history`, `astralis://extensions`) stays seamlessly in sync with the active theme and Incognito mode:

```css
:root {
  color-scheme: dark;
  --astralis-bg: #0E111B;
  --astralis-window-bg: #0E111B;
  --astralis-toolbar-bg: #151927;
  --astralis-tab-bar-bg: #101420;
  --astralis-tab-active-bg: #21273D;
  --astralis-tab-inactive-bg: #141826;
  --astralis-tab-hover-bg: #1C2236;
  --astralis-input-bg: #0B0E17;
  --astralis-input-border: #2C3450;
  --astralis-input-focus-border: #7C83FD;
  --astralis-panel-bg: #171C2C;
  --astralis-text-primary: #ECEFF8;
  --astralis-text-secondary: #B4BDD8;
  --astralis-text-muted: #8893B3;
  --astralis-accent: #7C83FD;
  --astralis-accent-hover: #9BA1FF;
  --astralis-danger: #F87171;
  --astralis-warning: #FBBF24;
  --astralis-success: #34D399;
  --astralis-incognito-bg: #1E1333;
  --astralis-incognito-accent: #C084FC;
  --astralis-border: #262D45;
  --astralis-corner-radius: 8px;
  --astralis-tab-height: 32px;
  --astralis-toolbar-height: 40px;
  --astralis-font-size: 14px;
  --astralis-compact-padding: 6px;
  --astralis-border-width: 1px;
}
```

When `is_incognito` is `true`, `--astralis-bg`, `--astralis-toolbar-bg`, `--astralis-tab-bar-bg`, `--astralis-panel-bg`, `--astralis-accent`, and `--astralis-input-focus-border` automatically resolve to the theme's incognito tint (`incognito_bg` and `incognito_accent`).

### Example Usage in an `astralis://` Page

```css
body {
  background: var(--astralis-bg);
  color: var(--astralis-text-primary);
  font-size: var(--astralis-font-size);
}

.card {
  background: var(--astralis-panel-bg);
  border: var(--astralis-border-width) solid var(--astralis-border);
  border-radius: var(--astralis-corner-radius);
  padding: calc(var(--astralis-compact-padding) * 2);
}

a, button.primary {
  color: var(--astralis-accent);
}
```
