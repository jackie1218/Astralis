//! Theme schema types: [`ColorHex`], [`ThemeVariant`], [`ThemePalette`],
//! [`ThemeMetrics`], [`ThemeDefinition`], and partial override support for `extends`.

use std::fmt;
use std::str::FromStr;

use egui::Color32;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::{ThemeError, ThemeResult};

/// An sRGB + alpha color parsed from `#RGB`, `#RGBA`, `#RRGGBB`, or `#RRGGBBAA`.
///
/// Serializes cleanly as a human-readable hex string (`#RRGGBB` when opaque,
/// `#RRGGBBAA` when translucent) in both TOML and JSON theme files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ColorHex {
    /// Red channel (`0..=255`).
    pub r: u8,
    /// Green channel (`0..=255`).
    pub g: u8,
    /// Blue channel (`0..=255`).
    pub b: u8,
    /// Alpha channel (`0..=255`, where `255` is fully opaque).
    pub a: u8,
}

impl ColorHex {
    /// Constructs an opaque [`ColorHex`] from 8-bit RGB channels.
    pub const fn from_rgb(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b, a: 255 }
    }

    /// Constructs a [`ColorHex`] from 8-bit RGBA channels.
    pub const fn from_rgba(r: u8, g: u8, b: u8, a: u8) -> Self {
        Self { r, g, b, a }
    }

    /// Parses a CSS hex color string (`#RGB`, `#RGBA`, `#RRGGBB`, or `#RRGGBBAA`).
    pub fn parse(input: &str) -> ThemeResult<Self> {
        let trimmed = input.trim();
        let hex = trimmed.strip_prefix('#').ok_or_else(|| ThemeError::InvalidColor {
            input: input.to_string(),
            reason: "color must start with '#'".to_string(),
        })?;

        let parse_pair = |pair: &str| -> ThemeResult<u8> {
            u8::from_str_radix(pair, 16).map_err(|_| ThemeError::InvalidColor {
                input: input.to_string(),
                reason: format!("invalid hex digits '{pair}'"),
            })
        };

        let parse_nibble = |digit: &str| -> ThemeResult<u8> {
            let v = u8::from_str_radix(digit, 16).map_err(|_| ThemeError::InvalidColor {
                input: input.to_string(),
                reason: format!("invalid hex digit '{digit}'"),
            })?;
            Ok((v << 4) | v)
        };

        match hex.len() {
            3 => Ok(Self {
                r: parse_nibble(&hex[0..1])?,
                g: parse_nibble(&hex[1..2])?,
                b: parse_nibble(&hex[2..3])?,
                a: 255,
            }),
            4 => Ok(Self {
                r: parse_nibble(&hex[0..1])?,
                g: parse_nibble(&hex[1..2])?,
                b: parse_nibble(&hex[2..3])?,
                a: parse_nibble(&hex[3..4])?,
            }),
            6 => Ok(Self {
                r: parse_pair(&hex[0..2])?,
                g: parse_pair(&hex[2..4])?,
                b: parse_pair(&hex[4..6])?,
                a: 255,
            }),
            8 => Ok(Self {
                r: parse_pair(&hex[0..2])?,
                g: parse_pair(&hex[2..4])?,
                b: parse_pair(&hex[4..6])?,
                a: parse_pair(&hex[6..8])?,
            }),
            _ => Err(ThemeError::InvalidColor {
                input: input.to_string(),
                reason: "expected #RGB, #RGBA, #RRGGBB, or #RRGGBBAA".to_string(),
            }),
        }
    }

    /// Returns the `(r, g, b, a)` tuple.
    pub const fn to_rgba(self) -> (u8, u8, u8, u8) {
        (self.r, self.g, self.b, self.a)
    }

    /// Converts this color into an [`egui::Color32`].
    pub fn to_egui(self) -> Color32 {
        if self.a == 255 {
            Color32::from_rgb(self.r, self.g, self.b)
        } else {
            Color32::from_rgba_unmultiplied(self.r, self.g, self.b, self.a)
        }
    }

    /// Formats this color as a CSS hex string (`#RRGGBB` or `#RRGGBBAA`).
    pub fn to_css(self) -> String {
        self.to_string()
    }

    /// Returns a copy of this color with a new alpha byte (`0..=255`).
    pub const fn with_alpha(self, alpha: u8) -> Self {
        Self { a: alpha, ..self }
    }

    /// Linearly blends `self` toward `other` by factor `t` clamped to `0.0..=1.0`.
    pub fn blend(self, other: Self, t: f32) -> Self {
        let t = t.clamp(0.0, 1.0);
        let inv = 1.0 - t;
        let mix = |a: u8, b: u8| -> u8 { ((a as f32) * inv + (b as f32) * t).round() as u8 };
        Self {
            r: mix(self.r, other.r),
            g: mix(self.g, other.g),
            b: mix(self.b, other.b),
            a: mix(self.a, other.a),
        }
    }

    /// Computes WCAG 2.1 relative luminance in `[0.0, 1.0]`.
    pub fn relative_luminance(self) -> f32 {
        fn linearize(channel: u8) -> f32 {
            let srgb = (channel as f32) / 255.0;
            if srgb <= 0.04045 {
                srgb / 12.92
            } else {
                ((srgb + 0.055) / 1.055).powf(2.4)
            }
        }
        0.2126 * linearize(self.r) + 0.7152 * linearize(self.g) + 0.0722 * linearize(self.b)
    }

    /// Computes the WCAG 2.1 contrast ratio between `self` and `other` (`1.0..=21.0`).
    pub fn contrast_with(self, other: Self) -> f32 {
        contrast_ratio(self, other)
    }
}

/// Computes the WCAG 2.1 contrast ratio between two colors (`1.0..=21.0`).
///
/// - `>= 4.5` meets WCAG AA for normal text.
/// - `>= 7.0` meets WCAG AAA for normal text.
pub fn contrast_ratio(a: ColorHex, b: ColorHex) -> f32 {
    let la = a.relative_luminance();
    let lb = b.relative_luminance();
    let (lighter, darker) = if la >= lb { (la, lb) } else { (lb, la) };
    (lighter + 0.05) / (darker + 0.05)
}

impl FromStr for ColorHex {
    type Err = ThemeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for ColorHex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.a == 255 {
            write!(f, "#{:02X}{:02X}{:02X}", self.r, self.g, self.b)
        } else {
            write!(
                f,
                "#{:02X}{:02X}{:02X}{:02X}",
                self.r, self.g, self.b, self.a
            )
        }
    }
}

impl From<ColorHex> for Color32 {
    fn from(value: ColorHex) -> Self {
        value.to_egui()
    }
}

impl Serialize for ColorHex {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for ColorHex {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::parse(&s).map_err(serde::de::Error::custom)
    }
}

/// Overall light/dark appearance hint used for `color-scheme` and base `egui::Visuals`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ThemeVariant {
    /// Dark surfaces with light text.
    #[default]
    Dark,
    /// Light surfaces with dark text.
    Light,
}

impl ThemeVariant {
    /// Returns the CSS `color-scheme` value (`"dark"` or `"light"`).
    pub const fn as_css_color_scheme(self) -> &'static str {
        match self {
            Self::Dark => "dark",
            Self::Light => "light",
        }
    }
}

/// Complete semantic color palette for Astralis chrome and `astralis://` internal pages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThemePalette {
    /// Main browser window background.
    pub window_bg: ColorHex,
    /// Navigation toolbar background.
    pub toolbar_bg: ColorHex,
    /// Tab strip container background.
    pub tab_bar_bg: ColorHex,
    /// Selected/active tab background.
    pub tab_active_bg: ColorHex,
    /// Unselected tab background.
    pub tab_inactive_bg: ColorHex,
    /// Hovered tab background.
    pub tab_hover_bg: ColorHex,
    /// Omnibox / text input fill.
    pub input_bg: ColorHex,
    /// Default input border color.
    pub input_border: ColorHex,
    /// Focused input border / ring color.
    pub input_focus_border: ColorHex,
    /// Secondary panels, menus, popovers, and cards.
    pub panel_bg: ColorHex,
    /// Primary legible foreground text.
    pub text_primary: ColorHex,
    /// Secondary descriptive text.
    pub text_secondary: ColorHex,
    /// Muted hints, placeholders, and metadata.
    pub text_muted: ColorHex,
    /// Primary brand/action accent color.
    pub accent: ColorHex,
    /// Accent color on pointer hover.
    pub accent_hover: ColorHex,
    /// Error / destructive action / dangerous URL indicator.
    pub danger: ColorHex,
    /// Warning / insecure HTTP / mixed content indicator.
    pub warning: ColorHex,
    /// Success / verified HTTPS / positive confirmation indicator.
    pub success: ColorHex,
    /// Chrome surface tint when browsing in Incognito mode.
    pub incognito_bg: ColorHex,
    /// Distinct accent color when browsing in Incognito mode.
    pub incognito_accent: ColorHex,
    /// Structural dividers, chrome separators, and widget outlines.
    pub border: ColorHex,
}

/// Partial palette overlay used by custom themes that specify `extends = "<base-id>"`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartialThemePalette {
    /// Optional override for [`ThemePalette::window_bg`].
    pub window_bg: Option<ColorHex>,
    /// Optional override for [`ThemePalette::toolbar_bg`].
    pub toolbar_bg: Option<ColorHex>,
    /// Optional override for [`ThemePalette::tab_bar_bg`].
    pub tab_bar_bg: Option<ColorHex>,
    /// Optional override for [`ThemePalette::tab_active_bg`].
    pub tab_active_bg: Option<ColorHex>,
    /// Optional override for [`ThemePalette::tab_inactive_bg`].
    pub tab_inactive_bg: Option<ColorHex>,
    /// Optional override for [`ThemePalette::tab_hover_bg`].
    pub tab_hover_bg: Option<ColorHex>,
    /// Optional override for [`ThemePalette::input_bg`].
    pub input_bg: Option<ColorHex>,
    /// Optional override for [`ThemePalette::input_border`].
    pub input_border: Option<ColorHex>,
    /// Optional override for [`ThemePalette::input_focus_border`].
    pub input_focus_border: Option<ColorHex>,
    /// Optional override for [`ThemePalette::panel_bg`].
    pub panel_bg: Option<ColorHex>,
    /// Optional override for [`ThemePalette::text_primary`].
    pub text_primary: Option<ColorHex>,
    /// Optional override for [`ThemePalette::text_secondary`].
    pub text_secondary: Option<ColorHex>,
    /// Optional override for [`ThemePalette::text_muted`].
    pub text_muted: Option<ColorHex>,
    /// Optional override for [`ThemePalette::accent`].
    pub accent: Option<ColorHex>,
    /// Optional override for [`ThemePalette::accent_hover`].
    pub accent_hover: Option<ColorHex>,
    /// Optional override for [`ThemePalette::danger`].
    pub danger: Option<ColorHex>,
    /// Optional override for [`ThemePalette::warning`].
    pub warning: Option<ColorHex>,
    /// Optional override for [`ThemePalette::success`].
    pub success: Option<ColorHex>,
    /// Optional override for [`ThemePalette::incognito_bg`].
    pub incognito_bg: Option<ColorHex>,
    /// Optional override for [`ThemePalette::incognito_accent`].
    pub incognito_accent: Option<ColorHex>,
    /// Optional override for [`ThemePalette::border`].
    pub border: Option<ColorHex>,
}

impl PartialThemePalette {
    /// Resolves this partial palette against an optional `base` palette.
    pub fn resolve(self, theme_id: &str, base: Option<&ThemePalette>) -> ThemeResult<ThemePalette> {
        let pick = |val: Option<ColorHex>,
                    fallback: Option<ColorHex>,
                    field: &'static str|
         -> ThemeResult<ColorHex> {
            val.or(fallback).ok_or_else(|| ThemeError::MissingField {
                theme_id: theme_id.to_string(),
                field,
            })
        };

        Ok(ThemePalette {
            window_bg: pick(self.window_bg, base.map(|b| b.window_bg), "window_bg")?,
            toolbar_bg: pick(self.toolbar_bg, base.map(|b| b.toolbar_bg), "toolbar_bg")?,
            tab_bar_bg: pick(self.tab_bar_bg, base.map(|b| b.tab_bar_bg), "tab_bar_bg")?,
            tab_active_bg: pick(
                self.tab_active_bg,
                base.map(|b| b.tab_active_bg),
                "tab_active_bg",
            )?,
            tab_inactive_bg: pick(
                self.tab_inactive_bg,
                base.map(|b| b.tab_inactive_bg),
                "tab_inactive_bg",
            )?,
            tab_hover_bg: pick(
                self.tab_hover_bg,
                base.map(|b| b.tab_hover_bg),
                "tab_hover_bg",
            )?,
            input_bg: pick(self.input_bg, base.map(|b| b.input_bg), "input_bg")?,
            input_border: pick(
                self.input_border,
                base.map(|b| b.input_border),
                "input_border",
            )?,
            input_focus_border: pick(
                self.input_focus_border,
                base.map(|b| b.input_focus_border),
                "input_focus_border",
            )?,
            panel_bg: pick(self.panel_bg, base.map(|b| b.panel_bg), "panel_bg")?,
            text_primary: pick(
                self.text_primary,
                base.map(|b| b.text_primary),
                "text_primary",
            )?,
            text_secondary: pick(
                self.text_secondary,
                base.map(|b| b.text_secondary),
                "text_secondary",
            )?,
            text_muted: pick(self.text_muted, base.map(|b| b.text_muted), "text_muted")?,
            accent: pick(self.accent, base.map(|b| b.accent), "accent")?,
            accent_hover: pick(
                self.accent_hover,
                base.map(|b| b.accent_hover),
                "accent_hover",
            )?,
            danger: pick(self.danger, base.map(|b| b.danger), "danger")?,
            warning: pick(self.warning, base.map(|b| b.warning), "warning")?,
            success: pick(self.success, base.map(|b| b.success), "success")?,
            incognito_bg: pick(
                self.incognito_bg,
                base.map(|b| b.incognito_bg),
                "incognito_bg",
            )?,
            incognito_accent: pick(
                self.incognito_accent,
                base.map(|b| b.incognito_accent),
                "incognito_accent",
            )?,
            border: pick(self.border, base.map(|b| b.border), "border")?,
        })
    }
}

/// Geometry and sizing metrics for browser chrome widgets.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ThemeMetrics {
    /// Rounding radius in logical pixels for buttons, inputs, tabs, and popovers.
    pub corner_radius: f32,
    /// Height of browser tabs in logical pixels.
    pub tab_height: f32,
    /// Height of the primary navigation toolbar in logical pixels.
    pub toolbar_height: f32,
    /// Base UI font size in logical pixels.
    pub font_size: f32,
    /// Compact internal spacing/padding in logical pixels.
    pub compact_padding: f32,
    /// Stroke thickness for borders and dividers in logical pixels.
    pub border_width: f32,
}

impl Default for ThemeMetrics {
    fn default() -> Self {
        Self {
            corner_radius: 8.0,
            tab_height: 32.0,
            toolbar_height: 40.0,
            font_size: 14.0,
            compact_padding: 6.0,
            border_width: 1.0,
        }
    }
}

/// Partial metrics overlay for themes extending another theme.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct PartialThemeMetrics {
    /// Optional override for [`ThemeMetrics::corner_radius`].
    pub corner_radius: Option<f32>,
    /// Optional override for [`ThemeMetrics::tab_height`].
    pub tab_height: Option<f32>,
    /// Optional override for [`ThemeMetrics::toolbar_height`].
    pub toolbar_height: Option<f32>,
    /// Optional override for [`ThemeMetrics::font_size`].
    pub font_size: Option<f32>,
    /// Optional override for [`ThemeMetrics::compact_padding`].
    pub compact_padding: Option<f32>,
    /// Optional override for [`ThemeMetrics::border_width`].
    pub border_width: Option<f32>,
}

impl PartialThemeMetrics {
    /// Applies any present overrides onto `base` (or [`ThemeMetrics::default`] if none).
    pub fn resolve(self, base: Option<&ThemeMetrics>) -> ThemeMetrics {
        let fallback = base.copied().unwrap_or_default();
        ThemeMetrics {
            corner_radius: self.corner_radius.unwrap_or(fallback.corner_radius),
            tab_height: self.tab_height.unwrap_or(fallback.tab_height),
            toolbar_height: self.toolbar_height.unwrap_or(fallback.toolbar_height),
            font_size: self.font_size.unwrap_or(fallback.font_size),
            compact_padding: self.compact_padding.unwrap_or(fallback.compact_padding),
            border_width: self.border_width.unwrap_or(fallback.border_width),
        }
    }
}

/// A fully resolved Astralis theme definition ready for rendering.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ThemeDefinition {
    /// Stable unique identifier (e.g., `"astralis-dark"`, `"nord"`, `"my-sunset"`).
    pub id: String,
    /// Human-friendly display name shown in `astralis://settings`.
    pub name: String,
    /// Optional theme author metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    /// Optional short description of the theme.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Optional theme version string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Light or dark theme variant.
    #[serde(default)]
    pub variant: ThemeVariant,
    /// Optional base theme ID this theme originally extended.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extends: Option<String>,
    /// Resolved semantic color palette.
    pub palette: ThemePalette,
    /// Resolved chrome geometry metrics.
    #[serde(default)]
    pub metrics: ThemeMetrics,
}

impl ThemeDefinition {
    /// Parses a standalone (complete) theme from TOML.
    pub fn from_toml_str(input: &str) -> ThemeResult<Self> {
        let theme: Self = toml::from_str(input)?;
        validate_theme_id(&theme.id)?;
        Ok(theme)
    }

    /// Parses a standalone (complete) theme from JSON.
    pub fn from_json_str(input: &str) -> ThemeResult<Self> {
        let theme: Self = serde_json::from_str(input)?;
        validate_theme_id(&theme.id)?;
        Ok(theme)
    }

    /// Serializes this theme to pretty human-readable TOML.
    pub fn to_toml_string(&self) -> ThemeResult<String> {
        Ok(toml::to_string_pretty(self)?)
    }

    /// Serializes this theme to pretty JSON.
    pub fn to_json_string(&self) -> ThemeResult<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }
}

/// Unresolved theme file (TOML or JSON) supporting partial `[palette]` and `[metrics]`
/// overrides via `extends = "<base-theme-id>"`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RawThemeFile {
    /// Unique theme identifier.
    pub id: String,
    /// Human-readable display name.
    pub name: String,
    /// Optional author.
    #[serde(default)]
    pub author: Option<String>,
    /// Optional description.
    #[serde(default)]
    pub description: Option<String>,
    /// Optional version.
    #[serde(default)]
    pub version: Option<String>,
    /// Optional variant override (inherits from base theme when omitted).
    #[serde(default)]
    pub variant: Option<ThemeVariant>,
    /// Optional base theme ID to inherit unspecified tokens from.
    #[serde(default)]
    pub extends: Option<String>,
    /// Palette colors (all required when `extends` is `None`; any subset when `extends` is `Some`).
    #[serde(default)]
    pub palette: PartialThemePalette,
    /// Optional metrics overrides.
    #[serde(default)]
    pub metrics: PartialThemeMetrics,
}

impl RawThemeFile {
    /// Parses a raw theme (full or `extends`-based partial) from TOML.
    pub fn from_toml_str(input: &str) -> ThemeResult<Self> {
        let raw: Self = toml::from_str(input)?;
        validate_theme_id(&raw.id)?;
        Ok(raw)
    }

    /// Parses a raw theme (full or `extends`-based partial) from JSON.
    pub fn from_json_str(input: &str) -> ThemeResult<Self> {
        let raw: Self = serde_json::from_str(input)?;
        validate_theme_id(&raw.id)?;
        Ok(raw)
    }

    /// Resolves this raw file into a complete [`ThemeDefinition`] using an optional base theme.
    pub fn resolve_with_base(self, base: Option<&ThemeDefinition>) -> ThemeResult<ThemeDefinition> {
        validate_theme_id(&self.id)?;
        let palette = self
            .palette
            .resolve(&self.id, base.map(|b| &b.palette))?;
        let metrics = self.metrics.resolve(base.map(|b| &b.metrics));
        let variant = self
            .variant
            .or_else(|| base.map(|b| b.variant))
            .unwrap_or_default();

        Ok(ThemeDefinition {
            id: self.id,
            name: self.name,
            author: self.author.or_else(|| base.and_then(|b| b.author.clone())),
            description: self.description,
            version: self.version,
            variant,
            extends: self.extends,
            palette,
            metrics,
        })
    }
}

/// Validates that a theme ID is safe for lookup and `<id>.toml` file naming.
pub fn validate_theme_id(id: &str) -> ThemeResult<()> {
    if id.is_empty()
        || id.len() > 64
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(ThemeError::InvalidThemeId(id.to_string()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_hex_color_formats_and_roundtrips() {
        let short = ColorHex::parse("#F0A").unwrap();
        assert_eq!(short.to_rgba(), (0xFF, 0x00, 0xAA, 0xFF));
        assert_eq!(short.to_string(), "#FF00AA");

        let full = ColorHex::parse("#1a2b3c").unwrap();
        assert_eq!(full.to_rgba(), (0x1A, 0x2B, 0x3C, 0xFF));
        assert_eq!(full.to_string(), "#1A2B3C");

        let with_alpha = ColorHex::parse("#1A2B3C80").unwrap();
        assert_eq!(with_alpha.to_rgba(), (0x1A, 0x2B, 0x3C, 0x80));
        assert_eq!(with_alpha.to_string(), "#1A2B3C80");

        let short_alpha = ColorHex::parse("#0F8C").unwrap();
        assert_eq!(short_alpha.to_rgba(), (0x00, 0xFF, 0x88, 0xCC));

        assert!(ColorHex::parse("FF00AA").is_err());
        assert!(ColorHex::parse("#12345").is_err());
        assert!(ColorHex::parse("#GGGGGG").is_err());
    }

    #[test]
    fn wcag_luminance_and_contrast_ratio_are_accurate() {
        let black = ColorHex::from_rgb(0, 0, 0);
        let white = ColorHex::from_rgb(255, 255, 255);

        assert!((black.relative_luminance() - 0.0).abs() < 1e-6);
        assert!((white.relative_luminance() - 1.0).abs() < 1e-6);

        let ratio = contrast_ratio(white, black);
        assert!((ratio - 21.0).abs() < 1e-4);
        assert!((contrast_ratio(black, white) - 21.0).abs() < 1e-4);
        assert!((contrast_ratio(white, white) - 1.0).abs() < 1e-4);
    }

    #[test]
    fn rejects_invalid_theme_ids() {
        assert!(validate_theme_id("astralis-dark").is_ok());
        assert!(validate_theme_id("my_theme_2").is_ok());
        assert!(validate_theme_id("").is_err());
        assert!(validate_theme_id("../escape").is_err());
        assert!(validate_theme_id("space name").is_err());
    }

    #[test]
    fn color_blend_alpha_and_missing_field_errors_work() {
        let a = ColorHex::from_rgb(0, 0, 0);
        let b = ColorHex::from_rgb(100, 200, 50);
        assert_eq!(a.blend(b, 0.0), a);
        assert_eq!(a.blend(b, 1.0), b);
        assert_eq!(a.blend(b, 0.5), ColorHex::from_rgb(50, 100, 25));

        let semi = ColorHex::parse("#FF000080").unwrap();
        assert_eq!(semi.to_egui().a(), 0x80);

        let incomplete = RawThemeFile::from_toml_str(
            r#"
id = "incomplete"
name = "Incomplete Standalone"
"#,
        )
        .unwrap();
        assert!(matches!(
            incomplete.resolve_with_base(None),
            Err(ThemeError::MissingField {
                field: "window_bg",
                ..
            })
        ));
    }
}
