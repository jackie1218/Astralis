//! Polished built-in Astralis themes:
//! - [`astralis_dark`] (`"astralis-dark"`): Cosmic indigo/slate default dark theme.
//! - [`astralis_light`] (`"astralis-light"`): Clean crisp daylight light theme.
//! - [`nord`] (`"nord"`): Arctic blue-slate Nord palette.
//! - [`high_contrast`] (`"high-contrast"`): WCAG AAA (`>= 7:1`) accessible high-contrast theme.

use crate::schema::{ColorHex, ThemeDefinition, ThemeMetrics, ThemePalette, ThemeVariant};

/// Default built-in theme ID (`"astralis-dark"`).
pub const DEFAULT_THEME_ID: &str = "astralis-dark";

/// Helper to construct a compile-time opaque [`ColorHex`] from 24-bit hex literal `0xRRGGBB`.
const fn hex(rgb: u32) -> ColorHex {
    ColorHex::from_rgb(
        ((rgb >> 16) & 0xFF) as u8,
        ((rgb >> 8) & 0xFF) as u8,
        (rgb & 0xFF) as u8,
    )
}

/// Returns all 4 built-in themes in display order.
pub fn builtin_themes() -> Vec<ThemeDefinition> {
    vec![astralis_dark(), astralis_light(), nord(), high_contrast()]
}

/// Looks up a built-in theme by its ID.
pub fn builtin_theme_by_id(id: &str) -> Option<ThemeDefinition> {
    match id {
        "astralis-dark" => Some(astralis_dark()),
        "astralis-light" => Some(astralis_light()),
        "nord" => Some(nord()),
        "high-contrast" => Some(high_contrast()),
        _ => None,
    }
}

/// Built-in default theme: cosmic indigo & deep slate (`"astralis-dark"`).
pub fn astralis_dark() -> ThemeDefinition {
    ThemeDefinition {
        id: "astralis-dark".to_string(),
        name: "Astralis Dark".to_string(),
        author: Some("Astralis Contributors".to_string()),
        description: Some("Default cosmic indigo and deep slate dark theme.".to_string()),
        version: Some("1.0.0".to_string()),
        variant: ThemeVariant::Dark,
        extends: None,
        palette: ThemePalette {
            window_bg: hex(0x0E111B),
            toolbar_bg: hex(0x151927),
            tab_bar_bg: hex(0x101420),
            tab_active_bg: hex(0x21273D),
            tab_inactive_bg: hex(0x141826),
            tab_hover_bg: hex(0x1C2236),
            input_bg: hex(0x0B0E17),
            input_border: hex(0x2C3450),
            input_focus_border: hex(0x7C83FD),
            panel_bg: hex(0x171C2C),
            text_primary: hex(0xECEFF8),
            text_secondary: hex(0xB4BDD8),
            text_muted: hex(0x8893B3),
            accent: hex(0x7C83FD),
            accent_hover: hex(0x9BA1FF),
            danger: hex(0xF87171),
            warning: hex(0xFBBF24),
            success: hex(0x34D399),
            incognito_bg: hex(0x1E1333),
            incognito_accent: hex(0xC084FC),
            border: hex(0x262D45),
        },
        metrics: ThemeMetrics::default(),
    }
}

/// Built-in clean crisp daylight theme (`"astralis-light"`).
pub fn astralis_light() -> ThemeDefinition {
    ThemeDefinition {
        id: "astralis-light".to_string(),
        name: "Astralis Light".to_string(),
        author: Some("Astralis Contributors".to_string()),
        description: Some("Clean, crisp daylight interface with indigo accents.".to_string()),
        version: Some("1.0.0".to_string()),
        variant: ThemeVariant::Light,
        extends: None,
        palette: ThemePalette {
            window_bg: hex(0xF5F7FB),
            toolbar_bg: hex(0xFFFFFF),
            tab_bar_bg: hex(0xE8ECF4),
            tab_active_bg: hex(0xFFFFFF),
            tab_inactive_bg: hex(0xE1E6F0),
            tab_hover_bg: hex(0xEEF1F7),
            input_bg: hex(0xF1F4FA),
            input_border: hex(0xCBD5E1),
            input_focus_border: hex(0x4F46E5),
            panel_bg: hex(0xFFFFFF),
            text_primary: hex(0x111827),
            text_secondary: hex(0x374151),
            text_muted: hex(0x5B6475),
            accent: hex(0x4F46E5),
            accent_hover: hex(0x4338CA),
            danger: hex(0xDC2626),
            warning: hex(0xB45309),
            success: hex(0x047857),
            incognito_bg: hex(0xECE4F9),
            incognito_accent: hex(0x6D28D9),
            border: hex(0xD5DCE8),
        },
        metrics: ThemeMetrics::default(),
    }
}

/// Built-in Nord theme (`"nord"`), crafted from the Arctic Polar Night, Snow Storm,
/// Frost, and Aurora palettes.
pub fn nord() -> ThemeDefinition {
    ThemeDefinition {
        id: "nord".to_string(),
        name: "Nord".to_string(),
        author: Some("Astralis Contributors".to_string()),
        description: Some("Arctic, north-bluish Polar Night and Frost palette.".to_string()),
        version: Some("1.0.0".to_string()),
        variant: ThemeVariant::Dark,
        extends: None,
        palette: ThemePalette {
            window_bg: hex(0x2E3440),
            toolbar_bg: hex(0x3B4252),
            tab_bar_bg: hex(0x272C36),
            tab_active_bg: hex(0x434C5E),
            tab_inactive_bg: hex(0x2E3440),
            tab_hover_bg: hex(0x3B4252),
            input_bg: hex(0x242933),
            input_border: hex(0x4C566A),
            input_focus_border: hex(0x88C0D0),
            panel_bg: hex(0x3B4252),
            text_primary: hex(0xECEFF4),
            text_secondary: hex(0xD8DEE9),
            text_muted: hex(0xA3AFC4),
            accent: hex(0x88C0D0),
            accent_hover: hex(0x8FBCBB),
            danger: hex(0xBF616A),
            warning: hex(0xEBCB8B),
            success: hex(0xA3BE8C),
            incognito_bg: hex(0x2C223B),
            incognito_accent: hex(0xB48EAD),
            border: hex(0x4C566A),
        },
        metrics: ThemeMetrics::default(),
    }
}

/// Built-in WCAG AAA (`>= 7:1` contrast) accessible theme (`"high-contrast"`).
pub fn high_contrast() -> ThemeDefinition {
    ThemeDefinition {
        id: "high-contrast".to_string(),
        name: "High Contrast".to_string(),
        author: Some("Astralis Contributors".to_string()),
        description: Some(
            "Maximum legibility theme meeting WCAG AAA (>= 7:1) contrast across all surfaces."
                .to_string(),
        ),
        version: Some("1.0.0".to_string()),
        variant: ThemeVariant::Dark,
        extends: None,
        palette: ThemePalette {
            window_bg: hex(0x000000),
            toolbar_bg: hex(0x0A0A0A),
            tab_bar_bg: hex(0x000000),
            tab_active_bg: hex(0x1A1A1A),
            tab_inactive_bg: hex(0x080808),
            tab_hover_bg: hex(0x242424),
            input_bg: hex(0x000000),
            input_border: hex(0xFFFFFF),
            input_focus_border: hex(0x7AEBFF),
            panel_bg: hex(0x0D0D0D),
            text_primary: hex(0xFFFFFF),
            text_secondary: hex(0xF0F0F0),
            text_muted: hex(0xD4D4D4),
            accent: hex(0x7AEBFF),
            accent_hover: hex(0xB3F5FF),
            danger: hex(0xFF9494),
            warning: hex(0xFFE066),
            success: hex(0x73FF9E),
            incognito_bg: hex(0x160026),
            incognito_accent: hex(0xE8B8FF),
            border: hex(0xFFFFFF),
        },
        metrics: ThemeMetrics {
            corner_radius: 4.0,
            tab_height: 36.0,
            toolbar_height: 44.0,
            font_size: 16.0,
            compact_padding: 8.0,
            border_width: 2.0,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::contrast_ratio;

    #[test]
    fn high_contrast_meets_wcag_aaa_everywhere() {
        let hc = high_contrast();
        let p = hc.palette;
        let surfaces = [
            ("window_bg", p.window_bg),
            ("toolbar_bg", p.toolbar_bg),
            ("tab_bar_bg", p.tab_bar_bg),
            ("tab_active_bg", p.tab_active_bg),
            ("tab_inactive_bg", p.tab_inactive_bg),
            ("tab_hover_bg", p.tab_hover_bg),
            ("input_bg", p.input_bg),
            ("panel_bg", p.panel_bg),
            ("incognito_bg", p.incognito_bg),
        ];
        let foregrounds = [
            ("text_primary", p.text_primary),
            ("text_secondary", p.text_secondary),
            ("text_muted", p.text_muted),
            ("accent", p.accent),
            ("accent_hover", p.accent_hover),
            ("danger", p.danger),
            ("warning", p.warning),
            ("success", p.success),
            ("incognito_accent", p.incognito_accent),
        ];

        for (s_name, surface) in surfaces {
            for (f_name, fg) in foregrounds {
                let ratio = contrast_ratio(fg, surface);
                assert!(
                    ratio >= 7.0,
                    "high-contrast {f_name} ({fg}) on {s_name} ({surface}) has ratio {ratio:.2} < 7.0 (WCAG AAA)"
                );
            }
        }
    }

    #[test]
    fn all_builtins_meet_wcag_aa_for_primary_text_and_incognito() {
        for theme in builtin_themes() {
            let p = theme.palette;
            for (name, bg) in [
                ("window_bg", p.window_bg),
                ("toolbar_bg", p.toolbar_bg),
                ("tab_active_bg", p.tab_active_bg),
                ("input_bg", p.input_bg),
                ("panel_bg", p.panel_bg),
                ("incognito_bg", p.incognito_bg),
            ] {
                let ratio = contrast_ratio(p.text_primary, bg);
                assert!(
                    ratio >= 4.5,
                    "theme '{}' primary text on {name} has ratio {ratio:.2} < 4.5 (WCAG AA)",
                    theme.id
                );
            }
        }
    }

    #[test]
    fn builtin_lookup_and_toml_json_roundtrip_succeed() {
        for id in ["astralis-dark", "astralis-light", "nord", "high-contrast"] {
            let theme = builtin_theme_by_id(id).expect("built-in theme should exist");
            assert_eq!(theme.id, id);

            let toml_str = theme.to_toml_string().unwrap();
            let from_toml = ThemeDefinition::from_toml_str(&toml_str).unwrap();
            assert_eq!(from_toml, theme);

            let json_str = theme.to_json_string().unwrap();
            let from_json = ThemeDefinition::from_json_str(&json_str).unwrap();
            assert_eq!(from_json, theme);
        }
        assert!(builtin_theme_by_id("unknown").is_none());
    }
}
