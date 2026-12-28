//! Theme schema, built-in palettes, custom TOML/JSON theme inheritance,
//! `astralis://` CSS variable generation, and `egui::Visuals` rendering for Astralis.

pub mod builtins;
pub mod error;
pub mod manager;
pub mod schema;

pub use builtins::{
    DEFAULT_THEME_ID, astralis_dark, astralis_light, builtin_theme_by_id, builtin_themes,
    high_contrast, nord,
};
pub use error::{ThemeError, ThemeResult};
pub use manager::{ChromeColors, ReloadReport, ThemeLoadWarning, ThemeManager, write_theme_toml};
pub use schema::{
    ColorHex, PartialThemeMetrics, PartialThemePalette, RawThemeFile, ThemeDefinition,
    ThemeMetrics, ThemePalette, ThemeVariant, contrast_ratio, validate_theme_id,
};
