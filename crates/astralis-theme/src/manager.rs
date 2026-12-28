//! Theme loading, `extends` inheritance resolution, live theme switching,
//! CSS custom property export for `astralis://` pages, and `egui::Visuals` rendering.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

use egui::style::{Selection, WidgetVisuals, Widgets};
use egui::{Color32, CornerRadius, Stroke, Visuals};

use crate::builtins::{DEFAULT_THEME_ID, builtin_themes};
use crate::error::{ThemeError, ThemeResult};
use crate::schema::{ColorHex, RawThemeFile, ThemeDefinition, ThemeVariant, validate_theme_id};

/// Non-fatal diagnostic recorded when scanning a custom themes directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThemeLoadWarning {
    /// Path of the file that failed to parse or resolve.
    pub path: PathBuf,
    /// Human-readable reason for skipping the file.
    pub message: String,
}

/// Summary returned by [`ThemeManager::reload_custom_themes`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReloadReport {
    /// Number of custom themes successfully loaded and resolved.
    pub loaded: usize,
    /// Warnings for any malformed or unresolvable custom theme files skipped during scan.
    pub warnings: Vec<ThemeLoadWarning>,
}

/// Resolved [`egui::Color32`] chrome colors for rendering the browser UI,
/// already adjusted for normal vs. incognito mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChromeColors {
    /// Main window background.
    pub window_bg: Color32,
    /// Toolbar background.
    pub toolbar_bg: Color32,
    /// Tab bar strip background.
    pub tab_bar_bg: Color32,
    /// Active tab background.
    pub tab_active_bg: Color32,
    /// Inactive tab background.
    pub tab_inactive_bg: Color32,
    /// Hovered tab background.
    pub tab_hover_bg: Color32,
    /// Address bar / text input fill.
    pub input_bg: Color32,
    /// Address bar default border.
    pub input_border: Color32,
    /// Address bar focused border.
    pub input_focus_border: Color32,
    /// Panel / menu / popover background.
    pub panel_bg: Color32,
    /// Primary foreground text.
    pub text_primary: Color32,
    /// Secondary foreground text.
    pub text_secondary: Color32,
    /// Muted foreground text.
    pub text_muted: Color32,
    /// Active accent color (swaps to `incognito_accent` in incognito mode).
    pub accent: Color32,
    /// Hovered accent color.
    pub accent_hover: Color32,
    /// Semantic danger / error color.
    pub danger: Color32,
    /// Semantic warning color.
    pub warning: Color32,
    /// Semantic success color.
    pub success: Color32,
    /// Raw incognito background tint.
    pub incognito_bg: Color32,
    /// Raw incognito accent color.
    pub incognito_accent: Color32,
    /// Border / separator stroke color.
    pub border: Color32,
}

impl ThemeDefinition {
    /// Computes resolved [`ChromeColors`] (`egui::Color32`) for rendering browser chrome,
    /// applying distinct incognito surface tinting and accenting when `is_incognito` is `true`.
    pub fn chrome_colors(&self, is_incognito: bool) -> ChromeColors {
        let p = self.palette;
        if !is_incognito {
            return ChromeColors {
                window_bg: p.window_bg.to_egui(),
                toolbar_bg: p.toolbar_bg.to_egui(),
                tab_bar_bg: p.tab_bar_bg.to_egui(),
                tab_active_bg: p.tab_active_bg.to_egui(),
                tab_inactive_bg: p.tab_inactive_bg.to_egui(),
                tab_hover_bg: p.tab_hover_bg.to_egui(),
                input_bg: p.input_bg.to_egui(),
                input_border: p.input_border.to_egui(),
                input_focus_border: p.input_focus_border.to_egui(),
                panel_bg: p.panel_bg.to_egui(),
                text_primary: p.text_primary.to_egui(),
                text_secondary: p.text_secondary.to_egui(),
                text_muted: p.text_muted.to_egui(),
                accent: p.accent.to_egui(),
                accent_hover: p.accent_hover.to_egui(),
                danger: p.danger.to_egui(),
                warning: p.warning.to_egui(),
                success: p.success.to_egui(),
                incognito_bg: p.incognito_bg.to_egui(),
                incognito_accent: p.incognito_accent.to_egui(),
                border: p.border.to_egui(),
            };
        }

        // Distinct incognito chrome palette derived from `incognito_bg` and `incognito_accent`.
        let inc_bg = p.incognito_bg;
        let inc_accent = p.incognito_accent;
        let inc_toolbar = inc_bg.blend(p.toolbar_bg, 0.20);
        let inc_tab_active = inc_bg.blend(p.tab_active_bg, 0.35);
        let inc_tab_inactive = inc_bg.blend(p.tab_inactive_bg, 0.15);
        let inc_tab_hover = inc_bg.blend(inc_accent, 0.18);
        let inc_input_bg = inc_bg.blend(p.input_bg, 0.35);
        let inc_panel_bg = inc_bg.blend(p.panel_bg, 0.25);
        let inc_border = p.border.blend(inc_accent, 0.35);
        let inc_accent_hover = inc_accent.blend(p.text_primary, 0.18);

        ChromeColors {
            window_bg: inc_bg.to_egui(),
            toolbar_bg: inc_toolbar.to_egui(),
            tab_bar_bg: inc_bg.to_egui(),
            tab_active_bg: inc_tab_active.to_egui(),
            tab_inactive_bg: inc_tab_inactive.to_egui(),
            tab_hover_bg: inc_tab_hover.to_egui(),
            input_bg: inc_input_bg.to_egui(),
            input_border: inc_border.to_egui(),
            input_focus_border: inc_accent.to_egui(),
            panel_bg: inc_panel_bg.to_egui(),
            text_primary: p.text_primary.to_egui(),
            text_secondary: p.text_secondary.to_egui(),
            text_muted: p.text_muted.to_egui(),
            accent: inc_accent.to_egui(),
            accent_hover: inc_accent_hover.to_egui(),
            danger: p.danger.to_egui(),
            warning: p.warning.to_egui(),
            success: p.success.to_egui(),
            incognito_bg: inc_bg.to_egui(),
            incognito_accent: inc_accent.to_egui(),
            border: inc_border.to_egui(),
        }
    }

    /// Generates a `:root { ... }` CSS custom property stylesheet for `astralis://`
    /// internal pages (`astralis://newtab`, `astralis://settings`, `astralis://vault`, etc.).
    pub fn to_css_variables(&self, is_incognito: bool) -> String {
        let p = self.palette;
        let m = self.metrics;

        let effective_bg = if is_incognito {
            p.incognito_bg
        } else {
            p.window_bg
        };
        let effective_toolbar = if is_incognito {
            p.incognito_bg.blend(p.toolbar_bg, 0.20)
        } else {
            p.toolbar_bg
        };
        let effective_tab_bar = if is_incognito {
            p.incognito_bg
        } else {
            p.tab_bar_bg
        };
        let effective_tab_active = if is_incognito {
            p.incognito_bg.blend(p.tab_active_bg, 0.35)
        } else {
            p.tab_active_bg
        };
        let effective_panel = if is_incognito {
            p.incognito_bg.blend(p.panel_bg, 0.25)
        } else {
            p.panel_bg
        };
        let effective_accent = if is_incognito {
            p.incognito_accent
        } else {
            p.accent
        };
        let effective_accent_hover = if is_incognito {
            p.incognito_accent.blend(p.text_primary, 0.18)
        } else {
            p.accent_hover
        };
        let effective_focus_border = if is_incognito {
            p.incognito_accent
        } else {
            p.input_focus_border
        };

        format!(
            ":root {{\n\
             \x20 color-scheme: {scheme};\n\
             \x20 --astralis-bg: {bg};\n\
             \x20 --astralis-window-bg: {window_bg};\n\
             \x20 --astralis-toolbar-bg: {toolbar_bg};\n\
             \x20 --astralis-tab-bar-bg: {tab_bar_bg};\n\
             \x20 --astralis-tab-active-bg: {tab_active_bg};\n\
             \x20 --astralis-tab-inactive-bg: {tab_inactive_bg};\n\
             \x20 --astralis-tab-hover-bg: {tab_hover_bg};\n\
             \x20 --astralis-input-bg: {input_bg};\n\
             \x20 --astralis-input-border: {input_border};\n\
             \x20 --astralis-input-focus-border: {input_focus_border};\n\
             \x20 --astralis-panel-bg: {panel_bg};\n\
             \x20 --astralis-text-primary: {text_primary};\n\
             \x20 --astralis-text-secondary: {text_secondary};\n\
             \x20 --astralis-text-muted: {text_muted};\n\
             \x20 --astralis-accent: {accent};\n\
             \x20 --astralis-accent-hover: {accent_hover};\n\
             \x20 --astralis-danger: {danger};\n\
             \x20 --astralis-warning: {warning};\n\
             \x20 --astralis-success: {success};\n\
             \x20 --astralis-incognito-bg: {incognito_bg};\n\
             \x20 --astralis-incognito-accent: {incognito_accent};\n\
             \x20 --astralis-border: {border};\n\
             \x20 --astralis-corner-radius: {corner_radius}px;\n\
             \x20 --astralis-tab-height: {tab_height}px;\n\
             \x20 --astralis-toolbar-height: {toolbar_height}px;\n\
             \x20 --astralis-font-size: {font_size}px;\n\
             \x20 --astralis-compact-padding: {compact_padding}px;\n\
             \x20 --astralis-border-width: {border_width}px;\n\
             }}",
            scheme = self.variant.as_css_color_scheme(),
            bg = effective_bg.to_css(),
            window_bg = p.window_bg.to_css(),
            toolbar_bg = effective_toolbar.to_css(),
            tab_bar_bg = effective_tab_bar.to_css(),
            tab_active_bg = effective_tab_active.to_css(),
            tab_inactive_bg = p.tab_inactive_bg.to_css(),
            tab_hover_bg = p.tab_hover_bg.to_css(),
            input_bg = p.input_bg.to_css(),
            input_border = p.input_border.to_css(),
            input_focus_border = effective_focus_border.to_css(),
            panel_bg = effective_panel.to_css(),
            text_primary = p.text_primary.to_css(),
            text_secondary = p.text_secondary.to_css(),
            text_muted = p.text_muted.to_css(),
            accent = effective_accent.to_css(),
            accent_hover = effective_accent_hover.to_css(),
            danger = p.danger.to_css(),
            warning = p.warning.to_css(),
            success = p.success.to_css(),
            incognito_bg = p.incognito_bg.to_css(),
            incognito_accent = p.incognito_accent.to_css(),
            border = p.border.to_css(),
            corner_radius = m.corner_radius,
            tab_height = m.tab_height,
            toolbar_height = m.toolbar_height,
            font_size = m.font_size,
            compact_padding = m.compact_padding,
            border_width = m.border_width,
        )
    }

    /// Converts this theme into [`egui::Visuals`] configured for the browser chrome.
    ///
    /// When `is_incognito` is `true`, panels, windows, selections, and focus strokes
    /// adopt the theme's incognito tint (`incognito_bg` + `incognito_accent`).
    pub fn to_egui_visuals(&self, is_incognito: bool) -> Visuals {
        let mut visuals = match self.variant {
            ThemeVariant::Dark => Visuals::dark(),
            ThemeVariant::Light => Visuals::light(),
        };

        let colors = self.chrome_colors(is_incognito);
        let radius_u8 = self.metrics.corner_radius.round().clamp(0.0, 255.0) as u8;
        let corner_radius = CornerRadius::same(radius_u8);
        let border_width = self.metrics.border_width.max(0.5);

        visuals.dark_mode = self.variant == ThemeVariant::Dark;
        visuals.override_text_color = Some(colors.text_primary);
        visuals.weak_text_color = Some(colors.text_muted);
        visuals.hyperlink_color = colors.accent;

        visuals.panel_fill = colors.toolbar_bg;
        visuals.window_fill = colors.panel_bg;
        visuals.window_stroke = Stroke::new(border_width, colors.border);
        visuals.window_corner_radius = corner_radius;
        visuals.menu_corner_radius = corner_radius;

        visuals.faint_bg_color = colors.tab_inactive_bg;
        visuals.extreme_bg_color = colors.input_bg;
        visuals.text_edit_bg_color = Some(colors.input_bg);

        visuals.warn_fg_color = colors.warning;
        visuals.error_fg_color = colors.danger;

        let selection_bg = if is_incognito {
            self.palette.incognito_accent.with_alpha(96).to_egui()
        } else {
            self.palette.accent.with_alpha(96).to_egui()
        };
        visuals.selection = Selection {
            bg_fill: selection_bg,
            stroke: Stroke::new(border_width, colors.input_focus_border),
        };

        visuals.widgets = Widgets {
            noninteractive: WidgetVisuals {
                bg_fill: colors.panel_bg,
                weak_bg_fill: colors.toolbar_bg,
                bg_stroke: Stroke::new(border_width, colors.border),
                corner_radius,
                fg_stroke: Stroke::new(1.0, colors.text_secondary),
                expansion: 0.0,
            },
            inactive: WidgetVisuals {
                bg_fill: colors.tab_inactive_bg,
                weak_bg_fill: colors.tab_inactive_bg,
                bg_stroke: Stroke::new(border_width, colors.input_border),
                corner_radius,
                fg_stroke: Stroke::new(1.0, colors.text_primary),
                expansion: 0.0,
            },
            hovered: WidgetVisuals {
                bg_fill: colors.tab_hover_bg,
                weak_bg_fill: colors.tab_hover_bg,
                bg_stroke: Stroke::new(border_width, colors.accent_hover),
                corner_radius,
                fg_stroke: Stroke::new(1.5, colors.text_primary),
                expansion: 0.0,
            },
            active: WidgetVisuals {
                bg_fill: colors.tab_active_bg,
                weak_bg_fill: colors.tab_active_bg,
                bg_stroke: Stroke::new(border_width, colors.accent),
                corner_radius,
                fg_stroke: Stroke::new(1.5, colors.text_primary),
                expansion: 0.0,
            },
            open: WidgetVisuals {
                bg_fill: colors.panel_bg,
                weak_bg_fill: colors.tab_active_bg,
                bg_stroke: Stroke::new(border_width, colors.accent),
                corner_radius,
                fg_stroke: Stroke::new(1.0, colors.text_primary),
                expansion: 0.0,
            },
        };

        visuals
    }
}

/// Writes `theme` to `<dir>/<theme.id>.toml` in human-readable TOML format.
pub fn write_theme_toml(dir: &Path, theme: &ThemeDefinition) -> ThemeResult<PathBuf> {
    validate_theme_id(&theme.id)?;
    std::fs::create_dir_all(dir)?;
    let path = dir.join(format!("{}.toml", theme.id));
    let toml_str = theme.to_toml_string()?;
    std::fs::write(&path, toml_str)?;
    Ok(path)
}

/// Manages built-in and custom themes, `extends` inheritance resolution,
/// active theme switching, CSS variable generation, and `egui::Visuals` output.
#[derive(Debug, Clone)]
pub struct ThemeManager {
    themes: BTreeMap<String, ThemeDefinition>,
    active_id: String,
    custom_dir: Option<PathBuf>,
}

impl Default for ThemeManager {
    fn default() -> Self {
        Self::new()
    }
}

impl ThemeManager {
    /// Creates a [`ThemeManager`] populated with all 4 built-in themes and
    /// `"astralis-dark"` set as active.
    pub fn new() -> Self {
        let mut themes = BTreeMap::new();
        for theme in builtin_themes() {
            themes.insert(theme.id.clone(), theme);
        }
        Self {
            themes,
            active_id: DEFAULT_THEME_ID.to_string(),
            custom_dir: None,
        }
    }

    /// Creates a [`ThemeManager`] configured to load custom `*.toml` / `*.json`
    /// themes from `dir` on top of the built-in themes.
    ///
    /// If `dir` does not exist yet, only built-in themes are loaded without error.
    pub fn with_custom_dir(dir: impl Into<PathBuf>) -> ThemeResult<Self> {
        let mut manager = Self::new();
        manager.custom_dir = Some(dir.into());
        manager.reload_custom_themes()?;
        Ok(manager)
    }

    /// Returns the configured custom themes directory, if any.
    pub fn custom_dir(&self) -> Option<&Path> {
        self.custom_dir.as_deref()
    }

    /// Sets or changes the custom themes directory without immediately reloading.
    pub fn set_custom_dir(&mut self, dir: Option<PathBuf>) {
        self.custom_dir = dir;
    }

    /// Returns the currently active [`ThemeDefinition`].
    pub fn active_theme(&self) -> &ThemeDefinition {
        self.themes
            .get(&self.active_id)
            .or_else(|| self.themes.get(DEFAULT_THEME_ID))
            .expect("built-in default theme must always be present")
    }

    /// Returns the ID of the currently active theme.
    pub fn active_id(&self) -> &str {
        &self.active_id
    }

    /// Switches the active theme to `id`, returning [`ThemeError::ThemeNotFound`]
    /// if no built-in or loaded custom theme matches `id`.
    pub fn set_active(&mut self, id: &str) -> ThemeResult<()> {
        if !self.themes.contains_key(id) {
            return Err(ThemeError::ThemeNotFound(id.to_string()));
        }
        self.active_id = id.to_string();
        Ok(())
    }

    /// Looks up any loaded theme by `id`.
    pub fn get_theme(&self, id: &str) -> Option<&ThemeDefinition> {
        self.themes.get(id)
    }

    /// Returns all available themes (built-ins + loaded custom themes), ordered by ID.
    pub fn list_themes(&self) -> Vec<&ThemeDefinition> {
        self.themes.values().collect()
    }

    /// Registers a fully resolved [`ThemeDefinition`] directly in memory.
    pub fn register_theme(&mut self, theme: ThemeDefinition) -> ThemeResult<()> {
        validate_theme_id(&theme.id)?;
        self.themes.insert(theme.id.clone(), theme);
        Ok(())
    }

    /// Parses and registers a single custom TOML theme string (supporting `extends`).
    pub fn register_toml_str(&mut self, toml_str: &str) -> ThemeResult<ThemeDefinition> {
        let raw = RawThemeFile::from_toml_str(toml_str)?;
        let base = match raw.extends.as_deref() {
            Some(base_id) => Some(
                self.themes
                    .get(base_id)
                    .ok_or_else(|| ThemeError::ThemeNotFound(base_id.to_string()))?,
            ),
            None => None,
        };
        let resolved = raw.resolve_with_base(base)?;
        self.themes.insert(resolved.id.clone(), resolved.clone());
        Ok(resolved)
    }

    /// Parses and registers a single custom JSON theme string (supporting `extends`).
    pub fn register_json_str(&mut self, json_str: &str) -> ThemeResult<ThemeDefinition> {
        let raw = RawThemeFile::from_json_str(json_str)?;
        let base = match raw.extends.as_deref() {
            Some(base_id) => Some(
                self.themes
                    .get(base_id)
                    .ok_or_else(|| ThemeError::ThemeNotFound(base_id.to_string()))?,
            ),
            None => None,
        };
        let resolved = raw.resolve_with_base(base)?;
        self.themes.insert(resolved.id.clone(), resolved.clone());
        Ok(resolved)
    }

    /// Re-scans the configured custom `themes/` directory (`*.toml` and `*.json`),
    /// resolving multi-level `extends` inheritance chains on top of the built-in themes.
    ///
    /// Invalid or cyclic custom theme files are recorded in [`ReloadReport::warnings`]
    /// rather than aborting loading of valid themes. If the previously active custom
    /// theme was deleted, falls back cleanly to `"astralis-dark"`.
    pub fn reload_custom_themes(&mut self) -> ThemeResult<ReloadReport> {
        // Reset registry to built-in themes first so deleted custom files disappear cleanly.
        let mut resolved: BTreeMap<String, ThemeDefinition> = BTreeMap::new();
        for theme in builtin_themes() {
            resolved.insert(theme.id.clone(), theme);
        }

        let mut report = ReloadReport::default();
        let Some(dir) = self.custom_dir.clone() else {
            self.themes = resolved;
            if !self.themes.contains_key(&self.active_id) {
                self.active_id = DEFAULT_THEME_ID.to_string();
            }
            return Ok(report);
        };

        if !dir.exists() {
            self.themes = resolved;
            if !self.themes.contains_key(&self.active_id) {
                self.active_id = DEFAULT_THEME_ID.to_string();
            }
            return Ok(report);
        }

        let mut pending: BTreeMap<String, (PathBuf, RawThemeFile)> = BTreeMap::new();
        let mut entries: Vec<PathBuf> = std::fs::read_dir(&dir)?
            .filter_map(|e| e.ok().map(|entry| entry.path()))
            .collect();
        entries.sort();

        for path in entries {
            if !path.is_file() {
                continue;
            }
            let ext = path
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.to_ascii_lowercase());
            let parsed = match ext.as_deref() {
                Some("toml") => std::fs::read_to_string(&path)
                    .map_err(ThemeError::from)
                    .and_then(|s| RawThemeFile::from_toml_str(&s)),
                Some("json") => std::fs::read_to_string(&path)
                    .map_err(ThemeError::from)
                    .and_then(|s| RawThemeFile::from_json_str(&s)),
                _ => continue,
            };

            match parsed {
                Ok(raw) => {
                    pending.insert(raw.id.clone(), (path, raw));
                }
                Err(err) => {
                    report.warnings.push(ThemeLoadWarning {
                        path,
                        message: err.to_string(),
                    });
                }
            }
        }

        // Resolve all pending custom themes with recursive inheritance & cycle detection.
        let ids: Vec<String> = pending.keys().cloned().collect();
        for id in ids {
            if !pending.contains_key(&id) {
                continue;
            }
            let mut visiting = HashSet::new();
            match resolve_pending_theme(&id, &mut pending, &mut resolved, &mut visiting) {
                Ok(count) => report.loaded += count,
                Err((path, err)) => {
                    report.warnings.push(ThemeLoadWarning {
                        path,
                        message: err.to_string(),
                    });
                }
            }
        }

        self.themes = resolved;
        if !self.themes.contains_key(&self.active_id) {
            self.active_id = DEFAULT_THEME_ID.to_string();
        }
        Ok(report)
    }

    /// Saves `theme` as `<dir>/<theme.id>.toml` in human-readable TOML format.
    pub fn save_theme_toml(&self, dir: &Path, theme: &ThemeDefinition) -> ThemeResult<PathBuf> {
        write_theme_toml(dir, theme)
    }

    /// Generates `:root { --astralis-bg: ...; ... }` CSS custom properties for the active theme.
    pub fn to_css_variables(&self, is_incognito: bool) -> String {
        self.active_theme().to_css_variables(is_incognito)
    }

    /// Builds [`egui::Visuals`] for the active theme (with incognito tinting when `is_incognito` is `true`).
    pub fn to_egui_visuals(&self, is_incognito: bool) -> Visuals {
        self.active_theme().to_egui_visuals(is_incognito)
    }

    /// Returns all resolved [`egui::Color32`] chrome colors for the active theme.
    pub fn chrome_colors(&self, is_incognito: bool) -> ChromeColors {
        self.active_theme().chrome_colors(is_incognito)
    }

    // --- Direct egui::Color32 helper accessors for ergonomic GUI rendering ---

    /// Active window background color.
    pub fn window_bg_color(&self, is_incognito: bool) -> Color32 {
        self.chrome_colors(is_incognito).window_bg
    }

    /// Active toolbar background color.
    pub fn toolbar_bg_color(&self, is_incognito: bool) -> Color32 {
        self.chrome_colors(is_incognito).toolbar_bg
    }

    /// Active tab bar background color.
    pub fn tab_bar_bg_color(&self, is_incognito: bool) -> Color32 {
        self.chrome_colors(is_incognito).tab_bar_bg
    }

    /// Active tab fill color.
    pub fn tab_active_bg_color(&self, is_incognito: bool) -> Color32 {
        self.chrome_colors(is_incognito).tab_active_bg
    }

    /// Inactive tab fill color.
    pub fn tab_inactive_bg_color(&self, is_incognito: bool) -> Color32 {
        self.chrome_colors(is_incognito).tab_inactive_bg
    }

    /// Hovered tab fill color.
    pub fn tab_hover_bg_color(&self, is_incognito: bool) -> Color32 {
        self.chrome_colors(is_incognito).tab_hover_bg
    }

    /// Input / omnibox fill color.
    pub fn input_bg_color(&self, is_incognito: bool) -> Color32 {
        self.chrome_colors(is_incognito).input_bg
    }

    /// Input / omnibox border color.
    pub fn input_border_color(&self, is_incognito: bool) -> Color32 {
        self.chrome_colors(is_incognito).input_border
    }

    /// Focused input / omnibox border color.
    pub fn input_focus_border_color(&self, is_incognito: bool) -> Color32 {
        self.chrome_colors(is_incognito).input_focus_border
    }

    /// Secondary panel / popup fill color.
    pub fn panel_bg_color(&self, is_incognito: bool) -> Color32 {
        self.chrome_colors(is_incognito).panel_bg
    }

    /// Primary text color.
    pub fn text_primary_color(&self) -> Color32 {
        self.active_theme().palette.text_primary.to_egui()
    }

    /// Secondary text color.
    pub fn text_secondary_color(&self) -> Color32 {
        self.active_theme().palette.text_secondary.to_egui()
    }

    /// Muted text color.
    pub fn text_muted_color(&self) -> Color32 {
        self.active_theme().palette.text_muted.to_egui()
    }

    /// Primary accent color (uses `incognito_accent` in incognito mode).
    pub fn accent_color(&self, is_incognito: bool) -> Color32 {
        self.chrome_colors(is_incognito).accent
    }

    /// Hover accent color.
    pub fn accent_hover_color(&self, is_incognito: bool) -> Color32 {
        self.chrome_colors(is_incognito).accent_hover
    }

    /// Danger / error indicator color.
    pub fn danger_color(&self) -> Color32 {
        self.active_theme().palette.danger.to_egui()
    }

    /// Warning indicator color.
    pub fn warning_color(&self) -> Color32 {
        self.active_theme().palette.warning.to_egui()
    }

    /// Success indicator color.
    pub fn success_color(&self) -> Color32 {
        self.active_theme().palette.success.to_egui()
    }

    /// Border / divider color.
    pub fn border_color(&self, is_incognito: bool) -> Color32 {
        self.chrome_colors(is_incognito).border
    }

    /// Returns a helper [`ColorHex`] lookup for the active theme's effective accent.
    pub fn effective_accent_hex(&self, is_incognito: bool) -> ColorHex {
        if is_incognito {
            self.active_theme().palette.incognito_accent
        } else {
            self.active_theme().palette.accent
        }
    }
}

fn resolve_pending_theme(
    id: &str,
    pending: &mut BTreeMap<String, (PathBuf, RawThemeFile)>,
    resolved: &mut BTreeMap<String, ThemeDefinition>,
    visiting: &mut HashSet<String>,
) -> Result<usize, (PathBuf, ThemeError)> {
    let Some((path, raw)) = pending.remove(id) else {
        return Ok(0);
    };

    if !visiting.insert(id.to_string()) {
        return Err((path, ThemeError::InheritanceCycle(id.to_string())));
    }

    let mut loaded_count = 0usize;
    let base_theme = if let Some(parent_id) = raw.extends.as_deref() {
        if visiting.contains(parent_id) {
            return Err((path, ThemeError::InheritanceCycle(parent_id.to_string())));
        }
        if !resolved.contains_key(parent_id) && pending.contains_key(parent_id) {
            match resolve_pending_theme(parent_id, pending, resolved, visiting) {
                Ok(parent_loaded) => loaded_count += parent_loaded,
                Err((_, parent_err)) => return Err((path, parent_err)),
            }
        }
        match resolved.get(parent_id) {
            Some(base) => Some(base.clone()),
            None => return Err((path, ThemeError::ThemeNotFound(parent_id.to_string()))),
        }
    } else {
        None
    };

    visiting.remove(id);

    match raw.resolve_with_base(base_theme.as_ref()) {
        Ok(theme) => {
            resolved.insert(theme.id.clone(), theme);
            Ok(loaded_count + 1)
        }
        Err(err) => Err((path, err)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::builtins::astralis_dark;

    #[test]
    fn loads_builtins_and_switches_active_theme() {
        let mut mgr = ThemeManager::new();
        assert_eq!(mgr.active_theme().id, "astralis-dark");
        assert_eq!(mgr.list_themes().len(), 4);

        mgr.set_active("nord").unwrap();
        assert_eq!(mgr.active_theme().id, "nord");
        assert_eq!(
            mgr.window_bg_color(false),
            ColorHex::parse("#2E3440").unwrap().to_egui()
        );

        assert!(matches!(
            mgr.set_active("nonexistent"),
            Err(ThemeError::ThemeNotFound(_))
        ));
    }

    #[test]
    fn resolves_custom_toml_and_json_themes_with_extends_and_cycles() {
        let dir = tempfile::tempdir().unwrap();

        // 10-line TOML theme extending built-in `astralis-dark`.
        std::fs::write(
            dir.path().join("sunset.toml"),
            r##"
id = "sunset"
name = "Cosmic Sunset"
extends = "astralis-dark"

[palette]
accent = "#FF6B4A"
accent_hover = "#FF8566"

[metrics]
corner_radius = 12.0
"##,
        )
        .unwrap();

        // Chained JSON theme extending the custom `sunset` theme!
        std::fs::write(
            dir.path().join("sunset-compact.json"),
            r##"{
  "id": "sunset-compact",
  "name": "Cosmic Sunset Compact",
  "extends": "sunset",
  "metrics": {
    "tab_height": 26.0,
    "toolbar_height": 34.0
  }
}"##,
        )
        .unwrap();

        // Cyclic theme pair should produce warnings without breaking valid themes.
        std::fs::write(
            dir.path().join("cycle-a.toml"),
            r#"id = "cycle-a"
name = "Cycle A"
extends = "cycle-b"
"#,
        )
        .unwrap();
        std::fs::write(
            dir.path().join("cycle-b.toml"),
            r#"id = "cycle-b"
name = "Cycle B"
extends = "cycle-a"
"#,
        )
        .unwrap();

        let mut mgr = ThemeManager::with_custom_dir(dir.path()).unwrap();
        let sunset = mgr.get_theme("sunset").expect("sunset theme should load");
        assert_eq!(sunset.palette.accent, ColorHex::parse("#FF6B4A").unwrap());
        assert_eq!(sunset.palette.window_bg, astralis_dark().palette.window_bg);
        assert_eq!(sunset.metrics.corner_radius, 12.0);
        assert_eq!(sunset.variant, ThemeVariant::Dark);

        let compact = mgr
            .get_theme("sunset-compact")
            .expect("chained JSON theme should load");
        assert_eq!(compact.palette.accent, ColorHex::parse("#FF6B4A").unwrap());
        assert_eq!(compact.metrics.corner_radius, 12.0);
        assert_eq!(compact.metrics.tab_height, 26.0);

        // Reload reports warnings for cyclic themes while keeping valid ones.
        let report = mgr.reload_custom_themes().unwrap();
        assert_eq!(report.loaded, 2);
        assert!(!report.warnings.is_empty());

        mgr.set_active("sunset-compact").unwrap();
        assert_eq!(mgr.active_theme().id, "sunset-compact");
    }

    #[test]
    fn save_theme_toml_roundtrips_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = ThemeManager::new();
        let mut custom = astralis_dark();
        custom.id = "saved-custom".to_string();
        custom.name = "Saved Custom".to_string();
        custom.palette.accent = ColorHex::parse("#00E5FF").unwrap();

        let saved_path = mgr.save_theme_toml(dir.path(), &custom).unwrap();
        assert!(saved_path.exists());

        let reloaded_mgr = ThemeManager::with_custom_dir(dir.path()).unwrap();
        let loaded = reloaded_mgr.get_theme("saved-custom").unwrap();
        assert_eq!(loaded, &custom);
    }

    #[test]
    fn exports_css_variables_and_egui_visuals_with_incognito_tinting() {
        let mgr = ThemeManager::new();

        let normal_css = mgr.to_css_variables(false);
        assert!(normal_css.starts_with(":root {"));
        assert!(normal_css.contains("--astralis-bg: #0E111B;"));
        assert!(normal_css.contains("--astralis-accent: #7C83FD;"));
        assert!(normal_css.contains("color-scheme: dark;"));

        let incognito_css = mgr.to_css_variables(true);
        assert!(incognito_css.contains("--astralis-bg: #1E1333;"));
        assert!(incognito_css.contains("--astralis-accent: #C084FC;"));

        let normal_vis = mgr.to_egui_visuals(false);
        let inc_vis = mgr.to_egui_visuals(true);
        assert!(normal_vis.dark_mode);
        assert_ne!(normal_vis.panel_fill, inc_vis.panel_fill);
        assert_ne!(normal_vis.hyperlink_color, inc_vis.hyperlink_color);
        assert_eq!(
            inc_vis.hyperlink_color,
            mgr.active_theme().palette.incognito_accent.to_egui()
        );
    }

    #[test]
    fn light_theme_fallback_on_delete_and_color_accessors_work() {
        let dir = tempfile::tempdir().unwrap();
        let custom_file = dir.path().join("ephemeral.toml");
        std::fs::write(
            &custom_file,
            r##"
id = "ephemeral"
name = "Ephemeral Light"
extends = "astralis-light"

[palette]
accent = "#0D9488"
"##,
        )
        .unwrap();

        let mut mgr = ThemeManager::with_custom_dir(dir.path()).unwrap();
        mgr.set_active("ephemeral").unwrap();
        assert!(!mgr.to_egui_visuals(false).dark_mode);
        assert!(mgr.to_css_variables(false).contains("color-scheme: light;"));
        assert_eq!(
            mgr.accent_color(false),
            ColorHex::parse("#0D9488").unwrap().to_egui()
        );
        assert_eq!(
            mgr.accent_color(true),
            mgr.chrome_colors(true).accent
        );

        // Removing the active custom theme file and reloading falls back cleanly to astralis-dark.
        std::fs::remove_file(&custom_file).unwrap();
        mgr.reload_custom_themes().unwrap();
        assert_eq!(mgr.active_id(), DEFAULT_THEME_ID);

        // Inline TOML/JSON registration works and rejects missing bases.
        let added = mgr
            .register_toml_str(
                r##"
id = "inline-nord"
name = "Inline Nord"
extends = "nord"

[palette]
danger = "#FF5555"
"##,
            )
            .unwrap();
        assert_eq!(added.palette.danger, ColorHex::parse("#FF5555").unwrap());
        assert!(matches!(
            mgr.register_json_str(r#"{"id":"bad","name":"Bad","extends":"missing"}"#),
            Err(ThemeError::ThemeNotFound(_))
        ));
    }
}
