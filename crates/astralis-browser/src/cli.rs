//! Command-line interface parsing for Astralis.
//!
//! Supports both Astralis user-facing options (incognito, profiles, themes, extensions,
//! updater, password import, HTTPS mode, headless dump/screenshot) and Servo/WPT
//! WebDriver compatibility flags.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use astralis_security::HttpsMode;
use clap::{ArgAction, Parser, ValueEnum};
use serde_json::Value;
use servo::{Opts, PrefValue, Preferences, UserAgentPlatform};

/// Default desktop window width in logical pixels.
pub const DEFAULT_WINDOW_WIDTH: u32 = 1280;
/// Default desktop window height in logical pixels.
pub const DEFAULT_WINDOW_HEIGHT: u32 = 840;

/// Experimental web platform preferences toggled by `--enable-experimental-web-platform-features`.
pub const EXPERIMENTAL_PREFS: &[&str] = &[
    "dom_async_clipboard_enabled",
    "dom_entries_api_enabled",
    "dom_exec_command_enabled",
    "dom_fontface_enabled",
    "dom_indexeddb_enabled",
    "dom_intersection_observer_enabled",
    "dom_navigator_protocol_handlers_enabled",
    "dom_notification_enabled",
    "dom_offscreen_canvas_enabled",
    "dom_permissions_enabled",
    "dom_sanitizer_enabled",
    "dom_storage_manager_api_enabled",
    "dom_webgl2_enabled",
    "dom_webgpu_enabled",
    "layout_css_aspect_ratio_enabled",
    "layout_css_backdrop_filter_enabled",
    "layout_css_columns_enabled",
    "layout_css_container_queries_enabled",
    "layout_css_ellipse_corners_enabled",
    "layout_css_font_variations_enabled",
    "layout_css_writing_mode_enabled",
];

/// CLI value enum mapping `--https-mode` to [`astralis_security::HttpsMode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum HttpsModeArg {
    /// Automatically upgrade HTTP to HTTPS, warning before fallback.
    First,
    /// Strictly block non-exempt HTTP navigations unless excepted.
    Only,
    /// Allow HTTP navigations without upgrading.
    Permissive,
}

impl From<HttpsModeArg> for HttpsMode {
    fn from(value: HttpsModeArg) -> Self {
        match value {
            HttpsModeArg::First => HttpsMode::HttpsFirst,
            HttpsModeArg::Only => HttpsMode::HttpsOnly,
            HttpsModeArg::Permissive => HttpsMode::Permissive,
        }
    }
}

/// Astralis — a lightweight, secure, themeable Servo-based web browser.
#[derive(Parser, Debug, Clone, Default)]
#[command(
    name = "astralis",
    version = crate::VERSION,
    about = "Astralis — a lightweight, secure, themeable Servo-based web browser",
    long_about = None,
)]
pub struct CliArgs {
    /// Initial URL or file path to open.
    #[arg(value_name = "URL")]
    pub url: Option<String>,

    /// Start in ephemeral private (incognito) browsing mode with zero disk persistence.
    #[arg(short = 'i', long = "incognito")]
    pub incognito: bool,

    /// Custom browser profile directory path.
    #[arg(long = "profile", value_name = "DIR")]
    pub profile: Option<PathBuf>,

    /// Theme ID to activate at startup (e.g. astralis-dark, astralis-light, nord, high-contrast).
    #[arg(long = "theme", value_name = "ID")]
    pub theme: Option<String>,

    /// Load an unpacked extension directory, `.zip`/`.xpi`, or `.crx` package (repeatable).
    #[arg(long = "load-extension", value_name = "PATH", action = ArgAction::Append)]
    pub load_extension: Vec<PathBuf>,

    /// Check GitHub Releases for a newer version of Astralis and exit.
    #[arg(long = "check-update")]
    pub check_update: bool,

    /// Check for, verify (SHA-256), and install the latest Astralis release and exit.
    #[arg(long = "update")]
    pub update: bool,

    /// Import passwords from a Chrome/Firefox/Safari/Bitwarden/Chromium SQLite file and exit.
    #[arg(long = "import-passwords", value_name = "FILE")]
    pub import_passwords: Option<PathBuf>,

    /// Run without a GUI window using Servo's software rendering context (alias: `-z`).
    #[arg(short = 'z', long = "headless")]
    pub headless: bool,

    /// Capture a PNG screenshot of the loaded page and save it to `<PNG>` (implies headless exit).
    #[arg(long = "screenshot", value_name = "PNG")]
    pub screenshot: Option<PathBuf>,

    /// Print the loaded document's outerHTML to stdout and exit (implies headless).
    #[arg(long = "dump-dom")]
    pub dump_dom: bool,

    /// HTTPS enforcement policy (`first`, `only`, or `permissive`).
    #[arg(long = "https-mode", value_enum, value_name = "MODE")]
    pub https_mode: Option<HttpsModeArg>,

    /// Internal Servo multiprocess content-process bootstrap token.
    #[arg(long = "content-process", value_name = "TOKEN", hide = true)]
    pub content_process: Option<String>,

    // --- Servo / WPT / WebDriver Compatibility Flags ---
    /// Start an embedded W3C WebDriver server listening on `<PORT>`.
    #[arg(long = "webdriver", value_name = "PORT")]
    pub webdriver: Option<u16>,

    /// Start Servo's remote DevTools server listening on `127.0.0.1:<PORT>`.
    #[arg(long = "devtools", value_name = "PORT")]
    pub devtools: Option<u16>,

    /// Exit immediately on internal Servo thread failure instead of showing a crash page.
    #[arg(short = 'f', long = "hard-fail")]
    pub hard_fail: bool,

    /// Ignore TLS certificate validation errors (for local WPT/testing servers).
    #[arg(long = "ignore-certificate-errors")]
    pub ignore_certificate_errors: bool,

    /// Enable Servo's experimental web platform features.
    #[arg(long = "enable-experimental-web-platform-features")]
    pub enable_experimental_web_platform_features: bool,

    /// Use temporary ephemeral storage instead of writing profile data to disk.
    #[arg(long = "temporary-storage")]
    pub temporary_storage: bool,

    /// Initial window size in `WIDTHxHEIGHT` format (e.g. `1024x740`).
    #[arg(long = "window-size", value_name = "WxH")]
    pub window_size: Option<String>,

    /// Path to a PEM-encoded CA certificate bundle for TLS verification.
    #[arg(long = "certificate-path", value_name = "PATH")]
    pub certificate_path: Option<PathBuf>,

    /// Load Servo preferences from a JSON file (repeatable).
    #[arg(long = "prefs-file", value_name = "PATH", action = ArgAction::Append)]
    pub prefs_file: Vec<PathBuf>,

    /// Custom configuration directory (used for custom themes and `prefs.json`).
    #[arg(long = "config-dir", value_name = "DIR")]
    pub config_dir: Option<PathBuf>,

    /// Override a single Servo preference as `KEY=VALUE` (repeatable).
    #[arg(long = "pref", value_name = "KEY=VAL", action = ArgAction::Append)]
    pub pref: Vec<String>,

    /// Inject a custom user CSS stylesheet into pages (repeatable).
    #[arg(long = "user-stylesheet", value_name = "PATH", action = ArgAction::Append)]
    pub user_stylesheet: Vec<PathBuf>,

    /// Run script/layout pipelines in separate OS content processes.
    #[arg(short = 'M', long = "multiprocess")]
    pub multiprocess: bool,

    /// Exit after page load / stable image output completes.
    #[arg(short = 'x', long = "exit")]
    pub exit: bool,

    /// Servo-compatible alias for `--screenshot <PNG>`.
    #[arg(short = 'o', long = "output", value_name = "PNG")]
    pub output: Option<PathBuf>,
}

impl CliArgs {
    /// Returns the effective screenshot output path from `--screenshot` or `-o`/`--output`.
    pub fn effective_screenshot_path(&self) -> Option<&Path> {
        self.screenshot.as_deref().or(self.output.as_deref())
    }

    /// Returns `true` when this launch should use zero persistent disk storage.
    pub fn is_ephemeral(&self) -> bool {
        self.incognito || self.temporary_storage
    }

    /// Returns `true` when the browser should run in headless mode.
    pub fn should_run_headless(&self) -> bool {
        self.headless || self.dump_dom || self.screenshot.is_some() || self.output.is_some()
    }

    /// Returns `true` when the desktop first-run setup wizard is allowed to open automatically.
    ///
    /// Suppressed in ephemeral/incognito, headless, WebDriver, and one-shot CLI action modes.
    pub fn allows_first_run_wizard(&self) -> bool {
        !self.is_ephemeral()
            && !self.should_run_headless()
            && self.webdriver.is_none()
            && !self.exit
            && !self.check_update
            && !self.update
            && self.import_passwords.is_none()
    }

    /// Parses `--window-size <WxH>` or returns the default `(1280, 840)`.
    pub fn window_dimensions(&self) -> Result<(u32, u32)> {
        match self.window_size.as_deref() {
            None => Ok((DEFAULT_WINDOW_WIDTH, DEFAULT_WINDOW_HEIGHT)),
            Some(raw) => parse_window_size(raw),
        }
    }

    /// Builds Servo [`Opts`] configured with ephemeral storage/cache directories so Servo
    /// itself never leaves unencrypted plaintext caches or cookies in the user profile.
    pub fn build_servo_opts(
        &self,
        ephemeral_storage_dir: &Path,
        ephemeral_cache_dir: &Path,
    ) -> Opts {
        Opts {
            storage_directory: Some(ephemeral_storage_dir.to_path_buf()),
            cache_directory: Some(ephemeral_cache_dir.to_path_buf()),
            hard_fail: self.hard_fail,
            ignore_certificate_errors: self.ignore_certificate_errors,
            multiprocess: self.multiprocess,
            certificate_path: self
                .certificate_path
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned()),
            ..Default::default()
        }
    }

    /// Builds Servo [`Preferences`] with modern web platform parity plus `--prefs-file`,
    /// `--enable-experimental-web-platform-features`, and `--pref KEY=VAL` overrides.
    pub fn build_servo_preferences(&self) -> Result<Preferences> {
        let mut prefs = Preferences {
            embedder_name: format!("Astralis/{}", crate::VERSION),
            user_agent: format!(
                "{} Astralis/{}",
                UserAgentPlatform::default().to_user_agent_string(),
                crate::VERSION
            ),
            dom_indexeddb_enabled: true,
            dom_serviceworker_enabled: true,
            dom_webgpu_enabled: true,
            dom_webgl2_enabled: true,
            dom_crypto_subtle_enabled: true,
            dom_adoptedstylesheet_enabled: true,
            dom_visual_viewport_enabled: true,
            viewport_meta_enabled: true,
            // Enable Servo accessibility only when WebDriver is active (for GetComputedRole /
            // GetComputedLabel); normal sessions keep it off unless overridden via `--pref`
            // because Astralis does not attach AccessKit to WebViews and enabling it adds
            // DOM mutation overhead on high-frequency HUD updates.
            accessibility_enabled: self.webdriver.is_some(),
            dom_intersection_observer_enabled: true,
            dom_offscreen_canvas_enabled: true,
            dom_permissions_enabled: true,
            dom_storage_manager_api_enabled: true,
            dom_fontface_enabled: true,
            dom_web_animations_enabled: true,
            dom_geolocation_enabled: true,
            dom_notification_enabled: true,
            dom_wakelock_enabled: true,
            dom_sanitizer_enabled: true,
            dom_entries_api_enabled: true,
            dom_exec_command_enabled: true,
            dom_navigator_protocol_handlers_enabled: true,
            dom_async_clipboard_enabled: true,
            dom_webrtc_enabled: true,
            dom_webrtc_transceiver_enabled: true,
            dom_encrypted_media_enabled: true,
            dom_media_capabilities_enabled: true,
            privacy_global_privacy_control_enabled: true,
            privacy_do_not_track_enabled: false,
            dom_popup_blocker_enabled: true,
            webgl_mask_debug_renderer_info: false,
            layout_css_aspect_ratio_enabled: true,
            layout_css_backdrop_filter_enabled: true,
            layout_css_background_clip_text_enabled: true,
            layout_css_columns_enabled: true,
            layout_css_container_queries_enabled: true,
            layout_css_ellipse_corners_enabled: true,
            layout_css_font_variations_enabled: true,
            layout_css_writing_mode_enabled: true,
            layout_css_webkit_text_fill_color_enabled: true,
            // Disable Servo's plaintext disk HTTP cache — Astralis manages its own AEAD-encrypted cache.
            network_http_disk_cache_enabled: false,
            network_http_cache_enabled: true,
            ..Default::default()
        };

        if let Some(port) = self.devtools {
            prefs.devtools_server_enabled = true;
            prefs.devtools_server_listen_address = format!("127.0.0.1:{port}");
        }

        if self.enable_experimental_web_platform_features {
            for key in EXPERIMENTAL_PREFS {
                prefs.set_value(key, PrefValue::Bool(true));
            }
        }

        // Load optional config_dir/prefs.json if present (skip in tests to keep runs deterministic).
        if !cfg!(test)
            && let Some(config_dir) = &self.config_dir
        {
            let default_prefs = config_dir.join("prefs.json");
            if default_prefs.exists() {
                apply_prefs_file(&mut prefs, &default_prefs)?;
            }
        }

        for file in &self.prefs_file {
            apply_prefs_file(&mut prefs, file)?;
        }

        for raw in &self.pref {
            let (key, value) = parse_pref_override(raw)?;
            prefs.set_value(&key, value);
        }

        Ok(prefs)
    }
}

/// Parses a `WIDTHxHEIGHT` string (case-insensitive `x`) into positive `(width, height)`.
pub fn parse_window_size(raw: &str) -> Result<(u32, u32)> {
    let trimmed = raw.trim();
    let Some((w_str, h_str)) = trimmed.split_once(['x', 'X']) else {
        bail!("invalid --window-size '{raw}': expected WIDTHxHEIGHT (e.g. 1280x840)");
    };
    let width: u32 = w_str
        .trim()
        .parse()
        .with_context(|| format!("invalid window width in '{raw}'"))?;
    let height: u32 = h_str
        .trim()
        .parse()
        .with_context(|| format!("invalid window height in '{raw}'"))?;
    if width == 0 || height == 0 {
        bail!("invalid --window-size '{raw}': width and height must be > 0");
    }
    Ok((width, height))
}

/// Parses a `--pref KEY=VALUE` or `--pref KEY` (shorthand for `KEY=true`) CLI override.
pub fn parse_pref_override(raw: &str) -> Result<(String, PrefValue)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("empty --pref argument");
    }
    let (key, value_str) = match trimmed.split_once('=') {
        Some((k, v)) => (k.trim(), v.trim()),
        None => (trimmed, "true"),
    };
    if key.is_empty() {
        bail!("missing preference key in --pref '{raw}'");
    }

    // Normalize dotted preference names (e.g. `dom.webgpu.enabled`) to Servo's underscore form.
    let normalized_key = key.replace(['.', '-'], "_");
    let value = parse_pref_value(value_str);
    Ok((normalized_key, value))
}

fn parse_pref_value(raw: &str) -> PrefValue {
    if raw.eq_ignore_ascii_case("true") {
        return PrefValue::Bool(true);
    }
    if raw.eq_ignore_ascii_case("false") {
        return PrefValue::Bool(false);
    }
    if let Ok(int_val) = raw.parse::<i64>() {
        return PrefValue::Int(int_val);
    }
    if let Ok(float_val) = raw.parse::<f64>() {
        return PrefValue::Float(float_val);
    }
    // Strip optional matching quotes around string values.
    let unquoted = raw
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(raw);
    PrefValue::Str(unquoted.to_string())
}

fn apply_prefs_file(prefs: &mut Preferences, path: &Path) -> Result<()> {
    let text = fs::read_to_string(path)
        .with_context(|| format!("failed to read prefs file '{}'", path.display()))?;
    let map: HashMap<String, Value> = serde_json::from_str(&text)
        .with_context(|| format!("failed to parse JSON prefs file '{}'", path.display()))?;
    for (key, json_val) in map {
        let normalized_key = key.replace(['.', '-'], "_");
        let pref_val: PrefValue = (&json_val)
            .try_into()
            .map_err(|err| anyhow::anyhow!("invalid pref value for '{key}': {err}"))?;
        prefs.set_value(&normalized_key, pref_val);
    }
    Ok(())
}

/// Scans raw CLI arguments for `--content-process <TOKEN>` or `--content-process=<TOKEN>`
/// before full argument parsing so Servo multiprocess children bootstrap immediately.
pub fn extract_content_process_token<I, S>(args: I) -> Option<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        let s = arg.as_ref();
        if s == "--content-process" {
            return iter.next().map(|v| v.as_ref().to_string());
        }
        if let Some(token) = s.strip_prefix("--content-process=") {
            return Some(token.to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_user_and_wpt_flags() {
        let args = CliArgs::try_parse_from([
            "astralis",
            "--incognito",
            "--theme",
            "nord",
            "--load-extension",
            "/tmp/ext1",
            "--load-extension",
            "/tmp/ext2.crx",
            "--https-mode",
            "only",
            "--webdriver",
            "7001",
            "--hard-fail",
            "--ignore-certificate-errors",
            "--enable-experimental-web-platform-features",
            "--temporary-storage",
            "--window-size",
            "1024x768",
            "--pref",
            "dom.webgpu.enabled=false",
            "--pref",
            "layout_threads=4",
            "-z",
            "-x",
            "-o",
            "shot.png",
            "https://example.org",
        ])
        .expect("CLI parsing should succeed");

        assert!(args.incognito);
        assert!(args.is_ephemeral());
        assert_eq!(args.theme.as_deref(), Some("nord"));
        assert_eq!(args.load_extension.len(), 2);
        assert_eq!(args.https_mode, Some(HttpsModeArg::Only));
        assert_eq!(args.webdriver, Some(7001));
        assert!(args.hard_fail);
        assert!(args.ignore_certificate_errors);
        assert!(args.enable_experimental_web_platform_features);
        assert!(args.temporary_storage);
        assert_eq!(args.window_dimensions().unwrap(), (1024, 768));
        assert!(args.headless);
        assert!(args.exit);
        assert_eq!(args.effective_screenshot_path(), Some(Path::new("shot.png")));
        assert_eq!(args.url.as_deref(), Some("https://example.org"));

        let prefs = args.build_servo_preferences().unwrap();
        assert!(!prefs.dom_webgpu_enabled);
        assert_eq!(prefs.layout_threads, 4);
        assert!(prefs.accessibility_enabled);
    }

    #[test]
    fn extracts_content_process_token() {
        assert_eq!(
            extract_content_process_token(["astralis", "--content-process", "ipc-token-123"]),
            Some("ipc-token-123".to_string())
        );
        assert_eq!(
            extract_content_process_token(["astralis", "--content-process=ipc-token-456"]),
            Some("ipc-token-456".to_string())
        );
        assert_eq!(extract_content_process_token(["astralis", "--headless"]), None);
    }

    #[test]
    fn rejects_invalid_window_size() {
        assert!(parse_window_size("0x600").is_err());
        assert!(parse_window_size("1024").is_err());
        assert!(parse_window_size("abcxdef").is_err());
        assert_eq!(parse_window_size("800X600").unwrap(), (800, 600));
    }

    #[test]
    fn parses_devtools_port_and_configures_servo_preferences() {
        let default_args = CliArgs::try_parse_from(["astralis"]).unwrap();
        assert_eq!(default_args.devtools, None);
        let default_prefs = default_args.build_servo_preferences().unwrap();
        assert!(!default_prefs.devtools_server_enabled);
        assert!(!default_prefs.accessibility_enabled);

        let args = CliArgs::try_parse_from(["astralis", "--devtools", "6080"]).unwrap();
        assert_eq!(args.devtools, Some(6080));
        let prefs = args.build_servo_preferences().unwrap();
        assert!(prefs.devtools_server_enabled);
        assert_eq!(prefs.devtools_server_listen_address, "127.0.0.1:6080");

        // Invalid port should fail cleanly.
        assert!(CliArgs::try_parse_from(["astralis", "--devtools", "not-a-port"]).is_err());
    }

    #[test]
    fn enables_modern_web_privacy_and_eme_preferences_by_default() {
        let args = CliArgs::try_parse_from(["astralis"]).unwrap();
        let prefs = args.build_servo_preferences().unwrap();

        assert!(prefs.dom_geolocation_enabled);
        assert!(prefs.dom_notification_enabled);
        assert!(prefs.dom_wakelock_enabled);
        assert!(prefs.dom_sanitizer_enabled);
        assert!(prefs.dom_entries_api_enabled);
        assert!(prefs.dom_exec_command_enabled);
        assert!(prefs.dom_navigator_protocol_handlers_enabled);
        assert!(prefs.dom_async_clipboard_enabled);
        assert!(prefs.dom_webrtc_enabled);
        assert!(prefs.dom_webrtc_transceiver_enabled);
        assert!(prefs.dom_encrypted_media_enabled);
        assert!(prefs.dom_media_capabilities_enabled);
        assert!(prefs.privacy_global_privacy_control_enabled);
        assert!(!prefs.privacy_do_not_track_enabled);
        assert!(prefs.dom_popup_blocker_enabled);
        assert!(!prefs.webgl_mask_debug_renderer_info);
        assert!(prefs.layout_css_font_variations_enabled);
        assert!(prefs.layout_css_background_clip_text_enabled);
        assert!(prefs.layout_css_webkit_text_fill_color_enabled);
    }

    #[test]
    fn cli_allows_first_run_wizard_blocks_headless_incognito_webdriver_oneshot() {
        let normal = CliArgs::try_parse_from(["astralis"]).unwrap();
        assert!(normal.allows_first_run_wizard());

        let with_url = CliArgs::try_parse_from(["astralis", "https://example.org"]).unwrap();
        assert!(with_url.allows_first_run_wizard());

        let with_profile =
            CliArgs::try_parse_from(["astralis", "--profile", "/tmp/my-prof"]).unwrap();
        assert!(with_profile.allows_first_run_wizard());

        for blocked in [
            vec!["astralis", "--incognito"],
            vec!["astralis", "--temporary-storage"],
            vec!["astralis", "--headless"],
            vec!["astralis", "--dump-dom"],
            vec!["astralis", "--screenshot", "out.png"],
            vec!["astralis", "-o", "out.png"],
            vec!["astralis", "--webdriver", "7000"],
            vec!["astralis", "--exit"],
            vec!["astralis", "--check-update"],
            vec!["astralis", "--update"],
            vec!["astralis", "--import-passwords", "pw.csv"],
        ] {
            let parsed = CliArgs::try_parse_from(&blocked).unwrap();
            assert!(
                !parsed.allows_first_run_wizard(),
                "expected first-run wizard to be suppressed for {:?}",
                blocked
            );
        }
    }
}
