//! Media backend, hardware graphics/video acceleration, and Digital Rights Management (DRM / EME)
//! capability detection.
//!
//! Astralis ships with native W3C Encrypted Media Extensions (EME) ClearKey
//! (`org.w3.clearkey`) support via Servo and enables GStreamer audio/video playback by default
//! (`media-gstreamer` default feature).
//!
//! For proprietary Google Widevine (`com.widevine.alpha`), Astralis NEVER bundles,
//! auto-downloads, or spoofs a Widevine CDM. Instead, this module performs read-only
//! detection of a user-supplied CDM path (via [`WIDEVINE_CDM_PATH_ENV`] or the
//! encrypted profile setting [`WIDEVINE_CDM_SETTING_KEY`]) and reports honest runtime
//! readiness status. See `docs/MEDIA_AND_DRM.md` for the complete licensing,
//! cryptographic (VMP), and engineering prerequisites required for commercial
//! streaming services.

use std::env;
use std::path::PathBuf;

/// Environment variable allowing a user to point Astralis at a locally installed
/// Widevine CDM library (`libwidevinecdm.so`, `widevinecdm.dll`, or `libwidevinecdm.dylib`).
pub const WIDEVINE_CDM_PATH_ENV: &str = "ASTRALIS_WIDEVINE_CDM_PATH";

/// Encrypted profile settings key storing an optional user-configured Widevine CDM path.
pub const WIDEVINE_CDM_SETTING_KEY: &str = "widevine_cdm_path";

/// Returns `true` if the OpenGL `GL_RENDERER` string identifies a CPU/software rasterizer
/// (such as Mesa `llvmpipe`/`softpipe`, `SwiftShader`, or `Microsoft Basic Render Driver`).
pub fn is_software_gl_renderer(renderer: &str) -> bool {
    let lower = renderer.to_ascii_lowercase();
    if lower.contains("llvmpipe")
        || lower.contains("softpipe")
        || lower.contains("swrast")
        || lower.contains("swiftshader")
        || lower.contains("basic render driver")
        || lower.contains("apple software")
        || lower.contains("lavapipe")
        || lower.contains("gdi generic")
    {
        return true;
    }
    lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|token| token == "warp")
}

/// Runtime GPU page-rendering and hardware video acceleration diagnostics surfaced on
/// `astralis://settings` and in the System drawer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphicsAccelStatus {
    /// OpenGL `GL_RENDERER` string, or `"Software (headless)"` in headless mode.
    pub gl_renderer: String,
    /// OpenGL `GL_VENDOR` string (empty in headless mode).
    pub gl_vendor: String,
    /// OpenGL `GL_VERSION` string (empty in headless mode).
    pub gl_version: String,
    /// Whether headed webpage rendering runs on a hardware GPU rather than a software rasterizer.
    pub hardware_rendering: bool,
    /// Whether the browser is running in `--headless` software rendering mode.
    pub is_headless: bool,
    /// Whether zero-copy GL-accelerated video presentation is active for this session.
    pub gl_video_active: bool,
}

impl Default for GraphicsAccelStatus {
    fn default() -> Self {
        Self::headless()
    }
}

impl GraphicsAccelStatus {
    /// Constructs diagnostics for `--headless` software rendering sessions.
    pub fn headless() -> Self {
        Self {
            gl_renderer: "Software (headless)".to_string(),
            gl_vendor: String::new(),
            gl_version: String::new(),
            hardware_rendering: false,
            is_headless: true,
            gl_video_active: false,
        }
    }

    /// Constructs diagnostics from live OpenGL context parameters queried in headed desktop mode.
    pub fn from_gl_info(
        gl_renderer: String,
        gl_vendor: String,
        gl_version: String,
        gl_video_active: bool,
    ) -> Self {
        let trimmed_renderer = gl_renderer.trim();
        let hardware_rendering =
            !trimmed_renderer.is_empty() && !is_software_gl_renderer(trimmed_renderer);
        Self {
            gl_renderer: if trimmed_renderer.is_empty() {
                "Unknown OpenGL renderer".to_string()
            } else {
                gl_renderer
            },
            gl_vendor,
            gl_version,
            hardware_rendering,
            is_headless: false,
            gl_video_active,
        }
    }

    /// Human-readable summary of webpage/compositor rendering acceleration.
    pub fn page_rendering_label(&self) -> &'static str {
        if self.is_headless {
            "Software (headless)"
        } else if self.hardware_rendering {
            "Hardware GPU (WebRender)"
        } else {
            "Software rasterizer (fallback)"
        }
    }

    /// Human-readable summary of HTML5 video playback hardware acceleration.
    pub fn video_accel_label(&self) -> &'static str {
        if !cfg!(feature = "media-gstreamer") {
            "Unavailable (GStreamer disabled)"
        } else if self.is_headless {
            "Software decode (headless)"
        } else if self.gl_video_active {
            if self.hardware_rendering {
                "Hardware GL zero-copy (GStreamer)"
            } else {
                "GL video texture (software GPU fallback)"
            }
        } else if cfg!(target_os = "macos") {
            "Hardware decode (VideoToolbox) · CPU texture upload"
        } else if cfg!(target_os = "windows") {
            "Hardware decode (D3D11/DXVA) · CPU texture upload"
        } else {
            "GStreamer software/CPU frame upload (GL video disabled)"
        }
    }
}

/// Detection state for a user-supplied Widevine CDM binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WidevineCdmState {
    /// Neither the environment variable nor the profile setting specifies a CDM path.
    NotConfigured,
    /// A CDM path was configured, but the path does not exist or is not a regular file.
    ConfiguredMissing,
    /// A regular file exists at the configured CDM path, but commercial Widevine remains
    /// inactive until CWIP/VMP signing, sandboxed CDM `Host_11` IPC, and MSE are implemented.
    DetectedInactive,
}

/// Structured Media & DRM status surfaced on `astralis://settings` and in the System drawer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrmStatus {
    /// Compiled Servo media backend (`"gstreamer"` or `"dummy"`).
    pub media_backend: &'static str,
    /// Whether W3C EME ClearKey (`org.w3.clearkey`) is enabled by default in Astralis.
    pub eme_clearkey_enabled: bool,
    /// Whether W3C Media Source Extensions (`MediaSource` / `SourceBuffer`) is supported.
    pub mse_supported: bool,
    /// Resolved user-supplied Widevine CDM path, if configured.
    pub widevine_cdm_path: Option<PathBuf>,
    /// Where [`Self::widevine_cdm_path`] originated (`"env"` or `"profile"`), if configured.
    pub widevine_cdm_source: Option<&'static str>,
    /// Detection state of the Widevine CDM path.
    pub widevine_state: WidevineCdmState,
    /// Human-readable, honest explanation of Widevine DRM status.
    pub widevine_status: String,
}

impl DrmStatus {
    /// Human-readable label for the compiled media backend.
    pub fn media_backend_label(&self) -> &'static str {
        if self.media_backend == "gstreamer" {
            "GStreamer (enabled)"
        } else {
            "Dummy (rebuild with default features or --features media-gstreamer for audio/video playback)"
        }
    }

    /// Compact status badge text for UI summaries.
    pub fn widevine_badge(&self) -> &'static str {
        match self.widevine_state {
            WidevineCdmState::NotConfigured => "Not configured",
            WidevineCdmState::ConfiguredMissing => "Path not found",
            WidevineCdmState::DetectedInactive => "Detected (inactive)",
        }
    }
}

/// Probes compiled media capabilities and optional user-supplied Widevine CDM paths.
///
/// Precedence: a non-empty [`WIDEVINE_CDM_PATH_ENV`] environment variable takes precedence
/// over `configured_cdm_path` (persisted in the user's encrypted profile settings).
pub fn detect_drm_status(configured_cdm_path: Option<&str>) -> DrmStatus {
    let env_path = env::var(WIDEVINE_CDM_PATH_ENV).ok();
    detect_drm_status_with_env(env_path.as_deref(), configured_cdm_path)
}

fn detect_drm_status_with_env(
    env_cdm_path: Option<&str>,
    configured_cdm_path: Option<&str>,
) -> DrmStatus {
    let media_backend = if cfg!(feature = "media-gstreamer") {
        "gstreamer"
    } else {
        "dummy"
    };

    let selected = normalize_optional_path(env_cdm_path)
        .map(|p| (p, "env"))
        .or_else(|| normalize_optional_path(configured_cdm_path).map(|p| (p, "profile")));

    let (widevine_cdm_path, widevine_cdm_source, widevine_state, widevine_status) = match selected {
        None => (
            None,
            None,
            WidevineCdmState::NotConfigured,
            format!(
                "No Widevine CDM configured. Set {WIDEVINE_CDM_PATH_ENV} or configure a \
                 local CDM library path. com.widevine.alpha honestly rejects with \
                 NotSupportedError until Google CWIP/VMP licensing, a sandboxed CDM \
                 Host_11 bridge, and W3C MSE are implemented."
            ),
        ),
        Some((path, source)) if path.is_file() => {
            let status = format!(
                "User-supplied CDM library detected at '{}' (from {source}), but remains \
                 inactive: commercial Widevine playback requires Google CWIP licensing & \
                 VMP binary signing, a sandboxed Chromium CDM Host_11 IPC bridge, and \
                 W3C MSE support (see docs/MEDIA_AND_DRM.md).",
                path.display()
            );
            (
                Some(path),
                Some(source),
                WidevineCdmState::DetectedInactive,
                status,
            )
        }
        Some((path, source)) => {
            let status = format!(
                "Configured Widevine CDM path '{}' (from {source}) does not exist or is \
                 not a regular file. com.widevine.alpha remains inactive (see \
                 docs/MEDIA_AND_DRM.md).",
                path.display()
            );
            (
                Some(path),
                Some(source),
                WidevineCdmState::ConfiguredMissing,
                status,
            )
        }
    };

    DrmStatus {
        media_backend,
        eme_clearkey_enabled: true,
        mse_supported: false,
        widevine_cdm_path,
        widevine_cdm_source,
        widevine_state,
        widevine_status,
    }
}

fn normalize_optional_path(raw: Option<&str>) -> Option<PathBuf> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::TempDir;

    use super::*;

    #[test]
    fn reports_unconfigured_status_honestly() {
        let status = detect_drm_status_with_env(None, None);
        assert_eq!(
            status.media_backend,
            if cfg!(feature = "media-gstreamer") {
                "gstreamer"
            } else {
                "dummy"
            }
        );
        if cfg!(feature = "media-gstreamer") {
            assert_eq!(status.media_backend_label(), "GStreamer (enabled)");
        } else {
            assert!(status.media_backend_label().starts_with("Dummy"));
        }
        assert!(status.eme_clearkey_enabled);
        assert!(!status.mse_supported);
        assert_eq!(status.widevine_cdm_path, None);
        assert_eq!(status.widevine_cdm_source, None);
        assert_eq!(status.widevine_state, WidevineCdmState::NotConfigured);
        assert_eq!(status.widevine_badge(), "Not configured");
        assert!(status.widevine_status.contains("NotSupportedError"));
        assert!(status.widevine_status.contains(WIDEVINE_CDM_PATH_ENV));
    }

    #[test]
    fn classifies_hardware_and_software_gl_renderers() {
        assert!(is_software_gl_renderer("llvmpipe (LLVM 19.1.1, 256 bits)"));
        assert!(is_software_gl_renderer("softpipe"));
        assert!(is_software_gl_renderer("Google SwiftShader"));
        assert!(is_software_gl_renderer(
            "ANGLE (Microsoft, Microsoft Basic Render Driver Direct3D11 vs_5_0 ps_5_0)"
        ));
        assert!(is_software_gl_renderer("D3D11 WARP"));

        assert!(!is_software_gl_renderer("NVIDIA GeForce RTX 4090/PCIe/SSE2"));
        assert!(!is_software_gl_renderer("AMD Radeon RX 7900 XTX (radeonsi, navi31)"));
        assert!(!is_software_gl_renderer("Mesa Intel(R) Iris(R) Xe Graphics (ADL GT2)"));
        assert!(!is_software_gl_renderer("Apple M3 Pro"));

        let hw = GraphicsAccelStatus::from_gl_info(
            "Apple M3 Pro".to_string(),
            "Apple".to_string(),
            "4.1 Metal - 89.3".to_string(),
            true,
        );
        assert!(hw.hardware_rendering);
        assert!(!hw.is_headless);
        assert_eq!(hw.page_rendering_label(), "Hardware GPU (WebRender)");
        if cfg!(feature = "media-gstreamer") {
            assert_eq!(hw.video_accel_label(), "Hardware GL zero-copy (GStreamer)");
        }

        let sw = GraphicsAccelStatus::from_gl_info(
            "llvmpipe (LLVM 19.1.1, 256 bits)".to_string(),
            "Mesa".to_string(),
            "4.5 (Core Profile) Mesa 24.2".to_string(),
            false,
        );
        assert!(!sw.hardware_rendering);
        assert_eq!(sw.page_rendering_label(), "Software rasterizer (fallback)");

        let headless = GraphicsAccelStatus::headless();
        assert!(headless.is_headless);
        assert!(!headless.hardware_rendering);
        assert!(!headless.gl_video_active);
        assert_eq!(headless.page_rendering_label(), "Software (headless)");
    }

    #[test]
    fn detects_existing_user_supplied_cdm_file_as_inactive() {
        let dir = TempDir::new().unwrap();
        let cdm_path = dir.path().join("libwidevinecdm.so");
        fs::write(&cdm_path, b"placeholder-cdm-binary").unwrap();

        let cdm_str = cdm_path.to_string_lossy().into_owned();
        let status = detect_drm_status_with_env(None, Some(&cdm_str));

        assert_eq!(status.widevine_state, WidevineCdmState::DetectedInactive);
        assert_eq!(status.widevine_badge(), "Detected (inactive)");
        assert_eq!(status.widevine_cdm_path.as_deref(), Some(cdm_path.as_path()));
        assert_eq!(status.widevine_cdm_source, Some("profile"));
        assert!(status.widevine_status.contains("Host_11"));
        assert!(status.widevine_status.contains("CWIP"));
        assert!(status.widevine_status.contains("MSE"));
    }

    #[test]
    fn env_var_overrides_profile_path_and_flags_missing_file() {
        let dir = TempDir::new().unwrap();
        let profile_file = dir.path().join("existing.so");
        fs::write(&profile_file, b"ok").unwrap();
        let missing_env = dir.path().join("does-not-exist.so");

        let status = detect_drm_status_with_env(
            Some(&missing_env.to_string_lossy()),
            Some(&profile_file.to_string_lossy()),
        );
        assert_eq!(status.widevine_state, WidevineCdmState::ConfiguredMissing);
        assert_eq!(status.widevine_badge(), "Path not found");
        assert_eq!(status.widevine_cdm_source, Some("env"));
        assert_eq!(
            status.widevine_cdm_path.as_deref(),
            Some(missing_env.as_path())
        );

        // Whitespace-only env value falls back to profile path.
        let fallback =
            detect_drm_status_with_env(Some("   "), Some(&profile_file.to_string_lossy()));
        assert_eq!(fallback.widevine_state, WidevineCdmState::DetectedInactive);
        assert_eq!(fallback.widevine_cdm_source, Some("profile"));
    }
}
