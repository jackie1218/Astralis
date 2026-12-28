//! Media backend and Digital Rights Management (DRM / EME) capability detection.
//!
//! Astralis ships with native W3C Encrypted Media Extensions (EME) ClearKey
//! (`org.w3.clearkey`) support via Servo and optional GStreamer playback when built
//! with `--features media-gstreamer`.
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
            "Dummy (rebuild with --features media-gstreamer for audio/video playback)"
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
