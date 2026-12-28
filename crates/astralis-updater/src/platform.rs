//! Platform target detection and release artifact naming conventions.

use std::ffi::OsString;
use std::fmt;
use std::io;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::error::{Result, UpdaterError};

/// Supported OS and CPU architecture targets for Astralis binary releases.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PlatformTarget {
    /// Linux on x86-64 (`linux-x86_64`, `.tar.gz`).
    LinuxX86_64,
    /// Linux AppImage on x86-64 (`linux-x86_64`, `.AppImage`).
    LinuxX86_64AppImage,
    /// Linux on 64-bit ARM (`linux-aarch64`, `.tar.gz`).
    LinuxAarch64,
    /// Linux AppImage on 64-bit ARM (`linux-aarch64`, `.AppImage`).
    LinuxAarch64AppImage,
    /// macOS on Apple Silicon (`macos-aarch64`, `.tar.gz`).
    MacosAarch64,
    /// macOS on Intel x86-64 (`macos-x86_64`, `.tar.gz`).
    MacosX86_64,
    /// Windows on x86-64 (`windows-x86_64`, `.zip`).
    WindowsX86_64,
    /// Windows on 64-bit ARM (`windows-aarch64`, `.zip`).
    WindowsAarch64,
}

impl PlatformTarget {
    /// Detects the compiled host [`PlatformTarget`] using `cfg!(target_os)` and `cfg!(target_arch)`.
    ///
    /// On Linux, when the standard `APPIMAGE` environment variable is set and non-empty, selects
    /// the corresponding AppImage target so self-updates replace the AppImage file in place.
    pub fn current() -> Result<Self> {
        let os = if cfg!(target_os = "linux") {
            "linux"
        } else if cfg!(target_os = "macos") {
            "macos"
        } else if cfg!(target_os = "windows") {
            "windows"
        } else {
            std::env::consts::OS
        };

        let arch = if cfg!(target_arch = "x86_64") {
            "x86_64"
        } else if cfg!(target_arch = "aarch64") {
            "aarch64"
        } else {
            std::env::consts::ARCH
        };

        let is_appimage = cfg!(target_os = "linux")
            && std::env::var_os("APPIMAGE").is_some_and(|v| !v.is_empty());

        Self::from_os_arch_with_appimage(os, arch, is_appimage)
    }

    /// Maps an OS identifier and CPU architecture identifier to a [`PlatformTarget`].
    pub fn from_os_arch(os: &'static str, arch: &'static str) -> Result<Self> {
        Self::from_os_arch_with_appimage(os, arch, false)
    }

    /// Maps an OS identifier, CPU architecture, and Linux AppImage packaging mode to a [`PlatformTarget`].
    pub fn from_os_arch_with_appimage(
        os: &'static str,
        arch: &'static str,
        is_appimage: bool,
    ) -> Result<Self> {
        match (os, arch, is_appimage) {
            ("linux", "x86_64", false) => Ok(Self::LinuxX86_64),
            ("linux", "x86_64", true) => Ok(Self::LinuxX86_64AppImage),
            ("linux", "aarch64", false) => Ok(Self::LinuxAarch64),
            ("linux", "aarch64", true) => Ok(Self::LinuxAarch64AppImage),
            ("macos", "aarch64", _) => Ok(Self::MacosAarch64),
            ("macos", "x86_64", _) => Ok(Self::MacosX86_64),
            ("windows", "x86_64", _) => Ok(Self::WindowsX86_64),
            ("windows", "aarch64", _) => Ok(Self::WindowsAarch64),
            _ => Err(UpdaterError::UnsupportedPlatform { os, arch }),
        }
    }

    /// Returns all supported [`PlatformTarget`] variants.
    pub const fn all() -> &'static [Self] {
        &[
            Self::LinuxX86_64,
            Self::LinuxX86_64AppImage,
            Self::LinuxAarch64,
            Self::LinuxAarch64AppImage,
            Self::MacosAarch64,
            Self::MacosX86_64,
            Self::WindowsX86_64,
            Self::WindowsAarch64,
        ]
    }

    /// Canonical platform slug used in release asset filenames (e.g. `"linux-x86_64"`).
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::LinuxX86_64 | Self::LinuxX86_64AppImage => "linux-x86_64",
            Self::LinuxAarch64 | Self::LinuxAarch64AppImage => "linux-aarch64",
            Self::MacosAarch64 => "macos-aarch64",
            Self::MacosX86_64 => "macos-x86_64",
            Self::WindowsX86_64 => "windows-x86_64",
            Self::WindowsAarch64 => "windows-aarch64",
        }
    }

    /// Returns the asset extension for this target (`"tar.gz"`, `"AppImage"`, or `"zip"`).
    pub const fn archive_extension(&self) -> &'static str {
        match self {
            Self::LinuxX86_64 | Self::LinuxAarch64 | Self::MacosAarch64 | Self::MacosX86_64 => {
                "tar.gz"
            }
            Self::LinuxX86_64AppImage | Self::LinuxAarch64AppImage => "AppImage",
            Self::WindowsX86_64 | Self::WindowsAarch64 => "zip",
        }
    }

    /// Returns the executable filename for this target (`"astralis"` on Unix, `"astralis.exe"` on Windows).
    pub const fn binary_name(&self) -> &'static str {
        match self {
            Self::LinuxX86_64
            | Self::LinuxX86_64AppImage
            | Self::LinuxAarch64
            | Self::LinuxAarch64AppImage
            | Self::MacosAarch64
            | Self::MacosX86_64 => "astralis",
            Self::WindowsX86_64 | Self::WindowsAarch64 => "astralis.exe",
        }
    }

    /// Returns `true` if this target is a Windows platform.
    pub const fn is_windows(&self) -> bool {
        matches!(self, Self::WindowsX86_64 | Self::WindowsAarch64)
    }

    /// Returns `true` if this target is a standalone Linux AppImage bundle.
    pub const fn is_appimage(&self) -> bool {
        matches!(self, Self::LinuxX86_64AppImage | Self::LinuxAarch64AppImage)
    }

    /// Computes the expected GitHub Release asset filename for `tag`.
    ///
    /// Examples:
    /// - `astralis-v0.2.0-linux-x86_64.tar.gz`
    /// - `astralis-v0.2.0-linux-x86_64.AppImage`
    /// - `astralis-v0.2.0-macos-aarch64.tar.gz`
    /// - `astralis-v0.2.0-windows-x86_64.zip`
    pub fn expected_asset_name(&self, tag: &str) -> String {
        format!("astralis-{tag}-{}.{}", self.as_str(), self.archive_extension())
    }
}

impl fmt::Display for PlatformTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_appimage() {
            write!(f, "{}-appimage", self.as_str())
        } else {
            f.write_str(self.as_str())
        }
    }
}

/// Returns the filesystem path of the executable (or enclosing Linux AppImage file) to replace
/// during self-update and `.old` cleanup.
///
/// When running inside a Linux AppImage, `std::env::current_exe()` points inside the read-only
/// mounted SquashFS image (e.g. `/tmp/.mount_AstralXXXXXX/usr/bin/astralis`), while the
/// AppImage runtime exports the writable host path in the `APPIMAGE` environment variable.
pub fn current_update_target_path() -> io::Result<PathBuf> {
    let appimage_env = if cfg!(target_os = "linux") {
        std::env::var_os("APPIMAGE")
    } else {
        None
    };
    resolve_update_target_path(appimage_env, std::env::current_exe)
}

fn resolve_update_target_path(
    appimage_env: Option<OsString>,
    current_exe: impl FnOnce() -> io::Result<PathBuf>,
) -> io::Result<PathBuf> {
    if let Some(appimage_path) = appimage_env
        && !appimage_path.is_empty()
    {
        return Ok(PathBuf::from(appimage_path));
    }
    current_exe()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn current_platform_is_supported_on_dev_host() {
        let current = PlatformTarget::current().expect("host platform should be supported");
        assert!(!current.as_str().is_empty());
        assert!(!current.binary_name().is_empty());
    }

    #[test]
    fn all_platform_asset_names_extensions_and_binaries() {
        assert_eq!(
            PlatformTarget::LinuxX86_64.expected_asset_name("v0.2.0"),
            "astralis-v0.2.0-linux-x86_64.tar.gz"
        );
        assert_eq!(PlatformTarget::LinuxX86_64.archive_extension(), "tar.gz");
        assert_eq!(PlatformTarget::LinuxX86_64.binary_name(), "astralis");
        assert!(!PlatformTarget::LinuxX86_64.is_appimage());

        assert_eq!(
            PlatformTarget::LinuxX86_64AppImage.expected_asset_name("v0.2.0"),
            "astralis-v0.2.0-linux-x86_64.AppImage"
        );
        assert_eq!(
            PlatformTarget::LinuxX86_64AppImage.archive_extension(),
            "AppImage"
        );
        assert_eq!(PlatformTarget::LinuxX86_64AppImage.binary_name(), "astralis");
        assert!(PlatformTarget::LinuxX86_64AppImage.is_appimage());

        assert_eq!(
            PlatformTarget::LinuxAarch64.expected_asset_name("v0.2.0"),
            "astralis-v0.2.0-linux-aarch64.tar.gz"
        );
        assert_eq!(PlatformTarget::LinuxAarch64.archive_extension(), "tar.gz");
        assert_eq!(PlatformTarget::LinuxAarch64.binary_name(), "astralis");

        assert_eq!(
            PlatformTarget::LinuxAarch64AppImage.expected_asset_name("v0.2.0"),
            "astralis-v0.2.0-linux-aarch64.AppImage"
        );
        assert_eq!(
            PlatformTarget::LinuxAarch64AppImage.archive_extension(),
            "AppImage"
        );
        assert!(PlatformTarget::LinuxAarch64AppImage.is_appimage());

        assert_eq!(
            PlatformTarget::MacosAarch64.expected_asset_name("v0.2.0"),
            "astralis-v0.2.0-macos-aarch64.tar.gz"
        );
        assert_eq!(PlatformTarget::MacosAarch64.archive_extension(), "tar.gz");
        assert_eq!(PlatformTarget::MacosAarch64.binary_name(), "astralis");

        assert_eq!(
            PlatformTarget::MacosX86_64.expected_asset_name("v0.2.0"),
            "astralis-v0.2.0-macos-x86_64.tar.gz"
        );
        assert_eq!(PlatformTarget::MacosX86_64.archive_extension(), "tar.gz");
        assert_eq!(PlatformTarget::MacosX86_64.binary_name(), "astralis");

        assert_eq!(
            PlatformTarget::WindowsX86_64.expected_asset_name("v0.2.0"),
            "astralis-v0.2.0-windows-x86_64.zip"
        );
        assert_eq!(PlatformTarget::WindowsX86_64.archive_extension(), "zip");
        assert_eq!(PlatformTarget::WindowsX86_64.binary_name(), "astralis.exe");

        assert_eq!(
            PlatformTarget::WindowsAarch64.expected_asset_name("v0.2.0"),
            "astralis-v0.2.0-windows-aarch64.zip"
        );
        assert_eq!(PlatformTarget::WindowsAarch64.archive_extension(), "zip");
        assert_eq!(PlatformTarget::WindowsAarch64.binary_name(), "astralis.exe");
    }

    #[test]
    fn appimage_mode_maps_linux_targets_and_resolves_target_path() {
        assert_eq!(
            PlatformTarget::from_os_arch_with_appimage("linux", "x86_64", true).unwrap(),
            PlatformTarget::LinuxX86_64AppImage
        );
        assert_eq!(
            PlatformTarget::from_os_arch_with_appimage("linux", "aarch64", true).unwrap(),
            PlatformTarget::LinuxAarch64AppImage
        );
        assert_eq!(
            PlatformTarget::from_os_arch_with_appimage("macos", "aarch64", true).unwrap(),
            PlatformTarget::MacosAarch64
        );

        let appimage_path = resolve_update_target_path(
            Some(OsString::from("/opt/Astralis.AppImage")),
            || Ok(PathBuf::from("/tmp/.mount_Astral/usr/bin/astralis")),
        )
        .unwrap();
        assert_eq!(appimage_path, PathBuf::from("/opt/Astralis.AppImage"));

        let normal_path = resolve_update_target_path(Some(OsString::new()), || {
            Ok(PathBuf::from("/usr/local/bin/astralis"))
        })
        .unwrap();
        assert_eq!(normal_path, PathBuf::from("/usr/local/bin/astralis"));
    }

    #[test]
    fn unsupported_platform_returns_error() {
        let err = PlatformTarget::from_os_arch("freebsd", "riscv64").unwrap_err();
        assert!(matches!(
            err,
            UpdaterError::UnsupportedPlatform {
                os: "freebsd",
                arch: "riscv64"
            }
        ));
    }
}
