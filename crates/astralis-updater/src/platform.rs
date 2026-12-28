//! Platform target detection and release artifact naming conventions.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::{Result, UpdaterError};

/// Supported OS and CPU architecture targets for Astralis binary releases.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PlatformTarget {
    /// Linux on x86-64 (`linux-x86_64`, `.tar.gz`).
    LinuxX86_64,
    /// Linux on 64-bit ARM (`linux-aarch64`, `.tar.gz`).
    LinuxAarch64,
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

        Self::from_os_arch(os, arch)
    }

    /// Maps an OS identifier and CPU architecture identifier to a [`PlatformTarget`].
    pub fn from_os_arch(os: &'static str, arch: &'static str) -> Result<Self> {
        match (os, arch) {
            ("linux", "x86_64") => Ok(Self::LinuxX86_64),
            ("linux", "aarch64") => Ok(Self::LinuxAarch64),
            ("macos", "aarch64") => Ok(Self::MacosAarch64),
            ("macos", "x86_64") => Ok(Self::MacosX86_64),
            ("windows", "x86_64") => Ok(Self::WindowsX86_64),
            ("windows", "aarch64") => Ok(Self::WindowsAarch64),
            _ => Err(UpdaterError::UnsupportedPlatform { os, arch }),
        }
    }

    /// Returns all supported [`PlatformTarget`] variants.
    pub const fn all() -> &'static [Self] {
        &[
            Self::LinuxX86_64,
            Self::LinuxAarch64,
            Self::MacosAarch64,
            Self::MacosX86_64,
            Self::WindowsX86_64,
            Self::WindowsAarch64,
        ]
    }

    /// Canonical platform slug used in release asset filenames (e.g. `"linux-x86_64"`).
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::LinuxX86_64 => "linux-x86_64",
            Self::LinuxAarch64 => "linux-aarch64",
            Self::MacosAarch64 => "macos-aarch64",
            Self::MacosX86_64 => "macos-x86_64",
            Self::WindowsX86_64 => "windows-x86_64",
            Self::WindowsAarch64 => "windows-aarch64",
        }
    }

    /// Returns the archive extension for this target (`"tar.gz"` on Linux/macOS, `"zip"` on Windows).
    pub const fn archive_extension(&self) -> &'static str {
        match self {
            Self::LinuxX86_64 | Self::LinuxAarch64 | Self::MacosAarch64 | Self::MacosX86_64 => {
                "tar.gz"
            }
            Self::WindowsX86_64 | Self::WindowsAarch64 => "zip",
        }
    }

    /// Returns the executable filename for this target (`"astralis"` on Unix, `"astralis.exe"` on Windows).
    pub const fn binary_name(&self) -> &'static str {
        match self {
            Self::LinuxX86_64 | Self::LinuxAarch64 | Self::MacosAarch64 | Self::MacosX86_64 => {
                "astralis"
            }
            Self::WindowsX86_64 | Self::WindowsAarch64 => "astralis.exe",
        }
    }

    /// Returns `true` if this target is a Windows platform.
    pub const fn is_windows(&self) -> bool {
        matches!(self, Self::WindowsX86_64 | Self::WindowsAarch64)
    }

    /// Computes the expected GitHub Release archive filename for `tag`.
    ///
    /// Examples:
    /// - `astralis-v0.2.0-linux-x86_64.tar.gz`
    /// - `astralis-v0.2.0-macos-aarch64.tar.gz`
    /// - `astralis-v0.2.0-windows-x86_64.zip`
    pub fn expected_asset_name(&self, tag: &str) -> String {
        format!("astralis-{tag}-{}.{}", self.as_str(), self.archive_extension())
    }
}

impl fmt::Display for PlatformTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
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

        assert_eq!(
            PlatformTarget::LinuxAarch64.expected_asset_name("v0.2.0"),
            "astralis-v0.2.0-linux-aarch64.tar.gz"
        );
        assert_eq!(PlatformTarget::LinuxAarch64.archive_extension(), "tar.gz");
        assert_eq!(PlatformTarget::LinuxAarch64.binary_name(), "astralis");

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
