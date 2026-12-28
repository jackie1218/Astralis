//! Self-updater for the Astralis web browser.
//!
//! Provides GitHub Releases discovery, SemVer comparison, streaming SHA-256 verification
//! against `SHA256SUMS.txt`, zip-slip-safe archive extraction (`.tar.gz` and `.zip`),
//! and atomic cross-platform binary replacement with rollback.

pub mod apply;
pub mod error;
pub mod github;
pub mod platform;
pub mod verify;

pub use apply::{
    AppliedUpdate, VerifiedUpdate, apply_update, cleanup_old_binary, extract_archive,
    old_backup_path,
};
pub use error::{Result, UpdaterError};
pub use github::{
    AutoUpdater, DEFAULT_API_BASE_URL, DEFAULT_REPO_NAME, DEFAULT_REPO_OWNER, GitHubRelease,
    MAX_REDIRECTS, ReleaseAsset, UpdateCheckResult, UpdateConfig, UpdateInfo, evaluate_release,
    parse_version_tag, select_best_release, select_release_assets,
};
pub use platform::{PlatformTarget, current_update_target_path};
pub use verify::{
    SHA256SUMS_ASSET_NAME, compute_sha256_bytes, compute_sha256_file, parse_sha256sums,
    verify_file_sha256,
};
