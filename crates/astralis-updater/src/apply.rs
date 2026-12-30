//! Download verification, safe archive extraction (zip-slip resistant), and atomic binary replacement.

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, BufReader, Read, Write};
use std::path::{Component, Path, PathBuf};

use flate2::read::GzDecoder;
use tar::Archive;
use tempfile::Builder as TempDirBuilder;
use zip::ZipArchive;

use crate::error::{Result, UpdaterError};
use crate::github::{
    AutoUpdater, HttpsClient, UpdateInfo, build_https_client, run_on_blocking_runtime,
};
use crate::platform::PlatformTarget;
use crate::verify::{SHA256SUMS_ASSET_NAME, parse_sha256sums, verify_file_sha256};

/// Maximum cumulative uncompressed bytes extracted from a single release archive (2 GiB).
const MAX_EXTRACTED_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Maximum byte length for a symlink target read from a ZIP entry.
const MAX_SYMLINK_TARGET_BYTES: usize = 4096;

/// A downloaded release archive whose SHA-256 digest has been strictly verified against `SHA256SUMS.txt`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedUpdate {
    /// Release metadata returned by [`AutoUpdater::check_for_update`].
    pub info: UpdateInfo,
    /// Local path to the verified downloaded archive.
    pub archive_path: PathBuf,
    /// Local path to the downloaded `SHA256SUMS.txt` manifest.
    pub checksums_path: PathBuf,
    /// Verified lowercase hex SHA-256 digest of `archive_path`.
    pub sha256: String,
}

/// Summary returned after successfully applying a verified update to the target executable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedUpdate {
    /// Newly installed version.
    pub version: semver::Version,
    /// Path to the updated executable binary.
    pub target_exe: PathBuf,
    /// Backup `.old` executable path retained on platforms that cannot unlink a running binary (Windows).
    pub backup_exe: Option<PathBuf>,
    /// Sibling runtime libraries (`.dll`, `.so`, `.dylib`) updated alongside the executable.
    pub updated_runtime_libs: Vec<PathBuf>,
}

/// Internal swap strategy enabling full cross-platform unit testing of both Unix and Windows swap paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SwapMode {
    /// POSIX atomic `rename` with temporary hard-link/staging rollback on partial failure.
    AtomicUnix,
    /// Windows-safe rename running binary to `.old`, move new binary in place, rollback on failure.
    RenameToOld,
}

impl SwapMode {
    fn platform_default() -> Self {
        if cfg!(windows) {
            Self::RenameToOld
        } else {
            Self::AtomicUnix
        }
    }
}

impl AutoUpdater {
    /// Downloads `SHA256SUMS.txt` and the release archive into `staging_dir` and verifies SHA-256 integrity.
    ///
    /// Strictly rejects the update if:
    /// - `SHA256SUMS.txt` URL is empty or returns HTTP 404 / error,
    /// - `SHA256SUMS.txt` has no entry for `info.asset.name`, or
    /// - the downloaded archive's SHA-256 digest does not match (deleting the unverified file).
    pub async fn download_and_verify(
        &self,
        info: &UpdateInfo,
        staging_dir: &Path,
    ) -> Result<VerifiedUpdate> {
        self.download_and_verify_with_client(self.client(), info, staging_dir)
            .await
    }

    /// Synchronous convenience wrapper around [`Self::download_and_verify`].
    pub fn download_and_verify_blocking(
        &self,
        info: &UpdateInfo,
        staging_dir: &Path,
    ) -> Result<VerifiedUpdate> {
        let updater = self.clone();
        let info_cloned = info.clone();
        let staging_cloned = staging_dir.to_path_buf();

        run_on_blocking_runtime(&info.asset.browser_download_url, async move {
            let client = build_https_client(&updater.config().api_base_url)?;
            updater
                .download_and_verify_with_client(&client, &info_cloned, &staging_cloned)
                .await
        })
    }

    async fn download_and_verify_with_client(
        &self,
        client: &HttpsClient,
        info: &UpdateInfo,
        staging_dir: &Path,
    ) -> Result<VerifiedUpdate> {
        validate_single_filename(&info.asset.name)?;

        if info.checksums_asset.browser_download_url.trim().is_empty() {
            return Err(UpdaterError::MissingChecksumsAsset {
                tag: info.tag_name.clone(),
                manifest_name: SHA256SUMS_ASSET_NAME.to_string(),
            });
        }

        fs::create_dir_all(staging_dir)?;

        // 1. Download SHA256SUMS.txt first so missing manifests fail fast before downloading large archives.
        let checksums_bytes = match self
            .fetch_bytes_with_client(
                client,
                &info.checksums_asset.browser_download_url,
                "text/plain, application/octet-stream, */*",
            )
            .await
        {
            Ok(bytes) => bytes,
            Err(UpdaterError::HttpStatus { status: 404, .. }) => {
                return Err(UpdaterError::MissingChecksumsAsset {
                    tag: info.tag_name.clone(),
                    manifest_name: info.checksums_asset.name.clone(),
                });
            }
            Err(err) => return Err(err),
        };

        let checksums_text = String::from_utf8(checksums_bytes).map_err(|e| {
            UpdaterError::InvalidChecksumFormat {
                digest: SHA256SUMS_ASSET_NAME.to_string(),
                reason: format!("SHA256SUMS.txt is not valid UTF-8: {e}"),
            }
        })?;

        let sums = parse_sha256sums(&checksums_text);
        let expected_sha256 = sums.get(&info.asset.name).cloned().ok_or_else(|| {
            UpdaterError::ChecksumEntryMissing {
                asset_name: info.asset.name.clone(),
            }
        })?;

        let checksums_path = staging_dir.join(SHA256SUMS_ASSET_NAME);
        let checksums_part = staging_dir.join(format!("{SHA256SUMS_ASSET_NAME}.part"));
        fs::write(&checksums_part, checksums_text.as_bytes())?;
        fs::rename(&checksums_part, &checksums_path)?;

        // 2. Stream-download the release archive to a temporary `.part` file.
        let archive_part = staging_dir.join(format!("{}.part", info.asset.name));
        let archive_path = staging_dir.join(&info.asset.name);

        if let Err(err) = self
            .download_to_file_with_client(client, &info.asset.browser_download_url, &archive_part)
            .await
        {
            let _ = fs::remove_file(&archive_part);
            return Err(err);
        }

        // 3. Strictly verify SHA-256 before moving the archive into its final staged path.
        if let Err(err) = verify_file_sha256(&archive_part, &expected_sha256) {
            let _ = fs::remove_file(&archive_part);
            return Err(err);
        }

        fs::rename(&archive_part, &archive_path)?;

        Ok(VerifiedUpdate {
            info: info.clone(),
            archive_path,
            checksums_path,
            sha256: expected_sha256,
        })
    }
}

/// Safely extracts a `.tar.gz` or `.zip` release archive into `dest_dir` with strict zip-slip protection.
///
/// Security checks enforced for every entry:
/// - Rejects `..` parent directory traversal segments, absolute paths (`/`, `\`, Windows drive prefixes), and NUL bytes.
/// - Rejects symlinks and hard links whose target resolves outside `dest_dir`.
/// - Rejects writing through any symlinked ancestor directory or onto an existing symlink.
/// - Rejects special device / FIFO entries and enforces an upper bound on total uncompressed size.
/// - Strips SUID/SGID/sticky permission bits on Unix.
pub fn extract_archive(
    archive_path: &Path,
    dest_dir: &Path,
    target: PlatformTarget,
) -> Result<Vec<PathBuf>> {
    fs::create_dir_all(dest_dir)?;
    let canonical_dest = fs::canonicalize(dest_dir)?;

    match target.archive_extension() {
        "tar.gz" => extract_tar_gz(archive_path, &canonical_dest),
        "zip" => extract_zip(archive_path, &canonical_dest),
        other => Err(UpdaterError::ArchiveExtraction(format!(
            "unsupported archive format '{other}'"
        ))),
    }
}

fn ensure_not_under_seen_symlink(
    rel_path: &Path,
    seen_symlinks: &std::collections::HashSet<PathBuf>,
    raw_path: &str,
) -> Result<()> {
    for ancestor in rel_path.ancestors() {
        if !ancestor.as_os_str().is_empty() && seen_symlinks.contains(ancestor) {
            return Err(UpdaterError::PathTraversal {
                path: raw_path.to_string(),
            });
        }
    }
    Ok(())
}

fn extract_tar_gz(archive_path: &Path, canonical_dest: &Path) -> Result<Vec<PathBuf>> {
    let file = File::open(archive_path)?;
    let decoder = GzDecoder::new(BufReader::new(file));
    let mut archive = Archive::new(decoder);

    let entries = archive
        .entries()
        .map_err(|e| UpdaterError::ArchiveExtraction(e.to_string()))?;

    let mut extracted_files = Vec::new();
    let mut seen_symlinks = std::collections::HashSet::new();
    let mut total_bytes: u64 = 0;

    for entry_res in entries {
        let mut entry =
            entry_res.map_err(|e| UpdaterError::ArchiveExtraction(e.to_string()))?;
        let entry_type = entry.header().entry_type();

        let raw_path = String::from_utf8_lossy(&entry.path_bytes()).into_owned();
        let rel_path = sanitize_archive_path(&raw_path)?;

        if rel_path.as_os_str().is_empty() {
            if entry_type.is_dir() {
                continue;
            }
            return Err(UpdaterError::PathTraversal { path: raw_path });
        }

        ensure_not_under_seen_symlink(&rel_path, &seen_symlinks, &raw_path)?;

        let dest_path = canonical_dest.join(&rel_path);
        ensure_safe_destination(canonical_dest, &dest_path)?;

        if entry_type.is_dir() {
            fs::create_dir_all(&dest_path)?;
            continue;
        }

        if entry_type.is_file() {
            if let Some(parent) = dest_path.parent() {
                fs::create_dir_all(parent)?;
                ensure_no_symlink_ancestors(canonical_dest, parent)?;
            }

            let mut out_file = File::create(&dest_path)?;
            total_bytes = copy_bounded(&mut entry, &mut out_file, total_bytes)?;
            out_file.flush()?;

            #[cfg(unix)]
            if let Ok(mode) = entry.header().mode() {
                use std::os::unix::fs::PermissionsExt;
                // Preserve rwx bits while stripping setuid/setgid/sticky bits.
                let sanitized_mode = mode & 0o777;
                if sanitized_mode != 0 {
                    fs::set_permissions(&dest_path, fs::Permissions::from_mode(sanitized_mode))?;
                }
            }

            extracted_files.push(dest_path);
        } else if entry_type.is_symlink() {
            let raw_link = entry
                .link_name_bytes()
                .map(|b| String::from_utf8_lossy(&b).into_owned())
                .ok_or_else(|| {
                    UpdaterError::ArchiveExtraction(format!(
                        "symlink entry '{raw_path}' is missing a link target"
                    ))
                })?;

            validate_link_target(&rel_path, &raw_link, false)?;

            if let Some(parent) = dest_path.parent() {
                fs::create_dir_all(parent)?;
                ensure_no_symlink_ancestors(canonical_dest, parent)?;
            }

            seen_symlinks.insert(rel_path);

            #[cfg(unix)]
            {
                std::os::unix::fs::symlink(&raw_link, &dest_path)?;
                extracted_files.push(dest_path);
            }
            #[cfg(not(unix))]
            {
                let _ = raw_link;
            }
        } else if entry_type.is_hard_link() {
            let raw_link = entry
                .link_name_bytes()
                .map(|b| String::from_utf8_lossy(&b).into_owned())
                .ok_or_else(|| {
                    UpdaterError::ArchiveExtraction(format!(
                        "hard link entry '{raw_path}' is missing a link target"
                    ))
                })?;

            let target_rel = validate_link_target(&rel_path, &raw_link, true)?;
            let target_full = canonical_dest.join(&target_rel);
            ensure_safe_destination(canonical_dest, &target_full)?;

            if let Some(parent) = dest_path.parent() {
                fs::create_dir_all(parent)?;
                ensure_no_symlink_ancestors(canonical_dest, parent)?;
            }

            fs::hard_link(&target_full, &dest_path)?;
            extracted_files.push(dest_path);
        } else {
            return Err(UpdaterError::ArchiveExtraction(format!(
                "unsupported tar entry type {entry_type:?} for '{raw_path}'"
            )));
        }
    }

    Ok(extracted_files)
}

fn extract_zip(archive_path: &Path, canonical_dest: &Path) -> Result<Vec<PathBuf>> {
    let file = File::open(archive_path)?;
    let mut archive =
        ZipArchive::new(file).map_err(|e| UpdaterError::ArchiveExtraction(e.to_string()))?;

    let mut extracted_files = Vec::new();
    let mut seen_symlinks = std::collections::HashSet::new();
    let mut total_bytes: u64 = 0;

    for i in 0..archive.len() {
        let mut entry = archive
            .by_index(i)
            .map_err(|e| UpdaterError::ArchiveExtraction(e.to_string()))?;

        let raw_name = entry.name().to_string();
        let rel_path = sanitize_archive_path(&raw_name)?;

        if rel_path.as_os_str().is_empty() {
            if entry.is_dir() {
                continue;
            }
            return Err(UpdaterError::PathTraversal { path: raw_name });
        }

        ensure_not_under_seen_symlink(&rel_path, &seen_symlinks, &raw_name)?;

        let dest_path = canonical_dest.join(&rel_path);
        ensure_safe_destination(canonical_dest, &dest_path)?;

        let is_unix_symlink = entry
            .unix_mode()
            .is_some_and(|mode| (mode & 0o170_000) == 0o120_000);

        if is_unix_symlink {
            let mut target_bytes = Vec::new();
            let mut limited = (&mut entry).take((MAX_SYMLINK_TARGET_BYTES + 1) as u64);
            limited.read_to_end(&mut target_bytes)?;
            if target_bytes.len() > MAX_SYMLINK_TARGET_BYTES {
                return Err(UpdaterError::PathTraversal { path: raw_name });
            }
            let raw_target = String::from_utf8(target_bytes).map_err(|_| {
                UpdaterError::PathTraversal {
                    path: raw_name.clone(),
                }
            })?;

            validate_link_target(&rel_path, &raw_target, false)?;

            if let Some(parent) = dest_path.parent() {
                fs::create_dir_all(parent)?;
                ensure_no_symlink_ancestors(canonical_dest, parent)?;
            }

            seen_symlinks.insert(rel_path);

            #[cfg(unix)]
            {
                std::os::unix::fs::symlink(&raw_target, &dest_path)?;
                extracted_files.push(dest_path);
            }
            #[cfg(not(unix))]
            {
                let _ = raw_target;
            }
            continue;
        }

        if entry.is_dir() {
            fs::create_dir_all(&dest_path)?;
            continue;
        }

        if let Some(parent) = dest_path.parent() {
            fs::create_dir_all(parent)?;
            ensure_no_symlink_ancestors(canonical_dest, parent)?;
        }

        let mut out_file = File::create(&dest_path)?;
        total_bytes = copy_bounded(&mut entry, &mut out_file, total_bytes)?;
        out_file.flush()?;

        #[cfg(unix)]
        if let Some(mode) = entry.unix_mode() {
            use std::os::unix::fs::PermissionsExt;
            let sanitized_mode = mode & 0o777;
            if sanitized_mode != 0 {
                fs::set_permissions(&dest_path, fs::Permissions::from_mode(sanitized_mode))?;
            }
        }

        extracted_files.push(dest_path);
    }

    Ok(extracted_files)
}

/// Applies a [`VerifiedUpdate`] to `target_exe` using a sibling staging directory and atomic swap with rollback.
///
/// Steps performed:
/// 1. Re-verifies the archive SHA-256 digest immediately before extraction.
/// 2. Extracts the archive into a temporary sibling directory inside `target_exe`'s parent directory
///    (ensuring same-filesystem atomic renames).
/// 3. Locates the updated executable (`astralis` / `astralis.exe`) and any sibling runtime shared libraries
///    (e.g. `libEGL.dll`, `libGLESv2.dll`, `*.so`, `*.dylib`).
/// 4. Sets executable permissions (`0o755`) on Unix.
/// 5. Performs an atomic swap (Unix: atomic `rename`; Windows: rename running exe to `.old` + move new exe in place)
///    with full rollback if any rename fails.
pub fn apply_update(verified: &VerifiedUpdate, target_exe: &Path) -> Result<AppliedUpdate> {
    apply_update_with_mode(verified, target_exe, SwapMode::platform_default())
}

fn apply_update_with_mode(
    verified: &VerifiedUpdate,
    target_exe: &Path,
    mode: SwapMode,
) -> Result<AppliedUpdate> {
    // Re-verify integrity immediately prior to extraction to guard against TOCTOU tampering.
    verify_file_sha256(&verified.archive_path, &verified.sha256)?;

    let install_dir = match target_exe.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    fs::create_dir_all(install_dir)?;

    let staging_dir = TempDirBuilder::new()
        .prefix(".astralis-update-staging-")
        .tempdir_in(install_dir)?;

    let (swap_plan, updated_runtime_libs, created_dirs) = if verified.info.target.is_appimage() {
        // Standalone AppImage bundles are directly executable files; stage a copy inside
        // `install_dir` for same-filesystem atomic replacement without extraction.
        let staged_appimage = staging_dir.path().join("astralis.AppImage");
        fs::copy(&verified.archive_path, &staged_appimage)?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&staged_appimage, fs::Permissions::from_mode(0o755))?;
        }

        (
            vec![(staged_appimage, target_exe.to_path_buf(), true)],
            Vec::new(),
            Vec::new(),
        )
    } else {
        let extracted = extract_archive(
            &verified.archive_path,
            staging_dir.path(),
            verified.info.target,
        )?;

        let expected_bin_name = verified.info.target.binary_name();
        let staged_exe = locate_binary(&extracted, expected_bin_name).ok_or_else(|| {
            UpdaterError::BinaryNotFoundInArchive {
                expected: expected_bin_name.to_string(),
            }
        })?;

        let staged_runtime_libs = locate_sibling_runtime_libs(&staged_exe)?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&staged_exe, fs::Permissions::from_mode(0o755))?;
            for (lib, _) in &staged_runtime_libs {
                if fs::symlink_metadata(lib)
                    .map(|m| m.file_type().is_file())
                    .unwrap_or(false)
                {
                    fs::set_permissions(lib, fs::Permissions::from_mode(0o755))?;
                }
            }
        }

        // Ensure sibling `lib/` directory exists safely (never following a symlink) if needed.
        let mut created_dirs = Vec::new();
        if staged_runtime_libs
            .iter()
            .any(|(_, rel)| rel.parent().is_some_and(|p| !p.as_os_str().is_empty()))
            && ensure_safe_install_subdir(install_dir, "lib", target_exe)?
        {
            created_dirs.push(install_dir.join("lib"));
        }

        // Build swap plan: runtime libraries first, then the main executable.
        let mut swap_plan: Vec<(PathBuf, PathBuf, bool)> =
            Vec::with_capacity(staged_runtime_libs.len() + 1);
        let mut updated_runtime_libs = Vec::with_capacity(staged_runtime_libs.len());

        for (staged_lib, rel_dest) in staged_runtime_libs {
            let dest_lib = install_dir.join(rel_dest);
            updated_runtime_libs.push(dest_lib.clone());
            swap_plan.push((staged_lib, dest_lib, false));
        }
        swap_plan.push((staged_exe, target_exe.to_path_buf(), true));
        (swap_plan, updated_runtime_libs, created_dirs)
    };

    let backup_exe = match execute_swap_plan(&swap_plan, staging_dir.path(), mode, target_exe) {
        Ok(backup) => backup,
        Err(err) => {
            for dir in created_dirs.iter().rev() {
                let _ = fs::remove_dir(dir);
            }
            return Err(err);
        }
    };

    Ok(AppliedUpdate {
        version: verified.info.version.clone(),
        target_exe: target_exe.to_path_buf(),
        backup_exe,
        updated_runtime_libs,
    })
}

fn ensure_safe_install_subdir(
    install_dir: &Path,
    subdir_name: &str,
    target_exe: &Path,
) -> Result<bool> {
    validate_single_filename(subdir_name)?;
    let subdir = install_dir.join(subdir_name);
    match fs::symlink_metadata(&subdir) {
        Ok(meta) if meta.file_type().is_symlink() => Err(UpdaterError::PathTraversal {
            path: subdir.display().to_string(),
        }),
        Ok(meta) if meta.file_type().is_dir() => Ok(false),
        Ok(_) => Err(UpdaterError::ApplyFailed {
            target: target_exe.display().to_string(),
            reason: format!(
                "expected '{}' to be a directory for runtime libraries",
                subdir.display()
            ),
        }),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            fs::create_dir(&subdir)?;
            Ok(true)
        }
        Err(err) => Err(UpdaterError::Io(err)),
    }
}

struct SwappedRecord {
    dest: PathBuf,
    backup: Option<PathBuf>,
}

fn execute_swap_plan(
    plan: &[(PathBuf, PathBuf, bool)],
    staging_root: &Path,
    mode: SwapMode,
    target_exe: &Path,
) -> Result<Option<PathBuf>> {
    let mut completed: Vec<SwappedRecord> = Vec::with_capacity(plan.len());
    let mut exe_backup_path: Option<PathBuf> = None;

    for (idx, (staged, dest, is_main_exe)) in plan.iter().enumerate() {
        match swap_single_entry(staged, dest, staging_root, idx, mode) {
            Ok(backup) => {
                if *is_main_exe && mode == SwapMode::RenameToOld {
                    exe_backup_path = backup.clone();
                }
                completed.push(SwappedRecord {
                    dest: dest.clone(),
                    backup,
                });
            }
            Err(err) => {
                rollback_swaps(completed);
                return Err(UpdaterError::ApplyFailed {
                    target: target_exe.display().to_string(),
                    reason: format!("failed swapping {}: {err}", dest.display()),
                });
            }
        }
    }

    Ok(exe_backup_path)
}

fn swap_single_entry(
    staged: &Path,
    dest: &Path,
    staging_root: &Path,
    idx: usize,
    mode: SwapMode,
) -> io::Result<Option<PathBuf>> {
    let dest_exists = match fs::symlink_metadata(dest) {
        Ok(meta) => {
            if meta.file_type().is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::IsADirectory,
                    format!("destination {} is a directory", dest.display()),
                ));
            }
            if meta.file_type().is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("destination {} is a symlink", dest.display()),
                ));
            }
            true
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => false,
        Err(err) => return Err(err),
    };

    match mode {
        SwapMode::AtomicUnix => {
            // Save a hard-link backup inside staging_root so rollback can atomically restore `dest`.
            let backup = if dest_exists {
                let backup_path = staging_root.join(format!(".rollback-{idx}"));
                if fs::hard_link(dest, &backup_path).is_ok() {
                    Some(backup_path)
                } else {
                    // Fallback when hard-linking is disallowed on a filesystem.
                    fs::copy(dest, &backup_path)?;
                    Some(backup_path)
                }
            } else {
                None
            };

            fs::rename(staged, dest).map(|()| backup)
        }
        SwapMode::RenameToOld => {
            let backup = if dest_exists {
                let old_path = old_backup_path(dest);
                if fs::symlink_metadata(&old_path).is_ok() {
                    let _ = fs::remove_file(&old_path);
                }
                fs::rename(dest, &old_path)?;
                Some(old_path)
            } else {
                None
            };

            match fs::rename(staged, dest) {
                Ok(()) => Ok(backup),
                Err(err) => {
                    // Immediately restore this entry's original file if moving the staged file failed.
                    if let Some(ref old_path) = backup {
                        let _ = fs::rename(old_path, dest);
                    }
                    Err(err)
                }
            }
        }
    }
}

fn rollback_swaps(mut completed: Vec<SwappedRecord>) {
    // Roll back in reverse order to restore the install directory cleanly.
    while let Some(record) = completed.pop() {
        match record.backup {
            Some(backup_path) => {
                // On Windows, `rename` may fail if `record.dest` exists, so remove the new file first.
                #[cfg(windows)]
                {
                    let _ = fs::remove_file(&record.dest);
                }
                if fs::rename(&backup_path, &record.dest).is_err() {
                    let _ = fs::remove_file(&record.dest);
                    let _ = fs::rename(&backup_path, &record.dest);
                }
            }
            None => {
                let _ = fs::remove_file(&record.dest);
            }
        }
    }
}

/// Computes the `.old` backup path corresponding to `path` (e.g. `astralis.exe` -> `astralis.exe.old`).
pub fn old_backup_path(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".old");
    PathBuf::from(os)
}

/// Removes leftover `.old` backup files (the previous executable and any sibling runtime library `.old`
/// backups, including under `lib/`) on the next launch after a Windows-style update swap.
///
/// Returns the list of removed `.old` paths. Succeeds with an empty list if no `.old` files exist.
pub fn cleanup_old_binary(current_exe: &Path) -> Result<Vec<PathBuf>> {
    let mut removed = Vec::new();

    let exe_old = old_backup_path(current_exe);
    if remove_if_exists(&exe_old)? {
        removed.push(exe_old);
    }

    let install_dir = match current_exe.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };

    cleanup_old_runtime_libs_in_dir(install_dir, &mut removed)?;
    let lib_dir = install_dir.join("lib");
    if fs::symlink_metadata(&lib_dir).is_ok_and(|m| m.file_type().is_dir()) {
        cleanup_old_runtime_libs_in_dir(&lib_dir, &mut removed)?;
    }

    Ok(removed)
}

fn cleanup_old_runtime_libs_in_dir(dir: &Path, removed: &mut Vec<PathBuf>) -> Result<()> {
    if !dir.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if removed.contains(&path) {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if let Some(original_name) = name.strip_suffix(".old")
            && is_runtime_library(original_name)
            && remove_if_exists(&path)?
        {
            removed.push(path);
        }
    }
    Ok(())
}

fn remove_if_exists(path: &Path) -> Result<bool> {
    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(UpdaterError::Io(err)),
    }
}

fn locate_binary(extracted_files: &[PathBuf], expected_name: &str) -> Option<PathBuf> {
    let mut candidates: Vec<&PathBuf> = extracted_files
        .iter()
        .filter(|path| {
            path.file_name().and_then(|n| n.to_str()) == Some(expected_name)
                && fs::symlink_metadata(path)
                    .map(|m| m.file_type().is_file())
                    .unwrap_or(false)
        })
        .collect();

    // Prefer shallowest match (e.g. `astralis` or `astralis-v0.2.0/astralis`), breaking ties deterministically.
    candidates.sort_by_key(|p| (p.components().count(), p.as_os_str().to_os_string()));
    candidates.first().map(|p| (*p).clone())
}

/// Locates sibling runtime shared libraries both directly next to `staged_exe` (e.g. Windows
/// `*.dll`) and inside a sibling `lib/` directory (e.g. macOS GStreamer `lib/*.dylib`).
///
/// Returns `(staged_file_path, relative_dest_path)` pairs sorted deterministically.
/// Rejects symlinks at `lib/` or on any runtime library entry to prevent symlink traversal.
fn locate_sibling_runtime_libs(staged_exe: &Path) -> Result<Vec<(PathBuf, PathBuf)>> {
    let Some(dir) = staged_exe.parent() else {
        return Ok(Vec::new());
    };
    let mut libs = Vec::new();

    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path == staged_exe {
            continue;
        }
        let meta = fs::symlink_metadata(&path)?;
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            if name == "lib" || is_runtime_library(name) {
                return Err(UpdaterError::PathTraversal {
                    path: path.display().to_string(),
                });
            }
            continue;
        }
        if !meta.file_type().is_file() {
            continue;
        }
        validate_single_filename(name)?;
        if is_runtime_library(name) {
            let rel = PathBuf::from(name);
            libs.push((path, rel));
        }
    }

    let staged_lib_dir = dir.join("lib");
    match fs::symlink_metadata(&staged_lib_dir) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(UpdaterError::PathTraversal {
                path: staged_lib_dir.display().to_string(),
            });
        }
        Ok(meta) if meta.file_type().is_dir() => {
            for entry in fs::read_dir(&staged_lib_dir)? {
                let entry = entry?;
                let path = entry.path();
                let entry_meta = fs::symlink_metadata(&path)?;
                if entry_meta.file_type().is_symlink() {
                    return Err(UpdaterError::PathTraversal {
                        path: path.display().to_string(),
                    });
                }
                if !entry_meta.file_type().is_file() {
                    continue;
                }
                let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                validate_single_filename(name)?;
                if is_runtime_library(name) {
                    let rel = PathBuf::from("lib").join(name);
                    libs.push((path, rel));
                }
            }
        }
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(UpdaterError::Io(err)),
    }

    libs.sort_by(|a, b| a.1.cmp(&b.1));
    Ok(libs)
}

fn is_runtime_library(filename: &str) -> bool {
    let lower = filename.to_ascii_lowercase();
    lower.ends_with(".dll")
        || lower.ends_with(".dylib")
        || lower.ends_with(".so")
        || lower.contains(".so.")
}

fn validate_single_filename(name: &str) -> Result<()> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        return Err(UpdaterError::PathTraversal {
            path: name.to_string(),
        });
    }
    Ok(())
}

fn sanitize_archive_path(raw: &str) -> Result<PathBuf> {
    if raw.is_empty() || raw.contains('\0') {
        return Err(UpdaterError::PathTraversal {
            path: raw.to_string(),
        });
    }

    // Reject Unix and Windows absolute paths and drive-letter prefixes (e.g. "C:\foo").
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(UpdaterError::PathTraversal {
            path: raw.to_string(),
        });
    }
    let bytes = raw.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(UpdaterError::PathTraversal {
            path: raw.to_string(),
        });
    }

    let mut clean = PathBuf::new();
    for segment in raw.split(['/', '\\']) {
        match segment {
            "" | "." => continue,
            ".." => {
                return Err(UpdaterError::PathTraversal {
                    path: raw.to_string(),
                });
            }
            part => clean.push(part),
        }
    }

    for comp in clean.components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err(UpdaterError::PathTraversal {
                path: raw.to_string(),
            });
        }
    }

    Ok(clean)
}

fn validate_link_target(
    entry_rel_path: &Path,
    link_target: &str,
    is_hard_link: bool,
) -> Result<PathBuf> {
    if link_target.is_empty() || link_target.contains('\0') {
        return Err(UpdaterError::PathTraversal {
            path: link_target.to_string(),
        });
    }
    if link_target.starts_with('/') || link_target.starts_with('\\') {
        return Err(UpdaterError::PathTraversal {
            path: link_target.to_string(),
        });
    }
    let bytes = link_target.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(UpdaterError::PathTraversal {
            path: link_target.to_string(),
        });
    }

    let mut stack: Vec<OsString> = Vec::new();
    if !is_hard_link && let Some(parent) = entry_rel_path.parent() {
        for comp in parent.components() {
            if let Component::Normal(part) = comp {
                stack.push(part.to_os_string());
            }
        }
    }

    for segment in link_target.split(['/', '\\']) {
        match segment {
            "" | "." => continue,
            ".." => {
                if stack.pop().is_none() {
                    return Err(UpdaterError::PathTraversal {
                        path: link_target.to_string(),
                    });
                }
            }
            part => stack.push(OsString::from(part)),
        }
    }

    let mut resolved = PathBuf::new();
    for part in stack {
        resolved.push(part);
    }
    if resolved.as_os_str().is_empty() {
        return Err(UpdaterError::PathTraversal {
            path: link_target.to_string(),
        });
    }
    Ok(resolved)
}

fn ensure_safe_destination(canonical_dest: &Path, dest_path: &Path) -> Result<()> {
    if !dest_path.starts_with(canonical_dest) {
        return Err(UpdaterError::PathTraversal {
            path: dest_path.display().to_string(),
        });
    }
    if let Some(parent) = dest_path.parent() {
        ensure_no_symlink_ancestors(canonical_dest, parent)?;
    }
    // Never overwrite through an existing symlink at the exact destination path.
    if let Ok(meta) = fs::symlink_metadata(dest_path)
        && meta.file_type().is_symlink()
    {
        return Err(UpdaterError::PathTraversal {
            path: dest_path.display().to_string(),
        });
    }
    Ok(())
}

fn ensure_no_symlink_ancestors(canonical_dest: &Path, dir: &Path) -> Result<()> {
    let Ok(relative) = dir.strip_prefix(canonical_dest) else {
        return Err(UpdaterError::PathTraversal {
            path: dir.display().to_string(),
        });
    };

    let mut cursor = canonical_dest.to_path_buf();
    for comp in relative.components() {
        cursor.push(comp);
        match fs::symlink_metadata(&cursor) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(UpdaterError::PathTraversal {
                    path: cursor.display().to_string(),
                });
            }
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => break,
            Err(err) => return Err(UpdaterError::Io(err)),
        }
    }
    Ok(())
}

fn copy_bounded<R: Read, W: Write>(reader: &mut R, writer: &mut W, start_total: u64) -> Result<u64> {
    let mut total = start_total;
    let mut buf = [0u8; 64 * 1024];

    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > MAX_EXTRACTED_BYTES {
            return Err(UpdaterError::ArchiveExtraction(format!(
                "archive exceeds maximum uncompressed extraction size of {MAX_EXTRACTED_BYTES} bytes"
            )));
        }
        writer.write_all(&buf[..n])?;
    }

    Ok(total)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use flate2::Compression;
    use flate2::write::GzEncoder;
    use tempfile::tempdir;
    use zip::write::SimpleFileOptions;

    use super::*;
    use crate::github::ReleaseAsset;
    use crate::verify::compute_sha256_bytes;

    fn make_tar_gz_with_raw_header(entry_path: &str, contents: &[u8]) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        {
            let mut builder = tar::Builder::new(&mut encoder);
            let mut header = tar::Header::new_gnu();
            header.set_size(contents.len() as u64);
            header.set_mode(0o755);
            header.set_entry_type(tar::EntryType::Regular);
            // Write raw path bytes directly into the header name field so we can test malicious paths
            // that `tar::Builder::append_data` would otherwise reject client-side.
            let raw_bytes = entry_path.as_bytes();
            let name_field = &mut header.as_gnu_mut().unwrap().name;
            let copy_len = raw_bytes.len().min(name_field.len() - 1);
            name_field[..copy_len].copy_from_slice(&raw_bytes[..copy_len]);
            header.set_cksum();
            builder.append(&header, contents).unwrap();
            builder.finish().unwrap();
        }
        encoder.finish().unwrap()
    }

    fn make_tar_gz_with_symlink(link_name: &str, link_target: &str) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        {
            let mut builder = tar::Builder::new(&mut encoder);
            let mut header = tar::Header::new_gnu();
            header.set_size(0);
            header.set_mode(0o777);
            header.set_entry_type(tar::EntryType::Symlink);
            builder
                .append_link(&mut header, link_name, link_target)
                .unwrap();
            builder.finish().unwrap();
        }
        encoder.finish().unwrap()
    }

    fn make_zip_with_entries(entries: &[(&str, &[u8], Option<u32>)]) -> Vec<u8> {
        let mut buf = Cursor::new(Vec::new());
        {
            let mut zip = zip::ZipWriter::new(&mut buf);
            for &(name, data, mode) in entries {
                let mut opts = SimpleFileOptions::default();
                if let Some(m) = mode {
                    opts = opts.unix_permissions(m);
                }
                zip.start_file(name, opts).unwrap();
                zip.write_all(data).unwrap();
            }
            zip.finish().unwrap();
        }
        buf.into_inner()
    }

    fn make_zip_with_symlink(link_name: &str, link_target: &str) -> Vec<u8> {
        let mut buf = Cursor::new(Vec::new());
        {
            let mut zip = zip::ZipWriter::new(&mut buf);
            zip.add_symlink(link_name, link_target, SimpleFileOptions::default())
                .unwrap();
            zip.finish().unwrap();
        }
        buf.into_inner()
    }

    #[test]
    fn rejects_zip_slip_parent_traversal_in_zip_and_tar() {
        let tmp = tempdir().unwrap();

        // Malicious .zip with ../escape.txt
        let evil_zip = make_zip_with_entries(&[("../escape.txt", b"pwned", None)]);
        let zip_path = tmp.path().join("evil.zip");
        fs::write(&zip_path, &evil_zip).unwrap();
        let out_zip = tmp.path().join("out_zip");
        let err = extract_archive(&zip_path, &out_zip, PlatformTarget::WindowsX86_64).unwrap_err();
        assert!(matches!(err, UpdaterError::PathTraversal { .. }));
        assert!(!tmp.path().join("escape.txt").exists());

        // Malicious .zip with Windows backslash traversal ..\..\escape.exe
        let evil_bs_zip = make_zip_with_entries(&[(r"..\..\escape.exe", b"pwned", None)]);
        let bs_zip_path = tmp.path().join("evil_bs.zip");
        fs::write(&bs_zip_path, &evil_bs_zip).unwrap();
        let err =
            extract_archive(&bs_zip_path, &out_zip, PlatformTarget::WindowsX86_64).unwrap_err();
        assert!(matches!(err, UpdaterError::PathTraversal { .. }));

        // Malicious .zip with absolute path
        let evil_abs_zip = make_zip_with_entries(&[("/etc/passwd", b"pwned", None)]);
        let abs_zip_path = tmp.path().join("evil_abs.zip");
        fs::write(&abs_zip_path, &evil_abs_zip).unwrap();
        let err =
            extract_archive(&abs_zip_path, &out_zip, PlatformTarget::WindowsX86_64).unwrap_err();
        assert!(matches!(err, UpdaterError::PathTraversal { .. }));

        // Malicious .zip with symlink escaping dest_dir
        let evil_sym_zip = make_zip_with_symlink("bin/escape", "../../etc/passwd");
        let sym_zip_path = tmp.path().join("evil_sym.zip");
        fs::write(&sym_zip_path, &evil_sym_zip).unwrap();
        let err =
            extract_archive(&sym_zip_path, &out_zip, PlatformTarget::WindowsX86_64).unwrap_err();
        assert!(matches!(err, UpdaterError::PathTraversal { .. }));

        // Malicious .tar.gz with ../escape.sh
        let evil_tar = make_tar_gz_with_raw_header("../escape.sh", b"pwned");
        let tar_path = tmp.path().join("evil.tar.gz");
        fs::write(&tar_path, &evil_tar).unwrap();
        let out_tar = tmp.path().join("out_tar");
        let err = extract_archive(&tar_path, &out_tar, PlatformTarget::LinuxX86_64).unwrap_err();
        assert!(matches!(err, UpdaterError::PathTraversal { .. }));

        // Malicious .tar.gz with absolute path
        let evil_abs_tar = make_tar_gz_with_raw_header("/tmp/escape.sh", b"pwned");
        let abs_tar_path = tmp.path().join("evil_abs.tar.gz");
        fs::write(&abs_tar_path, &evil_abs_tar).unwrap();
        let err =
            extract_archive(&abs_tar_path, &out_tar, PlatformTarget::LinuxX86_64).unwrap_err();
        assert!(matches!(err, UpdaterError::PathTraversal { .. }));

        // Malicious .tar.gz with escaping symlink
        let evil_sym_tar = make_tar_gz_with_symlink("sub/escape", "../../etc/passwd");
        let sym_tar_path = tmp.path().join("evil_sym.tar.gz");
        fs::write(&sym_tar_path, &evil_sym_tar).unwrap();
        let err =
            extract_archive(&sym_tar_path, &out_tar, PlatformTarget::LinuxX86_64).unwrap_err();
        assert!(matches!(err, UpdaterError::PathTraversal { .. }));
    }

    #[test]
    fn windows_rename_to_old_swap_runtime_libs_and_cleanup() {
        let tmp = tempdir().unwrap();
        let install_dir = tmp.path().join("install");
        fs::create_dir_all(&install_dir).unwrap();

        let target_exe = install_dir.join("astralis.exe");
        let existing_egl = install_dir.join("libEGL.dll");
        fs::write(&target_exe, b"old-binary-v0.1.0").unwrap();
        fs::write(&existing_egl, b"old-egl-v0.1.0").unwrap();

        let zip_bytes = make_zip_with_entries(&[
            ("astralis-v0.2.0-windows-x86_64/astralis.exe", b"new-binary-v0.2.0", None),
            ("astralis-v0.2.0-windows-x86_64/libEGL.dll", b"new-egl-v0.2.0", None),
            ("astralis-v0.2.0-windows-x86_64/libGLESv2.dll", b"new-gles-v0.2.0", None),
        ]);
        let archive_path = tmp.path().join("astralis-v0.2.0-windows-x86_64.zip");
        fs::write(&archive_path, &zip_bytes).unwrap();
        let sha256 = compute_sha256_bytes(&zip_bytes);

        let verified = VerifiedUpdate {
            info: UpdateInfo {
                version: semver::Version::new(0, 2, 0),
                tag_name: "v0.2.0".to_string(),
                release_name: None,
                release_notes: None,
                html_url: String::new(),
                published_at: None,
                prerelease: false,
                target: PlatformTarget::WindowsX86_64,
                asset: ReleaseAsset {
                    name: "astralis-v0.2.0-windows-x86_64.zip".to_string(),
                    browser_download_url: String::new(),
                    size: zip_bytes.len() as u64,
                    content_type: None,
                },
                checksums_asset: ReleaseAsset {
                    name: SHA256SUMS_ASSET_NAME.to_string(),
                    browser_download_url: String::new(),
                    size: 0,
                    content_type: None,
                },
            },
            archive_path,
            checksums_path: tmp.path().join(SHA256SUMS_ASSET_NAME),
            sha256,
        };

        let applied = apply_update_with_mode(&verified, &target_exe, SwapMode::RenameToOld).unwrap();
        assert_eq!(applied.version, semver::Version::new(0, 2, 0));
        assert_eq!(applied.backup_exe, Some(install_dir.join("astralis.exe.old")));
        assert_eq!(applied.updated_runtime_libs.len(), 2);

        assert_eq!(fs::read(&target_exe).unwrap(), b"new-binary-v0.2.0");
        assert_eq!(
            fs::read(install_dir.join("astralis.exe.old")).unwrap(),
            b"old-binary-v0.1.0"
        );
        assert_eq!(fs::read(&existing_egl).unwrap(), b"new-egl-v0.2.0");
        assert_eq!(
            fs::read(install_dir.join("libGLESv2.dll")).unwrap(),
            b"new-gles-v0.2.0"
        );
        assert!(install_dir.join("libEGL.dll.old").exists());

        // Cleanup on next launch removes leftover .old files.
        let removed = cleanup_old_binary(&target_exe).unwrap();
        assert_eq!(removed.len(), 2);
        assert!(!install_dir.join("astralis.exe.old").exists());
        assert!(!install_dir.join("libEGL.dll.old").exists());
        // Calling cleanup again is idempotent.
        assert!(cleanup_old_binary(&target_exe).unwrap().is_empty());
    }

    #[test]
    fn rollback_restores_previous_files_when_final_swap_fails() {
        for mode in [SwapMode::AtomicUnix, SwapMode::RenameToOld] {
            let tmp = tempdir().unwrap();
            let install_dir = tmp.path().join("install");
            fs::create_dir_all(&install_dir).unwrap();

            let existing_lib = install_dir.join("libEGL.dll");
            let brand_new_lib = install_dir.join("libGLESv2.dll");
            fs::write(&existing_lib, b"original-lib").unwrap();

            // Make target_exe a non-empty directory so swapping a file onto it fails!
            let blocking_dir = install_dir.join("astralis.exe");
            fs::create_dir_all(&blocking_dir).unwrap();
            fs::write(blocking_dir.join("sentinel"), b"keep").unwrap();

            let staging_root = tmp.path().join("staging");
            fs::create_dir_all(&staging_root).unwrap();
            let staged_lib = staging_root.join("libEGL.dll");
            let staged_new_lib = staging_root.join("libGLESv2.dll");
            let staged_exe = staging_root.join("astralis.exe");
            fs::write(&staged_lib, b"updated-lib").unwrap();
            fs::write(&staged_new_lib, b"brand-new-lib").unwrap();
            fs::write(&staged_exe, b"updated-exe").unwrap();

            let plan = vec![
                (staged_lib, existing_lib.clone(), false),
                (staged_new_lib, brand_new_lib.clone(), false),
                (staged_exe, blocking_dir.clone(), true),
            ];

            let err = execute_swap_plan(&plan, &staging_root, mode, &blocking_dir).unwrap_err();
            assert!(matches!(err, UpdaterError::ApplyFailed { .. }));

            // Verify rollback restored the original runtime library and removed newly created files!
            assert_eq!(fs::read(&existing_lib).unwrap(), b"original-lib");
            assert!(!brand_new_lib.exists());
            assert!(!old_backup_path(&existing_lib).exists());
        }
    }

    #[test]
    fn appimage_in_place_atomic_swap_and_executable_permissions() {
        let tmp = tempdir().unwrap();
        let install_dir = tmp.path().join("apps");
        fs::create_dir_all(&install_dir).unwrap();

        let target_appimage = install_dir.join("Astralis-x86_64.AppImage");
        fs::write(&target_appimage, b"old-appimage-v0.1.2").unwrap();

        let new_appimage_bytes = b"\x7fELF-mock-new-appimage-v0.1.3-payload".to_vec();
        let downloaded_path = tmp
            .path()
            .join("astralis-v0.1.3-linux-x86_64.AppImage");
        fs::write(&downloaded_path, &new_appimage_bytes).unwrap();
        let sha256 = compute_sha256_bytes(&new_appimage_bytes);

        let verified = VerifiedUpdate {
            info: UpdateInfo {
                version: semver::Version::new(0, 1, 3),
                tag_name: "v0.1.3".to_string(),
                release_name: None,
                release_notes: None,
                html_url: String::new(),
                published_at: None,
                prerelease: false,
                target: PlatformTarget::LinuxX86_64AppImage,
                asset: ReleaseAsset {
                    name: "astralis-v0.1.3-linux-x86_64.AppImage".to_string(),
                    browser_download_url: String::new(),
                    size: new_appimage_bytes.len() as u64,
                    content_type: None,
                },
                checksums_asset: ReleaseAsset {
                    name: SHA256SUMS_ASSET_NAME.to_string(),
                    browser_download_url: String::new(),
                    size: 0,
                    content_type: None,
                },
            },
            archive_path: downloaded_path,
            checksums_path: tmp.path().join(SHA256SUMS_ASSET_NAME),
            sha256,
        };

        let applied =
            apply_update_with_mode(&verified, &target_appimage, SwapMode::AtomicUnix).unwrap();
        assert_eq!(applied.version, semver::Version::new(0, 1, 3));
        assert_eq!(applied.target_exe, target_appimage);
        assert!(applied.updated_runtime_libs.is_empty());
        assert_eq!(fs::read(&target_appimage).unwrap(), new_appimage_bytes);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&target_appimage).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o755);
        }
    }

    fn make_tar_gz_with_entries(entries: &[(&str, &[u8], u32)]) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        {
            let mut builder = tar::Builder::new(&mut encoder);
            for &(path, contents, mode) in entries {
                let mut header = tar::Header::new_gnu();
                header.set_size(contents.len() as u64);
                header.set_mode(mode);
                header.set_entry_type(tar::EntryType::Regular);
                header.set_cksum();
                builder.append_data(&mut header, path, contents).unwrap();
            }
            builder.finish().unwrap();
        }
        encoder.finish().unwrap()
    }

    fn make_verified_macos_update(tmp: &Path, archive_bytes: &[u8]) -> VerifiedUpdate {
        let archive_path = tmp.join("astralis-v0.2.0-macos-aarch64.tar.gz");
        fs::write(&archive_path, archive_bytes).unwrap();
        let sha256 = compute_sha256_bytes(archive_bytes);

        VerifiedUpdate {
            info: UpdateInfo {
                version: semver::Version::new(0, 2, 0),
                tag_name: "v0.2.0".to_string(),
                release_name: None,
                release_notes: None,
                html_url: String::new(),
                published_at: None,
                prerelease: false,
                target: PlatformTarget::MacosAarch64,
                asset: ReleaseAsset {
                    name: "astralis-v0.2.0-macos-aarch64.tar.gz".to_string(),
                    browser_download_url: String::new(),
                    size: archive_bytes.len() as u64,
                    content_type: None,
                },
                checksums_asset: ReleaseAsset {
                    name: SHA256SUMS_ASSET_NAME.to_string(),
                    browser_download_url: String::new(),
                    size: 0,
                    content_type: None,
                },
            },
            archive_path,
            checksums_path: tmp.join(SHA256SUMS_ASSET_NAME),
            sha256,
        }
    }

    #[test]
    fn macos_tar_gz_swaps_lib_dylibs_atomically_and_rolls_back_on_error() {
        let tmp = tempdir().unwrap();
        let install_dir = tmp.path().join("install");
        let lib_dir = install_dir.join("lib");
        fs::create_dir_all(&lib_dir).unwrap();

        let target_exe = install_dir.join("astralis");
        let existing_gst = lib_dir.join("libgstreamer-1.0.0.dylib");
        fs::write(&target_exe, b"old-macos-bin-v0.1.0").unwrap();
        fs::write(&existing_gst, b"old-gst-dylib-v0.1.0").unwrap();

        let tar_bytes = make_tar_gz_with_entries(&[
            ("astralis", b"new-macos-bin-v0.2.0", 0o755),
            ("lib/libgstreamer-1.0.0.dylib", b"new-gst-dylib-v0.2.0", 0o644),
            ("lib/libgstapplemedia.dylib", b"new-vt-plugin-v0.2.0", 0o644),
            ("LICENSE", b"GPL-3.0", 0o644),
        ]);
        let verified = make_verified_macos_update(tmp.path(), &tar_bytes);

        let applied = apply_update_with_mode(&verified, &target_exe, SwapMode::AtomicUnix).unwrap();
        assert_eq!(applied.version, semver::Version::new(0, 2, 0));
        assert_eq!(applied.target_exe, target_exe);
        assert_eq!(
            applied.updated_runtime_libs,
            vec![
                lib_dir.join("libgstapplemedia.dylib"),
                lib_dir.join("libgstreamer-1.0.0.dylib"),
            ]
        );
        assert_eq!(fs::read(&target_exe).unwrap(), b"new-macos-bin-v0.2.0");
        assert_eq!(fs::read(&existing_gst).unwrap(), b"new-gst-dylib-v0.2.0");
        assert_eq!(
            fs::read(lib_dir.join("libgstapplemedia.dylib")).unwrap(),
            b"new-vt-plugin-v0.2.0"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let bin_mode = fs::metadata(&target_exe).unwrap().permissions().mode() & 0o777;
            let lib_mode = fs::metadata(&existing_gst).unwrap().permissions().mode() & 0o777;
            assert_eq!(bin_mode, 0o755);
            assert_eq!(lib_mode, 0o755);
        }

        // Now verify atomic rollback restores existing `lib/*.dylib` and deletes newly added ones
        // when the final executable swap fails (simulated with a blocking directory at target_exe).
        let rb_dir = tmp.path().join("rollback_install");
        let rb_lib_dir = rb_dir.join("lib");
        fs::create_dir_all(&rb_lib_dir).unwrap();
        let rb_existing_gst = rb_lib_dir.join("libgstreamer-1.0.0.dylib");
        fs::write(&rb_existing_gst, b"original-gst-dylib").unwrap();

        let blocking_exe = rb_dir.join("astralis");
        fs::create_dir_all(&blocking_exe).unwrap();
        fs::write(blocking_exe.join("sentinel"), b"keep").unwrap();

        let err = apply_update_with_mode(&verified, &blocking_exe, SwapMode::AtomicUnix)
            .unwrap_err();
        assert!(matches!(err, UpdaterError::ApplyFailed { .. }));
        assert_eq!(fs::read(&rb_existing_gst).unwrap(), b"original-gst-dylib");
        assert!(!rb_lib_dir.join("libgstapplemedia.dylib").exists());
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinks_in_lib_directory_during_apply() {
        let tmp = tempdir().unwrap();
        let install_dir = tmp.path().join("install");
        fs::create_dir_all(&install_dir).unwrap();
        let target_exe = install_dir.join("astralis");
        fs::write(&target_exe, b"original-bin").unwrap();

        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        {
            let mut builder = tar::Builder::new(&mut encoder);
            let mut bin_hdr = tar::Header::new_gnu();
            let bin_data = b"new-bin";
            bin_hdr.set_size(bin_data.len() as u64);
            bin_hdr.set_mode(0o755);
            bin_hdr.set_entry_type(tar::EntryType::Regular);
            bin_hdr.set_cksum();
            builder
                .append_data(&mut bin_hdr, "astralis", &bin_data[..])
                .unwrap();

            let mut sym_hdr = tar::Header::new_gnu();
            sym_hdr.set_size(0);
            sym_hdr.set_mode(0o777);
            sym_hdr.set_entry_type(tar::EntryType::Symlink);
            builder
                .append_link(&mut sym_hdr, "lib/libevil.dylib", "../astralis")
                .unwrap();
            builder.finish().unwrap();
        }
        let evil_tar = encoder.finish().unwrap();
        let verified = make_verified_macos_update(tmp.path(), &evil_tar);

        let err = apply_update_with_mode(&verified, &target_exe, SwapMode::AtomicUnix).unwrap_err();
        assert!(matches!(err, UpdaterError::PathTraversal { .. }));
        assert_eq!(fs::read(&target_exe).unwrap(), b"original-bin");
        assert!(!install_dir.join("lib").exists());
    }
}
